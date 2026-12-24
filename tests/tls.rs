//! `pincer tls` against a scripted server that can misbehave in every way real
//! ones do, and against OpenSSL where it is installed.
mod lab;
use lab::*;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

const LEAF: &[u8] = include_bytes!("data/tls/leaf.der");
const INTER: &[u8] = include_bytes!("data/tls/inter.der");

/// Any valid public key will do; this is the generator of P-384.
const P384_POINT: [u8; 97] = *b"\x04\xaa\x87\xca\x22\xbe\x8b\x05\x37\x8e\xb1\xc7\x1e\xf3\x20\xad\x74\x6e\x1d\x3b\x62\x8b\xa7\x9b\x98\x59\xf7\x41\xe0\x82\x54\x2a\x38\x55\x02\xf2\x5d\xbf\x55\x29\x6c\x3a\x54\x5e\x38\x72\x76\x0a\xb7\
    \x36\x17\xde\x4a\x96\x26\x2c\x6f\x5d\x9e\x98\xbf\x92\x92\xdc\x29\xf8\xf4\x1d\xbd\x28\x9a\x14\x7c\xe9\xda\x31\x13\xb5\xf0\xb8\xc0\x0a\x60\xb1\xce\x1d\x7e\x81\x9d\x7a\x43\x1d\x7c\x90\xea\x0e\x5f";

/// The plain text before TLS, told from the server's side; false ends the connection.
type Preface = fn(&mut TcpStream) -> bool;

/// How the scripted server says no.
#[derive(Clone, Copy, PartialEq)]
enum No { Alert, SplitAlert, Close, Stall }

/// Connections that go wrong although there is nothing wrong with the hello.
#[derive(Clone, Copy, PartialEq)]
enum Accident { None, CloseEvery(usize), StallEvery(usize), Limit(usize) }

#[derive(Clone)]
struct Mock {
    versions: Vec<u16>,
    suites: Vec<u16>,
    /// Pick by its own order instead of the client's.
    picky: bool,
    no: No,
    /// Handshake bytes per record.
    record: usize,
    dh: usize,
    compress: bool,
    renegotiation: bool,
    scsv: bool,
    alpn: Vec<&'static str>,
    /// Hang on hellos larger than this, or refuse them with an alert.
    max_hello: usize,
    refuses_big: bool,
    /// Fail with this alert whenever this suite is offered and nothing better is.
    trap: Option<(u16, u8)>,
    accident: Accident,
    /// Put ChaCha20 first unless the client starts with AES-GCM, as Go does.
    moody: bool,
    /// Say no more after the ServerHello.
    halfway: bool,
    certs: Vec<&'static [u8]>,
    seen: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    /// Plain text to exchange first: what to say, and then what to wait for and answer.
    preface: Option<Preface>,
}

impl Default for Mock {
    fn default() -> Self {
        Self { versions: vec![0x0303], suites: vec![0xC02B], picky: true, no: No::Alert, record: 16_000, dh: 2048, compress: false, renegotiation: true, scsv: true, alpn: vec![], max_hello: usize::MAX, refuses_big: false, trap: None, preface: None,
            accident: Accident::None, moody: false, halfway: false, certs: vec![LEAF, INTER], seen: Arc::default(), open: Arc::default() }
    }
}

struct Seen { version: u16, session: Vec<u8>, suites: Vec<u16>, compression: Vec<u8>, exts: Vec<(u16, Vec<u8>)> }

fn n16(b: &[u8]) -> usize { usize::from(b[0]) << 8 | usize::from(b[1]) }

fn read_hello(b: &[u8]) -> Seen {
    let (version, mut b) = (n16(&b[4..]) as u16, &b[38..]);
    let mut cut = |width: usize| {
        let n = b[..width].iter().fold(0, |n, x| n << 8 | usize::from(*x));
        let r = &b[width..width + n];
        b = &b[width + n..];
        r
    };
    let session = cut(1).to_vec();
    let suites = cut(2).chunks(2).map(|c| n16(c) as u16).collect();
    let compression = cut(1).to_vec();
    let mut exts = Vec::new();
    if !b.is_empty() {
        let mut e = &b[2..];
        while !e.is_empty() { let n = n16(&e[2..]); exts.push((n16(e) as u16, e[4..4 + n].to_vec())); e = &e[4 + n..]; }
    }
    Seen { version, session, suites, compression, exts }
}

fn msg(kind: u8, body: &[u8]) -> Vec<u8> { [&[kind][..], &(body.len() as u32).to_be_bytes()[1..], body].concat() }
fn sized(width: usize, body: &[u8]) -> Vec<u8> { [&(body.len() as u32).to_be_bytes()[4 - width..], body].concat() }

impl Mock {
    fn start(self) -> SocketAddr {
        tcp(move |mut s| {
            let (n, open) = (self.seen.fetch_add(1, Relaxed) + 1, self.open.fetch_add(1, Relaxed));
            match self.accident {
                Accident::CloseEvery(k) if n % k == 0 => {}
                Accident::StallEvery(k) if n % k == 0 => std::thread::sleep(Duration::from_secs(5)),
                Accident::Limit(k) if open >= k => {}
                _ => {
                    // Long enough for connections to overlap.
                    if matches!(self.accident, Accident::Limit(_)) { std::thread::sleep(Duration::from_millis(5)); }
                    let _ = self.serve(&mut s);
                }
            }
            drop(s);
            self.open.fetch_sub(1, Relaxed);
        })
    }

    fn refuse(&self, s: &mut TcpStream, alert: u8) -> std::io::Result<()> {
        match self.no {
            No::Alert => s.write_all(&[21, 3, 1, 0, 2, 2, alert]),
            No::SplitAlert => s.write_all(&[21, 3, 1, 0, 1, 2, 21, 3, 1, 0, 1, alert]),
            No::Close => Ok(()),
            No::Stall => { std::thread::sleep(Duration::from_secs(20)); Ok(()) }
        }
    }

    fn serve(&self, s: &mut TcpStream) -> std::io::Result<()> {
        if self.preface.is_some_and(|p| !p(s)) { return Ok(()); }
        let mut head = [0; 5];
        s.read_exact(&mut head)?;
        let mut b = vec![0; n16(&head[3..])];
        s.read_exact(&mut b)?;
        if b.len() > self.max_hello && self.refuses_big { return self.refuse(s, 40); }
        if b.len() > self.max_hello { std::thread::sleep(Duration::from_secs(20)); return Ok(()); }
        let h = read_hello(&b);
        let ext = |k: u16| h.exts.iter().find(|e| e.0 == k).map(|e| e.1.as_slice());
        let offered: Vec<u16> = match ext(43) { Some(v) => v[1..].chunks(2).map(|c| n16(c) as u16).collect(), None => (0x0300..=h.version).collect() };
        let Some(&version) = self.versions.iter().filter(|v| offered.contains(v)).max() else { return self.refuse(s, 70) };
        if self.scsv && h.suites.contains(&0x5600) && self.versions.iter().any(|v| *v > version) { return self.refuse(s, 86); }
        let (a, b) = if self.picky { (&self.suites, &h.suites) } else { (&h.suites, &self.suites) };
        let mine = |x: &&u16| b.contains(x) && ((**x >> 8 == 0x13) == (version == 0x0304));
        let Some(&(mut suite)) = a.iter().find(mine) else {
            if let Some((_, alert)) = self.trap.filter(|t| h.suites.contains(&t.0)) { return s.write_all(&[21, 3, 1, 0, 2, 2, alert]); }
            return self.refuse(s, 40);
        };
        if self.moody && h.suites.iter().find(|x| self.suites.contains(x)).is_some_and(|x| ![0xC02B, 0xC02C].contains(x)) && h.suites.contains(&0xCCA9) { suite = 0xCCA9; }

        let mut exts = Vec::new();
        let mut add = |k: u16, d: &[u8]| { exts.extend(k.to_be_bytes()); exts.extend(sized(2, d)); };
        if version == 0x0304 {
            add(43, &[3, 4]);
            // Answer in the group of the client's own key, or it hangs up at once.
            let p384 = ext(51).is_some_and(|k| k.get(2..4) == Some(&[0, 24]));
            add(51, &if p384 { [&[0, 24, 0, 97][..], &P384_POINT].concat() } else { [&[0, 29, 0, 32][..], &[9; 32]].concat() });
        }
        else if self.renegotiation && (ext(0xFF01).is_some() || h.suites.contains(&0x00FF)) { add(0xFF01, &[0]); }
        if let Some(p) = ext(16).and_then(|l| self.alpn.iter().find(|p| { let p = sized(1, p.as_bytes()); l.windows(p.len()).any(|w| w == p) })) { add(16, &sized(2, &sized(1, p.as_bytes()))); }
        let squeeze = u8::from(self.compress && h.compression.contains(&1));
        let mut hello = [&version.min(0x0303).to_be_bytes()[..], &[7; 32], &sized(1, &h.session), &suite.to_be_bytes(), &[squeeze]].concat();
        if !exts.is_empty() { hello.extend(sized(2, &exts)); }
        let mut out = msg(2, &hello);
        if version < 0x0304 && !self.halfway {
            if !self.certs.is_empty() { out.extend(msg(11, &sized(3, &self.certs.iter().flat_map(|c| sized(3, c)).collect::<Vec<u8>>()))); }
            if [0x0033, 0x0039, 0x009E, 0x009F].contains(&suite) { out.extend(msg(12, &[sized(2, &vec![0xE1; self.dh / 8]), sized(2, &[2]), sized(2, &[5; 9])].concat())); }
            if suite >> 8 == 0xC0 { out.extend(msg(12, &[3, 0, 23, 1, 4])); }
            out.extend(msg(14, &[]));
        }
        for part in out.chunks(self.record) { s.write_all(&[&[22, 3, 1][..], &sized(2, part)].concat())?; }
        // Wait for the client to hang up, so that nothing gets lost in a reset.
        while s.read(&mut head)? > 0 {}
        Ok(())
    }
}

/// Audit through the command line, always as example.com.
fn audit(addr: SocketAddr, more: &[&str]) -> Run {
    let target = addr.to_string();
    pincer(&[&["tls", &target, "--sni", "www.example.com"], more].concat())
}

/// `[(version, [suite, ...]), ...]` as reported.
fn table(r: &Run) -> Vec<(String, Vec<String>)> {
    let text = |v: &serde_json::Value| v["name"].as_str().unwrap().to_string();
    r.json["tls"][0]["protocols"].as_array().unwrap_or_else(|| panic!("no result: {}{}", r.out, r.err)).iter()
        .map(|p| (text(p), p["ciphers"].as_array().unwrap().iter().map(text).collect())).collect()
}
fn grade(r: &Run) -> &str { r.json["tls"][0]["grade"].as_str().unwrap_or("") }
fn has(r: &Run, title: &str) -> bool { titles(r).iter().any(|t| t == title) }
fn features(r: &Run) -> String {
    r.json["findings"].as_array().unwrap().iter().find(|f| f["title"] == "TLS features").and_then(|f| f["detail"].as_str()).unwrap_or("").into()
}

/// Suites from all over the table: common, rare, NULL, export, PSK and an unregistered one.
const MIX: [u16; 9] = [0xC014, 0x0035, 0x0005, 0x0003, 0x0002, 0x001A, 0x00AF, 0xC035, 0xFEFF];
const MIX_NAMES: [&str; 9] = [
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "TLS_RSA_WITH_NULL_SHA",
    "TLS_DH_anon_WITH_DES_CBC_SHA", "TLS_PSK_WITH_AES_256_CBC_SHA384", "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA",
];

#[test]
fn lists_exactly_what_an_old_server_accepts() {
    // One-byte records, and versions with a gap between them.
    let m = Mock { versions: vec![0x0300, 0x0302], suites: MIX.to_vec(), record: 1, scsv: false, renegotiation: false, compress: true, ..Default::default() };
    let r = audit(m.start(), &[]);
    let names: Vec<String> = MIX_NAMES.map(String::from).to_vec();
    assert_eq!(table(&r), [("SSLv3".to_string(), names.clone()), ("TLS 1.1".to_string(), names)], "{}", r.out);
    assert_eq!(grade(&r), "F");
    for t in ["SSLv3 is accepted", "Deprecated TLS versions are accepted", "TLS 1.2 is not supported", "Cipher suites without encryption are accepted",
        "Anonymous cipher suites are accepted", "Export-grade cipher suites are accepted", "RC4 is accepted", "Ciphers with 64-bit blocks are accepted",
        "TLS compression is enabled", "Secure renegotiation is not supported", "No protection against version downgrades"] {
        assert!(has(&r, t), "{t} missing in {:?}", titles(&r));
    }
    assert!(r.json["findings"].as_array().unwrap().iter().all(|f| f["severity"] == "info" || !f["fix"].as_str().unwrap_or("").is_empty()));
}

#[test]
fn a_good_server_is_only_missing_a_public_ca() {
    let m = Mock { versions: vec![0x0303, 0x0304], suites: vec![0x1302, 0x1301, 0xCCA9, 0xC02B, 0x009E], alpn: vec!["h2", "http/1.1"], ..Default::default() };
    let r = audit(m.start(), &[]);
    assert_eq!(table(&r), [
        ("TLS 1.2".into(), vec!["TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into(), "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(), "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256".into()]),
        ("TLS 1.3".into(), vec!["TLS_AES_256_GCM_SHA384".to_string(), "TLS_AES_128_GCM_SHA256".into()]),
    ]);
    assert_eq!((grade(&r), titles(&r)), ("T", vec!["Certificate is not publicly trusted".to_string(), "TLS features".into()]));
    assert!(r.out.contains("because of: Certificate is not publicly trusted"), "{}", r.out);
    let f = features(&r);
    assert!(f.contains("server decides") && f.contains("h2, http/1.1") && f.contains("Downgrade signal: respected"), "{f}");
    let c = &r.json["tls"][0]["cert"];
    assert_eq!((c["subject"].as_str(), c["names"].as_array().unwrap().len()), (Some("CN=example.com"), 4));
}

#[test]
fn names_are_checked_against_what_was_asked_for() {
    let a = Mock::default().start();
    assert!(!has(&audit(a, &[]), "Certificate is for another name"));
    let run = |sni: &str| pincer(&["tls", &a.to_string(), "--sni", sni]);
    assert!(has(&run("www.example.org"), "Certificate is for another name"));
    assert!(has(&run("a.b.example.com"), "Certificate is for another name"));
    // An address alone says nothing about the name clients use.
    let r = pincer(&["tls", &a.to_string()]);
    assert!(!has(&r, "Certificate is for another name") && has(&r, "Certificate does not list this address"));
    assert_eq!(pincer(&["tls", &a.to_string(), "--sni", "not a name"]).code, 1);
}

#[test]
fn a_lower_version_in_the_answer_is_not_support() {
    let m = Mock { versions: vec![0x0301], suites: vec![0x002F, 0xC013], ..Default::default() };
    assert_eq!(table(&audit(m.start(), &[])).iter().map(|p| p.0.as_str()).collect::<Vec<_>>(), ["TLS 1.0"]);
}

#[test]
fn servers_that_close_or_stall_still_get_a_full_list() {
    for no in [No::Close, No::Stall] {
        let m = Mock { versions: vec![0x0301, 0x0303], suites: MIX.to_vec(), no, ..Default::default() };
        let t = Instant::now();
        let r = audit(m.start(), &["--timeout", "700"]);
        let names = MIX_NAMES.map(String::from).to_vec();
        assert_eq!(table(&r), [("TLS 1.0".to_string(), names.clone()), ("TLS 1.2".to_string(), names)], "{}", r.out);
        assert!(t.elapsed() < Duration::from_secs(25), "{:?}", t.elapsed());
    }
}

#[test]
fn servers_that_hang_on_big_hellos_get_small_ones() {
    let names = ["TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"].map(String::from).to_vec();
    // Some say no although it is only the size or the extensions that they dislike.
    for refuses_big in [false, true] {
        let m = Mock { versions: vec![0x0301, 0x0302], suites: vec![0x0035, 0x002F, 0x0041, 0x000A], max_hello: 200, refuses_big, ..Default::default() };
        let r = audit(m.start(), &["--timeout", "700"]);
        assert_eq!(table(&r), [("TLS 1.0".to_string(), names.clone()), ("TLS 1.1".to_string(), names.clone())], "{}", r.out);
        assert!(has(&r, "Server fails on modern handshakes"));
    }
}

#[test]
fn one_suite_that_upsets_the_server_does_not_hide_others() {
    // 0x0033 makes this server fail as long as nothing it likes is on offer.
    let m = Mock { suites: vec![0xC02F, 0xC09E, 0x00BA], trap: Some((0x0033, 80)), picky: false, ..Default::default() };
    let mut names = table(&audit(m.start(), &[])).remove(0).1;
    names.sort();
    assert_eq!(names, ["TLS_DHE_RSA_WITH_AES_128_CCM", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256"]);
}

#[test]
fn accidents_hide_nothing() {
    let names = MIX_NAMES.map(String::from).to_vec();
    for accident in [Accident::CloseEvery(5), Accident::StallEvery(11), Accident::Limit(2)] {
        let m = Mock { versions: vec![0x0301, 0x0303], suites: MIX.to_vec(), accident, ..Default::default() };
        let r = audit(m.start(), &["--timeout", "400"]);
        assert_eq!(table(&r), [("TLS 1.0".to_string(), names.clone()), ("TLS 1.2".to_string(), names.clone())], "{}{}", r.out, r.err);
    }
}

#[test]
fn split_alerts_are_refusals() {
    let r = audit(Mock { no: No::SplitAlert, ..Default::default() }.start(), &[]);
    assert_eq!(table(&r).len(), 1, "{}", r.out);
    let r = audit(Mock { no: No::SplitAlert, versions: vec![], ..Default::default() }.start(), &[]);
    assert!(r.code == 1 && r.err.contains("refused every TLS handshake (protocol_version)"), "{}", r.err);
}

#[test]
fn silence_after_the_server_hello_does_not_take_forever() {
    let suites = vec![0xC02B, 0xC02C, 0xC023, 0xC024, 0xC009, 0xC00A, 0xC008, 0xC007, 0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF];
    let t = Instant::now();
    let r = audit(Mock { suites, halfway: true, ..Default::default() }.start(), &["--timeout", "1000"]);
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    assert_eq!(table(&r)[0].1.len(), 12, "{}", r.out);
    assert!(has(&r, "TLS audit is incomplete") && has(&r, "Certificate could not be read"));
}

#[test]
fn a_missing_certificate_is_not_a_good_one() {
    let r = audit(Mock { certs: vec![], ..Default::default() }.start(), &[]);
    assert_eq!((grade(&r), has(&r, "Certificate could not be read")), ("A", true), "{}", r.out);
    // Anonymous suites have none, which is reported as what it is.
    let r = audit(Mock { suites: vec![0xC018], certs: vec![], ..Default::default() }.start(), &[]);
    assert!(has(&r, "Anonymous cipher suites are accepted") && !has(&r, "Certificate could not be read"));
}

#[test]
fn servers_with_nothing_but_srp_are_seen() {
    let r = audit(Mock { suites: vec![], trap: Some((0xC01E, 115)), ..Default::default() }.start(), &[]);
    assert_eq!(table(&r), [("TLS 1.2".to_string(), vec!["TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA".to_string()])], "{}", r.err);
}

#[test]
fn small_dh_groups_are_measured() {
    for (dh, want, severity) in [(768, "F", Some("high")), (1024, "B", Some("medium")), (2048, "T", None)] {
        let r = audit(Mock { suites: vec![0x009E], dh, ..Default::default() }.start(), &[]);
        let f = r.json["findings"].as_array().unwrap().iter().find(|f| f["title"] == "Diffie-Hellman group is too small");
        assert_eq!((grade(&r), f.and_then(|f| f["severity"].as_str())), (want, severity), "{dh}: {}", r.out);
        assert!(r.out.contains(&format!("DH {dh}")));
    }
}

#[test]
fn client_order_is_told_apart() {
    let r = audit(Mock { suites: vec![0xC02B, 0xC02C, 0x0005], picky: false, ..Default::default() }.start(), &[]);
    assert!(features(&r).contains("client decides") && has(&r, "Clients may pick insecure suites"));
    let r = audit(Mock { suites: vec![0xCCA9, 0xC02B], picky: false, ..Default::default() }.start(), &[]);
    assert!(features(&r).contains("client decides"));
    // An order that depends on the client's favourite is still the server's.
    let r = audit(Mock { suites: vec![0xC02B, 0xC02C, 0xCCA9, 0x0005], moody: true, ..Default::default() }.start(), &[]);
    assert!(features(&r).contains("server decides") && !has(&r, "Clients may pick insecure suites"), "{}", r.out);
}

#[test]
fn starttls_for_each_protocol() {
    fn line(s: &mut TcpStream) -> String {
        let mut l = Vec::new();
        let mut b = [0];
        while !l.ends_with(b"\n") && s.read(&mut b).unwrap_or(0) == 1 { l.push(b[0]); }
        String::from_utf8_lossy(&l).into()
    }
    fn say(s: &mut TcpStream, t: &[u8]) -> bool { s.write_all(t).is_ok() }
    let protocols: [(&str, Preface); 7] = [
        ("smtp", |s| say(s, b"220-mx\r\n") && say(s, b"220 hi\r\n") && line(s).starts_with("EHLO ") && say(s, b"250-mx\r\n250-starttls\r\n250 HELP\r\n") && line(s) == "STARTTLS\r\n" && say(s, b"220 go\r\n")),
        ("imap", |s| say(s, b"* OK hi\r\n") && line(s).ends_with(" STARTTLS\r\n") && say(s, b"* note\r\np1 OK go\r\n")),
        ("pop3", |s| say(s, b"+OK hi\r\n") && line(s) == "STLS\r\n" && say(s, b"+OK go\r\n")),
        ("ftp", |s| say(s, b"220-Hello\r\n you\r\n220 hi\r\n") && line(s) == "AUTH TLS\r\n" && say(s, b"234 go\r\n")),
        ("postgres", |s| { let mut b = [0; 8]; s.read_exact(&mut b).is_ok() && b == [0, 0, 0, 8, 4, 0xD2, 0x16, 0x2F] && say(s, b"S") }),
        ("mysql", |s| {
            let p = [&b"\x0a8.0.1\0\x01\0\0\0ABCDEFGH\0"[..], &[0xff, 0xff, 33, 2, 0]].concat();
            let mut b = [0; 36];
            say(s, &[&[p.len() as u8, 0, 0, 0][..], &p].concat()) && s.read_exact(&mut b).is_ok() && b[..4] == [32, 0, 0, 1] && b[5] & 8 != 0
        }),
        ("ldap", |s| { let mut b = [0; 31]; s.read_exact(&mut b).is_ok() && b.ends_with(b"1.3.6.1.4.1.1466.20037") && say(s, b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00") }),
    ];
    for (name, preface) in protocols {
        let r = audit(Mock { preface: Some(preface), ..Default::default() }.start(), &["--starttls", name]);
        assert_eq!(table(&r), [("TLS 1.2".to_string(), vec!["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_string()])], "{name}: {}", r.err);
    }
    // Refusals are errors that say what happened.
    for (name, greeting, says) in [("smtp", &b"220 hi\r\n"[..], "does not offer TLS"), ("imap", b"* OK hi\r\n", "p1 BAD"), ("postgres", b"", "does not offer TLS"), ("ldap", b"", "not an LDAP server")] {
        let a = banner(greeting, |b| match b { [0, 0, 0, 8, ..] => b"N".to_vec(), [0x30, ..] => b"HTTP/1.1 400 Bad\r\n".to_vec(), [b'E', ..] => b"250 mx\r\n".to_vec(), _ => b"p1 BAD what\r\n".to_vec() });
        let r = audit(a, &["--starttls", name]);
        assert!(r.code == 1 && r.err.contains(says), "{name}: {}", r.err);
    }
}

#[test]
fn ports_without_tls_are_named() {
    let web = banner(b"", |_| b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()).to_string();
    let ssh = banner(b"SSH-2.0-OpenSSH_9.6\r\n", |_| vec![]).to_string();
    let mail = banner(b"220 mx ESMTP\r\n", |_| vec![]).to_string();
    for (target, says) in [(web.as_str(), "plain HTTP"), (&ssh, "SSH server"), (&mail, "--starttls smtp"), ("127.0.0.1:1", "refused"), ("ftp://x", "only https://")] {
        let r = pincer(&["tls", target, "--timeout", "1000"]);
        assert!(r.code == 1 && r.err.contains(says), "{target}: {}", r.err);
    }
    // One bad target does not spoil the others.
    let r = pincer(&["tls", "127.0.0.1:1", &Mock::default().start().to_string()]);
    assert_eq!((r.code, r.json["tls"].as_array().unwrap().len()), (0, 1), "{}", r.err);
}

#[test]
fn nonsense_is_survived() {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    // Starts like a handshake and goes on with random bytes, a different kind of mess each time.
    let a = tcp(move |mut s| {
        let n = count.fetch_add(1, Relaxed);
        let mut rng = fastrand::Rng::with_seed(n as u64);
        let mut b = vec![0; rng.usize(..5000)];
        rng.fill(&mut b);
        let head: &[u8] = match n % 4 { 0 => &[22, 3, 3], 1 => &[22, 3, 1, 0, 80, 2, 0, 0, 76, 3, 3], 2 => &[21, 3, 3, 0, 2], _ => &[22, 3, 3, 0, 4, 2, 255, 255, 255] };
        b.splice(..0, head.iter().copied());
        let _ = s.read(&mut [0; 4096]);
        let _ = s.write_all(&b);
    });
    let r = audit(a, &["--timeout", "500"]);
    assert!([0, 1].contains(&r.code), "{} {}", r.code, r.err);
    assert!(!r.err.contains("panicked") && hits.load(Relaxed) > 0);
    // Text from the server cannot control the terminal.
    let r = audit(Mock { alpn: vec!["h2\x1b[31m\x07"], ..Default::default() }.start(), &[]);
    assert!(!r.out.contains('\x1b') && !r.out.contains('\x07'));
}

#[test]
fn library_call_returns_audit_and_findings() {
    let a = Mock { versions: vec![0x0301], ..Default::default() }.start();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (audit, findings) = rt.block_on(pincer::tls::audit("www.example.com", a, None, pincer::tls::Starttls::for_port(a.port()), Duration::from_secs(2))).unwrap();
    assert_eq!((audit.grade.as_str(), audit.protocols.len(), audit.target), ("C", 1, format!("www.example.com:{}", a.port())));
    assert!(findings.iter().any(|f| f.title == "TLS 1.2 is not supported") && findings.iter().all(|f| f.category == "tls"));
    assert!(rt.block_on(pincer::tls::audit("x", "127.0.0.1:1".parse().unwrap(), None, None, Duration::from_secs(1))).is_err());
    // Callers may pass anything as the timeout.
    assert!(rt.block_on(pincer::tls::audit("x", a, None, None, Duration::MAX)).is_ok());
    let _ = rt.block_on(pincer::tls::audit("x", a, None, None, Duration::ZERO));
}

#[cfg(unix)]
#[test]
fn ctrl_c_keeps_what_was_found() {
    let quick = Mock::default().start().to_string();
    let stuck = Mock { no: No::Stall, versions: vec![], ..Default::default() }.start().to_string();
    let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("tls-stop-{}.json", std::process::id()));
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_pincer")).args(["tls", &quick, &stuck, "--timeout", "15000", "-o"]).arg(&file)
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let t = Instant::now();
    unsafe { libc::kill(child.id() as i32, libc::SIGINT); }
    assert!(child.wait().unwrap().success() && t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let _ = std::fs::remove_file(&file);
    assert_eq!((json["interrupted"].as_bool(), json["tls"].as_array().unwrap().len()), (Some(true), 1));
}

#[cfg(unix)]
#[test]
fn ctrl_c_ends_a_full_handshake_too() {
    // Only TLS 1.3, so the certificate takes a handshake that this server never finishes.
    let a = Mock { versions: vec![0x0304], suites: vec![0x1301], ..Default::default() }.start().to_string();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_pincer")).args(["tls", &a, "--timeout", "15000"])
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let t = Instant::now();
    unsafe { libc::kill(child.id() as i32, libc::SIGINT); }
    assert!(child.wait().unwrap().success() && t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
}

/// Start `openssl s_server`, or return nothing where it is not installed.
fn openssl(args: &[&str]) -> Option<(std::process::Child, String)> {
    use std::process::{Command, Stdio};
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let (key, cert) = (dir.join(format!("k{}.pem", std::process::id())), dir.join(format!("c{}.pem", std::process::id())));
    static MADE: std::sync::Once = std::sync::Once::new();
    MADE.call_once(|| {
        let _ = Command::new("openssl").args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "300", "-keyout"])
            .arg(&key).arg("-out").arg(&cert).stderr(Stdio::null()).status();
    });
    if !cert.exists() { return None; }
    let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
    let child = Command::new("openssl").args(["s_server", "-quiet", "-accept", &format!("127.0.0.1:{port}"), "-key"]).arg(&key).arg("-cert").arg(&cert).args(args)
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok()?;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() { return Some((child, format!("localhost:{port}"))); }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

#[test]
fn agrees_with_openssl() {
    /// Server options, the versions with their number of suites, and the grade.
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, usize)], &'a str);
    let cases: [Case; 3] = [
        (&["-cipher", "ECDHE+AESGCM:ECDHE+CHACHA20", "-no_tls1", "-no_tls1_1", "-serverpref"], &[("TLS 1.2", 3), ("TLS 1.3", 3)], "T"),
        // Certificates are encrypted in TLS 1.3, so this one takes a full handshake.
        (&["-tls1_3", "-alpn", "h2,http/1.1"], &[("TLS 1.3", 3)], "T"),
        (&["-tls1_2", "-cipher", "AES128-SHA:AES256-SHA:@SECLEVEL=0"], &[("TLS 1.2", 2)], "B"),
    ];
    for (args, want, letter) in cases {
        let Some((mut child, target)) = openssl(args) else { return };
        let r = pincer(&["tls", &target]);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(table(&r).iter().map(|p| (p.0.as_str(), p.1.len())).collect::<Vec<_>>(), want, "{}{}", r.out, r.err);
        assert_eq!(grade(&r), letter, "{}", r.out);
        assert!(has(&r, "Certificate is self-signed") && !has(&r, "Certificate is for another name"));
        assert_eq!(r.json["tls"][0]["cert"]["subject"], "CN=localhost");
        if args.contains(&"-alpn") { assert!(features(&r).contains("h2, http/1.1")); }
    }
}

//! Deep enumeration against mock servers written from the protocol
//! specifications, and against real daemons where they are installed.
mod lab;
use lab::*;
use pincer::deep::{self, Ctx};
use pincer::report::{Finding, Service, Severity};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_rustls::rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject}};

// ---- helpers ----

struct Seen { svc: Service, findings: Vec<Finding> }
impl Seen {
    fn get(&self, k: &str) -> &str { self.svc.get(k).unwrap_or("") }
    fn has(&self, s: Severity, title: &str) -> bool { self.findings.iter().any(|f| f.severity == s && f.title.contains(title)) }
}

fn cx(ms: u64) -> Ctx {
    let http = pincer::net::client(pincer::net::ClientOpts { timeout: Duration::from_millis(ms * 3), ..Default::default() }).unwrap();
    Ctx { http, wait: Duration::from_millis(ms) }
}
fn runtime() -> tokio::runtime::Runtime { tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap() }

fn look(name: &str, addr: SocketAddr) -> Seen { look_as(Service { name: name.into(), ..Default::default() }, addr) }
fn look_as(mut svc: Service, addr: SocketAddr) -> Seen {
    let findings = runtime().block_on(deep::probe(addr, None, &mut svc, &cx(700)));
    Seen { svc, findings }
}
fn look_udp(name: &str, addr: SocketAddr) -> Seen {
    let mut svc = Service { name: name.into(), proto: "udp".into(), ..Default::default() };
    let findings = runtime().block_on(deep::probe_udp(addr, &mut svc, &cx(700)));
    Seen { svc, findings }
}

fn need(s: &mut impl Read, n: usize) -> Option<Vec<u8>> {
    if n > 1 << 20 { return None; }
    let mut b = vec![0; n];
    s.read_exact(&mut b).ok()?;
    Some(b)
}
fn line(s: &mut impl Read) -> Option<String> {
    let mut l = Vec::new();
    while l.last() != Some(&b'\n') && l.len() < 4096 { l.extend(need(s, 1)?); }
    Some(String::from_utf8_lossy(&l).trim_end().to_string())
}
fn le(b: &[u8], at: usize) -> usize { u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize }
fn wide(s: &str) -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() }
fn serve(f: impl Fn(&mut TcpStream) -> Option<()> + Send + Sync + 'static) -> SocketAddr { tcp(move |mut s| { f(&mut s); }) }
fn at(url: String) -> SocketAddr { url.trim_start_matches("http://").parse().unwrap() }

/// Answers each line whose first words match, as text protocols do.
fn talk(hello: &'static str, replies: &'static [(&'static str, &'static str)]) -> SocketAddr {
    serve(move |s| {
        s.write_all(hello.as_bytes()).ok()?;
        loop {
            let l = line(s)?;
            let r = replies.iter().find(|(k, _)| l.starts_with(k)).map_or("500 what?\r\n", |(_, r)| r);
            s.write_all(r.as_bytes()).ok()?;
        }
    })
}

/// A key made for these tests and used nowhere else.
const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgOO+dsA5a40cpEnGw
i0WXlKJSi8mGUbU+n68OnGcsbUqhRANCAAR+5KvZLDiJYFi9OaHIOB8GFC6xHfUs
tD981sFdJkSNf47g/I3D3kzAEFuULTvpklIFsdrN2K79325rjBjcgSpo
-----END PRIVATE KEY-----";
const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBiTCCAS+gAwIBAgIULeTdTjidbpMjjGsD9oowZsr/cWIwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQc3FsMDEuY29ycC5sb2NhbDAgFw0yNjEyMjQxMTA3NTRaGA8y
MTI2MTEzMDExMDc1NFowGzEZMBcGA1UEAwwQc3FsMDEuY29ycC5sb2NhbDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABH7kq9ksOIlgWL05ocg4HwYULrEd9Sy0P3zW
wV0mRI1/juD8jcPeTMAQW5QtO+mSUgWx2s3Yrv3fbmuMGNyBKmijTzBNMB0GA1Ud
DgQWBBQnbUvuP9PzBd83y95wUdUJ8A4OrjAPBgNVHRMBAf8EBTADAQH/MBsGA1Ud
EQQUMBKCEHNxbDAxLmNvcnAubG9jYWwwCgYIKoZIzj0EAwIDSAAwRQIhAOKNW909
5s07DBvQwXocqnB4uAQ6vP3svxF/khIerX3VAiBm3Ya8oK2UH/9fl2VqjmYwc4/a
RBCmwh+pAOc8AlEYSQ==
-----END CERTIFICATE-----";

#[allow(deprecated)] // the ring provider, as in pincer itself
fn tls_server() -> ServerConnection {
    let c = ServerConfig::builder_with_provider(Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap()], PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap()).unwrap();
    ServerConnection::new(Arc::new(c)).unwrap()
}
fn tls<S: Read + Write>(s: S) -> StreamOwned<ServerConnection, S> { StreamOwned::new(tls_server(), s) }

/// NTLM type 2 message of SQL01 in corp.local, Windows Server 2019.
fn ntlm() -> Vec<u8> {
    let target = wide("CORP");
    let mut info = Vec::new();
    for (id, v) in [(2u16, "CORP"), (1, "SQL01"), (4, "corp.local"), (3, "sql01.corp.local")] {
        let v = wide(v);
        info.extend(id.to_le_bytes());
        info.extend((v.len() as u16).to_le_bytes());
        info.extend(v);
    }
    info.extend([0; 4]);
    let field = |n: usize, at: usize| [(n as u16).to_le_bytes(), (n as u16).to_le_bytes(), (at as u16).to_le_bytes(), [0, 0]].concat();
    let mut m = b"NTLMSSP\0\x02\0\0\0".to_vec();
    m.extend(field(target.len(), 56));
    m.extend(0xa289_8205u32.to_le_bytes());
    m.extend([1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
    m.extend(field(info.len(), 56 + target.len()));
    m.extend([10, 0, 0x63, 0x45, 0, 0, 0, 15]);
    m.extend(target);
    m.extend(info);
    m
}
fn is_windows_host(s: &Seen) {
    assert_eq!((s.get("hostname"), s.get("domain"), s.get("dns_hostname"), s.get("dns_domain")), ("SQL01", "CORP", "sql01.corp.local", "corp.local"));
    assert!(s.get("os").contains("Server 2019"), "{}", s.get("os"));
}
fn b64(d: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in d.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 { s.push(if i <= c.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' }); }
    }
    s
}
/// DER element, long form when needed.
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let head = if n < 128 { vec![tag, n as u8] } else { vec![tag, 0x82, (n >> 8) as u8, n as u8] };
    [head, body.to_vec()].concat()
}

// ---- mock servers ----

/// Hardened SMB server: 2.1 to 3.1.1, signing required. `open` decides whether
/// a null session gets in. Its share list needs two DCE/RPC fragments.
fn smb(open: bool) -> SocketAddr {
    serve(move |s| {
        let mut rest = Vec::new();
        loop {
            let h = need(s, 4)?;
            let m = need(s, usize::from(h[2]) << 8 | usize::from(h[3]))?;
            if !m.starts_with(b"\xfeSMB") { return None; }
            let (cmd, b) = (m[12], &m[64..]);
            let mut status = 0u32;
            let mut out = Vec::new();
            match cmd {
                0 => {
                    let dialects: Vec<u16> = (0..usize::from(b[2])).map(|i| u16::from_le_bytes([b[36 + 2 * i], b[37 + 2 * i]])).collect();
                    match dialects.iter().filter(|d| [0x210, 0x302, 0x311].contains(*d)).max() {
                        None => status = 0xc000_00bb,
                        Some(&d) => {
                            let v3 = d == 0x311;
                            out = [&[65, 0, 3, 0][..], &d.to_le_bytes(), &[u8::from(v3), 0]].concat();
                            out.extend([9; 16]);
                            out.extend([if d == 0x302 { 0x40 } else { 0 }, 0, 0, 0]);
                            out.extend([0, 0, 1, 0].repeat(3));
                            out.extend(133_500_000_000_000_000u64.to_le_bytes());
                            out.extend(133_400_000_000_000_000u64.to_le_bytes());
                            out.extend([128, 0, 10, 0, if v3 { 144 } else { 0 }, 0, 0, 0]);
                            out.extend([0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10, 0, 0, 0, 0, 0, 0]);
                            if v3 { out.extend([2, 0, 4, 0, 0, 0, 0, 0, 1, 0, 2, 0]); }
                        }
                    }
                }
                1 => {
                    let first = b.windows(9).any(|w| w == b"NTLMSSP\0\x01");
                    let token = if first { ntlm() } else { vec![] };
                    status = if first { 0xc000_0016 } else if open { 0 } else { 0xc000_0022 };
                    out = [&[9, 0, 2, 0, 72, 0][..], &(token.len() as u16).to_le_bytes(), &token].concat();
                }
                3 => {
                    let path = String::from_utf16_lossy(&b[8..].as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>());
                    let rights = if path.ends_with("IPC$") { 0x1f01ffu32 } else if path.ends_with("public") { 0x1200a9 } else { status = 0xc000_0022; 0 };
                    out = [&[16, 0, 1, 0][..], &[0; 8], &rights.to_le_bytes()].concat();
                }
                5 => { out = vec![0; 88]; out[0] = 89; out[64] = 7; }
                11 => {
                    assert_eq!(b[8], 7, "file id is echoed");
                    let rpc = &b[56..];
                    let reply = if rpc[2] == 11 { let mut r = vec![5, 0, 12, 3, 0x10, 0, 0, 0, 24, 0, 0, 0, 1, 0, 0, 0]; r.resize(24, 0); r } else {
                        let mut d: Vec<u8> = [1u32, 1, 9, 3, 9, 3].iter().flat_map(|v| v.to_le_bytes()).collect();
                        for (kind, note) in [(0u32, 5u32), (0, 5), (0x8000_0003, 0)] { d.extend([5u32, kind, note].iter().flat_map(|v| v.to_le_bytes())); }
                        for t in ["public\0", "Everybody\0", "private\0", "\0", "IPC$\0"] {
                            let n = t.len() as u32;
                            d.extend([n, 0, n].iter().flat_map(|v| v.to_le_bytes()));
                            d.extend(wide(t));
                            d.resize(d.len().next_multiple_of(4), 0);
                        }
                        d.extend([3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                        let frag = |flags: u8, d: &[u8]| {
                            let mut f = vec![5, 0, 2, flags, 0x10, 0, 0, 0];
                            f.extend((d.len() as u16 + 24).to_le_bytes());
                            f.extend([0, 0, 1, 0, 0, 0]);
                            f.extend([0; 8]);
                            f.extend(d);
                            f
                        };
                        rest = frag(2, &d[70..]);
                        frag(1, &d[..70])
                    };
                    out = vec![0; 48];
                    out[0] = 49;
                    out[32] = 112;
                    out[36..40].copy_from_slice(&(reply.len() as u32).to_le_bytes());
                    out.extend(reply);
                }
                8 => { out = [&[17, 0, 80, 0][..], &(rest.len() as u32).to_le_bytes(), &[0; 8], &rest].concat(); }
                _ => return None,
            }
            let mut r = m[..64].to_vec();
            r[8..12].copy_from_slice(&status.to_le_bytes());
            r[16] = 1;
            r[36] = 5;
            r[40] = 77;
            r.extend(out);
            s.write_all(&[&(r.len() as u32).to_be_bytes()[..], &r].concat()).ok()?;
        }
    })
}

/// Domain controller style LDAP: rootDSE for all, data only after a login.
fn active_directory() -> SocketAddr {
    let attr = |k: &str, v: &[&str]| der(0x30, &[der(4, k.as_bytes()), der(0x31, &v.iter().flat_map(|v| der(4, v.as_bytes())).collect::<Vec<_>>())].concat());
    let root = [
        attr("defaultNamingContext", &["DC=corp,DC=local"]), attr("namingContexts", &["DC=corp,DC=local", "CN=Configuration,DC=corp,DC=local"]),
        attr("rootDomainNamingContext", &["DC=corp,DC=local"]), attr("dnsHostName", &["sql01.corp.local"]), attr("domainFunctionality", &["7"]),
        attr("supportedSASLMechanisms", &["GSSAPI", "GSS-SPNEGO"]), attr("supportedCapabilities", &["1.2.840.113556.1.4.800"]), attr("isGlobalCatalogReady", &["TRUE"]),
    ].concat();
    serve(move |s| loop {
        let h = need(s, 2)?;
        let n = if h[1] < 128 { h[1].into() } else { need(s, usize::from(h[1] & 0x7f))?.iter().fold(0, |a, b| a << 8 | usize::from(*b)) };
        let m = need(s, n)?;
        let msg = |op: Vec<u8>| der(0x30, &[&m[..3], &op[..]].concat());
        let done = |code: u8, tag: u8| der(tag, &[10, 1, code, 4, 0, 4, 0]);
        let out = match (m[3], m[2]) {
            (0x63, 1) => [msg(der(0x64, &[der(4, b""), der(0x30, &root)].concat())), msg(done(0, 0x65))].concat(),
            (0x63, _) => msg(done(1, 0x65)),
            (0x60, _) => msg(der(0x61, &[vec![10, 1, 14, 4, 0, 4, 0], der(0x87, &ntlm())].concat())),
            _ => return None,
        };
        s.write_all(&out).ok()?;
    })
}

fn rdp_reply(kind: u8, value: u8) -> Vec<u8> { vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, kind, 0, 8, 0, value, 0, 0, 0] }
fn rdp(nla_only: bool) -> SocketAddr {
    tcp(move |mut s| {
        let mut go = || {
            let h = need(&mut s, 4)?;
            let b = need(&mut s, usize::from(h[3]) - 4)?;
            let want = b[b.len() - 4];
            let pick = if want & 2 != 0 { rdp_reply(2, 2) } else if nla_only { rdp_reply(3, 5) } else { rdp_reply(2, want & 1) };
            s.write_all(&pick).ok()?;
            if want & 2 == 0 { return None; }
            let mut t = tls(&mut s);
            let h = need(&mut t, 2)?;
            assert!(need(&mut t, h[1].into())?.windows(8).any(|w| w == b"NTLMSSP\0"));
            let token = der(0xa1, &der(0x30, &der(0x30, &der(0xa0, &der(4, &ntlm())))));
            t.write_all(&der(0x30, &[vec![0xa0, 3, 2, 1, 6], token].concat())).ok()?;
            t.flush().ok()
        };
        let _: Option<()> = go();
    })
}

fn tds(kind: u8, body: &[u8]) -> Vec<u8> { [&[kind, 1][..], &(body.len() as u16 + 8).to_be_bytes(), &[0, 0, 1, 0], body].concat() }
fn tds_read(s: &mut impl Read) -> Option<(u8, Vec<u8>)> { let h = need(s, 8)?; Some((h[0], need(s, usize::from(u16::from_be_bytes([h[2], h[3]])) - 8)?)) }

/// SQL Server 2019. With `force` the login only works inside TLS, whose
/// handshake travels in prelogin packets.
fn mssql(force: bool) -> SocketAddr {
    fn login(b: &[u8]) -> Vec<u8> {
        assert_eq!(le(b, 0), b.len());
        assert!(b.windows(8).any(|w| w == b"NTLMSSP\0"));
        let token = ntlm();
        tds(4, &[&[0xed][..], &(token.len() as u16).to_le_bytes(), &token].concat())
    }
    struct Wrapped<'a> { s: &'a mut TcpStream, buf: Vec<u8>, plain: bool }
    impl Read for Wrapped<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.plain { return self.s.read(out); }
            if self.buf.is_empty() { self.buf = tds_read(self.s).ok_or(std::io::ErrorKind::UnexpectedEof)?.1; }
            let n = out.len().min(self.buf.len());
            out[..n].copy_from_slice(&self.buf[..n]);
            self.buf.drain(..n);
            Ok(n)
        }
    }
    impl Write for Wrapped<'_> {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if self.plain { self.s.write(b) } else { self.s.write_all(&tds(0x12, b)).map(|_| b.len()) }
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    serve(move |s| {
        let (kind, b) = tds_read(s)?;
        if kind == 0x10 { return s.write_all(&login(&b)).ok(); } // nmap skips the prelogin
        let theirs = b[usize::from(b[7])];
        let ours = if force { 3 } else if theirs == 2 { 2 } else { 0 };
        s.write_all(&tds(4, &[0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 15, 0, 0x07, 0xd0, 0, 0, ours])).ok()?;
        if !force {
            let (0x10, b) = tds_read(s)? else { return None };
            return s.write_all(&login(&b)).ok();
        }
        if theirs == 2 { return None; }
        let mut c = tls_server();
        let mut w = Wrapped { s, buf: vec![], plain: false };
        while c.is_handshaking() { c.complete_io(&mut w).ok()?; }
        w.plain = true;
        let mut t = StreamOwned::new(c, w);
        let (0x10, b) = tds_read(&mut t)? else { return None };
        t.write_all(&login(&b)).ok()?;
        t.flush().ok()
    })
}

/// BSON document from ready-made elements.
fn doc(parts: &[Vec<u8>]) -> Vec<u8> { let b = parts.concat(); [&(b.len() as u32 + 5).to_le_bytes()[..], &b, &[0]].concat() }
fn text(k: &str, v: &str) -> Vec<u8> { [b"\x02", k.as_bytes(), b"\0", &(v.len() as u32 + 1).to_le_bytes(), v.as_bytes(), b"\0"].concat() }
fn num(k: &str, v: f64) -> Vec<u8> { [b"\x01", k.as_bytes(), b"\0", &v.to_le_bytes()[..]].concat() }
fn nest(kind: u8, k: &str, d: Vec<u8>) -> Vec<u8> { [&[kind][..], k.as_bytes(), b"\0", &d].concat() }

/// `old` speaks only OP_QUERY, as MongoDB before 3.6 did.
fn mongodb(open: bool, old: bool) -> SocketAddr {
    serve(move |s| loop {
        let h = need(s, 16)?;
        let b = need(s, le(&h, 0) - 16)?;
        let op = le(&h, 12);
        if old && op == 2013 { return None; }
        let has = |w: &str| b.windows(w.len()).any(|x| x == w.as_bytes());
        let d = if has("isMaster") {
            doc(&[text("setName", "rs0"), nest(4, "hosts", doc(&[text("0", "db1:27017"), text("1", "db2:27017")])), num("maxWireVersion", if old { 5.0 } else { 17.0 }), num("ok", 1.0)])
        } else if has("buildInfo") {
            doc(&[text("version", if old { "3.4.24" } else { "6.0.5" }), num("ok", 1.0)])
        } else if open {
            let db = |i: &str, n: &str| nest(3, i, doc(&[text("name", n), num("sizeOnDisk", 9.0)]));
            doc(&[nest(4, "databases", doc(&[db("0", "admin"), db("1", "customers")])), num("ok", 1.0)])
        } else {
            doc(&[num("ok", 0.0), text("errmsg", "command listDatabases requires authentication"), num("code", 13.0)])
        };
        let body = if op == 2013 { [vec![0; 5], d].concat() } else { [vec![0; 16], vec![1, 0, 0, 0], d].concat() };
        let r = [&(body.len() as u32 + 16).to_le_bytes()[..], &[1, 0, 0, 0], &h[4..8], &(if op == 2013 { 2013u32 } else { 1 }).to_le_bytes(), &body].concat();
        s.write_all(&r).ok()?;
    })
}

fn redis(reply: &'static str) -> SocketAddr { serve(move |s| loop { line(s)?; s.write_all(reply.as_bytes()).ok()?; }) }
const REDIS_INFO: &str = "$138\r\n# Server\r\nredis_version:7.0.5\r\nredis_mode:standalone\r\nos:Linux 5.15.0 x86_64\r\n# Replication\r\nrole:master\r\n# Keyspace\r\ndb0:keys=12,expires=0,avg_ttl=0\r\n\r\n";

fn memcached() -> SocketAddr { talk("", &[("stats", "STAT pid 1\r\nSTAT uptime 77\r\nSTAT version 1.6.18\r\nSTAT curr_items 42\r\nSTAT bytes 4096\r\nEND\r\n")]) }

fn mysql(tls: bool) -> SocketAddr {
    serve(move |s| {
        let mut b = b"\x0a5.5.5-10.6.12-MariaDB-0ubuntu0\0\x08\0\0\0abcdefgh\0".to_vec();
        b.extend([0xff, if tls { 0xff } else { 0xf7 }, 0x2d, 2, 0, 0xff, 0x81, 0x15]);
        b.extend([0; 10]);
        b.extend(b"abcdefghijkl\0mysql_native_password\0");
        s.write_all(&[&[b.len() as u8, 0, 0, 0], &b[..]].concat()).ok()?;
        need(s, 1).map(drop)
    })
}

fn mqtt(code: u8) -> SocketAddr {
    serve(move |s| {
        let h = need(s, 2)?;
        assert_eq!(h[0], 0x10);
        assert_eq!(&need(s, h[1].into())?[..7], b"\0\x04MQTT\x04");
        s.write_all(&[0x20, 2, 0, code]).ok()?;
        let h = need(s, 2)?;
        need(s, h[1].into())?;
        let (topic, value) = (b"$SYS/broker/version", b"mosquitto version 2.0.18");
        s.write_all(&[&[0x90, 3, 0, 1, 0, 0x31, (2 + topic.len() + value.len()) as u8, 0, topic.len() as u8][..], topic, value].concat()).ok()?;
        need(s, 2).map(drop)
    })
}

fn vnc(version: &'static str, types: &'static [u8], sub: &'static [u32]) -> SocketAddr {
    serve(move |s| {
        s.write_all(format!("RFB {version}\n").as_bytes()).ok()?;
        let theirs = need(s, 12)?;
        if &theirs == b"RFB 003.003\n" { return s.write_all(&[0, 0, 0, types[0]]).ok(); }
        s.write_all(&[&[types.len() as u8], types].concat()).ok()?;
        if need(s, 1)? != [19] { return None; }
        s.write_all(&[0, 2]).ok()?;
        need(s, 2)?;
        s.write_all(&[&[0, sub.len() as u8][..], &sub.iter().flat_map(|t| t.to_be_bytes()).collect::<Vec<_>>()].concat()).ok()?;
        need(s, 4).map(drop)
    })
}

fn x11(open: bool) -> SocketAddr {
    serve(move |s| {
        assert_eq!(need(s, 12)?[..4], [b'l', 0, 11, 0]);
        if !open { return s.write_all(b"\0\x15\x0b\0\0\0\x06\0No protocol specified\0\0\0").ok(); }
        let vendor = b"The X.Org Foundation";
        let mut b = 12_101_004u32.to_le_bytes().to_vec();
        b.extend([0; 12]);
        b.extend([vendor.len() as u8, 0]);
        b.extend([0; 14]);
        b.extend(vendor);
        s.write_all(&[&[1, 0, 11, 0, 0, 0, (b.len() / 4) as u8, 0], &b[..]].concat()).ok()
    })
}

fn amqp() -> SocketAddr {
    let long = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
    let mut t = Vec::new();
    for (k, v) in [("cluster_name", "rabbit@mq01"), ("platform", "Erlang/OTP 25"), ("product", "RabbitMQ"), ("version", "3.12.1")] {
        t.extend([&[k.len() as u8], k.as_bytes(), b"S"].concat());
        t.extend(long(v.as_bytes()));
    }
    let b = [vec![0, 10, 0, 10, 0, 9], long(&t), long(b"AMQPLAIN PLAIN"), long(b"en_US")].concat();
    let frame = [vec![1, 0, 0], long(&b), vec![0xce]].concat();
    serve(move |s| { assert_eq!(need(s, 8)?, b"AMQP\0\0\x09\x01"); s.write_all(&frame).ok()?; need(s, 1).map(drop) })
}

fn zookeeper() -> SocketAddr {
    serve(|s| { let cmd = need(s, 4)?; s.write_all(match &cmd[..] {
        b"srvr" => b"Zookeeper version: 3.4.13-2d71af4dbe22557fda74f9a9b4309b15a7487f03, built on 06/29/2018 04:05 GMT\nLatency min/avg/max: 0/0/0\nMode: standalone\nNode count: 4\n",
        b"envi" => b"Environment:\nzookeeper.version=3.4.13\nhost.name=zk01.corp.local\njava.version=1.8.0_212\nos.name=Linux\nos.version=5.4.0\n",
        _ => return None,
    }).ok() })
}

fn ftp(anonymous: bool) -> SocketAddr {
    serve(move |s| {
        let data = TcpListener::bind("127.0.0.1:0").ok()?;
        s.write_all(b"220-Welcome\r\n220 (vsFTPd 3.0.5)\r\n").ok()?;
        loop {
            let l = line(s)?;
            let r = match l.split(' ').next()? {
                "FEAT" => "211-Features:\r\n EPSV\r\n PASV\r\n UTF8\r\n211 End\r\n".into(),
                "AUTH" => "530 Please login with USER and PASS.\r\n".into(),
                "USER" => if anonymous { "331 Please specify the password.\r\n" } else { "530 This FTP server does not allow anonymous logins.\r\n" }.into(),
                "PASS" => "230 Login successful.\r\n".into(),
                "SYST" => "215 UNIX Type: L8\r\n".into(),
                "EPSV" => "500 Unknown\r\n".into(),
                // A foreign address, which must be ignored.
                "PASV" => { let p = data.local_addr().ok()?.port(); format!("227 Entering Passive Mode (10,9,8,7,{},{}).\r\n", p >> 8, p & 255) }
                "LIST" => {
                    s.write_all(b"150 Here comes the directory listing.\r\n").ok()?;
                    data.accept().ok()?.0.write_all(b"drwxrwxrwx    2 0        0            4096 Mar 01 10:00 incoming\r\n-rw-r--r--    1 0        0              22 Mar 01 10:00 read me.txt\r\n").ok()?;
                    "226 Directory send OK.\r\n".into()
                }
                "QUIT" => "221 Goodbye.\r\n".into(),
                _ => "500 Unknown command.\r\n".to_string(),
            };
            s.write_all(r.as_bytes()).ok()?;
        }
    })
}

/// Exchange-like: STARTTLS, and AUTH NTLM that names the host.
fn smtp() -> SocketAddr {
    fn session<S: Read + Write>(s: &mut S, secure: bool) -> Option<()> {
        loop {
            let l = line(s)?;
            let r = match l.as_str() {
                l if l.starts_with("EHLO ") && secure => "250-mail\r\n250-SIZE 37748736\r\n250 AUTH NTLM LOGIN\r\n".to_string(),
                l if l.starts_with("EHLO ") => "250-mail\r\n250-SIZE 37748736\r\n250-STARTTLS\r\n250 AUTH LOGIN\r\n".into(),
                "STARTTLS" => { s.write_all(b"220 ready\r\n").ok()?; return Some(()); }
                "AUTH NTLM" => "334 NTLM supported\r\n".into(),
                l if l.starts_with("TlRMTVNTUAAB") => format!("334 {}\r\n", b64(&ntlm())),
                "*" => "501 cancelled\r\n".into(),
                "QUIT" => { s.write_all(b"221 bye\r\n").ok()?; return None; }
                _ => "500 what\r\n".into(),
            };
            s.write_all(r.as_bytes()).ok()?;
            s.flush().ok()?;
        }
    }
    serve(|s| { s.write_all(b"220 mail.corp.local Microsoft ESMTP\r\n").ok()?; session(s, false)?; session(&mut tls(s), true) })
}

fn imap() -> SocketAddr {
    serve(|s| {
        s.write_all(b"* OK Dovecot ready.\r\n").ok()?;
        loop {
            let l = line(s)?;
            let (tag, cmd) = l.split_once(' ')?;
            let info = if cmd == "CAPABILITY" { "* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN" } else { "* BYE" };
            s.write_all(format!("{info}\r\n{tag} OK done\r\n").as_bytes()).ok()?;
        }
    })
}
fn pop3() -> SocketAddr { talk("+OK Dovecot ready <1.2@mail>\r\n", &[("CAPA", "+OK\r\nTOP\r\nUIDL\r\nSTLS\r\nUSER\r\nSASL PLAIN\r\n.\r\n"), ("QUIT", "+OK\r\n")]) }

/// Port mapper, mount daemon and NFS 3-4 behind one port. Replies come in two
/// record fragments, which RFC 5531 allows.
fn rpc(exports: &'static [(&'static str, &'static [&'static str])]) -> SocketAddr {
    let words = |w: &[u32]| w.iter().flat_map(|v| v.to_be_bytes()).collect::<Vec<_>>();
    let xdr = move |s: &str| { let mut v = words(&[1, s.len() as u32]); v.extend(s.as_bytes()); v.resize(v.len().next_multiple_of(4), 0); v };
    serve(move |s| loop {
        let h = need(s, 4)?;
        assert_eq!(h, [0x80, 0, 0, 40]);
        let m = need(s, 40)?;
        let field = |i: usize| u32::from_be_bytes(m[i * 4..i * 4 + 4].try_into().unwrap());
        let me = s.local_addr().ok()?.port().into();
        let body = match (field(3), field(4), field(5)) {
            (100_000, 2, 4) => words(&[0, 1, 100_000, 2, 6, 111, 1, 100_003, 3, 6, 2049, 1, 100_003, 4, 6, 2049, 1, 100_005, 3, 17, 9, 1, 100_005, 3, 6, me, 0]),
            (100_005, 3, 5) => {
                let mut b = words(&[0]);
                for (dir, clients) in exports { b.extend(xdr(dir)); for c in *clients { b.extend(xdr(c)); } b.extend([0; 4]); }
                b.extend([0; 4]);
                b
            }
            (100_003, 99, 0) => words(&[2, 3, 4]),
            _ => words(&[1]),
        };
        let r = [&m[..4], &words(&[1, 0, 0, 0]), &body].concat();
        let (a, b) = r.split_at(10);
        s.write_all(&[&[0, 0, 0, 10][..], a, &(0x8000_0000 | b.len() as u32).to_be_bytes(), b].concat()).ok()?;
    })
}

fn json(status: u16, body: &str) -> Resp { resp(status, body).with("Content-Type", "application/json") }

/// Management APIs, told apart by the first path they are asked for.
fn api(routes: &'static [(&'static str, &'static str)]) -> SocketAddr {
    at(http(move |r| {
        let p = r.path.split('?').next().unwrap_or("");
        routes.iter().find(|(k, _)| *k == p).map_or_else(|| json(404, r#"{"message":"page not found"}"#), |(_, b)| json(200, b))
    }))
}
const ELASTIC: &[(&str, &str)] = &[
    ("/", r#"{"name":"es01","cluster_name":"logs","version":{"number":"7.10.2"},"tagline":"You Know, for Search"}"#),
    ("/_cat/indices", r#"[{"index":".kibana"},{"index":"customers"},{"index":"orders"}]"#),
];
const COUCH: &[(&str, &str)] = &[
    ("/", r#"{"couchdb":"Welcome","version":"2.3.1","vendor":{"name":"The Apache Software Foundation"}}"#),
    ("/_all_dbs", r#"["_users","shop"]"#), ("/_session", r#"{"ok":true,"userCtx":{"name":null,"roles":["_admin"]}}"#),
];
const DOCKER: &[(&str, &str)] = &[
    ("/version", r#"{"Version":"20.10.7","ApiVersion":"1.41","Os":"linux","KernelVersion":"5.4.0"}"#),
    ("/info", r#"{"Name":"build01","OperatingSystem":"Ubuntu 20.04.2 LTS"}"#), ("/containers/json", r#"[{"Names":["/web"],"Image":"nginx:1.21"}]"#),
];
const KUBE: &[(&str, &str)] = &[
    ("/", r#"{"paths":["/api","/apis"]}"#), ("/version", r#"{"major":"1","minor":"27","gitVersion":"v1.27.3","platform":"linux/amd64"}"#),
    ("/api/v1/namespaces", r#"{"kind":"NamespaceList","apiVersion":"v1","items":[{"metadata":{"name":"default"}},{"metadata":{"name":"prod"}}]}"#),
];
const PROMETHEUS: &[(&str, &str)] = &[
    ("/", "<title>Prometheus Time Series Collection and Processing Server</title>"),
    ("/api/v1/status/buildinfo", r#"{"status":"success","data":{"version":"2.45.0"}}"#),
    ("/api/v1/targets", r#"{"status":"success","data":{"activeTargets":[{"scrapeUrl":"http://10.0.0.7:9100/metrics"}]}}"#),
];
const CONSUL: &[(&str, &str)] = &[
    ("/", "<title>Consul by HashiCorp</title>"), ("/v1/agent/self", r#"{"Config":{"Datacenter":"dc1","NodeName":"n1","Version":"1.15.2"},"DebugConfig":{"EnableRemoteScriptChecks":true}}"#),
    ("/v1/catalog/services", r#"{"consul":[],"web":[]}"#),
];

fn winrm() -> SocketAddr {
    at(http(|r| match r.headers.get("authorization") {
        Some(a) if a.starts_with("NTLM TlRMTVNTUAAB") => resp(401, "").with("WWW-Authenticate", &format!("NTLM {}", b64(&ntlm()))),
        _ => resp(401, "").with("WWW-Authenticate", "Negotiate").with("WWW-Authenticate", "NTLM"),
    }))
}

const ETCD: &[(&str, &str)] = &[
    ("/version", r#"{"etcdserver":"3.5.9","etcdcluster":"3.5.0"}"#),
    ("/v3/kv/range", r#"{"header":{"revision":"9"},"kvs":[{"key":"L3JlZ2lzdHJ5L3NlY3JldHM="}],"more":true,"count":"31"}"#),
];
const KUBELET: &[(&str, &str)] = &[("/pods", r#"{"kind":"PodList","items":[{"metadata":{"name":"web-1","namespace":"prod"}}]}"#)];

/// Every TCP mock with its service name and usual port.
fn mocks() -> Vec<(&'static str, u16, SocketAddr)> {
    vec![
        ("microsoft-ds", 445, smb(true)), ("ldap", 389, active_directory()), ("ms-wbt-server", 3389, rdp(true)), ("ms-sql", 1433, mssql(false)),
        ("ms-sql", 1434, mssql(true)), ("mongodb", 27017, mongodb(true, false)), ("mongodb", 27018, mongodb(true, true)), ("redis", 6379, redis(REDIS_INFO)),
        ("memcached", 11211, memcached()), ("mysql", 3306, mysql(false)), ("mqtt", 1883, mqtt(0)), ("vnc", 5900, vnc("003.008", &[1], &[])),
        ("vnc", 5901, vnc("003.008", &[2, 19], &[257, 260])), ("x11", 6000, x11(true)), ("amqp", 5672, amqp()), ("zookeeper", 2181, zookeeper()),
        ("ftp", 21, ftp(true)), ("smtp", 25, smtp()), ("imap", 143, imap()), ("pop3", 110, pop3()), ("nfs", 2049, rpc(&[])),
        ("rpcbind", 111, rpc(&[("/srv/data", &["10.0.0.0/8", "web01"]), ("/pub", &[])])), ("etcd", 2379, api(ETCD)), ("kubelet", 10250, api(KUBELET)),
        ("http", 9200, api(ELASTIC)), ("http", 5984, api(COUCH)), ("http", 2375, api(DOCKER)), ("http", 6443, api(KUBE)), ("http", 9090, api(PROMETHEUS)),
        ("http", 8500, api(CONSUL)), ("http", 80, winrm()), ("ftp", 2121, ftps()), ("imap", 1143, imap_ntlm()), ("pop3", 1110, pop3_ntlm()), ("ssh", 22, old_ssh()),
    ]
}

fn snmp() -> SocketAddr {
    udp(|q| {
        // Same message with the response tag and a value for every name asked.
        let id_at = q.windows(2).position(|w| w[0] == 0xa0)? + 2;
        let id = &q[id_at..id_at + 2 + usize::from(q[id_at + 1])];
        let vars: Vec<u8> = q.windows(10).filter(|w| w[..8] == [6, 8, 0x2b, 6, 1, 2, 1, 1]).flat_map(|w| {
            let v = match w[8] {
                1 => der(4, b"Linux gw01 5.10.0-8-amd64 #1 SMP Debian x86_64"), 2 => der(6, &[0x2b, 6, 1, 4, 1, 0xbf, 8, 3, 2, 10]), 3 => der(0x43, &[0, 0x98, 0x96, 0x80]),
                5 => der(4, b"gw01"), 6 => der(4, b"rack 4"), _ => vec![0x81, 0],
            };
            der(0x30, &[w, &v].concat())
        }).collect();
        let community = der(4, b"public");
        let pdu = der(0xa2, &[id, &[2, 1, 0, 2, 1, 0], &der(0x30, &vars)].concat());
        Some(der(0x30, &[&q[2..5], &community, &pdu].concat()))
    })
}
fn netbios() -> SocketAddr {
    udp(|q| {
        assert_eq!((q.len(), &q[46..50]), (50, &[0, 0x21, 0, 1][..]));
        let mut r = [&q[..2], &[0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0], &q[12..50], &[0; 4]].concat();
        let mut d = vec![4];
        for (n, kind, group) in [("FILES01", 0, 0), ("CORP", 0, 0x80), ("FILES01", 0x20, 0), ("CORP", 0x1c, 0x80)] {
            d.extend(format!("{n:<15}").as_bytes());
            d.extend([kind, group | 4, 0]);
        }
        d.extend([0, 0x0c, 0x29, 1, 2, 3]);
        d.resize(d.len() + 40, 0);
        r.extend((d.len() as u16).to_be_bytes());
        r.extend(d);
        Some(r)
    })
}

// ---- what is learned ----

#[test]
fn smb_modern_and_hardened() {
    let s = look("microsoft-ds", smb(false));
    is_windows_host(&s);
    assert_eq!((s.get("dialects"), s.get("signing"), s.get("encryption"), s.get("anonymous")), ("2.1, 3.0.2, 3.1.1", "required", "AES-128-GCM", ""));
    assert!(s.get("clock_skew").contains("d ") && s.get("clock_skew").ends_with(" behind") && s.get("boot_time").starts_with("2023-"));
    assert!(s.findings.is_empty(), "{:?}", s.findings);
}

#[test]
fn smb_null_session_lists_shares() {
    let s = look("microsoft-ds", smb(true));
    assert_eq!(s.get("shares"), "public (read), private, IPC$");
    assert_eq!(s.get("anonymous"), "null session accepted");
    assert!(s.has(Severity::Medium, "SMB shares open without a login"));
    assert!(!s.findings.iter().any(|f| f.detail.contains("private")));
}

#[test]
fn ldap_domain_controller() {
    let s = look("ldap", active_directory());
    assert_eq!((s.get("base_dn"), s.get("dns_domain"), s.get("dns_hostname")), ("DC=corp,DC=local", "corp.local", "sql01.corp.local"));
    assert_eq!((s.get("hostname"), s.get("domain"), s.get("domain_level"), s.get("anonymous")), ("SQL01", "CORP", "Windows Server 2016", ""));
    assert!(s.findings.is_empty(), "{:?}", s.findings);
}

#[test]
fn rdp_with_and_without_nla() {
    let s = look("ms-wbt-server", rdp(true));
    is_windows_host(&s);
    assert_eq!((s.get("security"), s.get("nla")), ("NLA (CredSSP)", "required"));
    assert!(s.findings.is_empty() && s.svc.cert.is_some_and(|c| c.names == ["sql01.corp.local"]));
    let s = look("ms-wbt-server", rdp(false));
    assert_eq!(s.get("nla"), "supported, not required");
    assert!(s.has(Severity::Low, "does not require Network Level Authentication"));
}

#[test]
fn mssql_in_clear_and_forced_tls() {
    for force in [false, true] {
        let s = look("ms-sql", mssql(force));
        is_windows_host(&s);
        assert_eq!((s.svc.version.as_str(), s.get("release")), ("15.00.2000", "SQL Server 2019"));
        assert_eq!(s.get("encryption"), if force { "required" } else { "login only" });
        assert!(s.findings.is_empty());
    }
}

#[test]
fn databases() {
    for old in [false, true] {
        let s = look("mongodb", mongodb(true, old));
        assert_eq!((s.get("databases"), s.get("members"), s.svc.version.as_str()), ("admin, customers", "db1:27017, db2:27017", if old { "3.4.24" } else { "6.0.5" }));
        assert!(s.has(Severity::High, "MongoDB accepts unauthenticated"));
        let s = look("mongodb", mongodb(false, old));
        assert!(s.get("auth") == "required" && s.findings.is_empty());
    }
    let s = look("redis", redis(REDIS_INFO));
    assert_eq!((s.get("databases"), s.get("os"), s.svc.version.as_str()), ("db0 (keys=12)", "Linux 5.15.0 x86_64", "7.0.5"));
    assert!(s.has(Severity::High, "Redis accepts unauthenticated commands"));
    let s = look("redis", redis("-NOAUTH Authentication required.\r\n"));
    assert!(s.get("auth") == "required" && s.findings.is_empty());
    let s = look("memcached", memcached());
    assert!(s.get("items") == "42" && s.has(Severity::Medium, "Memcached is reachable"));
    let s = look("mysql", mysql(false));
    assert_eq!((s.svc.product.as_str(), s.svc.version.as_str(), s.get("auth")), ("MariaDB", "10.6.12", "mysql_native_password"));
    assert!(s.has(Severity::Low, "MariaDB does not support encryption"));
    assert!(look("mysql", mysql(true)).findings.is_empty());
}

#[test]
fn messaging_and_desktops() {
    let s = look("mqtt", mqtt(0));
    assert_eq!((s.svc.product.as_str(), s.svc.version.as_str()), ("mosquitto", "2.0.18"));
    assert!(s.has(Severity::Medium, "MQTT broker accepts anonymous"));
    let s = look("mqtt", mqtt(5));
    assert!(s.get("auth") == "required" && s.findings.is_empty());
    for (version, types, sub, sev) in [
        ("003.008", &[1][..], &[][..], Some(Severity::Critical)), ("003.008", &[2, 19], &[257, 258], Some(Severity::Critical)), ("003.003", &[1], &[], Some(Severity::Critical)),
        ("003.889", &[2], &[], Some(Severity::Low)), ("003.008", &[19], &[259, 262], None),
    ] {
        let s = look("vnc", vnc(version, types, sub));
        assert_eq!(s.findings.first().map(|f| f.severity), sev, "{version} {types:?} {:?}", s.svc.details);
    }
    let s = look("x11", x11(true));
    assert!(s.svc.version == "21.1.4" && s.has(Severity::Critical, "X11"));
    let s = look("x11", x11(false));
    assert!(s.get("message") == "No protocol specified" && s.findings.is_empty());
    let s = look("amqp", amqp());
    assert_eq!((s.svc.product.as_str(), s.svc.version.as_str(), s.get("hostname"), s.get("auth")), ("RabbitMQ", "3.12.1", "mq01", "AMQPLAIN, PLAIN"));
    let s = look("zookeeper", zookeeper());
    assert_eq!((s.svc.version.as_str(), s.get("dns_hostname"), s.get("nodes")), ("3.4.13", "zk01.corp.local", "4"));
}

#[test]
fn ftp_and_mail() {
    let s = look("ftp", ftp(true));
    assert_eq!((s.get("anonymous"), s.get("system"), s.get("listing")), ("login allowed", "UNIX Type: L8", "incoming, read me.txt"));
    assert!(s.findings.iter().any(|f| f.severity == Severity::Medium && f.detail.contains("World-writable: incoming")));
    assert!(s.has(Severity::Low, "FTP does not support encryption"));
    assert_eq!(look("ftp", ftp(false)).get("anonymous"), "");

    let s = look("smtp", smtp());
    is_windows_host(&s);
    assert_eq!((s.get("starttls"), s.get("auth")), ("supported", "LOGIN, NTLM"));
    assert!(s.has(Severity::Low, "SMTP accepts passwords without encryption") && s.svc.cert.is_some());
    let s = look("imap", imap());
    assert!(s.get("auth") == "PLAIN, LOGIN" && s.has(Severity::Low, "IMAP accepts passwords"));
    let s = look("pop3", pop3());
    assert!(s.get("auth") == "PLAIN, USER, APOP" && s.has(Severity::Low, "POP3 accepts passwords"));
}

#[test]
fn http_apis() {
    let s = look("http", api(ELASTIC));
    assert_eq!((s.svc.version.as_str(), s.get("cluster"), s.get("databases")), ("7.10.2", "logs", "customers, orders"));
    assert!(s.has(Severity::High, "Elasticsearch accepts unauthenticated"));
    let s = look("http", api(COUCH));
    assert!(s.get("databases") == "_users, shop" && s.has(Severity::High, "CouchDB gives everyone administrator"));
    let s = look("http", api(DOCKER));
    assert_eq!((s.get("containers"), s.get("hostname"), s.get("os")), ("web (nginx:1.21)", "build01", "Ubuntu 20.04.2 LTS"));
    assert!(s.has(Severity::Critical, "Docker API exposed without TLS"));
    let s = look("http", api(KUBE));
    assert!(s.svc.version == "1.27.3" && s.get("namespaces") == "default, prod" && s.has(Severity::High, "Kubernetes API answers anonymous"));
    let s = look("http", api(PROMETHEUS));
    assert!(s.get("targets").contains("10.0.0.7") && s.has(Severity::Medium, "Prometheus"));
    let s = look("http", api(CONSUL));
    assert!(s.get("services") == "consul, web" && s.has(Severity::Critical, "Consul lets anyone run commands"));
    let s = look("etcd", api(ETCD));
    assert!(s.get("keys") == "/registry/secrets" && s.findings.iter().any(|f| f.severity == Severity::High && f.detail.starts_with("31 keys")));
    let s = look("kubelet", api(KUBELET));
    assert!(s.get("pods") == "prod/web-1" && s.has(Severity::High, "Kubelet API accepts anonymous"));
    is_windows_host(&look("http", winrm()));
}

#[test]
fn protected_http_apis_are_not_reported() {
    let locked = |status: u16, body: &'static str| at(http(move |_| json(status, body)));
    let denied = r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}"#;
    for (name, addr) in [
        ("elasticsearch", locked(401, r#"{"error":{"type":"security_exception"},"status":401}"#)), ("kubernetes", locked(403, denied)), ("kubelet", locked(401, "Unauthorized")),
        ("consul", locked(403, "Permission denied: token with AccessorID '...' lacks permission")),
    ] {
        let s = look(name, addr);
        assert!(!s.get("auth").is_empty() && s.findings.is_empty(), "{name}: {:?} {:?}", s.svc.details, s.findings);
    }
    // Any proxy can say no. That alone does not make it a Kubelet or Consul.
    for name in ["kubelet", "consul"] {
        let s = look(name, locked(403, "<h1>403</h1> Access blocked"));
        assert!(s.svc.product.is_empty() && s.svc.details.is_empty(), "{name}: {:?}", s.svc);
    }
}

#[test]
fn rpc_programs_and_exports() {
    let s = look("rpcbind", rpc(&[("/srv/data", &["10.0.0.0/8", "web01"]), ("/pub", &["*"])]));
    assert_eq!(s.get("exports"), "/srv/data (10.0.0.0/8 web01), /pub (everyone)");
    assert!(s.get("programs").starts_with("portmapper 2 tcp/111, nfs 3-4 tcp/2049, mountd 3 tcp/"), "{}", s.get("programs"));
    assert!(s.has(Severity::Medium, "NFS exports are open") && s.findings[0].target == "127.0.0.1:2049" && !s.findings[0].detail.contains("/srv/data"));
    assert!(look("rpcbind", rpc(&[("/home/ann", &[])])).has(Severity::High, "NFS exports are open"));
    assert!(look("rpcbind", rpc(&[("/srv", &["10.0.0.1"])])).findings.is_empty());
    assert_eq!(look("nfs", rpc(&[])).get("versions"), "3-4");
}

#[test]
fn udp_services() {
    let s = look_udp("snmp", snmp());
    assert_eq!((s.get("hostname"), s.get("location"), s.get("uptime"), s.get("contact")), ("gw01", "rack 4", "1d 03:46:40", ""));
    assert_eq!((s.get("versions"), s.get("os"), s.get("object_id")), ("v2c, v1", "Linux 5.10.0-8-amd64", "1.3.6.1.4.1.8072.3.2.10"));
    assert!(s.has(Severity::Medium, "SNMP community \"public\""));
    let s = look_udp("netbios-ns", netbios());
    assert_eq!((s.get("hostname"), s.get("domain"), s.get("roles"), s.get("mac")), ("FILES01", "CORP", "file server, domain controller", "00:0c:29:01:02:03"));
}

/// Plain requests stay on the scanned address even if the name points elsewhere.
#[test]
fn http_names_travel_in_the_host_header() {
    let addr = at(http(|r| if r.headers["host"].starts_with("api.invalid:") { json(200, ELASTIC[usize::from(r.path != "/")].1) } else { resp(404, "") }));
    let mut svc = Service { name: "http".into(), ..Default::default() };
    let f = runtime().block_on(deep::probe(addr, Some("api.invalid"), &mut svc, &cx(700)));
    assert_eq!((f.len(), svc.get("databases")), (1, Some("customers, orders")));
}

/// An ordinary web server and silent or closed ports give no findings, and a
/// plain page costs exactly one request.
#[test]
fn quiet_on_ordinary_servers() {
    let hits = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let h = hits.clone();
    let s = look("http", at(http(move |_| { h.fetch_add(1, std::sync::atomic::Ordering::Relaxed); resp(200, "<h1>hello</h1>") })));
    assert!(s.findings.is_empty() && s.svc.details.is_empty());
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);
    let closed = ([127, 0, 0, 1], free_port()).into();
    for (name, ..) in mocks() {
        let s = look(name, closed);
        assert!(s.findings.is_empty() && s.svc.details.is_empty(), "{name}: {:?}", s.svc.details);
    }
}

// ---- hostile servers ----

/// Forward connections, passing everything the server says through `change`.
fn relay(bind: &str, to: SocketAddr, change: impl Fn(&mut Vec<u8>) + Send + Sync + 'static) -> SocketAddr {
    let l = TcpListener::bind(bind).unwrap();
    let addr = l.local_addr().unwrap();
    let change = Arc::new(change);
    std::thread::spawn(move || for mut c in l.incoming().flatten() {
        let Ok(mut s) = TcpStream::connect(to) else { continue };
        let (mut c2, mut s2, change) = (c.try_clone().unwrap(), s.try_clone().unwrap(), change.clone());
        std::thread::spawn(move || { let _ = std::io::copy(&mut c, &mut s); let _ = s.shutdown(std::net::Shutdown::Both); });
        std::thread::spawn(move || {
            let mut b = [0; 16_384];
            while let Ok(n @ 1..) = s2.read(&mut b) {
                let mut v = b[..n].to_vec();
                change(&mut v);
                if c2.write_all(&v).is_err() { break; }
            }
            let _ = c2.shutdown(std::net::Shutdown::Both);
        });
    });
    addr
}

fn damage(b: &mut Vec<u8>) {
    for _ in 0..fastrand::usize(0..4) {
        if b.is_empty() { return; }
        let i = fastrand::usize(..b.len());
        match fastrand::u8(..6) {
            0 => b.truncate(i),
            1 => b[i] = 0xff,
            2 => { let end = (i + 4).min(b.len()); b[i..end].fill(0xff); }
            3 => b.insert(i, fastrand::u8(..)),
            4 => { b.remove(i); }
            _ => b[i] = fastrand::u8(..),
        }
    }
}

/// Real conversations with damaged replies, so that every parser sees input
/// that is almost right. A panic would surface as a failed task.
fn batter(targets: &[(&'static str, u16, SocketAddr)]) {
    let started = Instant::now();
    runtime().block_on(async {
        let cx = Arc::new(cx(60));
        let mut set = tokio::task::JoinSet::new();
        for &(name, _, to) in targets {
            let addr = relay("127.0.0.1:0", to, damage);
            let cx = cx.clone();
            set.spawn(async move {
                for _ in 0..40 {
                    let mut svc = Service { name: name.into(), ..Default::default() };
                    deep::probe(addr, None, &mut svc, &cx).await;
                    for d in &svc.details { assert!(d.value.chars().count() <= 300 && !d.value.contains('\x1b'), "{name}: {d:?}"); }
                }
            });
        }
        while let Some(r) = set.join_next().await { r.unwrap(); }
    });
    assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
}
#[test]
fn survives_damaged_replies() { batter(&mocks()); }

/// Every probe against every other protocol: the wrong service must not be
/// taken for the right one, however politely it answers.
#[test]
fn wrong_protocols_give_no_findings() {
    let same = |name: &str, port: u16| match name {
        "http" => matches!(port, 80 | 2375 | 2379 | 5984 | 6443 | 8500 | 9090 | 9200 | 10250),
        "microsoft-ds" => port == 445, "ldap" => port == 389, "ftp" => matches!(port, 21 | 2121), "smtp" => port == 25, "imap" => matches!(port, 143 | 1143), "pop3" => matches!(port, 110 | 1110), "ssh" => port == 22,
        "ms-wbt-server" => port == 3389, "ms-sql" => matches!(port, 1433 | 1434), "rpcbind" | "nfs" => matches!(port, 111 | 2049), "mongodb" => matches!(port, 27017 | 27018),
        "redis" => port == 6379, "memcached" => port == 11211, "mysql" => port == 3306, "mqtt" => port == 1883, "vnc" => matches!(port, 5900 | 5901),
        "x11" => port == 6000, "amqp" => port == 5672, "zookeeper" => port == 2181, _ => false,
    };
    runtime().block_on(async {
        let cx = Arc::new(cx(150));
        let mut set = tokio::task::JoinSet::new();
        for (_, port, addr) in mocks() {
            for name in NAMES.iter().filter(|n| !same(n, port)) {
                let cx = cx.clone();
                set.spawn(async move {
                    let mut svc = Service { name: name.to_string(), ..Default::default() };
                    (deep::probe(addr, None, &mut svc, &cx).await, svc, port)
                });
            }
        }
        let mut wrong = Vec::new();
        while let Some(r) = set.join_next().await {
            let (f, svc, port) = r.unwrap();
            if !f.is_empty() || !svc.details.is_empty() { wrong.push(format!("{} on the mock of {port}: {:?} {:?}", svc.name, svc.details, f)); }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    });
}

const NAMES: &[&str] = &[
    "microsoft-ds", "ldap", "ftp", "smtp", "imap", "pop3", "ssh", "ms-wbt-server", "ms-sql", "rpcbind", "nfs", "rsync", "mongodb", "redis",
    "memcached", "mysql", "postgresql", "mqtt", "vnc", "x11", "amqp", "zookeeper", "http",
];

/// Servers that send noise, nothing at all, or an endless slow drip.
#[test]
fn survives_noise_and_silence() {
    let noise = serve(|s| {
        for _ in 0..50 { s.write_all(&(0..fastrand::usize(1..300)).map(|_| fastrand::u8(..)).collect::<Vec<_>>()).ok()?; }
        need(s, 1).map(drop)
    });
    let silent = serve(|s| need(s, 1 << 20).map(drop));
    let drip = serve(|s| loop { s.write_all(b"2").ok()?; std::thread::sleep(Duration::from_millis(25)); });
    let hang = udp(|_| Some((0..fastrand::usize(..200)).map(|_| fastrand::u8(..)).collect()));
    runtime().block_on(async {
        let cx = Arc::new(cx(50));
        let mut set = tokio::task::JoinSet::new();
        for name in NAMES {
            for (addr, rounds) in [(noise, 15), (silent, 1), (drip, 1)] {
                let cx = cx.clone();
                set.spawn(async move {
                    for _ in 0..rounds {
                        let mut svc = Service { name: name.to_string(), ..Default::default() };
                        let t = Instant::now();
                        let f = deep::probe(addr, None, &mut svc, &cx).await;
                        assert!(f.is_empty(), "{name}: {f:?}");
                        assert!(t.elapsed() < Duration::from_secs(7), "{name} took {:?}", t.elapsed());
                    }
                });
            }
        }
        for name in ["snmp", "netbios-ns"] {
            let cx = cx.clone();
            set.spawn(async move { for _ in 0..50 { assert!(deep::probe_udp(hang, &mut Service { name: name.into(), ..Default::default() }, &cx).await.is_empty()); } });
        }
        while let Some(r) = set.join_next().await { r.unwrap(); }
    });
}

// ---- real daemons ----

/// Stops the daemon at the end of a test, politely first so that it can clean
/// up shared memory and lock files.
struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe { libc::kill(self.0.id() as i32, libc::SIGINT); }
        for _ in 0..60 {
            if matches!(self.0.try_wait(), Ok(Some(_))) { return; }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("deep-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
/// Start a program and wait until it listens. `None` if it is not installed.
fn daemon(program: &str, port: u16, args: &[&str]) -> Option<Daemon> {
    let Ok(c) = Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() else {
        eprintln!("skipped: {program} is not installed");
        return None;
    };
    let d = Daemon(c);
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() { return Some(d); }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("{program} did not start");
}
/// Below the range the kernel hands out by itself, so that no mock of a test
/// running at the same time gets the port before it is used.
fn free_port() -> u16 {
    loop {
        let port = fastrand::u16(20_000..32_000);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() { return port; }
    }
}

#[test]
fn real_openssh() {
    let (d, port) = (dir("ssh"), free_port());
    for kind in ["ed25519", "rsa"] {
        let ok = Command::new("ssh-keygen").args(["-q", "-t", kind, "-N", "", "-f"]).arg(d.join(kind)).status();
        if !ok.is_ok_and(|s| s.success()) { return eprintln!("skipped: no ssh-keygen"); }
    }
    let conf = d.join("conf");
    std::fs::write(&conf, format!("ListenAddress 127.0.0.1:{port}\nHostKey {0}/ed25519\nHostKey {0}/rsa\nPidFile none\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPerSourcePenalties no\nMaxStartups 100\nBanner {0}/banner\n", d.display())).unwrap();
    std::fs::write(d.join("banner"), "Lab machines only\n").unwrap();
    let Some(_d) = daemon("/usr/bin/sshd", port, &["-D", "-e", "-f", conf.to_str().unwrap()]) else { return };
    let s = look("ssh", ([127, 0, 0, 1], port).into());
    // The encrypted part of the exchange worked if the login methods are known.
    assert_eq!((s.get("auth"), s.get("banner")), ("publickey", "Lab machines only"));
    let print = Command::new("ssh-keygen").arg("-lf").arg(d.join("ed25519.pub")).output().unwrap();
    let print = String::from_utf8_lossy(&print.stdout).split(' ').nth(1).unwrap().to_string();
    assert!(s.get("host_keys").contains(&format!("ssh-ed25519 256 {print}")), "{}", s.get("host_keys"));
    assert!(s.findings.is_empty(), "defaults of a current OpenSSH are fine: {:?}", s.findings);
    batter(&[("ssh", port, ([127, 0, 0, 1], port).into())]);
}

#[test]
fn real_rsync() {
    let (d, port) = (dir("rsync"), free_port());
    let conf = d.join("conf");
    std::fs::write(d.join("motd"), "Hello\tthere\nWelcome to this mirror\tplease be kind\n").unwrap();
    std::fs::write(&conf, format!("use chroot = no\naddress = 127.0.0.1\nport = {port}\nmotd file = {0}/motd\nlog file = {0}/log\n[pub]\npath = {0}\ncomment = Files\n[home]\npath = {0}\nauth users = bob\nsecrets file = {0}/none\n", d.display())).unwrap();
    let Some(_d) = daemon("rsync", port, &["--daemon", "--no-detach", "--config", conf.to_str().unwrap()]) else { return };
    let s = look("rsync", ([127, 0, 0, 1], port).into());
    assert_eq!(s.get("modules"), "pub (open, Files), home (password)", "{:?}", s.svc);
    assert!(s.has(Severity::Medium, "rsync modules are open") && !s.findings[0].detail.contains("home"));
    batter(&[("rsync", port, ([127, 0, 0, 1], port).into())]);
}

#[test]
fn real_openldap() {
    let schema = "/etc/openldap/schema/core.schema";
    if !std::path::Path::new(schema).exists() { return eprintln!("skipped: no OpenLDAP schema"); }
    let data = "dn: dc=lab,dc=test\nobjectClass: dcObject\nobjectClass: organization\no: Lab\ndc: lab\n\ndn: ou=people,dc=lab,dc=test\nobjectClass: organizationalUnit\nou: people\n";
    for (i, (rule, open)) in [("", true), ("access to * by users read\n", false)].into_iter().enumerate() {
        let (d, port) = (dir(&format!("ldap{i}")), free_port());
        let conf = d.join("conf");
        std::fs::write(d.join("ldif"), data).unwrap();
        std::fs::write(&conf, format!("include {schema}\nmodulepath /usr/lib/openldap\nmoduleload back_mdb.so\ndatabase mdb\nsuffix \"dc=lab,dc=test\"\ndirectory {}\n{rule}", d.display())).unwrap();
        let load = Command::new("slapadd").arg("-f").arg(&conf).arg("-l").arg(d.join("ldif")).output();
        if !load.is_ok_and(|o| o.status.success()) { return eprintln!("skipped: slapadd did not work"); }
        let Some(_d) = daemon("slapd", port, &["-d", "0", "-f", conf.to_str().unwrap(), "-h", &format!("ldap://127.0.0.1:{port}")]) else { return };
        let s = look("ldap", ([127, 0, 0, 1], port).into());
        assert_eq!((s.svc.product.as_str(), s.get("base_dn"), s.get("dns_domain")), ("OpenLDAP", "dc=lab,dc=test", "lab.test"), "{:?}", s.svc);
        assert_eq!(s.has(Severity::Medium, "LDAP allows anonymous search"), open);
        batter(&[("ldap", port, ([127, 0, 0, 1], port).into())]);
    }
}

#[test]
fn real_postgresql() {
    let d = dir("pg");
    let data = d.join("data");
    let init = Command::new("initdb").args(["-U", "postgres", "-A", "trust", "--no-sync", "-D"]).arg(&data).output();
    if !init.is_ok_and(|o| o.status.success()) { return eprintln!("skipped: initdb did not work"); }
    for (method, sev) in [("trust", Some(Severity::Critical)), ("scram-sha-256", Some(Severity::Low))] {
        std::fs::write(data.join("pg_hba.conf"), format!("host all all 127.0.0.1/32 {method}\n")).unwrap();
        let port = free_port();
        let Some(_d) = daemon("postgres", port, &["-D", data.to_str().unwrap(), "-p", &port.to_string(), "-k", "", "-c", "listen_addresses=127.0.0.1"]) else { return };
        // It listens a moment before it takes logins, and says so.
        let mut s = look("postgresql", ([127, 0, 0, 1], port).into());
        for _ in 0..50 {
            if !s.get("message").contains("starting up") { break; }
            std::thread::sleep(Duration::from_millis(100));
            s = look("postgresql", ([127, 0, 0, 1], port).into());
        }
        assert_eq!((s.get("auth"), s.findings.iter().map(|f| f.severity).max()), (method, sev), "{:?}", s.svc.details);
        batter(&[("postgresql", port, ([127, 0, 0, 1], port).into())]);
    }
}

/// Not a test: puts the mocks on their usual ports for half a minute, so that
/// reference tools such as nmap can judge them. Needs a network namespace:
/// `unshare -rn sh -c 'ip link set lo up; <test binary> --ignored mocks_on_usual_ports & nmap ...'`
#[test]
#[ignore]
fn mocks_on_usual_ports() {
    for (_, port, to) in mocks() { relay(&format!("127.0.0.1:{port}"), to, |_| {}); }
    for (port, to) in [(161, snmp()), (137, netbios())] {
        let s = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
        std::thread::spawn(move || {
            let mut b = [0; 4096];
            while let Ok((n, from)) = s.recv_from(&mut b) {
                let c = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                c.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
                c.send_to(&b[..n], to).unwrap();
                if let Ok(n) = c.recv(&mut b) { s.send_to(&b[..n], from).unwrap(); }
            }
        });
    }
    std::thread::sleep(Duration::from_secs(30));
}

// ---- found in review: each of these failed before it was fixed ----

/// A loopback address of its own, so that a mock can sit on a usual port
/// without getting in the way of anything else on this machine.
fn usual_port(port: u16, to: SocketAddr) -> SocketAddr {
    let ip = format!("127.{}.{}.{}", fastrand::u8(1..255), fastrand::u8(..), fastrand::u8(2..255));
    relay(&format!("{ip}:{port}"), to, |_| {})
}
fn count(s: &Seen, title: &str) -> usize { s.findings.iter().filter(|f| f.title.contains(title)).count() }

/// Routes as in `api`, served over TLS with one request per connection.
fn tls_api(routes: &'static [(&'static str, &'static str)]) -> SocketAddr {
    serve(move |s| {
        let mut t = tls(s);
        let first = line(&mut t)?;
        while !line(&mut t)?.is_empty() {}
        let path = first.split(' ').nth(1)?.split('?').next()?;
        let body = routes.iter().find(|(k, _)| *k == path).map_or("{}", |(_, b)| b);
        t.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).ok()?;
        t.conn.send_close_notify();
        t.flush().ok()
    })
}

/// The name must only choose the certificate, never the address: a second DNS
/// record would otherwise send pincer to a host nobody asked it to test.
#[test]
fn https_names_do_not_choose_the_address() {
    let mut svc = Service { name: "https".into(), tls: true, ..Default::default() };
    let f = runtime().block_on(deep::probe(tls_api(ELASTIC), Some("API.invalid"), &mut svc, &cx(700)));
    assert_eq!((f.len(), svc.get("databases")), (1, Some("customers, orders")));
}

#[test]
fn http_apis_are_found_by_port_alone() {
    for (port, routes, key) in [(9200, ELASTIC, "databases"), (2379, ETCD, "keys"), (5984, COUCH, "databases"), (10250, KUBELET, "pods")] {
        for name in ["unknown", ""] {
            let s = look(name, usual_port(port, api(routes)));
            assert!(!s.get(key).is_empty() && s.findings.len() == 1, "{port} {name:?}: {:?}", s.svc);
        }
    }
    let s = look("unknown", usual_port(10250, tls_api(KUBELET)));
    assert!(s.svc.tls && s.has(Severity::High, "Kubelet"), "{:?}", s.svc);
}

/// Ports such as 5671 are only TLS by convention.
#[test]
fn plain_services_on_tls_ports() {
    let s = look("unknown", usual_port(5671, amqp()));
    assert_eq!((s.svc.name.as_str(), s.svc.product.as_str(), s.svc.tls), ("amqp", "RabbitMQ", false));
    assert!(s.has(Severity::Low, "AMQP accepts passwords without encryption"));
}

#[test]
fn services_found_by_port_get_their_name() {
    assert_eq!(look("unknown", usual_port(3389, rdp(true))).svc.name, "ms-wbt-server");
    assert_eq!(look("unknown", usual_port(3268, active_directory())).svc.name, "ldap");
}

/// SSH server from the nineties: 1024-bit host keys and nothing modern.
fn old_ssh() -> SocketAddr {
    fn s(b: &[u8]) -> Vec<u8> { [&(b.len() as u32).to_be_bytes()[..], b].concat() }
    fn packet(p: &[u8]) -> Vec<u8> {
        let pad = 16 - (p.len() + 5) % 8;
        [&((p.len() + 1 + pad) as u32).to_be_bytes()[..], &[pad as u8], p, &vec![0; pad]].concat()
    }
    fn read(c: &mut TcpStream) -> Option<Vec<u8>> { let h = need(c, 4)?; need(c, u32::from_be_bytes(h[..].try_into().ok()?) as usize) }
    let mut init = vec![20];
    init.extend([0; 16]);
    for l in ["diffie-hellman-group1-sha1", "ssh-rsa,ssh-dss", "aes128-cbc", "aes128-cbc", "hmac-md5", "hmac-md5", "none", "none", "", ""] { init.extend(s(l.as_bytes())); }
    init.extend([0; 5]);
    let big = s(&[&[0, 0x91][..], &[7; 127]].concat());
    serve(move |c| {
        c.write_all(b"SSH-1.99-Cisco-1.25\r\n").ok()?;
        c.write_all(&packet(&init)).ok()?;
        line(c)?;
        let dss = read(c)?.windows(7).any(|w| w == b"ssh-dss");
        read(c)?;
        let key = if dss { [s(b"ssh-dss"), big.clone(), s(&[9]), s(&[9]), s(&[9])].concat() } else { [s(b"ssh-rsa"), s(&[1, 0, 1]), big.clone()].concat() };
        c.write_all(&packet(&[vec![31], s(&key), s(&[5; 128]), s(&[1; 40])].concat())).ok()
    })
}
#[test]
fn old_ssh_servers() {
    let s = look("ssh", old_ssh());
    let keys = s.get("host_keys");
    assert!(keys.contains("ssh-rsa 1024 SHA256:") && keys.contains("ssh-dss 1024 SHA256:"), "{keys}");
    // Several connections are made, but it is one problem.
    assert_eq!(count(&s, "SSH protocol 1"), 1);
    assert!(s.has(Severity::Low, "SSH offers weak algorithms") && s.has(Severity::Low, "SSH host key is too short"), "{:?}", s.findings);
}

/// Servers that refuse the classic key exchanges still show their host keys.
#[test]
fn real_openssh_with_unusual_key_exchanges() {
    let d = dir("ssh-kex");
    let ok = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(d.join("key")).status();
    if !ok.is_ok_and(|s| s.success()) { return eprintln!("skipped: no ssh-keygen"); }
    for kex in ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "ecdh-sha2-nistp384", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256"] {
        let port = free_port();
        let conf = d.join("conf");
        std::fs::write(&conf, format!("ListenAddress 127.0.0.1:{port}\nHostKey {}/key\nPidFile none\nStrictModes no\nKexAlgorithms {kex}\n", d.display())).unwrap();
        // An older OpenSSH may not know all of them.
        if !Command::new("/usr/bin/sshd").arg("-tf").arg(&conf).output().is_ok_and(|o| o.status.success()) { eprintln!("skipped: {kex}"); continue; }
        let Some(_d) = daemon("/usr/bin/sshd", port, &["-D", "-e", "-f", conf.to_str().unwrap()]) else { return };
        let s = look("ssh", ([127, 0, 0, 1], port).into());
        assert!(s.get("host_keys").starts_with("ssh-ed25519 256 SHA256:"), "{kex}: {:?}", s.svc.details);
    }
}

/// Messages made of endless empty pieces never grow, so a size limit alone
/// does not stop them.
#[test]
fn endless_empty_packets() {
    fn forever(first: &'static [u8], again: &'static [u8]) -> SocketAddr {
        serve(move |s| {
            need(s, 8)?;
            s.write_all(first).ok()?;
            let many = again.repeat(1000);
            loop { s.write_all(&many).ok()?; }
        })
    }
    for (name, addr) in [("ms-sql", forever(b"", &[4, 0, 0, 8, 0, 0, 0, 0])), ("rpcbind", forever(b"", &[0, 0, 0, 0])), ("rsync", forever(b"@RSYNCD: 31.0\n", b"welcome\n"))] {
        let t = Instant::now();
        look(name, addr);
        assert!(t.elapsed() < Duration::from_secs(3), "{name}: {:?}", t.elapsed());
    }
}

/// STARTTLS that does not work must not hide what was said before it.
#[test]
fn smtp_with_broken_tls() {
    let s = look("smtp", serve(|s| {
        s.write_all(b"220 mx1.corp.local ESMTP\r\n").ok()?;
        line(s)?;
        s.write_all(b"250-mx1.corp.local greets you\r\n250-STARTTLS\r\n250 AUTH PLAIN CRAM-MD5\r\n").ok()?;
        line(s)?;
        s.write_all(b"220 go ahead\r\n").ok()?;
        s.shutdown(std::net::Shutdown::Both).ok()
    }));
    assert_eq!((s.get("auth"), s.get("dns_hostname")), ("CRAM-MD5, PLAIN", "mx1.corp.local"));
}

/// A server that has no room for a second connection has not said that it
/// lacks encryption.
#[test]
fn busy_ftp_is_not_called_unencrypted() {
    let turn = std::sync::atomic::AtomicU32::new(0);
    let s = look("ftp", serve(move |s| {
        if turn.fetch_add(1, std::sync::atomic::Ordering::Relaxed) > 0 { return s.write_all(b"421 There are too many connected users.\r\n").ok(); }
        s.write_all(b"220 ProFTPD Server ready.\r\n").ok()?;
        loop { line(s)?; s.write_all(b"530 Please login with USER and PASS.\r\n").ok()?; }
    }));
    assert!(s.findings.is_empty() && s.get("starttls").is_empty(), "{:?}", s.findings);
}

/// Exchange names the host in its IMAP and POP3 logins as well.
#[test]
fn ntlm_over_imap_and_pop3() {
    is_windows_host(&look("imap", imap_ntlm()));
    is_windows_host(&look("pop3", pop3_ntlm()));
}
fn imap_ntlm() -> SocketAddr {
    serve(|s| {
        s.write_all(b"* OK The Microsoft Exchange IMAP4 service is ready.\r\n").ok()?;
        loop {
            let l = line(s)?;
            let r = match l.split_once(' ') {
                Some((t, "CAPABILITY")) => format!("* CAPABILITY IMAP4 IMAP4rev1 AUTH=NTLM AUTH=GSSAPI LOGINDISABLED STARTTLS\r\n{t} OK CAPABILITY completed.\r\n"),
                Some((_, "AUTHENTICATE NTLM")) => "+\r\n".into(),
                _ if l.starts_with("TlRMTVNTUAAB") => format!("+ {}\r\n", b64(&ntlm())),
                Some((t, _)) => format!("{t} OK\r\n"),
                None => "x BAD cancelled\r\n".into(),
            };
            s.write_all(r.as_bytes()).ok()?;
        }
    })
}
fn pop3_ntlm() -> SocketAddr {
    serve(|s| {
        s.write_all(b"+OK The Microsoft Exchange POP3 service is ready.\r\n").ok()?;
        loop {
            let l = line(s)?;
            let r = match l.as_str() {
                "CAPA" => "+OK\r\nTOP\r\nUIDL\r\nSASL NTLM GSSAPI\r\nSTLS\r\n.\r\n".into(),
                "AUTH NTLM" => "+\r\n".into(),
                l if l.starts_with("TlRMTVNTUAAB") => format!("+ {}\r\n", b64(&ntlm())),
                _ => "-ERR\r\n".to_string(),
            };
            s.write_all(r.as_bytes()).ok()?;
        }
    })
}

/// Anonymous login that is only possible after AUTH TLS, with an encrypted
/// data connection.
fn ftps() -> SocketAddr {
    fn session<S: Read + Write>(s: &mut S, secure: bool, data: &TcpListener) -> Option<()> {
        let mut private = false;
        loop {
            let l = line(s)?;
            let r = match l.as_str() {
                "FEAT" => "211-Features:\r\n AUTH TLS\r\n EPSV\r\n PBSZ\r\n PROT\r\n211 End\r\n".into(),
                "AUTH TLS" => { s.write_all(b"234 Proceed\r\n").ok()?; return Some(()); }
                "USER anonymous" if secure => "331 Password?\r\n".into(),
                "USER anonymous" => "530 Anonymous sessions must use encryption.\r\n".into(),
                "PBSZ 0" => "200 ok\r\n".into(),
                "PROT P" => { private = true; "200 ok\r\n".into() }
                "EPSV" if private => format!("229 Entering Extended Passive Mode (|||{}|)\r\n", data.local_addr().ok()?.port()),
                "LIST" => {
                    s.write_all(b"150 Here it comes\r\n").ok()?;
                    s.flush().ok()?;
                    let mut t = tls(data.accept().ok()?.0);
                    t.write_all(b"-rw-r--r--    1 0        0              22 Mar 01 10:00 secret.txt\r\n").ok()?;
                    t.conn.send_close_notify();
                    t.flush().ok()?;
                    "226 Done\r\n".into()
                }
                l if l.starts_with("PASS") => "230 In\r\n".into(),
                "QUIT" => "221 Bye\r\n".into(),
                _ => "500 Unknown\r\n".to_string(),
            };
            s.write_all(r.as_bytes()).ok()?;
            s.flush().ok()?;
        }
    }
    serve(|s| {
        let data = TcpListener::bind("127.0.0.1:0").ok()?;
        s.write_all(b"220 (vsFTPd 3.0.5)\r\n").ok()?;
        session(s, false, &data)?;
        session(&mut tls(s), true, &data)
    })
}
#[test]
fn ftp_that_insists_on_tls() {
    let s = look("ftp", ftps());
    assert_eq!((s.get("starttls"), s.get("anonymous"), s.get("listing")), ("supported", "login allowed", "secret.txt"));
    assert!(s.has(Severity::Medium, "Anonymous FTP") && s.findings.len() == 1 && s.svc.cert.is_some());
}

#[test]
fn smaller_misreadings() {
    // A sentinel holds no data, only the addresses of the servers that do.
    let info = "# Server\r\nredis_version:7.0.5\r\nredis_mode:sentinel\r\n# Sentinel\r\nsentinel_masters:1\r\nmaster0:name=orders,status=ok,address=10.0.0.5:6379,slaves=2,sentinels=3\r\n";
    let reply: &'static str = format!("${}\r\n{info}\r\n", info.len()).leak();
    let s = look("unknown", usual_port(26379, redis(reply)));
    assert_eq!((s.get("mode"), s.get("masters"), s.get("databases")), ("sentinel", "orders (10.0.0.5:6379)", ""));
    assert!(s.findings.len() == 1 && !s.findings[0].detail.contains("read and change all data"), "{:?}", s.findings);

    // TightVNC announces its own type next to the classic password.
    let s = look("vnc", vnc("003.008", &[2, 16], &[]));
    assert!(s.has(Severity::Low, "VNC uses only the classic password"), "{:?}", s.findings);

    // AMQP 1.0 brokers answer with their version, or with SASL first.
    for (hello, versions) in [(b"AMQP\0\x01\0\0", "1.0.0"), (b"AMQP\x03\x01\0\0", "1.0.0"), (b"AMQP\0\0\x09\x01", "0.9.1")] {
        let s = look("amqp", serve(move |s| { need(s, 8)?; s.write_all(hello).ok() }));
        assert_eq!(s.get("versions"), versions);
    }

    // Uptime is optional; its unit alone means nothing.
    assert_eq!(look("memcached", talk("", &[("stats", "STAT version 1.6.18\r\nEND\r\n")])).get("uptime"), "");
}

/// Port 139 needs the NetBIOS handshake and, like 445, more rights than a test
/// has. So this runs again inside a network namespace of its own.
#[test]
fn smb_on_its_usual_ports() {
    let me = std::env::current_exe().unwrap();
    let r = Command::new("unshare").args(["-rn", "sh", "-c", "ip link set lo up && exec \"$0\" --ignored --exact --nocapture inside_a_namespace"]).arg(me).output();
    match r {
        Ok(r) if r.status.success() => {}
        Ok(r) if String::from_utf8_lossy(&r.stdout).contains("panicked") || String::from_utf8_lossy(&r.stderr).contains("panicked") => panic!("{}", String::from_utf8_lossy(&r.stderr)),
        _ => eprintln!("skipped: no network namespaces here"),
    }
}
#[test]
#[ignore]
fn inside_a_namespace() {
    let to = smb(true);
    // Accept the session request, then pass everything on.
    let l = TcpListener::bind("127.0.0.1:139").unwrap();
    std::thread::spawn(move || for mut c in l.incoming().flatten() {
        std::thread::spawn(move || {
            assert_eq!(need(&mut c, 72)?[..4], [0x81, 0, 0, 68]);
            c.write_all(&[0x82, 0, 0, 0]).ok()?;
            let mut s = TcpStream::connect(to).ok()?;
            let (mut c2, mut s2) = (c.try_clone().ok()?, s.try_clone().ok()?);
            std::thread::spawn(move || { let _ = std::io::copy(&mut c, &mut s); let _ = s.shutdown(std::net::Shutdown::Both); });
            let _ = std::io::copy(&mut s2, &mut c2);
            c2.shutdown(std::net::Shutdown::Both).ok()
        });
    });
    let old: SocketAddr = "127.0.0.1:139".parse().unwrap();
    let alone = look("netbios-ssn", old);
    assert!(alone.has(Severity::Medium, "SMB shares open") && alone.findings.iter().all(|f| f.target == "127.0.0.1:139"), "{:?}", alone.findings);
    // With 445 open too it is one server. Its problems are filed there, so that
    // they merge, but a scan of 139 alone still has to mention them.
    relay("127.0.0.1:445", to, |_| {});
    let mut all = look("netbios-ssn", old).findings;
    assert!(!all.is_empty() && all.iter().all(|f| f.target == "127.0.0.1:445"), "{all:?}");
    let n = all.len();
    all.extend(look("microsoft-ds", "127.0.0.1:445".parse().unwrap()).findings);
    deep::dedupe(&mut all);
    assert_eq!(all.len(), n);
}

/// The first suffix may be locked while the second one is open to all.
#[test]
fn real_openldap_with_two_suffixes() {
    let schema = "/etc/openldap/schema/core.schema";
    if !std::path::Path::new(schema).exists() { return eprintln!("skipped: no OpenLDAP schema"); }
    let (d, port) = (dir("ldap-two"), free_port());
    let conf = d.join("conf");
    let mut text = format!("include {schema}\nmodulepath /usr/lib/openldap\nmoduleload back_mdb.so\n");
    for (o, rule) in [("shut", "access to * by users read\n"), ("open", "")] {
        std::fs::create_dir_all(d.join(o)).unwrap();
        std::fs::write(d.join(format!("{o}.ldif")), format!("dn: o={o}\nobjectClass: organization\no: {o}\n\ndn: ou=people,o={o}\nobjectClass: organizationalUnit\nou: people\n")).unwrap();
        text += &format!("database mdb\nsuffix \"o={o}\"\ndirectory {}/{o}\n{rule}", d.display());
    }
    std::fs::write(&conf, text).unwrap();
    for (n, o) in [("1", "shut"), ("2", "open")] {
        let load = Command::new("slapadd").arg("-f").arg(&conf).args(["-n", n, "-l"]).arg(d.join(format!("{o}.ldif"))).output();
        if !load.is_ok_and(|o| o.status.success()) { return eprintln!("skipped: slapadd did not work"); }
    }
    let Some(_d) = daemon("slapd", port, &["-d", "0", "-f", conf.to_str().unwrap(), "-h", &format!("ldap://127.0.0.1:{port}")]) else { return };
    let s = look("ldap", ([127, 0, 0, 1], port).into());
    assert!(s.findings.iter().any(|f| f.title.contains("anonymous search") && f.detail.contains("ou=people,o=open") && !f.detail.contains("shut")), "{:?} {:?}", s.svc.details, s.findings);
}

/// "trust" lets everybody in, but only under a name that exists.
#[test]
fn real_postgresql_without_the_usual_user() {
    let d = dir("pg-other");
    let data = d.join("data");
    let init = Command::new("initdb").args(["-U", "ada", "-A", "trust", "--no-sync", "-D"]).arg(&data).output();
    if !init.is_ok_and(|o| o.status.success()) { return eprintln!("skipped: initdb did not work"); }
    let port = free_port();
    let Some(_d) = daemon("postgres", port, &["-D", data.to_str().unwrap(), "-p", &port.to_string(), "-k", "", "-c", "listen_addresses=127.0.0.1"]) else { return };
    let mut s = look("postgresql", ([127, 0, 0, 1], port).into());
    for _ in 0..50 {
        if !s.get("message").contains("starting up") { break; }
        std::thread::sleep(Duration::from_millis(100));
        s = look("postgresql", ([127, 0, 0, 1], port).into());
    }
    assert_eq!((s.get("auth"), s.get("anonymous")), ("trust", ""), "{:?}", s.svc.details);
    assert!(s.has(Severity::High, "PostgreSQL accepts logins without a password"));
    assert!(s.findings.iter().all(|f| !f.detail.contains("\"postgres\" gets in")), "{:?}", s.findings);
}

/// Servers that say the same thing over and over.
#[test]
fn repeated_answers_are_shown_once() {
    let s = look("pop3", talk("+OK hi\r\n", &[("CAPA", "+OK\r\nTOP\r\nUSER\r\nUSER\r\nTOP\r\nSTLS\r\n.\r\n"), ("QUIT", "+OK\r\n")]));
    assert_eq!((s.get("capabilities"), s.get("auth")), ("TOP, USER, STLS", "USER"));
    let s = look("vnc", vnc("003.008", &[2, 2, 16, 2], &[]));
    assert_eq!(s.get("auth").matches("VNC password").count(), 1, "{}", s.get("auth"));
}

/// Lines that merely look like statistics.
#[test]
fn memcached_has_a_version() {
    let s = look("memcached", serve(|s| { line(s)?; loop { s.write_all(b"STAT a b\r\n").ok()?; } }));
    assert!(s.findings.is_empty() && s.svc.details.is_empty(), "{:?}", s.findings);
}

/// Entries without a name do not show that anything can be read.
#[test]
fn nameless_ldap_entries() {
    let s = look("ldap", serve(|s| loop {
        let h = need(s, 2)?;
        let n = if h[1] < 128 { h[1].into() } else { need(s, usize::from(h[1] & 0x7f))?.iter().fold(0, |a, b| a << 8 | usize::from(*b)) };
        let m = need(s, n)?;
        let attr = der(0x30, &[der(4, b"namingContexts"), der(0x31, &der(4, b"dc=x"))].concat());
        let msg = |op: Vec<u8>| der(0x30, &[&m[..3], &op[..]].concat());
        let entry = msg(der(0x64, &[der(4, b""), der(0x30, &attr)].concat()));
        s.write_all(&[entry.clone(), entry, msg(der(0x65, &[10, 1, 0, 4, 0, 4, 0]))].concat()).ok()?;
    }));
    assert_eq!(s.get("base_dn"), "dc=x");
    assert!(s.findings.is_empty() && s.get("anonymous").is_empty() && s.get("base_entry").is_empty(), "{:?} {:?}", s.svc.details, s.findings);
}

/// rsync with many modules: repeats are shown once, and pincer says which part
/// of a long list it did not try.
#[test]
fn rsync_with_many_modules() {
    let s = look("rsync", serve(|s| {
        s.write_all(b"@RSYNCD: 31.0\n").ok()?;
        line(s)?;
        match line(s)?.as_str() {
            "#list" => {
                for i in 0..30 { s.write_all(format!("{:<15}\tdata\n", format!("mod{:02}", i / 2 * 2)).as_bytes()).ok()?; }
                for i in 0..30 { s.write_all(format!("{:<15}\tdata\n", format!("more{i:02}")).as_bytes()).ok()?; }
                s.write_all(b"@RSYNCD: EXIT\n").ok()
            }
            _ => s.write_all(b"@RSYNCD: AUTHREQD abc\n").ok(),
        }
    }));
    assert_eq!(s.get("modules").matches("mod00").count(), 1, "{}", s.get("modules"));
    assert!(s.findings.is_empty());
    assert_eq!(s.get("untested"), "25 of 45 modules", "{:?}", s.svc.details);
}

/// Lists longer than pincer is willing to read are cut, not called empty.
#[test]
fn very_long_api_lists() {
    let big = |head: &str, item: &dyn Fn(usize) -> String, tail: &str| -> &'static str {
        let mut s = head.to_string();
        s += &item(0);
        for i in 1.. {
            if s.len() > 3 << 20 { break; }
            s = s + "," + &item(i);
        }
        Box::leak((s + tail).into_boxed_str())
    };
    let pad = "x".repeat(900);
    let serve_big = |first: (&'static str, &'static str), path: &'static str, body: &'static str| at(http(move |r| {
        let p = r.path.split('?').next().unwrap_or("");
        if p == path { json(200, body) } else if p == first.0 { json(200, first.1) } else { json(404, "{}") }
    }));
    let targets = big(r#"{"status":"success","data":{"activeTargets":["#, &|i| format!(r#"{{"scrapeUrl":"http://node{i}/metrics","note":"a \" ]}} {pad}"}}"#), "]}}");
    let s = look("prometheus", serve_big(("/api/v1/status/buildinfo", r#"{"status":"success","data":{"version":"2.45.0"}}"#), "/api/v1/targets", targets));
    assert!(s.get("targets").starts_with("http://node0/metrics, http://node1/metrics"), "{:?}", s.svc.details);
    assert!(!s.findings[0].detail.contains("none"), "{}", s.findings[0].detail);
    let indices = big("[", &|i| format!(r#"{{"index":"logs-{i}"}}"#), "]");
    let s = look("elasticsearch", serve_big(ELASTIC[0], "/_cat/indices", indices));
    assert!(s.get("databases").starts_with("logs-0, logs-1") && !s.findings[0].detail.contains("No user indices"), "{:?}", s.findings);
    let pods = big(r#"{"kind":"PodList","items":["#, &|i| format!(r#"{{"metadata":{{"name":"web-{i}","namespace":"shop"}},"spec":"{pad}"}}"#), "]}");
    let s = look("kubelet", serve_big(("/", "{}"), "/pods", pods));
    assert!(s.get("pods").starts_with("shop/web-0, shop/web-1"), "{:?}", s.svc.details);
}

/// Elasticsearch behind a login names itself only in the error it returns.
#[test]
fn locked_elasticsearch_on_another_port() {
    let s = look("http", at(http(|_| json(401, r#"{"error":{"root_cause":[{"type":"security_exception","reason":"missing authentication credentials"}],"type":"security_exception"},"status":401}"#))));
    assert!(s.get("auth") == "required" && s.findings.is_empty(), "{:?}", s.svc.details);
}

/// Renaming INFO is advice from old hardening guides. It hides the version and
/// nothing else.
#[test]
fn redis_with_info_renamed() {
    let s = look("redis", talk("", &[("INFO", "-ERR unknown command 'INFO'\r\n"), ("PING", "+PONG\r\n")]));
    assert!(s.get("anonymous") == "commands accepted" && s.has(Severity::High, "Redis accepts unauthenticated commands"), "{:?}", s.findings);
    let s = look("redis", talk("", &[("INFO", "-ERR unknown command 'INFO'\r\n"), ("PING", "-NOAUTH Authentication required.\r\n")]));
    assert!(s.get("auth") == "required" && s.findings.is_empty(), "{:?}", s.svc.details);
    let s = look("redis", redis("-NOPERM this user has no permissions to run the 'info' command\r\n"));
    assert!(s.get("auth") == "limited by access rules" && s.findings.is_empty(), "{:?}", s.svc.details);
}

/// Postfix's postscreen and Sendmail keep clients waiting for the greeting on
/// purpose, and FTP servers do while they look up the client's name.
#[test]
fn late_greetings() {
    // Postscreen says the first half at once and lets the client wait for the rest.
    for (name, early, hello) in [
        ("smtp", "", "220 mail.corp.local ESMTP\r\n"), ("smtp", "220-mail.corp.local ESMTP\r\n", "220 mail.corp.local ESMTP\r\n"),
        ("ftp", "", "220 FTP ready\r\n"), ("imap", "", "* OK ready\r\n"), ("pop3", "", "+OK ready\r\n"),
    ] {
        let s = look(name, serve(move |s| {
            s.write_all(early.as_bytes()).ok()?;
            std::thread::sleep(Duration::from_millis(2500));
            s.write_all(hello.as_bytes()).ok()?;
            loop {
                let l = line(s)?;
                let r = match l.split(' ').next()? { "EHLO" => "250 mail.corp.local\r\n", "a1" => "* CAPABILITY IMAP4rev1 LOGINDISABLED\r\na1 OK\r\n", "CAPA" => "+OK\r\nTOP\r\n.\r\n", _ => "530 no\r\n" };
                s.write_all(r.as_bytes()).ok()?;
            }
        }));
        assert!(!s.svc.details.is_empty(), "{name} {early:?}");
    }
}

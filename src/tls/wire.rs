//! The TLS record and handshake layers, just enough to say hello and to
//! understand the answer. Written by hand because no library still offers the
//! old versions and suites this audit looks for.
use super::suites::{CURVES, FALLBACK_SCSV, Kx, RENEGOTIATION_SCSV, SSL3, TLS10, TLS11, TLS12, TLS13, TLS13_GROUPS};

/// Caps on what a server may make us store.
const MAX_RECORD: usize = 16_384 + 2_048;
const MAX_HANDSHAKE: usize = 128 * 1024;
pub const MAX_CERTS: usize = 10;

/// Every ServerHello with this "random" is really a HelloRetryRequest (RFC 8446, 4.1.3).
const RETRY: [u8; 32] = *b"\xCF\x21\xAD\x74\xE5\x9A\x61\x11\xBE\x1D\x8C\x02\x1E\x65\xB8\x91\xC2\xA2\x11\x16\x7A\xBB\x8C\x5E\x07\x9E\x09\xE2\xC8\xA8\x33\x9C";

/// ECDSA, EdDSA, RSA-PSS, PKCS#1, ML-DSA, SM2, GOST, then SHA-224, DSA, SHA-1 and MD5 for old servers.
pub const SIGNATURES: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906,
    0x081A, 0x081B, 0x081C, 0x0708, 0x0709, 0x070A, 0x070B, 0x070C, 0x070D, 0x070E, 0x070F, 0x0303, 0x0301, 0x0302, 0x0402, 0x0502, 0x0602,
    0x0203, 0x0201, 0x0202, 0x0101, 0xEEEE, 0xEFEF, 0xEDED,
];

/// A ClientHello to send.
#[derive(Clone, Copy, Default)]
pub struct Hello<'a> {
    /// The version asked for, which is also the highest one offered.
    pub version: u16,
    /// Also offer everything below `version`, as a browser would. Only for TLS 1.3 hellos.
    pub or_lower: bool,
    pub suites: &'a [u16],
    pub sni: Option<&'a str>,
    pub alpn: &'a [&'a str],
    /// Offer DEFLATE and LZS compression.
    pub compress: bool,
    /// Offer only these TLS 1.3 groups, without a key, so that the server has to name its choice.
    pub groups: Option<&'a [u16]>,
    pub style: Style,
}

/// How to dress up a hello for servers with special needs.
#[derive(Clone, Copy, Debug, Default)]
pub struct Style {
    /// Send as few extensions as possible, for servers that choke on them.
    pub plain: bool,
    /// Offer the finite field groups of RFC 7919 below TLS 1.3 too. Some servers only do
    /// Diffie-Hellman with them, others then hide their own, weaker parameters.
    pub ffdhe: bool,
}

/// Append a block with its length in front, in `width` bytes.
fn block(out: &mut Vec<u8>, width: usize, body: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.resize(at + width, 0);
    body(out);
    let len = (out.len() - at - width) as u32;
    out[at..at + width].copy_from_slice(&len.to_be_bytes()[4 - width..]);
}

fn words(out: &mut Vec<u8>, list: &[u16]) { for w in list { out.extend(w.to_be_bytes()); } }

/// Random filler. Nothing here is a secret, no handshake is ever finished with it.
fn random(out: &mut Vec<u8>) { out.extend(std::iter::repeat_with(|| fastrand::u8(..)).take(32)); }

impl Hello<'_> {
    /// The complete record, ready to send.
    pub fn bytes(&self) -> Vec<u8> {
        let legacy = self.version.min(TLS12);
        let mut out = vec![22];
        // Servers must ignore the record version here, and old ones like it low.
        words(&mut out, &[legacy.min(TLS10)]);
        block(&mut out, 2, |out| {
            out.push(1);
            block(out, 3, |out| self.body(out, legacy));
        });
        out
    }

    fn body(&self, out: &mut Vec<u8>, legacy: u16) {
        let start = out.len();
        words(out, &[legacy]);
        random(out);
        // Middleboxes expect a session id in TLS 1.3 hellos.
        block(out, 1, |out| if self.version == TLS13 { random(out) });
        let bare = self.version == SSL3 || self.style.plain;
        block(out, 2, |out| {
            words(out, self.suites);
            if bare { words(out, &[RENEGOTIATION_SCSV]); }
        });
        block(out, 1, |out| out.extend(if self.compress { &[1, 64, 0][..] } else { &[0] }));
        if self.version == SSL3 { return; }
        block(out, 2, |out| {
            self.extensions(out, bare);
            // Some load balancers hang on hellos of 256 to 511 bytes, header included (RFC 7685).
            let len = out.len() - start + 4;
            if (256..512).contains(&len) { ext(out, 21, |out| out.resize(out.len() + 508_usize.saturating_sub(len), 0)); }
        });
    }

    fn extensions(&self, out: &mut Vec<u8>, bare: bool) {
        if let Some(name) = self.sni {
            ext(out, 0, |out| block(out, 2, |out| { out.push(0); block(out, 2, |out| out.extend(name.as_bytes())); }));
        }
        if self.version >= TLS12 { ext(out, 13, |out| block(out, 2, |out| words(out, SIGNATURES))); }
        if !self.alpn.is_empty() {
            ext(out, 16, |out| block(out, 2, |out| for p in self.alpn { block(out, 1, |out| out.extend(p.as_bytes())); }));
        }
        if bare { return; }
        // Extended master secret, which some hardened servers insist on, and secure renegotiation.
        ext(out, 23, |_| ());
        ext(out, 0xFF01, |out| out.push(0));
        ext(out, 11, |out| out.extend([3, 0, 1, 2]));
        let mut groups = match self.groups {
            Some(g) => g.to_vec(),
            None if self.version == TLS13 => [TLS13_GROUPS[1], TLS13_GROUPS[0], TLS13_GROUPS[2]].concat(),
            None => CURVES.to_vec(),
        };
        if self.or_lower { groups.extend(CURVES.iter().filter(|c| !TLS13_GROUPS[1].contains(c))); }
        if self.style.ffdhe { groups.extend(TLS13_GROUPS[2]); }
        ext(out, 10, |out| block(out, 2, |out| words(out, &groups)));
        if self.version == TLS13 {
            let all = [TLS13, TLS12, TLS11, TLS10];
            ext(out, 43, |out| block(out, 1, |out| words(out, if self.or_lower { &all } else { &all[..1] })));
            ext(out, 51, |out| block(out, 2, |out| if self.groups.is_none() {
                // Any 32 bytes are a valid X25519 key.
                words(out, &[29]);
                block(out, 2, random);
            }));
        }
    }

    /// Whether `suite` was really offered, signals aside.
    pub fn offers(&self, suite: u16) -> bool { suite != FALLBACK_SCSV && self.suites.contains(&suite) }
}

fn ext(out: &mut Vec<u8>, kind: u16, body: impl FnOnce(&mut Vec<u8>)) {
    words(out, &[kind]);
    block(out, 2, body);
}

/// Reads big-endian fields; every step fails cleanly at the end of the data.
pub struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    pub fn num(&mut self, width: usize) -> Option<usize> { Some(self.take(width)?.iter().fold(0, |n, b| (n << 8) | usize::from(*b))) }
    pub fn u16(&mut self) -> Option<u16> { self.num(2).map(|n| n as u16) }
    /// A field with its length in front, in `width` bytes.
    pub fn block(&mut self, width: usize) -> Option<&'a [u8]> { let n = self.num(width)?; self.take(n) }
}

/// What a server said in its half of the handshake.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flight {
    pub version: u16,
    pub suite: u16,
    pub compression: u8,
    pub secure_renegotiation: bool,
    pub alpn: Option<String>,
    pub kx: Kx,
    pub certs: Vec<Vec<u8>>,
    pub wants_client_cert: bool,
    /// The server chose a suite and then gave up with this alert.
    pub alert: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Hello(Box<Flight>),
    Alert(u8),
    /// The connection was closed or reset without a word.
    Closed,
    /// Nothing useful arrived in time.
    Stalled,
    /// Not TLS; holds the first bytes.
    Garbage(Vec<u8>),
    /// The probe never got as far as sending its hello.
    Failed(String),
}

pub fn alert_name(code: u8) -> &'static str {
    match code {
        0 => "close_notify", 10 => "unexpected_message", 20 => "bad_record_mac", 22 => "record_overflow", 40 => "handshake_failure",
        42 => "bad_certificate", 47 => "illegal_parameter", 49 => "access_denied", 50 => "decode_error", 51 => "decrypt_error",
        70 => "protocol_version", 71 => "insufficient_security", 80 => "internal_error", 86 => "inappropriate_fallback",
        90 => "user_canceled", 109 => "missing_extension", 110 => "unsupported_extension", 112 => "unrecognized_name",
        115 => "unknown_psk_identity", 116 => "certificate_required", 120 => "no_application_protocol", _ => "unknown alert",
    }
}

/// Puts the server's answer together from whatever pieces the network delivers.
#[derive(Default)]
pub struct Reader {
    /// Stop after the ServerHello unless it is for this version and more follows in the clear.
    want: u16,
    raw: Vec<u8>,
    handshake: Vec<u8>,
    flight: Option<Flight>,
    /// Half an alert, in case the other half comes in the next record.
    half: Option<u8>,
    alert: Option<u8>,
}

impl Reader {
    pub fn new(want: u16) -> Self { Self { want, ..Default::default() } }

    /// Did the server agree to something without finishing its part?
    pub fn halfway(&self) -> bool { self.flight.is_some() }

    /// Add received bytes. Returns the answer once it is complete.
    pub fn feed(&mut self, data: &[u8]) -> Option<Answer> {
        self.raw.extend_from_slice(data);
        loop {
            // Wrong record types and versions show in the first two bytes.
            let head = self.raw.get(..2).unwrap_or(&self.raw);
            if !matches!(head, [] | [20..=23] | [20..=23, 3]) { return Some(self.garbage()); }
            let mut f = Fields(self.raw.get(3..)?);
            let len = f.num(2)?;
            if len > MAX_RECORD { return Some(self.garbage()); }
            let body = f.take(len)?.to_vec();
            let kind = self.raw[0];
            self.raw.drain(..5 + len);
            let done = match kind {
                21 => self.on_alert(&body),
                22 => self.on_handshake(&body),
                // Encrypted data cannot come before the ServerHello.
                23 if self.flight.is_none() => Some(Answer::Garbage(body.into_iter().take(64).collect())),
                _ => None,
            };
            if done.is_some() { return done; }
        }
    }

    /// The best answer after the connection ended, or after time ran out.
    pub fn end(mut self, stalled: bool) -> Answer {
        if let Some(f) = self.flight.take() { return Answer::Hello(Box::new(f)); }
        // Only warnings get this far. One that is followed by silence is not a refusal.
        match self.alert { _ if stalled => Answer::Stalled, Some(a) => Answer::Alert(a), None => Answer::Closed }
    }

    fn garbage(&self) -> Answer { Answer::Garbage(self.raw.iter().copied().take(64).collect()) }

    fn on_alert(&mut self, body: &[u8]) -> Option<Answer> {
        for &b in body {
            let Some(level) = self.half.take() else { self.half = Some(b); continue };
            self.alert = Some(b);
            // Warnings such as unrecognized_name do not end the handshake, but closing does.
            if level == 1 && b != 0 { continue; }
            return Some(match self.flight.take() {
                Some(f) => Answer::Hello(Box::new(Flight { alert: Some(b), ..f })),
                None => Answer::Alert(b),
            });
        }
        None
    }

    fn on_handshake(&mut self, body: &[u8]) -> Option<Answer> {
        self.handshake.extend_from_slice(body);
        loop {
            let mut f = Fields(&self.handshake);
            let (kind, len) = (f.num(1)?, f.num(3)?);
            if len > MAX_HANDSHAKE { return Some(Answer::Garbage(self.handshake.iter().copied().take(64).collect())); }
            let msg = f.take(len)?.to_vec();
            self.handshake.drain(..4 + len);
            match (kind, &mut self.flight) {
                (2, None) => {
                    let Some(f) = server_hello(&msg) else { return Some(Answer::Garbage(msg.into_iter().take(64).collect())) };
                    let last = f.version != self.want || f.version == TLS13;
                    self.flight = Some(f);
                    if last { break; }
                }
                (11, Some(f)) => f.certs = certificates(&msg),
                (12, Some(f)) => f.kx = key_exchange(&super::suites::name(f.suite), &msg).unwrap_or_default(),
                (13, Some(f)) => f.wants_client_cert = true,
                (14, Some(_)) => break,
                _ => {}
            }
        }
        self.flight.take().map(|f| Answer::Hello(Box::new(f)))
    }
}

fn server_hello(msg: &[u8]) -> Option<Flight> {
    let mut f = Fields(msg);
    let mut out = Flight { version: f.u16()?, ..Default::default() };
    let retry = f.take(32)? == RETRY;
    f.block(1)?;
    out.suite = f.u16()?;
    out.compression = f.num(1)? as u8;
    let mut exts = Fields(f.block(2).unwrap_or_default());
    while let (Some(kind), Some(data)) = (exts.u16(), exts.block(2)) {
        let mut d = Fields(data);
        match kind {
            16 => out.alpn = d.block(2).and_then(|l| Fields(l).block(1)).map(|p| crate::ui::short(&String::from_utf8_lossy(p), 40)),
            43 => out.version = d.u16()?,
            51 => out.kx = d.u16().map_or(Kx::Unknown, Kx::Group),
            0xFF01 => out.secure_renegotiation = true,
            _ => {}
        }
    }
    // A retry is as good as a yes: it already names the version, the suite and the group.
    if retry && out.version != TLS13 { return None; }
    Some(out)
}

fn certificates(msg: &[u8]) -> Vec<Vec<u8>> {
    let mut list = Fields(Fields(msg).block(3).unwrap_or_default());
    std::iter::from_fn(|| list.block(3)).filter(|c| !c.is_empty()).take(MAX_CERTS).map(<[u8]>::to_vec).collect()
}

/// Size of a big-endian number in bits, without leading zeros.
pub fn bits(n: &[u8]) -> usize {
    let zeros = n.iter().take_while(|b| **b == 0).count();
    n.get(zeros).map_or(0, |b| (n.len() - zeros) * 8 - b.leading_zeros() as usize)
}

fn key_exchange(suite: &str, msg: &[u8]) -> Option<Kx> {
    let mut f = Fields(msg);
    let kind = suite.split_once("_WITH_")?.0;
    if kind.contains("PSK") { f.block(2)?; } // identity hint
    if kind.contains("ECDH") {
        // Type 3 is a named curve; explicit curve parameters are long dead.
        return (f.num(1)? == 3).then(|| f.u16().map(Kx::Group))?;
    }
    if kind.contains("DH") { return f.block(2).map(|p| Kx::Dh(bits(p))); }
    if kind.contains("RSA_EXPORT") { return f.block(2).map(|n| Kx::Rsa(bits(n))); }
    None
}

#[cfg(test)]
mod tests {
    use super::super::suites::{self, TLS11};
    use super::*;

    fn msg(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![kind];
        block(&mut m, 3, |m| m.extend(body));
        m
    }
    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![kind, 3, 3];
        block(&mut r, 2, |r| r.extend(body));
        r
    }
    fn hello_body(version: u16, random: [u8; 32], suite: u16, exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut b = version.to_be_bytes().to_vec();
        b.extend(random);
        b.push(0);
        words(&mut b, &[suite]);
        b.push(0);
        if !exts.is_empty() { block(&mut b, 2, |b| for (k, d) in exts { ext(b, *k, |b| b.extend(*d)); }); }
        b
    }
    fn flight() -> Vec<Vec<u8>> {
        let mut certs = Vec::new();
        block(&mut certs, 3, |c| for x in [&[7; 300][..], &[8; 20]] { block(c, 3, |c| c.extend(x)); });
        let mut dh = Vec::new();
        for n in [&[0, 0, 0x80, 1, 2][..], &[2], &[9; 5]] { block(&mut dh, 2, |d| d.extend(n)); }
        vec![
            msg(2, &hello_body(TLS12, [5; 32], 0x009E, &[(0xFF01, &[0]), (16, b"\0\x03\x02h2")])),
            msg(11, &certs), msg(12, &dh), msg(13, &[]), msg(14, &[]),
        ]
    }
    fn want() -> Flight {
        Flight { version: TLS12, suite: 0x009E, secure_renegotiation: true, alpn: Some("h2".into()), kx: Kx::Dh(24), certs: vec![vec![7; 300], vec![8; 20]], wants_client_cert: true, ..Default::default() }
    }

    #[test]
    fn reads_any_slicing() {
        let all = flight().concat();
        // One big record, one record per message, and tiny records, each with odd TCP segments.
        for layout in [record(22, &all), flight().iter().flat_map(|m| record(22, m)).collect(), all.chunks(3).flat_map(|c| record(22, c)).collect::<Vec<u8>>()] {
            for size in [1, 2, 7, 1000, layout.len()] {
                let mut r = Reader::new(TLS12);
                let mut got = None;
                for c in layout.chunks(size) { assert!(got.is_none()); got = r.feed(c); }
                assert_eq!(got, Some(Answer::Hello(Box::new(want()))));
            }
        }
    }

    #[test]
    fn unfinished_and_refused() {
        let all = record(22, &flight()[0]);
        let mut r = Reader::new(TLS12);
        assert_eq!(r.feed(&all), None);
        assert!(matches!(r.end(true), Answer::Hello(f) if f.suite == 0x009E && f.alert.is_none()));
        // A fatal alert after the ServerHello means that the suite does not work.
        let mut r = Reader::new(TLS12);
        assert!(matches!(r.feed(&[all, record(21, &[2, 80])].concat()), Some(Answer::Hello(f)) if f.alert == Some(80)));
        let feed = |b: &[u8]| Reader::new(TLS12).feed(b);
        assert_eq!(feed(&record(21, &[2, 40])), Some(Answer::Alert(40)));
        // A warning is not the end, until nothing else comes.
        let mut r = Reader::new(TLS12);
        assert_eq!(r.feed(&record(21, &[1, 112])), None);
        assert_eq!(r.end(false), Answer::Alert(112));
        let mut r = Reader::new(TLS12);
        r.feed(&record(21, &[1, 112]));
        assert_eq!(r.end(true), Answer::Stalled);
        // Old versions may put the two bytes of an alert in two records.
        assert_eq!(feed(&[record(21, &[2]), record(21, &[]), record(21, &[70])].concat()), Some(Answer::Alert(70)));
        assert_eq!(feed(&[record(21, &[1]), record(21, &[112, 2]), record(21, &[40])].concat()), Some(Answer::Alert(40)));
        assert_eq!((Reader::new(TLS12).end(true), Reader::new(TLS12).end(false)), (Answer::Stalled, Answer::Closed));
        for junk in [&b"HTTP/1.1 400"[..], b"220 mx", b"\x16\x02", b"\x16\x03\x03\xff\xff", &record(23, b"x"), &record(22, &msg(2, b"short")), &record(22, &[2, 0xff, 0xff, 0xff])] {
            assert!(matches!(feed(junk), Some(Answer::Garbage(_))), "{junk:?}");
        }
    }

    #[test]
    fn tls13_versions() {
        let read = |b: Vec<u8>| Reader::new(TLS13).feed(&record(22, &msg(2, &b)));
        let v13: (u16, &[u8]) = (43, &[3, 4]);
        // The real version hides in an extension.
        assert!(matches!(read(hello_body(TLS12, [1; 32], 0x1301, &[v13, (51, &[0, 29, 0, 1, 9])])), Some(Answer::Hello(f)) if f.version == TLS13 && f.kx == Kx::Group(29)));
        assert!(matches!(read(hello_body(TLS12, RETRY, 0x1302, &[v13, (51, &[0, 23])])), Some(Answer::Hello(f)) if f.version == TLS13 && f.kx == Kx::Group(23)));
        // A server without 1.3 must not count, whatever it answers.
        assert!(matches!(read(hello_body(TLS12, [1; 32], 0x1301, &[])), Some(Answer::Hello(f)) if f.version == TLS12));
        assert!(matches!(read(hello_body(TLS12, RETRY, 0x1301, &[])), Some(Answer::Garbage(_))));
    }

    #[test]
    fn random_input_never_panics() {
        fastrand::seed(1);
        let good = record(22, &flight().concat());
        for i in 0..20_000 {
            let mut b = good.clone();
            for _ in 0..fastrand::usize(1..8) { let at = fastrand::usize(..if i % 2 == 0 { 80 } else { b.len() }); b[at] = fastrand::u8(..); }
            let mut r = Reader::new(TLS12);
            for c in b.chunks(fastrand::usize(1..200)) { if r.feed(c).is_some() { break; } }
            r.end(false);
        }
    }

    #[test]
    fn key_exchange_sizes() {
        let mut m = Vec::new();
        block(&mut m, 2, |m| m.extend([0xff; 64]));
        assert_eq!(key_exchange("TLS_DHE_RSA_WITH_X", &m), Some(Kx::Dh(512)));
        assert_eq!(key_exchange("TLS_RSA_EXPORT_WITH_X", &m), Some(Kx::Rsa(512)));
        assert_eq!(key_exchange("TLS_DHE_PSK_WITH_X", &[&[0, 1, 9][..], &m].concat()), Some(Kx::Dh(512)));
        assert_eq!(key_exchange("TLS_ECDHE_RSA_WITH_X", &[3, 0, 23, 65]), Some(Kx::Group(23)));
        assert_eq!(key_exchange("TLS_ECDHE_RSA_WITH_X", &[1, 0, 23]), None);
        assert_eq!((bits(&[]), bits(&[0, 0]), bits(&[0, 1]), bits(&[0x7f, 0xff])), (0, 0, 1, 15));
    }

    type Dissected = (u16, Vec<u16>, Vec<(u16, Vec<u8>)>);

    /// Take a hello apart with nothing but the specification in mind.
    fn dissect(h: &Hello) -> Dissected {
        let b = h.bytes();
        let mut f = Fields(&b);
        assert_eq!((f.num(1), f.num(1)), (Some(22), Some(3)));
        f.take(1).unwrap();
        let mut f = { let r = f.block(2).unwrap(); assert!(f.0.is_empty()); Fields(r) };
        assert_eq!(f.num(1), Some(1));
        let mut f = { let r = f.block(3).unwrap(); assert!(f.0.is_empty()); Fields(r) };
        let version = f.u16().unwrap();
        f.take(32).unwrap();
        assert!([0, 32].contains(&f.block(1).unwrap().len()));
        let list = f.block(2).unwrap().chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        assert_eq!(f.block(1).unwrap().last(), Some(&0));
        let mut exts = Vec::new();
        if !f.0.is_empty() {
            let mut e = Fields(f.block(2).unwrap());
            while !e.0.is_empty() { exts.push((e.u16().unwrap(), e.block(2).unwrap().to_vec())); }
        }
        assert!(f.0.is_empty());
        (version, list, exts)
    }

    #[test]
    fn hellos_are_well_formed() {
        let suites = suites::offer(TLS12);
        for version in suites::VERSIONS {
            for n in [1, 12, 64] {
                for sni in [None, Some("a.example"), Some("a-much-longer-name-for-a-server.department.example.com")] {
                    for plain in [false, true] {
                        if plain && version == TLS13 { continue; }
                        let h = Hello { version, suites: &suites[..n], sni, style: Style { plain, ffdhe: false }, ..Default::default() };
                        let (v, list, exts) = dissect(&h);
                        assert_eq!(v, version.min(TLS12));
                        assert_eq!(list[..n], suites[..n]);
                        let has = |k: u16| exts.iter().any(|e| e.0 == k);
                        assert_eq!(exts.is_empty(), version == SSL3 || (plain && sni.is_none() && version < TLS12));
                        // One way or the other, secure renegotiation is always announced.
                        assert!(has(0xFF01) != list.contains(&RENEGOTIATION_SCSV));
                        assert_eq!((has(43), has(13)), (version == TLS13, version >= TLS12));
                        assert_eq!(has(0), sni.is_some() && version != SSL3);
                        let len = h.bytes().len() - 5;
                        assert!(version == SSL3 || !(256..512).contains(&len), "{len}");
                    }
                }
            }
        }
        let (_, _, e) = dissect(&Hello { version: TLS11, suites: &suites[..2], alpn: &["h2", "x"], ..Default::default() });
        assert!(e.contains(&(16, b"\0\x05\x02h2\x01x".to_vec())));
        let (_, _, e) = dissect(&Hello { version: TLS13, or_lower: true, suites: &[0x1301], ..Default::default() });
        assert!(e.contains(&(43, vec![8, 3, 4, 3, 3, 3, 2, 3, 1])));
        let (_, _, e) = dissect(&Hello { version: TLS13, groups: Some(&[23]), suites: &[0x1301], ..Default::default() });
        assert!(e.contains(&(51, vec![0, 0])) && e.contains(&(10, vec![0, 2, 0, 23])));
    }
}

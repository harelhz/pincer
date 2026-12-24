//! Turns what was seen into findings and one grade.
//!
//! The grade starts at A+ and drops to the worst rule that applies:
//!
//! - **F**: NULL, anonymous, export, RC2 or single DES suites; a DH group or RSA key below 1024 bits; an MD5 (or older) signature
//!   (anonymous suites only count as B on port 25, where the alternative is plain text)
//! - **D**: SSLv3 is accepted
//! - **C**: RC4; TLS compression; nothing newer than TLS 1.1
//! - **B**: TLS 1.0 or 1.1; 64-bit block ciphers; a DH group or RSA key below 2048 bits; a curve or
//!   ECDSA key below 224 bits;
//!   a SHA-1 signature; no secure renegotiation; no suite with forward secrecy
//! - **A**: suites marked weak for other reasons, such as CBC mode or static RSA; no TLS 1.3; no
//!   downgrade signal; a server that fails on modern hellos; a certificate that could not be read
//! - **T**: the configuration earns an A or A+, but clients cannot trust the certificate
//!
//! A certificate problem next to a worse grade keeps the worse letter; the finding still tells.
use super::cert::{Leaf, NameCheck, Trust};
use super::probe::{Extras, Found, can_downgrade};
use super::suites::{self, Kx, SSL3, Strength, TLS12, TLS13};
use crate::report::{Finding, Severity};
use Severity::{High, Info, Low, Medium};

const DAY: i64 = 86_400;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Grade { APlus, A, B, C, D, F }

impl Grade {
    pub fn name(self) -> &'static str {
        match self { Self::APlus => "A+", Self::A => "A", Self::B => "B", Self::C => "C", Self::D => "D", Self::F => "F" }
    }
}

/// A certificate the server uses, and what clients will think of it.
pub struct Judged { pub leaf: Leaf, pub trust: Trust, pub name: NameCheck }

pub struct Input<'a> {
    pub at: &'a str,
    /// What clients connect to, and whether that is only an address.
    pub host: &'a str,
    pub by_address: bool,
    pub found: &'a [Found],
    pub extras: &'a Extras,
    pub certs: &'a [Judged],
    /// Why there is no certificate to judge, although the server has one.
    pub unread: Option<&'a str>,
    pub now: i64,
    /// Mail between servers, where TLS is optional and senders rarely check certificates.
    pub relay: bool,
    /// The server fails on hellos that offer TLS 1.3 along with older versions.
    pub intolerant: bool,
}

pub fn days(n: i64) -> String { if n == 1 { "1 day".into() } else { format!("{n} days") } }

/// The first few names, and how many more there are.
fn some(names: &[String]) -> String {
    let head = names.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > 4 { format!("{head} and {} more", names.len() - 4) } else { head }
}

pub struct Verdict {
    pub grade: String,
    /// What keeps the grade from being better.
    pub why: Vec<String>,
    pub findings: Vec<Finding>,
}

pub fn judge(i: &Input) -> Verdict {
    let mut caps: Vec<(Grade, String)> = Vec::new();
    let mut out = Vec::new();
    let mut add = |cap: Grade, sev, title: &str, detail: String, fix: &str| {
        caps.push((cap, title.to_string()));
        out.push(Finding::new(sev, "tls", title, detail, i.at).fix(fix));
    };
    let has = |v: u16| i.found.iter().any(|f| f.version == v);
    let newest = i.found.last().map_or(0, |f| f.version);

    // Every accepted suite once, with the versions that take it.
    let mut suites: Vec<(String, Kx)> = Vec::new();
    for a in i.found.iter().flat_map(|f| &f.suites) {
        let s = (suites::name(a.suite), a.kx);
        if !suites.contains(&s) { suites.push(s); }
    }
    let flawed = |what: &[&str]| {
        let mut l: Vec<String> = suites.iter().filter(|s| suites::flaw(&s.0).is_some_and(|f| what.contains(&f.1))).map(|s| s.0.clone()).collect();
        l.dedup();
        l
    };

    if has(SSL3) {
        let cbc = i.found.iter().any(|f| f.version == SSL3 && f.suites.iter().any(|a| suites::name(a.suite).contains("_CBC_")));
        let why = if cbc { "Someone on the network path can decrypt parts of the traffic (POODLE, CVE-2014-3566)." } else { "SSLv3 is broken by design and forbidden by RFC 7568." };
        add(Grade::D, High, "SSLv3 is accepted", why.into(), "Disable SSLv3 and offer only TLS 1.2 and 1.3.");
    }
    let old: Vec<String> = i.found.iter().filter(|f| (SSL3 + 1..TLS12).contains(&f.version)).map(|f| suites::version_name(f.version).to_string()).collect();
    if !old.is_empty() {
        add(Grade::B, Low, "Deprecated TLS versions are accepted", format!("{} (deprecated by RFC 8996)", old.join(" and ")), "Offer only TLS 1.2 and 1.3.");
    }
    if (SSL3..TLS12).contains(&newest) {
        add(Grade::C, Medium, "TLS 1.2 is not supported", format!("The newest version is {}, which current clients refuse.", suites::version_name(newest)), "Upgrade the TLS library and enable TLS 1.2 and 1.3.");
    }

    for (flaws, cap, sev, title, why) in [
        (&["no encryption"][..], Grade::F, High, "Cipher suites without encryption are accepted", "Traffic can be read by anyone on the path"),
        (&["no authentication"], Grade::F, High, "Anonymous cipher suites are accepted", "The server does not prove who it is, so connections can be intercepted"),
        (&["export-grade key"], Grade::F, High, "Export-grade cipher suites are accepted", "Keys this short are broken within hours, and other clients can be pushed down to them (FREAK, Logjam)"),
        (&["obsolete cipher"], Grade::F, High, "Obsolete cipher suites are accepted", "Keys of 56 bits or less can be found by brute force"),
        (&["RC4"], Grade::C, Medium, "RC4 is accepted", "Its output is biased enough to recover repeated secrets such as cookies (CVE-2015-2808)"),
        (&["64-bit blocks"], Grade::B, Low, "Ciphers with 64-bit blocks are accepted", "Very long connections leak data (Sweet32, CVE-2016-2183)"),
    ] {
        let l = flawed(flaws);
        let (cap, sev, why) = if i.relay && flaws == ["no authentication"] {
            (Grade::B, Low, "Senders that do not check certificates may use them, which is normal for mail servers and still better than plain text")
        } else { (cap, sev, why) };
        if !l.is_empty() { add(cap, sev, title, format!("{why}: {}", some(&l)), "Allow only suites with ephemeral keys and AES-GCM or ChaCha20-Poly1305."); }
    }
    let static_keys: Vec<String> = suites.iter().map(|s| &s.0).filter(|n| !suites::forward_secret(n)).cloned().collect();
    if !suites.is_empty() && static_keys.len() == suites.len() {
        add(Grade::B, Medium, "No forward secrecy", "Every suite uses the long-term key, so a leaked key opens all recorded traffic.".into(), "Enable the ECDHE suites, and TLS 1.3.");
    }

    // The smallest parameters seen. Export suites have to use short ones and are reported above.
    let dh = suites.iter().filter(|s| !s.0.contains("EXPORT")).filter_map(|s| match s.1 { Kx::Dh(b) => Some(b), _ => None }).min().unwrap_or(usize::MAX);
    if dh.div_ceil(8) < 256 {
        let (cap, sev) = if dh < 1024 { (Grade::F, High) } else { (Grade::B, Medium) };
        add(cap, sev, "Diffie-Hellman group is too small", format!("The server uses a {dh}-bit prime. {}", if dh < 1024 { "That is within reach of an ordinary attacker (Logjam, CVE-2015-4000)." } else { "Groups of 1024 bits are within reach of well-funded attackers (Logjam)." }),
            "Use a group of at least 2048 bits, such as ffdhe2048, or only ECDHE.");
    }
    let curve = suites.iter().filter_map(|s| match s.1 { Kx::Group(g) => Some(suites::group(g)).filter(|g| (1..224).contains(&g.1)), _ => None }).min_by_key(|g| g.1);
    if let Some((name, _)) = curve { add(Grade::B, Medium, "Elliptic curve is too small", format!("The server uses {name}."), "Use X25519 or P-256."); }

    let packed: Vec<&str> = i.found.iter().filter(|f| f.compression).map(|f| suites::version_name(f.version)).collect();
    if !packed.is_empty() {
        add(Grade::C, Medium, "TLS compression is enabled", format!("Secrets sent next to attacker-controlled data can be guessed from the size (CRIME, CVE-2012-4929). Seen in {}.", packed.join(", ")), "Turn TLS compression off.");
    }
    if i.found.iter().any(|f| f.version < TLS13 && !f.secure_renegotiation) {
        add(Grade::B, Low, "Secure renegotiation is not supported", "The server lacks RFC 5746. If it also lets clients renegotiate, which was not tested, others can inject data in front of a session (CVE-2009-3555).".into(), "Upgrade the TLS library.");
    }
    if can_downgrade(i.found) && i.extras.fallback_scsv == Some(false) {
        add(Grade::A, Low, "No protection against version downgrades", "The server ignores TLS_FALLBACK_SCSV, so clients that retry with older versions can be pushed down to them.".into(), "Disable versions below TLS 1.2, or upgrade the TLS library.");
    }
    let picky = |s: &(String, Kx)| suites::weakness(&s.0, s.1).is_some_and(|w| w.0 == Strength::Insecure);
    if i.found.iter().any(|f| f.server_order == Some(false)) && suites.iter().any(picky) && !suites.iter().all(picky) {
        add(Grade::A, Low, "Clients may pick insecure suites", "The server follows the client's order although it also has better suites.".into(), "Remove the insecure suites, or make the server's order count.");
    }

    if i.intolerant {
        add(Grade::A, Low, "Server fails on modern handshakes", "It breaks off when a client offers TLS 1.3 along with older versions, as browsers do, instead of choosing one.".into(), "Upgrade the TLS library or the load balancer in front of it.");
    }

    let mut trusted = true;
    for c in i.certs { trusted &= certificate(i, c, &mut add); }
    if let Some(why) = i.unread {
        add(Grade::A, Info, "Certificate could not be read", format!("Its dates, names and issuer were not checked: {why}"), "");
    }

    if newest != TLS13 { caps.push((Grade::A, "no TLS 1.3".into())); }
    let mut weak: Vec<&str> = suites.iter().filter_map(|s| suites::weakness(&s.0, s.1)).map(|w| w.1).collect();
    weak.sort_unstable();
    weak.dedup();
    if !weak.is_empty() { caps.push((Grade::A, format!("weak suites ({})", weak.join(", ")))); }
    if newest == TLS12 { out.push(Finding::new(Info, "tls", "TLS 1.3 is not supported", "TLS 1.2 is still fine; 1.3 is faster and leaves less to configure.", i.at).fix("Enable TLS 1.3 when the software allows it.")); }
    let worst = caps.iter().map(|c| c.0).max().unwrap_or(Grade::APlus);
    let grade = if !trusted && worst <= Grade::A { "T" } else { worst.name() };
    let mut why: Vec<String> = if worst == Grade::APlus { Vec::new() } else { caps.into_iter().filter(|c| c.0 == worst).map(|c| c.1).collect() };
    // T is about nothing but the certificate.
    if grade == "T" { why.retain(|w| w.starts_with("Certificate")); }
    why.dedup();
    Verdict { grade: grade.into(), why, findings: out }
}

/// Report certificate problems. Returns whether clients can trust it.
fn certificate(i: &Input, c: &Judged, add: &mut impl FnMut(Grade, Severity, &str, String, &str)) -> bool {
    let (l, who) = (&c.leaf, format!("{} ({})", c.leaf.title(), c.leaf.key));
    let mut ok = true;
    let left = l.until.saturating_sub(i.now);
    // Automatic renewal starts when a third of the lifetime is left, so short-lived ones are fine until then.
    let life = l.until.saturating_sub(l.from);
    if left < 0 {
        ok = false;
        add(Grade::A, Medium, "Certificate has expired", format!("{who} ended on {}, {} ago.", l.last_day, days(left.saturating_neg() / DAY)), "Renew the certificate and automate the renewal.");
    } else if l.from > i.now {
        ok = false;
        add(Grade::A, Medium, "Certificate is not valid yet", format!("{who} starts on {}.", l.first_day), "Check the clocks, or install a certificate that is already valid.");
    } else if left < 30 * DAY {
        let (sev, note) = if left < life / 3 { (Low, String::new()) } else { (Info, format!(" It is made for only {} days, so it is probably renewed automatically.", life / DAY)) };
        add(Grade::APlus, sev, "Certificate expires soon", format!("{who} ends on {}, in {}.{note}", l.last_day, days(left / DAY)), "Renew the certificate and automate the renewal.");
    }
    if l.cert.self_signed {
        ok = false;
        add(Grade::A, Medium, "Certificate is self-signed", format!("{who} vouches for itself, so clients cannot tell the server from an impostor."), "Install a certificate from a CA that the clients trust.");
    } else if let Trust::No(why) = &c.trust {
        ok = false;
        add(Grade::A, Low, "Certificate is not publicly trusted", format!("{who}, issued by {}: {why}. This is fine if all clients have the private CA installed.", l.cert.issuer), "Send the full chain, or use a CA that the clients trust.");
    }
    let names = if l.cert.names.is_empty() { "no names".into() } else { some(&l.cert.names) };
    match c.name {
        // Few certificates list addresses, and nobody expects them to.
        NameCheck::Mismatch | NameCheck::CommonNameOnly if i.by_address =>
            add(Grade::APlus, Info, "Certificate does not list this address", format!("{who} covers {names}. Audit the server by name, or with --sni, to check that."), ""),
        NameCheck::Mismatch => {
            ok = false;
            add(Grade::A, Medium, "Certificate is for another name", format!("{who} covers {names}, not {}.", i.host), "Issue a certificate that lists this name, or configure it for this name.");
        }
        NameCheck::CommonNameOnly => {
            ok = false;
            add(Grade::A, Low, "Certificate has no subject alternative name", format!("{who} names {} only as its common name, which browsers ignore.", i.host), "Reissue the certificate with a subjectAltName.");
        }
        NameCheck::Match => {}
    }
    // Keys of 2047 bits come from sloppy generators and count as 2048.
    if let Some(b) = l.rsa_bits && b.div_ceil(8) < 256 {
        let (cap, sev) = if b.div_ceil(8) < 128 { (Grade::F, High) } else { (Grade::B, Medium) };
        add(cap, sev, "RSA key is too short", format!("{who} has a {b}-bit key; 2048 bits are the minimum."), "Create a new key with at least 2048 bits, or an ECDSA P-256 key.");
    }
    if l.key == "ECDSA P-192" {
        add(Grade::B, Medium, "ECDSA key is too short", format!("{who} has a 192-bit key; 256 bits are the usual minimum."), "Create a new ECDSA P-256 key.");
    }
    if let Some(h) = l.broken_hash {
        // Nobody relies on the signature of a self-signed certificate.
        let (cap, sev) = match (h, l.cert.self_signed) { (_, true) => (Grade::A, Low), ("SHA-1", _) => (Grade::B, Medium), _ => (Grade::F, High) };
        add(cap, sev, &format!("Certificate is signed with {h}"), format!("{who} uses {}. Collisions in {h} make forged certificates possible.", l.signature), "Reissue the certificate with SHA-256.");
    }
    ok
}

/// Kept apart from the judgement so that the report also says what is fine.
pub fn features(found: &[Found], x: &Extras) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let known: Vec<_> = found.iter().filter_map(|f| f.server_order.map(|o| (f.version, o))).collect();
    if !known.is_empty() {
        let list = |want: bool| known.iter().filter(|k| k.1 == want).map(|k| suites::version_name(k.0)).collect::<Vec<_>>().join(", ");
        out.push(("Suite order", match (known.iter().any(|k| k.1), known.iter().any(|k| !k.1)) {
            (true, false) => "server decides".into(),
            (false, _) => "client decides".into(),
            _ => format!("server decides in {}; client in {}", list(true), list(false)),
        }));
    }
    if !x.alpn.is_empty() { out.push(("ALPN", x.alpn.join(", "))); }
    let groups: Vec<u16> = found.iter().flat_map(|f| f.groups.clone()).collect();
    if !groups.is_empty() { out.push(("TLS 1.3 groups", groups.iter().map(|g| suites::group(*g).0).collect::<Vec<_>>().join(", "))); }
    let old: Vec<_> = found.iter().filter(|f| f.version < TLS13).collect();
    if !old.is_empty() {
        out.push(("Secure renegotiation", if old.iter().all(|f| f.secure_renegotiation) { "supported" } else { "not supported" }.into()));
        out.push(("Compression", if old.iter().any(|f| f.compression) { "enabled" } else { "off" }.into()));
    }
    if let Some(yes) = x.fallback_scsv { out.push(("Downgrade signal", if yes { "respected" } else { "ignored" }.into())); }
    if old.iter().any(|f| f.wants_client_cert) { out.push(("Client certificate", "requested".into())); }
    out
}

#[cfg(test)]
mod tests {
    use super::super::probe::Accepted;
    use super::super::suites::TLS10;
    use super::*;

    fn found(version: u16, list: &[(u16, Kx)]) -> Found {
        let suites = list.iter().map(|&(suite, kx)| Accepted { suite, kx }).collect();
        Found { version, suites, secure_renegotiation: version != TLS13, server_order: Some(true), ..Default::default() }
    }
    fn good_cert() -> Judged {
        let leaf = Leaf { key: "RSA 2048".into(), rsa_bits: Some(2048), from: 0, until: 365 * DAY, ..Default::default() };
        Judged { leaf, trust: Trust::Public, name: NameCheck::Match }
    }
    fn run(found: &[Found], certs: &[Judged]) -> (String, Vec<String>) {
        let i = Input { at: "h:443", host: "h", by_address: false, found, extras: &Extras { fallback_scsv: Some(true), ..Default::default() }, certs, unread: None, now: 100 * DAY, relay: false, intolerant: false };
        let v = judge(&i);
        (v.grade, v.findings.into_iter().map(|f| f.title).collect())
    }
    const X: Kx = Kx::Group(29);
    fn modern() -> Vec<Found> { vec![found(TLS12, &[(0xC02F, X), (0xCCA8, X)]), found(TLS13, &[(0x1301, X), (0x1302, X)])] }

    #[test]
    fn good_servers_get_no_findings() {
        assert_eq!(run(&modern(), &[good_cert()]), ("A+".into(), vec![]));
        assert_eq!(run(&modern()[1..], &[good_cert()]), ("A+".into(), vec![]));
        assert_eq!(run(&modern()[..1], &[good_cert()]), ("A".into(), vec!["TLS 1.3 is not supported".into()]));
    }

    #[test]
    fn each_rule_caps_the_grade() {
        let with = |version, suite, kx| { let mut m = modern(); if version == TLS12 { m[0].suites.push(Accepted { suite, kx }); } else { m.insert(0, found(version, &[(suite, kx)])); } run(&m, &[good_cert()]).0 };
        assert_eq!(with(TLS12, 0xC013, X), "A"); // CBC
        assert_eq!(with(TLS12, 0x009C, Kx::Unknown), "A"); // static RSA
        assert_eq!(with(TLS12, 0x000A, Kx::Unknown), "B"); // 3DES
        assert_eq!(with(TLS12, 0x009E, Kx::Dh(2048)), "A+");
        assert_eq!(with(TLS12, 0x009E, Kx::Dh(1024)), "B");
        assert_eq!(with(TLS12, 0x009E, Kx::Dh(768)), "F");
        assert_eq!(with(TLS10, 0xC013, X), "B");
        assert_eq!(with(TLS12, 0x0005, Kx::Unknown), "C"); // RC4
        assert_eq!(with(SSL3, 0x002F, Kx::Unknown), "D");
        for s in [0x0002, 0x0018, 0x0003, 0x0009] { assert_eq!(with(TLS12, s, Kx::Unknown), "F", "{s:x}"); }
        assert_eq!(run(&[found(TLS10, &[(0xC013, X)])], &[good_cert()]).0, "C");
        let mut m = modern();
        m[0].compression = true;
        assert_eq!(run(&m, &[good_cert()]).0, "C");
        m[0].compression = false;
        m[0].secure_renegotiation = false;
        assert_eq!(run(&m, &[good_cert()]).0, "B");
    }

    #[test]
    fn mail_relays_may_be_anonymous() {
        let mut m = modern();
        m[0].suites.push(Accepted { suite: 0xC018, kx: X });
        let x = Extras { fallback_scsv: Some(true), ..Default::default() };
        let certs = [good_cert()];
        for (relay, want) in [(true, ("B", Low)), (false, ("F", High))] {
            let v = judge(&Input { at: "h:25", host: "h", by_address: false, found: &m, extras: &x, certs: &certs, unread: None, now: 100 * DAY, relay, intolerant: false });
            assert_eq!((v.grade.as_str(), v.findings[0].severity), want);
            assert_eq!((v.why.len(), v.findings[0].title.as_str()), (1, "Anonymous cipher suites are accepted"));
        }
    }

    #[test]
    fn grades_say_why() {
        let why = |found: &[Found], cert: Judged| {
            let x = Extras { fallback_scsv: Some(true), ..Default::default() };
            judge(&Input { at: "h", host: "h", by_address: false, found, extras: &x, certs: &[cert], unread: None, now: 100 * DAY, relay: false, intolerant: false }).why
        };
        assert!(why(&modern(), good_cert()).is_empty());
        assert_eq!(why(&[found(TLS12, &[(0xC013, X), (0x002F, Kx::Unknown)])], good_cert()), ["no TLS 1.3", "weak suites (CBC mode, no forward secrecy)"]);
        assert_eq!(why(&[found(TLS12, &[(0xC02F, X), (0x0005, Kx::Unknown)])], good_cert()), ["RC4 is accepted"]);
        let mut old = good_cert();
        old.leaf.until = 0;
        // T is only ever about the certificate.
        assert_eq!(why(&modern()[..1], old), ["Certificate has expired"]);
    }

    #[test]
    fn certificates_and_trust() {
        let cert = |f: &dyn Fn(&mut Judged)| { let mut c = good_cert(); f(&mut c); run(&modern(), &[c]) };
        let one = |g: &str, t: &str| (g.to_string(), vec![t.to_string()]);
        assert_eq!(cert(&|c| c.leaf.until = 50 * DAY), one("T", "Certificate has expired"));
        assert_eq!(cert(&|c| c.leaf.from = 101 * DAY), one("T", "Certificate is not valid yet"));
        assert_eq!(cert(&|c| c.leaf.until = 110 * DAY), one("A+", "Certificate expires soon"));
        assert_eq!(cert(&|c| c.leaf.cert.self_signed = true), one("T", "Certificate is self-signed"));
        assert_eq!(cert(&|c| c.trust = Trust::No("x".into())), one("T", "Certificate is not publicly trusted"));
        assert_eq!(cert(&|c| c.trust = Trust::Unknown("x".into())), ("A+".into(), vec![]));
        assert_eq!(cert(&|c| c.name = NameCheck::Mismatch), one("T", "Certificate is for another name"));
        assert_eq!(cert(&|c| c.leaf.rsa_bits = Some(2047)).0, "A+");
        assert_eq!(cert(&|c| c.leaf.rsa_bits = Some(1024)), one("B", "RSA key is too short"));
        assert_eq!(cert(&|c| c.leaf.rsa_bits = Some(512)).0, "F");
        assert_eq!(cert(&|c| c.leaf.broken_hash = Some("SHA-1")), one("B", "Certificate is signed with SHA-1"));
        assert_eq!(cert(&|c| c.leaf.broken_hash = Some("MD5")).0, "F");
        assert_eq!(cert(&|c| c.leaf.key = "ECDSA P-192".into()), one("B", "ECDSA key is too short"));
        // A bad configuration keeps its letter even if the certificate is bad as well.
        let mut bad = good_cert();
        bad.name = NameCheck::Mismatch;
        assert_eq!(run(&[found(TLS12, &[(0x0005, Kx::Unknown), (0xC02F, X)])], &[bad]).0, "C");
    }
}

//! Certificates: parsing, name matching, trust, and fetching them from TLS 1.3 servers.
use super::probe::{Endpoint, unless_stopped};
use super::wire::{MAX_CERTS, SIGNATURES, bits};
use crate::report::Cert;
use crate::ui::{clean, short};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::client::verify_server_cert_signed_by_trust_anchor;
use tokio_rustls::rustls::crypto::{CryptoProvider, ring};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::server::ParsedCertificate;
use tokio_rustls::rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme, version};
use x509_parser::objects::{oid_registry, oid2sn};
use x509_parser::prelude::*;
use x509_parser::public_key::RSAPublicKey;
use x509_parser::signature_algorithm::SignatureAlgorithm;

const MAX_NAMES: usize = 200;
/// Longest distinguished name worth keeping. A server can send kilobytes of it.
const MAX_DN: usize = 200;

/// The server's own certificate, taken apart.
#[derive(Clone, Debug, Default)]
pub struct Leaf {
    pub cert: Cert,
    /// "RSA 2048", "ECDSA P-256", "Ed25519"
    pub key: String,
    pub rsa_bits: Option<usize>,
    /// "SHA-256 with RSA"
    pub signature: String,
    /// "MD5" or "SHA-1" when the signature relies on one of them.
    pub broken_hash: Option<&'static str>,
    pub from: i64,
    pub until: i64,
    /// The same as dates: `2026-12-24`.
    pub first_day: String,
    pub last_day: String,
    pub dns: Vec<String>,
    pub ips: Vec<IpAddr>,
    pub common_name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameCheck {
    Match,
    /// Only the legacy common name fits, which today's clients ignore.
    CommonNameOnly,
    Mismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trust { Public, No(String), Unknown(String) }

impl Leaf {
    pub fn parse(der: &[u8]) -> Option<Self> {
        let (_, c) = X509Certificate::from_der(der).ok()?;
        let (mut dns, mut ips) = (Vec::new(), Vec::new());
        if let Ok(Some(san)) = c.subject_alternative_name() {
            for n in san.value.general_names.iter().take(MAX_NAMES) {
                match n {
                    // Longer ones cannot be host names.
                    GeneralName::DNSName(d) if d.len() <= 255 => dns.push((*d).to_string()),
                    GeneralName::IPAddress(b) => ips.extend(
                        <[u8; 4]>::try_from(*b).map(IpAddr::from).or_else(|_| <[u8; 16]>::try_from(*b).map(IpAddr::from)),
                    ),
                    _ => {}
                }
            }
        }
        let (key, rsa_bits) = key(&c);
        let (signature, broken_hash) = signature(&c.signature_algorithm);
        let v = c.validity();
        let day = |t: &ASN1Time| t.to_datetime().date().to_string();
        Some(Self {
            cert: Cert {
                subject: short(&c.subject().to_string(), MAX_DN),
                issuer: short(&c.issuer().to_string(), MAX_DN),
                names: dns.iter().map(|d| clean(d)).chain(ips.iter().map(IpAddr::to_string)).collect(),
                not_after: v.not_after.to_string(),
                expired: v.not_after < ASN1Time::now(),
                self_signed: self_signed(&c),
            },
            key, rsa_bits, signature, broken_hash,
            from: v.not_before.timestamp(),
            until: v.not_after.timestamp(),
            first_day: day(&v.not_before),
            last_day: day(&v.not_after),
            common_name: c.subject().iter_common_name().last().and_then(|n| n.as_str().ok()).unwrap_or_default().to_string(),
            dns, ips,
        })
    }

    /// What to call it. Modern certificates often have nothing but alternative names.
    pub fn title(&self) -> String {
        if !self.cert.subject.is_empty() { return self.cert.subject.clone(); }
        self.cert.names.first().cloned().unwrap_or_else(|| "a certificate without any name".into())
    }

    /// Does the certificate cover this host name or IP address (RFC 9525)?
    pub fn covers(&self, host: &str) -> NameCheck {
        let (ok, cn) = match host.parse::<IpAddr>() {
            // An address has to be listed as an address; wildcards and DNS entries do not count.
            Ok(ip) => (self.ips.contains(&ip), self.common_name == host),
            Err(_) => (self.dns.iter().any(|p| dns_match(p, host)), dns_match(&self.common_name, host)),
        };
        if ok { return NameCheck::Match; }
        // Clients that still look at the common name only do so when there are no other names.
        if cn && self.dns.is_empty() && self.ips.is_empty() { NameCheck::CommonNameOnly } else { NameCheck::Mismatch }
    }
}

/// `*` stands for exactly one whole label on the left, and never for a top-level domain.
fn dns_match(pattern: &str, host: &str) -> bool {
    let norm = |s: &str| s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    let (p, h) = (norm(pattern), norm(host));
    match p.strip_prefix("*.") {
        Some(rest) => rest.contains('.') && h.split_once('.').is_some_and(|(label, r)| !label.is_empty() && r == rest),
        None => !p.is_empty() && p == h,
    }
}

/// Same name on both ends, unless the key identifiers show that another key signed it.
fn self_signed(c: &X509Certificate) -> bool {
    let (mut own, mut signer) = (None, None);
    for e in c.extensions() {
        match e.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(k) => own = Some(k.0),
            ParsedExtension::AuthorityKeyIdentifier(a) => signer = a.key_identifier.as_ref().map(|k| k.0),
            _ => {}
        }
    }
    c.subject().as_raw() == c.issuer().as_raw() && !matches!((own, signer), (Some(a), Some(b)) if a != b)
}

fn key(c: &X509Certificate) -> (String, Option<usize>) {
    let spki = c.public_key();
    let id = spki.algorithm.algorithm.to_id_string();
    let raw = &*spki.subject_public_key.data;
    match id.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => match RSAPublicKey::from_der(raw) {
            Ok((_, k)) => { let n = bits(k.modulus); (format!("RSA {n}"), Some(n)) }
            Err(_) => ("RSA".into(), None),
        },
        "1.2.840.10045.2.1" => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
            let name = match curve.as_str() {
                "1.2.840.10045.3.1.1" => "P-192", "1.3.132.0.33" => "P-224", "1.2.840.10045.3.1.7" => "P-256", "1.3.132.0.34" => "P-384",
                "1.3.132.0.35" => "P-521", "1.3.132.0.10" => "secp256k1", _ => "on an unusual curve",
            };
            (format!("ECDSA {name}"), None)
        }
        "1.3.101.112" => ("Ed25519".into(), None),
        "1.3.101.113" => ("Ed448".into(), None),
        "1.2.840.10040.4.1" => ("DSA".into(), None),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44".into(), None),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65".into(), None),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87".into(), None),
        _ => (short(&id, 60), None),
    }
}

/// Readable name of a signature algorithm, and the hash if it is a broken one.
fn signature(a: &AlgorithmIdentifier) -> (String, Option<&'static str>) {
    let id = a.algorithm.to_id_string();
    let (name, bad) = match id.as_str() {
        "1.2.840.113549.1.1.2" => ("MD2 with RSA", Some("MD2")),
        "1.2.840.113549.1.1.3" => ("MD4 with RSA", Some("MD4")),
        "1.2.840.113549.1.1.4" | "1.3.14.3.2.3" => ("MD5 with RSA", Some("MD5")),
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => ("SHA-1 with RSA", Some("SHA-1")),
        "1.2.840.10045.4.1" => ("ECDSA with SHA-1", Some("SHA-1")),
        "1.2.840.10040.4.3" | "1.3.14.3.2.27" => ("DSA with SHA-1", Some("SHA-1")),
        "1.2.840.113549.1.1.10" => match SignatureAlgorithm::try_from(a) {
            // The hash defaults to SHA-1 when the parameters leave it out.
            Ok(SignatureAlgorithm::RSASSA_PSS(p)) if p.hash_algorithm_oid().to_id_string() == "1.3.14.3.2.26" => ("RSA-PSS with SHA-1", Some("SHA-1")),
            _ => ("RSA-PSS", None),
        },
        "1.2.840.113549.1.1.11" => ("SHA-256 with RSA", None),
        "1.2.840.113549.1.1.12" => ("SHA-384 with RSA", None),
        "1.2.840.113549.1.1.13" => ("SHA-512 with RSA", None),
        "1.2.840.10045.4.3.2" => ("ECDSA with SHA-256", None),
        "1.2.840.10045.4.3.3" => ("ECDSA with SHA-384", None),
        "1.2.840.10045.4.3.4" => ("ECDSA with SHA-512", None),
        "1.3.101.112" => ("Ed25519", None),
        "1.3.101.113" => ("Ed448", None),
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => ("ML-DSA", None),
        _ => (oid2sn(&a.algorithm, oid_registry()).unwrap_or(""), None),
    };
    (if name.is_empty() { short(&id, 60) } else { name.into() }, bad)
}

/// Deprecated upstream for its lack of post-quantum algorithms, which does not
/// matter here: no secret is ever sent over these connections.
#[allow(deprecated)]
fn provider() -> CryptoProvider { ring::default_provider() }

/// Can the chain be followed to a root that browsers ship? Dates and names of the
/// server's own certificate are judged elsewhere, so they do not matter here.
pub fn trust(chain: &[Vec<u8>], leaf: &Leaf, now: i64) -> Trust {
    static ROOTS: LazyLock<RootCertStore> = LazyLock::new(|| RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() });
    trust_in(&ROOTS, chain, leaf, now)
}

fn trust_in(roots: &RootCertStore, chain: &[Vec<u8>], leaf: &Leaf, now: i64) -> Trust {
    if leaf.cert.self_signed { return Trust::No("it is self-signed".into()); }
    let certs: Vec<CertificateDer> = chain.iter().map(|c| CertificateDer::from(c.as_slice())).collect();
    let Some((own, others)) = certs.split_first() else { return Trust::Unknown("no certificate".into()) };
    let when = now.min(leaf.until).max(leaf.from).max(0) as u64;
    let checked = ParsedCertificate::try_from(own).and_then(|c| {
        let algs = provider().signature_verification_algorithms.all;
        verify_server_cert_signed_by_trust_anchor(&c, roots, others, UnixTime::since_unix_epoch(Duration::from_secs(when)), algs)
    });
    match checked {
        Ok(()) => Trust::Public,
        Err(Error::InvalidCertificate(e)) => match e {
            CertificateError::UnknownIssuer => Trust::No(match chain.len() {
                1 => "no public CA is known to have issued it, and the server sends no intermediate certificate".into(),
                _ => "its chain does not lead to a public CA".into(),
            }),
            CertificateError::ExpiredContext { .. } | CertificateError::Expired => Trust::No("an intermediate certificate has expired".into()),
            CertificateError::BadSignature => Trust::No("a signature in its chain is wrong".into()),
            CertificateError::InvalidPurposeContext { .. } | CertificateError::InvalidPurpose => Trust::No("it was not issued for servers".into()),
            _ if leaf.broken_hash.is_some() => Trust::No("its signature uses a hash that clients no longer accept".into()),
            _ if let Some(h) = broken_ca(others) => Trust::No(format!("a CA certificate in its chain is signed with {h}, which clients no longer accept")),
            CertificateError::UnsupportedSignatureAlgorithmContext { .. } | CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. } =>
                Trust::Unknown("the chain uses a signature algorithm this check does not know".into()),
            e => Trust::No(format!("clients reject it ({})", short(&e.to_string(), 80))),
        },
        Err(e) => Trust::Unknown(short(&e.to_string(), 80)),
    }
}

/// A broken hash that the chain depends on. The signature of a root does not matter to anyone.
fn broken_ca(chain: &[CertificateDer]) -> Option<&'static str> {
    chain.iter().filter_map(|c| X509Certificate::from_der(c).ok()).filter(|(_, c)| c.subject().as_raw() != c.issuer().as_raw()).find_map(|(_, c)| signature(&c.signature_algorithm).1)
}

/// Takes any certificate, because the point is to look at it.
#[derive(Debug)]
struct AcceptAny(Vec<SignatureScheme>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { self.0.clone() }
}

/// Which kind of certificate to ask for, as servers may have one of each.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind { Any, Rsa, NotRsa }

/// Finish a real TLS 1.3 handshake, where the certificate and the ALPN choice are encrypted.
pub async fn fetch(ep: &Endpoint, kind: Kind, alpn: &[&str]) -> Result<Fetched, String> {
    let rsa = |s: &u16| matches!(s, 0x0201 | 0x0401 | 0x0501 | 0x0601 | 0x0804..=0x0806 | 0x0809..=0x080B);
    let schemes = SIGNATURES.iter().filter(|s| match kind { Kind::Any => true, Kind::Rsa => rsa(s), Kind::NotRsa => !rsa(s) }).map(|s| SignatureScheme::from(*s)).collect();
    let mut conf = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&version::TLS13]).map_err(|e| e.to_string())?
        .dangerous().with_custom_certificate_verifier(Arc::new(AcceptAny(schemes)))
        .with_no_client_auth();
    conf.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let name = match &ep.sni {
        Some(n) => ServerName::try_from(n.clone()).map_err(|e| e.to_string())?,
        None => ServerName::IpAddress(ep.addr.ip().into()),
    };
    let conf = Arc::new(conf);
    let mut last = String::new();
    for _ in 0..2 {
        if ep.overdue() { return Err("the server is too slow".into()); }
        match unless_stopped(shake(ep, conf.clone(), name.clone())).await? {
            Ok(r) => return Ok(r),
            // The server's last word. Anything else may be an accident.
            Err((e, true)) => return Err(e),
            Err((e, false)) => last = e,
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    Err(last)
}

type Fetched = (Vec<Vec<u8>>, Option<String>);

/// One full handshake. An error says whether the server really refused it.
async fn shake(ep: &Endpoint, conf: Arc<ClientConfig>, name: ServerName<'static>) -> Result<Fetched, (String, bool)> {
    let (s, _slot) = ep.connect().await.map_err(|e| (e, false))?;
    let s = tokio::time::timeout(ep.timeout, tokio_rustls::TlsConnector::from(conf).connect(name, s)).await
        .map_err(|_| ("no answer in time".to_string(), false))?
        .map_err(|e| (e.to_string(), e.kind() == std::io::ErrorKind::InvalidData))?;
    let conn = s.get_ref().1;
    let chain = conn.peer_certificates().unwrap_or_default().iter().take(MAX_CERTS).map(|c| c.to_vec()).collect();
    Ok((chain, conn.alpn_protocol().map(|p| short(&String::from_utf8_lossy(p), 40))))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &[u8] = include_bytes!("../../tests/data/tls/root.der");
    const INTER: &[u8] = include_bytes!("../../tests/data/tls/inter.der");
    const LEAF: &[u8] = include_bytes!("../../tests/data/tls/leaf.der");
    const OLD: &[u8] = include_bytes!("../../tests/data/tls/old.der");
    const NOW: i64 = 1_800_000_000;

    #[test]
    fn wildcards() {
        for (p, h) in [("a.b.c", "A.b.C."), ("*.b.c", "a.b.c"), ("*.B.c.", "a.b.C"), ("localhost", "localhost")] { assert!(dns_match(p, h), "{p} {h}"); }
        for (p, h) in [("*.b.c", "b.c"), ("*.b.c", "x.a.b.c"), ("*.c", "b.c"), ("*", "localhost"), ("a*.b.c", "ab.b.c"), ("*.b.c", ".b.c"), ("", ""), ("b.c", "a.b.c"), ("a.b\0.c", "a.b")] {
            assert!(!dns_match(p, h), "{p} {h}");
        }
    }

    #[test]
    fn parses_and_matches() {
        let l = Leaf::parse(LEAF).unwrap();
        assert_eq!((l.cert.subject.as_str(), l.key.as_str(), l.signature.as_str()), ("CN=example.com", "ECDSA P-256", "ECDSA with SHA-256"));
        assert_eq!(l.cert.names, ["example.com", "*.example.com", "192.0.2.7", "2001:db8::7"]);
        assert!(!l.cert.expired && !l.cert.self_signed && l.broken_hash.is_none());
        for h in ["example.com", "WWW.example.com", "192.0.2.7", "2001:db8::7", "2001:0db8:0:0::7"] { assert_eq!(l.covers(h), NameCheck::Match, "{h}"); }
        for h in ["example.org", "a.b.example.com", "192.0.2.8", "::1"] { assert_eq!(l.covers(h), NameCheck::Mismatch, "{h}"); }
        let o = Leaf::parse(OLD).unwrap();
        assert!(o.cert.expired && o.cert.self_signed);
        assert_eq!((o.rsa_bits, o.broken_hash, o.key.as_str()), (Some(1024), Some("SHA-1"), "RSA 1024"));
        assert_eq!((o.covers("old.example.com"), o.covers("example.com")), (NameCheck::CommonNameOnly, NameCheck::Mismatch));
    }

    #[test]
    fn chains() {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ROOT)).unwrap();
        let leaf = Leaf::parse(LEAF).unwrap();
        let v = |c: &[&[u8]]| c.iter().map(|c| c.to_vec()).collect::<Vec<_>>();
        assert_eq!(trust_in(&roots, &v(&[LEAF, INTER]), &leaf, NOW), Trust::Public);
        // Expiry of the leaf is a separate matter.
        assert_eq!(trust_in(&roots, &v(&[LEAF, INTER]), &leaf, leaf.until + 1000), Trust::Public);
        assert!(matches!(trust_in(&roots, &v(&[LEAF]), &leaf, NOW), Trust::No(_)));
        assert!(matches!(trust(&v(&[LEAF, INTER, ROOT]), &leaf, NOW), Trust::No(_)));
        assert!(matches!(trust(&v(&[ROOT]), &Leaf::parse(ROOT).unwrap(), NOW), Trust::No(w) if w.contains("self-signed")));
    }

    #[test]
    fn weak_links_in_a_chain_are_named() {
        const ROOT2: &[u8] = include_bytes!("../../tests/data/tls/sha1-root.der");
        const SHA1: &[u8] = include_bytes!("../../tests/data/tls/sha1-inter.der");
        const NAMELESS: &[u8] = include_bytes!("../../tests/data/tls/nameless.der");
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ROOT2)).unwrap();
        let leaf = Leaf::parse(NAMELESS).unwrap();
        // The root is known and the leaf is fine, but clients refuse what is in between.
        assert!(matches!(trust_in(&roots, &[NAMELESS.to_vec(), SHA1.to_vec()], &leaf, NOW), Trust::No(w) if w.contains("SHA-1")));
        assert_eq!((leaf.cert.subject.as_str(), leaf.title().as_str(), leaf.covers("only.example.com")), ("", "only.example.com", NameCheck::Match));
    }

    #[test]
    fn long_names_are_cut_and_cleaned() {
        let l = Leaf::parse(include_bytes!("../../tests/data/tls/long.der")).unwrap();
        for n in [&l.cert.subject, &l.cert.issuer] { assert!(n.starts_with("O=[31mEVILAAA") && n.chars().count() == MAX_DN && !n.contains(char::is_control), "{n}"); }
        assert_eq!((l.first_day.as_str(), l.last_day.as_str()), ("2026-01-01", "2124-07-26"));
    }

    #[test]
    fn damaged_certificates_do_no_harm() {
        fastrand::seed(7);
        for der in [LEAF, OLD] {
            for cut in 0..der.len() { let _ = Leaf::parse(&der[..cut]); }
            for _ in 0..3000 {
                let mut d = der.to_vec();
                for _ in 0..fastrand::usize(1..6) { let i = fastrand::usize(..d.len()); d[i] = fastrand::u8(..); }
                if let Some(l) = Leaf::parse(&d) { l.covers("example.com"); trust(&[d], &l, NOW); }
            }
        }
    }
}

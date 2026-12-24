//! TLS connections that accept any certificate, and what the certificate says.
use crate::report::Cert;
use crate::ui;
use anyhow::{Result, bail};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::{
    self, ClientConfig, Error, SignatureScheme,
    client::{Resumption, danger},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

#[allow(deprecated)] // ring is the only provider in this build
static CRYPTO: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| Arc::new(rustls::crypto::ring::default_provider()));

/// Test targets routinely have self-signed certificates, so none is refused.
/// It is kept, because a handshake can still fail after it was sent.
#[derive(Debug, Default)]
struct AnyCert { seen: OnceLock<Vec<u8>> }

impl danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, c: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<danger::ServerCertVerified, Error> {
        let _ = self.seen.set(c.to_vec());
        Ok(danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct) -> Result<danger::HandshakeSignatureValid, Error> {
        Ok(danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct) -> Result<danger::HandshakeSignatureValid, Error> {
        Ok(danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut s = CRYPTO.signature_verification_algorithms.supported_schemes();
        s.extend([SignatureScheme::RSA_PKCS1_SHA1, SignatureScheme::ECDSA_SHA1_Legacy]); // old servers know nothing better
        s
    }
}

/// How a port reacts to a TLS handshake.
pub enum Hello {
    /// The handshake worked.
    Tls(Box<TlsStream<TcpStream>>, Option<Cert>),
    /// It speaks TLS but wants something else: a client certificate, a name or an old version.
    Refused(Option<Cert>),
    /// It answered with something other than TLS, or not at all.
    No(String),
}

/// Try a handshake. `sni` is the name to ask for; an address is never sent as one.
pub async fn hello(addr: SocketAddr, sni: Option<&str>, wait: Duration) -> Hello {
    let seen = Arc::new(AnyCert::default());
    let cert = |seen: &AnyCert| seen.seen.get().and_then(|d| cert(d));
    let config = ClientConfig::builder_with_provider(CRYPTO.clone()).with_safe_default_protocol_versions();
    let mut config = match config {
        Ok(c) => c.dangerous().with_custom_certificate_verifier(seen.clone()).with_no_client_auth(),
        Err(e) => return Hello::No(e.to_string()),
    };
    config.resumption = Resumption::disabled();
    let name = sni.and_then(|n| ServerName::try_from(n.trim_end_matches('.').to_string()).ok()).unwrap_or_else(|| ServerName::from(addr.ip()));
    let run = async {
        let tcp = super::dial(addr).await?;
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp).await
    };
    match timeout(wait, run).await {
        Ok(Ok(s)) => Hello::Tls(Box::new(s), cert(&seen)),
        Ok(Err(e)) => match e.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
            // Only a TLS stack gets this far; other bytes end as an invalid message.
            Some(Error::AlertReceived(_) | Error::PeerIncompatible(_) | Error::PeerMisbehaved(_)) => Hello::Refused(cert(&seen)),
            _ if seen.seen.get().is_some() => Hello::Refused(cert(&seen)),
            _ => Hello::No(e.to_string()),
        },
        Err(_) if seen.seen.get().is_some() => Hello::Refused(cert(&seen)),
        Err(_) => Hello::No("no answer".into()),
    }
}

/// Connect with TLS and accept whatever certificate comes. It is in `get_ref().1.peer_certificates()`; see `cert`.
pub async fn tls_connect(addr: SocketAddr, sni: Option<&str>, wait: Duration) -> Result<TlsStream<TcpStream>> {
    match hello(addr, sni, wait).await {
        Hello::Tls(s, _) => Ok(*s),
        Hello::Refused(_) => bail!("{addr} refused the TLS handshake"),
        Hello::No(e) => bail!("no TLS on {addr}: {}", ui::short(&e, 200)),
    }
}

/// The facts pincer reports about a DER certificate. `names` has the DNS names and the common name if it is a host name.
pub fn cert(der: &[u8]) -> Option<Cert> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(der).ok()?;
    let mut names: Vec<String> = Vec::new();
    let mut add = |n: &str| if let Some(n) = host_name(n) && !names.contains(&n) && names.len() < 200 { names.push(n); };
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names { if let GeneralName::DNSName(d) = n { add(d); } }
    }
    for cn in c.subject().iter_common_name() { if let Ok(s) = cn.as_str() { add(s); } }
    let (subject, issuer) = (ui::short(&c.subject().to_string(), 300), ui::short(&c.issuer().to_string(), 300));
    Some(Cert {
        self_signed: c.subject().as_raw() == c.issuer().as_raw(), subject, issuer, names,
        not_after: c.validity().not_after.to_string(),
        expired: c.validity().not_after < ASN1Time::now(),
    })
}

/// `s` in lower case if it can be the name of a host; wildcards are allowed. Untrusted text such as "Example Ltd" is not.
pub fn host_name(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = |l: &str| !l.is_empty() && l.len() < 64 && !l.starts_with('-') && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    let rest = s.strip_prefix("*.").unwrap_or(&s);
    let ok = s.len() < 254 && rest.split('.').all(label) && s.bytes().any(|c| c.is_ascii_alphabetic())
        && s.parse::<IpAddr>().is_err() && s != "localhost" && !s.starts_with("localhost.");
    ok.then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_names() {
        for (s, want) in [("WWW.Corp.Test.", Some("www.corp.test")), ("*.a.b", Some("*.a.b")), ("dc01", Some("dc01")), ("_dmarc.x", Some("_dmarc.x"))] {
            assert_eq!(host_name(s).as_deref(), want, "{s}");
        }
        for s in ["", "Example Ltd", "10.0.0.1", "localhost", "localhost.localdomain", "a..b", "x;id", "*", "a.*.b", "1234", "::1", "-x.y", &"a".repeat(64)] {
            assert_eq!(host_name(s), None, "{s}");
        }
    }
    #[test]
    fn garbage_is_no_certificate() {
        assert!(cert(b"").is_none() && cert(&[0x30, 0x82, 0xff, 0xff, 1]).is_none());
        for _ in 0..5_000 { let _ = cert(&std::iter::repeat_with(|| fastrand::u8(..)).take(fastrand::usize(0..80)).collect::<Vec<_>>()); }
    }
}

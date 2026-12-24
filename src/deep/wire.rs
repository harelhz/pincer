//! Bounds-checked reading and time-limited sockets. Every length and count a
//! peer sends goes through here, so no parser can run past its input.
use crate::report::Cert;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::{self, ClientConfig, SignatureScheme, client::danger, pki_types::{CertificateDer, ServerName, UnixTime}};

/// No message pincer asks for is anywhere near this big.
pub const MAX: usize = 1 << 20;

/// Cursor over untrusted bytes. Every read past the end is `None`.
#[derive(Clone)]
pub struct Rd<'a> { b: &'a [u8], at: usize }

impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Self { Self { b, at: 0 } }
    pub fn at(b: &'a [u8], at: usize) -> Self { Self { b, at } }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    pub fn skip(&mut self, n: usize) -> Option<()> { self.take(n).map(drop) }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> { self.take(N)?.try_into().ok() }
    pub fn u8(&mut self) -> Option<u8> { self.array().map(u8::from_be_bytes) }
    pub fn be16(&mut self) -> Option<u16> { self.array().map(u16::from_be_bytes) }
    pub fn be32(&mut self) -> Option<u32> { self.array().map(u32::from_be_bytes) }
    pub fn le16(&mut self) -> Option<u16> { self.array().map(u16::from_le_bytes) }
    pub fn le32(&mut self) -> Option<u32> { self.array().map(u32::from_le_bytes) }
    pub fn le64(&mut self) -> Option<u64> { self.array().map(u64::from_le_bytes) }
    pub fn rest(&self) -> &'a [u8] { self.b.get(self.at..).unwrap_or_default() }
    pub fn pos(&self) -> usize { self.at }
    /// Bytes up to the next NUL, which is consumed.
    pub fn cstr(&mut self) -> Option<&'a [u8]> {
        let n = self.rest().iter().position(|b| *b == 0)?;
        let s = self.take(n)?;
        self.skip(1)?;
        Some(s)
    }
    /// String with a 32-bit big-endian length, as SSH uses.
    pub fn string(&mut self) -> Option<&'a [u8]> { let n = self.be32()?; self.take(n as usize) }
}

pub fn text(b: &[u8]) -> String { String::from_utf8_lossy(b).into_owned() }

pub fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    String::from_utf16_lossy(&units).trim_end_matches('\0').to_string()
}
pub fn to_utf16(s: &str) -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() }

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> { hay.windows(needle.len()).position(|w| w == needle) }

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 without padding; callers that need it use `b64`.
pub fn b64_raw(d: &[u8]) -> String {
    d.chunks(3).flat_map(|c| {
        let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        (0..=c.len()).map(move |i| char::from(B64[(n >> (18 - 6 * i)) as usize & 63]))
    }).collect()
}
pub fn b64(d: &[u8]) -> String {
    let mut s = b64_raw(d);
    while !s.len().is_multiple_of(4) { s.push('='); }
    s
}
pub fn unb64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.trim().trim_end_matches('=').bytes() {
        acc = acc << 6 | B64.iter().position(|b| *b == c)? as u32;
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); acc &= (1 << bits) - 1; }
    }
    Some(out)
}

/// Seconds since 1970 as "2026-01-31 12:00:00 UTC".
pub fn date(secs: i64) -> String {
    // Days to civil date, after Howard Hinnant's well-known algorithm.
    let (days, s) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", s / 3600, s / 60 % 60, s % 60)
}

/// A number of seconds as "12d 03:46:40".
pub fn span(s: u64) -> String { format!("{}d {:02}:{:02}:{:02}", s / 86_400, s / 3600 % 24, s / 60 % 60, s % 60) }

/// Windows FILETIME (100 ns since 1601) to Unix seconds. Zero means "not set".
pub fn filetime(t: u64) -> Option<i64> {
    let s = i64::try_from(t / 10_000_000).ok()? - 11_644_473_600;
    (s > 0 && s < 32_503_680_000).then_some(s)
}

/// Accepts any certificate: test targets routinely have self-signed ones, and
/// nothing secret is ever sent over these connections.
#[derive(Debug)]
struct AnyCert;
impl danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<danger::ServerCertVerified, rustls::Error> {
        Ok(danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct) -> Result<danger::HandshakeSignatureValid, rustls::Error> {
        Ok(danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct) -> Result<danger::HandshakeSignatureValid, rustls::Error> {
        Ok(danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384, ECDSA_NISTP521_SHA512, ED25519, RSA_PSS_SHA256, RSA_PSS_SHA384,
            RSA_PSS_SHA512, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, ECDSA_SHA1_Legacy, RSA_PKCS1_SHA1,
        ]
    }
}

/// Uses ring like the rest of pincer. That it lacks post-quantum algorithms,
/// the reason for the deprecation, does not matter for reading public facts.
#[allow(deprecated)]
pub fn tls_config(versions: &[&'static rustls::SupportedProtocolVersion]) -> Option<Arc<ClientConfig>> {
    let c = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(versions).ok()?
        .dangerous().with_custom_certificate_verifier(Arc::new(AnyCert)).with_no_client_auth();
    Some(Arc::new(c))
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// TCP or TLS connection where every single wait is limited. `None` means the
/// peer closed, failed or stayed silent, which callers treat alike.
pub struct Conn {
    io: Box<dyn Io>,
    addr: SocketAddr,
    wait: Duration,
    /// Replaces `wait` until something is sent, while the peer greets.
    greeting: Option<Duration>,
    buf: Vec<u8>,
}

impl Conn {
    pub async fn open(addr: SocketAddr, wait: Duration) -> Option<Self> {
        let s = timeout(wait, TcpStream::connect(addr)).await.ok()?.ok()?;
        let _ = s.set_nodelay(true);
        Some(Self { io: Box::new(s), addr, wait, greeting: None, buf: Vec::new() })
    }

    /// Give the peer at least this long for each part of its greeting.
    pub fn patient(mut self, d: Duration) -> Self {
        self.greeting = Some(d.max(self.wait));
        self
    }

    /// Upgrade to TLS, also returning the server certificate.
    pub async fn tls(self, name: Option<&str>) -> Option<(Self, Option<Cert>)> {
        static CONFIG: LazyLock<Option<Arc<ClientConfig>>> = LazyLock::new(|| tls_config(rustls::ALL_VERSIONS));
        let host = name.and_then(|n| ServerName::try_from(n.to_string()).ok()).unwrap_or_else(|| self.addr.ip().into());
        let tls = tokio_rustls::TlsConnector::from(CONFIG.clone()?);
        let s = timeout(self.wait * 2, tls.connect(host, self.io)).await.ok()?.ok()?;
        let cert = s.get_ref().1.peer_certificates().and_then(|c| c.first()).and_then(|c| parse_cert(c));
        Some((Self { io: Box::new(s), addr: self.addr, wait: self.wait, greeting: None, buf: Vec::new() }, cert))
    }

    pub async fn send(&mut self, data: &[u8]) -> Option<()> {
        self.greeting = None;
        timeout(self.wait, async { self.io.write_all(data).await?; self.io.flush().await }).await.ok()?.ok()
    }

    async fn fill(&mut self) -> Option<()> {
        let mut b = [0; 8192];
        let n = timeout(self.greeting.unwrap_or(self.wait), self.io.read(&mut b)).await.ok()?.ok()?;
        if n == 0 { return None; }
        self.buf.extend_from_slice(b.get(..n)?);
        Some(())
    }

    pub async fn exact(&mut self, n: usize) -> Option<Vec<u8>> {
        if n > MAX { return None; }
        while self.buf.len() < n { self.fill().await?; }
        Some(self.buf.drain(..n).collect())
    }

    /// Whether more has arrived than was read so far.
    pub fn pending(&self) -> bool { !self.buf.is_empty() }

    /// Whatever has arrived, waiting for the first bytes if there are none.
    pub async fn some(&mut self) -> Option<Vec<u8>> {
        if self.buf.is_empty() { self.fill().await?; }
        Some(std::mem::take(&mut self.buf))
    }

    /// Everything until the peer closes, falls silent or `cap` is reached.
    pub async fn all(&mut self, cap: usize) -> Vec<u8> {
        while self.buf.len() < cap && self.fill().await.is_some() {}
        let mut b = std::mem::take(&mut self.buf);
        b.truncate(cap);
        b
    }

    /// One text line without its line ending.
    pub async fn line(&mut self) -> Option<String> {
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let l: Vec<u8> = self.buf.drain(..=i).collect();
                return Some(text(&l).trim_end_matches(['\r', '\n']).to_string());
            }
            if self.buf.len() > 16_384 { return None; }
            self.fill().await?;
        }
    }
}

/// Subject, issuer and names of a DER certificate.
pub fn parse_cert(der: &[u8]) -> Option<Cert> {
    use crate::ui::clean;
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(der).ok()?;
    let san = c.subject_alternative_name().ok().flatten();
    let names = san.iter().flat_map(|s| &s.value.general_names)
        .filter_map(|n| if let GeneralName::DNSName(d) = n { Some(clean(d)) } else { None }).take(100).collect();
    let (subject, issuer) = (clean(&c.subject().to_string()), clean(&c.issuer().to_string()));
    Some(Cert {
        self_signed: subject == issuer, subject, issuer, names,
        not_after: c.validity().not_after.to_string(),
        expired: c.validity().not_after < ASN1Time::now(),
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Feed a parser every truncation of a valid message, thousands of damaged
    /// copies and plain noise. It may reject them all but must not panic or hang.
    pub fn torture(sample: &[u8], parse: impl Fn(&[u8])) {
        for n in 0..=sample.len() { parse(&sample[..n]); }
        let mut rng = fastrand::Rng::with_seed(7);
        for _ in 0..5000 {
            let mut b = sample.to_vec();
            for _ in 0..rng.usize(1..6) {
                if b.is_empty() { break; }
                let at = rng.usize(..b.len());
                match rng.u8(..5) {
                    0 => b[at] = rng.u8(..),
                    1 => b[at] = 0xff,
                    2 => { let end = (at + 4).min(b.len()); b[at..end].fill(0xff); }
                    3 => { b.insert(at, rng.u8(..)); }
                    _ => { b.truncate(at); }
                }
            }
            parse(&b);
            parse(&(0..rng.usize(..200)).map(|_| rng.u8(..)).collect::<Vec<_>>());
        }
    }

    #[test]
    fn base64_and_dates() {
        for (raw, enc) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(b64(raw.as_bytes()), enc);
            assert_eq!(unb64(enc).unwrap(), raw.as_bytes());
        }
        assert!(unb64("a b").is_none());
        assert_eq!(date(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(date(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(date(1_798_113_599), "2026-12-24 11:59:59 UTC");
        assert_eq!(filetime(116_444_736_010_000_000), Some(1));
        assert_eq!((filetime(0), filetime(u64::MAX)), (None, None));
    }
    #[test]
    fn reads_never_pass_the_end() {
        let mut r = Rd::new(b"\x00\x00\x00\x05ab");
        assert!(r.clone().string().is_none() && r.take(usize::MAX).is_none());
        assert_eq!((r.be32(), r.le16(), r.u8()), (Some(5), Some(0x6261), None));
        assert!(Rd::at(b"abc", 9).rest().is_empty() && Rd::new(b"ab").cstr().is_none());
    }
}

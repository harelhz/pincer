//! A small HTTP/1.1 client that sends exactly the bytes it is given.
//!
//! reqwest runs every URL through `url::Url`, which resolves `..` and `%2e%2e`
//! and rewrites `\`, so a path traversal payload would never reach the server.
//!
//! Everything read here comes from the target: header, body and chunk sizes are
//! capped, and a body that breaks off keeps the status and headers before it.
use super::{Page, inflate};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::{TlsConnector, rustls};

const MAX_HEAD: usize = 256 << 10;
/// Interim answers (100, 103) in front of the real one.
const MAX_INTERIM: usize = 50;

/// Where to connect: scheme, host and port.
#[derive(Clone, Debug)]
pub struct Origin { pub tls: bool, pub host: String, pub port: u16 }

impl PartialEq for Origin {
    fn eq(&self, o: &Self) -> bool { self.tls == o.tls && self.port == o.port && self.host.eq_ignore_ascii_case(&o.host) }
}

impl Origin {
    /// Host and port as URLs and Host headers write them.
    pub fn authority(&self) -> String {
        let h = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == if self.tls { 443 } else { 80 } { h } else { format!("{h}:{}", self.port) }
    }
    pub fn url(&self) -> String { format!("{}://{}", if self.tls { "https" } else { "http" }, self.authority()) }
}

/// A URL cut into its parts, with everything after the host left as it was written.
pub struct Parts<'a> { pub origin: Origin, pub login: Option<String>, pub target: &'a [u8] }

pub fn split(url: &[u8]) -> Result<Parts<'_>> {
    let scheme = url.windows(3).position(|w| w == b"://").filter(|n| url[..*n].iter().all(u8::is_ascii_alphanumeric));
    let (tls, rest) = match scheme {
        None => (false, url),
        Some(n) if url[..n].eq_ignore_ascii_case(b"http") => (false, &url[n + 3..]),
        Some(n) if url[..n].eq_ignore_ascii_case(b"https") => (true, &url[n + 3..]),
        Some(n) => bail!("unsupported URL scheme {:?}", String::from_utf8_lossy(&url[..n])),
    };
    let (auth, target) = rest.split_at(rest.iter().position(|b| b"/?#".contains(b)).unwrap_or(rest.len()));
    let auth = std::str::from_utf8(auth).context("the host name is not valid UTF-8")?;
    let (login, addr) = match auth.rsplit_once('@') { Some((l, a)) => (Some(String::from_utf8_lossy(&unescape(l.as_bytes())).into_owned()), a), None => (None, auth) };
    let (host, port) = match addr.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((h, p)) => (h, p.strip_prefix(':').unwrap_or(p)),
        None => addr.rsplit_once(':').unwrap_or((addr, "")),
    };
    let port = match port { "" => if tls { 443 } else { 80 }, p => p.parse().ok().filter(|p| *p > 0).with_context(|| format!("bad port {p:?}"))? };
    let host = if host.is_ascii() { host.to_string() } else {
        // International names travel in their ASCII form.
        reqwest::Url::parse(&format!("http://{host}/")).ok().and_then(|u| u.host_str().map(String::from)).with_context(|| format!("bad host name {host:?}"))?
    };
    if host.is_empty() || host.bytes().any(|b| b <= b' ' || b"\"<>\\^`{|}".contains(&b)) { bail!("bad host name {host:?}"); }
    Ok(Parts { origin: Origin { tls, host, port }, login, target })
}

/// Percent-encode only what cannot stand in a request line, plus `#`, which
/// would end the path. `%` stays, because words often are encoded already.
pub fn encode(text: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in text {
        if (0x21..0x7f).contains(&b) && !b"\"#<>\\^`{|}".contains(&b) { out.push(b); } else { out.extend([b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]); }
    }
}

/// Undo percent-encoding; anything malformed stays as it is.
pub fn unescape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let [b, tail @ ..] = rest {
        let hex = |i: usize| tail.get(i).and_then(|c| (*c as char).to_digit(16));
        match (b, hex(0), hex(1)) {
            (b'%', Some(h), Some(l)) => { out.push((h * 16 + l) as u8); rest = &tail[2..]; }
            _ => { out.push(*b); rest = tail; }
        }
    }
    out
}

/// Value of an Authorization header for `user:password`.
pub fn basic(login: &str) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::from("Basic ");
    for c in login.as_bytes().chunks(3) {
        let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 { out.push(if i <= c.len() { char::from(ABC[(n >> (18 - 6 * i) & 63) as usize]) } else { '=' }); }
    }
    out
}

/// The header lines of a request: Host first, then `list`, then the usual defaults that it does not replace.
pub fn header_lines(host: Option<&str>, list: &[(String, String)]) -> String {
    let default = |k: &str, v: &str| if v.is_empty() || list.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) { String::new() } else { format!("{k}: {v}\r\n") };
    let mut s = default("Host", host.unwrap_or(""));
    for (k, v) in list { s += &format!("{k}: {v}\r\n"); }
    s + &default("User-Agent", super::UA) + &default("Accept", "*/*")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// No connection: refused, unreachable, unknown name or failed TLS handshake.
    Unreachable,
    /// No connection within the time limit, as when a firewall drops the packets.
    Filtered,
    /// Connected, but no answer within the time limit.
    Timeout,
    /// The server hung up without an answer.
    Closed,
    /// The server only says that it is too busy.
    Busy,
    NotHttp,
}

#[derive(Debug)]
pub struct Fail { pub why: Why, pub text: String,
    /// The connection had been used before, so the server may simply have closed it in the meantime.
    pub reused: bool }
impl Fail {
    fn new(why: Why, text: impl Into<String>) -> Self { Self { why, text: text.into(), reused: false } }
}
impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(&self.text) }
}
impl std::error::Error for Fail {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Body { Whole,
    /// Longer than the limit, too slow, or broken off by the server.
    Cut,
    /// Announced as longer than the limit and not read at all.
    Skipped }

pub struct Reply {
    pub status: u16,
    /// Status line and headers as received.
    pub head: Vec<u8>,
    pub body: Vec<u8>,
    pub state: Body,
    /// Length of the body: as decoded, or as announced if it was not read to the end.
    pub size: u64,
    /// From the end of the request to the first byte of the answer.
    pub wait: Duration,
    pub cert: Option<Arc<[u8]>>,
}

impl Reply {
    pub fn headers(&self) -> impl Iterator<Item = (&[u8], &[u8])> { lines(&self.head) }
    pub fn header(&self, name: &str) -> Option<&[u8]> { self.headers().find(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes())).map(|(_, v)| v) }
    pub fn page(self) -> Page {
        use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
        let mut headers = HeaderMap::new();
        for (k, v) in self.headers().take(1000) {
            // One stray control character is no reason to lose the whole header.
            let v: Vec<u8> = v.iter().copied().filter(|b| *b == b'\t' || !b.is_ascii_control()).collect();
            if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k), HeaderValue::from_bytes(&v)) { headers.append(k, v); }
        }
        Page { status: self.status, headers, size: self.size, cert: self.cert.as_deref().and_then(super::parse_cert), body: self.body }
    }
}

fn lines(head: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    head.split(|b| *b == b'\n').skip(1).filter_map(|l| {
        let n = l.iter().position(|b| *b == b':')?;
        Some((l[..n].trim_ascii(), l[n + 1..].trim_ascii()))
    })
}

/// How to read the answer to a request.
#[derive(Clone, Copy)]
pub struct Want {
    /// The answer to a HEAD request announces a body that never comes.
    pub head: bool,
    pub cap: usize,
    /// Do not start to read a body that is announced as longer than `cap`.
    pub skip: bool,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Proxy { socks: bool, at: Origin, login: Option<String> }

pub struct Client { timeout: Duration, tls: TlsConnector, proxy: Option<Proxy>, dns: Mutex<HashMap<String, Vec<IpAddr>>> }

impl Client {
    pub fn new(timeout: Duration, proxy: Option<&str>) -> Result<Arc<Self>> {
        // Deprecated only for its lack of post-quantum key exchange, and the one provider that is pure Rust.
        #[allow(deprecated)]
        let ring = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(ring.clone()).with_safe_default_protocol_versions()?
            .dangerous().with_custom_certificate_verifier(Arc::new(AnyCert(ring))).with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let proxy = proxy.map(|p| {
            let socks = p.strip_prefix("socks5h://").or(p.strip_prefix("socks5://"));
            let x = split(socks.unwrap_or(p).as_bytes()).with_context(|| format!("bad proxy {p:?}"))?;
            if socks.is_some() && !p.trim_end_matches('/').ends_with(&format!(":{}", x.origin.port)) { bail!("the SOCKS proxy needs a port, e.g. socks5://127.0.0.1:1080"); }
            Ok(Proxy { socks: socks.is_some(), at: x.origin, login: x.login })
        }).transpose()?;
        Ok(Arc::new(Self { timeout, tls: TlsConnector::from(Arc::new(tls)), proxy, dns: Mutex::default() }))
    }

    /// HTTP proxies want the whole URL in plain requests, and their own login.
    fn proxied(&self, to: &Origin) -> Option<&Proxy> { self.proxy.as_ref().filter(|p| !p.socks && !to.tls) }
    pub fn target_prefix(&self, to: &Origin) -> String { self.proxied(to).map(|_| to.url()).unwrap_or_default() }
    pub fn proxy_lines(&self, to: &Origin) -> String {
        self.proxied(to).and_then(|p| p.login.as_ref()).map(|l| format!("Proxy-Authorization: {}\r\n", basic(l))).unwrap_or_default()
    }

    /// Build a complete request; `target` is sent as it is.
    pub fn request(&self, to: &Origin, method: &str, target: &[u8], headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
        let mut r = format!("{method} {}", self.target_prefix(to)).into_bytes();
        r.extend_from_slice(target);
        r.extend_from_slice(b" HTTP/1.1\r\n");
        r.extend_from_slice(header_lines(Some(&to.authority()), headers).as_bytes());
        r.extend_from_slice(self.proxy_lines(to).as_bytes());
        if !body.is_empty() { r.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes()); }
        r.extend_from_slice(b"\r\n");
        r.extend_from_slice(body);
        r
    }

    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse() { return Ok(vec![ip]); }
        if let Some(a) = self.dns.lock().ok().and_then(|d| d.get(host).cloned()) { return Ok(a); }
        let found: Vec<_> = tokio::net::lookup_host((host, 0)).await?.map(|a| a.ip()).collect();
        // Fuzzing host names could otherwise fill the memory.
        if let Ok(mut d) = self.dns.lock() && d.len() < 256 { d.insert(host.into(), found.clone()); }
        Ok(found)
    }

    async fn tcp(&self, to: &Origin, end: Instant) -> Result<TcpStream, Fail> {
        let down = |e: std::io::Error| Fail::new(Why::Unreachable, format!("cannot connect to {}:{}: {e}", to.host, to.port));
        let addrs = self.resolve(&to.host).await.map_err(down)?;
        let mut last = down(std::io::Error::other("the name has no address"));
        for (i, ip) in addrs.iter().enumerate() {
            // Leave time for the other addresses if this one does not answer.
            let now = Instant::now();
            let share = now + end.saturating_duration_since(now) / (addrs.len() - i) as u32;
            match timeout_at(share, TcpStream::connect(SocketAddr::new(*ip, to.port))).await {
                Ok(Ok(s)) => { let _ = s.set_nodelay(true); return Ok(s); }
                Ok(Err(e)) => last = down(e),
                Err(_) => last = Fail::new(Why::Filtered, format!("no connection to {}:{} within {:?}", to.host, to.port, self.timeout)),
            }
        }
        Err(last)
    }

    async fn connect(&self, to: &Origin, end: Instant) -> Result<Conn, Fail> {
        let mut io: Box<dyn Io> = match &self.proxy {
            None => Box::new(self.tcp(to, end).await?),
            Some(p) => {
                let mut io: Box<dyn Io> = Box::new(self.tcp(&p.at, end).await?);
                if !p.socks && p.at.tls { io = Box::new(self.handshake(io, &p.at).await?); }
                let r = if p.socks { socks(&mut io, to, p.login.as_deref()).await } else if to.tls { tunnel(&mut io, to, p.login.as_deref()).await } else { Ok(()) };
                r.map_err(|e| Fail::new(Why::Unreachable, format!("proxy {}: {e}", p.at.authority())))?;
                io
            }
        };
        let mut cert = None;
        if to.tls {
            let s = self.handshake(io, to).await?;
            cert = s.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| Arc::from(c.as_ref()));
            io = Box::new(s);
        }
        Ok(Conn { to: to.clone(), io, buf: Vec::new(), cert, used: false })
    }

    async fn handshake(&self, io: Box<dyn Io>, to: &Origin) -> Result<tokio_rustls::client::TlsStream<Box<dyn Io>>, Fail> {
        // An address in place of the name means that no server name is sent.
        let name = rustls::pki_types::ServerName::try_from(to.host.clone()).unwrap_or(rustls::pki_types::ServerName::IpAddress(Ipv4Addr::UNSPECIFIED.into()));
        self.tls.connect(name, io).await.map_err(|e| {
            let plain = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()).is_some_and(|e| matches!(e, rustls::Error::InvalidMessage(_)));
            let why = if plain { "the answer is not TLS, so this may be plain HTTP".to_string() } else { e.to_string() };
            Fail::new(Why::Unreachable, format!("TLS handshake with {}:{} failed: {why}", to.host, to.port))
        })
    }
}

/// Accepts every certificate, because test targets routinely have self-signed ones.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);
impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer, _: &[rustls::pki_types::CertificateDer], _: &rustls::pki_types::ServerName, _: &[u8], _: rustls::pki_types::UnixTime)
        -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> { Ok(rustls::client::danger::ServerCertVerified::assertion()) }
    fn verify_tls12_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer, _: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> { Ok(rustls::client::danger::HandshakeSignatureValid::assertion()) }
    fn verify_tls13_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer, _: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> { Ok(rustls::client::danger::HandshakeSignatureValid::assertion()) }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { self.0.signature_verification_algorithms.supported_schemes() }
}

/// Ask an HTTP proxy for a tunnel.
async fn tunnel(io: &mut Box<dyn Io>, to: &Origin, login: Option<&str>) -> std::io::Result<()> {
    let at = format!("{}:{}", if to.host.contains(':') { format!("[{}]", to.host) } else { to.host.clone() }, to.port);
    let auth = login.map(|l| format!("Proxy-Authorization: {}\r\n", basic(l))).unwrap_or_default();
    io.write_all(format!("CONNECT {at} HTTP/1.1\r\nHost: {at}\r\n{auth}\r\n").as_bytes()).await?;
    io.flush().await?;
    let mut head = Vec::new();
    // Byte by byte, so that nothing behind the header is swallowed.
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 << 10 { head.push(io.read_u8().await?); }
    let line = String::from_utf8_lossy(head.split(|b| *b == b'\r').next().unwrap_or(&[])).into_owned();
    if line.split(' ').nth(1) == Some("200") { Ok(()) } else { Err(std::io::Error::other(format!("refused the tunnel: {}", crate::ui::short(&line, 80)))) }
}

/// SOCKS5 with names resolved by the proxy, which is what a pivot needs.
async fn socks(io: &mut Box<dyn Io>, to: &Origin, login: Option<&str>) -> std::io::Result<()> {
    let no = |s: &str| Err(std::io::Error::other(s.to_string()));
    io.write_all(if login.is_some() { &[5, 2, 0, 2] } else { &[5, 1, 0] }).await?;
    let mut two = [0; 2];
    io.read_exact(&mut two).await?;
    match (two, login) {
        ([5, 0], _) => {}
        ([5, 2], Some(l)) => {
            let (u, p) = l.split_once(':').unwrap_or((l, ""));
            let (Ok(ul), Ok(pl)) = (u8::try_from(u.len()), u8::try_from(p.len())) else { return no("the login is too long") };
            io.write_all(&[&[1, ul], u.as_bytes(), &[pl], p.as_bytes()].concat()).await?;
            io.read_exact(&mut two).await?;
            if two[1] != 0 { return no("wrong login"); }
        }
        ([5, _], _) => return no("asks for a login"),
        _ => return no("is not a SOCKS5 proxy"),
    }
    let mut ask = vec![5, 1, 0];
    match to.host.parse() {
        Ok(IpAddr::V4(ip)) => { ask.push(1); ask.extend(ip.octets()); }
        Ok(IpAddr::V6(ip)) => { ask.push(4); ask.extend(ip.octets()); }
        Err(_) => { let Ok(n) = u8::try_from(to.host.len()) else { return no("the host name is too long") }; ask.extend([3, n]); ask.extend(to.host.as_bytes()); }
    }
    ask.extend(to.port.to_be_bytes());
    io.write_all(&ask).await?;
    let mut r = [0; 4];
    io.read_exact(&mut r).await?;
    let n = match r[3] { 1 => 4, 4 => 16, 3 => usize::from(io.read_u8().await?), _ => return no("sent a broken answer") };
    io.read_exact(&mut vec![0; n + 2]).await?;
    match r[1] {
        0 => Ok(()),
        5 => no("connection refused by the target"),
        c => Err(std::io::Error::other(format!("cannot reach the target (SOCKS error {c})"))),
    }
}

enum Length { Fixed(u64), Chunked, UntilClose }

struct Conn { to: Origin, io: Box<dyn Io>, buf: Vec<u8>, cert: Option<Arc<[u8]>>, used: bool }

impl Conn {
    /// False if the server has closed the connection, or sent something nobody asked for.
    async fn idle(&mut self) -> bool {
        let mut b = [0; 1];
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut self.io).poll_read(cx, &mut ReadBuf::new(&mut b)).is_pending())).await
    }

    /// Read some more into the buffer. `Ok(0)` is the end of the stream.
    async fn more(&mut self, end: Instant) -> std::io::Result<usize> {
        // `timeout_at` alone never ends a stream that always has more data ready.
        if Instant::now() >= end { return Err(ErrorKind::TimedOut.into()); }
        self.buf.reserve(if self.buf.is_empty() { 8 << 10 } else { 32 << 10 });
        match timeout_at(end, self.io.read_buf(&mut self.buf)).await {
            Err(_) => Err(ErrorKind::TimedOut.into()),
            // Many TLS servers just drop the connection when they are done.
            Ok(Err(e)) if e.kind() == ErrorKind::UnexpectedEof => Ok(0),
            Ok(r) => r,
        }
    }

    /// Send the request and read the answer. Also tells whether the connection can be used again.
    async fn exchange(&mut self, req: &[u8], want: Want, end: Instant, limit: Duration) -> Result<(Reply, bool), Fail> {
        let sent = timeout_at(end, async { self.io.write_all(req).await?; self.io.flush().await }).await;
        // A server may refuse a request before it has read all of it, so look for an answer even if that failed.
        if sent.is_err() { return Err(Fail::new(Why::Timeout, format!("the request could not be sent within {limit:?}"))); }
        let start = Instant::now();
        let mut wait = None;
        let mut interim = 0;
        let (head, status) = loop {
            let (mut seen, mut skip) = (0, 0);
            let n = loop {
                while self.buf.get(skip).is_some_and(|b| b"\r\n".contains(b)) { skip += 1; }
                let b = &self.buf[skip..];
                if !b.is_empty() && !b"HTTP/".starts_with(&b[..b.len().min(5)]) { return Err(Fail::new(Why::NotHttp, stranger(b))); }
                let from = seen.max(skip);
                if let Some(i) = end_of_head(&self.buf[from..]) { break from + i; }
                if self.buf.len() > MAX_HEAD { return Err(Fail::new(Why::NotHttp, "the answer's header is too long")); }
                seen = self.buf.len().saturating_sub(3);
                match self.more(end).await {
                    Ok(0) => return Err(Fail::new(Why::Closed, "the server closed the connection without an answer")),
                    Ok(_) => { wait.get_or_insert_with(|| start.elapsed()); }
                    Err(e) if e.kind() == ErrorKind::TimedOut => return Err(Fail::new(Why::Timeout, format!("no answer within {limit:?}"))),
                    Err(e) => return Err(Fail::new(Why::Closed, format!("the connection broke: {e}"))),
                }
            };
            let head = self.buf[skip..n].to_vec();
            self.buf.drain(..n);
            let line = head.split(|b| *b == b'\n').next().unwrap_or(&[]);
            let code = line.split(|b| *b == b' ').nth(1).and_then(|c| std::str::from_utf8(c.trim_ascii()).ok()?.parse::<u16>().ok()).filter(|c| (100..1000).contains(c));
            let Some(code) = code else { return Err(Fail::new(Why::NotHttp, "the answer has no HTTP status")) };
            // 100 and 103 announce another answer.
            if code >= 200 || code == 101 { break (head, code); }
            interim += 1;
            if interim > MAX_INTERIM { return Err(Fail::new(Why::NotHttp, "the server sends interim answers without end")); }
        };

        let mut length = Length::UntilClose;
        let mut reuse = head.starts_with(b"HTTP/1.1");
        let mut encoding = String::new();
        for (k, v) in lines(&head) {
            let is = |n: &str| k.eq_ignore_ascii_case(n.as_bytes());
            let has = |w: &[u8]| v.split(|b| *b == b',').any(|t| t.trim_ascii().eq_ignore_ascii_case(w));
            if is("content-length") && !matches!(length, Length::Chunked) {
                if let Some(n) = std::str::from_utf8(v).ok().and_then(|v| v.parse().ok()) { length = Length::Fixed(n); }
            } else if is("transfer-encoding") && has(b"chunked") { length = Length::Chunked; }
            else if is("connection") { reuse = !has(b"close") && (reuse || has(b"keep-alive")); }
            else if is("content-encoding") { encoding = String::from_utf8_lossy(v).into_owned(); }
        }
        if status == 101 { reuse = false; }
        let bare = matches!(status, 101 | 204 | 304);
        let declared = if let Length::Fixed(n) = length && !bare { Some(n) } else { None };
        if want.head || bare { length = Length::Fixed(0); }

        let mut r = Reply { status, head, body: Vec::new(), state: Body::Whole, size: 0, wait: wait.unwrap_or_default(), cert: self.cert.clone() };
        if want.skip && let Some(n) = declared.filter(|n| *n > want.cap as u64) {
            (r.state, r.size) = (Body::Skipped, n);
            return Ok((r, want.head && reuse && self.buf.is_empty()));
        }
        let whole = self.body(&mut r.body, length, want.cap, end).await;
        if !whole { r.state = Body::Cut; }
        r.size = declared.filter(|_| !whole).unwrap_or(r.body.len() as u64);
        if !encoding.is_empty() && let Some(plain) = inflate::decode(&encoding, &r.body, want.cap) {
            if plain.len() >= want.cap { r.state = Body::Cut; }
            if whole { r.size = plain.len() as u64; }
            r.body = plain;
        }
        Ok((r, whole && reuse && self.buf.is_empty()))
    }

    /// Read a body of at most `cap` bytes. Returns false if part of it is missing.
    async fn body(&mut self, out: &mut Vec<u8>, length: Length, cap: usize, end: Instant) -> bool {
        match length {
            Length::Fixed(n) => self.take(out, n, cap, end).await,
            Length::UntilClose => loop {
                let room = cap - out.len();
                let n = self.buf.len().min(room);
                out.extend(self.buf.drain(..n));
                if !self.buf.is_empty() { return false; }
                match self.more(end).await { Ok(0) => return true, Ok(_) => {} Err(_) => return false }
            },
            Length::Chunked => loop {
                let Some(line) = self.line(end).await else { return false };
                let size = line.split(|b| *b == b';').next().and_then(|s| u64::from_str_radix(std::str::from_utf8(s.trim_ascii()).ok()?, 16).ok());
                match size {
                    None => return false,
                    Some(0) => {
                        // Trailers, up to an empty line.
                        for _ in 0..100 { match self.line(end).await { Some(l) if l.is_empty() => return true, Some(_) => {} None => return true } }
                        return true;
                    }
                    Some(n) => if !self.take(out, n, cap, end).await || self.line(end).await.is_none_or(|l| !l.is_empty()) { return false; }
                }
            },
        }
    }

    /// Move `n` bytes of the stream to `out`, which holds at most `cap`.
    async fn take(&mut self, out: &mut Vec<u8>, mut n: u64, cap: usize, end: Instant) -> bool {
        while n > 0 {
            let room = cap - out.len();
            if room == 0 { return false; }
            let k = self.buf.len().min(room).min(usize::try_from(n).unwrap_or(usize::MAX));
            out.extend(self.buf.drain(..k));
            n -= k as u64;
            if n > 0 && self.buf.is_empty() && !matches!(self.more(end).await, Ok(1..)) { return false; }
        }
        true
    }

    async fn line(&mut self, end: Instant) -> Option<Vec<u8>> {
        loop {
            if let Some(n) = self.buf.iter().position(|b| *b == b'\n') {
                let l = self.buf[..n].trim_ascii().to_vec();
                self.buf.drain(..=n);
                return Some(l);
            }
            if self.buf.len() > 8 << 10 || !matches!(self.more(end).await, Ok(1..)) { return None; }
        }
    }
}

/// What to say about a peer that does not speak HTTP.
fn stranger(b: &[u8]) -> String {
    // A TLS alert, or the start of a handshake record.
    if matches!(b, [0x15 | 0x16, 3, ..]) { return "not an HTTP server but a TLS one, so try https://".into(); }
    let start = String::from_utf8_lossy(&b[..b.len().min(60)]).into_owned();
    let odd = start.chars().filter(|c| *c == char::REPLACEMENT_CHARACTER || c.is_control() && !c.is_whitespace()).count();
    if odd * 5 > start.chars().count() { "not an HTTP server, it sends binary data".into() } else { format!("not an HTTP server, it says {:?}", crate::ui::short(&start, 40)) }
}

/// Length of the header including the empty line that ends it.
fn end_of_head(b: &[u8]) -> Option<usize> {
    (0..b.len()).filter(|i| b[*i] == b'\n').find_map(|i| match b.get(i + 1..)? {
        [b'\n', ..] => Some(i + 2),
        [b'\r', b'\n', ..] => Some(i + 3),
        _ => None,
    })
}

/// One connection at a time, kept open between requests.
pub struct Session { client: Arc<Client>, conn: Option<Conn> }

impl Session {
    pub fn new(client: &Arc<Client>) -> Self { Self { client: client.clone(), conn: None } }
    /// Whether there is a connection to use again.
    pub fn open(&self) -> bool { self.conn.is_some() }

    /// Send one request. A failure drops the connection, so another try never
    /// meets a stale one. The caller repeats it, because retries count towards
    /// the request rate.
    pub async fn send(&mut self, to: &Origin, req: &[u8], want: Want) -> Result<Reply, Fail> {
        let limit = self.client.timeout;
        let end = Instant::now() + limit;
        let mut old = self.conn.take().filter(|c| c.to == *to);
        if let Some(c) = &mut old && !c.idle().await { old = None; }
        let mut conn = match old {
            Some(c) => c,
            None => timeout_at(end, self.client.connect(to, end)).await
                .map_err(|_| Fail::new(Why::Filtered, format!("no connection to {}:{} within {limit:?}", to.host, to.port)))??,
        };
        let reused = std::mem::replace(&mut conn.used, true);
        match conn.exchange(req, want, end, limit).await {
            // This answer comes from the proxy, not from the target.
            Ok((r, _)) if r.status == 407 && let Some(p) = self.client.proxied(to) => Err(Fail::new(Why::Unreachable, format!("proxy {}: {}", p.at.authority(), if p.login.is_some() { "wrong login" } else { "asks for a login" }))),
            Ok((r, keep)) => { if keep { self.conn = Some(conn); } Ok(r) }
            Err(e) => Err(Fail { reused, ..e }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn urls() {
        let p = |u: &str| split(u.as_bytes()).map(|p| (p.origin.url(), p.login, String::from_utf8_lossy(p.target).into_owned()));
        assert_eq!(p("http://a.b/../x?y#z").unwrap(), ("http://a.b".into(), None, "/../x?y#z".into()));
        assert_eq!(p("https://u:p%40@[::1]:8443").unwrap(), ("https://[::1]:8443".into(), Some("u:p@".into()), String::new()));
        assert_eq!(p("a.b:443?u=http://c").unwrap(), ("http://a.b:443".into(), None, "?u=http://c".into()));
        assert_eq!(p("https://b\u{fc}cher.example").unwrap().0, "https://xn--bcher-kva.example");
        for bad in ["", "http://", "ftp://a", "http://a:x/", "http://a:0/", "http://a:70000/", "http://a b/"] { assert!(p(bad).is_err(), "{bad}"); }
    }
    #[test]
    fn escaping() {
        let enc = |s: &[u8]| { let mut o = Vec::new(); encode(s, &mut o); String::from_utf8(o).unwrap() };
        assert_eq!(enc(b"../%2e%2e/a b#c\\d?e=[f]&g\xf1"), "../%2e%2e/a%20b%23c%5Cd?e=[f]&g%F1");
        assert_eq!(unescape(b"%2E%2e/%zz%4%41"), b"../%zz%4A");
        assert_eq!([basic("a:b"), basic("user:pass"), basic("x")], ["Basic YTpi", "Basic dXNlcjpwYXNz", "Basic eA=="]);
    }
    #[test]
    fn headers_with_control_characters_are_kept() {
        let r = Reply { status: 200, head: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 \x1b[31m\x07\r\nX-A: caf\xe9\tb\r\n\r\n".to_vec(), body: vec![], state: Body::Whole, size: 0, wait: Duration::ZERO, cert: None };
        let p = r.page();
        assert_eq!((p.header("server").as_str(), p.header("x-a").as_str()), ("Apache/2.4.49 [31m", "caf\u{fffd}\tb"));
    }
    #[test]
    fn strangers() {
        assert!(stranger(b"\x15\x03\x01\0\x02\x02\x16").contains("https://") && stranger(b"\x99\xfe\0\x01\x02\x03ab").contains("binary"));
        assert!(stranger(b"SSH-2.0-OpenSSH_9.6\r\n").contains("SSH-2.0"));
    }
    #[test]
    fn head_ends() {
        assert_eq!(end_of_head(b"HTTP/1.1 200\r\n\r\nbody"), Some(16));
        assert_eq!(end_of_head(b"HTTP/1.1 200\nA: b\n\nx"), Some(19));
        assert_eq!(end_of_head(b"HTTP/1.1 200\r\nA: b\r\n"), None);
    }
}

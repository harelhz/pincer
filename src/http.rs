//! HTTP for all web tools: a reqwest client for ordinary requests, and in
//! `raw` a client of our own for requests that must arrive exactly as written.
use crate::report::Cert;
use anyhow::{Result, anyhow};
use reqwest::{Client, RequestBuilder, header::HeaderMap};
use std::time::Duration;

mod inflate;
pub mod pace;
pub mod raw;

pub const UA: &str = concat!("pincer/", env!("CARGO_PKG_VERSION"));

pub struct ClientOpts<'a> { pub timeout: Duration, pub follow: bool, pub pool: usize, pub proxy: Option<&'a str> }

impl Default for ClientOpts<'_> {
    fn default() -> Self { Self { timeout: Duration::from_secs(8), follow: false, pool: 32, proxy: None } }
}

pub fn client(o: ClientOpts) -> Result<Client> {
    let mut b = Client::builder()
        .user_agent(UA)
        // Test targets routinely have self-signed certificates.
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .http1_only()
        .tcp_nodelay(true)
        .timeout(o.timeout)
        .connect_timeout(o.timeout)
        .pool_max_idle_per_host(o.pool)
        .redirect(if o.follow { reqwest::redirect::Policy::limited(5) } else { reqwest::redirect::Policy::none() });
    b = match o.proxy { Some(p) => b.proxy(reqwest::Proxy::all(p)?), None => b.no_proxy() };
    Ok(b.build()?)
}

/// Headers of the user as names and values. Content-Length is left out: it is
/// worked out for each request, and a wrong one makes the server wait forever.
pub fn parse_headers(list: &[String]) -> Result<Vec<(String, String)>> {
    list.iter()
        .map(|h| h.split_once(':').map(|(k, v)| (k.trim(), v.trim())).filter(|(k, _)| !k.is_empty() && !k.contains(char::is_whitespace))
            .map(|(k, v)| (k.to_string(), acceptable(k, v)))
            .ok_or_else(|| anyhow!("header must look like 'Name: value', got {h:?}")))
        .filter(|h| !h.as_ref().is_ok_and(|(k, _)| k.eq_ignore_ascii_case("content-length")))
        .collect()
}

/// Headers copied from a browser ask for brotli and zstd, which are not decoded
/// here; every check would then look at compressed bytes.
fn acceptable(name: &str, value: &str) -> String {
    if !name.eq_ignore_ascii_case("accept-encoding") { return value.into(); }
    let known = |t: &&str| !matches!(t.split(';').next().unwrap_or("").trim().to_ascii_lowercase().as_str(), "br" | "zstd" | "compress" | "dcb" | "dcz" | "*");
    let keep: Vec<_> = value.split(',').map(str::trim).filter(known).collect();
    if keep.is_empty() { "identity".into() } else { keep.join(", ") }
}

pub struct Page {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub size: u64,
    pub cert: Option<Cert>,
}

impl Page {
    /// The first value of a header.
    pub fn header(&self, k: &str) -> String {
        self.headers.get(k).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default()
    }
    /// Every value of a header that may occur more than once.
    pub fn all(&self, k: &str) -> Vec<String> {
        self.headers.get_all(k).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect()
    }
    pub fn text(&self) -> String { String::from_utf8_lossy(&self.body).into_owned() }
    pub fn title(&self) -> String {
        use std::sync::LazyLock;
        static RE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title").unwrap());
        RE.captures(&self.text()).map(|c| crate::ui::short(&c[1], 80)).unwrap_or_default()
    }
}

/// Send a request, keeping at most `cap` bytes of the body.
pub async fn fetch(req: RequestBuilder, cap: usize) -> reqwest::Result<Page> {
    let mut r = req.send().await?;
    let declared = r.content_length();
    let cert = r.extensions().get::<reqwest::tls::TlsInfo>().and_then(|t| t.peer_certificate()).and_then(parse_cert);
    let (status, headers) = (r.status().as_u16(), r.headers().clone());
    let mut body = Vec::new();
    // A body that is too slow or ends early does not make the status and headers worthless.
    let cut = loop {
        match r.chunk().await {
            Ok(Some(c)) => {
                let room = cap.saturating_sub(body.len());
                body.extend_from_slice(&c[..c.len().min(room)]);
                if c.len() > room { break true; }
            }
            Ok(None) => break false,
            Err(_) => break true,
        }
    };
    let mut size = if cut { declared.unwrap_or(body.len() as u64) } else { body.len() as u64 };
    if let Some(plain) = headers.get("content-encoding").and_then(|e| inflate::decode(e.to_str().ok()?, &body, cap)) {
        if !cut { size = plain.len() as u64; }
        body = plain;
    }
    Ok(Page { status, headers, body, size, cert })
}

/// Run something to its end, or drop it when the user asks to stop.
pub async fn until_stop<T>(f: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        _ = crate::stop::wait() => None,
        r = f => Some(r),
    }
}

fn parse_cert(der: &[u8]) -> Option<Cert> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(der).ok()?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n { names.push(crate::ui::clean(d)); }
        }
    }
    let subject = crate::ui::clean(&c.subject().to_string());
    let issuer = crate::ui::clean(&c.issuer().to_string());
    Some(Cert {
        self_signed: subject == issuer, subject, issuer, names,
        not_after: c.validity().not_after.to_string(),
        expired: c.validity().not_after < ASN1Time::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn headers() {
        let p = |h: &str| parse_headers(&[h.to_string()]).map(|mut v| v.remove(0).1);
        assert_eq!(p("Accept-Encoding: gzip, deflate, br, zstd").unwrap(), "gzip, deflate");
        assert_eq!(p("accept-encoding: br;q=1.0").unwrap(), "identity");
        assert_eq!(p("X: a, br").unwrap(), "a, br");
        for bad in ["nonsense", ": x", "GET http://a: b"] { assert!(p(bad).is_err(), "{bad}"); }
        assert!(parse_headers(&["content-length: 5".into()]).unwrap().is_empty());
    }
}

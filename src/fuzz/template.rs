//! Requests with keywords in them, and how words are put in their place.
use crate::http::raw::{self, Client, Origin, Reply};
use anyhow::{Context, Result, bail};
use std::borrow::Cow;

/// Marks the positions of sniper mode.
const MARK: &[u8] = "§".as_bytes();

#[derive(Clone, Debug, PartialEq)]
pub enum Part { Text(Vec<u8>), Word(usize) }

/// Text cut at its keywords. That happens once, longest keyword first, so a word
/// that contains a keyword (PINKY and PIN) is never taken for one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Text(pub Vec<Part>);

impl Text {
    pub fn new(text: &[u8], keys: &[&str]) -> Self {
        let (mut parts, mut plain, mut i) = (Vec::new(), Vec::new(), 0);
        while i < text.len() {
            let hit = keys.iter().enumerate().filter(|(_, k)| !k.is_empty() && text[i..].starts_with(k.as_bytes())).max_by_key(|(_, k)| k.len());
            if let Some((n, k)) = hit {
                if !plain.is_empty() { parts.push(Part::Text(std::mem::take(&mut plain))); }
                parts.push(Part::Word(n));
                i += k.len();
            } else {
                plain.push(text[i]);
                i += 1;
            }
        }
        if !plain.is_empty() { parts.push(Part::Text(plain)); }
        Self(parts)
    }
    pub fn uses(&self, key: usize) -> bool { self.0.contains(&Part::Word(key)) }
    pub fn varies(&self) -> bool { self.0.iter().any(|p| matches!(p, Part::Word(_))) }
    pub fn fill(&self, words: &[&[u8]], out: &mut Vec<u8>) {
        for p in &self.0 {
            match p { Part::Text(t) => out.extend_from_slice(t), Part::Word(n) => out.extend_from_slice(words.get(*n).copied().unwrap_or_default()) }
        }
    }
    /// Fill in words for use in a URL. The text around them is encoded already.
    fn fill_url(&self, words: &[&[u8]], as_is: bool, out: &mut Vec<u8>) {
        if as_is { return self.fill(words, out); }
        for p in &self.0 {
            match p { Part::Text(t) => out.extend_from_slice(t), Part::Word(n) => raw::encode(words.get(*n).copied().unwrap_or_default(), out) }
        }
    }
}

/// A request as the user wrote it, keywords included.
#[derive(Clone, Debug, Default)]
pub struct Source { pub method: String, pub url: String, pub headers: Vec<(String, String)>, pub body: Vec<u8> }

impl Source {
    /// Read a request saved by Burp, ZAP or ffuf. The Host header names the target.
    pub fn parse(file: &[u8], proto: &str) -> Result<Self> {
        let split = file.windows(4).position(|w| w == b"\r\n\r\n").map(|n| (n, n + 4)).into_iter()
            .chain(file.windows(2).position(|w| w == b"\n\n").map(|n| (n, n + 2))).min();
        let (head, body) = split.map_or((file, &b""[..]), |(a, b)| (&file[..a], &file[b..]));
        let head = std::str::from_utf8(head).context("the header is not valid UTF-8")?;
        let mut lines = head.trim_start().lines();
        let first = lines.next().unwrap_or("");
        let (method, rest) = first.split_once(' ').context("the first line must look like 'GET /path HTTP/1.1'")?;
        let target = rest.rsplit_once(' ').filter(|(_, v)| v.starts_with("HTTP/")).map_or(rest, |(t, _)| t).trim();
        let mut headers = Vec::new();
        for l in lines.filter(|l| !l.trim().is_empty()) {
            let Some((k, v)) = l.split_once(':').filter(|(k, _)| !k.trim().is_empty()) else { bail!("not a header line: {l:?}") };
            // The length is worked out for each request, and connections are kept open for speed.
            if !["content-length", "connection", "proxy-connection", "keep-alive"].iter().any(|h| k.trim().eq_ignore_ascii_case(h)) { headers.push(format!("{}: {}", k.trim(), v.trim())); }
        }
        let mut headers = crate::http::parse_headers(&headers)?;
        let host = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.as_str());
        let url = if target.contains("://") && !target.starts_with('/') { target.to_string() } else {
            format!("{proto}://{}{target}", host.filter(|h| !h.is_empty()).context("there is no Host header")?)
        };
        let chunked = headers.iter().position(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked"));
        // Chunk sizes would be wrong as soon as a word is filled in, so the body travels in one piece.
        let body = match chunked.and_then(|n| Some((n, unchunk(body)?))) {
            Some((n, whole)) => { headers.remove(n); whole }
            // Editors like to add a line break at the end of a file.
            None if chunked.is_none() => body.strip_suffix(b"\r\n").or(body.strip_suffix(b"\n")).unwrap_or(body).to_vec(),
            None => body.to_vec(),
        };
        Ok(Self { method: method.into(), url, headers, body })
    }

    /// Replace a header, or add it.
    pub fn set(&mut self, name: &str, value: String) {
        match self.headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) { Some(h) => h.1 = value, None => self.headers.push((name.into(), value)) }
    }

    /// The parts that may hold keywords or marks, one after the other.
    fn texts(&self) -> impl Iterator<Item = &[u8]> {
        [self.method.as_bytes(), self.url.as_bytes()].into_iter().chain(self.headers.iter().flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()])).chain([&self.body[..]])
    }
    pub fn contains(&self, key: &str) -> bool { self.texts().any(|t| t.windows(key.len()).any(|w| w == key.as_bytes())) }

    /// One request per §marked§ position, with `key` in that position and the defaults in all others.
    pub fn snipe(&self, key: &str) -> Result<Vec<Self>> {
        let marks: usize = self.texts().map(|t| count(t, MARK)).sum();
        if marks == 0 || self.texts().any(|t| !count(t, MARK).is_multiple_of(2)) { bail!("sniper mode needs its positions marked in pairs, e.g. ?id=§1§&page=§2§"); }
        (0..marks / 2).map(|at| {
            let mut n = 0;
            let mut cut = |t: &[u8]| -> Vec<u8> {
                let mut out = Vec::new();
                for (i, piece) in pieces(t, MARK).into_iter().enumerate() {
                    if i % 2 == 0 { out.extend_from_slice(piece); continue; }
                    out.extend_from_slice(if n == at { key.as_bytes() } else { piece });
                    n += 1;
                }
                out
            };
            let mut text = |t: &str| String::from_utf8_lossy(&cut(t.as_bytes())).into_owned();
            Ok(Self {
                method: text(&self.method), url: text(&self.url),
                headers: self.headers.iter().map(|(k, v)| (text(k), text(v))).collect(),
                body: cut(&self.body),
            })
        }).collect()
    }
}

/// The content of a chunked body, or `None` if it is not one from start to end.
fn unchunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = b.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(b[..end].split(|c| *c == b';').next()?).ok()?.trim();
        let n = usize::from_str_radix(size, 16).ok()?;
        b = &b[end + 2..];
        if n == 0 { return Some(out); }
        out.extend_from_slice(b.get(..n)?);
        b = b.get(n..)?.strip_prefix(b"\r\n")?;
    }
}

fn pieces<'a>(t: &'a [u8], sep: &[u8]) -> Vec<&'a [u8]> {
    let (mut out, mut rest) = (Vec::new(), t);
    while let Some(n) = rest.windows(sep.len()).position(|w| w == sep) {
        out.push(&rest[..n]);
        rest = &rest[n + sep.len()..];
    }
    out.push(rest);
    out
}
fn count(t: &[u8], sep: &[u8]) -> usize { pieces(t, sep).len() - 1 }

/// A request ready to be filled with words.
pub struct Shot {
    method: Text,
    /// The whole URL as written.
    url: Text,
    /// Host and encoded path, when no keyword changes the host.
    fixed: Option<(Origin, Text)>,
    head: Text,
    body: Text,
    has_host: bool,
    sized: bool,
    /// Send words in the URL without any encoding.
    as_is: bool,
}

impl Shot {
    /// `via` overrides where to connect to.
    pub fn new(src: &Source, keys: &[&str], as_is: bool, via: Option<Origin>) -> Result<Self> {
        let s = src.url.as_bytes();
        let at = s.windows(3).position(|w| w == b"://").map_or(0, |n| n + 3);
        let end = s[at..].iter().position(|b| b"/?#".contains(b)).map_or(s.len(), |n| at + n);
        let has = |n: &str| src.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
        let mut headers = src.headers.clone();
        let mut fixed = None;
        let has_host = has("host");
        if via.is_some() || !Text::new(&s[..end], keys).varies() {
            let parts = raw::split(&s[..end])?;
            if let Some(l) = parts.login.filter(|_| !has("authorization")) { headers.push(("Authorization".into(), raw::basic(&l))); }
            if !has_host { headers.insert(0, ("Host".into(), parts.origin.authority())); }
            fixed = Some((via.unwrap_or(parts.origin), Text::new(&target(&s[end..], as_is), keys)));
        }
        // A chunked body from a request file brings its own framing.
        let sized = (!src.body.is_empty() || matches!(src.method.as_str(), "POST" | "PUT" | "PATCH")) && !has("transfer-encoding");
        Ok(Self {
            method: Text::new(src.method.as_bytes(), keys), url: Text::new(s, keys), head: Text::new(raw::header_lines(None, &headers).as_bytes(), keys),
            body: Text::new(&src.body, keys), has_host: has_host || fixed.is_some(), fixed, sized, as_is,
        })
    }

    pub fn origin(&self) -> Option<&Origin> { self.fixed.as_ref().map(|f| &f.0) }
    /// True if the URL alone tells the words of a hit.
    pub fn url_shows(&self, keys: usize) -> bool { (0..keys).all(|k| self.url.uses(k)) }
    pub fn is_head(&self) -> bool { self.method == Text(vec![Part::Text(b"HEAD".to_vec())]) }
    /// Whether this is `http://host/dir/FUZZ`, which recursion needs.
    pub fn recursable(&self) -> bool {
        self.fixed.as_ref().is_some_and(|(_, t)| matches!(&t.0[..], [Part::Text(p), Part::Word(0)] if p.ends_with(b"/") && !p.contains(&b'?')))
            && ![&self.method, &self.head, &self.body].iter().any(|t| t.varies())
    }
    /// The same request for another directory, given as an encoded path that ends in a slash.
    pub fn under(&self, dir: &[u8]) -> Option<Self> {
        let (to, _) = self.fixed.as_ref()?;
        let path = Text(vec![Part::Text(dir.to_vec()), Part::Word(0)]);
        let url = Text(vec![Part::Text([to.url().as_bytes(), dir].concat()), Part::Word(0)]);
        Some(Self { method: self.method.clone(), url, fixed: Some((to.clone(), path)), head: self.head.clone(), body: self.body.clone(), ..*self })
    }

    /// Write the request for these words to `out`. Fails if they do not make a valid host.
    pub fn build(&self, client: &Client, words: &[&[u8]], out: &mut Vec<u8>) -> Result<Cow<'_, Origin>> {
        out.clear();
        self.method.fill(words, out);
        out.push(b' ');
        let (to, login) = match &self.fixed {
            Some((to, path)) => {
                out.extend_from_slice(client.target_prefix(to).as_bytes());
                path.fill_url(words, self.as_is, out);
                (Cow::Borrowed(to), None)
            }
            None => {
                let mut url = Vec::new();
                self.url.fill(words, &mut url);
                let p = raw::split(&url)?;
                out.extend_from_slice(client.target_prefix(&p.origin).as_bytes());
                out.extend(target(p.target, self.as_is));
                (Cow::Owned(p.origin), p.login)
            }
        };
        out.extend_from_slice(b" HTTP/1.1\r\n");
        if !self.has_host { out.extend_from_slice(format!("Host: {}\r\n", to.authority()).as_bytes()); }
        if let Some(l) = login { out.extend_from_slice(format!("Authorization: {}\r\n", raw::basic(&l)).as_bytes()); }
        self.head.fill(words, out);
        out.extend_from_slice(client.proxy_lines(&to).as_bytes());
        if self.sized {
            let mut body = Vec::new();
            self.body.fill(words, &mut body);
            out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            out.extend_from_slice(&body);
        } else {
            out.extend_from_slice(b"\r\n");
            self.body.fill(words, out);
        }
        Ok(to)
    }

    /// The URL as it goes out for these words.
    pub fn url(&self, words: &[&[u8]]) -> String {
        let mut out = Vec::new();
        match &self.fixed {
            Some((to, path)) => { out.extend(to.url().bytes()); path.fill_url(words, self.as_is, &mut out); }
            None => {
                let mut url = Vec::new();
                self.url.fill(words, &mut url);
                match raw::split(&url) { Ok(p) => { out.extend(p.origin.url().bytes()); out.extend(target(p.target, self.as_is)); } Err(_) => out = url }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    /// Get ready to follow redirects from the request for these words.
    pub fn trail(&self, to: &Origin, words: &[&[u8]]) -> Trail {
        let [mut method, mut head, mut body] = [vec![], vec![], vec![]];
        self.method.fill(words, &mut method);
        self.head.fill(words, &mut head);
        self.body.fill(words, &mut body);
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let mut headers: Vec<(String, String)> = text(&head).lines().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.into(), v.trim().into())).collect();
        let host = headers.iter().position(|(k, _)| k.eq_ignore_ascii_case("host")).map(|i| headers.remove(i).1);
        Trail { to: to.clone(), host: host.unwrap_or_else(|| to.authority()), target: self.url(words).splitn(4, '/').nth(3).map_or("/".into(), |t| format!("/{t}")), method: text(&method), headers, body }
    }

    /// The path of a request, without the query.
    pub fn path(&self, words: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some((_, path)) = &self.fixed { path.fill_url(words, self.as_is, &mut out); }
        out.truncate(out.iter().position(|b| *b == b'?').unwrap_or(out.len()));
        out
    }
}

/// Where a chain of redirects has got to.
pub struct Trail { pub to: Origin, host: String, target: String, method: String, headers: Vec<(String, String)>, body: Vec<u8> }

impl Trail {
    pub fn url(&self) -> String { format!("{}://{}{}", if self.to.tls { "https" } else { "http" }, self.host, self.target) }

    /// The request that a redirect asks for, if `r` is one.
    pub fn step(&mut self, client: &Client, r: &Reply) -> Option<Vec<u8>> {
        if !matches!(r.status, 301 | 302 | 303 | 307 | 308) { return None; }
        let next = reqwest::Url::parse(&self.url()).ok()?.join(&String::from_utf8_lossy(r.header("location")?)).ok()?;
        let p = raw::split(next.as_str().as_bytes()).ok()?;
        self.target = String::from_utf8_lossy(&target(p.target.split(|b| *b == b'#').next()?, false)).into_owned();
        // A virtual host stays on the address it was reached at.
        let here = p.origin.authority().eq_ignore_ascii_case(&self.host) && p.origin.tls == self.to.tls;
        if !here {
            // Logins are not for other hosts.
            let name = |h: &str| h.rsplit_once(':').map_or(h, |(n, _)| n).to_ascii_lowercase();
            if name(&p.origin.authority()) != name(&self.host) { self.headers.retain(|(k, _)| !["cookie", "authorization"].contains(&k.to_ascii_lowercase().as_str())); }
            // Another port or scheme of a virtual host lies at the address it was reached at, too.
            let same = name(&p.origin.authority()) == name(&self.host);
            self.host = p.origin.authority();
            self.to = if same { Origin { host: self.to.host.clone(), ..p.origin } } else { p.origin };
        }
        if matches!(r.status, 301..=303) && !matches!(self.method.as_str(), "GET" | "HEAD") {
            self.method = "GET".into();
            self.body.clear();
            self.headers.retain(|(k, _)| !k.to_ascii_lowercase().starts_with("content-"));
        }
        let headers: Vec<_> = [("Host".to_string(), self.host.clone())].into_iter().chain(self.headers.iter().cloned()).collect();
        Some(client.request(&self.to, &self.method, self.target.as_bytes(), &headers, &self.body))
    }
}

/// Path and query as sent: never empty, and encoded where that cannot be avoided.
fn target(t: &[u8], as_is: bool) -> Vec<u8> {
    let mut out = if t.starts_with(b"/") { Vec::new() } else { b"/".to_vec() };
    if as_is { out.extend_from_slice(t); } else { raw::encode(t, &mut out); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn send(s: &Source, keys: &[&str], words: &[&str], as_is: bool) -> String {
        let c = Client::new(Duration::from_secs(1), None).unwrap();
        let mut out = Vec::new();
        let words: Vec<_> = words.iter().map(|w| w.as_bytes()).collect();
        Shot::new(s, keys, as_is, None).unwrap().build(&c, &words, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn words_that_contain_keywords_stay_whole() {
        let fill = |t: &str, k: &[&str], w: &[&str]| {
            let mut o = Vec::new();
            Text::new(t.as_bytes(), k).fill(&w.iter().map(|w| w.as_bytes()).collect::<Vec<_>>(), &mut o);
            String::from_utf8(o).unwrap()
        };
        assert_eq!(fill("user=USER&pin=PIN", &["USER", "PIN"], &["PINKY", "1234"]), "user=PINKY&pin=1234");
        assert_eq!(fill("u=FUZZ&p=FUZZ2", &["FUZZ", "FUZZ2"], &["a", "b"]), "u=a&p=b");
        assert_eq!(fill("FUZZFUZZ", &["FUZZ"], &["é"]), "éé");
    }

    #[test]
    fn paths_arrive_as_written() {
        let s = Source { method: "GET".into(), url: "http://h:8080/FUZZ".into(), ..Default::default() };
        for (word, want) in [("../../etc/passwd", "/../../etc/passwd"), ("%2e%2e/x", "/%2e%2e/x"), ("..\\win.ini", "/..%5Cwin.ini"), ("a b#c", "/a%20b%23c"), ("?x=1", "/?x=1")] {
            assert!(send(&s, &["FUZZ"], &[word], false).starts_with(&format!("GET {want} HTTP/1.1\r\nHost: h:8080\r\nUser-Agent: ")), "{word}");
        }
        assert!(send(&s, &["FUZZ"], &["a|b\\c"], true).starts_with("GET /a|b\\c HTTP/1.1\r\n"));
    }

    #[test]
    fn keywords_in_host_port_and_whole_url() {
        for (url, word, want, host) in [("http://127.0.0.1:FUZZ/a", "81", "/a", "127.0.0.1:81"), ("FUZZ", "https://a.b/c d", "/c%20d", "a.b"), ("http://FUZZ.x.org", "www", "/", "www.x.org")] {
            let s = Source { method: "GET".into(), url: url.into(), ..Default::default() };
            assert!(send(&s, &["FUZZ"], &[word], false).starts_with(&format!("GET {want} HTTP/1.1\r\nHost: {host}\r\n")), "{url}");
        }
    }

    #[test]
    fn request_files() {
        let s = Source::parse(b"POST /a?b=FUZZ HTTP/2\r\nHost: t.org\r\nX-Case: v\r\nAccept-Encoding: gzip, br\r\nContent-Length: 999\r\nConnection: close\r\n\r\nq=FUZZ\n", "https").unwrap();
        assert_eq!((s.method.as_str(), s.url.as_str(), &s.body[..]), ("POST", "https://t.org/a?b=FUZZ", &b"q=FUZZ"[..]));
        let r = send(&s, &["FUZZ"], &["12345"], false);
        assert!(r.starts_with("POST /a?b=12345 HTTP/1.1\r\n") && r.contains("\r\nHost: t.org\r\nX-Case: v\r\nAccept-Encoding: gzip\r\n"), "{r}");
        assert!(r.ends_with("Content-Length: 7\r\n\r\nq=12345") && !r.contains("999") && !r.contains("Connection"), "{r}");
        let s = Source::parse(b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nFUZZ=\r\n2\r\n\r\n\r\n0\r\n\r\n", "http").unwrap();
        let r = send(&s, &["FUZZ"], &["long word"], false);
        assert!(r.ends_with("Content-Length: 12\r\n\r\nlong word=\r\n") && !r.contains("chunked"), "{r}");
        // Something that is not chunked is sent as it is.
        let s = Source::parse(b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nFUZZ\r\n", "http").unwrap();
        assert!(send(&s, &["FUZZ"], &["a"], false).ends_with("chunked\r\nUser-Agent: pincer/0.2.0\r\nAccept: */*\r\n\r\nzz\r\na\r\n"));
        for bad in ["", "GET", "GET / HTTP/1.1\nX: y\n\n", "GET / HTTP/1.1\nHost: a\nnonsense\n\n"] { assert!(Source::parse(bad.as_bytes(), "http").is_err(), "{bad:?}"); }
    }

    #[test]
    fn redirects_of_virtual_hosts_stay_at_their_address() {
        let c = Client::new(Duration::from_secs(1), None).unwrap();
        let go = |to: &str| {
            let s = Source { method: "GET".into(), url: "http://10.0.0.1:8080/FUZZ".into(), headers: vec![("Host".into(), "dev.box.test".into()), ("Cookie".into(), "a=1".into())], body: vec![] };
            let mut t = Shot::new(&s, &["FUZZ"], false, None).unwrap().trail(&Origin { tls: false, host: "10.0.0.1".into(), port: 8080 }, &[b"x"]);
            let r = Reply { status: 302, head: format!("HTTP/1.1 302 X\r\nLocation: {to}\r\n\r\n").into(), body: vec![], state: raw::Body::Whole, size: 0, wait: Duration::ZERO, cert: None };
            let req = String::from_utf8(t.step(&c, &r).unwrap()).unwrap();
            (t.to.url(), t.url(), req.contains("Cookie: a=1"))
        };
        assert_eq!(go("/in"), ("http://10.0.0.1:8080".into(), "http://dev.box.test/in".into(), true));
        assert_eq!(go("https://dev.box.test/in"), ("https://10.0.0.1".into(), "https://dev.box.test/in".into(), true));
        assert_eq!(go("http://other.test/in"), ("http://other.test".into(), "http://other.test/in".into(), false), "cookies are not for other hosts");
    }

    #[test]
    fn sniper_positions() {
        let s = Source { method: "GET".into(), url: "http://h/§a§?x=§b§".into(), headers: vec![("X".into(), "§c§".into())], body: vec![] };
        let all: Vec<_> = s.snipe("FUZZ").unwrap().into_iter().map(|s| format!("{} {}", s.url, s.headers[0].1)).collect();
        assert_eq!(all, ["http://h/FUZZ?x=b c", "http://h/a?x=FUZZ c", "http://h/a?x=b FUZZ"]);
        assert!(Source { url: "http://h/§a".into(), ..Default::default() }.snipe("FUZZ").is_err());
    }
}

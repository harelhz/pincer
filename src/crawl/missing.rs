//! Recognises "not found" pages that are sent with status 200 or as a redirect.
//!
//! Comparing sizes or similarity would also drop real pages that share a big
//! layout. Instead, two requests for paths that cannot exist show which words
//! of the error page are fixed; a page counts as missing only if all of them match.
use reqwest::Url;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

/// Stands for "the requested path" where an error page repeats it.
const ECHO: &str = "\u{1}";

fn split(s: &str) -> impl Iterator<Item = &str> { s.split(|c: char| c.is_whitespace() || "<>\"'".contains(c)).filter(|w| !w.is_empty()) }

fn hash(s: &str) -> u64 { let mut h = DefaultHasher::new(); s.hash(&mut h); h.finish() }

/// Spellings of the requested path that a page might repeat, longest first.
fn echoes(u: &Url) -> Vec<String> {
    let path = u.path();
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let full = u.query().map(|q| format!("{path}?{q}")).unwrap_or_default();
    let mut v: Vec<String> = [u.as_str(), &full, path, path.trim_start_matches('/'), last, last.rsplit_once('.').map_or("", |x| x.0)].iter()
        .flat_map(|s| [s.to_string(), s.replace('&', "&amp;")]).collect();
    v.retain(|s| s.len() > 1);
    v.sort_by_key(|s| std::cmp::Reverse(s.len()));
    v.dedup();
    v
}

/// The words of a response, both as they are and with the requested path replaced.
pub struct Print { status: u16, location: String, raw: Vec<u64>, blank: Vec<u64> }

impl Print {
    pub fn new(status: u16, location: &str, body: &str, u: &Url) -> Self {
        let names = echoes(u);
        let blank = |s: &str| {
            // Short names occur inside other words, so they must stand alone.
            if names.iter().any(|n| n == s) { return ECHO.to_string(); }
            names.iter().filter(|n| n.len() > 3).fold(s.to_string(), |s, n| if s.contains(n.as_str()) { s.replace(n.as_str(), ECHO) } else { s })
        };
        Self {
            status, location: blank(location),
            raw: split(body).map(hash).collect(),
            blank: split(body).map(|w| hash(&blank(w))).collect(),
        }
    }
    pub fn is_redirect(&self) -> bool { (300..400).contains(&self.status) }
    /// Hash of the page without its own address, equal for copies of one page.
    pub fn id(&self) -> u64 { let mut h = DefaultHasher::new(); self.blank.hash(&mut h); h.finish() }

    /// Share of words that agree, 0 when the layout differs.
    pub fn similarity(&self, other: &Print) -> f64 {
        if self.status != other.status || self.location != other.location || self.raw.len() != other.raw.len() { return 0.0; }
        if self.raw.is_empty() { return 1.0; }
        let same = (0..self.raw.len()).filter(|i| self.raw[*i] == other.raw[*i] || self.blank[*i] == other.blank[*i]).count();
        same as f64 / self.raw.len() as f64
    }
}

/// An error page: `None` marks words that change from one request to the next.
pub struct Template { status: u16, location: String, words: Vec<Option<u64>> }

impl Template {
    pub fn learn(prints: &[Print]) -> Vec<Self> {
        let whole = |p: &Print| Self { status: p.status, location: p.location.clone(), words: p.blank.iter().copied().map(Some).collect() };
        if let [a, b] = prints && a.status == b.status && a.location == b.location && a.raw.len() == b.raw.len() {
            let words: Vec<_> = a.blank.iter().zip(&b.blank).map(|(x, y)| (x == y).then_some(*x)).collect();
            // A template that is mostly variable would match anything of that length.
            if words.iter().filter(|w| w.is_none()).count() * 3 <= words.len() { return vec![Self { words, ..whole(a) }]; }
        }
        prints.iter().map(whole).collect()
    }
    pub fn matches(&self, p: &Print) -> bool {
        if self.status != p.status || self.location != p.location { return false; }
        if p.is_redirect() { return true; }
        self.words.len() == p.raw.len() && self.words.iter().enumerate().all(|(i, w)| w.is_none_or(|w| w == p.raw[i] || w == p.blank[i]))
    }
}

/// Whether a page says that nothing is there. This alone proves nothing, but it is worth a comparison.
pub fn sounds_missing(html: &str) -> bool {
    use std::sync::LazyLock;
    static SAYS: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(
        r"(?i)\b404\b|not[ _-]?found|(does not|doesn.?t|didn.?t) exist|no such (page|file|post|article|item)|(could not|couldn.?t|cannot|can.?t|unable to) (be )?f(ind|ound)|no longer (available|exist)|nothing (was )?found|page (is )?missing").ok());
    static HEAD: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r"(?is)<(?:title|h[1-3])\b[^>]*>(.{0,300}?)</").ok());
    let (Some(says), Some(head)) = (&*SAYS, &*HEAD) else { return false };
    if html.len() < 2000 { return says.is_match(html); }
    head.captures_iter(html).take(20).any(|c| says.is_match(&c[1]))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn p(path: &str, body: &str) -> Print { Print::new(200, "", body, &Url::parse(&format!("http://h{path}")).unwrap()) }

    #[test]
    fn learns_the_error_page() {
        let page = |path: &str, n: u32| format!("<nav><a href='/about'>About</a> <a href='/gone'>x</a></nav><p>Sorry, {path} is missing. Request {n}</p>");
        let t = Template::learn(&[p("/qwertyuiop", &page("/qwertyuiop", 17)), p("/zxcvbnmasdfgh", &page("/zxcvbnmasdfgh", 99))]);
        assert_eq!(t.len(), 1);
        for path in ["/ab", "/gone", "/deep/er/page.html", "/about"] { assert!(t[0].matches(&p(path, &page(path, 5))), "{path}"); }
        // A real page with the same layout and the same number of words.
        assert!(!t[0].matches(&p("/real", "<nav><a href='/about'>About</a> <a href='/gone'>x</a></nav><p>Hello, this is real. Request 5</p>")));
        assert!(!t[0].matches(&p("/x", "short")));
    }

    #[test]
    fn redirects_and_random_pages() {
        let r = |path: &str, to: &str| Print::new(302, to, "", &Url::parse(&format!("http://h{path}")).unwrap());
        let t = Template::learn(&[r("/aaaaaaaa", "/login?next=/aaaaaaaa"), r("/bbbbbbbbbb", "/login?next=/bbbbbbbbbb")]);
        assert!(t[0].matches(&r("/secret", "/login?next=/secret")) && !t[0].matches(&r("/old", "/new")));
        assert_eq!(Template::learn(&[p("/a1", "x y z"), p("/b1", "q w e")]).len(), 2);
    }

    #[test]
    fn wording() {
        assert!(sounds_missing("<h1>Post not found</h1>") && sounds_missing("{\"error\":\"Not Found\"}") && sounds_missing("this page doesn't exist"));
        assert!(!sounds_missing("<h1>Lost and found</h1>") && !sounds_missing(&format!("<h1>Guide</h1>{}404 not found", "x ".repeat(2000))));
    }
}

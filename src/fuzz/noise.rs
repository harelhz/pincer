//! Automatic filtering of catch-all answers.
//!
//! Random words are asked first. They are unique, so their echoes in the answer
//! can be found, and with them the same answer can be predicted for any other
//! word. Only pages that match the prediction are hidden: a redirect to another
//! place or a JSON reply with other content is a real hit, even if its size is
//! the same.
use super::rules::Sample;
use super::template::{Part, Text};
use crate::http::raw::{Body, Reply, encode, unescape};
use crate::ui;
use std::collections::HashSet;

/// An answer to a word that cannot exist.
pub struct Probe { pub words: Vec<Vec<u8>>, pub sample: Sample, pub reply: Reply }
impl Probe {
    fn words(&self) -> Vec<&[u8]> { self.words.iter().map(Vec::as_slice).collect() }
    /// Size of the page without the echoes of the words.
    fn bare(&self) -> i64 { let w = self.words(); self.sample.size as i64 - echoes(&find(&self.reply.body, &w), &w) }
    /// Whether two random words got about the same answer.
    pub fn alike(&self, o: &Probe) -> bool {
        let (a, b) = (&self.sample, &o.sample);
        a.status == b.status && (a.status / 100 == 3 || (a.words, a.lines) == (b.words, b.lines) || self.bare().abs_diff(o.bare()) <= 64 + self.bare().unsigned_abs() / 8)
    }
    fn location(&self) -> &[u8] { self.reply.header("location").unwrap_or_default() }
}

pub struct Noise {
    status: u16,
    location: Rule,
    body: Rule,
    /// The body was not read to the end, so the prediction may stop early.
    partial: bool,
    /// Announced size of a body that was too long to read.
    unread: Option<u64>,
    /// How often each word occurs in the whole page.
    echoed: Vec<usize>,
    /// Smallest and largest size so far, without the echoed words.
    size: (i64, i64),
    shape: (usize, usize),
    /// If the content changes: all words that occur in it.
    known: HashSet<Vec<u8>>,
}

struct Rule {
    text: Text,
    /// Set if the answers differ even apart from the words: then `text` is only what they start with, and this is how they end.
    tail: Option<Vec<u8>>,
}

impl Noise {
    /// Learn from two answers to different words. They must have the same status.
    pub fn learn(a: &Probe, b: &Probe) -> Self {
        let (wa, wb) = (a.words(), b.words());
        let location = Rule::learn(a.location(), &wa, b.location(), &wb);
        let body = Rule::learn(&a.reply.body, &wa, &b.reply.body, &wb);
        let (sa, sb) = (a.bare(), b.bare());
        let all = find(&a.reply.body, &wa);
        let known = if body.tail.is_some() { vocabulary(&a.reply.body).chain(vocabulary(&b.reply.body)).collect() } else { HashSet::new() };
        Self {
            echoed: (0..wa.len()).map(|k| all.0.iter().filter(|p| matches!(p, Part::Word(n) if *n == k)).count()).collect(),
            status: a.sample.status, location, body,
            partial: a.reply.state == Body::Cut, unread: (a.reply.state == Body::Skipped).then_some(a.sample.size),
            size: (sa.min(sb), sa.max(sb)), shape: (a.sample.words, a.sample.lines), known,
        }
    }

    /// Whether an answer is so close to this one that a closer look is worth a request.
    pub fn resembles(&self, s: &Sample) -> bool {
        s.status == self.status && (s.status / 100 == 3 || (s.words, s.lines) == self.shape || (self.size.0 * 7 / 8 - 64..=self.size.1 * 9 / 8 + 64).contains(&(s.size as i64)))
    }

    /// Whether the size changes as well, so that more samples help.
    pub fn stretches(&self) -> bool { self.body.tail.is_some() && self.size.0 < self.size.1 }
    /// Take another answer to a word that cannot exist into account. False if it teaches nothing new.
    pub fn stretch(&mut self, p: &Probe) -> bool {
        let (n, old) = (p.bare(), self.size);
        self.size = (old.0.min(n), old.1.max(n));
        self.size != old
    }

    /// Whether this is what the server would say to these words if they did not exist.
    pub fn hides(&self, s: &Sample, r: &Reply, words: &[&[u8]]) -> bool {
        // An error page names the path, and that ends before the query.
        let path = |w: &[u8]| w.iter().position(|b| *b == b'?').unwrap_or(w.len());
        self.explains(s, r, words) || words.iter().any(|w| path(w) < w.len()) && self.explains(s, r, &words.iter().map(|w| &w[..path(w)]).collect::<Vec<_>>())
    }

    fn explains(&self, s: &Sample, r: &Reply, words: &[&[u8]]) -> bool {
        if s.status != self.status || !self.location.fits(r.header("location").unwrap_or_default(), words, false) { return false; }
        if let Some(n) = self.unread { return s.size == n; }
        if r.state == Body::Skipped || (r.state == Body::Cut && r.body.is_empty()) { return false; }
        let framed = self.body.fits(&r.body, words, self.partial || r.state == Body::Cut);
        if self.body.tail.is_none() { return framed; }
        // The content changes from one answer to the next, so the numbers have to agree as well.
        let (least, most) = self.size;
        let slack = most - least + 1;
        let (mut near, mut alike, mut about) = (false, false, false);
        for way in SPELLINGS {
            let (mut bytes, mut spaces) = (0, 0);
            for (w, n) in words.iter().zip(&self.echoed) {
                let w = way(w);
                bytes += (w.len() * n) as i64;
                spaces += (w.iter().filter(|b| **b == b' ').count() * n) as i64;
            }
            let bare = s.size as i64 - bytes;
            near |= (least - slack..=most + slack).contains(&bare);
            about |= (least - slack - most / 4..=most + slack + most / 4).contains(&bare);
            alike |= (s.words as i64 - spaces, s.lines) == (self.shape.0 as i64, self.shape.1);
        }
        if framed && if self.body.known() >= 16 { near || (alike && self.shape.0 >= 10) } else { near && alike } { return true; }
        // The answers so far may have more in common than others do. But a page that is a find says something new.
        about && self.known.len() > 2 && !vocabulary(&r.body).any(|v| !self.known.contains(&v) && !words.iter().any(|w| w.to_ascii_lowercase().windows(v.len()).any(|x| x == v)))
    }

    /// One line for the user, e.g. `302 to /login?next=/FUZZ`.
    pub fn describe(&self, keys: &[&str]) -> String {
        let mut s = self.status.to_string();
        let to = show(&self.location.text, keys);
        if !to.is_empty() { s += &format!(" to {}{}", ui::short(&to, 100), if self.location.tail.is_some() { "..." } else { "" }); }
        if let Some(n) = self.unread { return format!("{s}, {n} bytes"); }
        let echo = if self.body.text.varies() { " and the word" } else { "" };
        let change = if self.body.tail.is_some() { ", changing content" } else { "" };
        format!("{s}, {} bytes{echo}{change}", self.size.0.midpoint(self.size.1).max(0))
    }
}

impl Rule {
    fn learn(a: &[u8], wa: &[&[u8]], b: &[u8], wb: &[&[u8]]) -> Self {
        let text = find(a, wa);
        let (at, parts, inside) = follow(&text, b, wb);
        if at == b.len() && parts == text.0.len() { return Self { text, tail: None }; }
        // Keep what both begin with, and what both end with after that.
        let mut head = text.0[..parts].to_vec();
        let rest = match text.0.get(parts) {
            Some(Part::Text(t)) => {
                let same = settled(&t[..inside]);
                if same > 0 { head.push(Part::Text(t[..same].to_vec())); }
                if parts + 1 == text.0.len() { &t[inside..] } else { &[][..] }
            }
            _ => &[],
        };
        let rest = if rest.is_empty() && parts + 1 < text.0.len() { match text.0.last() { Some(Part::Text(t)) => &t[..], _ => &[] } } else { rest };
        let n = rest.iter().rev().zip(b[at..].iter().rev()).take_while(|(x, y)| x == y).count();
        let mut tail = rest[rest.len() - n..].to_vec();
        tail.reverse();
        tail.truncate(settled(&tail));
        tail.reverse();
        Self { text: Text(head), tail: Some(tail) }
    }

    fn fits(&self, page: &[u8], words: &[&[u8]], partial: bool) -> bool {
        let (at, parts, _) = follow(&self.text, page, words);
        let done = parts == self.text.0.len();
        match &self.tail {
            _ if partial && at == page.len() && at > 0 => true,
            None => done && (at == page.len() || partial),
            Some(t) => done && (partial || page[at..].ends_with(t)),
        }
    }
    /// Bytes that are the same in every answer.
    fn known(&self) -> usize {
        self.text.0.iter().map(|p| if let Part::Text(t) = p { t.len() } else { 0 }).sum::<usize>() + self.tail.as_ref().map_or(0, Vec::len)
    }
}

/// How much of `t` to rely on if what comes after it varies. The beginning of an id, a counter or a
/// time is the same in two answers in a row, but not for long: `15:08:1|1` stands for all of `15:08:11`.
fn settled(t: &[u8]) -> usize {
    let mut n = t.len();
    loop {
        while n > 0 && t[n - 1].is_ascii_alphanumeric() { n -= 1; }
        if n < 2 || !b":.,-".contains(&t[n - 1]) || !t[n - 2].is_ascii_digit() { return n; }
        n -= 1;
    }
}

/// The ways in which most servers repeat a word: as sent, decoded, and either of them escaped for HTML.
type Spelling = fn(&[u8]) -> Vec<u8>;
const SPELLINGS: [Spelling; 5] = [<[u8]>::to_vec, quoted, unescape, |w| escaped(w), |w| escaped(&unescape(w))];

fn quoted(w: &[u8]) -> Vec<u8> { let mut out = Vec::new(); encode(w, &mut out); out }
fn escaped(w: &[u8]) -> Vec<u8> {
    w.iter().flat_map(|b| match b { b'&' => &b"&amp;"[..], b'<' => b"&lt;", b'>' => b"&gt;", b'"' => b"&quot;", b'\'' => b"&#39;", b => std::slice::from_ref(b) }).copied().collect()
}

/// The words of a page, without ids and numbers.
fn vocabulary(page: &[u8]) -> impl Iterator<Item = Vec<u8>> {
    page.split(|c| !c.is_ascii_alphanumeric()).filter(|w| w.len() > 1 && !w.iter().any(u8::is_ascii_digit)).map(<[u8]>::to_ascii_lowercase)
}

/// Bytes that echoed words take up.
fn echoes(t: &Text, words: &[&[u8]]) -> i64 { t.0.iter().map(|p| if let Part::Word(k) = p { words.get(*k).map_or(0, |w| w.len() as i64) } else { 0 }).sum() }

fn show(t: &Text, keys: &[&str]) -> String {
    let mut out = Vec::new();
    t.fill(&keys.iter().map(|k| k.as_bytes()).collect::<Vec<_>>(), &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// Cut a page at the echoes of random words.
fn find(page: &[u8], words: &[&[u8]]) -> Text {
    let (mut parts, mut from, mut i) = (Vec::new(), 0, 0);
    while i < page.len() {
        let hit = words.iter().enumerate().find(|(_, w)| !w.is_empty() && page[i..].get(..w.len()).is_some_and(|p| p.eq_ignore_ascii_case(w)));
        let Some((k, w)) = hit else { i += 1; continue };
        if from < i { parts.push(Part::Text(page[from..i].to_vec())); }
        parts.push(Part::Word(k));
        i += w.len();
        from = i;
    }
    if from < page.len() { parts.push(Part::Text(page[from..].to_vec())); }
    Text(parts)
}

/// How far a page follows a pattern: bytes of the page, whole parts of the pattern, and bytes of the part after those.
fn follow(t: &Text, page: &[u8], words: &[&[u8]]) -> (usize, usize, usize) {
    let mut at = 0;
    for (i, p) in t.0.iter().enumerate() {
        match p {
            Part::Text(t) if page[at..].starts_with(t) => at += t.len(),
            Part::Text(t) => { let n = t.iter().zip(&page[at..]).take_while(|(a, b)| a == b).count(); return (at + n, i, n); }
            Part::Word(k) => match echo(&page[at..], words.get(*k).copied().unwrap_or_default()) { Some(n) => at += n, None => return (at, i, 0) },
        }
    }
    (at, t.0.len(), 0)
}

/// Length of the word at the start of `page`, however the server spells it: as sent, decoded, or escaped for HTML, JSON or a URL.
fn echo(page: &[u8], word: &[u8]) -> Option<usize> { spell(page, word).or_else(|| spell(page, &unescape(word))) }

fn spell(page: &[u8], word: &[u8]) -> Option<usize> {
    let mut at = 0;
    for &c in word {
        let rest = &page[at..];
        at += match rest {
            [b'%', a, b, ..] if unescape(&[b'%', *a, *b]) == [c] => 3,
            [b'&', ..] if entity(rest).is_some_and(|(e, _)| e == c) => entity(rest)?.1,
            [b'\\', b'u', b'0', b'0', a, b, ..] if unescape(&[b'%', *a, *b]) == [c] => 6,
            [b'\\', b, ..] if *b == c => 2,
            [b'+', ..] if c == b' ' => 1,
            [b, ..] if b.eq_ignore_ascii_case(&c) => 1,
            _ => return None,
        };
    }
    Some(at)
}

/// The character an HTML entity stands for, and the length of the entity.
fn entity(b: &[u8]) -> Option<(u8, usize)> {
    let end = b.iter().take(9).position(|c| *c == b';')?;
    let name = std::str::from_utf8(&b[1..end]).ok()?;
    let c = match name {
        "amp" => b'&', "lt" => b'<', "gt" => b'>', "quot" => b'"', "apos" => b'\'',
        n => match n.strip_prefix("#x").or(n.strip_prefix("#X")) { Some(h) => u8::from_str_radix(h, 16).ok()?, None => n.strip_prefix('#')?.parse().ok()? },
    };
    Some((c, end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(word: &str, status: u16, location: &str, body: &str) -> Probe {
        let head = if location.is_empty() { "HTTP/1.1 200 X\r\n\r\n".to_string() } else { format!("HTTP/1.1 302 X\r\nLocation: {location}\r\n\r\n") };
        let reply = Reply { status, head: head.into(), body: body.into(), state: Body::Whole, size: body.len() as u64, wait: Default::default(), cert: None };
        Probe { words: vec![word.into()], sample: Sample::of(&reply), reply }
    }
    fn hides(n: &Noise, word: &str, status: u16, location: &str, body: &str) -> bool {
        let p = probe(word, status, location, body);
        n.hides(&p.sample, &p.reply, &[word.as_bytes()])
    }

    #[test]
    fn redirects_are_told_apart_by_target() {
        let n = Noise::learn(&probe("Xk3kd92hs", 302, "/login", ""), &probe("9dkeLs82hfkeis", 302, "/login", ""));
        // Short words that occur in the target must not confuse it.
        for w in ["log", "in", "login", "a", "about"] { assert!(hides(&n, w, 302, "/login", ""), "{w}"); }
        assert!(!hides(&n, "old", 302, "/s3cret-dashboard/", ""));
        assert_eq!(n.describe(&["FUZZ"]), "302 to /login, 0 bytes");
        let n = Noise::learn(&probe("Xk3kd92hs", 302, "/login?next=/Xk3kd92hs", ""), &probe("9dkeLs82hfkeis", 302, "/login?next=/9dkeLs82hfkeis", ""));
        assert!(hides(&n, "a b", 302, "/login?next=%2Fa%20b".replace("%2F", "/").as_str(), "") && !hides(&n, "old", 302, "/new", ""));
        assert_eq!(n.describe(&["FUZZ"]), "302 to /login?next=/FUZZ, 0 bytes");
    }

    #[test]
    fn minified_json_is_compared_by_content() {
        let no = |w: &str| format!(r#"{{"error":"NotFound","path":"/{w}"}}"#);
        let n = Noise::learn(&probe("Xk3kd92hs", 200, "", &no("Xk3kd92hs")), &probe("9dkeLs82hfkeis", 200, "", &no("9dkeLs82hfkeis")));
        assert!(hides(&n, "nothere", 200, "", &no("nothere")));
        assert!(!hides(&n, "users", 200, "", r#"{"users":["a","b"],"secret":"s3cr3t"}"#));
        // The same size as the predicted answer.
        let real = r#"{"debug":true,"db":"mysql://root@db"}"#;
        assert_eq!(real.len(), no("config").len());
        assert!(!hides(&n, "config", 200, "", real));
    }

    #[test]
    fn echoes_in_every_spelling() {
        let page = |w: &str| format!("<p>Sorry, /{w} is missing. <a href='/{w}'>again</a>");
        let n = Noise::learn(&probe("Xk3kd92hs", 200, "", &page("Xk3kd92hs")), &probe("9dkeLs82hfkeis", 200, "", &page("9dkeLs82hfkeis")));
        assert!(hides(&n, "a<b>&\"'", 200, "", "<p>Sorry, /a&lt;b&gt;&amp;&quot;&#39; is missing. <a href='/a%3Cb%3E%26%22%27'>again</a>"));
        assert!(hides(&n, "%2e%2e/x", 200, "", "<p>Sorry, /../x is missing. <a href='/%2e%2e\\/x'>again</a>"));
        assert!(!hides(&n, "admin", 200, "", "<p>Sorry, /admin is missing. <a href='/login'>again</a>"));
    }

    #[test]
    fn ids_and_times_move_on() {
        assert_eq!([&b"<i>6b2d194b"[..], b"at 15:08:1", b"took 0.", b"id: ", b"/session/ab", b"a, b", b""].map(settled), [3, 3, 5, 4, 9, 3, 0]);
        // Two answers within a millisecond, and one much later.
        let page = |w: &str, id: &str, at: &str| format!("<html><h1>Oops</h1><p>{w} could not be found</p><small>{id}</small> 2026-12-24 {at} GMT</html>");
        let n = Noise::learn(&probe("Xk3kd92hs", 200, "", &page("Xk3kd92hs", "6b2d194b45b21", "15:08:11")), &probe("9dkeLs82hfkeis", 200, "", &page("9dkeLs82hfkeis", "6b2d194b45c03", "15:08:11")));
        assert!(hides(&n, "xls", 200, "", &page("xls", "6b2e01aa01f7c", "15:08:11")));
        assert!(hides(&n, "xls", 200, "", &page("xls", "6b2e01aa01f7c", "17:59:00")), "the time was the same twice, but it says nothing new");
        // Where nothing changed at first, numbers may mean something. It takes a third answer to know better.
        let page = |w: &str, at: &str| format!("<p>{w} could not be found</p> {at}");
        let n = Noise::learn(&probe("Xk3kd92hs", 200, "", &page("Xk3kd92hs", "15:08")), &probe("9dkeLs82hfkeis", 200, "", &page("9dkeLs82hfkeis", "15:08")));
        assert!(!hides(&n, "xls", 200, "", &page("xls", "15:09")) && n.resembles(&probe("xls", 200, "", &page("xls", "15:09")).sample));
        let n = Noise::learn(&probe("Xk3kd92hs", 200, "", &page("Xk3kd92hs", "15:08")), &probe("9dkeLs82hfkeis", 200, "", &page("9dkeLs82hfkeis", "15:09")));
        assert!(hides(&n, "xls", 200, "", &page("xls", "16:10")));
        assert!(!hides(&n, "xls", 200, "", "<html><h1>Report</h1><p>all of it is here for you</p><small>x</small> GMT</html>"));
        let n = Noise::learn(&probe("Xk3kd92hs", 302, "/s/1201", ""), &probe("9dkeLs82hfkeis", 302, "/s/1202", ""));
        assert!(hides(&n, "a", 302, "/s/1310", "") && !hides(&n, "a", 302, "/panel", ""));
    }

    #[test]
    fn changing_content_around_words_of_every_kind() {
        // The word comes after the part that varies, and in several spellings.
        let page = |w: &str, id: &str| format!("<html><small>{id}</small><h1>Oops</h1><p>{w} could not be found</p></html>");
        let n = Noise::learn(&probe("Xk3kd92hs", 200, "", &page("Xk3kd92hs", "6b2d194b45b21")), &probe("9dkeLs82hfkeis", 200, "", &page("9dkeLs82hfkeis", "9aa0194b45c03")));
        for (w, shown) in [("Program Files", "Program%20Files"), ("Program Files", "Program Files"), ("a%20b", "a b"), ("a&b<c>d", "a&amp;b&lt;c&gt;d"), ("dns?name=a.b&type=A", "dns"), ("dns?name=a", "dns?name=a")] {
            assert!(hides(&n, w, 200, "", &page(shown, "77ffab012345c")), "{w}");
        }
        assert!(!hides(&n, "panel", 200, "", "<html><small>77ffab012345c</small><h1>Panel</h1><form><input name=user></form></html>"));
    }

    #[test]
    fn changing_content_needs_the_same_frame_and_numbers() {
        let page = |w: &str, id: &str| format!("<html><title>Shop</title><p>We could not find {w} for you.</p><i>request {id}</i></html>");
        let n = Noise::learn(&probe("Xk3kd92hs", 200, "", &page("Xk3kd92hs", "a81f33")), &probe("9dkeLs82hfkeis", 200, "", &page("9dkeLs82hfkeis", "77b1e02")));
        assert!(hides(&n, "cart", 200, "", &page("cart", "0c9d1a")));
        assert!(!hides(&n, "cart", 200, "", "<html><title>Shop</title><p>Your cart holds nothing yet, but here are some offers for you.</p><i>request 0c9d1a</i></html>"));
        assert!(n.describe(&["FUZZ"]).contains("changing content"));
        // By chance both end alike, and that must not count against others.
        let page = |w: &str, end: &str| format!("<h1>Sorry</h1><p>Nothing at {w}</p><i>{end}</i>");
        let n = Noise::learn(&probe("Xk3kd92hs", 200, "", &page("Xk3kd92hs", "81733 x x")), &probe("9dkeLs82hfkeis", 200, "", &page("9dkeLs82hfkeis", "42 x")));
        assert!(hides(&n, "cart", 200, "", &page("cart", "912")) && !hides(&n, "cart", 200, "", &page("cart", "for sale")));
    }
}

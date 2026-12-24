//! A small HTML and XML tokenizer that copes with broken markup the way
//! browsers do, plus entity decoding, `srcset`, CSS and character sets.

#[derive(Debug, PartialEq)]
pub enum Node<'a> {
    Open { name: String, attrs: Vec<(String, String)> },
    Close(String),
    Text(&'a str),
    /// Content of `<script>`, `<style>` and similar, which is not markup.
    Raw(&'a str),
    Comment(&'a str),
}

/// First value of an attribute, as browsers ignore repeats.
pub fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn is_space(b: u8) -> bool { matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c) }

fn find(b: &[u8], from: usize, what: impl Fn(u8) -> bool) -> Option<usize> {
    b.get(from..)?.iter().position(|c| what(*c)).map(|p| p + from)
}

/// Position of an ASCII needle, ignoring case.
fn find_ci(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    b.get(from..)?.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle)).map(|p| p + from)
}

const RAW: &[&str] = &["script", "style", "textarea", "title", "xmp", "noembed", "noframes"];

pub fn parse(s: &str) -> Vec<Node<'_>> {
    let b = s.as_bytes();
    // Every index below sits next to an ASCII byte, so it is a character boundary.
    let cut = |a: usize, z: usize| s.get(a..z.min(s.len())).unwrap_or("");
    let mut out = Vec::new();
    let (mut i, mut text) = (0, 0);
    // Where the last CDATA section ends. After that, the opening mark is only a broken comment.
    let last_cdata = s.rfind("]]>").unwrap_or(0);
    while let Some(p) = find(b, i, |c| c == b'<') {
        let next = b.get(p + 1).copied().unwrap_or(0);
        let mut raw = None;
        let (node, end) = if b[p..].starts_with(b"<!--") {
            let from = p + 4;
            // `<!-->` and `<!--->` are complete, empty comments.
            if b[from..].starts_with(b">") { (Node::Comment(""), from + 1) }
            else if b[from..].starts_with(b"->") { (Node::Comment(""), from + 2) }
            else {
                let mut at = from;
                loop {
                    match find_ci(b, at, b"--") {
                        Some(e) if b[e + 2..].starts_with(b">") => break (Node::Comment(cut(from, e)), e + 3),
                        Some(e) if b[e + 2..].starts_with(b"!>") => break (Node::Comment(cut(from, e)), e + 4),
                        Some(e) => at = e + 1,
                        None => break (Node::Comment(cut(from, b.len())), b.len()),
                    }
                }
            }
        } else if p < last_cdata && b[p..].starts_with(b"<![CDATA[") {
            let from = p + 9;
            let e = find_ci(b, from, b"]]>").unwrap_or(b.len());
            (Node::Text(cut(from, e)), e + 3)
        } else if next == b'!' || next == b'?' || (next == b'/' && b.get(p + 2).is_some_and(|c| !c.is_ascii_alphabetic())) {
            // Browsers treat all of these as comments that end at the next `>`.
            (Node::Comment(""), find(b, p, |c| c == b'>').map_or(b.len(), |e| e + 1))
        } else if next == b'/' && b.get(p + 2).is_some_and(u8::is_ascii_alphabetic) {
            let e = name_end(b, p + 2);
            (Node::Close(cut(p + 2, e).to_ascii_lowercase()), find(b, e, |c| c == b'>').map_or(b.len(), |e| e + 1))
        } else if next.is_ascii_alphabetic() {
            let e = name_end(b, p + 1);
            let name = cut(p + 1, e).to_ascii_lowercase();
            let (attrs, end) = attributes(s, e);
            // `<script/>` still opens a script in HTML.
            if RAW.contains(&name.as_str()) { raw = Some(name.clone()); }
            (Node::Open { name, attrs }, end)
        } else {
            i = p + 1;
            continue;
        };
        if p > text { out.push(Node::Text(cut(text, p))); }
        out.push(node);
        i = end.min(b.len());
        if let Some(name) = raw {
            let close = format!("</{name}");
            let mut at = i;
            let e = loop {
                match find_ci(b, at, close.as_bytes()) {
                    // `</scripts>` does not close a script.
                    Some(e) if b.get(e + close.len()).is_none_or(|c| is_space(*c) || matches!(c, b'>' | b'/')) => break e,
                    Some(e) => at = e + 1,
                    None => break b.len(),
                }
            };
            if e > i { out.push(Node::Raw(cut(i, e))); }
            i = e;
        }
        text = i;
    }
    if text < b.len() { out.push(Node::Text(cut(text, b.len()))); }
    out
}

fn name_end(b: &[u8], from: usize) -> usize {
    find(b, from, |c| is_space(c) || matches!(c, b'/' | b'>')).unwrap_or(b.len())
}

/// Attributes of a tag starting after its name. Returns them with the index after `>`.
fn attributes(s: &str, mut i: usize) -> (Vec<(String, String)>, usize) {
    let b = s.as_bytes();
    let mut out: Vec<(String, String)> = Vec::new();
    loop {
        let Some(p) = find(b, i, |c| !is_space(c) && c != b'/') else { return (out, b.len()) };
        if b[p] == b'>' { return (out, p + 1); }
        // The `>` is missing and the next tag begins. Browsers lose that tag, but it is still a clue.
        if b[p] == b'<' && b.get(p + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'/') { return (out, p); }
        let e = find(b, p + 1, |c| is_space(c) || matches!(c, b'/' | b'>' | b'=')).unwrap_or(b.len());
        let name = s.get(p..e).unwrap_or("").to_ascii_lowercase();
        i = e;
        let mut value = "";
        if let Some(eq) = find(b, e, |c| !is_space(c)).filter(|q| b[*q] == b'=') {
            let Some(v) = find(b, eq + 1, |c| !is_space(c)) else { return (out, b.len()) };
            let q = b[v];
            if q == b'"' || q == b'\'' {
                if let Some(z) = find(b, v + 1, |c| c == q) {
                    value = s.get(v + 1..z).unwrap_or("");
                    i = z + 1;
                } else {
                    // The quote is never closed, so guess where the value was meant to end.
                    let z = find(b, v + 1, |c| is_space(c) || c == b'>').unwrap_or(b.len());
                    value = s.get(v + 1..z).unwrap_or("");
                    i = z;
                }
            } else if q == b'>' {
                i = v;
            } else {
                let z = find(b, v, |c| is_space(c) || c == b'>').unwrap_or(b.len());
                value = s.get(v..z).unwrap_or("");
                i = z;
            }
        }
        if out.len() < 256 && attr(&out, &name).is_none() { out.push((name, decode(value, true))); }
    }
}

const ENTITIES: &[(&str, char)] = &[
    ("amp", '&'), ("lt", '<'), ("gt", '>'), ("quot", '"'), ("apos", '\''), ("nbsp", '\u{a0}'), ("sol", '/'), ("bsol", '\\'), ("colon", ':'), ("quest", '?'),
    ("equals", '='), ("num", '#'), ("percnt", '%'), ("period", '.'), ("comma", ','), ("semi", ';'), ("commat", '@'), ("lowbar", '_'), ("dash", '\u{2010}'),
    ("plus", '+'), ("ast", '*'), ("excl", '!'), ("dollar", '$'), ("lpar", '('), ("rpar", ')'), ("lsqb", '['), ("rsqb", ']'), ("lbrack", '['), ("rbrack", ']'),
    ("lcub", '{'), ("rcub", '}'), ("lbrace", '{'), ("rbrace", '}'), ("verbar", '|'), ("vert", '|'), ("Hat", '^'), ("grave", '`'), ("Tab", '\t'), ("NewLine", '\n'),
    ("ndash", '–'), ("mdash", '—'), ("hellip", '…'), ("lsquo", '‘'), ("rsquo", '’'), ("ldquo", '“'), ("rdquo", '”'), ("bull", '•'), ("euro", '€'), ("trade", '™'),
];
/// Named references for U+00A0 to U+00FF in order. These also work without the semicolon.
const LATIN1: &str = "nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo \
    frac14 frac12 frac34 iquest Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde \
    Ouml times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc euml igrave iacute icirc iuml eth \
    ntilde ograve oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml";

fn entity(name: &str, closed: bool) -> Option<char> {
    let latin = || LATIN1.split_whitespace().position(|n| n == name).and_then(|i| char::from_u32(0xa0 + i as u32));
    if !closed && !matches!(name, "amp" | "lt" | "gt" | "quot") { return latin(); }
    ENTITIES.iter().find(|e| e.0 == name).map(|e| e.1).or_else(latin)
}

/// Resolve character references. In attributes, `&copy=1` is a parameter and not a copyright sign.
pub fn decode(s: &str, in_attr: bool) -> String {
    if !s.contains('&') { return s.to_string(); }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        let (c, len) = reference(rest, in_attr).unwrap_or(('&', 1));
        out.push(c);
        rest = &rest[len..];
    }
    out + rest
}

/// Character and byte length of the reference at the start of `s`, which begins with `&`.
fn reference(s: &str, in_attr: bool) -> Option<(char, usize)> {
    let b = s.as_bytes();
    if b.get(1) == Some(&b'#') {
        let hex = matches!(b.get(2), Some(b'x' | b'X'));
        let from = if hex { 3 } else { 2 };
        let end = find(b, from, |c| !(c.is_ascii_digit() || (hex && c.is_ascii_hexdigit()))).unwrap_or(b.len());
        let digits = s.get(from..end).filter(|d| !d.is_empty())?;
        let n = u32::from_str_radix(digits, if hex { 16 } else { 10 }).unwrap_or(0xfffd);
        let c = match n { 0x80..=0x9f => CP1252[n as usize - 0x80], 0 => '\u{fffd}', n => char::from_u32(n).unwrap_or('\u{fffd}') };
        return Some((c, end + usize::from(b.get(end) == Some(&b';'))));
    }
    let end = find(b, 1, |c| !c.is_ascii_alphanumeric()).unwrap_or(b.len()).min(33);
    let name = s.get(1..end)?;
    if b.get(end) == Some(&b';') && let Some(c) = entity(name, true) { return Some((c, end + 1)); }
    if in_attr { return entity(name, false).filter(|_| b.get(end) != Some(&b'=')).map(|c| (c, end)); }
    // In text the longest known prefix counts: `&ampx` is `&x`.
    (2..=name.len()).rev().find_map(|n| entity(name.get(..n)?, false).map(|c| (c, n + 1)))
}

/// Candidate URLs of a `srcset`. A URL may contain commas, so splitting at commas is wrong.
pub fn srcset(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if rest.is_empty() || out.len() > 200 { return out; }
        let n = rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len());
        let url = &rest[..n];
        rest = &rest[n..];
        let bare = url.trim_end_matches(',');
        out.push(bare);
        if bare.len() == url.len() { rest = rest.find(',').map_or("", |p| &rest[p..]); }
    }
}

/// URLs in a stylesheet: `url(...)` and `@import "..."`.
pub fn css(s: &str) -> Vec<String> {
    let b = s.as_bytes();
    let quoted = |i: usize| -> Option<(&str, usize)> {
        let q = *b.get(i).filter(|q| matches!(q, b'"' | b'\''))?;
        let e = find(b, i + 1, |c| c == q || c == b'\n')?;
        Some((s.get(i + 1..e)?, e))
    };
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(p) = find(b, i, |c| c == b'(' || c == b'@') {
        i = p + 1;
        if out.len() > 5000 { break; }
        if b[p] == b'(' {
            if !p.checked_sub(3).and_then(|a| b.get(a..p)).is_some_and(|w| w.eq_ignore_ascii_case(b"url")) { continue; }
            let Some(v) = find(b, i, |c| !is_space(c)) else { break };
            if let Some((u, e)) = quoted(v) { out.push(u.to_string()); i = e; }
            else if let Some(e) = find(b, v, |c| matches!(c, b'(' | b')' | b'"' | b'\'' | b'\n')).filter(|e| b[*e] == b')') {
                out.push(s.get(v..e).unwrap_or("").trim().to_string());
                i = e;
            }
        } else if b.get(i..i + 6).is_some_and(|w| w.eq_ignore_ascii_case(b"import")) {
            let Some(v) = find(b, i + 6, |c| !is_space(c)) else { break };
            if let Some((u, e)) = quoted(v) { out.push(u.to_string()); i = e; }
        }
    }
    out.retain(|u| !u.is_empty());
    out
}

/// Windows-1252 for bytes 0x80 to 0x9F. Browsers use it for pages labelled ISO-8859-1 as well.
const CP1252: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

/// Windows-1251 for bytes 0x80 to 0xBF. The Cyrillic alphabet follows in order.
const CP1251: [char; 64] = [
    'Ђ', 'Ѓ', '‚', 'ѓ', '„', '…', '†', '‡', '€', '‰', 'Љ', '‹', 'Њ', 'Ќ', 'Ћ', 'Џ',
    'ђ', '‘', '’', '“', '”', '•', '–', '—', '\u{98}', '™', 'љ', '›', 'њ', 'ќ', 'ћ', 'џ',
    '\u{a0}', 'Ў', 'ў', 'Ј', '¤', 'Ґ', '¦', '§', 'Ё', '©', 'Є', '«', '¬', '\u{ad}', '®', 'Ї',
    '°', '±', 'І', 'і', 'ґ', 'µ', '¶', '·', 'ё', '№', 'є', '»', 'ј', 'Ѕ', 'ѕ', 'ї',
];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Charset { Utf8, Latin1, Cyrillic }

impl Charset {
    fn char(self, b: u8) -> char {
        match (self, b) {
            (Self::Cyrillic, 0x80..=0xbf) => CP1251[usize::from(b) - 0x80],
            (Self::Cyrillic, 0xc0..) => char::from_u32(0x410 + u32::from(b) - 0xc0).unwrap_or('\u{fffd}'),
            (_, 0x80..=0x9f) => CP1252[usize::from(b) - 0x80],
            _ => char::from(b),
        }
    }
    /// The byte for a character, if this set has it.
    pub fn byte(self, c: char) -> Option<u8> { if c.is_ascii() { Some(c as u8) } else { (0x80..=0xff).find(|b| self.char(*b) == c) } }
}

/// Decode a body by byte order mark, Content-Type, then `<meta charset>`, as browsers do.
pub fn text(body: &[u8], content_type: &str) -> (String, Charset) {
    let utf16 = |b: &[u8], big: bool| {
        let units = b.as_chunks::<2>().0.iter().map(|c| if big { u16::from_be_bytes(*c) } else { u16::from_le_bytes(*c) });
        char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).collect::<String>()
    };
    match body {
        [0xef, 0xbb, 0xbf, rest @ ..] => return (String::from_utf8_lossy(rest).into_owned(), Charset::Utf8),
        [0xff, 0xfe, rest @ ..] => return (utf16(rest, false), Charset::Utf8),
        [0xfe, 0xff, rest @ ..] => return (utf16(rest, true), Charset::Utf8),
        _ => {}
    }
    let label = |s: &str| {
        let low = s.to_ascii_lowercase();
        let v = low.get(low.find("charset")? + 7..)?.trim_start().strip_prefix('=')?.trim_start_matches([' ', '"', '\'']);
        v.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).next().filter(|v| !v.is_empty()).map(String::from)
    };
    let head = String::from_utf8_lossy(body.get(..1024).unwrap_or(body));
    let single = |c: Charset| (body.iter().map(|b| c.char(*b)).collect(), c);
    match label(content_type).or_else(|| label(&head)).as_deref() {
        Some("windows-1251" | "cp1251" | "x-cp1251") => single(Charset::Cyrillic),
        Some("iso-8859-1" | "latin1" | "latin-1" | "windows-1252" | "cp1252" | "us-ascii" | "iso8859-1" | "iso-8859-15") => single(Charset::Latin1),
        Some("utf-16le" | "utf-16") if head.contains('\0') => (utf16(body, false), Charset::Utf8),
        Some("utf-16be") if head.contains('\0') => (utf16(body, true), Charset::Utf8),
        _ => (String::from_utf8_lossy(body).into_owned(), Charset::Utf8),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hrefs(s: &str) -> Vec<String> {
        parse(s).iter().filter_map(|n| match n { Node::Open { attrs, .. } => attr(attrs, "href").map(String::from), _ => None }).collect()
    }

    #[test]
    fn tolerant_markup() {
        assert_eq!(hrefs("<A HREF = '/a' href=/no><a href=/b/><a\nhref=\"/c\"class=x>< a href=/no><a/href=/d>"), ["/a", "/b/", "/c", "/d"]);
        // A `>` inside quotes belongs to the value.
        assert_eq!(hrefs("<a title=\"a > b\" href=/x>"), ["/x"]);
        // The quote closes at the next one, as in browsers.
        assert_eq!(hrefs("<a href=\"/a>one</a> <a href=\"/b\">"), ["/a>one</a> <a href="]);
        // A quote that never closes must not swallow the page.
        assert_eq!(hrefs("<a href='/ok'>x</a><a href=\"/lost>y</a><a href='/next'>"), ["/ok", "/lost", "/next"]);
        assert_eq!(hrefs("<a href=>x<a href><a href=\"/z\""), ["", "", "/z"]);
        assert_eq!(hrefs("a < b <3 <a href=/y"), ["/y"]);
        assert_eq!(hrefs("<a href='/1' <a href=/2><b </b><a href=/3>"), ["/1", "/2", "/3"]);
    }

    #[test]
    fn raw_text_and_comments() {
        let n = parse("<script>if(a<b)x='<a href=/no>'</scripts></SCRIPT ><a href=/y>");
        assert_eq!(n[1], Node::Raw("if(a<b)x='<a href=/no>'</scripts>"));
        assert_eq!(hrefs("<!-- <a href=/no> --><!--><a href=/a><!--x--!><a href=/b><!doctype html><?php x ?><a href=/c>"), ["/a", "/b", "/c"]);
        assert_eq!(hrefs("</ <a href=/no><![CDATA[ x><a href=/a></><a href=/b>"), ["/a", "/b"]);
        assert_eq!(parse("<!-- open <a href=/x>"), [Node::Comment(" open <a href=/x>")]);
        assert_eq!(parse("<loc><![CDATA[http://h/?a=1&b=2]]></loc>")[1], Node::Text("http://h/?a=1&b=2"));
        assert!(parse("<script>").len() == 1 && parse("<").len() == 1 && parse("</").len() == 1 && parse("<!--").len() == 1);
    }

    #[test]
    fn entities() {
        let d = |s| decode(s, true);
        assert_eq!(d("/a?x=1&amp;y=2&copy=3&amp;amp;"), "/a?x=1&y=2&copy=3&amp;");
        assert_eq!(d("&#x2F;a&#47b&sol;c&#0;&#x110000;&#150;"), "/a/b/c\u{fffd}\u{fffd}–");
        assert_eq!(d("caf&eacute; &bogus; & &#; &#x;"), "café &bogus; & &#; &#x;");
        assert_eq!(d("?a=1&ampb=2&lt"), "?a=1&ampb=2<");
        assert_eq!(decode("a &ampb &notit;", false), "a &b ¬it;");
        assert_eq!(entity("yuml", true), Some('ÿ'));
        assert_eq!(entity("copy", false), Some('©'));
    }

    #[test]
    fn srcset_and_css() {
        assert_eq!(srcset("/a.png 1x, /b,c.png 2x,/d.png"), ["/a.png", "/b,c.png", "/d.png"]);
        assert_eq!(srcset(" /a.png, /b.png 100w , "), ["/a.png", "/b.png"]);
        assert_eq!(css("a{background:URL( '/a.png' )}b{src:url(b.woff) format('x')}@import 'c.css';@IMPORT url(\"d.css\");@media x{}url("),
            ["/a.png", "b.woff", "c.css", "d.css"]);
    }

    #[test]
    fn charsets() {
        assert_eq!(text(b"caf\xe9 \x80", "text/html; charset=ISO-8859-1"), ("café €".into(), Charset::Latin1));
        assert_eq!(text(b"<meta charset='latin1'>\xe9", "text/html").0, "<meta charset='latin1'>é");
        assert_eq!(text(b"\xff\xfe<\0a\0", "").0, "<a");
        assert_eq!(text(b"\xfe\xff\0<\0a", "").0, "<a");
        assert_eq!(text(b"\xef\xbb\xbfx", "text/html; charset=latin1").0, "x");
        assert_eq!(text("é".as_bytes(), "text/html").0, "é");
        assert_eq!((Charset::Latin1.byte('€'), Charset::Latin1.byte('é'), Charset::Latin1.byte('я')), (Some(0x80), Some(0xe9), None));
        assert_eq!(text(b"\xca\xe0\xf2 \xa8\x80", "text/html; charset=windows-1251"), ("Кат ЁЂ".into(), Charset::Cyrillic));
        assert_eq!(Charset::Cyrillic.byte('я'), Some(0xff));
    }

    /// Hostile input must neither crash nor take quadratic time.
    #[test]
    fn hostile_input() {
        let t = std::time::Instant::now();
        for unit in ["<", "<a ", "<a href=\"", "<!--", "<!-- --", "</script", "<script>", "&", "&#", "<a b='", "url(", "@import '", "<![CDATA["] {
            let s = unit.repeat(200_000);
            for n in parse(&s) { if let Node::Text(t) | Node::Comment(t) = n { decode(t, false); } }
            css(&s);
        }
        assert!(t.elapsed().as_secs() < 30, "{:?}", t.elapsed());
        fastrand::seed(7);
        for _ in 0..3000 {
            let s: String = (0..60).map(|_| fastrand::choice(["<", ">", "a", "é", "\"", "'", "=", "/", "!", "-", "script", "&", "#", "x", ";", " ", "url(", "]]>"]).unwrap()).collect();
            for n in parse(&s) { if let Node::Open { attrs, .. } = n { for (_, v) in attrs { srcset(&v); } } }
            css(&s);
            decode(&s, true);
        }
    }
}

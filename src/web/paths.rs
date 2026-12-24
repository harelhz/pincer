//! Known paths and directory listings.
//!
//! A match is only reported after a look at a made-up path next to it. Servers
//! that answer everything with the same page would otherwise match some pattern
//! sooner or later, most often through the path that they repeat in the page.
use super::{Ctx, known, lock, note, random};
use crate::http::Page;
use crate::report::{Finding, Severity::*};
use crate::ui;
use crate::web_checks::{CHECKS, Check, DIRS, LISTING, OTHER_STATUS};
use regex::bytes::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// One path to ask for, and what to look for there: the first match counts.
pub struct Task { path: String, look: Vec<(&'static Check, &'static str)>, dir: bool }

static LISTINGS: LazyLock<Regex> = LazyLock::new(|| Regex::new(LISTING).unwrap());

/// Every path once, although several checks may want the same one.
pub fn plan(cx: &Ctx) -> Vec<Task> {
    let host = cx.to.host.to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    // Backups are named after the site, never after an address.
    let named = host.parse::<std::net::IpAddr>().is_err();
    let name = host.split('.').next().unwrap_or(host);
    let (mut tasks, mut at): (Vec<Task>, HashMap<String, usize>) = Default::default();
    let mut task = |path: String| *at.entry(path.clone()).or_insert_with(|| { tasks.push(Task { path, look: vec![], dir: false }); tasks.len() - 1 });
    let mut look = Vec::new();
    for base in cx.bases() {
        for g in CHECKS {
            for c in g.checks {
                if c.0.contains('{') && !named { continue; }
                look.push((task(base.to_string() + &c.0.replace("{host}", host).replace("{name}", name)), c, g.fix));
            }
        }
    }
    let dirs: Vec<_> = cx.bases().iter().flat_map(|b| DIRS.iter().map(move |d| format!("{b}{d}"))).map(&mut task).collect();
    for (i, c, fix) in look { tasks[i].look.push((c, fix)); }
    for i in dirs { tasks[i].dir = true; }
    tasks
}

pub async fn check(cx: &Ctx, t: Task) {
    let Some(p) = cx.get(&t.path).await else { return };
    if t.dir { listing(cx, &t.path, &p).await; }
    let short = t.look.first().map_or("", |(c, _)| c.0);
    if p.status != 200 && !OTHER_STATUS.contains(&(short, p.status)) { return; }
    for (c, fix) in t.look {
        let Ok(re) = Regex::new(c.3) else { continue };
        let Some(m) = re.find(&p.body) else { continue };
        if !confirm(cx, &t.path, &p, false, &|b| re.is_match(b)).await { return; }
        if known::has_version(c.0) { note(&mut lock(&cx.techs), known::tech(c.0, &p.text())); }
        let f = Finding::new(c.1, "exposure", c.2, format!("HTTP {}, {} bytes{}", p.status, p.size, evidence(m.as_bytes())), cx.url(&t.path));
        cx.add(if fix.is_empty() { f } else { f.fix(fix) });
        return;
    }
}

/// What the pattern saw. Values may be secrets, so it ends at the first `=` or `:`.
fn evidence(m: &[u8]) -> String {
    let line = m.trim_ascii().split(|b| b"\r\n".contains(b)).next().unwrap_or_default();
    let Ok(s) = std::str::from_utf8(line) else { return String::new() };
    let s = s.split_inclusive(['=', ':']).next().unwrap_or_default();
    if s.len() < 5 || s.contains(|c: char| c.is_control()) { String::new() } else { format!(", saw {:?}", ui::short(s, 60)) }
}

pub fn is_listing(p: &Page) -> bool { p.status == 200 && LISTINGS.is_match(&p.body) }

pub async fn listing(cx: &Ctx, path: &str, p: &Page) {
    if !is_listing(p) || !confirm(cx, path, p, false, &|b| LISTINGS.is_match(b)).await { return; }
    // Icons and style sheets are public anyway.
    let dull = ["/icons/", "/js/", "/css/", "/images/", "/img/", "/assets/", "/static/", "/media/"].iter().any(|d| path.ends_with(d));
    cx.add(Finding::new(if dull { Low } else { Medium }, "exposure", "Directory listing", entries(&p.text()), cx.url(path)).fix("Turn automatic listings off (Options -Indexes, autoindex off) or add an index page."));
}

/// The first names in a listing.
fn entries(html: &str) -> String {
    static HREF: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?i)<a\s[^>]*?href="([^"?#]+)""#).unwrap());
    let mut names: Vec<String> = Vec::new();
    for c in HREF.captures_iter(html) {
        let n = String::from_utf8_lossy(&crate::http::raw::unescape(c[1].as_bytes())).into_owned();
        // Tomcat and IIS write whole paths.
        let dir = n.ends_with('/');
        let last = n.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
        if last.is_empty() || last == ".." || last == "." || n.contains("://") { continue; }
        let last = format!("{}{}", ui::short(last, 60), if dir { "/" } else { "" });
        if !names.contains(&last) { names.push(last); }
    }
    let more = names.len().saturating_sub(12);
    names.truncate(12);
    names.join(", ") + &if more > 0 { format!(" and {more} more") } else { String::new() }
}

/// Directories in which one program often answers for every name.
const SHARED: &[&str] = &["api", "app", "backend", "config", "admin", "v1", "v2", "v3", "docs", "swagger", "logs"];

/// Paths that cannot exist and that the server handles the same way, with the
/// part `mark` that makes them unique. It comes first in the name, because
/// servers go by the beginning (nginx `location /phpmyadmin`) or by the
/// extension. With `deep`, or below one of `SHARED`, the last name is changed as
/// well. Not everywhere: Telescope shows the same page for all that is below it.
fn neighbours(base: &str, path: &str, mark: &str, deep: bool) -> Vec<String> {
    let below = path.strip_prefix(base).and_then(|r| r.strip_prefix('/')).map(|r| (base, r));
    let Some((base, rest)) = below.or(path.strip_prefix('/').map(|r| ("", r))) else { return vec![] };
    // `/?rest_route=...` has no name to change.
    if rest.is_empty() || rest.starts_with('?') { return vec![]; }
    let mut out = vec![format!("{base}/{mark}{rest}")];
    let name = rest.split('?').next().unwrap_or(rest).trim_end_matches('/');
    if let Some(at) = name.rfind('/') && (deep || SHARED.contains(&name.split('/').next().unwrap_or_default())) { out.push(format!("{base}/{}/{mark}{}", &rest[..at], &rest[at + 1..])); }
    out
}

/// False if a made-up path next to this one gives the same answer.
pub async fn confirm(cx: &Ctx, path: &str, p: &Page, deep: bool, matches: &(dyn Fn(&[u8]) -> bool + Sync)) -> bool {
    let mark = random();
    let fakes = neighbours(&cx.base, path, &mark, deep);
    if fakes.is_empty() {
        // Compare with the page that ignores the query.
        let bare = path.split('?').next().unwrap_or(path);
        return bare == path || cx.get(bare).await.is_none_or(|q| q.status != p.status || !matches(&q.body));
    }
    for fake in fakes {
        // A server that gives no answer to the other path does not answer everything alike.
        let Some(q) = cx.get(&fake).await.filter(|q| q.status == p.status) else { continue };
        let new = match compare(&p.body, path, &q.body, &fake, &mark, matches) {
            Verdict::Same => return false,
            Verdict::Real => continue,
            Verdict::Differs(n) => n,
        };
        // How much do two pages differ that both mean nothing?
        let again = fake.replacen(&mark, &random(), 1);
        if let Some(r) = cx.get(&again).await.filter(|r| r.status == p.status) && new <= 2 * fresh(&without(&r.body, &names(&again)), &without(&q.body, &names(&fake))) { return false; }
    }
    true
}

#[derive(PartialEq, Debug)]
enum Verdict {
    Real,
    Same,
    /// The path in an error page would match as well, though this page has as many words of its own.
    Differs(usize),
}

/// Whether page `p` means more than page `q` of a path that does not exist.
fn compare(p: &[u8], path: &str, q: &[u8], fake: &str, mark: &str, matches: &dyn Fn(&[u8]) -> bool) -> Verdict {
    let (path, fake) = (names(path), names(fake));
    // Only what holds the unique part is surely an echo.
    let sure: Vec<_> = fake.iter().copied().filter(|n| n.contains(mark)).collect();
    if matches(&without(q, &sure)) { return Verdict::Same; }
    // Without the mark this is what the server would have said about `path` if it had known nothing of it.
    let p = without(p, &path);
    if matches(&p) || !matches(&without(q, &[mark])) { return Verdict::Real; }
    // An error page may hold a time, a number or a token as well, but hardly several new words.
    match fresh(&p, &without(&without(q, &fake), &path)) { n @ 3.. => Verdict::Differs(n), _ => Verdict::Same }
}

/// How many different words the markup of page `a` has that page `b` has not.
/// Text varies more, for example if a site shows other news each time.
fn fresh(a: &[u8], b: &[u8]) -> usize {
    static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^<>]+").unwrap());
    let tags: Vec<_> = TAG.find_iter(a).map(|m| m.as_bytes()).collect();
    let words = |s: &[u8]| s.split(|c| !c.is_ascii_alphanumeric() && *c != b'_').filter(|w| w.len() > 1 && !w.iter().any(u8::is_ascii_digit)).map(<[u8]>::to_ascii_lowercase).collect::<HashSet<_>>();
    words(&if tags.is_empty() { a.to_vec() } else { tags.join(&b' ') }).difference(&words(b)).count()
}

/// The path without its query, and then the names in it.
fn names(path: &str) -> Vec<&str> {
    let path = path.split('?').next().unwrap_or(path).trim_matches('/');
    std::iter::once(path).chain(path.split('/').filter(|n| n.len() > 3)).collect()
}

/// The page without some words. The first one goes first, as it contains the others.
fn without(page: &[u8], words: &[&str]) -> Vec<u8> {
    let any = words.iter().filter(|n| !n.is_empty()).map(|n| regex::escape(n)).collect::<Vec<_>>().join("|");
    match Regex::new(&format!("(?i){any}")) { Ok(re) if !any.is_empty() => re.replace_all(page, &b""[..]).into_owned(), _ => page.to_vec() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbours_stay_close() {
        let n = |base, path, deep| neighbours(base, path, "X-", deep);
        assert_eq!(n("", "/phpmyadmin/", false), ["/X-phpmyadmin/"]);
        assert_eq!(n("", "/telescope/requests", false), ["/X-telescope/requests"]);
        assert_eq!(n("", "/api/v1/targets", false), ["/X-api/v1/targets", "/api/v1/X-targets"]);
        assert_eq!(n("/app", "/app/.env", false), ["/app/X-.env"]);
        assert_eq!(n("/app", "/.git/HEAD", false), ["/X-.git/HEAD"]);
        assert_eq!(n("/app", "/application/x", true), ["/X-application/x", "/application/X-x"]);
        assert_eq!(n("", "/api/graphql?q=a/b", false), ["/X-api/graphql?q=a/b", "/api/X-graphql?q=a/b"]);
        assert!(n("", "/", false).is_empty() && n("", "/?rest_route=/wp/v2/users", false).is_empty() && n("/app", "/app/", false).is_empty());
    }

    #[test]
    fn catch_all_pages() {
        let ok = |re: &str, path: &str, page: &str, fake: &str, other: &str| { let re = Regex::new(re).unwrap(); compare(page.as_bytes(), path, other.as_bytes(), fake, "xyz", &|b| re.is_match(b)) != Verdict::Same };
        let pma = r"(?i)phpmyadmin";
        let real = "<html><head><title>phpMyAdmin</title></head>\n<body>\n<form>\n<input name=pma_username>\n</form></body></html>";
        // Same answer to everything, with and without the path in it.
        assert!(!ok(pma, "/phpmyadmin/", "<p>/phpmyadmin/ is missing</p>", "/xyzphpmyadmin/", "<p>/xyzphpmyadmin/ is missing</p>"));
        assert!(!ok(pma, "/phpmyadmin/", "<a>phpMyAdmin</a> home", "/xyzphpmyadmin/", "<a>phpMyAdmin</a> home"), "the word is on every page");
        assert!(ok(pma, "/phpmyadmin/", real, "/xyzphpmyadmin/", "Oops") && ok(pma, "/phpmyadmin/", real, "/xyzphpmyadmin/", "<p>/xyzphpmyadmin/ is missing</p>"));
        assert!(ok(r"<title>/debug/pprof/", "/debug/pprof/", "<html><head><title>/debug/pprof/</title></head>\n<table><tr>allocs</tr>\n<tr>heap</tr>", "/xyzdebug/pprof/", "<title>/xyzdebug/pprof/</title>"));
        assert!(!ok(r"<title>/debug/pprof/", "/debug/pprof/", "<title>/debug/pprof/</title> 10:01", "/xyzdebug/pprof/", "<title>/xyzdebug/pprof/</title> 10:02"));
        assert!(!ok(pma, "/phpmyadmin/", "<p>/phpmyadmin/ is missing</p> 12 a a a", "/xyzphpmyadmin/", "<p>/xyzphpmyadmin/ is missing</p>\n99887766 a a a a a a a"), "small changes in a small page");
        assert!(!ok(pma, "/phpmyadmin/", "<p>/phpmyadmin/ is missing</p><q>time flies like an arrow</q>", "/xyzphpmyadmin/", "<p>/xyzphpmyadmin/ is missing</p><q>still waters run deep</q>"), "other text each time");
        let jenkins = "Jenkins script console, Tomcat and more";
        assert!(!ok(r"(?i)jenkins[\s\S]*script console", "/jenkins/script", jenkins, "/xyzjenkins/script", jenkins));
        assert!(!ok(r"^\[\]", "/containers/json", "[]", "/xyzcontainers/json", "[]"));
    }

    #[test]
    fn listing_formats() {
        for t in ["<title>Index of /uploads</title>", "<title>Directory listing for /</title>", "<title>Directory Listing For [/docs/]</title>", "<A HREF=\"/\">[To Parent Directory]</A>", "<title>Directory: /</title>",
            "<pre>\n<a href=\"shell.php\">shell.php</a>\n</pre>", "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n<a href=\"a\">a</a>", "<title>listing directory /</title>"] { assert!(LISTINGS.is_match(t.as_bytes()), "{t}"); }
        assert!(!LISTINGS.is_match(b"<html><pre><a href=\"x\">code</a></pre>") && !LISTINGS.is_match(b"<title>Index of products</title>"));
        let html = r#"<a href="?C=N;O=D">Name</a><a href="/">Parent</a> <a href="../">../</a><a href="a%20b.txt">a</a><a href="/up/old/">old</a><a href="a%20b.txt">again</a>"#;
        assert_eq!(entries(html), "a b.txt, old/");
    }

    #[test]
    fn evidence_hides_values() {
        assert_eq!(evidence(b"DB_PASSWORD=h"), r#", saw "DB_PASSWORD=""#);
        assert_eq!(evidence(b"https://bob:tok3n@"), r#", saw "https:""#);
        assert_eq!([evidence(b"\x1f\x8b\x08"), evidence(b"ref: refs/")], ["", ""]);
        assert_eq!(evidence(b"[core]\n"), r#", saw "[core]""#);
    }
}

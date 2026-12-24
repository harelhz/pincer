//! Checks that need a request of their own kind. All of them only read.
use super::{Ctx, known, lock, note, paths, random, today};
use crate::report::{Finding, Severity::{self, *}};
use crate::web_checks::DIRS;
use crate::ui;
use regex::bytes::Regex;
use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

/// robots.txt always lies at the top of the server.
pub async fn robots(cx: &Arc<Ctx>) {
    /// Entries to visit, and to list at most.
    const VISIT: usize = 60;
    const LIST: usize = 1000;
    let Some(p) = cx.get("/robots.txt").await.filter(|p| p.status == 200) else { return };
    let text = p.text();
    let all: BTreeSet<_> = text.lines().filter_map(|l| l.split('#').next()?.split_once(':')).filter(|(k, _)| k.trim().eq_ignore_ascii_case("disallow"))
        .map(|(_, v)| v.trim()).filter(|v| v.starts_with(['/', '*']) && *v != "/").map(String::from).collect();
    let total = all.len();
    let mut set = tokio::task::JoinSet::new();
    let mut list: Vec<(String, u16)> = Vec::new();
    for path in all.into_iter().take(LIST) {
        // With the user's cookies, a visit to /logout or /delete would do something.
        let acts = ["logout", "logoff", "signout", "sign-out", "delete", "remove", "unsubscribe", "reset", "cancel"].iter().any(|w| path.to_lowercase().contains(w));
        let plain = path.starts_with('/') && !path.contains(['*', '$', ' ', '?']) && path.is_ascii() && !acts;
        if !plain || set.len() >= VISIT { list.push((path, 0)); continue; }
        let cx = cx.clone();
        set.spawn(async move {
            let Some(p) = cx.get(&path).await else { return (path, 0) };
            // Those in `DIRS` are visited anyway.
            if path.ends_with('/') && !DIRS.contains(&path.as_str()) { paths::listing(&cx, &path, &p).await; }
            (path, p.status)
        });
    }
    while let Some(r) = set.join_next().await { list.extend(r); }
    list.sort();
    // A finding holds 600 characters, so long lists are split instead of cut.
    let mut line = String::new();
    let flush = |line: &mut String| if !line.is_empty() { cx.add(Finding::new(Info, "disclosure", "robots.txt lists paths", std::mem::take(line), "").fix("Protect these paths; the list only helps attackers to find them.")); };
    for (path, status) in &list {
        let item = ui::short(path, 200) + &if *status > 0 { format!(" ({status})") } else { String::new() };
        if line.chars().count() + item.chars().count() > 560 { flush(&mut line); }
        if !line.is_empty() { line.push(' '); }
        line += &item;
    }
    if total > list.len() { flush(&mut line); line = format!("... and {} more", total - list.len()); }
    flush(&mut line);
}

pub async fn security_txt(cx: &Ctx) {
    for path in ["/.well-known/security.txt", "/security.txt"] {
        let Some(p) = cx.get(path).await else { return };
        let text = p.text();
        let field = |name: &str| text.lines().filter_map(|l| l.split_once(':')).find(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string());
        if p.status != 200 || field("contact").is_none() { continue; }
        if let Some(e) = field("expires") && e.get(..10).is_some_and(|d| d.starts_with("20") && d < today().as_str()) {
            cx.add(Finding::new(Info, "disclosure", "security.txt has expired", e, cx.url(path)).fix("Check the contact and set a new Expires date."));
        }
        return;
    }
    lock(&cx.missing).push("security.txt");
}

pub async fn methods(cx: &Ctx) {
    let top = format!("{}/", cx.base);
    let mut write: Vec<(String, Vec<String>)> = Vec::new();
    // The usual places for uploads may allow more than the top.
    for path in [top.clone(), format!("{top}webdav/"), format!("{top}dav/"), format!("{top}uploads/")] {
        let Some(p) = cx.ask("OPTIONS", &path, &[]).await else { continue };
        if path != top && p.status >= 400 { continue; }
        let allow = [p.all("allow"), p.all("public")].concat().join(",").to_uppercase();
        let risky: BTreeSet<_> = allow.split(',').map(str::trim).filter(|m| matches!(*m, "PUT" | "DELETE" | "PROPFIND" | "MKCOL" | "MOVE" | "COPY" | "PATCH")).collect();
        let dav = !p.header("dav").is_empty() || risky.contains("PROPFIND");
        if !risky.is_empty() {
            let risky = risky.into_iter().collect::<Vec<_>>().join(", ");
            match write.iter_mut().find(|w| w.0 == risky) { Some(w) => w.1.push(path.clone()), None => write.push((risky, vec![path.clone()])) }
        }
        if dav { webdav(cx, &path).await; }
    }
    if !write.is_empty() {
        let list: Vec<_> = write.iter().map(|(m, at)| if write.len() == 1 && at[0] == top { m.clone() } else { format!("{m} at {}", at.join(" ")) }).collect();
        cx.add(Finding::new(Low, "methods", "Server advertises write methods", list.join("; ") + ". Whether they work was not tried.", cx.url(&top)).fix("Allow only the methods the site needs."));
    }
    let mark = random();
    let head = [("X-Pincer", mark.as_str())];
    if let Some(p) = cx.ask("TRACE", &top, &head).await && p.status == 200 && p.text().contains(&mark)
        && (p.header("content-type").to_lowercase().starts_with("message/http") || p.body.starts_with(b"TRACE "))
        // Debug pages show the headers of any request.
        && cx.ask("GET", &top, &head).await.is_none_or(|g| !g.text().contains(&mark)) {
        cx.add(Finding::new(Low, "methods", "TRACE is enabled", "Requests are echoed back (cross-site tracing).", "").fix("Turn it off (TraceEnable off in Apache)."));
    }
}

/// Reading the properties of a directory changes nothing.
async fn webdav(cx: &Ctx, path: &str) {
    let Some(p) = cx.ask("PROPFIND", path, &[("Depth", "1")]).await else { return };
    if p.status == 207 && p.text().contains("multistatus") {
        let names = p.text().to_lowercase().matches("href>").count() / 2;
        cx.add(Finding::new(Medium, "methods", "WebDAV lists files without a login", format!("PROPFIND returned {names} entries."), cx.url(path)).fix("Turn WebDAV off or require a login for it."));
    } else if matches!(p.status, 401 | 403) {
        cx.add(Finding::new(Info, "methods", "WebDAV with a login", format!("PROPFIND answers {}.", p.status), cx.url(path)));
    }
}

pub async fn cors(cx: &Ctx) {
    let host = &cx.to.host;
    let named = host.parse::<std::net::IpAddr>().is_err();
    // The first that is accepted says enough: a server that trusts everyone also trusts the others.
    let mut tests = vec![("CORS trusts any origin", "https://pincer-cors-test.example".to_string()), ("CORS trusts the origin null", "null".into())];
    if named {
        tests.push(("CORS trusts names that begin with this host", format!("https://{host}.pincer-cors-test.example")));
        tests.push(("CORS trusts names that end with this host", format!("https://pincer-cors-test{host}")));
    }
    let mut places = vec![format!("{}/", cx.base), "/api".into(), "/api/v1".into()];
    if !cx.base.is_empty() { places.push("/".into()); }
    let mut found: Vec<(&str, &str, bool, Vec<String>)> = Vec::new();
    for path in places {
        for (title, origin) in &tests {
            let Some(p) = cx.ask("GET", &path, &[("Origin", origin)]).await else { break };
            if p.header("access-control-allow-origin").trim() != origin { continue; }
            let creds = p.header("access-control-allow-credentials").trim() == "true";
            match found.iter_mut().find(|f| (f.0, f.2) == (*title, creds)) { Some(f) => f.3.push(path.clone()), None => found.push((title, origin, creds, vec![path.clone()])) }
            break;
        }
    }
    for (title, origin, creds, at) in found {
        let mut detail = if creds { format!("{origin} may read answers with the visitor's cookies.") } else { format!("{origin} is accepted, but without cookies.") };
        if at.len() > 1 { detail += &format!(" The same at {}.", at[1..].join(" and ")); }
        cx.add(Finding::new(if creds { High } else { Low }, "cors", title, detail, cx.url(&at[0])).fix("Compare the Origin header with a list of full origins, and never accept null."));
    }
}

/// What error pages give away: (severity, title, regex).
const ERRORS: &[(Severity, &str, &str)] = &[
    (High, "Werkzeug debugger is active", r"(?i)Werkzeug Debugger|The debugger caught an exception in your WSGI application"),
    (Medium, "Django debug mode is on", r"DEBUG = True"),
    (Medium, "Laravel debug mode is on", r"Whoops, looks like something went wrong|Illuminate\\[\w\\]+Exception|laravel-ignition|window\.ignite"),
    (Medium, "Symfony debug mode is on", r"(?i)<title>[^<]*\(\d{3} [^<]*\)</title>[\s\S]*symfony|sf-dump"),
    (Medium, "Rails debug mode is on", r"Action Controller: Exception caught|<h1>Routing Error</h1>"),
    (Medium, "Error pages leak internals", r"(?i)Traceback \(most recent call last\)|at [\w.$]+\(\w+\.java:\d+\)|Stack trace:|Microsoft \.NET Framework Version|at [^\n<]{1,100}\([^\n)<]{1,200}\.js:\d+:\d+\)|goroutine \d+ \[running\]"),
    (Medium, "Error pages show PHP messages", r"(?i)<b>(Fatal error|Warning|Parse error|Notice|Deprecated)</b>:.{1,400} on line <b>\d"),
    (Medium, "Error pages show database messages", r"(?i)You have an error in your SQL syntax|SQLSTATE\[\w+\]|ORA-\d{5}:|Unclosed quotation mark after|PG::\w+Error|sqlite3\.OperationalError"),
];
static ERROR_RULES: LazyLock<Vec<(Severity, &str, Regex)>> = LazyLock::new(|| ERRORS.iter().filter_map(|(s, t, r)| Some((*s, *t, Regex::new(r).ok()?))).collect());

/// Provoke harmless errors: a missing page, and one with characters that need escaping.
pub async fn errors(cx: &Ctx) {
    let start = cx.get(&format!("{}/", cx.base)).await;
    for path in [format!("{}/{}", cx.base, random()), format!("{}/%27%22%3E%5B%5D%7B%7D?id[]=%00", cx.base), format!("{}/%", cx.base)] {
        let Some(p) = cx.get(&path).await else { continue };
        note(&mut lock(&cx.techs), known::tech("error", &p.text()));
        // The first rule that fits is the most exact one.
        if let Some((sev, title, re)) = ERROR_RULES.iter().find(|r| r.2.is_match(&p.body)) {
            // A page about programming may well show a stack trace.
            if start.as_ref().is_some_and(|s| re.is_match(&s.body)) { continue; }
            let saw = re.find(&p.body).map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned()).unwrap_or_default();
            cx.add(Finding::new(*sev, "disclosure", title, ui::short(&saw, 160), cx.url(&path)).fix("Turn debug mode off in production, and log errors instead of showing them."));
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn error_patterns() {
        assert_eq!(ERROR_RULES.len(), ERRORS.len());
        let title = |b: &str| ERROR_RULES.iter().find(|r| r.2.is_match(b.as_bytes())).map(|r| r.1);
        assert_eq!(title("Traceback (most recent call last):"), Some("Error pages leak internals"));
        assert_eq!(title("at java.lang.Thread.run(Thread.java:748)"), Some("Error pages leak internals"));
        assert_eq!(title("because you have <code>DEBUG = True</code> in"), Some("Django debug mode is on"));
        assert_eq!(title("<b>Warning</b>:  include(x): failed in <b>/var/www/a.php</b> on line <b>3</b>"), Some("Error pages show PHP messages"));
        assert_eq!(title("TypeError: x<br> &nbsp;at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)"), Some("Error pages leak internals"));
        assert_eq!(title("<h1>404 Not Found</h1><p>The page was not found</p>"), None);
    }
}

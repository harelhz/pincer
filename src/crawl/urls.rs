//! URL handling for the crawler: normalisation, scope, trap detection and
//! links that must not be followed.
use crate::ui;
use reqwest::Url;
use std::collections::BTreeSet;

/// Which URLs belong to the site being crawled.
#[derive(Clone, Debug)]
pub struct Scope { host: String, port: u16, subdomains: bool }

fn host(u: &Url) -> String { u.host_str().unwrap_or("").trim_end_matches('.').to_ascii_lowercase() }
fn port(u: &Url) -> u16 { u.port_or_known_default().unwrap_or(0) }

impl Scope {
    pub fn new(u: &Url, subdomains: bool) -> Self {
        // Addresses have no subdomains, and "1.10.0.0.1" must not count as one.
        Self { host: host(u), port: port(u), subdomains: subdomains && u.domain().is_some() }
    }
    pub fn has(&self, u: &Url) -> bool {
        if !matches!(u.scheme(), "http" | "https") { return false; }
        let std = |p| p == 80 || p == 443;
        // http and https on their usual ports are one site; other ports are separate services.
        let same_port = port(u) == self.port || (std(port(u)) && std(self.port));
        same_port && self.has_host(&host(u))
    }
    fn has_host(&self, h: &str) -> bool {
        h == self.host || (self.subdomains && h.strip_suffix(&self.host).is_some_and(|p| p.ends_with('.')))
    }
    /// The start page often redirects to `www.` or to the TLS port of the same machine. That is still the same target.
    pub fn is_twin(&self, u: &Url) -> bool {
        let bare = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_string();
        matches!(u.scheme(), "http" | "https") && bare(&host(u)) == bare(&self.host)
    }
    pub fn host(&self) -> &str { &self.host }
    pub fn describe(&self) -> String {
        let port = if matches!(self.port, 80 | 443) { String::new() } else { format!(":{}", self.port) };
        format!("{}{port}{}", self.host, if self.subdomains { " and its subdomains" } else { "" })
    }
}

/// Write percent escapes one way: `%7e` becomes `~` and `%c3` becomes `%C3`.
fn canon(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('%') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        match rest.get(1..3).filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit())).and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(b) if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => { out.push(b as char); rest = &rest[3..]; }
            Some(b) => { out.push_str(&format!("%{b:02X}")); rest = &rest[3..]; }
            None => { out.push('%'); rest = &rest[1..]; }
        }
    }
    out + rest
}

/// Bring equal URLs to one spelling and drop what is never sent to a server.
pub fn normalise(mut u: Url) -> Url {
    u.set_fragment(None);
    let _ = u.set_username("");
    let _ = u.set_password(None);
    if let Some(h) = u.host_str().and_then(|h| h.strip_suffix('.')).map(String::from) { let _ = u.set_host(Some(&h)); }
    let path = canon(u.path());
    if path != u.path() { u.set_path(&path); }
    let query = u.query().map(canon).filter(|q| !q.is_empty());
    if query.as_deref() != u.query() { u.set_query(query.as_deref()); }
    u
}

/// Names that identify a visitor or a campaign, not a different page.
fn is_noise(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("utm_") || matches!(n.as_str(), "phpsessid" | "jsessionid" | "aspsessionid" | "sessionid" | "session_id" | "fbclid" | "gclid" | "msclkid")
}

fn path_without_session(u: &Url) -> &str {
    let p = u.path();
    let low = p.to_ascii_lowercase();
    low.find(";jsessionid=").and_then(|i| p.get(..i)).unwrap_or(p)
}

fn pairs(u: &Url) -> Vec<(&str, &str)> {
    u.query().unwrap_or("").split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, ""))).collect()
}

fn origin(u: &Url) -> String { format!("{}://{}:{}", u.scheme(), host(u), port(u)) }

/// Two links with the same key lead to the same page.
pub fn key(u: &Url) -> String {
    let mut q: Vec<_> = pairs(u).into_iter().filter(|(k, _)| !is_noise(k)).collect();
    q.sort_unstable();
    q.dedup();
    let q: Vec<_> = q.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("{}{}?{}", origin(u), path_without_session(u), q.join("&"))
}

/// Decoded parameter names in order of appearance, without session and campaign ids.
pub fn params(u: &Url) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (k, _) in u.query_pairs() {
        let name = ui::short(&k, 60);
        if !name.is_empty() && !is_noise(&k) && !out.contains(&name) && out.len() < 100 { out.push(name); }
    }
    out
}

/// Replace the parts that differ between pages of one template: numbers become `{n}`, hashes and UUIDs `{id}`.
pub fn mask(s: &str) -> String {
    let hex = |t: &str| t.bytes().all(|b| b.is_ascii_hexdigit());
    let is_uuid = |t: &str| t.len() == 36 && t.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && t.split('-').all(hex);
    let word = |t: &str| {
        let digits = t.bytes().filter(u8::is_ascii_digit).count();
        // Generated ids mix letters and digits throughout; "FictionBook2Authors" is a name.
        let turns = t.as_bytes().windows(2).filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit()).count();
        if digits < t.len() && ((digits > 0 && t.len() >= 6 && hex(t)) || (digits > 2 && turns > 3 && t.len() >= 10)) { return "{id}".to_string(); }
        let mut out = String::new();
        let mut in_num = false;
        for c in t.chars() {
            if !c.is_ascii_digit() { out.push(c); } else if !in_num { out.push_str("{n}"); }
            in_num = c.is_ascii_digit();
        }
        out
    };
    s.split('/').map(|seg| {
        if is_uuid(seg) { return "{id}".to_string(); }
        // Percent escapes are characters, not numbers.
        if seg.contains('%') { return seg.to_string(); }
        let mut out = String::new();
        let mut rest = seg;
        while !rest.is_empty() {
            let n = rest.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(rest.len());
            out.push_str(&word(&rest[..n]));
            rest = &rest[n..];
            if let Some(c) = rest.chars().next() { out.push(c); rest = &rest[c.len_utf8()..]; }
        }
        out
    }).collect::<Vec<_>>().join("/")
}

/// Pages that differ only in ids, dates or parameter values share a shape.
pub fn shape(u: &Url) -> String {
    let names: BTreeSet<String> = pairs(u).into_iter().filter(|(k, _)| !is_noise(k)).map(|(k, _)| mask(k)).collect();
    format!("{}{}?{}", origin(u), mask(path_without_session(u)), names.into_iter().collect::<Vec<_>>().join("&"))
}

/// Like `key`, but numeric and id-like values count as equal, so `?id=1` and `?id=2` are reported once.
pub fn fold(u: &Url) -> String {
    let q: BTreeSet<String> = pairs(u).into_iter().filter(|(k, _)| !is_noise(k)).map(|(k, v)| format!("{k}={}", mask(v))).collect();
    format!("{}{}?{}", origin(u), path_without_session(u), q.into_iter().collect::<Vec<_>>().join("&"))
}

/// The directory part, used to share the request budget fairly.
pub fn dir(u: &Url) -> String {
    let p = u.path();
    format!("{}{}", origin(u), p.get(..=p.rfind('/').unwrap_or(0)).unwrap_or("/"))
}

/// Paths that keep growing because every page links one level deeper.
pub fn is_growing(u: &Url) -> bool {
    if u.as_str().len() > 2000 || u.as_str().contains("%252525") { return true; }
    let segs: Vec<&str> = u.path().split('/').filter(|s| !s.is_empty()).collect();
    let word = |s: &str| !s.bytes().all(|b| b.is_ascii_digit());
    segs.len() > 20 || segs.iter().any(|s| word(s) && segs.iter().filter(|o| *o == s).count() > 2)
}

/// Lower-case file extension of the last path segment, or "".
pub fn ext(u: &Url) -> String {
    let last = path_without_session(u).rsplit('/').next().unwrap_or("");
    last.rsplit_once('.').map(|(_, e)| e).filter(|e| (1..=12).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or("").to_ascii_lowercase()
}

/// Media, documents, archives and programs: worth listing, never worth downloading.
pub fn is_binary(ext: &str) -> bool {
    matches!(ext,
        "png" | "jpg" | "jpeg" | "jfif" | "gif" | "webp" | "avif" | "apng" | "ico" | "cur" | "bmp" | "tif" | "tiff" | "svg" | "svgz" | "psd" | "heic"
        | "woff" | "woff2" | "ttf" | "eot" | "otf"
        | "mp3" | "mp4" | "m4a" | "m4v" | "webm" | "ogg" | "oga" | "ogv" | "wav" | "avi" | "mov" | "mkv" | "flac" | "wmv" | "mpg" | "mpeg" | "aac" | "m3u8"
        | "zip" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" | "tar" | "jar" | "war" | "ear" | "cab" | "lz"
        | "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp" | "rtf" | "epub"
        | "exe" | "msi" | "dll" | "so" | "dylib" | "bin" | "dmg" | "pkg" | "iso" | "img" | "vmdk" | "ova" | "apk" | "ipa" | "deb" | "rpm" | "appimage"
        | "wasm" | "swf" | "class" | "pyc" | "db" | "sqlite" | "sqlite3" | "mdb" | "pcap")
}

/// The one kind of archive that a crawler should open.
pub fn is_packed_sitemap(u: &Url) -> bool { u.path().to_ascii_lowercase().ends_with(".xml.gz") }

/// Whether a path looks like an API call and not like a page.
pub fn is_api(u: &Url) -> bool {
    let e = ext(u);
    // "/api/v1.2" ends in a number, "/lib/api/task.rb" is a source file.
    has_api_segment(u) && (e.bytes().all(|b| b.is_ascii_digit()) || matches!(e.as_str(), "json" | "xml" | "php" | "asp" | "aspx" | "ashx" | "asmx" | "jsp" | "do" | "action" | "cgi" | "svc"))
}

/// Whether the path itself says API, as in `/api/users` or `/v2/items`.
pub fn has_api_segment(u: &Url) -> bool {
    u.path().split('/').any(|s| {
        let s = s.to_ascii_lowercase();
        matches!(s.as_str(), "api" | "apis" | "rest" | "graphql" | "gql" | "ajax" | "rpc" | "jsonrpc" | "wp-json" | "odata" | "_api")
            || s.strip_prefix('v').is_some_and(|n| (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Lower-case words of an identifier, path segment or label; `deleteUser` gives `delete user`.
fn words(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut prev_low = false;
    for c in s.chars() {
        let split = !c.is_alphanumeric() || (c.is_uppercase() && prev_low);
        if split && out.last().is_some_and(|w| !w.is_empty()) { out.push(String::new()); }
        if c.is_alphanumeric() && let Some(w) = out.last_mut() { w.extend(c.to_lowercase()); }
        prev_low = c.is_lowercase() || c.is_ascii_digit();
    }
    out.retain(|w| !w.is_empty());
    out
}

/// Whether a short name or label asks for a change, such as "Sign out" or `delete-user`.
/// Longer texts are titles ("how to delete an account"), not actions.
pub fn is_action(label: &str) -> bool {
    const WORDS: &[&str] = &[
        "logout", "logoff", "signout", "signoff", "delete", "del", "destroy", "remove", "unsubscribe", "deactivate", "disable", "erase", "purge",
        "truncate", "uninstall", "shutdown", "poweroff", "reboot", "restart", "terminate", "revoke", "wipe", "drop", "cancel", "clear", "flush",
        "unlink", "unregister", "upvote", "downvote", "kill", "stop", "abort", "addtocart",
    ];
    const GLUED: &[&str] = &["logout", "signout", "delete", "remove", "destroy", "unsubscribe"];
    // Only at the front: "skill" and "nonstop" are harmless.
    const FRONT: &[&str] = &["stop", "kill", "restart", "reboot", "shutdown"];
    let w = words(label);
    if w.is_empty() || w.len() > 3 { return false; }
    w.iter().any(|w| WORDS.contains(&w.as_str())
        || GLUED.iter().any(|g| w.ends_with(g))
        || (!w.ends_with("ing") && !w.ends_with("ed") && GLUED.iter().chain(FRONT).any(|g| w.starts_with(g) && w.len() > g.len() + 2)))
        || w.windows(2).any(|p| matches!((p[0].as_str(), p[1].as_str()), ("log" | "sign", "out" | "off") | ("opt", "out")))
        || w == ["add", "to", "cart"]
}

/// `/users/{id}` from an API definition: a pattern, not an address.
pub fn is_pattern(u: &Url) -> bool { u.path().contains("%7B") && u.path().contains("%7D") }

/// A plain .html page without parameters.
pub fn is_static_page(u: &Url) -> bool { matches!(ext(u).as_str(), "html" | "htm") && u.query().is_none() }

fn is_session_end(name: &str) -> bool { matches!(words(name).concat().as_str(), "logout" | "logoff" | "signout" | "signoff" | "dologout" | "userlogout") }

/// Whether the text of a link names something to undo or end. Buttons that say
/// "Cancel" or "Clear" usually just lead back to a list, so fewer words count here.
pub fn is_action_label(text: &str) -> bool {
    is_action(text) && words(text).iter().any(|w| {
        matches!(w.as_str(), "logout" | "logoff" | "signout" | "signoff" | "delete" | "remove" | "destroy" | "unsubscribe" | "deactivate" | "log" | "sign" | "opt")
    })
}

/// Whether fetching this URL would probably change something on the server.
pub fn is_risky(u: &Url) -> bool {
    let e = ext(u);
    // "/js/delete.js" is a part of the site, but "/notes.txt?action=delete" is an order all the same.
    let asset = is_binary(&e) || matches!(e.as_str(), "js" | "mjs" | "css" | "map");
    // Decoded, or "%20" would count as a word of its own.
    let mut segs: Vec<String> = path_without_session(u).split('/').map(super::page::percent_decode).collect();
    let last = segs.pop().unwrap_or_default();
    let stem = last.rsplit_once('.').map_or(last.as_str(), |x| x.0);
    // Four words and more are the title of an article, unless there is something to apply them to.
    let act = |s: &str| is_action(s) || (u.query().is_some() && words(s).first().is_some_and(|w| matches!(w.as_str(), "delete" | "remove" | "destroy" | "unsubscribe" | "deactivate")));
    // `?action=approve` is an order, while a page called "approve" may just explain one.
    const VERBS: &[&str] = &["action", "act", "do", "cmd", "command", "op", "operation", "task"];
    const ORDERS: &[&str] = &[
        "reset", "approve", "reject", "accept", "decline", "ban", "unban", "block", "unblock", "lock", "unlock", "enable", "activate", "install", "vote", "like", "unlike",
        "follow", "unfollow", "subscribe", "empty", "exec", "execute", "reload", "save", "publish", "unpublish", "buy", "pay", "logout",
    ];
    let order = |k: &str, v: &str| VERBS.contains(&k.to_ascii_lowercase().as_str()) && { let w = words(v); w.len() < 4 && w.iter().any(|w| ORDERS.contains(&w.as_str())) };
    // Manuals have pages such as "Pool.clear.html". Of the static pages, only one that ends the session is a risk.
    let last = if is_static_page(u) { is_session_end(stem) } else { !asset && e != "txt" && act(stem) };
    last || (!asset && segs.iter().any(|s| act(s))) || u.query_pairs().any(|(k, v)| {
        // A name such as `delete=5` acts; a value acts only when it is the command itself.
        (is_action(&k) && !matches!(v.as_ref(), "0" | "false" | "no")) || is_action(&v) || order(&k, &v)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn u(s: &str) -> Url { Url::parse(s).unwrap() }
    fn n(s: &str) -> String { normalise(u(s)).to_string() }

    #[test]
    fn one_spelling_per_page() {
        assert_eq!(n("HTTP://Example.COM:80/a/../%7euser/%c3%a9?#x"), "http://example.com/~user/%C3%A9");
        assert_eq!(n("http://u:p@h./a%2Fb?x=%41%zz"), "http://h/a%2Fb?x=A%zz");
        assert_eq!(key(&u("http://h/a?b=1&a=2&utm_source=x")), key(&u("http://h/a?a=2&b=1")));
        assert_eq!(key(&u("http://h/a;jsessionid=AB12?x=1")), key(&u("http://h/a?x=1&PHPSESSID=9")));
        assert_ne!(key(&u("http://h/a")), key(&u("http://h/a/")));
        assert_eq!(params(&u("http://h/?a%1b%5B31m=1&b=2&b=3&utm_id=4&%1b=5")), ["a[31m", "b"]);
        assert_eq!(canon("%"), "%");
        assert_eq!(canon("%é%4"), "%é%4");
    }

    #[test]
    fn scope() {
        let s = Scope::new(&u("http://example.com/x"), false);
        for ok in ["http://example.com/", "https://example.com/", "http://example.com./a"] { assert!(s.has(&u(ok)), "{ok}"); }
        for no in ["http://www.example.com/", "http://example.com:8080/", "ftp://example.com/", "http://example.com.evil.org/", "http://notexample.com/"] { assert!(!s.has(&u(no)), "{no}"); }
        assert!(s.is_twin(&u("https://www.example.com/")) && s.is_twin(&u("https://example.com:8443/")) && !s.is_twin(&u("https://api.example.com/")));
        let s = Scope::new(&u("http://example.com/"), true);
        assert!(s.has(&u("https://a.b.example.com/")) && !s.has(&u("http://badexample.com/")));
        assert!(!Scope::new(&u("http://10.0.0.1/"), true).has(&u("http://110.0.0.1/")));
    }

    #[test]
    fn shapes() {
        let same = |a: &str, b: &str| shape(&u(a)) == shape(&u(b));
        assert!(same("http://h/p/1", "http://h/p/22") && same("http://h/p-1.html", "http://h/p-9.html"));
        assert!(same("http://h/cal?y=2024&m=1", "http://h/cal?m=2&y=2025"));
        assert!(same("http://h/u/6f1e2d3c-1111-4222-8333-444455556666", "http://h/u/0f1e2d3c-1111-4222-8333-444455556667"));
        assert!(same("http://h/c/9fceb02d0ae598e95dc970b74767f19372d61af8", "http://h/c/a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"));
        assert!(same("http://h/v/dQw4w9WgXcQ2", "http://h/v/a8Kx03jQ7bZz") && !same("http://h/a_1_1FictionBook2Authors.html", "http://h/a_1_1FictionBook2BodyContext.html"));
        assert!(!same("http://h/about", "http://h/contact") && !same("http://h/a?x=1", "http://h/a?y=1"));
        assert_eq!(fold(&u("http://h/i?id=1")), fold(&u("http://h/i?id=2")));
        assert_ne!(fold(&u("http://h/i?page=home")), fold(&u("http://h/i?page=admin")));
    }

    #[test]
    fn growth() {
        assert!(is_growing(&u("http://h/a/b/a/b/a/b")) && is_growing(&u(&format!("http://h/{}", "x/y".repeat(700)))));
        assert!(!is_growing(&u("http://h/2024/01/01/01/post")) && !is_growing(&u("http://h/en/docs/en/x")));
    }

    #[test]
    fn risky_links() {
        for r in ["/logout", "/log-out", "/users/3/delete", "/deleteUser.php?id=1", "/a.php?action=delete&id=3", "/newsletter/unsubscribe", "/x?logout=1", "/x?do=signOut",
            "/remove_item/4", "/account/sign-out.aspx", "/cart?add-to-cart=12", "/userdelete.php", "/stopscan?id=3", "/a/delete%20user%20now%21", "/files/notes.txt?action=delete", "/files/delete/notes.txt", "/statuses/destroy/7.json", "/x.css?delete=1", "/delete-my-user-account?id=4", "/items/delete%2Fall%2F5", "/restartserver", "/log-out.html", "/user/delete.html?id=1", "/adm?action=reset", "/p.php?do=ban&u=4", "/wp-admin/plugins.php?action=activate&plugin=x"] {
            assert!(is_risky(&u(&format!("http://h{r}"))), "{r}");
        }
        for ok in ["/blog/how-to-delete-an-old-account", "/login", "/signup", "/js/delete-user.js", "/img/remove.png", "/x?delete=0", "/reset-password", "/deleted", "/dropbox",
            "/checkout", "/api/method.Pool.clear.html", "/ref/remove.html", "/search?q=how+to+remove+a+user", "/clearance", "/stopping-by", "/nonstop/x", "/skill/python", "/killer-whales", "/app/logout/page-1.js", "/css/delete.css", "/blog/remove-rust-from-your-pan", "/blog/how-to-delete-an-account?utm=1", "/delete.txt", "/canceled", "/x?action=edit&id=3", "/x?do=list", "/x?mode=save", "/approve"] {
            assert!(!is_risky(&u(&format!("http://h{ok}"))), "{ok}");
        }
        assert!(is_action_label("Log out") && is_action_label("Delete account") && !is_action_label("Our delete policy explained") && !is_action_label("Cancel"));
    }
}

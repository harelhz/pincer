//! Everything one response tells: links, forms, API calls and findings.
use super::html::{self, Charset, Node, attr};
use super::js::{self, Trust};
use super::secrets::{self, Secret};
use super::urls::{self, Scope};
use crate::report::{Finding, Severity::*};
use crate::ui;
use regex::Regex;
use reqwest::{Url, header::HeaderMap};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind { Page, Form, Api, Script, File, External }
impl Kind {
    pub fn name(self) -> &'static str {
        match self { Self::Page => "page", Self::Form => "form", Self::Api => "api", Self::Script => "script", Self::File => "file", Self::External => "external" }
    }
    pub fn guess(u: &Url) -> Self {
        let e = urls::ext(u);
        if urls::is_binary(&e) { return Self::File; }
        match e.as_str() {
            "js" | "mjs" | "cjs" => Self::Script,
            "css" | "map" | "txt" | "xml" | "csv" | "log" | "md" | "sql" | "bak" | "old" | "ini" | "conf" | "cfg" | "env" | "yml" | "yaml" | "rss" | "atom" | "webmanifest" | "vtt" => Self::File,
            _ if urls::is_api(u) => Self::Api,
            "json" => Self::File,
            _ => Self::Page,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Link {
    pub url: Url,
    pub kind: Kind,
    pub method: String,
    pub params: Vec<String>,
    pub trust: Trust,
    /// The markup itself says that following this changes something.
    pub risky: bool,
    /// Code calls this as an API, so even a 404 says something.
    pub called: bool,
    /// Code puts a base in front of this that we do not know, so the address may be wrong.
    pub based: bool,
    /// Part of the same step, such as a sitemap named in robots.txt.
    pub same_level: bool,
}

/// What a body turned out to be.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Body { Html, Js, Css, Json, Xml, Text, Binary }

impl Body {
    /// Decide from the headers alone, before the body is downloaded.
    pub fn of(content_type: &str, ext: &str) -> Self {
        let ct = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        let by_ext = || match ext {
            "js" | "mjs" | "cjs" => Some(Self::Js), "css" => Some(Self::Css), "json" | "map" | "webmanifest" => Some(Self::Json), "xml" | "rss" | "atom" => Some(Self::Xml),
            "txt" | "log" | "sql" | "bak" | "old" | "ini" | "conf" | "cfg" | "env" | "yml" | "yaml" | "md" | "csv" => Some(Self::Text),
            _ => None,
        };
        match ct.as_str() {
            "text/html" | "application/xhtml+xml" => Self::Html,
            "text/css" => Self::Css,
            "" | "text/plain" => by_ext().unwrap_or(Self::Text),
            // Servers without a type for .map or .json send this one.
            "application/octet-stream" | "binary/octet-stream" => by_ext().unwrap_or(Self::Binary),
            "image/svg+xml" => Self::Binary,
            t if t.contains("javascript") || t.contains("ecmascript") => Self::Js,
            t if t.ends_with("json") || t.ends_with("manifest") => Self::Json,
            t if t.ends_with("xml") => Self::Xml,
            "text/event-stream" => Self::Binary,
            t if t.starts_with("text/") || t.contains("yaml") || t == "application/x-httpd-php" => by_ext().unwrap_or(Self::Text),
            _ => Self::Binary,
        }
    }
    /// Correct a wrong or missing type by looking at the first character.
    fn sniff(self, text: &str) -> Self {
        let start = text.trim_start();
        let is_html = || start.get(..200).unwrap_or(start).to_ascii_lowercase().contains("<html") || start.get(..9).is_some_and(|s| s.eq_ignore_ascii_case("<!doctype"));
        match self {
            Self::Js | Self::Css | Self::Json if start.starts_with('<') => Self::Html,
            Self::Text if start.starts_with("<?xml") && !is_html() => Self::Xml,
            Self::Text if start.starts_with('<') => Self::Html,
            Self::Text if start.starts_with(['{', '[']) => Self::Json,
            Self::Xml if is_html() => Self::Html,
            b => b,
        }
    }
}

pub struct Input<'a> {
    pub url: &'a Url,
    /// The page a script runs in; its relative URLs resolve against this one.
    pub page: &'a Url,
    pub headers: &'a HeaderMap,
    pub scope: &'a Scope,
    pub now: u64,
}

#[derive(Default)]
pub struct Found {
    pub kind: Option<Kind>,
    pub links: Vec<Link>,
    pub findings: Vec<Finding>,
    pub secrets: Vec<Secret>,
    pub emails: BTreeSet<String>,
    /// Scripts and styles from other sites that load without an integrity hash.
    pub foreign: BTreeSet<String>,
}

const MAX_LINKS: usize = 20_000;
/// A long <base> in front of many short links would multiply into gigabytes.
const MAX_URL: usize = 8000;
const LINK_BYTES: usize = 8 << 20;
const MAX_FINDINGS: usize = 300;

/// A lazily compiled pattern. All patterns are fixed and covered by a test.
macro_rules! re { ($p:expr) => {{ static R: LazyLock<Regex> = LazyLock::new(|| Regex::new($p).expect("fixed pattern")); &*R }}; }

pub fn analyse(input: &Input, body: Body, text: &str, charset: Charset) -> Found {
    let mut a = Analysis { x: input, base: input.url.clone(), charset, room: LINK_BYTES, out: Found::default() };
    a.headers();
    let body = body.sniff(text);
    match body {
        Body::Html => { a.out.kind = Some(Kind::Page); a.document(text); }
        Body::Js => { a.out.kind = Some(Kind::Script); a.base = input.page.clone(); a.script(text, 0); a.source_map(text); }
        Body::Css => { a.out.kind = Some(Kind::File); a.css(text); a.source_map(text); }
        Body::Json if urls::ext(input.url) == "map" || is_source_map(text) => { a.out.kind = Some(Kind::File); a.exposed_map(text, input.url); }
        // package.json and site.webmanifest are files, whatever their type says.
        Body::Json => { a.out.kind = Some(if Kind::guess(input.url) == Kind::File { Kind::File } else { Kind::Api }); a.json(text); }
        Body::Xml => { a.out.kind = Some(Kind::File); a.xml(text); }
        Body::Text if input.url.path() == "/robots.txt" => { a.out.kind = Some(Kind::File); a.robots(text); }
        Body::Text => { if Kind::guess(input.url) != Kind::Page { a.out.kind = Some(Kind::File); } a.plain(text); }
        Body::Binary => a.out.kind = Some(Kind::File),
    }
    if body != Body::Binary {
        a.out.secrets = secrets::scan(text, input.now);
        a.internal_hosts(text, body);
        // Source maps hold whole libraries with their authors' addresses.
        a.emails(text, body == Body::Js || (body == Body::Json && (urls::ext(input.url) == "map" || is_source_map(text))), body);
    }
    a.out
}

/// Browsers encode the query, and only the query, in the character set of the page.
fn encode(charset: Charset, s: &str) -> Cow<'_, [u8]> {
    Cow::Owned(s.chars().flat_map(|c| charset.byte(c).map_or_else(|| format!("%26%23{}%3B", u32::from(c)).into_bytes(), |b| vec![b])).collect())
}

struct Analysis<'a> { x: &'a Input<'a>, base: Url, charset: Charset, /** Bytes of URLs this page may still add. */ room: usize, out: Found }

/// A field outside its form, tied to it with form="id".
struct Loose { form: String, kind: String, field: String, action: Option<(String, Option<String>)> }

struct Form { action: Option<String>, method: Option<String>, id: String, fields: Vec<String>, password: bool, upload: bool, /** (formaction, formmethod) of buttons */ alternatives: Vec<(String, Option<String>)> }

impl Analysis<'_> {
    fn resolve(&self, raw: &str, base: &Url) -> Option<Url> {
        // Markup that was never filled in by its template engine.
        if raw.len() > MAX_URL || ["{{", "{%", "<%", "${"].iter().any(|t| raw.contains(t)) { return None; }
        let own = raw.contains(".invalid").then(|| {
            let name = self.x.url.host_str().unwrap_or("");
            let host = self.x.url.port().map_or(name.to_string(), |p| format!("{name}:{p}"));
            raw.replace(js::OWN_HOST, &host).replace(js::OWN_NAME, name)
        });
        let raw = own.as_deref().unwrap_or(raw);
        let o = Url::options().base_url(Some(base));
        let u = if self.charset == Charset::Utf8 { o.parse(raw) } else { o.encoding_override(Some(&|s| encode(self.charset, s))).parse(raw) }.ok()?;
        (matches!(u.scheme(), "http" | "https" | "ws" | "wss") && u.host_str().is_some_and(|h| !h.is_empty())).then_some(u)
    }

    fn push(&mut self, url: Url, kind: Option<Kind>, method: &str, params: Vec<String>, trust: Trust) {
        if self.out.links.len() >= MAX_LINKS { return; }
        let Some(room) = self.room.checked_sub(url.as_str().len()) else { return };
        self.room = room;
        let url = urls::normalise(url);
        let inside = self.x.scope.has(&url);
        // Outside links named by a script are mostly documentation, unless the code calls them.
        if !inside && trust < Trust::Sure { return; }
        let mut names = urls::params(&url);
        for p in params { let p = ui::short(&p, 60); if !p.is_empty() && !names.contains(&p) && names.len() < 100 { names.push(p); } }
        let ws = url.scheme().starts_with("ws");
        let called = kind == Some(Kind::Api);
        let kind = if ws { Kind::Api } else if !inside { Kind::External } else { kind.unwrap_or_else(|| Kind::guess(&url)) };
        self.out.links.push(Link { url, kind, method: method.into(), params: names, trust, risky: false, called, based: false, same_level: false });
    }

    fn find(&mut self, f: Finding) { if self.out.findings.len() < MAX_FINDINGS { self.out.findings.push(f); } }

    /// A reference from markup.
    fn link(&mut self, raw: &str, kind: Option<Kind>, trust: Trust) {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') { return; }
        let low = raw.get(..11).unwrap_or(raw).to_ascii_lowercase();
        if low.starts_with("javascript:") { self.script(&percent_decode(raw.get(11..).unwrap_or("")), 1); return; }
        if low.starts_with("mailto:") {
            let list = percent_decode(raw.get(7..).unwrap_or(""));
            for m in list.split('?').next().unwrap_or("").split([',', ';']) { self.email(m.trim(), false); }
            return;
        }
        if let Some(u) = self.resolve(raw, &self.base) {
            // Never trade a page for a file by its extension alone, but accept a caller's hint.
            let kind = kind.filter(|k| *k != Kind::Page || Kind::guess(&u) == Kind::Page);
            self.push(u, kind, "GET", vec![], trust);
        }
    }

    fn headers(&mut self) {
        let get = |k: &str| -> Vec<String> { self.x.headers.get_all(k).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect() };
        let mut refs: Vec<String> = Vec::new();
        for l in get("link") {
            for part in l.split('<').skip(1) {
                let Some((u, rest)) = part.split_once('>') else { continue };
                if !rest.contains("preconnect") && !rest.contains("dns-prefetch") { refs.push(u.into()); }
            }
        }
        refs.extend(get("refresh").iter().filter_map(|r| refresh(r)));
        refs.extend(get("sourcemap").into_iter().chain(get("x-sourcemap")));
        for r in refs { self.link(&r, None, Trust::Sure); }
    }

    fn document(&mut self, text: &str) {
        let nodes = html::parse(text);
        // The first <base> counts for the whole page, including links above it.
        let base = nodes.iter().find_map(|n| match n { Node::Open { name, attrs } if name == "base" => attr(attrs, "href"), _ => None });
        if let Some(b) = base.and_then(|b| self.resolve(b.trim(), self.x.url)).filter(|b| b.as_str().len() < MAX_URL / 4) { self.base = b; }
        self.markup(&nodes, true, Trust::Sure, 0);
    }

    fn fragment(&mut self, text: &str, trust: Trust, nested: u8) {
        if nested < 4 { self.markup(&html::parse(text), false, trust, nested + 1); }
    }

    /// `live` is false for markup in comments, templates and strings, which yields links but no findings.
    fn markup(&mut self, nodes: &[Node], live: bool, trust: Trust, nested: u8) {
        let mut forms: Vec<Form> = Vec::new();
        let mut open: Option<usize> = None;
        let mut loose: Vec<Loose> = Vec::new();
        let mut raw_kind = String::new();
        for (i, n) in nodes.iter().enumerate() {
            match n {
                Node::Close(name) if name == "form" => open = None,
                Node::Close(_) => {}
                Node::Comment(c) => self.comment(c, live, nested),
                Node::Text(t) => self.text_urls(t),
                Node::Raw(t) => match raw_kind.as_str() {
                    "script" => self.script(t, nested + 1),
                    "json" => self.references(js::scan(t, true), nested),
                    "style" => self.css(t),
                    "markup" => self.fragment(t, trust, nested),
                    _ => {}
                },
                Node::Open { name, attrs } => {
                    raw_kind = raw_type(name, attrs).to_string();
                    let count = self.out.links.len();
                    self.element(name, attrs, live, trust, nested);
                    let get = |k: &str| attr(attrs, k);
                    // <a href="/items/3" data-method="delete">, or a link labelled "Delete"
                    if name == "a" && self.out.links.len() > count {
                        let method = get("data-method").or(get("data-turbo-method")).map(str::to_ascii_uppercase).filter(|m| matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"));
                        let label = [get("title"), get("aria-label")].into_iter().flatten().any(urls::is_action_label);
                        let risky = label || asks_first(attrs) || urls::is_action_label(&label_after(nodes, i));
                        for l in self.out.links.iter_mut().skip(count) {
                            match &method { Some(m) => l.method.clone_from(m), None => l.risky = risky && !urls::is_static_page(&l.url) }
                        }
                    }
                    match name.as_str() {
                        // A new form ends one that was never closed.
                        "form" => {
                            open = Some(forms.len());
                            forms.push(Form {
                                action: get("action").map(String::from), method: get("method").map(str::to_ascii_uppercase), id: get("id").unwrap_or("").into(),
                                fields: vec![], password: false, upload: false, alternatives: vec![],
                            });
                        }
                        "input" | "select" | "textarea" | "button" => {
                            let kind = get("type").unwrap_or("").trim().to_ascii_lowercase();
                            if matches!(kind.as_str(), "button" | "reset") { continue; }
                            let owner = get("form").filter(|f| !f.is_empty());
                            let field = get("name").unwrap_or("").trim().to_string();
                            let action = get("formaction").map(|a| (a.to_string(), get("formmethod").map(str::to_ascii_uppercase)));
                            if let Some(id) = owner { loose.push(Loose { form: id.into(), kind, field, action }); }
                            else if let Some(f) = open.and_then(|o| forms.get_mut(o)) { f.field(&kind, &field); f.alternatives.extend(action); }
                        }
                        _ => {}
                    }
                }
            }
        }
        if !loose.is_empty() {
            let mut ids: HashMap<String, usize> = HashMap::new();
            for (i, f) in forms.iter().enumerate() { ids.entry(f.id.clone()).or_insert(i); }
            for l in loose { if let Some(f) = ids.get(&l.form).and_then(|i| forms.get_mut(*i)) { f.field(&l.kind, &l.field); f.alternatives.extend(l.action); } }
        }
        for f in &forms { self.form(f, live, trust); }
    }

    /// References in the attributes of one element.
    fn element(&mut self, name: &str, attrs: &[(String, String)], live: bool, trust: Trust, nested: u8) {
        let get = |k: &str| attr(attrs, k);
        let rel = get("rel").unwrap_or("").to_ascii_lowercase();
        if name == "base" || (name == "link" && (rel.contains("preconnect") || rel.contains("dns-prefetch"))) { return; }
        for (k, v) in attrs {
            match k.as_str() {
                "href" | "xlink:href" => {
                    // An <image> or <use> in an SVG names a file; a link names a page.
                    let kind = if matches!(name, "a" | "area") { Some(Kind::Page) } else if name == "link" && rel.contains("stylesheet") { Some(Kind::File) } else { None };
                    self.link(v, kind, trust);
                }
                "src" => self.link(v, match name { "script" => Some(Kind::Script), "iframe" | "frame" => Some(Kind::Page), _ => None }, trust),
                "srcset" | "imagesrcset" => for u in html::srcset(v) { self.link(u, None, trust); },
                "data" if name == "object" => self.link(v, None, trust),
                "poster" | "background" | "cite" | "longdesc" | "manifest" | "lowsrc" | "dynsrc" => self.link(v, None, trust),
                "ping" => for u in v.split_ascii_whitespace() { if let Some(u) = self.resolve(u, &self.base) { self.push(u, Some(Kind::Api), "POST", vec![], trust); } },
                "content" if name == "meta" => {
                    if get("http-equiv").is_some_and(|h| h.trim().eq_ignore_ascii_case("refresh")) {
                        if let Some(u) = refresh(v) { self.link(&u, Some(Kind::Page), trust); }
                    } else if v.starts_with("http") || v.starts_with('/') { self.maybe(v, false); }
                }
                "style" => self.css(v),
                "srcdoc" => self.fragment(v, trust, nested),
                "data-cfemail" => if let Some(m) = cloudflare_email(v) { self.email(&m, false); },
                "hx-get" | "hx-post" | "hx-put" | "hx-patch" | "hx-delete" | "data-hx-get" | "data-hx-post" | "data-hx-put" | "data-hx-patch" | "data-hx-delete" => {
                    let method = k.rsplit('-').next().unwrap_or("get").to_ascii_uppercase();
                    if let Some(u) = self.resolve(v.trim(), &self.base) { self.push(u, Some(Kind::Api), &method, vec![], trust); }
                }
                _ if k.starts_with("on") && k.len() > 3 => self.script(v, nested + 1),
                _ if k.starts_with("data-") || k.starts_with("ng-") => {
                    let start = v.trim_start();
                    if start.starts_with(['{', '[']) { self.references(js::scan(v, true), nested); }
                    else { self.maybe(v, ["url", "href", "src", "link", "uri", "endpoint", "action", "path"].iter().any(|s| k.ends_with(s))); }
                }
                _ => {}
            }
        }
        if live { self.resource_findings(name, attrs, &rel); }
    }

    /// Mixed content and missing integrity hashes.
    fn resource_findings(&mut self, name: &str, attrs: &[(String, String)], rel: &str) {
        let (raw, active) = match name {
            "script" => (attr(attrs, "src"), true),
            "link" if rel.split_ascii_whitespace().any(|r| r == "stylesheet") => (attr(attrs, "href"), true),
            "iframe" | "frame" | "embed" => (attr(attrs, "src"), true),
            "object" => (attr(attrs, "data"), true),
            "img" | "audio" | "video" | "source" => (attr(attrs, "src"), false),
            _ => return,
        };
        let Some(u) = raw.map(str::trim).filter(|r| !r.is_empty()).and_then(|r| self.resolve(r, &self.base)) else { return };
        if self.x.url.scheme() == "https" && u.scheme() == "http" {
            // A login in the address is nobody else's business.
            let u = urls::normalise(u.clone());
            self.find(if active {
                Finding::new(Medium, "transport", "Active mixed content", format!("<{name}> loads {u} without encryption, so the network can change what it does. Browsers block it."), self.x.url)
            } else {
                Finding::new(Low, "transport", "Mixed content", format!("<{name}> loads {u} without encryption."), self.x.url)
            }.fix("Load every resource over https."));
        }
        if matches!(name, "script" | "link") && !self.x.scope.has(&u) && attr(attrs, "integrity").is_none_or(str::is_empty) && self.out.foreign.len() < 200 {
            // The query often holds a key or a site id.
            let mut u = urls::normalise(u);
            u.set_query(None);
            self.out.foreign.insert(ui::short(u.as_str(), 200));
        }
    }

    fn form(&mut self, f: &Form, live: bool, trust: Trust) {
        let method = |m: Option<&str>| match m { Some("POST") => Some("POST"), Some("DIALOG") => None, _ => Some("GET") };
        let targets = std::iter::once((f.action.clone().unwrap_or_default(), f.method.clone()))
            .chain(f.alternatives.iter().map(|(a, m)| (a.clone(), m.clone().or(f.method.clone()))));
        for (action, m) in targets {
            let Some(m) = method(m.as_deref()) else { continue };
            // An empty action means the page itself, even when <base> points elsewhere.
            let url = if action.trim().is_empty() { Some(self.x.url.clone()) } else { self.resolve(action.trim(), &self.base) };
            let Some(mut url) = url else {
                if action.trim_start().to_ascii_lowercase().starts_with("javascript:") { self.link(&action, None, trust); }
                continue;
            };
            // The fields replace the query when a GET form is sent.
            if m == "GET" { url.set_query(None); }
            if live { self.form_findings(f, &url, m); }
            let inside = self.x.scope.has(&url);
            // Forms elsewhere still matter: they show where this site sends data.
            self.push(url, Some(Kind::Form), m, f.fields.clone(), if inside { trust } else { Trust::Sure });
        }
    }

    fn form_findings(&mut self, f: &Form, to: &Url, method: &str) {
        let page = self.x.url;
        let mut add = |sev, title: &str, detail: String, fix: &str| self.find(Finding::new(sev, "forms", title, detail, page).fix(fix));
        if f.password {
            if page.scheme() == "http" || to.scheme() == "http" {
                add(Medium, "Password form without encryption", format!("The form for {to} is sent or loaded over plain HTTP, so anyone on the network path can read or change it."), "Serve the page and the form target over https only.");
            }
            if method == "GET" {
                let detail = format!("The password for {to} becomes part of the URL and ends up in logs, history and Referer headers.");
                // A form without any attributes is usually sent by a script instead.
                if f.method.is_none() && f.action.is_none() {
                    add(Info, "Password form falls back to GET", format!("{detail} This happens only if the script that handles the form fails."), "Add method=\"post\" to the form.");
                } else { add(Medium, "Password form uses GET", detail, "Use method=\"post\"."); }
            }
            let (a, b) = (page.host_str().unwrap_or(""), to.host_str().unwrap_or(""));
            if a != b {
                let same_site = a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}")) || parent(a).is_some_and(|p| Some(p) == parent(b));
                let detail = format!("Passwords typed on {a} are sent to {b}.");
                add(if same_site { Info } else { Medium }, "Password form posts to another host", detail, "Confirm that the other host is meant to receive credentials.");
            }
        }
        if f.upload {
            add(Info, "File upload form", format!("{method} {to} with fields {}", f.fields.join(", ")), "Check that type, size, name and storage location of uploads are enforced on the server.");
        }
    }

    fn comment(&mut self, c: &str, live: bool, nested: u8) {
        if c.trim().is_empty() { return; }
        if c.contains('<') {
            // Conditional comments and disabled markup.
            let body = c.split_once("]>").filter(|(a, _)| a.trim_start().starts_with("[if")).map_or(c, |x| x.1);
            self.fragment(body, Trust::Sure, nested);
        } else {
            // "<!-- /header -->" marks the end of an element and is not a path.
            let closer = c.split_whitespace().count() == 1 && !c.trim().trim_start_matches('/').contains(['/', '.']);
            if !closer { for m in re!(r#"(?:^|[\s"'(=:])(/[A-Za-z0-9_][\w./?=&%~-]*)"#).captures_iter(c).take(50) { self.maybe(m[1].trim_end_matches('.'), false); } }
            self.text_urls(c);
        }
        if !live { return; }
        let where_ = self.x.url;
        let excerpt = |m: regex::Match| {
            let from = c.get(..m.start()).and_then(|b| b.rfind('\n')).map_or(0, |p| p + 1).max(m.start().saturating_sub(80));
            let from = (from..=m.start()).find(|i| c.is_char_boundary(*i)).unwrap_or(m.start());
            c.get(from..).unwrap_or("").lines().next().unwrap_or("").to_string()
        };
        // Written as "password: x" or "login is a/b". The label alone is just a heading.
        let cred = re!(r#"(?i)\b(?:pass(?:word|wd|phrase)?|pwd|creds|credentials|secret|api[ _-]?key|login)\b["']?\s*(?:=|:|->|\bis\b|\bare\b)\s*["']?([^\s"'<>,;]{3,})"#);
        // "password: min 8 characters" goes on as a sentence, "password: letmein" does not.
        let sentence = |v: &regex::Match| v.as_str().bytes().all(|b| b.is_ascii_alphabetic()) && c.get(v.end()..).is_some_and(|r| re!(r"^ (?:\d+ )?[A-Za-z']{2,}").is_match(r));
        if let Some(m) = cred.captures_iter(c).take(20).find(|m| !is_prose(&m[1]) && !m.get(1).is_some_and(|v| sentence(&v))) && let (Some(all), Some(v)) = (m.get(0), m.get(1)) {
            // The comment may hold more than one value, so everything after the label is masked.
            let label = excerpt(all).split(v.as_str()).next().unwrap_or("").to_string();
            self.find(Finding::new(Low, "disclosure", "HTML comment mentions credentials", format!("{}{}", secrets::mask_words(&label), secrets::mask(v.as_str())), where_)
                .fix("Remove the comment, and change the credentials if they are real."));
        } else if let Some(m) = re!(r"(?i)\b(?:todo|fixme|xxx|hack)\b[^\n]{0,160}?\b(?:secur\w*|auth\w*|passwords?|login|admin\w*|permissions?|access control|sql|inject\w*|xss|csrf|saniti[sz]\w*|escap(?:e|ing)|validat\w*|encrypt\w*|vulnerab\w*|bypass\w*|hard-?coded|insecure|secrets?|credentials?)\b").find(c) {
            self.find(Finding::new(Info, "disclosure", "HTML comment has a security to-do", ui::short(&secrets::mask_words(&excerpt(m)), 200), where_)
                .fix("Look into what the comment describes, then remove it from the page."));
        }
    }

    /// Something that may or may not be a path. `relative` accepts it without a leading slash.
    fn maybe(&mut self, v: &str, relative: bool) {
        let r = js::Ref { url: v.trim().into(), kind: None, method: None, params: vec![], trust: Trust::Guess, used: false, module: false };
        if js::is_path(v, relative) && let Some(u) = self.resolve(&r.url, &self.base) { self.push(u, None, "GET", vec![], Trust::Guess); }
    }

    /// Links to this site written out in running text.
    fn text_urls(&mut self, t: &str) {
        if !t.contains("://") { return; }
        let t = html::decode(t, false);
        for m in re!(r#"https?://[^\s"'<>\\^`{|}]+"#).find_iter(&t).take(1000) {
            let raw = m.as_str().trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '*']);
            if let Some(u) = self.resolve(raw, &self.base) { self.push(u, None, "GET", vec![], Trust::Guess); }
        }
    }

    fn css(&mut self, text: &str) { for u in html::css(text) { self.link(&u, None, Trust::Sure); } }

    fn script(&mut self, text: &str, nested: u8) { self.references(js::scan(text, false), nested); }

    fn references(&mut self, s: js::Script, nested: u8) {
        for r in s.refs {
            let base = if r.module { self.x.url.clone() } else { self.base.clone() };
            let kind = match r.kind { Some("api") => Some(Kind::Api), Some("script") => Some(Kind::Script), _ => None };
            let Some(u) = self.resolve(&r.url, &base) else { continue };
            let count = self.out.links.len();
            self.push(u, kind, r.method.as_deref().unwrap_or("GET"), r.params, r.trust);
            for l in self.out.links.iter_mut().skip(count) { l.based = r.used && r.trust == Trust::Partial; }
        }
        for h in s.html { self.fragment(&h, Trust::Guess, nested); }
    }

    /// `//# sourceMappingURL=app.js.map` on the last lines of a script or stylesheet.
    fn source_map(&mut self, text: &str) {
        let tail = text.char_indices().rev().nth(4_000_000).map_or(0, |x| x.0);
        let Some(p) = text.get(tail..).and_then(|t| t.rfind("sourceMappingURL=")).map(|p| p + tail) else { return };
        let marked = text.get(..p).is_some_and(|b| b.trim_end().ends_with(['#', '@']));
        let raw = text.get(p + 17..).unwrap_or("").split(|c: char| c.is_whitespace() || "\"'`*".contains(c)).next().unwrap_or("");
        if !marked || raw.is_empty() { return; }
        if let Some(data) = raw.strip_prefix("data:") {
            let map = data.split_once("base64,").and_then(|d| secrets::base64(d.1)).map(|b| String::from_utf8_lossy(&b).into_owned());
            if let Some(m) = map { self.exposed_map(&m, &self.x.url.clone()); }
        } else {
            let own = self.x.url.clone();
            if let Some(u) = self.resolve(raw, &own) { self.push(u, Some(Kind::File), "GET", vec![], Trust::Sure); }
        }
    }

    fn exposed_map(&mut self, text: &str, at: &Url) {
        #[derive(serde::Deserialize)]
        struct Map { #[serde(default)] sources: Vec<Option<String>>, #[serde(default, rename = "sourcesContent")] content: Vec<Option<serde::de::IgnoredAny>> }
        let (sources, has_code) = match serde_json::from_str::<Map>(text.trim_start_matches(")]}'")) {
            Ok(m) => (m.sources.into_iter().flatten().collect::<Vec<_>>(), m.content.iter().any(Option::is_some)),
            // Cut off by the size limit: the list of names is still readable.
            Err(_) => {
                let list = text.split_once("\"sources\":[").map_or("", |x| x.1);
                (re!(r#"^\s*,?\s*"([^"\\]*)""#).captures(list).map(|_| list.split(']').next().unwrap_or("").split(',').map(|s| s.trim().trim_matches('"').to_string()).collect()).unwrap_or_default(), text.contains("\"sourcesContent\""))
            }
        };
        if sources.is_empty() { return; }
        let own: Vec<&String> = sources.iter().filter(|s| !s.contains("node_modules") && !s.contains("webpack/") && !s.contains("(webpack)")).collect();
        let names: Vec<String> = own.iter().take(12).map(|s| ui::short(s.trim_start_matches("webpack://"), 80)).collect();
        let more = own.len().saturating_sub(names.len());
        let detail = format!("{} original file{}, {} from the project itself: {}{}", sources.len(), if sources.len() == 1 { "" } else { "s" }, own.len(), names.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() });
        self.find(if has_code { Finding::new(Low, "disclosure", "Source map exposes the original source code", detail, at) }
            else { Finding::new(Info, "disclosure", "Source map lists original file names", detail, at) }
            .fix("Do not publish .map files, or limit them to internal users."));
    }

    fn json(&mut self, text: &str) {
        if text.contains("\"paths\"") && let Ok(v) = serde_json::from_str::<serde_json::Value>(text) && (v.get("openapi").is_some() || v.get("swagger").is_some()) {
            self.openapi(&v);
            return;
        }
        self.references(js::scan(text, true), 0);
    }

    fn openapi(&mut self, v: &serde_json::Value) {
        let text = |v: Option<&serde_json::Value>| v.and_then(|s| s.as_str()).unwrap_or("").to_string();
        let base = v.pointer("/servers/0/url").map_or_else(|| text(v.get("basePath")), |s| text(Some(s)));
        // https://{region}.example.com/v1 cannot be resolved, but its paths are still worth listing.
        let base = if base.contains('{') { String::new() } else { base };
        let host = text(v.get("host"));
        let base = if host.is_empty() || base.contains("://") { base } else { format!("//{host}{base}") };
        let mut count = 0;
        for (path, item) in v.get("paths").and_then(|p| p.as_object()).into_iter().flatten().take(2000) {
            let names = |o: &serde_json::Value| -> Vec<String> {
                o.get("parameters").and_then(|p| p.as_array()).into_iter().flatten().filter_map(|p| p.get("name")?.as_str()).map(String::from)
                    .chain(o.get("requestBody").and_then(|b| b.get("content")?.as_object()?.values().next()?.pointer("/schema/properties")?.as_object()).into_iter().flatten().map(|p| p.0.clone())).collect()
            };
            for (method, op) in item.as_object().into_iter().flatten() {
                let m = method.to_ascii_uppercase();
                if !matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS") { continue; }
                let Ok(url) = self.x.url.join(&format!("{}{path}", base.trim_end_matches('/'))) else { continue };
                count += 1;
                let mut params = names(item);
                params.extend(names(op));
                self.push(url, Some(Kind::Api), &m, params, Trust::Sure);
            }
        }
        let info = |k: &str| text(v.pointer(&format!("/info/{k}")));
        self.find(Finding::new(Info, "api", "API definition is public", format!("{} {}: {count} operation{}", info("title"), info("version"), if count == 1 { "" } else { "s" }), self.x.url)
            .fix("If the API is not meant for the public, require a login for its documentation, and check each operation for access control."));
    }

    /// Sitemaps, sitemap indexes, RSS and Atom feeds.
    fn xml(&mut self, text: &str) {
        let nodes = html::parse(text);
        let index = nodes.iter().any(|n| matches!(n, Node::Open { name, .. } if name == "sitemapindex"));
        let mut inside = "";
        for n in &nodes {
            match n {
                Node::Open { name, attrs } => {
                    inside = name;
                    for k in ["href", "src", "url"] { if let Some(v) = attr(attrs, k) { self.link(v, None, Trust::Sure); } }
                }
                Node::Close(_) => inside = "",
                Node::Text(t) if matches!(inside, "loc" | "link" | "image:loc" | "video:content_loc" | "comments") && !t.trim().is_empty() => {
                    let count = self.out.links.len();
                    self.link(&html::decode(t.trim(), false), index.then_some(Kind::File), Trust::Sure);
                    if index { for l in self.out.links.iter_mut().skip(count) { l.same_level = true; } }
                }
                _ => {}
            }
        }
    }

    fn robots(&mut self, text: &str) {
        for line in text.lines().take(10_000) {
            let Some((k, v)) = line.split('#').next().unwrap_or("").split_once(':') else { continue };
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "allow" | "disallow" => {
                    let v = v.split(['*', '$']).next().unwrap_or("");
                    if v.len() > 1 { self.link(v, None, Trust::Sure); }
                }
                "sitemap" => {
                    let count = self.out.links.len();
                    self.link(v, Some(Kind::File), Trust::Sure);
                    for l in self.out.links.iter_mut().skip(count) { l.same_level = true; }
                }
                _ => {}
            }
        }
    }

    fn plain(&mut self, text: &str) {
        self.text_urls(text);
        if urls::ext(self.x.url) == "txt" {
            // A text sitemap has one URL per line, which text_urls has read. A path per line is as common.
            for l in text.lines().take(5000).map(str::trim).filter(|l| l.starts_with('/')) { self.maybe(l, false); }
        }
    }

    fn internal_hosts(&mut self, text: &str, body: Body) {
        let own = self.x.scope.host();
        let mut seen = BTreeSet::new();
        // An address needs a delimiter that suits an address. Version numbers and SVG paths have none.
        let ip = re!(r#"(://|["'`@=>(\s])((?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3})(["'`<:/)\s,;]|\.\s|$)"#);
        for c in ip.captures_iter(text).take(200) {
            let (pre, addr, post) = (&c[1], &c[2], &c[3]);
            let Ok(a) = addr.parse::<std::net::Ipv4Addr>() else { continue };
            let spaced = pre.trim().is_empty() || pre == "=" || pre == "(";
            let last = a.octets()[3];
            // Bare numbers between spaces are trusted in prose only; networks and masks are not hosts.
            if addr == own || last == 0 || last == 255 || (spaced && !matches!(body, Body::Html | Body::Text)) { continue; }
            let before = c.get(1).and_then(|m| text.get(m.start().saturating_sub(24)..m.start())).unwrap_or("").to_ascii_lowercase();
            // Inside a tag, or after a drawing command, these are coordinates.
            let at = c.get(1).map_or(0, |m| m.start());
            let in_tag = text.as_bytes().get(at.saturating_sub(4096)..at).and_then(|b| b.iter().rfind(|b| matches!(b, b'<' | b'>'))) == Some(&b'<');
            let drawn = before.split_whitespace().last().is_some_and(|w| w.len() == 1 && w != "a");
            if spaced && (in_tag || drawn || before.contains("version") || before.trim_end().ends_with([',', 'v', '-']) || before.trim_end().ends_with(|c: char| c.is_ascii_digit()) || post.trim_start().starts_with('.') && post.len() > 2) { continue; }
            // Running text is often a manual with sample networks. An address in code or in a link is in use.
            seen.insert((addr.to_string(), if spaced { Info } else { Low }));
        }
        for c in re!(r#"(?:https?|wss?)://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(:\d{2,5})?(/[^\s"'`<>]*)?"#).captures_iter(text).take(5000) {
            let host = c[1].to_ascii_lowercase();
            let specific = c.get(2).is_some();
            let has_path = c.get(3).is_some_and(|p| p.as_str().len() > 1);
            if host == own || host.parse::<std::net::Ipv4Addr>().is_ok_and(|a| !a.is_loopback()) { continue; }
            if host == "localhost" || host.starts_with("127.") {
                // The bare name is a parser default in many libraries; with a port it is someone's machine.
                if specific { seen.insert((format!("{host}{}", c.get(2).map_or("", |p| p.as_str())), Info)); }
                continue;
            }
            let suffix = [".local", ".internal", ".intranet", ".corp", ".lan", ".localdomain", ".home.arpa", ".priv"].iter().any(|s| host.ends_with(s));
            let single = !host.contains('.') && host.len() > 3 && (specific || has_path)
                && !["example", "host", "hostname", "domain", "server", "test", "tests", "proxy", "username", "user", "address", "website", "site", "yoursite", "mysite", "yourdomain", "mydomain", "foobar", "invalid", "schemas", "some", "path", "http", "https"].contains(&host.as_str());
            if suffix || (single && specific) { seen.insert((host, Low)); }
        }
        for (h, sev) in seen.into_iter().take(30) {
            let title = if sev == Low { "Internal host name or address" } else if h.starts_with("localhost") || h.starts_with("127.") { "Development address in the page" } else { "Private address mentioned in the text" };
            self.find(Finding::new(sev, "disclosure", title, h, self.x.url).fix("Remove internal addresses from public pages and scripts."));
        }
    }

    fn emails(&mut self, text: &str, code: bool, body: Body) {
        // Library authors sign their scripts, so in code only addresses at the target's own domain count.
        if text.contains('@') { for m in re!(r"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}").find_iter(text).take(2000) { self.email(m.as_str(), code); } }
        if body == Body::Html && text.contains("&#") {
            for m in re!(r"(?:&#x?[0-9a-fA-F]+;|[\w.+-])+(?:@|&#64;|&#x40;)(?:&#x?[0-9a-fA-F]+;|[\w.-])+").find_iter(text).take(200) { self.email(&html::decode(m.as_str(), false), false); }
        }
    }

    fn email(&mut self, m: &str, own_only: bool) {
        let low = m.to_ascii_lowercase();
        let Some((user, domain)) = low.split_once('@') else { return };
        let Some((name, tld)) = domain.rsplit_once('.') else { return };
        let valid = !user.is_empty() && !name.is_empty() && low.len() < 120 && (2..=24).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic())
            && low.bytes().all(|b| b.is_ascii_alphanumeric() || b"._%+-@".contains(&b));
        let file = ["png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "ico", "woff", "json", "html", "map", "min"].contains(&tld);
        let sample = ["example.com", "example.org", "example.net", "domain.com", "email.com", "yourdomain.com", "company.com", "sentry.io", "test.com"].iter().any(|d| domain == *d || domain.ends_with(&format!(".{d}")));
        let own = self.x.scope.host().strip_prefix("www.").unwrap_or(self.x.scope.host());
        if valid && !file && !sample && (!own_only || domain == own || domain.ends_with(&format!(".{own}"))) && self.out.emails.len() < 1000 { self.out.emails.insert(low); }
    }
}

impl Form {
    fn field(&mut self, kind: &str, name: &str) {
        self.password |= kind == "password";
        self.upload |= kind == "file";
        if !name.is_empty() && kind != "image" && self.fields.len() < 100 && !self.fields.iter().any(|f| f == name) { self.fields.push(ui::short(name, 60)); }
    }
}

/// What the text inside an element is, for elements whose content is not markup.
fn raw_type(name: &str, attrs: &[(String, String)]) -> &'static str {
    let ty = attr(attrs, "type").unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match name {
        "script" if ty.contains("json") || matches!(ty.as_str(), "importmap" | "speculationrules") => "json",
        "script" if ty.is_empty() || ty == "module" || ty.contains("javascript") || ty.contains("ecmascript") || ty == "text/babel" => "script",
        // text/template, text/x-handlebars and the like hold markup.
        "script" => "markup",
        "style" => "style",
        "noframes" | "noembed" | "xmp" => "markup",
        _ => "",
    }
}

/// Label of the link that opens at `i`, as far as it can be an action name: its text,
/// the text of an image in it, or failing both the name of its icon.
fn label_after(nodes: &[Node], i: usize) -> String {
    let (mut out, mut icons) = (String::new(), String::new());
    for (at, n) in nodes.iter().enumerate().skip(i).take(13) {
        match n {
            Node::Text(t) => { out.push(' '); out.push_str(t.get(..100).unwrap_or(t)); }
            Node::Close(c) if c == "a" => break,
            Node::Open { name, .. } if name == "a" && at > i => break,
            Node::Open { attrs, .. } => {
                if at > i { for t in ["alt", "title", "aria-label"].iter().filter_map(|k| attr(attrs, k)) { out.push(' '); out.push_str(t.get(..100).unwrap_or(t)); } }
                icons.push_str(attr(attrs, "class").unwrap_or(""));
            }
            _ => {}
        }
    }
    let icon = || ["trash", "delete", "remove", "logout", "log-out", "signout", "sign-out", "power-off"].iter().any(|w| icons.to_ascii_lowercase().contains(w));
    if out.trim().is_empty() { return if icon() { "delete".into() } else { out }; }
    html::decode(&out, false)
}

/// Whether the page asks "Are you sure?" before it follows a link, or runs a function called `deleteItem`.
fn asks_first(attrs: &[(String, String)]) -> bool {
    attrs.iter().any(|(k, v)| (k.starts_with("data-") || k.starts_with("hx-")) && k.ends_with("confirm")
        || k.starts_with("on") && (v.to_ascii_lowercase().contains("confirm") || urls::is_action_label(v.split('(').next().unwrap_or(""))))
}

/// Target of `5; url='/next'`.
fn refresh(v: &str) -> Option<String> {
    let c = re!(r#"(?i)^\s*[\d.]*\s*[;,\s]\s*(?:url\s*=\s*)?(?:"([^"]*)|'([^']*)|(\S.*))"#).captures(v)?;
    let u = c.get(1).or(c.get(2)).or(c.get(3))?.as_str().trim();
    (!u.is_empty()).then(|| u.to_string())
}

/// Whether the word after "password is" belongs to a sentence.
fn is_prose(v: &str) -> bool {
    let v = v.trim_matches(|c: char| !c.is_alphanumeric()).to_ascii_lowercase();
    v.len() < 3 || ["required", "optional", "not", "needed", "the", "set", "stored", "hashed", "empty", "wrong", "invalid", "too", "case", "input", "field", "form", "box", "block", "button", "page", "area", "link", "now", "reset", "string", "true", "false",
        "null", "none", "text", "hidden", "please", "must", "should", "will", "valid", "correct", "here", "see", "for", "and", "this", "that", "your", "sent", "encrypted", "handled", "section", "start", "end", "begin", "modal", "and/or"].contains(&v.as_str())
}

fn is_source_map(text: &str) -> bool { text.get(..300).unwrap_or(text).contains("\"version\"") && text.contains("\"mappings\"") && text.contains("\"sources\"") }

fn parent(h: &str) -> Option<&str> {
    if h.parse::<std::net::IpAddr>().is_ok() || h.starts_with('[') { return None; }
    // Nobody owns "co.uk", so two names below it are strangers.
    let shared = |p: &str| p.split_once('.').is_some_and(|(a, b)| b.len() == 2 && matches!(a, "co" | "com" | "net" | "org" | "gov" | "ac" | "edu"));
    h.split_once('.').map(|x| x.1).filter(|p| p.contains('.') && !shared(p))
}

pub fn percent_decode(s: &str) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while let Some(c) = b.get(i) {
        let hex = s.get(i + 1..i + 3).filter(|_| *c == b'%').and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(*c));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Cloudflare hides addresses by XOR with the first byte.
fn cloudflare_email(hex: &str) -> Option<String> {
    let b: Vec<u8> = (0..hex.len().min(400) / 2).map(|i| hex.get(i * 2..i * 2 + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect::<Option<_>>()?;
    let (key, rest) = b.split_first()?;
    String::from_utf8(rest.iter().map(|c| c ^ key).collect()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(url: &str, ct: &str, body: &[u8]) -> Found {
        let url = Url::parse(url).unwrap();
        let (text, cs) = html::text(body, ct);
        let scope = Scope::new(&url, false);
        analyse(&Input { url: &url, page: &url, headers: &HeaderMap::new(), scope: &scope, now: 1_800_000_000 }, Body::of(ct, &urls::ext(&url)), &text, cs)
    }

    fn page(url: &str, body: &str) -> Vec<(crate::report::Severity, String, String)> {
        run(url, "text/html", body.as_bytes()).findings.into_iter().map(|f| (f.severity, f.title, f.detail)).collect()
    }
    fn titles(url: &str, body: &str) -> Vec<String> { page(url, body).into_iter().map(|f| f.1).collect() }

    #[test]
    fn password_forms() {
        let pw = "<input type=password name=p>";
        assert_eq!(titles("http://h.test/", &format!("<form method=post action=/in>{pw}</form>")), ["Password form without encryption"]);
        assert_eq!(titles("https://h.test/", &format!("<form method=post action=http://h.test/in>{pw}</form>")), ["Password form without encryption"]);
        assert_eq!(titles("https://h.test/", &format!("<form action=/in>{pw}</form>")), ["Password form uses GET"]);
        let other = |to: &str| page("https://www.h.test/", &format!("<form method=post action={to}>{pw}</form>")).into_iter().map(|f| (f.0, f.1)).collect::<Vec<_>>();
        assert_eq!(other("https://evil.example/x"), [(Medium, "Password form posts to another host".to_string())]);
        assert_eq!(other("https://login.h.test/x"), [(Info, "Password form posts to another host".to_string())]);
        // Handled by a script: worth a note, not an alarm.
        assert_eq!(page("https://h.test/", &format!("<form>{pw}</form>")).iter().map(|f| f.0).collect::<Vec<_>>(), [Info]);
        // The same form inside a comment is not in use.
        assert!(titles("http://h.test/", &format!("<!-- <form action=/in>{pw}</form> -->")).is_empty());
    }

    #[test]
    fn quiet_on_a_well_built_page() {
        let f = run("https://shop.test/", "text/html", br#"<!doctype html><html><head><link rel=stylesheet href=/a.css><script src=/a.js></script>
            <script src=https://cdn.test/x.js integrity="sha384-abc" crossorigin=anonymous></script></head><body><!-- Password field --><!-- login form: see design --><!-- TODO: nicer colours -->
            <form method=post action=/login><input name=user><input type=password name=pw><input type=hidden name=csrf value="q7Zk2Xw9Lm4Tb8Vc3Rn6Yp1Hs5Jd0Gf7"></form>
            <svg><path d="M 10.12.5.7 l 10.1.2.3 z"/></svg><p>Version 10.2.3.4 is out, networks 10.0.0.0/8 and 192.168.0.0/16. Password: required. Mail logo@2x.png you@example.com</p>
            <script>const api="http://localhost";const v="10.15.7";fetch("/api/x",{headers:{"X-CSRF-Token":"q7Zk2Xw9Lm4Tb8Vc3Rn6Yp1Hs5Jd0Gf7"}})</script></body></html>"#);
        assert!(f.findings.is_empty(), "{:?}", f.findings);
        assert!(f.secrets.is_empty() && f.emails.is_empty() && f.foreign.is_empty(), "{:?} {:?} {:?}", f.secrets, f.emails, f.foreign);
    }

    #[test]
    fn mixed_content() {
        let f = page("https://h.test/", "<script src=http://h.test/a.js></script><img src=http://i.test/a.png><img src=//i.test/b.png><a href=http://h.test/x>link</a><link rel=stylesheet href=http://h.test/a.css>");
        assert_eq!(f.iter().map(|f| (f.0, f.1.as_str())).collect::<Vec<_>>(), [(Medium, "Active mixed content"), (Low, "Mixed content"), (Medium, "Active mixed content")]);
        assert!(titles("http://h.test/", "<script src=http://h.test/a.js></script>").is_empty());
    }

    #[test]
    fn comments_that_talk() {
        let f = page("https://h.test/", "<!-- test login: admin / Sup3rS3cret! -->");
        assert_eq!(f[0].1, "HTML comment mentions credentials");
        let f = page("https://h.test/", "<!--
note to self
password = Sup3rS3cret! and pin=4411
-->");
        assert!(f[0].0 == Low && f[0].2.starts_with("password = S") && !f[0].2.contains("Sup3r") && !f[0].2.contains("4411"), "{f:?}");
        assert_eq!(titles("https://h.test/", "<!-- FIXME: this form has no CSRF check yet -->"), ["HTML comment has a security to-do"]);
        for no in ["<!-- password is required -->", "<!-- secret santa: page -->", "<!-- login -->", "<!-- todo: move the header -->", "<!-- Hackathon admin -->"] { assert!(titles("https://h.test/", no).is_empty(), "{no}"); }
    }

    #[test]
    fn internal_names() {
        let hosts = |body: &str| page("https://h.test/", body).into_iter().filter(|f| f.1.contains("nternal") || f.1.contains("Develop")).map(|f| f.2).collect::<Vec<_>>();
        assert_eq!(run("https://h.test/", "text/html", b"<p>Ask 172.16.4.5 for help").findings[0].severity, Info);
        assert_eq!(hosts("<script>a='http://10.1.2.3:8080/x';b=\"192.168.7.9\";c='https://jenkins:8443/job';d='http://db.corp.internal/'</script>"), ["10.1.2.3", "192.168.7.9", "db.corp.internal", "jenkins"]);
        assert_eq!(hosts("<script>x='http://localhost:3000/api'</script>"), ["localhost:3000"]);
        assert!(hosts("<a href=http://172.32.0.1/>x</a> <a href=http://h.test:81/>y</a><script>x='http://a/b';y='//10.1.2';z=new URL('http://localhost')</script>").is_empty());
    }

    #[test]
    fn mail_addresses() {
        let f = run("https://www.h.test/", "text/html", b"<a href='mailto:a%40h.test,b@h.test?cc=c@h.test'>x</a><a data-cfemail='422802376c36273136'>x</a>&#99;&#64;h.test");
        assert_eq!(f.emails.into_iter().collect::<Vec<_>>(), ["a@h.test", "b@h.test", "c@h.test", "j@u.test"]);
        let f = run("https://www.h.test/a.js", "text/javascript", b"/* by joe@library.test */ x='ops@h.test'");
        assert_eq!(f.emails.into_iter().collect::<Vec<_>>(), ["ops@h.test"]);
    }

    #[test]
    fn types() {
        assert_eq!(Body::of("application/octet-stream", "map"), Body::Json);
        assert_eq!(Body::of("application/octet-stream", ""), Body::Binary);
        assert_eq!(Body::of("application/vnd.api+json; charset=utf-8", ""), Body::Json);
        assert_eq!(Body::of("", "").sniff("  <!DOCTYPE HTML>"), Body::Html);
        assert_eq!(Body::of("text/plain", "").sniff("[1]"), Body::Json);
        assert_eq!(Body::of("text/javascript", "js").sniff("<html>"), Body::Html);
        for (v, want) in [("0;/a", "/a"), ("5; url='/b c'", "/b c"), ("3;URL=/c", "/c"), (" 0 ; url = \"/d\" ", "/d"), ("0, /e", "/e")] { assert_eq!(refresh(v).as_deref(), Some(want), "{v}"); }
        assert_eq!(refresh("300"), None);
    }

    #[test]
    fn source_maps() {
        let js = "x()\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJzb3VyY2VzIjpbInNyYy9hLnRzIl0sInNvdXJjZXNDb250ZW50IjpbIngiXSwibWFwcGluZ3MiOiIifQ==";
        let f = run("https://h.test/a.js", "text/javascript", js.as_bytes());
        assert!(f.findings[0].title.contains("Source map exposes") && f.findings[0].detail.contains("src/a.ts"), "{:?}", f.findings);
        // Loader code mentions the marker without having a map.
        assert!(run("https://h.test/a.js", "text/javascript", b"t='//# '+'sourceMappingURL='+u;").links.is_empty());
        // Cut off by the size limit.
        let f = run("https://h.test/a.js.map", "application/json", br#"{"version":3,"sources":["src/a.ts","src/b.ts"],"sourcesContent":["abc"#);
        assert!(f.findings[0].detail.contains("src/a.ts, src/b.ts"), "{:?}", f.findings);
    }

    /// Random markup from a hostile server must not crash the analysis.
    #[test]
    fn hostile_input() {
        fastrand::seed(11);
        let bits = ["<a href=", "<base href=", "<form ", "action=", "<input type=password ", "name=x", ">", "<!--", "-->", "password: é", "TODO é auth", "http://10.1.2.3", "http://é", "javascript:", "mailto:%", "%zz", "&#x", "\"", "'", "é", "\u{1f980}",
            "<script>", "</script>", "fetch('", "/a/${", "`", "sourceMappingURL=", "//# ", "data:;base64,=", "data-cfemail=zz", "data-x={\"a\":", "content=0;url=", "<meta http-equiv=refresh ", "srcset=", ",", " ", "{", "}", "\n", "@", ".test", "eyJ.eyJ.x"];
        for ct in ["text/html", "text/javascript", "application/json", "text/css", "application/xml", "text/plain"] {
            for url in ["http://h/", "http://h/robots.txt", "http://h/x.map"] {
                for _ in 0..700 {
                    let s: String = (0..40).map(|_| *fastrand::choice(&bits).unwrap()).collect();
                    run(url, ct, s.as_bytes());
                }
            }
        }
    }

    /// Reads every script below $PINCER_CORPUS. Published libraries contain no real credentials, so any is a false alarm.
    #[test]
    #[ignore = "needs a directory of scripts in PINCER_CORPUS"]
    fn corpus() {
        let mut dirs = vec![std::path::PathBuf::from(std::env::var("PINCER_CORPUS").unwrap())];
        let (mut files, mut bytes) = (0, 0);
        let t = std::time::Instant::now();
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let (p, ty) = (e.path(), e.file_type().unwrap());
                if ty.is_dir() { dirs.push(p); continue; }
                let ct = match p.extension().and_then(|x| x.to_str()) { Some("js" | "mjs") => "text/javascript", Some("html" | "htm") => "text/html", _ => continue };
                let Ok(b) = std::fs::read(&p) else { continue };
                if !ty.is_file() || b.len() > 6 << 20 { continue; }
                (files, bytes) = (files + 1, bytes + b.len());
                let f = run("http://target.test/dir/x", ct, &b);
                for s in f.secrets { println!("SECRET {:?} {} | {} | {}", s.severity, s.title, s.detail, p.display()); }
                for x in f.findings { println!("FINDING {:?} {} | {} | {}", x.severity, x.title, x.detail, p.display()); }
                for m in f.emails { println!("EMAIL {m} | {}", p.display()); }
                for l in f.links.iter().filter(|_| ct == "text/javascript") { println!("LINK {:?} {:?} {} {} | {}", l.trust, l.kind, l.method, l.url, p.display()); }
            }
        }
        println!("{files} files, {bytes} bytes in {:?}", t.elapsed());
    }
}

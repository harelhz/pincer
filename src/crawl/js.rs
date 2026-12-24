//! Finds endpoints in JavaScript and JSON. A regex over the source, as
//! LinkFinder uses, cannot see which method a call uses or put
//! `API + "/users"` together, so this works on tokens instead.
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// How far a link can be believed, lowest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trust {
    /// Follows a base we could not resolve, so the URL may be incomplete.
    Partial,
    /// A string that looks like a path.
    Guess,
    /// Used as a URL: markup, a header, a request call.
    Sure,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ref {
    pub url: String,
    /// "api", "page" or "script" when the code tells.
    pub kind: Option<&'static str>,
    pub method: Option<String>,
    pub params: Vec<String>,
    pub trust: Trust,
    /// The code uses it as a URL, which is worth knowing even if the base is unknown.
    pub used: bool,
    /// Module imports resolve against the script, everything else against the page.
    pub module: bool,
}

#[derive(Default, Debug)]
pub struct Script { pub refs: Vec<Ref>, /** String literals that contain markup. */ pub html: Vec<String> }

#[derive(Clone, Debug, PartialEq)]
enum Tok<'a> { Id(&'a str), Str(Cow<'a, str>), P(u8), Num, Re }
use Tok::{Id, P, Str};

/// Template literals become concatenations between these two brackets.
const OPEN: u8 = 1;
const CLOSE: u8 = 2;
/// Stand-ins for `location.host` and `location.hostname`, filled in by the caller.
pub const OWN_HOST: &str = "own-host.invalid";
pub const OWN_NAME: &str = "own-name.invalid";
const MAX_TOKENS: usize = 2_000_000;
const MAX_REFS: usize = 5_000;
const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

fn method_name(s: &str) -> Option<String> { let s = s.to_ascii_uppercase(); METHODS.contains(&s.as_str()).then_some(s) }

/// Split source into tokens. Also returns the comments.
fn lex(s: &str) -> (Vec<Tok<'_>>, Vec<&str>) {
    let b = s.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let cut = |a: usize, z: usize| s.get(a..z.min(s.len())).unwrap_or("");
    let is_id = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80;
    let (mut t, mut comments) = (Vec::new(), Vec::new());
    // Brace depth at which each open `${` ends.
    let mut templates: Vec<usize> = Vec::new();
    let mut depth = 0usize;
    // An unterminated literal is not tried again before this index, which keeps the lexer linear.
    let (mut no_str, mut no_re) = ([0usize; 2], 0usize);
    let mut i = 0;
    let mut in_template = false;
    while i < b.len() && t.len() < MAX_TOKENS {
        if in_template {
            let from = i;
            loop {
                match at(i) {
                    b'\\' => i += 2,
                    b'`' => break,
                    b'$' if at(i + 1) == b'{' => break,
                    _ if i >= b.len() => break,
                    _ => i += 1,
                }
            }
            t.push(Str(unescape(cut(from, i))));
            in_template = false;
            if at(i) == b'$' {
                t.extend([P(b'+'), P(OPEN)]);
                templates.push(depth);
                i += 2;
            } else {
                t.push(P(CLOSE));
                i += 1;
            }
            continue;
        }
        let c = at(i);
        match c {
            _ if c.is_ascii_whitespace() => i += 1,
            b'/' if at(i + 1) == b'/' => {
                let e = b[i..].iter().position(|c| *c == b'\n').map_or(b.len(), |p| p + i);
                comments.push(cut(i + 2, e));
                i = e;
            }
            b'/' if at(i + 1) == b'*' => {
                let e = s.get(i + 2..).and_then(|r| r.find("*/")).map_or(b.len(), |p| p + i + 2);
                comments.push(cut(i + 2, e));
                i = e + 2;
            }
            b'"' | b'\'' => {
                let slot = usize::from(c == b'"');
                let mut e = i + 1;
                if i >= no_str[slot] {
                    while e < b.len() && at(e) != c && at(e) != b'\n' { e += if at(e) == b'\\' { 2 } else { 1 }; }
                    if at(e) != c { no_str[slot] = e; }
                }
                if i < no_str[slot] { i += 1; continue; }
                t.push(Str(unescape(cut(i + 1, e))));
                i = e + 1;
            }
            b'`' => { t.push(P(OPEN)); in_template = true; i += 1; }
            b'/' if i >= no_re && regex_may_start(t.last()) => {
                let (mut e, mut class) = (i + 1, false);
                while e < b.len() && at(e) != b'\n' && (class || at(e) != b'/') {
                    match at(e) { b'\\' => e += 1, b'[' => class = true, b']' => class = false, _ => {} }
                    e += 1;
                }
                if at(e) == b'/' && e < b.len() {
                    i = e + 1;
                    while at(i).is_ascii_alphabetic() { i += 1; }
                    t.push(Tok::Re);
                } else { no_re = e; }
            }
            b'0'..=b'9' => { while is_id(at(i)) || at(i) == b'.' { i += 1; } t.push(Tok::Num); }
            _ if is_id(c) => { let from = i; while is_id(at(i)) { i += 1; } t.push(Id(cut(from, i))); }
            b'{' => { depth += 1; t.push(P(c)); i += 1; }
            b'}' if templates.last() == Some(&depth) => {
                templates.pop();
                t.extend([P(CLOSE), P(b'+')]);
                in_template = true;
                i += 1;
            }
            _ => { if c == b'}' { depth = depth.saturating_sub(1); } t.push(P(c)); i += 1; }
        }
    }
    (t, comments)
}

/// A slash after a value divides; anywhere else it starts a regular expression.
fn regex_may_start(prev: Option<&Tok>) -> bool {
    match prev {
        None => true,
        Some(P(c)) => b"(,=:[!&|?{;+-*%~^>".contains(c) || *c == OPEN,
        Some(Id(w)) => matches!(*w, "return" | "typeof" | "case" | "in" | "of" | "delete" | "void" | "throw" | "new" | "else" | "do" | "yield" | "await"),
        _ => false,
    }
}

fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('\\') { return Cow::Borrowed(s); }
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' { out.push(c); continue; }
        let hex = |r: &str, a: usize, z: usize| r.get(a..z).and_then(|h| u32::from_str_radix(h, 16).ok()).and_then(char::from_u32);
        let rest = it.as_str();
        let (c, skip) = match rest.chars().next() {
            None => break,
            Some('x') if hex(rest, 1, 3).is_some() => (hex(rest, 1, 3), 3),
            Some('u') if rest.starts_with("u{") => match rest.find('}') { Some(e) if e < 10 => (hex(rest, 2, e), e + 1), _ => (None, 1) },
            Some('u') if hex(rest, 1, 5).is_some() => (hex(rest, 1, 5), 5),
            Some('n' | 'r') => (Some('\n'), 1),
            Some('t') => (Some('\t'), 1),
            Some('b' | 'f' | 'v' | '0') => (Some(' '), 1),
            Some('\n') => (None, 1),
            Some(c) => (Some(c), c.len_utf8()),
        };
        out.extend(c);
        it = rest.get(skip..).unwrap_or("").chars();
    }
    Cow::Owned(out)
}

/// A string concatenation, cut at the first part that is not known.
#[derive(Default, Debug)]
struct Chain { text: String, /** Unknown parts follow the text. */ dynamic: bool, /** An unknown part comes first. */ lead: bool, end: usize, done: bool }
impl Chain {
    fn known(&mut self, s: &str) {
        if self.done || s.is_empty() { return; }
        if self.lead && self.text.is_empty() && !s.contains('/') { self.done = true; return; }
        self.text.push_str(s);
    }
    fn unknown(&mut self) {
        if self.text.is_empty() { self.lead = true; } else { self.dynamic = true; self.done = true; }
    }
    fn add(&mut self, c: &Chain) {
        if c.lead { self.unknown(); }
        self.known(&c.text);
        if c.dynamic || (c.lead && c.text.is_empty()) { self.unknown(); }
    }
}

#[derive(Default)]
struct Context { kind: Option<&'static str>, method: Option<String>, params: Vec<String>, sure: bool, module: bool, /** Accept paths without a leading slash. */ relative: bool, /** Called on a client that may have a base URL. */ client: bool, /** Argument of `new WebSocket`. */ socket: bool, /** A selector may follow the URL. */ part: bool }

struct Js<'a> { t: Vec<Tok<'a>>, used: RefCell<Vec<bool>>, vars: HashMap<String, Option<String>>, json: bool }

impl Js<'_> {
    fn is(&self, i: usize, p: u8) -> bool { self.t.get(i) == Some(&P(p)) }
    fn id(&self, i: usize) -> Option<&str> { match self.t.get(i) { Some(Id(s)) => Some(s), _ => None } }
    fn str(&self, i: usize) -> Option<&str> { match self.t.get(i) { Some(Str(s)) => Some(s), _ => None } }

    /// Index after the bracket that closes the one at `i`, unless that is too far away to matter.
    fn skip(&self, i: usize) -> Option<usize> {
        let mut depth = 0i32;
        for (j, t) in self.t.iter().enumerate().skip(i).take(400) {
            match t { P(b'(' | b'[' | b'{' | OPEN) => depth += 1, P(b')' | b']' | b'}' | CLOSE) => depth -= 1, _ => {} }
            if depth <= 0 { return Some(j + 1); }
        }
        None
    }
    /// Index of the bracket that opens the one closed at `i`.
    fn back(&self, i: usize) -> usize {
        let mut depth = 0i32;
        for j in (i.saturating_sub(400)..=i).rev() {
            match self.t.get(j) { Some(P(b')' | b']' | b'}' | CLOSE)) => depth += 1, Some(P(b'(' | b'[' | b'{' | OPEN)) => depth -= 1, _ => {} }
            if depth <= 0 { return j; }
        }
        i
    }

    /// Evaluate `"a" + b + "c"` starting at `i`.
    fn chain(&self, mut i: usize, nested: u8) -> Chain {
        let mut c = Chain::default();
        // The cap only matters for hostile input.
        for _ in 0..200 {
            match self.t.get(i) {
                Some(Str(s)) => {
                    c.known(s);
                    if let Some(u) = self.used.borrow_mut().get_mut(i) { *u = true; }
                    i += 1;
                    // Compiled template literals: "/a/".concat(id, "/b")
                    while nested < 8 && self.is(i, b'.') && self.id(i + 1) == Some("concat") && self.is(i + 2, b'(') {
                        i += 2;
                        for _ in 0..20 {
                            let a = self.chain(i + 1, nested + 1);
                            i = a.end;
                            c.add(&a);
                            if !self.is(i, b',') { break; }
                        }
                        i += 1;
                    }
                }
                Some(P(open @ (b'(' | OPEN))) => {
                    let close = if *open == OPEN { CLOSE } else { b')' };
                    let a = if nested < 8 { self.chain(i + 1, nested + 1) } else { Chain::default() };
                    if a.end > i && self.is(a.end, close) {
                        c.add(&a);
                        i = a.end + 1;
                    } else {
                        c.unknown();
                        let Some(j) = self.skip(i) else { break };
                        i = j;
                    }
                }
                Some(Id(name)) => {
                    let mut last = Some(*name);
                    let own = self.location(i);
                    i += 1;
                    loop {
                        if self.is(i, b'.') && let Some(n) = self.id(i + 1) { last = last.and(Some(n)); i += 2; }
                        else if self.is(i, b'?') && self.is(i + 1, b'.') { i += 1; }
                        else if let Some(j) = (self.is(i, b'(') || self.is(i, b'[')).then(|| self.skip(i)).flatten() { last = None; i = j; }
                        else { break; }
                    }
                    match own.filter(|_| last.is_some()).or_else(|| last.and_then(|n| self.var(n))) { Some(v) => c.known(v), None => c.unknown() }
                }
                Some(Tok::Num) => { c.unknown(); i += 1; }
                _ => { c.unknown(); break; }
            }
            if !self.is(i, b'+') { break; }
            i += 1;
        }
        c.end = i;
        c
    }

    /// Value of `location.host` and its relatives in the member expression at `i`.
    fn location(&self, i: usize) -> Option<&str> {
        let mut j = i;
        while self.id(j) != Some("location") { if !self.is(j + 1, b'.') || j > i + 4 { return None; } j += 2; }
        if !self.is(j + 1, b'.') { return None; }
        match self.id(j + 2)? { "origin" | "protocol" => Some(""), "host" => Some(OWN_HOST), "hostname" => Some(OWN_NAME), _ => None }
    }

    fn var(&self, name: &str) -> Option<&str> { self.vars.get(name)?.as_deref() }

    /// Remember names that hold one constant URL prefix. A name with two different values is ambiguous.
    fn collect_vars(&mut self) {
        let is_base = |s: &str| (s.starts_with('/') || s.starts_with("http://") || s.starts_with("https://")) && s.len() < 200 && !s.contains([' ', '<', '\n', '*']);
        for i in 0..self.t.len() {
            let name = match &self.t[i] { Id(n) => *n, Str(n) => n, _ => continue };
            if name.len() < 2 || name.len() > 60 { continue; }
            let assign = self.is(i + 1, b'=') && !self.is(i + 2, b'=') && !self.is(i + 2, b'>') && self.id(i).is_some();
            let key = self.is(i + 1, b':') && self.str(i + 2).is_some();
            if !assign && !key { continue; }
            let c = self.chain(i + 2, 0);
            let mut value = (!c.lead && !c.dynamic && is_base(&c.text)).then_some(c.text);
            if assign && value.is_none() {
                // const API = process.env.API || "/api"
                value = (i + 2..i + 14).take_while(|j| !self.is(*j, b';') && !self.is(*j, b',') && !self.is(*j, b'('))
                    .find(|j| (self.is(*j, b'|') && self.is(j + 1, b'|')) || (self.is(*j, b'?') && self.is(j + 1, b'?')))
                    .and_then(|j| self.str(j + 2)).filter(|s| is_base(s)).map(String::from);
            }
            if key && value.is_none() { continue; }
            let name = name.to_string();
            self.vars.entry(name).and_modify(|v| if *v != value { *v = None }).or_insert(value);
        }
        self.used.borrow_mut().fill(false);
    }

    /// Object and function name of the call whose `(` is at `i`.
    fn callee(&self, i: usize) -> Option<(Option<&str>, &str)> {
        // Bundlers write (0, m.fetch)("/x").
        let n = i.checked_sub(1).map(|n| if self.is(n, b')') { n.saturating_sub(1) } else { n })?;
        let name = self.id(n)?;
        let obj = n.checked_sub(1).filter(|d| self.is(*d, b'.')).map(|d| d.checked_sub(1).and_then(|o| self.id(o)).unwrap_or(""));
        Some((obj, name))
    }

    /// Top-level keys of the object literal at `i` with the index of each value.
    fn keys(&self, i: usize) -> Vec<(&str, usize)> {
        let mut out = Vec::new();
        let mut j = i + 1;
        while j < i + 800 && out.len() < 60 {
            let name = self.id(j).or_else(|| self.str(j));
            if let Some(name) = name {
                if self.is(j + 1, b':') { out.push((name, j + 2)); j += 2; }
                else if self.is(j + 1, b',') || self.is(j + 1, b'}') { out.push((name, j)); }
            }
            // On to the next comma at this level.
            loop {
                match self.t.get(j) {
                    None | Some(P(b'}' | b')' | b']' | b';')) => return out,
                    _ if j > i + 800 => return out,
                    Some(P(b',')) => { j += 1; break; }
                    Some(P(b'(' | b'[' | b'{' | OPEN)) => match self.skip(j) { Some(n) => j = n, None => return out },
                    _ => j += 1,
                }
            }
        }
        out
    }

    /// Field names in a request body: an object, JSON.stringify({...}), new URLSearchParams("a=1") and the like.
    fn names(&self, i: usize) -> Vec<String> {
        for j in i..i + 6 {
            match self.t.get(j) {
                Some(P(b'{')) => return self.keys(j).iter().map(|k| k.0.to_string()).filter(|k| k.len() < 60).collect(),
                Some(Str(s)) if s.contains('=') && !s.contains([' ', '<']) => {
                    return s.trim_start_matches('?').split('&').filter_map(|p| p.split('=').next()).filter(|p| !p.is_empty() && p.len() < 60).map(String::from).collect();
                }
                Some(Id(_) | P(b'.' | b'(')) => {}
                _ => break,
            }
        }
        vec![]
    }

    /// Method and field names from an options object.
    fn options(&self, i: usize) -> (Option<String>, Vec<String>) {
        let keys = self.keys(i);
        let method = keys.iter().filter(|k| matches!(k.0, "method" | "type" | "verb" | "httpMethod")).find_map(|k| {
            (k.1..k.1 + 8).take_while(|j| !self.is(*j, b',') && !self.is(*j, b'}')).find_map(|j| self.str(j).and_then(method_name))
        });
        let params = keys.iter().filter(|k| matches!(k.0, "data" | "params" | "body" | "json" | "form" | "query" | "searchParams" | "payload" | "variables"))
            .flat_map(|k| self.names(k.1)).collect();
        (method, params)
    }

    /// What the code does with the expression between `s` and `e`.
    fn context(&self, s: usize, e: usize) -> Context {
        let mut x = Context::default();
        let before = |k: usize| s.checked_sub(k);
        let Some(p) = before(1) else { return x };
        let second = (self.is(e, b',') && self.is(e + 1, b'{')).then_some(e + 1);
        match self.t.get(p) {
            Some(P(b'(')) => {
                let Some((obj, name)) = self.callee(p) else { return x };
                match name {
                    "fetch" | "$fetch" | "ofetch" | "useFetch" | "apiFetch" | "axios" | "request" | "ajax" | "got" | "ky" | "Request" => {
                        x = Context { kind: Some("api"), sure: true, relative: name != "request", client: name == "axios", ..x };
                        if let Some(o) = second { (x.method, x.params) = self.options(o); }
                    }
                    "get" | "post" | "put" | "patch" | "delete" | "del" | "head" | "options" | "getJSON" if obj.is_some() => {
                        let obj = obj.unwrap_or("");
                        let known = matches!(obj, "axios" | "$" | "jQuery" | "$http" | "http" | "api" | "client" | "superagent" | "ky" | "got" | "instance" | "request");
                        x = Context { kind: Some("api"), sure: known, relative: known, client: !matches!(obj, "$" | "jQuery"), ..x };
                        x.method = Some(match name { "getJSON" => "GET".into(), "del" => "DELETE".into(), n => n.to_ascii_uppercase() });
                        if let Some(o) = second {
                            // axios takes a config object with GET, everything else takes the fields.
                            let config = self.keys(o).iter().any(|k| matches!(k.0, "params" | "headers" | "data" | "body" | "json" | "responseType" | "timeout" | "withCredentials"));
                            x.params = if config { self.options(o).1 } else { self.names(o) };
                        }
                    }
                    "sendBeacon" => x = Context { kind: Some("api"), method: Some("POST".into()), sure: true, relative: true, ..x },
                    "WebSocket" => x = Context { kind: Some("api"), socket: true, ..x },
                    "EventSource" => x = Context { kind: Some("api"), sure: true, relative: true, ..x },
                    "import" | "importScripts" => x = Context { kind: Some("script"), sure: true, relative: true, module: true, ..x },
                    "Worker" | "SharedWorker" | "getScript" => x = Context { kind: Some("script"), sure: true, relative: true, ..x },
                    "register" if obj == Some("serviceWorker") => x = Context { kind: Some("script"), sure: true, relative: true, ..x },
                    "open" | "navigate" | "navigateTo" | "navigateByUrl" | "redirect" | "redirectTo" => x = Context { kind: Some("page"), sure: true, ..x },
                    "load" => x = Context { kind: Some("page"), sure: obj.is_some(), part: true, ..x },
                    "assign" | "replace" | "push" if matches!(obj, Some("location" | "router" | "$router" | "history" | "navigation" | "navigate")) =>
                        x = Context { kind: Some("page"), sure: true, relative: obj == Some("location"), ..x },
                    _ => {}
                }
            }
            // xhr.open("POST", "/x") and helpers of the same form
            Some(P(b',')) if before(3).is_some_and(|q| self.is(q, b'(')) => {
                let name = before(3).and_then(|q| self.callee(q)).map(|c| c.1);
                let method = before(2).and_then(|m| self.str(m)).filter(|m| METHODS.contains(m)).map(String::from);
                // window.open(url, "_blank") has the same shape, so a bare word needs a visible method.
                if method.is_some() || name == Some("open") { x = Context { kind: Some("api"), relative: method.is_some(), method, sure: true, ..x }; }
            }
            Some(P(b':')) => {
                let Some(k) = before(2) else { return x };
                let key = self.id(k).or_else(|| self.str(k)).unwrap_or("").to_ascii_lowercase();
                match key.as_str() {
                    "url" | "uri" | "endpoint" if !self.json => {
                        // The object this key belongs to starts before it.
                        let mut o = k;
                        for _ in 0..200 {
                            let Some(j) = o.checked_sub(1) else { break };
                            o = j;
                            if self.is(o, b'{') { break; }
                            if matches!(self.t.get(o), Some(P(b')' | b']' | b'}' | CLOSE))) { o = self.back(o); }
                        }
                        if !self.is(o, b'{') { return x; }
                        (x.method, x.params) = self.options(o);
                        let call = o.checked_sub(1).filter(|c| self.is(*c, b'(')).and_then(|c| self.callee(c)).map_or("", |c| c.1);
                        // request.post({url: "/x"}) names the method in the call.
                        if x.method.is_none() && matches!(call, "get" | "post" | "put" | "patch" | "delete") { x.method = method_name(call); }
                        x.sure = x.method.is_some() || matches!(call, "ajax" | "axios" | "request" | "fetch");
                        x.relative = x.sure;
                        if x.sure { x.kind = Some("api"); }
                    }
                    "url" | "uri" | "href" | "next" | "prev" | "previous" | "first" | "last" | "self" | "link" if self.json => x.relative = true,
                    "path" | "to" | "href" | "redirect" | "redirectto" | "pathname" | "route" if !self.json => x = Context { kind: Some("page"), sure: true, ..x },
                    _ => {}
                }
            }
            Some(P(b'=')) if !before(2).is_some_and(|q| matches!(self.t.get(q), Some(P(b'=' | b'!' | b'<' | b'>')))) => {
                if before(2).and_then(|q| self.id(q)).is_some_and(|n| matches!(n, "href" | "location")) { x = Context { kind: Some("page"), sure: true, relative: true, ..x }; }
            }
            Some(Id("from" | "import")) => x = Context { kind: Some("script"), sure: true, module: true, ..x },
            _ => {}
        }
        x
    }

    fn endpoint(&self, i: usize) -> Option<Ref> {
        let c = self.chain(i, 0);
        let (mut s, mut e) = (i, c.end);
        let (mut text, mut lead) = (c.text, c.lead);
        // Look left for what comes before the first literal: `API + "/x"` or an enclosing template.
        for _ in 0..20 {
            let Some(p) = s.checked_sub(1) else { break };
            if self.is(p, OPEN) && self.is(e, CLOSE) { s = p; e += 1; continue; }
            if !self.is(p, b'+') || p == 0 { break; }
            let mut j = p - 1;
            // "<a href=" + base + "/x": the markup ends where the address begins.
            if self.str(j).is_some_and(|t| t.ends_with(['=', '"', '\''])) { text.truncate(text.find(['"', '\'', '>', ' ']).unwrap_or(text.len())); break; }
            let name = if self.is(j, CLOSE) || self.is(j, b')') || self.is(j, b']') { j = self.back(j); None } else { self.id(j) };
            while j >= 2 && (self.is(j - 1, b'.') && self.id(j - 2).is_some()) { j -= 2; }
            if self.is(j, b'(') && j > 0 && self.id(j - 1).is_some() { j -= 1; }
            match name.and_then(|n| self.location(j).or_else(|| self.var(n))) {
                Some(v) if !lead => text = format!("{v}{text}"),
                _ => lead = true,
            }
            s = j;
        }
        // "//" + location.host is complete, whatever decides about the scheme.
        if text.starts_with("//own-") { lead = false; }
        let mut x = self.context(s, e);
        if x.socket {
            if text.starts_with("//") { text.insert_str(0, "ws:"); }
            x.sure = true;
        }
        // Object keys such as "./locale/de.js" are module names in a bundle.
        let is_key = self.is(e, b':') && s.checked_sub(1).is_some_and(|p| self.is(p, b'{') || self.is(p, b','));
        if is_key && (self.json || !text.starts_with('/')) { return None; }
        // $("#c").load("/part.html #menu") fetches the first word and picks the second from it.
        if x.part { text.truncate(text.find(' ').unwrap_or(text.len())); }
        let mut url = plausible(&text, &x)?;
        if x.client && !lead && !url.contains("://") && let Some(base) = self.var("baseURL") && !url.starts_with(base) {
            url = format!("{}/{}", base.trim_end_matches('/'), url.trim_start_matches('/'));
        }
        let trust = if lead { Trust::Partial } else if x.sure { Trust::Sure } else { Trust::Guess };
        Some(Ref { url, kind: x.kind, method: x.method, params: x.params, trust, used: x.sure, module: x.module })
    }
}

/// Files that a server generates or that carry data. Script and style names are left out,
/// because bundles are full of module names that end in .js and .css.
fn is_document(path: &str) -> bool {
    let name = path.split(['?', '#']).next().unwrap_or("");
    let last = name.rsplit('/').next().unwrap_or("");
    let Some((stem, ext)) = last.rsplit_once('.') else { return false };
    let known = matches!(ext, "php" | "php3" | "php5" | "phtml" | "asp" | "aspx" | "ashx" | "asmx" | "jsp" | "jspx" | "jsf" | "cgi" | "pl" | "cfm" | "html" | "htm" | "json" | "xml" | "txt");
    !stem.is_empty() && stem.len() < 80 && (known || (name.contains('/') && matches!(ext, "do" | "action")))
}

/// Decide whether a string is a URL or path, and cut off route parameters such as `/users/:id`.
fn plausible(text: &str, x: &Context) -> Option<String> {
    let mut t = text.trim();
    if t.len() < 2 || t.len() > 1500 { return None; }
    if t.starts_with('/') || t.contains("://") {
        let from = t.find("://").map_or(0, |p| p + 3);
        let cut = ["/:", "/{", "/<", "/[", "/*", "/("].iter().filter_map(|p| t.get(from..)?.find(p)).min();
        if let Some(c) = cut { t = t.get(..=from + c)?; }
    }
    let bad = |c: char| c.is_whitespace() || c.is_control() || "<>\"'`\\^{}|*()$".contains(c);
    if t.contains(bad) { return None; }
    let alnum = t.chars().filter(|c| c.is_alphanumeric()).count();
    let first = |s: &str| s.chars().next().is_some_and(|c| c.is_alphanumeric() || "_~.%-@".contains(c));
    let ok = if let Some((scheme, rest)) = t.split_once("://") {
        matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https" | "ws" | "wss") && first(rest)
    } else if let Some(rest) = t.strip_prefix("//") {
        let host = rest.split(['/', '?', '#', ':']).next().unwrap_or("");
        host.rsplit_once('.').is_some_and(|(h, tld)| !h.is_empty() && tld.len() > 1 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
    } else if let Some(rest) = t.strip_prefix('/') {
        first(rest) && (x.sure || alnum > 1)
    } else if t.starts_with("./") || t.starts_with("../") {
        x.module || (x.relative && alnum > 0) || is_document(t)
    } else if t.starts_with('?') {
        x.relative && t.contains('=')
    } else {
        let plain = first(t) && t.chars().all(|c| c.is_ascii_alphanumeric() || "-._~/?=&%+,;@[]:!#".contains(c)) && !t.starts_with('.') && !t.contains(":/");
        let api = matches!(t.split('/').next().unwrap_or(""), "api" | "rest" | "ajax" | "graphql" | "wp-json" | "v1" | "v2" | "v3") && t.contains('/');
        let mime = ["text/", "image/", "application/", "audio/", "video/", "font/", "multipart/"].iter().any(|m| t.starts_with(m));
        plain && !x.module && !mime && (is_document(t) || api || (x.relative && !t.contains(':') && alnum > 1 && method_name(t).is_none()))
    };
    ok.then(|| t.to_string())
}

/// Whether an attribute or a word in a comment can be a path. `relative` accepts it without a leading slash.
pub fn is_path(text: &str, relative: bool) -> bool { plausible(text, &Context { relative, ..Default::default() }).is_some_and(|p| p == text.trim()) }

/// Endpoints and embedded markup in a script or a JSON document.
pub fn scan(src: &str, json: bool) -> Script { scan_level(src, json, true) }

fn scan_level(src: &str, json: bool, comments: bool) -> Script {
    let (t, notes) = lex(src);
    let mut js = Js { used: RefCell::new(vec![false; t.len()]), t, vars: HashMap::new(), json };
    if !json { js.collect_vars(); }
    let mut out = Script::default();
    let mut seen: HashSet<Ref> = HashSet::new();
    for i in 0..js.t.len() {
        if out.refs.len() >= MAX_REFS { break; }
        let Some(s) = js.str(i) else { continue };
        if js.used.borrow().get(i) == Some(&true) { continue; }
        if s.contains('<') {
            // Markup is never a URL itself, and the strings added to it are looked at one by one.
            if ["href=", "src=", "action="].iter().any(|a| s.contains(a)) && out.html.len() < 500 { out.html.push(s.to_string()); }
            continue;
        }
        if let Some(r) = js.endpoint(i) && seen.insert(r.clone()) { out.refs.push(r); }
    }
    // Commented-out code often names endpoints that still work.
    if comments && !json {
        for c in notes.iter().filter(|c| c.len() < 5000 && c.contains('/') && c.contains(['"', '\'', '`'])).take(2000) {
            for mut r in scan_level(c, false, false).refs {
                r.trust = r.trust.min(Trust::Guess);
                if out.refs.len() < MAX_REFS && seen.insert(r.clone()) { out.refs.push(r); }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "METHOD url [params] trust" for each reference
    fn list(s: &str) -> Vec<String> {
        scan(s, false).refs.iter().map(|r| {
            let t = match r.trust { Trust::Sure => "", Trust::Guess => " ?", Trust::Partial => " ??" };
            let p = if r.params.is_empty() { String::new() } else { format!(" {}", r.params.join(",")) };
            format!("{}{}{p}{t}", r.method.as_ref().map(|m| format!("{m} ")).unwrap_or_default(), r.url)
        }).collect()
    }

    #[test]
    fn request_calls() {
        assert_eq!(list("fetch('/api/a')"), ["/api/a"]);
        assert_eq!(list("fetch('/api/a',{headers:{a:1},method:'post',body:JSON.stringify({user:u,pass})})"), ["POST /api/a user,pass"]);
        assert_eq!(list("fetch(`/api/u`,{method:x?'PUT':'POST'})"), ["PUT /api/u"]);
        assert_eq!(list("axios.post('/login',{user:a,pw:b}).then(r=>r)"), ["POST /login user,pw"]);
        assert_eq!(list("axios.get('/s',{params:{q:1,page:2}})"), ["GET /s q,page"]);
        assert_eq!(list("axios({method:'delete',url:'/api/x'})"), ["DELETE /api/x"]);
        assert_eq!(list("$.ajax({type:'POST',data:{a:1,b:[2,3]},url:'save.php'})"), ["POST save.php a,b"]);
        assert_eq!(list("$.post('add.php','a=1&b='+c)"), ["POST add.php"]);
        assert_eq!(list("var x=new XMLHttpRequest;x.open('PUT','/api/f/'+id,true)"), ["PUT /api/f/"]);
        assert_eq!(list("(0,n.fetch)('/api/z');navigator.sendBeacon('/beacon',d)"), ["/api/z", "POST /beacon"]);
        assert_eq!(list("new WebSocket('wss://h/ws');new EventSource('/events')"), ["wss://h/ws", "/events"]);
        assert_eq!(list("new WebSocket('wss://'+location.host+'/live');new WebSocket((location.protocol==='https:'?'wss:':'ws:')+'//'+window.location.host+'/w')"), ["wss://own-host.invalid/live", "ws://own-host.invalid/w"]);
        assert_eq!(list("fetch(location.origin+'/o');fetch(location.protocol+'//'+location.hostname+':81/p');fetch(`${window.location.origin}/q`)"), ["/o", "//own-name.invalid:81/p", "/q"]);
        assert_eq!(list("fetch('/t',{method:'POST',body:new URLSearchParams({a:1,b:2})})"), ["POST /t a,b"]);
    }

    #[test]
    fn put_together() {
        assert_eq!(list("fetch(`/api/users/${id}/posts`)"), ["/api/users/"]);
        assert_eq!(list("const API='/api/v1';fetch(API+'/users/'+id);fetch(`${API}/x`)"), ["/api/v1 ?", "/api/v1/users/", "/api/v1/x"]);
        assert_eq!(list("fetch(cfg.host+'/api/q');fetch(`${h}/api/r?x=${y}`)"), ["/api/q ??", "/api/r?x= ??"]);
        assert_eq!(list("fetch('/api/o/'.concat(id,'/items'))"), ["/api/o/"]);
        assert_eq!(list("var e={BASE:'/svc'};fetch(''.concat(e.BASE,'/a/').concat(i))"), ["/svc ?", "/svc/a/"]);
        assert_eq!(list("const api=axios.create({baseURL:'/api/v2'});api.get('/me');api.post('items',{n:1})"), ["/api/v2 ?", "GET /api/v2/me", "POST /api/v2/items n"]);
        assert_eq!(list("const HOST=process.env.HOST||'/dflt';fetch(HOST+'/k')"), ["/dflt ?", "/dflt/k"]);
        // Two values for one name: not resolved.
        assert_eq!(list("ab='/a1';ab='/b1';fetch(ab+'/k')"), ["/a1 ?", "/b1 ?", "/k ??"]);
    }

    #[test]
    fn helpers_and_markup() {
        assert_eq!(list("$('#c').load('/part.html #menu');request.post({url:'/req',form:{a:1}})"), ["/part.html", "POST /req a"]);
        assert_eq!(list("t+='<td><a href='+root+'/info?id='+d[0]+'>'+d[1]+'</a>'"), ["/info?id= ??"]);
        assert_eq!(list("const root='/app';t='<a href=\"'+root+'/info\">'"), ["/app ?", "/app/info ?"]);
        assert_eq!(list("const root='/app';t='<a href='+root+'/info'+'>x</a>'"), ["/app ?", "/app/info ?"]);
        assert!(scan("fetch(h+'/api/x');y=h+'/z/z'", false).refs.iter().map(|r| r.used).eq([true, false]));
    }

    #[test]
    fn navigation_and_modules() {
        assert!(list("window.open(u,'_blank');fetch('GET');client.request('ping')").is_empty());
        assert_eq!(list("location.href='/next';window.open('/pop');router.push('/r');location='a.html'"), ["/next", "/pop", "/r", "a.html"]);
        assert_eq!(list("routes=[{path:'/admin/:id',component:A},{path:'/'}]"), ["/admin/"]);
        let r = scan("import a from './m.js';import('./n.js')", false).refs;
        assert!(r.len() == 2 && r.iter().all(|r| r.module && r.kind == Some("script")));
        assert_eq!(scan("x.innerHTML='<a href=\"/in\">x</a>'", false).html, ["<a href=\"/in\">x</a>"]);
    }

    #[test]
    fn plain_strings() {
        assert_eq!(list(r#"a="\/api\/esc";b="\u002funi\x2fhex";c='admin/panel.php?x=1'"#), ["/api/esc ?", "/uni/hex ?", "admin/panel.php?x=1 ?"]);
        for no in ["'text/html'", "'/'", "'//'", "'/>'", "'a/b'", "'MM/DD/YYYY'", "'./locale/de'", "'/^x$/'", "'</div>'", "'/ '", "{'./src/a.html':1}", "'application/json'", "'and/or'", "s.replace('/x y/','')", "'#/a'", "'jquery.js'"] {
            assert!(list(no).is_empty(), "{no}: {:?}", list(no));
        }
        assert_eq!(list("// old: fetch('/api/old')\n/* $.get('/legacy.php') */"), ["/api/old ?", "GET /legacy.php ?"]);
    }

    #[test]
    fn lexer_keeps_its_place() {
        // Quotes inside regular expressions, division, nested templates.
        assert_eq!(list(r#"a=/["'`]/.test(b);c=d/2;e='/found/one';f=(g)/h;i='/found/two'"#), ["/found/one ?", "/found/two ?"]);
        assert_eq!(list("x=`a${b?`${'/in/ner'}`:'}'}d`;y='/after/it'"), ["/in/ner ?", "/after/it ?"]);
        assert_eq!(list("it's broken\nfetch('/ok')"), ["/ok"]);
        assert_eq!(list("return/['\"]/g;fetch('/ok')"), ["/ok"]);
    }

    #[test]
    fn json() {
        let j: Vec<_> = scan(r#"{"/key":1,"next":"/api/u?page=2","href":"u/7","name":"a/b","type":"text/html","u":"http://h/x"}"#, true).refs.into_iter().map(|r| r.url).collect();
        assert_eq!(j, ["/api/u?page=2", "u/7", "http://h/x"]);
    }

    #[test]
    fn hostile_input() {
        let t = std::time::Instant::now();
        for unit in ["'", "\\'", "\"\\", "`", "`${", "/", "/[", "/*", "a=(", "fetch('/a',{", "'/a'+(", "'/a'.concat(", "x+'/a'", "{a:", "url:'/a',", "('/a'+", "a.b"] {
            scan(&unit.repeat(100_000), false);
        }
        assert!(t.elapsed().as_secs() < 60, "{:?}", t.elapsed());
        fastrand::seed(3);
        for _ in 0..5000 {
            let s: String = (0..50).map(|_| fastrand::choice(["'", "\"", "`", "${", "}", "{", "(", ")", "+", "/", "\\", "a", "é", "\n", "'/x'", "fetch", ".concat(", ".", ",", ":", "url", "=", "[", "]", "||", "1"]).unwrap()).collect();
            scan(&s, false);
        }
    }
}

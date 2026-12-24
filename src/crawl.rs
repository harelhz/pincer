//! Web crawler: follows links in markup, scripts, robots.txt and sitemaps, and
//! lists the pages, forms and API calls of a site. It only ever sends GET.
mod gzip;
mod html;
mod js;
mod missing;
mod page;
mod secrets;
mod urls;

use crate::net::{self, ClientOpts};
use crate::report::{Endpoint, Finding, Report, Severity::*};
use crate::{stop, ui};
use anyhow::{Context, Result, anyhow, bail};
use js::Trust;
use missing::{Print, Template};
use page::{Body, Found, Input, Kind, Link};
use reqwest::{Client, Url, header::HeaderMap};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OnceCell, Semaphore};
use urls::Scope;

const BODY_CAP: usize = 6 << 20;
const MAP_CAP: usize = 12 << 20;
/// Pages that differ only in numbers or parameter values: enough to see the
/// template and its links, too few to get lost in a calendar.
const PER_SHAPE: usize = 20;
const MAX_KNOWN: usize = 50_000;
/// Redirects in a row before giving up, as browsers do.
const MAX_HOPS: u8 = 10;
/// Bytes of answers that may wait for a slower one before them.
const MAX_WAITING: usize = 64 << 20;
const MAX_SECRETS: usize = 300;

#[derive(clap::Args, Clone, Debug)]
pub struct CrawlArgs {
    /// Start URL
    pub url: String,
    /// Follow links this many steps away from the start page
    #[arg(short, long, default_value_t = 3)]
    pub depth: u32,
    /// Stop after this many requests, including robots.txt, sitemaps and probes for the error page
    #[arg(long, default_value_t = 500)]
    pub max_pages: usize,
    /// Concurrent requests
    #[arg(short, long, default_value_t = 24)]
    pub threads: usize,
    /// Maximum requests per second
    #[arg(long)]
    pub rate: Option<u32>,
    /// Request timeout in seconds
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,
    /// Extra header "Name: value" (repeatable), e.g. a session cookie. Held back on plain http links of an https site
    #[arg(short = 'H', long)]
    pub header: Vec<String>,
    /// Proxy, e.g. http://127.0.0.1:8080
    #[arg(short = 'x', long)]
    pub proxy: Option<String>,
    /// Also crawl subdomains of the start host. Extra headers are sent to them too
    #[arg(long)]
    pub subdomains: bool,
}

impl CrawlArgs {
    pub fn simple(url: &str) -> Self {
        Self { url: url.into(), depth: 3, max_pages: 500, threads: 24, rate: None, timeout: 10, header: vec![], proxy: None, subdomains: false }
    }
}

struct Reply { status: u16, headers: HeaderMap, body: Body, /** Compressed in a way we cannot undo. */ packed: bool, text: String, charset: html::Charset }

impl Reply {
    fn header(&self, k: &str) -> String { self.headers.get(k).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default() }
    fn print(&self, u: &Url) -> Print { Print::new(self.status, &self.header("location"), &self.text, u) }
}

/// What this server sends for paths that do not exist.
#[derive(Default)]
struct Unknown { prints: Vec<Print>, templates: Vec<Template> }

/// Everything the request tasks share.
struct Fetcher {
    http: Client,
    headers: Vec<(String, String)>,
    /// Name and password from the start URL.
    login: Option<(String, String)>,
    /// The crawl runs over https, so headers and cookies must not leave over http.
    tls: AtomicBool,
    limiter: Option<tokio::sync::Mutex<tokio::time::Interval>>,
    /// Requests that may still be sent, and requests sent.
    left: AtomicI64,
    sent: AtomicUsize,
    /// Whether to ask for paths that cannot exist. Not worth it for a single page or a handful.
    probe: bool,
    throttled: AtomicUsize,
    /// Answers in a compression nobody asked for.
    packed: AtomicUsize,
    /// Answers that broke off, timed out half-way or were larger than we read.
    cut: AtomicUsize,
    /// Cookies set by each host. Some sites redirect in circles without them.
    cookies: Mutex<HashMap<String, BTreeMap<String, String>>>,
    unknown: Mutex<HashMap<String, Arc<OnceCell<Unknown>>>>,
    /// Large bodies are analysed a few at a time to bound memory.
    heavy: Semaphore,
    now: u64,
}

/// Result of one job.
struct Visit { status: u16, location: String, found: Found, missing: bool, id: Option<u64>, error: Option<String> }

fn random_name(n: usize) -> String { std::iter::repeat_with(fastrand::lowercase).take(n).collect() }

impl Visit {
    /// Rough memory use, almost all of which is links.
    fn size(&self) -> usize { self.found.links.iter().map(|l| l.url.as_str().len() + 300).sum() }
}

impl Fetcher {
    /// Reserve one request. False once --max-pages is used up.
    fn take(&self) -> bool { self.left.fetch_sub(1, Relaxed) > 0 }

    /// Send one request that `take` has allowed.
    /// This does not use net::fetch because the body must be skipped when the headers announce a download.
    async fn send(&self, url: &Url) -> reqwest::Result<Reply> {
        if let Some(l) = &self.limiter { l.lock().await.tick().await; }
        self.sent.fetch_add(1, Relaxed);
        let host = url.host_str().unwrap_or("").to_string();
        let mut req = self.http.get(url.clone());
        let private = url.scheme() == "https" || !self.tls.load(Relaxed);
        if private {
            for (k, v) in &self.headers { req = req.header(k, v); }
            if let Some((user, pw)) = &self.login { req = req.basic_auth(user, Some(pw)); }
        }
        if private && !self.headers.iter().any(|h| h.0.eq_ignore_ascii_case("cookie")) {
            let line = self.cookies.lock().ok().and_then(|j| j.get(&host).map(|c| c.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")));
            if let Some(l) = line.filter(|l| !l.is_empty()) { req = req.header("Cookie", l); }
        }
        let mut r = req.send().await?;
        self.remember(&host, r.headers());
        let ext = urls::ext(url);
        let ct = r.headers().get("content-type").map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default();
        // A sitemap may be a gzip file. Anything else should come as it is, because no compression was offered.
        let mut body = if urls::is_packed_sitemap(url) { Body::of("text/xml", "") } else { Body::of(&ct, &ext) };
        let coding = r.headers().get("content-encoding").map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_ascii_lowercase()).unwrap_or_default();
        let packed = !matches!(coding.as_str(), "" | "identity" | "gzip" | "x-gzip") && body != Body::Binary;
        if packed { self.packed.fetch_add(1, Relaxed); body = Body::Binary; }
        let cap = if ext == "map" { MAP_CAP } else { BODY_CAP };
        let (mut data, mut whole) = (Vec::new(), false);
        while body != Body::Binary && data.len() < cap {
            match r.chunk().await {
                Ok(Some(c)) => data.extend_from_slice(c.get(..cap - data.len()).unwrap_or(&c)),
                Ok(None) => { whole = true; break; }
                Err(e) if data.is_empty() => return Err(e),
                // Half a page is better than none.
                Err(_) => break,
            }
            let head = data.get(..512).unwrap_or(&data);
            if body == Body::Text && head.contains(&0) && !matches!(head, [0xff, 0xfe, ..] | [0xfe, 0xff, ..] | [0x1f, 0x8b, ..]) { body = Body::Binary; data.clear(); }
        }
        if let Some(d) = gzip::unpack(&data, cap) { whole &= d.len() < cap; data = d; }
        if !whole && body != Body::Binary { self.cut.fetch_add(1, Relaxed); }
        let (text, charset) = html::text(&data, &ct);
        Ok(Reply { status: r.status().as_u16(), headers: r.headers().clone(), body, packed, text, charset })
    }

    fn remember(&self, host: &str, h: &HeaderMap) {
        for c in h.get_all("set-cookie") {
            let c = String::from_utf8_lossy(c.as_bytes());
            let Some((k, v)) = c.split(';').next().and_then(|p| p.split_once('=')) else { continue };
            let (k, v) = (k.trim(), v.trim());
            // Anything that cannot go into a request header would make every later request fail.
            let clean = |s: &str| s.bytes().all(|b| (0x20..0x7f).contains(&b));
            if k.is_empty() || k.len() + v.len() > 4096 || !clean(k) || !clean(v) { continue; }
            if let Ok(mut jar) = self.cookies.lock() {
                let jar = jar.entry(host.into()).or_default();
                let rest = c.to_ascii_lowercase().replace([' ', '-'], "");
                let ended = [";maxage=0", "01jan1970"].iter().any(|e| rest.contains(e));
                if v.is_empty() || v == "deleted" || ended { jar.remove(k); } else if jar.len() < 50 || jar.contains_key(k) { jar.insert(k.into(), v.into()); }
            }
        }
    }

    /// Try again once after a broken connection or when the server asks for a pause.
    async fn get(&self, url: &Url) -> reqwest::Result<Reply> {
        let first = self.send(url).await;
        let pause = match &first {
            Ok(r) if matches!(r.status, 429 | 503) => {
                self.throttled.fetch_add(1, Relaxed);
                match r.header("retry-after").trim().parse::<u64>() { Ok(s) => s.min(10), Err(_) if r.status == 429 => 1, Err(_) => return first }
            }
            // Asking again after a timeout would only add load.
            Err(e) if !e.is_timeout() && !e.is_builder() => 0,
            _ => return first,
        };
        if !self.take() { return first; }
        tokio::time::sleep(Duration::from_secs(pause)).await;
        self.send(url).await
    }

    /// Learn what missing paths look like in the directory of `url`. Runs once per directory and extension.
    async fn unknown(&self, url: &Url, ext: &str, probes: usize) -> Arc<OnceCell<Unknown>> {
        let cell = match self.unknown.lock() {
            Ok(mut m) => m.entry(format!("{} {ext}", urls::dir(url))).or_default().clone(),
            Err(_) => Arc::default(),
        };
        cell.get_or_init(|| async {
            let mut prints = Vec::new();
            for i in 0..probes {
                let name = random_name(9 + i * 5);
                let name = if ext.is_empty() { name } else { format!("{name}.{ext}") };
                let Ok(mut u) = url.join(&name) else { break };
                u.set_query(None);
                if !self.take() { break; }
                if let Ok(r) = self.get(&u).await && !matches!(r.status, 404 | 410) { prints.push(r.print(&u)); }
            }
            Unknown { templates: Template::learn(&prints), prints }
        }).await;
        cell
    }

    async fn is_missing(&self, url: &Url, r: &Reply, print: &Print) -> bool {
        if matches!(r.status, 404 | 410) { return true; }
        if !self.probe { return false; }
        let Ok(root) = url.join("/") else { return false };
        if self.unknown(&root, "", 2).await.get().is_some_and(|u| u.templates.iter().any(|t| t.matches(print))) { return true; }
        // Sections of a site can have error pages of their own. Ask only when the page reads like one.
        if r.status != 200 || !missing::sounds_missing(&r.text) { return false; }
        self.unknown(url, &urls::ext(url), 1).await.get().is_some_and(|u| u.prints.iter().any(|p| p.similarity(print) >= 0.9))
    }

    async fn visit(&self, url: &Url, page: &Url, scope: &Scope) -> Visit {
        let mut v = Visit { status: 0, location: String::new(), found: Found::default(), missing: false, id: None, error: None };
        let mut r = match self.get(url).await { Ok(r) => r, Err(e) => { v.error = Some(reason(&e)); return v; } };
        // A redirect to itself waits for its cookie to come back.
        let to_self = |r: &Reply| (300..400).contains(&r.status) && url.join(&r.header("location")).is_ok_and(|l| urls::key(&l) == urls::key(url));
        if to_self(&r) && r.headers.contains_key("set-cookie") && self.take() && let Ok(again) = self.get(url).await { r = again; }
        let _permit = if r.text.len() > 512 << 10 { self.heavy.acquire().await.ok() } else { None };
        v.status = r.status;
        v.location = r.header("location");
        if r.text.len() < 1 << 20 && !matches!(r.body, Body::Js | Body::Css | Body::Binary) || r.text.trim_start().starts_with('<') {
            let print = r.print(url);
            v.missing = self.is_missing(url, &r, &print).await;
            if !r.text.trim().is_empty() { v.id = Some(print.id()); }
        } else { v.missing = matches!(r.status, 404 | 410); }
        v.found = page::analyse(&Input { url, page, headers: &r.headers, scope, now: self.now }, r.body, &r.text, r.charset);
        if r.packed { v.found.kind = None; }
        v
    }
}

/// The useful part of a reqwest error, which hides the cause behind two layers.
fn reason(e: &reqwest::Error) -> String {
    if e.is_timeout() { return "timed out".into(); }
    let mut last: &dyn std::error::Error = e;
    while let Some(s) = last.source() { last = s; }
    last.to_string()
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum State { /** Known, and not requested for a good reason. */ Listed, Queued, Done, Missing, Failed, /** Looks like it changes something. */ Risky }

struct Rec { url: Url, kind: Kind, method: String, params: Vec<String>, trust: Trust, called: bool, based: bool, status: u16, source: String, to: String, hops: u8, state: State }

/// The same finding on several pages, or several of a kind on one page.
struct Group { first: Finding, details: Vec<String>, more: usize, pages: HashSet<u64> }

struct Job { rec: usize, page: Url, rank: usize }

/// Links that were left out: how many different ones, and a few examples.
#[derive(Default)]
struct Skipped { links: HashSet<u64>, examples: BTreeSet<String> }
impl Skipped {
    fn add(&mut self, u: &Url) {
        if self.links.len() < MAX_KNOWN { self.links.insert(short_hash(u.as_str())); }
        if self.examples.len() < 3 {
            let mut names = urls::params(u);
            names.sort_unstable();
            let names = ui::short(&names.join("&"), 60);
            self.examples.insert(format!("{}{}{names}", ui::short(&urls::mask(u.path()), 60), if names.is_empty() { "" } else { "?" }));
        }
    }
}

struct Crawl {
    net: Arc<Fetcher>,
    scope: Arc<Scope>,
    subdomains: bool,
    max_depth: u32,
    threads: usize,
    recs: Vec<Rec>,
    index: HashMap<String, usize>,
    shapes: HashMap<String, usize>,
    turns: HashMap<String, usize>,
    /// Links left out as repeats of a known shape, and as endlessly growing paths.
    similar: Skipped,
    growing: Skipped,
    copies: HashMap<u64, usize>,
    /// A limit was reached, so the lists of URLs or credentials are incomplete.
    full: bool,
    more_secrets: bool,
    /// Jobs for this step and for the next one.
    now: Vec<Job>,
    next: Vec<Job>,
    unsent: usize,
    first_error: Option<String>,
    /// The start page, or where it redirects to.
    entry: usize,
    /// The start page doubles as the error page, so routes exist only in the browser.
    spa: bool,
    findings: Vec<Group>,
    /// Finds the group for a title and detail, or for a title and page.
    group_of: HashMap<(String, String), usize>,
    secrets: Vec<(secrets::Secret, String, HashSet<u64>)>,
    secret_of: HashMap<String, usize>,
    emails: BTreeSet<String>,
    foreign: BTreeSet<String>,
    /// Credentials found so far, to be masked wherever a URL repeats them.
    hidden: Vec<String>,
    /// Start of any of them, so that most texts need only one search.
    hint: Option<regex::Regex>,
    interrupted: bool,
}

fn short_hash(s: &str) -> u64 { use std::hash::{Hash, Hasher}; let mut h = std::collections::hash_map::DefaultHasher::new(); s.hash(&mut h); h.finish() }

impl Crawl {
    fn new(a: &CrawlArgs, start: &Url, login: Option<(String, String)>) -> Result<Self> {
        let threads = net::socket_budget(a.threads.max(1));
        let fetcher = Fetcher {
            http: net::client(ClientOpts { timeout: Duration::from_secs(a.timeout.max(1)), follow: false, pool: threads, proxy: a.proxy.as_deref() })?,
            headers: net::parse_headers(&a.header)?, login, tls: AtomicBool::new(start.scheme() == "https"),
            limiter: a.rate.filter(|r| *r > 0).map(|r| {
                let mut t = tokio::time::interval(Duration::from_secs_f64(1.0 / f64::from(r)).max(Duration::from_nanos(1)));
                t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tokio::sync::Mutex::new(t)
            }),
            left: AtomicI64::new(i64::try_from(a.max_pages).unwrap_or(i64::MAX)), sent: AtomicUsize::new(0), probe: a.depth > 0 && a.max_pages >= 10, throttled: AtomicUsize::new(0), packed: AtomicUsize::new(0), cut: AtomicUsize::new(0),
            cookies: Mutex::default(), unknown: Mutex::default(), heavy: Semaphore::new(4),
            now: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        };
        let mut c = Crawl {
            net: Arc::new(fetcher), scope: Arc::new(Scope::new(start, a.subdomains)), subdomains: a.subdomains, max_depth: a.depth, threads,
            recs: vec![], index: HashMap::new(), shapes: HashMap::new(), turns: HashMap::new(), similar: Skipped::default(), growing: Skipped::default(), copies: HashMap::new(),
            full: false, more_secrets: false, now: vec![], next: vec![], unsent: 0, first_error: None, entry: 0, spa: false, findings: vec![], group_of: HashMap::new(), secrets: vec![], secret_of: HashMap::new(),
            emails: BTreeSet::new(), foreign: BTreeSet::new(), hidden: vec![], hint: None, interrupted: false,
        };
        // The user named this URL, so it is requested whatever it is called.
        c.recs.push(Rec { url: start.clone(), kind: Kind::Page, method: "GET".into(), params: urls::params(start), trust: Trust::Sure, called: false, based: false, status: 0, source: String::new(), to: String::new(), hops: 0, state: State::Queued });
        c.index.insert(urls::key(start), 0);
        c.now.push(Job { rec: 0, page: start.clone(), rank: 0 });
        Ok(c)
    }

    fn add(&mut self, l: Link, source: &Url, page: &Url, depth: u32) {
        if self.recs.len() >= MAX_KNOWN { self.full = true; return; }
        let inside = l.kind != Kind::External && self.scope.has(&l.url);
        if inside && urls::is_growing(&l.url) { self.growing.add(&l.url); return; }
        let get = l.method == "GET" && l.kind != Kind::Form;
        let id = if get { urls::key(&l.url) } else {
            let mut names = l.params.clone();
            names.sort_unstable();
            let what = if l.kind == Kind::Form { format!("form {}", names.join("&")) } else { String::new() };
            format!("{} {what} {}", l.method, urls::key(&l.url))
        };
        if let Some((i, r)) = self.index.get(&id).and_then(|i| Some((*i, self.recs.get_mut(*i)?))) {
            // An icon and the word "Delete" often lead to the same place, and one warning is enough.
            if l.risky && i > 0 && r.state == State::Queued { r.state = State::Risky; }
            // The best description wins, no matter which one came first.
            r.called |= l.called;
            if l.trust > r.trust { r.trust = l.trust; if r.status == 0 { r.kind = l.kind; } }
            // One API call may send more fields than another.
            for p in l.params { if !r.params.contains(&p) && r.params.len() < 100 { r.params.push(p); } }
            return;
        }
        let fetch = get && inside && (!urls::is_binary(&urls::ext(&l.url)) || urls::is_packed_sitemap(&l.url)) && !urls::is_pattern(&l.url);
        let risky = fetch && (l.risky || urls::is_risky(&l.url));
        // A search box in the page header posts to every page it is on.
        let own_form = l.kind == Kind::Form && l.url.path() == source.path();
        if (fetch || !inside || own_form) && !risky {
            let shape = if own_form { format!("form {} {}", l.method, l.params.join("&")) } else { urls::shape(&l.url) };
            let n = self.shapes.entry(shape).or_default();
            if *n >= PER_SHAPE { if !own_form { self.similar.add(&l.url); } return; }
            *n += 1;
        }
        let rec = self.recs.len();
        self.index.insert(id, rec);
        let level = if l.same_level { depth } else { depth + 1 };
        let state = if risky { State::Risky } else if fetch && level <= self.max_depth { State::Queued } else { State::Listed };
        if state == State::Queued {
            // Take turns between directories and between linking pages, so that
            // neither an endless directory nor one huge list uses up the budget.
            let mut turn = |k: String| { let n = self.turns.entry(k).or_default(); *n += 1; *n };
            let rank = turn(format!("{level} in {}", urls::dir(&l.url))) + turn(format!("{level} from {source}"));
            let job = Job { rec, page: page.clone(), rank };
            if l.same_level { self.now.push(job); } else { self.next.push(job); }
        }
        self.recs.push(Rec { url: l.url, kind: l.kind, method: l.method, params: l.params, trust: l.trust, called: l.called, based: l.based, status: 0, source: source.to_string(), to: String::new(), hops: 0, state });
    }

    /// Put a URL of our own choice into the current step. Nobody linked to it, so it may well be missing.
    fn seed(&mut self, url: Url, kind: Kind, source: &Url) {
        let l = Link { params: urls::params(&url), url, kind, method: "GET".into(), trust: Trust::Guess, risky: false, called: false, based: false, same_level: true };
        self.add(l, source, source, 0);
    }

    /// Request everything in `now`, handling the answers in order so that every run gives the same result.
    async fn level(&mut self, depth: u32, pb: &indicatif::ProgressBar) {
        let mut jobs = std::mem::take(&mut self.now);
        // Links from markup first, guesses from scripts last.
        jobs.sort_by_key(|j| (std::cmp::Reverse(self.recs.get(j.rec).map(|r| r.trust)), j.rank));
        let mut set = tokio::task::JoinSet::new();
        // `None` marks a job that turned out to be risky while it was waiting.
        let mut done: BTreeMap<usize, Option<Visit>> = BTreeMap::new();
        let (mut next, mut handled, mut waiting) = (0, 0, 0);
        loop {
            while let Some(v) = done.remove(&handled) {
                if let (Some(v), Some(j)) = (v, jobs.get(handled)) {
                    waiting -= v.size();
                    let (rec, page) = (j.rec, j.page.clone());
                    self.handle(rec, &page, v, depth);
                }
                jobs.append(&mut self.now);
                handled += 1;
            }
            let sent = self.net.sent.load(Relaxed);
            let left = usize::try_from(self.net.left.load(Relaxed)).unwrap_or(0);
            pb.set_length((sent + jobs.len().saturating_sub(next).min(left)) as u64);
            pb.set_position(sent.saturating_sub(set.len()) as u64);
            while set.len() < self.threads && (waiting < MAX_WAITING || set.is_empty()) && !stop::requested() && let Some(j) = jobs.get(next) && let Some(r) = self.recs.get(j.rec) {
                if r.state != State::Queued { done.insert(next, None); next += 1; continue; }
                if !self.net.take() { break; }
                let (net, scope, url, page, i) = (self.net.clone(), self.scope.clone(), r.url.clone(), j.page.clone(), next);
                set.spawn(async move { (i, net.visit(&url, &page, &scope).await) });
                next += 1;
            }
            if set.is_empty() { if done.contains_key(&handled) { continue; } break; }
            tokio::select! {
                Some(r) = set.join_next() => if let Ok((i, v)) = r { waiting += Visit::size(&v); done.insert(i, Some(v)); },
                () = stop::wait() => { self.interrupted = true; break; }
            }
        }
        for (i, v) in done { if let (Some(v), Some(j)) = (v, jobs.get(i)) { let (rec, page) = (j.rec, j.page.clone()); self.handle(rec, &page, v, depth); } }
        self.unsent += jobs.len().saturating_sub(next);
    }

    fn handle(&mut self, rec: usize, page: &Url, v: Visit, depth: u32) {
        let Some(r) = self.recs.get_mut(rec) else { return };
        let url = r.url.clone();
        let (trust, hops) = (r.trust, r.hops);
        if let Some(e) = v.error {
            r.state = State::Failed;
            if self.first_error.is_none() { self.first_error = Some(format!("{url}: {e}")); }
            return;
        }
        r.status = v.status;
        r.state = State::Done;
        let start = rec == self.entry;
        let redirect = (300..400).contains(&v.status) && !v.location.is_empty();
        if v.missing && !start {
            // A login wall answers every path alike, real pages too.
            if !(redirect || matches!(v.status, 401 | 403)) || trust < Trust::Sure {
                r.state = State::Missing;
                return;
            }
        }
        if start { self.spa = v.missing && v.status == 200; }
        if let Some(k) = v.found.kind && ((200..300).contains(&v.status) || (k == Kind::Api && trust < Trust::Sure)) && !(r.called && k == Kind::File) { r.kind = k; }
        let kind = r.kind;
        if redirect && let Ok(to) = url.join(&v.location) {
            let to = urls::normalise(to);
            r.to = to.to_string();
            if hops < MAX_HOPS { self.follow(rec, to, (trust, kind, hops), page, depth); }
        }
        // Relative links on copies of one page lead ever deeper without showing anything new.
        if let Some(id) = v.id { let n = self.copies.entry(id).or_default(); *n += 1; if *n > 3 { return; } }
        for f in v.found.findings { self.note(f); }
        for s in v.found.secrets {
            if let Some(o) = self.secret_of.get(&s.value).and_then(|i| self.secrets.get_mut(*i)) { o.2.insert(short_hash(url.as_str())); }
            else if self.secrets.len() < MAX_SECRETS { self.secret_of.insert(s.value.clone(), self.secrets.len()); self.secrets.push((s, url.to_string(), HashSet::new())); }
            else { self.more_secrets = true; }
        }
        if self.emails.len() < 10_000 { self.emails.extend(v.found.emails); }
        if self.foreign.len() < 1000 { self.foreign.extend(v.found.foreign); }
        // A script resolves its paths against the page that loads it, a page against itself.
        let base = if kind == Kind::Script { page } else { &url };
        for l in v.found.links { self.add(l, &url, base, depth); }
    }

    /// Queue the target of a redirect.
    fn follow(&mut self, rec: usize, to: Url, (trust, kind, hops): (Trust, Kind, u8), page: &Url, depth: u32) {
        let Some(url) = self.recs.get(rec).map(|r| r.url.clone()) else { return };
        let mut l = Link { params: urls::params(&to), kind: if self.scope.has(&to) { kind } else { Kind::External }, url: to.clone(), method: "GET".into(), trust, risky: false, called: false, based: false, same_level: true };
        let start = rec == self.entry;
        if start && l.kind == Kind::External { l = self.start_moved(l, &url); }
        let (inside, count) = (l.kind != Kind::External, self.recs.len());
        self.add(l, &url, page, depth);
        if self.recs.len() > count && let Some(n) = self.recs.last_mut() { n.hops = hops + 1; }
        if start && inside && let Some(i) = self.index.get(&urls::key(&to)) {
            self.entry = *i;
            // From here on the crawl runs over https, and headers must not go out in the clear.
            if to.scheme() == "https" { self.net.tls.store(true, Relaxed); }
        }
    }

    /// Keep a finding, together with others of its kind on the same page.
    fn note(&mut self, f: Finding) {
        let (same, page) = ((f.title.clone(), f.detail.clone()), (f.title.clone(), format!("on {}", f.target)));
        if let Some(g) = self.group_of.get(&same).and_then(|i| self.findings.get_mut(*i)) {
            if g.first.target != f.target { g.pages.insert(short_hash(&f.target)); }
        } else if let Some(i) = self.group_of.get(&page).copied() && let Some(g) = self.findings.get_mut(i) {
            if g.details.len() < 10 { g.details.push(f.detail); self.group_of.insert(same, i); } else { g.more += 1; }
        } else if self.findings.len() < 5000 {
            for k in [same, page] { self.group_of.insert(k, self.findings.len()); }
            self.findings.push(Group { details: vec![f.detail.clone()], first: f, more: 0, pages: HashSet::new() });
        }
    }

    /// The start page redirects to another origin. Follow if that is clearly the same site.
    fn start_moved(&mut self, mut l: Link, from: &Url) -> Link {
        if self.scope.is_twin(&l.url) {
            self.scope = Arc::new(Scope::new(&l.url, self.subdomains));
            self.net.tls.store(l.url.scheme() == "https", Relaxed);
            l.kind = Kind::Page;
            ui::info(&format!("{} redirects to {}, crawling that", ui::clean(from.as_str()), ui::clean(l.url.as_str())));
        } else {
            let host = l.url.host_str().unwrap_or("").to_string();
            self.note(Finding::new(Info, "scope", "Start page redirects to another host", format!("{from} leads to {}", l.url), from)
                .fix(format!("If {host} is in scope, crawl it directly. On a lab machine, add the name to /etc/hosts first.")));
        }
        l
    }

    fn redact(&self, s: &str) -> String {
        if self.hint.as_ref().is_some_and(|h| !h.is_match(s)) { return s.to_string(); }
        self.hidden.iter().fold(s.to_string(), |s, h| if s.contains(h.as_str()) { s.replace(h.as_str(), secrets::mask(h).split(' ').next().unwrap_or("****")) } else { s })
    }

    /// Merge what was found into the final list. Runs after `conclude`, which knows the credentials.
    fn endpoints(&self) -> Vec<(Endpoint, String)> {
        let mut out: Vec<(Endpoint, String)> = Vec::new();
        let mut seen: HashMap<String, Vec<usize>> = HashMap::new();
        for r in &self.recs {
            let keep = match r.state {
                // An API route can answer 404 because it wants POST or an id. Anything else is a dead link or a wrong guess.
                State::Missing => (r.trust == Trust::Sure && (r.called || (self.spa && r.kind == Kind::Page))) || (r.trust == Trust::Guess && r.status == 404 && urls::has_api_segment(&r.url)),
                State::Failed => r.trust == Trust::Sure,
                State::Listed | State::Queued => r.trust > Trust::Partial || r.method != "GET",
                State::Done | State::Risky => true,
            };
            if !keep { continue; }
            let mut names = r.params.clone();
            names.sort_unstable();
            let id = format!("{:?} {} {} {}", r.kind, r.method, urls::fold(&r.url), names.join("&"));
            let same = seen.entry(id).or_default();
            if let Some(o) = same.iter().find(|i| out.get(**i).is_some_and(|o| r.status == 0 || o.0.status == 0 || o.0.status == r.status)) {
                if let Some(o) = out.get_mut(*o) && o.0.status == 0 && r.status != 0 { o.0.status = r.status; o.0.url = r.url.to_string(); }
                continue;
            }
            same.push(out.len());
            // Show path parameters from an API definition as they were written.
            let url = if r.kind == Kind::Api && r.status == 0 { r.url.as_str().replace("%7B", "{").replace("%7D", "}") } else { r.url.to_string() };
            out.push((Endpoint { url: self.redact(&ui::clean(&url)), kind: r.kind.name().into(), method: r.method.clone(), params: r.params.clone(), status: r.status, source: self.redact(&ui::clean(&r.source)) }, self.redact(&r.to)));
        }
        let order = |k: &str| [Kind::Page, Kind::Form, Kind::Api, Kind::Script, Kind::File, Kind::External].iter().position(|x| x.name() == k);
        out.sort_by(|(a, _), (b, _)| order(&a.kind).cmp(&order(&b.kind)).then_with(|| a.url.cmp(&b.url)).then_with(|| a.method.cmp(&b.method)));
        out
    }

    /// Findings that need the whole crawl.
    fn conclude(&mut self, start: &Url) -> Vec<Finding> {
        let mut out = Vec::new();
        for Group { mut first, details, more, pages } in std::mem::take(&mut self.findings) {
            // Sentences follow each other, names and values are listed.
            let sep = if first.detail.ends_with('.') { " " } else { "; " };
            let more = if more > 0 { format!("{sep}(and {more} more)") } else { String::new() };
            let also = if pages.is_empty() { String::new() } else { format!(" (also on {} other page{})", pages.len(), if pages.len() == 1 { "" } else { "s" }) };
            first.detail = ui::short(&details.join(sep), 520) + &more + &also;
            out.push(first);
        }
        for (s, at, more) in std::mem::take(&mut self.secrets) {
            // Of a webhook URL only the last part is secret. Replacing a short value would garble unrelated text.
            let value = if s.value.contains("://") { s.value.rsplit('/').next().unwrap_or("") } else { &s.value };
            if value.len() >= 16 { self.hidden.push(value.to_string()); }
            let also = if more.is_empty() { String::new() } else { format!(", also in {} other place{}", more.len(), if more.len() == 1 { "" } else { "s" }) };
            out.push(Finding::new(s.severity, "secrets", s.title, format!("{}{also}", s.detail), at).fix(s.fix));
        }
        let start_of = |h: &String| regex::escape(&h.chars().take(16).collect::<String>());
        self.hint = if self.hidden.is_empty() { None } else { regex::Regex::new(&self.hidden.iter().map(start_of).collect::<Vec<_>>().join("|")).ok() };
        let list = |v: &[String], max: usize| {
            let more = v.len().saturating_sub(max);
            v.iter().take(max).cloned().collect::<Vec<_>>().join(", ") + &if more > 0 { format!(" and {more} more") } else { String::new() }
        };
        let mut apis = HashSet::new();
        for r in &self.recs {
            let last = r.url.path().trim_end_matches('/').rsplit('/').next().unwrap_or("").to_ascii_lowercase();
            let exists = r.kind != Kind::External && !matches!(r.state, State::Missing | State::Failed) && r.trust > Trust::Partial;
            if !exists { continue; }
            let how = if r.status == 0 { format!("{} request seen in {}", r.method, r.source) } else { format!("answers {} with HTTP {}", r.method, r.status) };
            // One endpoint takes GET and POST and any number of parameters.
            let is_graph = matches!(last.as_str(), "graphql" | "graphiql" | "gql" | "graphql-playground");
            if is_graph && !apis.insert(format!("{:?}{}", r.url.host_str(), r.url.path())) { continue; }
            if is_graph {
                out.push(Finding::new(Info, "api", "GraphQL endpoint", how, &r.url).fix("Turn off introspection and consoles in production, and limit query depth and cost."));
            } else if matches!(last.as_str(), "swagger-ui" | "swagger-ui.html" | "swagger" | "api-docs" | "redoc") || r.url.path().contains("/swagger-ui/index") {
                out.push(Finding::new(Info, "api", "API documentation page", how, &r.url).fix("If the API is not meant for the public, require a login for its documentation."));
            }
        }
        let risky: Vec<String> = self.recs.iter().filter(|r| r.state == State::Risky).map(|r| r.url.to_string()).collect();
        if !risky.is_empty() {
            out.push(Finding::new(Info, "crawl", "Links that seem to change something were not followed", list(&risky, 10), start)
                .fix("Actions behind plain links can be triggered from other sites. Use POST with an anti-CSRF token for everything that changes state."));
        }
        let based: BTreeSet<String> = self.recs.iter().filter(|r| r.based && r.trust == Trust::Partial && !matches!(r.state, State::Done | State::Risky))
            .map(|r| format!("{}{}", if r.method == "GET" { String::new() } else { format!("{} ", r.method) }, r.url.as_str().get(r.url.origin().ascii_serialization().len()..).unwrap_or(""))).collect();
        if !based.is_empty() {
            let based: Vec<String> = based.into_iter().collect();
            out.push(Finding::new(Info, "crawl", format!("Paths that scripts use behind an unknown address ({})", based.len()), list(&based, 20), start)
                .fix("The rest of the address is put together at run time. Watch the network tab of a browser to see it."));
        }
        let mails: Vec<String> = self.emails.iter().cloned().collect();
        if !mails.is_empty() { out.push(Finding::new(Info, "disclosure", format!("E-mail addresses ({})", mails.len()), list(&mails, 20), start)); }
        let foreign: Vec<String> = self.foreign.iter().cloned().collect();
        if !foreign.is_empty() {
            out.push(Finding::new(Info, "supply-chain", "External scripts or styles without integrity check", list(&foreign, 8), start)
                .fix("Host the files yourself or add integrity and crossorigin attributes. Files that change by design, such as tag managers, cannot be pinned."));
        }
        for f in &mut out { f.detail = self.redact(&f.detail); f.target = self.redact(&f.target); }
        let mut seen = HashSet::new();
        out.retain(|f| seen.insert((f.title.clone(), f.detail.clone(), f.target.clone())));
        out
    }
}

pub async fn run(a: &CrawlArgs) -> Result<Report> {
    let started = Instant::now();
    let raw = a.url.trim();
    let raw = if raw.contains("://") { raw.to_string() } else { format!("http://{raw}") };
    let start = Url::parse(&raw).with_context(|| format!("bad URL {:?}", a.url))?;
    let login = (!start.username().is_empty() || start.password().is_some()).then(|| (page::percent_decode(start.username()), page::percent_decode(start.password().unwrap_or(""))));
    let start = urls::normalise(start);
    if !matches!(start.scheme(), "http" | "https") { bail!("{}: only http and https URLs can be crawled", a.url); }
    if a.max_pages == 0 { bail!("--max-pages must be at least 1"); }
    let mut c = Crawl::new(a, &start, login)?;
    let pb = ui::bar(1, "crawling");
    c.level(0, &pb).await;
    // A start page that answers, but redirects to something dead, still says something.
    if c.recs.first().is_some_and(|r| r.state == State::Failed) && let Some(e) = &c.first_error { pb.finish_and_clear(); return Err(anyhow!("{}", ui::clean(e)).context("target is not reachable")); }
    if a.depth > 0 && !c.interrupted {
        // The site may have moved to https or www by now.
        let home = c.recs.iter().rev().find(|r| r.state == State::Done && c.scope.has(&r.url)).map_or(start.clone(), |r| r.url.clone());
        if c.scope.has(&home) {
            for f in ["/robots.txt", "/sitemap.xml"] { if let Ok(u) = home.join(f) { c.seed(u, Kind::File, &home); } }
            c.level(0, &pb).await;
        }
        for depth in 1..=a.depth {
            if c.next.is_empty() || c.interrupted || stop::requested() { break; }
            c.now = std::mem::take(&mut c.next);
            c.level(depth, &pb).await;
        }
    }
    pb.finish_and_clear();
    c.unsent += c.next.len();

    let mut rep = Report::new("crawl", start.as_str());
    rep.interrupted = c.interrupted;
    rep.findings = c.conclude(&start);
    rep.sort();
    let found = c.endpoints();
    show(&found, &c);
    rep.endpoints = found.into_iter().map(|e| e.0).collect();
    if !rep.findings.is_empty() { ui::section("Findings"); }
    for f in &rep.findings { println!("{}", f.show()); }
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    notes(&c, a);
    ui::info(&format!("{} from {} in {:.2}s; {}", plural(rep.endpoints.len(), "endpoint", "endpoints"), plural(c.net.sent.load(Relaxed), "request", "requests"), rep.seconds, rep.summary()));
    Ok(rep)
}

/// What was left out and why.
fn plural(n: usize, one: &str, many: &str) -> String { format!("{n} {}", if n == 1 { one } else { many }) }

fn notes(c: &Crawl, a: &CrawlArgs) {
    if c.unsent > 0 && !c.interrupted { ui::warn(&format!("stopped at --max-pages {}, {} not requested", a.max_pages, plural(c.unsent, "known page was", "known pages were"))); }
    let deep = c.recs.iter().filter(|r| r.state == State::Listed && r.method == "GET" && !r.url.scheme().starts_with("ws") && !urls::is_pattern(&r.url) && matches!(r.kind, Kind::Page | Kind::Api | Kind::Script)).count();
    if deep > 0 { ui::info(&format!("{} beyond --depth {}", plural(deep, "link lies", "links lie"), a.depth)); }
    for (s, why) in [(&c.similar, format!("after {PER_SHAPE} of the same shape")), (&c.growing, "because the path keeps growing".into())] {
        let examples: Vec<String> = s.examples.iter().map(|e| c.redact(e)).collect();
        if !s.links.is_empty() { ui::info(&format!("{} skipped {why}: {}", plural(s.links.len(), "link", "links"), examples.join(", "))); }
    }
    if c.full { ui::warn(&format!("more than {MAX_KNOWN} URLs, the rest is not listed")); }
    if c.more_secrets { ui::warn(&format!("more than {MAX_SECRETS} possible credentials, the rest is not listed")); }
    let broken: Vec<&Rec> = c.recs.iter().filter(|r| r.state == State::Missing && r.trust == Trust::Sure && r.kind != Kind::Api).collect();
    if !broken.is_empty() && !c.spa {
        let some: Vec<String> = broken.iter().take(3).map(|r| ui::short(&c.redact(r.url.path()), 60)).collect();
        ui::info(&format!("{} to pages that do not exist: {}{}", plural(broken.len(), "link leads", "links lead"), some.join(", "), if broken.len() > 3 { " ..." } else { "" }));
    }
    if c.spa { ui::info("every path returns the start page (single-page app), so routes from scripts could not be checked"); }
    let packed = c.net.packed.load(Relaxed);
    if packed > 0 { ui::warn(&format!("{} in a compression that was not asked for and could not be read", plural(packed, "answer came", "answers came"))); }
    let cut = c.net.cut.load(Relaxed);
    if cut > 0 { ui::warn(&format!("{} incomplete (too large, too slow or broken off), so links may be missing", plural(cut, "answer was", "answers were"))); }
    let slow = c.net.throttled.load(Relaxed);
    if slow > 0 { ui::warn(&format!("the server asked to slow down {}, consider --rate", plural(slow, "time", "times"))); }
    let failed = c.recs.iter().filter(|r| r.state == State::Failed).count();
    if let Some(e) = &c.first_error { ui::warn(&format!("{} failed, first: {}", plural(failed, "request", "requests"), ui::clean(&c.redact(e)))); }
}

const ROWS: usize = 50;

/// One line of the summary: the path to show, an example, how many endpoints it stands for and their names.
type Row<'a> = (String, &'a (Endpoint, String), usize, Vec<String>);

/// Too many plain pages for one screen: show them per directory and file type.
fn by_directory(rows: Vec<Row<'_>>) -> Vec<Row<'_>> {
    let place = |r: &Row| {
        let (dir, name) = r.0.rsplit_once('/').unwrap_or(("", &r.0));
        let plain = r.1.0.params.is_empty() && r.1.0.status == 200 && !name.is_empty();
        plain.then(|| format!("{dir}/*{}", name.rsplit_once('.').map_or(String::new(), |x| format!(".{}", x.1))))
    };
    let mut size: HashMap<String, usize> = HashMap::new();
    for p in rows.iter().filter_map(place) { *size.entry(p).or_default() += 1; }
    let mut out: Vec<Row> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for r in rows {
        let Some(p) = place(&r).filter(|p| size.get(p).is_some_and(|n| *n > 5)) else { out.push(r); continue };
        // "/*" alone would hide "/admin", so the names come along.
        let name = r.0.rsplit('/').next().unwrap_or("").to_string();
        let i = *at.entry(p.clone()).or_insert_with(|| { out.push((p, r.1, 0, vec![])); out.len() - 1 });
        if let Some(o) = out.get_mut(i) { o.2 += r.2; o.3.push(name); }
    }
    out
}

fn show(all: &[(Endpoint, String)], c: &Crawl) {
    let unasked = if all.iter().any(|e| e.0.status == 0 && e.0.kind != Kind::External.name()) { ", - means seen but not requested" } else { "" };
    println!("{}", ui::dim(&format!("scope: {}{unasked}", ui::clean(&c.scope.describe()))));
    let home = c.recs.get(c.entry).map(|r| r.url.origin());
    // Paths are enough for the main site; everything else needs its full address.
    let place = |u: &str| -> String {
        match Url::parse(u) {
            Ok(p) if Some(p.origin()) == home => p.path().replace("%7B", "{").replace("%7D", "}"),
            Ok(mut p) => { p.set_query(None); p.to_string() }
            Err(_) => u.to_string(),
        }
    };
    for (kind, title) in [(Kind::Page, "Pages"), (Kind::Form, "Forms"), (Kind::Api, "API endpoints"), (Kind::Script, "Scripts"), (Kind::File, "Files"), (Kind::External, "External hosts")] {
        let list: Vec<_> = all.iter().filter(|e| e.0.kind == kind.name()).collect();
        if list.is_empty() { continue; }
        ui::section(&format!("{title} ({})", list.len()));
        let mut rows: Vec<String> = Vec::new();
        let mut more = 0;
        if kind == Kind::External {
            let mut hosts: BTreeMap<String, usize> = BTreeMap::new();
            for (e, _) in &list { if let Some(h) = Url::parse(&e.url).ok().and_then(|u| u.host_str().map(String::from)) { *hosts.entry(h).or_default() += 1; } }
            let mut v: Vec<_> = hosts.into_iter().collect();
            v.sort_by_key(|(h, n)| (std::cmp::Reverse(*n), h.clone()));
            rows = v.iter().map(|(h, n)| format!("  {:<40}{}", ui::clean(h), ui::dim(&format!("{n} link{}", if *n == 1 { "" } else { "s" })))).collect();
        } else {
            // Pages of one template share a row.
            let mut groups: Vec<Row> = Vec::new();
            let mut media: BTreeMap<String, usize> = BTreeMap::new();
            let mut at: HashMap<String, usize> = HashMap::new();
            for e in list {
                let path = place(&e.0.url);
                let ext = Url::parse(&e.0.url).map(|u| urls::ext(&u)).unwrap_or_default();
                let dull = matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "ico" | "svg" | "woff" | "woff2" | "ttf" | "eot" | "otf" | "css" | "mp4" | "webm" | "mp3");
                if kind == Kind::File && dull { *media.entry(ext).or_default() += 1; continue; }
                let mask = urls::mask(&path);
                // The same form on many pages is one form.
                let own = kind == Kind::Form && path == place(&e.0.source);
                let id = format!("{} {} {} {}", e.0.method, if own { "" } else { &mask }, e.0.params.join("&"), e.0.status);
                if let Some(g) = at.get(&id).and_then(|i| groups.get_mut(*i)) { if !own { g.0 = mask; } g.2 += 1; } else { at.insert(id, groups.len()); groups.push((path, e, 1, vec![])); }
            }
            if groups.len() > ROWS { groups = by_directory(groups); }
            // Still too many: prefer those with parameters or an unusual status, and drop unvisited ones first.
            if groups.len() > ROWS {
                groups.sort_by_key(|(_, (e, _), n, _)| (match e.status { 0 => 2, 200 if e.params.is_empty() && *n == 1 => 1, _ => 0 }, e.url.len()));
                more = groups.len() - ROWS;
                groups.truncate(ROWS);
                groups.sort_by(|a, b| a.1.0.url.cmp(&b.1.0.url));
            }
            for (path, (e, to), n, names) in groups {
                let code = if e.status == 0 { ui::dim("  -") } else {
                    let s = e.status.to_string();
                    match e.status / 100 { 2 => ui::green(&s), 3 => ui::cyan(&s), 4 => ui::yellow(&s), _ => ui::red(&s) }
                };
                let method = if e.method == "GET" && kind != Kind::Form { String::new() } else { format!("{} ", ui::bold(&e.method)) };
                let params = if e.params.is_empty() { String::new() } else { ui::cyan(&format!("  [{}]", ui::short(&e.params.join(", "), 120))) };
                let to = if to.is_empty() || n > 1 { String::new() } else { ui::dim(&format!(" → {}", ui::short(&place(to), 80))) };
                let many = if n > 1 { ui::dim(&format!("  ×{n}{}{}", if names.is_empty() { "" } else { ": " }, ui::short(&names.join(", "), 160))) } else { String::new() };
                let from = if matches!(kind, Kind::Form | Kind::Api) && !e.source.is_empty() { ui::dim(&format!("  in {}", ui::short(&place(&e.source), 60))) } else { String::new() };
                rows.push(format!("  {code} {method}{}{params}{many}{to}{from}", ui::short(&path, 120)));
            }
            if !media.is_empty() { rows.push(format!("      {}", media.iter().map(|(e, n)| format!("{n} {e}")).collect::<Vec<_>>().join(", "))); }
        }
        if kind == Kind::External { more = rows.len().saturating_sub(ROWS); rows.truncate(ROWS); }
        for r in rows { println!("{r}"); }
        if more > 0 { println!("  {}", ui::dim(&format!("and {more} more, save with -o report.json to see all"))); }
    }
    if all.iter().all(|e| e.0.status == 0) { ui::warn("nothing could be read"); }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crawl(url: &str) -> Crawl { Crawl::new(&CrawlArgs::simple(url), &Url::parse(url).unwrap(), None).unwrap() }
    fn answer(status: u16, location: &str) -> Visit { Visit { status, location: location.into(), found: Found::default(), missing: false, id: None, error: None } }

    /// `http://` is what people type. Once the site moves to https, cookies and -H must stay there.
    #[tokio::test]
    async fn an_upgrade_to_https_locks_the_headers() {
        let page = Url::parse("http://h.test/").unwrap();
        let mut c = crawl("http://h.test/");
        c.handle(0, &page, answer(301, "/home"), 0);
        assert!(!c.net.tls.load(Relaxed));
        let next = c.entry;
        c.handle(next, &page, answer(302, "https://h.test/home"), 0);
        assert!(c.net.tls.load(Relaxed) && c.entry == 2);
        // A redirect further inside the site says nothing about the start page.
        let mut c = crawl("http://h.test/");
        c.handle(0, &page, answer(200, ""), 0);
        c.seed(Url::parse("http://h.test/robots.txt").unwrap(), Kind::File, &page);
        c.handle(1, &page, answer(301, "https://h.test/robots.txt"), 0);
        assert!(!c.net.tls.load(Relaxed) && c.entry == 0);
    }

    #[tokio::test]
    async fn findings_are_grouped() {
        let mut c = crawl("http://h.test/");
        let f = |detail: &str, at: &str| Finding::new(Low, "x", "Leak", detail, at);
        for (d, at) in [("one", "/a"), ("two", "/a"), ("one", "/b"), ("two", "/c"), ("one", "/a"), ("three", "/d")] { c.note(f(d, at)); }
        let out: Vec<_> = c.conclude(&Url::parse("http://h.test/").unwrap()).into_iter().map(|f| (f.detail, f.target)).collect();
        assert_eq!(out, [("one; two (also on 2 other pages)".to_string(), "/a".to_string()), ("three".into(), "/d".into())]);
    }

    #[tokio::test]
    async fn ended_cookies_are_dropped() {
        let c = crawl("http://h.test/");
        let set = |v: &str| { let mut h = HeaderMap::new(); h.insert("set-cookie", v.parse().unwrap()); c.net.remember("h", &h); c.net.cookies.lock().unwrap()["h"].len() };
        assert_eq!([set("a=1; Path=/"), set("b=2; Max-Age=60"), set("a=1; path=/; Max-Age = 0"), set("b=3; expires=Thu, 01 Jan 1970 00:00:00 GMT"), set("c=1"), set("c=deleted")], [1, 2, 1, 0, 1, 0]);
    }

    #[tokio::test]
    async fn credentials_are_masked_in_long_lists() {
        let mut c = crawl("http://h.test/");
        c.hidden = (0..300).map(|i| format!("{i:03}{}", "k".repeat(30))).collect();
        c.conclude(&Url::parse("http://h.test/").unwrap());
        assert!(c.hint.is_some());
        assert_eq!(c.redact(&format!("http://h/?key=007{}&x=1", "k".repeat(30))), "http://h/?key=007kkk****&x=1");
        assert_eq!(c.redact("http://h/?key=007"), "http://h/?key=007");
    }
}

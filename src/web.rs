//! nikto-style web server scanner.
//!
//! The start page is judged first, after following its redirects. Then several
//! hundred paths and a few special requests go out in parallel. Every request
//! that gets no answer is counted, because a silent gap looks like a good result.
use crate::http::pace::{Pace, Trouble, retry_after};
use crate::http::raw::{Client, Fail, Origin, Session, Want, Why, basic, split};
use crate::http::{Page, parse_headers, until_stop};
use crate::report::{Finding, Report, Severity::{self, *}};
use crate::ui;
use anyhow::{Context, Result};
use reqwest::Url;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

mod active;
mod custom;
mod known;
mod passive;
mod paths;

/// Enough to recognize any page; archives and dumps are not read to the end.
const CAP: usize = 256 << 10;
/// After this many failures in a row the start page is asked whether the server is still there.
const SILENT: u32 = 20;
/// How often a request is repeated with fewer connections if it failed without an answer.
const ROUNDS: u32 = 4;

#[derive(clap::Args, Clone, Debug)]
pub struct WebArgs {
    /// Target URL
    pub url: String,
    /// Concurrent requests
    #[arg(short, long, default_value_t = 24)]
    pub threads: usize,
    /// Request timeout in seconds
    #[arg(long, default_value_t = 8)]
    pub timeout: u64,
    /// Extra header "Name: value" (repeatable)
    #[arg(short = 'H', long)]
    pub header: Vec<String>,
    /// Proxy, e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:1080
    #[arg(short = 'x', long)]
    pub proxy: Option<String>,
    /// Your own checks from a TOML file, see examples/checks.toml (repeatable)
    #[arg(long, value_name = "FILE")]
    pub checks: Vec<PathBuf>,
    /// Send at most this many requests per second
    #[arg(long)]
    pub rate: Option<u32>,
}

impl WebArgs {
    /// The defaults for one URL, as `pincer web URL` uses them.
    pub fn simple(url: &str) -> Self {
        Self { url: url.into(), threads: 24, timeout: 8, header: vec![], proxy: None, checks: vec![], rate: None }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }

/// Technologies seen so far, with their version or an empty string.
type Techs = BTreeMap<&'static str, String>;
fn note(techs: &mut Techs, seen: Vec<(&'static str, String)>) {
    for (t, v) in seen { let e = techs.entry(t).or_default(); if e.is_empty() { *e = v; } }
}

/// One answer on the way to the start page.
struct Hop { to: Origin, url: String, page: Page }
struct Visit {
    hops: Vec<Hop>,
    /// Where the last redirect leads if it was not followed, and why.
    away: Option<(String, String)>,
}

/// What all checks share.
struct Ctx {
    client: Arc<Client>,
    to: Origin,
    /// Directory of the target URL without the final slash, empty for the top.
    base: String,
    headers: Vec<(String, String)>,
    pace: Pace,
    slots: Semaphore,
    /// Slots in use or free. Servers that limit the connections of a client get fewer.
    open: AtomicUsize,
    idle: Mutex<Vec<Session>>,
    /// Status of the start page: a server that says 503 to that is not just busy.
    normal: AtomicU16,
    /// The server has answered before.
    alive: AtomicBool,
    silent: AtomicU32,
    gone: AtomicBool,
    /// Requests wanted, and those that got no answer.
    asked: AtomicU64,
    lost: AtomicU64,
    last_error: Mutex<String>,
    findings: Mutex<Vec<Finding>>,
    techs: Mutex<Techs>,
    /// Optional hardening that is missing; becomes one finding.
    missing: Mutex<Vec<&'static str>>,
    bar: indicatif::ProgressBar,
}

impl Ctx {
    fn new(a: &WebArgs) -> Result<(Self, String)> {
        let url = split(a.url.trim().as_bytes()).context("bad URL")?;
        let mut headers = parse_headers(&a.header)?;
        if let Some(l) = &url.login && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) { headers.push(("Authorization".into(), basic(l))); }
        let mut start = Vec::new();
        crate::http::raw::encode(url.target.split(|b| *b == b'#').next().unwrap_or_default(), &mut start);
        let mut start = String::from_utf8_lossy(&start).into_owned();
        if !start.starts_with('/') { start.insert(0, '/'); }
        let threads = a.threads.clamp(1, 1000);
        let cx = Self {
            client: Client::new(Duration::from_secs(a.timeout.max(1)), a.proxy.as_deref())?,
            to: url.origin, base: directory(&start), headers, pace: Pace::new(a.rate, threads), slots: Semaphore::new(threads), open: AtomicUsize::new(threads),
            idle: Mutex::default(), normal: AtomicU16::new(503), alive: AtomicBool::new(false), silent: AtomicU32::new(0), gone: AtomicBool::new(false), asked: AtomicU64::new(0), lost: AtomicU64::new(0),
            last_error: Mutex::default(), findings: Mutex::default(), techs: Mutex::default(), missing: Mutex::default(), bar: indicatif::ProgressBar::hidden(),
        };
        Ok((cx, start))
    }

    fn add(&self, f: Finding) { lock(&self.findings).push(f); }
    fn url(&self, path: &str) -> String { self.to.url() + path }
    /// Where to look for a path: below the target URL, and at the top of the server.
    fn bases(&self) -> Vec<&str> { if self.base.is_empty() { vec![""] } else { vec![&self.base, ""] } }

    /// GET a path of the target. No answer counts as lost.
    async fn get(&self, path: &str) -> Option<Page> { self.ask("GET", path, &[]).await }
    async fn ask(&self, method: &str, path: &str, extra: &[(&str, &str)]) -> Option<Page> {
        self.asked.fetch_add(1, Relaxed);
        self.send(&self.to, method, path, extra).await.map_err(|e| {
            self.lost.fetch_add(1, Relaxed);
            *lock(&self.last_error) = e.text;
        }).ok()
    }

    async fn send(&self, to: &Origin, method: &str, target: &str, extra: &[(&str, &str)]) -> Result<Page, Fail> {
        let mut headers = self.headers.clone();
        headers.retain(|(k, _)| !extra.iter().any(|(e, _)| e.eq_ignore_ascii_case(k)));
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let req = self.client.request(to, method, target.as_bytes(), &headers, b"");
        let (mut closed, mut round) = (0, 0);
        loop {
            let slot = self.slots.acquire().await;
            // An open connection has proved that it is welcome.
            let mut s = lock(&self.idle).pop().unwrap_or_else(|| Session::new(&self.client));
            let got = self.exchange(&mut s, to, &req).await;
            if s.open() { lock(&self.idle).push(s); }
            let alive = self.alive.load(Relaxed);
            let refused = !self.gone.load(Relaxed) && match &got {
                Err(e) if alive => match e.why { Why::Closed | Why::Unreachable => round < ROUNDS, Why::Filtered => round < 1, _ => false },
                // Others may use up the connections. Everything depends on the first page, so it gets a second chance.
                Err(e) => e.why == Why::Closed && round < 3,
                Ok(_) => false,
            };
            // Too many connections at once are a common reason, so the next try comes with one less.
            let full = refused && alive || self.open.load(Relaxed) > self.pace.workers();
            let open = self.open.load(Relaxed);
            if full && open > 1 && self.open.compare_exchange(open, open - 1, Relaxed, Relaxed).is_ok() {
                if let Ok(p) = slot { p.forget(); }
                closed += usize::from(refused);
            }
            if !refused {
                // If that did not help, it was due to the request, and the others may go on as before.
                if got.is_err() && closed > 0 { self.open.fetch_add(closed, Relaxed); self.slots.add_permits(closed); }
                return got;
            }
            tokio::time::sleep(Duration::from_millis(50 << round)).await;
            round += 1;
        }
    }

    /// Send a request on one connection until there is an answer that says something.
    async fn exchange(&self, s: &mut Session, to: &Origin, req: &[u8]) -> Result<Page, Fail> {
        let mut tries = 0;
        loop {
            if self.gone.load(Relaxed) { return Err(Fail { why: Why::Unreachable, text: "the target no longer answers".into(), reused: false }); }
            self.pace.turn().await;
            let at = Instant::now();
            tries += 1;
            match s.send(to, req, Want { head: false, cap: CAP, skip: false }).await {
                Ok(r) => {
                    self.silent.store(0, Relaxed);
                    if !matches!(r.status, 429 | 503) || r.status == self.normal.load(Relaxed) {
                        self.alive.store(true, Relaxed);
                        self.pace.answered(at);
                        return Ok(r.page());
                    }
                    // One page that says 503 may just be broken; many of them are a sign.
                    let slow = r.status == 429 || self.pace.failed();
                    if slow { self.slow_down(at, r.status, retry_after(r.header("retry-after"))); }
                    if tries >= if slow { 6 } else { 3 } || self.gone.load(Relaxed) { return Err(Fail { why: Why::Busy, text: format!("the server answers {}", r.status), reused: false }); }
                    if !slow { tokio::time::sleep(Duration::from_millis(300)).await; }
                }
                // The server may just have closed an idle connection. A timeout is not worth the same wait again.
                Err(e) if tries < 2 && (e.reused || e.why == Why::Closed) => {}
                Err(e) => {
                    if (self.silent.fetch_add(1, Relaxed) + 1).is_multiple_of(SILENT) { self.still_there(&e).await; }
                    return Err(e);
                }
            }
        }
    }

    fn slow_down(&self, at: Instant, status: u16, ask: Option<Duration>) {
        let Some(s) = self.pace.slow_down(at, ask, Trouble::Busy) else { return };
        if s.over && !self.gone.swap(true, Relaxed) { self.warn(&format!("the server answers {status}, and waiting does not help; stopping here. Try again later with a low --rate")); }
        else if !s.over && (s.first || s.pause > Duration::from_secs(4)) { self.warn(&format!("the server answers {status}; {s}")); }
    }
    fn warn(&self, text: &str) { self.bar.suspend(|| ui::warn(&ui::clean(text))); }

    /// Many failures in a row may be due to the paths, for example when a
    /// firewall cuts them off. Then the start page still gets an answer.
    async fn still_there(&self, e: &Fail) {
        let req = self.client.request(&self.to, "GET", b"/", &self.headers, b"");
        for _ in 0..3 {
            self.pace.turn().await;
            match Session::new(&self.client).send(&self.to, &req, Want { head: false, cap: 1 << 10, skip: true }).await {
                Ok(_) => return,
                Err(e) if matches!(e.why, Why::Timeout | Why::Filtered) => break,
                Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
            // The server may refuse new connections only, and still answer on the others.
            if self.silent.load(Relaxed) < SILENT { return; }
        }
        if !self.gone.swap(true, Relaxed) { self.warn(&format!("the target no longer answers ({}), stopping here", e.text)); }
    }

    /// Ask for the start page and follow redirects as long as they stay on this host.
    async fn visit(&self, start: &str) -> Result<Visit, Fail> {
        let (mut to, mut target) = (self.to.clone(), start.to_string());
        let mut v = Visit { hops: vec![], away: None };
        loop {
            let url = to.url() + &target;
            let page = match self.send(&to, "GET", &target, &[]).await {
                Ok(p) => p,
                Err(e) if v.hops.is_empty() => return Err(e),
                Err(e) => { v.away = Some((url, format!("It does not answer: {e}"))); return Ok(v); }
            };
            let next = Some(page.header("location")).filter(|l| page.status / 100 == 3 && !l.is_empty()).and_then(|l| Url::parse(&url).ok()?.join(&l).ok());
            v.hops.push(Hop { to: to.clone(), url, page });
            let Some(next) = next else { return Ok(v) };
            match origin(&next) {
                Some(o) if same_site(&o.host, &to.host) => {
                    if v.hops.len() > 5 { v.away = Some((next.to_string(), "The redirects go in circles, or on for too long.".into())); return Ok(v); }
                    to = o;
                    target = next.path().to_string() + &next.query().map(|q| format!("?{q}")).unwrap_or_default();
                }
                other => {
                    let why = if other.is_some() { "That is another host, so only this one was checked. Scan that name as well; it may have to go into /etc/hosts first." } else { "That is no web address." };
                    v.away = Some((next.to_string(), why.into()));
                    return Ok(v);
                }
            }
        }
    }

    /// Whether everything on this server is redirected to `other`, not just the start page.
    async fn moved_to(&self, other: &Origin) -> bool {
        let Ok(p) = self.send(&self.to, "GET", &format!("/{}", random()), &[]).await else { return false };
        p.status / 100 == 3 && Url::parse(&self.to.url()).ok().and_then(|u| u.join(&p.header("location")).ok()).and_then(|u| origin(&u)).as_ref() == Some(other)
    }
}

fn origin(u: &Url) -> Option<Origin> {
    let tls = match u.scheme() { "http" => false, "https" => true, _ => return None };
    Some(Origin { tls, host: u.host_str()?.trim_matches(['[', ']']).into(), port: u.port_or_known_default()? })
}

/// `example.com` and `www.example.com` are the same site, on any port.
fn same_site(a: &str, b: &str) -> bool {
    let bare = |h: &str| { let h = h.to_ascii_lowercase(); h.strip_prefix("www.").map(String::from).unwrap_or(h) };
    bare(a) == bare(b)
}

/// The directory of a URL path, without the final slash. A last name without an
/// extension, as in `/app`, counts as a directory.
fn directory(target: &str) -> String {
    let path = target.split('?').next().unwrap_or_default().trim_end_matches('/');
    match path.rsplit_once('/') {
        Some((dir, name)) if name.contains('.') || target.split('?').next().is_some_and(|p| p.len() == path.len()) && target.contains('?') => dir.into(),
        _ => path.into(),
    }
}

/// A name that cannot exist.
fn random() -> String { std::iter::repeat_with(fastrand::alphanumeric).take(14).collect::<String>().to_lowercase() }

/// Today as `YYYY-MM-DD`.
fn today() -> String { crate::report::now().chars().take(10).collect() }

pub async fn run(a: &WebArgs) -> Result<Report> {
    let started = Instant::now();
    // Mistakes in the user's own files should show before the first request.
    let own = a.checks.iter().map(|p| custom::load(p)).collect::<Result<Vec<_>>>()?.concat();
    let (mut cx, start) = Ctx::new(a)?;
    let mut rep = Report::new("web", &cx.url(&start));
    let visit = until_stop(cx.visit(&start)).await;
    rep.seconds = started.elapsed().as_secs_f64();
    let Some(visit) = visit else { return Ok(rep) };
    let visit = visit.with_context(|| format!("cannot reach {}", ui::clean(&cx.url(&start))))?;

    ui::section(&ui::clean(&cx.url(&start)));
    for h in &visit.hops {
        let to = ui::short(&h.page.header("location"), 200);
        println!("{}", ui::dim(&format!("{} {} {}", h.page.status, ui::short(&h.page.header("server"), 100), if to.is_empty() { h.page.title() } else { format!("-> {to}") })));
    }
    let first = visit.hops.first().map_or(0, |h| h.page.status);
    cx.normal.store(first, Relaxed);
    if let Some(last) = visit.hops.last() && last.to != cx.to && until_stop(cx.moved_to(&last.to)).await == Some(true) {
        ui::info(&format!("everything here is redirected to {}, so the checks go there", ui::clean(&last.to.url())));
        cx.to = last.to.clone();
    }
    let (found, missing) = passive::judge(&visit, &today(), &mut lock(&cx.techs));
    *lock(&cx.findings) = found;
    *lock(&cx.missing) = missing;

    let todo = paths::plan(&cx);
    cx.bar = ui::bar((todo.len() + own.len() + 5) as u64, "web checks");
    let cx = Arc::new(cx);
    let mut set = tokio::task::JoinSet::new();
    // Results are kept in `cx`, so all of this can simply be dropped on Ctrl-C.
    macro_rules! go { ($cx:ident, $work:expr) => {{ let $cx = cx.clone(); set.spawn(async move { $work.await; $cx.bar.inc(1); }); }}; }
    go!(cx, active::robots(&cx));
    go!(cx, active::security_txt(&cx));
    go!(cx, active::methods(&cx));
    go!(cx, active::cors(&cx));
    go!(cx, active::errors(&cx));
    for t in todo { go!(cx, paths::check(&cx, t)); }
    for c in own { go!(cx, custom::check(&cx, c)); }
    until_stop(async {
        while let Some(r) = set.join_next().await {
            if let Err(e) = r && e.is_panic() { std::panic::resume_unwind(e.into_panic()); }
        }
        // A firewall that locks the scanner out midway makes everything after that look clean.
        if matches!(first, 200..=399) && !cx.gone.load(Relaxed) && let Some(h) = visit.hops.first() {
            let now = cx.send(&h.to, "GET", &start, &[]).await;
            let what = match now { Ok(p) if p.status < 400 => return, Ok(p) => format!("answers {}", p.status), Err(e) => format!("no longer answers ({e})") };
            cx.add(Finding::new(Info, "scan", "The scan was probably blocked", format!("At the end the start page {what}; before it was {first}. Later checks may have missed something."), "").fix("Allow the address of the scanner, or repeat the scan with a low --rate."));
        }
    }).await;
    set.shutdown().await;
    cx.bar.finish_and_clear();

    let mut out = std::mem::take(&mut *lock(&cx.findings));
    let techs = std::mem::take(&mut *lock(&cx.techs));
    let day = today();
    for (t, v) in &techs { if !v.is_empty() { out.extend(known::version_findings(t, v, &day, "")); } }
    if !techs.is_empty() { out.push(Finding::new(Info, "tech", "Technologies", techs.iter().map(|(t, v)| format!("{t} {v}").trim().to_string()).collect::<Vec<_>>().join(", "), "")); }
    let missing = std::mem::take(&mut *lock(&cx.missing));
    if !missing.is_empty() { out.push(Finding::new(Info, "headers", "Optional hardening missing", missing.join(", "), "").fix("Worth adding where they fit; none of them is a weakness by itself.")); }
    let lost = cx.lost.load(Relaxed);
    if lost > 0 {
        let why = format!("{lost} of {} requests got no answer, so something may be missing (last: {})", cx.asked.load(Relaxed), ui::short(&lock(&cx.last_error), 160));
        ui::warn(&why);
        out.push(Finding::new(Info, "scan", "Incomplete scan", why, ""));
    }

    let mut seen = HashSet::new();
    out.retain(|f| seen.insert((f.title.clone(), f.target.clone(), f.detail.clone())));
    // Tasks finish in any order; the report should not.
    out.sort_by(|a, b| (&a.category, &a.title, &a.target, &a.detail).cmp(&(&b.category, &b.title, &b.target, &b.detail)));
    rep.findings = out;
    rep.interrupted |= cx.gone.load(Relaxed);
    rep.sort();
    for f in &rep.findings { println!("{}", f.show()); }
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    ui::info(&format!("{}: {} requests in {:.2}s", rep.summary(), cx.pace.sent(), rep.seconds));
    Ok(rep)
}

/// Findings of one place, with the URL filled in.
struct Out<'a> { list: Vec<Finding>, at: &'a str }
impl Out<'_> {
    fn add(&mut self, sev: Severity, category: &str, title: impl AsRef<str>, detail: impl AsRef<str>, fix: &str) {
        let f = Finding::new(sev, category, title, detail, self.at);
        self.list.push(if fix.is_empty() { f } else { f.fix(fix) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn places() {
        for (url, dir) in [("/", ""), ("/app", "/app"), ("/app/", "/app"), ("/app/index.php", "/app"), ("/index.php?x=/a.b/", ""), ("/a/view?id=1", "/a"), ("/a/?id=1", "/a")] { assert_eq!(directory(url), dir, "{url}"); }
        assert!(same_site("www.a.example", "A.example") && !same_site("a.example", "b.a.example"));
        let o = origin(&Url::parse("https://[::1]:8443/x").unwrap()).unwrap();
        assert_eq!((o.url(), today().len()), ("https://[::1]:8443".into(), 10));
        assert!(today().as_str() > "2026-01-01");
    }
}

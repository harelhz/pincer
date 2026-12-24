//! Fuzzing one URL: learn what "not found" looks like, then try every word.
use super::noise::{Noise, Probe};
use super::rules::{Filter, Sample};
use super::template::Shot;
use super::words::{Lists, extensions};
use super::FuzzArgs;
use crate::http::pace::{Pace, Trouble, retry_after};
use crate::http::raw::{Client, Fail, Reply, Session, Want, Why, split, unescape};
use crate::http::until_stop;
use crate::report::Hit;
use crate::{stop, ui};
use anyhow::Result;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// ffuf's limit, so that sizes and counts agree with it.
const BODY_CAP: usize = 5 << 20;
/// Rules for "not found" pages that one job learns at most.
const RULES: usize = 24;
/// How often words are tried again at the end if the server was too busy for them.
const ROUNDS: usize = 4;

/// What all jobs of one run share.
pub struct Run {
    client: Arc<Client>,
    pace: Pace,
    filter: Filter,
    lists: Arc<Lists>,
    follow: bool,
    ext: Vec<String>,
    /// All words are numbers, so words that cannot exist must be numbers as well.
    numeric: bool,
    errors: AtomicU64,
    hidden: AtomicU64,
    gone: AtomicBool,
    last_error: Mutex<String>,
}

impl Run {
    pub fn new(a: &FuzzArgs, client: Arc<Client>, lists: Arc<Lists>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            client, pace: Pace::new(a.rate, a.threads), filter: Filter::new(a)?, follow: a.follow, ext: extensions(&a.ext), numeric: lists.sets.iter().all(|s| s.numeric()), lists,
            errors: AtomicU64::new(0), hidden: AtomicU64::new(0), gone: AtomicBool::new(false), last_error: Mutex::default(),
        }))
    }
    pub fn gave_up(&self) -> bool { self.gone.load(Relaxed) }
    pub fn summary(&self, secs: f64) -> String {
        let (n, errors, hidden) = (self.pace.sent(), self.errors.load(Relaxed), self.hidden.load(Relaxed));
        let mut s = format!("{n} requests in {secs:.2}s ({:.0} req/s), {errors} errors", n as f64 / secs.max(1e-6));
        let why = self.last_error.lock().map(|e| e.clone()).unwrap_or_default();
        if errors > 0 && !why.is_empty() { s += &format!(" (last: {})", ui::short(&why, 160)); }
        if hidden > 0 { s += &format!(", {hidden} catch-all answers hidden (--no-ac shows them)"); }
        if self.pace.slowed() { s += ", slowed down for the server"; }
        s
    }
}

pub struct Job {
    run: Arc<Run>,
    shot: Shot,
    /// Number of the sniper position, if there are several.
    position: Option<usize>,
    noise: RwLock<Vec<Known>>,
    /// Endings that a server may treat in its own way, such as `.php`.
    tails: Vec<String>,
    /// When random words were last compared with the rules in `noise`.
    checked: tokio::sync::Mutex<Instant>,
    /// Status codes of answers to random words: a server that says 503 to everything is not busy.
    codes: Vec<u16>,
    /// Random words got an answer, so having none is an exception.
    alive: bool,
    bar: indicatif::ProgressBar,
    next: AtomicUsize,
    hits: Mutex<Vec<Hit>>,
    found: AtomicUsize,
    dirs: Mutex<Vec<Vec<u8>>>,
    later: Mutex<Vec<usize>>,
}

/// A rule and the answer it comes from.
struct Known { rule: Noise, from: Probe }

/// One worker and its connection.
struct Hand { id: usize, session: Session, buf: Vec<u8> }

struct Answer { reply: Reply, busy: bool, first_hop: Option<Vec<u8>>, landed: Option<String> }

fn push<T>(m: &Mutex<Vec<T>>, v: T) { m.lock().unwrap_or_else(|e| e.into_inner()).push(v); }
fn take<T>(m: &Mutex<Vec<T>>) -> Vec<T> { std::mem::take(&mut m.lock().unwrap_or_else(|e| e.into_inner())) }

impl Job {
    pub fn new(run: &Arc<Run>, shot: Shot, position: Option<usize>) -> Self {
        Self {
            run: run.clone(), shot, position, noise: RwLock::default(), tails: vec![], checked: tokio::sync::Mutex::new(Instant::now()), codes: vec![], alive: false, bar: indicatif::ProgressBar::hidden(), next: AtomicUsize::new(0),
            hits: Mutex::default(), found: AtomicUsize::new(0), dirs: Mutex::default(), later: Mutex::default(),
        }
    }

    /// Random words, all different and too long to exist.
    fn random(&self, n: usize, tail: &str) -> Vec<Vec<u8>> {
        self.run.lists.sets.iter().enumerate().map(|(i, s)| {
            let c = || if self.run.numeric { fastrand::digit(10) } else { fastrand::alphanumeric() } as u8;
            let mut w: Vec<u8> = std::iter::repeat_with(c).take(n + i).collect();
            if self.run.numeric { w[0] = b'7'; }
            // Extensions belong to FUZZ alone.
            if s.key == "FUZZ" || !tail.starts_with('.') { w.extend_from_slice(tail.as_bytes()); }
            w
        }).collect()
    }

    /// Ask for things that cannot exist. Fails if the target cannot be reached at all.
    pub async fn calibrate(&mut self, a: &FuzzArgs) -> Result<()> {
        let mut tails = vec![String::new()];
        if !a.no_ac {
            if !self.run.numeric { tails.push("/".into()); }
            tails.extend(self.run.ext.iter().map(|e| format!(".{e}")));
        }
        let mut s = self.hand(0);
        for (i, tail) in tails.iter().enumerate() {
            let mut p = self.probe(&mut s, 9 + i, tail).await;
            // Much depends on whether random words get an answer, so one that got lost must not decide it.
            for n in [10, 11] { if i == 0 && matches!(&p, Err(e) if e.why == Why::Closed) { p = self.probe(&mut s, n, tail).await; } }
            let p = match p {
                Ok(p) => p,
                // With a keyword in the host or port, or a server that hangs up on unknown hosts, no answer is normal.
                Err(e) if !self.alive && self.shot.origin().is_some() && e.why != Why::Closed => return Err(e.into()),
                Err(_) if i == 0 => { ui::warn("no answer to random words, so nothing is filtered automatically"); return Ok(()); }
                Err(_) => continue,
            };
            self.alive = true;
            self.codes.push(p.sample.status);
            // Catch-all redirects matter even if they are not shown: recursion must not take them for directories.
            if a.no_ac || !(self.shown(&p) || p.sample.status / 100 == 3) || self.fits(&p) { continue; }
            self.learn(&mut s, p, 21 + i, tail).await;
            for n in 30..34 {
                if !self.noise.read().is_ok_and(|n| n.last().is_some_and(|n| n.rule.stretches())) { break; }
                let Ok(p) = self.probe(&mut s, n + i, tail).await else { break };
                self.stretch(&p);
            }
        }
        self.tails = if a.no_ac { vec![] } else { tails };
        Ok(())
    }

    fn shown(&self, p: &Probe) -> bool { self.run.filter.shows(&p.sample, &p.reply) }
    fn fits(&self, p: &Probe) -> bool { self.hidden(&p.sample, &p.reply, &p.words.iter().map(Vec::as_slice).collect::<Vec<_>>()) }

    /// Hide answers like this one from now on, if another random word gets one like it. A single one may
    /// have found something by chance, for example a page for all names that begin with the same letter.
    async fn learn(&self, s: &mut Hand, p: Probe, n: usize, tail: &str) -> bool {
        let mut seen = vec![p];
        for n in [n, n + 9, n + 18] {
            let Ok(q) = self.probe(s, n, tail).await else { continue };
            let pair = seen.iter().position(|p| p.alike(&q));
            seen.push(q);
            if let Some(i) = pair { seen.swap(0, i); seen.drain(1..seen.len() - 1); break; }
        }
        let rule = match &seen[..] {
            [p] => Noise::learn(p, p),
            // No two are alike, so all that is left to go by is the status.
            [.., p, q] if p.sample.status == q.sample.status => Noise::learn(p, q),
            _ => return false,
        };
        let Some(from) = seen.pop() else { return false };
        if self.shown(&from) { self.bar.suspend(|| ui::info(&format!("hiding answers like those to random words: {}", rule.describe(&self.run.lists.keys())))); }
        self.noise.write().unwrap_or_else(|e| e.into_inner()).push(Known { rule, from });
        true
    }

    /// Widen the rules that `p` fits. False if they did not change.
    fn stretch(&self, p: &Probe) -> bool {
        let words: Vec<_> = p.words.iter().map(Vec::as_slice).collect();
        let mut all = self.noise.write().unwrap_or_else(|e| e.into_inner());
        let mut news = false;
        for n in all.iter_mut().filter(|n| n.rule.stretches() && n.rule.hides(&p.sample, &p.reply, &words)) { news |= n.rule.stretch(p); }
        news
    }

    /// The answer looks much like the one to random words, but not quite. Either it is a find, or random
    /// words get other answers by now, for example because a clock moved on or a firewall stepped in.
    async fn outdated(&self, s: &mut Hand, sample: &Sample, r: &Reply, words: &[&[u8]]) -> bool {
        let at = Instant::now();
        let mut checked = self.checked.lock().await;
        if self.hidden(sample, r, words) { return true; }
        // One look at the server serves everyone who waited for it.
        if *checked >= at || self.noise.read().map_or(0, |n| n.len()) >= RULES { return false; }
        let tail = self.tails.iter().filter(|t| words.iter().any(|w| w.ends_with(t.as_bytes()))).max_by_key(|t| t.len()).map_or("", |t| t.as_str());
        // If a random word surprises as well, then the rules are not good enough to judge by them.
        for _ in 0..8 {
            let now = Instant::now();
            let Ok(p) = self.probe(s, 12, tail).await else { return false };
            let news = if self.fits(&p) { self.stretch(&p) } else if self.shown(&p) || p.sample.status / 100 == 3 { self.relearn(s, p, tail).await } else { false };
            *checked = now;
            if self.hidden(sample, r, words) { return true; }
            if !news { return false; }
        }
        false
    }

    /// What changes with time shows best when an old and a new answer are compared.
    async fn relearn(&self, s: &mut Hand, p: Probe, tail: &str) -> bool {
        let rule = self.noise.read().ok().and_then(|n| n.iter().find(|n| n.rule.resembles(&p.sample)).map(|n| Noise::learn(&n.from, &p)));
        match rule {
            Some(rule) => { self.noise.write().unwrap_or_else(|e| e.into_inner()).push(Known { rule, from: p }); true }
            None => self.learn(s, p, 25, tail).await,
        }
    }

    fn hand(&self, id: usize) -> Hand { Hand { id, session: Session::new(&self.run.client), buf: Vec::new() } }

    async fn probe(&self, s: &mut Hand, n: usize, tail: &str) -> Result<Probe, Fail> {
        let words = self.random(n, tail);
        let a = self.ask(s, &words.iter().map(Vec::as_slice).collect::<Vec<_>>()).await?;
        Ok(Probe { words, sample: Sample::of(&a.reply), reply: a.reply })
    }

    fn hidden(&self, s: &Sample, r: &Reply, words: &[&[u8]]) -> bool { self.noise.read().is_ok_and(|n| n.iter().any(|n| n.rule.hides(s, r, words))) }

    /// Try all words, and at the end again those that got no proper answer.
    pub async fn run(mut self, threads: usize) -> (Vec<Hit>, Vec<(Vec<u8>, Shot)>) {
        let total = self.run.lists.total();
        self.bar = ui::bar(total as u64, "fuzzing");
        let job = Arc::new(self);
        job.pass(threads.min(total), 0, None).await;
        let left = total - job.next.load(Relaxed).min(total);
        if job.run.gave_up() && left > 0 { ui::warn(&format!("{left} of {total} words were not tried")); }
        for round in 1..=ROUNDS {
            if stop::requested() || job.run.gave_up() { break; }
            let mut later = take(&job.later);
            if later.is_empty() { break; }
            later.sort_unstable();
            job.pass(later.len().min(threads).min(8 >> round).max(1), round, Some(Arc::new(later))).await;
        }
        job.run.errors.fetch_add(take(&job.later).len() as u64, Relaxed);
        job.bar.finish_and_clear();
        let dirs = take(&job.dirs).into_iter().filter_map(|d| { let s = job.shot.under(&d)?; Some((d, s)) }).collect();
        (take(&job.hits), dirs)
    }

    async fn pass(self: &Arc<Self>, threads: usize, round: usize, again: Option<Arc<Vec<usize>>>) {
        self.next.store(0, Relaxed);
        let mut set = tokio::task::JoinSet::new();
        for id in 0..threads { set.spawn(self.clone().work(id, round, again.clone())); }
        // Hits are kept in the job, so the tasks can simply be dropped on Ctrl-C.
        until_stop(async {
            while let Some(r) = set.join_next().await {
                if let Err(e) = r && e.is_panic() { std::panic::resume_unwind(e.into_panic()); }
            }
        }).await;
        set.shutdown().await;
    }

    async fn work(self: Arc<Self>, id: usize, round: usize, again: Option<Arc<Vec<usize>>>) {
        let total = self.run.lists.total();
        let count = again.as_ref().map_or(total, |v| v.len());
        let mut s = self.hand(id);
        let mut words = Vec::new();
        while !stop::requested() && !self.run.gave_up() {
            if !self.may_run(id) {
                // Make room for the others, but stand by in case the pace picks up again.
                s = self.hand(id);
                if self.next.load(Relaxed) >= count { return; }
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            let n = self.next.fetch_add(1, Relaxed);
            let i = match &again { Some(v) => v.get(n).copied(), None => (n < total).then_some(n) };
            let Some(i) = i else { return };
            self.run.lists.get(i, &mut words);
            let got = self.ask(&mut s, &words).await;
            // A slow or overloaded server is no reason to lose a result.
            let hope = round == 0 || round < ROUNDS && self.run.pace.slowed();
            let retry = hope && self.alive && match &got { Ok(a) => a.busy, Err(e) => e.why != Why::NotHttp };
            if retry {
                push(&self.later, i);
                // If the server does not take this connection, the others need the words more.
                if self.run.pace.slowed() && matches!(&got, Err(e) if !e.reused) { tokio::time::sleep(Duration::from_millis(100)).await; }
                continue;
            }
            self.bar.inc(1);
            match got {
                Ok(a) => {
                    // One page that says 503 is just broken. If many did, it says nothing about this one.
                    if a.busy && (a.reply.status == 429 || self.run.pace.slowed()) { self.count_error(&format!("the server still answers {}", a.reply.status)); }
                    self.judge(&mut s, a, &words).await;
                }
                Err(e) => self.count_error(&e.text),
            }
        }
    }

    fn count_error(&self, why: &str) {
        self.run.errors.fetch_add(1, Relaxed);
        self.note(why);
    }
    fn note(&self, why: &str) { if let Ok(mut l) = self.run.last_error.lock() { *l = why.into(); } }

    async fn judge(&self, hand: &mut Hand, a: Answer, words: &[&[u8]]) {
        let r = &a.reply;
        let s = Sample::of(r);
        let shown = self.run.filter.shows(&s, r);
        let to = a.first_hop.as_deref().or(r.header("location"));
        if !shown && to.is_none() { return; }
        let mut hidden = self.hidden(&s, r, words);
        if !hidden && !self.tails.is_empty() {
            // Many hits are a reason to look again, too.
            let many = { let n = self.found.load(Relaxed); n >= 16 && n.is_power_of_two() };
            if many || self.noise.read().is_ok_and(|n| n.iter().any(|n| n.rule.resembles(&s))) { hidden = self.outdated(hand, &s, r, words).await; }
        }
        if hidden {
            if shown { self.run.hidden.fetch_add(1, Relaxed); }
            return;
        }
        // Directories are worth a visit even if their redirect is filtered.
        let path = self.shot.path(words);
        if let Some(d) = directory(&path, to.unwrap_or_default()).or_else(|| (shown && path.ends_with(b"/")).then(|| path.clone())).filter(|d| climbs_down(d)) { push(&self.dirs, d); }
        if !shown { return; }
        let mut input = words.iter().map(|w| readable(w)).collect::<Vec<_>>().join(" ");
        if let Some(n) = self.position.filter(|_| !self.shot.url_shows(words.len())) { input += &format!(" (position {n})"); }
        let hit = Hit {
            input, url: self.shot.url(words), status: s.status, size: s.size, words: s.words, lines: s.lines, ms: s.ms,
            // What is still a redirect names its goal, even after some were followed.
            redirect: r.header("location").filter(|_| s.status / 100 == 3).map(|l| String::from_utf8_lossy(l).into_owned()).or(a.landed).map(|l| ui::clean(&l)).filter(|l| !l.is_empty()),
        };
        ui::line(&self.bar, &row(&hit, self.shot.url_shows(words.len()), r.state == crate::http::raw::Body::Cut));
        push(&self.hits, hit);
        self.found.fetch_add(1, Relaxed);
    }

    fn may_run(&self, id: usize) -> bool { id < self.run.pace.workers() }

    /// Send one request until there is an answer: twice if there is none, and
    /// more often if the server asks us to slow down.
    async fn ask(&self, s: &mut Hand, words: &[&[u8]]) -> Result<Answer, Fail> {
        let to = self.shot.build(&self.run.client, words, &mut s.buf).map_err(|e| Fail { why: Why::Unreachable, text: format!("{e:#}"), reused: false })?;
        let want = Want { head: self.shot.is_head(), cap: BODY_CAP, skip: true };
        let mut tries = 0;
        loop {
            self.run.pace.turn().await;
            let at = Instant::now();
            tries += 1;
            match s.session.send(&to, &s.buf, want).await {
                Ok(r) => {
                    if !self.busy(r.status) {
                        self.run.pace.answered(at);
                        return Ok(if self.run.follow { self.chase(&mut s.session, r, &to, words).await } else { Answer { reply: r, busy: false, first_hop: None, landed: None } });
                    }
                    // One page that says 503 may just be broken; many of them are a sign.
                    let slow = r.status == 429 || self.run.pace.failed();
                    if slow { self.slow_down(at, retry_after(r.header("retry-after")), Trouble::Busy, &format!("the server answers {}", r.status)); }
                    if tries >= if slow { 6 } else { 2 } || !self.may_run(s.id) || self.run.gave_up() { return Ok(Answer { reply: r, busy: true, first_hop: None, landed: None }); }
                }
                Err(e) => {
                    if self.alive && !e.reused && self.run.pace.failed() && !self.still_there().await { self.slow_down(at, None, Trouble::Lost, &e.text); }
                    // Silence is not worth the same wait again right away; `later` is soon enough.
                    if self.alive && matches!(e.why, Why::Timeout | Why::Filtered) || self.run.gave_up() { self.note(&e.text); return Err(e); }
                    // Where no answer is normal, only a connection that went stale is worth another try.
                    if tries >= 2 || !(self.alive || e.reused || self.codes.is_empty() && self.shot.origin().is_some() && e.why != Why::Closed) { return Err(e); }
                }
            }
        }
    }

    /// Statuses that mean "too many requests", unless random words get them as well or the user looks for them.
    fn busy(&self, status: u16) -> bool { matches!(status, 429 | 503) && !self.run.filter.names(status) && !self.codes.contains(&status) }

    fn slow_down(&self, at: Instant, ask: Option<Duration>, trouble: Trouble, why: &str) {
        let Some(s) = self.run.pace.slow_down(at, ask, trouble) else { return };
        let text = match trouble {
            Trouble::Lost if s.over => format!("the target no longer answers ({why}), stopping here"),
            Trouble::Busy if s.over => format!("{why}, and waiting does not help; stopping here. Try again later with a low --rate"),
            _ if !s.first && s.pause < Duration::from_secs(4) => return,
            Trouble::Lost => format!("many requests fail ({why}); {s}"),
            Trouble::Busy => format!("{why}; {s}"),
        };
        if s.over && self.run.gone.swap(true, Relaxed) { return; }
        self.bar.suspend(|| ui::warn(&ui::clean(&text)));
    }

    /// Failures in bulk may be due to the words, for example when a firewall
    /// cuts off path traversal. Then a harmless word still gets its answer.
    async fn still_there(&self) -> bool {
        let words = self.random(12, "");
        let words: Vec<_> = words.iter().map(Vec::as_slice).collect();
        let mut buf = Vec::new();
        let Ok(to) = self.shot.build(&self.run.client, &words, &mut buf) else { return true };
        self.run.pace.turn().await;
        Session::new(&self.run.client).send(&to, &buf, Want { head: self.shot.is_head(), cap: 1 << 10, skip: true }).await.is_ok()
    }

    /// Follow redirects. If one leads to a place that does not answer, the redirect itself is the result.
    async fn chase(&self, s: &mut Session, mut r: Reply, to: &crate::http::raw::Origin, words: &[&[u8]]) -> Answer {
        let first_hop = r.header("location").filter(|_| r.status / 100 == 3).map(<[u8]>::to_vec);
        let mut landed = None;
        let mut next = self.shot.trail(to, words);
        for _ in 0..10 {
            let Some(req) = next.step(&self.run.client, &r) else { break };
            self.run.pace.turn().await;
            match s.send(&next.to, &req, Want { head: self.shot.is_head(), cap: BODY_CAP, skip: true }).await {
                Ok(p) => { r = p; landed = Some(next.url()); }
                Err(e) => { self.note(&e.text); break; }
            }
        }
        Answer { reply: r, busy: false, first_hop, landed }
    }
}

/// A word as text. Bytes that are not UTF-8 are written as `\xf1`, so that the report still names the word.
fn readable(w: &[u8]) -> String {
    w.utf8_chunks().map(|c| c.valid().to_string() + &c.invalid().iter().map(|b| format!("\\x{b:02x}")).collect::<String>()).collect()
}

/// `/admin` that redirects to `/admin/` is a directory. The last name must be the same, so `/in` to `/login/` is not.
fn directory(path: &[u8], to: &[u8]) -> Option<Vec<u8>> {
    let to = &to[..to.iter().position(|b| b"?#".contains(b)).unwrap_or(to.len())];
    let to = if to.windows(3).any(|w| w == b"://") { split(to).ok()?.target } else { to };
    let last = |p: &[u8]| { let p = p.strip_suffix(b"/").unwrap_or(p); unescape(p.rsplit(|b| *b == b'/').next().unwrap_or_default()) };
    (to.ends_with(b"/") && !path.ends_with(b"/") && !last(path).is_empty() && last(path) == last(to)).then(|| [path, b"/"].concat())
}

/// Recursion goes down only: `/`, `/x/../` and `/x//` would lead in circles.
fn climbs_down(dir: &[u8]) -> bool {
    let mut names = dir.split(|b| *b == b'/').skip(1).peekable();
    while let Some(n) = names.next() {
        if names.peek().is_none() { return n.is_empty() && dir.len() > 1; }
        if n.is_empty() || matches!(&unescape(n)[..], b"." | b"..") { return false; }
    }
    false
}

fn row(h: &Hit, url_shows: bool, cut: bool) -> String {
    let code = h.status.to_string();
    let code = match h.status / 100 { 2 => ui::green(&code), 3 => ui::cyan(&code), 4 => ui::yellow(&code), _ => ui::red(&code) };
    let mut what = ui::clean(&h.url);
    // Several hits may share one URL.
    if !url_shows { what += &format!("  {}", ui::bold(&format!("[{}]", ui::clean(&h.input)))); }
    if let Some(r) = &h.redirect { what += &ui::dim(&format!(" → {r}")); }
    if cut { what += &ui::dim(" (incomplete)"); }
    format!("{code}    {:>9} {:>7} {:>6} {:>5}ms  {what}", h.size, h.words, h.lines, h.ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directories() {
        let d = |p: &str, to: &str| directory(p.as_bytes(), to.as_bytes()).map(|d| String::from_utf8(d).unwrap());
        assert_eq!(d("/admin", "http://h/admin/").as_deref(), Some("/admin/"));
        assert_eq!(d("/a%20b", "/a b/").as_deref(), Some("/a%20b/"));
        assert_eq!(d("/x/sub", "sub/?a=/").as_deref(), Some("/x/sub/"));
        for (p, to) in [("/in", "/login/"), ("/h", "http://h/"), ("/admin", "/login"), ("/a/", "/a/"), ("/admin", "")] { assert_eq!(d(p, to), None, "{p} {to}"); }
    }
    #[test]
    fn words_stay_recognizable() { assert_eq!(readable(b"se\xf1or \xc3\xa9"), "se\\xf1or \u{e9}"); }
    #[test]
    fn recursion_never_climbs() {
        for good in ["/a/", "/a/b.c/"] { assert!(climbs_down(good.as_bytes()), "{good}"); }
        for bad in ["/", "", "/a", "/../", "/a/%2e%2e/", "/a//", "/a/./b/"] { assert!(!climbs_down(bad.as_bytes()), "{bad}"); }
    }
}

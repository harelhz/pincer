//! linpeas-style audit.
//!
//! Every section runs in its own thread, next to a single walk of the file
//! system that feeds all file checks, and hands over each finding as soon as
//! it has it. A dead mount or a hanging sudo therefore costs no more than the
//! rest of its own section, and Ctrl-C keeps what was found so far.
use crate::report::{Finding, Report, Severity::{self, *}};
use crate::{stop, ui};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

mod access;
mod cron;
mod elf;
mod files;
mod gtfo;
mod kernel;
mod procs;
mod rank;
mod secrets;
mod shell;
mod sudo;
mod suid;
mod system;
mod units;
mod user;
mod walk;
mod ways;
mod writable;

use access::Me;

#[derive(Clone, Debug, Default)]
pub struct Opts {
    /// Print discovered secrets in full.
    pub show_secrets: bool,
    /// Watch for processes of other users this long, to catch hidden cron jobs.
    pub watch: Option<Duration>,
    /// Leave out the search for secrets in files.
    pub fast: bool,
}

pub fn run(show: bool) -> Report { run_with(&Opts { show_secrets: show, ..Default::default() }) }

pub fn run_with(o: &Opts) -> Report {
    let started = Instant::now();
    // The report holds passwords, so files made from here on are for our eyes only.
    // SAFETY: umask only sets a number and cannot fail.
    unsafe { libc::umask(0o077) };
    let cx = Arc::new(Ctx { me: Me::load(), show: o.show_secrets, fast: o.fast });
    let mut rep = Report::new("peas", access::read("/proc/sys/kernel/hostname").trim());
    if cx.me.uid == 0 { ui::warn("already root: checks for write access are skipped because everything is writable"); }

    let watch = o.watch.map(|d| Section::start("Process watch", &cx, move |cx, out| procs::watch(cx, out, d)));
    let quick: [(&'static str, Check); 8] = [
        ("System", system::check), ("User and groups", user::check), ("Sudo and doas", sudo::check), ("Sensitive files", files::check),
        ("Cron", cron::check), ("Systemd", units::check), ("Processes", procs::check), ("Network", procs::network),
    ];
    let quick = quick.map(|(title, f)| Section::start(title, &cx, f));
    let walk = walk::start(&cx);

    let mut leads = Vec::new();
    for s in quick { leads.extend(s.finish(false)); }
    for s in walk { leads.extend(s.finish(true)); }
    if let Some(s) = watch {
        if !stop::requested() { ui::info("watching processes, press Ctrl-C to stop early"); }
        leads.extend(s.finish(false));
    }

    let top = rank::sort(&mut leads);
    rank::show(&top);
    rep.findings = leads.into_iter().map(|l| l.f).collect();
    rep.sort();
    rep.interrupted |= stop::requested();
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    ui::info(&format!("{} in {:.2}s", rep.summary(), rep.seconds));
    rep
}

type Check = fn(&Ctx, &Section);

/// What every check needs to know.
struct Ctx { me: Me, show: bool, fast: bool }

/// How soon a finding pays off. Decides the order among equally severe ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum When {
    /// Works right away.
    Now,
    /// Within minutes or a day, without our doing.
    Soon,
    /// At the next restart, login or package update.
    Later,
    /// Only if a guess holds, such as a version or a reused password.
    Maybe,
}

/// A finding plus what the ranking needs to know about it.
#[derive(Clone, Debug)]
struct Lead {
    f: Finding,
    when: When,
    /// The thing under our control. Findings about the same thing are listed once at the end.
    about: String,
}

impl Lead {
    fn new(sev: Severity, category: &str, title: impl AsRef<str>, detail: impl AsRef<str>, target: impl AsRef<str>) -> Self {
        let when = if sev == Critical { When::Now } else { When::Maybe };
        Self { about: ui::clean(target.as_ref()), f: Finding::new(sev, category, title, detail, target), when }
    }
    fn fix(mut self, advice: impl AsRef<str>) -> Self { self.f = self.f.fix(advice); self }
    fn when(mut self, w: When) -> Self { self.when = w; self }
    fn about(mut self, what: impl AsRef<Path>) -> Self { self.about = ui::clean(&what.as_ref().to_string_lossy()); self }
}

/// Results of one part of the audit, filled by its own thread or threads.
struct Section {
    title: &'static str,
    bag: Mutex<Bag>,
    done: AtomicBool,
    started: Instant,
    /// Milliseconds after `started` of the last sign of life.
    beat: AtomicU64,
}

#[derive(Default)]
struct Bag { leads: Vec<Lead>, per_dir: HashMap<(String, Severity), usize>, kept: BTreeMap<Severity, usize>, left_out: usize }

/// Most results to keep per directory and severity, and per severity. A tree
/// with a million writable files must not push out anything else, or fill the memory.
const PER_DIR: usize = 100;
const PER_SEVERITY: usize = 5000;
/// A section that shows no progress for this long is left behind.
const PATIENCE: Duration = Duration::from_secs(10);

/// A path as one word of a shell command. The name of a file may be a trap for whoever pastes the advice.
fn quoted(p: &str) -> String {
    let p = ui::clean(p);
    if !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+:@%".contains(c)) { p } else { format!("'{}'", p.replace('\'', r"'\''")) }
}

/// Take a lock even if another thread died while holding it: the data is only a list of results.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(PoisonError::into_inner) }

impl Section {
    fn new(title: &'static str) -> Self { Self { title, bag: Mutex::default(), done: AtomicBool::new(false), started: Instant::now(), beat: AtomicU64::new(0) } }

    /// Run a check in a thread of its own. The thread is not joined: it may be stuck in a dead file system.
    fn start(title: &'static str, here: &Arc<Ctx>, f: impl FnOnce(&Ctx, &Section) + Send + 'static) -> Arc<Self> {
        let s = Arc::new(Self::new(title));
        let job = Arc::new(Mutex::new(Some(f)));
        let theirs = job.clone();
        let (out, done, cx) = (s.clone(), Finisher(vec![s.clone()]), here.clone());
        let run = move || { let _done = done; let f = lock(&theirs).take(); if let Some(f) = f { f(&cx, &out); } };
        // Some shells may not have more than a few processes. Then it runs right here.
        if std::thread::Builder::new().spawn(run).is_err() {
            let f = lock(&job).take();
            if let Some(f) = f { f(here, &s); }
        }
        s
    }

    /// Sign of life, for work that yields nothing for a while.
    fn beat(&self) { self.beat.store(self.started.elapsed().as_millis() as u64, Relaxed); }
    fn silent_for(&self) -> Duration { self.started.elapsed().saturating_sub(Duration::from_millis(self.beat.load(Relaxed))) }

    fn push(&self, l: Lead) {
        self.beat();
        let mut b = lock(&self.bag);
        let sev = l.f.severity;
        let dir = l.f.target.rsplit_once('/').map_or("", |x| x.0).to_string();
        let full = b.kept.get(&sev).is_some_and(|n| *n >= PER_SEVERITY) || !dir.is_empty() && {
            let n = b.per_dir.entry((dir, sev)).or_default();
            *n += 1;
            *n > PER_DIR
        };
        if full { b.left_out += 1; return; }
        *b.kept.entry(sev).or_default() += 1;
        b.leads.push(l);
    }

    /// Wait for the section, print it and hand over its results.
    fn finish(self: Arc<Self>, fold: bool) -> Vec<Lead> {
        static STOPPED: OnceLock<Instant> = OnceLock::new();
        let stuck = loop {
            if self.done.load(Relaxed) { break false; }
            if self.silent_for() > PATIENCE { break true; }
            // After Ctrl-C the checks wind down by themselves; do not wait for one that cannot.
            if stop::requested() && STOPPED.get_or_init(Instant::now).elapsed() > Duration::from_millis(700) { break false; }
            std::thread::sleep(Duration::from_millis(3));
        };
        let mut b = lock(&self.bag);
        let mut leads = std::mem::take(&mut b.leads);
        if stuck { leads.push(Lead::new(Low, "system", "Part of the audit did not finish", format!("{}: a file system or a program does not answer, so results are missing here.", self.title), "")); }
        if b.left_out > 0 { leads.push(Lead::new(Info, "files", format!("{} more results are not listed", b.left_out), "They are in directories that already have many entries here.", "")); }
        drop(b);
        leads.sort_by(|a, b| b.f.severity.cmp(&a.f.severity).then(a.when.cmp(&b.when)));
        if fold { leads.sort_by(|a, b| b.f.severity.cmp(&a.f.severity).then_with(|| a.f.target.cmp(&b.f.target))); }
        ui::section(self.title);
        if leads.is_empty() { println!("{}", ui::dim("nothing found")); }
        if fold { print_folded(&leads); } else { print_all(&leads); }
        leads
    }
}

/// Marks sections as done when dropped.
struct Finisher(Vec<Arc<Section>>);
impl Drop for Finisher {
    fn drop(&mut self) { for s in &self.0 { s.done.store(true, Relaxed); } }
}

/// Print everything, but the same trouble with the same file only three times.
fn print_all(leads: &[Lead]) {
    let mut seen: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for l in leads {
        let n = seen.entry((&l.f.title, &l.about)).or_default();
        *n += 1;
        if *n <= 3 || l.about.is_empty() || l.f.severity == Info { println!("{}", l.f.show()); }
    }
    for ((title, about), n) in seen.iter().filter(|(k, n)| **n > 3 && !k.1.is_empty() && leads.iter().any(|l| l.f.title == k.0 && l.f.severity > Info)) { println!("         {}", ui::dim(&format!("{} more like \"{title}\", also through {about}", n - 3))); }
}

/// Print about five results per directory and kind and only name the rest. The report keeps them all.
fn print_folded(leads: &[Lead]) {
    let mut groups: BTreeMap<(std::cmp::Reverse<Severity>, &str, &str), Vec<&Lead>> = BTreeMap::new();
    for l in leads {
        let f = &l.f;
        // Harmless entries are one group wherever they are.
        let dir = if f.severity == Info { "" } else { f.target.rsplit_once('/').map_or("", |x| x.0) };
        groups.entry((std::cmp::Reverse(f.severity), dir, &f.title)).or_default().push(l);
    }
    for ((_, dir, title), g) in &groups {
        // Naming a single one takes as much room as showing it.
        let show = match g.len() { 0..=6 => 6, _ if dir.is_empty() => 0, _ => 5 };
        for l in g.iter().take(show) { println!("{}", l.f.show()); }
        let rest: Vec<_> = g.iter().skip(show).map(|l| l.f.target.rsplit('/').next().unwrap_or("")).collect();
        if let (false, Some(l)) = (rest.is_empty(), g.first()) {
            let what = if show == 0 { format!("{title}: {}", rest.len()) } else { format!("{} more like these", rest.len()) };
            println!("{}", Finding::new(l.f.severity, "", what, rest.join(", "), if show == 0 { String::new() } else { format!("{dir}/") }).show());
        }
    }
}

/// Collects what a check reports, for unit tests.
#[cfg(test)]
fn collect(f: impl FnOnce(&Section)) -> Vec<Finding> {
    let s = Section::new("test");
    f(&s);
    lock(&s.bag).leads.drain(..).map(|l| l.f).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_hides_nothing_else() {
        let got = collect(|s| {
            for i in 0..PER_SEVERITY * 2 { s.push(Lead::new(Medium, "files", "x", "", format!("/opt/n{}/f{i}", i % 3))); }
            s.push(Lead::new(Medium, "files", "other directory", "", "/opt/m/f"));
            for i in 0..PER_SEVERITY * 2 { s.push(Lead::new(Medium, "files", "x", "", format!("/opt/d{i}/f"))); }
            s.push(Lead::new(High, "files", "worse", "", "/opt/n1/g"));
        });
        assert_eq!(got.iter().filter(|f| f.severity == Medium).count(), PER_SEVERITY);
        assert_eq!(got.iter().filter(|f| f.target.starts_with("/opt/n1/") && f.severity == Medium).count(), PER_DIR);
        for t in ["other directory", "worse"] { assert!(got.iter().any(|f| f.title == t), "{t}"); }
    }

    #[test]
    fn advice_can_be_pasted() {
        for (p, want) in [("/opt/a-b_1.sh", "/opt/a-b_1.sh"), ("/opt/my app", "'/opt/my app'"), ("/x;rm -rf ~", "'/x;rm -rf ~'"), ("/it's$(id)", r"'/it'\''s$(id)'"), ("/a\nb", "'/a b'"), ("", "''")] { assert_eq!(quoted(p), want); }
    }

    #[test]
    fn a_stuck_or_dying_section_does_not_stop_the_audit() {
        let cx = Arc::new(Ctx { me: Me::load(), show: false, fast: true });
        let s = Section::start("Dies", &cx, |_, out| { out.push(Lead::new(Low, "x", "kept", "", "")); if out.title == "Dies" { std::panic::resume_unwind(Box::new(())) } });
        assert_eq!(s.finish(false).len(), 1);
    }
}

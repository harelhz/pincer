//! The walk over all local file systems. Several threads share one queue of
//! directories, and every file check runs on this single pass.
use super::access::{Kind, read};
use super::{Ctx, Finisher, Section, access, lock, secrets, suid, writable};
use crate::stop;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

/// A directory to visit. `held` means that a directory above it is under our
/// control, which has been reported and makes everything below ours as well.
struct Dir { path: PathBuf, held: bool, nosuid: bool }

#[derive(Default)]
struct Queue { dirs: Vec<Dir>, busy: usize }

struct Walk {
    cx: Arc<Ctx>,
    queue: Mutex<Queue>,
    ready: Condvar,
    /// Does sshd refuse keys in files that others can write to?
    strict_modes: bool,
    /// Marks the sections as done when the last worker lets go of this.
    out: Finisher,
}

/// Starts the walk and returns its sections in the order to print them.
pub fn start(cx: &Arc<Ctx>) -> Vec<Arc<Section>> {
    let mut out: Vec<_> = ["SUID, SGID and capabilities", "Unusual write access"].map(|t| Arc::new(Section::new(t))).into();
    if !cx.fast { out.push(Arc::new(Section::new("Credentials"))); }
    let root = Dir { path: "/".into(), held: false, nosuid: cx.me.mounts.at(Path::new("/")).is_some_and(|m| m.nosuid) };
    let walk = Arc::new(Walk { cx: cx.clone(), queue: Mutex::new(Queue { dirs: vec![root], busy: 0 }), ready: Condvar::new(), strict_modes: strict_modes(), out: Finisher(out.clone()) });
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(2, 16);
    let started = (0..workers).filter(|_| { let w = walk.clone(); std::thread::Builder::new().spawn(move || w.work()).is_ok() }).count();
    // Without threads to spare it still works, only later.
    if started == 0 { walk.work(); }
    out
}

fn strict_modes() -> bool {
    let files = access::list("/etc/ssh/sshd_config.d").into_iter().chain(["/etc/ssh/sshd_config".into()]);
    !files.map(read).any(|t| t.lines().any(|l| { let mut w = l.split([' ', '\t', '=']).filter(|w| !w.is_empty()); w.next().is_some_and(|k| k.eq_ignore_ascii_case("strictmodes")) && w.next().is_some_and(|v| v.eq_ignore_ascii_case("no")) }))
}

/// One directory being worked on. Hands over what is below it when dropped.
struct Job<'a> { walk: &'a Walk, found: Vec<Dir> }
impl Drop for Job<'_> {
    fn drop(&mut self) {
        let mut q = lock(&self.walk.queue);
        q.dirs.append(&mut self.found);
        q.busy = q.busy.saturating_sub(1);
        drop(q);
        self.walk.ready.notify_all();
    }
}

impl Walk {
    fn work(&self) {
        while let Some(d) = self.next() {
            let mut job = Job { walk: self, found: Vec::new() };
            self.visit(&d, &mut job.found);
            for s in &self.out.0 { s.beat(); }
        }
    }

    fn next(&self) -> Option<Dir> {
        let mut q = lock(&self.queue);
        loop {
            if stop::requested() { return None; }
            if let Some(d) = q.dirs.pop() { q.busy += 1; return Some(d); }
            if q.busy == 0 { return None; }
            q = self.ready.wait_timeout(q, Duration::from_millis(100)).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    fn visit(&self, d: &Dir, found: &mut Vec<Dir>) {
        let (cx, me) = (&*self.cx, &self.cx.me);
        let [privileged, writes, rest @ ..] = self.out.0.as_slice() else { return };
        let mut held = d.held;
        if !held && me.uid != 0 && let Ok(m) = std::fs::symlink_metadata(&d.path) {
            writable::inspect(cx, &d.path, &m, self.strict_modes, writes);
            held = (m.mode() & 0o1000 == 0 || m.uid() == me.uid) && me.controls(&d.path, &m);
        }
        let text = d.path.to_string_lossy();
        let dir = if text == "/" { text.into_owned() } else { format!("{text}/") };
        let zone = secrets::zone(&dir);
        for e in std::fs::read_dir(&d.path).into_iter().flatten().flatten() {
            if stop::requested() { return; }
            let p = e.path();
            // Before anything else touches it: a dead network mount blocks us forever.
            let mount = me.mounts.at(&p);
            if mount.is_some_and(|m| m.kind != Kind::Local) { continue; }
            // Links are skipped, as what they lead to has its own place.
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                found.push(Dir { nosuid: mount.map_or(d.nosuid, |m| m.nosuid), path: p, held });
            } else if t.is_file() {
                let Ok(m) = e.metadata() else { continue };
                suid::inspect(cx, &p, &m, d.nosuid, privileged);
                if !held && me.uid != 0 { writable::inspect(cx, &p, &m, self.strict_modes, writes); }
                if let Some(out) = rest.first() { secrets::look(cx, zone, &dir, &e.file_name().to_string_lossy(), &p, &m, out); }
            } else if t.is_socket() && me.uid != 0 && let Ok(m) = e.metadata() {
                writable::socket(cx, &p, &m, writes);
            }
        }
        // The queue is worked off from its end. /usr is large and seldom of interest.
        if dir == "/" { found.sort_by_key(|f| (f.path != Path::new("/usr"), f.path == Path::new("/etc"))); }
    }
}

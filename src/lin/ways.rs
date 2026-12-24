//! Ways to influence a command that another user runs. Cron jobs, services,
//! processes and sudo rules all ask the same question here.
use super::access::{self, OURS, read_bytes};
use super::shell::{Exec, Runs, Shell, base};
use super::{Ctx, Lead, Section, When};
use crate::report::Severity::{self, *};
use regex::Regex;
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    /// We decide what is executed.
    Runs,
    /// It loads code by name from a directory where we can add files.
    Loads,
    /// It takes its environment from a file of ours.
    Variables,
    /// File names become options, which can make this program run commands.
    Wildcard,
    /// File names become options, with a lesser effect.
    WeakWildcard,
    /// It works in a directory of ours.
    Works,
    /// It writes to a path we can turn into a link.
    Writes,
}

#[derive(Clone, Debug)]
pub struct Way {
    pub kind: Kind,
    pub why: String,
    pub about: PathBuf,
    /// The user it runs as, if the command changes to another one first.
    pub who: Option<String>,
}

impl Way {
    /// Severity when the command runs as root, and for a less powerful user.
    pub fn severity(&self, root: bool) -> Severity {
        match (self.kind, root) {
            (Kind::Runs | Kind::Loads | Kind::Variables | Kind::Wildcard, true) => Critical,
            (Kind::Runs | Kind::Loads | Kind::Variables | Kind::Wildcard, false) | (Kind::WeakWildcard, true) => High,
            _ => Medium,
        }
    }
    pub fn what(&self) -> &'static str {
        match self.kind {
            Kind::Runs => "runs something you can change",
            Kind::Loads => "loads code from a directory you can change",
            Kind::Variables => "loads variables from a file you can change",
            Kind::Wildcard | Kind::WeakWildcard => "uses a wildcard where you can add files",
            Kind::Works => "works in a directory you can change",
            Kind::Writes => "writes to a file you can replace with a link",
        }
    }
    pub fn fix(&self) -> String {
        let p = self.about.display();
        match self.kind {
            _ if self.about == Path::new(OURS) => "Use full paths in the script, and let it start with a cd to a directory that only root can change.".into(),
            Kind::Runs if self.why.contains(" is looked up in ") => format!("Call the program by its full path, and take directories that others can write to out of PATH, here {p}."),
            Kind::Runs if self.about.starts_with("/home") => format!("Keep programs that others run in a directory that only root can change, not below {p}."),
            Kind::Runs | Kind::Loads | Kind::Variables => format!("Give {p} to root and remove write access for everybody else (chown root, chmod go-w), also on the directories above it."),
            Kind::Wildcard | Kind::WeakWildcard => "Write ./* instead of *, or put -- in front of it, so that a file name can never be read as an option.".into(),
            Kind::Works => format!("Let the command work in a directory that only its own user can write to, not in {p}."),
            Kind::Writes => format!("Write the output to a directory that only root can change, not below {p}."),
        }
    }
}

/// All ways to influence what is in `r`, also through the scripts it runs.
pub fn ways(cx: &Ctx, r: &Runs, home: &Path) -> Vec<Way> {
    let mut out = Vec::new();
    collect(cx, r, home, &mut HashSet::new(), 0, &mut out);
    let mut seen = HashSet::new();
    // What runs as us gives nothing new.
    out.retain(|w: &Way| w.who.as_ref().is_none_or(|u| *u != cx.me.name) && seen.insert((w.about.clone(), w.what(), w.who.clone())));
    // The weaker ways add nothing if we already decide what runs in there.
    for (strong, weak) in [(Kind::Runs, &[Kind::Loads, Kind::Works, Kind::Writes][..]), (Kind::Loads, &[Kind::Works])] {
        let decided: HashSet<_> = out.iter().filter(|w| w.kind == strong).map(|w| (w.about.clone(), w.who.clone())).collect();
        out.retain(|w| !weak.contains(&w.kind) || !decided.contains(&(w.about.clone(), w.who.clone())));
    }
    out
}

fn collect(cx: &Ctx, r: &Runs, home: &Path, seen: &mut HashSet<PathBuf>, depth: u8, out: &mut Vec<Way>) {
    let me = &cx.me;
    if me.uid == 0 { return; }
    let mut add = |kind, why: String, about: &Path| out.push(Way { kind, why, about: about.into(), who: None });
    // Name the file if it is a directory above it that belongs to us.
    let of = |file: &Path, h: &access::Held| if h.about == file || h.about == Path::new(OURS) || h.why.contains(&*file.to_string_lossy()) { h.why.clone() } else { format!("{}: {}", file.display(), h.why) };
    let mut scripts: Vec<Exec> = Vec::new();
    for f in &r.files {
        if let Some(h) = me.hijack(&f.file) { add(Kind::Runs, of(&f.file, &h), &h.about); } else { scripts.push(f.clone()); }
    }
    for n in &r.names {
        for d in n.path.split(':').filter(|d| d.starts_with('/')) {
            let file = Path::new(d).join(&n.file);
            if access::is_file(&file) {
                if let Some(h) = me.hijack(&file) { add(Kind::Runs, of(&file, &h), &h.about); } else { scripts.push(Exec { file, ..n.clone() }); }
                break;
            }
            if let Some(h) = me.hijack(&file) { add(Kind::Runs, format!("{} is looked up in {d} first, and {}", n.file.display(), h.why), &h.about); break; }
        }
    }
    for d in &r.all_in {
        if let Some(h) = me.hijack(d) { add(Kind::Runs, format!("every file in {} is executed: {}", d.display(), h.why), &h.about); continue; }
        if me.fills(d) { add(Kind::Runs, format!("every file in {} is executed, and you can add one", d.display()), d); continue; }
        for f in access::list(d).into_iter().take(200).filter(|f| access::is_file(f)) {
            if let Some(h) = me.hijack(&f) { add(Kind::Runs, of(&f, &h), &h.about); } else { scripts.push(Exec { file: f, cwd: None, path: "/usr/sbin:/usr/bin:/sbin:/bin".into() }); }
        }
    }
    for d in &r.loads {
        if let Some(why) = me.hijack(d).map(|h| (h.why, h.about)).or_else(|| me.fills(d).then(|| (format!("you can add files to {}", d.display()), d.clone()))) { add(Kind::Loads, why.0, &why.1); }
    }
    for (prog, dir) in &r.globs {
        let strong = matches!(prog.as_str(), "tar" | "rsync" | "zip" | "scp");
        let kind = if strong { Kind::Wildcard } else { Kind::WeakWildcard };
        match dir {
            Some(d) if me.fills(d) => add(kind, format!("{prog} gets * in {}: a file name such as {} is read as an option", if d == Path::new(OURS) { "the directory you are in".into() } else { d.display().to_string() }, match prog.as_str() {
                "tar" => "--checkpoint-action=exec=...", "rsync" => "-e ...", "zip" => "-TT ...", "scp" => "-oProxyCommand=...", "7z" | "7za" => "@list", _ => "--reference=...",
            }), d),
            // In a script this would be a mere guess.
            None if depth == 0 => add(Kind::Works, format!("{prog} gets * in a directory that depends on a variable; if you can add files there, their names are read as options"), Path::new("*")),
            _ => {}
        }
    }
    // The shared sticky directories are safe to work in, and links in there are not followed for others.
    let safe_links = access::read("/proc/sys/fs/protected_symlinks").trim() != "0";
    let shared = |d: &Path| access::meta(d).is_some_and(|m| m.mode() & 0o1002 == 0o1002);
    for d in r.dirs.iter().filter(|d| !shared(d)) {
        if let Some(h) = me.hijack(d) { add(Kind::Works, h.why, &h.about); }
    }
    for w in &r.writes {
        if safe_links && w.parent().is_some_and(shared) { continue; }
        if let Some(h) = me.hijack(w) { add(Kind::Writes, format!("{}: {}", w.display(), h.why), &h.about); }
    }
    for (user, r) in &r.others {
        let from = out.len();
        collect(cx, r, home, seen, depth, out);
        for w in out.iter_mut().skip(from) { w.who.get_or_insert_with(|| me.named(user)); }
    }
    if depth >= 3 { return; }
    for s in scripts {
        if seen.len() > 200 || !seen.insert(s.file.clone()) { continue; }
        let Some(text) = script_text(&s.file) else { continue };
        let mut sh = Shell::new(&s.path, s.cwd.clone(), home);
        if text.python { for c in PY_SHELL.captures_iter(&text.body).take(50) { sh.text(c.get(1).or(c.get(2)).map_or("", |m| m.as_str())); } } else { sh.text(&text.body); }
        let from = out.len();
        collect(cx, &sh.done(), home, seen, depth + 1, out);
        // Say how we got there, once.
        for w in out.iter_mut().skip(from).filter(|w| !w.why.contains(" (in ")) { w.why = format!("{} (in {})", w.why, s.file.display()); }
    }
}

static PY_SHELL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\b(?:os\.system|os\.popen|subprocess\.\w+)\s*\(\s*f?(?:"([^"\n]+)"|'([^'\n]+)')"#).unwrap());

struct Script { body: String, python: bool }

/// A shell or Python script that we may read.
fn script_text(p: &Path) -> Option<Script> {
    let m = access::meta(p)?;
    if !m.is_file() || m.len() > 256 * 1024 { return None; }
    let b = read_bytes(p, 256 * 1024)?;
    let first = b.split(|c| *c == b'\n').next().unwrap_or_default();
    let named = |exts: &[&str]| p.extension().is_some_and(|e| exts.iter().any(|x| e == *x));
    let (sh, python) = if first.starts_with(b"#!") {
        let line = String::from_utf8_lossy(first).into_owned();
        let mut w = line[2..].split_whitespace().map(base).filter(|w| *w != "env" && !w.starts_with('-'));
        let b = w.next().unwrap_or("");
        (matches!(b, "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh"), b == "python")
    } else { (named(&["sh", "bash"]), named(&["py"])) };
    if (!sh && !python) || b.contains(&0) { return None; }
    Some(Script { body: String::from_utf8_lossy(&b).into_owned(), python })
}

/// The command that the ways are about.
pub struct Subject<'a> {
    pub category: &'a str,
    /// "Cron job", "Service" and so on.
    pub what: &'a str,
    /// The user it runs as.
    pub who: &'a str,
    /// The command itself, if it helps.
    pub context: &'a str,
    /// Where it was found.
    pub at: &'a str,
    /// When a change takes effect, in words and for the ranking.
    pub how: &'a str,
    pub when: When,
}

impl Subject<'_> {
    pub fn report(&self, list: &[Way], out: &Section) {
        for w in list {
            let who = w.who.as_deref().unwrap_or(self.who);
            let sev = w.severity(who == "root");
            // Nobody may ever run it.
            let sev = if self.when == When::Maybe { sev.min(Medium) } else { sev };
            let gain = match w.kind {
                Kind::Runs if w.about.extension().is_some_and(|x| x == "yml" || x == "yaml") => format!("Add a container that mounts / of the host and {who} starts it {}.", self.how),
                Kind::Runs => format!("Put a command there and it runs as {who} {}.", self.how),
                Kind::Loads => format!("Put a module there with a name that it loads and it runs as {who} {}.", self.how),
                Kind::Variables => format!("Set LD_PRELOAD to a library of yours and it runs as {who} {}.", self.how),
                Kind::Wildcard => format!("Create files with such names and it runs your command as {who} {}.", self.how),
                Kind::WeakWildcard => format!("Such a name changes what it does as {who} {}.", self.how),
                Kind::Works => format!("Files that it reads there as {who} are under your control."),
                Kind::Writes => format!("Replace it with a link and it writes to a file of your choice as {who}."),
            };
            let context = if self.context.is_empty() { String::new() } else { format!(" Command: {}", self.context) };
            out.push(Lead::new(sev, self.category, format!("{} of {who} {}", self.what, w.what()), format!("{}. {gain}{context}", w.why), self.at).fix(w.fix()).when(self.when).about(&w.about));
        }
    }
}

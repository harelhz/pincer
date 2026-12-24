//! winpeas-style audit. It drives built-in Windows commands and parses their
//! output with plain functions, so all of the logic can be tested on any
//! platform. Accounts are compared by SID or by the names that Windows itself
//! gave for them, never by English words, so the display language does not matter.
use crate::report::{Finding, Report, Severity::{self, *}};
use crate::{stop, ui};
use acl::{ADD_DIR, ADD_FILE, APPEND, Ace, DELETE, DELETE_CHILD, READ_DATA, TAKE, Token, WRITE_DATA};
use parse::{Env, Row, absolute, extension, is_script, parent};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;
use sys::{Sys, par};

mod acl;
mod autostart;
mod config;
mod creds;
mod parse;
mod services;
mod sys;
mod system;
mod tasks;
#[cfg(test)]
mod tests;
mod token;

type Part = (&'static str, fn(&Cx) -> Vec<Finding>);
const PARTS: &[Part] = &[
    ("System", system::check),
    ("Privileges and groups", token::check),
    ("Services", services::check),
    ("Scheduled tasks", tasks::check),
    ("Registry misconfiguration", config::check),
    ("Autostart, PATH and programs", autostart::check),
    ("Credentials", creds::check),
];

pub fn run(show: bool) -> Report {
    let rep = audit(&sys::Local::new(), show, |title, list| {
        ui::section(title);
        if list.is_empty() { println!("{}", ui::dim(if stop::requested() { "stopped" } else { "nothing found" })); }
        for f in list { println!("{}", f.show()); }
    });
    let top: Vec<_> = rep.findings.iter().filter(|f| f.severity >= High).collect();
    if !top.is_empty() {
        ui::section("Look at these first");
        for f in top.iter().take(15) {
            // The details are above. What is new here is the order and what to do.
            println!("{}", Finding { detail: String::new(), ..(*f).clone() }.show());
            if !f.fix.is_empty() { println!("         {}", ui::dim(&format!("fix: {}", f.fix))); }
        }
        if top.len() > 15 { println!("{}", ui::dim(&format!("and {} more above", top.len() - 15))); }
    }
    println!();
    ui::info(&format!("{} in {:.1}s", rep.summary(), rep.seconds));
    rep
}

/// All checks. `tell` gets each part as soon as it is ready, in a fixed order.
fn audit(sys: &dyn Sys, show: bool, mut tell: impl FnMut(&str, &[Finding])) -> Report {
    let started = Instant::now();
    let cx = Cx::new(sys, show);
    let mut rep = Report::new("peas", &cx.host);
    // The parts mostly wait for other programs, so they all run at once.
    std::thread::scope(|s| {
        let jobs: Vec<_> = PARTS.iter().map(|(title, check)| (title, s.spawn(|| check(&cx)))).collect();
        for (title, job) in jobs {
            let mut list = job.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            list.sort_by_key(|f| std::cmp::Reverse(f.severity));
            tell(title, &list);
            rep.findings.extend(list);
        }
    });
    rep.interrupted = stop::requested();
    // The list of hotfixes comes from PowerShell where wmic is gone, so that alone is no loss.
    let mut failed: Vec<_> = sys.failures().into_iter().filter(|f| !f.starts_with("wmic")).collect();
    // A policy can also let them start and answer nothing, not even what every machine has.
    let silent = [("whoami", cx.token.sid.is_empty()), ("reg", !rep.findings.iter().any(|f| f.title == system::OS))];
    failed.extend(silent.iter().filter(|(t, empty)| *empty && !failed.iter().any(|f| f.starts_with(t))).map(|(t, _)| format!("{t}: gives no answer")).collect::<Vec<_>>());
    if cx.token.garbled() || cx.lost.load(Relaxed) { failed.push("names with letters that this console cannot show were left out (run chcp 65001 and start again)".into()); }
    if !failed.is_empty() && !rep.interrupted {
        // An empty section must not look like a clean bill of health.
        let list = [Finding::new(Info, "system", "Some checks are incomplete because Windows tools did not answer", failed.join(", "), "")];
        tell("Not checked", &list);
        rep.findings.extend(list);
    }
    rep.sort();
    rep.seconds = started.elapsed().as_secs_f64();
    rep
}

/// What all checks share.
struct Cx<'a> {
    sys: &'a dyn Sys,
    token: Token,
    env: Env,
    host: String,
    show: bool,
    /// Many services share a directory, and icacls takes one process per path.
    acls: Mutex<HashMap<String, Arc<OnceLock<Vec<Ace>>>>>,
    keys: OnceLock<Vec<services::KeyAcl>>,
    /// Set when a path had to be left out because the console could not show all of its letters.
    lost: AtomicBool,
}

/// Rights that let somebody replace the content of a file.
const CHANGE: u32 = WRITE_DATA | TAKE;

#[derive(Clone, Copy, PartialEq, Debug)]
enum How { Replace, Create, Beside }

/// How the current user can get his own code to run in place of a program, and how to prevent it.
struct Plant { how: How, why: String, fix: String }

impl<'a> Cx<'a> {
    fn new(sys: &'a dyn Sys, show: bool) -> Self {
        let var = |n: &str| sys.var(n).unwrap_or_default();
        let queries: [(&str, &[&str]); 3] = [
            ("whoami", &["/user", "/fo", "csv", "/nh"]), ("whoami", &["/groups", "/fo", "csv", "/nh"]),
            ("reg", &["query", r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"]),
        ];
        let mut out = par(&queries, |(tool, args)| sys.run(tool, args).unwrap_or_default()).into_iter().map(|r| r.1);
        let mut next = || out.next().unwrap_or_default();
        let (user, groups, env) = (next(), next(), next());
        Self {
            sys, show, host: var("COMPUTERNAME"),
            token: Token::new(&user, &groups, &format!(r"{}\{}", var("USERDOMAIN"), var("USERNAME"))),
            env: Env::new(|n| sys.var(n), &parse::reg_rows(&env)),
            acls: Mutex::default(), keys: OnceLock::new(), lost: AtomicBool::new(false),
        }
    }

    fn mask(&self, s: &str) -> String { mask(s, self.show) }

    /// The values directly in one registry key.
    fn key(&self, key: &str) -> Key { Key(self.sys.run("reg", &["query", key]).map(|t| parse::reg_rows(&t))) }
    /// One value name, or all values, in a key and everything below it. None if there was no answer.
    fn tree(&self, key: &str, value: Option<&str>) -> Option<Vec<Row>> {
        let mut args = vec!["query", key, "/s"];
        if let Some(v) = value { args.extend(["/v", v]); }
        self.sys.run("reg", &args).map(|t| parse::reg_rows(&t))
    }

    fn acl(&self, path: &str) -> Arc<OnceLock<Vec<Ace>>> {
        let cell = self.acls.lock().unwrap_or_else(PoisonError::into_inner).entry(path.to_lowercase()).or_default().clone();
        cell.get_or_init(|| self.sys.run("icacls", &[path]).map(|t| acl::icacls(&t, path)).unwrap_or_default());
        cell
    }

    /// The rules that give the user at least one of `rights` on a file or directory.
    fn can(&self, path: &str, rights: u32) -> Option<String> {
        // A share is on another machine.
        if !absolute(path) || path.contains('*') { return None; }
        // No file name has a question mark. It stands for a letter that the console cannot show, and would be a wildcard.
        if path.contains('?') { self.lost.store(true, Relaxed); return None; }
        let cell = self.acl(path);
        let (yes, by) = self.token.granted(cell.get()?);
        (yes & rights != 0).then(|| by.iter().filter(|a| a.mask & rights != 0).map(|a| a.text.as_str()).collect::<Vec<_>>().join(", "))
    }

    /// System directories that only TrustedInstaller changes. Asking about each file there would take minutes.
    fn system_file(&self, path: &str) -> bool {
        let (p, root) = (path.to_lowercase(), self.env.root.to_lowercase());
        // A few directories inside are open to users by design.
        let open = ["tasks", r"spool\drivers\color", r"spool\printers", r"spool\servers", r"com\dmp", r"microsoft\crypto\rsa\machinekeys", "fxstmp", "catroot2", r"logfiles\wmi"];
        !p.contains(r"\..") && ["system32", "syswow64"].iter().any(|d| {
            p.strip_prefix(&root).and_then(|r| r.strip_prefix('\\')).and_then(|r| r.strip_prefix(d))
                .is_some_and(|r| r.is_empty() || r.strip_prefix('\\').is_some_and(|r| !open.iter().any(|o| r.strip_prefix(o).is_some_and(|r| r.is_empty() || r.starts_with('\\')))))
        })
    }

    /// Whether something that does not exist can be created, where the first missing part would go.
    fn creatable(&self, path: &str, mut right: u32) -> Option<String> {
        if !absolute(path) || self.sys.exists(path) != Some(false) { return None; }
        let mut p = path;
        for _ in 0..64 {
            let up = parent(p)?;
            match self.sys.exists(up)? {
                true => return self.can(up, right | TAKE).map(|w| format!("{w} on {up}")),
                false => { right = ADD_DIR; p = up; }
            }
        }
        None
    }

    fn plant(&self, file: &str) -> Option<Plant> {
        if !absolute(file) || self.system_file(file) { return None; }
        // Adding a line is enough for a script, and useless for a program.
        let rights = if is_script(file) { CHANGE | APPEND } else { CHANGE };
        if let Some(w) = self.can(file, rights) { return Some(Plant { how: How::Replace, why: format!("You can write to it, so code of your own can take its place ({w})."), fix: self.protect(file, false) }); }
        if let Some(w) = self.creatable(file, ADD_FILE) {
            let fix = "Delete the entry that starts it if it is not needed any more, or install the program again in a directory that only administrators can write to.";
            return Some(Plant { how: How::Create, why: format!("It does not exist, and you can create it ({w})."), fix: fix.into() });
        }
        let dir = parent(file).filter(|d| !self.system_file(d))?;
        let w = self.can(dir, ADD_FILE | TAKE)?;
        if self.can(dir, DELETE_CHILD).is_some() || self.can(file, DELETE).is_some() {
            // The list of the file itself cannot prevent that.
            return Some(Plant { how: How::Replace, why: format!("You can delete it and put another file in its place ({w} on {dir})."), fix: self.protect(dir, true) });
        }
        // Programs load libraries from their own directory first, and Python does the same with modules.
        ["exe", "com", "dll", "py", "pyw"].contains(&extension(file).as_str()).then(|| Plant { how: How::Beside, why: format!("You can add files next to it ({w}), for example a DLL that it loads."), fix: self.protect(dir, true) })
    }

    /// The program in a command line, and whether it is an unquoted path with spaces.
    fn program(&self, cmd: &str) -> Option<(String, bool)> {
        let (exe, gap) = parse::image_path(cmd)?;
        // `C:\App\agent run` without quotes and extension: only the disk tells where the program ends and its arguments begin.
        if gap && self.sys.exists(&exe) == Some(false) {
            let pieces = exe.match_indices(' ').take(64).filter_map(|(i, _)| exe.get(..i)).map(parse::piece);
            if let Some(p) = pieces.filter(|p| ["exe", "com"].contains(&extension(p).as_str())).find(|p| self.sys.exists(p) == Some(true)) { return Some((p.clone(), p.contains(' '))); }
        }
        Some((exe, gap))
    }

    /// How to protect a file or directory that users can change.
    fn protect(&self, path: &str, dir: bool) -> String {
        let place = if dir { Some(path) } else { parent(path) }.unwrap_or(path).to_lowercase();
        let (root, users) = (self.env.root.to_lowercase(), format!(r"{}\users", self.env.get("SystemDrive").to_lowercase()));
        let inside = |d: &str| place.strip_prefix(d).is_some_and(|r| r.is_empty() || r.starts_with('\\'));
        // Windows and its users need these directories the way they are.
        let shared = parent(&place).is_none() || inside(&root) || inside(&users) || ["ProgramData", "ProgramFiles", "ProgramFiles(x86)"].iter().any(|v| self.env.get(v).to_lowercase() == place);
        if shared { "Move the program to a directory of its own below Program Files, where only administrators can write, and correct the path that starts it.".into() } else { lock_down(path, dir) }
    }

    /// Text of a file that is worth looking into.
    fn text(&self, path: &str) -> Option<String> { self.sys.read(path, 1 << 20).map(|b| sys::text(&b)).filter(|t| !t.trim().is_empty()) }

    /// Whether the content of a file is open to normal users. Being able to open it says nothing when we are administrators.
    fn exposed(&self, path: &str) -> bool { !self.token.elevated() || self.can(path, READ_DATA).is_some() }

    /// Files below a directory, a limited number and depth of them.
    fn walk(&self, dir: &str, depth: usize) -> Vec<String> {
        let (mut out, mut queue, mut seen) = (Vec::new(), vec![(dir.to_string(), 0)], 0);
        while let Some((d, level)) = queue.pop() {
            for (name, is_dir) in self.sys.list(&d).unwrap_or_default() {
                seen += 1;
                if seen > 20_000 || stop::requested() { return out; }
                let p = format!(r"{d}\{name}");
                if !is_dir { out.push(p); } else if level < depth { queue.push((p, level + 1)); }
            }
        }
        out
    }
}

/// The values of a registry key, or nothing if the key could not be read.
struct Key(Option<Vec<Row>>);

impl Key {
    /// False if `reg` did not run. A missing key counts as read, because then the defaults apply.
    fn read(&self) -> bool { self.0.is_some() }
    fn rows(&self) -> &[Row] { self.0.as_deref().unwrap_or(&[]) }
    fn get(&self, name: &str) -> Option<&str> { self.rows().iter().find(|r| r.name.eq_ignore_ascii_case(name)).map(|r| r.data.trim()).filter(|d| !d.is_empty()) }
    fn num(&self, name: &str) -> Option<u32> { parse::number(self.get(name)?) }
}

/// Several programs in one directory are one problem: keep the finding about each target that gains the most.
fn worst(list: Vec<(Severity, Finding)>) -> Vec<Finding> {
    let mut best: Vec<(Severity, Finding)> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (gain, f) in list {
        match seen.get(&f.target.to_lowercase()).and_then(|i| best.get_mut(*i)) {
            Some(b) => if (f.severity, gain) > (b.1.severity, b.0) { *b = (gain, f); },
            None => { seen.insert(f.target.to_lowercase(), best.len()); best.push((gain, f)); }
        }
    }
    best.into_iter().map(|b| b.1).collect()
}

/// Remediation for a file, or a directory with everything in it. SIDs work in every language,
/// and the quotes make it work in PowerShell too, where brackets are syntax.
fn lock_down(path: &str, dir: bool) -> String {
    let i = if dir { "(OI)(CI)" } else { "" };
    // A command that is cut off would be worse than one to fill in.
    let path = if path.chars().count() > 120 { "<path>" } else { path };
    format!("Let only administrators write there, and remove every other rule that lets users do so: icacls \"{path}\" /inheritance:r /grant:r \"*S-1-5-18:{i}F\" \"*S-1-5-32-544:{i}F\" \"*S-1-5-32-545:{i}RX\" /remove:g *S-1-1-0 *S-1-5-11")
}

pub fn mask(s: &str, show: bool) -> String {
    if show { return s.to_string(); }
    let n = s.chars().count();
    s.chars().take(if n > 8 { 3 } else { 1 }).collect::<String>() + "****"
}

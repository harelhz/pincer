//! sudo and doas: known bugs, and what each rule is worth.
use super::access::{OURS, list, read, sh};
use super::gtfo::{self, Power};
use super::kernel::unfixed;
use super::shell::Shell;
use super::ways::{Kind, Way, ways};
use super::{Ctx, Lead, Section, When, secrets, writable};
use crate::report::Severity::{self, *};
use crate::report::ver;
use crate::{stop, ui};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// sudo can wait minutes for an unreachable directory server.
const LIMIT: Duration = Duration::from_secs(5);
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const NARROW: &str = "Remove the rule, or allow only a program that cannot start others, with its full path and fixed arguments, that only root can change.";

pub fn check(cx: &Ctx, out: &Section) {
    doas(cx, out);
    let Some(sudo) = ["/usr/bin/sudo", "/usr/sbin/sudo", "/bin/sudo", "/usr/local/bin/sudo", "/run/wrappers/bin/sudo"].into_iter().find(|p| Path::new(p).is_file()) else { return };
    // Being stopped by Ctrl-C is not the fault of sudo.
    let silent = || if !stop::requested() { out.push(no_answer()) };
    let Some(first) = sh(sudo, &["-V"], LIMIT) else { return silent() };
    // The rewrite in Rust (sudo-rs) counts from 0.1 and has none of these bugs. Warnings may come before the version.
    let name = first.lines().find(|l| l.starts_with("Sudo version ")).or(first.lines().next()).unwrap_or("").trim();
    let version = name.strip_prefix("Sudo version ").map(ver).unwrap_or_default();
    out.push(Lead::new(Info, "sudo", "sudo version", name, sudo));
    bugs(&version, name, Path::new(sudo), out);
    if cx.me.uid == 0 { return; }
    out.beat();
    match sh(sudo, &["-n", "-l"], LIMIT) {
        None => silent(),
        Some(t) => match refusal(&t) { Some(l) => out.push(l), None => rules(cx, &t, &version, Path::new(sudo), out) },
    }
}

/// What it means when `sudo -n -l` shows no rules.
fn refusal(text: &str) -> Option<Lead> {
    if ["may not run sudo", "is not allowed to run sudo", "not in the sudoers file"].iter().any(|t| text.contains(t)) { return Some(Lead::new(Info, "sudo", "This user has no sudo rights", "", "")); }
    if text.contains("may run the following") || text.lines().any(|l| l.trim_start().starts_with('(')) { return None; }
    let why = match text.lines().map(str::trim).find(|l| !l.is_empty()) {
        Some(l) if !text.contains("password is required") => format!("It says: {}", ui::short(l, 200)),
        _ => "A password is needed. If you know the one of this account, run: sudo -l".into(),
    };
    Some(Lead::new(Low, "sudo", "sudo rules could not be read", why, ""))
}

fn no_answer() -> Lead { Lead::new(Low, "sudo", "sudo did not answer", "It gave no answer within 5 seconds, or could not be started. Run sudo -l yourself.", "") }

/// Bugs that only depend on the version. The days are when the bug was reported to the distributions.
fn bugs(v: &[u32], name: &str, file: &Path, out: &Section) {
    let within = |from: &[u32], to: &[u32]| !v.is_empty() && v >= from && v < to;
    let add = |cve: &str, title: &str, how: &str, day: i64| {
        let old = unfixed(file, day);
        let note = if old { "Based on the version; the distribution may have fixed it without changing that." } else { "The program was built after the bug was reported, so the distribution has probably fixed it." };
        out.push(Lead::new(if old { High } else { Info }, "sudo", title, format!("{cve}: {how} {note}"), name).fix("Update the package sudo.").when(When::Maybe).about(cve));
    };
    if within(&[1, 8, 2], &[1, 8, 32]) || within(&[1, 9], &[1, 9, 5, 2]) { add("CVE-2021-3156", "sudo may be vulnerable to Baron Samedit", "a heap overflow that gives root to every user, also without any sudo rule.", 1_610_496_000); }
    if within(&[1, 9, 14], &[1, 9, 17, 1]) { add("CVE-2025-32463", "sudo --chroot may give root", "sudo -R DIR loads libraries named in DIR/etc/nsswitch.conf as root, also without any sudo rule.", 1_749_945_600); }
    if within(&[1, 8, 8], &[1, 9, 17, 1]) { out.push(Lead::new(Info, "sudo", "sudo --host may use rules of another host", "CVE-2025-32462, unless the distribution fixed it. It only helps when sudoers has rules for other hosts: sudo -l -h OTHERHOST.", name)); }
}

/// One command that a rule allows.
#[derive(Clone, Debug, Default, PartialEq)]
struct Command {
    /// With its arguments, and with the escapes of sudoers removed.
    text: String,
    /// No password needed.
    free: bool,
    setenv: bool,
    noexec: bool,
    /// We choose the root directory.
    chroot: bool,
    /// Where it works, if not in the directory we are in.
    cwd: Option<String>,
}

#[derive(Debug, Default, PartialEq)]
struct Rule { line: String, users: Vec<String>, groups: Vec<String>, commands: Vec<Command> }
impl Rule {
    fn names(&self, user: &str) -> bool { self.users.iter().any(|u| u == user) }
    fn as_root(&self) -> bool { !self.names("!root") && !self.names("!#0") && (self.names("ALL") || self.names("root") || self.names("#0") || self.users.is_empty()) }
}

/// The output of `sudo -l`: the Defaults, then one line per rule.
fn parse(text: &str) -> (String, Vec<Rule>) {
    let (defaults, rest) = text.find("may run the following").map_or(("", text), |i| text.split_at(i));
    let mut lines: Vec<String> = Vec::new();
    for l in rest.lines().take(5000) {
        // Long rules go on in the next line, indented further.
        match lines.last_mut() {
            Some(last) if l.starts_with("        ") && last.starts_with('(') => { last.push(' '); last.push_str(l.trim()); }
            _ => lines.push(l.trim().to_string()),
        }
    }
    let rules = lines.into_iter().filter_map(|line| {
        let (runas, cmds) = line.strip_prefix('(')?.split_once(')')?;
        let names = |s: &str| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
        let (users, groups) = runas.split_once(':').unwrap_or((runas, ""));
        let mut state = Command::default();
        let mut commands = Vec::new();
        for part in split(cmds) {
            // Tags and options hold for the commands after them, until undone.
            let mut c = part.trim();
            loop {
                let word = c.split_whitespace().next().unwrap_or("");
                let tag = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
                if let Some((t, rest)) = c.split_once(':').filter(|x| tag(x.0)) {
                    match t { "NOPASSWD" => state.free = true, "PASSWD" => state.free = false, "SETENV" => state.setenv = true, "NOSETENV" => state.setenv = false, "NOEXEC" => state.noexec = true, "EXEC" => state.noexec = false, _ => {} }
                    c = rest.trim_start();
                } else if let Some((k, v)) = word.split_once('=').filter(|x| tag(x.0)) {
                    if k == "CHROOT" { state.chroot = v == "*"; }
                    if k == "CWD" { state.cwd = (v != "*").then(|| v.trim_matches('"').to_string()); }
                    c = c[word.len()..].trim_start();
                } else if ["sha224:", "sha256:", "sha384:", "sha512:"].iter().any(|h| word.starts_with(h)) {
                    c = c[word.len()..].trim_start();
                } else { break; }
            }
            // What is forbidden gives nothing, and usually does not stop anybody either.
            if c.is_empty() || c.starts_with('!') { continue; }
            commands.push(Command { text: unescape(c), ..state.clone() });
        }
        Some(Rule { users: names(users), groups: names(groups), commands, line })
    }).collect();
    (defaults.into(), rules)
}

/// Split at commas, except escaped ones.
fn split(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut esc) = (Vec::new(), String::new(), false);
    for c in s.chars() {
        if c == ',' && !esc { out.push(std::mem::take(&mut cur)); } else { cur.push(c); }
        esc = c == '\\' && !esc;
    }
    out.push(cur);
    out
}
fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut c = s.chars().peekable();
    while let Some(x) = c.next() { if x == '\\' && c.peek().is_some_and(|n| ",:=\\".contains(*n)) { out.extend(c.next()); } else { out.push(x); } }
    out
}

/// What a command is worth if it runs as root without a password.
struct Verdict { sev: Severity, note: String, about: Option<PathBuf>, fix: Option<String> }

/// `path` is where bare names in a script are looked up. `old_edit`: sudoedit has CVE-2023-22809.
fn judge(cx: &Ctx, c: &Command, path: &str, old_edit: bool) -> Verdict {
    let me = &cx.me;
    let say = |sev, note: String| Verdict { sev, note, about: None, fix: None };
    // The rule is fine as such, but what it runs is under our control.
    let from = |sev, w: Way, note: String| Verdict { sev, note, fix: Some(w.fix()), about: Some(w.about) };
    let words: Vec<String> = c.text.split_whitespace().map(|w| w.trim_matches(['"', '\'']).to_string()).collect();
    let (Some(exe), args) = (words.first(), words.get(1..).unwrap_or_default()) else { return say(Info, String::new()) };
    let name = exe.rsplit('/').next().unwrap_or(exe);
    if exe == "ALL" { return say(Critical, "It allows every command: sudo -i.".into()); }
    // Not a program, but the right to use sudo -l.
    if exe == "list" { return say(Info, String::new()); }

    // sudoedit starts an editor with our rights and copies the result back.
    if exe == "sudoedit" || (name == "sudo" && args.first().is_some_and(|a| a == "-e")) {
        let files: Vec<_> = args.iter().filter(|a| a.starts_with('/')).collect();
        if let Some(f) = files.iter().find(|f| writable::decisive(f)) { return say(Critical, format!("Editing {f} is enough to become root.")); }
        if old_edit { return say(High, "With EDITOR='vi -- /etc/shadow' it opens any file (CVE-2023-22809), unless the distribution fixed it.".into()); }
        return say(Medium, format!("You can change {}: find out what root does with it.", files.first().map_or("a file", |f| f.as_str())));
    }
    if c.chroot { return say(Critical, format!("You may choose the root directory: build one with your own {name} in it and pass it with sudo -R.")); }

    if exe.starts_with('^') {
        let loose = args.is_empty() || args.iter().any(|a| a.contains(".*"));
        let known = exe.split(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c)).find(|n| gtfo::power(n).is_some_and(|p| p <= Power::Write) && (loose || gtfo::interactive(n, &[])));
        return match known {
            Some(n) => say(Critical, format!("It is a regular expression that lets you run {n}, which gives a shell or changes any file.{}", gtfo::technique(n, "sudo").map(|t| format!(" {t}.")).unwrap_or_default())),
            None => say(Medium, "It is a regular expression. Look for a program or an argument that it allows by mistake.".into()),
        };
    }

    // A directory, or a pattern in place of the program.
    if exe.ends_with('/') || exe.contains(['*', '?', '[']) {
        let dir = Path::new(&exe[..exe.find(['*', '?', '[']).unwrap_or(exe.len())]).to_path_buf();
        let dir = if exe.ends_with('/') || dir.to_string_lossy().ends_with('/') { dir } else { dir.parent().unwrap_or(Path::new("/")).to_path_buf() };
        if let Some(h) = me.hijack(&dir) { let note = format!("It allows programs in {}: {}. Put your own there.", dir.display(), h.why); return from(Critical, Way { kind: Kind::Runs, why: h.why, about: h.about, who: None }, note); }
        if me.fills(&dir) { return from(Critical, Way { kind: Kind::Runs, why: String::new(), about: dir.clone(), who: None }, format!("It allows programs in {}, and you can add one.", dir.display())); }
        if let Some(p) = list(&dir).iter().find(|p| gtfo::power(&p.to_string_lossy()) == Some(Power::Shell)) { return say(Critical, format!("It allows many programs, such as {}, which can start a shell.", p.display())); }
        return say(Medium, "It allows several programs. Check what each lets you control.".into());
    }

    // Can we change the program, a script it is given, or something that this script uses?
    // sudo stays in the directory we are in, so relative paths lead to files of ours.
    let mut shell = Shell::new(path, Some(c.cwd.as_deref().unwrap_or(OURS).into()), Path::new("/root"));
    shell.command(&words, 0);
    let mut runs = shell.done();
    // No shell reads the rule: * is a pattern of sudo here, not a list of files.
    runs.globs.clear();
    let mut found = ways(cx, &runs, Path::new("/root"));
    // What it runs as somebody else is not worth more than the rule itself.
    found.retain(|w| w.who.as_deref().is_none_or(|u| u == "root"));
    found.sort_by_key(|w| std::cmp::Reverse(w.severity(true)));
    if let Some(w) = found.first().cloned().filter(|w| w.severity(true) >= High) {
        let sev = w.severity(true);
        // Without secure_path we decide where names are looked up, see `rules`.
        if w.why.contains(&format!("is looked up in {OURS} first")) {
            let cmd = w.why.split(' ').next().unwrap_or("").to_string();
            let script = w.why.rsplit_once(" (in ").map_or(exe.as_str(), |x| x.1.trim_end_matches(')')).to_string();
            return Verdict { sev, note: format!("{script} calls {cmd} without its full path, and sudo keeps your PATH: put your own {cmd} in a directory of yours and set PATH to it."), about: Some(script.into()), fix: Some("Set secure_path in sudoers, and use full paths in scripts.".into()) };
        }
        let note = format!("{}. {}", w.why, match w.kind {
            Kind::Runs if w.about == Path::new(OURS) => "Put your own file with that name there, make it executable and start the rule from that directory.",
            Kind::Runs | Kind::Variables => "Put your commands there.",
            Kind::Loads => "Put a module with your commands there, named like one that it loads.",
            _ => "Create a file whose name is an option that runs a command.",
        });
        return from(sev, w, note);
    }
    if c.setenv { return say(Critical, format!("SETENV lets you set variables: sudo LD_PRELOAD=/tmp/x.so {name} loads your library into it.")); }

    let free_args = args.is_empty();
    let pattern = args.iter().any(|a| a.contains('*'));
    let plain: Vec<&str> = args.iter().map(String::as_str).filter(|a| !a.is_empty()).collect();
    if gtfo::tame(exe, &plain) {
        let more = if name == "systemctl" { "You can control units, but not add one or open a pager. Look for a service that runs something of yours; debug-shell.service opens a root shell on tty9 of the console." } else { "Its fixed arguments leave little room. Look at what they act on." };
        return say(Medium, more.into());
    }
    let how = || gtfo::technique(exe, "sudo").map(|t| format!(" {t}.")).unwrap_or_default();
    if let Some(p) = gtfo::power(exe) {
        if c.noexec && (free_args || pattern) { return say(High, format!("NOEXEC stops shells, but {name} can still read or write files as root.{}", how())); }
        if free_args || pattern {
            let more = if pattern { " The * in the rule also matches blanks, so you can add options." } else { "" };
            return say(if p <= Power::Write { Critical } else { High }, format!("{name} {}.{}{more}", p.gives(), how()));
        }
        if !c.noexec && gtfo::interactive(exe, &plain) { return say(Critical, format!("{name} takes commands while it runs, so the fixed arguments do not matter.{}", how())); }
    }
    if let Some(w) = found.into_iter().next() { let note = format!("{}. Use that to change what the command does.", w.why); return from(Medium, w, note); }
    if let Some((a, h)) = args.iter().filter(|a| a.starts_with('/')).find_map(|a| Some((a, me.hijack(Path::new(a))?))) {
        return Verdict { sev: Medium, note: format!("It works on {a}: {}.", h.why), about: Some(h.about), fix: None };
    }
    let note = if pattern { "The * in the rule also matches blanks and ../, so you can add arguments and leave the directory." } else { "Find out what the command lets you control: its arguments, the files it reads, and the programs it starts." };
    say(Medium, note.into())
}

fn rules(cx: &Ctx, text: &str, version: &[u32], file: &Path, out: &Section) {
    let (defaults, rules) = parse(text);
    let old = |from: &[u32], to: &[u32]| !version.is_empty() && version >= from && version < to;
    let has = |w: &str| defaults.split([',', ' ', '\n', '"', '=', '\t']).any(|x| x == w);
    // Only a password that is still remembered explains an answer when every rule asks for one.
    let any_free = rules.iter().any(|r| r.commands.iter().any(|c| c.free));
    let always = has("!authenticate");
    let cached = !any_free && !always && !defaults.contains("listpw=never");
    // Without secure_path scripts look up commands in the PATH of the caller.
    let path = defaults.split("secure_path=").nth(1).map_or_else(|| format!("{OURS}:{DEFAULT_PATH}"), |p| p.split([',', '\n', ' ']).next().unwrap_or("").replace("\\:", ":").trim_matches('"').to_string());
    let old_edit = old(&[1, 8], &[1, 9, 12, 2]) && unfixed(file, 1_673_308_800);

    let as_root = rules.iter().any(Rule::as_root);
    for v in ["LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "BASH_ENV"] {
        if !defaults.contains("env_keep") || !(has(v) || v.starts_with("LD_") && has("LD_*")) || rules.is_empty() { continue; }
        let loader = v.starts_with("LD_");
        let sev = if !loader { Medium } else if as_root && (any_free || cached || always) { Critical } else { High };
        let who = if as_root { "root" } else { "the user that the rule names" };
        let how = if loader { format!("Any allowed command loads your library as {who}: sudo {v}=... COMMAND.") } else { format!("An allowed command that is written in that language runs your code as {who}: sudo {v}=... COMMAND.") };
        out.push(Lead::new(sev, "sudo", format!("sudo keeps {v}"), how, "").fix(format!("Remove {v} from env_keep in sudoers.")).when(if loader { When::Now } else { When::Maybe }).about(v));
    }
    if has("pwfeedback") && old(&[1, 7, 1], &[1, 8, 26]) && unfixed(file, 1_579_910_400) {
        out.push(Lead::new(High, "sudo", "sudo pwfeedback buffer overflow", "CVE-2019-18634: a long password overflows a buffer, which gives root to every user. Based on the version; the distribution may have fixed it without changing that.", "").fix("Update the package sudo, or remove pwfeedback from sudoers.").about("CVE-2019-18634"));
    }

    for r in &rules {
        let root = r.as_root();
        let mut best: Option<(Severity, bool, &Command, Verdict)> = None;
        for c in r.commands.iter().take(500) {
            let v = judge(cx, c, &path, old_edit);
            let free = c.free || always || cached;
            // With a password the rule is a lead, without one it is the way in.
            let sev = match v.sev { _ if v.note.is_empty() => Info, s if free => s, Critical | High => Medium, _ => Info };
            if best.as_ref().is_none_or(|b| sev > b.0) { best = Some((sev, free, c, v)); }
        }
        let Some((mut sev, free, c, mut v)) = best else { continue };
        if !root && r.names("ALL") && old(&[0], &[1, 8, 28]) && unfixed(file, 1_570_492_800) {
            (sev, v.note) = (if free { High } else { Medium }, format!("sudo -u#-1 may run it as root in spite of the rule (CVE-2019-14287), unless the distribution fixed it. {}", v.note));
        } else if !root && !v.note.is_empty() {
            let who = r.users.iter().find(|u| !u.starts_with('!')).map_or("", String::as_str);
            let group = r.groups.iter().any(|g| matches!(g.as_str(), "ALL" | "root" | "docker" | "disk" | "shadow" | "lxd" | "sudo"));
            let who = cx.me.named(who.trim_start_matches('#'));
            sev = sev.min(High);
            if who == cx.me.name && r.groups.is_empty() {
                (sev, v.note) = (Info, "It runs as yourself, which gives nothing new.".into());
            } else if who == cx.me.name {
                // As ourselves it gives nothing new, unless the group does.
                if !group { sev = Info; }
                v.note = format!("{} It runs with the group {}: sudo -g {} COMMAND.", v.note.replace("sudo -i", "sudo -g GROUP COMMAND"), r.groups.join(" or "), r.groups.first().map_or("GROUP", |g| if g == "ALL" { "docker" } else { g }));
            } else {
                let (text, mut user) = if who == "ALL" { ("any user but root", "USER".to_string()) } else { (who.as_str(), who.clone()) };
                if group && let Some(g) = r.groups.first().filter(|g| *g != "ALL") { user += &format!(" -g {g}"); }
                v.note = format!("{} It runs as {text}, so run this audit again as that user: sudo -u {user} COMMAND.", v.note.replace("sudo -i", &format!("sudo -u {user} -i")));
            }
        }
        if cached && sev > Info { v.note += " sudo remembers your password at the moment, so this works right away."; }
        if !free { v.note += " Needs your password."; }
        // With several commands say which one is meant.
        if r.commands.len() > 1 && sev > Info { v.note = format!("{}: {}", shown(&c.text, cx.show), v.note); }
        let exe = c.text.split_whitespace().next().unwrap_or("");
        out.push(Lead::new(sev, "sudo", format!("sudo rule: {}", shown(&r.line, cx.show)), v.note, "").fix(v.fix.as_deref().unwrap_or(NARROW)).when(if sev >= High { When::Now } else { When::Maybe }).about(v.about.unwrap_or_else(|| format!("sudo {exe}").into())));
    }
}

/// Hide passwords in a rule. `NOPASSWD: x` is not one.
fn shown(text: &str, show: bool) -> String { secrets::hide(&text.replace("PASSWD:", "PASSWD\u{1}"), show).replace('\u{1}', ":") }

/// Rules in doas.conf that apply to us. The last match wins, so a later deny takes a permit back.
fn doas(cx: &Ctx, out: &Section) {
    let files = ["/etc/doas.conf", "/usr/local/etc/doas.conf"].map(PathBuf::from).into_iter().chain(list("/etc/doas.d"));
    let texts: Vec<_> = files.map(|f| (read(&f), f)).collect();
    let installed = ["/usr/bin/doas", "/usr/local/bin/doas", "/bin/doas", "/run/wrappers/bin/doas"].iter().any(|p| Path::new(p).is_file());
    for mut l in doas_rules(cx, &texts) {
        // A file that a removed package left behind.
        if !installed { l.f.severity = Info; l.f.detail = "doas is not installed, so the rule has no effect.".into(); }
        out.push(l);
    }
}

fn doas_rules(cx: &Ctx, files: &[(String, PathBuf)]) -> Vec<Lead> {
    let me = &cx.me;
    let mut rules: Vec<(String, String, Lead)> = Vec::new();
    for (text, file) in files {
        for l in text.replace("\\\n", " ").lines().map(|l| l.split('#').next().unwrap_or("").trim()).take(5000) {
            // setenv { A=1 B } has blanks inside.
            let bare = match (l.find('{'), l.rfind('}')) { (Some(a), Some(b)) if a < b => format!("{} {}", &l[..a], &l[b + 1..]), _ => l.to_string() };
            let mut w = bare.split_whitespace();
            let permit = match w.next() { Some("permit") => true, Some("deny") => false, _ => continue };
            let mut free = false;
            let who = w.by_ref().find(|x| { free |= *x == "nopass"; !matches!(*x, "nopass" | "nolog" | "persist" | "keepenv" | "setenv") }).unwrap_or("");
            let ours = who.strip_prefix(':').map_or(who == me.name || who == me.uid.to_string(), |g| me.groups.iter().any(|x| x == g) || g.parse().is_ok_and(|g| me.gids.contains(&g)));
            if !ours { continue; }
            let rest: Vec<_> = w.collect();
            let at = |key: &str| rest.iter().position(|x| *x == key);
            let after = |key: &str| at(key).and_then(|i| rest.get(i + 1)).map_or("", |x| x).to_string();
            let (target, cmd) = (after("as"), after("cmd"));
            // `args` without arguments means that none are allowed, which sudo writes as "".
            let args = at("args").map(|i| rest.get(i + 1..).unwrap_or_default().join(" ")).map(|a| if a.is_empty() { "\"\"".into() } else { a });
            rules.retain(|r| !((target.is_empty() || r.0 == target) && (cmd.is_empty() || r.1 == cmd)));
            if !permit { continue; }
            let c = Command { text: if cmd.is_empty() { "ALL".into() } else { format!("{cmd} {}", args.as_deref().unwrap_or("")).trim().into() }, free, ..Default::default() };
            let v = judge(cx, &c, DEFAULT_PATH, false);
            let root = matches!(target.as_str(), "" | "root");
            let sev = match v.sev { s if free && root => s, s if free => s.min(High), Critical | High => Medium, _ => Info };
            let note = format!("{}{}", v.note.replace("sudo -i", "doas -s"), if free { "" } else { " Needs your password." });
            rules.push((target, cmd.clone(), Lead::new(sev, "doas", format!("doas rule: {l}"), note, file.to_string_lossy()).fix(v.fix.as_deref().unwrap_or(NARROW)).when(if sev >= High { When::Now } else { When::Maybe }).about(v.about.unwrap_or_else(|| format!("doas {cmd}").into()))));
        }
    }
    rules.into_iter().map(|r| r.2).collect()
}

#[cfg(test)]
mod tests {
    use super::super::access::{Me, tests::scratch};
    use super::super::collect;
    use super::*;
    use crate::report::Finding;

    fn cx() -> Ctx { Ctx { me: Me::fake("bob", &["bob", "ops"]), show: false, fast: false } }
    const HEAD: &str = "Matching Defaults entries for bob on web:\n    env_reset, secure_path=/usr/sbin\\:/usr/bin\n\nUser bob may run the following commands on web:\n";
    fn run(head: &str, body: &str, v: &[u32]) -> Vec<Finding> { collect(|o| rules(&cx(), &format!("{head}{body}"), v, Path::new("/does/not/exist"), o)) }
    /// The severity of one rule on a current sudo, next to a harmless rule without a password.
    fn one(rule: &str) -> (Severity, String) {
        let f = run(HEAD, &format!("    {rule}\n    (root) NOPASSWD: /usr/bin/true-nothing\n"), &[1, 9, 17, 2]);
        (f[0].severity, f[0].detail.clone())
    }

    #[test]
    fn tags_hold_until_undone() {
        let (_, r) = parse("User x may run the following commands on y:\n    (root) NOPASSWD: /a, PASSWD: /b, NOPASSWD: SETENV: /c x\\,y, NOEXEC: NOSETENV: sha256:abcd /d, !/e\n    (al, bo : staff) CWD=/x CHROOT=* /f,\n        /g\n");
        let got: Vec<_> = r[0].commands.iter().map(|c| (c.text.as_str(), c.free, c.setenv, c.noexec)).collect();
        assert_eq!(got, [("/a", true, false, false), ("/b", false, false, false), ("/c x,y", true, true, false), ("/d", true, false, true)]);
        assert_eq!((r[1].users.as_slice(), r[1].groups.as_slice()), (["al".to_string(), "bo".into()].as_slice(), ["staff".to_string()].as_slice()));
        assert_eq!(r[1].commands.iter().map(|c| (c.text.as_str(), c.chroot)).collect::<Vec<_>>(), [("/f", true), ("/g", true)]);
    }

    #[test]
    fn what_a_rule_is_worth() {
        for (rule, want) in [
            ("(ALL) NOPASSWD: ALL", Critical), ("(ALL : ALL) ALL", Medium), ("(root) NOPASSWD: /usr/bin/vim", Critical), ("(root) /usr/bin/vim", Medium), ("(root) NOPASSWD: /usr/bin/vim /etc/motd", Critical),
            ("(root) NOPASSWD: /usr/bin/systemctl restart nginx", Medium), ("(root) NOPASSWD: /usr/bin/systemctl status nginx", Critical), ("(root) NOPASSWD: /usr/bin/systemctl restart *", Medium), ("(root) NOPASSWD: /usr/bin/systemctl * nginx", Critical), ("(root) NOPASSWD: /usr/bin/systemctl enable *", Critical), ("(root) NOPASSWD: /usr/sbin/service * restart", Critical), ("(root) NOPASSWD: /usr/sbin/service nginx *", Medium),
            ("(root) NOPASSWD: list", Info), ("(root) NOPASSWD: /opt/app/install", Medium), ("(root) NOPASSWD: ^/usr/bin/(vi|less)$ ^/var/log/[a-z]+$", Critical), ("(root) NOPASSWD: ^/usr/bin/id$", Medium), ("(bob : docker) NOPASSWD: /usr/bin/id", Medium), ("(#0) NOPASSWD: /usr/bin/vim", Critical), ("(root) NOPASSWD: /usr/bin/base64", High), ("(root) NOPASSWD: /usr/sbin/useradd", Critical),
            ("(root) NOPASSWD: NOEXEC: /usr/bin/less", High), ("(root) NOPASSWD: SETENV: /usr/bin/uptime", Critical), ("(root) NOPASSWD: sudoedit /etc/motd", Medium), ("(root) NOPASSWD: sudoedit /etc/sudoers.d/x", Critical), ("(www-data) NOPASSWD: /usr/bin/vim", High),
            ("(bob) NOPASSWD: /usr/bin/vim", Info), ("(root) NOPASSWD: /usr/bin/uptime", Medium), ("(root) /usr/bin/uptime", Info), ("(root) NOPASSWD: /usr/bin/", Critical), ("(root) NOPASSWD: /usr/bin/*", Critical), ("(root) NOPASSWD: !/usr/bin/su, /usr/bin/uptime", Medium),
            ("(root) NOPASSWD: PASSWD: /usr/bin/vim, NOPASSWD: /usr/bin/uptime", Medium), ("(ALL, !root) NOPASSWD: /usr/bin/vim", High), ("(root) NOPASSWD: CHROOT=* /usr/bin/uptime", Critical), ("(root) NOPASSWD: /usr/bin/python3 -c \"\"", Medium),
        ] { let (sev, why) = one(rule); assert_eq!(sev, want, "{rule}: {why}"); }
        assert!(one("(root) NOPASSWD: /usr/bin/find").1.contains("gtfobins/find/#sudo"));
        assert_eq!(one("(bob) NOPASSWD: ALL"), (Info, "It runs as yourself, which gives nothing new.".to_string()));
        for (rule, text) in [("(al) NOPASSWD: ALL", "sudo -u al -i"), ("(ALL, !root) NOPASSWD: ALL", "sudo -u USER -i"), ("(al : docker) NOPASSWD: ALL", "sudo -u al -g docker -i"), ("(bob : docker) NOPASSWD: /usr/bin/id", "sudo -g docker COMMAND")] { let why = one(rule).1; assert!(why.contains(text) && !why.contains("sudo -i"), "{rule}: {why}"); }
    }

    #[test]
    fn scripts_and_paths_of_ours() {
        let d = scratch("sudo");
        let mine = d.join("job.sh");
        std::fs::write(&mine, "#!/bin/sh\nid\n").unwrap();
        for rule in [format!("(root) NOPASSWD: {}", mine.display()), format!("(root) NOPASSWD: /usr/bin/bash {} --x", mine.display()), format!("(root) NOPASSWD: {}/", d.display()), format!("(root) NOPASSWD: {}/*.sh", d.display()), format!("(root) NOPASSWD: {}/not-there", d.display())] { assert_eq!(one(&rule).0, Critical, "{rule}"); }
        assert_eq!(one(&format!("(root) NOPASSWD: /usr/bin/uptime {}", mine.display())).0, Medium);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn relative_paths_in_a_script() {
        for (body, want, text) in [("./initdb.sh", Critical, "initdb.sh is taken from the directory you are in"), ("tar czf /root/x.tgz *", Critical, "tar gets *"), ("cd /usr && ./initdb.sh", Medium, "Find out"), ("cd $X && ./initdb.sh", Medium, "Find out")] {
            let mut shell = Shell::new(DEFAULT_PATH, Some(OURS.into()), Path::new("/root"));
            shell.text(body);
            let w = ways(&cx(), &shell.done(), Path::new("/root"));
            assert_eq!(w.first().map(|w| w.severity(true) == want && w.why.contains(text) && w.fix().contains("full paths")), (want == Critical).then_some(true), "{body}: {w:?}");
        }
    }

    #[test]
    fn answers_without_rules() {
        let f = |t: &str| refusal(t).map(|l| (l.f.severity, l.f.detail));
        assert_eq!(f("Sorry, user bob may not run sudo on jail.\n"), Some((Info, String::new())));
        assert_eq!(f("User bob is not allowed to run sudo on jail.\n"), Some((Info, String::new())));
        assert!(f("sudo: a password is required\n").is_some_and(|l| l.0 == Low && l.1.contains("password is needed")) && f("").is_some());
        assert!(f("sudo: The \"no new privileges\" flag is set\n").is_some_and(|l| l.1.contains("no new privileges")));
        assert!(f(HEAD).is_none());
    }

    #[test]
    fn passwords() {
        // No rule without a password, and yet sudo has answered: it remembers ours.
        let f = run(HEAD, "    (ALL : ALL) ALL\n", &[1, 9, 17, 2]);
        assert!(f[0].severity == Critical && f[0].detail.contains("remembers"), "{f:?}");
        assert_eq!(run(&HEAD.replace("env_reset", "env_reset, listpw=never"), "    (ALL : ALL) ALL\n", &[1, 9])[0].severity, Medium);
        assert_eq!(run(&HEAD.replace("env_reset", "!authenticate"), "    (ALL : ALL) ALL\n", &[1, 9])[0].severity, Critical);
        // Secrets in rules are masked, the tag is not.
        let t = &run(HEAD, "    (root) NOPASSWD: /opt/dump --password=Sup3rS3cretPw app, NOPASSWD: sudoedit /opt/x\n", &[1, 9])[0].title;
        assert!(t.contains("Sup****") && t.contains("NOPASSWD: /opt/dump") && t.contains("NOPASSWD: sudoedit"), "{t}");
    }

    #[test]
    fn known_bugs() {
        let v = |s: &str| ver(s);
        let count = |s: &str| collect(|o| bugs(&v(s), s, Path::new("/does/not/exist"), o)).into_iter().filter(|f| f.severity == High || f.title.contains("Samedit") || f.title.contains("chroot")).count();
        for (s, n) in [("1.8.31p2", 1), ("1.8.32", 0), ("1.9.5p1", 1), ("1.9.5p2", 0), ("1.9.14", 1), ("1.9.17", 1), ("1.9.17p1", 0), ("", 0)] { assert_eq!(count(s), n, "{s}"); }
        // Rules that only such a version makes dangerous.
        let f = run(HEAD, "    (ALL, !root) NOPASSWD: /usr/bin/uptime\n    (root) NOPASSWD: sudoedit /etc/motd\n", &[1, 8, 21, 2]);
        assert_eq!(f[0].detail.contains("CVE-2019-14287"), unfixed(Path::new("/does/not/exist"), 1), "{f:?}");
        assert_eq!(f[1].detail.contains("CVE-2023-22809"), unfixed(Path::new("/does/not/exist"), 1), "{f:?}");
    }

    #[test]
    fn kept_variables() {
        let head = HEAD.replace("env_reset", "env_reset, env_keep+=LD_PRELOAD");
        let f = run(&head, "    (root) NOPASSWD: /usr/bin/uptime\n", &[1, 9, 17, 2]);
        assert_eq!((f[0].severity, f[0].title.as_str()), (Critical, "sudo keeps LD_PRELOAD"));
        assert_eq!(run(&HEAD.replace("env_reset", "env_reset, env_keep+=\"LANG LD_*\""), "    (root) NOPASSWD: /usr/bin/uptime\n", &[1, 9, 17, 2])[0].title, "sudo keeps LD_PRELOAD");
        let f = run(&head, "    (al) NOPASSWD: /usr/bin/uptime\n", &[1, 9, 17, 2]);
        assert!(f[0].severity == High && !f[0].detail.contains("as root"), "{f:?}");
        assert!(!run(HEAD, "    (root) NOPASSWD: /opt/LD_PRELOAD\n", &[1, 9]).iter().any(|f| f.title.contains("keeps")));
    }

    #[test]
    fn doas_conf() {
        let f = |t: &str| doas_rules(&cx(), &[(t.to_string(), "/etc/doas.conf".into())]).into_iter().map(|l| l.f.severity).collect::<Vec<_>>();
        for (t, want) in [
            ("permit nopass bob as root cmd vim\n", vec![Critical]), ("permit persist :ops\n", vec![Medium]), ("permit nopass setenv { A=1 B } bob\n", vec![Critical]), ("permit nopass bob\ndeny bob\n", vec![]), ("permit nopass al\npermit nopass :wheel\n# permit nopass bob\n", vec![]),
            ("permit nopass bob as al cmd vim\n", vec![High]), ("permit nopass bob cmd reboot args\n", vec![Medium]), ("permit nopass bob cmd systemctl args restart x\n", vec![Medium]), ("permit nopass bob cmd vim\npermit bob cmd vim\n", vec![Medium]), ("permit\nxx {\n}", vec![]),
        ] { assert_eq!(f(t), want, "{t}"); }
    }

    #[test]
    fn damaged_rules() {
        let cx = cx();
        super::super::access::tests::mangle(&format!("{HEAD}    (al, !root : staff) CWD=/x NOPASSWD: SETENV: /usr/bin/v* x\\,y, sha256:ab /d/, sudoedit /etc/x, !/e\n        /g\n"), |t| { collect(|o| rules(&cx, t, &[1, 8, 21], Path::new("/x"), o)); });
        super::super::access::tests::mangle("permit nopass setenv { A=1 B } bob as root cmd /usr/bin/vim args a b\ndeny :ops cmd x\n", |t| { doas_rules(&cx, &[(t.to_string(), "/x".into())]); });
    }
}

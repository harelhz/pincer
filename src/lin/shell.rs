//! A small reader for shell commands. It tells what a cron job, a service, a
//! sudo rule or a script runs, where it works and which files it writes.
//!
//! It only looks at the text: nothing is executed and no file is touched. What
//! depends on data that is not in the text is unknown, and left out.
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

/// Stands for a part of a word that is not known.
const UNKNOWN: char = '\u{1}';
const MAX_TEXT: usize = 64 * 1024;
const MAX_ITEMS: usize = 300;
/// Nested commands and wrappers to follow.
const MAX_DEPTH: u8 = 8;

/// Words that come before a command, and commands that run nothing by themselves.
const KEYWORDS: &[&str] = &["if", "then", "else", "elif", "do", "while", "until", "!", "{", "exec", "command", "builtin", "eval", "time", "coproc"];
const BUILTIN: &[&str] = &["test", "[", "[[", "]]", "]", "case", "esac", "done", "fi", "}", "echo", "printf", "umask", "ulimit", "true", "false", ":", "exit", "set", "unset", "read", "wait", "trap",
    "return", "kill", "break", "continue", "shift", "select", "let", "getopts", "alias", "type", "hash", "shopt", "popd", "times", "jobs", "bg", "fg", "logout", "mapfile"];

/// A program or script that runs, with the directory and search path at that point.
#[derive(Clone, Debug)]
pub struct Exec { pub file: PathBuf, pub cwd: Option<PathBuf>, pub path: String }

/// What a command does, as far as its text tells.
#[derive(Default, Debug)]
pub struct Runs {
    pub files: Vec<Exec>,
    /// Programs called without a path; `file` is the bare name.
    pub names: Vec<Exec>,
    /// Directories whose whole content is executed.
    pub all_in: Vec<PathBuf>,
    /// Directories it changes to.
    pub dirs: Vec<PathBuf>,
    /// Files its output goes to.
    pub writes: Vec<PathBuf>,
    /// Programs that take file names from a bare `*` as options, with the directory.
    pub globs: Vec<(String, Option<PathBuf>)>,
    /// Directories from which a program loads code by name, such as the modules of a Python script.
    pub loads: Vec<PathBuf>,
    /// What runs as another user, as in `su bob -c x`.
    pub others: Vec<(String, Runs)>,
}

impl Runs {
    fn len(&self) -> usize { self.files.len() + self.names.len() + self.all_in.len() + self.dirs.len() + self.writes.len() + self.globs.len() + self.loads.len() + self.others.len() }
}

pub struct Shell {
    runs: Runs,
    /// How much is in `others`, which counts for the limit as well.
    spent: usize,
    cwd: Option<PathBuf>,
    vars: HashMap<String, String>,
    functions: HashSet<String>,
    depth: u8,
    case: u32,
    /// The file that the command being read gets as its input.
    input: Option<String>,
}

/// Program name without directory and version: `/usr/bin/python3.12` is `python`.
pub fn base(p: &str) -> &str {
    let n = p.rsplit('/').next().unwrap_or(p);
    let t = n.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if t.is_empty() { n } else { t }
}

/// Path without `.` parts and double slashes. `..` stays, because of links.
fn tidy(p: &Path) -> PathBuf { p.components().filter(|c| *c != Component::CurDir).collect() }

fn is_shell(b: &str) -> bool { matches!(b, "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "mksh" | "rbash") }

/// Interpreters: options with a value, and options after which no script follows.
fn interpreter(b: &str) -> Option<(&'static str, &'static str)> {
    Some(match b {
        _ if is_shell(b) => ("-o +o -O +O --rcfile --init-file", ""),
        "python" | "pypy" => ("-W -X -Q --check-hash-based-pycs", "-c -m"),
        "perl" => ("", "-e -E"),
        "php" | "php-cgi" => ("-d -c -z", "-r -a -m -i"),
        "ruby" => ("-I -r -C -E", "-e"),
        "node" | "nodejs" => ("-r --require --import --loader", "-e -p --eval --print"),
        "lua" | "luajit" => ("-l", "-e"),
        "tclsh" | "expect" | "Rscript" | "ansible-playbook" => ("-i --inventory -e --extra-vars -u -l", ""),
        _ => return None,
    })
}

/// Programs that take their code from the directory they are started in.
const FROM_CWD: &[&str] = &["gunicorn", "uvicorn", "hypercorn", "flask", "celery", "npm", "npx", "yarn", "pnpm", "rake", "bundle", "docker-compose", "podman-compose"];

/// The value of the first option in `want`, and where the operands start. `valued` lists all options that have a value.
fn options<'a>(args: &'a [String], valued: &str, want: &[&str]) -> (Option<&'a str>, usize) {
    let (mut found, mut i) = (None, 0);
    while let Some(a) = args.get(i).filter(|a| a.starts_with('-') && a.len() > 1) {
        i += 1;
        if a == "--" { break; }
        let has_value = |o: &str| valued.split(' ').any(|v| v == o);
        let (name, value) = if a.starts_with("--") {
            match a.split_once('=') { Some((n, v)) => (n.to_string(), Some(v)), None => (a.clone(), None) }
        } else {
            // `-nu bob` and `-ubob`: the first letter that has a value ends the group.
            let Some((at, c)) = a.char_indices().skip(1).find(|(_, c)| has_value(&format!("-{c}"))) else { continue };
            (format!("-{c}"), a.get(at + c.len_utf8()..).filter(|v| !v.is_empty()))
        };
        let value = value.or_else(|| { let v = has_value(&name).then(|| args.get(i)).flatten(); i += usize::from(v.is_some()); v.map(String::as_str) });
        if found.is_none() && want.contains(&name.as_str()) { found = value; }
    }
    (found, i)
}

/// Programs that run the command they are given: options with a value, and operands before that command.
fn wrapper(b: &str) -> Option<(&'static str, usize)> {
    Some(match b {
        "env" => ("-u --unset -C --chdir", 0),
        "nice" => ("-n --adjustment", 0),
        "ionice" => ("-c --class -n --classdata -p", 0),
        "nohup" | "setsid" | "time" | "chronic" | "eatmydata" | "dumb-init" | "tini" | "catatonit" | "busybox" | "toybox" | "unbuffer" | "faketime" => ("", 0),
        "timeout" => ("-s --signal -k --kill-after", 1),
        "flock" => ("-w --timeout -E --conflict-exit-code", 1),
        "sudo" | "doas" => ("-u --user -g --group -U -h -p -C -r -t -T -D -R", 0),
        "runuser" => ("-u --user -g --group -G -s --shell", 0),
        "chpst" => ("-u -U -b -/ -e -n -l -L -m -d -o -p -f -c", 0),
        "xargs" => ("-I -n -P -L -d -s -a -E", 0),
        "stdbuf" => ("-i -o -e", 0),
        "chrt" => ("-T -P -D", 1),
        "taskset" | "gosu" | "su-exec" | "setuidgid" | "s6-setuidgid" => ("", 1),
        "unshare" | "nsenter" => ("-t --target -S -G -R -w", 0),
        "setpriv" => ("--reuid --regid --ruid --euid --rgid --egid --groups --inh-caps --ambient-caps --bounding-set", 0),
        "systemd-run" | "systemd-inhibit" | "systemd-cat" | "watch" | "strace" | "ltrace" => ("--uid --gid -u --unit -p --property -E --setenv -t -n --interval -o -e --who --what --why", 0),
        _ => return None,
    })
}

impl Shell {
    pub fn new(path: &str, cwd: Option<PathBuf>, home: &Path) -> Self {
        let vars = [("PATH", path.to_string()), ("HOME", home.to_string_lossy().into_owned())].map(|(k, v)| (k.to_string(), v));
        Self { runs: Runs::default(), spent: 0, cwd, vars: vars.into(), functions: HashSet::new(), depth: 0, case: 0, input: None }
    }
    pub fn done(self) -> Runs { self.runs }

    fn full(&self) -> bool { self.runs.len() + self.spent > MAX_ITEMS }

    /// Read a command that runs as another user. What it does goes into a list of its own.
    fn switched(&mut self, user: Option<&str>, read: impl FnOnce(&mut Self)) {
        let Some(user) = user else { return read(self) };
        // `www-data:www-data` names a group as well.
        let user = if user.contains(UNKNOWN) { "an unknown user" } else { user.split([':', '.']).next().unwrap_or(user) };
        let (outer, cwd, home) = (std::mem::take(&mut self.runs), self.cwd.clone(), self.vars.remove("HOME"));
        read(self);
        let inner = std::mem::replace(&mut self.runs, outer);
        self.cwd = cwd;
        if let Some(h) = home { self.vars.insert("HOME".into(), h); }
        self.spent += inner.len();
        if inner.len() > 0 { self.runs.others.push((user.into(), inner)); }
    }

    /// Read shell text, such as a script or the argument of `sh -c`.
    pub fn text(&mut self, s: &str) {
        if self.depth >= MAX_DEPTH { return; }
        self.depth += 1;
        let c: Vec<char> = s.chars().take(MAX_TEXT).collect();
        self.parse(&c);
        self.depth -= 1;
    }

    fn parse(&mut self, c: &[char]) {
        let mut i = 0;
        let mut words: Vec<String> = Vec::new();
        let (mut subshells, mut heredocs) = (Vec::new(), Vec::<String>::new());
        let mut pattern = false;
        while let Some(&x) = c.get(i) {
            if self.full() { return; }
            if pattern {
                // `a | b)` of a case clause is no command.
                if x.is_whitespace() { i += 1; continue; }
                if c[i..].starts_with(&['e', 's', 'a', 'c']) { self.case = self.case.saturating_sub(1); } else { while c.get(i).is_some_and(|x| *x != ')') { i += 1; } i += 1; }
                pattern = false;
                continue;
            }
            match x {
                ' ' | '\t' | '\r' => i += 1,
                '\\' if c.get(i + 1) == Some(&'\n') => i += 2,
                '#' => while c.get(i).is_some_and(|x| *x != '\n') { i += 1; },
                '&' if c.get(i + 1) == Some(&'>') => i += 1,
                '\n' | ';' | '|' | '&' => {
                    // `cat FILE | sh` runs FILE.
                    let fed = match words.as_slice() { [cat, file] if x == '|' && c.get(i + 1) != Some(&'|') && base(cat) == "cat" => Some(file.clone()), _ => None };
                    self.simple(std::mem::take(&mut words));
                    if fed.is_some() { self.input = fed; }
                    i += 1;
                    if x == '\n' { for end in heredocs.drain(..) { i = skip_heredoc(c, i, &end); } }
                    if x == ';' && self.case > 0 && matches!(c.get(i), Some(';' | '&')) { i += 1; pattern = true; }
                }
                '(' if words.last().is_some_and(|w| w.ends_with('=')) => i = closing(c, i),
                '(' if c.get(i + 1) == Some(&'(') => i = closing(c, i),
                '(' if words.len() == 1 && c.get(i + 1) == Some(&')') => { self.functions.extend(words.drain(..)); i += 2; }
                '(' => { self.simple(std::mem::take(&mut words)); subshells.push(self.cwd.clone()); i += 1; }
                ')' => {
                    self.simple(std::mem::take(&mut words));
                    if let Some(d) = subshells.pop() { self.cwd = d; }
                    i += 1;
                }
                '<' | '>' => i = self.redirect(c, i, &mut heredocs),
                _ => {
                    let w = self.word(c, &mut i);
                    // The 2 of `2>file` is no argument.
                    if matches!(c.get(i), Some('<' | '>')) && !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()) { continue; }
                    if w == "in" && words.iter().find(|f| !KEYWORDS.contains(&f.as_str())).is_some_and(|f| f == "case") { words.clear(); self.case += 1; pattern = true; continue; }
                    words.push(w);
                }
            }
        }
        self.simple(words);
    }

    /// One word with quotes removed and known variables filled in. Always moves on.
    fn word(&mut self, c: &[char], i: &mut usize) -> String {
        let mut w = String::new();
        while let Some(&x) = c.get(*i) {
            match x {
                _ if x.is_whitespace() || ";|&()<>".contains(x) => break,
                '\\' => { if let Some(n) = c.get(*i + 1).filter(|n| **n != '\n') { w.push(*n); } *i += 2; }
                '\'' => { *i += 1; while let Some(n) = c.get(*i).filter(|n| **n != '\'') { w.push(*n); *i += 1; } *i += 1; }
                '"' => {
                    *i += 1;
                    while let Some(&n) = c.get(*i).filter(|n| **n != '"') {
                        match n {
                            '\\' => { if let Some(n) = c.get(*i + 1) { w.push(*n); } *i += 2; }
                            '$' | '`' => self.expand(c, i, &mut w),
                            _ => { w.push(n); *i += 1; }
                        }
                    }
                    *i += 1;
                }
                '$' | '`' => self.expand(c, i, &mut w),
                '~' if w.is_empty() => {
                    // The home of somebody else, as in ~bob/x, is not known here.
                    match self.vars.get("HOME").filter(|_| c.get(*i + 1).is_none_or(|n| *n == '/' || n.is_whitespace())) { Some(h) => w += h, None => w.push(UNKNOWN) }
                    *i += 1;
                }
                _ => { w.push(x); *i += 1; }
            }
        }
        w
    }

    /// `$x`, `${x}`, `$(cmd)` or a command in backticks.
    fn expand(&mut self, c: &[char], i: &mut usize, w: &mut String) {
        let from = *i + 1;
        if c.get(*i) == Some(&'`') {
            let end = (from..c.len()).find(|j| c[*j] == '`').unwrap_or(c.len());
            self.nested(&c[from.min(end)..end]);
            *i = end + 1;
            return w.push(UNKNOWN);
        }
        match c.get(from) {
            Some('(') => {
                let end = closing(c, from);
                // `$((1 + 2))` is arithmetic.
                if c.get(from + 1) != Some(&'(') { self.nested(c.get(from + 1..end.saturating_sub(1)).unwrap_or_default()); }
                *i = end;
                w.push(UNKNOWN);
            }
            Some('{') => {
                let end = (from..c.len()).find(|j| c[*j] == '}').unwrap_or(c.len());
                let inner: String = c[from + 1..end.max(from + 1)].iter().collect();
                let name = inner.split(|x: char| !x.is_ascii_alphanumeric() && x != '_').next().unwrap_or("");
                match (self.vars.get(name), inner.get(name.len()..).unwrap_or("")) {
                    (Some(v), rest) if rest.is_empty() || rest.starts_with(":-") || rest.starts_with('-') => w.push_str(v),
                    (None, rest) if rest.starts_with(":-") => w.push_str(&rest[2..]),
                    _ => w.push(UNKNOWN),
                }
                *i = end + 1;
            }
            Some(x) if x.is_ascii_alphabetic() || *x == '_' => {
                let end = (from..c.len()).find(|j| !c[*j].is_ascii_alphanumeric() && c[*j] != '_').unwrap_or(c.len());
                let name: String = c[from..end].iter().collect();
                match self.vars.get(&name) { Some(v) => w.push_str(v), None => w.push(UNKNOWN) }
                *i = end;
            }
            Some(x) if x.is_ascii_digit() || "@*#?$!-".contains(*x) => { w.push(UNKNOWN); *i = from + 1; }
            _ => { w.push('$'); *i = from; }
        }
        // A chain of variables that contain each other must not grow without end.
        if w.len() > 4096 { w.clear(); w.push(UNKNOWN); }
    }

    /// A command inside another one. A `cd` in there has no effect outside.
    fn nested(&mut self, c: &[char]) {
        if self.depth >= MAX_DEPTH { return; }
        let (cwd, case, input) = (self.cwd.clone(), std::mem::take(&mut self.case), self.input.take());
        self.depth += 1;
        self.parse(c);
        self.depth -= 1;
        (self.cwd, self.case, self.input) = (cwd, case, input);
    }

    fn redirect(&mut self, c: &[char], mut i: usize, heredocs: &mut Vec<String>) -> usize {
        let op: String = c[i..].iter().take(3).take_while(|x| "<>&|-".contains(**x)).collect();
        // `<(cmd)` and `>(cmd)`.
        if op.len() == 1 && c.get(i + 1) == Some(&'(') {
            let end = closing(c, i + 1);
            self.nested(c.get(i + 2..end.saturating_sub(1)).unwrap_or_default());
            return end;
        }
        i += op.len();
        while matches!(c.get(i), Some(' ' | '\t')) { i += 1; }
        let to = self.word(c, &mut i);
        if op.starts_with("<<") { if !op.starts_with("<<<") && !to.is_empty() { heredocs.push(to); } return i; }
        let is_fd = op.contains('&') && to.bytes().all(|b| b.is_ascii_digit() || b == b'-');
        if op == "<" { self.input = Some(to); return i; }
        if op.starts_with('>') && !is_fd && !to.is_empty() && let Some(p) = self.abs(&to).filter(|p| !p.starts_with("/dev")) { self.runs.writes.push(p); }
        i
    }

    /// A word as an absolute path, if both the word and the current directory are known.
    fn abs(&self, w: &str) -> Option<PathBuf> {
        if w.is_empty() || w.contains(UNKNOWN) { return None; }
        if w.starts_with('/') { return Some(tidy(Path::new(w))); }
        Some(tidy(&self.cwd.as_ref()?.join(w)))
    }

    fn simple(&mut self, words: Vec<String>) {
        if words.is_empty() { return; }
        self.command(&words, 0);
        self.input = None;
    }

    /// One command with its arguments, as in `/proc/PID/cmdline`.
    pub fn command(&mut self, mut w: &[String], level: u8) {
        if level > MAX_DEPTH || self.full() { return; }
        while let Some(x) = w.first() {
            if KEYWORDS.contains(&x.as_str()) || self.assign(x) { w = &w[1..]; } else { break; }
        }
        let Some((prog, args)) = w.split_first() else { return };
        match prog.as_str() {
            "cd" | "pushd" => {
                let to = args.iter().find(|a| !a.starts_with('-') || a.len() == 1).cloned().or_else(|| self.vars.get("HOME").cloned()).unwrap_or_default();
                self.cwd = self.abs(&to).filter(|_| to != "-");
                if let Some(d) = &self.cwd { self.runs.dirs.push(d.clone()); }
                return;
            }
            "export" | "local" | "declare" | "readonly" | "typeset" => { for a in args { self.assign(a); } return; }
            "for" => {
                // Over files: remember the pattern, so that running "$f" means running all of them.
                if let (Some(name), Some(list)) = (args.first(), args.get(2..)) {
                    let one = list.iter().find(|x| x.contains('*')).or(if list.len() == 1 { list.first() } else { None });
                    match one.and_then(|x| self.abs(x)) { Some(p) => self.vars.insert(name.clone(), p.to_string_lossy().into_owned()), None => self.vars.remove(name) };
                }
                return;
            }
            "function" => { self.functions.extend(args.first().cloned()); return; }
            "." | "source" => { if let Some(f) = args.first() { if f.contains('/') { self.run(f); } else { self.script(f); } } return; }
            p if BUILTIN.contains(&p) || p.starts_with('-') || self.functions.contains(p) => return,
            _ => {}
        }
        self.run(prog);
        let b = base(prog);
        let text_after = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1));
        if matches!(b, "flock" | "script") && let Some(t) = text_after("-c").or(text_after("--command")) { return self.inline(t); }
        if b == "su" || (b == "runuser" && options(args, "-u --user", &["-u", "--user"]).0.is_none()) { return self.su(args); }
        if let Some((valued, skip)) = wrapper(b) {
            let want: &[&str] = match b { "sudo" | "doas" | "runuser" | "chpst" => &["-u", "--user"], "setpriv" => &["--reuid"], "systemd-run" => &["--uid"], _ => &[] };
            let (mut user, i) = options(args, valued, want);
            if matches!(b, "gosu" | "su-exec" | "setuidgid" | "s6-setuidgid") { user = args.get(i).map(String::as_str); }
            // sudo without a name means root, also in a job of somebody else.
            if matches!(b, "sudo" | "doas") { user = user.or(Some("root")); }
            return self.switched(user, |s| s.command(args.get(i + skip..).unwrap_or_default(), level + 1));
        }
        if let Some((valued, stop)) = interpreter(b) {
            let mut it = args.iter();
            while let Some(a) = it.next() {
                let option = a.starts_with(['-', '+']) && a.len() > 1;
                if !option {
                    // Python looks for modules next to the script first.
                    if b == "python" && let Some(d) = self.abs(a).and_then(|p| Some(p.parent()?.to_path_buf())) { self.runs.loads.push(d); }
                    return self.script(a);
                }
                if is_shell(b) && !a.starts_with("--") && a.contains('c') { if let Some(t) = it.find(|a| !a.starts_with(['-', '+'])) { self.inline(t); } return; }
                if is_shell(b) && !a.starts_with("--") && a.contains('s') { break; }
                if stop.split(' ').any(|s| s == a) {
                    // These are loaded before the directory comes into play.
                    const BUILT_IN: &[&str] = &["os", "sys", "io", "abc", "stat", "time", "codecs", "site", "builtins", "posix"];
                    let mut imports = || it.next().is_some_and(|t| t.split([';', '\n']).filter_map(|l| l.trim().strip_prefix("import ").or(l.trim().strip_prefix("from "))).flat_map(|l| l.split(" import").next().unwrap_or("").split(',')).any(|m| !BUILT_IN.contains(&m.trim())));
                    if b == "python" && !args.iter().any(|a| a == "-I" || a == "-P") && (a == "-m" || imports()) { self.runs.loads.extend(self.cwd.clone()); }
                    return;
                }
                if valued.split(' ').any(|v| v == a) { it.next(); }
            }
            // Without a script it reads its commands from the input.
            if let Some(f) = self.input.take() { self.script(&f); }
            return;
        }
        match b {
            "java" => {
                if let Some(j) = text_after("-jar") { self.script(j); }
                for f in ["-cp", "-classpath", "--class-path"].iter().filter_map(|f| text_after(f)).flat_map(|v| v.split(':')).filter(|f| !f.is_empty()) { self.script(f); }
            }
            "run-parts" => if let Some(d) = args.iter().filter(|a| !a.starts_with('-')).find_map(|a| self.abs(a)) { self.runs.all_in.push(d); },
            "start-stop-daemon" => {
                let user = text_after("--chuid").or(text_after("-c")).map(String::as_str);
                self.switched(user, |s| for f in ["--exec", "-x", "--startas", "-a"].iter().filter_map(|f| text_after(f)) { s.run(f); });
            }
            _ if FROM_CWD.contains(&b) || (matches!(b, "docker" | "podman") && args.first().is_some_and(|a| a == "compose")) => {
                match text_after("-f").or(text_after("--file")).filter(|_| b.contains("compose") || b == "docker" || b == "podman") {
                    Some(f) => self.script(f),
                    None => { let d = match text_after("--chdir") { Some(d) => self.abs(d), None => self.cwd.clone() }; self.runs.loads.extend(d); }
                }
            }
            "make" | "gmake" => {
                let dir = text_after("-C").or(text_after("--directory")).map_or(self.cwd.clone(), |d| self.abs(d));
                if let Some(d) = dir { let f = text_after("-f").map_or("Makefile", |f| f); self.runs.files.push(Exec { file: tidy(&d.join(f)), cwd: Some(d), path: self.path() }); }
            }
            "find" => {
                let from = args.first().filter(|a| !a.starts_with('-')).cloned().unwrap_or_else(|| ".".into());
                for (i, _) in args.iter().enumerate().filter(|(_, a)| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")) {
                    let cmd: Vec<_> = args[i + 1..].iter().take_while(|a| *a != ";" && *a != "+").map(|a| a.replace("{}", &format!("{}/*", from.trim_end_matches('/')))).collect();
                    self.command(&cmd, level + 1);
                }
            }
            "tar" | "rsync" | "chown" | "chmod" | "chgrp" | "zip" | "7z" | "7za" | "scp" if args.iter().any(|a| a.starts_with('*')) => self.runs.globs.push((b.into(), self.cwd.clone())),
            _ => {}
        }
    }

    /// `su [-] [user] -c command`, with the options before or after the name.
    fn su(&mut self, args: &[String]) {
        let (mut user, mut text, mut login) = (None, None, false);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-" | "-l" | "--login" => login = true,
                "-c" | "--command" | "--session-command" => text = it.next().map(String::as_str),
                "-s" | "--shell" | "-g" | "--group" | "-G" | "--supp-group" | "-w" | "--whitelist-environment" => { it.next(); }
                _ if a.starts_with("--command=") => text = a.get(10..),
                _ if a.starts_with("-c") => text = a.get(2..),
                _ if a.starts_with('-') => {}
                _ => user = user.or(Some(a.as_str())),
            }
        }
        let Some(t) = text else { return };
        self.switched(user.or(Some("root")), |s| { if login { s.cwd = None; } s.inline(t); });
    }

    /// Text that a shell gets as an argument.
    fn inline(&mut self, t: &str) { self.text(&t.replace(UNKNOWN, "$_")); }

    /// `NAME=value`: remember it. False if the word is something else.
    fn assign(&mut self, w: &str) -> bool {
        let Some((k, v)) = w.split_once('=') else { return false };
        let k = k.trim_end_matches('+');
        if k.is_empty() || k.starts_with(|c: char| c.is_ascii_digit()) || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { return false; }
        // An unknown addition to PATH does not make the rest of it unknown.
        let v = if k == "PATH" { v.split(':').filter(|d| !d.contains(UNKNOWN)).collect::<Vec<_>>().join(":") } else { v.to_string() };
        if v.contains(UNKNOWN) { self.vars.remove(k); } else if self.vars.len() < MAX_ITEMS { self.vars.insert(k.into(), v); }
        true
    }

    fn path(&self) -> String { self.vars.get("PATH").cloned().unwrap_or_default() }

    /// A program as it is called.
    fn run(&mut self, prog: &str) {
        if prog.is_empty() || prog.contains(UNKNOWN) { return; }
        if prog.contains('/') { return self.script(prog); }
        self.runs.names.push(Exec { file: prog.into(), cwd: self.cwd.clone(), path: self.path() });
    }

    /// A script given to an interpreter: a bare name is a file in the current directory.
    fn script(&mut self, f: &str) {
        let Some(p) = self.abs(f) else { return };
        if f.contains('*') { self.runs.all_in.push(p.components().take_while(|c| !c.as_os_str().to_string_lossy().contains('*')).collect()); return; }
        self.runs.files.push(Exec { file: p, cwd: self.cwd.clone(), path: self.path() });
    }
}

/// Position after the bracket that closes the one at `i`.
fn closing(c: &[char], mut i: usize) -> usize {
    let mut depth = 0usize;
    let mut quote = None;
    while let Some(&x) = c.get(i) {
        i += 1;
        match (quote, x) {
            (Some(q), _) if q == x => quote = None,
            // A quoted text may hold brackets, and "$(cmd)" is balanced anyway.
            (Some(_), _) => {}
            (None, '\\') => i += 1,
            (None, '\'' | '"') => quote = Some(x),
            (None, '(') => depth += 1,
            (None, ')') => { depth = depth.saturating_sub(1); if depth == 0 { break; } }
            _ => {}
        }
    }
    i.min(c.len())
}

fn skip_heredoc(c: &[char], mut i: usize, end: &str) -> usize {
    while i < c.len() {
        let stop = (i..c.len()).find(|j| c[*j] == '\n').unwrap_or(c.len());
        let line: String = c[i..stop].iter().take(200).collect();
        i = stop + 1;
        if line.trim() == end { break; }
    }
    i.min(c.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(cmd: &str) -> Runs {
        let mut s = Shell::new("/usr/bin:/bin", Some("/root".into()), Path::new("/root"));
        s.text(cmd);
        s.done()
    }
    fn all(r: &Runs) -> Vec<String> { r.files.iter().map(|f| f.file.to_string_lossy().into_owned()).chain(r.others.iter().flat_map(|o| all(&o.1))).collect() }
    fn files(cmd: &str) -> Vec<String> { all(&runs(cmd)) }
    fn names(cmd: &str) -> Vec<String> { runs(cmd).names.iter().map(|f| f.file.to_string_lossy().into_owned()).collect() }
    fn paths(v: &[PathBuf]) -> Vec<String> { v.iter().map(|p| p.to_string_lossy().into_owned()).collect() }

    #[test]
    fn finds_the_script_behind_wrappers() {
        for cmd in ["/a/x.sh", "flock -n /tmp/l /a/x.sh", "flock -w 5 /tmp/l -c '/a/x.sh --all'", "timeout -k 5 10m /a/x.sh", "sudo -u www-data /a/x.sh", "nice -n 5 ionice -c 3 /a/x.sh", "env -i A=1 /a/x.sh",
            "[ -x /b/test ] && /a/x.sh", "/bin/sh -c \"cd /a && ./x.sh\"", "bash -lc '/a/x.sh'", "su - bob -c '/a/x.sh'", "su bob -s /bin/sh -c /a/x.sh", "python3 -u -W ignore /a/x.sh", "cd /a; . ./x.sh",
            "cd /a && bash x.sh > /dev/null 2>&1", "if true; then /a/x.sh; fi", "(cd /a; ./x.sh)", "X=1 /a/x.sh # /b/no", "D=/a; \"$D/x.sh\"", "D=/a\n${D}/x.sh", "echo $(/a/x.sh)", "echo `/a/x.sh`",
            "php -f /a/x.sh", "java -Xmx1g -jar /a/x.sh", "/usr/bin/env python3 /a/x.sh", "/a//./x.sh", "chronic nohup setsid /a/x.sh &", "f() { /a/x.sh; }; f", "case \"$1\" in start|/b/no) /a/x.sh ;; stop) : ;; esac",
            "start-stop-daemon --start --exec /a/x.sh", "X=(/b/no /c/no); /a/x.sh", "cat <<EOF\n/b/no\nEOF\n/a/x.sh", "/a/x\\.sh", "$UNKNOWN/b; /a/x.sh",
            "bash < /a/x.sh", "sh -s one two </a/x.sh", "cat /a/x.sh | sh", "cat /a/x.sh |\n bash -e", "docker-compose -f /a/x.sh up", "docker compose -f /a/x.sh up -d", "su bob -c/a/x.sh", "su -s /bin/sh bob -c /a/x.sh", "runuser -u bob -- /a/x.sh", "runuser -l bob -c '/a/x.sh'"] {
            let all = files(cmd);
            let own: Vec<_> = all.iter().filter(|f| !matches!(f.as_str(), "/bin/sh" | "/usr/bin/env")).collect();
            assert_eq!(own, ["/a/x.sh"], "{cmd}");
        }
    }

    #[test]
    fn data_is_not_code() {
        for cmd in ["rsync -a /home/bob/data.db /root/backup", "/usr/bin/id > /dev/null", "[ -x /a/b ] && true", "test -f /a/b", "echo /a/b", "python3 -c 'x' /a/b", "perl -e 1 /a/b", "bash -c 'true' /a/b", "su bob /a/b", "cat <<< /a/b", "cat /a/b | grep x", "cat /a/b || sh", "wc < /a/b; sh", "~bob/x.sh", "su bob -c '~/x.sh'"] {
            assert!(files(cmd).iter().all(|f| f == "/usr/bin/id"), "{cmd}: {:?}", files(cmd));
        }
    }

    #[test]
    fn names_on_the_search_path() {
        assert_eq!(names("true && helper.sh"), ["helper.sh"]);
        assert_eq!(names("if true; then nice helper; fi"), ["nice", "helper"]);
        assert_eq!(names("FOO=1 helper2.sh -x"), ["helper2.sh"]);
        assert_eq!(names("work > /dev/null 2>&1"), ["work"]);
        assert_eq!(names("case $x in a|b) one;; c) two;; esac; three"), ["one", "two", "three"]);
        assert_eq!(names("case $x in a) one\nesac\ntwo"), ["one", "two"]);
        assert_eq!(names("f() { one; }\nf\nwhile read l; do two; done"), ["one", "two"]);
        assert_eq!(runs("PATH=/opt/b:$PATH; x").names[0].path, "/opt/b:/usr/bin:/bin");
        assert_eq!(runs("export PATH=$SOMETHING:/opt/b\nx").names[0].path, "/opt/b");
    }

    #[test]
    fn other_users() {
        for (cmd, who) in [("su bob -c /a/x.sh", "bob"), ("su - bob -c '/a/x.sh'", "bob"), ("su -c /a/x.sh", "root"), ("sudo -u bob /a/x.sh", "bob"), ("sudo -nu bob /a/x.sh", "bob"), ("sudo --user=bob -- /a/x.sh", "bob"), ("sudo -ubob /a/x.sh", "bob"), ("sudo /a/x.sh", "root"),
            ("runuser -u bob -- /a/x.sh", "bob"), ("gosu bob:staff /a/x.sh", "bob"), ("setpriv --reuid=bob --clear-groups /a/x.sh", "bob"), ("chpst -u bob /a/x.sh", "bob"), ("start-stop-daemon --start -c bob --exec /a/x.sh", "bob"), ("su \"$U\" -c /a/x.sh", "an unknown user"),
            ("if true; then nice sudo -u bob sh -c 'cd /a && ./x.sh'; fi", "bob")] {
            let r = runs(cmd);
            assert!(!r.files.iter().any(|f| f.file == Path::new("/a/x.sh")), "{cmd}");
            assert_eq!(r.others.iter().map(|o| (o.0.as_str(), all(&o.1).last().cloned())).collect::<Vec<_>>(), [(who, Some("/a/x.sh".to_string()))], "{cmd}");
        }
        // Afterwards everything is as before.
        assert_eq!(runs("sudo -u bob cd /b; ./y.sh").files[0].file, Path::new("/root/y.sh"));
    }

    #[test]
    fn code_from_a_directory() {
        for (cmd, dir) in [("cd /a && python3 -m app", "/a"), ("cd /a; gunicorn app:app", "/a"), ("gunicorn --chdir /a app:app", "/a"), ("cd /a && npm start", "/a"), ("python3 /a/x.py", "/a"), ("cd /a && docker-compose up", "/a")] { assert_eq!(paths(&runs(cmd).loads), [dir], "{cmd}"); }
        assert_eq!(paths(&runs("cd /a && python3 -c 'import os; from json import x'").loads), ["/a"]);
        for cmd in ["cd /a && python3 -I -m app", "cd /a && python3 -c ''", "cd /a && python3 -c 'import os, sys; print(1)'"] { assert!(runs(cmd).loads.is_empty(), "{cmd}"); }
    }

    #[test]
    fn whole_directories() {
        for (cmd, dir) in [("run-parts --report /etc/cron.daily", "/etc/cron.daily"), ("cd /opt/py; for f in *.py; do python3 \"$f\"; done", "/opt/py"), ("for f in /opt/s/*; do $f; done", "/opt/s"),
            ("sh /opt/s/*.sh", "/opt/s"), ("find /opt/s -name '*.sh' -exec sh {} \\;", "/opt/s"), ("cd / && run-parts --report /etc/cron.hourly", "/etc/cron.hourly")] {
            assert_eq!(paths(&runs(cmd).all_in), [dir], "{cmd}");
        }
        assert!(runs("for f in a b; do rm $f; done; for f in *.log; do gzip $f; done").all_in.is_empty());
    }

    #[test]
    fn writes_and_wildcards() {
        assert_eq!(paths(&runs("cd /x; a >> log 2>/y/err; b &> /z; c 2>&1 | tee /q; d >/dev/null").writes), ["/x/log", "/y/err", "/z"]);
        assert_eq!(runs("cd /var/www/html && tar czf /root/b.tgz *").globs, [("tar".to_string(), Some("/var/www/html".into()))]);
        assert_eq!(runs("cd $D; chown -R a *").globs, [("chown".to_string(), None)]);
        assert!(runs("tar czf /root/b.tgz /var/www/*; tar cf x ./*").globs.is_empty());
    }

    #[test]
    fn arguments_from_proc() {
        let argv = |a: &[&str]| { let mut s = Shell::new("/usr/bin", None, Path::new("/")); s.command(&a.iter().map(|x| x.to_string()).collect::<Vec<_>>(), 0); s.done() };
        assert_eq!(argv(&["/bin/sh", "-c", "cd '/a b'; ./x"]).files[1].file, Path::new("/a b/x"));
        assert_eq!(argv(&["/usr/bin/python3", "app.py"]).files.len(), 1);
    }

    #[test]
    fn hostile_text_ends() {
        for t in ["(", ")", "$(", "${", "`", "'", "\"", "\\", "<<", "<<E", ">", "&>", "case x in", "case x in a", "$((", "for", "for x", "for x in", "x=(", "f()", "\"$(", "${x:-", "$", "sh -c", "find -exec", "((", "<(", ";;", "\u{1}", "<", "sh <", "cat x |", "su", "su -c", "sudo -u", "sudo -", "gosu", "-", "su -\u{1}é -cé", "sudo -é bob"] { runs(t); }
        runs(&"$(".repeat(20_000));
        runs(&"sh -c \"".repeat(5_000));
        runs(&"a=$a$a$a$a$a$a$a$ab;".repeat(3_000));
        runs(&"(".repeat(60_000));
        runs(&"\"$(a)\"".repeat(10_000));
        runs(&"sudo ".repeat(10_000));
        runs(&"sudo -u a b;".repeat(5_000));
        runs(&"cat a | sh |".repeat(5_000));
        // Any cut of a real script.
        let s = "#!/bin/sh\nset -e\ncase \"$1\" in a|b) cd /x && for f in *.sh; do sh \"$f\" >>/l 2>&1; done;; *) X=$(id -u); [ \"$X\" = 0 ] || exit;; esac\ncat <<'EOF' | sh\nq\nEOF\n";
        for i in 0..s.len() { runs(&s[..i]); runs(&s[i..]); }
    }
}

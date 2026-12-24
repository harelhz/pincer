//! systemd units: writable unit files and services that run something we can change.
use super::access::{self, list, read};
use super::shell::Shell;
use super::ways::{Kind, Subject, Way, ways};
use super::{Ctx, Lead, Section, When, quoted, writable};
use crate::report::Severity::*;
use crate::stop;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Unit directories, strongest first: a unit in /etc replaces the one with the same name in /usr.
const DIRS: &[&str] = &["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";

/// The settings of a service that matter here.
#[derive(Debug, Default)]
struct Service {
    user: String,
    dir: Option<PathBuf>,
    path: Option<String>,
    exec: Vec<Exec>,
    env: Vec<String>,
    /// It has to be enabled to start at boot.
    install: bool,
}

/// A command line. `full` means root whatever User= says.
#[derive(Debug, PartialEq)]
struct Exec { key: String, full: bool, words: Vec<String> }

fn parse(text: &str) -> Service {
    let mut s = Service { user: "root".into(), ..Default::default() };
    let mut dynamic = false;
    for l in text.replace("\\\n", " ").lines() {
        let Some((k, v)) = l.split_once('=').map(|(k, v)| (k.trim(), v.trim())) else { continue };
        match k {
            // The last value counts, and an empty one resets it.
            "User" => s.user = if matches!(v, "" | "0") { "root".into() } else { v.into() },
            "WantedBy" | "RequiredBy" | "UpheldBy" => s.install = true,
            "DynamicUser" => dynamic = matches!(v, "yes" | "true" | "1" | "on"),
            "WorkingDirectory" => s.dir = v.trim_start_matches('-').starts_with('/').then(|| v.trim_start_matches('-').into()),
            "Environment" => for w in words(v) { if let Some(p) = w.strip_prefix("PATH=") { s.path = Some(p.into()); } },
            "EnvironmentFile" => s.env.push(v.trim_start_matches('-').trim_matches(['"', '\'']).into()),
            "ExecStart" | "ExecStartPre" | "ExecStartPost" | "ExecReload" | "ExecStop" | "ExecStopPost" | "ExecCondition" => {
                // An empty value drops the commands before it, as drop-ins do to replace them.
                if v.is_empty() { s.exec.retain(|e| e.key != k); continue; }
                let bare = v.trim_start_matches(['-', '@', ':', '+', '!', '|', ' ']);
                // A + or ! runs the command with full rights in spite of User=.
                let full = v[..v.len() - bare.len()].contains(['+', '!']);
                // A lone semicolon starts another command.
                for cmd in words(bare).split(|w| w == ";").take(50) { s.exec.push(Exec { key: k.into(), full, words: cmd.to_vec() }); }
            }
            _ => {}
        }
    }
    if dynamic && s.user == "root" { s.user = "a dynamic user".into(); }
    s
}

/// Split on blanks, honouring quotes.
fn words(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote) = (Vec::new(), None::<String>, None);
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => { quote = Some(c); cur.get_or_insert_default(); }
            None if c.is_whitespace() => out.extend(cur.take()),
            _ => cur.get_or_insert_default().push(c),
        }
    }
    out.extend(cur);
    out
}

pub fn check(cx: &Ctx, out: &Section) {
    let me = &cx.me;
    if me.uid == 0 { return; }
    let mut units: BTreeMap<OsString, PathBuf> = BTreeMap::new();
    let mut reported = BTreeSet::new();
    // The walk reports what we can change in the unit directories; this is for units that are links to other places.
    let mut held = |p: &Path, title: &str| if let Some(h) = me.hijack(p).filter(|h| !writable::decisive(&h.about.to_string_lossy())) && reported.insert(h.about.clone()) {
        out.push(Lead::new(Critical, "systemd", title, format!("{}. Add an ExecStart line and it runs as root when the unit starts next, at the latest at the next boot.", h.why), p.to_string_lossy())
            .fix(format!("chown root:root {0}; chmod go-w {0}", quoted(&h.about.to_string_lossy()))).when(When::Later).about(&h.about));
    };
    let is_unit = |p: &Path| p.extension().is_some_and(|x| ["service", "timer", "socket", "path", "mount"].iter().any(|e| x == *e));
    for d in DIRS {
        for p in list(d).into_iter().filter(|p| is_unit(p)) {
            if stop::requested() { return; }
            // A link to /dev/null switches the unit off.
            if std::fs::read_link(&p).is_ok_and(|r| r == Path::new("/dev/null")) { if let Some(n) = p.file_name() { units.entry(n.into()).or_default(); } continue; }
            held(&p, "Unit file is writable");
            if let Some(n) = p.file_name() { units.entry(n.into()).or_insert(p); }
        }
    }
    // Units that are started at boot, or by another one, are linked into its .wants directory.
    let wanted: BTreeSet<OsString> = DIRS.iter().flat_map(list).filter(|d| d.extension().is_some_and(|x| ["wants", "requires", "upholds"].iter().any(|e| x == *e))).flat_map(list).filter_map(|p| p.file_name().map(OsString::from)).collect();
    let timers: BTreeSet<_> = units.keys().map(PathBuf::from).filter(|p| p.extension().is_some_and(|x| x == "timer")).filter_map(|p| p.file_stem().map(OsString::from)).collect();
    for (name, file) in units.iter().filter(|(n, p)| Path::new(n).extension().is_some_and(|x| x == "service") && access::is_file(p)) {
        if stop::requested() { return; }
        out.beat();
        let mut text = read(file);
        for d in DIRS.iter().rev().flat_map(|d| [Path::new(d).join("service.d"), Path::new(d).join(format!("{}.d", name.to_string_lossy()))]) {
            for c in list(&d).into_iter().filter(|c| c.extension().is_some_and(|x| x == "conf")) {
                held(&c, "Unit drop-in is writable");
                text.push('\n');
                text += &read(c);
            }
        }
        let mut s = parse(&text);
        s.user = me.named(&s.user);
        let at = file.to_string_lossy();
        let stem = Path::new(name).file_stem().unwrap_or_default();
        let (timer, by) = (timers.contains(stem), ["socket", "path"].iter().any(|x| { let mut n = stem.to_os_string(); n.push("."); n.push(x); units.contains_key(&n) }));
        // An instance such as web@1.service has its own link.
        // A link with another name, such as display-manager.service, is an alias that only enabled units have.
        let alias = std::fs::read_link(file).is_ok_and(|to| to.file_name().is_some_and(|n| n != name.as_os_str()));
        let linked = alias || wanted.contains(name) || stem.to_string_lossy().ends_with('@') && wanted.iter().any(|w| w.to_string_lossy().starts_with(&*stem.to_string_lossy()));
        let (how, when) = if timer { ("when its timer starts it next", When::Soon) }
            else if linked || by { ("when the service starts next, at the latest at the next boot", When::Later) }
            else if s.install { ("when somebody starts the service: it is not enabled, so it may never run", When::Maybe) }
            else { ("when the service starts next", When::Later) };
        let report = |who: &str, w: &[Way]| if who != me.name { Subject { category: "systemd", what: "Service", who, context: "", at: &at, how, when }.report(w, out); };
        for Exec { full, words, .. } in &s.exec {
            let Some(exe) = words.first() else { continue };
            let home = me.home(&s.user);
            let mut sh = Shell::new(s.path.as_deref().unwrap_or(PATH), Some(s.dir.clone().unwrap_or_else(|| "/".into())), &home);
            sh.command(words, 0);
            let mut r = sh.done();
            r.dirs.extend(s.dir.clone());
            // systemd itself looks names up in its own fixed path.
            for n in r.names.iter_mut().filter(|n| n.file == Path::new(exe)) { n.path = PATH.into(); }
            report(if *full { "root" } else { &s.user }, &ways(cx, &r, &home));
        }
        for f in &s.env {
            if let Some(h) = me.hijack(Path::new(f)) { report(&s.user, &[Way { kind: Kind::Variables, why: h.why, about: h.about, who: None }]); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unit_files() {
        let s = parse("[Service]\nUser = www-data\nExecStart=/usr/bin/a --x \\\n  \"/opt/my app/b\"\nExecStartPre=-+/opt/p ; /opt/q 'a;b'\nExecPaths=/no\nEnvironmentFile=-/etc/x\nEnvironment=\"A=1\" PATH=/z\nWorkingDirectory=-/srv\nExecStop=\n");
        assert_eq!((s.user.as_str(), s.dir.as_deref(), s.path.as_deref()), ("www-data", Some(Path::new("/srv")), Some("/z")));
        let exec: Vec<_> = s.exec.iter().map(|e| (e.full, e.words.join("|"))).collect();
        assert_eq!(exec, [(false, "/usr/bin/a|--x|/opt/my app/b".to_string()), (true, "/opt/p".into()), (true, "/opt/q|a;b".into())]);
        assert_eq!(parse("ExecStart=/a\nExecStop=/b\nExecStart=\nExecStart=/c\n").exec.iter().map(|e| e.words[0].as_str()).collect::<Vec<_>>(), ["/b", "/c"]);
        assert_eq!((s.env.as_slice(), s.install, parse("[Install]\nWantedBy=multi-user.target\n").install), (["/etc/x".to_string()].as_slice(), false, true));
        assert_eq!(parse("DynamicUser=yes\n").user, "a dynamic user");
        assert_eq!(parse("DynamicUser=yes\nUser=al\nUser=\nDynamicUser=no\n").user, "root");
    }

    #[test]
    fn damaged_units() {
        super::super::access::tests::mangle("[Service]\nUser = www-data\nExecStart=-@+/usr/bin/a --x \\\n  \"/opt/my app/b\" ; /c 'd'\nEnvironment=\"A=1\" PATH=/z\nExecStop=\n", |t| { parse(t); });
    }
}

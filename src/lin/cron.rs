//! Scheduled jobs: crontabs, /etc/cron.d, anacron and readable user crontabs.
use super::access::{is_file, list, read};
use super::shell::Shell;
use super::ways::{Subject, ways};
use super::{Ctx, Lead, Section, When, secrets};
use crate::report::Severity::*;
use crate::stop;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
struct Job { user: String, cmd: String, path: String, shell: String, home: Option<String> }

/// Which columns come before the command.
#[derive(Clone, Copy, PartialEq)]
enum Format { System, User, Anacron }

fn jobs(text: &str, format: Format, owner: &str) -> Vec<Job> {
    let (mut path, mut shell, mut home) = ("/usr/bin:/bin".to_string(), "/bin/sh".to_string(), None);
    let mut out = Vec::new();
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).take(2000) {
        // cron allows blanks around '=' and quotes around the value.
        if let Some((k, v)) = l.split_once('=') && !k.trim().is_empty() && k.trim().bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            let v = v.trim().trim_matches(['"', '\'']).to_string();
            match k.trim() { "PATH" => path = v, "SHELL" => shell = v, "HOME" => home = Some(v), _ => {} }
            continue;
        }
        // SUSE writes a dash in front to keep the job out of the log.
        let skip = match format {
            Format::Anacron => 3,
            _ if l.starts_with('@') => 1,
            _ if l.starts_with(|c: char| c.is_ascii_digit() || "*-~".contains(c)) => 5,
            _ => continue,
        };
        let mut rest = l;
        for _ in 0..skip { rest = rest.split_once(char::is_whitespace).map_or("", |x| x.1.trim_start()); }
        let (user, cmd) = if format == Format::System { rest.split_once(char::is_whitespace).unwrap_or(("", "")) } else { (owner, rest) };
        // Text after a % is input for the command.
        let mut line = String::new();
        let mut c = cmd.trim().chars().peekable();
        while let Some(x) = c.next() {
            match x { '\\' if c.peek() == Some(&'%') => { line.push('%'); c.next(); } '%' => break, _ => line.push(x) }
        }
        if !user.is_empty() && !line.trim().is_empty() { out.push(Job { user: user.into(), cmd: line.trim().into(), path: path.clone(), shell: shell.clone(), home: home.clone() }); }
    }
    out
}

pub fn check(cx: &Ctx, out: &Section) {
    let me = &cx.me;
    let mut files: Vec<(PathBuf, Format, String)> = vec![("/etc/crontab".into(), Format::System, String::new()), ("/etc/anacrontab".into(), Format::Anacron, "root".into())];
    // cron skips backup files that editors and package managers leave there.
    let skipped = |p: &PathBuf| { let n = p.file_name().unwrap_or_default().to_string_lossy().into_owned(); n.starts_with('.') || n.ends_with('~') || [".rpmsave", ".rpmnew", ".rpmorig", ".pacnew", ".pacsave"].iter().any(|x| n.ends_with(x)) || n.contains(".dpkg-") };
    files.extend(list("/etc/cron.d").into_iter().filter(|p| !skipped(p)).map(|p| (p, Format::System, String::new())));
    for d in ["/var/spool/cron", "/var/spool/cron/crontabs"] {
        files.extend(list(d).into_iter().filter(|p| is_file(p)).map(|p| { let u = p.file_name().unwrap_or_default().to_string_lossy().into_owned(); (p, Format::User, u) }));
    }
    let mut root_jobs = 0;
    for (f, format, owner) in files {
        if stop::requested() { return; }
        let at = f.to_string_lossy();
        for j in jobs(&read(&f), format, &owner) {
            let text = secrets::hide(&j.cmd, cx.show);
            let known = j.user == "root" && j.cmd.contains("run-parts");
            root_jobs += usize::from(j.user == "root" && !known);
            out.push(Lead::new(Info, "cron", format!("Cron job of {}", j.user), &text, &at));
            if j.user == me.name { continue; }
            let home = j.home.map_or_else(|| me.home(&j.user), PathBuf::from);
            let mut sh = Shell::new(&j.path, Some(home.clone()), &home);
            sh.command(&[j.shell, "-c".into(), j.cmd], 0);
            Subject { category: "cron", what: "Cron job", who: &j.user, context: &text, at: &at, how: "at the next run", when: When::Soon }.report(&ways(cx, &sh.done(), &home), out);
        }
    }
    // The scripts that run-parts starts, also where no crontab names it: cronie and systemd timers do.
    for d in ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"].into_iter().filter(|d| Path::new(d).is_dir()) {
        let mut sh = Shell::new("/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin", None, "/root".as_ref());
        sh.command(&["run-parts".into(), d.into()], 0);
        let mut r = sh.done();
        r.names.clear();
        Subject { category: "cron", what: "Cron job", who: "root", context: "", at: d, how: "at the next run", when: When::Soon }.report(&ways(cx, &r, "/root".as_ref()), out);
    }
    if root_jobs == 0 && me.uid != 0 { out.push(Lead::new(Info, "cron", "No cron job of root is visible", "Its own crontab is private. Run again with --watch 90 to see jobs when they start.", "")); }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crontab() {
        let t = "SHELL=/bin/bash\nPATH = \"/opt/bin:/usr/bin\"\n# x\n*/5 * * * * root backup.sh --all\n@reboot root /opt/run\n-*/15 * * * * root /a\n0~59 1 * * * bob /b\nnonsense here\n1 2 3\n5 * * * * root date +\\%F > /x%input\n";
        let j = jobs(t, Format::System, "");
        assert_eq!(j.iter().map(|j| (j.user.as_str(), j.cmd.as_str())).collect::<Vec<_>>(), [("root", "backup.sh --all"), ("root", "/opt/run"), ("root", "/a"), ("bob", "/b"), ("root", "date +%F > /x")]);
        assert!(j.iter().all(|j| j.path == "/opt/bin:/usr/bin" && j.shell == "/bin/bash"));
        assert_eq!(jobs("7 5 cron.weekly nice run-parts /etc/cron.weekly\n", Format::Anacron, "root")[0].cmd, "nice run-parts /etc/cron.weekly");
        assert_eq!(jobs("* * * * * /x y\nA=1\n", Format::User, "al")[0], Job { user: "al".into(), cmd: "/x y".into(), path: "/usr/bin:/bin".into(), shell: "/bin/sh".into(), home: None });
    }

    #[test]
    fn damaged_crontab() {
        super::super::access::tests::mangle("PATH = \"/opt/bin:/usr/bin\"\n*/5 * * * * root backup.sh \\%F %x\n@reboot root /opt/run\n7 5 cron.weekly nice run-parts /x\n", |t| for f in [Format::System, Format::User, Format::Anacron] { jobs(t, f, "root"); });
    }
}

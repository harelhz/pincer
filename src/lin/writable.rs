//! Files and directories of others that we can change, and what that is worth.
use super::access::{access, read, sh};
use super::{Ctx, Lead, Section, When, quoted};
use crate::report::Severity::{self, *};
use crate::report::ver;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

/// What writing to a path leads to.
struct Stake { sev: Severity, when: When, how: &'static str }
const fn stake(sev: Severity, when: When, how: &'static str) -> Stake { Stake { sev, when, how } }

/// Directories where the packages, the administrator or root's own files live.
const SYSTEM: &[&str] = &["/etc", "/usr", "/opt", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/boot", "/srv", "/root"];
/// No finding by themselves: made for everybody, or not on this system for good.
const COMMON: &[&str] = &["/var", "/run", "/tmp", "/dev", "/proc", "/sys", "/media", "/mnt", "/lost+found"];

/// Is `p` this directory, or something below it?
fn under(p: &str, dir: &str) -> bool { p.strip_prefix(dir).is_some_and(|r| r.is_empty() || r.starts_with('/')) }

/// Files and directories that decide what root runs or who may become root. The first match counts.
fn special(p: &str) -> Option<Stake> {
    const SERVICE: Stake = stake(Critical, When::Later, "A unit with an ExecStart line of yours runs as root when it starts, at the latest at the next boot.");
    const JOB: Stake = stake(Critical, When::Soon, "root runs the scripts in there on a schedule.");
    const LOGIN: Stake = stake(High, When::Later, "The shell of every user reads it at login, so commands in there run as root when root logs in.");
    // Entire trees first, then files.
    const TREES: &[(&str, Stake)] = &[
        ("/etc/systemd", SERVICE), ("/usr/lib/systemd", SERVICE), ("/lib/systemd", SERVICE), ("/usr/local/lib/systemd", SERVICE),
        ("/etc/init.d", SERVICE), ("/etc/rc.d", SERVICE), ("/etc/rc.local", SERVICE),
        ("/etc/cron.hourly", JOB), ("/etc/cron.daily", JOB), ("/etc/cron.weekly", JOB), ("/etc/cron.monthly", JOB),
        ("/etc/logrotate.d", stake(Critical, When::Soon, "logrotate runs as root every day, and a postrotate block in there is a command.")), ("/etc/logrotate.conf", stake(Critical, When::Soon, "logrotate runs as root every day, and a postrotate block in there is a command.")),
        ("/etc/update-motd.d", stake(Critical, When::Soon, "root runs these scripts at every login over SSH, also at yours.")),
        ("/etc/apt/apt.conf.d", stake(Critical, When::Soon, "APT::Update::Pre-Invoke in there is a command that root runs at the next apt update, which a timer starts daily.")),
        ("/etc/pam.d", stake(Critical, When::Now, "A line \"auth sufficient pam_permit.so\" on top of the file su lets everybody become root.")),
        ("/etc/polkit-1", stake(Critical, When::Now, "A rule that answers yes to everything makes pkexec give root without a password.")),
        ("/etc/profile.d", LOGIN), ("/etc/profile", LOGIN), ("/etc/bash.bashrc", LOGIN), ("/etc/bashrc", LOGIN), ("/etc/zsh", LOGIN), ("/etc/environment", LOGIN),
        ("/etc/ld.so.preload", stake(Critical, When::Now, "Every program loads the library named in there, also SUID programs, so your code runs as root at once.")),
        ("/etc/ld.so.conf.d", stake(High, When::Later, "Name a directory of yours: after the next ldconfig, for example by a package update, all programs load your libraries first.")), ("/etc/ld.so.conf", stake(High, When::Later, "Name a directory of yours: after the next ldconfig, for example by a package update, all programs load your libraries first.")),
        ("/etc/udev", stake(High, When::Later, "A RUN rule in there is a command that root runs when a device appears.")), ("/etc/modprobe.d", stake(High, When::Later, "An install line in there is a command that root runs when the module is loaded.")),
        ("/etc/NetworkManager/dispatcher.d", stake(High, When::Later, "root runs these scripts when a network connection changes, if they belong to root.")), ("/etc/network", stake(High, When::Later, "root runs the commands in there when a network interface comes up.")),
        ("/etc/ssh", stake(High, When::Later, "For example another AuthorizedKeysFile, which counts after the next restart of sshd, lets you log in as root.")),
        ("/etc/exports", stake(High, When::Later, "After the next exportfs you can mount / with no_root_squash and place a SUID program.")),
        ("/etc/hosts", stake(Medium, When::Maybe, "Send a name that a job of root uses to a server of yours.")),
        ("/etc/passwd", stake(Critical, When::Now, "Add a second user with uid 0 and a password hash of your own, then switch to it with su.")),
        ("/etc/shadow", stake(Critical, When::Now, "Replace the hash of root with one of your own, then use su.")),
        ("/etc/group", stake(Critical, When::Later, "Add yourself to a group such as sudo, docker or disk and log in again.")),
        ("/root", stake(Critical, When::Later, "Commands in /root/.bashrc or /root/.profile run as root at its next login.")),
    ];
    const DIRS: &[(&str, Stake)] = &[
        ("/", stake(Critical, When::Now, "Rename /etc and put your own in its place, with a passwd file of your choice.")),
        ("/etc", stake(Critical, When::Now, "Replace /etc/passwd or /etc/shadow with a copy that has a password of your own for root.")),
    ];
    const PROGRAMS: Stake = stake(Critical, When::Soon, "It is on the search path of root: put your own version of a command there and wait until root or a job calls it.");
    if let Some((_, s)) = DIRS.iter().find(|d| d.0 == p) { return Some(Stake { ..*s }); }
    if ["/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin", "/lib", "/lib64"].contains(&p) { return Some(PROGRAMS); }
    TREES.iter().find(|t| under(p, t.0)).map(|t| Stake { ..t.1 })
}

/// sudo, doas and cron refuse files that others can write to, so these need a second look.
fn guarded(p: &str) -> Option<&'static str> {
    [("/etc/sudoers", "sudo"), ("/etc/sudoers.d", "sudo"), ("/etc/doas.conf", "doas"), ("/usr/local/etc/doas.conf", "doas"), ("/etc/doas.d", "doas"), ("/etc/crontab", "cron"), ("/etc/anacrontab", "cron"), ("/etc/cron.d", "cron")]
        .iter().find(|x| under(p, x.0)).map(|x| x.1)
}

/// What a guarded file is worth. sudo demands the owner root, the group root and no write access for everybody.
/// doas and cron do not even accept that the group can write. A new file in a directory would belong to us, which all of them refuse.
fn guarded_worth(by: &str, m: &Metadata) -> (Severity, When, String) {
    let (file, root) = (!m.is_dir(), m.uid() == 0);
    match by {
        "sudo" if file && root && m.gid() == 0 && m.mode() & 0o002 == 0 => (Critical, When::Now, "A line of yours in there gives root through sudo.".into()),
        "cron" if file && root => (High, When::Maybe, "Add a line that runs a command as root. The cron of Debian and Ubuntu ignores a file that others can write to, other ones may not.".into()),
        _ => (Medium, When::Maybe, format!("A line of yours in there would give root, but {by} ignores files that others can write to or that do not belong to root. It works if somebody repairs the mode and leaves the line.")),
    }
}

/// Is somebody listening on this socket? A program that dies leaves the file behind.
fn alive(p: &Path) -> bool {
    let table = read("/proc/net/unix");
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    // Compared by name, as the program may have used a link or a relative path.
    table.lines().count() < 2 || table.lines().any(|l| l.rsplit(['/', ' ']).next() == Some(&*name))
}

/// Sessions of other users that we could join. Ordinary services have dozens of sockets
/// that everybody may use, so only the known kinds count.
pub fn socket(cx: &Ctx, p: &Path, m: &Metadata, out: &Section) {
    let me = &cx.me;
    let path = p.to_string_lossy();
    if m.uid() == me.uid || !["tmux", "screen", "/ssh-", "agent."].iter().any(|n| path.contains(n)) || access(p, libc::R_OK | libc::W_OK).is_err() || !alive(p) { return; }
    let who = me.owner(m.uid());
    let fix = format!("chmod go-rwx {}", quoted(&path));
    if path.contains("tmux") {
        // Since version 3.3 the server itself turns other users away.
        static NEW: OnceLock<bool> = OnceLock::new();
        let new = *NEW.get_or_init(|| sh("tmux", &["-V"], Duration::from_secs(2)).is_some_and(|v| ver(&v) >= vec![3, 3]));
        // Asking for the list of sessions tells whether it lets us in.
        if new && sh("tmux", &["-S", &path, "list-sessions"], Duration::from_secs(2)).is_some_and(|t| t.contains("access not allowed")) { return out.push(Lead::new(Info, "files", "tmux session of another user", format!("The server of {who} does not let you in."), &path)); }
        let note = if new { " This tmux is 3.3 or later, so it only works if the owner has allowed you with server-access." } else { "" };
        out.push(Lead::new(if new { Medium } else { High }, "files", "tmux session of another user", format!("Join it and type commands as {who}: tmux -S {} attach.{note}", quoted(&path)), &path).fix(fix).when(if new { When::Maybe } else { When::Now }));
    } else if path.contains("screen") {
        out.push(Lead::new(Medium, "files", "screen session of another user", format!("If {who} has turned on multiuser mode, join it: screen -x {who}/."), &path).fix(fix));
    } else {
        out.push(Lead::new(Medium, "files", "SSH agent of another user", format!("Use the keys of {who}: SSH_AUTH_SOCK={} ssh-add -l. A forwarded agent answers everybody, a local ssh-agent only its owner.", quoted(&path)), &path).fix(fix));
    }
}

/// Would changing this file lead to root? Used for sudoedit and the like.
pub fn decisive(p: &str) -> bool { guarded(p).is_some() || special(p).is_some_and(|s| s.sev >= High) }

/// Report `p` if it is ours to change. The caller skips what lies in a directory that was reported.
pub fn inspect(cx: &Ctx, p: &Path, m: &Metadata, strict_modes: bool, out: &Section) {
    let me = &cx.me;
    if !me.controls(p, m) { return; }
    let path = p.to_string_lossy();
    let (dir, mine) = (m.is_dir(), m.uid() == me.uid);
    let sticky = dir && m.mode() & 0o1000 != 0 && !mine;
    let system = path == "/" || SYSTEM.iter().any(|d| under(&path, d));
    let owner = if mine { "It belongs to you".to_string() } else { format!("Owner {}, mode {:o}", me.owner(m.uid()), m.mode() & 0o7777) };
    let fix = format!("chown root:root {0}; chmod go-w {0}", quoted(&path));
    let push = |sev: Severity, title: &str, how: &str, when: When, fix: &str| out.push(Lead::new(sev, "files", title, format!("{owner}. {how}"), &path).fix(fix).when(when));
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let code = !dir && (m.mode() & 0o111 != 0 || name.contains(".so.") || [".so", ".py", ".pl", ".pm", ".rb", ".sh", ".jar", ".php", ".js"].iter().any(|e| name.ends_with(e)));

    if system {
        let title = if dir { "Writable system directory" } else if code { "Writable program" } else { "Writable system file" };
        // In a sticky directory we can only add files, which is no danger in most places.
        if sticky { if special(&path).is_some() || guarded(&path).is_some() { push(Medium, title, "It is sticky, so you can only add files, not replace any.", When::Maybe, &fix); } return; }
        if let Some(by) = guarded(&path) {
            let (sev, when, how) = guarded_worth(by, m);
            return push(sev, title, &how, when, &fix);
        }
        if let Some(s) = special(&path) { return push(s.sev, title, s.how, s.when, &fix); }
        let own_place = mine && (under(&path, "/opt") || under(&path, "/srv"));
        return match (code, own_place) {
            (true, false) => push(High, title, "Whoever runs or loads it next runs your code. Look for a job, a service or a user that does (--watch helps).", When::Maybe, &fix),
            (_, true) => push(Medium, title, "It matters if root runs or reads something in there. Look for a job or a service that does (--watch helps).", When::Maybe, &fix),
            _ => push(Medium, title, "Find out which program of root or of another user reads it.", When::Maybe, &fix),
        };
    }

    // The rest matters only if it belongs to somebody else and is not shared on purpose.
    if mine || sticky || (COMMON.iter().any(|d| under(&path, d)) && !["/var/www", "/var/lib", "/var/spool/cron", "/var/opt", "/var/backups"].iter().any(|d| under(&path, d))) { return; }
    let ssh = p.iter().any(|c| c == ".ssh");
    let rc = !dir && matches!(name.as_str(), ".bashrc" | ".bash_profile" | ".bash_login" | ".bash_logout" | ".bash_aliases" | ".profile" | ".zshrc" | ".zprofile" | ".zshenv" | ".zlogin" | ".kshrc" | ".cshrc" | ".tcshrc" | ".xprofile" | ".xsessionrc" | ".vimrc" | ".tmux.conf");
    // These work for the user whose home they are in, whoever owns the file.
    let home = if ssh { p.ancestors().find(|a| a.ends_with(".ssh")).and_then(Path::parent) } else if rc { p.parent() } else { None };
    let who = me.owner(home.and_then(|h| std::fs::metadata(h).ok()).map_or(m.uid(), |h| h.uid()));
    let title = if dir { "Writable directory of another user" } else { "Writable file of another user" };
    let fix = format!("chmod go-w {}", quoted(&path));
    if rc { return push(High, title, &format!("Commands in it run as {who} at the next login."), When::Later, &fix); }
    if ssh && !strict_modes { return push(Critical, title, &format!("sshd runs with StrictModes no, so a key of yours in authorized_keys lets you log in as {who} at once."), When::Now, &format!("{fix}. Set StrictModes yes in /etc/ssh/sshd_config.")); }
    if ssh { return push(Medium, title, "sshd ignores keys in files that others can write to unless StrictModes is no, but an SSH client config or known_hosts file in there can still be changed.", When::Maybe, &fix); }
    if dir && p.parent() == Some(Path::new("/home")) && m.uid() != 0 { return push(High, title, &format!("It is a home directory: replace its .profile or .bashrc and your commands run as {who} at the next login."), When::Later, &fix); }
    if under(&path, "/var/spool/cron") { return push(Medium, title, "cron refuses crontabs that others can write to or that belong to the wrong user, but older versions do not.", When::Maybe, &fix); }
    if under(&path, "/var/www") { return push(Medium, title, "Put a script there and open it through the web server: it runs as the user of the web server.", When::Now, &fix); }
    push(Medium, title, &format!("Find out what {who} does with it. A script or a config file is a way in, data usually is not."), When::Maybe, &fix);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sockets_of_the_dead() {
        let d = super::super::access::tests::scratch("sockets");
        let p = d.join("tmux-x");
        // The path of a socket has to be short, so it goes through /proc.
        let dir = std::fs::File::open(&d).unwrap();
        let l = std::os::unix::net::UnixListener::bind(format!("/proc/self/fd/{}/tmux-x", std::os::fd::AsRawFd::as_raw_fd(&dir))).unwrap();
        assert!(alive(&p));
        drop(l);
        assert!(!alive(&p));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn what_counts() {
        for (p, want) in [("/", Critical), ("/etc", Critical), ("/etc/passwd", Critical), ("/etc/systemd/system", Critical), ("/etc/systemd/system/x.service.d", Critical), ("/usr/local/bin", Critical), ("/etc/profile", High), ("/etc/hosts", Medium), ("/root/.ssh", Critical)] {
            assert_eq!(special(p).map(|s| s.sev), Some(want), "{p}");
        }
        for p in ["/etc/passwd-", "/etc/foo", "/usr/share", "/rootkit", "/etc/profile.old", "/opt/x"] { assert!(special(p).is_none(), "{p}"); }
        assert_eq!([guarded("/etc/sudoers.d/x"), guarded("/etc/crontab"), guarded("/etc/passwd")], [Some("sudo"), Some("cron"), None]);
    }
}

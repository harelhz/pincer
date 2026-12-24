//! This user: groups, capabilities, search path, and odd accounts.
use super::access::{Me, meta, read};
use super::elf::{STRONG, cap_list, cap_names};
use super::{Ctx, Lead, Section, When, quoted};
use crate::report::Severity::{self, *};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub fn check(cx: &Ctx, out: &Section) {
    let me = &cx.me;
    out.push(Lead::new(Info, "user", format!("{} (uid {})", me.name, me.uid), format!("groups: {}", me.groups.join(", ")), ""));
    accounts(&read("/etc/passwd"), out);
    if me.uid == 0 { return; }
    groups(me, out);
    let caps = read("/proc/self/status").lines().find_map(|l| l.strip_prefix("CapEff:")).and_then(|c| u64::from_str_radix(c.trim(), 16).ok()).unwrap_or(0);
    let caps = cap_names(caps);
    if !caps.is_empty() {
        let strong = caps.iter().any(|c| STRONG.contains(c));
        out.push(Lead::new(if strong { High } else { Low }, "user", "This session has capabilities", format!("{}. Every program you start may have some of the rights of root. See: capsh --print.", cap_list(&caps)), "").fix("Remove them from the service or the file that this session came from.").when(When::Now));
    }
    if let Some(path) = std::env::var_os("PATH") { search_path(me, &path.to_string_lossy(), out); }
}

fn search_path(me: &Me, path: &str, out: &Section) {
    let mut seen = HashSet::new();
    for d in path.split(':').filter(|d| seen.insert(d.trim_end_matches('/'))) {
        let p = Path::new(d);
        if !p.is_absolute() { out.push(Lead::new(Low, "path", "Relative entry in PATH", format!("{d:?}: commands are also looked up in the current directory. Worth something if root has the same PATH and works in a directory of yours."), "").fix("Remove empty entries and . from PATH.")); continue; }
        if meta(p).is_some_and(|m| m.uid() != me.uid && me.controls(p, &m)) {
            out.push(Lead::new(High, "path", "Writable directory in PATH", "Other users probably have it in their PATH as well. Put a program there that is named like a common command and wait until root or another user calls it.", d).fix(format!("chmod go-w {}", quoted(d))).when(When::Soon));
        }
    }
}

/// What membership in a group is worth.
fn worth(group: &str, me: &Me) -> Option<(Severity, &'static str, &'static str)> {
    const PEOPLE: &str = "Only accounts that may be root anyway should be in this group.";
    let local = || ["/usr/local/bin", "/usr/local/sbin"].iter().any(|d| me.fills(Path::new(d)));
    Some(match group {
        "docker" => (High, "Root on the host: docker run -v /:/mnt --rm -it alpine chroot /mnt sh.", PEOPLE),
        "lxd" | "incus-admin" => (High, "Root on the host: start a privileged container with the disk / of the host added to it.", PEOPLE),
        "microk8s" => (High, "Root on the host: you control the cluster, and a pod can mount / of the node.", PEOPLE),
        "libvirt" => (High, "Root on the host: a virtual machine on qemu:///system can have the disk of the host attached.", PEOPLE),
        "disk" => (High, "Read any file, such as /etc/shadow: debugfs /dev/DISK, with the device that df / shows.", PEOPLE),
        "shadow" => (High, "Read /etc/shadow and crack the hashes with john or hashcat.", "Only system tools need this group. Remove people from it."),
        "staff" if local() => (High, "Put a program into /usr/local/bin, which comes first in the PATH of root, and wait for root to call it.", PEOPLE),
        "sudo" | "wheel" | "admin" => (Medium, "Members usually may do everything with sudo, so the password of this account is the password of root. Look for it in histories and config files.", "Allow only the commands that are needed instead of everything."),
        "root" => (Low, "Files of root that its group can change are open to you.", PEOPLE),
        "incus" => (Low, "Restricted containers can be managed. The group that gives root is incus-admin.", ""),
        "wireshark" => (Low, "Network traffic can be captured, also on the loopback interface, and may hold passwords.", ""),
        "input" => (Low, "Key presses can be read from /dev/input.", ""),
        "video" => (Low, "The screen of a logged-in user can be captured from /dev/fb0.", ""),
        "lpadmin" => (Low, "Printers can be managed. In old versions of CUPS that allowed reading files as root.", ""),
        "adm" | "systemd-journal" => (Low, "System logs can be read. Passwords end up there when somebody types one at the login prompt.", ""),
        "kvm" => (Low, "Virtual machines can be started. That gives nothing by itself.", ""),
        _ => return None,
    })
}

fn groups(me: &Me, out: &Section) {
    for g in &me.groups {
        let Some((sev, why, fix)) = worth(g, me) else { continue };
        let l = Lead::new(sev, "groups", format!("Member of {g}"), why, "").fix(fix).when(if sev == High { When::Now } else { When::Maybe });
        out.push(match g.as_str() { "shadow" => l.about("/etc/shadow"), "docker" => l.about("/var/run/docker.sock"), "staff" => l.about("/usr/local/bin"), _ => l.about(format!("group {g}")) });
    }
    for g in &me.idle_groups {
        let Some((sev, why, fix)) = worth(g, me).filter(|w| w.0 >= Medium) else { continue };
        out.push(Lead::new(sev, "groups", format!("Listed in group {g}, but not in this session"), format!("Get it with: newgrp {g}, or log in again. {why}"), "").fix(fix).when(When::Now).about(format!("group {g}")));
    }
}

/// Odd entries in /etc/passwd.
fn accounts(passwd: &str, out: &Section) {
    for l in passwd.lines().take(100_000) {
        let f: Vec<_> = l.split(':').collect();
        // Lines with + and - pull in accounts from NIS.
        let [name, hash, uid, .., shell] = f.as_slice() else { continue };
        if f.len() < 7 || name.is_empty() || name.starts_with(['+', '-', '#']) { continue; }
        let push = |sev, title: String, detail: String, fix: String, when| out.push(Lead::new(sev, "user", title, detail, "/etc/passwd").fix(fix).when(when).about(format!("account {name}")));
        if *uid == "0" && *name != "root" { push(Medium, format!("Second uid 0 account: {name}"), "It is root under another name, perhaps with a weaker password, or a backdoor.".into(), format!("If nobody needs it: userdel {name}, after checking who added it."), When::Maybe); }
        if hash.is_empty() {
            let login = !shell.ends_with("nologin") && !shell.ends_with("false");
            push(if login { High } else { Low }, format!("Account {name} has no password"), format!("Try: su {name}. It works where PAM allows empty passwords (nullok)."), format!("Set a password or lock it: passwd -l {name}"), When::Now);
        } else if hash.len() >= 13 && !hash.starts_with(['*', '!']) {
            push(High, format!("Password hash of {name} in /etc/passwd"), "Everybody can read it: crack it with john or hashcat.".into(), "Move the hashes to /etc/shadow with pwconv, and change this password.".into(), When::Maybe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::collect;
    use super::*;

    #[test]
    fn passwd() {
        let t = "root:x:0:0:r:/root:/bin/sh\n+::::::\n-bad::::::\n+@admins::0:0:::\ntoor:x:0:0::/:/bin/sh\nopen::1001:1001::/:/bin/sh\nsvc::12:12::/:/usr/sbin/nologin\nold:$6$abcdefgh$0123456789:1002:1::/:/bin/sh\nlocked:*:1003:1::/:/bin/sh\noff:!!:1004:1::/:/bin/sh\nshort\n::::::\n";
        let got: Vec<_> = collect(|o| accounts(t, o)).into_iter().map(|f| (f.severity, f.title)).collect();
        assert_eq!(got, [(Medium, "Second uid 0 account: toor".into()), (High, "Account open has no password".into()), (Low, "Account svc has no password".into()), (High, "Password hash of old in /etc/passwd".to_string())]);
    }

    #[test]
    fn group_rights() {
        let mut me = Me::fake("al", &["docker", "al", "microk8s", "incus", "sudo", "wireshark"]);
        me.idle_groups = vec!["disk".into(), "video".into()];
        let got: Vec<_> = collect(|o| groups(&me, o)).into_iter().map(|f| (f.severity, f.title)).collect();
        assert_eq!(got, [(High, "Member of docker".to_string()), (High, "Member of microk8s".into()), (Low, "Member of incus".into()), (Medium, "Member of sudo".into()), (Low, "Member of wireshark".into()), (High, "Listed in group disk, but not in this session".into())]);
    }

    #[test]
    fn search_paths() {
        let titles = |p: &str| collect(|o| search_path(&Me::fake("al", &["al"]), p, o)).into_iter().map(|f| f.title).collect::<Vec<_>>();
        assert!(titles("/usr/bin:/bin").is_empty());
        assert_eq!(titles("/usr/bin::/usr/bin/::."), ["Relative entry in PATH"; 2], "each once");
    }

    #[test]
    fn damaged_passwd() { super::super::access::tests::mangle("toor:x:0:0::/:/bin/sh\nold:$6$abcdefgh$0123456789:1002:1::/:/bin/sh\nopen::1:1::/:/x\n", |t| { collect(|o| accounts(t, o)); }); }
}

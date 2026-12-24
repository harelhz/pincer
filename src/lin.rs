//! linpeas-style audit. The filesystem is walked once, by several threads,
//! and every file check runs on that single pass.
use crate::report::{
    Finding, Report,
    Severity::{self, *},
    ver,
};
use crate::ui;
use crate::win::mask;
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Condvar, LazyLock, Mutex};
use std::time::Instant;

struct Me {
    uid: u32,
    gids: HashSet<u32>,
    name: String,
    groups: Vec<String>,
    users: HashMap<u32, String>,
}

impl Me {
    fn load() -> Self {
        let mut gids: HashSet<u32> = HashSet::new();
        // SAFETY: plain libc calls; the buffer is as large as the count given.
        let uid = unsafe {
            gids.insert(libc::getegid());
            let n = libc::getgroups(0, std::ptr::null_mut()).max(0);
            let mut v = vec![0u32; n as usize];
            libc::getgroups(n, v.as_mut_ptr());
            gids.extend(v);
            libc::geteuid()
        };
        let table = |f: &str| -> HashMap<u32, String> {
            read(f)
                .lines()
                .filter_map(|l| {
                    let p: Vec<_> = l.split(':').collect();
                    Some((p.get(2)?.parse().ok()?, p[0].to_string()))
                })
                .collect()
        };
        let users = table("/etc/passwd");
        let gnames = table("/etc/group");
        let mut groups: Vec<_> = gids
            .iter()
            .map(|g| gnames.get(g).cloned().unwrap_or_else(|| g.to_string()))
            .collect();
        groups.sort();
        Self {
            uid,
            name: users.get(&uid).cloned().unwrap_or_else(|| uid.to_string()),
            gids,
            groups,
            users,
        }
    }
    fn can_write(&self, m: &fs::Metadata) -> bool {
        let mode = m.mode();
        if m.uid() == self.uid {
            return mode & 0o200 != 0;
        }
        if self.gids.contains(&m.gid()) {
            return mode & 0o020 != 0;
        }
        mode & 0o002 != 0
    }
    fn can_run(&self, m: &fs::Metadata) -> bool {
        let mode = m.mode();
        if self.uid == 0 {
            return true;
        }
        if m.uid() == self.uid {
            return mode & 0o100 != 0;
        }
        if self.gids.contains(&m.gid()) {
            return mode & 0o010 != 0;
        }
        mode & 0o001 != 0
    }
    fn owner(&self, uid: u32) -> String {
        self.users
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string())
    }
}

fn read(p: impl AsRef<Path>) -> String {
    fs::read(p)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn access_w(p: &Path) -> bool {
    CString::new(p.as_os_str().as_bytes())
        .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 })
}

/// Why we could change what runs from `p`, if we can.
fn hijackable(me: &Me, p: &Path) -> Option<String> {
    let m = fs::metadata(p).ok()?;
    if m.uid() == me.uid {
        return Some(format!("{} belongs to you", p.display()));
    }
    if access_w(p) {
        return Some(format!(
            "{} is writable (owner {})",
            p.display(),
            me.owner(m.uid())
        ));
    }
    // A writable, non-sticky directory lets us replace the file.
    let dir = p.parent()?;
    let d = fs::metadata(dir).ok()?;
    if d.mode() & 0o1000 == 0 && access_w(dir) {
        return Some(format!("directory {} is writable", dir.display()));
    }
    None
}

fn sh(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Programs that give a shell or file access when run with extra privileges (see gtfobins.github.io).
const GTFO: &str = " ab agetty ansible-playbook apt apt-get ar arp as ash aspell at awk base32 base64 bash batcat bpftrace \
bridge bundle busybox bzip2 cabal capsh cat chmod choom chown chroot clamscan cmp column comm composer cp cpan cpio cpulimit \
crontab csh csplit csvtool cupsfilter curl cut dash date dd debugfs dialog diff dig dir distcc dmsetup dnf docker dosbox dpkg \
dstat dvips easy_install ed efax elvish emacs env eqn espeak expand expect facter file find fish flock fmt fold ftp gawk gcc \
gcore gdb gem genie genisoimage ghc gimp ginsh git grep gtester gzip hd head hexdump highlight hping3 iconv iftop install \
ionice ip irb ispell java jjs join journalctl jq jrunscript jtag julia knife ksh ksshell kubectl latex ld.so ldconfig less \
logsave look ltrace lua lualatex mail make man mawk minicom more mosquitto msgattrib msgcat mtr multitime mv mysql nano nasm \
nawk nc ncdu ncftp neofetch nft nice nl nm nmap node nohup npm nroff nsenter octave od openssl openvpn pandoc paste pdb perf \
perl pexec pg php pic pico pip pip3 pr pry psql ptx puppet pwsh python python2 python3 rake rc readelf red redcarpet restic rev \
rlogin rlwrap rpm rpmquery rpmverify rsync ruby run-mailcap run-parts rview rvim sash scanmem scp screen script scrot sed \
service setarch setfacl sftp sg shuf slsh smbclient snap socat soelim sort split sqlite3 ss ssh ssh-agent ssh-keygen ssh-keyscan \
sshpass start-stop-daemon stdbuf strace strings sysctl systemctl systemd-resolve tac tail tar task taskset tasksh tbl tclsh \
tcpdump tee telnet terraform tftp tic time timeout tmate tmux top torify torsocks troff ul unexpand uniq unshare unsquashfs unzip \
update-alternatives uudecode uuencode vagrant valgrind vi view vigr vim vimdiff vipw watch wc wget whiptail wish xargs xdotool \
xmodmap xmore xxd xz yarn yash yum zathura zip zsh zsoelim zypper ";

fn gtfo(path: &str) -> bool {
    let n = path.rsplit('/').next().unwrap_or(path);
    let base = n.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let has = |x: &str| !x.is_empty() && GTFO.contains(&format!(" {x} "));
    has(n) || has(base)
}

/// SUID/SGID programs that ship with ordinary distributions.
const NORMAL_SUID: &str = " su sudo sudoedit mount umount passwd chfn chsh gpasswd newgrp chage expiry unix_chkpwd pkexec \
polkit-agent-helper-1 fusermount fusermount3 dbus-daemon-launch-helper ssh-keysign newuidmap newgidmap ping ping6 traceroute6 \
snap-confine chrome-sandbox Xorg.wrap crontab at wall write write.ul bsd-write ssh-agent mount.nfs mount.cifs mount.ntfs-3g ntfs-3g \
ksu doas sg vmware-user-suid-wrapper utempter dotlockfile dotlock mlocate plocate locate pam_extrausers_chkpwd unix2_chkpwd \
pam_timestamp_check userhelper usernetctl pppd VBoxHeadless VBoxNetAdpCtl VBoxNetDHCP VBoxNetNAT VBoxSDL VirtualBoxVM VBoxVolInfo \
bwrap grub2-set-bootflag firejail mount.ecryptfs_private suexec cockpit-session postdrop postqueue sendmail lockdev staprun \
kismet_cap_linux_wifi mtr-packet authopen exim4 procmail lxc-user-nic screen polkit-explicit-grant-helper groupmems vlock-main \
nvidia-modprobe libgtop_server2 qemu-bridge-helper ";

pub fn run(show: bool) -> Report {
    let started = Instant::now();
    let me = Me::load();
    let mut rep = Report::new("peas", read("/proc/sys/kernel/hostname").trim());
    if me.uid == 0 {
        ui::warn("already root: 'writable' checks are skipped because everything is writable");
    }

    // The walk is the slow part, so it runs next to the quick checks.
    std::thread::scope(|s| {
        let walk = s.spawn(|| walk(&me, show));
        let mut part = |title: &str, mut list: Vec<Finding>| {
            list.sort_by_key(|f| std::cmp::Reverse(f.severity));
            ui::section(title);
            if list.is_empty() {
                println!("{}", ui::dim("nothing found"));
            }
            for f in &list {
                println!("{}", f.show());
            }
            rep.findings.extend(list);
        };
        part("System", system());
        part("User and groups", user(&me));
        part("Sudo", sudo());
        part("Sensitive files", sensitive(&me));
        part("Cron", cron(&me));
        part("Systemd", systemd(&me));
        part("Processes and network", processes(&me, show));
        let (privileged, writable, secrets) = walk.join().unwrap_or_default();
        part("SUID, SGID and capabilities", privileged);
        part("Unusual write access", writable);
        part("Credentials", secrets);
    });
    rep.sort();
    rep.seconds = started.elapsed().as_secs_f64();
    let top: Vec<_> = rep.findings.iter().filter(|f| f.severity >= High).collect();
    if !top.is_empty() {
        ui::section("Look at these first");
        for f in top.iter().take(15) {
            println!("{}", f.show());
        }
    }
    println!();
    ui::info(&format!("{} in {:.2}s", rep.summary(), rep.seconds));
    rep
}

/// Known kernel bugs as (CVE, name, first affected, fixed in mainline, stable-branch fixes).
type KernelBug = (
    &'static str,
    &'static str,
    &'static [u32],
    &'static [u32],
    &'static [&'static [u32]],
);
const KERNEL: &[KernelBug] = &[
    (
        "CVE-2016-5195",
        "Dirty COW",
        &[2, 6, 22],
        &[4, 8, 3],
        &[&[4, 7, 9], &[4, 4, 26], &[3, 16, 38], &[3, 2, 83]],
    ),
    (
        "CVE-2021-22555",
        "Netfilter heap write",
        &[2, 6, 19],
        &[5, 12],
        &[&[5, 10, 31], &[5, 4, 113], &[4, 19, 188], &[4, 14, 231]],
    ),
    (
        "CVE-2022-0847",
        "Dirty Pipe",
        &[5, 8],
        &[5, 16, 11],
        &[&[5, 15, 25], &[5, 10, 102]],
    ),
    (
        "CVE-2023-0386",
        "OverlayFS copy-up",
        &[5, 11],
        &[6, 2],
        &[&[6, 1, 9], &[5, 15, 91]],
    ),
    (
        "CVE-2024-1086",
        "nf_tables use-after-free",
        &[3, 15],
        &[6, 8],
        &[
            &[6, 7, 3],
            &[6, 6, 15],
            &[6, 1, 76],
            &[5, 15, 149],
            &[5, 10, 210],
            &[5, 4, 269],
        ],
    ),
];

fn kernel_hits(release: &str) -> Vec<&'static KernelBug> {
    let v: Vec<u32> = ver(release.split('-').next().unwrap_or(""))
        .into_iter()
        .take(3)
        .collect();
    if v.len() < 2 {
        return vec![];
    }
    KERNEL
        .iter()
        .filter(|(_, _, from, fixed, stable)| {
            v.as_slice() >= *from
                && v.as_slice() < *fixed
                && !stable
                    .iter()
                    .any(|f| v[..2] == f[..2] && v.as_slice() >= *f)
        })
        .collect()
}

fn system() -> Vec<Finding> {
    let rel = read("/proc/sys/kernel/osrelease").trim().to_string();
    let os = read("/etc/os-release");
    let pretty = os
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .unwrap_or("Linux")
        .trim_matches('"')
        .to_string();
    let mut out = vec![Finding::new(
        Info,
        "system",
        "Operating system",
        format!("{pretty}, kernel {rel}, {}", std::env::consts::ARCH),
        "",
    )];
    for (cve, name, ..) in kernel_hits(&rel) {
        out.push(Finding::new(
            Medium,
            "kernel",
            format!("Kernel version in range for {name}"),
            format!("{cve}. Based on the version only; distributions backport fixes."),
            &rel,
        ));
    }
    let cg = read("/proc/1/cgroup");
    let boxed = Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || ["docker", "kubepods", "lxc", "containerd"]
            .iter()
            .any(|k| cg.contains(k));
    if boxed {
        out.push(Finding::new(
            Info,
            "container",
            "Running in a container",
            "",
            "",
        ));
        let caps = read("/proc/self/status")
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .and_then(|c| u64::from_str_radix(c.trim(), 16).ok())
            .unwrap_or(0);
        if caps & (1 << 21) != 0 {
            out.push(Finding::new(
                High,
                "container",
                "Container has CAP_SYS_ADMIN",
                "Probably privileged; escaping to the host is likely possible.",
                "",
            ));
        }
        if Path::new("/var/run/secrets/kubernetes.io/serviceaccount/token").exists() {
            out.push(Finding::new(
                Medium,
                "container",
                "Kubernetes service account token",
                "",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
            ));
        }
    }
    if read("/proc/sys/kernel/randomize_va_space").trim() == "0" {
        out.push(Finding::new(Low, "hardening", "ASLR is disabled", "", ""));
    }
    if read("/proc/sys/kernel/yama/ptrace_scope").trim() == "0" {
        out.push(Finding::new(Low, "hardening", "ptrace is unrestricted", "Processes of the same user can be attached to, including ones with cached sudo tickets.", ""));
    }
    out
}

fn user(me: &Me) -> Vec<Finding> {
    let mut out = vec![Finding::new(
        Info,
        "user",
        format!("{} (uid {})", me.name, me.uid),
        format!("groups: {}", me.groups.join(", ")),
        "",
    )];
    for g in &me.groups {
        let (sev, why) = match g.as_str() {
            "docker" => (High, "Mounting / in a container gives root on the host."),
            "lxd" | "incus-admin" => (High, "A privileged container gives root on the host."),
            "disk" => (High, "Raw disk access can read and change any file."),
            "shadow" => (High, "Password hashes can be read."),
            "sudo" | "wheel" | "admin" => (Medium, "Root is one password away."),
            "kvm" | "libvirt" => (
                Low,
                "Virtual machines can be managed, possibly with host disks attached.",
            ),
            "adm" | "systemd-journal" => (Low, "System logs can be read and may hold secrets."),
            "video" => (Low, "The screen of a logged-in user can be captured."),
            _ => continue,
        };
        out.push(Finding::new(
            sev,
            "groups",
            format!("Member of {g}"),
            why,
            "",
        ));
    }
    for l in read("/etc/passwd").lines() {
        let f: Vec<_> = l.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        if f[2] == "0" && f[0] != "root" {
            out.push(Finding::new(
                High,
                "user",
                format!("Second uid 0 account: {}", f[0]),
                "",
                "/etc/passwd",
            ));
        }
        if f[1].is_empty() {
            out.push(Finding::new(
                High,
                "user",
                format!("Account {} has no password", f[0]),
                "",
                "/etc/passwd",
            ));
        } else if f[1].len() > 3 {
            out.push(Finding::new(
                High,
                "user",
                format!("Password hash for {} in /etc/passwd", f[0]),
                "",
                "/etc/passwd",
            ));
        }
    }
    if me.uid != 0 {
        for (i, d) in std::env::var("PATH")
            .unwrap_or_default()
            .split(':')
            .enumerate()
        {
            if d.is_empty() || !d.starts_with('/') {
                out.push(Finding::new(
                    Medium,
                    "path",
                    "Relative entry in PATH",
                    format!("entry {i}: {d:?}"),
                    "",
                ));
                continue;
            }
            if let Ok(m) = fs::metadata(d)
                && m.uid() != me.uid
                && access_w(Path::new(d))
            {
                out.push(Finding::new(
                    High,
                    "path",
                    "Writable directory in PATH",
                    format!("owner {}", me.owner(m.uid())),
                    d,
                ));
            }
        }
    }
    out
}

fn sudo() -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(v) = sh("sudo", &["-V"])
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().last().map(String::from))
    {
        let n = ver(&v);
        if n >= vec![1, 8, 2] && n < vec![1, 9, 5, 2] {
            out.push(Finding::new(
                High,
                "sudo",
                "sudo may be vulnerable to Baron Samedit",
                "CVE-2021-3156, unless the distro patched it.",
                &v,
            ));
        }
        if n >= vec![1, 9, 14] && n < vec![1, 9, 17, 1] {
            out.push(Finding::new(
                High,
                "sudo",
                "sudo --chroot may give root",
                "CVE-2025-32463, unless the distro patched it.",
                &v,
            ));
        }
        out.push(Finding::new(Info, "sudo", "sudo version", &v, ""));
    }
    out.extend(sudo_rules(&sh("sudo", &["-n", "-l"])));
    out
}

fn sudo_rules(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for v in ["LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PERL5LIB"] {
        if text
            .lines()
            .any(|l| l.contains("env_keep") && l.contains(v))
        {
            out.push(Finding::new(
                High,
                "sudo",
                format!("sudo keeps {v}"),
                "Any allowed command can load your code as root.",
                "",
            ));
        }
    }
    for l in text.lines().map(str::trim).filter(|l| l.starts_with('(')) {
        let free = l.contains("NOPASSWD:");
        let cmds = l
            .split_once(')')
            .map_or("", |x| x.1)
            .replace("NOPASSWD:", "")
            .replace("SETENV:", "");
        let cmds = cmds.trim();
        let risky = cmds.split(',').map(str::trim).any(|c| {
            c == "ALL" || c.contains('*') || c.split_whitespace().next().is_some_and(gtfo)
        });
        let (sev, note) = match (free, risky) {
            (true, true) => (
                Critical,
                "No password needed, and the command can spawn a shell or touch any file.",
            ),
            (true, false) => (
                Medium,
                "No password needed. Check what the command lets you control.",
            ),
            (false, true) => (Medium, "Needs your password, then gives root."),
            _ => (Info, ""),
        };
        out.push(Finding::new(
            sev,
            "sudo",
            format!("sudo rule: {l}"),
            note,
            "",
        ));
    }
    out
}

fn sensitive(me: &Me) -> Vec<Finding> {
    let mut out = Vec::new();
    if me.uid == 0 {
        return out;
    }
    for p in [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/shadow-",
        "/etc/shadow.bak",
        "/var/backups/shadow.bak",
        "/etc/sudoers",
        "/etc/security/opasswd",
        "/root/.ssh/id_rsa",
        "/root/.bash_history",
    ] {
        if fs::File::open(p).is_ok() {
            out.push(Finding::new(
                High,
                "files",
                "Protected file is readable",
                "",
                p,
            ));
        }
    }
    let mut targets: Vec<PathBuf> = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/sudoers",
        "/etc/crontab",
        "/etc/ld.so.preload",
        "/etc/ld.so.conf",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/environment",
        "/etc/ssh/sshd_config",
        "/etc/exports",
        "/etc/hosts",
        "/root",
        "/root/.ssh/authorized_keys",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    for d in [
        "/etc/sudoers.d",
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/profile.d",
        "/etc/ld.so.conf.d",
        "/etc/init.d",
        "/etc/pam.d",
        "/etc/update-motd.d",
        "/etc/logrotate.d",
    ] {
        targets.push(d.into());
        targets.extend(
            fs::read_dir(d)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path()),
        );
    }
    for p in targets {
        // Follow links, but ignore placeholders such as links to /dev/null.
        let Ok(m) = fs::metadata(&p) else { continue };
        if !m.file_type().is_char_device() && access_w(&p) {
            out.push(Finding::new(
                Critical,
                "files",
                "System file or directory is writable",
                format!("owner {}", me.owner(m.uid())),
                p.to_string_lossy(),
            ));
        }
    }
    for s in [
        "/var/run/docker.sock",
        "/run/containerd/containerd.sock",
        "/run/podman/podman.sock",
        "/var/lib/lxd/unix.socket",
    ] {
        if fs::metadata(s).is_ok_and(|m| m.file_type().is_socket()) && access_w(Path::new(s)) {
            out.push(Finding::new(
                High,
                "files",
                "Container runtime socket is writable",
                "This gives root on the host.",
                s,
            ));
        }
    }
    for l in read("/etc/exports")
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains("no_root_squash"))
    {
        out.push(Finding::new(
            High,
            "nfs",
            "NFS export with no_root_squash",
            l,
            "/etc/exports",
        ));
    }
    out
}

/// (command, search path) for each job in a system crontab.
fn cron_jobs(text: &str) -> Vec<(String, String)> {
    let mut path = "/usr/bin:/bin".to_string();
    let mut out = Vec::new();
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if let Some(p) = l.strip_prefix("PATH=") {
            path = p.trim_matches('"').into();
            continue;
        }
        let skip = if l.starts_with('@') {
            2
        } else if l.starts_with(|c: char| c.is_ascii_digit() || c == '*') {
            6
        } else {
            continue;
        };
        let mut rest = l;
        for _ in 0..skip {
            rest = rest
                .split_once(char::is_whitespace)
                .map_or("", |x| x.1.trim_start());
        }
        if !rest.is_empty() {
            out.push((rest.to_string(), path.clone()));
        }
    }
    out
}

fn cron(me: &Me) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut files = vec![PathBuf::from("/etc/crontab")];
    files.extend(
        fs::read_dir("/etc/cron.d")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path()),
    );
    for f in files {
        for (cmd, path) in cron_jobs(&read(&f)) {
            let at = f.to_string_lossy();
            out.push(Finding::new(Info, "cron", "Cron job", &cmd, &at));
            if me.uid == 0 {
                continue;
            }
            for tok in cmd
                .split(|c: char| c.is_whitespace() || ";&|<>()'\"".contains(c))
                .filter(|t| t.starts_with('/') && !t.starts_with("/dev/"))
            {
                if Path::new(tok).is_file()
                    && let Some(why) = hijackable(me, Path::new(tok))
                {
                    out.push(Finding::new(
                        Critical,
                        "cron",
                        "Cron job runs a file you can change",
                        why,
                        &at,
                    ));
                }
            }
            let first = cmd.split_whitespace().next().unwrap_or("");
            const BUILTINS: &[&str] = &[
                "cd", "test", "[", "if", "for", "while", "export", "exec", "echo", "umask",
                "command", "true", ":", ".",
            ];
            if !first.contains('/') && !first.contains('=') && !BUILTINS.contains(&first) {
                for d in path
                    .split(':')
                    .take_while(|d| !Path::new(d).join(first).exists())
                {
                    if access_w(Path::new(d)) {
                        out.push(Finding::new(
                            Critical,
                            "cron",
                            "Cron command can be hijacked through PATH",
                            format!("{first}: {d} is writable and searched first"),
                            &at,
                        ));
                    }
                }
            }
            if cmd.contains('*')
                && ["tar ", "rsync ", "chown ", "chmod ", "7z "]
                    .iter()
                    .any(|t| cmd.contains(t))
            {
                out.push(Finding::new(
                    Medium,
                    "cron",
                    "Wildcard in a cron command",
                    format!("File names may be read as options: {cmd}"),
                    &at,
                ));
            }
        }
    }
    out
}

fn systemd(me: &Me) -> Vec<Finding> {
    let mut out = Vec::new();
    if me.uid == 0 {
        return out;
    }
    let mut seen = BTreeSet::new();
    for d in [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ] {
        for e in fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if !p
                .extension()
                .is_some_and(|x| x == "service" || x == "timer" || x == "socket" || x == "path")
            {
                continue;
            }
            let real = fs::canonicalize(&p).unwrap_or(p);
            if !seen.insert(real.clone()) || real == Path::new("/dev/null") {
                continue;
            }
            let at = real.to_string_lossy();
            if access_w(&real) {
                out.push(Finding::new(
                    Critical,
                    "systemd",
                    "Unit file is writable",
                    "",
                    &at,
                ));
            }
            let text = read(&real);
            if text
                .lines()
                .any(|l| l.starts_with("User=") && l != "User=root")
            {
                continue;
            }
            for l in text.lines().filter(|l| l.starts_with("Exec")) {
                let Some((_, cmd)) = l.split_once('=') else {
                    continue;
                };
                let exe = cmd
                    .trim_start_matches(['-', '@', ':', '+', '!', ' '])
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if exe.starts_with('/')
                    && let Some(why) = hijackable(me, Path::new(exe))
                {
                    out.push(Finding::new(
                        Critical,
                        "systemd",
                        "Root service runs a file you can change",
                        why,
                        &at,
                    ));
                }
            }
        }
    }
    out
}

fn processes(me: &Me, show: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let p = e.path();
        if !e.file_name().as_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(uid) = fs::metadata(&p).map(|m| m.uid()) else {
            continue;
        };
        let raw = read(p.join("cmdline"));
        let cmd = raw.replace('\0', " ").trim().to_string();
        if cmd.is_empty() || uid == me.uid || !seen.insert(cmd.clone()) {
            continue;
        }
        for tok in raw.split('\0').take(3).filter(|t| t.starts_with('/')) {
            if uid == 0
                && me.uid != 0
                && Path::new(tok).is_file()
                && let Some(why) = hijackable(me, Path::new(tok))
            {
                out.push(Finding::new(
                    Critical,
                    "process",
                    "Root process runs a file you can change",
                    why,
                    "",
                ));
            }
        }
        if let Some((k, v)) = secret_in(&cmd) {
            out.push(Finding::new(
                High,
                "process",
                format!("Secret on the command line of {}'s process", me.owner(uid)),
                format!("{k}={}", mask(&v, show)),
                format!("pid {}", e.file_name().to_string_lossy()),
            ));
        }
    }
    let local = listeners(&read("/proc/net/tcp"));
    if !local.is_empty() {
        out.push(Finding::new(
            Info,
            "network",
            "Services only reachable locally",
            local
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            "127.0.0.1",
        ));
    }
    out
}

/// Loopback-only listening ports from /proc/net/tcp.
fn listeners(text: &str) -> BTreeSet<u16> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            let (ip, port) = f.get(1)?.split_once(':')?;
            (f.get(3) == Some(&"0A") && ip.ends_with("7F"))
                .then(|| u16::from_str_radix(port, 16).ok())?
        })
        .collect()
}

static SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r#"(?i)\b([\w.-]*(?:password|passwd|secret|api_?key|auth_?token|access_?token|private_?key)[\w-]*)["']?\s*(?:=>|[:=])\s*["']?([^\s"',;<>(){}]{6,})"#).unwrap()
});
static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|glpat-[\w-]{20,}|xox[baprs]-[\w-]{10,}|sk_live_[0-9a-zA-Z]{20,})\b").unwrap()
});

fn secret_in(text: &str) -> Option<(String, String)> {
    if let Some(m) = TOKEN.find(text) {
        return Some(("token".into(), m.as_str().into()));
    }
    SECRET.captures_iter(text).find_map(|c| {
        let (k, v) = (c[1].to_string(), c[2].to_string());
        let low = v.to_lowercase();
        // References, placeholders and prose are not secrets.
        let junk = v.starts_with(['$', '%', '/', '*', '[', '\\', '#', '@'])
            || [
                "password", "changeme", "example", "your", "xxxx", "none", "null", "true", "false",
                "prompt", "required", "optional", "sha512", "yescrypt", "****",
            ]
            .iter()
            .any(|j| low.starts_with(j));
        let key_junk = [
            "file", "path", "min", "max", "length", "age", "policy", "url", "command",
        ]
        .iter()
        .any(|j| k.to_lowercase().ends_with(j));
        (!junk && !key_junk).then_some((k, v))
    })
}

type Lists = (Vec<Finding>, Vec<Finding>, Vec<Finding>);
struct Queue {
    dirs: Vec<PathBuf>,
    busy: usize,
}

/// Mounts to leave out, and mounts where SUID bits have no effect.
fn mounts() -> (HashSet<PathBuf>, Vec<PathBuf>) {
    let (mut skip, mut nosuid) = (HashSet::new(), Vec::new());
    for l in read("/proc/self/mounts").lines() {
        let f: Vec<_> = l.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let p = PathBuf::from(f[1].replace("\\040", " "));
        let fake = matches!(
            f[2],
            "proc"
                | "sysfs"
                | "devtmpfs"
                | "devpts"
                | "cgroup"
                | "cgroup2"
                | "securityfs"
                | "debugfs"
                | "tracefs"
                | "bpf"
                | "pstore"
                | "mqueue"
                | "hugetlbfs"
                | "configfs"
                | "efivarfs"
                | "autofs"
                | "nfs"
                | "nfs4"
                | "cifs"
                | "smb3"
                | "squashfs"
                | "binfmt_misc"
                | "nsfs"
        );
        if fake || (f[2].starts_with("fuse.") && f[2] != "fuse.fuse-overlayfs") {
            skip.insert(p.clone());
        } else if f[3].split(',').any(|o| o == "nosuid") {
            nosuid.push(p);
        }
    }
    skip.extend(["/proc", "/sys", "/dev"].map(PathBuf::from));
    (skip, nosuid)
}

fn walk(me: &Me, show: bool) -> Lists {
    let (skip, nosuid) = mounts();
    let q = Mutex::new(Queue {
        dirs: vec!["/".into()],
        busy: 0,
    });
    let cv = Condvar::new();
    let n = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .clamp(2, 16);
    let mut all: Lists = Default::default();
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..n)
            .map(|_| {
                s.spawn(|| {
                    let mut out: Lists = Default::default();
                    loop {
                        let dir = {
                            let mut g = q.lock().unwrap();
                            loop {
                                if let Some(d) = g.dirs.pop() {
                                    g.busy += 1;
                                    break d;
                                }
                                if g.busy == 0 {
                                    cv.notify_all();
                                    return out;
                                }
                                g = cv.wait(g).unwrap();
                            }
                        };
                        let mut subs = Vec::new();
                        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
                            let Ok(m) = e.metadata() else { continue };
                            let p = e.path();
                            if m.is_dir() {
                                if skip.contains(&p) {
                                    continue;
                                }
                                inspect_dir(me, &p, &m, &mut out);
                                subs.push(p);
                            } else if m.is_file() {
                                inspect_file(me, &p, &m, &nosuid, show, &mut out);
                            }
                        }
                        let mut g = q.lock().unwrap();
                        g.dirs.append(&mut subs);
                        g.busy -= 1;
                        drop(g);
                        cv.notify_all();
                    }
                })
            })
            .collect();
        for h in hs {
            let r = h.join().unwrap_or_default();
            all.0.extend(r.0);
            all.1.extend(r.1);
            all.2.extend(r.2);
        }
    });
    for l in [&mut all.0, &mut all.1, &mut all.2] {
        l.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.target.cmp(&b.target))
        });
    }
    cap(&mut all.1, 60);
    cap(&mut all.2, 80);
    all
}

fn cap(l: &mut Vec<Finding>, max: usize) {
    if l.len() > max {
        let more = l.len() - max;
        l.truncate(max);
        l.push(Finding::new(
            Info,
            "files",
            format!("{more} more results not shown"),
            "",
            "",
        ));
    }
}

const SYSTEM_DIRS: &[&str] = &[
    "/etc", "/usr", "/opt", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/srv", "/root",
];
fn is_system(p: &Path) -> bool {
    SYSTEM_DIRS.iter().any(|d| p.starts_with(d))
}

fn inspect_dir(me: &Me, p: &Path, m: &fs::Metadata, out: &mut Lists) {
    if me.uid != 0 && m.uid() != me.uid && is_system(p) && me.can_write(m) {
        out.1.push(Finding::new(
            Medium,
            "files",
            "Writable system directory",
            format!("owner {}, mode {:o}", me.owner(m.uid()), m.mode() & 0o7777),
            p.to_string_lossy(),
        ));
    }
}

fn inspect_file(
    me: &Me,
    p: &Path,
    m: &fs::Metadata,
    nosuid: &[PathBuf],
    show: bool,
    out: &mut Lists,
) {
    let mode = m.mode();
    let path = p.to_string_lossy();
    let name = path.rsplit('/').next().unwrap_or("");
    let runs = mode & 0o111 != 0;
    if runs && mode & 0o6000 != 0 && !nosuid.iter().any(|d| p.starts_with(d)) {
        let (kind, who) = if mode & 0o4000 != 0 {
            ("SUID", me.owner(m.uid()))
        } else {
            ("SGID", format!("group {}", m.gid()))
        };
        let normal = NORMAL_SUID.contains(&format!(" {name} "));
        let (sev, note) = if me.uid != 0 && m.uid() != me.uid && me.can_write(m) {
            (Critical, "and you can write to it")
        } else if normal {
            (Info, "standard program")
        } else if !me.can_run(m) {
            (Info, "you are not allowed to run it")
        } else if gtfo(&path) {
            (
                if kind == "SUID" { Critical } else { Medium },
                "can spawn a shell or access files, see GTFOBins",
            )
        } else {
            (
                if kind == "SUID" { High } else { Low },
                "not part of a standard install, inspect it",
            )
        };
        out.0.push(Finding::new(
            sev,
            "suid",
            format!("{kind} {who}"),
            note,
            &path,
        ));
    }
    if runs && let Some(caps) = file_caps(p) {
        let strong = [
            "setuid",
            "setgid",
            "dac_override",
            "dac_read_search",
            "sys_admin",
            "sys_ptrace",
            "sys_module",
            "chown",
            "fowner",
            "setfcap",
        ];
        let bad = caps.iter().any(|c| strong.contains(c));
        let sev =
            if !bad || !me.can_run(m) || matches!(name, "newuidmap" | "newgidmap" | "snap-confine")
            {
                Info
            } else if gtfo(&path) {
                High
            } else {
                Medium
            };
        out.0.push(Finding::new(
            sev,
            "capabilities",
            "File capabilities",
            caps.join(", "),
            &path,
        ));
    }
    if me.uid != 0 && m.uid() != me.uid && is_system(p) && me.can_write(m) {
        out.1.push(Finding::new(
            if runs { High } else { Medium },
            "files",
            if runs {
                "Writable program"
            } else {
                "Writable system file"
            },
            format!("owner {}", me.owner(m.uid())),
            &path,
        ));
    }
    secrets(me, p, &path, name, m, show, out);
}

fn secrets(
    me: &Me,
    p: &Path,
    path: &str,
    name: &str,
    m: &fs::Metadata,
    show: bool,
    out: &mut Lists,
) {
    const NOISE: &[&str] = &[
        "/node_modules/",
        "/site-packages/",
        "/dist-packages/",
        "/.cache/",
        "/.cargo/",
        "/.rustup/",
        "/usr/share/",
        "/usr/lib/",
        "/usr/src/",
        "/.git/",
        "/go/pkg/",
        "/target/",
        "/var/lib/docker/",
        "/var/lib/flatpak/",
        "/etc/ssl/certs/",
        "/usr/include/",
        "/.local/share/Trash/",
        "/var/lib/dpkg/",
        "/var/lib/pacman/",
        "/locale",
    ];
    if m.len() == 0 || NOISE.iter().any(|n| path.contains(n)) {
        return;
    }
    let mine = m.uid() == me.uid;
    let named = match name {
        "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" => Some("SSH private key"),
        ".git-credentials" => Some("Git credentials"),
        ".netrc" | "_netrc" => Some("netrc credentials"),
        ".pgpass" => Some("PostgreSQL passwords"),
        ".my.cnf" => Some("MySQL client config"),
        "credentials" if path.contains("/.aws/") => Some("AWS credentials"),
        "credentials.db" | "application_default_credentials.json" => {
            Some("Google Cloud credentials")
        }
        "kubeconfig" | "admin.conf" => Some("Kubernetes config"),
        "config" if path.contains("/.kube/") => Some("Kubernetes config"),
        "config.json" if path.contains("/.docker/") => Some("Docker registry logins"),
        ".htpasswd" => Some("Web password hashes"),
        "krb5.keytab" => Some("Kerberos keytab"),
        _ if name.ends_with(".kdbx") => Some("KeePass database"),
        _ if name.ends_with(".ovpn") => Some("VPN profile"),
        _ => None,
    };
    if let Some(t) = named {
        if fs::File::open(p).is_ok() {
            out.2.push(Finding::new(
                if mine { Low } else { High },
                "credentials",
                t,
                format!("owner {}", me.owner(m.uid())),
                path,
            ));
        }
        return;
    }
    let ext = name.rsplit_once('.').map_or("", |x| x.1);
    let history = name.ends_with("_history");
    let config = name.starts_with(".env")
        || matches!(
            ext,
            "env"
                | "conf"
                | "cnf"
                | "cfg"
                | "config"
                | "ini"
                | "php"
                | "yml"
                | "yaml"
                | "json"
                | "xml"
                | "properties"
                | "bak"
                | "old"
                | "sql"
                | "toml"
                | "sh"
                | "txt"
                | "py"
        );
    let place = [
        "/etc/",
        "/opt/",
        "/srv/",
        "/var/www/",
        "/var/backups/",
        "/home/",
        "/root/",
        "/usr/local/",
        "/tmp/",
        "/var/tmp/",
    ]
    .iter()
    .any(|d| path.starts_with(d));
    // Our own home is only checked for the obvious files: we can already read it.
    let wanted = history
        || name.starts_with(".env")
        || (config && place && !(mine && path.starts_with("/home/")));
    if !wanted || m.len() > 512 * 1024 {
        return;
    }
    let Ok(mut f) = fs::File::open(p) else { return };
    let mut b = Vec::new();
    if f.read_to_end(&mut b).is_err() || b.contains(&0) {
        return;
    }
    let text = String::from_utf8_lossy(&b);
    if text.contains("PRIVATE KEY-----") {
        out.2.push(Finding::new(
            if mine { Low } else { High },
            "credentials",
            "Private key in a file",
            format!("owner {}", me.owner(m.uid())),
            path,
        ));
        return;
    }
    if let Some((n, (k, v))) = text
        .lines()
        .enumerate()
        .filter(|(_, l)| l.len() < 2000)
        .find_map(|(i, l)| Some((i + 1, secret_in(l)?)))
    {
        let sev: Severity = if mine { Low } else { Medium };
        out.2.push(Finding::new(
            sev,
            "credentials",
            "Possible secret",
            format!("line {n}: {k} = {}", mask(&v, show)),
            path,
        ));
    }
}

const CAPS: &[&str] = &[
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
];

fn file_caps(p: &Path) -> Option<Vec<&'static str>> {
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut b = [0u8; 32];
    // SAFETY: valid C strings and a buffer of the stated size.
    #[cfg(target_os = "linux")]
    let n = unsafe {
        libc::lgetxattr(
            c.as_ptr(),
            c"security.capability".as_ptr(),
            b.as_mut_ptr().cast(),
            b.len(),
        )
    };
    #[cfg(not(target_os = "linux"))]
    let n = {
        let _ = (&c, &mut b);
        -1isize
    };
    if n <= 0 {
        return None;
    }
    decode_caps(&b[..n as usize])
}

/// vfs_cap_data: a little-endian header, then permitted/inheritable pairs.
fn decode_caps(b: &[u8]) -> Option<Vec<&'static str>> {
    let w = |i: usize| {
        b.get(i..i + 4)
            .map(|x| u32::from_le_bytes(x.try_into().unwrap()))
    };
    let bits = u64::from(w(4)?) | u64::from(w(12).unwrap_or(0)) << 32;
    let v: Vec<_> = CAPS
        .iter()
        .enumerate()
        .filter(|(i, _)| bits >> i & 1 == 1)
        .map(|(_, c)| *c)
        .collect();
    (!v.is_empty()).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernels() {
        let h = |v: &str| kernel_hits(v).iter().map(|k| k.1).collect::<Vec<_>>();
        assert!(h("5.10.50-generic").contains(&"Dirty Pipe"));
        assert!(!h("5.10.102").contains(&"Dirty Pipe") && !h("5.4.0").contains(&"Dirty Pipe"));
        assert!(h("4.4.0-21-generic").contains(&"Dirty COW"));
        assert!(h("6.17.1-arch1").is_empty());
    }
    #[test]
    fn sudo_parsing() {
        let t = "    env_reset, env_keep+=LD_PRELOAD\nUser bob may run:\n    (root) NOPASSWD: /usr/bin/vim\n    (root) NOPASSWD: /opt/x.sh\n    (ALL) ALL\n";
        let r = sudo_rules(t);
        assert_eq!(
            r.iter().map(|f| f.severity).collect::<Vec<_>>(),
            [High, Critical, Medium, Medium]
        );
    }
    #[test]
    fn crontab() {
        let t = "SHELL=/bin/sh\nPATH=/opt/bin:/usr/bin\n# x\n*/5 * * * * root backup.sh --all\n@reboot root /opt/run\n";
        assert_eq!(
            cron_jobs(t),
            [
                (
                    "backup.sh --all".to_string(),
                    "/opt/bin:/usr/bin".to_string()
                ),
                ("/opt/run".to_string(), "/opt/bin:/usr/bin".to_string())
            ]
        );
    }
    #[test]
    fn capabilities() {
        assert_eq!(
            decode_caps(b"\x01\0\0\x02\x80\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").unwrap(),
            ["setuid"]
        );
        assert!(decode_caps(b"\x01").is_none());
    }
    #[test]
    fn secret_patterns() {
        assert_eq!(
            secret_in("DB_PASSWORD=hunter2hunter2").unwrap().1,
            "hunter2hunter2"
        );
        assert_eq!(
            secret_in(r#"'password' => 'S3cr3tPw!'"#).unwrap().1,
            "S3cr3tPw!"
        );
        for no in [
            "password = $PASS",
            "password_file=/etc/x/secret",
            "the password: required",
        ] {
            assert!(secret_in(no).is_none(), "{no}");
        }
    }
    #[test]
    fn gtfobins() {
        assert!(
            gtfo("/usr/bin/python3.12")
                && gtfo("/usr/bin/find")
                && !gtfo("/usr/bin/passwd")
                && !gtfo("/opt/thing")
        );
    }
    #[test]
    fn local_ports() {
        let t = "h\n 0: 0100007F:0CEA 00000000:0000 0A 0\n 1: 00000000:0016 00000000:0000 0A 0\n 2: 0100007F:1111 0100007F:2222 01 0\n";
        assert_eq!(listeners(t).into_iter().collect::<Vec<_>>(), [3306]);
    }
}

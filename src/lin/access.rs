//! Who we are, and what this user can read, change and replace.
use crate::stop;
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsString};
use std::fs::{self, Metadata};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub struct Me {
    pub uid: u32,
    pub name: String,
    pub gids: HashSet<u32>,
    pub groups: Vec<String>,
    /// Groups that list us in /etc/group, but that this session does not have.
    pub idle_groups: Vec<String>,
    pub mounts: Mounts,
    users: HashMap<u32, String>,
    group_names: HashMap<u32, String>,
    homes: HashMap<String, PathBuf>,
}

/// Something on the way to a file that is under our control.
#[derive(Clone, Debug)]
pub struct Held { pub why: String, pub about: PathBuf }

/// Stands for a directory that we may choose, such as the one in which we call sudo.
pub const OURS: &str = "/(a directory of yours)";

impl Me {
    pub fn load() -> Self {
        let mut gids: HashSet<u32> = HashSet::new();
        // SAFETY: plain libc calls; the buffer is as large as the count given.
        let uid = unsafe {
            gids.insert(libc::getegid());
            let n = libc::getgroups(0, std::ptr::null_mut()).max(0);
            let mut v = vec![0u32; n as usize];
            let n = libc::getgroups(n, v.as_mut_ptr()).max(0);
            gids.extend(v.into_iter().take(n as usize));
            libc::geteuid()
        };
        let mounts = Mounts::load();
        // The root itself has to answer, or nothing would run here.
        FAR.get_or_init(|| mounts.iter().filter(|(p, m)| m.kind == Kind::Remote && p.parent().is_some()).map(|(p, _)| p.clone()).collect());
        Self::from(uid, gids, &read("/etc/passwd"), &read("/etc/group"), mounts)
    }

    /// Reads the files directly: a static build cannot use NSS, and an LDAP server may not answer.
    fn from(uid: u32, gids: HashSet<u32>, passwd: &str, group: &str, mounts: Mounts) -> Self {
        // The first name of an id wins, so that a second uid 0 account does not rename root.
        let table = |text: &str| -> HashMap<u32, String> {
            let mut m = HashMap::new();
            for l in text.lines() {
                let mut f = l.split(':');
                if let (Some(n), Some(id)) = (f.next(), f.nth(1).and_then(|x| x.parse().ok())) { m.entry(id).or_insert_with(|| n.to_string()); }
            }
            m
        };
        let users = table(passwd);
        let group_names = table(group);
        let name = users.get(&uid).cloned().unwrap_or_else(|| uid.to_string());
        let mut groups: Vec<_> = gids.iter().map(|g| group_names.get(g).cloned().unwrap_or_else(|| g.to_string())).collect();
        groups.sort();
        let idle_groups = group.lines().filter_map(|l| {
            let f: Vec<_> = l.split(':').collect();
            let id = f.get(2)?.parse().ok()?;
            (!gids.contains(&id) && f.get(3)?.split(',').any(|u| u == name)).then(|| f[0].to_string())
        }).collect();
        let homes = passwd.lines().filter_map(|l| { let mut f = l.split(':'); Some((f.next()?.to_string(), f.nth(4)?.into())) }).collect();
        Self { uid, name, gids, groups, idle_groups, mounts, users, group_names, homes }
    }

    pub fn owner(&self, uid: u32) -> String { self.users.get(&uid).cloned().unwrap_or_else(|| uid.to_string()) }
    pub fn group(&self, gid: u32) -> String { self.group_names.get(&gid).cloned().unwrap_or_else(|| gid.to_string()) }
    /// The name for a user that is given by name or by number.
    pub fn named(&self, user: &str) -> String { user.parse().map_or_else(|_| user.to_string(), |id| self.owner(id)) }
    pub fn home(&self, user: &str) -> PathBuf { self.homes.get(user).cloned().unwrap_or_else(|| "/".into()) }

    /// Can we change this file, or the entries of this directory? The mode is a cheap first test. The
    /// kernel decides, because it also knows ACLs, read-only mounts and immutable files.
    pub fn controls(&self, p: &Path, m: &Metadata) -> bool {
        let mine = m.uid() == self.uid;
        // With an ACL the group bits hold its mask, so any extra right shows up there.
        if self.uid == 0 || (!mine && m.mode() & 0o022 == 0) { return false; }
        match access(p, if m.is_dir() { libc::W_OK | libc::X_OK } else { libc::W_OK }) {
            Ok(()) => true,
            // The owner can give himself the missing right.
            Err(e) => mine && e.raw_os_error() == Some(libc::EACCES),
        }
    }

    pub fn can_run(&self, p: &Path) -> bool { self.uid == 0 || access(p, libc::X_OK).is_ok() }

    /// Can we put new files into this directory?
    pub fn fills(&self, dir: &Path) -> bool { dir == Path::new(OURS) || meta(dir).is_some_and(|m| m.is_dir() && self.controls(dir, &m)) }

    /// Why we could decide what is behind `p`, if we can. Walks the path like the
    /// kernel does, because every directory and every link on the way counts.
    pub fn hijack(&self, p: &Path) -> Option<Held> {
        if self.uid == 0 || !p.is_absolute() { return None; }
        if let Ok(name) = p.strip_prefix(OURS) { return Some(Held { why: format!("{} is taken from the directory you are in", if name.as_os_str().is_empty() { "everything".into() } else { name.display().to_string() }), about: OURS.into() }); }
        let (mut at, mut todo, mut links) = (PathBuf::from("/"), parts(p), 0);
        while let Some(c) = todo.pop() {
            if c == ".." { at.pop(); continue; }
            let next = at.join(&c);
            // Nothing in there can be replaced, and /proc/self is this program instead of the one in question.
            if next == Path::new("/proc") || next == Path::new("/sys") { return None; }
            // A dead network mount would block us forever.
            if self.mounts.remote(&next) { return None; }
            let child = fs::symlink_metadata(&next);
            if let Ok(d) = fs::symlink_metadata(&at) && d.is_dir() && self.controls(&at, &d) {
                let mine = d.uid() == self.uid;
                let sticky = d.mode() & 0o1000 != 0 && !mine;
                let missing = child.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
                if missing { return Some(Held { why: format!("{} does not exist, and you can create it", next.display()), about: if sticky { next } else { at } }); }
                if !sticky { return Some(Held { why: format!("{} {}, so everything in it can be replaced", at.display(), if mine { "belongs to you" } else { "is a writable directory" }), about: at }); }
                // In a sticky directory only our own entries can be replaced.
                if child.as_ref().is_ok_and(|c| c.uid() == self.uid) { return Some(Held { why: format!("{} belongs to you", next.display()), about: next }); }
            }
            let m = child.ok()?;
            if m.is_symlink() {
                links += 1;
                if links > 40 { return None; }
                let t = fs::read_link(&next).ok()?;
                if t.is_absolute() { at = "/".into(); }
                todo.extend(parts(&t));
                continue;
            }
            at = next;
        }
        let m = fs::symlink_metadata(&at).ok()?;
        // Everybody may write to /dev/null, and to the sticky /tmp.
        if m.file_type().is_char_device() || (m.is_dir() && m.mode() & 0o1000 != 0 && m.uid() != self.uid) || !self.controls(&at, &m) { return None; }
        let why = if m.uid() == self.uid { format!("{} belongs to you", at.display()) } else { format!("{} is writable (owner {}, mode {:o})", at.display(), self.owner(m.uid()), m.mode() & 0o7777) };
        Some(Held { why, about: at })
    }
}

/// The names in a path, the last one first.
fn parts(p: &Path) -> Vec<OsString> {
    p.components().rev().filter_map(|c| match c { Component::Normal(n) => Some(n.to_owned()), Component::ParentDir => Some("..".into()), _ => None }).collect()
}

/// Mount points behind which a dead server could block us forever.
static FAR: OnceLock<HashSet<PathBuf>> = OnceLock::new();

/// Does this path lead into one of them? Follows links like the kernel does, but stops in front of the mount.
fn far(p: &Path, mounts: &HashSet<PathBuf>) -> bool {
    if mounts.is_empty() { return false; }
    let (mut at, mut todo, mut links) = (PathBuf::from("/"), parts(p), 0);
    while let Some(c) = todo.pop() {
        if c == ".." { at.pop(); continue; }
        at.push(&c);
        if mounts.contains(&at) { return true; }
        if let Ok(t) = fs::read_link(&at) {
            links += 1;
            if links > 40 { return false; }
            if t.is_absolute() { at = "/".into(); } else { at.pop(); }
            todo.extend(parts(&t));
        }
    }
    false
}

/// What is at a path, behind all links. Paths in jobs and settings may lead anywhere, so use this for them.
pub fn meta(p: impl AsRef<Path>) -> Option<Metadata> {
    let p = p.as_ref();
    if FAR.get().is_some_and(|m| far(p, m)) { return None; }
    fs::metadata(p).ok()
}
pub fn is_file(p: impl AsRef<Path>) -> bool { meta(p).is_some_and(|m| m.is_file()) }

/// Ask the kernel with the effective ids: `access` would use the real ones, which
/// differ in a shell that came from a SUID program.
pub fn access(p: &Path, how: i32) -> io::Result<()> {
    let c = CString::new(p.as_os_str().as_bytes())?;
    // SAFETY: a valid C string.
    if unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), how, libc::AT_EACCESS) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
pub fn readable(p: &Path) -> bool { access(p, libc::R_OK).is_ok() }

/// Up to `max` bytes of a regular file. A FIFO would block forever and /dev/zero never ends.
pub fn read_bytes(p: impl AsRef<Path>, max: u64) -> Option<Vec<u8>> {
    let p = p.as_ref();
    if !is_file(p) { return None; }
    let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(p).ok()?;
    let mut b = Vec::new();
    f.take(max).read_to_end(&mut b).ok()?;
    Some(b)
}
/// A text file, or nothing. No config file needs more than this.
pub fn read(p: impl AsRef<Path>) -> String { read_bytes(p, 4 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default() }

/// Entries of a directory in a stable order.
pub fn list(dir: impl AsRef<Path>) -> Vec<PathBuf> {
    if meta(&dir).is_none() { return vec![]; }
    let mut v: Vec<_> = fs::read_dir(dir).into_iter().flatten().flatten().take(20_000).map(|e| e.path()).collect();
    v.sort();
    v
}

/// Output of a command with its error messages, or None if it did not end in time. sudo can wait minutes for an
/// unreachable LDAP server, and as it runs as root we cannot kill it, so it is left behind.
pub fn sh(cmd: &str, args: &[&str], limit: Duration) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args).env("LC_ALL", "C").stdin(Stdio::null());
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new().spawn(move || {
        let mut b = Vec::new();
        if let Ok((out, to)) = io::pipe() && let Ok(err) = to.try_clone() && let Ok(mut child) = c.stdout(to).stderr(err).spawn() {
            // Our copies of the writing end have to go, or the end never comes.
            drop(c);
            let _ = out.take(1 << 20).read_to_end(&mut b);
            let _ = child.wait();
        }
        // Without a thread the sender is gone, which reads as no answer.
        let _ = tx.send(String::from_utf8_lossy(&b).into_owned());
    });
    let end = Instant::now() + limit;
    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(s) => return Some(s),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if Instant::now() < end && !stop::requested() => {}
            Err(_) => return None,
        }
    }
}

/// How a mount point is treated.
#[derive(Clone, Debug)]
pub struct Mount { pub kind: Kind, pub fs: String, pub nosuid: bool }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Local,
    /// Needs a server or a daemon that may be gone: any access can block forever.
    Remote,
    /// Holds no files of interest.
    Pseudo,
}

#[derive(Default)]
pub struct Mounts(HashMap<PathBuf, Mount>);

impl Mounts {
    fn load() -> Self {
        let mut m = Self::parse(&read("/proc/self/mounts"));
        for p in ["/proc", "/sys", "/dev"] { m.0.entry(p.into()).or_insert(Mount { kind: Kind::Pseudo, fs: String::new(), nosuid: true }).kind = Kind::Pseudo; }
        m
    }

    fn parse(text: &str) -> Self {
        // A later mount on the same directory covers the earlier one, such as the real file system over autofs.
        Self(text.lines().filter_map(|l| {
            let mut f = l.split_whitespace().skip(1);
            let (p, fs, opts) = (f.next()?, f.next()?, f.next()?);
            let kind = match fs {
                "proc" | "sysfs" | "devtmpfs" | "devpts" | "cgroup" | "cgroup2" | "securityfs" | "debugfs" | "tracefs" | "bpf" | "pstore" | "mqueue" | "hugetlbfs" | "configfs" | "efivarfs" | "selinuxfs"
                    | "fusectl" | "rpc_pipefs" | "squashfs" | "binfmt_misc" | "nsfs" => Kind::Pseudo,
                "autofs" | "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "9p" | "afs" | "ceph" | "glusterfs" | "lustre" | "gfs2" | "ocfs2" | "ncpfs" | "coda" | "beegfs" | "gpfs" | "orangefs" | "fuse" => Kind::Remote,
                "fuse.fuse-overlayfs" => Kind::Local,
                _ if fs.starts_with("fuse.") => Kind::Remote,
                _ => Kind::Local,
            };
            Some((unescape(p), Mount { kind, fs: fs.into(), nosuid: opts.split(',').any(|o| o == "nosuid") }))
        }).collect())
    }

    pub fn at(&self, p: &Path) -> Option<&Mount> { self.0.get(p) }
    pub fn remote(&self, p: &Path) -> bool { self.at(p).is_some_and(|m| m.kind == Kind::Remote) }
    pub fn iter(&self) -> impl Iterator<Item = (&PathBuf, &Mount)> { self.0.iter() }
}

/// The kernel writes blanks in mount points as `\040`.
fn unescape(s: &str) -> PathBuf {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while let Some(&c) = b.get(i) {
        let oct = (c == b'\\').then(|| b.get(i + 1..i + 4)).flatten().and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        out.push(oct.unwrap_or(c));
        i += if oct.is_some() { 4 } else { 1 };
    }
    PathBuf::from(std::ffi::OsStr::from_bytes(&out))
}

#[cfg(test)]
impl Me {
    /// A user for tests: our own ids with a name and groups to choose.
    pub fn fake(name: &str, groups: &[&str]) -> Self {
        let mut me = Self::load();
        me.name = name.into();
        me.groups = groups.iter().map(|g| g.to_string()).collect();
        me
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// An empty directory below the build output. The part of it in /home belongs to us as well,
    /// so tests look at what is found, not at whether.
    pub fn scratch(name: &str) -> PathBuf {
        let d = std::env::current_exe().unwrap().parent().unwrap().join(format!("lin-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Feeds damaged versions of a text to a parser. A panic would end the whole audit.
    pub fn mangle(text: &str, parse: impl Fn(&str)) {
        const BITS: &[&str] = &["", " ", "\n", "\\", "\"", "'", ":", ",", "=", "(", ")", "{", "}", "*", "/", "$", "|", "%", "@", "!", "é", "\u{0}", "\u{202e}", "🦀", "99999999999999999999"];
        let mut r = fastrand::Rng::with_seed(7);
        let chars: Vec<char> = text.chars().collect();
        for _ in 0..3000 {
            let mut c = chars.clone();
            for _ in 0..r.usize(1..6) {
                let (a, b) = (r.usize(0..=c.len()), r.usize(0..8));
                let end = (a + b).min(c.len());
                c.splice(a..end, r.choice(BITS).copied().unwrap_or("").chars());
            }
            c.truncate(r.usize(0..=c.len() * 2));
            parse(&c.into_iter().collect::<String>());
        }
    }

    #[test]
    fn damaged_tables() {
        mangle("root:x:0:0:r:/root:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/sh\n", |t| { Me::from(1000, [1000].into(), t, t, Mounts::default()); });
        mangle("a / ext4 rw 0 0\nb /mnt/my\\040disk nfs4 rw,nosuid 0 0\n", |t| { Mounts::parse(t); });
    }

    #[test]
    fn names_and_groups() {
        let me = Me::from(1000, [1000].into(), "root:x:0:0:r:/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/sh\n+::::::\nbad\n", "docker:x:970:bob,al\nbob:x:1000:\nadm:x:4:al\n", Mounts::default());
        assert_eq!((me.name.as_str(), me.owner(0).as_str(), me.owner(7).as_str()), ("bob", "root", "7"));
        assert_eq!((me.groups.as_slice(), me.idle_groups.as_slice()), (["bob".to_string()].as_slice(), ["docker".to_string()].as_slice()));
        assert_eq!((me.home("bob"), me.home("nobody")), ("/home/bob".into(), "/".into()));
    }

    #[test]
    fn mount_table() {
        let m = Mounts::parse("a / ext4 rw 0 0\nb /mnt/my\\040disk nfs4 rw,nosuid 0 0\nsystemd-1 /home autofs rw 0 0\n/dev/x /home ext4 rw 0 0\nx /m fuse.sshfs rw,nosuid 0 0\nbad\n");
        assert!(m.remote(Path::new("/mnt/my disk")) && m.remote(Path::new("/m")) && !m.remote(Path::new("/home")) && !m.remote(Path::new("/")));
        assert!(m.at(Path::new("/mnt/my disk")).unwrap().nosuid && !m.at(Path::new("/home")).unwrap().nosuid);
        assert_eq!([unescape("a\\"), unescape("\\04"), unescape("\\999")], ["a\\", "\\04", "\\999"].map(PathBuf::from));
    }

    #[test]
    fn only_regular_files_are_read() {
        assert!(read("/dev/zero").is_empty() && read("/dev").is_empty() && read("/nope").is_empty());
        assert!(!read("/proc/self/status").is_empty());
    }

    #[test]
    fn slow_commands_are_left_behind() {
        let t = Instant::now();
        assert_eq!(sh("sleep", &["5"], Duration::from_millis(200)), None);
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(sh("echo", &["hi"], Duration::from_secs(5)).as_deref(), Some("hi\n"));
        assert_eq!(sh("sh", &["-c", "echo a; echo b >&2"], Duration::from_secs(5)).as_deref(), Some("a\nb\n"));
        assert_eq!(sh("/does/not/exist", &[], Duration::from_secs(5)).as_deref(), Some(""));
    }

    #[test]
    fn hijack_follows_links_and_ignores_what_is_not_ours() {
        let me = Me::load();
        if me.uid == 0 { return; }
        let d = scratch("hijack");
        fs::write(d.join("job"), "x").unwrap();
        fs::set_permissions(d.join("job"), fs::Permissions::from_mode(0o500)).unwrap();
        symlink(d.join("job"), d.join("link")).unwrap();
        symlink(d.join("loop"), d.join("loop")).unwrap();
        for p in ["job", "link", "missing", "a/b/c"] { assert!(me.hijack(&d.join(p)).is_some(), "{p}"); }
        for p in ["/usr/bin/env", "/etc/passwd", "/dev/null", "/tmp", "/", "/no/such/file", "relative", "/usr/bin/../bin/env", "/proc/self/exe", "/proc/self/oom_score_adj", "/dev/fd/0", "/sys/kernel/x"] { assert!(me.hijack(Path::new(p)).is_none(), "{p}"); }
        assert!(me.hijack(&d.join("job/x")).is_some() && me.hijack(&Path::new(OURS).join("a/b")).unwrap().why.starts_with("a/b is taken"));
        // A file is no directory in which something could be replaced.
        fs::set_permissions(d.join("job"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!me.hijack(&d.join("job/x")).unwrap().why.contains("job is a writable"));
        assert_eq!((me.named("0").as_str(), me.named("bob").as_str()), ("root", "bob"));
        // Nothing behind a mount that may be dead is touched, whichever way leads there.
        let mounts = HashSet::from([d.join("job")]);
        for (p, want) in [("job", true), ("job/x/y", true), ("link", true), ("link/x", true), ("missing/link", false), ("loop/x", false), ("jobs", false), ("x/../job/z", true), ("", false)] { assert_eq!(far(&d.join(p), &mounts), want, "{p}"); }
        assert!(!far(&d.join("job"), &HashSet::new()));
        let new = format!("/tmp/pincer-no-such-file-{}", std::process::id());
        let h = me.hijack(Path::new(&new)).unwrap();
        assert_eq!(h.about, Path::new(&new), "{}", h.why);
        fs::remove_dir_all(&d).unwrap();
    }
}

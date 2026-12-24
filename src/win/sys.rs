//! Everything the audit asks of the machine: built-in tools, files and
//! environment variables. It sits behind a trait so that the tests can play
//! a whole Windows machine on any platform.
#[cfg(windows)]
use super::acl::{CREATE_SUB_KEY, SET_VALUE, WRITE_DAC, WRITE_OWNER};
use crate::stop;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

pub(super) trait Sys: Sync {
    /// Output of a built-in tool, or None if it is missing, hung or was stopped.
    /// A tool that ran and complained returns what it printed, often nothing.
    fn run(&self, tool: &'static str, args: &[&str]) -> Option<String>;
    fn var(&self, name: &str) -> Option<String>;
    /// At most the first `cap` bytes of a file that can be read.
    fn read(&self, path: &str, cap: usize) -> Option<Vec<u8>>;
    /// Names in a directory, and whether each one is a directory itself.
    fn list(&self, dir: &str) -> Option<Vec<(String, bool)>>;
    /// None when it cannot be told, for example because access is denied.
    fn exists(&self, path: &str) -> Option<bool>;
    /// What this token may change in a key below HKEY_LOCAL_MACHINE. Only asked when PowerShell is not available.
    fn key_rights(&self, key: &str) -> u32;
    /// Tools that did not work, with the reason.
    fn failures(&self) -> Vec<String>;
}

/// No tool prints more than a few megabytes, even with a thousand services or tasks.
const MAX_OUTPUT: u64 = 32 << 20;
/// Child processes at the same time.
const PARALLEL: usize = 12;
const TICK: Duration = Duration::from_millis(20);

/// This machine.
pub(super) struct Local {
    /// Longest time for one tool, and the end of the time for all of them.
    limit: Duration,
    end: Instant,
    slots: Mutex<usize>,
    freed: Condvar,
    failed: Mutex<BTreeMap<&'static str, &'static str>>,
    /// Whether a tool has printed anything yet. Where a policy blocks one, it starts, complains and exits.
    spoke: Mutex<BTreeMap<&'static str, bool>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(PoisonError::into_inner) }

impl Local {
    pub(super) fn new() -> Self { Self::with(Duration::from_secs(30), Duration::from_secs(150)) }

    fn with(limit: Duration, total: Duration) -> Self {
        Self { limit, end: Instant::now() + total, slots: PARALLEL.into(), freed: Condvar::new(), failed: Mutex::default(), spoke: Mutex::default() }
    }

    /// Wait for a free slot. False when there is no time left to use it.
    fn enter(&self, tool: &'static str) -> bool {
        let mut free = lock(&self.slots);
        loop {
            if stop::requested() { return false; }
            if Instant::now() >= self.end { self.fail(tool, "no time left"); return false; }
            if *free > 0 { *free -= 1; return true; }
            free = self.freed.wait_timeout(free, TICK).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    fn leave(&self) {
        *lock(&self.slots) += 1;
        self.freed.notify_one();
    }

    fn fail(&self, tool: &'static str, why: &'static str) { lock(&self.failed).entry(tool).or_insert(why); }

    fn capture(&self, tool: &'static str, args: &[&str]) -> Option<Vec<u8>> {
        let Ok(mut child) = Command::new(program(tool)).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else {
            self.fail(tool, "not available");
            return None;
        };
        let end = self.end.min(Instant::now() + self.limit);
        let (tx, rx) = mpsc::channel();
        // The pipe is read in its own thread, because a tool can hang with the pipe open.
        if let Some(out) = child.stdout.take() {
            std::thread::spawn(move || {
                let mut b = Vec::new();
                let _ = out.take(MAX_OUTPUT).read_to_end(&mut b);
                let _ = tx.send(b);
            });
        }
        let out = loop {
            match rx.recv_timeout(TICK) {
                Ok(b) => break Some(b),
                Err(mpsc::RecvTimeoutError::Disconnected) => break None,
                Err(mpsc::RecvTimeoutError::Timeout) if stop::requested() => break None,
                Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() >= end => { self.fail(tool, "took too long"); break None; }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        };
        // Ctrl-C also reaches the tool itself. Half its output must not pass for all of it.
        if out.is_some() && finished(&mut child) { return out; }
        let _ = child.kill();
        let _ = child.wait();
        if !stop::requested() { self.fail(tool, "crashed or was killed"); }
        None
    }
}

/// Give a tool that closed its output a moment to exit. False if it was killed or crashed.
fn finished(child: &mut Child) -> bool {
    for _ in 0..100 {
        match child.try_wait() {
            // Windows reports Ctrl-C and crashes as NTSTATUS codes, which are negative here.
            Ok(Some(s)) => return s.code().is_some_and(|c| c >= 0),
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => return false,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    true
}

/// Tools are started from the system directory. A search would first look next to
/// pincer itself, where anybody may have left a program called reg.exe.
fn program(tool: &str) -> PathBuf {
    if !cfg!(windows) { return tool.into(); }
    let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
    // Only 32-bit programs on 64-bit Windows see Sysnative. System32 would give them
    // the 32-bit tools, which show another registry.
    let native = root.join("Sysnative");
    let dir = if native.is_dir() { native } else { root.join("System32") };
    let dir = match tool { "powershell" => dir.join(r"WindowsPowerShell\v1.0"), "wmic" => dir.join("wbem"), _ => dir };
    dir.join(format!("{tool}.exe"))
}

/// Paths come from the registry too, and opening one on another machine would send it our credentials.
fn local(path: &str) -> bool { !path.replace('/', r"\").starts_with(r"\\") || path.starts_with(r"\\?\GLOBALROOT\") }

/// Windows shows 32-bit programs another directory in place of System32. The tools do not have that problem.
fn native(path: &str) -> String {
    if !cfg!(all(windows, target_pointer_width = "32")) { return path.into(); }
    let root = std::env::var("SystemRoot").unwrap_or_default();
    if !PathBuf::from(&root).join("Sysnative").is_dir() { return path.into(); }
    not_redirected(path, &root)
}

fn not_redirected(path: &str, root: &str) -> String {
    let dir = format!(r"{root}\System32");
    match (path.get(..dir.len()), path.get(dir.len()..)) {
        (Some(a), Some(b)) if a.eq_ignore_ascii_case(&dir) && (b.is_empty() || b.starts_with('\\')) => format!(r"{root}\Sysnative{b}"),
        _ => path.into(),
    }
}

impl Sys for Local {
    fn run(&self, tool: &'static str, args: &[&str]) -> Option<String> {
        if !self.enter(tool) { return None; }
        let out = self.capture(tool, args);
        self.leave();
        if let Some(b) = &out { *lock(&self.spoke).entry(tool).or_default() |= !b.trim_ascii().is_empty(); }
        out.map(|b| text(&b))
    }
    fn var(&self, name: &str) -> Option<String> { std::env::var(name).ok() }
    fn read(&self, path: &str, cap: usize) -> Option<Vec<u8>> {
        if !local(path) { return None; }
        let path = &native(path);
        // Opening a pipe or a device could block.
        if !path.starts_with(r"\\?\") && !std::fs::metadata(path).is_ok_and(|m| m.is_file()) { return None; }
        let mut b = Vec::new();
        std::fs::File::open(path).ok()?.take(cap as u64).read_to_end(&mut b).ok()?;
        Some(b)
    }
    fn list(&self, dir: &str) -> Option<Vec<(String, bool)>> {
        if !local(dir) { return None; }
        // Links are not followed: the old "Documents and Settings" junctions lead in circles.
        Some(std::fs::read_dir(native(dir)).ok()?.flatten().take(5000)
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.file_type().is_ok_and(|t| t.is_dir()))).collect())
    }
    fn exists(&self, path: &str) -> Option<bool> {
        if !local(path) { return None; }
        match std::fs::symlink_metadata(native(path)) {
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        }
    }
    fn key_rights(&self, key: &str) -> u32 { key_rights(key) }
    fn failures(&self) -> Vec<String> {
        let mut all = lock(&self.failed).clone();
        for (t, _) in lock(&self.spoke).iter().filter(|s| !s.1) { all.entry(t).or_insert("gives no answer"); }
        all.iter().map(|(t, why)| format!("{t}: {why}")).collect()
    }
}

/// Run `f` on every item, a few at a time. Items left over after a stop are missing from the result.
pub(super) fn par<'a, T: Sync, R: Send>(items: &'a [T], f: impl Fn(&'a T) -> R + Sync) -> Vec<(&'a T, R)> {
    let next = AtomicUsize::new(0);
    let work = || {
        let mut out = Vec::new();
        while !stop::requested() {
            let i = next.fetch_add(1, Relaxed);
            let Some(x) = items.get(i) else { break };
            out.push((i, x, f(x)));
        }
        out
    };
    let mut all: Vec<_> = std::thread::scope(|s| {
        let jobs: Vec<_> = (0..items.len().min(PARALLEL)).map(|_| s.spawn(work)).collect();
        jobs.into_iter().flat_map(|j| j.join().unwrap_or_else(|e| std::panic::resume_unwind(e))).collect()
    });
    all.sort_by_key(|r| r.0);
    all.into_iter().map(|(_, x, r)| (x, r)).collect()
}

/// Text of a tool or a file: UTF-16 and UTF-8 with or without a mark, else the code page of the console.
pub(super) fn text(b: &[u8]) -> String {
    let utf16 = |b: &[u8], word: fn([u8; 2]) -> u16| String::from_utf16_lossy(&b.as_chunks().0.iter().map(|c| word(*c)).collect::<Vec<_>>());
    if let Some(r) = b.strip_prefix(&[0xff, 0xfe]) { return utf16(r, u16::from_le_bytes); }
    if let Some(r) = b.strip_prefix(&[0xfe, 0xff]) { return utf16(r, u16::from_be_bytes); }
    let b = b.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(b);
    // In UTF-16 every other byte of plain text is zero; no other text has zeros.
    let head = b.get(..b.len().min(512)).unwrap_or(b).as_chunks::<2>().0;
    if !head.is_empty() && head.iter().filter(|c| c[1] == 0).count() * 2 > head.len() { return utf16(b, u16::from_le_bytes); }
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        // Cut in the middle of the last letter.
        Err(e) if e.error_len().is_none() => String::from_utf8_lossy(b.get(..e.valid_up_to()).unwrap_or(b)).into_owned(),
        Err(_) => oem(b),
    }
}

/// Console tools write to a pipe in the code page of the console.
#[cfg(windows)]
fn oem(b: &[u8]) -> String {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleOutputCP() -> u32;
        fn GetOEMCP() -> u32;
        fn MultiByteToWideChar(page: u32, flags: u32, bytes: *const u8, len: i32, wide: *mut u16, room: i32) -> i32;
    }
    let Ok(len) = i32::try_from(b.len()) else { return String::from_utf8_lossy(b).into_owned() };
    // One byte never becomes more than one unit.
    let mut wide = vec![0u16; b.len()];
    // Safety: both buffers have `len` elements.
    let n = unsafe {
        // This text is not UTF-8, so a tool that ignores such a console wrote it.
        let page = match GetConsoleOutputCP() { 0 | 65001 => GetOEMCP(), p => p };
        MultiByteToWideChar(page, 0, b.as_ptr(), len, wide.as_mut_ptr(), len)
    };
    wide.truncate(usize::try_from(n).unwrap_or(0));
    String::from_utf16_lossy(&wide)
}

/// Code page 850, the usual one in Western Europe, stands in for the console elsewhere.
#[cfg(not(windows))]
fn oem(b: &[u8]) -> String {
    const HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{ad}±‗¾¶§÷¸°¨·¹³²■\u{a0}";
    let high: Vec<char> = HIGH.chars().collect();
    b.iter().map(|c| if c.is_ascii() { char::from(*c) } else { high.get(usize::from(*c & 0x7f)).copied().unwrap_or('\u{fffd}') }).collect()
}

/// Opening a key changes nothing, and Windows itself answers whether it may be written.
#[cfg(windows)]
fn key_rights(key: &str) -> u32 {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(root: isize, key: *const u16, options: u32, access: u32, out: *mut isize) -> i32;
        fn RegCloseKey(key: isize) -> i32;
    }
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    // Without this a 32-bit program gets another part of the registry.
    const KEY_WOW64_64KEY: u32 = 0x100;
    let name: Vec<u16> = key.encode_utf16().chain([0]).collect();
    // One by one, because each of them alone is worth something.
    [SET_VALUE, CREATE_SUB_KEY, WRITE_DAC, WRITE_OWNER].into_iter().filter(|access| {
        let mut h = 0;
        // Safety: `name` ends with a zero, and `h` is closed only if it was opened.
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, access | KEY_WOW64_64KEY, &mut h) == 0 && RegCloseKey(h) == 0 }
    }).fold(0, |all, right| all | right)
}
#[cfg(not(windows))]
fn key_rights(_key: &str) -> u32 { 0 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encodings() {
        let s = "Ziel: Müller\r\n";
        let le: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = s.encode_utf16().flat_map(u16::to_be_bytes).collect();
        for b in [s.as_bytes().to_vec(), le.clone(), [vec![0xff, 0xfe], le].concat(), [vec![0xfe, 0xff], be].concat(), [vec![0xef, 0xbb, 0xbf], s.into()].concat(), b"Ziel: M\x81ller\r\n".to_vec()] {
            assert_eq!(text(&b), s, "{b:x?}");
        }
        assert_eq!(text(b"NT-AUTORIT\x8eT\\SYSTEM PC\\Jos\x82"), r"NT-AUTORITÄT\SYSTEM PC\José");
        // A file cut off in the middle of a letter is still UTF-8.
        assert_eq!(text(&"Schlüssel ü".as_bytes()[.."Schlüssel ü".len() - 1]), "Schlüssel ");
        assert_eq!((text(b"").as_str(), text(b"a").as_str(), text(&[0xff, 0xfe, 0x41]).as_str()), ("", "a", ""));
        #[cfg(not(windows))]
        assert_eq!(oem(&(0x80..=0xffu8).collect::<Vec<_>>()).chars().filter(|c| *c != '\u{fffd}').count(), 128);
    }
    #[test]
    fn work_is_shared_and_stays_in_order() {
        let n: Vec<u32> = (0..100).collect();
        assert!(par(&n, |x| x * 2).iter().enumerate().all(|(i, (x, r))| **x == i as u32 && *r == i as u32 * 2));
        assert!(par(&[] as &[u8], |_| ()).is_empty());
    }
    #[cfg(unix)]
    #[test]
    fn hung_missing_and_killed_tools() {
        let sys = Local::with(Duration::from_millis(300), Duration::from_secs(60));
        assert_eq!(sys.run("echo", &["a", "b c"]).as_deref(), Some("a b c\n"));
        // Failing is an answer, being killed is not.
        assert_eq!(sys.run("sh", &["-c", "echo x; exit 1"]).as_deref(), Some("x\n"));
        assert_eq!(sys.run("sh", &["-c", "echo x; kill -9 $$"]), None);
        let t = Instant::now();
        assert_eq!(sys.run("sleep", &["20"]), None);
        // A grandchild that keeps the pipe open must not block either.
        assert_eq!(sys.run("sh", &["-c", "sleep 20 & exit 0"]), None);
        assert_eq!(sys.run("pincer-no-such-tool", &[]), None);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        assert_eq!(sys.failures(), ["pincer-no-such-tool: not available", "sh: crashed or was killed", "sleep: took too long"]);
        assert_eq!(*lock(&sys.slots), PARALLEL);
        let late = Local::with(Duration::from_secs(1), Duration::ZERO);
        assert_eq!((late.run("echo", &[]), late.failures()), (None, vec!["echo: no time left".to_string()]));
    }
    #[cfg(unix)]
    #[test]
    fn silent_tools_are_told() {
        let sys = Local::with(Duration::from_secs(5), Duration::from_secs(60));
        // A policy lets the tool start and answer only on the error output.
        for t in ["false", "true"] { assert_eq!(sys.run(t, &[]).as_deref(), Some("")); }
        // One empty answer among others is normal.
        for a in ["", "x"] { sys.run("echo", &["-n", a]); }
        assert_eq!(sys.failures(), ["false: gives no answer", "true: gives no answer"]);
    }
    #[test]
    fn other_machines_are_left_alone() {
        for p in [r"\\srv\share\unattend.xml", "//srv/share/x", r"\\?\UNC\srv\share\x", r"\\.\pipe\x"] { assert!(!local(p), "{p}"); }
        for p in [r"C:\x", r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\x"] { assert!(local(p), "{p}"); }
    }
    #[test]
    fn files() {
        let sys = Local::new();
        assert_eq!(sys.read("Cargo.toml", 9).as_deref(), Some(b"[package]".as_slice()));
        assert!(sys.read("src", 9).is_none() && sys.read("no/such", 9).is_none());
        assert_eq!((sys.exists("src"), sys.exists("no/such")), (Some(true), Some(false)));
        assert!(sys.list("src").unwrap().contains(&("win".into(), true)));
        for (p, want) in [(r"c:\windows\system32\Tasks\x", r"C:\Windows\Sysnative\Tasks\x"), (r"C:\Windows\System32", r"C:\Windows\Sysnative"), (r"C:\Windows\System32x\y", r"C:\Windows\System32x\y"), (r"C:\Wü", r"C:\Wü")] {
            assert_eq!(not_redirected(p, r"C:\Windows"), want);
        }
    }
}

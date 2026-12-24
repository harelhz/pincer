//! Programs that run with more rights than their caller: SUID, SGID and file capabilities.
use super::access::{Held, read_bytes};
use super::gtfo::{self, Power};
use super::{Ctx, Lead, Section, When, elf, quoted, writable};
use crate::report::Severity::{self, *};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Groups whose rights lead to root, or close to it.
const STRONG_GROUPS: &[&str] = &["root", "shadow", "disk", "docker", "lxd", "sudo", "wheel", "kmem", "adm", "staff"];
/// Tools of the distribution that need such capabilities.
const NORMAL_CAPS: &[&str] = &["newuidmap", "newgidmap", "snap-confine", "suexec", "systemd-detect-virt", "gst-ptp-helper", "dumpcap", "mtr-packet", "ping", "qemu-bridge-helper", "btop"];

const UNSUID: &str = "Remove the SUID bit (chmod u-s) unless the program was written to be run by everybody with these rights.";

pub fn inspect(cx: &Ctx, p: &Path, m: &Metadata, nosuid: bool, out: &Section) {
    if m.mode() & 0o111 == 0 { return; }
    if m.mode() & 0o6000 != 0 && !nosuid { bits(cx, p, m, out); }
    if let Some(caps) = elf::file_caps(p).filter(|_| !nosuid) { capabilities(cx, p, &caps, out); }
}

fn bits(cx: &Ctx, p: &Path, m: &Metadata, out: &Section) {
    let me = &cx.me;
    let path = p.to_string_lossy();
    let name = path.rsplit('/').next().unwrap_or("");
    let suid = m.mode() & 0o4000 != 0 && (m.uid() != me.uid || me.uid == 0);
    // Rights that we have already are no gain.
    if !suid && (m.mode() & 0o2000 == 0 || (me.uid != 0 && me.gids.contains(&m.gid()))) { return; }
    let who = if suid { me.owner(m.uid()) } else { me.group(m.gid()) };
    let kind = if suid { "SUID" } else { "SGID" };
    let title = if suid { format!("SUID {who}") } else { format!("SGID group {who}") };
    // Only root is the whole way, another user is the next step.
    let worth = |sev: Severity| if suid && m.uid() == 0 { sev } else if suid || STRONG_GROUPS.contains(&who.as_str()) { sev.min(High) } else { sev.min(Medium) };
    let push = |sev: Severity, title: &str, detail: String, when: When, fix: &str| out.push(Lead::new(sev, "suid", title, detail, &path).fix(fix).when(when));

    if name == "pkexec" && suid && m.uid() == 0 && (2..1_641_945_600).contains(&m.mtime()) {
        return push(High, &title, "pkexec is older than January 2022, so it probably lacks the fix for PwnKit (CVE-2021-4034), which gives root at once to every user.".into(), When::Now, "Update the package polkit, or remove the SUID bit: chmod u-s /usr/bin/pkexec.");
    }
    if name == "screen-4.5.0" && suid && m.uid() == 0 {
        return push(High, &title, "GNU screen 4.5.0 writes its log file as root (CVE-2017-5618), which leads to a root shell through /etc/ld.so.preload.".into(), When::Now, "Update screen, or remove its SUID bit.");
    }
    if gtfo::normal(&path, suid && m.uid() == 0) { return push(Info, &title, "standard program".into(), When::Maybe, ""); }
    if !me.can_run(p) { return push(Info, &title, format!("You are not allowed to run it (mode {:o}, group {}).", m.mode() & 0o7777, me.group(m.gid())), When::Maybe, ""); }
    if let Some(power) = gtfo::power(&path) {
        let sev = if power <= Power::Write { Critical } else { High };
        return match gtfo::technique(&path, "suid") {
            Some(t) => push(worth(sev), &title, format!("{name} {} with the rights of {who}. {t}.", power.gives()), When::Now, UNSUID),
            None => push(worth(High), &title, format!("{name} {}, but what it starts may drop the rights of {who} again: GTFOBins calls that limited suid. Older Debian and Ubuntu systems keep them.", power.gives()), When::Now, UNSUID),
        };
    }

    // An unknown program: look at what it would load and start.
    let b = read_bytes(p, 32 << 20).unwrap_or_default();
    if b.starts_with(b"#!") { return push(Info, &title, "A script: Linux ignores the SUID bit on scripts.".into(), When::Maybe, ""); }
    // bash and dash give up the rights of the owner, unless the program became that user for real.
    let shell_only = !elf::strings(&b).any(|s| ["setuid", "setreuid", "setresuid", "setgid", "setregid", "setresgid", "execlp", "execvp", "execvpe", "posix_spawnp"].contains(&s));
    let clues = clues(cx, &b);
    let mut detail = if suid { format!("Not part of a standard installation, so inspect it: whatever it does for you, it does as {who}. Look at its options, and at strings, ltrace and strace.") } else { format!("Not part of a standard installation. It runs with the rights of group {who}.") };
    if !clues.commands.is_empty() { detail = format!("It seems to start programs without a full path: {}. Put a program of that name in a directory of yours, set PATH to it, and it runs with the rights of {who}.{}", clues.commands.join(", "), if shell_only { " The program never calls setuid, so on most systems the shell in between gives up these rights first." } else { "" }); }
    let sev = if suid || !clues.commands.is_empty() { worth(High) } else { Low };
    push(sev, &title, detail, if clues.commands.is_empty() || shell_only { When::Maybe } else { When::Now }, "Remove the SUID or SGID bit, or give the task to a service with a narrow interface. A program with such a bit must call others by their full path and set PATH itself.");
    if me.uid == 0 { return; }
    for d in elf::runpath(&b).unwrap_or_default().iter().filter(|d| d.starts_with('/')) {
        // A sticky directory such as /tmp will do: a library only has to be added.
        let why = me.hijack(Path::new(d)).map(|h| h.why).or_else(|| me.fills(Path::new(d)).then(|| format!("everybody can add files to {d}")));
        if let Some(why) = why {
            push(worth(Critical), &format!("{kind} program loads libraries from a directory you can write to"), format!("Its RUNPATH has {d}: {why}. Put a library there with the name of one it needs (see ldd), and your code runs with the rights of {who}."), When::Now, &format!("Build it without RUNPATH, or make {d} writable by root only."));
            break;
        }
    }
    for (file, h) in clues.files {
        let library = file.contains(".so");
        push(worth(if library { Critical } else { High }), &format!("{kind} program uses a path you control"), format!("Its text names {file}: {}. {}", h.why, if library { format!("Put a library there and your code runs with the rights of {who}.") } else { "Find out what it does with that file: a program there would run, a link would redirect what it reads or writes.".into() }), When::Now, "Use only paths that nobody but root can change.");
    }
}

#[derive(Default)]
struct Clues { commands: Vec<String>, files: Vec<(String, Held)> }

/// Commands and paths in the text of a program that we could redirect.
fn clues(cx: &Ctx, b: &[u8]) -> Clues {
    let mut c = Clues::default();
    // Go and other huge static programs contain the text of half a system.
    if b.len() > 8 << 20 { return c; }
    // A writable /etc is a finding of its own, so what lies in there is not worth another.
    let starts = elf::strings(b).any(|s| matches!(s, "system" | "popen" | "execlp" | "execvp" | "execvpe" | "posix_spawnp"));
    // A single word: `system("ps")`. Some are more often the name of an option or a field.
    const VAGUE: &[&str] = &["file", "test", "time", "host", "size", "link", "sort", "split", "join", "user", "users", "groups", "more", "less", "view", "edit", "print", "write", "yes", "true", "false", "sync", "kill", "make", "get", "script", "service", "help", "look", "paste", "cut", "od", "as", "ar",
        "ld", "nm", "dir", "id3v2", "read", "open", "login", "at", "command", "exec", "mode", "name", "type", "key", "domain", "expand", "patch", "import", "display", "last", "local", "stat", "clear", "reset", "logger", "col", "column", "root", "sh", "bash", "info", "version", "mail", "log",
        "source", "mount", "env", "man", "watch", "top", "w", "tr", "wc", "strings", "factor", "seq", "tee", "sum", "unlink", "install", "shutdown", "halt", "reboot", "poweroff", "init", "udp", "tcp"];
    let exists = |cmd: &str| ["/usr/bin", "/usr/sbin", "/bin", "/sbin"].iter().any(|d| Path::new(d).join(cmd).is_file());
    let plain = |cmd: &str| (2..20).contains(&cmd.len()) && cmd.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if starts { c.commands = elf::constants(b).into_iter().map(str::trim).filter(|w| plain(w) && !VAGUE.contains(w) && exists(w)).take(3).map(String::from).collect(); }
    for s in elf::strings(b).take(20_000) {
        for w in s.split([' ', '\'', '"', '=', ';', ':', '>', '<', '(', ')']).filter(|w| w.starts_with('/') && w.len() > 4 && !w.contains(['%', '*']) && !w.ends_with('/')) {
            if c.files.len() < 3 && !w.starts_with("/proc/") && !w.starts_with("/dev/") && c.files.iter().all(|f| f.0 != w) && let Some(h) = cx.me.hijack(Path::new(w)).filter(|h| !writable::decisive(&h.about.to_string_lossy())) { c.files.push((w.into(), h)); }
        }
        // `service apache2 start`, but not a sentence that happens to start with the name of a program.
        let Some((cmd, args)) = s.split_once(' ') else { continue };
        let sentence = args.contains(['%', ',', '!', '?']) || args.ends_with(['.', ':']) || ["is", "are", "not", "the", "to", "a", "of", "failed", "error", "for"].iter().any(|w| args.split(' ').any(|a| a == *w));
        if starts && plain(cmd) && !sentence && c.commands.len() < 3 && exists(cmd) && !c.commands.iter().any(|x| x == s) { c.commands.push(s.into()); }
    }
    c
}

fn capabilities(cx: &Ctx, p: &Path, caps: &[&'static str], out: &Section) {
    let path = p.to_string_lossy();
    let name = path.rsplit('/').next().unwrap_or("");
    let has = |list: &[&str]| caps.iter().any(|c| list.contains(c));
    let power = gtfo::power(&path);
    let changes = power.is_some_and(|w| w <= Power::Write);
    let strong = has(elf::STRONG);
    let list = elf::cap_list(caps);
    let standard = NORMAL_CAPS.contains(&name) && ["/usr/bin/", "/usr/sbin/", "/usr/lib", "/bin/", "/sbin/", "/lib"].iter().any(|d| path.starts_with(d));
    let (sev, why) = if !strong || standard || !cx.me.can_run(p) { (Info, String::new()) }
        else if has(&["setuid"]) && let Some(t) = gtfo::technique(&path, "capabilities") { (Critical, format!("cap_setuid lets {name} become root and start a shell. {t}.")) }
        else if changes && has(&["dac_override", "chown", "fowner", "setfcap", "sys_module"]) { (Critical, format!("With these rights {name} can change any file on the system, such as /etc/passwd or /etc/shadow.")) }
        else if power.is_some() && has(&["dac_read_search", "dac_override"]) { (High, format!("With these rights {name} can read any file, such as /etc/shadow or the SSH keys of root.")) }
        else if power == Some(Power::Shell) { (High, format!("{name} runs commands of your choice, and these capabilities lead to root.")) }
        else if caps.len() >= 36 { (High, format!("{name} has everything that root has. Inspect it: whatever it does for you, it does with these rights.")) }
        else { (Medium, format!("These capabilities can lead to root if {name} lets you choose what it does with them. Inspect it.")) };
    let lead = Lead::new(sev, "capabilities", "File capabilities", if why.is_empty() { list } else { format!("{list}. {why}") }, &path).when(if sev >= High { When::Now } else { When::Maybe });
    out.push(if sev >= Medium { lead.fix(format!("Remove them: setcap -r {}. A service can get them from systemd with AmbientCapabilities= instead.", quoted(&path))) } else { lead });
}

#[cfg(test)]
mod tests {
    use super::super::access::Me;
    use super::*;

    #[test]
    fn commands_without_a_path() {
        let cx = Ctx { me: Me::fake("al", &["al"]), show: false, fast: false };
        let commands = |rodata: &[u8], dynstr: &[u8]| clues(&cx, &elf::tests::small(true, rodata, dynstr)).commands;
        assert_eq!(commands(b"ls\0", b"system\0"), ["ls"]);
        assert_eq!(commands(b"ls -la /root\0Error: x\0", b"popen\0"), ["ls -la /root"]);
        // Names of options and fields, full paths, and programs that start nothing.
        assert!(commands(b"file\0user\0/usr/bin/ls\0no-such-command\0ls the files\0", b"system\0").is_empty());
        assert!(commands(b"ls\0", b"printf\0").is_empty() && commands(b"", b"system\0ls\0").is_empty());
    }
}

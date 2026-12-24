//! Running processes, a short watch for new ones, sockets of sessions and local ports.
use super::access::{read, read_bytes};
use super::shell::Shell;
use super::ways::{Subject, ways};
use super::{Ctx, Lead, Section, When, secrets};
use crate::report::Severity::*;
use crate::stop;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Command lines already looked at, per user: a server with a hundred equal workers is one entry.
type Seen = HashSet<(u32, Vec<String>)>;

fn argv(pid: u32) -> Option<(u32, Vec<String>)> {
    let p = format!("/proc/{pid}");
    let uid = std::fs::metadata(&p).ok()?.uid();
    let b = read_bytes(format!("{p}/cmdline"), 128 * 1024)?;
    let v: Vec<_> = b.split(|c| *c == 0).map(|w| String::from_utf8_lossy(w).into_owned()).collect();
    // The last word ends with a zero byte too. A process that renamed itself has blanks instead.
    let v = v.strip_suffix(&[String::new()]).unwrap_or(&v).to_vec();
    (!v.is_empty() && v.iter().any(|w| !w.is_empty())).then_some((uid, v))
}

fn pids() -> Vec<u32> { std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect() }

/// The checks for one process of another user.
fn inspect(cx: &Ctx, pid: u32, uid: u32, argv: &[String], how: (&str, When), out: &Section) {
    let me = &cx.me;
    let (who, at) = (me.owner(uid), format!("pid {pid}"));
    let line = argv.join(" ");
    let text = secrets::hide(&line, cx.show);
    if me.uid != 0 && uid != me.uid && !elsewhere(pid) {
        let home = me.home(&who);
        // The directory of another user's process is not visible to us.
        let mut sh = Shell::new(PATH, None, &home);
        sh.command(argv, 0);
        let mut r = sh.done();
        // The name of the program itself was looked up long ago.
        r.names.retain(|n| argv.first().is_none_or(|a| Path::new(a) != n.file));
        Subject { category: "process", what: "Process", who: &who, context: &text, at: &at, how: how.0, when: how.1 }.report(&ways(cx, &r, &home), out);
    }
    if let Some((k, v)) = secrets::in_command(&line) {
        out.push(Lead::new(High, "process", format!("Secret on the command line of a process of {who}"), format!("{k} = {}. Try it for the service it belongs to, and with su for other accounts. Command: {text}", secrets::masked(&v, cx.show)), at)
            .fix("Pass secrets in a file that only the service can read, or in its environment, never as an argument."));
    }
}

/// Does it run in a container on this machine? Then its paths are not the ones that we see.
fn elsewhere(pid: u32) -> bool { boxed(&read(format!("/proc/{pid}/cgroup"))) && !boxed(&read("/proc/self/cgroup")) }
fn boxed(cgroup: &str) -> bool {
    // docker.service is the daemon and runs outside.
    cgroup.split(['/', '\n']).any(|part| matches!(part, "docker" | "lxc" | "machine.slice") || part.starts_with("kubepods") || part.starts_with("lxc.payload")
        || (["docker-", "libpod-", "cri-containerd-", "crio-"].iter().any(|p| part.starts_with(p)) && part.ends_with(".scope")))
}

pub fn check(cx: &Ctx, out: &Section) {
    let me = &cx.me;
    let mut seen = Seen::new();
    let mut env_seen = HashSet::new();
    let list = pids();
    for pid in list.iter().copied().take(50_000) {
        if stop::requested() { return; }
        let Some((uid, v)) = argv(pid) else { continue };
        if uid == me.uid { environment(cx, pid, &v, &mut env_seen, out); }
        if uid == me.uid || seen.len() > 20_000 || !seen.insert((uid, v.clone())) { continue; }
        inspect(cx, pid, uid, &v, ("when it starts next", When::Later), out);
    }
    if me.uid != 0 && !list.is_empty() && !Path::new("/proc/1").exists() { out.push(Lead::new(Info, "process", "Processes of other users are hidden", "/proc is mounted with hidepid, so root processes and jobs cannot be seen.", "/proc")); }
}

/// Our own processes may have secrets of a service in their environment.
fn environment(cx: &Ctx, pid: u32, argv: &[String], seen: &mut HashSet<String>, out: &Section) {
    let Some(b) = read_bytes(format!("/proc/{pid}/environ"), 128 * 1024) else { return };
    let mut hits = Vec::new();
    for v in b.split(|c| *c == 0).map(String::from_utf8_lossy) {
        let Some((k, s)) = secrets::in_config(&v) else { continue };
        if seen.insert(format!("{k}={s}")) { hits.push(format!("{k} = {}", secrets::masked(&s, cx.show))); }
    }
    if hits.is_empty() { return; }
    // On a normal account these are the user's own tokens, for a service account they are loot.
    let own = cx.me.home(&cx.me.name).starts_with("/home") && cx.me.uid != 0;
    let name = argv.first().map_or("", |a| a.rsplit('/').next().unwrap_or(a));
    out.push(Lead::new(if own { Low } else { Medium }, "process", "Secret in the environment of a process", format!("{name}: {}. Try it for the service it belongs to, and with su for other accounts.", hits.iter().take(4).cloned().collect::<Vec<_>>().join("; ")), format!("pid {pid}"))
        .fix("Give each service its own secret, and keep it in a file that only that service can read."));
}

/// The number of the newest process. Reading it is far cheaper than listing /proc.
fn newest() -> Option<u32> { read("/proc/loadavg").split_whitespace().last()?.parse().ok() }

/// Look for new processes for a while. A script of a cron job lives for a few
/// milliseconds only, so this polls about once per millisecond.
pub fn watch(cx: &Ctx, out: &Section, length: Duration) {
    /// A new process first shows the command of its parent, until it starts its own program.
    const YOUNG: Duration = Duration::from_millis(40);
    let end = Instant::now() + length;
    let mut known: HashSet<u32> = pids().into_iter().collect();
    let mut seen: Seen = known.iter().filter_map(|p| argv(*p)).collect();
    let mut young: HashMap<u32, Instant> = HashMap::new();
    let mut last = newest();
    let mut events: BTreeMap<String, (u32, usize)> = BTreeMap::new();
    let mut full_scan = Instant::now();
    while Instant::now() < end && !stop::requested() {
        out.beat();
        let now = newest();
        if now != last || full_scan.elapsed() > Duration::from_millis(500) {
            let fresh: Vec<u32> = match (last, now) {
                (Some(a), Some(b)) if a < b && b - a < 5000 => (a + 1..=b).collect(),
                // The numbers started over, or there is no such file: look at all.
                _ => { full_scan = Instant::now(); let all = pids(); if known.len() > 100_000 { known = all.iter().copied().collect(); } all }
            };
            last = now;
            for p in fresh { if known.insert(p) { young.insert(p, Instant::now()); } }
        }
        young.retain(|&pid, since| {
            let Some((uid, v)) = argv(pid) else { return since.elapsed() < YOUNG };
            // Our own sudo and its children are not news.
            if uid != cx.me.uid && !ours(pid) && seen.len() < 20_000 && seen.insert((uid, v.clone())) {
                let line = secrets::hide(&v.join(" "), cx.show);
                if events.len() < 300 { events.entry(format!("{}: {line}", cx.me.owner(uid))).or_insert((pid, 0)).1 += 1; }
                inspect(cx, pid, uid, &v, ("each time it is started", When::Soon), out);
            }
            since.elapsed() < YOUNG
        });
        // Look closer while something is about to start its real program.
        std::thread::sleep(Duration::from_micros(if young.is_empty() { 700 } else { 100 }));
    }
    for (line, (pid, _)) in events { out.push(Lead::new(Info, "process", "New process", line, format!("pid {pid}"))); }
}

/// Did we start this process, directly or through sudo?
fn ours(mut pid: u32) -> bool {
    for _ in 0..4 {
        let Some(up) = read(format!("/proc/{pid}/status")).lines().find_map(|l| l.strip_prefix("PPid:")?.trim().parse().ok()) else { return false };
        if up == std::process::id() { return true; }
        pid = up;
    }
    false
}

/// Names for ports that are often worth a look.
const PORTS: &[(u16, &str)] = &[(21, "ftp"), (22, "ssh"), (25, "smtp"), (53, "dns"), (80, "http"), (139, "smb"), (389, "ldap"), (443, "https"), (445, "smb"), (631, "cups"), (873, "rsync"), (1433, "mssql"), (2049, "nfs"),
    (2375, "docker"), (3000, "web app"), (3306, "mysql"), (5000, "web app"), (5432, "postgres"), (5601, "kibana"), (5900, "vnc"), (5984, "couchdb"), (6379, "redis"), (8000, "web app"), (8080, "web app"), (8443, "web app"), (9000, "php-fpm or web app"),
    (9200, "elasticsearch"), (11211, "memcached"), (27017, "mongodb")];

pub fn network(cx: &Ctx, out: &Section) {
    let local = listeners(&(read("/proc/net/tcp") + &read("/proc/net/tcp6")));
    if local.is_empty() { return; }
    let list: Vec<_> = local.iter().map(|(p, uid)| {
        let name = PORTS.iter().find(|x| x.0 == *p).map_or(String::new(), |x| format!("{}, ", x.1));
        format!("{p} ({name}{})", cx.me.owner(*uid))
    }).collect();
    out.push(Lead::new(Info, "network", "Services only reachable locally", format!("{}. They are often less protected; reach them through a port forward.", list.join(", ")), "127.0.0.1"));
}

/// Ports that listen on loopback only, with the user, from /proc/net/tcp and tcp6.
fn listeners(text: &str) -> BTreeMap<u16, u32> {
    text.lines().filter_map(|l| {
        let f: Vec<_> = l.split_whitespace().collect();
        let (ip, port) = f.get(1)?.split_once(':')?;
        // 127.x.x.x, ::1, and 127.x.x.x on a dual-stack socket as Java opens them.
        let loopback = (ip.len() == 8 && ip.ends_with("7F")) || ip == "00000000000000000000000001000000" || (ip.starts_with("0000000000000000FFFF0000") && ip.ends_with("7F"));
        (f.get(3) == Some(&"0A") && loopback).then_some(())?;
        Some((u16::from_str_radix(port, 16).ok()?, f.get(7).and_then(|u| u.parse().ok()).unwrap_or(0)))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_ports() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n 0: 0100007F:0CEA 00000000:0000 0A 0:0 0:0 0 999 0 1\n 1: 00000000:0016 00000000:0000 0A 0\n 2: 0100007F:1111 0100007F:2222 01 0\n  sl  local_address  remote\n\
            0: 0000000000000000FFFF00000100007F:94C0 0:0 0A\n 1: 00000000000000000000000001000000:9920 0:0 0A\n 2: 00000000000000000000000000000000:0050 0:0 0A\n x\n";
        assert_eq!(listeners(t).into_iter().collect::<Vec<_>>(), [(3306, 999), (38080, 0), (39200, 0)]);
    }

    #[test]
    fn containers() {
        for c in ["0::/system.slice/docker-0123456789ab.scope\n", "12:cpu:/docker/0123\n0::/\n", "0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-1.scope", "0::/lxc.payload.web/init.scope", "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-1.scope/container"] { assert!(boxed(c), "{c}"); }
        for c in ["0::/system.slice/docker.service\n", "0::/init.scope", "0::/system.slice/containerd.service", "0::/system.slice/docker-compose@app.service", "", "0::/"] { assert!(!boxed(c), "{c}"); }
    }

    #[test]
    fn own_process() {
        let (_, v) = argv(std::process::id()).unwrap();
        assert!(v[0].contains("pincer"), "{v:?}");
        assert!(newest().is_some_and(|n| n > 0));
        assert!(ours(std::process::id()) || argv(std::os::unix::process::parent_id()).is_some());
    }

    #[test]
    fn damaged_tables() { super::super::access::tests::mangle(" 0: 0100007F:0CEA 00000000:0000 0A 0:0 0:0 0 999 0 1\n", |t| { listeners(t); }); }
}

//! End-to-end tests of the SYN scanner. Each test runs itself again inside
//! `unshare -rn`, where it is root of a private network, and builds a second
//! network namespace that plays the target:
//!
//!   scanner 10.77.0.1, fd77::1  --veth--  target 10.77.0.2, fd77::2
//!
//! Where that is not permitted, or a tool is missing, tests are skipped with a message.
#![cfg(target_os = "linux")]
use pincer::{stop, syn};
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, TcpListener};
use std::process::{Child, Command, Stdio, exit};
use std::sync::RwLock;
use std::time::{Duration, Instant};

const TARGET: &str = "10.77.0.2";
const OPEN: [u16; 5] = [22, 80, 443, 8080, 31337];

/// All namespaces share the kernel's table of neighbours, so a test that fills it runs alone.
static TABLE: RwLock<()> = RwLock::new(());

/// Run the test `name` in its own network namespace.
fn isolated(name: &str, test: impl Future<Output = ()>) {
    let _shared = TABLE.read().unwrap_or_else(|e| e.into_inner());
    launch(name, test);
}

fn isolated_and_alone(name: &str, test: impl Future<Output = ()>) {
    let _whole = TABLE.write().unwrap_or_else(|e| e.into_inner());
    launch(name, test);
}

fn launch(name: &str, test: impl Future<Output = ()>) {
    if std::env::var_os("PINCER_NETNS").is_some() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        return rt.block_on(test);
    }
    if !Command::new("unshare").args(["-rn", "true"]).output().is_ok_and(|o| o.status.success()) {
        eprintln!("skipped {name}: 'unshare -rn' is not permitted here");
        return;
    }
    let me = std::env::current_exe().unwrap();
    let run = Command::new("timeout").args(["100", "unshare", "-rn"]).arg(me).args(["--exact", name, "--nocapture"]).env("PINCER_NETNS", "1").status();
    assert!(run.unwrap().success(), "{name} failed inside its namespace");
}

/// Inside the namespace: give up quietly when the system lacks something.
fn skip(why: &str) -> ! {
    eprintln!("skipped: {why}");
    exit(0)
}

fn sh(line: &str) {
    match Command::new("sh").args(["-ec", line]).output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => skip(&format!("{line}: {}", String::from_utf8_lossy(&o.stderr).trim())),
        Err(e) => skip(&format!("sh: {e}")),
    }
}

/// The second namespace. It lives as long as the process that listens in it.
struct Lab(Child);
impl Drop for Lab { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

impl Lab {
    fn new() -> Self {
        let me = std::env::current_exe().unwrap();
        let child = Command::new("unshare").arg("-n").arg(me).args(["--exact", "listen", "--nocapture"])
            .env("PINCER_LISTEN", "1").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
        let mut lab = Lab(child.unwrap_or_else(|e| skip(&format!("unshare: {e}"))));
        let out = BufReader::new(lab.0.stdout.take().unwrap());
        if !out.lines().map_while(Result::ok).any(|l| l.ends_with("listening")) { skip("no second namespace"); }
        sh(&format!("ip link set lo up; ip link add s0 type veth peer name t0; ip link set t0 netns {}; \
            ip addr add 10.77.0.1/24 dev s0; ip addr add fd77::1/64 dev s0 nodad; ip link set s0 up", lab.0.id()));
        lab.target("ip link set lo up; ip addr add 10.77.0.2/24 dev t0; ip addr add fd77::2/64 dev t0 nodad; ip link set t0 up");
        lab
    }
    /// Run a shell command in the target's namespace.
    fn target(&self, line: &str) { sh(&format!("nsenter -t {} -n sh -ec '{line}'", self.0.id())); }
    fn firewall(&self, rules: &[&str]) {
        self.target("nft add table inet f");
        for (chain, hook) in [("in", "input"), ("out", "output")] {
            self.target(&format!("nft add chain inet f {chain} \"{{ type filter hook {hook} priority 0; }}\""));
        }
        for r in rules { self.target(&format!("nft add rule inet f \"{r}\"")); }
    }
}

/// Not a test of its own: the target's side of the lab.
#[test]
fn listen() {
    if std::env::var_os("PINCER_LISTEN").is_none() { return; }
    let held: Vec<_> = OPEN.iter().map(|p| TcpListener::bind(("::", *p)).unwrap()).collect();
    println!("\nlistening");
    let _ = std::io::stdin().read(&mut [0]); // until the test ends
    drop(held);
}

fn ip(s: &str) -> IpAddr { s.parse().unwrap() }

fn opts() -> syn::SynOpts { syn::SynOpts { progress: false, ..Default::default() } }

async fn scan(host: &str, ports: &[u16], o: &syn::SynOpts) -> syn::HostScan {
    assert!(syn::available());
    let mut r = syn::sweep(&[ip(host)], ports, o).await.unwrap();
    assert_eq!(r.len(), 1);
    r.remove(0)
}

/// (closed, filtered) after checking the open ports.
fn counts(r: &syn::HostScan, open: &[u16]) -> (usize, usize) {
    assert_eq!(r.open, open, "{r:?}");
    (r.closed, r.filtered)
}

fn all() -> Vec<u16> { (1..=65535).collect() }

#[test]
fn all_ports_of_a_lan_host() {
    isolated("all_ports_of_a_lan_host", async {
        let _lab = Lab::new();
        let t = Instant::now();
        let r = scan(TARGET, &all(), &opts()).await;
        assert_eq!(counts(&r, &OPEN), (65530, 0));
        assert_eq!(r.os, "probably Linux");
        assert!(t.elapsed() < Duration::from_secs(10), "took {:?}", t.elapsed());
        // Our own machine: replies come over the loopback interface.
        assert_eq!(counts(&scan("127.0.0.1", &all(), &opts()).await, &[]), (65535, 0));
    });
}

#[test]
fn firewall_verdicts_match_nmap() {
    isolated("firewall_verdicts_match_nmap", async {
        let lab = Lab::new();
        lab.firewall(&[
            "in tcp dport 100-299 drop", "in tcp dport 300-309 reject with icmpx type admin-prohibited",
            "in tcp dport 310-319 reject with tcp reset", "in tcp dport 80 drop",
        ]);
        let ports: Vec<u16> = (1..=2000).chain([8080, 31337]).collect();
        let open = [22, 443, 8080, 31337];
        assert_eq!(counts(&scan(TARGET, &ports, &opts()).await, &open), (1787, 211));
        let Ok(o) = Command::new("nmap").args(["-n", "-Pn", "-sS", "-p1-2000,8080,31337", "-oX", "-", TARGET]).output() else { return };
        let xml = String::from_utf8_lossy(&o.stdout);
        for p in open { assert!(xml.contains(&format!("portid=\"{p}\"><state state=\"open\"")), "{p}: {xml}"); }
        assert_eq!(xml.matches("state=\"open\"").count(), open.len(), "{xml}");
        for n in ["state=\"closed\" count=\"1787\"", "state=\"filtered\" count=\"211\""] { assert!(xml.contains(n), "{n}: {xml}"); }
    });
}

#[test]
fn ipv6() {
    isolated("ipv6", async {
        let lab = Lab::new();
        lab.firewall(&["in tcp dport 100-199 drop", "in tcp dport 200-209 reject with icmpv6 type admin-prohibited"]);
        let r = scan("fd77::2", &(1..=1000).collect::<Vec<_>>(), &opts()).await;
        assert_eq!(counts(&r, &[22, 80, 443]), (887, 110));
        assert_eq!(r.os, "probably Linux");
        let up = syn::discover(&[ip("fd77::2"), ip("fd77::3"), ip(TARGET)], Duration::from_millis(300), None).await.unwrap();
        assert_eq!(up, [ip("fd77::2"), ip(TARGET)]);
    });
}

#[test]
fn no_port_is_lost_on_a_bad_line() {
    isolated("no_port_is_lost_on_a_bad_line", async {
        let lab = Lab::new();
        lab.target("tc qdisc add dev t0 root netem limit 100000 delay 40ms 5ms loss 5%");
        let ports: Vec<u16> = (1..=20000).chain([31337]).collect();
        assert_eq!(counts(&scan(TARGET, &ports, &opts()).await, &OPEN), (19996, 0));
        // The same with a firewall that swallows nearly everything.
        lab.firewall(&["in tcp dport != { 22, 31337 } drop"]);
        assert_eq!(counts(&scan(TARGET, &ports, &opts()).await, &[22, 31337]), (0, 19999));
    });
}

#[test]
fn slows_down_for_limited_resets_and_narrow_links() {
    isolated("slows_down_for_limited_resets_and_narrow_links", async {
        let lab = Lab::new();
        lab.firewall(&["out tcp flags & rst == rst limit rate over 500/second burst 5 packets drop"]);
        let ports: Vec<u16> = (1..=2000).chain([8080, 31337]).collect();
        assert_eq!(counts(&scan(TARGET, &ports, &opts()).await, &OPEN), (1997, 0));
        lab.target("nft flush ruleset; tc qdisc add dev t0 root netem delay 10ms rate 1mbit limit 100");
        assert_eq!(counts(&scan(TARGET, &ports, &opts()).await, &OPEN), (1997, 0));
    });
}

#[test]
fn a_path_that_wakes_up_late_hides_nothing() {
    isolated("a_path_that_wakes_up_late_hides_nothing", async {
        let lab = Lab::new();
        lab.firewall(&["in icmp type echo-request drop", "in tcp dport != { 22, 80, 31337 } drop"]);
        lab.target("tc qdisc add dev t0 root netem loss 100%; (sleep 2; tc qdisc del dev t0 root) > /dev/null 2>&1 &");
        let ports: Vec<u16> = (1..=20000).chain([31337]).collect();
        assert_eq!(counts(&scan(TARGET, &ports, &opts()).await, &[22, 80, 31337]), (0, 19998));
    });
}

#[test]
fn discovery() {
    isolated("discovery", async {
        let lab = Lab::new();
        // Drops everything, but has to answer ARP.
        lab.firewall(&["in meta l4proto { tcp, udp, icmp } drop"]);
        let net: Vec<IpAddr> = (1..=254).map(|n| ip(&format!("10.77.0.{n}"))).collect();
        assert_eq!(syn::discover(&net, Duration::from_millis(300), None).await.unwrap(), [ip("10.77.0.1"), ip(TARGET)]);
        // Behind a router ARP is no help, but any of the probes will do.
        lab.target("ip addr add 10.78.0.1/32 dev lo; ip addr add 10.78.0.2/32 dev lo");
        sh("ip route add 10.78.0.0/24 via 10.77.0.2");
        let far = [ip("10.78.0.1"), ip("10.78.0.2")];
        let found = async || syn::discover(&far, Duration::from_millis(200), None).await.unwrap();
        // Nothing to ask: say why instead of reporting that nobody is there.
        let e = syn::discover(&[ip("192.0.2.1")], Duration::from_millis(200), None).await.unwrap_err();
        assert!(e.to_string().contains("192.0.2.1"), "{e}");
        assert!(found().await.is_empty());
        for rule in ["icmp type echo-request", "icmp type timestamp-request", "tcp dport 443", "tcp dport 80"] {
            lab.target(&format!("nft insert rule inet f in ip daddr 10.78.0.2 {rule} accept"));
            assert_eq!(found().await, [far[1]], "{rule}");
            lab.target("nft flush chain inet f in; nft add rule inet f in meta l4proto \"{ tcp, udp, icmp }\" drop");
        }
    });
}

#[test]
fn many_hosts_dead_ones_and_bad_addresses() {
    isolated("many_hosts_dead_ones_and_bad_addresses", async {
        let lab = Lab::new();
        for n in 10..40 { lab.target(&format!("ip addr add 10.77.0.{n}/32 dev t0")); }
        let hosts: Vec<IpAddr> = (10..45).map(|n| ip(&format!("10.77.0.{n}"))).chain([ip("10.77.0.255")]).collect();
        let r = syn::sweep(&hosts, &(1..=500).collect::<Vec<_>>(), &opts()).await.unwrap();
        assert_eq!(r.iter().map(|h| h.ip).collect::<Vec<_>>(), hosts, "results keep the order of the targets");
        for h in &r[..30] { assert_eq!(counts(h, &[22, 80, 443]), (497, 0)); }
        for h in &r[30..] { assert_eq!(counts(h, &[]), (0, 500)); }
        let e = syn::sweep(&[ip("10.77.0.255")], &[80], &opts()).await.unwrap_err();
        assert!(e.to_string().contains("broadcast"), "{e}");
    });
}

/// Hosts that share a bottleneck lose packets in bursts, whenever the others are busy.
#[test]
fn bursts_of_loss_hide_nothing() {
    isolated("bursts_of_loss_hide_nothing", async {
        let lab = Lab::new();
        for n in 10..110 { lab.target(&format!("ip addr add 10.77.0.{n}/32 dev t0")); }
        lab.target("tc qdisc add dev t0 root netem delay 10ms rate 10mbit limit 150 loss 1%");
        sh("tc qdisc add dev s0 root netem delay 10ms rate 10mbit limit 150 loss 1%");
        let hosts: Vec<IpAddr> = (10..110).map(|n| ip(&format!("10.77.0.{n}"))).collect();
        let r = syn::sweep(&hosts, &(1..=1000).collect::<Vec<_>>(), &opts()).await.unwrap();
        let wrong: Vec<_> = r.iter().filter(|h| (h.open.as_slice(), h.closed) != (&[22, 80, 443][..], 997)).collect();
        assert!(r.len() == 100 && wrong.is_empty(), "{wrong:?}");
    });
}

#[test]
fn a_neighbour_whose_arp_replies_got_lost_is_asked_again() {
    isolated("a_neighbour_whose_arp_replies_got_lost_is_asked_again", async {
        let lab = Lab::new();
        lab.target("ip addr add 10.77.0.3/32 dev t0; tc qdisc add dev t0 root netem limit 100000 delay 30ms loss 5%; \
            nft add table arp f; nft add chain arp f in \"{ type filter hook input priority 0; }\"; nft add rule arp f in arp daddr ip 10.77.0.3 drop; \
            (sleep 4; nft delete table arp f) > /dev/null 2>&1 &");
        let o = syn::SynOpts { rate: Some(4000), ..opts() };
        let r = syn::sweep(&[ip(TARGET), ip("10.77.0.3")], &(1..=20000).collect::<Vec<_>>(), &o).await.unwrap();
        for h in &r { assert_eq!(counts(h, &[22, 80, 443, 8080]), (19996, 0), "{h:?}"); }
    });
}

#[test]
fn copes_with_a_host_that_starts_to_block_us() {
    isolated("copes_with_a_host_that_starts_to_block_us", async {
        let lab = Lab::new();
        let ports: Vec<u16> = (1..=10000).collect();
        let o = syn::SynOpts { rate: Some(4000), ..opts() };
        // Away for a while, then back: nothing may be missing.
        lab.firewall(&[]);
        lab.target("(sleep 1; nft insert rule inet f in drop; sleep 4; nft flush chain inet f in) > /dev/null 2>&1 &");
        assert_eq!(counts(&scan(TARGET, &ports, &o).await, &[22, 80, 443, 8080]), (9996, 0));
        // Gone for good: finish the rest in reasonable time and keep the results.
        lab.target("(sleep 1; nft insert rule inet f in drop) > /dev/null 2>&1 &");
        let t = Instant::now();
        let r = scan(TARGET, &ports, &o).await;
        assert!(r.closed > 1000 && r.filtered > 1000 && r.open.contains(&80), "{r:?}");
        assert!(t.elapsed() < Duration::from_secs(20), "took {:?}", t.elapsed());
    });
}

#[test]
fn keeps_to_the_rate_limit() {
    isolated("keeps_to_the_rate_limit", async {
        let _lab = Lab::new();
        let t = Instant::now();
        let r = scan(TARGET, &(1..=1000).collect::<Vec<_>>(), &syn::SynOpts { rate: Some(1000), ..opts() }).await;
        assert_eq!(counts(&r, &[22, 80, 443]), (997, 0));
        let t = t.elapsed().as_secs_f64();
        assert!((0.9..2.5).contains(&t), "1000 packets at 1000 per second took {t:.2}s");
    });
}

#[test]
fn discovery_keeps_to_the_rate_limit() {
    isolated("discovery_keeps_to_the_rate_limit", async {
        let _lab = Lab::new();
        let net: Vec<IpAddr> = (1..=64).map(|n| ip(&format!("10.77.0.{n}"))).collect();
        let t = Instant::now();
        assert_eq!(syn::discover(&net, Duration::from_millis(300), Some(200)).await.unwrap(), [ip("10.77.0.1"), ip(TARGET)]);
        // One ARP request for each of 63, then four questions for each of the 62 that are not there.
        let t = t.elapsed().as_secs_f64();
        assert!((1.5..4.0).contains(&t), "311 packets at 200 per second took {t:.2}s");
    });
}

#[test]
fn stops_early_and_cleans_up() {
    isolated("stops_early_and_cleans_up", async {
        let lab = Lab::new();
        let sockets = || std::fs::read_dir("/proc/self/fd").unwrap().flatten()
            .filter(|f| std::fs::read_link(f.path()).is_ok_and(|l| l.to_string_lossy().starts_with("socket:"))).count();
        lab.firewall(&["in tcp dport != 80 drop"]);
        let (before, slow) = (sockets(), syn::SynOpts { rate: Some(200), ..opts() });
        // Dropping the future ends the scan thread and frees its sockets.
        assert!(tokio::time::timeout(Duration::from_millis(400), scan(TARGET, &all(), &slow)).await.is_err());
        assert!(sockets() > before);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(sockets(), before);
        // Ctrl-C keeps what is known so far.
        tokio::spawn(async { tokio::time::sleep(Duration::from_millis(700)).await; stop::request(); });
        let t = Instant::now();
        let r = scan(TARGET, &all(), &slow).await;
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!((r.open.as_slice(), r.closed), (&[80][..], 0));
        assert!(r.filtered < 200, "untested ports must not count as filtered: {}", r.filtered);
    });
}

/// Feedback pings must not use up a low limit.
#[test]
fn low_rates_still_finish() {
    isolated("low_rates_still_finish", async {
        let lab = Lab::new();
        for n in 10..50 { lab.target(&format!("ip addr add 10.77.0.{n}/32 dev t0")); }
        let timed = async |hosts: &[IpAddr], ports: &[u16], rate| {
            let (t, o) = (Instant::now(), syn::SynOpts { rate: Some(rate), ..opts() });
            let r = tokio::time::timeout(Duration::from_secs(20), syn::sweep(hosts, ports, &o)).await.expect("never ends").unwrap();
            assert!(r.iter().all(|h| h.open == [22, 80] && h.closed == ports.len() - 2), "{r:?}");
            t.elapsed().as_secs_f64()
        };
        let t = timed(&[ip(TARGET)], &[21, 22, 23, 80, 81, 82], 2).await;
        assert!((2.0..6.0).contains(&t), "6 packets at 2 per second took {t:.2}s");
        let hosts: Vec<IpAddr> = (10..50).map(|n| ip(&format!("10.77.0.{n}"))).collect();
        let t = timed(&hosts, &(20..30).chain(75..85).collect::<Vec<_>>(), 200).await;
        assert!((3.5..8.0).contains(&t), "800 packets at 200 per second took {t:.2}s");
    });
}

/// Without second attempts there is little to tell loss from a firewall.
#[test]
fn loss_is_noticed_without_retries() {
    isolated("loss_is_noticed_without_retries", async {
        let lab = Lab::new();
        lab.target("tc qdisc add dev t0 root netem limit 100000 delay 10ms loss 5%");
        let ports: Vec<u16> = (1..=5000).chain([8080, 31337]).collect();
        let o = syn::SynOpts { retries: 0, ..opts() };
        assert_eq!(counts(&scan(TARGET, &ports, &o).await, &OPEN), (4997, 0));
    });
}

/// A router keeps about a thousand neighbours in mind, dead ones included. Asking for
/// more at the same time makes it drop packets to hosts that exist.
#[test]
fn big_networks_do_not_overwhelm_their_router() {
    isolated_and_alone("big_networks_do_not_overwhelm_their_router", async {
        let lab = Lab::new();
        // Behind the target, in a third namespace: a /21 in which only two addresses exist.
        lab.target("echo 1 > /proc/sys/net/ipv4/ip_forward; unshare -n sleep 60 > /dev/null 2>&1 & P=$!; sleep 0.3; \
            ip link add w0 type veth peer name w1; ip link set w1 netns $P; ip addr add 10.79.0.1/21 dev w0; ip link set w0 up; \
            nsenter -t $P -n sh -ec \"ip addr add 10.79.7.250/21 dev w1; ip addr add 10.79.7.251/32 dev w1; ip link set w1 up; ip route add default via 10.79.0.1\"");
        sh("ip route add 10.79.0.0/21 via 10.77.0.2");
        let net: Vec<IpAddr> = (2..1390u16).chain(2036..2046).map(|n| ip(&format!("10.79.{}.{}", n >> 8, n & 255))).collect();
        let live = [ip("10.79.7.250"), ip("10.79.7.251")];
        assert_eq!(syn::discover(&net, Duration::from_millis(500), None).await.unwrap(), live);
        // Routers need a while to forget what they looked for.
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let r = syn::sweep(&net, &[80, 81], &opts()).await.unwrap();
        assert_eq!(r.len(), net.len());
        assert_eq!(r.iter().filter(|h| h.closed == 2).map(|h| h.ip).collect::<Vec<_>>(), live);
    });
}

/// Twenty hosts that together may send 1000 resets a second: whoever is nearly finished
/// has to wait until the others leave it a share.
#[test]
fn a_limit_shared_by_many_hosts_hides_nothing() {
    isolated("a_limit_shared_by_many_hosts_hides_nothing", async {
        let lab = Lab::new();
        for n in 10..30 { lab.target(&format!("ip addr add 10.77.0.{n}/32 dev t0")); }
        lab.firewall(&["out tcp flags & rst == rst limit rate over 1000/second burst 50 packets drop"]);
        lab.target("tc qdisc add dev t0 root netem limit 100000 delay 10ms loss 1%");
        let hosts: Vec<IpAddr> = (10..30).map(|n| ip(&format!("10.77.0.{n}"))).collect();
        let r = syn::sweep(&hosts, &(1..=600).collect::<Vec<_>>(), &opts()).await.unwrap();
        let wrong: Vec<_> = r.iter().filter(|h| (h.open.as_slice(), h.closed) != (&[22, 80, 443][..], 597)).collect();
        assert!(r.len() == 20 && wrong.is_empty(), "{wrong:?}");
    });
}

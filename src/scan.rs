//! Async TCP connect scanner with adaptive timeouts, service detection and
//! UDP probes.
use crate::net::{self, Gate, Target, host_name};
use crate::report::{Finding, Host, Report, Service};
use crate::services::{self, Found, Look};
use crate::{deep, stop, ui};
use anyhow::Result;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tokio::time::sleep;

mod discover;
mod raw;
mod sweep;

use sweep::HostState;

#[derive(clap::Args, Clone, Debug, PartialEq)]
pub struct ScanArgs {
    /// IPs, hostnames, CIDR (10.0.0.0/24), ranges (10.0.0.1-50) or @file
    #[arg(required = true)]
    pub targets: Vec<String>,
    /// quick, common, all, or a list such as 22,80,8000-9000
    #[arg(short, long, default_value = "common")]
    pub ports: String,
    /// Scan the N ports that are most often open instead
    #[arg(long, value_name = "N", conflicts_with = "ports", value_parser = clap::value_parser!(u16).range(1..))]
    pub top: Option<u16>,
    /// Leave these out: IPs, hostnames, CIDR, ranges or @file (repeatable, or separated by commas)
    #[arg(long, value_name = "TARGETS")]
    pub exclude: Vec<String>,
    /// Connections in flight
    #[arg(short, long, default_value_t = 1500)]
    pub concurrency: usize,
    /// Upper bound for a connection attempt, in ms (shrinks automatically on fast hosts)
    #[arg(long, default_value_t = 1500, value_parser = clap::value_parser!(u64).range(1..=60_000))]
    pub timeout: u64,
    /// Extra attempts for ports that do not answer
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(..=20))]
    pub retries: u32,
    /// Start at most N connections per second (packets with --syn), for fragile networks
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    pub max_rate: Option<u32>,
    /// Skip service and version detection
    #[arg(long, conflicts_with = "deep")]
    pub no_service: bool,
    /// Ask identified services for details that need no login: shares, users, methods, keys
    #[arg(long)]
    pub deep: bool,
    /// Scan every address, even ones that look down
    #[arg(long)]
    pub no_ping: bool,
    /// Also probe common UDP ports
    #[arg(long)]
    pub udp: bool,
    /// Half-open scan with raw packets: much quicker on slow or lossy links, and guesses the OS. Linux, needs root
    #[arg(long)]
    pub syn: bool,
    /// Show only hosts with open ports (default for networks, ranges and lists; --open=false shows all)
    #[arg(long, value_name = "BOOL", num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub open: Option<bool>,
}

impl ScanArgs {
    /// What the command line gives without any option.
    pub fn new(targets: Vec<String>) -> Self {
        Self {
            targets, ports: "common".into(), top: None, exclude: vec![], concurrency: 1500, timeout: 1500, retries: 1, max_rate: None,
            no_service: false, deep: false, no_ping: false, udp: false, syn: false, open: None,
        }
    }
}

/// Everything learned about the services of a run.
#[derive(Default)]
struct Known {
    by_host: Vec<Vec<Service>>,
    /// Host names that redirects lead to.
    names: Vec<Vec<String>>,
    findings: Vec<Finding>,
}

pub async fn run(a: &ScanArgs) -> Result<Report> {
    let started = Instant::now();
    if a.syn { raw::check()?; }
    let mut rep = Report::new("scan", &a.targets.join(" "));
    let mut ports = match a.top { Some(n) => net::top(n.into()), None => net::parse_ports(&a.ports)? };
    net::likely_first(&mut ports);
    let budget = net::socket_budget(a.concurrency);
    let gate = Gate::new(a.max_rate, budget);
    let max = Duration::from_millis(a.timeout);

    // Names are looked up here, which can take long enough to be stopped by the user.
    let lookups = async { Ok::<_, anyhow::Error>((net::Exclude::new(&a.exclude).await?, net::parse_targets(&a.targets).await?)) };
    let (exclude, mut targets) = match lookups.await {
        Err(_) if stop::requested() => Default::default(),
        r => r?,
    };
    let all = targets.len();
    targets.retain(|t| !exclude.holds(t));
    if targets.len() < all { ui::info(&format!("{} of {all} hosts excluded", all - targets.len())); }
    let quiet = a.open.unwrap_or(all > a.targets.len());
    let pinged = targets.len() > 1 && !a.no_ping;
    if pinged {
        let n = targets.len();
        targets = if a.syn { raw::discover(targets, a).await? } else { discover::discover(targets, &ports, max, budget, &gate).await };
        let down = n - targets.len();
        let hint = if down > 0 { format!(", {down} did not answer (--no-ping scans them anyway)") } else { String::new() };
        ui::info(&format!("{} of {n} hosts up{hint}", targets.len()));
    }

    let hosts: Arc<Vec<HostState>> = Arc::new(targets.into_iter().map(HostState::new).collect());
    let ports = Arc::new(ports);
    let plan = sweep::Plan { budget, retries: a.retries, max, gate: gate.clone() };
    let (swept, guesses) = if hosts.is_empty() || stop::requested() { Default::default() }
        else if a.syn { raw::sweep(&hosts, &ports, a, &gate).await? }
        else { (sweep::sweep(&hosts, &ports, &plan).await, vec![]) };
    let sweep_time = started.elapsed();

    let mut known = Known { by_host: vec![vec![]; hosts.len()], names: vec![vec![]; hosts.len()], ..Default::default() };
    detect(a, &hosts, &ports, swept.open, budget, &gate, &mut known).await;
    if a.udp { udp(a.deep, &hosts, budget, &gate, &mut known).await; }

    let (mut hidden, mut silent) = (0, HashMap::<usize, Vec<u16>>::new());
    for (h, p) in swept.silent { silent.entry(h).or_default().push(p); }
    rep.findings = std::mem::take(&mut known.findings);
    for (i, ((host, mut services), names)) in hosts.iter().zip(known.by_host).zip(known.names).enumerate() {
        services.sort_by(|a, b| (&a.proto, a.port).cmp(&(&b.proto, b.port)));
        let h = Host {
            ip: host.t.ip.to_string(), name: host.t.name.clone(), closed: host.closed.load(Relaxed), filtered: host.filtered.load(Relaxed),
            names: all_names(&host.t, &services, names), os: system(&services, guesses.get(i).map_or("", String::as_str)), services
        };
        if quiet && h.services.is_empty() {
            hidden += 1;
            // Without discovery, a host that never answered is most likely not there.
            if h.closed == 0 && !pinged { continue; }
        } else {
            print_host(&h, silent.get(&i).map_or(&[], Vec::as_slice));
            if host.unreachable.load(Relaxed) >= ports.len() { ui::warn(&format!("{}: no route to this host, or a firewall refuses everything", h.ip)); }
        }
        rep.hosts.push(h);
    }
    merge(&mut rep.findings);
    rep.sort();
    if !rep.findings.is_empty() {
        ui::section("Findings");
        for f in &rep.findings { println!("{}", f.show()); }
    }
    rep.interrupted = stop::requested();
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    if hidden > 0 { ui::info(&format!("{hidden} host(s) without open ports not shown (--open=false lists them)")); }
    let open: usize = rep.hosts.iter().map(|h| h.services.len()).sum();
    ui::info(&format!("{open} open on {} host(s) × {} ports, swept in {:.2}s, {:.2}s in total{}", hosts.len(), ports.len(),
        sweep_time.as_secs_f64(), rep.seconds, if rep.interrupted { "; stopped early, so results are incomplete" } else { "" }));
    Ok(rep)
}

/// One problem can be found in more than one way; keep the worst rating.
fn merge(findings: &mut Vec<Finding>) {
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert((f.title.clone(), f.target.clone())));
}

/// Counts that tell a tarpit or a port spoofer, where every port is open and none makes sense, from a server.
#[derive(Default)]
struct Tally { known: AtomicUsize, unknown: AtomicUsize, hopeless: AtomicBool }

async fn detect(a: &ScanArgs, hosts: &Arc<Vec<HostState>>, ports: &[u16], mut open: Vec<(usize, u16)>, budget: usize, gate: &Arc<Gate>, known: &mut Known) {
    if a.no_service {
        for (h, p) in open { known.by_host[h].push(services::unknown(p, "tcp")); }
        return;
    }
    let mut count = vec![0usize; hosts.len()];
    for &(h, _) in &open { count[h] += 1; }
    // The most interesting ports first, in case the user stops the run.
    let rank: HashMap<u16, usize> = ports.iter().enumerate().map(|(i, p)| (*p, i)).collect();
    open.sort_by_key(|(h, p)| (rank.get(p).copied(), *h));

    let tally: Arc<Vec<Tally>> = Arc::new(hosts.iter().map(|_| Tally::default()).collect());
    // One service can take several connections at a time.
    let par = (budget / 8).clamp(1, 256).min(a.max_rate.map_or(usize::MAX, |r| r as usize));
    let shared = if a.deep { client(None) } else { None };
    let clients: Vec<_> = hosts.iter().map(|h| match (&shared, &h.t.name) {
        // The name can lead to other machines as well, so it is tied to the address that was scanned.
        (Some(_), Some(n)) => client(Some((n, h.t.addr(0)))),
        (c, _) => c.clone(),
    }).collect();
    let pb = ui::bar(open.len() as u64, "service detection");
    let mut set = JoinSet::new();
    let mut todo = open.into_iter();
    loop {
        while set.len() < par && let Some((h, port)) = todo.next() {
            if stop::requested() || tally[h].hopeless.load(Relaxed) {
                pb.inc(1);
                known.by_host[h].push(services::unknown(port, "tcp"));
                continue;
            }
            let host = &hosts[h];
            let look = Look {
                addr: host.t.addr(port), name: host.t.name.as_deref().map(Arc::from), gate: gate.clone(), queue: Arc::default(),
                wait: (host.rtt() * 4).clamp(Duration::from_millis(1200), Duration::from_secs(4)), patient: count[h] <= 100,
            };
            set.spawn(look_at(h, look, tally.clone(), clients[h].clone()));
        }
        let Some(r) = set.join_next().await else { break };
        pb.inc(1);
        let Ok((h, svc, name, findings)) = r else { continue };
        known.by_host[h].push(svc);
        known.names[h].extend(name);
        known.findings.extend(findings);
    }
    pb.finish_and_clear();
}

/// Identify one service and, with a client for it, ask for details.
async fn look_at(h: usize, look: Look, tally: Arc<Vec<Tally>>, http: Option<reqwest::Client>) -> (usize, Service, Option<String>, Vec<Finding>) {
    let t = &tally[h];
    let Found { mut svc, name, sure, .. } = services::identify(&look).await;
    if sure { &t.known } else { &t.unknown }.fetch_add(1, Relaxed);
    let odd = t.unknown.load(Relaxed);
    if odd >= 200 && odd >= 20 * t.known.load(Relaxed) && !t.hopeless.swap(true, Relaxed) && !stop::requested() {
        ui::warn(&format!("{}: {odd} open ports run nothing known, which looks like a tarpit or a SYN proxy; not asking the rest", look.addr.ip()));
    }
    let mut findings = vec![];
    if let Some(http) = http && !stop::requested() {
        let cx = deep::Ctx { http, wait: look.wait };
        tokio::select! {
            f = deep::probe(look.addr, look.name.as_deref(), &mut svc, &cx) => findings = f,
            _ = sleep(Duration::from_secs(120)) => {}
            _ = stop::wait() => {}
        }
    }
    if sure { findings.extend(services::findings(look.addr, &svc)); }
    (h, svc, name, findings)
}

/// The HTTP client for deep enumeration.
fn client(pin: Option<(&str, SocketAddr)>) -> Option<reqwest::Client> {
    let mut b = reqwest::Client::builder().user_agent(net::UA).danger_accept_invalid_certs(true).tls_info(true).http1_only().no_proxy()
        .timeout(Duration::from_secs(8)).connect_timeout(Duration::from_secs(4)).redirect(reqwest::redirect::Policy::none());
    if let Some((name, addr)) = pin { b = b.resolve(name, addr); }
    b.build().ok()
}

async fn udp(deep: bool, hosts: &Arc<Vec<HostState>>, budget: usize, gate: &Arc<Gate>, known: &mut Known) {
    let http = if deep { client(None) } else { None };
    let ports: Vec<u16> = services::udp::ports().collect();
    let pb = ui::bar((hosts.len() * ports.len()) as u64, "UDP services");
    let mut set = JoinSet::new();
    let mut todo = hosts.iter().enumerate().flat_map(|(h, host)| ports.iter().map(move |p| (h, host.t.addr(*p))));
    loop {
        // One socket per question, and no more tasks than sockets: a /16 has two million questions.
        while set.len() < budget && !stop::requested() {
            let Some((h, addr)) = todo.next() else { break };
            let (gate, http) = (gate.clone(), http.clone());
            set.spawn(async move {
                let mut s = services::udp::identify(addr, Duration::from_secs(1), &gate).await?;
                let mut findings = services::findings(addr, &s);
                if let Some(http) = http { findings.extend(deep::probe_udp(addr, &mut s, &deep::Ctx { http, wait: Duration::from_millis(1500) }).await); }
                Some((h, s, findings))
            });
        }
        let Some(r) = set.join_next().await else { break };
        pb.inc(1);
        let Ok(Some((h, s, findings))) = r else { continue };
        known.findings.extend(findings);
        known.by_host[h].push(s);
    }
    pb.finish_and_clear();
}

/// Other names of a host, from certificates, redirects and directory services.
fn all_names(t: &Target, services: &[Service], redirects: Vec<String>) -> Vec<String> {
    let certs = services.iter().filter_map(|s| s.cert.as_ref()).flat_map(|c| c.names.iter().map(String::as_str));
    let facts = services.iter().flat_map(|s| &s.details).filter(|d| matches!(d.key.as_str(), "dns_hostname" | "dns_domain" | "forest")).map(|d| d.value.as_str());
    let mut names: Vec<String> = Vec::new();
    for n in certs.chain(facts).chain(redirects.iter().map(String::as_str)).filter_map(host_name) {
        if names.len() < 100 && !names.contains(&n) && t.name.as_deref().is_none_or(|own| !own.eq_ignore_ascii_case(&n)) { names.push(n); }
    }
    names
}

/// The operating system: what a service says itself, then what banners hint at, then the guess from raw packets.
fn system(services: &[Service], guess: &str) -> String {
    if let Some(os) = services.iter().filter_map(|s| s.get("os")).max_by_key(|v| v.len()) { return os.into(); }
    const HINTS: [(&str, &str); 11] = [
        ("Ubuntu", "Linux (Ubuntu)"), ("Debian", "Linux (Debian)"), ("Raspbian", "Linux (Raspbian)"), ("CentOS", "Linux (CentOS)"), ("Red Hat", "Linux (Red Hat)"),
        ("Fedora", "Linux (Fedora)"), ("Alpine", "Linux (Alpine)"), ("FreeBSD", "FreeBSD"), ("Microsoft", "Windows"), ("Win64", "Windows"), ("Win32", "Windows"),
    ];
    let said = |hint: &str| services.iter().any(|s| [&s.product, &s.version, &s.info].iter().any(|t| t.contains(hint)));
    HINTS.iter().find(|(hint, _)| said(hint)).map_or(guess, |(_, os)| os).into()
}

fn print_host(h: &Host, silent: &[u16]) {
    ui::section(&format!("{} {}", h.ip, ui::clean(h.name.as_deref().unwrap_or(""))));
    // A handful of silent ports is worth a look by hand, more would only be noise.
    let list = if !silent.is_empty() && silent.len() <= 10 && silent.len() == h.filtered {
        let mut s = silent.to_vec();
        s.sort_unstable();
        format!(" ({})", s.iter().map(u16::to_string).collect::<Vec<_>>().join(", "))
    } else { String::new() };
    println!("{}", ui::dim(&format!("{} open, {} closed, {} filtered{list}", h.services.len(), h.closed, h.filtered)));
    if !h.os.is_empty() { println!("{} {}", ui::dim("os:"), ui::clean(&h.os)); }
    if !h.names.is_empty() {
        let more = if h.names.len() > 12 { format!(" and {} more", h.names.len() - 12) } else { String::new() };
        println!("{} {}{more}", ui::dim("names:"), h.names.iter().take(12).cloned().collect::<Vec<_>>().join(", "));
    }
    if h.services.is_empty() { return; }
    println!("{}", ui::bold(&format!("{:<11}{:<7}{:<16}VERSION", "PORT", "STATE", "SERVICE")));
    for s in &h.services {
        let v = [&s.product, &s.version, &s.info].into_iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" ");
        println!("{:<11}{} {:<15} {v}", format!("{}/{}", s.port, s.proto), ui::green(&format!("{:<6}", s.state)), services::label(s));
        let fact = |k: &str, v: &str| println!("{:<18}{} {v}", "", ui::dim(&format!("{k}:")));
        if let Some(c) = &s.cert {
            let names = if c.names.is_empty() { c.subject.clone() } else { c.names.iter().take(5).cloned().collect::<Vec<_>>().join(", ") };
            let more = if c.names.len() > 5 { format!(" and {} more", c.names.len() - 5) } else { String::new() };
            fact("cert", &format!("{names}{more}{}{}", if c.self_signed { ", self-signed" } else { "" }, if c.expired { ", expired" } else { "" }));
        }
        for d in &s.details { fact(&d.key, &d.value); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Cert, Severity::*};
    use clap::Parser;

    #[derive(Parser)]
    struct Cli { #[command(flatten)] a: ScanArgs }
    fn cli(args: &[&str]) -> ScanArgs { Cli::parse_from(["pincer"].iter().chain(args)).a }

    #[test]
    fn arguments() {
        assert_eq!(cli(&["10.0.0.1"]), ScanArgs::new(vec!["10.0.0.1".into()]));
        assert_eq!((cli(&["x", "--open"]).open, cli(&["x", "--open=false"]).open), (Some(true), Some(false)));
        assert_eq!(cli(&["--open", "x"]).targets, ["x"]);
        assert_eq!(cli(&["x", "--top", "100", "--exclude", "a,b", "--exclude", "c"]).exclude, ["a,b", "c"]);
        for bad in [&["x", "--top", "5", "-p", "80"][..], &["x", "--top", "0"], &["x", "--max-rate", "0"], &["x", "--deep", "--no-service"]] {
            assert!(Cli::try_parse_from(["pincer"].iter().chain(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn operating_system() {
        let s = |product: &str, version: &str| Service { product: product.into(), version: version.into(), ..Default::default() };
        let mut smb = s("Samba", "");
        assert_eq!(system(&[s("OpenSSH", "9.6p1 Ubuntu-3")], "probably Linux"), "Linux (Ubuntu)");
        assert_eq!((system(&[s("nginx", "")], "probably Linux"), system(&[], "")), ("probably Linux".into(), String::new()));
        smb.detail("os", "Windows Server 2019 (10.0.17763)");
        assert_eq!(system(&[s("OpenSSH", "Ubuntu"), smb], ""), "Windows Server 2019 (10.0.17763)");
    }

    #[test]
    fn worst_rating_wins() {
        let f = |s, t: &str, at: &str| Finding::new(s, "network", t, "", at);
        let mut v = vec![f(Low, "a", "1"), f(High, "a", "1"), f(Low, "a", "2"), f(Medium, "b", "1")];
        merge(&mut v);
        assert_eq!(v.iter().map(|f| (f.severity, f.target.as_str())).collect::<Vec<_>>(), [(High, "1"), (Medium, "1"), (Low, "2")]);
    }

    #[test]
    fn names_of_a_host() {
        let mut web = Service { cert: Some(Cert { names: vec!["www.corp.test".into(), "*.corp.test".into()], ..Default::default() }), ..Default::default() };
        web.detail("dns_hostname", "DC01.corp.test");
        web.detail("os", "linux.test");
        let t = Target { ip: "10.0.0.1".parse().unwrap(), scope: 0, name: Some("WWW.corp.test".into()) };
        assert_eq!(all_names(&t, &[web], vec!["shop.corp.test".into(), "10.0.0.9".into()]), ["*.corp.test", "dc01.corp.test", "shop.corp.test"]);
    }
}

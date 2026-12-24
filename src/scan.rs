//! Async TCP connect scanner with adaptive timeouts, plus a UDP probe scan.
use crate::net::{self, Target};
use crate::report::{Host, Report, Service};
use crate::{services, ui};
use anyhow::Result;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

#[derive(clap::Args, Clone, Debug)]
pub struct ScanArgs {
    /// IPs, hostnames, CIDR (10.0.0.0/24), ranges (10.0.0.1-50) or @file
    #[arg(required = true)]
    pub targets: Vec<String>,
    /// quick, common, all, or a list such as 22,80,8000-9000
    #[arg(short, long, default_value = "common")]
    pub ports: String,
    /// Connections in flight
    #[arg(short, long, default_value_t = 1500)]
    pub concurrency: usize,
    /// Upper bound for a connection attempt, in ms (shrinks automatically on fast hosts)
    #[arg(long, default_value_t = 1500)]
    pub timeout: u64,
    /// Extra attempts for ports that do not answer
    #[arg(long, default_value_t = 1)]
    pub retries: u32,
    /// Skip service and version detection
    #[arg(long)]
    pub no_service: bool,
    /// Scan every address, even ones that look down
    #[arg(long)]
    pub no_ping: bool,
    /// Also probe common UDP ports
    #[arg(long)]
    pub udp: bool,
}

struct HostState {
    t: Target,
    srtt: AtomicU64,
    var: AtomicU64,
    closed: AtomicUsize,
    filtered: AtomicUsize,
}

impl HostState {
    fn learn(&self, rtt: Duration) {
        let r = (rtt.as_micros() as u64).max(1);
        let s = self.srtt.load(Relaxed);
        if s == 0 {
            self.var.store(r / 2, Relaxed);
            self.srtt.store(r, Relaxed);
        } else {
            self.var
                .store((self.var.load(Relaxed) * 3 + s.abs_diff(r)) / 4, Relaxed);
            self.srtt.store((s * 7 + r) / 8, Relaxed);
        }
    }
    fn wait(&self, max: Duration) -> Duration {
        match self.srtt.load(Relaxed) {
            0 => max,
            s => Duration::from_micros(s * 2 + self.var.load(Relaxed) * 6)
                .max(Duration::from_millis(300))
                .min(max),
        }
    }
}

#[derive(PartialEq)]
enum State {
    Open,
    Closed,
    Filtered,
    Busy,
}

async fn knock(addr: SocketAddr, wait: Duration) -> (State, Duration) {
    let t = Instant::now();
    let st = match timeout(wait, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => {
            // Scanning localhost can connect a socket to itself; that is not a listener.
            let own = s.local_addr().ok() == s.peer_addr().ok();
            // Close with RST so that big scans do not leave thousands of TIME_WAIT sockets.
            let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
            if own { State::Closed } else { State::Open }
        }
        Ok(Err(e)) => match e.kind() {
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => {
                State::Closed
            }
            std::io::ErrorKind::AddrNotAvailable => State::Busy,
            _ if matches!(e.raw_os_error(), Some(23 | 24 | 105 | 10024 | 10055)) => State::Busy,
            _ => State::Filtered,
        },
        Err(_) => State::Filtered,
    };
    (st, t.elapsed())
}

async fn alive(ip: IpAddr, wait: Duration) -> bool {
    let mut set = tokio::task::JoinSet::new();
    for p in [80, 443, 22, 445, 3389, 135, 53, 8080, 21, 25] {
        set.spawn(knock(SocketAddr::new(ip, p), wait));
    }
    while let Some(r) = set.join_next().await {
        if matches!(r, Ok((State::Open | State::Closed, _))) {
            return true;
        }
    }
    false
}

async fn discover(targets: Vec<Target>, wait: Duration, budget: usize) -> Vec<Target> {
    let sem = Arc::new(tokio::sync::Semaphore::new((budget / 10).clamp(1, 256)));
    let pb = ui::bar(targets.len() as u64, "host discovery");
    let tasks: Vec<_> = targets
        .into_iter()
        .map(|t| {
            let (sem, pb) = (sem.clone(), pb.clone());
            tokio::spawn(async move {
                let _p = sem.acquire().await;
                let up = alive(t.ip, wait).await;
                pb.inc(1);
                up.then_some(t)
            })
        })
        .collect();
    let mut up = Vec::new();
    for t in tasks {
        if let Ok(Some(t)) = t.await {
            up.push(t);
        }
    }
    pb.finish_and_clear();
    up
}

/// Returns (host index, port) for every open port.
async fn sweep(
    hosts: Arc<Vec<HostState>>,
    ports: Arc<Vec<u16>>,
    a: &ScanArgs,
    budget: usize,
) -> Vec<(usize, u16)> {
    let total = hosts.len() * ports.len();
    let pb = ui::bar(total as u64, "port scan");
    let next = Arc::new(AtomicUsize::new(0));
    let (max, retries) = (Duration::from_millis(a.timeout), a.retries);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..budget.min(total) {
        let (hosts, ports, next, pb) = (hosts.clone(), ports.clone(), next.clone(), pb.clone());
        set.spawn(async move {
            let mut found = Vec::new();
            loop {
                let i = next.fetch_add(1, Relaxed);
                if i >= total {
                    return found;
                }
                // Interleave hosts so that no single one takes the whole burst.
                let (h, port) = (i % hosts.len(), ports[i / hosts.len()]);
                let host = &hosts[h];
                let addr = SocketAddr::new(host.t.ip, port);
                let (mut tries, mut busy) = (0, 0);
                loop {
                    match knock(addr, host.wait(max)).await {
                        (State::Open, d) => {
                            host.learn(d);
                            found.push((h, port));
                            break;
                        }
                        (State::Closed, d) => {
                            host.learn(d);
                            host.closed.fetch_add(1, Relaxed);
                            break;
                        }
                        (State::Busy, _) if busy < 20 => {
                            busy += 1;
                            sleep(Duration::from_millis(50 * busy)).await;
                        }
                        _ if tries < retries => tries += 1,
                        _ => {
                            host.filtered.fetch_add(1, Relaxed);
                            break;
                        }
                    }
                }
                pb.inc(1);
            }
        });
    }
    let mut open = Vec::new();
    while let Some(r) = set.join_next().await {
        open.extend(r.unwrap_or_default());
    }
    pb.finish_and_clear();
    open.sort_unstable();
    open
}

fn udp_payload(port: u16) -> Vec<u8> {
    match port {
        53 | 5353 => crate::dns::query(0x1337, "version.bind", 16),
        123 => { let mut p = vec![0u8; 48]; p[0] = 0x1b; p }
        137 => b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01".to_vec(),
        // SNMPv1 GetRequest for sysDescr.0 with community "public".
        161 => b"\x30\x29\x02\x01\x00\x04\x06public\xa0\x1c\x02\x04\x13\x37\x13\x37\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00".to_vec(),
        69 => b"\x00\x01pincer.txt\x00octet\x00".to_vec(),
        111 => b"\x13\x37\x13\x37\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".to_vec(),
        5060 => b"OPTIONS sip:pincer SIP/2.0\r\nVia: SIP/2.0/UDP pincer;branch=z9hG4bK1\r\nMax-Forwards: 1\r\nTo: <sip:pincer>\r\nFrom: <sip:pincer>;tag=1\r\nCall-ID: 1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n".to_vec(),
        _ => vec![0; 8],
    }
}

/// UDP is only reported open when something answers; silence proves nothing.
async fn udp_port(ip: IpAddr, port: u16, wait: Duration) -> Option<Service> {
    let any: SocketAddr = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }
        .parse()
        .ok()?;
    let s = UdpSocket::bind(any).await.ok()?;
    s.connect((ip, port)).await.ok()?;
    let mut buf = [0u8; 2048];
    for _ in 0..2 {
        s.send(&udp_payload(port)).await.ok()?;
        match timeout(wait, s.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                let text: String = String::from_utf8_lossy(&buf[..n])
                    .chars()
                    .map(|c| {
                        if c.is_ascii_graphic() || c == ' ' {
                            c
                        } else {
                            ' '
                        }
                    })
                    .collect();
                let info = if port == 161 {
                    "community 'public' accepted: ".to_string()
                        + text.rsplit("  ").next().unwrap_or("")
                } else {
                    format!("{n} byte reply")
                };
                return Some(Service {
                    port,
                    proto: "udp".into(),
                    state: "open".into(),
                    name: services::guess(port).into(),
                    info: ui::short(&info, 100),
                    ..Default::default()
                });
            }
            Ok(Err(_)) => return None, // ICMP port unreachable
            Err(_) => {}
        }
    }
    None
}

pub async fn run(a: &ScanArgs) -> Result<Report> {
    let started = Instant::now();
    let label = a.targets.join(" ");
    let mut rep = Report::new("scan", &label);
    let ports = net::parse_ports(&a.ports)?;
    let budget = net::socket_budget(a.concurrency);
    let mut targets = net::parse_targets(&a.targets).await?;
    if targets.len() > 1 && !a.no_ping {
        let n = targets.len();
        targets = discover(targets, Duration::from_millis(a.timeout.min(1000)), budget).await;
        ui::info(&format!("{} of {n} hosts up", targets.len()));
    }
    let hosts: Arc<Vec<HostState>> = Arc::new(
        targets
            .into_iter()
            .map(|t| HostState {
                t,
                srtt: 0.into(),
                var: 0.into(),
                closed: 0.into(),
                filtered: 0.into(),
            })
            .collect(),
    );
    let nports = ports.len();
    let open = if hosts.is_empty() {
        vec![]
    } else {
        sweep(hosts.clone(), Arc::new(ports), a, budget).await
    };
    let swept = started.elapsed();

    let http = net::client(net::ClientOpts {
        timeout: Duration::from_secs(5),
        ..Default::default()
    })?;
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut jobs = Vec::new();
    for &(h, port) in &open {
        let (http, sem, hosts, skip) = (http.clone(), sem.clone(), hosts.clone(), a.no_service);
        jobs.push((
            h,
            tokio::spawn(async move {
                let t = &hosts[h].t;
                if skip {
                    return Service {
                        port,
                        proto: "tcp".into(),
                        state: "open".into(),
                        name: services::guess(port).into(),
                        ..Default::default()
                    };
                }
                let _p = sem.acquire().await;
                services::identify(
                    SocketAddr::new(t.ip, port),
                    t.name.as_deref(),
                    &http,
                    Duration::from_millis(1200),
                )
                .await
            }),
        ));
    }
    let mut by_host: Vec<Vec<Service>> = (0..hosts.len()).map(|_| vec![]).collect();
    for (h, j) in jobs {
        by_host[h].push(j.await?);
    }

    if a.udp {
        let mut set = tokio::task::JoinSet::new();
        for (h, host) in hosts.iter().enumerate() {
            for p in [53, 69, 111, 123, 137, 161, 1900, 5060, 5353] {
                let ip = host.t.ip;
                set.spawn(async move { (h, udp_port(ip, p, Duration::from_millis(1000)).await) });
            }
        }
        while let Some(Ok((h, s))) = set.join_next().await {
            by_host[h].extend(s);
        }
    }

    for (host, mut svcs) in hosts.iter().zip(by_host) {
        svcs.sort_by(|a, b| (&a.proto, a.port).cmp(&(&b.proto, b.port)));
        let ip = host.t.ip.to_string();
        for s in &svcs {
            rep.findings.extend(services::findings(&ip, s));
        }
        let h = Host {
            ip,
            name: host.t.name.clone(),
            closed: host.closed.load(Relaxed),
            filtered: host.filtered.load(Relaxed),
            services: svcs,
        };
        print_host(&h);
        rep.hosts.push(h);
    }
    rep.sort();
    if !rep.findings.is_empty() {
        ui::section("Findings");
        for f in &rep.findings {
            println!("{}", f.show());
        }
    }
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    ui::info(&format!(
        "{} host(s) × {nports} ports swept in {:.2}s, {:.2}s in total",
        hosts.len(),
        swept.as_secs_f64(),
        rep.seconds
    ));
    Ok(rep)
}

fn print_host(h: &Host) {
    ui::section(&format!("{} {}", h.ip, h.name.as_deref().unwrap_or("")));
    println!(
        "{}",
        ui::dim(&format!(
            "{} open, {} closed, {} filtered",
            h.services.len(),
            h.closed,
            h.filtered
        ))
    );
    if h.services.is_empty() {
        return;
    }
    println!(
        "{}",
        ui::bold(&format!(
            "{:<11}{:<7}{:<16}VERSION",
            "PORT", "STATE", "SERVICE"
        ))
    );
    for s in &h.services {
        let v = [&s.product, &s.version, &s.info]
            .into_iter()
            .filter(|x| !x.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        println!(
            "{:<11}{} {:<15} {v}",
            format!("{}/{}", s.port, s.proto),
            ui::green(&format!("{:<6}", s.state)),
            s.name
        );
    }
}

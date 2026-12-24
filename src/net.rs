//! Targets, ports and connections for every network tool.
pub use crate::http::{ClientOpts, Page, UA, client, fetch, parse_headers};
use crate::{stop, ui};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

mod ports;
mod tls;
#[cfg(windows)]
mod windows;

pub use ports::{QUICK, likely_first, parse_ports, top};
pub use tls::{Hello, cert, hello, host_name, tls_connect};

const MAX_HOSTS: usize = 65_536;

#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub ip: IpAddr,
    /// Interface of a link-local IPv6 address, which means nothing without it.
    pub scope: u32,
    pub name: Option<String>,
}

impl Target {
    pub fn addr(&self, port: u16) -> SocketAddr {
        match self.ip {
            IpAddr::V6(ip) => SocketAddrV6::new(ip, port, 0, self.scope).into(),
            IpAddr::V4(ip) => (ip, port).into(),
        }
    }
}

/// Consecutive addresses, both ends included.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Block { first: IpAddr, last: IpAddr }

impl Block {
    fn holds(&self, ip: IpAddr) -> bool { self.first.is_ipv4() == ip.is_ipv4() && self.first <= ip && ip <= self.last }

    fn ips(&self) -> Result<Vec<IpAddr>> {
        let (a, b, v4) = (number(self.first), number(self.last), self.first.is_ipv4());
        if b - a >= MAX_HOSTS as u128 { bail!("too many addresses, the limit is {MAX_HOSTS}"); }
        Ok((a..=b).map(|n| if v4 { Ipv4Addr::from(n as u32).into() } else { Ipv6Addr::from(n).into() }).collect())
    }
}

fn number(ip: IpAddr) -> u128 { match ip { IpAddr::V4(i) => u32::from(i).into(), IpAddr::V6(i) => i.into() } }

/// Parse an address. `::ffff:10.0.0.1` is another way to write 10.0.0.1, and must not slip past --exclude as one.
fn address(s: &str) -> Option<IpAddr> { s.parse().ok().map(|ip: IpAddr| ip.to_canonical()) }

/// An address, `10.0.0.0/24`, `10.0.0.1-50` or `10.0.0.1-10.0.1.9`. `None` means that it must be a name.
fn block(s: &str) -> Result<Option<Block>> {
    if let Some(ip) = address(s) { return Ok(Some(Block { first: ip, last: ip })); }
    if let Some((base, bits)) = s.split_once('/') {
        let base: IpAddr = base.parse().map_err(|_| anyhow!("{s}: only addresses can have a prefix length"))?;
        let width = if base.is_ipv4() { 32 } else { 128 };
        let bits: u32 = bits.parse().ok().filter(|b| *b <= width).ok_or_else(|| anyhow!("{s}: bad prefix length"))?;
        let host = u128::MAX.checked_shr(128 - width + bits).unwrap_or(0);
        let (a, b) = (number(base) & !host, number(base) | host);
        let ip = |n: u128| -> IpAddr { if width == 32 { Ipv4Addr::from(n as u32).into() } else { Ipv6Addr::from(n).into() } };
        return Ok(Some(Block { first: ip(a), last: ip(b) }));
    }
    // A name can have a dash too, so the first part has to be an address.
    let Some((first, end)) = s.split_once('-').and_then(|(a, b)| Some((address(a)?, b))) else { return Ok(None) };
    let last = match (first, end.parse::<u8>()) {
        (IpAddr::V4(f), Ok(n)) => { let [a, b, c, _] = f.octets(); Ipv4Addr::new(a, b, c, n).into() }
        _ => address(end).filter(|l| l.is_ipv4() == first.is_ipv4()).ok_or_else(|| anyhow!("{s}: bad range"))?,
    };
    if last < first { bail!("{s}: range is backwards"); }
    Ok(Some(Block { first, last }))
}

fn expand(s: &str) -> Result<Option<Vec<IpAddr>>> {
    let Some(b) = block(s)? else { return Ok(None) };
    let mut ips = b.ips().with_context(|| s.to_string())?;
    // Leave out the network and broadcast addresses where they exist.
    if s.contains('/') && b.first.is_ipv4() && ips.len() > 2 { ips.pop(); ips.remove(0); }
    Ok(Some(ips))
}

/// All addresses of a name, IPv4 first.
async fn resolve(name: &str) -> Result<Vec<SocketAddr>> {
    // Nothing can cancel the system's lookup. On a thread of its own, it at least does not hold up the exit.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let host = name.to_string();
    std::thread::Builder::new().spawn(move || { let _ = tx.send((host.as_str(), 0).to_socket_addrs().map(Vec::from_iter)); })?;
    let mut a = tokio::select! {
        r = timeout(Duration::from_secs(15), rx) => r.map_err(|_| anyhow!("the resolver does not answer"))???,
        _ = stop::wait() => bail!("stopped"),
    };
    a.sort_by_key(SocketAddr::is_ipv6);
    if a.is_empty() { bail!("it has no address"); }
    Ok(a)
}

/// Read `@file` lists: any number of targets per line, comments start with `#`.
fn specs(args: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for s in args {
        let Some(f) = s.strip_prefix('@') else { out.push(s.trim().to_string()); continue };
        let text = std::fs::read(f).with_context(|| format!("cannot read {f}"))?;
        let text = String::from_utf8_lossy(&text);
        out.extend(text.trim_start_matches('\u{feff}').lines().flat_map(|l| l.split('#').next().unwrap_or("").split_whitespace()).map(String::from));
    }
    Ok(out)
}

/// Accepts IPs, hostnames, CIDR blocks, ranges and `@file` lists.
pub async fn parse_targets(args: &[String]) -> Result<Vec<Target>> {
    // By position in the list, because names are looked up at the same time.
    let mut found: BTreeMap<usize, Vec<Target>> = BTreeMap::new();
    let (mut names, sem, mut total) = (tokio::task::JoinSet::new(), Arc::new(Semaphore::new(32)), 0);
    for (i, s) in specs(args)?.into_iter().enumerate() {
        if s.is_empty() { bail!("a target is empty"); }
        if let Some(ips) = expand(&s)? {
            total += ips.len();
            found.insert(i, ips.into_iter().map(|ip| Target { ip, scope: 0, name: None }).collect());
        } else {
            total += 1;
            let sem = sem.clone();
            names.spawn(async move { let _p = sem.acquire().await; (i, resolve(&s).await, s) });
        }
        if total > MAX_HOSTS { bail!("too many hosts (limit {MAX_HOSTS})"); }
    }
    while let Some(r) = names.join_next().await {
        match r {
            Ok((i, Ok(a), name)) => if let Some(a) = a.first() {
                let scope = if let SocketAddr::V6(a) = a { a.scope_id() } else { 0 };
                // "fe80::1%eth0" is an address, not a name to put into URLs and Host headers.
                found.insert(i, vec![Target { ip: a.ip().to_canonical(), scope, name: (!name.contains('%')).then_some(name) }]);
            },
            // One stale name must not stop the scan of everything else.
            Ok((_, Err(e), name)) => ui::warn(&format!("skipping {}: {}", ui::clean(&name), ui::clean(&format!("{e:#}")))),
            Err(_) => {}
        }
    }
    let (mut out, mut at, mut twice): (Vec<Target>, HashMap<_, usize>, Vec<String>) = Default::default();
    for t in found.into_values().flatten() {
        let first = *at.entry((t.ip, t.scope)).or_insert(out.len());
        let Some(known) = out.get_mut(first) else { out.push(t); continue };
        match (&known.name, t.name) {
            (Some(k), Some(n)) if !k.eq_ignore_ascii_case(&n) => twice.push(format!("{n} is at the same address as {k}")),
            // A name says more than the bare address.
            (None, n) => known.name = n,
            _ => {}
        }
    }
    if !twice.is_empty() {
        let more = if twice.len() > 3 { format!(" and {} more like this", twice.len() - 3) } else { String::new() };
        ui::info(&ui::clean(&format!("scanned once: {}{more}", twice[..twice.len().min(3)].join(", "))));
    }
    if out.is_empty() { bail!("no targets"); }
    Ok(out)
}

/// What must not be touched, in the same syntax as targets.
#[derive(Default, Debug)]
pub struct Exclude { blocks: Vec<Block>, names: Vec<String> }

impl Exclude {
    pub async fn new(args: &[String]) -> Result<Self> {
        let mut x = Self::default();
        let split: Vec<String> = args.iter().flat_map(|a| a.split(',')).map(String::from).collect();
        for s in specs(&split)?.into_iter().filter(|s| !s.is_empty()) {
            if let Some(b) = block(&s)? { x.blocks.push(b); continue; }
            // Going on without knowing what to spare could hit the one host that is off limits.
            let all = resolve(&s).await.with_context(|| format!("cannot resolve {s}, which is to be excluded"))?;
            x.blocks.extend(all.iter().map(|a| a.ip().to_canonical()).map(|ip| Block { first: ip, last: ip }));
            x.names.push(s.to_lowercase());
        }
        Ok(x)
    }
    pub fn holds(&self, t: &Target) -> bool {
        self.blocks.iter().any(|b| b.holds(t.ip)) || t.name.as_ref().is_some_and(|n| self.names.contains(&n.to_lowercase()))
    }
}

/// Decides when the next connection may start.
///
/// Starting everything at once overflows the queue of the slowest link on the way and the lost
/// packets look like firewalled ports. So the supply is small and refills at a modest pace, and every
/// answer, proof that the path keeps up, allows one more. With a fixed rate only the clock counts.
pub struct Gate { permits: Semaphore, fixed: bool }

impl Gate {
    pub fn new(rate: Option<u32>, concurrency: usize) -> Arc<Self> {
        let per_sec = rate.map_or((concurrency * 4).clamp(5_000, 1_000_000) as f64, |r| f64::from(r.max(1)));
        // What may pile up while nobody asks. It must cover the time between two refills.
        let burst = if rate.is_some() { (per_sec * 0.02).ceil() as usize } else { 128.max((per_sec * 0.02) as usize) };
        let gate = Arc::new(Self { permits: Semaphore::new(burst), fixed: rate.is_some() });
        let weak = Arc::downgrade(&gate);
        tokio::spawn(async move {
            let (mut last, mut due) = (Instant::now(), 0.0);
            loop {
                sleep(Duration::from_secs_f64((1.0 / per_sec).clamp(0.002, 1.0))).await;
                let Some(g) = weak.upgrade() else { return };
                let now = Instant::now();
                due += (now - last).as_secs_f64() * per_sec;
                last = now;
                let n = due as usize;
                due -= n as f64;
                g.permits.add_permits(n.min(burst.saturating_sub(g.permits.available_permits())));
            }
        });
        gate
    }
    /// Wait for a turn.
    pub async fn pass(&self) { if let Ok(p) = self.permits.acquire().await { p.forget(); } }
    /// Something came back.
    pub fn answered(&self) { if !self.fixed && self.permits.available_permits() < 1024 { self.permits.add_permits(1); } }
}

/// Start a TCP connection to exactly this address.
pub async fn dial(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let s = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    #[cfg(windows)]
    windows::fail_fast(&s);
    s.connect(addr).await
}

/// The time to give a connection that the user limited to `wait`.
pub fn patience(wait: Duration) -> Duration {
    // Windows reports a refused port only after two seconds unless told otherwise.
    #[cfg(windows)]
    if !windows::fails_fast() { return wait.max(Duration::from_millis(2500)); }
    wait
}

/// Raise the open-file limit and return how many sockets can safely be in flight.
pub fn socket_budget(want: usize) -> usize {
    #[cfg(unix)]
    unsafe {
        let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
            l.rlim_cur = l.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut l);
            return want.min((l.rlim_cur as usize).saturating_sub(64)).max(1);
        }
    }
    want.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn strings(s: &[&str]) -> Vec<String> { s.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn hosts() {
        let n = |s: &str| expand(s).unwrap().unwrap().len();
        assert_eq!((n("10.0.0.0/24"), n("10.0.0.0/31"), n("10.0.0.1/32"), n("10.0.0.5-9")), (254, 2, 1, 5));
        assert_eq!((n("10.0.0.250-10.0.1.4"), n("fd00::/120"), n("fd00::1-fd00::5"), n("10.0.0.0/16")), (11, 256, 5, 65_534));
        assert_eq!(expand("10.0.0.77/30").unwrap().unwrap()[0].to_string(), "10.0.0.77");
        assert!(expand("10.0.0.0/8").is_err() && expand("example-1.com").unwrap().is_none() && expand("::/0").is_err());
        for bad in ["10.0.0.9-3", "10.0.0.0/33", "a.b/24", "10.0.0.1-x", "10.0.0.1-::1"] { assert!(expand(bad).is_err(), "{bad}"); }
    }

    #[tokio::test]
    async fn a_dead_name_does_not_stop_the_rest() {
        let f = std::env::temp_dir().join(format!("pincer-hosts-{}.txt", std::process::id()));
        std::fs::write(&f, "# lab\n127.0.0.9 127.0.0.8 # two\n\nno-such-host.invalid\n127.0.0.9\n").unwrap();
        let t = parse_targets(&[format!("@{}", f.display())]).await.unwrap();
        let _ = std::fs::remove_file(&f);
        assert_eq!(t.iter().map(|t| t.ip.to_string()).collect::<Vec<_>>(), ["127.0.0.9", "127.0.0.8"]);
        assert!(parse_targets(&strings(&["no-such-host.invalid"])).await.is_err());
        assert_eq!(parse_targets(&strings(&["127.0.0.1", ""])).await.unwrap_err().to_string(), "a target is empty");
        // The name is kept, wherever it stands.
        for order in [["127.0.0.1", "localhost"], ["localhost", "127.0.0.1"]] {
            let t = parse_targets(&strings(&order)).await.unwrap();
            assert_eq!(t.iter().filter(|t| t.ip.is_ipv4()).map(|t| t.name.as_deref()).collect::<Vec<_>>(), [Some("localhost")]);
        }
    }

    #[tokio::test]
    async fn excludes() {
        let x = Exclude::new(&strings(&["10.0.0.0/8,192.168.1.5", "fd00::/16"])).await.unwrap();
        let t = |s: &str| Target { ip: s.parse().unwrap(), scope: 0, name: None };
        assert!(x.holds(&t("10.0.0.0")) && x.holds(&t("10.255.255.255")) && x.holds(&t("192.168.1.5")) && x.holds(&t("fd00::9")));
        assert_eq!(expand("::ffff:10.0.0.7").unwrap().unwrap(), [t("10.0.0.7").ip]);
        assert!(!x.holds(&t("11.0.0.0")) && !x.holds(&t("192.168.1.6")) && !x.holds(&t("::a00:1")));
        assert!(Exclude::new(&strings(&["no-such-host.invalid"])).await.is_err());
    }

    #[test]
    fn link_local_keeps_its_interface() {
        let t = Target { ip: "fe80::1".parse().unwrap(), scope: 3, name: None };
        assert!(matches!(t.addr(80), SocketAddr::V6(a) if a.scope_id() == 3));
    }

    #[tokio::test]
    async fn a_fixed_rate_is_kept() {
        let (g, t) = (Gate::new(Some(200), 1500), Instant::now());
        for _ in 0..60 { g.pass().await; g.answered(); }
        let ms = t.elapsed().as_millis();
        assert!((250..900).contains(&ms), "60 at 200/s took {ms} ms");
    }
}

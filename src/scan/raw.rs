//! The half-open scan in place of ordinary connections.
use super::ScanArgs;
use super::sweep::{HostState, State, Swept, knock};
use crate::net::{Gate, Target};
use anyhow::{Result, bail};

#[cfg(not(target_os = "linux"))]
pub fn check() -> Result<()> { bail!("--syn works on Linux only") }
#[cfg(not(target_os = "linux"))]
pub async fn discover(targets: Vec<Target>, _: &ScanArgs) -> Result<Vec<Target>> { Ok(targets) }
#[cfg(not(target_os = "linux"))]
pub async fn sweep(_: &[HostState], _: &[u16], _: &ScanArgs, _: &Gate) -> Result<(Swept, Vec<String>)> { check().map(|()| Default::default()) }

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::{stop, syn};
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use std::sync::atomic::Ordering::Relaxed;
    use std::time::Duration;

    pub fn check() -> Result<()> {
        if syn::available() { return Ok(()); }
        bail!("--syn needs root, or the right to use raw sockets: sudo setcap cap_net_raw+ep PATH_TO_PINCER")
    }

    pub async fn discover(targets: Vec<Target>, a: &ScanArgs) -> Result<Vec<Target>> {
        let ips: Vec<IpAddr> = targets.iter().map(|t| t.ip).collect();
        let up: HashSet<IpAddr> = syn::discover(&ips, Duration::from_millis(a.timeout), a.max_rate).await?.into_iter().collect();
        Ok(targets.into_iter().filter(|t| up.contains(&t.ip)).collect())
    }

    /// The open ports, and a guess at the operating system of every host.
    pub async fn sweep(hosts: &[HostState], ports: &[u16], a: &ScanArgs, gate: &Gate) -> Result<(Swept, Vec<String>)> {
        let ips: Vec<IpAddr> = hosts.iter().map(|h| h.t.ip).collect();
        let o = syn::SynOpts { rate: a.max_rate, retries: a.retries, max_wait: Duration::from_millis(a.timeout), progress: true };
        let found: HashMap<IpAddr, syn::HostScan> = syn::sweep(&ips, ports, &o).await?.into_iter().map(|h| (h.ip, h)).collect();
        let (mut swept, mut os) = (Swept::default(), vec![String::new(); hosts.len()]);
        for (i, h) in hosts.iter().enumerate() {
            // Two names for one address share the result.
            let Some(f) = found.get(&h.t.ip) else { continue };
            h.closed.store(f.closed, Relaxed);
            h.filtered.store(f.filtered, Relaxed);
            swept.open.extend(f.open.iter().map(|p| (i, *p)));
            os[i] = f.os.clone();
            // Service detection goes by the round-trip time, which one connection tells.
            if let Some(p) = f.open.first() && !a.no_service && !stop::requested() {
                let (state, rtt) = knock(h.t.addr(*p), Duration::from_millis(a.timeout), gate).await;
                if state == State::Open { h.learn(rtt); }
            }
        }
        Ok((swept, os))
    }
}

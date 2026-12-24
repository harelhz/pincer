//! Which hosts are up: ICMP echo where the system lets us, then TCP.
use super::sweep::{State, knock};
use crate::net::{Gate, Target};
use crate::{stop, ui};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::sleep;

const KNOCKS: [u16; 10] = [80, 443, 22, 445, 3389, 135, 53, 8080, 21, 25];

/// The targets that answer in any way.
pub async fn discover(targets: Vec<Target>, wanted: &[u16], wait: Duration, budget: usize, gate: &Arc<Gate>) -> Vec<Target> {
    let pb = ui::bar(targets.len() as u64, "host discovery");
    let (v6, v4): (Vec<_>, Vec<_>) = targets.iter().map(|t| t.addr(0)).partition(SocketAddr::is_ipv6);
    let mut pings = JoinSet::new();
    // Packets to local addresses that nobody has stay in the socket for seconds, so each socket gets only a few hosts.
    let part = (targets.len() / (budget / 2).max(1)).max(100);
    for hosts in v4.chunks(part).chain(v6.chunks(part)) {
        let (hosts, gate) = (hosts.to_vec(), gate.clone());
        pings.spawn(async move { ping(&hosts, &gate).await.unwrap_or_default() });
    }
    let echoed: HashSet<IpAddr> = pings.join_all().await.into_iter().flatten().collect();
    let mut up: Vec<bool> = targets.iter().map(|t| echoed.contains(&t.ip)).collect();
    pb.set_position(echoed.len() as u64);

    let stopped = stop::wait();
    tokio::pin!(stopped);
    // Packets get lost, so silent hosts are asked a second time.
    'passes: for pass in 0..2 {
        let silent: Vec<usize> = (0..up.len()).filter(|&i| !up[i]).collect();
        // Ten more for each of tens of thousands of dead addresses would take too long.
        let few = pass == 0 || silent.len() <= 1024;
        let mut knocks = KNOCKS[..if few { KNOCKS.len() } else { 4 }].to_vec();
        // The ports asked for may be the only ones that a firewall lets through.
        if wanted.len() <= 20 { knocks.extend(wanted.iter().filter(|p| !KNOCKS.contains(p))); }
        let par = (budget / knocks.len()).clamp(1, 512);
        let (knocks, sem) = (Arc::new(knocks), Arc::new(Semaphore::new(par)));
        let mut set = JoinSet::new();
        for i in silent {
            let (t, knocks, sem, gate) = (targets[i].clone(), knocks.clone(), sem.clone(), gate.clone());
            set.spawn(async move { let _p = sem.acquire().await; alive(&t, &knocks, wait, &gate).await.then_some(i) });
        }
        loop {
            tokio::select! {
                r = set.join_next() => match r {
                    Some(Ok(Some(i))) => { up[i] = true; pb.inc(1); }
                    Some(_) => {}
                    None => break,
                },
                _ = &mut stopped => break 'passes,
            }
        }
    }
    pb.finish_and_clear();
    targets.into_iter().zip(up).filter_map(|(t, up)| up.then_some(t)).collect()
}

async fn alive(t: &Target, ports: &[u16], wait: Duration, gate: &Arc<Gate>) -> bool {
    let mut set = JoinSet::new();
    for &p in ports {
        let (addr, gate) = (t.addr(p), gate.clone());
        set.spawn(async move { knock(addr, wait, &gate).await.0 });
    }
    while let Some(r) = set.join_next().await {
        if matches!(r, Ok(State::Open | State::Closed)) { return true; }
    }
    false
}

const TOKEN: &[u8] = b"pincer echo test";

fn echo_request(v6: bool) -> Vec<u8> {
    let mut m = [&[if v6 { 128 } else { 8 }, 0, 0, 0, 0x13, 0x37, 0, 1], TOKEN].concat();
    // Linux fills in the checksum, others want it from us. For IPv6 the system always does it.
    if !v6 {
        let sum: u32 = m.chunks(2).map(|c| u32::from(c[0]) << 8 | c.get(1).map_or(0, |b| u32::from(*b))).sum();
        let sum = !(((sum & 0xffff) + (sum >> 16)) as u16);
        m[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    m
}

/// Echo requests through a socket that needs no privileges. `None` if the system does not offer one.
async fn ping(to: &[SocketAddr], gate: &Gate) -> Option<HashSet<IpAddr>> {
    let v6 = to.first()?.is_ipv6();
    let (domain, proto) = if v6 { (Domain::IPV6, Protocol::ICMPV6) } else { (Domain::IPV4, Protocol::ICMPV4) };
    let s = Socket::new(domain, Type::DGRAM, Some(proto)).ok()?;
    s.set_nonblocking(true).ok()?;
    let _ = s.set_recv_buffer_size(1 << 20);
    let s = UdpSocket::from_std(s.into()).ok()?;
    let (msg, wanted): (_, HashSet<IpAddr>) = (echo_request(v6), to.iter().map(SocketAddr::ip).collect());
    let (mut up, mut buf) = (HashSet::new(), [0u8; 512]);
    for _ in 0..2 {
        let left: Vec<_> = to.iter().filter(|a| !up.contains(&a.ip())).collect();
        let send = async {
            for a in left { gate.pass().await; let _ = s.send_to(&msg, a).await; }
            sleep(Duration::from_millis(400)).await;
        };
        tokio::pin!(send);
        while up.len() < wanted.len() {
            tokio::select! {
                _ = &mut send => break,
                r = s.recv_from(&mut buf) => match r {
                    Ok((n, from)) => if wanted.contains(&from.ip()) && buf[..n].windows(TOKEN.len()).any(|w| w == TOKEN) { up.insert(from.ip()); gate.answered(); },
                    Err(_) => sleep(Duration::from_millis(1)).await, // an ICMP error for one of the hosts
                },
                _ = stop::wait() => return Some(up),
            }
        }
    }
    Some(up)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_checksum() {
        let m = echo_request(false);
        let sum: u32 = m.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(c[1])).sum();
        assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff);
        assert_eq!(echo_request(true)[..4], [128, 0, 0, 0]);
    }

    #[tokio::test]
    async fn localhost_echoes_if_the_system_allows_it() {
        let gate = Gate::new(None, 100);
        if let Some(up) = ping(&["127.0.0.1:0".parse().unwrap(), "127.0.0.7:0".parse().unwrap()], &gate).await { assert_eq!(up.len(), 2); }
    }
}

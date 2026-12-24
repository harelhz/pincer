//! The port sweep: fast first, then again for whatever may have been lost on the way.
use crate::net::{self, Gate, Target};
use crate::{stop, ui};
use std::io::ErrorKind::{AddrNotAvailable, ConnectionRefused, ConnectionReset};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

/// Silent ports remembered for later rounds, which bounds the memory of huge scans.
const KEEP: usize = 4_000_000;
/// After this time the system sends a SYN again by itself.
const RESEND: Duration = Duration::from_millis(990);

pub struct HostState { pub t: Target, srtt: AtomicU64, var: AtomicU64, pub closed: AtomicUsize, pub filtered: AtomicUsize, pub unreachable: AtomicUsize }

impl HostState {
    pub fn new(t: Target) -> Self { Self { t, srtt: 0.into(), var: 0.into(), closed: 0.into(), filtered: 0.into(), unreachable: 0.into() } }

    /// Smoothed round-trip time, zero while nothing has answered.
    pub fn rtt(&self) -> Duration { Duration::from_micros(self.srtt.load(Relaxed)) }

    pub fn learn(&self, rtt: Duration) {
        let r = (rtt.as_micros() as u64).max(1);
        let s = self.srtt.load(Relaxed);
        if s == 0 {
            self.var.store(r / 2, Relaxed);
            self.srtt.store(r, Relaxed);
        } else {
            self.var.store((self.var.load(Relaxed) * 3 + s.abs_diff(r)) / 4, Relaxed);
            self.srtt.store((s * 7 + r) / 8, Relaxed);
        }
    }
    fn wait(&self, max: Duration) -> Duration {
        match self.srtt.load(Relaxed) {
            0 => max,
            s => Duration::from_micros(s * 2 + self.var.load(Relaxed) * 6).max(Duration::from_millis(300)).min(max),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    Open,
    Closed,
    /// An error came back: no route, or a firewall that says so.
    Unreachable,
    Silent,
}

/// One connection attempt, repeated only when this machine is out of sockets.
pub async fn knock(addr: SocketAddr, wait: Duration, gate: &Gate) -> (State, Duration) {
    static STARVED: Once = Once::new();
    for busy in 1..=20 {
        gate.pass().await;
        let t = Instant::now();
        let st = match timeout(net::patience(wait), net::dial(addr)).await {
            Ok(Ok(s)) => {
                // Scanning localhost can connect a socket to itself; that is not a listener.
                let own = s.local_addr().ok() == s.peer_addr().ok();
                // Close with RST so that big scans do not leave thousands of TIME_WAIT sockets.
                let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
                if own { State::Closed } else { State::Open }
            }
            Ok(Err(e)) => match e.kind() {
                ConnectionRefused | ConnectionReset => State::Closed,
                // No file descriptors, buffers or local ports left on Linux, macOS or Windows.
                k if k == AddrNotAvailable || matches!(e.raw_os_error(), Some(23 | 24 | 55 | 105 | 10024 | 10055)) => {
                    sleep(Duration::from_millis(50 * busy)).await;
                    continue;
                }
                _ => State::Unreachable,
            },
            Err(_) => State::Silent,
        };
        if matches!(st, State::Open | State::Closed) { gate.answered(); }
        return (st, t.elapsed());
    }
    STARVED.call_once(|| ui::warn("this machine runs out of sockets, so results are incomplete; try a lower --concurrency"));
    (State::Silent, Duration::ZERO)
}

pub struct Plan { pub budget: usize, pub retries: u32, pub max: Duration, pub gate: Arc<Gate> }

/// (host index, port) of every open port, and of those that stayed silent.
#[derive(Default)]
pub struct Swept { pub open: Vec<(usize, u16)>, pub silent: Vec<(usize, u16)> }

enum Event { Open(usize, u16), Silent(usize, u16) }

struct Round {
    hosts: Arc<Vec<HostState>>,
    ports: Arc<Vec<u16>>,
    /// The silent ones of the last round; `None` in the first round, which covers everything.
    again: Option<Vec<(usize, u16)>>,
    total: usize,
    next: AtomicUsize,
    /// Answers to the first packet, and those that took more than one.
    first: AtomicUsize,
    late: AtomicUsize,
    retries: u32,
    max: Duration,
    gate: Arc<Gate>,
    pb: indicatif::ProgressBar,
}

impl Round {
    async fn work(&self, tx: &mpsc::UnboundedSender<Event>) {
        loop {
            let i = self.next.fetch_add(1, Relaxed);
            if i >= self.total || stop::requested() { return; }
            // Interleave hosts so that no single one takes the whole burst.
            let (h, port) = match &self.again { Some(l) => l[i], None => (i % self.hosts.len(), self.ports[i / self.hosts.len()]) };
            let host = &self.hosts[h];
            let first = self.again.is_none();
            for tries in 0..=self.retries {
                // A forwarded port can be much slower than the refusals that the estimate is made of,
                // so later rounds give it all the time there is.
                let (st, d) = knock(host.t.addr(port), if first { host.wait(self.max) } else { self.max }, &self.gate).await;
                if matches!(st, State::Open | State::Closed) {
                    let resent = d > RESEND && !host.rtt().is_zero() && host.rtt() < RESEND / 2;
                    if !resent { host.learn(d); }
                    if tries == 0 && !resent { &self.first } else { &self.late }.fetch_add(1, Relaxed);
                    if !first { host.filtered.fetch_sub(1, Relaxed); }
                    if st == State::Closed { host.closed.fetch_add(1, Relaxed); } else { let _ = tx.send(Event::Open(h, port)); }
                    break;
                }
                if tries < self.retries { continue; }
                if first { host.filtered.fetch_add(1, Relaxed); }
                // An error is an answer too, so there is no point in asking once more.
                if st == State::Unreachable { host.unreachable.fetch_add(1, Relaxed); } else { let _ = tx.send(Event::Silent(h, port)); }
            }
            self.pb.inc(1);
        }
    }

    /// Returns the ports that stayed silent. Stops early, with what is known, when the user asks for it.
    async fn run(self: &Arc<Self>, width: usize, what: &str, open: &mut Vec<(usize, u16)>) -> Vec<(usize, u16)> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut set = JoinSet::new();
        for _ in 0..width.min(self.total) {
            let (me, tx) = (self.clone(), tx.clone());
            set.spawn(async move { me.work(&tx).await });
        }
        drop(tx);
        let mut silent = Vec::new();
        let stopped = stop::wait();
        tokio::pin!(stopped);
        loop {
            let e = tokio::select! {
                biased;
                e = rx.recv() => e,
                _ = &mut stopped => { set.shutdown().await; None }
            };
            match e {
                Some(Event::Open(h, p)) => { open.push((h, p)); self.pb.set_message(format!("{what}, {} open", open.len())); }
                Some(Event::Silent(h, p)) => if silent.len() < KEEP { silent.push((h, p)); },
                None => break,
            }
        }
        while let Ok(e) = rx.try_recv() { if let Event::Open(h, p) = e { open.push((h, p)); } }
        self.pb.finish_and_clear();
        silent
    }
}

/// Find the open ports. Silent ones are asked again in slower rounds for as long as answers are evidently getting lost.
pub async fn sweep(hosts: &Arc<Vec<HostState>>, ports: &Arc<Vec<u16>>, p: &Plan) -> Swept {
    let mut out = Swept::default();
    let (mut width, mut again, mut loss, mut answers) = (p.budget, None, 0.0f64, 0);
    let ms = p.max.as_millis() as usize;
    for n in 0..6 {
        let total = again.as_ref().map_or(hosts.len().saturating_mul(ports.len()), Vec::len);
        let what = if n == 0 { "port scan" } else { "asking silent ports again" };
        let r = Arc::new(Round {
            hosts: hosts.clone(), ports: ports.clone(), again, total, next: 0.into(), first: 0.into(), late: 0.into(),
            retries: if n == 0 { p.retries } else { 0 }, max: p.max, gate: p.gate.clone(), pb: ui::bar(total as u64, what),
        });
        out.silent = r.run(width, what, &mut out.open).await;
        let (first, late) = (r.first.load(Relaxed), r.late.load(Relaxed));
        answers += first + late;
        // What only a repetition brought to light tells how much gets lost.
        let found = if n == 0 { late } else { first + late };
        loss = loss.max(found as f64 / answers.max(1) as f64);
        let missing = if n == 0 { loss.powi(p.retries as i32 + 1) * answers as f64 } else { loss * found as f64 };
        // One more look is cheap when it takes two seconds. The first finds what is only slow, and on a link that
        // loses packets others follow until hardly anything can be left.
        let quick = out.silent.len().saturating_mul(ms) <= width * 2000 && (n == 0 || missing > 0.01);
        if out.silent.is_empty() || stop::requested() || (missing < 1.0 && !quick) { break; }
        // Slow down after losses, but let no round take much longer than 15 seconds.
        if missing >= 1.0 { width = (width / 4).max(32).max(out.silent.len().saturating_mul(ms) / 15_000).min(p.budget); }
        out.silent.sort_unstable_by_key(|&(h, p)| (p, h));
        again = Some(std::mem::take(&mut out.silent));
    }
    out.open.sort_unstable();
    out.open.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_follow_the_round_trip() {
        let (h, max) = (HostState::new(Target { ip: "10.0.0.1".parse().unwrap(), scope: 0, name: None }), Duration::from_millis(1500));
        assert_eq!(h.wait(max), max);
        for _ in 0..50 { h.learn(Duration::from_millis(10)); }
        assert_eq!(h.wait(max), Duration::from_millis(300));
        for _ in 0..50 { h.learn(Duration::from_millis(400)); }
        assert!(h.wait(max) > Duration::from_millis(790) && h.wait(max) <= max);
    }

    #[tokio::test]
    async fn states() {
        let gate = Gate::new(None, 100);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        assert_eq!(knock(addr, Duration::from_secs(1), &gate).await.0, State::Open);
        drop(l);
        assert_eq!(knock(addr, Duration::from_secs(1), &gate).await.0, State::Closed);
    }
}

//! Half-open (SYN) scanner and host discovery on raw sockets, like `nmap -sS`
//! and `nmap -sn`. Needs root or CAP_NET_RAW.
//!
//! One blocking thread owns a scan: it sends through a raw IP socket, so the
//! kernel does routing and ARP, and listens on a packet socket behind a BPF
//! filter, so a local firewall cannot hide replies and lost ones are counted.
//! No connection is ever completed: the kernel does not know about our probes
//! and resets every SYN/ACK by itself.
use crate::{stop, ui};
use anyhow::{Context, Result, bail};
use indicatif::{ProgressBar, ProgressStyle};
use socket2::{Domain, Protocol, SockAddr, SockFilter, Socket, Type};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// Source ports we reserve. Every attempt at a port uses the next one, so a
/// reply names the attempt it answers; the upper half carries feedback pings.
const SLOTS: u16 = 16;
const TRIES: u16 = SLOTS / 2;
/// Most probes in flight to one host.
const MAX_WINDOW: f64 = 4096.0;
/// Packets per second shared by all hosts that never answered. Nothing tells us
/// whether such a path keeps up, so this stays below 7 Mbit/s.
const BLIND_RATE: f64 = 10_000.0;
/// Per-port records held at once (12 bytes each); further hosts wait their turn.
const MAX_PROBES: usize = 4_000_000;
/// Verification passes that find next to nothing before we give up on a lossy host.
const MAX_PASSES: u8 = 10;
/// Verification stops when fewer ports than this are expected to be missing from the whole scan.
const DOUBT: f64 = 0.002;
/// Tried first, as they answer most often. For the same reason they are no fair sample.
const POPULAR: [u16; 10] = [80, 443, 22, 445, 3389, 21, 25, 53, 135, 8080];
/// Shortest time to wait for an answer, in µs, however fast the host is.
const MIN_WAIT: u64 = 100_000;
/// Addresses of one network that may be without an answer at a time. The last router
/// remembers each of them while it looks for the owner, for `ARP_SPAN` µs. When its
/// table is full (1024 entries on Linux), it drops packets to live hosts as well.
const MAX_SILENT: usize = 700;
const ARP_SPAN: u64 = 3_200_000;

#[derive(Clone, Debug)]
pub struct SynOpts {
    /// Upper limit in packets per second; `None` lets every host find its own pace,
    /// with at most 10,000 for all hosts together that do not answer at all.
    pub rate: Option<u32>,
    /// Extra attempts for silent ports. Lossy hosts get more by themselves.
    pub retries: u32,
    /// Longest time to wait for an answer (shrinks automatically on fast hosts).
    pub max_wait: Duration,
    pub progress: bool,
}

impl Default for SynOpts {
    fn default() -> Self { Self { rate: None, retries: 1, max_wait: Duration::from_secs(1), progress: true } }
}

/// Ordered by strength of evidence: a SYN/ACK outweighs a RST, a RST outweighs an ICMP error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PortState { Open, Closed, Filtered }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostScan {
    pub ip: IpAddr,
    pub open: Vec<u16>,
    pub closed: usize,
    /// Refused by a firewall, or silent after every attempt.
    pub filtered: usize,
    /// Cautious guess such as "probably Linux"; empty when unsure.
    pub os: String,
}

/// Can we open raw sockets (root or CAP_NET_RAW)?
pub fn available() -> bool { Wire::open(false, 32_768).is_ok() }

/// Scan every port of every target. Results come in target order; after Ctrl-C
/// they cover what was tested so far, without the hosts that never had a turn.
pub async fn sweep(targets: &[IpAddr], ports: &[u16], o: &SynOpts) -> Result<Vec<HostScan>> {
    let (targets, ports, o) = (targets.to_vec(), ports.to_vec(), o.clone());
    offload(move |halt| Ok(Engine::new(&targets, &ports, &o, halt)?.run())).await
}

/// Find hosts that are up: ARP on the local network, otherwise ICMP echo and
/// timestamp, SYN to 443 and ACK to 80. Asks twice, waiting up to `wait` each time.
/// Behind a router, large networks take a second for every 200 addresses (see `MAX_SILENT`).
/// `rate` is a limit in packets per second, as in `SynOpts`.
pub async fn discover(targets: &[IpAddr], wait: Duration, rate: Option<u32>) -> Result<Vec<IpAddr>> {
    let targets = targets.to_vec();
    offload(move |halt| find(&targets, wait, rate, &halt)).await
}

/// Tells a scan thread to end, on Ctrl-C or when its future is dropped.
struct Halt(Arc<AtomicBool>);
impl Halt { fn now(&self) -> bool { self.0.load(Relaxed) || stop::requested() } }

async fn offload<T: Send + 'static>(job: impl FnOnce(Halt) -> Result<T> + Send + 'static) -> Result<T> {
    struct Guard(Arc<AtomicBool>);
    impl Drop for Guard { fn drop(&mut self) { self.0.store(true, Relaxed); } }
    let guard = Guard(Arc::default());
    let halt = Halt(guard.0.clone());
    tokio::task::spawn_blocking(move || job(halt)).await.context("the scan thread died")?
}

// ---------------------------------------------------------------- packets out

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

struct Packet { buf: [u8; 128], len: usize }

fn sum(bytes: &[u8]) -> u32 {
    bytes.chunks(2).map(|c| u32::from(c[0]) << 8 | c.get(1).map_or(0, |b| u32::from(*b))).sum()
}

/// Internet checksum (RFC 1071) of a sum of 16-bit words.
fn fold(mut s: u32) -> u16 {
    while s > 0xffff { s = (s & 0xffff) + (s >> 16); }
    !(s as u16)
}

/// Put `body` (at most 88 bytes) into an IP packet and fill in its checksum at offset `at`.
fn packet(src: IpAddr, dst: IpAddr, proto: i32, body: &[u8], at: usize) -> Packet {
    let (mut buf, n, proto) = ([0u8; 128], body.len(), proto as u8);
    let (head, pseudo) = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            buf[0] = 0x45;
            buf[2..4].copy_from_slice(&(20 + n as u16).to_be_bytes());
            buf[6] = 0x40; // don't fragment
            buf[8] = 64;
            buf[9] = proto;
            buf[12..16].copy_from_slice(&s.octets());
            buf[16..20].copy_from_slice(&d.octets());
            let c = fold(sum(&buf[..20]));
            buf[10..12].copy_from_slice(&c.to_be_bytes());
            // Only ICMP for IPv4 leaves the addresses out of its checksum.
            (20, if i32::from(proto) == libc::IPPROTO_ICMP { 0 } else { sum(&buf[12..20]) + u32::from(proto) + n as u32 })
        }
        (s, d) => {
            let six = |a: IpAddr| match a { IpAddr::V6(a) => a, IpAddr::V4(a) => a.to_ipv6_mapped() };
            buf[0] = 0x60;
            buf[4..6].copy_from_slice(&(n as u16).to_be_bytes());
            buf[6] = proto;
            buf[7] = 64;
            buf[8..24].copy_from_slice(&six(s).octets());
            buf[24..40].copy_from_slice(&six(d).octets());
            (40, sum(&buf[8..40]) + u32::from(proto) + n as u32)
        }
    };
    buf[head..head + n].copy_from_slice(body);
    let c = fold(pseudo + sum(&buf[head..head + n]));
    buf[head + at..head + at + 2].copy_from_slice(&c.to_be_bytes());
    Packet { buf, len: head + n }
}

/// A TCP packet without data. A SYN offers the usual options, because the way
/// the other side answers them tells operating systems apart.
fn tcp(src: IpAddr, dst: IpAddr, ports: (u16, u16), seq: u32, ack: u32, flags: u8) -> Packet {
    let mut t = [0u8; 40];
    t[..2].copy_from_slice(&ports.0.to_be_bytes());
    t[2..4].copy_from_slice(&ports.1.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[13] = flags;
    t[14..16].copy_from_slice(&64_240u16.to_be_bytes());
    let n = if flags == SYN {
        let mss: u16 = if dst.is_ipv6() { 1440 } else { 1460 };
        t[20..22].copy_from_slice(&[2, 4]);
        t[22..24].copy_from_slice(&mss.to_be_bytes());
        // SACK permitted, timestamp (any nonzero value will do), NOP, window scale 7.
        t[24..28].copy_from_slice(&[4, 2, 8, 10]);
        t[28..32].copy_from_slice(&(seq | 1).to_be_bytes());
        t[36..40].copy_from_slice(&[1, 3, 3, 7]);
        40
    } else { 20 };
    t[12] = (n as u8 / 4) << 4;
    packet(src, dst, libc::IPPROTO_TCP, &t[..n], 16)
}

/// Echo request, or a timestamp request (IPv4 only), carrying `cookie`.
fn icmp(src: IpAddr, dst: IpAddr, id: u16, seq: u16, cookie: u32, stamp: bool) -> Packet {
    let mut b = [0u8; 64];
    let (proto, kind, n) = match (dst, stamp) {
        (IpAddr::V6(_), _) => (libc::IPPROTO_ICMPV6, 128, 64),
        (_, false) => (libc::IPPROTO_ICMP, 8, 64),
        (_, true) => (libc::IPPROTO_ICMP, 13, 20),
    };
    b[0] = kind;
    b[4..6].copy_from_slice(&id.to_be_bytes());
    b[6..8].copy_from_slice(&seq.to_be_bytes());
    b[8..12].copy_from_slice(&cookie.to_be_bytes());
    packet(src, dst, proto, &b[..n], 2)
}

// ----------------------------------------------------------------- packets in

/// A packet that may answer one of our probes. `from` is the probed address,
/// `ours` the source port or ICMP id we used. The cookie is not checked yet.
#[derive(Debug, PartialEq)]
struct Heard { from: IpAddr, us: IpAddr, ours: u16, what: What }

#[derive(Debug, PartialEq)]
enum What {
    SynAck { port: u16, ack: u32, os: &'static str },
    Reset { port: u16, ack: u32, seq: u32 },
    /// ICMP error quoting our probe, sent by the host `by`.
    Refused { port: u16, seq: u32, code: u8, by: IpAddr },
    Pong { seq: u16, cookie: u32 },
}

fn be16(b: &[u8], at: usize) -> Option<u16> { Some(u16::from_be_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?)) }
fn be32(b: &[u8], at: usize) -> Option<u32> { Some(u32::from_be_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?)) }

/// Source, destination, protocol, TTL and payload of an IP packet. The length
/// fields are ignored: a quoted packet is cut short on purpose.
fn unwrap_ip(b: &[u8]) -> Option<(IpAddr, IpAddr, i32, u8, &[u8])> {
    match b.first()? >> 4 {
        4 => {
            let head = usize::from(b[0] & 15) * 4;
            // Later fragments carry no transport header.
            if head < 20 || be16(b, 6)? & 0x1fff != 0 { return None; }
            let a = |at| Some(IpAddr::V4(Ipv4Addr::from(be32(b, at)?)));
            Some((a(12)?, a(16)?, i32::from(*b.get(9)?), *b.get(8)?, b.get(head..)?))
        }
        6 => {
            let a = |at: usize| Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b.get(at..at + 16)?).ok()?)));
            Some((a(8)?, a(24)?, i32::from(*b.get(6)?), *b.get(7)?, b.get(40..)?))
        }
        _ => None,
    }
}

/// Checksums are not verified: on virtual links the kernel hands packets over
/// before they are filled in, and the cookie is the stronger test anyway.
fn parse(b: &[u8]) -> Option<Heard> {
    let (from, us, proto, ttl, t) = unwrap_ip(b)?;
    match proto {
        libc::IPPROTO_TCP => {
            let (port, ours, seq, ack) = (be16(t, 0)?, be16(t, 2)?, be32(t, 4)?, be32(t, 8)?);
            let flags = t.get(13)? & (SYN | RST | ACK);
            let what = if flags == SYN | ACK {
                let end = usize::from(t.get(12)? >> 4) * 4;
                let (order, scale) = options(t.get(20..end).unwrap_or(&[]));
                What::SynAck { port, ack, os: guess_os(ttl, be16(t, 14)?, &order, scale) }
            } else if flags & RST != 0 {
                What::Reset { port, ack, seq }
            } else { return None };
            Some(Heard { from, us, ours, what })
        }
        libc::IPPROTO_ICMP | libc::IPPROTO_ICMPV6 => match (proto, t.first()?) {
            (libc::IPPROTO_ICMP, 0 | 14) | (libc::IPPROTO_ICMPV6, 129) =>
                Some(Heard { from, us, ours: be16(t, 4)?, what: What::Pong { seq: be16(t, 6)?, cookie: be32(t, 8)? } }),
            (libc::IPPROTO_ICMP, 3) | (libc::IPPROTO_ICMPV6, 1) => {
                // The error quotes our packet, so source and destination trade places.
                let (src, dst, inner, _, q) = unwrap_ip(t.get(8..)?)?;
                if inner != libc::IPPROTO_TCP || src != us { return None; }
                let what = What::Refused { port: be16(q, 2)?, seq: be32(q, 4)?, code: *t.get(1)?, by: from };
                Some(Heard { from: dst, us, ours: be16(q, 0)?, what })
            }
            _ => None,
        },
        _ => None,
    }
}

/// Does this ICMP code mean that somebody refused the probe? `Some(false)` marks
/// "network/host unreachable", which can pass unless the host itself says so.
fn refusal(v6: bool, code: u8) -> Option<bool> {
    match (v6, code) {
        (false, 2 | 3 | 9 | 10 | 13) | (true, 1 | 4 | 5 | 6) => Some(true),
        (false, 0 | 1) | (true, 0 | 3) => Some(false),
        _ => None,
    }
}

/// TCP options in the order they were sent, one letter each, and the window scale:
/// `MSTNW` is MSS, SACK permitted, timestamp, NOP, window scale.
fn options(mut o: &[u8]) -> (String, u8) {
    let (mut order, mut scale) = (String::new(), 0);
    while let [kind, rest @ ..] = o {
        match kind {
            0 => { order.push('E'); break; }
            1 => { order.push('N'); o = rest; continue; }
            3 => scale = rest.get(1).copied().unwrap_or(0),
            _ => {}
        }
        order.push(match kind { 2 => 'M', 3 => 'W', 4 => 'S', 8 => 'T', _ => '?' });
        let len = rest.first().map_or(0, |l| usize::from(*l));
        match o.get(len..) { Some(next) if len >= 2 => o = next, _ => break }
    }
    (order, scale)
}

/// Guess the system behind a SYN/ACK. Every network stack writes its TCP options in
/// an order of its own. Those of Linux, XNU, FreeBSD and OpenBSD can be read in their
/// source code, and Windows and Cisco IOS are easy to recognize in any packet capture.
fn guess_os(ttl: u8, window: u16, order: &str, scale: u8) -> &'static str {
    // Routers count the TTL down from 64, 128 or 255.
    match (ttl, order) {
        // tcp_options_write(), with and without timestamps.
        (..=64, "MSTNW" | "MNNSNW") => "probably Linux",
        // The same with and without timestamps, and without window scaling.
        (65..=128, "MNWST" | "MNWNNS" | "MNNS") => "probably Windows",
        (..=64, "MNWNNTSE") if scale >= 2 => "probably macOS or iOS",
        // tcp_addoptions()
        (..=64, "MNWST") if window == u16::MAX => "probably FreeBSD or a relative",
        // syn_cache_respond()
        (..=64, "MNNSNWNNT") => "probably OpenBSD",
        (129.., "M") => "probably network gear or an embedded device",
        _ => "",
    }
}

// -------------------------------------------------------------------- sockets

/// Set an integer socket option that socket2 does not cover.
fn set(s: &Socket, level: i32, name: i32, value: i32) -> bool {
    // SAFETY: the kernel reads four bytes from an i32 that outlives the call.
    unsafe { libc::setsockopt(s.as_raw_fd(), level, name, (&raw const value).cast(), 4) == 0 }
}

/// Sleep until one of the sockets has data, but no longer than `limit` (at most 100 ms,
/// so that a stop request is noticed).
fn doze<'a>(socks: impl Iterator<Item = &'a Socket>, limit: Duration) {
    let mut fds: Vec<_> = socks.map(|s| libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
    let ms = limit.as_micros().div_ceil(1000).clamp(1, 100) as i32;
    // SAFETY: pointer and length describe a live Vec that nobody else uses.
    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
}

/// BPF instruction: opcode, jump if true, jump if false, constant.
type Op = (u16, u8, u8, u32);

/// BPF program that passes TCP to our ports, echo and timestamp replies with our
/// id, and ICMP "unreachable" errors that quote a TCP packet from our ports.
fn filter(v6: bool, base: u16) -> Vec<Op> {
    const LDB: u16 = 0x30; // A = byte at k
    const LDH: u16 = 0x28; // A = 16 bits at k
    const LDB_X: u16 = 0x50; // A = byte at X+k
    const LDH_X: u16 = 0x48; // A = 16 bits at X+k
    const HEAD: u16 = 0xb1; // X = IPv4 header length
    const EQ: u16 = 0x15;
    const GE: u16 = 0x35;
    const ANY: u16 = 0x45; // any bit of k set?
    const GO: u16 = 0x05;
    let (base, slots) = (u32::from(base), u32::from(SLOTS));
    let v4: &[Op] = &[
        (LDB, 0, 0, 9), (EQ, 6, 0, 1), (EQ, 0, 21, 6), // 1 = ICMP, 6 = TCP
        (LDH, 0, 0, 6), (ANY, 19, 0, 0x1fff), // no later fragments
        (HEAD, 0, 0, 0), (LDH_X, 0, 0, 2), (GO, 0, 0, 13), // TCP destination port
        (HEAD, 0, 0, 0), (LDB_X, 0, 0, 0), (EQ, 4, 0, 3), (EQ, 1, 0, 0), (EQ, 0, 11, 14),
        (LDH_X, 0, 0, 4), (GO, 0, 0, 6), // id of an echo or timestamp reply
        // X += length of the quoted IP header, then its TCP source port.
        (LDB_X, 0, 0, 8), (0x54, 0, 0, 15), (0x64, 0, 0, 2), (0x0c, 0, 0, 0), (0x07, 0, 0, 0), (LDH_X, 0, 0, 8),
    ];
    let six: &[Op] = &[
        (LDB, 0, 0, 6), (EQ, 0, 2, 6), (LDH, 0, 0, 42), (GO, 0, 0, 7),
        (EQ, 0, 9, 58), (LDB, 0, 0, 40), (EQ, 0, 2, 129), (LDH, 0, 0, 44), (GO, 0, 0, 2),
        (EQ, 0, 4, 1), (LDH, 0, 0, 88),
    ];
    // A holds a port or id: keep base <= A < base + SLOTS.
    let tail = [(0x14, 0, 0, base), (GE, 1, 0, slots), (0x06, 0, 0, 512), (0x06, 0, 0, 0)];
    [if v6 { six } else { v4 }, &tail].concat()
}

/// Is a transmit queue full, so that the same packet can go out a little later?
fn congested(e: &io::Error) -> bool { e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS) }

/// Packets that our own system refused to send: how many, and why the first one.
#[derive(Default)]
struct Unsent(usize, Option<io::Error>);

impl Unsent {
    fn note(&mut self, e: io::Error) { (self.0, self.1) = (self.0 + 1, self.1.take().or(Some(e))); }
    /// Without this, the user would blame the target for the silence.
    fn report(&self) -> bool {
        let Some(e) = &self.1 else { return false };
        ui::warn(&format!("our own system refused to send {} packets, so results are incomplete; check its firewall and network ({e})", self.0));
        true
    }
}

/// Raw socket for sending plus packet socket for listening, for one IP version.
struct Wire { tx: Socket, rx: Socket }

impl Wire {
    fn open(v6: bool, base: u16) -> io::Result<Self> {
        let (domain, kind) = if v6 { (Domain::IPV6, libc::ETH_P_IPV6) } else { (Domain::IPV4, libc::ETH_P_IP) };
        // IPPROTO_RAW: we write the IP header ourselves and never receive here.
        let tx = Socket::new(domain, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))?;
        // DGRAM strips the link header, so any kind of interface looks the same.
        let rx = Socket::new(Domain::PACKET, Type::DGRAM, Some(Protocol::from(i32::from((kind as u16).to_be()))))?;
        let program: Vec<_> = filter(v6, base).into_iter().map(|(op, yes, no, k)| SockFilter::new(op, yes, no, k)).collect();
        rx.attach_filter(&program)?;
        // The forced variants ignore the system limit but need CAP_NET_ADMIN.
        let size = 32 << 20;
        if !set(&rx, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, size) { rx.set_recv_buffer_size(size as usize)?; }
        if !set(&tx, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, size) { tx.set_send_buffer_size(size as usize)?; }
        // Report packets dropped by a full transmit queue instead of hiding them.
        if v6 { set(&tx, libc::IPPROTO_IPV6, libc::IPV6_RECVERR, 1) } else { set(&tx, libc::IPPROTO_IP, libc::IP_RECVERR, 1) };
        tx.set_nonblocking(true)?;
        rx.set_nonblocking(true)?;
        Ok(Self { tx, rx })
    }
}

struct Net { v4: Option<Wire>, v6: Option<Wire>, base: u16, secret: RandomState, start: Instant, _held: Vec<Socket> }

impl Net {
    fn open(targets: &[IpAddr]) -> Result<Self> {
        let (four, six) = (targets.iter().any(IpAddr::is_ipv4), targets.iter().any(IpAddr::is_ipv6));
        let (base, held) = reserve(four, six)?;
        let wire = |want: bool, v6| want.then(|| Wire::open(v6, base)).transpose().map_err(|e| match e.kind() {
            ErrorKind::PermissionDenied => anyhow::anyhow!("raw sockets need root or CAP_NET_RAW (try sudo, or: setcap cap_net_raw+ep pincer)"),
            _ => anyhow::Error::from(e).context("cannot open raw sockets"),
        });
        Ok(Self { v4: wire(four, false)?, v6: wire(six, true)?, base, secret: RandomState::new(), start: Instant::now(), _held: held })
    }

    /// Microseconds since the scan began, never 0.
    fn now(&self) -> u64 { self.start.elapsed().as_micros() as u64 + 1 }

    fn wires(&self) -> impl Iterator<Item = &Wire> { self.v4.iter().chain(&self.v6) }

    /// Unguessable sequence number of the probe to `port` of `ip` from source port `slot`.
    fn cookie(&self, ip: IpAddr, port: u16, slot: u16) -> u32 { self.secret.hash_one((ip, port, slot)) as u32 }

    fn send(&self, to: &SockAddr, p: &Packet) -> io::Result<()> {
        let wire = if to.is_ipv6() { &self.v6 } else { &self.v4 };
        let Some(w) = wire else { return Err(ErrorKind::Unsupported.into()) };
        w.tx.send_to(&p.buf[..p.len], to).map(|_| ())
    }

    fn syn(&self, r: &Route, port: u16, slot: u16) -> io::Result<()> {
        self.send(&r.to, &tcp(r.src, r.ip, (self.base + slot, port), self.cookie(r.ip, port, slot), 0, SYN))
    }

    /// Bare ACK. Its acknowledgement number is the cookie, which a RST must echo.
    fn ack(&self, r: &Route, port: u16, slot: u16) -> io::Result<()> {
        let c = self.cookie(r.ip, port, slot);
        self.send(&r.to, &tcp(r.src, r.ip, (self.base + slot, port), c, c, ACK))
    }

    fn ping(&self, r: &Route, slot: u16, stamp: bool) -> io::Result<()> {
        self.send(&r.to, &icmp(r.src, r.ip, self.base, slot, self.cookie(r.ip, 0, slot), stamp))
    }

    /// Everything that has arrived, up to a sane batch size, with its slot. Only
    /// replies that prove knowledge of our cookie get through.
    fn listen(&self, inbox: &mut Vec<(u16, Heard)>) {
        let mut buf = [0u8; 512];
        for w in self.wires() {
            for _ in 0..4096 {
                match (&w.rx).read(&mut buf) {
                    Ok(n) => inbox.extend(buf.get(..n).and_then(parse).and_then(|h| self.genuine(h))),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
    }

    fn genuine(&self, h: Heard) -> Option<(u16, Heard)> {
        let slot = match h.what { What::Pong { seq, .. } => seq, _ => h.ours.checked_sub(self.base)? };
        if slot >= SLOTS { return None; }
        let want = |port| self.cookie(h.from, port, slot);
        let ok = match h.what {
            What::SynAck { port, ack, .. } => ack == want(port).wrapping_add(1),
            // The second form answers our bare ACKs.
            What::Reset { port, ack, seq } => ack == want(port).wrapping_add(1) || seq == want(port),
            What::Refused { port, seq, .. } => seq == want(port),
            What::Pong { cookie, .. } => h.ours == self.base && cookie == want(0),
        };
        ok.then_some((slot, h))
    }

    /// Replies the kernel had to throw away since the last call.
    fn drops(&self) -> u32 {
        self.wires().map(|w| {
            let mut stats = [0u32; 2]; // packets, drops
            let mut len = size_of_val(&stats) as libc::socklen_t;
            // SAFETY: the kernel writes at most `len` bytes, the size of `stats`.
            let ok = unsafe { libc::getsockopt(w.rx.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_STATISTICS, (&raw mut stats).cast(), &mut len) };
            if ok == 0 { stats[1] } else { 0 }
        }).fold(0, u32::saturating_add)
    }

    fn doze(&self, limit: Duration) { doze(self.wires().map(|w| &w.rx), limit); }
}

/// Bind a block of ports without listening on them. The kernel then gives them to
/// nobody else, and answers whatever arrives there with a RST.
fn reserve(four: bool, six: bool) -> Result<(u16, Vec<Socket>)> {
    'next: for _ in 0..200 {
        let base = fastrand::u16(32_768..61_000 - SLOTS);
        let mut held = Vec::new();
        for port in base..base + SLOTS {
            for v6 in [false, true].into_iter().filter(|v6| if *v6 { six } else { four }) {
                let any: IpAddr = if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
                let s = Socket::new(if v6 { Domain::IPV6 } else { Domain::IPV4 }, Type::STREAM, None).context("cannot open a socket")?;
                if v6 { s.set_only_v6(true)?; }
                if s.bind(&SocketAddr::new(any, port).into()).is_err() { continue 'next; }
                held.push(s);
            }
        }
        return Ok((base, held));
    }
    bail!("cannot reserve source ports");
}

/// A target with the source address the kernel would pick for it.
#[derive(Clone)]
struct Route { ip: IpAddr, src: IpAddr, to: SockAddr }

impl Route {
    fn find(ip: IpAddr) -> io::Result<Self> {
        let any: IpAddr = if ip.is_ipv6() { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        let bad = match ip {
            _ if ip.is_multicast() || ip.is_unspecified() => "not the address of a single host",
            IpAddr::V6(a) if a.is_unicast_link_local() => "link-local addresses are not supported",
            IpAddr::V6(a) if a.to_ipv4_mapped().is_some() => "use the plain IPv4 address",
            _ => "",
        };
        if !bad.is_empty() { return Err(io::Error::other(bad)); }
        // Connecting a UDP socket only looks up the route; nothing is sent.
        let s = UdpSocket::bind((any, 0))?;
        s.connect((ip, 9)).map_err(|e| if e.kind() == ErrorKind::PermissionDenied { io::Error::other("this is a broadcast address") } else { e })?;
        Ok(Self { ip, src: s.local_addr()?.ip(), to: SocketAddr::new(ip, 0).into() })
    }
}

/// Look up the route to every distinct target. Unusable ones get one warning, or an
/// error if there is nothing else.
fn routes(targets: &[IpAddr]) -> Result<Vec<(IpAddr, Option<Route>)>> {
    let (mut seen, mut failed) = (HashSet::new(), Vec::new());
    let list: Vec<_> = targets.iter().filter(|ip| seen.insert(**ip))
        .map(|ip| (*ip, Route::find(*ip).map_err(|e| failed.push((*ip, e))).ok())).collect();
    if let [(ip, e), more @ ..] = &failed[..] {
        if failed.len() == list.len() { bail!("cannot scan {ip}: {e}"); }
        ui::warn(&format!("cannot scan {ip}: {e}{}", if more.is_empty() { String::new() } else { format!(" (and {} more like it)", more.len()) }));
    }
    Ok(list)
}

/// Addresses that were asked and have not answered, by network. See `MAX_SILENT`.
#[derive(Default)]
struct Crowd { who: HashSet<IpAddr>, size: HashMap<u64, usize>, leaving: BinaryHeap<Reverse<(u64, IpAddr)>> }

impl Crowd {
    /// A guess at what one router looks after: a /16, or a /64 for IPv6.
    fn network(ip: IpAddr) -> u64 {
        match ip {
            IpAddr::V4(a) => u64::from(u32::from(a) >> 16),
            IpAddr::V6(a) => (u128::from(a) >> 64) as u64,
        }
    }
    fn full(&self, ip: IpAddr) -> bool { self.size.get(&Self::network(ip)).is_some_and(|n| *n >= MAX_SILENT) }
    fn enter(&mut self, ip: IpAddr) { if self.who.insert(ip) { *self.size.entry(Self::network(ip)).or_default() += 1; } }
    fn leave(&mut self, ip: IpAddr) {
        if self.who.remove(&ip) && let Some(n) = self.size.get_mut(&Self::network(ip)) { *n = n.saturating_sub(1); }
    }
    /// The last search for `ip` began at `start`; nobody will ask for it afterwards.
    fn asked(&mut self, ip: IpAddr, start: u64) { self.leaving.push(Reverse((start + ARP_SPAN, ip))); }
    fn tidy(&mut self, now: u64) {
        while let Some(Reverse((at, ip))) = self.leaving.peek().copied() && at <= now { self.leaving.pop(); self.leave(ip); }
    }
}

// --------------------------------------------------------------------- pacing

/// Token bucket.
struct Purse { rate: f64, level: f64, at: u64 }

impl Purse {
    fn new(rate: f64) -> Self { Self { rate, level: 1.0, at: 0 } }
    /// Collect tokens, saving up at most `span` µs worth.
    fn fill(&mut self, now: u64, span: f64) {
        let most = (self.rate * span / 1e6).max(1.0);
        self.level = (self.level + self.rate * now.saturating_sub(self.at) as f64 / 1e6).min(most);
        self.at = now;
    }
    fn ready(&self) -> bool { self.level >= 1.0 }
    fn pay(&mut self) { self.level -= 1.0; }
    /// When the next token arrives.
    fn next(&self) -> u64 { self.at + ((1.0 - self.level).max(0.0) / self.rate * 1e6) as u64 }
}

/// Probes sent in one stretch of time, how many of them were answered, and the
/// sum of the window sizes they were sent with.
struct Trial { from: u64, to: u64, sent: f64, answered: f64, sizes: f64 }

/// Decides how many probes one host may have in flight.
///
/// It starts small and doubles every round trip until replies slow down or get
/// lost, then creeps. Silence alone means nothing, because firewalls are silent.
/// But ports are tried in random order, so the *share* of probes that is answered
/// should not change; when it falls below the best share seen so far, we are
/// going too fast. If slowing down does not bring it back, the path simply is
/// lossy, and the verification passes take care of that. Hosts that answer too
/// rarely for such statistics are judged by feedback pings.
struct Window {
    size: f64,
    /// Doubling still allowed.
    rush: bool,
    /// Smoothed, varying and lowest round trip in µs; `srtt` is 0 before the first sample.
    srtt: f64, var: f64, floor: f64,
    /// Growth per step when not doubling. Rises while all goes well.
    step: f64,
    /// Moving share of probes that were answered instead of timing out.
    share: f64,
    /// Multiplies the timeout when even a window of one is too much.
    drag: f64,
    /// Last growth. Only replies to later probes justify more.
    turn: u64,
    /// Is this window what holds back sending?
    full: bool,
    /// The open trial, and closed ones whose probes may still be answered.
    trials: VecDeque<Trial>,
    /// Best share of answered probes; a cautious estimate, 0 when unknown.
    best: f64,
    /// Window and share that led to the first of a series of cuts.
    before: Option<(f64, f64)>,
    /// Enough answers to trust the shares alone.
    sure: bool,
    /// The last eight feedback pings, a bit for each lost one.
    lost: u8,
}

impl Window {
    fn new() -> Self {
        Self {
            size: 10.0, rush: true, srtt: 0.0, var: 0.0, floor: 0.0, step: 0.05, share: 1.0, drag: 1.0, turn: 0, full: false,
            trials: VecDeque::new(), best: 0.0, before: None, sure: false, lost: 0,
        }
    }

    /// How long to wait for an answer before a probe counts as unanswered.
    fn wait(&self, max: u64) -> u64 {
        if self.srtt == 0.0 { return max; }
        (((self.srtt + 4.0 * self.var) as u64).max(MIN_WAIT) as f64 * self.drag).min(max as f64) as u64
    }

    /// Packets per second that spread the window over the time it takes to turn
    /// over. Answered probes make room after a round trip, silent ones after `wait`.
    fn pace(&self, wait: u64) -> f64 {
        let turnover = self.share * self.srtt + (1.0 - self.share) * wait as f64;
        let ahead = if self.rush { 2e6 } else { 1.25e6 };
        ahead * self.size / turnover.max(10_000.0)
    }

    /// A probe is no longer in flight, because of an answer or a timeout.
    fn landed(&mut self, answer: bool) { self.share += (f64::from(u8::from(answer)) - self.share) / 32.0; }

    /// Start over with the statistics, for probes sent from `at` on.
    fn restart(&mut self, at: u64) {
        self.trials.clear();
        self.trials.push_back(Trial { from: at, to: u64::MAX, sent: 0.0, answered: 0.0, sizes: 0.0 });
        self.lost = 0;
    }

    /// Another set of ports with its own share of silent ones.
    fn new_pass(&mut self, now: u64) {
        (self.best, self.before, self.sure) = (0.0, None, false);
        // Passes can be shorter than it takes to lose three pings.
        let lost = self.lost;
        self.restart(now);
        self.lost = lost;
    }

    fn sent(&mut self, now: u64) {
        if let Some(t) = self.trials.back_mut() && now >= t.from { (t.sent, t.sizes) = (t.sent + 1.0, t.sizes + self.size); }
    }

    /// A probe sent at `sent` was answered, or a feedback `ping`. `counts` if the
    /// probe belongs to the statistics.
    fn answered(&mut self, now: u64, sent: u64, counts: bool, ping: bool) {
        let rtt = now.saturating_sub(sent).max(1) as f64;
        if self.srtt == 0.0 {
            (self.srtt, self.var, self.floor) = (rtt, rtt / 2.0, rtt);
        } else {
            self.var += ((rtt - self.srtt).abs() - self.var) / 4.0;
            self.srtt += (rtt - self.srtt) / 8.0;
            self.floor = self.floor.min(rtt);
        }
        if counts && let Some(t) = self.trials.iter_mut().find(|t| t.from <= sent && sent < t.to) { t.answered += 1.0; }
        // Growing delay means that a queue fills up somewhere, long before it overflows.
        let slow = self.srtt > 2.0 * self.floor + 15e3;
        self.rush &= !slow;
        if self.rush {
            // Every answer makes room for one more probe, which doubles the window each
            // round trip. A ping vouches for all the silent probes sent along with it.
            if self.full { self.size = (self.size + if ping { self.size } else { 1.0 }).min(MAX_WINDOW); }
            return;
        }
        if sent < self.turn || now.saturating_sub(self.turn) < MIN_WAIT { return; }
        if self.srtt > 4.0 * self.floor + 60e3 {
            self.size = (self.size * 0.8).max(2.0);
        } else if slow || !self.full || !(self.sure || ping) {
            return;
        } else if self.drag > 1.0 {
            self.drag = (self.drag / 2.0).max(1.0);
        } else {
            self.size = (self.size + (self.size * self.step).max(1.0)).min(MAX_WINDOW);
        }
        self.turn = now;
    }

    /// A feedback ping came back or not. Without better evidence, three lost ones
    /// out of eight mean trouble, but never ask for less than `least`.
    fn pinged(&mut self, now: u64, ok: bool, least: f64) {
        self.lost = self.lost << 1 | u8::from(!ok);
        if self.lost.count_ones() >= 3 && !self.sure {
            self.lost = 0;
            if self.size > least || least <= 1.0 { self.cut(now, (self.size * 0.5).max(least)); }
        }
    }

    /// Close trials that are long enough and judge those whose answers are in.
    fn review(&mut self, now: u64, wait: u64) {
        if let Some(t) = self.trials.back_mut() && now >= t.from + wait {
            let enough = if self.best > 0.0 { t.sent * self.best >= 64.0 } else { t.sent >= 64.0 };
            if enough || now - t.from > 2_000_000 {
                t.to = now;
                self.trials.push_back(Trial { from: now, to: u64::MAX, sent: 0.0, answered: 0.0, sizes: 0.0 });
            }
        }
        while let Some(t) = self.trials.front() && t.to.saturating_add(wait) <= now {
            let (n, k, sizes) = (t.sent, t.answered, t.sizes);
            self.trials.pop_front();
            if n >= 1.0 { self.judge(now, n, k, sizes / n); }
        }
    }

    /// `k` of `n` probes, sent with a window of `size`, were answered.
    fn judge(&mut self, now: u64, n: f64, k: f64, size: f64) {
        let share = k / n;
        let (due, spread) = (self.best * n, (n * self.best * (1.0 - self.best)).sqrt());
        if due >= 32.0 {
            self.sure = true;
            if k < 0.85 * due - 2.0 * spread - 1.0 {
                let (first, then) = *self.before.get_or_insert((size, share));
                if first >= 3.0 * size && share < 1.5 * then {
                    // Going slower did not help, so the loss is not our doing.
                    (self.size, self.best, self.before) = (first, share, None);
                    self.restart(now);
                } else {
                    self.cut(now, self.size.min(size) * (k / due).clamp(0.25, 0.8));
                }
                return;
            }
            self.before = None;
            self.step = (self.step * 1.5).min(0.5);
        }
        self.best = self.best.max(share - 2.0 * (share * (1.0 - share) / n).sqrt() - 1.0 / n);
    }

    fn cut(&mut self, now: u64, size: f64) {
        if self.size <= 1.0 { self.drag = (self.drag * 2.0).min(16.0); }
        self.size = size.max(1.0);
        (self.rush, self.turn, self.step) = (false, now, 0.05);
        // What is under way still suffers from the old speed.
        self.restart(now + self.srtt as u64);
    }
}

// ----------------------------------------------------------------- port sweep

#[derive(Clone, Copy, PartialEq)]
enum State { New, Flying, Waiting, Silent, Is(PortState) }

/// What we know about one port. Times are the low 32 bits of the µs clock.
#[derive(Clone, Copy)]
struct Probe { sent: u32, prev: u32, tries: u8, state: State }

/// What a feedback ping is sent to: harmless closed ports and ICMP first.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Via { Closed, Echo, Open }

/// Pings to something known to answer. They tell loss from filtering when a
/// firewall swallows nearly all probes.
#[derive(Default)]
struct Pulse {
    sent: [Option<(Via, u64)>; TRIES as usize],
    next: u16,
    last: u64,
    /// When the next one is due.
    due: u64,
    /// Unanswered in a row.
    missed: u8,
    /// Pings to closed ports without an answer since the last RST.
    mute: u8,
    closed: Option<u16>, open: Option<u16>, echo: bool,
    /// Pings to an open port so far. Few, because firewalls count connections to ports like 22.
    knocks: u8,
    dead: Vec<Via>,
}

impl Pulse {
    /// A RST came from `port`. So closed ports do answer, even if they were given up before.
    fn reset(&mut self, port: u16) {
        self.mute = 0;
        if self.dead.contains(&Via::Closed) {
            self.dead.retain(|v| *v != Via::Closed);
            self.closed = None;
        }
        self.closed.get_or_insert(port);
    }
}

struct Host {
    route: Route,
    probes: Vec<Probe>,
    /// Next port that was never tried.
    fresh: usize,
    /// Ports due for another attempt.
    again: VecDeque<u16>,
    flip: bool,
    /// Probes in the order they were sent: port index, attempt, time.
    air: VecDeque<(u16, u8, u64)>,
    flying: usize,
    win: Window,
    purse: Purse,
    pulse: Pulse,
    /// Nothing has answered (yet, or any more), so there is nothing to steer by.
    blind: bool,
    heard: u64,
    /// It used to answer, but then even pings got lost.
    fled: bool,
    /// Nothing to do before this time, unless a reply comes in.
    wake: u64,
    /// When the last router began to look for this host, supposing that it does not exist.
    /// It gives up after three seconds, and begins again with the next packet.
    sought: u64,
    /// Our part of `Shared::flying`.
    counted: usize,
    /// Probes that must have been answered: how many were, how many got lost. Recent passes count more.
    got: f64, lost: f64,
    /// Attempts allowed per port, verification passes so far, ports found by this
    /// one, and how many passes were hardly worth it.
    allowed: u8, pass: u8, found: usize, poor: u8,
    /// Ports found by each verification pass but the first, and by the one before it, added
    /// up. The ratio is the chance to miss a port, even if losses come in bursts.
    decay: (f64, f64), before: usize,
    /// Ports we expect to have missed.
    left: f64,
    /// The path did not work for a while, so silence from then proves nothing.
    shaky: bool,
    /// Fruitless passes in a row that only waited for other hosts, and when to try again.
    waits: u32, hold: u64,
    /// Our part of `Shared::working`.
    working: bool,
    /// End of the grace period for late answers.
    rest: Option<u64>,
    /// Since when our own kernel says that nobody has this address.
    gone: Option<u64>,
    lost_cause: bool,
    os: HashMap<&'static str, usize>,
}

/// What all hosts share during a sweep.
struct Shared {
    net: Net,
    ports: Vec<u16>,
    max_wait: u64,
    limit: Option<Purse>,
    blind: Purse,
    /// Hosts being scanned right now, and those of them that still turn up something new.
    hosts: usize, working: usize,
    /// Each host's share of `DOUBT`.
    doubt: f64,
    /// Packets got lost during this scan.
    lossy: bool,
    /// Probes in flight to answering hosts, and how many answers fit into the receive buffer.
    flying: usize, room: usize,
    /// The transmit queue was full: hold on until then, after so many refusals in a row.
    pause: u64, refused: u32,
    /// Packets sent so far.
    packets: u64,
    unsent: Unsent,
    bar: ProgressBar,
}

impl Shared {
    fn may_send(&self, blind: bool, now: u64) -> bool {
        now >= self.pause && self.limit.as_ref().is_none_or(Purse::ready)
            && if blind { self.blind.ready() } else { self.flying < self.room }
    }

    /// Bring the number of probes in flight up to date after a change to `h`.
    fn tally(&mut self, h: &mut Host, active: bool) {
        let n = if active && !h.blind { h.flying } else { 0 };
        self.flying = self.flying.saturating_sub(h.counted) + n;
        h.counted = n;
    }

    /// Account for a send. False if the packet never left and must be repeated.
    fn sent(&mut self, r: io::Result<()>, blind: bool, now: u64) -> bool {
        match r {
            Err(e) if congested(&e) && self.refused < 5000 => {
                self.refused += 1;
                self.pause = now + 1000;
                return false;
            }
            // Anything else (no route, blocked by a local firewall) equals a lost probe.
            Err(e) => self.unsent.note(e),
            Ok(()) => {}
        }
        (self.refused, self.packets) = (0, self.packets + 1);
        if let Some(l) = &mut self.limit { l.pay(); }
        if blind { self.blind.pay(); }
        true
    }
}

impl Host {
    fn new(route: Route, ports: usize, retries: u32) -> Self {
        Self {
            route, probes: vec![Probe { sent: 0, prev: 0, tries: 0, state: State::New }; ports],
            fresh: 0, again: VecDeque::new(), flip: false, air: VecDeque::new(), flying: 0,
            win: Window::new(), purse: Purse::new(1.0), pulse: Pulse::default(),
            blind: true, heard: 0, fled: false, wake: 0, sought: 0, counted: 0, got: 0.0, lost: 0.0,
            allowed: retries.min(20) as u8 + 1, pass: 0, found: 0, poor: 0, decay: (0.0, 0.0), before: 0, left: 0.0,
            shaky: false, waits: 0, hold: 0, working: false, rest: None, gone: None, lost_cause: false, os: HashMap::new(),
        }
    }

    fn busy(&self) -> bool { self.fresh < self.probes.len() || !self.again.is_empty() }

    /// The host answered something.
    fn awake(&mut self, now: u64) {
        // Whatever got no answer before the first sign of life may never have arrived.
        self.shaky |= self.heard == 0 && self.win.share < 1.0;
        if self.blind {
            (self.blind, self.fled) = (false, false);
            self.pulse.dead.clear();
            self.win.size = self.win.size.clamp(10.0, 64.0);
            let first = self.air.front().map_or(now, |a| a.2);
            self.win.turn = first;
            self.win.new_pass(first);
        }
        self.heard = now;
        self.pulse.missed = 0;
    }

    /// A reply says that port number `i` is in state `new`.
    fn learn(&mut self, i: usize, slot: u16, new: PortState, now: u64, bar: &ProgressBar) {
        let Some(p) = self.probes.get_mut(i) else { return };
        let was = p.state;
        if matches!(was, State::New) || matches!(was, State::Is(old) if old <= new) { return; }
        p.state = State::Is(new);
        if was == State::Flying {
            self.flying -= 1;
            self.win.landed(true);
        }
        if self.pass == 0 && matches!(was, State::Flying | State::Waiting) { bar.inc(1); }
        // ICMP errors are rate limited everywhere, so they say nothing about the path.
        if new == PortState::Filtered { return; }
        let p = *p;
        self.awake(now);
        if matches!(was, State::Is(_)) || slot >= TRIES { return; }
        self.found += 1;
        let at = |t: u32| now.saturating_sub(u64::from((now as u32).wrapping_sub(t)));
        let nth = |back: u8| p.tries.checked_sub(back).is_some_and(|n| u16::from(n) % TRIES == slot);
        let counts = |tries: u8| self.pass > 0 || (tries == 1 && i >= POPULAR.len());
        if nth(1) {
            // In later passes the earlier attempts are old news.
            if self.pass == 0 { self.lost += f64::from(p.tries - 1); }
            self.win.answered(now, at(p.sent), counts(p.tries), false);
        } else if nth(2) {
            // Not lost, just slower than we thought.
            self.win.answered(now, at(p.prev), counts(p.tries - 1), false);
        }
        if self.pass == 0 { self.got += 1.0; }
    }

    /// A router says "host unreachable" or the like: stop waiting, but do not take it as final.
    fn unreachable(&mut self, i: usize, by_us: bool, now: u64, bar: &ProgressBar) {
        if let Some(p) = self.probes.get_mut(i) && p.state == State::Flying {
            p.state = State::Silent;
            self.flying -= 1;
            self.shaky = true;
            if self.pass == 0 { bar.inc(1); }
        }
        if by_us { self.absent(now); }
    }

    /// Our own kernel gets no answer to its ARP or neighbour requests, which it
    /// repeats every second. If that goes on, all other probes are pointless.
    fn absent(&mut self, now: u64) {
        let first = *self.gone.get_or_insert(now);
        self.lost_cause |= self.heard == 0 && now - first > 2_500_000;
    }

    fn pong(&mut self, slot: u16, now: u64) {
        let Some(sent) = slot.checked_sub(TRIES).and_then(|k| self.pulse.sent.get_mut(usize::from(k))) else { return };
        let Some((via, at)) = sent.take() else { return };
        self.pulse.echo |= via == Via::Echo;
        self.awake(now);
        self.got += 1.0;
        self.win.answered(now, at, false, true);
        self.win.pinged(now, true, 1.0);
    }

    /// Give up on probes and pings that have been out for too long.
    fn expire(&mut self, cx: &Shared, now: u64) {
        let wait = self.win.wait(cx.max_wait);
        // When nothing answers at all, going slower is no help.
        if !self.blind { self.win.review(now, wait); }
        while let Some(&(i, tries, sent)) = self.air.front() {
            let Some(p) = self.probes.get_mut(usize::from(i)) else { break };
            let out = p.state == State::Flying && p.tries == tries;
            if out && now.saturating_sub(sent) < wait { break; }
            self.air.pop_front();
            if !out { continue; }
            self.flying -= 1;
            self.win.landed(false);
            if p.tries < self.allowed {
                p.state = State::Waiting;
                self.again.push_back(i);
            } else {
                p.state = State::Silent;
                if self.pass == 0 { cx.bar.inc(1); }
            }
        }
        while let Some(&i) = self.again.front() && self.probes.get(usize::from(i)).is_none_or(|p| p.state != State::Waiting) { self.again.pop_front(); }
        for s in &mut self.pulse.sent {
            let Some((via, at)) = *s else { continue };
            if now.saturating_sub(at) < wait { continue; }
            *s = None;
            // The first echo is only a question; the host need not answer pings at all.
            if self.blind || (via == Via::Echo && !self.pulse.echo) { continue; }
            self.pulse.missed += 1;
            if via == Via::Closed { self.pulse.mute = self.pulse.mute.saturating_add(1); }
            self.lost += 1.0;
            // Any path has room for 64 small packets, and hosts may limit their replies
            // to pings. But a limit on RSTs is one that we have to respect.
            self.win.pinged(now, false, if via == Via::Closed { 1.0 } else { 64.0 });
            if self.pulse.missed >= 6 {
                self.pulse.missed = 0;
                self.pulse.dead.push(via);
            }
        }
    }

    fn seek(&mut self, now: u64) {
        if self.sought == 0 || now - self.sought > 2_900_000 { self.sought = now; }
    }

    fn via(&self) -> Option<Via> {
        let p = &self.pulse;
        let ok = |v: &Via| !p.dead.contains(v) && match v { Via::Closed => p.closed.is_some(), Via::Echo => p.echo, Via::Open => p.open.is_some() && p.knocks < 4 };
        [Via::Closed, Via::Echo, Via::Open].into_iter().find(ok)
    }

    /// When the next feedback ping is due, if one is needed at all.
    fn ping_due(&self) -> Option<(Via, u64)> {
        if self.blind || !self.busy() { return None; }
        let via = self.via()?;
        if via == Via::Open { return Some((via, self.heard.max(self.pulse.last) + 500_000)); }
        Some((via, self.pulse.due))
    }

    fn ping(&mut self, via: Via, cx: &mut Shared, now: u64) {
        if !cx.may_send(self.blind, now) { return; }
        let slot = TRIES + self.pulse.next;
        let port = match via {
            Via::Echo => None,
            Via::Closed => self.pulse.closed,
            Via::Open => self.pulse.open,
        };
        let r = match port { Some(p) => cx.net.syn(&self.route, p, slot), None => cx.net.ping(&self.route, slot, false) };
        if !cx.sent(r, self.blind, now) { return; }
        if via == Via::Open { self.pulse.knocks += 1; }
        if let Some(s) = self.pulse.sent.get_mut(usize::from(self.pulse.next)) { *s = Some((via, now)); }
        self.pulse.next = (self.pulse.next + 1) % TRIES;
        self.pulse.last = now;
        self.seek(now);
        // An uneven rhythm, to meet the traffic at random moments. All pings together may
        // take a tenth of the user's limit, or a low one would leave nothing for the ports.
        let least = cx.limit.as_ref().map_or(0.0, |l| cx.hosts as f64 * 1e7 / l.rate);
        self.pulse.due = now + (self.win.srtt.max(MIN_WAIT as f64).max(least) * (0.5 + fastrand::f64())) as u64;
    }

    /// New ports and second attempts take turns, so that loss shows up early.
    fn pick(&mut self) -> Option<u16> {
        self.flip = !self.flip;
        if self.flip || self.fresh >= self.probes.len() {
            while let Some(i) = self.again.pop_front() {
                if self.probes.get(usize::from(i)).is_some_and(|p| p.state == State::Waiting) { return Some(i); }
            }
        }
        if self.fresh >= self.probes.len() { return None; }
        self.fresh += 1;
        Some((self.fresh - 1) as u16)
    }

    /// Send what the window, the pace and the shared limits allow. Returns the number of probes.
    fn fire(&mut self, cx: &mut Shared, now: u64) -> usize {
        if now < self.hold { return 0; }
        if self.blind {
            // Without answers there is no signal to wait for: open up step by step.
            // Repeated pings may take a tenth of the budget that silent hosts share.
            let rest = (cx.hosts as f64 * 1e7 / cx.blind.rate).max(2e6) as u64;
            if self.pulse.last == 0 || now - self.pulse.last > rest { self.ping(Via::Echo, cx, now); }
            if self.win.turn == 0 {
                self.win.turn = now;
                if cx.hosts > 16 { self.win.size = 2.0; }
            }
            // What waits for ARP fills the send buffer, and then nobody can send.
            if now - self.win.turn >= 250_000 && self.win.full && self.gone.is_none() {
                (self.win.size, self.win.turn) = ((self.win.size * 4.0).min(MAX_WINDOW), now);
            }
        } else if let Some((via, due)) = self.ping_due()
            && now >= due && (now >= due + 100_000 || self.air.back().is_some_and(|a| now - a.2 < 2000))
        {
            // Best sent amid other probes: in a pause between them, a host that limits
            // its replies would answer the ping, but not much else.
            self.ping(via, cx, now);
        }
        self.purse.rate = self.win.pace(self.win.wait(cx.max_wait));
        self.purse.fill(now, 2000.0);
        let mut n = 0;
        while n < 64 && cx.may_send(self.blind, now) {
            self.win.full = self.busy() && (self.flying >= self.win.size as usize || !(self.blind || self.purse.ready()));
            if self.win.full { break; }
            let Some(i) = self.pick() else { break };
            let (Some(p), Some(&port)) = (self.probes.get_mut(usize::from(i)), cx.ports.get(usize::from(i))) else { break };
            let r = cx.net.syn(&self.route, port, u16::from(p.tries) % TRIES);
            if !cx.sent(r, self.blind, now) {
                p.state = State::Waiting;
                self.again.push_front(i);
                break;
            }
            *p = Probe { sent: now as u32, prev: p.sent, tries: p.tries + 1, state: State::Flying };
            self.air.push_back((i, p.tries, now));
            if self.pass > 0 || (p.tries == 1 && usize::from(i) >= POPULAR.len()) { self.win.sent(now); }
            self.flying += 1;
            self.seek(now);
            if !self.blind {
                self.purse.pay();
                self.counted += 1;
                cx.flying += 1;
            }
            n += 1;
        }
        n
    }

    /// All probes are answered or given up. Returns true when the host is finished.
    fn wrap_up(&mut self, cx: &Shared, now: u64) -> bool {
        if self.lost_cause { return true; }
        if self.busy() || self.flying > 0 || self.rest.is_some_and(|t| now < t) { return false; }
        let silent = self.probes.iter().filter(|p| p.state == State::Silent).count();
        if silent == 0 { return true; }
        // Late answers still count.
        let wait = self.win.wait(cx.max_wait) / if self.blind { 2 } else { 1 };
        if now < *self.rest.get_or_insert(now + wait.max(MIN_WAIT)) { return false; }
        let company = cx.working > usize::from(self.working);
        !self.recheck(silent, cx.doubt, company, now)
    }

    /// Start another pass over the silent ports if some of them may just have been
    /// unlucky, until so few are expected to be missing that it is not worth it.
    fn recheck(&mut self, silent: usize, doubt: f64, company: bool, now: u64) -> bool {
        // Passes that keep finding a similar number of ports, but not many of those that
        // are left, show that the host limits its replies.
        let stalled = self.pass > 1 && self.found >= 8 && self.found * 5 > self.before * 2 && self.found < silent;
        // Our own scan of other hosts can use up a limit that they share with this one. Then
        // closed ports keep quiet or most pings get lost, and a pass that finds nothing has
        // told us nothing. There is time to wait, as those hosts take longer anyway.
        let nothing = self.pass > 0 && self.found == 0 && !self.fled;
        let deaf = nothing && silent <= 256 && (self.pulse.mute > 0 || self.lost > self.got);
        self.shaky |= deaf;
        if self.pass > 1 && !deaf { self.decay = (self.decay.0 + self.found as f64, self.decay.1 + self.before as f64); }
        // Later passes are judged by a few pings only, so assume a little loss at first.
        let (lost, all) = if self.pass > 0 { (self.lost + 0.1, self.lost + self.got + 5.0) } else { (self.lost, self.lost + self.got) };
        let p = (lost / all.max(1.0)).max(self.decay.0 / self.decay.1.max(1.0)).min(0.9);
        // If much gets lost, the last few ports are worth asking for as long as others are busy.
        let patient = deaf || nothing && silent <= 32 && p > 0.1;
        self.waits = if patient && company { self.waits + 1 } else { 0 };
        if self.waits > 0 { self.hold = now + (250_000 << self.waits.min(3)); }
        else if self.pass > 0 && !stalled && self.found * 20 < silent { self.poor += 1; }
        if self.poor >= MAX_PASSES || self.pass >= 200 { return false; }
        let (mut reach, mut sample) = (usize::MAX, usize::MAX);
        if self.pass == 0 && self.allowed == 1 && self.heard > 0 {
            // Without second attempts we know next to nothing about loss. Ports are in
            // random order, so asking some of the silent ones again will show it.
            sample = 256;
        } else if self.heard == 0 {
            // No sign of life. Perhaps the path was not ready when we began: ARP takes
            // a while, and routers drop what piles up. Knock again at the likeliest doors.
            if self.pass > 0 { return false; }
            (reach, self.pulse.last) = (256, 0);
        } else if self.waits == 0 {
            if self.fled { return false; }
            self.left = match (self.pass, self.found) {
                // A port stays silent t times with chance p^t.
                (0, _) => { let m = p.powi(i32::from(self.allowed)); self.got * m / (1.0 - m) }
                (_, 0) => self.left * p,
                (_, n) => n as f64 * p / (1.0 - p),
            };
            // Measuring loss takes samples; a handful of ports is cheaper to ask again.
            let shaky = std::mem::take(&mut self.shaky);
            if self.left < doubt && !shaky && (self.pass > 0 || silent > 64) { return false; }
        }
        (self.lost, self.got) = (self.lost / 10.0, self.got / 10.0);
        self.win.new_pass(now);
        if stalled { self.win.cut(now, self.win.size / 4.0); }
        // The last few must not go out in one burst that may be what gets them lost.
        if self.pass > 0 { self.win.size = self.win.size.min((silent / 4).max(4) as f64); }
        // Waiting for others can take more passes than the small counters can hold. Taking
        // off a multiple of `TRIES` leaves the source port of the next attempt unchanged.
        if self.waits == 0 { self.pass += 1; }
        let back = if self.allowed > 230 { 8 * TRIES as u8 } else { 0 };
        self.allowed = self.allowed - back + 1;
        (self.before, self.found, self.rest) = (self.found, 0, None);
        for (i, p) in self.probes.iter_mut().enumerate().take(reach).filter(|(_, p)| p.state == State::Silent).take(sample) {
            (p.state, p.tries) = (State::Waiting, p.tries.saturating_sub(back));
            self.again.push_back(i as u16);
        }
        true
    }

    /// Notice when a host that used to answer has gone quiet for good, as after an
    /// automatic ban, and finish the rest without waiting for feedback.
    fn watch(&mut self, now: u64) {
        // Without lost pings we have merely run out of things to ping.
        let lost = !self.pulse.dead.is_empty();
        if self.blind || self.via().is_some() || now - self.heard < if lost { 2_000_000 } else { 500_000 } { return; }
        (self.blind, self.fled) = (true, lost);
        self.win.turn = now;
    }

    /// Have this host, number `j`, served right away.
    fn rouse(&mut self, queue: &mut BinaryHeap<Reverse<(u64, usize)>>, j: usize) {
        if self.wake > 0 { queue.push(Reverse((0, j))); }
        self.wake = 0;
    }

    /// When this host needs attention again.
    fn next_event(&self, cx: &Shared, now: u64) -> u64 {
        if now < self.hold { return self.hold; }
        let mut t = self.rest.unwrap_or(u64::MAX);
        if let Some((_, _, sent)) = self.air.front() { t = t.min(sent + self.win.wait(cx.max_wait)); }
        if let Some((_, due)) = self.ping_due() { t = t.min(if now < due { due } else { due + 100_000 }.max(cx.pause).max(cx.limit.as_ref().map_or(0, Purse::next))); }
        if self.busy() {
            if self.blind && self.win.full { t = t.min(self.win.turn + 250_000); }
            if self.flying < self.win.size as usize {
                // Hosts that share a budget come back at random times, or they would all
                // wake up at once, most of them for nothing.
                let share = |p: &Purse| p.next() + ((cx.hosts.saturating_sub(1)) as f64 * 5e5 / p.rate * fastrand::f64()) as u64;
                let turn = if self.blind { share(&cx.blind) } else { self.purse.next() };
                t = t.min(turn.max(cx.pause).max(cx.limit.as_ref().map_or(0, share)));
            }
        }
        t
    }

    fn result(self, ports: &[u16]) -> HostScan {
        let count = |f: fn(State) -> bool| self.probes.iter().filter(|p| f(p.state)).count();
        // A port that was being asked again when the scan stopped has been silent before.
        let again = if self.pass > 0 { count(|s| matches!(s, State::Flying | State::Waiting)) } else { 0 };
        let mut open: Vec<u16> = self.probes.iter().zip(ports).filter(|(p, _)| p.state == State::Is(PortState::Open)).map(|(_, port)| *port).collect();
        open.sort_unstable();
        // Ports behind one address can lead to different machines; then say nothing.
        let votes: usize = self.os.values().sum();
        let os = self.os.iter().max_by_key(|(_, n)| **n).filter(|(_, n)| **n * 5 >= votes * 4).map_or("", |(os, _)| *os);
        HostScan {
            ip: self.route.ip, os: os.into(), open,
            closed: count(|s| s == State::Is(PortState::Closed)),
            filtered: if self.lost_cause { self.probes.len() } else { again + count(|s| matches!(s, State::Silent | State::Is(PortState::Filtered))) },
        }
    }
}

/// Where one target stands.
enum Job { Queued(Route), Active(Box<Host>), Done(HostScan), Skipped }

struct Engine {
    cx: Shared,
    jobs: Vec<Job>,
    by_ip: HashMap<IpAddr, usize>,
    /// Position of each port in `Shared::ports`.
    index: Vec<Option<u16>>,
    /// When each active host wants attention. Entries that differ from `Host::wake` are outdated.
    queue: BinaryHeap<Reverse<(u64, usize)>>,
    crowd: Crowd,
    /// Neighbours that did not answer ARP, and whether they are having their second chance.
    absent: Vec<(usize, Route)>, late: bool,
    /// Hosts that went quiet during the scan.
    fled: Vec<IpAddr>,
    /// Received packets that did not fit into the buffer.
    dropped: u64,
    retries: u32,
    halt: Halt,
}

impl Engine {
    fn new(targets: &[IpAddr], ports: &[u16], o: &SynOpts, halt: Halt) -> Result<Self> {
        let net = Net::open(targets)?;
        let mut seen = HashSet::new();
        let mut ports: Vec<u16> = ports.iter().copied().filter(|p| seen.insert(*p)).collect();
        // Random order spreads the load and makes any stretch of ports a fair sample.
        fastrand::shuffle(&mut ports);
        ports.sort_by_key(|p| !POPULAR.contains(p));
        let mut index = vec![None; 65_536];
        for (i, p) in ports.iter().enumerate() { index[usize::from(*p)] = Some(i as u16); }

        let (mut jobs, mut by_ip) = (Vec::new(), HashMap::new());
        for (ip, route) in routes(targets)? {
            by_ip.insert(ip, jobs.len());
            let nothing = || HostScan { ip, open: vec![], closed: 0, filtered: ports.len(), os: String::new() };
            jobs.push(route.map_or_else(|| Job::Done(nothing()), Job::Queued));
        }
        let queued = jobs.iter().filter(|j| matches!(j, Job::Queued(_))).count();
        let bar = if o.progress { ui::bar((queued * ports.len()) as u64, "syn scan") } else { ProgressBar::hidden() };
        let room = net.wires().filter_map(|w| w.rx.recv_buffer_size().ok()).min().unwrap_or(0) / 1024;
        let limit = o.rate.map(|r| f64::from(r.max(1)));
        let cx = Shared {
            net, ports, bar, max_wait: o.max_wait.as_micros().clamp(20_000, 30_000_000) as u64,
            limit: limit.map(Purse::new), blind: Purse::new(limit.unwrap_or(BLIND_RATE)),
            hosts: 0, working: 0, doubt: DOUBT / queued.clamp(1, 1000) as f64, lossy: false, flying: 0, room: room.clamp(256, 32_768), pause: 0, refused: 0, packets: 0, unsent: Unsent::default(),
        };
        Ok(Self { cx, jobs, by_ip, index, queue: BinaryHeap::new(), crowd: Crowd::default(), absent: Vec::new(), late: false, fled: Vec::new(), dropped: 0, retries: o.retries, halt })
    }

    fn run(mut self) -> Vec<HostScan> {
        let (mut next, mut inbox, mut due) = (0, Vec::new(), Vec::new());
        let (mut checked, mut looked) = (0, 0);
        let slots = (MAX_PROBES / self.cx.ports.len().max(1)).clamp(1, 16_384);
        while !self.halt.now() {
            self.cx.net.listen(&mut inbox);
            let now = self.cx.net.now();
            for (slot, h) in inbox.drain(..) { self.hear(slot, h, now); }
            self.crowd.tidy(now);
            while self.cx.hosts < slots && let Some(job) = self.jobs.get(next) {
                if let Job::Queued(r) = job {
                    if self.crowd.full(r.ip) { break; }
                    self.crowd.enter(r.ip);
                    let r = r.clone();
                    self.jobs[next] = Job::Active(Box::new(Host::new(r, self.cx.ports.len(), self.retries)));
                    self.queue.push(Reverse((0, next)));
                    self.cx.hosts += 1;
                }
                next += 1;
            }
            if self.cx.hosts == 0 && next >= self.jobs.len() {
                if self.late || !self.cx.lossy || self.absent.is_empty() { break; }
                (self.late, next) = (true, 0);
                self.cx.bar.inc_length((self.absent.len() * self.cx.ports.len()) as u64);
                for (j, route) in self.absent.drain(..) { self.jobs[j] = Job::Queued(route); }
                continue;
            }
            if now - checked > 50_000 {
                checked = now;
                let drops = self.cx.net.drops();
                if drops > 0 { self.overrun(drops, now); }
            }
            if now - looked > 200_000 {
                looked = now;
                self.neighbours(now);
                if self.cx.bar.length().is_some_and(|all| self.cx.bar.position() >= all) { self.cx.bar.set_message("syn scan, verifying silent ports"); }
            }

            for l in self.cx.limit.iter_mut().chain([&mut self.cx.blind]) { l.fill(now, 10_000.0); }
            while self.queue.peek().is_some_and(|Reverse((at, _))| *at <= now) { due.extend(self.queue.pop()); }
            let mut sent = 0;
            for Reverse((at, j)) in due.drain(..) {
                // After so many it is time to read answers; the others go first next time.
                if sent < 512 { sent += self.serve(j, at, now); } else { self.queue.push(Reverse((at, j))); }
            }
            if sent == 0 {
                let wake = self.queue.peek().map_or(u64::MAX, |Reverse((at, _))| *at).min(now + 100_000);
                self.cx.net.doze(Duration::from_micros(wake.saturating_sub(self.cx.net.now())));
            }
        }
        self.cx.bar.finish_and_clear();
        if self.cx.unsent.report() {
            // Then silence is no wonder, whatever else it may look like.
        } else if self.flooded() {
            ui::warn("somebody floods our ports with unrelated packets: answers got lost, and open ports may be missing");
        } else if let [ip, more @ ..] = &self.fled[..] {
            ui::warn(&format!("{ip}{} stopped answering during the scan and may be blocking us", if more.is_empty() { String::new() } else { format!(" and {} more", more.len()) }));
        }
        let (ports, late) = (self.cx.ports, self.late);
        self.jobs.into_iter().filter_map(|j| match j {
            Job::Done(r) => Some(r),
            Job::Active(mut h) => {
                // Stopped during its second chance: the first one had found nothing.
                h.lost_cause |= late && h.heard == 0;
                Some(h.result(&ports))
            }
            Job::Queued(r) if late => Some(HostScan { ip: r.ip, open: vec![], closed: 0, filtered: ports.len(), os: String::new() }),
            _ => None,
        }).collect()
    }

    fn flooded(&self) -> bool { self.dropped > self.cx.packets + 1000 }

    /// Attend to host `j`, whose turn was set for `at`. Returns the number of probes sent.
    fn serve(&mut self, j: usize, at: u64, now: u64) -> usize {
        let Some(Job::Active(host)) = self.jobs.get_mut(j).filter(|h| matches!(h, Job::Active(h) if h.wake == at)) else { return 0 };
        host.expire(&self.cx, now);
        host.watch(now);
        self.cx.lossy |= host.heard > 0 && host.lost >= 1.0;
        if host.heard > 0 { self.crowd.leave(host.route.ip); }
        self.cx.tally(host, true);
        let sent = host.fire(&mut self.cx, now);
        let finished = host.wrap_up(&self.cx, now);
        let working = !finished && host.heard > 0 && (host.pass == 0 || host.before > 0);
        self.cx.working = (self.cx.working + usize::from(working)).saturating_sub(usize::from(host.working));
        host.working = working;
        if !finished {
            self.cx.tally(host, true);
            host.wake = host.next_event(&self.cx, now);
            self.queue.push(Reverse((host.wake, j)));
        } else if let Job::Active(mut host) = std::mem::replace(&mut self.jobs[j], Job::Skipped) {
            self.cx.tally(&mut host, false);
            self.cx.hosts -= 1;
            if host.fled { self.fled.push(host.route.ip); }
            self.crowd.asked(host.route.ip, host.sought);
            let untested = host.probes.iter().filter(|p| matches!(p.state, State::New | State::Flying | State::Waiting)).count();
            if host.pass == 0 { self.cx.bar.inc(untested as u64); }
            // ARP requests get lost, too. If anything did, ask again when the network is quiet.
            if host.heard == 0 && host.gone.is_some() && !self.late { self.absent.push((j, host.route.clone())); }
            self.jobs[j] = Job::Done(host.result(&self.cx.ports));
        }
        sent
    }

    /// Replies we were too slow to read are losses for everybody.
    fn overrun(&mut self, drops: u32, now: u64) {
        self.dropped += u64::from(drops);
        // Answers do not outnumber our packets. This is somebody else's traffic, which
        // goes on however slow we are, so slowing down would only freeze the scan.
        if self.flooded() { return; }
        // Nor does it help while the buffer has ample room for all that is under way.
        let ours = self.cx.flying * 8 >= self.cx.room;
        for (j, job) in self.jobs.iter_mut().enumerate() {
            let Job::Active(host) = job else { continue };
            host.lost += f64::from(drops) / self.cx.hosts as f64;
            if ours { host.win.cut(now, host.win.size * 0.5); }
            host.rouse(&mut self.queue, j);
        }
    }

    /// Look up in the kernel's ARP table which neighbours do not exist.
    fn neighbours(&mut self, now: u64) {
        for l in std::fs::read_to_string("/proc/net/arp").unwrap_or_default().lines().skip(1) {
            let mut f = l.split_whitespace();
            let (Some(Ok(ip)), Some(flags)) = (f.next().map(str::parse::<IpAddr>), f.nth(1)) else { continue };
            let Some(&j) = self.by_ip.get(&ip) else { continue };
            if let Some(Job::Active(h)) = self.jobs.get_mut(j) {
                if flags == "0x0" { h.absent(now); } else { h.gone = None; }
                if h.lost_cause { h.rouse(&mut self.queue, j); }
            }
        }
    }

    fn hear(&mut self, slot: u16, h: Heard, now: u64) {
        let Some(&j) = self.by_ip.get(&h.from) else { return };
        let Some(job) = self.jobs.get_mut(j) else { return };
        let of = |port: u16| self.index[usize::from(port)];
        match job {
            Job::Active(host) if host.route.src == h.us => {
                let bar = &self.cx.bar;
                host.rouse(&mut self.queue, j);
                match h.what {
                    What::SynAck { port, os, .. } => {
                        let Some(i) = of(port).map(usize::from) else { return };
                        if host.probes.get(i).is_some_and(|p| p.state != State::Is(PortState::Open)) { *host.os.entry(os).or_default() += 1; }
                        host.pulse.open.get_or_insert(port);
                        host.learn(i, slot, PortState::Open, now, bar);
                        if slot >= TRIES { host.pong(slot, now); }
                    }
                    What::Reset { port, .. } => {
                        let Some(i) = of(port).map(usize::from) else { return };
                        host.pulse.reset(port);
                        host.learn(i, slot, PortState::Closed, now, bar);
                        if slot >= TRIES { host.pong(slot, now); }
                    }
                    What::Refused { port, code, by, .. } => {
                        let Some(i) = of(port).map(usize::from) else { return };
                        match refusal(h.from.is_ipv6(), code) {
                            Some(last) if last || by == h.from => host.learn(i, slot, PortState::Filtered, now, bar),
                            Some(_) => host.unreachable(i, by == h.us, now, bar),
                            None => {}
                        }
                    }
                    What::Pong { .. } => host.pong(slot, now),
                }
            }
            // Very late, but an open port is worth correcting the result.
            Job::Done(r) => if let What::SynAck { port, .. } = h.what && let Err(at) = r.open.binary_search(&port) && r.filtered > 0 {
                r.open.insert(at, port);
                r.filtered -= 1;
            },
            _ => {}
        }
    }
}

// ------------------------------------------------------------- host discovery

/// A directly attached network from the kernel's IPv4 routing table.
struct Lan { net: u32, mask: u32, gateway: u32, metric: u32, name: String }

fn lans() -> Vec<Lan> {
    let text = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    text.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        // Addresses are printed as host-order hex of network-order bytes.
        let addr = |i: usize| Some(u32::from_be(u32::from_str_radix(f.get(i)?, 16).ok()?));
        Some(Lan { net: addr(1)?, gateway: addr(2)?, mask: addr(7)?, metric: f.get(6)?.parse().ok()?, name: f.first()?.to_string() })
    }).collect()
}

/// Index and MAC address of an Ethernet-like interface that uses ARP.
fn hardware(name: &str) -> Option<(i32, [u8; 6])> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    // SAFETY: an all-zero ifreq is valid.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    // The last byte stays zero to end the string.
    for (to, from) in req.ifr_name.iter_mut().take(libc::IFNAMSIZ - 1).zip(name.bytes()) { *to = from as libc::c_char; }
    let mut ask = |what| {
        // SAFETY: these requests read the name and write only inside the ifreq.
        (unsafe { libc::ioctl(sock.as_raw_fd(), what, &raw mut req) } == 0).then_some(req.ifr_ifru)
    };
    // SAFETY: after a successful call the kernel has filled in the matching union field.
    let (flags, index, hw) = unsafe { (ask(libc::SIOCGIFFLAGS)?.ifru_flags, ask(libc::SIOCGIFINDEX)?.ifru_ifindex, ask(libc::SIOCGIFHWADDR)?.ifru_hwaddr) };
    if hw.sa_family != libc::ARPHRD_ETHER || i32::from(flags) & libc::IFF_NOARP != 0 { return None; }
    let mut mac = [0; 6];
    for (to, from) in mac.iter_mut().zip(hw.sa_data) { *to = from as u8; }
    Some((index, mac))
}

/// Asks the local network who has an address. Firewalls do not stop ARP.
struct Arp { sock: Socket }

impl Arp {
    fn open() -> io::Result<Self> {
        let proto = i32::from((libc::ETH_P_ARP as u16).to_be());
        let sock = Socket::new(Domain::PACKET, Type::DGRAM, Some(Protocol::from(proto)))?;
        sock.set_nonblocking(true)?;
        Ok(Self { sock })
    }

    fn ask(&self, (index, mac): (i32, [u8; 6]), us: Ipv4Addr, who: Ipv4Addr) -> io::Result<()> {
        let mut p = [0u8; 28];
        p[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]); // Ethernet, IPv4, request
        p[8..14].copy_from_slice(&mac);
        p[14..18].copy_from_slice(&us.octets());
        p[24..28].copy_from_slice(&who.octets());
        // SAFETY: the zeroed storage is large enough for a sockaddr_ll and is filled in as one.
        let ((), everybody) = unsafe {
            SockAddr::try_init(|storage, len| {
                let a = &mut *storage.cast::<libc::sockaddr_ll>();
                a.sll_family = libc::AF_PACKET as u16;
                a.sll_protocol = (libc::ETH_P_ARP as u16).to_be();
                a.sll_ifindex = index;
                a.sll_halen = 6;
                a.sll_addr = [255, 255, 255, 255, 255, 255, 0, 0];
                *len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                Ok(())
            })?
        };
        self.sock.send_to(&p, &everybody).map(|_| ())
    }

    /// Sender of a request or reply.
    fn sender(p: &[u8]) -> Option<Ipv4Addr> {
        (p.starts_with(&[0, 1, 8, 0, 6, 4, 0]) && matches!(p.get(7), Some(1 | 2))).then(|| be32(p, 14).map(Ipv4Addr::from))?
    }

    /// Senders of all ARP packets that have arrived: whoever talks is up.
    fn listen(&self, mut up: impl FnMut(Ipv4Addr)) {
        let mut b = [0u8; 64];
        for _ in 0..4096 {
            match (&self.sock).read(&mut b) {
                Ok(n) => if let Some(ip) = b.get(..n).and_then(Self::sender) { up(ip); },
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
}

/// Questions for a host that is not on the local network, asked in two rounds.
const QUESTIONS: u16 = 4;

struct Candidate {
    route: Route,
    lan: Option<(i32, [u8; 6])>,
    up: bool,
    /// When it was asked first, and whether it has been asked everything.
    asked: u64, done: bool,
    given_up: bool,
}

fn find(targets: &[IpAddr], wait: Duration, rate: Option<u32>, halt: &Halt) -> Result<Vec<IpAddr>> {
    let net = Net::open(targets)?;
    let arp = Arp::open().context("cannot open a socket for ARP")?;
    let table = lans();
    let mut cards: HashMap<&str, Option<(i32, [u8; 6])>> = HashMap::new();
    let mut list: Vec<Candidate> = Vec::new();
    let mut by_ip = HashMap::new();
    for (ip, route) in routes(targets)? {
        let Some(route) = route else { continue };
        // Traffic to our own addresses comes from the address itself.
        let up = ip.is_loopback() || route.src == ip;
        let lan = match ip {
            IpAddr::V4(a) => {
                let hit = table.iter().filter(|l| u32::from(a) & l.mask == l.net).max_by_key(|l| (l.mask, Reverse(l.metric)));
                hit.filter(|l| l.gateway == 0).and_then(|l| *cards.entry(&l.name).or_insert_with(|| hardware(&l.name)))
            }
            IpAddr::V6(_) => None,
        };
        by_ip.insert(ip, list.len());
        list.push(Candidate { route, lan, up, asked: 0, done: false, given_up: false });
    }

    let wait = wait.as_micros().clamp(20_000, 30_000_000) as u64;
    let bar = ui::bar(list.len() as u64, "host discovery");
    // Small networks are asked all at once, so there an estimate would be nonsense.
    let eta = if list.len() > 2 * MAX_SILENT { ", eta {eta}" } else { "" };
    if let Ok(style) = ProgressStyle::with_template(&format!("{{spinner:.cyan}} {{msg}} [{{bar:32.cyan/blue}}] {{pos}}/{{len}} asked{eta}")) { bar.set_style(style.progress_chars("━╸─")); }
    let (mut inbox, mut crowd, mut purse, mut unsent) = (Vec::new(), Crowd::default(), Purse::new(rate.map_or(BLIND_RATE, f64::from).min(BLIND_RATE)), Unsent::default());
    // What to do next: when, for which host, and the number of the question.
    let mut todo: BinaryHeap<Reverse<(u64, usize, u16)>> = BinaryHeap::new();
    let mut next = 0;
    let mut found = list.iter().filter(|c| c.up).count();
    let (mut open, mut done) = (list.len() - found, found);
    let mut quiet = list.iter().filter(|c| !c.up && c.lan.is_some()).count();
    while open > 0 && !halt.now() {
        let now = net.now();
        crowd.tidy(now);
        while let Some(c) = list.get(next) {
            if !c.up {
                // For neighbours we send the ARP requests ourselves, so no table fills up.
                if c.lan.is_none() {
                    if crowd.full(c.route.ip) { break; }
                    crowd.enter(c.route.ip);
                    crowd.asked(c.route.ip, now);
                }
                todo.push(Reverse((now, next, 0)));
            }
            next += 1;
        }
        purse.fill(now, 10_000.0);
        while purse.ready() && let Some(&Reverse((at, i, n))) = todo.peek() && at <= now {
            todo.pop();
            let Some(c) = list.get_mut(i).filter(|c| !c.up) else { continue };
            if n == 2 * QUESTIONS { (c.given_up, open) = (true, open - 1); continue; }
            let (r, round) = (&c.route, n / QUESTIONS);
            // Neighbours that ignore ARP are down. But if there are only a few, make
            // sure by asking through the kernel, whose routes may be more special.
            let brief = c.lan.is_some() && (round == 0 || quiet > 256);
            let sent = match (n % QUESTIONS, c.lan, r.src, r.ip) {
                // Broadcasts are a burden for the whole network, so they cost more, unless there is a limit anyway.
                (0, Some(card), IpAddr::V4(us), IpAddr::V4(who)) => { if rate.is_none() { purse.level -= 3.0; } arp.ask(card, us, who) }
                (0, ..) => net.ping(r, round, false),
                (1, ..) => net.syn(r, 443, round),
                (2, ..) => net.ack(r, 80, 4 + round),
                (_, _, _, IpAddr::V4(_)) => net.ping(r, 4 + round, true),
                _ => Ok(()),
            };
            purse.pay();
            match sent {
                // Let the queue drain. The second round makes up for this one.
                Err(e) if congested(&e) => purse.level -= purse.rate / 100.0,
                Err(e) => unsent.note(e),
                Ok(()) => {}
            }
            if n == 0 { c.asked = now; }
            let then = if brief || n % QUESTIONS == QUESTIONS - 1 { (round + 1) * QUESTIONS } else { n + 1 };
            let at = if then == 2 * QUESTIONS {
                (c.done, done) = (true, done + 1);
                now + wait
            } else if then == QUESTIONS {
                // Ask again while the last router still looks for the host.
                (c.asked + wait.min(2_500_000)).max(now)
            } else {
                // Quick hosts get a moment to answer, so they are not asked four times.
                now + 5000
            };
            todo.push(Reverse((at, i, then)));
        }

        let mut wake = todo.peek().map_or(u64::MAX, |Reverse((at, ..))| *at).max(if purse.ready() { 0 } else { purse.next() });
        if next < list.len() { wake = wake.min(crowd.leaving.peek().map_or(0, |Reverse((at, _))| *at)); }
        doze(net.wires().map(|w| &w.rx).chain([&arp.sock]), Duration::from_micros(wake.saturating_sub(net.now())));
        net.listen(&mut inbox);
        let mut alive = |ip: IpAddr| if let Some(c) = by_ip.get(&ip).and_then(|i| list.get_mut(*i)) && !c.up {
            (c.up, found) = (true, found + 1);
            if !c.given_up { open -= 1; }
            if !c.done { done += 1; }
            quiet -= usize::from(c.lan.is_some());
            crowd.leave(ip);
        };
        for (_, h) in inbox.drain(..) {
            // A router's "unreachable" is no sign of life, one from the host itself is.
            if !matches!(h.what, What::Refused { by, .. } if by != h.from) { alive(h.from); }
        }
        arp.listen(|ip| alive(ip.into()));
        bar.set_message(format!("host discovery, {found} up"));
        bar.set_position(done as u64);
    }
    bar.finish_and_clear();
    unsent.report();
    Ok(list.into_iter().filter(|c| c.up).map(|c| c.route.ip).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const US: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const HOST: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    fn six(n: u16) -> IpAddr { Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n).into() }
    fn bytes(p: &Packet) -> &[u8] { &p.buf[..p.len] }

    /// ICMP "unreachable" from `by`, quoting `len` bytes of a packet we sent.
    fn unreachable(by: IpAddr, code: u8, quoted: &Packet, len: usize) -> Packet {
        let (proto, kind) = if by.is_ipv6() { (libc::IPPROTO_ICMPV6, 1) } else { (libc::IPPROTO_ICMP, 3) };
        let mut b = vec![kind, code, 0, 0, 0, 0, 0, 0];
        b.extend(&bytes(quoted)[..len]);
        packet(by, if by.is_ipv6() { six(1) } else { US }, proto, &b, 2)
    }

    #[test]
    fn checksums() {
        // The example of RFC 1071, section 3.
        assert_eq!(!fold(sum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7])), 0xddf2);
        // The sum over a correct packet, checksum included, comes out as zero.
        let p = tcp(US, HOST, (40000, 80), 7, 0, SYN);
        assert_eq!((fold(sum(&p.buf[..20])), p.len), (0, 60));
        assert_eq!(fold(sum(&p.buf[12..20]) + 6 + 40 + sum(&p.buf[20..60])), 0);
        let p = icmp(US, HOST, 1, 2, 3, true);
        assert_eq!(fold(sum(&bytes(&p)[20..])), 0);
        for p in [tcp(six(1), six(2), (40000, 80), 7, 0, SYN), icmp(six(1), six(2), 1, 2, 3, false)] {
            assert_eq!(fold(sum(&bytes(&p)[8..40]) + u32::from(p.buf[6]) + p.len as u32 - 40 + sum(&bytes(&p)[40..])), 0);
        }
    }

    #[test]
    fn replies_are_understood() {
        let p = tcp(HOST, US, (443, 40000), 1, 99, SYN | ACK);
        assert_eq!(parse(bytes(&p)), Some(Heard { from: HOST, us: US, ours: 40000, what: What::SynAck { port: 443, ack: 99, os: "" } }));
        let p = tcp(six(2), six(1), (443, 40000), 5, 99, RST | ACK);
        assert_eq!(parse(bytes(&p)).unwrap().what, What::Reset { port: 443, ack: 99, seq: 5 });
        // Our own SYN, seen on the loopback interface, is no reply.
        assert_eq!(parse(bytes(&tcp(US, US, (40000, 40001), 5, 0, SYN))), None);
        // Routers may quote only the first eight bytes of the transport header.
        let router = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254));
        let e = unreachable(router, 13, &tcp(US, HOST, (40000, 25), 77, 0, SYN), 28);
        assert_eq!(parse(bytes(&e)), Some(Heard { from: HOST, us: US, ours: 40000, what: What::Refused { port: 25, seq: 77, code: 13, by: router } }));
        let e = unreachable(six(9), 1, &tcp(six(1), six(2), (40000, 25), 77, 0, SYN), 48);
        assert_eq!(parse(bytes(&e)).unwrap().from, six(2));
    }

    #[test]
    fn garbage_is_harmless() {
        let good = [
            tcp(HOST, US, (443, 40000), 1, 99, SYN | ACK), icmp(HOST, US, 1, 2, 3, false), tcp(six(2), six(1), (1, 2), 3, 4, RST),
            unreachable(HOST, 3, &tcp(US, HOST, (40000, 25), 77, 0, SYN), 60),
        ];
        let mut rng = fastrand::Rng::with_seed(1);
        for i in 0..200_000 {
            let p = &good[i % good.len()];
            let mut b = p.buf;
            for _ in 0..rng.usize(1..6) { b[rng.usize(..p.len)] = rng.u8(..); }
            let _ = parse(&b[..rng.usize(..=p.len)]);
        }
        assert_eq!(options(&[2, 4, 5, 180, 1, 3, 3, 8, 8]), ("MNWT".into(), 8));
        assert_eq!(options(&[2, 0, 1, 1]).0, "M");
        assert_eq!(options(&[1, 0, 1]).0, "NE");
    }

    #[test]
    fn only_replies_with_our_cookie_count() {
        let net = Net::open(&[]).unwrap(); // needs no privileges without targets
        let c = net.cookie(HOST, 80, 3);
        let ok = |p: Packet| parse(bytes(&p)).and_then(|h| net.genuine(h)).map(|(slot, _)| slot);
        let to = net.base + 3;
        assert_eq!(ok(tcp(HOST, US, (80, to), 5, c.wrapping_add(1), SYN | ACK)), Some(3));
        assert_eq!(ok(tcp(HOST, US, (80, to), 0, c.wrapping_add(1), RST | ACK)), Some(3));
        assert_eq!(ok(tcp(HOST, US, (80, to), c, 0, RST)), Some(3)); // answer to our ACK
        assert_eq!(ok(unreachable(HOST, 3, &tcp(US, HOST, (to, 80), c, 0, SYN), 28)), Some(3));
        // Wrong number, port, address or slot.
        assert_eq!(ok(tcp(HOST, US, (80, to), 5, c.wrapping_add(2), SYN | ACK)), None);
        assert_eq!(ok(tcp(HOST, US, (81, to), 5, c.wrapping_add(1), SYN | ACK)), None);
        assert_eq!(ok(tcp(US, US, (80, to), 5, c.wrapping_add(1), SYN | ACK)), None);
        assert_eq!(ok(tcp(HOST, US, (80, to + 1), 5, c.wrapping_add(1), SYN | ACK)), None);
        assert_eq!(ok(tcp(HOST, US, (80, net.base.wrapping_sub(1)), 5, c.wrapping_add(1), SYN | ACK)), None);
        assert_eq!(ok(unreachable(HOST, 3, &tcp(US, HOST, (to, 80), c ^ 1, 0, SYN), 28)), None);
        assert_eq!(ok(icmp(HOST, US, net.base, 2, net.cookie(HOST, 0, 2), false)), None); // a request, not a reply
    }

    /// Just enough BPF to run `filter` the way the kernel does.
    fn accepts(program: &[Op], b: &[u8]) -> bool {
        let (mut a, mut x, mut at) = (0u32, 0u32, 0usize);
        loop {
            let (op, yes, no, k) = program[at];
            at += 1;
            let load = |o: u32, n: usize| b.get(o as usize..o as usize + n).map(|v| v.iter().fold(0, |s, c| s << 8 | u32::from(*c)));
            let loaded = match op { 0x30 => load(k, 1), 0x28 => load(k, 2), 0x50 => load(x + k, 1), 0x48 => load(x + k, 2), 0xb1 => load(k, 1), _ => Some(a) };
            let Some(v) = loaded else { return false }; // reading past the end rejects
            match op {
                0x30 | 0x28 | 0x50 | 0x48 => a = v,
                0xb1 => x = (v & 15) * 4,
                0x15 => at += usize::from(if a == k { yes } else { no }),
                0x35 => at += usize::from(if a >= k { yes } else { no }),
                0x45 => at += usize::from(if a & k != 0 { yes } else { no }),
                0x05 => at += k as usize,
                0x54 => a &= k,
                0x64 => a <<= k,
                0x0c => a = a.wrapping_add(x),
                0x14 => a = a.wrapping_sub(k),
                0x07 => x = a,
                0x06 => return k > 0,
                _ => panic!("unknown opcode {op:#x}"),
            }
        }
    }

    #[test]
    fn filter_passes_what_we_need_and_nothing_else() {
        let base = 40000;
        for (v6, host, us) in [(false, HOST, US), (true, six(2), six(1))] {
            let f = filter(v6, base);
            let pass = |p: &Packet| accepts(&f, bytes(p));
            for (port, want) in [(base - 1, false), (base, true), (base + SLOTS - 1, true), (base + SLOTS, false)] {
                assert_eq!(pass(&tcp(host, us, (80, port), 1, 2, SYN | ACK)), want, "{port} v6={v6}");
                assert_eq!(pass(&unreachable(host, 1, &tcp(us, host, (port, 80), 1, 2, SYN), if v6 { 60 } else { 28 })), want, "quoted {port} v6={v6}");
            }
            let mut echo = icmp(host, us, base, 1, 2, false);
            assert!(!pass(&echo), "an echo request is not for us");
            echo.buf[if v6 { 40 } else { 20 }] = if v6 { 129 } else { 0 };
            assert!(pass(&echo));
            echo.buf[if v6 { 44 } else { 24 }] = 0;
            assert!(!pass(&echo), "somebody else's ping");
        }
        // An IP header with options moves everything behind it.
        let p = tcp(HOST, US, (80, base), 1, 2, SYN | ACK);
        let mut long = vec![0x46];
        long.extend(&bytes(&p)[1..20]);
        long.extend([1, 1, 1, 0]);
        long.extend(&bytes(&p)[20..]);
        assert!(accepts(&filter(false, base), &long) && parse(&long).is_some_and(|h| h.ours == base));
        // A later fragment has no ports, whatever its bytes look like.
        let mut late = p;
        late.buf[7] = 1;
        assert!(!accepts(&filter(false, base), bytes(&late)) && parse(bytes(&late)).is_none());
    }

    #[test]
    fn operating_systems() {
        // Options as real systems send them in a SYN/ACK.
        let linux = [2, 4, 5, 180, 4, 2, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1, 3, 3, 7];
        let windows = [2, 4, 5, 180, 1, 3, 3, 8, 1, 1, 4, 2];
        let mac = [2, 4, 5, 180, 1, 3, 3, 6, 1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8, 4, 2, 0, 0];
        let guess = |ttl, window, o: &[u8]| { let (order, scale) = options(o); guess_os(ttl, window, &order, scale) };
        assert_eq!(guess(57, 65160, &linux), "probably Linux");
        assert_eq!(guess(116, 65535, &windows), "probably Windows");
        assert_eq!(guess(64, 65535, &mac), "probably macOS or iOS");
        assert_eq!(guess(250, 4128, &[2, 4, 2, 24]), "probably network gear or an embedded device");
        assert_eq!((guess_os(64, 65535, "MNWST", 6), guess_os(128, 8192, "MNWST", 8), guess_os(64, 16384, "MNNSNWNNT", 6)), ("probably FreeBSD or a relative", "probably Windows", "probably OpenBSD"));
        // Shared by many systems, or contradictory.
        for (ttl, order) in [(64, "M"), (128, "M"), (64, ""), (128, "MSTNW"), (64, "MNWNNS")] { assert_eq!(guess_os(ttl, 8192, order, 8), "", "{ttl} {order}"); }
    }

    #[test]
    fn only_proper_arp_packets_count() {
        let mut p = [0, 1, 8, 0, 6, 4, 0, 2, 1, 2, 3, 4, 5, 6, 10, 0, 0, 2];
        assert_eq!(Arp::sender(&p), Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(Arp::sender(&p[..17]), None);
        p[7] = 3;
        assert_eq!(Arp::sender(&p), None);
        assert_eq!(Arp::sender(&[]), None);
    }

    #[test]
    fn packets_that_cannot_be_sent_are_reported() {
        let mut e = Engine::new(&[], &[1], &SynOpts { progress: false, ..Default::default() }, Halt(Arc::default())).unwrap();
        // A full queue is no failure: try again.
        assert!(!e.cx.sent(Err(ErrorKind::WouldBlock.into()), false, 1) && !e.cx.unsent.report());
        assert!(e.cx.sent(Ok(()), false, 1) && !e.cx.unsent.report());
        for _ in 0..3 { assert!(e.cx.sent(Err(ErrorKind::PermissionDenied.into()), false, 1)); }
        assert!(e.cx.unsent.0 == 3 && e.cx.unsent.report());
    }

    #[test]
    fn a_flood_does_not_freeze_the_scan() {
        // An engine without targets needs no privileges.
        let mut e = Engine::new(&[], &[1, 2, 3], &SynOpts { progress: false, ..Default::default() }, Halt(Arc::default())).unwrap();
        let mut host = Host::new(Route::find(Ipv4Addr::LOCALHOST.into()).unwrap(), 3, 1);
        host.win.size = 1000.0;
        (e.cx.hosts, e.cx.room, e.cx.packets) = (1, 4096, 10_000);
        e.jobs.push(Job::Active(Box::new(host)));
        let mut size = |flying, drops| {
            e.cx.flying = flying;
            e.overrun(drops, 1);
            let Some(Job::Active(h)) = e.jobs.first() else { panic!() };
            (h.win.size, e.flooded())
        };
        // Too few probes under way to fill the buffer, so they are not the cause.
        assert_eq!(size(100, 50), (1000.0, false));
        // Our own fault: slow down.
        assert_eq!(size(4000, 50), (500.0, false));
        // More packets than we ever asked for: going slower would not stop them.
        assert_eq!(size(4000, 20_000), (500.0, true));
    }

    #[test]
    fn a_network_has_only_so_many_silent_hosts_at_a_time() {
        let ip = |a, n: usize| IpAddr::from([10, a, (n >> 8) as u8, n as u8]);
        let mut c = Crowd::default();
        for n in 0..MAX_SILENT { assert!(!c.full(ip(1, n))); c.enter(ip(1, n)); }
        assert!(c.full(ip(1, 9999)) && !c.full(ip(2, 0)));
        c.leave(ip(1, 0));
        c.leave(ip(1, 0)); // counts once
        assert!(!c.full(ip(1, 9999)));
        c.enter(ip(1, 0));
        c.asked(ip(1, 1), 10);
        c.tidy(10);
        assert!(c.full(ip(1, 9999)));
        c.tidy(10 + ARP_SPAN);
        assert!(!c.full(ip(1, 9999)));
    }

    /// Feed a window with trials in which a path answers `share(size)` of the probes.
    fn drive(w: &mut Window, share: impl Fn(f64) -> f64, trials: usize) {
        for _ in 0..trials {
            let n = (w.size * 10.0).max(100.0);
            w.judge(1, n, (n * share(w.size)).floor(), w.size);
        }
    }

    #[test]
    fn window_backs_off_only_when_that_helps() {
        // A bottleneck that carries 100 probes at a time.
        let mut w = Window::new();
        drive(&mut w, |_| 1.0, 3);
        w.size = 3000.0;
        drive(&mut w, |size| (100.0 / size).min(1.0), 20);
        assert!((50.0..130.0).contains(&w.size), "{}", w.size);
        // Loss that has nothing to do with our speed must not slow us down for good.
        let mut w = Window::new();
        drive(&mut w, |_| 1.0, 3);
        w.size = 3000.0;
        drive(&mut w, |_| 0.6, 20);
        assert_eq!(w.size, 3000.0);
        // Mostly filtered: silence as such is no reason to brake.
        let mut w = Window::new();
        w.size = 3000.0;
        drive(&mut w, |_| 0.03, 20);
        assert_eq!(w.size, 3000.0);
        // Without such statistics, lost pings are.
        let mut w = Window::new();
        w.size = 100.0;
        for size in [100.0, 100.0, 64.0, 64.0, 64.0, 64.0] {
            w.pinged(1, false, 64.0);
            assert_eq!(w.size, size);
        }
    }

    #[test]
    fn a_reset_revives_pings_to_closed_ports() {
        let mut p = Pulse { mute: 6, closed: Some(1), echo: true, dead: vec![Via::Closed, Via::Echo], ..Default::default() };
        p.reset(7);
        assert!(p.mute == 0 && p.closed == Some(7) && p.dead == [Via::Echo]);
        p.reset(9);
        assert_eq!(p.closed, Some(7));
    }

    #[test]
    fn a_host_whose_limit_is_used_up_by_others_waits() {
        let mut h = Host::new(Route::find(Ipv4Addr::LOCALHOST.into()).unwrap(), 3, 1);
        (h.heard, h.pass, h.pulse.mute) = (1, 1, 1);
        let pass = |h: &mut Host, company, now| {
            for p in &mut h.probes { (p.state, p.tries) = (State::Silent, h.allowed); }
            let more = h.recheck(3, DOUBT, company, now);
            assert!(h.probes.iter().all(|p| p.tries < h.allowed || !more), "attempts must not run out");
            more
        };
        // However long it takes, and without overflowing a counter.
        for i in 1..2000 {
            assert!(pass(&mut h, true, i) && h.hold > i && h.poor == 0, "{i}");
        }
        // The others are finished: a few more attempts, then stop.
        let n = (0..100).take_while(|_| pass(&mut h, false, 1)).count();
        assert!((1..=usize::from(MAX_PASSES)).contains(&n), "{n}");
    }

    /// A host that has answered, with 1000 silent ports left, after passes that found this many.
    fn after(found: &[usize]) -> (Host, bool) {
        let mut h = Host::new(Route::find(Ipv4Addr::LOCALHOST.into()).unwrap(), 1000, 1);
        (h.heard, h.got, h.lost, h.win.size) = (1, 1000.0, 20.0, 1000.0);
        let mut more = true;
        for n in found {
            for p in &mut h.probes { p.state = State::Silent; }
            h.found = *n;
            more = h.recheck(1000, DOUBT, false, 1);
        }
        (h, more)
    }

    #[test]
    fn verification_knows_when_to_stop() {
        // 2% loss: of 1000 answers, 0.4 are missing after two attempts, too many to stop.
        assert!(after(&[1000]).1);
        // One turned up, then nothing more.
        assert!(!after(&[1000, 1, 0, 0]).1);
        // Every pass finds a third of what the last one found, so there are more, whatever pings say.
        let (h, more) = after(&[1000, 90, 30, 10, 3]);
        assert!(more && (1.0..3.0).contains(&h.left), "{}", h.left);
        // Always the same number: replies are limited. Go slower, and do not give up.
        let (h, more) = after(&[[1000].as_slice(), &[70; 30]].concat());
        assert!(more && h.poor <= 1 && h.win.size <= 4.0, "{} {}", h.poor, h.win.size);
        // Nothing ever answered: ask the likeliest ports once more, then stop.
        let mut h = Host::new(Route::find(Ipv4Addr::LOCALHOST.into()).unwrap(), 1000, 1);
        for p in &mut h.probes { p.state = State::Silent; }
        assert!(h.recheck(1000, DOUBT, false, 1) && h.again.len() == 256);
        assert!(!h.recheck(1000, DOUBT, false, 1));
    }
}

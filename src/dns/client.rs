//! A small DNS client: messages, resolvers and zone transfers.
use crate::{stop, ui};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout, timeout_at};

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const PTR: u16 = 12;
pub const MX: u16 = 15;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const SRV: u16 = 33;
pub const CAA: u16 = 257;
const AXFR: u16 = 252;

pub const NXDOMAIN: u8 = 3;

pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(48 + name.len());
    m.extend(id.to_be_bytes());
    m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion desired, one question
    for l in name.split('.').filter(|l| !l.is_empty()) {
        let l = &l.as_bytes()[..l.len().min(63)];
        m.push(l.len() as u8);
        m.extend(l);
    }
    m.push(0);
    m.extend(qtype.to_be_bytes());
    m.extend([0, 1]);
    m
}

/// The same with an EDNS record, which allows answers of more than 512 bytes.
fn query_edns(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut m = query(id, name, qtype);
    m[11] = 1;
    m.extend(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"); // 1232 bytes pass every network in one piece
    m
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rr { pub name: String, pub kind: u16, pub value: String }
#[derive(Debug)]
pub struct Msg { pub rcode: u8, truncated: bool, pub answers: Vec<Rr> }

fn u16_at(b: &[u8], i: usize) -> Option<u16> { Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?])) }

/// Read a possibly compressed name; returns it with the offset after it.
fn name_at(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    let (mut out, mut end, mut jumps, mut size) = (String::new(), None, 0, 1);
    loop {
        let n = usize::from(*b.get(i)?);
        if n == 0 { return Some((out, end.unwrap_or(i + 1))); }
        if n & 0xc0 == 0xc0 {
            jumps += 1;
            if jumps > 32 { return None; }
            end.get_or_insert(i + 2);
            i = (n & 0x3f) << 8 | usize::from(*b.get(i + 1)?);
            continue;
        }
        // Compression could blow a small message up to gigabytes, but no real name has more than 255 bytes.
        size += n + 1;
        if n > 63 || size > 255 { return None; }
        if !out.is_empty() { out.push('.'); }
        for c in b.get(i + 1..i + 1 + n)? {
            match c {
                b'.' | b'\\' => { out.push('\\'); out.push(char::from(*c)); }
                33..=126 => out.push(char::from(*c)),
                _ => { let _ = write!(out, "\\{c:03}"); }
            }
        }
        i += n + 1;
    }
}

/// Length-prefixed strings, as in TXT records.
fn strings(mut rd: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while let Some((n, rest)) = rd.split_first() {
        let (s, rest) = rest.split_at(usize::from(*n).min(rest.len()));
        out.push(String::from_utf8_lossy(s).into_owned());
        rd = rest;
    }
    out
}

fn hex(b: &[u8]) -> String { b.iter().fold(String::with_capacity(b.len() * 2), |mut s, b| { let _ = write!(s, "{b:02x}"); s }) }

/// The data of a record at `d`, written the way dig does.
fn value(b: &[u8], d: usize, len: usize, kind: u16) -> Option<String> {
    let rd = b.get(d..d.checked_add(len)?)?;
    // The root as a host means "none": a domain without mail, or a service that is not offered.
    let host = |i| name_at(b, i).map(|(n, _)| if n.is_empty() { ".".into() } else { n });
    let known = || Some(match kind {
        A => Ipv4Addr::from(<[u8; 4]>::try_from(rd).ok()?).to_string(),
        AAAA => Ipv6Addr::from(<[u8; 16]>::try_from(rd).ok()?).to_string(),
        NS | CNAME | PTR | 39 => host(d)?,
        SOA => {
            let (m, k) = name_at(b, d)?;
            let (r, k) = name_at(b, k)?;
            format!("{m} {r} {}", u32::from(u16_at(b, k)?) << 16 | u32::from(u16_at(b, k + 2)?))
        }
        MX => format!("{} {}", u16_at(b, d)?, host(d + 2)?),
        SRV => format!("{} {} {} {}", u16_at(b, d)?, u16_at(b, d + 2)?, u16_at(b, d + 4)?, host(d + 6)?),
        TXT | 99 => ui::clean(&strings(rd).concat()),
        13 => ui::clean(&strings(rd).join(" ")),
        17 => { let (m, k) = name_at(b, d)?; format!("{m} {}", name_at(b, k)?.0) }
        44 => format!("{} {} {}", rd.first()?, rd.get(1)?, hex(rd.get(2..)?)),
        CAA => {
            let n = 2 + usize::from(*rd.get(1)?);
            ui::clean(&format!("{} {} \"{}\"", rd[0], String::from_utf8_lossy(rd.get(2..n)?), String::from_utf8_lossy(rd.get(n..)?)))
        }
        _ => return None,
    });
    // RFC 3597. Different data must stay different.
    Some(known().unwrap_or_else(|| format!("\\# {len} {}", hex(rd))))
}

fn parse(b: &[u8]) -> Option<Msg> {
    let flags = u16_at(b, 2)?;
    if flags & 0x8000 == 0 { return None; }
    let (qd, an) = (u16_at(b, 4)?, u16_at(b, 6)?);
    let truncated = flags & 0x0200 != 0;
    let mut i = 12;
    for _ in 0..qd { i = name_at(b, i)?.1 + 4; }
    let mut answers = Vec::new();
    for _ in 0..an {
        let mut one = || {
            let (name, j) = name_at(b, i)?;
            let (kind, len) = (u16_at(b, j)?, usize::from(u16_at(b, j + 8)?));
            let value = value(b, j + 10, len, kind)?;
            i = j + 10 + len;
            Some(Rr { name, kind, value })
        };
        match one() { Some(r) => answers.push(r), None if truncated => break, None => return None }
    }
    Some(Msg { rcode: (flags & 15) as u8, truncated, answers })
}

/// Text of the first TXT record in a reply.
pub fn txt(m: &[u8]) -> Option<String> { parse(m)?.answers.into_iter().find(|r| r.kind == TXT).map(|r| r.value) }

/// Targets of all PTR records in a reply.
pub fn pointers(m: &[u8]) -> Vec<String> { parse(m).map(|m| m.answers.into_iter().filter(|r| r.kind == PTR).map(|r| r.value).collect()).unwrap_or_default() }

pub fn kind(k: u16) -> String {
    match k {
        A => "A", NS => "NS", CNAME => "CNAME", SOA => "SOA", PTR => "PTR", 13 => "HINFO", MX => "MX", TXT => "TXT", 17 => "RP", AAAA => "AAAA",
        29 => "LOC", SRV => "SRV", 35 => "NAPTR", 39 => "DNAME", 43 => "DS", 44 => "SSHFP", 46 => "RRSIG", 47 => "NSEC", 48 => "DNSKEY",
        50 => "NSEC3", 51 => "NSEC3PARAM", 52 => "TLSA", 59 => "CDS", 60 => "CDNSKEY", 61 => "OPENPGPKEY", 64 => "SVCB", 65 => "HTTPS",
        99 => "SPF", 256 => "URI", CAA => "CAA", _ => return format!("TYPE{k}"),
    }.into()
}

/// Name servers of a resolv.conf. Comments may follow the address, and a link-local one names its interface.
#[cfg_attr(windows, allow(dead_code))]
fn resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines().filter_map(|l| {
        let mut w = l.split_whitespace();
        let ip = w.next().filter(|k| *k == "nameserver").and_then(|_| w.next())?.split(['#', ';']).next()?;
        if ip.contains('%') { return (ip, 53).to_socket_addrs().ok()?.next(); }
        Some(SocketAddr::new(ip.parse().ok()?, 53))
    }).collect()
}

fn system() -> Vec<SocketAddr> {
    #[cfg(windows)]
    return super::windows::resolvers().into_iter().map(|ip| SocketAddr::new(ip, 53)).collect();
    #[cfg(not(windows))]
    resolv_conf(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
}

pub struct Resolver {
    pub servers: Vec<SocketAddr>,
    /// Servers that do not understand EDNS.
    plain: Vec<AtomicBool>,
    /// How many questions in a row a server left unanswered.
    dead: Vec<AtomicUsize>,
    /// Servers given by the user are equals and share the load. Those of the system have an order: only
    /// the first may know the internal names, so the others are asked only if it is dead.
    rotate: bool,
    turn: AtomicUsize,
    /// The first system resolver that ever answered.
    works: AtomicUsize,
}

impl Resolver {
    pub fn new(list: &[String]) -> Result<Self> {
        let mut servers = Vec::new();
        for s in list {
            let at = s.parse::<SocketAddr>().or_else(|_| s.parse::<IpAddr>().map(|ip| (ip, 53).into())).ok()
                .or_else(|| s.contains('%').then(|| (s.as_str(), 53).to_socket_addrs().ok()?.next()).flatten());
            servers.push(at.with_context(|| format!("bad resolver {s}, use IP or IP:port"))?);
        }
        let rotate = !servers.is_empty();
        if !rotate { servers = system(); }
        if servers.is_empty() { bail!("no system resolver found, pass one with -r"); }
        let plain = servers.iter().map(|_| AtomicBool::new(false)).collect();
        let dead = servers.iter().map(|_| AtomicUsize::new(0)).collect();
        Ok(Self { servers, plain, dead, rotate, turn: 0.into(), works: usize::MAX.into() })
    }

    /// Are these the resolvers of the system, not of the user's choice?
    pub fn shared(&self) -> bool { !self.rotate }

    pub async fn ask(&self, name: &str, qtype: u16) -> Result<Msg> {
        tokio::select! { r = self.tries(name, qtype) => r, _ = stop::wait() => Err(anyhow!("stopped")) }
    }

    async fn tries(&self, name: &str, qtype: u16) -> Result<Msg> {
        let n = self.servers.len();
        let order: Vec<usize> = if self.rotate {
            let start = self.turn.fetch_add(1, Relaxed);
            // Leave out those that never answer, unless that is all of them.
            let all = (0..n).map(|i| (start + i) % n);
            let alive: Vec<_> = all.clone().filter(|k| self.dead[*k].load(Relaxed) < 8).collect();
            if alive.is_empty() { all.collect() } else { alive }.into_iter().cycle().take(n.clamp(3, 6)).collect()
        } else {
            // A lost packet is no reason to believe the next system resolver, which may know less, so each is
            // asked twice, and one that is known to work three times.
            let w = self.works.load(Relaxed);
            let first = if w < n { vec![w; 3] } else { vec![] };
            first.into_iter().chain((0..n).filter(|k| *k != w).flat_map(|k| [k, k])).chain([0, 0]).take(6).collect()
        };
        let mut err = anyhow!("no answer");
        for k in order {
            let r = self.one(k, name, qtype).await;
            if r.is_ok() { self.dead[k].store(0, Relaxed); } else { self.dead[k].fetch_add(1, Relaxed); }
            match r {
                // SERVFAIL and REFUSED are worth another try, often on another server.
                Ok(m) if matches!(m.rcode, 2 | 5) => err = anyhow!("the server says {}", if m.rcode == 2 { "SERVFAIL" } else { "REFUSED" }),
                Ok(m) => {
                    let _ = self.works.compare_exchange(usize::MAX, k, Relaxed, Relaxed);
                    return Ok(m);
                }
                Err(e) => err = e,
            }
        }
        Err(err)
    }

    async fn one(&self, k: usize, name: &str, qtype: u16) -> Result<Msg> {
        let (server, plain) = (self.servers[k], &self.plain[k]);
        let mut m = udp(server, name, qtype, !plain.load(Relaxed)).await?;
        // FORMERR or NOTIMP from a server older than EDNS.
        if matches!(m.rcode, 1 | 4) && !plain.load(Relaxed) {
            m = udp(server, name, qtype, false).await?;
            if !matches!(m.rcode, 1 | 4) { plain.store(true, Relaxed); }
        }
        if m.truncated { m = Stream::open(server, name, qtype, Duration::from_secs(8)).await?.next().await?; }
        Ok(m)
    }

    /// Addresses of a name with all records on the way. If an alias leads nowhere, its target stands in for the
    /// addresses, so that dead aliases can be told apart. `None` if there is no such name.
    pub async fn ips(&self, name: &str) -> Result<Option<(Vec<Rr>, BTreeSet<String>)>> {
        let m = self.ask(name, A).await?;
        let mut rr = m.answers;
        if !rr.iter().any(|r| r.kind == A) && m.rcode == 0 {
            let v6 = self.ask(name, AAAA).await?;
            rr.extend(v6.answers.into_iter().filter(|r| r.kind == AAAA));
        }
        rr.retain(|r| matches!(r.kind, A | AAAA | CNAME));
        let mut ips: BTreeSet<_> = rr.iter().filter(|r| r.kind != CNAME).map(|r| r.value.clone()).collect();
        if ips.is_empty() { ips.extend(rr.iter().map(|r| r.value.to_lowercase())); }
        Ok((!rr.is_empty()).then_some((rr, ips)))
    }
}

async fn udp(server: SocketAddr, name: &str, qtype: u16, edns: bool) -> Result<Msg> {
    // A fresh socket per query gives a random source port as well as a random id.
    let s = UdpSocket::bind(if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).await?;
    s.connect(server).await?;
    let id = fastrand::u16(..);
    s.send(&if edns { query_edns(id, name, qtype) } else { query(id, name, qtype) }).await?;
    let mut buf = [0u8; 4096];
    let reply = async {
        loop {
            let n = s.recv(&mut buf).await?;
            if u16_at(&buf[..n], 0) == Some(id) { return parse(&buf[..n]).ok_or_else(|| anyhow!("malformed reply")); }
        }
    };
    timeout(Duration::from_secs(2), reply).await.map_err(|_| anyhow!("no answer from {server}"))?
}

/// Replies over TCP, all within one deadline, so that a server cannot hold us by being slow.
struct Stream { s: TcpStream, until: Instant, bytes: usize }

impl Stream {
    async fn open(server: SocketAddr, name: &str, qtype: u16, limit: Duration) -> Result<Self> {
        let until = Instant::now() + limit;
        let mut s = timeout_at(until.min(Instant::now() + Duration::from_secs(4)), TcpStream::connect(server)).await.map_err(|_| anyhow!("no answer over TCP"))??;
        let q = query(fastrand::u16(..), name, qtype);
        timeout_at(until, s.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat())).await??;
        Ok(Self { s, until, bytes: 0 })
    }
    async fn next(&mut self) -> Result<Msg> {
        let quiet = self.until.min(Instant::now() + Duration::from_secs(10));
        let len = timeout_at(quiet, self.s.read_u16()).await.map_err(|_| anyhow!("no answer over TCP"))??;
        let mut b = vec![0; len.into()];
        timeout_at(self.until, self.s.read_exact(&mut b)).await.map_err(|_| anyhow!("the answer stopped halfway"))??;
        self.bytes += b.len();
        parse(&b).ok_or_else(|| anyhow!("malformed reply"))
    }
}

/// Bounds for one zone transfer.
const TIME: Duration = Duration::from_secs(60);
const SIZE: usize = 64 << 20;
const RECORDS: usize = 250_000;

pub struct Zone { pub records: Vec<Rr>, pub complete: bool }

/// Ask for a whole zone. What came before an error or a limit is kept, because a part is just as much a leak.
pub async fn transfer(server: SocketAddr, zone: &str) -> Result<Zone> {
    let mut s = tokio::select! { s = Stream::open(server, zone, AXFR, TIME) => s?, _ = stop::wait() => bail!("stopped") };
    let (mut records, mut text, mut marks) = (Vec::new(), 0, 0);
    loop {
        let m = tokio::select! { m = s.next() => m, _ = stop::wait() => Err(anyhow!("stopped")) };
        let m = match m {
            Ok(m) if m.rcode != 0 && records.is_empty() => bail!("refused (code {})", m.rcode),
            Ok(m) if m.rcode == 0 && !m.answers.is_empty() => m,
            Err(e) if records.is_empty() => return Err(e),
            _ => return Ok(Zone { records, complete: false }),
        };
        if records.is_empty() && m.answers.first().is_none_or(|r| r.kind != SOA) { bail!("not a zone transfer"); }
        // The same SOA record opens and closes the transfer.
        marks += m.answers.iter().filter(|r| r.kind == SOA && r.name.eq_ignore_ascii_case(zone)).count();
        text += m.answers.iter().map(|r| r.name.len() + r.value.len()).sum::<usize>();
        records.extend(m.answers);
        if marks >= 2 { return Ok(Zone { records, complete: true }); }
        if s.bytes > SIZE || text > SIZE || records.len() > RECORDS { return Ok(Zone { records, complete: false }); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(kind: u16, rd: &[u8]) -> Vec<u8> {
        let mut m = query(7, "a.example.com", kind);
        (m[2], m[3], m[7]) = (0x81, 0x80, 1);
        m.extend(b"\xc0\x0c");
        m.extend(kind.to_be_bytes());
        m.extend(b"\x00\x01\x00\x00\x00\x3c");
        m.extend((rd.len() as u16).to_be_bytes());
        m.extend(rd);
        m
    }

    #[test]
    fn records_look_like_in_dig() {
        for (kind, rd, want) in [
            (A, &b"\x01\x02\x03\x04"[..], "1.2.3.4"), (AAAA, b"\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01", "2001:db8::1"), (CNAME, b"\x01b\xc0\x0e", "b.example.com"),
            (MX, b"\x00\x0a\x02mx\xc0\x0e", "10 mx.example.com"), (MX, b"\0\0\0", "0 ."), (SRV, b"\0\0\0\0\0\0\0", "0 0 0 ."), (SRV, b"\0\0\0\x64\x01\x85\x02dc\xc0\x0e", "0 100 389 dc.example.com"), (TXT, b"\x03v=s\x03pf1", "v=spf1"),
            (CAA, b"\0\x05issueletsencrypt.org", "0 issue \"letsencrypt.org\""), (CAA, b"\0\x09issuewild;", "0 issuewild \";\""), (44, b"\x04\x02\xab\xcd", "4 2 abcd"),
            (SOA, b"\x02ns\xc0\x0e\x05a.dmi\xc0\x0e\0\0\0\x07\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", "ns.example.com a\\.dmi.example.com 7"),
            (99, b"\x02hi", "hi"), (4242, b"\x01\x02", "\\# 2 0102"), (A, b"\x01", "\\# 1 01"), (CAA, b"\0\xffx", "\\# 3 00ff78"),
        ] {
            let m = parse(&reply(kind, rd)).unwrap();
            assert_eq!((m.answers[0].name.as_str(), m.answers[0].value.as_str()), ("a.example.com", want));
        }
        assert_eq!(txt(&reply(TXT, b"\x039.x")).as_deref(), Some("9.x"));
        assert_eq!(pointers(&reply(PTR, b"\x05_http\xc0\x0e")), ["_http.example.com"]);
    }

    #[test]
    fn names_have_a_limit() {
        // Labels of 63 bytes, each followed by a pointer to the one before.
        let (mut b, mut last) = (vec![0u8], 0usize);
        for _ in 0..6 {
            let at = b.len();
            b.push(63);
            b.extend([b'x'; 63]);
            if last == 0 { b.push(0) } else { b.extend([0xc0 | (last >> 8) as u8, last as u8]) }
            last = at;
        }
        assert!(name_at(&b, last).is_none());
        assert_eq!(name_at(&b, 1).unwrap().0.len(), 63);
    }

    #[test]
    fn survives_hostile_input() {
        let mut m = query(7, "x", A);
        m[2] = 0x81; m[7] = 1;
        let at = m.len() as u8;
        m.extend([0xc0, at]); // name that points to itself
        assert!(parse(&m).is_none());
        let kinds = [A, NS, SOA, MX, TXT, AAAA, SRV, CAA, 13, 17, 44, 77];
        for _ in 0..40_000 {
            let rd: Vec<u8> = std::iter::repeat_with(|| fastrand::choice([0u8, 1, 2, 0xc0, 12, fastrand::u8(..)]).unwrap_or(0)).take(fastrand::usize(0..40)).collect();
            let mut r = reply(kinds[fastrand::usize(..kinds.len())], &rd);
            for _ in 0..fastrand::usize(0..4) { let i = fastrand::usize(3..r.len()); r[i] = fastrand::u8(..); }
            r.truncate(fastrand::usize(..=r.len()));
            let _ = (parse(&r), txt(&r), pointers(&r));
        }
    }

    #[test]
    fn edns_is_well_formed() {
        let q = query_edns(1, "a.b", TXT);
        assert_eq!((q.len(), &q[10..12]), (12 + 5 + 4 + 11, &[0u8, 1][..]));
    }

    #[test]
    fn resolver_files() {
        let t = "# nameserver 9.9.9.9\nsearch corp.test\nnameserver 127.0.0.1 # vpn\nnameserver\t10.0.0.2;x\n nameserver fd00::1\nnameserver nonsense\nnameservers 1.1.1.1\n";
        assert_eq!(resolv_conf(t).iter().map(ToString::to_string).collect::<Vec<_>>(), ["127.0.0.1:53", "10.0.0.2:53", "[fd00::1]:53"]);
        // Interface 1 is the loopback on every system.
        if cfg!(target_os = "linux") { assert!(matches!(resolv_conf("nameserver fe80::1%lo")[..], [SocketAddr::V6(a)] if a.scope_id() == 1)); }
        assert!(Resolver::new(&["nope".into()]).is_err());
        assert_eq!(Resolver::new(&["127.0.0.1:5300".into(), "::1".into()]).unwrap().servers.len(), 2);
    }
}

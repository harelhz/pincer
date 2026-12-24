//! DNS enumeration with a small built-in client: records, zone transfer and
//! subdomain brute force with wildcard detection.
use crate::report::{Finding, Record, Report, Severity::*};
use crate::{net, ui};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub const SUBS: &str = include_str!("../data/subs.txt");
const A: u16 = 1;
const AAAA: u16 = 28;
const AXFR: u16 = 252;

#[derive(clap::Args, Clone, Debug)]
pub struct DnsArgs {
    /// Domain, e.g. example.com
    pub domain: String,
    /// Subdomain wordlist. Default: built-in list
    #[arg(short, long)]
    pub wordlist: Option<String>,
    /// Resolver as IP or IP:port (repeatable). Default: system resolvers
    #[arg(short, long)]
    pub resolver: Vec<String>,
    /// Queries in flight
    #[arg(short, long, default_value_t = 200)]
    pub threads: usize,
    /// Only look up records, no brute force
    #[arg(long)]
    pub no_brute: bool,
}

pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + name.len());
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

#[derive(Debug, Clone)]
struct Rr {
    name: String,
    kind: u16,
    value: String,
}
#[derive(Debug)]
struct Msg {
    rcode: u8,
    truncated: bool,
    answers: Vec<Rr>,
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Read a possibly compressed name; returns it with the offset after it.
fn name_at(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    let (mut out, mut end, mut jumps) = (String::new(), None, 0);
    loop {
        let n = *b.get(i)? as usize;
        if n == 0 {
            return Some((out, end.unwrap_or(i + 1)));
        }
        if n & 0xc0 == 0xc0 {
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            end.get_or_insert(i + 2);
            i = (n & 0x3f) << 8 | *b.get(i + 1)? as usize;
            continue;
        }
        if n > 63 {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&ui::clean(&String::from_utf8_lossy(
            b.get(i + 1..i + 1 + n)?,
        )));
        i += n + 1;
    }
}

fn parse(b: &[u8]) -> Option<Msg> {
    let flags = u16_at(b, 2)?;
    if flags & 0x8000 == 0 {
        return None;
    }
    let (qd, an) = (u16_at(b, 4)?, u16_at(b, 6)?);
    let mut i = 12;
    for _ in 0..qd {
        i = name_at(b, i)?.1 + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (name, j) = name_at(b, i)?;
        let kind = u16_at(b, j)?;
        let len = u16_at(b, j + 8)? as usize;
        let d = j + 10;
        let rd = b.get(d..d + len)?;
        let value = match kind {
            A => Ipv4Addr::from(<[u8; 4]>::try_from(rd).ok()?).to_string(),
            AAAA => Ipv6Addr::from(<[u8; 16]>::try_from(rd).ok()?).to_string(),
            2 | 5 | 12 => name_at(b, d)?.0,
            6 => {
                let (m, k) = name_at(b, d)?;
                format!("{m} {}", name_at(b, k)?.0)
            }
            15 => format!("{} {}", u16_at(b, d)?, name_at(b, d + 2)?.0),
            33 => format!("{} {}", name_at(b, d + 6)?.0, u16_at(b, d + 4)?),
            16 => {
                let (mut s, mut k) = (Vec::new(), 0);
                while k < rd.len() {
                    let n = rd[k] as usize;
                    s.extend(rd.get(k + 1..k + 1 + n)?);
                    k += n + 1;
                }
                ui::clean(&String::from_utf8_lossy(&s))
            }
            257 if len > 2 => {
                let n = rd[1] as usize;
                ui::clean(&String::from_utf8_lossy(rd.get(2 + n..)?))
            }
            _ => format!("{len} bytes"),
        };
        answers.push(Rr { name, kind, value });
        i = d + len;
    }
    Some(Msg {
        rcode: (flags & 15) as u8,
        truncated: flags & 0x0200 != 0,
        answers,
    })
}

fn kind(k: u16) -> String {
    match k {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        257 => "CAA",
        _ => return format!("TYPE{k}"),
    }
    .into()
}

struct Resolver {
    servers: Vec<SocketAddr>,
    turn: AtomicUsize,
}

impl Resolver {
    fn new(list: &[String]) -> Result<Self> {
        let mut servers = Vec::new();
        for s in list {
            servers.push(
                s.parse::<SocketAddr>()
                    .or_else(|_| s.parse::<IpAddr>().map(|ip| (ip, 53).into()))
                    .with_context(|| format!("bad resolver {s}"))?,
            );
        }
        if servers.is_empty()
            && let Ok(t) = std::fs::read_to_string("/etc/resolv.conf")
        {
            servers.extend(
                t.lines()
                    .filter_map(|l| l.strip_prefix("nameserver"))
                    .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                    .map(|ip| SocketAddr::new(ip, 53)),
            );
        }
        if servers.is_empty() {
            bail!("no system resolver found, pass one with -r");
        }
        Ok(Self {
            servers,
            turn: 0.into(),
        })
    }

    async fn ask(&self, name: &str, qtype: u16) -> Result<Msg> {
        let mut err = anyhow!("no answer");
        for _ in 0..3 {
            let s = self.servers[self.turn.fetch_add(1, Relaxed) % self.servers.len()];
            match udp(s, name, qtype).await {
                Ok(m) if m.truncated => {
                    return tcp(s, name, qtype)
                        .await?
                        .into_iter()
                        .next()
                        .ok_or_else(|| anyhow!("empty reply"));
                }
                // SERVFAIL and REFUSED are worth another try, often on another server.
                Ok(m) if matches!(m.rcode, 2 | 5) => err = anyhow!("server error {}", m.rcode),
                Ok(m) => return Ok(m),
                Err(e) => err = e,
            }
        }
        Err(err)
    }

    async fn ips(&self, name: &str) -> Option<(Vec<Rr>, BTreeSet<String>)> {
        let m = self.ask(name, A).await.ok()?;
        let mut rr = m.answers;
        if !rr.iter().any(|r| r.kind == A)
            && m.rcode == 0
            && let Ok(v6) = self.ask(name, AAAA).await
        {
            rr.extend(v6.answers);
        }
        let ips: BTreeSet<_> = rr
            .iter()
            .filter(|r| r.kind == A || r.kind == AAAA)
            .map(|r| r.value.clone())
            .collect();
        (!rr.is_empty()).then_some((rr, ips))
    }
}

async fn udp(server: SocketAddr, name: &str, qtype: u16) -> Result<Msg> {
    // A fresh socket per query gives a random source port as well as a random id.
    let s = UdpSocket::bind(if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    s.connect(server).await?;
    let id = fastrand::u16(..);
    s.send(&query(id, name, qtype)).await?;
    let mut buf = [0u8; 4096];
    timeout(Duration::from_secs(2), async {
        loop {
            let n = s.recv(&mut buf).await?;
            if u16_at(&buf[..n], 0) == Some(id) {
                return parse(&buf[..n]).ok_or_else(|| anyhow!("malformed reply"));
            }
        }
    })
    .await?
}

/// One reply for normal queries, the whole stream for a zone transfer.
async fn tcp(server: SocketAddr, name: &str, qtype: u16) -> Result<Vec<Msg>> {
    let mut s = timeout(Duration::from_secs(4), TcpStream::connect(server)).await??;
    let q = query(fastrand::u16(..), name, qtype);
    s.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat())
        .await?;
    let (mut out, mut soa) = (Vec::new(), 0);
    loop {
        let len = timeout(Duration::from_secs(5), s.read_u16()).await??;
        let mut b = vec![0; len as usize];
        timeout(Duration::from_secs(5), s.read_exact(&mut b)).await??;
        let m = parse(&b).ok_or_else(|| anyhow!("malformed reply"))?;
        if m.rcode != 0 {
            bail!("refused (code {})", m.rcode);
        }
        soa += m.answers.iter().filter(|r| r.kind == 6).count();
        let empty = m.answers.is_empty();
        out.push(m);
        if qtype != AXFR || soa >= 2 || empty || out.len() > 10_000 {
            return Ok(out);
        }
    }
}

pub async fn run(a: &DnsArgs) -> Result<Report> {
    let started = Instant::now();
    let domain = a.domain.trim_end_matches('.').to_lowercase();
    let res = Arc::new(Resolver::new(&a.resolver)?);
    let mut rep = Report::new("dns", &domain);
    let mut seen = HashSet::new();
    let mut keep = |rep: &mut Report, r: &Rr| {
        let new = seen.insert((r.name.to_lowercase(), r.kind, r.value.clone()));
        if new {
            rep.records.push(Record {
                name: r.name.clone(),
                kind: kind(r.kind),
                value: r.value.clone(),
            });
        }
        new
    };
    let show = |r: &Rr| {
        format!(
            "{:<36} {} {}",
            r.name,
            ui::cyan(&format!("{:<6}", kind(r.kind))),
            r.value
        )
    };

    ui::section(&format!("Records for {}", ui::clean(&domain)));
    let (mut ns, mut txt, mut has_mx) = (Vec::new(), Vec::new(), false);
    for t in [6, 2, A, AAAA, 15, 16, 257] {
        match res.ask(&domain, t).await {
            Ok(m) => {
                for r in &m.answers {
                    if keep(&mut rep, r) {
                        println!("{}", show(r));
                    }
                    match r.kind {
                        2 => ns.push(r.value.clone()),
                        16 => txt.push(r.value.clone()),
                        15 => has_mx = true,
                        _ => {}
                    }
                }
            }
            Err(e) => ui::warn(&format!("{} lookup failed: {e}", kind(t))),
        }
    }
    if has_mx {
        if !txt.iter().any(|t| t.starts_with("v=spf1")) {
            rep.findings.push(Finding::new(
                Low,
                "mail",
                "No SPF record",
                "Mail from this domain is easier to spoof.",
                &domain,
            ));
        }
        let dmarc = res
            .ask(&format!("_dmarc.{domain}"), 16)
            .await
            .map(|m| m.answers)
            .unwrap_or_default();
        match dmarc.iter().find(|r| r.value.starts_with("v=DMARC1")) {
            None => rep.findings.push(Finding::new(
                Low,
                "mail",
                "No DMARC record",
                "Receivers have no policy for spoofed mail.",
                &domain,
            )),
            Some(r) if r.value.replace(' ', "").contains(";p=none") => rep.findings.push(
                Finding::new(Info, "mail", "DMARC policy is 'none'", &r.value, &domain),
            ),
            _ => {}
        }
    }

    ns.sort();
    ns.dedup();
    let mut servers: Vec<(String, SocketAddr)> = Vec::new();
    for n in &ns {
        if let Some((_, ips)) = res.ips(n).await {
            servers.extend(
                ips.iter()
                    .filter_map(|i| Some((n.clone(), SocketAddr::new(i.parse().ok()?, 53)))),
            );
        }
    }
    // An explicit resolver may be the authoritative server itself.
    if !a.resolver.is_empty() {
        servers.extend(res.servers.iter().map(|s| (s.to_string(), *s)));
    }
    for (n, addr) in servers {
        let Ok(msgs) = tcp(addr, &domain, AXFR).await else {
            continue;
        };
        let all: Vec<_> = msgs.into_iter().flat_map(|m| m.answers).collect();
        if all.len() < 2 {
            continue;
        }
        rep.findings.push(Finding::new(
            High,
            "dns",
            "Zone transfer allowed",
            format!("{} records returned", all.len()),
            &n,
        ));
        ui::section(&format!("Zone transfer from {n}"));
        for r in &all {
            if keep(&mut rep, r) {
                println!("{}", show(r));
            }
        }
        break;
    }

    let mut n = 0;
    if !a.no_brute {
        let text = match &a.wordlist {
            Some(p) => String::from_utf8_lossy(
                &std::fs::read(p).with_context(|| format!("cannot read {p}"))?,
            )
            .into_owned(),
            None => SUBS.into(),
        };
        let words: Arc<Vec<String>> = Arc::new(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(String::from)
                .collect(),
        );
        let mut wild = BTreeSet::new();
        for _ in 0..3 {
            let label: String = std::iter::repeat_with(fastrand::lowercase)
                .take(14)
                .collect();
            if let Some((_, ips)) = res.ips(&format!("{label}.{domain}")).await {
                wild.extend(ips);
            }
        }
        ui::section("Subdomains");
        if !wild.is_empty() {
            ui::warn(&format!(
                "wildcard DNS ({}); hiding names that only resolve there",
                wild.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        let (wild, next) = (Arc::new(wild), Arc::new(AtomicUsize::new(0)));
        let pb = ui::bar(words.len() as u64, "subdomains");
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..net::socket_budget(a.threads).min(words.len()) {
            let (res, words, wild, next, pb, domain) = (
                res.clone(),
                words.clone(),
                wild.clone(),
                next.clone(),
                pb.clone(),
                domain.clone(),
            );
            set.spawn(async move {
                let mut out = Vec::new();
                while let Some(w) = words.get(next.fetch_add(1, Relaxed)) {
                    let name = format!("{w}.{domain}");
                    if let Some((rr, ips)) = res.ips(&name).await
                        && (wild.is_empty() || !ips.is_subset(&wild))
                    {
                        let via = rr
                            .iter()
                            .find(|r| r.kind == 5)
                            .map(|r| ui::dim(&format!(" via {}", r.value)))
                            .unwrap_or_default();
                        ui::line(
                            &pb,
                            &format!(
                                "{} {}{via}",
                                ui::green(&format!("{name:<36}")),
                                ips.into_iter().collect::<Vec<_>>().join(", ")
                            ),
                        );
                        out.push(rr);
                    }
                    pb.inc(1);
                }
                out
            });
        }
        while let Some(r) = set.join_next().await {
            for rr in r? {
                n += 1;
                for r in &rr {
                    keep(&mut rep, r);
                }
            }
        }
        pb.finish_and_clear();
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
        "{n} subdomains, {} records in {:.2}s",
        rep.records.len(),
        rep.seconds
    ));
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_compressed_answer() {
        let mut m = query(7, "a.example.com", A);
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 1;
        m.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04");
        let p = parse(&m).unwrap();
        assert_eq!(
            (p.answers[0].name.as_str(), p.answers[0].value.as_str()),
            ("a.example.com", "1.2.3.4")
        );
    }
    #[test]
    fn survives_hostile_input() {
        let mut m = query(7, "x", A);
        m[2] = 0x81;
        m[7] = 1;
        let at = m.len() as u8;
        m.extend([0xc0, at]); // name that points to itself
        assert!(parse(&m).is_none());
        for _ in 0..20_000 {
            let mut r: Vec<u8> = std::iter::repeat_with(|| fastrand::u8(..))
                .take(fastrand::usize(0..120))
                .collect();
            if r.len() > 7 {
                r[2] |= 0x80;
                r[4] = 0;
                r[5] = 1;
                r[6] = 0;
                r[7] = 3;
            }
            let _ = parse(&r);
        }
    }
}

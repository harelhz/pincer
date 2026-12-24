//! TLS auditor: protocol versions, cipher suites, certificate and known weak spots.
//!
//! The probes in `probe` write ClientHellos by hand and read the answers up to
//! the point where keys would be needed, so versions and suites that no
//! library offers any more can be tested too.
mod cert;
mod grade;
mod probe;
mod starttls;
mod suites;
mod wire;

use crate::report::{Finding, Report, Severity, TlsAudit, TlsCipher, TlsProtocol};
use crate::{stop, ui};
use anyhow::{Context, Result, anyhow, bail};
use cert::{Kind, Leaf, Trust};
use grade::{Input, Judged};
use indicatif::ProgressBar;
use probe::{Endpoint, Extras, Found, unless_stopped};
pub use starttls::Starttls;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use suites::{Strength, TLS12, TLS13};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::DnsName;
use wire::{Answer, Style, alert_name};

/// Connections in flight when nothing else is asked for. Servers may limit them per client.
const CONNECTIONS: usize = 10;
/// Targets audited side by side; they share the connection limit.
const TARGETS: usize = 8;
/// Progress steps per target: the first contact, five versions, the extras and the certificate.
const STEPS: u64 = 8;
/// Title of the finding that lists the features.
const FEATURES: &str = "TLS features";
/// Title of the finding that warns about gaps in the results.
const GAPS: &str = "TLS audit is incomplete";

#[derive(clap::Args, Clone, Debug)]
pub struct TlsArgs {
    /// host, host:port, [IPv6]:port or https:// URL; the default port is 443
    #[arg(required = true)]
    pub targets: Vec<String>,
    /// Server name to ask for, and to look for in the certificate
    #[arg(long, value_name = "NAME")]
    pub sni: Option<String>,
    /// Plain-text protocol to start TLS from (default: the usual one for the port)
    #[arg(long, value_name = "PROTOCOL")]
    pub starttls: Option<Starttls>,
    /// Longest wait for any single answer, in ms
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(1..=600_000))]
    pub timeout: u64,
    /// Connections in flight
    #[arg(short, long, default_value_t = CONNECTIONS)]
    pub threads: usize,
}

/// All results for one endpoint.
struct Inspection { audit: TlsAudit, findings: Vec<Finding>, found: Vec<Found>, extras: Extras, certs: Vec<Judged>, why: Vec<String> }

/// Audit one endpoint without printing anything.
///
/// `sni` is the name to ask for and to look for in the certificate; without it `host` is used
/// if it is a name. `starttls` is taken literally: `None` means that TLS starts at once, so pass
/// `Starttls::for_port(port)` to follow the usual port numbers.
///
/// The grade stays empty when the audit was interrupted, or cut short because the server is so
/// slow that it would take longer than 60 full timeouts (180 with STARTTLS). A finding says so then.
pub async fn audit(host: &str, addr: SocketAddr, sni: Option<&str>, starttls: Option<Starttls>, timeout: Duration) -> Result<(TlsAudit, Vec<Finding>)> {
    let slots = Arc::new(Semaphore::new(CONNECTIONS));
    let i = inspect(host, addr, sni, starttls, timeout, slots, &ProgressBar::hidden()).await?;
    Ok((i.audit, i.findings))
}

fn is_name(s: &str) -> bool { s.parse::<IpAddr>().is_err() && DnsName::try_from(s).is_ok() }

async fn inspect(host: &str, addr: SocketAddr, sni: Option<&str>, starttls: Option<Starttls>, wait: Duration, slots: Arc<Semaphore>, pb: &ProgressBar) -> Result<Inspection> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = sni.unwrap_or(host);
    let at = join(host, addr.port());
    // A final dot is fine in DNS but not allowed in SNI.
    let sni = Some(name.strip_suffix('.').unwrap_or(name)).filter(|n| is_name(n)).map(String::from);
    let ep = Arc::new(Endpoint::new(addr, sni, starttls, wait, slots));

    let hello = ep.greet().await;
    pb.inc(1);
    match &hello {
        Answer::Garbage(b) => bail!("{at} does not speak TLS{}", hint(b)),
        Answer::Failed(e) => bail!("{at}: {e}"),
        _ => {}
    }
    // See how it says no while nothing else is going on, to tell refusals from overload later.
    ep.habit(TLS12, Style::default()).await;
    let found: Vec<Found> = probe::each(suites::VERSIONS.into_iter().map(|v| {
        let (ep, pb) = (ep.clone(), pb.clone());
        async move { let r = ep.version(v).await; pb.inc(1); r }
    })).await.into_iter().flatten().collect();
    if found.is_empty() {
        bail!("{at}: {}", match () {
            () if stop::requested() => "stopped".into(),
            () if ep.overdue() => "the server is too slow to audit".into(),
            () => no_handshake(&hello, ep.sni.is_some()),
        });
    }

    let extras = ep.extras(&found).await;
    pb.inc(1);
    let mut chains: Vec<Vec<Vec<u8>>> = Vec::new();
    // Prefer what the newest version showed.
    for c in found.iter().rev().flat_map(|f| &f.chains) { if !chains.iter().any(|x| x.first() == c.first()) { chains.push(c.clone()); } }
    let mut unread = None;
    if chains.is_empty() && found.iter().any(|f| f.version == TLS13) {
        match encrypted_chains(&ep).await { Ok(c) => chains = c, Err(e) => unread = Some(ui::short(&e, 120)) }
    }
    if chains.is_empty() && unread.is_none() && found.iter().flat_map(|f| &f.suites).any(|a| suites::needs_certificate(&suites::name(a.suite))) {
        unread = Some("the server did not send it".into());
    }
    pb.inc(1);

    let now = now();
    let certs: Vec<Judged> = chains.iter().filter_map(|c| {
        let leaf = Leaf::parse(c.first()?)?;
        Some(Judged { trust: cert::trust(c, &leaf, now), name: leaf.covers(name), leaf })
    }).collect();
    if certs.len() < chains.len() { unread = Some("it is malformed".into()); }
    let input = Input {
        at: &at, host: name, by_address: name.parse::<IpAddr>().is_ok(), found: &found, extras: &extras, certs: &certs, unread: unread.as_deref(), now,
        relay: starttls == Some(Starttls::Smtp) && addr.port() == 25,
        // Ask twice before blaming the server.
        intolerant: Endpoint::broke_greeting(&hello, &found) && Endpoint::broke_greeting(&ep.greet().await, &found),
    };
    let grade::Verdict { mut grade, mut why, mut findings } = grade::judge(&input);
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut gaps = Vec::new();
    if stop::requested() || ep.overdue() {
        grade.clear();
        why.clear();
        gaps.push(if stop::requested() { "It was stopped early, so there is no grade." } else { "The server is so slow that the audit was cut short, so there is no grade." }.to_string());
    }
    let lost = ep.lost.load(Relaxed);
    if lost > 0 && gaps.is_empty() { gaps.push(format!("{} no usable answer, so suites may be missing. Try again with -t 2 or a longer --timeout.", if lost == 1 { "1 probe got".into() } else { format!("{lost} probes got") })); }
    if ep.stalls_halfway() { gaps.push("The server often goes silent in the middle of a handshake, so key sizes and certificates may be missing.".into()); }
    if !gaps.is_empty() { findings.push(Finding::new(Severity::Info, "tls", GAPS, gaps.join(" "), &at)); }
    // The audit has no place for these, and the terminal shows them as a table.
    let limits = Some(("Grade limited by", why.join(", "))).filter(|l| !l.1.is_empty());
    let facts = limits.into_iter().chain(grade::features(&found, &extras)).map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("; ");
    findings.push(Finding::new(Severity::Info, "tls", FEATURES, facts, &at));
    let audit = TlsAudit { target: at, grade, protocols: found.iter().map(protocol).collect(), cert: certs.first().map(|c| c.leaf.cert.clone()) };
    Ok(Inspection { audit, findings, found, extras, certs, why })
}

/// Seconds since 1970, as certificates count them.
fn now() -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64) }

/// Certificates of a server that only speaks TLS 1.3, where they are encrypted. It may have one of each kind.
async fn encrypted_chains(ep: &Endpoint) -> Result<Vec<Vec<Vec<u8>>>, String> {
    let first = cert::fetch(ep, Kind::Any, &[]).await?.0;
    let rsa = first.first().and_then(|c| Leaf::parse(c)).is_some_and(|l| l.rsa_bits.is_some());
    let second = cert::fetch(ep, if rsa { Kind::NotRsa } else { Kind::Rsa }, &[]).await.map(|r| r.0).unwrap_or_default();
    let mut out = vec![first, second];
    out.dedup_by(|b, a| a.first() == b.first());
    out.retain(|c| !c.is_empty());
    Ok(out)
}

fn protocol(f: &Found) -> TlsProtocol {
    let ciphers = f.suites.iter().map(|a| {
        let name = suites::name(a.suite);
        TlsCipher { strength: suites::weakness(&name, a.kx).map_or(Strength::Strong, |w| w.0).name().into(), name }
    }).collect();
    TlsProtocol { name: suites::version_name(f.version).into(), ciphers }
}

/// What a port that does not speak TLS seems to be.
fn hint(first: &[u8]) -> String {
    let text = ui::short(&String::from_utf8_lossy(first), 60);
    match () {
        () if text.starts_with("HTTP/") => ", it answers in plain HTTP".into(),
        () if text.starts_with("SSH-") => ", it is an SSH server".into(),
        () if text.starts_with("220") => ", it greets like a mail or FTP server; try --starttls smtp or --starttls ftp".into(),
        () if text.starts_with("* OK") => ", it is an IMAP server; try --starttls imap".into(),
        () if text.starts_with("+OK") => ", it is a POP3 server; try --starttls pop3".into(),
        () => String::new(),
    }
}

fn no_handshake(a: &Answer, named: bool) -> String {
    let what = match a {
        Answer::Alert(c) => format!("the server refused every TLS handshake ({})", alert_name(*c)),
        Answer::Stalled => "the port is open, but TLS handshakes get no answer".into(),
        Answer::Closed => "the port is open, but the server cuts off every TLS handshake".into(),
        _ => "the server agreed to no version and suite known here".into(),
    };
    what + if named { "" } else { "; it may need a server name, try --sni NAME" }
}

fn join(host: &str, port: u16) -> String { if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") } }

/// Host and port from `host`, `host:port`, `[v6]:port`, a bare IPv6 address or an https:// URL.
fn parse_target(s: &str) -> Result<(String, u16)> {
    let s = s.trim();
    if let Ok(ip) = s.parse::<Ipv6Addr>() { return Ok((ip.to_string(), 443)); }
    let url = match s.split_once("://") {
        Some((scheme, _)) if !scheme.eq_ignore_ascii_case("https") => bail!("{s}: only https:// URLs are supported, use host:port instead"),
        Some(_) => s.to_string(),
        None => format!("https://{s}"),
    };
    // The URL parser also takes care of brackets, user names, paths and international names.
    let url = reqwest::Url::parse(&url).with_context(|| format!("{s}: not a valid target"))?;
    let host = url.host_str().filter(|h| !h.is_empty()).ok_or_else(|| anyhow!("{s}: no host"))?;
    let port = url.port_or_known_default().filter(|p| *p > 0).ok_or_else(|| anyhow!("{s}: bad port"))?;
    Ok((host.trim_start_matches('[').trim_end_matches(']').to_string(), port))
}

/// The first address of a host that takes connections, IPv4 before IPv6. Without one there is
/// no need to find out again with every probe.
async fn reach(host: &str, port: u16, wait: Duration) -> Result<SocketAddr> {
    let found = timeout(wait, tokio::net::lookup_host((host, port))).await.map_err(|_| anyhow!("cannot resolve {host}: no answer"))?;
    let mut addrs: Vec<SocketAddr> = found.with_context(|| format!("cannot resolve {host}"))?.collect();
    addrs.sort_by_key(SocketAddr::is_ipv6);
    addrs.dedup();
    let at = join(host, port);
    let mut last = anyhow!("no address for {host}");
    for a in addrs {
        match timeout(wait, TcpStream::connect(a)).await {
            Ok(Ok(_)) => return Ok(a),
            Ok(Err(e)) => last = anyhow!("cannot connect to {at}: {e}"),
            Err(_) => last = anyhow!("cannot connect to {at}: no answer, the port may be filtered"),
        }
    }
    Err(last)
}

async fn one(a: Arc<TlsArgs>, host: String, port: u16, slots: Arc<Semaphore>, pb: ProgressBar) -> Result<(SocketAddr, Inspection)> {
    let wait = Duration::from_millis(a.timeout);
    let addr = unless_stopped(reach(&host, port, wait)).await.map_err(|e| anyhow!("{}: {e}", join(&host, port)))??;
    let go = |start| inspect(&host, addr, a.sni.as_deref(), start, wait, slots.clone(), &pb);
    let start = a.starttls.or_else(|| Starttls::for_port(port));
    // The port number is only a guess, so see whether TLS starts at once there after all.
    if a.starttls.is_none() && start.is_some() {
        let ep = Endpoint::new(addr, None, start, wait, slots.clone());
        let ready = unless_stopped(ep.connect()).await.is_ok_and(|c| c.is_ok());
        if !ready && let Ok(i) = go(None).await { return Ok((addr, i)); }
    }
    go(start).await.map(|i| (addr, i))
}

pub async fn run(a: &TlsArgs) -> Result<Report> {
    let started = Instant::now();
    if let Some(n) = &a.sni && !is_name(n) { bail!("--sni {n}: not a host name"); }
    let targets = a.targets.iter().map(|t| parse_target(t)).collect::<Result<Vec<_>>>()?;
    let mut rep = Report::new("tls", &a.targets.join(" "));
    let args = Arc::new(a.clone());
    let slots = Arc::new(Semaphore::new(a.threads.clamp(1, 1000)));
    let gate = Arc::new(Semaphore::new(TARGETS));
    let pb = ui::bar(targets.len() as u64 * STEPS, "TLS audit");
    let jobs: Vec<_> = targets.into_iter().map(|(host, port)| {
        let (args, slots, gate, pb) = (args.clone(), slots.clone(), gate.clone(), pb.clone());
        tokio::spawn(async move {
            let _turn = gate.acquire().await;
            if stop::requested() { bail!("{}: stopped", join(&host, port)); }
            one(args, host, port, slots, pb).await
        })
    }).collect();
    let total = jobs.len();
    for j in jobs {
        match j.await? {
            Ok((addr, i)) => {
                ui::line(&pb, &show(&i, addr));
                rep.findings.extend(i.findings);
                rep.tls.push(i.audit);
            }
            Err(e) if total == 1 && !stop::requested() => { pb.finish_and_clear(); return Err(e); }
            Err(e) => pb.suspend(|| ui::warn(&ui::clean(&format!("{e:#}")))),
        }
    }
    pb.finish_and_clear();
    if rep.tls.is_empty() && !stop::requested() { bail!("none of the {total} targets could be audited"); }
    rep.sort();
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    ui::info(&format!("{} of {total} target(s) audited in {:.1}s: {}", rep.tls.len(), rep.seconds, rep.summary()));
    Ok(rep)
}

fn paint(s: Strength, text: &str) -> String {
    match s { Strength::Strong => ui::green(text), Strength::Weak => ui::yellow(text), Strength::Insecure => ui::red(text) }
}

/// The whole result for one endpoint as terminal output.
fn show(i: &Inspection, addr: SocketAddr) -> String {
    let mut out = Vec::new();
    let ip = addr.ip().to_string();
    let place = if i.audit.target.contains(&ip) { String::new() } else { format!(" ({ip})") };
    out.push(format!("\n{} {}{}", ui::cyan("══"), ui::bold(&i.audit.target), ui::dim(&place)));
    let grade = match i.audit.grade.as_str() {
        g @ ("A+" | "A") => ui::paint("1;32", g),
        "" => ui::dim("none, the audit is incomplete"),
        "T" => format!("{} {}", ui::paint("1;33", "T"), ui::dim("(good configuration, but clients cannot trust the certificate)")),
        g @ ("B" | "C") => ui::paint("1;33", g),
        g => ui::red(g),
    };
    out.push(format!("Grade {grade}"));
    if !i.why.is_empty() { out.push(ui::dim(&format!("  because of: {}", i.why.join("; ")))); }
    out.push(String::new());

    let names = i.found.iter().flat_map(|f| &f.suites).map(|a| suites::name(a.suite).len()).max().unwrap_or(0);
    for v in suites::VERSIONS {
        let title = format!("{:<9}", suites::version_name(v));
        let Some(f) = i.found.iter().find(|f| f.version == v) else {
            out.push(ui::dim(&format!("{title}not offered")));
            continue;
        };
        let strength = match v { suites::SSL3 => Strength::Insecure, suites::TLS10 | suites::TLS11 => Strength::Weak, _ => Strength::Strong };
        let verdict = match strength { Strength::Insecure => "broken", Strength::Weak => "deprecated", Strength::Strong => "good" };
        let order = match f.server_order { Some(true) => ", in the server's order", Some(false) => ", the client's order decides", None => "" };
        let count = if f.suites.len() == 1 { "1 suite".into() } else { format!("{} suites", f.suites.len()) };
        out.push(format!("{}{} {}", ui::bold(&title), paint(strength, &format!("{verdict:<10}")), ui::dim(&format!("{count}{order}"))));
        for a in &f.suites {
            let name = suites::name(a.suite);
            let w = suites::weakness(&name, a.kx);
            let s = w.map_or(Strength::Strong, |w| w.0);
            out.push(format!("  {} {name:<names$}  {:<20} {}", paint(s, &format!("{:<9}", s.name())), a.kx.show(), ui::dim(w.map_or("", |w| w.1))).trim_end().to_string());
        }
    }

    let mut rows: Vec<(&str, String)> = Vec::new();
    for c in &i.certs {
        let l = &c.leaf;
        rows.push(("Certificate", format!("{}, {}", l.title(), l.key)));
        if !l.cert.names.is_empty() { rows.push(("  Names", ui::short(&l.cert.names.join(", "), 160))); }
        rows.push(("  Issuer", l.cert.issuer.clone()));
        rows.push(("  Signature", l.signature.clone()));
        let left = l.until.saturating_sub(now()) / 86_400;
        let state = match () { () if l.until < now() => "expired".into(), () if l.from > now() => "not valid yet".into(), () => format!("{} left", grade::days(left)) };
        rows.push(("  Valid", format!("{} to {}, {state}", l.first_day, l.last_day)));
        rows.push(("  Trust", match &c.trust { Trust::Public => "leads to a public CA".into(), Trust::No(why) => format!("not trusted, {why}"), Trust::Unknown(why) => format!("unknown, {why}") }));
    }
    rows.extend(grade::features(&i.found, &i.extras));
    out.push(String::new());
    out.extend(rows.into_iter().map(|(k, v)| format!("{} {v}", ui::cyan(&format!("{k:<21}")))));
    out.push(String::new());
    out.extend(i.findings.iter().filter(|f| f.title != FEATURES).map(Finding::show));
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let t = |s: &str| parse_target(s).ok().map(|(h, p)| format!("{h} {p}"));
        for (s, want) in [
            ("example.com", "example.com 443"), ("example.com:8443", "example.com 8443"), ("10.0.0.1:993", "10.0.0.1 993"), ("::1", "::1 443"),
            ("[::1]", "::1 443"), ("[2001:db8::1]:465", "2001:db8::1 465"), ("https://user:pw@example.com:444/a?b#c", "example.com 444"),
            ("HTTPS://Example.com/", "example.com 443"), ("https://[::1]:9443/x", "::1 9443"), ("b\u{fc}cher.example", "xn--bcher-kva.example 443"),
        ] {
            assert_eq!(t(s).as_deref(), Some(want), "{s}");
        }
        for bad in ["", "http://example.com", "example.com:0", "example.com:99999", "example.com:x", "a b", "https://"] { assert_eq!(t(bad), None, "{bad}"); }
    }

    #[test]
    fn names() {
        assert!(is_name("example.com") && is_name("localhost") && is_name("a_b.example.com"));
        assert!(!is_name("10.0.0.1") && !is_name("::1") && !is_name("") && !is_name("a b") && !is_name("x\r\ny"));
    }
}

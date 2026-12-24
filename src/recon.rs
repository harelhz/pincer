//! One command for a whole target: ports and service details first, then
//! every TLS endpoint, name server and web site that turned up.
use crate::http::{self, ClientOpts};
use crate::report::{Finding, Host, Report, Severity, TlsAudit};
use crate::tls::{self, Starttls};
use crate::{crawl, deep, dns, fuzz, next, scan, stop, ui, web};
use anyhow::Result;
use regex::Regex;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Longest audit of one TLS endpoint. A server that stalls on purpose can keep one busy for minutes.
const TLS_LIMIT: Duration = Duration::from_secs(90);
/// TLS endpoints audited side by side, at ten connections each.
const TLS_JOBS: usize = 6;

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage { Dns, Tls, Web, Crawl, Fuzz }

#[derive(clap::Args, Clone, Debug)]
pub struct ReconArgs {
    /// IPs, hostnames, CIDR (10.0.0.0/24), ranges (10.0.0.1-50) or @file
    #[arg(required = true)]
    pub targets: Vec<String>,
    /// quick, common, all, or a list such as 22,80,8000-9000
    #[arg(short, long, default_value = "common")]
    pub ports: String,
    /// Leave these out: IPs, hostnames, CIDR, ranges or @file (repeatable, or separated by commas)
    #[arg(long, value_name = "TARGETS")]
    pub exclude: Vec<String>,
    /// Also probe common UDP ports
    #[arg(long)]
    pub udp: bool,
    /// Scan every address, even ones that look down
    #[arg(long)]
    pub no_ping: bool,
    /// Half-open port scan with raw packets. Linux, needs root
    #[arg(long)]
    pub syn: bool,
    /// Leave out stages after the port scan, e.g. crawl,fuzz
    #[arg(long, value_enum, value_delimiter = ',', value_name = "STAGES")]
    pub skip: Vec<Stage>,
}

pub async fn run(a: &ReconArgs) -> Result<Report> {
    let started = Instant::now();
    let mut args = scan::ScanArgs::new(a.targets.clone());
    args.ports = a.ports.clone();
    args.exclude = a.exclude.clone();
    (args.deep, args.udp, args.no_ping, args.syn) = (true, a.udp, a.no_ping, a.syn);
    let mut rep = scan::run(&args).await?;
    rep.tool = "recon".into();
    let on = |s| !a.skip.contains(&s) && !stop::requested();

    if on(Stage::Dns) { zones(&mut rep).await; }
    if on(Stage::Tls) { encryption(&mut rep).await; }
    let mut done = BTreeSet::new();
    for url in sites(&rep.hosts) {
        if stop::requested() || !(on(Stage::Web) || on(Stage::Crawl) || on(Stage::Fuzz)) { break; }
        site(&url, a, &mut done, &mut rep).await;
    }

    let names = rep.places();
    overlaps(&mut rep.findings, |t| names.find(t));
    deep::dedupe(&mut rep.findings);
    rep.sort();
    rep.next = next::steps(&rep);
    rep.interrupted |= stop::requested();
    rep.seconds = started.elapsed().as_secs_f64();
    conclude(&rep, done.len());
    Ok(rep)
}

/// Two stages can judge the same version. Keep the report that names more holes.
fn overlaps(all: &mut Vec<Finding>, place: impl Fn(&str) -> Option<(usize, Option<u16>)>) {
    static CVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"CVE-\d{4}-\d{4,}").unwrap());
    struct Claim { at: Option<(usize, Option<u16>)>, cves: BTreeSet<String>, severity: Severity }
    let claims: Vec<Claim> = all.iter().map(|f| Claim {
        at: place(&f.target),
        cves: [&f.title, &f.detail].into_iter().flat_map(|t| CVE.find_iter(t)).map(|m| m.as_str().to_string()).collect(),
        severity: f.severity,
    }).collect();
    // The first of two equal ones stays.
    let beaten = |i: usize, c: &Claim| claims.iter().enumerate().any(|(j, o)| {
        j != i && o.at == c.at && o.severity >= c.severity && c.cves.is_subset(&o.cves) && (o.cves.len() > c.cves.len() || o.severity > c.severity || j < i)
    });
    let mut keep = claims.iter().enumerate().map(|(i, c)| c.at.is_none() || c.cves.is_empty() || !beaten(i, c));
    all.retain(|_| keep.next().unwrap_or(true));
}

/// Start of one stage. The tools print their own headings below it.
fn stage(what: &str, on: &str) { println!("\n{} {} {}", ui::cyan("▶"), ui::bold(what), ui::clean(on)); }

/// Ask every name server that was found about the domains that were seen.
async fn zones(rep: &mut Report) {
    let servers: Vec<String> = rep.hosts.iter()
        .filter_map(|h| h.services.iter().find(|s| s.name == "domain").map(|s| SocketAddr::new(h.ip.parse().unwrap_or(IpAddr::from([0; 4])), s.port)))
        .filter(|a| !a.ip().is_unspecified()).map(|a| a.to_string()).collect();
    let domains = domains(&rep.hosts);
    if servers.is_empty() || domains.is_empty() { return; }
    for domain in domains.iter().take(5) {
        if stop::requested() { return; }
        stage("DNS", &format!("{domain}, asking {}", servers.join(", ")));
        let args = dns::DnsArgs { domain: domain.clone(), wordlist: None, resolver: servers.clone(), threads: 100, no_brute: false, permute: false, ptr: vec![], only_given: true };
        match dns::run(&args).await {
            Ok(r) => {
                // Names in the zone may lead to web sites that the bare address does not show.
                for h in &mut rep.hosts {
                    for x in r.records.iter().filter(|x| matches!(x.kind.as_str(), "A" | "AAAA") && x.value == h.ip) {
                        let n = x.name.trim_end_matches('.').to_lowercase();
                        if h.names.len() < 100 && !h.names.contains(&n) && h.name.as_deref() != Some(&n) { h.names.push(n); }
                    }
                }
                rep.absorb(r);
            }
            Err(e) => ui::warn(&ui::clean(&format!("{domain}: {e:#}"))),
        }
    }
}

/// Domains named by directory services, certificates and the user, without names inside another one.
fn domains(hosts: &[Host]) -> Vec<String> {
    let mut all = BTreeSet::new();
    for h in hosts {
        let facts = h.services.iter().flat_map(|s| &s.details).filter(|d| matches!(d.key.as_str(), "dns_domain" | "forest")).map(|d| d.value.as_str());
        for n in facts.chain(h.name.as_deref()).chain(h.names.iter().map(String::as_str)) {
            let n = n.trim_start_matches("*.").trim_end_matches('.').to_lowercase();
            let sane = n.contains('.') && n.len() < 254 && n.parse::<IpAddr>().is_err() && n.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c));
            if sane { all.insert(n); }
        }
    }
    all.iter().filter(|n| !all.iter().any(|o| n.strip_suffix(o.as_str()).is_some_and(|rest| rest.ends_with('.')))).cloned().collect()
}

struct Endpoint { host: String, addr: SocketAddr, start: Option<Starttls> }

/// Everything that speaks TLS at once or after STARTTLS.
fn endpoints(hosts: &[Host]) -> Vec<Endpoint> {
    let mut out = Vec::new();
    for h in hosts {
        let Ok(ip) = h.ip.parse::<IpAddr>() else { continue };
        for s in h.services.iter().filter(|s| s.proto == "tcp") {
            let yes = |k: &str| s.get(k).is_some_and(|v| v.starts_with("supported"));
            let start = match s.name.as_str() {
                _ if s.tls => None,
                "smtp" if yes("starttls") => Some(Starttls::Smtp),
                "imap" if yes("starttls") => Some(Starttls::Imap),
                "pop3" if yes("starttls") => Some(Starttls::Pop3),
                "ftp" if yes("starttls") => Some(Starttls::Ftp),
                "ldap" | "globalcat-ldap" if yes("starttls") => Some(Starttls::Ldap),
                "postgresql" if yes("tls") => Some(Starttls::Postgres),
                // MySQL counts unfinished handshakes as errors and may lock the scanner out, so it is left alone.
                _ => continue,
            };
            out.push(Endpoint { host: h.name.clone().unwrap_or_else(|| h.ip.clone()), addr: SocketAddr::new(ip, s.port), start });
        }
    }
    out
}

async fn encryption(rep: &mut Report) {
    let all = endpoints(&rep.hosts);
    if all.is_empty() { return; }
    stage("Encryption", &format!("{} endpoint{}", all.len(), if all.len() == 1 { "" } else { "s" }));
    let pb = ui::bar(all.len() as u64, "TLS audits");
    let turn = Arc::new(Semaphore::new(TLS_JOBS));
    let mut set = JoinSet::new();
    for (i, e) in all.into_iter().enumerate() {
        let turn = turn.clone();
        set.spawn(async move {
            let _turn = turn.acquire().await;
            if stop::requested() { return (i, e.addr, None); }
            let r = timeout(TLS_LIMIT, tls::audit(&e.host, e.addr, None, e.start, Duration::from_secs(4))).await;
            (i, e.addr, Some(r))
        });
    }
    let mut good: Vec<(usize, TlsAudit, Vec<Finding>)> = Vec::new();
    while let Some(r) = set.join_next().await {
        pb.inc(1);
        match r {
            Ok((i, addr, Some(Ok(Ok((audit, found)))))) => {
                ui::line(&pb, &grade(&audit, &found, addr));
                good.push((i, audit, found));
            }
            Ok((_, addr, Some(Ok(Err(e))))) if !stop::requested() => pb.suspend(|| ui::warn(&ui::clean(&format!("{addr}: {e:#}")))),
            Ok((_, addr, Some(Err(_)))) => pb.suspend(|| ui::warn(&format!("{addr}: gave up after {} s, try pincer tls {addr}", TLS_LIMIT.as_secs()))),
            _ => {}
        }
    }
    pb.finish_and_clear();
    good.sort_by_key(|g| g.0);
    for (_, audit, found) in good { rep.tls.push(audit); rep.findings.extend(found); }
}

/// One line per endpoint; the suites are in the report.
fn grade(a: &TlsAudit, found: &[Finding], addr: SocketAddr) -> String {
    let g = match a.grade.as_str() { "" => ui::dim("?"), g @ ("A+" | "A") => ui::green(g), g @ ("B" | "C" | "T") => ui::yellow(g), g => ui::red(g) };
    let versions: Vec<&str> = a.protocols.iter().filter(|p| !p.ciphers.is_empty()).map(|p| p.name.as_str()).collect();
    let worst = found.iter().filter(|f| f.severity >= Severity::Low).max_by_key(|f| f.severity).map_or(String::new(), |f| format!(" {}", ui::dim(&format!("({})", f.title))));
    let at = if a.target.contains(&addr.ip().to_string()) { a.target.clone() } else { format!("{} {addr}", a.target) };
    // Colour codes would count as width, so the padding comes first.
    format!("grade {g}{} {:<28} {}{worst}", " ".repeat(2usize.saturating_sub(a.grade.len().max(1))), ui::clean(&at), versions.join(", "))
}

/// Web sites to visit, encrypted ones first, because the plain ones often only lead there.
fn sites(hosts: &[Host]) -> Vec<String> {
    let mut out = Vec::new();
    for secure in [true, false] {
        for h in hosts {
            let raw = h.name.as_deref().unwrap_or(&h.ip);
            let host = if raw.contains(':') { format!("[{raw}]") } else { raw.to_string() };
            for s in h.services.iter().filter(|s| s.is_http() && s.proto == "tcp" && (s.name == "https" || s.tls) == secure) {
                let url = match (secure, s.port) {
                    (true, 443) => format!("https://{host}"),
                    (false, 80) => format!("http://{host}"),
                    (true, p) => format!("https://{host}:{p}"),
                    (false, p) => format!("http://{host}:{p}"),
                };
                // One name can stand for several addresses.
                if !out.contains(&url) { out.push(url); }
            }
        }
    }
    out
}

/// Scheme, host and port of a site that was visited.
fn origin(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    Some(format!("{}://{}:{}", u.scheme(), u.host_str()?.to_lowercase(), u.port_or_known_default()?))
}

/// The site that all of this one redirects to: the start page and a page that cannot exist.
async fn elsewhere(url: &str) -> Option<String> {
    let c = http::client(ClientOpts { timeout: Duration::from_secs(8), follow: false, pool: 2, proxy: None }).ok()?;
    let mut to = None;
    for path in ["/".to_string(), format!("/{:016x}", fastrand::u64(..))] {
        let page = http::fetch(c.get(format!("{url}{path}")), 1024).await.ok()?;
        if !(300..400).contains(&page.status) { return None; }
        let base = reqwest::Url::parse(url).ok()?;
        let at = origin(base.join(&page.header("location")).ok()?.as_str())?;
        if to.get_or_insert_with(|| at.clone()) != &at { return None; }
    }
    to
}

async fn site(url: &str, a: &ReconArgs, done: &mut BTreeSet<String>, rep: &mut Report) {
    let on = |s| !a.skip.contains(&s) && !stop::requested();
    if !done.is_empty() && let Some(to) = http::until_stop(elsewhere(url)).await.flatten() && done.contains(&to) {
        ui::info(&format!("{url} only leads to {}, which is done already", ui::clean(to.trim_end_matches(if to.starts_with("https") { ":443" } else { ":80" }))));
        return;
    }
    done.extend(origin(url));
    if on(Stage::Web) {
        stage("Web checks", url);
        match web::run(&web::WebArgs::simple(url)).await {
            Ok(mut r) => {
                // The TLS audit has looked at the certificate more closely.
                let names = rep.places();
                let audited = names.find(url).is_some_and(|at| rep.tls.iter().any(|t| names.find(&t.target) == Some(at)));
                r.findings.retain(|f| !(audited && f.category == "tls"));
                for f in &mut r.findings { if f.target.is_empty() { f.target = url.to_string(); } }
                rep.absorb(r);
            }
            // The other stages would fail the same way.
            Err(e) => return ui::warn(&ui::clean(&format!("{e:#}"))),
        }
    }
    let mut pages = Vec::new();
    if on(Stage::Crawl) {
        stage("Crawl", url);
        match crawl::run(&crawl::CrawlArgs::simple(url)).await {
            Ok(r) => { pages.extend(r.endpoints.iter().map(|e| e.url.clone())); rep.absorb(r); }
            Err(e) => ui::warn(&ui::clean(&format!("{e:#}"))),
        }
    }
    if on(Stage::Fuzz) {
        let mut f = fuzz::FuzzArgs::simple(url);
        f.ext = extension(&pages).into_iter().map(String::from).collect();
        let with = f.ext.first().map_or(String::new(), |e| format!(", also with .{e}"));
        stage("Content discovery", &format!("{url}{with}"));
        match fuzz::run(&f).await { Ok(r) => rep.absorb(r), Err(e) => ui::warn(&ui::clean(&format!("{e:#}"))) }
    }
}

/// The script language of a site, going by its links.
fn extension(urls: &[String]) -> Option<&'static str> {
    let count = |ext: &str| urls.iter().filter(|u| u.split(['?', '#']).next().is_some_and(|p| p.to_lowercase().ends_with(&format!(".{ext}")))).count();
    ["php", "aspx", "asp", "jsp", "do", "cgi", "pl"].into_iter().map(|e| (count(e), e)).filter(|c| c.0 > 0).max_by_key(|c| c.0).map(|c| c.1)
}

fn conclude(rep: &Report, sites: usize) {
    ui::section("Summary");
    let open: usize = rep.hosts.iter().map(|h| h.services.len()).sum();
    let some = |n: usize, one: &str| format!("{n} {one}{}", if n == 1 { "" } else { "s" });
    println!("{}, {}, {} and {} checked in {:.1}s", some(rep.hosts.len(), "host"), some(open, "open port"), some(rep.tls.len(), "TLS endpoint"), some(sites, "web site"), rep.seconds);
    if let Some(worst) = rep.risk() { println!("Overall risk {} {}", worst.tag().trim_end(), rep.summary()); }
    rep.top(10);
    next::show(&rep.next);
    if rep.interrupted { ui::warn("stopped early, so these results are incomplete"); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Service;

    fn svc(port: u16, name: &str, tls: bool, facts: &[(&str, &str)]) -> Service {
        let mut s = Service { port, proto: "tcp".into(), name: name.into(), tls, ..Default::default() };
        for (k, v) in facts { s.detail(k, v); }
        s
    }
    fn host(ip: &str, name: Option<&str>, services: Vec<Service>) -> Host { Host { ip: ip.into(), name: name.map(String::from), services, ..Default::default() } }

    #[test]
    fn picks_sites_and_endpoints() {
        let web = || vec![svc(80, "http", false, &[]), svc(443, "https", true, &[]), svc(8080, "http", false, &[])];
        let hosts = [
            host("10.0.0.1", Some("a.test"), web()), host("::1", None, vec![svc(8443, "https", true, &[])]), host("10.0.0.2", Some("a.test"), web()),
            host("10.0.0.3", None, vec![svc(25, "smtp", false, &[("starttls", "supported")]), svc(110, "pop3", false, &[("starttls", "not supported")]), svc(3306, "mysql", false, &[("tls", "supported")]), svc(5433, "postgresql", false, &[("tls", "supported")])]),
        ];
        assert_eq!(sites(&hosts), ["https://a.test", "https://[::1]:8443", "http://a.test", "http://a.test:8080"]);
        let e: Vec<_> = endpoints(&hosts).into_iter().map(|e| (e.addr.to_string(), e.start.map(Starttls::name))).collect();
        assert_eq!(e, [("10.0.0.1:443".into(), None), ("[::1]:8443".into(), None), ("10.0.0.2:443".into(), None), ("10.0.0.3:25".into(), Some("SMTP")), ("10.0.0.3:5433".into(), Some("PostgreSQL"))]);
    }

    #[test]
    fn keeps_the_fuller_version_report() {
        let f = |s, t: &str, d: &str, at: &str| Finding::new(s, "x", t, d, at);
        let mut v = vec![
            f(Severity::High, "Check Apache for CVE-2021-41773 and CVE-2021-42013", "", "a:80"), f(Severity::High, "Vulnerable Apache version", "CVE-2021-41773 / CVE-2021-42013", "http://a"),
            f(Severity::Low, "One", "CVE-2020-0001", "a:81"), f(Severity::Low, "More", "CVE-2020-0001, CVE-2020-0002", "a:81"), f(Severity::Low, "Other place", "CVE-2020-0001", "a:82"), f(Severity::Low, "No CVE", "", "a:81"),
        ];
        overlaps(&mut v, |t| Some((0, if t == "http://a" { Some(80) } else { t.rsplit(':').next()?.parse().ok() })));
        assert_eq!(v.iter().map(|f| f.title.as_str()).collect::<Vec<_>>(), ["Check Apache for CVE-2021-41773 and CVE-2021-42013", "More", "Other place", "No CVE"]);
    }

    #[test]
    fn finds_domains_and_extensions() {
        let mut h = host("10.0.0.1", Some("www.shop.test"), vec![svc(389, "ldap", false, &[("dns_domain", "Corp.Local"), ("forest", "corp.local"), ("domain", "CORP")])]);
        h.names = vec!["*.shop.test".into(), "dc.corp.local".into(), "10.0.0.1".into(), "x y.test".into(), "notcorp.local".into()];
        assert_eq!(domains(&[h]), ["corp.local", "notcorp.local", "shop.test"]);
        let u = |l: &[&str]| l.iter().map(|s| format!("http://x/{s}")).collect::<Vec<_>>();
        assert_eq!(extension(&u(&["a.PHP?x=1", "b.php#t", "c.asp", "style.css"])), Some("php"));
        assert_eq!(extension(&u(&["a", "b.css"])), None);
        assert_eq!(origin("https://A.test/x"), Some("https://a.test:443".into()));
    }
}

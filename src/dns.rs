//! DNS enumeration with a small built-in client: records, services, zone
//! transfers, subdomains, reverse names and aliases that lead nowhere.
use crate::report::{Finding, Record, Report, Severity::*};
use crate::{net, stop, ui};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::task::JoinSet;

mod client;
mod search;
#[cfg(windows)]
mod windows;

pub use client::{pointers, query, txt};
use client::{A, AAAA, CAA, CNAME, MX, Msg, NS, NXDOMAIN, Resolver, Rr, SOA, SRV, TXT, kind, transfer};
use search::{Job, Search};

pub const SUBS: &str = include_str!("../data/subs.txt");

/// Services that announce themselves with SRV records. Those of Active Directory come first.
const SERVICES: &[&str] = &[
    "_ldap._tcp.dc._msdcs", "_ldap._tcp.pdc._msdcs", "_ldap._tcp.gc._msdcs", "_kerberos._tcp.dc._msdcs", "_gc._tcp", "_ldap._tcp", "_ldaps._tcp",
    "_kerberos._tcp", "_kerberos._udp", "_kpasswd._tcp", "_kpasswd._udp", "_kerberos-adm._tcp", "_vlmcs._tcp", "_autodiscover._tcp",
    "_sip._tcp", "_sip._udp", "_sip._tls", "_sips._tcp", "_sipfederationtls._tcp", "_sipinternaltls._tcp", "_collab-edge._tls", "_cisco-uds._tcp",
    "_xmpp-client._tcp", "_xmpp-server._tcp", "_jabber._tcp", "_matrix._tcp", "_matrix-fed._tcp", "_h323cs._tcp", "_stun._udp", "_turn._udp",
    "_submission._tcp", "_submissions._tcp", "_imap._tcp", "_imaps._tcp", "_pop3._tcp", "_pop3s._tcp", "_caldavs._tcp", "_carddavs._tcp",
    "_http._tcp", "_https._tcp", "_ftp._tcp", "_ssh._tcp", "_ntp._udp", "_nfs._tcp", "_mysql._tcp", "_mongodb._tcp", "_etcd-server._tcp", "_etcd-client._tcp",
    "_x-puppet._tcp", "_minecraft._tcp",
];

/// Cloud services where a name disappears from the DNS when its owner gives it up, and anyone can register it again.
/// Those with a wildcard, such as github.io, always resolve and need a look at the page instead.
const CLAIMABLE: &[&str] = &[
    "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "azureedge.net", "blob.core.windows.net", "azure-api.net",
    "azurecontainer.io", "azurecr.io", "database.windows.net", "redis.cache.windows.net", "search.windows.net", "servicebus.windows.net", "azurehdinsight.net",
    "elasticbeanstalk.com",
];

#[derive(clap::Args, Clone, Debug)]
pub struct DnsArgs {
    /// Domain, e.g. example.com (optional with --ptr)
    #[arg(default_value = "", hide_default_value = true)]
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
    /// Also try variations of the names that were found, such as www-dev or web2
    #[arg(long, conflicts_with = "no_brute")]
    pub permute: bool,
    /// Look up the names of all addresses in a network, e.g. 10.0.0.0/24 (repeatable)
    #[arg(long, value_name = "CIDR")]
    pub ptr: Vec<String>,
    /// Ask nobody but the given resolvers for a transfer. Set by recon, which stays inside the scanned range.
    #[arg(skip)]
    pub only_given: bool,
}

/// A name as it goes over the wire: lower case, without the final dot, and in Punycode if it is not ASCII.
fn wire_name(s: &str) -> Option<String> {
    let s = s.trim().trim_matches('.').to_lowercase();
    if s.is_ascii() { return Some(s); }
    reqwest::Url::parse(&format!("http://{s}/")).ok()?.host_str().map(String::from)
}

fn valid(name: &str) -> bool { name.len() <= 253 && name.split('.').all(|l| (1..=63).contains(&l.len()) && l.bytes().all(|c| c.is_ascii_graphic())) }

/// Candidates from a wordlist, each once.
fn candidates(text: &str, domain: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).filter_map(|w| {
        let w = wire_name(w)?;
        Some(format!("{}.{domain}", w.strip_suffix(domain).map_or(w.as_str(), |s| s.trim_end_matches('.'))))
    }).filter(|n| valid(n) && seen.insert(n.clone())).collect()
}

/// The records of a run, each once.
struct Found { rep: Report, seen: HashSet<(String, u16, String)> }

impl Found {
    fn keep(&mut self, r: &Rr) -> bool {
        let new = self.seen.insert((r.name.to_lowercase(), r.kind, r.value.clone()));
        if new { self.rep.records.push(Record { name: r.name.clone(), kind: kind(r.kind), value: ui::short(&r.value, 4000) }); }
        new
    }
    fn show(&mut self, r: &Rr) {
        if self.keep(r) { println!("{:<36} {} {}", r.name, ui::cyan(&format!("{:<6}", kind(r.kind))), ui::short(&r.value, 600)); }
    }
    fn add(&mut self, f: Finding) { self.rep.findings.push(f); }
}

/// Several lookups at once, with the answers in the order of the questions.
async fn lookups(res: &Arc<Resolver>, list: Vec<(String, u16)>) -> Vec<Result<Msg>> {
    let mut out = Vec::new();
    for part in list.chunks(32) {
        let tasks: Vec<_> = part.iter().cloned().map(|(name, t)| { let res = res.clone(); tokio::spawn(async move { res.ask(&name, t).await }) }).collect();
        for t in tasks { out.push(t.await.unwrap_or_else(|e| Err(anyhow!("{e}")))); }
    }
    out
}

pub async fn run(a: &DnsArgs) -> Result<Report> {
    let started = Instant::now();
    let domain = wire_name(&a.domain).unwrap_or_default();
    if domain.is_empty() && a.ptr.is_empty() { bail!("name a domain, or a network with --ptr"); }
    if !domain.is_empty() && !valid(&domain) { bail!("{:?} is not a domain name", a.domain); }
    let words = match &a.wordlist { Some(p) => String::from_utf8_lossy(&std::fs::read(p).with_context(|| format!("cannot read {p}"))?).into_owned(), None => SUBS.into() };
    let res = Arc::new(Resolver::new(&a.resolver)?);
    let search = Search::new(res.clone(), net::socket_budget(a.threads));
    let label = if domain.is_empty() { a.ptr.join(" ") } else { domain.clone() };
    let mut out = Found { rep: Report::new("dns", &label), seen: HashSet::new() };
    let mut names = BTreeSet::new();

    if !a.ptr.is_empty() {
        let targets = match net::parse_targets(&a.ptr).await {
            Err(_) if stop::requested() => vec![],
            r => r?,
        };
        ui::section("Reverse names");
        let (hits, failed) = search.run(targets.iter().map(|t| Job::Address(t.ip)).collect(), "reverse lookups").await;
        println!("{}", ui::dim(&format!("{} of {} addresses have a name", hits.len(), targets.len())));
        if failed > 0 { ui::warn(&format!("{failed} lookup(s) got no answer, so names may be missing")); }
        for r in hits.iter().flatten() {
            out.keep(r);
            let n = r.value.to_lowercase();
            if !domain.is_empty() && n.ends_with(&format!(".{domain}")) { names.insert(n); }
        }
    }
    let mut n = 0;
    if !domain.is_empty() {
        ui::section(&format!("Records for {}", ui::clean(&domain)));
        let base = records(&domain, &res, &mut out).await;
        if base.answers {
            services(&domain, &res, &mut out).await;
            transfers(&domain, if a.only_given { vec![] } else { base.ns }, if a.only_given { 30 } else { 2000 }, &res, &mut out).await;
        }
        let own = |n: &str| n.ends_with(&format!(".{domain}")).then(|| n.to_string());
        if !a.no_brute && !base.answers && !stop::requested() { ui::warn("nothing answers questions about this domain, so there is no brute force"); }
        if !a.no_brute && base.answers && !stop::requested() {
            ui::section("Subdomains");
            let wild = search.wildcard(&domain).await;
            if let Some(w) = wild.get().filter(|w| !w.ips.is_empty()) {
                let list = w.ips.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
                ui::warn(&format!("wildcard DNS ({list}{}); hiding names that only resolve there", if w.ips.len() > 8 { ", ..." } else { "" }));
            }
            let (hits, mut failed) = search.run(candidates(&words, &domain).into_iter().map(Job::Name).collect(), "subdomains").await;
            n += hits.len();
            for r in hits.iter().flatten() { out.keep(r); }
            if a.permute && !stop::requested() {
                // Every name known by now is a pattern, wherever it came from.
                names.extend(out.rep.records.iter().filter(|r| matches!(r.kind.as_str(), "A" | "AAAA" | "CNAME")).filter_map(|r| own(&r.name.to_lowercase())));
                let (hits, f) = search.run(search::permutations(&names, &domain).into_iter().map(Job::Name).collect(), "variations").await;
                (n, failed) = (n + hits.len(), failed + f);
                for r in hits.iter().flatten() { out.keep(r); }
            }
            if failed > 0 && !stop::requested() { ui::warn(&format!("{failed} lookup(s) got no answer, so names may be missing; try fewer --threads or another -r")); }
        }
        dangling(&domain, &res, &mut out).await;
    }

    let mut rep = out.rep;
    rep.sort();
    if !rep.findings.is_empty() {
        ui::section("Findings");
        for f in &rep.findings { println!("{}", f.show()); }
    }
    rep.interrupted = stop::requested();
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    ui::info(&format!("{n} subdomains, {} records in {:.2}s{}", rep.records.len(), rep.seconds, if rep.interrupted { "; stopped early, so results are incomplete" } else { "" }));
    Ok(rep)
}

struct Base { ns: Vec<String>, answers: bool }

/// The records of the domain itself, and what they say about its mail.
async fn records(domain: &str, res: &Arc<Resolver>, out: &mut Found) -> Base {
    let types = [SOA, NS, A, AAAA, MX, TXT, CAA];
    let replies = lookups(res, types.iter().map(|t| (domain.to_string(), *t)).collect()).await;
    let (mut base, mut txt, mut has_mx, mut missing) = (Base { ns: vec![], answers: false }, None, false, false);
    for (t, reply) in types.into_iter().zip(replies) {
        match reply {
            Ok(m) => {
                base.answers = true;
                missing |= m.rcode == NXDOMAIN;
                if t == TXT { txt = Some(m.answers.iter().filter(|r| r.kind == TXT).map(|r| r.value.clone()).collect::<Vec<_>>()); }
                for r in &m.answers {
                    out.show(r);
                    match r.kind {
                        NS => base.ns.push(r.value.to_lowercase()),
                        // A lone dot says that the domain takes no mail.
                        MX if r.value.split(' ').nth(1).is_some_and(|h| h != ".") => has_mx = true,
                        _ => {}
                    }
                }
            }
            Err(e) if !stop::requested() => ui::warn(&format!("{} lookup failed: {}", kind(t), ui::clean(&format!("{e:#}")))),
            Err(_) => {}
        }
    }
    if missing { ui::warn("the domain does not exist, according to the resolver"); }
    // Without an answer to the TXT question there is nothing to say about SPF.
    if has_mx && let Some(txt) = txt { mail(domain, &txt, res, out).await; }
    base.ns.sort();
    base.ns.dedup();
    base
}

async fn mail(domain: &str, txt: &[String], res: &Arc<Resolver>, out: &mut Found) {
    let spf: Vec<_> = txt.iter().filter(|t| { let t = t.to_lowercase(); t == "v=spf1" || t.starts_with("v=spf1 ") }).collect();
    match spf[..] {
        [] => out.add(Finding::new(Low, "mail", "No SPF record", "Mail from this domain is easier to spoof.", domain).fix("Publish a TXT record that lists the servers which may send mail, ending in -all.")),
        [one] => if one.to_lowercase().split_whitespace().any(|w| w == "+all" || w == "all") {
            out.add(Finding::new(Medium, "mail", "SPF record allows every server", one, domain).fix("End the SPF record in -all or ~all."));
        },
        _ => out.add(Finding::new(Low, "mail", "More than one SPF record", "Receivers treat this as an error and ignore all of them (RFC 7208).", domain).fix("Merge them into one record.")),
    }
    // A subdomain without a policy inherits the one of its organization.
    let mut at = domain;
    loop {
        let found = match res.ask(&format!("_dmarc.{at}"), TXT).await {
            Ok(m) => m.answers.into_iter().find(|r| r.kind == TXT && r.value.starts_with("v=DMARC1")),
            Err(e) => { if !stop::requested() { ui::warn(&format!("DMARC lookup failed: {}", ui::clean(&format!("{e:#}")))); } return; }
        };
        if let Some(r) = found {
            out.show(&r);
            let tags: Vec<_> = r.value.split(';').filter_map(|t| t.split_once('=')).map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_lowercase())).collect();
            let tag = |k: &str| tags.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            let policy = if at == domain { tag("p") } else { tag("sp").or_else(|| tag("p")) };
            if policy == Some("none") { out.add(Finding::new(Info, "mail", "DMARC policy is 'none'", &r.value, domain).fix("Move to p=quarantine or p=reject once the reports look right.")); }
            return;
        }
        match at.split_once('.') { Some((_, up)) if up.contains('.') => at = up, _ => break }
    }
    out.add(Finding::new(Low, "mail", "No DMARC record", "Receivers have no policy for spoofed mail.", domain).fix("Publish a TXT record at _dmarc, starting with v=DMARC1; p=none; rua=mailto:..."));
}

async fn services(domain: &str, res: &Arc<Resolver>, out: &mut Found) {
    let replies = lookups(res, SERVICES.iter().map(|s| (format!("{s}.{domain}"), SRV)).collect()).await;
    let srv: Vec<Rr> = replies.into_iter().flatten().flat_map(|m| m.answers).filter(|r| r.kind == SRV).collect();
    if srv.is_empty() { return; }
    ui::section("Services");
    for r in &srv { out.show(r); }
    let host = |r: &Rr| r.value.rsplit(' ').next().unwrap_or("").to_lowercase();
    let hosts: BTreeSet<_> = srv.iter().map(host).filter(|h| h != ".").collect();
    for m in lookups(res, hosts.iter().take(100).flat_map(|h| [(h.clone(), A), (h.clone(), AAAA)]).collect()).await.into_iter().flatten() {
        for r in m.answers.iter().filter(|r| matches!(r.kind, A | AAAA | CNAME)) { out.show(r); }
    }
    let dcs: BTreeSet<_> = srv.iter().filter(|r| r.name.to_lowercase().contains(".dc._msdcs.")).map(host).filter(|h| h != ".").collect();
    if !dcs.is_empty() { out.add(Finding::new(Info, "dns", "Active Directory domain controllers", dcs.into_iter().collect::<Vec<_>>().join(", "), domain)); }
}

/// Ask every name server for the whole zone, all at once, because each may take a minute.
/// Prints the first `most` records.
async fn transfers(domain: &str, ns: Vec<String>, most: usize, res: &Arc<Resolver>, out: &mut Found) {
    let mut servers: Vec<(String, SocketAddr)> = Vec::new();
    for m in lookups(res, ns.iter().take(50).flat_map(|n| [(n.clone(), A), (n.clone(), AAAA)]).collect()).await.into_iter().zip(ns.iter().flat_map(|n| [n, n])) {
        let (Ok(m), n) = m else { continue };
        servers.extend(m.answers.iter().filter(|r| matches!(r.kind, A | AAAA)).filter_map(|r| Some((n.clone(), SocketAddr::new(r.value.parse().ok()?, 53)))));
    }
    // An explicit resolver may be the authoritative server itself.
    if !res.shared() { servers.extend(res.servers.iter().filter(|s| !servers.iter().any(|(_, a)| a == *s)).map(|s| (s.to_string(), *s)).collect::<Vec<_>>()); }
    let mut set = JoinSet::new();
    for (n, addr) in servers {
        let domain = domain.to_string();
        set.spawn(async move { (transfer(addr, &domain).await, n) });
    }
    let mut zones = Vec::new();
    while let Some(r) = set.join_next().await { if let Ok((Ok(z), n)) = r && z.records.len() > 1 { zones.push((n, z)); } }
    zones.sort_by_key(|(n, z)| (std::cmp::Reverse(z.records.len()), n.clone()));
    if zones.is_empty() { return; }
    let mut told = HashSet::new();
    for (n, z) in &zones {
        if !told.insert(n.clone()) { continue; }
        out.add(Finding::new(High, "dns", "Zone transfer allowed", format!("{} records returned{}", z.records.len(), if z.complete { "" } else { ", the transfer was cut short" }), n)
            .fix("Allow transfers only to the secondary name servers (allow-transfer in BIND)."));
    }
    for (n, z) in zones {
        let before = out.rep.records.len();
        if told.remove(&n) { ui::section(&format!("Zone transfer from {n}")); }
        for r in &z.records {
            // Everything is in the report; a terminal is no place for a hundred thousand lines.
            if out.rep.records.len() - before < most { out.show(r); } else { out.keep(r); }
        }
        let more = (out.rep.records.len() - before).saturating_sub(most);
        if more > 0 { println!("{}", ui::dim(&format!("and {more} more, save them with -o"))); }
    }
}

/// Aliases whose target does not exist. Whoever can create the target takes over the name.
async fn dangling(domain: &str, res: &Arc<Resolver>, out: &mut Found) {
    let has: HashSet<String> = out.rep.records.iter().filter(|r| matches!(r.kind.as_str(), "A" | "AAAA")).map(|r| r.name.to_lowercase()).collect();
    let ours = |n: &str| n == domain || n.ends_with(&format!(".{domain}"));
    let aliases: Vec<(String, String)> = out.rep.records.iter().filter(|r| r.kind == "CNAME").map(|r| (r.name.to_lowercase(), r.value.to_lowercase()))
        .filter(|(name, to)| ours(name) && !has.contains(to)).take(500).collect();
    let replies = lookups(res, aliases.iter().map(|(_, to)| (to.clone(), A)).collect()).await;
    // An alias can lead to another one, also at a provider. The last one of ours is where to fix it, and the ones before
    // it depend on it. What matters is the end of the chain, because that is the name which somebody could create.
    let mut dead: BTreeMap<(String, String), (bool, BTreeSet<String>)> = BTreeMap::new();
    for ((name, to), reply) in aliases.into_iter().zip(replies) {
        let Ok(m) = reply else { continue };
        if m.rcode != NXDOMAIN { continue; }
        let (mut last, mut end, mut direct) = (name.clone(), to, true);
        for _ in 0..16 {
            let Some(next) = m.answers.iter().find(|r| r.kind == CNAME && r.name.eq_ignore_ascii_case(&end)) else { break };
            direct = ours(&end);
            let before = std::mem::replace(&mut end, next.value.to_lowercase());
            if direct { last = before; }
        }
        let (_, via) = dead.entry((last.clone(), end)).or_insert((direct, BTreeSet::new()));
        if name != last { via.insert(name); }
    }
    for ((name, to), (direct, via)) in dead {
        let mut detail = format!("{} {to}, which does not exist.", if direct { "It is an alias of" } else { "Its aliases end at" });
        if !via.is_empty() { detail += &format!(" Also affected: {}.", via.iter().take(10).cloned().collect::<Vec<_>>().join(", ")); }
        // Newer sites, as in app-1a2b3c.eastus-01.azurewebsites.net, have a part that nobody can choose.
        let cloud = CLAIMABLE.iter().find(|c| to.strip_suffix(*c).and_then(|n| n.strip_suffix('.')).is_some_and(|n| **c != "azurewebsites.net" || !n.contains('.')));
        // The registered domain is the last two labels in most cases; under co.uk and the like this only finds less.
        let labels: Vec<_> = to.rsplitn(3, '.').collect();
        let gone = async |n: &str| res.ask(n, SOA).await.is_ok_and(|m| m.rcode == NXDOMAIN);
        let f = if let Some(c) = cloud {
            Finding::new(High, "dns", "Subdomain takeover is likely possible", format!("{detail} Names under {c} can be registered by anyone, who would then control this name."), &name)
        } else if ours(&to) {
            Finding::new(Info, "dns", "Alias to a name that does not exist", detail, &name)
        } else if let [tld, second, ..] = labels[..] && gone(&format!("{second}.{tld}")).await && !gone(tld).await {
            Finding::new(High, "dns", "Subdomain takeover is likely possible", format!("{detail} The domain {second}.{tld} seems to be free, so anyone could register it and control this name."), &name)
        } else {
            Finding::new(Medium, "dns", "Alias to a name that does not exist", format!("{detail} If somebody else can create that name, they control this one."), &name)
        };
        out.add(f.fix("Remove the CNAME record, or create its target again."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(clap::Parser)]
    struct Cli { #[command(flatten)] a: DnsArgs }

    #[test]
    fn arguments() {
        let parse = |args: &[&str]| <Cli as clap::Parser>::try_parse_from(["pincer", "corp.test"].iter().chain(args)).map(|c| c.a.permute);
        assert!(parse(&["--permute"]).is_ok_and(|p| p));
        // There is nothing to vary without a brute force, so saying so beats doing nothing.
        assert!(parse(&["--permute", "--no-brute"]).is_err());
    }

    #[test]
    fn names() {
        assert_eq!(wire_name(" Example.COM. ").as_deref(), Some("example.com"));
        assert_eq!(wire_name("bücher.test").as_deref(), Some("xn--bcher-kva.test"));
        assert!(valid("a.b") && valid("_x.y") && !valid("a..b") && !valid("a b.c") && !valid(&format!("{}.c", "a".repeat(64))) && !valid(&"a.".repeat(127)));
        assert_eq!(candidates("www\n# x\n\nWWW\nbücher\na b\nftp.corp.test\ndev.eu\n", "corp.test"), ["www.corp.test", "xn--bcher-kva.corp.test", "ftp.corp.test", "dev.eu.corp.test"]);
    }
}

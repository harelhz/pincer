//! Many lookups at once: subdomains, permutations and reverse names.
use super::client::{CNAME, PTR, Resolver, Rr};
use crate::{stop, ui};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use tokio::sync::{OnceCell, mpsc};
use tokio::task::JoinSet;

/// What names that do not exist resolve to.
#[derive(Default, Debug)]
pub struct Wildcard { pub ips: BTreeSet<String>, aliases: BTreeSet<String> }

fn alias(rr: &[Rr]) -> Option<String> { rr.iter().find(|r| r.kind == CNAME).map(|r| r.value.to_lowercase()) }

impl Wildcard {
    fn explains(&self, rr: &[Rr], ips: &BTreeSet<String>) -> bool {
        !self.ips.is_empty() && (ips.is_subset(&self.ips) || alias(rr).is_some_and(|a| self.aliases.contains(&a)))
    }
}

#[derive(Clone)]
pub enum Job { Name(String), Address(IpAddr) }

enum Event { Hit(Vec<Rr>), Failed(Job) }

pub struct Search { res: Arc<Resolver>, threads: usize, wild: Mutex<HashMap<String, Arc<OnceCell<Wildcard>>>> }

impl Search {
    pub fn new(res: Arc<Resolver>, threads: usize) -> Arc<Self> { Arc::new(Self { res, threads: threads.max(1), wild: Mutex::default() }) }

    /// The wildcard directly under `parent`, looked up once.
    pub async fn wildcard(&self, parent: &str) -> Arc<OnceCell<Wildcard>> {
        let cell = match self.wild.lock() { Ok(mut m) => m.entry(parent.to_string()).or_default().clone(), Err(_) => Arc::default() };
        cell.get_or_init(|| self.probe(parent)).await;
        cell
    }

    async fn probe(&self, parent: &str) -> Wildcard {
        let (mut w, mut quiet, mut asked) = (Wildcard::default(), 0, 0);
        // Load balancers hand out a few addresses of a pool at a time, so once there is a wildcard,
        // ask until 50 answers in a row bring nothing new.
        while quiet < if w.ips.is_empty() { 3 } else { 50 } && asked < 300 && !stop::requested() {
            let batch = if w.ips.is_empty() { 3 } else { 25 };
            let mut set = JoinSet::new();
            for _ in 0..batch {
                let label: String = std::iter::repeat_with(fastrand::lowercase).take(14).collect();
                let (res, name) = (self.res.clone(), format!("{label}.{parent}"));
                set.spawn(async move { res.ips(&name).await });
            }
            while let Some(r) = set.join_next().await {
                (asked, quiet) = (asked + 1, quiet + 1);
                let Ok(Ok(Some((rr, ips)))) = r else { continue };
                w.aliases.extend(alias(&rr));
                for ip in ips { if w.ips.insert(ip) { quiet = 0; } }
            }
        }
        w
    }

    async fn look(&self, job: &Job) -> anyhow::Result<Option<(String, Vec<Rr>)>> {
        match job {
            Job::Name(name) => {
                let Some((rr, ips)) = self.res.ips(name).await? else { return Ok(None) };
                let parent = name.split_once('.').map_or("", |(_, p)| p);
                if self.wildcard(parent).await.get().is_some_and(|w| w.explains(&rr, &ips)) { return Ok(None); }
                let via = alias(&rr).map(|a| ui::dim(&format!(" via {a}"))).unwrap_or_default();
                // Without an address, `ips` holds the names of the chain instead.
                let to = if rr.iter().all(|r| r.kind == CNAME) { "no address".into() } else { ips.into_iter().collect::<Vec<_>>().join(", ") };
                Ok(Some((format!("{} {to}{via}", ui::green(&format!("{name:<36}"))), rr)))
            }
            Job::Address(ip) => {
                let rr: Vec<_> = self.res.ask(&reverse(*ip), PTR).await?.answers.into_iter().filter(|r| r.kind == PTR).collect();
                let names = rr.iter().map(|r| r.value.as_str()).collect::<Vec<_>>().join(", ");
                Ok((!rr.is_empty()).then(|| (format!("{} {names}", ui::green(&format!("{ip:<20}"))), rr)))
            }
        }
    }

    /// Do all jobs and show what is found. Returns the records of each hit and how many lookups failed for good.
    pub async fn run(self: &Arc<Self>, jobs: Vec<Job>, what: &str) -> (Vec<Vec<Rr>>, usize) {
        let (mut hits, total) = (Vec::new(), jobs.len());
        let failed = self.pass(jobs, what, self.threads, &mut hits).await;
        // An overloaded resolver drops queries. Ask again more slowly, unless it hardly answers at all.
        if failed.is_empty() || failed.len() > 20.max(total / 2) || stop::requested() { return (hits, failed.len()); }
        let failed = self.pass(failed, "asking again", (self.threads / 8).max(4), &mut hits).await;
        (hits, failed.len())
    }

    async fn pass(self: &Arc<Self>, jobs: Vec<Job>, what: &str, threads: usize, hits: &mut Vec<Vec<Rr>>) -> Vec<Job> {
        let pb = ui::bar(jobs.len() as u64, what);
        let (jobs, next) = (Arc::new(jobs), Arc::new(AtomicUsize::new(0)));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut set = JoinSet::new();
        for _ in 0..threads.min(jobs.len()) {
            let (me, jobs, next, pb, tx) = (self.clone(), jobs.clone(), next.clone(), pb.clone(), tx.clone());
            set.spawn(async move {
                while !stop::requested() && let Some(job) = jobs.get(next.fetch_add(1, Relaxed)) {
                    let r = me.look(job).await;
                    pb.inc(1);
                    let _ = match r {
                        Ok(Some((line, rr))) => { ui::line(&pb, &line); tx.send(Event::Hit(rr)) }
                        Err(_) if !stop::requested() => tx.send(Event::Failed(job.clone())),
                        _ => Ok(()),
                    };
                }
            });
        }
        drop(tx);
        let mut failed = Vec::new();
        while let Some(e) = rx.recv().await { match e { Event::Hit(rr) => hits.push(rr), Event::Failed(j) => failed.push(j) } }
        pb.finish_and_clear();
        failed
    }
}

/// The name that holds the PTR record of an address.
pub fn reverse(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(i) => { let [a, b, c, d] = i.octets(); format!("{d}.{c}.{b}.{a}.in-addr.arpa") }
        IpAddr::V6(i) => i.octets().iter().rev().map(|b| format!("{:x}.{:x}.", b & 15, b >> 4)).collect::<String>() + "ip6.arpa",
    }
}

/// Names worth a try next to the ones that exist: www-dev, dev.www, web2 ...
pub fn permutations(found: &BTreeSet<String>, domain: &str) -> Vec<String> {
    const WORDS: &[&str] = &["dev", "test", "staging", "stage", "stg", "prod", "uat", "qa", "int", "internal", "old", "new", "backup", "beta", "demo", "admin", "api", "v2", "1", "2"];
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for name in found {
        let Some(sub) = name.strip_suffix(domain).and_then(|s| s.strip_suffix('.')).filter(|s| !s.is_empty() && !s.starts_with(['*', '_'])) else { continue };
        let (label, rest) = sub.split_once('.').map_or((sub, String::new()), |(l, r)| (l, format!("{r}.")));
        let mut new: Vec<String> = WORDS.iter().flat_map(|w| [format!("{label}-{w}.{rest}"), format!("{w}-{label}.{rest}"), format!("{label}{w}.{rest}"), format!("{w}.{sub}.")]).collect();
        // The neighbours of numbered names.
        let digits = label.len() - label.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let (stem, number) = label.split_at(label.len() - digits);
        if let Ok(n) = number.parse::<u32>() { new.extend((n.saturating_sub(3)..=n.saturating_add(3)).map(|i| format!("{stem}{i:0digits$}.{rest}"))); }
        for n in new {
            let n = format!("{n}{domain}");
            if out.len() < 50_000 && !found.contains(&n) && super::valid(&n) && seen.insert(n.clone()) { out.push(n); }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(reverse("10.1.2.3".parse().unwrap()), "3.2.1.10.in-addr.arpa");
        let v6 = reverse("2001:db8::1".parse().unwrap());
        assert!(v6.starts_with("1.0.0.0.") && v6.ends_with("8.b.d.0.1.0.0.2.ip6.arpa") && v6.len() == 72, "{v6}");
    }

    #[test]
    fn variations() {
        let found = ["web01.corp.test", "corp.test", "_sip._tcp.corp.test", "api.eu.corp.test"].map(String::from).into();
        let p = permutations(&found, "corp.test");
        for want in ["web02.corp.test", "web00.corp.test", "web01-dev.corp.test", "dev-web01.corp.test", "dev.web01.corp.test", "api2.eu.corp.test", "staging.api.eu.corp.test"] {
            assert!(p.iter().any(|n| n == want), "{want}");
        }
        assert!(p.iter().all(|n| !n.contains('_') && n.ends_with(".corp.test") && !found.contains(n)));
        assert_eq!(p.iter().collect::<HashSet<_>>().len(), p.len());
    }
}

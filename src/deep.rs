//! Deep service enumeration: read-only questions a service answers without
//! credentials, comparable to nmap's default scripts.
//!
//! Facts go to `svc.details`, problems are returned as findings. The key
//! "anonymous" is only set when access without a login really worked.
use crate::report::{Finding, Service, Severity};
use std::net::SocketAddr;
use std::time::Duration;

mod ber;
mod db;
mod http;
mod ldap;
mod mail;
mod misc;
mod mssql;
mod ntlm;
mod rdp;
mod rpc;
mod smb;
mod ssh;
mod udp;
mod wire;

use wire::Conn;

pub struct Ctx { pub http: reqwest::Client, pub wait: Duration }

/// Learn more about an identified service.
pub async fn probe(addr: SocketAddr, name: Option<&str>, svc: &mut Service, cx: &Ctx) -> Vec<Finding> {
    let mut j = Job::new(addr, name, svc, cx);
    let budget = budget(cx);
    tokio::select! {
        _ = tcp(&mut j) => {}
        // A peer that drips one byte at a time must not hold up the scan. What
        // was learned until then is kept.
        _ = tokio::time::sleep(budget) => {}
        _ = crate::stop::wait() => {}
    }
    j.out
}

/// The same for the UDP services that say something useful: SNMP and NetBIOS names.
pub async fn probe_udp(addr: SocketAddr, svc: &mut Service, cx: &Ctx) -> Vec<Finding> {
    let mut j = Job::new(addr, None, svc, cx);
    let budget = budget(cx);
    tokio::select! {
        _ = async {
            match (j.svc.name.as_str(), addr.port()) {
                ("snmp", _) | (_, 161) => udp::snmp(&mut j).await,
                ("netbios-ns", _) | (_, 137) => udp::netbios(&mut j).await,
                _ => None,
            }
        } => {}
        _ = tokio::time::sleep(budget) => {}
        _ = crate::stop::wait() => {}
    }
    j.out
}

fn budget(cx: &Ctx) -> Duration { (cx.wait * 20).clamp(Duration::from_secs(5), Duration::from_secs(40)) }

/// Drop repeats of the same problem on the same target, keeping the most
/// severe one and preferring advice over none. Version detection and deep
/// enumeration can both notice, say, an open Redis.
pub fn dedupe(findings: &mut Vec<Finding>) {
    let rank = |f: &Finding| (f.severity, !f.fix.is_empty());
    let mut kept: Vec<Finding> = Vec::with_capacity(findings.len());
    for f in findings.drain(..) {
        match kept.iter_mut().find(|k| k.title == f.title && k.target == f.target) {
            Some(k) => if rank(&f) > rank(k) { *k = f; },
            None => kept.push(f),
        }
    }
    *findings = kept;
}

/// Returns `None` when the conversation ended early; everything learned so far
/// is already recorded, so the value itself is not needed.
async fn tcp(j: &mut Job<'_>) -> Option<()> {
    let port = j.addr.port();
    // Trust the detected name first, then the usual port.
    match j.svc.name.as_str() {
        "microsoft-ds" | "netbios-ssn" | "smb" => smb::run(j).await,
        "ldap" | "ldaps" | "globalcat-ldap" | "globalcat-ldaps" => ldap::run(j).await,
        "ftp" | "ftps" => mail::ftp(j).await,
        "smtp" | "smtps" | "submission" => mail::smtp(j).await,
        "imap" | "imaps" => mail::imap(j).await,
        "pop3" | "pop3s" => mail::pop3(j).await,
        "ssh" => ssh::run(j).await,
        "ms-wbt-server" | "rdp" => rdp::run(j).await,
        "ms-sql" | "ms-sql-s" | "mssql" => mssql::run(j).await,
        "rpcbind" | "portmapper" | "sunrpc" => rpc::rpcbind(j).await,
        "nfs" => rpc::nfs(j).await,
        "rsync" => misc::rsync(j).await,
        "mongodb" | "mongod" => db::mongodb(j).await,
        "redis" | "valkey" => db::redis(j).await,
        "memcached" | "memcache" => db::memcached(j).await,
        "mysql" | "mariadb" => db::mysql(j).await,
        "postgresql" | "postgres" => db::postgres(j).await,
        "mqtt" | "mqtts" => misc::mqtt(j).await,
        "vnc" | "rfb" => misc::vnc(j).await,
        "x11" | "X11" => misc::x11(j).await,
        "amqp" | "amqps" | "rabbitmq" => misc::amqp(j).await,
        "zookeeper" => misc::zookeeper(j).await,
        "http" | "https" | "winrm" | "winrm-ssl" | "docker" | "docker-tls" | "elasticsearch" | "etcd" | "kubernetes" | "kubelet"
        | "couchdb" | "consul" | "prometheus" => http::run(j).await,
        _ => match port {
            139 | 445 => smb::run(j).await,
            389 | 636 | 3268 | 3269 => ldap::run(j).await,
            21 | 990 | 2121 => mail::ftp(j).await,
            25 | 465 | 587 | 2525 => mail::smtp(j).await,
            143 | 993 => mail::imap(j).await,
            110 | 995 => mail::pop3(j).await,
            22 | 2222 => ssh::run(j).await,
            3389 => rdp::run(j).await,
            1433 => mssql::run(j).await,
            111 => rpc::rpcbind(j).await,
            2049 => rpc::nfs(j).await,
            873 => misc::rsync(j).await,
            27017..=27019 => db::mongodb(j).await,
            6379 | 6380 | 26379 => db::redis(j).await,
            11211 => db::memcached(j).await,
            3306 => db::mysql(j).await,
            5432 => db::postgres(j).await,
            1883 | 8883 => misc::mqtt(j).await,
            5900..=5910 => misc::vnc(j).await,
            6000..=6010 => misc::x11(j).await,
            5671 | 5672 => misc::amqp(j).await,
            2181 => misc::zookeeper(j).await,
            2375 | 2376 | 2379 | 4001 | 5984..=5986 | 6443 | 8500 | 8501 | 9090 | 9200 | 10250 | 10255 | 47001 => http::run(j).await,
            _ => None,
        },
    }
}

/// One service under examination.
struct Job<'a> {
    addr: SocketAddr,
    name: Option<&'a str>,
    svc: &'a mut Service,
    cx: &'a Ctx,
    out: Vec<Finding>,
    /// Where findings are filed. Differs from `addr` when another port of the
    /// same server is the natural place, so that repeats can be merged.
    at: SocketAddr,
    /// Talk TLS from the first byte: detected, or usual for this port.
    tls: bool,
    http: reqwest::Client,
}

impl<'a> Job<'a> {
    fn new(addr: SocketAddr, name: Option<&'a str>, svc: &'a mut Service, cx: &'a Ctx) -> Self {
        let tls = svc.tls || matches!(addr.port(), 465 | 636 | 990 | 993 | 995 | 3269 | 5671 | 8883);
        Self { addr, name, svc, cx, out: Vec::new(), at: addr, tls, http: cx.http.clone() }
    }

    /// Name a service that detection had no name for, now that it has answered.
    fn confirm(&mut self, name: &str) {
        if matches!(self.svc.name.as_str(), "" | "unknown" | "ssl") { self.svc.name = name.into(); }
    }

    /// Record a fact once; the first answer wins.
    fn fact(&mut self, key: &str, value: impl AsRef<str>) {
        if self.svc.get(key).is_none() { self.svc.detail(key, value); }
    }

    /// Record a host name under the key that fits: "web01" or "web01.corp.local".
    fn host(&mut self, name: &str) {
        let name = name.trim_end_matches('.');
        // "localhost.localdomain" says as little as "localhost".
        if name.split('.').next().is_some_and(|n| n.eq_ignore_ascii_case("localhost")) || name.parse::<std::net::IpAddr>().is_ok() { return; }
        self.fact(if name.contains('.') { "dns_hostname" } else { "hostname" }, name);
    }

    /// Record a list as one fact, saying how much was left out.
    fn list(&mut self, key: &str, items: &[String]) {
        self.fact(key, join(items, 280));
    }

    fn add(&mut self, sev: Severity, title: &str, detail: impl AsRef<str>, fix: &str) {
        self.out.push(Finding::new(sev, "network", title, detail, self.at.to_string()).fix(fix));
    }

    fn product(&mut self, product: &str, version: &str) {
        if !product.is_empty() { self.svc.product = crate::ui::short(product, 60); }
        if !version.is_empty() { self.svc.version = crate::ui::short(version, 60); }
    }

    /// Connect the way this service expects, plain or over TLS.
    async fn conn(&mut self) -> Option<Conn> {
        let c = Conn::open(self.addr, self.cx.wait).await?;
        if !self.tls { return Some(c); }
        if let Some(c) = self.upgrade(c).await { self.svc.tls = true; return Some(c); }
        // Detection saw TLS, so there is no point in trying without it. A port
        // number alone is only a hint.
        if self.svc.tls { return None; }
        self.tls = false;
        Conn::open(self.addr, self.cx.wait).await
    }

    /// Connect to a service that speaks first. Mail servers delay that on
    /// purpose to trip spammers (Postfix for 6 seconds, Sendmail for 5), FTP
    /// servers while they look up the client.
    async fn greeted(&mut self) -> Option<Conn> {
        Some(self.conn().await?.patient((self.cx.wait * 6).min(Duration::from_secs(8))))
    }

    /// Switch a connection to TLS and keep the certificate, whose names are
    /// often the only host names around.
    async fn upgrade(&mut self, c: Conn) -> Option<Conn> {
        let (c, cert) = c.tls(self.name).await?;
        if self.svc.cert.is_none() { self.svc.cert = cert; }
        Some(c)
    }
}

/// "a, b, c (+4 more)" within `max` characters, naming everything once.
fn join(items: &[String], max: usize) -> String {
    let mut out = String::new();
    let mut seen = std::collections::HashSet::new();
    let items: Vec<&String> = items.iter().filter(|s| seen.insert(s.as_str())).collect();
    for (i, s) in items.iter().enumerate() {
        let s = crate::ui::short(s, 80);
        if s.is_empty() { continue; }
        if !out.is_empty() && out.chars().count() + s.chars().count() + 2 > max {
            return format!("{out} (+{} more)", items.len() - i);
        }
        if !out.is_empty() { out += ", "; }
        out += &s;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lists_say_what_is_missing() {
        let v: Vec<String> = (0..100).map(|i| format!("share{i}")).collect();
        let s = join(&v, 50);
        assert!(s.ends_with("more)") && s.len() < 70, "{s}");
        assert_eq!(join(&v[..2], 50), "share0, share1");
        assert_eq!(join(&[], 50), "");
        assert_eq!(join(&["".into(), "a".into(), "\x1b".into(), "b".into()], 50), "a, b");
        assert_eq!(join(&["a".into(), "b".into(), "a".into()], 50), "a, b");
    }

    #[test]
    fn dedupe_keeps_the_better_finding() {
        let f = |s, t: &str| Finding::new(s, "network", t, "", "1.2.3.4:1");
        let mut v = vec![f(Severity::High, "A"), f(Severity::Low, "B"), f(Severity::High, "A").fix("do it"), f(Severity::Medium, "A")];
        dedupe(&mut v);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].fix.as_str(), v[0].severity), ("do it", Severity::High));
    }
}

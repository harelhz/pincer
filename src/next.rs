//! Suggested manual follow-ups for what was found.
//!
//! Commands are meant to be pasted into a shell, and parts of them come from
//! the target, so every such part goes through `quote`.
use crate::report::{Report, Service, Severity, Step};
use crate::ui;

/// Make untrusted text safe as one shell word.
pub fn quote(s: &str) -> String {
    let s = ui::clean(s);
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-:/@%+=,[]".contains(c);
    // A leading dash would be read as an option.
    let s = if s.starts_with('-') { format!("./{s}") } else { s };
    if !s.is_empty() && s.chars().all(plain) && !s.contains(['[', ']']) { return s; }
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// searchsploit runs its search terms through the shell once more, so quotes do not help there.
fn searchsploit(product: &str, version: &str) -> Option<String> {
    let safe = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() || "._+-".contains(c) { c } else { ' ' }).collect::<String>();
    let words = safe(product) + " " + &safe(version.split_whitespace().next()?);
    // A word with a dash in front would be an option.
    let words: Vec<&str> = words.split_whitespace().map(|w| w.trim_start_matches('-')).filter(|w| !w.is_empty()).collect();
    (words.len() > 1).then(|| format!("searchsploit '{}'", words.join(" ")))
}

fn url_host(host: &str) -> String { if host.contains(':') { format!("[{host}]") } else { host.into() } }

fn for_service(host: &str, domain: &str, s: &Service) -> Vec<(&'static str, String)> {
    let (h, p, domain) = (quote(host), s.port, quote(domain));
    if s.proto == "udp" {
        return match s.name.as_str() {
            "snmp" => vec![("Walk the SNMP tree", format!("snmpwalk -v2c -c public {h}"))],
            "tftp" => vec![("TFTP has no login, try known file names", format!("tftp {h} -c get config.txt"))],
            _ => vec![],
        };
    }
    let base = s.get("base_dn").map(quote);
    match s.name.as_str() {
        "ftp" if s.get("anonymous").is_some() => vec![("Anonymous FTP is allowed, mirror it", format!("wget -m --no-passive ftp://anonymous:x@{}:{p}/", quote(&url_host(host))))],
        "microsoft-ds" | "netbios-ssn" => vec![
            ("List SMB shares without credentials", format!("smbclient -N -L //{h} -p {p}")),
            ("Enumerate users, shares and policy", format!("enum4linux-ng -A {h}")),
        ],
        "ldap" | "ldaps" | "globalcat-ldap" => vec![(
            "Try an anonymous LDAP search",
            format!("ldapsearch -x -H {}://{}:{p} -b {} -s sub '(objectClass=*)'", if s.tls { "ldaps" } else { "ldap" }, quote(&url_host(host)), base.unwrap_or_else(|| "''".into())),
        )],
        "nfs" => vec![("List NFS exports", format!("showmount -e {h}"))],
        "rsync" => vec![("List rsync modules", format!("rsync --list-only rsync://{}:{p}/", quote(&url_host(host))))],
        "redis" => vec![("Look around in Redis", format!("redis-cli -h {h} -p {p} INFO"))],
        "mysql" => vec![("Connect to MySQL", format!("mysql -h {h} -P {p} -u root -p"))],
        "postgresql" => vec![("Connect to PostgreSQL", format!("psql -h {h} -p {p} -U postgres"))],
        "ms-sql" => vec![("Connect to SQL Server", format!("impacket-mssqlclient -port {p} USER@{h}"))],
        "mongodb" => vec![("Connect to MongoDB", format!("mongosh --host {h} --port {p}"))],
        "ms-wbt-server" => vec![("Open a Remote Desktop session", format!("xfreerdp /v:{h}:{p} /cert:ignore"))],
        "kerberos" => vec![("Look for accounts without pre-authentication", format!("impacket-GetNPUsers -dc-ip {h} {domain}/ -usersfile users.txt -no-pass"))],
        "domain" => vec![("Ask the server about its own zones", format!("dig @{h} -p {p} axfr {domain}"))],
        "docker" => vec![("List containers over the open API", format!("docker -H tcp://{}:{p} ps -a", quote(&url_host(host))))],
        "vnc" => vec![("Open the VNC desktop", format!("vncviewer {h}::{p}"))],
        _ => vec![],
    }
}

/// What to try by hand, most promising first. The same command for several
/// places is one step.
pub fn steps(r: &Report) -> Vec<Step> {
    let mut out: Vec<(Vec<String>, &str, String)> = Vec::new();
    let mut add = |target: &str, reason: &'static str, command: String| {
        let t = ui::clean(target);
        match out.iter_mut().find(|s| s.1 == reason && s.2 == command) {
            Some(s) => if !s.0.contains(&t) { s.0.push(t); },
            None => out.push((vec![t], reason, command)),
        }
    };
    let (mut files, mut listings) = (0, 0);
    for f in &r.findings {
        let t = f.title.as_str();
        let url = f.target.starts_with("http://") || f.target.starts_with("https://");
        if t == "Git repository exposed" {
            add(&f.target, "Rebuild the source code from the exposed repository", format!("git-dumper {} ./dumped-repo", quote(f.target.trim_end_matches("HEAD"))));
        } else if url && f.category == "exposure" && f.severity >= Severity::High && files < 5 {
            files += 1;
            add(&f.target, "Read the exposed file", format!("curl -sk {}", quote(&f.target)));
        } else if url && t == "Directory listing" && listings < 3 {
            listings += 1;
            add(&f.target, "Look through the open directory", format!("wget -r -np -nH --no-check-certificate {}", quote(&f.target)));
        } else if t.contains("CVE-2021-41773") || f.detail.contains("CVE-2021-41773") {
            add(&f.target, "Look up the path traversal", "searchsploit 'Apache 2.4.49'".into());
        }
    }
    // Addresses that DNS gave away and nobody has looked at yet.
    let mut fresh: Vec<&str> = r.records.iter().filter(|x| matches!(x.kind.as_str(), "A" | "AAAA") && x.value.parse::<std::net::IpAddr>().is_ok())
        .map(|x| x.value.as_str()).filter(|ip| !r.hosts.iter().any(|h| h.ip == *ip)).collect();
    fresh.sort_unstable();
    fresh.dedup();
    if !fresh.is_empty() {
        // Records can point to machines of somebody else.
        let list: Vec<String> = fresh.iter().take(20).map(|x| quote(x)).collect();
        add("DNS", "Scan the other addresses from DNS, if they are in scope", format!("pincer scan {} -p quick", list.join(" ")));
    }
    for h in &r.hosts {
        let mut names: Vec<&str> = h.names.iter().map(String::as_str)
            .filter(|n| !n.contains('*') && n.contains('.') && n.parse::<std::net::IpAddr>().is_err()).collect();
        names.sort_unstable();
        names.dedup();
        // Only names that are plain host names may end up in /etc/hosts.
        names.retain(|n| n.len() < 254 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'));
        if !names.is_empty() && h.name.is_none() {
            let line = format!("{} {}", h.ip, names.join(" "));
            let cmd = if cfg!(windows) { format!(r"Add-Content $env:SystemRoot\System32\drivers\etc\hosts '{line}'") } else { format!("echo '{line}' | sudo tee -a /etc/hosts") };
            add(&h.ip, "The host uses these names, so add them before browsing", cmd);
        }
        let who = h.name.as_deref().unwrap_or(&h.ip);
        // The shortest name is the most likely domain when no directory service tells it.
        let domain = h.services.iter().find_map(|s| s.get("dns_domain")).or_else(|| h.name.as_deref().into_iter().chain(names.iter().copied()).min_by_key(|n| n.len()));
        if let Some(d) = domain && let Some(s) = h.services.iter().find(|s| s.is_http()) {
            let url = format!("{}://{}:{}", if s.tls || s.name == "https" { "https" } else { "http" }, url_host(&h.ip), s.port);
            add(&format!("{who}:{}", s.port), "Look for sites that only answer to their own name", format!("pincer fuzz -u {} -H {} -w subdomains.txt", quote(&url), quote(&format!("Host: FUZZ.{d}"))));
        }
        for s in &h.services {
            if s.name == "domain" && !r.records.is_empty() { continue; }
            for (why, cmd) in for_service(who, domain.unwrap_or("DOMAIN"), s) { add(&format!("{who}:{}", s.port), why, cmd); }
            if !s.product.is_empty() && s.version.starts_with(|c: char| c.is_ascii_digit()) && !s.is_http() && let Some(cmd) = searchsploit(&s.product, &s.version) {
                add(&format!("{who}:{}", s.port), "Check for public exploits", cmd);
            }
        }
    }
    out.into_iter().map(|(at, reason, command)| {
        let more = if at.len() > 3 { format!(" and {} more", at.len() - 3) } else { String::new() };
        Step { target: format!("{}{more}", at.iter().take(3).cloned().collect::<Vec<_>>().join(", ")), reason: reason.into(), command }
    }).collect()
}

pub fn show(steps: &[Step]) {
    const MOST: usize = 15;
    if steps.is_empty() { return; }
    ui::section("What to try next");
    for s in steps.iter().take(MOST) { println!("{} {}\n    {}", s.reason, ui::dim(&s.target), ui::green(&s.command)); }
    if steps.len() > MOST { println!("{}", ui::dim(&format!("{} more in a saved report (-o report.html)", steps.len() - MOST))); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Finding, Host, Record};

    #[test]
    fn quoting_defeats_injection() {
        assert_eq!(quote("10.0.0.1"), "10.0.0.1");
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("x;$(id)`id`"), "'x;$(id)`id`'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote(""), "''");
        assert_eq!(quote("-oProxyCommand=x"), "./-oProxyCommand=x");
        assert_eq!(quote("a\nrm x"), "'a rm x'");
    }

    #[test]
    fn suggests_and_never_trusts_names() {
        let mut smb = Service { port: 445, proto: "tcp".into(), name: "microsoft-ds".into(), ..Default::default() };
        smb.detail("dns_domain", "corp.local");
        let dns = Service { port: 53, proto: "tcp".into(), name: "domain".into(), ..Default::default() };
        let mut r = Report::new("t", "t");
        r.hosts.push(Host { ip: "10.0.0.5".into(), name: None, os: String::new(), names: vec!["dc.corp.local".into(), "x'; id #.y".into(), "*.corp.local".into()], closed: 0, filtered: 0, services: vec![smb, dns] });
        r.findings.push(Finding::new(Severity::High, "exposure", "Git repository exposed", "", "http://a/$(id)/.git/HEAD"));
        let s = steps(&r);
        assert!(s.iter().any(|x| x.command.contains("'10.0.0.5 dc.corp.local'")));
        assert!(s.iter().any(|x| x.command == "dig @10.0.0.5 -p 53 axfr corp.local"));
        assert!(s.iter().any(|x| x.command == "smbclient -N -L //10.0.0.5 -p 445"));
        assert!(s.iter().any(|x| x.command == "git-dumper 'http://a/$(id)/.git/' ./dumped-repo"));
    }
    #[test]
    fn one_step_per_command() {
        let mut r = Report::new("t", "t");
        let web = |port| Service { port, proto: "tcp".into(), name: "http".into(), ..Default::default() };
        r.hosts.push(Host { ip: "10.0.0.5".into(), names: vec!["shop.lab.test".into(), "lab.test".into()], services: vec![web(80), web(81)], ..Default::default() });
        for p in [80, 81] { r.findings.push(Finding::new(Severity::High, "network", "Check Apache for CVE-2021-41773", "", format!("10.0.0.5:{p}"))); }
        r.findings.push(Finding::new(Severity::Critical, "exposure", "Database dump", "", "http://10.0.0.5/a b.sql"));
        for ip in ["10.0.0.5", "10.0.0.9", "10.0.0.9", "$(id)"] { r.records.push(Record { name: "x".into(), kind: "A".into(), value: ip.into() }); }
        let s: Vec<(String, String)> = steps(&r).into_iter().map(|s| (s.target, s.command)).collect();
        let has = |t: &str, c: &str| assert!(s.iter().any(|x| x.0 == t && x.1 == c), "{t} {c}\n{s:#?}");
        has("10.0.0.5:80, 10.0.0.5:81", "searchsploit 'Apache 2.4.49'");
        has("http://10.0.0.5/a b.sql", "curl -sk 'http://10.0.0.5/a b.sql'");
        has("DNS", "pincer scan 10.0.0.9 -p quick");
        assert_eq!(searchsploit("Foo$(touch${IFS}x) \"`id`", "1.0 (x)").as_deref(), Some("searchsploit 'Foo touch IFS x id 1.0'"));
        assert_eq!(searchsploit("--update -x a", "-m1").as_deref(), Some("searchsploit 'update x a m1'"));
        assert_eq!((searchsploit("$()", "1.0"), searchsploit("x", "")), (None, None));
        has("10.0.0.5:80", "pincer fuzz -u http://10.0.0.5:80 -H 'Host: FUZZ.lab.test' -w subdomains.txt");
    }
}

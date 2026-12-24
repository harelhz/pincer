//! Service and version detection for open TCP ports.
use crate::net::{Page, fetch};
use crate::report::{Finding, Service, Severity, ver};
use crate::ui::{clean, short};
use regex::bytes::Regex;
use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

type Sig = (&'static str, &'static str, Regex);

/// (service, product, pattern). Group 1 is the version, group 2 is extra info.
static SIGS: LazyLock<Vec<Sig>> = LazyLock::new(|| {
    [
        (
            "ssh",
            "OpenSSH",
            r"^SSH-[\d.]+-OpenSSH[_-]([\w.]+)[ ]*([^\r\n]*)",
        ),
        ("ssh", "Dropbear", r"^SSH-[\d.]+-dropbear_?([\w.]*)"),
        ("ssh", "", r"^SSH-[\d.]+-([^\r\n]+)"),
        ("ftp", "vsftpd", r"^220[ -].*?vsFTPd ([\d.]+)"),
        ("ftp", "ProFTPD", r"^220[ -].*?ProFTPD ([\w.]+)"),
        ("ftp", "Pure-FTPd", r"^220[ -].*?Pure-FTPd"),
        (
            "ftp",
            "FileZilla",
            r"^220[ -].*?FileZilla Server ?(?:version )?([\d.]*)",
        ),
        ("ftp", "Microsoft ftpd", r"^220[ -].*?Microsoft FTP"),
        ("smtp", "Postfix", r"^220[ -][^\r\n]*Postfix"),
        ("smtp", "Exim", r"^220[ -][^\r\n]*Exim ([\d.]+)"),
        ("smtp", "Sendmail", r"^220[ -][^\r\n]*Sendmail ([\w./]+)"),
        ("smtp", "", r"^220[ -][^\r\n]*SMTP()([^\r\n]*)"),
        ("ftp", "", r"(?i)^220[ -][^\r\n]*FTP()([^\r\n]*)"),
        ("pop3", "Dovecot", r"^\+OK[^\r\n]*Dovecot"),
        ("pop3", "", r"^\+OK()([^\r\n]*)"),
        ("imap", "Dovecot", r"^\* OK[^\r\n]*Dovecot"),
        ("imap", "", r"^\* OK()([^\r\n]*)"),
        (
            "mysql",
            "MariaDB",
            r"(?s-u)^.\x00\x00\x00\x0a(?:5\.5\.5-)?([\d.]+)-MariaDB",
        ),
        (
            "mysql",
            "MySQL",
            r"(?s-u)^.\x00\x00\x00\x0a([\d.]+[^\x00]*)\x00",
        ),
        (
            "mysql",
            "MySQL/MariaDB",
            r"(?s-u)^.\x00\x00\x00\xff()..(?:#HY000)?([\x20-\x7e]+)",
        ),
        ("vnc", "", r"^RFB (\d+\.\d+)"),
        ("rsync", "", r"^@RSYNCD: ([\d.]+)"),
        ("telnet", "", r"(?-u)^\xff[\xfb-\xfe]"),
        ("redis", "Redis", r"^(?:-ERR|\+PONG|-NOAUTH|-DENIED)"),
        ("memcached", "Memcached", r"^VERSION ([\w.]+)"),
        ("memcached", "Memcached", r"^ERROR\r\n"),
        (
            "ms-wbt-server",
            "Remote Desktop",
            r"(?s-u)^\x03\x00\x00.\x0e\xd0",
        ),
        ("microsoft-ds", "SMB (v1 enabled)", r"(?s-u)^\x00...\xffSMB"),
        ("microsoft-ds", "SMB 2+", r"(?s-u)^\x00...\xfeSMB"),
        ("postgresql", "PostgreSQL", r"^[SN]$"),
        (
            "postgresql",
            "PostgreSQL",
            r"(?s-u)^E\x00\x00..S(?:FATAL|ERROR)",
        ),
    ]
    .into_iter()
    .map(|(n, p, r)| (n, p, Regex::new(r).expect(r)))
    .collect()
});

const RDP: &[u8] = b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00";
const PG_SSL: &[u8] = b"\x00\x00\x00\x08\x04\xd2\x16\x2f";
/// SMB1 negotiate offering both NT LM 0.12 and SMB 2.x dialects.
const SMB: &[u8] = b"\x00\x00\x00\x45\xffSMB\x72\x00\x00\x00\x00\x18\x01\x28\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
\xff\xff\xff\xfe\x00\x00\x00\x00\x00\x22\x00\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00";

/// Conventional service name for a port, used until detection says otherwise.
pub fn guess(port: u16) -> &'static str {
    match port {
        21 | 2121 => "ftp",
        22 | 2222 => "ssh",
        23 => "telnet",
        25 | 587 | 2525 => "smtp",
        53 => "domain",
        67 => "dhcps",
        69 => "tftp",
        79 => "finger",
        80 | 81 | 8000 | 8008 | 8080 | 8081 | 8888 => "http",
        88 => "kerberos",
        110 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        137 => "netbios-ns",
        139 => "netbios-ssn",
        143 => "imap",
        161 => "snmp",
        389 => "ldap",
        443 | 8443 | 9443 | 4443 | 10443 => "https",
        445 => "microsoft-ds",
        464 => "kpasswd",
        465 => "smtps",
        500 => "isakmp",
        512 => "exec",
        513 => "login",
        514 => "shell",
        548 => "afp",
        554 => "rtsp",
        593 => "http-rpc-epmap",
        623 => "ipmi",
        631 => "ipp",
        636 => "ldaps",
        873 => "rsync",
        902 => "vmware-auth",
        993 => "imaps",
        995 => "pop3s",
        1080 => "socks",
        1099 => "java-rmi",
        1433 => "ms-sql",
        1521 => "oracle",
        1723 => "pptp",
        1883 => "mqtt",
        1900 => "ssdp",
        2049 => "nfs",
        2181 => "zookeeper",
        2375 => "docker",
        2376 => "docker-tls",
        2379 => "etcd",
        3128 => "squid",
        3268 => "globalcat-ldap",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        3632 => "distccd",
        4369 => "epmd",
        5060 => "sip",
        5353 => "mdns",
        5432 => "postgresql",
        5555 => "adb",
        5672 => "amqp",
        5900 | 5901 => "vnc",
        5985 => "winrm",
        5986 => "winrm-ssl",
        6000 => "x11",
        6379 => "redis",
        6443 => "kubernetes",
        6667 => "irc",
        8009 => "ajp13",
        9092 => "kafka",
        9100 => "jetdirect",
        9200 => "elasticsearch",
        9389 => "adws",
        10250 => "kubelet",
        11211 => "memcached",
        27017 => "mongodb",
        47001 => "winrm",
        61616 => "activemq",
        _ => "unknown",
    }
}

fn likely_tls(p: u16) -> bool {
    matches!(
        p,
        443 | 465
            | 636
            | 993
            | 995
            | 2376
            | 3269
            | 4443
            | 5986
            | 6443
            | 7443
            | 8443
            | 8834
            | 9443
            | 10250
            | 10443
    )
}
fn likely_http(p: u16) -> bool {
    matches!(
        p,
        80 | 81
            | 3000
            | 5000
            | 5601
            | 5985
            | 8000
            | 8008
            | 8080
            | 8081
            | 8088
            | 8089
            | 8888
            | 9000
            | 9090
            | 9200
            | 47001
    )
}

async fn read_some(s: &mut TcpStream, wait: Duration) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    match timeout(wait, s.read(&mut buf)).await {
        Ok(Ok(n)) => {
            buf.truncate(n);
            buf
        }
        _ => Vec::new(),
    }
}

async fn probe(addr: SocketAddr, data: &[u8], wait: Duration) -> Vec<u8> {
    let Ok(Ok(mut s)) = timeout(wait, TcpStream::connect(addr)).await else {
        return Vec::new();
    };
    if s.write_all(data).await.is_err() {
        return Vec::new();
    }
    read_some(&mut s, wait).await
}

fn apply_sig(svc: &mut Service, data: &[u8]) -> bool {
    for (name, product, re) in SIGS.iter() {
        if let Some(c) = re.captures(data) {
            let g = |i: usize| {
                c.get(i)
                    .map(|m| short(&String::from_utf8_lossy(m.as_bytes()), 80))
                    .unwrap_or_default()
            };
            svc.name = (*name).into();
            svc.product = (*product).into();
            svc.version = g(1);
            svc.info = g(2);
            return true;
        }
    }
    false
}

fn apply_http(svc: &mut Service, p: &Page, tls: bool) {
    svc.name = if tls { "https" } else { "http" }.into();
    svc.tls = tls;
    let server = clean(&p.header("server"));
    let (prod, rest) = server.split_once('/').unwrap_or((&server, ""));
    svc.product = short(prod, 60);
    svc.version = short(rest, 60);
    let mut info = vec![p.status.to_string()];
    if !p.title().is_empty() {
        info.push(format!("\"{}\"", p.title()));
    }
    if !p.header("location").is_empty() {
        info.push(format!("→ {}", short(&p.header("location"), 80)));
    }
    if !p.header("x-powered-by").is_empty() {
        info.push(short(&p.header("x-powered-by"), 40));
    }
    if let Some(c) = &p.cert
        && !c.names.is_empty()
    {
        info.push(format!("cert: {}", short(&c.names.join(","), 80)));
    }
    svc.info = info.join(" ");
    svc.cert = p.cert.clone();
}

/// `Some(true)` if the port speaks HTTPS, `Some(false)` if TLS but not HTTP.
async fn try_tls(
    svc: &mut Service,
    addr: SocketAddr,
    name: Option<&str>,
    http: &reqwest::Client,
) -> Option<bool> {
    // Prefer the name so that SNI picks the right certificate.
    let host = name.map_or_else(|| host_of(addr), String::from);
    match fetch(http.get(format!("https://{host}:{}/", addr.port())), 65_536).await {
        Ok(p) => {
            apply_http(svc, &p, true);
            Some(true)
        }
        Err(e) if e.is_connect() || e.is_timeout() => None,
        Err(_) => {
            svc.tls = true;
            if svc.name == "unknown" {
                svc.name = "ssl".into();
            }
            Some(false)
        }
    }
}

pub fn host_of(a: SocketAddr) -> String {
    if a.is_ipv6() {
        format!("[{}]", a.ip())
    } else {
        a.ip().to_string()
    }
}

pub async fn identify(
    addr: SocketAddr,
    name: Option<&str>,
    http: &reqwest::Client,
    wait: Duration,
) -> Service {
    let port = addr.port();
    let mut svc = Service {
        port,
        proto: "tcp".into(),
        state: "open".into(),
        name: guess(port).into(),
        ..Default::default()
    };

    if likely_tls(port) && try_tls(&mut svc, addr, name, http).await.is_some() {
        return svc;
    }

    // Services that talk first.
    if !likely_http(port) {
        let Ok(Ok(mut s)) = timeout(wait, TcpStream::connect(addr)).await else {
            return svc;
        };
        let b = read_some(&mut s, wait).await;
        if !b.is_empty() {
            if !apply_sig(&mut svc, &b) {
                svc.info = short(&String::from_utf8_lossy(&b), 80);
            }
            return svc;
        }
    }

    let host = name.map_or_else(|| host_of(addr), String::from);
    let req = format!(
        "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {}\r\n\r\n",
        crate::net::UA
    );
    let r = probe(addr, req.as_bytes(), wait * 2).await;
    if r.starts_with(b"HTTP/") {
        let text = String::from_utf8_lossy(&r).to_lowercase();
        if (text.contains("https port") || text.contains("https server"))
            && try_tls(&mut svc, addr, name, http).await == Some(true)
        {
            return svc;
        }
        match fetch(http.get(format!("http://{host}:{port}/")), 65_536).await {
            Ok(p) => apply_http(&mut svc, &p, false),
            Err(_) => svc.name = "http".into(),
        }
        return svc;
    }
    // A TLS alert record (or an empty close) in reply to plaintext.
    if (r.is_empty() || r.starts_with(&[0x15, 0x03]))
        && !likely_tls(port)
        && try_tls(&mut svc, addr, name, http).await.is_some()
    {
        return svc;
    }
    if !r.is_empty() && apply_sig(&mut svc, &r) {
        enrich(&mut svc, addr, wait).await;
        return svc;
    }

    let probes: &[&[u8]] = match port {
        3389 => &[RDP],
        139 | 445 => &[SMB],
        5432 => &[PG_SSL],
        6379 => &[b"PING\r\n"],
        11211 => &[b"version\r\n"],
        _ => &[RDP, SMB, PG_SSL, b"PING\r\n", b"version\r\n"],
    };
    for p in probes {
        let b = probe(addr, p, wait).await;
        if !b.is_empty() && apply_sig(&mut svc, &b) {
            enrich(&mut svc, addr, wait).await;
            return svc;
        }
    }
    if !r.is_empty() {
        svc.info = short(&String::from_utf8_lossy(&r), 80);
    }
    svc
}

/// Follow-up query for services that only reveal their version when asked.
async fn enrich(svc: &mut Service, addr: SocketAddr, wait: Duration) {
    match svc.name.as_str() {
        "redis" => {
            let b =
                String::from_utf8_lossy(&probe(addr, b"INFO server\r\n", wait).await).into_owned();
            if let Some(v) = b.lines().find_map(|l| l.strip_prefix("redis_version:")) {
                svc.version = short(v, 20);
                svc.info = "no authentication".into();
            } else if b.contains("NOAUTH") {
                svc.info = "authentication required".into();
            }
        }
        "memcached" if svc.version.is_empty() => {
            let b = probe(addr, b"version\r\n", wait).await;
            apply_sig(svc, &b);
        }
        _ => {}
    }
}

/// Exposure problems and well-known vulnerable versions.
/// Version matches are hints: distributions backport fixes without changing the banner.
pub fn findings(host: &str, s: &Service) -> Vec<Finding> {
    let at = format!("{host}:{}", s.port);
    let mut out = Vec::new();
    let mut add =
        |sev, title: &str, detail: &str| out.push(Finding::new(sev, "network", title, detail, &at));
    let v = ver(&s.version);
    let known = !v.is_empty();
    match s.name.as_str() {
        "redis" if s.info == "no authentication" => add(
            Severity::High,
            "Redis accepts unauthenticated commands",
            "Set requirepass/ACLs and bind it to localhost.",
        ),
        "memcached" => add(
            Severity::Medium,
            "Memcached is reachable",
            "Memcached has no authentication by default.",
        ),
        "telnet" => add(
            Severity::Medium,
            "Telnet is enabled",
            "Credentials cross the network in clear text.",
        ),
        "microsoft-ds" if s.product.contains("v1") => add(
            Severity::Medium,
            "SMBv1 is enabled",
            "Check for MS17-010 and disable SMBv1.",
        ),
        _ => {}
    }
    if s.port == 2375 && s.is_http() {
        add(
            Severity::Critical,
            "Docker API exposed without TLS",
            "Whoever reaches this port can normally get root on the host.",
        );
    }
    if known {
        match s.product.as_str() {
            "vsftpd" if v == [2, 3, 4] => add(
                Severity::Critical,
                "vsftpd 2.3.4",
                "This release was distributed with a backdoor (CVE-2011-2523).",
            ),
            "ProFTPD" if v.starts_with(&[1, 3, 5]) => add(
                Severity::High,
                "ProFTPD 1.3.5",
                "Possibly affected by mod_copy (CVE-2015-3306).",
            ),
            "OpenSSH" if v >= vec![8, 5] && v < vec![9, 8] => add(
                Severity::Low,
                "OpenSSH in the regreSSHion range",
                "CVE-2024-6387 affects 8.5p1 to 9.7p1 unless the distro patched it.",
            ),
            "Exim" if v >= vec![4, 87] && v < vec![4, 92] => add(
                Severity::High,
                "Exim 4.87 to 4.91",
                "Possibly affected by CVE-2019-10149.",
            ),
            "Apache" if v.starts_with(&[2, 4, 49]) || v.starts_with(&[2, 4, 50]) => add(
                Severity::Critical,
                "Apache 2.4.49/2.4.50",
                "Path traversal, CVE-2021-41773 / CVE-2021-42013.",
            ),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(b: &[u8]) -> (String, String, String) {
        let mut s = Service::default();
        apply_sig(&mut s, b);
        (s.name, s.product, s.version)
    }
    #[test]
    fn signatures() {
        let t = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());
        assert_eq!(
            id(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n"),
            t("ssh", "OpenSSH", "9.6p1")
        );
        assert_eq!(id(b"220 (vsFTPd 2.3.4)\r\n"), t("ftp", "vsftpd", "2.3.4"));
        assert_eq!(
            id(b"J\0\0\0\x0a5.5.5-10.11.6-MariaDB-0\0abc"),
            t("mysql", "MariaDB", "10.11.6")
        );
        assert_eq!(id(b"220 mx ESMTP Postfix\r\n"), t("smtp", "Postfix", ""));
        assert_eq!(id(b"\x03\0\0\x13\x0e\xd0\0\0").0, "ms-wbt-server");
    }
    #[test]
    fn smb_length_is_right() {
        assert_eq!(SMB.len() - 4, SMB[3] as usize);
    }
}

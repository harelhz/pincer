//! The first page of a web server, and which application it belongs to.
//!
//! Plain sockets instead of an HTTP client: the same connection can turn out
//! to be something else, and a name must not lead to another machine.
use super::{Look, read, secure};
use crate::net::{UA, host_name};
use crate::report::Service;
use crate::ui::{clean, short};
use regex::Regex;
use std::sync::LazyLock;

/// No more of a page is read than this.
pub const CAP: usize = 65_536;

pub fn request(l: &Look, tls: bool, path: &str) -> Vec<u8> {
    let port = l.addr.port();
    let host = l.name.as_deref().map_or_else(|| super::host_of(l.addr), String::from);
    let at = if port == if tls { 443 } else { 80 } { String::new() } else { format!(":{port}") };
    format!("GET {path} HTTP/1.1\r\nHost: {host}{at}\r\nUser-Agent: {UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n").into_bytes()
}

pub struct Page { pub status: u16, headers: Vec<(String, String)>, pub body: String }

fn split_head(d: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = |mark: &[u8]| d.windows(mark.len()).position(|w| w == mark).map(|i| (i, i + mark.len()));
    let (a, b) = match (end(b"\r\n\r\n"), end(b"\n\n")) { (Some(x), Some(y)) => x.min(y), (x, y) => x.or(y)? };
    Some((&d[..a], &d[b..]))
}

fn unchunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = b.iter().position(|c| *c == b'\n') {
        let size = String::from_utf8_lossy(&b[..i]);
        let Ok(n) = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16) else { break };
        let rest = &b[i + 1..];
        if n == 0 { break; }
        out.extend_from_slice(&rest[..n.min(rest.len())]);
        b = rest.get(n.saturating_add(2)..).unwrap_or_default();
    }
    out
}

impl Page {
    pub fn parse(d: &[u8]) -> Option<Self> {
        if !d.starts_with(b"HTTP/") { return None; }
        let (head, body) = split_head(d).unwrap_or((d, b""));
        let head = String::from_utf8_lossy(head);
        let mut lines = head.lines();
        let status = lines.next()?.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let headers = lines.take(200).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
        let mut p = Self { status, headers, body: String::new() };
        let body = if p.header("transfer-encoding").eq_ignore_ascii_case("chunked") { unchunk(body) } else { body.to_vec() };
        p.body = String::from_utf8_lossy(&body[..body.len().min(CAP)]).into_owned();
        Some(p)
    }

    /// `None` if this is not HTTP, otherwise whether the reply is complete.
    pub fn complete(d: &[u8]) -> Option<bool> {
        if !d.starts_with(b"HTTP/") { return None; }
        let Some((head, body)) = split_head(d) else { return Some(false) };
        let head = String::from_utf8_lossy(head).to_ascii_lowercase();
        let field = |k: &str| head.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
        Some(match (field("content-length:"), field("transfer-encoding:")) {
            (_, Some("chunked")) => body.ends_with(b"0\r\n\r\n"),
            (Some(n), _) => n.parse().is_ok_and(|n: usize| body.len() >= n),
            _ => false,
        })
    }

    pub fn header(&self, k: &str) -> &str { self.headers.iter().find(|(n, _)| n == k).map_or("", |(_, v)| v) }

    fn title(&self) -> String {
        static RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title").ok());
        RE.as_ref().and_then(|r| r.captures(&self.body)).and_then(|c| c.get(1)).map(|m| short(m.as_str(), 80)).unwrap_or_default()
    }

    /// Servers have many ways to say that this port wants HTTPS.
    pub fn wants_tls(&self, port: u16) -> bool {
        let t = self.body.to_lowercase();
        ["https port", "https server", "ssl-enabled server port", "running in ssl mode", "requires tls"].iter().any(|s| t.contains(s))
            || reqwest::Url::parse(self.header("location")).is_ok_and(|u| u.scheme() == "https" && u.port_or_known_default() == Some(port))
    }
}

/// (product, header to look at or "" for the body, pattern). Group 1 is the version.
const APPS: &[(&str, &str, &str)] = &[
    ("Jenkins", "x-jenkins", r"^([\d.]+)"),
    ("Kibana", "kbn-version", r"^([\d.]+)"),
    ("Kibana", "kbn-name", ""),
    ("InfluxDB", "x-influxdb-version", r"^v?([\d.]+)"),
    ("ClickHouse", "x-clickhouse-server-display-name", ""),
    ("Webmin", "server", r"^MiniServ/([\d.]+)"),
    ("Nexus Repository", "server", r"^Nexus/([\d.]+)"),
    ("Docker", "server", r"^Docker/([\d.]+)"),
    ("MinIO", "server", r"^MinIO"),
    ("Splunk", "server", r"^Splunkd"),
    ("HP iLO", "server", r"^HP-iLO-Server/([\d.]+)"),
    ("Rejetto HFS", "server", r"^HFS ([\w.]+)"),
    ("Icecast", "server", r"^Icecast ([\d.]+)"),
    ("CUPS", "server", r"^CUPS/([\d.]+)"),
    ("Docker", "", r#"^\{"message":"page not found"\}"#),
    ("Kubernetes", "", r#""kind"\s*:\s*"Status",\s*"apiVersion"\s*:\s*"v1""#),
    ("OpenSearch", "", r#"(?s)"distribution"\s*:\s*"opensearch".*?"number"\s*:\s*"([\d.]+)""#),
    ("Elasticsearch", "", r#"(?s)"number"\s*:\s*"([\d.]+)".*You Know, for Search"#),
    ("CouchDB", "", r#"(?s)"couchdb"\s*:\s*"Welcome"(?:.*?"version"\s*:\s*"([\d.]+)")?"#),
    ("Apache Tomcat", "", r"<(?:title|h3)>Apache Tomcat/([\w.-]+)"),
    ("Oracle WebLogic Server", "", r"Error 404--Not Found"),
    ("WildFly", "", r"<title>Welcome to WildFly"),
    ("JBoss", "", r"<title>Welcome to JBoss"),
    ("Grafana", "", r"<title>Grafana</title>"),
    ("Prometheus", "", r"<title>Prometheus Time Series"),
    ("GitLab", "", r#"content=["']GitLab["']"#),
    ("Gitea", "", r"(?s)(?:Powered by Gitea.{0,40}?Version:\s*|Gitea Version: )(\d[\w.+-]*)"),
    ("RabbitMQ management", "", r"<title>RabbitMQ Management</title>"),
    ("Apache ActiveMQ", "", r"<title>Apache ActiveMQ</title>"),
    ("Apache Solr", "", r"<title>Solr Admin</title>"),
    ("Portainer", "", r"<title>Portainer</title>"),
    ("Consul", "", r"<title>Consul by HashiCorp</title>"),
    ("SonarQube", "", r"<title>SonarQube</title>"),
    ("Proxmox VE", "", r"<title>[^<]* - Proxmox Virtual Environment</title>"),
    ("VMware ESXi", "", r"ID_EESX_Welcome"),
    ("phpMyAdmin", "", r"<title>phpMyAdmin"),
    ("Zabbix", "", r"<title>[^<]*: Zabbix</title>"),
    ("Jupyter", "", r"<title>(?:Jupyter Notebook|JupyterLab|Jupyter Server)</title>"),
    ("Node-RED", "", r"<title>Node-RED</title>"),
    ("Home Assistant", "", r"<title>Home Assistant</title>"),
    ("pfSense", "", r"<title>pfSense"),
    ("MikroTik RouterOS", "", r"<h1>RouterOS v([\d.]+)"),
    ("MongoDB", "", r"^\s*It looks like you are trying to access MongoDB over HTTP"),
];

static APP: LazyLock<Vec<(&str, &str, Regex)>> = LazyLock::new(|| APPS.iter().filter_map(|(p, h, r)| Some((*p, *h, Regex::new(r).ok()?))).collect());

fn app(p: &Page) -> Option<(&'static str, String)> {
    APP.iter().find_map(|(product, header, re)| {
        let hay = if header.is_empty() { &p.body } else { p.header(header) };
        if hay.is_empty() { return None; }
        let c = re.captures(hay)?;
        Some((*product, c.get(1).map(|m| short(m.as_str(), 40)).unwrap_or_default()))
    })
}

/// One more page that gives the version away.
fn more(product: &str) -> Option<(&'static str, &'static str)> {
    Some(match product {
        "Docker" => ("/version", r#"(?s)"Version"\s*:\s*"([^"]+)".*"ApiVersion""#),
        "Kubernetes" => ("/version", r#""gitVersion"\s*:\s*"v?([^"]+)""#),
        "Grafana" => ("/api/health", r#"(?s)"database".*"version"\s*:\s*"([^"]+)""#),
        "Prometheus" => ("/api/v1/status/buildinfo", r#""version"\s*:\s*"([\d.]+)""#),
        _ => return None,
    })
}

/// Fill in what the first page says. Returns the host a redirect points to.
pub async fn apply(l: &Look, svc: &mut Service, p: &Page, tls: bool) -> Option<String> {
    svc.name = if tls { "https" } else { "http" }.into();
    let server = clean(p.header("server"));
    let (product, version, rest) = read::product(&server);
    let mut found = app(p);
    // Grafana sends visitors to its login page and says nothing else.
    if found.is_none() && p.header("location") == "/login" && (l.addr.port() == 3000 || p.header("set-cookie").contains("redirect_to")) { found = Some(("Grafana", String::new())); }
    let mut docker = false;
    if let Some((name, v)) = &mut found && (v.is_empty() || *name == "Docker") && let Some((path, re)) = more(name) {
        let page = super::ask(l, tls, &request(l, tls, path), l.wait * 2).await.and_then(|r| Page::parse(&r.data));
        let hit = page.zip(Regex::new(re).ok()).and_then(|(p, re)| Some(short(re.captures(&p.body)?.get(1)?.as_str(), 40)));
        match hit {
            Some(x) => { docker = *name == "Docker"; *v = x; }
            // Others send the same error page, and an open Docker API is too serious to guess.
            None if *name == "Docker" && v.is_empty() => found = None,
            None if *name == "Grafana" && p.title() != "Grafana" => found = None,
            None => {}
        }
    }
    let mut info = Vec::new();
    match found {
        Some((name, v)) => {
            (svc.product, svc.version) = (name.into(), v);
            // The server in front of an application has a version of its own.
            if !product.is_empty() && product != name && (svc.version.is_empty() || !server.contains(svc.version.as_str())) { svc.detail("server", &server); }
        }
        None => {
            (svc.product, svc.version) = (product, version);
            if !rest.is_empty() { info.push(rest); }
        }
    }
    match svc.product.as_str() {
        "MongoDB" => { (svc.name, svc.info) = (secure("mongodb", tls), String::new()); return None; }
        "Docker" if docker => svc.name = "docker".into(),
        // WinRM has no pages at all; a web scan would be a waste of time.
        "Microsoft-HTTPAPI" if matches!(svc.port, 5985 | 5986 | 47001) && p.status == 404 => svc.name = if tls { "winrm-ssl" } else { "winrm" }.into(),
        _ => {}
    }
    info.push(p.status.to_string());
    let (title, location, powered) = (p.title(), p.header("location"), p.header("x-powered-by"));
    if !title.is_empty() { info.push(format!("\"{title}\"")); }
    if !location.is_empty() { info.push(format!("→ {}", short(location, 80))); }
    if !powered.is_empty() { info.push(short(powered, 40)); }
    svc.info = info.join(" ");
    let to = reqwest::Url::parse(location).ok()?;
    host_name(to.host_str()?).filter(|h| l.name.as_deref().is_none_or(|n| !n.eq_ignore_ascii_case(h)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages() {
        let p = Page::parse(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n<title>Hi</title\r\n1\r\n>\r\n0\r\n\r\n").unwrap();
        assert_eq!((p.status, p.header("server"), p.title().as_str(), p.body.as_str()), (200, "nginx", "Hi", "<title>Hi</title>"));
        assert_eq!(Page::parse(b"HTTP/1.0 404\n\nx").unwrap().body, "x");
        assert!(Page::parse(b"SSH-2.0").is_none() && Page::parse(b"HTTP/").is_some());
        assert_eq!(Page::complete(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nab"), Some(true));
        assert_eq!(Page::complete(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab"), Some(false));
        assert_eq!(Page::complete(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"), Some(true));
        assert_eq!((Page::complete(b"HTTP/1.1 200 OK\r\n"), Page::complete(b"x")), (Some(false), None));
        for bad in ["ffffffffffffffff\r\nabc", "5\r\nab", "-1\r\n", "\n", "zz"] { unchunk(bad.as_bytes()); }
    }

    #[test]
    fn https_in_disguise() {
        let p = |b: &str| Page::parse(format!("HTTP/1.1 400 Bad Request\r\n{b}").as_bytes()).unwrap();
        for t in ["\r\nReason: You're speaking plain HTTP to an SSL-enabled server port.<br />", "\r\nClient sent an HTTP request to an HTTPS server.\n",
            "\r\n<center>The plain HTTP request was sent to HTTPS port</center>", "Location: https://pve.lab:8006/\r\n\r\n", "\r\nThis combination of host and port requires TLS."] {
            assert!(p(t).wants_tls(8006), "{t}");
        }
        for t in ["\r\nno", "Location: https://pve.lab/\r\n\r\n", "Location: /login\r\n\r\n"] { assert!(!p(t).wants_tls(8006), "{t}"); }
    }

    #[test]
    fn applications() {
        assert_eq!(APP.len(), APPS.len());
        let id = |head: &str, body: &str| app(&Page::parse(format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n{body}").as_bytes()).unwrap()).map(|(p, v)| format!("{p} {v}")).unwrap_or_default();
        for (head, body, want) in [
            ("X-Jenkins: 2.426.1", "", "Jenkins 2.426.1"), ("Server: MiniServ/1.890", "", "Webmin 1.890"), ("Server: Nexus/3.21.1-01 (OSS)", "", "Nexus Repository 3.21.1"),
            ("Server: Docker/20.10.7 (linux)", "{\"message\":\"page not found\"}\n", "Docker 20.10.7"), ("Server: HFS 2.3", "", "Rejetto HFS 2.3"), ("kbn-version: 6.2.4", "", "Kibana 6.2.4"),
            ("A: b", r#"{"name":"n","cluster_name":"c","version":{"number":"7.10.2","build_flavor":"default"},"tagline":"You Know, for Search"}"#, "Elasticsearch 7.10.2"),
            ("A: b", r#"{"name":"n","version":{"distribution":"opensearch","number":"2.11.0"},"tagline":"The OpenSearch Project: https://opensearch.org/"}"#, "OpenSearch 2.11.0"),
            ("A: b", r#"{"couchdb":"Welcome","version":"3.1.1","git_sha":"ce596c65d"}"#, "CouchDB 3.1.1"),
            ("A: b", "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Failure\",\"code\":403}", "Kubernetes "),
            ("A: b", "<html><head><title>Apache Tomcat/9.0.30</title>", "Apache Tomcat 9.0.30"),
            ("A: b", "<h3>Apache Tomcat/8.5.5</h3></body></html>", "Apache Tomcat 8.5.5"),
            ("A: b", "Powered by Gitea\n  Version:\n\t1.21.1\n", "Gitea 1.21.1"), ("A: b", "It looks like you are trying to access MongoDB over HTTP on the native driver port.", "MongoDB "),
            ("Server: nginx/1.18.0", "<title>Welcome to nginx!</title>", ""),
            // A page about an error is not the error.
            ("A: b", "<title>Q&A</title>Error: It looks like you are trying to access MongoDB over HTTP on the native driver port.", ""),
        ] { assert_eq!(id(head, body), want); }
    }
}

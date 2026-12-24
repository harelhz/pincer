//! Target and port parsing, HTTP client and small network helpers.
use crate::report::Cert;
use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Client, RequestBuilder, header::HeaderMap};
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

pub const UA: &str = concat!("pincer/", env!("CARGO_PKG_VERSION"));
const MAX_HOSTS: u64 = 65_536;

#[derive(Clone, Debug)]
pub struct Target {
    pub ip: IpAddr,
    pub name: Option<String>,
}

/// Accepts IPs, hostnames, CIDR blocks, last-octet ranges and `@file` lists.
pub async fn parse_targets(specs: &[String]) -> Result<Vec<Target>> {
    let mut list = Vec::new();
    for s in specs {
        if let Some(f) = s.strip_prefix('@') {
            let text = std::fs::read_to_string(f).with_context(|| format!("cannot read {f}"))?;
            list.extend(
                text.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(String::from),
            );
        } else {
            list.push(s.clone());
        }
    }
    let mut out = Vec::new();
    for s in &list {
        if let Some(ips) = expand(s)? {
            out.extend(ips.into_iter().map(|ip| Target { ip, name: None }));
        } else {
            let mut addrs: Vec<IpAddr> = tokio::net::lookup_host((s.as_str(), 0))
                .await
                .with_context(|| format!("cannot resolve {s}"))?
                .map(|a| a.ip())
                .collect();
            addrs.sort_by_key(|a| a.is_ipv6());
            let ip = *addrs.first().ok_or_else(|| anyhow!("no address for {s}"))?;
            out.push(Target {
                ip,
                name: Some(s.clone()),
            });
        }
        if out.len() as u64 > MAX_HOSTS {
            bail!("too many hosts (limit {MAX_HOSTS})");
        }
    }
    let mut seen = HashSet::new();
    out.retain(|t| seen.insert(t.ip));
    if out.is_empty() {
        bail!("no targets");
    }
    Ok(out)
}

fn expand(s: &str) -> Result<Option<Vec<IpAddr>>> {
    if let Ok(ip) = s.parse() {
        return Ok(Some(vec![ip]));
    }
    if let Some((base, bits)) = s.split_once('/') {
        let Ok(base) = base.parse::<Ipv4Addr>() else {
            bail!("{s}: only IPv4 CIDR blocks are supported")
        };
        let bits: u32 = bits
            .parse()
            .ok()
            .filter(|b| *b <= 32)
            .ok_or_else(|| anyhow!("{s}: bad prefix"))?;
        let n = 1u64 << (32 - bits);
        if n > MAX_HOSTS {
            bail!("{s}: too large, use /16 or smaller");
        }
        let net = u64::from(u32::from(base)) & !(n - 1);
        // Leave out the network and broadcast addresses where they exist.
        let (a, b) = if n > 2 { (1, n - 1) } else { (0, n) };
        return Ok(Some(
            (a..b)
                .map(|i| Ipv4Addr::from((net + i) as u32).into())
                .collect(),
        ));
    }
    if let Some((base, end)) = s.split_once('-')
        && let (Ok(base), Ok(end)) = (base.parse::<Ipv4Addr>(), end.parse::<u8>())
    {
        let o = base.octets();
        if end < o[3] {
            bail!("{s}: range is backwards");
        }
        return Ok(Some(
            (o[3]..=end)
                .map(|x| Ipv4Addr::new(o[0], o[1], o[2], x).into())
                .collect(),
        ));
    }
    Ok(None)
}

pub const QUICK: &[u16] = &[
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445, 464, 465, 500,
    512, 513, 514, 515, 548, 554, 587, 593, 623, 631, 636, 873, 902, 993, 995, 1080, 1099, 1194,
    1433, 1521, 1723, 1883, 2049, 2121, 2181, 2222, 2375, 2376, 2379, 3000, 3128, 3268, 3269, 3306,
    3389, 3632, 4369, 4444, 4848, 5000, 5060, 5432, 5555, 5601, 5672, 5900, 5901, 5984, 5985, 5986,
    6000, 6379, 6443, 6667, 7001, 8000, 8008, 8009, 8080, 8081, 8086, 8088, 8089, 8161, 8443, 8500,
    8834, 8888, 9000, 9001, 9042, 9090, 9092, 9100, 9200, 9300, 9389, 9418, 9999, 10000, 10250,
    11211, 15672, 27017, 47001, 49152, 49153, 49154, 49155, 50000, 50070, 61616,
];
const HIGH: &[u16] = &[
    1025, 1026, 1027, 1028, 1110, 1200, 1234, 1311, 1337, 1434, 1494, 1500, 1604, 1720, 1755, 1812,
    1900, 1935, 2000, 2001, 2048, 2082, 2083, 2086, 2087, 2095, 2096, 2100, 2200, 2301, 2380, 2381,
    2404, 2483, 2525, 2601, 2628, 2947, 3001, 3050, 3260, 3299, 3300, 3310, 3333, 3478, 3541, 3690,
    3780, 3790, 4000, 4040, 4070, 4100, 4125, 4200, 4242, 4443, 4500, 4505, 4506, 4567, 4711, 4730,
    4786, 4840, 4899, 5001, 5009, 5038, 5050, 5051, 5061, 5080, 5101, 5190, 5222, 5269, 5280, 5353,
    5357, 5433, 5500, 5550, 5560, 5631, 5666, 5671, 5800, 5801, 5858, 5938, 5988, 5989, 6001, 6066,
    6082, 6129, 6262, 6380, 6405, 6480, 6481, 6500, 6543, 6646, 6666, 6697, 6789, 6881, 7000, 7002,
    7070, 7071, 7077, 7080, 7100, 7180, 7199, 7443, 7474, 7547, 7548, 7657, 7687, 7777, 7779, 8001,
    8002, 8003, 8005, 8006, 8010, 8020, 8042, 8069, 8082, 8083, 8084, 8085, 8087, 8090, 8091, 8098,
    8099, 8100, 8112, 8118, 8123, 8126, 8139, 8140, 8172, 8180, 8181, 8200, 8222, 8243, 8280, 8291,
    8300, 8333, 8334, 8400, 8448, 8480, 8501, 8545, 8649, 8686, 8787, 8800, 8812, 8880, 8883, 8889,
    8983, 9002, 9003, 9009, 9010, 9043, 9060, 9080, 9091, 9093, 9094, 9110, 9111, 9151, 9160, 9191,
    9443, 9500, 9502, 9595, 9600, 9617, 9695, 9876, 9943, 9944, 9981, 9998, 10001, 10050, 10051,
    10255, 10443, 11000, 11111, 11210, 12000, 12345, 13579, 14147, 16010, 16379, 16992, 16993,
    17500, 18080, 18091, 19150, 20000, 20547, 22222, 23023, 25565, 25672, 27018, 27019, 28017,
    31337, 32400, 32764, 32768, 33060, 34567, 37777, 40000, 41795, 44818, 45100, 47808, 49156,
    49157, 49158, 49664, 49665, 49666, 49667, 49668, 49669, 49670, 50030, 50060, 50075, 50090,
    51106, 51413, 52869, 54321, 55553, 55555, 60000, 60010, 60030, 62078, 64738, 65000,
];

pub fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    let mut set = BTreeSet::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part {
            "quick" => set.extend(QUICK),
            "common" => {
                set.extend(1..=1024);
                set.extend(QUICK);
                set.extend(HIGH);
            }
            "all" | "-" => set.extend(1..=65535),
            _ => {
                let num = |s: &str, d: u16| -> Result<u16> {
                    if s.is_empty() {
                        return Ok(d);
                    }
                    s.parse()
                        .ok()
                        .filter(|p| *p > 0)
                        .ok_or_else(|| anyhow!("bad port {s:?}"))
                };
                let (a, b) = match part.split_once('-') {
                    Some((a, b)) => (num(a, 1)?, num(b, 65535)?),
                    None => {
                        let p = num(part, 0)?;
                        (p, p)
                    }
                };
                if a > b {
                    bail!("bad port range {part}");
                }
                set.extend(a..=b);
            }
        }
    }
    if set.is_empty() {
        bail!("no ports in {spec:?}");
    }
    Ok(set.into_iter().collect())
}

pub struct ClientOpts<'a> {
    pub timeout: Duration,
    pub follow: bool,
    pub pool: usize,
    pub proxy: Option<&'a str>,
}

impl Default for ClientOpts<'_> {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            follow: false,
            pool: 32,
            proxy: None,
        }
    }
}

pub fn client(o: ClientOpts) -> Result<Client> {
    let mut b = Client::builder()
        .user_agent(UA)
        // Test targets routinely have self-signed certificates.
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .http1_only()
        .tcp_nodelay(true)
        .timeout(o.timeout)
        .connect_timeout(o.timeout)
        .pool_max_idle_per_host(o.pool)
        .redirect(if o.follow {
            reqwest::redirect::Policy::limited(5)
        } else {
            reqwest::redirect::Policy::none()
        });
    b = match o.proxy {
        Some(p) => b.proxy(reqwest::Proxy::all(p)?),
        None => b.no_proxy(),
    };
    Ok(b.build()?)
}

pub fn parse_headers(list: &[String]) -> Result<Vec<(String, String)>> {
    list.iter()
        .map(|h| {
            h.split_once(':')
                .map(|(k, v)| (k.trim().into(), v.trim().into()))
                .ok_or_else(|| anyhow!("header must look like 'Name: value', got {h:?}"))
        })
        .collect()
}

pub struct Page {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub size: u64,
    pub cert: Option<Cert>,
}

impl Page {
    pub fn header(&self, k: &str) -> String {
        self.headers
            .get(k)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .unwrap_or_default()
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn title(&self) -> String {
        use std::sync::LazyLock;
        static RE: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title").unwrap());
        RE.captures(&self.text())
            .map(|c| crate::ui::short(&c[1], 80))
            .unwrap_or_default()
    }
}

/// Send a request, keeping at most `cap` bytes of the body.
pub async fn fetch(req: RequestBuilder, cap: usize) -> reqwest::Result<Page> {
    let mut r = req.send().await?;
    let declared = r.content_length();
    let cert = r
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|t| t.peer_certificate())
        .and_then(parse_cert);
    let (status, headers) = (r.status().as_u16(), r.headers().clone());
    let mut body = Vec::new();
    let mut cut = false;
    while let Some(c) = r.chunk().await? {
        let room = cap - body.len();
        if c.len() > room {
            body.extend_from_slice(&c[..room]);
            cut = true;
            break;
        }
        body.extend_from_slice(&c);
    }
    let size = if cut {
        declared.unwrap_or(body.len() as u64)
    } else {
        body.len() as u64
    };
    Ok(Page {
        status,
        headers,
        body,
        size,
        cert,
    })
}

fn parse_cert(der: &[u8]) -> Option<Cert> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(der).ok()?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n {
                names.push(crate::ui::clean(d));
            }
        }
    }
    let subject = crate::ui::clean(&c.subject().to_string());
    let issuer = crate::ui::clean(&c.issuer().to_string());
    Some(Cert {
        self_signed: subject == issuer,
        subject,
        issuer,
        names,
        not_after: c.validity().not_after.to_string(),
        expired: c.validity().not_after < ASN1Time::now(),
    })
}

/// Raise the open-file limit and return how many sockets can safely be in flight.
pub fn socket_budget(want: usize) -> usize {
    #[cfg(unix)]
    unsafe {
        let mut l = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
            l.rlim_cur = l.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut l);
            return want.min((l.rlim_cur as usize).saturating_sub(64)).max(1);
        }
    }
    want.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ports() {
        assert_eq!(
            parse_ports("80,22,80,100-102").unwrap(),
            [22, 80, 100, 101, 102]
        );
        assert_eq!(parse_ports("all").unwrap().len(), 65535);
        assert_eq!(parse_ports("65530-").unwrap().len(), 6);
        for bad in ["0", "70000", "9-3", "x", ""] {
            assert!(parse_ports(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn hosts() {
        let n = |s: &str| expand(s).unwrap().unwrap().len();
        assert_eq!(
            (
                n("10.0.0.0/24"),
                n("10.0.0.0/31"),
                n("10.0.0.1/32"),
                n("10.0.0.5-9")
            ),
            (254, 2, 1, 5)
        );
        assert_eq!(
            expand("10.0.0.77/30").unwrap().unwrap()[0].to_string(),
            "10.0.0.77"
        );
        assert!(expand("10.0.0.0/8").is_err() && expand("example-1.com").unwrap().is_none());
    }
}

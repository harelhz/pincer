//! Service and version detection for open ports.
use crate::net::{self, Gate, Hello};
use crate::report::Service;
use crate::stop;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

mod page;
mod probes;
mod read;
mod sigs;
pub mod udp;
mod vulns;

use page::Page;
use probes::PROBES;
pub use vulns::findings;

/// Conventional service name for a port, used until detection says otherwise.
pub fn guess(port: u16) -> &'static str {
    match port {
        21 | 2121 => "ftp", 22 | 2222 => "ssh", 23 => "telnet", 25 | 587 | 2525 => "smtp", 53 => "domain", 67 => "dhcps",
        69 => "tftp", 70 => "gopher", 79 => "finger", 80 | 81 | 8000 | 8008 | 8080 | 8081 | 8888 => "http", 88 => "kerberos", 110 => "pop3",
        111 => "rpcbind", 113 => "ident", 119 => "nntp", 123 => "ntp", 135 => "msrpc", 137 => "netbios-ns", 139 => "netbios-ssn", 143 => "imap",
        161 => "snmp", 389 => "ldap", 443 | 8443 | 9443 | 4443 | 10443 => "https", 445 => "microsoft-ds", 464 => "kpasswd",
        465 => "smtps", 500 => "isakmp", 512 => "exec", 513 => "login", 514 => "shell", 515 => "printer", 548 => "afp", 554 => "rtsp",
        593 => "http-rpc-epmap", 623 => "ipmi", 631 => "ipp", 636 => "ldaps", 873 => "rsync", 902 => "vmware-auth", 990 => "ftps",
        993 => "imaps", 995 => "pop3s", 1080 => "socks", 1099 => "java-rmi", 1433 => "ms-sql", 1521 => "oracle",
        1723 => "pptp", 1883 => "mqtt", 1900 => "ssdp", 2049 => "nfs", 2181 => "zookeeper", 2375 => "docker",
        2376 => "docker-tls", 2379 => "etcd", 3128 => "squid", 3268 => "globalcat-ldap", 3269 => "globalcat-ldaps", 3306 => "mysql",
        3389 => "ms-wbt-server", 3632 => "distccd", 3690 => "svnserve", 4222 => "nats", 4369 => "epmd", 5060 => "sip", 5353 => "mdns", 5432 => "postgresql",
        5555 => "adb", 5671 => "amqps", 5672 => "amqp", 5900 | 5901 => "vnc", 5985 => "winrm", 5986 => "winrm-ssl", 6000 => "x11",
        6379 => "redis", 6443 => "kubernetes", 6667 => "irc", 6697 => "ircs", 8009 => "ajp13", 8883 => "mqtts", 9042 => "cassandra", 9092 => "kafka",
        9100..=9107 => "jetdirect", 9200 => "elasticsearch", 9389 => "adws", 9418 => "git", 10250 => "kubelet", 11211 => "memcached", 25565 => "minecraft",
        27017 => "mongodb", 47001 => "winrm", 61616 => "activemq", _ => "unknown",
    }
}

fn likely_tls(p: u16) -> bool {
    matches!(p, 443 | 465 | 563 | 636 | 853 | 990 | 992 | 993 | 995 | 2376 | 3269 | 4443 | 5061 | 5671 | 5986 | 6443 | 6697 | 7443 | 8006 | 8443 | 8834 | 8883 | 9443 | 10250 | 10443)
}
/// TLS services that speak first, once the handshake is done.
fn greets_in_tls(p: u16) -> bool { matches!(p, 465 | 563 | 990 | 992 | 993 | 995 | 6697) }
fn likely_http(p: u16) -> bool {
    matches!(p, 80 | 81 | 2375 | 3000 | 5000 | 5601 | 5984 | 5985 | 8000 | 8001 | 8008 | 8080 | 8081 | 8086 | 8088 | 8089 | 8090 | 8181 | 8888 | 8983 | 9000 | 9090 | 9200 | 15672 | 47001)
}
/// JetDirect ports print whatever they receive.
fn prints(p: u16) -> bool { matches!(p, 9100..=9107) }

/// Name of a service inside TLS.
fn secure(name: &str, tls: bool) -> String {
    let s = tls && matches!(name, "http" | "imap" | "pop3" | "smtp" | "ldap" | "ftp" | "irc" | "nntp" | "telnet" | "mqtt" | "amqp" | "sip");
    format!("{name}{}", if s { "s" } else { "" })
}

/// Service name for people, which shows TLS where the name alone does not.
pub fn label(s: &Service) -> String {
    let told = matches!(s.name.as_str(), "https" | "imaps" | "pop3s" | "smtps" | "ldaps" | "ftps" | "ircs" | "nntps" | "telnets" | "mqtts" | "amqps" | "sips" | "globalcat-ldaps")
        || s.name.contains("ssl") || s.name.contains("tls");
    format!("{}{}", if s.tls && !told { "ssl/" } else { "" }, s.name)
}

/// Address of a host for URLs and Host headers.
pub fn host_of(a: SocketAddr) -> String { if a.is_ipv6() { format!("[{}]", a.ip()) } else { a.ip().to_string() } }

/// One port to identify.
#[derive(Clone)]
pub struct Look {
    pub addr: SocketAddr,
    pub name: Option<Arc<str>>,
    /// Usual time to wait for an answer.
    pub wait: Duration,
    /// Give slow services the time they need. Off when hundreds of ports are open, which is
    /// a tarpit or a SYN proxy more often than a server.
    pub patient: bool,
    pub gate: Arc<Gate>,
    pub queue: Arc<Queue>,
}

/// Time spent waiting for a turn. With --max-rate that can be most of the time, and it is not the service that is slow.
#[derive(Default)]
pub struct Queue { waiting: AtomicUsize, millis: AtomicU64 }

impl Look {
    async fn turn(&self) {
        // Counted on the way out, because a question that is no longer needed is dropped while it waits.
        struct Place<'a>(&'a Queue, Instant);
        impl Drop for Place<'_> {
            fn drop(&mut self) {
                self.0.millis.fetch_add(self.1.elapsed().as_millis() as u64, Relaxed);
                self.0.waiting.fetch_sub(1, Relaxed);
            }
        }
        self.queue.waiting.fetch_add(1, Relaxed);
        let _place = Place(&self.queue, Instant::now());
        self.gate.pass().await;
    }

    /// Resolves once `limit` has passed, not counting the time in the queue.
    async fn expired(&self, limit: Duration) {
        let start = Instant::now();
        loop {
            let left = (limit + Duration::from_millis(self.queue.millis.load(Relaxed))).saturating_sub(start.elapsed());
            if !left.is_zero() { sleep(left).await }
            else if self.queue.waiting.load(Relaxed) > 0 { sleep(Duration::from_millis(50)).await }
            else { return }
        }
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Conn = Box<dyn Io>;

struct Reply { data: Vec<u8>, closed: bool }

async fn open(l: &Look, tls: bool) -> Option<Conn> {
    l.turn().await;
    connect(l, tls).await
}

async fn connect(l: &Look, tls: bool) -> Option<Conn> {
    if tls {
        let s = net::tls_connect(l.addr, l.name.as_deref(), l.wait * 2).await.ok()?;
        return Some(Box::new(s));
    }
    Some(Box::new(timeout(l.wait * 2, net::dial(l.addr)).await.ok()?.ok()?))
}

/// Collect a reply that may come in several pieces.
async fn listen(s: &mut Conn, wait: Duration) -> Reply {
    // The rest follows soon, but nobody may keep us here by sending a byte now and then.
    let (mut until, end) = (Instant::now() + wait, Instant::now() + wait + Duration::from_secs(1));
    let mut data = Vec::with_capacity(2048);
    while data.len() < page::CAP {
        match timeout_at(until.min(end), s.read_buf(&mut data)).await {
            Ok(Ok(n)) if n > 0 => {
                let more = match Page::complete(&data) { Some(true) => break, Some(false) => 1000, None => 200 };
                until = Instant::now() + Duration::from_millis(more);
            }
            Ok(_) => return Reply { data, closed: true },
            Err(_) => break,
        }
    }
    Reply { data, closed: false }
}

async fn say(s: &mut Conn, data: &[u8], wait: Duration) -> Option<()> {
    timeout(wait, async { s.write_all(data).await?; s.flush().await }).await.ok()?.ok()
}

/// Ask one question on a connection of its own.
async fn ask(l: &Look, tls: bool, data: &[u8], wait: Duration) -> Option<Reply> {
    l.turn().await;
    ask_now(l, tls, data, wait).await
}

async fn ask_now(l: &Look, tls: bool, data: &[u8], wait: Duration) -> Option<Reply> {
    let mut s = connect(l, tls).await?;
    say(&mut s, data, l.wait).await?;
    Some(listen(&mut s, wait).await)
}

/// Did the question come back? An echo service would otherwise pass for whatever it was asked about.
fn echoed(question: &[u8], reply: &[u8]) -> bool { reply.starts_with(question) || (reply.len() >= 8 && question.starts_with(reply)) }

/// Try everything that is left, a few questions at a time. Returns the first reply that means something.
async fn others(l: Look, tls: bool) -> Option<Vec<u8>> {
    let port = l.addr.port();
    let mut left: Vec<_> = PROBES.iter().filter(|p| p.rank.is_some() && (p.tls || !tls) && !p.ports.contains(&port)).collect();
    left.sort_by_key(|p| p.rank);
    if !l.patient { left.retain(|p| p.rank == Some(1)); }
    for batch in left.chunks(6) {
        let mut set = JoinSet::new();
        for p in batch {
            let (l, p): (_, &'static probes::Probe) = (l.clone(), p);
            set.spawn(async move { ask(&l, tls, &p.data, l.wait).await.map(|r| r.data) });
        }
        while let Some(r) = set.join_next().await {
            if let Ok(Some(d)) = r && sigs::known(&d) { return Some(d); }
        }
    }
    None
}

/// What was learned about a port.
pub struct Found {
    pub svc: Service,
    /// Another host name that the service redirects to.
    pub name: Option<String>,
    /// Nothing ever came back.
    pub silent: bool,
    /// The service told what it is. Otherwise its name is a guess from the port number, and no ground for findings.
    pub sure: bool,
}

/// An open port that was not looked at.
pub fn unknown(port: u16, proto: &str) -> Service {
    Service { port, proto: proto.into(), state: "open".into(), name: guess(port).into(), ..Default::default() }
}

/// Find out what listens on a port. Keeps what is known when time runs out or the user stops the run.
pub async fn identify(l: &Look) -> Found {
    let mut f = Found { svc: unknown(l.addr.port(), "tcp"), name: None, silent: true, sure: false };
    tokio::select! {
        _ = detect(l, &mut f) => {}
        _ = l.expired(l.wait * if l.patient { 14 } else { 6 }) => {}
        _ = stop::wait() => {}
    }
    if !f.sure && !matches!(f.svc.name.as_str(), "unknown" | "ssl") {
        f.svc.info = if f.svc.info.is_empty() { "guess from the port number".into() } else { format!("{} (name guessed from the port number)", f.svc.info) };
    }
    f
}

async fn detect(l: &Look, f: &mut Found) {
    let port = l.addr.port();
    if prints(port) {
        if let Some(mut s) = open(l, false).await { let r = listen(&mut s, l.wait).await; settle(l, f, &r.data, false).await; }
        if f.silent { f.svc.info = "not probed, because printers print what they receive".into(); }
        return;
    }
    let mut tls_tried = likely_tls(port);
    if tls_tried && tls(l, f, false).await { return; }
    for p in PROBES.iter().filter(|p| p.ports.contains(&port) && !likely_tls(port)) {
        let Some(r) = ask(l, false, &p.data, l.wait).await else { continue };
        // A Java debugger answers with the very same words, so ask something that only an echo repeats.
        const WORD: &[u8] = b"pincer echo test\r\n";
        if echoed(&p.data, &r.data) && ask(l, false, WORD, l.wait).await.is_some_and(|r| echoed(WORD, &r.data)) { return echo(f); }
        if settle(l, f, &r.data, false).await { return; }
    }

    // Services that talk first.
    let mut shut = false;
    if !likely_http(port) {
        let mut s = open(l, false).await;
        if s.is_none() { s = open(l, false).await; }
        let Some(mut s) = s else { return };
        let r = listen(&mut s, l.wait).await;
        if !r.data.is_empty() { settle(l, f, &r.data, true).await; return; }
        shut = r.closed;
    }

    // A first page can take seconds, and so can a greeting held back by a reverse DNS lookup, so one
    // connection stays open for those while the others are asked.
    let get = page::request(l, false, "/");
    l.turn().await;
    let slow = ask_now(l, false, &get, l.wait * if l.patient { 6 } else { 2 });
    tokio::pin!(slow);
    let (mut late, mut all_tried) = (None, false);
    let reply = match timeout(l.wait * 2, &mut slow).await {
        Ok(r) => r,
        Err(_) => {
            if !tls_tried && tls(l, f, false).await { return; }
            (tls_tried, all_tried) = (true, true);
            let rest = others(l.clone(), false);
            tokio::pin!(rest);
            tokio::select! {
                r = &mut slow => { if r.as_ref().is_none_or(|r| r.data.is_empty()) { late = rest.await; } r }
                d = &mut rest => match d { Some(d) => { late = Some(d); None } None => slow.await },
            }
        }
    };
    if let Some(d) = late { settle(l, f, &d, false).await; return; }
    let Some(r) = reply else { return };
    if let Some(p) = Page::parse(&r.data) {
        f.silent = false;
        // An ordinary page can mention HTTPS servers too, so only a handshake proves that this is one.
        if p.wants_tls(port) && !tls_tried && tls(l, f, true).await && !f.svc.product.is_empty() { return; }
        let inside = f.svc.tls.then(|| (f.svc.cert.clone(), std::mem::take(&mut f.svc.info)));
        f.sure = true;
        let to = page::apply(l, &mut f.svc, &p, false).await;
        if f.name.is_none() { f.name = to; }
        // The real pages may be out of reach behind TLS, but the error page still tells the product.
        if let Some((cert, info)) = inside { (f.svc.name, f.svc.cert, f.svc.info) = ("https".into(), cert, info); }
        return;
    }
    if echoed(&get, &r.data) { return echo(f); }
    // A TLS alert, or a connection that ends without a word, in reply to plain text.
    if (r.data.is_empty() || r.data.starts_with(&[0x15, 3])) && !tls_tried && tls(l, f, false).await { return; }
    if settle(l, f, &r.data, false).await { return; }
    if r.data.is_empty() && r.closed && shut {
        f.svc.info = "accepts connections and closes them at once".into();
        return;
    }
    let rest = if all_tried { None } else { others(l.clone(), false).await };
    if let Some(d) = rest { settle(l, f, &d, false).await; } else { settle(l, f, &r.data, true).await; }
    if f.silent && r.closed { f.svc.info = "closes the connection without an answer".into(); }
}

fn echo(f: &mut Found) {
    (f.svc.name, f.svc.info) = ("echo".into(), "sends back what it receives".into());
    (f.silent, f.sure) = (false, true);
}

/// Take a reply as the answer. With `last` even one that means nothing, which is then shown as it is.
async fn settle(l: &Look, f: &mut Found, data: &[u8], last: bool) -> bool {
    if data.is_empty() { return false; }
    f.silent = false;
    let tls = f.svc.tls;
    if sigs::apply(&mut f.svc, data) {
        f.sure = true;
        enrich(l, &mut f.svc).await;
        f.svc.name = secure(&f.svc.name, tls);
        return true;
    }
    if last {
        // It said something, but not what the port number promises.
        if f.svc.is_http() { f.svc.name = if tls { "ssl" } else { "unknown" }.into(); }
        f.svc.info = crate::ui::short(&read::text(data), 80);
    }
    false
}

/// Try TLS and look inside. True once the port is known to speak it.
async fn tls(l: &Look, f: &mut Found, http: bool) -> bool {
    let port = l.addr.port();
    l.turn().await;
    let (mut s, cert): (Conn, _) = match net::hello(l.addr, l.name.as_deref(), l.wait * if l.patient { 2 } else { 1 }).await {
        Hello::Tls(s, c) => (s, c),
        Hello::Refused(c) => {
            (f.silent, f.svc.tls, f.svc.cert) = (false, true, c);
            if http { f.svc.name = "https".into(); }
            if f.svc.name == "unknown" { f.svc.name = "ssl".into(); }
            f.svc.info = "TLS handshake refused, it may want a client certificate or an old version".into();
            return true;
        }
        Hello::No(_) => return false,
    };
    (f.silent, f.svc.tls, f.svc.cert) = (false, true, cert);
    if f.svc.name == "unknown" { f.svc.name = "ssl".into(); }

    let first = PROBES.iter().find(|p| p.tls && p.ports.contains(&port));
    let mut r = Reply { data: Vec::new(), closed: false };
    if greets_in_tls(port) { r = listen(&mut s, l.wait).await; }
    else if let Some(p) = first && say(&mut s, &p.data, l.wait).await.is_some() { r = listen(&mut s, l.wait).await; }
    if settle(l, f, &r.data, false).await { return true; }
    if first.is_some() || r.closed || !r.data.is_empty() {
        match open(l, true).await { Some(n) => s = n, None => return true }
    }
    // A server that speaks first has done so by the time this arrives, so it is found as well.
    let get = page::request(l, true, "/");
    if say(&mut s, &get, l.wait).await.is_none() { return true; }
    let r = listen(&mut s, l.wait * if l.patient { 5 } else { 2 }).await;
    if let Some(p) = Page::parse(&r.data) { f.sure = true; f.name = page::apply(l, &mut f.svc, &p, true).await; return true; }
    if echoed(&get, &r.data) { echo(f); return true; }
    if settle(l, f, &r.data, false).await { return true; }
    // PostgreSQL drops clients that open with TLS but do not name its protocol. It answers the older way to start.
    if let Some(d) = ask(l, false, probes::POSTGRES, l.wait).await && d.data == b"S" && settle(l, f, &d.data, false).await { return true; }
    if l.patient && let Some(d) = others(l.clone(), true).await { settle(l, f, &d, false).await; } else { settle(l, f, &r.data, true).await; }
    if !f.sure && r.closed && r.data.is_empty() { f.svc.info = "ends the connection after the handshake, it may want a client certificate".into(); }
    true
}

/// Follow-up question for services that only reveal their version when asked.
async fn enrich(l: &Look, svc: &mut Service) {
    let tls = svc.tls;
    match svc.name.as_str() {
        "redis" => {
            let Some(r) = ask(l, tls, b"INFO server\r\n", l.wait).await else { return };
            let t = read::text(&r.data);
            if let Some(v) = t.lines().find_map(|l| l.strip_prefix("redis_version:")) {
                (svc.version, svc.info) = (crate::ui::short(v, 20), "no authentication".into());
                if let Some(os) = t.lines().find_map(|l| l.strip_prefix("os:")) { svc.detail("os", os); }
            } else if ["NOAUTH", "NOPERM", "operation not permitted"].iter().any(|s| t.contains(s)) {
                svc.info = "authentication required".into();
            } else if t.contains("DENIED") {
                svc.info = "protected mode, only local clients".into();
            }
        }
        // Offering SMB2 as well always gets SMB2, so whether SMB1 is still on needs its own question.
        "microsoft-ds" if svc.product == "SMB 2+" => {
            let r = ask(l, false, &probes::SMB1, l.wait).await.map(|r| r.data).unwrap_or_default();
            // Bytes 37 and 38 hold the chosen dialect; ffff means that none was acceptable.
            if r.get(4..8) == Some(b"\xffSMB") && r.get(37..39).is_some_and(|d| d != [0xff, 0xff]) { svc.product = "SMB (v1 enabled)".into(); }
        }
        "memcached" if svc.version.is_empty() => if let Some(r) = ask(l, false, b"version\r\n", l.wait).await { sigs::apply(svc, &r.data); },
        // The version comes after joining, in numeric 004.
        "irc" => {
            let nick = format!("p{:06x}", fastrand::u32(..0x100_0000));
            let Some(mut s) = open(l, tls).await else { return };
            if say(&mut s, format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n").as_bytes(), l.wait).await.is_none() { return; }
            let mut t = String::new();
            for _ in 0..4 {
                let r = listen(&mut s, l.wait).await;
                t += &read::text(&r.data);
                // Some servers want proof that the client is alive first.
                if let Some(p) = t.lines().rev().find_map(|l| l.strip_prefix("PING ")) { let _ = say(&mut s, format!("PONG {p}\r\n").as_bytes(), l.wait).await; }
                if r.closed || t.contains(" 004 ") || t.len() > page::CAP { break; }
            }
            let _ = say(&mut s, b"QUIT\r\n", l.wait).await;
            if let Some(v) = t.lines().find_map(|l| l.split_once(" 004 ")).and_then(|(_, r)| r.split_whitespace().nth(2)) {
                let (name, v) = match v.strip_prefix("Unreal") { Some(n) => ("UnrealIRCd", n), None => v.rsplit_once('-').filter(|(n, _)| !n.is_empty()).unwrap_or(("", v)) };
                (svc.product, svc.version) = (crate::ui::short(name, 40), crate::ui::short(v, 40));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn waiting_for_a_turn_costs_no_time() {
        let (gate, ms) = (Gate::new(Some(1), 1), Duration::from_millis);
        let l = Look { addr: "127.0.0.1:1".parse().unwrap(), name: None, wait: ms(100), patient: true, gate, queue: Arc::default() };
        // The first turn is free and the second comes a second later.
        let turns = async { l.turn().await; l.turn().await; };
        tokio::select! { biased; _ = turns => {} _ = l.expired(ms(200)) => panic!("the queue was counted") }
        // A question that is dropped while it waits is out of the queue as well.
        assert!(timeout(ms(50), l.turn()).await.is_err());
        assert_eq!(l.queue.waiting.load(Relaxed), 0);
        assert!(timeout(ms(3000), l.expired(ms(100))).await.is_ok());
    }

    #[test]
    fn echoes() {
        assert!(echoed(b"GET / HTTP/1.1\r\n", b"GET / HTTP/1.1\r\n> ") && echoed(b"GET / HTTP/1.1\r\n", b"GET / HT"));
        // One letter in common means nothing.
        assert!(!echoed(b"GET / HTTP/1.1\r\n", b"G") && !echoed(b"PING\r\n", b"") && !echoed(b"PING\r\n", b"+PONG\r\n"));
    }
}

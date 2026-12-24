//! DNS enumeration against name servers in this process.
mod lab;
use lab::*;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

const A: u16 = 1;
const NS: u16 = 2;
const CNAME: u16 = 5;
const SOA: u16 = 6;
const PTR: u16 = 12;
const MX: u16 = 15;
const TXT: u16 = 16;
const SRV: u16 = 33;
const AXFR: u16 = 252;
const CAA: u16 = 257;

fn wire(n: &str) -> Vec<u8> { n.split('.').filter(|l| !l.is_empty()).flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).chain([0]).collect() }
fn rr(n: &str, t: u16, d: &[u8]) -> Vec<u8> { [&wire(n)[..], &t.to_be_bytes(), b"\0\x01\0\0\0\x3c", &(d.len() as u16).to_be_bytes(), d].concat() }
fn a(n: &str, last: u8) -> Vec<u8> { rr(n, A, &[10, 0, 0, last]) }
fn soa(n: &str) -> Vec<u8> { rr(n, SOA, &[&wire("ns1.corp.test")[..], &wire("root.corp.test"), &[0; 20]].concat()) }
fn text(n: &str, s: &str) -> Vec<u8> { rr(n, TXT, &[&[s.len() as u8], s.as_bytes()].concat()) }

/// Rcode, or 0x200 for "ask over TCP", and the answers.
type Answer = (u16, Vec<Vec<u8>>);
const NO: u16 = 3;
const TC: u16 = 0x200;

fn question(q: &[u8]) -> (String, u16, usize) {
    let (mut i, mut l) = (12, vec![]);
    while q[i] > 0 { let n = q[i] as usize; l.push(String::from_utf8_lossy(&q[i + 1..i + 1 + n]).to_lowercase()); i += n + 1; }
    (l.join("."), u16::from_be_bytes([q[i + 1], q[i + 2]]), i + 5)
}
fn message(q: &[u8], end: usize, (code, rrs): Answer) -> Vec<u8> {
    [&q[..2], &(0x8180 | code).to_be_bytes(), b"\0\x01", &(rrs.len() as u16).to_be_bytes(), b"\0\0\0\0", &q[12..end], &rrs.concat()].concat()
}
/// Answer over UDP. TCP connections get what `stream` writes after the question.
fn server_at(at: &str, zone: impl Fn(&str, u16) -> Answer + Send + 'static, stream: impl Fn(&[u8], &mut dyn Write) + Send + Sync + 'static) -> SocketAddr {
    let (t, u) = (0..50).find_map(|_| { let t = TcpListener::bind(at).ok()?; let u = UdpSocket::bind(t.local_addr().ok()?).ok()?; Some((t, u)) }).unwrap();
    let addr = t.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut b = [0; 2048];
        while let Ok((n, from)) = u.recv_from(&mut b) {
            let (name, t, end) = question(&b[..n]);
            let _ = u.send_to(&message(&b[..n], end, zone(&name, t)), from);
        }
    });
    let stream = Arc::new(stream);
    std::thread::spawn(move || for mut s in t.incoming().flatten() {
        let stream = stream.clone();
        std::thread::spawn(move || {
            let mut b = [0; 2048];
            if let Ok(n @ 15..) = s.read(&mut b) { stream(&b[2..n], &mut s); }
        });
    });
    addr
}
fn server(zone: impl Fn(&str, u16) -> Answer + Send + 'static) -> String { server_at("127.0.0.1:0", zone, |_, _| {}).to_string() }
fn framed(m: Vec<u8>) -> Vec<u8> { [&(m.len() as u16).to_be_bytes()[..], &m].concat() }

fn records(r: &Run, kind: &str) -> Vec<(String, String)> {
    let get = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap().to_string();
    let mut l: Vec<_> = r.json["records"].as_array().into_iter().flatten().filter(|x| x["type"] == kind || x["kind"] == kind).map(|x| (get(x, "name"), get(x, "value"))).collect();
    l.sort();
    l
}
fn names(r: &Run, kind: &str) -> Vec<String> { records(r, kind).into_iter().map(|x| x.0).collect() }
/// w0.corp.test, w1.corp.test ... but not the random names that a check for wildcards asks for.
fn numbered(n: &str) -> bool { n.strip_prefix('w').and_then(|n| n.strip_suffix(".corp.test")).is_some_and(|n| n.parse::<u16>().is_ok()) }
/// A word list in a file, as an argument.
fn words(list: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let f = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("words{}-{}", std::process::id(), N.fetch_add(1, Relaxed)));
    std::fs::write(&f, list).unwrap();
    f.to_str().unwrap().to_string()
}

#[test]
fn records_and_services_of_a_domain() {
    let r = server(|n, t| match (n, t) {
        ("corp.test", SOA) => (0, vec![soa(n)]),
        ("corp.test", NS) => (0, vec![rr(n, NS, &wire("ns1.corp.test"))]),
        ("corp.test", MX) => (0, vec![rr(n, MX, &[&[0, 10], &wire("mail.corp.test")[..]].concat())]),
        ("corp.test", TXT) => (0, vec![text(n, "v=spf1 +all")]),
        ("corp.test", CAA) => (0, vec![rr(n, CAA, b"\0\x05issueletsencrypt.org"), rr(n, CAA, b"\0\x09issuewild;"), rr(n, CAA, b"\0\x05iodefmailto:s@corp.test")]),
        ("_ldap._tcp.dc._msdcs.corp.test", SRV) => (0, vec![rr(n, SRV, &[b"\0\0\0\x64\x01\x85", &wire("dc01.corp.test")[..]].concat())]),
        ("dc01.corp.test", A) => (0, vec![a(n, 5)]),
        ("corp.test" | "ns1.corp.test" | "dc01.corp.test", _) => (0, vec![]),
        _ => (NO, vec![]),
    });
    let r = pincer(&["dns", "Corp.Test.", "-r", &r, "--no-brute"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(records(&r, "CAA").into_iter().map(|x| x.1).collect::<Vec<_>>(), ["0 iodef \"mailto:s@corp.test\"", "0 issue \"letsencrypt.org\"", "0 issuewild \";\""]);
    assert_eq!(records(&r, "SRV"), [("_ldap._tcp.dc._msdcs.corp.test".into(), "0 100 389 dc01.corp.test".into())]);
    assert_eq!(records(&r, "A"), [("dc01.corp.test".into(), "10.0.0.5".into())]);
    let mut t = titles(&r);
    t.sort();
    assert_eq!(t, ["Active Directory domain controllers", "No DMARC record", "SPF record allows every server"]);
}

#[test]
fn a_failed_lookup_is_no_finding() {
    // The TXT answer does not fit, and nothing listens on TCP that could give all of it.
    let r = server(|n, t| match t {
        MX => (0, vec![rr(n, MX, &[&[0, 10], &wire("mail.corp.test")[..]].concat())]),
        TXT => (TC, vec![]),
        _ => (0, vec![]),
    });
    let r = pincer(&["dns", "corp.test", "-r", &r, "--no-brute"]);
    assert_eq!(titles(&r), Vec::<String>::new(), "{}", r.out);
    assert!(r.err.contains("TXT lookup failed"), "{}", r.err);
}

#[test]
fn names_of_other_alphabets_go_out_in_punycode() {
    let r = server(|n, t| match (n, t) { ("xn--bcher-kva.test", SOA) => (0, vec![soa(n)]), ("www.xn--bcher-kva.test", A) => (0, vec![a(n, 8)]), ("xn--bcher-kva.test", _) => (0, vec![]), _ => (NO, vec![]) });
    let w = words("www\nftp\n");
    let r = pincer(&["dns", "bücher.test", "-r", &r, "-w", &w]);
    assert_eq!(names(&r, "A"), ["www.xn--bcher-kva.test"], "{}", r.out);
}

#[test]
fn wildcards_hide_nothing_real() {
    let turn = AtomicUsize::new(0);
    let r = server(move |n, t| {
        let some = turn.fetch_add(1, Relaxed) as u8;
        match (n, t) {
            ("corp.test", _) | ("pool.corp.test" | "gone.corp.test", 0) => (0, vec![]),
            ("vpn.corp.test", A) => (0, vec![a(n, 99)]),
            ("shop.corp.test", A) => (NO, vec![rr(n, CNAME, &wire("shop-corp.azurewebsites.net"))]),
            // Every name leads to one of twelve addresses, and below "app" to an alias that leads nowhere.
            (n, A) if n.ends_with(".app.corp.test") => (NO, vec![rr(n, CNAME, &wire("old.example.test"))]),
            (n, A) if n.ends_with(".corp.test") => (0, vec![a(n, some % 12 + 1)]),
            _ => (NO, vec![]),
        }
    });
    let list: String = (0..300).map(|i| format!("w{i}\nw{i}.app\n")).chain(["vpn\nshop\n".to_string()]).collect();
    let r = pincer(&["dns", "corp.test", "-r", &r, "-w", &words(&list)]);
    assert_eq!((names(&r, "A"), names(&r, "CNAME")), (vec!["vpn.corp.test".to_string()], vec!["shop.corp.test".to_string()]), "{}", r.out);
    let f = &r.json["findings"][0];
    assert_eq!((f["title"].as_str(), f["target"].as_str(), f["severity"].as_str()), (Some("Subdomain takeover is likely possible"), Some("shop.corp.test"), Some("high")), "{f}");
}

#[test]
fn reverse_names_and_variations() {
    let r = server(|n, t| match (n, t) {
        ("7.0.0.10.in-addr.arpa", PTR) => (0, vec![rr(n, PTR, &wire("web01.corp.test"))]),
        ("web01.corp.test" | "web02.corp.test" | "web01-dev.corp.test", A) => (0, vec![a(n, 7)]),
        ("corp.test", _) => (0, vec![]),
        _ => (NO, vec![]),
    });
    let only = pincer(&["dns", "--ptr", "10.0.0.0/28", "-r", &r]);
    assert_eq!((only.code, records(&only, "PTR")), (0, vec![("7.0.0.10.in-addr.arpa".into(), "web01.corp.test".into())]), "{}", only.err);
    let r = pincer(&["dns", "corp.test", "--ptr", "10.0.0.0/28", "--permute", "-r", &r, "-w", &words("nothing\n")]);
    assert_eq!(names(&r, "A"), ["web01-dev.corp.test", "web02.corp.test"], "{}", r.out);
}

#[test]
fn a_dead_resolver_loses_no_names() {
    let zone = |n: &str, t: u16| match (n, t) { ("corp.test", _) => (0, vec![]), (n, A) if numbered(n) => (0, vec![a(n, 7)]), _ => (NO, vec![]) };
    let (good, dead) = (server(zone), UdpSocket::bind("127.0.0.1:0").unwrap());
    let list: String = (0..300).map(|i| format!("w{i}\n")).collect();
    let r = pincer(&["dns", "corp.test", "-r", &good, "-r", &dead.local_addr().unwrap().to_string(), "-w", &words(&list)]);
    assert_eq!(names(&r, "A").len(), 300, "{}{}", r.out, r.err);
}

#[test]
fn zones_come_complete() {
    let s = server_at("127.0.0.1:0", |n, t| if (n, t) == ("corp.test", SOA) { (0, vec![soa(n)]) } else { (0, vec![]) }, |q, out| {
        let (n, t, end) = question(q);
        assert_eq!(t, AXFR);
        let _ = out.write_all(&framed(message(q, end, (0, vec![soa(&n), a("one.corp.test", 1)]))));
        let _ = out.write_all(&framed(message(q, end, (0, (0..100u8).map(|i| a(&format!("h{i}.corp.test"), i)).collect()))));
        let _ = out.write_all(&framed(message(q, end, (0, vec![rr("x.corp.test", 4242, b"\x01"), rr("x.corp.test", 4242, b"\x02"), soa(&n)]))));
    });
    let r = pincer(&["dns", "corp.test", "-r", &s.to_string(), "--no-brute"]);
    assert_eq!((names(&r, "A").len(), records(&r, "TYPE4242").len(), titles(&r)), (101, 2, vec!["Zone transfer allowed".to_string()]), "{}", r.out);
    assert!(r.json["findings"][0]["detail"].as_str().unwrap().starts_with("105 records"), "{}", r.out);
}

#[test]
fn a_chain_of_aliases_is_one_problem() {
    let to = |n: &str, t: &str| rr(n, CNAME, &wire(t));
    let r = server(move |n, t| match (n, t) {
        ("corp.test", SOA) => (0, vec![soa(n)]),
        // A domain that takes no mail says so with the root as its server (RFC 7505).
        ("corp.test", MX) => (0, vec![rr(n, MX, b"\0\0\0")]),
        ("corp.test", _) => (0, vec![]),
        ("www.corp.test", _) => (NO, vec![to(n, "web.corp.test"), to("web.corp.test", "gone.corp.test")]),
        ("web.corp.test", _) => (NO, vec![to(n, "gone.corp.test")]),
        _ => (NO, vec![]),
    });
    let r = pincer(&["dns", "corp.test", "-r", &r, "-w", &words("www\nweb\n")]);
    let f: Vec<_> = r.json["findings"].as_array().into_iter().flatten().map(|f| (f["title"].as_str().unwrap(), f["target"].as_str().unwrap(), f["detail"].as_str().unwrap())).collect();
    assert_eq!(f, [("Alias to a name that does not exist", "web.corp.test", "It is an alias of gone.corp.test, which does not exist. Also affected: www.corp.test.")], "{}", r.out);
    assert_eq!(records(&r, "MX"), [("corp.test".into(), "0 .".into())]);
    assert!(r.out.contains("no address via web.corp.test"), "{}", r.out);
}

#[test]
fn what_counts_is_the_end_of_the_chain() {
    let to = |n: &str, t: &str| rr(n, CNAME, &wire(t));
    let r = server(move |n, t| match (n, t) {
        ("corp.test", _) => (0, vec![]),
        // The provider's name exists, but leads to one that was given up.
        ("shop.corp.test", _) => (NO, vec![to(n, "shop.trafficmanager.net"), to("shop.trafficmanager.net", "shop-old.azurewebsites.net")]),
        ("shop.trafficmanager.net", _) => (NO, vec![to(n, "shop-old.azurewebsites.net")]),
        ("new.corp.test", _) => (NO, vec![to(n, "new-a1b2c3.eastus-01.azurewebsites.net")]),
        ("azurewebsites.net", _) => (0, vec![]),
        _ => (NO, vec![]),
    });
    let r = pincer(&["dns", "corp.test", "-r", &r, "-w", &words("shop\nnew\n")]);
    let mut f: Vec<_> = r.json["findings"].as_array().into_iter().flatten().map(|f| (f["target"].as_str().unwrap(), f["severity"].as_str().unwrap(), f["detail"].as_str().unwrap().split(',').next().unwrap())).collect();
    f.sort();
    assert_eq!(f, [("new.corp.test", "medium", "It is an alias of new-a1b2c3.eastus-01.azurewebsites.net"), ("shop.corp.test", "high", "Its aliases end at shop-old.azurewebsites.net")], "{}", r.out);
}

#[cfg(target_os = "linux")]
#[test]
fn a_transfer_that_never_starts_can_be_stopped() {
    // A firewall lets questions over UDP through and swallows TCP.
    if !own_network("a_transfer_that_never_starts_can_be_stopped", "nft add table ip f && nft add chain ip f i '{ type filter hook input priority 0; }' && nft add rule ip f i meta l4proto tcp drop") { return; }
    let s = server(|n, t| match (n, t) { ("corp.test", SOA) => (0, vec![soa(n)]), _ => (0, vec![]) });
    let f = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("start{}.json", std::process::id()));
    let mut c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(["dns", "corp.test", "-r", &s, "--no-brute", "-o"]).arg(&f).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert!(c.try_wait().unwrap().is_none(), "ended by itself");
    assert!(Command::new("kill").args(["-INT", &c.id().to_string()]).status().unwrap().success());
    let start = Instant::now();
    assert!(c.wait().unwrap().success() && start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    let _ = std::fs::remove_file(&f);
    assert_eq!(json["interrupted"], true);
}

#[test]
fn small_messages_stay_small() {
    // A block of "?" can be read as labels of 63 bytes from any offset. The pointers after it lead back to its
    // start, each to an offset two bytes on and so to the next pointer: 380 KB for a name of two bytes.
    let s = server_at("127.0.0.1:0", |_, _| (TC, vec![]), |q, out| {
        let (_, _, end) = question(q);
        let start = end as u16 + 11;
        let to = |at: u16| (0xc000 | at).to_be_bytes();
        let block = [vec![b'?'; 200 * 64], (1..=30).flat_map(|k| to(start + 2 * k)).collect(), vec![0; 4]].concat();
        let mut rrs = vec![rr("", 99, &block)];
        let one = [&to(start)[..], b"\0\x02\0\x01\0\0\0\x3c\0\x02", &to(start)].concat();
        rrs.extend(vec![one; (64_000 - block.len()) / 14]);
        let _ = out.write_all(&framed(message(q, end, (0, rrs))));
    });
    let start = Instant::now();
    let args = ["dns", "corp.test", "-r", &s.to_string(), "--no-brute"];
    // With room for 2 GB, where the system can limit it.
    let o = if cfg!(target_os = "linux") {
        Command::new("sh").args(["-c", "ulimit -v 2000000; exec \"$0\" \"$@\"", env!("CARGO_BIN_EXE_pincer")]).args(args).output().unwrap()
    } else { Command::new(env!("CARGO_BIN_EXE_pincer")).args(args).output().unwrap() };
    assert!(o.status.success() && start.elapsed() < Duration::from_secs(20), "{:?} {}", start.elapsed(), String::from_utf8_lossy(&o.stderr));
}

#[cfg(unix)]
#[test]
fn a_dripping_transfer_can_be_stopped() {
    let s = server_at("127.0.0.1:0", |n, t| if t == SOA { (0, vec![soa(n)]) } else { (0, vec![]) }, |q, out| {
        let (n, _, end) = question(q);
        let mut m = message(q, end, (0, vec![soa(&n)]));
        for i in 0..100u8 {
            if out.write_all(&framed(m)).is_err() { return; }
            m = message(q, end, (0, vec![a(&format!("h{i}.corp.test"), i)]));
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    let f = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("drip{}.json", std::process::id()));
    let mut c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(["dns", "corp.test", "-r", &s.to_string(), "--no-brute", "-o"]).arg(&f).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(2000));
    assert!(Command::new("kill").args(["-INT", &c.id().to_string()]).status().unwrap().success());
    let start = Instant::now();
    let _ = c.wait();
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    let _ = std::fs::remove_file(&f);
    assert!(json["records"].as_array().unwrap().len() > 3 && json["findings"][0]["title"] == "Zone transfer allowed", "{json}");
}

/// Run this test again inside a new network namespace after `setup`. True inside, false once that is done or not allowed.
#[cfg(target_os = "linux")]
fn own_network(test: &str, setup: &str) -> bool {
    if std::env::var("PINCER_NS").is_ok_and(|t| t == test) { return true; }
    let script = format!("ip link set lo up && {setup} || exit 77; exec \"$0\" \"$@\"");
    let o = Command::new("unshare").args(["-rnm", "sh", "-c", &script]).arg(std::env::current_exe().unwrap()).args([test, "--exact", "--nocapture"]).env("PINCER_NS", test).output();
    match o {
        Ok(o) if o.status.success() => assert!(String::from_utf8_lossy(&o.stdout).contains("1 passed")),
        Ok(o) if o.status.code() != Some(77) && !String::from_utf8_lossy(&o.stderr).contains("unshare") => panic!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        _ => eprintln!("{test} skipped: no network namespace here"),
    }
    false
}

/// The resolvers of the system have an order: the second one may not know the internal names.
#[cfg(target_os = "linux")]
#[test]
fn system_resolvers_keep_their_order() {
    let conf = words("nameserver fe80::53%d0 # vpn\nnameserver 127.0.0.2\n");
    if !own_network("system_resolvers_keep_their_order", &format!("ip link add d0 type dummy && ip link set d0 up && ip -6 addr add fe80::53/64 dev d0 nodad && mount --bind '{conf}' /etc/resolv.conf")) { return; }
    let first = std::net::ToSocketAddrs::to_socket_addrs(&("fe80::53%d0", 53)).unwrap().next().unwrap();
    server_at(&first.to_string(), |n, t| match (n, t) { ("corp.test", _) => (0, vec![]), (n, A) if numbered(n) => (0, vec![a(n, 7)]), _ => (NO, vec![]) }, |_, _| {});
    server_at("127.0.0.2:53", |_, _| (NO, vec![]), |_, _| {});
    let list: String = (0..300).map(|i| format!("w{i}\n")).collect();
    let r = pincer(&["dns", "corp.test", "-w", &words(&list)]);
    assert_eq!(names(&r, "A").len(), 300, "{}{}", r.out, r.err);
}

#[cfg(target_os = "linux")]
#[test]
fn recon_asks_no_server_outside_the_range() {
    let (hosts, nss) = (words("127.0.0.1 corp.test\n"), words("hosts: files\n"));
    if !own_network("recon_asks_no_server_outside_the_range", &format!("mount --bind '{hosts}' /etc/hosts && mount --bind '{nss}' /etc/nsswitch.conf")) { return; }
    let zone = |n: &str, t: u16| match (n, t) {
        ("corp.test", SOA) => (0, vec![soa(n)]),
        ("corp.test", NS) => (0, vec![rr(n, NS, &wire("ns1.corp.test")), rr(n, NS, &wire("ns2.corp.test"))]),
        ("corp.test", A) | ("ns1.corp.test", A) => (0, vec![rr(n, A, &[127, 0, 0, 1])]),
        ("ns2.corp.test", A) => (0, vec![rr(n, A, &[127, 0, 0, 9])]),
        _ => (NO, vec![]),
    };
    let asked = Arc::new(AtomicUsize::new(0));
    let (udp, tcp) = (asked.clone(), asked.clone());
    server_at("127.0.0.9:53", move |_, _| { udp.fetch_add(1, Relaxed); (NO, vec![]) }, move |_, _| { tcp.fetch_add(1, Relaxed); });
    server_at("127.0.0.1:53", zone, |q, s| {
        let (n, t, end) = question(q);
        let _ = s.write_all(&framed(message(q, end, if t == AXFR { (0, vec![soa(&n), a("vpn.corp.test", 7), soa(&n)]) } else { (NO, vec![]) })));
    });
    let r = pincer(&["recon", "corp.test", "-p", "53", "--skip", "tls,web"]);
    assert!(r.out.contains("Zone transfer allowed") && records(&r, "A").iter().any(|x| x.0 == "vpn.corp.test"), "{}{}", r.out, r.err);
    assert_eq!(asked.load(Relaxed), 0, "{}", r.out);
}

//! Port scanner and service detection against servers in this process. Tests that need packet loss, a
//! firewall or low ports run themselves again in a network namespace of their own, and are skipped where
//! the system does not allow that.
mod lab;
use lab::*;
use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio_rustls::rustls::{self, ServerConfig, ServerConnection, StreamOwned, pki_types};

fn list(ports: &[u16]) -> String { ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",") }
fn port(url: &str) -> u16 { url.rsplit(':').next().unwrap().parse().unwrap() }
fn pause(ms: u64) { std::thread::sleep(Duration::from_millis(ms)); }

fn scan(target: &str, ports: &[u16], more: &[&str]) -> Run {
    let r = pincer(&[&["scan", target, "-p", &list(ports)][..], more].concat());
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    r
}
fn hosts(r: &Run) -> &[Value] { r.json["hosts"].as_array().map_or(&[], Vec::as_slice) }
fn service(r: &Run, port: u16) -> Value {
    hosts(r).iter().flat_map(|h| h["services"].as_array().unwrap()).find(|s| s["port"] == port).cloned().unwrap_or_default()
}
/// Name, product and version of the service on a port.
fn what(r: &Run, port: u16) -> [String; 3] { let s = service(r, port); ["name", "product", "version"].map(|k| s[k].as_str().unwrap_or("-").to_string()) }
fn open_ports(r: &Run) -> usize { hosts(r).iter().map(|h| h["services"].as_array().unwrap().len()).sum() }

/// Accepts connections and never says a word.
fn silent() -> u16 { tcp(|mut s| { let _ = s.set_read_timeout(None); let mut b = [0; 512]; while let Ok(1..) = s.read(&mut b) {} }).port() }

/// Run this test again inside a new network namespace after `setup`. True inside, false once that is done.
fn own_network(test: &str, setup: &str) -> bool {
    if std::env::var("PINCER_NS").is_ok_and(|t| t == test) { return true; }
    let script = format!("ip link set lo up && {{ {setup}\n}} || exit 77; exec \"$0\" \"$@\"");
    let me = std::env::current_exe().unwrap();
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &script]).arg(me).args([test, "--exact", "--nocapture", "--test-threads=1"]).env("PINCER_NS", test).output();
    match out {
        Ok(o) if o.status.success() => assert!(String::from_utf8_lossy(&o.stdout).contains("1 passed"), "{test} did not run"),
        Ok(o) if o.status.code() == Some(77) || String::from_utf8_lossy(&o.stderr).contains("unshare") => eprintln!("{test} skipped: no network namespace here"),
        Ok(o) => panic!("{test} failed in its namespace\n{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        Err(_) => eprintln!("{test} skipped: no unshare"),
    }
    false
}

/// A TLS configuration with a certificate for `imap.corp.test` and `*.corp.test`, or nothing without openssl.
fn tls_config() -> Option<Arc<ServerConfig>> {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("tls{}-{}", std::process::id(), N.fetch_add(1, Relaxed)));
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| Command::new("openssl").args(args).current_dir(&dir).output().is_ok_and(|o| o.status.success());
    std::fs::write(dir.join("c.cnf"), "[req]\ndistinguished_name=d\nx509_extensions=x\nprompt=no\n[d]\nCN=imap.corp.test\n[x]\nsubjectAltName=DNS:imap.corp.test,DNS:*.corp.test\n").unwrap();
    let made = run(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.der", "-outform", "DER", "-days", "30", "-config", "c.cnf"])
        && run(&["pkcs8", "-topk8", "-nocrypt", "-in", "k.pem", "-outform", "DER", "-out", "k.der"]);
    let read = |f: &str| std::fs::read(dir.join(f)).ok();
    let (cert, key) = (read("c.der"), read("k.der"));
    let _ = std::fs::remove_dir_all(&dir);
    if !made { eprintln!("TLS part skipped: no openssl"); return None; }
    #[allow(deprecated)] // other releases of rustls call it differently
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let c = ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().ok()?.with_no_client_auth()
        .with_single_cert(vec![pki_types::CertificateDer::from(cert?)], pki_types::PrivatePkcs8KeyDer::from(key?).into()).ok()?;
    Some(Arc::new(c))
}

/// A server that speaks TLS, and answers a client that does not with `plain`.
fn tls(c: Arc<ServerConfig>, plain: &'static [u8], handler: impl Fn(StreamOwned<ServerConnection, TcpStream>) + Send + Sync + 'static) -> u16 {
    tcp(move |mut s| {
        let mut b = [0; 1];
        if !matches!(s.peek(&mut b), Ok(1)) { return; }
        if b[0] != 0x16 { let _ = (s.read(&mut [0; 4096]), s.write_all(plain)); return; }
        handler(StreamOwned::new(ServerConnection::new(c.clone()).unwrap(), s));
    }).port()
}

#[test]
fn banners_in_pieces_are_put_together() {
    let split = |parts: &'static [&'static [u8]]| tcp(move |mut s| {
        for p in parts { if s.write_all(p).is_err() { return; } pause(120); }
        let _ = s.read(&mut [0; 512]);
    }).port();
    let ftp = split(&[b"220", b"-Welcome\r\n220 ProFTPD 1.3.5", b" Server (Debian) [::1]\r\n"]);
    let ssh = split(&[b"SSH-2.0-Open", b"SSH_7.2p2\r\n"]);
    let r = scan("127.0.0.1", &[ftp, ssh], &[]);
    assert_eq!(what(&r, ftp), ["ftp", "ProFTPD", "1.3.5"], "{}", r.out);
    assert_eq!(what(&r, ssh), ["ssh", "OpenSSH", "7.2p2"], "{}", r.out);
    assert!(titles(&r).iter().any(|t| t.contains("CVE-2015-3306")), "{:?}", titles(&r));
}

#[test]
fn slow_servers_get_their_time() {
    let ftp = tcp(|mut s| { pause(3000); let _ = (s.write_all(b"220 (vsFTPd 2.3.4)\r\n"), s.read(&mut [0; 512])); }).port();
    let web = port(&http(|_| { pause(3500); resp(200, "<title>Slow app</title>").with("Server", "Jetty(9.4.43)") }));
    let r = scan("127.0.0.1", &[ftp, web], &[]);
    assert_eq!(what(&r, ftp), ["ftp", "vsftpd", "2.3.4"], "{}", r.out);
    assert_eq!(what(&r, web)[0], "http", "{}", r.out);
    assert!(service(&r, web)["info"].as_str().unwrap().contains("Slow app"), "{}", r.out);
    assert!(titles(&r).iter().any(|t| t.contains("CVE-2011-2523")), "{:?}", titles(&r));
}

#[test]
fn look_alikes_are_told_apart() {
    let full = banner(b"-ERR [SYS/TEMP] too many connections\r\n", |_| vec![]).port();
    let pop = banner(b"", |_| b"-ERR unknown command\r\n".to_vec()).port();
    let redis = banner(b"", |d| if d.starts_with(b"INFO") { b"$40\r\n# Server\r\nredis_version:7.2.4\r\nos:Linux 6\r\n\r\n".to_vec() } else { b"-ERR unknown command 'X'\r\n".to_vec() }).port();
    let mongo = port(&http(|_| resp(200, "It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n")));
    let r = scan("127.0.0.1", &[full, pop, redis, mongo], &[]);
    assert_eq!([full, pop, mongo].map(|p| what(&r, p)[0].clone()), ["pop3", "pop3", "mongodb"], "{}", r.out);
    assert_eq!(what(&r, redis), ["redis", "Redis", "7.2.4"], "{}", r.out);
    assert_eq!(titles(&r), ["Redis accepts unauthenticated commands", "Check Redis for CVE-2025-49844"]);
}

#[test]
fn strange_servers_are_not_taken_for_known_ones() {
    let same = || tcp(|mut s| { let mut b = [0; 4096]; while let Ok(n @ 1..) = s.read(&mut b) { if s.write_all(&b[..n]).is_err() { return; } } }).port();
    let says = |t: &'static [u8]| banner(t, |_| vec![]).port();
    let page = |status, t: &'static str| port(&http(move |_| resp(status, t).with("Server", "nginx")));
    let (echo, vault, user, queue) = (same(), says(b"Welcome to my vault!\nEnter the password: "), says(b"Username: "), says(b"Job queue: 5 waiting\n"));
    let error = banner(b"", |_| b"ERROR\r\n".to_vec()).port();
    let adb = banner(b"", |d| if d.starts_with(b"CNXN") { [&b"CNXN"[..], &[7; 40]].concat() } else { vec![] }).port();
    let blog = page(200, "<title>Blog</title>How to set up an HTTPS server in five minutes");
    let question = page(200, "<title>Q&A</title>It looks like you are trying to access MongoDB over HTTP on the native driver port. What now?");
    let api = page(404, r#"{"message":"page not found"}"#);
    let r = scan("127.0.0.1", &[echo, vault, user, queue, error, adb, blog, question, api], &[]);
    assert_eq!((what(&r, echo)[0].as_str(), service(&r, echo)["info"].as_str()), ("echo", Some("sends back what it receives")), "{}", r.out);
    for p in [vault, user, queue, error, adb] { assert_eq!(what(&r, p)[..2], ["unknown", ""], "{}", r.out); }
    for p in [blog, question, api] { assert_eq!((what(&r, p), service(&r, p)["tls"].as_bool().unwrap_or(false)), (["http", "nginx", ""].map(String::from), false), "{}", r.out); }
    assert_eq!(titles(&r), Vec::<String>::new());
}

#[test]
fn an_open_docker_api_is_confirmed_first() {
    let api = port(&http(|q| if q.path == "/version" { resp(200, r#"{"Platform":{"Name":"Docker Engine"},"Version":"24.0.5","ApiVersion":"1.43"}"#) } else { resp(404, "{\"message\":\"page not found\"}\n") }));
    let r = scan("127.0.0.1", &[api], &[]);
    assert_eq!((what(&r, api), titles(&r)), (["docker", "Docker", "24.0.5"].map(String::from), vec!["Docker API exposed without TLS".to_string()]), "{}", r.out);
}

#[test]
fn a_rate_limit_costs_time_but_no_names() {
    let ports: Vec<u16> = (0..36).map(|_| port(&http(|_| resp(200, "ok").with("Server", "nginx/1.24.0")))).collect();
    let r = scan("127.0.0.1", &ports, &["--max-rate", "6"]);
    for p in &ports { assert_eq!(what(&r, *p), ["http", "nginx", "1.24.0"], "{}", r.out); }
}

#[test]
fn many_silent_ports_are_quick_and_harmless() {
    let ports: Vec<u16> = (0..128).map(|_| silent()).collect();
    let start = Instant::now();
    let r = scan("127.0.0.1", &ports, &[]);
    assert_eq!(open_ports(&r), 128);
    assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
    assert!(titles(&r).is_empty(), "{:?}", titles(&r));
}

#[test]
fn smb1_is_found_next_to_smb2() {
    // Chooses SMB2 whenever the client offers it, as every Windows with SMBv1 switched on does.
    let server = |v1: bool| banner(b"", move |d| {
        let mut m = vec![0u8; 4];
        if d.windows(6).any(|w| w == b"SMB 2.") {
            m.extend(b"\xfeSMB\x40\0\0\0\0\0\0\0\0\0\x01\0\x01\0\0\0");
            m.resize(4 + 64, 0);
            m.extend(b"\x41\0\x01\0\xff\x02\0\0");
            m.resize(4 + 64 + 65, 0);
        } else if d.get(4..8) == Some(b"\xffSMB") {
            m.extend(b"\xffSMB\x72\0\0\0\0\x98\x01\x20");
            m.resize(4 + 32, 0);
            m.push(if v1 { 17 } else { 1 });
            m.extend(if v1 { [0, 0] } else { [0xff, 0xff] });
            m.resize(4 + 33 + 34 + 2, 0);
        } else { return vec![]; }
        m[3] = (m.len() - 4) as u8;
        m
    }).port();
    let (old, new) = (server(true), server(false));
    let r = scan("127.0.0.1", &[old, new], &[]);
    assert_eq!((what(&r, old)[1].as_str(), what(&r, new)[1].as_str()), ("SMB (v1 enabled)", "SMB 2+"), "{}", r.out);
    let f: Vec<_> = r.json["findings"].as_array().unwrap().iter().map(|f| (f["title"].as_str().unwrap(), f["target"].as_str().unwrap().to_string())).collect();
    assert_eq!(f, [("SMBv1 is enabled", format!("127.0.0.1:{old}"))]);
}

#[test]
fn tls_is_found_on_any_port() {
    let Some(c) = tls_config() else { return };
    // Speaks first, but only once TLS is up.
    let imap = tls(c.clone(), b"", |mut s| { let _ = (s.write_all(b"* OK [CAPABILITY IMAP4rev1] Dovecot (Ubuntu) ready.\r\n"), s.flush(), s.read(&mut [0; 512])); });
    // Never answers plain text, and says nothing inside TLS either.
    let quiet = tls(c.clone(), b"", |mut s| { while let Ok(1..) = s.read(&mut [0; 512]) {} });
    // Apache answers plain requests to its HTTPS port with an error page.
    let page = b"HTTP/1.1 400 Bad Request\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Length: 88\r\nConnection: close\r\n\r\nYou're speaking plain HTTP to an SSL-enabled server port.\nInstead use the HTTPS scheme.\n";
    let web = tls(c, page, |mut s| {
        let _ = (s.read(&mut [0; 4096]), s.write_all(b"HTTP/1.1 302 Found\r\nServer: Apache/2.4.49 (Unix)\r\nLocation: https://portal.corp.test/\r\nContent-Length: 0\r\n\r\n"), s.flush());
    });
    let r = scan("127.0.0.1", &[imap, quiet, web], &[]);
    assert_eq!(what(&r, imap)[..2], ["imaps", "Dovecot"], "{}", r.out);
    assert_eq!(what(&r, web), ["https", "Apache", "2.4.49"], "{}", r.out);
    for p in [imap, quiet, web] {
        let s = service(&r, p);
        assert_eq!(s["tls"], true, "{}", r.out);
        assert_eq!(s["cert"]["names"][0], "imap.corp.test", "{s}");
    }
    let names: Vec<_> = hosts(&r)[0]["names"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert_eq!(names, ["imap.corp.test", "*.corp.test", "portal.corp.test"]);
    assert!(titles(&r).iter().any(|t| t.contains("CVE-2021-41773")), "{:?}", titles(&r));
}

#[test]
fn postgresql_is_found_behind_its_tls() {
    let Some(c) = tls_config() else { return };
    // Since version 17 it takes TLS right away, but only from clients that name its protocol with ALPN.
    // The other one is a server that wants something as well, but nothing tells what it is.
    let server = |c: Arc<ServerConfig>, postgres: bool| tcp(move |mut s| {
        let mut b = [0; 8];
        if !matches!(s.peek(&mut b), Ok(8)) { return; }
        if b[0] == 0x16 {
            let mut t = StreamOwned::new(ServerConnection::new(c.clone()).unwrap(), s);
            while t.conn.is_handshaking() { if t.conn.complete_io(&mut t.sock).is_err() { return; } }
        } else if postgres && b == *b"\0\0\0\x08\x04\xd2\x16\x2f" { let _ = (s.read(&mut b), s.write_all(b"S"), s.read(&mut b)); }
    }).port();
    let (p, shy) = (server(c.clone(), true), server(c, false));
    let r = scan("127.0.0.1", &[p, shy], &[]);
    assert_eq!((what(&r, p)[0].as_str(), service(&r, p)["tls"].as_bool()), ("postgresql", Some(true)), "{}", r.out);
    assert_eq!(service(&r, p)["cert"]["names"][0], "imap.corp.test");
    assert!(what(&r, shy)[0] == "ssl" && service(&r, shy)["info"].as_str().unwrap().contains("client certificate"), "{}", r.out);
}

#[test]
fn detection_talks_to_the_scanned_address() {
    let Ok(six) = TcpListener::bind("[::1]:0") else { return };
    let p = six.local_addr().unwrap().port();
    let Ok(four) = TcpListener::bind(("127.0.0.1", p)) else { return };
    for (l, title) in [(four, "four"), (six, "six")] {
        std::thread::spawn(move || for mut s in l.incoming().flatten() {
            let _ = (s.read(&mut [0; 2048]), write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n<title>{title}</title>", title.len() + 15));
        });
    }
    // "localhost" leads to both, but the answer has to come from the address in the report.
    let r = scan("localhost", &[p], &[]);
    let title = if hosts(&r)[0]["ip"] == "::1" { "six" } else { "four" };
    assert!(service(&r, p)["info"].as_str().unwrap().contains(title), "{}", r.out);
}

#[test]
fn options_choose_targets_and_ports() {
    let p = silent();
    let r = scan("127.0.0.1-3", &[p], &["--exclude", "127.0.0.2,127.0.0.3", "--no-service"]);
    assert_eq!((hosts(&r).len(), open_ports(&r)), (1, 1), "{}", r.out);
    // The same address in another notation.
    let r = scan("::ffff:127.0.0.1", &[p], &["--exclude", "127.0.0.1", "--no-service"]);
    assert_eq!((hosts(&r).len(), r.err.contains("1 of 1 hosts excluded") || r.out.contains("1 of 1 hosts excluded")), (0, true), "{}{}", r.out, r.err);
    let r = scan("127.0.0.1", &[p], &["--no-service", "--max-rate", "50"]);
    assert_eq!(open_ports(&r), 1);
    assert!(pincer(&["scan", "127.0.0.1", "--top", "10", "--no-service"]).out.contains(" 10 ports"));
    // Every address of 127/8 is up on Linux, but only one of these has an open port to show.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let r = scan("127.0.0.1-2", &[l.local_addr().unwrap().port()], &["--no-service", "--no-ping"]);
    assert_eq!(r.out.matches("══ 127.0.0.").count(), 1, "{}", r.out);
}

#[test]
fn a_closed_pipe_keeps_the_report() {
    let ports: Vec<u16> = (0..20).map(|_| silent()).collect();
    let f = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pipe{}.json", std::process::id()));
    let mut c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(["scan", "127.0.0.1", "--no-service", "-p", &list(&ports), "-o"]).arg(&f).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    drop(c.stdout.take());
    let _ = c.wait();
    let json: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    let _ = std::fs::remove_file(&f);
    assert_eq!(json["hosts"][0]["services"].as_array().unwrap().len(), 20);
}

#[cfg(unix)]
#[test]
fn ctrl_c_keeps_what_is_known() {
    let ssh = banner(b"SSH-2.0-OpenSSH_9.6\r\n", |_| vec![]).port();
    let ports: Vec<u16> = std::iter::once(ssh).chain((0..40).map(|_| silent())).collect();
    let f = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stop{}.json", std::process::id()));
    let mut c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(["scan", "127.0.0.1", "-p", &list(&ports), "-o"]).arg(&f).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    pause(1500);
    assert!(Command::new("kill").args(["-INT", &c.id().to_string()]).status().unwrap().success());
    let start = Instant::now();
    let _ = c.wait();
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    let json: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    let _ = std::fs::remove_file(&f);
    let s = json["hosts"][0]["services"].as_array().unwrap();
    assert_eq!((json["interrupted"].as_bool(), s.len()), (Some(true), 41));
    assert!(s.iter().any(|s| s["product"] == "OpenSSH"));
}

/// The host "resolv.conf" points to a name server that never answers, and /run hides the resolver of the system.
#[cfg(target_os = "linux")]
const DEAD_DNS: &str = "mount -t tmpfs tmpfs /run && c=$(realpath -m /etc/resolv.conf) && mkdir -p \"$(dirname \"$c\")\" && { [ -e \"$c\" ] || : > \"$c\"; } && echo nameserver 10.9.9.9 > /run/dead && mount --bind /run/dead \"$c\" \
    && ip link add d0 type dummy && ip link set d0 up && ip addr add 10.9.9.1/24 dev d0 && ip neigh add 10.9.9.9 lladdr 02:00:00:00:00:09 dev d0";

#[cfg(target_os = "linux")]
#[test]
fn a_lookup_can_be_stopped() {
    if !own_network("a_lookup_can_be_stopped", DEAD_DNS) { return; }
    for args in [&["scan", "127.0.0.1", "-p", "80", "--exclude", "old.lab.invalid"][..], &["scan", "old.lab.invalid", "-p", "80"], &["dns", "--ptr", "old.lab.invalid"]] {
        let f = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("lookup{}.json", std::process::id()));
        let mut c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(args).arg("-o").arg(&f).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        pause(1000);
        assert!(c.try_wait().unwrap().is_none(), "{args:?} ended by itself");
        assert!(Command::new("kill").args(["-INT", &c.id().to_string()]).status().unwrap().success());
        let start = Instant::now();
        assert!(c.wait().unwrap().success() && start.elapsed() < Duration::from_secs(2), "{args:?} {:?}", start.elapsed());
        let json: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        let _ = std::fs::remove_file(&f);
        assert_eq!(json["interrupted"], true, "{args:?}");
    }
}

/// Listeners on some of the ports, and the list of all of them.
fn some_open(ports: std::ops::Range<u16>, every: usize) -> (Vec<TcpListener>, Vec<u16>) {
    (ports.clone().step_by(every).map(|p| TcpListener::bind(("0.0.0.0", p)).unwrap()).collect(), ports.collect())
}

#[test]
fn packet_loss_hides_no_ports() {
    if !own_network("packet_loss_hides_no_ports", "tc qdisc add dev lo root netem loss 10% limit 100000") { return; }
    let (l, ports) = some_open(20000..22000, 4);
    assert_eq!(open_ports(&scan("127.0.0.1", &ports, &["--no-service"])), l.len());
}

#[test]
fn limited_syns_hide_no_ports() {
    // A router that lets 500 new connections pass per second, with bursts of 100.
    let rules = "nft add table ip f && nft add chain ip f i '{ type filter hook input priority 0; }' && nft add rule ip f i 'tcp flags & (syn|ack) == syn limit rate over 500/second burst 100 packets drop'";
    if !own_network("limited_syns_hide_no_ports", rules) { return; }
    let (l, ports) = some_open(20000..20600, 12);
    assert_eq!(open_ports(&scan("127.0.0.1", &ports, &["--no-service"])), l.len());
}

#[test]
fn ports_slower_than_the_rest_are_found() {
    // Port 28001 is forwarded to something 400 ms away, while the host itself refuses in microseconds.
    let delay = "tc qdisc add dev lo root handle 1: prio && tc qdisc add dev lo parent 1:3 handle 30: netem delay 400ms && tc filter add dev lo parent 1: protocol ip u32 match ip dport 28001 0xffff flowid 1:3";
    if !own_network("ports_slower_than_the_rest_are_found", delay) { return; }
    let l = TcpListener::bind("127.0.0.1:28001").unwrap();
    let r = scan("127.0.0.1", &(27500..28500).collect::<Vec<_>>(), &["--no-service"]);
    assert_eq!(service(&r, l.local_addr().unwrap().port())["state"], "open", "{}", r.out);
}

#[test]
fn discovery_asks_the_requested_ports_more_than_once() {
    // Nothing but port 28443 gets an answer, not even ping, and one packet in ten is lost.
    let rules = "tc qdisc add dev lo root netem loss 10% limit 100000 && nft add table ip f && nft add chain ip f i '{ type filter hook input priority 0; }' \
        && nft add rule ip f i ip daddr 127.1.0.0/16 tcp dport != 28443 drop && nft add rule ip f i ip daddr 127.1.0.0/16 meta l4proto != tcp drop && nft add rule ip f i ip daddr 127.1.0.32-127.1.0.63 drop";
    if !own_network("discovery_asks_the_requested_ports_more_than_once", rules) { return; }
    let _l = TcpListener::bind("0.0.0.0:28443").unwrap();
    let r = scan("127.1.0.0/26", &[28443], &["--no-service"]);
    assert_eq!(open_ports(&r), 31, "{}{}", r.out, r.err);
}

#[test]
fn a_dead_name_and_a_link_local_address() {
    if !own_network("a_dead_name_and_a_link_local_address", "ip link add d0 type dummy && ip link set d0 up && ip -6 addr add fe80::53/64 dev d0 nodad") { return; }
    let l = TcpListener::bind("[::]:0").unwrap();
    let p = l.local_addr().unwrap().port();
    let r = pincer(&["scan", "fe80::53%d0", "old.lab.invalid", "-p", &p.to_string(), "--no-service"]);
    assert_eq!((r.code, open_ports(&r)), (0, 1), "{}{}", r.out, r.err);
    assert!(r.err.contains("skipping old.lab.invalid"), "{}", r.err);
}

/// A UDP server on one of the well-known ports.
fn udp_on(at: &str, reply: impl Fn(&UdpSocket, &[u8], SocketAddr) + Send + 'static) {
    let s = UdpSocket::bind(at).unwrap();
    std::thread::spawn(move || {
        let mut b = [0; 4096];
        while let Ok((n, a)) = s.recv_from(&mut b) { reply(&s, &b[..n], a); }
    });
}
fn der(t: u8, b: &[u8]) -> Vec<u8> { [&[t, 0x81, b.len() as u8], b].concat() }

#[test]
fn udp_services_answer_the_right_questions() {
    if !own_network("udp_services_answer_the_right_questions", "true") { return; }
    // A name server that refuses everything but questions about itself, in class CHAOS.
    udp_on("127.0.0.1:53", |s, d, a| {
        let mut m = [&d[..2], b"\x81\x05\0\x01\0\0\0\0\0\0", &d[12..]].concat();
        if d.windows(4).any(|w| w == [0, 16, 0, 3]) { m[3] = 0; m[7] = 1; m.extend(b"\xc0\x0c\0\x10\0\x03\0\0\0\0\0\x08\x079.20.32"); }
        let _ = s.send_to(&m, a);
    });
    // Answers questions about services only.
    udp_on("127.0.0.1:5353", |s, d, a| if d.windows(10).any(|w| w == b"\x09_services") {
        let _ = s.send_to(&[&d[..2], b"\x84\0\0\x01\0\x01\0\0\0\0", &d[12..], b"\xc0\x0c\0\x0c\0\x01\0\0\0\x0a\0\x0c\x04_ipp\x04_tcp\xc0\x23"].concat(), a);
    });
    // RFC 1350: the reply comes from a new port.
    udp_on("127.0.0.1:69", |_, _, a| { let _ = UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"\0\x05\0\x01File not found\0", a); });
    // RFC 3261: without rport the reply goes to the port in the Via header.
    udp_on("127.0.0.1:5060", |s, d, a| {
        let t = String::from_utf8_lossy(d);
        let via = t.lines().find(|l| l.starts_with("Via:")).unwrap_or("");
        let _ = s.send_to(b"SIP/2.0 200 OK\r\nServer: Asterisk PBX 18.1.0\r\n\r\n", if via.contains("rport") { a } else { (a.ip(), 5060).into() });
    });
    udp_on("127.0.0.1:161", |s, _, a| {
        let text = b"Cisco IOS Software, Version 15.2(4)M1\r\nCopyright (c) 1986-2012\r\nCompiled Thu 26-Jul-12";
        let var = der(0x30, &[&b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\0"[..], &der(4, text)].concat());
        let pdu = der(0xa2, &[&b"\x02\x02\x13\x37\x02\x01\0\x02\x01\0"[..], &der(0x30, &var)].concat());
        let _ = s.send_to(&der(0x30, &[&b"\x02\x01\0\x04\x06public"[..], &pdu].concat()), a);
    });
    let r = scan("127.0.0.1", &[9], &["--udp"]);
    assert_eq!(what(&r, 53), ["domain", "ISC BIND", "9.20.32"], "{}", r.out);
    assert_eq!([69, 5060, 5353].map(|p| what(&r, p)[0].clone()), ["tftp", "sip", "mdns"], "{}", r.out);
    assert!(service(&r, 5353)["info"].as_str().unwrap().contains("_ipp._tcp"), "{}", r.out);
    let info = service(&r, 161)["info"].as_str().unwrap().to_string();
    assert!(info.contains("accepted: Cisco IOS Software, Version 15.2(4)M1") && info.contains("Compiled Thu"), "{info}");
}

#[test]
fn deep_scans_ask_snmp_for_more() {
    if !own_network("deep_scans_ask_snmp_for_more", "true") { return; }
    udp_on("127.0.0.1:161", |s, q, a| {
        let Some(id) = q.windows(2).position(|w| w[0] == 0xa0).map(|p| &q[p + 2..p + 4 + usize::from(q[p + 3])]) else { return };
        let vars: Vec<u8> = q.windows(10).filter(|w| w[..8] == [6, 8, 0x2b, 6, 1, 2, 1, 1])
            .flat_map(|w| der(0x30, &[w, &match w[8] { 1 => der(4, b"Linux gw01 5.10.0-8-amd64"), 5 => der(4, b"gw01"), _ => vec![0x81, 0] }].concat())).collect();
        let pdu = der(0xa2, &[id, &[2, 1, 0, 2, 1, 0], &der(0x30, &vars)].concat());
        let _ = s.send_to(&der(0x30, &[&q[2..5], &der(4, b"public"), &pdu].concat()), a);
    });
    let r = scan("127.0.0.1", &[9], &["--udp", "--deep"]);
    let details = service(&r, 161)["details"].to_string();
    assert!(details.contains("gw01"), "{details}\n{}", r.out);
    assert_eq!(titles(&r).iter().filter(|t| t.starts_with("SNMP community")).count(), 1, "{}", r.out);
}

#[test]
fn few_sockets_lose_no_udp_answers() {
    if !own_network("few_sockets_lose_no_udp_answers", "ulimit -n 256") { return; }
    let n = Arc::new(AtomicUsize::new(0));
    for i in 1..=60 {
        let n = n.clone();
        udp_on(&format!("127.0.0.{i}:19"), move |s, _, a| { n.fetch_add(1, Relaxed); let _ = s.send_to(b" !\"#$%&'()*+,-./0123456789\r\n", a); });
    }
    let r = scan("127.0.0.1-60", &[9], &["--udp", "--no-ping", "--no-service"]);
    assert_eq!(open_ports(&r), 60, "{} asked\n{}", n.load(Relaxed), r.out);
}

#[test]
fn names_guessed_from_ports_are_no_findings() {
    if !own_network("names_guessed_from_ports_are_no_findings", "true") { return; }
    let ports = [23, 79, 514, 1099, 2375, 4369, 8009, 11211];
    let l: Vec<_> = ports.iter().map(|p| TcpListener::bind(("127.0.0.1", *p)).unwrap()).collect();
    for s in &l { s.set_nonblocking(true).unwrap(); }
    std::thread::spawn(move || {
        let mut keep = vec![];
        loop {
            for s in &l { match s.accept() { Ok((c, _)) => keep.push(c), Err(e) if e.kind() == ErrorKind::WouldBlock => {} Err(_) => return } }
            pause(5);
        }
    });
    for more in [&[][..], &["--no-service"]] {
        let r = scan("127.0.0.1", &ports, more);
        assert_eq!((open_ports(&r), titles(&r)), (8, vec![]), "{}", r.out);
    }
}

#[test]
fn a_guess_says_so_whatever_else_is_known() {
    if !own_network("a_guess_says_so_whatever_else_is_known", "true") { return; }
    // Closes at once, as a server behind tcpwrappers does.
    let l = TcpListener::bind("127.0.0.1:22").unwrap();
    std::thread::spawn(move || for s in l.incoming() { drop(s); });
    let printer = TcpListener::bind("127.0.0.1:9100").unwrap();
    std::thread::spawn(move || { let mut keep = vec![]; for s in printer.incoming() { keep.push(s); } });
    let r = scan("127.0.0.1", &[22, 9100], &[]);
    for p in [22, 9100] { assert!(service(&r, p)["info"].as_str().unwrap().contains("guessed from the port number"), "{}", r.out); }
}

#[test]
fn a_port_spoofer_is_recognized() {
    // Every port is open and says something different each time.
    let ports: Vec<u16> = (0..400u32).map(|i| banner(b"", move |_| format!("{:x}\n", i.wrapping_mul(2_654_435_761)).into_bytes()).port()).collect();
    let start = Instant::now();
    let r = scan("127.0.0.1", &ports, &[]);
    assert!(r.err.contains("tarpit") || r.out.contains("tarpit"), "{}{}", r.out, r.err);
    assert!(open_ports(&r) == 400 && titles(&r).is_empty() && start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
}

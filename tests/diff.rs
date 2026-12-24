//! `pincer diff`: what counts as a change, and the command line around it.
mod lab;
use lab::*;
use pincer::diff::compare;
use pincer::report::*;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn svc(port: u16, name: &str, version: &str) -> Service {
    Service { port, proto: "tcp".into(), state: "open".into(), name: name.into(), product: name.to_uppercase(), version: version.into(), ..Default::default() }
}

fn hit(url: &str, status: u16, size: u64, words: usize) -> Hit { Hit { input: url.rsplit('/').next().unwrap_or("").into(), url: url.into(), status, size, words, lines: 3, ms: size % 97, redirect: None } }

fn cert(until: &str) -> Cert { Cert { subject: "CN=a".into(), issuer: "CN=ca".into(), names: vec!["a".into(), "b".into()], not_after: until.into(), expired: false, self_signed: false } }

fn base() -> Report {
    let mut r = Report::new("recon", "10.0.0.0/24");
    r.started = "2026-01-01 00:00:00 UTC".into();
    let mut ssh = svc(22, "ssh", "9.6p1");
    ssh.detail("auth", "publickey");
    ssh.detail("uptime", "3 days");
    r.hosts = vec![Host { ip: "10.0.0.1".into(), os: "Linux".into(), names: vec!["a".into()], services: vec![ssh, svc(80, "http", "1.24")], ..Default::default() }, Host { ip: "10.0.0.2".into(), ..Default::default() }];
    r.findings = vec![Finding::new(Severity::Low, "headers", "HSTS is missing", "d", "http://a/"), Finding::new(Severity::Medium, "network", "Telnet is enabled", "", "10.0.0.1:23")];
    let suite = |n: &str, s: &str| TlsCipher { name: n.into(), strength: s.into() };
    r.tls = vec![TlsAudit { target: "a:443".into(), grade: "B".into(), cert: Some(cert("2027")), protocols: vec![TlsProtocol { name: "TLS 1.0".into(), ciphers: vec![suite("RC4", "insecure")] }, TlsProtocol { name: "TLS 1.2".into(), ciphers: vec![suite("AES", "strong")] }] }];
    r.hits = vec![hit("http://a/admin", 403, 100, 10), hit("http://a/old", 200, 5, 1)];
    r.endpoints = vec![Endpoint { url: "http://a/login".into(), kind: "form".into(), method: "POST".into(), params: vec!["user".into(), "pass".into()], status: 200, source: "http://a/".into() }];
    r.records = [("a", "A", "10.0.0.1"), ("a", "TXT", "one"), ("a", "TXT", "two")].map(|(n, k, v)| Record { name: n.into(), kind: k.into(), value: v.into() }).into();
    r
}

fn keys(v: &Value, section: &str, what: &str) -> Vec<String> { v[section][what].as_array().unwrap().iter().map(|e| e["key"].as_str().unwrap().to_string()).collect() }

fn file(name: &str, r: &Report) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    r.save(&p).unwrap();
    p
}

#[test]
fn volatile_fields_and_order_do_not_matter() {
    let old = base();
    let mut new = base();
    (new.started, new.seconds) = ("2026-02-01 00:00:00 UTC".into(), 99.0);
    new.next.push(Step { target: "a".into(), reason: "b".into(), command: "c".into() });
    (new.hosts[0].closed, new.hosts[0].filtered) = (5, 6);
    new.hosts[0].services[0].details[1].value = "4 days".into();
    for h in &mut new.hits { h.ms += 50; h.size += 3; }
    new.endpoints[0].source = "http://a/other".into();
    new.endpoints[0].params.reverse();
    new.findings[0].fix = "New advice".into();
    new.hosts.reverse();
    new.findings.reverse();
    new.records.reverse();
    new.tls[0].protocols.reverse();
    let d = compare(&old, &new);
    assert!(d.is_empty(), "{}", d.text());
    assert_eq!(d.json()["equal"], true);
    assert_eq!(d.json()["notes"], json!([]));
    assert!(d.text().contains("No differences"));
}

#[test]
fn every_kind_of_change_is_found() {
    let old = base();
    let mut new = base();
    new.hosts.remove(1);
    new.hosts.push(Host { ip: "fe80::1".into(), services: vec![svc(443, "https", "")], ..Default::default() });
    let h = &mut new.hosts[0];
    h.os = "Linux 6".into();
    h.names.push("b".into());
    h.services[0].version = "9.9p1".into();
    h.services[0].details[0].value = "publickey, password".into();
    h.services.remove(1);
    h.services.push(svc(8080, "http", ""));
    new.findings[0].severity = Severity::High;
    new.findings[1] = Finding::new(Severity::Critical, "exposure", "Environment file exposed", "", "http://a/.env");
    new.tls[0].grade = "A".into();
    new.tls[0].protocols.remove(0);
    new.tls[0].cert = Some(cert("2028"));
    new.hits = vec![hit("http://a/admin", 200, 900, 80), hit("http://a/new", 200, 1, 1)];
    new.endpoints[0].params.push("token".into());
    new.endpoints.push(Endpoint { url: "http://a/api".into(), kind: "api".into(), method: "GET".into(), ..Default::default() });
    new.records[2].value = "three".into();
    new.records.push(Record { name: "b".into(), kind: "A".into(), value: "10.0.0.9".into() });
    let d = compare(&old, &new);
    let v = d.json();
    assert_eq!((keys(&v, "hosts", "new"), keys(&v, "hosts", "gone"), keys(&v, "hosts", "changed")), (vec!["fe80::1".into()], vec!["10.0.0.2".into()], vec!["10.0.0.1".into()]));
    assert_eq!(v["hosts"]["changed"][0]["fields"], json!({ "system": { "old": "Linux", "new": "Linux 6" }, "names": { "old": ["a"], "new": ["a", "b"] } }));
    assert_eq!((keys(&v, "ports", "new"), keys(&v, "ports", "gone")), (vec!["10.0.0.1:8080/tcp".into(), "[fe80::1]:443/tcp".into()], vec!["10.0.0.1:80/tcp".into()]));
    assert_eq!(v["ports"]["changed"][0]["fields"]["version"], json!({ "old": "9.6p1", "new": "9.9p1" }));
    assert_eq!(v["ports"]["changed"][0]["fields"]["details"]["new"], json!(["auth: publickey, password"]));
    assert_eq!((v["findings"]["new"][0]["severity"].as_str(), v["findings"]["gone"][0]["title"].as_str()), (Some("critical"), Some("Telnet is enabled")));
    assert_eq!(v["findings"]["changed"][0]["fields"], json!({ "severity": { "old": "low", "new": "high" } }));
    let tls = &v["tls"]["changed"][0]["fields"];
    assert_eq!((&tls["grade"]["new"], &tls["protocols"]["new"], &tls["valid_until"]["old"]), (&json!("A"), &json!(["TLS 1.2"]), &json!("2027")));
    assert_eq!((keys(&v, "content", "new"), keys(&v, "content", "gone")), (vec!["http://a/new".into()], vec!["http://a/old".into()]));
    assert_eq!(v["content"]["changed"][0]["fields"]["status"], json!({ "old": "403", "new": "200" }));
    assert_eq!((keys(&v, "endpoints", "new"), keys(&v, "endpoints", "changed")), (vec!["GET http://a/api".into()], vec!["POST http://a/login".into()]));
    // Of two TXT records only the one that is different counts.
    assert_eq!(v["dns"]["changed"], json!([{ "key": "a TXT", "fields": { "value": { "old": "two", "new": "three" } } }]));
    assert_eq!(keys(&v, "dns", "new"), ["b A"]);
    let t = d.text();
    for want in ["+ new    CRITICAL Environment file exposed http://a/.env", "- gone   MEDIUM   Telnet is enabled 10.0.0.1:23", "version: 9.6p1 → 9.9p1", "names: +b", "protocols: -TLS 1.0", "severity: low → high", "value: two → three"] { assert!(t.contains(want), "{want}\n{t}"); }
    // The other way round, new and gone trade places.
    let back = compare(&new, &old).json();
    assert_eq!((&back["summary"]["new"], &back["summary"]["gone"], &back["summary"]["changed"]), (&v["summary"]["gone"], &v["summary"]["new"], &v["summary"]["changed"]));
}

#[test]
fn repeated_entries_are_counted() {
    let (mut old, mut new) = (Report::new("peas", "x"), Report::new("peas", "x"));
    let f = |d: &str| Finding::new(Severity::Info, "cron", "Cron job", d, "/etc/crontab");
    old.findings = vec![f("a"), f("a"), f("b"), f("c")];
    new.findings = vec![f("c"), f("a"), f("d")];
    let v = compare(&old, &new).json();
    assert_eq!(v["summary"], json!({ "new": 0, "gone": 1, "changed": 1 }));
    // The order in which a run found things changes nothing.
    old.findings.reverse();
    new.findings.reverse();
    assert_eq!(compare(&old, &new).json()["findings"], v["findings"]);
    assert!(compare(&old, &old).is_empty());
}

#[test]
fn hostile_reports_cannot_write_to_the_terminal() {
    let mut new = base();
    new.findings.push(Finding { severity: Severity::High, category: "\u{1b}]0;x\u{7}".into(), title: "\u{1b}[2J\u{202e}boo".into(), detail: "\r\nfake line".into(), target: "\u{9b}31m".into(), fix: String::new() });
    new.hosts[0].services[0].version = "1\u{1b}[31m\n2".into();
    (new.tool, new.target, new.version, new.started) = ("\u{9b}2Ja".into(), "\u{9b}2Jb".into(), "\u{1b}c".into(), "\u{9b}1m2".into());
    let d = compare(&base(), &new);
    for t in [d.text(), d.json().to_string()] { assert!(!t.contains(|c: char| c.is_control() && c != '\n' || c == '\u{202e}') && !t.contains("\\u001b"), "{t:?}"); }
}

#[test]
fn command_line() {
    let old = file("diff-old.json", &base());
    let mut r = base();
    r.hosts[0].services[0].version = "9.9p1".into();
    r.tool = "scan".into();
    r.target = "10.0.0.1".into();
    r.interrupted = true;
    let new = file("diff-new.json", &r);
    let (o, n) = (old.to_str().unwrap(), new.to_str().unwrap());
    let go = |args: &[&str]| {
        let x = Command::new(env!("CARGO_BIN_EXE_pincer")).arg("diff").args(args).output().unwrap();
        (x.status.code().unwrap_or(-1), String::from_utf8_lossy(&x.stdout).into_owned(), String::from_utf8_lossy(&x.stderr).into_owned())
    };
    let (code, out, _) = go(&[o, n]);
    assert_eq!(code, 0);
    for want in ["different commands (recon and scan)", "different targets (10.0.0.0/24 and 10.0.0.1)", "new report is partial", "9.6p1 → 9.9p1", "0 new, 0 gone, 1 changed"] { assert!(out.contains(want), "{want}\n{out}"); }
    assert_eq!(go(&[o, n, "--exit-code"]).0, 2);
    assert_eq!(go(&[o, o, "--exit-code"]).0, 0);
    let (code, out, err) = go(&[o, n, "--json", "--exit-code"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, err.as_str(), &v["equal"], v["notes"].as_array().unwrap().len()), (2, "", &json!(false), 3));
    let (code, _, err) = go(&[o, "/does/not/exist.json"]);
    assert_eq!(code, 1);
    assert!(err.contains("cannot read"), "{err}");
    // A reader that goes away early is no reason to crash.
    for extra in [&["--json"][..], &[]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(["diff", o, n]).args(extra).stdout(writer).stderr(Stdio::piped()).output().unwrap();
        assert!(c.status.success() && c.stderr.is_empty(), "{}", String::from_utf8_lossy(&c.stderr));
    }
}

#[test]
fn two_real_scans() {
    let scan = |greeting: &'static [u8], port: u16| {
        let l = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let port = l.local_addr().unwrap().port();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        l.set_nonblocking(true).unwrap();
        let t = std::thread::spawn(move || while !flag.load(std::sync::atomic::Ordering::Relaxed) {
            match l.accept() { Ok((mut s, _)) => { use std::io::Write; let _ = s.write_all(greeting); } Err(_) => std::thread::sleep(std::time::Duration::from_millis(2)) }
        });
        let r = pincer(&["scan", "127.0.0.1", "-p", &port.to_string()]);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        t.join().unwrap();
        assert_eq!(r.code, 0, "{}", r.err);
        (serde_json::from_value::<Report>(r.json).unwrap(), port)
    };
    let (a, port) = scan(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", 0);
    let (b, _) = scan(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", port);
    let (c, _) = scan(b"SSH-2.0-OpenSSH_9.9p1\r\n", port);
    assert!(compare(&a, &b).is_empty(), "{}", compare(&a, &b).text());
    let v = compare(&a, &c).json();
    assert_eq!(v["ports"]["changed"][0]["fields"]["version"], json!({ "old": "9.6p1", "new": "9.9p1" }));
    // 9.9p1 is out of the regreSSHion range, so that hint has to be gone.
    assert_eq!(v["findings"]["gone"].as_array().unwrap().len(), 1);
}

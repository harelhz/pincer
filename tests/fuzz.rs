//! End-to-end tests of `pincer fuzz` against servers that behave as real ones do.
mod lab;
use lab::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Write a file for one test and return its path.
fn file(name: &str, text: impl AsRef<[u8]>) -> String {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("fuzz-{}-{name}", std::process::id()));
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().into()
}
fn inputs(r: &Run) -> Vec<String> { r.json["hits"].as_array().into_iter().flatten().map(|h| h["input"].as_str().unwrap_or("").to_string()).collect() }
/// Read one request head from a raw connection.
fn head(r: &mut impl BufRead) -> Option<String> {
    let mut s = String::new();
    while !s.ends_with("\r\n\r\n") { if r.read_line(&mut s).ok()? == 0 { return None; } }
    Some(s)
}

#[test]
fn no_result_is_lost_to_connections_the_server_closed() {
    let asked = Arc::new(AtomicU32::new(0));
    let n = asked.clone();
    // Closes after one answer without announcing it.
    let addr = tcp(move |mut s| {
        let mut r = BufReader::new(s.try_clone().unwrap());
        let Some(h) = head(&mut r) else { return };
        n.fetch_add(1, Relaxed);
        let body = if h.starts_with("GET /w") { "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage" } else { "HTTP/1.1 404 No\r\nContent-Length: 2\r\n\r\nno" };
        let _ = s.write_all(body.as_bytes());
    });
    let list = file("stale", (0..300).map(|i| format!("w{i}\n")).collect::<String>());
    let r = pincer(&["fuzz", "-u", &format!("http://{addr}/FUZZ"), "-w", &list]);
    assert_eq!(inputs(&r).len(), 300, "{}{}", r.out, r.err);
    assert!(r.out.contains(" 0 errors") && asked.load(Relaxed) <= 700, "{}", r.out);
}

#[test]
fn virtual_hosts_behind_a_server_that_hangs_up_on_others() {
    let addr = tcp(|mut s| {
        let mut r = BufReader::new(s.try_clone().unwrap());
        while let Some(h) = head(&mut r) {
            if !h.contains("Host: dev.box.htb\r\n") { return; }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ndev");
        }
    });
    let r = pincer(&["fuzz", "-u", &format!("http://{addr}"), "-H", "Host: FUZZ.box.htb", "-w", &file("vhost", "www\nmail\ndev\nshop\n")]);
    assert_eq!((r.code, inputs(&r)), (0, vec!["dev".to_string()]), "{}{}", r.out, r.err);
    // The URL is the same for every word, so the row has to name it.
    assert!(r.out.lines().any(|l| l.starts_with("200") && l.contains("[dev]")), "{}", r.out);
}

#[test]
fn paths_reach_the_server_as_written() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let u = http(move |r| { log.lock().unwrap().push(r.path.clone()); resp(if r.path.contains("etc/passwd") { 200 } else { 404 }, "x") });
    let list = file("paths", b"../../etc/passwd\n%2e%2e/%2e%2e/etc/passwd\n..\\win.ini\n#top\na b\nse\xf1or\n");
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &list]);
    assert_eq!(inputs(&r).len(), 2, "{}", r.out);
    let seen = seen.lock().unwrap();
    for p in ["/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/..%5Cwin.ini", "/%23top", "/a%20b", "/se%F1or"] { assert!(seen.iter().any(|s| s == p), "{p} not in {seen:?}"); }
}

#[test]
fn words_may_contain_keywords_and_odd_bytes() {
    let u = http(|r| resp(if matches!(&r.body[..], b"user=PINKY&pin=1234" | b"user=#1&pin=1234") { 200 } else { 403 }, "x"));
    let (users, pins) = (file("users", "bob\nPINKY\n#1\n"), file("pins", "0000\n1234\n"));
    let r = pincer(&["fuzz", "-u", &format!("{u}/login"), "-d", "user=USER&pin=PIN", "-w", &format!("{users}:USER"), "-w", &format!("{pins}:PIN"), "--mc", "200"]);
    let mut got = inputs(&r);
    got.sort();
    assert_eq!(got, ["#1 1234", "PINKY 1234"], "{}", r.out);
}

#[test]
fn modes_and_request_files() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let u = http(move |r| {
        log.lock().unwrap().push(format!("{} {} {} {}", r.method, r.path, r.headers.get("cookie").map_or("", |c| c), String::from_utf8_lossy(&r.body)));
        resp(200, format!("page {}", r.path))
    });
    let take = || std::mem::take(&mut *seen.lock().unwrap());
    let (a, b) = (file("a", "a1\na2\na3\n"), file("b", "b1\nb2\n"));
    let two = [format!("{a}:FUZZ"), format!("{b}:W2")];
    let url = format!("{u}/FUZZ/W2");
    pincer(&["fuzz", "-u", &url, "-w", &two[0], "-w", &two[1], "--mode", "pitchfork", "--no-ac", "-t", "1", "-b", "s=1"]);
    // Random words may begin with an a, too.
    let ours = |p: &String| ["/a1/", "/a2/", "/a3/"].iter().any(|a| p.contains(a));
    let got: Vec<_> = take().into_iter().filter(ours).collect();
    assert_eq!(got, ["GET /a1/b1 s=1 ", "GET /a2/b2 s=1 ", "GET /a3/b1 s=1 "], "the shorter list starts over, as in ffuf");
    pincer(&["fuzz", "-u", &url, "-w", &two[0], "-w", &two[1], "--no-ac"]);
    assert_eq!(take().into_iter().filter(ours).count(), 6);

    let host = u.trim_start_matches("http://");
    let req = file("req", format!("POST /x?id=§1§ HTTP/1.1\r\nHost: {host}\r\nCookie: k=v\r\nContent-Length: 999\r\n\r\nq=§2§\n"));
    let r = pincer(&["fuzz", "--request", &req, "--request-proto", "http", "--mode", "sniper", "-w", &b, "--no-ac"]);
    let got = take();
    for want in ["POST /x?id=b1 k=v q=2", "POST /x?id=b2 k=v q=2", "POST /x?id=1 k=v q=b1", "POST /x?id=1 k=v q=b2"] { assert!(got.iter().any(|g| g == want), "{want} not in {got:?}: {}{}", r.out, r.err); }
}

#[test]
fn answers_that_break_off_are_still_hits() {
    let addr = tcp(|mut s| {
        let mut r = BufReader::new(s.try_clone().unwrap());
        while let Some(h) = head(&mut r) {
            if h.starts_with("GET /backup.zip ") { let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\nPK\x03\x04"); return; }
            let _ = s.write_all(b"HTTP/1.1 404 No\r\nContent-Length: 2\r\n\r\nno");
        }
    });
    let r = pincer(&["fuzz", "-u", &format!("http://{addr}/FUZZ"), "-w", &file("cut", "a\nbackup.zip\nb\n")]);
    assert_eq!(r.json["hits"][0]["size"], 3_000_000, "{}{}", r.out, r.err);
    assert!(r.out.contains("(incomplete)"), "{}", r.out);
}

#[test]
fn automatic_filter_hides_only_the_catch_all_answer() {
    let u = http(|r| match r.path.as_str() {
        "/old" => resp(302, "").with("Location", "/s3cret/"),
        "/users" => resp(200, r#"{"users":["a","b"],"secret":"s3cr3t"}"#),
        p if p.starts_with("/api-") => resp(200, format!(r#"{{"error":"NotFound","path":"{p}"}}"#)),
        "/api" => resp(200, r#"{"debug":true,"db":"mysql://db","a":1}"#),
        _ => resp(302, "").with("Location", "/login"),
    });
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &file("ac", "a\nold\nusers\nzzz\n")]);
    let mut got = inputs(&r);
    got.sort();
    assert_eq!(got, ["old", "users"], "{}", r.out);
    assert!(r.out.contains("hiding answers like those to random words: 302 to /login"), "{}", r.out);
}

#[test]
fn a_random_word_that_finds_something_teaches_nothing() {
    let n = AtomicU32::new(0);
    let u = http(move |r| resp(if n.fetch_add(1, Relaxed) == 0 || r.path == "/real" { 200 } else { 404 }, "<h1>Wiki</h1>"));
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &file("lucky2", "a\nreal\nb\n")]);
    assert_eq!(inputs(&r), ["real"], "{}", r.out);
}

#[test]
fn automatic_filter_copes_with_pages_of_random_size() {
    let n = AtomicU32::new(7);
    let u = http(move |r| {
        let n = n.fetch_add(1, Relaxed).wrapping_mul(2_654_435_761);
        if r.path == "/real" { return resp(200, "<h1>Welcome</h1><p>This is another page that says something else.</p>"); }
        resp(200, format!("<h1>Sorry</h1><p>We found nothing for {}</p><small>{}{}</small>", r.path, n >> (n % 25), " x".repeat(n as usize / 7 % 9)))
    });
    let words: String = (0..1500).map(|i| format!("w{i}\n")).collect();
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &file("random", words + "real\n")]);
    let got = inputs(&r);
    assert!(got.iter().any(|w| w == "real") && got.len() <= 5, "{} hits: {}", got.len(), &r.out[..r.out.len().min(2000)]);
}

#[test]
fn automatic_filter_keeps_up_with_the_server() {
    // The page for "not found" holds a clock that moves on during the run, and in the end a firewall answers instead.
    let n = AtomicU32::new(0);
    let u = http(move |r| {
        let n = n.fetch_add(1, Relaxed);
        match r.path.as_str() {
            "/real" => resp(200, "<h1>Here it is</h1>"),
            _ if n > 1500 => resp(200, "<html><h1>Blocked</h1><p>Your address has sent too many requests to this site.</p></html>"),
            p => resp(200, format!("<html><h1>Oops</h1><p>{p} could not be found</p><small>at 15:{:02}:{:02}</small></html>", n / 600, n / 10 % 60)),
        }
    });
    let mut words: Vec<_> = (0..2500).map(|i| format!("w{i}\n")).collect();
    words.insert(900, "real\n".into());
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &file("clock", words.concat())]);
    let got = inputs(&r);
    // Hits from before the first look at the firewall page may remain, but it must not flood the list.
    assert!(got.iter().any(|w| w == "real") && got.len() <= 80, "{} hits: {}{}", got.len(), &r.out[..r.out.len().min(3000)], r.err);
}

#[test]
fn recursion_does_not_depend_on_what_is_shown() {
    let u = http(|r| match r.path.as_str() {
        "/admin" | "/admin/sub" => resp(301, "").with("Location", &format!("{}/", r.path)),
        "/admin/secret" | "/admin/sub/secret" => resp(200, "found"),
        _ => resp(404, "no"),
    });
    let list = file("rec", "admin\nsub\nsecret\n");
    for opt in [&["--mc", "200"][..], &["--fc", "301"], &[]] {
        let r = pincer(&[&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &list, "-r", "2"], opt].concat());
        let urls: Vec<_> = r.json["hits"].as_array().into_iter().flatten().map(|h| h["url"].as_str().unwrap().replace(&u, "")).collect();
        assert!(urls.iter().any(|x| x == "/admin/secret") && urls.iter().any(|x| x == "/admin/sub/secret"), "{opt:?}: {urls:?}");
    }
}

#[test]
fn compressed_pages_are_matched_unpacked() {
    const ZIPPED: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\x2b\xc9\x48\x55\x28\x48\x2c\x2e\x2e\xcf\x2f\x4a\x51\xc8\x2c\x56\xc8\x28\xcd\x2b\x49\x2d\x32\x02\x00\x79\x1d\xe7\x5d\x17\x00\x00\x00";
    let u = http(|r| if r.path == "/real" { resp(200, ZIPPED).with("Content-Encoding", "gzip") } else { resp(404, "no") });
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &file("gz", "a\nreal\n"), "--mr", "hunter2"]);
    assert_eq!((inputs(&r), r.json["hits"][0]["size"].as_u64()), (vec!["real".to_string()], Some(23)), "{}", r.out);
}

#[test]
fn counts_agree_with_ffuf() {
    // 98 bytes, 21 words and 8 lines is what ffuf prints for this page.
    const PAGE: &str = "<html>\n  <head>\n    <title>A page</title>\n  </head>\n  <body>two   words here</body>\n</html>\n";
    let u = http(|r| resp(200, if r.path == "/x" { PAGE } else { "" }));
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &file("wc", "x\n"), "--no-ac"]);
    let h = &r.json["hits"][0];
    assert_eq!((h["size"].as_u64(), h["words"].as_u64(), h["lines"].as_u64()), (Some(PAGE.len() as u64), Some(PAGE.matches(' ').count() as u64 + 1), Some(PAGE.matches('\n').count() as u64 + 1)));
}

#[test]
fn rate_covers_every_request() {
    let times = Arc::new(Mutex::new(Vec::new()));
    let log = times.clone();
    let u = http(move |_| { log.lock().unwrap().push(Instant::now()); resp(404, "no") });
    pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &file("rate", "a\nb\nc\nd\n"), "-e", "php,txt", "--rate", "20"]);
    let t = times.lock().unwrap();
    let took = t.last().unwrap().duration_since(t[0]);
    assert!(t.len() >= 14 && took >= Duration::from_millis(45) * (t.len() as u32 - 1), "{} requests in {took:?}", t.len());
}

#[test]
fn time_matchers() {
    let u = http(|r| { if r.path == "/slow" { std::thread::sleep(Duration::from_millis(400)); } resp(200, "same") });
    let list = file("time", "a\nslow\nb\n");
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &list, "--no-ac", "--mt", ">300"]);
    assert_eq!(inputs(&r), ["slow"], "{}", r.out);
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &list, "--no-ac", "--ft", ">300"]);
    assert_eq!(inputs(&r).len(), 2, "{}", r.out);
}

#[test]
fn slows_down_when_the_server_asks_for_it() {
    for status in [429, 503] {
        // 40 requests per second, and a refusal for everything above that.
        let tokens = Mutex::new((10.0, Instant::now()));
        let u = http(move |r| {
            let mut t = tokens.lock().unwrap();
            t.0 = (t.0 + t.1.elapsed().as_secs_f64() * 40.0).min(10.0);
            t.1 = Instant::now();
            if t.0 < 1.0 { return resp(status, "slow down"); }
            t.0 -= 1.0;
            resp(if r.path.starts_with("/hit") { 200 } else { 404 }, "x")
        });
        let list = file(&format!("{status}"), (0..40).map(|i| format!("hit{i}\nno{i}\n")).collect::<String>());
        let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &list]);
        assert_eq!(inputs(&r).len(), 40, "{}{}", r.out, r.err);
        assert!(r.out.contains(" 0 errors") && r.err.contains(&format!("answers {status}; slowing down")), "{}{}", r.out, r.err);
    }
}

/// Answers 404, or 200 for `/hit...`, until the other side has had enough. `drop` hangs up instead.
fn hits(mut s: std::net::TcpStream, drop: impl Fn() -> bool) {
    let mut r = BufReader::new(s.try_clone().unwrap());
    while let Some(h) = head(&mut r) {
        if drop() { return; }
        std::thread::sleep(Duration::from_millis(5));
        let _ = s.write_all(if h.starts_with("GET /hit") { b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage" } else { b"HTTP/1.1 404 No\r\nContent-Length: 2\r\n\r\nno" });
    }
}

#[test]
fn servers_that_take_only_a_few_connections() {
    let open = AtomicUsize::new(0);
    let addr = tcp(move |s| {
        if open.fetch_add(1, Relaxed) < 4 { hits(s, || false); }
        open.fetch_sub(1, Relaxed);
    });
    let list = file("few", (0..200).map(|i| format!("hit{i}\nno{i}\n")).collect::<String>());
    let start = Instant::now();
    let r = pincer(&["fuzz", "-u", &format!("http://{addr}/FUZZ"), "-w", &list]);
    assert_eq!(inputs(&r).len(), 200, "{}{}", r.out, r.err);
    assert!(r.out.contains(" 0 errors") && start.elapsed() < Duration::from_secs(25), "{:?} {}{}", start.elapsed(), r.out, r.err);
}

#[test]
fn a_short_outage_loses_nothing_and_the_speed_returns() {
    let (asked, down) = (AtomicU32::new(0), Mutex::new(None));
    let addr = tcp(move |s| hits(s, || {
        if asked.fetch_add(1, Relaxed) < 500 { return false; }
        down.lock().unwrap().get_or_insert_with(Instant::now).elapsed() < Duration::from_millis(1500)
    }));
    let list = file("outage", (0..3000).map(|i| if i % 100 == 0 { format!("hit{i}\n") } else { format!("no{i}\n") }).collect::<String>());
    let start = Instant::now();
    let r = pincer(&["fuzz", "-u", &format!("http://{addr}/FUZZ"), "-w", &list]);
    assert_eq!(inputs(&r).len(), 30, "{}{}", r.out, r.err);
    assert!(r.out.contains(" 0 errors") && start.elapsed() < Duration::from_secs(40), "{:?} {}{}", start.elapsed(), r.out, r.err);
}

#[test]
fn lost_test_requests_do_not_turn_the_filter_off() {
    let asked = AtomicU32::new(0);
    let addr = tcp(move |mut s| {
        let mut r = BufReader::new(s.try_clone().unwrap());
        while let Some(h) = head(&mut r) {
            if asked.fetch_add(1, Relaxed) < 2 { return; }
            let body = if h.starts_with("GET /real ") { "real page here" } else { "Oops" };
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    let r = pincer(&["fuzz", "-u", &format!("http://{addr}/FUZZ"), "-w", &file("lost", "a\nb\nreal\nc\n")]);
    assert_eq!(inputs(&r), ["real"], "{}{}", r.out, r.err);
}

#[test]
fn endless_interim_answers_end_the_run() {
    let addr = tcp(|mut s| while s.write_all(&b"HTTP/1.1 100 Continue\r\n\r\n".repeat(500)).is_ok() {});
    for args in [["fuzz", "-u"], ["web", "--timeout=3"]] {
        let start = Instant::now();
        let r = pincer(&[args[0], args[1], &format!("http://{addr}/")]);
        assert!(r.code == 1 && r.err.contains("interim answers without end") && start.elapsed() < Duration::from_secs(5), "{:?} {}", start.elapsed(), r.err);
    }
}

#[test]
fn redirects_to_dead_hosts_are_still_hits() {
    let u = http(|r| match r.path.as_str() {
        "/dead" => resp(302, "").with("Location", "http://127.0.0.1:1/x"),
        "/ok" => resp(302, "").with("Location", "/end"),
        "/end" => resp(200, "the end"),
        _ => resp(404, "no"),
    });
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &file("dead", "dead\nok\nzzz\n"), "-L", "-t", "1"]);
    let got: Vec<_> = r.json["hits"].as_array().into_iter().flatten().map(|h| (h["status"].as_u64().unwrap(), h["redirect"].as_str().unwrap_or("").replace(&u, ""))).collect();
    assert_eq!(got, [(302, "http://127.0.0.1:1/x".to_string()), (200, "/end".to_string())], "{}{}", r.out, r.err);
}

#[test]
fn slips_in_options() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let u = http(move |r| { log.lock().unwrap().push(r.path.clone()); resp(404, "no") });
    let list = file("slip", "word\n");
    pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &list, "-e", "php, .txt,"]);
    let mut got: Vec<_> = std::mem::take(&mut *seen.lock().unwrap()).into_iter().filter(|p| p.starts_with("/word")).collect();
    got.sort();
    assert_eq!(got, ["/word", "/word.php", "/word.txt"]);
    let r = pincer(&["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &list, "--fc", "300-200"]);
    assert!(r.code != 0 && r.err.contains("300-200 is backwards"), "{}", r.err);
    // Burp files do not say whether it was TLS.
    let req = file("plain", format!("GET /FUZZ HTTP/1.1\r\nHost: {}\r\n\r\n", u.trim_start_matches("http://")));
    let r = pincer(&["fuzz", "--request", &req, "-w", &list]);
    assert!(r.code == 1 && r.err.contains("--request-proto http"), "{}", r.err);
}

#[test]
fn html_report_names_the_word() {
    let u = http(|r| resp(if r.body == b"p=hunter2" { 200 } else { 403 }, "x"));
    let html = file("r.html", "");
    pincer(&["fuzz", "-u", &format!("{u}/login"), "-d", "p=FUZZ", "-w", &file("pw", "a\nhunter2\n"), "--mc", "200", "-o", &html]);
    assert!(std::fs::read_to_string(&html).unwrap().contains("hunter2"));
}

#[test]
fn bad_output_file_is_noticed_before_the_first_request() {
    let n = Arc::new(AtomicU32::new(0));
    let c = n.clone();
    let u = http(move |_| { c.fetch_add(1, Relaxed); resp(404, "") });
    let r = pincer(&["fuzz", "-u", &u, "-o", "/nonexistent/x.json"]);
    assert_eq!((r.code, n.load(Relaxed)), (1, 0), "{}", r.err);
}

/// Press Ctrl-C, but not before the program listens for it: on a busy machine it may take a while to start.
#[cfg(unix)]
fn interrupt(c: &std::process::Child) -> Instant {
    let listens = || match std::fs::read_to_string(format!("/proc/{}/status", c.id())) {
        Ok(s) => s.lines().find_map(|l| l.strip_prefix("SigCgt:")).and_then(|m| u64::from_str_radix(m.trim(), 16).ok()).is_none_or(|m| m & 1 << (libc::SIGINT - 1) != 0),
        Err(_) => true,
    };
    for _ in 0..300 { if listens() { break; } std::thread::sleep(Duration::from_millis(100)); }
    let now = Instant::now();
    unsafe { libc::kill(c.id() as i32, libc::SIGINT); }
    now
}

#[cfg(unix)]
#[test]
fn ctrl_c_and_closed_pipes_keep_the_report() {
    use std::process::{Command, Stdio};
    let u = http(|_| resp(200, "x"));
    let list = file("many", (0..5000).map(|i| format!("{i}\n")).collect::<String>());
    for (pipe, rate) in [(false, "5"), (true, "2000")] {
        let out = file(&format!("stop-{pipe}.json"), "");
        let mut c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(["fuzz", "-u", &format!("{u}/FUZZ"), "-w", &list, "--no-ac", "--rate", rate, "-o", &out])
            .stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let mut b = [0; 1];
        c.stdout.as_mut().unwrap().read_exact(&mut b).unwrap();
        if pipe { drop(c.stdout.take()); }
        std::thread::sleep(Duration::from_millis(900));
        let asked = interrupt(&c);
        let end = c.wait().unwrap();
        assert!(end.success(), "{end:?} after {:?}", asked.elapsed());
        assert!(asked.elapsed() < Duration::from_secs(2), "{:?}", asked.elapsed());
        let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert!(!j["hits"].as_array().unwrap().is_empty() && j["interrupted"] == true, "{j}");
    }
}

#[cfg(unix)]
#[test]
fn ctrl_c_while_waiting() {
    use std::process::{Command, Stdio};
    // For a server that asks for hours of patience, and for words from a pipe that stays silent.
    let u = http(|_| resp(429, "x").with("Retry-After", "99999"));
    let list = file("wait", "a\nb\n");
    for words in [&list[..], "-"] {
        let out = file(if words == "-" { "stdin.json" } else { "patience.json" }, "");
        let mut c = Command::new(env!("CARGO_BIN_EXE_pincer")).args(["fuzz", "-u", &format!("{u}/FUZZ"), "-w", words, "-o", &out])
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        // `wait` would close it.
        let _pipe = c.stdin.take();
        std::thread::sleep(Duration::from_millis(1200));
        let asked = interrupt(&c);
        let end = c.wait().unwrap();
        assert!(end.success(), "{end:?} after {:?}", asked.elapsed());
        assert!(asked.elapsed() < Duration::from_secs(2), "{:?}", asked.elapsed());
        let mut err = String::new();
        c.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        assert!(words == "-" || err.contains("the server answers 429; slowing down") && err.contains("after 60 seconds"), "{err}");
        let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(j["interrupted"], true, "{j}");
    }
}

//! End-to-end tests of `pincer web` against servers that behave as real ones do.
mod lab;
use lab::*;
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

/// `title | detail | target` of every finding, without the address of the server.
fn list(r: &Run, u: &str) -> Vec<String> {
    r.json["findings"].as_array().into_iter().flatten().map(|f| { let s = |k: &str| f[k].as_str().unwrap_or("").replace(u, ""); format!("{} | {} | {}", s("title"), s("detail"), s("target")) }).collect()
}
#[track_caller]
fn has(v: &[String], what: &str) { assert!(v.iter().any(|t| t.contains(what)), "{what} is missing in {v:#?}"); }
#[track_caller]
fn lacks(v: &[String], what: &str) { assert!(!v.iter().any(|t| t.contains(what)), "{what} is in {v:#?}"); }
fn exposures(r: &Run) -> usize { r.json["findings"].as_array().into_iter().flatten().filter(|f| f["category"] == "exposure").count() }

#[test]
fn finds_every_file_although_the_server_closes_connections() {
    const FILES: &[(&str, &str)] = &[("/.env", "DB_PASSWORD=x\n"), ("/.git/HEAD", "ref: refs/heads/main\n"), ("/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\n"), ("/backup.sql", "CREATE TABLE users;"),
        ("/.htpasswd", "admin:$apr1$x$y\n"), ("/server.key", "-----BEGIN PRIVATE KEY-----"), ("/web.config", "<configuration>"), ("/.hg/requires", "share-safe\n")];
    let addr = tcp(|mut s| {
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 { return; }
        let mut h = String::new();
        while !h.ends_with("\r\n\r\n") && h != "\r\n" { if r.read_line(&mut h).unwrap_or(0) == 0 { return; } }
        let path = line.split(' ').nth(1).unwrap_or("");
        let a = FILES.iter().find(|f| f.0 == path).map_or("HTTP/1.1 404 X\r\nContent-Length: 2\r\n\r\nno".into(), |f| format!("HTTP/1.1 200 X\r\nContent-Length: {}\r\n\r\n{}", f.1.len(), f.1));
        let _ = s.write_all(a.as_bytes());
    });
    let r = pincer(&["web", &format!("http://{addr}")]);
    let v = list(&r, &format!("http://{addr}"));
    for (path, _) in FILES { has(&v, &format!("| {path}")); }
    // `next` builds a git-dumper command from exactly this.
    has(&v, "Git repository exposed | HTTP 200, 21 bytes | /.git/HEAD");
    lacks(&v, "Incomplete scan");
}

#[test]
fn servers_that_answer_everything_cause_no_false_alarms() {
    const WORDS: &str = "phpMyAdmin Tomcat Joomla TYPO3 WebLogic JBoss Swagger UI Drupal nexus repository Jenkins script console";
    let spa = http(|_| resp(200, format!("<html><title>{WORDS}</title><div id=\"root\"></div></html>")).with("Content-Type", "text/html"));
    let echo = http(|r| resp(200, format!("<title>{0}</title><p>{0} is missing</p>", r.path)));
    let json = http(|_| resp(200, "[]"));
    let env = http(|_| resp(200, "DB_PASSWORD=x\n[core]\n-----BEGIN PRIVATE KEY-----\n"));
    let login = http(|_| resp(401, "<h1>Apache Tomcat</h1>"));
    // No two pages are the same, and each repeats the path.
    let n = AtomicU32::new(0);
    let blog = http(move |r| {
        let n = n.fetch_add(1, Relaxed);
        let quote = ["time flies", "all is well that ends well", "still waters run deep", "no news is good news", "look before you leap"][n as usize % 5];
        resp(200, format!("<h1>Sorry</h1><p>Nothing at {}</p><q>{quote}</q><i>{}</i>{}", r.path, n * 7919, " x".repeat(n as usize % 9)))
    });
    for u in [spa, echo, json, env, login, blog] {
        let r = pincer(&["web", &u]);
        assert_eq!(exposures(&r), 0, "{}", r.out);
    }
}

#[test]
fn directories_that_answer_everything_cause_no_false_alarms() {
    // The top gives a proper 404, but one directory below it does not.
    let u = http(|r| if r.path.starts_with("/api/") { resp(200, "[]") } else if r.path.starts_with("/app/") { resp(200, "DB_PASSWORD=x\n<title>Index of /app</title>") } else { resp(404, "no") });
    for at in ["/", "/app/"] {
        let v = list(&pincer(&["web", &format!("{u}{at}")]), &u);
        for t in ["Environment", "Jupyter", "Docker"] { lacks(&v, t); }
        assert!(v.iter().filter(|t| t.starts_with("Directory listing")).count() <= 1, "{v:#?}");
    }
}

#[test]
fn real_pages_stand_out_on_such_servers() {
    for echo in [None, Some(false), Some(true)] {
        let u = http(move |r| match (r.path.as_str(), echo) {
            ("/phpmyadmin/", _) => resp(200, "<html>\n<title>phpMyAdmin</title>\n<form>\n<input name=pma_username></form></html>"),
            ("/console", _) => resp(200, "<title>H2 Console</title>\n<p>Welcome to H2, please log in</p>"),
            ("/debug/pprof/", _) => resp(200, "<html>\n<head>\n<title>/debug/pprof/</title>\n</head>\n<table><tr>allocs</tr>\n<tr>heap</tr></table>"),
            (p, _) if p.starts_with("/telescope/") => resp(200, "<html><head><title>Telescope - Laravel</title></head><body><div id=\"telescope\" v-cloak></div></body></html>"),
            (p, Some(true)) => resp(200, format!("<p>Sorry, {p} is missing</p>")),
            (_, Some(false)) => resp(200, "Oops"),
            _ => resp(404, "no"),
        });
        let v = list(&pincer(&["web", &u]), &u);
        for t in ["phpMyAdmin | ", "H2 database console | ", "Go pprof endpoint | ", "Laravel Telescope | "] { has(&v, t); }
    }
}

#[test]
fn judges_the_page_behind_the_redirect() {
    let u = http(|r| match r.path.as_str() {
        "/" => resp(302, "").with("Location", "/login").with("Set-Cookie", "sid=1"),
        "/login" => resp(200, "<title>Grafana</title>").with("Content-Security-Policy", "default-src 'self'").with("Content-Security-Policy", "frame-ancestors 'none'").with("X-Content-Type-Options", "nosniff").with("X-Backend", "10.1.2.3").with("X-Served-By", "10.9.9.9"),
        _ => resp(404, "no"),
    });
    let r = pincer(&["web", &u]);
    let v = list(&r, &u);
    for t in ["Technologies | Grafana", "Cookie sid lacks HttpOnly", "x-backend: 10.1.2.3", "x-served-by: 10.9.9.9"] { has(&v, t); }
    for t in ["No Content-Security-Policy", "Page can be framed", "nosniff", "No HSTS"] { lacks(&v, t); }
    assert!(r.out.contains("302  -> /login"), "{}", r.out);

    let u = http(|r| if r.path == "/" { resp(302, "").with("Location", "http://box.invalid/x") } else { resp(404, "no") });
    let v = list(&pincer(&["web", &u]), &u);
    has(&v, "Start page redirects elsewhere | To http://box.invalid/x. That is another host");
    lacks(&v, "Content-Security-Policy");
    let u = http(|r| if r.path == "/" { resp(302, "").with("Location", "javascript:alert(1)") } else { resp(404, "no") });
    let v = list(&pincer(&["web", &u]), &u);
    has(&v, "Start page redirects elsewhere | To javascript:alert(1). That is no web address.");
    lacks(&v, "/etc/hosts");
}

#[test]
fn checks_go_to_the_place_everything_is_redirected_to() {
    let new = http(|r| if r.path == "/.git/HEAD" { resp(200, "ref: refs/heads/main\n") } else { resp(if r.path == "/" { 200 } else { 404 }, "x") });
    let to = new.clone();
    let old = http(move |r| resp(301, "").with("Location", &format!("{to}{}", r.path)));
    has(&list(&pincer(&["web", &old]), &new), "Git repository exposed | HTTP 200, 21 bytes | /.git/HEAD");
}

#[test]
fn a_target_with_a_path() {
    let robots = (0..60).map(|i| format!("Disallow: /private-area-{i:03}/ # note\n")).collect::<String>();
    let u = http(move |r| match r.path.as_str() {
        "/robots.txt" => resp(200, robots.clone()),
        "/.git/HEAD" => resp(200, "ref: refs/heads/main\n"),
        "/app/.env" => resp(200, "APP_KEY=x\n"),
        "/app" => resp(200, "app"),
        "/private-area-007/" => resp(200, "<title>Index of /private-area-007</title><a href=\"plan.txt\">plan.txt</a>"),
        _ => resp(404, "no"),
    });
    let v = list(&pincer(&["web", &format!("{u}/app")]), &u);
    for t in ["| /.git/HEAD", "Environment file exposed | HTTP 200, 10 bytes, saw \"APP_KEY=\" | /app/.env", "Directory listing | plan.txt | /private-area-007/", "/private-area-007/ (200)"] { has(&v, t); }
    // Nothing is cut from a long list, and comments are no paths.
    for i in 0..60 { has(&v, &format!("/private-area-{i:03}/ (")); }
    lacks(&v, "note");
}

#[test]
fn versions_listings_and_methods() {
    let u = http(|r| match (r.method.as_str(), r.path.as_str()) {
        ("TRACE", _) => resp(200, format!("TRACE / HTTP/1.1\r\nX-Pincer: {}\r\n", r.headers.get("x-pincer").map_or("", |v| v))).with("Content-Type", "message/http"),
        ("OPTIONS", "/") => resp(200, "").with("Allow", "GET,PUT").with("DAV", "1,2"),
        ("PROPFIND", "/") => resp(207, "<D:multistatus><D:response><D:href>/</D:href></D:response></D:multistatus>"),
        (_, "/docs/") => resp(200, "<html><title>Directory Listing For [/docs/]</title><a href=\"/docs/a.war\">a.war</a>"),
        (_, "/uploads/") => resp(200, "<pre>\n<a href=\"shell.php\">shell.php</a>\n</pre>\n"),
        (_, "/") => resp(200, "<p>hi</p>").with("Server", "Apache/2.4.49 (Unix) PHP/8.1.29").with("X-Powered-By", "ASP.NET").with("X-Powered-By", "PHP/5.6.40"),
        _ => resp(404, "no"),
    });
    let v = list(&pincer(&["web", &u]), &u);
    for t in ["TRACE is enabled", "Server advertises write methods | PUT", "WebDAV lists files without a login | PROPFIND returned 1 entries. | /", "Directory listing | a.war | /docs/", "Directory listing | shell.php | /uploads/",
        "Vulnerable Apache version | 2.4.49: path traversal and code execution, CVE-2021-41773", "End-of-life PHP version | "] { has(&v, t); }

    // With WebDAV on the whole site, even paths that do not exist offer methods. One finding is enough for that.
    let u = http(|r| match (r.method.as_str(), r.path.as_str()) {
        ("OPTIONS", "/") => resp(200, "").with("Allow", "GET,DELETE"),
        ("OPTIONS", _) => resp(200, "").with("Allow", "GET,PUT"),
        _ => resp(if r.path == "/" { 200 } else { 404 }, "x"),
    });
    let v = list(&pincer(&["web", &u]), &u);
    has(&v, "Server advertises write methods | DELETE at /; PUT at /webdav/ /dav/ /uploads/. Whether");
    assert_eq!(v.iter().filter(|t| t.contains("write methods")).count(), 1);

    // A debug page repeats the headers of any request, and AmazonS3 is no version.
    let u = http(|r| resp(200, format!("{} {}\n{:?}", r.method, r.path, r.headers)).with("Server", "AmazonS3"));
    let v = list(&pincer(&["web", &u]), &u);
    lacks(&v, "TRACE");
    has(&v, "Server header | AmazonS3");
}

#[test]
fn cors_rules() {
    let test = |rule: fn(&str) -> bool, creds: bool| {
        let u = http(move |r| match r.headers.get("origin").filter(|o| rule(o)) {
            Some(o) => { let a = resp(200, "x").with("Access-Control-Allow-Origin", o); if creds { a.with("Access-Control-Allow-Credentials", "true") } else { a } }
            None => resp(200, "x").with("Access-Control-Allow-Origin", "https://app.example"),
        });
        pincer(&["web", &u]).json["findings"].as_array().unwrap().iter().filter(|f| f["category"] == "cors").map(|f| format!("{} {}", f["severity"].as_str().unwrap(), f["title"].as_str().unwrap())).collect::<Vec<_>>()
    };
    assert_eq!(test(|_| true, true), ["high CORS trusts any origin"]);
    assert_eq!(test(|_| true, false), ["low CORS trusts any origin"]);
    assert_eq!(test(|o| o == "null", true), ["high CORS trusts the origin null"]);
    assert!(test(|_| false, true).is_empty());
}

#[test]
fn gaps_are_reported() {
    // A firewall cuts off some paths, and another one locks the scanner out.
    let addr = tcp(|mut s| {
        let mut r = BufReader::new(s.try_clone().unwrap());
        loop {
            let (mut line, mut h) = (String::new(), String::new());
            if r.read_line(&mut line).unwrap_or(0) == 0 { return; }
            while !h.ends_with("\r\n\r\n") { if r.read_line(&mut h).unwrap_or(0) == 0 { return; } }
            if line.contains(".git") || line.contains(".env") { return; }
            let _ = s.write_all(b"HTTP/1.1 404 X\r\nContent-Length: 2\r\n\r\nno");
        }
    });
    let r = pincer(&["web", &format!("http://{addr}")]);
    has(&list(&r, ""), "Incomplete scan | ");
    assert!(r.err.contains("requests got no answer"), "{}", r.err);
    let n = AtomicU32::new(0);
    let u = http(move |r| if n.fetch_add(1, Relaxed) > 100 { resp(403, "blocked") } else { resp(if r.path == "/" { 200 } else { 404 }, "x") });
    has(&list(&pincer(&["web", &u]), &u), "The scan was probably blocked | At the end the start page answers 403");
}

#[test]
fn servers_that_take_only_a_few_connections() {
    for limit in [1, 4] {
        let open = AtomicUsize::new(0);
        let addr = tcp(move |mut s| {
            let mut r = BufReader::new(s.try_clone().unwrap());
            let welcome = open.fetch_add(1, Relaxed) < limit;
            loop {
                if !welcome { break; }
                let (mut line, mut h) = (String::new(), String::new());
                if r.read_line(&mut line).unwrap_or(0) == 0 { break; }
                while !h.ends_with("\r\n\r\n") && h != "\r\n" { if r.read_line(&mut h).unwrap_or(0) == 0 { break; } }
                let _ = s.write_all(if line.contains(" /.env ") { b"HTTP/1.1 200 X\r\nContent-Length: 14\r\n\r\nDB_PASSWORD=x\n" } else { b"HTTP/1.1 404 X\r\nContent-Length: 2\r\n\r\nno" });
            }
            open.fetch_sub(1, Relaxed);
        });
        let r = pincer(&["web", &format!("http://{addr}")]);
        let v = list(&r, "");
        has(&v, "Environment file exposed");
        lacks(&v, "Incomplete scan");
        assert_ne!(r.json["interrupted"], true, "{}", r.err);
    }
}

#[test]
fn the_first_page_gets_a_second_chance() {
    let n = AtomicU32::new(0);
    let addr = tcp(move |mut s| {
        let mut r = BufReader::new(s.try_clone().unwrap());
        while n.fetch_add(1, Relaxed) > 2 {
            let mut h = String::new();
            while !h.ends_with("\r\n\r\n") { if r.read_line(&mut h).unwrap_or(0) == 0 { return; } }
            let _ = s.write_all(b"HTTP/1.1 404 X\r\nContent-Length: 2\r\n\r\nno");
        }
    });
    let r = pincer(&["web", &format!("http://{addr}")]);
    assert_eq!(r.code, 0, "{}", r.err);
}

#[test]
fn a_target_that_goes_away_leaves_an_interrupted_report() {
    let n = AtomicU32::new(0);
    let addr = tcp(move |mut s| {
        let mut r = BufReader::new(s.try_clone().unwrap());
        while n.fetch_add(1, Relaxed) < 100 {
            let mut h = String::new();
            while !h.ends_with("\r\n\r\n") { if r.read_line(&mut h).unwrap_or(0) == 0 { return; } }
            let _ = s.write_all(b"HTTP/1.1 404 X\r\nContent-Length: 2\r\n\r\nno");
        }
    });
    let start = std::time::Instant::now();
    let r = pincer(&["web", &format!("http://{addr}")]);
    assert!(r.json["interrupted"] == true && r.err.contains("the target no longer answers"), "{}", r.err);
    assert!(start.elapsed().as_secs() < 15, "{:?}", start.elapsed());
}

#[test]
fn a_start_page_that_refuses_is_explained() {
    let u = http(|r| if r.headers.contains_key("authorization") { resp(200, "in") } else { resp(401, "no") });
    has(&list(&pincer(&["web", &u]), &u), "Start page answers 401 | It wants a login");
    lacks(&list(&pincer(&["web", &u, "-H", "Authorization: Basic YTpi"]), &u), "Start page answers");
}

#[test]
fn one_broken_page_does_not_stop_the_scan_and_logout_is_not_visited() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let u = http(move |r| {
        log.lock().unwrap().push(r.path.clone());
        match r.path.as_str() {
            "/robots.txt" => resp(200, "Disallow: /account/logout\nDisallow: /intern/\n"),
            "/metrics" => resp(503, "down").with("Retry-After", "60"),
            "/.env" => resp(200, "DB_PASSWORD=x"),
            p => resp(if p == "/" { 200 } else { 404 }, "x"),
        }
    });
    let start = std::time::Instant::now();
    let r = pincer(&["web", &u]);
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    let v = list(&r, &u);
    for t in ["Environment file exposed", "robots.txt lists paths | /account/logout /intern/ (404)", "1 of "] { has(&v, t); }
    let asked = asked.lock().unwrap();
    assert!(asked.iter().any(|p| p == "/intern/") && !asked.iter().any(|p| p.contains("logout")));
}

#[test]
fn own_checks() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let u = http(move |r| {
        log.lock().unwrap().push(r.path.clone());
        match r.path.as_str() {
            "/internal/health" => resp(200, r#"{"database": "up"}"#),
            "/backoffice/" => resp(200, "<h1>Orders</h1>"),
            "/" => resp(200, "x").with("X-Environment", "Staging"),
            p if p.ends_with("any.html") => resp(200, "<h1>Orders</h1>"),
            _ => resp(404, "no"),
        }
    });
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/checks.toml");
    let v = list(&pincer(&["web", &u, "--checks", example]), &u);
    for t in ["Internal health page is public | HTTP 200, 18 bytes | /internal/health", "Back office without a login", "Staging server"] { has(&v, t); }
    lacks(&v, "Customer export");

    let file = |name: &str, text: &str| { let p = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{}-{name}.toml", std::process::id())); std::fs::write(&p, text).unwrap(); p.to_str().unwrap().to_string() };
    let vague = file("vague", "[[check]]\npath = \"/any.html\"\ntitle = \"Orders\"\nseverity = \"low\"\nbody = \"Orders\"\n");
    let r = pincer(&["web", &u, "--checks", &vague]);
    lacks(&list(&r, &u), "Orders");
    assert!(r.err.contains("also fits a path that does not exist"), "{}", r.err);

    asked.lock().unwrap().clear();
    let r = pincer(&["web", &u, "--checks", &file("bad", "[[check]]\npath = \"/a\"\ntitle = \"Bad one\"\nseverity = \"low\"\nbody = \"(\"\n")]);
    assert!(r.code == 1 && r.err.contains("line 1: check \"Bad one\": body: regex parse error"), "{}", r.err);
    assert!(asked.lock().unwrap().is_empty(), "mistakes show before the first request");
}

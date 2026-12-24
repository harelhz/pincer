mod lab;
use lab::*;

#[test]
fn scan_identifies_services() {
    let ssh = banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", |_| vec![]).port();
    let web = http(|_| resp(200, "<title>Hi</title>").with("Server", "nginx/1.24.0"));
    let web: u16 = web.rsplit(':').next().unwrap().parse().unwrap();
    let r = pincer(&["scan", "127.0.0.1", "-p", &format!("{ssh},{web}")]);
    assert_eq!(r.code, 0, "{}", r.err);
    let s = r.json["hosts"][0]["services"].as_array().unwrap();
    assert_eq!(s.len(), 2, "{}", r.out);
    let of = |p: u16| s.iter().find(|x| x["port"] == p).unwrap();
    assert_eq!((of(ssh)["product"].as_str(), of(ssh)["version"].as_str()), (Some("OpenSSH"), Some("9.6p1")));
    assert_eq!((of(web)["name"].as_str(), of(web)["product"].as_str()), (Some("http"), Some("nginx")));
}

#[test]
fn fuzz_finds_only_real_pages() {
    // Answers 200 to everything and echoes the path, as many frameworks do.
    let u = http(|r| if r.path == "/admin" { resp(200, "the real admin page is here") } else { resp(200, format!("<p>Sorry, {} is missing</p>", r.path)) });
    let r = pincer(&["fuzz", "-u", &u]);
    let hits = r.json["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1, "{}", r.out);
    assert_eq!(hits[0]["input"], "admin");
}

#[test]
fn errors_exit_nonzero_with_a_message() {
    for args in [vec!["scan", "127.0.0.1", "-p", "0"], vec!["fuzz", "-u", "http://127.0.0.1:1"], vec!["web", "http://127.0.0.1:1"]] {
        let r = pincer(&args);
        assert_eq!(r.code, 1, "{args:?}");
        assert!(r.err.contains("error:"), "{args:?}: {}", r.err);
    }
}

/// A site with an exposed repository, a PHP page and a second port that only leads to the first.
#[test]
fn recon_chains_every_stage() {
    let home = r#"<title>Shop</title><a href="/index.php?id=1">item</a><script src="/app.js"></script>"#;
    let main = http(move |r| match r.path.split('?').next().unwrap() {
        "/" => resp(200, home).with("Content-Type", "text/html"),
        "/index.php" => resp(200, "<title>Item</title>one item").with("Content-Type", "text/html"),
        "/login.php" => resp(200, "<title>Login</title>who are you").with("Content-Type", "text/html"),
        "/app.js" => resp(200, "fetch('/api/v1/users')").with("Content-Type", "text/javascript"),
        "/.git/HEAD" => resp(200, "ref: refs/heads/main\n"),
        _ => resp(404, "nothing here"),
    });
    let to = main.clone();
    let old = http(move |r| resp(301, "").with("Location", &format!("{to}{}", r.path)));
    let port = |u: &str| u.rsplit(':').next().unwrap().to_string();
    let (first, second) = (port(&main), port(&old));
    let redis = banner(b"", |q| if q.starts_with(b"INFO") || q.windows(4).any(|w| w == b"INFO") { b"$22\r\nredis_version:7.2.4\r\n\r\n".to_vec() } else { b"-ERR unknown command 'x', with args beginning with: \r\n".to_vec() }).port();

    let r = pincer(&["recon", "127.0.0.1", "-p", &format!("{first},{second},{redis}")]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json["tool"], "recon");
    let found = titles(&r);
    for want in ["Git repository exposed", "Redis accepts unauthenticated commands"] { assert!(found.iter().any(|t| t == want), "{want}\n{found:?}"); }
    let list = |k: &str, f: &str| r.json[k].as_array().unwrap().iter().map(|x| x[f].as_str().unwrap().to_string()).collect::<Vec<_>>();
    // The crawler saw PHP, so the word list is tried with that extension as well.
    assert!(list("hits", "url").contains(&format!("{main}/login.php")), "{:?}", list("hits", "url"));
    assert!(list("endpoints", "url").iter().any(|u| u.ends_with("/api/v1/users")));
    assert!(list("next", "command").contains(&format!("git-dumper {main}/.git/ ./dumped-repo")));
    // Whichever came first, the redirecting site is not checked twice over.
    let checked = r.out.matches("▶ Web checks").count();
    assert!(checked == 1 || (checked == 2 && second < first), "{}", r.out);
    assert!(r.out.contains("Overall risk HIGH"), "{}", r.out);
}

#[test]
fn recon_skips_what_it_is_told_to() {
    let u = http(|r| if r.path == "/" { resp(200, "hello") } else { resp(404, "no") });
    let r = pincer(&["recon", "127.0.0.1", "-p", u.rsplit(':').next().unwrap(), "--skip", "crawl,fuzz"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("▶ Web checks") && !r.out.contains("▶ Crawl") && !r.out.contains("▶ Content discovery"), "{}", r.out);
}

/// searchsploit runs its search terms through a shell of its own, so quotes would not be enough.
#[test]
fn hostile_versions_do_not_reach_the_shell() {
    let mysql = banner(b"\x51\0\0\0\x0a5.7.1$(touch${IFS}pwned)\0\x01\0\0\0abcdefgh\0\xff\xf7\x21\x02\0\xff\x81\x15\0\0\0\0\0\0\0\0\0\0abcdefghijkl\0mysql_native_password\0", |_| vec![]).port();
    let r = pincer(&["recon", "127.0.0.1", "-p", &mysql.to_string()]);
    let search = r.json["next"].as_array().unwrap().iter().filter_map(|s| s["command"].as_str()).find(|c| c.starts_with("searchsploit")).unwrap_or_else(|| panic!("{}", r.out));
    assert!(search.contains("5.7.1") && !search.contains(['$', '(', '`', ';', '{', '"', '\\']), "{search}");
}

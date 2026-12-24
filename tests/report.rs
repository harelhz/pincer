//! Saved reports: every format, hostile input, old files and huge ones.
//! `sample()` fills every field. After a test run its files are in
//! `target/tmp/report-sample.{json,html,md,xml}`.
mod lab;
use lab::*;
use pincer::report::*;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn tmp(name: &str) -> PathBuf { Path::new(env!("CARGO_TARGET_TMPDIR")).join(name) }

fn save(r: &Report, name: &str) -> String {
    let p = tmp(name);
    r.save(&p).unwrap();
    std::fs::read_to_string(&p).unwrap()
}

fn cert(subject: &str, issuer: &str, names: &[&str], not_after: &str, expired: bool) -> Cert {
    Cert { subject: format!("CN={subject}"), issuer: issuer.into(), names: names.iter().map(|n| n.to_string()).collect(), not_after: not_after.into(), expired, self_signed: issuer.is_empty() }
}

fn svc(port: u16, name: &str, product: &str, version: &str, info: &str, details: &[(&str, &str)]) -> Service {
    let mut s = Service { port, proto: "tcp".into(), state: "open".into(), name: name.into(), product: product.into(), version: version.into(), info: info.into(), ..Default::default() };
    for (k, v) in details { s.detail(k, v); }
    s
}

/// A believable engagement that uses every field of the data model.
fn sample() -> Report {
    use Severity::*;
    let mut r = Report::new("recon", "10.20.30.0/28 shop.corp.example");
    r.started = "2026-12-24 09:14:02 UTC".into();
    r.seconds = 252.4172;
    r.interrupted = true;
    let web = cert("shop.corp.example", "C=US, O=Example Trust, CN=Example Trust R3", &["shop.corp.example", "www.shop.corp.example", "api.corp.example", "static.corp.example"], "2027-03-02 23:59:59 +00:00", false);
    let old = cert("legacy.corp.example", "", &["legacy.corp.example"], "2023-06-01 00:00:00 +00:00", true);
    let mut https = svc(443, "https", "nginx", "1.24.0", "Shop | Example Corp", &[("alpn", "h2, http/1.1"), ("methods", "GET, HEAD, POST, OPTIONS")]);
    https.tls = true;
    https.cert = Some(web.clone());
    let mut alt = svc(8443, "https", "Apache Tomcat", "9.0.31", "Legacy portal", &[]);
    alt.tls = true;
    alt.cert = Some(old.clone());
    let mut snmp = svc(161, "snmp", "", "", "community 'public' accepted", &[("sysDescr", "Linux edge01 5.10.0-28-amd64")]);
    snmp.proto = "udp".into();
    r.hosts = vec![
        Host {
            ip: "10.20.30.4".into(), name: Some("shop.corp.example".into()), os: "Linux (Ubuntu 22.04)".into(), names: web.names.clone(), closed: 1187, filtered: 0,
            services: vec![svc(22, "ssh", "OpenSSH", "8.9p1", "Ubuntu-3ubuntu0.6", &[("host_key", "ssh-ed25519 SHA256:3q2+7wQpHh0lqz3Zr0o9cXo1nA5mJrWv7mYtq0GZc1E"), ("auth", "publickey, password")]),
                svc(80, "http", "nginx", "1.24.0", "301 to https://shop.corp.example/", &[]), https, svc(6379, "redis", "Redis", "7.0.11", "no authentication", &[("role", "master"), ("os", "Linux 5.15.0-91-generic x86_64"), ("databases", "db0: 1,204 keys")])],
        },
        Host {
            ip: "10.20.30.5".into(), name: None, os: "Windows Server 2019 Standard 17763".into(), names: vec!["DC01.corp.example".into(), "CORP".into()], closed: 1172, filtered: 9,
            services: vec![svc(53, "domain", "Simple DNS Plus", "", "", &[]), svc(88, "kerberos", "Microsoft Windows Kerberos", "", "", &[("realm", "CORP.EXAMPLE")]),
                svc(389, "ldap", "Microsoft Active Directory LDAP", "", "", &[("base_dn", "DC=corp,DC=example"), ("forest_level", "2016"), ("anonymous", "root DSE only")]),
                svc(445, "microsoft-ds", "Windows Server 2019", "10.0.17763", "SMB 3.1.1", &[("domain", "CORP"), ("signing", "enabled, not required"), ("shares", "ADMIN$, C$, IPC$, NETLOGON, SYSVOL, Public (read)")])],
        },
        Host { ip: "10.20.30.9".into(), name: Some("legacy.corp.example".into()), os: String::new(), names: vec!["legacy.corp.example".into()], closed: 1190, filtered: 0, services: vec![svc(21, "ftp", "vsftpd", "2.3.4", "", &[("anonymous", "yes"), ("files", "backup.zip, notes.txt")]), alt, snmp] },
        Host { ip: "10.20.30.11".into(), closed: 1196, ..Default::default() },
        Host { ip: "10.20.30.12".into(), filtered: 1196, ..Default::default() },
    ];
    let mut add = |s, c: &str, t: &str, d: &str, at: &str, fix: &str| r.findings.push(Finding::new(s, c, t, d, at).fix(fix));
    add(Critical, "network", "vsftpd 2.3.4", "This release was distributed with a backdoor (CVE-2011-2523). The version is a hint; check the package before you act on it.", "10.20.30.9:21", "Replace the package with a current release from the distribution and rebuild the host if the backdoored build was installed.");
    add(Critical, "exposure", "Environment file exposed", "DB_PASSWORD, APP_KEY and 11 more variables", "https://shop.corp.example/.env", "Remove the file from the web root, block dotfiles in the server configuration and rotate every secret in it.");
    add(High, "network", "Redis accepts unauthenticated commands", "INFO answered without a password.", "10.20.30.4:6379", "Set requirepass or ACLs, and bind Redis to localhost or a private network.");
    add(High, "exposure", "Git repository exposed", "HTTP 200, ref: refs/heads/main", "https://shop.corp.example/.git/HEAD", "Deny access to /.git/ and deploy build output instead of a checkout.");
    add(High, "tls", "Certificate has expired", "Valid until 2023-06-01 00:00:00 +00:00", "10.20.30.9:8443", "Renew the certificate and automate the renewal.");
    add(Medium, "network", "SMB signing is not required", "Relayed logins are possible.", "10.20.30.5:445", "Require signing through group policy: Microsoft network server: Digitally sign communications (always).");
    add(Medium, "tls", "TLS 1.0 and 1.1 are enabled", "", "legacy.corp.example:8443", "Allow only TLS 1.2 and 1.3.");
    add(Medium, "cookies", "Session cookie without HttpOnly", "session; path=/; Secure", "https://shop.corp.example/", "Add HttpOnly and SameSite=Lax to the cookie.");
    for (h, d) in [("https://shop.corp.example/", "Browsers may fall back to plain HTTP."), ("https://api.corp.example/", "Browsers may fall back to plain HTTP."), ("https://10.20.30.9:8443/", "Browsers may fall back to plain HTTP.")] {
        add(Low, "headers", "Strict-Transport-Security is missing", d, h, "Send Strict-Transport-Security: max-age=31536000 once all content works over HTTPS.");
    }
    add(Low, "network", "OpenSSH in the regreSSHion range", "CVE-2024-6387 affects 8.5p1 to 9.7p1 unless the distro patched it.", "10.20.30.4:22", "Install the current openssh-server package.");
    for i in 0..9 { add(Info, "disclosure", "Internal host name in a response", &format!("app-{i:02}.internal.corp.example"), &format!("https://shop.corp.example/api/v1/status?node={i}"), ""); }
    add(Info, "disclosure", "robots.txt lists paths", "/admin/ /checkout/ /internal/", "https://shop.corp.example/robots.txt", "");
    let suite = |n: &str, s: &str| TlsCipher { name: n.into(), strength: s.into() };
    r.tls = vec![
        TlsAudit { target: "shop.corp.example:443".into(), grade: "A+".into(), cert: Some(web), protocols: vec![
            TlsProtocol { name: "TLS 1.2".into(), ciphers: vec![suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "strong"), suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "strong")] },
            TlsProtocol { name: "TLS 1.3".into(), ciphers: vec![suite("TLS_AES_256_GCM_SHA384", "strong"), suite("TLS_CHACHA20_POLY1305_SHA256", "strong")] },
        ] },
        TlsAudit { target: "10.20.30.9:8443".into(), grade: "F".into(), cert: Some(old), protocols: vec![
            TlsProtocol { name: "SSLv3".into(), ciphers: vec![suite("TLS_RSA_WITH_RC4_128_SHA", "insecure"), suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "insecure")] },
            TlsProtocol { name: "TLS 1.0".into(), ciphers: vec![suite("TLS_RSA_WITH_AES_128_CBC_SHA", "weak")] },
            TlsProtocol { name: "TLS 1.1".into(), ciphers: vec![] },
            TlsProtocol { name: "TLS 1.2".into(), ciphers: vec![suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "strong"), suite("TLS_RSA_WITH_AES_256_CBC_SHA", "weak")] },
        ] },
        TlsAudit { target: "https://api.corp.example/".into(), grade: "T".into(), cert: Some(cert("api.corp.example", "CN=Example Internal CA", &["api.corp.example"], "2028-01-01 00:00:00 +00:00", false)), protocols: vec![] },
    ];
    let site = "https://shop.corp.example";
    let point = |url: &str, kind: &str, method: &str, params: &[&str], status, source: &str| Endpoint {
        url: format!("{site}{url}"), kind: kind.into(), method: method.into(), params: params.iter().map(|p| p.to_string()).collect(), status, source: format!("{site}{source}"),
    };
    r.endpoints = vec![
        point("/", "page", "GET", &[], 200, "/"), point("/search?q=shoes", "page", "GET", &["q", "sort", "page"], 200, "/"), point("/account", "page", "GET", &[], 302, "/"),
        point("/login", "form", "POST", &["username", "password", "csrf_token", "remember"], 200, "/account"), point("/newsletter", "form", "POST", &["email"], 0, "/"),
        point("/api/v1/products/{id}", "api", "GET", &["id", "currency"], 0, "/static/app.3f9c1.js"), point("/api/v1/orders", "api", "POST", &["items", "coupon", "address_id"], 401, "/static/app.3f9c1.js"),
        point("/static/app.3f9c1.js", "script", "GET", &[], 200, "/"), point("/media/catalog-2026.pdf", "file", "GET", &[], 200, "/search?q=shoes"),
        Endpoint { url: "https://cdn.example.net/analytics.js".into(), kind: "external".into(), method: "GET".into(), params: vec![], status: 0, source: format!("{site}/") },
    ];
    for (i, (p, status, size, to)) in [("admin", 302, 154, "/login?next=/admin/"), (".env", 200, 612, ""), (".git/HEAD", 200, 23, ""), ("api", 401, 44, ""), ("backup", 403, 153, ""), ("images", 301, 162, "https://shop.corp.example/images/"), ("robots.txt", 200, 96, ""), ("server-status", 403, 153, ""), ("status", 500, 2714, ""), ("uploads", 301, 162, "https://shop.corp.example/uploads/")].into_iter().enumerate() {
        r.hits.push(Hit { input: p.into(), url: format!("{site}/{p}"), status, size, words: 7 + i * 13 % 40, lines: 1 + i * 7 % 12, ms: 18 + (i as u64 * 37) % 60, redirect: (!to.is_empty()).then(|| to.into()) });
    }
    r.records = [("corp.example", "A", "10.20.30.4"), ("corp.example", "MX", "10 mail.corp.example"), ("corp.example", "TXT", "v=spf1 include:_spf.example.net ~all"), ("corp.example", "NS", "dc01.corp.example"), ("shop.corp.example", "CNAME", "corp.example"), ("_ldap._tcp.dc._msdcs.corp.example", "SRV", "0 100 389 dc01.corp.example")]
        .map(|(n, k, v)| Record { name: n.into(), kind: k.into(), value: v.into() }).into();
    r.next = [("shop.corp.example:443", "Rebuild the source code from the exposed repository", "git-dumper https://shop.corp.example/.git/ ./dumped-repo"),
        ("10.20.30.4:6379", "Look around in Redis", "redis-cli -h 10.20.30.4 -p 6379 INFO"),
        ("10.20.30.5:445", "List SMB shares without credentials", "smbclient -N -L //10.20.30.5 -p 445"),
        ("10.20.30.5", "The host uses these names, so add them before browsing", "echo '10.20.30.5 dc01.corp.example corp.example' | sudo tee -a /etc/hosts")]
        .map(|(t, why, c)| Step { target: t.into(), reason: why.into(), command: c.into() }).into();
    r
}

/// The sample with every string replaced by `bad`, and with numbers at their limits.
fn hostile(bad: &str) -> Report {
    fn walk(v: &mut serde_json::Value, bad: &str) {
        match v {
            serde_json::Value::String(s) => *s = bad.into(),
            serde_json::Value::Array(a) => a.iter_mut().for_each(|v| walk(v, bad)),
            serde_json::Value::Object(o) => o.iter_mut().filter(|(k, _)| *k != "severity").for_each(|(_, v)| walk(v, bad)),
            _ => {}
        }
    }
    let mut v = serde_json::to_value(sample()).unwrap();
    walk(&mut v, bad);
    let mut r: Report = serde_json::from_value(v).unwrap();
    r.seconds = f64::MAX;
    for h in &mut r.hits { (h.status, h.size, h.words, h.lines, h.ms) = (u16::MAX, u64::MAX, usize::MAX, usize::MAX, u64::MAX); }
    for h in &mut r.hosts { (h.closed, h.filtered) = (usize::MAX, usize::MAX); }
    r
}

const ATTACKS: &[&str] = &[
    "<script>pwn()</script>", "\"><img src=x onerror=pwn()>", "' onmouseover='pwn()' x='", "javascript:pwn()", "JaVaScRiPt://x/%0apwn()", "data:text/html,<script>pwn()</script>",
    "https://evil.example/\" onclick=\"pwn()", "http://evil.example/'><svg/onload=pwn()>", "https://evil.example/?a=1&b=<b>|`x`", "</style><script>pwn()</script>", "</title><script>pwn()</script>",
    "<!--", "-->", "]]>", "<![CDATA[<x>]]>", "</code></pre><iframe src=//evil.example>", "&lt;script&gt;", "&#x3c;script&#x3e;", "\u{202e}\u{0}\u{1b}[31mx\u{fffe}\r\n\u{2028}y", "\u{fffd}\u{10ffff}", "| a | b |\n|---|---|", "`x` ``y`` ```", "\n```\n# owned\n",
    "![x](https://evil.example/x.png)", "[x](javascript:pwn())", "<https://evil.example>", "www.evil.example", "@everyone #1 a@evil.example", "\\", "\\|", "*_~$", " ", "",
];

/// A strict reader for the page: every tag and attribute must be one that the generator writes.
fn check_html(h: &str) -> Vec<(String, String)> {
    const TAGS: &[&str] = &["html", "head", "meta", "title", "link", "style", "script", "body", "svg", "symbol", "path", "use", "g", "text", "header", "div", "b", "span", "button", "h1", "h2", "h3", "dl", "dt", "dd",
        "form", "input", "kbd", "select", "option", "output", "nav", "a", "main", "section", "p", "ul", "ol", "li", "figure", "figcaption", "article", "table", "caption", "thead", "tbody", "tr", "th", "td", "code", "pre", "details", "summary", "footer"];
    const ATTRS: &[&str] = &["lang", "charset", "http-equiv", "content", "name", "rel", "href", "width", "height", "class", "id", "viewBox", "fill", "fill-rule", "stroke", "stroke-width", "stroke-linecap", "d", "aria-hidden", "aria-label",
        "aria-labelledby", "aria-pressed", "aria-expanded", "aria-controls", "aria-keyshortcuts", "aria-live", "role", "type", "placeholder", "autocomplete", "spellcheck", "hidden", "value", "scope", "colspan", "rowspan", "tabindex", "target",
        "title", "x", "y", "data-n", "data-sev", "data-cat", "data-at", "data-group", "data-key", "data-part", "data-each", "data-list", "data-kind"];
    let (mut rest, mut links, mut open) = (h, vec![], vec![]);
    while let Some(i) = rest.find('<') {
        assert!(!rest[..i].contains('>'), "stray > in {:?}", &rest[..i]);
        rest = &rest[i + 1..];
        if let Some(r) = rest.strip_prefix("!doctype html>") { rest = r; continue; }
        if let Some(r) = rest.strip_prefix('/') {
            let (name, r) = r.split_once('>').unwrap();
            assert_eq!(open.pop().as_deref(), Some(name), "tags are not balanced");
            rest = r;
            continue;
        }
        let end = rest.find([' ', '>', '/']).unwrap();
        let name = &rest[..end];
        assert!(TAGS.contains(&name), "unexpected tag <{name}>");
        rest = &rest[end..];
        let closed = loop {
            rest = rest.trim_start();
            if let Some(r) = rest.strip_prefix("/>") { rest = r; break true; }
            if let Some(r) = rest.strip_prefix('>') { rest = r; break false; }
            let end = rest.find(['=', ' ', '>']).unwrap();
            let key = &rest[..end];
            assert!(ATTRS.contains(&key), "unexpected attribute {key:?} in <{name}>");
            rest = &rest[end..];
            let Some(r) = rest.strip_prefix("=\"") else { continue };
            let (value, r) = r.split_once('"').unwrap();
            assert!(!value.contains('<') || name == "meta", "raw < in {key}={value:?}");
            if key == "href" { links.push((name.to_string(), value.to_string())); }
            rest = r;
        };
        if name == "script" || name == "style" {
            rest = &rest[rest.find(&format!("</{name}>")).unwrap()..];
        }
        if !closed && !["meta", "link", "input"].contains(&name) { open.push(name.to_string()); }
    }
    assert!(open.is_empty(), "left open: {open:?}");
    links
}

#[test]
fn json_round_trips_every_field() {
    for r in [sample(), hostile("x\u{0}\"\\\u{1f980}"), Report { seconds: 3.141_592_653_000_000_4, ..sample() }, Report::new("dns", "a.b")] {
        let p = tmp("report-round.json");
        r.save(&p).unwrap();
        assert_eq!(Report::load(&p).unwrap(), r);
    }
    // The sample is only useful if it leaves nothing at its default.
    let v = serde_json::to_value(sample()).unwrap();
    let empty: Vec<_> = v.as_object().unwrap().iter().filter(|(_, v)| v.as_array().is_some_and(Vec::is_empty)).collect();
    assert_eq!((v.as_object().unwrap().len(), empty.len()), (13, 0));
}

#[test]
fn old_and_foreign_files() {
    let p = tmp("report-old.json");
    // What 0.1 wrote: no names, no details, no fix, none of the later lists.
    std::fs::write(&p, "\u{feff}{\"tool\":\"scan\",\"target\":\"10.0.0.1\",\"started\":\"2025-01-01 00:00:00 UTC\",\"seconds\":1,\
        \"hosts\":[{\"ip\":\"10.0.0.1\",\"name\":null,\"closed\":3,\"filtered\":0,\"services\":[{\"port\":22,\"proto\":\"tcp\",\"state\":\"open\",\"name\":\"ssh\",\"product\":\"OpenSSH\",\"version\":\"9.6p1\",\"info\":\"\",\"tls\":false}]}],\
        \"findings\":[{\"severity\":\"high\",\"category\":\"network\",\"title\":\"t\",\"detail\":\"d\",\"target\":\"10.0.0.1:22\"}],\
        \"hits\":[{\"input\":\"a\",\"url\":\"http://a/a\",\"status\":200,\"size\":1,\"words\":1,\"lines\":1,\"ms\":1}],\"records\":[]}").unwrap();
    let r = Report::load(&p).unwrap();
    assert_eq!((r.hosts[0].services[0].version.as_str(), r.findings[0].severity, r.hits[0].status, r.interrupted), ("9.6p1", Severity::High, 200, false));
    for ext in ["html", "md", "xml", "json"] { save(&r, &format!("report-old-out.{ext}")); }
    for bad in ["", "[]", "{}", "{\"results\":[],\"config\":{}}", "{\"tool\":\"scan\"", "<nmaprun>"] {
        std::fs::write(&p, bad).unwrap();
        let e = format!("{:#}", Report::load(&p).unwrap_err());
        assert!(e.contains("not a pincer JSON report"), "{bad:?}: {e}");
    }
}

#[test]
fn html_has_everything_and_is_well_formed() {
    let r = sample();
    let h = save(&r, "report-sample.html");
    check_html(&h);
    for want in ["10.20.30.0/28 shop.corp.example", "2026-12-24 09:14:02 UTC", "4 min 12 s", "Critical risk", "stopped early", "Windows Server 2019 Standard 17763", "DC01.corp.example", "A+", "TLS_RSA_WITH_RC4_128_SHA",
        "csrf_token", "/.git/HEAD", "_ldap._tcp.dc._msdcs.corp.example", "smbclient -N -L //10.20.30.5 -p 445", "rotate every secret", "2023-06-01"] {
        assert!(h.contains(want), "{want}");
    }
    let calm = save(&Report::new("web", "https://a.example"), "report-empty.html");
    check_html(&calm);
    assert!(calm.contains("No findings") && !calm.contains("class=\"bar"));
}

#[test]
fn page_loads_nothing_from_elsewhere() {
    let h = save(&sample(), "report-self.html");
    let policy = h.split("Content-Security-Policy\" content=\"").nth(1).unwrap().split('"').next().unwrap();
    assert!(policy.starts_with("default-src 'none'; script-src 'sha256-") && !policy.contains("unsafe") && !policy.contains("http"), "{policy}");
    for bad in ["@import", "url(", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "fetch(", "XMLHttpRequest", " style=\"", " src=\""] { assert!(!h.contains(bad), "{bad}"); }
    // The hashes must be what a browser computes from the file.
    for (tag, rule) in [("script", "script-src"), ("style", "style-src")] {
        let body = h.split(&format!("<{tag}>")).nth(1).unwrap().split(&format!("</{tag}>")).next().unwrap();
        let f = tmp(&format!("report-{tag}.txt"));
        std::fs::write(&f, body).unwrap();
        let Ok(o) = Command::new("openssl").args(["dgst", "-sha256", "-binary"]).arg(&f).output() else { eprintln!("no openssl, skipped"); return };
        use std::io::Write;
        let mut c = Command::new("openssl").args(["base64", "-A"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(&o.stdout).unwrap();
        let sum = String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap();
        assert!(policy.contains(&format!("{rule} 'sha256-{sum}'")), "{tag}: {sum}");
    }
}

#[test]
fn hostile_strings_stay_inert() {
    let normal: BTreeSet<_> = check_html(&save(&sample(), "report-normal.html")).into_iter().filter(|(_, l)| !l.starts_with("http")).collect();
    for (i, bad) in ATTACKS.iter().enumerate() {
        let r = hostile(bad);
        for (tag, link) in check_html(&save(&r, &format!("report-hostile-{i}.html"))) {
            let ours = normal.contains(&(tag.clone(), link.clone())) || link.strip_prefix("#f").is_some_and(|n| n.parse::<u32>().is_ok());
            assert!(ours || tag == "a" && (link.starts_with("https://") || link.starts_with("http://")), "{bad:?} made <{tag} href={link:?}>");
        }
        // No format may let through characters that hide or reorder text.
        for ext in ["html", "md", "xml"] {
            let t = save(&r, &format!("report-hostile-{i}.{ext}"));
            assert!(!t.contains(|c: char| c.is_control() && c != '\n' || c == '\u{202e}' || c == '\u{2028}'), "{ext} {bad:?}");
        }
    }
}

/// Validate with xmllint against nmap's own DTD, where both are installed.
#[test]
fn xml_is_valid_nmap_output() {
    let files: Vec<PathBuf> = std::iter::once(("report-sample.xml".to_string(), sample())).chain(ATTACKS.iter().enumerate().map(|(i, a)| (format!("report-hostile-x{i}.xml"), hostile(a))))
        .chain([("report-empty.xml".to_string(), Report::new("web", "https://a.example"))]).map(|(n, r)| { save(&r, &n); tmp(&n) }).collect();
    let x = std::fs::read_to_string(&files[0]).unwrap();
    for want in ["<service name=\"http\" product=\"nginx\" version=\"1.24.0\" extrainfo=\"Shop | Example Corp\" tunnel=\"ssl\" method=\"probed\" conf=\"10\"/>", "start=\"1798103642\"", "<finished time=\"1798103894\"",
        "<address addr=\"10.20.30.4\" addrtype=\"ipv4\"/>", "id=\"pincer-findings\"", "exit=\"error\"", "up=\"4\" down=\"1\" total=\"5\""] { assert!(x.contains(want), "{want}\n{x}"); }
    let dtd = "/usr/share/nmap/nmap.dtd";
    if !Path::new(dtd).exists() || Command::new("xmllint").arg("--version").output().is_err() { eprintln!("no xmllint or nmap.dtd, skipped"); return; }
    let o = Command::new("xmllint").args(["--noout", "--nonet", "--dtdvalid", dtd]).args(&files).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn markdown_is_inert() {
    let m = save(&sample(), "report-sample.md");
    for want in ["# pincer recon report: `10.20.30.0/28 shop.corp.example`", "> [!WARNING]", "### Critical: Environment file exposed", "| 22/tcp | open | ssh | OpenSSH 8.9p1 |", "```sh\nredis-cli -h 10.20.30.4 -p 6379 INFO\n```", "`TLS_RSA_WITH_RC4_128_SHA` | **insecure**"] {
        assert!(m.contains(want), "{want}\n{m}");
    }
    // Every table keeps its number of columns, whatever is in the cells.
    for bad in ATTACKS {
        let t = save(&hostile(bad), "report-hostile.md");
        let mut cols = None;
        for l in t.lines() {
            if !l.starts_with('|') { cols = None; continue; }
            let n = l.matches('|').count();
            assert_eq!(*cols.get_or_insert(n), n, "{bad:?}: {l}");
        }
    }
}

#[test]
fn saving_replaces_in_one_step() {
    let dir = tmp("report-save");
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("r.json");
    std::fs::write(&f, "old").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A reader that has the old file open keeps it: the new report is another file.
        let before = std::fs::metadata(&f).unwrap().ino();
        let link = dir.join("link.json");
        let _ = std::os::unix::fs::symlink("r.json", &link);
        sample().save(&link).unwrap();
        let m = std::fs::metadata(&f).unwrap();
        assert_ne!(m.ino(), before);
        assert_eq!(m.mode() & 0o777, 0o600);
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        // Without write access to the directory the results still have to land somewhere.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let r = Report::new("scan", "second").save(&f);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        r.unwrap();
        assert_eq!(Report::load(&f).unwrap().target, "second");
    }
    sample().save(&f).unwrap();
    assert_eq!(Report::load(&f).unwrap(), sample());
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(sample().save(&dir.join("no/such/dir/r.json")).is_err());
    assert!(sample().save(&dir.join("r.txt")).is_err());
}

#[test]
fn huge_reports_are_quick() {
    let mut r = sample();
    r.target = "huge.example".into();
    for i in 0..5000 {
        let s = Severity::ALL[(i * i + i / 7) % 5];
        r.findings.push(Finding::new(s, ["web", "network", "tls", "files"][i % 4], format!("Generated issue number {i}"), "Something to look at, with a sentence of explanation.", format!("https://huge.example/{i}")).fix("Do the right thing."));
    }
    for i in 0..20_000 { r.hits.push(Hit { input: format!("w{i}"), url: format!("https://huge.example/dir{}/w{i}", i % 50), status: [200, 301, 403, 404, 500][i % 5], size: (i * 7919 % 100_000) as u64, words: i % 977, lines: i % 83, ms: (i % 211) as u64, redirect: None }); }
    let t = std::time::Instant::now();
    for ext in ["html", "md", "xml", "json"] { r.save(&tmp(&format!("report-huge.{ext}"))).unwrap(); }
    assert!(t.elapsed().as_secs() < 10, "{:?}", t.elapsed());
    check_html(&std::fs::read_to_string(tmp("report-huge.html")).unwrap());
}

#[test]
fn command_line_converts_reports() {
    save(&sample(), "report-cli.json");
    let (j, h, m, x) = (tmp("report-cli.json"), tmp("report-cli.HTML"), tmp("report-cli.md"), tmp("report-cli.xml"));
    let s = |p: &PathBuf| p.to_str().unwrap().to_string();
    let r = pincer(&["report", &s(&j), "-o", &s(&h), "-o", &s(&m), "-o", &s(&x)]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json, serde_json::to_value(sample()).unwrap());
    assert!(std::fs::read_to_string(&h).unwrap().starts_with("<!doctype html>"));
    assert!(std::fs::read_to_string(&x).unwrap().starts_with("<?xml"));
    // A live scan, all the way to the page.
    let port = banner(b"SSH-2.0-OpenSSH_9.6p1 <b>x</b>\r\n", |_| vec![]).port().to_string();
    let r = pincer(&["scan", "127.0.0.1", "-p", &port, "-o", &s(&h), "-o", &s(&x)]);
    assert_eq!(r.code, 0, "{}", r.err);
    let page = std::fs::read_to_string(&h).unwrap();
    check_html(&page);
    assert!(page.contains("OpenSSH") && page.contains(&format!("{port}<span>/tcp</span>")));
}

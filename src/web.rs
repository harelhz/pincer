//! nikto-style web server scanner.
use crate::net::{self, ClientOpts, Page, fetch};
use crate::report::{
    Finding, Report,
    Severity::{self, *},
    ver,
};
use crate::ui;
use crate::web_checks::{CHECKS, DIRS, TECH};
use anyhow::{Context, Result};
use regex::bytes::Regex;
use reqwest::{Client, Method, RequestBuilder, Url};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

const CAP: usize = 256 * 1024;

#[derive(clap::Args, Clone, Debug)]
pub struct WebArgs {
    /// Target URL
    pub url: String,
    /// Concurrent requests
    #[arg(short, long, default_value_t = 24)]
    pub threads: usize,
    /// Request timeout in seconds
    #[arg(long, default_value_t = 8)]
    pub timeout: u64,
    /// Extra header "Name: value" (repeatable)
    #[arg(short = 'H', long)]
    pub header: Vec<String>,
    /// Proxy, e.g. http://127.0.0.1:8080
    #[arg(short = 'x', long)]
    pub proxy: Option<String>,
}

#[derive(Clone)]
struct Ctx {
    http: Client,
    base: Url,
    headers: Arc<Vec<(String, String)>>,
}
impl Ctx {
    fn req(&self, m: Method, path: &str) -> RequestBuilder {
        let url = format!("{}{path}", self.base.as_str().trim_end_matches('/'));
        self.headers
            .iter()
            .fold(self.http.request(m, url), |r, (k, v)| r.header(k, v))
    }
}

pub async fn run(a: &WebArgs) -> Result<Report> {
    let started = Instant::now();
    let raw = if a.url.contains("://") {
        a.url.clone()
    } else {
        format!("http://{}", a.url)
    };
    let mut base = Url::parse(&raw).context("bad URL")?;
    base.set_query(None);
    base.set_fragment(None);
    let http = net::client(ClientOpts {
        timeout: Duration::from_secs(a.timeout),
        pool: a.threads,
        proxy: a.proxy.as_deref(),
        follow: false,
    })?;
    let cx = Ctx {
        http,
        base: base.clone(),
        headers: Arc::new(net::parse_headers(&a.header)?),
    };
    let mut rep = Report::new("web", base.as_str());

    let root = fetch(cx.req(Method::GET, "/"), CAP)
        .await
        .with_context(|| format!("cannot reach {base}"))?;
    let mut out = passive(&base, &root);
    let pb = ui::bar((CHECKS.len() + DIRS.len()) as u64, "web checks");
    let (paths, dirs, methods, cors, robots, error) = tokio::join!(
        known_paths(&cx, a.threads, &pb),
        listings(&cx, &pb),
        methods(&cx),
        cors(&cx),
        robots(&cx),
        error_page(&cx)
    );
    pb.finish_and_clear();
    for v in [paths, dirs, methods, cors, robots, error] {
        out.extend(v);
    }

    let mut seen = BTreeSet::new();
    out.retain(|f| seen.insert((f.title.clone(), f.target.clone())));
    rep.findings = out;
    rep.sort();
    ui::section(&ui::clean(base.as_str()));
    println!(
        "{}",
        ui::dim(&format!(
            "{} {} {}",
            root.status,
            ui::clean(&root.header("server")),
            root.title()
        ))
    );
    for f in &rep.findings {
        println!("{}", f.show());
    }
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    ui::info(&format!("{} in {:.2}s", rep.summary(), rep.seconds));
    Ok(rep)
}

fn passive(base: &Url, p: &Page) -> Vec<Finding> {
    let mut out = Vec::new();
    let https = base.scheme() == "https";
    let mut add = |s: Severity, c: &str, t: &str, d: &str| out.push(Finding::new(s, c, t, d, ""));

    let csp = p.header("content-security-policy");
    if csp.is_empty() {
        add(
            Low,
            "headers",
            "No Content-Security-Policy",
            "Injected scripts are not restricted by the browser.",
        );
    } else if csp.contains("'unsafe-inline'") && !csp.contains("nonce-") && !csp.contains("sha256-")
    {
        add(Low, "headers", "CSP allows 'unsafe-inline'", &csp);
    }
    if p.header("x-frame-options").is_empty() && !csp.contains("frame-ancestors") {
        add(
            Low,
            "headers",
            "Page can be framed",
            "No X-Frame-Options or frame-ancestors (clickjacking).",
        );
    }
    if !p
        .header("x-content-type-options")
        .eq_ignore_ascii_case("nosniff")
    {
        add(Low, "headers", "No X-Content-Type-Options: nosniff", "");
    }
    if p.header("referrer-policy").is_empty() {
        add(Info, "headers", "No Referrer-Policy", "");
    }
    if https && p.header("strict-transport-security").is_empty() {
        add(
            Low,
            "headers",
            "No HSTS header",
            "Browsers may be downgraded to HTTP.",
        );
    }
    if !https {
        let to_https = p.header("location").starts_with("https://");
        if !to_https {
            add(
                Low,
                "transport",
                "Served over plain HTTP",
                "No redirect to HTTPS.",
            );
        }
    }

    let server = p.header("server");
    if !server.is_empty() {
        let has_ver = !ver(&server).is_empty();
        add(
            if has_ver { Low } else { Info },
            "disclosure",
            if has_ver {
                "Server header reveals version"
            } else {
                "Server header"
            },
            &server,
        );
        if let Some(v) = server
            .split("Apache/")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            && matches!(v, "2.4.49" | "2.4.50")
        {
            add(
                Critical,
                "version",
                "Vulnerable Apache version",
                "Path traversal, CVE-2021-41773 / CVE-2021-42013.",
            );
        }
    }
    for h in [
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ] {
        let v = p.header(h);
        if v.is_empty() {
            continue;
        }
        add(Low, "disclosure", &format!("{h} header"), &v);
        if let Some(php) = v.split("PHP/").nth(1)
            && ver(php) < vec![8, 1]
        {
            add(Medium, "version", "End-of-life PHP version", php);
        }
    }
    static_ip(p, &mut add);

    for c in p.headers.get_all("set-cookie") {
        let c = String::from_utf8_lossy(c.as_bytes()).into_owned();
        let name = c.split('=').next().unwrap_or("").to_string();
        let attrs: Vec<String> = c
            .split(';')
            .skip(1)
            .map(|x| x.trim().to_lowercase())
            .collect();
        let mut miss = Vec::new();
        if !attrs.iter().any(|x| x == "httponly") {
            miss.push("HttpOnly");
        }
        if https && !attrs.iter().any(|x| x == "secure") {
            miss.push("Secure");
        }
        if !attrs.iter().any(|x| x.starts_with("samesite")) {
            miss.push("SameSite");
        }
        if !miss.is_empty() {
            add(
                Low,
                "cookies",
                &format!("Cookie {name} lacks {}", miss.join(", ")),
                "",
            );
        }
    }

    let mut tech = BTreeSet::new();
    for (name, place, re) in TECH {
        let hay = if *place == "body" {
            p.text()
        } else {
            p.headers
                .get_all(*place)
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                .collect::<Vec<_>>()
                .join("\n")
        };
        if !hay.is_empty() && regex::Regex::new(re).unwrap().is_match(&hay) {
            tech.insert(*name);
        }
    }
    if !tech.is_empty() {
        add(
            Info,
            "tech",
            "Technologies",
            &tech.into_iter().collect::<Vec<_>>().join(", "),
        );
    }

    if let Some(c) = &p.cert {
        if c.expired {
            add(Medium, "tls", "Certificate has expired", &c.not_after);
        }
        if c.self_signed {
            add(Low, "tls", "Self-signed certificate", &c.subject);
        }
        if !c.names.is_empty() {
            add(Info, "tls", "Certificate names", &c.names.join(", "));
        }
    }
    out
}

fn static_ip(p: &Page, add: &mut impl FnMut(Severity, &str, &str, &str)) {
    let re = regex::Regex::new(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b").unwrap();
    for (k, v) in &p.headers {
        if let Some(m) = re.find(&String::from_utf8_lossy(v.as_bytes())) {
            add(
                Low,
                "disclosure",
                "Internal IP address in a header",
                &format!("{k}: {}", m.as_str()),
            );
        }
    }
}

async fn known_paths(cx: &Ctx, threads: usize, pb: &indicatif::ProgressBar) -> Vec<Finding> {
    let sem = Arc::new(tokio::sync::Semaphore::new(threads.max(1)));
    // If a random path "matches" a pattern, that pattern means nothing on this server.
    let junk = format!("/{:016x}", fastrand::u64(..));
    let soft = fetch(cx.req(Method::GET, &junk), CAP).await.ok();
    let soft = Arc::new(soft.filter(|p| p.status == 200).map(|p| p.body));
    let mut set = tokio::task::JoinSet::new();
    for &(path, sev, title, pat) in CHECKS {
        let (cx, sem, pb, soft) = (cx.clone(), sem.clone(), pb.clone(), soft.clone());
        set.spawn(async move {
            let _p = sem.acquire().await;
            let r = fetch(cx.req(Method::GET, path), CAP).await;
            pb.inc(1);
            let p = r.ok()?;
            let re = Regex::new(pat).expect(pat);
            // The Tomcat manager and WordPress XML-RPC announce themselves with 401 and 405.
            let ok = p.status == 200
                || (p.status == 401 && path == "/manager/html")
                || (p.status == 405 && path == "/xmlrpc.php");
            if !ok || !re.is_match(&p.body) {
                return None;
            }
            if let Some(b) = soft.as_ref() {
                // A catch-all page may echo the path, so the path itself is no evidence.
                let echo = Regex::new(&format!("(?i){}", regex::escape(path.trim_matches('/'))))
                    .expect("escaped");
                if re.is_match(b) || !re.is_match(&echo.replace_all(&p.body, &b""[..])) {
                    return None;
                }
            }
            let url = format!("{}{path}", cx.base.as_str().trim_end_matches('/'));
            Some(Finding::new(
                sev,
                "exposure",
                title,
                format!("HTTP {}, {} bytes", p.status, p.size),
                url,
            ))
        });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        out.extend(r.ok().flatten());
    }
    out.sort_by(|a, b| a.target.cmp(&b.target));
    out
}

async fn listings(cx: &Ctx, pb: &indicatif::ProgressBar) -> Vec<Finding> {
    let re = Regex::new(r"(?i)<title>(Index of /|Directory listing for /)|\[To Parent Directory\]")
        .unwrap();
    let mut out = Vec::new();
    for d in DIRS {
        if let Ok(p) = fetch(cx.req(Method::GET, d), CAP).await
            && p.status == 200
            && re.is_match(&p.body)
        {
            out.push(Finding::new(
                Medium,
                "exposure",
                "Directory listing",
                "",
                format!("{}{d}", cx.base.as_str().trim_end_matches('/')),
            ));
        }
        pb.inc(1);
    }
    out
}

async fn methods(cx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Ok(p) = fetch(cx.req(Method::OPTIONS, "/"), CAP).await {
        let allow = p.header("allow") + "," + &p.header("public");
        let risky: BTreeSet<_> = allow
            .split(',')
            .map(str::trim)
            .filter(|m| {
                matches!(
                    *m,
                    "PUT" | "DELETE" | "PROPFIND" | "MKCOL" | "MOVE" | "COPY"
                )
            })
            .collect();
        if !risky.is_empty() {
            out.push(Finding::new(
                Low,
                "methods",
                "Server advertises write methods",
                risky.into_iter().collect::<Vec<_>>().join(", "),
                "",
            ));
        }
    }
    let mark = format!("{:016x}", fastrand::u64(..));
    if let Ok(p) = fetch(cx.req(Method::TRACE, "/").header("X-Pincer", &mark), CAP).await
        && p.status == 200
        && p.text().contains(&mark)
    {
        out.push(Finding::new(
            Low,
            "methods",
            "TRACE is enabled",
            "Requests are echoed back (cross-site tracing).",
            "",
        ));
    }
    out
}

async fn cors(cx: &Ctx) -> Vec<Finding> {
    let origin = "https://pincer-cors-test.example";
    let Ok(p) = fetch(cx.req(Method::GET, "/").header("Origin", origin), CAP).await else {
        return vec![];
    };
    let creds = p.header("access-control-allow-credentials") == "true";
    if p.header("access-control-allow-origin") != origin {
        return vec![];
    }
    vec![Finding::new(
        if creds { High } else { Low },
        "cors",
        "CORS trusts any origin",
        if creds {
            "Any site can read responses with the visitor's cookies."
        } else {
            "The Origin header is reflected, without credentials."
        },
        "",
    )]
}

async fn robots(cx: &Ctx) -> Vec<Finding> {
    let Ok(p) = fetch(cx.req(Method::GET, "/robots.txt"), CAP).await else {
        return vec![];
    };
    if p.status != 200 {
        return vec![];
    }
    let text = p.text();
    let paths: BTreeSet<_> = text
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("disallow"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty() && *v != "/")
        .collect();
    if paths.is_empty() {
        return vec![];
    }
    vec![Finding::new(
        Info,
        "disclosure",
        "robots.txt lists paths",
        paths.into_iter().collect::<Vec<_>>().join(" "),
        "",
    )]
}

async fn error_page(cx: &Ctx) -> Vec<Finding> {
    let re = Regex::new(r"(?i)(Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|Whoops, looks like|DEBUG = True|Stack trace:|Microsoft \.NET Framework Version)").unwrap();
    let Ok(p) = fetch(cx.req(Method::GET, "/%27%22%3E%5B%5D%7B%7D?id[]=%00"), CAP).await else {
        return vec![];
    };
    re.find(&p.body)
        .map(|m| {
            Finding::new(
                Medium,
                "disclosure",
                "Error pages leak internals",
                String::from_utf8_lossy(m.as_bytes()),
                "",
            )
        })
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn patterns_compile() {
        for c in super::CHECKS {
            regex::bytes::Regex::new(c.3).expect(c.0);
        }
        for t in super::TECH {
            regex::Regex::new(t.2).expect(t.0);
        }
    }
}

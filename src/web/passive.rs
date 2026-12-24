//! What the start page tells by itself: headers, cookies, certificate, technologies.
use super::{Hop, Out, Techs, Visit, known, note};
use crate::http::Page;
use crate::report::{Finding, Severity::*};
use regex::Regex;
use std::sync::LazyLock;

macro_rules! re { ($name:ident, $re:expr) => { static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($re).unwrap()); }; }
re!(VERSION, r"/\d|\d+\.\d");
re!(PRIVATE_IP, r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b");
re!(PASSWORD, r#"(?i)<input[^>]+type\s*=\s*["']?password"#);
re!(HTTP_FORM, r#"(?i)<form[^>]+action\s*=\s*["']?http://"#);
re!(META_CSP, r#"(?is)<meta\s[^>]*http-equiv\s*=\s*["']?content-security-policy["'\s][^>]*>"#);
re!(CONTENT, r#"(?is)\scontent\s*=\s*(?:"([^"]*)"|'([^']*)')"#);
re!(DEFAULT_PAGE, r"(?i)<title>\s*(Welcome to nginx|Apache2? .*Default Page|Test Page for |HTTP Server Test Page|IIS Windows|IIS\d|Welcome to CentOS|Welcome to XAMPP|Apache Tomcat/|Welcome to OpenResty|Welcome to Caddy)|<h1>It works!</h1>");
re!(SESSION, r"(?i)sess|sid|auth|token|jwt|login|remember|identity");
re!(YEAR, r"\b(?:19|20)\d\d\b");

/// Findings for the start page, and the optional hardening it lacks.
pub fn judge(v: &Visit, today: &str, techs: &mut Techs) -> (Vec<Finding>, Vec<&'static str>) {
    let mut missing = Vec::new();
    let Some(last) = v.hops.last() else { return (vec![], missing) };
    let mut out = Out { list: vec![], at: if v.hops.len() > 1 { &last.url } else { "" } };
    let (p, https) = (&last.page, last.to.tls);
    let text = p.text();

    if let Some((url, why)) = &v.away {
        out.add(Info, "redirect", "Start page redirects elsewhere", format!("To {url}. {why}"), "");
    } else if (200..300).contains(&p.status) {
        // Servers often add headers to successful answers only, so an error page says nothing about them.
        security_headers(p, &text, https, &mut out, &mut missing);
    } else if let Some(hint) = refusal(p.status, &text) {
        out.add(Info, "scan", format!("Start page answers {}", p.status), hint, "");
    }
    if !https && v.away.is_none() { out.add(Low, "transport", "Served over plain HTTP", "No redirect to HTTPS.", "Serve the site over HTTPS and redirect all plain requests there."); }
    if PASSWORD.is_match(&text) {
        if !https { out.add(Medium, "transport", "Login form over plain HTTP", "Passwords can be read on the way.", "Serve the login page and its target over HTTPS only."); }
        else if HTTP_FORM.is_match(&text) { out.add(Medium, "transport", "Page with a login posts a form to plain HTTP", "", "Use https:// in the form's action."); }
    }
    if DEFAULT_PAGE.is_match(&text) { out.add(Info, "disclosure", "Default page of the web server", p.title(), "Remove it if nothing is meant to be served here."); }

    disclosure(&v.hops, &mut out);
    cookies(&v.hops, today, &mut out, &mut missing);

    let mut edge: Vec<&str> = Vec::new();
    for h in &v.hops {
        for (k, val) in &h.page.headers {
            let val = String::from_utf8_lossy(val.as_bytes());
            note(techs, known::tech(k.as_str(), &val));
            edge.extend(known::edge(k.as_str(), &val));
        }
    }
    note(techs, known::tech("body", &text));
    edge.extend(known::edge("body", &text));
    edge.sort_unstable();
    edge.dedup();
    if !edge.is_empty() { out.add(Info, "tech", "Behind a CDN, load balancer or WAF", edge.join(", ") + ". It may block or change some of the checks.", ""); }

    if let Some(c) = v.hops.iter().rev().find_map(|h| h.page.cert.as_ref()) {
        if c.expired { out.add(Medium, "tls", "Certificate has expired", &c.not_after, "Renew the certificate and automate its renewal."); }
        if c.self_signed { out.add(Low, "tls", "Self-signed certificate", &c.subject, "Use a certificate of a CA that the clients trust."); }
        if !c.names.is_empty() { out.add(Info, "tls", "Certificate names", c.names.join(", "), ""); }
    }
    (out.list, missing)
}

/// Why a start page with this status may leave the other checks with little to see.
fn refusal(status: u16, text: &str) -> Option<&'static str> {
    Some(match status {
        400 if ["HTTPS port", "SSL-enabled server port", "to an HTTPS server"].iter().any(|t| text.contains(t)) => "This port wants TLS, so scan it with https://",
        401 => "It wants a login, so most of the site was not checked. Give one with -H \"Authorization: ...\" or http://user:password@host/",
        403 => "It refuses the scanner or all visitors. If a browser gets in, copy its headers with -H.",
        429 | 500..=599 => "The site is out of order or turns the scanner away, so the other checks say little. Scan it again later.",
        _ => return None,
    })
}

fn security_headers(p: &Page, text: &str, https: bool, out: &mut Out, missing: &mut Vec<&'static str>) {
    let kind = p.header("content-type").to_lowercase();
    // Scripts and frames only matter for pages.
    if !p.body.is_empty() && (kind.contains("html") || kind.is_empty() && text.trim_start().starts_with('<')) {
        let sent = policies(&p.all("content-security-policy"));
        let mut all = sent.clone();
        for m in META_CSP.find_iter(text) {
            if let Some(c) = CONTENT.captures(m.as_str()) { all.extend(policies(&[c.iter().skip(1).flatten().next().map_or("", |m| m.as_str()).to_string()])); }
        }
        const FIX: &str = "Send a policy that names the sources of scripts, e.g. script-src 'self', with nonces for inline scripts.";
        // Browsers enforce every policy, so one that is strict is enough.
        if all.is_empty() {
            if p.header("content-security-policy-report-only").is_empty() { out.add(Low, "headers", "No Content-Security-Policy", "Injected scripts are not restricted by the browser.", FIX); }
            else { out.add(Low, "headers", "Content-Security-Policy only reports", "It is sent as report-only, so nothing is blocked.", "Send it as Content-Security-Policy once the reports are clean."); }
        } else if all.iter().all(|p| p.scripts().is_none()) { out.add(Low, "headers", "Content-Security-Policy does not restrict scripts", "It has neither script-src nor default-src.", FIX); }
        else if all.iter().all(Policy::inline) { out.add(Low, "headers", "CSP allows 'unsafe-inline'", format!("script sources: {}", all.iter().filter_map(Policy::scripts).map(|s| s.join(" ")).collect::<Vec<_>>().join(" | ")), FIX); }
        else if all.iter().all(Policy::anywhere) { out.add(Low, "headers", "CSP allows scripts from any host", format!("script sources: {}", all.iter().filter_map(Policy::scripts).map(|s| s.join(" ")).collect::<Vec<_>>().join(" | ")), FIX); }

        let frame = p.all("x-frame-options").join(",").to_lowercase();
        // A policy in the page itself cannot forbid framing.
        if !sent.iter().any(|p| p.get("frame-ancestors").is_some()) && !frame.split(',').any(|f| matches!(f.trim(), "deny" | "sameorigin")) {
            let why = if frame.is_empty() { "No X-Frame-Options or frame-ancestors (clickjacking)." } else { "Browsers ignore this value of X-Frame-Options (clickjacking)." };
            out.add(Low, "headers", "Page can be framed", why, "Send Content-Security-Policy: frame-ancestors 'self'.");
        }
        for (h, name) in [("referrer-policy", "Referrer-Policy"), ("permissions-policy", "Permissions-Policy"), ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy"), ("cross-origin-resource-policy", "Cross-Origin-Resource-Policy")] {
            if p.header(h).is_empty() { missing.push(name); }
        }
    }
    if !p.body.is_empty() && !p.all("x-content-type-options").iter().any(|v| v.split(',').next().is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"))) {
        out.add(Low, "headers", "No X-Content-Type-Options: nosniff", "Browsers may guess that a file is a script.", "Send X-Content-Type-Options: nosniff with every answer.");
    }
    if https {
        const FIX: &str = "Send Strict-Transport-Security: max-age=31536000 once all of the site works over HTTPS.";
        let age = p.header("strict-transport-security").to_lowercase().split(';').find_map(|d| d.trim().strip_prefix("max-age")?.trim_start().strip_prefix('=')?.trim().trim_matches('"').parse::<u64>().ok());
        match age {
            None => out.add(Low, "headers", "No HSTS header", "Browsers may be downgraded to HTTP.", FIX),
            Some(0) => out.add(Low, "headers", "No HSTS header", "max-age=0 turns it off.", FIX),
            Some(s) if s < 2_592_000 => out.add(Info, "headers", "HSTS period is short", format!("{} days", s / 86_400), FIX),
            Some(_) => {}
        }
    }
}

/// One Content-Security-Policy: directives with their sources, all in lower case.
#[derive(Clone)]
struct Policy(Vec<(String, Vec<String>)>);

fn policies(values: &[String]) -> Vec<Policy> {
    values.iter().flat_map(|v| v.split(',')).map(|p| Policy(p.split(';').filter_map(|d| {
        let mut w = d.split_whitespace().map(str::to_lowercase);
        Some((w.next()?, w.collect()))
    }).collect())).filter(|p| !p.0.is_empty()).collect()
}

impl Policy {
    // If a directive is repeated, the first one counts.
    fn get(&self, name: &str) -> Option<&Vec<String>> { self.0.iter().find(|(n, _)| n == name).map(|(_, s)| s) }
    fn scripts(&self) -> Option<&Vec<String>> { self.get("script-src-elem").or(self.get("script-src")).or(self.get("default-src")) }
    fn inline(&self) -> bool {
        self.scripts().is_none_or(|s| s.iter().any(|x| x == "'unsafe-inline'") && !s.iter().any(|x| x.starts_with("'nonce-") || x.starts_with("'sha") || x == "'strict-dynamic'"))
    }
    fn anywhere(&self) -> bool { self.scripts().is_none_or(|s| s.iter().any(|x| matches!(x.as_str(), "*" | "http:" | "https:" | "data:")) && !s.iter().any(|x| x == "'strict-dynamic'")) }
}

fn disclosure(hops: &[Hop], out: &mut Out) {
    const FIX: &str = "Turn the banner off (ServerTokens Prod, server_tokens off, expose_php = Off), and keep the software up to date.";
    let mut seen = std::collections::BTreeSet::new();
    for h in hops {
        for (k, v) in &h.page.headers {
            let (k, v) = (k.as_str(), String::from_utf8_lossy(v.as_bytes()));
            let banner = matches!(k, "server" | "x-powered-by" | "x-aspnet-version" | "x-aspnetmvc-version" | "x-generator" | "x-runtime-version" | "x-drupal-cache-version");
            if banner && !v.trim().is_empty() && seen.insert(format!("{k}: {v}")) {
                let versioned = VERSION.is_match(&v) || k.contains("version");
                let title = match (k, versioned) { ("server", true) => "Server header reveals version".to_string(), ("server", false) => "Server header".into(), _ => format!("{k} header") };
                out.add(if versioned { Low } else { Info }, "disclosure", title, &v, if versioned { FIX } else { "" });
            }
            // Version numbers can look like addresses.
            if banner { continue; }
            for m in PRIVATE_IP.find_iter(&v) {
                if m.as_str() != h.to.host && m.as_str().split('.').all(|n| n.parse::<u8>().is_ok()) && seen.insert(format!("{k} {}", m.as_str())) {
                    out.add(Low, "disclosure", "Internal IP address in a header", format!("{k}: {}", m.as_str()), "Remove the header at the proxy, or use names in it.");
                }
            }
        }
    }
}

struct Cookie { name: String, value: String, attrs: Vec<(String, String)> }

fn cookie(line: &str) -> Cookie {
    let pair = |s: &str| { let (k, v) = s.split_once('=').unwrap_or((s, "")); (k.trim().to_string(), v.trim().to_string()) };
    let mut parts = line.split(';').map(pair);
    let (name, value) = parts.next().unwrap_or_default();
    // Browsers look at the name of an attribute only: `Secure=true` is as good as `Secure`.
    Cookie { name, value, attrs: parts.map(|(k, v)| (k.to_lowercase(), v)).collect() }
}

impl Cookie {
    fn get(&self, attr: &str) -> Option<&str> { self.attrs.iter().rev().find(|(k, _)| k == attr).map(|(_, v)| v.as_str()) }
    /// An empty or expired cookie deletes an old one, so its flags do not matter.
    fn deleted(&self, today: &str) -> bool {
        self.value.trim_matches('"').is_empty() || match self.get("max-age") {
            Some(n) => n.starts_with('-') || n == "0",
            None => self.get("expires").and_then(|e| YEAR.find(e)).is_some_and(|y| y.as_str() < today.get(..4).unwrap_or_default()),
        }
    }
}

fn cookies(hops: &[Hop], today: &str, out: &mut Out, missing: &mut Vec<&'static str>) {
    let mut done = std::collections::HashSet::new();
    for (h, line) in hops.iter().flat_map(|h| h.page.all("set-cookie").into_iter().map(move |l| (h, l))) {
        let c = cookie(&line);
        if c.deleted(today) || !done.insert(c.name.clone()) { continue; }
        let (secure, csrf) = (c.get("secure").is_some(), c.name.to_lowercase().contains("csrf") || c.name.to_lowercase().contains("xsrf"));
        let host_ok = secure && c.get("path") == Some("/") && c.get("domain").is_none();
        let lower = c.name.to_lowercase();
        if lower.starts_with("__host-") && !host_ok || lower.starts_with("__secure-") && !secure {
            out.add(Low, "cookies", format!("Cookie {} breaks the rules of its prefix", c.name), "Browsers refuse it: __Secure- needs Secure, and __Host- needs Secure, Path=/ and no Domain.", "Set the attributes that the prefix asks for.");
            continue;
        }
        let mut lacks = Vec::new();
        // Scripts have to read a CSRF token.
        if !csrf && c.get("httponly").is_none() { lacks.push("HttpOnly"); }
        if h.to.tls && !secure { lacks.push("Secure"); }
        if c.get("samesite").is_none() { lacks.push("SameSite"); }
        let session = SESSION.is_match(&c.name) && !csrf;
        if !lacks.is_empty() {
            // Without SameSite browsers use Lax, so that alone is no weakness.
            let sev = if session && lacks != ["SameSite"] { Low } else { Info };
            out.add(sev, "cookies", format!("Cookie {} lacks {}", c.name, lacks.join(", ")), "", "Set HttpOnly, Secure and SameSite on every cookie that scripts do not need.");
        } else if session && h.to.tls && host_ok && !lower.starts_with("__") && !missing.contains(&"__Host- prefix for the session cookie") { missing.push("__Host- prefix for the session cookie"); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::raw::Origin;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    fn hop(tls: bool, status: u16, headers: &[(&str, &str)], body: &str) -> Hop {
        let mut h = HeaderMap::new();
        for (k, v) in headers { h.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap()); }
        let to = Origin { tls, host: "10.10.10.5".into(), port: if tls { 443 } else { 80 } };
        Hop { url: to.url() + "/", to, page: Page { status, headers: h, body: body.into(), size: body.len() as u64, cert: None } }
    }
    fn titles(v: Vec<Hop>) -> Vec<String> {
        judge(&Visit { hops: v, away: None }, "2026-12-24", &mut Techs::new()).0.into_iter().map(|f| if f.detail.is_empty() { f.title } else { format!("{}: {}", f.title, f.detail) }).collect()
    }
    fn has(tls: bool, headers: &[(&str, &str)], body: &str, what: &str) -> bool { titles(vec![hop(tls, 200, headers, body)]).iter().any(|t| t.contains(what)) }
    const PAGE: &str = "<html><title>x</title></html>";

    #[test]
    fn a_hardened_site_is_quiet() {
        let good = [("content-security-policy", "default-src 'self'; frame-ancestors 'none'"), ("x-content-type-options", "nosniff"), ("strict-transport-security", "max-age=63072000; includeSubDomains"),
            ("server", "nginx"), ("set-cookie", "sid=1; Path=/; Secure; HttpOnly; SameSite=Lax")];
        let v = Visit { hops: vec![hop(true, 200, &good, PAGE)], away: None };
        let (list, missing) = judge(&v, "2026-12-24", &mut Techs::new());
        assert!(list.iter().all(|f| f.severity == Info), "{list:?}");
        assert_eq!(missing, ["Referrer-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "__Host- prefix for the session cookie"]);
    }

    #[test]
    fn content_security_policy() {
        let csp = |list: &[&str], what: &str| has(true, &list.iter().map(|v| ("content-security-policy", *v)).collect::<Vec<_>>(), PAGE, what);
        assert!(csp(&[], "No Content-Security-Policy") && csp(&["script-src 'self' 'unsafe-inline'"], "unsafe-inline") && csp(&["Script-Src https:"], "from any host"));
        assert!(csp(&["frame-ancestors 'none'"], "does not restrict scripts") && !csp(&["default-src 'self'", "frame-ancestors 'none'"], "framed"));
        // The second, stricter policy still blocks inline scripts.
        assert!(!csp(&["script-src 'unsafe-inline'", "script-src 'self'"], "unsafe-inline") && !csp(&["script-src 'unsafe-inline' 'nonce-abc'"], "unsafe-inline"));
        assert!(!has(true, &[], r#"<html><meta http-equiv="Content-Security-Policy" content="default-src 'self'">"#, "No Content-Security-Policy"));
        assert!(has(true, &[("content-security-policy-report-only", "default-src 'self'")], PAGE, "only reports"));
        assert!(!has(true, &[("content-type", "application/json")], "{}", "Content-Security-Policy"));
        assert!(has(true, &[("x-frame-options", "ALLOW-FROM https://a.example")], PAGE, "framed") && !has(true, &[("x-frame-options", "SAMEORIGIN")], PAGE, "framed"));
        assert!(has(true, &[("strict-transport-security", "max-age=0")], PAGE, "No HSTS") && !has(false, &[], PAGE, "HSTS"));
    }

    #[test]
    fn cookie_flags() {
        let c = |v: &str, what: &str| has(true, &[("set-cookie", v)], PAGE, what);
        assert!(!c("sid=1; Secure=true; HttpOnly=true; SameSite=Lax", "Cookie") && c("sid=1", "Cookie sid lacks HttpOnly, Secure, SameSite"));
        for gone in ["sid=; Path=/", "sid=x; Max-Age=0", "sid=deleted; Expires=Thu, 01-Jan-1970 00:00:01 GMT"] { assert!(!c(gone, "Cookie"), "{gone}"); }
        assert!(c("sid=1; Expires=Thu, 24 Dec 2027 00:00:00 GMT", "lacks") && !c("XSRF-TOKEN=1; Secure; SameSite=Lax", "Cookie"));
        assert!(c("__Host-sid=1; Secure; HttpOnly; Path=/; Domain=a.example", "breaks the rules") && !c("__Host-sid=1; Secure; HttpOnly; SameSite=Lax; Path=/", "Cookie"));
    }

    #[test]
    fn banners_and_addresses() {
        assert!(has(false, &[("server", "AmazonS3")], PAGE, "Server header: AmazonS3") && has(false, &[("server", "Apache/2.4.6")], PAGE, "reveals version"));
        assert!(!has(false, &[("location", "http://10.10.10.5/login")], PAGE, "Internal IP"), "the scanned address is no leak");
        let ips = titles(vec![hop(false, 200, &[("x-backend", "10.1.2.3"), ("x-served-by", "10.9.9.9, 192.168.1.1")], PAGE)]);
        assert_eq!(ips.iter().filter(|t| t.starts_with("Internal IP")).count(), 3);
        assert!(!has(false, &[("x-id", "10.999.1.1")], PAGE, "Internal IP"));
        let mut t = Techs::new();
        judge(&Visit { hops: vec![hop(false, 200, &[("x-powered-by", "ASP.NET"), ("x-powered-by", "PHP/5.6.40")], PAGE)], away: None }, "2026-12-24", &mut t);
        assert_eq!(t.get("PHP").map(String::as_str), Some("5.6.40"));
    }

    #[test]
    fn refusals_are_explained() {
        let t = |status, body: &str| titles(vec![hop(false, status, &[], body)]);
        assert!(t(401, "").iter().any(|t| t.starts_with("Start page answers 401: It wants a login")) && t(503, "").iter().any(|t| t.starts_with("Start page answers 503")));
        assert!(t(400, "The plain HTTP request was sent to HTTPS port").iter().any(|t| t.contains("https://")));
        assert!(!t(404, "").iter().any(|t| t.contains("answers")) && !t(200, PAGE).iter().any(|t| t.contains("answers")));
    }

    #[test]
    fn redirects() {
        let login = [("content-security-policy", "default-src 'self'; frame-ancestors 'none'"), ("x-content-type-options", "nosniff")];
        let v = titles(vec![hop(false, 302, &[("location", "/login"), ("set-cookie", "sid=1; SameSite=Lax")], ""), hop(false, 200, &login, "<title>Grafana</title><input type=\"password\">")]);
        assert!(v.iter().any(|t| t.starts_with("Cookie sid lacks HttpOnly")) && v.iter().any(|t| t.starts_with("Login form over plain")), "{v:?}");
        assert!(!v.iter().any(|t| t.contains("Policy") || t.contains("framed") || t.contains("nosniff")), "{v:?}");
        let away = judge(&Visit { hops: vec![hop(false, 302, &[("location", "http://box.htb/")], "")], away: Some(("http://box.htb/".into(), "That is another host.".into())) }, "2026-12-24", &mut Techs::new());
        assert!(away.0.iter().any(|f| f.detail.contains("http://box.htb/")) && !away.0.iter().any(|f| f.category == "headers") && away.1.is_empty());
    }
}

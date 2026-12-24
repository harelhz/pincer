//! What software gives itself away by, and which versions are known to be bad.
use crate::report::{Finding, Severity::{self, *}, ver};
use regex::Regex;
use std::sync::LazyLock;

/// (technology, where to look, regex). Group 1 is the version, if the regex has
/// one. The place is a header name, "body", or a path that is requested anyway.
const TECH: &[(&str, &str, &str)] = &[
    ("Apache", "server", r"(?i)^apache(?:/([\d.]+)|\s|$)"),
    ("nginx", "server", r"(?i)\bnginx(?:/([\d.]+))?"),
    ("OpenResty", "server", r"(?i)openresty(?:/([\d.]+))?"),
    ("IIS", "server", r"(?i)microsoft-iis(?:/([\d.]+))?"),
    ("OpenSSL", "server", r"OpenSSL/(\d[\w.]*)"),
    ("LiteSpeed", "server", r"(?i)litespeed"),
    ("lighttpd", "server", r"(?i)lighttpd(?:/([\d.]+))?"),
    ("Caddy", "server", r"^Caddy"),
    ("Jetty", "server", r"(?i)jetty\(?(\d[\d.]*)?"),
    ("Kestrel", "server", r"^Kestrel"),
    ("gunicorn", "server", r"(?i)gunicorn(?:/([\d.]+))?"),
    ("Uvicorn", "server", r"(?i)^uvicorn"),
    ("Flask/Werkzeug", "server", r"(?i)werkzeug(?:/([\d.]+))?"),
    ("Python", "server", r"\bPython/([\d.]+)"),
    ("Tomcat", "server", r"(?i)apache-coyote"),
    ("Tomcat", "error", r"Apache Tomcat/(\d[\w.-]*)"),
    ("Tomcat", "body", r"(?i)<title>Apache Tomcat(?:/(\d[\w.-]*))?"),
    ("PHP", "server", r"\bPHP/(\d[\w.-]*)"),
    ("PHP", "x-powered-by", r"\bPHP(?:/(\d[\w.-]*))?"),
    ("PHP", "set-cookie", r"^PHPSESSID"),
    ("ASP.NET", "x-powered-by", r"(?i)asp\.net"),
    ("ASP.NET", "x-aspnet-version", r"^([\d.]+)"),
    ("ASP.NET", "set-cookie", r"^ASP\.NET_SessionId"),
    ("Express", "x-powered-by", r"(?i)^express"),
    ("Next.js", "x-powered-by", r"^Next\.js ?([\d.]+)?"),
    ("Next.js", "body", r"/_next/static"),
    ("Java", "set-cookie", r"^JSESSIONID"),
    ("Laravel", "set-cookie", r"^laravel_session"),
    ("Django", "set-cookie", r"^csrftoken"),
    ("Django", "body", r"csrfmiddlewaretoken"),
    ("Ruby on Rails", "body", r#"<meta name="csrf-param" content="authenticity_token""#),
    ("Phusion Passenger", "x-powered-by", r"(?i)phusion passenger(?:\(R\))? ?([\d.]+)?"),
    ("Varnish", "x-varnish", r"."),
    ("WordPress", "body", r#"<meta name="generator" content="WordPress ([\d.]+)|/wp-(?:content|includes)/"#),
    ("WordPress", "link", r"rel=.https://api\.w\.org/"),
    ("Drupal", "x-generator", r"^Drupal (\d+)"),
    ("Drupal", "body", r"(?i)Drupal\.settings|data-drupal-selector|/sites/default/files"),
    ("Drupal", "/CHANGELOG.txt", r"^\s*Drupal (\d+\.\d+)"),
    ("Joomla", "body", r#"(?i)<meta name="generator" content="Joomla"#),
    ("Joomla", "/administrator/manifests/files/joomla.xml", r"<version>(\d[\d.]*)"),
    ("TYPO3", "body", r#"(?i)<meta name="generator" content="TYPO3(?: CMS)? ?([\d.]+)?"#),
    ("MediaWiki", "body", r#"<meta name="generator" content="MediaWiki ([\d.]+)"#),
    ("Ghost", "body", r#"<meta name="generator" content="Ghost ([\d.]+)"#),
    ("Hugo", "body", r#"<meta name="generator" content="Hugo ([\d.]+)"#),
    ("Magento", "body", r"(?i)Magento_|mage/cookies"),
    ("Shopify", "x-shopid", r"."),
    ("React", "body", r#"data-reactroot|<div id="root"></div>"#),
    ("Vue", "body", r"(?i)data-v-app|\bvue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js"),
    ("Angular", "body", r#"ng-version="([\d.]+)"#),
    ("AngularJS", "body", r"(?i)\bangular(?:\.?js)?[-/@](1\.\d+\.\d+)|\bangular(?:\.min)?\.js"),
    ("jQuery", "body", r"(?i)\bjquery(?:[-/@]|\.min\.js\?ver=|\.js\?ver=)(\d+\.\d+(?:\.\d+)?)|\bjquery(?:\.min)?\.js"),
    ("Bootstrap", "body", r"(?i)\bbootstrap(?:[-/@]|(?:\.bundle)?(?:\.min)?\.(?:js|css)\?ver=)(\d+\.\d+\.\d+)|\bbootstrap(?:\.min)?\.(?:css|js)"),
    ("Jenkins", "x-jenkins", r"^([\d.]+)"),
    ("Grafana", "body", r"(?i)<title>grafana"),
    ("Grafana", "/api/health", r#""version"\s*:\s*"(\d[\d.]*)"#),
    ("GitLab", "body", r#"(?i)content="GitLab"#),
    ("Gitea", "body", r#"(?i)content="Gitea"#),
    ("Confluence", "body", r#"<meta name="ajs-version-number" content="([\d.]+)"#),
    ("Jira", "body", r#"<meta name="application-name" content="JIRA"[^>]*data-version="([\d.]+)"#),
    ("SonarQube", "body", r"(?i)<title>SonarQube"),
    ("Elasticsearch", "body", r#""number"\s*:\s*"([\d.]+)"[\s\S]*You Know, for Search"#),
    ("Kibana", "kbn-name", r"."),
    ("phpMyAdmin", "body", r"(?i)<title>phpMyAdmin"),
    ("Roundcube", "body", r"(?i)<title>[^<]*roundcube"),
    ("Outlook on the web", "x-owa-version", r"^([\d.]+)"),
];

/// Products that sit in front of a site: (name, header or "body", regex).
const EDGE: &[(&str, &str, &str)] = &[
    ("Cloudflare", "server", r"(?i)^cloudflare"), ("Cloudflare", "cf-ray", r"."),
    ("Akamai", "server", r"(?i)akamai"), ("Akamai", "akamai-grn", r"."), ("Akamai", "x-akamai-transformed", r"."),
    ("Amazon CloudFront", "x-amz-cf-id", r"."), ("Amazon CloudFront", "via", r"(?i)cloudfront"),
    ("AWS load balancer", "server", r"(?i)^awselb"), ("AWS load balancer", "set-cookie", r"^AWSALB"),
    ("AWS WAF", "x-amzn-waf-action", r"."), ("AWS WAF", "set-cookie", r"^aws-waf-token"),
    ("Fastly", "x-fastly-request-id", r"."), ("Fastly", "x-served-by", r"^cache-\w+"),
    ("Azure Front Door", "x-azure-ref", r"."), ("Google Cloud", "via", r"(?i)^1\.1 google"),
    ("Imperva Incapsula", "x-iinfo", r"."), ("Imperva Incapsula", "set-cookie", r"^(visid_incap_|incap_ses_)"),
    ("Sucuri", "server", r"(?i)sucuri"), ("Sucuri", "x-sucuri-id", r"."),
    ("F5 BIG-IP", "set-cookie", r"^BIGipServer"), ("F5 BIG-IP", "server", r"(?i)^big-?ip"),
    ("F5 BIG-IP ASM", "body", r"The requested URL was rejected\. Please consult with your administrator"),
    ("Citrix NetScaler", "set-cookie", r"^(NSC_|citrix_ns_id|ns_af=)"), ("FortiWeb", "set-cookie", r"^FORTIWAFSID"),
    ("Barracuda", "set-cookie", r"^barra_counter_session"), ("DDoS-Guard", "server", r"(?i)^ddos-guard"),
    ("ModSecurity", "server", r"(?i)mod_security|NOYB"), ("ModSecurity", "body", r"(?i)Mod_?Security"),
    ("Wordfence", "body", r"(?i)Generated by Wordfence"),
    ("Vercel", "x-vercel-id", r"."), ("Netlify", "x-nf-request-id", r"."), ("GitHub Pages", "server", r"^GitHub\.com"),
    ("Envoy", "server", r"^envoy"), ("Envoy", "x-envoy-upstream-service-time", r"."),
];

struct Rule { tech: &'static str, place: &'static str, re: Regex }
fn compile(list: &'static [(&str, &str, &str)]) -> Vec<Rule> { list.iter().filter_map(|(tech, place, re)| Some(Rule { tech, place, re: Regex::new(re).ok()? })).collect() }
static TECH_RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| compile(TECH));
static EDGE_RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| compile(EDGE));

/// Products named at one place, with their version or an empty string.
fn search(rules: &'static [Rule], place: &str, text: &str) -> Vec<(&'static str, String)> {
    rules.iter().filter(|r| r.place == place)
        .filter_map(|r| r.re.captures(text).map(|c| (r.tech, c.iter().skip(1).flatten().next().map(|v| v.as_str().trim_end_matches(['.', '-']).to_string()).unwrap_or_default())))
        .collect()
}
pub fn tech(place: &str, text: &str) -> Vec<(&'static str, String)> { search(&TECH_RULES, place, text) }
pub fn edge(place: &str, text: &str) -> Vec<&'static str> { search(&EDGE_RULES, place, text).into_iter().map(|(t, _)| t).collect() }
/// Whether a check's page is worth a look for a version.
pub fn has_version(path: &str) -> bool { TECH.iter().any(|t| t.1 == path) }

/// Version ranges with well-known holes: first affected, first fixed, problem.
/// Only what a version number really tells; several branches need several lines.
type Range = (&'static str, &'static str);
const HOLES: &[(&str, &[Range], Severity, &str)] = &[
    ("Apache", &[("2.4.49", "2.4.51")], High, "path traversal and code execution, CVE-2021-41773 / CVE-2021-42013"),
    ("Apache", &[("2.4", "2.4.49")], Low, "request forgery through mod_proxy, CVE-2021-40438"),
    ("nginx", &[("0.6.18", "1.20.1")], Low, "memory overwrite in the resolver, CVE-2021-23017"),
    ("nginx", &[("0.5.6", "1.12.1"), ("1.13.0", "1.13.3")], Low, "memory leak through the range filter, CVE-2017-7529"),
    ("OpenSSL", &[("1.0.1", "1.0.1g")], Medium, "Heartbleed, CVE-2014-0160"),
    ("Tomcat", &[("7.0.0", "7.0.100"), ("8.5.0", "8.5.51"), ("9.0.0", "9.0.31")], Medium, "file disclosure over the AJP port (Ghostcat), CVE-2020-1938"),
    ("Tomcat", &[("9.0.0", "9.0.99"), ("10.1.0", "10.1.35"), ("11.0.0", "11.0.3")], Medium, "code execution if PUT is enabled for the default servlet, CVE-2025-24813"),
    ("jQuery", &[("1.2", "3.5.0")], Low, "cross-site scripting in HTML handling, CVE-2020-11022 / CVE-2020-11023"),
    ("jQuery", &[("1.0", "3.4.0")], Low, "prototype pollution, CVE-2019-11358"),
    ("Bootstrap", &[("3.0.0", "3.4.1"), ("4.0.0", "4.3.1")], Low, "cross-site scripting in tooltips and popovers, CVE-2019-8331"),
    ("WordPress", &[("4.7", "4.7.2")], High, "anyone can edit posts through the REST API, CVE-2017-1001000"),
    ("WordPress", &[("5.8", "5.8.3")], Medium, "SQL injection in WP_Query, CVE-2022-21661"),
    ("Drupal", &[("7.0", "7.32")], Critical, "SQL injection without login (Drupalgeddon), CVE-2014-3704"),
    ("Drupal", &[("7.0", "7.58"), ("8.0", "8.3.9"), ("8.4.0", "8.4.6"), ("8.5.0", "8.5.1")], Critical, "code execution without login (Drupalgeddon 2), CVE-2018-7600"),
    ("Joomla", &[("1.5", "3.4.6")], Critical, "code execution without login, CVE-2015-8562"),
    ("Joomla", &[("3.7.0", "3.7.1")], Critical, "SQL injection without login, CVE-2017-8917"),
    ("Joomla", &[("4.0.0", "4.2.8")], High, "settings readable without login, CVE-2023-23752"),
    ("Grafana", &[("8.0.0", "8.0.7"), ("8.1.0", "8.1.8"), ("8.2.0", "8.2.7"), ("8.3.0", "8.3.1")], High, "file disclosure without login, CVE-2021-43798"),
    ("Confluence", &[("1.3", "7.4.17"), ("7.5", "7.13.7"), ("7.14", "7.14.3"), ("7.15", "7.15.2"), ("7.16", "7.16.4"), ("7.17", "7.17.4"), ("7.18", "7.18.1")], Critical, "code execution without login, CVE-2022-26134"),
    ("Confluence", &[("8.0", "8.3.3"), ("8.4", "8.4.3"), ("8.5", "8.5.2")], Critical, "anyone can become administrator, CVE-2023-22515"),
    ("Elasticsearch", &[("0.9", "1.2")], Critical, "code execution through scripts, CVE-2014-3120"),
    ("Elasticsearch", &[("1.3", "1.3.8"), ("1.4.0", "1.4.3")], Critical, "code execution through scripts, CVE-2015-1427"),
];

/// End of support per branch: (product, first version, first version after it, last day).
const ENDS: &[(&str, &str, &str, &str)] = &[
    ("PHP", "4", "5.0", "2008-08-07"), ("PHP", "5.0", "5.3", "2011-01-06"), ("PHP", "5.3", "5.4", "2014-08-14"), ("PHP", "5.4", "5.5", "2015-09-03"), ("PHP", "5.5", "5.6", "2016-07-21"), ("PHP", "5.6", "7.0", "2018-12-31"), ("PHP", "7.0", "7.1", "2019-01-10"), ("PHP", "7.1", "7.2", "2019-12-01"), ("PHP", "7.2", "7.3", "2020-11-30"),
    ("PHP", "7.3", "7.4", "2021-12-06"), ("PHP", "7.4", "8.0", "2022-11-28"), ("PHP", "8.0", "8.1", "2023-11-26"), ("PHP", "8.1", "8.2", "2025-12-31"),
    ("PHP", "8.2", "8.3", "2026-12-31"), ("PHP", "8.3", "8.4", "2027-12-31"), ("PHP", "8.4", "8.5", "2028-12-31"),
    ("Apache", "1.3", "2.0", "2010-02-03"), ("Apache", "2.0", "2.2", "2013-07-10"), ("Apache", "2.2", "2.4", "2017-07-11"),
    ("IIS", "5.0", "6.1", "2015-07-14"), ("IIS", "7.0", "7.6", "2020-01-14"), ("IIS", "8.0", "8.6", "2023-10-10"),
    ("Tomcat", "5", "7.0", "2016-12-31"), ("Tomcat", "7.0", "8.0", "2021-03-31"), ("Tomcat", "8.0", "8.1", "2018-06-30"), ("Tomcat", "8.5", "9.0", "2024-03-31"),
    ("Tomcat", "10.0", "10.1", "2022-10-31"),
    ("Drupal", "5", "7", "2016-02-24"), ("Drupal", "7", "8", "2025-01-05"), ("Drupal", "8", "9", "2021-11-02"), ("Drupal", "9", "10", "2023-11-01"),
    ("Joomla", "1.0", "4", "2023-08-17"),
    ("AngularJS", "1.0", "2", "2021-12-31"),
    ("Python", "2", "3", "2020-01-01"),
];

/// Problems that follow from the version alone. `today` is `YYYY-MM-DD`.
pub fn version_findings(tech: &str, version: &str, today: &str, target: &str) -> Vec<Finding> {
    const GUESS: &str = "Judged by the version number alone; a distribution may have fixed it without changing that.";
    let v = parse(version);
    let mut out = Vec::new();
    // `Drupal 7` says nothing about 7.32.
    if v.len() >= 2 {
        let holes: Vec<_> = HOLES.iter().filter(|h| h.0 == tech && h.1.iter().any(|(a, b)| parse(a) <= v && v < parse(b))).collect();
        if let Some(worst) = holes.iter().map(|h| h.2).max() {
            let what = holes.iter().map(|h| h.3).collect::<Vec<_>>().join("; ");
            out.push(Finding::new(worst, "version", format!("Vulnerable {tech} version"), format!("{version}: {what}. {GUESS}"), target).fix(format!("Install the current {tech} release, or check that the installed package has the fix.")));
        }
    }
    if tech == "PHP" && version.starts_with("8.1.0-dev") {
        out.push(Finding::new(High, "version", "Vulnerable PHP version", format!("{version}: development builds of March 2021 may contain a backdoor (User-Agentt header)."), target).fix("Install a released PHP version."));
    }
    if let Some((.., end)) = ENDS.iter().find(|e| e.0 == tech && parse(e.1) <= v && v < parse(e.2) && e.3 < today) {
        out.push(Finding::new(if tech == "AngularJS" { Low } else { Medium }, "version", format!("End-of-life {tech} version"), format!("{version}, no security updates since {end} unless a vendor provides them."), target)
            .fix(format!("Upgrade to a supported {tech} branch.")));
    }
    out
}

/// Like `ver`, but the letter of `1.0.1g` counts, and so does a missing one.
fn parse(v: &str) -> Vec<u32> {
    let mut n = ver(v);
    let letter = v.rsplit('.').next().and_then(|p| p.strip_prefix(|c: char| c.is_ascii_digit())).map(|p| p.trim_start_matches(|c: char| c.is_ascii_digit())).and_then(|p| p.bytes().next()).filter(u8::is_ascii_lowercase);
    if let (Some(l), true) = (letter, n.len() == 3) { n.push(u32::from(l - b'a') + 1); }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(tech: &str, v: &str) -> Vec<String> { version_findings(tech, v, "2026-12-24", "").into_iter().map(|f| f.title + ": " + &f.detail).collect() }
    fn has(tech: &str, v: &str, what: &str) -> bool { found(tech, v).iter().any(|f| f.contains(what)) }

    #[test]
    fn tables_are_consistent() {
        for (t, p, r) in TECH.iter().chain(EDGE) { Regex::new(r).unwrap_or_else(|e| panic!("{t} {p}: {e}")); assert_eq!(*p, p.to_lowercase().replace("/changelog.txt", "/CHANGELOG.txt"), "{t}"); }
        for (t, ranges, ..) in HOLES { for (a, b) in *ranges { assert!(parse(a) < parse(b), "{t} {a} {b}"); } }
        for (t, a, b, end) in ENDS { assert!(parse(a) < parse(b) && end.len() == 10, "{t} {a}"); }
        for t in HOLES.iter().map(|h| h.0).chain(ENDS.iter().map(|e| e.0)) { assert!(TECH.iter().any(|x| x.0 == t), "{t} is never detected"); }
    }

    #[test]
    fn version_ranges() {
        for (t, v, cve, want) in [
            ("Apache", "2.4.49", "CVE-2021-41773", true), ("Apache", "2.4.50", "CVE-2021-41773", true), ("Apache", "2.4.51", "CVE-2021-41773", false), ("Apache", "2.4.48", "CVE-2021-41773", false),
            ("Apache", "2.4.49", "CVE-2021-40438", false), ("Apache", "2.4.48", "CVE-2021-40438", true), ("Apache", "2.4.72", "CVE", false),
            ("nginx", "1.20.1", "CVE-2021-23017", false), ("nginx", "1.18.0", "CVE-2021-23017", true), ("nginx", "1.13.2", "CVE-2017-7529", true), ("nginx", "1.12.1", "CVE-2017-7529", false),
            ("OpenSSL", "1.0.1e-fips", "Heartbleed", true), ("OpenSSL", "1.0.1f", "Heartbleed", true), ("OpenSSL", "1.0.1", "Heartbleed", true), ("OpenSSL", "1.0.1g", "Heartbleed", false), ("OpenSSL", "1.0.2k", "Heartbleed", false), ("OpenSSL", "3.0.2", "Heartbleed", false),
            ("Tomcat", "9.0.30", "Ghostcat", true), ("Tomcat", "9.0.31", "Ghostcat", false), ("Tomcat", "9.0.98", "CVE-2025-24813", true), ("Tomcat", "10.1.35", "CVE", false),
            ("jQuery", "1.12.4", "CVE-2020-11022", true), ("jQuery", "3.4.1", "CVE-2019-11358", false), ("jQuery", "3.7.1", "CVE", false),
            ("Drupal", "7", "CVE", false), ("Drupal", "7.31", "CVE-2014-3704", true), ("Drupal", "7.57", "CVE-2018-7600", true), ("Drupal", "7.58", "CVE", false), ("Drupal", "7.31", "CVE-2018-7600", true),
            ("Elasticsearch", "1.1.1", "CVE-2014-3120", true), ("Elasticsearch", "1.2.1", "CVE", false), ("Elasticsearch", "1.4.2", "CVE-2015-1427", true),
            ("Grafana", "8.2.6", "CVE-2021-43798", true), ("Grafana", "8.2.7", "CVE", false), ("Confluence", "7.13.6", "CVE-2022-26134", true), ("Confluence", "7.4.17", "CVE", false),
            ("Joomla", "4.2.7", "CVE-2023-23752", true), ("Joomla", "4.2.8", "CVE", false), ("WordPress", "4.7.1", "CVE-2017-1001000", true), ("WordPress", "6.4", "CVE", false),
        ] { assert_eq!(has(t, v, cve), want, "{t} {v} {cve}"); }
    }

    #[test]
    fn end_of_life() {
        assert!(has("PHP", "8.1.29", "End-of-life PHP version: 8.1.29") && has("PHP", "5.4.16", "End-of-life"));
        assert!(found("PHP", "8.2.10").is_empty() && found("PHP", "8.5.14").is_empty() && found("IIS", "10.0").is_empty());
        assert!(!version_findings("PHP", "8.2.10", "2027-01-01", "").is_empty(), "dates pass by themselves");
        assert!(has("IIS", "8.5", "End-of-life") && has("Apache", "2.2.15", "End-of-life") && has("Drupal", "7", "End-of-life") && has("PHP", "8.1.0-dev", "backdoor"));
    }

    #[test]
    fn detection() {
        let v = |place: &str, text: &str| tech(place, text).into_iter().map(|(t, v)| format!("{t} {v}").trim().to_string()).collect::<Vec<_>>();
        assert_eq!(v("server", "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16"), ["Apache 2.4.6", "OpenSSL 1.0.2k", "PHP 5.4.16"]);
        assert_eq!(v("server", "nginx"), ["nginx"]);
        assert_eq!(v("server", "Apache-Coyote/1.1"), ["Tomcat"]);
        assert_eq!(v("error", "<h3>Apache Tomcat/9.0.30</h3>"), ["Tomcat 9.0.30"]);
        assert_eq!(v("body", r#"<script src="/js/jquery-3.4.1.min.js"></script>"#), ["jQuery 3.4.1"]);
        assert_eq!(v("body", r#"<script src="https://code.example/ajax/libs/jquery/1.12.4/jquery.min.js"></script>"#), ["jQuery 1.12.4"]);
        assert_eq!(v("body", r#"<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>"#), ["WordPress", "jQuery 3.7.1"]);
        assert_eq!(v("body", r#"<script src="/lib/angular.js/1.8.2/angular.min.js"></script>"#), ["AngularJS 1.8.2"]);
        assert_eq!(v("body", r#"<link href="/bootstrap/4.1.3/css/bootstrap.min.css">"#), ["Bootstrap 4.1.3"]);
        assert_eq!(v("body", r#"{"name":"n","version":{"number":"7.10.2"},"tagline":"You Know, for Search"}"#), ["Elasticsearch 7.10.2"]);
        assert_eq!(edge("set-cookie", "BIGipServerpool=1.2.3"), ["F5 BIG-IP"]);
    }
}

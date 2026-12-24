//! One self-contained HTML page.
//!
//! Every string in a report may have been chosen by a hostile target. Text only
//! reaches the page through `E`, addresses only through `Link`, and the script
//! never builds markup from data. On top of that the content security policy
//! names our own style and script by hash, so markup that slipped through
//! would still not run or load anything.
use super::*;
use std::fmt;
use std::sync::LazyLock;

/// The browser hashes what it parsed, and parsing drops carriage returns, which
/// a Windows checkout may have added.
static CSS: LazyLock<String> = LazyLock::new(|| include_str!("page.css").replace('\r', ""));
static JS: LazyLock<String> = LazyLock::new(|| include_str!("page.js").replace('\r', ""));

/// Rows that show up before the script or the reader asks for more.
const ROWS: usize = 100;
const CARDS: usize = 60;
const PLACES: usize = 6;

macro_rules! w { ($h:expr, $($t:tt)*) => { { let _ = write!($h, $($t)*); } } }

/// Untrusted text, safe between tags and inside quoted attributes.
struct E<'a>(&'a str);

impl fmt::Display for E<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for c in plain(self.0) {
            match c {
                '&' => f.write_str("&amp;")?,
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                '"' => f.write_str("&quot;")?,
                '\'' => f.write_str("&#39;")?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

/// A link if the text is a web address, and plain text for everything else,
/// `javascript:` above all.
struct Link<'a>(&'a str);

impl fmt::Display for Link<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let web = self.0.split_once("://").is_some_and(|(s, rest)| {
            (s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https")) && !rest.is_empty()
        });
        if !web || self.0.contains(|c: char| c.is_whitespace() || c.is_control()) { return E(self.0).fmt(f); }
        write!(f, "<a href=\"{0}\" target=\"_blank\" rel=\"noopener noreferrer nofollow\">{0}</a>", E(self.0))
    }
}

/// Severity as five steps of rising height, so that it never depends on colour alone.
fn gauge(s: Severity) -> String { format!("<svg class=\"lv {}\" aria-hidden=\"true\"><use href=\"#lv{}\"/></svg>", s.name(), s as u8 + 1) }

fn title(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

/// Findings that belong to one host or port.
#[derive(Default)]
struct Tally { worst: Option<Severity>, count: usize, issue: usize }

impl Tally {
    fn add(&mut self, s: Severity, issue: usize) {
        self.count += 1;
        if self.worst.is_none_or(|w| s > w) { self.worst = Some(s); self.issue = issue; }
    }
    fn link(&self) -> String {
        let Some(s) = self.worst else { return String::new() };
        format!("<a class=\"tally\" href=\"#f{}\">{}{}<span class=\"vh\">, worst is {}</span></a>",
            self.issue, gauge(s), plural(self.count, "finding", "findings"), s.name())
    }
}

struct Section { id: &'static str, label: &'static str, count: usize, body: String }

pub(super) fn render(r: &Report) -> String {
    let issues = r.issues();
    let sections: Vec<Section> = [
        findings(r, &issues), hosts(r, &issues), tls(r), endpoints(r), content(r), dns(r), next(r),
    ].into_iter().flatten().collect();
    let risk = r.risk();
    let mut h = String::with_capacity(64 * 1024 + sections.iter().map(|s| s.body.len()).sum::<usize>());
    w!(h, "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
        <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; img-src data:; base-uri 'none'; form-action 'none'\">\n\
        <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"referrer\" content=\"no-referrer\">\n\
        <meta name=\"robots\" content=\"noindex\">\n<meta name=\"color-scheme\" content=\"light dark\">\n\
        <title>{} - pincer {} report</title>\n<link rel=\"icon\" href=\"{ICON}\">\n<style>{}</style>\n<script>{}</script>\n</head>\n<body>\n{SYMBOLS}\n",
        sha256(&JS), sha256(&CSS), E(&r.target), E(&r.tool), *CSS, *JS);
    h.push_str("<a class=\"skip\" href=\"#main\">Skip to the report</a>\n");
    cover(&mut h, r, risk);
    if !sections.is_empty() { bar(&mut h, r); }
    h.push_str("<div class=\"wrap page\">\n<nav class=\"rail\" aria-label=\"Sections\"><a href=\"#summary\">Summary</a>");
    for s in &sections { w!(h, "<a href=\"#{0}\">{1} <span class=\"n\" data-n=\"{0}\">{2}</span></a>", s.id, s.label, thousands(s.count as u64)); }
    h.push_str("</nav>\n<main id=\"main\">\n");
    if r.interrupted {
        h.push_str("<div class=\"notice\" role=\"note\"><svg class=\"i\" aria-hidden=\"true\"><use href=\"#stop\"/></svg><p><b>This run was stopped early, so the results are partial.</b> \
            Something that is missing here may simply not have been checked. Run the command again before you rely on it.</p></div>\n");
    }
    summary(&mut h, r, &issues, &sections);
    for s in &sections {
        w!(h, "<section id=\"{0}\"{4} aria-labelledby=\"{0}-h\">\n<h2 id=\"{0}-h\">{1} <span class=\"n\" data-n=\"{0}\">{2}</span></h2>\n{3}</section>\n",
            s.id, s.label, thousands(s.count as u64), s.body, if s.count > 100 { " class=\"many\"" } else { "" });
    }
    w!(h, "</main>\n</div>\n<footer class=\"wrap\"><svg class=\"crab\" aria-hidden=\"true\"><use href=\"#crab\"/></svg>\
        <p>Made by pincer {}. Severities are estimates by the tool, not proof. Findings based on a version number are hints, because distributions fix problems without changing the version.</p></footer>\n</body>\n</html>\n", E(&r.version));
    h
}

fn cover(h: &mut String, r: &Report, risk: Option<Severity>) {
    let (class, verdict) = match risk {
        Some(Severity::Info) => ("info", "Informational"),
        Some(s) => (s.name(), match s { Severity::Critical => "Critical risk", Severity::High => "High risk", Severity::Medium => "Medium risk", _ => "Low risk" }),
        None => ("info", "No findings"),
    };
    // Long target lists would push everything else off the first screen.
    let size = match r.target.chars().count() { 0..=28 => "", 29..=60 => " long", _ => " huge" };
    w!(h, "<header class=\"cover {class}\">\n<svg class=\"back\" aria-hidden=\"true\"><use href=\"#crab\"/></svg>\n<div class=\"wrap\">\n\
        <div class=\"brand\"><svg class=\"crab\" aria-hidden=\"true\"><use href=\"#crab\"/></svg><b>pincer</b> <span>{} report</span>\
        <button type=\"button\" id=\"theme\" class=\"js-only\"><svg class=\"i\" aria-hidden=\"true\"><use href=\"#half\"/></svg><span>Theme</span></button></div>\n\
        <h1><span class=\"subject{size}\">{}</span> <span class=\"verdict\">{verdict}</span></h1>\n<dl class=\"facts\">", E(&r.tool), E(&r.target));
    for (k, v) in [("Started", r.started.as_str()), ("Duration", &duration(r.seconds)), ("Command", &format!("pincer {}", r.tool)), ("Version", &r.version)] {
        if !v.is_empty() { w!(h, "<div><dt>{k}</dt><dd>{}</dd></div>", E(v)); }
    }
    h.push_str("</dl>\n</div>\n</header>\n");
}

/// Search and filters. They need the script, so without it they are not shown.
fn bar(h: &mut String, r: &Report) {
    h.push_str("<form class=\"bar js-only\" role=\"search\"><div class=\"wrap\">\
        <div class=\"q\"><svg class=\"i\" aria-hidden=\"true\"><use href=\"#find\"/></svg><input id=\"q\" type=\"search\" placeholder=\"Search this report\" aria-label=\"Search this report\" aria-keyshortcuts=\"/\" autocomplete=\"off\" spellcheck=\"false\"><kbd aria-hidden=\"true\">/</kbd></div>");
    if !r.findings.is_empty() {
        h.push_str("<button type=\"button\" id=\"more-filters\" aria-expanded=\"false\" aria-controls=\"filters\">Filters</button>\
            <div id=\"filters\"><div class=\"chips\" role=\"group\" aria-label=\"Show findings of severity\">");
        for s in Severity::ALL {
            let n = r.count(s);
            if n > 0 { w!(h, "<button type=\"button\" class=\"chip\" data-sev=\"{}\" aria-pressed=\"true\">{}{} <span class=\"n\">{}</span></button>", s.name(), gauge(s), title(s.name()), thousands(n as u64)); }
        }
        let mut cats: Vec<&str> = r.findings.iter().map(|f| f.category.as_str()).filter(|c| !c.is_empty()).collect();
        cats.sort_unstable();
        h.push_str("</div><select id=\"cat\" aria-label=\"Category\"><option value=\"\">All categories</option>");
        for same in cats.chunk_by(|a, b| a == b) {
            if let Some(c) = same.first() { w!(h, "<option value=\"{0}\">{0} ({1})</option>", E(c), thousands(same.len() as u64)); }
        }
        h.push_str("</select></div>");
    }
    h.push_str("<button type=\"button\" id=\"clear\" hidden>Clear</button><output id=\"status\" aria-live=\"polite\"></output></div></form>\n");
}

fn summary(h: &mut String, r: &Report, issues: &[Issue], sections: &[Section]) {
    h.push_str("<section id=\"summary\" aria-labelledby=\"summary-h\">\n<h2 id=\"summary-h\">Summary</h2>\n<div class=\"brief\">\n<div>\n<p class=\"lead\">");
    let (crit, high) = (r.count(Severity::Critical), r.count(Severity::High));
    let all = plural(r.findings.len(), "finding", "findings");
    match r.risk() {
        None => h.push_str("pincer reported no findings. That covers only what this command checks, so it is no proof that the target is secure."),
        Some(Severity::Info) => w!(h, "All {all} are informational. None of them needs fixing on its own."),
        Some(s @ (Severity::Medium | Severity::Low)) => w!(h, "Nothing critical or high among {all}. The most serious one is of <b>{} severity</b>.", s.name()),
        Some(_) => {
            let urgent: Vec<String> = [(crit, "critical"), (high, "high")].into_iter().filter(|(n, _)| *n > 0).map(|(n, s)| format!("<b>{} {s}</b>", thousands(n as u64))).collect();
            let (n, total) = (crit + high, r.findings.len());
            w!(h, "{} severity {}", urgent.join(" and "), if n == 1 { "finding" } else { "findings" });
            if total > n { w!(h, " out of {}", thousands(total as u64)); }
            h.push_str(if n == 1 { ". Deal with it first." } else { ". Deal with these first." });
        }
    }
    h.push_str("</p>\n");
    let open: usize = r.hosts.iter().map(|x| x.services.len()).sum();
    let scope: Vec<String> = sections.iter().filter_map(|s| {
        let n = s.count;
        let text = match s.id {
            "hosts" => format!("{} with {}", plural(n, "host", "hosts"), plural(open, "open port", "open ports")),
            "tls" => plural(n, "TLS endpoint", "TLS endpoints"),
            "endpoints" => plural(n, "crawled endpoint", "crawled endpoints"),
            "content" => plural(n, "discovered path", "discovered paths"),
            "dns" => plural(n, "DNS record", "DNS records"),
            _ => return None,
        };
        Some(format!("<li><a href=\"#{}\">{text}</a></li>", s.id))
    }).collect();
    if !scope.is_empty() { w!(h, "<div class=\"scope\"><h3>What was covered</h3><ul>{}</ul></div>\n", scope.concat()); }
    let urgent: Vec<(usize, &Issue)> = issues.iter().enumerate().filter(|(_, i)| i.severity >= Severity::Medium).take(5).collect();
    if !urgent.is_empty() {
        h.push_str("<div class=\"first\"><h3>Fix these first</h3><ol>");
        for (n, i) in urgent {
            let place = match i.at.as_slice() { [f] => E(&f.target).to_string(), many => format!("{} places", thousands(many.len() as u64)) };
            w!(h, "<li>{}<a href=\"#f{}\">{}</a> <span class=\"where\">{place}</span></li>", gauge(i.severity), n + 1, E(i.title));
        }
        h.push_str("</ol></div>\n");
    }
    h.push_str("</div>\n");
    if !r.findings.is_empty() { chart(h, r); }
    h.push_str("</div>\n</section>\n");
}

/// Findings by severity, as horizontal bars that share one scale.
fn chart(h: &mut String, r: &Report) {
    const LEFT: usize = 92;
    const WIDE: usize = 210;
    const ROW: usize = 32;
    let n = Severity::ALL.map(|s| (s, r.count(s)));
    let max = n.iter().map(|x| x.1).max().unwrap_or(0).max(1);
    let label: Vec<String> = n.iter().map(|(s, n)| format!("{n} {}", s.name())).collect();
    w!(h, "<figure class=\"chart\"><figcaption>Findings by severity</figcaption><svg viewBox=\"0 0 360 {}\" role=\"img\" aria-label=\"{}\">", ROW * n.len(), label.join(", "));
    for (i, (s, n)) in n.into_iter().enumerate() {
        let (y, name) = (i * ROW, s.name());
        // The smallest bar still has to be visible next to thousands.
        let len = if n == 0 { 0 } else { (n * WIDE / max).max(5) };
        w!(h, "<g class=\"{name}\"><use href=\"#lv{}\" class=\"lv {name}\" x=\"0\" y=\"{}\" width=\"17\" height=\"14\"/><text x=\"25\" y=\"{}\">{}</text>", s as u8 + 1, y + 9, y + 21, title(name));
        if len > 0 { w!(h, "<path class=\"mark\" d=\"M{LEFT} {}h{}a4 4 0 0 1 4 4v8a4 4 0 0 1-4 4h-{}z\"/>", y + 8, len - 4, len - 4); }
        w!(h, "<text class=\"num\" x=\"{}\" y=\"{}\">{}</text></g>", LEFT + len + 9, y + 21, thousands(n as u64));
    }
    w!(h, "<path class=\"axis\" d=\"M{LEFT} 2V{}\"/></svg></figure>\n", ROW * 5 - 2);
}

fn findings(r: &Report, issues: &[Issue]) -> Option<Section> {
    if issues.is_empty() { return None; }
    let mut h = String::from("<div class=\"cards\">\n");
    for (n, i) in issues.iter().enumerate() {
        let s = i.severity;
        w!(h, "<article class=\"f {0}{1}\" id=\"f{2}\" data-sev=\"{0}\" data-cat=\"{3}\">\n<div class=\"sev\">{4}{5}</div>\n<div class=\"body\">\n<div class=\"head\"><h3>{6}</h3>",
            s.name(), if n >= CARDS { " late" } else { "" }, n + 1, E(i.category), gauge(s), title(s.name()), E(i.title));
        if !i.category.is_empty() { w!(h, "<span class=\"cat\">{}</span>", E(i.category)); }
        h.push_str("</div>\n");
        // When every place says the same thing, say it once.
        let shared = i.at.first().map(|f| f.detail.as_str()).filter(|d| i.at.iter().all(|f| f.detail == *d)).unwrap_or("");
        if !shared.is_empty() { w!(h, "<p class=\"detail\">{}</p>\n", E(shared)); }
        let several = i.at.len() > 1;
        if several { w!(h, "<p class=\"num\">{} places</p>\n", thousands(i.at.len() as u64)); }
        h.push_str(if several { "<ul class=\"at several\">\n" } else { "<ul class=\"at\">\n" });
        for (k, f) in i.at.iter().enumerate() {
            w!(h, "<li data-at{}>", if k >= PLACES { " class=\"late\"" } else { "" });
            if !f.target.is_empty() { w!(h, "<span class=\"target\">{}</span>", Link(&f.target)); }
            if shared.is_empty() && !f.detail.is_empty() { w!(h, "<span class=\"detail\">{}</span>", E(&f.detail)); }
            h.push_str("</li>\n");
        }
        h.push_str("</ul>\n");
        if !i.fix.is_empty() { w!(h, "<div class=\"fix\"><b>Fix</b><p>{}</p></div>\n", E(i.fix)); }
        h.push_str("</div>\n</article>\n");
    }
    h.push_str("</div>\n");
    Some(Section { id: "findings", label: "Findings", count: r.findings.len(), body: h })
}

/// The first `max` items in the open and the rest behind a disclosure.
fn fold(items: &[String], max: usize, what: &str) -> String {
    // Hiding one or two items costs as much space as showing them.
    if items.len() <= max + 2 { return items.concat(); }
    let (a, b) = items.split_at(max);
    format!("{}<details><summary>{} more {what}</summary>{}</details>", a.concat(), thousands(b.len() as u64), b.concat())
}

fn names(list: &[String]) -> String { fold(&list.iter().map(|n| format!("<code>{}</code> ", E(n))).collect::<Vec<_>>(), 8, "names") }

fn fact(k: &str, v: impl fmt::Display) -> String { format!("<div><dt>{}</dt><dd>{v}</dd></div>", E(k)) }

/// A fact that may be long and gets a line of its own.
fn wide(k: &str, v: String) -> String { format!("<div class=\"wide\"><dt>{k}</dt><dd>{v}</dd></div>") }

/// `host_key` becomes `Host key`.
fn label(key: &str) -> String {
    if ["os", "ip", "dn", "url", "alpn", "dns", "sid", "mac", "tls", "ssl"].contains(&key) { return key.to_uppercase(); }
    title(&key.replace('_', " "))
}

fn cert(c: &Cert) -> Vec<String> {
    let mut out = Vec::new();
    if !c.subject.is_empty() { out.push(fact("Certificate", E(&c.subject))); }
    if c.self_signed { out.push(fact("Issuer", "self-signed")); } else if !c.issuer.is_empty() { out.push(fact("Issuer", E(&c.issuer))); }
    if !c.not_after.is_empty() {
        out.push(if c.expired { fact("Expired", format!("<b class=\"bad\">{}</b>", E(&c.not_after))) } else { fact("Valid until", E(&c.not_after)) });
    }
    if !c.names.is_empty() { out.push(wide("Valid for", names(&c.names))); }
    out
}

fn hosts(r: &Report, issues: &[Issue]) -> Option<Section> {
    if r.hosts.is_empty() { return None; }
    let places = r.places();
    let (mut by_host, mut by_port) = (HashMap::<usize, Tally>::new(), HashMap::<(usize, u16), Tally>::new());
    for (n, i) in issues.iter().enumerate() {
        for f in &i.at {
            let Some((host, port)) = places.find(&f.target) else { continue };
            by_host.entry(host).or_default().add(i.severity, n + 1);
            if let Some(p) = port { by_port.entry((host, p)).or_default().add(i.severity, n + 1); }
        }
    }
    let mut h = String::new();
    let (busy, quiet): (Vec<_>, Vec<_>) = r.hosts.iter().enumerate().partition(|(i, h)| !h.services.is_empty() || !h.os.is_empty() || !h.names.is_empty() || by_host.contains_key(i));
    for (i, x) in busy {
        w!(h, "<article class=\"host\" id=\"h{}\" data-group>\n<div class=\"head\" data-key><h3>{}</h3>", i + 1, E(&x.ip));
        if let Some(n) = &x.name { w!(h, "<span class=\"hn\">{}</span>", E(n)); }
        if let Some(t) = by_host.get(&i) { h.push_str(&t.link()); }
        w!(h, "<dl class=\"kv\">{}", fact("Ports", format!("{} open, {} closed, {} filtered", thousands(x.services.len() as u64), thousands(x.closed as u64), thousands(x.filtered as u64))));
        if !x.os.is_empty() { h.push_str(&fact("System", E(&x.os))); }
        if !x.names.is_empty() { h.push_str(&wide("Names", names(&x.names))); }
        h.push_str("</dl></div>\n");
        if !x.services.is_empty() {
            w!(h, "<table class=\"svc\"><caption class=\"vh\">Services on {}</caption>\n<thead><tr><th scope=\"col\">Port</th><th scope=\"col\">State</th><th scope=\"col\">Service</th><th scope=\"col\">Version</th><th scope=\"col\">Findings</th></tr></thead>\n", E(&x.ip));
            for s in &x.services { service(&mut h, s, by_port.get(&(i, s.port))); }
            h.push_str("</table>\n");
        }
        h.push_str("</article>\n");
    }
    if !quiet.is_empty() {
        let list: Vec<String> = quiet.iter().map(|(_, x)| format!("<code data-part>{}{}</code> ", E(&x.ip), x.name.as_deref().map(|n| format!(" {}", E(n))).unwrap_or_default())).collect();
        w!(h, "<div class=\"quiet\" data-group data-each><p data-key>No open ports on {}</p><div>{}</div></div>\n", plural(quiet.len(), "host", "hosts"), fold(&list, 24, "hosts"));
    }
    Some(Section { id: "hosts", label: "Hosts", count: r.hosts.len(), body: h })
}

fn service(h: &mut String, s: &Service, t: Option<&Tally>) {
    w!(h, "<tbody data-part>\n<tr><th scope=\"row\">{}<span>/{}</span></th><td>{}</td><td>{}{}</td><td>{}", s.port, E(&s.proto), E(&s.state),
        E(if s.name.is_empty() { "unknown" } else { &s.name }), if s.tls { " <span class=\"cat\">TLS</span>" } else { "" }, E(&s.product));
    if !s.version.is_empty() { w!(h, " <b>{}</b>", E(&s.version)); }
    if !s.info.is_empty() { w!(h, " <span class=\"info-text\">{}</span>", E(&s.info)); }
    w!(h, "</td><td>{}</td></tr>\n", t.map(Tally::link).unwrap_or_default());
    let mut facts: Vec<String> = s.details.iter().map(|d| fact(&label(&d.key), E(&d.value))).collect();
    facts.extend(s.cert.iter().flat_map(cert));
    if !facts.is_empty() {
        // The same rule as in `fold`, but a definition list may not contain a disclosure.
        let (a, b) = facts.split_at(if facts.len() > 14 { 12 } else { facts.len() });
        w!(h, "<tr class=\"more\"><td colspan=\"5\"><dl class=\"kv\">{}</dl>", a.concat());
        if !b.is_empty() { w!(h, "<details><summary>{} more details</summary><dl class=\"kv\">{}</dl></details>", b.len(), b.concat()); }
        h.push_str("</td></tr>\n");
    }
    h.push_str("</tbody>\n");
}

fn tls(r: &Report) -> Option<Section> {
    if r.tls.is_empty() { return None; }
    let mut h = String::new();
    for a in &r.tls {
        let class = match a.grade.chars().next() { Some('A') => "good", Some('B') => "low", Some('C' | 'D') => "medium", Some('E' | 'F') => "critical", _ => "info" };
        w!(h, "<article class=\"tls\" data-group>\n<div class=\"grade {class}\"><span class=\"vh\">Grade </span>{}</div>\n<div class=\"body\" data-key>\n<h3>{}</h3>\n",
            E(if a.grade.is_empty() { "?" } else { &a.grade }), Link(&a.target));
        if a.grade == "T" { h.push_str("<p class=\"detail\">T: the settings are fine, but the certificate is not trusted.</p>\n"); }
        if let Some(c) = &a.cert { w!(h, "<dl class=\"kv\">{}</dl>\n", cert(c).concat()); }
        h.push_str("</div>\n");
        if !a.protocols.is_empty() {
            w!(h, "<table class=\"ciphers\"><caption class=\"vh\">Protocols and ciphers of {}</caption>\n<thead><tr><th scope=\"col\">Protocol</th><th scope=\"col\">Cipher suite</th><th scope=\"col\">Strength</th></tr></thead>\n", E(&a.target));
        }
        for p in &a.protocols {
            let old = matches!(p.name.as_str(), "SSLv2" | "SSLv3" | "TLS 1.0" | "TLS 1.1");
            let name = format!("{}{}", E(&p.name), if old { " <span class=\"cat\">outdated</span>" } else { "" });
            h.push_str("<tbody data-part>\n");
            if p.ciphers.is_empty() { w!(h, "<tr><th scope=\"rowgroup\">{name}</th><td>accepted, no cipher recorded</td><td></td></tr>\n"); }
            for (i, c) in p.ciphers.iter().enumerate() {
                h.push_str("<tr>");
                if i == 0 { w!(h, "<th scope=\"rowgroup\" rowspan=\"{}\">{name}</th>", p.ciphers.len()); }
                let mark = match c.strength.as_str() { "strong" => String::new(), "weak" => gauge(Severity::Medium), "insecure" => gauge(Severity::Critical), _ => String::new() };
                w!(h, "<td><code>{}</code></td><td class=\"{}\">{mark}{}</td></tr>\n", E(&c.name), if mark.is_empty() { "fine" } else { "bad" }, E(&c.strength));
            }
            h.push_str("</tbody>\n");
        }
        h.push_str(if a.protocols.is_empty() { "</article>\n" } else { "</table>\n</article>\n" });
    }
    Some(Section { id: "tls", label: "TLS", count: r.tls.len(), body: h })
}

/// A long table that the script can sort, filter and shorten. Columns whose
/// name starts with `#` hold numbers. `row` writes the cells of one row.
fn table<T>(h: &mut String, name: &str, cols: &[&str], items: &[T], row: impl Fn(&mut String, &T)) {
    w!(h, "<div class=\"scroll\" role=\"region\" aria-label=\"{name}\" tabindex=\"0\"><table class=\"list\" data-list>\n<thead><tr>");
    for c in cols {
        match c.strip_prefix('#') { Some(c) => w!(h, "<th scope=\"col\" class=\"num\">{c}</th>"), None => w!(h, "<th scope=\"col\">{c}</th>") }
    }
    h.push_str("</tr></thead>\n<tbody>\n");
    for (i, x) in items.iter().enumerate() {
        // The browser lays out only the first rows, which keeps huge reports fast.
        if i == ROWS { h.push_str("</tbody>\n<tbody class=\"late\">\n"); }
        h.push_str("<tr>");
        row(h, x);
        h.push_str("</tr>\n");
    }
    h.push_str("</tbody>\n</table></div>\n");
}

fn status(code: u16) -> String {
    if code == 0 { return "<span class=\"st s0\" title=\"seen, but not requested\">not requested</span>".into(); }
    format!("<span class=\"st s{}\">{code}</span>", code / 100 % 10)
}

fn endpoints(r: &Report) -> Option<Section> {
    if r.endpoints.is_empty() { return None; }
    const KINDS: [(&str, &str); 6] = [("page", "Pages"), ("form", "Forms"), ("api", "API endpoints"), ("script", "Scripts"), ("file", "Files"), ("external", "External links")];
    let rank = |k: &str| KINDS.iter().position(|x| x.0 == k).unwrap_or(KINDS.len());
    let mut all: Vec<&Endpoint> = r.endpoints.iter().collect();
    all.sort_by(|a, b| (rank(&a.kind), &a.kind).cmp(&(rank(&b.kind), &b.kind)));
    let mut h = String::new();
    for group in all.chunk_by(|a, b| a.kind == b.kind) {
        let Some(kind) = group.first().map(|e| e.kind.as_str()) else { continue };
        let name = KINDS.iter().find(|x| x.0 == kind).map_or_else(|| E(if kind.is_empty() { "Other" } else { kind }).to_string(), |x| x.1.to_string());
        w!(h, "<div class=\"kind\"><h3>{name} <span class=\"n\" data-kind>{}</span></h3>\n", thousands(group.len() as u64));
        table(&mut h, &name, &["Method", "Address", "Parameters", "Status", "Found in"], group, |h, e| {
            let params: Vec<String> = e.params.iter().map(|p| format!("<code>{}</code> ", E(p))).collect();
            w!(h, "<td>{}</td><td class=\"url\">{}</td><td class=\"params\">{}</td><td>{}</td><td class=\"src\">{}</td>",
                E(&e.method), Link(&e.url), fold(&params, 12, "parameters"), status(e.status), Link(&e.source));
        });
        h.push_str("</div>\n");
    }
    Some(Section { id: "endpoints", label: "Endpoints", count: r.endpoints.len(), body: h })
}

fn content(r: &Report) -> Option<Section> {
    if r.hits.is_empty() { return None; }
    let mut codes: Vec<u16> = r.hits.iter().map(|x| x.status).collect();
    codes.sort_unstable();
    let tally: Vec<String> = codes.chunk_by(|a, b| a == b).filter_map(|c| Some(format!("<li>{} {}</li>", status(*c.first()?), thousands(c.len() as u64)))).collect();
    let mut h = format!("<ul class=\"codes\" aria-label=\"Responses by status\">{}</ul>\n", tally.concat());
    table(&mut h, "Discovered content", &["Status", "Address", "Input", "#Bytes", "#Words", "#Lines", "#Time (ms)", "Redirects to"], &r.hits, |h, x| {
        w!(h, "<td>{}</td><td class=\"url\">{}</td><td class=\"src\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"src\">{}</td>",
            status(x.status), Link(&x.url), E(&x.input), thousands(x.size), thousands(x.words as u64), thousands(x.lines as u64), thousands(x.ms), Link(x.redirect.as_deref().unwrap_or("")));
    });
    Some(Section { id: "content", label: "Discovered content", count: r.hits.len(), body: h })
}

fn dns(r: &Report) -> Option<Section> {
    if r.records.is_empty() { return None; }
    let mut h = String::new();
    table(&mut h, "DNS records", &["Name", "Type", "Value"], &r.records, |h, x| {
        w!(h, "<td class=\"url\">{}</td><td>{}</td><td class=\"url\">{}</td>", E(&x.name), E(&x.kind), E(&x.value));
    });
    Some(Section { id: "dns", label: "DNS records", count: r.records.len(), body: h })
}

fn next(r: &Report) -> Option<Section> {
    if r.next.is_empty() { return None; }
    let mut h = String::from("<ol class=\"steps\">\n");
    for s in &r.next {
        w!(h, "<li data-group><div data-key><p><b>{}</b> <span class=\"target\">{}</span></p><pre><code>{}</code></pre></div></li>\n", E(&s.reason), E(&s.target), E(&s.command));
    }
    h.push_str("</ol>\n");
    Some(Section { id: "next", label: "What to try next", count: r.next.len(), body: h })
}

/// Base64 SHA-256 for the content security policy. The TLS library brings the hash along.
fn sha256(s: &str) -> String {
    use tokio_rustls::rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let Some(suite) = TLS13_AES_128_GCM_SHA256.tls13() else { return String::new() };
    let mut out = String::new();
    for c in suite.common.hash_provider.hash(s.as_bytes()).as_ref().chunks(3) {
        let n = c.iter().chain(&[0, 0]).take(3).fold(0, |n, b| n << 8 | usize::from(*b));
        for i in 0..4 { out.push(if i > c.len() { '=' } else { char::from(ABC[n >> (18 - 6 * i) & 63]) }); }
    }
    out
}

const ICON: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48' fill='%23e5482d' stroke='%23e5482d' stroke-width='3' stroke-linecap='round'%3E\
%3Cpath d='M18.5 5.5c2 4.5 1.5 11-3 14S4.5 21 2.6 16 3 5.5 8 3c-.8 4 .2 7.6 3.2 10.2 3.4-1.8 5.8-4.2 7.3-7.7zM29.5 5.5c-2 4.5-1.5 11 3 14s11 1.5 12.9-3.5S45 5.5 40 3c.8 4-.2 7.6-3.2 10.2-3.4-1.8-5.8-4.2-7.3-7.7z' stroke='none'/%3E\
%3Cellipse cx='24' cy='33' rx='13' ry='9.5' stroke='none'/%3E%3Cpath fill='none' d='M9 20q0 6 5 8.5M39 20q0 6-5 8.5M9 34l-6-1M10 39l-5 3M39 34l6-1M38 39l5 3'/%3E%3C/svg%3E";

const SYMBOLS: &str = "<svg width=\"0\" height=\"0\" class=\"defs\" aria-hidden=\"true\">\
<symbol id=\"crab\" viewBox=\"0 0 48 48\"><path fill=\"currentColor\" d=\"M18.5 5.5c2 4.5 1.5 11-3 14S4.5 21 2.6 16 3 5.5 8 3c-.8 4 .2 7.6 3.2 10.2 3.4-1.8 5.8-4.2 7.3-7.7zM29.5 5.5c-2 4.5-1.5 11 3 14s11 1.5 12.9-3.5S45 5.5 40 3c.8 4-.2 7.6-3.2 10.2-3.4-1.8-5.8-4.2-7.3-7.7z\"/>\
<path fill=\"currentColor\" fill-rule=\"evenodd\" d=\"M24 23.5c7.2 0 13 4 13 9.5s-5.8 9.5-13 9.5S11 38.5 11 33s5.8-9.5 13-9.5zM19.5 28a2 2 0 1 0 0 4 2 2 0 0 0 0-4zm9 0a2 2 0 1 0 0 4 2 2 0 0 0 0-4z\"/>\
<path fill=\"none\" stroke=\"currentColor\" stroke-width=\"3\" stroke-linecap=\"round\" d=\"M9 20q0 6 5 8.5M39 20q0 6-5 8.5M8 34l-5-1M9 39l-4.5 3M40 34l5-1M39 39l4.5 3\"/></symbol>\
<symbol id=\"lv1\" viewBox=\"0 0 17 14\"><path d=\"M0 10h2.6v4H0z\"/><path class=\"off\" d=\"M3.6 8h2.6v6H3.6zM7.2 5.5h2.6V14H7.2zM10.8 3h2.6v11h-2.6zM14.4 0H17v14h-2.6z\"/></symbol>\
<symbol id=\"lv2\" viewBox=\"0 0 17 14\"><path d=\"M0 10h2.6v4H0zM3.6 8h2.6v6H3.6z\"/><path class=\"off\" d=\"M7.2 5.5h2.6V14H7.2zM10.8 3h2.6v11h-2.6zM14.4 0H17v14h-2.6z\"/></symbol>\
<symbol id=\"lv3\" viewBox=\"0 0 17 14\"><path d=\"M0 10h2.6v4H0zM3.6 8h2.6v6H3.6zM7.2 5.5h2.6V14H7.2z\"/><path class=\"off\" d=\"M10.8 3h2.6v11h-2.6zM14.4 0H17v14h-2.6z\"/></symbol>\
<symbol id=\"lv4\" viewBox=\"0 0 17 14\"><path d=\"M0 10h2.6v4H0zM3.6 8h2.6v6H3.6zM7.2 5.5h2.6V14H7.2zM10.8 3h2.6v11h-2.6z\"/><path class=\"off\" d=\"M14.4 0H17v14h-2.6z\"/></symbol>\
<symbol id=\"lv5\" viewBox=\"0 0 17 14\"><path d=\"M0 10h2.6v4H0zM3.6 8h2.6v6H3.6zM7.2 5.5h2.6V14H7.2zM10.8 3h2.6v11h-2.6zM14.4 0H17v14h-2.6z\"/></symbol>\
<symbol id=\"find\" viewBox=\"0 0 16 16\"><path fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" d=\"M11 11l3.5 3.5M12 7A5 5 0 1 1 2 7a5 5 0 0 1 10 0z\"/></symbol>\
<symbol id=\"half\" viewBox=\"0 0 16 16\"><path fill=\"currentColor\" d=\"M8 1a7 7 0 1 0 0 14A7 7 0 0 0 8 1zm0 1.8v10.4A5.2 5.2 0 0 1 8 2.8z\"/></symbol>\
<symbol id=\"stop\" viewBox=\"0 0 16 16\"><path fill=\"currentColor\" d=\"M5 .8h6L15.2 5v6L11 15.2H5L.8 11V5zM7 4v5h2V4zm0 6.2v1.9h2v-1.9z\"/></symbol></svg>";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaping() {
        assert_eq!(E("<a b='c' d=\"e\">&\u{202e}\0\u{1b}[31m\nx").to_string(), "&lt;a b=&#39;c&#39; d=&quot;e&quot;&gt;&amp;[31m x");
    }
    #[test]
    fn only_web_addresses_become_links() {
        assert!(Link("https://a/?x=\"><script>").to_string().starts_with("<a href=\"https://a/?x=&quot;&gt;&lt;script&gt;\" "));
        for s in ["javascript:alert(1)", "javascript://x/%0aalert(1)", "data:text/html,x", "//evil", "http:evil", "http://", "java\nscript://x", "http://a b", "ftp://a"] {
            assert!(!Link(s).to_string().contains("<a"), "{s}");
        }
    }
    #[test]
    fn hash_matches_known_answers() {
        assert_eq!(sha256(""), "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
        assert_eq!(sha256("abc"), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
    }
}

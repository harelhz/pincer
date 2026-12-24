//! Markdown for GitHub and other viewers.
//!
//! Target data must not turn into links, images, HTML or mentions. Short facts
//! go into code spans, where nothing has a meaning. Prose is escaped, and text
//! that GitHub would link even so (addresses, mentions, issue numbers) becomes
//! a code span as well.
use super::*;

macro_rules! w { ($h:expr, $($t:tt)*) => { { let _ = write!($h, $($t)*); } } }

/// Text as a code span. Pipes would end a table cell even inside of one.
fn code(s: &str) -> String {
    let s: String = plain(s).collect();
    let s = s.trim();
    if s.is_empty() { return String::new(); }
    if s.contains('|') {
        let mut out = String::from("<code>");
        for c in s.chars() {
            if c.is_ascii_punctuation() { w!(out, "&#{};", u32::from(c)); } else { out.push(c); }
        }
        return out + "</code>";
    }
    let longest = s.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    // Backticks at the ends need a space, which the viewer removes again.
    if longest > 0 { format!("{fence} {s} {fence}") } else { format!("{fence}{s}{fence}") }
}

/// Text as prose.
fn text(s: &str) -> String {
    let s: String = plain(s).collect();
    let s = s.trim();
    let low = s.to_ascii_lowercase();
    if s.contains(['@', '#', '$']) || ["://", "www.", "gh-", "mailto:", "xmpp:"].iter().any(|t| low.contains(t)) { return code(s); }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c == '|' { out.push_str("&#124;"); continue; }
        if "\\`*_{}[]<>~!&".contains(c) { out.push('\\'); }
        out.push(c);
    }
    out
}

fn heading(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

fn table(h: &mut String, head: &[&str], rows: impl Iterator<Item = Vec<String>>) {
    w!(h, "| {} |\n|{}\n", head.join(" | "), head.iter().map(|c| if c.starts_with("Bytes") || c.starts_with("Words") || c.starts_with("Lines") { " ---: |" } else { " --- |" }).collect::<String>());
    for r in rows { w!(h, "| {} |\n", r.join(" | ")); }
    h.push('\n');
}

/// A list of facts, one per line.
fn facts(h: &mut String, list: &[(String, String)]) {
    for (k, v) in list.iter().filter(|(_, v)| !v.is_empty()) { w!(h, "- {}: {v}\n", text(k)); }
}

fn codes(list: &[String]) -> String { list.iter().map(|n| code(n)).collect::<Vec<_>>().join(", ") }

fn cert(c: &Cert) -> Vec<(String, String)> {
    vec![
        ("Certificate".into(), code(&c.subject)),
        ("Issuer".into(), if c.self_signed { "self-signed".into() } else { code(&c.issuer) }),
        (if c.expired { "Expired" } else { "Valid until" }.into(), text(&c.not_after)),
        ("Valid for".into(), codes(&c.names)),
    ]
}

pub(super) fn render(r: &Report) -> String {
    let mut h = format!("# pincer {} report: {}\n\n", text(&r.tool), code(&r.target));
    if r.interrupted { h.push_str("> [!WARNING]\n> This run was stopped early, so the results are partial. Something that is missing here may simply not have been checked.\n\n"); }
    table(&mut h, &["Started", "Duration", "Version", "Overall risk"], std::iter::once(vec![
        text(&r.started), duration(r.seconds), text(&r.version),
        r.risk().map_or("no findings".into(), |s| format!("**{}**", heading(s.name()))),
    ]));
    findings(&mut h, r);
    hosts(&mut h, r);
    tls(&mut h, r);
    if !r.endpoints.is_empty() {
        h.push_str("## Crawled endpoints\n\n");
        let mut all: Vec<&Endpoint> = r.endpoints.iter().collect();
        all.sort_by(|a, b| a.kind.cmp(&b.kind));
        table(&mut h, &["Kind", "Method", "Address", "Parameters", "Status", "Found in"], all.iter().map(|e| vec![
            text(&e.kind), text(&e.method), code(&e.url), codes(&e.params), if e.status == 0 { "not requested".into() } else { e.status.to_string() }, code(&e.source),
        ]));
    }
    if !r.hits.is_empty() {
        h.push_str("## Discovered content\n\n");
        table(&mut h, &["Status", "Address", "Input", "Bytes", "Words", "Lines", "Redirects to"], r.hits.iter().map(|x| vec![
            x.status.to_string(), code(&x.url), code(&x.input), thousands(x.size), thousands(x.words as u64), thousands(x.lines as u64), code(x.redirect.as_deref().unwrap_or("")),
        ]));
    }
    if !r.records.is_empty() {
        h.push_str("## DNS records\n\n");
        table(&mut h, &["Name", "Type", "Value"], r.records.iter().map(|x| vec![code(&x.name), text(&x.kind), code(&x.value)]));
    }
    if !r.next.is_empty() {
        h.push_str("## What to try next\n\n");
        for s in &r.next {
            let cmd: String = plain(&s.command).collect();
            // The fence has to be longer than any run of backticks inside.
            let fence = "`".repeat(cmd.split(|c| c != '`').map(str::len).max().unwrap_or(0).max(2) + 1);
            w!(h, "**{}** {}\n\n{fence}sh\n{}\n{fence}\n\n", text(&s.reason), code(&s.target), cmd.trim());
        }
    }
    w!(h, "---\n\nMade by pincer {}. Severities are estimates by the tool, and findings based on a version number are hints.\n", text(&r.version));
    h
}

fn findings(h: &mut String, r: &Report) {
    if r.findings.is_empty() { return; }
    h.push_str("## Findings\n\n");
    table(h, &["Critical", "High", "Medium", "Low", "Info"], std::iter::once(Severity::ALL.iter().map(|s| thousands(r.count(*s) as u64)).collect()));
    for i in r.issues() {
        w!(h, "### {}: {}\n\n", heading(i.severity.name()), text(i.title));
        facts(h, &[("Category".into(), text(i.category))]);
        if let [f] = i.at.as_slice() {
            facts(h, &[("Target".into(), code(&f.target)), ("Detail".into(), text(&f.detail))]);
        }
        facts(h, &[("Fix".into(), text(i.fix))]);
        h.push('\n');
        if i.at.len() > 1 { table(h, &["Target", "Detail"], i.at.iter().map(|f| vec![code(&f.target), text(&f.detail)])); }
    }
}

fn hosts(h: &mut String, r: &Report) {
    if r.hosts.is_empty() { return; }
    h.push_str("## Hosts\n\n");
    for x in &r.hosts {
        w!(h, "### {}{}\n\n", code(&x.ip), x.name.as_deref().map(|n| format!(" {}", code(n))).unwrap_or_default());
        facts(h, &[
            ("Ports".into(), format!("{} open, {} closed, {} filtered", x.services.len(), x.closed, x.filtered)),
            ("System".into(), text(&x.os)),
            ("Names".into(), codes(&x.names)),
        ]);
        h.push('\n');
        if x.services.is_empty() { continue; }
        table(h, &["Port", "State", "Service", "Version", "Information"], x.services.iter().map(|s| vec![
            format!("{}/{}", s.port, text(&s.proto)), text(&s.state), format!("{}{}", text(&s.name), if s.tls { " (TLS)" } else { "" }),
            text(format!("{} {}", s.product, s.version).trim()), text(&s.info),
        ]));
        for s in x.services.iter().filter(|s| !s.details.is_empty() || s.cert.is_some()) {
            w!(h, "**{}/{} {}**\n\n", s.port, text(&s.proto), text(&s.name));
            let mut list: Vec<_> = s.details.iter().map(|d| (d.key.replace('_', " "), code(&d.value))).collect();
            list.extend(s.cert.iter().flat_map(cert));
            facts(h, &list);
            h.push('\n');
        }
    }
}

fn tls(h: &mut String, r: &Report) {
    if r.tls.is_empty() { return; }
    h.push_str("## TLS\n\n");
    for a in &r.tls {
        w!(h, "### {}: grade {}\n\n", code(&a.target), text(if a.grade.is_empty() { "unknown" } else { &a.grade }));
        if let Some(c) = &a.cert { facts(h, &cert(c)); h.push('\n'); }
        let rows: Vec<_> = a.protocols.iter().flat_map(|p| {
            let none = p.ciphers.is_empty().then(|| vec![text(&p.name), "none recorded".into(), String::new()]);
            none.into_iter().chain(p.ciphers.iter().map(|c| vec![text(&p.name), code(&c.name), if c.strength == "strong" { "strong".into() } else { format!("**{}**", text(&c.strength)) }]))
        }).collect();
        if !rows.is_empty() { table(h, &["Protocol", "Cipher suite", "Strength"], rows.into_iter()); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn code_spans_cannot_be_closed() {
        assert_eq!(code("a`b``c"), "``` a`b``c ```");
        assert_eq!(code("a|b"), "<code>a&#124;b</code>");
        assert_eq!(code("</code><img>|"), "<code>&#60;&#47;code&#62;&#60;img&#62;&#124;</code>");
        assert_eq!(code(" \n"), "");
    }
    #[test]
    fn prose_is_inert() {
        assert_eq!(text("![x](y) <b> a|b"), r"\!\[x\](y) \<b\> a&#124;b");
        for s in ["see http://evil", "www.evil.com", "hi @admin", "a@b.c", "fixes #1"] { assert!(text(s).starts_with('`'), "{s}"); }
    }
}

//! XML in the format of `nmap -oX`, so that everything that imports nmap scans
//! can import this too.
//!
//! What nmap has no element for is written the way its scripts do it: as
//! `script` elements with ids that start with `pincer-`, under the port or
//! host they belong to, or at the end of the run.
use super::*;
use std::fmt;

macro_rules! w { ($h:expr, $($t:tt)*) => { { let _ = write!($h, $($t)*); } } }

/// Untrusted text for attributes and elements. XML 1.0 has no way to write
/// control characters or U+FFFE and U+FFFF, not even escaped.
struct E<'a>(&'a str);

impl fmt::Display for E<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { plain(self.0).try_for_each(|c| escape(f, c)) }
}

/// Text put together here from cleaned parts, which may have line breaks.
struct Lines<'a>(&'a str);

impl fmt::Display for Lines<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.chars().try_for_each(|c| if c == '\n' { f.write_str("&#xa;") } else { escape(f, c) })
    }
}

fn escape(f: &mut fmt::Formatter, c: char) -> fmt::Result {
    match c {
        '&' => f.write_str("&amp;"),
        '<' => f.write_str("&lt;"),
        '>' => f.write_str("&gt;"),
        '"' => f.write_str("&quot;"),
        '\'' => f.write_str("&apos;"),
        '\u{fffe}' | '\u{ffff}' => Ok(()),
        c if c.is_control() => Ok(()),
        c => f.write_char(c),
    }
}

/// One script result: a readable `output`, and the same facts as elements.
#[derive(Default)]
struct Script { output: String, body: String }

impl Script {
    /// Add one entry with named fields; empty ones are left out.
    fn add(&mut self, line: &str, fields: &[(&str, &str)]) {
        let line: String = plain(line).collect();
        w!(self.output, "\n  {}", line.trim());
        self.body.push_str("<table>");
        for (k, v) in fields.iter().filter(|(_, v)| !v.is_empty()) { w!(self.body, "<elem key=\"{k}\">{}</elem>", E(v)); }
        self.body.push_str("</table>");
    }
    fn write(&self, h: &mut String, id: &str) {
        if !self.output.is_empty() { w!(h, "<script id=\"pincer-{id}\" output=\"{}\">{}</script>", Lines(&self.output), self.body); }
    }
}

/// Scripts by id, in a fixed order.
type Scripts = std::collections::BTreeMap<&'static str, Script>;

fn attr(h: &mut String, name: &str, value: &str) {
    if !value.is_empty() { w!(h, " {name}=\"{}\"", E(value)); }
}

pub(super) fn render(r: &Report) -> String {
    let places = r.places();
    // Sort everything beyond ports under the port, the host or the run.
    let (mut ports, mut hosts, mut run) = (HashMap::<(usize, u16), Scripts>::new(), HashMap::<usize, Scripts>::new(), Scripts::new());
    let mut at = |target: &str, id: &'static str, line: &str, fields: &[(&str, &str)]| {
        let slot = match places.find(target) {
            Some((h, Some(p))) if r.hosts.get(h).is_some_and(|x| x.services.iter().any(|s| s.port == p)) => ports.entry((h, p)).or_default(),
            Some((h, _)) => hosts.entry(h).or_default(),
            None => &mut run,
        };
        slot.entry(id).or_default().add(line, fields);
    };
    for f in &r.findings {
        at(&f.target, "findings", &format!("{}: {} {}", f.severity.name().to_uppercase(), f.title, f.detail), &[
            ("severity", f.severity.name()), ("category", &f.category), ("title", &f.title), ("detail", &f.detail), ("target", &f.target), ("fix", &f.fix),
        ]);
    }
    for a in &r.tls {
        at(&a.target, "tls", &format!("{}: grade {}", a.target, a.grade), &[("target", &a.target), ("grade", &a.grade)]);
        for (p, c) in a.protocols.iter().flat_map(|p| p.ciphers.iter().map(move |c| (p, c))) {
            at(&a.target, "tls", &format!("{} {} - {}", p.name, c.name, c.strength), &[("protocol", &p.name), ("cipher", &c.name), ("strength", &c.strength)]);
        }
    }
    let add = |run: &mut Scripts, id, line: String, fields: &[(&str, &str)]| run.entry(id).or_default().add(&line, fields);
    for x in &r.hits {
        let to = x.redirect.as_deref().unwrap_or("");
        add(&mut run, "content", format!("{} {} {to}", x.status, x.url), &[
            ("url", &x.url), ("input", &x.input), ("status", &x.status.to_string()), ("size", &x.size.to_string()), ("words", &x.words.to_string()), ("lines", &x.lines.to_string()), ("redirect", to),
        ]);
    }
    for e in &r.endpoints {
        let params = e.params.join(", ");
        add(&mut run, "endpoints", format!("{} {} {} {params}", e.kind, e.method, e.url), &[
            ("url", &e.url), ("kind", &e.kind), ("method", &e.method), ("params", &params), ("status", &e.status.to_string()), ("source", &e.source),
        ]);
    }
    for x in &r.records { add(&mut run, "dns", format!("{} {} {}", x.name, x.kind, x.value), &[("name", &x.name), ("type", &x.kind), ("value", &x.value)]); }
    for s in &r.next { add(&mut run, "next", format!("{}: {}", s.reason, s.command), &[("target", &s.target), ("reason", &s.reason), ("command", &s.command)]); }

    let start = epoch(&r.started);
    let secs = if r.seconds.is_finite() { r.seconds.clamp(0.0, 1e10) } else { 0.0 };
    let end = start.unwrap_or(0) + secs.round() as i64;
    let mut h = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n");
    // The DTD allows no other scanner name; `args` tells who really made this.
    w!(h, "<!-- Made by pincer in the format of nmap -oX -->\n<nmaprun scanner=\"nmap\" args=\"{}\"", E(&format!("pincer {} {}", r.tool, r.target)));
    if let Some(s) = start { w!(h, " start=\"{s}\" startstr=\"{}\"", E(&r.started)); }
    w!(h, " version=\"{}\" xmloutputversion=\"1.05\">\n<verbose level=\"0\"/>\n<debugging level=\"0\"/>\n", E(&r.version));
    let mut up = 0;
    for (i, x) in r.hosts.iter().enumerate() { up += usize::from(host(&mut h, x, i, &ports, hosts.get(&i))); }
    if !run.is_empty() {
        h.push_str("<postscript>");
        for (id, s) in &run { s.write(&mut h, id); }
        h.push_str("</postscript>\n");
    }
    let total = r.hosts.len();
    w!(h, "<runstats><finished time=\"{end}\" timestr=\"{}\" elapsed=\"{secs:.2}\" summary=\"pincer done: {}, {up} up, in {secs:.2} seconds\"", stamp(end), plural(total, "host", "hosts"));
    h.push_str(if r.interrupted { " exit=\"error\" errormsg=\"stopped early, the results are partial\"/>" } else { " exit=\"success\"/>" });
    w!(h, "<hosts up=\"{up}\" down=\"{}\" total=\"{total}\"/></runstats>\n</nmaprun>\n", total - up);
    h
}

/// Write one host; true if it answered at all.
fn host(h: &mut String, x: &Host, i: usize, ports: &HashMap<(usize, u16), Scripts>, scripts: Option<&Scripts>) -> bool {
    let (up, why) = match (x.services.is_empty(), x.closed) { (false, _) => (true, "syn-ack"), (true, 1..) => (true, "conn-refused"), _ => (false, "no-response") };
    // Silence on every port is not proof that a host is down.
    w!(h, "<host><status state=\"{}\" reason=\"{why}\" reason_ttl=\"0\"/>\n<address addr=\"{}\" addrtype=\"{}\"/>\n<hostnames>",
        if up { "up" } else { "unknown" }, E(&x.ip), if x.ip.contains(':') { "ipv6" } else { "ipv4" });
    if let Some(n) = &x.name { w!(h, "<hostname name=\"{}\" type=\"user\"/>", E(n)); }
    for n in x.names.iter().filter(|n| Some(*n) != x.name.as_ref()) { w!(h, "<hostname name=\"{}\"/>", E(n)); }
    h.push_str("</hostnames>\n<ports>");
    for (state, reason, n) in [("closed", "conn-refused", x.closed), ("filtered", "no-response", x.filtered)] {
        if n > 0 { w!(h, "<extraports state=\"{state}\" count=\"{n}\"><extrareasons reason=\"{reason}\" count=\"{n}\"/></extraports>\n"); }
    }
    for s in &x.services {
        // Targets do not name the protocol. If both are open, TCP is the better guess.
        let twin = s.proto == "udp" && x.services.iter().any(|o| o.port == s.port && o.proto != "udp");
        service(h, s, ports.get(&(i, s.port)).filter(|_| !twin));
    }
    h.push_str("</ports>\n");
    // nmap states how sure it is. pincer's guess has no number, so claim no more than a coin toss.
    if !x.os.is_empty() { w!(h, "<os><osmatch name=\"{}\" accuracy=\"50\" line=\"0\"/></os>\n", E(&x.os)); }
    if let Some(s) = scripts {
        h.push_str("<hostscript>");
        for (id, s) in s { s.write(h, id); }
        h.push_str("</hostscript>\n");
    }
    h.push_str("</host>\n");
    up
}

fn service(h: &mut String, s: &Service, scripts: Option<&Scripts>) {
    let udp = s.proto == "udp";
    let proto = if matches!(s.proto.as_str(), "udp" | "sctp" | "ip") { &s.proto } else { "tcp" };
    let reason = match (s.state.as_str(), udp) { ("open", true) => "udp-response", ("open", false) => "syn-ack", ("closed", _) => "conn-refused", _ => "no-response" };
    w!(h, "<port protocol=\"{proto}\" portid=\"{}\"><state state=\"{}\" reason=\"{reason}\" reason_ttl=\"0\"/>", s.port, E(if s.state.is_empty() { "open" } else { &s.state }));
    // nmap calls HTTPS "http" inside an "ssl" tunnel, and importers look for exactly that.
    let name = match (s.name.as_str(), s.tls) {
        ("https", true) => "http", ("ldaps", true) => "ldap", ("imaps", true) => "imap", ("pop3s", true) => "pop3", ("smtps", true) => "smtp",
        ("", _) => "unknown", (n, _) => n,
    };
    let probed = !s.product.is_empty() || !s.version.is_empty() || s.tls || !s.details.is_empty();
    w!(h, "<service name=\"{}\"", E(name));
    for (k, v) in [("product", &s.product), ("version", &s.version), ("extrainfo", &s.info)] { attr(h, k, v); }
    if s.tls { h.push_str(" tunnel=\"ssl\""); }
    h.push_str(if probed { " method=\"probed\" conf=\"10\"/>" } else { " method=\"table\" conf=\"3\"/>" });
    if !s.details.is_empty() {
        let mut d = Script::default();
        for x in &s.details {
            let line: String = plain(&format!("{}: {}", x.key, x.value)).collect();
            w!(d.output, "\n  {line}");
            w!(d.body, "<elem key=\"{}\">{}</elem>", E(&x.key), E(&x.value));
        }
        d.write(h, "details");
    }
    if let Some(c) = &s.cert {
        let mut d = Script::default();
        d.add(&format!("Subject: {}, issuer: {}, not valid after: {}", c.subject, c.issuer, c.not_after), &[
            ("subject", &c.subject), ("issuer", &c.issuer), ("not_after", &c.not_after), ("names", &c.names.join(", ")),
            ("expired", &c.expired.to_string()), ("self_signed", &c.self_signed.to_string()),
        ]);
        d.write(h, "certificate");
    }
    for (id, s) in scripts.into_iter().flatten() { s.write(h, id); }
    h.push_str("</port>\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_legal_characters() {
        assert_eq!(E("a\0\u{b}\u{1b}\u{fffe}\u{ffff}\u{85}<&\"'>\n").to_string(), "a&lt;&amp;&quot;&apos;&gt; ");
        assert_eq!(Lines("a\nb").to_string(), "a&#xa;b");
    }
}

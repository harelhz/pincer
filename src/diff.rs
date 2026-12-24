//! Compare two saved JSON reports.
//!
//! Everything in a report is reduced to entries: a key that says what it is,
//! and named fields that say how it looks. Entries with the same key are
//! compared field by field, the rest is new or gone. What differs from run to
//! run without meaning anything (timing, counts of silent ports, where the
//! crawler happened to find a link) is not compared.
use crate::report::{Cert, Report, Severity};
use crate::ui;
use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::io::Write as _;
use std::path::PathBuf;

#[derive(clap::Args, Clone, Debug)]
pub struct DiffArgs {
    /// The earlier report (.json)
    pub old: PathBuf,
    /// The later report (.json)
    pub new: PathBuf,
    /// Print the differences as JSON
    #[arg(long)]
    pub json: bool,
    /// Exit with status 2 if there are differences
    #[arg(long)]
    pub exit_code: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Val { Text(String), Set(BTreeSet<String>) }

impl Val {
    fn is_empty(&self) -> bool { match self { Self::Text(s) => s.is_empty(), Self::Set(s) => s.is_empty() } }
    fn json(&self) -> Value { match self { Self::Text(s) => json!(s), Self::Set(s) => json!(s) } }
    fn show(&self) -> String {
        match self { Self::Text(s) => s.clone(), Self::Set(s) => s.iter().map(String::as_str).collect::<Vec<_>>().join(", ") }
    }
}

/// One thing in a report. `extra` is shown for context, but never compared.
#[derive(Clone, Debug)]
struct Entry { key: String, label: String, severity: Option<Severity>, fields: Vec<(&'static str, Val)>, extra: Vec<(&'static str, String)> }

impl Entry {
    fn new(key: impl AsRef<str>, label: impl AsRef<str>) -> Self {
        Self { key: ui::clean(key.as_ref()), label: ui::clean(label.as_ref()), severity: None, fields: Vec::new(), extra: Vec::new() }
    }
    fn text(mut self, name: &'static str, v: impl AsRef<str>) -> Self {
        self.fields.push((name, Val::Text(ui::clean(v.as_ref()))));
        self
    }
    fn set<S: AsRef<str>>(mut self, name: &'static str, v: impl IntoIterator<Item = S>) -> Self {
        self.fields.push((name, Val::Set(v.into_iter().map(|s| ui::clean(s.as_ref())).filter(|s| !s.is_empty()).collect())));
        self
    }
    fn cert(self, c: Option<&Cert>) -> Self {
        let Some(c) = c else { return self };
        self.text("certificate", &c.subject).text("issuer", if c.self_signed { "self-signed" } else { &c.issuer })
            .text("valid until", &c.not_after).text("expired", if c.expired { "yes" } else { "no" }).set("certificate names", &c.names)
    }
    fn json(&self) -> Value {
        let mut m = Map::new();
        m.insert("key".into(), json!(self.key));
        for (k, v) in self.fields.iter().filter(|(_, v)| !v.is_empty()) { m.insert(k.replace(' ', "_"), v.json()); }
        for (k, v) in self.extra.iter().filter(|(_, v)| !v.is_empty()) { m.insert(k.replace(' ', "_"), json!(v)); }
        Value::Object(m)
    }
}

struct Change { old: Entry, new: Entry }

impl Change {
    /// Name, old and new value of every field that differs. A field that one side lacks counts as empty.
    fn fields(&self) -> Vec<(&'static str, Val, Val)> {
        let get = |e: &Entry, k: &str, like: &Val| e.fields.iter().find(|f| f.0 == k).map(|f| f.1.clone())
            .unwrap_or(match like { Val::Text(_) => Val::Text(String::new()), Val::Set(_) => Val::Set(BTreeSet::new()) });
        let mut out: Vec<(&'static str, Val, Val)> = self.new.fields.iter().map(|(k, v)| (*k, get(&self.old, k, v), v.clone())).collect();
        for (k, v) in &self.old.fields {
            if !out.iter().any(|f| f.0 == *k) { out.push((k, v.clone(), get(&self.new, k, v))); }
        }
        out.retain(|(_, a, b)| a != b);
        out
    }
    fn json(&self) -> Value {
        let fields: Map<String, Value> = self.fields().into_iter().map(|(k, a, b)| (k.replace(' ', "_"), json!({ "old": a.json(), "new": b.json() }))).collect();
        json!({ "key": self.new.key, "fields": fields })
    }
}

struct Section { name: &'static str, title: &'static str, new: Vec<Entry>, gone: Vec<Entry>, changed: Vec<Change> }

impl Section {
    fn compare(name: &'static str, title: &'static str, old: Vec<Entry>, new: Vec<Entry>) -> Self {
        let mut s = Self { name, title, new: vec![], gone: vec![], changed: vec![] };
        let mut pairs: BTreeMap<String, (Vec<Entry>, Vec<Entry>)> = BTreeMap::new();
        for e in old { pairs.entry(e.key.clone()).or_default().0.push(e); }
        for e in new { pairs.entry(e.key.clone()).or_default().1.push(e); }
        for (_, (mut old, mut new)) in pairs {
            // One key can stand for several things, such as two TXT records. First drop what is the same on both sides.
            let id = |e: &Entry| format!("{:?}", e.fields);
            let (mut had, mut both) = (BTreeMap::<String, usize>::new(), BTreeMap::<String, usize>::new());
            for e in &old { *had.entry(id(e)).or_default() += 1; }
            new.retain(|e| match had.get_mut(&id(e)) {
                Some(n) if *n > 0 => { *n -= 1; *both.entry(id(e)).or_default() += 1; false }
                _ => true,
            });
            old.retain(|e| match both.get_mut(&id(e)) { Some(n) if *n > 0 => { *n -= 1; false } _ => true });
            // Pair up the rest, whatever order the runs found them in; what has no partner is new or gone.
            old.sort_by_cached_key(id);
            new.sort_by_cached_key(id);
            let n = old.len().min(new.len());
            s.gone.extend(old.split_off(n));
            s.new.extend(new.split_off(n));
            s.changed.extend(old.into_iter().zip(new).map(|(old, new)| Change { old, new }));
        }
        let rank = |e: &Entry| std::cmp::Reverse(e.severity);
        s.new.sort_by_key(rank);
        s.gone.sort_by_key(rank);
        s.changed.sort_by_key(|c| rank(&c.new));
        s
    }
    fn count(&self) -> usize { self.new.len() + self.gone.len() + self.changed.len() }
}

/// Clocks, uptimes, counters and connection numbers differ in every run.
fn volatile(key: &str) -> bool {
    key.to_lowercase().split(|c: char| !c.is_alphanumeric())
        .any(|w| matches!(w, "time" | "date" | "clock" | "skew" | "uptime" | "started" | "boot" | "load" | "memory" | "clients" | "systime" | "currenttime" | "timestamp" | "pid" | "connection" | "connections" | "thread" | "salt" | "nonce" | "challenge" | "cookie" | "session" | "rtt"))
}

/// Name in the JSON, heading and content of every section.
fn entries(r: &Report) -> Vec<(&'static str, &'static str, Vec<Entry>)> {
    let hosts = r.hosts.iter().map(|h| Entry::new(&h.ip, "").text("name", h.name.as_deref().unwrap_or("")).text("system", &h.os).set("names", &h.names)).collect();
    let ports = r.hosts.iter().flat_map(|h| h.services.iter().map(move |s| {
        let at = if h.ip.contains(':') { format!("[{}]:{}/{}", h.ip, s.port, s.proto) } else { format!("{}:{}/{}", h.ip, s.port, s.proto) };
        let label = [&s.name, &s.product, &s.version].into_iter().filter(|x| !x.is_empty()).map(String::as_str).collect::<Vec<_>>().join(" ");
        Entry::new(at, label).text("state", &s.state).text("service", &s.name).text("product", &s.product).text("version", &s.version)
            .text("information", if s.proto == "udp" && s.info.ends_with(" byte reply") { "" } else { &s.info }).text("tls", if s.tls { "yes" } else { "no" })
            .set("details", s.details.iter().filter(|d| !volatile(&d.key)).map(|d| format!("{}: {}", d.key, d.value))).cert(s.cert.as_ref())
    })).collect();
    let findings = r.findings.iter().map(|f| {
        let mut e = Entry::new(format!("{} {}", f.title, f.target), &f.category).text("severity", f.severity.name()).text("detail", &f.detail);
        e.severity = Some(f.severity);
        e.extra = vec![("title", ui::clean(&f.title)), ("target", ui::clean(&f.target)), ("category", ui::clean(&f.category)), ("fix", ui::clean(&f.fix))];
        e
    }).collect();
    let tls = r.tls.iter().map(|t| {
        Entry::new(&t.target, format!("grade {}", t.grade)).text("grade", &t.grade).set("protocols", t.protocols.iter().map(|p| &p.name))
            .set("ciphers", t.protocols.iter().flat_map(|p| p.ciphers.iter().map(move |c| format!("{} {} ({})", p.name, c.name, c.strength)))).cert(t.cert.as_ref())
    }).collect();
    let hits = r.hits.iter().map(|h| {
        // Where the address already contains the word there is no need to repeat it.
        let key = if h.url.contains(&h.input) { h.url.clone() } else { format!("{} {}", h.url, h.input) };
        // A rotating token changes the size of a page but seldom its number of words, so the size is only shown.
        let mut e = Entry::new(key, format!("{} ({} bytes)", h.status, h.size)).text("status", h.status.to_string()).text("words", h.words.to_string())
            .text("lines", h.lines.to_string()).text("redirect", h.redirect.as_deref().unwrap_or(""));
        e.extra = vec![("size", h.size.to_string())];
        e
    }).collect();
    let endpoints = r.endpoints.iter().map(|x| {
        let status = if x.status == 0 { String::new() } else { x.status.to_string() };
        let mut e = Entry::new(format!("{} {}", x.method, x.url), &x.kind).text("kind", &x.kind).text("status", status).set("parameters", &x.params);
        e.extra = vec![("source", ui::clean(&x.source))];
        e
    }).collect();
    let records = r.records.iter().map(|x| Entry::new(format!("{} {}", x.name, x.kind), &x.value).text("value", &x.value)).collect();
    vec![
        ("hosts", "Hosts", hosts), ("ports", "Ports", ports), ("findings", "Findings", findings), ("tls", "TLS", tls),
        ("content", "Discovered content", hits), ("endpoints", "Endpoints", endpoints), ("dns", "DNS records", records),
    ]
}

/// Reasons to read the result with care.
fn notes(old: &Report, new: &Report) -> Vec<String> {
    let mut out = Vec::new();
    let name = |s: &str| if s.is_empty() { "unknown".to_string() } else { ui::short(s, 80) };
    if old.tool != new.tool { out.push(format!("The reports come from different commands ({} and {}). What only one of them checks shows up as new or gone.", name(&old.tool), name(&new.tool))); }
    if old.target != new.target { out.push(format!("The reports are about different targets ({} and {}).", name(&old.target), name(&new.target))); }
    if old.version != new.version { out.push(format!("The reports were made by different versions of pincer ({} and {}), which may check different things.", name(&old.version), name(&new.version))); }
    if old.interrupted { out.push("The old report is partial, because that run was stopped early. Something new may just have been missed before.".into()); }
    if new.interrupted { out.push("The new report is partial, because that run was stopped early. Something gone may just not have been checked.".into()); }
    if new.started < old.started && !new.started.is_empty() { out.push("The second report is older than the first. The order is: pincer diff OLD NEW.".into()); }
    out
}

fn head(r: &Report) -> Value {
    // JSON may hold C1 control characters as they are, and terminals act on them.
    json!({ "tool": ui::clean(&r.tool), "target": ui::clean(&r.target), "started": ui::clean(&r.started), "version": ui::clean(&r.version) })
}

/// Everything that differs, and the notes for the reader.
pub struct Diff { sections: Vec<Section>, notes: Vec<String>, old: Value, new: Value }

pub fn compare(old: &Report, new: &Report) -> Diff {
    let sections = entries(old).into_iter().zip(entries(new)).map(|((name, title, a), (.., b))| Section::compare(name, title, a, b)).collect();
    Diff { sections, notes: notes(old, new), old: head(old), new: head(new) }
}

impl Diff {
    /// True when nothing that matters has changed.
    pub fn is_empty(&self) -> bool { self.sections.iter().all(|s| s.count() == 0) }

    fn totals(&self) -> (usize, usize, usize) {
        self.sections.iter().fold((0, 0, 0), |t, s| (t.0 + s.new.len(), t.1 + s.gone.len(), t.2 + s.changed.len()))
    }

    /// Every section is always there, so that scripts need no checks.
    pub fn json(&self) -> Value {
        let (new, gone, changed) = self.totals();
        let mut v = json!({ "equal": self.is_empty(), "old": self.old, "new": self.new, "notes": self.notes, "summary": { "new": new, "gone": gone, "changed": changed } });
        for s in &self.sections {
            v[s.name] = json!({
                "new": s.new.iter().map(Entry::json).collect::<Vec<_>>(),
                "gone": s.gone.iter().map(Entry::json).collect::<Vec<_>>(),
                "changed": s.changed.iter().map(Change::json).collect::<Vec<_>>(),
            });
        }
        v
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        for n in &self.notes { let _ = writeln!(out, "{} {n}", ui::yellow("[!]")); }
        for s in self.sections.iter().filter(|s| s.count() > 0) {
            let _ = writeln!(out, "\n{} {}", ui::cyan("══"), ui::bold(s.title));
            for (mark, list) in [(ui::green("+ new    "), &s.new), (ui::red("- gone   "), &s.gone)] {
                for e in list {
                    let tag = e.severity.map(|s| s.tag() + " ").unwrap_or_default();
                    let label = if e.label.is_empty() { String::new() } else { format!(" {}", ui::dim(&e.label)) };
                    let _ = writeln!(out, "{mark}{tag}{}{label}", ui::bold(&e.key));
                }
            }
            for c in &s.changed {
                let _ = writeln!(out, "{}{}", ui::yellow("~ changed "), ui::bold(&c.new.key));
                for (k, a, b) in c.fields() { let _ = writeln!(out, "    {}", field(k, &a, &b)); }
            }
        }
        let (new, gone, changed) = self.totals();
        if self.is_empty() { let _ = writeln!(out, "{} No differences.", ui::cyan("[*]")); }
        else { let _ = writeln!(out, "\n{} {new} new, {gone} gone, {changed} changed", ui::cyan("[*]")); }
        out
    }
}

/// One changed field: `version: 9.6p1 → 9.9p1`, or what a list won and lost.
fn field(name: &str, a: &Val, b: &Val) -> String {
    let empty = |s: String| if s.is_empty() { "(none)".into() } else { ui::short(&s, 200) };
    if let (Val::Set(a), Val::Set(b)) = (a, b) {
        let lost = a.difference(b).map(|x| ui::red(&format!("-{}", ui::short(x, 120))));
        let won = b.difference(a).map(|x| ui::green(&format!("+{}", ui::short(x, 120))));
        let all: Vec<String> = lost.chain(won).collect();
        let more = all.len().saturating_sub(12);
        let list = all.iter().take(12).cloned().collect::<Vec<_>>().join("  ");
        return if more > 0 { format!("{name}: {list}  and {more} more") } else { format!("{name}: {list}") };
    }
    format!("{name}: {} → {}", ui::red(&empty(a.show())), ui::green(&empty(b.show())))
}

pub fn run(a: &DiffArgs) -> Result<()> {
    let (old, new) = (Report::load(&a.old)?, Report::load(&a.new)?);
    let d = compare(&old, &new);
    let text = if a.json {
        serde_json::to_string_pretty(&d.json())? + "\n"
    } else {
        // Not `ui::banner`, because `println!` panics when the reader is gone.
        let files = ui::clean(&format!("→ {} and {}", a.old.display(), a.new.display()));
        format!("{} {} {}\n{}", ui::red("🦀 pincer"), ui::bold("diff"), ui::dim(&files), d.text())
    };
    let mut out = std::io::stdout().lock();
    // Long output often goes to `head` or to a pager that is closed early.
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => return Err(e).context("cannot write the result"),
        _ => {}
    }
    if a.exit_code && !d.is_empty() { std::process::exit(2); }
    Ok(())
}

//! Result types shared by every tool, and saving them as JSON, HTML, Markdown
//! or nmap XML.
//!
//! JSON is the one format that is read back. Fields are only ever added, and
//! new ones have a default, so reports of older versions keep loading.
use crate::ui;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write;
use std::io::Write as _;
use std::path::{Path, PathBuf};

mod html;
mod md;
mod xml;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity { Info, Low, Medium, High, Critical }

impl Severity {
    /// Worst first, the order every summary uses.
    pub const ALL: [Self; 5] = [Self::Critical, Self::High, Self::Medium, Self::Low, Self::Info];
    pub fn name(self) -> &'static str {
        match self {
            Self::Info => "info", Self::Low => "low", Self::Medium => "medium",
            Self::High => "high", Self::Critical => "critical",
        }
    }
    pub fn tag(self) -> String {
        let s = format!("{:<8}", self.name().to_uppercase());
        match self {
            Self::Critical => ui::paint("1;97;41", &s),
            Self::High => ui::red(&s),
            Self::Medium => ui::yellow(&s),
            Self::Low => ui::cyan(&s),
            Self::Info => ui::dim(&s),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    #[serde(default)]
    pub category: String,
    pub title: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub target: String,
    /// What to do about it. Optional.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix: String,
}

impl Finding {
    pub fn new(severity: Severity, category: &str, title: impl AsRef<str>, detail: impl AsRef<str>, target: impl AsRef<str>) -> Self {
        Self {
            severity,
            category: category.into(),
            title: ui::clean(title.as_ref()),
            detail: ui::short(detail.as_ref(), 600),
            target: ui::clean(target.as_ref()),
            fix: String::new(),
        }
    }
    /// Attach remediation advice: `Finding::new(..).fix("Upgrade to 1.2")`.
    pub fn fix(mut self, advice: impl AsRef<str>) -> Self {
        self.fix = ui::short(advice.as_ref(), 400);
        self
    }
    pub fn show(&self) -> String {
        let mut s = format!("{} {}", self.severity.tag(), ui::bold(&self.title));
        if !self.target.is_empty() { let _ = write!(s, " {}", ui::dim(&self.target)); }
        if !self.detail.is_empty() { let _ = write!(s, "\n         {}", self.detail); }
        // Advice on small things would bury the results; the saved reports have all of it.
        if !self.fix.is_empty() && self.severity >= Severity::Medium { let _ = write!(s, "\n         {} {}", ui::dim("fix:"), ui::dim(&self.fix)); }
        s
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Cert {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    pub not_after: String,
    pub expired: bool,
    pub self_signed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Service {
    pub port: u16,
    pub proto: String,
    pub state: String,
    pub name: String,
    pub product: String,
    pub version: String,
    pub info: String,
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Cert>,
    /// Extra facts from deep enumeration, in display order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<Detail>,
}

/// One fact about a service, such as `domain = CORP.LOCAL`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Detail { pub key: String, pub value: String }

impl Service {
    /// Record a fact; the value comes from the target, so it is cleaned here.
    pub fn detail(&mut self, key: &str, value: impl AsRef<str>) {
        let value = ui::short(value.as_ref(), 300);
        if !value.is_empty() { self.details.push(Detail { key: key.into(), value }); }
    }
    pub fn get(&self, key: &str) -> Option<&str> { self.details.iter().find(|d| d.key == key).map(|d| d.value.as_str()) }
    pub fn is_http(&self) -> bool { self.name == "http" || self.name == "https" }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Host {
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Best guess at the operating system; empty when unknown.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    /// Names learned from certificates, redirects, SMB and LDAP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    pub closed: usize,
    pub filtered: usize,
    pub services: Vec<Service>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Hit {
    pub input: String,
    pub url: String,
    pub status: u16,
    pub size: u64,
    pub words: usize,
    pub lines: usize,
    pub ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Record { pub name: String, pub kind: String, pub value: String }

/// Result of a TLS audit of one endpoint.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct TlsAudit {
    pub target: String,
    /// A+ to F, or T when only the certificate is untrusted.
    pub grade: String,
    pub protocols: Vec<TlsProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<Cert>,
}
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct TlsProtocol {
    /// "SSLv3", "TLS 1.0" ... "TLS 1.3"
    pub name: String,
    pub ciphers: Vec<TlsCipher>,
}
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct TlsCipher {
    /// IANA name, e.g. TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    pub name: String,
    /// "strong", "weak" or "insecure"
    pub strength: String,
}

/// Something the crawler found.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Endpoint {
    pub url: String,
    /// "page", "script", "form", "api", "file" or "external"
    pub kind: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    /// HTTP status, or 0 if it was seen but not requested.
    pub status: u16,
    /// The page or script it was found in.
    pub source: String,
}

/// A suggested manual follow-up.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Step { pub target: String, pub reason: String, pub command: String }

#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
#[serde(default)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub started: String,
    pub seconds: f64,
    /// True when the run was stopped early, so results are partial.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub interrupted: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<Host>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tls: Vec<TlsAudit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<Endpoint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<Hit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<Record>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next: Vec<Step>,
}

impl Report {
    pub fn new(tool: &str, target: &str) -> Self {
        Self { tool: tool.into(), version: env!("CARGO_PKG_VERSION").into(), target: ui::clean(target), started: now(), ..Default::default() }
    }

    /// Fold the results of another tool into this report.
    pub fn absorb(&mut self, o: Report) {
        self.interrupted |= o.interrupted;
        self.hosts.extend(o.hosts);
        self.findings.extend(o.findings);
        self.tls.extend(o.tls);
        self.endpoints.extend(o.endpoints);
        self.hits.extend(o.hits);
        self.records.extend(o.records);
        self.next.extend(o.next);
    }

    /// Whether `save` knows the extension of this path.
    pub fn supports(path: &Path) -> bool { Format::of(path).is_some() }

    pub fn sort(&mut self) { self.findings.sort_by_key(|f| std::cmp::Reverse(f.severity)); }

    pub fn count(&self, s: Severity) -> usize { self.findings.iter().filter(|f| f.severity == s).count() }

    /// The overall rating: as bad as the worst finding.
    pub fn risk(&self) -> Option<Severity> { self.findings.iter().map(|f| f.severity).max() }

    pub fn summary(&self) -> String {
        Severity::ALL.iter().map(|s| format!("{} {}", self.count(*s), s.name())).collect::<Vec<_>>().join(", ")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        // Some Windows editors put a byte order mark in front.
        let rep: Self = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .with_context(|| format!("{} is not a pincer JSON report", path.display()))?;
        // Every field has a default, so the JSON of any other program would load as an empty report.
        if rep.tool.is_empty() && rep.target.is_empty() { bail!("{} is not a pincer JSON report", path.display()); }
        Ok(rep)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let data = match Format::of(path) {
            Some(Format::Json) => serde_json::to_string_pretty(self)? + "\n",
            Some(Format::Html) => html::render(self),
            Some(Format::Markdown) => md::render(self),
            Some(Format::Xml) => xml::render(self),
            None => bail!("output file must end in .json, .html, .md or .xml"),
        };
        replace(path, data.as_bytes()).with_context(|| format!("cannot write {}", path.display()))?;
        ui::info(&format!("report saved to {}", path.display()));
        Ok(())
    }

    /// Findings folded into issues, worst first. The same problem on forty hosts is one issue to fix.
    fn issues(&self) -> Vec<Issue<'_>> {
        let mut out: Vec<Issue> = Vec::new();
        let mut seen = HashMap::new();
        for f in &self.findings {
            let i = *seen.entry((f.severity, &f.category, &f.title, &f.fix)).or_insert_with(|| {
                out.push(Issue { severity: f.severity, category: &f.category, title: &f.title, fix: &f.fix, at: Vec::new() });
                out.len() - 1
            });
            if let Some(x) = out.get_mut(i) { x.at.push(f); }
        }
        out.sort_by_key(|i| std::cmp::Reverse(i.severity));
        out
    }

    /// Print the worst issues, each once however many places have it.
    pub fn top(&self, max: usize) {
        let all: Vec<Issue> = self.issues().into_iter().filter(|i| i.severity >= Severity::Medium).collect();
        if all.is_empty() { return; }
        ui::section("Fix these first");
        for i in all.iter().take(max) {
            let mut at: Vec<&str> = i.at.iter().map(|f| f.target.as_str()).filter(|t| !t.is_empty()).collect();
            at.dedup();
            let more = if at.len() > 3 { format!(" and {} more", at.len() - 3) } else { String::new() };
            println!("{} {} {}", i.severity.tag(), ui::bold(i.title), ui::dim(&format!("{}{more}", at.iter().take(3).copied().collect::<Vec<_>>().join(", "))));
            if !i.fix.is_empty() { println!("         {}", i.fix); }
        }
        if all.len() > max { println!("{}", ui::dim(&plural(all.len() - max, "more issue above", "more issues above"))); }
    }

    /// Look-up table for `Places::find`.
    pub(crate) fn places(&self) -> Places {
        let mut map = HashMap::new();
        for (i, h) in self.hosts.iter().enumerate() { map.entry(h.ip.to_lowercase()).or_insert(i); }
        for (i, h) in self.hosts.iter().enumerate() {
            if let Some(n) = &h.name { map.entry(n.to_lowercase()).or_insert(i); }
        }
        Places(map)
    }
}

/// Finds the scanned host that a finding or audit belongs to.
pub(crate) struct Places(HashMap<String, usize>);

impl Places {
    /// Index of the host, and the port if the target names one.
    pub(crate) fn find(&self, target: &str) -> Option<(usize, Option<u16>)> {
        let (host, port) = place(target);
        self.0.get(&host.to_lowercase()).map(|&i| (i, port))
    }
}

struct Issue<'a> {
    severity: Severity,
    category: &'a str,
    title: &'a str,
    fix: &'a str,
    /// Where it was found; never empty.
    at: Vec<&'a Finding>,
}

/// Host and port of `10.0.0.1:22`, `[::1]:80`, `::1` or a URL.
fn place(target: &str) -> (&str, Option<u16>) {
    let (rest, default) = match target.split_once("://") {
        Some((s, r)) => (r, match s { "http" => Some(80), "https" => Some(443), _ => None }),
        None => (target, None),
    };
    let rest = rest.split(['/', '?', '#', ' ']).next().unwrap_or("");
    let rest = rest.rsplit('@').next().unwrap_or("");
    if let Some((h, p)) = rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
        return (h, p.strip_prefix(':').and_then(|p| p.parse().ok()).or(default));
    }
    match rest.rsplit_once(':') {
        // More than one colon without brackets is a bare IPv6 address.
        Some((h, p)) if !h.contains(':') => (h, p.parse().ok().or(default)),
        _ => (rest, default),
    }
}

#[derive(Clone, Copy)]
enum Format { Json, Html, Markdown, Xml }

impl Format {
    fn of(path: &Path) -> Option<Self> {
        Some(match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "json" => Self::Json,
            "html" | "htm" => Self::Html,
            "md" => Self::Markdown,
            "xml" => Self::Xml,
            _ => return None,
        })
    }
}

/// Put `data` at `path` in one step: readers see the old file or the complete
/// new one, whatever happens in between.
fn replace(path: &Path, data: &[u8]) -> std::io::Result<()> {
    // Renaming over a symlink would replace the link, so work on the file it points to.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let old = std::fs::metadata(&path).ok();
    // There is nothing to rename over for a pipe or a device.
    if old.as_ref().is_some_and(|m| !m.is_file()) { return std::fs::write(&path, data); }
    let Ok((tmp, mut f)) = scratch_file(&path) else {
        // A writable file in a read-only directory. Losing the results would be worse than a plain write.
        return std::fs::write(&path, data);
    };
    let done = (|| {
        if let Some(m) = &old {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                // Only root can keep another owner; for everyone else the owner is right already.
                let _ = std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid()));
            }
            f.set_permissions(m.permissions())?;
        }
        f.write_all(data)?;
        // Without this a power cut could leave the new name on an empty file.
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &path)
    })();
    if done.is_err() { let _ = std::fs::remove_file(&tmp); }
    done
}

/// A new file in the same directory, because a rename cannot cross file systems.
fn scratch_file(path: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut last = std::io::ErrorKind::AlreadyExists.into();
    for _ in 0..16 {
        let tmp = dir.join(format!(".pincer-{:08x}.tmp", fastrand::u32(..)));
        // `create_new` never follows a link that somebody else put there.
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// `n thing` or `n things`, with thousands separators.
fn plural(n: usize, one: &str, many: &str) -> String { format!("{} {}", thousands(n as u64), if n == 1 { one } else { many }) }

fn thousands(n: u64) -> String {
    let d = n.to_string();
    let mut s = String::with_capacity(d.len() + d.len() / 3);
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i).is_multiple_of(3) { s.push(','); }
        s.push(c);
    }
    s
}

/// `0.42 s`, `12.3 s`, `4 min 08 s` or `2 h 05 min`.
fn duration(secs: f64) -> String {
    let secs = if secs.is_finite() { secs.max(0.0) } else { 0.0 };
    let s = secs.round() as u64;
    match s {
        0..10 => format!("{secs:.2} s"),
        10..60 => format!("{secs:.1} s"),
        60..3600 => format!("{} min {:02} s", s / 60, s % 60),
        _ => format!("{} h {:02} min", thousands(s / 3600), s / 60 % 60),
    }
}

/// Text as it may appear in any output: one line, without control characters,
/// noncharacters or marks that reorder text. A loaded report did not go through `ui::clean`.
fn plain(s: &str) -> impl Iterator<Item = char> + '_ {
    s.chars().filter_map(|c| match c {
        '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}' => Some(' '),
        c if c.is_control() => None,
        '\u{200e}' | '\u{200f}' | '\u{61c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => None,
        '\u{fdd0}'..='\u{fdef}' => None,
        c if u32::from(c) & 0xfffe == 0xfffe => None,
        c => Some(c),
    })
}

/// Current time as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn now() -> String {
    stamp(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0))
}

/// Seconds since 1970 in the same form.
fn stamp(t: i64) -> String {
    let (y, m, d) = civil(t.div_euclid(86400));
    let s = t.rem_euclid(86400);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", s / 3600, s / 60 % 60, s % 60)
}

fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, doy - (153 * mp + 2) / 5 + 1)
}

/// Seconds since 1970 for text written by `now`.
fn epoch(s: &str) -> Option<i64> {
    let n: Vec<i64> = s.strip_suffix(" UTC")?.split(['-', ' ', ':']).map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let &[y, mo, d, h, mi, s] = n.as_slice() else { return None };
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) { return None; }
    if !(0..24).contains(&h) || !(0..60).contains(&mi) || !(0..=60).contains(&s) { return None; }
    // The inverse of `civil`: count from 1 March, so that leap days come last.
    let (yy, mm) = if mo > 2 { (y, mo - 3) } else { (y - 1, mo + 9) };
    let days = 365 * yy + yy / 4 - yy / 100 + yy / 400 + (153 * mm + 2) / 5 + d - 1 - 719_468;
    Some(days * 86400 + h * 3600 + mi * 60 + s)
}

/// Numeric parts of a version string: `9.6p1` becomes `[9, 6, 1]`.
pub fn ver(s: &str) -> Vec<u32> {
    s.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).filter_map(|p| p.parse().ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19_782), (2024, 2, 29));
    }
    #[test]
    fn versions() {
        assert!(ver("1.9.5p1") < ver("1.9.5p2"));
        assert!(ver("9.6p1") > ver("8.5p1"));
    }
    #[test]
    fn epochs() {
        for (t, want) in [("1970-01-01 00:00:00 UTC", 0), ("2024-02-29 12:00:01 UTC", 1_709_208_001), ("2100-03-01 00:00:00 UTC", 4_107_542_400)] {
            assert_eq!(epoch(t), Some(want));
            assert_eq!(stamp(want), t);
        }
        let t = now();
        let (y, m, d) = civil(epoch(&t).unwrap() / 86400);
        assert!(t.starts_with(&format!("{y:04}-{m:02}-{d:02}")));
        for bad in ["", " UTC", "2024-02-29", "2024-13-01 00:00:00 UTC", "9223372036854775807-01-01 00:00:00 UTC", "2024-01-01 00:00:00:00 UTC"] {
            assert_eq!(epoch(bad), None, "{bad}");
        }
    }
    #[test]
    fn places() {
        for (t, want) in [
            ("10.0.0.1:22", ("10.0.0.1", Some(22))), ("10.0.0.1", ("10.0.0.1", None)), ("::1", ("::1", None)), ("[::1]:80", ("::1", Some(80))),
            ("http://a.b/x?y:1", ("a.b", Some(80))), ("https://u:p@a.b:8443/x", ("a.b", Some(8443))), ("https://[fe80::1]/", ("fe80::1", Some(443))),
            ("", ("", None)), ("[", ("[", None)), ("a:b:c", ("a:b:c", None)), ("/etc/passwd", ("", None)), ("x:99999", ("x", None)),
        ] { assert_eq!(place(t), want, "{t}"); }
    }
    #[test]
    fn durations_and_numbers() {
        assert_eq!([0.418, 12.34, 59.98, 248.0, 7500.0, f64::NAN, -3.0].map(duration),
            ["0.42 s", "12.3 s", "1 min 00 s", "4 min 08 s", "2 h 05 min", "0.00 s", "0.00 s"]);
        assert_eq!([0, 999, 1000, 1_234_567].map(thousands), ["0", "999", "1,000", "1,234,567"]);
    }
    #[test]
    fn issues_fold_repeats_worst_first() {
        let mut r = Report::new("t", "t");
        for (s, t, at) in [(Severity::Low, "b", "1"), (Severity::High, "a", "1"), (Severity::Low, "b", "2")] {
            r.findings.push(Finding::new(s, "c", t, "", at));
        }
        let i = r.issues();
        assert_eq!(i.iter().map(|i| (i.title, i.at.len())).collect::<Vec<_>>(), [("a", 1), ("b", 2)]);
        assert_eq!(r.risk(), Some(Severity::High));
    }
}

//! Result types shared by every tool, plus JSON and HTML output.
use crate::ui;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fmt::Write;
use std::path::Path;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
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

#[derive(Serialize, Clone, Debug)]
pub struct Finding {
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub target: String,
}

impl Finding {
    pub fn new(
        severity: Severity,
        category: &str,
        title: impl AsRef<str>,
        detail: impl AsRef<str>,
        target: impl AsRef<str>,
    ) -> Self {
        Self {
            severity,
            category: category.into(),
            title: ui::clean(title.as_ref()),
            detail: ui::short(detail.as_ref(), 600),
            target: ui::clean(target.as_ref()),
        }
    }
    pub fn show(&self) -> String {
        let mut s = format!("{} {}", self.severity.tag(), ui::bold(&self.title));
        if !self.target.is_empty() {
            let _ = write!(s, " {}", ui::dim(&self.target));
        }
        if !self.detail.is_empty() {
            let _ = write!(s, "\n         {}", self.detail);
        }
        s
    }
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Cert {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    pub not_after: String,
    pub expired: bool,
    pub self_signed: bool,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Service {
    pub port: u16,
    pub proto: String,
    pub state: String,
    pub name: String,
    pub product: String,
    pub version: String,
    pub info: String,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<Cert>,
}

impl Service {
    pub fn is_http(&self) -> bool {
        self.name == "http" || self.name == "https"
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Host {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub closed: usize,
    pub filtered: usize,
    pub services: Vec<Service>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Hit {
    pub input: String,
    pub url: String,
    pub status: u16,
    pub size: u64,
    pub words: usize,
    pub lines: usize,
    pub ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Record {
    pub name: String,
    pub kind: String,
    pub value: String,
}

#[derive(Serialize, Debug, Default)]
pub struct Report {
    pub tool: String,
    pub target: String,
    pub started: String,
    pub seconds: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<Host>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<Hit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<Record>,
}

impl Report {
    pub fn new(tool: &str, target: &str) -> Self {
        Self {
            tool: tool.into(),
            target: ui::clean(target),
            started: now(),
            ..Default::default()
        }
    }

    pub fn sort(&mut self) {
        self.findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    }

    pub fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == s).count()
    }

    pub fn summary(&self) -> String {
        [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ]
        .iter()
        .map(|s| format!("{} {}", self.count(*s), s.name()))
        .collect::<Vec<_>>()
        .join(", ")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let data = match path.extension().and_then(|e| e.to_str()) {
            Some("json") => serde_json::to_string_pretty(self)?,
            Some("html" | "htm") => self.html(),
            _ => bail!("output file must end in .json or .html"),
        };
        std::fs::write(path, data).with_context(|| format!("cannot write {}", path.display()))?;
        ui::info(&format!("report saved to {}", path.display()));
        Ok(())
    }

    fn html(&self) -> String {
        let mut h = String::new();
        let _ = write!(
            h,
            "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'>\
             <title>pincer: {t}</title><style>{CSS}</style><main><h1>🦀 pincer <small>{tool}</small></h1>\
             <p class=meta>{t} · {started} · {secs:.1}s</p>",
            t = esc(&self.target),
            tool = esc(&self.tool),
            started = self.started,
            secs = self.seconds
        );
        if !self.findings.is_empty() {
            h.push_str("<div class=cards>");
            for s in [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ] {
                let _ = write!(
                    h,
                    "<div class='card {0}'><b>{1}</b>{0}</div>",
                    s.name(),
                    self.count(s)
                );
            }
            h.push_str("</div><h2>Findings</h2>");
            for f in &self.findings {
                let _ = write!(
                    h,
                    "<div class='f {s}'><span class=tag>{s}</span><b>{}</b><code>{}</code><p>{}</p></div>",
                    esc(&f.title),
                    esc(&f.target),
                    esc(&f.detail),
                    s = f.severity.name()
                );
            }
        }
        for host in &self.hosts {
            let _ = write!(
                h,
                "<h2>{} {}</h2>",
                esc(&host.ip),
                esc(host.name.as_deref().unwrap_or(""))
            );
            let rows = host.services.iter().map(|s| {
                vec![
                    format!("{}/{}", s.port, s.proto),
                    s.state.clone(),
                    s.name.clone(),
                    format!("{} {}", s.product, s.version),
                    s.info.clone(),
                ]
            });
            table(
                &mut h,
                &["Port", "State", "Service", "Version", "Info"],
                rows,
            );
        }
        if !self.hits.is_empty() {
            h.push_str("<h2>Discovered content</h2>");
            let rows = self.hits.iter().map(|x| {
                vec![
                    x.status.to_string(),
                    x.size.to_string(),
                    x.url.clone(),
                    x.redirect.clone().unwrap_or_default(),
                ]
            });
            table(&mut h, &["Status", "Size", "URL", "Redirect"], rows);
        }
        if !self.records.is_empty() {
            h.push_str("<h2>DNS</h2>");
            table(
                &mut h,
                &["Name", "Type", "Value"],
                self.records
                    .iter()
                    .map(|r| vec![r.name.clone(), r.kind.clone(), r.value.clone()]),
            );
        }
        h.push_str("</main></html>");
        h
    }
}

fn table(h: &mut String, head: &[&str], rows: impl Iterator<Item = Vec<String>>) {
    h.push_str("<div class=scroll><table><tr>");
    for c in head {
        let _ = write!(h, "<th>{c}");
    }
    for r in rows {
        h.push_str("<tr>");
        for c in r {
            let _ = write!(h, "<td>{}", esc(&c));
        }
    }
    h.push_str("</table></div>");
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const CSS: &str = "
:root{color-scheme:dark}body{background:#0e1116;color:#d7dde5;font:15px/1.5 system-ui,sans-serif;margin:0}
main{max-width:1000px;margin:auto;padding:32px 20px}h1{margin:0}h1 small{color:#ff7a59;font-weight:500}
.meta{color:#8b96a5}h2{margin-top:36px;border-bottom:1px solid #252b35;padding-bottom:6px}
.cards{display:flex;gap:10px;flex-wrap:wrap}.card{flex:1;min-width:90px;padding:12px;border-radius:8px;background:#171c24;border-top:3px solid var(--c)}
.card b{display:block;font-size:26px}.critical{--c:#ff3b5c}.high{--c:#ff7a59}.medium{--c:#f2c14e}.low{--c:#4ea8de}.info{--c:#6b7685}
.f{background:#171c24;border-left:4px solid var(--c);border-radius:6px;padding:10px 14px;margin:8px 0;overflow-wrap:anywhere}
.f p{margin:4px 0 0;color:#aab4c0}.f code{margin-left:8px;color:#8b96a5}.tag{color:var(--c);font-size:12px;text-transform:uppercase;margin-right:10px;font-weight:700}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:7px 12px 7px 0;border-bottom:1px solid #1f252e}th{color:#8b96a5;font-weight:500}";

/// Current time as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn now() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d) = civil((t / 86400) as i64);
    let s = t % 86400;
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        yoe + era * 400 + i64::from(m <= 2),
        m,
        doy - (153 * mp + 2) / 5 + 1,
    )
}

/// Numeric parts of a version string: `9.6p1` becomes `[9, 6, 1]`.
pub fn ver(s: &str) -> Vec<u32> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse().ok())
        .collect()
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
    fn html_is_escaped() {
        let mut r = Report::new("t", "<script>");
        r.findings
            .push(Finding::new(Severity::High, "x", "<img src=x>", "'\"", ""));
        let h = r.html();
        assert!(!h.contains("<script>") && !h.contains("<img"));
    }
}

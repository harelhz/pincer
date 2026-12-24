//! The user's own checks from a TOML file, see examples/checks.toml.
use super::{Ctx, paths};
use crate::http::Page;
use crate::report::{Finding, Severity};
use crate::ui;
use anyhow::{Context, Result, anyhow, bail};
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File { #[serde(default)] check: Vec<toml::Spanned<Raw>> }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    path: String,
    title: String,
    severity: Severity,
    #[serde(default)]
    status: Vec<u16>,
    body: Option<String>,
    not_body: Option<String>,
    header: Option<Header>,
    #[serde(default)]
    fix: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header { name: String, regex: String }

#[derive(Clone, Debug)]
pub struct Custom { path: String, title: String, severity: Severity, status: Vec<u16>, body: Option<Regex>, not_body: Option<Regex>, header: Option<(String, Regex)>, fix: String }

pub fn load(file: &Path) -> Result<Vec<Custom>> {
    let size = std::fs::metadata(file).with_context(|| format!("cannot read {}", file.display()))?.len();
    if size > 4 << 20 { bail!("{} is too large for a list of checks", file.display()); }
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    parse(&text).with_context(|| file.display().to_string())
}

fn parse(text: &str) -> Result<Vec<Custom>> {
    let line = |at: usize| text.as_bytes().iter().take(at).filter(|b| **b == b'\n').count() + 1;
    let f: File = toml::from_str(text).map_err(|e| match e.span() { Some(s) => anyhow!("line {}: {}", line(s.start), e.message()), None => anyhow!("{}", e.message()) })?;
    if f.check.is_empty() { bail!("no [[check]] in this file"); }
    f.check.into_iter().map(|c| {
        let at = line(c.span().start);
        let c = c.into_inner();
        let title = c.title.clone();
        compile(c).with_context(|| format!("line {at}: check {title:?}"))
    }).collect()
}

fn compile(c: Raw) -> Result<Custom> {
    if c.title.trim().is_empty() { bail!("the title is empty"); }
    if !c.path.starts_with('/') || c.path.bytes().any(|b| b <= b' ' || b >= 0x7f || b == b'#') { bail!("path must start with / and be written as in a URL, got {:?}", c.path); }
    if let Some(s) = c.status.iter().find(|s| !(100..1000).contains(*s)) { bail!("{s} is not an HTTP status"); }
    if c.status.is_empty() && c.body.is_none() && c.not_body.is_none() && c.header.is_none() { bail!("needs at least one of status, body, not_body and header"); }
    let re = |what: &str, r: Option<String>| r.map(|r| RegexBuilder::new(&r).size_limit(4 << 20).build().map_err(|e| anyhow!("{what}: {}", ui::clean(&e.to_string())))).transpose();
    let header = c.header.map(|h| {
        if h.name.is_empty() || h.name.contains([':', ' ']) { bail!("header.name must be the name alone, such as \"Server\", got {:?}", h.name); }
        Ok((h.name.to_lowercase(), re("header.regex", Some(h.regex))?.context("header.regex is empty")?))
    }).transpose()?;
    Ok(Custom { path: c.path, title: c.title, severity: c.severity, status: c.status, body: re("body", c.body)?, not_body: re("not_body", c.not_body)?, header, fix: c.fix })
}

impl Custom {
    fn fits(&self, p: &Page) -> bool {
        // Without a list of statuses only a page that exists counts.
        (if self.status.is_empty() { p.status == 200 } else { self.status.contains(&p.status) })
            && self.header.as_ref().is_none_or(|(n, r)| p.all(n).iter().any(|v| r.is_match(v.as_bytes())))
            && self.text_fits(&p.body)
    }
    fn text_fits(&self, body: &[u8]) -> bool { self.body.as_ref().is_none_or(|r| r.is_match(body)) && !self.not_body.as_ref().is_some_and(|r| r.is_match(body)) }
}

pub async fn check(cx: &Ctx, c: Custom) {
    let path = format!("{}{}", cx.base, c.path);
    let Some(p) = cx.get(&path).await else { return };
    if !c.fits(&p) { return; }
    // `/` is for checks of the whole server, e.g. of a header.
    if c.path != "/" && !paths::confirm(cx, &path, &p, true, &|b| c.text_fits(b)).await {
        cx.bar.suspend(|| ui::warn(&format!("check {:?} also fits a path that does not exist, so it is left out (use path = \"/\" for checks of the whole server)", ui::clean(&c.title))));
        return;
    }
    let f = Finding::new(c.severity, "custom", &c.title, format!("HTTP {}, {} bytes", p.status, p.size), cx.url(&path));
    cx.add(if c.fix.is_empty() { f } else { f.fix(&c.fix) });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_file_is_valid() { assert!(parse(include_str!("../../examples/checks.toml")).unwrap().len() >= 5); }

    #[test]
    fn mistakes_are_explained() {
        let ok = "[[check]]\npath = \"/a\"\ntitle = \"A\"\nseverity = \"low\"\n";
        assert_eq!(parse(&format!("{ok}status = [200]\n")).unwrap().len(), 1);
        for (text, want) in [
            ("", "no [[check]]"), ("x = 1", "unknown field `x`"), (ok, "at least one of"),
            (&format!("{ok}bdy = \"x\"\n"), "line 5: unknown field `bdy`"),
            (&format!("{ok}body = \"(\"\n"), "body: regex parse error"),
            (&format!("{ok}status = [20]\n"), "20 is not an HTTP status"),
            (&format!("{ok}header = {{ name = \"X: y\", regex = \"a\" }}\n"), "header.name must be"),
            (&ok.replace("\"low\"", "\"urgent\""), "unknown variant `urgent`"),
            (&(ok.replace("\"/a\"", "\"a\"") + "status = [200]"), "path must start with /"),
            ("[[check]]\ntitle = \"A\"\n", "missing field `path`"),
        ] {
            let e = format!("{:#}", parse(text).unwrap_err());
            assert!(e.contains(want), "{text:?} gives {e:?}, not {want:?}");
        }
    }
}

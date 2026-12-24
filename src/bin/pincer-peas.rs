//! Small standalone build of the privilege escalation audit, meant to be
//! copied to the machine under test.
use pincer::report::Report;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

const USAGE: &str = "\
Local privilege escalation audit. It only reads, and needs no network.

Usage: pincer-peas [OPTIONS]

Options:
      --fast           Leave out the search for passwords and keys in files
      --watch SECONDS  Watch for new processes of other users, to catch hidden cron jobs (try 90)
      --show-secrets   Print discovered secrets in full instead of masking them
  -o, --output FILE    Save a report: .json, .html, .md or .xml. Can be repeated
  -h, --help           Print this help";

#[derive(Debug, Default, PartialEq)]
struct Args { show_secrets: bool, fast: bool, watch: Option<Duration>, output: Vec<PathBuf> }

/// None means that help was asked for.
fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Args>, String> {
    let mut out = Args::default();
    let mut args = args.into_iter();
    while let Some(a) = args.next() {
        let text = a.to_string_lossy().into_owned();
        // --watch=60 as well as --watch 60.
        let (name, inline) = match text.split_once('=') { Some((n, v)) if n.starts_with("--") => (n, Some(OsString::from(v))), _ => (text.as_str(), None) };
        let flag = inline.is_none();
        let mut value = |what: &str| inline.clone().or_else(|| args.next()).filter(|v| !v.is_empty()).ok_or(format!("{name} needs {what}"));
        match name {
            "-h" | "--help" if flag => return Ok(None),
            "--show-secrets" if flag => out.show_secrets = true,
            "--fast" if flag => out.fast = true,
            "--watch" => {
                let v = value("a number of seconds")?;
                let secs = v.to_str().and_then(|v| v.parse().ok()).filter(|s| (1..=86_400).contains(s)).ok_or(format!("--watch: {} is not a number of seconds from 1 to 86400", v.to_string_lossy()))?;
                out.watch = Some(Duration::from_secs(secs));
            }
            "-o" | "--output" => out.output.push(value("a file name")?.into()),
            _ => return Err(format!("unknown option {text}")),
        }
    }
    Ok(Some(out))
}

/// Find out about a bad output path now, not after the audit, and leave no empty file behind.
fn check_output(p: &Path) -> Result<(), String> {
    if !Report::supports(p) { return Err(format!("{}: output file must end in .json, .html, .md or .xml", p.display())); }
    // A link to nowhere exists as well, and is not ours to remove.
    let existed = p.symlink_metadata().is_ok();
    std::fs::OpenOptions::new().append(true).create(true).open(p).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
    if !existed { let _ = std::fs::remove_file(p); }
    Ok(())
}

fn fail(code: i32, text: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "error: {}", pincer::ui::clean(text));
    std::process::exit(code)
}

#[cfg(unix)]
fn audit(a: &Args) -> Report {
    pincer::ui::banner("peas", "local privilege escalation audit");
    pincer::lin::run_with(&pincer::lin::Opts { show_secrets: a.show_secrets, watch: a.watch, fast: a.fast })
}
#[cfg(not(unix))]
fn audit(a: &Args) -> Report {
    if a.fast || a.watch.is_some() { pincer::ui::warn("--fast and --watch have no effect on this system"); }
    pincer::peas(a.show_secrets)
}

/// The report can hold passwords. New files are private already, an older one may not be.
#[cfg(unix)]
fn make_private(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if p.is_file() { let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)); }
}
#[cfg(not(unix))]
fn make_private(_: &Path) {}

fn main() {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(Some(a)) => a,
        Ok(None) => { let _ = writeln!(std::io::stdout(), "{USAGE}"); return; }
        Err(e) => fail(2, &format!("{e}\n\nTry pincer-peas --help")),
    };
    for p in &args.output { if let Err(e) = check_output(p) { fail(2, &e); } }
    // The runtime is only there to listen for Ctrl-C; without it the first one ends the program.
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build();
    let _inside = rt.as_ref().ok().map(|rt| { let g = rt.enter(); pincer::stop::install(); g });
    let mut rep = audit(&args);
    rep.interrupted |= pincer::stop::requested();
    for p in &args.output {
        make_private(p);
        if let Err(e) = rep.save(p) { fail(1, &format!("{e:#}")); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn p(a: &[&str]) -> Result<Option<Args>, String> { parse(a.iter().map(OsString::from)) }

    #[test]
    fn options() {
        assert_eq!(p(&[]), Ok(Some(Args::default())));
        assert_eq!(p(&["--fast", "--watch", "90", "-o", "a.json", "--output=b.html", "--show-secrets"]), Ok(Some(Args { show_secrets: true, fast: true, watch: Some(Duration::from_secs(90)), output: vec!["a.json".into(), "b.html".into()] })));
        assert_eq!((p(&["-h"]), p(&["--fast", "--help"])), (Ok(None), Ok(None)));
        for bad in [&["-o"][..], &["--watch"], &["--watch", "x"], &["--watch=0"], &["--watch", "-5"], &["--fast=1"], &["--output="], &["file"], &["-x"]] { assert!(p(bad).is_err(), "{bad:?}"); }
    }
}

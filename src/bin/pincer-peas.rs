//! Small standalone build of the privilege escalation audit, meant to be
//! copied to the machine under test.
use std::path::PathBuf;

fn main() {
    let (mut show, mut out) = (false, None);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--show-secrets" => show = true,
            "-o" | "--output" if out.is_none() => out = args.next().map(PathBuf::from),
            _ => {
                println!("Usage: pincer-peas [--show-secrets] [-o report.json|report.html]");
                std::process::exit(i32::from(a != "-h" && a != "--help"));
            }
        }
    }
    let rep = pincer::peas(show);
    if let Some(p) = out
        && let Err(e) = rep.save(&p)
    {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

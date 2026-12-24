//! Terminal output helpers. Everything that comes from a target goes through
//! `clean` first, so a hostile banner cannot inject escape sequences.
use std::io::IsTerminal;
use std::sync::OnceLock;

/// Colour for stdout, or for stderr, which may go to a different place.
fn color_on(err: bool) -> bool {
    static ON: [OnceLock<bool>; 2] = [const { OnceLock::new() }; 2];
    *ON[usize::from(err)].get_or_init(|| {
        let tty = if err { std::io::stderr().is_terminal() } else { std::io::stdout().is_terminal() };
        // Ask for the console mode only when colour is wanted, because asking switches it on.
        want_color(tty, |k| std::env::var(k).ok()) && (!tty || ansi(err))
    })
}

/// The usual switches: NO_COLOR beats CLICOLOR_FORCE, which beats everything else.
fn want_color(tty: bool, var: impl Fn(&str) -> Option<String>) -> bool {
    let set = |k: &str| var(k).is_some_and(|v| !v.is_empty());
    let on = |k: &str| set(k) && var(k).is_some_and(|v| v != "0");
    if set("NO_COLOR") { return false; }
    if on("CLICOLOR_FORCE") { return true; }
    tty && var("CLICOLOR").as_deref() != Some("0") && var("TERM").as_deref() != Some("dumb")
}

/// The classic Windows console prints escape sequences as text until a program
/// asks it to interpret them. Returns whether they can be used.
#[cfg(windows)]
fn ansi(err: bool) -> bool {
    use std::os::windows::io::{AsRawHandle, RawHandle};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleMode(handle: RawHandle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: RawHandle, mode: u32) -> i32;
    }
    const VIRTUAL_TERMINAL: u32 = 4;
    let handle = if err { std::io::stderr().as_raw_handle() } else { std::io::stdout().as_raw_handle() };
    let mut mode = 0;
    // Safety: the handle belongs to this process and `mode` outlives both calls.
    // A terminal without a console mode is a pipe of Git Bash or MSYS, which understands colours.
    unsafe { GetConsoleMode(handle, &mut mode) == 0 || mode & VIRTUAL_TERMINAL != 0 || SetConsoleMode(handle, mode | VIRTUAL_TERMINAL) != 0 }
}
#[cfg(not(windows))]
fn ansi(_err: bool) -> bool { true }

fn wrap(on: bool, code: &str, s: &str) -> String {
    if on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}
pub fn paint(code: &str, s: &str) -> String { wrap(color_on(false), code, s) }
pub fn bold(s: &str) -> String { paint("1", s) }
pub fn dim(s: &str) -> String { paint("2", s) }
pub fn red(s: &str) -> String { paint("1;31", s) }
pub fn green(s: &str) -> String { paint("32", s) }
pub fn yellow(s: &str) -> String { paint("33", s) }
pub fn cyan(s: &str) -> String { paint("36", s) }

/// Strip control characters and marks that reorder text from untrusted input.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}' => Some(' '),
            c if c.is_control() => None,
            '\u{200e}' | '\u{200f}' | '\u{61c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => None,
            c => Some(c),
        })
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn short(s: &str, max: usize) -> String {
    let s = clean(s);
    if s.chars().count() <= max { return s; }
    s.chars().take(max.saturating_sub(1)).collect::<String>() + "…"
}

pub fn banner(tool: &str, target: &str) {
    // The fonts of the classic Windows console have no crab.
    let crab = if cfg!(windows) && std::env::var_os("WT_SESSION").is_none() { "" } else { "🦀 " };
    println!("{} {} {}", red(&format!("{crab}pincer")), bold(tool), dim(&format!("→ {}", clean(target))));
}

pub fn section(title: &str) {
    println!("\n{} {}", cyan("══"), bold(title));
}

pub fn info(s: &str) { println!("{} {s}", cyan("[*]")); }
pub fn warn(s: &str) { eprintln!("{} {s}", wrap(color_on(true), "33", "[!]")); }

pub fn bar(len: u64, what: &str) -> indicatif::ProgressBar {
    let pb = indicatif::ProgressBar::new(len);
    pb.set_style(
        indicatif::ProgressStyle::with_template(
            "{spinner:.cyan} {msg} [{bar:32.cyan/blue}] {pos}/{len} {per_sec} eta {eta}",
        )
        .unwrap()
        .progress_chars("━╸─"),
    );
    pb.set_message(what.to_string());
    pb
}

/// Print a line without tearing the progress bar (which is hidden when piped).
pub fn line(pb: &indicatif::ProgressBar, s: &str) {
    pb.suspend(|| println!("{s}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clean_strips_escapes() {
        assert_eq!(clean("a\x1b[31mb\u{202e}\r\nc"), "a[31mb  c");
        assert_eq!(clean("a\u{200f}b\u{2028}c"), "ab c");
    }
    #[test]
    fn colour_switches() {
        let want = |tty, vars: &[(&str, &str)]| want_color(tty, |k| vars.iter().find(|v| v.0 == k).map(|v| v.1.to_string()));
        assert!(want(true, &[]) && !want(false, &[]));
        // An empty NO_COLOR counts as not set (no-color.org).
        assert!(want(true, &[("NO_COLOR", "")]) && !want(true, &[("NO_COLOR", "1")]));
        assert!(want(false, &[("CLICOLOR_FORCE", "1")]) && !want(false, &[("CLICOLOR_FORCE", "0")]) && !want(false, &[("CLICOLOR_FORCE", "")]));
        assert!(!want(true, &[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")]));
        assert!(!want(true, &[("CLICOLOR", "0")]) && want(true, &[("CLICOLOR", "1")]) && !want(true, &[("TERM", "dumb")]));
    }
}

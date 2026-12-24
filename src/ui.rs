//! Terminal output helpers. Everything that comes from a target goes through
//! `clean` first, so a hostile banner cannot inject escape sequences.
use std::io::IsTerminal;
use std::sync::OnceLock;

fn color_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal())
}

pub fn paint(code: &str, s: &str) -> String {
    if color_on() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}
pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn red(s: &str) -> String {
    paint("1;31", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}

/// Strip control and bidi-override characters from untrusted text.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if c.is_control() => None,
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => None,
            c => Some(c),
        })
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn short(s: &str, max: usize) -> String {
    let s = clean(s);
    if s.chars().count() <= max {
        return s;
    }
    s.chars().take(max.saturating_sub(1)).collect::<String>() + "…"
}

pub fn banner(tool: &str, target: &str) {
    println!(
        "{} {} {}",
        red("🦀 pincer"),
        bold(tool),
        dim(&format!("→ {}", clean(target)))
    );
}

pub fn section(title: &str) {
    println!("\n{} {}", cyan("══"), bold(title));
}

pub fn info(s: &str) {
    println!("{} {s}", cyan("[*]"));
}
pub fn warn(s: &str) {
    eprintln!("{} {s}", yellow("[!]"));
}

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
    #[test]
    fn clean_strips_escapes() {
        assert_eq!(super::clean("a\x1b[31mb\u{202e}\r\nc"), "a[31mb  c");
    }
}

//! pincer: a fast, all-in-one pentesting toolkit.

/// Like the standard macros, but a closed pipe (`pincer ... | head`) is not a
/// crash: the scan goes on and still writes its report. They shadow the
/// standard ones in every module below.
macro_rules! println { ($($t:tt)*) => {{ use std::io::Write as _; let _ = writeln!(std::io::stdout(), $($t)*); }}; }
macro_rules! eprintln { ($($t:tt)*) => {{ use std::io::Write as _; let _ = writeln!(std::io::stderr(), $($t)*); }}; }

pub mod crawl;
pub mod deep;
pub mod diff;
pub mod dns;
pub mod fuzz;
pub mod http;
#[cfg(unix)]
pub mod lin;
pub mod net;
pub mod next;
pub mod recon;
pub mod report;
pub mod scan;
pub mod services;
pub mod stop;
#[cfg(target_os = "linux")]
pub mod syn;
pub mod tls;
pub mod ui;
pub mod web;
pub mod web_checks;
pub mod win;

/// Run the privilege escalation audit for the current operating system.
pub fn peas(show_secrets: bool) -> report::Report {
    ui::banner("peas", "local privilege escalation audit");
    #[cfg(unix)]
    return lin::run(show_secrets);
    #[cfg(not(unix))]
    return win::run(show_secrets);
}

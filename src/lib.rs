//! pincer: a fast, all-in-one pentesting toolkit.
pub mod dns;
pub mod fuzz;
#[cfg(unix)]
pub mod lin;
pub mod net;
pub mod recon;
pub mod report;
pub mod scan;
pub mod services;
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

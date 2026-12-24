use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand};
use pincer::{crawl, diff, dns, fuzz, recon, report::Report, scan, stop, tls, ui, web};
use std::path::PathBuf;

/// Fast all-in-one pentesting toolkit. Only use it on systems you are authorized to test.
#[derive(Parser)]
#[command(version, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Save the results as .json, .html, .md or .xml (nmap format); repeatable
    #[arg(short, long, global = true, value_name = "FILE")]
    output: Vec<PathBuf>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup
enum Cmd {
    /// Port scan with service detection (like nmap)
    Scan(scan::ScanArgs),
    /// TLS versions, ciphers and certificate audit (like testssl)
    Tls(tls::TlsArgs),
    /// Web server scan (like nikto)
    Web(web::WebArgs),
    /// Crawl a site: links, forms, JavaScript endpoints, secrets
    Crawl(crawl::CrawlArgs),
    /// Web fuzzing and content discovery (like ffuf)
    Fuzz(fuzz::FuzzArgs),
    /// DNS records, zone transfer and subdomain brute force
    Dns(dns::DnsArgs),
    /// Local privilege escalation audit (like linpeas and winpeas)
    Peas(PeasArgs),
    /// Everything at once: scan, then audit every service found
    Recon(recon::ReconArgs),
    /// Show what changed between two saved JSON reports
    Diff(diff::DiffArgs),
    /// Convert a saved JSON report to the formats given with -o
    Report { file: PathBuf },
    /// Print a shell completion script
    Completions { shell: clap_complete::Shell },
}

#[derive(clap::Args)]
struct PeasArgs {
    /// Print discovered secrets in full instead of masking them
    #[arg(long)]
    show_secrets: bool,
    /// Watch for new processes of other users this many seconds, to catch hidden cron jobs (try 90)
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=86400))]
    watch: Option<u64>,
    /// Leave out the search for passwords and keys in files
    #[arg(long)]
    fast: bool,
}

#[cfg(unix)]
fn peas(a: &PeasArgs) -> Report {
    ui::banner("peas", "local privilege escalation audit");
    pincer::lin::run_with(&pincer::lin::Opts { show_secrets: a.show_secrets, watch: a.watch.map(std::time::Duration::from_secs), fast: a.fast })
}
#[cfg(not(unix))]
fn peas(a: &PeasArgs) -> Report {
    if a.fast || a.watch.is_some() { ui::warn("--fast and --watch have no effect on this system"); }
    pincer::peas(a.show_secrets)
}

/// The report of the local audit can hold passwords. New files are private already, an older one may not be.
#[cfg(unix)]
fn make_private(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if p.is_file() { let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)); }
}
#[cfg(not(unix))]
fn make_private(_: &std::path::Path) {}

/// A URL as it may be shown: without the password it can carry.
fn shown(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").map_or(("", url), |(s, r)| (s, r));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..end].rfind('@') {
        Some(at) if rest[..at].contains(':') => {
            let user = rest.split(':').next().unwrap_or("");
            format!("{scheme}{}{user}:***{}", if scheme.is_empty() { "" } else { "://" }, &rest[at..])
        }
        _ => url.into(),
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("{} {}", ui::red("error:"), ui::clean(&format!("{e:#}")));
        std::process::exit(1);
    }
}

/// Check that a file can be written without leaving an empty one behind.
fn writable(p: &std::path::Path) -> std::io::Result<()> {
    let existed = p.exists();
    std::fs::OpenOptions::new().append(true).create(true).open(p)?;
    if existed { Ok(()) } else { std::fs::remove_file(p) }
}

async fn run(cli: Cli) -> Result<()> {
    // Find out about a bad output path now, not after a long scan.
    for p in &cli.output {
        if !Report::supports(p) { bail!("{}: output file must end in .json, .html, .md or .xml", p.display()); }
        writable(p).with_context(|| format!("cannot write {}", p.display()))?;
    }
    if !cli.output.is_empty() && matches!(cli.cmd, Cmd::Diff(_) | Cmd::Completions { .. }) { bail!("-o does not apply to this command"); }
    stop::install();
    let mut rep: Report = match &cli.cmd {
        Cmd::Scan(a) => { ui::banner("scan", &a.targets.join(" ")); scan::run(a).await? }
        Cmd::Tls(a) => { ui::banner("tls", &a.targets.join(" ")); tls::run(a).await? }
        Cmd::Web(a) => { ui::banner("web", &shown(&a.url)); web::run(a).await? }
        Cmd::Crawl(a) => { ui::banner("crawl", &shown(&a.url)); crawl::run(a).await? }
        Cmd::Fuzz(a) => { ui::banner("fuzz", &if a.url.is_empty() { a.request.as_ref().map_or(String::new(), |f| f.display().to_string()) } else { shown(&a.url) }); fuzz::run(a).await? }
        Cmd::Dns(a) => { ui::banner("dns", &a.domain); dns::run(a).await? }
        Cmd::Recon(a) => { ui::banner("recon", &a.targets.join(" ")); recon::run(a).await? }
        Cmd::Peas(a) => peas(a),
        Cmd::Diff(a) => return diff::run(a),
        Cmd::Report { file } => {
            if cli.output.is_empty() { bail!("name at least one output file with -o"); }
            Report::load(file)?
        }
        Cmd::Completions { shell } => {
            clap_complete::generate(*shell, &mut Cli::command(), "pincer", &mut std::io::stdout());
            return Ok(());
        }
    };
    rep.interrupted |= stop::requested();
    for p in &cli.output {
        if matches!(cli.cmd, Cmd::Peas(_)) { make_private(p); }
        rep.save(p)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_stay_out_of_the_banner() {
        for (url, want) in [("http://bob:pw@h/x@y", "http://bob:***@h/x@y"), ("bob:p@w@h", "bob:***@h"), ("http://h/a:b@c", "http://h/a:b@c"), ("http://bob@h", "http://bob@h"), ("h:80", "h:80")] {
            assert_eq!(shown(url), want);
        }
    }

    #[test]
    fn command_line_is_consistent() { Cli::command().debug_assert(); }
}

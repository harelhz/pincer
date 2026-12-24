use anyhow::Result;
use clap::{Parser, Subcommand};
use pincer::{dns, fuzz, recon, report::Report, scan, ui, web};
use std::path::PathBuf;

/// Fast all-in-one pentesting toolkit. Only use it on systems you are authorized to test.
#[derive(Parser)]
#[command(version, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Save the results; the extension picks the format (.json or .html)
    #[arg(short, long, global = true)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup
enum Cmd {
    /// Port scan with service detection (like nmap)
    Scan(scan::ScanArgs),
    /// Web fuzzing and content discovery (like ffuf)
    Fuzz(fuzz::FuzzArgs),
    /// Web server scan (like nikto)
    Web(web::WebArgs),
    /// DNS records, zone transfer and subdomain brute force
    Dns(dns::DnsArgs),
    /// Local privilege escalation audit (like linpeas and winpeas)
    Peas(PeasArgs),
    /// Run scan, web and fuzz in one go
    Recon(recon::ReconArgs),
}

#[derive(clap::Args)]
struct PeasArgs {
    /// Print discovered secrets in full instead of masking them
    #[arg(long)]
    show_secrets: bool,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("{} {}", ui::red("error:"), ui::clean(&format!("{e:#}")));
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    if let Some(p) = &cli.output
        && !matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("json" | "html" | "htm")
        )
    {
        anyhow::bail!("output file must end in .json or .html");
    }
    let rep: Report = match &cli.cmd {
        Cmd::Scan(a) => {
            ui::banner("scan", &a.targets.join(" "));
            scan::run(a).await?
        }
        Cmd::Fuzz(a) => {
            ui::banner("fuzz", &a.url);
            fuzz::run(a).await?
        }
        Cmd::Web(a) => {
            ui::banner("web", &a.url);
            web::run(a).await?
        }
        Cmd::Dns(a) => {
            ui::banner("dns", &a.domain);
            dns::run(a).await?
        }
        Cmd::Recon(a) => {
            ui::banner("recon", &a.targets.join(" "));
            recon::run(a).await?
        }
        Cmd::Peas(a) => pincer::peas(a.show_secrets),
    };
    if let Some(p) = &cli.output {
        rep.save(p)?;
    }
    Ok(())
}

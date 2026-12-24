//! One command that chains the port scan, web scan and content discovery.
use crate::report::Report;
use crate::{fuzz, scan, ui, web};
use anyhow::Result;
use std::time::Instant;

#[derive(clap::Args, Clone, Debug)]
pub struct ReconArgs {
    /// IP, hostname, CIDR or range
    #[arg(required = true)]
    pub targets: Vec<String>,
    /// Ports to scan
    #[arg(short, long, default_value = "common")]
    pub ports: String,
    /// Skip content discovery
    #[arg(long)]
    pub no_fuzz: bool,
}

pub async fn run(a: &ReconArgs) -> Result<Report> {
    let started = Instant::now();
    let mut rep = scan::run(&scan::ScanArgs {
        targets: a.targets.clone(),
        ports: a.ports.clone(),
        concurrency: 1500,
        timeout: 1500,
        retries: 1,
        no_service: false,
        no_ping: false,
        udp: false,
    })
    .await?;
    rep.tool = "recon".into();
    let mut urls = Vec::new();
    for h in &rep.hosts {
        let raw = h.name.clone().unwrap_or_else(|| h.ip.clone());
        let host = if raw.contains(':') {
            format!("[{raw}]")
        } else {
            raw
        };
        urls.extend(
            h.services
                .iter()
                .filter(|s| s.is_http())
                .map(|s| format!("{}://{host}:{}", s.name, s.port)),
        );
    }
    for url in urls {
        ui::section(&format!("Web scan: {url}"));
        match web::run(&web::WebArgs {
            url: url.clone(),
            threads: 24,
            timeout: 8,
            header: vec![],
            proxy: None,
        })
        .await
        {
            Ok(mut r) => {
                for f in &mut r.findings {
                    if f.target.is_empty() {
                        f.target = url.clone();
                    }
                }
                rep.findings.extend(r.findings);
            }
            Err(e) => {
                ui::warn(&format!("{e:#}"));
                continue;
            }
        }
        if a.no_fuzz {
            continue;
        }
        match fuzz::run(&fuzz::FuzzArgs::simple(&url)).await {
            Ok(r) => rep.hits.extend(r.hits),
            Err(e) => ui::warn(&format!("{e:#}")),
        }
    }
    rep.sort();
    rep.seconds = started.elapsed().as_secs_f64();
    ui::section("Recon summary");
    println!("{}", rep.summary());
    Ok(rep)
}

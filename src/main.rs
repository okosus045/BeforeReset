use clap::{Parser, Subcommand};
use std::{path::PathBuf, sync::atomic::AtomicBool};
#[derive(Parser)]
#[command(version, about = "Read-only backup checksum audit")]
struct Args {
    #[command(subcommand)]
    cmd: Command,
}
#[derive(Subcommand)]
enum Command {
    Audit {
        #[arg(long,num_args=2,action=clap::ArgAction::Append,required=true)]
        pair: Vec<PathBuf>,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    Snapshot {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        backup: PathBuf,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    Checklist,
    Gui,
}
fn summarize(r: &beforereset::Report) {
    println!(
        "SHA-256 matches: {} | {:?}",
        if r.all_source_files_verified {
            "YES"
        } else {
            "INCOMPLETE"
        },
        r.counts
    );
    for w in &r.warnings {
        println!("NOTE: {w}")
    }
    for row in r
        .rows
        .iter()
        .filter(|x| !matches!(x.status.as_str(), "verified" | "extra"))
        .take(1000)
    {
        println!("[{}] {}: {}", row.status, row.path, row.detail)
    }
}
fn main() -> std::process::ExitCode {
    let cancel = AtomicBool::new(false);
    let result = (|| -> Result<u8, String> {
        match Args::parse().cmd {
            Command::Checklist => {
                for (t, d) in beforereset::CHECKLIST {
                    println!("{t}: {d}")
                }
                Ok(0)
            }
            Command::Snapshot { source, output } => {
                beforereset::local::outside(&beforereset::local::root(&source)?, &output)?;
                let m = beforereset::snapshot(&source, &cancel, |_, _| {})?;
                beforereset::save(&output, &m, &[source])?;
                println!(
                    "Manifest written with {} entries; completeness: {}",
                    m.files.len(),
                    beforereset::complete(&m)
                );
                Ok(if beforereset::complete(&m) { 0 } else { 1 })
            }
            Command::Verify {
                manifest,
                backup,
                report,
            } => {
                if let Some(p) = &report {
                    beforereset::local::outside(&beforereset::local::root(&backup)?, p)?
                }
                let r = beforereset::verify(&manifest, &backup, &cancel, |_, _| {})?;
                summarize(&r);
                if let Some(p) = report {
                    beforereset::save(&p, &r, &[backup])?
                }
                Ok(if r.all_source_files_verified { 0 } else { 1 })
            }
            Command::Audit { pair, report } => {
                if pair.len() % 2 != 0 || pair.is_empty() || pair.len() > 32 {
                    return Err("Select 1–16 pairs".into());
                }
                if let Some(p) = &report {
                    for root in &pair {
                        beforereset::local::outside(&beforereset::local::root(root)?, p)?
                    }
                }
                let mut reports = vec![];
                for (i, p) in pair.chunks_exact(2).enumerate() {
                    println!("Pair {}", i + 1);
                    let (r, _) = beforereset::audit_pair(&p[0], &p[1], &cancel, |_, _, _| {})?;
                    summarize(&r);
                    reports.push(r)
                }
                let all = reports.iter().all(|r| r.all_source_files_verified);
                if let Some(p) = report {
                    beforereset::save(
                        &p,
                        &beforereset::Audit {
                            version: "0.2.0".into(),
                            pairs: reports,
                        },
                        &pair,
                    )?
                }
                Ok(if all { 0 } else { 1 })
            }
            Command::Gui => {
                #[cfg(feature = "gui")]
                {
                    gui::run().map(|_| 0).map_err(|e| e.to_string())
                }
                #[cfg(not(feature = "gui"))]
                {
                    Err("Rebuild with --features gui".into())
                }
            }
        }
    })();
    match result {
        Ok(n) => n.into(),
        Err(e) => {
            eprintln!("BeforeReset: {e}");
            2.into()
        }
    }
}
#[cfg(feature = "gui")]
mod gui;

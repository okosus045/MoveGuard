use clap::Parser;
use std::{path::PathBuf, sync::atomic::AtomicBool};
#[derive(Parser)]
#[command(version, about = "Read-only folder reference evidence")]
struct Args {
    folder: Option<PathBuf>,
    #[arg(long)]
    scope: Vec<PathBuf>,
    #[arg(long, default_value_t = 50000)]
    max_files: usize,
    #[arg(long, default_value_t = 1048576)]
    max_bytes: u64,
    #[arg(long)]
    include_local_paths: bool,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long)]
    gui: bool,
}
fn main() -> std::process::ExitCode {
    let a = Args::parse();
    if a.gui {
        #[cfg(feature = "gui")]
        {
            return if let Err(e) = gui::run(a.folder, a.scope) {
                eprintln!("{e}");
                2.into()
            } else {
                0.into()
            };
        }
        #[cfg(not(feature = "gui"))]
        {
            eprintln!("Rebuild with --features gui");
            return 2.into();
        }
    }
    let folder = match a.folder {
        Some(p) => p,
        None => {
            eprintln!("Select target folder and --scope, or --gui");
            return 2.into();
        }
    };
    let o = moveguard::Options {
        max_files: a.max_files,
        max_bytes: a.max_bytes,
        include_local_paths: a.include_local_paths,
        ..Default::default()
    };
    match moveguard::scan(&folder, &a.scope, o, &AtomicBool::new(false), |_| {}) {
        Ok(r) => {
            if let Some(p) = a.output {
                if let Err(e) = moveguard::save(&p, &r) {
                    eprintln!("{e}");
                    return 2.into();
                }
            }
            if a.json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap())
            } else {
                println!(
                    "MoveGuard | {} references | {} examined | {} bytes",
                    r.findings.len(),
                    r.examined,
                    r.scanned_bytes
                );
                for f in &r.findings {
                    println!(
                        "[{}] {}:{} -> {}",
                        f.kind,
                        f.source,
                        f.line.map(|n| n.to_string()).unwrap_or("metadata".into()),
                        f.target
                    )
                }
                if r.truncated || r.cancelled || r.findings_truncated {
                    println!("WARNING: incomplete results")
                }
                println!("Evidence only. Zero references does not prove a move or deletion safe.");
            }
            0.into()
        }
        Err(e) => {
            eprintln!("{e}");
            2.into()
        }
    }
}
#[cfg(feature = "gui")]
mod gui;

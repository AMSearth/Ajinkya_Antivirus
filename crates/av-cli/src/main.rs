use av_core::store::StateStore;
use av_core::{AvConfig, ThreatVerdict};
use av_monitor::ScanEngine;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "av-cli", about = "MyAntiVirus AI-powered Windows scanner CLI")]
struct Cli {
    #[arg(long, default_value = "ml/models/malware_v1.onnx")]
    model: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file or directory
    Scan {
        path: PathBuf,
        #[arg(long)]
        no_quarantine: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let default_cfg = AvConfig::default();
    let mut store = StateStore::load_or_init(&default_cfg.db_path()).expect("Failed to open state store");
    let mut config = store.state.config.clone();

    match cli.command {
        Commands::Scan { path, no_quarantine } => {
            if no_quarantine {
                config.auto_quarantine = false;
            }
            let model_opt = if cli.model.exists() {
                Some(cli.model.as_path())
            } else {
                None
            };
            let mut engine = ScanEngine::new(config, model_opt).expect("Failed to initialize engine");
            for hash in &store.state.allowlist {
                engine.sigs.add_allow(hash.clone());
            }

            if path.is_file() {
                let res = engine.scan_file(&path).expect("Scan failed");
                if let Some(q) = engine.last_quarantined.take() {
                    let _ = store.add_quarantine(q);
                }
                let _ = store.record_scan(res.clone());
                println!("{}", serde_json::to_string_pretty(&res).unwrap());
            } else if path.is_dir() {
                let mut stack = vec![path];
                let mut scanned = 0usize;
                let mut threats = 0usize;
                while let Some(dir) = stack.pop() {
                    if engine.is_excluded(&dir) {
                        continue;
                    }
                    let Ok(entries) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if p.is_file() {
                            if let Ok(r) = engine.scan_file(&p) {
                                scanned += 1;
                                if let Some(q) = engine.last_quarantined.take() {
                                    let _ = store.add_quarantine(q);
                                }
                                if matches!(r.verdict, ThreatVerdict::Malicious | ThreatVerdict::Suspicious) {
                                    threats += 1;
                                    println!(
                                        "[{:?}] {:.2}% {} (quarantined={})",
                                        r.verdict,
                                        r.confidence * 100.0,
                                        r.file_path.display(),
                                        r.quarantined
                                    );
                                }
                                store.record_scan_memory(r);
                            }
                        }
                    }
                }
                let _ = store.save();
                println!("Scanned {} files, found {} threat(s).", scanned, threats);
            } else {
                eprintln!("Path not found: {}", path.display());
                std::process::exit(1);
            }
        }
    }
}

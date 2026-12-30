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
    let mut config = AvConfig::default();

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
            if path.is_file() {
                let res = engine.scan_file(&path).expect("Scan failed");
                println!("{}", serde_json::to_string_pretty(&res).unwrap());
            } else if path.is_dir() {
                let results = engine
                    .scan_directory(&path, |r| {
                        if matches!(r.verdict, ThreatVerdict::Malicious | ThreatVerdict::Suspicious) {
                            println!(
                                "[{:?}] {:.2}% {} (quarantined={})",
                                r.verdict,
                                r.confidence * 100.0,
                                r.file_path.display(),
                                r.quarantined
                            );
                        }
                    })
                    .expect("Directory scan failed");
                let threats = results
                    .iter()
                    .filter(|r| matches!(r.verdict, ThreatVerdict::Malicious | ThreatVerdict::Suspicious))
                    .count();
                println!("Scanned {} files, found {} threat(s).", results.len(), threats);
            } else {
                eprintln!("Path not found: {}", path.display());
                std::process::exit(1);
            }
        }
    }
}

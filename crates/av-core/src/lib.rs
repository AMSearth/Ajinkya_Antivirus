pub mod config;
pub mod store;

pub use config::AvConfig;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AvError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("PE parse error: {0}")]
    PeParse(String),
    #[error("ML inference error: {0}")]
    Ml(String),
    #[error("Quarantine error: {0}")]
    Quarantine(String),
    #[error("Monitor error: {0}")]
    Monitor(String),
}

pub type Result<T> = std::result::Result<T, AvError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatVerdict {
    Clean,
    Suspicious,
    Malicious,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionSource {
    SignatureBlocklist,
    SignatureAllowlist,
    AuthenticodeTrusted,
    MlClassifier,
    NonPeFile,
    Excluded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFactor {
    pub feature: String,
    pub description: String,
    pub impact: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub id: Uuid,
    pub file_path: PathBuf,
    pub sha256: String,
    pub file_size: u64,
    pub verdict: ThreatVerdict,
    pub confidence: f32,
    pub source: DetectionSource,
    pub risk_factors: Vec<RiskFactor>,
    pub scanned_at: DateTime<Utc>,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: Uuid,
    pub original_path: PathBuf,
    pub vault_file: PathBuf,
    pub sha256: String,
    pub original_size: u64,
    pub verdict: ThreatVerdict,
    pub confidence: f32,
    pub risk_factors: Vec<RiskFactor>,
    pub quarantined_at: DateTime<Utc>,
}

/// Compute SHA-256 hex digest of a file without loading it all into memory.
pub fn sha256_file(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

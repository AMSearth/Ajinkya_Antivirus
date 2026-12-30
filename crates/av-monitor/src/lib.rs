use av_core::{
    AvConfig, DetectionSource, QuarantineEntry, Result, ScanResult, ThreatVerdict,
};
use av_ml::MlClassifier;
use av_pe::{extract_from_bytes, is_pe_magic};
use av_quarantine::QuarantineVault;
use av_sigs::{has_valid_authenticode, SignatureDb};
use chrono::Utc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use uuid::Uuid;

pub struct ScanEngine {
    pub config: AvConfig,
    pub sigs: SignatureDb,
    pub classifier: Option<MlClassifier>,
    pub vault: QuarantineVault,
    pub last_quarantined: Option<QuarantineEntry>,
}

impl ScanEngine {
    pub fn new(config: AvConfig, model_path: Option<&Path>) -> Result<Self> {
        let vault = QuarantineVault::open(&config.quarantine_dir())?;
        let classifier = match model_path {
            Some(p) if p.exists() => Some(MlClassifier::from_model_path(p)?),
            _ => None,
        };
        Ok(Self {
            config,
            sigs: SignatureDb::with_defaults(),
            classifier,
            vault,
            last_quarantined: None,
        })
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        if self
            .config
            .excluded_paths
            .iter()
            .any(|ex| path.starts_with(ex))
        {
            return true;
        }
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let lower = ext.to_ascii_lowercase();
            if self.config.excluded_extensions.iter().any(|e| e == &lower) {
                return true;
            }
        }
        false
    }

    pub fn scan_file(&mut self, path: &Path) -> Result<ScanResult> {
        self.last_quarantined = None;
        if !path.is_file() || self.is_excluded(path) {
            return Ok(ScanResult {
                id: Uuid::new_v4(),
                file_path: path.to_path_buf(),
                sha256: String::new(),
                file_size: 0,
                verdict: ThreatVerdict::Skipped,
                confidence: 0.0,
                source: DetectionSource::Excluded,
                risk_factors: vec![],
                scanned_at: Utc::now(),
                quarantined: false,
            });
        }

        let meta = fs::metadata(path)?;
        let file_size = meta.len();
        if file_size == 0 || file_size > self.config.max_file_size_mb * 1024 * 1024 {
            return Ok(ScanResult {
                id: Uuid::new_v4(),
                file_path: path.to_path_buf(),
                sha256: String::new(),
                file_size,
                verdict: ThreatVerdict::Skipped,
                confidence: 0.0,
                source: DetectionSource::Excluded,
                risk_factors: vec![],
                scanned_at: Utc::now(),
                quarantined: false,
            });
        }

        // Single-pass read to avoid redundant I/O and close TOCTOU window
        let bytes = fs::read(path)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));

        if self.sigs.is_allowed(&sha256) {
            return Ok(ScanResult {
                id: Uuid::new_v4(),
                file_path: path.to_path_buf(),
                sha256,
                file_size,
                verdict: ThreatVerdict::Clean,
                confidence: 0.0,
                source: DetectionSource::SignatureAllowlist,
                risk_factors: vec![],
                scanned_at: Utc::now(),
                quarantined: false,
            });
        }

        if self.sigs.is_blocked(&sha256) {
            let mut result = ScanResult {
                id: Uuid::new_v4(),
                file_path: path.to_path_buf(),
                sha256: sha256.clone(),
                file_size,
                verdict: ThreatVerdict::Malicious,
                confidence: 1.0,
                source: DetectionSource::SignatureBlocklist,
                risk_factors: vec![],
                scanned_at: Utc::now(),
                quarantined: false,
            };
            if self.config.auto_quarantine {
                if let Ok(q_entry) = self.vault.quarantine_bytes(
                    path,
                    &bytes,
                    sha256,
                    ThreatVerdict::Malicious,
                    1.0,
                    vec![],
                ) {
                    self.last_quarantined = Some(q_entry);
                    result.quarantined = true;
                }
            }
            return Ok(result);
        }

        if !is_pe_magic(&bytes) {
            return Ok(ScanResult {
                id: Uuid::new_v4(),
                file_path: path.to_path_buf(),
                sha256,
                file_size,
                verdict: ThreatVerdict::Clean,
                confidence: 0.0,
                source: DetectionSource::NonPeFile,
                risk_factors: vec![],
                scanned_at: Utc::now(),
                quarantined: false,
            });
        }

        if self.config.trust_authenticode && has_valid_authenticode(path) {
            return Ok(ScanResult {
                id: Uuid::new_v4(),
                file_path: path.to_path_buf(),
                sha256,
                file_size,
                verdict: ThreatVerdict::Clean,
                confidence: 0.02,
                source: DetectionSource::AuthenticodeTrusted,
                risk_factors: vec![],
                scanned_at: Utc::now(),
                quarantined: false,
            });
        }

        let features = extract_from_bytes(&bytes)?;
        let (verdict, confidence, risk_factors) = if let Some(clf) = &mut self.classifier {
            let pred = clf.predict(
                &features,
                self.config.suspicious_threshold,
                self.config.malicious_threshold,
            )?;
            (pred.verdict, pred.probability, pred.risk_factors)
        } else {
            // Heuristic fallback if ONNX model is not loaded
            let risks = features.explain_risks();
            let score = risks.iter().map(|r| r.impact).sum::<f32>().min(1.0);
            let v = if score >= self.config.malicious_threshold {
                ThreatVerdict::Malicious
            } else if score >= self.config.suspicious_threshold {
                ThreatVerdict::Suspicious
            } else {
                ThreatVerdict::Clean
            };
            (v, score, risks)
        };

        let mut quarantined = false;
        if self.config.auto_quarantine && verdict == ThreatVerdict::Malicious {
            if let Ok(q_entry) = self.vault.quarantine_bytes(
                path,
                &bytes,
                sha256.clone(),
                verdict,
                confidence,
                risk_factors.clone(),
            ) {
                self.last_quarantined = Some(q_entry);
                quarantined = true;
            }
        }

        Ok(ScanResult {
            id: Uuid::new_v4(),
            file_path: path.to_path_buf(),
            sha256,
            file_size,
            verdict,
            confidence,
            source: DetectionSource::MlClassifier,
            risk_factors,
            scanned_at: Utc::now(),
            quarantined,
        })
    }

    pub fn scan_directory<F>(&mut self, root: &Path, mut on_result: F) -> Result<Vec<ScanResult>>
    where
        F: FnMut(&ScanResult),
    {
        let mut results = Vec::new();
        let mut stack = vec![root.to_path_buf()];

        while let Some(dir) = stack.pop() {
            if self.is_excluded(&dir) {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file() {
                    if let Ok(res) = self.scan_file(&path) {
                        on_result(&res);
                        results.push(res);
                    }
                }
            }
        }
        Ok(results)
    }
}

/// Start watching configured directories and emit changed/created file paths.
pub fn spawn_realtime_watcher(
    paths: &[PathBuf],
    tx_paths: tokio::sync::mpsc::UnboundedSender<PathBuf>,
) -> Result<RecommendedWatcher> {
    let (raw_tx, raw_rx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher = notify::recommended_watcher(raw_tx)
        .map_err(|e| av_core::AvError::Monitor(e.to_string()))?;

    for p in paths {
        if p.exists() {
            let _ = watcher.watch(p, RecursiveMode::Recursive);
        }
    }

    std::thread::spawn(move || {
        while let Ok(Ok(event)) = raw_rx.recv() {
            if matches!(
                event.kind,
                EventKind::Create(_) | EventKind::Modify(_)
            ) {
                for path in event.paths {
                    if path.is_file() {
                        let _ = tx_paths.send(path);
                    }
                }
            }
        }
    });

    Ok(watcher)
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_pe::{PeFeatures, FEATURE_COUNT};

    #[test]
    fn signature_detection_and_quarantine_end_to_end() {
        let temp = std::env::temp_dir().join(format!("av_e2e_{}", Uuid::new_v4()));
        let scan_dir = temp.join("scan");
        fs::create_dir_all(&scan_dir).unwrap();

        let sample_path = scan_dir.join("sample_block.bin");
        let sample_bytes = b"MYANTIVIRUS_SAFE_BLOCKLIST_TEST_PAYLOAD";
        fs::write(&sample_path, sample_bytes).unwrap();
        let sample_hash = hex::encode(Sha256::digest(sample_bytes));

        let mut cfg = AvConfig::default();
        cfg.data_dir = temp.join("data");
        cfg.excluded_paths = vec![cfg.data_dir.clone()];

        let model_path = Path::new("../../ml/models/malware_v1.onnx");
        let model_opt = if model_path.exists() { Some(model_path) } else { None };
        let mut engine = ScanEngine::new(cfg, model_opt).unwrap();
        engine.sigs.add_block(sample_hash);

        let results = engine.scan_directory(&scan_dir, |_| {}).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].verdict, ThreatVerdict::Malicious);
        assert_eq!(results[0].source, DetectionSource::SignatureBlocklist);
        assert!(results[0].quarantined);
        assert!(!sample_path.exists());

        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn onnx_model_scores_malicious_higher_than_benign() {
        let model_path = Path::new("../../ml/models/malware_v1.onnx");
        if !model_path.exists() {
            return;
        }
        let mut clf = MlClassifier::from_model_path(model_path).unwrap();

        let mut benign_vec = [0.0_f32; FEATURE_COUNT];
        benign_vec[0] = 13.2;
        benign_vec[1] = 1.0;
        benign_vec[4] = 1.0;
        benign_vec[5] = 1.0;
        benign_vec[7] = 5.0;
        benign_vec[8] = 6.0;
        benign_vec[9] = 4.7;
        benign_vec[15] = 5.4;
        benign_vec[16] = 8.0;
        benign_vec[17] = 120.0;
        benign_vec[20] = 1.0;
        benign_vec[22] = 7.0;

        let benign_feats = PeFeatures {
            vector: benign_vec,
            matched_suspicious_apis: vec![],
            max_section_entropy: 6.0,
            rwx_sections: 0,
        };

        let mut mal_vec = [0.0_f32; FEATURE_COUNT];
        mal_vec[0] = 12.0;
        mal_vec[7] = 4.0;
        mal_vec[8] = 7.85;
        mal_vec[9] = 7.1;
        mal_vec[11] = 2.0;
        mal_vec[14] = 4.5;
        mal_vec[15] = 7.6;
        mal_vec[16] = 3.0;
        mal_vec[17] = 25.0;
        mal_vec[18] = 6.0;
        mal_vec[21] = 1.0;
        mal_vec[23] = 5.0;

        let mal_feats = PeFeatures {
            vector: mal_vec,
            matched_suspicious_apis: vec!["VirtualAllocEx".into(), "WriteProcessMemory".into()],
            max_section_entropy: 7.85,
            rwx_sections: 2,
        };

        let p_benign = clf.predict(&benign_feats, 0.45, 0.75).unwrap();
        let p_mal = clf.predict(&mal_feats, 0.45, 0.75).unwrap();
        assert!(p_mal.probability > p_benign.probability);
        assert_eq!(p_benign.verdict, ThreatVerdict::Clean);
        assert_eq!(p_mal.verdict, ThreatVerdict::Malicious);
    }
}

use crate::{AvConfig, QuarantineEntry, Result, ScanResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AvState {
    pub config: AvConfig,
    pub scan_history: Vec<ScanResult>,
    pub quarantine: Vec<QuarantineEntry>,
    #[serde(default)]
    pub allowlist: Vec<String>,
}

pub struct StateStore {
    path: std::path::PathBuf,
    pub state: AvState,
}

impl StateStore {
    pub fn load_or_init(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let state = if path.exists() {
            let raw = fs::read_to_string(path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            AvState::default()
        };
        Ok(Self {
            path: path.to_path_buf(),
            state,
        })
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = self.path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(&self.state)?;
        fs::write(&tmp_path, data)?;
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    pub fn record_scan_memory(&mut self, result: ScanResult) {
        self.state.scan_history.insert(0, result);
        if self.state.scan_history.len() > 1000 {
            self.state.scan_history.truncate(1000);
        }
    }

    pub fn record_scan(&mut self, result: ScanResult) -> Result<()> {
        self.record_scan_memory(result);
        self.save()
    }

    pub fn add_allowlist_hash(&mut self, sha256: String) -> Result<()> {
        let lower = sha256.to_ascii_lowercase();
        if !self.state.allowlist.contains(&lower) {
            self.state.allowlist.push(lower);
            self.save()?;
        }
        Ok(())
    }

    pub fn add_quarantine(&mut self, entry: QuarantineEntry) -> Result<()> {
        self.state.quarantine.insert(0, entry);
        self.save()
    }

    pub fn remove_quarantine(&mut self, id: Uuid) -> Result<Option<QuarantineEntry>> {
        let pos = self.state.quarantine.iter().position(|e| e.id == id);
        let removed = pos.map(|idx| self.state.quarantine.remove(idx));
        if removed.is_some() {
            self.save()?;
        }
        Ok(removed)
    }
}

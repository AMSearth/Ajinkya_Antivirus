use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use av_core::{AvError, QuarantineEntry, Result, RiskFactor, ThreatVerdict};
use chrono::Utc;
use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const VAULT_MAGIC: &[u8; 4] = b"AVQR";
const KEY_FILE_NAME: &str = "vault.key";

pub struct QuarantineVault {
    vault_dir: PathBuf,
    key: [u8; 32],
}

impl QuarantineVault {
    pub fn open(vault_dir: &Path) -> Result<Self> {
        fs::create_dir_all(vault_dir)?;
        let key_path = vault_dir.join(KEY_FILE_NAME);
        let key = if key_path.exists() {
            let bytes = fs::read(&key_path)?;
            if bytes.len() != 32 {
                return Err(AvError::Quarantine("Invalid vault key length".into()));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&bytes);
            k
        } else {
            let mut k = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut k);
            fs::write(&key_path, k)?;
            k
        };

        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            key,
        })
    }

    pub fn quarantine_file(
        &self,
        source_path: &Path,
        sha256: String,
        verdict: ThreatVerdict,
        confidence: f32,
        risk_factors: Vec<RiskFactor>,
    ) -> Result<QuarantineEntry> {
        let plaintext = fs::read(source_path)?;
        let original_size = plaintext.len() as u64;

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| AvError::Quarantine(e.to_string()))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|e| AvError::Quarantine(format!("Encryption failed: {e}")))?;

        let id = Uuid::new_v4();
        let vault_file = self.vault_dir.join(format!("{id}.quar"));

        let mut payload = Vec::with_capacity(4 + 12 + ciphertext.len());
        payload.extend_from_slice(VAULT_MAGIC);
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);
        fs::write(&vault_file, payload)?;

        // Remove original file after vault write succeeds
        fs::remove_file(source_path)?;

        Ok(QuarantineEntry {
            id,
            original_path: source_path.to_path_buf(),
            vault_file,
            sha256,
            original_size,
            verdict,
            confidence,
            risk_factors,
            quarantined_at: Utc::now(),
        })
    }

    pub fn restore_file(&self, entry: &QuarantineEntry) -> Result<()> {
        let payload = fs::read(&entry.vault_file)?;
        if payload.len() < 16 || &payload[..4] != VAULT_MAGIC {
            return Err(AvError::Quarantine("Corrupt quarantine file header".into()));
        }
        let nonce = Nonce::from_slice(&payload[4..16]);
        let ciphertext = &payload[16..];

        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| AvError::Quarantine(e.to_string()))?;
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| AvError::Quarantine(format!("Decryption failed: {e}")))?;

        if let Some(parent) = entry.original_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&entry.original_path, plaintext)?;
        let _ = fs::remove_file(&entry.vault_file);
        Ok(())
    }

    pub fn delete_permanently(&self, entry: &QuarantineEntry) -> Result<()> {
        if entry.vault_file.exists() {
            fs::remove_file(&entry.vault_file)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_and_restore_roundtrip() {
        let temp = std::env::temp_dir().join(format!("av_quar_test_{}", Uuid::new_v4()));
        let vault_dir = temp.join("vault");
        let src = temp.join("malware.exe");
        fs::create_dir_all(&temp).unwrap();
        fs::write(&src, b"MZ_FAKE_BINARY_PAYLOAD").unwrap();

        let vault = QuarantineVault::open(&vault_dir).unwrap();
        let entry = vault
            .quarantine_file(&src, "abc123".into(), ThreatVerdict::Malicious, 0.95, vec![])
            .unwrap();

        assert!(!src.exists());
        assert!(entry.vault_file.exists());
        let raw_quar = fs::read(&entry.vault_file).unwrap();
        assert_eq!(&raw_quar[..4], b"AVQR");

        vault.restore_file(&entry).unwrap();
        assert!(src.exists());
        assert_eq!(fs::read(&src).unwrap(), b"MZ_FAKE_BINARY_PAYLOAD");

        let _ = fs::remove_dir_all(&temp);
    }
}

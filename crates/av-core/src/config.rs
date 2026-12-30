use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvConfig {
    pub realtime_enabled: bool,
    pub auto_quarantine: bool,
    pub suspicious_threshold: f32,
    pub malicious_threshold: f32,
    pub trust_authenticode: bool,
    pub max_file_size_mb: u64,
    pub watched_paths: Vec<PathBuf>,
    pub excluded_paths: Vec<PathBuf>,
    pub excluded_extensions: Vec<String>,
    pub data_dir: PathBuf,
}

impl Default for AvConfig {
    fn default() -> Self {
        let user_profile = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Local"));

        let data_dir = local_app_data.join("MyAntiVirus");
        let watched_paths = vec![
            user_profile.join("Downloads"),
            user_profile.join("Desktop"),
            local_app_data.join("Temp"),
        ];

        Self {
            realtime_enabled: true,
            auto_quarantine: true,
            suspicious_threshold: 0.45,
            malicious_threshold: 0.75,
            trust_authenticode: true,
            max_file_size_mb: 100,
            watched_paths,
            excluded_paths: vec![data_dir.clone()],
            excluded_extensions: vec![
                "tmp".into(),
                "log".into(),
                "quar".into(),
                "part".into(),
                "crdownload".into(),
            ],
            data_dir,
        }
    }
}

impl AvConfig {
    pub fn quarantine_dir(&self) -> PathBuf {
        self.data_dir.join("quarantine")
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }
}

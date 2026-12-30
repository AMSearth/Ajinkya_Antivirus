use av_core::store::StateStore;
use av_core::{AvConfig, QuarantineEntry, ScanResult, ThreatVerdict};
use av_monitor::{spawn_realtime_watcher, ScanEngine};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

pub struct AppState {
    pub store: Arc<Mutex<StateStore>>,
    pub engine: Arc<Mutex<ScanEngine>>,
    pub scan_cancel: Arc<AtomicBool>,
    pub model_loaded: bool,
}

#[derive(Serialize)]
pub struct DashboardSnapshot {
    pub config: AvConfig,
    pub model_loaded: bool,
    pub total_scanned: usize,
    pub threats_detected: usize,
    pub quarantine_count: usize,
    pub scan_history: Vec<ScanResult>,
    pub quarantine: Vec<QuarantineEntry>,
}

#[derive(Clone, Serialize)]
pub struct ScanProgressEvent {
    pub scanned: usize,
    pub threats: usize,
    pub current_file: String,
}

#[derive(Clone, Serialize)]
pub struct ScanCompleteEvent {
    pub scanned: usize,
    pub threats: usize,
    pub cancelled: bool,
}

#[tauri::command]
fn get_dashboard_state(state: State<'_, AppState>) -> Result<DashboardSnapshot, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let total_scanned = store.state.scan_history.len();
    let threats_detected = store
        .state
        .scan_history
        .iter()
        .filter(|r| matches!(r.verdict, ThreatVerdict::Malicious | ThreatVerdict::Suspicious))
        .count();
    Ok(DashboardSnapshot {
        config: store.state.config.clone(),
        model_loaded: state.model_loaded,
        total_scanned,
        threats_detected,
        quarantine_count: store.state.quarantine.len(),
        scan_history: store.state.scan_history.iter().take(100).cloned().collect(),
        quarantine: store.state.quarantine.clone(),
    })
}

#[tauri::command]
fn toggle_realtime(enabled: bool, state: State<'_, AppState>) -> Result<bool, String> {
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    store.state.config.realtime_enabled = enabled;
    store.save().map_err(|e| e.to_string())?;
    let mut engine = state.engine.lock().map_err(|e| e.to_string())?;
    engine.config.realtime_enabled = enabled;
    Ok(enabled)
}

#[tauri::command]
fn update_settings(
    suspicious_threshold: f32,
    malicious_threshold: f32,
    auto_quarantine: bool,
    trust_authenticode: bool,
    state: State<'_, AppState>,
) -> Result<AvConfig, String> {
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    store.state.config.suspicious_threshold = suspicious_threshold.clamp(0.1, 0.9);
    store.state.config.malicious_threshold = malicious_threshold.clamp(0.2, 0.99);
    store.state.config.auto_quarantine = auto_quarantine;
    store.state.config.trust_authenticode = trust_authenticode;
    store.save().map_err(|e| e.to_string())?;

    let mut engine = state.engine.lock().map_err(|e| e.to_string())?;
    engine.config = store.state.config.clone();
    Ok(store.state.config.clone())
}

#[tauri::command]
fn start_scan(
    app: AppHandle,
    target_path: Option<String>,
    mode: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    state.scan_cancel.store(false, Ordering::SeqCst);

    let roots: Vec<PathBuf> = if mode == "quick" {
        let store = state.store.lock().map_err(|e| e.to_string())?;
        store.state.config.watched_paths.clone()
    } else if let Some(p) = target_path {
        vec![PathBuf::from(p)]
    } else {
        return Err("Target path is required for custom scan".into());
    };

    let engine_arc = Arc::clone(&state.engine);
    let store_arc = Arc::clone(&state.store);
    let cancel_flag = Arc::clone(&state.scan_cancel);

    std::thread::spawn(move || {
        let mut scanned = 0usize;
        let mut threats = 0usize;
        let mut stack = roots;

        while let Some(dir) = stack.pop() {
            if cancel_flag.load(Ordering::SeqCst) {
                break;
            }
            if dir.is_file() {
                if let Ok(mut engine) = engine_arc.lock() {
                    if let Ok(res) = engine.scan_file(&dir) {
                        let q_entry = engine.last_quarantined.take();
                        scanned += 1;
                        if matches!(res.verdict, ThreatVerdict::Malicious | ThreatVerdict::Suspicious)
                        {
                            threats += 1;
                        }
                        if let Ok(mut store) = store_arc.lock() {
                            if let Some(q) = q_entry {
                                let _ = store.add_quarantine(q);
                            }
                            store.record_scan_memory(res.clone());
                        }
                        if let Ok(store) = store_arc.lock() {
            let _ = store.save();
        }

        let _ = app.emit(
                            "scan-progress",
                            ScanProgressEvent {
                                scanned,
                                threats,
                                current_file: dir.to_string_lossy().to_string(),
                            },
                        );
                    }
                }
                continue;
            }

            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if cancel_flag.load(Ordering::SeqCst) {
                    break;
                }
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file() {
                    if let Ok(mut engine) = engine_arc.lock() {
                        if let Ok(res) = engine.scan_file(&path) {
                            let q_entry = engine.last_quarantined.take();
                            scanned += 1;
                            if matches!(
                                res.verdict,
                                ThreatVerdict::Malicious | ThreatVerdict::Suspicious
                            ) {
                                threats += 1;
                            }
                            if let Ok(mut store) = store_arc.lock() {
                                if let Some(q) = q_entry {
                                    let _ = store.add_quarantine(q);
                                }
                                store.record_scan_memory(res.clone());
                            }
                            if scanned % 5 == 0
                                || matches!(
                                    res.verdict,
                                    ThreatVerdict::Malicious | ThreatVerdict::Suspicious
                                )
                            {
                                if let Ok(store) = store_arc.lock() {
            let _ = store.save();
        }

        let _ = app.emit(
                                    "scan-progress",
                                    ScanProgressEvent {
                                        scanned,
                                        threats,
                                        current_file: path.to_string_lossy().to_string(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        if let Ok(store) = store_arc.lock() {
            let _ = store.save();
        }

        let _ = app.emit(
            "scan-complete",
            ScanCompleteEvent {
                scanned,
                threats,
                cancelled: cancel_flag.load(Ordering::SeqCst),
            },
        );
    });

    Ok(())
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) -> Result<(), String> {
    state.scan_cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
fn restore_quarantine(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    let entry = store
        .remove_quarantine(uuid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Quarantine entry not found".to_string())?;
    let _ = store.add_allowlist_hash(entry.sha256.clone());

    let mut engine = state.engine.lock().map_err(|e| e.to_string())?;
    engine.sigs.add_allow(entry.sha256.clone());
    engine
        .vault
        .restore_file(&entry)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_quarantine(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| e.to_string())?;
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    let entry = store
        .remove_quarantine(uuid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Quarantine entry not found".to_string())?;

    let engine = state.engine.lock().map_err(|e| e.to_string())?;
    engine
        .vault
        .delete_permanently(&entry)
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let default_cfg = AvConfig::default();
    let store = StateStore::load_or_init(&default_cfg.db_path()).expect("Failed to open state store");
    let config = store.state.config.clone();

    let model_candidates = [
        Path::new("ml/models/malware_v1.onnx").to_path_buf(),
        Path::new("../ml/models/malware_v1.onnx").to_path_buf(),
    ];
    let model_path = model_candidates.into_iter().find(|p| p.exists());
    let model_loaded = model_path.is_some();

    let mut engine = ScanEngine::new(config.clone(), model_path.as_deref())
        .expect("Failed to initialize ScanEngine");
    for hash in &store.state.allowlist {
        engine.sigs.add_allow(hash.clone());
    }

    let store_arc = Arc::new(Mutex::new(store));
    let engine_arc = Arc::new(Mutex::new(engine));

    // Real-time background monitor
    let (tx_paths, mut rx_paths) = tokio::sync::mpsc::unbounded_channel::<PathBuf>();
    let _watcher = spawn_realtime_watcher(&config.watched_paths, tx_paths).ok();

    let rt_engine = Arc::clone(&engine_arc);
    let rt_store = Arc::clone(&store_arc);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let mut recent: std::collections::HashMap<PathBuf, std::time::Instant> =
                std::collections::HashMap::new();
            while let Some(path) = rx_paths.recv().await {
                let now = std::time::Instant::now();
                if let Some(&last) = recent.get(&path) {
                    if now.duration_since(last) < std::time::Duration::from_millis(1500) {
                        continue;
                    }
                }
                recent.insert(path.clone(), now);
                if recent.len() > 2048 {
                    recent.retain(|_, t| now.duration_since(*t) < std::time::Duration::from_secs(10));
                }

                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                let enabled = rt_engine
                    .lock()
                    .map(|e| e.config.realtime_enabled)
                    .unwrap_or(false);
                if !enabled {
                    continue;
                }
                if let Ok(mut eng) = rt_engine.lock() {
                    if let Ok(res) = eng.scan_file(&path) {
                        let q_entry = eng.last_quarantined.take();
                        if !matches!(res.verdict, ThreatVerdict::Skipped) {
                            if let Ok(mut st) = rt_store.lock() {
                                if let Some(q) = q_entry {
                                    let _ = st.add_quarantine(q);
                                }
                                let _ = st.record_scan(res);
                            }
                        }
                    }
                }
            }
        });
    });

    tauri::Builder::default()
        .manage(AppState {
            store: store_arc,
            engine: engine_arc,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            model_loaded,
        })
        .invoke_handler(tauri::generate_handler![
            get_dashboard_state,
            toggle_realtime,
            update_settings,
            start_scan,
            cancel_scan,
            restore_quarantine,
            delete_quarantine,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import {
  Activity,
  FolderSearch,
  Lock,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  RotateCcw,
} from 'lucide-react';
import type {
  DashboardSnapshot,
  ScanCompleteEvent,
  ScanProgressEvent,
} from './types';

type Tab = 'dashboard' | 'scanner' | 'quarantine' | 'settings';

export default function App() {
  const [tab, setTab] = useState<Tab>('dashboard');
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [customPath, setCustomPath] = useState('');
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgressEvent | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const refresh = async () => {
    try {
      const data = await invoke<DashboardSnapshot>('get_dashboard_state');
      setSnapshot(data);
    } catch (err) {
      console.error('Failed to load dashboard state:', err);
    }
  };

  useEffect(() => {
    refresh();
    const unlistenProgress = listen<ScanProgressEvent>('scan-progress', (e) => {
      setProgress(e.payload);
    });
    const unlistenComplete = listen<ScanCompleteEvent>('scan-complete', (e) => {
      setScanning(false);
      setStatusMsg(
        e.payload.cancelled
          ? `Scan cancelled after ${e.payload.scanned} files.`
          : `Scan complete: ${e.payload.scanned} files checked, ${e.payload.threats} threat(s) found.`
      );
      refresh();
    });
    return () => {
      unlistenProgress.then((f) => f());
      unlistenComplete.then((f) => f());
    };
  }, []);

  const handleToggleRealtime = async () => {
    if (!snapshot) return;
    await invoke('toggle_realtime', {
      enabled: !snapshot.config.realtime_enabled,
    });
    refresh();
  };

  const handleStartScan = async (mode: 'quick' | 'custom') => {
    setScanning(true);
    setStatusMsg(null);
    setProgress({ scanned: 0, threats: 0, current_file: 'Starting...' });
    try {
      await invoke('start_scan', {
        mode,
        targetPath: mode === 'custom' ? customPath : null,
      });
    } catch (err) {
      setScanning(false);
      setStatusMsg(String(err));
    }
  };

  const handleCancelScan = async () => {
    await invoke('cancel_scan');
  };

  const handleRestore = async (id: string) => {
    await invoke('restore_quarantine', { id });
    refresh();
  };

  const handleDelete = async (id: string) => {
    await invoke('delete_quarantine', { id });
    refresh();
  };

  const handleSaveSettings = async (
    suspicious: number,
    malicious: number,
    autoQuarantine: boolean,
    trustAuthenticode: boolean
  ) => {
    await invoke('update_settings', {
      suspiciousThreshold: suspicious,
      maliciousThreshold: malicious,
      autoQuarantine,
      trustAuthenticode,
    });
    refresh();
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <Shield size={26} color="#3b82f6" />
          <div>
            <h1>MyAntiVirus</h1>
            <span>AI Endpoint Shield</span>
          </div>
        </div>
        <button
          className={`nav-btn ${tab === 'dashboard' ? 'active' : ''}`}
          onClick={() => setTab('dashboard')}
        >
          <Activity size={17} /> Dashboard
        </button>
        <button
          className={`nav-btn ${tab === 'scanner' ? 'active' : ''}`}
          onClick={() => setTab('scanner')}
        >
          <FolderSearch size={17} /> Scanner
        </button>
        <button
          className={`nav-btn ${tab === 'quarantine' ? 'active' : ''}`}
          onClick={() => setTab('quarantine')}
        >
          <Lock size={17} /> Quarantine ({snapshot?.quarantine_count ?? 0})
        </button>
        <button
          className={`nav-btn ${tab === 'settings' ? 'active' : ''}`}
          onClick={() => setTab('settings')}
        >
          <Settings size={17} /> Settings
        </button>
      </aside>

      <main className="main-content">
        <div className="header-row">
          <h2>
            {tab === 'dashboard' && 'Protection Overview'}
            {tab === 'scanner' && 'AI Malware Scanner'}
            {tab === 'quarantine' && 'Quarantine Vault'}
            {tab === 'settings' && 'Engine Settings'}
          </h2>
          <div style={{ display: 'flex', gap: '10px' }}>
            <span className={`status-pill ${snapshot?.model_loaded ? 'ok' : 'warn'}`}>
              {snapshot?.model_loaded ? 'ONNX Model Active' : 'Heuristic Fallback'}
            </span>
            <button
              className={`status-pill ${
                snapshot?.config.realtime_enabled ? 'ok' : 'warn'
              }`}
              style={{ cursor: 'pointer' }}
              onClick={handleToggleRealtime}
            >
              {snapshot?.config.realtime_enabled ? (
                <>
                  <ShieldCheck size={15} /> Real-Time Shield: ON
                </>
              ) : (
                <>
                  <ShieldAlert size={15} /> Real-Time Shield: OFF
                </>
              )}
            </button>
          </div>
        </div>

        {tab === 'dashboard' && (
          <>
            <div className="grid-3">
              <div className="card">
                <div className="stat-label">Files Scanned</div>
                <div className="stat-value">{snapshot?.total_scanned ?? 0}</div>
              </div>
              <div className="card">
                <div className="stat-label">Threats Detected</div>
                <div className="stat-value" style={{ color: 'var(--amber)' }}>
                  {snapshot?.threats_detected ?? 0}
                </div>
              </div>
              <div className="card">
                <div className="stat-label">In Quarantine</div>
                <div className="stat-value" style={{ color: 'var(--red)' }}>
                  {snapshot?.quarantine_count ?? 0}
                </div>
              </div>
            </div>

            <div className="card">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: '12px',
                }}
              >
                <h3>Recent Scan Activity</h3>
                <button
                  className="btn btn-primary"
                  onClick={() => {
                    setTab('scanner');
                    handleStartScan('quick');
                  }}
                >
                  Run Quick Scan
                </button>
              </div>
              <table>
                <thead>
                  <tr>
                    <th>File</th>
                    <th>Verdict</th>
                    <th>Confidence</th>
                    <th>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {(snapshot?.scan_history ?? []).slice(0, 12).map((item) => (
                    <tr key={item.id}>
                      <td title={item.file_path}>
                        {item.file_path.split('\\').pop() || item.file_path}
                      </td>
                      <td>
                        <span className={`badge badge-${item.verdict}`}>
                          {item.verdict}
                        </span>
                      </td>
                      <td>{(item.confidence * 100).toFixed(1)}%</td>
                      <td className="muted">{item.source}</td>
                    </tr>
                  ))}
                  {(snapshot?.scan_history.length ?? 0) === 0 && (
                    <tr>
                      <td colSpan={4} className="muted">
                        No files scanned yet. Run a Quick Scan to inspect high-risk folders.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === 'scanner' && (
          <div className="card">
            <h3>On-Demand &amp; Custom Scan</h3>
            <p className="muted" style={{ marginTop: '4px' }}>
              Quick Scan checks Downloads, Desktop, and Temp folders. Custom Scan targets any file or directory.
            </p>
            <div className="input-row">
              <input
                type="text"
                placeholder="C:\Users\...\Downloads"
                value={customPath}
                onChange={(e) => setCustomPath(e.target.value)}
              />
              {!scanning ? (
                <>
                  <button
                    className="btn btn-primary"
                    onClick={() => handleStartScan('custom')}
                    disabled={!customPath.trim()}
                  >
                    Scan Path
                  </button>
                  <button className="btn" onClick={() => handleStartScan('quick')}>
                    Quick Scan
                  </button>
                </>
              ) : (
                <button className="btn btn-danger" onClick={handleCancelScan}>
                  Cancel Scan
                </button>
              )}
            </div>

            {progress && (
              <div style={{ marginTop: '18px' }}>
                <div style={{ fontSize: '14px', fontWeight: 600 }}>
                  Scanned: {progress.scanned} | Threats: {progress.threats}
                </div>
                <div className="muted" style={{ marginTop: '4px', wordBreak: 'break-all' }}>
                  {progress.current_file}
                </div>
              </div>
            )}

            {statusMsg && (
              <div
                style={{
                  marginTop: '14px',
                  padding: '10px 12px',
                  borderRadius: '8px',
                  background: 'var(--panel-alt)',
                  fontSize: '13px',
                }}
              >
                {statusMsg}
              </div>
            )}
          </div>
        )}

        {tab === 'quarantine' && (
          <div className="card">
            <h3>Encrypted Quarantine Vault (AES-256-GCM)</h3>
            <table style={{ marginTop: '12px' }}>
              <thead>
                <tr>
                  <th>Original Path</th>
                  <th>Verdict</th>
                  <th>AI Score</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {(snapshot?.quarantine ?? []).map((q) => (
                  <tr key={q.id}>
                    <td style={{ wordBreak: 'break-all' }}>{q.original_path}</td>
                    <td>
                      <span className={`badge badge-${q.verdict}`}>{q.verdict}</span>
                    </td>
                    <td>{(q.confidence * 100).toFixed(1)}%</td>
                    <td style={{ display: 'flex', gap: '8px' }}>
                      <button className="btn" onClick={() => handleRestore(q.id)}>
                        <RotateCcw size={14} /> Restore
                      </button>
                      <button className="btn btn-danger" onClick={() => handleDelete(q.id)}>
                        <Trash2 size={14} /> Delete
                      </button>
                    </td>
                  </tr>
                ))}
                {(snapshot?.quarantine.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={4} className="muted">
                      Quarantine vault is empty.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'settings' && snapshot && (
          <div className="card">
            <div className="setting-row">
              <div>
                <div>Auto-Quarantine Malicious Files</div>
                <div className="muted">
                  Automatically isolate files exceeding the malicious threshold
                </div>
              </div>
              <input
                type="checkbox"
                checked={snapshot.config.auto_quarantine}
                onChange={(e) =>
                  handleSaveSettings(
                    snapshot.config.suspicious_threshold,
                    snapshot.config.malicious_threshold,
                    e.target.checked,
                    snapshot.config.trust_authenticode
                  )
                }
              />
            </div>

            <div className="setting-row">
              <div>
                <div>Trust Valid Authenticode Signatures</div>
                <div className="muted">
                  Skip ML classification for binaries signed by trusted Windows publishers
                </div>
              </div>
              <input
                type="checkbox"
                checked={snapshot.config.trust_authenticode}
                onChange={(e) =>
                  handleSaveSettings(
                    snapshot.config.suspicious_threshold,
                    snapshot.config.malicious_threshold,
                    snapshot.config.auto_quarantine,
                    e.target.checked
                  )
                }
              />
            </div>

            <div className="setting-row">
              <div>
                <div>
                  Malicious Threshold ({Math.round(snapshot.config.malicious_threshold * 100)}%)
                </div>
                <div className="muted">
                  Minimum AI probability score to classify a PE file as malicious
                </div>
              </div>
              <input
                type="range"
                min={0.5}
                max={0.95}
                step={0.05}
                value={snapshot.config.malicious_threshold}
                onChange={(e) =>
                  handleSaveSettings(
                    snapshot.config.suspicious_threshold,
                    parseFloat(e.target.value),
                    snapshot.config.auto_quarantine,
                    snapshot.config.trust_authenticode
                  )
                }
              />
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

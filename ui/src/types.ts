export type ThreatVerdict = 'clean' | 'suspicious' | 'malicious' | 'skipped';

export interface RiskFactor {
  feature: string;
  description: string;
  impact: number;
}

export interface ScanResult {
  id: string;
  file_path: string;
  sha256: string;
  file_size: number;
  verdict: ThreatVerdict;
  confidence: number;
  source: string;
  risk_factors: RiskFactor[];
  scanned_at: string;
  quarantined: boolean;
}

export interface QuarantineEntry {
  id: string;
  original_path: string;
  vault_file: string;
  sha256: string;
  original_size: number;
  verdict: ThreatVerdict;
  confidence: number;
  risk_factors: RiskFactor[];
  quarantined_at: string;
}

export interface AvConfig {
  realtime_enabled: boolean;
  auto_quarantine: boolean;
  suspicious_threshold: number;
  malicious_threshold: number;
  trust_authenticode: boolean;
  max_file_size_mb: number;
  watched_paths: string[];
  excluded_paths: string[];
  excluded_extensions: string[];
  data_dir: string;
}

export interface DashboardSnapshot {
  config: AvConfig;
  model_loaded: boolean;
  total_scanned: number;
  threats_detected: number;
  quarantine_count: number;
  scan_history: ScanResult[];
  quarantine: QuarantineEntry[];
}

export interface ScanProgressEvent {
  scanned: number;
  threats: number;
  current_file: string;
}

export interface ScanCompleteEvent {
  scanned: number;
  threats: number;
  cancelled: boolean;
}

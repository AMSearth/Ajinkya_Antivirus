use aho_corasick::AhoCorasick;
use av_core::{AvError, Result, RiskFactor};
use pelite::pe32::Pe as Pe32Trait;
use pelite::pe64::Pe as Pe64Trait;
use pelite::PeFile;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

pub const FEATURE_COUNT: usize = 24;

pub const FEATURE_NAMES: [&str; FEATURE_COUNT] = [
    "file_size_log",
    "is_64bit",
    "is_dll",
    "subsystem",
    "has_aslr",
    "has_dep",
    "has_cfg",
    "num_sections",
    "max_section_entropy",
    "mean_section_entropy",
    "min_section_entropy",
    "rwx_section_count",
    "executable_section_count",
    "zero_raw_size_sections",
    "virtual_to_raw_ratio",
    "file_entropy",
    "imported_dll_count",
    "imported_api_count",
    "suspicious_api_count",
    "export_count",
    "has_debug_dir",
    "has_tls_callbacks",
    "printable_string_count",
    "suspicious_string_count",
];

const SUSPICIOUS_APIS: &[&str] = &[
    "virtualallocex",
    "writeprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "zwunmapviewofsection",
    "setwindowshookex",
    "getasynckeystate",
    "cryptencrypt",
    "bcryptencrypt",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "winexec",
    "shellexecute",
    "urldownloadtofile",
    "internetopen",
    "openprocess",
    "adjusttokenprivileges",
    "regsetvalueex",
];

const SUSPICIOUS_STRING_TOKENS: &[&str] = &[
    "http://",
    "https://",
    "powershell",
    "cmd.exe",
    "vssadmin",
    "schtasks",
    "bcdedit",
    "hkey_local_machine",
    "hkey_current_user",
    "currentversion\\run",
    "-encodedcommand",
    "-enc ",
];

const IMAGE_FILE_DLL: u16 = 0x2000;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeFeatures {
    pub vector: [f32; FEATURE_COUNT],
    pub matched_suspicious_apis: Vec<String>,
    pub max_section_entropy: f32,
    pub rwx_sections: u32,
}

impl PeFeatures {
    /// Generate human-readable risk indicators from extracted PE properties.
    pub fn explain_risks(&self) -> Vec<RiskFactor> {
        let mut risks = Vec::new();
        if self.max_section_entropy > 7.2 {
            risks.push(RiskFactor {
                feature: "max_section_entropy".into(),
                description: format!(
                    "High section entropy ({:.2}) suggests packing or encryption",
                    self.max_section_entropy
                ),
                impact: ((self.max_section_entropy - 6.5) / 1.5).clamp(0.1, 1.0),
            });
        }
        if self.rwx_sections > 0 {
            risks.push(RiskFactor {
                feature: "rwx_section_count".into(),
                description: format!(
                    "{} section(s) marked both writable and executable (RWX)",
                    self.rwx_sections
                ),
                impact: 0.75,
            });
        }
        if !self.matched_suspicious_apis.is_empty() {
            let sample = self
                .matched_suspicious_apis
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            risks.push(RiskFactor {
                feature: "suspicious_api_count".into(),
                description: format!(
                    "Imports {} high-risk Windows API(s): {}",
                    self.matched_suspicious_apis.len(),
                    sample
                ),
                impact: (self.matched_suspicious_apis.len() as f32 * 0.18).min(0.95),
            });
        }
        if self.vector[4] == 0.0 || self.vector[5] == 0.0 {
            risks.push(RiskFactor {
                feature: "mitigations".into(),
                description: "Missing modern binary mitigations (ASLR or DEP/NX)".into(),
                impact: 0.25,
            });
        }
        if self.vector[23] > 2.0 {
            risks.push(RiskFactor {
                feature: "suspicious_string_count".into(),
                description: format!(
                    "Contains {} suspicious command/URL/registry string tokens",
                    self.vector[23] as u32
                ),
                impact: 0.5,
            });
        }
        risks
    }
}

/// Quick check whether a file begins with the MZ signature.
pub fn is_pe_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == b'M' && bytes[1] == b'Z'
}

pub fn extract_from_path(path: &Path) -> Result<PeFeatures> {
    let bytes = fs::read(path)?;
    extract_from_bytes(&bytes)
}

pub fn extract_from_bytes(bytes: &[u8]) -> Result<PeFeatures> {
    if !is_pe_magic(bytes) {
        return Err(AvError::PeParse("Missing MZ header".into()));
    }

    let pe = PeFile::from_bytes(bytes).map_err(|e| AvError::PeParse(e.to_string()))?;

    let (
        is_64bit,
        characteristics,
        subsystem,
        dll_chars,
        sections,
        imported_dll_count,
        imported_api_count,
        matched_suspicious_apis,
        export_count,
        has_debug_dir,
        has_tls_callbacks,
    ) = match pe {
        pelite::Wrap::T64(p) => {
            let fh = p.file_header();
            let oh = p.optional_header();
            let (dlls, apis, sus_apis) = extract_imports_64(p);
            let exports = p.exports().map(|e| e.by().map(|b| b.names().len()).unwrap_or(0)).unwrap_or(0);
            let has_debug = p.debug().is_ok();
            let has_tls = p.tls().map(|t| !t.callbacks().unwrap_or(&[]).is_empty()).unwrap_or(false);
            (
                1.0_f32,
                fh.Characteristics,
                oh.Subsystem as f32,
                oh.DllCharacteristics,
                p.section_headers().as_slice(),
                dlls,
                apis,
                sus_apis,
                exports,
                has_debug,
                has_tls,
            )
        }
        pelite::Wrap::T32(p) => {
            let fh = p.file_header();
            let oh = p.optional_header();
            let (dlls, apis, sus_apis) = extract_imports_32(p);
            let exports = p.exports().map(|e| e.by().map(|b| b.names().len()).unwrap_or(0)).unwrap_or(0);
            let has_debug = p.debug().is_ok();
            let has_tls = p.tls().map(|t| !t.callbacks().unwrap_or(&[]).is_empty()).unwrap_or(false);
            (
                0.0_f32,
                fh.Characteristics,
                oh.Subsystem as f32,
                oh.DllCharacteristics,
                p.section_headers().as_slice(),
                dlls,
                apis,
                sus_apis,
                exports,
                has_debug,
                has_tls,
            )
        }
    };

    let mut entropies = Vec::with_capacity(sections.len());
    let mut rwx_count = 0u32;
    let mut exec_count = 0u32;
    let mut zero_raw_count = 0u32;
    let mut sum_virtual: u64 = 0;
    let mut sum_raw: u64 = 0;

    for sec in sections {
        let start = sec.PointerToRawData as usize;
        let size = sec.SizeOfRawData as usize;
        if size == 0 && sec.VirtualSize > 0 {
            zero_raw_count += 1;
        }
        sum_virtual += sec.VirtualSize as u64;
        sum_raw += sec.SizeOfRawData as u64;

        let is_exec = (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        let is_write = (sec.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        if is_exec {
            exec_count += 1;
        }
        if is_exec && is_write {
            rwx_count += 1;
        }

        if start < bytes.len() && size > 0 {
            let end = start.saturating_add(size).min(bytes.len());
            entropies.push(shannon_entropy(&bytes[start..end]));
        } else {
            entropies.push(0.0);
        }
    }

    let max_ent = entropies.iter().copied().fold(0.0_f32, f32::max);
    let min_ent = if entropies.is_empty() {
        0.0
    } else {
        entropies.iter().copied().fold(8.0_f32, f32::min)
    };
    let mean_ent = if entropies.is_empty() {
        0.0
    } else {
        entropies.iter().sum::<f32>() / entropies.len() as f32
    };

    let virtual_to_raw = (sum_virtual as f32) / (sum_raw.max(1) as f32);
    let file_ent = shannon_entropy(bytes);
    let (printable_count, suspicious_str_count) = scan_printable_strings(bytes);

    let vector = [
        (bytes.len() as f32).ln_1p(),
        is_64bit,
        if (characteristics & IMAGE_FILE_DLL) != 0 { 1.0 } else { 0.0 },
        subsystem,
        if (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0 { 1.0 } else { 0.0 },
        if (dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0 { 1.0 } else { 0.0 },
        if (dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0 { 1.0 } else { 0.0 },
        sections.len() as f32,
        max_ent,
        mean_ent,
        min_ent,
        rwx_count as f32,
        exec_count as f32,
        zero_raw_count as f32,
        virtual_to_raw.min(100.0),
        file_ent,
        imported_dll_count as f32,
        imported_api_count as f32,
        matched_suspicious_apis.len() as f32,
        export_count as f32,
        if has_debug_dir { 1.0 } else { 0.0 },
        if has_tls_callbacks { 1.0 } else { 0.0 },
        (printable_count as f32).ln_1p(),
        suspicious_str_count as f32,
    ];

    Ok(PeFeatures {
        vector,
        matched_suspicious_apis,
        max_section_entropy: max_ent,
        rwx_sections: rwx_count,
    })
}

fn extract_imports_64(p: pelite::pe64::PeFile<'_>) -> (usize, usize, Vec<String>) {
    let mut dlls = 0usize;
    let mut apis = 0usize;
    let mut sus = Vec::new();
    if let Ok(imports) = p.imports() {
        for desc in imports {
            dlls += 1;
            if let Ok(iat) = desc.int() {
                for item in iat {
                    apis += 1;
                    if let Ok(pelite::pe64::imports::Import::ByName { name, .. }) = item {
                        if let Ok(s) = name.to_str() {
                            let lower = s.to_ascii_lowercase();
                            if SUSPICIOUS_APIS.iter().any(|k| lower.contains(k)) {
                                sus.push(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    (dlls, apis, sus)
}

fn extract_imports_32(p: pelite::pe32::PeFile<'_>) -> (usize, usize, Vec<String>) {
    let mut dlls = 0usize;
    let mut apis = 0usize;
    let mut sus = Vec::new();
    if let Ok(imports) = p.imports() {
        for desc in imports {
            dlls += 1;
            if let Ok(iat) = desc.int() {
                for item in iat {
                    apis += 1;
                    if let Ok(pelite::pe32::imports::Import::ByName { name, .. }) = item {
                        if let Ok(s) = name.to_str() {
                            let lower = s.to_ascii_lowercase();
                            if SUSPICIOUS_APIS.iter().any(|k| lower.contains(k)) {
                                sus.push(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    (dlls, apis, sus)
}

pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy as f32
}

static STRING_MATCHER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    let mut patterns: Vec<Vec<u8>> = Vec::with_capacity(SUSPICIOUS_STRING_TOKENS.len() * 2);
    for tok in SUSPICIOUS_STRING_TOKENS {
        patterns.push(tok.as_bytes().to_vec());
        // UTF-16LE encoding for wide Windows strings
        let wide: Vec<u8> = tok.bytes().flat_map(|b| [b, 0]).collect();
        patterns.push(wide);
    }
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(patterns)
        .expect("Valid AhoCorasick patterns")
});

fn scan_printable_strings(bytes: &[u8]) -> (usize, usize) {
    let mut printable_count = 0usize;
    let mut run_len = 0usize;

    for &b in bytes {
        if b.is_ascii_graphic() || b == b' ' {
            run_len += 1;
        } else {
            if run_len >= 5 {
                printable_count += 1;
            }
            run_len = 0;
        }
    }
    if run_len >= 5 {
        printable_count += 1;
    }

    let suspicious_count = STRING_MATCHER.find_iter(bytes).count();
    (printable_count, suspicious_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x41; 1024]), 0.0);
        let uniform: Vec<u8> = (0..=255).cycle().take(4096).collect();
        let ent = shannon_entropy(&uniform);
        assert!((ent - 8.0).abs() < 0.01);
    }

    #[test]
    fn rejects_non_pe() {
        let err = extract_from_bytes(b"NOT_A_PE_FILE").unwrap_err();
        assert!(matches!(err, AvError::PeParse(_)));
    }
}

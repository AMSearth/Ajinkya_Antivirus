use std::collections::HashSet;
use std::path::Path;

/// SHA-256 of the standard EICAR anti-malware test file:
/// `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
pub const EICAR_SHA256: &str =
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

#[derive(Debug, Default)]
pub struct SignatureDb {
    blocklist: HashSet<String>,
    allowlist: HashSet<String>,
}

impl SignatureDb {
    pub fn with_defaults() -> Self {
        let mut blocklist = HashSet::new();
        blocklist.insert(EICAR_SHA256.to_string());
        Self {
            blocklist,
            allowlist: HashSet::new(),
        }
    }

    pub fn add_block(&mut self, sha256: impl Into<String>) {
        self.blocklist.insert(sha256.into().to_ascii_lowercase());
    }

    pub fn add_allow(&mut self, sha256: impl Into<String>) {
        self.allowlist.insert(sha256.into().to_ascii_lowercase());
    }

    pub fn is_blocked(&self, sha256: &str) -> bool {
        self.blocklist.contains(&sha256.to_ascii_lowercase())
    }

    pub fn is_allowed(&self, sha256: &str) -> bool {
        self.allowlist.contains(&sha256.to_ascii_lowercase())
    }
}

/// Verify Windows Authenticode digital signature using WinVerifyTrust.
/// Returns `true` if the file has a valid, trusted signature.
#[cfg(windows)]
pub fn has_valid_authenticode(path: &Path) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };

    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: Default::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut policy_guid: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: Default::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(0),
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let status = unsafe {
        WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &mut policy_guid,
            &mut trust_data as *mut _ as *mut _,
        )
    };

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &mut policy_guid,
            &mut trust_data as *mut _ as *mut _,
        );
    }

    status == 0
}

#[cfg(not(windows))]
pub fn has_valid_authenticode(_path: &Path) -> bool {
    false
}

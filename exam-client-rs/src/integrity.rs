use sha2::{Digest, Sha256};
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct BinaryIntegrity {
    pub sha256: String,
    pub exe_size: u64,
    pub exe_name: String,
    pub os: String,
    pub arch: String,
    pub version: String,
}

impl BinaryIntegrity {
    pub fn platform(&self) -> String {
        format!("{}-{}", self.os, self.arch)
    }

    pub fn short_sha256(&self) -> String {
        if self.sha256.len() >= 16 {
            format!("{}…{}", &self.sha256[..8], &self.sha256[self.sha256.len() - 8..])
        } else if self.sha256.is_empty() {
            "unavailable".to_string()
        } else {
            self.sha256.clone()
        }
    }
}

pub fn normalize_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed)
    } else {
        None
    }
}

pub fn compute_file_sha256(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("无法打开可执行文件计算校验和：{e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取可执行文件计算校验和失败：{e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

pub fn compute_self_integrity() -> BinaryIntegrity {
    let exe_path = env::current_exe().ok();
    let exe_name = exe_path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("exam-client-rs")
        .to_string();

    let (sha256, exe_size) = exe_path
        .as_deref()
        .and_then(|p| compute_file_sha256(p).ok())
        .unwrap_or_default();

    BinaryIntegrity {
        sha256,
        exe_size,
        exe_name,
        os: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        version: CLIENT_VERSION.to_string(),
    }
}

pub fn compute_integrity_proof(exe_sha256: &str, nonce: &str, session_id: &str) -> String {
    if exe_sha256.is_empty() || nonce.is_empty() || session_id.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    hasher.update(exe_sha256.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    hasher.update(b":");
    hasher.update(session_id.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn recompute_current_sha256() -> Option<String> {
    let exe_path = env::current_exe().ok()?;
    compute_file_sha256(&exe_path).ok().map(|(h, _)| h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_integrity_produces_valid_sha256() {
        let info = compute_self_integrity();
        assert_eq!(info.sha256.len(), 64);
        assert!(info.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(info.exe_size > 0);
        assert!(!info.exe_name.is_empty());
    }

    #[test]
    fn test_normalize_sha256() {
        let valid = "A".repeat(64);
        assert_eq!(normalize_sha256(&format!("  {valid}  ")), Some("a".repeat(64)));
        assert_eq!(normalize_sha256("short"), None);
        assert_eq!(normalize_sha256(&"g".repeat(64)), None);
    }

    #[test]
    fn test_integrity_proof_deterministic() {
        let h = "a".repeat(64);
        let p1 = compute_integrity_proof(&h, "nonce123", "sess456");
        let p2 = compute_integrity_proof(&h, "nonce123", "sess456");
        let p3 = compute_integrity_proof(&h, "nonce999", "sess456");
        assert_eq!(p1.len(), 64);
        assert_eq!(p1, p2);
        assert_ne!(p1, p3);
    }
}

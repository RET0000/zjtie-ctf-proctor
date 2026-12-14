use sha2::{Digest, Sha256};
use std::env;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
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
    let mut file = File::open(path).map_err(|err| format!("无法打开可执行文件计算校验和：{err}"))?;
    let mut hasher = Sha256::new();
    let mut read_buffer = [0u8; 64 * 1024];
    let mut total_bytes: u64 = 0;
    loop {
        let bytes_read = file
            .read(&mut read_buffer)
            .map_err(|err| format!("读取可执行文件计算校验和失败：{err}"))?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&read_buffer[..bytes_read]);
        total_bytes = total_bytes.saturating_add(bytes_read as u64);
    }
    Ok((hex::encode(hasher.finalize()), total_bytes))
}

pub fn compute_self_integrity() -> BinaryIntegrity {
    let exe_path = env::current_exe().ok();
    let exe_name = exe_path
        .as_ref()
        .and_then(|path| path.file_name())
        .and_then(|name| name.to_str())
        .unwrap_or("exam-client-rs")
        .to_string();

    let (sha256, exe_size) = exe_path
        .as_deref()
        .and_then(|path| compute_file_sha256(path).ok())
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
    compute_file_sha256(&exe_path).ok().map(|(sha256_hash, _)| sha256_hash)
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn compute_chunk_proof(
    chunk_sha256: &str,
    offset: u64,
    len: u32,
    nonce: &str,
    session_id: &str,
) -> String {
    if chunk_sha256.is_empty() || len == 0 || nonce.is_empty() || session_id.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    hasher.update(chunk_sha256.as_bytes());
    hasher.update(b":");
    hasher.update(offset.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(len.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    hasher.update(b":");
    hasher.update(session_id.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn compute_file_chunk_proof(
    path: &Path,
    offset: u64,
    len: u32,
    nonce: &str,
    session_id: &str,
) -> Result<String, String> {
    if len == 0 || len > 1024 * 1024 {
        return Err("抽样校验长度无效".to_string());
    }
    let mut file = File::open(path).map_err(|err| format!("打开文件失败：{err}"))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|err| format!("定位文件偏移失败：{err}"))?;
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf)
        .map_err(|err| format!("读取文件切片失败：{err}"))?;
    let chunk_sha = sha256_bytes(&buf);
    Ok(compute_chunk_proof(&chunk_sha, offset, len, nonce, session_id))
}

pub fn compute_self_chunk_proof(
    offset: u64,
    len: u32,
    nonce: &str,
    session_id: &str,
) -> Result<String, String> {
    let exe_path = env::current_exe().map_err(|err| format!("无法获取自身路径：{err}"))?;
    compute_file_chunk_proof(&exe_path, offset, len, nonce, session_id)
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

    #[test]
    fn test_self_chunk_proof_matches_raw_slice() {
        let exe_path = env::current_exe().unwrap();
        let proof = compute_self_chunk_proof(0, 64, "nonce-a", "sess-1").unwrap();
        assert_eq!(proof.len(), 64);
        let proof_again = compute_file_chunk_proof(&exe_path, 0, 64, "nonce-a", "sess-1").unwrap();
        assert_eq!(proof, proof_again);
        let proof_other_nonce = compute_self_chunk_proof(0, 64, "nonce-b", "sess-1").unwrap();
        assert_ne!(proof, proof_other_nonce);
    }
}

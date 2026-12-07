use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct ServerIntegrity {
    pub sha256: String,
    pub exe_size: u64,
    pub exe_name: String,
    pub os: String,
    pub arch: String,
    pub version: String,
}

impl ServerIntegrity {
    pub fn platform(&self) -> String {
        format!("{}-{}", self.os, self.arch)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChecksumBaseline {
    pub platform: String,
    pub sha256: String,
    pub source: String,
    pub label: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct DiscoveredClientChecksum {
    pub platform: String,
    pub sha256: String,
    pub label: String,
}

pub fn normalize_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed)
    } else {
        None
    }
}

/// Extract a 64-character hex SHA-256 token from a line.
/// Supports bare hashes, `SHA256SUMS.txt` lines (`<hash>  <filename>`), or labeled lines (`win: <hash>`).
pub fn extract_sha256_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if let Some(h) = normalize_sha256(trimmed) {
        return Some(h);
    }
    for part in trimmed.split(|c: char| {
        c.is_whitespace() || matches!(c, ':' | '=' | ',' | ';' | '，' | '；')
    }) {
        if let Some(h) = normalize_sha256(part) {
            return Some(h);
        }
    }
    None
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

pub fn compute_self_integrity() -> ServerIntegrity {
    let exe_path = env::current_exe().ok();
    let exe_name = exe_path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("exam-server-rs")
        .to_string();

    let (sha256, exe_size) = exe_path
        .as_deref()
        .and_then(|p| compute_file_sha256(p).ok())
        .unwrap_or_default();

    ServerIntegrity {
        sha256,
        exe_size,
        exe_name,
        os: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        version: SERVER_VERSION.to_string(),
    }
}

fn infer_platform_from_hint(file_hint: &str, source_path: &Path) -> String {
    let lower = format!("{} {}", file_hint, source_path.to_string_lossy()).to_ascii_lowercase();
    if lower.contains(".exe") || lower.contains("windows") || lower.contains("win64") {
        "windows-x86_64".to_string()
    } else if lower.contains("macos") || lower.contains(".app") || lower.contains("darwin") {
        if lower.contains("x86_64") || lower.contains("intel") {
            "macos-x86_64".to_string()
        } else {
            "macos-aarch64".to_string()
        }
    } else if lower.contains("linux") || lower.contains("debian") || lower.contains(".deb") {
        "linux-x86_64".to_string()
    } else {
        "any".to_string()
    }
}

/// Automatically discover client SHA-256 checksums from `SHA256SUMS.txt` / `client-checksums.txt`
/// located beside the server binary, inside `data_dir`, or in standard `dist/*` directories.
pub fn discover_client_checksums(
    data_dir: &Path,
    server_sha256: &str,
) -> Vec<DiscoveredClientChecksum> {
    let mut candidate_files: Vec<PathBuf> = Vec::new();
    if let Ok(p) = env::var("CHECKSUMS_FILE") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            candidate_files.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidate_files.push(dir.join("SHA256SUMS.txt"));
            candidate_files.push(dir.join("client-checksums.txt"));
            if let Some(parent) = dir.parent() {
                for sub in ["windows", "linux", "macos", "debian"] {
                    candidate_files.push(parent.join(sub).join("SHA256SUMS.txt"));
                }
            }
        }
    }
    candidate_files.push(data_dir.join("SHA256SUMS.txt"));
    candidate_files.push(data_dir.join("client-checksums.txt"));
    if let Ok(cwd) = env::current_dir() {
        candidate_files.push(cwd.join("SHA256SUMS.txt"));
        for sub in ["windows", "linux", "macos", "debian"] {
            candidate_files.push(cwd.join("dist").join(sub).join("SHA256SUMS.txt"));
        }
        candidate_files.push(cwd.join("dist-macos").join("SHA256SUMS.txt"));
    }

    let mut seen_paths = HashSet::new();
    let mut seen_pairs = HashSet::new();
    let mut out = Vec::new();

    for path in candidate_files {
        if !path.is_file() {
            continue;
        }
        let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
        if !seen_paths.insert(canon) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let lower_line = line.to_ascii_lowercase();
            // Skip server binaries in SHA256SUMS.txt
            if lower_line.contains("exam-server") {
                continue;
            }
            let Some(hash) = extract_sha256_token(line) else {
                continue;
            };
            if !server_sha256.is_empty() && hash == server_sha256 {
                continue;
            }
            let platform = infer_platform_from_hint(line, &path);
            let label = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("SHA256SUMS.txt")
                .to_string();
            if seen_pairs.insert((platform.clone(), hash.clone())) {
                out.push(DiscoveredClientChecksum {
                    platform,
                    sha256: hash,
                    label,
                });
            }
        }
    }

    out
}

/// Evaluate current verification status of a session's client SHA-256 against manual whitelist
/// and auto-checksum baselines.
/// Returns one of: "verified", "mismatch", "missing", "unconfigured", "disabled".
pub fn evaluate_checksum_with_baselines(
    client_sha256: Option<&str>,
    client_platform: Option<&str>,
    stored_status: Option<&str>,
    mode: &str,
    auto_checksum: bool,
    manual_allowed: &[String],
    baselines: &[ChecksumBaseline],
) -> (&'static str, bool) {
    if mode == "off" {
        return ("disabled", false);
    }
    if stored_status == Some("tampered") {
        return ("mismatch", true);
    }

    let norm = client_sha256.and_then(normalize_sha256);

    // 1. Collect explicitly trusted hashes: manual whitelist + auto-loaded SHA256SUMS.txt file entries
    let mut trusted_global: Vec<&str> = manual_allowed.iter().map(String::as_str).collect();
    if auto_checksum {
        for b in baselines {
            if b.source == "sha256sums_file" {
                trusted_global.push(b.sha256.as_str());
            }
        }
    }

    if !trusted_global.is_empty() {
        return match norm.as_deref() {
            Some(h) if trusted_global.contains(&h) => ("verified", true),
            Some(_) => ("mismatch", true),
            None => ("missing", true),
        };
    }

    // 2. If no explicit whitelist/file hashes, fall back to auto-learned per-platform baselines
    if auto_checksum {
        let plat = client_platform.map(str::trim).unwrap_or("");
        let matching_plat_baselines: Vec<&str> = baselines
            .iter()
            .filter(|b| b.source == "auto_baseline")
            .filter(|b| plat.is_empty() || b.platform == plat || b.platform == "any")
            .map(|b| b.sha256.as_str())
            .collect();

        if !matching_plat_baselines.is_empty() {
            return match norm.as_deref() {
                Some(h) if matching_plat_baselines.contains(&h) => ("verified", true),
                Some(_) => ("mismatch", true),
                None => ("missing", true),
            };
        }
    }

    // 3. No whitelist and no baseline yet
    match norm {
        Some(_) => ("unconfigured", false),
        None => ("missing", false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_sha256_formats() {
        let h = "0123456789abcdef".repeat(4);
        assert_eq!(extract_sha256_token(&h), Some(h.clone()));
        assert_eq!(
            extract_sha256_token(&format!("{h}  exam-client-rs.exe")),
            Some(h.clone())
        );
        assert_eq!(
            extract_sha256_token(&format!("windows: {}", h.to_ascii_uppercase())),
            Some(h)
        );
        assert_eq!(extract_sha256_token("# comment"), None);
        assert_eq!(extract_sha256_token("not-a-hash"), None);
    }

    #[test]
    fn test_evaluate_checksum_with_manual_and_auto_baselines() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);

        // Disabled mode
        assert_eq!(
            evaluate_checksum_with_baselines(Some(&h1), Some("windows-x86_64"), None, "off", true, &[h1.clone()], &[]),
            ("disabled", false)
        );

        // Manual whitelist
        assert_eq!(
            evaluate_checksum_with_baselines(Some(&h1), Some("windows-x86_64"), None, "audit", true, &[h1.clone()], &[]),
            ("verified", true)
        );
        assert_eq!(
            evaluate_checksum_with_baselines(Some(&h2), Some("windows-x86_64"), None, "audit", true, &[h1.clone()], &[]),
            ("mismatch", true)
        );

        // Auto-learned per-platform baseline
        let base = vec![ChecksumBaseline {
            platform: "windows-x86_64".to_string(),
            sha256: h1.clone(),
            source: "auto_baseline".to_string(),
            label: "auto".to_string(),
            updated_at: 0,
        }];
        assert_eq!(
            evaluate_checksum_with_baselines(Some(&h1), Some("windows-x86_64"), None, "audit", true, &[], &base),
            ("verified", true)
        );
        assert_eq!(
            evaluate_checksum_with_baselines(Some(&h2), Some("windows-x86_64"), None, "audit", true, &[], &base),
            ("mismatch", true)
        );
        // Different platform not yet baselined -> unconfigured (eligible for learning)
        assert_eq!(
            evaluate_checksum_with_baselines(Some(&h2), Some("macos-aarch64"), None, "audit", true, &[], &base),
            ("unconfigured", false)
        );

        // Tampered overrides verified
        assert_eq!(
            evaluate_checksum_with_baselines(Some(&h1), Some("windows-x86_64"), Some("tampered"), "audit", true, &[h1.clone()], &[]),
            ("mismatch", true)
        );
    }

    #[test]
    fn test_integrity_proof() {
        let h = "c".repeat(64);
        let p = compute_integrity_proof(&h, "n1", "s1");
        assert_eq!(p.len(), 64);
        assert_eq!(p, compute_integrity_proof(&h, "n1", "s1"));
        assert_ne!(p, compute_integrity_proof(&h, "n2", "s1"));
    }
}

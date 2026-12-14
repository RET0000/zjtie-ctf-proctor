use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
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

pub fn read_file_chunk(path: &Path, offset: u64, len: u32) -> Result<Vec<u8>, String> {
    let mut file = File::open(path).map_err(|e| format!("无法打开参考文件：{e}"))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("定位参考文件偏移失败：{e}"))?;
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf)
        .map_err(|e| format!("读取参考文件切片失败：{e}"))?;
    Ok(buf)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkEntry {
    pub offset: u64,
    pub len: u32,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkManifest {
    pub sha256: String,
    #[serde(rename = "fileSize")]
    pub file_size: u64,
    pub chunks: Vec<ChunkEntry>,
}

#[derive(Debug, Clone)]
pub enum ClientReference {
    BinaryFile { path: PathBuf, file_size: u64 },
    Manifest(ChunkManifest),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkChallenge {
    pub challenge_id: String,
    pub offset: u64,
    pub len: u32,
    pub nonce: String,
    pub expected_proof: String,
}

#[derive(Debug, Clone, Default)]
pub struct ClientReferenceStore {
    references: HashMap<String, ClientReference>,
}

fn random_challenge_token(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn build_chunk_manifest(path: &Path, chunk_size: u32) -> Result<ChunkManifest, String> {
    let step = chunk_size.max(64) as usize;
    let mut file = File::open(path).map_err(|e| format!("无法打开文件生成分块清单：{e}"))?;
    let mut full_hasher = Sha256::new();
    let mut chunks = Vec::new();
    let mut buf = vec![0u8; step];
    let mut offset = 0u64;
    loop {
        let read_len = file
            .read(&mut buf)
            .map_err(|e| format!("读取文件生成分块清单失败：{e}"))?;
        if read_len == 0 {
            break;
        }
        full_hasher.update(&buf[..read_len]);
        chunks.push(ChunkEntry {
            offset,
            len: read_len as u32,
            sha256: sha256_bytes(&buf[..read_len]),
        });
        offset = offset.saturating_add(read_len as u64);
    }
    Ok(ChunkManifest {
        sha256: hex::encode(full_hasher.finalize()),
        file_size: offset,
        chunks,
    })
}

fn collect_reference_search_dirs(data_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(env_dir) = env::var("CLIENT_REF_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            dirs.push(PathBuf::from(trimmed));
        }
    }
    dirs.push(data_dir.to_path_buf());
    if let Some(exe_dir) = env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        dirs.push(exe_dir.clone());
        if let Some(parent) = exe_dir.parent() {
            for subdir in PLATFORM_SUBDIRS {
                dirs.push(parent.join(subdir));
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        dirs.push(cwd.clone());
        for subdir in PLATFORM_SUBDIRS {
            dirs.push(cwd.join("dist").join(subdir));
        }
    }
    dirs
}

impl ClientReferenceStore {
    pub fn discover(data_dir: &Path, server_sha256: &str) -> Self {
        let mut store = Self::default();
        let mut seen_paths = HashSet::new();
        for dir in collect_reference_search_dirs(data_dir) {
            if !dir.is_dir() {
                continue;
            }
            for manifest_name in ["client-chunks.json", "CLIENT_CHUNKS.json"] {
                let candidate = dir.join(manifest_name);
                if candidate.is_file() && seen_paths.insert(candidate.canonicalize().unwrap_or(candidate.clone())) {
                    store.load_manifest_file(&candidate);
                }
            }
            for bin_name in ["exam-client-rs.exe", "exam-client-rs"] {
                let candidate = dir.join(bin_name);
                if candidate.is_file() && seen_paths.insert(candidate.canonicalize().unwrap_or(candidate.clone())) {
                    let _ = store.register_binary_file(&candidate, server_sha256);
                }
            }
        }
        store
    }

    pub fn register_manifest(&mut self, manifest: ChunkManifest) {
        let Some(norm_sha) = normalize_sha256(&manifest.sha256) else { return };
        let valid_chunks: Vec<ChunkEntry> = manifest
            .chunks
            .into_iter()
            .filter_map(|c| {
                let sha = normalize_sha256(&c.sha256)?;
                (c.len > 0).then_some(ChunkEntry { offset: c.offset, len: c.len, sha256: sha })
            })
            .collect();
        if !valid_chunks.is_empty() {
            self.references.insert(
                norm_sha.clone(),
                ClientReference::Manifest(ChunkManifest {
                    sha256: norm_sha,
                    file_size: manifest.file_size,
                    chunks: valid_chunks,
                }),
            );
        }
    }

    pub fn register_binary_file(&mut self, path: &Path, server_sha256: &str) -> Result<String, String> {
        let (sha256, file_size) = compute_file_sha256(path)?;
        if file_size == 0 || (!server_sha256.is_empty() && sha256 == server_sha256) {
            return Err("跳过无效参考文件或服务端自身文件".to_string());
        }
        self.references.insert(
            sha256.clone(),
            ClientReference::BinaryFile { path: path.to_path_buf(), file_size },
        );
        Ok(sha256)
    }

    fn load_manifest_file(&mut self, path: &Path) {
        let Ok(content) = fs::read_to_string(path) else { return };
        if let Ok(single) = serde_json::from_str::<ChunkManifest>(&content) {
            self.register_manifest(single);
        } else if let Ok(list) = serde_json::from_str::<Vec<ChunkManifest>>(&content) {
            for item in list {
                self.register_manifest(item);
            }
        }
    }

    pub fn has_reference(&self, client_sha256: &str) -> bool {
        normalize_sha256(client_sha256).is_some_and(|sha| self.references.contains_key(&sha))
    }

    pub fn len(&self) -> usize {
        self.references.len()
    }

    pub fn is_empty(&self) -> bool {
        self.references.is_empty()
    }

    pub fn issue_challenge(&self, client_sha256: &str, session_id: &str) -> Option<ChunkChallenge> {
        let norm_sha = normalize_sha256(client_sha256)?;
        let reference = self.references.get(&norm_sha)?;
        let mut rng = rand::rng();
        let (offset, len, chunk_sha) = match reference {
            ClientReference::BinaryFile { path, file_size } => {
                if *file_size == 0 {
                    return None;
                }
                let max_len = (*file_size).min(4096) as u32;
                let min_len = (*file_size).min(1024) as u32;
                let len = rng.random_range(min_len..=max_len);
                let max_offset = file_size.saturating_sub(len as u64);
                let offset = if max_offset > 0 { rng.random_range(0..=max_offset) } else { 0 };
                let bytes = read_file_chunk(path, offset, len).ok()?;
                (offset, len, sha256_bytes(&bytes))
            }
            ClientReference::Manifest(manifest) => {
                let idx = rng.random_range(0..manifest.chunks.len());
                let entry = &manifest.chunks[idx];
                (entry.offset, entry.len, entry.sha256.clone())
            }
        };
        let nonce = random_challenge_token(16);
        let challenge_id = random_challenge_token(12);
        let expected_proof = compute_chunk_proof(&chunk_sha, offset, len, &nonce, session_id);
        Some(ChunkChallenge { challenge_id, offset, len, nonce, expected_proof })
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

const PLATFORM_SUBDIRS: &[&str] = &["windows", "linux", "macos", "debian"];

fn collect_checksum_candidate_files(data_dir: &Path) -> Vec<PathBuf> {
    let mut candidate_files = Vec::new();
    if let Ok(env_path) = env::var("CHECKSUMS_FILE") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            candidate_files.push(PathBuf::from(trimmed));
        }
    }
    if let Some(exe_dir) = env::current_exe().ok().and_then(|path| path.parent().map(Path::to_path_buf)) {
        candidate_files.push(exe_dir.join("SHA256SUMS.txt"));
        candidate_files.push(exe_dir.join("client-checksums.txt"));
        if let Some(parent_dir) = exe_dir.parent() {
            for subdir in PLATFORM_SUBDIRS {
                candidate_files.push(parent_dir.join(subdir).join("SHA256SUMS.txt"));
            }
        }
    }
    candidate_files.push(data_dir.join("SHA256SUMS.txt"));
    candidate_files.push(data_dir.join("client-checksums.txt"));
    if let Ok(cwd) = env::current_dir() {
        candidate_files.push(cwd.join("SHA256SUMS.txt"));
        for subdir in PLATFORM_SUBDIRS {
            candidate_files.push(cwd.join("dist").join(subdir).join("SHA256SUMS.txt"));
        }
        candidate_files.push(cwd.join("dist-macos").join("SHA256SUMS.txt"));
    }
    candidate_files
}

fn parse_checksum_file(
    file_path: &Path,
    server_sha256: &str,
    seen_pairs: &mut HashSet<(String, String)>,
    discovered: &mut Vec<DiscoveredClientChecksum>,
) {
    let Ok(content) = fs::read_to_string(file_path) else {
        return;
    };
    let label = file_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("SHA256SUMS.txt");

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.to_ascii_lowercase().contains("exam-server") {
            continue;
        }
        let Some(hash) = extract_sha256_token(line) else {
            continue;
        };
        if !server_sha256.is_empty() && hash == server_sha256 {
            continue;
        }
        let platform = infer_platform_from_hint(line, file_path);
        if seen_pairs.insert((platform.clone(), hash.clone())) {
            discovered.push(DiscoveredClientChecksum {
                platform,
                sha256: hash,
                label: label.to_string(),
            });
        }
    }
}

/// Automatically discover client SHA-256 checksums from `SHA256SUMS.txt` / `client-checksums.txt`
/// located beside the server binary, inside `data_dir`, or in standard `dist/*` directories.
pub fn discover_client_checksums(
    data_dir: &Path,
    server_sha256: &str,
) -> Vec<DiscoveredClientChecksum> {
    let mut seen_paths = HashSet::new();
    let mut seen_pairs = HashSet::new();
    let mut discovered = Vec::new();

    for path in collect_checksum_candidate_files(data_dir) {
        if !path.is_file() {
            continue;
        }
        let canonical_path = path.canonicalize().unwrap_or_else(|_| path.clone());
        if seen_paths.insert(canonical_path) {
            parse_checksum_file(&path, server_sha256, &mut seen_pairs, &mut discovered);
        }
    }
    discovered
}

fn match_against_allowed_hashes(normalized_hash: Option<&str>, allowed: &[&str]) -> (&'static str, bool) {
    match normalized_hash {
        Some(hash) if allowed.contains(&hash) => ("verified", true),
        Some(_) => ("mismatch", true),
        None => ("missing", true),
    }
}

fn collect_trusted_global_hashes<'a>(
    manual_allowed: &'a [String],
    baselines: &'a [ChecksumBaseline],
    auto_checksum: bool,
) -> Vec<&'a str> {
    let mut trusted: Vec<&'a str> = manual_allowed.iter().map(String::as_str).collect();
    if auto_checksum {
        trusted.extend(
            baselines
                .iter()
                .filter(|baseline| baseline.source == "sha256sums_file")
                .map(|baseline| baseline.sha256.as_str()),
        );
    }
    trusted
}

fn collect_auto_platform_baselines<'a>(
    baselines: &'a [ChecksumBaseline],
    client_platform: Option<&str>,
) -> Vec<&'a str> {
    let platform = client_platform.map(str::trim).unwrap_or("");
    baselines
        .iter()
        .filter(|baseline| baseline.source == "auto_baseline")
        .filter(|baseline| platform.is_empty() || baseline.platform == platform || baseline.platform == "any")
        .map(|baseline| baseline.sha256.as_str())
        .collect()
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

    let normalized_hash = client_sha256.and_then(normalize_sha256);
    let trusted_global = collect_trusted_global_hashes(manual_allowed, baselines, auto_checksum);
    if !trusted_global.is_empty() {
        return match_against_allowed_hashes(normalized_hash.as_deref(), &trusted_global);
    }
    if auto_checksum {
        let platform_baselines = collect_auto_platform_baselines(baselines, client_platform);
        if !platform_baselines.is_empty() {
            return match_against_allowed_hashes(normalized_hash.as_deref(), &platform_baselines);
        }
    }
    match normalized_hash {
        Some(_) => ("unconfigured", false),
        None => ("missing", false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_sha256_formats() {
        let sample_hash = "0123456789abcdef".repeat(4);
        assert_eq!(extract_sha256_token(&sample_hash), Some(sample_hash.clone()));
        assert_eq!(
            extract_sha256_token(&format!("{sample_hash}  exam-client-rs.exe")),
            Some(sample_hash.clone())
        );
        assert_eq!(
            extract_sha256_token(&format!("windows: {}", sample_hash.to_ascii_uppercase())),
            Some(sample_hash)
        );
        assert_eq!(extract_sha256_token("# comment"), None);
        assert_eq!(extract_sha256_token("not-a-hash"), None);
    }

    #[test]
    fn test_evaluate_checksum_with_manual_and_auto_baselines() {
        let trusted = "a".repeat(64);
        let other = "b".repeat(64);
        let win = Some("windows-x86_64");
        let manual = vec![trusted.clone()];
        let auto = vec![ChecksumBaseline {
            platform: "windows-x86_64".to_string(),
            sha256: trusted.clone(),
            source: "auto_baseline".to_string(),
            label: "auto".to_string(),
            updated_at: 0,
        }];
        assert_eq!(evaluate_checksum_with_baselines(Some(&trusted), win, None, "off", true, &manual, &[]), ("disabled", false));
        assert_eq!(evaluate_checksum_with_baselines(Some(&trusted), win, None, "audit", true, &manual, &[]), ("verified", true));
        assert_eq!(evaluate_checksum_with_baselines(Some(&other), win, None, "audit", true, &manual, &[]), ("mismatch", true));
        assert_eq!(evaluate_checksum_with_baselines(Some(&trusted), win, None, "audit", true, &[], &auto), ("verified", true));
        assert_eq!(evaluate_checksum_with_baselines(Some(&other), win, None, "audit", true, &[], &auto), ("mismatch", true));
        assert_eq!(evaluate_checksum_with_baselines(Some(&other), Some("macos-aarch64"), None, "audit", true, &[], &auto), ("unconfigured", false));
        assert_eq!(evaluate_checksum_with_baselines(Some(&trusted), win, Some("tampered"), "audit", true, &manual, &[]), ("mismatch", true));
    }

    #[test]
    fn test_integrity_proof() {
        let h = "c".repeat(64);
        let p = compute_integrity_proof(&h, "n1", "s1");
        assert_eq!(p.len(), 64);
        assert_eq!(p, compute_integrity_proof(&h, "n1", "s1"));
        assert_ne!(p, compute_integrity_proof(&h, "n2", "s1"));
    }

    #[test]
    fn test_chunk_reference_binary_and_manifest_challenges() {
        let dir = tempfile::tempdir().unwrap();
        let bin_path = dir.path().join("exam-client-rs.exe");
        let payload: Vec<u8> = (0..12_000).map(|i| (i % 251) as u8).collect();
        fs::write(&bin_path, &payload).unwrap();

        let mut bin_store = ClientReferenceStore::default();
        let sha = bin_store.register_binary_file(&bin_path, "").unwrap();
        let challenge = bin_store.issue_challenge(&sha, "sess-1").unwrap();
        let slice = &payload[challenge.offset as usize..(challenge.offset as usize + challenge.len as usize)];
        let expected = compute_chunk_proof(&sha256_bytes(slice), challenge.offset, challenge.len, &challenge.nonce, "sess-1");
        assert_eq!(challenge.expected_proof, expected);

        let manifest = build_chunk_manifest(&bin_path, 4096).unwrap();
        assert_eq!(manifest.sha256, sha);
        assert_eq!(manifest.chunks.len(), 3);
        let mut manifest_store = ClientReferenceStore::default();
        manifest_store.register_manifest(manifest);
        let m_challenge = manifest_store.issue_challenge(&sha, "sess-2").unwrap();
        let m_slice = &payload[m_challenge.offset as usize..(m_challenge.offset as usize + m_challenge.len as usize)];
        assert_eq!(
            m_challenge.expected_proof,
            compute_chunk_proof(&sha256_bytes(m_slice), m_challenge.offset, m_challenge.len, &m_challenge.nonce, "sess-2")
        );
        assert!(manifest_store.issue_challenge(&"f".repeat(64), "sess-2").is_none());
    }
}

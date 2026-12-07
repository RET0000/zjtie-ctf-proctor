use crate::integrity::extract_sha256_token;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use url::Url;

const VALID_INTERVALS: &[u64] = &[5, 10, 15, 30, 60];
const DEFAULT_NOTICE: &str = "请阅读比赛监考须知。本场为 CTF 竞赛，允许自由切换解题工具与终端，但严禁使用任何 AI / Agent 工具、本地大模型或防截屏隐身窗口。";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyFeatures {
    #[serde(rename = "collectDevice")]
    pub collect_device: bool,
    #[serde(rename = "vmCheck")]
    pub vm_check: bool,
    #[serde(rename = "blockSuspectedVM", default = "default_true")]
    pub block_suspected_vm: bool,
    #[serde(rename = "aiDetect", default = "default_true")]
    pub ai_detect: bool,
    #[serde(rename = "screenSwitchDetect", default)]
    pub screen_switch_detect: bool,
}

fn default_true() -> bool {
    true
}

fn default_checksum_mode() -> String {
    "audit".to_string()
}

impl Default for PolicyFeatures {
    fn default() -> Self {
        Self {
            collect_device: true,
            vm_check: true,
            block_suspected_vm: true,
            ai_detect: true,
            screen_switch_detect: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FullPolicy {
    pub enabled: bool,
    #[serde(rename = "examUrl")]
    pub exam_url: String,
    #[serde(rename = "allowedOrigins")]
    pub allowed_origins: Vec<String>,
    #[serde(rename = "screenshotIntervalSeconds")]
    pub screenshot_interval_seconds: u64,
    #[serde(rename = "examNotice")]
    pub exam_notice: String,
    pub features: PolicyFeatures,
    #[serde(rename = "switchInterval")]
    pub switch_interval: u64,
    #[serde(rename = "switchCount")]
    pub switch_count: u64,
    #[serde(rename = "enrollmentToken")]
    pub enrollment_token: String,
    #[serde(rename = "allowedUsernames")]
    pub allowed_usernames: Vec<String>,
    #[serde(rename = "checksumMode", default = "default_checksum_mode")]
    pub checksum_mode: String,
    #[serde(rename = "autoChecksum", default = "default_true")]
    pub auto_checksum: bool,
    #[serde(rename = "allowedClientChecksums", default)]
    pub allowed_client_checksums: Vec<String>,
}

impl Default for FullPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            exam_url: "http://10.20.73.202/".to_string(),
            allowed_origins: Vec::new(),
            screenshot_interval_seconds: 15,
            exam_notice: DEFAULT_NOTICE.to_string(),
            features: PolicyFeatures::default(),
            switch_interval: 2,
            switch_count: 3,
            enrollment_token: String::new(),
            allowed_usernames: Vec::new(),
            checksum_mode: default_checksum_mode(),
            auto_checksum: true,
            allowed_client_checksums: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PluginPolicy {
    pub enabled: bool,
    #[serde(rename = "examUrl")]
    pub exam_url: String,
    #[serde(rename = "allowedOrigins")]
    pub allowed_origins: Vec<String>,
    #[serde(rename = "screenshotIntervalSeconds")]
    pub screenshot_interval_seconds: u64,
    #[serde(rename = "examNotice")]
    pub exam_notice: String,
    pub features: PolicyFeatures,
}

fn validate_hostname(hostname: &str, raw: &str) -> Result<(), String> {
    if hostname.is_empty()
        || hostname
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')))
        || hostname.contains("..")
    {
        return Err(format!("不支持的域名或地址：{raw}"));
    }
    let clean = hostname.trim_start_matches('[').trim_end_matches(']');
    if clean != "::1" {
        if clean
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-')))
            || clean
                .split('.')
                .any(|part| part.is_empty() || part.starts_with('-') || part.ends_with('-'))
        {
            return Err(format!("不支持的域名：{raw}"));
        }
    }
    Ok(())
}

fn format_origin(parsed: &Url) -> String {
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("");
    match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn parse_string_list(val: Option<&Value>, split_whitespace: bool) -> Vec<String> {
    match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .split(|c: char| {
                matches!(c, ',' | '，' | ';' | '；' | '\r' | '\n')
                    || (split_whitespace && c.is_whitespace())
            })
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn value_as_bool(v: Option<&Value>, default: bool) -> bool {
    match v {
        None | Some(Value::Null) => default,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(default),
        Some(Value::String(s)) => !s.is_empty(),
        _ => true,
    }
}

fn value_as_u64(v: Option<&Value>, default: u64) -> Option<u64> {
    match v {
        None | Some(Value::Null) => Some(default),
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                Some(u)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 {
                    Some(f as u64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Some(default)
            } else {
                trimmed.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

pub fn validate_and_normalize_policy(input: &Value) -> Result<FullPolicy, String> {
    let Some(obj) = input.as_object() else {
        return Err("配置格式必须是对象".to_string());
    };

    let enabled = value_as_bool(obj.get("enabled"), false);

    let raw_exam_url = obj
        .get("examUrl")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let exam_parsed =
        Url::parse(raw_exam_url).map_err(|_| "考试地址无效，必须是合法的 HTTPS 地址".to_string())?;

    if !matches!(exam_parsed.scheme(), "http" | "https")
        || !exam_parsed.username().is_empty()
        || exam_parsed.password().is_some()
    {
        return Err("考试地址无效，不能包含账号密码".to_string());
    }

    let exam_host = exam_parsed
        .host_str()
        .ok_or_else(|| "考试地址无效，必须是合法的 HTTPS 地址".to_string())?;
    validate_hostname(exam_host, raw_exam_url)?;

    let raw_origins = parse_string_list(obj.get("allowedOrigins"), true);
    let mut allowed_origins = Vec::new();
    let mut seen_origins = HashSet::new();
    let mut hostnames = HashSet::new();
    hostnames.insert(exam_host.to_ascii_lowercase());

    for item in raw_origins {
        let parsed =
            Url::parse(&item).map_err(|_| format!("允许的源地址格式不正确：{item}"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(format!("允许的源地址必须是 HTTP/HTTPS 且不能含凭证：{item}"));
        }
        let h = parsed
            .host_str()
            .ok_or_else(|| format!("允许的源地址格式不正确：{item}"))?;
        validate_hostname(h, &item)?;
        hostnames.insert(h.to_ascii_lowercase());
        let origin = format_origin(&parsed);
        if seen_origins.insert(origin.clone()) {
            allowed_origins.push(origin);
        }
    }

    if hostnames.len() > 30 {
        return Err("考试平台与允许源地址对应的域名总数最多 30 个".to_string());
    }

    let interval = value_as_u64(obj.get("screenshotIntervalSeconds"), 15)
        .filter(|v| VALID_INTERVALS.contains(v))
        .ok_or_else(|| "截图间隔只能是 5、10、15、30 或 60 秒".to_string())?;

    let exam_notice = match obj.get("examNotice") {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) => DEFAULT_NOTICE.to_string(),
        Some(other) => other.to_string(),
    };
    if exam_notice.chars().count() > 5000 {
        return Err("考试须知长度不能超过 5000 个字符".to_string());
    }

    let raw_features = obj.get("features").and_then(|v| v.as_object());
    let features = PolicyFeatures {
        collect_device: value_as_bool(raw_features.and_then(|f| f.get("collectDevice")), true),
        vm_check: value_as_bool(raw_features.and_then(|f| f.get("vmCheck")), true),
        block_suspected_vm: value_as_bool(
            raw_features.and_then(|f| f.get("blockSuspectedVM")),
            true,
        ),
        ai_detect: value_as_bool(raw_features.and_then(|f| f.get("aiDetect")), true),
        screen_switch_detect: value_as_bool(
            raw_features.and_then(|f| f.get("screenSwitchDetect")),
            false,
        ),
    };

    let switch_interval = value_as_u64(obj.get("switchInterval"), 2)
        .filter(|&v| (1..=60).contains(&v))
        .ok_or_else(|| "切屏连拍间隔必须是 1 到 60 之间的整数（秒）".to_string())?;

    let switch_count = value_as_u64(obj.get("switchCount"), 3)
        .filter(|&v| (1..=30).contains(&v))
        .ok_or_else(|| "切屏连拍张数必须是 1 到 30 之间的整数".to_string())?;

    let enrollment_token: String = match obj.get("enrollmentToken") {
        Some(Value::String(s)) => s.chars().take(500).collect(),
        None | Some(Value::Null) => String::new(),
        Some(other) => other.to_string().chars().take(500).collect(),
    };

    let raw_usernames = parse_string_list(obj.get("allowedUsernames"), false);
    let mut allowed_usernames = Vec::new();
    let mut seen_users = HashSet::new();
    for u in raw_usernames {
        if seen_users.insert(u.clone()) {
            allowed_usernames.push(u);
        }
    }

    let checksum_mode = match obj.get("checksumMode").and_then(|v| v.as_str()).map(str::trim) {
        None | Some("") => default_checksum_mode(),
        Some("off") => "off".to_string(),
        Some("audit") => "audit".to_string(),
        Some("enforce") => "enforce".to_string(),
        Some(other) => {
            return Err(format!(
                "不支持的校验模式：{other}（仅支持 off / audit / enforce）"
            ))
        }
    };

    let raw_checksum_lines: Vec<String> = match obj.get("allowedClientChecksums") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect(),
        Some(Value::String(s)) => s
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect(),
        _ => Vec::new(),
    };
    let mut allowed_client_checksums = Vec::new();
    let mut seen_hashes = HashSet::new();
    for line in raw_checksum_lines {
        let Some(hash) = extract_sha256_token(&line) else {
            return Err(format!(
                "客户端校验和格式无效（需 64 位十六进制 SHA-256 或 SHA256SUMS 行）：{line}"
            ));
        };
        if seen_hashes.insert(hash.clone()) {
            allowed_client_checksums.push(hash);
        }
    }

    let auto_checksum = value_as_bool(obj.get("autoChecksum"), true);

    Ok(FullPolicy {
        enabled,
        exam_url: exam_parsed.as_str().to_string(),
        allowed_origins,
        screenshot_interval_seconds: interval,
        exam_notice,
        features,
        switch_interval,
        switch_count,
        enrollment_token,
        allowed_usernames,
        checksum_mode,
        auto_checksum,
        allowed_client_checksums,
    })
}

#[derive(Clone)]
pub struct PolicyStore {
    policy_file: PathBuf,
    inner: Arc<RwLock<FullPolicy>>,
}

impl PolicyStore {
    pub fn load_or_create(policy_file: &Path) -> Result<Self, String> {
        let current = if policy_file.exists() {
            let content = fs::read_to_string(policy_file)
                .map_err(|e| format!("Failed to read policy.json: {e}"))?;
            let raw: Value = serde_json::from_str(&content)
                .map_err(|e| format!("Failed to parse policy.json: {e}"))?;
            let mut merged = serde_json::to_value(FullPolicy::default()).unwrap();
            if let (Some(base_map), Some(raw_map)) = (merged.as_object_mut(), raw.as_object()) {
                for (k, v) in raw_map {
                    base_map.insert(k.clone(), v.clone());
                }
            }
            validate_and_normalize_policy(&merged)?
        } else {
            let def = FullPolicy::default();
            let serialized = serde_json::to_string_pretty(&def).map_err(|e| e.to_string())? + "\n";
            fs::write(policy_file, serialized)
                .map_err(|e| format!("Failed to write policy.json: {e}"))?;
            def
        };

        Ok(Self {
            policy_file: policy_file.to_path_buf(),
            inner: Arc::new(RwLock::new(current)),
        })
    }

    pub fn get_all(&self) -> FullPolicy {
        self.inner.read().expect("policy lock poisoned").clone()
    }

    pub fn get_plugin_policy(&self) -> PluginPolicy {
        let p = self.get_all();
        PluginPolicy {
            enabled: p.enabled,
            exam_url: p.exam_url,
            allowed_origins: p.allowed_origins,
            screenshot_interval_seconds: p.screenshot_interval_seconds,
            exam_notice: p.exam_notice,
            features: p.features,
        }
    }

    pub fn update(&self, next_input: &Value) -> Result<FullPolicy, String> {
        let current = self.get_all();
        let mut merged = next_input.clone();
        if let Some(obj) = merged.as_object_mut() {
            if !obj.contains_key("checksumMode") {
                obj.insert(
                    "checksumMode".to_string(),
                    Value::String(current.checksum_mode),
                );
            }
            if !obj.contains_key("autoChecksum") {
                obj.insert("autoChecksum".to_string(), Value::Bool(current.auto_checksum));
            }
            if !obj.contains_key("allowedClientChecksums") {
                obj.insert(
                    "allowedClientChecksums".to_string(),
                    serde_json::to_value(&current.allowed_client_checksums)
                        .unwrap_or(Value::Array(Vec::new())),
                );
            }
        }
        let normalized = validate_and_normalize_policy(&merged)?;
        self.persist_policy(normalized)
    }

    pub fn update_checksums(
        &self,
        checksum_mode: &str,
        auto_checksum: Option<bool>,
        raw_checksums: &Value,
    ) -> Result<FullPolicy, String> {
        let current = self.get_all();
        let mut merged = serde_json::to_value(&current).map_err(|e| e.to_string())?;
        if let Some(obj) = merged.as_object_mut() {
            obj.insert(
                "checksumMode".to_string(),
                Value::String(checksum_mode.to_string()),
            );
            if let Some(ac) = auto_checksum {
                obj.insert("autoChecksum".to_string(), Value::Bool(ac));
            }
            obj.insert("allowedClientChecksums".to_string(), raw_checksums.clone());
        }
        let normalized = validate_and_normalize_policy(&merged)?;
        self.persist_policy(normalized)
    }

    pub fn trust_client_checksum(&self, hash: &str) -> Result<FullPolicy, String> {
        let Some(norm) = extract_sha256_token(hash) else {
            return Err("校验和格式无效（需 64 位 SHA-256 十六进制字符串）".to_string());
        };
        let mut current = self.get_all();
        if !current.allowed_client_checksums.iter().any(|h| h == &norm) {
            current.allowed_client_checksums.push(norm);
        }
        if current.checksum_mode == "off" {
            current.checksum_mode = "audit".to_string();
        }
        self.persist_policy(current)
    }

    fn persist_policy(&self, normalized: FullPolicy) -> Result<FullPolicy, String> {
        let serialized =
            serde_json::to_string_pretty(&normalized).map_err(|e| e.to_string())? + "\n";
        fs::write(&self.policy_file, serialized)
            .map_err(|e| format!("写入策略文件失败：{e}"))?;
        let mut guard = self.inner.write().expect("policy lock poisoned");
        *guard = normalized.clone();
        Ok(normalized)
    }
}

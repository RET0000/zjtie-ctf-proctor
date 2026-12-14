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

fn default_rules_version() -> u64 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomDetectionRules {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub cmdlines: Vec<String>,
    #[serde(rename = "apiPaths", default)]
    pub api_paths: Vec<String>,
    #[serde(rename = "windowKeywords", default)]
    pub window_keywords: Vec<String>,
    #[serde(rename = "remotePorts", default)]
    pub remote_ports: Vec<u16>,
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
    #[serde(rename = "rulesVersion", default = "default_rules_version")]
    pub rules_version: u64,
    #[serde(rename = "detectionRules", default)]
    pub detection_rules: CustomDetectionRules,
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
            rules_version: default_rules_version(),
            detection_rules: CustomDetectionRules::default(),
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
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                Value::String(text) => Some(text.trim().to_string()),
                Value::Number(number) => Some(number.to_string()),
                _ => None,
            })
            .filter(|text| !text.is_empty())
            .collect(),
        Some(Value::String(raw_text)) => raw_text
            .split(|ch: char| {
                matches!(ch, ',' | '，' | ';' | '；' | '\r' | '\n')
                    || (split_whitespace && ch.is_whitespace())
            })
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn value_as_bool(value: Option<&Value>, default: bool) -> bool {
    match value {
        None | Some(Value::Null) => default,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().map(|num| num != 0.0).unwrap_or(default),
        Some(Value::String(text)) => !text.is_empty(),
        _ => true,
    }
}

fn value_as_u64(value: Option<&Value>, default: u64) -> Option<u64> {
    match value {
        None | Some(Value::Null) => Some(default),
        Some(Value::Number(number)) => number.as_u64().or_else(|| {
            number
                .as_f64()
                .filter(|float_val| float_val.is_finite() && *float_val >= 0.0 && float_val.fract() == 0.0)
                .map(|float_val| float_val as u64)
        }),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Some(default)
            } else {
                trimmed.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

fn parse_exam_url(policy_obj: &serde_json::Map<String, Value>) -> Result<(String, String), String> {
    let raw_exam_url = policy_obj
        .get("examUrl")
        .and_then(|val| val.as_str())
        .unwrap_or("")
        .trim();
    let parsed_url =
        Url::parse(raw_exam_url).map_err(|_| "考试地址无效，必须是合法的 HTTPS 地址".to_string())?;
    if !matches!(parsed_url.scheme(), "http" | "https")
        || !parsed_url.username().is_empty()
        || parsed_url.password().is_some()
    {
        return Err("考试地址无效，不能包含账号密码".to_string());
    }
    let exam_host = parsed_url
        .host_str()
        .ok_or_else(|| "考试地址无效，必须是合法的 HTTPS 地址".to_string())?;
    validate_hostname(exam_host, raw_exam_url)?;
    Ok((parsed_url.as_str().to_string(), exam_host.to_ascii_lowercase()))
}

fn parse_allowed_origins(
    policy_obj: &serde_json::Map<String, Value>,
    exam_host_lower: &str,
) -> Result<Vec<String>, String> {
    let raw_origins = parse_string_list(policy_obj.get("allowedOrigins"), true);
    let mut allowed_origins = Vec::new();
    let mut seen_origins = HashSet::new();
    let mut hostnames = HashSet::from([exam_host_lower.to_string()]);

    for raw_origin in raw_origins {
        let parsed = Url::parse(&raw_origin)
            .map_err(|_| format!("允许的源地址格式不正确：{raw_origin}"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(format!("允许的源地址必须是 HTTP/HTTPS 且不能含凭证：{raw_origin}"));
        }
        let hostname = parsed
            .host_str()
            .ok_or_else(|| format!("允许的源地址格式不正确：{raw_origin}"))?;
        validate_hostname(hostname, &raw_origin)?;
        hostnames.insert(hostname.to_ascii_lowercase());
        let origin = format_origin(&parsed);
        if seen_origins.insert(origin.clone()) {
            allowed_origins.push(origin);
        }
    }
    if hostnames.len() > 30 {
        return Err("考试平台与允许源地址对应的域名总数最多 30 个".to_string());
    }
    Ok(allowed_origins)
}

fn parse_policy_features(policy_obj: &serde_json::Map<String, Value>) -> PolicyFeatures {
    let raw_features = policy_obj.get("features").and_then(|val| val.as_object());
    let feature_flag = |key: &str, default: bool| {
        value_as_bool(raw_features.and_then(|map| map.get(key)), default)
    };
    PolicyFeatures {
        collect_device: feature_flag("collectDevice", true),
        vm_check: feature_flag("vmCheck", true),
        block_suspected_vm: feature_flag("blockSuspectedVM", true),
        ai_detect: feature_flag("aiDetect", true),
        screen_switch_detect: feature_flag("screenSwitchDetect", false),
    }
}

fn parse_deduped_usernames(policy_obj: &serde_json::Map<String, Value>) -> Vec<String> {
    let mut allowed_usernames = Vec::new();
    let mut seen_users = HashSet::new();
    for username in parse_string_list(policy_obj.get("allowedUsernames"), false) {
        if seen_users.insert(username.clone()) {
            allowed_usernames.push(username);
        }
    }
    allowed_usernames
}

fn parse_checksum_mode(policy_obj: &serde_json::Map<String, Value>) -> Result<String, String> {
    match policy_obj
        .get("checksumMode")
        .and_then(|val| val.as_str())
        .map(str::trim)
    {
        None | Some("") => Ok(default_checksum_mode()),
        Some(mode @ ("off" | "audit" | "enforce")) => Ok(mode.to_string()),
        Some(other) => Err(format!(
            "不支持的校验模式：{other}（仅支持 off / audit / enforce）"
        )),
    }
}

fn parse_allowed_checksums(policy_obj: &serde_json::Map<String, Value>) -> Result<Vec<String>, String> {
    let raw_lines: Vec<String> = match policy_obj.get("allowedClientChecksums") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|val| val.as_str().map(|text| text.trim().to_string()))
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect(),
        Some(Value::String(raw_text)) => raw_text
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect(),
        _ => Vec::new(),
    };
    let mut allowed_checksums = Vec::new();
    let mut seen_hashes = HashSet::new();
    for line in raw_lines {
        let Some(hash) = extract_sha256_token(&line) else {
            return Err(format!(
                "客户端校验和格式无效（需 64 位十六进制 SHA-256 或 SHA256SUMS 行）：{line}"
            ));
        };
        if seen_hashes.insert(hash.clone()) {
            allowed_checksums.push(hash);
        }
    }
    Ok(allowed_checksums)
}

fn parse_exam_notice(policy_obj: &serde_json::Map<String, Value>) -> Result<String, String> {
    let exam_notice = match policy_obj.get("examNotice") {
        Some(Value::String(text)) => text.clone(),
        None | Some(Value::Null) => DEFAULT_NOTICE.to_string(),
        Some(other) => other.to_string(),
    };
    if exam_notice.chars().count() > 5000 {
        return Err("考试须知长度不能超过 5000 个字符".to_string());
    }
    Ok(exam_notice)
}

fn normalize_rule_tokens(val: Option<&Value>, split_whitespace: bool, max_items: usize) -> Vec<String> {
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();
    for item in parse_string_list(val, split_whitespace) {
        let lower: String = item.trim().to_lowercase().chars().take(120).collect();
        if !lower.is_empty() && seen.insert(lower.clone()) {
            normalized.push(lower);
            if normalized.len() >= max_items {
                break;
            }
        }
    }
    normalized
}

fn parse_rule_ports(val: Option<&Value>) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for token in parse_string_list(val, true) {
        let port = token
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| format!("自定义远控端口号无效（需为 1-65535）：{token}"))?;
        if seen.insert(port) {
            ports.push(port);
            if ports.len() >= 100 {
                break;
            }
        }
    }
    Ok(ports)
}

pub fn parse_detection_rules(val: Option<&Value>) -> Result<CustomDetectionRules, String> {
    let Some(rules_obj) = val.and_then(|v| v.as_object()) else {
        return Ok(CustomDetectionRules::default());
    };
    Ok(CustomDetectionRules {
        domains: normalize_rule_tokens(rules_obj.get("domains"), true, 200),
        processes: normalize_rule_tokens(rules_obj.get("processes"), false, 200),
        cmdlines: normalize_rule_tokens(rules_obj.get("cmdlines"), false, 200),
        api_paths: normalize_rule_tokens(rules_obj.get("apiPaths"), true, 200),
        window_keywords: normalize_rule_tokens(rules_obj.get("windowKeywords"), false, 200),
        remote_ports: parse_rule_ports(rules_obj.get("remotePorts"))?,
    })
}

pub fn validate_and_normalize_policy(input: &Value) -> Result<FullPolicy, String> {
    let Some(policy_obj) = input.as_object() else {
        return Err("配置格式必须是对象".to_string());
    };
    let (exam_url, exam_host_lower) = parse_exam_url(policy_obj)?;
    let allowed_origins = parse_allowed_origins(policy_obj, &exam_host_lower)?;
    let screenshot_interval_seconds = value_as_u64(policy_obj.get("screenshotIntervalSeconds"), 15)
        .filter(|val| VALID_INTERVALS.contains(val))
        .ok_or_else(|| "截图间隔只能是 5、10、15、30 或 60 秒".to_string())?;
    let switch_interval = value_as_u64(policy_obj.get("switchInterval"), 2)
        .filter(|val| (1..=60).contains(val))
        .ok_or_else(|| "切屏连拍间隔必须是 1 到 60 之间的整数（秒）".to_string())?;
    let switch_count = value_as_u64(policy_obj.get("switchCount"), 3)
        .filter(|val| (1..=30).contains(val))
        .ok_or_else(|| "切屏连拍张数必须是 1 到 30 之间的整数".to_string())?;
    let enrollment_token: String = match policy_obj.get("enrollmentToken") {
        Some(Value::String(text)) => text.chars().take(500).collect(),
        None | Some(Value::Null) => String::new(),
        Some(other) => other.to_string().chars().take(500).collect(),
    };
    let rules_version = value_as_u64(policy_obj.get("rulesVersion"), default_rules_version())
        .unwrap_or_else(default_rules_version)
        .max(1);

    Ok(FullPolicy {
        enabled: value_as_bool(policy_obj.get("enabled"), false),
        exam_url,
        allowed_origins,
        screenshot_interval_seconds,
        exam_notice: parse_exam_notice(policy_obj)?,
        features: parse_policy_features(policy_obj),
        switch_interval,
        switch_count,
        enrollment_token,
        allowed_usernames: parse_deduped_usernames(policy_obj),
        checksum_mode: parse_checksum_mode(policy_obj)?,
        auto_checksum: value_as_bool(policy_obj.get("autoChecksum"), true),
        allowed_client_checksums: parse_allowed_checksums(policy_obj)?,
        rules_version,
        detection_rules: parse_detection_rules(policy_obj.get("detectionRules"))?,
    })
}

fn preserve_missing_policy_fields(
    obj: &mut serde_json::Map<String, Value>,
    current: &FullPolicy,
) {
    if !obj.contains_key("checksumMode") {
        obj.insert("checksumMode".to_string(), Value::String(current.checksum_mode.clone()));
    }
    if !obj.contains_key("autoChecksum") {
        obj.insert("autoChecksum".to_string(), Value::Bool(current.auto_checksum));
    }
    if !obj.contains_key("allowedClientChecksums") {
        obj.insert(
            "allowedClientChecksums".to_string(),
            serde_json::to_value(&current.allowed_client_checksums).unwrap_or(Value::Array(Vec::new())),
        );
    }
    if !obj.contains_key("detectionRules") {
        obj.insert(
            "detectionRules".to_string(),
            serde_json::to_value(&current.detection_rules).unwrap_or_else(|_| Value::Object(Default::default())),
        );
    }
    if !obj.contains_key("rulesVersion") {
        obj.insert("rulesVersion".to_string(), Value::from(current.rules_version));
    }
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

    pub fn get_rules(&self) -> (u64, CustomDetectionRules) {
        let p = self.get_all();
        (p.rules_version, p.detection_rules)
    }

    pub fn update(&self, next_input: &Value) -> Result<FullPolicy, String> {
        let current = self.get_all();
        let mut merged = next_input.clone();
        if let Some(obj) = merged.as_object_mut() {
            preserve_missing_policy_fields(obj, &current);
        }
        let mut normalized = validate_and_normalize_policy(&merged)?;
        normalized.rules_version = if normalized.detection_rules != current.detection_rules {
            current.rules_version.saturating_add(1)
        } else {
            current.rules_version
        };
        self.persist_policy(normalized)
    }

    pub fn update_rules(&self, raw_rules: &Value) -> Result<(u64, CustomDetectionRules), String> {
        let parsed_rules = parse_detection_rules(Some(raw_rules))?;
        let mut current = self.get_all();
        if parsed_rules != current.detection_rules {
            current.detection_rules = parsed_rules;
            current.rules_version = current.rules_version.saturating_add(1);
            let saved = self.persist_policy(current)?;
            return Ok((saved.rules_version, saved.detection_rules));
        }
        Ok((current.rules_version, current.detection_rules))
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

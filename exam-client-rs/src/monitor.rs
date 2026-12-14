use crate::ai_detect::{DetectionRuleSet, RemoteRulesOverlay};
use crate::config::DeploymentConfig;
use crate::core::{
    event_name, is_switch_signal_type, is_warning_type, now_ms, safe_url, switch_signal_label,
    RemotePolicy, MAX_EVENTS,
};
use crate::device::{app_data_dir, build_device_payload, compute_fingerprint, SystemSummary};
use crate::integrity::{normalize_sha256, BinaryIntegrity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

const MAX_SPOOL_EVENTS: usize = MAX_EVENTS;
const MAX_SPOOL_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProctorEvent {
    pub id: String,
    pub at: i64,
    #[serde(rename = "sessionId")]
    pub session_id: String,
    #[serde(rename = "tabId")]
    pub tab_id: i64,
    pub url: String,
    #[serde(rename = "type")]
    pub evt_type: String,
    pub name: String,
    pub level: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct RemoteSession {
    pub id: String,
    pub token: String,
    pub username: String,
    pub integrity_nonce: String,
    pub next_seq: i64,
}

#[derive(Debug, Clone)]
pub struct BurstTrigger {
    pub event_id: String,
    pub session_id: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct CaptureTelemetry {
    pub ws_connected: bool,
    pub shot_count: u64,
    pub last_shot_at: Option<i64>,
    pub live_viewers: usize,
    pub last_error: String,
    pub interval_secs: u64,
}

impl Default for CaptureTelemetry {
    fn default() -> Self {
        Self {
            ws_connected: false,
            shot_count: 0,
            last_shot_at: None,
            live_viewers: 0,
            last_error: String::new(),
            interval_secs: 15,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MonitorSnapshot {
    pub running: bool,
    pub ended: bool,
    pub username: String,
    pub remote_session_id: String,
    pub telemetry: CaptureTelemetry,
    pub foreground_label: String,
    pub server_sha256: String,
    pub checksum_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingEventRecord {
    #[serde(rename = "serverUrl")]
    server_url: String,
    #[serde(rename = "remoteSessionId")]
    remote_session_id: String,
    #[serde(rename = "remoteToken")]
    remote_token: String,
    event: ProctorEvent,
}

struct PendingBatch {
    server_url: String,
    remote_session_id: String,
    remote_token: String,
    events: Vec<ProctorEvent>,
}

struct MonitorInner {
    deployment: DeploymentConfig,
    installation_id: String,
    integrity: BinaryIntegrity,
    server_sha256: String,
    checksum_status: String,
    policy: Option<RemotePolicy>,
    local_session_id: String,
    running: bool,
    ended: bool,
    url: String,
    remote: Option<RemoteSession>,
    last_switch_at: i64,
    last_ai_burst_at: i64,
    foreground_label: String,
    pending_events: VecDeque<PendingEventRecord>,
    spool_path: PathBuf,
    telemetry: CaptureTelemetry,
    burst_tx: Option<mpsc::UnboundedSender<BurstTrigger>>,
    upload_backoff_until: i64,
    uploading: bool,
}

#[derive(Clone)]
pub struct ProctorMonitor {
    inner: Arc<Mutex<MonitorInner>>,
    rules: Arc<RwLock<DetectionRuleSet>>,
    http: reqwest::Client,
}

fn validate_username(raw_username: &str) -> Result<&str, String> {
    let trimmed = raw_username.trim();
    let has_control_char = trimmed
        .chars()
        .any(|ch| (ch as u32) < 0x20 || ch as u32 == 0x7f);
    if trimmed.is_empty() || trimmed.chars().count() > 120 || has_control_char {
        return Err("请输入合法的考生账号".to_string());
    }
    Ok(trimmed)
}

fn verify_expected_server_sha256(expected_raw: &str, actual_sha256: &str) -> Result<(), String> {
    if expected_raw.is_empty() {
        return Ok(());
    }
    let Some(expected_norm) = normalize_sha256(expected_raw) else {
        return Err("本地配置的 expectedServerSha256 格式无效（需 64 位十六进制 SHA-256）".to_string());
    };
    if actual_sha256.is_empty() || actual_sha256 != expected_norm {
        let reported = if actual_sha256.is_empty() { "未上报" } else { &actual_sha256[..16] };
        return Err(format!(
            "服务端校验和不匹配！请确认连接的是官方监考服务端（实际：{reported}）"
        ));
    }
    Ok(())
}

fn parse_remote_session_response(body: &Value, username: &str) -> Result<(RemoteSession, String), String> {
    let session_id = body
        .get("sessionId")
        .and_then(|val| val.as_str())
        .filter(|val| val.len() >= 8)
        .ok_or_else(|| "服务器返回的 sessionId 无效".to_string())?
        .to_string();
    let token = body
        .get("token")
        .and_then(|val| val.as_str())
        .filter(|val| !val.trim().is_empty())
        .ok_or_else(|| "服务器返回的 token 无效".to_string())?
        .to_string();
    let checksum_status = body
        .get("checksumStatus")
        .and_then(|val| val.as_str())
        .unwrap_or("")
        .to_string();
    let integrity_nonce = body
        .get("integrityNonce")
        .and_then(|val| val.as_str())
        .unwrap_or("")
        .to_string();
    let remote = RemoteSession {
        id: session_id,
        token,
        username: username.to_string(),
        integrity_nonce,
        next_seq: 0,
    };
    Ok((remote, checksum_status))
}

fn build_proctor_event(
    local_session_id: &str,
    url: &str,
    event_type: &str,
    level: &str,
    detail: &str,
    timestamp_ms: i64,
) -> ProctorEvent {
    ProctorEvent {
        id: Uuid::new_v4().to_string(),
        at: timestamp_ms,
        session_id: local_session_id.to_string(),
        tab_id: 1,
        url: url.to_string(),
        evt_type: event_type.to_string(),
        name: event_name(event_type).to_string(),
        level: level.to_string(),
        detail: detail.chars().take(800).collect(),
    }
}

fn parse_acknowledged_ids(json_val: &Value) -> HashSet<String> {
    json_val
        .get("acknowledged")
        .and_then(|val| val.as_array())
        .into_iter()
        .flatten()
        .filter_map(|val| val.as_str().map(str::to_string))
        .collect()
}

fn default_spool_path() -> PathBuf {
    app_data_dir().join("pending-events.jsonl")
}

fn trim_spool_records(
    spool: &mut VecDeque<PendingEventRecord>,
    max_events: usize,
    max_bytes: usize,
) -> bool {
    let mut trimmed = false;
    while spool.len() > max_events {
        spool.pop_front();
        trimmed = true;
    }
    let mut total_bytes: usize = spool
        .iter()
        .map(|rec| serde_json::to_string(rec).map(|s| s.len() + 1).unwrap_or(0))
        .sum();
    while total_bytes > max_bytes && spool.len() > 1 {
        if let Some(evicted) = spool.pop_front() {
            let evicted_len = serde_json::to_string(&evicted).map(|s| s.len() + 1).unwrap_or(0);
            total_bytes = total_bytes.saturating_sub(evicted_len);
            trimmed = true;
        }
    }
    trimmed
}

fn load_spool_from_disk(path: &Path) -> VecDeque<PendingEventRecord> {
    let Ok(content) = fs::read_to_string(path) else {
        return VecDeque::new();
    };
    let mut spool = VecDeque::new();
    for line in content.lines() {
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() {
            continue;
        }
        if let Ok(record) = serde_json::from_str::<PendingEventRecord>(trimmed_line)
            && !record.remote_session_id.is_empty()
            && !record.remote_token.is_empty()
        {
            spool.push_back(record);
        }
    }
    if trim_spool_records(&mut spool, MAX_SPOOL_EVENTS, MAX_SPOOL_BYTES) {
        rewrite_spool_file(path, &spool);
    }
    spool
}

fn rewrite_spool_file(path: &Path, spool: &VecDeque<PendingEventRecord>) {
    if spool.is_empty() {
        let _ = fs::remove_file(path);
        return;
    }
    if let Some(parent_dir) = path.parent() {
        let _ = fs::create_dir_all(parent_dir);
    }
    let mut serialized = String::new();
    for record in spool {
        if let Ok(line) = serde_json::to_string(record) {
            serialized.push_str(&line);
            serialized.push('\n');
        }
    }
    let tmp_path = path.with_extension("jsonl.tmp");
    if fs::write(&tmp_path, serialized.as_bytes()).is_ok() {
        if fs::rename(&tmp_path, path).is_err() {
            let _ = fs::write(path, serialized.as_bytes());
            let _ = fs::remove_file(&tmp_path);
        }
    } else {
        let _ = fs::write(path, serialized.as_bytes());
    }
}

fn persist_appended_records(
    path: &Path,
    new_records: &[PendingEventRecord],
    needs_rewrite: bool,
    spool: &VecDeque<PendingEventRecord>,
) {
    let existing_size = fs::metadata(path).map(|meta| meta.len() as usize).unwrap_or(0);
    if needs_rewrite || existing_size >= MAX_SPOOL_BYTES {
        rewrite_spool_file(path, spool);
        return;
    }
    if let Some(parent_dir) = path.parent() {
        let _ = fs::create_dir_all(parent_dir);
    }
    let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) else {
        return;
    };
    for record in new_records {
        if let Ok(line) = serde_json::to_string(record) {
            let _ = writeln!(file, "{line}");
        }
    }
}

fn enqueue_pending_event(state: &mut MonitorInner, event: ProctorEvent) {
    let Some(remote) = state.remote.as_ref() else {
        return;
    };
    let record = PendingEventRecord {
        server_url: state.deployment.server_url.clone(),
        remote_session_id: remote.id.clone(),
        remote_token: remote.token.clone(),
        event,
    };
    state.pending_events.push_back(record.clone());
    let trimmed = trim_spool_records(&mut state.pending_events, MAX_SPOOL_EVENTS, MAX_SPOOL_BYTES);
    persist_appended_records(&state.spool_path, &[record], trimmed, &state.pending_events);
}

impl ProctorMonitor {
    pub fn new(
        deployment: DeploymentConfig,
        installation_id: String,
        integrity: BinaryIntegrity,
    ) -> Self {
        Self::new_with_spool_path(deployment, installation_id, integrity, default_spool_path())
    }

    pub fn new_with_spool_path(
        deployment: DeploymentConfig,
        installation_id: String,
        integrity: BinaryIntegrity,
        spool_path: PathBuf,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let restored_events = load_spool_from_disk(&spool_path);
        Self {
            inner: Arc::new(Mutex::new(MonitorInner {
                deployment,
                installation_id,
                integrity,
                server_sha256: String::new(),
                checksum_status: String::new(),
                policy: None,
                local_session_id: String::new(),
                running: false,
                ended: false,
                url: String::new(),
                remote: None,
                last_switch_at: 0,
                last_ai_burst_at: 0,
                foreground_label: String::new(),
                pending_events: restored_events,
                spool_path,
                telemetry: CaptureTelemetry::default(),
                burst_tx: None,
                upload_backoff_until: 0,
                uploading: false,
            })),
            rules: Arc::new(RwLock::new(DetectionRuleSet::default_builtin())),
            http,
        }
    }

    pub fn rules(&self) -> Arc<RwLock<DetectionRuleSet>> {
        self.rules.clone()
    }

    pub fn current_rules_version(&self) -> u64 {
        self.rules.read().expect("rules lock poisoned").version
    }

    pub fn apply_remote_rules(&self, version: u64, overlay: &RemoteRulesOverlay) {
        let next_rules = DetectionRuleSet::from_overlay(version, overlay);
        *self.rules.write().expect("rules lock poisoned") = next_rules;
    }

    pub async fn refresh_rules_if_needed(&self, expected_version: Option<u64>) -> bool {
        let current_version = self.current_rules_version();
        if let Some(target_ver) = expected_version
            && target_ver > 0
            && target_ver == current_version
        {
            return false;
        }
        let server_url = self.inner.lock().unwrap().deployment.server_url.clone();
        let url = format!("{server_url}/api/rules");
        let Ok(response) = self.http.get(&url).send().await else {
            return false;
        };
        if !response.status().is_success() {
            return false;
        }
        let Ok(body) = response.json::<Value>().await else {
            return false;
        };
        let version = body.get("version").and_then(|v| v.as_u64()).unwrap_or(1);
        let overlay = body
            .get("rules")
            .cloned()
            .and_then(|v| serde_json::from_value::<RemoteRulesOverlay>(v).ok())
            .unwrap_or_default();
        if version != current_version {
            self.apply_remote_rules(version, &overlay);
            return true;
        }
        false
    }

    pub fn has_pending_events(&self) -> bool {
        !self.inner.lock().unwrap().pending_events.is_empty()
    }

    pub fn get_integrity(&self) -> BinaryIntegrity {
        self.inner.lock().unwrap().integrity.clone()
    }

    pub fn update_deployment(&self, deployment: DeploymentConfig) {
        self.inner.lock().unwrap().deployment = deployment;
    }

    pub fn set_burst_sender(&self, tx: Option<mpsc::UnboundedSender<BurstTrigger>>) {
        self.inner.lock().unwrap().burst_tx = tx;
    }

    pub fn set_foreground_label(&self, label: String) {
        self.inner.lock().unwrap().foreground_label = label;
    }

    pub fn get_policy(&self) -> Option<RemotePolicy> {
        self.inner.lock().unwrap().policy.clone()
    }

    pub fn get_remote(&self) -> Option<RemoteSession> {
        self.inner.lock().unwrap().remote.clone()
    }

    pub fn get_deployment(&self) -> DeploymentConfig {
        self.inner.lock().unwrap().deployment.clone()
    }

    pub fn is_running(&self) -> bool {
        let state = self.inner.lock().unwrap();
        state.running && !state.ended
    }

    pub fn snapshot(&self) -> MonitorSnapshot {
        let state = self.inner.lock().unwrap();
        MonitorSnapshot {
            running: state.running,
            ended: state.ended,
            username: state.remote.as_ref().map(|remote| remote.username.clone()).unwrap_or_default(),
            remote_session_id: state.remote.as_ref().map(|remote| remote.id.clone()).unwrap_or_default(),
            telemetry: state.telemetry.clone(),
            foreground_label: state.foreground_label.clone(),
            server_sha256: state.server_sha256.clone(),
            checksum_status: state.checksum_status.clone(),
        }
    }

    pub fn allocate_next_shot_seq(&self, session_id: &str) -> Option<(i64, String)> {
        let mut state = self.inner.lock().unwrap();
        if !state.running || state.ended {
            return None;
        }
        let url = state.url.clone();
        let remote = state.remote.as_mut()?;
        if remote.id != session_id {
            return None;
        }
        let seq = remote.next_seq;
        remote.next_seq += 1;
        Some((seq, url))
    }

    pub fn update_telemetry<F>(&self, f: F)
    where
        F: FnOnce(&mut CaptureTelemetry),
    {
        let mut state = self.inner.lock().unwrap();
        f(&mut state.telemetry);
    }

    pub async fn fetch_policy(&self) -> Result<RemotePolicy, String> {
        let (server_url, expected_server_sha256) = {
            let state = self.inner.lock().unwrap();
            (state.deployment.server_url.clone(), state.deployment.expected_server_sha256.clone())
        };
        let url = format!("{server_url}/api/policy");
        let response = self.http.get(&url).send().await
            .map_err(|err| format!("无法连接监考服务器 ({url})：{err}"))?;
        if !response.status().is_success() {
            return Err(format!("拉取考试策略失败 (HTTP {})", response.status().as_u16()));
        }
        let body: Value = response.json().await.map_err(|err| format!("解析考试策略失败：{err}"))?;
        let server_sha256 = body
            .get("serverSha256")
            .and_then(|val| val.as_str())
            .and_then(normalize_sha256)
            .unwrap_or_default();
        verify_expected_server_sha256(&expected_server_sha256, &server_sha256)?;

        let policy: RemotePolicy = serde_json::from_value(
            body.get("policy").cloned().ok_or_else(|| "服务器未返回 policy 字段".to_string())?,
        )
        .map_err(|err| format!("考试策略格式无效：{err}"))?;
        if !policy.enabled {
            return Err("考试平台尚未开放（enabled=false）".to_string());
        }
        let rules_version = body.get("rulesVersion").and_then(|v| v.as_u64());
        {
            let mut state = self.inner.lock().unwrap();
            state.telemetry.interval_secs = policy.screenshot_interval_seconds;
            state.url = safe_url(&policy.exam_url);
            state.server_sha256 = server_sha256;
            state.policy = Some(policy.clone());
        }
        let _ = self.refresh_rules_if_needed(rules_version).await;
        Ok(policy)
    }

    async fn request_remote_session(
        &self,
        username: &str,
        summary: &SystemSummary,
        policy: &RemotePolicy,
    ) -> Result<(RemoteSession, String), String> {
        let (deployment, installation_id, integrity) = {
            let state = self.inner.lock().unwrap();
            (state.deployment.clone(), state.installation_id.clone(), state.integrity.clone())
        };
        let mut request = self
            .http
            .post(format!("{}/api/monitor/sessions", deployment.server_url))
            .json(&json!({
                "username": username,
                "fingerprint": compute_fingerprint(summary),
                "installationId": installation_id,
                "device": build_device_payload(summary, &policy.features),
                "clientSha256": integrity.sha256,
                "clientExeSize": integrity.exe_size,
                "clientVersion": integrity.version,
                "clientPlatform": integrity.platform(),
            }));
        if !deployment.enrollment_token.is_empty() {
            request = request.header("Authorization", format!("Bearer {}", deployment.enrollment_token));
        }
        let response = request.send().await.map_err(|err| format!("创建监考会话失败：{err}"))?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            let message = body
                .get("error")
                .and_then(|val| val.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("创建监考会话失败 (HTTP {})", status.as_u16()));
            return Err(message);
        }
        parse_remote_session_response(&body, username)
    }

    fn activate_session_state(&self, exam_url: &str, remote: &RemoteSession, checksum_status: String) {
        let mut state = self.inner.lock().unwrap();
        state.local_session_id = Uuid::new_v4().to_string();
        state.running = true;
        state.ended = false;
        state.url = safe_url(exam_url);
        state.remote = Some(remote.clone());
        state.checksum_status = checksum_status;
        state.last_switch_at = 0;
        state.last_ai_burst_at = 0;
        state.telemetry.shot_count = 0;
        state.telemetry.last_shot_at = None;
        state.telemetry.last_error.clear();
    }

    pub async fn start_session(
        &self,
        username: &str,
        summary: &SystemSummary,
    ) -> Result<RemoteSession, String> {
        let clean_username = validate_username(username)?;
        let policy = match self.get_policy() {
            Some(cached) => cached,
            None => self.fetch_policy().await?,
        };
        if policy.features.vm_check && policy.features.block_suspected_vm && summary.vm.suspected {
            return Err(format!(
                "检测到疑似虚拟机环境，禁止在虚拟机内运行考生端！请在物理宿主机运行客户端：{}",
                summary.vm.reasons.join("；")
            ));
        }
        let (remote, checksum_status) = self
            .request_remote_session(clean_username, summary, &policy)
            .await?;
        self.activate_session_state(&policy.exam_url, &remote, checksum_status);

        let mode_note = if policy.features.screen_switch_detect {
            "开启整屏监控、切屏检测、AI 流量检测与客户端校验"
        } else {
            "CTF 竞赛模式：开启整屏监控、AI/Agent 检测、防隐身反制与客户端校验（已关闭切屏告警）"
        };
        self.record_event("start", mode_note);
        if summary.vm.suspected {
            self.record_event("vm_suspected", &summary.vm.reasons.join("；"));
        }
        self.record_event("identity", &format!("已绑定考试账号：{clean_username}"));
        self.record_event("screen_start", "原生整屏采集已就绪");
        let _ = self.flush_events().await;
        Ok(remote)
    }

    pub fn record_event(&self, evt_type: &str, detail: &str) {
        let mut state = self.inner.lock().unwrap();
        if !state.running || state.ended {
            return;
        }
        let now = now_ms();
        let level = if is_warning_type(evt_type) { "warning" } else { "info" };
        let event = build_proctor_event(&state.local_session_id, &state.url, evt_type, level, detail, now);
        enqueue_pending_event(&mut state, event);

        let switch_enabled = state.policy.as_ref().is_some_and(|policy| policy.features.screen_switch_detect);
        if switch_enabled && is_switch_signal_type(evt_type) && now - state.last_switch_at > 1500 {
            state.last_switch_at = now;
            let switch_detail = format!("切屏信号：{}", switch_signal_label(evt_type));
            let switch_event = build_proctor_event(
                &state.local_session_id, &state.url, "screen_switch", "info", &switch_detail, now,
            );
            enqueue_pending_event(&mut state, switch_event);
        }
    }

    pub fn record_ai_detection(&self, evt_type: &str, detail: &str, burst: bool) -> bool {
        let mut state = self.inner.lock().unwrap();
        if !state.running || state.ended {
            return false;
        }
        let now = now_ms();
        let event = build_proctor_event(&state.local_session_id, &state.url, evt_type, "warning", detail, now);
        let event_id = event.id.clone();
        enqueue_pending_event(&mut state, event);

        if burst && now - state.last_ai_burst_at > 20_000 {
            if let (Some(remote), Some(burst_sender)) = (&state.remote, &state.burst_tx) {
                let _ = burst_sender.send(BurstTrigger {
                    event_id,
                    session_id: remote.id.clone(),
                    url: state.url.clone(),
                });
                state.last_ai_burst_at = now;
            }
        }
        true
    }

    pub async fn flush_events_now(&self) -> Result<(), String> {
        self.inner.lock().unwrap().upload_backoff_until = 0;
        self.flush_events().await
    }

    fn take_pending_event_batch(&self) -> Option<PendingBatch> {
        let mut state = self.inner.lock().unwrap();
        if state.uploading || now_ms() < state.upload_backoff_until {
            return None;
        }
        let head = state.pending_events.front()?;
        let server_url = head.server_url.clone();
        let remote_session_id = head.remote_session_id.clone();
        let remote_token = head.remote_token.clone();
        let events: Vec<ProctorEvent> = state
            .pending_events
            .iter()
            .filter(|rec| {
                rec.server_url == server_url
                    && rec.remote_session_id == remote_session_id
                    && rec.remote_token == remote_token
            })
            .take(100)
            .map(|rec| rec.event.clone())
            .collect();
        if events.is_empty() {
            return None;
        }
        state.uploading = true;
        Some(PendingBatch { server_url, remote_session_id, remote_token, events })
    }

    fn finish_event_flush(
        &self,
        batch_session_id: &str,
        acknowledged_ids: &HashSet<String>,
        drop_stale_session: bool,
        upload_error: Option<String>,
    ) -> Result<bool, String> {
        let mut state = self.inner.lock().unwrap();
        state.uploading = false;
        let is_active_session = state
            .remote
            .as_ref()
            .is_some_and(|remote| state.running && !state.ended && remote.id == batch_session_id);
        if drop_stale_session && !is_active_session {
            let before_len = state.pending_events.len();
            state.pending_events.retain(|rec| rec.remote_session_id != batch_session_id);
            rewrite_spool_file(&state.spool_path, &state.pending_events);
            return Ok(state.pending_events.len() < before_len);
        }
        if let Some(err) = upload_error {
            state.upload_backoff_until = now_ms() + 10_000;
            return Err(err);
        }
        let before_len = state.pending_events.len();
        state.pending_events.retain(|rec| {
            !(rec.remote_session_id == batch_session_id && acknowledged_ids.contains(&rec.event.id))
        });
        let progressed = state.pending_events.len() < before_len;
        if progressed {
            rewrite_spool_file(&state.spool_path, &state.pending_events);
        }
        Ok(progressed)
    }

    pub async fn flush_events(&self) -> Result<(), String> {
        loop {
            let Some(batch) = self.take_pending_event_batch() else {
                return Ok(());
            };
            let response_result = self
                .http
                .post(format!("{}/api/sessions/{}/events", batch.server_url, batch.remote_session_id))
                .header("Authorization", format!("Bearer {}", batch.remote_token))
                .json(&json!({ "events": batch.events }))
                .send()
                .await;

            let mut upload_error: Option<String> = None;
            let mut drop_stale_session = false;
            let mut acknowledged_ids: HashSet<String> = HashSet::new();
            match response_result {
                Ok(response) if response.status().is_success() => {
                    if let Ok(json_val) = response.json::<Value>().await {
                        acknowledged_ids = parse_acknowledged_ids(&json_val);
                    }
                }
                Ok(response) => {
                    let status_code = response.status().as_u16();
                    drop_stale_session = matches!(status_code, 401 | 404);
                    upload_error = Some(format!("事件上传失败 (HTTP {status_code})"));
                }
                Err(err) => upload_error = Some(format!("事件上传异常：{err}")),
            }
            let progressed = self.finish_event_flush(
                &batch.remote_session_id, &acknowledged_ids, drop_stale_session, upload_error,
            )?;
            if !progressed {
                return Ok(());
            }
        }
    }

    pub async fn end_exam(&self, reason: &str) -> Result<(), String> {
        if self.is_running() {
            self.record_event("screen_stop", reason);
            self.record_event("end", reason);
            self.inner.lock().unwrap().upload_backoff_until = 0;
            let _ = self.flush_events().await;

            let (server_url, remote) = {
                let state = self.inner.lock().unwrap();
                (state.deployment.server_url.clone(), state.remote.clone())
            };
            if let Some(remote_session) = remote {
                let response = self
                    .http
                    .post(format!("{server_url}/api/sessions/{}/end", remote_session.id))
                    .header("Authorization", format!("Bearer {}", remote_session.token))
                    .send()
                    .await
                    .map_err(|err| format!("结束考试请求失败：{err}"))?;
                if !response.status().is_success() {
                    return Err(format!("结束状态未保存 (HTTP {})", response.status().as_u16()));
                }
            }
        }
        let mut state = self.inner.lock().unwrap();
        state.running = false;
        state.ended = true;
        state.telemetry.ws_connected = false;
        state.telemetry.live_viewers = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_monitor(spool_path: PathBuf) -> ProctorMonitor {
        let deployment = DeploymentConfig {
            server_url: "http://127.0.0.1:8787".to_string(),
            websocket_url: "ws://127.0.0.1:8787/ws".to_string(),
            enrollment_token: String::new(),
            expected_server_sha256: String::new(),
            source: "test".to_string(),
        };
        let integrity = BinaryIntegrity {
            sha256: "a".repeat(64),
            exe_size: 1024,
            exe_name: "exam-client-rs".to_string(),
            os: "windows".to_string(),
            arch: "x86_64".to_string(),
            version: "1.5.0".to_string(),
        };
        ProctorMonitor::new_with_spool_path(deployment, "inst-test".to_string(), integrity, spool_path)
    }

    #[test]
    fn event_spool_persists_reloads_and_compacts_on_ack() {
        let spool_path = std::env::temp_dir().join(format!("exam-spool-test-{}.jsonl", Uuid::new_v4()));
        let monitor = test_monitor(spool_path.clone());
        let remote = RemoteSession {
            id: "sess-persist-1".to_string(),
            token: "tok-secret-1".to_string(),
            username: "stu01".to_string(),
            integrity_nonce: "nonce".to_string(),
            next_seq: 0,
        };
        monitor.activate_session_state("http://exam.local/", &remote, "verified".to_string());
        monitor.record_event("start", "开始监考");
        monitor.record_ai_detection("ai_window", "检测到 AI 窗口", false);
        assert!(spool_path.exists());

        // Simulate restart with a fresh ProctorMonitor reading the same JSONL spool file.
        let restarted = test_monitor(spool_path.clone());
        assert!(restarted.has_pending_events());
        let batch = restarted.take_pending_event_batch().expect("restored batch");
        assert_eq!(batch.remote_session_id, "sess-persist-1");
        assert_eq!(batch.events.len(), 2);

        let acked: HashSet<String> = batch.events.iter().map(|evt| evt.id.clone()).collect();
        let progressed = restarted
            .finish_event_flush(&batch.remote_session_id, &acked, false, None)
            .unwrap();
        assert!(progressed);
        assert!(!restarted.has_pending_events());
        assert!(!spool_path.exists());
    }

    #[test]
    fn event_spool_enforces_count_and_byte_limits() {
        let mut spool = VecDeque::new();
        for idx in 0..10 {
            spool.push_back(PendingEventRecord {
                server_url: "http://127.0.0.1:8787".to_string(),
                remote_session_id: "sess-cap".to_string(),
                remote_token: "tok".to_string(),
                event: build_proctor_event("loc", "http://exam.local/", "navigation", "info", &format!("evt-{idx}"), idx),
            });
        }
        assert!(trim_spool_records(&mut spool, 4, 1024 * 1024));
        assert_eq!(spool.len(), 4);
        assert_eq!(spool.front().unwrap().event.detail, "evt-6");

        assert!(trim_spool_records(&mut spool, 4, 300));
        assert!(spool.len() < 4);
        assert_eq!(spool.back().unwrap().event.detail, "evt-9");
    }
}

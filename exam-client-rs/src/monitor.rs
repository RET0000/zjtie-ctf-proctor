use crate::config::DeploymentConfig;
use crate::core::{
    event_name, is_switch_signal_type, is_warning_type, now_ms, safe_url, switch_signal_label,
    RemotePolicy, MAX_EVENTS,
};
use crate::device::{build_device_payload, compute_fingerprint, SystemSummary};
use crate::integrity::{normalize_sha256, BinaryIntegrity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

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
    #[serde(skip)]
    pub uploaded: bool,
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
    pub switch_interval_secs: u64,
    pub switch_count: u64,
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
            switch_interval_secs: 2,
            switch_count: 3,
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
    events: VecDeque<ProctorEvent>,
    telemetry: CaptureTelemetry,
    burst_tx: Option<mpsc::UnboundedSender<BurstTrigger>>,
    upload_backoff_until: i64,
    uploading: bool,
}

#[derive(Clone)]
pub struct ProctorMonitor {
    inner: Arc<Mutex<MonitorInner>>,
    http: reqwest::Client,
}

impl ProctorMonitor {
    pub fn new(
        deployment: DeploymentConfig,
        installation_id: String,
        integrity: BinaryIntegrity,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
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
                events: VecDeque::new(),
                telemetry: CaptureTelemetry::default(),
                burst_tx: None,
                upload_backoff_until: 0,
                uploading: false,
            })),
            http,
        }
    }

    pub fn get_integrity(&self) -> BinaryIntegrity {
        self.inner.lock().unwrap().integrity.clone()
    }

    pub fn update_deployment(&self, deployment: DeploymentConfig) {
        let mut st = self.inner.lock().unwrap();
        st.deployment = deployment;
    }

    pub fn set_burst_sender(&self, tx: Option<mpsc::UnboundedSender<BurstTrigger>>) {
        let mut st = self.inner.lock().unwrap();
        st.burst_tx = tx;
    }

    pub fn set_foreground_label(&self, label: String) {
        let mut st = self.inner.lock().unwrap();
        st.foreground_label = label;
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
        let st = self.inner.lock().unwrap();
        st.running && !st.ended
    }

    pub fn snapshot(&self) -> MonitorSnapshot {
        let st = self.inner.lock().unwrap();
        MonitorSnapshot {
            running: st.running,
            ended: st.ended,
            username: st
                .remote
                .as_ref()
                .map(|r| r.username.clone())
                .unwrap_or_default(),
            remote_session_id: st.remote.as_ref().map(|r| r.id.clone()).unwrap_or_default(),
            telemetry: st.telemetry.clone(),
            foreground_label: st.foreground_label.clone(),
            server_sha256: st.server_sha256.clone(),
            checksum_status: st.checksum_status.clone(),
        }
    }

    pub fn allocate_next_shot_seq(&self, session_id: &str) -> Option<(i64, String)> {
        let mut st = self.inner.lock().unwrap();
        if !st.running || st.ended {
            return None;
        }
        let url = st.url.clone();
        let remote = st.remote.as_mut()?;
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
        let mut st = self.inner.lock().unwrap();
        f(&mut st.telemetry);
    }

    pub async fn fetch_policy(&self) -> Result<RemotePolicy, String> {
        let (server_url, expected_server_sha256) = {
            let st = self.inner.lock().unwrap();
            (
                st.deployment.server_url.clone(),
                st.deployment.expected_server_sha256.clone(),
            )
        };
        let url = format!("{server_url}/api/policy");
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("无法连接监考服务器 ({url})：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!("拉取考试策略失败 (HTTP {})", resp.status().as_u16()));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("解析考试策略失败：{e}"))?;

        let server_sha256 = body
            .get("serverSha256")
            .and_then(|v| v.as_str())
            .and_then(normalize_sha256)
            .unwrap_or_default();

        if !expected_server_sha256.is_empty() {
            let Some(expected_norm) = normalize_sha256(&expected_server_sha256) else {
                return Err("本地配置的 expectedServerSha256 格式无效（需 64 位十六进制 SHA-256）".to_string());
            };
            if server_sha256.is_empty() || server_sha256 != expected_norm {
                return Err(format!(
                    "服务端校验和不匹配！请确认连接的是官方监考服务端（实际：{}）",
                    if server_sha256.is_empty() {
                        "未上报"
                    } else {
                        &server_sha256[..16]
                    }
                ));
            }
        }

        let policy: RemotePolicy = serde_json::from_value(
            body.get("policy")
                .cloned()
                .ok_or_else(|| "服务器未返回 policy 字段".to_string())?,
        )
        .map_err(|e| format!("考试策略格式无效：{e}"))?;

        if !policy.enabled {
            return Err("考试平台尚未开放（enabled=false）".to_string());
        }

        {
            let mut st = self.inner.lock().unwrap();
            st.telemetry.interval_secs = policy.screenshot_interval_seconds;
            st.url = safe_url(&policy.exam_url);
            st.server_sha256 = server_sha256;
            st.policy = Some(policy.clone());
        }
        Ok(policy)
    }

    pub async fn start_session(
        &self,
        username: &str,
        summary: &SystemSummary,
    ) -> Result<RemoteSession, String> {
        let clean_user = username.trim();
        if clean_user.is_empty()
            || clean_user.chars().count() > 120
            || clean_user
                .chars()
                .any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
        {
            return Err("请输入合法的考生账号".to_string());
        }

        let policy = match self.get_policy() {
            Some(p) => p,
            None => self.fetch_policy().await?,
        };

        if policy.features.vm_check && policy.features.block_suspected_vm && summary.vm.suspected {
            return Err(format!(
                "检测到疑似虚拟机环境，禁止在虚拟机内运行考生端！请在物理宿主机运行客户端：{}",
                summary.vm.reasons.join("；")
            ));
        }

        let (deployment, installation_id, integrity) = {
            let st = self.inner.lock().unwrap();
            (
                st.deployment.clone(),
                st.installation_id.clone(),
                st.integrity.clone(),
            )
        };

        let fingerprint = compute_fingerprint(summary);
        let device = build_device_payload(summary, &policy.features);

        let mut req = self
            .http
            .post(format!("{}/api/monitor/sessions", deployment.server_url))
            .json(&json!({
                "username": clean_user,
                "fingerprint": fingerprint,
                "installationId": installation_id,
                "device": device,
                "clientSha256": integrity.sha256,
                "clientExeSize": integrity.exe_size,
                "clientVersion": integrity.version,
                "clientPlatform": integrity.platform(),
            }));

        if !deployment.enrollment_token.is_empty() {
            req = req.header(
                "Authorization",
                format!("Bearer {}", deployment.enrollment_token),
            );
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("创建监考会话失败：{e}"))?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            let err_msg = body
                .get("error")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("创建监考会话失败 (HTTP {})", status.as_u16()));
            return Err(err_msg);
        }

        let session_id = body
            .get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| s.len() >= 8)
            .ok_or_else(|| "服务器返回的 sessionId 无效".to_string())?
            .to_string();
        let token = body
            .get("token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "服务器返回的 token 无效".to_string())?
            .to_string();

        let checksum_status = body
            .get("checksumStatus")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let integrity_nonce = body
            .get("integrityNonce")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let remote = RemoteSession {
            id: session_id,
            token,
            username: clean_user.to_string(),
            integrity_nonce,
            next_seq: 0,
        };

        {
            let mut st = self.inner.lock().unwrap();
            st.local_session_id = Uuid::new_v4().to_string();
            st.running = true;
            st.ended = false;
            st.url = safe_url(&policy.exam_url);
            st.remote = Some(remote.clone());
            st.checksum_status = checksum_status;
            st.last_switch_at = 0;
            st.last_ai_burst_at = 0;
            st.events.clear();
            st.telemetry.shot_count = 0;
            st.telemetry.last_shot_at = None;
            st.telemetry.last_error.clear();
        }

        let mode_note = if policy.features.screen_switch_detect {
            "开启整屏监控、切屏检测、AI 流量检测与客户端校验"
        } else {
            "CTF 竞赛模式：开启整屏监控、AI/Agent 检测、防隐身反制与客户端校验（已关闭切屏告警）"
        };
        self.record_event("start", mode_note);
        if summary.vm.suspected {
            self.record_event("vm_suspected", &summary.vm.reasons.join("；"));
        }
        self.record_event("identity", &format!("已绑定考试账号：{clean_user}"));
        self.record_event("screen_start", "原生整屏采集已就绪");

        let _ = self.flush_events().await;
        Ok(remote)
    }

    pub fn record_event(&self, evt_type: &str, detail: &str) {
        let mut st = self.inner.lock().unwrap();
        if !st.running || st.ended {
            return;
        }
        let now = now_ms();
        let level = if is_warning_type(evt_type) {
            "warning"
        } else {
            "info"
        };
        let name = event_name(evt_type).to_string();
        let evt = ProctorEvent {
            id: Uuid::new_v4().to_string(),
            at: now,
            session_id: st.local_session_id.clone(),
            tab_id: 1,
            url: st.url.clone(),
            evt_type: evt_type.to_string(),
            name,
            level: level.to_string(),
            detail: detail.chars().take(800).collect(),
            uploaded: false,
        };

        st.events.push_back(evt);

        let switch_detect_enabled = st
            .policy
            .as_ref()
            .map(|p| p.features.screen_switch_detect)
            .unwrap_or(false);
        if switch_detect_enabled && is_switch_signal_type(evt_type) && now - st.last_switch_at > 1500 {
            st.last_switch_at = now;
            let switch_id = Uuid::new_v4().to_string();
            let switch_evt = ProctorEvent {
                id: switch_id,
                at: now,
                session_id: st.local_session_id.clone(),
                tab_id: 1,
                url: st.url.clone(),
                evt_type: "screen_switch".to_string(),
                name: "切屏".to_string(),
                level: "info".to_string(),
                detail: format!("切屏信号：{}", switch_signal_label(evt_type)),
                uploaded: false,
            };
            st.events.push_back(switch_evt);
        }

        while st.events.len() > MAX_EVENTS {
            st.events.pop_front();
        }
    }

    pub fn record_ai_detection(&self, evt_type: &str, detail: &str, burst: bool) -> bool {
        let mut st = self.inner.lock().unwrap();
        if !st.running || st.ended {
            return false;
        }
        let now = now_ms();
        let id = Uuid::new_v4().to_string();
        let name = event_name(evt_type).to_string();
        let evt = ProctorEvent {
            id: id.clone(),
            at: now,
            session_id: st.local_session_id.clone(),
            tab_id: 1,
            url: st.url.clone(),
            evt_type: evt_type.to_string(),
            name,
            level: "warning".to_string(),
            detail: detail.chars().take(800).collect(),
            uploaded: false,
        };

        st.events.push_back(evt);

        if burst && now - st.last_ai_burst_at > 20_000 {
            if let (Some(remote), Some(tx)) = (&st.remote, &st.burst_tx) {
                let _ = tx.send(BurstTrigger {
                    event_id: id,
                    session_id: remote.id.clone(),
                    url: st.url.clone(),
                });
                st.last_ai_burst_at = now;
            }
        }

        while st.events.len() > MAX_EVENTS {
            st.events.pop_front();
        }
        true
    }

    pub async fn flush_events_now(&self) -> Result<(), String> {
        self.inner.lock().unwrap().upload_backoff_until = 0;
        self.flush_events().await
    }

    pub async fn flush_events(&self) -> Result<(), String> {
        let (server_url, remote, batch) = {
            let mut st = self.inner.lock().unwrap();
            if st.uploading || now_ms() < st.upload_backoff_until {
                return Ok(());
            }
            let Some(remote) = st.remote.clone() else {
                return Ok(());
            };
            let batch: Vec<ProctorEvent> = st
                .events
                .iter()
                .filter(|e| !e.uploaded)
                .take(100)
                .cloned()
                .collect();
            if batch.is_empty() {
                return Ok(());
            }
            st.uploading = true;
            (st.deployment.server_url.clone(), remote, batch)
        };

        let result = self
            .http
            .post(format!("{server_url}/api/sessions/{}/events", remote.id))
            .header("Authorization", format!("Bearer {}", remote.token))
            .json(&json!({ "events": batch }))
            .send()
            .await;

        let mut err_out: Option<String> = None;
        let mut ack_set: HashSet<String> = HashSet::new();

        match result {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(json_val) = resp.json::<Value>().await {
                    if let Some(arr) = json_val.get("acknowledged").and_then(|v| v.as_array()) {
                        for v in arr {
                            if let Some(id) = v.as_str() {
                                ack_set.insert(id.to_string());
                            }
                        }
                    }
                }
            }
            Ok(resp) => {
                err_out = Some(format!("事件上传失败 (HTTP {})", resp.status().as_u16()));
            }
            Err(e) => {
                err_out = Some(format!("事件上传异常：{e}"));
            }
        }

        {
            let mut st = self.inner.lock().unwrap();
            st.uploading = false;
            if let Some(err) = err_out {
                st.upload_backoff_until = now_ms() + 10_000;
                return Err(err);
            }
            for evt in st.events.iter_mut() {
                if ack_set.contains(&evt.id) {
                    evt.uploaded = true;
                }
            }
        }
        Ok(())
    }

    pub async fn end_exam(&self, reason: &str) -> Result<(), String> {
        if self.is_running() {
            self.record_event("screen_stop", reason);
            self.record_event("end", reason);
            // Reset backoff so final events always flush immediately
            self.inner.lock().unwrap().upload_backoff_until = 0;
            let _ = self.flush_events().await;

            let (server_url, remote) = {
                let st = self.inner.lock().unwrap();
                (st.deployment.server_url.clone(), st.remote.clone())
            };

            if let Some(r) = remote {
                let resp = self
                    .http
                    .post(format!("{server_url}/api/sessions/{}/end", r.id))
                    .header("Authorization", format!("Bearer {}", r.token))
                    .send()
                    .await
                    .map_err(|e| format!("结束考试请求失败：{e}"))?;
                if !resp.status().is_success() {
                    return Err(format!("结束状态未保存 (HTTP {})", resp.status().as_u16()));
                }
            }
        }

        let mut st = self.inner.lock().unwrap();
        st.running = false;
        st.ended = true;
        st.telemetry.ws_connected = false;
        st.telemetry.live_viewers = 0;
        Ok(())
    }
}

use crate::ai_detect::DetectionRuleSet;
use crate::capture::{
    capture_live_frame_jpeg, capture_periodic_screenshot_with_diff, capture_screenshot_jpeg,
    list_display_rects, LiveQualityPreset, PeriodicCaptureOutcome, THUMB_PIXELS,
};
use crate::core::now_ms;
use crate::integrity::{compute_integrity_proof, compute_self_chunk_proof, recompute_current_sha256};
use crate::monitor::{BurstTrigger, ProctorMonitor, RemoteSession, ViolationWarning};
use std::sync::{Arc, RwLock};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::{Bytes, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type PublisherSink = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, Message>;

const MAX_SHOT_ERROR_RETRIES: u8 = 2;
pub const LIVE_FRAME_MAGIC: &[u8; 4] = b"LVF1";
pub const LIVE_FRAME_HEADER_LEN: usize = 16;

pub fn encode_binary_live_frame(display_index: Option<usize>, captured_at: i64, jpeg: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(LIVE_FRAME_HEADER_LEN + jpeg.len());
    let encoded_display = display_index
        .and_then(|idx| i16::try_from(idx).ok())
        .unwrap_or(-1);
    frame.extend_from_slice(LIVE_FRAME_MAGIC);
    frame.extend_from_slice(&encoded_display.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&captured_at.to_be_bytes());
    frame.extend_from_slice(jpeg);
    frame
}

struct ShotJob {
    session_id: String,
    seq: Option<i64>,
    url: String,
    event_id: Option<String>,
    burst_index: Option<i64>,
    captured_at: i64,
    jpeg: Bytes,
    error_retries: u8,
}

struct ShotBuffer {
    session_id: String,
    queue: VecDeque<ShotJob>,
    in_flight_shot: Option<ShotJob>,
    last_periodic_thumb: Option<[u8; THUMB_PIXELS]>,
    last_periodic_uploaded_at: Instant,
}

impl ShotBuffer {
    fn new(session_id: String) -> Self {
        Self {
            session_id,
            queue: VecDeque::new(),
            in_flight_shot: None,
            last_periodic_thumb: None,
            last_periodic_uploaded_at: Instant::now(),
        }
    }

    fn reset_if_session_changed(&mut self, session_id: &str) {
        if self.session_id != session_id {
            *self = Self::new(session_id.to_owned());
        }
    }

    fn push_job(&mut self, job: ShotJob, max_queue_len: usize) {
        if self.queue.len() < max_queue_len {
            self.queue.push_back(job);
        }
    }

    fn prepare_in_flight<F>(&mut self, allocate_seq: F) -> Option<&ShotJob>
    where
        F: FnOnce(&str) -> Option<(i64, String)>,
    {
        if self.in_flight_shot.is_none() {
            // Allocation can fail during a state transition. Commit the dequeue only on success.
            let next_job = self.queue.front_mut()?;
            if next_job.seq.is_none() {
                let (seq, fallback_url) = allocate_seq(&next_job.session_id)?;
                next_job.seq = Some(seq);
                if next_job.url.is_empty() {
                    next_job.url = fallback_url;
                }
            }
            self.in_flight_shot = self.queue.pop_front();
        }
        self.in_flight_shot.as_ref()
    }

    fn ack_in_flight(&mut self, ack_seq: i64) -> bool {
        let matched = self
            .in_flight_shot
            .as_ref()
            .and_then(|shot| shot.seq)
            == Some(ack_seq);
        if matched {
            self.in_flight_shot = None;
        }
        matched
    }

    fn handle_in_flight_error(&mut self, err_seq: i64) -> bool {
        let Some(shot) = self.in_flight_shot.as_mut() else {
            return false;
        };
        if shot.seq != Some(err_seq) {
            return false;
        }
        shot.error_retries = shot.error_retries.saturating_add(1);
        if shot.error_retries > MAX_SHOT_ERROR_RETRIES {
            self.in_flight_shot = None;
        }
        true
    }
}

struct PublisherSessionState<'a> {
    monitor: ProctorMonitor,
    remote: RemoteSession,
    shot_buffer: &'a mut ShotBuffer,
    ws_authed: bool,
    server_binary_live: bool,
    policy_ready: bool,
    interval_secs: u64,
    switch_interval_secs: u64,
    switch_count: u64,
    last_policy_received_at: Instant,
    next_periodic_at: Instant,
    burst_remaining: u64,
    burst_index: i64,
    burst_event_id: Option<String>,
    burst_url: String,
    next_burst_at: Option<Instant>,
    awaiting_ack_since: Option<Instant>,
    viewers: HashSet<String>,
    last_live_sent_at: Instant,
    selected_display: Option<usize>,
    live_quality: LiveQualityPreset,
    last_rehash_at: Instant,
    cached_live_sha: String,
    auth_deadline: Instant,
}

async fn send_json_message(ws_sink: &mut PublisherSink, payload: &Value) -> bool {
    ws_sink
        .send(Message::Text(payload.to_string().into()))
        .await
        .is_ok()
}

fn build_auth_message(monitor: &ProctorMonitor, remote: &RemoteSession) -> (Value, String) {
    let integrity = monitor.get_integrity();
    let current_sha = recompute_current_sha256().unwrap_or_else(|| integrity.sha256.clone());
    let auth_proof = compute_integrity_proof(&current_sha, &remote.integrity_nonce, &remote.id);
    let auth_message = json!({
        "type": "auth",
        "role": "publisher",
        "sessionId": remote.id,
        "token": remote.token,
        "clientSha256": current_sha,
        "clientVersion": integrity.version,
        "clientPlatform": integrity.platform(),
        "integrityProof": auth_proof,
        "capabilities": [
            "binary_live_frame",
            "dedup_shot",
            "integrity_chunk_challenge",
            "process_list",
            "violation_warning",
        ],
    });
    (auth_message, current_sha)
}

fn collect_process_list_snapshot(
    rules_handle: &Arc<RwLock<DetectionRuleSet>>,
    include_cmdline: bool,
) -> (usize, Vec<Value>) {
    let raw_processes = crate::platform::snapshot_running_processes();
    let total_count = raw_processes.len();
    let rules = rules_handle.read().expect("rules lock poisoned").clone();

    let mut entries: Vec<(u8, String, u32, String, String, String)> =
        Vec::with_capacity(raw_processes.len().min(500));
    let mut cmdline_reads = 0usize;
    for (pid, name) in raw_processes {
        let cmdline = if include_cmdline && cmdline_reads < 300 {
            cmdline_reads += 1;
            crate::platform::process_cmdline_for_pid(pid)
                .map(|raw| raw.trim().chars().take(280).collect::<String>())
                .unwrap_or_default()
        } else {
            String::new()
        };

        let (priority, risk, risk_label) = if let Some(tool) = rules.match_stealth_process(&name) {
            (0u8, "stealth".to_string(), tool)
        } else if let Some(tool) = rules.match_process(&name) {
            (1u8, "ai".to_string(), tool)
        } else if !cmdline.is_empty()
            && let Some((tool, _kw)) = rules.match_cmdline(&cmdline)
        {
            (1u8, "ai".to_string(), tool)
        } else {
            (2u8, "none".to_string(), String::new())
        };
        entries.push((priority, name, pid, cmdline, risk, risk_label));
    }

    entries.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()))
            .then_with(|| a.2.cmp(&b.2))
    });

    let serialized: Vec<Value> = entries
        .into_iter()
        .take(500)
        .map(|(_, name, pid, cmdline, risk, risk_label)| {
            json!({
                "pid": pid,
                "name": name,
                "cmdline": cmdline,
                "risk": risk,
                "riskLabel": risk_label,
            })
        })
        .collect();
    (total_count, serialized)
}

impl<'a> PublisherSessionState<'a> {
    fn new(
        monitor: ProctorMonitor,
        remote: RemoteSession,
        shot_buffer: &'a mut ShotBuffer,
        initial_sha: String,
    ) -> Self {
        let now = Instant::now();
        Self {
            monitor,
            remote,
            shot_buffer,
            ws_authed: false,
            server_binary_live: false,
            policy_ready: false,
            interval_secs: 15,
            switch_interval_secs: 2,
            switch_count: 3,
            last_policy_received_at: now,
            next_periodic_at: now + Duration::from_secs(3600),
            burst_remaining: 0,
            burst_index: 0,
            burst_event_id: None,
            burst_url: String::new(),
            next_burst_at: None,
            awaiting_ack_since: None,
            viewers: HashSet::new(),
            last_live_sent_at: now - Duration::from_secs(5),
            selected_display: None,
            live_quality: LiveQualityPreset::Hd,
            last_rehash_at: now,
            cached_live_sha: initial_sha,
            auth_deadline: now + Duration::from_secs(15),
        }
    }

    fn enqueue_burst_trigger(&mut self, trigger: BurstTrigger) {
        if self.ws_authed && self.policy_ready && trigger.session_id == self.remote.id {
            self.burst_event_id = Some(trigger.event_id);
            self.burst_url = trigger.url;
            self.burst_remaining = self.switch_count;
            self.burst_index = 0;
            self.next_burst_at = Some(Instant::now());
        }
    }

    async fn send_heartbeat(&mut self, ws_sink: &mut PublisherSink) -> bool {
        if !self.ws_authed {
            return true;
        }
        if self.last_rehash_at.elapsed() >= Duration::from_secs(60) {
            self.last_rehash_at = Instant::now();
            if let Ok(Some(fresh_sha)) = tokio::task::spawn_blocking(recompute_current_sha256).await {
                self.cached_live_sha = fresh_sha;
            }
        }
        let heartbeat_proof = compute_integrity_proof(
            &self.cached_live_sha, &self.remote.integrity_nonce, &self.remote.id,
        );
        let heartbeat_msg = json!({
            "type": "heartbeat",
            "clientSha256": self.cached_live_sha,
            "integrityProof": heartbeat_proof,
        });
        send_json_message(ws_sink, &heartbeat_msg).await
    }

    fn has_timed_out(&self, now: Instant) -> bool {
        if !self.ws_authed && now >= self.auth_deadline {
            self.monitor.update_telemetry(|telemetry| telemetry.last_error = "WS 认证超时".to_string());
            return true;
        }
        if self.ws_authed && now.duration_since(self.last_policy_received_at) >= Duration::from_secs(15) {
            self.monitor.update_telemetry(|telemetry| telemetry.last_error = "WS 心跳超时，正在重连".to_string());
            return true;
        }
        if self.awaiting_ack_since.is_some_and(|since| now.duration_since(since) >= Duration::from_secs(15)) {
            self.monitor.update_telemetry(|telemetry| telemetry.last_error = "截图确认超时，正在重连".to_string());
            return true;
        }
        false
    }

    async fn capture_due_screenshot(&mut self, now: Instant) {
        if let Some(due_at) = self.next_burst_at {
            if now >= due_at && self.burst_remaining > 0 {
                self.capture_burst_shot().await;
            }
        } else if now >= self.next_periodic_at {
            self.capture_periodic_shot().await;
        }
    }

    async fn capture_burst_shot(&mut self) {
        if self.shot_buffer.queue.len() < 32 {
            let captured_at = now_ms();
            if let Ok(Ok((jpeg, _, _))) = tokio::task::spawn_blocking(capture_screenshot_jpeg).await {
                self.shot_buffer.push_job(
                    ShotJob {
                        session_id: self.remote.id.clone(),
                        seq: None,
                        url: self.burst_url.clone(),
                        event_id: self.burst_event_id.clone(),
                        burst_index: Some(self.burst_index),
                        captured_at,
                        jpeg: jpeg.into(),
                        error_retries: 0,
                    },
                    32,
                );
            }
        }
        self.burst_index += 1;
        self.burst_remaining -= 1;
        if self.burst_remaining > 0 {
            self.next_burst_at = Some(Instant::now() + Duration::from_secs(self.switch_interval_secs));
        } else {
            self.next_burst_at = None;
            self.next_periodic_at = Instant::now() + Duration::from_secs(self.interval_secs);
        }
    }

    async fn capture_periodic_shot(&mut self) {
        if self.shot_buffer.queue.len() < 8 {
            let captured_at = now_ms();
            let prev_thumb = self.shot_buffer.last_periodic_thumb;
            let elapsed = self.shot_buffer.last_periodic_uploaded_at.elapsed();
            let outcome = tokio::task::spawn_blocking(move || {
                capture_periodic_screenshot_with_diff(prev_thumb, elapsed)
            })
            .await;
            if let Ok(Ok(PeriodicCaptureOutcome::Changed { jpeg, thumb })) = outcome {
                self.shot_buffer.last_periodic_thumb = Some(*thumb);
                self.shot_buffer.last_periodic_uploaded_at = Instant::now();
                self.shot_buffer.push_job(
                    ShotJob {
                        session_id: self.remote.id.clone(),
                        seq: None,
                        url: String::new(),
                        event_id: None,
                        burst_index: None,
                        captured_at,
                        jpeg: jpeg.into(),
                        error_retries: 0,
                    },
                    8,
                );
            }
        }
        self.next_periodic_at = Instant::now() + Duration::from_secs(self.interval_secs);
    }

    async fn pump_next_shot(&mut self, ws_sink: &mut PublisherSink) -> bool {
        if self.awaiting_ack_since.is_some() {
            return true;
        }
        let monitor = self.monitor.clone();
        let Some(job) = self
            .shot_buffer
            .prepare_in_flight(|session_id| monitor.allocate_next_shot_seq(session_id))
        else {
            return true;
        };
        let Some(seq) = job.seq else {
            return true;
        };
        let start_msg = json!({
            "type": "screenshot_start", "seq": seq, "mime": "image/jpeg",
            "bytes": job.jpeg.len(), "url": job.url, "eventId": job.event_id,
            "burstIndex": job.burst_index, "capturedAt": job.captured_at,
        });
        let jpeg_bytes = job.jpeg.clone();
        if !send_json_message(ws_sink, &start_msg).await {
            return false;
        }
        if ws_sink.send(Message::Binary(jpeg_bytes)).await.is_err() {
            return false;
        }
        self.awaiting_ack_since = Some(Instant::now());
        true
    }

    async fn send_live_frame_if_due(&mut self, ws_sink: &mut PublisherSink, now: Instant) -> bool {
        let blocked_by_legacy_ack = !self.server_binary_live && self.awaiting_ack_since.is_some();
        let min_interval = Duration::from_millis(self.live_quality.min_interval_ms());
        if self.viewers.is_empty()
            || blocked_by_legacy_ack
            || now.duration_since(self.last_live_sent_at) < min_interval
        {
            return true;
        }
        self.last_live_sent_at = now;
        let target_display = self.selected_display;
        let target_quality = self.live_quality;
        let capture_result =
            tokio::task::spawn_blocking(move || capture_live_frame_jpeg(target_display, target_quality)).await;
        if let Ok(Ok(jpeg)) = capture_result {
            let captured_at = now_ms();
            if self.server_binary_live {
                let binary_frame = encode_binary_live_frame(target_display, captured_at, &jpeg);
                return ws_sink.send(Message::Binary(binary_frame.into())).await.is_ok();
            }
            let frame_msg = json!({
                "type": "live_frame",
                "data": STANDARD.encode(&jpeg),
                "displayIndex": target_display,
                "capturedAt": captured_at,
            });
            return send_json_message(ws_sink, &frame_msg).await;
        }
        true
    }

    async fn handle_loop_tick(&mut self, ws_sink: &mut PublisherSink) -> bool {
        let now = Instant::now();
        if self.has_timed_out(now) {
            return false;
        }
        if !self.ws_authed || !self.policy_ready {
            return true;
        }
        self.capture_due_screenshot(now).await;
        if !self.pump_next_shot(ws_sink).await {
            return false;
        }
        self.send_live_frame_if_due(ws_sink, now).await
    }

    async fn send_display_list(&self, ws_sink: &mut PublisherSink, viewer_id: Option<&str>) {
        let displays = list_display_rects();
        let quality = self.live_quality.as_str();
        let display_msg = match viewer_id {
            Some(id) => json!({ "type": "display_list", "viewerId": id, "displays": displays, "selected": self.selected_display, "liveQuality": quality }),
            None => json!({ "type": "display_list", "displays": displays, "selected": self.selected_display, "liveQuality": quality }),
        };
        let _ = send_json_message(ws_sink, &display_msg).await;
    }

    fn apply_capture_policy(&mut self, parsed_msg: &Value) {
        self.last_policy_received_at = Instant::now();
        let is_first_policy = !self.policy_ready;
        self.policy_ready = true;
        if let Some(interval_val) = parsed_msg.get("interval").and_then(|val| val.as_u64())
            && matches!(interval_val, 5 | 10 | 15 | 30 | 60)
        {
            self.interval_secs = interval_val;
        }
        if let Some(switch_interval_val) = parsed_msg.get("switchInterval").and_then(|val| val.as_u64())
            && (1..=60).contains(&switch_interval_val)
        {
            self.switch_interval_secs = switch_interval_val;
        }
        if let Some(switch_count_val) = parsed_msg.get("switchCount").and_then(|val| val.as_u64())
            && (1..=30).contains(&switch_count_val)
        {
            self.switch_count = switch_count_val;
        }
        if let Some(rules_ver) = parsed_msg.get("rulesVersion").and_then(|val| val.as_u64())
            && rules_ver != self.monitor.current_rules_version()
        {
            let monitor = self.monitor.clone();
            tokio::spawn(async move {
                let _ = monitor.refresh_rules_if_needed(Some(rules_ver)).await;
            });
        }
        let interval = self.interval_secs;
        self.monitor.update_telemetry(|telemetry| telemetry.interval_secs = interval);
        if is_first_policy {
            self.next_periodic_at = Instant::now() + Duration::from_millis(1200);
        }
    }

    async fn handle_auth_ok(&mut self, parsed_msg: &Value, ws_sink: &mut PublisherSink, backoff_ms: &mut u64) {
        self.ws_authed = true;
        self.server_binary_live = parsed_msg
            .get("capabilities")
            .and_then(|val| val.as_array())
            .is_some_and(|caps| caps.iter().any(|c| c.as_str() == Some("binary_live_frame")));
        *backoff_ms = 2000;
        self.last_policy_received_at = Instant::now();
        self.monitor.update_telemetry(|telemetry| {
            telemetry.ws_connected = true;
            telemetry.last_error.clear();
        });
        let _ = send_json_message(ws_sink, &json!({ "type": "heartbeat" })).await;
        self.send_display_list(ws_sink, None).await;
    }

    async fn handle_integrity_challenge(&self, parsed_msg: &Value, ws_sink: &mut PublisherSink) {
        let Some(challenge_id) = parsed_msg.get("challengeId").and_then(|v| v.as_str()) else { return };
        let Some(offset) = parsed_msg.get("offset").and_then(|v| v.as_u64()) else { return };
        let Some(len) = parsed_msg.get("len").and_then(|v| v.as_u64()).and_then(|v| u32::try_from(v).ok()) else {
            return;
        };
        let Some(nonce) = parsed_msg.get("nonce").and_then(|v| v.as_str()) else { return };
        let nonce_owned = nonce.to_string();
        let session_id = self.remote.id.clone();
        let proof_result = tokio::task::spawn_blocking(move || {
            compute_self_chunk_proof(offset, len, &nonce_owned, &session_id)
        })
        .await;
        let proof = match proof_result {
            Ok(Ok(val)) => val,
            _ => String::new(),
        };
        let resp = json!({
            "type": "integrity_challenge_response",
            "challengeId": challenge_id,
            "offset": offset,
            "len": len,
            "proof": proof,
        });
        let _ = send_json_message(ws_sink, &resp).await;
    }

    fn handle_viewer_left(&mut self, parsed_msg: &Value) {
        if let Some(viewer_id) = parsed_msg.get("viewerId").and_then(|val| val.as_str()) {
            self.viewers.remove(viewer_id);
            let viewer_count = self.viewers.len();
            self.monitor.update_telemetry(|telemetry| telemetry.live_viewers = viewer_count);
        }
    }

    async fn handle_server_text(
        &mut self,
        text_message: &str,
        ws_sink: &mut PublisherSink,
        backoff_ms: &mut u64,
    ) -> bool {
        let Ok(parsed_msg) = serde_json::from_str::<Value>(text_message) else {
            return true;
        };
        match parsed_msg.get("type").and_then(|val| val.as_str()).unwrap_or("") {
            "auth_ok" => self.handle_auth_ok(&parsed_msg, ws_sink, backoff_ms).await,
            "capture_policy" if self.ws_authed => self.apply_capture_policy(&parsed_msg),
            "integrity_challenge" if self.ws_authed => {
                self.handle_integrity_challenge(&parsed_msg, ws_sink).await;
            }
            "list_processes" if self.ws_authed => {
                self.handle_list_processes(&parsed_msg, ws_sink).await;
            }
            "violation_warning" if self.ws_authed => {
                self.handle_violation_warning(&parsed_msg);
            }
            "screenshot_ack" => self.handle_screenshot_ack(&parsed_msg),
            "screenshot_error" => self.handle_screenshot_error(&parsed_msg),
            "viewer_ready" => self.handle_viewer_ready(&parsed_msg, ws_sink).await,
            "select_display" => self.handle_select_display(&parsed_msg, ws_sink).await,
            "set_live_quality" => self.handle_set_live_quality(&parsed_msg, ws_sink).await,
            "viewer_left" => self.handle_viewer_left(&parsed_msg),
            "server_unavailable" => return false,
            "error" => {
                if let Some(error_msg) = parsed_msg.get("error").and_then(|val| val.as_str()) {
                    self.monitor.update_telemetry(|telemetry| telemetry.last_error = error_msg.to_string());
                }
            }
            _ => {}
        }
        true
    }

    fn handle_screenshot_ack(&mut self, parsed_msg: &Value) {
        let Some(ack_seq) = parsed_msg.get("seq").and_then(|val| val.as_i64()) else {
            return;
        };
        if self.shot_buffer.ack_in_flight(ack_seq) {
            self.awaiting_ack_since = None;
            self.monitor.update_telemetry(|telemetry| {
                telemetry.shot_count += 1;
                telemetry.last_shot_at = Some(now_ms());
            });
        }
    }

    fn handle_screenshot_error(&mut self, parsed_msg: &Value) {
        if let Some(err_seq) = parsed_msg.get("seq").and_then(|val| val.as_i64())
            && self.shot_buffer.handle_in_flight_error(err_seq)
        {
            self.awaiting_ack_since = None;
        }
        if let Some(error_msg) = parsed_msg.get("error").and_then(|val| val.as_str()) {
            self.monitor.update_telemetry(|telemetry| telemetry.last_error = error_msg.to_string());
        }
    }

    async fn handle_viewer_ready(&mut self, parsed_msg: &Value, ws_sink: &mut PublisherSink) {
        if let Some(viewer_id) = parsed_msg.get("viewerId").and_then(|val| val.as_str()) {
            self.viewers.insert(viewer_id.to_string());
            let viewer_count = self.viewers.len();
            self.monitor.update_telemetry(|telemetry| telemetry.live_viewers = viewer_count);
            self.send_display_list(ws_sink, Some(viewer_id)).await;
        }
    }

    async fn handle_select_display(&mut self, parsed_msg: &Value, ws_sink: &mut PublisherSink) {
        let displays = list_display_rects();
        let requested = parsed_msg.get("displayIndex").and_then(|val| val.as_u64()).map(|idx| idx as usize);
        self.selected_display = requested.filter(|&idx| idx < displays.len());
        self.last_live_sent_at = Instant::now() - Duration::from_secs(5);
        self.send_display_list(ws_sink, None).await;
    }

    async fn handle_set_live_quality(&mut self, parsed_msg: &Value, ws_sink: &mut PublisherSink) {
        let requested = parsed_msg.get("quality").and_then(|val| val.as_str()).unwrap_or("hd");
        self.live_quality = LiveQualityPreset::from_str_lossy(requested);
        self.last_live_sent_at = Instant::now() - Duration::from_secs(5);
        self.send_display_list(ws_sink, None).await;
    }

    async fn handle_list_processes(&self, parsed_msg: &Value, ws_sink: &mut PublisherSink) {
        let request_id = parsed_msg
            .get("requestId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let include_cmdline = parsed_msg
            .get("includeCmdline")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let rules_handle = self.monitor.rules();
        let snapshot = tokio::task::spawn_blocking(move || {
            collect_process_list_snapshot(&rules_handle, include_cmdline)
        })
        .await;
        if let Ok((total_count, processes)) = snapshot {
            let payload = json!({
                "type": "process_list",
                "requestId": request_id,
                "capturedAt": now_ms(),
                "totalCount": total_count,
                "processes": processes,
            });
            let _ = send_json_message(ws_sink, &payload).await;
        }
    }

    fn handle_violation_warning(&self, parsed_msg: &Value) {
        let warning_id = parsed_msg
            .get("warningId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("warn-{}", now_ms()));
        let reason = parsed_msg
            .get("reason")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("监考老师发出违规警告，请立即停止违规操作并规范作答！")
            .to_string();
        let severity = parsed_msg
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("warning")
            .to_string();
        let proctor_name = parsed_msg
            .get("proctorName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("监考老师")
            .to_string();
        let issued_at = parsed_msg
            .get("issuedAt")
            .and_then(|v| v.as_i64())
            .unwrap_or_else(now_ms);
        let severe = severity == "severe";
        self.monitor.push_violation_warning(ViolationWarning {
            warning_id,
            reason,
            severity,
            proctor_name,
            issued_at,
            acknowledged: false,
        });
        crate::platform::play_warning_beep(severe);
    }
}

async fn handle_incoming_ws_message(
    message: Message,
    session: &mut PublisherSessionState<'_>,
    ws_sink: &mut PublisherSink,
    backoff_ms: &mut u64,
) -> bool {
    match message {
        Message::Ping(payload) => {
            let _ = ws_sink.send(Message::Pong(payload)).await;
            true
        }
        Message::Close(_) => false,
        Message::Text(text) => session.handle_server_text(&text, ws_sink, backoff_ms).await,
        _ => true,
    }
}

async fn flush_pending_warning_acks(
    pending_acks: &mut VecDeque<String>,
    ws_authed: bool,
    ws_sink: &mut PublisherSink,
) -> bool {
    if !ws_authed {
        return true;
    }
    while let Some(warning_id) = pending_acks.pop_front() {
        let ack_msg = json!({
            "type": "warning_ack",
            "warningId": warning_id,
            "acknowledgedAt": now_ms(),
        });
        if !send_json_message(ws_sink, &ack_msg).await {
            pending_acks.push_front(warning_id);
            return false;
        }
    }
    true
}

struct PublisherInputs {
    burst_rx: mpsc::UnboundedReceiver<BurstTrigger>,
    warning_ack_rx: mpsc::UnboundedReceiver<String>,
    stop_rx: watch::Receiver<bool>,
}

async fn run_connected_session(
    ws_stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    monitor: &ProctorMonitor,
    remote: RemoteSession,
    shot_buffer: &mut ShotBuffer,
    pending_warning_acks: &mut VecDeque<String>,
    inputs: &mut PublisherInputs,
    backoff_ms: &mut u64,
) {
    let PublisherInputs { burst_rx, warning_ack_rx, stop_rx } = inputs;
    let (mut ws_sink, mut ws_source) = ws_stream.split();
    let (auth_message, initial_sha) = build_auth_message(monitor, &remote);
    if !send_json_message(&mut ws_sink, &auth_message).await {
        return;
    }
    let mut session = PublisherSessionState::new(monitor.clone(), remote, shot_buffer, initial_sha);
    let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(5));
    let mut loop_tick = tokio::time::interval(Duration::from_millis(250));

    loop {
        if *stop_rx.borrow() || !monitor.is_running() {
            let _ = ws_sink.close().await;
            break;
        }
        tokio::select! {
            _ = stop_rx.changed() => { let _ = ws_sink.close().await; break; }
            // A closed channel should not keep the loop ready on every poll.
            Some(trigger) = burst_rx.recv() => session.enqueue_burst_trigger(trigger),
            Some(warning_id) = warning_ack_rx.recv() => {
                pending_warning_acks.push_back(warning_id);
                if !flush_pending_warning_acks(pending_warning_acks, session.ws_authed, &mut ws_sink).await {
                    break;
                }
            }
            _ = heartbeat_tick.tick() => { if !session.send_heartbeat(&mut ws_sink).await { break; } }
            _ = loop_tick.tick() => {
                if !flush_pending_warning_acks(pending_warning_acks, session.ws_authed, &mut ws_sink).await {
                    break;
                }
                if !session.handle_loop_tick(&mut ws_sink).await { break; }
            }
            maybe_msg = ws_source.next() => {
                let Some(Ok(message)) = maybe_msg else { break };
                if !handle_incoming_ws_message(message, &mut session, &mut ws_sink, backoff_ms).await {
                    break;
                }
                if !flush_pending_warning_acks(pending_warning_acks, session.ws_authed, &mut ws_sink).await {
                    break;
                }
            }
        }
    }
}

async fn wait_reconnect_backoff(backoff_ms: &mut u64, stop_rx: &mut watch::Receiver<bool>) -> bool {
    let delay_ms = *backoff_ms;
    *backoff_ms = (*backoff_ms * 2).min(30_000);
    tokio::select! {
        _ = stop_rx.changed() => false,
        _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => true,
    }
}

pub async fn run_publisher_loop(
    monitor: ProctorMonitor,
    burst_rx: mpsc::UnboundedReceiver<BurstTrigger>,
    warning_ack_rx: mpsc::UnboundedReceiver<String>,
    stop_rx: watch::Receiver<bool>,
) {
    let mut inputs = PublisherInputs { burst_rx, warning_ack_rx, stop_rx };
    let mut backoff_ms: u64 = 2000;
    let mut shot_buffer = ShotBuffer::new(String::new());
    let mut pending_warning_acks: VecDeque<String> = VecDeque::new();
    loop {
        if *inputs.stop_rx.borrow() || !monitor.is_running() {
            break;
        }
        let Some(remote) = monitor.get_remote() else { break };
        if shot_buffer.session_id != remote.id {
            pending_warning_acks.clear();
        }
        shot_buffer.reset_if_session_changed(&remote.id);
        let ws_url = monitor.get_deployment().websocket_url;
        let connect_result = tokio::select! {
            _ = inputs.stop_rx.changed() => break,
            res = tokio_tungstenite::connect_async(&ws_url) => res,
        };
        match connect_result {
            Ok((ws_stream, _)) => {
                run_connected_session(
                    ws_stream, &monitor, remote, &mut shot_buffer, &mut pending_warning_acks,
                    &mut inputs, &mut backoff_ms,
                )
                .await;
                monitor.update_telemetry(|telemetry| {
                    telemetry.ws_connected = false;
                    telemetry.live_viewers = 0;
                });
            }
            Err(err) => {
                monitor.update_telemetry(|telemetry| {
                    telemetry.ws_connected = false;
                    telemetry.live_viewers = 0;
                    telemetry.last_error = format!("WS 连接失败：{err}");
                });
            }
        }
        if *inputs.stop_rx.borrow() || !monitor.is_running() || !wait_reconnect_backoff(&mut backoff_ms, &mut inputs.stop_rx).await {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_job(session_id: &str, bytes: Vec<u8>) -> ShotJob {
        ShotJob {
            session_id: session_id.to_string(),
            seq: None,
            url: String::new(),
            event_id: None,
            burst_index: None,
            captured_at: 1000,
            jpeg: bytes.into(),
            error_retries: 0,
        }
    }

    #[test]
    fn in_flight_shot_is_retained_until_matching_ack_and_reuses_seq() {
        let mut buffer = ShotBuffer::new("sess-1".to_string());
        buffer.push_job(make_job("sess-1", vec![0xff, 0xd8, 1]), 8);
        buffer.push_job(make_job("sess-1", vec![0xff, 0xd8, 2]), 8);

        let next_seq = std::cell::Cell::new(0i64);
        let alloc = |_sid: &str| {
            let seq = next_seq.get();
            next_seq.set(seq + 1);
            Some((seq, "http://exam.local/".to_string()))
        };

        let first = buffer.prepare_in_flight(alloc).unwrap();
        assert_eq!(first.seq, Some(0));
        assert_eq!(first.url, "http://exam.local/");

        // Simulating disconnect & reconnect before ACK: prepare_in_flight must return the same shot & seq.
        let retried = buffer.prepare_in_flight(alloc).unwrap();
        assert_eq!(retried.seq, Some(0));
        assert_eq!(retried.jpeg, vec![0xff, 0xd8, 1]);
        assert_eq!(next_seq.get(), 1);

        // Wrong seq ACK must not remove in_flight_shot.
        assert!(!buffer.ack_in_flight(99));
        assert!(buffer.in_flight_shot.is_some());

        // Matching seq ACK clears in_flight_shot so next job is promoted.
        assert!(buffer.ack_in_flight(0));
        assert!(buffer.in_flight_shot.is_none());

        let second = buffer.prepare_in_flight(alloc).unwrap();
        assert_eq!(second.seq, Some(1));
        assert_eq!(second.jpeg, vec![0xff, 0xd8, 2]);
    }

    #[test]
    fn screenshot_error_retries_then_drops_stuck_shot() {
        let mut buffer = ShotBuffer::new("sess-1".to_string());
        buffer.push_job(make_job("sess-1", vec![1, 2, 3]), 8);
        let _ = buffer.prepare_in_flight(|_| Some((7, String::new())));

        assert!(!buffer.handle_in_flight_error(99));
        assert!(buffer.handle_in_flight_error(7));
        assert!(buffer.in_flight_shot.is_some());
        assert!(buffer.handle_in_flight_error(7));
        assert!(buffer.in_flight_shot.is_some());
        assert!(buffer.handle_in_flight_error(7));
        assert!(buffer.in_flight_shot.is_none());
    }

    #[test]
    fn live_frame_wire_layout_for_all_display_indices() {
        let jpeg = [0xff, 0xd8, 0xff, 0xd9];
        for index in (0..=i16::MAX as usize + 1).map(Some).chain([None, Some(usize::MAX)]) {
            let display = index.filter(|&i| i <= 32767).map_or(-1, |i| i as i16);
            let at = i64::MIN + 1 + i64::from(display);
            let wire = encode_binary_live_frame(index, at, &jpeg);
            assert_eq!(&wire[..4], b"LVF1");
            assert_eq!(&wire[4..6], &display.to_be_bytes());
            assert_eq!(&wire[6..8], &[0, 0]);
            assert_eq!(&wire[8..16], &at.to_be_bytes());
            assert_eq!(&wire[16..], &jpeg);
        }
    }

    #[test]
    fn allocation_failures_reconnects_and_wrong_acks_preserve_fifo() {
        for failures in 0..=5 {
            for retries in 0..=5 {
                let mut buffer = ShotBuffer::new("s".into());
                for id in 0..12 {
                    buffer.push_job(make_job("s", vec![id; 1024]), 8);
                }
                for id in 0..8 {
                    let seq = 90 + i64::from(id);
                    for _ in 0..failures {
                        assert!(buffer.prepare_in_flight(|_| None).is_none());
                    }
                    let first = buffer.prepare_in_flight(|_| Some((seq, String::new()))).unwrap();
                    assert_eq!(first.jpeg.as_ref(), &[id; 1024]);
                    let payload = first.jpeg.clone();
                    for _ in 0..retries {
                        buffer.reset_if_session_changed("s");
                        assert!(!buffer.ack_in_flight(seq - 1));
                        assert!(!buffer.handle_in_flight_error(seq + 1));
                        let retry = buffer.prepare_in_flight(|_| panic!("allocated twice")).unwrap();
                        assert_eq!(retry.seq, Some(seq));
                        assert_eq!(retry.jpeg.as_ptr(), payload.as_ptr());
                    }
                    assert!(buffer.ack_in_flight(seq));
                    assert!(!buffer.ack_in_flight(seq));
                }
                assert!(buffer.prepare_in_flight(|_| unreachable!()).is_none());
                buffer.push_job(make_job("s", vec![9]), 1);
                buffer.reset_if_session_changed("different");
                assert!(buffer.prepare_in_flight(|_| unreachable!()).is_none());
            }
        }
    }
}

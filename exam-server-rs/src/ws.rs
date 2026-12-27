mod outbox;
#[cfg(feature = "live-trace")]
mod trace;

use outbox::{FrameRx, FrameTx, frame_channel};
use axum::body::Bytes;
use crate::auth::{timing_safe_equal_str, verify_bearer_token};
use crate::config::now_ms;
use crate::db::DbPool;
use crate::integrity::{
    compute_integrity_proof, evaluate_checksum_with_baselines, normalize_sha256, ChunkChallenge,
    ClientReferenceStore,
};
use crate::policy::PolicyStore;
use axum::extract::ws::{
    CloseFrame as AxumCloseFrame, Message as AxumMessage, WebSocket as AxumWebSocket,
    WebSocketUpgrade,
};
use axum::extract::State;
use axum::response::Response;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use crate::http_api::random_b64url;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Semaphore};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message as TungsteniteMessage;
use tokio_tungstenite::WebSocketStream;

// Let sockets handling only control messages start small. Large frames grow as needed.
const INITIAL_BUFFER_BYTES: usize = 16 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(90);
const AUTH_TIMEOUT_SECS: u64 = 10;
const PING_INTERVAL_SECS: u64 = 30;
const VIEWER_TICKET_TTL_MS: i64 = 60_000;
const CHALLENGE_INTERVAL_MS: i64 = 60_000;
const CHALLENGE_TIMEOUT_MS: i64 = 30_000;
const MAX_SCREENSHOT_BYTES: usize = 4 * 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 5 * 1024 * 1024;
const VALID_INTERVALS: &[u64] = &[5, 10, 15, 30, 60];
pub const LIVE_FRAME_MAGIC: &[u8; 4] = b"LVF1";
pub const LIVE_FRAME_HEADER_LEN: usize = 16;
const CAP_BINARY_LIVE_FRAME: &str = "binary_live_frame";
const CAP_DEDUP_SHOT: &str = "dedup_shot";
const CAP_INTEGRITY_CHALLENGE: &str = "integrity_chunk_challenge";
const CAP_PROCESS_LIST: &str = "process_list";
const CAP_VIOLATION_WARNING: &str = "violation_warning";
const MAX_PENDING_WARNINGS_PER_SESSION: usize = 20;

enum InboundFrame {
    Text(String),
    Binary(Bytes),
    Ping(Vec<u8>),
    Ignore,
    Close,
}

fn is_live_payload(data: &[u8]) -> bool {
    data.len() > LIVE_FRAME_HEADER_LEN && data.starts_with(LIVE_FRAME_MAGIC)
}

enum OutboundFrame {
    Text(String),
    Binary(Bytes),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<(u16, &'static str)>),
}

#[derive(Debug, Clone)]
pub struct PublisherStatus {
    pub online: bool,
    pub last_heartbeat: Option<i64>,
    pub dedup_shot: bool,
    pub supports_process_list: bool,
    pub supports_violation_warning: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct WatcherInfo {
    #[serde(rename = "proctorId")]
    pub proctor_id: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    pub count: usize,
}

struct PendingShot {
    seq: i64,
    bytes: usize,
    url: String,
    captured_at: i64,
    event_id: Option<String>,
    burst_index: Option<i64>,
}

struct PublisherEntry {
    conn_id: u64,
    tx: FrameTx,
    last_heartbeat: i64,
    viewer_ids: HashSet<String>,
    pending_shot: Option<PendingShot>,
    last_display_list: Option<Value>,
    expected_sha256: Option<String>,
    integrity_nonce: String,
    tamper_flagged: bool,
    capabilities: HashSet<String>,
    pending_challenge: Option<(ChunkChallenge, i64)>,
    last_challenge_at: i64,
}

struct ViewerEntry {
    conn_id: u64,
    tx: FrameTx,
    session_id: String,
    proctor_id: String,
    proctor_name: String,
    capabilities: HashSet<String>,
}

struct TicketInfo {
    session_id: String,
    proctor_id: String,
    proctor_name: String,
    expires_at: i64,
}

struct AuthenticatedSessionRow {
    stored_sha256: Option<String>,
    stored_platform: Option<String>,
    stored_status: Option<String>,
    integrity_nonce: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientRole {
    Publisher,
    Viewer,
}

struct ConnectionAuth {
    role: ClientRole,
    bound_id: String,
}

#[derive(Default)]
struct HubState {
    publishers: HashMap<String, PublisherEntry>,
    viewers: HashMap<String, ViewerEntry>,
    viewer_tickets: HashMap<String, TicketInfo>,
    pending_process_requests: HashMap<String, (String, oneshot::Sender<Value>)>,
    cached_process_lists: HashMap<String, Value>,
    pending_warnings: HashMap<String, Vec<Value>>,
}

#[derive(Clone)]
pub struct WsHub {
    db: DbPool,
    policy_store: PolicyStore,
    screenshots_dir: PathBuf,
    reference_store: Arc<ClientReferenceStore>,
    admin_events_tx: tokio::sync::broadcast::Sender<String>,
    state: Arc<Mutex<HubState>>,
    shot_writers: Arc<Semaphore>,
    next_conn_id: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
}

fn send_json(outbound_tx: &FrameTx, payload: &Value) {
    outbound_tx.send(OutboundFrame::Text(payload.to_string()));
}

fn close_with(outbound_tx: &FrameTx, code: u16, reason: &'static str) {
    outbound_tx.send(OutboundFrame::Close(Some((code, reason))));
}

fn reject_connection(
    outbound_tx: &FrameTx,
    error_message: &str,
    close_code: u16,
    close_reason: &'static str,
) {
    send_json(outbound_tx, &json!({ "type": "error", "error": error_message }));
    close_with(outbound_tx, close_code, close_reason);
}

fn send_screenshot_error(
    outbound_tx: &FrameTx,
    seq: Value,
    message: impl Into<String>,
) {
    send_json(
        outbound_tx,
        &json!({
            "type": "screenshot_error",
            "seq": seq,
            "error": message.into(),
        }),
    );
}

fn safe_session_id(id: &str) -> bool {
    (8..=100).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn build_capture_policy(policy_store: &PolicyStore) -> Value {
    let policy = policy_store.get_all();
    let interval = if VALID_INTERVALS.contains(&policy.screenshot_interval_seconds) {
        policy.screenshot_interval_seconds
    } else {
        15
    };
    let switch_interval = if (1..=60).contains(&policy.switch_interval) {
        policy.switch_interval
    } else {
        2
    };
    let switch_count = if (1..=30).contains(&policy.switch_count) {
        policy.switch_count
    } else {
        3
    };
    json!({
        "type": "capture_policy",
        "interval": interval,
        "switchInterval": switch_interval,
        "switchCount": switch_count,
        "rulesVersion": policy.rules_version,
    })
}

fn parse_capabilities(parsed: &Value) -> HashSet<String> {
    parsed
        .get("capabilities")
        .and_then(|val| val.as_array())
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(|s| s.trim().to_string()))
        .filter(|cap| !cap.is_empty())
        .collect()
}

pub fn parse_binary_live_frame(payload: &[u8]) -> Option<(Option<i16>, i64, &[u8])> {
    if !is_live_payload(payload) {
        return None;
    }
    let jpeg = &payload[LIVE_FRAME_HEADER_LEN..];
    if jpeg.len() < 2 || jpeg[0] != 0xff || jpeg[1] != 0xd8 {
        return None;
    }
    let raw_display = i16::from_be_bytes([payload[4], payload[5]]);
    let display_index = (raw_display >= 0).then_some(raw_display);
    let captured_at = i64::from_be_bytes(payload[8..16].try_into().ok()?);
    Some((display_index, captured_at, jpeg))
}

fn send_chunk_challenge(outbound_tx: &FrameTx, challenge: &ChunkChallenge) {
    send_json(
        outbound_tx,
        &json!({
            "type": "integrity_challenge",
            "challengeId": challenge.challenge_id,
            "offset": challenge.offset,
            "len": challenge.len,
            "nonce": challenge.nonce,
        }),
    );
}

fn tungstenite_to_inbound(message: TungsteniteMessage) -> InboundFrame {
    match message {
        TungsteniteMessage::Text(text) => InboundFrame::Text(text.to_string()),
        TungsteniteMessage::Binary(bytes) => InboundFrame::Binary(bytes),
        TungsteniteMessage::Ping(payload) => InboundFrame::Ping(payload.to_vec()),
        TungsteniteMessage::Pong(_) | TungsteniteMessage::Frame(_) => InboundFrame::Ignore,
        TungsteniteMessage::Close(_) => InboundFrame::Close,
    }
}

fn outbound_to_tungstenite(frame: OutboundFrame) -> TungsteniteMessage {
    match frame {
        OutboundFrame::Text(text) => TungsteniteMessage::Text(text.into()),
        OutboundFrame::Binary(bytes) => TungsteniteMessage::Binary(bytes),
        OutboundFrame::Ping(payload) => TungsteniteMessage::Ping(payload.into()),
        OutboundFrame::Pong(payload) => TungsteniteMessage::Pong(payload.into()),
        OutboundFrame::Close(Some((code, reason))) => TungsteniteMessage::Close(Some(CloseFrame {
            code: CloseCode::Library(code),
            reason: reason.into(),
        })),
        OutboundFrame::Close(None) => TungsteniteMessage::Close(None),
    }
}

fn axum_to_inbound(message: AxumMessage) -> InboundFrame {
    match message {
        AxumMessage::Text(text) => InboundFrame::Text(text.to_string()),
        AxumMessage::Binary(bytes) => InboundFrame::Binary(bytes),
        AxumMessage::Ping(payload) => InboundFrame::Ping(payload.to_vec()),
        AxumMessage::Pong(_) => InboundFrame::Ignore,
        AxumMessage::Close(_) => InboundFrame::Close,
    }
}

fn outbound_to_axum(frame: OutboundFrame) -> AxumMessage {
    match frame {
        OutboundFrame::Text(text) => AxumMessage::Text(text.into()),
        OutboundFrame::Binary(bytes) => AxumMessage::Binary(bytes),
        OutboundFrame::Ping(payload) => AxumMessage::Ping(payload.into()),
        OutboundFrame::Pong(payload) => AxumMessage::Pong(payload.into()),
        OutboundFrame::Close(Some((code, reason))) => AxumMessage::Close(Some(AxumCloseFrame {
            code,
            reason: reason.into(),
        })),
        OutboundFrame::Close(None) => AxumMessage::Close(None),
    }
}

fn spawn_frame_writer<S, M, E, F>(
    mut ws_sink: S,
    mut outbound_rx: FrameRx,
    map_frame: F,
) -> tokio::task::JoinHandle<()>
where
    S: futures_util::Sink<M, Error = E> + Unpin + Send + 'static,
    M: Send + 'static,
    F: Fn(OutboundFrame) -> M + Send + 'static,
{
    tokio::spawn(async move {
        while let Some(frame) = outbound_rx.recv().await {
            let is_close = matches!(frame, OutboundFrame::Close(_));
            #[cfg(feature = "live-trace")]
            let stamp = trace::stamp(&frame);
            #[cfg(feature = "live-trace")]
            outbound_rx.trace_write("write", stamp);
            let sent = tokio::time::timeout(WRITE_TIMEOUT, ws_sink.send(map_frame(frame))).await;
            #[cfg(feature = "live-trace")]
            outbound_rx.trace_write(match &sent {
                Ok(Ok(())) => "sent",
                Ok(Err(_)) => "write_error",
                Err(_) => "write_timeout",
            }, stamp);
            if !matches!(sent, Ok(Ok(()))) || is_close {
                break;
            }
        }
    })
}

pub async fn axum_ws_handler(ws: WebSocketUpgrade, State(ws_hub): State<WsHub>) -> Response {
    ws.read_buffer_size(INITIAL_BUFFER_BYTES)
        .write_buffer_size(INITIAL_BUFFER_BYTES)
        .max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| ws_hub.handle_axum_socket(socket))
}

fn forward_to_session_viewers(
    viewers: &HashMap<String, ViewerEntry>,
    session_id: &str,
    message: &Value,
    require_target_viewer: bool,
) {
    let forward = |viewer: &ViewerEntry| {
        if message["type"] == "live_frame" {
            viewer.tx.send_live(OutboundFrame::Text(message.to_string()));
        } else {
            send_json(&viewer.tx, message);
        }
    };
    if let Some(viewer_id) = message.get("viewerId").and_then(|val| val.as_str()) {
        if let Some(target_viewer) = viewers.get(viewer_id)
            && target_viewer.session_id == session_id
        {
            forward(target_viewer);
        }
        return;
    }
    if require_target_viewer {
        return;
    }
    for viewer_entry in viewers.values() {
        if viewer_entry.session_id == session_id {
            forward(viewer_entry);
        }
    }
}

fn validate_screenshot_frame(data: &[u8], pending: &PendingShot) -> Result<(), String> {
    if data.len() != pending.bytes {
        return Err(format!(
            "截图字节数不匹配：期望 {}，实际 {}",
            pending.bytes,
            data.len()
        ));
    }
    if data.len() < 2 || data[0] != 0xff || data[1] != 0xd8 {
        return Err("截图不是有效的 JPEG 数据".to_string());
    }
    Ok(())
}

impl WsHub {
    #[allow(clippy::too_many_arguments)]
    pub async fn bind(
        db: DbPool,
        policy_store: PolicyStore,
        screenshots_dir: PathBuf,
        reference_store: Arc<ClientReferenceStore>,
        admin_events_tx: tokio::sync::broadcast::Sender<String>,
        host: &str,
        port: u16,
    ) -> Result<(Self, u16), String> {
        #[cfg(feature = "live-trace")]
        trace::start(host)?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let hub = Self {
            db,
            policy_store,
            screenshots_dir,
            reference_store,
            admin_events_tx,
            state: Arc::new(Mutex::new(HubState::default())),
            shot_writers: Arc::new(Semaphore::new(12)),
            next_conn_id: Arc::new(AtomicU64::new(1)),
            shutdown_tx,
        };
        let actual_port = if port > 0 {
            let listener = TcpListener::bind((host, port))
                .await
                .map_err(|err| format!("Failed to bind WS server on {host}:{port}: {err}"))?;
            let bound_port = listener
                .local_addr()
                .map_err(|err| format!("Failed to get WS local_addr: {err}"))?
                .port();
            hub.spawn_accept_loop(listener, shutdown_rx.clone());
            bound_port
        } else {
            0
        };
        hub.spawn_ping_loop(shutdown_rx);
        Ok((hub, actual_port))
    }

    fn spawn_accept_loop(&self, listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
        let hub_accept = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => match accepted {
                        Ok((tcp_stream, _addr)) => {
                            let hub_conn = hub_accept.clone();
                            let conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                hub_conn.handle_connection(tcp_stream, conn_shutdown).await;
                            });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                    }
                }
            }
        });
    }

    fn spawn_ping_loop(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let hub_ping = self.clone();
        tokio::spawn(async move {
            let mut ping_interval = tokio::time::interval(Duration::from_secs(PING_INTERVAL_SECS));
            ping_interval.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = ping_interval.tick() => {
                        let now = now_ms();
                        let mut hub_state = hub_ping.state.lock().expect("ws hub mutex poisoned");
                        hub_state.viewer_tickets.retain(|_, info| info.expires_at >= now);
                        for publisher in hub_state.publishers.values() {
                            publisher.tx.send(OutboundFrame::Ping(Vec::new()));
                        }
                        for viewer in hub_state.viewers.values() {
                            viewer.tx.send(OutboundFrame::Ping(Vec::new()));
                        }
                    }
                }
            }
        });
    }

    pub fn get_publisher_status(&self, session_id: &str) -> PublisherStatus {
        let hub_state = self.state.lock().expect("ws hub mutex poisoned");
        match hub_state.publishers.get(session_id) {
            Some(entry) => PublisherStatus {
                online: true,
                last_heartbeat: Some(entry.last_heartbeat),
                dedup_shot: entry.capabilities.contains(CAP_DEDUP_SHOT),
                supports_process_list: entry.capabilities.contains(CAP_PROCESS_LIST),
                supports_violation_warning: entry.capabilities.contains(CAP_VIOLATION_WARNING),
            },
            None => PublisherStatus {
                online: false,
                last_heartbeat: None,
                dedup_shot: false,
                supports_process_list: false,
                supports_violation_warning: false,
            },
        }
    }

    pub fn get_session_watchers(&self, session_id: &str) -> Vec<WatcherInfo> {
        self.group_watchers(Some(session_id)).remove(session_id).unwrap_or_default()
    }

    pub fn get_all_watchers(&self) -> HashMap<String, Vec<WatcherInfo>> {
        self.group_watchers(None)
    }

    fn group_watchers(&self, session: Option<&str>) -> HashMap<String, Vec<WatcherInfo>> {
        let hub_state = self.state.lock().expect("ws hub mutex poisoned");
        let mut grouped: HashMap<String, HashMap<String, WatcherInfo>> = HashMap::new();
        for viewer in hub_state.viewers.values() {
            if session.is_some_and(|id| id != viewer.session_id) {
                continue;
            }
            let session_map = grouped.entry(viewer.session_id.clone()).or_default();
            let entry = session_map
                .entry(viewer.proctor_id.clone())
                .or_insert_with(|| WatcherInfo {
                    proctor_id: viewer.proctor_id.clone(),
                    display_name: viewer.proctor_name.clone(),
                    count: 0,
                });
            entry.count += 1;
        }
        drop(hub_state);
        grouped
            .into_iter()
            .map(|(session_id, proctors)| {
                let mut list: Vec<WatcherInfo> = proctors.into_values().collect();
                list.sort_by(|a, b| a.display_name.cmp(&b.display_name).then(a.proctor_id.cmp(&b.proctor_id)));
                (session_id, list)
            })
            .collect()
    }

    pub fn get_proctor_watching_sessions(&self) -> HashMap<String, Vec<String>> {
        let hub_state = self.state.lock().expect("ws hub mutex poisoned");
        let mut map: HashMap<String, HashSet<String>> = HashMap::new();
        for viewer in hub_state.viewers.values() {
            map.entry(viewer.proctor_id.clone())
                .or_default()
                .insert(viewer.session_id.clone());
        }
        map.into_iter()
            .map(|(proctor_id, sessions)| {
                let mut list: Vec<String> = sessions.into_iter().collect();
                list.sort();
                (proctor_id, list)
            })
            .collect()
    }

    pub fn online_session_ids(&self) -> HashSet<String> {
        let hub_state = self.state.lock().expect("ws hub mutex poisoned");
        hub_state.publishers.keys().cloned().collect()
    }

    pub fn get_cached_process_list(&self, session_id: &str) -> Option<Value> {
        let hub_state = self.state.lock().expect("ws hub mutex poisoned");
        hub_state.cached_process_lists.get(session_id).cloned()
    }

    pub async fn request_process_list(
        &self,
        session_id: &str,
        include_cmdline: bool,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let request_id = format!("proc-{}", random_b64url(12));
        let (resp_tx, resp_rx) = oneshot::channel::<Value>();
        {
            let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
            let Some(publisher) = hub_state.publishers.get(session_id) else {
                return Err("考生端当前离线，无法实时获取进程列表".to_string());
            };
            let publisher_tx = publisher.tx.clone();
            hub_state
                .pending_process_requests
                .insert(request_id.clone(), (session_id.to_string(), resp_tx));
            send_json(
                &publisher_tx,
                &json!({
                    "type": "list_processes",
                    "requestId": request_id,
                    "includeCmdline": include_cmdline,
                }),
            );
        }
        match tokio::time::timeout(Duration::from_millis(timeout_ms), resp_rx).await {
            Ok(Ok(snapshot)) => Ok(snapshot),
            Ok(Err(_)) => {
                self.state
                    .lock()
                    .expect("ws hub mutex poisoned")
                    .pending_process_requests
                    .remove(&request_id);
                Err("考生端连接中断，获取进程列表失败".to_string())
            }
            Err(_) => {
                self.state
                    .lock()
                    .expect("ws hub mutex poisoned")
                    .pending_process_requests
                    .remove(&request_id);
                Err("获取考生端进程列表超时（旧版客户端可能暂不支持此功能）".to_string())
            }
        }
    }

    pub fn send_violation_warning(&self, session_id: &str, warning_payload: Value) -> bool {
        let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
        if let Some(publisher) = hub_state.publishers.get(session_id) {
            send_json(&publisher.tx, &warning_payload);
            return true;
        }
        let queue = hub_state
            .pending_warnings
            .entry(session_id.to_string())
            .or_default();
        if queue.len() >= MAX_PENDING_WARNINGS_PER_SESSION {
            queue.remove(0);
        }
        queue.push(warning_payload);
        false
    }

    pub fn disconnect_session(&self, session_id: &str) {
        let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
        if let Some(publisher) = hub_state.publishers.remove(session_id) {
            close_with(&publisher.tx, 4004, "session deleted");
        }
        let viewer_ids: Vec<String> = hub_state
            .viewers
            .iter()
            .filter(|(_, viewer)| viewer.session_id == session_id)
            .map(|(viewer_id, _)| viewer_id.clone())
            .collect();
        for viewer_id in viewer_ids {
            if let Some(viewer) = hub_state.viewers.remove(&viewer_id) {
                close_with(&viewer.tx, 4004, "session deleted");
            }
        }
        hub_state.viewer_tickets.retain(|_, ticket| ticket.session_id != session_id);
        hub_state.pending_process_requests.retain(|_, (sid, _)| sid != session_id);
        hub_state.cached_process_lists.remove(session_id);
        hub_state.pending_warnings.remove(session_id);
    }

    pub fn disconnect_all_sessions(&self) {
        let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
        for (_, publisher) in hub_state.publishers.drain() {
            close_with(&publisher.tx, 4004, "data cleared");
        }
        for (_, viewer) in hub_state.viewers.drain() {
            close_with(&viewer.tx, 4004, "data cleared");
        }
        hub_state.viewer_tickets.clear();
        hub_state.pending_process_requests.clear();
        hub_state.cached_process_lists.clear();
        hub_state.pending_warnings.clear();
    }

    pub fn issue_viewer_ticket(&self, session_id: &str) -> String {
        self.issue_viewer_ticket_for_proctor(session_id, "admin", "主管理员")
    }

    pub fn issue_viewer_ticket_for_proctor(
        &self,
        session_id: &str,
        proctor_id: &str,
        proctor_name: &str,
    ) -> String {
        let ticket = random_b64url(24);
        let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
        hub_state.viewer_tickets.insert(
            ticket.clone(),
            TicketInfo {
                session_id: session_id.to_string(),
                proctor_id: proctor_id.to_string(),
                proctor_name: proctor_name.to_string(),
                expires_at: now_ms() + VIEWER_TICKET_TTL_MS,
            },
        );
        ticket
    }

    pub fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
        for (_, publisher) in hub_state.publishers.drain() {
            publisher.tx.send(OutboundFrame::Close(None));
        }
        for (_, viewer) in hub_state.viewers.drain() {
            viewer.tx.send(OutboundFrame::Close(None));
        }
    }

    fn record_tamper_event(&self, session_id: &str, event_prefix: &str, detail: &str, now: i64) {
        let event_id = format!("{event_prefix}-{}", random_b64url(12));
        self.db.with_conn(|conn| {
            let _ = conn.execute(
                "UPDATE sessions SET checksum_status = 'tampered', last_event_at = ?1 WHERE id = ?2",
                rusqlite::params![now, session_id],
            );
            let _ = conn.execute(
                "INSERT OR IGNORE INTO events (
                    id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
                 ) VALUES (?1, ?2, '', ?3, 'checksum_mismatch', '检测到考生端被篡改/校验异常', 'warning', ?4, '', 0, ?3)",
                rusqlite::params![event_id, session_id, now, detail],
            );
        });
        let _ = self.admin_events_tx.send(
            json!({
                "kind": "events_updated",
                "sessionId": session_id,
                "hasAlert": true,
                "at": now,
            })
            .to_string(),
        );
    }

    fn query_verified_publisher_session(
        &self,
        session_id: &str,
        token: &str,
    ) -> Option<AuthenticatedSessionRow> {
        self.db.with_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT token_hash, ended_at, client_sha256, client_platform, checksum_status, integrity_nonce
                     FROM sessions WHERE id = ?1",
                    [session_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<i64>>(1)?,
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, Option<String>>(4)?,
                            row.get::<_, Option<String>>(5)?,
                        ))
                    },
                )
                .ok()?;
            let (token_hash, ended_at, stored_sha256, stored_platform, stored_status, integrity_nonce) = row;
            if ended_at.is_some() || !verify_bearer_token(Some(&format!("Bearer {token}")), &token_hash) {
                return None;
            }
            Some(AuthenticatedSessionRow {
                stored_sha256,
                stored_platform,
                stored_status,
                integrity_nonce: integrity_nonce.unwrap_or_default(),
            })
        })
    }

    fn detect_auth_tamper(
        stored_sha_norm: Option<&str>,
        ws_sha: Option<&str>,
        ws_proof: &str,
        integrity_nonce: &str,
        session_id: &str,
    ) -> Option<String> {
        if let (Some(stored_hash), Some(ws_hash)) = (stored_sha_norm, ws_sha)
            && stored_hash != ws_hash
        {
            return Some(format!(
                "WebSocket 推流上报的客户端 SHA-256 ({ws_hash}) 与创建会话时 ({stored_hash}) 不一致，疑似会话令牌被盗用或客户端被替换"
            ));
        }
        if !ws_proof.is_empty()
            && let Some(check_hash) = ws_sha.or(stored_sha_norm)
        {
            let expected_proof = compute_integrity_proof(check_hash, integrity_nonce, session_id);
            if !expected_proof.is_empty() && !timing_safe_equal_str(ws_proof, &expected_proof) {
                return Some(
                    "WebSocket 推流动态校验和证明 (integrityProof) 验证失败，疑似考生端被篡改或伪造上报"
                        .to_string(),
                );
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn register_authenticated_publisher(
        &self,
        session_id: &str,
        conn_id: u64,
        outbound_tx: &FrameTx,
        expected_sha256: Option<String>,
        integrity_nonce: String,
        tamper_flagged: bool,
        capabilities: HashSet<String>,
        now: i64,
    ) {
        let capture_policy = build_capture_policy(&self.policy_store);
        let initial_challenge = if capabilities.contains(CAP_INTEGRITY_CHALLENGE) {
            expected_sha256
                .as_deref()
                .and_then(|sha| self.reference_store.issue_challenge(sha, session_id))
        } else {
            None
        };
        let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
        if let Some(existing) = hub_state.publishers.remove(session_id) {
            close_with(&existing.tx, 4000, "replaced");
        }
        let pending_challenge = initial_challenge.as_ref().map(|c| (c.clone(), now));
        hub_state.publishers.insert(
            session_id.to_string(),
            PublisherEntry {
                conn_id,
                tx: outbound_tx.clone(),
                last_heartbeat: now,
                viewer_ids: HashSet::new(),
                pending_shot: None,
                last_display_list: None,
                expected_sha256,
                integrity_nonce,
                tamper_flagged,
                capabilities,
                pending_challenge,
                last_challenge_at: if initial_challenge.is_some() { now } else { 0 },
            },
        );
        send_json(
            outbound_tx,
            &json!({
                "type": "auth_ok",
                "capabilities": [
                    CAP_BINARY_LIVE_FRAME,
                    CAP_DEDUP_SHOT,
                    CAP_INTEGRITY_CHALLENGE,
                    CAP_PROCESS_LIST,
                    CAP_VIOLATION_WARNING,
                ],
            }),
        );
        send_json(outbound_tx, &capture_policy);
        if let Some(ref challenge) = initial_challenge {
            send_chunk_challenge(outbound_tx, challenge);
        }
        if let Some(queued_warnings) = hub_state.pending_warnings.remove(session_id) {
            for warning_msg in queued_warnings {
                send_json(outbound_tx, &warning_msg);
            }
        }
        let HubState { publishers, viewers, .. } = &mut *hub_state;
        let publisher = publishers.get_mut(session_id).expect("publisher just registered");
        for (viewer_id, viewer_entry) in viewers.iter() {
            if viewer_entry.session_id == session_id {
                publisher.viewer_ids.insert(viewer_id.clone());
                viewer_entry.tx.finish_live();
                send_json(&viewer_entry.tx, &json!({ "type": "publisher_online" }));
                send_json(outbound_tx, &json!({ "type": "viewer_ready", "viewerId": viewer_id }));
            }
        }
        let _ = self.admin_events_tx.send(
            json!({ "kind": "publisher_online", "sessionId": session_id, "at": now }).to_string(),
        );
    }

    fn is_publisher_checksum_enforced_reject(
        &self,
        effective_sha: Option<&str>,
        stored_platform: Option<&str>,
        stored_status: Option<&str>,
    ) -> bool {
        let policy = self.policy_store.get_all();
        let baselines = self.db.list_checksum_baselines();
        let (checksum_status, baseline_active) = evaluate_checksum_with_baselines(
            effective_sha, stored_platform, stored_status,
            &policy.checksum_mode, policy.auto_checksum, &policy.allowed_client_checksums, &baselines,
        );
        policy.checksum_mode == "enforce" && baseline_active && checksum_status != "verified"
    }

    fn authenticate_publisher(
        &self,
        parsed: &Value,
        conn_id: u64,
        outbound_tx: &FrameTx,
    ) -> Option<ConnectionAuth> {
        let session_id = parsed.get("sessionId").and_then(|val| val.as_str()).unwrap_or("");
        let token = parsed.get("token").and_then(|val| val.as_str()).unwrap_or("");
        if !safe_session_id(session_id) {
            reject_connection(outbound_tx, "会话编号无效", 4003, "invalid session");
            return None;
        }
        let Some(mut row) = self.query_verified_publisher_session(session_id, token) else {
            reject_connection(outbound_tx, "推流认证失败或会话已结束", 4003, "unauthorized");
            return None;
        };
        let ws_sha = parsed.get("clientSha256").and_then(|val| val.as_str()).and_then(normalize_sha256);
        let ws_proof = parsed.get("integrityProof").and_then(|val| val.as_str()).map(str::trim).unwrap_or("");
        let stored_sha_norm = row.stored_sha256.as_deref().and_then(normalize_sha256);
        let now = now_ms();
        if let Some(detail) = Self::detect_auth_tamper(
            stored_sha_norm.as_deref(), ws_sha.as_deref(), ws_proof, &row.integrity_nonce, session_id,
        ) {
            row.stored_status = Some("tampered".to_string());
            self.record_tamper_event(session_id, "chk-ws", &detail, now);
        }
        if self.is_publisher_checksum_enforced_reject(
            ws_sha.as_deref().or(stored_sha_norm.as_deref()),
            row.stored_platform.as_deref(), row.stored_status.as_deref(),
        ) {
            reject_connection(outbound_tx, "检测到客户端校验和不匹配，推流已被拒绝", 4003, "checksum mismatch");
            return None;
        }
        let is_tampered = row.stored_status.as_deref() == Some("tampered");
        let capabilities = parse_capabilities(parsed);
        self.register_authenticated_publisher(
            session_id,
            conn_id,
            outbound_tx,
            stored_sha_norm.or(ws_sha),
            row.integrity_nonce,
            is_tampered,
            capabilities,
            now,
        );
        Some(ConnectionAuth { role: ClientRole::Publisher, bound_id: session_id.to_string() })
    }

    fn authenticate_viewer(
        &self,
        parsed: &Value,
        conn_id: u64,
        outbound_tx: &FrameTx,
    ) -> Option<ConnectionAuth> {
        let session_id = parsed.get("sessionId").and_then(|val| val.as_str()).unwrap_or("");
        let ticket = parsed.get("ticket").and_then(|val| val.as_str()).unwrap_or("");
        let capabilities = parse_capabilities(parsed);
        let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
        let ticket_info = hub_state
            .viewer_tickets
            .remove(ticket)
            .filter(|info| info.session_id == session_id && info.expires_at >= now_ms());
        let Some(ticket_info) = ticket_info else {
            reject_connection(outbound_tx, "观看票据无效或已过期", 4003, "invalid ticket");
            return None;
        };
        let viewer_id = random_b64url(12);
        #[cfg(feature = "live-trace")]
        outbound_tx.trace_viewer(&viewer_id);
        hub_state.viewers.insert(
            viewer_id.clone(),
            ViewerEntry {
                conn_id,
                tx: outbound_tx.clone(),
                session_id: session_id.to_string(),
                proctor_id: ticket_info.proctor_id,
                proctor_name: ticket_info.proctor_name,
                capabilities,
            },
        );
        send_json(
            outbound_tx,
            &json!({
                "type": "auth_ok",
                "viewerId": viewer_id,
                "capabilities": [CAP_BINARY_LIVE_FRAME],
            }),
        );
        if let Some(publisher_entry) = hub_state.publishers.get_mut(session_id) {
            publisher_entry.viewer_ids.insert(viewer_id.clone());
            send_json(&publisher_entry.tx, &json!({ "type": "viewer_ready", "viewerId": viewer_id }));
            if let Some(display_list) = &publisher_entry.last_display_list {
                send_json(outbound_tx, display_list);
            }
        } else {
            send_json(outbound_tx, &json!({ "type": "publisher_offline" }));
        }
        let _ = self.admin_events_tx.send(
            json!({
                "kind": "watchers_updated",
                "sessionId": session_id,
                "at": now_ms(),
            })
            .to_string(),
        );
        Some(ConnectionAuth { role: ClientRole::Viewer, bound_id: viewer_id })
    }

    fn authenticate_text_message(
        &self,
        text_payload: &str,
        conn_id: u64,
        outbound_tx: &FrameTx,
    ) -> Option<ConnectionAuth> {
        let Ok(parsed) = serde_json::from_str::<Value>(text_payload) else {
            reject_connection(outbound_tx, "认证消息格式无效", 4002, "invalid json");
            return None;
        };
        if parsed.get("type").and_then(|val| val.as_str()) != Some("auth") {
            reject_connection(outbound_tx, "请先发送认证消息", 4002, "auth required");
            return None;
        }
        match parsed.get("role").and_then(|val| val.as_str()).unwrap_or("") {
            "publisher" => self.authenticate_publisher(&parsed, conn_id, outbound_tx),
            "viewer" => self.authenticate_viewer(&parsed, conn_id, outbound_tx),
            _ => {
                reject_connection(outbound_tx, "未知角色", 4003, "invalid role");
                None
            }
        }
    }

    fn dispatch_authenticated_text(&self, auth: &ConnectionAuth, conn_id: u64, text_payload: &str) {
        let Ok(parsed) = serde_json::from_str::<Value>(text_payload) else {
            return;
        };
        if !parsed.is_object() {
            return;
        }
        match auth.role {
            ClientRole::Publisher => self.handle_publisher_json(&auth.bound_id, conn_id, &parsed),
            ClientRole::Viewer => self.handle_viewer_json(&auth.bound_id, conn_id, &parsed),
        }
    }

    fn cleanup_disconnected_publisher(&self, hub_state: &mut HubState, session_id: &str, conn_id: u64) {
        if !hub_state.publishers.get(session_id).is_some_and(|entry| entry.conn_id == conn_id) {
            return;
        }
        hub_state.publishers.remove(session_id);
        hub_state.pending_process_requests.retain(|_, (sid, _)| sid != session_id);
        for viewer in hub_state.viewers.values() {
            if viewer.session_id == session_id {
                viewer.tx.finish_live();
                send_json(&viewer.tx, &json!({ "type": "publisher_offline" }));
            }
        }
        let _ = self.admin_events_tx.send(
            json!({ "kind": "publisher_offline", "sessionId": session_id, "at": now_ms() }).to_string(),
        );
    }

    fn cleanup_disconnected_viewer(&self, hub_state: &mut HubState, viewer_id: &str, conn_id: u64) {
        if !hub_state.viewers.get(viewer_id).is_some_and(|entry| entry.conn_id == conn_id) {
            return;
        }
        if let Some(removed) = hub_state.viewers.remove(viewer_id) {
            if let Some(publisher) = hub_state.publishers.get_mut(&removed.session_id) {
                publisher.viewer_ids.remove(viewer_id);
                send_json(&publisher.tx, &json!({ "type": "viewer_left", "viewerId": viewer_id }));
            }
            let _ = self.admin_events_tx.send(
                json!({
                    "kind": "watchers_updated",
                    "sessionId": removed.session_id,
                    "at": now_ms(),
                })
                .to_string(),
            );
        }
    }

    fn cleanup_disconnected_client(&self, auth: Option<ConnectionAuth>, conn_id: u64) {
        let Some(auth) = auth else { return };
        let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
        match auth.role {
            ClientRole::Publisher => self.cleanup_disconnected_publisher(&mut hub_state, &auth.bound_id, conn_id),
            ClientRole::Viewer => self.cleanup_disconnected_viewer(&mut hub_state, &auth.bound_id, conn_id),
        }
    }

    async fn accept_ws_stream(stream: TcpStream) -> Option<WebSocketStream<TcpStream>> {
        let mut ws_config = WebSocketConfig::default();
        ws_config.read_buffer_size = INITIAL_BUFFER_BYTES;
        ws_config.write_buffer_size = INITIAL_BUFFER_BYTES;
        ws_config.max_message_size = Some(MAX_WS_FRAME_BYTES);
        ws_config.max_frame_size = Some(MAX_WS_FRAME_BYTES);
        tokio_tungstenite::accept_async_with_config(stream, Some(ws_config)).await.ok()
    }

    async fn handle_connection(self, stream: TcpStream, shutdown_rx: watch::Receiver<bool>) {
        let Some(ws_stream) = Self::accept_ws_stream(stream).await else { return };
        let (ws_sink, ws_source) = ws_stream.split();
        let (outbound_tx, outbound_rx) = frame_channel();
        let writer_handle = spawn_frame_writer(ws_sink, outbound_rx, outbound_to_tungstenite);
        let inbound_stream = ws_source.map(|res| res.map(tungstenite_to_inbound));
        self.drive_connection(inbound_stream, outbound_tx, writer_handle, shutdown_rx)
            .await;
    }

    pub async fn handle_axum_socket(self, socket: AxumWebSocket) {
        let shutdown_rx = self.shutdown_tx.subscribe();
        let (ws_sink, ws_source) = socket.split();
        let (outbound_tx, outbound_rx) = frame_channel();
        let writer_handle = spawn_frame_writer(ws_sink, outbound_rx, outbound_to_axum);
        let inbound_stream = ws_source.map(|res| res.map(axum_to_inbound));
        self.drive_connection(inbound_stream, outbound_tx, writer_handle, shutdown_rx)
            .await;
    }

    async fn drive_connection<S, E>(
        self,
        ws_source: S,
        outbound_tx: FrameTx,
        mut writer_handle: tokio::task::JoinHandle<()>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) where
        S: StreamExt<Item = Result<InboundFrame, E>> + Unpin,
    {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let mut auth: Option<ConnectionAuth> = None;
        let auth_deadline = tokio::time::sleep(Duration::from_secs(AUTH_TIMEOUT_SECS));
        tokio::pin!(auth_deadline);
        let mut ws_source = std::pin::pin!(ws_source.peekable());

        loop {
            let incoming = tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = &mut auth_deadline, if auth.is_none() => {
                    reject_connection(&outbound_tx, "认证超时", 4001, "auth timeout");
                    break;
                }
                _ = &mut writer_handle => {
                    self.cleanup_disconnected_client(auth, conn_id);
                    return;
                }
                msg = ws_source.next() => msg,
            };
            let Some(Ok(frame)) = incoming else { break };
            match frame {
                InboundFrame::Ping(payload) => outbound_tx.send(OutboundFrame::Pong(payload)),
                InboundFrame::Ignore => {}
                InboundFrame::Close => break,
                InboundFrame::Text(text) => {
                    if let Some(client) = &auth {
                        self.dispatch_authenticated_text(client, conn_id, &text);
                    } else {
                        auth = self.authenticate_text_message(&text, conn_id, &outbound_tx);
                        if auth.is_none() {
                            break;
                        }
                    }
                }
                InboundFrame::Binary(data) => {
                    let Some(client) = &auth else {
                        close_with(&outbound_tx, 4002, "expected auth json");
                        break;
                    };
                    if client.role != ClientRole::Publisher {
                        continue;
                    }
                    let sid = &client.bound_id;
                    if is_live_payload(&data) {
                        self.handle_binary_live_frame(sid, conn_id, &data);
                        continue;
                    }
                    // One archive at a time. Let only consecutive LVF1 previews
                    // pass it. next_if retains the first control, close or next
                    // upload for the outer loop, after the archive response.
                    let save = self.handle_screenshot_frame(sid, conn_id, data);
                    tokio::pin!(save);
                    loop {
                        let next = tokio::select! {
                            biased;
                            _ = &mut save => break,
                            item = ws_source.as_mut().next_if(|item| {
                                matches!(item, Ok(InboundFrame::Binary(b)) if is_live_payload(b))
                            }) => item,
                        };
                        let Some(Ok(InboundFrame::Binary(preview))) = next else {
                            save.await;
                            break;
                        };
                        self.handle_binary_live_frame(sid, conn_id, &preview);
                    }
                }
            }
        }
        self.cleanup_disconnected_client(auth, conn_id);
        drop(outbound_tx);
        // Allow pending close/error replies to flush, including failed authentication.
        if tokio::time::timeout(Duration::from_secs(2), &mut writer_handle).await.is_err() {
            writer_handle.abort();
        }
    }

    fn detect_heartbeat_tamper(
        publisher_entry: &PublisherEntry,
        session_id: &str,
        message: &Value,
    ) -> Option<String> {
        if publisher_entry.tamper_flagged {
            return None;
        }
        let heartbeat_sha = message.get("clientSha256").and_then(|val| val.as_str()).and_then(normalize_sha256);
        let heartbeat_proof = message.get("integrityProof").and_then(|val| val.as_str()).map(str::trim).unwrap_or("");
        if let (Some(expected_sha), Some(reported_sha)) = (&publisher_entry.expected_sha256, &heartbeat_sha)
            && expected_sha != reported_sha
        {
            return Some(format!(
                "运行期心跳检测到考生端可执行文件 SHA-256 发生变化：{expected_sha} -> {reported_sha}（疑似运行中替换/篡改）"
            ));
        }
        if !heartbeat_proof.is_empty()
            && let Some(expected_sha) = publisher_entry.expected_sha256.as_deref()
        {
            let expected_proof =
                compute_integrity_proof(expected_sha, &publisher_entry.integrity_nonce, session_id);
            if !expected_proof.is_empty() && !timing_safe_equal_str(heartbeat_proof, &expected_proof) {
                return Some(
                    "运行期心跳动态校验和证明 (integrityProof) 校验失败，疑似客户端被篡改".to_string(),
                );
            }
        }
        None
    }

    fn maybe_issue_or_timeout_challenge(
        &self,
        publisher_entry: &mut PublisherEntry,
        session_id: &str,
        now: i64,
    ) {
        if !publisher_entry.capabilities.contains(CAP_INTEGRITY_CHALLENGE) {
            return;
        }
        if let Some((ref challenge, issued_at)) = publisher_entry.pending_challenge {
            if now - issued_at >= CHALLENGE_TIMEOUT_MS && !publisher_entry.tamper_flagged {
                publisher_entry.tamper_flagged = true;
                let detail = format!(
                    "运行期抽样校验超时未响应（offset={}, len={}），疑似考生端被篡改或屏蔽校验",
                    challenge.offset, challenge.len
                );
                self.record_tamper_event(session_id, "chk-sample-to", &detail, now);
                publisher_entry.pending_challenge = None;
            }
            return;
        }
        if now - publisher_entry.last_challenge_at < CHALLENGE_INTERVAL_MS {
            return;
        }
        if let Some(expected_sha) = publisher_entry.expected_sha256.as_deref()
            && let Some(challenge) = self.reference_store.issue_challenge(expected_sha, session_id)
        {
            send_chunk_challenge(&publisher_entry.tx, &challenge);
            publisher_entry.pending_challenge = Some((challenge, now));
            publisher_entry.last_challenge_at = now;
        }
    }

    fn handle_integrity_challenge_response(
        &self,
        publisher_entry: &mut PublisherEntry,
        session_id: &str,
        message: &Value,
    ) {
        let Some((expected, _)) = publisher_entry.pending_challenge.take() else {
            return;
        };
        let resp_id = message.get("challengeId").and_then(|v| v.as_str()).unwrap_or("");
        let resp_offset = message.get("offset").and_then(|v| v.as_u64());
        let resp_len = message.get("len").and_then(|v| v.as_u64()).map(|v| v as u32);
        let resp_proof = message.get("proof").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
        let matched = resp_id == expected.challenge_id
            && resp_offset == Some(expected.offset)
            && resp_len == Some(expected.len)
            && !resp_proof.is_empty()
            && timing_safe_equal_str(resp_proof, &expected.expected_proof);
        if !matched && !publisher_entry.tamper_flagged {
            publisher_entry.tamper_flagged = true;
            let detail = format!(
                "二进制分块抽样校验失败（offset={}, len={}），疑似考生端仅硬编码整包哈希或已被篡改",
                expected.offset, expected.len
            );
            self.record_tamper_event(session_id, "chk-sample", &detail, now_ms());
        }
    }

    fn handle_publisher_heartbeat(
        &self,
        publisher_entry: &mut PublisherEntry,
        session_id: &str,
        message: &Value,
    ) {
        let now = now_ms();
        publisher_entry.last_heartbeat = now;
        if let Some(detail) = Self::detect_heartbeat_tamper(publisher_entry, session_id, message) {
            publisher_entry.tamper_flagged = true;
            self.record_tamper_event(session_id, "chk-hb", &detail, now);
        }
        self.maybe_issue_or_timeout_challenge(publisher_entry, session_id, now);
        send_json(&publisher_entry.tx, &build_capture_policy(&self.policy_store));
    }

    fn parse_pending_shot(
        publisher_tx: &FrameTx,
        message: &Value,
    ) -> Option<PendingShot> {
        let seq_val = message.get("seq");
        let Some(seq) = seq_val.and_then(|val| val.as_i64()).filter(|&val| val >= 0) else {
            send_screenshot_error(publisher_tx, seq_val.cloned().unwrap_or(Value::Null), "截图序号无效");
            return None;
        };
        if message.get("mime").and_then(|val| val.as_str()).unwrap_or("") != "image/jpeg" {
            send_screenshot_error(publisher_tx, json!(seq), "仅支持 image/jpeg 格式");
            return None;
        }
        let Some(bytes) = message
            .get("bytes")
            .and_then(|val| val.as_u64())
            .filter(|&size| size >= 1 && (size as usize) <= MAX_SCREENSHOT_BYTES)
        else {
            send_screenshot_error(publisher_tx, json!(seq), "截图大小超出限制");
            return None;
        };
        let url = message.get("url").and_then(|val| val.as_str()).unwrap_or("").chars().take(600).collect();
        let captured_at = message
            .get("capturedAt")
            .and_then(|val| val.as_f64())
            .filter(|val| val.is_finite())
            .map(|val| val.round() as i64)
            .unwrap_or_else(now_ms);
        let event_id = message
            .get("eventId")
            .and_then(|val| val.as_str())
            .map(|val| val.chars().take(100).collect());
        Some(PendingShot {
            seq, bytes: bytes as usize, url, captured_at, event_id,
            burst_index: message.get("burstIndex").and_then(|val| val.as_i64()),
        })
    }

    fn record_warning_ack_event(&self, session_id: &str, message: &Value) {
        let warning_id = message
            .get("warningId")
            .and_then(|val| val.as_str())
            .map(str::trim)
            .unwrap_or("");
        let now = now_ms();
        let event_id = format!("warn-ack-{}", random_b64url(12));
        let detail = if warning_id.is_empty() {
            "考生已在客户端点击确认并知晓违规警告".to_string()
        } else {
            format!("考生已确认并知晓违规警告（警告编号：{warning_id}）")
        };
        self.db.with_conn(|conn| {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO events (
                    id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
                 ) VALUES (?1, ?2, '', ?3, 'proctor_warning_ack', '考生已确认违规警告', 'info', ?4, '', 0, ?3)",
                rusqlite::params![event_id, session_id, now, detail],
            );
            let _ = conn.execute(
                "UPDATE sessions SET last_event_at = ?1 WHERE id = ?2",
                rusqlite::params![now, session_id],
            );
        });
        let _ = self.admin_events_tx.send(
            json!({
                "kind": "events_updated",
                "sessionId": session_id,
                "hasAlert": false,
                "at": now,
            })
            .to_string(),
        );
    }

    fn normalize_process_list_payload(message: &Value) -> Value {
        let captured_at = message
            .get("capturedAt")
            .and_then(|val| val.as_i64())
            .unwrap_or_else(now_ms);
        let raw_processes = message
            .get("processes")
            .and_then(|val| val.as_array())
            .cloned()
            .unwrap_or_default();
        let total_count = message
            .get("totalCount")
            .and_then(|val| val.as_u64())
            .unwrap_or(raw_processes.len() as u64);
        let mut normalized = Vec::with_capacity(raw_processes.len().min(500));
        for proc_val in raw_processes.into_iter().take(500) {
            let Some(obj) = proc_val.as_object() else { continue };
            let pid = obj.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
            let name: String = obj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .chars()
                .take(200)
                .collect();
            if name.is_empty() {
                continue;
            }
            let cmdline: String = obj
                .get("cmdline")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .chars()
                .take(400)
                .collect();
            let risk = match obj.get("risk").and_then(|v| v.as_str()).unwrap_or("none") {
                "ai" => "ai",
                "stealth" => "stealth",
                _ => "none",
            };
            let risk_label: String = obj
                .get("riskLabel")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .chars()
                .take(160)
                .collect();
            normalized.push(json!({
                "pid": pid,
                "name": name,
                "cmdline": cmdline,
                "risk": risk,
                "riskLabel": risk_label,
            }));
        }
        let flagged_count = normalized
            .iter()
            .filter(|item| item.get("risk").and_then(|v| v.as_str()).is_some_and(|r| r != "none"))
            .count();
        json!({
            "capturedAt": captured_at,
            "receivedAt": now_ms(),
            "totalCount": total_count,
            "flaggedCount": flagged_count,
            "processes": normalized,
        })
    }

    fn handle_publisher_json(&self, session_id: &str, conn_id: u64, message: &Value) {
        let mut process_reply: Option<(oneshot::Sender<Value>, Value)> = None;
        let mut should_record_warning_ack = false;
        {
            let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
            let Some(publisher_entry) = hub_state.publishers.get_mut(session_id) else {
                return;
            };
            if publisher_entry.conn_id != conn_id {
                return;
            }
            let publisher_tx = publisher_entry.tx.clone();
            if let Some(lost_shot) = publisher_entry.pending_shot.take() {
                send_screenshot_error(&publisher_tx, json!(lost_shot.seq), "未收到截图二进制帧");
            }
            match message.get("type").and_then(|val| val.as_str()).unwrap_or("") {
                "heartbeat" => self.handle_publisher_heartbeat(publisher_entry, session_id, message),
                "integrity_challenge_response" => {
                    self.handle_integrity_challenge_response(publisher_entry, session_id, message);
                }
                "screenshot_start" => {
                    publisher_entry.pending_shot = Self::parse_pending_shot(&publisher_tx, message);
                }
                "offer" | "ice" => forward_to_session_viewers(&hub_state.viewers, session_id, message, true),
                "live_frame" => forward_to_session_viewers(&hub_state.viewers, session_id, message, false),
                "display_list" => {
                    publisher_entry.last_display_list = Some(message.clone());
                    forward_to_session_viewers(&hub_state.viewers, session_id, message, false);
                }
                "process_list" => {
                    let normalized = Self::normalize_process_list_payload(message);
                    hub_state
                        .cached_process_lists
                        .insert(session_id.to_string(), normalized.clone());
                    if let Some(req_id) = message.get("requestId").and_then(|v| v.as_str()) {
                        let matches_session = hub_state
                            .pending_process_requests
                            .get(req_id)
                            .is_some_and(|(sid, _)| sid == session_id);
                        if matches_session
                            && let Some((_, tx)) = hub_state.pending_process_requests.remove(req_id)
                        {
                            process_reply = Some((tx, normalized));
                        }
                    }
                }
                "warning_ack" => {
                    should_record_warning_ack = true;
                }
                _ => {}
            }
        }
        if let Some((tx, snapshot)) = process_reply {
            let _ = tx.send(snapshot);
        }
        if should_record_warning_ack {
            self.record_warning_ack_event(session_id, message);
        }
    }

    fn handle_binary_live_frame(&self, session_id: &str, conn_id: u64, payload: &Bytes) {
        let Some((display_index, captured_at, jpeg)) = parse_binary_live_frame(payload) else {
            return;
        };
        #[cfg(feature = "live-trace")]
        trace::mark("live", session_id, captured_at);
        let mut legacy = Vec::new();
        {
            let hub = self.state.lock().expect("ws hub mutex poisoned");
            let Some(publisher) = hub.publishers.get(session_id).filter(|p| p.conn_id == conn_id) else {
                return;
            };
            for id in &publisher.viewer_ids {
                let Some(viewer) = hub.viewers.get(id) else { continue };
                if viewer.capabilities.contains(CAP_BINARY_LIVE_FRAME) {
                    viewer.tx.send_live(OutboundFrame::Binary(payload.clone()));
                } else {
                    legacy.push(id.clone());
                }
            }
        }
        if legacy.is_empty() {
            return;
        }
        // Expensive fallback for old browsers stays off the global hub lock.
        let text = json!({
            "type": "live_frame", "data": BASE64_STD.encode(jpeg),
            "displayIndex": display_index, "capturedAt": captured_at,
        }).to_string();
        let hub = self.state.lock().expect("ws hub mutex poisoned");
        if hub.publishers.get(session_id).is_some_and(|p| p.conn_id == conn_id) {
            for id in legacy {
                if let Some(viewer) = hub.viewers.get(&id).filter(|v| v.session_id == session_id) {
                    viewer.tx.send_live(OutboundFrame::Text(text.clone()));
                }
            }
        }
    }

    fn handle_viewer_json(&self, viewer_id: &str, conn_id: u64, message: &Value) {
        let message_type = message.get("type").and_then(|val| val.as_str()).unwrap_or("");
        if !matches!(message_type, "answer" | "ice" | "select_display" | "set_live_quality") {
            return;
        }
        let hub_state = self.state.lock().expect("ws hub mutex poisoned");
        let Some(viewer_entry) = hub_state.viewers.get(viewer_id) else {
            return;
        };
        if viewer_entry.conn_id != conn_id {
            return;
        }
        if let Some(publisher_entry) = hub_state.publishers.get(&viewer_entry.session_id) {
            let mut forwarded = message.clone();
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert("viewerId".to_string(), Value::String(viewer_id.to_string()));
            }
            send_json(&publisher_entry.tx, &forwarded);
        }
    }

    fn persist_screenshot_file_and_record(
        &self,
        session_id: &str,
        pending: &PendingShot,
        data: &[u8],
    ) -> Result<i64, String> {
        let session_dir = self.screenshots_dir.join(session_id);
        fs::create_dir_all(&session_dir).map_err(|err| format!("创建截图目录失败：{err}"))?;
        let file_name = format!("{:06}.jpg", pending.seq);
        fs::write(session_dir.join(&file_name), data)
            .map_err(|err| format!("写入截图文件失败：{err}"))?;
        #[cfg(feature = "live-trace")]
        trace::mark("file", session_id, pending.seq);

        let rel_path = format!("{session_id}/{file_name}");
        let received_at = now_ms();
        self.db
            .with_conn(|conn| {
                conn.prepare_cached(
                    "INSERT OR REPLACE INTO screenshots (
                        session_id, seq, event_id, burst_index, captured_at, url, file, bytes, received_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?.execute(
                    rusqlite::params![
                        session_id, pending.seq, pending.event_id, pending.burst_index,
                        pending.captured_at, pending.url, rel_path, data.len() as i64, received_at,
                    ],
                )
            })
            .map_err(|err| format!("保存截图记录失败：{err}"))?;
        Ok(received_at)
    }

    async fn handle_screenshot_frame(&self, session_id: &str, conn_id: u64, data: Bytes) {
        let (pending, publisher_tx) = {
            let mut hub_state = self.state.lock().expect("ws hub mutex poisoned");
            let Some(publisher_entry) = hub_state.publishers.get_mut(session_id) else {
                return;
            };
            if publisher_entry.conn_id != conn_id {
                return;
            }
            (publisher_entry.pending_shot.take(), publisher_entry.tx.clone())
        };
        let Some(pending) = pending else { return };

        if let Err(err_msg) = validate_screenshot_frame(&data, &pending) {
            send_screenshot_error(&publisher_tx, json!(pending.seq), err_msg);
            return;
        }
        // Bound concurrent file and SQLite I/O across all publishers.
        #[cfg(feature = "live-trace")]
        trace::mark("shot", session_id, pending.seq);
        let Ok(permit) = self.shot_writers.clone().acquire_owned().await else { return };
        #[cfg(feature = "live-trace")]
        trace::mark("permit", session_id, pending.seq);
        let hub = self.clone();
        let sid = session_id.to_owned();
        let seq = pending.seq;
        let saved = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let current = hub.state.lock().expect("ws hub mutex poisoned")
                .publishers.get(&sid).is_some_and(|entry| entry.conn_id == conn_id);
            if !current {
                return Err("推流连接已更换".to_string());
            }
            #[cfg(feature = "live-trace")]
            trace::mark("persist", &sid, seq);
            let result = hub.persist_screenshot_file_and_record(&sid, &pending, &data);
            #[cfg(feature = "live-trace")]
            trace::mark(if result.is_ok() { "saved" } else { "failed" }, &sid, seq);
            result
        }).await.unwrap_or_else(|_| Err("截图存储任务中断".to_string()));
        let received_at = match saved {
            Ok(ts) => ts,
            Err(err_msg) => {
                send_screenshot_error(&publisher_tx, json!(seq), err_msg);
                return;
            }
        };
        #[cfg(feature = "live-trace")]
        trace::mark("ack", session_id, seq);
        send_json(&publisher_tx, &json!({ "type": "screenshot_ack", "seq": seq }));
        let _ = self.admin_events_tx.send(
            json!({
                "kind": "screenshot_saved",
                "sessionId": session_id,
                "seq": seq,
                "at": received_at,
            })
            .to_string(),
        );
    }
}

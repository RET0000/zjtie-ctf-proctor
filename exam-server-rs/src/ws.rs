use crate::auth::{timing_safe_equal_str, verify_bearer_token};
use crate::config::now_ms;
use crate::db::DbPool;
use crate::integrity::{compute_integrity_proof, evaluate_checksum_with_baselines, normalize_sha256};
use crate::policy::PolicyStore;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;

const AUTH_TIMEOUT_SECS: u64 = 10;
const PING_INTERVAL_SECS: u64 = 30;
const VIEWER_TICKET_TTL_MS: i64 = 60_000;
const MAX_SCREENSHOT_BYTES: usize = 4 * 1024 * 1024;
const VALID_INTERVALS: &[u64] = &[5, 10, 15, 30, 60];

#[derive(Debug, Clone)]
pub struct PublisherStatus {
    pub online: bool,
    pub last_heartbeat: Option<i64>,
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
    tx: mpsc::UnboundedSender<Message>,
    last_heartbeat: i64,
    pending_shot: Option<PendingShot>,
    last_display_list: Option<Value>,
    expected_sha256: Option<String>,
    integrity_nonce: String,
    tamper_flagged: bool,
}

struct ViewerEntry {
    conn_id: u64,
    tx: mpsc::UnboundedSender<Message>,
    session_id: String,
}

struct TicketInfo {
    session_id: String,
    expires_at: i64,
}

#[derive(Default)]
struct HubState {
    publishers: HashMap<String, PublisherEntry>,
    viewers: HashMap<String, ViewerEntry>,
    viewer_tickets: HashMap<String, TicketInfo>,
}

#[derive(Clone)]
pub struct WsHub {
    db: DbPool,
    policy_store: PolicyStore,
    screenshots_dir: PathBuf,
    admin_events_tx: tokio::sync::broadcast::Sender<String>,
    state: Arc<Mutex<HubState>>,
    next_conn_id: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
}

fn send_json(tx: &mpsc::UnboundedSender<Message>, payload: &Value) {
    let _ = tx.send(Message::Text(payload.to_string().into()));
}

fn close_with(tx: &mpsc::UnboundedSender<Message>, code: u16, reason: &'static str) {
    let _ = tx.send(Message::Close(Some(CloseFrame {
        code: CloseCode::Library(code),
        reason: reason.into(),
    })));
}

fn safe_session_id(id: &str) -> bool {
    let len = id.len();
    (8..=100).contains(&len)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn build_capture_policy(policy_store: &PolicyStore) -> Value {
    let p = policy_store.get_all();
    let interval = if VALID_INTERVALS.contains(&p.screenshot_interval_seconds) {
        p.screenshot_interval_seconds
    } else {
        15
    };
    let switch_interval = if (1..=60).contains(&p.switch_interval) {
        p.switch_interval
    } else {
        2
    };
    let switch_count = if (1..=30).contains(&p.switch_count) {
        p.switch_count
    } else {
        3
    };
    json!({
        "type": "capture_policy",
        "interval": interval,
        "switchInterval": switch_interval,
        "switchCount": switch_count,
    })
}

fn random_b64url(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

impl WsHub {
    pub async fn bind(
        db: DbPool,
        policy_store: PolicyStore,
        screenshots_dir: PathBuf,
        admin_events_tx: tokio::sync::broadcast::Sender<String>,
        host: &str,
        port: u16,
    ) -> Result<(Self, u16), String> {
        let listener = TcpListener::bind((host, port))
            .await
            .map_err(|e| format!("Failed to bind WS server on {host}:{port}: {e}"))?;
        let actual_port = listener
            .local_addr()
            .map_err(|e| format!("Failed to get WS local_addr: {e}"))?
            .port();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let hub = Self {
            db,
            policy_store,
            screenshots_dir,
            admin_events_tx,
            state: Arc::new(Mutex::new(HubState::default())),
            next_conn_id: Arc::new(AtomicU64::new(1)),
            shutdown_tx,
        };

        // Background accept loop
        let hub_accept = hub.clone();
        let mut accept_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_shutdown.changed() => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let hub_conn = hub_accept.clone();
                                let conn_shutdown = accept_shutdown.clone();
                                tokio::spawn(async move {
                                    hub_conn.handle_connection(stream, conn_shutdown).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        // Background ticket cleanup + ping loop
        let hub_ping = hub.clone();
        let mut ping_shutdown = shutdown_rx;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(PING_INTERVAL_SECS));
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = ping_shutdown.changed() => break,
                    _ = interval.tick() => {
                        let now = now_ms();
                        let mut st = hub_ping.state.lock().expect("ws hub mutex poisoned");
                        st.viewer_tickets.retain(|_, info| info.expires_at >= now);
                        for pub_entry in st.publishers.values() {
                            let _ = pub_entry.tx.send(Message::Ping(Vec::new().into()));
                        }
                        for viewer_entry in st.viewers.values() {
                            let _ = viewer_entry.tx.send(Message::Ping(Vec::new().into()));
                        }
                    }
                }
            }
        });

        Ok((hub, actual_port))
    }

    pub fn get_publisher_status(&self, session_id: &str) -> PublisherStatus {
        let st = self.state.lock().expect("ws hub mutex poisoned");
        match st.publishers.get(session_id) {
            Some(entry) => PublisherStatus {
                online: true,
                last_heartbeat: Some(entry.last_heartbeat),
            },
            None => PublisherStatus {
                online: false,
                last_heartbeat: None,
            },
        }
    }

    pub fn online_session_ids(&self) -> HashSet<String> {
        let st = self.state.lock().expect("ws hub mutex poisoned");
        st.publishers.keys().cloned().collect()
    }

    pub fn disconnect_session(&self, session_id: &str) {
        let mut st = self.state.lock().expect("ws hub mutex poisoned");
        if let Some(p) = st.publishers.remove(session_id) {
            close_with(&p.tx, 4004, "session deleted");
        }
        let viewer_ids: Vec<String> = st
            .viewers
            .iter()
            .filter(|(_, v)| v.session_id == session_id)
            .map(|(k, _)| k.clone())
            .collect();
        for vid in viewer_ids {
            if let Some(v) = st.viewers.remove(&vid) {
                close_with(&v.tx, 4004, "session deleted");
            }
        }
        st.viewer_tickets.retain(|_, t| t.session_id != session_id);
    }

    pub fn disconnect_all_sessions(&self) {
        let mut st = self.state.lock().expect("ws hub mutex poisoned");
        for (_, p) in st.publishers.drain() {
            close_with(&p.tx, 4004, "data cleared");
        }
        for (_, v) in st.viewers.drain() {
            close_with(&v.tx, 4004, "data cleared");
        }
        st.viewer_tickets.clear();
    }

    pub fn issue_viewer_ticket(&self, session_id: &str) -> String {
        let ticket = random_b64url(24);
        let mut st = self.state.lock().expect("ws hub mutex poisoned");
        st.viewer_tickets.insert(
            ticket.clone(),
            TicketInfo {
                session_id: session_id.to_string(),
                expires_at: now_ms() + VIEWER_TICKET_TTL_MS,
            },
        );
        ticket
    }

    pub fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        let mut st = self.state.lock().expect("ws hub mutex poisoned");
        for (_, p) in st.publishers.drain() {
            let _ = p.tx.send(Message::Close(None));
        }
        for (_, v) in st.viewers.drain() {
            let _ = v.tx.send(Message::Close(None));
        }
    }

    async fn handle_connection(
        self,
        stream: tokio::net::TcpStream,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(5 * 1024 * 1024);
        ws_cfg.max_frame_size = Some(5 * 1024 * 1024);

        let Ok(ws_stream) = tokio_tungstenite::accept_async_with_config(stream, Some(ws_cfg)).await
        else {
            return;
        };

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();

        let writer = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                let is_close = matches!(msg, Message::Close(_));
                if ws_sink.send(msg).await.is_err() {
                    break;
                }
                if is_close {
                    break;
                }
            }
        });

        let mut auth_role: Option<&'static str> = None;
        let mut bound_id: Option<String> = None;

        let auth_deadline = tokio::time::sleep(Duration::from_secs(AUTH_TIMEOUT_SECS));
        tokio::pin!(auth_deadline);

        loop {
            let maybe_msg = if auth_role.is_none() {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = &mut auth_deadline => {
                        send_json(&tx, &json!({ "type": "error", "error": "认证超时" }));
                        close_with(&tx, 4001, "auth timeout");
                        break;
                    }
                    m = ws_source.next() => m,
                }
            } else {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    m = ws_source.next() => m,
                }
            };

            let Some(msg_res) = maybe_msg else {
                break;
            };
            let Ok(msg) = msg_res else {
                break;
            };

            match msg {
                Message::Ping(payload) => {
                    let _ = tx.send(Message::Pong(payload));
                    continue;
                }
                Message::Pong(_) => continue,
                Message::Close(_) => break,
                Message::Frame(_) => continue,
                Message::Text(text) => {
                    if auth_role.is_none() {
                        let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
                            send_json(&tx, &json!({ "type": "error", "error": "认证消息格式无效" }));
                            close_with(&tx, 4002, "invalid json");
                            break;
                        };
                        if parsed.get("type").and_then(|v| v.as_str()) != Some("auth") {
                            send_json(&tx, &json!({ "type": "error", "error": "请先发送认证消息" }));
                            close_with(&tx, 4002, "auth required");
                            break;
                        }
                        let role = parsed.get("role").and_then(|v| v.as_str()).unwrap_or("");
                        if role == "publisher" {
                            let session_id = parsed
                                .get("sessionId")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let token = parsed.get("token").and_then(|v| v.as_str()).unwrap_or("");

                            if !safe_session_id(session_id) {
                                send_json(&tx, &json!({ "type": "error", "error": "会话编号无效" }));
                                close_with(&tx, 4003, "invalid session");
                                break;
                            }

                            let session_row = self.db.with_conn(|conn| {
                                let row = conn.query_row(
                                    "SELECT token_hash, ended_at, client_sha256, client_platform, checksum_status, integrity_nonce
                                     FROM sessions WHERE id = ?1",
                                    [session_id],
                                    |r| {
                                        Ok((
                                            r.get::<_, String>(0)?,
                                            r.get::<_, Option<i64>>(1)?,
                                            r.get::<_, Option<String>>(2)?,
                                            r.get::<_, Option<String>>(3)?,
                                            r.get::<_, Option<String>>(4)?,
                                            r.get::<_, Option<String>>(5)?,
                                        ))
                                    },
                                );
                                match row {
                                    Ok((
                                        token_hash,
                                        ended_at,
                                        stored_sha,
                                        stored_plat,
                                        stored_status,
                                        integrity_nonce,
                                    )) if ended_at.is_none()
                                        && verify_bearer_token(
                                            Some(&format!("Bearer {token}")),
                                            &token_hash,
                                        ) =>
                                    {
                                        Some((
                                            stored_sha,
                                            stored_plat,
                                            stored_status,
                                            integrity_nonce.unwrap_or_default(),
                                        ))
                                    }
                                    _ => None,
                                }
                            });

                            let Some((
                                stored_sha,
                                stored_plat,
                                mut stored_status,
                                integrity_nonce,
                            )) = session_row
                            else {
                                send_json(
                                    &tx,
                                    &json!({ "type": "error", "error": "推流认证失败或会话已结束" }),
                                );
                                close_with(&tx, 4003, "unauthorized");
                                break;
                            };

                            let ws_sha = parsed
                                .get("clientSha256")
                                .and_then(|v| v.as_str())
                                .and_then(normalize_sha256);
                            let ws_proof = parsed
                                .get("integrityProof")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .unwrap_or("");
                            let stored_sha_norm = stored_sha.as_deref().and_then(normalize_sha256);
                            let now = now_ms();

                            let mut tamper_reason: Option<String> = None;
                            if let (Some(s_hash), Some(w_hash)) = (&stored_sha_norm, &ws_sha) {
                                if s_hash != w_hash {
                                    tamper_reason = Some(format!(
                                        "WebSocket 推流上报的客户端 SHA-256 ({w_hash}) 与创建会话时 ({s_hash}) 不一致，疑似会话令牌被盗用或客户端被替换"
                                    ));
                                }
                            }
                            if tamper_reason.is_none() && !ws_proof.is_empty() {
                                if let Some(ref check_hash) = ws_sha.as_ref().or(stored_sha_norm.as_ref()) {
                                    let expected = compute_integrity_proof(
                                        check_hash,
                                        &integrity_nonce,
                                        session_id,
                                    );
                                    if !expected.is_empty() && !timing_safe_equal_str(ws_proof, &expected) {
                                        tamper_reason = Some(
                                            "WebSocket 推流动态校验和证明 (integrityProof) 验证失败，疑似考生端被篡改或伪造上报".to_string(),
                                        );
                                    }
                                }
                            }

                            if let Some(detail) = tamper_reason {
                                stored_status = Some("tampered".to_string());
                                let evt_id = format!("chk-ws-{}", random_b64url(12));
                                let _ = self.db.with_conn(|conn| {
                                    let _ = conn.execute(
                                        "UPDATE sessions SET checksum_status = 'tampered', last_event_at = ?1 WHERE id = ?2",
                                        rusqlite::params![now, session_id],
                                    );
                                    let _ = conn.execute(
                                        "INSERT OR IGNORE INTO events (
                                            id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
                                         ) VALUES (?1, ?2, '', ?3, 'checksum_mismatch', '检测到考生端被篡改/校验异常', 'warning', ?4, '', 0, ?3)",
                                        rusqlite::params![evt_id, session_id, now, detail],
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

                            let policy_all = self.policy_store.get_all();
                            let baselines = self.db.list_checksum_baselines();
                            let effective_sha = ws_sha.as_deref().or(stored_sha_norm.as_deref());
                            let (ws_chk_status, baseline_active) = evaluate_checksum_with_baselines(
                                effective_sha,
                                stored_plat.as_deref(),
                                stored_status.as_deref(),
                                &policy_all.checksum_mode,
                                policy_all.auto_checksum,
                                &policy_all.allowed_client_checksums,
                                &baselines,
                            );
                            if policy_all.checksum_mode == "enforce"
                                && baseline_active
                                && ws_chk_status != "verified"
                            {
                                send_json(
                                    &tx,
                                    &json!({ "type": "error", "error": "检测到客户端校验和不匹配，推流已被拒绝" }),
                                );
                                close_with(&tx, 4003, "checksum mismatch");
                                break;
                            }

                            let capture_policy = build_capture_policy(&self.policy_store);
                            let mut st = self.state.lock().expect("ws hub mutex poisoned");
                            if let Some(existing) = st.publishers.remove(session_id) {
                                close_with(&existing.tx, 4000, "replaced");
                            }
                            let is_already_tampered = stored_status.as_deref() == Some("tampered");
                            st.publishers.insert(
                                session_id.to_string(),
                                PublisherEntry {
                                    conn_id,
                                    tx: tx.clone(),
                                    last_heartbeat: now,
                                    pending_shot: None,
                                    last_display_list: None,
                                    expected_sha256: stored_sha_norm.or(ws_sha),
                                    integrity_nonce,
                                    tamper_flagged: is_already_tampered,
                                },
                            );

                            send_json(&tx, &json!({ "type": "auth_ok" }));
                            send_json(&tx, &capture_policy);

                            for (viewer_id, viewer_entry) in &st.viewers {
                                if viewer_entry.session_id == session_id {
                                    send_json(&viewer_entry.tx, &json!({ "type": "publisher_online" }));
                                    send_json(
                                        &tx,
                                        &json!({ "type": "viewer_ready", "viewerId": viewer_id }),
                                    );
                                }
                            }

                            auth_role = Some("publisher");
                            bound_id = Some(session_id.to_string());
                            let _ = self.admin_events_tx.send(
                                json!({
                                    "kind": "publisher_online",
                                    "sessionId": session_id,
                                    "at": now,
                                })
                                .to_string(),
                            );
                        } else if role == "viewer" {
                            let session_id = parsed
                                .get("sessionId")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let ticket =
                                parsed.get("ticket").and_then(|v| v.as_str()).unwrap_or("");

                            let mut st = self.state.lock().expect("ws hub mutex poisoned");
                            let ticket_info = st.viewer_tickets.remove(ticket);
                            let valid = match ticket_info {
                                Some(info) => {
                                    info.session_id == session_id && info.expires_at >= now_ms()
                                }
                                None => false,
                            };
                            if !valid {
                                send_json(
                                    &tx,
                                    &json!({ "type": "error", "error": "观看票据无效或已过期" }),
                                );
                                close_with(&tx, 4003, "invalid ticket");
                                break;
                            }

                            let viewer_id = random_b64url(12);
                            st.viewers.insert(
                                viewer_id.clone(),
                                ViewerEntry {
                                    conn_id,
                                    tx: tx.clone(),
                                    session_id: session_id.to_string(),
                                },
                            );
                            send_json(
                                &tx,
                                &json!({ "type": "auth_ok", "viewerId": viewer_id }),
                            );
                            if let Some(pub_entry) = st.publishers.get(session_id) {
                                send_json(
                                    &pub_entry.tx,
                                    &json!({ "type": "viewer_ready", "viewerId": viewer_id }),
                                );
                                if let Some(dl) = &pub_entry.last_display_list {
                                    send_json(&tx, dl);
                                }
                            } else {
                                send_json(&tx, &json!({ "type": "publisher_offline" }));
                            }

                            auth_role = Some("viewer");
                            bound_id = Some(viewer_id);
                        } else {
                            send_json(&tx, &json!({ "type": "error", "error": "未知角色" }));
                            close_with(&tx, 4003, "invalid role");
                            break;
                        }
                    } else if auth_role == Some("publisher") {
                        let Some(session_id) = bound_id.as_deref() else {
                            break;
                        };
                        let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        if !parsed.is_object() {
                            continue;
                        }
                        self.handle_publisher_json(session_id, conn_id, &parsed);
                    } else if auth_role == Some("viewer") {
                        let Some(viewer_id) = bound_id.as_deref() else {
                            break;
                        };
                        let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        if !parsed.is_object() {
                            continue;
                        }
                        self.handle_viewer_json(viewer_id, conn_id, &parsed);
                    }
                }
                Message::Binary(bin) => {
                    if auth_role.is_none() {
                        close_with(&tx, 4002, "expected auth json");
                        break;
                    }
                    if auth_role == Some("publisher") {
                        if let Some(session_id) = bound_id.as_deref() {
                            self.handle_screenshot_frame(session_id, conn_id, &bin);
                        }
                    }
                }
            }
        }

        // Cleanup on disconnect
        {
            let mut st = self.state.lock().expect("ws hub mutex poisoned");
            if auth_role == Some("publisher") {
                if let Some(session_id) = bound_id.as_deref() {
                    let is_same = st
                        .publishers
                        .get(session_id)
                        .map(|p| p.conn_id == conn_id)
                        .unwrap_or(false);
                    if is_same {
                        st.publishers.remove(session_id);
                        for viewer_entry in st.viewers.values() {
                            if viewer_entry.session_id == session_id {
                                send_json(&viewer_entry.tx, &json!({ "type": "publisher_offline" }));
                            }
                        }
                        let _ = self.admin_events_tx.send(
                            json!({
                                "kind": "publisher_offline",
                                "sessionId": session_id,
                                "at": now_ms(),
                            })
                            .to_string(),
                        );
                    }
                }
            } else if auth_role == Some("viewer") {
                if let Some(viewer_id) = bound_id.as_deref() {
                    let is_same = st
                        .viewers
                        .get(viewer_id)
                        .map(|v| v.conn_id == conn_id)
                        .unwrap_or(false);
                    if is_same {
                        if let Some(removed) = st.viewers.remove(viewer_id) {
                            if let Some(pub_entry) = st.publishers.get(&removed.session_id) {
                                send_json(
                                    &pub_entry.tx,
                                    &json!({ "type": "viewer_left", "viewerId": viewer_id }),
                                );
                            }
                        }
                    }
                }
            }
        }

        drop(tx);
        let _ = writer.await;
    }

    fn handle_publisher_json(&self, session_id: &str, conn_id: u64, msg: &Value) {
        let mut st = self.state.lock().expect("ws hub mutex poisoned");
        let Some(pub_entry) = st.publishers.get_mut(session_id) else {
            return;
        };
        if pub_entry.conn_id != conn_id {
            return;
        }
        let pub_tx = pub_entry.tx.clone();

        if let Some(lost) = pub_entry.pending_shot.take() {
            send_json(
                &pub_tx,
                &json!({
                    "type": "screenshot_error",
                    "seq": lost.seq,
                    "error": "未收到截图二进制帧",
                }),
            );
        }

        let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match msg_type {
            "heartbeat" => {
                let now = now_ms();
                pub_entry.last_heartbeat = now;

                // Continuous runtime tamper check on heartbeat
                let hb_sha = msg
                    .get("clientSha256")
                    .and_then(|v| v.as_str())
                    .and_then(normalize_sha256);
                let hb_proof = msg
                    .get("integrityProof")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let mut runtime_tamper: Option<String> = None;
                if !pub_entry.tamper_flagged {
                    if let (Some(exp_sha), Some(cur_sha)) = (&pub_entry.expected_sha256, &hb_sha) {
                        if exp_sha != cur_sha {
                            runtime_tamper = Some(format!(
                                "运行期心跳检测到考生端可执行文件 SHA-256 发生变化：{exp_sha} -> {cur_sha}（疑似运行中替换/篡改）"
                            ));
                        }
                    }
                    if runtime_tamper.is_none() && !hb_proof.is_empty() {
                        if let Some(ref exp_sha) = pub_entry.expected_sha256 {
                            let expected_proof = compute_integrity_proof(
                                exp_sha,
                                &pub_entry.integrity_nonce,
                                session_id,
                            );
                            if !expected_proof.is_empty()
                                && !timing_safe_equal_str(hb_proof, &expected_proof)
                            {
                                runtime_tamper = Some(
                                    "运行期心跳动态校验和证明 (integrityProof) 校验失败，疑似客户端被篡改".to_string(),
                                );
                            }
                        }
                    }
                    if let Some(detail) = runtime_tamper {
                        pub_entry.tamper_flagged = true;
                        let evt_id = format!("chk-hb-{}", random_b64url(12));
                        let _ = self.db.with_conn(|conn| {
                            let _ = conn.execute(
                                "UPDATE sessions SET checksum_status = 'tampered', last_event_at = ?1 WHERE id = ?2",
                                rusqlite::params![now, session_id],
                            );
                            let _ = conn.execute(
                                "INSERT OR IGNORE INTO events (
                                    id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
                                 ) VALUES (?1, ?2, '', ?3, 'checksum_mismatch', '检测到考生端被篡改/校验异常', 'warning', ?4, '', 0, ?3)",
                                rusqlite::params![evt_id, session_id, now, detail],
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
                }

                let policy = build_capture_policy(&self.policy_store);
                send_json(&pub_tx, &policy);
            }
            "screenshot_start" => {
                let seq_val = msg.get("seq");
                let seq = seq_val.and_then(|v| v.as_i64());
                let bytes = msg.get("bytes").and_then(|v| v.as_u64());
                let mime = msg.get("mime").and_then(|v| v.as_str()).unwrap_or("");

                let Some(seq) = seq.filter(|&s| s >= 0) else {
                    send_json(
                        &pub_tx,
                        &json!({
                            "type": "screenshot_error",
                            "seq": seq_val.cloned().unwrap_or(Value::Null),
                            "error": "截图序号无效",
                        }),
                    );
                    return;
                };
                if mime != "image/jpeg" {
                    send_json(
                        &pub_tx,
                        &json!({
                            "type": "screenshot_error",
                            "seq": seq,
                            "error": "仅支持 image/jpeg 格式",
                        }),
                    );
                    return;
                }
                let Some(bytes) =
                    bytes.filter(|&b| b >= 1 && (b as usize) <= MAX_SCREENSHOT_BYTES)
                else {
                    send_json(
                        &pub_tx,
                        &json!({
                            "type": "screenshot_error",
                            "seq": seq,
                            "error": "截图大小超出限制",
                        }),
                    );
                    return;
                };

                let url: String = msg
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .chars()
                    .take(600)
                    .collect();
                let captured_at = msg
                    .get("capturedAt")
                    .and_then(|v| v.as_f64())
                    .filter(|v| v.is_finite())
                    .map(|v| v.round() as i64)
                    .unwrap_or_else(now_ms);
                let event_id = msg
                    .get("eventId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.chars().take(100).collect::<String>());
                let burst_index = msg.get("burstIndex").and_then(|v| v.as_i64());

                pub_entry.pending_shot = Some(PendingShot {
                    seq,
                    bytes: bytes as usize,
                    url,
                    captured_at,
                    event_id,
                    burst_index,
                });
            }
            "offer" | "ice" => {
                if let Some(viewer_id) = msg.get("viewerId").and_then(|v| v.as_str()) {
                    if let Some(target) = st.viewers.get(viewer_id) {
                        if target.session_id == session_id {
                            send_json(&target.tx, msg);
                        }
                    }
                }
            }
            "live_frame" => {
                // Forward live JPEG screen frame from pure-Rust clients to active viewers
                if let Some(viewer_id) = msg.get("viewerId").and_then(|v| v.as_str()) {
                    if let Some(target) = st.viewers.get(viewer_id) {
                        if target.session_id == session_id {
                            send_json(&target.tx, msg);
                        }
                    }
                } else {
                    for viewer_entry in st.viewers.values() {
                        if viewer_entry.session_id == session_id {
                            send_json(&viewer_entry.tx, msg);
                        }
                    }
                }
            }
            "display_list" => {
                pub_entry.last_display_list = Some(msg.clone());
                if let Some(viewer_id) = msg.get("viewerId").and_then(|v| v.as_str()) {
                    if let Some(target) = st.viewers.get(viewer_id) {
                        if target.session_id == session_id {
                            send_json(&target.tx, msg);
                        }
                    }
                } else {
                    for viewer_entry in st.viewers.values() {
                        if viewer_entry.session_id == session_id {
                            send_json(&viewer_entry.tx, msg);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_viewer_json(&self, viewer_id: &str, conn_id: u64, msg: &Value) {
        let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if msg_type != "answer" && msg_type != "ice" && msg_type != "select_display" {
            return;
        }
        let st = self.state.lock().expect("ws hub mutex poisoned");
        let Some(viewer_entry) = st.viewers.get(viewer_id) else {
            return;
        };
        if viewer_entry.conn_id != conn_id {
            return;
        }
        if let Some(pub_entry) = st.publishers.get(&viewer_entry.session_id) {
            let mut forwarded = msg.clone();
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert("viewerId".to_string(), Value::String(viewer_id.to_string()));
            }
            send_json(&pub_entry.tx, &forwarded);
        }
    }

    fn handle_screenshot_frame(&self, session_id: &str, conn_id: u64, data: &[u8]) {
        let (pending, pub_tx) = {
            let mut st = self.state.lock().expect("ws hub mutex poisoned");
            let Some(pub_entry) = st.publishers.get_mut(session_id) else {
                return;
            };
            if pub_entry.conn_id != conn_id {
                return;
            }
            (pub_entry.pending_shot.take(), pub_entry.tx.clone())
        };

        let Some(pending) = pending else {
            return;
        };

        if data.len() != pending.bytes {
            send_json(
                &pub_tx,
                &json!({
                    "type": "screenshot_error",
                    "seq": pending.seq,
                    "error": format!("截图字节数不匹配：期望 {}，实际 {}", pending.bytes, data.len()),
                }),
            );
            return;
        }

        if data.len() < 2 || data[0] != 0xff || data[1] != 0xd8 {
            send_json(
                &pub_tx,
                &json!({
                    "type": "screenshot_error",
                    "seq": pending.seq,
                    "error": "截图不是有效的 JPEG 数据",
                }),
            );
            return;
        }

        let session_dir = self.screenshots_dir.join(session_id);
        if let Err(e) = fs::create_dir_all(&session_dir) {
            send_json(
                &pub_tx,
                &json!({
                    "type": "screenshot_error",
                    "seq": pending.seq,
                    "error": format!("创建截图目录失败：{e}"),
                }),
            );
            return;
        }

        let file_name = format!("{:06}.jpg", pending.seq);
        let file_path = session_dir.join(&file_name);
        let rel_path = format!("{session_id}/{file_name}");

        if let Err(e) = fs::write(&file_path, data) {
            send_json(
                &pub_tx,
                &json!({
                    "type": "screenshot_error",
                    "seq": pending.seq,
                    "error": format!("写入截图文件失败：{e}"),
                }),
            );
            return;
        }

        let received_at = now_ms();
        let db_res = self.db.with_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO screenshots (
                    session_id, seq, event_id, burst_index, captured_at, url, file, bytes, received_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                rusqlite::params![
                    session_id,
                    pending.seq,
                    pending.event_id,
                    pending.burst_index,
                    pending.captured_at,
                    pending.url,
                    rel_path,
                    data.len() as i64,
                    received_at,
                ],
            )
        });

        if let Err(e) = db_res {
            send_json(
                &pub_tx,
                &json!({
                    "type": "screenshot_error",
                    "seq": pending.seq,
                    "error": format!("保存截图记录失败：{e}"),
                }),
            );
            return;
        }

        send_json(
            &pub_tx,
            &json!({
                "type": "screenshot_ack",
                "seq": pending.seq,
            }),
        );
        let _ = self.admin_events_tx.send(
            json!({
                "kind": "screenshot_saved",
                "sessionId": session_id,
                "seq": pending.seq,
                "at": received_at,
            })
            .to_string(),
        );
    }
}

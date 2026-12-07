use crate::auth::timing_safe_equal_str;
use crate::config::now_ms;
use crate::db::DbPool;
use crate::integrity::{
    discover_client_checksums, evaluate_checksum_with_baselines, ServerIntegrity,
};
use crate::netaddr::PublicHost;
use crate::plugin_builder::{build_plugin_files, plugin_zip_buffer};
use crate::policy::PolicyStore;
use crate::risk::{
    build_cross_use_sets, compute_risk_flags, is_ai_event, is_focus_event, is_stealth_event,
    EventStats, RiskInput, AI_EVENT_TYPES, FOCUS_EVENT_TYPES,
};
use crate::ws::WsHub;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use futures_util::stream;
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;

const SESSION_TTL_MS: i64 = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS: i64 = 60 * 1000;
const MAX_LOGIN_FAILS: usize = 5;
const COOKIE_NAME: &str = "exam_admin";

#[derive(Default)]
struct AdminAuthStore {
    sessions: HashMap<String, i64>,
    login_failures: HashMap<String, Vec<i64>>,
}

#[derive(Clone)]
pub struct AdminState {
    pub db: DbPool,
    pub policy_store: PolicyStore,
    pub ws_hub: WsHub,
    pub data_dir: PathBuf,
    pub screenshots_dir: PathBuf,
    pub db_file: PathBuf,
    pub admin_password: String,
    pub ws_port: u16,
    pub http_port: Arc<Mutex<u16>>,
    pub public_host: PublicHost,
    pub plugin_template_dir: PathBuf,
    pub server_integrity: ServerIntegrity,
    pub admin_events_tx: broadcast::Sender<String>,
    auth: Arc<Mutex<AdminAuthStore>>,
}

impl AdminState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: DbPool,
        policy_store: PolicyStore,
        ws_hub: WsHub,
        data_dir: PathBuf,
        screenshots_dir: PathBuf,
        db_file: PathBuf,
        admin_password: String,
        ws_port: u16,
        http_port: Arc<Mutex<u16>>,
        public_host: PublicHost,
        plugin_template_dir: PathBuf,
        server_integrity: ServerIntegrity,
        admin_events_tx: broadcast::Sender<String>,
    ) -> Self {
        Self {
            db,
            policy_store,
            ws_hub,
            data_dir,
            screenshots_dir,
            db_file,
            admin_password,
            ws_port,
            http_port,
            public_host,
            plugin_template_dir,
            server_integrity,
            admin_events_tx,
            auth: Arc::new(Mutex::new(AdminAuthStore::default())),
        }
    }

    fn cleanup_and_check_cookie(&self, headers: &HeaderMap) -> bool {
        let now = now_ms();
        let mut st = self.auth.lock().expect("admin auth lock poisoned");
        st.sessions.retain(|_, exp| *exp > now);
        st.login_failures.retain(|_, times| {
            times.retain(|t| now - *t < LOGIN_WINDOW_MS);
            !times.is_empty()
        });
        let Some(token) = extract_cookie(headers, COOKIE_NAME) else {
            return false;
        };
        st.sessions
            .get(&token)
            .map(|&exp| exp > now)
            .unwrap_or(false)
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == name {
                let decoded = percent_decode_str(v.trim()).decode_utf8_lossy().into_owned();
                return Some(decoded);
            }
        }
    }
    None
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
        .unwrap_or(false)
}

fn parse_json_body(bytes: &Bytes) -> Result<Value, Response> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(bytes).map_err(|_| {
        (StatusCode::BAD_REQUEST, Json(json!({ "error": "JSON 格式无效" }))).into_response()
    })
}

fn unauthorized_resp() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "未登录或登录已过期" })),
    )
        .into_response()
}

fn unsupported_media_resp() -> Response {
    (
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        Json(json!({ "error": "请求体必须是 application/json" })),
    )
        .into_response()
}

fn random_b64url(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

fn csv_cell(value: &str) -> String {
    let cleaned = value.replace("\r\n", " ").replace('\n', " ");
    format!("\"{}\"", cleaned.replace('"', "\"\""))
}

fn safe_parse_json(s: Option<&str>) -> Option<Value> {
    let s = s?;
    if s.is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(s).ok()
}

async fn login(
    State(state): State<AdminState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !is_json_content_type(&headers) {
        return unsupported_media_resp();
    }
    let body = match parse_json_body(&bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };

    let ip = addr.ip().to_string();
    let now = now_ms();
    {
        let mut st = state.auth.lock().expect("admin auth lock poisoned");
        let entry = st.login_failures.entry(ip.clone()).or_default();
        entry.retain(|t| now - *t < LOGIN_WINDOW_MS);
        if entry.len() >= MAX_LOGIN_FAILS {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "登录失败次数过多，请 1 分钟后再试" })),
            )
                .into_response();
        }
    }

    let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
    if password.is_empty() || !timing_safe_equal_str(password, &state.admin_password) {
        let mut st = state.auth.lock().expect("admin auth lock poisoned");
        st.login_failures.entry(ip).or_default().push(now);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "管理密码错误" })),
        )
            .into_response();
    }

    let token = random_b64url(32);
    {
        let mut st = state.auth.lock().expect("admin auth lock poisoned");
        st.login_failures.remove(&ip);
        st.sessions.insert(token.clone(), now + SESSION_TTL_MS);
    }

    let encoded = utf8_percent_encode(&token, NON_ALPHANUMERIC).to_string();
    let cookie = format!(
        "{COOKIE_NAME}={encoded}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        SESSION_TTL_MS / 1000
    );
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn logout(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !is_json_content_type(&headers) {
        return unsupported_media_resp();
    }
    if let Some(token) = extract_cookie(&headers, COOKIE_NAME) {
        let mut st = state.auth.lock().expect("admin auth lock poisoned");
        st.sessions.remove(&token);
    }
    let cookie = format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    resp
}

async fn get_meta(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    let http_port = *state.http_port.lock().unwrap();
    Json(json!({
        "wsPort": state.ws_port,
        "httpPort": http_port,
        "publicHost": state.public_host.address,
        "publicIface": state.public_host.iface,
        "publicKind": state.public_host.kind,
        "serverSha256": state.server_integrity.sha256,
        "serverExeSize": state.server_integrity.exe_size,
        "serverVersion": state.server_integrity.version,
        "serverPlatform": state.server_integrity.platform(),
    }))
    .into_response()
}

async fn get_policy(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    Json(json!({ "policy": state.policy_store.get_all() })).into_response()
}

async fn put_policy(
    State(state): State<AdminState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    if !is_json_content_type(&headers) {
        return unsupported_media_resp();
    }
    let body = match parse_json_body(&bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state.policy_store.update(&body) {
        Ok(updated) => Json(json!({ "policy": updated })).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

struct SessionRow {
    id: String,
    username: String,
    fingerprint: Option<String>,
    installation_id: Option<String>,
    device_json: Option<String>,
    client_ip: Option<String>,
    created_at: i64,
    ended_at: Option<i64>,
    last_event_at: Option<i64>,
    client_sha256: Option<String>,
    client_version: Option<String>,
    client_platform: Option<String>,
    checksum_status: Option<String>,
}

struct LatestShot {
    seq: i64,
    captured_at: Option<i64>,
    received_at: i64,
    bytes: i64,
}

async fn list_sessions(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }

    let policy = state.policy_store.get_all();
    let cross_use_sets = build_cross_use_sets(&state.db);
    let now = now_ms();

    let focus_sql = FOCUS_EVENT_TYPES
        .iter()
        .map(|t| format!("'{t}'"))
        .collect::<Vec<_>>()
        .join(",");
    let ai_sql = AI_EVENT_TYPES
        .iter()
        .map(|t| format!("'{t}'"))
        .collect::<Vec<_>>()
        .join(",");

    let (sessions, stats_map, latest_shots) = state.db.with_conn(|conn| {
        let mut sessions = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, username, fingerprint, installation_id, device_json, client_ip, created_at, ended_at, last_event_at,
                    client_sha256, client_version, client_platform, checksum_status
             FROM sessions
             ORDER BY created_at DESC",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(SessionRow {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    fingerprint: r.get(2)?,
                    installation_id: r.get(3)?,
                    device_json: r.get(4)?,
                    client_ip: r.get(5)?,
                    created_at: r.get(6)?,
                    ended_at: r.get(7)?,
                    last_event_at: r.get(8)?,
                    client_sha256: r.get(9)?,
                    client_version: r.get(10)?,
                    client_platform: r.get(11)?,
                    checksum_status: r.get(12)?,
                })
            }) {
                sessions.extend(rows.flatten());
            }
        }

        let mut stats_map: HashMap<String, EventStats> = HashMap::new();
        let stats_query = format!(
            "SELECT
                session_id,
                COUNT(*) AS total_count,
                SUM(CASE WHEN level = 'warning' THEN 1 ELSE 0 END) AS warning_count,
                SUM(CASE WHEN type = 'screen_switch' THEN 1 ELSE 0 END) AS switch_count,
                SUM(CASE WHEN type = 'screen_stop' THEN 1 ELSE 0 END) AS screen_stop_count,
                SUM(CASE WHEN type IN ({focus_sql}) THEN 1 ELSE 0 END) AS focus_count,
                SUM(CASE WHEN type IN ({ai_sql}) THEN 1 ELSE 0 END) AS ai_count,
                SUM(CASE WHEN type = 'stealth_window' THEN 1 ELSE 0 END) AS stealth_count
             FROM events
             GROUP BY session_id"
        );
        if let Ok(mut stmt) = conn.prepare(&stats_query) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    EventStats {
                        total_count: r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                        warning_count: r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                        switch_count: r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                        screen_stop_count: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                        focus_count: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                        ai_count: r.get::<_, Option<i64>>(6)?.unwrap_or(0),
                        stealth_count: r.get::<_, Option<i64>>(7)?.unwrap_or(0),
                    },
                ))
            }) {
                for (sid, st) in rows.flatten() {
                    stats_map.insert(sid, st);
                }
            }
        }

        let mut latest_shots: HashMap<String, LatestShot> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT s1.session_id, s1.seq, s1.captured_at, s1.received_at, s1.bytes
             FROM screenshots s1
             INNER JOIN (
               SELECT session_id, MAX(seq) AS max_seq
               FROM screenshots
               GROUP BY session_id
             ) s2 ON s1.session_id = s2.session_id AND s1.seq = s2.max_seq",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    LatestShot {
                        seq: r.get(1)?,
                        captured_at: r.get(2)?,
                        received_at: r.get(3)?,
                        bytes: r.get(4)?,
                    },
                ))
            }) {
                for (sid, shot) in rows.flatten() {
                    latest_shots.insert(sid, shot);
                }
            }
        }

        (sessions, stats_map, latest_shots)
    });

    let baselines = state.db.list_checksum_baselines();

    let items: Vec<Value> = sessions
        .into_iter()
        .map(|s| {
            let device = safe_parse_json(s.device_json.as_deref());
            let stats = stats_map.get(&s.id).copied().unwrap_or_default();
            let last_shot = latest_shots.get(&s.id);
            let pub_status = state.ws_hub.get_publisher_status(&s.id);
            let last_shot_at = last_shot.map(|sc| {
                if sc.received_at > 0 {
                    sc.received_at
                } else {
                    sc.captured_at.unwrap_or(0)
                }
            });

            let (eff_checksum_status, baseline_active) = evaluate_checksum_with_baselines(
                s.client_sha256.as_deref(),
                s.client_platform.as_deref(),
                s.checksum_status.as_deref(),
                &policy.checksum_mode,
                policy.auto_checksum,
                &policy.allowed_client_checksums,
                &baselines,
            );

            let risks = compute_risk_flags(RiskInput {
                username: &s.username,
                installation_id: s.installation_id.as_deref(),
                device: device.as_ref(),
                event_stats: stats,
                last_screenshot_at: last_shot_at,
                publisher_online: pub_status.online,
                screenshot_interval_seconds: policy.screenshot_interval_seconds,
                cross_use_sets: &cross_use_sets,
                checksum_status: eff_checksum_status,
                checksum_whitelist_active: baseline_active,
                now_ms: now,
            });

            let status = if s.ended_at.is_some() {
                "ended"
            } else if pub_status.online {
                "online"
            } else {
                "offline"
            };

            let last_shot_json = last_shot.map(|sc| {
                json!({
                    "seq": sc.seq,
                    "capturedAt": sc.captured_at,
                    "receivedAt": sc.received_at,
                    "bytes": sc.bytes,
                })
            });

            json!({
                "id": s.id,
                "username": s.username,
                "fingerprint": s.fingerprint,
                "installationId": s.installation_id,
                "clientIp": s.client_ip,
                "clientSha256": s.client_sha256,
                "clientVersion": s.client_version,
                "clientPlatform": s.client_platform,
                "checksumStatus": eff_checksum_status,
                "createdAt": s.created_at,
                "endedAt": s.ended_at,
                "lastEventAt": s.last_event_at,
                "status": status,
                "online": pub_status.online,
                "lastHeartbeat": pub_status.last_heartbeat,
                "warningCount": stats.warning_count,
                "switchCount": stats.switch_count,
                "aiCount": stats.ai_count,
                "stealthCount": stats.stealth_count,
                "eventCount": stats.total_count,
                "lastScreenshot": last_shot_json,
                "risks": risks,
            })
        })
        .collect();

    Json(json!({ "sessions": items })).into_response()
}

struct EventRow {
    id: String,
    local_session_id: Option<String>,
    at: i64,
    evt_type: String,
    name: Option<String>,
    level: String,
    detail: Option<String>,
    url: Option<String>,
    tab_id: Option<i64>,
    received_at: i64,
}

struct ShotRow {
    seq: i64,
    event_id: Option<String>,
    burst_index: Option<i64>,
    captured_at: Option<i64>,
    url: Option<String>,
    bytes: i64,
    received_at: i64,
}

fn load_session_row(db: &DbPool, id: &str) -> Option<SessionRow> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT id, username, fingerprint, installation_id, device_json, client_ip, created_at, ended_at, last_event_at,
                    client_sha256, client_version, client_platform, checksum_status
             FROM sessions WHERE id = ?1",
            [id],
            |r| {
                Ok(SessionRow {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    fingerprint: r.get(2)?,
                    installation_id: r.get(3)?,
                    device_json: r.get(4)?,
                    client_ip: r.get(5)?,
                    created_at: r.get(6)?,
                    ended_at: r.get(7)?,
                    last_event_at: r.get(8)?,
                    client_sha256: r.get(9)?,
                    client_version: r.get(10)?,
                    client_platform: r.get(11)?,
                    checksum_status: r.get(12)?,
                })
            },
        )
        .ok()
    })
}

async fn get_session_detail(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }

    let Some(s) = load_session_row(&state.db, &id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "会话不存在" }))).into_response();
    };

    let policy = state.policy_store.get_all();
    let device = safe_parse_json(s.device_json.as_deref());
    let pub_status = state.ws_hub.get_publisher_status(&s.id);
    let cross_use_sets = build_cross_use_sets(&state.db);
    let now = now_ms();

    let (events, screenshots) = state.db.with_conn(|conn| {
        let mut events = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
             FROM events WHERE session_id = ?1 ORDER BY at ASC, rowid ASC",
        ) {
            if let Ok(rows) = stmt.query_map([&s.id], |r| {
                Ok(EventRow {
                    id: r.get(0)?,
                    local_session_id: r.get(1)?,
                    at: r.get(2)?,
                    evt_type: r.get(3)?,
                    name: r.get(4)?,
                    level: r.get(5)?,
                    detail: r.get(6)?,
                    url: r.get(7)?,
                    tab_id: r.get(8)?,
                    received_at: r.get(9)?,
                })
            }) {
                events.extend(rows.flatten());
            }
        }

        let mut shots = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT seq, event_id, burst_index, captured_at, url, bytes, received_at
             FROM screenshots WHERE session_id = ?1 ORDER BY seq ASC",
        ) {
            if let Ok(rows) = stmt.query_map([&s.id], |r| {
                Ok(ShotRow {
                    seq: r.get(0)?,
                    event_id: r.get(1)?,
                    burst_index: r.get(2)?,
                    captured_at: r.get(3)?,
                    url: r.get(4)?,
                    bytes: r.get(5)?,
                    received_at: r.get(6)?,
                })
            }) {
                shots.extend(rows.flatten());
            }
        }

        (events, shots)
    });

    let mut stats = EventStats::default();
    stats.total_count = events.len() as i64;
    for evt in &events {
        if evt.level == "warning" {
            stats.warning_count += 1;
        }
        if evt.evt_type == "screen_switch" {
            stats.switch_count += 1;
        }
        if evt.evt_type == "screen_stop" {
            stats.screen_stop_count += 1;
        }
        if is_focus_event(&evt.evt_type) {
            stats.focus_count += 1;
        }
        if is_ai_event(&evt.evt_type) {
            stats.ai_count += 1;
        }
        if is_stealth_event(&evt.evt_type) {
            stats.stealth_count += 1;
        }
    }

    let last_shot_at = screenshots.last().map(|sc| {
        if sc.received_at > 0 {
            sc.received_at
        } else {
            sc.captured_at.unwrap_or(0)
        }
    });

    let baselines = state.db.list_checksum_baselines();
    let (eff_checksum_status, baseline_active) = evaluate_checksum_with_baselines(
        s.client_sha256.as_deref(),
        s.client_platform.as_deref(),
        s.checksum_status.as_deref(),
        &policy.checksum_mode,
        policy.auto_checksum,
        &policy.allowed_client_checksums,
        &baselines,
    );

    let risks = compute_risk_flags(RiskInput {
        username: &s.username,
        installation_id: s.installation_id.as_deref(),
        device: device.as_ref(),
        event_stats: stats,
        last_screenshot_at: last_shot_at,
        publisher_online: pub_status.online,
        screenshot_interval_seconds: policy.screenshot_interval_seconds,
        cross_use_sets: &cross_use_sets,
        checksum_status: eff_checksum_status,
        checksum_whitelist_active: baseline_active,
        now_ms: now,
    });

    let status = if s.ended_at.is_some() {
        "ended"
    } else if pub_status.online {
        "online"
    } else {
        "offline"
    };

    let events_json: Vec<Value> = events
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "localSessionId": e.local_session_id,
                "at": e.at,
                "type": e.evt_type,
                "name": e.name,
                "level": e.level,
                "detail": e.detail,
                "url": e.url,
                "tabId": e.tab_id,
                "receivedAt": e.received_at,
            })
        })
        .collect();

    let shots_json: Vec<Value> = screenshots
        .into_iter()
        .map(|sc| {
            json!({
                "seq": sc.seq,
                "eventId": sc.event_id,
                "burstIndex": sc.burst_index,
                "capturedAt": sc.captured_at,
                "url": sc.url,
                "bytes": sc.bytes,
                "receivedAt": sc.received_at,
            })
        })
        .collect();

    Json(json!({
        "session": {
            "id": s.id,
            "username": s.username,
            "fingerprint": s.fingerprint,
            "installationId": s.installation_id,
            "clientIp": s.client_ip,
            "clientSha256": s.client_sha256,
            "clientVersion": s.client_version,
            "clientPlatform": s.client_platform,
            "checksumStatus": eff_checksum_status,
            "createdAt": s.created_at,
            "endedAt": s.ended_at,
            "lastEventAt": s.last_event_at,
            "status": status,
            "online": pub_status.online,
            "lastHeartbeat": pub_status.last_heartbeat,
            "device": device,
            "warningCount": stats.warning_count,
            "switchCount": stats.switch_count,
            "aiCount": stats.ai_count,
            "stealthCount": stats.stealth_count,
            "risks": risks,
        },
        "events": events_json,
        "screenshots": shots_json,
    }))
    .into_response()
}

async fn get_screenshot(
    State(state): State<AdminState>,
    Path((id, seq_str)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }

    let Ok(seq) = seq_str.parse::<i64>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "截图序号无效" })),
        )
            .into_response();
    };
    if seq < 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "截图序号无效" })),
        )
            .into_response();
    }

    let rel_file: Option<String> = state.db.with_conn(|conn| {
        conn.query_row(
            "SELECT file FROM screenshots WHERE session_id = ?1 AND seq = ?2",
            rusqlite::params![id, seq],
            |r| r.get(0),
        )
        .ok()
    });

    let Some(rel_file) = rel_file else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "截图不存在" }))).into_response();
    };

    let Ok(root_resolved) = state.screenshots_dir.canonicalize() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "截图文件不存在" }))).into_response();
    };
    let candidate = root_resolved.join(rel_file.replace('/', std::path::MAIN_SEPARATOR_STR));
    let Ok(full_resolved) = candidate.canonicalize() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "截图文件不存在" }))).into_response();
    };
    if !full_resolved.starts_with(&root_resolved) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "路径无效" }))).into_response();
    }

    match fs::read(&full_resolved) {
        Ok(bytes) => {
            let mut resp = (StatusCode::OK, bytes).into_response();
            resp.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
            resp
        }
        Err(_) => {
            (StatusCode::NOT_FOUND, Json(json!({ "error": "截图文件不存在" }))).into_response()
        }
    }
}

async fn issue_viewer_ticket(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    if !is_json_content_type(&headers) {
        return unsupported_media_resp();
    }
    if load_session_row(&state.db, &id).is_none() {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "会话不存在" }))).into_response();
    }
    let ticket = state.ws_hub.issue_viewer_ticket(&id);
    Json(json!({ "ticket": ticket })).into_response()
}

async fn export_events_csv(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    let Some(s) = load_session_row(&state.db, &id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "会话不存在" }))).into_response();
    };

    let events = state.db.with_conn(|conn| {
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
             FROM events WHERE session_id = ?1 ORDER BY at ASC, rowid ASC",
        ) {
            if let Ok(rows) = stmt.query_map([&s.id], |r| {
                Ok(EventRow {
                    id: r.get(0)?,
                    local_session_id: r.get(1)?,
                    at: r.get(2)?,
                    evt_type: r.get(3)?,
                    name: r.get(4)?,
                    level: r.get(5)?,
                    detail: r.get(6)?,
                    url: r.get(7)?,
                    tab_id: r.get(8)?,
                    received_at: r.get(9)?,
                })
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    });

    let header_cols = ["事件ID", "发生时间", "类型", "名称", "级别", "详情", "页面URL", "标签页ID"];
    let mut lines = vec![header_cols
        .iter()
        .map(|c| csv_cell(c))
        .collect::<Vec<_>>()
        .join(",")];

    for evt in events {
        let dt = DateTime::<Utc>::from_timestamp_millis(evt.at)
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_default();
        let tab_str = evt.tab_id.map(|t| t.to_string()).unwrap_or_default();
        let row = [
            evt.id.as_str(),
            dt.as_str(),
            evt.evt_type.as_str(),
            evt.name.as_deref().unwrap_or(""),
            evt.level.as_str(),
            evt.detail.as_deref().unwrap_or(""),
            evt.url.as_deref().unwrap_or(""),
            tab_str.as_str(),
        ];
        lines.push(row.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
    }

    let content = format!("\u{FEFF}{}\r\n", lines.join("\r\n"));
    let encoded_id = utf8_percent_encode(&s.id, NON_ALPHANUMERIC).to_string();
    let mut resp = (StatusCode::OK, content).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"events-{encoded_id}.csv\""))
    {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
    }
    resp
}

async fn download_plugin_zip(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    let host = &state.public_host.address;
    let http_port = *state.http_port.lock().unwrap();
    let ws_port = state.ws_port;
    let enrollment_token = state.policy_store.get_all().enrollment_token;

    let built = match build_plugin_files(
        &state.plugin_template_dir,
        host,
        http_port,
        ws_port,
        &enrollment_token,
    ) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
    };

    let buf = match plugin_zip_buffer(&built.files) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
    };

    let ascii_host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let utf8_name =
        utf8_percent_encode(&format!("浙江经济职业技术学院-{host}.zip"), NON_ALPHANUMERIC)
            .to_string();

    let mut resp = (StatusCode::OK, buf).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    if let Ok(hv) = HeaderValue::from_str(&format!(
        "attachment; filename=\"zjtie-plugin-{ascii_host}.zip\"; filename*=UTF-8''{utf8_name}"
    )) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
    }
    resp
}

async fn list_alerts(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }

    let alerts: Vec<Value> = state.db.with_conn(|conn| {
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT e.id, e.session_id, s.username, e.at, e.type, e.name, e.level, e.detail
             FROM events e
             JOIN sessions s ON s.id = e.session_id
             WHERE e.type IN ('ai_traffic','ai_window','stealth_window','checksum_mismatch')
             ORDER BY e.at DESC, e.rowid DESC
             LIMIT 50",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "sessionId": r.get::<_, String>(1)?,
                    "username": r.get::<_, String>(2)?,
                    "at": r.get::<_, i64>(3)?,
                    "type": r.get::<_, String>(4)?,
                    "name": r.get::<_, Option<String>>(5)?,
                    "level": r.get::<_, String>(6)?,
                    "detail": r.get::<_, Option<String>>(7)?,
                }))
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    });

    Json(json!({ "alerts": alerts })).into_response()
}

async fn admin_event_stream(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    let rx = state.admin_events_tx.subscribe();
    let initial = stream::once(async {
        Ok::<Event, Infallible>(Event::default().event("ready").data("{\"ok\":true}"))
    });
    let updates = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    return Some((
                        Ok::<Event, Infallible>(Event::default().event("update").data(msg)),
                        rx,
                    ));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    return Some((
                        Ok::<Event, Infallible>(
                            Event::default()
                                .event("update")
                                .data("{\"kind\":\"resync\"}"),
                        ),
                        rx,
                    ));
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    let combined = futures_util::StreamExt::chain(initial, updates);
    let mut resp = Sse::new(combined)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ping"),
        )
        .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache"),
    );
    resp.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

fn dir_size_bytes(path: &std::path::Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                let (b, f) = dir_size_bytes(&p);
                bytes = bytes.saturating_add(b);
                files = files.saturating_add(f);
            } else if meta.is_file() {
                bytes = bytes.saturating_add(meta.len());
                files = files.saturating_add(1);
            }
        }
    }
    (bytes, files)
}

fn db_total_bytes(db_file: &std::path::Path) -> u64 {
    let mut total = fs::metadata(db_file).map(|m| m.len()).unwrap_or(0);
    let base = db_file.to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{base}{suffix}"));
        if let Ok(m) = fs::metadata(&side) {
            total = total.saturating_add(m.len());
        }
    }
    total
}

fn safe_session_id_path(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 100
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn remove_session_screenshots_dir(root: &std::path::Path, session_id: &str) -> u64 {
    if !safe_session_id_path(session_id) {
        return 0;
    }
    let dir = root.join(session_id);
    if !dir.exists() {
        return 0;
    }
    let (bytes, _) = dir_size_bytes(&dir);
    let _ = fs::remove_dir_all(&dir);
    bytes
}

fn remove_all_screenshots_contents(root: &std::path::Path) -> u64 {
    let (bytes, _) = dir_size_bytes(root);
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
    bytes
}

async fn get_storage_stats(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    let online_ids = state.ws_hub.online_session_ids();
    let (session_count, ended_count, online_count, event_count, screenshot_count) =
        state.db.with_conn(|conn| {
            let mut total_s = 0i64;
            let mut ended_s = 0i64;
            let mut online_s = 0i64;
            if let Ok(mut stmt) = conn.prepare("SELECT id, ended_at FROM sessions") {
                if let Ok(rows) =
                    stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)))
                {
                    for (sid, ended_at) in rows.flatten() {
                        total_s += 1;
                        if ended_at.is_some() {
                            ended_s += 1;
                        } else if online_ids.contains(&sid) {
                            online_s += 1;
                        }
                    }
                }
            }
            let evts: i64 = conn
                .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
                .unwrap_or(0);
            let shots: i64 = conn
                .query_row("SELECT COUNT(*) FROM screenshots", [], |r| r.get(0))
                .unwrap_or(0);
            (total_s, ended_s, online_s, evts, shots)
        });

    let offline_count = (session_count - ended_count - online_count).max(0);
    let (screenshot_bytes, screenshot_files) = dir_size_bytes(&state.screenshots_dir);
    let db_bytes = db_total_bytes(&state.db_file);

    Json(json!({
        "sessionCount": session_count,
        "onlineCount": online_count,
        "endedCount": ended_count,
        "offlineCount": offline_count,
        "eventCount": event_count,
        "screenshotCount": screenshot_count,
        "screenshotFiles": screenshot_files,
        "screenshotBytes": screenshot_bytes,
        "dbBytes": db_bytes,
        "totalBytes": screenshot_bytes.saturating_add(db_bytes),
    }))
    .into_response()
}

async fn delete_session(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    if load_session_row(&state.db, &id).is_none() {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "会话不存在" }))).into_response();
    }

    state.ws_hub.disconnect_session(&id);
    let counts = match state.db.delete_sessions_by_ids(&[id.clone()]) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
    };
    let freed_bytes = remove_session_screenshots_dir(&state.screenshots_dir, &id);
    state.db.checkpoint_and_vacuum(false);

    let _ = state.admin_events_tx.send(
        json!({
            "kind": "cleanup",
            "scope": "session",
            "sessionId": id,
            "at": now_ms(),
        })
        .to_string(),
    );

    Json(json!({
        "ok": true,
        "deletedSessions": counts.deleted_sessions,
        "deletedEvents": counts.deleted_events,
        "deletedScreenshots": counts.deleted_screenshots,
        "freedBytes": freed_bytes,
    }))
    .into_response()
}

async fn run_cleanup(
    State(state): State<AdminState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    if !is_json_content_type(&headers) {
        return unsupported_media_resp();
    }
    let body = match parse_json_body(&bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };

    let mode = body
        .get("mode")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let now = now_ms();

    match mode {
        "ended" => {
            let target_ids: Vec<String> = state.db.with_conn(|conn| {
                let mut out = Vec::new();
                if let Ok(mut stmt) =
                    conn.prepare("SELECT id FROM sessions WHERE ended_at IS NOT NULL")
                {
                    if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                        out.extend(rows.flatten());
                    }
                }
                out
            });
            for sid in &target_ids {
                state.ws_hub.disconnect_session(sid);
            }
            let counts = match state.db.delete_sessions_by_ids(&target_ids) {
                Ok(c) => c,
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e })))
                        .into_response()
                }
            };
            let mut freed_bytes = 0u64;
            for sid in &target_ids {
                freed_bytes = freed_bytes
                    .saturating_add(remove_session_screenshots_dir(&state.screenshots_dir, sid));
            }
            state.db.checkpoint_and_vacuum(!target_ids.is_empty());

            let _ = state.admin_events_tx.send(
                json!({ "kind": "cleanup", "mode": "ended", "at": now }).to_string(),
            );
            Json(json!({
                "ok": true,
                "mode": "ended",
                "deletedSessions": counts.deleted_sessions,
                "deletedEvents": counts.deleted_events,
                "deletedScreenshots": counts.deleted_screenshots,
                "freedBytes": freed_bytes,
            }))
            .into_response()
        }
        "offline" => {
            let online_ids = state.ws_hub.online_session_ids();
            let target_ids: Vec<String> = state.db.with_conn(|conn| {
                let mut out = Vec::new();
                if let Ok(mut stmt) = conn.prepare("SELECT id, ended_at FROM sessions") {
                    if let Ok(rows) = stmt.query_map([], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
                    }) {
                        for (sid, ended_at) in rows.flatten() {
                            if ended_at.is_some() || !online_ids.contains(&sid) {
                                out.push(sid);
                            }
                        }
                    }
                }
                out
            });
            for sid in &target_ids {
                state.ws_hub.disconnect_session(sid);
            }
            let counts = match state.db.delete_sessions_by_ids(&target_ids) {
                Ok(c) => c,
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e })))
                        .into_response()
                }
            };
            let mut freed_bytes = 0u64;
            for sid in &target_ids {
                freed_bytes = freed_bytes
                    .saturating_add(remove_session_screenshots_dir(&state.screenshots_dir, sid));
            }
            state.db.checkpoint_and_vacuum(!target_ids.is_empty());

            let _ = state.admin_events_tx.send(
                json!({ "kind": "cleanup", "mode": "offline", "at": now }).to_string(),
            );
            Json(json!({
                "ok": true,
                "mode": "offline",
                "deletedSessions": counts.deleted_sessions,
                "deletedEvents": counts.deleted_events,
                "deletedScreenshots": counts.deleted_screenshots,
                "freedBytes": freed_bytes,
            }))
            .into_response()
        }
        "older_than" => {
            let hours = body
                .get("olderThanHours")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if hours == 0 || hours > 24 * 365 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "请指定有效的小时数 olderThanHours (1 - 8760)" })),
                )
                    .into_response();
            }
            let cutoff = now.saturating_sub((hours as i64).saturating_mul(3600 * 1000));
            let online_ids = state.ws_hub.online_session_ids();
            let target_ids: Vec<String> = state.db.with_conn(|conn| {
                let mut out = Vec::new();
                if let Ok(mut stmt) =
                    conn.prepare("SELECT id FROM sessions WHERE created_at < ?1")
                {
                    if let Ok(rows) = stmt.query_map([cutoff], |r| r.get::<_, String>(0)) {
                        for sid in rows.flatten() {
                            if !online_ids.contains(&sid) {
                                out.push(sid);
                            }
                        }
                    }
                }
                out
            });
            let counts = match state.db.delete_sessions_by_ids(&target_ids) {
                Ok(c) => c,
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e })))
                        .into_response()
                }
            };
            let mut freed_bytes = 0u64;
            for sid in &target_ids {
                freed_bytes = freed_bytes
                    .saturating_add(remove_session_screenshots_dir(&state.screenshots_dir, sid));
            }
            state.db.checkpoint_and_vacuum(!target_ids.is_empty());

            let _ = state.admin_events_tx.send(
                json!({ "kind": "cleanup", "mode": "older_than", "at": now }).to_string(),
            );
            Json(json!({
                "ok": true,
                "mode": "older_than",
                "olderThanHours": hours,
                "deletedSessions": counts.deleted_sessions,
                "deletedEvents": counts.deleted_events,
                "deletedScreenshots": counts.deleted_screenshots,
                "freedBytes": freed_bytes,
            }))
            .into_response()
        }
        "screenshots_only" => {
            let deleted_shots = match state.db.clear_all_screenshots() {
                Ok(n) => n,
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e })))
                        .into_response()
                }
            };
            let freed_bytes = remove_all_screenshots_contents(&state.screenshots_dir);
            state.db.checkpoint_and_vacuum(true);

            let _ = state.admin_events_tx.send(
                json!({ "kind": "cleanup", "mode": "screenshots_only", "at": now }).to_string(),
            );
            Json(json!({
                "ok": true,
                "mode": "screenshots_only",
                "deletedSessions": 0,
                "deletedEvents": 0,
                "deletedScreenshots": deleted_shots,
                "freedBytes": freed_bytes,
            }))
            .into_response()
        }
        "all" => {
            let confirmed = body.get("confirm").and_then(|v| v.as_bool()).unwrap_or(false);
            if !confirmed {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "清空全部数据必须携带 confirm=true 确认参数" })),
                )
                    .into_response();
            }
            state.ws_hub.disconnect_all_sessions();
            let counts = match state.db.clear_all_data() {
                Ok(c) => c,
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e })))
                        .into_response()
                }
            };
            let freed_bytes = remove_all_screenshots_contents(&state.screenshots_dir);
            state.db.checkpoint_and_vacuum(true);

            let _ = state.admin_events_tx.send(
                json!({ "kind": "cleanup", "mode": "all", "at": now }).to_string(),
            );
            Json(json!({
                "ok": true,
                "mode": "all",
                "deletedSessions": counts.deleted_sessions,
                "deletedEvents": counts.deleted_events,
                "deletedScreenshots": counts.deleted_screenshots,
                "freedBytes": freed_bytes,
            }))
            .into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "不支持的清理模式（可选：ended / offline / older_than / screenshots_only / all）"
            })),
        )
            .into_response(),
    }
}

async fn get_checksums(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    let policy = state.policy_store.get_all();
    let baselines = state.db.list_checksum_baselines();
    Json(json!({
        "checksumMode": policy.checksum_mode,
        "autoChecksum": policy.auto_checksum,
        "allowedClientChecksums": policy.allowed_client_checksums,
        "baselines": baselines,
        "serverSha256": state.server_integrity.sha256,
        "serverVersion": state.server_integrity.version,
        "serverPlatform": state.server_integrity.platform(),
        "serverExeSize": state.server_integrity.exe_size,
    }))
    .into_response()
}

async fn put_checksums(
    State(state): State<AdminState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    if !is_json_content_type(&headers) {
        return unsupported_media_resp();
    }
    let body = match parse_json_body(&bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mode = body
        .get("checksumMode")
        .and_then(|v| v.as_str())
        .unwrap_or("audit");
    let auto_checksum = body.get("autoChecksum").and_then(|v| v.as_bool());
    let allowed = body
        .get("allowedClientChecksums")
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    match state
        .policy_store
        .update_checksums(mode, auto_checksum, &allowed)
    {
        Ok(updated) => {
            let _ = state.admin_events_tx.send(
                json!({ "kind": "policy_updated", "at": now_ms() }).to_string(),
            );
            Json(json!({
                "policy": updated,
                "baselines": state.db.list_checksum_baselines(),
            }))
            .into_response()
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

async fn rescan_checksums(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    let discovered = discover_client_checksums(&state.data_dir, &state.server_integrity.sha256);
    let now = now_ms();
    state.db.clear_baselines_by_source("sha256sums_file");
    let count = discovered.len();
    for item in discovered {
        state.db.upsert_checksum_baseline(
            &item.platform,
            &item.sha256,
            "sha256sums_file",
            &item.label,
            now,
        );
    }
    let _ = state
        .admin_events_tx
        .send(json!({ "kind": "policy_updated", "at": now }).to_string());
    Json(json!({
        "ok": true,
        "loadedCount": count,
        "baselines": state.db.list_checksum_baselines(),
    }))
    .into_response()
}

async fn reset_auto_baselines(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    let cleared = state.db.clear_baselines_by_source("auto_baseline");
    let _ = state
        .admin_events_tx
        .send(json!({ "kind": "policy_updated", "at": now_ms() }).to_string());
    Json(json!({
        "ok": true,
        "cleared": cleared,
        "baselines": state.db.list_checksum_baselines(),
    }))
    .into_response()
}

async fn delete_baseline(
    State(state): State<AdminState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    if !is_json_content_type(&headers) {
        return unsupported_media_resp();
    }
    let body = match parse_json_body(&bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let platform = body.get("platform").and_then(|v| v.as_str()).unwrap_or("");
    let sha256 = body.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
    if platform.is_empty() || sha256.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "缺少 platform 或 sha256 参数" })),
        )
            .into_response();
    }
    let deleted = state.db.delete_checksum_baseline(platform, sha256);
    let _ = state
        .admin_events_tx
        .send(json!({ "kind": "policy_updated", "at": now_ms() }).to_string());
    Json(json!({
        "ok": true,
        "deleted": deleted,
        "baselines": state.db.list_checksum_baselines(),
    }))
    .into_response()
}

async fn trust_checksum(
    State(state): State<AdminState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_resp();
    }
    if !is_json_content_type(&headers) {
        return unsupported_media_resp();
    }
    let body = match parse_json_body(&bytes) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let sha = body.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
    match state.policy_store.trust_client_checksum(sha) {
        Ok(updated) => {
            let _ = state.admin_events_tx.send(
                json!({ "kind": "policy_updated", "at": now_ms() }).to_string(),
            );
            Json(json!({ "policy": updated })).into_response()
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

pub fn create_admin_router(state: AdminState) -> Router {
    Router::new()
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/meta", get(get_meta))
        .route("/policy", get(get_policy).put(put_policy))
        .route("/checksums", get(get_checksums).put(put_checksums))
        .route("/checksums/trust", post(trust_checksum))
        .route("/checksums/rescan", post(rescan_checksums))
        .route("/checksums/reset-auto", post(reset_auto_baselines))
        .route("/checksums/baselines/delete", post(delete_baseline))
        .route("/storage", get(get_storage_stats))
        .route("/cleanup", post(run_cleanup))
        .route("/alerts", get(list_alerts))
        .route("/stream", get(admin_event_stream))
        .route("/sessions", get(list_sessions))
        .route("/sessions/{id}", get(get_session_detail).delete(delete_session))
        .route("/sessions/{id}/screenshots/{seq}", get(get_screenshot))
        .route("/sessions/{id}/viewer-ticket", post(issue_viewer_ticket))
        .route("/sessions/{id}/events.csv", get(export_events_csv))
        .route("/plugin.zip", get(download_plugin_zip))
        .with_state(state)
}

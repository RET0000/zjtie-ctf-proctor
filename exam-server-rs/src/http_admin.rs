use crate::auth::{hash_token, timing_safe_equal_str};
use crate::config::now_ms;
use crate::db::{CleanupCounts, DbPool};
use crate::integrity::{
    discover_client_checksums, evaluate_checksum_with_baselines, ChecksumBaseline, ServerIntegrity,
};
use crate::netaddr::PublicHost;
use crate::plugin_builder::{build_plugin_files, plugin_zip_buffer};
use crate::policy::{FullPolicy, PolicyStore};
use crate::risk::{
    build_cross_use_sets, compute_risk_flags, is_ai_event, is_focus_event, is_stealth_event,
    CrossUseSets, EventStats, RiskFlag, RiskInput, AI_EVENT_TYPES, FOCUS_EVENT_TYPES,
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
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;

const SESSION_TTL_MS: i64 = 12 * 60 * 60 * 1000;
const SESSION_PRUNE_INTERVAL_MS: i64 = 60 * 1000;
const LOGIN_WINDOW_MS: i64 = 60 * 1000;
const MAX_LOGIN_FAILS: usize = 5;
const COOKIE_NAME: &str = "exam_admin";

#[derive(Default)]
struct AdminAuthStore {
    login_failures: HashMap<String, Vec<i64>>,
    last_prune_at: i64,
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
        let should_prune = {
            let mut auth_store = self.auth.lock().expect("admin auth lock poisoned");
            auth_store.login_failures.retain(|_, timestamps| {
                timestamps.retain(|ts| now - *ts < LOGIN_WINDOW_MS);
                !timestamps.is_empty()
            });
            if now - auth_store.last_prune_at >= SESSION_PRUNE_INTERVAL_MS {
                auth_store.last_prune_at = now;
                true
            } else {
                false
            }
        };
        if should_prune {
            self.db.prune_expired_admin_sessions(now);
        }
        let Some(token) = extract_cookie(headers, COOKIE_NAME) else {
            return false;
        };
        self.db.has_valid_admin_session(&hash_token(&token), now)
    }

    fn require_auth_and_json(&self, headers: &HeaderMap, bytes: &Bytes) -> Result<Value, Response> {
        if !self.cleanup_and_check_cookie(headers) {
            return Err(unauthorized_response());
        }
        if !is_json_content_type(headers) {
            return Err(unsupported_media_response());
        }
        parse_json_body(bytes)
    }

    fn broadcast_admin_event(&self, payload: Value) {
        let _ = self.admin_events_tx.send(payload.to_string());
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

struct EventRow {
    id: String,
    local_session_id: Option<String>,
    at: i64,
    event_type: String,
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

struct SessionEvaluation<'a> {
    policy: &'a FullPolicy,
    cross_use_sets: &'a CrossUseSets,
    baselines: &'a [ChecksumBaseline],
    now: i64,
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn unauthorized_response() -> Response {
    json_error(StatusCode::UNAUTHORIZED, "未登录或登录已过期")
}

fn unsupported_media_response() -> Response {
    json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "请求体必须是 application/json")
}

fn extract_cookie(headers: &HeaderMap, target_name: &str) -> Option<String> {
    let raw_cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw_cookie.split(';') {
        if let Some((cookie_name, cookie_value)) = part.split_once('=') {
            if cookie_name.trim() == target_name {
                return Some(percent_decode_str(cookie_value.trim()).decode_utf8_lossy().into_owned());
            }
        }
    }
    None
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|val| val.to_str().ok())
        .is_some_and(|content_type| content_type.to_ascii_lowercase().contains("application/json"))
}

fn parse_json_body(bytes: &Bytes) -> Result<Value, Response> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(bytes)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "JSON 格式无效"))
}

fn random_b64url(num_bytes: usize) -> String {
    let mut random_bytes = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut random_bytes);
    URL_SAFE_NO_PAD.encode(&random_bytes)
}

fn csv_cell(value: &str) -> String {
    let cleaned = value.replace("\r\n", " ").replace('\n', " ");
    format!("\"{}\"", cleaned.replace('"', "\"\""))
}

fn safe_parse_json(raw_text: Option<&str>) -> Option<Value> {
    let text = raw_text.filter(|val| !val.is_empty())?;
    serde_json::from_str::<Value>(text).ok()
}

fn map_session_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRow> {
    Ok(SessionRow {
        id: row.get(0)?,
        username: row.get(1)?,
        fingerprint: row.get(2)?,
        installation_id: row.get(3)?,
        device_json: row.get(4)?,
        client_ip: row.get(5)?,
        created_at: row.get(6)?,
        ended_at: row.get(7)?,
        last_event_at: row.get(8)?,
        client_sha256: row.get(9)?,
        client_version: row.get(10)?,
        client_platform: row.get(11)?,
        checksum_status: row.get(12)?,
    })
}

fn load_session_row(db: &DbPool, session_id: &str) -> Option<SessionRow> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT id, username, fingerprint, installation_id, device_json, client_ip, created_at, ended_at, last_event_at,
                    client_sha256, client_version, client_platform, checksum_status
             FROM sessions WHERE id = ?1",
            [session_id],
            map_session_row,
        )
        .ok()
    })
}

fn load_session_events(db: &DbPool, session_id: &str) -> Vec<EventRow> {
    db.with_conn(|conn| {
        let mut events = Vec::new();
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
             FROM events WHERE session_id = ?1 ORDER BY at ASC, rowid ASC",
        ) else {
            return events;
        };
        let Ok(rows) = stmt.query_map([session_id], |row| {
            Ok(EventRow {
                id: row.get(0)?,
                local_session_id: row.get(1)?,
                at: row.get(2)?,
                event_type: row.get(3)?,
                name: row.get(4)?,
                level: row.get(5)?,
                detail: row.get(6)?,
                url: row.get(7)?,
                tab_id: row.get(8)?,
                received_at: row.get(9)?,
            })
        }) else {
            return events;
        };
        events.extend(rows.flatten());
        events
    })
}

fn load_session_screenshots(db: &DbPool, session_id: &str) -> Vec<ShotRow> {
    db.with_conn(|conn| {
        let mut screenshots = Vec::new();
        let Ok(mut stmt) = conn.prepare(
            "SELECT seq, event_id, burst_index, captured_at, url, bytes, received_at
             FROM screenshots WHERE session_id = ?1 ORDER BY seq ASC",
        ) else {
            return screenshots;
        };
        let Ok(rows) = stmt.query_map([session_id], |row| {
            Ok(ShotRow {
                seq: row.get(0)?,
                event_id: row.get(1)?,
                burst_index: row.get(2)?,
                captured_at: row.get(3)?,
                url: row.get(4)?,
                bytes: row.get(5)?,
                received_at: row.get(6)?,
            })
        }) else {
            return screenshots;
        };
        screenshots.extend(rows.flatten());
        screenshots
    })
}

fn is_login_rate_limited(state: &AdminState, client_ip: &str, now: i64) -> bool {
    let mut auth_store = state.auth.lock().expect("admin auth lock poisoned");
    let failures = auth_store
        .login_failures
        .entry(client_ip.to_string())
        .or_default();
    failures.retain(|timestamp| now - *timestamp < LOGIN_WINDOW_MS);
    failures.len() >= MAX_LOGIN_FAILS
}

fn issue_admin_cookie(state: &AdminState, client_ip: &str, now: i64) -> Result<String, String> {
    let token = random_b64url(32);
    let token_hash = hash_token(&token);
    {
        let mut auth_store = state.auth.lock().expect("admin auth lock poisoned");
        auth_store.login_failures.remove(client_ip);
        auth_store.last_prune_at = now;
    }
    state.db.prune_expired_admin_sessions(now);
    state.db.insert_admin_session(&token_hash, now, now + SESSION_TTL_MS)?;
    let encoded_token = utf8_percent_encode(&token, NON_ALPHANUMERIC).to_string();
    Ok(format!(
        "{COOKIE_NAME}={encoded_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        SESSION_TTL_MS / 1000
    ))
}

async fn login(
    State(state): State<AdminState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !is_json_content_type(&headers) {
        return unsupported_media_response();
    }
    let body = match parse_json_body(&bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let client_ip = addr.ip().to_string();
    let now = now_ms();
    if is_login_rate_limited(&state, &client_ip, now) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "登录失败次数过多，请 1 分钟后再试");
    }
    let password = body.get("password").and_then(|val| val.as_str()).unwrap_or("");
    if password.is_empty() || !timing_safe_equal_str(password, &state.admin_password) {
        state
            .auth
            .lock()
            .expect("admin auth lock poisoned")
            .login_failures
            .entry(client_ip)
            .or_default()
            .push(now);
        return json_error(StatusCode::UNAUTHORIZED, "管理密码错误");
    }
    let cookie = match issue_admin_cookie(&state, &client_ip, now) {
        Ok(val) => val,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let mut response = Json(json!({ "ok": true })).into_response();
    if let Ok(header_value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, header_value);
    }
    response
}

async fn logout(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !is_json_content_type(&headers) {
        return unsupported_media_response();
    }
    if let Some(token) = extract_cookie(&headers, COOKIE_NAME) {
        state.db.delete_admin_session(&hash_token(&token));
    }
    let expired_cookie = format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    let mut response = Json(json!({ "ok": true })).into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&expired_cookie).unwrap());
    response
}

async fn get_meta(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let http_port = *state.http_port.lock().unwrap();
    Json(json!({
        "wsPort": state.ws_port,
        "wsPath": "/ws",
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
        return unauthorized_response();
    }
    Json(json!({ "policy": state.policy_store.get_all() })).into_response()
}

async fn put_policy(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let body = match state.require_auth_and_json(&headers, &bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    match state.policy_store.update(&body) {
        Ok(updated) => {
            state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
            Json(json!({ "policy": updated })).into_response()
        }
        Err(err) => json_error(StatusCode::BAD_REQUEST, err),
    }
}

async fn get_admin_rules(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let (version, rules) = state.policy_store.get_rules();
    Json(json!({ "version": version, "rules": rules })).into_response()
}

async fn put_admin_rules(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let body = match state.require_auth_and_json(&headers, &bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let rules_val = body.get("rules").unwrap_or(&body);
    match state.policy_store.update_rules(rules_val) {
        Ok((version, rules)) => {
            state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
            Json(json!({ "version": version, "rules": rules })).into_response()
        }
        Err(err) => json_error(StatusCode::BAD_REQUEST, err),
    }
}

fn query_all_sessions(conn: &rusqlite::Connection) -> Vec<SessionRow> {
    let mut sessions = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, username, fingerprint, installation_id, device_json, client_ip, created_at, ended_at, last_event_at,
                client_sha256, client_version, client_platform, checksum_status
         FROM sessions ORDER BY created_at DESC",
    ) else {
        return sessions;
    };
    if let Ok(rows) = stmt.query_map([], map_session_row) {
        sessions.extend(rows.flatten());
    }
    sessions
}

fn query_event_stats_map(conn: &rusqlite::Connection) -> HashMap<String, EventStats> {
    let focus_sql = FOCUS_EVENT_TYPES.iter().map(|t| format!("'{t}'")).collect::<Vec<_>>().join(",");
    let ai_sql = AI_EVENT_TYPES.iter().map(|t| format!("'{t}'")).collect::<Vec<_>>().join(",");
    let stats_query = format!(
        "SELECT session_id, COUNT(*) AS total_count,
            SUM(CASE WHEN level = 'warning' THEN 1 ELSE 0 END),
            SUM(CASE WHEN type = 'screen_switch' THEN 1 ELSE 0 END),
            SUM(CASE WHEN type = 'screen_stop' THEN 1 ELSE 0 END),
            SUM(CASE WHEN type IN ({focus_sql}) THEN 1 ELSE 0 END),
            SUM(CASE WHEN type IN ({ai_sql}) THEN 1 ELSE 0 END),
            SUM(CASE WHEN type = 'stealth_window' THEN 1 ELSE 0 END)
         FROM events GROUP BY session_id"
    );
    let mut stats_map = HashMap::new();
    let Ok(mut stmt) = conn.prepare(&stats_query) else {
        return stats_map;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            EventStats {
                total_count: row.get::<_, Option<i64>>(1)?.unwrap_or(0),
                warning_count: row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                switch_count: row.get::<_, Option<i64>>(3)?.unwrap_or(0),
                screen_stop_count: row.get::<_, Option<i64>>(4)?.unwrap_or(0),
                focus_count: row.get::<_, Option<i64>>(5)?.unwrap_or(0),
                ai_count: row.get::<_, Option<i64>>(6)?.unwrap_or(0),
                stealth_count: row.get::<_, Option<i64>>(7)?.unwrap_or(0),
            },
        ))
    }) else {
        return stats_map;
    };
    for (session_id, stats) in rows.flatten() {
        stats_map.insert(session_id, stats);
    }
    stats_map
}

fn query_latest_shots_map(conn: &rusqlite::Connection) -> HashMap<String, LatestShot> {
    let mut latest_shots = HashMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT s1.session_id, s1.seq, s1.captured_at, s1.received_at, s1.bytes
         FROM screenshots s1
         INNER JOIN (SELECT session_id, MAX(seq) AS max_seq FROM screenshots GROUP BY session_id) s2
         ON s1.session_id = s2.session_id AND s1.seq = s2.max_seq",
    ) else {
        return latest_shots;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            LatestShot {
                seq: row.get(1)?,
                captured_at: row.get(2)?,
                received_at: row.get(3)?,
                bytes: row.get(4)?,
            },
        ))
    }) else {
        return latest_shots;
    };
    for (session_id, shot) in rows.flatten() {
        latest_shots.insert(session_id, shot);
    }
    latest_shots
}

fn resolve_session_status(ended_at: Option<i64>, publisher_online: bool) -> &'static str {
    if ended_at.is_some() {
        "ended"
    } else if publisher_online {
        "online"
    } else {
        "offline"
    }
}

fn evaluate_session_risks(
    session: &SessionRow,
    device: Option<&Value>,
    stats: EventStats,
    last_shot_at: Option<i64>,
    pub_status: &crate::ws::PublisherStatus,
    eval: &SessionEvaluation<'_>,
) -> (&'static str, Vec<RiskFlag>) {
    let (checksum_status, baseline_active) = evaluate_checksum_with_baselines(
        session.client_sha256.as_deref(),
        session.client_platform.as_deref(),
        session.checksum_status.as_deref(),
        &eval.policy.checksum_mode,
        eval.policy.auto_checksum,
        &eval.policy.allowed_client_checksums,
        eval.baselines,
    );
    let risks = compute_risk_flags(RiskInput {
        username: &session.username,
        installation_id: session.installation_id.as_deref(),
        device,
        event_stats: stats,
        last_screenshot_at: last_shot_at,
        publisher_online: pub_status.online,
        dedup_shot: pub_status.dedup_shot,
        screenshot_interval_seconds: eval.policy.screenshot_interval_seconds,
        cross_use_sets: eval.cross_use_sets,
        checksum_status,
        checksum_whitelist_active: baseline_active,
        now_ms: eval.now,
    });
    (checksum_status, risks)
}

fn format_session_summary(
    session: SessionRow,
    stats: EventStats,
    last_shot: Option<&LatestShot>,
    ws_hub: &WsHub,
    eval: &SessionEvaluation<'_>,
) -> Value {
    let device = safe_parse_json(session.device_json.as_deref());
    let pub_status = ws_hub.get_publisher_status(&session.id);
    let last_shot_at = last_shot.map(|shot| {
        if shot.received_at > 0 { shot.received_at } else { shot.captured_at.unwrap_or(0) }
    });
    let (checksum_status, risks) = evaluate_session_risks(
        &session, device.as_ref(), stats, last_shot_at, &pub_status, eval,
    );
    let status = resolve_session_status(session.ended_at, pub_status.online);
    let last_shot_json = last_shot.map(|shot| {
        json!({ "seq": shot.seq, "capturedAt": shot.captured_at, "receivedAt": shot.received_at, "bytes": shot.bytes })
    });
    json!({
        "id": session.id, "username": session.username, "fingerprint": session.fingerprint,
        "installationId": session.installation_id, "clientIp": session.client_ip,
        "clientSha256": session.client_sha256, "clientVersion": session.client_version,
        "clientPlatform": session.client_platform, "checksumStatus": checksum_status,
        "createdAt": session.created_at, "endedAt": session.ended_at, "lastEventAt": session.last_event_at,
        "status": status, "online": pub_status.online, "lastHeartbeat": pub_status.last_heartbeat,
        "warningCount": stats.warning_count, "switchCount": stats.switch_count,
        "aiCount": stats.ai_count, "stealthCount": stats.stealth_count,
        "eventCount": stats.total_count, "lastScreenshot": last_shot_json, "risks": risks,
    })
}

async fn list_sessions(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let policy = state.policy_store.get_all();
    let cross_use_sets = build_cross_use_sets(&state.db);
    let baselines = state.db.list_checksum_baselines();
    let eval = SessionEvaluation {
        policy: &policy,
        cross_use_sets: &cross_use_sets,
        baselines: &baselines,
        now: now_ms(),
    };
    let (sessions, stats_map, latest_shots) = state.db.with_conn(|conn| {
        (query_all_sessions(conn), query_event_stats_map(conn), query_latest_shots_map(conn))
    });
    let items: Vec<Value> = sessions
        .into_iter()
        .map(|session| {
            let stats = stats_map.get(&session.id).copied().unwrap_or_default();
            let last_shot = latest_shots.get(&session.id);
            format_session_summary(session, stats, last_shot, &state.ws_hub, &eval)
        })
        .collect();
    Json(json!({ "sessions": items })).into_response()
}

fn compute_event_stats(events: &[EventRow]) -> EventStats {
    let mut stats = EventStats {
        total_count: events.len() as i64,
        ..Default::default()
    };
    for event in events {
        if event.level == "warning" { stats.warning_count += 1; }
        if event.event_type == "screen_switch" { stats.switch_count += 1; }
        if event.event_type == "screen_stop" { stats.screen_stop_count += 1; }
        if is_focus_event(&event.event_type) { stats.focus_count += 1; }
        if is_ai_event(&event.event_type) { stats.ai_count += 1; }
        if is_stealth_event(&event.event_type) { stats.stealth_count += 1; }
    }
    stats
}

fn serialize_event_row(event: EventRow) -> Value {
    json!({
        "id": event.id, "localSessionId": event.local_session_id, "at": event.at,
        "type": event.event_type, "name": event.name, "level": event.level,
        "detail": event.detail, "url": event.url, "tabId": event.tab_id,
        "receivedAt": event.received_at,
    })
}

fn serialize_shot_row(shot: ShotRow) -> Value {
    json!({
        "seq": shot.seq, "eventId": shot.event_id, "burstIndex": shot.burst_index,
        "capturedAt": shot.captured_at, "url": shot.url, "bytes": shot.bytes,
        "receivedAt": shot.received_at,
    })
}

fn build_session_detail_payload(
    session: SessionRow,
    device: Option<Value>,
    pub_status: crate::ws::PublisherStatus,
    stats: EventStats,
    checksum_status: &str,
    risks: Vec<RiskFlag>,
    events: Vec<EventRow>,
    screenshots: Vec<ShotRow>,
) -> Value {
    let status = resolve_session_status(session.ended_at, pub_status.online);
    let events_json: Vec<Value> = events.into_iter().map(serialize_event_row).collect();
    let shots_json: Vec<Value> = screenshots.into_iter().map(serialize_shot_row).collect();
    json!({
        "session": {
            "id": session.id, "username": session.username, "fingerprint": session.fingerprint,
            "installationId": session.installation_id, "clientIp": session.client_ip,
            "clientSha256": session.client_sha256, "clientVersion": session.client_version,
            "clientPlatform": session.client_platform, "checksumStatus": checksum_status,
            "createdAt": session.created_at, "endedAt": session.ended_at, "lastEventAt": session.last_event_at,
            "status": status, "online": pub_status.online, "lastHeartbeat": pub_status.last_heartbeat,
            "device": device, "warningCount": stats.warning_count, "switchCount": stats.switch_count,
            "aiCount": stats.ai_count, "stealthCount": stats.stealth_count, "risks": risks,
        },
        "events": events_json, "screenshots": shots_json,
    })
}

async fn get_session_detail(
    State(state): State<AdminState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let Some(session) = load_session_row(&state.db, &session_id) else {
        return json_error(StatusCode::NOT_FOUND, "会话不存在");
    };
    let policy = state.policy_store.get_all();
    let device = safe_parse_json(session.device_json.as_deref());
    let pub_status = state.ws_hub.get_publisher_status(&session.id);
    let cross_use_sets = build_cross_use_sets(&state.db);
    let baselines = state.db.list_checksum_baselines();
    let events = load_session_events(&state.db, &session.id);
    let screenshots = load_session_screenshots(&state.db, &session.id);
    let stats = compute_event_stats(&events);
    let last_shot_at = screenshots.last().map(|shot| {
        if shot.received_at > 0 { shot.received_at } else { shot.captured_at.unwrap_or(0) }
    });
    let eval = SessionEvaluation {
        policy: &policy, cross_use_sets: &cross_use_sets, baselines: &baselines, now: now_ms(),
    };
    let (checksum_status, risks) = evaluate_session_risks(
        &session, device.as_ref(), stats, last_shot_at, &pub_status, &eval,
    );
    let payload = build_session_detail_payload(
        session, device, pub_status, stats, checksum_status, risks, events, screenshots,
    );
    Json(payload).into_response()
}

fn resolve_safe_screenshot_path(screenshots_dir: &FsPath, rel_file: &str) -> Result<PathBuf, Response> {
    let root_resolved = screenshots_dir
        .canonicalize()
        .map_err(|_| json_error(StatusCode::NOT_FOUND, "截图文件不存在"))?;
    let candidate = root_resolved.join(rel_file.replace('/', std::path::MAIN_SEPARATOR_STR));
    let full_resolved = candidate
        .canonicalize()
        .map_err(|_| json_error(StatusCode::NOT_FOUND, "截图文件不存在"))?;
    if !full_resolved.starts_with(&root_resolved) {
        return Err(json_error(StatusCode::FORBIDDEN, "路径无效"));
    }
    Ok(full_resolved)
}

async fn get_screenshot(
    State(state): State<AdminState>,
    Path((session_id, seq_str)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let Some(seq) = seq_str.parse::<i64>().ok().filter(|&val| val >= 0) else {
        return json_error(StatusCode::BAD_REQUEST, "截图序号无效");
    };
    let rel_file: Option<String> = state.db.with_conn(|conn| {
        conn.query_row(
            "SELECT file FROM screenshots WHERE session_id = ?1 AND seq = ?2",
            rusqlite::params![session_id, seq],
            |row| row.get(0),
        )
        .ok()
    });
    let Some(rel_file) = rel_file else {
        return json_error(StatusCode::NOT_FOUND, "截图不存在");
    };
    let full_path = match resolve_safe_screenshot_path(&state.screenshots_dir, &rel_file) {
        Ok(path) => path,
        Err(err_resp) => return err_resp,
    };
    match fs::read(&full_path) {
        Ok(bytes) => {
            let mut response = (StatusCode::OK, bytes).into_response();
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
            response
        }
        Err(_) => json_error(StatusCode::NOT_FOUND, "截图文件不存在"),
    }
}

async fn issue_viewer_ticket(
    State(state): State<AdminState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    if !is_json_content_type(&headers) {
        return unsupported_media_response();
    }
    if load_session_row(&state.db, &session_id).is_none() {
        return json_error(StatusCode::NOT_FOUND, "会话不存在");
    }
    let ticket = state.ws_hub.issue_viewer_ticket(&session_id);
    Json(json!({ "ticket": ticket })).into_response()
}

fn format_events_csv_content(events: &[EventRow]) -> String {
    let header_cols = ["事件ID", "发生时间", "类型", "名称", "级别", "详情", "页面URL", "标签页ID"];
    let mut lines = vec![header_cols.iter().map(|col| csv_cell(col)).collect::<Vec<_>>().join(",")];
    for event in events {
        let occurred_at = DateTime::<Utc>::from_timestamp_millis(event.at)
            .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_default();
        let tab_str = event.tab_id.map(|tab| tab.to_string()).unwrap_or_default();
        let row = [
            event.id.as_str(),
            occurred_at.as_str(),
            event.event_type.as_str(),
            event.name.as_deref().unwrap_or(""),
            event.level.as_str(),
            event.detail.as_deref().unwrap_or(""),
            event.url.as_deref().unwrap_or(""),
            tab_str.as_str(),
        ];
        lines.push(row.iter().map(|col| csv_cell(col)).collect::<Vec<_>>().join(","));
    }
    format!("\u{FEFF}{}\r\n", lines.join("\r\n"))
}

async fn export_events_csv(
    State(state): State<AdminState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let Some(session) = load_session_row(&state.db, &session_id) else {
        return json_error(StatusCode::NOT_FOUND, "会话不存在");
    };
    let events = load_session_events(&state.db, &session.id);
    let csv_content = format_events_csv_content(&events);
    let encoded_id = utf8_percent_encode(&session.id, NON_ALPHANUMERIC).to_string();
    let mut response = (StatusCode::OK, csv_content).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8"));
    if let Ok(header_value) = HeaderValue::from_str(&format!("attachment; filename=\"events-{encoded_id}.csv\"")) {
        response.headers_mut().insert(header::CONTENT_DISPOSITION, header_value);
    }
    response
}

fn sanitize_ascii_host(host: &str) -> String {
    host.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') { ch } else { '_' })
        .collect()
}

async fn download_plugin_zip(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let host = &state.public_host.address;
    let http_port = *state.http_port.lock().unwrap();
    let enrollment_token = state.policy_store.get_all().enrollment_token;
    let built = match build_plugin_files(
        &state.plugin_template_dir, host, http_port, state.ws_port, &enrollment_token,
    ) {
        Ok(plugin) => plugin,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let zip_bytes = match plugin_zip_buffer(&built.files) {
        Ok(bytes) => bytes,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let ascii_host = sanitize_ascii_host(host);
    let utf8_name =
        utf8_percent_encode(&format!("浙江经济职业技术学院-{host}.zip"), NON_ALPHANUMERIC).to_string();
    let mut response = (StatusCode::OK, zip_bytes).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    if let Ok(header_value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"zjtie-plugin-{ascii_host}.zip\"; filename*=UTF-8''{utf8_name}"
    )) {
        response.headers_mut().insert(header::CONTENT_DISPOSITION, header_value);
    }
    response
}

async fn list_alerts(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let alerts: Vec<Value> = state.db.with_conn(|conn| {
        let mut results = Vec::new();
        let Ok(mut stmt) = conn.prepare(
            "SELECT e.id, e.session_id, s.username, e.at, e.type, e.name, e.level, e.detail
             FROM events e JOIN sessions s ON s.id = e.session_id
             WHERE e.type IN ('ai_traffic','ai_window','stealth_window','checksum_mismatch')
             ORDER BY e.at DESC, e.rowid DESC LIMIT 50",
        ) else {
            return results;
        };
        if let Ok(rows) = stmt.query_map([], |row| {
            Ok(json!({
                "id": row.get::<_, String>(0)?, "sessionId": row.get::<_, String>(1)?,
                "username": row.get::<_, String>(2)?, "at": row.get::<_, i64>(3)?,
                "type": row.get::<_, String>(4)?, "name": row.get::<_, Option<String>>(5)?,
                "level": row.get::<_, String>(6)?, "detail": row.get::<_, Option<String>>(7)?,
            }))
        }) {
            results.extend(rows.flatten());
        }
        results
    });
    Json(json!({ "alerts": alerts })).into_response()
}

async fn next_admin_sse_event(
    mut receiver: broadcast::Receiver<String>,
) -> Option<(Result<Event, Infallible>, broadcast::Receiver<String>)> {
    match receiver.recv().await {
        Ok(payload) => Some((Ok(Event::default().event("update").data(payload)), receiver)),
        Err(broadcast::error::RecvError::Lagged(_)) => Some((
            Ok(Event::default().event("update").data("{\"kind\":\"resync\"}")),
            receiver,
        )),
        Err(broadcast::error::RecvError::Closed) => None,
    }
}

async fn admin_event_stream(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let receiver = state.admin_events_tx.subscribe();
    let initial = stream::once(async {
        Ok::<Event, Infallible>(Event::default().event("ready").data("{\"ok\":true}"))
    });
    let updates = stream::unfold(receiver, next_admin_sse_event);
    let combined = futures_util::StreamExt::chain(initial, updates);
    let mut response = Sse::new(combined)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    response
}

fn dir_size_bytes(path: &FsPath) -> (u64, u64) {
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let entry_path = entry.path();
        if let Ok(metadata) = entry.metadata() {
            if metadata.is_dir() {
                let (subdir_bytes, subdir_files) = dir_size_bytes(&entry_path);
                total_bytes = total_bytes.saturating_add(subdir_bytes);
                total_files = total_files.saturating_add(subdir_files);
            } else if metadata.is_file() {
                total_bytes = total_bytes.saturating_add(metadata.len());
                total_files = total_files.saturating_add(1);
            }
        }
    }
    (total_bytes, total_files)
}

fn db_total_bytes(db_file: &FsPath) -> u64 {
    let mut total_bytes = fs::metadata(db_file).map(|meta| meta.len()).unwrap_or(0);
    let base_path = db_file.to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{base_path}{suffix}"));
        if let Ok(meta) = fs::metadata(&sidecar) {
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }
    total_bytes
}

fn safe_session_id_path(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 100
        && session_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn remove_session_screenshots_dir(root: &FsPath, session_id: &str) -> u64 {
    if !safe_session_id_path(session_id) {
        return 0;
    }
    let session_dir = root.join(session_id);
    if !session_dir.exists() {
        return 0;
    }
    let (freed_bytes, _) = dir_size_bytes(&session_dir);
    let _ = fs::remove_dir_all(&session_dir);
    freed_bytes
}

fn remove_all_screenshots_contents(root: &FsPath) -> u64 {
    let (freed_bytes, _) = dir_size_bytes(root);
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
                let _ = fs::remove_dir_all(&entry_path);
            } else {
                let _ = fs::remove_file(&entry_path);
            }
        }
    }
    freed_bytes
}

fn query_storage_counts(db: &DbPool, online_ids: &std::collections::HashSet<String>) -> (i64, i64, i64, i64, i64) {
    db.with_conn(|conn| {
        let (mut total_sessions, mut ended_sessions, mut online_sessions) = (0i64, 0i64, 0i64);
        if let Ok(mut stmt) = conn.prepare("SELECT id, ended_at FROM sessions") {
            if let Ok(rows) =
                stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)))
            {
                for (session_id, ended_at) in rows.flatten() {
                    total_sessions += 1;
                    if ended_at.is_some() {
                        ended_sessions += 1;
                    } else if online_ids.contains(&session_id) {
                        online_sessions += 1;
                    }
                }
            }
        }
        let event_count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0)).unwrap_or(0);
        let screenshot_count: i64 = conn.query_row("SELECT COUNT(*) FROM screenshots", [], |row| row.get(0)).unwrap_or(0);
        (total_sessions, ended_sessions, online_sessions, event_count, screenshot_count)
    })
}

async fn get_storage_stats(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let online_ids = state.ws_hub.online_session_ids();
    let (session_count, ended_count, online_count, event_count, screenshot_count) =
        query_storage_counts(&state.db, &online_ids);
    let offline_count = (session_count - ended_count - online_count).max(0);
    let (screenshot_bytes, screenshot_files) = dir_size_bytes(&state.screenshots_dir);
    let db_bytes = db_total_bytes(&state.db_file);

    Json(json!({
        "sessionCount": session_count, "onlineCount": online_count,
        "endedCount": ended_count, "offlineCount": offline_count,
        "eventCount": event_count, "screenshotCount": screenshot_count,
        "screenshotFiles": screenshot_files, "screenshotBytes": screenshot_bytes,
        "dbBytes": db_bytes, "totalBytes": screenshot_bytes.saturating_add(db_bytes),
    }))
    .into_response()
}

fn delete_session_batch(
    state: &AdminState,
    session_ids: &[String],
    disconnect_ws: bool,
    vacuum_when_non_empty: bool,
) -> Result<(CleanupCounts, u64), Response> {
    if disconnect_ws {
        for session_id in session_ids {
            state.ws_hub.disconnect_session(session_id);
        }
    }
    let counts = state
        .db
        .delete_sessions_by_ids(session_ids)
        .map_err(|err| json_error(StatusCode::INTERNAL_SERVER_ERROR, err))?;
    let mut freed_bytes = 0u64;
    for session_id in session_ids {
        freed_bytes = freed_bytes
            .saturating_add(remove_session_screenshots_dir(&state.screenshots_dir, session_id));
    }
    state.db.checkpoint_and_vacuum(vacuum_when_non_empty && !session_ids.is_empty());
    Ok((counts, freed_bytes))
}

async fn delete_session(
    State(state): State<AdminState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    if load_session_row(&state.db, &session_id).is_none() {
        return json_error(StatusCode::NOT_FOUND, "会话不存在");
    }
    let (counts, freed_bytes) = match delete_session_batch(&state, &[session_id.clone()], true, false) {
        Ok(result) => result,
        Err(err_resp) => return err_resp,
    };
    state.broadcast_admin_event(json!({
        "kind": "cleanup", "scope": "session", "sessionId": session_id, "at": now_ms(),
    }));
    Json(json!({
        "ok": true,
        "deletedSessions": counts.deleted_sessions,
        "deletedEvents": counts.deleted_events,
        "deletedScreenshots": counts.deleted_screenshots,
        "freedBytes": freed_bytes,
    }))
    .into_response()
}

fn cleanup_json_response(
    mode: &str,
    counts: CleanupCounts,
    freed_bytes: u64,
    older_than_hours: Option<u64>,
) -> Response {
    let mut payload = json!({
        "ok": true,
        "mode": mode,
        "deletedSessions": counts.deleted_sessions,
        "deletedEvents": counts.deleted_events,
        "deletedScreenshots": counts.deleted_screenshots,
        "freedBytes": freed_bytes,
    });
    if let (Some(hours), Some(obj)) = (older_than_hours, payload.as_object_mut()) {
        obj.insert("olderThanHours".to_string(), json!(hours));
    }
    Json(payload).into_response()
}

fn cleanup_ended_sessions(state: &AdminState, now: i64) -> Response {
    let target_ids: Vec<String> = state.db.with_conn(|conn| {
        let mut ids = Vec::new();
        if let Ok(mut stmt) = conn.prepare("SELECT id FROM sessions WHERE ended_at IS NOT NULL") {
            if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                ids.extend(rows.flatten());
            }
        }
        ids
    });
    let (counts, freed_bytes) = match delete_session_batch(state, &target_ids, true, true) {
        Ok(result) => result,
        Err(err_resp) => return err_resp,
    };
    state.broadcast_admin_event(json!({ "kind": "cleanup", "mode": "ended", "at": now }));
    cleanup_json_response("ended", counts, freed_bytes, None)
}

fn cleanup_offline_sessions(state: &AdminState, now: i64) -> Response {
    let online_ids = state.ws_hub.online_session_ids();
    let target_ids: Vec<String> = state.db.with_conn(|conn| {
        let mut ids = Vec::new();
        if let Ok(mut stmt) = conn.prepare("SELECT id, ended_at FROM sessions") {
            if let Ok(rows) =
                stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)))
            {
                for (session_id, ended_at) in rows.flatten() {
                    if ended_at.is_some() || !online_ids.contains(&session_id) {
                        ids.push(session_id);
                    }
                }
            }
        }
        ids
    });
    let (counts, freed_bytes) = match delete_session_batch(state, &target_ids, true, true) {
        Ok(result) => result,
        Err(err_resp) => return err_resp,
    };
    state.broadcast_admin_event(json!({ "kind": "cleanup", "mode": "offline", "at": now }));
    cleanup_json_response("offline", counts, freed_bytes, None)
}

fn cleanup_older_than_sessions(state: &AdminState, body: &Value, now: i64) -> Response {
    let hours = body.get("olderThanHours").and_then(|val| val.as_u64()).unwrap_or(0);
    if hours == 0 || hours > 24 * 365 {
        return json_error(StatusCode::BAD_REQUEST, "请指定有效的小时数 olderThanHours (1 - 8760)");
    }
    let cutoff = now.saturating_sub((hours as i64).saturating_mul(3600 * 1000));
    let online_ids = state.ws_hub.online_session_ids();
    let target_ids: Vec<String> = state.db.with_conn(|conn| {
        let mut ids = Vec::new();
        if let Ok(mut stmt) = conn.prepare("SELECT id FROM sessions WHERE created_at < ?1") {
            if let Ok(rows) = stmt.query_map([cutoff], |row| row.get::<_, String>(0)) {
                ids.extend(rows.flatten().filter(|session_id| !online_ids.contains(session_id)));
            }
        }
        ids
    });
    let (counts, freed_bytes) = match delete_session_batch(state, &target_ids, false, true) {
        Ok(result) => result,
        Err(err_resp) => return err_resp,
    };
    state.broadcast_admin_event(json!({ "kind": "cleanup", "mode": "older_than", "at": now }));
    cleanup_json_response("older_than", counts, freed_bytes, Some(hours))
}

fn cleanup_screenshots_only(state: &AdminState, now: i64) -> Response {
    let deleted_screenshots = match state.db.clear_all_screenshots() {
        Ok(count) => count,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let freed_bytes = remove_all_screenshots_contents(&state.screenshots_dir);
    state.db.checkpoint_and_vacuum(true);
    state.broadcast_admin_event(json!({ "kind": "cleanup", "mode": "screenshots_only", "at": now }));
    let counts = CleanupCounts { deleted_screenshots, ..Default::default() };
    cleanup_json_response("screenshots_only", counts, freed_bytes, None)
}

fn cleanup_all_data(state: &AdminState, body: &Value, now: i64) -> Response {
    if !body.get("confirm").and_then(|val| val.as_bool()).unwrap_or(false) {
        return json_error(StatusCode::BAD_REQUEST, "清空全部数据必须携带 confirm=true 确认参数");
    }
    state.ws_hub.disconnect_all_sessions();
    let counts = match state.db.clear_all_data() {
        Ok(result) => result,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let freed_bytes = remove_all_screenshots_contents(&state.screenshots_dir);
    state.db.checkpoint_and_vacuum(true);
    state.broadcast_admin_event(json!({ "kind": "cleanup", "mode": "all", "at": now }));
    cleanup_json_response("all", counts, freed_bytes, None)
}

async fn run_cleanup(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let body = match state.require_auth_and_json(&headers, &bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let mode = body.get("mode").and_then(|val| val.as_str()).map(str::trim).unwrap_or("");
    let now = now_ms();
    match mode {
        "ended" => cleanup_ended_sessions(&state, now),
        "offline" => cleanup_offline_sessions(&state, now),
        "older_than" => cleanup_older_than_sessions(&state, &body, now),
        "screenshots_only" => cleanup_screenshots_only(&state, now),
        "all" => cleanup_all_data(&state, &body, now),
        _ => json_error(
            StatusCode::BAD_REQUEST,
            "不支持的清理模式（可选：ended / offline / older_than / screenshots_only / all）",
        ),
    }
}

async fn get_checksums(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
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

async fn put_checksums(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let body = match state.require_auth_and_json(&headers, &bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let mode = body.get("checksumMode").and_then(|val| val.as_str()).unwrap_or("audit");
    let auto_checksum = body.get("autoChecksum").and_then(|val| val.as_bool());
    let allowed = body
        .get("allowedClientChecksums")
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    match state.policy_store.update_checksums(mode, auto_checksum, &allowed) {
        Ok(updated) => {
            state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
            Json(json!({ "policy": updated, "baselines": state.db.list_checksum_baselines() }))
                .into_response()
        }
        Err(err) => json_error(StatusCode::BAD_REQUEST, err),
    }
}

async fn rescan_checksums(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let discovered = discover_client_checksums(&state.data_dir, &state.server_integrity.sha256);
    let now = now_ms();
    state.db.clear_baselines_by_source("sha256sums_file");
    let loaded_count = discovered.len();
    for item in discovered {
        state.db.upsert_checksum_baseline(&item.platform, &item.sha256, "sha256sums_file", &item.label, now);
    }
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now }));
    Json(json!({
        "ok": true, "loadedCount": loaded_count, "baselines": state.db.list_checksum_baselines(),
    }))
    .into_response()
}

async fn reset_auto_baselines(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if !state.cleanup_and_check_cookie(&headers) {
        return unauthorized_response();
    }
    let cleared_count = state.db.clear_baselines_by_source("auto_baseline");
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
    Json(json!({
        "ok": true, "cleared": cleared_count, "baselines": state.db.list_checksum_baselines(),
    }))
    .into_response()
}

async fn delete_baseline(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let body = match state.require_auth_and_json(&headers, &bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let platform = body.get("platform").and_then(|val| val.as_str()).unwrap_or("");
    let sha256_hash = body.get("sha256").and_then(|val| val.as_str()).unwrap_or("");
    if platform.is_empty() || sha256_hash.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "缺少 platform 或 sha256 参数");
    }
    let deleted_count = state.db.delete_checksum_baseline(platform, sha256_hash);
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
    Json(json!({
        "ok": true, "deleted": deleted_count, "baselines": state.db.list_checksum_baselines(),
    }))
    .into_response()
}

async fn trust_checksum(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let body = match state.require_auth_and_json(&headers, &bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let sha256_hash = body.get("sha256").and_then(|val| val.as_str()).unwrap_or("");
    match state.policy_store.trust_client_checksum(sha256_hash) {
        Ok(updated) => {
            state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
            Json(json!({ "policy": updated })).into_response()
        }
        Err(err) => json_error(StatusCode::BAD_REQUEST, err),
    }
}

pub fn create_admin_router(state: AdminState) -> Router {
    Router::new()
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/meta", get(get_meta))
        .route("/policy", get(get_policy).put(put_policy))
        .route("/rules", get(get_admin_rules).put(put_admin_rules))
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

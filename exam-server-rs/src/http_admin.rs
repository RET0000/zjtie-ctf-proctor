use crate::auth::{hash_proctor_password, hash_token, timing_safe_equal_str, verify_proctor_password};
use crate::config::now_ms;
use crate::db::{AdminSessionInfo, CleanupCounts, DbPool, ProctorRecord};
use crate::integrity::{
    discover_client_checksums, evaluate_checksum_with_baselines, ChecksumBaseline, ServerIntegrity,
};
use crate::netaddr::PublicHost;
use crate::plugin_builder::{build_plugin_files, plugin_zip_buffer};
use crate::policy::{FullPolicy, PolicyStore};
use crate::risk::{compute_risk_flags, cross_use_sets, CrossUseSets, EventStats, RiskFlag, RiskInput};
use crate::http_api::{JsonResult, json_error, parse_json_body, random_b64url};
use crate::ws::{WatcherInfo, WsHub};
use serde::Serialize;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures_util::stream;
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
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
const PRESENCE_STALE_MS: i64 = 90 * 1000;
const PROCESS_LIST_TIMEOUT_MS: u64 = 8_000;
const DEFAULT_VIOLATION_REASON: &str = "监考老师发出违规警告：检测到疑似违规操作，请立即停止并规范作答！";

#[derive(Clone, Default)]
struct OnlineProctorRecord {
    proctor_id: String,
    username: String,
    display_name: String,
    role: String,
    sse_connections: usize,
    connected_at: i64,
    last_seen_at: i64,
}

#[derive(Default)]
struct AdminAuthStore {
    login_failures: HashMap<String, Vec<i64>>,
    last_prune_at: i64,
    online_proctors: HashMap<String, OnlineProctorRecord>,
}

impl AdminAuthStore {
    fn touch(&mut self, proctor: &AdminSessionInfo, now: i64) -> &mut OnlineProctorRecord {
        let entry = self.online_proctors.entry(proctor.proctor_id.clone())
            .or_insert_with(|| OnlineProctorRecord {
                proctor_id: proctor.proctor_id.clone(), connected_at: now, ..Default::default()
            });
        entry.username.clone_from(&proctor.username);
        entry.display_name.clone_from(&proctor.display_name);
        entry.role.clone_from(&proctor.role);
        entry.last_seen_at = now;
        entry
    }
}

struct SsePresenceGuard {
    state: AdminState,
    proctor_id: String,
}

impl Drop for SsePresenceGuard {
    fn drop(&mut self) {
        self.state.unregister_sse_presence(&self.proctor_id);
    }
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

    fn authenticate_request(&self, headers: &HeaderMap) -> Option<AdminSessionInfo> {
        let now = now_ms();
        let should_prune = {
            let mut auth_store = self.auth.lock().expect("admin auth lock poisoned");
            auth_store.login_failures.retain(|_, timestamps| {
                timestamps.retain(|ts| now - *ts < LOGIN_WINDOW_MS);
                !timestamps.is_empty()
            });
            auth_store
                .online_proctors
                .retain(|_, rec| rec.sse_connections > 0 || now - rec.last_seen_at < PRESENCE_STALE_MS);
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
        let token = extract_cookie(headers, COOKIE_NAME)?;
        let session = self.db.get_valid_admin_session(&hash_token(&token), now)?;
        self.touch_proctor_presence(&session, now);
        Some(session)
    }

    fn touch_proctor_presence(&self, proctor: &AdminSessionInfo, now: i64) {
        self.auth.lock().expect("admin auth lock poisoned").touch(proctor, now);
    }

    fn register_sse_presence(&self, proctor: &AdminSessionInfo) -> SsePresenceGuard {
        let now = now_ms();
        let became_online = {
            let mut store = self.auth.lock().expect("admin auth lock poisoned");
            let entry = store.touch(proctor, now);
            entry.sse_connections += 1;
            entry.sse_connections == 1
        };
        if became_online {
            self.broadcast_admin_event(json!({
                "kind": "proctor_presence",
                "proctorId": proctor.proctor_id,
                "at": now,
            }));
        }
        SsePresenceGuard {
            state: self.clone(),
            proctor_id: proctor.proctor_id.clone(),
        }
    }

    fn unregister_sse_presence(&self, proctor_id: &str) {
        let now = now_ms();
        let became_offline = {
            let mut auth_store = self.auth.lock().expect("admin auth lock poisoned");
            if let Some(entry) = auth_store.online_proctors.get_mut(proctor_id) {
                entry.sse_connections = entry.sse_connections.saturating_sub(1);
                entry.last_seen_at = now;
                if entry.sse_connections == 0 {
                    auth_store.online_proctors.remove(proctor_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if became_offline {
            self.broadcast_admin_event(json!({
                "kind": "proctor_presence",
                "proctorId": proctor_id,
                "at": now,
            }));
        }
    }

    fn remove_online_proctor(&self, proctor_id: &str) {
        let removed = self
            .auth
            .lock()
            .expect("admin auth lock poisoned")
            .online_proctors
            .remove(proctor_id)
            .is_some();
        if removed {
            self.broadcast_admin_event(json!({
                "kind": "proctor_presence",
                "proctorId": proctor_id,
                "at": now_ms(),
            }));
        }
    }

    fn list_online_proctors(&self) -> Vec<Value> {
        let now = now_ms();
        let watching_map = self.ws_hub.get_proctor_watching_sessions();
        let records: Vec<OnlineProctorRecord> = {
            let mut auth_store = self.auth.lock().expect("admin auth lock poisoned");
            auth_store
                .online_proctors
                .retain(|_, rec| rec.sse_connections > 0 || now - rec.last_seen_at < PRESENCE_STALE_MS);
            auth_store.online_proctors.values().cloned().collect()
        };
        let mut items: Vec<Value> = records
            .into_iter()
            .map(|rec| {
                let watching_sessions = watching_map.get(&rec.proctor_id).cloned().unwrap_or_default();
                json!({
                    "id": rec.proctor_id,
                    "username": rec.username,
                    "displayName": rec.display_name,
                    "role": rec.role,
                    "sseConnections": rec.sse_connections,
                    "connectedAt": rec.connected_at,
                    "lastSeenAt": rec.last_seen_at,
                    "watchingSessionIds": watching_sessions,
                })
            })
            .collect();
        items.sort_by(|a, b| {
            let a_role = a.get("role").and_then(|v| v.as_str()).unwrap_or("");
            let b_role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
            (b_role == "admin").cmp(&(a_role == "admin")).then_with(|| {
                let a_name = a.get("displayName").and_then(|v| v.as_str()).unwrap_or("");
                let b_name = b.get("displayName").and_then(|v| v.as_str()).unwrap_or("");
                a_name.cmp(b_name)
            })
        });
        items
    }

    fn require_auth(&self, headers: &HeaderMap) -> Result<AdminSessionInfo, Response> {
        self.authenticate_request(headers)
            .ok_or_else(unauthorized_response)
    }

    fn require_admin(&self, headers: &HeaderMap) -> Result<AdminSessionInfo, Response> {
        let proctor = self.require_auth(headers)?;
        if !proctor.is_admin() {
            return Err(forbidden_response());
        }
        Ok(proctor)
    }

    fn require_auth_and_json(&self, headers: &HeaderMap, bytes: &Bytes) -> Result<(AdminSessionInfo, Value), Response> {
        Ok((self.require_auth(headers)?, json_body(headers, bytes)?))
    }

    fn require_admin_json(&self, headers: &HeaderMap, bytes: &Bytes) -> Result<Value, Response> {
        self.require_admin(headers)?;
        json_body(headers, bytes)
    }

    fn broadcast_admin_event(&self, payload: Value) {
        let _ = self.admin_events_tx.send(payload.to_string());
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionRow {
    id: String,
    username: String,
    fingerprint: Option<String>,
    installation_id: Option<String>,
    #[serde(skip)]
    device_json: Option<String>,
    client_ip: Option<String>,
    created_at: i64,
    ended_at: Option<i64>,
    last_event_at: Option<i64>,
    client_sha256: Option<String>,
    client_version: Option<String>,
    client_platform: Option<String>,
    #[serde(skip)]
    checksum_status: Option<String>,
    #[serde(skip)]
    assigned_proctor_id: Option<String>,
    #[serde(skip)]
    assigned_proctor_name: Option<String>,
    #[serde(skip)]
    assigned_at: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LatestShot {
    seq: i64,
    captured_at: Option<i64>,
    received_at: i64,
    bytes: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EventRow {
    id: String,
    local_session_id: Option<String>,
    at: i64,
    #[serde(rename = "type")]
    event_type: String,
    name: Option<String>,
    level: String,
    detail: Option<String>,
    url: Option<String>,
    tab_id: Option<i64>,
    received_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShotRow {
    seq: i64,
    event_id: Option<String>,
    burst_index: Option<i64>,
    captured_at: Option<i64>,
    url: Option<String>,
    bytes: i64,
    received_at: i64,
}

struct SessionEvaluation {
    policy: FullPolicy,
    cross_use_sets: CrossUseSets,
    baselines: Vec<ChecksumBaseline>,
    now: i64,
}

impl SessionEvaluation {
    fn new(state: &AdminState, cross_use_sets: CrossUseSets) -> Self {
        Self {
            policy: state.policy_store.get_all(),
            cross_use_sets,
            baselines: state.db.list_checksum_baselines(),
            now: now_ms(),
        }
    }
}

fn bad_request(err: impl Into<String>) -> Response {
    json_error(StatusCode::BAD_REQUEST, err)
}

fn read_error(err: rusqlite::Error) -> Response {
    eprintln!("读取会话失败：{err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "读取会话失败")
}

fn unauthorized_response() -> Response {
    json_error(StatusCode::UNAUTHORIZED, "未登录或登录已过期")
}

fn forbidden_response() -> Response {
    json_error(StatusCode::FORBIDDEN, "当前监考员权限不足，需要管理员权限")
}

fn unsupported_media_response() -> Response {
    json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "请求体必须是 application/json")
}

fn extract_cookie(headers: &HeaderMap, target_name: &str) -> Option<String> {
    let raw_cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw_cookie.split(';') {
        if let Some((cookie_name, cookie_value)) = part.split_once('=')
            && cookie_name.trim() == target_name
        {
            return Some(percent_decode_str(cookie_value.trim()).decode_utf8_lossy().into_owned());
        }
    }
    None
}

fn json_body(headers: &HeaderMap, bytes: &Bytes) -> Result<Value, Response> {
    if !is_json_content_type(headers) {
        return Err(unsupported_media_response());
    }
    parse_json_body(bytes)
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|val| val.to_str().ok())
        .is_some_and(|content_type| content_type.to_ascii_lowercase().contains("application/json"))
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
        assigned_proctor_id: row.get(13)?,
        assigned_proctor_name: row.get(14)?,
        assigned_at: row.get(15)?,
    })
}

const SESSION_COLUMNS: &str = "s.id, s.username, s.fingerprint, s.installation_id, s.device_json, s.client_ip,
    s.created_at, s.ended_at, s.last_event_at, s.client_sha256, s.client_version,
    s.client_platform, s.checksum_status, s.assigned_proctor_id, s.assigned_proctor_name, s.assigned_at";

fn load_session_row(db: &DbPool, session_id: &str) -> Option<SessionRow> {
    db.with_conn(|conn| conn.query_row(
        &format!("SELECT {SESSION_COLUMNS} FROM sessions s WHERE s.id = ?1"),
        [session_id], map_session_row,
    ).ok())
}

fn load_session_events(conn: &rusqlite::Connection, session_id: &str) -> rusqlite::Result<Vec<EventRow>> {
    conn.prepare_cached(
        "SELECT id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
         FROM events WHERE session_id = ?1 ORDER BY at, rowid",
    )?.query_map([session_id], |row| {
        Ok(EventRow {
            id: row.get(0)?, local_session_id: row.get(1)?, at: row.get(2)?,
            event_type: row.get(3)?, name: row.get(4)?, level: row.get(5)?, detail: row.get(6)?,
            url: row.get(7)?, tab_id: row.get(8)?, received_at: row.get(9)?,
        })
    })?.collect()
}

fn load_session_screenshots(conn: &rusqlite::Connection, session_id: &str) -> rusqlite::Result<Vec<ShotRow>> {
    conn.prepare_cached(
        "SELECT seq, event_id, burst_index, captured_at, url, bytes, received_at
         FROM screenshots WHERE session_id = ?1 ORDER BY seq",
    )?.query_map([session_id], |row| {
        Ok(ShotRow {
            seq: row.get(0)?, event_id: row.get(1)?, burst_index: row.get(2)?, captured_at: row.get(3)?,
            url: row.get(4)?, bytes: row.get(5)?, received_at: row.get(6)?,
        })
    })?.collect()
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

fn issue_admin_cookie(
    state: &AdminState,
    client_ip: &str,
    proctor: &AdminSessionInfo,
    now: i64,
) -> Result<String, String> {
    let token = random_b64url(32);
    let token_hash = hash_token(&token);
    {
        let mut auth_store = state.auth.lock().expect("admin auth lock poisoned");
        auth_store.login_failures.remove(client_ip);
        auth_store.last_prune_at = now;
    }
    state.db.prune_expired_admin_sessions(now);
    state
        .db
        .insert_admin_session_for_proctor(&token_hash, now, now + SESSION_TTL_MS, proctor)?;
    state.touch_proctor_presence(proctor, now);
    let encoded_token = utf8_percent_encode(&token, NON_ALPHANUMERIC).to_string();
    Ok(format!(
        "{COOKIE_NAME}={encoded_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        SESSION_TTL_MS / 1000
    ))
}

fn serialize_session_proctor(proctor: &AdminSessionInfo) -> Value {
    json!({
        "id": proctor.proctor_id,
        "username": proctor.username,
        "displayName": proctor.display_name,
        "role": proctor.role,
    })
}

fn record_login_failure(state: &AdminState, client_ip: String, now: i64) {
    state
        .auth
        .lock()
        .expect("admin auth lock poisoned")
        .login_failures
        .entry(client_ip)
        .or_default()
        .push(now);
}

fn authenticate_login_credentials(
    state: &AdminState,
    username: &str,
    password: &str,
    now: i64,
) -> Result<AdminSessionInfo, (StatusCode, &'static str)> {
    if username.is_empty() || username.eq_ignore_ascii_case("admin") {
        if password.is_empty() || !timing_safe_equal_str(password, &state.admin_password) {
            return Err((StatusCode::UNAUTHORIZED, "管理密码错误"));
        }
        return Ok(AdminSessionInfo {
            proctor_id: "admin".to_string(),
            username: "admin".to_string(),
            display_name: "主管理员".to_string(),
            role: "admin".to_string(),
        });
    }
    let Some(proctor) = state.db.get_proctor_by_username(username) else {
        return Err((StatusCode::UNAUTHORIZED, "监考员账号或密码错误"));
    };
    if !proctor.enabled {
        return Err((StatusCode::FORBIDDEN, "该监考员账号已被停用"));
    }
    if !verify_proctor_password(password, &proctor.password_salt, &proctor.password_hash) {
        return Err((StatusCode::UNAUTHORIZED, "监考员账号或密码错误"));
    }
    state.db.touch_proctor_login(&proctor.id, now);
    Ok(AdminSessionInfo {
        proctor_id: proctor.id,
        username: proctor.username,
        display_name: proctor.display_name,
        role: proctor.role,
    })
}

async fn login(
    State(state): State<AdminState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let body = match json_body(&headers, &bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let client_ip = addr.ip().to_string();
    let now = now_ms();
    if is_login_rate_limited(&state, &client_ip, now) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "登录失败次数过多，请 1 分钟后再试");
    }
    let username = body
        .get("username")
        .and_then(|val| val.as_str())
        .map(str::trim)
        .unwrap_or("");
    let password = body.get("password").and_then(|val| val.as_str()).unwrap_or("");
    let proctor = match authenticate_login_credentials(&state, username, password, now) {
        Ok(info) => info,
        Err((status, msg)) => {
            if status == StatusCode::UNAUTHORIZED {
                record_login_failure(&state, client_ip, now);
            }
            return json_error(status, msg);
        }
    };
    let cookie = match issue_admin_cookie(&state, &client_ip, &proctor, now) {
        Ok(val) => val,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let mut response = Json(json!({ "ok": true, "proctor": serialize_session_proctor(&proctor) })).into_response();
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
        let token_hash = hash_token(&token);
        if let Some(proctor) = state.db.get_valid_admin_session(&token_hash, now_ms()) {
            state.remove_online_proctor(&proctor.proctor_id);
        }
        state.db.delete_admin_session(&token_hash);
    }
    let expired_cookie = format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    let mut response = Json(json!({ "ok": true })).into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&expired_cookie).unwrap());
    response
}

async fn get_me(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    let proctor = state.require_auth(&headers)?;
    Ok(Json(json!({
        "proctor": serialize_session_proctor(&proctor),
        "onlineProctors": state.list_online_proctors(),
    })))
}

async fn get_meta(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    let proctor = state.require_auth(&headers)?;
    let http_port = *state.http_port.lock().unwrap();
    let online_proctors = state.list_online_proctors();
    Ok(Json(json!({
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
        "currentProctor": serialize_session_proctor(&proctor),
        "onlineProctorCount": online_proctors.len(),
    })))
}

async fn get_policy(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    state.require_auth(&headers)?;
    Ok(Json(json!({ "policy": state.policy_store.get_all() })))
}

async fn put_policy(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> JsonResult {
    let body = state.require_admin_json(&headers, &bytes)?;
    let updated = state.policy_store.update(&body).map_err(bad_request)?;
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
    Ok(Json(json!({ "policy": updated })))
}

async fn get_admin_rules(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    state.require_auth(&headers)?;
    let (version, rules) = state.policy_store.get_rules();
    Ok(Json(json!({ "version": version, "rules": rules })))
}

async fn put_admin_rules(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> JsonResult {
    let body = state.require_admin_json(&headers, &bytes)?;
    let rules_val = body.get("rules").unwrap_or(&body);
    let (version, rules) = state.policy_store.update_rules(rules_val).map_err(bad_request)?;
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
    Ok(Json(json!({ "version": version, "rules": rules })))
}

struct SessionOverview {
    session: SessionRow,
    stats: EventStats,
    last_shot: Option<LatestShot>,
}

fn query_overview(conn: &rusqlite::Connection, id: Option<&str>) -> rusqlite::Result<Vec<SessionOverview>> {
    // Use an equality seek on detail; an optional `?1 IS NULL OR ...` would scan the archive.
    let selection = if id.is_some() { "WHERE s.id = ?1" } else { "ORDER BY s.created_at DESC" };
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {SESSION_COLUMNS},
                e.total_count, e.warning_count, e.switch_count, e.screen_stop_count, e.focus_count, e.ai_count, e.stealth_count,
                shot.seq, shot.captured_at, shot.received_at, shot.bytes
         FROM sessions s
         LEFT JOIN session_event_stats e ON e.session_id = s.id
         LEFT JOIN screenshots shot ON shot.rowid = (
             SELECT rowid FROM screenshots WHERE session_id = s.id ORDER BY seq DESC LIMIT 1
         )
         {selection}"
    ))?;
    stmt.query_map(rusqlite::params_from_iter(id), |row| {
        let stats = match row.get::<_, Option<i64>>(16)? {
            Some(total_count) => EventStats {
                total_count,
                warning_count: row.get(17)?,
                switch_count: row.get(18)?,
                screen_stop_count: row.get(19)?,
                focus_count: row.get(20)?,
                ai_count: row.get(21)?,
                stealth_count: row.get(22)?,
            },
            None => EventStats::default(),
        };
        let last_shot = match row.get::<_, Option<i64>>(23)? {
            Some(seq) => Some(LatestShot {
                seq,
                captured_at: row.get(24)?,
                received_at: row.get(25)?,
                bytes: row.get(26)?,
            }),
            None => None,
        };
        Ok(SessionOverview { session: map_session_row(row)?, stats, last_shot })
    })?.collect()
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
    eval: &SessionEvaluation,
) -> (&'static str, Vec<RiskFlag>) {
    let (checksum_status, baseline_active) = evaluate_checksum_with_baselines(
        session.client_sha256.as_deref(),
        session.client_platform.as_deref(),
        session.checksum_status.as_deref(),
        &eval.policy.checksum_mode,
        eval.policy.auto_checksum,
        &eval.policy.allowed_client_checksums,
        &eval.baselines,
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
        cross_use_sets: &eval.cross_use_sets,
        checksum_status,
        checksum_whitelist_active: baseline_active,
        now_ms: eval.now,
    });
    (checksum_status, risks)
}

fn serialize_assigned_proctor(session: &SessionRow) -> Value {
    match (&session.assigned_proctor_id, &session.assigned_proctor_name) {
        (Some(id), Some(name)) if !id.is_empty() => json!({
            "id": id,
            "name": name,
            "assignedAt": session.assigned_at,
        }),
        _ => Value::Null,
    }
}

// Serialize directly to the HTTP response. In particular, don't construct and then
// clone a tree of JSON maps for every history row on every dashboard refresh.
#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum SessionFields {
    Overview { event_count: i64, last_screenshot: Option<LatestShot> },
    Detail { device: Option<Value>, supports_process_list: bool, supports_violation_warning: bool },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionView {
    #[serde(flatten)]
    session: SessionRow,
    checksum_status: &'static str,
    status: &'static str,
    online: bool,
    last_heartbeat: Option<i64>,
    warning_count: i64,
    switch_count: i64,
    ai_count: i64,
    stealth_count: i64,
    risks: Vec<RiskFlag>,
    assigned_proctor: Value,
    watchers: Vec<WatcherInfo>,
    #[serde(flatten)]
    fields: SessionFields,
}

impl SessionOverview {
    fn into_view(self, hub: &WsHub, watchers: Vec<WatcherInfo>, eval: &SessionEvaluation, detail: bool) -> SessionView {
        let Self { session, stats, last_shot } = self;
        let device = safe_parse_json(session.device_json.as_deref());
        let publisher = hub.get_publisher_status(&session.id);
        let last_shot_at = last_shot.as_ref().map(|shot| {
            if shot.received_at > 0 { shot.received_at } else { shot.captured_at.unwrap_or(0) }
        });
        let (checksum_status, risks) = evaluate_session_risks(
            &session, device.as_ref(), stats, last_shot_at, &publisher, eval,
        );
        let fields = if detail {
            SessionFields::Detail {
                device, supports_process_list: publisher.supports_process_list,
                supports_violation_warning: publisher.supports_violation_warning,
            }
        } else {
            SessionFields::Overview { event_count: stats.total_count, last_screenshot: last_shot }
        };
        SessionView {
            status: resolve_session_status(session.ended_at, publisher.online),
            assigned_proctor: serialize_assigned_proctor(&session),
            online: publisher.online, last_heartbeat: publisher.last_heartbeat,
            warning_count: stats.warning_count, switch_count: stats.switch_count,
            ai_count: stats.ai_count, stealth_count: stats.stealth_count,
            session, checksum_status, risks, watchers, fields,
        }
    }
}

#[derive(Serialize)]
struct SessionList {
    sessions: Vec<SessionView>,
}

async fn list_sessions(State(state): State<AdminState>, headers: HeaderMap) -> Result<Json<SessionList>, Response> {
    state.require_auth(&headers)?;
    let (rows, conflicts) = state.db.with_conn(|conn| {
        let tx = conn.transaction()?;
        let result = (query_overview(&tx, None)?, cross_use_sets(&tx, None)?);
        tx.commit()?;
        Ok(result)
    }).map_err(read_error)?;
    let eval = SessionEvaluation::new(&state, conflicts);
    let mut watchers = state.ws_hub.get_all_watchers();
    let sessions = rows.into_iter().map(|row| {
        let viewers = watchers.remove(&row.session.id).unwrap_or_default();
        row.into_view(&state.ws_hub, viewers, &eval, false)
    }).collect();
    Ok(Json(SessionList { sessions }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionDetail {
    session: SessionView,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    events: Option<Vec<EventRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    screenshots: Option<Vec<ShotRow>>,
}

async fn get_session_detail(
    State(state): State<AdminState>, Path(id): Path<String>, headers: HeaderMap,
) -> Result<impl IntoResponse, Response> {
    state.require_auth(&headers)?;
    let requested = headers.get("x-history-version").and_then(|h| h.to_str().ok());
    // Keep counters, risk groups, latest shot and both histories on one SQLite snapshot.
    let (row, conflicts, history_version, events, screenshots) = state.db.with_conn(|conn| {
        let tx = conn.transaction()?;
        let Some(row) = query_overview(&tx, Some(&id))?.pop() else { return Ok(None) };
        let keys = (row.session.installation_id.as_deref().unwrap_or(""), row.session.username.as_str());
        let conflicts = cross_use_sets(&tx, Some(keys))?;
        let (history_version, send_events, send_shots) = if let Some(previous) = requested {
            let (events, shots) = crate::session_stats::history_versions(&tx, &id)?;
            let (old_events, old_shots) = previous.split_once(',').unwrap_or_default();
            (Some(format!("{events},{shots}")), events != old_events, shots != old_shots)
        } else {
            (None, true, true)
        };
        let events = send_events.then(|| load_session_events(&tx, &id)).transpose()?;
        let screenshots = send_shots.then(|| load_session_screenshots(&tx, &id)).transpose()?;
        tx.commit()?;
        Ok(Some((row, conflicts, history_version, events, screenshots)))
    }).map_err(read_error)?.ok_or_else(|| json_error(StatusCode::NOT_FOUND, "会话不存在"))?;
    let eval = SessionEvaluation::new(&state, conflicts);
    let watchers = state.ws_hub.get_session_watchers(&id);
    let session = row.into_view(&state.ws_hub, watchers, &eval, true);
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(SessionDetail { session, history_version, events, screenshots })))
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
    if let Err(err_resp) = state.require_auth(&headers) {
        return err_resp;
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
) -> JsonResult {
    let proctor = state.require_auth(&headers)?;
    if !is_json_content_type(&headers) {
        return Err(unsupported_media_response());
    }
    if load_session_row(&state.db, &session_id).is_none() {
        return Err(json_error(StatusCode::NOT_FOUND, "会话不存在"));
    }
    let ticket = state.ws_hub.issue_viewer_ticket_for_proctor(
        &session_id,
        &proctor.proctor_id,
        &proctor.display_name,
    );
    Ok(Json(json!({ "ticket": ticket })))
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
    if let Err(err_resp) = state.require_auth(&headers) {
        return err_resp;
    }
    let Some(session) = load_session_row(&state.db, &session_id) else {
        return json_error(StatusCode::NOT_FOUND, "会话不存在");
    };
    let events = match state.db.with_conn(|conn| load_session_events(conn, &session.id)) {
        Ok(events) => events,
        Err(err) => return read_error(err),
    };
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
    if let Err(err_resp) = state.require_auth(&headers) {
        return err_resp;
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Alert {
    id: String,
    session_id: String,
    username: String,
    at: i64,
    #[serde(rename = "type")]
    event_type: String,
    name: Option<String>,
    level: String,
    detail: Option<String>,
}

async fn list_alerts(State(state): State<AdminState>, headers: HeaderMap) -> Result<impl IntoResponse, Response> {
    state.require_auth(&headers)?;
    #[derive(Serialize)]
    struct Alerts { alerts: Vec<Alert> }
    let alerts = state.db.with_conn(|conn| {
        conn.prepare_cached(
            "SELECT e.id, e.session_id, s.username, e.at, e.type, e.name, e.level, e.detail
             FROM events e JOIN sessions s ON s.id = e.session_id
             WHERE e.type IN ('ai_traffic','ai_window','stealth_window','checksum_mismatch')
             ORDER BY e.at DESC, e.rowid DESC LIMIT 50",
        )?.query_map([], |row| Ok(Alert {
            id: row.get(0)?, session_id: row.get(1)?, username: row.get(2)?, at: row.get(3)?,
            event_type: row.get(4)?, name: row.get(5)?, level: row.get(6)?, detail: row.get(7)?,
        }))?.collect::<rusqlite::Result<_>>()
    }).map_err(read_error)?;
    Ok(Json(Alerts { alerts }))
}

async fn next_admin_sse_event(
    (mut receiver, guard): (broadcast::Receiver<String>, SsePresenceGuard),
) -> Option<(Result<Event, Infallible>, (broadcast::Receiver<String>, SsePresenceGuard))> {
    match receiver.recv().await {
        Ok(payload) => Some((Ok(Event::default().event("update").data(payload)), (receiver, guard))),
        Err(broadcast::error::RecvError::Lagged(_)) => Some((
            Ok(Event::default().event("update").data("{\"kind\":\"resync\"}")),
            (receiver, guard),
        )),
        Err(broadcast::error::RecvError::Closed) => None,
    }
}

async fn admin_event_stream(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let proctor = match state.require_auth(&headers) {
        Ok(info) => info,
        Err(err_resp) => return err_resp,
    };
    let presence_guard = state.register_sse_presence(&proctor);
    let receiver = state.admin_events_tx.subscribe();
    let initial = stream::once(async {
        Ok::<Event, Infallible>(Event::default().event("ready").data("{\"ok\":true}"))
    });
    let updates = stream::unfold((receiver, presence_guard), next_admin_sse_event);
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
        if let Ok(mut stmt) = conn.prepare("SELECT id, ended_at FROM sessions")
            && let Ok(rows) =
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
        let event_count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0)).unwrap_or(0);
        let screenshot_count: i64 = conn.query_row("SELECT COUNT(*) FROM screenshots", [], |row| row.get(0)).unwrap_or(0);
        (total_sessions, ended_sessions, online_sessions, event_count, screenshot_count)
    })
}

async fn get_storage_stats(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    state.require_auth(&headers)?;
    let online_ids = state.ws_hub.online_session_ids();
    let (session_count, ended_count, online_count, event_count, screenshot_count) =
        query_storage_counts(&state.db, &online_ids);
    let offline_count = (session_count - ended_count - online_count).max(0);
    let (screenshot_bytes, screenshot_files) = dir_size_bytes(&state.screenshots_dir);
    let db_bytes = db_total_bytes(&state.db_file);

    Ok(Json(json!({
        "sessionCount": session_count, "onlineCount": online_count,
        "endedCount": ended_count, "offlineCount": offline_count,
        "eventCount": event_count, "screenshotCount": screenshot_count,
        "screenshotFiles": screenshot_files, "screenshotBytes": screenshot_bytes,
        "dbBytes": db_bytes, "totalBytes": screenshot_bytes.saturating_add(db_bytes),
    })))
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
) -> JsonResult {
    state.require_admin(&headers)?;
    if load_session_row(&state.db, &session_id).is_none() {
        return Err(json_error(StatusCode::NOT_FOUND, "会话不存在"));
    }
    let (counts, freed_bytes) = delete_session_batch(&state, std::slice::from_ref(&session_id), true, false)?;
    state.broadcast_admin_event(json!({
        "kind": "cleanup", "scope": "session", "sessionId": session_id, "at": now_ms(),
    }));
    Ok(Json(json!({
        "ok": true,
        "deletedSessions": counts.deleted_sessions,
        "deletedEvents": counts.deleted_events,
        "deletedScreenshots": counts.deleted_screenshots,
        "freedBytes": freed_bytes,
    })))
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
        if let Ok(mut stmt) = conn.prepare("SELECT id FROM sessions WHERE ended_at IS NOT NULL")
            && let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0))
        {
            ids.extend(rows.flatten());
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
        if let Ok(mut stmt) = conn.prepare("SELECT id, ended_at FROM sessions")
            && let Ok(rows) =
                stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)))
        {
            for (session_id, ended_at) in rows.flatten() {
                if ended_at.is_some() || !online_ids.contains(&session_id) {
                    ids.push(session_id);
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
        if let Ok(mut stmt) = conn.prepare("SELECT id FROM sessions WHERE created_at < ?1")
            && let Ok(rows) = stmt.query_map([cutoff], |row| row.get::<_, String>(0))
        {
            ids.extend(rows.flatten().filter(|session_id| !online_ids.contains(session_id)));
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
    let body = match state.require_admin_json(&headers, &bytes) {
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

async fn get_checksums(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    state.require_auth(&headers)?;
    let policy = state.policy_store.get_all();
    let baselines = state.db.list_checksum_baselines();
    Ok(Json(json!({
        "checksumMode": policy.checksum_mode,
        "autoChecksum": policy.auto_checksum,
        "allowedClientChecksums": policy.allowed_client_checksums,
        "baselines": baselines,
        "serverSha256": state.server_integrity.sha256,
        "serverVersion": state.server_integrity.version,
        "serverPlatform": state.server_integrity.platform(),
        "serverExeSize": state.server_integrity.exe_size,
    })))
}

async fn put_checksums(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> JsonResult {
    let body = state.require_admin_json(&headers, &bytes)?;
    let mode = body.get("checksumMode").and_then(|val| val.as_str()).unwrap_or("audit");
    let auto_checksum = body.get("autoChecksum").and_then(|val| val.as_bool());
    let allowed = body
        .get("allowedClientChecksums")
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    let updated = state.policy_store.update_checksums(mode, auto_checksum, &allowed).map_err(bad_request)?;
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
    Ok(Json(json!({ "policy": updated, "baselines": state.db.list_checksum_baselines() })))
}

async fn rescan_checksums(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    state.require_admin(&headers)?;
    let discovered = discover_client_checksums(&state.data_dir, &state.server_integrity.sha256);
    let now = now_ms();
    state.db.clear_baselines_by_source("sha256sums_file");
    let loaded_count = discovered.len();
    for item in discovered {
        state.db.upsert_checksum_baseline(&item.platform, &item.sha256, "sha256sums_file", &item.label, now);
    }
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now }));
    Ok(Json(json!({
        "ok": true, "loadedCount": loaded_count, "baselines": state.db.list_checksum_baselines(),
    })))
}

async fn reset_auto_baselines(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    state.require_admin(&headers)?;
    let cleared_count = state.db.clear_baselines_by_source("auto_baseline");
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
    Ok(Json(json!({
        "ok": true, "cleared": cleared_count, "baselines": state.db.list_checksum_baselines(),
    })))
}

async fn delete_baseline(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> JsonResult {
    let body = state.require_admin_json(&headers, &bytes)?;
    let platform = body.get("platform").and_then(|val| val.as_str()).unwrap_or("");
    let sha256_hash = body.get("sha256").and_then(|val| val.as_str()).unwrap_or("");
    if platform.is_empty() || sha256_hash.is_empty() {
        return Err(bad_request("缺少 platform 或 sha256 参数"));
    }
    let deleted_count = state.db.delete_checksum_baseline(platform, sha256_hash);
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
    Ok(Json(json!({
        "ok": true, "deleted": deleted_count, "baselines": state.db.list_checksum_baselines(),
    })))
}

async fn trust_checksum(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> JsonResult {
    let body = state.require_admin_json(&headers, &bytes)?;
    let sha256_hash = body.get("sha256").and_then(|val| val.as_str()).unwrap_or("");
    let updated = state.policy_store.trust_client_checksum(sha256_hash).map_err(bad_request)?;
    state.broadcast_admin_event(json!({ "kind": "policy_updated", "at": now_ms() }));
    Ok(Json(json!({ "policy": updated })))
}

fn validate_proctor_username(raw: &str) -> Result<String, String> {
    let username = raw.trim().to_ascii_lowercase();
    if username.len() < 2 || username.len() > 40 {
        return Err("监考员账号长度需为 2-40 个字符".to_string());
    }
    if username == "admin" {
        return Err("admin 为内置主管理员保留账号".to_string());
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err("监考员账号仅支持字母、数字、下划线、短横线或点号".to_string());
    }
    Ok(username)
}

fn validate_proctor_display_name(raw: &str, fallback: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let candidate = if trimmed.is_empty() { fallback } else { trimmed };
    let count = candidate.chars().count();
    if count == 0 || count > 40 {
        return Err("监考员姓名长度需为 1-40 个字符".to_string());
    }
    if candidate.chars().any(|ch| (ch as u32) < 0x20 || ch as u32 == 0x7f) {
        return Err("监考员姓名包含非法控制字符".to_string());
    }
    Ok(candidate.to_string())
}

fn normalize_proctor_role(raw: Option<&str>) -> &'static str {
    match raw.map(str::trim) {
        Some("admin") => "admin",
        _ => "proctor",
    }
}

fn serialize_proctor_record(record: &ProctorRecord, online_ids: &std::collections::HashSet<String>) -> Value {
    json!({
        "id": record.id,
        "username": record.username,
        "displayName": record.display_name,
        "role": record.role,
        "enabled": record.enabled,
        "online": online_ids.contains(&record.id),
        "createdAt": record.created_at,
        "lastLoginAt": record.last_login_at,
    })
}

async fn list_proctors(State(state): State<AdminState>, headers: HeaderMap) -> JsonResult {
    let current = state.require_auth(&headers)?;
    let online_proctors = state.list_online_proctors();
    let online_ids: std::collections::HashSet<String> = online_proctors
        .iter()
        .filter_map(|item| item.get("id").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    let proctors: Vec<Value> = state
        .db
        .list_proctors()
        .iter()
        .map(|rec| serialize_proctor_record(rec, &online_ids))
        .collect();
    Ok(Json(json!({
        "currentProctor": serialize_session_proctor(&current),
        "proctors": proctors,
        "onlineProctors": online_proctors,
    })))
}

async fn create_proctor(State(state): State<AdminState>, headers: HeaderMap, bytes: Bytes) -> JsonResult {
    let body = state.require_admin_json(&headers, &bytes)?;
    let username = validate_proctor_username(
        body.get("username").and_then(|v| v.as_str()).unwrap_or(""),
    ).map_err(bad_request)?;
    let display_name = validate_proctor_display_name(
        body.get("displayName").and_then(|v| v.as_str()).unwrap_or(""),
        &username,
    ).map_err(bad_request)?;
    let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
    if password.len() < 4 || password.len() > 128 {
        return Err(bad_request("密码长度需为 4-128 个字符"));
    }
    let role = normalize_proctor_role(body.get("role").and_then(|v| v.as_str())).to_string();
    let (salt, hash) = hash_proctor_password(password);
    let now = now_ms();
    let record = ProctorRecord {
        id: format!("proc-{}", random_b64url(12)),
        username,
        display_name,
        password_salt: salt,
        password_hash: hash,
        role,
        enabled: true,
        created_at: now,
        last_login_at: None,
    };
    state.db.create_proctor(&record).map_err(|err| json_error(StatusCode::CONFLICT, err))?;
    state.broadcast_admin_event(json!({ "kind": "proctor_presence", "at": now }));
    Ok(Json(json!({
        "ok": true,
        "proctor": {
            "id": record.id,
            "username": record.username,
            "displayName": record.display_name,
            "role": record.role,
            "enabled": record.enabled,
            "createdAt": record.created_at,
        }
    })))
}

async fn update_proctor(
    State(state): State<AdminState>,
    Path(proctor_id): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> JsonResult {
    let body = state.require_admin_json(&headers, &bytes)?;
    if proctor_id == "admin" {
        return Err(bad_request("内置主管理员账号不可通过此接口修改"));
    }
    let Some(existing) = state.db.get_proctor_by_id(&proctor_id) else {
        return Err(json_error(StatusCode::NOT_FOUND, "监考员账号不存在"));
    };
    let display_name = match body.get("displayName").and_then(|v| v.as_str()) {
        Some(raw) => validate_proctor_display_name(raw, &existing.username).map_err(bad_request)?,
        None => existing.display_name.clone(),
    };
    let role = body
        .get("role")
        .and_then(|v| v.as_str())
        .map(|r| normalize_proctor_role(Some(r)).to_string())
        .unwrap_or_else(|| existing.role.clone());
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(existing.enabled);
    let password_pair = match body.get("password").and_then(|v| v.as_str()) {
        Some(new_pass) if !new_pass.is_empty() => {
            if new_pass.len() < 4 || new_pass.len() > 128 {
                return Err(bad_request("新密码长度需为 4-128 个字符"));
            }
            Some(hash_proctor_password(new_pass))
        }
        _ => None,
    };
    let password_ref = password_pair.as_ref().map(|(s, h)| (s.as_str(), h.as_str()));
    state.db.update_proctor(&proctor_id, &display_name, &role, enabled, password_ref)
        .map_err(|err| json_error(StatusCode::INTERNAL_SERVER_ERROR, err))?;
    if !enabled {
        state.db.delete_admin_sessions_by_proctor(&proctor_id);
        state.remove_online_proctor(&proctor_id);
    }
    state.broadcast_admin_event(json!({ "kind": "proctor_presence", "at": now_ms() }));
    Ok(Json(json!({
        "ok": true,
        "proctor": {
            "id": proctor_id,
            "username": existing.username,
            "displayName": display_name,
            "role": role,
            "enabled": enabled,
        }
    })))
}

async fn delete_proctor(
    State(state): State<AdminState>,
    Path(proctor_id): Path<String>,
    headers: HeaderMap,
) -> JsonResult {
    state.require_admin(&headers)?;
    if proctor_id == "admin" {
        return Err(bad_request("不能删除内置主管理员账号"));
    }
    match state.db.delete_proctor(&proctor_id) {
        Ok(0) => Err(json_error(StatusCode::NOT_FOUND, "监考员账号不存在")),
        Ok(_) => {
            state.remove_online_proctor(&proctor_id);
            state.broadcast_admin_event(json!({ "kind": "proctor_presence", "at": now_ms() }));
            Ok(Json(json!({ "ok": true })))
        }
        Err(err) => Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, err)),
    }
}

async fn assign_session_proctor(
    State(state): State<AdminState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> JsonResult {
    let (current, body) = state.require_auth_and_json(&headers, &bytes)?;
    let Some(session) = load_session_row(&state.db, &session_id) else {
        return Err(json_error(StatusCode::NOT_FOUND, "会话不存在"));
    };
    let action = body
        .get("action")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("claim");
    let now = now_ms();
    let (next_id, next_name, next_at): (Option<String>, Option<String>, Option<i64>) = match action {
        "claim" => {
            if let Some(ref existing_id) = session.assigned_proctor_id
                && !existing_id.is_empty()
                && existing_id != &current.proctor_id
                && !current.is_admin()
            {
                let owner = session.assigned_proctor_name.as_deref().unwrap_or("其他监考员");
                return Err(json_error(StatusCode::CONFLICT, format!("该考生已由「{owner}」认领监考")));
            }
            (Some(current.proctor_id.clone()), Some(current.display_name.clone()), Some(now))
        }
        "release" => {
            if let Some(ref existing_id) = session.assigned_proctor_id
                && !existing_id.is_empty()
                && existing_id != &current.proctor_id
                && !current.is_admin()
            {
                return Err(json_error(StatusCode::FORBIDDEN, "仅管理员或当前负责监考员可取消认领"));
            }
            (None, None, None)
        }
        "assign" => {
            if !current.is_admin() {
                return Err(forbidden_response());
            }
            let target_id = body.get("proctorId").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
            if target_id.is_empty() {
                (None, None, None)
            } else if target_id == "admin" {
                (Some("admin".to_string()), Some("主管理员".to_string()), Some(now))
            } else if let Some(target) = state.db.get_proctor_by_id(target_id) {
                (Some(target.id), Some(target.display_name), Some(now))
            } else {
                return Err(json_error(StatusCode::NOT_FOUND, "目标监考员不存在"));
            }
        }
        _ => return Err(bad_request("无效的分配操作（可选：claim / release / assign）")),
    };
    state.db.assign_session_proctor(&session_id, next_id.as_deref(), next_name.as_deref(), next_at)
        .map_err(|err| json_error(StatusCode::INTERNAL_SERVER_ERROR, err))?;
    state.broadcast_admin_event(json!({
        "kind": "assignment_updated",
        "sessionId": session_id,
        "at": now,
    }));
    let assigned = match (&next_id, &next_name) {
        (Some(id), Some(name)) => json!({ "id": id, "name": name, "assignedAt": next_at }),
        _ => Value::Null,
    };
    Ok(Json(json!({ "ok": true, "assignedProctor": assigned })))
}

async fn get_session_processes(
    State(state): State<AdminState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> JsonResult {
    state.require_auth(&headers)?;
    if load_session_row(&state.db, &session_id).is_none() {
        return Err(json_error(StatusCode::NOT_FOUND, "会话不存在"));
    }
    let pub_status = state.ws_hub.get_publisher_status(&session_id);
    let cached = state.ws_hub.get_cached_process_list(&session_id);
    Ok(Json(json!({
        "online": pub_status.online,
        "supportsProcessList": pub_status.supports_process_list,
        "snapshot": cached,
    })))
}

async fn refresh_session_processes(
    State(state): State<AdminState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> JsonResult {
    let (proctor, body) = state.require_auth_and_json(&headers, &bytes)?;
    if load_session_row(&state.db, &session_id).is_none() {
        return Err(json_error(StatusCode::NOT_FOUND, "会话不存在"));
    }
    let include_cmdline = body
        .get("includeCmdline")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    match state
        .ws_hub
        .request_process_list(&session_id, include_cmdline, PROCESS_LIST_TIMEOUT_MS)
        .await
    {
        Ok(snapshot) => Ok(Json(json!({
            "ok": true,
            "requestedBy": proctor.display_name,
            "snapshot": snapshot,
        }))),
        Err(err) => Err(json_error(StatusCode::CONFLICT, err)),
    }
}

async fn send_session_warning(
    State(state): State<AdminState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> JsonResult {
    let (proctor, body) = state.require_auth_and_json(&headers, &bytes)?;
    let Some(session) = load_session_row(&state.db, &session_id) else {
        return Err(json_error(StatusCode::NOT_FOUND, "会话不存在"));
    };
    let raw_reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let reason: String = if raw_reason.is_empty() {
        DEFAULT_VIOLATION_REASON.to_string()
    } else {
        raw_reason.chars().take(400).collect()
    };
    let severity = match body.get("severity").and_then(|v| v.as_str()).map(str::trim) {
        Some("severe") => "severe",
        _ => "warning",
    };
    let issued_at = now_ms();
    let warning_id = format!("warn-{}", random_b64url(12));
    let event_id = format!("pwarn-{}", random_b64url(12));
    let severity_label = if severity == "severe" { "严重违规警告" } else { "违规警告" };
    let event_detail = format!("[监考员：{} | {}] {}", proctor.display_name, severity_label, reason);

    let ws_payload = json!({
        "type": "violation_warning",
        "warningId": warning_id,
        "reason": reason,
        "severity": severity,
        "proctorName": proctor.display_name,
        "issuedAt": issued_at,
    });
    let delivered = state.ws_hub.send_violation_warning(&session_id, ws_payload);

    let persist_res = state.db.with_conn(|conn| {
        conn.execute(
            "INSERT OR IGNORE INTO events (
                id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
             ) VALUES (?1, ?2, '', ?3, 'proctor_warning', '监考老师发出违规警告', 'warning', ?4, '', 0, ?3)",
            rusqlite::params![event_id, session_id, issued_at, event_detail],
        )?;
        conn.execute(
            "UPDATE sessions SET last_event_at = ?1 WHERE id = ?2",
            rusqlite::params![issued_at, session_id],
        )?;
        Ok::<(), rusqlite::Error>(())
    });
    if let Err(err) = persist_res {
        return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("记录违规警告事件失败：{err}")));
    }

    state.broadcast_admin_event(json!({
        "kind": "proctor_warning",
        "sessionId": session_id,
        "username": session.username,
        "proctorId": proctor.proctor_id,
        "proctorName": proctor.display_name,
        "severity": severity,
        "reason": reason,
        "delivered": delivered,
        "at": issued_at,
    }));

    Ok(Json(json!({
        "ok": true,
        "delivered": delivered,
        "queued": !delivered,
        "warningId": warning_id,
        "eventId": event_id,
        "proctorName": proctor.display_name,
        "severity": severity,
        "reason": reason,
        "issuedAt": issued_at,
    })))
}

pub fn create_admin_router(state: AdminState) -> Router {
    Router::new()
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(get_me))
        .route("/meta", get(get_meta))
        .route("/proctors", get(list_proctors).post(create_proctor))
        .route("/proctors/{id}", axum::routing::put(update_proctor).delete(delete_proctor))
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
        .route("/sessions/{id}/assign", post(assign_session_proctor))
        .route("/sessions/{id}/processes", get(get_session_processes))
        .route("/sessions/{id}/processes/refresh", post(refresh_session_processes))
        .route("/sessions/{id}/warn", post(send_session_warning))
        .route("/sessions/{id}/screenshots/{seq}", get(get_screenshot))
        .route("/sessions/{id}/viewer-ticket", post(issue_viewer_ticket))
        .route("/sessions/{id}/events.csv", get(export_events_csv))
        .route("/plugin.zip", get(download_plugin_zip))
        .with_state(state)
}

use crate::auth::{hash_token, timing_safe_equal_str, verify_bearer_token};
use crate::config::now_ms;
use crate::db::DbPool;
use crate::integrity::{evaluate_checksum_with_baselines, normalize_sha256, ServerIntegrity};
use crate::policy::{FullPolicy, PolicyStore};
use crate::risk::{is_ai_event, is_integrity_event, is_stealth_event};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde_json::{json, Value};
use std::net::SocketAddr;

#[derive(Clone)]
pub struct ApiState {
    pub db: DbPool,
    pub policy_store: PolicyStore,
    pub server_integrity: ServerIntegrity,
    pub admin_events_tx: tokio::sync::broadcast::Sender<String>,
}

struct SessionCreationParams {
    session_id: String,
    token_hash: String,
    username: String,
    fingerprint: String,
    installation_id: String,
    device_json: String,
    client_ip: String,
    created_at: i64,
    client_sha256: Option<String>,
    client_version: String,
    client_platform: String,
    checksum_status: &'static str,
    integrity_nonce: String,
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn sanitize_string(json_value: Option<&Value>, max_chars: usize) -> String {
    match json_value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.chars().take(max_chars).collect(),
        Some(other) => other.to_string().chars().take(max_chars).collect(),
    }
}

fn random_b64url(num_bytes: usize) -> String {
    let mut random_bytes = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut random_bytes);
    URL_SAFE_NO_PAD.encode(&random_bytes)
}

fn parse_json_body(bytes: &Bytes) -> Result<Value, Response> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(bytes)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "JSON 格式无效"))
}

fn with_cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET,POST,OPTIONS"),
    );
    response
}

async fn cors_layer(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if request.method() == Method::OPTIONS {
        return with_cors(StatusCode::NO_CONTENT.into_response());
    }
    with_cors(next.run(request).await)
}

async fn get_policy(State(state): State<ApiState>) -> Response {
    let full_policy = state.policy_store.get_all();
    let mut response = Json(json!({
        "policy": state.policy_store.get_plugin_policy(),
        "rulesVersion": full_policy.rules_version,
        "serverSha256": state.server_integrity.sha256,
        "serverVersion": state.server_integrity.version,
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn get_rules(State(state): State<ApiState>) -> Response {
    let (version, rules) = state.policy_store.get_rules();
    let mut response = Json(json!({
        "version": version,
        "rules": rules,
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn verify_enrollment_token(headers: &HeaderMap, expected_token: &str) -> Result<(), Response> {
    if expected_token.is_empty() {
        return Ok(());
    }
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|val| val.to_str().ok())
        .unwrap_or("");
    let provided_token = auth_header.strip_prefix("Bearer ").map(str::trim).unwrap_or("");
    if provided_token.is_empty() || !timing_safe_equal_str(provided_token, expected_token) {
        return Err(json_error(StatusCode::UNAUTHORIZED, "接入令牌无效"));
    }
    Ok(())
}

fn validate_session_request(body: &Value, policy: &FullPolicy) -> Result<String, Response> {
    let username = body
        .get("username")
        .and_then(|val| val.as_str())
        .map(str::trim)
        .unwrap_or("");
    let has_control_char = username
        .chars()
        .any(|ch| (ch as u32) < 0x20 || ch as u32 == 0x7f);
    if username.is_empty() || username.chars().count() > 120 || has_control_char {
        return Err(json_error(StatusCode::BAD_REQUEST, "考生账号格式无效"));
    }
    if !policy.allowed_usernames.is_empty()
        && !policy.allowed_usernames.iter().any(|allowed| allowed == username)
    {
        return Err(json_error(StatusCode::FORBIDDEN, "考生账号不在名单中"));
    }
    if policy.features.vm_check && policy.features.block_suspected_vm {
        let vm_suspected = body
            .get("device")
            .and_then(|device| device.get("vm"))
            .and_then(|vm| vm.get("suspected"))
            .and_then(|val| val.as_bool())
            .unwrap_or(false);
        if vm_suspected {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                "检测到疑似虚拟机环境，禁止在虚拟机内运行考生端！请在物理宿主机运行客户端",
            ));
        }
    }
    Ok(username.to_string())
}

fn evaluate_and_learn_checksum(
    db: &DbPool,
    policy: &FullPolicy,
    username: &str,
    client_sha256: Option<&str>,
    client_platform: &str,
    now: i64,
) -> Result<(&'static str, bool), Response> {
    let mut baselines = db.list_checksum_baselines();
    let (mut checksum_status, mut baseline_active) = evaluate_checksum_with_baselines(
        client_sha256, Some(client_platform), None,
        &policy.checksum_mode, policy.auto_checksum, &policy.allowed_client_checksums, &baselines,
    );
    if policy.checksum_mode != "off" && policy.auto_checksum && checksum_status == "unconfigured" {
        if let Some(client_hash) = client_sha256 {
            db.upsert_checksum_baseline(
                client_platform, client_hash, "auto_baseline", &format!("自动基准 ({username})"), now,
            );
            baselines = db.list_checksum_baselines();
            (checksum_status, baseline_active) = evaluate_checksum_with_baselines(
                Some(client_hash), Some(client_platform), None,
                &policy.checksum_mode, policy.auto_checksum, &policy.allowed_client_checksums, &baselines,
            );
        }
    }
    if policy.checksum_mode == "enforce" && baseline_active && checksum_status != "verified" {
        let error_message = if checksum_status == "missing" {
            "客户端未上报二进制校验和，策略已禁止接入，请使用官方竞赛客户端"
        } else {
            "检测到客户端二进制校验和不匹配（疑似篡改或非官方版本），已禁止接入"
        };
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": error_message, "checksumStatus": checksum_status })),
        )
            .into_response());
    }
    Ok((checksum_status, baseline_active))
}

fn serialize_device_json(body: &Value) -> String {
    match body.get("device") {
        Some(device_val) if device_val.is_object() => serde_json::to_string(device_val)
            .unwrap_or_else(|_| "{}".to_string())
            .chars()
            .take(32768)
            .collect(),
        _ => "{}".to_string(),
    }
}

fn insert_new_session(db: &DbPool, params: &SessionCreationParams) -> Result<(), Response> {
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO sessions (
                id, token_hash, username, fingerprint, installation_id, device_json, client_ip,
                created_at, client_sha256, client_version, client_platform, checksum_status, integrity_nonce
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            rusqlite::params![
                params.session_id, params.token_hash, params.username, params.fingerprint,
                params.installation_id, params.device_json, params.client_ip, params.created_at,
                params.client_sha256, params.client_version, params.client_platform,
                params.checksum_status, params.integrity_nonce,
            ],
        )
    })
    .map(|_| ())
    .map_err(|err| json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("创建会话失败：{err}")))
}

fn record_initial_tamper_alert(
    db: &DbPool,
    session_id: &str,
    client_sha256: Option<&str>,
    client_platform: &str,
    checksum_mode: &str,
    now: i64,
) {
    let event_id = format!("chk-{}", random_b64url(12));
    let detail = match client_sha256 {
        Some(client_hash) => format!(
            "自动校验预警：检测到考生端疑似被篡改！上报 SHA-256 ({client_hash}) 与服务端基准/白名单不匹配（平台：{client_platform}，模式：{checksum_mode}）"
        ),
        None => format!(
            "自动校验预警：考生端未上报二进制 SHA-256 校验和，疑似非官方或被篡改客户端（平台：{client_platform}）"
        ),
    };
    db.with_conn(|conn| {
        let _ = conn.execute(
            "INSERT OR IGNORE INTO events (
                id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
             ) VALUES (?1, ?2, '', ?3, 'checksum_mismatch', '检测到考生端被篡改/校验异常', 'warning', ?4, '', 0, ?3)",
            rusqlite::params![event_id, session_id, now, detail],
        );
        let _ = conn.execute(
            "UPDATE sessions SET last_event_at = ?1 WHERE id = ?2",
            rusqlite::params![now, session_id],
        );
    });
}

fn parse_client_platform(body: &Value) -> String {
    let raw_platform = sanitize_string(body.get("clientPlatform"), 64);
    if raw_platform.trim().is_empty() {
        "unknown".to_string()
    } else {
        raw_platform.trim().to_ascii_lowercase()
    }
}

fn build_session_creation_params(
    body: &Value,
    client_addr: SocketAddr,
    username: String,
    client_sha256: Option<String>,
    client_platform: String,
    checksum_status: &'static str,
    created_at: i64,
) -> (SessionCreationParams, String) {
    let session_id = random_b64url(16);
    let session_token = random_b64url(32);
    let integrity_nonce = random_b64url(16);
    let params = SessionCreationParams {
        session_id,
        token_hash: hash_token(&session_token),
        username,
        fingerprint: sanitize_string(body.get("fingerprint"), 128),
        installation_id: sanitize_string(body.get("installationId"), 128),
        device_json: serialize_device_json(body),
        client_ip: client_addr.ip().to_string().chars().take(64).collect(),
        created_at,
        client_sha256,
        client_version: sanitize_string(body.get("clientVersion"), 40),
        client_platform,
        checksum_status,
        integrity_nonce,
    };
    (params, session_token)
}

fn finalize_new_session_events(
    state: &ApiState,
    params: &SessionCreationParams,
    checksum_mode: &str,
    baseline_active: bool,
) {
    let is_tamper_alert = baseline_active && params.checksum_status != "verified";
    if is_tamper_alert {
        record_initial_tamper_alert(
            &state.db, &params.session_id, params.client_sha256.as_deref(),
            &params.client_platform, checksum_mode, params.created_at,
        );
    }
    let _ = state.admin_events_tx.send(
        json!({
            "kind": "session_created", "sessionId": params.session_id,
            "hasAlert": is_tamper_alert, "at": params.created_at,
        })
        .to_string(),
    );
}

async fn create_session(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let policy = state.policy_store.get_all();
    if let Err(err_resp) = verify_enrollment_token(&headers, &policy.enrollment_token) {
        return err_resp;
    }
    let body = match parse_json_body(&bytes) { Ok(val) => val, Err(resp) => return resp };
    let username = match validate_session_request(&body, &policy) { Ok(val) => val, Err(resp) => return resp };
    let now = now_ms();
    let client_sha256 = body.get("clientSha256").and_then(|val| val.as_str()).and_then(normalize_sha256);
    let client_platform = parse_client_platform(&body);
    let (checksum_status, baseline_active) = match evaluate_and_learn_checksum(
        &state.db, &policy, &username, client_sha256.as_deref(), &client_platform, now,
    ) {
        Ok(outcome) => outcome,
        Err(err_resp) => return err_resp,
    };

    let (params, session_token) = build_session_creation_params(
        &body, addr, username, client_sha256, client_platform, checksum_status, now,
    );
    if let Err(err_resp) = insert_new_session(&state.db, &params) {
        return err_resp;
    }
    finalize_new_session_events(&state, &params, &policy.checksum_mode, baseline_active);
    Json(json!({
        "sessionId": params.session_id, "token": session_token, "checksumStatus": checksum_status,
        "integrityNonce": params.integrity_nonce, "serverSha256": state.server_integrity.sha256,
    }))
    .into_response()
}

fn authenticate_session_bearer(db: &DbPool, session_id: &str, headers: &HeaderMap) -> Result<(), Response> {
    let expected_hash = db.with_conn(|conn| {
        conn.query_row(
            "SELECT token_hash FROM sessions WHERE id = ?1",
            [session_id],
            |row| row.get::<_, String>(0),
        )
        .ok()
    });
    let Some(expected_hash) = expected_hash else {
        return Err(json_error(StatusCode::UNAUTHORIZED, "会话不存在或认证失败"));
    };
    let auth_header = headers.get(header::AUTHORIZATION).and_then(|val| val.to_str().ok());
    if !verify_bearer_token(auth_header, &expected_hash) {
        return Err(json_error(StatusCode::UNAUTHORIZED, "会话令牌无效"));
    }
    Ok(())
}

struct NormalizedEvent {
    id: String,
    local_session_id: String,
    occurred_at: i64,
    event_type: String,
    name: String,
    level: &'static str,
    detail: String,
    url: String,
    tab_id: Option<i64>,
    is_alert: bool,
}

fn resolve_event_level(event_obj: &serde_json::Map<String, Value>, is_alert: bool) -> &'static str {
    if is_alert || event_obj.get("level").and_then(|val| val.as_str()) == Some("warning") {
        "warning"
    } else {
        "info"
    }
}

fn normalize_uploaded_event(raw_event: &Value, received_at: i64) -> Option<NormalizedEvent> {
    let event_obj = raw_event.as_object()?;
    let id = event_obj.get("id").and_then(|val| val.as_str()).map(str::trim).unwrap_or("");
    if id.is_empty() || id.chars().count() > 100 {
        return None;
    }
    let occurred_at = event_obj
        .get("at")
        .and_then(|val| val.as_f64())
        .filter(|val| val.is_finite())
        .map(|val| val.round() as i64)
        .unwrap_or(received_at);
    let raw_type = sanitize_string(event_obj.get("type"), 50);
    let event_type = if raw_type.trim().is_empty() { "unknown".to_string() } else { raw_type.trim().to_string() };
    let name = match event_obj.get("name") {
        Some(val) if !val.is_null() => sanitize_string(Some(val), 100),
        _ => event_type.clone(),
    };
    let is_alert = is_ai_event(&event_type) || is_stealth_event(&event_type) || is_integrity_event(&event_type);
    Some(NormalizedEvent {
        id: id.to_string(),
        local_session_id: sanitize_string(event_obj.get("sessionId"), 100),
        occurred_at,
        event_type,
        name,
        level: resolve_event_level(event_obj, is_alert),
        detail: sanitize_string(event_obj.get("detail"), 800),
        url: sanitize_string(event_obj.get("url"), 600),
        tab_id: event_obj.get("tabId").and_then(|val| val.as_i64()),
        is_alert,
    })
}

fn insert_normalized_events(
    transaction: &rusqlite::Transaction<'_>,
    session_id: &str,
    raw_events: &[Value],
    received_at: i64,
) -> Result<(Vec<String>, usize, bool), rusqlite::Error> {
    let mut acknowledged = Vec::new();
    let mut inserted_count = 0usize;
    let mut has_alert = false;
    let mut insert_stmt = transaction.prepare(
        "INSERT OR IGNORE INTO events (
            id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    for raw_event in raw_events {
        let Some(event) = normalize_uploaded_event(raw_event, received_at) else {
            continue;
        };
        acknowledged.push(event.id.clone());
        let changes = insert_stmt.execute(rusqlite::params![
            event.id, session_id, event.local_session_id, event.occurred_at, event.event_type,
            event.name, event.level, event.detail, event.url, event.tab_id, received_at,
        ])?;
        if changes > 0 {
            inserted_count += 1;
            has_alert |= event.is_alert;
        }
    }
    Ok((acknowledged, inserted_count, has_alert))
}

fn persist_event_batch(
    db: &DbPool,
    session_id: &str,
    raw_events: &[Value],
    received_at: i64,
) -> Result<(Vec<String>, usize, bool), rusqlite::Error> {
    db.with_conn(|conn| {
        let transaction = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (acknowledged, inserted_count, has_alert) =
            insert_normalized_events(&transaction, session_id, raw_events, received_at)?;
        if inserted_count > 0 {
            transaction.execute(
                "UPDATE sessions SET last_event_at = ?1 WHERE id = ?2",
                rusqlite::params![received_at, session_id],
            )?;
        }
        transaction.commit()?;
        Ok((acknowledged, inserted_count, has_alert))
    })
}

async fn upload_events(
    State(state): State<ApiState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if let Err(err_resp) = authenticate_session_bearer(&state.db, &session_id, &headers) {
        return err_resp;
    }
    let body = match parse_json_body(&bytes) {
        Ok(parsed) => parsed,
        Err(err_resp) => return err_resp,
    };
    let raw_events: Vec<Value> = body
        .get("events")
        .and_then(|val| val.as_array())
        .map(|items| items.iter().take(100).cloned().collect())
        .unwrap_or_default();

    let now = now_ms();
    match persist_event_batch(&state.db, &session_id, &raw_events, now) {
        Ok((acknowledged, inserted_count, has_alert)) => {
            if inserted_count > 0 {
                let _ = state.admin_events_tx.send(
                    json!({
                        "kind": "events_updated",
                        "sessionId": session_id,
                        "hasAlert": has_alert,
                        "at": now,
                    })
                    .to_string(),
                );
            }
            Json(json!({ "acknowledged": acknowledged })).into_response()
        }
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("保存事件失败：{err}")),
    }
}

async fn end_session(
    State(state): State<ApiState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err_resp) = authenticate_session_bearer(&state.db, &session_id, &headers) {
        return err_resp;
    }
    let ended_at = now_ms();
    let _ = state.db.with_conn(|conn| {
        conn.execute(
            "UPDATE sessions SET ended_at = COALESCE(ended_at, ?1) WHERE id = ?2",
            rusqlite::params![ended_at, session_id],
        )
    });
    let _ = state.admin_events_tx.send(
        json!({ "kind": "session_ended", "sessionId": session_id, "at": ended_at }).to_string(),
    );
    Json(json!({ "ok": true })).into_response()
}

pub fn create_api_router(state: ApiState) -> Router {
    Router::new()
        .route("/policy", get(get_policy))
        .route("/rules", get(get_rules))
        .route("/monitor/sessions", post(create_session))
        .route("/sessions/{id}/events", post(upload_events))
        .route("/sessions/{id}/end", post(end_session))
        .layer(axum::middleware::from_fn(cors_layer))
        .with_state(state)
}

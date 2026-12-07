use crate::auth::{hash_token, timing_safe_equal_str, verify_bearer_token};
use crate::config::now_ms;
use crate::db::DbPool;
use crate::integrity::{evaluate_checksum_with_baselines, normalize_sha256, ServerIntegrity};
use crate::policy::PolicyStore;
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

fn sanitize_string(val: Option<&Value>, max_chars: usize) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.chars().take(max_chars).collect(),
        Some(other) => other.to_string().chars().take(max_chars).collect(),
    }
}

fn random_b64url(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

fn parse_json_body(bytes: &Bytes) -> Result<Value, (StatusCode, Json<Value>)> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(bytes)
        .map_err(|_| (StatusCode::BAD_REQUEST, Json(json!({ "error": "JSON 格式无效" }))))
}

fn with_cors(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET,POST,OPTIONS"),
    );
    resp
}

async fn cors_layer(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if req.method() == Method::OPTIONS {
        return with_cors(StatusCode::NO_CONTENT.into_response());
    }
    with_cors(next.run(req).await)
}

async fn get_policy(State(state): State<ApiState>) -> Response {
    let mut resp = Json(json!({
        "policy": state.policy_store.get_plugin_policy(),
        "serverSha256": state.server_integrity.sha256,
        "serverVersion": state.server_integrity.version,
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn create_session(
    State(state): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let policy = state.policy_store.get_all();
    if !policy.enrollment_token.is_empty() {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let provided = auth.strip_prefix("Bearer ").map(str::trim).unwrap_or("");
        if provided.is_empty() || !timing_safe_equal_str(provided, &policy.enrollment_token) {
            return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "接入令牌无效" })))
                .into_response();
        }
    }

    let body = match parse_json_body(&bytes) {
        Ok(v) => v,
        Err(err_resp) => return err_resp.into_response(),
    };

    let username = body
        .get("username")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if username.is_empty()
        || username.chars().count() > 120
        || username.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "考生账号格式无效" })),
        )
            .into_response();
    }

    if !policy.allowed_usernames.is_empty()
        && !policy.allowed_usernames.iter().any(|u| u == username)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "考生账号不在名单中" })),
        )
            .into_response();
    }

    // Server-side VM enforcement (defense-in-depth even if client check is bypassed)
    if policy.features.vm_check && policy.features.block_suspected_vm {
        let vm_suspected = body
            .get("device")
            .and_then(|d| d.get("vm"))
            .and_then(|vm| vm.get("suspected"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if vm_suspected {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "检测到疑似虚拟机环境，禁止在虚拟机内运行考生端！请在物理宿主机运行客户端" })),
            )
                .into_response();
        }
    }

    let now = now_ms();
    let client_sha256 = body
        .get("clientSha256")
        .and_then(|v| v.as_str())
        .and_then(normalize_sha256);
    let client_version = sanitize_string(body.get("clientVersion"), 40);
    let client_platform_raw = sanitize_string(body.get("clientPlatform"), 64);
    let client_platform = if client_platform_raw.trim().is_empty() {
        "unknown".to_string()
    } else {
        client_platform_raw.trim().to_ascii_lowercase()
    };

    let mut baselines = state.db.list_checksum_baselines();
    let (mut checksum_status, mut baseline_active) = evaluate_checksum_with_baselines(
        client_sha256.as_deref(),
        Some(&client_platform),
        None,
        &policy.checksum_mode,
        policy.auto_checksum,
        &policy.allowed_client_checksums,
        &baselines,
    );

    // Auto-Checksum Learning: when autoChecksum=true and no whitelist/platform baseline exists yet,
    // automatically lock the first observed valid client binary SHA-256 as the platform baseline.
    if policy.checksum_mode != "off"
        && policy.auto_checksum
        && checksum_status == "unconfigured"
    {
        if let Some(ref h) = client_sha256 {
            state.db.upsert_checksum_baseline(
                &client_platform,
                h,
                "auto_baseline",
                &format!("自动基准 ({username})"),
                now,
            );
            baselines = state.db.list_checksum_baselines();
            let eval = evaluate_checksum_with_baselines(
                Some(h.as_str()),
                Some(&client_platform),
                None,
                &policy.checksum_mode,
                policy.auto_checksum,
                &policy.allowed_client_checksums,
                &baselines,
            );
            checksum_status = eval.0;
            baseline_active = eval.1;
        }
    }

    if policy.checksum_mode == "enforce" && baseline_active && checksum_status != "verified" {
        let msg = if checksum_status == "missing" {
            "客户端未上报二进制校验和，策略已禁止接入，请使用官方竞赛客户端"
        } else {
            "检测到客户端二进制校验和不匹配（疑似篡改或非官方版本），已禁止接入"
        };
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": msg, "checksumStatus": checksum_status })),
        )
            .into_response();
    }

    let session_id = random_b64url(16);
    let token = random_b64url(32);
    let token_hash = hash_token(&token);
    let integrity_nonce = random_b64url(16);
    let fingerprint = sanitize_string(body.get("fingerprint"), 128);
    let installation_id = sanitize_string(body.get("installationId"), 128);
    let device_json = match body.get("device") {
        Some(v) if v.is_object() => serde_json::to_string(v)
            .unwrap_or_else(|_| "{}".to_string())
            .chars()
            .take(32768)
            .collect::<String>(),
        _ => "{}".to_string(),
    };
    let client_ip: String = addr.ip().to_string().chars().take(64).collect();

    let insert_res = state.db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO sessions (
                id, token_hash, username, fingerprint, installation_id, device_json, client_ip,
                created_at, client_sha256, client_version, client_platform, checksum_status, integrity_nonce
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            rusqlite::params![
                session_id,
                token_hash,
                username,
                fingerprint,
                installation_id,
                device_json,
                client_ip,
                now,
                client_sha256,
                client_version,
                client_platform,
                checksum_status,
                integrity_nonce,
            ],
        )
    });

    if let Err(e) = insert_res {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("创建会话失败：{e}") })),
        )
            .into_response();
    }

    let is_tamper_alert = baseline_active && checksum_status != "verified";
    if is_tamper_alert {
        let evt_id = format!("chk-{}", random_b64url(12));
        let detail = match &client_sha256 {
            Some(h) => format!(
                "自动校验预警：检测到考生端疑似被篡改！上报 SHA-256 ({h}) 与服务端基准/白名单不匹配（平台：{client_platform}，模式：{}）",
                policy.checksum_mode
            ),
            None => format!(
                "自动校验预警：考生端未上报二进制 SHA-256 校验和，疑似非官方或被篡改客户端（平台：{client_platform}）"
            ),
        };
        let _ = state.db.with_conn(|conn| {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO events (
                    id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
                 ) VALUES (?1, ?2, '', ?3, 'checksum_mismatch', '检测到考生端被篡改/校验异常', 'warning', ?4, '', 0, ?3)",
                rusqlite::params![evt_id, session_id, now, detail],
            );
            let _ = conn.execute(
                "UPDATE sessions SET last_event_at = ?1 WHERE id = ?2",
                rusqlite::params![now, session_id],
            );
        });
    }

    let _ = state.admin_events_tx.send(
        json!({
            "kind": "session_created",
            "sessionId": session_id,
            "hasAlert": is_tamper_alert,
            "at": now,
        })
        .to_string(),
    );

    (
        StatusCode::OK,
        Json(json!({
            "sessionId": session_id,
            "token": token,
            "checksumStatus": checksum_status,
            "integrityNonce": integrity_nonce,
            "serverSha256": state.server_integrity.sha256,
        })),
    )
        .into_response()
}

async fn upload_events(
    State(state): State<ApiState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let token_hash = state.db.with_conn(|conn| {
        conn.query_row(
            "SELECT token_hash FROM sessions WHERE id = ?1",
            [&session_id],
            |r| r.get::<_, String>(0),
        )
        .ok()
    });

    let Some(expected_hash) = token_hash else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "会话不存在或认证失败" })),
        )
            .into_response();
    };

    let auth_header = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    if !verify_bearer_token(auth_header, &expected_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "会话令牌无效" })),
        )
            .into_response();
    }

    let body = match parse_json_body(&bytes) {
        Ok(v) => v,
        Err(err_resp) => return err_resp.into_response(),
    };

    let events: Vec<Value> = body
        .get("events")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().take(100).cloned().collect())
        .unwrap_or_default();

    let now = now_ms();
    let ack_res = state
        .db
        .with_conn(|conn| -> Result<(Vec<String>, usize, bool), rusqlite::Error> {
            let mut acknowledged = Vec::new();
            let mut inserted_count = 0usize;
            let mut has_alert = false;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            {
                let mut insert_stmt = tx.prepare(
                    "INSERT OR IGNORE INTO events (
                        id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )?;

                for evt in &events {
                    let Some(obj) = evt.as_object() else {
                        continue;
                    };
                    let id = obj
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    if id.is_empty() || id.chars().count() > 100 {
                        continue;
                    }
                    acknowledged.push(id.to_string());

                    let at = obj
                        .get("at")
                        .and_then(|v| v.as_f64())
                        .filter(|v| v.is_finite())
                        .map(|v| v.round() as i64)
                        .unwrap_or(now);

                    let evt_type_raw = sanitize_string(obj.get("type"), 50);
                    let evt_type = if evt_type_raw.trim().is_empty() {
                        "unknown".to_string()
                    } else {
                        evt_type_raw.trim().to_string()
                    };

                    let name = match obj.get("name") {
                        Some(v) if !v.is_null() => sanitize_string(Some(v), 100),
                        _ => evt_type.clone(),
                    };

                    let is_alert_evt = is_ai_event(&evt_type)
                        || is_stealth_event(&evt_type)
                        || is_integrity_event(&evt_type);
                    let level = if is_alert_evt {
                        "warning"
                    } else {
                        match obj.get("level").and_then(|v| v.as_str()) {
                            Some("warning") => "warning",
                            _ => "info",
                        }
                    };

                    let detail = sanitize_string(obj.get("detail"), 800);
                    let url = sanitize_string(obj.get("url"), 600);
                    let local_session_id = sanitize_string(obj.get("sessionId"), 100);
                    let tab_id: Option<i64> = obj.get("tabId").and_then(|v| v.as_i64());

                    let changes = insert_stmt.execute(rusqlite::params![
                        id,
                        session_id,
                        local_session_id,
                        at,
                        evt_type,
                        name,
                        level,
                        detail,
                        url,
                        tab_id,
                        now,
                    ])?;
                    if changes > 0 {
                        inserted_count += 1;
                        if is_alert_evt {
                            has_alert = true;
                        }
                    }
                }
            }
            if inserted_count > 0 {
                tx.execute(
                    "UPDATE sessions SET last_event_at = ?1 WHERE id = ?2",
                    rusqlite::params![now, session_id],
                )?;
            }
            tx.commit()?;
            Ok((acknowledged, inserted_count, has_alert))
        });

    match ack_res {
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
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("保存事件失败：{e}") })),
        )
            .into_response(),
    }
}

async fn end_session(
    State(state): State<ApiState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let token_hash = state.db.with_conn(|conn| {
        conn.query_row(
            "SELECT token_hash FROM sessions WHERE id = ?1",
            [&session_id],
            |r| r.get::<_, String>(0),
        )
        .ok()
    });

    let Some(expected_hash) = token_hash else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "会话不存在或认证失败" })),
        )
            .into_response();
    };

    let auth_header = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    if !verify_bearer_token(auth_header, &expected_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "会话令牌无效" })),
        )
            .into_response();
    }

    let ended_at = now_ms();
    let _ = state.db.with_conn(|conn| {
        conn.execute(
            "UPDATE sessions SET ended_at = COALESCE(ended_at, ?1) WHERE id = ?2",
            rusqlite::params![ended_at, session_id],
        )
    });

    let _ = state.admin_events_tx.send(
        json!({
            "kind": "session_ended",
            "sessionId": session_id,
            "at": ended_at,
        })
        .to_string(),
    );

    Json(json!({ "ok": true })).into_response()
}

pub fn create_api_router(state: ApiState) -> Router {
    Router::new()
        .route("/policy", get(get_policy))
        .route("/monitor/sessions", post(create_session))
        .route("/sessions/{id}/events", post(upload_events))
        .route("/sessions/{id}/end", post(end_session))
        .layer(axum::middleware::from_fn(cors_layer))
        .with_state(state)
}

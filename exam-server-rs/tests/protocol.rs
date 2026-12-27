use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use exam_server_rs::config::{now_ms, ServerOverrides};
use exam_server_rs::integrity::{
    build_chunk_manifest, compute_chunk_proof, compute_integrity_proof, sha256_bytes,
};
use exam_server_rs::netaddr::{pick_public_host_from_list, IfaceCandidate};
use exam_server_rs::plugin_builder::{build_plugin_files, plugin_zip_buffer};
use exam_server_rs::ws::{parse_binary_live_frame, LIVE_FRAME_MAGIC};
use exam_server_rs::{create_server, ServerHandle};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type TestWsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct TestHarness {
    _temp_dir: TempDir,
    server: ServerHandle,
    base_http: String,
    base_ws: String,
    client: reqwest::Client,
    admin_password: String,
}

impl TestHarness {
    async fn start(admin_password: &str) -> Self {
        Self::start_with_ws_port(admin_password, 0).await
    }

    async fn start_with_ws_port(admin_password: &str, ws_port: u16) -> Self {
        let temp_dir = tempdir().unwrap();
        let server = create_server(ServerOverrides {
            data_dir: Some(temp_dir.path().to_path_buf()),
            http_port: Some(0),
            ws_port: Some(ws_port),
            host: Some("127.0.0.1".to_string()),
            admin_password: Some(admin_password.to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
        let base_http = format!("http://127.0.0.1:{}", server.http_port);
        let base_ws = if server.ws_port > 0 {
            format!("ws://127.0.0.1:{}", server.ws_port)
        } else {
            format!("ws://127.0.0.1:{}/ws", server.http_port)
        };
        let client = reqwest::Client::builder()
            .cookie_store(true)
            .no_proxy()
            .build()
            .unwrap();
        Self {
            _temp_dir: temp_dir,
            server,
            base_http,
            base_ws,
            client,
            admin_password: admin_password.to_string(),
        }
    }

    fn same_port_ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}/ws", self.server.http_port)
    }

    async fn admin_login(&self) {
        let resp = self
            .client
            .post(format!("{}/admin/api/login", self.base_http))
            .json(&json!({ "password": self.admin_password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    async fn get_json(&self, path: &str) -> Value {
        let resp = self
            .client
            .get(format!("{}{path}", self.base_http))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        resp.json().await.unwrap()
    }

    async fn post_json(&self, path: &str, payload: &Value) -> reqwest::Response {
        self.client
            .post(format!("{}{path}", self.base_http))
            .json(payload)
            .send()
            .await
            .unwrap()
    }

    async fn post_events(&self, session_id: &str, token: &str, events: Value) -> reqwest::Response {
        self.client
            .post(format!("{}/api/sessions/{session_id}/events", self.base_http))
            .header("Authorization", format!("Bearer {token}"))
            .json(&json!({ "events": events }))
            .send()
            .await
            .unwrap()
    }
}

fn sample_jpeg() -> Vec<u8> {
    vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]
}

async fn ws_send_json(stream: &mut TestWsStream, payload: Value) {
    stream
        .send(Message::Text(payload.to_string().into()))
        .await
        .unwrap();
}

async fn ws_next_json<S>(stream: &mut S) -> Value
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let msg = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("timed out waiting for ws message")
        .expect("ws stream ended")
        .expect("ws error");
    match msg {
        Message::Text(text) => serde_json::from_str(&text).expect("invalid json from ws"),
        other => panic!("expected text message, got {other:?}"),
    }
}

#[test]
fn test_netaddr_priority_and_virtual_exclusion() {
    let candidates = vec![
        IfaceCandidate {
            name: "vEthernet (WSL)".to_string(), ip: Ipv4Addr::new(172, 20, 0, 1),
            mac: Some("00:15:5d:01:02:03".to_string()), internal: false,
        },
        IfaceCandidate {
            name: "Clash Meta".to_string(), ip: Ipv4Addr::new(198, 18, 0, 1),
            mac: Some("02:00:00:00:00:01".to_string()), internal: false,
        },
        IfaceCandidate {
            name: "WLAN".to_string(), ip: Ipv4Addr::new(192, 168, 1, 50),
            mac: Some("aa:bb:cc:dd:ee:01".to_string()), internal: false,
        },
        IfaceCandidate {
            name: "以太网".to_string(), ip: Ipv4Addr::new(10, 20, 73, 109),
            mac: Some("aa:bb:cc:dd:ee:02".to_string()), internal: false,
        },
    ];
    let picked = pick_public_host_from_list("", &candidates);
    assert_eq!(picked.kind, "ethernet");
    assert_eq!(picked.address, "10.20.73.109");

    let overridden = pick_public_host_from_list("192.168.100.1", &candidates);
    assert_eq!(overridden.kind, "override");
    assert_eq!(overridden.address, "192.168.100.1");
}

#[test]
fn test_plugin_builder_patches_config_and_manifest() {
    // No external Chrome extension checkout is needed to exercise packaging.
    let template = tempdir().unwrap();
    std::fs::write(
        template.path().join("manifest.json"),
        br#"{"manifest_version":3,"name":"fixture","host_permissions":["https://example.invalid/*"]}"#,
    ).unwrap();
    std::fs::create_dir(template.path().join("assets")).unwrap();
    std::fs::write(template.path().join("assets/test.bin"), [0, 255]).unwrap();
    let built = build_plugin_files(template.path(), "10.20.73.109", 8787, 8788, "tok-123").unwrap();
    assert_eq!(built.server_url, "http://10.20.73.109:8787");
    assert_eq!(built.websocket_url, "ws://10.20.73.109:8788");

    let config_js = String::from_utf8(built.files["config.js"].clone()).unwrap();
    assert!(config_js.contains("http://10.20.73.109:8787"));
    assert!(config_js.contains("ws://10.20.73.109:8788"));
    assert!(config_js.contains("tok-123"));

    let manifest: Value =
        serde_json::from_slice(&built.files["manifest.json"]).expect("manifest json");
    assert_eq!(manifest["host_permissions"][0], "http://10.20.73.109:8787/*");

    let zip = plugin_zip_buffer(&built.files).unwrap();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip)).unwrap();
    assert_eq!(archive.len(), 3);
    for (name, expected) in &built.files {
        let mut file = archive.by_name(name).unwrap();
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
        assert_eq!(&bytes, expected, "{name}");
    }
    assert_eq!(built.files["assets/test.bin"], [0, 255]);
}

async fn verify_policy_endpoint(harness: &TestHarness) {
    let resp = harness
        .client
        .get(format!("{}/api/policy", harness.base_http))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(resp.headers().get("access-control-allow-origin").unwrap(), "*");
    let body: Value = resp.json().await.unwrap();
    assert!(body["policy"]["enabled"].is_boolean());
    assert_eq!(body["policy"]["features"]["aiDetect"], true);
    assert_eq!(body["policy"]["features"]["vmCheck"], true);
    assert_eq!(body["policy"]["features"]["blockSuspectedVM"], true);
    assert_eq!(body["policy"]["features"]["screenSwitchDetect"], false);
    assert_eq!(body["serverSha256"].as_str().unwrap_or("").len(), 64);
    assert!(body["policy"].get("enrollmentToken").is_none());
    assert!(body["policy"].get("allowedUsernames").is_none());
    assert!(body["policy"].get("allowedClientChecksums").is_none());
}

async fn verify_event_uploads(harness: &TestHarness, session_id: &str, token: &str) {
    assert_eq!(harness.post_events(session_id, "wrong-token", json!([])).await.status(), 401);
    let evt_switch = json!({
        "id": "evt-1", "at": now_ms(), "sessionId": "local-uuid-1", "tabId": 12,
        "url": "https://exam.example.com/", "type": "screen_switch", "level": "warning",
        "detail": "切屏信号：切换到其他标签页"
    });
    let evt_nav = json!({
        "id": "evt-2", "at": now_ms(), "sessionId": "local-uuid-1", "tabId": 12,
        "url": "https://exam.example.com/", "type": "navigation", "level": "info", "detail": "页面跳转"
    });
    let res = harness.post_events(session_id, token, json!([evt_switch, evt_nav])).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.json::<Value>().await.unwrap()["acknowledged"], json!(["evt-1", "evt-2"]));

    let dup = harness.post_events(session_id, token, json!([evt_switch])).await;
    assert_eq!(dup.status(), 200);
    assert_eq!(dup.json::<Value>().await.unwrap()["acknowledged"], json!(["evt-1"]));

    let evt_ai = json!({
        "id": "evt-ai-1", "at": now_ms(), "sessionId": "local-uuid-1", "tabId": 1,
        "url": "https://exam.example.com/", "type": "ai_traffic",
        "name": "检测到 AI 工具网络流量", "level": "info",
        "detail": "检测到与 DeepSeek 服务器的 TCP 连接（疑似）"
    });
    let ai_res = harness.post_events(session_id, token, json!([evt_ai])).await;
    assert_eq!(ai_res.status(), 200);
    assert_eq!(ai_res.json::<Value>().await.unwrap()["acknowledged"], json!(["evt-ai-1"]));

    let evt_stealth = json!({
        "id": "evt-stealth-1", "at": now_ms() + 1, "sessionId": "local-uuid-1", "tabId": 1,
        "url": "https://exam.example.com/", "type": "stealth_window",
        "name": "检测到防截屏/隐身窗口工具", "level": "info",
        "detail": "反制检出隐身/防截屏窗口：WDA_EXCLUDEFROMCAPTURE"
    });
    let stealth_res = harness.post_events(session_id, token, json!([evt_stealth])).await;
    assert_eq!(stealth_res.status(), 200);
    assert_eq!(stealth_res.json::<Value>().await.unwrap()["acknowledged"], json!(["evt-stealth-1"]));
}

async fn connect_and_test_publisher_ws(
    harness: &TestHarness,
    session_id: &str,
    token: &str,
) -> TestWsStream {
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(&harness.base_ws).await.unwrap();
    ws_send_json(&mut pub_ws, json!({
        "type": "auth", "role": "publisher", "sessionId": session_id, "token": token,
    })).await;
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "auth_ok");
    let first_policy = ws_next_json(&mut pub_ws).await;
    assert_eq!(first_policy["type"], "capture_policy");
    assert_eq!(first_policy["interval"], 15);

    ws_send_json(&mut pub_ws, json!({ "type": "heartbeat" })).await;
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "capture_policy");

    let jpeg = sample_jpeg();
    ws_send_json(&mut pub_ws, json!({
        "type": "screenshot_start", "seq": 0, "mime": "image/jpeg", "bytes": jpeg.len(),
        "url": "https://exam.example.com/", "capturedAt": now_ms(), "eventId": "evt-1", "burstIndex": 0
    })).await;
    pub_ws.send(Message::Binary(jpeg.clone().into())).await.unwrap();
    assert_eq!(ws_next_json(&mut pub_ws).await, json!({ "type": "screenshot_ack", "seq": 0 }));
    let saved = harness._temp_dir.path().join("screenshots").join(session_id).join("000000.jpg");
    assert!(saved.exists() && std::fs::read(&saved).unwrap() == jpeg);

    ws_send_json(&mut pub_ws, json!({
        "type": "screenshot_start", "seq": 1, "mime": "image/jpeg", "bytes": 100,
        "url": "https://exam.example.com/", "capturedAt": now_ms()
    })).await;
    pub_ws.send(Message::Binary(jpeg.into())).await.unwrap();
    let shot_err = ws_next_json(&mut pub_ws).await;
    assert_eq!(shot_err["type"], "screenshot_error");
    assert_eq!(shot_err["seq"], 1);
    pub_ws
}

async fn verify_admin_sse_and_policy_put(harness: &TestHarness) {
    let mut sse_res = harness.client.get(format!("{}/admin/api/stream", harness.base_http)).send().await.unwrap();
    assert_eq!(sse_res.status(), 200);
    let content_type = sse_res.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(content_type.contains("text/event-stream"), "unexpected content-type: {content_type}");
    let chunk = tokio::time::timeout(Duration::from_secs(3), sse_res.chunk()).await.unwrap().unwrap().unwrap();
    assert!(String::from_utf8_lossy(&chunk).contains("event: ready"));
    drop(sse_res);

    let bad_policy = harness.client.put(format!("{}/admin/api/policy", harness.base_http)).json(&json!({
        "enabled": true, "examUrl": "ftp://10.20.73.202/exam", "allowedOrigins": [],
        "screenshotIntervalSeconds": 15, "switchInterval": 2, "switchCount": 3
    })).send().await.unwrap();
    assert_eq!(bad_policy.status(), 400);

    let ok_policy = harness.client.put(format!("{}/admin/api/policy", harness.base_http)).json(&json!({
        "enabled": true, "examUrl": "http://10.20.73.202/", "allowedOrigins": [],
        "screenshotIntervalSeconds": 15, "switchInterval": 2, "switchCount": 3
    })).send().await.unwrap();
    assert_eq!(ok_policy.status(), 200);
}

async fn verify_admin_sessions_alerts_sse_and_policy(harness: &TestHarness, session_id: &str) {
    let list_json = harness.get_json("/admin/api/sessions").await;
    let target = list_json["sessions"].as_array().unwrap().iter().find(|s| s["id"] == session_id).unwrap();
    let risks = target["risks"].as_array().unwrap();
    assert!(risks.iter().any(|r| r["code"] == "empty_displays" && r["level"] == "high"));
    assert_eq!(target["aiCount"], 1);
    assert_eq!(target["stealthCount"], 1);
    assert!(risks.iter().any(|r| r["code"] == "ai_detected" && r["level"] == "high"));
    assert!(risks.iter().any(|r| r["code"] == "stealth_window" && r["level"] == "high"));

    let alerts_json = harness.get_json("/admin/api/alerts").await;
    let alerts = alerts_json["alerts"].as_array().unwrap();
    assert!(alerts.len() >= 2);
    assert_eq!(alerts[0]["id"], "evt-stealth-1");
    assert_eq!(alerts[0]["type"], "stealth_window");
    assert_eq!(alerts[0]["level"], "warning");
    assert_eq!(alerts[1]["id"], "evt-ai-1");
    assert_eq!(alerts[1]["username"], "stu001");
    assert_eq!(alerts[1]["level"], "warning");
    assert_eq!(alerts[1]["type"], "ai_traffic");
    verify_admin_sse_and_policy_put(harness).await;
}

async fn verify_viewer_signaling_and_replay(
    harness: &TestHarness,
    session_id: &str,
    pub_ws: &mut TestWsStream,
) {
    let ticket_res = harness
        .post_json(&format!("/admin/api/sessions/{session_id}/viewer-ticket"), &json!({}))
        .await;
    assert_eq!(ticket_res.status(), 200);
    let ticket = ticket_res.json::<Value>().await.unwrap()["ticket"].as_str().unwrap().to_string();

    let (mut viewer_ws, _) = tokio_tungstenite::connect_async(&harness.base_ws).await.unwrap();
    ws_send_json(&mut viewer_ws, json!({
        "type": "auth", "role": "viewer", "sessionId": session_id, "ticket": ticket
    }))
    .await;
    let viewer_ok = ws_next_json(&mut viewer_ws).await;
    assert_eq!(viewer_ok["type"], "auth_ok");
    let viewer_id = viewer_ok["viewerId"].as_str().unwrap().to_string();
    let viewer_ready = ws_next_json(pub_ws).await;
    assert_eq!(viewer_ready["type"], "viewer_ready");
    assert_eq!(viewer_ready["viewerId"], viewer_id);

    verify_webrtc_and_display_forwarding(pub_ws, &mut viewer_ws, &viewer_id).await;

    let (mut replay_ws, _) = tokio_tungstenite::connect_async(&harness.base_ws).await.unwrap();
    ws_send_json(&mut replay_ws, json!({
        "type": "auth", "role": "viewer", "sessionId": session_id, "ticket": ticket
    }))
    .await;
    assert_eq!(ws_next_json(&mut replay_ws).await["type"], "error");
    let _ = replay_ws.close(None).await;

    let _ = viewer_ws.close(None).await;
    drop(viewer_ws);
    let viewer_left = ws_next_json(pub_ws).await;
    assert_eq!(viewer_left["type"], "viewer_left");
    assert_eq!(viewer_left["viewerId"], viewer_id);
}

async fn verify_webrtc_signal_forwarding(
    pub_ws: &mut TestWsStream,
    viewer_ws: &mut TestWsStream,
    viewer_id: &str,
) {
    ws_send_json(pub_ws, json!({
        "type": "offer", "viewerId": viewer_id, "sdp": { "type": "offer", "sdp": "fake-offer-sdp" }
    })).await;
    let fwd_offer = ws_next_json(viewer_ws).await;
    assert_eq!(fwd_offer["type"], "offer");
    assert_eq!(fwd_offer["sdp"]["sdp"], "fake-offer-sdp");

    ws_send_json(pub_ws, json!({ "type": "live_frame", "data": "AQID", "capturedAt": now_ms() })).await;
    let fwd_frame = ws_next_json(viewer_ws).await;
    assert_eq!(fwd_frame["type"], "live_frame");
    assert_eq!(fwd_frame["data"], "AQID");

    ws_send_json(viewer_ws, json!({
        "type": "answer", "sdp": { "type": "answer", "sdp": "fake-answer-sdp" }
    })).await;
    let fwd_ans = ws_next_json(pub_ws).await;
    assert_eq!(fwd_ans["type"], "answer");
    assert_eq!(fwd_ans["viewerId"], viewer_id);
    assert_eq!(fwd_ans["sdp"]["sdp"], "fake-answer-sdp");
}

async fn verify_display_list_forwarding(
    pub_ws: &mut TestWsStream,
    viewer_ws: &mut TestWsStream,
    viewer_id: &str,
) {
    ws_send_json(pub_ws, json!({
        "type": "display_list", "selected": null,
        "displays": [
            { "index": 0, "label": "屏幕 1 (主) 1920×1080", "width": 1920, "height": 1080, "isPrimary": true },
            { "index": 1, "label": "屏幕 2 2560×1440", "width": 2560, "height": 1440, "isPrimary": false }
        ]
    })).await;
    let fwd_dl = ws_next_json(viewer_ws).await;
    assert_eq!(fwd_dl["type"], "display_list");
    assert_eq!(fwd_dl["displays"].as_array().unwrap().len(), 2);

    ws_send_json(viewer_ws, json!({ "type": "select_display", "displayIndex": 1 })).await;
    let fwd_sel = ws_next_json(pub_ws).await;
    assert_eq!(fwd_sel["type"], "select_display");
    assert_eq!(fwd_sel["displayIndex"], 1);
    assert_eq!(fwd_sel["viewerId"], viewer_id);
}

async fn verify_webrtc_and_display_forwarding(
    pub_ws: &mut TestWsStream,
    viewer_ws: &mut TestWsStream,
    viewer_id: &str,
) {
    verify_webrtc_signal_forwarding(pub_ws, viewer_ws, viewer_id).await;
    verify_display_list_forwarding(pub_ws, viewer_ws, viewer_id).await;
}

async fn verify_end_session_and_post_end_events(harness: &TestHarness, session_id: &str, token: &str) {
    let end_res = harness
        .client
        .post(format!("{}/api/sessions/{session_id}/end", harness.base_http))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(end_res.status(), 200);
    assert_eq!(end_res.json::<Value>().await.unwrap(), json!({ "ok": true }));

    let post_end = harness
        .post_events(
            session_id,
            token,
            json!([{
                "id": "evt-after-end", "at": now_ms(), "sessionId": "local-uuid-1", "tabId": 12,
                "url": "https://exam.example.com/", "type": "end", "name": "结束检测",
                "level": "info", "detail": "考生点击结束考试"
            }]),
        )
        .await;
    assert_eq!(post_end.status(), 200);
    assert_eq!(post_end.json::<Value>().await.unwrap()["acknowledged"], json!(["evt-after-end"]));
}

#[tokio::test]
async fn test_full_protocol_and_admin_api() {
    let harness = TestHarness::start("TestPass1234").await;
    verify_policy_endpoint(&harness).await;

    let sess_res = harness
        .post_json("/api/monitor/sessions", &json!({
            "username": "stu001", "fingerprint": "fp-abc", "installationId": "inst-111",
            "device": { "platform": "Win32", "displays": [], "webdriver": false }
        }))
        .await;
    assert_eq!(sess_res.status(), 200);
    let sess_json: Value = sess_res.json().await.unwrap();
    let session_id = sess_json["sessionId"].as_str().unwrap().to_string();
    let token = sess_json["token"].as_str().unwrap().to_string();
    assert!(session_id.len() >= 8 && token.len() >= 16);

    verify_event_uploads(&harness, &session_id, &token).await;
    let mut pub_ws = connect_and_test_publisher_ws(&harness, &session_id, &token).await;
    harness.admin_login().await;
    verify_admin_sessions_alerts_sse_and_policy(&harness, &session_id).await;
    verify_viewer_signaling_and_replay(&harness, &session_id, &mut pub_ws).await;
    verify_end_session_and_post_end_events(&harness, &session_id, &token).await;

    let _ = pub_ws.close(None).await;
    harness.server.close().await;
}

async fn upload_single_ws_screenshot(
    harness: &TestHarness,
    session_id: &str,
    token: &str,
    client_sha256: &str,
) -> TestWsStream {
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(&harness.base_ws).await.unwrap();
    ws_send_json(&mut pub_ws, json!({
        "type": "auth", "role": "publisher", "sessionId": session_id,
        "token": token, "clientSha256": client_sha256,
    }))
    .await;
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "auth_ok");
    let _ = ws_next_json(&mut pub_ws).await;
    let jpeg = sample_jpeg();
    ws_send_json(&mut pub_ws, json!({
        "type": "screenshot_start", "seq": 0, "mime": "image/jpeg",
        "bytes": jpeg.len(), "url": "http://ctf.local/", "capturedAt": now_ms(),
    }))
    .await;
    pub_ws.send(Message::Binary(jpeg.into())).await.unwrap();
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "screenshot_ack");
    pub_ws
}

async fn verify_checksum_audit_enforce_and_trust(
    harness: &TestHarness,
    trusted_hash: &str,
    rogue_hash: &str,
    ok_sid: &str,
    rogue_sid: &str,
) {
    let list_json = harness.get_json("/admin/api/sessions").await;
    let sessions = list_json["sessions"].as_array().unwrap();
    let ok_entry = sessions.iter().find(|s| s["id"] == ok_sid).unwrap();
    assert_eq!(ok_entry["checksumStatus"], "verified");
    assert!(ok_entry["risks"].as_array().unwrap().is_empty());

    let rogue_entry = sessions.iter().find(|s| s["id"] == rogue_sid).unwrap();
    assert_eq!(rogue_entry["checksumStatus"], "mismatch");
    assert!(rogue_entry["risks"].as_array().unwrap().iter().any(|r| r["code"] == "checksum_mismatch" && r["level"] == "high"));

    let alerts_json = harness.get_json("/admin/api/alerts").await;
    assert!(alerts_json["alerts"].as_array().unwrap().iter().any(|a| a["type"] == "checksum_mismatch" && a["sessionId"] == rogue_sid));

    let put_enf = harness.client.put(format!("{}/admin/api/checksums", harness.base_http))
        .json(&json!({ "checksumMode": "enforce", "allowedClientChecksums": [trusted_hash] }))
        .send().await.unwrap();
    assert_eq!(put_enf.status(), 200);
    let blocked = harness.post_json("/api/monitor/sessions", &json!({
        "username": "ctf_blocked", "clientSha256": rogue_hash, "device": {}
    })).await;
    assert_eq!(blocked.status(), 403);

    let trust_res = harness.post_json("/admin/api/checksums/trust", &json!({ "sha256": rogue_hash })).await;
    assert_eq!(trust_res.status(), 200);
    let rogue_detail = harness.get_json(&format!("/admin/api/sessions/{rogue_sid}")).await;
    assert_eq!(rogue_detail["session"]["checksumStatus"], "verified");
}

async fn verify_cleanup_endpoints(
    harness: &TestHarness,
    ok_sid: &str,
    rogue_sid: &str,
    rogue_tok: &str,
    shot_path: &Path,
) {
    let storage = harness.get_json("/admin/api/storage").await;
    assert_eq!(storage["sessionCount"], 2);
    assert_eq!(storage["screenshotCount"], 1);
    assert!(storage["screenshotBytes"].as_u64().unwrap() > 0);

    harness.client.post(format!("{}/api/sessions/{rogue_sid}/end", harness.base_http))
        .header("Authorization", format!("Bearer {rogue_tok}")).send().await.unwrap();
    let clean_ended: Value = harness.post_json("/admin/api/cleanup", &json!({ "mode": "ended" })).await.json().await.unwrap();
    assert_eq!(clean_ended["deletedSessions"], 1);

    let clean_shots: Value = harness.post_json("/admin/api/cleanup", &json!({ "mode": "screenshots_only" })).await.json().await.unwrap();
    assert_eq!(clean_shots["deletedScreenshots"], 1);
    assert!(!shot_path.exists());

    let del_one: Value = harness.client.delete(format!("{}/admin/api/sessions/{ok_sid}", harness.base_http))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(del_one["deletedSessions"], 1);

    let storage_after = harness.get_json("/admin/api/storage").await;
    assert_eq!(storage_after["sessionCount"], 0);
    assert_eq!(storage_after["eventCount"], 0);
    assert_eq!(storage_after["screenshotCount"], 0);

    assert_eq!(harness.post_json("/admin/api/cleanup", &json!({ "mode": "all" })).await.status(), 400);
    assert_eq!(harness.post_json("/admin/api/cleanup", &json!({ "mode": "all", "confirm": true })).await.status(), 200);
}

async fn configure_audit_checksum_whitelist(harness: &TestHarness, trusted_hash: &str) {
    let put_chk = harness.client.put(format!("{}/admin/api/checksums", harness.base_http)).json(&json!({
        "checksumMode": "audit", "allowedClientChecksums": format!("{trusted_hash}  exam-client-rs.exe\n# comment")
    })).send().await.unwrap();
    assert_eq!(put_chk.status(), 200);
    let put_chk_json: Value = put_chk.json().await.unwrap();
    assert_eq!(put_chk_json["policy"]["checksumMode"], "audit");
    assert_eq!(put_chk_json["policy"]["allowedClientChecksums"], json!([trusted_hash]));
}

#[tokio::test]
async fn test_checksum_verification_and_server_cleanup() {
    let harness = TestHarness::start("AdminCleanPass1").await;
    harness.admin_login().await;
    assert_eq!(harness.get_json("/admin/api/meta").await["serverSha256"].as_str().unwrap().len(), 64);

    let trusted_hash = "1".repeat(64);
    let rogue_hash = "f".repeat(64);
    configure_audit_checksum_whitelist(&harness, &trusted_hash).await;

    let ok_sess: Value = harness.post_json("/api/monitor/sessions", &json!({
        "username": "ctf_player_ok", "fingerprint": "fp-1", "installationId": "inst-ok",
        "clientSha256": trusted_hash, "clientVersion": "1.4.0",
        "device": { "displays": [
            { "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false },
            { "width": 2560, "height": 1440, "isPrimary": false, "isInternal": false }
        ], "webdriver": false }
    })).await.json().await.unwrap();
    let (ok_sid, ok_tok) = (ok_sess["sessionId"].as_str().unwrap().to_string(), ok_sess["token"].as_str().unwrap().to_string());
    assert_eq!(ok_sess["checksumStatus"], "verified");

    let mut pub_ws = upload_single_ws_screenshot(&harness, &ok_sid, &ok_tok, &trusted_hash).await;
    let shot_path = harness._temp_dir.path().join("screenshots").join(&ok_sid).join("000000.jpg");
    assert!(shot_path.exists());

    let rogue_sess: Value = harness.post_json("/api/monitor/sessions", &json!({
        "username": "ctf_player_rogue", "fingerprint": "fp-2", "installationId": "inst-rogue",
        "clientSha256": rogue_hash,
        "device": { "displays": [{ "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false }] }
    })).await.json().await.unwrap();
    let (rogue_sid, rogue_tok) = (rogue_sess["sessionId"].as_str().unwrap().to_string(), rogue_sess["token"].as_str().unwrap().to_string());
    assert_eq!(rogue_sess["checksumStatus"], "mismatch");

    verify_checksum_audit_enforce_and_trust(&harness, &trusted_hash, &rogue_hash, &ok_sid, &rogue_sid).await;
    verify_cleanup_endpoints(&harness, &ok_sid, &rogue_sid, &rogue_tok, &shot_path).await;
    let _ = pub_ws.close(None).await;
    harness.server.close().await;
}

async fn verify_ws_runtime_proof_tamper(
    harness: &TestHarness,
    session_id: &str,
    token: &str,
    nonce: &str,
    legit_hash: &str,
) {
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(&harness.base_ws).await.unwrap();
    let valid_proof = compute_integrity_proof(legit_hash, nonce, session_id);
    ws_send_json(&mut pub_ws, json!({
        "type": "auth", "role": "publisher", "sessionId": session_id,
        "token": token, "clientSha256": legit_hash, "integrityProof": valid_proof,
    }))
    .await;
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "auth_ok");
    let _ = ws_next_json(&mut pub_ws).await;

    ws_send_json(&mut pub_ws, json!({
        "type": "heartbeat", "clientSha256": legit_hash, "integrityProof": "0".repeat(64),
    }))
    .await;
    let _ = ws_next_json(&mut pub_ws).await;

    let detail_after = harness.get_json(&format!("/admin/api/sessions/{session_id}")).await;
    assert_eq!(detail_after["session"]["checksumStatus"], "mismatch");
    assert!(detail_after["session"]["risks"].as_array().unwrap().iter().any(|r| r["code"] == "checksum_mismatch" && r["level"] == "high"));
    let _ = pub_ws.close(None).await;
}

#[tokio::test]
async fn test_auto_checksum_tamper_alert_and_vm_blocking() {
    let harness = TestHarness::start("AutoChkPass123").await;
    harness.admin_login().await;
    let _ = harness.post_json("/admin/api/checksums/reset-auto", &json!({})).await;
    harness.server.db.clear_baselines_by_source("sha256sums_file");

    let display = json!([{ "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false }]);
    let vm_res = harness.post_json("/api/monitor/sessions", &json!({
        "username": "vm_cheater", "clientSha256": "2".repeat(64), "clientPlatform": "windows-x86_64",
        "device": { "displays": display, "vm": { "checked": true, "suspected": true, "reasons": ["VMware SVGA"] } }
    })).await;
    assert_eq!(vm_res.status(), 403);

    let legit_hash = "3".repeat(64);
    let first_sess: Value = harness.post_json("/api/monitor/sessions", &json!({
        "username": "player_legit", "clientSha256": legit_hash,
        "clientPlatform": "windows-x86_64", "clientVersion": "1.5.0", "device": { "displays": display }
    })).await.json().await.unwrap();
    assert_eq!(first_sess["checksumStatus"], "verified");
    let first_sid = first_sess["sessionId"].as_str().unwrap().to_string();
    let first_tok = first_sess["token"].as_str().unwrap().to_string();
    let first_nonce = first_sess["integrityNonce"].as_str().unwrap().to_string();
    assert!(!first_nonce.is_empty());

    let tampered_sess: Value = harness.post_json("/api/monitor/sessions", &json!({
        "username": "player_tampered", "clientSha256": "9".repeat(64),
        "clientPlatform": "windows-x86_64", "clientVersion": "1.5.0", "device": { "displays": display }
    })).await.json().await.unwrap();
    assert_eq!(tampered_sess["checksumStatus"], "mismatch");
    let tampered_sid = tampered_sess["sessionId"].as_str().unwrap().to_string();
    let alerts = harness.get_json("/admin/api/alerts").await;
    assert!(alerts["alerts"].as_array().unwrap().iter().any(|a| a["type"] == "checksum_mismatch" && a["sessionId"] == tampered_sid));

    verify_ws_runtime_proof_tamper(&harness, &first_sid, &first_tok, &first_nonce, &legit_hash).await;
    harness.server.close().await;
}

fn pick_unused_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn create_basic_session(harness: &TestHarness, username: &str) -> (String, String) {
    let resp = harness
        .post_json(
            "/api/monitor/sessions",
            &json!({
                "username": username,
                "fingerprint": "fp-stage1",
                "installationId": "inst-stage1",
                "device": { "displays": [{ "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false }] }
            }),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    (
        body["sessionId"].as_str().unwrap().to_string(),
        body["token"].as_str().unwrap().to_string(),
    )
}

async fn auth_publisher_ws(ws_url: &str, session_id: &str, token: &str) -> TestWsStream {
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url).await.unwrap();
    ws_send_json(
        &mut ws,
        json!({ "type": "auth", "role": "publisher", "sessionId": session_id, "token": token }),
    )
    .await;
    assert_eq!(ws_next_json(&mut ws).await["type"], "auth_ok");
    assert_eq!(ws_next_json(&mut ws).await["type"], "capture_policy");
    ws
}

async fn send_shot(ws: &mut TestWsStream, seq: i64, jpeg: &[u8]) {
    ws_send_json(
        ws,
        json!({
            "type": "screenshot_start", "seq": seq, "mime": "image/jpeg",
            "bytes": jpeg.len(), "url": "http://exam.local/", "capturedAt": now_ms(),
        }),
    )
    .await;
    ws.send(Message::Binary(jpeg.to_vec().into())).await.unwrap();
}

async fn send_shot_and_expect_ack(ws: &mut TestWsStream, seq: i64, jpeg: &[u8]) {
    send_shot(ws, seq, jpeg).await;
    assert_eq!(ws_next_json(ws).await, json!({ "type": "screenshot_ack", "seq": seq }));
}

#[tokio::test]
async fn test_single_port_ws_full_flow_and_legacy_port_interop() {
    let single = TestHarness::start("SinglePortPass1").await;
    assert_eq!(single.server.ws_port, 0);
    single.admin_login().await;
    let single_meta = single.get_json("/admin/api/meta").await;
    assert_eq!(single_meta["wsPath"], "/ws");
    assert_eq!(single_meta["wsPort"], 0);

    let (sid, tok) = create_basic_session(&single, "single_stu").await;
    let mut pub_ws = auth_publisher_ws(&single.same_port_ws_url(), &sid, &tok).await;
    send_shot_and_expect_ack(&mut pub_ws, 0, &sample_jpeg()).await;
    verify_viewer_signaling_and_replay(&single, &sid, &mut pub_ws).await;
    let _ = pub_ws.close(None).await;
    single.server.close().await;

    let legacy_port = pick_unused_local_port();
    let compat = TestHarness::start_with_ws_port("CompatPass1", legacy_port).await;
    assert_eq!(compat.server.ws_port, legacy_port);
    compat.admin_login().await;
    let compat_meta = compat.get_json("/admin/api/meta").await;
    assert_eq!(compat_meta["wsPath"], "/ws");
    assert_eq!(compat_meta["wsPort"], legacy_port);

    let (csid, ctok) = create_basic_session(&compat, "legacy_stu").await;
    let mut legacy_pub = auth_publisher_ws(&compat.base_ws, &csid, &ctok).await;
    let ticket_resp = compat
        .post_json(&format!("/admin/api/sessions/{csid}/viewer-ticket"), &json!({}))
        .await;
    let ticket = ticket_resp.json::<Value>().await.unwrap()["ticket"].as_str().unwrap().to_string();
    let (mut same_port_viewer, _) = tokio_tungstenite::connect_async(&compat.same_port_ws_url()).await.unwrap();
    ws_send_json(&mut same_port_viewer, json!({
        "type": "auth", "role": "viewer", "sessionId": csid, "ticket": ticket
    })).await;
    assert_eq!(ws_next_json(&mut same_port_viewer).await["type"], "auth_ok");
    let ready = ws_next_json(&mut legacy_pub).await;
    assert_eq!(ready["type"], "viewer_ready");
    ws_send_json(&mut legacy_pub, json!({ "type": "live_frame", "data": "AQID", "capturedAt": now_ms() })).await;
    assert_eq!(ws_next_json(&mut same_port_viewer).await["type"], "live_frame");

    let _ = same_port_viewer.close(None).await;
    let _ = legacy_pub.close(None).await;
    compat.server.close().await;
}

#[tokio::test]
async fn test_duplicate_seq_screenshot_idempotent_and_reconnect_retransmit() {
    let harness = TestHarness::start("IdemPass123").await;
    harness.admin_login().await;
    let (sid, tok) = create_basic_session(&harness, "idem_stu").await;
    let ws_url = harness.same_port_ws_url();

    let mut pub_ws = auth_publisher_ws(&ws_url, &sid, &tok).await;
    let jpeg0 = sample_jpeg();
    send_shot_and_expect_ack(&mut pub_ws, 0, &jpeg0).await;

    // Simulate abrupt disconnect after screenshot_start for seq=1 before binary frame completes.
    let jpeg1 = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x01, 0xff, 0xd9];
    ws_send_json(&mut pub_ws, json!({
        "type": "screenshot_start", "seq": 1, "mime": "image/jpeg",
        "bytes": jpeg1.len(), "url": "http://exam.local/", "capturedAt": now_ms(),
    })).await;
    drop(pub_ws);

    // Reconnect over same-port /ws: retransmit seq=0 (idempotent) and seq=1 (recovered).
    let mut pub_ws2 = auth_publisher_ws(&ws_url, &sid, &tok).await;
    send_shot_and_expect_ack(&mut pub_ws2, 0, &jpeg0).await;
    send_shot_and_expect_ack(&mut pub_ws2, 1, &jpeg1).await;

    // Upload events in a batch and retransmit after reconnect to verify idempotent transaction commit.
    let evts = json!([
        { "id": "re-1", "at": now_ms(), "sessionId": "loc", "tabId": 1, "url": "http://exam.local/", "type": "start", "level": "info", "detail": "start" },
        { "id": "re-2", "at": now_ms() + 1, "sessionId": "loc", "tabId": 1, "url": "http://exam.local/", "type": "ai_window", "level": "warning", "detail": "ai" }
    ]);
    assert_eq!(harness.post_events(&sid, &tok, evts.clone()).await.status(), 200);
    assert_eq!(harness.post_events(&sid, &tok, evts).await.status(), 200);

    let detail = harness.get_json(&format!("/admin/api/sessions/{sid}")).await;
    let shots = detail["screenshots"].as_array().unwrap();
    assert_eq!(shots.len(), 2);
    assert_eq!(shots[0]["seq"], 0);
    assert_eq!(shots[1]["seq"], 1);
    assert_eq!(detail["events"].as_array().unwrap().len(), 2);

    let img1 = harness.client
        .get(format!("{}/admin/api/sessions/{sid}/screenshots/1", harness.base_http))
        .send().await.unwrap();
    assert_eq!(img1.status(), 200);
    assert_eq!(img1.bytes().await.unwrap().as_ref(), jpeg1.as_slice());

    let _ = pub_ws2.close(None).await;
    harness.server.close().await;
}

#[tokio::test]
async fn test_sqlite_busy_timeout_and_admin_session_persists_across_restart() {
    let temp_dir = tempdir().unwrap();
    let data_dir = temp_dir.path().to_path_buf();
    let server1 = create_server(ServerOverrides {
        data_dir: Some(data_dir.clone()),
        http_port: Some(0),
        ws_port: Some(0),
        host: Some("127.0.0.1".to_string()),
        admin_password: Some("PersistPass99".to_string()),
        ..Default::default()
    })
    .await
    .unwrap();

    let busy_timeout: i64 = server1
        .db
        .with_conn(|conn| conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0)).unwrap());
    assert_eq!(busy_timeout, 5000);

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let login_resp = client
        .post(format!("http://127.0.0.1:{}/admin/api/login", server1.http_port))
        .json(&json!({ "password": "PersistPass99" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let cookie_pair = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    server1.close().await;

    let server2 = create_server(ServerOverrides {
        data_dir: Some(data_dir),
        http_port: Some(0),
        ws_port: Some(0),
        host: Some("127.0.0.1".to_string()),
        admin_password: Some("PersistPass99".to_string()),
        ..Default::default()
    })
    .await
    .unwrap();

    let after_restart = client
        .get(format!("http://127.0.0.1:{}/admin/api/sessions", server2.http_port))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(after_restart.status(), 200);

    let logout_resp = client
        .post(format!("http://127.0.0.1:{}/admin/api/logout", server2.http_port))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), 200);

    let after_logout = client
        .get(format!("http://127.0.0.1:{}/admin/api/sessions", server2.http_port))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), 401);
    server2.close().await;
}

fn build_test_binary_live_frame(display_index: i16, captured_at: i64, jpeg: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(16 + jpeg.len());
    frame.extend_from_slice(LIVE_FRAME_MAGIC);
    frame.extend_from_slice(&display_index.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&captured_at.to_be_bytes());
    frame.extend_from_slice(jpeg);
    frame
}

async fn ws_next_binary<S>(stream: &mut S) -> Vec<u8>
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let msg = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("timed out waiting for binary ws message")
        .expect("ws stream ended")
        .expect("ws error");
    match msg {
        Message::Binary(bytes) => bytes.to_vec(),
        other => panic!("expected binary message, got {other:?}"),
    }
}

#[tokio::test]
async fn test_rules_hot_update_api_and_ws_version_bump() {
    let harness = TestHarness::start("RulesPass123").await;
    harness.admin_login().await;

    let initial_rules = harness.get_json("/api/rules").await;
    assert_eq!(initial_rules["version"], 1);
    assert_eq!(initial_rules["rules"]["domains"], json!([]));

    let bad_port = harness
        .client
        .put(format!("{}/admin/api/rules", harness.base_http))
        .json(&json!({ "remotePorts": ["not-a-port"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_port.status(), 400);

    let updated_resp = harness
        .client
        .put(format!("{}/admin/api/policy", harness.base_http))
        .json(&json!({
            "enabled": true,
            "examUrl": "http://10.20.73.202/",
            "allowedOrigins": [],
            "screenshotIntervalSeconds": 15,
            "switchInterval": 2,
            "switchCount": 3,
            "detectionRules": {
                "domains": ["Relay.Example.CN", "relay.example.cn"],
                "processes": ["CustomAgent.exe"],
                "cmdlines": ["--hidden-llm"],
                "apiPaths": ["/v2/chat/completions"],
                "windowKeywords": ["隐蔽远控"],
                "remotePorts": [21116, 3389]
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(updated_resp.status(), 200);

    let hot_rules = harness.get_json("/api/rules").await;
    assert_eq!(hot_rules["version"], 2);
    assert_eq!(hot_rules["rules"]["domains"], json!(["relay.example.cn"]));
    assert_eq!(hot_rules["rules"]["processes"], json!(["customagent.exe"]));
    assert_eq!(hot_rules["rules"]["remotePorts"], json!([21116, 3389]));

    let policy_resp = harness.get_json("/api/policy").await;
    assert_eq!(policy_resp["rulesVersion"], 2);

    let (sid, tok) = create_basic_session(&harness, "rules_stu").await;
    let mut pub_ws = auth_publisher_ws(&harness.same_port_ws_url(), &sid, &tok).await;
    ws_send_json(&mut pub_ws, json!({ "type": "heartbeat" })).await;
    let hb_policy = ws_next_json(&mut pub_ws).await;
    assert_eq!(hb_policy["type"], "capture_policy");
    assert_eq!(hb_policy["rulesVersion"], 2);

    let _ = pub_ws.close(None).await;
    harness.server.close().await;
}

async fn connect_viewer_with_caps(
    harness: &TestHarness,
    session_id: &str,
    caps: Option<Value>,
) -> TestWsStream {
    let ticket_resp = harness
        .post_json(&format!("/admin/api/sessions/{session_id}/viewer-ticket"), &json!({}))
        .await;
    let ticket = ticket_resp.json::<Value>().await.unwrap()["ticket"].as_str().unwrap().to_string();
    let (mut ws, _) = tokio_tungstenite::connect_async(&harness.same_port_ws_url()).await.unwrap();
    let mut auth = json!({ "type": "auth", "role": "viewer", "sessionId": session_id, "ticket": ticket });
    if let Some(cap_list) = caps {
        auth["capabilities"] = cap_list;
    }
    ws_send_json(&mut ws, auth).await;
    assert_eq!(ws_next_json(&mut ws).await["type"], "auth_ok");
    ws
}

#[tokio::test]
async fn binary_previews_pass_blocked_archive_without_early_ack() {
    let h = TestHarness::start_with_ws_port("fixture-only", pick_unused_local_port()).await;
    h.admin_login().await;
    let db = rusqlite::Connection::open(&h.server.config.db_file).unwrap();
    let jpeg = sample_jpeg();
    for (name, url) in [("same", h.same_port_ws_url()), ("compat", h.base_ws.clone())] {
        let (sid, token) = create_basic_session(&h, name).await;
        let mut publisher = auth_publisher_ws(&url, &sid, &token).await;
        let mut viewer = connect_viewer_with_caps(&h, &sid, Some(json!(["binary_live_frame"]))).await;
        assert_eq!(ws_next_json(&mut publisher).await["type"], "viewer_ready");

        // Hold the only SQLite writer. Stay below the server's 5 s busy timeout.
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            send_shot(&mut publisher, 0, &jpeg).await;
            for ts in [123, 456] {
                let frame = build_test_binary_live_frame(-1, ts, &jpeg);
                publisher.send(Message::Binary(frame.clone().into())).await.unwrap();
                assert_eq!(ws_next_binary(&mut viewer).await, frame);
            }
            ws_send_json(&mut publisher, json!({"type": "heartbeat"})).await;
            send_shot(&mut publisher, 1, &jpeg).await;
            // An independent viewer request marks the publisher's ordered reply queue.
            // Neither the blocked ACK nor the later heartbeat reply may precede it.
            ws_send_json(&mut viewer, json!({"type": "set_live_quality", "quality": "hd"})).await;
            assert_eq!(ws_next_json(&mut publisher).await["type"], "set_live_quality");
        }).await.expect("viewer stalled behind SQLite write lock");
        db.execute_batch("ROLLBACK").unwrap();

        for seq in [0, 1] {
            assert_eq!(ws_next_json(&mut publisher).await, json!({"type": "screenshot_ack", "seq": seq}));
            let file: String = db.query_row("SELECT file FROM screenshots WHERE session_id=?1 AND seq=?2",
                rusqlite::params![sid, seq], |row| row.get(0)).unwrap();
            assert_eq!(std::fs::read(h.server.config.screenshots_dir.join(file)).unwrap(), jpeg);
            if seq == 0 {
                assert_eq!(ws_next_json(&mut publisher).await["type"], "capture_policy");
            }
        }
        let _ = viewer.close(None).await;
        let _ = publisher.close(None).await;
    }
    drop(db);
    h.server.close().await;
}

#[tokio::test]
async fn test_binary_live_frame_forwarding_and_legacy_viewer_fallback() {
    let harness = TestHarness::start("LiveBinPass1").await;
    harness.admin_login().await;
    let (sid, tok) = create_basic_session(&harness, "binlive_stu").await;

    let (mut pub_ws, _) = tokio_tungstenite::connect_async(&harness.same_port_ws_url()).await.unwrap();
    ws_send_json(&mut pub_ws, json!({
        "type": "auth", "role": "publisher", "sessionId": sid, "token": tok,
        "capabilities": ["binary_live_frame", "dedup_shot"]
    })).await;
    let auth_ok = ws_next_json(&mut pub_ws).await;
    assert_eq!(auth_ok["type"], "auth_ok");
    assert!(auth_ok["capabilities"].as_array().unwrap().iter().any(|c| c == "binary_live_frame"));
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "capture_policy");

    let mut modern_viewer = connect_viewer_with_caps(&harness, &sid, Some(json!(["binary_live_frame"]))).await;
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "viewer_ready");
    let mut legacy_viewer = connect_viewer_with_caps(&harness, &sid, None).await;
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "viewer_ready");

    let jpeg = sample_jpeg();
    let captured_at = now_ms();
    let bin_frame = build_test_binary_live_frame(1, captured_at, &jpeg);
    pub_ws.send(Message::Binary(bin_frame.clone().into())).await.unwrap();

    let received_bin = ws_next_binary(&mut modern_viewer).await;
    assert_eq!(received_bin, bin_frame);
    let (parsed_disp, parsed_ts, parsed_jpeg) = parse_binary_live_frame(&received_bin).unwrap();
    assert_eq!(parsed_disp, Some(1));
    assert_eq!(parsed_ts, captured_at);
    assert_eq!(parsed_jpeg, jpeg.as_slice());

    let legacy_msg = ws_next_json(&mut legacy_viewer).await;
    assert_eq!(legacy_msg["type"], "live_frame");
    assert_eq!(legacy_msg["displayIndex"], 1);
    assert_eq!(legacy_msg["capturedAt"], captured_at);
    assert_eq!(BASE64_STD.decode(legacy_msg["data"].as_str().unwrap()).unwrap(), jpeg);

    // Viewer can request live stream quality preset and server forwards it to publisher.
    ws_send_json(&mut modern_viewer, json!({ "type": "set_live_quality", "quality": "uhd" })).await;
    let quality_req = ws_next_json(&mut pub_ws).await;
    assert_eq!(quality_req["type"], "set_live_quality");
    assert_eq!(quality_req["quality"], "uhd");

    // Screenshot binary frames still work cleanly alongside binary live frames.
    send_shot_and_expect_ack(&mut pub_ws, 0, &jpeg).await;

    let _ = modern_viewer.close(None).await;
    let _ = legacy_viewer.close(None).await;
    let _ = pub_ws.close(None).await;
    harness.server.close().await;
}

#[tokio::test]
async fn test_integrity_chunk_challenge_pass_tamper_and_graceful_fallback() {
    let temp_dir = tempdir().unwrap();
    let data_dir = temp_dir.path().to_path_buf();
    let fake_client_bytes: Vec<u8> = (0..16_384).map(|i| ((i * 31 + 7) % 256) as u8).collect();
    let ref_bin_path = data_dir.join("exam-client-rs.exe");
    std::fs::write(&ref_bin_path, &fake_client_bytes).unwrap();
    let manifest = build_chunk_manifest(&ref_bin_path, 4096).unwrap();
    let official_sha = manifest.sha256.clone();

    let server = create_server(ServerOverrides {
        data_dir: Some(data_dir),
        http_port: Some(0),
        ws_port: Some(0),
        host: Some("127.0.0.1".to_string()),
        admin_password: Some("ChunkPass123".to_string()),
        ..Default::default()
    })
    .await
    .unwrap();
    let base_http = format!("http://127.0.0.1:{}", server.http_port);
    let ws_url = format!("ws://127.0.0.1:{}/ws", server.http_port);
    let client = reqwest::Client::builder().cookie_store(true).no_proxy().build().unwrap();
    assert_eq!(
        client.post(format!("{base_http}/admin/api/login")).json(&json!({ "password": "ChunkPass123" })).send().await.unwrap().status(),
        200
    );
    assert_eq!(
        client.put(format!("{base_http}/admin/api/checksums"))
            .json(&json!({ "checksumMode": "audit", "allowedClientChecksums": [official_sha] }))
            .send().await.unwrap().status(),
        200
    );

    // 1. Honest client passes random chunk challenge.
    let display = json!([{ "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false }]);
    let honest: Value = client.post(format!("{base_http}/api/monitor/sessions")).json(&json!({
        "username": "honest_stu", "clientSha256": official_sha, "clientPlatform": "windows-x86_64", "device": { "displays": display }
    })).send().await.unwrap().json().await.unwrap();
    let (h_sid, h_tok, h_nonce) = (
        honest["sessionId"].as_str().unwrap().to_string(),
        honest["token"].as_str().unwrap().to_string(),
        honest["integrityNonce"].as_str().unwrap().to_string(),
    );
    let (mut h_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_send_json(&mut h_ws, json!({
        "type": "auth", "role": "publisher", "sessionId": h_sid, "token": h_tok,
        "clientSha256": official_sha, "integrityProof": compute_integrity_proof(&official_sha, &h_nonce, &h_sid),
        "capabilities": ["integrity_chunk_challenge"]
    })).await;
    assert_eq!(ws_next_json(&mut h_ws).await["type"], "auth_ok");
    assert_eq!(ws_next_json(&mut h_ws).await["type"], "capture_policy");
    let ch = ws_next_json(&mut h_ws).await;
    assert_eq!(ch["type"], "integrity_challenge");
    let off = ch["offset"].as_u64().unwrap() as usize;
    let len = ch["len"].as_u64().unwrap() as usize;
    let ch_nonce = ch["nonce"].as_str().unwrap();
    let valid_chunk_proof = compute_chunk_proof(
        &sha256_bytes(&fake_client_bytes[off..off + len]), off as u64, len as u32, ch_nonce, &h_sid,
    );
    ws_send_json(&mut h_ws, json!({
        "type": "integrity_challenge_response",
        "challengeId": ch["challengeId"], "offset": off, "len": len, "proof": valid_chunk_proof
    })).await;
    ws_send_json(&mut h_ws, json!({ "type": "heartbeat" })).await;
    assert_eq!(ws_next_json(&mut h_ws).await["type"], "capture_policy");
    let h_detail: Value = client.get(format!("{base_http}/admin/api/sessions/{h_sid}")).send().await.unwrap().json().await.unwrap();
    assert_eq!(h_detail["session"]["checksumStatus"], "verified");

    // 2. Spoofed client with hardcoded whole-file SHA-256 fails chunk challenge.
    let spoof: Value = client.post(format!("{base_http}/api/monitor/sessions")).json(&json!({
        "username": "spoof_stu", "clientSha256": official_sha, "clientPlatform": "windows-x86_64", "device": { "displays": display }
    })).send().await.unwrap().json().await.unwrap();
    let (s_sid, s_tok, s_nonce) = (
        spoof["sessionId"].as_str().unwrap().to_string(),
        spoof["token"].as_str().unwrap().to_string(),
        spoof["integrityNonce"].as_str().unwrap().to_string(),
    );
    let (mut s_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_send_json(&mut s_ws, json!({
        "type": "auth", "role": "publisher", "sessionId": s_sid, "token": s_tok,
        "clientSha256": official_sha, "integrityProof": compute_integrity_proof(&official_sha, &s_nonce, &s_sid),
        "capabilities": ["integrity_chunk_challenge"]
    })).await;
    assert_eq!(ws_next_json(&mut s_ws).await["type"], "auth_ok");
    assert_eq!(ws_next_json(&mut s_ws).await["type"], "capture_policy");
    let s_ch = ws_next_json(&mut s_ws).await;
    assert_eq!(s_ch["type"], "integrity_challenge");
    ws_send_json(&mut s_ws, json!({
        "type": "integrity_challenge_response",
        "challengeId": s_ch["challengeId"], "offset": s_ch["offset"], "len": s_ch["len"],
        "proof": "0".repeat(64)
    })).await;
    ws_send_json(&mut s_ws, json!({ "type": "heartbeat" })).await;
    assert_eq!(ws_next_json(&mut s_ws).await["type"], "capture_policy");
    let s_detail: Value = client.get(format!("{base_http}/admin/api/sessions/{s_sid}")).send().await.unwrap().json().await.unwrap();
    assert_eq!(s_detail["session"]["checksumStatus"], "mismatch");

    // 3. Unknown SHA without local reference binary gracefully degrades (no challenge sent).
    let unknown_sha = "7".repeat(64);
    let fallback: Value = client.post(format!("{base_http}/api/monitor/sessions")).json(&json!({
        "username": "fallback_stu", "clientSha256": unknown_sha, "clientPlatform": "windows-x86_64", "device": { "displays": display }
    })).send().await.unwrap().json().await.unwrap();
    let (f_sid, f_tok) = (fallback["sessionId"].as_str().unwrap(), fallback["token"].as_str().unwrap());
    let (mut f_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws_send_json(&mut f_ws, json!({
        "type": "auth", "role": "publisher", "sessionId": f_sid, "token": f_tok,
        "clientSha256": unknown_sha, "capabilities": ["integrity_chunk_challenge"]
    })).await;
    assert_eq!(ws_next_json(&mut f_ws).await["type"], "auth_ok");
    assert_eq!(ws_next_json(&mut f_ws).await["type"], "capture_policy");
    ws_send_json(&mut f_ws, json!({ "type": "heartbeat" })).await;
    assert_eq!(ws_next_json(&mut f_ws).await["type"], "capture_policy");

    let _ = h_ws.close(None).await;
    let _ = s_ws.close(None).await;
    let _ = f_ws.close(None).await;
    server.close().await;
}

#[tokio::test]
async fn test_admin_static_assets_and_es_modules() {
    let harness = TestHarness::start("StaticPass123").await;
    let expected_assets: &[(&str, &str)] = &[
        ("/admin/", "text/html"),
        ("/admin/index.html", "text/html"),
        ("/admin/style.css", "text/css"),
        ("/admin/logo.png", "image/png"),
    ];
    for &(asset_path, expected_ct) in expected_assets {
        let resp = harness.client.get(format!("{}{asset_path}", harness.base_http)).send().await.unwrap();
        assert_eq!(resp.status(), 200, "static asset should return 200: {asset_path}");
        let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(ct.contains(expected_ct), "unexpected content-type for {asset_path}: {ct}");
        assert!(!resp.bytes().await.unwrap().is_empty(), "empty body for {asset_path}");
    }

    // Follow the dashboard's literal ES imports, including lazy views, independently
    // of the server route list. Collect every missing path before failing.
    let imports = regex::Regex::new(
        r#"(?m)\b(?:from\s+|import\s*(?:\(\s*)?)["']([^"']+\.js)["']"#,
    ).unwrap();
    let entry = url::Url::parse(&format!("{}/admin/app.js", harness.base_http)).unwrap();
    let mut stack = vec![entry.clone()];
    let mut visited = std::collections::BTreeSet::new();
    let mut missing = Vec::new();
    while let Some(url) = stack.pop() {
        assert_eq!(url.origin(), entry.origin());
        let path = url.path();
        assert!(path.starts_with("/admin/"));
        if !visited.insert(path.to_owned()) {
            continue;
        }
        let resp = harness.client.get(url.clone()).send().await.unwrap();
        if resp.status() != 200 {
            missing.push(format!("{path} ({})", resp.status()));
            continue;
        }
        let mime = resp.headers()["content-type"].to_str().unwrap().split(';').next();
        assert_eq!(mime, Some("application/javascript"), "{path}");
        let source = resp.text().await.unwrap();
        assert!(!source.is_empty(), "{path}");
        assert_eq!(source, std::fs::read_to_string(format!("public{path}")).unwrap(), "{path}");
        for dep in imports.captures_iter(&source) {
            stack.push(url.join(&dep[1]).unwrap());
        }
    }
    harness.server.close().await;
    assert!(missing.is_empty(), "unserved modules: {missing:?}");
    for path in ["/admin/js/views/login.js", "/admin/js/views/sessions.js", "/admin/js/live.js"] {
        assert!(visited.contains(path), "import traversal missed {path}");
    }
}

#[tokio::test]
async fn test_multi_proctor_collaboration_watchers_and_permissions() {
    let harness = TestHarness::start("MultiAdmin123").await;
    harness.admin_login().await;

    // 1. Admin creates two proctor accounts.
    let create_a = harness
        .post_json(
            "/admin/api/proctors",
            &json!({ "username": "teacher_a", "displayName": "张老师", "password": "passA123", "role": "proctor" }),
        )
        .await;
    assert_eq!(create_a.status(), 200);
    let proctor_a_id = create_a.json::<Value>().await.unwrap()["proctor"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let create_b = harness
        .post_json(
            "/admin/api/proctors",
            &json!({ "username": "teacher_b", "displayName": "李老师", "password": "passB123", "role": "proctor" }),
        )
        .await;
    assert_eq!(create_b.status(), 200);
    let proctor_b_id = create_b.json::<Value>().await.unwrap()["proctor"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Both proctors log in with independent cookie jars.
    let client_a = reqwest::Client::builder().cookie_store(true).no_proxy().build().unwrap();
    let login_a = client_a
        .post(format!("{}/admin/api/login", harness.base_http))
        .json(&json!({ "username": "teacher_a", "password": "passA123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_a.status(), 200);
    let login_a_json: Value = login_a.json().await.unwrap();
    assert_eq!(login_a_json["proctor"]["displayName"], "张老师");
    assert_eq!(login_a_json["proctor"]["role"], "proctor");

    let client_b = reqwest::Client::builder().cookie_store(true).no_proxy().build().unwrap();
    let login_b = client_b
        .post(format!("{}/admin/api/login", harness.base_http))
        .json(&json!({ "username": "teacher_b", "password": "passB123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_b.status(), 200);

    // 3. Non-admin proctor cannot mutate policy or create proctors (403).
    let forbidden_policy = client_a
        .put(format!("{}/admin/api/policy", harness.base_http))
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_policy.status(), 403);

    // 4. Create candidate session & test claim / conflict / release.
    let (session_id, token) = create_basic_session(&harness, "stu_multi_01").await;
    let mut pub_ws = auth_publisher_ws(&harness.same_port_ws_url(), &session_id, &token).await;

    let claim_a = client_a
        .post(format!("{}/admin/api/sessions/{session_id}/assign", harness.base_http))
        .json(&json!({ "action": "claim" }))
        .send()
        .await
        .unwrap();
    assert_eq!(claim_a.status(), 200);

    // teacher_b cannot steal teacher_a's claimed session.
    let conflict_b = client_b
        .post(format!("{}/admin/api/sessions/{session_id}/assign", harness.base_http))
        .json(&json!({ "action": "claim" }))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_b.status(), 409);

    // teacher_a cannot delete session (admin only).
    let del_forbidden = client_a
        .delete(format!("{}/admin/api/sessions/{session_id}", harness.base_http))
        .send()
        .await
        .unwrap();
    assert_eq!(del_forbidden.status(), 403);

    // 5. Both admin and teacher_a open live viewers -> both appear in watchers!
    let admin_ticket_resp = harness
        .post_json(&format!("/admin/api/sessions/{session_id}/viewer-ticket"), &json!({}))
        .await;
    let admin_ticket = admin_ticket_resp.json::<Value>().await.unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_string();
    let a_ticket_resp = client_a
        .post(format!("{}/admin/api/sessions/{session_id}/viewer-ticket", harness.base_http))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let a_ticket = a_ticket_resp.json::<Value>().await.unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_string();

    let (mut v_admin, _) = tokio_tungstenite::connect_async(&harness.same_port_ws_url()).await.unwrap();
    ws_send_json(&mut v_admin, json!({ "type": "auth", "role": "viewer", "sessionId": session_id, "ticket": admin_ticket })).await;
    assert_eq!(ws_next_json(&mut v_admin).await["type"], "auth_ok");

    let (mut v_a, _) = tokio_tungstenite::connect_async(&harness.same_port_ws_url()).await.unwrap();
    ws_send_json(&mut v_a, json!({ "type": "auth", "role": "viewer", "sessionId": session_id, "ticket": a_ticket })).await;
    assert_eq!(ws_next_json(&mut v_a).await["type"], "auth_ok");

    let detail = harness.get_json(&format!("/admin/api/sessions/{session_id}")).await;
    assert_eq!(detail["session"]["assignedProctor"]["id"], proctor_a_id);
    assert_eq!(detail["session"]["assignedProctor"]["name"], "张老师");
    let watchers = detail["session"]["watchers"].as_array().unwrap();
    assert_eq!(watchers.len(), 2);
    assert!(watchers.iter().any(|w| w["displayName"] == "主管理员"));
    assert!(watchers.iter().any(|w| w["displayName"] == "张老师"));

    // 6. Disabling teacher_a revokes active session immediately.
    let disable_a = harness
        .client
        .put(format!("{}/admin/api/proctors/{proctor_a_id}", harness.base_http))
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(disable_a.status(), 200);
    let revoked = client_a
        .get(format!("{}/admin/api/me", harness.base_http))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), 401);

    // 7. Deleting teacher_b succeeds.
    let del_b = harness
        .client
        .delete(format!("{}/admin/api/proctors/{proctor_b_id}", harness.base_http))
        .send()
        .await
        .unwrap();
    assert_eq!(del_b.status(), 200);

    let _ = v_admin.close(None).await;
    let _ = v_a.close(None).await;
    let _ = pub_ws.close(None).await;
    harness.server.close().await;
}

#[tokio::test]
async fn test_candidate_process_list_and_one_click_violation_warning() {
    let harness = TestHarness::start("ProcWarnPass123").await;
    harness.admin_login().await;

    let (session_id, token) = create_basic_session(&harness, "stu_proc_01").await;
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(&harness.same_port_ws_url()).await.unwrap();
    ws_send_json(
        &mut pub_ws,
        json!({
            "type": "auth",
            "role": "publisher",
            "sessionId": session_id,
            "token": token,
            "capabilities": ["binary_live_frame", "process_list", "violation_warning"],
        }),
    )
    .await;
    let auth_ok = ws_next_json(&mut pub_ws).await;
    assert_eq!(auth_ok["type"], "auth_ok");
    let _policy = ws_next_json(&mut pub_ws).await;

    // 1. Concurrent process list refresh over WS.
    let refresh_url = format!("{}/admin/api/sessions/{session_id}/processes/refresh", harness.base_http);
    let admin_client = harness.client.clone();
    let refresh_task = tokio::spawn(async move {
        admin_client
            .post(refresh_url)
            .json(&json!({ "includeCmdline": true }))
            .send()
            .await
            .unwrap()
    });

    let req_msg = ws_next_json(&mut pub_ws).await;
    assert_eq!(req_msg["type"], "list_processes");
    let req_id = req_msg["requestId"].as_str().unwrap().to_string();
    ws_send_json(
        &mut pub_ws,
        json!({
            "type": "process_list",
            "requestId": req_id,
            "capturedAt": 1_700_000_000_000i64,
            "totalCount": 2,
            "processes": [
                { "pid": 4520, "name": "cursor.exe", "cmdline": "C:\\Program Files\\cursor\\cursor.exe", "risk": "ai", "riskLabel": "Cursor IDE" },
                { "pid": 1004, "name": "chrome.exe", "cmdline": "chrome.exe --exam", "risk": "none", "riskLabel": "" }
            ]
        }),
    )
    .await;

    let refresh_resp = refresh_task.await.unwrap();
    assert_eq!(refresh_resp.status(), 200);
    let refresh_body: Value = refresh_resp.json().await.unwrap();
    assert_eq!(refresh_body["ok"], true);
    assert_eq!(refresh_body["snapshot"]["totalCount"], 2);
    assert_eq!(refresh_body["snapshot"]["flaggedCount"], 1);
    assert_eq!(refresh_body["snapshot"]["processes"][0]["name"], "cursor.exe");

    // Cached snapshot is immediately readable via GET.
    let cached = harness.get_json(&format!("/admin/api/sessions/{session_id}/processes")).await;
    assert_eq!(cached["online"], true);
    assert_eq!(cached["snapshot"]["flaggedCount"], 1);

    // 2. One-click violation warning delivered live + candidate ack recorded.
    let warn_resp = harness
        .post_json(
            &format!("/admin/api/sessions/{session_id}/warn"),
            &json!({ "reason": "请立即关闭 Cursor AI 工具！", "severity": "severe" }),
        )
        .await;
    assert_eq!(warn_resp.status(), 200);
    let warn_json: Value = warn_resp.json().await.unwrap();
    assert_eq!(warn_json["ok"], true);
    assert_eq!(warn_json["delivered"], true);
    let warning_id = warn_json["warningId"].as_str().unwrap().to_string();

    let client_warn = ws_next_json(&mut pub_ws).await;
    assert_eq!(client_warn["type"], "violation_warning");
    assert_eq!(client_warn["warningId"], warning_id);
    assert_eq!(client_warn["severity"], "severe");
    assert_eq!(client_warn["proctorName"], "主管理员");
    assert_eq!(client_warn["reason"], "请立即关闭 Cursor AI 工具！");

    ws_send_json(&mut pub_ws, json!({ "type": "warning_ack", "warningId": warning_id })).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let detail = harness.get_json(&format!("/admin/api/sessions/{session_id}")).await;
    let events = detail["events"].as_array().unwrap();
    assert!(events.iter().any(|e| e["type"] == "proctor_warning" && e["level"] == "warning"));
    assert!(events.iter().any(|e| e["type"] == "proctor_warning_ack"));

    // 3. Offline queueing: disconnect publisher, send warning -> queued, reconnect -> auto delivered!
    let _ = pub_ws.close(None).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let offline_proc = harness
        .post_json(&format!("/admin/api/sessions/{session_id}/processes/refresh"), &json!({}))
        .await;
    assert_eq!(offline_proc.status(), 409);

    let queued_warn = harness
        .post_json(
            &format!("/admin/api/sessions/{session_id}/warn"),
            &json!({ "reason": "离线排队测试警告" }),
        )
        .await;
    assert_eq!(queued_warn.status(), 200);
    let queued_json: Value = queued_warn.json().await.unwrap();
    assert_eq!(queued_json["delivered"], false);
    assert_eq!(queued_json["queued"], true);

    let (mut pub_ws2, _) = tokio_tungstenite::connect_async(&harness.same_port_ws_url()).await.unwrap();
    ws_send_json(
        &mut pub_ws2,
        json!({ "type": "auth", "role": "publisher", "sessionId": session_id, "token": token }),
    )
    .await;
    assert_eq!(ws_next_json(&mut pub_ws2).await["type"], "auth_ok");
    assert_eq!(ws_next_json(&mut pub_ws2).await["type"], "capture_policy");
    let flushed_warn = ws_next_json(&mut pub_ws2).await;
    assert_eq!(flushed_warn["type"], "violation_warning");
    assert_eq!(flushed_warn["reason"], "离线排队测试警告");

    let _ = pub_ws2.close(None).await;
    harness.server.close().await;
}

#[tokio::test]
async fn retried_batches_preserve_ack_limit_counts_and_alert_order() {
    use std::collections::HashSet;
    let h = TestHarness::start("fixture-only").await;
    h.admin_login().await;
    let (id, token) = create_basic_session(&h, "owner").await;
    let path = format!("/admin/api/sessions/{id}");
    // Isolate the batch oracle from any installation-specific startup alerts.
    h.server.db.with_conn(|db| db.execute("DELETE FROM events WHERE session_id=?1", [&id]).unwrap());
    let mut seen = HashSet::new();
    for size in [0, 1, 17, 99, 100, 101, 140] {
        let events: Vec<_> = (0..size).map(|n| {
            let k = (size + n * 13) % 137;
            json!({"id": format!("retry-{k}"), "at": k % 3, "type": "ai_window", "level": "info"})
        }).collect();
        let ack: Vec<_> = events.iter().take(100).map(|event| event["id"].clone()).collect();
        seen.extend(ack.iter().map(|id| id.as_str().unwrap().to_owned()));
        for _ in 0..2 {
            let reply = h.post_events(&id, &token, json!(events)).await.json::<Value>().await.unwrap();
            assert_eq!(reply["acknowledged"], json!(ack));
            let detail = h.get_json(&path).await;
            let history = detail["events"].as_array().unwrap();
            assert_eq!(history.len(), seen.len());
            assert_eq!(detail["session"]["aiCount"], seen.len());
            assert!(history.windows(2).all(|w| w[0]["at"].as_i64() <= w[1]["at"].as_i64()));
            let alerts = h.get_json("/admin/api/alerts").await;
            let recent: Vec<_> = history.iter().rev().filter(|e| e["type"] == "ai_window")
                .take(50).map(|e| &e["id"]).collect();
            let shown: Vec<_> = alerts["alerts"].as_array().unwrap().iter().filter(|e| e["type"] == "ai_window")
                .map(|e| &e["id"]).collect();
            assert_eq!(shown, recent);
        }
    }
    h.server.close().await;
}

#[tokio::test]
async fn detail_and_overview_agree_with_independent_group_oracle() {
    use std::collections::HashSet;
    let h = TestHarness::start("fixture-only").await;
    h.admin_login().await;
    // Sparse groups matter: a username may be conflicted even on a row with no installation.
    let rows = [("A", None), ("A", Some("x")), ("A", Some("y")), ("B", Some("x")),
        ("B", Some("x")), ("Ｃ", Some("")), ("Ｃ", Some("y")), ("c", Some("z")),
        ("none", None), ("none", Some("")), ("none", Some("0")), ("none", Some("00")),
        ("", Some("01")), ("", Some("02")), ("D", Some("01")), ("d", Some("01\0"))];
    for n in 1..=rows.len() {
        let (user, device) = rows[n - 1];
        h.server.db.with_conn(|db| db.execute(
            "INSERT INTO sessions(id,token_hash,username,installation_id,created_at) VALUES(?1,'stub',?2,?3,1)",
            rusqlite::params![format!("test{n}"), user, device],
        ).unwrap());
        let list = h.get_json("/admin/api/sessions").await;
        for item in list["sessions"].as_array().unwrap() {
            let session_id = item["id"].as_str().unwrap();
            let detail = h.get_json(&format!("/admin/api/sessions/{session_id}")).await;
            for (key, value) in item.as_object().unwrap() {
                if !matches!(key.as_str(), "eventCount" | "lastScreenshot") {
                    assert_eq!(detail["session"].get(key), Some(value), "{session_id}: {key}");
                }
            }
            let idx: usize = session_id.strip_prefix("test").unwrap().parse().unwrap();
            assert_eq!(item["eventCount"], detail["events"].as_array().unwrap().len());
            let (name, dev) = rows[idx - 1];
            let valid = rows[..n].iter().filter(|(_, d)| d.is_some_and(|s| !s.is_empty()));
            let many_devices = valid.clone().filter(|(u, _)| *u == name).map(|(_, d)| d).collect::<HashSet<_>>().len() > 1;
            let shared = valid.clone().any(|(u, d)| *d == dev && *u != name);
            let flagged = item["risks"].as_array().unwrap().iter().any(|r| r["code"] == "cross_device_or_account");
            assert_eq!(flagged, (!name.is_empty() && many_devices) || shared, "prefix {n}: {session_id}");
        }
    }
    h.server.close().await;
}

#[tokio::test]
async fn admin_json_handlers_preserve_error_order_and_status() {
    let h = TestHarness::start("fixture-only").await;
    // Requests with malformed JSON should never get as far as applying an edit.
    let routes = [
        ("PUT", "policy"), ("PUT", "rules"), ("PUT", "checksums"),
        ("POST", "checksums/trust"), ("POST", "checksums/baselines/delete"),
        ("POST", "cleanup"), ("POST", "proctors"), ("PUT", "proctors/missing"),
        ("POST", "sessions/missing/assign"), ("POST", "sessions/missing/warn"),
        ("POST", "sessions/missing/processes/refresh"),
    ];
    for (logged_in, content_type, expected) in [
        (false, "text/plain", 401), (false, "application/json", 401),
        (true, "text/plain", 415), (true, "application/json", 400),
    ] {
        if logged_in && content_type == "text/plain" {
            h.admin_login().await;
        }
        for (method, path) in routes {
            let response = h.client.request(method.parse().unwrap(), format!("{}/admin/api/{path}", h.base_http))
                .header("content-type", content_type).body("{").send().await.unwrap();
            assert_eq!(response.status(), expected, "{method} {path}: {content_type}");
            assert!(response.json::<Value>().await.unwrap()["error"].is_string());
        }
    }
    h.server.close().await;
}

#[tokio::test]
async fn conditional_histories_reconstruct_full_detail_across_mutations() {
    let h = TestHarness::start("fixture-only").await;
    let path = "/admin/api/sessions/a";
    let request = |id: &str, version: &str| h.client.get(format!("{}/admin/api/sessions/{id}", h.base_http))
        .header("X-History-Version", version);
    assert_eq!(request("a", "initial").send().await.unwrap().status(), 401);
    h.admin_login().await;
    let mutate = |sql| h.server.db.with_conn(|db| db.execute_batch(sql).unwrap());
    mutate("INSERT INTO sessions(id,token_hash,username,created_at) VALUES
            ('a','stub','a',0), ('b','stub','b',1);");
    let mut version = String::from("initial");
    let mut merged = json!({});
    for (step, (sql, events, shots)) in [
        ("", true, true),
        ("UPDATE sessions SET ended_at=2 WHERE id='a'", false, false),
        ("INSERT INTO events(id,session_id,at,type,level,received_at) VALUES('e','a',0,'info','info',0)", true, false),
        ("INSERT OR IGNORE INTO events SELECT * FROM events", false, false),
        ("INSERT INTO screenshots(session_id,seq,file,bytes,received_at) VALUES('a',1,'f',1,1)", false, true),
        ("BEGIN; DELETE FROM events; DELETE FROM screenshots; ROLLBACK;", false, false),
        ("UPDATE events SET detail='changed'", true, false),
        ("INSERT OR REPLACE INTO screenshots(session_id,seq,file,bytes,received_at) VALUES('a',1,'f',2,1)", false, true),
        ("UPDATE events SET session_id='b'; UPDATE screenshots SET session_id='b'", true, true),
        ("UPDATE events SET type='ai_window'; UPDATE screenshots SET bytes=5", false, false),
        ("UPDATE events SET session_id='a'; UPDATE screenshots SET session_id='a'", true, true),
        ("DELETE FROM screenshots", false, true),
        ("DELETE FROM events", true, false),
    ].into_iter().enumerate() {
        mutate(sql);
        let response = request("a", &version).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let mut delta = response.json::<Value>().await.unwrap();
        assert_eq!(delta.get("events").is_some(), events, "step {step}");
        assert_eq!(delta.get("screenshots").is_some(), shots, "step {step}");
        version = delta.as_object_mut().unwrap().remove("historyVersion").unwrap().as_str().unwrap().to_owned();
        merged.as_object_mut().unwrap().extend(delta.as_object().unwrap().clone());
        assert_eq!(merged, h.get_json(path).await, "step {step}");
    }
    // No cross-session reuse. Another SQLite connection bypasses TEMP triggers.
    let other = request("b", &version).send().await.unwrap().json::<Value>().await.unwrap();
    assert!(other["events"].is_array() && other["screenshots"].is_array());
    rusqlite::Connection::open(&h.server.config.db_file).unwrap().execute_batch(
        "INSERT INTO events(id,session_id,at,type,level,received_at) VALUES('external','a',1,'info','info',1)"
    ).unwrap();
    let mut external = request("a", &version).send().await.unwrap().json::<Value>().await.unwrap();
    external.as_object_mut().unwrap().remove("historyVersion");
    assert_eq!(external["events"][0]["id"], "external");
    assert_eq!(external, h.get_json(path).await);
    mutate("DELETE FROM sessions WHERE id='a'");
    assert_eq!(request("a", &version).send().await.unwrap().status(), 404);
    h.server.close().await;
}

#[test]
fn live_frames_preserve_every_wire_display_and_reject_incomplete_headers() {
    for display in i16::MIN..=i16::MAX {
        let at = if display < 0 { i64::MIN } else { i64::MAX };
        let jpeg = [0xff, 0xd8, display as u8, 0xd9];
        let frame = build_test_binary_live_frame(display, at, &jpeg);
        let expected = (display >= 0).then_some(display);
        assert_eq!(parse_binary_live_frame(&frame), Some((expected, at, jpeg.as_slice())));
    }
    let frame = build_test_binary_live_frame(1, 2, &sample_jpeg());
    for len in 0..18 {
        assert!(parse_binary_live_frame(&frame[..len]).is_none());
    }
    for index in [0, 1, 2, 3, 16, 17] {
        for bit in 0..8 {
            let mut changed = frame.clone();
            changed[index] ^= 1 << bit;
            assert!(parse_binary_live_frame(&changed).is_none());
        }
    }
}

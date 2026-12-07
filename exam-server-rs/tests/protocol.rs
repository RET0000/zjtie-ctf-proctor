use exam_server_rs::config::{now_ms, ServerOverrides};
use exam_server_rs::create_server;
use exam_server_rs::integrity::compute_integrity_proof;
use exam_server_rs::netaddr::{pick_public_host_from_list, IfaceCandidate};
use exam_server_rs::plugin_builder::{build_plugin_files, plugin_zip_buffer};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;
use tempfile::tempdir;
use tokio_tungstenite::tungstenite::Message;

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
        Message::Text(t) => serde_json::from_str(&t).expect("invalid json from ws"),
        other => panic!("expected text message, got {other:?}"),
    }
}

#[test]
fn test_netaddr_priority_and_virtual_exclusion() {
    let candidates = vec![
        IfaceCandidate {
            name: "vEthernet (WSL)".to_string(),
            ip: Ipv4Addr::new(172, 20, 0, 1),
            mac: Some("00:15:5d:01:02:03".to_string()),
            internal: false,
        },
        IfaceCandidate {
            name: "Clash Meta".to_string(),
            ip: Ipv4Addr::new(198, 18, 0, 1),
            mac: Some("02:00:00:00:00:01".to_string()),
            internal: false,
        },
        IfaceCandidate {
            name: "WLAN".to_string(),
            ip: Ipv4Addr::new(192, 168, 1, 50),
            mac: Some("aa:bb:cc:dd:ee:01".to_string()),
            internal: false,
        },
        IfaceCandidate {
            name: "以太网".to_string(),
            ip: Ipv4Addr::new(10, 20, 73, 109),
            mac: Some("aa:bb:cc:dd:ee:02".to_string()),
            internal: false,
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
    let template_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("exam-server")
        .join("plugin-template");
    if !template_dir.exists() {
        return;
    }
    let built = build_plugin_files(&template_dir, "10.20.73.109", 8787, 8788, "tok-123").unwrap();
    assert_eq!(built.server_url, "http://10.20.73.109:8787");
    assert_eq!(built.websocket_url, "ws://10.20.73.109:8788");

    let cfg = String::from_utf8(built.files["config.js"].clone()).unwrap();
    assert!(cfg.contains("http://10.20.73.109:8787"));
    assert!(cfg.contains("ws://10.20.73.109:8788"));
    assert!(cfg.contains("tok-123"));

    let manifest: Value =
        serde_json::from_slice(&built.files["manifest.json"]).expect("manifest json");
    assert_eq!(manifest["host_permissions"][0], "http://10.20.73.109:8787/*");

    let zip = plugin_zip_buffer(&built.files).unwrap();
    assert!(zip.len() > 100);
    assert_eq!(&zip[0..2], b"PK");
}

#[tokio::test]
async fn test_full_protocol_and_admin_api() {
    let dir = tempdir().unwrap();
    let admin_password = "TestPass1234";
    let srv = create_server(ServerOverrides {
        data_dir: Some(dir.path().to_path_buf()),
        http_port: Some(0),
        ws_port: Some(0),
        host: Some("127.0.0.1".to_string()),
        admin_password: Some(admin_password.to_string()),
        ..Default::default()
    })
    .await
    .unwrap();

    let base_http = format!("http://127.0.0.1:{}", srv.http_port);
    let base_ws = format!("ws://127.0.0.1:{}", srv.ws_port);
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .no_proxy()
        .build()
        .unwrap();

    // 1. GET /api/policy
    let policy_res = client.get(format!("{base_http}/api/policy")).send().await.unwrap();
    assert_eq!(policy_res.status(), 200);
    assert_eq!(
        policy_res.headers().get("cache-control").unwrap(),
        "no-store"
    );
    assert_eq!(
        policy_res.headers().get("access-control-allow-origin").unwrap(),
        "*"
    );
    let policy_json: Value = policy_res.json().await.unwrap();
    assert!(policy_json["policy"]["enabled"].is_boolean());
    assert_eq!(policy_json["policy"]["features"]["aiDetect"], true);
    assert_eq!(policy_json["policy"]["features"]["vmCheck"], true);
    assert_eq!(policy_json["policy"]["features"]["blockSuspectedVM"], true);
    assert_eq!(policy_json["policy"]["features"]["screenSwitchDetect"], false);
    assert_eq!(
        policy_json["serverSha256"].as_str().unwrap_or("").len(),
        64
    );
    assert!(policy_json["policy"].get("enrollmentToken").is_none());
    assert!(policy_json["policy"].get("allowedUsernames").is_none());
    assert!(policy_json["policy"].get("allowedClientChecksums").is_none());

    // 2. POST /api/monitor/sessions
    let sess_res = client
        .post(format!("{base_http}/api/monitor/sessions"))
        .json(&json!({
            "username": "stu001",
            "fingerprint": "fp-abc",
            "installationId": "inst-111",
            "device": {
                "platform": "Win32",
                "displays": [],
                "webdriver": false
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_res.status(), 200);
    let sess_json: Value = sess_res.json().await.unwrap();
    let session_id = sess_json["sessionId"].as_str().unwrap().to_string();
    let token = sess_json["token"].as_str().unwrap().to_string();
    assert!(session_id.len() >= 8);
    assert!(token.len() >= 16);

    // 3. Events upload & auth check & idempotency
    let bad_res = client
        .post(format!("{base_http}/api/sessions/{session_id}/events"))
        .header("Authorization", "Bearer wrong-token")
        .json(&json!({ "events": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_res.status(), 401);

    let evt1 = json!({
        "id": "evt-1",
        "at": now_ms(),
        "sessionId": "local-uuid-1",
        "tabId": 12,
        "url": "https://exam.example.com/",
        "type": "screen_switch",
        "level": "warning",
        "detail": "切屏信号：切换到其他标签页"
    });
    let evt2 = json!({
        "id": "evt-2",
        "at": now_ms(),
        "sessionId": "local-uuid-1",
        "tabId": 12,
        "url": "https://exam.example.com/",
        "type": "navigation",
        "level": "info",
        "detail": "页面跳转"
    });
    let evt_res = client
        .post(format!("{base_http}/api/sessions/{session_id}/events"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "events": [evt1, evt2] }))
        .send()
        .await
        .unwrap();
    assert_eq!(evt_res.status(), 200);
    let ack: Value = evt_res.json().await.unwrap();
    assert_eq!(ack["acknowledged"], json!(["evt-1", "evt-2"]));

    // Duplicate event still acknowledged
    let dup_res = client
        .post(format!("{base_http}/api/sessions/{session_id}/events"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "events": [evt1] }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_res.status(), 200);
    assert_eq!(
        dup_res.json::<Value>().await.unwrap()["acknowledged"],
        json!(["evt-1"])
    );

    // AI detection event upload (server forces warning level)
    let evt_ai = json!({
        "id": "evt-ai-1",
        "at": now_ms(),
        "sessionId": "local-uuid-1",
        "tabId": 1,
        "url": "https://exam.example.com/",
        "type": "ai_traffic",
        "name": "检测到 AI 工具网络流量",
        "level": "info",
        "detail": "检测到与 DeepSeek 服务器的 TCP 连接（疑似）"
    });
    let ai_res = client
        .post(format!("{base_http}/api/sessions/{session_id}/events"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "events": [evt_ai] }))
        .send()
        .await
        .unwrap();
    assert_eq!(ai_res.status(), 200);
    assert_eq!(
        ai_res.json::<Value>().await.unwrap()["acknowledged"],
        json!(["evt-ai-1"])
    );

    // Stealth window countermeasure event upload (server forces warning level)
    let evt_stealth = json!({
        "id": "evt-stealth-1",
        "at": now_ms() + 1,
        "sessionId": "local-uuid-1",
        "tabId": 1,
        "url": "https://exam.example.com/",
        "type": "stealth_window",
        "name": "检测到防截屏/隐身窗口工具",
        "level": "info",
        "detail": "反制检出隐身/防截屏窗口：WDA_EXCLUDEFROMCAPTURE"
    });
    let stealth_res = client
        .post(format!("{base_http}/api/sessions/{session_id}/events"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "events": [evt_stealth] }))
        .send()
        .await
        .unwrap();
    assert_eq!(stealth_res.status(), 200);
    assert_eq!(
        stealth_res.json::<Value>().await.unwrap()["acknowledged"],
        json!(["evt-stealth-1"])
    );

    // 4. Publisher WS auth, heartbeat, screenshot upload & error
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(&base_ws).await.unwrap();
    pub_ws
        .send(Message::Text(
            json!({
                "type": "auth",
                "role": "publisher",
                "sessionId": session_id,
                "token": token,
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "auth_ok");
    let first_policy = ws_next_json(&mut pub_ws).await;
    assert_eq!(first_policy["type"], "capture_policy");
    assert_eq!(first_policy["interval"], 15);

    pub_ws
        .send(Message::Text(json!({ "type": "heartbeat" }).to_string().into()))
        .await
        .unwrap();
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "capture_policy");

    let fake_jpeg: Vec<u8> = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9];
    pub_ws
        .send(Message::Text(
            json!({
                "type": "screenshot_start",
                "seq": 0,
                "mime": "image/jpeg",
                "bytes": fake_jpeg.len(),
                "url": "https://exam.example.com/",
                "capturedAt": now_ms(),
                "eventId": "evt-1",
                "burstIndex": 0
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    pub_ws.send(Message::Binary(fake_jpeg.clone().into())).await.unwrap();
    let shot_ack = ws_next_json(&mut pub_ws).await;
    assert_eq!(shot_ack, json!({ "type": "screenshot_ack", "seq": 0 }));

    let saved = dir.path().join("screenshots").join(&session_id).join("000000.jpg");
    assert!(saved.exists());
    assert_eq!(std::fs::read(&saved).unwrap(), fake_jpeg);

    // Mismatched byte length -> screenshot_error
    pub_ws
        .send(Message::Text(
            json!({
                "type": "screenshot_start",
                "seq": 1,
                "mime": "image/jpeg",
                "bytes": 100,
                "url": "https://exam.example.com/",
                "capturedAt": now_ms()
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    pub_ws.send(Message::Binary(fake_jpeg.into())).await.unwrap();
    let shot_err = ws_next_json(&mut pub_ws).await;
    assert_eq!(shot_err["type"], "screenshot_error");
    assert_eq!(shot_err["seq"], 1);

    // 5. Admin login, risk flags, policy PUT, viewer ticket, WebRTC & live_frame signaling
    let login_res = client
        .post(format!("{base_http}/admin/api/login"))
        .json(&json!({ "password": admin_password }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_res.status(), 200);

    let list_res = client
        .get(format!("{base_http}/admin/api/sessions"))
        .send()
        .await
        .unwrap();
    assert_eq!(list_res.status(), 200);
    let list_json: Value = list_res.json().await.unwrap();
    let target = list_json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == session_id)
        .unwrap();
    assert!(target["risks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "empty_displays" && r["level"] == "high"));
    assert_eq!(target["aiCount"], 1);
    assert_eq!(target["stealthCount"], 1);
    assert!(target["risks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "ai_detected" && r["level"] == "high"));
    assert!(target["risks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "stealth_window" && r["level"] == "high"));

    let alerts_res = client
        .get(format!("{base_http}/admin/api/alerts"))
        .send()
        .await
        .unwrap();
    assert_eq!(alerts_res.status(), 200);
    let alerts_json: Value = alerts_res.json().await.unwrap();
    let alerts = alerts_json["alerts"].as_array().unwrap();
    assert!(alerts.len() >= 2);
    assert_eq!(alerts[0]["id"], "evt-stealth-1");
    assert_eq!(alerts[0]["type"], "stealth_window");
    assert_eq!(alerts[0]["level"], "warning");
    assert_eq!(alerts[1]["id"], "evt-ai-1");
    assert_eq!(alerts[1]["username"], "stu001");
    assert_eq!(alerts[1]["level"], "warning");
    assert_eq!(alerts[1]["type"], "ai_traffic");

    // Admin SSE real-time stream endpoint check
    let mut sse_res = client
        .get(format!("{base_http}/admin/api/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_res.status(), 200);
    let ct = sse_res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/event-stream"), "unexpected content-type: {ct}");
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), sse_res.chunk())
        .await
        .expect("timed out waiting for SSE ready chunk")
        .unwrap()
        .unwrap();
    let chunk_text = String::from_utf8_lossy(&first_chunk);
    assert!(chunk_text.contains("event: ready"), "unexpected SSE payload: {chunk_text}");
    drop(sse_res);

    let bad_policy = client
        .put(format!("{base_http}/admin/api/policy"))
        .json(&json!({
            "enabled": true,
            "examUrl": "ftp://10.20.73.202/exam",
            "allowedOrigins": [],
            "screenshotIntervalSeconds": 15,
            "switchInterval": 2,
            "switchCount": 3
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_policy.status(), 400);

    let ok_policy = client
        .put(format!("{base_http}/admin/api/policy"))
        .json(&json!({
            "enabled": true,
            "examUrl": "http://10.20.73.202/",
            "allowedOrigins": [],
            "screenshotIntervalSeconds": 15,
            "switchInterval": 2,
            "switchCount": 3
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_policy.status(), 200);

    // Viewer ticket & WS signaling
    let ticket_res = client
        .post(format!("{base_http}/admin/api/sessions/{session_id}/viewer-ticket"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_res.status(), 200);
    let ticket = ticket_res.json::<Value>().await.unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_string();

    let (mut viewer_ws, _) = tokio_tungstenite::connect_async(&base_ws).await.unwrap();
    viewer_ws
        .send(Message::Text(
            json!({
                "type": "auth",
                "role": "viewer",
                "sessionId": session_id,
                "ticket": ticket
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    let v_ok = ws_next_json(&mut viewer_ws).await;
    assert_eq!(v_ok["type"], "auth_ok");
    let viewer_id = v_ok["viewerId"].as_str().unwrap().to_string();

    let v_ready = ws_next_json(&mut pub_ws).await;
    assert_eq!(v_ready["type"], "viewer_ready");
    assert_eq!(v_ready["viewerId"], viewer_id);

    // Forward offer & live_frame
    pub_ws
        .send(Message::Text(
            json!({
                "type": "offer",
                "viewerId": viewer_id,
                "sdp": { "type": "offer", "sdp": "fake-offer-sdp" }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let fwd_offer = ws_next_json(&mut viewer_ws).await;
    assert_eq!(fwd_offer["type"], "offer");
    assert_eq!(fwd_offer["sdp"]["sdp"], "fake-offer-sdp");

    pub_ws
        .send(Message::Text(
            json!({
                "type": "live_frame",
                "data": "AQID",
                "capturedAt": now_ms()
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let fwd_frame = ws_next_json(&mut viewer_ws).await;
    assert_eq!(fwd_frame["type"], "live_frame");
    assert_eq!(fwd_frame["data"], "AQID");

    viewer_ws
        .send(Message::Text(
            json!({
                "type": "answer",
                "sdp": { "type": "answer", "sdp": "fake-answer-sdp" }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let fwd_ans = ws_next_json(&mut pub_ws).await;
    assert_eq!(fwd_ans["type"], "answer");
    assert_eq!(fwd_ans["viewerId"], viewer_id);
    assert_eq!(fwd_ans["sdp"]["sdp"], "fake-answer-sdp");

    // Display list & select_display screen switching forwarding
    pub_ws
        .send(Message::Text(
            json!({
                "type": "display_list",
                "displays": [
                    { "index": 0, "label": "屏幕 1 (主) 1920×1080", "width": 1920, "height": 1080, "isPrimary": true },
                    { "index": 1, "label": "屏幕 2 2560×1440", "width": 2560, "height": 1440, "isPrimary": false }
                ],
                "selected": null
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let fwd_dl = ws_next_json(&mut viewer_ws).await;
    assert_eq!(fwd_dl["type"], "display_list");
    assert_eq!(fwd_dl["displays"].as_array().unwrap().len(), 2);

    viewer_ws
        .send(Message::Text(
            json!({
                "type": "select_display",
                "displayIndex": 1
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let fwd_sel = ws_next_json(&mut pub_ws).await;
    assert_eq!(fwd_sel["type"], "select_display");
    assert_eq!(fwd_sel["displayIndex"], 1);
    assert_eq!(fwd_sel["viewerId"], viewer_id);

    // Ticket replay rejected
    let (mut replay_ws, _) = tokio_tungstenite::connect_async(&base_ws).await.unwrap();
    replay_ws
        .send(Message::Text(
            json!({
                "type": "auth",
                "role": "viewer",
                "sessionId": session_id,
                "ticket": ticket
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    assert_eq!(ws_next_json(&mut replay_ws).await["type"], "error");
    let _ = replay_ws.close(None).await;

    // Viewer disconnect -> viewer_left
    let _ = viewer_ws.close(None).await;
    drop(viewer_ws);
    let v_left = ws_next_json(&mut pub_ws).await;
    assert_eq!(v_left["type"], "viewer_left");
    assert_eq!(v_left["viewerId"], viewer_id);

    // 6. End session & post-end event upload still works
    let end_res = client
        .post(format!("{base_http}/api/sessions/{session_id}/end"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(end_res.status(), 200);
    assert_eq!(end_res.json::<Value>().await.unwrap(), json!({ "ok": true }));

    let post_end = client
        .post(format!("{base_http}/api/sessions/{session_id}/events"))
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "events": [{
                "id": "evt-after-end",
                "at": now_ms(),
                "sessionId": "local-uuid-1",
                "tabId": 12,
                "url": "https://exam.example.com/",
                "type": "end",
                "name": "结束检测",
                "level": "info",
                "detail": "考生点击结束考试"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_end.status(), 200);
    assert_eq!(
        post_end.json::<Value>().await.unwrap()["acknowledged"],
        json!(["evt-after-end"])
    );

    let _ = pub_ws.close(None).await;
    srv.close().await;
}

#[tokio::test]
async fn test_checksum_verification_and_server_cleanup() {
    let dir = tempdir().unwrap();
    let admin_password = "AdminCleanPass1";
    let srv = create_server(ServerOverrides {
        data_dir: Some(dir.path().to_path_buf()),
        http_port: Some(0),
        ws_port: Some(0),
        host: Some("127.0.0.1".to_string()),
        admin_password: Some(admin_password.to_string()),
        ..Default::default()
    })
    .await
    .unwrap();

    let base_http = format!("http://127.0.0.1:{}", srv.http_port);
    let base_ws = format!("ws://127.0.0.1:{}", srv.ws_port);
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .no_proxy()
        .build()
        .unwrap();

    // Admin login & meta checksum check
    let login = client
        .post(format!("{base_http}/admin/api/login"))
        .json(&json!({ "password": admin_password }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);

    let meta: Value = client
        .get(format!("{base_http}/admin/api/meta"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta["serverSha256"].as_str().unwrap().len(), 64);

    let trusted_hash = "1".repeat(64);
    let rogue_hash = "f".repeat(64);

    // Configure checksum whitelist in audit mode using SHA256SUMS format
    let put_chk = client
        .put(format!("{base_http}/admin/api/checksums"))
        .json(&json!({
            "checksumMode": "audit",
            "allowedClientChecksums": format!("{trusted_hash}  exam-client-rs.exe\n# comment")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_chk.status(), 200);
    let put_chk_json: Value = put_chk.json().await.unwrap();
    assert_eq!(put_chk_json["policy"]["checksumMode"], "audit");
    assert_eq!(
        put_chk_json["policy"]["allowedClientChecksums"],
        json!([trusted_hash])
    );

    // 1. Trusted client session (with 2 displays -> CTF mode should NOT flag multi_display!)
    let ok_sess: Value = client
        .post(format!("{base_http}/api/monitor/sessions"))
        .json(&json!({
            "username": "ctf_player_ok",
            "fingerprint": "fp-1",
            "installationId": "inst-ok",
            "clientSha256": trusted_hash,
            "clientVersion": "1.4.0",
            "device": {
                "displays": [
                    { "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false },
                    { "width": 2560, "height": 1440, "isPrimary": false, "isInternal": false }
                ],
                "webdriver": false
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ok_sid = ok_sess["sessionId"].as_str().unwrap().to_string();
    let ok_tok = ok_sess["token"].as_str().unwrap().to_string();
    assert_eq!(ok_sess["checksumStatus"], "verified");

    // Upload a screenshot for ok_sid via WS so we can test disk file cleanup
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(&base_ws).await.unwrap();
    pub_ws
        .send(Message::Text(
            json!({
                "type": "auth",
                "role": "publisher",
                "sessionId": ok_sid,
                "token": ok_tok,
                "clientSha256": trusted_hash,
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "auth_ok");
    let _ = ws_next_json(&mut pub_ws).await; // capture_policy

    let fake_jpeg: Vec<u8> = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9];
    pub_ws
        .send(Message::Text(
            json!({
                "type": "screenshot_start",
                "seq": 0,
                "mime": "image/jpeg",
                "bytes": fake_jpeg.len(),
                "url": "http://ctf.local/",
                "capturedAt": now_ms(),
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    pub_ws
        .send(Message::Binary(fake_jpeg.into()))
        .await
        .unwrap();
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "screenshot_ack");
    let shot_path = dir.path().join("screenshots").join(&ok_sid).join("000000.jpg");
    assert!(shot_path.exists());

    // 2. Rogue client in audit mode -> allowed, flagged high-risk checksum_mismatch + alert
    let rogue_sess: Value = client
        .post(format!("{base_http}/api/monitor/sessions"))
        .json(&json!({
            "username": "ctf_player_rogue",
            "fingerprint": "fp-2",
            "installationId": "inst-rogue",
            "clientSha256": rogue_hash,
            "device": { "displays": [{ "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false }] }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rogue_sid = rogue_sess["sessionId"].as_str().unwrap().to_string();
    let rogue_tok = rogue_sess["token"].as_str().unwrap().to_string();
    assert_eq!(rogue_sess["checksumStatus"], "mismatch");

    let list_json: Value = client
        .get(format!("{base_http}/admin/api/sessions"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ok_entry = list_json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == ok_sid)
        .unwrap();
    assert_eq!(ok_entry["checksumStatus"], "verified");
    assert!(
        ok_entry["risks"].as_array().unwrap().is_empty(),
        "CTF multi-display verified session should have no false-positive risks: {:?}",
        ok_entry["risks"]
    );

    let rogue_entry = list_json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == rogue_sid)
        .unwrap();
    assert_eq!(rogue_entry["checksumStatus"], "mismatch");
    assert!(rogue_entry["risks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "checksum_mismatch" && r["level"] == "high"));

    let alerts_json: Value = client
        .get(format!("{base_http}/admin/api/alerts"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alerts_json["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["type"] == "checksum_mismatch" && a["sessionId"] == rogue_sid));

    // 3. Enforce mode blocks rogue hash with HTTP 403
    let put_enf = client
        .put(format!("{base_http}/admin/api/checksums"))
        .json(&json!({
            "checksumMode": "enforce",
            "allowedClientChecksums": [trusted_hash]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_enf.status(), 200);

    let blocked = client
        .post(format!("{base_http}/api/monitor/sessions"))
        .json(&json!({
            "username": "ctf_blocked",
            "clientSha256": rogue_hash,
            "device": {}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 403);

    // Trust rogue hash -> now rogue session becomes verified!
    let trust_res = client
        .post(format!("{base_http}/admin/api/checksums/trust"))
        .json(&json!({ "sha256": rogue_hash }))
        .send()
        .await
        .unwrap();
    assert_eq!(trust_res.status(), 200);

    let rogue_detail: Value = client
        .get(format!("{base_http}/admin/api/sessions/{rogue_sid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rogue_detail["session"]["checksumStatus"], "verified");

    // 4. Storage stats & Server cleanup operations
    let storage: Value = client
        .get(format!("{base_http}/admin/api/storage"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(storage["sessionCount"], 2);
    assert_eq!(storage["screenshotCount"], 1);
    assert!(storage["screenshotBytes"].as_u64().unwrap() > 0);

    // End rogue session and clean ended sessions
    let _ = client
        .post(format!("{base_http}/api/sessions/{rogue_sid}/end"))
        .header("Authorization", format!("Bearer {rogue_tok}"))
        .send()
        .await
        .unwrap();

    let clean_ended: Value = client
        .post(format!("{base_http}/admin/api/cleanup"))
        .json(&json!({ "mode": "ended" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clean_ended["deletedSessions"], 1);

    // Clean screenshots only -> disk file removed, session still exists
    let clean_shots: Value = client
        .post(format!("{base_http}/admin/api/cleanup"))
        .json(&json!({ "mode": "screenshots_only" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clean_shots["deletedScreenshots"], 1);
    assert!(!shot_path.exists());

    // Delete remaining session by ID
    let del_one: Value = client
        .delete(format!("{base_http}/admin/api/sessions/{ok_sid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_one["deletedSessions"], 1);

    let storage_after: Value = client
        .get(format!("{base_http}/admin/api/storage"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(storage_after["sessionCount"], 0);
    assert_eq!(storage_after["eventCount"], 0);
    assert_eq!(storage_after["screenshotCount"], 0);

    // Cleanup all without confirm=true -> 400
    let bad_all = client
        .post(format!("{base_http}/admin/api/cleanup"))
        .json(&json!({ "mode": "all" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_all.status(), 400);

    let ok_all = client
        .post(format!("{base_http}/admin/api/cleanup"))
        .json(&json!({ "mode": "all", "confirm": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_all.status(), 200);

    let _ = pub_ws.close(None).await;
    srv.close().await;
}

#[tokio::test]
async fn test_auto_checksum_tamper_alert_and_vm_blocking() {
    let dir = tempdir().unwrap();
    let admin_password = "AutoChkPass123";
    let srv = create_server(ServerOverrides {
        data_dir: Some(dir.path().to_path_buf()),
        http_port: Some(0),
        ws_port: Some(0),
        host: Some("127.0.0.1".to_string()),
        admin_password: Some(admin_password.to_string()),
        ..Default::default()
    })
    .await
    .unwrap();

    let base_http = format!("http://127.0.0.1:{}", srv.http_port);
    let base_ws = format!("ws://127.0.0.1:{}", srv.ws_port);
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .no_proxy()
        .build()
        .unwrap();

    // Admin login
    assert_eq!(
        client
            .post(format!("{base_http}/admin/api/login"))
            .json(&json!({ "password": admin_password }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Clear any auto-loaded SHA256SUMS from workspace dist/ so we test pure auto-learning baseline
    let _ = client
        .post(format!("{base_http}/admin/api/checksums/reset-auto"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    srv.db.clear_baselines_by_source("sha256sums_file");

    // 1. Default policy blocks suspected VM on server side (HTTP 403)
    let vm_res = client
        .post(format!("{base_http}/api/monitor/sessions"))
        .json(&json!({
            "username": "vm_cheater",
            "clientSha256": "2".repeat(64),
            "clientPlatform": "windows-x86_64",
            "device": {
                "displays": [{ "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false }],
                "vm": { "checked": true, "suspected": true, "reasons": ["VMware SVGA"] }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(vm_res.status(), 403);

    // 2. Auto-checksum: first legitimate client on windows-x86_64 locks auto baseline -> verified
    let legit_hash = "3".repeat(64);
    let tampered_hash = "9".repeat(64);

    let first_sess: Value = client
        .post(format!("{base_http}/api/monitor/sessions"))
        .json(&json!({
            "username": "player_legit",
            "clientSha256": legit_hash,
            "clientPlatform": "windows-x86_64",
            "clientVersion": "1.5.0",
            "device": { "displays": [{ "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false }] }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first_sess["checksumStatus"], "verified");
    let first_sid = first_sess["sessionId"].as_str().unwrap().to_string();
    let first_tok = first_sess["token"].as_str().unwrap().to_string();
    let first_nonce = first_sess["integrityNonce"].as_str().unwrap().to_string();
    assert!(!first_nonce.is_empty());

    // 3. Second client on SAME platform with tampered binary -> automatic tamper alert!
    let tampered_sess: Value = client
        .post(format!("{base_http}/api/monitor/sessions"))
        .json(&json!({
            "username": "player_tampered",
            "clientSha256": tampered_hash,
            "clientPlatform": "windows-x86_64",
            "clientVersion": "1.5.0",
            "device": { "displays": [{ "width": 1920, "height": 1080, "isPrimary": true, "isInternal": false }] }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tampered_sess["checksumStatus"], "mismatch");
    let tampered_sid = tampered_sess["sessionId"].as_str().unwrap().to_string();

    let alerts: Value = client
        .get(format!("{base_http}/admin/api/alerts"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alerts["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["type"] == "checksum_mismatch" && a["sessionId"] == tampered_sid));

    // 4. Runtime WS dynamic integrityProof verification: valid proof passes, forged proof on heartbeat triggers tamper alert!
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(&base_ws).await.unwrap();
    let valid_proof = compute_integrity_proof(&legit_hash, &first_nonce, &first_sid);
    pub_ws
        .send(Message::Text(
            json!({
                "type": "auth",
                "role": "publisher",
                "sessionId": first_sid,
                "token": first_tok,
                "clientSha256": legit_hash,
                "integrityProof": valid_proof,
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    assert_eq!(ws_next_json(&mut pub_ws).await["type"], "auth_ok");
    let _ = ws_next_json(&mut pub_ws).await; // capture_policy

    // Send forged integrityProof in heartbeat
    pub_ws
        .send(Message::Text(
            json!({
                "type": "heartbeat",
                "clientSha256": legit_hash,
                "integrityProof": "0".repeat(64),
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let _ = ws_next_json(&mut pub_ws).await; // capture_policy

    let detail_after: Value = client
        .get(format!("{base_http}/admin/api/sessions/{first_sid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail_after["session"]["checksumStatus"], "mismatch");
    assert!(detail_after["session"]["risks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "checksum_mismatch" && r["level"] == "high"));

    let _ = pub_ws.close(None).await;
    srv.close().await;
}

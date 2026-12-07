use crate::capture::{capture_live_frame_jpeg, capture_screenshot_jpeg, list_display_rects};
use crate::core::now_ms;
use crate::integrity::{compute_integrity_proof, recompute_current_sha256};
use crate::monitor::{BurstTrigger, ProctorMonitor};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

struct ShotJob {
    session_id: String,
    url: String,
    event_id: Option<String>,
    burst_index: Option<i64>,
    captured_at: i64,
    jpeg: Vec<u8>,
}

pub async fn run_publisher_loop(
    monitor: ProctorMonitor,
    mut burst_rx: mpsc::UnboundedReceiver<BurstTrigger>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut backoff_ms: u64 = 2000;

    loop {
        if *stop_rx.borrow() || !monitor.is_running() {
            break;
        }

        let Some(remote) = monitor.get_remote() else {
            break;
        };
        let ws_url = monitor.get_deployment().websocket_url;

        let connect_res = tokio::select! {
            _ = stop_rx.changed() => break,
            res = tokio_tungstenite::connect_async(&ws_url) => res,
        };

        let ws_stream = match connect_res {
            Ok((stream, _)) => stream,
            Err(e) => {
                monitor.update_telemetry(|t| {
                    t.ws_connected = false;
                    t.live_viewers = 0;
                    t.last_error = format!("WS 连接失败：{e}");
                });
                let delay = backoff_ms;
                backoff_ms = (backoff_ms * 2).min(30_000);
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(delay)) => continue,
                }
            }
        };

        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let integrity = monitor.get_integrity();
        let current_sha = recompute_current_sha256().unwrap_or_else(|| integrity.sha256.clone());
        let auth_proof =
            compute_integrity_proof(&current_sha, &remote.integrity_nonce, &remote.id);
        let auth_msg = json!({
            "type": "auth",
            "role": "publisher",
            "sessionId": remote.id,
            "token": remote.token,
            "clientSha256": current_sha,
            "clientVersion": integrity.version,
            "clientPlatform": integrity.platform(),
            "integrityProof": auth_proof,
        });
        if ws_sink
            .send(Message::Text(auth_msg.to_string().into()))
            .await
            .is_err()
        {
            continue;
        }

        let mut ws_authed = false;
        let mut policy_ready = false;
        let mut interval_secs: u64 = 15;
        let mut switch_interval_secs: u64 = 2;
        let mut switch_count: u64 = 3;

        let mut last_policy_hb = Instant::now();
        let mut next_periodic = Instant::now() + Duration::from_secs(3600);
        let mut burst_remaining: u64 = 0;
        let mut burst_index: i64 = 0;
        let mut burst_event_id: Option<String> = None;
        let mut burst_url = String::new();
        let mut next_burst_at: Option<Instant> = None;

        let mut shot_queue: VecDeque<ShotJob> = VecDeque::new();
        let mut awaiting_ack_seq: Option<i64> = None;
        let mut awaiting_ack_since: Option<Instant> = None;

        let mut viewers: HashSet<String> = HashSet::new();
        let mut last_live_sent = Instant::now() - Duration::from_secs(5);
        let mut selected_display: Option<usize> = None;

        let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(5));
        let mut loop_tick = tokio::time::interval(Duration::from_millis(250));
        let mut last_rehash = Instant::now();
        let mut cached_live_sha = current_sha;

        let auth_deadline = Instant::now() + Duration::from_secs(15);

        loop {
            if *stop_rx.borrow() || !monitor.is_running() {
                let _ = ws_sink.close().await;
                break;
            }

            tokio::select! {
                _ = stop_rx.changed() => {
                    let _ = ws_sink.close().await;
                    break;
                }
                maybe_burst = burst_rx.recv() => {
                    if let Some(trigger) = maybe_burst {
                        if ws_authed && policy_ready && trigger.session_id == remote.id {
                            burst_event_id = Some(trigger.event_id);
                            burst_url = trigger.url;
                            burst_remaining = switch_count;
                            burst_index = 0;
                            next_burst_at = Some(Instant::now());
                        }
                    }
                }
                _ = heartbeat_tick.tick() => {
                    if ws_authed {
                        if last_rehash.elapsed() >= Duration::from_secs(60) {
                            last_rehash = Instant::now();
                            if let Ok(Some(fresh)) = tokio::task::spawn_blocking(recompute_current_sha256).await {
                                cached_live_sha = fresh;
                            }
                        }
                        let hb_proof = compute_integrity_proof(
                            &cached_live_sha,
                            &remote.integrity_nonce,
                            &remote.id,
                        );
                        let hb_msg = json!({
                            "type": "heartbeat",
                            "clientSha256": cached_live_sha,
                            "integrityProof": hb_proof,
                        });
                        if ws_sink
                            .send(Message::Text(hb_msg.to_string().into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                _ = loop_tick.tick() => {
                    let now = Instant::now();
                    if !ws_authed && now >= auth_deadline {
                        monitor.update_telemetry(|t| t.last_error = "WS 认证超时".to_string());
                        break;
                    }
                    if ws_authed && now.duration_since(last_policy_hb) >= Duration::from_secs(15) {
                        monitor.update_telemetry(|t| t.last_error = "WS 心跳超时，正在重连".to_string());
                        break;
                    }
                    if let Some(since) = awaiting_ack_since {
                        if now.duration_since(since) >= Duration::from_secs(15) {
                            monitor.update_telemetry(|t| t.last_error = "截图确认超时，正在重连".to_string());
                            break;
                        }
                    }

                    if ws_authed && policy_ready {
                        // 1. Burst capture (triggered by AI detection) has priority
                        if let Some(due) = next_burst_at {
                            if now >= due && burst_remaining > 0 {
                                if shot_queue.len() < 32 {
                                    let captured_at = now_ms();
                                    let cap_res = tokio::task::spawn_blocking(capture_screenshot_jpeg).await;
                                    if let Ok(Ok((jpeg, _, _))) = cap_res {
                                        shot_queue.push_back(ShotJob {
                                            session_id: remote.id.clone(),
                                            url: burst_url.clone(),
                                            event_id: burst_event_id.clone(),
                                            burst_index: Some(burst_index),
                                            captured_at,
                                            jpeg,
                                        });
                                    }
                                }
                                burst_index += 1;
                                burst_remaining -= 1;
                                if burst_remaining > 0 {
                                    next_burst_at = Some(Instant::now() + Duration::from_secs(switch_interval_secs));
                                } else {
                                    next_burst_at = None;
                                    next_periodic = Instant::now() + Duration::from_secs(interval_secs);
                                }
                            }
                        } else if now >= next_periodic {
                            // 2. Periodic screenshot
                            if shot_queue.len() < 8 {
                                let captured_at = now_ms();
                                let cap_res = tokio::task::spawn_blocking(capture_screenshot_jpeg).await;
                                if let Ok(Ok((jpeg, _, _))) = cap_res {
                                    shot_queue.push_back(ShotJob {
                                        session_id: remote.id.clone(),
                                        url: String::new(),
                                        event_id: None,
                                        burst_index: None,
                                        captured_at,
                                        jpeg,
                                    });
                                }
                            }
                            next_periodic = Instant::now() + Duration::from_secs(interval_secs);
                        }

                        // 3. Pump one queued screenshot at a time
                        if awaiting_ack_seq.is_none() {
                            if let Some(job) = shot_queue.pop_front() {
                                if let Some((seq, fallback_url)) = monitor.allocate_next_shot_seq(&job.session_id) {
                                    let shot_url = if job.url.is_empty() { fallback_url } else { job.url };
                                    let start_msg = json!({
                                        "type": "screenshot_start",
                                        "seq": seq,
                                        "mime": "image/jpeg",
                                        "bytes": job.jpeg.len(),
                                        "url": shot_url,
                                        "eventId": job.event_id,
                                        "burstIndex": job.burst_index,
                                        "capturedAt": job.captured_at,
                                    });
                                    if ws_sink.send(Message::Text(start_msg.to_string().into())).await.is_err() {
                                        break;
                                    }
                                    if ws_sink.send(Message::Binary(job.jpeg.into())).await.is_err() {
                                        break;
                                    }
                                    awaiting_ack_seq = Some(seq);
                                    awaiting_ack_since = Some(Instant::now());
                                }
                            }
                        }

                        // 4. Live screen streaming (~2.5 FPS) ONLY while an admin viewer is watching and no screenshot binary frame is in flight
                        if !viewers.is_empty()
                            && awaiting_ack_seq.is_none()
                            && now.duration_since(last_live_sent) >= Duration::from_millis(400)
                        {
                            last_live_sent = now;
                            let target_disp = selected_display;
                            let cap_res = tokio::task::spawn_blocking(move || {
                                capture_live_frame_jpeg(target_disp)
                            })
                            .await;
                            if let Ok(Ok(jpeg)) = cap_res {
                                let b64 = STANDARD.encode(&jpeg);
                                let frame_msg = json!({
                                    "type": "live_frame",
                                    "data": b64,
                                    "displayIndex": target_disp,
                                    "capturedAt": now_ms(),
                                });
                                if ws_sink.send(Message::Text(frame_msg.to_string().into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
                maybe_msg = ws_source.next() => {
                    let Some(Ok(msg)) = maybe_msg else {
                        break;
                    };
                    match msg {
                        Message::Ping(p) => {
                            let _ = ws_sink.send(Message::Pong(p)).await;
                        }
                        Message::Close(_) => break,
                        Message::Text(txt) => {
                            let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                                continue;
                            };
                            let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            match msg_type {
                                "auth_ok" => {
                                    ws_authed = true;
                                    backoff_ms = 2000;
                                    last_policy_hb = Instant::now();
                                    monitor.update_telemetry(|t| {
                                        t.ws_connected = true;
                                        t.last_error.clear();
                                    });
                                    let _ = ws_sink
                                        .send(Message::Text(json!({ "type": "heartbeat" }).to_string().into()))
                                        .await;
                                    let displays = list_display_rects();
                                    let disp_msg = json!({
                                        "type": "display_list",
                                        "displays": displays,
                                        "selected": selected_display,
                                    });
                                    let _ = ws_sink
                                        .send(Message::Text(disp_msg.to_string().into()))
                                        .await;
                                }
                                "capture_policy" if ws_authed => {
                                    last_policy_hb = Instant::now();
                                    let first = !policy_ready;
                                    policy_ready = true;
                                    if let Some(iv) = val.get("interval").and_then(|v| v.as_u64()) {
                                        if matches!(iv, 5 | 10 | 15 | 30 | 60) {
                                            interval_secs = iv;
                                        }
                                    }
                                    if let Some(si) = val.get("switchInterval").and_then(|v| v.as_u64()) {
                                        if (1..=60).contains(&si) {
                                            switch_interval_secs = si;
                                        }
                                    }
                                    if let Some(sc) = val.get("switchCount").and_then(|v| v.as_u64()) {
                                        if (1..=30).contains(&sc) {
                                            switch_count = sc;
                                        }
                                    }
                                    monitor.update_telemetry(|t| {
                                        t.interval_secs = interval_secs;
                                        t.switch_interval_secs = switch_interval_secs;
                                        t.switch_count = switch_count;
                                    });
                                    if first {
                                        next_periodic = Instant::now() + Duration::from_millis(1200);
                                    }
                                }
                                "screenshot_ack" => {
                                    let seq = val.get("seq").and_then(|v| v.as_i64());
                                    if awaiting_ack_seq == seq {
                                        awaiting_ack_seq = None;
                                        awaiting_ack_since = None;
                                        monitor.update_telemetry(|t| {
                                            t.shot_count += 1;
                                            t.last_shot_at = Some(now_ms());
                                        });
                                    }
                                }
                                "screenshot_error" => {
                                    let seq = val.get("seq").and_then(|v| v.as_i64());
                                    if awaiting_ack_seq == seq {
                                        awaiting_ack_seq = None;
                                        awaiting_ack_since = None;
                                    }
                                    if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
                                        monitor.update_telemetry(|t| t.last_error = err.to_string());
                                    }
                                }
                                "viewer_ready" => {
                                    if let Some(vid) = val.get("viewerId").and_then(|v| v.as_str()) {
                                        viewers.insert(vid.to_string());
                                        monitor.update_telemetry(|t| t.live_viewers = viewers.len());
                                        let displays = list_display_rects();
                                        let disp_msg = json!({
                                            "type": "display_list",
                                            "viewerId": vid,
                                            "displays": displays,
                                            "selected": selected_display,
                                        });
                                        let _ = ws_sink
                                            .send(Message::Text(disp_msg.to_string().into()))
                                            .await;
                                    }
                                }
                                "select_display" => {
                                    let displays = list_display_rects();
                                    let requested = val
                                        .get("displayIndex")
                                        .and_then(|v| v.as_u64())
                                        .map(|u| u as usize);
                                    selected_display = match requested {
                                        Some(i) if i < displays.len() => Some(i),
                                        _ => None,
                                    };
                                    // Trigger immediate live frame refresh on new display
                                    last_live_sent = Instant::now() - Duration::from_secs(5);
                                    let disp_msg = json!({
                                        "type": "display_list",
                                        "displays": displays,
                                        "selected": selected_display,
                                    });
                                    let _ = ws_sink
                                        .send(Message::Text(disp_msg.to_string().into()))
                                        .await;
                                }
                                "viewer_left" => {
                                    if let Some(vid) = val.get("viewerId").and_then(|v| v.as_str()) {
                                        viewers.remove(vid);
                                        monitor.update_telemetry(|t| t.live_viewers = viewers.len());
                                    }
                                }
                                "server_unavailable" => break,
                                "error" => {
                                    if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
                                        monitor.update_telemetry(|t| t.last_error = err.to_string());
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        monitor.update_telemetry(|t| {
            t.ws_connected = false;
            t.live_viewers = 0;
        });

        if *stop_rx.borrow() || !monitor.is_running() {
            break;
        }
        let delay = backoff_ms;
        backoff_ms = (backoff_ms * 2).min(30_000);
        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
        }
    }
}

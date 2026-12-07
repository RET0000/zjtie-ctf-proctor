"use strict";

(() => {
  const statusEl = document.querySelector("#status");
  const videoEl = document.querySelector("#preview");

  let captureState = "awaiting";
  let stream = null;
  let config = null;
  let ws = null;
  let wsAuthed = false;
  let policyReady = false;
  let reconnectTimer = null;
  let reconnectBackoff = 2000;

  let shotQueue = [];
  let pendingPeriodicShot = null;
  let activeShot = null;
  let pendingAck = null;
  let sendingShot = false;
  let burstActive = false;
  let burstTimer = null;
  let periodicTimer = null;
  let nextPeriodicAt = 0;

  let intervalMs = 15000;
  let switchIntervalMs = 2000;
  let switchCount = 3;

  let heartbeatTimer = null;
  let watchdogTimer = null;
  let authTimeoutTimer = null;
  let lastPolicyHeartbeatAt = 0;
  let activeConnectionKey = "";
  let signalingChain = Promise.resolve();
  let shotCount = 0;

  const HEARTBEAT_TIMEOUT_MS = 15000;
  const peers = new Map(); // viewerId -> { peer, ice, retry }

  function setStatus(text) {
    if (statusEl) statusEl.textContent = text;
  }

  function pushTelemetry() {
    window.captureBridge.sendTelemetry({
      wsConnected: Boolean(ws && ws.readyState === WebSocket.OPEN && wsAuthed),
      shotCount,
      lastShotAt: shotCount > 0 ? Date.now() : null,
      liveViewers: peers.size,
    });
  }

  function withTimeout(promise, label, ms = 8000) {
    let timer;
    return Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(label + "超时")), ms);
      }),
    ]).finally(() => clearTimeout(timer));
  }

  async function encodeFrameJpeg(video) {
    const canvas = document.createElement("canvas");
    const vw = video.videoWidth;
    const vh = video.videoHeight;
    if (!vw || !vh) {
      throw new Error("视频帧尺寸无效");
    }
    const scale = Math.min(1, Math.sqrt(2073600 / (vw * vh)));
    canvas.width = Math.max(1, Math.round(vw * scale));
    canvas.height = Math.max(1, Math.round(vh * scale));
    const ctx = canvas.getContext("2d");
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.72));
    if (!blob || !blob.size || blob.size > 4194304) {
      throw new Error("截图编码失败或大小超限");
    }
    return blob.arrayBuffer();
  }

  function createShotTask({ eventId, burstIndex, sessionId, url } = {}) {
    const capturedAt = Date.now();
    return {
      bytesPromise: withTimeout(encodeFrameJpeg(videoEl), "截图编码").catch((err) => {
        console.warn("[浙江经济职业技术学院][screenshot]", err.message);
        return null;
      }),
      capturedAt,
      eventId,
      burstIndex,
      sessionId: sessionId || config?.remote?.id,
      url: url !== undefined ? url : (config?.url || ""),
      canceled: false,
    };
  }

  async function pumpShotQueue() {
    if (!wsAuthed || !policyReady || sendingShot || !ws || ws.readyState !== WebSocket.OPEN) {
      return;
    }
    const currentSessionId = config?.remote?.id;
    if (!currentSessionId) return;

    while (shotQueue[0]?.sessionId && shotQueue[0].sessionId !== currentSessionId) {
      shotQueue.shift();
    }
    if (pendingPeriodicShot?.sessionId && pendingPeriodicShot.sessionId !== currentSessionId) {
      pendingPeriodicShot = null;
    }

    const task = shotQueue[0] || pendingPeriodicShot;
    if (!task) return;
    if (task === pendingPeriodicShot) pendingPeriodicShot = null;

    const socket = ws;
    task.sessionId ||= currentSessionId;
    sendingShot = true;
    activeShot = task;

    try {
      const buf = await task.bytesPromise;
      if (buf) {
        if (task.canceled || socket !== ws || !policyReady) {
          throw new Error("截图上传已暂停");
        }
        if (task.seq === undefined) {
          const alloc = await withTimeout(
            window.captureBridge.allocateNextShot(task.sessionId),
            "截图序号分配"
          );
          if (!alloc?.ok) {
            throw new Error("截图会话未就绪");
          }
          task.seq = alloc.seq;
          if (!task.url && alloc.url) task.url = alloc.url;
        }
        if (task.canceled || socket !== ws || !policyReady || socket.readyState !== WebSocket.OPEN) {
          throw new Error("截图上传已暂停");
        }

        const seq = task.seq;
        const ackPromise = new Promise((resolve, reject) => {
          const ackTimeout = setTimeout(() => {
            dropSocketAndReconnect(socket);
          }, 15000);
          pendingAck = {
            seq,
            finish: (err) => {
              clearTimeout(ackTimeout);
              pendingAck = null;
              if (err) reject(err);
              else resolve();
            },
          };
        });
        ackPromise.catch(() => {});

        try {
          socket.send(
            JSON.stringify({
              type: "screenshot_start",
              seq,
              mime: "image/jpeg",
              bytes: buf.byteLength,
              url: task.url,
              eventId: task.eventId,
              burstIndex: task.burstIndex,
              capturedAt: task.capturedAt,
            })
          );
          socket.send(buf);
          await ackPromise;
        } catch (err) {
          pendingAck?.finish(err);
          throw err;
        }

        shotCount += 1;
        pushTelemetry();
        console.info("[浙江经济职业技术学院][screenshot] 保存成功", {
          seq,
          bytes: buf.byteLength,
          eventId: task.eventId || null,
        });
      }
    } catch (err) {
      console.warn("[浙江经济职业技术学院][screenshot]", err.message);
    } finally {
      if (shotQueue[0] === task) shotQueue.shift();
      activeShot = null;
      sendingShot = false;
      pumpShotQueue();
    }
  }

  function schedulePeriodicShot() {
    clearTimeout(periodicTimer);
    if (burstActive || !wsAuthed || !policyReady || !stream?.active) return;

    const delay = Math.max(0, nextPeriodicAt - Date.now());
    periodicTimer = setTimeout(() => {
      if (!burstActive && policyReady && ws?.readyState === WebSocket.OPEN && stream?.active) {
        if (videoEl.readyState >= 2) {
          pendingPeriodicShot = createShotTask();
          pumpShotQueue();
        }
        nextPeriodicAt = Date.now() + intervalMs;
        schedulePeriodicShot();
      }
    }, delay);
  }

  function closePeer(viewerId) {
    const entry = peers.get(viewerId);
    peers.delete(viewerId);
    if (entry) {
      clearTimeout(entry.retry);
      try {
        entry.peer.close();
      } catch {
        // ignore
      }
    }
    pushTelemetry();
  }

  function sendWsJson(socket, msg) {
    if (socket !== ws || !socket || socket.readyState !== WebSocket.OPEN) return false;
    try {
      socket.send(JSON.stringify(msg));
      return true;
    } catch {
      return false;
    }
  }

  function resetSocketState() {
    if (activeShot) activeShot.canceled = true;
    if (pendingPeriodicShot) pendingPeriodicShot.canceled = true;
    for (const item of shotQueue) item.canceled = true;
    shotQueue.length = 0;
    pendingPeriodicShot = null;
    nextPeriodicAt = 0;
    clearTimeout(burstTimer);
    burstActive = false;
    policyReady = false;
    lastPolicyHeartbeatAt = 0;
    pendingAck?.finish(new Error("截图上传连接断开"));
    clearInterval(heartbeatTimer);
    clearInterval(watchdogTimer);
    clearTimeout(authTimeoutTimer);
    clearTimeout(periodicTimer);
    for (const viewerId of [...peers.keys()]) {
      closePeer(viewerId);
    }
    const prev = ws;
    ws = null;
    wsAuthed = false;
    activeConnectionKey = "";
    try {
      prev?.close();
    } catch {
      // ignore
    }
    pushTelemetry();
  }

  function scheduleReconnect() {
    if (!stream?.active) return;
    clearTimeout(reconnectTimer);
    const delay = reconnectBackoff;
    reconnectBackoff = Math.min(30000, reconnectBackoff * 2);
    reconnectTimer = setTimeout(ensureWsConnection, delay);
  }

  function dropSocketAndReconnect(socket) {
    if (socket === ws) {
      resetSocketState();
      scheduleReconnect();
    }
  }

  async function createOfferForViewer(socket, viewerId) {
    if (!viewerId || socket !== ws || !wsAuthed || !stream?.active) return;
    closePeer(viewerId);

    const pc = new RTCPeerConnection({
      iceServers: config?.iceServers || [{ urls: "stun:stun.l.google.com:19302" }],
    });
    const entry = { peer: pc, ice: [], retry: null };
    peers.set(viewerId, entry);
    pushTelemetry();

    const isCurrent = () => peers.get(viewerId) === entry && socket === ws;

    stream.getTracks().forEach((track) => pc.addTrack(track, stream));

    pc.onicecandidate = (ev) => {
      if (isCurrent() && ev.candidate) {
        sendWsJson(socket, { type: "ice", viewerId, candidate: ev.candidate });
      }
    };

    pc.onconnectionstatechange = () => {
      if (!isCurrent()) return;
      if (pc.connectionState === "connected") {
        clearTimeout(entry.retry);
      } else if (["failed", "disconnected"].includes(pc.connectionState)) {
        clearTimeout(entry.retry);
        entry.retry = setTimeout(() => {
          if (isCurrent()) {
            createOfferForViewer(socket, viewerId).catch((err) =>
              console.warn("[浙江经济职业技术学院][webrtc]", err.message)
            );
          }
        }, 3000);
      }
    };

    const offer = await pc.createOffer();
    if (!isCurrent()) return;
    await pc.setLocalDescription(offer);
    if (!isCurrent()) return;
    sendWsJson(socket, { type: "offer", viewerId, sdp: pc.localDescription });
  }

  function ensureWsConnection() {
    if (captureState !== "active" || !stream?.active || !config?.remote?.id || !config?.websocketUrl) {
      return;
    }
    const connKey = JSON.stringify([config.websocketUrl, config.remote.id, config.remote.token]);
    if (
      activeConnectionKey === connKey &&
      ws &&
      [WebSocket.CONNECTING, WebSocket.OPEN].includes(ws.readyState)
    ) {
      return;
    }

    resetSocketState();
    clearTimeout(reconnectTimer);
    activeConnectionKey = connKey;

    const socket = new WebSocket(config.websocketUrl);
    ws = socket;

    authTimeoutTimer = setTimeout(() => {
      if (ws === socket && !wsAuthed) {
        resetSocketState();
        scheduleReconnect();
      }
    }, 15000);

    socket.onopen = () => {
      sendWsJson(socket, {
        type: "auth",
        role: "publisher",
        sessionId: config.remote.id,
        token: config.remote.token,
      });
    };

    socket.onmessage = (ev) => {
      if (socket !== ws) return;
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }

      if (msg.type === "screenshot_ack" || msg.type === "screenshot_error") {
        if (pendingAck && pendingAck.seq === Number(msg.seq)) {
          pendingAck.finish(
            msg.type === "screenshot_error" ? new Error(msg.error || "截图保存失败") : undefined
          );
        }
        return;
      }

      if (msg.type === "server_unavailable") {
        dropSocketAndReconnect(socket);
        return;
      }

      if (msg.type === "auth_ok") {
        wsAuthed = true;
        reconnectBackoff = 2000;
        clearTimeout(authTimeoutTimer);
        lastPolicyHeartbeatAt = Date.now();
        pushTelemetry();

        const sendBeat = () => {
          if (!sendWsJson(socket, { type: "heartbeat" })) {
            dropSocketAndReconnect(socket);
          }
        };
        sendBeat();
        heartbeatTimer = setInterval(sendBeat, 5000);
        watchdogTimer = setInterval(() => {
          if (Date.now() - lastPolicyHeartbeatAt >= HEARTBEAT_TIMEOUT_MS) {
            dropSocketAndReconnect(socket);
          }
        }, 1000);
        return;
      }

      if (msg.type === "capture_policy" && wsAuthed) {
        lastPolicyHeartbeatAt = Date.now();
        const firstPolicy = !policyReady;
        policyReady = true;

        const nextIntervalMs =
          1000 * ([5, 10, 15, 30, 60].includes(Number(msg.interval)) ? Number(msg.interval) : 15);
        switchIntervalMs =
          Number.isInteger(msg.switchInterval) && msg.switchInterval >= 1 && msg.switchInterval <= 60
            ? 1000 * msg.switchInterval
            : 2000;
        switchCount =
          Number.isInteger(msg.switchCount) && msg.switchCount >= 1 && msg.switchCount <= 30
            ? msg.switchCount
            : 3;

        if (!nextPeriodicAt) {
          // Take an initial screenshot quickly (after 1.5s) so admin sees live thumbnail right away
          nextPeriodicAt = firstPolicy ? Date.now() + 1500 : Date.now() + nextIntervalMs;
        } else if (intervalMs && intervalMs !== nextIntervalMs) {
          nextPeriodicAt += nextIntervalMs - intervalMs;
        }
        intervalMs = nextIntervalMs;
        schedulePeriodicShot();
        pumpShotQueue();
        return;
      }

      signalingChain = signalingChain
        .then(async () => {
          if (socket !== ws) return;
          if (msg.type === "viewer_ready") {
            await createOfferForViewer(socket, msg.viewerId);
            return;
          }
          if (msg.type === "viewer_left") {
            closePeer(msg.viewerId);
            return;
          }
          const entry = peers.get(msg.viewerId);
          const pc = entry?.peer;
          if (msg.type === "answer" && pc && pc.signalingState === "have-local-offer") {
            await pc.setRemoteDescription(msg.sdp);
            for (const cand of entry.ice.splice(0)) {
              if (peers.get(msg.viewerId) === entry) {
                await pc.addIceCandidate(cand);
              }
            }
          } else if (msg.type === "ice" && msg.candidate && pc) {
            if (pc.remoteDescription) {
              await pc.addIceCandidate(msg.candidate);
            } else {
              entry.ice.push(msg.candidate);
            }
          } else if (msg.type === "error") {
            console.warn("[浙江经济职业技术学院][signaling]", msg.error || "信令错误");
          }
        })
        .catch((err) => {
          console.warn("[浙江经济职业技术学院][signaling]", err.message);
        });
    };

    socket.onclose = () => {
      if (socket === ws) {
        resetSocketState();
        scheduleReconnect();
      }
    };

    socket.onerror = () => {
      // onclose handles reconnect
    };
  }

  async function stopCapture(reason = "共享已停止") {
    captureState = "stopped";
    const s = stream;
    stream = null;
    if (s) {
      s.getTracks().forEach((t) => t.stop());
    }
    videoEl.srcObject = null;
    clearTimeout(reconnectTimer);
    resetSocketState();
    await window.captureBridge.reportStatus("stopped", reason).catch(() => {});
    setStatus(reason);
  }

  async function beginCapture() {
    try {
      setStatus("正在开启整屏共享…");
      captureState = "selecting";

      const media = await navigator.mediaDevices.getDisplayMedia({
        audio: false,
        video: {
          frameRate: { ideal: 15, max: 20 },
        },
      });

      const track = media.getVideoTracks()[0];
      if (!track || track.readyState !== "live") {
        media.getTracks().forEach((t) => t.stop());
        throw new Error("屏幕采集轨道未建立");
      }

      stream = media;
      track.addEventListener("ended", () => stopCapture("系统屏幕共享已停止"), { once: true });

      videoEl.srcObject = stream;
      await withTimeout(videoEl.play(), "屏幕画面加载");
      if (!stream?.active || track.readyState !== "live") {
        throw new Error("系统屏幕共享已停止");
      }

      config = await window.captureBridge.getConfig();
      captureState = "active";
      const res = await window.captureBridge.reportStatus("active", "");
      if (res?.config) {
        config = { ...config, ...res.config };
      }

      setStatus("整屏实时监控中");
      ensureWsConnection();
      return { ok: true };
    } catch (err) {
      if (captureState !== "stopped") {
        captureState = "failed";
        if (stream) {
          stream.getTracks().forEach((t) => t.stop());
          stream = null;
        }
        await window.captureBridge.reportStatus("failed", err.message).catch(() => {});
      }
      setStatus("采集失败：" + err.message);
      return { ok: false, error: err.message };
    }
  }

  window.captureBridge.onConfig((nextCfg) => {
    config = { ...(config || {}), ...(nextCfg || {}) };
    if (config.remote?.id) {
      ensureWsConnection();
    } else {
      clearTimeout(reconnectTimer);
      if (ws) resetSocketState();
    }
  });

  window.captureBridge.onSwitchShot((payload) => {
    if (captureState !== "active" || !stream?.active || videoEl.readyState < 2) return;
    if (!policyReady || !wsAuthed || !ws || ws.readyState !== WebSocket.OPEN) return;
    if (shotQueue.length >= 32) return;
    if (payload?.sessionId && payload.sessionId !== config?.remote?.id) return;

    clearTimeout(burstTimer);
    burstActive = true;
    clearTimeout(periodicTimer);
    if (activeShot && activeShot.burstIndex === undefined && !pendingAck) {
      activeShot.canceled = true;
    }
    pendingPeriodicShot = null;

    const stepInterval = switchIntervalMs;
    const totalCount = switchCount;

    const runBurst = (idx) => {
      if (!burstActive || !policyReady || !ws || ws.readyState !== WebSocket.OPEN || !stream?.active) {
        burstActive = false;
        return;
      }
      if (videoEl.readyState >= 2 && shotQueue.length < 32) {
        shotQueue.push(createShotTask({ ...payload, burstIndex: idx }));
        pumpShotQueue();
      }
      if (idx + 1 >= totalCount) {
        burstActive = false;
        nextPeriodicAt = Date.now() + intervalMs;
        schedulePeriodicShot();
      } else {
        burstTimer = setTimeout(() => runBurst(idx + 1), stepInterval);
      }
    };
    runBurst(0);
  });

  window.captureBridge.onStop((payload) => {
    stopCapture(payload?.reason || "共享已停止");
  });

  window.__captureController = {
    begin: beginCapture,
    stop: stopCapture,
  };
})();

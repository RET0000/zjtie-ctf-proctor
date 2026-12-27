import { adminPrefs, apiFetch, updateAdminPrefs } from "./api.js";
import { isLightboxOpen } from "./lightbox.js";
import { createElement, isModalOpen, isTypingTarget } from "./ui.js";

const LIVE_QUALITY_DEFS = [
  { key: "sd", label: "流畅 720p" },
  { key: "hd", label: "高清 1080p" },
  { key: "uhd", label: "超清原画" },
];

function sendLiveQuality(liveCtx, quality) {
  if (liveCtx.viewerSocket?.readyState === WebSocket.OPEN) {
    liveCtx.viewerSocket.send(JSON.stringify({ type: "set_live_quality", quality }));
  }
}

function buildLiveQualityToggle(liveCtx) {
  const btnMap = new Map();
  const wrap = createElement("div", { class: "view-toggle" });
  const syncActive = () => {
    for (const [key, btn] of btnMap.entries()) {
      btn.classList.toggle("active", key === liveCtx.liveQuality);
    }
  };
  for (const def of LIVE_QUALITY_DEFS) {
    const btn = createElement("button", {
      type: "button",
      class: def.key === liveCtx.liveQuality ? "active" : "",
      text: def.label,
      onclick: () => {
        liveCtx.liveQuality = def.key;
        updateAdminPrefs({ liveQuality: def.key });
        syncActive();
        sendLiveQuality(liveCtx, def.key);
      },
    });
    btnMap.set(def.key, btn);
    wrap.appendChild(btn);
  }
  liveCtx.syncQualityUi = syncActive;
  return wrap;
}

function buildInitialDisplays(device) {
  if (!Array.isArray(device.displays)) return [];
  return device.displays.map((display, idx) => ({
    index: idx,
    width: display.width,
    height: display.height,
    isPrimary: Boolean(display.isPrimary),
    label: `屏幕 ${idx + 1}${display.isPrimary ? " (主)" : ""} ${display.width}×${display.height}`,
  }));
}

function renderDisplaySwitcherBar(container, displays, selectedIdx, onSelect) {
  container.replaceChildren(
    createElement("button", {
      type: "button",
      class: `display-btn${selectedIdx === null ? " active" : ""}`,
      text: "全部屏幕",
      onclick: () => onSelect(null),
    })
  );
  for (const display of displays) {
    const idx = Number(display.index);
    const label = display.label || `屏幕 ${idx + 1}${display.isPrimary ? " (主)" : ""} ${display.width || ""}×${display.height || ""}`;
    container.appendChild(
      createElement("button", {
        type: "button",
        class: `display-btn${selectedIdx === idx ? " active" : ""}`,
        text: label,
        onclick: () => onSelect(idx),
      })
    );
  }
}

export function updateLiveMetricsUi(liveCtx) {
  if (!liveCtx.hasReceivedFrame || !liveCtx.lastFrameAt) {
    liveCtx.videoMetricsEl.hidden = true;
    liveCtx.videoBox.classList.remove("stalled");
    return;
  }
  const now = Date.now();
  while (liveCtx.frameTimestamps.length > 0 && now - liveCtx.frameTimestamps[0] > 4000) {
    liveCtx.frameTimestamps.shift();
  }
  const lagSec = Math.max(0, (now - liveCtx.lastFrameAt) / 1000);
  // N samples cover N-1 frame intervals. A timer tick between arrivals must
  // not change the measured arrival rate of a steady 2 fps stream.
  const samples = liveCtx.frameTimestamps;
  const span = samples.at(-1) - samples[0];
  const fps = span > 0 ? (samples.length - 1) * 1000 / span : 0;
  const isStalled = liveCtx.sessionStatus !== "ended" && lagSec > 5;
  const resPrefix = liveCtx.frameWidth > 0 && liveCtx.frameHeight > 0
    ? `${liveCtx.frameWidth}×${liveCtx.frameHeight} · `
    : "";
  liveCtx.videoMetricsEl.hidden = false;
  liveCtx.videoMetricsEl.classList.toggle("stalled", isStalled);
  liveCtx.videoBox.classList.toggle("stalled", isStalled);
  liveCtx.videoMetricsEl.textContent = isStalled
    ? `⚠ 画面卡顿 · ${lagSec.toFixed(1)}s 无新帧`
    : `${resPrefix}${fps.toFixed(1)} fps · ${lagSec.toFixed(1)}s 前`;
}

function recordLiveFrame(liveCtx) {
  const now = Date.now();
  liveCtx.lastFrameAt = now;
  liveCtx.hasReceivedFrame = true;
  liveCtx.reconnectAttempt = 0;
  liveCtx.frameTimestamps.push(now);
  updateLiveMetricsUi(liveCtx);
}

function trackWebRtcVideoFrames(liveCtx) {
  const videoEl = liveCtx.videoEl;
  const captureVideoDims = () => {
    if (videoEl.videoWidth > 0 && videoEl.videoHeight > 0) {
      liveCtx.frameWidth = videoEl.videoWidth;
      liveCtx.frameHeight = videoEl.videoHeight;
    }
  };
  if (typeof videoEl.requestVideoFrameCallback === "function") {
    const onFrame = () => {
      if (liveCtx.closed || videoEl.hidden || !videoEl.srcObject) return;
      captureVideoDims();
      recordLiveFrame(liveCtx);
      videoEl.requestVideoFrameCallback(onFrame);
    };
    videoEl.requestVideoFrameCallback(onFrame);
  } else {
    videoEl.ontimeupdate = () => {
      if (!liveCtx.closed && !videoEl.hidden && videoEl.srcObject) {
        captureVideoDims();
        recordLiveFrame(liveCtx);
      }
    };
  }
}

export function cancelLiveReconnect(liveCtx) {
  if (liveCtx.reconnectTimer) {
    clearTimeout(liveCtx.reconnectTimer);
    liveCtx.reconnectTimer = null;
  }
}

function scheduleLiveReconnect(liveCtx, reasonText) {
  if (liveCtx.closed || liveCtx.sessionStatus === "ended" || liveCtx.reconnectTimer) return;
  const delayMs = Math.min(10000, 2000 * Math.pow(2, liveCtx.reconnectAttempt));
  liveCtx.reconnectAttempt += 1;
  liveCtx.videoStatus.textContent = `${reasonText}，${Math.round(delayMs / 1000)}s 后自动重连…`;
  liveCtx.reconnectTimer = setTimeout(() => {
    liveCtx.reconnectTimer = null;
    if (!liveCtx.closed && liveCtx.sessionStatus !== "ended") {
      connectViewerLiveStream(liveCtx, liveCtx.sessionId, liveCtx.meta, false);
    }
  }, delayMs);
}

function createViewerPeerConnection(liveCtx) {
  if (liveCtx.peerConnection) return liveCtx.peerConnection;
  const peer = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
  peer.ontrack = (trackEvent) => {
    liveCtx.liveImgEl.hidden = true;
    liveCtx.videoEl.hidden = false;
    liveCtx.videoEl.srcObject =
      trackEvent.streams && trackEvent.streams[0] ? trackEvent.streams[0] : new MediaStream([trackEvent.track]);
    liveCtx.videoStatus.textContent = "实时屏幕画面连接中";
    trackWebRtcVideoFrames(liveCtx);
  };
  peer.onicecandidate = (iceEvent) => {
    if (iceEvent.candidate && liveCtx.viewerSocket?.readyState === WebSocket.OPEN) {
      liveCtx.viewerSocket.send(JSON.stringify({ type: "ice", candidate: iceEvent.candidate }));
    }
  };
  peer.onconnectionstatechange = () => {
    if (!liveCtx.peerConnection) return;
    if (liveCtx.peerConnection.connectionState === "connected") {
      liveCtx.reconnectAttempt = 0;
      liveCtx.videoStatus.textContent = "实时直播中";
    } else if (["failed", "disconnected"].includes(liveCtx.peerConnection.connectionState)) {
      liveCtx.videoStatus.textContent = "画面连接断开";
    }
  };
  liveCtx.peerConnection = peer;
  return peer;
}

function revokeLiveObjectUrl(liveCtx) {
  if (liveCtx.liveObjectUrl) {
    try { URL.revokeObjectURL(liveCtx.liveObjectUrl); } catch {}
    liveCtx.liveObjectUrl = null;
  }
}

function updateLiveFrameStatus(liveCtx, displayIndex, modeLabel) {
  const dispLabel = typeof displayIndex === "number"
    ? liveCtx.availableDisplays.find((d) => Number(d.index) === displayIndex)?.label || `屏幕 ${displayIndex + 1}`
    : "全部屏幕";
  liveCtx.videoStatus.textContent = `实时直播中 (${modeLabel} · ${dispLabel})`;
}

function parseBinaryLiveFrame(buffer) {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength <= 16) return null;
  const view = new DataView(buffer);
  const magic = String.fromCharCode(view.getUint8(0), view.getUint8(1), view.getUint8(2), view.getUint8(3));
  if (magic !== "LVF1") return null;
  const rawDisplay = view.getInt16(4, false);
  const displayIndex = rawDisplay < 0 ? null : rawDisplay;
  const jpegBlob = new Blob([new Uint8Array(buffer, 16)], { type: "image/jpeg" });
  return { displayIndex, jpegBlob };
}

function renderBinaryLiveFrame(liveCtx, arrayBuffer) {
  const parsed = parseBinaryLiveFrame(arrayBuffer);
  if (!parsed) return;
  liveCtx.videoEl.hidden = true;
  liveCtx.liveImgEl.hidden = false;
  const prevUrl = liveCtx.liveObjectUrl;
  const nextUrl = URL.createObjectURL(parsed.jpegBlob);
  liveCtx.liveObjectUrl = nextUrl;
  liveCtx.liveImgEl.src = nextUrl;
  if (prevUrl) {
    try { URL.revokeObjectURL(prevUrl); } catch {}
  }
  recordLiveFrame(liveCtx);
  updateLiveFrameStatus(liveCtx, parsed.displayIndex, "二进制直推");
}

async function handleViewerSignalingMessage(liveCtx, msg, pendingIce) {
  if (msg.type === "auth_ok") {
    liveCtx.reconnectAttempt = 0;
    liveCtx.videoStatus.textContent = "等待考生端推流…";
    sendLiveQuality(liveCtx, liveCtx.liveQuality);
  } else if (msg.type === "publisher_offline") {
    liveCtx.videoStatus.textContent = "考生端当前离线";
  } else if (msg.type === "publisher_online") {
    liveCtx.videoStatus.textContent = "考生端已上线，等待画面…";
  } else if (msg.type === "display_list" && Array.isArray(msg.displays)) {
    liveCtx.availableDisplays = msg.displays;
    liveCtx.selectedDisplayIndex = typeof msg.selected === "number" ? msg.selected : null;
    liveCtx.renderDisplaySwitcher();
  } else if (msg.type === "live_frame" && typeof msg.data === "string") {
    revokeLiveObjectUrl(liveCtx);
    liveCtx.videoEl.hidden = true;
    liveCtx.liveImgEl.hidden = false;
    liveCtx.liveImgEl.src = `data:image/jpeg;base64,${msg.data}`;
    recordLiveFrame(liveCtx);
    updateLiveFrameStatus(liveCtx, msg.displayIndex, "直推");
  } else if (msg.type === "offer" && msg.sdp) {
    const peer = createViewerPeerConnection(liveCtx);
    await peer.setRemoteDescription(new RTCSessionDescription(msg.sdp));
    for (const candidate of pendingIce.splice(0)) await peer.addIceCandidate(new RTCIceCandidate(candidate)).catch(() => {});
    const answer = await peer.createAnswer();
    await peer.setLocalDescription(answer);
    liveCtx.viewerSocket.send(JSON.stringify({ type: "answer", sdp: peer.localDescription }));
  } else if (msg.type === "ice" && msg.candidate) {
    const peer = createViewerPeerConnection(liveCtx);
    if (peer.remoteDescription) await peer.addIceCandidate(new RTCIceCandidate(msg.candidate)).catch(() => {});
    else pendingIce.push(msg.candidate);
  } else if (msg.type === "error") {
    liveCtx.videoStatus.textContent = msg.error || "连接异常";
  }
}

function buildViewerWsUrl(meta) {
  const wsProto = location.protocol === "https:" ? "wss" : "ws";
  const wsPath = typeof meta?.wsPath === "string" ? meta.wsPath.trim() : "";
  if (wsPath.startsWith("/")) {
    return `${wsProto}://${location.host}${wsPath}`;
  }
  const fallbackPort = meta?.wsPort || 8788;
  return `${wsProto}://${location.hostname}:${fallbackPort}`;
}

export function resetViewerConnection(liveCtx) {
  cancelLiveReconnect(liveCtx);
  liveCtx.connectionGeneration++;
  liveCtx.frameTimestamps.length = 0;
  liveCtx.lastFrameAt = 0;
  liveCtx.hasReceivedFrame = false;
  liveCtx.frameWidth = liveCtx.frameHeight = 0;
  updateLiveMetricsUi(liveCtx);
  const oldSocket = liveCtx.viewerSocket;
  liveCtx.viewerSocket = null;
  try { liveCtx.peerConnection?.close(); } catch {}
  try { oldSocket?.close(); } catch {}
  liveCtx.peerConnection = null;
  liveCtx.videoEl.srcObject = null;
  liveCtx.videoEl.hidden = false;
  liveCtx.liveImgEl.hidden = true;
  revokeLiveObjectUrl(liveCtx);
  liveCtx.liveImgEl.removeAttribute("src");
}

function bindViewerSocketHandlers(liveCtx, viewerSocket, sessionId, ticket) {
  const pendingIce = [];
  viewerSocket.onopen = () => {
    if (liveCtx.closed || liveCtx.viewerSocket !== viewerSocket) return;
    viewerSocket.send(JSON.stringify({
      type: "auth", role: "viewer", sessionId, ticket, capabilities: ["binary_live_frame"],
    }));
  };
  viewerSocket.onmessage = async (wsEvent) => {
    if (liveCtx.closed || liveCtx.viewerSocket !== viewerSocket) return;
    if (wsEvent.data instanceof ArrayBuffer) { renderBinaryLiveFrame(liveCtx, wsEvent.data); return; }
    if (wsEvent.data instanceof Blob) {
      const buffer = await wsEvent.data.arrayBuffer();
      if (!liveCtx.closed && liveCtx.viewerSocket === viewerSocket) renderBinaryLiveFrame(liveCtx, buffer);
      return;
    }
    if (typeof wsEvent.data !== "string") return;
    try { await handleViewerSignalingMessage(liveCtx, JSON.parse(wsEvent.data), pendingIce); } catch {}
  };
  viewerSocket.onclose = () => {
    if (liveCtx.viewerSocket !== viewerSocket) return;
    liveCtx.viewerSocket = null;
    revokeLiveObjectUrl(liveCtx);
    if (liveCtx.closed) return;
    if (liveCtx.sessionStatus === "ended") liveCtx.videoStatus.textContent = "考试会话已结束";
    else scheduleLiveReconnect(liveCtx, "实时连接已断开");
  };
}

export async function connectViewerLiveStream(liveCtx, sessionId, meta, manualReset = false) {
  if (liveCtx.closed) return;
  if (manualReset) liveCtx.reconnectAttempt = 0;
  liveCtx.sessionId = sessionId;
  liveCtx.meta = meta;
  resetViewerConnection(liveCtx);
  const generation = liveCtx.connectionGeneration;
  const obsolete = () => liveCtx.closed || generation !== liveCtx.connectionGeneration;
  liveCtx.videoStatus.textContent = "正在申请观看票据…";
  try {
    const { ticket } = await apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}/viewer-ticket`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
    });
    if (obsolete()) return;
    const viewerSocket = new WebSocket(buildViewerWsUrl(meta));
    viewerSocket.binaryType = "arraybuffer";
    liveCtx.viewerSocket = viewerSocket;
    bindViewerSocketHandlers(liveCtx, viewerSocket, sessionId, ticket);
  } catch (err) {
    if (obsolete() || err.message === "未登录") return;
    scheduleLiveReconnect(liveCtx, err.message || "无法连接直播");
  }
}

function toggleLiveFullscreen(videoBox) {
  if (document.fullscreenElement === videoBox) {
    document.exitFullscreen?.().catch(() => {});
  } else {
    videoBox.requestFullscreen?.().catch(() => {});
  }
}

export function bindDetailFullscreenHotkeys(liveCtx) {
  const onFullscreenChange = () => {
    liveCtx.fullscreenBtn.textContent = document.fullscreenElement === liveCtx.videoBox ? "退出全屏 (F)" : "全屏观看 (F)";
  };
  const onDetailKeydown = (evt) => {
    if (evt.ctrlKey || evt.metaKey || evt.altKey || isLightboxOpen() || isModalOpen() || isTypingTarget(evt.target)) return;
    if (evt.key === "f" || evt.key === "F") {
      evt.preventDefault();
      toggleLiveFullscreen(liveCtx.videoBox);
    }
  };
  document.addEventListener("fullscreenchange", onFullscreenChange);
  window.addEventListener("keydown", onDetailKeydown);
  return () => {
    document.removeEventListener("fullscreenchange", onFullscreenChange);
    window.removeEventListener("keydown", onDetailKeydown);
  };
}

function attachLiveMediaListeners(liveCtx, displaySwitcherEl) {
  liveCtx.renderDisplaySwitcher = () => {
    renderDisplaySwitcherBar(displaySwitcherEl, liveCtx.availableDisplays, liveCtx.selectedDisplayIndex, (idx) => {
      liveCtx.selectedDisplayIndex = idx;
      liveCtx.renderDisplaySwitcher();
      if (liveCtx.viewerSocket?.readyState === WebSocket.OPEN) {
        liveCtx.viewerSocket.send(JSON.stringify({ type: "select_display", displayIndex: idx }));
        liveCtx.videoStatus.textContent = idx === null ? "正在切换到全部屏幕…" : `正在切换到屏幕 ${idx + 1}…`;
      }
    });
  };
  liveCtx.liveImgEl.addEventListener("load", () => {
    if (liveCtx.liveImgEl.naturalWidth > 0 && liveCtx.liveImgEl.naturalHeight > 0) {
      liveCtx.frameWidth = liveCtx.liveImgEl.naturalWidth;
      liveCtx.frameHeight = liveCtx.liveImgEl.naturalHeight;
      updateLiveMetricsUi(liveCtx);
    }
  });
  liveCtx.renderDisplaySwitcher();
}

export function createDetailLiveContext(session, device, reconnectBtn) {
  const videoEl = createElement("video", { autoplay: "", muted: "", playsinline: "" });
  const liveImgEl = createElement("img", { alt: "实时屏幕画面", hidden: "" });
  const videoStatus = createElement("div", { class: "video-status", text: "准备连接实时画面…" });
  const videoMetricsEl = createElement("div", { class: "video-metrics", hidden: "" });
  const displaySwitcherEl = createElement("div", { class: "display-switcher" });
  const videoBox = createElement("div", { class: "video-box" }, [videoEl, liveImgEl, videoStatus, videoMetricsEl]);
  const fullscreenBtn = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "全屏观看 (F)",
    onclick: () => toggleLiveFullscreen(videoBox),
  });
  const savedQuality = ["sd", "hd", "uhd"].includes(adminPrefs.liveQuality) ? adminPrefs.liveQuality : "hd";
  const liveCtx = {
    closed: false, sessionId: session.id, sessionStatus: session.status, meta: null,
    peerConnection: null, viewerSocket: null, liveObjectUrl: null, connectionGeneration: 0,
    reconnectAttempt: 0, reconnectTimer: null, frameTimestamps: [], lastFrameAt: 0, hasReceivedFrame: false,
    frameWidth: 0, frameHeight: 0, liveQuality: savedQuality,
    videoEl, liveImgEl, videoStatus, videoMetricsEl, videoBox, fullscreenBtn,
    availableDisplays: buildInitialDisplays(device), selectedDisplayIndex: null,
  };
  attachLiveMediaListeners(liveCtx, displaySwitcherEl);
  const qualityToggle = buildLiveQualityToggle(liveCtx);
  const liveCard = createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "实时屏幕画面" }),
      createElement("div", { class: "section-actions" }, [qualityToggle, fullscreenBtn, reconnectBtn]),
    ]),
    displaySwitcherEl,
    videoBox,
  ]);
  return { liveCtx, liveCard };
}

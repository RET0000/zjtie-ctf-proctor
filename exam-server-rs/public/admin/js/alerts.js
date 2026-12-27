import {
  ackManyAlerts,
  adminPrefs,
  apiFetch,
  connectAdminStream,
  getCurrentProctor,
  isAlertAcked,
  serialRefresh,
  setAlertAcked,
  setCurrentProctor,
  updateAdminPrefs,
} from "./api.js";
import {
  createElement,
  icon,
  formatRelativeTime,
  formatTime,
  renderAlertTypeBadge,
  showToast,
} from "./ui.js";

const BASE_TITLE = document.title;
const topbarAlertWrap = document.getElementById("topbar-alert-wrap");
const topbarAlertBtn = document.getElementById("topbar-alert-btn");
const topbarAlertBadge = document.getElementById("topbar-alert-badge");
const topbarAlertPanel = document.getElementById("topbar-alert-panel");
const topbarProctorWrap = document.getElementById("topbar-proctor-wrap");
const topbarProctorBtn = document.getElementById("topbar-proctor-btn");
const topbarProctorLabel = document.getElementById("topbar-proctor-label");
const topbarOnlineBadge = document.getElementById("topbar-online-badge");
const topbarProctorPanel = document.getElementById("topbar-proctor-panel");
const soundToggleBtn = document.getElementById("sound-toggle-btn");

const seenAlertIds = new Set();
let alertsBaselineReady = false;
let connection;
let initializing;
let refreshGlobalPresence;
let readAlerts;
const alertUpdates = new Set(["session_created", "events_updated", "cleanup", "resync"]);
let sharedAudioCtx = null;

export const globalSync = {
  running: false,
  streamState: "connecting",
  closeStream: null,
  pollTimer: null,
  alertDebounce: null,
  presenceDebounce: null,
  alerts: [],
  sessionsCache: [],
  onlineProctors: [],
  listeners: new Set(),
};

window.addEventListener("focus", () => {
  document.title = BASE_TITLE;
});

function playAlertChime() {
  if (!adminPrefs.soundEnabled) return;
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  if (!AudioCtx) return;
  try {
    if (!sharedAudioCtx) sharedAudioCtx = new AudioCtx();
    if (sharedAudioCtx.state === "suspended") sharedAudioCtx.resume().catch(() => {});
    const now = sharedAudioCtx.currentTime;
    const tones = [
      { freq: 660, start: now, duration: 0.12 },
      { freq: 880, start: now + 0.13, duration: 0.16 },
    ];
    for (const tone of tones) {
      const osc = sharedAudioCtx.createOscillator();
      const gain = sharedAudioCtx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(tone.freq, tone.start);
      gain.gain.setValueAtTime(0.0001, tone.start);
      gain.gain.exponentialRampToValueAtTime(0.075, tone.start + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, tone.start + tone.duration);
      osc.connect(gain);
      gain.connect(sharedAudioCtx.destination);
      osc.start(tone.start);
      osc.stop(tone.start + tone.duration + 0.02);
    }
  } catch {}
}

export function subscribeGlobalSync(listener) {
  globalSync.listeners.add(listener);
  return () => globalSync.listeners.delete(listener);
}

function notifyGlobalListeners(msg) {
  for (const listener of globalSync.listeners) {
    try {
      listener(msg);
    } catch {}
  }
}

export function closeTopbarAlertPanel() {
  if (topbarAlertPanel && !topbarAlertPanel.hidden) {
    topbarAlertPanel.hidden = true;
    return true;
  }
  return false;
}

export function closeTopbarProctorPanel() {
  if (topbarProctorPanel && !topbarProctorPanel.hidden) {
    topbarProctorPanel.hidden = true;
    return true;
  }
  return false;
}

function renderTopbarProctorPanel() {
  if (!topbarProctorPanel) return;
  const current = getCurrentProctor();
  const list = globalSync.onlineProctors || [];
  const header = createElement("div", { class: "ai-alerts-header" }, [
    createElement("div", {}, [
      createElement("strong", { style: "font-size:14px;color:var(--cyan);", text: `在线监考员（${list.length} 人）` }),
      current
        ? createElement("div", {
            class: "muted",
            text: `当前登录：${current.displayName} (${current.role === "admin" ? "管理员" : "监考员"})`,
          })
        : null,
    ]),
    createElement("a", {
      href: "#/proctors",
      class: "btn btn-secondary btn-sm",
      text: "多人监考中心",
      onclick: () => { topbarProctorPanel.hidden = true; },
    }),
  ]);
  const sessionNameById = new Map((globalSync.sessionsCache || []).map((s) => [s.id, s.username]));
  const rows = list.length > 0
    ? list.map((proc) => {
        const watching = Array.isArray(proc.watchingSessionIds) ? proc.watchingSessionIds : [];
        const watchText = watching.length > 0
          ? `看屏中：${watching.map((sid) => sessionNameById.get(sid) || sid.slice(0, 8)).join("、")}`
          : "巡考总览 / 待命中";
        return createElement("div", { class: "proctor-pop-item" }, [
          createElement("div", { class: "proctor-pop-head" }, [
            createElement("span", { class: "online-dot" }),
            createElement("strong", { text: proc.displayName }),
            createElement("span", {
              class: `badge ${proc.role === "admin" ? "badge-info" : "badge-verified"}`,
              text: proc.role === "admin" ? "管理员" : "监考员",
            }),
            current && current.id === proc.id
              ? createElement("span", { class: "muted", text: "(本人)" })
              : null,
          ]),
          createElement("div", { class: "muted", style: "font-size:12px;", text: watchText }),
        ]);
      })
    : [createElement("div", { class: "muted", style: "padding:10px 4px;text-align:center;", text: "暂无其他在线监考员" })];
  topbarProctorPanel.replaceChildren(header, createElement("div", { class: "proctor-pop-list" }, rows));
}

export function updateTopbarProctorUi() {
  const current = getCurrentProctor();
  if (topbarProctorLabel) {
    topbarProctorLabel.textContent = current ? `${current.displayName}` : "监考员";
  }
  if (topbarOnlineBadge) {
    const count = Math.max(1, (globalSync.onlineProctors || []).length);
    topbarOnlineBadge.textContent = String(count);
  }
  if (topbarProctorPanel && !topbarProctorPanel.hidden) {
    renderTopbarProctorPanel();
  }
}

async function loadPresence(signal) {
  const data = await apiFetch("/admin/api/me", { signal });
  if (signal.aborted) return;
  if (data.proctor) setCurrentProctor(data.proctor);
  globalSync.onlineProctors = data.onlineProctors || [];
  updateTopbarProctorUi();
  notifyGlobalListeners({ type: "presence", proctor: data.proctor, onlineProctors: globalSync.onlineProctors });
}

function scheduleGlobalPresenceRefresh() {
  if (globalSync.presenceDebounce) return;
  globalSync.presenceDebounce = setTimeout(() => {
    globalSync.presenceDebounce = null;
    refreshGlobalPresence();
  }, 260);
}

function buildAlertRowItem(alertItem, isNew, isAcked, onToggleAck) {
  const ackBtn = createElement("button", {
    type: "button",
    class: "btn btn-ghost btn-sm",
    text: isAcked ? "恢复" : "标为已核查",
    onclick: () => onToggleAck(alertItem.id, !isAcked),
  });
  return createElement("div", { class: `ai-alert-item${isNew ? " new" : ""}${isAcked ? " acked" : ""}` }, [
    createElement("div", { class: "ai-alert-body" }, [
      renderAlertTypeBadge(alertItem.type),
      createElement("span", { class: "muted", text: formatRelativeTime(alertItem.at), title: formatTime(alertItem.at) }),
      createElement("strong", { text: alertItem.username }),
      createElement("span", { text: alertItem.detail || alertItem.name || alertItem.type }),
    ]),
    createElement("div", { class: "ai-alert-actions" }, [
      ackBtn,
      createElement("a", {
        href: `#/session/${encodeURIComponent(alertItem.sessionId)}`,
        class: "btn btn-secondary btn-sm",
        text: "查看详情",
        onclick: () => {
          topbarAlertPanel.hidden = true;
        },
      }),
    ]),
  ]);
}

function buildAlertsHeaderEl(unacked, totalCount, onAckAll, compactHeader) {
  const headerActions = unacked.length > 0
    ? createElement("button", {
        type: "button",
        class: "btn btn-secondary btn-sm",
        text: "全部标为已核查",
        onclick: onAckAll,
      })
    : null;
  const titleText = unacked.length > 0
    ? `未核查预警（${unacked.length} 条）`
    : `全部预警均已核查（共 ${totalCount} 条）`;
  return createElement("div", { class: "ai-alerts-header" }, [
    createElement("div", {}, [
      createElement("strong", { style: "font-size:14.5px;color:var(--danger);", text: titleText }),
      compactHeader
        ? null
        : createElement("div", { class: "muted", text: "检测到 AI 流量、本地模型、隐身浮窗或考生端被篡改时实时推送预警" }),
    ]),
    headerActions,
  ]);
}

export function renderAlertsBlock(container, alerts, newIdSet, onAckChange, compactHeader = false) {
  const keepAckOpen = Boolean(container.querySelector("details.alerts-ack-details")?.open);
  const unacked = alerts.filter((item) => !isAlertAcked(item.id));
  const acked = alerts.filter((item) => isAlertAcked(item.id));
  const toggleAck = (alertId, ackedFlag) => {
    setAlertAcked(alertId, ackedFlag);
    onAckChange();
  };
  const headerEl = buildAlertsHeaderEl(unacked, alerts.length, () => {
    ackManyAlerts(unacked.map((item) => item.id));
    onAckChange();
  }, compactHeader);
  const children = [headerEl];
  if (unacked.length > 0) {
    children.push(
      createElement("div", { class: "ai-alerts-list" }, unacked.map((item) => buildAlertRowItem(item, newIdSet.has(item.id), false, toggleAck)))
    );
  }
  if (acked.length > 0) {
    const ackDetails = createElement("details", { class: "alerts-ack-details" }, [
      createElement("summary", { class: "alerts-ack-summary", text: `已核查预警（${acked.length} 条，点击展开）` }),
      createElement("div", { class: "ai-alerts-list" }, acked.map((item) => buildAlertRowItem(item, false, true, toggleAck))),
    ]);
    ackDetails.open = keepAckOpen;
    children.push(ackDetails);
  }
  container.replaceChildren(...children);
}

function renderTopbarAlertPanel() {
  if (globalSync.alerts.length === 0) {
    topbarAlertPanel.replaceChildren(
      createElement("div", { class: "muted", style: "padding:10px 4px;text-align:center;", text: "当前暂无 AI / 隐身 / 篡改预警" })
    );
    return;
  }
  renderAlertsBlock(
    topbarAlertPanel,
    globalSync.alerts,
    new Set(),
    () => {
      updateTopbarAlertUi();
      notifyGlobalListeners({ type: "alerts", alerts: globalSync.alerts, newIds: new Set() });
    },
    true
  );
}

export function updateTopbarAlertUi() {
  const unackedCount = globalSync.alerts.filter((item) => !isAlertAcked(item.id)).length;
  topbarAlertBadge.textContent = unackedCount > 99 ? "99+" : String(unackedCount);
  topbarAlertBadge.hidden = unackedCount <= 0;
  topbarAlertBtn.classList.toggle("has-alerts", unackedCount > 0);
  if (!topbarAlertPanel.hidden) renderTopbarAlertPanel();
}

function pushGlobalAlertToasts(newAlerts) {
  playAlertChime();
  for (const alertItem of newAlerts.slice(0, 3)) {
    showToast({
      kind: "alert",
      badgeEl: renderAlertTypeBadge(alertItem.type),
      title: alertItem.username || "未知考生",
      meta: formatRelativeTime(alertItem.at),
      metaTitle: formatTime(alertItem.at),
      message: alertItem.detail || alertItem.name || alertItem.type,
      duration: 8000,
      onClick: () => {
        location.hash = `#/session/${encodeURIComponent(alertItem.sessionId)}`;
      },
    });
  }
  document.title = `【异常预警 +${newAlerts.length}】监考管理后台`;
}

export function refreshGlobalAlerts() {
  if (globalSync.running) return readAlerts();
}

async function loadAlerts(signal) {
  if (signal.aborted) return;
  try {
    const data = await apiFetch("/admin/api/alerts", { signal });
    if (signal.aborted) return;
    const alerts = data.alerts || [];
    const newAlerts = [];
    for (const alertItem of alerts) {
      if (alertsBaselineReady && !seenAlertIds.has(alertItem.id) && !isAlertAcked(alertItem.id)) {
        newAlerts.push(alertItem);
      }
      seenAlertIds.add(alertItem.id);
    }
    alertsBaselineReady = true;
    globalSync.alerts = alerts;
    updateTopbarAlertUi();
    if (newAlerts.length > 0) pushGlobalAlertToasts(newAlerts);
    notifyGlobalListeners({ type: "alerts", alerts, newIds: new Set(newAlerts.map((item) => item.id)) });
  } catch {}
}

function scheduleGlobalAlertRefresh() {
  if (globalSync.alertDebounce) return;
  globalSync.alertDebounce = setTimeout(() => {
    globalSync.alertDebounce = null;
    refreshGlobalAlerts();
  }, 260);
}

export function startGlobalSync() {
  if (globalSync.running) return;
  if (initializing) return initializing;
  connection = new AbortController();
  const { signal } = connection;
  initializing = loadPresence(signal).then(() => {
    if (signal.aborted) return;
    refreshGlobalPresence = serialRefresh(() => loadPresence(signal).catch(() => {}));
    readAlerts = serialRefresh(() => loadAlerts(signal));
    openStream();
  }).finally(() => {
    if (!signal.aborted) initializing = null;
  });
  return initializing;
}

function openStream() {
  globalSync.running = true;
  globalSync.streamState = "connecting";
  globalSync.closeStream = connectAdminStream({
    onStatus: (nextStatus) => {
      globalSync.streamState = nextStatus;
      notifyGlobalListeners({ type: "status", status: nextStatus });
    },
    onUpdate: (payload) => {
      notifyGlobalListeners({ type: "update", payload });
      if (payload?.kind === "proctor_presence" || payload?.kind === "watchers_updated" || payload?.kind === "resync") {
        scheduleGlobalPresenceRefresh();
      }
      if (payload?.kind === "proctor_warning") {
        const current = getCurrentProctor();
        if (!current || current.id !== payload.proctorId) {
          showToast({
            kind: "warning",
            title: `${payload.proctorName || "监考员"} 向 ${payload.username || "考生"} 发出违规警告`,
            message: payload.reason || "",
            duration: 5000,
            onClick: payload.sessionId ? () => { location.hash = `#/session/${encodeURIComponent(payload.sessionId)}`; } : null,
          });
        }
      }
      if (alertUpdates.has(payload?.kind)) scheduleGlobalAlertRefresh();
    },
  });
  refreshGlobalAlerts();
  globalSync.pollTimer = setInterval(() => {
    refreshGlobalAlerts();
    refreshGlobalPresence();
  }, 12000);
}

export function stopGlobalSync() {
  connection?.abort();
  initializing = null;
  globalSync.running = false;
  globalSync.alerts = [];
  globalSync.onlineProctors = [];
  globalSync.sessionsCache = [];
  seenAlertIds.clear();
  alertsBaselineReady = false;
  document.title = BASE_TITLE;
  document.getElementById("toast-container").replaceChildren();
  topbarAlertPanel.replaceChildren();
  topbarProctorPanel.replaceChildren();
  updateTopbarAlertUi();
  if (globalSync.alertDebounce) {
    clearTimeout(globalSync.alertDebounce);
    globalSync.alertDebounce = null;
  }
  if (globalSync.presenceDebounce) {
    clearTimeout(globalSync.presenceDebounce);
    globalSync.presenceDebounce = null;
  }
  if (globalSync.pollTimer) {
    clearInterval(globalSync.pollTimer);
    globalSync.pollTimer = null;
  }
  try { globalSync.closeStream?.(); } catch {}
  globalSync.closeStream = null;
  topbarAlertPanel.hidden = true;
  if (topbarProctorPanel) topbarProctorPanel.hidden = true;
}

function updateSoundButtonUi() {
  soundToggleBtn.replaceChildren(icon(adminPrefs.soundEnabled ? "volume" : "mute"));
  soundToggleBtn.title = adminPrefs.soundEnabled ? "关闭提示音" : "开启提示音";
  soundToggleBtn.setAttribute("aria-label", soundToggleBtn.title);
  soundToggleBtn.setAttribute("aria-pressed", String(adminPrefs.soundEnabled));
  soundToggleBtn.classList.toggle("sound-muted", !adminPrefs.soundEnabled);
}

export function initTopbarGlobalControls() {
  updateSoundButtonUi();
  soundToggleBtn.addEventListener("click", () => {
    updateAdminPrefs({ soundEnabled: !adminPrefs.soundEnabled });
    updateSoundButtonUi();
    if (adminPrefs.soundEnabled) playAlertChime();
  });
  topbarAlertBtn.addEventListener("click", (evt) => {
    evt.stopPropagation();
    if (topbarProctorPanel) topbarProctorPanel.hidden = true;
    topbarAlertPanel.hidden = !topbarAlertPanel.hidden;
    if (!topbarAlertPanel.hidden) renderTopbarAlertPanel();
  });
  topbarProctorBtn?.addEventListener("click", (evt) => {
    evt.stopPropagation();
    topbarAlertPanel.hidden = true;
    topbarProctorPanel.hidden = !topbarProctorPanel.hidden;
    if (!topbarProctorPanel.hidden) {
      renderTopbarProctorPanel();
      refreshGlobalPresence();
    }
  });
  document.addEventListener("click", (evt) => {
    if (!topbarAlertPanel.hidden && !topbarAlertWrap.contains(evt.target)) {
      topbarAlertPanel.hidden = true;
    }
    if (topbarProctorPanel && !topbarProctorPanel.hidden && !topbarProctorWrap?.contains(evt.target)) {
      topbarProctorPanel.hidden = true;
    }
  });
}

import {
  ackManyAlerts,
  adminPrefs,
  apiFetch,
  connectAdminStream,
  isAlertAcked,
  setAlertAcked,
  updateAdminPrefs,
} from "./api.js";
import {
  createElement,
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
const soundToggleBtn = document.getElementById("sound-toggle-btn");

const seenAlertIds = new Set();
let alertsBaselineReady = false;
let sharedAudioCtx = null;

export const globalSync = {
  running: false,
  streamState: "connecting",
  closeStream: null,
  pollTimer: null,
  alertDebounce: null,
  alerts: [],
  sessionsCache: [],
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

export async function refreshGlobalAlerts() {
  if (!globalSync.running) return;
  try {
    const data = await apiFetch("/admin/api/alerts");
    if (!globalSync.running) return;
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
  globalSync.running = true;
  globalSync.streamState = "connecting";
  globalSync.closeStream = connectAdminStream({
    onStatus: (nextStatus) => {
      globalSync.streamState = nextStatus;
      notifyGlobalListeners({ type: "status", status: nextStatus });
    },
    onUpdate: (payload) => {
      notifyGlobalListeners({ type: "update", payload });
      scheduleGlobalAlertRefresh();
    },
  });
  refreshGlobalAlerts();
  globalSync.pollTimer = setInterval(refreshGlobalAlerts, 12000);
}

export function stopGlobalSync() {
  globalSync.running = false;
  if (globalSync.alertDebounce) {
    clearTimeout(globalSync.alertDebounce);
    globalSync.alertDebounce = null;
  }
  if (globalSync.pollTimer) {
    clearInterval(globalSync.pollTimer);
    globalSync.pollTimer = null;
  }
  try { globalSync.closeStream?.(); } catch {}
  globalSync.closeStream = null;
  topbarAlertPanel.hidden = true;
}

function updateSoundButtonUi() {
  soundToggleBtn.textContent = adminPrefs.soundEnabled ? "提示音：开" : "提示音：关";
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
    topbarAlertPanel.hidden = !topbarAlertPanel.hidden;
    if (!topbarAlertPanel.hidden) renderTopbarAlertPanel();
  });
  document.addEventListener("click", (evt) => {
    if (!topbarAlertPanel.hidden && !topbarAlertWrap.contains(evt.target)) {
      topbarAlertPanel.hidden = true;
    }
  });
}

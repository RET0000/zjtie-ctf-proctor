const PREFS_STORAGE_KEY = "exam_admin_prefs_v1";
const ACK_ALERTS_STORAGE_KEY = "exam_admin_ack_alerts_v1";
const MAX_ACK_ALERTS = 500;

const DEFAULT_PREFS = {
  viewMode: "grid",
  sessionFilter: "all",
  searchQuery: "",
  autoRefresh: true,
  soundEnabled: true,
  eventSortOrder: "desc",
  shotSortOrder: "desc",
  eventFilter: "all",
  shotFilter: "all",
  liveQuality: "hd",
};

let onUnauthorizedCallback = () => {
  location.hash = "#/login";
};

function loadStoredJson(key, fallbackValue) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallbackValue;
  } catch {
    return fallbackValue;
  }
}

function saveStoredJson(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {}
}

export const adminPrefs = { ...DEFAULT_PREFS, ...loadStoredJson(PREFS_STORAGE_KEY, {}) };

const storedAckList = loadStoredJson(ACK_ALERTS_STORAGE_KEY, []);
const ackAlertList = Array.isArray(storedAckList)
  ? storedAckList.filter((item) => typeof item === "string")
  : [];
const ackAlertSet = new Set(ackAlertList);

export function setUnauthorizedHandler(handler) {
  onUnauthorizedCallback = typeof handler === "function" ? handler : () => {};
}

export function updateAdminPrefs(patch) {
  Object.assign(adminPrefs, patch);
  saveStoredJson(PREFS_STORAGE_KEY, adminPrefs);
}

function persistAckAlerts() {
  while (ackAlertList.length > MAX_ACK_ALERTS) {
    const removed = ackAlertList.shift();
    ackAlertSet.delete(removed);
  }
  saveStoredJson(ACK_ALERTS_STORAGE_KEY, ackAlertList);
}

export function isAlertAcked(alertId) {
  return Boolean(alertId && ackAlertSet.has(alertId));
}

export function setAlertAcked(alertId, acked) {
  if (!alertId) return;
  if (acked && !ackAlertSet.has(alertId)) {
    ackAlertSet.add(alertId);
    ackAlertList.push(alertId);
    persistAckAlerts();
  } else if (!acked && ackAlertSet.has(alertId)) {
    ackAlertSet.delete(alertId);
    const idx = ackAlertList.indexOf(alertId);
    if (idx >= 0) ackAlertList.splice(idx, 1);
    persistAckAlerts();
  }
}

export function ackManyAlerts(alertIds) {
  let changed = false;
  for (const alertId of alertIds) {
    if (alertId && !ackAlertSet.has(alertId)) {
      ackAlertSet.add(alertId);
      ackAlertList.push(alertId);
      changed = true;
    }
  }
  if (changed) persistAckAlerts();
}

export async function apiFetch(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", ...options });
  if (response.status === 401 && path !== "/admin/api/login") {
    onUnauthorizedCallback();
    throw new Error("未登录");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || `请求失败 (${response.status})`);
  }
  return data;
}

export function connectAdminStream({ onUpdate, onStatus }) {
  if (typeof EventSource === "undefined") {
    onStatus?.("fallback");
    return () => {};
  }
  let eventSource = null;
  try {
    eventSource = new EventSource("/admin/api/stream", { withCredentials: true });
  } catch {
    onStatus?.("fallback");
    return () => {};
  }
  eventSource.addEventListener("ready", () => onStatus?.("connected"));
  eventSource.addEventListener("update", (sseEvent) => {
    onStatus?.("connected");
    let payload = {};
    try {
      payload = JSON.parse(sseEvent.data || "{}");
    } catch {
      payload = {};
    }
    onUpdate?.(payload);
  });
  eventSource.onerror = () => onStatus?.("reconnecting");
  return () => {
    try {
      eventSource?.close();
    } catch {}
  };
}

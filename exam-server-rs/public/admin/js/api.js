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

export const proctorAuth = {
  current: null,
};

export function setCurrentProctor(proctor) {
  proctorAuth.current = proctor || null;
}

export function clearCurrentProctor() {
  proctorAuth.current = null;
}

export function getCurrentProctor() {
  return proctorAuth.current;
}

export function isCurrentAdmin() {
  return proctorAuth.current?.role === "admin";
}

// Multiple pushes during a slow request need just one trailing refresh.
// Start it after the active read so older results can never overwrite newer ones.
export function serialRefresh(load) {
  let active = null;
  let queued = false;
  return () => {
    if (active) {
      queued = true;
      return active;
    }
    // Publish the promise before load can re-enter. Clear it in the same
    // microtask as the final queue check, not in a later .finally callback.
    active = Promise.resolve().then(async () => {
      try {
        do {
          queued = false;
          await load();
        } while (queued);
      } finally {
        active = null;
      }
    });
    return active;
  };
}

const storedAckList = loadStoredJson(ACK_ALERTS_STORAGE_KEY, []);
const ackAlertSet = new Set(Array.isArray(storedAckList)
  ? storedAckList.filter(item => typeof item === "string").slice(-MAX_ACK_ALERTS)
  : []);

export function setUnauthorizedHandler(handler) {
  onUnauthorizedCallback = typeof handler === "function" ? handler : () => {};
}

export function updateAdminPrefs(patch) {
  Object.assign(adminPrefs, patch);
  saveStoredJson(PREFS_STORAGE_KEY, adminPrefs);
}

function persistAckAlerts() {
  while (ackAlertSet.size > MAX_ACK_ALERTS) ackAlertSet.delete(ackAlertSet.values().next().value);
  saveStoredJson(ACK_ALERTS_STORAGE_KEY, [...ackAlertSet]);
}

export function isAlertAcked(alertId) {
  return Boolean(alertId && ackAlertSet.has(alertId));
}

export function setAlertAcked(alertId, acked) {
  if (acked) ackManyAlerts([alertId]);
  else if (ackAlertSet.delete(alertId)) persistAckAlerts();
}

export function ackManyAlerts(alertIds) {
  const before = ackAlertSet.size;
  for (const id of alertIds) if (id) ackAlertSet.add(id);
  if (ackAlertSet.size !== before) persistAckAlerts();
}

export function apiJson(path, method, body, signal) {
  const options = { method, signal };
  if (body !== undefined) {
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(body);
  }
  return apiFetch(path, options);
}

export async function apiFetch(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", ...options });
  options.signal?.throwIfAborted();
  if (response.status === 401 && path !== "/admin/api/login") {
    onUnauthorizedCallback();
    throw new Error("未登录");
  }
  const data = response.status === 204 ? {} : await response.json().catch(() => {
    if (response.ok) throw new Error("服务端返回的数据格式有误，请重试");
    return {};
  });
  options.signal?.throwIfAborted();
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
  let connected = false;
  eventSource.addEventListener("ready", () => {
    connected = true;
    onStatus?.("connected");
  });
  eventSource.addEventListener("update", (sseEvent) => {
    if (!connected) onStatus?.("connected");
    connected = true;
    let payload = {};
    try {
      payload = JSON.parse(sseEvent.data || "{}");
    } catch {
      payload = {};
    }
    onUpdate?.(payload);
  });
  eventSource.onerror = () => {
    connected = false;
    onStatus?.("reconnecting");
  };
  return () => {
    try {
      eventSource?.close();
    } catch {}
  };
}

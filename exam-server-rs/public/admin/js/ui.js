import { apiFetch } from "./api.js";

const paths = {
  trash: "M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7",
  grid: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  compact: "M3 3h4v4H3zM10 3h4v4h-4zM17 3h4v4h-4zM3 10h4v4H3zM10 10h4v4h-4zM17 10h4v4h-4zM3 17h4v4H3zM10 17h4v4h-4zM17 17h4v4h-4z",
  table: "M3 4h18v16H3zM3 9h18M3 14.5h18M9 9v11",
  users: "M2 20v-1a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v1M13 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M16 3.4a4 4 0 0 1 0 7.2M18 14.3a5 5 0 0 1 4 5.7",
  user: "M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1",
  settings: "M3 7h4m5 0h9M3 17h9m5 0h4M12 7a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0M17 17a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0",
  shield: "M12 2 3.5 5.5V11q0 7 8.5 11 8.5-4 8.5-11V5.5zM8 12l3 3 5-6",
  bell: "M5 10a7 7 0 0 1 14 0c0 5 2 5 2 7H3c0-2 2-2 2-7M10 20q2 3 4 0",
  volume: "M3 9h4l5-5v16l-5-5H3zM16 8q4 4 0 8M19 5q7 7 0 14",
  mute: "M3 9h4l5-5v16l-5-5H3zM16 9l6 6M16 15l6-6",
  logout: "M10 3H4v18h6M9 12h12m-5-5 5 5-5 5",
  search: "M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0M16 16l5 5",
  monitor: "M2 5a1 1 0 0 1 1-1h18a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1zM12 17v4m-4 0h8",
  alert: "M12 9v4m0 4v.1M10.3 4a2 2 0 0 1 3.4 0l8.1 14a2 2 0 0 1-1.7 3H3.9a2 2 0 0 1-1.7-3z",
  refresh: "M21 4v6h-6M3 20v-6h6M4 9a8.5 8.5 0 0 1 14-3l3 4M3 14l3 4a8.5 8.5 0 0 0 14-3",
  pause: "M7 5h3v14H7zM14 5h3v14h-3z",
  play: "M6 4v16l14-8z",
  link: "M10 6l2-2a5.7 5.7 0 0 1 8 8l-2 2M14 18l-2 2a5.7 5.7 0 0 1-8-8l2-2M8 16l8-8",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3",
  eye: "M2 12q10-16 20 0-10 16-20 0zM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  hidden: "M3 3l18 18M9 5q7-2 13 7l-3 4M5 8l-3 4q6 10 14 6M10 10a3 3 0 0 0 4 4",
  arrow: "M4 12h16m-6-6 6 6-6 6",
};

export function icon(name, size = 16) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  for (const [key, value] of Object.entries({
    class: "icon", "aria-hidden": "true", width: size, height: size, viewBox: "0 0 24 24",
    stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", fill: "none",
  })) svg.setAttribute(key, value);
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", paths[name]);
  svg.append(path);
  return svg;
}

export function createElement(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [attrName, attrValue] of Object.entries(attrs)) {
    if (attrValue === undefined || attrValue === null) continue;
    if (attrName === "class") node.className = attrValue;
    else if (attrName === "text") node.textContent = String(attrValue);
    else if (attrName.startsWith("on") && typeof attrValue === "function") {
      node.addEventListener(attrName.slice(2).toLowerCase(), attrValue);
    } else {
      node.setAttribute(attrName, String(attrValue));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    const childNode =
      typeof child === "string" || typeof child === "number"
        ? document.createTextNode(String(child))
        : child;
    node.appendChild(childNode);
  }
  return node;
}

const dateTime = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium", hour12: false });

export function formatTime(ms) {
  if (!ms) return "-";
  const date = new Date(ms);
  return Number.isFinite(date.getTime()) ? dateTime.format(date) : "-";
}

export function formatRelativeTime(ms) {
  if (!ms) return "-";
  const diffSec = Math.max(0, Math.floor((Date.now() - Number(ms)) / 1000));
  if (diffSec < 5) return "刚刚";
  if (diffSec < 60) return `${diffSec}秒前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}小时前`;
  return `${Math.floor(diffSec / 86400)}天前`;
}

export function getSessionActivityTime(session) {
  return (
    session.lastScreenshot?.receivedAt ||
    session.lastScreenshot?.capturedAt ||
    session.lastHeartbeat ||
    session.lastEventAt ||
    session.createdAt ||
    0
  );
}

export function formatBytes(bytes) {
  const numBytes = Number(bytes || 0);
  if (numBytes < 1024) return `${numBytes} B`;
  if (numBytes < 1024 * 1024) return `${(numBytes / 1024).toFixed(1)} KB`;
  if (numBytes < 1024 * 1024 * 1024) return `${(numBytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(numBytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function shortHash(sha256) {
  if (!sha256 || typeof sha256 !== "string") return "-";
  return sha256.length >= 16 ? `${sha256.slice(0, 8)}…${sha256.slice(-8)}` : sha256;
}

export function isTypingTarget(target) {
  if (!target || !(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

export function splitListInput(rawValue) {
  return rawValue
    .split(/[\r\n,，;；]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function isAlertEventType(eventType) {
  return Boolean(
    eventType &&
      (eventType.startsWith("ai_") ||
        eventType === "stealth_window" ||
        eventType === "checksum_mismatch")
  );
}

export function isProctorWarningEvent(eventType) {
  return eventType === "proctor_warning" || eventType === "proctor_warning_ack";
}

export const VIOLATION_PRESETS = [
  {
    key: "ai_tool",
    shortLabel: "疑似使用 AI 工具",
    severity: "severe",
    reason: "检测到您疑似使用 AI / 大模型辅助工具，请立即关闭相关网页、插件或客户端并规范作答！",
  },
  {
    key: "suspicious_process",
    shortLabel: "关闭违规进程/远控",
    severity: "severe",
    reason: "检测到您的电脑存在违规进程或远程控制软件，请立即彻底退出相关程序！",
  },
  {
    key: "stealth",
    shortLabel: "关闭隐身/防截屏工具",
    severity: "severe",
    reason: "检测到疑似防截屏或隐身悬浮窗软件，请立即关闭并恢复正常桌面环境！",
  },
  {
    key: "discipline",
    shortLabel: "规范考试纪律",
    severity: "warning",
    reason: "请严格遵守比赛纪律，禁止查阅无关资料或与他人交流，监考系统正在全程记录！",
  },
  {
    key: "screen",
    shortLabel: "保持监考画面正常",
    severity: "warning",
    reason: "当前监考画面存在异常，请确保监考客户端正常运行且不要遮挡或中断整屏采集！",
  },
];

export function renderWatcherBadges(watchers) {
  if (!Array.isArray(watchers) || watchers.length === 0) return null;
  const names = watchers.map((w) => w.displayName || w.proctorId).join("、");
  const totalViewers = watchers.reduce((sum, w) => sum + Number(w.count || 1), 0);
  return createElement("span", {
    class: "badge badge-watching",
    text: `👁 ${watchers.length}人看屏：${names}`,
    title: `当前共有 ${watchers.length} 位监考员（${totalViewers} 个连接）正在观看实时画面：${names}`,
  });
}

export function renderAssignedBadge(assignedProctor, currentProctorId) {
  if (!assignedProctor || !assignedProctor.id) return null;
  const isMine = currentProctorId && assignedProctor.id === currentProctorId;
  return createElement("span", {
    class: `badge ${isMine ? "badge-assigned-mine" : "badge-assigned"}`,
    text: isMine ? `负责：我 (${assignedProctor.name})` : `负责：${assignedProctor.name}`,
  });
}

export async function sendViolationWarningQuick(sessionId, username, opts = {}) {
  const { reason = VIOLATION_PRESETS[3].reason, severity = "warning", onSent = null } = opts;
  try {
    const res = await apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}/warn`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason, severity }),
    });
    showToast({
      kind: res.delivered ? "success" : "warning",
      title: res.delivered ? `已向「${username}」弹出违规警告` : `已登记「${username}」违规警告（待上线送达）`,
      message: res.reason || reason,
      duration: 4200,
    });
    if (typeof onSent === "function") onSent(res);
    return res;
  } catch (err) {
    showToast({ kind: "error", title: "发送违规警告失败", message: err.message });
    return null;
  }
}

export function countSessionAlerts(session) {
  return (
    Number(session.aiCount || 0) +
    Number(session.stealthCount || 0) +
    (session.checksumStatus === "mismatch" ? 1 : 0)
  );
}

export function sessionPriorityScore(session) {
  return (
    (session.status === "online" ? 1000 : 0) +
    (session.checksumStatus === "mismatch" ? 600 : 0) +
    (Number(session.stealthCount || 0) > 0 ? 500 : 0) +
    (Number(session.aiCount || 0) > 0 ? 300 : 0)
  );
}

export function sortSessionsByPriority(sessions) {
  return [...sessions].sort(
    (left, right) =>
      sessionPriorityScore(right) - sessionPriorityScore(left) ||
      (right.createdAt || 0) - (left.createdAt || 0)
  );
}

export function showAlertBox(alertBox, kindClass, message) {
  alertBox.className = `alert ${kindClass}`;
  alertBox.textContent = message;
  alertBox.removeAttribute("hidden");
}

export function buildStatCard(label, value, subText, extraClass = "", subClass = "stat-sub") {
  return createElement("div", { class: `stat-card${extraClass}` }, [
    createElement("span", { class: "stat-label", text: label }),
    createElement("span", { class: "stat-value", text: value }),
    createElement("span", { class: subClass, text: subText }),
  ]);
}

export function renderChecksumBadge(status) {
  const badgeMap = {
    verified: ["badge-verified", "✓ 校验通过"],
    mismatch: ["badge-high", "✗ 校验异常"],
    missing: ["badge-medium", "未上报校验和"],
    unconfigured: ["badge-unconfigured", "未设白名单"],
    disabled: ["badge-ended", "校验关闭"],
  };
  const [badgeClass, text] = badgeMap[status] || ["badge-ended", "-"];
  return createElement("span", { class: `badge ${badgeClass}`, text });
}

export function renderStatusBadge(status) {
  if (status === "online") return createElement("span", { class: "badge badge-online", text: "● 在线推流" });
  if (status === "ended") return createElement("span", { class: "badge badge-ended", text: "已结束" });
  return createElement("span", { class: "badge badge-offline", text: "离线" });
}

export function renderRiskBadges(risks) {
  const wrap = createElement("div", { class: "risk-list" });
  if (!risks || risks.length === 0) {
    wrap.appendChild(createElement("span", { class: "muted", text: "无异常" }));
    return wrap;
  }
  for (const risk of risks) {
    const badgeClass = risk.level === "high" ? "badge badge-high" : "badge badge-medium";
    wrap.appendChild(createElement("span", { class: badgeClass, text: risk.label }));
  }
  return wrap;
}

export function renderAlertTypeBadge(alertType) {
  const labelMap = {
    checksum_mismatch: "篡改预警",
    stealth_window: "隐身反制",
    ai_window: "AI 窗口",
  };
  return createElement("span", { class: "badge badge-high", text: labelMap[alertType] || "AI 流量" });
}

export function renderFilterPills(container, defs, activeKey, onSelect, withIcons = false) {
  container.replaceChildren();
  const buttonMap = new Map();
  for (const filterDef of defs) {
    const buttonEl = createElement("button", {
      type: "button",
      class: `filter-pill${filterDef.key === activeKey ? " active" : ""}`,
      text: filterDef.label,
      "aria-pressed": filterDef.key === activeKey,
      onclick: () => {
        for (const [key, btn] of buttonMap.entries()) {
          btn.classList.toggle("active", key === filterDef.key);
          btn.setAttribute("aria-pressed", String(key === filterDef.key));
        }
        onSelect(filterDef.key);
      },
    });
    if (withIcons) {
      buttonEl.setAttribute("aria-label", filterDef.label);
      buttonEl.title = filterDef.label;
      buttonEl.prepend(icon(filterDef.key, 14));
    }
    buttonMap.set(filterDef.key, buttonEl);
    container.appendChild(buttonEl);
  }
}

// ======================== Unified Non-blocking Toast ========================

function buildToastBadge(kind, customBadgeEl) {
  if (customBadgeEl) return customBadgeEl;
  const badgeDefs = {
    success: ["badge-verified", "成功"],
    error: ["badge-high", "错误"],
    warning: ["badge-medium", "提示"],
    alert: ["badge-high", "预警"],
    info: ["badge-info", "通知"],
  };
  const [cls, label] = badgeDefs[kind] || badgeDefs.info;
  return createElement("span", { class: `badge ${cls}`, text: label });
}

export function showToast(opts = {}) {
  const {
    kind = "info", title = "", badgeEl = null, meta = "", metaTitle = "",
    message = "", duration = 3200, onClick = null,
  } = opts;
  const container = document.getElementById("toast-container");
  if (!container) return;
  while (container.children.length >= 4) container.firstElementChild?.remove();
  let timer = null;
  const dismiss = () => { if (timer) clearTimeout(timer); toastEl.remove(); };
  const closeBtn = createElement("button", {
    type: "button", class: "toast-close", text: "×", title: "关闭提示",
    onclick: (evt) => { evt.stopPropagation(); dismiss(); },
  });
  const headChildren = [buildToastBadge(kind, badgeEl)];
  if (title) headChildren.push(createElement("strong", { text: title }));
  if (meta) headChildren.push(createElement("span", { class: "muted", text: meta, title: metaTitle || meta }));
  const toastEl = createElement("div", { class: `toast-item toast-${kind}${onClick ? " clickable" : ""}` }, [
    createElement("div", { class: "toast-body" }, [
      createElement("div", { class: "toast-head" }, headChildren),
      message ? createElement("div", { class: "toast-detail", text: message }) : null,
    ]),
    closeBtn,
  ]);
  if (onClick) toastEl.addEventListener("click", () => { dismiss(); onClick(); });
  container.appendChild(toastEl);
  if (duration > 0) timer = setTimeout(dismiss, duration);
}

// ======================== Clipboard (HTTP LAN Fallback) ========================

function fallbackCopyText(text) {
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0;pointer-events:none;";
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  textarea.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  document.body.removeChild(textarea);
  return ok;
}

function flashCopyFeedback(buttonEl, succeeded) {
  if (buttonEl) {
    if (!buttonEl.dataset.copyOrigLabel) {
      buttonEl.dataset.copyOrigLabel = buttonEl.textContent;
    }
    if (buttonEl._copyResetTimer) clearTimeout(buttonEl._copyResetTimer);
    buttonEl.textContent = succeeded ? "已复制 ✓" : "复制失败";
    buttonEl._copyResetTimer = setTimeout(() => {
      buttonEl.textContent = buttonEl.dataset.copyOrigLabel;
      buttonEl._copyResetTimer = null;
    }, 1500);
  }
  showToast({
    kind: succeeded ? "success" : "error",
    message: succeeded ? "内容已复制到剪贴板" : "复制失败，请手动选中复制",
    duration: 2000,
  });
}

export function copyText(text, buttonEl) {
  if (!text) return;
  const finish = (ok) => flashCopyFeedback(buttonEl, ok);
  if (window.isSecureContext && navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text).then(
      () => finish(true),
      () => finish(fallbackCopyText(text))
    );
    return;
  }
  finish(fallbackCopyText(text));
}

// ======================== Non-blocking Confirm Modal ========================

let activeModalClose = null;

export function isModalOpen() {
  return Boolean(activeModalClose);
}

export function closeActiveModal() {
  if (activeModalClose) activeModalClose(false);
}

function trapModalTabFocus(dialogEl, evt) {
  const focusables = [...dialogEl.querySelectorAll("input, button:not(:disabled)")];
  if (focusables.length === 0) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (evt.shiftKey && document.activeElement === first) {
    evt.preventDefault();
    last.focus();
  } else if (!evt.shiftKey && document.activeElement === last) {
    evt.preventDefault();
    first.focus();
  }
}

function buildModalKeywordSection(requireKeyword, placeholder, confirmBtn) {
  const inputEl = createElement("input", {
    type: "text",
    class: "form-control mono modal-keyword-input",
    placeholder: placeholder || `请输入 ${requireKeyword} 以确认操作`,
    autocomplete: "off",
    spellcheck: "false",
  });
  confirmBtn.disabled = true;
  inputEl.addEventListener("input", () => {
    confirmBtn.disabled = inputEl.value.trim() !== requireKeyword;
  });
  const blockEl = createElement("div", { class: "modal-keyword-box" }, [
    createElement("label", { class: "modal-keyword-label", text: `请输入「${requireKeyword}」确认：` }),
    inputEl,
  ]);
  return { blockEl, inputEl };
}

function buildConfirmDialogNodes({ title, message, confirmText, cancelText, danger, requireKeyword, placeholder }) {
  const cancelBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: cancelText });
  const confirmBtn = createElement("button", {
    type: "button",
    class: `btn btn-sm ${danger ? "btn-danger" : ""}`,
    text: confirmText,
  });
  const kw = requireKeyword ? buildModalKeywordSection(requireKeyword, placeholder, confirmBtn) : null;
  const dialogEl = createElement("div", {
    class: `modal-dialog${danger ? " modal-danger" : ""}`, role: "dialog", "aria-modal": "true",
  }, [
    createElement("h3", { class: "modal-title", text: title }),
    createElement("p", { class: "modal-message", text: message }),
    kw ? kw.blockEl : null,
    createElement("div", { class: "modal-actions" }, [cancelBtn, confirmBtn]),
  ]);
  return { dialogEl, cancelBtn, confirmBtn, initialFocus: kw ? kw.inputEl : danger ? cancelBtn : confirmBtn };
}

export function openConfirmModal(opts = {}) {
  if (activeModalClose) activeModalClose(false);
  const rootEl = document.getElementById("modal-root");
  if (!rootEl) return Promise.resolve(false);
  const prevFocused = document.activeElement;
  const config = {
    title: "请确认操作", message: "", confirmText: "确认", cancelText: "取消",
    danger: false, requireKeyword: "", placeholder: "", ...opts,
  };
  return new Promise((resolve) => {
    const { dialogEl, cancelBtn, confirmBtn, initialFocus } = buildConfirmDialogNodes(config);
    const backdropEl = createElement("div", { class: "modal-backdrop" });
    const finish = (accepted) => {
      window.removeEventListener("keydown", onKeydown, true);
      activeModalClose = null;
      rootEl.hidden = true;
      rootEl.replaceChildren();
      if (prevFocused instanceof HTMLElement && prevFocused.isConnected) prevFocused.focus();
      resolve(accepted);
    };
    const onKeydown = (evt) => {
      if (evt.key === "Escape") { evt.preventDefault(); evt.stopImmediatePropagation(); finish(false); }
      else if (evt.key === "Tab") trapModalTabFocus(dialogEl, evt);
      else if (evt.key === "Enter" && !confirmBtn.disabled && document.activeElement !== cancelBtn) {
        evt.preventDefault();
        finish(true);
      }
    };
    activeModalClose = finish;
    backdropEl.addEventListener("click", () => finish(false));
    cancelBtn.addEventListener("click", () => finish(false));
    confirmBtn.addEventListener("click", () => finish(true));
    window.addEventListener("keydown", onKeydown, true);
    rootEl.replaceChildren(backdropEl, dialogEl);
    rootEl.hidden = false;
    initialFocus.focus();
  });
}

export function openViolationWarningModal(opts = {}) {
  if (activeModalClose) activeModalClose(false);
  const rootEl = document.getElementById("modal-root");
  if (!rootEl) return Promise.resolve(null);
  const prevFocused = document.activeElement;
  const {
    sessionId,
    username = "考生",
    online = true,
    presetReason = VIOLATION_PRESETS[0].reason,
    presetSeverity = "warning",
    onSent = null,
  } = opts;

  return new Promise((resolve) => {
    let sending = false;
    const reasonInput = createElement("textarea", {
      class: "form-control",
      rows: "3",
      placeholder: "输入要弹出显示在考生屏幕上的违规警告内容…",
    });
    reasonInput.value = presetReason || VIOLATION_PRESETS[0].reason;

    const severitySelect = createElement("select", { class: "form-control" }, [
      createElement("option", { value: "warning", text: "一般违规警告（黄色提示音 + 置顶弹窗）" }),
      createElement("option", { value: "severe", text: "严重违规警告（警报提示音 + 强置顶红框弹窗）" }),
    ]);
    severitySelect.value = presetSeverity === "severe" ? "severe" : "warning";

    const presetRow = createElement(
      "div",
      { class: "warn-preset-list" },
      VIOLATION_PRESETS.map((preset) =>
        createElement("button", {
          type: "button",
          class: "btn btn-secondary btn-sm warn-preset-chip",
          text: preset.shortLabel,
          onclick: () => {
            reasonInput.value = preset.reason;
            severitySelect.value = preset.severity;
            reasonInput.focus();
          },
        })
      )
    );

    const statusHint = createElement("div", {
      class: "muted",
      style: "font-size:12px;",
      text: online
        ? "考生端当前在线：点击发送后将立即强置顶弹窗并播放系统警示音，要求考生点击确认。"
        : "考生端当前离线：警告将记录到审计时间线，并在考生重连上线后立即自动弹出。",
    });

    const cancelBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "取消" });
    const sendBtn = createElement("button", { type: "button", class: "btn btn-danger btn-sm", text: "⚡ 立即发出违规警告" });

    const dialogEl = createElement("div", {
      class: "modal-dialog modal-danger modal-wide",
      role: "dialog",
      "aria-modal": "true",
    }, [
      createElement("h3", { class: "modal-title", text: `向考生「${username}」发出违规警告` }),
      statusHint,
      createElement("div", { class: "form-group", style: "margin-bottom:0;" }, [
        createElement("label", { text: "快捷违规模板（点击填充）" }),
        presetRow,
      ]),
      createElement("div", { class: "form-group", style: "margin-bottom:0;" }, [
        createElement("label", { text: "警告级别" }),
        severitySelect,
      ]),
      createElement("div", { class: "form-group", style: "margin-bottom:0;" }, [
        createElement("label", { text: "警告内容（考生端弹窗正文）" }),
        reasonInput,
      ]),
      createElement("div", { class: "modal-actions" }, [cancelBtn, sendBtn]),
    ]);

    const backdropEl = createElement("div", { class: "modal-backdrop" });
    const finish = (result) => {
      window.removeEventListener("keydown", onKeydown, true);
      activeModalClose = null;
      rootEl.hidden = true;
      rootEl.replaceChildren();
      if (prevFocused instanceof HTMLElement && prevFocused.isConnected) prevFocused.focus();
      resolve(result);
    };
    const submit = async () => {
      if (sending) return;
      const reason = reasonInput.value.trim();
      if (!reason) {
        showToast({ kind: "warning", message: "请填写警告内容" });
        reasonInput.focus();
        return;
      }
      sending = true;
      sendBtn.disabled = true;
      sendBtn.textContent = "发送中…";
      const res = await sendViolationWarningQuick(sessionId, username, {
        reason,
        severity: severitySelect.value,
        onSent,
      });
      sending = false;
      if (res) {
        finish(res);
      } else {
        sendBtn.disabled = false;
        sendBtn.textContent = "⚡ 立即发出违规警告";
      }
    };
    const onKeydown = (evt) => {
      if (evt.key === "Escape") {
        evt.preventDefault();
        evt.stopImmediatePropagation();
        finish(null);
      } else if (evt.key === "Tab") {
        trapModalTabFocus(dialogEl, evt);
      } else if (evt.key === "Enter" && (evt.ctrlKey || evt.metaKey)) {
        evt.preventDefault();
        submit();
      }
    };

    activeModalClose = () => finish(null);
    backdropEl.addEventListener("click", () => finish(null));
    cancelBtn.addEventListener("click", () => finish(null));
    sendBtn.addEventListener("click", submit);
    window.addEventListener("keydown", onKeydown, true);
    rootEl.replaceChildren(backdropEl, dialogEl);
    rootEl.hidden = false;
    reasonInput.focus();
  });
}

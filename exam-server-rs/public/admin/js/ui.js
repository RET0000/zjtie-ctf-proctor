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

export function formatTime(ms) {
  if (!ms) return "-";
  return new Date(ms).toLocaleString("zh-CN", { hour12: false });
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

export function renderFilterPills(container, defs, activeKey, onSelect) {
  container.replaceChildren();
  const buttonMap = new Map();
  for (const filterDef of defs) {
    const buttonEl = createElement("button", {
      type: "button",
      class: `filter-pill${filterDef.key === activeKey ? " active" : ""}`,
      text: filterDef.label,
      onclick: () => {
        for (const [key, btn] of buttonMap.entries()) {
          btn.classList.toggle("active", key === filterDef.key);
        }
        onSelect(filterDef.key);
      },
    });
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

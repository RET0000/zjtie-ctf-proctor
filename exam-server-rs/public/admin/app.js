const appEl = document.getElementById("app");
const topbarEl = document.getElementById("topbar");
const navSessionsEl = document.getElementById("nav-sessions");
const navSettingsEl = document.getElementById("nav-settings");
const navMaintenanceEl = document.getElementById("nav-maintenance");
const logoutBtn = document.getElementById("logout-btn");
const lightboxEl = document.getElementById("lightbox");
const lightboxImg = document.getElementById("lightbox-img");
const lightboxCaption = document.getElementById("lightbox-caption");
const lightboxClose = document.getElementById("lightbox-close");

let pollTimer = null;
let activeCleanup = null;
const BASE_TITLE = document.title;
const seenAlertIds = new Set();
let alertsBaselineReady = false;

window.addEventListener("focus", () => {
  document.title = BASE_TITLE;
});

function createElement(tag, attrs = {}, children = []) {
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

function formatTime(ms) {
  if (!ms) return "-";
  return new Date(ms).toLocaleString("zh-CN", { hour12: false });
}

function formatBytes(bytes) {
  const numBytes = Number(bytes || 0);
  if (numBytes < 1024) return `${numBytes} B`;
  if (numBytes < 1024 * 1024) return `${(numBytes / 1024).toFixed(1)} KB`;
  if (numBytes < 1024 * 1024 * 1024) return `${(numBytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(numBytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function shortHash(sha256) {
  if (!sha256 || typeof sha256 !== "string") return "-";
  return sha256.length >= 16 ? `${sha256.slice(0, 8)}…${sha256.slice(-8)}` : sha256;
}

function copyText(text, buttonEl) {
  if (!text) return;
  navigator.clipboard?.writeText(text).then(() => {
    if (!buttonEl) return;
    const prevLabel = buttonEl.textContent;
    buttonEl.textContent = "已复制 ✓";
    setTimeout(() => {
      buttonEl.textContent = prevLabel;
    }, 1500);
  }).catch(() => {});
}

function setActiveNav(navKey) {
  navSessionsEl?.classList.toggle("active", navKey === "sessions");
  navSettingsEl?.classList.toggle("active", navKey === "settings");
  navMaintenanceEl?.classList.toggle("active", navKey === "maintenance");
}

function showAlertBox(alertBox, kindClass, message) {
  alertBox.className = `alert ${kindClass}`;
  alertBox.textContent = message;
  alertBox.removeAttribute("hidden");
}

function splitListInput(rawValue) {
  return rawValue
    .split(/[\r\n,，;；]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function isAlertEventType(eventType) {
  return Boolean(
    eventType &&
      (eventType.startsWith("ai_") ||
        eventType === "stealth_window" ||
        eventType === "checksum_mismatch")
  );
}

function countSessionAlerts(session) {
  return (
    Number(session.aiCount || 0) +
    Number(session.stealthCount || 0) +
    (session.checksumStatus === "mismatch" ? 1 : 0)
  );
}

function buildStatCard(label, value, subText, extraClass = "", subClass = "stat-sub") {
  return createElement("div", { class: `stat-card${extraClass}` }, [
    createElement("span", { class: "stat-label", text: label }),
    createElement("span", { class: "stat-value", text: value }),
    createElement("span", { class: subClass, text: subText }),
  ]);
}

function renderChecksumBadge(status) {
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

function renderStatusBadge(status) {
  if (status === "online") return createElement("span", { class: "badge badge-online", text: "● 在线推流" });
  if (status === "ended") return createElement("span", { class: "badge badge-ended", text: "已结束" });
  return createElement("span", { class: "badge badge-offline", text: "离线" });
}

function renderRiskBadges(risks) {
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

function renderAlertTypeBadge(alertType) {
  const labelMap = {
    checksum_mismatch: "篡改预警",
    stealth_window: "隐身反制",
    ai_window: "AI 窗口",
  };
  return createElement("span", { class: "badge badge-high", text: labelMap[alertType] || "AI 流量" });
}

function renderFilterPills(container, defs, activeKey, onSelect) {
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

function openLightbox(src, caption) {
  lightboxImg.src = src;
  lightboxCaption.textContent = caption || "";
  lightboxEl.hidden = false;
}

function closeLightbox() {
  lightboxEl.hidden = true;
  lightboxImg.removeAttribute("src");
}

lightboxClose.addEventListener("click", closeLightbox);
lightboxEl.querySelector(".lightbox-backdrop").addEventListener("click", closeLightbox);
window.addEventListener("keydown", (keyEvent) => {
  if (keyEvent.key === "Escape" && !lightboxEl.hidden) closeLightbox();
});

async function apiFetch(path, options = {}) {
  const response = await fetch(path, { credentials: "same-origin", ...options });
  if (response.status === 401 && path !== "/admin/api/login") {
    location.hash = "#/login";
    throw new Error("未登录");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || `请求失败 (${response.status})`);
  }
  return data;
}

function connectAdminStream({ onUpdate, onStatus }) {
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

function clearPageState() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  if (activeCleanup) {
    try {
      activeCleanup();
    } catch {}
    activeCleanup = null;
  }
}

logoutBtn.addEventListener("click", async () => {
  await fetch("/admin/api/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  }).catch(() => {});
  location.hash = "#/login";
});

// ======================== Login View ========================

async function handleLoginSubmit(submitEvent, passwordInput, alertBox, submitBtn) {
  submitEvent.preventDefault();
  alertBox.setAttribute("hidden", "");
  submitBtn.disabled = true;
  try {
    await apiFetch("/admin/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: passwordInput.value }),
    });
    location.hash = "#/sessions";
  } catch (err) {
    alertBox.textContent = err.message;
    alertBox.removeAttribute("hidden");
  } finally {
    submitBtn.disabled = false;
  }
}

function renderLogin() {
  topbarEl.hidden = true;
  appEl.replaceChildren();
  const brand = createElement("div", { class: "login-brand" }, [
    createElement("img", { src: "./logo.png", alt: "浙江经济职业技术学院校徽", class: "login-logo" }),
    createElement("h1", { class: "page-title", style: "font-size:19px;", text: "浙江经济职业技术学院" }),
    createElement("div", { class: "muted", style: "margin-top:4px;", text: "经院杯实时监考管理后台" }),
  ]);
  const alertBox = createElement("div", { class: "alert alert-error", hidden: "" });
  const passwordInput = createElement("input", {
    type: "password",
    class: "form-control",
    placeholder: "请输入管理密码",
    autocomplete: "current-password",
  });
  const submitBtn = createElement("button", {
    type: "submit",
    class: "btn",
    text: "登录管理后台",
    style: "width:100%;padding:10px;",
  });
  const form = createElement("form", {}, [
    createElement("div", { class: "form-group" }, [createElement("label", { text: "管理密码" }), passwordInput]),
    alertBox,
    submitBtn,
  ]);
  form.addEventListener("submit", (evt) => handleLoginSubmit(evt, passwordInput, alertBox, submitBtn));
  const card = createElement("div", { class: "card login-wrap" }, [brand, form]);
  appEl.appendChild(createElement("div", { class: "login-shell" }, card));
  passwordInput.focus();
}

// ======================== Sessions Overview View ========================

const SESSION_FILTER_DEFS = [
  { key: "all", label: "全部会话" },
  { key: "online", label: "在线推流" },
  { key: "ai", label: "AI / 隐身 / 校验预警" },
  { key: "checksum", label: "校验异常" },
  { key: "risk", label: "有风险标记" },
  { key: "ended", label: "已结束" },
];

function renderOverviewStats(statsWrap, sessions) {
  const onlineCount = sessions.filter((session) => session.status === "online").length;
  const uniqueUsers = new Set(sessions.map((session) => session.username)).size;
  const totalAlerts = sessions.reduce((acc, session) => acc + countSessionAlerts(session), 0);
  const alertSessions = sessions.filter((session) => countSessionAlerts(session) > 0).length;
  const verifiedCount = sessions.filter((session) => session.checksumStatus === "verified").length;
  const mismatchCount = sessions.filter((session) => session.checksumStatus === "mismatch").length;

  const checksumSub =
    mismatchCount > 0
      ? `已校验 ${verifiedCount} · 异常 ${mismatchCount}`
      : verifiedCount > 0
        ? "所有上报客户端均匹配白名单"
        : "可在“清理与校验”中配置白名单";
  const checksumClass = mismatchCount > 0 ? " stat-danger" : verifiedCount > 0 ? " stat-ok" : "";

  statsWrap.replaceChildren(
    buildStatCard("在线推流会话", String(onlineCount), `总会话 ${sessions.length} 个`, onlineCount > 0 ? " stat-ok" : ""),
    buildStatCard("参赛选手数", String(uniqueUsers), "按账号去重统计"),
    buildStatCard(
      "AI / 隐身 / 校验预警",
      String(totalAlerts),
      alertSessions > 0 ? `涉及 ${alertSessions} 个会话` : "暂无异常",
      totalAlerts > 0 ? " stat-danger" : ""
    ),
    buildStatCard(
      "客户端完整性校验",
      mismatchCount > 0 ? `${mismatchCount} 异常` : `${verifiedCount} 通过`,
      checksumSub,
      checksumClass
    )
  );
}

function filterSessionsList(sessions, activeFilter, searchQuery) {
  return sessions.filter((session) => {
    const alertTotal = countSessionAlerts(session);
    if (activeFilter === "online" && session.status !== "online") return false;
    if (activeFilter === "ended" && session.status !== "ended") return false;
    if (activeFilter === "ai" && alertTotal <= 0) return false;
    if (activeFilter === "checksum" && session.checksumStatus !== "mismatch" && session.checksumStatus !== "missing") {
      return false;
    }
    if (activeFilter === "risk" && (!session.risks || session.risks.length === 0)) return false;
    if (searchQuery) {
      const haystack = `${session.username || ""} ${session.clientIp || ""} ${session.id || ""} ${session.clientSha256 || ""}`.toLowerCase();
      if (!haystack.includes(searchQuery)) return false;
    }
    return true;
  });
}

function sessionPriorityScore(session) {
  return (
    (session.status === "online" ? 1000 : 0) +
    (session.checksumStatus === "mismatch" ? 600 : 0) +
    (Number(session.stealthCount || 0) > 0 ? 500 : 0) +
    (Number(session.aiCount || 0) > 0 ? 300 : 0)
  );
}

function buildSessionCardMedia(session) {
  const aiCount = Number(session.aiCount || 0);
  const stealthCount = Number(session.stealthCount || 0);
  const mediaBox = createElement("div", { class: "session-card-media" });
  if (session.lastScreenshot) {
    const shotUrl = `/admin/api/sessions/${encodeURIComponent(session.id)}/screenshots/${session.lastScreenshot.seq}`;
    const imgEl = createElement("img", { src: shotUrl, alt: `${session.username} 最新画面` });
    imgEl.addEventListener("click", () => {
      openLightbox(shotUrl, `${session.username} · 截图 #${session.lastScreenshot.seq} (${formatTime(session.lastScreenshot.capturedAt)})`);
    });
    mediaBox.appendChild(imgEl);
  } else {
    mediaBox.appendChild(createElement("span", { class: "session-card-placeholder", text: "暂无屏幕截图" }));
  }
  const topRightBadge =
    session.checksumStatus === "mismatch"
      ? createElement("span", { class: "badge badge-high", text: "校验异常" })
      : stealthCount > 0
        ? createElement("span", { class: "badge badge-high", text: `隐身反制 ${stealthCount}` })
        : aiCount > 0
          ? createElement("span", { class: "badge badge-high", text: `AI 预警 ${aiCount}` })
          : null;
  mediaBox.appendChild(
    createElement("div", { class: "session-card-overlay-top" }, [renderStatusBadge(session.status), topRightBadge])
  );
  return mediaBox;
}

function buildSessionCardBody(session, onDelete) {
  const aiCount = Number(session.aiCount || 0);
  const stealthCount = Number(session.stealthCount || 0);
  const metricChips = [
    createElement("span", { class: `metric-chip${aiCount > 0 ? " danger" : ""}`, text: `AI ${aiCount}` }),
    createElement("span", { class: `metric-chip${stealthCount > 0 ? " danger" : ""}`, text: `隐身 ${stealthCount}` }),
    renderChecksumBadge(session.checksumStatus),
  ];
  if (Number(session.switchCount || 0) > 0) {
    metricChips.push(createElement("span", { class: "metric-chip", text: `切屏 ${session.switchCount}` }));
  }
  return createElement("div", { class: "session-card-body" }, [
    createElement("div", { class: "session-card-head" }, [
      createElement("span", { class: "session-card-user", text: session.username }),
      createElement("span", { class: "muted", text: session.clientIp || "-" }),
    ]),
    createElement("div", { class: "session-card-metrics" }, metricChips),
    renderRiskBadges(session.risks),
    createElement("div", { class: "session-card-footer" }, [
      createElement("span", { class: "muted", text: formatTime(session.createdAt) }),
      createElement("div", { style: "display:flex;gap:6px;align-items:center;" }, [
        createElement("button", {
          type: "button",
          class: "btn btn-danger-outline btn-sm",
          text: "删除",
          onclick: () => onDelete(session),
        }),
        createElement("a", {
          href: `#/session/${encodeURIComponent(session.id)}`,
          class: "btn btn-sm",
          text: "实时监考 →",
        }),
      ]),
    ]),
  ]);
}

function renderSessionsGrid(container, filtered, onDelete) {
  const sorted = [...filtered].sort(
    (left, right) => sessionPriorityScore(right) - sessionPriorityScore(left) || (right.createdAt || 0) - (left.createdAt || 0)
  );
  const grid = createElement("div", { class: "sessions-grid" });
  for (const session of sorted) {
    const hasAlert = countSessionAlerts(session) > 0;
    grid.appendChild(
      createElement("div", { class: `session-card${hasAlert ? " card-alert" : ""}` }, [
        buildSessionCardMedia(session),
        buildSessionCardBody(session, onDelete),
      ])
    );
  }
  container.appendChild(grid);
}

function buildSessionTableRow(username, session, onDelete) {
  const thumbCell = createElement("td");
  if (session.lastScreenshot) {
    const shotUrl = `/admin/api/sessions/${encodeURIComponent(session.id)}/screenshots/${session.lastScreenshot.seq}`;
    const thumbImg = createElement("img", { class: "thumb", src: shotUrl, alt: "最新截图" });
    thumbImg.addEventListener("click", () => {
      openLightbox(shotUrl, `${username} · 截图 #${session.lastScreenshot.seq} (${formatTime(session.lastScreenshot.capturedAt)})`);
    });
    thumbCell.appendChild(thumbImg);
  } else {
    thumbCell.appendChild(createElement("span", { class: "muted", text: "暂无" }));
  }
  const aiCount = Number(session.aiCount || 0);
  const stealthCount = Number(session.stealthCount || 0);
  const aiBadge =
    aiCount + stealthCount > 0
      ? createElement("span", {
          class: "badge badge-high",
          text: stealthCount > 0 ? `AI ${aiCount} / 隐身 ${stealthCount}` : `${aiCount} 次`,
        })
      : createElement("span", { class: "muted", text: "0" });

  return createElement("tr", countSessionAlerts(session) > 0 ? { class: "row-ai" } : {}, [
    createElement("td", {}, renderStatusBadge(session.status)),
    createElement("td", { text: formatTime(session.createdAt) }),
    createElement("td", {}, renderChecksumBadge(session.checksumStatus)),
    createElement("td", {}, aiBadge),
    createElement("td", { text: `${session.warningCount} / ${session.eventCount}` }),
    createElement("td", { text: session.clientIp || "-" }),
    thumbCell,
    createElement("td", {}, renderRiskBadges(session.risks)),
    createElement("td", {}, createElement("div", { style: "display:flex;gap:6px;align-items:center;" }, [
      createElement("a", { href: `#/session/${encodeURIComponent(session.id)}`, class: "btn btn-secondary btn-sm", text: "详情" }),
      createElement("button", { type: "button", class: "btn btn-danger-outline btn-sm", text: "删除", onclick: () => onDelete(session) }),
    ])),
  ]);
}

function renderSessionsGroupedTable(container, filtered, onDelete) {
  const groups = new Map();
  for (const session of filtered) {
    if (!groups.has(session.username)) groups.set(session.username, []);
    groups.get(session.username).push(session);
  }
  const headers = ["状态", "开始时间", "客户端校验", "AI / 隐身", "警告/事件", "来源 IP", "最新截图", "风险标记", "操作"];
  for (const [username, userSessions] of groups.entries()) {
    const userAlertSum = userSessions.reduce((sum, session) => sum + countSessionAlerts(session), 0);
    const groupHeader = createElement("div", { class: "user-group-header" }, [
      createElement("div", { class: "user-group-title" }, [
        createElement("strong", { text: `选手：${username}` }),
        userAlertSum > 0 ? createElement("span", { class: "badge badge-high", text: `异常预警 ${userAlertSum} 次` }) : null,
      ]),
      createElement("span", { class: "muted", text: `共 ${userSessions.length} 个会话` }),
    ]);
    const tbody = createElement("tbody", {}, userSessions.map((session) => buildSessionTableRow(username, session, onDelete)));
    const tableWrap = createElement("div", { class: "table-wrap" }, [
      createElement("table", {}, [
        createElement("thead", {}, createElement("tr", {}, headers.map((text) => createElement("th", { text })))),
        tbody,
      ]),
    ]);
    container.appendChild(createElement("div", { class: "card user-group" }, [groupHeader, tableWrap]));
  }
}

function buildAlertRowItem(alertItem, isNew) {
  return createElement("div", { class: `ai-alert-item${isNew ? " new" : ""}` }, [
    createElement("div", { class: "ai-alert-body" }, [
      renderAlertTypeBadge(alertItem.type),
      createElement("span", { class: "muted", text: formatTime(alertItem.at) }),
      createElement("strong", { text: alertItem.username }),
      createElement("span", { text: alertItem.detail || alertItem.name || alertItem.type }),
    ]),
    createElement("a", {
      href: `#/session/${encodeURIComponent(alertItem.sessionId)}`,
      class: "btn btn-secondary btn-sm",
      text: "查看详情",
    }),
  ]);
}

async function fetchAndRenderAlerts(alertsCard) {
  try {
    const data = await apiFetch("/admin/api/alerts");
    const alerts = data.alerts || [];
    if (alerts.length === 0) {
      alertsCard.setAttribute("hidden", "");
      alertsCard.replaceChildren();
      alertsBaselineReady = true;
      return;
    }
    let newCount = 0;
    const listEl = createElement("div", { class: "ai-alerts-list" });
    for (const alertItem of alerts) {
      const isNew = alertsBaselineReady && !seenAlertIds.has(alertItem.id);
      if (isNew) newCount += 1;
      seenAlertIds.add(alertItem.id);
      listEl.appendChild(buildAlertRowItem(alertItem, isNew));
    }
    alertsCard.replaceChildren(
      createElement("div", { class: "ai-alerts-header" }, [
        createElement("strong", { style: "font-size:15px;color:var(--danger);", text: `AI / 隐身 / 篡改实时预警（最近 ${alerts.length} 条）` }),
        createElement("span", { class: "muted", text: "检测到 AI 流量、本地模型、隐身浮窗或考生端被篡改时实时推送预警" }),
      ]),
      listEl
    );
    alertsCard.removeAttribute("hidden");
    if (newCount > 0) document.title = `【异常预警 ${newCount}】监考管理后台`;
    alertsBaselineReady = true;
  } catch {}
}

function updateLiveSyncBadgeEl(liveSyncPill, liveSyncText, autoRefresh, streamState, lastSyncMs) {
  liveSyncPill.classList.toggle("paused", !autoRefresh);
  if (!autoRefresh) {
    liveSyncText.textContent = "已暂停自动刷新";
    return;
  }
  const timeNote = lastSyncMs ? ` · ${new Date(lastSyncMs).toLocaleTimeString("zh-CN", { hour12: false })}` : "";
  if (streamState === "connected") liveSyncText.textContent = `实时推送已连接${timeNote}`;
  else if (streamState === "reconnecting") liveSyncText.textContent = `推送重连中 (轮询兜底)${timeNote}`;
  else liveSyncText.textContent = `自动刷新中${timeNote}`;
}

function buildSessionsHeader(liveSyncPill, accessHint, toggleAutoBtn, onRefreshNow) {
  return createElement("div", { class: "page-header" }, [
    createElement("div", {}, [
      createElement("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;" }, [
        createElement("h1", { class: "page-title", text: "CTF 监考会话总览" }),
        liveSyncPill,
      ]),
      createElement("div", { class: "muted", text: "多会话并排实时监控墙 · 聚焦 AI/Agent、防隐身与客户端校验和（CTF 模式免切屏误报）" }),
      accessHint,
    ]),
    createElement("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;" }, [
      toggleAutoBtn,
      createElement("a", { href: "#/maintenance", class: "btn btn-secondary btn-sm", text: "清理与校验" }),
      createElement("button", { type: "button", class: "btn btn-sm", text: "立即刷新", onclick: onRefreshNow }),
    ]),
  ]);
}

function buildSessionsToolbar(state, onRender) {
  const filterBar = createElement("div", { class: "filter-pills" });
  renderFilterPills(filterBar, SESSION_FILTER_DEFS, state.currentFilter, (nextKey) => {
    state.currentFilter = nextKey;
    onRender();
  });
  const searchInput = createElement("input", {
    type: "search",
    class: "search-input",
    placeholder: "搜索考生账号 / 来源 IP / 会话 ID…",
  });
  searchInput.addEventListener("input", () => {
    state.searchQuery = searchInput.value.trim().toLowerCase();
    onRender();
  });
  const gridViewBtn = createElement("button", { type: "button", class: "active", text: "并排卡片" });
  const tableViewBtn = createElement("button", { type: "button", text: "分组表格" });
  gridViewBtn.onclick = () => {
    state.viewMode = "grid";
    gridViewBtn.classList.add("active");
    tableViewBtn.classList.remove("active");
    onRender();
  };
  tableViewBtn.onclick = () => {
    state.viewMode = "table";
    tableViewBtn.classList.add("active");
    gridViewBtn.classList.remove("active");
    onRender();
  };
  return createElement("div", { class: "card toolbar-card" }, [
    filterBar,
    createElement("div", { class: "toolbar-right" }, [
      searchInput,
      createElement("div", { class: "view-toggle" }, [gridViewBtn, tableViewBtn]),
    ]),
  ]);
}

function loadAccessHintMeta(accessHint) {
  apiFetch("/admin/api/meta")
    .then((meta) => {
      if (!meta?.publicHost) return;
      const ifaceLabel = meta.publicIface ? ` · ${meta.publicIface}` : "";
      const primaryWs = meta.wsPath
        ? `ws://${meta.publicHost}:${meta.httpPort}${meta.wsPath}`
        : `ws://${meta.publicHost}:${meta.wsPort}`;
      const legacyWs = meta.wsPath && meta.wsPort > 0 ? ` (兼容 ws://${meta.publicHost}:${meta.wsPort})` : "";
      accessHint.textContent = `接入地址：http://${meta.publicHost}:${meta.httpPort}  |  ${primaryWs}${legacyWs}${ifaceLabel}`;
      accessHint.removeAttribute("hidden");
    })
    .catch(() => {});
}

function renderFilteredSessionsView(contentEl, state, onDelete) {
  contentEl.replaceChildren();
  const filtered = filterSessionsList(state.cachedSessions, state.currentFilter, state.searchQuery);
  if (filtered.length === 0) {
    const emptyText = state.cachedSessions.length === 0 ? "暂无考生监考会话记录。" : "当前筛选条件下没有匹配的会话。";
    contentEl.appendChild(
      createElement("div", { class: "card" }, createElement("p", { class: "muted", style: "margin:0;text-align:center;padding:12px 0;", text: emptyText }))
    );
    return;
  }
  if (state.viewMode === "grid") renderSessionsGrid(contentEl, filtered, onDelete);
  else renderSessionsGroupedTable(contentEl, filtered, onDelete);
}

function createSessionsPageState() {
  return {
    currentFilter: "all", searchQuery: "", viewMode: "grid", cachedSessions: [],
    autoRefresh: true, streamState: "connecting", refreshDebounce: null, closeStream: null, unmounted: false,
  };
}

function buildAutoRefreshButton(state, liveSyncPill, liveSyncText, refreshAll) {
  const toggleBtn = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "暂停实时刷新",
    onclick: () => {
      state.autoRefresh = !state.autoRefresh;
      toggleBtn.textContent = state.autoRefresh ? "暂停实时刷新" : "恢复实时刷新";
      updateLiveSyncBadgeEl(liveSyncPill, liveSyncText, state.autoRefresh, state.streamState);
      if (state.autoRefresh) refreshAll();
    },
  });
  return toggleBtn;
}

async function confirmAndDeleteSession(session, reloadAll) {
  if (!confirm(`确定删除选手「${session.username}」的会话 (${session.id}) 及其全部事件和截图文件吗？此操作不可恢复。`)) return;
  try {
    await apiFetch(`/admin/api/sessions/${encodeURIComponent(session.id)}`, { method: "DELETE" });
    await reloadAll();
  } catch (err) {
    alert(`删除失败：${err.message}`);
  }
}

async function fetchAndRenderSessionsList(state, els, redrawSessions) {
  if (state.unmounted) return;
  try {
    const data = await apiFetch("/admin/api/sessions");
    if (state.unmounted) return;
    state.cachedSessions = data.sessions || [];
    renderOverviewStats(els.statsWrap, state.cachedSessions);
    redrawSessions();
    updateLiveSyncBadgeEl(els.liveSyncPill, els.liveSyncText, state.autoRefresh, state.streamState, Date.now());
  } catch (err) {
    if (err.message !== "未登录") els.content.replaceChildren(createElement("div", { class: "alert alert-error", text: err.message }));
  }
}

function attachSessionsRealtimeSync(state, liveSyncPill, liveSyncText, refreshAll) {
  activeCleanup = () => {
    state.unmounted = true;
    if (state.refreshDebounce) { clearTimeout(state.refreshDebounce); state.refreshDebounce = null; }
    try { state.closeStream?.(); } catch {}
  };
  state.closeStream = connectAdminStream({
    onStatus: (nextStatus) => {
      state.streamState = nextStatus;
      updateLiveSyncBadgeEl(liveSyncPill, liveSyncText, state.autoRefresh, state.streamState);
    },
    onUpdate: () => {
      if (state.unmounted || !state.autoRefresh || state.refreshDebounce) return;
      state.refreshDebounce = setTimeout(() => { state.refreshDebounce = null; if (!state.unmounted && state.autoRefresh) refreshAll(); }, 220);
    },
  });
  pollTimer = setInterval(() => { if (state.autoRefresh) refreshAll(); }, 10000);
}

async function renderSessions() {
  topbarEl.hidden = false;
  setActiveNav("sessions");
  appEl.replaceChildren();

  const state = createSessionsPageState();
  const liveSyncText = createElement("span", { text: "实时推送连接中…" });
  const liveSyncPill = createElement("span", { class: "live-sync-pill" }, [createElement("span", { class: "live-sync-dot" }), liveSyncText]);
  const els = {
    liveSyncText,
    liveSyncPill,
    statsWrap: createElement("div", { class: "stats-grid" }),
    alertsCard: createElement("div", { class: "card ai-alerts-card", hidden: "" }),
    accessHint: createElement("div", { class: "access-pill", hidden: "" }),
    content: createElement("div"),
  };
  const loadSessions = () => fetchAndRenderSessionsList(state, els, redrawSessions);
  const refreshAll = () => { loadSessions(); fetchAndRenderAlerts(els.alertsCard); };
  const reloadAll = () => Promise.all([loadSessions(), fetchAndRenderAlerts(els.alertsCard)]);
  const redrawSessions = () => renderFilteredSessionsView(els.content, state, (session) => confirmAndDeleteSession(session, reloadAll));
  const toggleAutoBtn = buildAutoRefreshButton(state, liveSyncPill, liveSyncText, refreshAll);

  appEl.append(buildSessionsHeader(liveSyncPill, els.accessHint, toggleAutoBtn, refreshAll), els.statsWrap, els.alertsCard, buildSessionsToolbar(state, redrawSessions), els.content);
  loadAccessHintMeta(els.accessHint);
  await reloadAll();
  attachSessionsRealtimeSync(state, liveSyncPill, liveSyncText, refreshAll);
}

// ======================== Session Detail View ========================

function buildSessionIndexes(events, screenshots) {
  const shotsByEventId = new Map();
  for (const screenshot of screenshots) {
    if (!screenshot.eventId) continue;
    if (!shotsByEventId.has(screenshot.eventId)) shotsByEventId.set(screenshot.eventId, []);
    shotsByEventId.get(screenshot.eventId).push(screenshot);
  }
  const eventTypeById = new Map();
  for (const eventItem of events) {
    if (eventItem.id) eventTypeById.set(eventItem.id, eventItem.type || "");
  }
  return { shotsByEventId, eventTypeById };
}

function checksumStatusLabel(checksumStatus) {
  const labels = {
    verified: "已通过",
    mismatch: "不匹配",
    missing: "未上报",
    disabled: "已关闭",
  };
  return labels[checksumStatus] || "未设白名单";
}

function renderDetailStatsGrid(detailStats, statusBadgeHost, session, eventsCount, shotsCount) {
  const aiCount = Number(session.aiCount || 0);
  const stealthCount = Number(session.stealthCount || 0);
  const checksumStatus = session.checksumStatus || "unconfigured";
  const checksumClass = checksumStatus === "mismatch" ? " stat-danger" : checksumStatus === "verified" ? " stat-ok" : "";
  statusBadgeHost.replaceChildren(renderStatusBadge(session.status));
  detailStats.replaceChildren(
    buildStatCard(
      "AI / 隐身预警",
      `${aiCount} / ${stealthCount}`,
      aiCount + stealthCount > 0 ? "建议重点核查下方时间线与截图" : "未发现 AI 或隐身痕迹",
      aiCount + stealthCount > 0 ? " stat-danger" : ""
    ),
    buildStatCard("客户端完整性校验", checksumStatusLabel(checksumStatus), shortHash(session.clientSha256), checksumClass, "stat-sub mono"),
    buildStatCard("警告 / 总事件", `${session.warningCount ?? 0} / ${eventsCount}`, "包含系统与监考事件"),
    buildStatCard("已留存截图", String(shotsCount), "含定时截屏与异常连拍")
  );
}

function renderDetailHeader(session, detailSyncPill, statusBadgeHost, onRefresh) {
  return createElement("div", { class: "page-header" }, [
    createElement("div", {}, [
      createElement("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;" }, [
        createElement("h1", { class: "page-title", text: `考生监考详情：${session.username}` }),
        detailSyncPill,
      ]),
      createElement("div", { class: "muted", text: `会话 ID：${session.id} · 开始于 ${formatTime(session.createdAt)}` }),
    ]),
    createElement("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;" }, [
      statusBadgeHost,
      createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "刷新数据", onclick: onRefresh }),
      createElement("a", { href: `/admin/api/sessions/${encodeURIComponent(session.id)}/events.csv`, class: "btn btn-secondary btn-sm", text: "导出事件 CSV" }),
      createElement("button", {
        type: "button",
        class: "btn btn-danger-outline btn-sm",
        text: "删除会话",
        onclick: async () => {
          if (!confirm(`确定删除选手「${session.username}」的会话及其全部截图与事件吗？此操作不可恢复。`)) return;
          try {
            await apiFetch(`/admin/api/sessions/${encodeURIComponent(session.id)}`, { method: "DELETE" });
            location.hash = "#/sessions";
          } catch (err) {
            alert(`删除失败：${err.message}`);
          }
        },
      }),
      createElement("a", { href: "#/sessions", class: "btn btn-secondary btn-sm", text: "返回列表" }),
    ]),
  ]);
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

function renderDetailChecksumValue(checksumValEl, session, onRefresh) {
  checksumValEl.replaceChildren(renderChecksumBadge(session.checksumStatus));
  if (!session.clientSha256) return;
  checksumValEl.appendChild(createElement("div", { class: "mono muted", style: "margin-top:4px;", text: session.clientSha256 }));
  const actionRow = createElement("div", { style: "display:flex;gap:6px;margin-top:6px;flex-wrap:wrap;" });
  const copyBtn = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "复制 SHA-256",
    onclick: () => copyText(session.clientSha256, copyBtn),
  });
  actionRow.appendChild(copyBtn);
  if (session.checksumStatus !== "verified") {
    const trustBtn = createElement("button", {
      type: "button", class: "btn btn-sm", text: "信任此校验和",
      onclick: async () => {
        trustBtn.disabled = true;
        try {
          await apiFetch("/admin/api/checksums/trust", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ sha256: session.clientSha256 }),
          });
          await onRefresh();
        } catch (err) {
          alert(`加入白名单失败：${err.message}`);
        } finally {
          trustBtn.disabled = false;
        }
      },
    });
    actionRow.appendChild(trustBtn);
  }
  checksumValEl.appendChild(actionRow);
}

function buildSessionInfoCard(session, device, riskBadgesHost, checksumValEl, aiCountValEl) {
  const displaysText = Array.isArray(device.displays)
    ? device.displays.length === 0
      ? "[] (空数组)"
      : device.displays.map((d) => `${d.width}x${d.height}${d.isPrimary ? "(主)" : ""}${d.isInternal ? "(内置)" : ""}`).join("；")
    : "未上报";
  const rows = [
    ["来源 IP", session.clientIp || "-"],
    ["客户端校验", checksumValEl],
    ["客户端版本", session.clientVersion ? `v${session.clientVersion}` : (device.browser || "-")],
    ["安装标识", session.installationId || "-"],
    ["设备指纹", session.fingerprint || "-"],
    ["操作系统/平台", device.platform || "-"],
    ["CPU", device.cpu ? `${device.cpu.modelName || ""} (${device.cpu.numOfProcessors || "?"}核)` : "-"],
    ["内存", device.memoryGiB ? `${device.memoryGiB} GiB` : "-"],
    ["显示器", displaysText],
    ["GPU 渲染器", device.gpu?.renderer || "-"],
    ["自动化标记", device.webdriver ? "是 (webdriver=true)" : "否"],
    ["AI / 隐身预警", aiCountValEl],
  ];
  const gridChildren = [];
  for (const [label, value] of rows) {
    gridChildren.push(createElement("div", { class: "kv-key", text: label }));
    gridChildren.push(typeof value === "string" ? createElement("div", { class: "kv-val", text: value }) : value);
  }
  return createElement("div", { class: "card" }, [
    createElement("h2", { class: "section-title", style: "margin-bottom:12px;", text: "风险评估与设备信息" }),
    riskBadgesHost,
    createElement("div", { class: "kv-grid" }, gridChildren),
  ]);
}

function buildTimelineEventItem(sessionId, eventItem, burstShots) {
  const isAiEvent = isAlertEventType(eventItem.type);
  const itemEl = createElement("div", {
    class: `event-item${eventItem.level === "warning" ? " warning" : ""}${isAiEvent ? " ai" : ""}`,
  });
  itemEl.appendChild(
    createElement("div", { class: "event-head" }, [
      createElement("strong", { text: `${eventItem.name || eventItem.type} (${eventItem.type})` }),
      createElement("span", { class: "muted", text: formatTime(eventItem.at) }),
    ])
  );
  if (eventItem.detail) itemEl.appendChild(createElement("div", { style: "font-size:13px;", text: eventItem.detail }));
  if (eventItem.url) itemEl.appendChild(createElement("div", { class: "muted", text: eventItem.url }));
  if (burstShots && burstShots.length > 0) {
    const burstTitle = eventItem.type === "stealth_window" ? "隐身反制连拍" : isAiEvent ? "AI 检测连拍" : "切屏连拍";
    const burstWrap = createElement("div", { class: "event-burst" });
    for (const burstShot of burstShots) {
      const shotUrl = `/admin/api/sessions/${encodeURIComponent(sessionId)}/screenshots/${burstShot.seq}`;
      const imgEl = createElement("img", { class: "thumb", src: shotUrl, alt: `连拍 #${burstShot.seq}` });
      imgEl.addEventListener("click", () => openLightbox(shotUrl, `${burstTitle} #${burstShot.seq} · ${formatTime(burstShot.capturedAt)}`));
      burstWrap.appendChild(imgEl);
    }
    itemEl.appendChild(burstWrap);
  }
  return itemEl;
}

function renderEventsTimeline(timelineEl, sessionId, events, shotsByEventId, eventFilter) {
  timelineEl.replaceChildren();
  const filtered = events.filter((eventItem) => {
    if (eventFilter === "ai") return isAlertEventType(eventItem.type);
    if (eventFilter === "warning") return eventItem.level === "warning";
    if (eventFilter === "switch") return eventItem.type === "screen_switch" || eventItem.type === "window_away";
    return true;
  });
  if (filtered.length === 0) {
    timelineEl.appendChild(createElement("p", { class: "muted", text: "当前筛选条件下暂无事件" }));
    return;
  }
  for (const eventItem of filtered) {
    timelineEl.appendChild(buildTimelineEventItem(sessionId, eventItem, shotsByEventId.get(eventItem.id)));
  }
}

function renderShotsWall(shotsGrid, sessionId, screenshots, eventTypeById, shotFilter) {
  shotsGrid.replaceChildren();
  const filtered = screenshots.filter((shot) => (shotFilter === "burst" ? Boolean(shot.eventId) : true));
  if (filtered.length === 0) {
    shotsGrid.appendChild(createElement("p", { class: "muted", text: "暂无匹配截图" }));
    return;
  }
  for (const shot of filtered) {
    const shotUrl = `/admin/api/sessions/${encodeURIComponent(sessionId)}/screenshots/${shot.seq}`;
    const imgEl = createElement("img", { src: shotUrl, alt: `截图 #${shot.seq}` });
    imgEl.addEventListener("click", () => openLightbox(shotUrl, `截图 #${shot.seq} · ${formatTime(shot.capturedAt)} · ${shot.url || ""}`));
    const eventType = shot.eventId ? eventTypeById.get(shot.eventId) || "" : "";
    const isAiShot = shot.eventId && (eventType.startsWith("ai_") || eventType === "stealth_window");
    const burstLabel = shot.eventId
      ? eventType === "stealth_window" ? " · 隐身反制连拍" : eventType.startsWith("ai_") ? " · AI 检测连拍" : " · 切屏连拍"
      : "";
    shotsGrid.appendChild(
      createElement("div", { class: `shot-card${isAiShot ? " shot-ai" : ""}` }, [
        imgEl,
        createElement("div", { class: "shot-meta", text: `#${shot.seq} · ${formatTime(shot.capturedAt)}${burstLabel}` }),
      ])
    );
  }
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
  };
  peer.onicecandidate = (iceEvent) => {
    if (iceEvent.candidate && liveCtx.viewerSocket?.readyState === WebSocket.OPEN) {
      liveCtx.viewerSocket.send(JSON.stringify({ type: "ice", candidate: iceEvent.candidate }));
    }
  };
  peer.onconnectionstatechange = () => {
    if (!liveCtx.peerConnection) return;
    if (liveCtx.peerConnection.connectionState === "connected") liveCtx.videoStatus.textContent = "实时直播中";
    else if (["failed", "disconnected"].includes(liveCtx.peerConnection.connectionState)) {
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
  updateLiveFrameStatus(liveCtx, parsed.displayIndex, "二进制直推");
}

async function handleViewerSignalingMessage(liveCtx, msg, pendingIce) {
  if (msg.type === "auth_ok") liveCtx.videoStatus.textContent = "等待考生端推流…";
  else if (msg.type === "publisher_offline") liveCtx.videoStatus.textContent = "考生端当前离线";
  else if (msg.type === "publisher_online") liveCtx.videoStatus.textContent = "考生端已上线，等待画面…";
  else if (msg.type === "display_list" && Array.isArray(msg.displays)) {
    liveCtx.availableDisplays = msg.displays;
    liveCtx.selectedDisplayIndex = typeof msg.selected === "number" ? msg.selected : null;
    liveCtx.renderDisplaySwitcher();
  } else if (msg.type === "live_frame" && typeof msg.data === "string") {
    revokeLiveObjectUrl(liveCtx);
    liveCtx.videoEl.hidden = true;
    liveCtx.liveImgEl.hidden = false;
    liveCtx.liveImgEl.src = `data:image/jpeg;base64,${msg.data}`;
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
  } else if (msg.type === "error") liveCtx.videoStatus.textContent = msg.error || "连接异常";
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

async function connectViewerLiveStream(liveCtx, sessionId, meta) {
  if (liveCtx.closed) return;
  try { liveCtx.peerConnection?.close(); } catch {}
  try { liveCtx.viewerSocket?.close(); } catch {}
  liveCtx.peerConnection = null;
  liveCtx.videoEl.srcObject = null;
  liveCtx.videoEl.hidden = false;
  liveCtx.liveImgEl.hidden = true;
  revokeLiveObjectUrl(liveCtx);
  liveCtx.liveImgEl.removeAttribute("src");
  liveCtx.videoStatus.textContent = "正在申请观看票据…";

  try {
    const { ticket } = await apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}/viewer-ticket`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
    });
    if (liveCtx.closed) return;
    const viewerSocket = new WebSocket(buildViewerWsUrl(meta));
    viewerSocket.binaryType = "arraybuffer";
    liveCtx.viewerSocket = viewerSocket;
    const pendingIce = [];
    viewerSocket.onopen = () => {
      viewerSocket.send(JSON.stringify({
        type: "auth",
        role: "viewer",
        sessionId,
        ticket,
        capabilities: ["binary_live_frame"],
      }));
    };
    viewerSocket.onmessage = async (wsEvent) => {
      if (liveCtx.closed) return;
      if (wsEvent.data instanceof ArrayBuffer) {
        renderBinaryLiveFrame(liveCtx, wsEvent.data);
        return;
      }
      if (wsEvent.data instanceof Blob) {
        renderBinaryLiveFrame(liveCtx, await wsEvent.data.arrayBuffer());
        return;
      }
      if (typeof wsEvent.data !== "string") return;
      try {
        await handleViewerSignalingMessage(liveCtx, JSON.parse(wsEvent.data), pendingIce);
      } catch {}
    };
    viewerSocket.onclose = () => {
      revokeLiveObjectUrl(liveCtx);
      if (!liveCtx.closed) liveCtx.videoStatus.textContent = "实时连接已断开";
    };
  } catch (err) {
    liveCtx.videoStatus.textContent = err.message || "无法连接直播";
  }
}

function buildDetailEventFilterDefs(events) {
  const switchCount = events.filter((evt) => evt.type === "screen_switch" || evt.type === "window_away").length;
  const defs = [
    { key: "all", label: `全部 (${events.length})` },
    { key: "ai", label: `AI / 隐身 / 校验 (${events.filter((evt) => isAlertEventType(evt.type)).length})` },
    { key: "warning", label: `仅警告 (${events.filter((evt) => evt.level === "warning").length})` },
  ];
  if (switchCount > 0) defs.push({ key: "switch", label: `切屏 (${switchCount})` });
  return defs;
}

function createDetailLiveContext(device, reconnectBtn) {
  const videoEl = createElement("video", { autoplay: "", muted: "", playsinline: "" });
  const liveImgEl = createElement("img", { alt: "实时屏幕画面", hidden: "" });
  const videoStatus = createElement("div", { class: "video-status", text: "准备连接实时画面…" });
  const displaySwitcherEl = createElement("div", { class: "display-switcher" });
  const liveCtx = {
    closed: false, peerConnection: null, viewerSocket: null, liveObjectUrl: null, videoEl, liveImgEl, videoStatus,
    availableDisplays: buildInitialDisplays(device), selectedDisplayIndex: null,
    renderDisplaySwitcher() {
      renderDisplaySwitcherBar(displaySwitcherEl, liveCtx.availableDisplays, liveCtx.selectedDisplayIndex, (idx) => {
        liveCtx.selectedDisplayIndex = idx;
        liveCtx.renderDisplaySwitcher();
        if (liveCtx.viewerSocket?.readyState === WebSocket.OPEN) {
          liveCtx.viewerSocket.send(JSON.stringify({ type: "select_display", displayIndex: idx }));
          liveCtx.videoStatus.textContent = idx === null ? "正在切换到全部屏幕…" : `正在切换到屏幕 ${idx + 1}…`;
        }
      });
    },
  };
  liveCtx.renderDisplaySwitcher();
  const liveCard = createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [createElement("h2", { class: "section-title", text: "实时屏幕画面" }), reconnectBtn]),
    displaySwitcherEl,
    createElement("div", { class: "video-box" }, [videoEl, liveImgEl, videoStatus]),
  ]);
  return { liveCtx, liveCard };
}

function createDetailSectionState(detail, refreshDetailData) {
  const state = {
    session: detail.session, events: detail.events || [], screenshots: detail.screenshots || [],
    eventFilter: "all", shotFilter: "all",
    statusBadgeHost: createElement("span"), detailStats: createElement("div", { class: "stats-grid" }),
    riskBadgesHost: createElement("div", { style: "margin-bottom:14px;" }),
    aiCountValEl: createElement("div", { class: "kv-val" }), checksumValEl: createElement("div", { class: "kv-val" }),
    evtFilterBar: createElement("div", { class: "filter-pills" }), timelineEl: createElement("div", { class: "timeline" }),
    shotFilterBar: createElement("div", { class: "filter-pills" }), shotsGrid: createElement("div", { class: "shot-grid" }),
  };
  state.renderAll = () => {
    const { shotsByEventId, eventTypeById } = buildSessionIndexes(state.events, state.screenshots);
    renderDetailStatsGrid(state.detailStats, state.statusBadgeHost, state.session, state.events.length, state.screenshots.length);
    state.riskBadgesHost.replaceChildren(renderRiskBadges(state.session.risks));
    state.aiCountValEl.textContent = `${Number(state.session.aiCount || 0)} 次 (隐身 ${Number(state.session.stealthCount || 0)} 次)`;
    renderDetailChecksumValue(state.checksumValEl, state.session, refreshDetailData);
    renderFilterPills(state.evtFilterBar, buildDetailEventFilterDefs(state.events), state.eventFilter, (key) => {
      state.eventFilter = key;
      renderEventsTimeline(state.timelineEl, state.session.id, state.events, shotsByEventId, state.eventFilter);
    });
    renderEventsTimeline(state.timelineEl, state.session.id, state.events, shotsByEventId, state.eventFilter);
    const shotDefs = [
      { key: "all", label: `全部截图 (${state.screenshots.length})` },
      { key: "burst", label: `仅触发连拍 (${state.screenshots.filter((sc) => sc.eventId).length})` },
    ];
    renderFilterPills(state.shotFilterBar, shotDefs, state.shotFilter, (key) => {
      state.shotFilter = key;
      renderShotsWall(state.shotsGrid, state.session.id, state.screenshots, eventTypeById, state.shotFilter);
    });
    renderShotsWall(state.shotsGrid, state.session.id, state.screenshots, eventTypeById, state.shotFilter);
  };
  return state;
}

function attachDetailRealtimeSync(sessionId, liveCtx, detailSyncText, refreshDetailData) {
  let detailRefreshTimer = null;
  const closeStream = connectAdminStream({
    onStatus: (nextStatus) => {
      if (nextStatus === "connected") detailSyncText.textContent = "实时推送已连接";
      else if (nextStatus === "reconnecting") detailSyncText.textContent = "推送重连中…";
    },
    onUpdate: (payload) => {
      if (liveCtx.closed) return;
      if (payload.kind === "resync" || !payload.sessionId || payload.sessionId === sessionId) {
        if (detailRefreshTimer) return;
        detailRefreshTimer = setTimeout(() => { detailRefreshTimer = null; refreshDetailData(); }, 250);
      }
    },
  });
  activeCleanup = () => {
    liveCtx.closed = true;
    if (detailRefreshTimer) { clearTimeout(detailRefreshTimer); detailRefreshTimer = null; }
    try { closeStream?.(); } catch {}
    try { liveCtx.peerConnection?.close(); } catch {}
    try { liveCtx.viewerSocket?.close(); } catch {}
    revokeLiveObjectUrl(liveCtx);
  };
  pollTimer = setInterval(refreshDetailData, 15000);
}

function createDetailRefresher(sessionId, liveCtx, view, detailSyncText) {
  return async () => {
    if (liveCtx.closed) return;
    try {
      const next = await apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}`);
      if (liveCtx.closed) return;
      view.session = next.session;
      view.events = next.events || [];
      view.screenshots = next.screenshots || [];
      view.renderAll();
      detailSyncText.textContent = `实时同步 · ${new Date().toLocaleTimeString("zh-CN", { hour12: false })}`;
    } catch {}
  };
}

function mountSessionDetailLayout(view, detailSyncPill, liveCard, refreshDetailData) {
  const infoCard = buildSessionInfoCard(view.session, view.session.device || {}, view.riskBadgesHost, view.checksumValEl, view.aiCountValEl);
  const eventsCard = createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [createElement("h2", { class: "section-title", text: "事件时间线" }), view.evtFilterBar]),
    view.timelineEl,
  ]);
  const shotsCard = createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [createElement("h2", { class: "section-title", text: "截图证据墙" }), view.shotFilterBar]),
    view.shotsGrid,
  ]);
  appEl.append(
    renderDetailHeader(view.session, detailSyncPill, view.statusBadgeHost, refreshDetailData),
    view.detailStats,
    createElement("div", { class: "detail-grid" }, [liveCard, infoCard]),
    eventsCard,
    shotsCard
  );
}

async function renderSessionDetail(sessionId) {
  topbarEl.hidden = false;
  setActiveNav("sessions");
  appEl.replaceChildren();
  let meta, detail;
  try {
    [meta, detail] = await Promise.all([
      apiFetch("/admin/api/meta"),
      apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}`),
    ]);
  } catch (err) {
    appEl.appendChild(createElement("div", { class: "alert alert-error", text: err.message }));
    return;
  }

  const detailSyncText = createElement("span", { text: "实时刷新中" });
  const detailSyncPill = createElement("span", { class: "live-sync-pill" }, [createElement("span", { class: "live-sync-dot" }), detailSyncText]);
  const reconnectBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "重连直播" });
  const { liveCtx, liveCard } = createDetailLiveContext(detail.session.device || {}, reconnectBtn);
  let refreshDetailData = () => {};
  const view = createDetailSectionState(detail, () => refreshDetailData());
  refreshDetailData = createDetailRefresher(sessionId, liveCtx, view, detailSyncText);

  view.renderAll();
  attachDetailRealtimeSync(sessionId, liveCtx, detailSyncText, refreshDetailData);
  mountSessionDetailLayout(view, detailSyncPill, liveCard, refreshDetailData);
  reconnectBtn.addEventListener("click", () => connectViewerLiveStream(liveCtx, view.session.id, meta));
  if (view.session.status !== "ended") connectViewerLiveStream(liveCtx, view.session.id, meta);
  else liveCtx.videoStatus.textContent = "考试会话已结束";
}

// ======================== Settings View ========================

function createCheckboxControl(checked) {
  const inputEl = createElement("input", { type: "checkbox" });
  inputEl.checked = Boolean(checked);
  return inputEl;
}

function buildCheckboxRow(inputEl, labelText) {
  return createElement("div", { class: "checkbox-row" }, [inputEl, createElement("span", { text: labelText })]);
}

function createRuleTextarea(values, placeholder, rows = "3") {
  const textarea = createElement("textarea", { class: "form-control mono", rows, placeholder });
  textarea.value = (values || []).join("\n");
  return textarea;
}

function createDetectionRuleControls(policy) {
  const rules = policy.detectionRules || {};
  const rulesVersionBadge = createElement("span", {
    class: "badge badge-info",
    text: `当前规则版本 v${policy.rulesVersion || 1}`,
  });
  return {
    rulesVersionBadge,
    ruleDomainsInput: createRuleTextarea(rules.domains, "每行一个域名，如 my-ai-relay.com（与内置规则叠加生效）"),
    ruleProcessesInput: createRuleTextarea(rules.processes, "每行一个进程名，如 custom-agent.exe 或 todesk.exe"),
    ruleCmdlinesInput: createRuleTextarea(rules.cmdlines, "每行一个命令行特征关键词，如 --openai-proxy"),
    ruleApiPathsInput: createRuleTextarea(rules.apiPaths, "每行一个 API 路径特征，如 /v2/chat/completions"),
    ruleWindowKeywordsInput: createRuleTextarea(rules.windowKeywords, "每行一个窗口标题关键词，如 远程协助"),
    ruleRemotePortsInput: createElement("input", {
      type: "text",
      class: "form-control mono",
      value: (rules.remotePorts || []).join(", "),
      placeholder: "逗号分隔自定义远控端口，如 3389, 5900, 21116（内置已含向日葵/ToDesk/AnyDesk/RustDesk/TeamViewer/VNC/RDP）",
    }),
  };
}

function collectDetectionRulesPayload(controls) {
  return {
    domains: splitListInput(controls.ruleDomainsInput.value),
    processes: splitListInput(controls.ruleProcessesInput.value),
    cmdlines: splitListInput(controls.ruleCmdlinesInput.value),
    apiPaths: splitListInput(controls.ruleApiPathsInput.value),
    windowKeywords: splitListInput(controls.ruleWindowKeywordsInput.value),
    remotePorts: splitListInput(controls.ruleRemotePortsInput.value),
  };
}

function buildDetectionRulesSection(controls) {
  return createElement("div", { class: "settings-section" }, [
    createElement("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px;" }, [
      createElement("h2", { class: "settings-section-title", style: "margin:0;", text: "自定义 AI / 远控黑名单规则（实时热更新）" }),
      controls.rulesVersionBadge,
    ]),
    createElement("div", { class: "muted", style: "margin-bottom:10px;", text: "保存后在线客户端将在下一次心跳自动拉取并生效，无需重启；留空则使用客户端内置 AI + 向日葵/ToDesk/AnyDesk/RustDesk/TeamViewer/VNC/RDP 规则。" }),
    createElement("div", { class: "form-row" }, [
      createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义黑名单域名（domains）" }), controls.ruleDomainsInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义黑名单进程（processes）" }), controls.ruleProcessesInput]),
    ]),
    createElement("div", { class: "form-row" }, [
      createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义命令行特征（cmdlines）" }), controls.ruleCmdlinesInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义 API 路径特征（apiPaths）" }), controls.ruleApiPathsInput]),
    ]),
    createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义窗口标题关键词（windowKeywords）" }), controls.ruleWindowKeywordsInput]),
    createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义远控高危端口（remotePorts，1-65535）" }), controls.ruleRemotePortsInput]),
  ]);
}

function createSettingsControls(policy) {
  const allowedOriginsInput = createElement("textarea", { class: "form-control", rows: "3" });
  allowedOriginsInput.value = (policy.allowedOrigins || []).join("\n");
  const examNoticeInput = createElement("textarea", { class: "form-control", rows: "4" });
  examNoticeInput.value = policy.examNotice || "";
  const allowedUsernamesInput = createElement("textarea", {
    class: "form-control", rows: "4", placeholder: "每行一个考生账号，留空表示允许任意账号",
  });
  allowedUsernamesInput.value = (policy.allowedUsernames || []).join("\n");
  const intervalSelect = createElement(
    "select",
    { class: "form-control" },
    [5, 10, 15, 30, 60].map((seconds) => {
      const optionEl = createElement("option", { value: String(seconds), text: `${seconds} 秒` });
      if (policy.screenshotIntervalSeconds === seconds) optionEl.selected = true;
      return optionEl;
    })
  );
  return {
    enabledInput: createCheckboxControl(policy.enabled),
    examUrlInput: createElement("input", { type: "text", class: "form-control", value: policy.examUrl }),
    allowedOriginsInput,
    intervalSelect,
    switchIntervalInput: createElement("input", { type: "number", class: "form-control", min: "1", max: "60", value: String(policy.switchInterval ?? 2) }),
    switchCountInput: createElement("input", { type: "number", class: "form-control", min: "1", max: "30", value: String(policy.switchCount ?? 3) }),
    examNoticeInput,
    collectDeviceInput: createCheckboxControl(policy.features?.collectDevice),
    vmCheckInput: createCheckboxControl(policy.features?.vmCheck),
    blockVmInput: createCheckboxControl(policy.features?.blockSuspectedVM),
    aiDetectInput: createCheckboxControl(policy.features?.aiDetect !== false),
    screenSwitchInput: createCheckboxControl(policy.features?.screenSwitchDetect),
    enrollmentTokenInput: createElement("input", { type: "text", class: "form-control", value: policy.enrollmentToken || "", placeholder: "留空表示不校验插件接入令牌" }),
    allowedUsernamesInput,
    ...createDetectionRuleControls(policy),
  };
}

function buildSettingsFormSections(controls) {
  return [
    createElement("div", { class: "settings-section" }, [
      createElement("h2", { class: "settings-section-title", text: "基本考试配置" }),
      buildCheckboxRow(controls.enabledInput, "开放考试平台（enabled）"),
      createElement("div", { class: "form-group", style: "margin-top:10px;" }, [createElement("label", { text: "考试平台入口地址（examUrl，支持 HTTP/HTTPS）" }), controls.examUrlInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "允许监控的附加源地址（allowedOrigins，每行一个 URL）" }), controls.allowedOriginsInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "考试须知（examNotice）" }), controls.examNoticeInput]),
    ]),
    createElement("div", { class: "settings-section" }, [
      createElement("h2", { class: "settings-section-title", text: "截屏与 AI 检测连拍策略" }),
      createElement("div", { class: "form-row" }, [
        createElement("div", { class: "form-group" }, [createElement("label", { text: "定时截图间隔" }), controls.intervalSelect]),
        createElement("div", { class: "form-group" }, [createElement("label", { text: "检测连拍间隔（1-60 秒，Rust 客户端由 AI 工具检测触发）" }), controls.switchIntervalInput]),
        createElement("div", { class: "form-group" }, [createElement("label", { text: "检测连拍张数（1-30 张）" }), controls.switchCountInput]),
      ]),
    ]),
    createElement("div", { class: "settings-section" }, [
      createElement("h2", { class: "settings-section-title", text: "防作弊与 AI 检测开关" }),
      buildCheckboxRow(controls.collectDeviceInput, "采集设备信息 (collectDevice)"),
      buildCheckboxRow(controls.vmCheckInput, "虚拟机检测 (vmCheck)"),
      buildCheckboxRow(controls.blockVmInput, "拦截疑似虚拟机 (blockSuspectedVM)"),
      buildCheckboxRow(controls.aiDetectInput, "AI 工具、Agent 与中转站/本地模型流量检测 + 防隐身反制 (aiDetect)"),
      buildCheckboxRow(controls.screenSwitchInput, "启用切屏检测 (screenSwitchDetect，CTF 竞赛建议保持关闭以避免切换工具误报)"),
    ]),
    buildDetectionRulesSection(controls),
    createElement("div", { class: "settings-section" }, [
      createElement("h2", { class: "settings-section-title", text: "安全接入与考生白名单" }),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "接入令牌（enrollmentToken）" }), controls.enrollmentTokenInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "考生白名单（allowedUsernames，每行一个）" }), controls.allowedUsernamesInput]),
    ]),
  ];
}

async function handleSettingsSubmit(submitEvent, controls, alertBox, saveBtn) {
  submitEvent.preventDefault();
  alertBox.setAttribute("hidden", "");
  saveBtn.disabled = true;
  try {
    const saved = await apiFetch("/admin/api/policy", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled: controls.enabledInput.checked,
        examUrl: controls.examUrlInput.value.trim(),
        allowedOrigins: splitListInput(controls.allowedOriginsInput.value),
        screenshotIntervalSeconds: Number(controls.intervalSelect.value),
        switchInterval: Number(controls.switchIntervalInput.value),
        switchCount: Number(controls.switchCountInput.value),
        examNotice: controls.examNoticeInput.value,
        features: {
          collectDevice: controls.collectDeviceInput.checked,
          vmCheck: controls.vmCheckInput.checked,
          blockSuspectedVM: controls.blockVmInput.checked,
          aiDetect: controls.aiDetectInput.checked,
          screenSwitchDetect: controls.screenSwitchInput.checked,
        },
        detectionRules: collectDetectionRulesPayload(controls),
        enrollmentToken: controls.enrollmentTokenInput.value,
        allowedUsernames: splitListInput(controls.allowedUsernamesInput.value),
      }),
    });
    if (saved?.policy?.rulesVersion) {
      controls.rulesVersionBadge.textContent = `当前规则版本 v${saved.policy.rulesVersion}`;
    }
    showAlertBox(alertBox, "alert-ok", "配置与自定义黑名单规则已保存，已对在线客户端热更新生效。（修改接入令牌后需重新下载插件）");
  } catch (err) {
    showAlertBox(alertBox, "alert-error", err.message);
  } finally {
    saveBtn.disabled = false;
  }
}

async function renderSettings() {
  topbarEl.hidden = false;
  setActiveNav("settings");
  appEl.replaceChildren();
  let data;
  try {
    data = await apiFetch("/admin/api/policy");
  } catch (err) {
    appEl.appendChild(createElement("div", { class: "alert alert-error", text: err.message }));
    return;
  }
  const alertBox = createElement("div", { class: "alert", hidden: "" });
  const controls = createSettingsControls(data.policy);
  const saveBtn = createElement("button", { type: "submit", class: "btn", text: "保存考试策略" });
  const form = createElement("form", { class: "card" }, [
    alertBox,
    ...buildSettingsFormSections(controls),
    createElement("div", { style: "margin-top:18px;" }, saveBtn),
  ]);
  form.addEventListener("submit", (evt) => handleSettingsSubmit(evt, controls, alertBox, saveBtn));
  appEl.append(
    createElement("div", { class: "page-header" }, [
      createElement("div", {}, [
        createElement("h1", { class: "page-title", text: "CTF 比赛监考策略配置" }),
        createElement("div", { class: "muted", text: "调整后实时下发至所有在线监考客户端 · 客户端校验和与数据清理请前往「清理与校验」" }),
      ]),
    ]),
    form
  );
}

// ======================== Maintenance View ========================

function renderStorageCards(storageStatsWrap, storageStats) {
  storageStatsWrap.replaceChildren(
    buildStatCard(
      "服务端总存储占用",
      formatBytes(storageStats.totalBytes),
      `数据库 ${formatBytes(storageStats.dbBytes)} · 截图 ${formatBytes(storageStats.screenshotBytes)}`
    ),
    buildStatCard(
      "会话统计",
      String(storageStats.sessionCount ?? 0),
      `在线 ${storageStats.onlineCount ?? 0} · 离线 ${storageStats.offlineCount ?? 0} · 已结束 ${storageStats.endedCount ?? 0}`
    ),
    buildStatCard("监考事件记录", String(storageStats.eventCount ?? 0), "SQLite 持久化事件数"),
    buildStatCard(
      "留存截图文件",
      String(storageStats.screenshotFiles ?? storageStats.screenshotCount ?? 0),
      `占用磁盘 ${formatBytes(storageStats.screenshotBytes)}`
    )
  );
}

async function executeCleanupAction(payload, confirmText, buttonEl, cleanupAlert, refreshStorage) {
  if (!confirm(confirmText)) return;
  cleanupAlert.setAttribute("hidden", "");
  if (buttonEl) buttonEl.disabled = true;
  try {
    const res = await apiFetch("/admin/api/cleanup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    showAlertBox(
      cleanupAlert,
      "alert-ok",
      `清理完成：删除会话 ${res.deletedSessions ?? 0} 个、事件 ${res.deletedEvents ?? 0} 条、截图 ${res.deletedScreenshots ?? 0} 张，释放磁盘 ${formatBytes(res.freedBytes)}。`
    );
    await refreshStorage();
  } catch (err) {
    showAlertBox(cleanupAlert, "alert-error", err.message);
  } finally {
    if (buttonEl) buttonEl.disabled = false;
  }
}

function buildCleanupBox(title, description, actions, isDanger = false) {
  return createElement("div", { class: `cleanup-box${isDanger ? " danger" : ""}` }, [
    createElement("div", {}, [
      createElement("h3", isDanger ? { style: "color:var(--danger);", text: title } : { text: title }),
      createElement("p", { text: description }),
    ]),
    createElement("div", { class: "cleanup-inline" }, actions),
  ]);
}

function buildCleanupCard(cleanupAlert, refreshStorage) {
  const run = (payload, text, btn) => executeCleanupAction(payload, text, btn, cleanupAlert, refreshStorage);
  const hoursInput = createElement("input", { type: "number", class: "form-control", min: "1", max: "8760", value: "24", style: "width:96px;" });
  const btnCleanEnded = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "清理已结束会话",
    onclick: () => run({ mode: "ended" }, "确定清理所有「已结束」的会话及其事件与截图文件吗？正在进行的在线会话不受影响。", btnCleanEnded) });
  const btnCleanOffline = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "清理所有非在线会话",
    onclick: () => run({ mode: "offline" }, "确定清理所有「已结束」和「离线」的会话及其截图文件吗？仅保留当前在线推流会话。", btnCleanOffline) });
  const btnCleanOlder = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "按时间清理",
    onclick: () => {
      const hours = Number(hoursInput.value || 0);
      if (!Number.isFinite(hours) || hours < 1) { alert("请输入有效的小时数（≥ 1）"); return; }
      run({ mode: "older_than", olderThanHours: hours }, `确定清理创建于 ${hours} 小时前的所有非在线会话及其截图与事件吗？`, btnCleanOlder);
    } });
  const btnCleanShots = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "仅清理全部截图",
    onclick: () => run({ mode: "screenshots_only" }, "确定删除磁盘和数据库中的全部截图文件以释放空间吗？（会话和事件审计记录将保留）", btnCleanShots) });
  const btnCleanAll = createElement("button", { type: "button", class: "btn btn-danger btn-sm", text: "清空全部监考数据",
    onclick: () => {
      if (prompt("危险操作：将断开所有在线会话并清空全部会话、事件和截图！\n请输入 CLEAR 确认：") !== "CLEAR") return;
      run({ mode: "all", confirm: true }, "再次确认：是否立即清空服务端全部监考历史数据并压缩数据库？", btnCleanAll);
    } });
  return createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "服务端数据清理与磁盘回收" }),
      createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "刷新存储统计", onclick: refreshStorage }),
    ]),
    cleanupAlert,
    createElement("div", { class: "cleanup-grid" }, [
      buildCleanupBox("清理已结束 / 离线会话", "删除已交卷或已断线的历史会话，自动清理对应截图目录并回收数据库空间。", [btnCleanEnded, btnCleanOffline]),
      buildCleanupBox("按时间清理历史数据", "删除早于指定小时数的历史会话（自动跳过正在推流的在线会话）。", [
        createElement("span", { class: "muted", text: "早于" }), hoursInput, createElement("span", { class: "muted", text: "小时" }), btnCleanOlder,
      ]),
      buildCleanupBox("仅清理截图释放磁盘", "清空 data/screenshots 下所有图片与截图记录，但保留选手会话和 AI/隐身/篡改告警时间线。", [btnCleanShots]),
      buildCleanupBox("清空全部监考数据（赛前清场）", "断开所有客户端连接并清空全部会话、事件、截图，执行 SQLite VACUUM。适合赛前清场。", [btnCleanAll], true),
    ]),
  ]);
}

function buildBaselineRow(baseline, onUpdatedBaselines) {
  const sourceBadge =
    baseline.source === "sha256sums_file"
      ? createElement("span", { class: "badge badge-verified", text: "SHA256SUMS 文件" })
      : createElement("span", { class: "badge badge-info", text: "自动学习基准" });
  return createElement("tr", {}, [
    createElement("td", { class: "mono", text: baseline.platform }),
    createElement("td", {}, sourceBadge),
    createElement("td", { class: "mono", text: baseline.sha256 }),
    createElement("td", { class: "muted", text: baseline.label || "-" }),
    createElement("td", { class: "muted", text: formatTime(baseline.updatedAt) }),
    createElement("td", {}, createElement("button", {
      type: "button",
      class: "btn btn-danger-outline btn-sm",
      text: "移除",
      onclick: async () => {
        try {
          const res = await apiFetch("/admin/api/checksums/baselines/delete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ platform: baseline.platform, sha256: baseline.sha256 }),
          });
          onUpdatedBaselines(res.baselines || []);
        } catch (err) {
          alert(err.message);
        }
      },
    })),
  ]);
}

function renderBaselinesTableHost(baselinesHost, baselines, onUpdatedBaselines) {
  baselinesHost.replaceChildren();
  if (!baselines || baselines.length === 0) {
    baselinesHost.appendChild(createElement("div", {
      class: "muted",
      style: "padding:10px 0;",
      text: "当前暂无自动加载或自动学习的基准。将 SHA256SUMS.txt 放于服务端同目录后点击「重新扫描」，或在首个官方客户端接入时自动建立平台基准。",
    }));
    return;
  }
  const headers = ["平台", "来源", "客户端 SHA-256 基准", "备注", "更新时间", "操作"];
  const tbody = createElement("tbody", {}, baselines.map((item) => buildBaselineRow(item, onUpdatedBaselines)));
  baselinesHost.appendChild(createElement("div", { class: "table-wrap", style: "margin-top:8px;" }, [
    createElement("table", {}, [
      createElement("thead", {}, createElement("tr", {}, headers.map((text) => createElement("th", { text })))),
      tbody,
    ]),
  ]));
}

async function runBaselinePostAction(url, buttonEl, checksumAlert, formatOkMessage, onUpdatedBaselines) {
  buttonEl.disabled = true;
  try {
    const res = await apiFetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    onUpdatedBaselines(res.baselines || []);
    showAlertBox(checksumAlert, "alert-ok", formatOkMessage(res));
  } catch (err) {
    showAlertBox(checksumAlert, "alert-error", err.message);
  } finally {
    buttonEl.disabled = false;
  }
}

function buildChecksumModeSelect(currentMode) {
  const modeDefs = [
    { value: "audit", label: "audit — 审计预警模式（检测到篡改立即标红并推送预警，推荐）" },
    { value: "enforce", label: "enforce — 严格拦截模式（非基准/白名单客户端直接拒绝接入）" },
    { value: "off", label: "off — 关闭校验" },
  ];
  return createElement(
    "select",
    { class: "form-control", style: "max-width:380px;" },
    modeDefs.map((modeDef) => {
      const optionEl = createElement("option", { value: modeDef.value, text: modeDef.label });
      if ((currentMode || "audit") === modeDef.value) optionEl.selected = true;
      return optionEl;
    })
  );
}

function buildServerChecksumBox(checksumData) {
  const copySrvHashBtn = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "复制服务端 SHA-256",
    onclick: () => copyText(checksumData.serverSha256 || "", copySrvHashBtn),
  });
  return createElement("div", { class: "form-group" }, [
    createElement("label", { text: "当前服务端二进制校验和（可填入考生端 config.json 的 expectedServerSha256 实现双向校验）" }),
    createElement("div", { class: "hash-box" }, [
      createElement("div", {}, [
        createElement("div", { class: "mono", style: "color:var(--cyan);", text: checksumData.serverSha256 || "未获取到校验和" }),
        createElement("div", { class: "muted", text: `版本 v${checksumData.serverVersion || "-"} · 平台 ${checksumData.serverPlatform || "-"} · 体积 ${formatBytes(checksumData.serverExeSize)}` }),
      ]),
      copySrvHashBtn,
    ]),
  ]);
}

function buildChecksumActionBar(checksumAlert, setBaselines) {
  const rescanBtn = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "重新扫描 SHA256SUMS.txt",
    onclick: () => runBaselinePostAction(
      "/admin/api/checksums/rescan", rescanBtn, checksumAlert,
      (res) => `扫描完成：已自动载入 ${res.loadedCount ?? 0} 个客户端 SHA-256 文件基准。`, setBaselines
    ),
  });
  const resetAutoBtn = createElement("button", {
    type: "button", class: "btn btn-danger-outline btn-sm", text: "重置自动学习基准",
    onclick: () => {
      if (!confirm("确定清空所有「自动学习基准」吗？清空后下次首个接入的客户端将重新确立平台基准。")) return;
      runBaselinePostAction(
        "/admin/api/checksums/reset-auto", resetAutoBtn, checksumAlert,
        (res) => `已重置 ${res.cleared ?? 0} 条自动学习基准。`, setBaselines
      );
    },
  });
  return createElement("div", { style: "display:flex;gap:8px;flex-wrap:wrap;" }, [rescanBtn, resetAutoBtn]);
}

function buildChecksumManagementCard(checksumData, checksumAlert, baselinesHost, setBaselines) {
  const autoChecksumInput = createCheckboxControl(checksumData.autoChecksum !== false);
  const modeSelect = buildChecksumModeSelect(checksumData.checksumMode);
  const hashesTextarea = createElement("textarea", {
    class: "form-control mono", rows: "5",
    placeholder: "可选 · 手动粘贴官方客户端 SHA-256（支持 Windows / macOS / Linux 多平台同时填入，或直接粘贴 SHA256SUMS.txt 内容）",
  });
  hashesTextarea.value = (checksumData.allowedClientChecksums || []).join("\n");
  const saveChecksumsBtn = createElement("button", { type: "submit", class: "btn", text: "保存校验和配置" });
  const checksumForm = createElement("form", {}, [
    checksumAlert,
    buildServerChecksumBox(checksumData),
    createElement("div", { class: "checkbox-row", style: "margin-bottom:12px;" }, [
      autoChecksumInput,
      createElement("span", { text: "启用自动校验和（自动读取同目录 SHA256SUMS.txt，无文件时按平台自动学习基准并在客户端被篡改时立即预警）" }),
    ]),
    createElement("div", { class: "form-group" }, [createElement("label", { text: "客户端校验和响应模式（checksumMode）" }), modeSelect]),
    createElement("div", { class: "form-group" }, [createElement("label", { text: "手动白名单（allowedClientChecksums，优先级高于自动学习基准，留空则完全交由自动校验和接管）" }), hashesTextarea]),
    saveChecksumsBtn,
  ]);
  checksumForm.addEventListener("submit", (evt) =>
    handleChecksumFormSubmit(evt, modeSelect, autoChecksumInput, hashesTextarea, saveChecksumsBtn, checksumAlert, setBaselines)
  );
  return createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "自动校验和与防篡改预警（SHA-256）" }),
      buildChecksumActionBar(checksumAlert, setBaselines),
    ]),
    checksumForm,
    createElement("div", { class: "settings-section" }, [
      createElement("h3", { class: "settings-section-title", text: "当前生效的自动校验基准（文件加载 + 平台自动学习）" }),
      baselinesHost,
    ]),
  ]);
}

async function handleChecksumFormSubmit(
  submitEvent, modeSelect, autoChecksumInput, hashesTextarea, saveBtn, checksumAlert, setBaselines
) {
  submitEvent.preventDefault();
  checksumAlert.setAttribute("hidden", "");
  saveBtn.disabled = true;
  try {
    const res = await apiFetch("/admin/api/checksums", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        checksumMode: modeSelect.value,
        autoChecksum: autoChecksumInput.checked,
        allowedClientChecksums: hashesTextarea.value,
      }),
    });
    hashesTextarea.value = (res.policy?.allowedClientChecksums || []).join("\n");
    if (res.baselines) setBaselines(res.baselines);
    showAlertBox(
      checksumAlert,
      "alert-ok",
      `校验和配置已保存（模式：${res.policy?.checksumMode}，自动校验：${res.policy?.autoChecksum ? "开启" : "关闭"}，手动白名单 ${res.policy?.allowedClientChecksums?.length ?? 0} 条）。`
    );
  } catch (err) {
    showAlertBox(checksumAlert, "alert-error", err.message);
  } finally {
    saveBtn.disabled = false;
  }
}

async function renderMaintenance() {
  topbarEl.hidden = false;
  setActiveNav("maintenance");
  appEl.replaceChildren();
  let checksumData, storageStats;
  try {
    [checksumData, storageStats] = await Promise.all([apiFetch("/admin/api/checksums"), apiFetch("/admin/api/storage")]);
  } catch (err) {
    appEl.appendChild(createElement("div", { class: "alert alert-error", text: err.message }));
    return;
  }

  const storageStatsWrap = createElement("div", { class: "stats-grid" });
  const cleanupAlert = createElement("div", { class: "alert", hidden: "" });
  const checksumAlert = createElement("div", { class: "alert", hidden: "" });
  const baselinesHost = createElement("div");

  const setBaselines = (nextBaselines) => renderBaselinesTableHost(baselinesHost, nextBaselines, setBaselines);
  const refreshStorage = async () => {
    try {
      renderStorageCards(storageStatsWrap, await apiFetch("/admin/api/storage"));
    } catch {}
  };

  renderStorageCards(storageStatsWrap, storageStats);
  setBaselines(checksumData.baselines || []);

  appEl.append(
    createElement("div", { class: "page-header" }, [
      createElement("div", {}, [
        createElement("h1", { class: "page-title", text: "服务端清理与自动校验中心" }),
        createElement("div", { class: "muted", text: "磁盘回收、赛前清场以及客户端防篡改自动校验基准管理" }),
      ]),
    ]),
    storageStatsWrap,
    buildChecksumManagementCard(checksumData, checksumAlert, baselinesHost, setBaselines),
    buildCleanupCard(cleanupAlert, refreshStorage)
  );
}

// ======================== Router ========================

function route() {
  clearPageState();
  const hash = location.hash || "#/sessions";
  if (hash === "#/login") {
    renderLogin();
  } else if (hash === "#/settings") {
    renderSettings();
  } else if (hash === "#/maintenance") {
    renderMaintenance();
  } else if (hash.startsWith("#/session/")) {
    renderSessionDetail(decodeURIComponent(hash.slice("#/session/".length)));
  } else {
    renderSessions();
  }
}

window.addEventListener("hashchange", route);
route();

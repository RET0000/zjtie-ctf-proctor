import {
  globalSync,
  refreshGlobalAlerts,
  renderAlertsBlock,
  startGlobalSync,
  subscribeGlobalSync,
  updateTopbarAlertUi,
} from "../alerts.js";
import { adminPrefs, apiFetch, updateAdminPrefs } from "../api.js";
import { isLightboxOpen, openLightbox } from "../lightbox.js";
import {
  buildStatCard,
  copyText,
  countSessionAlerts,
  createElement,
  formatRelativeTime,
  formatTime,
  getSessionActivityTime,
  isModalOpen,
  isTypingTarget,
  openConfirmModal,
  renderChecksumBadge,
  renderFilterPills,
  renderRiskBadges,
  renderStatusBadge,
  showToast,
  sortSessionsByPriority,
} from "../ui.js";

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
    buildStatCard("AI / 隐身 / 校验预警", String(totalAlerts), alertSessions > 0 ? `涉及 ${alertSessions} 个会话` : "暂无异常", totalAlerts > 0 ? " stat-danger" : ""),
    buildStatCard("客户端完整性校验", mismatchCount > 0 ? `${mismatchCount} 异常` : `${verifiedCount} 通过`, checksumSub, checksumClass)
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

function buildTopRightAlertBadge(session) {
  const aiCount = Number(session.aiCount || 0);
  const stealthCount = Number(session.stealthCount || 0);
  if (session.checksumStatus === "mismatch") return createElement("span", { class: "badge badge-high", text: "校验异常" });
  if (stealthCount > 0) return createElement("span", { class: "badge badge-high", text: `隐身反制 ${stealthCount}` });
  if (aiCount > 0) return createElement("span", { class: "badge badge-high", text: `AI 预警 ${aiCount}` });
  return null;
}

function buildSessionMetricChips(session) {
  const aiCount = Number(session.aiCount || 0);
  const stealthCount = Number(session.stealthCount || 0);
  const chips = [
    createElement("span", { class: `metric-chip${aiCount > 0 ? " danger" : ""}`, text: `AI ${aiCount}` }),
    createElement("span", { class: `metric-chip${stealthCount > 0 ? " danger" : ""}`, text: `隐身 ${stealthCount}` }),
    renderChecksumBadge(session.checksumStatus),
  ];
  if (Number(session.switchCount || 0) > 0) {
    chips.push(createElement("span", { class: "metric-chip", text: `切屏 ${session.switchCount}` }));
  }
  return chips;
}

function openOverviewShotsLightbox(sessions, targetSessionId) {
  const items = [];
  let startIndex = 0;
  for (const session of sessions) {
    if (!session.lastScreenshot) continue;
    if (session.id === targetSessionId) startIndex = items.length;
    const seq = session.lastScreenshot.seq;
    items.push({
      src: `/admin/api/sessions/${encodeURIComponent(session.id)}/screenshots/${seq}`,
      caption: `${session.username} · 截图 #${seq} (${formatTime(session.lastScreenshot.capturedAt)})`,
      filename: `${session.username}-shot-${seq}.jpg`,
    });
  }
  if (items.length > 0) openLightbox(items, startIndex);
}

function buildSessionCardMediaShell(session) {
  const imgEl = createElement("img", { alt: `${session.username} 最新画面`, loading: "lazy", decoding: "async" });
  const placeholderEl = createElement("span", { class: "session-card-placeholder", text: "暂无屏幕截图" });
  const statusHost = createElement("span");
  const alertBadgeHost = createElement("span");
  const mediaBox = createElement("div", { class: "session-card-media" }, [
    imgEl,
    placeholderEl,
    createElement("div", { class: "session-card-overlay-top" }, [statusHost, alertBadgeHost]),
  ]);
  return { mediaBox, imgEl, placeholderEl, statusHost, alertBadgeHost };
}

function createSessionCardRecord(session, onDelete, onOpenShot) {
  const media = buildSessionCardMediaShell(session);
  const userLinkEl = createElement("a", {
    href: `#/session/${encodeURIComponent(session.id)}`,
    class: "session-card-user session-card-user-link",
    text: session.username,
  });
  const ipEl = createElement("span", { class: "muted session-card-ip" });
  const metricsEl = createElement("div", { class: "session-card-metrics" });
  const risksHost = createElement("div");
  const timeEl = createElement("span", { class: "muted session-card-time" });
  const record = {
    session, lastShotSeq: undefined, lastOverlaySig: "", lastBodySig: "",
    ...media, userLinkEl, ipEl, metricsEl, risksHost, timeEl,
  };
  media.imgEl.addEventListener("click", () => onOpenShot(record.session));
  const deleteBtn = createElement("button", {
    type: "button", class: "btn btn-danger-outline btn-sm session-card-delete", text: "删除",
    onclick: () => onDelete(record.session),
  });
  const enterLink = createElement("a", {
    href: `#/session/${encodeURIComponent(session.id)}`,
    class: "btn btn-sm session-card-enter",
    text: "实时监考 →",
  });
  record.root = createElement("div", { class: "session-card" }, [
    media.mediaBox,
    createElement("div", { class: "session-card-body" }, [
      createElement("div", { class: "session-card-head" }, [userLinkEl, ipEl]),
      metricsEl,
      risksHost,
      createElement("div", { class: "session-card-footer" }, [
        timeEl,
        createElement("div", { style: "display:flex;gap:6px;align-items:center;" }, [deleteBtn, enterLink]),
      ]),
    ]),
  ]);
  return record;
}

function updateSessionCardMedia(record, session) {
  const nextSeq = session.lastScreenshot ? session.lastScreenshot.seq : null;
  if (nextSeq !== record.lastShotSeq) {
    record.lastShotSeq = nextSeq;
    if (nextSeq !== null) {
      record.imgEl.src = `/admin/api/sessions/${encodeURIComponent(session.id)}/screenshots/${nextSeq}`;
      record.imgEl.alt = `${session.username} 最新画面`;
      record.imgEl.hidden = false;
      record.placeholderEl.hidden = true;
    } else {
      record.imgEl.hidden = true;
      record.imgEl.removeAttribute("src");
      record.placeholderEl.hidden = false;
    }
  }
  const overlaySig = `${session.status}|${session.checksumStatus}|${session.aiCount || 0}|${session.stealthCount || 0}`;
  if (overlaySig !== record.lastOverlaySig) {
    record.lastOverlaySig = overlaySig;
    record.statusHost.replaceChildren(renderStatusBadge(session.status));
    const badge = buildTopRightAlertBadge(session);
    if (badge) record.alertBadgeHost.replaceChildren(badge);
    else record.alertBadgeHost.replaceChildren();
  }
}

function updateSessionCardRelativeTime(record) {
  const actMs = getSessionActivityTime(record.session);
  record.timeEl.textContent = formatRelativeTime(actMs);
  record.timeEl.title = `最近活跃：${formatTime(actMs)} · 开始于 ${formatTime(record.session.createdAt)}`;
}

function updateSessionCardRecord(record, session) {
  record.session = session;
  record.root.classList.toggle("card-alert", countSessionAlerts(session) > 0);
  updateSessionCardMedia(record, session);
  updateSessionCardRelativeTime(record);
  const risksSig = (session.risks || []).map((risk) => `${risk.level}:${risk.label}`).join(",");
  const bodySig = `${session.username}|${session.clientIp || ""}|${session.aiCount || 0}|${session.stealthCount || 0}|${session.switchCount || 0}|${session.checksumStatus}|${risksSig}`;
  if (bodySig !== record.lastBodySig) {
    record.lastBodySig = bodySig;
    record.userLinkEl.textContent = session.username;
    record.ipEl.textContent = session.clientIp || "-";
    record.metricsEl.replaceChildren(...buildSessionMetricChips(session));
    record.risksHost.replaceChildren(renderRiskBadges(session.risks));
  }
}

function reconcileSessionsGrid(contentEl, state, filtered, onDelete) {
  const sorted = sortSessionsByPriority(filtered);
  state.lastSortedSessions = sorted;
  state.gridEl.classList.toggle("compact-wall", state.viewMode === "compact");
  if (contentEl.firstElementChild !== state.gridEl || contentEl.children.length !== 1) {
    contentEl.replaceChildren(state.gridEl);
  }
  const activeIds = new Set(sorted.map((session) => session.id));
  for (const [sessionId, record] of state.cardMap.entries()) {
    if (!activeIds.has(sessionId)) {
      record.root.remove();
      state.cardMap.delete(sessionId);
    }
  }
  const onOpenShot = (clickedSession) => openOverviewShotsLightbox(state.lastSortedSessions, clickedSession.id);
  sorted.forEach((session, idx) => {
    let record = state.cardMap.get(session.id);
    if (!record) {
      record = createSessionCardRecord(session, onDelete, onOpenShot);
      state.cardMap.set(session.id, record);
    }
    updateSessionCardRecord(record, session);
    const currentChild = state.gridEl.children[idx];
    if (currentChild !== record.root) state.gridEl.insertBefore(record.root, currentChild || null);
  });
}

function buildSessionTableRow(username, session, onDelete, onOpenShot) {
  const thumbCell = createElement("td");
  if (session.lastScreenshot) {
    const shotUrl = `/admin/api/sessions/${encodeURIComponent(session.id)}/screenshots/${session.lastScreenshot.seq}`;
    const thumbImg = createElement("img", {
      class: "thumb", src: shotUrl, alt: "最新截图", loading: "lazy", decoding: "async",
    });
    thumbImg.addEventListener("click", () => onOpenShot(session));
    thumbCell.appendChild(thumbImg);
  } else {
    thumbCell.appendChild(createElement("span", { class: "muted", text: "暂无" }));
  }
  const aiCount = Number(session.aiCount || 0);
  const stealthCount = Number(session.stealthCount || 0);
  const aiBadge =
    aiCount + stealthCount > 0
      ? createElement("span", { class: "badge badge-high", text: stealthCount > 0 ? `AI ${aiCount} / 隐身 ${stealthCount}` : `${aiCount} 次` })
      : createElement("span", { class: "muted", text: "0" });
  return createElement("tr", countSessionAlerts(session) > 0 ? { class: "row-ai" } : {}, [
    createElement("td", {}, renderStatusBadge(session.status)),
    createElement("td", { text: formatRelativeTime(getSessionActivityTime(session)), title: formatTime(session.createdAt) }),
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
  container.replaceChildren();
  const sorted = sortSessionsByPriority(filtered);
  const onOpenShot = (clickedSession) => openOverviewShotsLightbox(sorted, clickedSession.id);
  const groups = new Map();
  for (const session of sorted) {
    if (!groups.has(session.username)) groups.set(session.username, []);
    groups.get(session.username).push(session);
  }
  const headers = ["状态", "最近活跃", "客户端校验", "AI / 隐身", "警告/事件", "来源 IP", "最新截图", "风险标记", "操作"];
  for (const [username, userSessions] of groups.entries()) {
    const userAlertSum = userSessions.reduce((sum, session) => sum + countSessionAlerts(session), 0);
    const groupHeader = createElement("div", { class: "user-group-header" }, [
      createElement("div", { class: "user-group-title" }, [
        createElement("strong", { text: `选手：${username}` }),
        userAlertSum > 0 ? createElement("span", { class: "badge badge-high", text: `异常预警 ${userAlertSum} 次` }) : null,
      ]),
      createElement("span", { class: "muted", text: `共 ${userSessions.length} 个会话` }),
    ]);
    const tbody = createElement("tbody", {}, userSessions.map((session) => buildSessionTableRow(username, session, onDelete, onOpenShot)));
    container.appendChild(
      createElement("div", { class: "card user-group" }, [
        groupHeader,
        createElement("div", { class: "table-wrap" }, [
          createElement("table", {}, [
            createElement("thead", {}, createElement("tr", {}, headers.map((text) => createElement("th", { text })))),
            tbody,
          ]),
        ]),
      ])
    );
  }
}

function renderOverviewAlertsCard(alertsCard, alerts, newIdSet) {
  if (!alerts || alerts.length === 0) {
    alertsCard.setAttribute("hidden", "");
    alertsCard.replaceChildren();
    return;
  }
  renderAlertsBlock(alertsCard, alerts, newIdSet, () => {
    updateTopbarAlertUi();
    renderOverviewAlertsCard(alertsCard, globalSync.alerts, new Set());
  });
  alertsCard.removeAttribute("hidden");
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

function buildViewModeToggle(state, onRender) {
  const modeDefs = [
    { key: "grid", label: "并排卡片" },
    { key: "compact", label: "紧凑墙" },
    { key: "table", label: "分组表格" },
  ];
  const btnMap = new Map();
  const wrap = createElement("div", { class: "view-toggle" });
  for (const modeDef of modeDefs) {
    const btn = createElement("button", {
      type: "button",
      class: state.viewMode === modeDef.key ? "active" : "",
      text: modeDef.label,
      onclick: () => {
        state.viewMode = modeDef.key;
        updateAdminPrefs({ viewMode: modeDef.key });
        for (const [key, itemBtn] of btnMap.entries()) itemBtn.classList.toggle("active", key === modeDef.key);
        onRender();
      },
    });
    btnMap.set(modeDef.key, btn);
    wrap.appendChild(btn);
  }
  return wrap;
}

function buildSessionsToolbar(state, onRender) {
  const filterBar = createElement("div", { class: "filter-pills" });
  renderFilterPills(filterBar, SESSION_FILTER_DEFS, state.currentFilter, (nextKey) => {
    state.currentFilter = nextKey;
    updateAdminPrefs({ sessionFilter: nextKey });
    onRender();
  });
  const searchInput = createElement("input", {
    type: "search",
    class: "search-input",
    placeholder: "搜索考生账号 / 来源 IP / 会话 ID（按 / 聚焦）",
    value: state.searchQuery,
  });
  searchInput.addEventListener("input", () => {
    state.searchQuery = searchInput.value.trim().toLowerCase();
    updateAdminPrefs({ searchQuery: state.searchQuery });
    onRender();
  });
  const toolbarEl = createElement("div", { class: "card toolbar-card" }, [
    filterBar,
    createElement("div", { class: "toolbar-right" }, [searchInput, buildViewModeToggle(state, onRender)]),
  ]);
  return { toolbarEl, searchInput };
}

function loadAccessHintMeta(accessHint) {
  apiFetch("/admin/api/meta")
    .then((meta) => {
      if (!meta?.publicHost) return;
      const ifaceLabel = meta.publicIface ? ` · ${meta.publicIface}` : "";
      const httpAddr = `http://${meta.publicHost}:${meta.httpPort}`;
      const primaryWs = meta.wsPath
        ? `ws://${meta.publicHost}:${meta.httpPort}${meta.wsPath}`
        : `ws://${meta.publicHost}:${meta.wsPort}`;
      const legacyWs = meta.wsPath && meta.wsPort > 0 ? ` (兼容 ws://${meta.publicHost}:${meta.wsPort})` : "";
      const copyPayload = `${httpAddr} | ${primaryWs}${legacyWs}`;
      const copyBtn = createElement("button", {
        type: "button", class: "btn btn-secondary access-copy-btn", text: "一键复制",
        onclick: () => copyText(copyPayload, copyBtn),
      });
      accessHint.replaceChildren(
        createElement("span", { text: `接入地址：${httpAddr}  |  ${primaryWs}${legacyWs}${ifaceLabel}` }),
        copyBtn
      );
      accessHint.removeAttribute("hidden");
    })
    .catch(() => {});
}

function renderFilteredSessionsView(contentEl, state, onDelete) {
  const filtered = filterSessionsList(state.cachedSessions, state.currentFilter, state.searchQuery);
  if (filtered.length === 0) {
    const emptyText = state.cachedSessions.length === 0 ? "暂无考生监考会话记录。" : "当前筛选条件下没有匹配的会话。";
    contentEl.replaceChildren(
      createElement("div", { class: "card" }, createElement("p", { class: "muted", style: "margin:0;text-align:center;padding:12px 0;", text: emptyText }))
    );
    return;
  }
  if (state.viewMode === "table") renderSessionsGroupedTable(contentEl, filtered, onDelete);
  else reconcileSessionsGrid(contentEl, state, filtered, onDelete);
}

function createSessionsPageState() {
  const validModes = new Set(["grid", "compact", "table"]);
  return {
    currentFilter: adminPrefs.sessionFilter || "all",
    searchQuery: adminPrefs.searchQuery || "",
    viewMode: validModes.has(adminPrefs.viewMode) ? adminPrefs.viewMode : "grid",
    cachedSessions: [],
    lastSortedSessions: [],
    gridEl: createElement("div", { class: "sessions-grid" }),
    cardMap: new Map(),
    autoRefresh: adminPrefs.autoRefresh !== false,
    streamState: globalSync.streamState || "connecting",
    refreshDebounce: null,
    unmounted: false,
  };
}

function buildAutoRefreshButton(state, liveSyncPill, liveSyncText, refreshAll) {
  const toggleBtn = createElement("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: state.autoRefresh ? "暂停实时刷新" : "恢复实时刷新",
    onclick: () => {
      state.autoRefresh = !state.autoRefresh;
      updateAdminPrefs({ autoRefresh: state.autoRefresh });
      toggleBtn.textContent = state.autoRefresh ? "暂停实时刷新" : "恢复实时刷新";
      updateLiveSyncBadgeEl(liveSyncPill, liveSyncText, state.autoRefresh, state.streamState);
      if (state.autoRefresh) refreshAll();
    },
  });
  return toggleBtn;
}

async function confirmAndDeleteSession(session, reloadAll) {
  const accepted = await openConfirmModal({
    title: "删除考生会话",
    message: `确定删除选手「${session.username}」的会话 (${session.id}) 及其全部事件和截图文件吗？此操作不可恢复。`,
    confirmText: "确认删除",
    danger: true,
  });
  if (!accepted) return;
  try {
    await apiFetch(`/admin/api/sessions/${encodeURIComponent(session.id)}`, { method: "DELETE" });
    showToast({ kind: "success", message: `已删除选手「${session.username}」的会话` });
    await reloadAll();
  } catch (err) {
    showToast({ kind: "error", title: "删除失败", message: err.message });
  }
}

async function fetchAndRenderSessionsList(state, els, redrawSessions) {
  if (state.unmounted) return;
  try {
    const data = await apiFetch("/admin/api/sessions");
    if (state.unmounted) return;
    state.cachedSessions = data.sessions || [];
    globalSync.sessionsCache = state.cachedSessions;
    renderOverviewStats(els.statsWrap, state.cachedSessions);
    redrawSessions();
    updateLiveSyncBadgeEl(els.liveSyncPill, els.liveSyncText, state.autoRefresh, state.streamState, Date.now());
  } catch (err) {
    if (err.message !== "未登录") els.content.replaceChildren(createElement("div", { class: "alert alert-error", text: err.message }));
  }
}

function bindSessionsSearchHotkey(searchInput) {
  const onKeydown = (evt) => {
    if (evt.ctrlKey || evt.metaKey || evt.altKey || isLightboxOpen() || isModalOpen()) return;
    if (evt.key === "/" && !isTypingTarget(evt.target)) {
      evt.preventDefault();
      searchInput.focus();
      searchInput.select();
    } else if (evt.key === "Escape" && document.activeElement === searchInput) {
      evt.preventDefault();
      searchInput.blur();
    }
  };
  window.addEventListener("keydown", onKeydown);
  return () => window.removeEventListener("keydown", onKeydown);
}

function attachSessionsRealtimeSync(ctx, state, els, searchInput, refreshAll) {
  const relTimeTimer = setInterval(() => {
    if (state.unmounted || state.viewMode === "table") return;
    for (const record of state.cardMap.values()) updateSessionCardRelativeTime(record);
  }, 5000);
  const unbindHotkey = bindSessionsSearchHotkey(searchInput);
  const unsubscribe = subscribeGlobalSync((msg) => {
    if (state.unmounted) return;
    if (msg.type === "status") {
      state.streamState = msg.status;
      updateLiveSyncBadgeEl(els.liveSyncPill, els.liveSyncText, state.autoRefresh, state.streamState);
    } else if (msg.type === "alerts") {
      renderOverviewAlertsCard(els.alertsCard, msg.alerts, msg.newIds);
    } else if (msg.type === "update" && state.autoRefresh && !state.refreshDebounce) {
      state.refreshDebounce = setTimeout(() => {
        state.refreshDebounce = null;
        if (!state.unmounted && state.autoRefresh) refreshAll();
      }, 220);
    }
  });
  ctx.registerCleanup(() => {
    state.unmounted = true;
    clearInterval(relTimeTimer);
    if (state.refreshDebounce) { clearTimeout(state.refreshDebounce); state.refreshDebounce = null; }
    unbindHotkey();
    unsubscribe();
  });
  ctx.setPollTimer(setInterval(() => { if (state.autoRefresh) refreshAll(); }, 10000));
}

export async function renderSessions(ctx) {
  ctx.topbarEl.hidden = false;
  ctx.setActiveNav("sessions");
  startGlobalSync();
  ctx.appEl.replaceChildren();
  const state = createSessionsPageState();
  const liveSyncText = createElement("span", { text: "实时推送连接中…" });
  const liveSyncPill = createElement("span", { class: "live-sync-pill" }, [createElement("span", { class: "live-sync-dot" }), liveSyncText]);
  const els = {
    liveSyncText, liveSyncPill,
    statsWrap: createElement("div", { class: "stats-grid" }),
    alertsCard: createElement("div", { class: "card ai-alerts-card", hidden: "" }),
    accessHint: createElement("div", { class: "access-pill", hidden: "" }),
    content: createElement("div"),
  };
  const loadSessions = () => fetchAndRenderSessionsList(state, els, redrawSessions);
  const refreshAll = () => { loadSessions(); refreshGlobalAlerts(); };
  const reloadAll = () => Promise.all([loadSessions(), refreshGlobalAlerts()]);
  const redrawSessions = () => renderFilteredSessionsView(els.content, state, (session) => confirmAndDeleteSession(session, reloadAll));
  const toggleAutoBtn = buildAutoRefreshButton(state, liveSyncPill, liveSyncText, refreshAll);
  const { toolbarEl, searchInput } = buildSessionsToolbar(state, redrawSessions);
  updateLiveSyncBadgeEl(liveSyncPill, liveSyncText, state.autoRefresh, state.streamState);
  renderOverviewAlertsCard(els.alertsCard, globalSync.alerts, new Set());
  ctx.appEl.append(buildSessionsHeader(liveSyncPill, els.accessHint, toggleAutoBtn, refreshAll), els.statsWrap, els.alertsCard, toolbarEl, els.content);
  loadAccessHintMeta(els.accessHint);
  attachSessionsRealtimeSync(ctx, state, els, searchInput, refreshAll);
  await reloadAll();
}

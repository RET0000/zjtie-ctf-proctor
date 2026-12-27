import {
  globalSync, refreshGlobalAlerts, renderAlertsBlock, subscribeGlobalSync, updateTopbarAlertUi,
} from "../alerts.js";
import { adminPrefs, apiFetch, apiJson, serialRefresh, getCurrentProctor, updateAdminPrefs } from "../api.js";
import { isLightboxOpen } from "../lightbox.js";
import {
  buildStatCard, copyText, countSessionAlerts, createElement, icon, isModalOpen, isTypingTarget,
  openConfirmModal, openViolationWarningModal, renderFilterPills, showToast,
} from "../ui.js";
import { createSessionList } from "./session-list.js";
import { filters, indexSessions, modes, pageSizes, readView } from "./session-model.js";

function renderOverviewStats(statsWrap, sessions) {
  let online = 0, alerts = 0, affected = 0, verified = 0, mismatch = 0;
  const users = new Set();
  for (const session of sessions) {
    users.add(session.username);
    const count = countSessionAlerts(session);
    alerts += count;
    if (count > 0) affected++;
    if (session.status === "online") online++;
    if (session.checksumStatus === "verified") verified++;
    if (session.checksumStatus === "mismatch") mismatch++;
  }
  const key = [sessions.length, online, users.size, alerts, affected, verified, mismatch].join();
  if (key === statsWrap.dataset.key) return;
  statsWrap.dataset.key = key;
  const cards = [
    buildStatCard("在线推流", online, `共 ${sessions.length} 个会话`, online ? " stat-ok" : ""),
    buildStatCard("参赛选手", users.size, "按账号去重"),
    buildStatCard("异常预警", alerts, affected ? `涉及 ${affected} 个会话` : "暂无预警", alerts ? " stat-danger" : ""),
    buildStatCard("校验通过", verified, mismatch ? `${mismatch} 个校验不匹配` : "客户端完整性", mismatch ? " stat-danger" : verified ? " stat-ok" : ""),
  ];
  const values = [online, users.size, affected, verified];
  ["monitor", "users", "alert", "shield"].forEach((name, i) => {
    const ratio = values[i] / (sessions.length || 1);
    const meter = createElement("span", { class: "stat-meter", "aria-hidden": "true" });
    meter.style.setProperty("--share", (100 * ratio) + "%");
    cards[i].append(icon(name, 21), meter);
    cards[i].title = ["在线会话", "去重账号", "有预警的会话", "通过校验的会话"][i]
      + "占全部会话的 " + Math.round(100 * ratio) + "%";
  });
  statsWrap.replaceChildren(...cards);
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
  const refresh = createElement("button", {
    type: "button", class: "btn",
    onclick: async () => {
      refresh.disabled = true;
      try { await onRefreshNow(); } finally { refresh.disabled = false; }
    },
  }, [icon("refresh"), "立即刷新"]);
  return createElement("div", { class: "page-header sessions-header" }, [
    createElement("div", { class: "section-actions" }, [
      createElement("h1", { class: "page-title", text: "监考总览" }), liveSyncPill,
    ]),
    createElement("div", { class: "section-actions" }, [accessHint, toggleAutoBtn, refresh]),
  ]);
}

function buildViewModeToggle(state, onRender) {
  const wrap = createElement("div", { class: "view-toggle", role: "group", "aria-label": "会话视图" });
  renderFilterPills(wrap, modes, state.viewMode, key => {
    state.viewMode = key;
    updateAdminPrefs({ viewMode: key });
    onRender();
  }, true);
  return wrap;
}

function buildSessionsToolbar(state, redraw) {
  const onRender = () => {
    state.page = 0;
    redraw();
  };
  const filterBar = createElement("div", { class: "filter-pills", role: "group", "aria-label": "筛选会话" });
  renderFilterPills(filterBar, filters, state.currentFilter, (nextKey) => {
    state.currentFilter = nextKey;
    updateAdminPrefs({ sessionFilter: nextKey });
    onRender();
  });
  const searchInput = createElement("input", {
    type: "search",
    class: "search-input",
    placeholder: "搜索账号、IP、ID",
    "aria-label": "搜索账号、IP、会话 ID、校验和或监考员",
    value: state.searchQuery,
  });
  const search = () => {
    const next = searchInput.value.trim().toLowerCase();
    if (next === state.searchQuery) return;
    state.searchQuery = next;
    updateAdminPrefs({ searchQuery: state.searchQuery });
    onRender();
  };
  searchInput.addEventListener("input", e => { if (!e.isComposing) search(); });
  searchInput.addEventListener("compositionend", search);
  state.clearFilters = () => {
    searchInput.value = "";
    state.searchQuery = "";
    updateAdminPrefs({ searchQuery: "" });
    filterBar.firstElementChild.click();
    searchInput.focus();
  };
  for (const button of filterBar.children) button.setAttribute("aria-label", button.textContent);
  const toolbarEl = createElement("div", { class: "card toolbar-card" }, [
    filterBar,
    createElement("div", { class: "toolbar-right" }, [
      createElement("div", { class: "field-icon" }, [icon("search"), searchInput, createElement("kbd", { text: "/" })]),
      buildViewModeToggle(state, onRender),
    ]),
  ]);
  // Keep button nodes and keyboard focus across server pushes.
  function updateCounts(sessions) {
    const proctorId = getCurrentProctor()?.id;
    filters.forEach(({ matches, label }, index) => {
      const button = filterBar.children[index];
      const count = sessions.reduce((n, s) => n + Number(matches(s, proctorId)), 0);
      if (button.dataset.count === String(count)) return;
      button.dataset.count = count;
      button.title = label + " · " + count + " 个会话";
      button.setAttribute("aria-description", count + " 个会话");
    });
  }
  return { toolbarEl, searchInput, updateCounts };
}

function loadAccessHintMeta(accessHint, signal) {
  document.addEventListener("click", event => {
    if (!accessHint.contains(event.target)) accessHint.open = false;
  }, { signal });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape") accessHint.open = false;
  }, { signal });
  apiFetch("/admin/api/meta", { signal })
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
        createElement("summary", { class: "btn btn-secondary" }, [icon("link"), "接入地址"]),
        createElement("div", { class: "access-content" }, [
          createElement("strong", { text: "考生端接入地址" + ifaceLabel }),
          createElement("span", { text: httpAddr }),
          createElement("span", { text: primaryWs + legacyWs }),
          copyBtn,
        ])
      );
      accessHint.removeAttribute("hidden");
    })
    .catch(() => {});
}

function createPager(state, redraw) {
  const label = createElement("span", { class: "muted", role: "status" });
  const move = (step) => {
    state.page += step;
    redraw();
    state.pager.el.scrollIntoView({ block: "nearest" });
  };
  const prev = createElement("button", { class: "btn btn-secondary btn-sm", text: "上一页", onclick: () => move(-1) });
  const next = createElement("button", { class: "btn btn-secondary btn-sm", text: "下一页", onclick: () => move(1) });
  const size = createElement("select", { class: "form-control", "aria-label": "每页显示数量" },
    pageSizes.map(n => createElement("option", { value: n, text: n ? `${n} / 页` : "显示全部" })));
  size.value = String(state.pageSize);
  size.onchange = () => {
    state.page = 0;
    state.pageSize = Number(size.value);
    updateAdminPrefs({ pageSize: state.pageSize });
    redraw();
  };
  const el = createElement("div", { class: "session-pager", hidden: "" }, [label, size, prev, next]);
  return {
    el,
    slice(items, unit) {
      const count = items.length;
      const limit = state.pageSize || count || 1;
      const pages = Math.max(1, Math.ceil(count / limit));
      state.page = Math.max(0, Math.min(state.page, pages - 1));
      el.hidden = count <= 24;
      prev.hidden = next.hidden = pages <= 1;
      prev.disabled = state.page === 0;
      next.disabled = state.page + 1 === pages;
      const start = state.page * limit;
      label.textContent = `${start + 1}–${Math.min(start + limit, count)} / ${count} ${unit}`;
      return items.slice(start, start + limit);
    },
  };
}

function buildAutoRefreshButton(state, liveSyncPill, liveSyncText, refreshAll) {
  const updateLabel = () => toggleBtn.replaceChildren(
    icon(state.autoRefresh ? "pause" : "play"), state.autoRefresh ? "暂停刷新" : "恢复刷新"
  );
  const toggleBtn = createElement("button", {
    type: "button",
    class: "btn btn-secondary",
    onclick: () => {
      state.autoRefresh = !state.autoRefresh;
      updateAdminPrefs({ autoRefresh: state.autoRefresh });
      updateLabel();
      updateLiveSyncBadgeEl(liveSyncPill, liveSyncText, state.autoRefresh, state.streamState);
      if (state.autoRefresh) refreshAll();
    },
  });
  updateLabel();
  return toggleBtn;
}

function createSessionActions(signal, loadSessions, reloadAll) {
  const pending = new Set();
  async function change(session, remove) {
    if (signal.aborted || pending.has(session.id)) return;
    pending.add(session.id);
    const path = `/admin/api/sessions/${encodeURIComponent(session.id)}`;
    const mine = !!session.assignedProctor && session.assignedProctor.id === getCurrentProctor()?.id;
    try {
      if (remove && !await openConfirmModal({
        title: "删除考生会话", danger: true, confirmText: "确认删除",
        message: `将永久删除选手「${session.username}」的会话 (${session.id}) 及全部事件和截图。确定删除吗？`,
      })) return;
      if (signal.aborted) return;
      if (remove) await apiJson(path, "DELETE", undefined, signal);
      else await apiJson(path + "/assign", "POST", { action: mine ? "release" : "claim" }, signal);
      if (signal.aborted) return;
      const verb = remove ? "删除" : mine ? "释放" : "认领";
      showToast({ kind: "success", message: `已${verb}选手「${session.username}」的会话` });
      await (remove ? reloadAll() : loadSessions());
    } catch (err) {
      if (!signal.aborted) showToast({ kind: "error", title: remove ? "删除失败" : "分配失败", message: err.message });
    } finally {
      pending.delete(session.id);
    }
  }
  return {
    onDelete: session => change(session, true),
    onToggleClaim: session => change(session, false),
    onWarn: s => openViolationWarningModal({ sessionId: s.id, username: s.username, online: s.online, onSent: loadSessions }),
  };
}

async function fetchAndRenderSessionsList(state, els, redrawSessions) {
  if (state.signal.aborted) return;
  try {
    const data = await apiFetch("/admin/api/sessions", { signal: state.signal });
    if (state.signal.aborted) return;
    els.error.hidden = true;
    if (!Array.isArray(data.sessions)) throw new Error("缺少会话列表");
    globalSync.sessionsCache = data.sessions;
    state.index = indexSessions(data.sessions);
    state.lastSync = Date.now();
    renderOverviewStats(els.statsWrap, data.sessions);
    els.updateCounts(data.sessions);
    redrawSessions();
    updateLiveSyncBadgeEl(els.liveSyncPill, els.liveSyncText, state.autoRefresh, state.streamState, state.lastSync);
  } catch (err) {
    if (state.signal.aborted || err.message === "未登录") return;
    els.error.hidden = false;
    els.error.textContent = "会话刷新失败，请重试。" + err.message;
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

function attachSessionsRealtimeSync(ctx, state, els, searchInput, refreshAll, list) {
  ctx.setPollTimer(setInterval(list.tick, 5000));
  ctx.registerCleanup(bindSessionsSearchHotkey(searchInput));
  let refreshDebounce;
  const unsubscribe = subscribeGlobalSync((msg) => {
    if (msg.type === "status") {
      state.streamState = msg.status;
      updateLiveSyncBadgeEl(els.liveSyncPill, els.liveSyncText, state.autoRefresh, state.streamState, state.lastSync);
    } else if (msg.type === "alerts") {
      renderOverviewAlertsCard(els.alertsCard, msg.alerts, msg.newIds);
    } else if (msg.type === "update" && state.autoRefresh && !refreshDebounce) {
      if (msg.payload?.kind === "proctor_presence") return;
      refreshDebounce = setTimeout(() => {
        refreshDebounce = null;
        if (state.autoRefresh) refreshAll();
      }, 220);
    }
  });
  ctx.registerCleanup(() => {
    clearTimeout(refreshDebounce);
    unsubscribe();
  });
  ctx.setPollTimer(setInterval(() => { if (state.autoRefresh) refreshAll(); }, 10000));
}

export async function renderSessions(ctx) {
  const state = {
    ...readView(adminPrefs), signal: ctx.signal, index: indexSessions([]),
    autoRefresh: adminPrefs.autoRefresh !== false, streamState: globalSync.streamState,
  };
  const liveSyncText = createElement("span", { text: "实时推送连接中…" });
  const liveSyncPill = createElement("span", { class: "live-sync-pill" }, [createElement("span", { class: "live-sync-dot" }), liveSyncText]);
  const els = {
    liveSyncText, liveSyncPill,
    statsWrap: createElement("div", { class: "stats-grid overview-stats" }),
    error: createElement("div", { class: "alert alert-error", role: "alert", hidden: "" }),
    alertsCard: createElement("div", { class: "card ai-alerts-card", hidden: "" }),
    accessHint: createElement("details", { class: "access-details", hidden: "" }),
    content: createElement("div"),
  };
  const loadSessions = serialRefresh(() => fetchAndRenderSessionsList(state, els, redrawSessions));
  const reloadAll = () => Promise.all([loadSessions(), refreshGlobalAlerts()]);
  const list = createSessionList(els.content, createSessionActions(ctx.signal, loadSessions, reloadAll));
  const redrawSessions = () => list.render(state.index.select(state, getCurrentProctor()?.id), state);
  const toggleAutoBtn = buildAutoRefreshButton(state, liveSyncPill, liveSyncText, loadSessions);
  state.pager = createPager(state, redrawSessions);
  const { toolbarEl, searchInput, updateCounts } = buildSessionsToolbar(state, redrawSessions);
  els.updateCounts = updateCounts;
  updateLiveSyncBadgeEl(liveSyncPill, liveSyncText, state.autoRefresh, state.streamState);
  renderOverviewAlertsCard(els.alertsCard, globalSync.alerts, new Set());
  ctx.appEl.append(buildSessionsHeader(liveSyncPill, els.accessHint, toggleAutoBtn, reloadAll), els.statsWrap, els.alertsCard, toolbarEl, els.error, state.pager.el, els.content);
  loadAccessHintMeta(els.accessHint, ctx.signal);
  attachSessionsRealtimeSync(ctx, state, els, searchInput, loadSessions, list);
  await loadSessions();
}

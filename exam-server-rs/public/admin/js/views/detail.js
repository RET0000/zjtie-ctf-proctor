import { globalSync, subscribeGlobalSync } from "../alerts.js";
import { apiFetch, apiJson, serialRefresh, getCurrentProctor, isCurrentAdmin } from "../api.js";
import { createDetailHistory } from "./detail-history.js";
import { createProcessListPanel } from "./detail-processes.js";
import {
  bindDetailFullscreenHotkeys,
  cancelLiveReconnect,
  connectViewerLiveStream,
  createDetailLiveContext,
  resetViewerConnection,
  updateLiveMetricsUi,
} from "../live.js";
import {
  buildStatCard,
  copyText,
  countSessionAlerts,
  createElement,
  formatTime,
  openConfirmModal,
  openViolationWarningModal,
  renderAssignedBadge,
  renderChecksumBadge,
  renderRiskBadges,
  renderStatusBadge,
  renderWatcherBadges,
  sendViolationWarningQuick,
  shortHash,
  showToast,
  sortSessionsByPriority,
  VIOLATION_PRESETS,
} from "../ui.js";

function checksumStatusLabel(checksumStatus) {
  const labels = { verified: "已通过", mismatch: "不匹配", missing: "未上报", disabled: "已关闭" };
  return labels[checksumStatus] || "未设白名单";
}

function renderDetailStatsGrid(detailStats, statusBadgeHost, session, eventsCount, shotsCount) {
  const aiCount = Number(session.aiCount || 0);
  const stealthCount = Number(session.stealthCount || 0);
  const checksumStatus = session.checksumStatus || "unconfigured";
  const checksumClass = checksumStatus === "mismatch" ? " stat-danger" : checksumStatus === "verified" ? " stat-ok" : "";
  statusBadgeHost.replaceChildren(renderStatusBadge(session.status));
  detailStats.replaceChildren(
    buildStatCard("AI / 隐身预警", `${aiCount} / ${stealthCount}`, aiCount + stealthCount > 0 ? "建议重点核查下方时间线与截图" : "未发现 AI 或隐身痕迹", aiCount + stealthCount > 0 ? " stat-danger" : ""),
    buildStatCard("客户端完整性校验", checksumStatusLabel(checksumStatus), shortHash(session.clientSha256), checksumClass, "stat-sub mono"),
    buildStatCard("警告 / 总事件", `${session.warningCount ?? 0} / ${eventsCount}`, "包含系统与监考事件"),
    buildStatCard("已留存截图", String(shotsCount), "含定时截屏与异常连拍")
  );
}

async function handleDeleteDetailSession({ session, signal }) {
  const accepted = await openConfirmModal({
    title: "删除考生会话",
    message: `确定删除选手「${session.username}」的会话及其全部截图与事件吗？此操作不可恢复。`,
    confirmText: "确认删除",
    danger: true,
  });
  if (!accepted || signal.aborted) return;
  try {
    await apiJson(`/admin/api/sessions/${encodeURIComponent(session.id)}`, "DELETE", undefined, signal);
    if (signal.aborted) return;
    showToast({ kind: "success", message: `已删除选手「${session.username}」的会话` });
    location.hash = "#/sessions";
  } catch (err) {
    if (!signal.aborted) showToast({ kind: "error", title: "删除失败", message: err.message });
  }
}

async function handleToggleDetailClaim(view, onRefresh) {
  const currentId = getCurrentProctor()?.id || "";
  const isMine = Boolean(currentId && view.session.assignedProctor?.id === currentId);
  view.claimBtn.disabled = true;
  try {
    await apiJson(`/admin/api/sessions/${encodeURIComponent(view.session.id)}/assign`, "POST", {
      action: isMine ? "release" : "claim",
    }, view.signal);
    if (view.signal.aborted) return;
    showToast({
      kind: "success",
      message: isMine ? "已取消认领该考生" : `已认领考生「${view.session.username}」的监考`,
    });
    await onRefresh();
  } catch (err) {
    if (!view.signal.aborted) showToast({ kind: "error", title: "认领操作失败", message: err.message });
  } finally {
    view.claimBtn.disabled = false;
  }
}

function showWarningDialog({ session }, onSent) {
  return openViolationWarningModal({
    sessionId: session.id, username: session.username, online: session.online, onSent,
  });
}

function renderDetailHeader(view, detailSyncPill, onRefresh) {
  const warnBtn = createElement("button", {
    type: "button",
    class: "btn btn-danger btn-sm",
    text: "⚠ 一键违规警告",
    onclick: () => showWarningDialog(view, onRefresh),
  });
  view.warnBtn = warnBtn;
  const headerActions = [
    view.statusBadgeHost,
    warnBtn,
    view.claimBtn,
    createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "刷新数据", onclick: onRefresh }),
    createElement("a", { href: `/admin/api/sessions/${encodeURIComponent(view.session.id)}/events.csv`, class: "btn btn-secondary btn-sm", text: "导出事件 CSV" }),
  ];
  if (isCurrentAdmin()) {
    headerActions.push(createElement("button", {
      type: "button", class: "btn btn-danger-outline btn-sm", text: "删除会话",
      onclick: () => handleDeleteDetailSession(view),
    }));
  }
  headerActions.push(createElement("a", { href: "#/sessions", class: "btn btn-secondary btn-sm", text: "返回列表" }));
  return createElement("div", { class: "page-header" }, [
    createElement("div", {}, [
      createElement("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;" }, [
        createElement("h1", { class: "page-title", text: `考生监考详情：${view.session.username}` }),
        detailSyncPill,
      ]),
      createElement("div", { class: "muted", text: `会话 ID：${view.session.id} · 开始于 ${formatTime(view.session.createdAt)}` }),
      view.collabBadgesHost,
    ]),
    createElement("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;" }, headerActions),
  ]);
}

function buildQuickWarnBar(view, onRefresh) {
  const quickPresets = VIOLATION_PRESETS.slice(0, 4);
  const buttons = quickPresets.map((preset) => {
    const btn = createElement("button", {
      type: "button",
      class: "btn btn-warn-outline btn-sm",
      text: `⚡ ${preset.shortLabel}`,
      title: `一键立即发送：${preset.reason}`,
      onclick: async () => {
        btn.disabled = true;
        await sendViolationWarningQuick(view.session.id, view.session.username, {
          reason: preset.reason,
          severity: preset.severity,
          onSent: onRefresh,
        });
        btn.disabled = false;
      },
    });
    return btn;
  });
  buttons.push(createElement("button", {
    type: "button",
    class: "btn btn-danger-outline btn-sm",
    text: "自定义警告…",
    onclick: () => showWarningDialog(view, onRefresh),
  }));
  return createElement("div", { class: "quick-warn-bar" }, [
    createElement("span", { class: "quick-warn-label", text: "一键违规警告：" }),
    ...buttons,
  ]);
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
  if (session.checksumStatus !== "verified" && isCurrentAdmin()) {
    const trustBtn = createElement("button", {
      type: "button", class: "btn btn-sm", text: "信任此校验和",
      onclick: async () => {
        trustBtn.disabled = true;
        try {
          await apiJson("/admin/api/checksums/trust", "POST", { sha256: session.clientSha256 });
          showToast({ kind: "success", message: "已将该客户端 SHA-256 加入白名单" });
          await onRefresh();
        } catch (err) {
          showToast({ kind: "error", title: "加入白名单失败", message: err.message });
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

function formatCandidateOptionLabel(session) {
  const statusMark = session.status === "online" ? "● 在线" : session.status === "ended" ? "■ 已结束" : "○ 离线";
  const alerts = countSessionAlerts(session);
  const alertNote = alerts > 0 ? ` · 预警 ${alerts}` : "";
  return `${statusMark}${alertNote} · ${session.username} (${session.clientIp || "-"})`;
}

function buildCandidateSwitcher(currentSessionId) {
  let curIdx = -1;
  const prevBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "← 上一位", disabled: "" });
  const nextBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "下一位 →", disabled: "" });
  const selectEl = createElement("select", { class: "form-control candidate-select", "aria-label": "快速切换考生" });
  const posEl = createElement("span", { class: "candidate-pos", text: "加载考生列表…" });
  const navigate = (id) => {
    if (id && id !== currentSessionId) location.hash = `#/session/${encodeURIComponent(id)}`;
  };
  selectEl.onchange = () => navigate(selectEl.value);
  prevBtn.onclick = () => navigate(selectEl.options[curIdx - 1]?.value);
  nextBtn.onclick = () => navigate(selectEl.options[curIdx + 1]?.value);
  const update = (sessions) => {
    const sorted = sortSessionsByPriority(sessions || []);
    const count = sorted.length;
    curIdx = sorted.findIndex((item) => item.id === currentSessionId);
    // A heartbeat can refresh every session without changing any option.
    sorted.forEach((item, i) => {
      const opt = selectEl.options[i];
      const label = formatCandidateOptionLabel(item);
      if (!opt) return selectEl.add(new Option(label, item.id));
      if (opt.value !== item.id) opt.value = item.id;
      if (opt.textContent !== label) opt.textContent = label;
    });
    if (selectEl.length > count) selectEl.length = count;
    const selected = count ? Math.max(0, curIdx) : -1;
    if (selectEl.selectedIndex !== selected) selectEl.selectedIndex = selected;
    prevBtn.disabled = curIdx <= 0;
    nextBtn.disabled = curIdx < 0 || curIdx >= count - 1;
    posEl.textContent = curIdx >= 0 ? `巡考进度 ${curIdx + 1} / ${count}（按在线/高风险排序）` : `共 ${count} 个会话`;
  };
  return { barEl: createElement("div", { class: "card candidate-switcher" }, [prevBtn, selectEl, nextBtn, posEl]), update };
}

function renderDetailCollabStatus(state) {
  const currentId = getCurrentProctor()?.id || "";
  const isAdmin = isCurrentAdmin();
  const badges = [];
  const assignedBadge = renderAssignedBadge(state.session.assignedProctor, currentId);
  if (assignedBadge) badges.push(assignedBadge);
  const watcherBadge = renderWatcherBadges(state.session.watchers);
  if (watcherBadge) badges.push(watcherBadge);
  state.collabBadgesHost.replaceChildren(...badges);
  state.collabBadgesHost.hidden = badges.length === 0;

  const isMine = Boolean(currentId && state.session.assignedProctor?.id === currentId);
  const claimedByOther = Boolean(state.session.assignedProctor?.id && !isMine);
  state.claimBtn.textContent = isMine ? "取消认领" : claimedByOther ? "改派给我" : "认领监考";
  state.warnBtn.hidden = state.quickWarn.hidden = state.session.status === "ended";
  state.claimBtn.hidden = state.session.status === "ended" || (claimedByOther && !isAdmin);
}

function renderDetailViewState(state, detail, refreshDetailData) {
  state.session = detail.session;
  state.history.update(detail);
  renderDetailStatsGrid(state.detailStats, state.statusBadgeHost, state.session, state.history.eventCount, state.history.shotCount);
  renderDetailCollabStatus(state);
  state.riskBadgesHost.replaceChildren(renderRiskBadges(state.session.risks));
  state.aiCountValEl.textContent = `${Number(state.session.aiCount || 0)} 次 (隐身 ${Number(state.session.stealthCount || 0)} 次)`;
  const checksumSig = `${state.session.checksumStatus}|${state.session.clientSha256 || ""}`;
  if (checksumSig !== state.lastChecksumSig) {
    state.lastChecksumSig = checksumSig;
    renderDetailChecksumValue(state.checksumValEl, state.session, refreshDetailData);
  }
}

function createDetailSectionState(session, signal) {
  return {
    session, signal,
    history: createDetailHistory(session),
    statusBadgeHost: createElement("span"), detailStats: createElement("div", { class: "stats-grid" }),
    collabBadgesHost: createElement("div", { class: "risk-list", style: "margin-top:6px;" }),
    claimBtn: createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "认领监考" }),
    riskBadgesHost: createElement("div", { style: "margin-bottom:14px;" }),
    aiCountValEl: createElement("div", { class: "kv-val" }), checksumValEl: createElement("div", { class: "kv-val" }),
  };
}

function attachDetailRealtimeSync(ctx, sessionId, liveCtx, detailSyncText, refreshDetailData, refreshSwitcher) {
  let detailRefreshTimer = null;
  let switcherRefreshTimer = null;
  const metricsTimer = setInterval(() => updateLiveMetricsUi(liveCtx), 500);
  const unbindHotkeys = bindDetailFullscreenHotkeys(liveCtx);
  const unsubscribe = subscribeGlobalSync((msg) => {
    if (liveCtx.closed) return;
    if (msg.type === "status") {
      if (msg.status === "connected") detailSyncText.textContent = "实时推送已连接";
      else if (msg.status === "reconnecting") detailSyncText.textContent = "推送重连中…";
    } else if (msg.type === "update") {
      const payload = msg.payload || {};
      if (payload.kind === "proctor_presence") return;
      if ((payload.kind === "resync" || !payload.sessionId || payload.sessionId === sessionId) && !detailRefreshTimer) {
        detailRefreshTimer = setTimeout(() => { detailRefreshTimer = null; refreshDetailData(); }, 250);
      }
      if (!["screenshot_saved", "watchers_updated"].includes(payload.kind) && !switcherRefreshTimer) {
        switcherRefreshTimer = setTimeout(() => { switcherRefreshTimer = null; refreshSwitcher(); }, 1200);
      }
    }
  });
  ctx.registerCleanup(() => {
    liveCtx.closed = true;
    clearInterval(metricsTimer);
    cancelLiveReconnect(liveCtx);
    if (detailRefreshTimer) clearTimeout(detailRefreshTimer);
    if (switcherRefreshTimer) clearTimeout(switcherRefreshTimer);
    unbindHotkeys();
    unsubscribe();
    resetViewerConnection(liveCtx);
  });
  ctx.setPollTimer(setInterval(refreshDetailData, 15000));
}

function createSwitcherRefresher(liveCtx, switcher, signal) {
  return async () => {
    if (liveCtx.closed) return;
    try {
      const data = await apiFetch("/admin/api/sessions", { signal });
      if (!liveCtx.closed) {
        globalSync.sessionsCache = data.sessions || [];
        switcher.update(globalSync.sessionsCache);
      }
    } catch {}
  };
}

function mountSessionDetailLayout(appEl, view, detailSyncPill, switcherBar, liveCard, processCard, refreshDetailData) {
  const infoCard = buildSessionInfoCard(view.session, view.session.device || {}, view.riskBadgesHost, view.checksumValEl, view.aiCountValEl);
  view.quickWarn = buildQuickWarnBar(view, refreshDetailData);
  liveCard.appendChild(view.quickWarn);
  appEl.append(
    renderDetailHeader(view, detailSyncPill, refreshDetailData),
    switcherBar,
    view.detailStats,
    createElement("div", { class: "detail-grid" }, [liveCard, infoCard]),
    processCard,
    view.history.eventsCard,
    view.history.shotsCard
  );
}

export async function renderSessionDetail(ctx, sessionId) {
  const fetchDetail = (version = "initial") => apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}`, {
    signal: ctx.signal, headers: { "X-History-Version": version },
  });
  const [meta, detail] = await Promise.all([
    apiFetch("/admin/api/meta", { signal: ctx.signal }),
    fetchDetail(),
  ]);
  if (ctx.signal.aborted) return;
  const detailSyncText = createElement("span", { text: globalSync.streamState === "connected" ? "实时推送已连接" : "实时刷新中" });
  const detailSyncPill = createElement("span", { class: "live-sync-pill" }, [createElement("span", { class: "live-sync-dot" }), detailSyncText]);
  const reconnectBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "重连直播" });
  const { liveCtx, liveCard } = createDetailLiveContext(detail.session, detail.session.device || {}, reconnectBtn);
  const switcher = buildCandidateSwitcher(sessionId);
  if (globalSync.sessionsCache.length > 0) switcher.update(globalSync.sessionsCache);
  const refreshSwitcher = serialRefresh(createSwitcherRefresher(liveCtx, switcher, ctx.signal));
  const view = createDetailSectionState(detail.session, ctx.signal);
  const refreshDetailData = serialRefresh(async () => {
    if (ctx.signal.aborted) return;
    try {
      const next = await fetchDetail(view.history.historyVersion);
      if (ctx.signal.aborted || !next.session) return;
      const online = view.session.online;
      liveCtx.sessionStatus = next.session.status;
      if (next.session.status === "ended") cancelLiveReconnect(liveCtx);
      renderDetailViewState(view, next, refreshDetailData);
      if (online !== view.session.online) processPanel.syncOnlineState();
      detailSyncText.textContent = `实时同步 · ${new Date().toLocaleTimeString("zh-CN", { hour12: false })}`;
    } catch {
      if (!ctx.signal.aborted) detailSyncText.textContent = "刷新失败，已保留上次数据";
    }
  });
  const processPanel = createProcessListPanel(sessionId, () => view.session, refreshDetailData, ctx.signal);
  view.claimBtn.addEventListener("click", () => handleToggleDetailClaim(view, refreshDetailData));
  attachDetailRealtimeSync(ctx, sessionId, liveCtx, detailSyncText, refreshDetailData, refreshSwitcher);
  mountSessionDetailLayout(ctx.appEl, view, detailSyncPill, switcher.barEl, liveCard, processPanel.cardEl, refreshDetailData);
  renderDetailViewState(view, detail, refreshDetailData);
  refreshSwitcher();
  processPanel.loadInitial();
  reconnectBtn.addEventListener("click", () => connectViewerLiveStream(liveCtx, view.session.id, meta, true));
  if (view.session.status !== "ended") connectViewerLiveStream(liveCtx, view.session.id, meta, true);
  else liveCtx.videoStatus.textContent = "考试会话已结束";
}

import { globalSync, startGlobalSync, subscribeGlobalSync } from "../alerts.js";
import { adminPrefs, apiFetch, updateAdminPrefs } from "../api.js";
import { openLightbox } from "../lightbox.js";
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
  isAlertEventType,
  openConfirmModal,
  renderChecksumBadge,
  renderFilterPills,
  renderRiskBadges,
  renderStatusBadge,
  shortHash,
  showToast,
  sortSessionsByPriority,
} from "../ui.js";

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

async function handleDeleteDetailSession(session) {
  const accepted = await openConfirmModal({
    title: "删除考生会话",
    message: `确定删除选手「${session.username}」的会话及其全部截图与事件吗？此操作不可恢复。`,
    confirmText: "确认删除",
    danger: true,
  });
  if (!accepted) return;
  try {
    await apiFetch(`/admin/api/sessions/${encodeURIComponent(session.id)}`, { method: "DELETE" });
    showToast({ kind: "success", message: `已删除选手「${session.username}」的会话` });
    location.hash = "#/sessions";
  } catch (err) {
    showToast({ kind: "error", title: "删除失败", message: err.message });
  }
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
      createElement("button", { type: "button", class: "btn btn-danger-outline btn-sm", text: "删除会话", onclick: () => handleDeleteDetailSession(session) }),
      createElement("a", { href: "#/sessions", class: "btn btn-secondary btn-sm", text: "返回列表" }),
    ]),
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

function buildBurstLightboxItems(sessionId, eventItem, burstShots) {
  const isAiEvent = isAlertEventType(eventItem.type);
  const burstTitle = eventItem.type === "stealth_window" ? "隐身反制连拍" : isAiEvent ? "AI 检测连拍" : "切屏连拍";
  return burstShots.map((shot) => ({
    seq: shot.seq,
    src: `/admin/api/sessions/${encodeURIComponent(sessionId)}/screenshots/${shot.seq}`,
    caption: `${burstTitle} #${shot.seq} · ${formatTime(shot.capturedAt)}`,
    filename: `burst-${shot.seq}.jpg`,
  }));
}

function appendMissingBurstThumbs(record, sessionId, eventItem, burstShots) {
  if (!burstShots || burstShots.length === 0) return;
  record.burstItems = buildBurstLightboxItems(sessionId, eventItem, burstShots);
  if (!record.burstWrap) {
    record.burstWrap = createElement("div", { class: "event-burst" });
    record.el.appendChild(record.burstWrap);
  }
  for (const shot of burstShots) {
    if (record.burstSeqs.has(shot.seq)) continue;
    record.burstSeqs.add(shot.seq);
    const shotUrl = `/admin/api/sessions/${encodeURIComponent(sessionId)}/screenshots/${shot.seq}`;
    const imgEl = createElement("img", {
      class: "thumb", src: shotUrl, alt: `连拍 #${shot.seq}`, loading: "lazy", decoding: "async",
    });
    imgEl.addEventListener("click", () => {
      const idx = Math.max(0, record.burstItems.findIndex((item) => item.seq === shot.seq));
      openLightbox(record.burstItems, idx, { isBurst: true });
    });
    record.burstWrap.appendChild(imgEl);
  }
}

function createTimelineEventRecord(sessionId, eventItem, burstShots) {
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
  const record = { el: itemEl, burstWrap: null, burstSeqs: new Set(), burstItems: [] };
  appendMissingBurstThumbs(record, sessionId, eventItem, burstShots);
  return record;
}

function filterAndSortEvents(events, eventFilter, sortOrder) {
  const filtered = events.filter((eventItem) => {
    if (eventFilter === "ai") return isAlertEventType(eventItem.type);
    if (eventFilter === "warning") return eventItem.level === "warning";
    if (eventFilter === "switch") return eventItem.type === "screen_switch" || eventItem.type === "window_away";
    return true;
  });
  return sortOrder === "desc" ? filtered.reverse() : filtered;
}

function reconcileEventsTimeline(view, shotsByEventId) {
  const timelineEl = view.timelineEl;
  const prevScrollTop = timelineEl.scrollTop;
  const prevScrollHeight = timelineEl.scrollHeight;
  const ordered = filterAndSortEvents(view.events, view.eventFilter, view.eventSortOrder);
  if (ordered.length === 0) {
    if (timelineEl.firstElementChild !== view.emptyEventsEl || timelineEl.children.length !== 1) {
      timelineEl.replaceChildren(view.emptyEventsEl);
    }
    return;
  }
  if (view.emptyEventsEl.parentNode === timelineEl) view.emptyEventsEl.remove();
  const activeIds = new Set(ordered.map((evt, idx) => evt.id || `evt-${idx}`));
  for (const [key, rec] of view.eventNodeMap.entries()) {
    if (!activeIds.has(key) && rec.el.parentNode === timelineEl) rec.el.remove();
  }
  ordered.forEach((eventItem, idx) => {
    const key = eventItem.id || `evt-${idx}`;
    let record = view.eventNodeMap.get(key);
    const burstShots = shotsByEventId.get(eventItem.id);
    if (!record) {
      record = createTimelineEventRecord(view.session.id, eventItem, burstShots);
      view.eventNodeMap.set(key, record);
    } else {
      appendMissingBurstThumbs(record, view.session.id, eventItem, burstShots);
    }
    if (timelineEl.children[idx] !== record.el) timelineEl.insertBefore(record.el, timelineEl.children[idx] || null);
  });
  if (view.eventSortOrder === "desc" && prevScrollTop > 20 && timelineEl.scrollHeight > prevScrollHeight) {
    timelineEl.scrollTop = prevScrollTop + (timelineEl.scrollHeight - prevScrollHeight);
  }
}

function buildShotMetaInfo(shot, eventType) {
  const isAiShot = Boolean(shot.eventId && (eventType.startsWith("ai_") || eventType === "stealth_window"));
  const burstLabel = shot.eventId
    ? eventType === "stealth_window" ? " · 隐身反制连拍" : eventType.startsWith("ai_") ? " · AI 检测连拍" : " · 切屏连拍"
    : "";
  return { isAiShot, metaText: `#${shot.seq} · ${formatTime(shot.capturedAt)}${burstLabel}` };
}

function createShotCardRecord(sessionId, shot, eventType, onOpenShot) {
  const shotUrl = `/admin/api/sessions/${encodeURIComponent(sessionId)}/screenshots/${shot.seq}`;
  const imgEl = createElement("img", { src: shotUrl, alt: `截图 #${shot.seq}`, loading: "lazy", decoding: "async" });
  imgEl.addEventListener("click", () => onOpenShot(shot.seq));
  const { isAiShot, metaText } = buildShotMetaInfo(shot, eventType);
  const metaEl = createElement("div", { class: "shot-meta", text: metaText });
  const cardEl = createElement("div", { class: `shot-card${isAiShot ? " shot-ai" : ""}` }, [imgEl, metaEl]);
  return { el: cardEl, metaEl, metaText, isAiShot };
}

function syncShotCardRecord(record, shot, eventType) {
  const nextMeta = buildShotMetaInfo(shot, eventType);
  if (nextMeta.metaText === record.metaText && nextMeta.isAiShot === record.isAiShot) return;
  record.metaText = nextMeta.metaText;
  record.isAiShot = nextMeta.isAiShot;
  record.metaEl.textContent = nextMeta.metaText;
  record.el.classList.toggle("shot-ai", nextMeta.isAiShot);
}

function reconcileShotsWall(view, eventTypeById) {
  const shotsGrid = view.shotsGrid;
  const filtered = view.screenshots.filter((shot) => (view.shotFilter === "burst" ? Boolean(shot.eventId) : true));
  const ordered = view.shotSortOrder === "desc" ? [...filtered].reverse() : filtered;
  view.visibleShotItems = ordered.map((shot) => ({
    seq: shot.seq,
    src: `/admin/api/sessions/${encodeURIComponent(view.session.id)}/screenshots/${shot.seq}`,
    caption: `截图 #${shot.seq} · ${formatTime(shot.capturedAt)}${shot.url ? ` · ${shot.url}` : ""}`,
    filename: `${view.session.username}-shot-${shot.seq}.jpg`,
  }));
  if (ordered.length === 0) {
    if (shotsGrid.firstElementChild !== view.emptyShotsEl || shotsGrid.children.length !== 1) shotsGrid.replaceChildren(view.emptyShotsEl);
    return;
  }
  if (view.emptyShotsEl.parentNode === shotsGrid) view.emptyShotsEl.remove();
  const activeSeqs = new Set(ordered.map((shot) => shot.seq));
  for (const [seq, rec] of view.shotNodeMap.entries()) {
    if (!activeSeqs.has(seq) && rec.el.parentNode === shotsGrid) rec.el.remove();
  }
  const onOpenShot = (seq) => openLightbox(view.visibleShotItems, Math.max(0, view.visibleShotItems.findIndex((item) => item.seq === seq)));
  ordered.forEach((shot, idx) => {
    const eventType = shot.eventId ? eventTypeById.get(shot.eventId) || "" : "";
    let record = view.shotNodeMap.get(shot.seq);
    if (!record) {
      record = createShotCardRecord(view.session.id, shot, eventType, onOpenShot);
      view.shotNodeMap.set(shot.seq, record);
    } else {
      syncShotCardRecord(record, shot, eventType);
    }
    if (shotsGrid.children[idx] !== record.el) shotsGrid.insertBefore(record.el, shotsGrid.children[idx] || null);
  });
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

function buildSortOrderButton(initialOrder, onChange) {
  let order = initialOrder === "asc" ? "asc" : "desc";
  const btn = createElement("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: order === "desc" ? "排序：最新在前 ↓" : "排序：时间正序 ↑",
    onclick: () => {
      order = order === "desc" ? "asc" : "desc";
      btn.textContent = order === "desc" ? "排序：最新在前 ↓" : "排序：时间正序 ↑";
      onChange(order);
    },
  });
  return btn;
}

function formatCandidateOptionLabel(session) {
  const statusMark = session.status === "online" ? "● 在线" : session.status === "ended" ? "■ 已结束" : "○ 离线";
  const alerts = countSessionAlerts(session);
  const alertNote = alerts > 0 ? ` · 预警 ${alerts}` : "";
  return `${statusMark}${alertNote} · ${session.username} (${session.clientIp || "-"})`;
}

function buildCandidateSwitcher(currentSessionId) {
  let sortedList = [];
  const prevBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "← 上一位", disabled: "" });
  const nextBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "下一位 →", disabled: "" });
  const selectEl = createElement("select", { class: "form-control candidate-select", "aria-label": "快速切换考生" });
  const posEl = createElement("span", { class: "candidate-pos", text: "加载考生列表…" });
  const navigateToIndex = (idx) => {
    const target = sortedList[idx];
    if (target && target.id !== currentSessionId) location.hash = `#/session/${encodeURIComponent(target.id)}`;
  };
  selectEl.addEventListener("change", () => {
    if (selectEl.value && selectEl.value !== currentSessionId) location.hash = `#/session/${encodeURIComponent(selectEl.value)}`;
  });
  const update = (sessions) => {
    sortedList = sortSessionsByPriority(sessions || []);
    const curIdx = sortedList.findIndex((item) => item.id === currentSessionId);
    selectEl.replaceChildren(
      ...sortedList.map((item) => {
        const opt = createElement("option", { value: item.id, text: formatCandidateOptionLabel(item) });
        if (item.id === currentSessionId) opt.selected = true;
        return opt;
      })
    );
    prevBtn.disabled = curIdx <= 0;
    nextBtn.disabled = curIdx < 0 || curIdx >= sortedList.length - 1;
    prevBtn.onclick = () => navigateToIndex(curIdx - 1);
    nextBtn.onclick = () => navigateToIndex(curIdx + 1);
    posEl.textContent = curIdx >= 0 ? `巡考进度 ${curIdx + 1} / ${sortedList.length}（按在线/高风险排序）` : `共 ${sortedList.length} 个会话`;
  };
  return { barEl: createElement("div", { class: "card candidate-switcher" }, [prevBtn, selectEl, nextBtn, posEl]), update };
}

function renderDetailViewState(state, refreshDetailData) {
  const { shotsByEventId, eventTypeById } = buildSessionIndexes(state.events, state.screenshots);
  renderDetailStatsGrid(state.detailStats, state.statusBadgeHost, state.session, state.events.length, state.screenshots.length);
  state.riskBadgesHost.replaceChildren(renderRiskBadges(state.session.risks));
  state.aiCountValEl.textContent = `${Number(state.session.aiCount || 0)} 次 (隐身 ${Number(state.session.stealthCount || 0)} 次)`;
  const checksumSig = `${state.session.checksumStatus}|${state.session.clientSha256 || ""}`;
  if (checksumSig !== state.lastChecksumSig) {
    state.lastChecksumSig = checksumSig;
    renderDetailChecksumValue(state.checksumValEl, state.session, refreshDetailData);
  }
  renderFilterPills(state.evtFilterBar, buildDetailEventFilterDefs(state.events), state.eventFilter, (key) => {
    state.eventFilter = key;
    updateAdminPrefs({ eventFilter: key });
    reconcileEventsTimeline(state, shotsByEventId);
  });
  reconcileEventsTimeline(state, shotsByEventId);
  const shotDefs = [
    { key: "all", label: `全部截图 (${state.screenshots.length})` },
    { key: "burst", label: `仅触发连拍 (${state.screenshots.filter((sc) => sc.eventId).length})` },
  ];
  renderFilterPills(state.shotFilterBar, shotDefs, state.shotFilter, (key) => {
    state.shotFilter = key;
    updateAdminPrefs({ shotFilter: key });
    reconcileShotsWall(state, eventTypeById);
  });
  reconcileShotsWall(state, eventTypeById);
}

function createDetailSectionState(detail, refreshDetailData) {
  const state = {
    session: detail.session, events: detail.events || [], screenshots: detail.screenshots || [],
    eventFilter: adminPrefs.eventFilter || "all", shotFilter: adminPrefs.shotFilter || "all",
    eventSortOrder: adminPrefs.eventSortOrder || "desc", shotSortOrder: adminPrefs.shotSortOrder || "desc",
    eventNodeMap: new Map(), shotNodeMap: new Map(), visibleShotItems: [], lastChecksumSig: "",
    emptyEventsEl: createElement("p", { class: "muted", text: "当前筛选条件下暂无事件" }),
    emptyShotsEl: createElement("p", { class: "muted", text: "暂无匹配截图" }),
    statusBadgeHost: createElement("span"), detailStats: createElement("div", { class: "stats-grid" }),
    riskBadgesHost: createElement("div", { style: "margin-bottom:14px;" }),
    aiCountValEl: createElement("div", { class: "kv-val" }), checksumValEl: createElement("div", { class: "kv-val" }),
    evtFilterBar: createElement("div", { class: "filter-pills" }), timelineEl: createElement("div", { class: "timeline" }),
    shotFilterBar: createElement("div", { class: "filter-pills" }), shotsGrid: createElement("div", { class: "shot-grid" }),
  };
  state.renderAll = () => renderDetailViewState(state, refreshDetailData);
  return state;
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
      if ((payload.kind === "resync" || !payload.sessionId || payload.sessionId === sessionId) && !detailRefreshTimer) {
        detailRefreshTimer = setTimeout(() => { detailRefreshTimer = null; refreshDetailData(); }, 250);
      }
      if (!switcherRefreshTimer) {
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

function createDetailRefresher(sessionId, liveCtx, view, detailSyncText) {
  return async () => {
    if (liveCtx.closed) return;
    try {
      const next = await apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}`);
      if (liveCtx.closed) return;
      view.session = next.session;
      liveCtx.sessionStatus = next.session.status;
      if (next.session.status === "ended") cancelLiveReconnect(liveCtx);
      view.events = next.events || [];
      view.screenshots = next.screenshots || [];
      view.renderAll();
      detailSyncText.textContent = `实时同步 · ${new Date().toLocaleTimeString("zh-CN", { hour12: false })}`;
    } catch {}
  };
}

function createSwitcherRefresher(liveCtx, switcher) {
  return async () => {
    if (liveCtx.closed) return;
    try {
      const data = await apiFetch("/admin/api/sessions");
      if (!liveCtx.closed) {
        globalSync.sessionsCache = data.sessions || [];
        switcher.update(globalSync.sessionsCache);
      }
    } catch {}
  };
}

function mountSessionDetailLayout(appEl, view, detailSyncPill, switcherBar, liveCard, refreshDetailData) {
  const infoCard = buildSessionInfoCard(view.session, view.session.device || {}, view.riskBadgesHost, view.checksumValEl, view.aiCountValEl);
  const evtSortBtn = buildSortOrderButton(view.eventSortOrder, (nextOrder) => {
    view.eventSortOrder = nextOrder;
    updateAdminPrefs({ eventSortOrder: nextOrder });
    view.renderAll();
  });
  const shotSortBtn = buildSortOrderButton(view.shotSortOrder, (nextOrder) => {
    view.shotSortOrder = nextOrder;
    updateAdminPrefs({ shotSortOrder: nextOrder });
    view.renderAll();
  });
  const eventsCard = createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "事件时间线" }),
      createElement("div", { class: "section-actions" }, [view.evtFilterBar, evtSortBtn]),
    ]),
    view.timelineEl,
  ]);
  const shotsCard = createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "截图证据墙" }),
      createElement("div", { class: "section-actions" }, [view.shotFilterBar, shotSortBtn]),
    ]),
    view.shotsGrid,
  ]);
  appEl.append(
    renderDetailHeader(view.session, detailSyncPill, view.statusBadgeHost, refreshDetailData),
    switcherBar,
    view.detailStats,
    createElement("div", { class: "detail-grid" }, [liveCard, infoCard]),
    eventsCard,
    shotsCard
  );
}

export async function renderSessionDetail(ctx, sessionId) {
  ctx.topbarEl.hidden = false;
  ctx.setActiveNav("sessions");
  startGlobalSync();
  ctx.appEl.replaceChildren();
  let meta, detail;
  try {
    [meta, detail] = await Promise.all([
      apiFetch("/admin/api/meta"),
      apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}`),
    ]);
  } catch (err) {
    ctx.appEl.appendChild(createElement("div", { class: "alert alert-error", text: err.message }));
    return;
  }
  const detailSyncText = createElement("span", { text: globalSync.streamState === "connected" ? "实时推送已连接" : "实时刷新中" });
  const detailSyncPill = createElement("span", { class: "live-sync-pill" }, [createElement("span", { class: "live-sync-dot" }), detailSyncText]);
  const reconnectBtn = createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "重连直播" });
  const { liveCtx, liveCard } = createDetailLiveContext(detail.session, detail.session.device || {}, reconnectBtn);
  const switcher = buildCandidateSwitcher(sessionId);
  if (globalSync.sessionsCache.length > 0) switcher.update(globalSync.sessionsCache);
  const refreshSwitcher = createSwitcherRefresher(liveCtx, switcher);
  let refreshDetailData = () => {};
  const view = createDetailSectionState(detail, () => refreshDetailData());
  refreshDetailData = createDetailRefresher(sessionId, liveCtx, view, detailSyncText);
  view.renderAll();
  attachDetailRealtimeSync(ctx, sessionId, liveCtx, detailSyncText, refreshDetailData, refreshSwitcher);
  mountSessionDetailLayout(ctx.appEl, view, detailSyncPill, switcher.barEl, liveCard, refreshDetailData);
  refreshSwitcher();
  reconnectBtn.addEventListener("click", () => connectViewerLiveStream(liveCtx, view.session.id, meta, true));
  if (view.session.status !== "ended") connectViewerLiveStream(liveCtx, view.session.id, meta, true);
  else liveCtx.videoStatus.textContent = "考试会话已结束";
}

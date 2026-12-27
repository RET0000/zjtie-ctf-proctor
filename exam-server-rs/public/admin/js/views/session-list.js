import { getCurrentProctor, isCurrentAdmin } from "../api.js";
import { openLightbox, shotUrl } from "../lightbox.js";
import {
  countSessionAlerts, createElement, formatRelativeTime, formatTime, getSessionActivityTime,
  icon, renderAssignedBadge, renderChecksumBadge, renderRiskBadges, renderStatusBadge, renderWatcherBadges,
} from "../ui.js";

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
    aiCount > 0 && createElement("span", { class: "metric-chip danger", text: `AI ${aiCount}` }),
    stealthCount > 0 && createElement("span", { class: "metric-chip danger", text: `隐身 ${stealthCount}` }),
    renderChecksumBadge(session.checksumStatus),
  ];
  if (Number(session.switchCount || 0) > 0) {
    chips.push(createElement("span", { class: "metric-chip", text: `切屏 ${session.switchCount}` }));
  }
  return chips.filter(Boolean);
}

function openOverviewShotsLightbox(sessions, targetSessionId) {
  const items = [];
  let startIndex = 0;
  for (const session of sessions) {
    if (!session.lastScreenshot) continue;
    if (session.id === targetSessionId) startIndex = items.length;
    const seq = session.lastScreenshot.seq;
    items.push({
      src: shotUrl(session.id, session.lastScreenshot),
      caption: `${session.username} · 截图 #${seq} (${formatTime(session.lastScreenshot.capturedAt)})`,
      filename: `${session.username}-shot-${seq}.jpg`,
    });
  }
  if (items.length > 0) openLightbox(items, startIndex);
}

function createPreview(record, open, table) {
  const img = createElement("img", {
    class: table ? "thumb" : "", loading: "lazy", decoding: "async", hidden: "",
    alt: "", onerror: () => {
      if (img.hasAttribute("src") && !img.naturalWidth) {
        img.hidden = true;
        placeholder.textContent = "截图暂不可用";
        placeholder.hidden = false;
      }
    },
    onload: () => { img.hidden = false; placeholder.hidden = true; },
  });
  const placeholder = createElement("span", { class: table ? "muted" : "session-card-placeholder" });
  const el = createElement("button", {
    type: "button", class: table ? "thumb-button" : "session-card-media",
    onclick: () => open(record.session),
  }, [img, placeholder]);
  return {
    el,
    update(s) {
      const url = s.lastScreenshot ? shotUrl(s.id, s.lastScreenshot) : null;
      el.disabled = !url;
      el.setAttribute("aria-label", url ? `查看 ${s.username} 最新截图` : `${s.username} 暂无截图`);
      if (url === img.getAttribute("src") && (url || placeholder.hasChildNodes())) return;
      if (url) {
        img.src = url;
        img.hidden = false;
        placeholder.hidden = true;
      } else {
        img.removeAttribute("src");
        img.hidden = true;
        placeholder.hidden = false;
        if (table) placeholder.textContent = "暂无";
        else placeholder.replaceChildren(icon("monitor", 26), "暂无截图");
      }
    },
  };
}

function createControls(record, actions, table) {
  const action = (label, style, handler) => createElement("button", {
    type: "button", class: `btn btn-sm ${style}`, text: label, onclick: () => handler(record.session),
  });
  const claim = action("认领", "btn-secondary", actions.onToggleClaim);
  const warn = action("警告", "btn-warn-outline", actions.onWarn);
  warn.prepend(icon("alert", 14));
  const remove = action("删除", "btn-danger-outline session-card-delete", actions.onDelete);
  if (!table) {
    remove.setAttribute("aria-label", "删除");
    remove.title = "删除会话";
    remove.replaceChildren(icon("trash", 15));
  }
  const enter = createElement("a", {
    href: `#/session/${encodeURIComponent(record.session.id)}`,
    class: table ? "btn btn-secondary btn-sm" : "btn btn-sm session-card-enter",
  });
  return {
    el: createElement("div", { class: table ? "row-actions" : "session-card-footer" },
      table ? [enter, claim, warn, remove] : [claim, warn, remove, enter]),
    update(s, currentId, admin) {
      const ended = s.status === "ended";
      const owner = s.assignedProctor?.id;
      const mine = owner && owner === currentId;
      claim.hidden = ended || (!!owner && !mine && !admin);
      claim.textContent = mine ? "释放" : owner ? "改派给我" : "认领";
      warn.hidden = ended;
      remove.hidden = !admin;
      enter.textContent = table ? "详情" : ended ? "查看记录 →" : "实时监考 →";
    },
  };
}

function createRecord(session, actions, table) {
  const record = { session };
  const preview = createPreview(record, actions.onOpenShot, table);
  const controls = createControls(record, actions, table);
  const status = createElement("span");
  const alertBadge = createElement("span");
  const collab = createElement("div", { class: table ? "risk-list" : "session-card-collab" });
  const metrics = createElement("div", { class: table ? "row-metrics" : "session-card-metrics" });
  const risks = createElement("div");
  const ip = createElement("span", { class: "muted session-card-ip" });
  const time = createElement("span", { class: "muted session-card-time" });
  let username, checksum, totals;

  if (table) {
    checksum = createElement("span");
    totals = createElement("span");
    const cells = [status, collab, time, checksum, metrics, totals, ip, preview.el, risks, controls.el];
    record.el = createElement("tr", {}, cells.map(cell => createElement("td", {}, cell)));
  } else {
    username = createElement("a", {
      class: "session-card-user session-card-user-link", href: `#/session/${encodeURIComponent(session.id)}`,
    });
    const identity = createElement("div", { class: "session-card-head" }, [username, status]);
    const metadata = createElement("div", { class: "session-meta" }, [ip, time]);
    preview.el.append(createElement("span", { class: "session-card-overlay-top" }, alertBadge));
    record.el = createElement("article", { class: "session-card" }, [
      identity, preview.el,
      createElement("div", { class: "session-card-body" }, [
        metadata, collab,
        createElement("div", { class: "session-card-risks" }, [metrics, risks]), controls.el,
      ]),
    ]);
  }

  record.tick = () => {
    const label = formatRelativeTime(record.activity);
    if (label !== time.textContent) time.textContent = label;
  };
  record.update = s => {
    record.session = s;
    const activity = getSessionActivityTime(s);
    if (activity !== record.activity) {
      record.activity = activity;
      time.title = `最近活跃 ${formatTime(activity)} · 开始于 ${formatTime(s.createdAt)}`;
    }
    record.tick();
    preview.update(s);
    const currentId = getCurrentProctor()?.id;
    const admin = isCurrentAdmin();
    const key = JSON.stringify([s.status, s.username, s.clientIp, s.aiCount, s.stealthCount, s.switchCount,
      s.checksumStatus, s.risks, s.assignedProctor, s.watchers, currentId, admin]);
    if (table) {
      const text = `${s.warningCount} / ${s.eventCount}`;
      if (totals.textContent !== text) totals.textContent = text;
    }
    if (key === record.key) return;
    record.key = key;
    record.el.classList.toggle(table ? "row-ai" : "card-alert", countSessionAlerts(s) > 0);
    status.replaceChildren(renderStatusBadge(s.status));
    ip.textContent = ip.title = s.clientIp || "-";
    const badges = [renderAssignedBadge(s.assignedProctor, currentId), renderWatcherBadges(s.watchers)].filter(Boolean);
    if (table && !s.assignedProctor?.id) badges.unshift(createElement("span", { class: "muted", text: "未认领" }));
    collab.replaceChildren(...badges);
    collab.hidden = !badges.length;
    risks.replaceChildren(renderRiskBadges(s.risks));
    controls.update(s, currentId, admin);
    if (table) {
      checksum.replaceChildren(renderChecksumBadge(s.checksumStatus));
      const text = `AI ${s.aiCount || 0} / 隐身 ${s.stealthCount || 0}`;
      metrics.replaceChildren(createElement("span", { class: s.aiCount || s.stealthCount ? "badge badge-high" : "muted", text }));
    } else {
      username.textContent = username.title = s.username;
      metrics.replaceChildren(...buildSessionMetricChips(s));
      alertBadge.replaceChildren(buildTopRightAlertBadge(s) || "");
    }
  };
  return record;
}

function reconcile(parent, cache, items, keyOf, create) {
  const active = new Set(items.map(keyOf));
  for (const [id, record] of cache) {
    if (active.has(id)) continue;
    record.el.remove();
    cache.delete(id);
  }
  items.forEach((item, index) => {
    const id = keyOf(item);
    if (!cache.has(id)) cache.set(id, create(item));
    const record = cache.get(id);
    record.update(item);
    const current = parent.children[index];
    if (current !== record.el) parent.insertBefore(record.el, current || null);
  });
}

function createGroup([name], actions) {
  const rows = new Map();
  const headers = ["状态", "监考分工 / 看屏", "最近活跃", "客户端校验", "AI / 隐身", "警告/事件", "来源 IP", "最新截图", "风险标记", "操作"];
  const tbody = createElement("tbody");
  const alert = createElement("span", { class: "badge badge-high" });
  const count = createElement("span", { class: "muted" });
  const el = createElement("section", { class: "card user-group" }, [
    createElement("div", { class: "user-group-header" }, [
      createElement("div", { class: "user-group-title" }, [createElement("strong", { text: `选手：${name}` }), alert]), count,
    ]),
    createElement("div", { class: "table-wrap" }, [
      createElement("table", {}, [
        createElement("thead", {}, createElement("tr", {}, headers.map(text => createElement("th", { text })))),
        tbody,
      ]),
    ]),
  ]);
  return {
    el,
    tick() { for (const row of rows.values()) row.tick(); },
    update([, sessions]) {
      const total = sessions.reduce((sum, s) => sum + countSessionAlerts(s), 0);
      alert.hidden = !total;
      alert.textContent = `异常预警 ${total} 次`;
      count.textContent = `共 ${sessions.length} 个会话`;
      reconcile(tbody, rows, sessions, s => s.id, s => createRecord(s, actions, true));
    },
  };
}

export function createSessionList(content, actions) {
  const cache = new Map();
  let previousMode, visible;
  const handlers = { ...actions, onOpenShot: s => openOverviewShotsLightbox(visible, s.id) };
  return {
    tick() { for (const item of cache.values()) item.tick(); },
    render({ items, grouped, visible: filtered }, state) {
      visible = filtered;
      const mode = items.length ? (grouped ? "table" : "grid") : state.index.total ? "filtered" : "waiting";
      if (mode !== previousMode) {
        cache.clear();
        content.replaceChildren();
        previousMode = mode;
      }
      content.className = mode === "grid" ? "sessions-grid" + (state.viewMode === "compact" ? " compact-wall" : "") : "";
      if (!items.length) {
        state.pager.el.hidden = true;
        if (content.hasChildNodes()) return;
        const waiting = mode === "waiting";
        content.append(createElement("div", { class: "empty-wall" }, [
          icon(waiting ? "monitor" : "search", 32),
          createElement("strong", { text: waiting ? "等待考生接入" : "没有匹配的会话" }),
          createElement("span", { class: "muted", text: waiting ? "考生启动监考后，会话将在此显示。" : "请调整关键词或筛选条件。" }),
          waiting ? null : createElement("button", { class: "btn btn-secondary btn-sm", text: "清除筛选", onclick: state.clearFilters }),
        ]));
        return;
      }
      const page = state.pager.slice(items, grouped ? "个账号" : "个会话");
      if (grouped) reconcile(content, cache, page, group => group[0], group => createGroup(group, handlers));
      else reconcile(content, cache, page, s => s.id, s => createRecord(s, handlers, false));
    },
  };
}

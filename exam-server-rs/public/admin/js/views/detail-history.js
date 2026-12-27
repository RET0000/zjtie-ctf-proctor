import { adminPrefs, updateAdminPrefs } from "../api.js";
import { openLightbox, shotUrl } from "../lightbox.js";
import { createElement, formatTime, isAlertEventType, isProctorWarningEvent, renderFilterPills } from "../ui.js";

const eventFilters = [
  { key: "all", label: "全部" },
  { key: "ai", label: "AI / 隐身 / 校验", match: evt => isAlertEventType(evt.type) },
  { key: "proctor_warn", label: "监考警告", match: evt => isProctorWarningEvent(evt.type) },
  { key: "warning", label: "仅警告", match: evt => evt.level === "warning" },
  { key: "switch", label: "切屏", match: evt => evt.type === "screen_switch" || evt.type === "window_away", hideEmpty: true },
];
const shotFilters = [
  { key: "all", label: "全部截图" },
  { key: "burst", label: "仅触发连拍", match: shot => !!shot.eventId },
];

function buildBurstLightboxItems(sessionId, eventItem, burstShots) {
  const isAiEvent = isAlertEventType(eventItem.type);
  const burstTitle = eventItem.type === "stealth_window" ? "隐身反制连拍" : isAiEvent ? "AI 检测连拍" : "切屏连拍";
  return burstShots.map((shot) => ({
    seq: shot.seq,
    src: shotUrl(sessionId, shot),
    caption: `${burstTitle} #${shot.seq} · ${formatTime(shot.capturedAt)}`,
    filename: `burst-${shot.seq}.jpg`,
  }));
}

function createTimelineEvent(sessionId, eventItem, burstShots) {
  const isAiEvent = isAlertEventType(eventItem.type);
  const isWarnEvent = eventItem.type === "proctor_warning";
  const isWarnAck = eventItem.type === "proctor_warning_ack";
  const itemEl = createElement("div", {
    class: `event-item${eventItem.level === "warning" ? " warning" : ""}${isAiEvent ? " ai" : ""}${isWarnEvent ? " proctor-warn" : ""}${isWarnAck ? " proctor-ack" : ""}`,
  });
  itemEl.appendChild(
    createElement("div", { class: "event-head" }, [
      createElement("strong", { text: `${eventItem.name || eventItem.type} (${eventItem.type})` }),
      createElement("span", { class: "muted", text: formatTime(eventItem.at) }),
    ])
  );
  if (eventItem.detail) itemEl.appendChild(createElement("div", { style: "font-size:13px;", text: eventItem.detail }));
  if (eventItem.url) itemEl.appendChild(createElement("div", { class: "muted", text: eventItem.url }));
  if (burstShots?.length) {
    const items = buildBurstLightboxItems(sessionId, eventItem, burstShots);
    itemEl.appendChild(createElement("div", { class: "event-burst" }, items.map(({seq, src}, idx) =>
      createElement("img", {
        class: "thumb", src, alt: `连拍 #${seq}`, loading: "lazy", decoding: "async",
        onclick: () => openLightbox(items, idx, { isBurst: true }),
      }))));
  }
  return itemEl;
}

function shotRecord(sessionId, shot, eventType, openShot, record) {
  const src = shotUrl(sessionId, shot);
  if (!record) {
    const seq = shot.seq;
    const img = createElement("img", {
      alt: `截图 #${seq}`, loading: "lazy", decoding: "async", onclick: () => openShot(seq),
    });
    const meta = createElement("div", { class: "shot-meta" });
    record = { el: createElement("div", { class: "shot-card" }, [img, meta]), img, meta };
  }
  if (record.img.getAttribute("src") !== src) record.img.src = src;
  const stealth = eventType === "stealth_window";
  const ai = eventType.startsWith("ai_");
  const label = stealth ? "隐身反制连拍" : ai ? "AI 检测连拍" : "切屏连拍";
  const caption = `#${shot.seq} · ${formatTime(shot.capturedAt)}${shot.eventId ? " · " + label : ""}`;
  if (record.meta.textContent !== caption) record.meta.textContent = caption;
  record.el.classList.toggle("shot-ai", ai || stealth);
  return record;
}

// Each section owns its controls, ordered rows and visible DOM. Expanding one
// section never refilters the other or rebuilds the session summary.
function historySection({ kind, title, label, className, emptyText, step, filters, keyOf, renderRow }) {
  const filterPref = kind + "Filter";
  const sortPref = kind + "SortOrder";
  let filter = adminPrefs[filterPref];
  let descending = adminPrefs[sortPref] !== "asc";
  let limit = step;
  let items = [];
  let ordered = [];
  const records = new Map();
  const container = createElement("div", { class: className });
  const empty = createElement("p", { class: "muted", text: emptyText });
  const pills = createElement("div", { class: "filter-pills" });
  const sort = createElement("button", {
    class: "btn btn-secondary btn-sm", type: "button", title: label + "排序",
    onclick: () => {
      descending = !descending;
      updateAdminPrefs({ [sortPref]: descending ? "desc" : "asc" });
      reorder();
      render();
    },
  });
  const more = createElement("button", {
    class: "btn btn-secondary history-more", type: "button", hidden: "",
    onclick: () => { limit += step; render(); },
  });
  const card = createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: title }),
      createElement("div", { class: "section-actions" }, [pills, sort]),
    ]),
    container, more,
  ]);

  function reorder() {
    const { match } = filters.find(def => def.key === filter);
    ordered = match ? items.filter(match) : items.slice();
    if (descending) ordered.reverse();
    sort.textContent = descending ? "排序：最新在前 ↓" : "排序：时间正序 ↑";
  }

  function replace(next) {
    items = next;
    const defs = [];
    for (const def of filters) {
      const count = def.match ? items.reduce((n, item) => n + Number(def.match(item)), 0) : items.length;
      if (count || !def.hideEmpty) defs.push({ key: def.key, label: `${def.label} (${count})` });
    }
    if (!defs.some(def => def.key === filter)) filter = "all";
    renderFilterPills(pills, defs, filter, key => {
      filter = key;
      updateAdminPrefs({ [filterPref]: filter });
      reorder();
      render();
    });
    reorder();
  }

  function render(keepPosition = false) {
    const visible = ordered.slice(0, limit);
    more.hidden = visible.length === ordered.length;
    more.textContent = `显示更多${label}（${visible.length} / ${ordered.length}）`;
    if (!visible.length) {
      records.clear();
      if (!empty.parentNode) container.replaceChildren(empty);
      return;
    }
    empty.remove();
    const anchor = keepPosition && descending && container.scrollTop > 20 ? container.firstElementChild : null;
    const top = anchor?.getBoundingClientRect().top;
    const active = new Set(visible.map(keyOf));
    for (const [key, record] of records) {
      if (active.has(key)) continue;
      record.el.remove();
      records.delete(key);
    }
    visible.forEach((item, index) => {
      const key = keyOf(item, index);
      const old = records.get(key);
      const record = renderRow(item, old);
      if (old !== record) {
        old?.el.remove();
        records.set(key, record);
      }
      const current = container.children[index];
      if (current !== record.el) container.insertBefore(record.el, current || null);
    });
    if (anchor?.parentNode) container.scrollTop += anchor.getBoundingClientRect().top - top;
  }

  return { card, replace, render, get ordered() { return ordered; }, get count() { return items.length; } };
}

export function createDetailHistory(session) {
  const shotsByEvent = new Map();
  const eventTypes = new Map();
  const timeline = historySection({
    kind: "event", title: "事件时间线", label: "事件", className: "timeline",
    emptyText: "当前筛选条件下暂无事件", step: 100, filters: eventFilters,
    keyOf: (event, index) => event.id || index,
    renderRow(event, old) {
      const burst = shotsByEvent.get(event.id);
      const signature = JSON.stringify([event, burst]);
      if (old?.signature === signature) return old;
      return { signature, el: createTimelineEvent(session.id, event, burst) };
    },
  });
  const wall = historySection({
    kind: "shot", title: "截图证据墙", label: "截图", className: "shot-grid",
    emptyText: "暂无匹配截图", step: 48, filters: shotFilters,
    keyOf: shot => shot.seq,
    renderRow: (shot, old) => shotRecord(session.id, shot, eventTypes.get(shot.eventId) || "", openShot, old),
  });

  function openShot(seq) {
    const items = wall.ordered.map(shot => ({
      seq: shot.seq, src: shotUrl(session.id, shot),
      caption: `截图 #${shot.seq} · ${formatTime(shot.capturedAt)}${shot.url ? " · " + shot.url : ""}`,
      filename: `${session.username}-shot-${shot.seq}.jpg`,
    }));
    openLightbox(items, items.findIndex(item => item.seq === seq));
  }

  return {
    eventsCard: timeline.card, shotsCard: wall.card,
    get eventCount() { return timeline.count; },
    get shotCount() { return wall.count; },
    update(detail) {
      session = detail.session;
      const { events, screenshots } = detail;
      // Omitted arrays reuse their order and index. Empty arrays clear both.
      if (events) {
        eventTypes.clear();
        for (const event of events) if (event.id) eventTypes.set(event.id, event.type);
        timeline.replace(events);
      }
      if (screenshots) {
        shotsByEvent.clear();
        for (const shot of screenshots) {
          if (!shot.eventId) continue;
          if (!shotsByEvent.has(shot.eventId)) shotsByEvent.set(shot.eventId, []);
          shotsByEvent.get(shot.eventId).push(shot);
        }
        wall.replace(screenshots);
      }
      // Changes to either list may affect the other's visible burst links.
      if (events || screenshots) {
        timeline.render(true);
        wall.render();
      }
      this.historyVersion = detail.historyVersion;
    },
  };
}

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

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function formatTime(ms) {
  if (!ms) return "-";
  const d = new Date(ms);
  return d.toLocaleString("zh-CN", { hour12: false });
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function shortHash(sha) {
  if (!sha || typeof sha !== "string") return "-";
  return sha.length >= 16 ? `${sha.slice(0, 8)}…${sha.slice(-8)}` : sha;
}

function copyText(text, btn) {
  if (!text) return;
  navigator.clipboard?.writeText(text).then(() => {
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = "已复制 ✓";
      setTimeout(() => {
        btn.textContent = prev;
      }, 1500);
    }
  }).catch(() => {});
}

function setActiveNav(key) {
  navSessionsEl?.classList.toggle("active", key === "sessions");
  navSettingsEl?.classList.toggle("active", key === "settings");
  navMaintenanceEl?.classList.toggle("active", key === "maintenance");
}

function renderChecksumBadge(status) {
  switch (status) {
    case "verified":
      return el("span", { class: "badge badge-verified", text: "✓ 校验通过" });
    case "mismatch":
      return el("span", { class: "badge badge-high", text: "✗ 校验异常" });
    case "missing":
      return el("span", { class: "badge badge-medium", text: "未上报校验和" });
    case "unconfigured":
      return el("span", { class: "badge badge-unconfigured", text: "未设白名单" });
    case "disabled":
      return el("span", { class: "badge badge-ended", text: "校验关闭" });
    default:
      return el("span", { class: "badge badge-ended", text: "-" });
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
window.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !lightboxEl.hidden) closeLightbox();
});

async function apiFetch(path, options = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    ...options,
  });
  if (res.status === 401 && path !== "/admin/api/login") {
    location.hash = "#/login";
    throw new Error("未登录");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `请求失败 (${res.status})`);
  }
  return data;
}

function connectAdminStream({ onUpdate, onStatus }) {
  if (typeof EventSource === "undefined") {
    onStatus?.("fallback");
    return () => {};
  }
  let es = null;
  try {
    es = new EventSource("/admin/api/stream", { withCredentials: true });
  } catch {
    onStatus?.("fallback");
    return () => {};
  }
  es.addEventListener("ready", () => {
    onStatus?.("connected");
  });
  es.addEventListener("update", (ev) => {
    onStatus?.("connected");
    let payload = {};
    try {
      payload = JSON.parse(ev.data || "{}");
    } catch {
      payload = {};
    }
    onUpdate?.(payload);
  });
  es.onerror = () => {
    onStatus?.("reconnecting");
  };
  return () => {
    try {
      es?.close();
    } catch {
      // ignore
    }
  };
}

function renderStatusBadge(status) {
  if (status === "online") return el("span", { class: "badge badge-online", text: "● 在线推流" });
  if (status === "ended") return el("span", { class: "badge badge-ended", text: "已结束" });
  return el("span", { class: "badge badge-offline", text: "离线" });
}

function renderRiskBadges(risks) {
  const wrap = el("div", { class: "risk-list" });
  if (!risks || risks.length === 0) {
    wrap.appendChild(el("span", { class: "muted", text: "无异常" }));
    return wrap;
  }
  for (const r of risks) {
    const cls = r.level === "high" ? "badge badge-high" : "badge badge-medium";
    wrap.appendChild(el("span", { class: cls, text: r.label }));
  }
  return wrap;
}

function clearPageState() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  if (activeCleanup) {
    try {
      activeCleanup();
    } catch {
      // ignore
    }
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

function renderLogin() {
  topbarEl.hidden = true;
  appEl.replaceChildren();

  const brand = el("div", { class: "login-brand" }, [
    el("img", { src: "./logo.png", alt: "浙江经济职业技术学院校徽", class: "login-logo" }),
    el("h1", { class: "page-title", style: "font-size:19px;", text: "浙江经济职业技术学院" }),
    el("div", { class: "muted", style: "margin-top:4px;", text: "经院杯实时监考管理后台" }),
  ]);

  const alertBox = el("div", { class: "alert alert-error", hidden: "" });
  const input = el("input", {
    type: "password",
    class: "form-control",
    placeholder: "请输入管理密码",
    autocomplete: "current-password",
  });
  const btn = el("button", { type: "submit", class: "btn", text: "登录管理后台", style: "width:100%;padding:10px;" });

  const form = el("form", {}, [
    el("div", { class: "form-group" }, [el("label", { text: "管理密码" }), input]),
    alertBox,
    btn,
  ]);

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    alertBox.setAttribute("hidden", "");
    btn.disabled = true;
    try {
      await apiFetch("/admin/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: input.value }),
      });
      location.hash = "#/sessions";
    } catch (err) {
      alertBox.textContent = err.message;
      alertBox.removeAttribute("hidden");
    } finally {
      btn.disabled = false;
    }
  });

  const card = el("div", { class: "card login-wrap" }, [brand, form]);
  appEl.appendChild(el("div", { class: "login-shell" }, card));
  input.focus();
}

async function renderSessions() {
  topbarEl.hidden = false;
  setActiveNav("sessions");
  appEl.replaceChildren();

  let currentFilter = "all";
  let searchQuery = "";
  let viewMode = "grid"; // "grid" (side-by-side monitor wall) | "table"
  let cachedSessions = [];
  let autoRefresh = true;
  let streamState = "connecting";
  let refreshDebounce = null;
  let closeStream = null;
  let unmounted = false;

  activeCleanup = () => {
    unmounted = true;
    if (refreshDebounce) {
      clearTimeout(refreshDebounce);
      refreshDebounce = null;
    }
    try {
      closeStream?.();
    } catch {}
  };

  const liveSyncText = el("span", { text: "实时推送连接中…" });
  const liveSyncPill = el("span", { class: "live-sync-pill" }, [
    el("span", { class: "live-sync-dot" }),
    liveSyncText,
  ]);
  const toggleAutoBtn = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "暂停实时刷新",
    onclick: () => {
      autoRefresh = !autoRefresh;
      toggleAutoBtn.textContent = autoRefresh ? "暂停实时刷新" : "恢复实时刷新";
      updateLiveSyncBadge();
      if (autoRefresh) {
        loadSessions();
        loadAlerts();
      }
    },
  });

  function updateLiveSyncBadge(lastSyncMs) {
    liveSyncPill.classList.toggle("paused", !autoRefresh);
    if (!autoRefresh) {
      liveSyncText.textContent = "已暂停自动刷新";
      return;
    }
    const timeNote = lastSyncMs ? ` · ${new Date(lastSyncMs).toLocaleTimeString("zh-CN", { hour12: false })}` : "";
    if (streamState === "connected") {
      liveSyncText.textContent = `实时推送已连接${timeNote}`;
    } else if (streamState === "reconnecting") {
      liveSyncText.textContent = `推送重连中 (轮询兜底)${timeNote}`;
    } else {
      liveSyncText.textContent = `自动刷新中${timeNote}`;
    }
  }

  const accessHint = el("div", { class: "access-pill", hidden: "" });
  const header = el("div", { class: "page-header" }, [
    el("div", {}, [
      el("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;" }, [
        el("h1", { class: "page-title", text: "CTF 监考会话总览" }),
        liveSyncPill,
      ]),
      el("div", { class: "muted", text: "多会话并排实时监控墙 · 聚焦 AI/Agent、防隐身与客户端校验和（CTF 模式免切屏误报）" }),
      accessHint,
    ]),
    el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;" }, [
      toggleAutoBtn,
      el("a", {
        href: "#/maintenance",
        class: "btn btn-secondary btn-sm",
        text: "清理与校验",
      }),
      el("button", {
        type: "button",
        class: "btn btn-sm",
        text: "立即刷新",
        onclick: () => {
          loadSessions();
          loadAlerts();
        },
      }),
    ]),
  ]);

  const statsWrap = el("div", { class: "stats-grid" });
  const alertsCard = el("div", { class: "card ai-alerts-card", hidden: "" });

  const filterDefs = [
    { key: "all", label: "全部会话" },
    { key: "online", label: "在线推流" },
    { key: "ai", label: "AI / 隐身 / 校验预警" },
    { key: "checksum", label: "校验异常" },
    { key: "risk", label: "有风险标记" },
    { key: "ended", label: "已结束" },
  ];
  const filterBtns = new Map();
  const filterBar = el(
    "div",
    { class: "filter-pills" },
    filterDefs.map((f) => {
      const b = el("button", {
        type: "button",
        class: `filter-pill${f.key === currentFilter ? " active" : ""}`,
        text: f.label,
        onclick: () => {
          currentFilter = f.key;
          for (const [k, btn] of filterBtns.entries()) {
            btn.classList.toggle("active", k === currentFilter);
          }
          renderSessionTable();
        },
      });
      filterBtns.set(f.key, b);
      return b;
    })
  );

  const searchInput = el("input", {
    type: "search",
    class: "search-input",
    placeholder: "搜索考生账号 / 来源 IP / 会话 ID…",
  });
  searchInput.addEventListener("input", () => {
    searchQuery = searchInput.value.trim().toLowerCase();
    renderSessionTable();
  });

  const gridViewBtn = el("button", {
    type: "button",
    class: "active",
    text: "并排卡片",
    onclick: () => {
      viewMode = "grid";
      gridViewBtn.classList.add("active");
      tableViewBtn.classList.remove("active");
      renderSessionTable();
    },
  });
  const tableViewBtn = el("button", {
    type: "button",
    text: "分组表格",
    onclick: () => {
      viewMode = "table";
      tableViewBtn.classList.add("active");
      gridViewBtn.classList.remove("active");
      renderSessionTable();
    },
  });
  const viewToggle = el("div", { class: "view-toggle" }, [gridViewBtn, tableViewBtn]);

  const toolbarCard = el("div", { class: "card toolbar-card" }, [
    filterBar,
    el("div", { class: "toolbar-right" }, [searchInput, viewToggle]),
  ]);
  const content = el("div");
  appEl.append(header, statsWrap, alertsCard, toolbarCard, content);

  apiFetch("/admin/api/meta")
    .then((meta) => {
      if (!meta?.publicHost) return;
      const ifaceLabel = meta.publicIface ? ` · ${meta.publicIface}` : "";
      accessHint.textContent = `接入地址：http://${meta.publicHost}:${meta.httpPort}  |  ws://${meta.publicHost}:${meta.wsPort}${ifaceLabel}`;
      accessHint.removeAttribute("hidden");
    })
    .catch(() => {});

  function renderStats(sessions) {
    const onlineCount = sessions.filter((s) => s.status === "online").length;
    const uniqueUsers = new Set(sessions.map((s) => s.username)).size;
    const totalAlerts = sessions.reduce(
      (acc, s) =>
        acc +
        Number(s.aiCount || 0) +
        Number(s.stealthCount || 0) +
        (s.checksumStatus === "mismatch" ? 1 : 0),
      0
    );
    const alertSessions = sessions.filter(
      (s) =>
        Number(s.aiCount || 0) + Number(s.stealthCount || 0) > 0 ||
        s.checksumStatus === "mismatch"
    ).length;
    const verifiedCount = sessions.filter((s) => s.checksumStatus === "verified").length;
    const mismatchCount = sessions.filter((s) => s.checksumStatus === "mismatch").length;

    statsWrap.replaceChildren(
      el("div", { class: `stat-card${onlineCount > 0 ? " stat-ok" : ""}` }, [
        el("span", { class: "stat-label", text: "在线推流会话" }),
        el("span", { class: "stat-value", text: String(onlineCount) }),
        el("span", { class: "stat-sub", text: `总会话 ${sessions.length} 个` }),
      ]),
      el("div", { class: "stat-card" }, [
        el("span", { class: "stat-label", text: "参赛选手数" }),
        el("span", { class: "stat-value", text: String(uniqueUsers) }),
        el("span", { class: "stat-sub", text: "按账号去重统计" }),
      ]),
      el("div", { class: `stat-card${totalAlerts > 0 ? " stat-danger" : ""}` }, [
        el("span", { class: "stat-label", text: "AI / 隐身 / 校验预警" }),
        el("span", { class: "stat-value", text: String(totalAlerts) }),
        el("span", { class: "stat-sub", text: alertSessions > 0 ? `涉及 ${alertSessions} 个会话` : "暂无异常" }),
      ]),
      el("div", { class: `stat-card${mismatchCount > 0 ? " stat-danger" : verifiedCount > 0 ? " stat-ok" : ""}` }, [
        el("span", { class: "stat-label", text: "客户端完整性校验" }),
        el("span", {
          class: "stat-value",
          text: mismatchCount > 0 ? `${mismatchCount} 异常` : `${verifiedCount} 通过`,
        }),
        el("span", {
          class: "stat-sub",
          text:
            mismatchCount > 0
              ? `已校验 ${verifiedCount} · 异常 ${mismatchCount}`
              : verifiedCount > 0
                ? "所有上报客户端均匹配白名单"
                : "可在“清理与校验”中配置白名单",
        }),
      ])
    );
  }

  async function confirmAndDeleteSession(s) {
    if (!confirm(`确定删除选手「${s.username}」的会话 (${s.id}) 及其全部事件和截图文件吗？此操作不可恢复。`)) {
      return;
    }
    try {
      await apiFetch(`/admin/api/sessions/${encodeURIComponent(s.id)}`, {
        method: "DELETE",
      });
      await Promise.all([loadSessions(), loadAlerts()]);
    } catch (err) {
      alert(`删除失败：${err.message}`);
    }
  }

  function renderSessionTable() {
    content.replaceChildren();
    const filtered = cachedSessions.filter((s) => {
      const alertTotal =
        Number(s.aiCount || 0) +
        Number(s.stealthCount || 0) +
        (s.checksumStatus === "mismatch" ? 1 : 0);
      if (currentFilter === "online" && s.status !== "online") return false;
      if (currentFilter === "ended" && s.status !== "ended") return false;
      if (currentFilter === "ai" && alertTotal <= 0) return false;
      if (currentFilter === "checksum" && s.checksumStatus !== "mismatch" && s.checksumStatus !== "missing") {
        return false;
      }
      if (currentFilter === "risk" && (!s.risks || s.risks.length === 0)) return false;
      if (searchQuery) {
        const hay = `${s.username || ""} ${s.clientIp || ""} ${s.id || ""} ${s.clientSha256 || ""}`.toLowerCase();
        if (!hay.includes(searchQuery)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      content.appendChild(
        el(
          "div",
          { class: "card" },
          el("p", {
            class: "muted",
            style: "margin:0;text-align:center;padding:12px 0;",
            text: cachedSessions.length === 0 ? "暂无考生监考会话记录。" : "当前筛选条件下没有匹配的会话。",
          })
        )
      );
      return;
    }

    if (viewMode === "grid") {
      const sorted = [...filtered].sort((a, b) => {
        const score = (s) =>
          (s.status === "online" ? 1000 : 0) +
          (s.checksumStatus === "mismatch" ? 600 : 0) +
          (Number(s.stealthCount || 0) > 0 ? 500 : 0) +
          (Number(s.aiCount || 0) > 0 ? 300 : 0);
        return score(b) - score(a) || (b.createdAt || 0) - (a.createdAt || 0);
      });

      const grid = el("div", { class: "sessions-grid" });
      for (const s of sorted) {
        const aiCount = Number(s.aiCount || 0);
        const stealthCount = Number(s.stealthCount || 0);
        const isMismatch = s.checksumStatus === "mismatch";
        const hasAlert = aiCount > 0 || stealthCount > 0 || isMismatch;

        const mediaBox = el("div", { class: "session-card-media" });
        if (s.lastScreenshot) {
          const shotUrl = `/admin/api/sessions/${encodeURIComponent(s.id)}/screenshots/${s.lastScreenshot.seq}`;
          const img = el("img", { src: shotUrl, alt: `${s.username} 最新画面` });
          img.addEventListener("click", () => {
            openLightbox(
              shotUrl,
              `${s.username} · 截图 #${s.lastScreenshot.seq} (${formatTime(s.lastScreenshot.capturedAt)})`
            );
          });
          mediaBox.appendChild(img);
        } else {
          mediaBox.appendChild(el("span", { class: "session-card-placeholder", text: "暂无屏幕截图" }));
        }

        const topRightBadge = isMismatch
          ? el("span", { class: "badge badge-high", text: "校验异常" })
          : stealthCount > 0
            ? el("span", { class: "badge badge-high", text: `隐身反制 ${stealthCount}` })
            : aiCount > 0
              ? el("span", { class: "badge badge-high", text: `AI 预警 ${aiCount}` })
              : null;

        mediaBox.appendChild(
          el("div", { class: "session-card-overlay-top" }, [
            renderStatusBadge(s.status),
            topRightBadge,
          ])
        );

        const metricChips = [
          el("span", {
            class: `metric-chip${aiCount > 0 ? " danger" : ""}`,
            text: `AI ${aiCount}`,
          }),
          el("span", {
            class: `metric-chip${stealthCount > 0 ? " danger" : ""}`,
            text: `隐身 ${stealthCount}`,
          }),
          renderChecksumBadge(s.checksumStatus),
        ];
        if (Number(s.switchCount || 0) > 0) {
          metricChips.push(el("span", { class: "metric-chip", text: `切屏 ${s.switchCount}` }));
        }

        const body = el("div", { class: "session-card-body" }, [
          el("div", { class: "session-card-head" }, [
            el("span", { class: "session-card-user", text: s.username }),
            el("span", { class: "muted", text: s.clientIp || "-" }),
          ]),
          el("div", { class: "session-card-metrics" }, metricChips),
          renderRiskBadges(s.risks),
          el("div", { class: "session-card-footer" }, [
            el("span", { class: "muted", text: formatTime(s.createdAt) }),
            el("div", { style: "display:flex;gap:6px;align-items:center;" }, [
              el("button", {
                type: "button",
                class: "btn btn-danger-outline btn-sm",
                text: "删除",
                onclick: () => confirmAndDeleteSession(s),
              }),
              el("a", {
                href: `#/session/${encodeURIComponent(s.id)}`,
                class: "btn btn-sm",
                text: "实时监考 →",
              }),
            ]),
          ]),
        ]);

        grid.appendChild(
          el("div", { class: `session-card${hasAlert ? " card-alert" : ""}` }, [mediaBox, body])
        );
      }
      content.appendChild(grid);
      return;
    }

    const groups = new Map();
    for (const s of filtered) {
      if (!groups.has(s.username)) groups.set(s.username, []);
      groups.get(s.username).push(s);
    }

    for (const [username, list] of groups.entries()) {
      const userAlertSum = list.reduce(
        (sum, s) =>
          sum +
          Number(s.aiCount || 0) +
          Number(s.stealthCount || 0) +
          (s.checksumStatus === "mismatch" ? 1 : 0),
        0
      );
      const groupCard = el("div", { class: "card user-group" });
      const groupHeader = el("div", { class: "user-group-header" }, [
        el("div", { class: "user-group-title" }, [
          el("strong", { text: `选手：${username}` }),
          userAlertSum > 0
            ? el("span", { class: "badge badge-high", text: `异常预警 ${userAlertSum} 次` })
            : null,
        ]),
        el("span", { class: "muted", text: `共 ${list.length} 个会话` }),
      ]);

      const tbody = el("tbody");
      for (const s of list) {
        const thumbCell = el("td");
        if (s.lastScreenshot) {
          const shotUrl = `/admin/api/sessions/${encodeURIComponent(s.id)}/screenshots/${s.lastScreenshot.seq}`;
          const img = el("img", { class: "thumb", src: shotUrl, alt: "最新截图" });
          img.addEventListener("click", () => {
            openLightbox(
              shotUrl,
              `${username} · 截图 #${s.lastScreenshot.seq} (${formatTime(s.lastScreenshot.capturedAt)})`
            );
          });
          thumbCell.appendChild(img);
        } else {
          thumbCell.appendChild(el("span", { class: "muted", text: "暂无" }));
        }

        const aiCount = Number(s.aiCount || 0);
        const stealthCount = Number(s.stealthCount || 0);
        const alertTotal = aiCount + stealthCount + (s.checksumStatus === "mismatch" ? 1 : 0);
        const aiCell =
          aiCount + stealthCount > 0
            ? el(
                "td",
                {},
                el("span", {
                  class: "badge badge-high",
                  text: stealthCount > 0 ? `AI ${aiCount} / 隐身 ${stealthCount}` : `${aiCount} 次`,
                })
              )
            : el("td", {}, el("span", { class: "muted", text: "0" }));

        const tr = el("tr", alertTotal > 0 ? { class: "row-ai" } : {}, [
          el("td", {}, renderStatusBadge(s.status)),
          el("td", { text: formatTime(s.createdAt) }),
          el("td", {}, renderChecksumBadge(s.checksumStatus)),
          aiCell,
          el("td", { text: `${s.warningCount} / ${s.eventCount}` }),
          el("td", { text: s.clientIp || "-" }),
          thumbCell,
          el("td", {}, renderRiskBadges(s.risks)),
          el(
            "td",
            {},
            el("div", { style: "display:flex;gap:6px;align-items:center;" }, [
              el("a", {
                href: `#/session/${encodeURIComponent(s.id)}`,
                class: "btn btn-secondary btn-sm",
                text: "详情",
              }),
              el("button", {
                type: "button",
                class: "btn btn-danger-outline btn-sm",
                text: "删除",
                onclick: () => confirmAndDeleteSession(s),
              }),
            ])
          ),
        ]);
        tbody.appendChild(tr);
      }

      const table = el("div", { class: "table-wrap" }, [
        el("table", {}, [
          el(
            "thead",
            {},
            el("tr", {}, [
              el("th", { text: "状态" }),
              el("th", { text: "开始时间" }),
              el("th", { text: "客户端校验" }),
              el("th", { text: "AI / 隐身" }),
              el("th", { text: "警告/事件" }),
              el("th", { text: "来源 IP" }),
              el("th", { text: "最新截图" }),
              el("th", { text: "风险标记" }),
              el("th", { text: "操作" }),
            ])
          ),
          tbody,
        ]),
      ]);

      groupCard.append(groupHeader, table);
      content.appendChild(groupCard);
    }
  }

  async function loadAlerts() {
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
      const list = el("div", { class: "ai-alerts-list" });
      for (const a of alerts) {
        const isNew = alertsBaselineReady && !seenAlertIds.has(a.id);
        if (isNew) newCount += 1;
        seenAlertIds.add(a.id);

        const typeBadge =
          a.type === "checksum_mismatch"
            ? el("span", { class: "badge badge-high", text: "篡改预警" })
            : a.type === "stealth_window"
              ? el("span", { class: "badge badge-high", text: "隐身反制" })
              : a.type === "ai_window"
                ? el("span", { class: "badge badge-high", text: "AI 窗口" })
                : el("span", { class: "badge badge-high", text: "AI 流量" });

        list.appendChild(
          el("div", { class: `ai-alert-item${isNew ? " new" : ""}` }, [
            el("div", { class: "ai-alert-body" }, [
              typeBadge,
              el("span", { class: "muted", text: formatTime(a.at) }),
              el("strong", { text: a.username }),
              el("span", { text: a.detail || a.name || a.type }),
            ]),
            el("a", {
              href: `#/session/${encodeURIComponent(a.sessionId)}`,
              class: "btn btn-secondary btn-sm",
              text: "查看详情",
            }),
          ])
        );
      }

      alertsCard.replaceChildren(
        el("div", { class: "ai-alerts-header" }, [
          el("strong", {
            style: "font-size:15px;color:var(--danger);",
            text: `AI / 隐身 / 篡改实时预警（最近 ${alerts.length} 条）`,
          }),
          el("span", { class: "muted", text: "检测到 AI 流量、本地模型、隐身浮窗或考生端被篡改时实时推送预警" }),
        ]),
        list
      );
      alertsCard.removeAttribute("hidden");

      if (newCount > 0) {
        document.title = `【异常预警 ${newCount}】监考管理后台`;
      }
      alertsBaselineReady = true;
    } catch {
      // ignore polling errors
    }
  }

  async function loadSessions() {
    if (unmounted) return;
    try {
      const data = await apiFetch("/admin/api/sessions");
      if (unmounted) return;
      cachedSessions = data.sessions || [];
      renderStats(cachedSessions);
      renderSessionTable();
      updateLiveSyncBadge(Date.now());
    } catch (err) {
      if (err.message !== "未登录") {
        content.replaceChildren(el("div", { class: "alert alert-error", text: err.message }));
      }
    }
  }

  function scheduleRealtimeRefresh() {
    if (unmounted || !autoRefresh) return;
    if (refreshDebounce) return;
    refreshDebounce = setTimeout(() => {
      refreshDebounce = null;
      if (!unmounted && autoRefresh) {
        loadSessions();
        loadAlerts();
      }
    }, 220);
  }

  await Promise.all([loadSessions(), loadAlerts()]);
  closeStream = connectAdminStream({
    onStatus: (st) => {
      streamState = st;
      updateLiveSyncBadge();
    },
    onUpdate: () => {
      scheduleRealtimeRefresh();
    },
  });
  pollTimer = setInterval(() => {
    if (autoRefresh) {
      loadSessions();
      loadAlerts();
    }
  }, 10000);
}

async function renderSessionDetail(sessionId) {
  topbarEl.hidden = false;
  setActiveNav("sessions");
  appEl.replaceChildren();

  let ws = null;
  let pc = null;
  let closed = false;
  let closeStream = null;
  let detailRefreshTimer = null;

  activeCleanup = () => {
    closed = true;
    if (detailRefreshTimer) {
      clearTimeout(detailRefreshTimer);
      detailRefreshTimer = null;
    }
    try {
      closeStream?.();
    } catch {}
    try {
      pc?.close();
    } catch {}
    try {
      ws?.close();
    } catch {}
  };

  let meta;
  let detail;
  try {
    [meta, detail] = await Promise.all([
      apiFetch("/admin/api/meta"),
      apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}`),
    ]);
  } catch (err) {
    appEl.appendChild(el("div", { class: "alert alert-error", text: err.message }));
    return;
  }

  let s = detail.session;
  let events = detail.events || [];
  let screenshots = detail.screenshots || [];
  let shotsByEventId = new Map();
  let eventTypeById = new Map();

  function rebuildIndexes() {
    shotsByEventId = new Map();
    for (const sc of screenshots) {
      if (sc.eventId) {
        if (!shotsByEventId.has(sc.eventId)) shotsByEventId.set(sc.eventId, []);
        shotsByEventId.get(sc.eventId).push(sc);
      }
    }
    eventTypeById = new Map();
    for (const evt of events) {
      if (evt.id) eventTypeById.set(evt.id, evt.type || "");
    }
  }
  rebuildIndexes();

  const statusBadgeHost = el("span");
  const detailSyncText = el("span", { text: "实时刷新中" });
  const detailSyncPill = el("span", { class: "live-sync-pill" }, [
    el("span", { class: "live-sync-dot" }),
    detailSyncText,
  ]);
  const manualRefreshBtn = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "刷新数据",
    onclick: () => refreshDetailData(),
  });

  const header = el("div", { class: "page-header" }, [
    el("div", {}, [
      el("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;" }, [
        el("h1", { class: "page-title", text: `考生监考详情：${s.username}` }),
        detailSyncPill,
      ]),
      el("div", { class: "muted", text: `会话 ID：${s.id} · 开始于 ${formatTime(s.createdAt)}` }),
    ]),
    el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;" }, [
      statusBadgeHost,
      manualRefreshBtn,
      el("a", {
        href: `/admin/api/sessions/${encodeURIComponent(s.id)}/events.csv`,
        class: "btn btn-secondary btn-sm",
        text: "导出事件 CSV",
      }),
      el("button", {
        type: "button",
        class: "btn btn-danger-outline btn-sm",
        text: "删除会话",
        onclick: async () => {
          if (!confirm(`确定删除选手「${s.username}」的会话及其全部截图与事件吗？此操作不可恢复。`)) return;
          try {
            await apiFetch(`/admin/api/sessions/${encodeURIComponent(s.id)}`, { method: "DELETE" });
            location.hash = "#/sessions";
          } catch (err) {
            alert(`删除失败：${err.message}`);
          }
        },
      }),
      el("a", { href: "#/sessions", class: "btn btn-secondary btn-sm", text: "返回列表" }),
    ]),
  ]);

  const detailStats = el("div", { class: "stats-grid" });
  function renderDetailStats() {
    const aiCount = Number(s.aiCount || 0);
    const stealthCount = Number(s.stealthCount || 0);
    const chk = s.checksumStatus || "unconfigured";
    const chkLabel =
      chk === "verified"
        ? "已通过"
        : chk === "mismatch"
          ? "不匹配"
          : chk === "missing"
            ? "未上报"
            : chk === "disabled"
              ? "已关闭"
              : "未设白名单";
    const chkCls = chk === "mismatch" ? " stat-danger" : chk === "verified" ? " stat-ok" : "";
    statusBadgeHost.replaceChildren(renderStatusBadge(s.status));
    detailStats.replaceChildren(
      el("div", { class: `stat-card${aiCount + stealthCount > 0 ? " stat-danger" : ""}` }, [
        el("span", { class: "stat-label", text: "AI / 隐身预警" }),
        el("span", { class: "stat-value", text: `${aiCount} / ${stealthCount}` }),
        el("span", {
          class: "stat-sub",
          text: aiCount + stealthCount > 0 ? "建议重点核查下方时间线与截图" : "未发现 AI 或隐身痕迹",
        }),
      ]),
      el("div", { class: `stat-card${chkCls}` }, [
        el("span", { class: "stat-label", text: "客户端完整性校验" }),
        el("span", { class: "stat-value", text: chkLabel }),
        el("span", { class: "stat-sub mono", text: shortHash(s.clientSha256) }),
      ]),
      el("div", { class: "stat-card" }, [
        el("span", { class: "stat-label", text: "警告 / 总事件" }),
        el("span", { class: "stat-value", text: `${s.warningCount ?? 0} / ${events.length}` }),
        el("span", { class: "stat-sub", text: "包含系统与监考事件" }),
      ]),
      el("div", { class: "stat-card" }, [
        el("span", { class: "stat-label", text: "已留存截图" }),
        el("span", { class: "stat-value", text: String(screenshots.length) }),
        el("span", { class: "stat-sub", text: "含定时截屏与异常连拍" }),
      ])
    );
  }
  renderDetailStats();

  const device = s.device || {};
  let availableDisplays = Array.isArray(device.displays)
    ? device.displays.map((d, idx) => ({
        index: idx,
        width: d.width,
        height: d.height,
        isPrimary: Boolean(d.isPrimary),
        label: `屏幕 ${idx + 1}${d.isPrimary ? " (主)" : ""} ${d.width}×${d.height}`,
      }))
    : [];
  let selectedDisplayIndex = null;

  const videoEl = el("video", { autoplay: "", muted: "", playsinline: "" });
  const liveImgEl = el("img", { alt: "实时屏幕画面", hidden: "" });
  const videoStatus = el("div", { class: "video-status", text: "准备连接实时画面…" });
  const reconnectBtn = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "重连直播",
  });
  const displaySwitcherEl = el("div", { class: "display-switcher" });

  function selectDisplay(idx) {
    selectedDisplayIndex = idx;
    renderDisplaySwitcher();
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "select_display", displayIndex: idx }));
      videoStatus.textContent = idx === null ? "正在切换到全部屏幕…" : `正在切换到屏幕 ${idx + 1}…`;
    }
  }

  function renderDisplaySwitcher() {
    displaySwitcherEl.replaceChildren();
    const allBtn = el("button", {
      type: "button",
      class: `display-btn${selectedDisplayIndex === null ? " active" : ""}`,
      text: "全部屏幕",
      onclick: () => selectDisplay(null),
    });
    displaySwitcherEl.appendChild(allBtn);

    for (const d of availableDisplays) {
      const idx = Number(d.index);
      const label = d.label || `屏幕 ${idx + 1}${d.isPrimary ? " (主)" : ""} ${d.width || ""}×${d.height || ""}`;
      displaySwitcherEl.appendChild(
        el("button", {
          type: "button",
          class: `display-btn${selectedDisplayIndex === idx ? " active" : ""}`,
          text: label,
          onclick: () => selectDisplay(idx),
        })
      );
    }
  }
  renderDisplaySwitcher();

  const liveCard = el("div", { class: "card" }, [
    el("div", { class: "section-bar" }, [
      el("h2", { class: "section-title", text: "实时屏幕画面" }),
      reconnectBtn,
    ]),
    displaySwitcherEl,
    el("div", { class: "video-box" }, [videoEl, liveImgEl, videoStatus]),
  ]);
  const displaysText = Array.isArray(device.displays)
    ? device.displays.length === 0
      ? "[] (空数组)"
      : device.displays
          .map((d) => `${d.width}x${d.height}${d.isPrimary ? "(主)" : ""}${d.isInternal ? "(内置)" : ""}`)
          .join("；")
    : "未上报";

  const riskBadgesHost = el("div", { style: "margin-bottom:14px;" });
  const aiCountValEl = el("div", { class: "kv-val" });
  const checksumValEl = el("div", { class: "kv-val" });
  function renderInfoDynamic() {
    riskBadgesHost.replaceChildren(renderRiskBadges(s.risks));
    aiCountValEl.textContent = `${Number(s.aiCount || 0)} 次 (隐身 ${Number(s.stealthCount || 0)} 次)`;
    checksumValEl.replaceChildren();
    checksumValEl.appendChild(renderChecksumBadge(s.checksumStatus));
    if (s.clientSha256) {
      checksumValEl.appendChild(
        el("div", { class: "mono muted", style: "margin-top:4px;", text: s.clientSha256 })
      );
      const actRow = el("div", { style: "display:flex;gap:6px;margin-top:6px;flex-wrap:wrap;" });
      const cpBtn = el("button", {
        type: "button",
        class: "btn btn-secondary btn-sm",
        text: "复制 SHA-256",
        onclick: () => copyText(s.clientSha256, cpBtn),
      });
      actRow.appendChild(cpBtn);
      if (s.checksumStatus !== "verified") {
        const trustBtn = el("button", {
          type: "button",
          class: "btn btn-sm",
          text: "信任此校验和",
          onclick: async () => {
            trustBtn.disabled = true;
            try {
              await apiFetch("/admin/api/checksums/trust", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ sha256: s.clientSha256 }),
              });
              await refreshDetailData();
            } catch (err) {
              alert(`加入白名单失败：${err.message}`);
            } finally {
              trustBtn.disabled = false;
            }
          },
        });
        actRow.appendChild(trustBtn);
      }
      checksumValEl.appendChild(actRow);
    }
  }
  renderInfoDynamic();

  const infoCard = el("div", { class: "card" }, [
    el("h2", { class: "section-title", style: "margin-bottom:12px;", text: "风险评估与设备信息" }),
    riskBadgesHost,
    el("div", { class: "kv-grid" }, [
      el("div", { class: "kv-key", text: "来源 IP" }),
      el("div", { class: "kv-val", text: s.clientIp || "-" }),
      el("div", { class: "kv-key", text: "客户端校验" }),
      checksumValEl,
      el("div", { class: "kv-key", text: "客户端版本" }),
      el("div", { class: "kv-val", text: s.clientVersion ? `v${s.clientVersion}` : (device.browser || "-") }),
      el("div", { class: "kv-key", text: "安装标识" }),
      el("div", { class: "kv-val", text: s.installationId || "-" }),
      el("div", { class: "kv-key", text: "设备指纹" }),
      el("div", { class: "kv-val", text: s.fingerprint || "-" }),
      el("div", { class: "kv-key", text: "操作系统/平台" }),
      el("div", { class: "kv-val", text: device.platform || "-" }),
      el("div", { class: "kv-key", text: "CPU" }),
      el("div", {
        class: "kv-val",
        text: device.cpu ? `${device.cpu.modelName || ""} (${device.cpu.numOfProcessors || "?"}核)` : "-",
      }),
      el("div", { class: "kv-key", text: "内存" }),
      el("div", { class: "kv-val", text: device.memoryGiB ? `${device.memoryGiB} GiB` : "-" }),
      el("div", { class: "kv-key", text: "显示器" }),
      el("div", { class: "kv-val", text: displaysText }),
      el("div", { class: "kv-key", text: "GPU 渲染器" }),
      el("div", { class: "kv-val", text: device.gpu?.renderer || "-" }),
      el("div", { class: "kv-key", text: "自动化标记" }),
      el("div", { class: "kv-val", text: device.webdriver ? "是 (webdriver=true)" : "否" }),
      el("div", { class: "kv-key", text: "AI / 隐身预警" }),
      aiCountValEl,
    ]),
  ]);

  // Event Timeline with filter pills
  let evtFilter = "all";
  const timelineEl = el("div", { class: "timeline" });
  const evtFilterBtns = new Map();

  function renderTimeline() {
    timelineEl.replaceChildren();
    const list = events.filter((evt) => {
      if (evtFilter === "ai") {
        return (
          evt.type &&
          (evt.type.startsWith("ai_") ||
            evt.type === "stealth_window" ||
            evt.type === "checksum_mismatch")
        );
      }
      if (evtFilter === "warning") return evt.level === "warning";
      if (evtFilter === "switch") return evt.type === "screen_switch" || evt.type === "window_away";
      return true;
    });
    if (list.length === 0) {
      timelineEl.appendChild(el("p", { class: "muted", text: "当前筛选条件下暂无事件" }));
      return;
    }
    for (const evt of list) {
      const isAiEvt =
        evt.type &&
        (evt.type.startsWith("ai_") ||
          evt.type === "stealth_window" ||
          evt.type === "checksum_mismatch");
      const item = el("div", {
        class: `event-item${evt.level === "warning" ? " warning" : ""}${isAiEvt ? " ai" : ""}`,
      });
      item.appendChild(
        el("div", { class: "event-head" }, [
          el("strong", { text: `${evt.name || evt.type} (${evt.type})` }),
          el("span", { class: "muted", text: formatTime(evt.at) }),
        ])
      );
      if (evt.detail) {
        item.appendChild(el("div", { style: "font-size:13px;", text: evt.detail }));
      }
      if (evt.url) {
        item.appendChild(el("div", { class: "muted", text: evt.url }));
      }
      const burstShots = shotsByEventId.get(evt.id);
      if (burstShots && burstShots.length > 0) {
        const burstWrap = el("div", { class: "event-burst" });
        for (const bs of burstShots) {
          const shotUrl = `/admin/api/sessions/${encodeURIComponent(s.id)}/screenshots/${bs.seq}`;
          const img = el("img", { class: "thumb", src: shotUrl, alt: `连拍 #${bs.seq}` });
          const burstTitle =
            evt.type === "stealth_window"
              ? "隐身反制连拍"
              : isAiEvt
                ? "AI 检测连拍"
                : "切屏连拍";
          img.addEventListener("click", () => {
            openLightbox(shotUrl, `${burstTitle} #${bs.seq} · ${formatTime(bs.capturedAt)}`);
          });
          burstWrap.appendChild(img);
        }
        item.appendChild(burstWrap);
      }
      timelineEl.appendChild(item);
    }
  }

  const evtFilterBar = el("div", { class: "filter-pills" });
  function renderEvtFilterBar() {
    evtFilterBar.replaceChildren();
    evtFilterBtns.clear();
    const switchEventsCount = events.filter(
      (e) => e.type === "screen_switch" || e.type === "window_away"
    ).length;
    const defs = [
      { key: "all", label: `全部 (${events.length})` },
      {
        key: "ai",
        label: `AI / 隐身 / 校验 (${events.filter((e) => e.type?.startsWith("ai_") || e.type === "stealth_window" || e.type === "checksum_mismatch").length})`,
      },
      { key: "warning", label: `仅警告 (${events.filter((e) => e.level === "warning").length})` },
    ];
    if (switchEventsCount > 0) {
      defs.push({ key: "switch", label: `切屏 (${switchEventsCount})` });
    }
    for (const f of defs) {
      const b = el("button", {
        type: "button",
        class: `filter-pill${f.key === evtFilter ? " active" : ""}`,
        text: f.label,
        onclick: () => {
          evtFilter = f.key;
          for (const [k, btn] of evtFilterBtns.entries()) btn.classList.toggle("active", k === evtFilter);
          renderTimeline();
        },
      });
      evtFilterBtns.set(f.key, b);
      evtFilterBar.appendChild(b);
    }
  }
  renderEvtFilterBar();
  renderTimeline();

  const eventsCard = el("div", { class: "card" }, [
    el("div", { class: "section-bar" }, [
      el("h2", { class: "section-title", text: "事件时间线" }),
      evtFilterBar,
    ]),
    timelineEl,
  ]);

  // Screenshot wall with burst-only filter
  let shotFilter = "all";
  const shotsGrid = el("div", { class: "shot-grid" });
  const shotFilterBtns = new Map();

  function renderShots() {
    shotsGrid.replaceChildren();
    const list = screenshots.filter((sc) => (shotFilter === "burst" ? Boolean(sc.eventId) : true));
    if (list.length === 0) {
      shotsGrid.appendChild(el("p", { class: "muted", text: "暂无匹配截图" }));
      return;
    }
    for (const sc of list) {
      const shotUrl = `/admin/api/sessions/${encodeURIComponent(s.id)}/screenshots/${sc.seq}`;
      const img = el("img", { src: shotUrl, alt: `截图 #${sc.seq}` });
      img.addEventListener("click", () => {
        openLightbox(shotUrl, `截图 #${sc.seq} · ${formatTime(sc.capturedAt)} · ${sc.url || ""}`);
      });
      const evtType = sc.eventId ? eventTypeById.get(sc.eventId) || "" : "";
      const isAiShot = sc.eventId && (evtType.startsWith("ai_") || evtType === "stealth_window");
      const burstLabel = sc.eventId
        ? evtType === "stealth_window"
          ? " · 隐身反制连拍"
          : evtType.startsWith("ai_")
            ? " · AI 检测连拍"
            : " · 切屏连拍"
        : "";
      shotsGrid.appendChild(
        el("div", { class: `shot-card${isAiShot ? " shot-ai" : ""}` }, [
          img,
          el("div", {
            class: "shot-meta",
            text: `#${sc.seq} · ${formatTime(sc.capturedAt)}${burstLabel}`,
          }),
        ])
      );
    }
  }

  const shotFilterBar = el("div", { class: "filter-pills" });
  function renderShotFilterBar() {
    shotFilterBar.replaceChildren();
    shotFilterBtns.clear();
    const defs = [
      { key: "all", label: `全部截图 (${screenshots.length})` },
      { key: "burst", label: `仅触发连拍 (${screenshots.filter((sc) => sc.eventId).length})` },
    ];
    for (const f of defs) {
      const b = el("button", {
        type: "button",
        class: `filter-pill${f.key === shotFilter ? " active" : ""}`,
        text: f.label,
        onclick: () => {
          shotFilter = f.key;
          for (const [k, btn] of shotFilterBtns.entries()) btn.classList.toggle("active", k === shotFilter);
          renderShots();
        },
      });
      shotFilterBtns.set(f.key, b);
      shotFilterBar.appendChild(b);
    }
  }
  renderShotFilterBar();
  renderShots();

  async function refreshDetailData() {
    if (closed) return;
    try {
      const next = await apiFetch(`/admin/api/sessions/${encodeURIComponent(sessionId)}`);
      if (closed) return;
      s = next.session;
      events = next.events || [];
      screenshots = next.screenshots || [];
      rebuildIndexes();
      renderDetailStats();
      renderInfoDynamic();
      renderEvtFilterBar();
      renderTimeline();
      renderShotFilterBar();
      renderShots();
      detailSyncText.textContent = `实时同步 · ${new Date().toLocaleTimeString("zh-CN", { hour12: false })}`;
    } catch {
      // ignore transient refresh errors
    }
  }

  closeStream = connectAdminStream({
    onStatus: (st) => {
      if (st === "connected") {
        detailSyncText.textContent = "实时推送已连接";
      } else if (st === "reconnecting") {
        detailSyncText.textContent = "推送重连中…";
      }
    },
    onUpdate: (payload) => {
      if (closed) return;
      if (payload.kind === "resync" || !payload.sessionId || payload.sessionId === sessionId) {
        if (detailRefreshTimer) return;
        detailRefreshTimer = setTimeout(() => {
          detailRefreshTimer = null;
          refreshDetailData();
        }, 250);
      }
    },
  });
  pollTimer = setInterval(() => {
    refreshDetailData();
  }, 15000);

  const shotsCard = el("div", { class: "card" }, [
    el("div", { class: "section-bar" }, [
      el("h2", { class: "section-title", text: "截图证据墙" }),
      shotFilterBar,
    ]),
    shotsGrid,
  ]);

  appEl.append(
    header,
    detailStats,
    el("div", { class: "detail-grid" }, [liveCard, infoCard]),
    eventsCard,
    shotsCard
  );

  async function startLiveStream() {
    if (closed) return;
    try {
      pc?.close();
    } catch {}
    try {
      ws?.close();
    } catch {}
    videoEl.srcObject = null;
    videoEl.hidden = false;
    liveImgEl.hidden = true;
    liveImgEl.removeAttribute("src");
    videoStatus.textContent = "正在申请观看票据…";

    try {
      const { ticket } = await apiFetch(
        `/admin/api/sessions/${encodeURIComponent(s.id)}/viewer-ticket`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        }
      );
      if (closed) return;

      const wsProto = location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${wsProto}://${location.hostname}:${meta.wsPort}`);
      const pendingIce = [];

      function ensurePeer() {
        if (pc) return pc;
        pc = new RTCPeerConnection({
          iceServers: [{ urls: "stun:stun.l.google.com:19302" }],
        });
        pc.ontrack = (ev) => {
          liveImgEl.hidden = true;
          videoEl.hidden = false;
          if (ev.streams && ev.streams[0]) {
            videoEl.srcObject = ev.streams[0];
          } else {
            const stream = new MediaStream([ev.track]);
            videoEl.srcObject = stream;
          }
          videoStatus.textContent = "实时屏幕画面连接中";
        };
        pc.onicecandidate = (ev) => {
          if (ev.candidate && ws?.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "ice", candidate: ev.candidate }));
          }
        };
        pc.onconnectionstatechange = () => {
          if (!pc) return;
          if (pc.connectionState === "connected") {
            videoStatus.textContent = "实时直播中";
          } else if (["failed", "disconnected"].includes(pc.connectionState)) {
            videoStatus.textContent = "画面连接断开";
          }
        };
        return pc;
      }

      ws.onopen = () => {
        ws.send(
          JSON.stringify({
            type: "auth",
            role: "viewer",
            sessionId: s.id,
            ticket,
          })
        );
      };

      ws.onmessage = async (event) => {
        if (closed || typeof event.data !== "string") return;
        let msg;
        try {
          msg = JSON.parse(event.data);
        } catch {
          return;
        }
        if (msg.type === "auth_ok") {
          videoStatus.textContent = "等待考生端推流…";
        } else if (msg.type === "publisher_offline") {
          videoStatus.textContent = "考生端当前离线";
        } else if (msg.type === "publisher_online") {
          videoStatus.textContent = "考生端已上线，等待画面…";
        } else if (msg.type === "display_list" && Array.isArray(msg.displays)) {
          availableDisplays = msg.displays;
          selectedDisplayIndex =
            typeof msg.selected === "number" ? msg.selected : null;
          renderDisplaySwitcher();
        } else if (msg.type === "live_frame" && typeof msg.data === "string") {
          videoEl.hidden = true;
          liveImgEl.hidden = false;
          liveImgEl.src = `data:image/jpeg;base64,${msg.data}`;
          const dispLabel =
            typeof msg.displayIndex === "number"
              ? availableDisplays.find((d) => Number(d.index) === msg.displayIndex)?.label ||
                `屏幕 ${msg.displayIndex + 1}`
              : "全部屏幕";
          videoStatus.textContent = `实时直播中 (直推 · ${dispLabel})`;
        } else if (msg.type === "offer" && msg.sdp) {
          const peer = ensurePeer();
          await peer.setRemoteDescription(new RTCSessionDescription(msg.sdp));
          for (const c of pendingIce.splice(0)) {
            await peer.addIceCandidate(new RTCIceCandidate(c)).catch(() => {});
          }
          const answer = await peer.createAnswer();
          await peer.setLocalDescription(answer);
          ws.send(JSON.stringify({ type: "answer", sdp: peer.localDescription }));
        } else if (msg.type === "ice" && msg.candidate) {
          const peer = ensurePeer();
          if (peer.remoteDescription) {
            await peer.addIceCandidate(new RTCIceCandidate(msg.candidate)).catch(() => {});
          } else {
            pendingIce.push(msg.candidate);
          }
        } else if (msg.type === "error") {
          videoStatus.textContent = msg.error || "连接异常";
        }
      };

      ws.onclose = () => {
        if (!closed) videoStatus.textContent = "实时连接已断开";
      };
    } catch (err) {
      videoStatus.textContent = err.message || "无法连接直播";
    }
  }

  reconnectBtn.addEventListener("click", () => startLiveStream());
  if (s.status !== "ended") {
    startLiveStream();
  } else {
    videoStatus.textContent = "考试会话已结束";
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
    appEl.appendChild(el("div", { class: "alert alert-error", text: err.message }));
    return;
  }

  const p = data.policy;
  const alertBox = el("div", { class: "alert", hidden: "" });

  const enabledInput = el("input", { type: "checkbox" });
  enabledInput.checked = Boolean(p.enabled);

  const examUrlInput = el("input", { type: "text", class: "form-control", value: p.examUrl });
  const allowedOriginsInput = el("textarea", { class: "form-control", rows: "3" });
  allowedOriginsInput.value = (p.allowedOrigins || []).join("\n");

  const intervalSelect = el(
    "select",
    { class: "form-control" },
    [5, 10, 15, 30, 60].map((v) => {
      const opt = el("option", { value: String(v), text: `${v} 秒` });
      if (p.screenshotIntervalSeconds === v) opt.selected = true;
      return opt;
    })
  );

  const switchIntervalInput = el("input", {
    type: "number",
    class: "form-control",
    min: "1",
    max: "60",
    value: String(p.switchInterval ?? 2),
  });
  const switchCountInput = el("input", {
    type: "number",
    class: "form-control",
    min: "1",
    max: "30",
    value: String(p.switchCount ?? 3),
  });

  const examNoticeInput = el("textarea", { class: "form-control", rows: "4" });
  examNoticeInput.value = p.examNotice || "";

  const collectDeviceInput = el("input", { type: "checkbox" });
  collectDeviceInput.checked = Boolean(p.features?.collectDevice);
  const vmCheckInput = el("input", { type: "checkbox" });
  vmCheckInput.checked = Boolean(p.features?.vmCheck);
  const blockVmInput = el("input", { type: "checkbox" });
  blockVmInput.checked = Boolean(p.features?.blockSuspectedVM);
  const aiDetectInput = el("input", { type: "checkbox" });
  aiDetectInput.checked = p.features?.aiDetect !== false;
  const screenSwitchInput = el("input", { type: "checkbox" });
  screenSwitchInput.checked = Boolean(p.features?.screenSwitchDetect);

  const enrollmentTokenInput = el("input", {
    type: "text",
    class: "form-control",
    value: p.enrollmentToken || "",
    placeholder: "留空表示不校验插件接入令牌",
  });

  const allowedUsernamesInput = el("textarea", {
    class: "form-control",
    rows: "4",
    placeholder: "每行一个考生账号，留空表示允许任意账号",
  });
  allowedUsernamesInput.value = (p.allowedUsernames || []).join("\n");

  const saveBtn = el("button", { type: "submit", class: "btn", text: "保存考试策略" });

  const form = el("form", { class: "card" }, [
    alertBox,
    el("div", { class: "settings-section" }, [
      el("h2", { class: "settings-section-title", text: "基本考试配置" }),
      el("div", { class: "checkbox-row" }, [enabledInput, el("span", { text: "开放考试平台（enabled）" })]),
      el("div", { class: "form-group", style: "margin-top:10px;" }, [
        el("label", { text: "考试平台入口地址（examUrl，支持 HTTP/HTTPS）" }),
        examUrlInput,
      ]),
      el("div", { class: "form-group" }, [
        el("label", { text: "允许监控的附加源地址（allowedOrigins，每行一个 URL）" }),
        allowedOriginsInput,
      ]),
      el("div", { class: "form-group" }, [el("label", { text: "考试须知（examNotice）" }), examNoticeInput]),
    ]),
    el("div", { class: "settings-section" }, [
      el("h2", { class: "settings-section-title", text: "截屏与 AI 检测连拍策略" }),
      el("div", { class: "form-row" }, [
        el("div", { class: "form-group" }, [el("label", { text: "定时截图间隔" }), intervalSelect]),
        el("div", { class: "form-group" }, [
          el("label", { text: "检测连拍间隔（1-60 秒，Rust 客户端由 AI 工具检测触发）" }),
          switchIntervalInput,
        ]),
        el("div", { class: "form-group" }, [el("label", { text: "检测连拍张数（1-30 张）" }), switchCountInput]),
      ]),
    ]),
    el("div", { class: "settings-section" }, [
      el("h2", { class: "settings-section-title", text: "防作弊与 AI 检测开关" }),
      el("div", { class: "checkbox-row" }, [collectDeviceInput, el("span", { text: "采集设备信息 (collectDevice)" })]),
      el("div", { class: "checkbox-row" }, [vmCheckInput, el("span", { text: "虚拟机检测 (vmCheck)" })]),
      el("div", { class: "checkbox-row" }, [blockVmInput, el("span", { text: "拦截疑似虚拟机 (blockSuspectedVM)" })]),
      el("div", { class: "checkbox-row" }, [
        aiDetectInput,
        el("span", { text: "AI 工具、Agent 与中转站/本地模型流量检测 + 防隐身反制 (aiDetect)" }),
      ]),
      el("div", { class: "checkbox-row" }, [
        screenSwitchInput,
        el("span", { text: "启用切屏检测 (screenSwitchDetect，CTF 竞赛建议保持关闭以避免切换工具误报)" }),
      ]),
    ]),
    el("div", { class: "settings-section" }, [
      el("h2", { class: "settings-section-title", text: "安全接入与考生白名单" }),
      el("div", { class: "form-group" }, [el("label", { text: "接入令牌（enrollmentToken）" }), enrollmentTokenInput]),
      el("div", { class: "form-group" }, [el("label", { text: "考生白名单（allowedUsernames，每行一个）" }), allowedUsernamesInput]),
    ]),
    el("div", { style: "margin-top:18px;" }, saveBtn),
  ]);

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    alertBox.setAttribute("hidden", "");
    saveBtn.disabled = true;
    try {
      await apiFetch("/admin/api/policy", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          enabled: enabledInput.checked,
          examUrl: examUrlInput.value.trim(),
          allowedOrigins: allowedOriginsInput.value
            .split(/[\r\n,，;；]+/)
            .map((x) => x.trim())
            .filter(Boolean),
          screenshotIntervalSeconds: Number(intervalSelect.value),
          switchInterval: Number(switchIntervalInput.value),
          switchCount: Number(switchCountInput.value),
          examNotice: examNoticeInput.value,
          features: {
            collectDevice: collectDeviceInput.checked,
            vmCheck: vmCheckInput.checked,
            blockSuspectedVM: blockVmInput.checked,
            aiDetect: aiDetectInput.checked,
            screenSwitchDetect: screenSwitchInput.checked,
          },
          enrollmentToken: enrollmentTokenInput.value,
          allowedUsernames: allowedUsernamesInput.value
            .split(/[\r\n,，;；]+/)
            .map((x) => x.trim())
            .filter(Boolean),
        }),
      });
      alertBox.className = "alert alert-ok";
      alertBox.textContent = "配置已保存，已对客户端及后续心跳生效。（修改接入令牌后需重新下载插件）";
      alertBox.removeAttribute("hidden");
    } catch (err) {
      alertBox.className = "alert alert-error";
      alertBox.textContent = err.message;
      alertBox.removeAttribute("hidden");
    } finally {
      saveBtn.disabled = false;
    }
  });

  appEl.append(
    el("div", { class: "page-header" }, [
      el("div", {}, [
        el("h1", { class: "page-title", text: "CTF 比赛监考策略配置" }),
        el("div", { class: "muted", text: "调整后实时下发至所有在线监考客户端 · 客户端校验和与数据清理请前往「清理与校验」" }),
      ]),
    ]),
    form
  );
}

async function renderMaintenance() {
  topbarEl.hidden = false;
  setActiveNav("maintenance");
  appEl.replaceChildren();

  let chkData;
  let storage;
  try {
    [chkData, storage] = await Promise.all([
      apiFetch("/admin/api/checksums"),
      apiFetch("/admin/api/storage"),
    ]);
  } catch (err) {
    appEl.appendChild(el("div", { class: "alert alert-error", text: err.message }));
    return;
  }

  let currentBaselines = chkData.baselines || [];
  const storageStatsWrap = el("div", { class: "stats-grid" });
  const cleanupAlert = el("div", { class: "alert", hidden: "" });
  const checksumAlert = el("div", { class: "alert", hidden: "" });

  function renderStorageCards(st) {
    storageStatsWrap.replaceChildren(
      el("div", { class: "stat-card" }, [
        el("span", { class: "stat-label", text: "服务端总存储占用" }),
        el("span", { class: "stat-value", text: formatBytes(st.totalBytes) }),
        el("span", {
          class: "stat-sub",
          text: `数据库 ${formatBytes(st.dbBytes)} · 截图 ${formatBytes(st.screenshotBytes)}`,
        }),
      ]),
      el("div", { class: "stat-card" }, [
        el("span", { class: "stat-label", text: "会话统计" }),
        el("span", { class: "stat-value", text: String(st.sessionCount ?? 0) }),
        el("span", {
          class: "stat-sub",
          text: `在线 ${st.onlineCount ?? 0} · 离线 ${st.offlineCount ?? 0} · 已结束 ${st.endedCount ?? 0}`,
        }),
      ]),
      el("div", { class: "stat-card" }, [
        el("span", { class: "stat-label", text: "监考事件记录" }),
        el("span", { class: "stat-value", text: String(st.eventCount ?? 0) }),
        el("span", { class: "stat-sub", text: "SQLite 持久化事件数" }),
      ]),
      el("div", { class: "stat-card" }, [
        el("span", { class: "stat-label", text: "留存截图文件" }),
        el("span", { class: "stat-value", text: String(st.screenshotFiles ?? st.screenshotCount ?? 0) }),
        el("span", { class: "stat-sub", text: `占用磁盘 ${formatBytes(st.screenshotBytes)}` }),
      ])
    );
  }
  renderStorageCards(storage);

  async function refreshStorage() {
    try {
      const next = await apiFetch("/admin/api/storage");
      renderStorageCards(next);
    } catch {}
  }

  async function doCleanup(payload, confirmText, btn) {
    if (!confirm(confirmText)) return;
    cleanupAlert.setAttribute("hidden", "");
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch("/admin/api/cleanup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      cleanupAlert.className = "alert alert-ok";
      cleanupAlert.textContent = `清理完成：删除会话 ${res.deletedSessions ?? 0} 个、事件 ${res.deletedEvents ?? 0} 条、截图 ${res.deletedScreenshots ?? 0} 张，释放磁盘 ${formatBytes(res.freedBytes)}。`;
      cleanupAlert.removeAttribute("hidden");
      await refreshStorage();
    } catch (err) {
      cleanupAlert.className = "alert alert-error";
      cleanupAlert.textContent = err.message;
      cleanupAlert.removeAttribute("hidden");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  const hoursInput = el("input", {
    type: "number",
    class: "form-control",
    min: "1",
    max: "8760",
    value: "24",
    style: "width:96px;",
  });

  const btnCleanEnded = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "清理已结束会话",
    onclick: () =>
      doCleanup(
        { mode: "ended" },
        "确定清理所有「已结束」的会话及其事件与截图文件吗？正在进行的在线会话不受影响。",
        btnCleanEnded
      ),
  });
  const btnCleanOffline = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "清理所有非在线会话",
    onclick: () =>
      doCleanup(
        { mode: "offline" },
        "确定清理所有「已结束」和「离线」的会话及其截图文件吗？仅保留当前在线推流会话。",
        btnCleanOffline
      ),
  });
  const btnCleanOlder = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "按时间清理",
    onclick: () => {
      const h = Number(hoursInput.value || 0);
      if (!Number.isFinite(h) || h < 1) {
        alert("请输入有效的小时数（≥ 1）");
        return;
      }
      doCleanup(
        { mode: "older_than", olderThanHours: h },
        `确定清理创建于 ${h} 小时前的所有非在线会话及其截图与事件吗？`,
        btnCleanOlder
      );
    },
  });
  const btnCleanShots = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "仅清理全部截图",
    onclick: () =>
      doCleanup(
        { mode: "screenshots_only" },
        "确定删除磁盘和数据库中的全部截图文件以释放空间吗？（会话和事件审计记录将保留）",
        btnCleanShots
      ),
  });
  const btnCleanAll = el("button", {
    type: "button",
    class: "btn btn-danger btn-sm",
    text: "清空全部监考数据",
    onclick: () => {
      const typed = prompt("危险操作：将断开所有在线会话并清空全部会话、事件和截图！\n请输入 CLEAR 确认：");
      if (typed !== "CLEAR") return;
      doCleanup(
        { mode: "all", confirm: true },
        "再次确认：是否立即清空服务端全部监考历史数据并压缩数据库？",
        btnCleanAll
      );
    },
  });

  const cleanupCard = el("div", { class: "card" }, [
    el("div", { class: "section-bar" }, [
      el("h2", { class: "section-title", text: "服务端数据清理与磁盘回收" }),
      el("button", {
        type: "button",
        class: "btn btn-secondary btn-sm",
        text: "刷新存储统计",
        onclick: () => refreshStorage(),
      }),
    ]),
    cleanupAlert,
    el("div", { class: "cleanup-grid" }, [
      el("div", { class: "cleanup-box" }, [
        el("div", {}, [
          el("h3", { text: "清理已结束 / 离线会话" }),
          el("p", { text: "删除已交卷或已断线的历史会话，自动清理对应截图目录并回收数据库空间。" }),
        ]),
        el("div", { class: "cleanup-inline" }, [btnCleanEnded, btnCleanOffline]),
      ]),
      el("div", { class: "cleanup-box" }, [
        el("div", {}, [
          el("h3", { text: "按时间清理历史数据" }),
          el("p", { text: "删除早于指定小时数的历史会话（自动跳过正在推流的在线会话）。" }),
        ]),
        el("div", { class: "cleanup-inline" }, [
          el("span", { class: "muted", text: "早于" }),
          hoursInput,
          el("span", { class: "muted", text: "小时" }),
          btnCleanOlder,
        ]),
      ]),
      el("div", { class: "cleanup-box" }, [
        el("div", {}, [
          el("h3", { text: "仅清理截图释放磁盘" }),
          el("p", { text: "清空 data/screenshots 下所有图片与截图记录，但保留选手会话和 AI/隐身/篡改告警时间线。" }),
        ]),
        el("div", { class: "cleanup-inline" }, [btnCleanShots]),
      ]),
      el("div", { class: "cleanup-box danger" }, [
        el("div", {}, [
          el("h3", { style: "color:var(--danger);", text: "清空全部监考数据（赛前清场）" }),
          el("p", { text: "断开所有客户端连接并清空全部会话、事件、截图，执行 SQLite VACUUM。适合赛前清场。" }),
        ]),
        el("div", { class: "cleanup-inline" }, [btnCleanAll]),
      ]),
    ]),
  ]);

  // Auto-Checksum & Integrity management card
  const copySrvHashBtn = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "复制服务端 SHA-256",
    onclick: () => copyText(chkData.serverSha256 || "", copySrvHashBtn),
  });

  const autoChecksumInput = el("input", { type: "checkbox" });
  autoChecksumInput.checked = chkData.autoChecksum !== false;

  const modeSelect = el(
    "select",
    { class: "form-control", style: "max-width:380px;" },
    [
      { v: "audit", t: "audit — 审计预警模式（检测到篡改立即标红并推送预警，推荐）" },
      { v: "enforce", t: "enforce — 严格拦截模式（非基准/白名单客户端直接拒绝接入）" },
      { v: "off", t: "off — 关闭校验" },
    ].map((optDef) => {
      const o = el("option", { value: optDef.v, text: optDef.t });
      if ((chkData.checksumMode || "audit") === optDef.v) o.selected = true;
      return o;
    })
  );

  const hashesTextarea = el("textarea", {
    class: "form-control mono",
    rows: "5",
    placeholder:
      "可选 · 手动粘贴官方客户端 SHA-256（支持 Windows / macOS / Linux 多平台同时填入，或直接粘贴 SHA256SUMS.txt 内容）",
  });
  hashesTextarea.value = (chkData.allowedClientChecksums || []).join("\n");

  const baselinesHost = el("div");
  function renderBaselinesTable() {
    baselinesHost.replaceChildren();
    if (!currentBaselines || currentBaselines.length === 0) {
      baselinesHost.appendChild(
        el("div", {
          class: "muted",
          style: "padding:10px 0;",
          text: "当前暂无自动加载或自动学习的基准。将 SHA256SUMS.txt 放于服务端同目录后点击「重新扫描」，或在首个官方客户端接入时自动建立平台基准。",
        })
      );
      return;
    }
    const tbody = el("tbody");
    for (const b of currentBaselines) {
      const srcBadge =
        b.source === "sha256sums_file"
          ? el("span", { class: "badge badge-verified", text: "SHA256SUMS 文件" })
          : el("span", { class: "badge badge-info", text: "自动学习基准" });
      tbody.appendChild(
        el("tr", {}, [
          el("td", { class: "mono", text: b.platform }),
          el("td", {}, srcBadge),
          el("td", { class: "mono", text: b.sha256 }),
          el("td", { class: "muted", text: b.label || "-" }),
          el("td", { class: "muted", text: formatTime(b.updatedAt) }),
          el(
            "td",
            {},
            el("button", {
              type: "button",
              class: "btn btn-danger-outline btn-sm",
              text: "移除",
              onclick: async () => {
                try {
                  const res = await apiFetch("/admin/api/checksums/baselines/delete", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ platform: b.platform, sha256: b.sha256 }),
                  });
                  currentBaselines = res.baselines || [];
                  renderBaselinesTable();
                } catch (err) {
                  alert(err.message);
                }
              },
            })
          ),
        ])
      );
    }
    baselinesHost.appendChild(
      el("div", { class: "table-wrap", style: "margin-top:8px;" }, [
        el("table", {}, [
          el(
            "thead",
            {},
            el("tr", {}, [
              el("th", { text: "平台" }),
              el("th", { text: "来源" }),
              el("th", { text: "客户端 SHA-256 基准" }),
              el("th", { text: "备注" }),
              el("th", { text: "更新时间" }),
              el("th", { text: "操作" }),
            ])
          ),
          tbody,
        ]),
      ])
    );
  }
  renderBaselinesTable();

  const rescanBtn = el("button", {
    type: "button",
    class: "btn btn-secondary btn-sm",
    text: "重新扫描 SHA256SUMS.txt",
    onclick: async () => {
      rescanBtn.disabled = true;
      try {
        const res = await apiFetch("/admin/api/checksums/rescan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        currentBaselines = res.baselines || [];
        renderBaselinesTable();
        checksumAlert.className = "alert alert-ok";
        checksumAlert.textContent = `扫描完成：已自动载入 ${res.loadedCount ?? 0} 个客户端 SHA-256 文件基准。`;
        checksumAlert.removeAttribute("hidden");
      } catch (err) {
        checksumAlert.className = "alert alert-error";
        checksumAlert.textContent = err.message;
        checksumAlert.removeAttribute("hidden");
      } finally {
        rescanBtn.disabled = false;
      }
    },
  });

  const resetAutoBtn = el("button", {
    type: "button",
    class: "btn btn-danger-outline btn-sm",
    text: "重置自动学习基准",
    onclick: async () => {
      if (!confirm("确定清空所有「自动学习基准」吗？清空后下次首个接入的客户端将重新确立平台基准。")) {
        return;
      }
      resetAutoBtn.disabled = true;
      try {
        const res = await apiFetch("/admin/api/checksums/reset-auto", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        currentBaselines = res.baselines || [];
        renderBaselinesTable();
        checksumAlert.className = "alert alert-ok";
        checksumAlert.textContent = `已重置 ${res.cleared ?? 0} 条自动学习基准。`;
        checksumAlert.removeAttribute("hidden");
      } catch (err) {
        checksumAlert.className = "alert alert-error";
        checksumAlert.textContent = err.message;
        checksumAlert.removeAttribute("hidden");
      } finally {
        resetAutoBtn.disabled = false;
      }
    },
  });

  const saveChecksumsBtn = el("button", {
    type: "submit",
    class: "btn",
    text: "保存校验和配置",
  });

  const checksumForm = el("form", {}, [
    checksumAlert,
    el("div", { class: "form-group" }, [
      el("label", { text: "当前服务端二进制校验和（可填入考生端 config.json 的 expectedServerSha256 实现双向校验）" }),
      el("div", { class: "hash-box" }, [
        el("div", {}, [
          el("div", { class: "mono", style: "color:var(--cyan);", text: chkData.serverSha256 || "未获取到校验和" }),
          el("div", {
            class: "muted",
            text: `版本 v${chkData.serverVersion || "-"} · 平台 ${chkData.serverPlatform || "-"} · 体积 ${formatBytes(chkData.serverExeSize)}`,
          }),
        ]),
        copySrvHashBtn,
      ]),
    ]),
    el("div", { class: "checkbox-row", style: "margin-bottom:12px;" }, [
      autoChecksumInput,
      el("span", {
        text: "启用自动校验和（自动读取同目录 SHA256SUMS.txt，无文件时按平台自动学习基准并在客户端被篡改时立即预警）",
      }),
    ]),
    el("div", { class: "form-group" }, [
      el("label", { text: "客户端校验和响应模式（checksumMode）" }),
      modeSelect,
    ]),
    el("div", { class: "form-group" }, [
      el("label", {
        text: "手动白名单（allowedClientChecksums，优先级高于自动学习基准，留空则完全交由自动校验和接管）",
      }),
      hashesTextarea,
    ]),
    saveChecksumsBtn,
  ]);

  checksumForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    checksumAlert.setAttribute("hidden", "");
    saveChecksumsBtn.disabled = true;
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
      currentBaselines = res.baselines || currentBaselines;
      renderBaselinesTable();
      checksumAlert.className = "alert alert-ok";
      checksumAlert.textContent = `校验和配置已保存（模式：${res.policy?.checksumMode}，自动校验：${res.policy?.autoChecksum ? "开启" : "关闭"}，手动白名单 ${res.policy?.allowedClientChecksums?.length ?? 0} 条）。`;
      checksumAlert.removeAttribute("hidden");
    } catch (err) {
      checksumAlert.className = "alert alert-error";
      checksumAlert.textContent = err.message;
      checksumAlert.removeAttribute("hidden");
    } finally {
      saveChecksumsBtn.disabled = false;
    }
  });

  const checksumCard = el("div", { class: "card" }, [
    el("div", { class: "section-bar" }, [
      el("h2", { class: "section-title", text: "自动校验和与防篡改预警（SHA-256）" }),
      el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;" }, [rescanBtn, resetAutoBtn]),
    ]),
    checksumForm,
    el("div", { class: "settings-section" }, [
      el("h3", { class: "settings-section-title", text: "当前生效的自动校验基准（文件加载 + 平台自动学习）" }),
      baselinesHost,
    ]),
  ]);

  appEl.append(
    el("div", { class: "page-header" }, [
      el("div", {}, [
        el("h1", { class: "page-title", text: "服务端清理与自动校验中心" }),
        el("div", { class: "muted", text: "磁盘回收、赛前清场以及客户端防篡改自动校验基准管理" }),
      ]),
    ]),
    storageStatsWrap,
    checksumCard,
    cleanupCard
  );
}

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
    const id = decodeURIComponent(hash.slice("#/session/".length));
    renderSessionDetail(id);
  } else {
    renderSessions();
  }
}

window.addEventListener("hashchange", route);
route();

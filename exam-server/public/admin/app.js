const appEl = document.getElementById("app");
const topbarEl = document.getElementById("topbar");
const navSessionsEl = document.getElementById("nav-sessions");
const navSettingsEl = document.getElementById("nav-settings");
const logoutBtn = document.getElementById("logout-btn");
const lightboxEl = document.getElementById("lightbox");
const lightboxImg = document.getElementById("lightbox-img");
const lightboxCaption = document.getElementById("lightbox-caption");
const lightboxClose = document.getElementById("lightbox-close");

let pollTimer = null;
let activeCleanup = null;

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

function renderStatusBadge(status) {
  if (status === "online") return el("span", { class: "badge badge-online", text: "在线推流" });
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

  const card = el("div", { class: "card login-wrap" });
  const title = el("h1", { class: "page-title", text: "浙江经济职业技术学院 · 经院杯监考管理后台" });
  const sub = el("p", { class: "muted", text: "请输入管理密码以查看考生画面与监考记录" });
  const alertBox = el("div", { class: "alert alert-error", hidden: "" });
  const input = el("input", {
    type: "password",
    class: "form-control",
    placeholder: "管理密码",
    autocomplete: "current-password",
  });
  const btn = el("button", { type: "submit", class: "btn", text: "登录", style: "width:100%" });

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

  card.append(title, sub, form);
  appEl.appendChild(card);
  input.focus();
}

async function renderSessions() {
  topbarEl.hidden = false;
  navSessionsEl.classList.add("active");
  navSettingsEl.classList.remove("active");
  appEl.replaceChildren();

  const accessHint = el("div", { class: "muted", hidden: "" });
  const header = el("div", { class: "page-header" }, [
    el("div", {}, [
      el("h1", { class: "page-title", text: "监考会话列表" }),
      el("div", { class: "muted", text: "每 5 秒自动刷新，按考生账号分组显示" }),
      accessHint,
    ]),
    el("div", { style: "display:flex;gap:10px;align-items:center;" }, [
      el("a", {
        href: "/admin/api/plugin.zip",
        class: "btn btn-secondary",
        text: "下载匹配插件",
      }),
      el("button", {
        type: "button",
        class: "btn btn-secondary",
        text: "立即刷新",
        onclick: () => loadSessions(),
      }),
    ]),
  ]);

  const content = el("div");
  appEl.append(header, content);

  apiFetch("/admin/api/meta")
    .then((meta) => {
      if (!meta?.publicHost) return;
      const ifaceLabel = meta.publicIface ? `（网口 ${meta.publicIface}）` : "";
      accessHint.textContent = `插件接入地址：http://${meta.publicHost}:${meta.httpPort} · ws://${meta.publicHost}:${meta.wsPort}${ifaceLabel}`;
      accessHint.removeAttribute("hidden");
    })
    .catch(() => {});

  async function loadSessions() {
    try {
      const data = await apiFetch("/admin/api/sessions");
      const sessions = data.sessions || [];
      content.replaceChildren();

      if (sessions.length === 0) {
        content.appendChild(
          el("div", { class: "card" }, el("p", { class: "muted", text: "暂无考生监考会话记录。" }))
        );
        return;
      }

      const groups = new Map();
      for (const s of sessions) {
        if (!groups.has(s.username)) groups.set(s.username, []);
        groups.get(s.username).push(s);
      }

      for (const [username, list] of groups.entries()) {
        const groupCard = el("div", { class: "card user-group" });
        const groupHeader = el("div", { class: "user-group-header" }, [
          el("strong", { text: `考生：${username}` }),
          el("span", { class: "muted", text: `共 ${list.length} 个会话` }),
        ]);

        const tbody = el("tbody");
        for (const s of list) {
          const thumbCell = el("td");
          if (s.lastScreenshot) {
            const shotUrl = `/admin/api/sessions/${encodeURIComponent(s.id)}/screenshots/${s.lastScreenshot.seq}`;
            const img = el("img", { class: "thumb", src: shotUrl, alt: "最新截图" });
            img.addEventListener("click", () => {
              openLightbox(shotUrl, `${username} · 截图 #${s.lastScreenshot.seq} (${formatTime(s.lastScreenshot.capturedAt)})`);
            });
            thumbCell.appendChild(img);
          } else {
            thumbCell.appendChild(el("span", { class: "muted", text: "暂无" }));
          }

          const tr = el("tr", {}, [
            el("td", {}, renderStatusBadge(s.status)),
            el("td", { text: formatTime(s.createdAt) }),
            el("td", { text: `${s.warningCount} / ${s.eventCount}` }),
            el("td", { text: String(s.switchCount) }),
            el("td", { text: s.clientIp || "-" }),
            thumbCell,
            el("td", {}, renderRiskBadges(s.risks)),
            el(
              "td",
              {},
              el("a", {
                href: `#/session/${encodeURIComponent(s.id)}`,
                class: "btn btn-secondary",
                text: "查看详情",
              })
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
                el("th", { text: "警告/事件" }),
                el("th", { text: "切屏次数" }),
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
    } catch (err) {
      if (err.message !== "未登录") {
        content.replaceChildren(el("div", { class: "alert alert-error", text: err.message }));
      }
    }
  }

  await loadSessions();
  pollTimer = setInterval(loadSessions, 5000);
}

async function renderSessionDetail(sessionId) {
  topbarEl.hidden = false;
  navSessionsEl.classList.add("active");
  navSettingsEl.classList.remove("active");
  appEl.replaceChildren();

  let ws = null;
  let pc = null;
  let closed = false;

  activeCleanup = () => {
    closed = true;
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

  const s = detail.session;
  const events = detail.events || [];
  const screenshots = detail.screenshots || [];

  const shotsByEventId = new Map();
  for (const sc of screenshots) {
    if (sc.eventId) {
      if (!shotsByEventId.has(sc.eventId)) shotsByEventId.set(sc.eventId, []);
      shotsByEventId.get(sc.eventId).push(sc);
    }
  }

  const header = el("div", { class: "page-header" }, [
    el("div", {}, [
      el("h1", { class: "page-title", text: `考生监考详情：${s.username}` }),
      el("div", { class: "muted", text: `会话 ID：${s.id} · 开始于 ${formatTime(s.createdAt)}` }),
    ]),
    el("div", { style: "display:flex;gap:10px;align-items:center;" }, [
      renderStatusBadge(s.status),
      el("a", {
        href: `/admin/api/sessions/${encodeURIComponent(s.id)}/events.csv`,
        class: "btn btn-secondary",
        text: "导出事件 CSV",
      }),
      el("a", { href: "#/sessions", class: "btn btn-secondary", text: "返回列表" }),
    ]),
  ]);

  const videoEl = el("video", { autoplay: "", muted: "", playsinline: "" });
  const videoStatus = el("div", { class: "video-status", text: "准备连接实时画面…" });
  const reconnectBtn = el("button", {
    type: "button",
    class: "btn btn-secondary",
    text: "重连直播",
  });

  const liveCard = el("div", { class: "card" }, [
    el("div", { class: "page-header" }, [
      el("h2", { style: "margin:0;font-size:16px;", text: "实时屏幕画面" }),
      reconnectBtn,
    ]),
    el("div", { class: "video-box" }, [videoEl, videoStatus]),
  ]);

  const device = s.device || {};
  const displaysText = Array.isArray(device.displays)
    ? device.displays.length === 0
      ? "[] (空数组)"
      : device.displays
          .map((d) => `${d.width}x${d.height}${d.isPrimary ? "(主)" : ""}${d.isInternal ? "(内置)" : ""}`)
          .join("；")
    : "未上报";

  const infoCard = el("div", { class: "card" }, [
    el("h2", { style: "margin:0 0 12px;font-size:16px;", text: "风险评估与设备信息" }),
    el("div", { style: "margin-bottom:14px;" }, renderRiskBadges(s.risks)),
    el("div", { class: "kv-grid" }, [
      el("div", { class: "kv-key", text: "来源 IP" }),
      el("div", { class: "kv-val", text: s.clientIp || "-" }),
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
    ]),
  ]);

  const timelineEl = el("div", { class: "timeline" });
  if (events.length === 0) {
    timelineEl.appendChild(el("p", { class: "muted", text: "暂无监考事件" }));
  } else {
    for (const evt of events) {
      const item = el("div", {
        class: `event-item${evt.level === "warning" ? " warning" : ""}`,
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
          img.addEventListener("click", () => {
            openLightbox(shotUrl, `切屏连拍 #${bs.seq} · ${formatTime(bs.capturedAt)}`);
          });
          burstWrap.appendChild(img);
        }
        item.appendChild(burstWrap);
      }
      timelineEl.appendChild(item);
    }
  }

  const eventsCard = el("div", { class: "card" }, [
    el("h2", { style: "margin:0 0 12px;font-size:16px;", text: `事件时间线 (${events.length})` }),
    timelineEl,
  ]);

  const shotsGrid = el("div", { class: "shot-grid" });
  if (screenshots.length === 0) {
    shotsGrid.appendChild(el("p", { class: "muted", text: "暂无截图" }));
  } else {
    for (const sc of screenshots) {
      const shotUrl = `/admin/api/sessions/${encodeURIComponent(s.id)}/screenshots/${sc.seq}`;
      const img = el("img", { src: shotUrl, alt: `截图 #${sc.seq}` });
      img.addEventListener("click", () => {
        openLightbox(shotUrl, `截图 #${sc.seq} · ${formatTime(sc.capturedAt)} · ${sc.url || ""}`);
      });
      shotsGrid.appendChild(
        el("div", { class: "shot-card" }, [
          img,
          el("div", {
            class: "shot-meta",
            text: `#${sc.seq} · ${formatTime(sc.capturedAt)}${sc.eventId ? " · 切屏连拍" : ""}`,
          }),
        ])
      );
    }
  }

  const shotsCard = el("div", { class: "card" }, [
    el("h2", { style: "margin:0 0 12px;font-size:16px;", text: `截图墙 (${screenshots.length})` }),
    shotsGrid,
  ]);

  appEl.append(
    header,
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

      ws.onmessage = async (ev) => {
        let msg;
        try {
          msg = JSON.parse(ev.data);
        } catch {
          return;
        }
        if (msg.type === "auth_ok") {
          videoStatus.textContent = "等待考生画面推流…";
        } else if (msg.type === "publisher_offline") {
          videoStatus.textContent = "考生当前未开启实时推流";
          try {
            pc?.close();
          } catch {}
          pc = null;
          videoEl.srcObject = null;
        } else if (msg.type === "publisher_online") {
          videoStatus.textContent = "考生已上线，等待建立 WebRTC…";
        } else if (msg.type === "offer") {
          const peer = ensurePeer();
          await peer.setRemoteDescription(msg.sdp);
          while (pendingIce.length) {
            await peer.addIceCandidate(pendingIce.shift());
          }
          const answer = await peer.createAnswer();
          await peer.setLocalDescription(answer);
          ws.send(JSON.stringify({ type: "answer", sdp: peer.localDescription }));
        } else if (msg.type === "ice" && msg.candidate) {
          const peer = ensurePeer();
          if (peer.remoteDescription) {
            await peer.addIceCandidate(msg.candidate);
          } else {
            pendingIce.push(msg.candidate);
          }
        } else if (msg.type === "error") {
          videoStatus.textContent = `信令错误：${msg.error || "未知错误"}`;
        }
      };

      ws.onclose = () => {
        if (!closed && videoStatus.textContent !== "考生当前未开启实时推流") {
          videoStatus.textContent = "信令连接已断开";
        }
      };
    } catch (err) {
      videoStatus.textContent = `无法连接直播：${err.message}`;
    }
  }

  reconnectBtn.addEventListener("click", startLiveStream);
  if (!s.endedAt) {
    startLiveStream();
  } else {
    videoStatus.textContent = "考试会话已结束";
  }
}

async function renderSettings() {
  topbarEl.hidden = false;
  navSessionsEl.classList.remove("active");
  navSettingsEl.classList.add("active");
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
    el("div", { class: "checkbox-row" }, [enabledInput, el("span", { text: "开放考试平台（enabled）" })]),
    el("div", { class: "form-group" }, [
      el("label", { text: "考试平台入口地址（examUrl，支持 HTTP/HTTPS）" }),
      examUrlInput,
    ]),
    el("div", { class: "form-group" }, [
      el("label", { text: "允许监控的附加源地址（allowedOrigins，每行一个 URL）" }),
      allowedOriginsInput,
    ]),
    el("div", { class: "form-row" }, [
      el("div", { class: "form-group" }, [el("label", { text: "定时截图间隔" }), intervalSelect]),
      el("div", { class: "form-group" }, [el("label", { text: "切屏连拍间隔（1-60 秒）" }), switchIntervalInput]),
      el("div", { class: "form-group" }, [el("label", { text: "切屏连拍张数（1-30 张）" }), switchCountInput]),
    ]),
    el("div", { class: "form-group" }, [el("label", { text: "考试须知（examNotice）" }), examNoticeInput]),
    el("div", { class: "form-group" }, [
      el("label", { text: "功能开关" }),
      el("div", { class: "checkbox-row" }, [collectDeviceInput, el("span", { text: "采集设备信息 (collectDevice)" })]),
      el("div", { class: "checkbox-row" }, [vmCheckInput, el("span", { text: "虚拟机检测 (vmCheck)" })]),
      el("div", { class: "checkbox-row" }, [blockVmInput, el("span", { text: "拦截疑似虚拟机 (blockSuspectedVM)" })]),
    ]),
    el("div", { class: "form-group" }, [el("label", { text: "插件接入令牌（enrollmentToken）" }), enrollmentTokenInput]),
    el("div", { class: "form-group" }, [el("label", { text: "考生白名单（allowedUsernames，每行一个）" }), allowedUsernamesInput]),
    saveBtn,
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
          },
          enrollmentToken: enrollmentTokenInput.value,
          allowedUsernames: allowedUsernamesInput.value
            .split(/[\r\n,，;；]+/)
            .map((x) => x.trim())
            .filter(Boolean),
        }),
      });
      alertBox.className = "alert alert-ok";
      alertBox.textContent = "配置已保存，已对插件及后续心跳生效。（修改接入令牌后需重新下载插件）";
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
    el("div", { class: "page-header" }, el("h1", { class: "page-title", text: "考试策略配置" })),
    form
  );
}

function route() {
  clearPageState();
  const hash = location.hash || "#/sessions";
  if (hash === "#/login") {
    renderLogin();
  } else if (hash === "#/settings") {
    renderSettings();
  } else if (hash.startsWith("#/session/")) {
    const id = decodeURIComponent(hash.slice("#/session/".length));
    renderSessionDetail(id);
  } else {
    renderSessions();
  }
}

window.addEventListener("hashchange", route);
route();

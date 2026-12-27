import { apiFetch, isCurrentAdmin, serialRefresh } from "../api.js";
import { buildStatCard, copyText, createElement, formatBytes, formatTime, showAlertBox, showToast } from "../ui.js";
import { checkboxRow, createAdminActions, formField, pageHeader, tableWrap } from "./admin-forms.js";

function renderStorageCards(storageStatsWrap, storageStats) {
  storageStatsWrap.replaceChildren(
    buildStatCard("服务端总存储占用", formatBytes(storageStats.totalBytes), `数据库 ${formatBytes(storageStats.dbBytes)} · 截图 ${formatBytes(storageStats.screenshotBytes)}`),
    buildStatCard("会话统计", String(storageStats.sessionCount ?? 0), `在线 ${storageStats.onlineCount ?? 0} · 离线 ${storageStats.offlineCount ?? 0} · 已结束 ${storageStats.endedCount ?? 0}`),
    buildStatCard("监考事件记录", String(storageStats.eventCount ?? 0), "SQLite 持久化事件数"),
    buildStatCard("留存截图文件", String(storageStats.screenshotFiles ?? storageStats.screenshotCount ?? 0), `占用磁盘 ${formatBytes(storageStats.screenshotBytes)}`)
  );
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

function buildCleanupActionButtons(run, hoursInput) {
  const btnCleanEnded = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "清理已结束会话",
    onclick: () => run({ mode: "ended" }, { title: "清理已结束会话", message: "确定清理所有「已结束」的会话及其事件与截图文件吗？正在进行的在线会话不受影响。", confirmText: "确认清理" }),
  });
  const btnCleanOffline = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "清理所有非在线会话",
    onclick: () => run({ mode: "offline" }, { title: "清理所有非在线会话", message: "确定清理所有「已结束」和「离线」的会话及其截图文件吗？仅保留当前在线推流会话。", confirmText: "确认清理", danger: true }),
  });
  const btnCleanOlder = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "按时间清理",
    onclick: () => {
      const hours = Number(hoursInput.value || 0);
      if (!Number.isInteger(hours) || hours < 1 || hours > 8760) { showToast({ kind: "warning", message: "请输入 1 至 8760 之间的整数小时数" }); return; }
      run({ mode: "older_than", olderThanHours: hours }, { title: "按时间清理历史数据", message: `确定清理创建于 ${hours} 小时前的所有非在线会话及其截图与事件吗？`, confirmText: "确认清理" });
    },
  });
  const btnCleanShots = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "仅清理全部截图",
    onclick: () => run({ mode: "screenshots_only" }, { title: "仅清理全部截图", message: "确定删除磁盘和数据库中的全部截图文件以释放空间吗？（会话和事件审计记录将保留）", confirmText: "确认清理", danger: true }),
  });
  const btnCleanAll = createElement("button", {
    type: "button", class: "btn btn-danger btn-sm", text: "清空全部监考数据",
    onclick: () => run({ mode: "all", confirm: true }, { title: "危险操作：赛前清场", message: "将断开所有在线会话并清空服务端全部会话、事件与截图，随后执行 SQLite VACUUM。此操作不可恢复！", confirmText: "确认清空全部数据", danger: true, requireKeyword: "CLEAR" }),
  });
  return { btnCleanEnded, btnCleanOffline, btnCleanOlder, btnCleanShots, btnCleanAll };
}

function buildCleanupCard(signal, refreshStorage) {
  const card = createElement("div", { class: "card" });
  const cleanupAlert = createElement("div", { class: "alert", role: "status", hidden: "" });
  const { write, syncControls } = createAdminActions(card, signal);
  const run = (body, confirm) => write("/admin/api/cleanup", {
    body, confirm, alertBox: cleanupAlert, errorTitle: "清理失败",
    onSuccess: res => {
      const summary = `清理完成：删除会话 ${res.deletedSessions ?? 0} 个、事件 ${res.deletedEvents ?? 0} 条、截图 ${res.deletedScreenshots ?? 0} 张，释放磁盘 ${formatBytes(res.freedBytes)}。`;
      showAlertBox(cleanupAlert, "alert-ok", summary);
      showToast({ kind: "success", title: "数据清理完成", message: summary });
      return refreshStorage();
    },
  });
  const hoursInput = createElement("input", { type: "number", "aria-label": "历史记录时长（小时）", class: "form-control", min: "1", max: "8760", value: "24", style: "width:96px;" });
  const btns = buildCleanupActionButtons(run, hoursInput);
  card.append(
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "服务端数据清理与磁盘回收" }),
      createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "刷新存储统计", "data-read-only": "", onclick: refreshStorage }),
    ]),
    cleanupAlert,
    createElement("div", { class: "cleanup-grid" }, [
      buildCleanupBox("清理已结束 / 离线会话", "删除已交卷或已断线的历史会话，自动清理对应截图目录并回收数据库空间。", [btns.btnCleanEnded, btns.btnCleanOffline]),
      buildCleanupBox("按时间清理历史数据", "删除早于指定小时数的历史会话（自动跳过正在推流的在线会话）。", [createElement("span", { class: "muted", text: "早于" }), hoursInput, createElement("span", { class: "muted", text: "小时" }), btns.btnCleanOlder]),
      buildCleanupBox("仅清理截图释放磁盘", "清空 data/screenshots 下所有图片与截图记录，但保留选手会话和 AI/隐身/篡改告警时间线。", [btns.btnCleanShots]),
      buildCleanupBox("清空全部监考数据（赛前清场）", "断开所有客户端连接并清空全部会话、事件、截图，执行 SQLite VACUUM。适合赛前清场。", [btns.btnCleanAll], true),
    ]),
  );
  syncControls();
  return card;
}

function buildBaselineRow(baseline, remove) {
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
      type: "button", class: "btn btn-danger-outline btn-sm", text: "移除",
      onclick: () => remove(baseline),
    })),
  ]);
}

function renderBaselinesTableHost(baselinesHost, baselines, remove) {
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
  baselinesHost.append(tableWrap(headers, baselines.map(item => buildBaselineRow(item, remove)), "margin-top:8px;"));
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
    type: "button", class: "btn btn-secondary btn-sm", text: "复制服务端 SHA-256", "data-read-only": "",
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

function buildChecksumManagementCard(checksumData, signal) {
  const card = createElement("div", { class: "card" });
  const { write, syncControls } = createAdminActions(card, signal);
  const alertBox = createElement("div", { class: "alert", role: "status", hidden: "" });
  const baselinesHost = createElement("div");
  function setBaselines(baselines) {
    renderBaselinesTableHost(baselinesHost, baselines, ({ platform, sha256 }) =>
      updateBaselines("baselines/delete", () => `已移除 ${platform} 校验基准`, { platform, sha256 })
    );
  }
  function updateBaselines(action, formatMessage, body = {}, confirm) {
    return write(`/admin/api/checksums/${action}`, {
      alertBox, body, confirm,
      onSuccess: res => {
        setBaselines(res.baselines);
        const message = formatMessage(res);
        showAlertBox(alertBox, "alert-ok", message);
        showToast({ kind: "success", message });
      },
    });
  }
  const actionBar = createElement("div", { style: "display:flex;gap:8px;flex-wrap:wrap;" }, [
    createElement("button", {
      type: "button", class: "btn btn-secondary btn-sm", text: "重新扫描 SHA256SUMS.txt",
      onclick: () => updateBaselines("rescan", res => `扫描完成：已自动载入 ${res.loadedCount ?? 0} 个客户端 SHA-256 文件基准。`),
    }),
    createElement("button", {
      type: "button", class: "btn btn-danger-outline btn-sm", text: "重置自动学习基准",
      onclick: () => updateBaselines("reset-auto", res => `已重置 ${res.cleared ?? 0} 条自动学习基准。`, {}, {
        title: "重置自动学习基准",
        message: "确定清空所有「自动学习基准」吗？清空后下次首个接入的客户端将重新确立平台基准。",
        confirmText: "确认重置", danger: true,
      }),
    }),
  ]);
  const modeSelect = buildChecksumModeSelect(checksumData.checksumMode);
  const hashesTextarea = createElement("textarea", {
    class: "form-control mono", rows: "5",
    placeholder: "可选 · 手动粘贴官方客户端 SHA-256（支持 Windows / macOS / Linux 多平台同时填入，或直接粘贴 SHA256SUMS.txt 内容）",
  });
  hashesTextarea.value = (checksumData.allowedClientChecksums || []).join("\n");
  const form = createElement("form", {}, [
    alertBox,
    buildServerChecksumBox(checksumData),
    checkboxRow("autoChecksum", "启用自动校验和（自动读取同目录 SHA256SUMS.txt，无文件时按平台自动学习基准并在客户端被篡改时立即预警）", checksumData.autoChecksum !== false, "margin-bottom:12px;"),
    formField("checksumMode", "客户端校验和响应模式（checksumMode）", modeSelect),
    formField("allowedClientChecksums", "手动白名单（allowedClientChecksums，优先级高于自动学习基准，留空则完全交由自动校验和接管）", hashesTextarea),
    createElement("button", { type: "submit", class: "btn", text: "保存校验和配置" }),
  ]);
  form.addEventListener("submit", event => {
    event.preventDefault();
    write("/admin/api/checksums", {
      method: "PUT", alertBox, errorTitle: "保存失败",
      body: {
        checksumMode: modeSelect.value,
        autoChecksum: form.elements.autoChecksum.checked,
        allowedClientChecksums: hashesTextarea.value,
      },
      onSuccess: ({ policy, baselines }) => {
        const allowed = policy.allowedClientChecksums || [];
        hashesTextarea.value = allowed.join("\n");
        if (baselines) setBaselines(baselines);
        showAlertBox(alertBox, "alert-ok", `校验和配置已保存（模式：${policy.checksumMode}，自动校验：${policy.autoChecksum ? "开启" : "关闭"}，手动白名单 ${allowed.length} 条）。`);
        showToast({ kind: "success", message: "校验和配置已保存" });
      },
    });
  });
  setBaselines(checksumData.baselines);
  card.append(
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "自动校验和与防篡改预警（SHA-256）" }),
      actionBar,
    ]),
    form,
    createElement("div", { class: "settings-section" }, [
      createElement("h3", { class: "settings-section-title", text: "当前生效的自动校验基准（文件加载 + 平台自动学习）" }),
      baselinesHost,
    ])
  );
  syncControls();
  return card;
}

export async function renderMaintenance({ appEl, signal }) {
  const [checksumData, storageStats] = await Promise.all([
    apiFetch("/admin/api/checksums", { signal }),
    apiFetch("/admin/api/storage", { signal }),
  ]);
  if (signal.aborted) return;
  const storageStatsWrap = createElement("div", { class: "stats-grid" });
  const refreshStorage = serialRefresh(async () => {
    if (signal.aborted) return;
    try {
      const stats = await apiFetch("/admin/api/storage", { signal });
      if (!signal.aborted) renderStorageCards(storageStatsWrap, stats);
    } catch (err) {
      if (!signal.aborted) showToast({ kind: "error", title: "刷新存储统计失败", message: err.message });
    }
  });
  renderStorageCards(storageStatsWrap, storageStats);
  appEl.append(pageHeader("服务端清理与自动校验中心", "磁盘回收、赛前清场以及客户端防篡改自动校验基准管理"));
  if (!isCurrentAdmin()) {
    appEl.append(createElement("div", {
      class: "alert alert-error",
      text: "当前账号为普通监考员，仅可查看存储与校验和信息；数据清理与校验白名单修改需要管理员权限。",
    }));
  }
  appEl.append(storageStatsWrap, buildChecksumManagementCard(checksumData, signal), buildCleanupCard(signal, refreshStorage));
}

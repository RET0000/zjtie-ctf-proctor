import { startGlobalSync } from "../alerts.js";
import { apiFetch } from "../api.js";
import {
  buildStatCard,
  copyText,
  createElement,
  formatBytes,
  formatTime,
  openConfirmModal,
  showAlertBox,
  showToast,
} from "../ui.js";

function createCheckboxControl(checked) {
  const inputEl = createElement("input", { type: "checkbox" });
  inputEl.checked = Boolean(checked);
  return inputEl;
}

function renderStorageCards(storageStatsWrap, storageStats) {
  storageStatsWrap.replaceChildren(
    buildStatCard("服务端总存储占用", formatBytes(storageStats.totalBytes), `数据库 ${formatBytes(storageStats.dbBytes)} · 截图 ${formatBytes(storageStats.screenshotBytes)}`),
    buildStatCard("会话统计", String(storageStats.sessionCount ?? 0), `在线 ${storageStats.onlineCount ?? 0} · 离线 ${storageStats.offlineCount ?? 0} · 已结束 ${storageStats.endedCount ?? 0}`),
    buildStatCard("监考事件记录", String(storageStats.eventCount ?? 0), "SQLite 持久化事件数"),
    buildStatCard("留存截图文件", String(storageStats.screenshotFiles ?? storageStats.screenshotCount ?? 0), `占用磁盘 ${formatBytes(storageStats.screenshotBytes)}`)
  );
}

async function executeCleanupAction(payload, modalOpts, buttonEl, cleanupAlert, refreshStorage) {
  const accepted = await openConfirmModal(modalOpts);
  if (!accepted) return;
  cleanupAlert.setAttribute("hidden", "");
  if (buttonEl) buttonEl.disabled = true;
  try {
    const res = await apiFetch("/admin/api/cleanup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const summary = `清理完成：删除会话 ${res.deletedSessions ?? 0} 个、事件 ${res.deletedEvents ?? 0} 条、截图 ${res.deletedScreenshots ?? 0} 张，释放磁盘 ${formatBytes(res.freedBytes)}。`;
    showAlertBox(cleanupAlert, "alert-ok", summary);
    showToast({ kind: "success", title: "数据清理完成", message: summary });
    await refreshStorage();
  } catch (err) {
    showAlertBox(cleanupAlert, "alert-error", err.message);
    showToast({ kind: "error", title: "清理失败", message: err.message });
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

function buildCleanupActionButtons(run, hoursInput) {
  const btnCleanEnded = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "清理已结束会话",
    onclick: () => run({ mode: "ended" }, { title: "清理已结束会话", message: "确定清理所有「已结束」的会话及其事件与截图文件吗？正在进行的在线会话不受影响。", confirmText: "确认清理" }, btnCleanEnded),
  });
  const btnCleanOffline = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "清理所有非在线会话",
    onclick: () => run({ mode: "offline" }, { title: "清理所有非在线会话", message: "确定清理所有「已结束」和「离线」的会话及其截图文件吗？仅保留当前在线推流会话。", confirmText: "确认清理", danger: true }, btnCleanOffline),
  });
  const btnCleanOlder = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "按时间清理",
    onclick: () => {
      const hours = Number(hoursInput.value || 0);
      if (!Number.isFinite(hours) || hours < 1) { showToast({ kind: "warning", message: "请输入有效的小时数（≥ 1）" }); return; }
      run({ mode: "older_than", olderThanHours: hours }, { title: "按时间清理历史数据", message: `确定清理创建于 ${hours} 小时前的所有非在线会话及其截图与事件吗？`, confirmText: "确认清理" }, btnCleanOlder);
    },
  });
  const btnCleanShots = createElement("button", {
    type: "button", class: "btn btn-secondary btn-sm", text: "仅清理全部截图",
    onclick: () => run({ mode: "screenshots_only" }, { title: "仅清理全部截图", message: "确定删除磁盘和数据库中的全部截图文件以释放空间吗？（会话和事件审计记录将保留）", confirmText: "确认清理", danger: true }, btnCleanShots),
  });
  const btnCleanAll = createElement("button", {
    type: "button", class: "btn btn-danger btn-sm", text: "清空全部监考数据",
    onclick: () => run({ mode: "all", confirm: true }, { title: "危险操作：赛前清场", message: "将断开所有在线会话并清空服务端全部会话、事件与截图，随后执行 SQLite VACUUM。此操作不可恢复！", confirmText: "确认清空全部数据", danger: true, requireKeyword: "CLEAR" }, btnCleanAll),
  });
  return { btnCleanEnded, btnCleanOffline, btnCleanOlder, btnCleanShots, btnCleanAll };
}

function buildCleanupCard(cleanupAlert, refreshStorage) {
  const run = (payload, modalOpts, btn) => executeCleanupAction(payload, modalOpts, btn, cleanupAlert, refreshStorage);
  const hoursInput = createElement("input", { type: "number", class: "form-control", min: "1", max: "8760", value: "24", style: "width:96px;" });
  const btns = buildCleanupActionButtons(run, hoursInput);
  return createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "服务端数据清理与磁盘回收" }),
      createElement("button", { type: "button", class: "btn btn-secondary btn-sm", text: "刷新存储统计", onclick: refreshStorage }),
    ]),
    cleanupAlert,
    createElement("div", { class: "cleanup-grid" }, [
      buildCleanupBox("清理已结束 / 离线会话", "删除已交卷或已断线的历史会话，自动清理对应截图目录并回收数据库空间。", [btns.btnCleanEnded, btns.btnCleanOffline]),
      buildCleanupBox("按时间清理历史数据", "删除早于指定小时数的历史会话（自动跳过正在推流的在线会话）。", [createElement("span", { class: "muted", text: "早于" }), hoursInput, createElement("span", { class: "muted", text: "小时" }), btns.btnCleanOlder]),
      buildCleanupBox("仅清理截图释放磁盘", "清空 data/screenshots 下所有图片与截图记录，但保留选手会话和 AI/隐身/篡改告警时间线。", [btns.btnCleanShots]),
      buildCleanupBox("清空全部监考数据（赛前清场）", "断开所有客户端连接并清空全部会话、事件、截图，执行 SQLite VACUUM。适合赛前清场。", [btns.btnCleanAll], true),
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
      type: "button", class: "btn btn-danger-outline btn-sm", text: "移除",
      onclick: async () => {
        try {
          const res = await apiFetch("/admin/api/checksums/baselines/delete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ platform: baseline.platform, sha256: baseline.sha256 }),
          });
          onUpdatedBaselines(res.baselines || []);
          showToast({ kind: "success", message: `已移除 ${baseline.platform} 校验基准` });
        } catch (err) {
          showToast({ kind: "error", title: "移除失败", message: err.message });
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
    const okMsg = formatOkMessage(res);
    showAlertBox(checksumAlert, "alert-ok", okMsg);
    showToast({ kind: "success", message: okMsg });
  } catch (err) {
    showAlertBox(checksumAlert, "alert-error", err.message);
    showToast({ kind: "error", title: "操作失败", message: err.message });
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
    onclick: async () => {
      const accepted = await openConfirmModal({
        title: "重置自动学习基准",
        message: "确定清空所有「自动学习基准」吗？清空后下次首个接入的客户端将重新确立平台基准。",
        confirmText: "确认重置",
        danger: true,
      });
      if (!accepted) return;
      runBaselinePostAction(
        "/admin/api/checksums/reset-auto", resetAutoBtn, checksumAlert,
        (res) => `已重置 ${res.cleared ?? 0} 条自动学习基准。`, setBaselines
      );
    },
  });
  return createElement("div", { style: "display:flex;gap:8px;flex-wrap:wrap;" }, [rescanBtn, resetAutoBtn]);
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
    const okMsg = `校验和配置已保存（模式：${res.policy?.checksumMode}，自动校验：${res.policy?.autoChecksum ? "开启" : "关闭"}，手动白名单 ${res.policy?.allowedClientChecksums?.length ?? 0} 条）。`;
    showAlertBox(checksumAlert, "alert-ok", okMsg);
    showToast({ kind: "success", message: "校验和配置已保存" });
  } catch (err) {
    showAlertBox(checksumAlert, "alert-error", err.message);
    showToast({ kind: "error", title: "保存失败", message: err.message });
  } finally {
    saveBtn.disabled = false;
  }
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

export async function renderMaintenance({ appEl, topbarEl, setActiveNav }) {
  topbarEl.hidden = false;
  setActiveNav("maintenance");
  startGlobalSync();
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
    try { renderStorageCards(storageStatsWrap, await apiFetch("/admin/api/storage")); } catch {}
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

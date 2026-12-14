import { startGlobalSync } from "../alerts.js";
import { apiFetch } from "../api.js";
import { createElement, showAlertBox, showToast, splitListInput } from "../ui.js";

function createCheckboxControl(checked) {
  const inputEl = createElement("input", { type: "checkbox" });
  inputEl.checked = Boolean(checked);
  return inputEl;
}

function buildCheckboxRow(inputEl, labelText) {
  return createElement("div", { class: "checkbox-row" }, [inputEl, createElement("span", { text: labelText })]);
}

function createRuleTextarea(values, placeholder, rows = "3") {
  const textarea = createElement("textarea", { class: "form-control mono", rows, placeholder });
  textarea.value = (values || []).join("\n");
  return textarea;
}

function createDetectionRuleControls(policy) {
  const rules = policy.detectionRules || {};
  const rulesVersionBadge = createElement("span", {
    class: "badge badge-info",
    text: `当前规则版本 v${policy.rulesVersion || 1}`,
  });
  return {
    rulesVersionBadge,
    ruleDomainsInput: createRuleTextarea(rules.domains, "每行一个域名，如 my-ai-relay.com（与内置规则叠加生效）"),
    ruleProcessesInput: createRuleTextarea(rules.processes, "每行一个进程名，如 custom-agent.exe 或 todesk.exe"),
    ruleCmdlinesInput: createRuleTextarea(rules.cmdlines, "每行一个命令行特征关键词，如 --openai-proxy"),
    ruleApiPathsInput: createRuleTextarea(rules.apiPaths, "每行一个 API 路径特征，如 /v2/chat/completions"),
    ruleWindowKeywordsInput: createRuleTextarea(rules.windowKeywords, "每行一个窗口标题关键词，如 远程协助"),
    ruleRemotePortsInput: createElement("input", {
      type: "text",
      class: "form-control mono",
      value: (rules.remotePorts || []).join(", "),
      placeholder: "逗号分隔自定义远控端口，如 3389, 5900, 21116（内置已含向日葵/ToDesk/AnyDesk/RustDesk/TeamViewer/VNC/RDP）",
    }),
  };
}

function collectDetectionRulesPayload(controls) {
  return {
    domains: splitListInput(controls.ruleDomainsInput.value),
    processes: splitListInput(controls.ruleProcessesInput.value),
    cmdlines: splitListInput(controls.ruleCmdlinesInput.value),
    apiPaths: splitListInput(controls.ruleApiPathsInput.value),
    windowKeywords: splitListInput(controls.ruleWindowKeywordsInput.value),
    remotePorts: splitListInput(controls.ruleRemotePortsInput.value),
  };
}

function buildDetectionRulesSection(controls) {
  return createElement("div", { class: "settings-section" }, [
    createElement("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px;" }, [
      createElement("h2", { class: "settings-section-title", style: "margin:0;", text: "自定义 AI / 远控黑名单规则（实时热更新）" }),
      controls.rulesVersionBadge,
    ]),
    createElement("div", { class: "muted", style: "margin-bottom:10px;", text: "保存后在线客户端将在下一次心跳自动拉取并生效，无需重启；留空则使用客户端内置 AI + 向日葵/ToDesk/AnyDesk/RustDesk/TeamViewer/VNC/RDP 规则。" }),
    createElement("div", { class: "form-row" }, [
      createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义黑名单域名（domains）" }), controls.ruleDomainsInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义黑名单进程（processes）" }), controls.ruleProcessesInput]),
    ]),
    createElement("div", { class: "form-row" }, [
      createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义命令行特征（cmdlines）" }), controls.ruleCmdlinesInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义 API 路径特征（apiPaths）" }), controls.ruleApiPathsInput]),
    ]),
    createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义窗口标题关键词（windowKeywords）" }), controls.ruleWindowKeywordsInput]),
    createElement("div", { class: "form-group" }, [createElement("label", { text: "自定义远控高危端口（remotePorts，1-65535）" }), controls.ruleRemotePortsInput]),
  ]);
}

function createSettingsControls(policy) {
  const allowedOriginsInput = createElement("textarea", { class: "form-control", rows: "3" });
  allowedOriginsInput.value = (policy.allowedOrigins || []).join("\n");
  const examNoticeInput = createElement("textarea", { class: "form-control", rows: "4" });
  examNoticeInput.value = policy.examNotice || "";
  const allowedUsernamesInput = createElement("textarea", {
    class: "form-control", rows: "4", placeholder: "每行一个考生账号，留空表示允许任意账号",
  });
  allowedUsernamesInput.value = (policy.allowedUsernames || []).join("\n");
  const intervalSelect = createElement(
    "select",
    { class: "form-control" },
    [5, 10, 15, 30, 60].map((seconds) => {
      const optionEl = createElement("option", { value: String(seconds), text: `${seconds} 秒` });
      if (policy.screenshotIntervalSeconds === seconds) optionEl.selected = true;
      return optionEl;
    })
  );
  return {
    enabledInput: createCheckboxControl(policy.enabled),
    examUrlInput: createElement("input", { type: "text", class: "form-control", value: policy.examUrl }),
    allowedOriginsInput,
    intervalSelect,
    switchIntervalInput: createElement("input", { type: "number", class: "form-control", min: "1", max: "60", value: String(policy.switchInterval ?? 2) }),
    switchCountInput: createElement("input", { type: "number", class: "form-control", min: "1", max: "30", value: String(policy.switchCount ?? 3) }),
    examNoticeInput,
    collectDeviceInput: createCheckboxControl(policy.features?.collectDevice),
    vmCheckInput: createCheckboxControl(policy.features?.vmCheck),
    blockVmInput: createCheckboxControl(policy.features?.blockSuspectedVM),
    aiDetectInput: createCheckboxControl(policy.features?.aiDetect !== false),
    screenSwitchInput: createCheckboxControl(policy.features?.screenSwitchDetect),
    enrollmentTokenInput: createElement("input", { type: "text", class: "form-control", value: policy.enrollmentToken || "", placeholder: "留空表示不校验插件接入令牌" }),
    allowedUsernamesInput,
    ...createDetectionRuleControls(policy),
  };
}

function buildSettingsFormSections(controls) {
  return [
    createElement("div", { class: "settings-section" }, [
      createElement("h2", { class: "settings-section-title", text: "基本考试配置" }),
      buildCheckboxRow(controls.enabledInput, "开放考试平台（enabled）"),
      createElement("div", { class: "form-group", style: "margin-top:10px;" }, [createElement("label", { text: "考试平台入口地址（examUrl，支持 HTTP/HTTPS）" }), controls.examUrlInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "允许监控的附加源地址（allowedOrigins，每行一个 URL）" }), controls.allowedOriginsInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "考试须知（examNotice）" }), controls.examNoticeInput]),
    ]),
    createElement("div", { class: "settings-section" }, [
      createElement("h2", { class: "settings-section-title", text: "截屏与 AI 检测连拍策略" }),
      createElement("div", { class: "form-row" }, [
        createElement("div", { class: "form-group" }, [createElement("label", { text: "定时截图间隔" }), controls.intervalSelect]),
        createElement("div", { class: "form-group" }, [createElement("label", { text: "检测连拍间隔（1-60 秒，Rust 客户端由 AI 工具检测触发）" }), controls.switchIntervalInput]),
        createElement("div", { class: "form-group" }, [createElement("label", { text: "检测连拍张数（1-30 张）" }), controls.switchCountInput]),
      ]),
    ]),
    createElement("div", { class: "settings-section" }, [
      createElement("h2", { class: "settings-section-title", text: "防作弊与 AI 检测开关" }),
      buildCheckboxRow(controls.collectDeviceInput, "采集设备信息 (collectDevice)"),
      buildCheckboxRow(controls.vmCheckInput, "虚拟机检测 (vmCheck)"),
      buildCheckboxRow(controls.blockVmInput, "拦截疑似虚拟机 (blockSuspectedVM)"),
      buildCheckboxRow(controls.aiDetectInput, "AI 工具、Agent 与中转站/本地模型流量检测 + 防隐身反制 (aiDetect)"),
      buildCheckboxRow(controls.screenSwitchInput, "启用切屏检测 (screenSwitchDetect，CTF 竞赛建议保持关闭以避免切换工具误报)"),
    ]),
    buildDetectionRulesSection(controls),
    createElement("div", { class: "settings-section" }, [
      createElement("h2", { class: "settings-section-title", text: "安全接入与考生白名单" }),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "接入令牌（enrollmentToken）" }), controls.enrollmentTokenInput]),
      createElement("div", { class: "form-group" }, [createElement("label", { text: "考生白名单（allowedUsernames，每行一个）" }), controls.allowedUsernamesInput]),
    ]),
  ];
}

async function handleSettingsSubmit(submitEvent, controls, alertBox, saveBtn) {
  submitEvent.preventDefault();
  alertBox.setAttribute("hidden", "");
  saveBtn.disabled = true;
  try {
    const saved = await apiFetch("/admin/api/policy", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled: controls.enabledInput.checked,
        examUrl: controls.examUrlInput.value.trim(),
        allowedOrigins: splitListInput(controls.allowedOriginsInput.value),
        screenshotIntervalSeconds: Number(controls.intervalSelect.value),
        switchInterval: Number(controls.switchIntervalInput.value),
        switchCount: Number(controls.switchCountInput.value),
        examNotice: controls.examNoticeInput.value,
        features: {
          collectDevice: controls.collectDeviceInput.checked,
          vmCheck: controls.vmCheckInput.checked,
          blockSuspectedVM: controls.blockVmInput.checked,
          aiDetect: controls.aiDetectInput.checked,
          screenSwitchDetect: controls.screenSwitchInput.checked,
        },
        detectionRules: collectDetectionRulesPayload(controls),
        enrollmentToken: controls.enrollmentTokenInput.value,
        allowedUsernames: splitListInput(controls.allowedUsernamesInput.value),
      }),
    });
    if (saved?.policy?.rulesVersion) {
      controls.rulesVersionBadge.textContent = `当前规则版本 v${saved.policy.rulesVersion}`;
    }
    showAlertBox(alertBox, "alert-ok", "配置与自定义黑名单规则已保存，已对在线客户端热更新生效。（修改接入令牌后需重新下载插件）");
    showToast({ kind: "success", message: "比赛策略与黑名单规则已保存" });
  } catch (err) {
    showAlertBox(alertBox, "alert-error", err.message);
    showToast({ kind: "error", title: "保存失败", message: err.message });
  } finally {
    saveBtn.disabled = false;
  }
}

export async function renderSettings({ appEl, topbarEl, setActiveNav }) {
  topbarEl.hidden = false;
  setActiveNav("settings");
  startGlobalSync();
  appEl.replaceChildren();
  let data;
  try {
    data = await apiFetch("/admin/api/policy");
  } catch (err) {
    appEl.appendChild(createElement("div", { class: "alert alert-error", text: err.message }));
    return;
  }
  const alertBox = createElement("div", { class: "alert", hidden: "" });
  const controls = createSettingsControls(data.policy);
  const saveBtn = createElement("button", { type: "submit", class: "btn", text: "保存考试策略" });
  const form = createElement("form", { class: "card" }, [
    alertBox,
    ...buildSettingsFormSections(controls),
    createElement("div", { style: "margin-top:18px;" }, saveBtn),
  ]);
  form.addEventListener("submit", (evt) => handleSettingsSubmit(evt, controls, alertBox, saveBtn));
  appEl.append(
    createElement("div", { class: "page-header" }, [
      createElement("div", {}, [
        createElement("h1", { class: "page-title", text: "CTF 比赛监考策略配置" }),
        createElement("div", { class: "muted", text: "调整后实时下发至所有在线监考客户端 · 客户端校验和与数据清理请前往「清理与校验」" }),
      ]),
    ]),
    form
  );
}

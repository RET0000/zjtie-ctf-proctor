import { apiFetch, isCurrentAdmin } from "../api.js";
import { createElement, showAlertBox, showToast, splitListInput } from "../ui.js";
import { checkboxRow, createAdminActions, formField, pageHeader } from "./admin-forms.js";

const features = {
  collectDevice: "采集设备信息 (collectDevice)",
  vmCheck: "虚拟机检测 (vmCheck)",
  blockSuspectedVM: "拦截疑似虚拟机 (blockSuspectedVM)",
  aiDetect: "AI 工具、Agent 与中转站/本地模型流量检测 + 防隐身反制 (aiDetect)",
  screenSwitchDetect: "启用切屏检测 (screenSwitchDetect，CTF 竞赛建议保持关闭以避免切换工具误报)",
};

const ruleFields = {
  domains: ["自定义黑名单域名（domains）", "每行一个域名，如 my-ai-relay.com（与内置规则叠加生效）"],
  processes: ["自定义黑名单进程（processes）", "每行一个进程名，如 custom-agent.exe 或 todesk.exe"],
  cmdlines: ["自定义命令行特征（cmdlines）", "每行一个命令行特征关键词，如 --openai-proxy"],
  apiPaths: ["自定义 API 路径特征（apiPaths）", "每行一个 API 路径特征，如 /v2/chat/completions"],
  windowKeywords: ["自定义窗口标题关键词（windowKeywords）", "每行一个窗口标题关键词，如 远程协助"],
  remotePorts: ["自定义远控高危端口（remotePorts，1-65535）", "逗号分隔自定义远控端口，如 3389, 5900, 21116（内置已含向日葵/ToDesk/AnyDesk/RustDesk/TeamViewer/VNC/RDP）"],
};

function section(title, ...fields) {
  return createElement("div", { class: "settings-section" }, [
    createElement("h2", { class: "settings-section-title", text: title }), ...fields,
  ]);
}

function textarea(value, rows, placeholder, className = "form-control") {
  const input = createElement("textarea", { class: className, rows, placeholder });
  input.value = value;
  return input;
}

function buildDetectionRulesSection(rules, badge) {
  function ruleField(name) {
    const [label, placeholder] = ruleFields[name];
    const values = rules[name] || [];
    const control = name === "remotePorts"
      ? createElement("input", { type: "text", class: "form-control mono", value: values.join(", "), placeholder })
      : textarea(values.join("\n"), 3, placeholder, "form-control mono");
    return formField(name, label, control);
  }
  return createElement("div", { class: "settings-section" }, [
    createElement("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px;" }, [
      createElement("h2", { class: "settings-section-title", style: "margin:0;", text: "自定义 AI / 远控黑名单规则（实时热更新）" }),
      badge,
    ]),
    createElement("div", { class: "muted", style: "margin-bottom:10px;", text: "保存后在线客户端将在下一次心跳自动拉取并生效，无需重启；留空则使用客户端内置 AI + 向日葵/ToDesk/AnyDesk/RustDesk/TeamViewer/VNC/RDP 规则。" }),
    createElement("div", { class: "form-row" }, [ruleField("domains"), ruleField("processes")]),
    createElement("div", { class: "form-row" }, [ruleField("cmdlines"), ruleField("apiPaths")]),
    ruleField("windowKeywords"),
    ruleField("remotePorts"),
  ]);
}

function buildSettingsFormSections(policy, badge) {
  const interval = createElement("select", { class: "form-control" }, [5, 10, 15, 30, 60].map(seconds =>
    createElement("option", { value: seconds, text: `${seconds} 秒` })
  ));
  interval.value = String(policy.screenshotIntervalSeconds ?? 15);
  const flags = { aiDetect: true, ...policy.features };
  return [
    section("基本考试配置",
      checkboxRow("enabled", "开放考试平台（enabled）", policy.enabled),
      formField("examUrl", "考试平台入口地址（examUrl，支持 HTTP/HTTPS）",
        createElement("input", { type: "text", class: "form-control", value: policy.examUrl }), "margin-top:10px;"),
      formField("allowedOrigins", "允许监控的附加源地址（allowedOrigins，每行一个 URL）", textarea((policy.allowedOrigins || []).join("\n"), 3)),
      formField("examNotice", "考试须知（examNotice）", textarea(policy.examNotice || "", 4))
    ),
    section("截屏与 AI 检测连拍策略",
      createElement("div", { class: "form-row" }, [
        formField("screenshotIntervalSeconds", "定时截图间隔", interval),
        formField("switchInterval", "检测连拍间隔（1-60 秒，Rust 客户端由 AI 工具检测触发）",
          createElement("input", { type: "number", class: "form-control", min: 1, max: 60, value: policy.switchInterval ?? 2 })),
        formField("switchCount", "检测连拍张数（1-30 张）",
          createElement("input", { type: "number", class: "form-control", min: 1, max: 30, value: policy.switchCount ?? 3 })),
      ])
    ),
    section("防作弊与 AI 检测开关", ...Object.entries(features).map(([name, label]) => checkboxRow(name, label, flags[name]))),
    buildDetectionRulesSection(policy.detectionRules || {}, badge),
    section("安全接入与考生白名单",
      formField("enrollmentToken", "接入令牌（enrollmentToken）",
        createElement("input", { type: "text", class: "form-control", value: policy.enrollmentToken || "", placeholder: "留空表示不校验插件接入令牌" })),
      formField("allowedUsernames", "考生白名单（allowedUsernames，每行一个）", textarea((policy.allowedUsernames || []).join("\n"), 4, "每行一个考生账号，留空表示允许任意账号"))
    ),
  ];
}

function collectPolicy(fields) {
  return {
    enabled: fields.enabled.checked,
    examUrl: fields.examUrl.value.trim(),
    allowedOrigins: splitListInput(fields.allowedOrigins.value),
    screenshotIntervalSeconds: Number(fields.screenshotIntervalSeconds.value),
    switchInterval: Number(fields.switchInterval.value),
    switchCount: Number(fields.switchCount.value),
    examNotice: fields.examNotice.value,
    features: Object.fromEntries(Object.keys(features).map(key => [key, fields[key].checked])),
    detectionRules: Object.fromEntries(Object.keys(ruleFields).map(key => [key, splitListInput(fields[key].value)])),
    enrollmentToken: fields.enrollmentToken.value,
    allowedUsernames: splitListInput(fields.allowedUsernames.value),
  };
}

export async function renderSettings({ appEl, signal }) {
  const { policy } = await apiFetch("/admin/api/policy", { signal });
  if (signal.aborted) return;
  const alertBox = createElement("div", { class: "alert", role: "status", hidden: "" });
  if (!isCurrentAdmin()) {
    showAlertBox(alertBox, "alert-error", "当前账号为普通监考员，仅可查看比赛策略，修改策略与规则需要管理员权限。");
  }
  const badge = createElement("span", { class: "badge badge-info", text: `当前规则版本 v${policy.rulesVersion || 1}` });
  const form = createElement("form", { class: "card" }, [
    alertBox,
    ...buildSettingsFormSections(policy, badge),
    createElement("div", { style: "margin-top:18px;" }, createElement("button", { type: "submit", class: "btn", text: "保存考试策略" })),
  ]);
  const { write, syncControls } = createAdminActions(form, signal);
  syncControls();
  form.addEventListener("submit", event => {
    event.preventDefault();
    write("/admin/api/policy", {
      method: "PUT", body: collectPolicy(form.elements), alertBox, errorTitle: "保存失败",
      onSuccess: saved => {
        if (saved.policy?.rulesVersion) badge.textContent = `当前规则版本 v${saved.policy.rulesVersion}`;
        showAlertBox(alertBox, "alert-ok", "配置与自定义黑名单规则已保存。在线客户端将在下一次心跳时更新规则。修改接入令牌后需重新下载插件。");
        showToast({ kind: "success", message: "比赛策略与黑名单规则已保存" });
      },
    });
  });
  appEl.append(
    pageHeader("CTF 比赛监考策略配置", "调整后实时下发至所有在线监考客户端 · 客户端校验和与数据清理请前往「清理与校验」"),
    form
  );
}

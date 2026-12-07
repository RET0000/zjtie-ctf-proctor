"use strict";

const MAX_EVENTS = 2000;

const EVENT_NAMES = Object.freeze({
  start: "自动开始检测",
  end: "结束检测",
  tab_away: "切换到其他标签页",
  tab_back: "返回考试标签页",
  browser_blur: "窗口失去焦点",
  window_away: "切换到其他窗口",
  window_back: "考试窗口恢复焦点",
  page_blur: "页面失去焦点",
  page_focus: "页面恢复焦点",
  hidden: "页面被隐藏",
  visible: "页面恢复可见",
  fullscreen_exit: "退出页面全屏",
  fullscreen_enter: "进入页面全屏",
  window_fullscreen_exit: "退出窗口全屏",
  window_fullscreen_enter: "进入窗口全屏",
  minimized: "窗口最小化",
  navigation: "考试页面跳转或刷新",
  screen_start: "整屏共享已开启",
  screen_stop: "整屏共享已停止",
  screen_error: "屏幕采集异常",
  screenshot: "保存截图",
  identity: "绑定考试账号",
  vm_suspected: "检测到疑似虚拟机环境",
  screen_switch: "切屏",
  clipboard_blocked: "已阻止复制、剪切或粘贴",
  contextmenu_blocked: "已阻止右键菜单",
  drag_blocked: "已阻止拖放",
  shortcut_blocked: "已阻止受限快捷键",
  guard_start: "开启全屏考试模式",
  guard_resume: "恢复全屏作答",
  guard_end: "结束全屏考试模式",
});

const WARNING_TYPES = new Set([
  "tab_away",
  "browser_blur",
  "window_away",
  "hidden",
  "window_fullscreen_exit",
  "minimized",
  "screen_stop",
  "screen_error",
  "vm_suspected",
  "clipboard_blocked",
  "contextmenu_blocked",
  "drag_blocked",
  "shortcut_blocked",
]);

const SWITCH_SIGNAL_TYPES = new Set([
  "tab_away",
  "browser_blur",
  "window_away",
  "page_blur",
  "hidden",
  "minimized",
]);

const SWITCH_SIGNAL_LABELS = Object.freeze({
  tab_away: "切换标签页",
  browser_blur: "考试客户端失去焦点",
  window_away: "切换到其他窗口",
  page_blur: "考试页面失去焦点",
  hidden: "考试页面被隐藏",
  minimized: "考试窗口最小化",
});

function switchSignalLabel(type) {
  return SWITCH_SIGNAL_LABELS[type] || "页面焦点或窗口状态变化";
}

function normalizeDomains(input) {
  const list = (Array.isArray(input) ? input : String(input).split(/[\s,，;；]+/))
    .filter(Boolean)
    .map((raw) => {
      let item = String(raw).trim().toLowerCase();
      const wildcard = item.startsWith("*.");
      if (wildcard) item = item.slice(2);
      let parsed;
      try {
        parsed = new URL(item.includes("://") ? item : "https://" + item);
      } catch {
        throw new Error("域名格式不正确：" + raw);
      }
      if (
        !["http:", "https:"].includes(parsed.protocol) ||
        parsed.username ||
        parsed.password ||
        !parsed.hostname ||
        /[^a-z0-9.-]/.test(parsed.hostname) ||
        parsed.hostname.includes("..") ||
        parsed.hostname.split(".").some((part) => !part || part.startsWith("-") || part.endsWith("-"))
      ) {
        throw new Error(`不支持的域名：${raw}（填写域名、IPv4 或 HTTP/HTTPS 地址）`);
      }
      if (wildcard && (/^[\d.]+$/.test(parsed.hostname) || !parsed.hostname.includes("."))) {
        throw new Error("通配符只能用于域名，例如 *.example.com");
      }
      return (wildcard ? "*." : "") + parsed.hostname;
    });

  const unique = [...new Set(list)];
  if (!unique.length) throw new Error("请至少填写一个监控域名");
  if (unique.length > 30) throw new Error("最多配置 30 个域名");
  return unique;
}

function matchesUrl(urlStr, domains) {
  try {
    const parsed = new URL(urlStr);
    if (!["http:", "https:"].includes(parsed.protocol)) return false;
    return domains.some((d) =>
      d.startsWith("*.")
        ? parsed.hostname === d.slice(2) || parsed.hostname.endsWith("." + d.slice(2))
        : parsed.hostname === d
    );
  } catch {
    return false;
  }
}

function safeUrl(urlStr) {
  try {
    const parsed = new URL(urlStr);
    return (parsed.origin + parsed.pathname).slice(0, 600);
  } catch {
    return "";
  }
}

function normalizeServerUrl(urlStr) {
  const parsed = new URL(String(urlStr || "").trim());
  if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("服务器地址必须是 HTTP/HTTPS 地址，不能包含凭证、参数或片段");
  }
  return parsed.href.replace(/\/$/, "");
}

function normalizeWsUrl(urlStr) {
  const parsed = new URL(String(urlStr || "").trim());
  if (!["ws:", "wss:"].includes(parsed.protocol) || parsed.username || parsed.password) {
    throw new Error("WebSocket 地址必须是 WS/WSS 地址");
  }
  return parsed.href.replace(/\/$/, "");
}

function examNoticeText(notice) {
  const fallback = "请阅读考试须知并分享整个屏幕，开启共享后即可操作考试页面。";
  return String(
    notice === "请阅读考试须知，确认后可分享整个屏幕。" ? fallback : (notice ?? fallback)
  ).slice(0, 5000);
}

function configFromPolicy(policy, serverUrl, enrollmentToken = "") {
  if (!policy || !policy.enabled) {
    throw new Error("考试平台尚未开放");
  }
  const features = {
    collectDevice: true,
    vmCheck: true,
    blockSuspectedVM: false,
    ...(policy.features || {}),
  };
  const examParsed = new URL(policy.examUrl);
  if (!["https:", "http:"].includes(examParsed.protocol) || examParsed.username || examParsed.password) {
    throw new Error("考试地址无效");
  }
  const originHosts = (policy.allowedOrigins || []).map((o) => new URL(o).hostname);
  return {
    enabled: true,
    domains: normalizeDomains([examParsed.hostname, ...originHosts]),
    interval: [5, 10, 15, 30, 60].includes(Number(policy.screenshotIntervalSeconds))
      ? Number(policy.screenshotIntervalSeconds)
      : 15,
    examNotice: examNoticeText(policy.examNotice),
    features,
    serverUrl: normalizeServerUrl(serverUrl),
    serverToken: String(enrollmentToken || "").slice(0, 500),
    examUrl: examParsed.href,
  };
}

function isAuthPageUrl(urlStr) {
  return /\/(?:login|signin|sign-in|logout|signout|sign-out)(?:\.[a-z]+)?\/?$/i.test(safeUrl(urlStr));
}

module.exports = {
  MAX_EVENTS,
  EVENT_NAMES,
  WARNING_TYPES,
  SWITCH_SIGNAL_TYPES,
  switchSignalLabel,
  normalizeDomains,
  matchesUrl,
  safeUrl,
  normalizeServerUrl,
  normalizeWsUrl,
  examNoticeText,
  configFromPolicy,
  isAuthPageUrl,
};

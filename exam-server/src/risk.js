const FOCUS_EVENT_TYPES = new Set([
  "page_blur",
  "page_focus",
  "hidden",
  "visible",
  "tab_away",
  "tab_back",
  "window_away",
  "window_back",
  "browser_blur",
  "minimized",
  "screen_switch",
  "fullscreen_enter",
  "fullscreen_exit",
  "window_fullscreen_enter",
  "window_fullscreen_exit",
]);

const TEN_MINUTES_MS = 10 * 60 * 1000;

export function buildCrossUseSets(db) {
  const installRows = db
    .prepare(
      `SELECT installation_id
       FROM sessions
       WHERE installation_id IS NOT NULL AND installation_id != ''
       GROUP BY installation_id
       HAVING COUNT(DISTINCT username) > 1`
    )
    .all();

  const userRows = db
    .prepare(
      `SELECT username
       FROM sessions
       WHERE installation_id IS NOT NULL AND installation_id != ''
       GROUP BY username
       HAVING COUNT(DISTINCT installation_id) > 1`
    )
    .all();

  return {
    crossInstallations: new Set(installRows.map((r) => r.installation_id)),
    crossUsernames: new Set(userRows.map((r) => r.username)),
  };
}

export function computeRiskFlags({
  session,
  device,
  eventStats,
  lastScreenshotAt,
  publisherOnline,
  screenshotIntervalSeconds,
  crossUseSets,
  now = Date.now(),
}) {
  const risks = [];

  if (device && Array.isArray(device.displays)) {
    if (device.displays.length === 0) {
      risks.push({
        code: "empty_displays",
        level: "high",
        label: "显示器列表为空，疑似插件被篡改",
      });
    } else if (device.displays.length > 1) {
      risks.push({
        code: "multi_display",
        level: "medium",
        label: "检测到多显示器",
      });
    }
  }

  if (device?.webdriver === true) {
    risks.push({
      code: "webdriver",
      level: "high",
      label: "自动化浏览器",
    });
  }

  if (
    (session.installation_id && crossUseSets.crossInstallations.has(session.installation_id)) ||
    (session.username && crossUseSets.crossUsernames.has(session.username))
  ) {
    risks.push({
      code: "cross_device_or_account",
      level: "medium",
      label: "设备/账号交叉使用",
    });
  }

  if (
    !session.ended_at &&
    now - session.created_at > TEN_MINUTES_MS &&
    (eventStats?.focusCount ?? 0) === 0
  ) {
    risks.push({
      code: "no_focus_events",
      level: "medium",
      label: "长时间无焦点/切屏类事件，疑似插件被篡改",
    });
  }

  if ((eventStats?.screenStopCount ?? 0) > 0) {
    risks.push({
      code: "screen_stop",
      level: "medium",
      label: "屏幕共享曾中断",
    });
  }

  if (publisherOnline && lastScreenshotAt) {
    const thresholdMs = 3 * (screenshotIntervalSeconds || 15) * 1000;
    if (now - lastScreenshotAt > thresholdMs) {
      risks.push({
        code: "screenshot_stalled",
        level: "medium",
        label: "截图中断",
      });
    }
  }

  return risks;
}

export { FOCUS_EVENT_TYPES };

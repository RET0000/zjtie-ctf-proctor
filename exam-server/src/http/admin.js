import crypto from "node:crypto";
import path from "node:path";
import express from "express";
import { timingSafeEqualStr } from "../auth.js";
import { buildCrossUseSets, computeRiskFlags, FOCUS_EVENT_TYPES } from "../risk.js";
import { buildPluginFiles, DEFAULT_TEMPLATE_DIR, pluginZipBuffer } from "../plugin-builder.js";

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 60 * 1000;
const MAX_LOGIN_FAILS = 5;
const COOKIE_NAME = "exam_admin";

function parseCookies(header) {
  const map = new Map();
  if (!header) return map;
  for (const part of String(header).split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) map.set(key, decodeURIComponent(val));
  }
  return map;
}

function safeParseJson(str) {
  if (!str) return null;
  try {
    return JSON.parse(str);
  } catch {
    return null;
  }
}

function csvCell(value) {
  const str = String(value ?? "").replace(/\r?\n/g, " ");
  return `"${str.replace(/"/g, '""')}"`;
}

export function createAdminRouter({
  db,
  policyStore,
  wsHub,
  screenshotsDir,
  adminPassword,
  getWsPort,
  getHttpPort,
  getPublicHost,
  pluginTemplateDir = DEFAULT_TEMPLATE_DIR,
}) {
  const router = express.Router();
  const adminSessions = new Map(); // token -> { expiresAt }
  const loginFailures = new Map(); // ip -> number[]

  function cleanupExpired() {
    const now = Date.now();
    for (const [token, info] of adminSessions.entries()) {
      if (info.expiresAt <= now) adminSessions.delete(token);
    }
    for (const [ip, times] of loginFailures.entries()) {
      const fresh = times.filter((t) => now - t < LOGIN_WINDOW_MS);
      if (fresh.length === 0) loginFailures.delete(ip);
      else loginFailures.set(ip, fresh);
    }
  }

  function requireJson(req, res, next) {
    if (!req.is("application/json")) {
      res.status(415).json({ error: "请求体必须是 application/json" });
      return;
    }
    next();
  }

  function requireAuth(req, res, next) {
    cleanupExpired();
    const cookies = parseCookies(req.get("Cookie"));
    const token = cookies.get(COOKIE_NAME);
    const entry = token ? adminSessions.get(token) : null;
    if (!entry || entry.expiresAt <= Date.now()) {
      res.status(401).json({ error: "未登录或登录已过期" });
      return;
    }
    next();
  }

  router.post("/login", requireJson, (req, res) => {
    cleanupExpired();
    const ip = req.socket?.remoteAddress || req.ip || "unknown";
    const now = Date.now();
    const recentFails = (loginFailures.get(ip) || []).filter((t) => now - t < LOGIN_WINDOW_MS);

    if (recentFails.length >= MAX_LOGIN_FAILS) {
      res.status(429).json({ error: "登录失败次数过多，请 1 分钟后再试" });
      return;
    }

    const password = typeof req.body?.password === "string" ? req.body.password : "";
    if (!password || !timingSafeEqualStr(password, adminPassword)) {
      recentFails.push(now);
      loginFailures.set(ip, recentFails);
      res.status(401).json({ error: "管理密码错误" });
      return;
    }

    loginFailures.delete(ip);
    const token = crypto.randomBytes(32).toString("base64url");
    adminSessions.set(token, { expiresAt: now + SESSION_TTL_MS });

    res.setHeader(
      "Set-Cookie",
      `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
    );
    res.json({ ok: true });
  });

  router.post("/logout", requireJson, (req, res) => {
    const cookies = parseCookies(req.get("Cookie"));
    const token = cookies.get(COOKIE_NAME);
    if (token) adminSessions.delete(token);
    res.setHeader(
      "Set-Cookie",
      `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`
    );
    res.json({ ok: true });
  });

  router.get("/meta", requireAuth, (_req, res) => {
    const pub = getPublicHost ? getPublicHost() : { address: "127.0.0.1", iface: null, kind: "loopback" };
    res.json({
      wsPort: getWsPort(),
      httpPort: getHttpPort ? getHttpPort() : 8787,
      publicHost: pub.address,
      publicIface: pub.iface,
      publicKind: pub.kind,
    });
  });

  router.get("/policy", requireAuth, (_req, res) => {
    res.json({ policy: policyStore.getAll() });
  });

  router.put("/policy", requireAuth, requireJson, (req, res) => {
    try {
      const updated = policyStore.update(req.body);
      res.json({ policy: updated });
    } catch (err) {
      res.status(400).json({ error: err.message || "保存配置失败" });
    }
  });

  const listSessionsStmt = db.prepare(`
    SELECT id, username, fingerprint, installation_id, device_json, client_ip, created_at, ended_at, last_event_at
    FROM sessions
    ORDER BY created_at DESC
  `);

  const focusListSql = [...FOCUS_EVENT_TYPES].map((t) => `'${t}'`).join(",");
  const eventStatsStmt = db.prepare(`
    SELECT
      session_id,
      COUNT(*) AS total_count,
      SUM(CASE WHEN level = 'warning' THEN 1 ELSE 0 END) AS warning_count,
      SUM(CASE WHEN type = 'screen_switch' THEN 1 ELSE 0 END) AS switch_count,
      SUM(CASE WHEN type = 'screen_stop' THEN 1 ELSE 0 END) AS screen_stop_count,
      SUM(CASE WHEN type IN (${focusListSql}) THEN 1 ELSE 0 END) AS focus_count
    FROM events
    GROUP BY session_id
  `);

  const latestShotsStmt = db.prepare(`
    SELECT s1.session_id, s1.seq, s1.captured_at, s1.received_at, s1.bytes
    FROM screenshots s1
    INNER JOIN (
      SELECT session_id, MAX(seq) AS max_seq
      FROM screenshots
      GROUP BY session_id
    ) s2 ON s1.session_id = s2.session_id AND s1.seq = s2.max_seq
  `);

  router.get("/sessions", requireAuth, (_req, res) => {
    const policy = policyStore.getAll();
    const sessions = listSessionsStmt.all();
    const crossUseSets = buildCrossUseSets(db);

    const statsMap = new Map();
    for (const row of eventStatsStmt.all()) {
      statsMap.set(row.session_id, {
        totalCount: Number(row.total_count) || 0,
        warningCount: Number(row.warning_count) || 0,
        switchCount: Number(row.switch_count) || 0,
        screenStopCount: Number(row.screen_stop_count) || 0,
        focusCount: Number(row.focus_count) || 0,
      });
    }

    const latestShotMap = new Map();
    for (const row of latestShotsStmt.all()) {
      latestShotMap.set(row.session_id, {
        seq: row.seq,
        capturedAt: row.captured_at,
        receivedAt: row.received_at,
        bytes: row.bytes,
      });
    }

    const items = sessions.map((s) => {
      const device = safeParseJson(s.device_json);
      const stats = statsMap.get(s.id) || {
        totalCount: 0,
        warningCount: 0,
        switchCount: 0,
        screenStopCount: 0,
        focusCount: 0,
      };
      const lastShot = latestShotMap.get(s.id) || null;
      const pub = wsHub.getPublisherStatus(s.id);
      const lastScreenshotAt = lastShot ? lastShot.receivedAt || lastShot.capturedAt : null;

      const risks = computeRiskFlags({
        session: s,
        device,
        eventStats: stats,
        lastScreenshotAt,
        publisherOnline: pub.online,
        screenshotIntervalSeconds: policy.screenshotIntervalSeconds,
        crossUseSets,
      });

      const status = s.ended_at ? "ended" : pub.online ? "online" : "offline";

      return {
        id: s.id,
        username: s.username,
        fingerprint: s.fingerprint,
        installationId: s.installation_id,
        clientIp: s.client_ip,
        createdAt: s.created_at,
        endedAt: s.ended_at,
        lastEventAt: s.last_event_at,
        status,
        online: pub.online,
        lastHeartbeat: pub.lastHeartbeat,
        warningCount: stats.warningCount,
        switchCount: stats.switchCount,
        eventCount: stats.totalCount,
        lastScreenshot: lastShot,
        risks,
      };
    });

    res.json({ sessions: items });
  });

  const getSessionDetailStmt = db.prepare(`
    SELECT id, username, fingerprint, installation_id, device_json, client_ip, created_at, ended_at, last_event_at
    FROM sessions
    WHERE id = ?
  `);

  const getSessionEventsStmt = db.prepare(`
    SELECT id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
    FROM events
    WHERE session_id = ?
    ORDER BY at ASC, rowid ASC
  `);

  const getSessionShotsStmt = db.prepare(`
    SELECT seq, event_id, burst_index, captured_at, url, file, bytes, received_at
    FROM screenshots
    WHERE session_id = ?
    ORDER BY seq ASC
  `);

  router.get("/sessions/:id", requireAuth, (req, res) => {
    const s = getSessionDetailStmt.get(req.params.id);
    if (!s) {
      res.status(404).json({ error: "会话不存在" });
      return;
    }

    const policy = policyStore.getAll();
    const device = safeParseJson(s.device_json);
    const events = getSessionEventsStmt.all(s.id);
    const screenshots = getSessionShotsStmt.all(s.id);
    const pub = wsHub.getPublisherStatus(s.id);
    const crossUseSets = buildCrossUseSets(db);

    let warningCount = 0;
    let switchCount = 0;
    let screenStopCount = 0;
    let focusCount = 0;
    for (const evt of events) {
      if (evt.level === "warning") warningCount++;
      if (evt.type === "screen_switch") switchCount++;
      if (evt.type === "screen_stop") screenStopCount++;
      if (FOCUS_EVENT_TYPES.has(evt.type)) focusCount++;
    }

    const lastShot = screenshots.length ? screenshots[screenshots.length - 1] : null;
    const lastScreenshotAt = lastShot ? lastShot.received_at || lastShot.captured_at : null;

    const risks = computeRiskFlags({
      session: s,
      device,
      eventStats: { warningCount, switchCount, screenStopCount, focusCount },
      lastScreenshotAt,
      publisherOnline: pub.online,
      screenshotIntervalSeconds: policy.screenshotIntervalSeconds,
      crossUseSets,
    });

    res.json({
      session: {
        id: s.id,
        username: s.username,
        fingerprint: s.fingerprint,
        installationId: s.installation_id,
        clientIp: s.client_ip,
        createdAt: s.created_at,
        endedAt: s.ended_at,
        lastEventAt: s.last_event_at,
        status: s.ended_at ? "ended" : pub.online ? "online" : "offline",
        online: pub.online,
        lastHeartbeat: pub.lastHeartbeat,
        device,
        warningCount,
        switchCount,
        risks,
      },
      events: events.map((e) => ({
        id: e.id,
        localSessionId: e.local_session_id,
        at: e.at,
        type: e.type,
        name: e.name,
        level: e.level,
        detail: e.detail,
        url: e.url,
        tabId: e.tab_id,
        receivedAt: e.received_at,
      })),
      screenshots: screenshots.map((sc) => ({
        seq: sc.seq,
        eventId: sc.event_id,
        burstIndex: sc.burst_index,
        capturedAt: sc.captured_at,
        url: sc.url,
        bytes: sc.bytes,
        receivedAt: sc.received_at,
      })),
    });
  });

  const getShotStmt = db.prepare(`
    SELECT file FROM screenshots WHERE session_id = ? AND seq = ?
  `);

  router.get("/sessions/:id/screenshots/:seq", requireAuth, (req, res) => {
    const seq = Number(req.params.seq);
    if (!Number.isInteger(seq) || seq < 0) {
      res.status(400).json({ error: "截图序号无效" });
      return;
    }
    const row = getShotStmt.get(req.params.id, seq);
    if (!row) {
      res.status(404).json({ error: "截图不存在" });
      return;
    }
    const fullPath = path.resolve(screenshotsDir, row.file);
    const rootResolved = path.resolve(screenshotsDir);
    if (!fullPath.startsWith(rootResolved + path.sep)) {
      res.status(403).json({ error: "路径无效" });
      return;
    }
    res.type("image/jpeg");
    res.sendFile(fullPath, (err) => {
      if (err && !res.headersSent) {
        res.status(404).json({ error: "截图文件不存在" });
      }
    });
  });

  router.post("/sessions/:id/viewer-ticket", requireAuth, requireJson, (req, res) => {
    const s = getSessionDetailStmt.get(req.params.id);
    if (!s) {
      res.status(404).json({ error: "会话不存在" });
      return;
    }
    const ticket = wsHub.issueViewerTicket(s.id);
    res.json({ ticket });
  });

  router.get("/sessions/:id/events.csv", requireAuth, (req, res) => {
    const s = getSessionDetailStmt.get(req.params.id);
    if (!s) {
      res.status(404).json({ error: "会话不存在" });
      return;
    }
    const events = getSessionEventsStmt.all(s.id);
    const header = ["事件ID", "发生时间", "类型", "名称", "级别", "详情", "页面URL", "标签页ID"];
    const lines = [header.map(csvCell).join(",")];
    for (const evt of events) {
      const timeStr = new Date(evt.at).toISOString();
      lines.push(
        [
          evt.id,
          timeStr,
          evt.type,
          evt.name || "",
          evt.level,
          evt.detail || "",
          evt.url || "",
          evt.tab_id ?? "",
        ]
          .map(csvCell)
          .join(",")
      );
    }

    const csvContent = "\uFEFF" + lines.join("\r\n") + "\r\n";
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="events-${encodeURIComponent(s.id)}.csv"`
    );
    res.send(csvContent);
  });

  router.get("/plugin.zip", requireAuth, (_req, res) => {
    try {
      const host = getPublicHost ? getPublicHost().address : "127.0.0.1";
      const httpPort = getHttpPort ? getHttpPort() : 8787;
      const wsPort = getWsPort();
      const enrollmentToken = policyStore.getAll().enrollmentToken || "";

      const { files } = buildPluginFiles({
        templateDir: pluginTemplateDir,
        host,
        httpPort,
        wsPort,
        enrollmentToken,
      });
      const buf = pluginZipBuffer(files);
      const asciiHost = host.replace(/[^A-Za-z0-9._-]/g, "_");
      const utf8Name = encodeURIComponent(`浙江经济职业技术学院-${host}.zip`);

      res.setHeader("Content-Type", "application/zip");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="zjtie-plugin-${asciiHost}.zip"; filename*=UTF-8''${utf8Name}`
      );
      res.send(buf);
    } catch (err) {
      res.status(500).json({ error: err.message || "生成匹配插件失败" });
    }
  });

  return router;
}

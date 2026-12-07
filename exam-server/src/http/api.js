import crypto from "node:crypto";
import express from "express";
import { hashToken, timingSafeEqualStr, verifyBearerToken } from "../auth.js";

const VALID_LEVELS = new Set(["warning", "info"]);

function sanitizeString(value, maxLen) {
  if (value === undefined || value === null) return "";
  return String(value).slice(0, maxLen);
}

export function createApiRouter({ db, policyStore }) {
  const router = express.Router();

  router.use((req, res, next) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
  });

  router.get("/policy", (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.json({ policy: policyStore.getPluginPolicy() });
  });

  const insertSessionStmt = db.prepare(`
    INSERT INTO sessions (
      id, token_hash, username, fingerprint, installation_id, device_json, client_ip, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  router.post("/monitor/sessions", (req, res) => {
    const policy = policyStore.getAll();

    if (policy.enrollmentToken) {
      const auth = req.get("Authorization") || "";
      const provided = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      if (!provided || !timingSafeEqualStr(provided, policy.enrollmentToken)) {
        res.status(401).json({ error: "接入令牌无效" });
        return;
      }
    }

    const body = req.body && typeof req.body === "object" ? req.body : {};
    const username = typeof body.username === "string" ? body.username.trim() : "";
    if (!username || username.length > 120 || /[\x00-\x1f\x7f]/.test(username)) {
      res.status(400).json({ error: "考生账号格式无效" });
      return;
    }

    if (policy.allowedUsernames.length > 0 && !policy.allowedUsernames.includes(username)) {
      res.status(403).json({ error: "考生账号不在名单中" });
      return;
    }

    const sessionId = crypto.randomBytes(16).toString("base64url");
    const token = crypto.randomBytes(32).toString("base64url");
    const tokenHash = hashToken(token);

    const fingerprint = sanitizeString(body.fingerprint, 128);
    const installationId = sanitizeString(body.installationId, 128);
    let deviceJson = "{}";
    if (body.device && typeof body.device === "object") {
      try {
        deviceJson = JSON.stringify(body.device).slice(0, 32768);
      } catch {
        deviceJson = "{}";
      }
    }
    const clientIp = sanitizeString(req.socket?.remoteAddress || req.ip || "", 64);
    const now = Date.now();

    insertSessionStmt.run(
      sessionId,
      tokenHash,
      username,
      fingerprint,
      installationId,
      deviceJson,
      clientIp,
      now
    );

    res.status(200).json({ sessionId, token });
  });

  const getSessionStmt = db.prepare(`SELECT id, token_hash, ended_at FROM sessions WHERE id = ?`);
  const insertEventStmt = db.prepare(`
    INSERT OR IGNORE INTO events (
      id, session_id, local_session_id, at, type, name, level, detail, url, tab_id, received_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const updateLastEventStmt = db.prepare(`UPDATE sessions SET last_event_at = ? WHERE id = ?`);
  const endSessionStmt = db.prepare(`UPDATE sessions SET ended_at = COALESCE(ended_at, ?) WHERE id = ?`);

  const insertEventsBatch = (sessionId, events) => {
    const acknowledged = [];
    const now = Date.now();
    let insertedCount = 0;

    db.exec("BEGIN IMMEDIATE;");
    try {
      for (const evt of events) {
        if (!evt || typeof evt !== "object") continue;
        const id = typeof evt.id === "string" ? evt.id.trim() : "";
        if (!id || id.length > 100) continue;

        acknowledged.push(id);

        const at = Number.isFinite(Number(evt.at)) ? Math.round(Number(evt.at)) : now;
        const type = sanitizeString(evt.type || "unknown", 50).trim() || "unknown";
        const name = evt.name !== undefined && evt.name !== null ? sanitizeString(evt.name, 100) : type;
        const level = VALID_LEVELS.has(evt.level) ? evt.level : "info";
        const detail = sanitizeString(evt.detail, 800);
        const url = sanitizeString(evt.url, 600);
        const localSessionId = sanitizeString(evt.sessionId, 100);
        const tabId = Number.isInteger(Number(evt.tabId)) ? Number(evt.tabId) : null;

        const info = insertEventStmt.run(
          id,
          sessionId,
          localSessionId,
          at,
          type,
          name,
          level,
          detail,
          url,
          tabId,
          now
        );
        if (info.changes > 0) {
          insertedCount++;
        }
      }

      if (insertedCount > 0) {
        updateLastEventStmt.run(now, sessionId);
      }
      db.exec("COMMIT;");
    } catch (err) {
      db.exec("ROLLBACK;");
      throw err;
    }

    return acknowledged;
  };

  router.post("/sessions/:id/events", (req, res) => {
    const session = getSessionStmt.get(req.params.id);
    if (!session) {
      res.status(401).json({ error: "会话不存在或认证失败" });
      return;
    }
    if (!verifyBearerToken(req.get("Authorization"), session.token_hash)) {
      res.status(401).json({ error: "会话令牌无效" });
      return;
    }

    const events = Array.isArray(req.body?.events) ? req.body.events.slice(0, 100) : [];
    const acknowledged = insertEventsBatch(session.id, events);
    res.json({ acknowledged });
  });

  router.post("/sessions/:id/end", (req, res) => {
    const session = getSessionStmt.get(req.params.id);
    if (!session) {
      res.status(401).json({ error: "会话不存在或认证失败" });
      return;
    }
    if (!verifyBearerToken(req.get("Authorization"), session.token_hash)) {
      res.status(401).json({ error: "会话令牌无效" });
      return;
    }

    endSessionStmt.run(Date.now(), session.id);
    res.json({ ok: true });
  });

  return router;
}

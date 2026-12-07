import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { WebSocketServer } from "ws";
import { verifyBearerToken } from "./auth.js";

const AUTH_TIMEOUT_MS = 10_000;
const PING_INTERVAL_MS = 30_000;
const VIEWER_TICKET_TTL_MS = 60_000;
const MAX_SCREENSHOT_BYTES = 4 * 1024 * 1024;
const VALID_INTERVALS = new Set([5, 10, 15, 30, 60]);

function sendJson(ws, payload) {
  if (ws.readyState === ws.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

function clampInt(value, min, max, fallback) {
  const num = Number(value);
  return Number.isInteger(num) && num >= min && num <= max ? num : fallback;
}

function buildCapturePolicy(policyStore) {
  const policy = policyStore.getAll();
  return {
    type: "capture_policy",
    interval: VALID_INTERVALS.has(policy.screenshotIntervalSeconds)
      ? policy.screenshotIntervalSeconds
      : 15,
    switchInterval: clampInt(policy.switchInterval, 1, 60, 2),
    switchCount: clampInt(policy.switchCount, 1, 30, 3),
  };
}

function safeSessionId(id) {
  return typeof id === "string" && /^[A-Za-z0-9_-]{8,100}$/.test(id);
}

export function createWsHub({ db, policyStore, screenshotsDir, host, port }) {
  const publishers = new Map(); // sessionId -> { ws, connectedAt, lastHeartbeat, pendingShot }
  const viewers = new Map(); // viewerId -> { ws, sessionId }
  const viewerTickets = new Map(); // ticket -> { sessionId, expiresAt }

  const getSessionStmt = db.prepare(`SELECT id, token_hash, ended_at FROM sessions WHERE id = ?`);
  const insertShotStmt = db.prepare(`
    INSERT OR REPLACE INTO screenshots (
      session_id, seq, event_id, burst_index, captured_at, url, file, bytes, received_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const wss = new WebSocketServer({
    host,
    port,
    maxPayload: 5 * 1024 * 1024,
  });

  function getViewersForSession(sessionId) {
    const list = [];
    for (const [viewerId, entry] of viewers.entries()) {
      if (entry.sessionId === sessionId) {
        list.push([viewerId, entry]);
      }
    }
    return list;
  }

  function handleScreenshotFrame(pubEntry, sessionId, data) {
    const pending = pubEntry.pendingShot;
    pubEntry.pendingShot = null;

    if (!pending) {
      return;
    }

    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (buf.length !== pending.bytes) {
      sendJson(pubEntry.ws, {
        type: "screenshot_error",
        seq: pending.seq,
        error: `截图字节数不匹配：期望 ${pending.bytes}，实际 ${buf.length}`,
      });
      return;
    }

    if (buf.length < 2 || buf[0] !== 0xff || buf[1] !== 0xd8) {
      sendJson(pubEntry.ws, {
        type: "screenshot_error",
        seq: pending.seq,
        error: "截图不是有效的 JPEG 数据",
      });
      return;
    }

    const sessionDir = path.join(screenshotsDir, sessionId);
    fs.mkdirSync(sessionDir, { recursive: true });
    const fileName = `${String(pending.seq).padStart(6, "0")}.jpg`;
    const filePath = path.join(sessionDir, fileName);
    const relPath = path.posix.join(sessionId, fileName);

    fs.writeFileSync(filePath, buf);
    insertShotStmt.run(
      sessionId,
      pending.seq,
      pending.eventId,
      pending.burstIndex,
      pending.capturedAt,
      pending.url,
      relPath,
      buf.length,
      Date.now()
    );

    sendJson(pubEntry.ws, {
      type: "screenshot_ack",
      seq: pending.seq,
    });
  }

  function handlePublisherJson(pubEntry, sessionId, msg) {
    if (pubEntry.pendingShot) {
      const lostSeq = pubEntry.pendingShot.seq;
      pubEntry.pendingShot = null;
      sendJson(pubEntry.ws, {
        type: "screenshot_error",
        seq: lostSeq,
        error: "未收到截图二进制帧",
      });
    }

    switch (msg.type) {
      case "heartbeat": {
        pubEntry.lastHeartbeat = Date.now();
        sendJson(pubEntry.ws, buildCapturePolicy(policyStore));
        break;
      }
      case "screenshot_start": {
        const seq = Number(msg.seq);
        const bytes = Number(msg.bytes);
        const mime = msg.mime;

        if (!Number.isInteger(seq) || seq < 0) {
          sendJson(pubEntry.ws, { type: "screenshot_error", seq: msg.seq, error: "截图序号无效" });
          return;
        }
        if (mime !== "image/jpeg") {
          sendJson(pubEntry.ws, { type: "screenshot_error", seq, error: "仅支持 image/jpeg 格式" });
          return;
        }
        if (!Number.isInteger(bytes) || bytes < 1 || bytes > MAX_SCREENSHOT_BYTES) {
          sendJson(pubEntry.ws, { type: "screenshot_error", seq, error: "截图大小超出限制" });
          return;
        }

        pubEntry.pendingShot = {
          seq,
          bytes,
          url: typeof msg.url === "string" ? msg.url.slice(0, 600) : "",
          capturedAt: Number.isFinite(Number(msg.capturedAt)) ? Math.round(Number(msg.capturedAt)) : Date.now(),
          eventId: typeof msg.eventId === "string" ? msg.eventId.slice(0, 100) : null,
          burstIndex: Number.isInteger(Number(msg.burstIndex)) ? Number(msg.burstIndex) : null,
        };
        break;
      }
      case "offer":
      case "ice": {
        const target = viewers.get(msg.viewerId);
        if (target && target.sessionId === sessionId) {
          sendJson(target.ws, msg);
        }
        break;
      }
      default:
        break;
    }
  }

  function handleViewerJson(viewerId, viewerEntry, msg) {
    if (msg.type === "answer" || msg.type === "ice") {
      const pub = publishers.get(viewerEntry.sessionId);
      if (pub) {
        sendJson(pub.ws, { ...msg, viewerId });
      }
    }
  }

  wss.on("connection", (ws) => {
    ws.isAlive = true;
    ws.on("pong", () => {
      ws.isAlive = true;
    });

    let authRole = null;
    let boundId = null; // sessionId for publisher, viewerId for viewer

    const authTimer = setTimeout(() => {
      if (!authRole) {
        try {
          sendJson(ws, { type: "error", error: "认证超时" });
        } finally {
          ws.close(4001, "auth timeout");
        }
      }
    }, AUTH_TIMEOUT_MS);

    ws.on("message", (data, isBinary) => {
      if (!authRole) {
        if (isBinary) {
          ws.close(4002, "expected auth json");
          return;
        }
        let msg;
        try {
          msg = JSON.parse(data.toString("utf8"));
        } catch {
          sendJson(ws, { type: "error", error: "认证消息格式无效" });
          ws.close(4002, "invalid json");
          return;
        }

        if (!msg || msg.type !== "auth") {
          sendJson(ws, { type: "error", error: "请先发送认证消息" });
          ws.close(4002, "auth required");
          return;
        }

        if (msg.role === "publisher") {
          const sessionId = msg.sessionId;
          const token = typeof msg.token === "string" ? msg.token : "";
          if (!safeSessionId(sessionId)) {
            sendJson(ws, { type: "error", error: "会话编号无效" });
            ws.close(4003, "invalid session");
            return;
          }
          const session = getSessionStmt.get(sessionId);
          if (!session || session.ended_at || !verifyBearerToken(`Bearer ${token}`, session.token_hash)) {
            sendJson(ws, { type: "error", error: "推流认证失败或会话已结束" });
            ws.close(4003, "unauthorized");
            return;
          }

          clearTimeout(authTimer);
          const existing = publishers.get(sessionId);
          if (existing && existing.ws !== ws) {
            try {
              existing.ws.close(4000, "replaced");
            } catch {
              // ignore
            }
          }

          const now = Date.now();
          const pubEntry = {
            ws,
            connectedAt: now,
            lastHeartbeat: now,
            pendingShot: null,
          };
          publishers.set(sessionId, pubEntry);
          authRole = "publisher";
          boundId = sessionId;

          sendJson(ws, { type: "auth_ok" });
          sendJson(ws, buildCapturePolicy(policyStore));

          for (const [viewerId, viewerEntry] of getViewersForSession(sessionId)) {
            sendJson(viewerEntry.ws, { type: "publisher_online" });
            sendJson(ws, { type: "viewer_ready", viewerId });
          }
          return;
        }

        if (msg.role === "viewer") {
          const sessionId = msg.sessionId;
          const ticket = typeof msg.ticket === "string" ? msg.ticket : "";
          const ticketInfo = viewerTickets.get(ticket);
          viewerTickets.delete(ticket);

          if (
            !ticketInfo ||
            ticketInfo.sessionId !== sessionId ||
            ticketInfo.expiresAt < Date.now()
          ) {
            sendJson(ws, { type: "error", error: "观看票据无效或已过期" });
            ws.close(4003, "invalid ticket");
            return;
          }

          clearTimeout(authTimer);
          const viewerId = crypto.randomBytes(12).toString("base64url");
          const viewerEntry = { ws, sessionId };
          viewers.set(viewerId, viewerEntry);
          authRole = "viewer";
          boundId = viewerId;

          sendJson(ws, { type: "auth_ok", viewerId });
          const pub = publishers.get(sessionId);
          if (pub) {
            sendJson(pub.ws, { type: "viewer_ready", viewerId });
          } else {
            sendJson(ws, { type: "publisher_offline" });
          }
          return;
        }

        sendJson(ws, { type: "error", error: "未知角色" });
        ws.close(4003, "invalid role");
        return;
      }

      if (authRole === "publisher") {
        const pubEntry = publishers.get(boundId);
        if (!pubEntry || pubEntry.ws !== ws) return;

        if (isBinary) {
          handleScreenshotFrame(pubEntry, boundId, data);
          return;
        }

        let msg;
        try {
          msg = JSON.parse(data.toString("utf8"));
        } catch {
          return;
        }
        if (msg && typeof msg === "object") {
          handlePublisherJson(pubEntry, boundId, msg);
        }
        return;
      }

      if (authRole === "viewer") {
        if (isBinary) return;
        const viewerEntry = viewers.get(boundId);
        if (!viewerEntry || viewerEntry.ws !== ws) return;

        let msg;
        try {
          msg = JSON.parse(data.toString("utf8"));
        } catch {
          return;
        }
        if (msg && typeof msg === "object") {
          handleViewerJson(boundId, viewerEntry, msg);
        }
      }
    });

    ws.on("close", () => {
      clearTimeout(authTimer);
      if (authRole === "publisher" && boundId) {
        const current = publishers.get(boundId);
        if (current && current.ws === ws) {
          publishers.delete(boundId);
          for (const [, viewerEntry] of getViewersForSession(boundId)) {
            sendJson(viewerEntry.ws, { type: "publisher_offline" });
          }
        }
      } else if (authRole === "viewer" && boundId) {
        const viewerEntry = viewers.get(boundId);
        if (viewerEntry && viewerEntry.ws === ws) {
          viewers.delete(boundId);
          const pub = publishers.get(viewerEntry.sessionId);
          if (pub) {
            sendJson(pub.ws, { type: "viewer_left", viewerId: boundId });
          }
        }
      }
    });
  });

  const pingTimer = setInterval(() => {
    const now = Date.now();
    for (const [ticket, info] of viewerTickets.entries()) {
      if (info.expiresAt < now) {
        viewerTickets.delete(ticket);
      }
    }

    for (const ws of wss.clients) {
      if (ws.isAlive === false) {
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
  }, PING_INTERVAL_MS);

  return {
    wss,
    getPublisherStatus(sessionId) {
      const entry = publishers.get(sessionId);
      if (!entry) return { online: false, lastHeartbeat: null };
      return { online: true, lastHeartbeat: entry.lastHeartbeat };
    },
    issueViewerTicket(sessionId) {
      const ticket = crypto.randomBytes(24).toString("base64url");
      viewerTickets.set(ticket, {
        sessionId,
        expiresAt: Date.now() + VIEWER_TICKET_TTL_MS,
      });
      return ticket;
    },
    close() {
      clearInterval(pingTimer);
      for (const ws of wss.clients) {
        ws.terminate();
      }
      return new Promise((resolve) => wss.close(() => resolve()));
    },
  };
}

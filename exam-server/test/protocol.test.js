import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import WebSocket from "ws";
import { createServer } from "../src/server.js";

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "exam-proctor-test-"));
}

function createMessageQueue(ws) {
  const queue = [];
  const waiters = [];

  ws.on("message", (data, isBinary) => {
    const item = isBinary ? data : JSON.parse(data.toString("utf8"));
    if (waiters.length > 0) {
      const resolve = waiters.shift();
      resolve(item);
    } else {
      queue.push(item);
    }
  });

  return {
    next(timeoutMs = 5000) {
      if (queue.length > 0) {
        return Promise.resolve(queue.shift());
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const idx = waiters.indexOf(onMsg);
          if (idx !== -1) waiters.splice(idx, 1);
          reject(new Error("Timed out waiting for WS message"));
        }, timeoutMs);
        function onMsg(msg) {
          clearTimeout(timer);
          resolve(msg);
        }
        waiters.push(onMsg);
      });
    },
  };
}

async function connectWs(url) {
  const ws = new WebSocket(url);
  const mq = createMessageQueue(ws);
  await new Promise((resolve, reject) => {
    ws.once("open", resolve);
    ws.once("error", reject);
  });
  return { ws, mq };
}

test("监考服务端完整协议与管理后台测试", async (t) => {
  const dataDir = makeTempDir();
  const adminPassword = "TestPass1234";
  const srv = await createServer({
    dataDir,
    httpPort: 0,
    wsPort: 0,
    host: "127.0.0.1",
    adminPassword,
  });

  t.after(async () => {
    await srv.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  const baseHttp = `http://127.0.0.1:${srv.httpPort}`;
  const baseWs = `ws://127.0.0.1:${srv.wsPort}`;

  // 1. GET /api/policy
  const policyRes = await fetch(`${baseHttp}/api/policy`);
  assert.equal(policyRes.status, 200);
  assert.equal(policyRes.headers.get("cache-control"), "no-store");
  assert.equal(policyRes.headers.get("access-control-allow-origin"), "*");
  const policyJson = await policyRes.json();
  assert.equal(typeof policyJson.policy.enabled, "boolean");
  assert.equal(typeof policyJson.policy.examUrl, "string");
  assert.ok(Array.isArray(policyJson.policy.allowedOrigins));
  assert.equal(typeof policyJson.policy.screenshotIntervalSeconds, "number");
  assert.equal(typeof policyJson.policy.examNotice, "string");
  assert.equal(typeof policyJson.policy.features.collectDevice, "boolean");
  assert.equal(policyJson.policy.enrollmentToken, undefined);
  assert.equal(policyJson.policy.allowedUsernames, undefined);

  // 2. POST /api/monitor/sessions
  const sessRes = await fetch(`${baseHttp}/api/monitor/sessions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: "stu001",
      fingerprint: "fp-abc",
      installationId: "inst-111",
      device: {
        platform: "Win32",
        displays: [], // 模拟被篡改的空显示器列表
        webdriver: false,
      },
    }),
  });
  assert.equal(sessRes.status, 200);
  const sessJson = await sessRes.json();
  assert.match(sessJson.sessionId, /^[A-Za-z0-9_-]{8,100}$/);
  assert.ok(typeof sessJson.token === "string" && sessJson.token.length >= 16);

  // 3. 事件上传、ack、重复事件 ack、token 错误 401
  const badTokenRes = await fetch(`${baseHttp}/api/sessions/${sessJson.sessionId}/events`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer wrong-token",
    },
    body: JSON.stringify({ events: [] }),
  });
  assert.equal(badTokenRes.status, 401);

  const evt1 = {
    id: "evt-1",
    at: Date.now(),
    sessionId: "local-uuid-1",
    tabId: 12,
    url: "https://exam.example.com/",
    type: "screen_switch",
    level: "warning",
    detail: "切屏信号：切换到其他标签页",
  };
  const evtNoName = {
    id: "evt-2",
    at: Date.now(),
    sessionId: "local-uuid-1",
    tabId: 12,
    url: "https://exam.example.com/",
    type: "navigation",
    level: "info",
    detail: "页面跳转",
  };

  const evtRes1 = await fetch(`${baseHttp}/api/sessions/${sessJson.sessionId}/events`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${sessJson.token}`,
    },
    body: JSON.stringify({ events: [evt1, evtNoName] }),
  });
  assert.equal(evtRes1.status, 200);
  const evtAck1 = await evtRes1.json();
  assert.deepEqual(evtAck1.acknowledged, ["evt-1", "evt-2"]);

  // 重复事件仍应 ack
  const evtResDup = await fetch(`${baseHttp}/api/sessions/${sessJson.sessionId}/events`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${sessJson.token}`,
    },
    body: JSON.stringify({ events: [evt1] }),
  });
  assert.equal(evtResDup.status, 200);
  assert.deepEqual((await evtResDup.json()).acknowledged, ["evt-1"]);

  // 4. Publisher WS 认证 + 心跳 + 截图上传与错误处理
  const pub = await connectWs(baseWs);
  t.after(() => pub.ws.close());

  pub.ws.send(
    JSON.stringify({
      type: "auth",
      role: "publisher",
      sessionId: sessJson.sessionId,
      token: sessJson.token,
    })
  );

  const authOk = await pub.mq.next();
  assert.equal(authOk.type, "auth_ok");
  const firstPolicy = await pub.mq.next();
  assert.equal(firstPolicy.type, "capture_policy");
  assert.equal(firstPolicy.interval, 15);

  pub.ws.send(JSON.stringify({ type: "heartbeat" }));
  const hbPolicy = await pub.mq.next();
  assert.equal(hbPolicy.type, "capture_policy");

  // 合法 JPEG 截图上传
  const fakeJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]);
  pub.ws.send(
    JSON.stringify({
      type: "screenshot_start",
      seq: 0,
      mime: "image/jpeg",
      bytes: fakeJpeg.length,
      url: "https://exam.example.com/",
      capturedAt: Date.now(),
      eventId: "evt-1",
      burstIndex: 0,
    })
  );
  pub.ws.send(fakeJpeg);
  const shotAck = await pub.mq.next();
  assert.deepEqual(shotAck, { type: "screenshot_ack", seq: 0 });

  const savedFile = path.join(dataDir, "screenshots", sessJson.sessionId, "000000.jpg");
  assert.equal(fs.existsSync(savedFile), true);
  assert.deepEqual(fs.readFileSync(savedFile), fakeJpeg);

  // 字节数不匹配时返回 screenshot_error
  pub.ws.send(
    JSON.stringify({
      type: "screenshot_start",
      seq: 1,
      mime: "image/jpeg",
      bytes: 100,
      url: "https://exam.example.com/",
      capturedAt: Date.now(),
    })
  );
  pub.ws.send(fakeJpeg);
  const shotErr = await pub.mq.next();
  assert.equal(shotErr.type, "screenshot_error");
  assert.equal(shotErr.seq, 1);

  // 5. 后台登录、风险标记检查、WebRTC 信令与一次性 ticket
  const loginRes = await fetch(`${baseHttp}/admin/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: adminPassword }),
  });
  assert.equal(loginRes.status, 200);
  const setCookie = loginRes.headers.get("set-cookie");
  assert.ok(setCookie && setCookie.includes("exam_admin="));
  const cookieHeader = setCookie.split(";")[0];

  const sessionsListRes = await fetch(`${baseHttp}/admin/api/sessions`, {
    headers: { Cookie: cookieHeader },
  });
  assert.equal(sessionsListRes.status, 200);
  const sessionsList = await sessionsListRes.json();
  const targetSession = sessionsList.sessions.find((s) => s.id === sessJson.sessionId);
  assert.ok(targetSession);
  assert.ok(
    targetSession.risks.some((r) => r.code === "empty_displays" && r.level === "high"),
    "displays 为 [] 时应触发高风险标记"
  );

  // policy PUT 拒绝非 HTTP/HTTPS 的 examUrl，但允许 http://10.20.73.202/
  const badPolicyRes = await fetch(`${baseHttp}/admin/api/policy`, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      Cookie: cookieHeader,
    },
    body: JSON.stringify({
      ...policyJson.policy,
      examUrl: "ftp://10.20.73.202/exam",
      switchInterval: 2,
      switchCount: 3,
    }),
  });
  assert.equal(badPolicyRes.status, 400);

  const httpPolicyRes = await fetch(`${baseHttp}/admin/api/policy`, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      Cookie: cookieHeader,
    },
    body: JSON.stringify({
      ...policyJson.policy,
      examUrl: "http://10.20.73.202/",
      switchInterval: 2,
      switchCount: 3,
    }),
  });
  assert.equal(httpPolicyRes.status, 200);

  // 取 viewer-ticket
  const ticketRes = await fetch(`${baseHttp}/admin/api/sessions/${sessJson.sessionId}/viewer-ticket`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: cookieHeader,
    },
    body: "{}",
  });
  assert.equal(ticketRes.status, 200);
  const { ticket } = await ticketRes.json();

  // Viewer WS 连接并交换 offer / answer
  const viewer = await connectWs(baseWs);
  viewer.ws.send(
    JSON.stringify({
      type: "auth",
      role: "viewer",
      sessionId: sessJson.sessionId,
      ticket,
    })
  );

  const viewerAuthOk = await viewer.mq.next();
  assert.equal(viewerAuthOk.type, "auth_ok");
  assert.ok(typeof viewerAuthOk.viewerId === "string" && viewerAuthOk.viewerId.length > 0);

  const viewerReady = await pub.mq.next();
  assert.equal(viewerReady.type, "viewer_ready");
  assert.equal(viewerReady.viewerId, viewerAuthOk.viewerId);

  pub.ws.send(
    JSON.stringify({
      type: "offer",
      viewerId: viewerAuthOk.viewerId,
      sdp: { type: "offer", sdp: "fake-offer-sdp" },
    })
  );
  const forwardedOffer = await viewer.mq.next();
  assert.equal(forwardedOffer.type, "offer");
  assert.equal(forwardedOffer.sdp.sdp, "fake-offer-sdp");

  viewer.ws.send(
    JSON.stringify({
      type: "answer",
      sdp: { type: "answer", sdp: "fake-answer-sdp" },
    })
  );
  const forwardedAnswer = await pub.mq.next();
  assert.equal(forwardedAnswer.type, "answer");
  assert.equal(forwardedAnswer.viewerId, viewerAuthOk.viewerId);
  assert.equal(forwardedAnswer.sdp.sdp, "fake-answer-sdp");

  // 同一 ticket 不能重复使用
  const viewerReplay = await connectWs(baseWs);
  t.after(() => viewerReplay.ws.close());
  viewerReplay.ws.send(
    JSON.stringify({
      type: "auth",
      role: "viewer",
      sessionId: sessJson.sessionId,
      ticket,
    })
  );
  const replayMsg = await viewerReplay.mq.next();
  assert.equal(replayMsg.type, "error");

  // viewer 关闭后 publisher 收到 viewer_left
  viewer.ws.close();
  const viewerLeft = await pub.mq.next();
  assert.equal(viewerLeft.type, "viewer_left");
  assert.equal(viewerLeft.viewerId, viewerAuthOk.viewerId);

  // 6. 结束会话后仍能补传事件
  const endRes = await fetch(`${baseHttp}/api/sessions/${sessJson.sessionId}/end`, {
    method: "POST",
    headers: { Authorization: `Bearer ${sessJson.token}` },
  });
  assert.equal(endRes.status, 200);
  assert.deepEqual(await endRes.json(), { ok: true });

  const postEndEvtRes = await fetch(`${baseHttp}/api/sessions/${sessJson.sessionId}/events`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${sessJson.token}`,
    },
    body: JSON.stringify({
      events: [
        {
          id: "evt-after-end",
          at: Date.now(),
          sessionId: "local-uuid-1",
          tabId: 12,
          url: "https://exam.example.com/",
          type: "end",
          name: "结束检测",
          level: "info",
          detail: "考生点击结束考试",
        },
      ],
    }),
  });
  assert.equal(postEndEvtRes.status, 200);
  assert.deepEqual((await postEndEvtRes.json()).acknowledged, ["evt-after-end"]);
});

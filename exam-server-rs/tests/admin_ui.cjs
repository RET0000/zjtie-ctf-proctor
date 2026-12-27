const adminAsset = require("./admin_assets.cjs");
// Optional headless UI regression test. Requires Node.js with Playwright and Chrome.
// All API requests are intercepted. No exam server, account, or real session is used.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const checkForms = require("./admin_forms.cjs");
const checkSwitcher = require("./candidate_switcher.cjs");
const out = path.join(process.env.CARGO_TARGET_DIR || path.join(__dirname, "../../target"), "ui-check/mock");
fs.mkdirSync(out, { recursive: true });

async function run(browser) {
  const page = await browser.newPage({ viewport: { width: 1366, height: 850 } });
  page.setDefaultTimeout(4500);
  const errors = [];
  page.on("pageerror", e => { errors.push(e.message); console.error(e); });
  const me = { id: "admin", role: "admin", displayName: "主管理员", username: "admin" };
  const now = Date.now();
  const sessions = Array.from({ length: 55 }, (_, i) => ({
    id: "sample" + i, username: "team_" + String(i + 1).padStart(3,"0"),
    status: i < 40 ? "online" : i < 50 ? "offline" : "ended", online: i < 40,
    createdAt: now - i * 10000, clientIp: "192.168.1." + (i + 15), eventCount: 5, warningCount: 0,
    checksumStatus: "verified", watchers: [], risks: [], aiCount: 0,
  }));
  let loggedIn = false;
  let tempError = false;
  let delayed = false;
  let conditional = false;
  const versions = [];
  let alerts = [];
  let list = sessions;
  const requests = {};
  await page.addInitScript(() => {
    window.EventSource = class extends EventTarget {
      constructor() {
        super();
        window.stream = this;
        setTimeout(() => this.dispatchEvent(new Event("ready")), 0);
      }
      close() { window.stream = null; }
    };
  });
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    const name = url.pathname.slice("/admin/".length);
    if (!url.pathname.startsWith("/admin/")) return route.abort();
    if (!name.startsWith("api/")) {
      return route.fulfill({ path: adminAsset(name) });
    }
    const key = name.slice(4);
    requests[key] = (requests[key] || 0) + 1;
    if (key === "login") loggedIn = route.request().postDataJSON().password === "test";
    if (key === "logout") loggedIn = false;
    if (key !== "logout" && !loggedIn) return route.fulfill({ status: 401, json: {error:"密码错误"} });
    if (key === "sessions" && tempError) return route.fulfill({ status: 503, json: {error:"服务暂不可用"} });
    const response = {
      me: {proctor: me, onlineProctors: [me]}, login: {proctor: me}, logout: {},
      sessions: {sessions: list}, alerts: {alerts}, policy: {policy: {features: {}}},
      proctors: {currentProctor: me, onlineProctors: [me], proctors: []},
      meta: {publicHost: "127.0.0.1", httpPort: 8787, wsPort: 8788, wsPath: "/ws"},
      checksums: {allowedClientChecksums: [], baselines: []}, storage: {},
    };
    if (key.startsWith("sessions/")) {
      if (delayed) await new Promise(r => setTimeout(r, 400));
      const session = sessions.find(s => s.id === key.split("/")[1]);
      if (!session) throw new Error("bad detail URL " + key);
      if (key.includes("/screenshots/")) {
        return route.fulfill({ path: adminAsset("logo.png") });
      }
      const events = Array.from({length: 150}, (_,i) => ({id: "e" + i, at: now + i, type: "info"}));
      const screenshots = Array.from({length: 110}, (_,i) => ({seq: i, capturedAt: now + i}));
      if (conditional && key === "sessions/" + session.id) {
        versions.push(route.request().headers()["x-history-version"]);
        const changed = { ...session, risks: [{level:"medium", label:"更新 " + versions.length}] };
        if (versions.length === 1) {
          screenshots[109].eventId = "e149";
          return route.fulfill({ json: {session: changed, historyVersion:"e1,s1", events, screenshots} });
        }
        if (versions.length === 2) return route.fulfill({ json: {session: changed, historyVersion:"e1,s1"} });
        if (versions.length === 3) return route.fulfill({ json: {session: changed, historyVersion:"e1,s2", screenshots:[]} });
        events[149].detail = "已修正的事件";
        return route.fulfill({ json: {session: changed, historyVersion:"e2,s2", events} });
      }
      return route.fulfill({ json: {session, events, screenshots} });
    }
    return route.fulfill({json: response[key] || {}});
  });
  const snapshot = async (name, width = 1366, height = 850) => {
    await page.setViewportSize({ width, height });
    await page.screenshot({path: path.join(out, name + ".png"), animations: "disabled"});
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    if (overflow) errors.push(name + " overflow " + overflow);
  };
  const button = name => page.getByRole("button", { name, exact: true });
  const wait = css => page.locator(css).first().waitFor();
  const trigger = (kind, count = 1) => page.evaluate(({kind, count}) => {
    for (let n=0; n<count; n++) window.stream.dispatchEvent(new MessageEvent("update", {data: JSON.stringify({kind})}));
  }, {kind, count});
  const login = async () => {
    await page.fill("#password", "test");
    await page.click(".login-submit");
    await wait(".session-card");
  };
  try {
    await page.goto("http://127.0.0.1/admin/");
    await page.evaluate(async () => {
      const { serialRefresh } = await import("/admin/js/api.js");
      const { updateLiveMetricsUi, createDetailLiveContext, connectViewerLiveStream, resetViewerConnection } =
        await import("/admin/js/live.js");
      for (const burst of [0, 1, 2, 20, 500]) {
        let count = 0, busy = false;
        const refresh = serialRefresh(async () => {
          if (busy) throw Error("overlapping refresh");
          busy = true;
          if (++count === 1) for (let i=0; i<burst; i++) refresh();
          await Promise.resolve();
          busy = false;
        });
        await refresh();
        if (count !== (burst ? 2 : 1)) throw Error(`lost or unmerged burst: ${burst}`);
      }
      const oldNow = Date.now, oldFetch = window.fetch, oldWS = window.WebSocket;
      const tickets = [], sockets = [], sent = [];
      try {
        Date.now = () => 10000;
        const ctx = { videoBox: document.createElement("div"), videoMetricsEl: document.createElement("div"),
                      hasReceivedFrame: true, sessionStatus: "online" };
        for (const spacing of [100, 200, 250, 500, 1000]) {
          for (const lag of [0, 1, 99, 499, 1000]) {
            ctx.lastFrameAt = Date.now() - lag;
            ctx.frameTimestamps = Array.from({length: 10}, (_,i) => ctx.lastFrameAt - (9-i)*spacing);
            updateLiveMetricsUi(ctx);
            if (!ctx.videoMetricsEl.textContent.startsWith(`${(1000/spacing).toFixed(1)} fps`)) {
              throw Error(`wrong rate: ${spacing}, ${lag}`);
            }
          }
        }
        for (const status of ["online", "ended"]) for (const lag of [5000, 5001, 6000]) {
          ctx.sessionStatus = status;
          ctx.lastFrameAt = Date.now() - lag;
          updateLiveMetricsUi(ctx);
          if (ctx.videoBox.classList.contains("stalled") !== (status !== "ended" && lag > 5000)) {
            throw Error(`stall threshold: ${status}, ${lag}`);
          }
        }
        window.fetch = (url, opts) => {
          if (!url.endsWith("/viewer-ticket")) return oldFetch(url, opts);
          return new Promise(resolve => tickets.push(ticket => resolve(Response.json({ ticket }))));
        };
        window.WebSocket = class {
          constructor() { sockets.push(this); }
          send(value) { sent.push(JSON.parse(value).ticket); }
          close() { this.onclose?.(); }
        };
        // All permutations of three replies and teardown, including closing before any reply.
        function* orders(xs) {
          if (!xs.length) yield [];
          for (const x of xs) for (const rest of orders(xs.filter(y => y !== x))) yield [x, ...rest];
        }
        for (const order of orders([0, 1, 2, "close"])) {
          tickets.length = sockets.length = sent.length = 0;
          const { liveCtx } = createDetailLiveContext({ id: "race", status: "online" }, {}, document.createElement("button"));
          const attempts = [0, 1, 2].map(() => connectViewerLiveStream(liveCtx, "race", { wsPath: "/ws" }, true));
          for (const i of order) {
            if (i === "close") {
              liveCtx.frameTimestamps.push(Date.now());
              liveCtx.hasReceivedFrame = liveCtx.closed = true;
              resetViewerConnection(liveCtx);
            } else {
              tickets[i](`ticket-${i}`);
              await attempts[i];
              if (i === 2 && !liveCtx.closed) liveCtx.viewerSocket.onopen();
            }
          }
          const connected = order.indexOf(2) < order.indexOf("close");
          if (sockets.length !== Number(connected) || sent.join() !== (connected ? "ticket-2" : "") ||
              liveCtx.viewerSocket || liveCtx.reconnectTimer || liveCtx.frameTimestamps.length || !liveCtx.videoMetricsEl.hidden) {
            throw Error(`viewer race: ${order}`);
          }
        }
      } finally {
        Date.now = oldNow;
        window.fetch = oldFetch;
        window.WebSocket = oldWS;
      }
    });

    await wait(".login-shell");
    await snapshot("login");
    await snapshot("login-phone", 390);
    await page.fill("#password", "invalid");
    await page.click(".login-submit");
    await wait(".alert-error");
    await button("显示密码").click();
    assert.equal(await page.getAttribute("#password","type"), "text");
    await login();
    await snapshot("phone", 390);
    await snapshot("overview");
    assert.equal(await page.locator(".filter-pills .filter-pill").first().getAttribute("data-count"), "55");
    await snapshot("tablet", 890);
    await snapshot("small", 320);
    assert.ok(await page.locator(".filter-pills").first().evaluate(el => el.scrollWidth <= el.clientWidth));
    await snapshot("desktop", 1440);
    assert.equal(await page.locator(".session-card").count(), 24);
    assert.equal(requests.alerts, 1);
    assert.equal(requests.sessions, 1);
    await trigger("screenshot_saved", 20);
    await page.waitForTimeout(560);
    assert.equal(requests.alerts, 1);
    assert.equal(requests.sessions, 2);
    await button("暂停刷新").click();
    await trigger("screenshot_saved");
    await page.waitForTimeout(380);
    assert.equal(requests.sessions, 2);
    await button("恢复刷新").click();
    await button("下一页").click();
    await page.getByText("25–48 / 55 个会话").waitFor();
    await page.locator(".session-pager select").selectOption("0");
    assert.equal(await page.locator(".session-card").count(), 55);
    await page.locator(".session-pager select").selectOption("24");
    await page.keyboard.press("/");
    assert.equal(await page.evaluate(() => document.activeElement.type), "search");
    await page.fill(".search-input", "none-matching");
    await button("清除筛选").click();
    await page.fill(".search-input", "team_055");
    await wait(".session-card");
    assert.equal(await page.locator(".session-card").count(), 1);
    assert.equal(await button("认领").count(), 0);
    await page.fill(".search-input", "");
    await button("紧凑").click();
    await snapshot("compact", 390);
    await button("分组").click();
    await wait(".user-group");
    await snapshot("table");
    await button("卡片").click();
    tempError = true;
    await button("立即刷新").click();
    await wait(".alert-error");
    assert.equal(await page.locator(".session-card").count(), 24);
    tempError = false;
    sessions[0].aiCount = 1;
    sessions[0].risks = [{level:"high",label:"检测到疑似使用 AI 工具"}];
    alerts = [{id:"t1", username:"team_001", sessionId:"sample0", type:"ai_window", at:now, detail:"模拟预警"}];
    await trigger("events_updated");
    await wait(".ai-alerts-card");
    await wait(".card-alert");
    await snapshot("alert");
    await button("全部标为已核查").click();
    await wait(".alerts-ack-details");
    alerts = []; list = [];
    await button("立即刷新").click();
    await wait(".empty-wall");
    await snapshot("empty");
    list = sessions;
    await button("立即刷新").click();
    await button("已结束").click();
    await page.locator(".session-card-enter").first().click();
    await wait(".candidate-switcher");
    await snapshot("detail-wide", 1440);
    await snapshot("detail", 375);
    const switchButtons = await page.locator(".candidate-switcher button").evaluateAll(nodes =>
      nodes.map(node => node.getBoundingClientRect().top));
    assert.equal(switchButtons[0], switchButtons[1]);
    assert.equal(await page.locator(".event-item").count(), 100);
    assert.equal(await page.locator(".shot-card").count(), 48);
    await page.locator(".shot-card img").first().click();
    await wait("#lightbox");
    assert.match(await page.innerText("#lightbox-counter"), /110/);
    await page.keyboard.press("Escape");
    await page.getByText(/显示更多截图/).click();
    assert.equal(await page.locator(".shot-card").count(), 96);
    await page.getByText(/显示更多事件/).click();
    assert.equal(await page.locator(".event-item").count(), 150);
    assert.equal(await page.locator(".quick-warn-bar:visible").count(), 0);
    // Switch from ordinary full replies to conditional replies in the same view.
    conditional = true;
    for (let step = 1; step <= 4; step++) {
      await button("刷新数据").click();
      await page.getByText("更新 " + step, {exact: true}).waitFor();
      assert.equal(await page.locator(".event-item").count(), 150);
      assert.equal(await page.locator(".shot-card").count(), step < 3 ? 96 : 0);
      assert.equal(await page.locator(".event-burst img").count(), step < 3 ? 1 : 0);
    }
    await page.getByText("已修正的事件").waitFor();
    assert.deepEqual(versions, ["initial","e1,s1","e1,s1","e1,s2"]);
    conditional = false;
    await page.click("#nav-sessions");
    await wait(".session-card");
    delayed = true;
    await page.locator(".session-card-enter").first().click();
    await page.waitForTimeout(90);
    await page.click("#nav-proctors");
    await wait(".proctor-create-form");
    await page.fill(".proctor-create-form input:first-of-type >> nth=0", "teacher_demo");
    await trigger("proctor_presence");
    await page.waitForTimeout(650);
    assert.equal(await page.locator(".candidate-switcher").count(), 0);
    assert.equal(await page.locator(".proctor-create-form input").first().inputValue(), "teacher_demo");
    await snapshot("proctors", 360);
    await page.click("#nav-settings");
    await wait(".settings-section");
    await snapshot("settings-wide", 1440);
    await snapshot("settings", 375);
    assert.ok(await page.evaluate(() => {
      const toast = document.querySelector(".toast-item");
      return !toast || toast.getBoundingClientRect().bottom <= document.querySelector(".policy-save button").getBoundingClientRect().top;
    }));
    await page.locator(".policy-nav button").last().click();
    assert.equal(await page.evaluate(() => document.activeElement.closest(".settings-section")?.id), "policy-section-4");
    await page.click("#nav-maintenance");
    await wait(".cleanup-box");
    await snapshot("maintenance", 375);
    await page.click("#logout-btn");
    await wait(".login-form");
    assert.equal(await page.evaluate(() => window.stream), null);
    assert.deepEqual(errors, []);
  } catch (e) {
    console.error(await page.locator("body").innerText().then(t => t.slice(0,350)));
    await snapshot("failure");
    throw e;
  } finally {
    await page.close();
  }
}

(async () => {
  const browser = await chromium.launch({channel: "chrome", headless: true});
  try {
    await run(browser);
    await checkForms(browser);
    await checkSwitcher(browser);
    console.log("Admin UI, form and candidate switcher checks passed.");
  } finally {
    await browser.close();
  }
})().catch(e => { console.error(e); process.exitCode = 1; });

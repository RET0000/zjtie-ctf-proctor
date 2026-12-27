// node tests/admin_server.cjs path/to/exam-server-rs[.exe]
// Exercise the embedded dashboard in Chrome with a disposable loopback server.
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright");

async function checkDashboard(browser, base, password) {
  const page = await browser.newPage();
  page.setDefaultTimeout(10000);
  const scripts = new Set(), errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("response", response => {
    const { pathname } = new URL(response.url());
    if (pathname.endsWith(".js")) {
      const type = response.headers()["content-type"];
      if (response.status() !== 200 || !/^application\/javascript\b/i.test(type)) {
        errors.push([pathname, response.status(), type]);
      }
      scripts.add(pathname);
    } else if (!response.ok() && !(pathname === "/admin/api/me" && response.status() === 401)) {
      errors.push([pathname, response.status()]);
    }
  });
  await page.route("**/*", route => new URL(route.request().url()).origin === base
    ? route.continue() : route.abort());
  try {
    await page.goto(base + "/admin/");
    await page.fill("#password", password);
    await page.click(".login-submit");
    await page.locator(".empty-wall").waitFor();
    await page.locator(".live-sync-pill").getByText(/已连接/).waitFor();
    const created = await page.request.post(base + "/api/monitor/sessions", {
      data: { username: "ui_fixture", device: { displays: [{ width: 1920, height: 1080 }] } },
    });
    assert.ok(created.ok(), "create session: HTTP " + created.status());
    const { sessionId, token } = await created.json();
    await page.locator(".session-card-user", { hasText: "ui_fixture" }).waitFor();
    const ended = await page.request.post(base + "/api/sessions/" + sessionId + "/end", {
      headers: { Authorization: "Bearer " + token }, data: {},
    });
    assert.ok(ended.ok(), "end session: HTTP " + ended.status());
    await page.getByRole("link", { name: /查看记录/ }).click();
    await page.locator(".candidate-switcher").waitFor();
    assert.equal(new URL(page.url()).hash, "#/session/" + sessionId);
    for (const [view, selector] of Object.entries({
      proctors: ".proctor-create-form", settings: ".settings-section",
      maintenance: ".cleanup-grid", sessions: ".session-card",
    })) {
      await page.click("#nav-" + view);
      await page.locator(selector).first().waitFor();
    }
    await page.click("#logout-btn");
    await page.locator(".login-form").waitFor();
    assert.equal((await page.request.get(base + "/admin/api/me")).status(), 401);
    const expected = fs.readdirSync(path.join(__dirname, "../public/admin"), { recursive: true })
      .filter(file => file.endsWith(".js")).map(file => "/admin/" + file.split(path.sep).join("/"));
    assert.deepEqual(scripts, new Set(expected));
    assert.deepEqual(errors, []);
    console.log("Embedded dashboard passed: login, SSE, session list, detail, proctors, settings, maintenance, logout,", scripts.size, "scripts");
  } catch (error) {
    console.error("Dashboard errors:", errors, await page.locator("#app").innerText().catch(() => ""));
    throw error;
  }
}

async function main() {
  const exe = fs.realpathSync(process.argv[2]);
  const root = path.resolve(process.env.CARGO_TARGET_DIR || path.join(__dirname, "../../target"));
  fs.mkdirSync(root, { recursive: true });
  assert.equal(fs.realpathSync(root), root);
  const dir = fs.mkdtempSync(path.join(root, "admin-test-"));
  const password = randomUUID();
  const child = spawn(exe, [], {
    cwd: dir, windowsHide: true, stdio: ["ignore", "pipe", "inherit"],
    env: { ...process.env, HOST: "127.0.0.1", PUBLIC_HOST: "127.0.0.1", DATA_DIR: dir,
      HTTP_PORT: "0", WS_PORT: "0", ADMIN_PASSWORD: password, EXAM_LIVE_TRACE: "0" },
  });
  const stopped = new Promise(resolve => child.once("close", resolve));
  let browser;
  try {
    const base = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(Error("Server startup timed out")), 15000);
      stopped.then(() => { clearTimeout(timeout); reject(Error("Server failed to start")); });
      child.once("error", reject);
      let output = "";
      child.stdout.setEncoding("utf8").on("data", chunk => {
        output += chunk;
        const match = output.match(/(http:\/\/127\.0\.0\.1:\d+)\/admin\//);
        if (match) {
          clearTimeout(timeout);
          resolve(match[1]);
        }
      });
    });
    browser = await chromium.launch({ channel: "chrome", headless: true });
    await checkDashboard(browser, base, password);
  } finally {
    child.kill();
    await stopped;
    await browser?.close();
    assert.equal(path.dirname(fs.realpathSync(dir)), root);
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });

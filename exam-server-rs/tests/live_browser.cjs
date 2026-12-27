// Optional Chrome observer launched only by benchmark_live.py for its private fixture.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const [url, deadline, output] = process.argv.slice(2);
assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);

async function observe(browser) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  page.setDefaultTimeout(12000);
  const errors = [];
  const detail = { full: 0, events: 0, screenshots: 0, unchanged: 0 };
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("response", async (r) => {
    if (r.status() >= 500) errors.push("HTTP " + r.status());
    if (!r.ok() || !/^\/admin\/api\/sessions\/[^/]+$/.test(new URL(r.url()).pathname)) return;
    try {
      const data = await r.json();
      if (!data.session?.id || (!data.historyVersion && !(data.events && data.screenshots))) {
        errors.push("Incomplete session detail");
      }
      const kind = data.events ? (data.screenshots ? "full" : "events") : (data.screenshots ? "screenshots" : "unchanged");
      detail[kind]++;
    } catch (err) {
      if (page.url().includes("#/session/")) errors.push(err.message);
    }
  });
  await page.addInitScript(() => {
    // Measure the actual viewer image elements. No simulated data or API responses.
    const m = window.testLive = { frames: 0, loads: 0, failed: 0, delay: [], gaps: [] };
    let captured = 0, previous = 0;
    window.WebSocket = class extends WebSocket {
      constructor(...args) {
        super(...args);
        this.addEventListener("message", ({data}) => {
          if (!(data instanceof ArrayBuffer) || data.byteLength <= 16) return;
          const view = new DataView(data);
          if (view.getUint32(0) !== 0x4c564631) return;
          captured = Number(view.getBigInt64(8));
          m.frames++;
        });
      }
    };
    document.addEventListener("load", ({ target }) => {
      if (target.alt !== "实时屏幕画面" || !captured) return;
      m.loads++;
      m.delay.push(Date.now() - captured);
      if (previous) m.gaps.push(Date.now() - previous);
      previous = Date.now();
    }, true);
    document.addEventListener("error", ({ target }) => {
      if (target.alt === "实时屏幕画面") m.failed++;
    }, true);
  });
  await page.goto(url + "/admin/");
  await page.fill("#password", process.env.TEST_PW);
  await page.click(".login-submit");
  await page.waitForFunction(() => document.querySelector(".live-sync-pill")?.innerText.includes("已连接"));
  await page.waitForFunction(() => [...document.querySelectorAll(".session-card-media img")].some(i => i.naturalWidth));
  const cards = await page.locator(".session-card").count();
  await page.fill(".search-input", "demo0000");
  await page.getByRole("link", { name: "demo0000", exact: true }).click();
  await page.waitForFunction(() => window.testLive?.loads >= 4);
  const image = page.getByAltText("实时屏幕画面", { exact: true });
  const size = await image.evaluate(i => [i.naturalWidth, i.naturalHeight]);
  await page.screenshot({ path: output + ".png" });
  await page.waitForTimeout(Math.max(0, Number(deadline) - Date.now()));
  const data = await page.evaluate(() => window.testLive);
  const p95 = values => values.sort((a,b) => a-b)[Math.ceil(values.length*.95)-1];
  const {frames, loads, failed, delay, gaps} = data;
  await page.click("#nav-sessions");
  await page.waitForSelector(".session-card");
  await page.click("#logout-btn");
  await page.waitForSelector("#password");
  console.log(JSON.stringify({cards, size, frames, loads, failed, detail, delay_p95_ms: p95(delay),
    gap_p95_ms: p95(gaps), gap_max_ms: Math.max(...gaps), errors}));
}

(async () => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try { await observe(browser); } finally { await browser.close(); }
})().catch(e => { console.error(e.message); process.exitCode = 1; });

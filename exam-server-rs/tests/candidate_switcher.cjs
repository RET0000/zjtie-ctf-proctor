const adminAsset = require("./admin_assets.cjs");
const assert = require("node:assert/strict");
const fs = require("node:fs");

// Optional CLI argument: an earlier detail.js for a same-browser comparison.
module.exports = async function checkSwitcher(browser, baseline) {
  const page = await browser.newPage();
  const base = "http://127.0.0.1/admin/";
  try {
    await page.route("**/*", route => {
      const url = route.request().url();
      if (url === base) return route.fulfill({ contentType: "text/html", body: "<!doctype html><body>" });
      if (!url.startsWith(base + "js/")) return route.abort();
      const file = adminAsset(url.slice(base.length));
      if (!url.endsWith("/detail.js") && !url.endsWith("/before.js")) return route.fulfill({ path: file });
      const src = fs.readFileSync(url.endsWith("/before.js") ? baseline : file, "utf8");
      return route.fulfill({ contentType: "application/javascript", body: src + "\nexport { buildCandidateSwitcher };" });
    });
    await page.goto(base);
    const results = await page.evaluate(async compare => {
      const { buildCandidateSwitcher } = await import("./js/views/detail.js");
      const { barEl, update } = buildCandidateSwitcher("current");
      document.body.append(barEl);
      const select = barEl.querySelector("select");
      const [prev, next] = barEl.querySelectorAll("button");
      const check = (ok, message) => { if (!ok) throw Error(message); };
      const rows = ["a/b", "current", "c"].map((id, i) => ({ id, username: id, createdAt: 3 - i }));
      update([]);
      check(!select.length && prev.disabled && next.disabled, "empty");
      update(rows);
      check(select.selectedIndex === 1 && !prev.disabled && !next.disabled, "middle");
      prev.click();
      check(location.hash === "#/session/a%2Fb", "previous");
      next.click();
      check(location.hash === "#/session/c", "next");
      update([rows[0], { ...rows[1], username: "改名" }, { ...rows[2], aiCount: 1 }]);
      check(select.options[0].value === "c" && select.options[0].text.includes("预警 1"), "priority");
      check(select.selectedIndex === 2 && select.value === "current" &&
        select.options[2].text.includes("改名") && !prev.disabled && next.disabled, "renamed and moved");
      prev.click();
      check(location.hash === "#/session/a%2Fb", "previous after reorder");
      select.selectedIndex = 0;
      select.dispatchEvent(new Event("change"));
      check(location.hash === "#/session/c", "select after reorder");
      update([rows[2], rows[0]]);
      check(select.length === 2 && select.selectedIndex === 0 && prev.disabled && next.disabled, "removed current");
      update([]);
      check(select.selectedIndex === -1 && !select.length && prev.disabled && next.disabled, "cleared");

      function measure(build, count) {
        const { barEl, update } = build("1");
        document.body.replaceChildren(barEl);
        const options = barEl.querySelector("select").options;
        const sessions = Array.from({ length: count }, (_, i) => ({ id: String(i), username: "S" + i, createdAt: i }));
        update(sessions);
        check(options.length === count, "incomplete list");
        function replacements(snapshot) {
          const old = Array.from(options);
          update(snapshot);
          return old.filter((option, i) => option !== options[i]).length;
        }
        const same = replacements(sessions.map(s => ({ ...s })));
        const heartbeat = replacements(sessions.map(s => ({ ...s, lastHeartbeat: 1 })));
        // Batch short synchronous updates to exceed the browser clock resolution.
        const times = [], batch = count === 200 ? 10 : 2;
        for (let i = 0; i < 18; ++i) {
          const snapshots = Array.from({ length: batch }, (_, j) =>
            sessions.map(s => ({ ...s, lastHeartbeat: i * batch + j + 2 })));
          const start = performance.now();
          for (const snapshot of snapshots) update(snapshot);
          if (i >= 3) times.push((performance.now() - start) / batch);
        }
        return { count, same, heartbeat, medianMs: +times.sort((a, b) => a - b)[7].toFixed(3) };
      }
      const before = compare && (await import("./js/views/before.js")).buildCandidateSwitcher;
      return [200, 2000].map(n => ({
        before: before && measure(before, n), current: measure(buildCandidateSwitcher, n),
      }));
    }, Boolean(baseline));
    console.log("Candidate switcher, 15 timed batches", JSON.stringify(results));
    for (const { current } of results) assert.deepEqual([current.same, current.heartbeat], [0, 0]);
  } finally {
    await page.close();
  }
};

if (require.main === module) (async () => {
  const browser = await require("playwright").chromium.launch({ channel: "chrome", headless: true });
  try { await module.exports(browser, process.argv[2]); } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });

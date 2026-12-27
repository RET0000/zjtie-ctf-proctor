const adminAsset = require("./admin_assets.cjs");
const assert = require("node:assert/strict");

module.exports = async function checkForms(browser) {
  const page = await browser.newPage();
  page.setDefaultTimeout(4500);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  const base = "http://127.0.0.1/admin/";
  await page.route("**/*", route => {
    const url = new URL(route.request().url());
    if (!url.href.startsWith(base) || url.pathname.startsWith("/admin/api/")) return route.abort();
    const asset = url.pathname.slice("/admin/".length) || "index.html";
    return route.fulfill({ path: adminAsset(asset) });
  });
  await page.addInitScript(() => {
    window.EventSource = undefined;
    const role = location.search === "?readonly" ? "proctor" : "admin";
    const me = { id: "sample", displayName: "模拟监考", username: "sample", role };
    const data = {
      me: { proctor: me, onlineProctors: [me] }, alerts: { alerts: [] }, sessions: { sessions: [] },
      proctors: { currentProctor: me, onlineProctors: [me], proctors: [] },
      policy: { policy: { screenshotIntervalSeconds: 30, features: { blockSuspectedVM: true } } },
      checksums: { baselines: [{ platform: "sample", sha256: "sample" }] }, storage: {},
    };
    // Deliberately allow a reply after abort to exercise the stale-response guard.
    window.writes = [];
    window.fetch = (url, { method = "GET", body, signal } = {}) => {
      const key = url.slice("/admin/api/".length);
      if (method === "GET") return Promise.resolve(Response.json(data[key] || {}));
      return new Promise(resolve => writes.push({
        key, method, body: body && JSON.parse(body), signal, reply: json => resolve(Response.json(json)),
      }));
    };
  });
  const submitTwice = () => page.locator("#app form").evaluate(form => {
    form.requestSubmit();
    form.requestSubmit();
    return writes.map(({ key, method, body }) => ({ key, method, body }));
  });
  try {
    await page.goto(base + "#/settings");
    await page.fill('[name="allowedUsernames"]', " user1；user2\nuser3 ");
    await page.fill('[name="remotePorts"]', "1234, 5678");
    const policy = await submitTwice();
    assert.equal(policy.length, 1);
    assert.equal(policy[0].key, "policy");
    assert.equal(policy[0].method, "PUT");
    assert.equal(policy[0].body.screenshotIntervalSeconds, 30);
    assert.equal(policy[0].body.features.blockSuspectedVM, true);
    assert.deepEqual(policy[0].body.allowedUsernames, ["user1", "user2", "user3"]);
    assert.deepEqual(policy[0].body.detectionRules.remotePorts, ["1234", "5678"]);
    await page.evaluate(() => writes[0].reply({ policy: { rulesVersion: 42 } }));
    await page.getByText("当前规则版本 v42").waitFor();
    assert.equal(await page.locator("form button[type=submit]").isEnabled(), true);

    await page.click("#nav-proctors");
    await page.fill('[name="username"]', " teacher ");
    await page.fill('[name="displayName"]', " 老师 ");
    await page.fill('[name="password"]', "sample");
    const accounts = await submitTwice();
    assert.equal(accounts.length, 2);
    assert.deepEqual(accounts[1], {
      key: "proctors", method: "POST",
      body: { username: "teacher", displayName: "老师", password: "sample", role: "proctor" },
    });
    await page.click("#nav-maintenance");
    await page.locator(".cleanup-grid").waitFor();
    assert.equal(await page.evaluate(() => {
      writes[1].reply({ ok: true });
      return writes[1].signal?.aborted;
    }), true);
    assert.doesNotMatch(await page.innerText("#toast-container"), /监考员账号已创建/);

    await page.goto(base + "?readonly#/settings");
    await page.locator(".settings-section").first().waitFor();
    assert.equal(await page.locator("#app form :is(input,select,textarea,button):enabled").count(), 0);
    assert.deepEqual(await submitTwice(), []);
    await page.click("#nav-maintenance");
    await page.locator(".cleanup-grid").waitFor();
    assert.equal(await page.locator("#app button:enabled").count(), 2);
    assert.equal(await page.getByRole("button", { name: "刷新存储统计" }).isEnabled(), true);
    assert.equal(await page.getByRole("button", { name: "复制服务端 SHA-256" }).isEnabled(), true);
    assert.deepEqual(await submitTwice(), []);
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
};

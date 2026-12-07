import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import AdmZip from "adm-zip";
import { buildPluginFiles, DEFAULT_TEMPLATE_DIR, pluginZipBuffer } from "../src/plugin-builder.js";
import { createServer } from "../src/server.js";

test("buildPluginFiles 更新 config.js 与 manifest.json 且保留其余原版文件", () => {
  const { files, serverUrl, websocketUrl } = buildPluginFiles({
    host: "10.0.0.5",
    httpPort: 8787,
    wsPort: 8788,
    enrollmentToken: "tok",
  });

  assert.equal(serverUrl, "http://10.0.0.5:8787");
  assert.equal(websocketUrl, "ws://10.0.0.5:8788");

  const configText = files.get("config.js").toString("utf8");
  assert.ok(configText.includes('"http://10.0.0.5:8787"'));
  assert.ok(configText.includes('"ws://10.0.0.5:8788"'));
  assert.ok(configText.includes('"tok"'));
  assert.ok(configText.includes("export{e as DEPLOYMENT}"));

  const manifest = JSON.parse(files.get("manifest.json").toString("utf8"));
  assert.deepEqual(manifest.host_permissions, ["http://10.0.0.5:8787/*"]);
  assert.equal(manifest.name, "浙江经济职业技术学院");
  assert.equal(manifest.version, "1.2.34");

  const tplBg = fs.readFileSync(path.join(DEFAULT_TEMPLATE_DIR, "src", "background", "index.js"));
  assert.deepEqual(files.get("src/background/index.js"), tplBg);

  const coreText = files.get("src/shared/core.js").toString("utf8");
  assert.ok(coreText.includes('["https:","http:"].includes(s.protocol)'));

  const contentText = files.get("src/content/index.js").toString("utf8");
  assert.ok(contentText.includes("/api/account/profile"));
});

test("pluginZipBuffer 打包文件位于 zip 根目录", () => {
  const { files } = buildPluginFiles({
    host: "10.0.0.5",
    httpPort: 8787,
    wsPort: 8788,
  });
  const zipBuf = pluginZipBuffer(files);
  const zip = new AdmZip(zipBuf);
  const entries = zip.getEntries().map((e) => e.entryName);
  assert.ok(entries.includes("manifest.json"));
  assert.ok(entries.includes("config.js"));
});

test("后台 /admin/api/plugin.zip 返回与服务端端口和公网地址匹配的插件包", async (t) => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "exam-plugin-zip-"));
  const adminPassword = "ZipTestPass123";
  const srv = await createServer({
    dataDir,
    httpPort: 0,
    wsPort: 0,
    host: "127.0.0.1",
    publicHost: "10.0.0.5",
    adminPassword,
  });

  t.after(async () => {
    await srv.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  const baseHttp = `http://127.0.0.1:${srv.httpPort}`;
  const loginRes = await fetch(`${baseHttp}/admin/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: adminPassword }),
  });
  assert.equal(loginRes.status, 200);
  const cookie = loginRes.headers.get("set-cookie").split(";")[0];

  const zipRes = await fetch(`${baseHttp}/admin/api/plugin.zip`, {
    headers: { Cookie: cookie },
  });
  assert.equal(zipRes.status, 200);
  assert.match(zipRes.headers.get("content-type") || "", /application\/zip/);

  const buf = Buffer.from(await zipRes.arrayBuffer());
  const zip = new AdmZip(buf);
  const configEntry = zip.getEntry("config.js");
  assert.ok(configEntry);
  const configText = configEntry.getData().toString("utf8");
  assert.ok(configText.includes(`http://10.0.0.5:${srv.httpPort}`));
  assert.ok(configText.includes(`ws://10.0.0.5:${srv.wsPort}`));
});

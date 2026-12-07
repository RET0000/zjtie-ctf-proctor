import fs from "node:fs";
import path from "node:path";
import { pickPublicHost } from "../src/netaddr.js";
import { buildPluginFiles, pluginZipBuffer, writePluginDir } from "../src/plugin-builder.js";

function parseArgs(argv) {
  let host = "";
  let out = "";
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--host" && i + 1 < argv.length) {
      host = argv[++i];
    } else if (arg.startsWith("--host=")) {
      host = arg.slice(7);
    } else if (arg === "--out" && i + 1 < argv.length) {
      out = argv[++i];
    } else if (arg.startsWith("--out=")) {
      out = arg.slice(6);
    }
  }
  return { host: host.trim(), out: out.trim() };
}

function parsePort(value, fallback) {
  if (value === undefined || value === null || value === "") return fallback;
  const num = Number(value);
  if (!Number.isInteger(num) || num <= 0 || num > 65535) {
    throw new Error(`端口配置无效：${value}`);
  }
  return num;
}

const args = parseArgs(process.argv.slice(2));
const picked = pickPublicHost({
  override: args.host || process.env.PUBLIC_HOST || "",
});
const host = picked.address;
const httpPort = parsePort(process.env.HTTP_PORT, 8787);
const wsPort = parsePort(process.env.WS_PORT, 8788);

const dataDir = path.resolve(process.env.DATA_DIR || path.join(process.cwd(), "data"));
const policyPath = path.join(dataDir, "policy.json");
let enrollmentToken = "";
if (fs.existsSync(policyPath)) {
  const parsed = JSON.parse(fs.readFileSync(policyPath, "utf8"));
  if (typeof parsed.enrollmentToken === "string") {
    enrollmentToken = parsed.enrollmentToken;
  }
}

const outRoot = path.resolve(args.out || path.join(process.cwd(), "dist"));
const pluginDir = path.join(outRoot, "plugin");
const safeHostForFilename = host.replace(/[:[\]]/g, "_");
const zipPath = path.join(outRoot, `浙江经济职业技术学院-${safeHostForFilename}.zip`);

const { files, serverUrl, websocketUrl } = buildPluginFiles({
  host,
  httpPort,
  wsPort,
  enrollmentToken,
});

writePluginDir(files, pluginDir);
fs.mkdirSync(outRoot, { recursive: true });
fs.writeFileSync(zipPath, pluginZipBuffer(files));

console.log("========================================");
console.log("已生成匹配当前服务端的原版插件：");
console.log(`serverUrl: ${serverUrl}`);
console.log(`websocketUrl: ${websocketUrl}`);
console.log(`解压目录: ${pluginDir}`);
console.log(`压缩包  : ${zipPath}`);
console.log("加载方法: Chrome → 扩展程序 → 开发者模式 → 加载已解压的扩展程序 → 选择 dist/plugin");
console.log("========================================");

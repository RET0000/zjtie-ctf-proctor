"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { normalizeServerUrl, normalizeWsUrl } = require("../shared/core");

function parseCliOverrides(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--server" && argv[i + 1]) {
      out.serverUrl = argv[++i];
    } else if (arg.startsWith("--server=")) {
      out.serverUrl = arg.slice(9);
    } else if (arg === "--ws" && argv[i + 1]) {
      out.websocketUrl = argv[++i];
    } else if (arg.startsWith("--ws=")) {
      out.websocketUrl = arg.slice(5);
    } else if (arg === "--token" && argv[i + 1]) {
      out.enrollmentToken = argv[++i];
    } else if (arg.startsWith("--token=")) {
      out.enrollmentToken = arg.slice(8);
    }
  }
  return out;
}

function getExternalConfigPath(app) {
  if (process.env.PORTABLE_EXECUTABLE_DIR) {
    return path.join(process.env.PORTABLE_EXECUTABLE_DIR, "config.json");
  }
  if (app && app.isPackaged) {
    return path.join(path.dirname(process.execPath), "config.json");
  }
  return path.resolve(__dirname, "..", "..", "config.json");
}

function loadDeploymentConfig(app) {
  const defaultPath = path.resolve(__dirname, "..", "..", "config.default.json");
  let merged = {
    serverUrl: "http://10.20.73.109:8787",
    websocketUrl: "ws://10.20.73.109:8788",
    enrollmentToken: "",
  };

  if (fs.existsSync(defaultPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(defaultPath, "utf8"));
      merged = { ...merged, ...parsed };
    } catch {
      // keep fallback
    }
  }

  let externalConfigPath = getExternalConfigPath(app);
  let source = "default";

  if (fs.existsSync(externalConfigPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(externalConfigPath, "utf8"));
      merged = { ...merged, ...parsed };
      source = externalConfigPath;
    } catch (err) {
      console.warn("[浙江经济职业技术学院][config] 读取外部 config.json 失败:", err.message);
    }
  }

  if (process.env.EXAM_SERVER_URL) {
    merged.serverUrl = process.env.EXAM_SERVER_URL;
    source = "env";
  }
  if (process.env.EXAM_WS_URL) {
    merged.websocketUrl = process.env.EXAM_WS_URL;
  }
  if (process.env.EXAM_ENROLLMENT_TOKEN !== undefined) {
    merged.enrollmentToken = process.env.EXAM_ENROLLMENT_TOKEN;
  }

  const cli = parseCliOverrides(process.argv.slice(1));
  if (cli.serverUrl) {
    merged.serverUrl = cli.serverUrl;
    source = "cli";
  }
  if (cli.websocketUrl) {
    merged.websocketUrl = cli.websocketUrl;
  }
  if (cli.enrollmentToken !== undefined) {
    merged.enrollmentToken = cli.enrollmentToken;
  }

  const serverUrl = normalizeServerUrl(merged.serverUrl);
  let websocketUrl;
  if (merged.websocketUrl) {
    websocketUrl = normalizeWsUrl(merged.websocketUrl);
  } else {
    const u = new URL(serverUrl);
    const wsProto = u.protocol === "https:" ? "wss:" : "ws:";
    const wsPort = u.port ? Number(u.port) + 1 : 8788;
    websocketUrl = `${wsProto}//${u.hostname}:${wsPort}`;
  }

  return {
    serverUrl,
    websocketUrl,
    enrollmentToken: String(merged.enrollmentToken || "").slice(0, 500),
    source,
    externalConfigPath,
  };
}

module.exports = { loadDeploymentConfig };

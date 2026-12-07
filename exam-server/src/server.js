import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { loadConfig } from "./config.js";
import { openDatabase } from "./db.js";
import { createPolicyStore } from "./policy.js";
import { createApiRouter } from "./http/api.js";
import { createAdminRouter } from "./http/admin.js";
import { createWsHub } from "./ws.js";
import { pickPublicHost } from "./netaddr.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_ADMIN_DIR = path.resolve(__dirname, "..", "public", "admin");

export async function createServer(overrides = {}) {
  const cfg = loadConfig(overrides);
  const db = openDatabase(cfg.dbFile);
  const policyStore = createPolicyStore(cfg.policyFile);
  const advertised = pickPublicHost({ override: cfg.publicHost });

  let actualWsPort = cfg.wsPort;
  let actualHttpPort = cfg.httpPort;
  const wsHub = createWsHub({
    db,
    policyStore,
    screenshotsDir: cfg.screenshotsDir,
    host: cfg.host,
    port: cfg.wsPort,
  });

  await new Promise((resolve, reject) => {
    const onError = (err) => reject(err);
    wsHub.wss.once("error", onError);
    wsHub.wss.once("listening", () => {
      wsHub.wss.off("error", onError);
      const addr = wsHub.wss.address();
      actualWsPort = typeof addr === "object" && addr ? addr.port : cfg.wsPort;
      resolve();
    });
  });

  const app = express();
  app.use(express.json({ limit: "2mb" }));

  app.use((err, _req, res, next) => {
    if (err && err.type === "entity.parse.failed") {
      res.status(400).json({ error: "JSON 格式无效" });
      return;
    }
    next(err);
  });

  app.get("/", (_req, res) => {
    res.redirect("/admin/");
  });

  app.use("/api", createApiRouter({ db, policyStore }));
  app.use(
    "/admin/api",
    createAdminRouter({
      db,
      policyStore,
      wsHub,
      screenshotsDir: cfg.screenshotsDir,
      adminPassword: cfg.adminPassword,
      getWsPort: () => actualWsPort,
      getHttpPort: () => actualHttpPort,
      getPublicHost: () => advertised,
    })
  );
  app.use("/admin", express.static(PUBLIC_ADMIN_DIR));

  const httpServer = http.createServer(app);
  await new Promise((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(cfg.httpPort, cfg.host, () => {
      httpServer.off("error", reject);
      resolve();
    });
  });

  const addr = httpServer.address();
  actualHttpPort = typeof addr === "object" && addr ? addr.port : cfg.httpPort;

  async function close() {
    await wsHub.close();
    await new Promise((resolve) => httpServer.close(() => resolve()));
    db.close();
  }

  return {
    httpPort: actualHttpPort,
    wsPort: actualWsPort,
    publicHost: advertised,
    config: cfg,
    db,
    policyStore,
    wsHub,
    close,
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  createServer()
    .then((srv) => {
      const { address, iface, kind } = srv.publicHost;
      let addrLabel;
      if (kind === "override") {
        addrLabel = `访问地址（PUBLIC_HOST 指定）: ${address}`;
      } else if (kind === "ethernet") {
        addrLabel = `访问地址（网口 ${iface}）: ${address}`;
      } else if (kind === "wlan" || kind === "other") {
        addrLabel = `访问地址（未找到有线网口，使用 ${iface}）: ${address}`;
      } else {
        addrLabel = `访问地址（未找到可用网卡，使用本机回环）: ${address}`;
      }

      console.log("========================================");
      console.log("浙江经济职业技术学院 · 经院杯监考服务端已启动");
      console.log(addrLabel);
      console.log(`HTTP 接口: http://${address}:${srv.httpPort}`);
      console.log(`WS   信令: ws://${address}:${srv.wsPort}`);
      console.log(`管理后台 : http://${address}:${srv.httpPort}/admin/`);
      console.log(`本机后台 : http://127.0.0.1:${srv.httpPort}/admin/`);
      console.log(
        `插件 config.js 应配置: serverUrl:"http://${address}:${srv.httpPort}", websocketUrl:"ws://${address}:${srv.wsPort}"`
      );
      console.log("提示: 可通过环境变量 PUBLIC_HOST=<IP> 覆盖默认访问地址");
      if (srv.config.passwordSource === "generated") {
        console.log(`首次生成管理密码: ${srv.config.adminPassword}`);
        console.log(`密码已保存至: ${srv.config.adminFile}`);
      } else if (srv.config.passwordSource === "file") {
        console.log(`管理密码已从文件加载: ${srv.config.adminFile}`);
      } else {
        console.log("管理密码已通过环境变量 ADMIN_PASSWORD 设置");
      }
      console.log("========================================");

      const shutdown = async () => {
        await srv.close();
        process.exit(0);
      };
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
    })
    .catch((err) => {
      console.error("服务启动失败:", err);
      process.exit(1);
    });
}

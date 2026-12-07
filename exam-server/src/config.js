import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

function generateRandomPassword(length = 12) {
  const bytes = crypto.randomBytes(length);
  let out = "";
  for (let i = 0; i < length; i++) {
    out += PASSWORD_ALPHABET[bytes[i] % PASSWORD_ALPHABET.length];
  }
  return out;
}

function parsePort(value, fallback) {
  if (value === undefined || value === null || value === "") return fallback;
  const num = Number(value);
  if (!Number.isInteger(num) || num < 0 || num > 65535) {
    throw new Error(`Invalid port value: ${value}`);
  }
  return num;
}

export function loadConfig(overrides = {}) {
  const dataDir = path.resolve(
    overrides.dataDir ?? process.env.DATA_DIR ?? path.join(process.cwd(), "data")
  );
  const httpPort = parsePort(overrides.httpPort ?? process.env.HTTP_PORT, 8787);
  const wsPort = parsePort(overrides.wsPort ?? process.env.WS_PORT, 8788);
  const host = String(overrides.host ?? process.env.HOST ?? "0.0.0.0");
  const publicHost = String(overrides.publicHost ?? process.env.PUBLIC_HOST ?? "").trim();

  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(path.join(dataDir, "screenshots"), { recursive: true });

  const adminFile = path.join(dataDir, "admin.json");
  let adminPassword = overrides.adminPassword ?? process.env.ADMIN_PASSWORD ?? "";
  let passwordSource = "env";

  if (!adminPassword) {
    if (fs.existsSync(adminFile)) {
      const parsed = JSON.parse(fs.readFileSync(adminFile, "utf8"));
      if (typeof parsed.password === "string" && parsed.password.length > 0) {
        adminPassword = parsed.password;
        passwordSource = "file";
      }
    }
  }

  if (!adminPassword) {
    adminPassword = generateRandomPassword(12);
    fs.writeFileSync(
      adminFile,
      JSON.stringify({ password: adminPassword, createdAt: Date.now() }, null, 2) + "\n",
      "utf8"
    );
    passwordSource = "generated";
  }

  return {
    dataDir,
    screenshotsDir: path.join(dataDir, "screenshots"),
    policyFile: path.join(dataDir, "policy.json"),
    adminFile,
    dbFile: path.join(dataDir, "proctor.db"),
    httpPort,
    wsPort,
    host,
    publicHost,
    adminPassword,
    passwordSource,
  };
}

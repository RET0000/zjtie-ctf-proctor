import fs from "node:fs";

const VALID_INTERVALS = new Set([5, 10, 15, 30, 60]);
const DEFAULT_NOTICE = "请阅读考试须知并分享整个屏幕，开启共享后即可操作考试页面。";

export const DEFAULT_POLICY = Object.freeze({
  enabled: true,
  examUrl: "http://10.20.73.202/",
  allowedOrigins: [],
  screenshotIntervalSeconds: 15,
  examNotice: DEFAULT_NOTICE,
  features: {
    collectDevice: true,
    vmCheck: true,
    blockSuspectedVM: false,
  },
  switchInterval: 2,
  switchCount: 3,
  enrollmentToken: "",
  allowedUsernames: [],
});

function validateHostname(hostname, raw) {
  if (
    !hostname ||
    /[^a-z0-9.\-:\[\]]/i.test(hostname) ||
    hostname.includes("..")
  ) {
    throw new Error(`不支持的域名或地址：${raw}`);
  }
  const clean = hostname.replace(/^\[|\]$/g, "");
  if (clean !== "::1") {
    if (
      /[^a-z0-9.-]/i.test(clean) ||
      clean.split(".").some((part) => !part || part.startsWith("-") || part.endsWith("-"))
    ) {
      throw new Error(`不支持的域名：${raw}`);
    }
  }
}

export function validateAndNormalizePolicy(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("配置格式必须是对象");
  }

  const enabled = Boolean(input.enabled);
  const rawExamUrl = String(input.examUrl ?? "").trim();
  let examParsed;
  try {
    examParsed = new URL(rawExamUrl);
  } catch {
    throw new Error("考试地址无效，必须是合法的 HTTPS 地址");
  }

  if (!["https:", "http:"].includes(examParsed.protocol) || examParsed.username || examParsed.password) {
    throw new Error("考试地址无效，不能包含账号密码");
  }

  const examHost = examParsed.hostname.toLowerCase();
  validateHostname(examParsed.hostname, rawExamUrl);

  const rawOrigins = Array.isArray(input.allowedOrigins)
    ? input.allowedOrigins
    : String(input.allowedOrigins ?? "")
        .split(/[\s,，;；\r\n]+/)
        .filter(Boolean);

  const allowedOrigins = [];
  const hostnames = new Set([examHost]);

  for (const item of rawOrigins) {
    const trimmed = String(item).trim();
    if (!trimmed) continue;
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error(`允许的源地址格式不正确：${trimmed}`);
    }
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
      throw new Error(`允许的源地址必须是 HTTP/HTTPS 且不能含凭证：${trimmed}`);
    }
    validateHostname(parsed.hostname, trimmed);
    hostnames.add(parsed.hostname.toLowerCase());
    allowedOrigins.push(parsed.origin);
  }

  if (hostnames.size > 30) {
    throw new Error("考试平台与允许源地址对应的域名总数最多 30 个");
  }

  const interval = Number(input.screenshotIntervalSeconds ?? 15);
  if (!VALID_INTERVALS.has(interval)) {
    throw new Error("截图间隔只能是 5、10、15、30 或 60 秒");
  }

  const examNotice = String(input.examNotice ?? DEFAULT_NOTICE);
  if (examNotice.length > 5000) {
    throw new Error("考试须知长度不能超过 5000 个字符");
  }

  const rawFeatures = input.features && typeof input.features === "object" ? input.features : {};
  const features = {
    collectDevice: rawFeatures.collectDevice === undefined ? true : Boolean(rawFeatures.collectDevice),
    vmCheck: rawFeatures.vmCheck === undefined ? true : Boolean(rawFeatures.vmCheck),
    blockSuspectedVM: Boolean(rawFeatures.blockSuspectedVM),
  };

  const switchInterval = Number(input.switchInterval ?? 2);
  if (!Number.isInteger(switchInterval) || switchInterval < 1 || switchInterval > 60) {
    throw new Error("切屏连拍间隔必须是 1 到 60 之间的整数（秒）");
  }

  const switchCount = Number(input.switchCount ?? 3);
  if (!Number.isInteger(switchCount) || switchCount < 1 || switchCount > 30) {
    throw new Error("切屏连拍张数必须是 1 到 30 之间的整数");
  }

  const enrollmentToken = String(input.enrollmentToken ?? "").slice(0, 500);

  const rawUsernames = Array.isArray(input.allowedUsernames)
    ? input.allowedUsernames
    : String(input.allowedUsernames ?? "")
        .split(/[\r\n,，;；]+/)
        .map((s) => s.trim())
        .filter(Boolean);

  const allowedUsernames = [...new Set(rawUsernames.map((u) => String(u).trim()).filter(Boolean))];

  return {
    enabled,
    examUrl: examParsed.href,
    allowedOrigins: [...new Set(allowedOrigins)],
    screenshotIntervalSeconds: interval,
    examNotice,
    features,
    switchInterval,
    switchCount,
    enrollmentToken,
    allowedUsernames,
  };
}

export function createPolicyStore(policyFile) {
  let current;
  if (fs.existsSync(policyFile)) {
    const raw = JSON.parse(fs.readFileSync(policyFile, "utf8"));
    current = validateAndNormalizePolicy({ ...DEFAULT_POLICY, ...raw });
  } else {
    current = structuredClone(DEFAULT_POLICY);
    fs.writeFileSync(policyFile, JSON.stringify(current, null, 2) + "\n", "utf8");
  }

  return {
    getAll() {
      return structuredClone(current);
    },
    getPluginPolicy() {
      return {
        enabled: current.enabled,
        examUrl: current.examUrl,
        allowedOrigins: [...current.allowedOrigins],
        screenshotIntervalSeconds: current.screenshotIntervalSeconds,
        examNotice: current.examNotice,
        features: { ...current.features },
      };
    },
    update(nextInput) {
      const normalized = validateAndNormalizePolicy(nextInput);
      current = normalized;
      fs.writeFileSync(policyFile, JSON.stringify(current, null, 2) + "\n", "utf8");
      return structuredClone(current);
    },
  };
}

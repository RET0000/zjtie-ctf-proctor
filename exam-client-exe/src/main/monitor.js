"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const {
  MAX_EVENTS,
  EVENT_NAMES,
  WARNING_TYPES,
  SWITCH_SIGNAL_TYPES,
  switchSignalLabel,
  safeUrl,
} = require("../shared/core");
const { buildDevicePayload } = require("./device");

function computeFingerprint(identity = {}) {
  const payload = {
    platform: identity.platform || "",
    language: identity.language || "",
    timezone: identity.timezone || "",
    hardwareConcurrency: identity.hardwareConcurrency || 0,
    screen: identity.screen || "",
    colorDepth: identity.colorDepth || 24,
    userAgent: identity.userAgent || "",
  };
  return crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

class ProctorMonitor {
  constructor({ userDataDir, deployment, onStateChange, onTriggerBurstShot, onCaptureConfigChange }) {
    this.stateFile = path.join(userDataDir, "proctor-state.json");
    this.deployment = deployment;
    this.onStateChange = onStateChange || (() => {});
    this.onTriggerBurstShot = onTriggerBurstShot || (() => {});
    this.onCaptureConfigChange = onCaptureConfigChange || (() => {});

    this.installationId = this._loadOrCreateInstallationId();
    this.policy = null;
    this.version = 0;

    this.session = null; // active local exam session
    this.retiredSessions = new Map(); // localSessionId -> remote { id, token, username, fingerprint, seq }
    this.events = [];
    this.uploading = false;
    this.uploadBackoffUntil = 0;

    this.share = {
      state: "awaiting", // awaiting | selecting | active | stopped | failed
      error: "",
      wsConnected: false,
      shotCount: 0,
      lastShotAt: null,
      liveViewers: 0,
    };

    this.vmResult = null;
    this.uploadTimer = setInterval(() => {
      this.flushEvents().catch(() => {});
    }, 4000);
  }

  _loadOrCreateInstallationId() {
    try {
      if (fs.existsSync(this.stateFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.stateFile, "utf8"));
        if (typeof parsed.installationId === "string" && /^[A-Za-z0-9_-]{8,100}$/.test(parsed.installationId)) {
          return parsed.installationId;
        }
      }
    } catch {
      // regenerate
    }
    const id = crypto.randomUUID().replaceAll("-", "");
    try {
      fs.mkdirSync(path.dirname(this.stateFile), { recursive: true });
      fs.writeFileSync(this.stateFile, JSON.stringify({ installationId: id }, null, 2) + "\n", "utf8");
    } catch {
      // ignore
    }
    return id;
  }

  setPolicy(config) {
    this.policy = config;
    this._emitState();
  }

  setVmResult(vmResult) {
    this.vmResult = vmResult;
    this._emitState();
  }

  getExamStatus() {
    const active = Boolean(this.session && !this.session.endedAt);
    return {
      enabled: active,
      sessionId: this.session?.id || "",
      version: this.version,
      captureState: this.share.state,
      sharing: this.share.state === "active",
      examNotice: this.policy?.examNotice || "请阅读考试须知并分享整个屏幕，开启共享后即可操作考试页面。",
      interval: this.policy?.interval || 15,
      identityBound: Boolean(this.session?.remote?.id),
      identityUsername: this.session?.remote?.username || "",
      identityError: this.session?.identityError || "",
      reason: this.session?.blockReason || this.share.error || "",
      wsConnected: this.share.wsConnected,
      shotCount: this.share.shotCount,
      lastShotAt: this.share.lastShotAt,
      liveViewers: this.share.liveViewers,
      warnings: this.session?.warnings || 0,
      lastEvent: this.session?.lastEvent || "",
      vmResult: this.vmResult,
    };
  }

  _emitState() {
    this.version += 1;
    this.onStateChange(this.getExamStatus());
  }

  ensureSession(urlStr, title = "") {
    const cleanUrl = safeUrl(urlStr);
    if (!this.session || this.session.endedAt) {
      this.session = {
        id: crypto.randomUUID(),
        startedAt: Date.now(),
        endedAt: null,
        url: cleanUrl,
        title: String(title || "").slice(0, 150),
        windowFocused: true,
        windowState: "normal",
        warnings: 0,
        lastSwitchAt: 0,
        page: null,
        noticeRead: false,
        remote: null,
        identityError: "",
        blockReason: "",
        shareConfirmed: false,
        lastEvent: "",
        lastEventAt: null,
      };
      this.share = {
        state: "awaiting",
        error: "",
        wsConnected: false,
        shotCount: 0,
        lastShotAt: null,
        liveViewers: 0,
      };
      this.recordEvent("start", "命中已授权的监控域名，自动开启事件检测");
      if (this.vmResult?.suspected) {
        this.recordEvent("vm_suspected", this.vmResult.reasons.join("；"));
      }
    } else {
      this.session.url = cleanUrl || this.session.url;
      if (title) this.session.title = String(title).slice(0, 150);
    }
    this._emitState();
    return this.session;
  }

  recordEvent(type, detail = "", urlOverride = null) {
    if (!this.session || this.session.endedAt) return null;
    const now = Date.now();
    const url = urlOverride !== null ? safeUrl(urlOverride) : this.session.url;
    const evt = {
      id: crypto.randomUUID(),
      at: now,
      sessionId: this.session.id,
      tabId: 1,
      url,
      type,
      name: EVENT_NAMES[type] || type,
      level: WARNING_TYPES.has(type) ? "warning" : "info",
      detail: String(detail || "").slice(0, 800),
      uploaded: false,
    };
    this.events.push(evt);
    if (evt.level === "warning") {
      this.session.warnings += 1;
    }
    this.session.lastEvent = evt.name;
    this.session.lastEventAt = evt.at;

    if (SWITCH_SIGNAL_TYPES.has(type) && now - (this.session.lastSwitchAt || 0) > 1500) {
      this.session.lastSwitchAt = now;
      const switchEvt = {
        ...evt,
        id: crypto.randomUUID(),
        type: "screen_switch",
        name: "切屏",
        level: "info",
        detail: "切屏信号：" + switchSignalLabel(type),
        uploaded: false,
      };
      this.events.push(switchEvt);

      if (this.share.state === "active" && this.session.remote?.id) {
        this.onTriggerBurstShot({
          eventId: switchEvt.id,
          sessionId: this.session.remote.id,
          url: this.session.url,
        });
      }
    }

    if (this.events.length > MAX_EVENTS) {
      this.events = this.events.slice(-MAX_EVENTS);
    }

    this._emitState();
    this.flushEvents().catch(() => {});
    return evt;
  }

  resetIdentity(reason) {
    if (!this.session || this.session.endedAt) return;
    this.session.identityError = "";
    if (this.session.remote) {
      if (this.share.state === "active") {
        this.recordEvent("screen_stop", reason);
      }
      this.retiredSessions.set(this.session.id, this.session.remote);
      this.session.remote = null;
      this.session.shareConfirmed = false;
      this.session.id = crypto.randomUUID();
      this.session.warnings = 0;
      this.session.lastSwitchAt = 0;
      this.onCaptureConfigChange(this.getCaptureConfig());
    }
    this._emitState();
  }

  async bindIdentity(identity) {
    if (!this.session || this.session.endedAt) return this.getExamStatus();
    const username = String(identity?.username || "").trim().slice(0, 120);
    if (!username || /[\x00-\x1f\x7f]/.test(username)) {
      return this.getExamStatus();
    }
    if (this.session.remote?.username === username) {
      return this.getExamStatus();
    }

    try {
      if (this.session.remote) {
        this.resetIdentity("账号已变更，结束向原账号上传");
      }

      const fingerprint = computeFingerprint(identity);
      const device = await buildDevicePayload(identity, this.policy?.features || {});
      if (device.vm) {
        this.vmResult = device.vm;
      }

      const headers = { "Content-Type": "application/json" };
      if (this.deployment.enrollmentToken) {
        headers.Authorization = "Bearer " + this.deployment.enrollmentToken;
      }

      const res = await fetch(`${this.deployment.serverUrl}/api/monitor/sessions`, {
        method: "POST",
        signal: AbortSignal.timeout(10000),
        headers,
        body: JSON.stringify({
          username,
          fingerprint,
          installationId: this.installationId,
          device,
        }),
      });

      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(body.error || `创建监控会话失败 (${res.status})`);
      }
      if (
        typeof body.sessionId !== "string" ||
        !/^[A-Za-z0-9_-]{8,100}$/.test(body.sessionId) ||
        typeof body.token !== "string" ||
        !body.token.trim()
      ) {
        throw new Error("监考服务器返回的会话信息无效");
      }

      this.session.remote = {
        id: body.sessionId,
        token: body.token,
        username,
        fingerprint,
        seq: 0,
      };
      this.session.identityError = "";

      if (this.share.state === "active" && !this.session.shareConfirmed) {
        this.recordEvent("screen_start", "整屏采集首帧已确认");
        this.session.shareConfirmed = true;
      }
      this.recordEvent("identity", "已绑定考试账号：" + username);

      this.onCaptureConfigChange(this.getCaptureConfig());
      this._emitState();
      return this.getExamStatus();
    } catch (err) {
      const msg = String(err?.message || "账号信息上报失败").slice(0, 160);
      if (!this.session.identityError) {
        this.recordEvent("screen_error", "账号信息上报失败：" + msg);
      }
      this.session.identityError = msg;
      this._emitState();
      return this.getExamStatus();
    }
  }

  getCaptureConfig() {
    return {
      serverUrl: this.deployment.serverUrl,
      websocketUrl: this.deployment.websocketUrl,
      interval: this.policy?.interval || 15,
      remote: this.session?.remote
        ? {
            id: this.session.remote.id,
            token: this.session.remote.token,
            username: this.session.remote.username,
          }
        : null,
      url: this.session?.url || this.policy?.examUrl || "",
    };
  }

  allocateNextShotSeq(sessionId) {
    const remote = this.session?.remote;
    if (this.share.state !== "active" || !remote || remote.id !== sessionId || this.session.endedAt) {
      return { ok: false, stale: true };
    }
    const seq = remote.seq++;
    return { ok: true, seq, url: this.session.url || "" };
  }

  updateShareState(state, error = "") {
    const prev = this.share.state;
    this.share.state = state;
    this.share.error = String(error || "");
    if (this.session && !this.session.endedAt) {
      this.session.blockReason = this.share.error;
      if (state === "active" && prev !== "active") {
        if (!this.session.shareConfirmed) {
          this.recordEvent("screen_start", "整屏采集首帧已确认");
          this.session.shareConfirmed = true;
        }
      } else if ((state === "stopped" || state === "failed") && prev !== state) {
        this.session.shareConfirmed = false;
        this.recordEvent("screen_stop", this.share.error || "共享已停止");
      }
    }
    this._emitState();
  }

  updateCaptureTelemetry({ wsConnected, shotCount, lastShotAt, liveViewers }) {
    if (typeof wsConnected === "boolean") this.share.wsConnected = wsConnected;
    if (typeof shotCount === "number") this.share.shotCount = shotCount;
    if (lastShotAt !== undefined) this.share.lastShotAt = lastShotAt;
    if (typeof liveViewers === "number") this.share.liveViewers = liveViewers;
    this._emitState();
  }

  async flushEvents() {
    if (this.uploading || !this.deployment.serverUrl || Date.now() < this.uploadBackoffUntil) {
      return;
    }
    this.uploading = true;
    try {
      const targets = new Map(this.retiredSessions);
      if (this.session?.remote) {
        targets.set(this.session.id, this.session.remote);
      }
      let firstErr = null;
      for (const [localId, remote] of targets.entries()) {
        const batch = this.events.filter((e) => e.sessionId === localId && !e.uploaded).slice(0, 100);
        if (!batch.length) continue;
        try {
          const payloadEvents = batch.map(({ uploaded, ...rest }) => rest);
          const res = await fetch(`${this.deployment.serverUrl}/api/sessions/${remote.id}/events`, {
            method: "POST",
            signal: AbortSignal.timeout(8000),
            headers: {
              "Content-Type": "application/json",
              Authorization: "Bearer " + remote.token,
            },
            body: JSON.stringify({ events: payloadEvents }),
          });
          if (!res.ok) {
            throw new Error("事件保存失败：" + res.status);
          }
          const json = await res.json().catch(() => ({}));
          const ackSet = new Set(json.acknowledged || []);
          for (const evt of batch) {
            if (ackSet.has(evt.id)) evt.uploaded = true;
          }
        } catch (err) {
          firstErr ||= err;
        }
      }

      // Clean up retired sessions whose events are all uploaded
      const pendingLocalIds = new Set(this.events.filter((e) => !e.uploaded).map((e) => e.sessionId));
      for (const localId of this.retiredSessions.keys()) {
        if (!pendingLocalIds.has(localId)) {
          this.retiredSessions.delete(localId);
        }
      }

      if (firstErr) {
        this.uploadBackoffUntil = Date.now() + 10000;
      }
    } finally {
      this.uploading = false;
    }
  }

  async endExam(reason = "考生点击结束考试") {
    if (this.session && !this.session.endedAt) {
      if (this.share.state === "active") {
        this.recordEvent("screen_stop", reason);
      }
      this.recordEvent("end", reason);
      await this.flushEvents().catch(() => {});

      const remote = this.session.remote;
      if (remote?.id && remote?.token) {
        const res = await fetch(`${this.deployment.serverUrl}/api/sessions/${remote.id}/end`, {
          method: "POST",
          signal: AbortSignal.timeout(8000),
          headers: { Authorization: "Bearer " + remote.token },
        });
        if (!res.ok) {
          throw new Error("结束状态未保存，请重试");
        }
      }
      this.session.endedAt = Date.now();
    }
    this.share = {
      state: "stopped",
      error: "",
      wsConnected: false,
      shotCount: this.share.shotCount,
      lastShotAt: this.share.lastShotAt,
      liveViewers: 0,
    };
    this._emitState();
    return { ok: true };
  }

  destroy() {
    clearInterval(this.uploadTimer);
  }
}

module.exports = { ProctorMonitor };

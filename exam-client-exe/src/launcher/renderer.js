"use strict";

(() => {
  const q = (sel) => document.querySelector(sel);
  const statusEl = q("#status");
  const openBtn = q("#open");
  const endBtn = q("#end");
  const reloadBtn = q("#reload");
  const serverEl = q("#meta-server");
  const platformEl = q("#meta-platform");
  const userEl = q("#meta-user");
  const shareEl = q("#meta-share");
  const streamEl = q("#meta-stream");
  const versionEl = q("#version-label");

  let policyReady = false;
  let busy = false;

  function setStatus(text, state = "info") {
    statusEl.textContent = text;
    statusEl.dataset.state = state;
  }

  function renderTelemetry(status) {
    if (!status) return;
    userEl.textContent = status.identityUsername || (status.identityError ? "识别失败" : "未登录");
    userEl.className = "info-val" + (status.identityUsername ? " ok" : "");

    const shareMap = {
      active: "整屏共享中",
      selecting: "正在开启共享…",
      stopped: "已停止",
      failed: "共享异常",
      awaiting: "未开启",
    };
    shareEl.textContent = shareMap[status.captureState] || "未开启";
    shareEl.className =
      "info-val" +
      (status.captureState === "active" ? " ok" : status.captureState === "failed" ? " warn" : "");

    const wsLabel = status.wsConnected
      ? status.liveViewers > 0
        ? `在线推流（${status.liveViewers} 监考观看中）`
        : "在线推流"
      : "未连接";
    streamEl.textContent = `${wsLabel} · 已截图 ${status.shotCount || 0} 张`;
    streamEl.className = "info-val" + (status.wsConnected ? " ok" : "");

    if (status.sharing && status.wsConnected && status.identityUsername) {
      setStatus(`实时监控运行中（考生：${status.identityUsername}）`, "live");
    } else if (status.sharing && !status.identityUsername) {
      setStatus("整屏共享已开启，请在考试平台登录账号", "ready");
    } else if (status.enabled && !status.sharing) {
      setStatus("考试窗口已打开，请阅读考试须知并开启整屏共享", "info");
    }
  }

  async function refreshPolicy() {
    if (busy) return;
    busy = true;
    openBtn.disabled = true;
    setStatus("正在连接监考服务器读取配置…", "loading");
    try {
      const res = await window.launcherBridge.loadPolicy();
      policyReady = true;
      platformEl.textContent = res.policy?.examUrl || "-";
      setStatus("考试平台已就绪，点击打开考试平台进入经院杯", "ready");
      renderTelemetry(res.status);
    } catch (err) {
      policyReady = false;
      setStatus(err?.message || "配置暂未就绪，请检查监考服务端后重试", "error");
    } finally {
      busy = false;
      openBtn.disabled = false;
    }
  }

  openBtn.addEventListener("click", async () => {
    if (busy) return;
    busy = true;
    openBtn.disabled = true;
    endBtn.disabled = true;
    try {
      if (!policyReady) {
        const loaded = await window.launcherBridge.loadPolicy();
        policyReady = true;
        platformEl.textContent = loaded.policy?.examUrl || "-";
      }
      const res = await window.launcherBridge.openExam();
      renderTelemetry(res.status);
    } catch (err) {
      setStatus(err?.message || "打开考试平台失败，请联系管理员重试", "error");
    } finally {
      busy = false;
      openBtn.disabled = false;
      endBtn.disabled = false;
    }
  });

  endBtn.addEventListener("click", async () => {
    if (busy) return;
    busy = true;
    endBtn.disabled = true;
    openBtn.disabled = true;
    try {
      const res = await window.launcherBridge.endExam();
      renderTelemetry(res.status);
      setStatus("本次监考已结束，屏幕共享已停止", "info");
    } catch (err) {
      setStatus(err?.message || "结束考试失败，请重试", "error");
    } finally {
      busy = false;
      endBtn.disabled = false;
      openBtn.disabled = false;
    }
  });

  reloadBtn.addEventListener("click", () => {
    refreshPolicy();
  });

  window.launcherBridge.onStatus((status) => {
    renderTelemetry(status);
  });

  (async () => {
    const info = await window.launcherBridge.getInfo();
    serverEl.textContent = info.deployment?.serverUrl || "-";
    platformEl.textContent = info.policy?.examUrl || "等待读取…";
    versionEl.textContent = `桌面版 v${info.version || "1.2.34"}`;
    renderTelemetry(info.status);
    await refreshPolicy();
  })().catch(() => {
    setStatus("客户端初始化失败，请联系管理员", "error");
    openBtn.disabled = false;
  });
})();

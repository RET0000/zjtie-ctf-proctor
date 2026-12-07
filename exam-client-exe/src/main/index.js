"use strict";

const path = require("node:path");
const {
  app,
  BrowserWindow,
  Menu,
  Tray,
  ipcMain,
  dialog,
  desktopCapturer,
  screen,
  shell,
  nativeImage,
} = require("electron");
const { loadDeploymentConfig } = require("./config");
const { detectVM } = require("./device");
const { ProctorMonitor } = require("./monitor");
const { configFromPolicy, matchesUrl, isAuthPageUrl, safeUrl } = require("../shared/core");

const APP_TITLE = "浙江经济职业技术学院 · 经院杯监考客户端";
const ICON_PATH = path.resolve(__dirname, "..", "..", "assets", "icons", "icon128.png");
const TRAY_ICON_PATH = path.resolve(__dirname, "..", "..", "assets", "icons", "icon16.png");

let deployment = null;
let monitor = null;
let launcherWin = null;
let examWin = null;
let captureWin = null;
let tray = null;
let isQuitting = false;
let blurDebounceTimer = null;

function createAppIcon(size = 32) {
  try {
    const img = nativeImage.createFromPath(ICON_PATH);
    if (!img.isEmpty()) {
      return size ? img.resize({ width: size, height: size }) : img;
    }
  } catch {
    // ignore
  }
  return undefined;
}

function sendToLauncher(channel, payload) {
  if (launcherWin && !launcherWin.isDestroyed()) {
    launcherWin.webContents.send(channel, payload);
  }
}

function sendToExam(channel, payload) {
  if (examWin && !examWin.isDestroyed()) {
    examWin.webContents.send(channel, payload);
  }
}

function sendToCapture(channel, payload) {
  if (captureWin && !captureWin.isDestroyed()) {
    captureWin.webContents.send(channel, payload);
  }
}

function broadcastStatus(status) {
  sendToLauncher("proctor:status", status);
  sendToExam("exam:status", status);
  updateTrayTooltip(status);
}

function updateTrayTooltip(status) {
  if (!tray || tray.isDestroyed()) return;
  const parts = ["浙江经济职业技术学院 · 经院杯"];
  if (status?.identityUsername) parts.push(`考生: ${status.identityUsername}`);
  if (status?.sharing) {
    parts.push(status.wsConnected ? "实时监控在线" : "整屏采集中");
  } else {
    parts.push("未开启共享");
  }
  tray.setToolTip(parts.join(" | "));
}

function createTray() {
  if (tray && !tray.isDestroyed()) return;
  try {
    const icon = nativeImage.createFromPath(TRAY_ICON_PATH);
    tray = new Tray(icon.isEmpty() ? (createAppIcon(16) || nativeImage.createEmpty()) : icon);
    tray.setToolTip(APP_TITLE);

    const menu = Menu.buildFromTemplate([
      {
        label: "打开控制面板",
        click: () => {
          if (launcherWin && !launcherWin.isDestroyed()) {
            launcherWin.show();
            launcherWin.focus();
          }
        },
      },
      {
        label: "显示考试窗口",
        click: () => {
          if (examWin && !examWin.isDestroyed()) {
            examWin.show();
            examWin.focus();
          }
        },
      },
      { type: "separator" },
      {
        label: "结束考试",
        click: async () => {
          await handleEndExam();
        },
      },
      {
        label: "退出程序",
        click: async () => {
          await handleQuitRequest();
        },
      },
    ]);

    tray.setContextMenu(menu);
    tray.on("double-click", () => {
      if (launcherWin && !launcherWin.isDestroyed()) {
        launcherWin.show();
        launcherWin.focus();
      }
    });
  } catch (err) {
    console.warn("[浙江经济职业技术学院][tray] 托盘初始化失败:", err.message);
    tray = null;
  }
}

function createLauncherWindow() {
  launcherWin = new BrowserWindow({
    width: 440,
    height: 540,
    minWidth: 380,
    minHeight: 460,
    resizable: true,
    title: APP_TITLE,
    icon: createAppIcon(64),
    autoHideMenuBar: true,
    backgroundColor: "#eef5ff",
    webPreferences: {
      preload: path.join(__dirname, "..", "launcher", "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  launcherWin.setMenuBarVisibility(false);
  launcherWin.loadFile(path.join(__dirname, "..", "launcher", "index.html"));

  launcherWin.on("close", (e) => {
    if (!isQuitting && examWin && !examWin.isDestroyed()) {
      e.preventDefault();
      launcherWin.hide();
    }
  });

  launcherWin.on("closed", () => {
    launcherWin = null;
  });
}

async function ensureCaptureWindow() {
  if (captureWin && !captureWin.isDestroyed()) {
    return captureWin;
  }

  captureWin = new BrowserWindow({
    width: 320,
    height: 240,
    show: false,
    skipTaskbar: true,
    title: "经院杯 · 屏幕采集服务",
    webPreferences: {
      preload: path.join(__dirname, "..", "capture", "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      backgroundThrottling: false,
    },
  });

  captureWin.webContents.session.setDisplayMediaRequestHandler(async (_request, callback) => {
    try {
      const sources = await desktopCapturer.getSources({
        types: ["screen"],
        thumbnailSize: { width: 1, height: 1 },
      });
      if (!sources.length) {
        callback({});
        return;
      }
      const primary = screen.getPrimaryDisplay();
      const chosen =
        sources.find((s) => String(s.display_id) === String(primary.id)) || sources[0];
      callback({ video: chosen });
    } catch (err) {
      console.error("[浙江经济职业技术学院][capture] 获取整屏源失败:", err);
      callback({});
    }
  });

  await captureWin.loadFile(path.join(__dirname, "..", "capture", "index.html"));

  captureWin.on("closed", () => {
    captureWin = null;
    if (monitor && monitor.share.state === "active") {
      monitor.updateShareState("stopped", "采集窗口意外关闭");
    }
  });

  return captureWin;
}

async function startScreenCapture() {
  const win = await ensureCaptureWindow();
  monitor.updateShareState("selecting", "");
  sendToCapture("capture:config", monitor.getCaptureConfig());

  const result = await win.webContents.executeJavaScript(
    `window.__captureController && window.__captureController.begin()`,
    true
  );

  if (!result || !result.ok) {
    const errMsg = result?.error || "屏幕共享未建立，请重试";
    monitor.updateShareState("failed", errMsg);
    throw new Error(errMsg);
  }
  return monitor.getExamStatus();
}

function stopScreenCapture(reason = "共享已停止") {
  if (captureWin && !captureWin.isDestroyed()) {
    sendToCapture("capture:stop", { reason });
  }
}

function buildExamWindowMenu() {
  const template = [
    {
      label: "导航",
      submenu: [
        {
          label: "后退",
          accelerator: "Alt+Left",
          click: () => {
            if (examWin && !examWin.isDestroyed() && examWin.webContents.navigationHistory.canGoBack()) {
              examWin.webContents.navigationHistory.goBack();
            }
          },
        },
        {
          label: "前进",
          accelerator: "Alt+Right",
          click: () => {
            if (examWin && !examWin.isDestroyed() && examWin.webContents.navigationHistory.canGoForward()) {
              examWin.webContents.navigationHistory.goForward();
            }
          },
        },
        {
          label: "刷新页面",
          accelerator: "F5",
          click: () => {
            if (examWin && !examWin.isDestroyed()) {
              examWin.webContents.reload();
            }
          },
        },
        {
          label: "回到考试平台首页",
          click: () => {
            if (examWin && !examWin.isDestroyed() && monitor.policy?.examUrl) {
              examWin.loadURL(monitor.policy.examUrl);
            }
          },
        },
      ],
    },
    {
      label: "视图",
      submenu: [
        {
          label: "切换全屏",
          accelerator: "F11",
          click: () => {
            if (examWin && !examWin.isDestroyed()) {
              examWin.setFullScreen(!examWin.isFullScreen());
            }
          },
        },
        {
          label: "显示监考控制台",
          click: () => {
            if (launcherWin && !launcherWin.isDestroyed()) {
              launcherWin.show();
              launcherWin.focus();
            }
          },
        },
      ],
    },
    {
      label: "考试",
      submenu: [
        {
          label: "结束考试",
          click: async () => {
            const { response } = await dialog.showMessageBox(examWin || launcherWin, {
              type: "question",
              buttons: ["取消", "确认结束考试"],
              defaultId: 0,
              cancelId: 0,
              title: "确认结束考试",
              message: "确定要结束本次监考并停止整屏共享吗？",
            });
            if (response === 1) {
              await handleEndExam();
            }
          },
        },
      ],
    },
  ];
  return Menu.buildFromTemplate(template);
}

async function openExamWindow() {
  if (!monitor.policy || !monitor.policy.examUrl) {
    throw new Error("请先连接监考服务器读取考试配置");
  }

  // Enforce VM check if enabled in policy
  if (monitor.policy.features?.vmCheck) {
    const vm = await detectVM(null);
    monitor.setVmResult(vm);
    if (vm.suspected && monitor.policy.features?.blockSuspectedVM) {
      throw new Error(`检测到疑似虚拟机环境（${vm.reasons.join("；")}），根据考试策略禁止进入考试`);
    }
  }

  if (examWin && !examWin.isDestroyed()) {
    examWin.show();
    examWin.focus();
    return { ok: true };
  }

  monitor.ensureSession(monitor.policy.examUrl, "考试平台");

  examWin = new BrowserWindow({
    width: 1320,
    height: 860,
    minWidth: 960,
    minHeight: 640,
    title: "经院杯 · 浙江经济职业技术学院考试平台",
    icon: createAppIcon(64),
    webPreferences: {
      preload: path.join(__dirname, "..", "exam", "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      partition: "persist:zjtie-exam",
    },
  });

  examWin.setMenu(buildExamWindowMenu());

  examWin.webContents.setWindowOpenHandler(({ url }) => {
    if (monitor.policy && matchesUrl(url, monitor.policy.domains)) {
      examWin.loadURL(url);
      return { action: "deny" };
    }
    if (/^https?:\/\//i.test(url)) {
      shell.openExternal(url).catch(() => {});
    }
    return { action: "deny" };
  });

  examWin.webContents.on("did-navigate", (_event, url) => {
    if (!monitor.policy) return;
    if (matchesUrl(url, monitor.policy.domains)) {
      const prevUrl = monitor.session?.url;
      monitor.ensureSession(url, examWin.getTitle());
      if (prevUrl && safeUrl(url) !== prevUrl) {
        if (isAuthPageUrl(url)) {
          monitor.resetIdentity("已返回登录页，等待识别考试账号");
        } else {
          monitor.recordEvent("navigation", "考试页面跳转", url);
        }
      }
      sendToCapture("capture:config", monitor.getCaptureConfig());
    } else {
      monitor.recordEvent("tab_away", "页面尝试离开指定考试域名：" + safeUrl(url), url);
    }
  });

  examWin.webContents.on("did-navigate-in-page", (_event, url) => {
    if (!monitor.policy) return;
    if (matchesUrl(url, monitor.policy.domains)) {
      const prevUrl = monitor.session?.url;
      monitor.ensureSession(url, examWin.getTitle());
      if (prevUrl && safeUrl(url) !== prevUrl && isAuthPageUrl(url)) {
        monitor.resetIdentity("已返回登录页，等待识别考试账号");
      }
      sendToCapture("capture:config", monitor.getCaptureConfig());
    }
  });

  examWin.on("blur", () => {
    clearTimeout(blurDebounceTimer);
    blurDebounceTimer = setTimeout(() => {
      if (!examWin || examWin.isDestroyed()) return;
      if (examWin.isFocused()) return;
      if (launcherWin && !launcherWin.isDestroyed() && launcherWin.isFocused()) {
        // Switching to our own proctor launcher window is mild window_away, not external app
        if (monitor.session && !monitor.session.endedAt && monitor.session.windowFocused) {
          monitor.session.windowFocused = false;
          monitor.recordEvent("window_away", "焦点切换至监考控制面板");
        }
        return;
      }
      if (monitor.session && !monitor.session.endedAt && monitor.session.windowFocused) {
        monitor.session.windowFocused = false;
        monitor.recordEvent("browser_blur", "考试窗口失去焦点，可能切换至其他应用程序");
      }
    }, 350);
  });

  examWin.on("focus", () => {
    clearTimeout(blurDebounceTimer);
    if (monitor.session && !monitor.session.endedAt && !monitor.session.windowFocused) {
      monitor.session.windowFocused = true;
      monitor.recordEvent("window_back", "考试窗口重新获得焦点");
    }
  });

  examWin.on("minimize", () => {
    if (monitor.session && !monitor.session.endedAt) {
      monitor.session.windowState = "minimized";
      monitor.session.windowFocused = false;
      monitor.recordEvent("minimized", "考试窗口最小化");
    }
  });

  examWin.on("restore", () => {
    if (monitor.session && !monitor.session.endedAt) {
      monitor.session.windowState = "normal";
      monitor.session.windowFocused = true;
      monitor.recordEvent("window_back", "考试窗口从最小化恢复");
    }
  });

  examWin.on("enter-full-screen", () => {
    if (monitor.session && !monitor.session.endedAt) {
      monitor.session.windowState = "fullscreen";
      monitor.recordEvent("window_fullscreen_enter", "进入窗口全屏");
    }
  });

  examWin.on("leave-full-screen", () => {
    if (monitor.session && !monitor.session.endedAt) {
      monitor.session.windowState = "normal";
      monitor.recordEvent("window_fullscreen_exit", "退出窗口全屏");
    }
  });

  examWin.on("close", async (e) => {
    if (isQuitting) return;
    if (monitor.session && !monitor.session.endedAt && monitor.share.state === "active") {
      e.preventDefault();
      const { response } = await dialog.showMessageBox(examWin, {
        type: "warning",
        buttons: ["继续考试", "结束考试并关闭"],
        defaultId: 0,
        cancelId: 0,
        title: "考试监控进行中",
        message: "当前正在进行整屏实时监控，关闭考试窗口将停止共享并结束本次会话，是否继续？",
      });
      if (response === 1) {
        await handleEndExam("考生关闭考试窗口").catch(() => {});
        if (examWin && !examWin.isDestroyed()) {
          examWin.destroy();
        }
      }
    }
  });

  examWin.on("closed", () => {
    examWin = null;
    if (!isQuitting && monitor.session && !monitor.session.endedAt) {
      stopScreenCapture("考试窗口已关闭");
      monitor.endExam("考试窗口已关闭").catch(() => {});
    }
    if (launcherWin && !launcherWin.isDestroyed()) {
      launcherWin.show();
    }
  });

  await examWin.loadURL(monitor.policy.examUrl);
  return { ok: true };
}

async function loadPlatformPolicy() {
  const res = await fetch(`${deployment.serverUrl}/api/policy`, {
    signal: AbortSignal.timeout(10000),
    cache: "no-store",
    redirect: "error",
  });
  if (!res.ok) {
    throw new Error(`读取考试配置失败：HTTP ${res.status}`);
  }
  const data = await res.json();
  const cfg = configFromPolicy(data.policy, deployment.serverUrl, deployment.enrollmentToken);
  monitor.setPolicy(cfg);

  if (cfg.features?.vmCheck) {
    detectVM(null)
      .then((vm) => monitor.setVmResult(vm))
      .catch(() => {});
  }
  return cfg;
}

async function handleEndExam(reason = "考生点击结束考试") {
  stopScreenCapture(reason);
  await monitor.endExam(reason);
  if (examWin && !examWin.isDestroyed()) {
    examWin.destroy();
    examWin = null;
  }
  if (captureWin && !captureWin.isDestroyed()) {
    captureWin.destroy();
    captureWin = null;
  }
  if (launcherWin && !launcherWin.isDestroyed()) {
    launcherWin.show();
    launcherWin.focus();
  }
  return { ok: true };
}

async function handleQuitRequest() {
  if (monitor?.session && !monitor.session.endedAt) {
    await handleEndExam("考生退出客户端").catch(() => {});
  }
  isQuitting = true;
  app.quit();
}

function registerIpcHandlers() {
  // Launcher IPC
  ipcMain.handle("launcher:get-info", () => ({
    deployment,
    policy: monitor.policy,
    status: monitor.getExamStatus(),
    version: app.getVersion(),
  }));

  ipcMain.handle("launcher:load-policy", async () => {
    const cfg = await loadPlatformPolicy();
    return { ok: true, policy: cfg, status: monitor.getExamStatus() };
  });

  ipcMain.handle("launcher:open-exam", async () => {
    if (!monitor.policy) {
      await loadPlatformPolicy();
    }
    await openExamWindow();
    return { ok: true, status: monitor.getExamStatus() };
  });

  ipcMain.handle("launcher:end-exam", async () => {
    await handleEndExam("考生点击结束考试");
    return { ok: true, status: monitor.getExamStatus() };
  });

  // Exam Page IPC
  ipcMain.handle("exam:hello", (_event, state) => {
    if (monitor.session && !monitor.session.endedAt && state) {
      monitor.session.page = state;
    }
    return monitor.getExamStatus();
  });

  ipcMain.handle("exam:heartbeat", (_event, state) => {
    if (monitor.session && !monitor.session.endedAt && state) {
      const prev = monitor.session.page;
      if (prev) {
        if (prev.visible !== state.visible) {
          monitor.recordEvent(state.visible ? "visible" : "hidden", "由页面状态校验检测");
        }
        if (prev.fullscreen !== state.fullscreen) {
          monitor.recordEvent(
            state.fullscreen ? "fullscreen_enter" : "fullscreen_exit",
            "由页面状态校验检测"
          );
        }
      }
      monitor.session.page = state;
    }
    return monitor.getExamStatus();
  });

  ipcMain.handle("exam:page-event", (_event, { eventName, state }) => {
    const allowed = new Set([
      "page_blur",
      "page_focus",
      "hidden",
      "visible",
      "fullscreen_exit",
      "fullscreen_enter",
    ]);
    if (monitor.session && !monitor.session.endedAt && allowed.has(eventName)) {
      const prop = {
        page_blur: "focused",
        page_focus: "focused",
        hidden: "visible",
        visible: "visible",
        fullscreen_exit: "fullscreen",
        fullscreen_enter: "fullscreen",
      }[eventName];
      const prev = monitor.session.page;
      if (!prev || prev[prop] !== state?.[prop]) {
        const detail =
          eventName === "page_blur"
            ? "页面焦点离开；可能切换应用或点击其他界面"
            : "由页面原生事件检测";
        monitor.recordEvent(eventName, detail);
      }
      if (state) monitor.session.page = state;
    }
    return monitor.getExamStatus();
  });

  ipcMain.handle("exam:identity", async (_event, payload) => {
    if (!monitor.session || monitor.session.endedAt) {
      return monitor.getExamStatus();
    }
    if (payload?.signedOut) {
      if (monitor.session.remote || monitor.session.identityError) {
        monitor.resetIdentity("已显示登录表单，等待识别考试账号");
      }
      return monitor.getExamStatus();
    }
    return monitor.bindIdentity(payload?.identity || {});
  });

  ipcMain.handle("exam:open-capture", async (_event, payload) => {
    if (!monitor.session || monitor.session.endedAt) {
      throw new Error("当前没有活动中的考试会话");
    }
    if (!monitor.session.noticeRead && payload?.read !== true) {
      throw new Error("请先阅读并同意考试须知");
    }
    monitor.session.noticeRead = true;
    if (monitor.share.state === "active" || monitor.share.state === "selecting") {
      return monitor.getExamStatus();
    }
    return startScreenCapture();
  });

  // Capture Window IPC
  ipcMain.handle("capture:get-config", () => monitor.getCaptureConfig());

  ipcMain.handle("capture:status", (_event, { state, error }) => {
    monitor.updateShareState(state, error || "");
    return { ok: true, config: monitor.getCaptureConfig() };
  });

  ipcMain.handle("capture:next-shot", (_event, { sessionId }) => {
    return monitor.allocateNextShotSeq(sessionId);
  });

  ipcMain.on("capture:telemetry", (_event, telemetry) => {
    monitor.updateCaptureTelemetry(telemetry || {});
  });
}

// Single-instance lock
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (examWin && !examWin.isDestroyed()) {
      if (examWin.isMinimized()) examWin.restore();
      examWin.show();
      examWin.focus();
    } else if (launcherWin && !launcherWin.isDestroyed()) {
      if (launcherWin.isMinimized()) launcherWin.restore();
      launcherWin.show();
      launcherWin.focus();
    }
  });

  app.whenReady().then(() => {
    deployment = loadDeploymentConfig(app);
    monitor = new ProctorMonitor({
      userDataDir: app.getPath("userData"),
      deployment,
      onStateChange: broadcastStatus,
      onTriggerBurstShot: (payload) => {
        sendToCapture("capture:switch-shot", payload);
      },
      onCaptureConfigChange: (cfg) => {
        sendToCapture("capture:config", cfg);
      },
    });

    registerIpcHandlers();
    createTray();
    createLauncherWindow();
  });

  app.on("before-quit", () => {
    isQuitting = true;
    monitor?.destroy();
  });

  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") {
      app.quit();
    }
  });
}

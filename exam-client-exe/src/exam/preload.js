"use strict";

const { ipcRenderer } = require("electron");
const { ExamStyles } = require("./styles");
const { mountExamToolbox } = require("./toolbox");

(() => {
  const isTopFrame = window === window.top;
  if (!isTopFrame) return;

  let enabled = false;
  let status = {};
  let overlayHost = null;
  let dialogEl = null;
  let noticeTextEl = null;
  let agreeCheckbox = null;
  let shareBtn = null;
  let identityBanner = null;
  let lockStyleSheet = null;
  let requestingShare = false;
  let shareError = "";

  let gzUser = "";
  let lastGzFetchAt = 0;
  let gzBusy = false;
  let identityBusy = false;
  let identityTimer = null;
  let lastSubmitted = null;
  let sawMetaAccount = false;

  const SEL_META = 'meta[name="exam-account"], [data-exam-account]';
  const SEL_ACCOUNT = ".account-name, [data-account-name]";
  const SEL_HEADER = 'header, nav, [role="banner"], [role="navigation"], .layui-header, .layui-nav';
  const SEL_LAYUI = "img.layui-nav-img";
  const SEL_PASSWORD = 'input[type="password"]:not([autocomplete="new-password"])';
  const SEL_WATCH = [SEL_META, SEL_ACCOUNT, SEL_LAYUI, SEL_PASSWORD].join(", ");

  function cleanUsername(raw) {
    const s = String(raw ?? "").trim();
    return s.length <= 120 && !/[\x00-\x1f\x7f]/.test(s) ? s : "";
  }

  function querySet(selector, extractor) {
    const out = new Set();
    for (const node of document.querySelectorAll(selector)) {
      const val = cleanUsername(extractor(node));
      if (val) out.add(val);
    }
    return out;
  }

  function singleValue(set) {
    return set.size === 1 ? set.values().next().value : "";
  }

  function detectAccountDom() {
    const metaSet = querySet(SEL_META, (el) => el.getAttribute("content") ?? el.getAttribute("data-exam-account"));
    if (metaSet.size) sawMetaAccount = true;

    const hasLoginForm = [...document.querySelectorAll(SEL_PASSWORD)].some(
      (el) =>
        el.getClientRects().length > 0 &&
        getComputedStyle(el).visibility === "visible" &&
        el.form?.querySelector('input[autocomplete="username"], input[name="username" i], input[name="userName" i], input[type="email"], input[type="text"]')
    );
    const signedOut = hasLoginForm || (sawMetaAccount && metaSet.size !== 1);

    let username = "";
    if (!signedOut) {
      if (sawMetaAccount) {
        username = singleValue(metaSet);
      } else {
        const headerSet = querySet(SEL_ACCOUNT, (el) =>
          el.closest(SEL_HEADER)
            ? el.getAttribute("data-account-name") || el.textContent.replace(/\s+/g, " ")
            : ""
        );
        username = headerSet.size
          ? singleValue(headerSet)
          : singleValue(
              querySet(
                SEL_LAYUI,
                (el) =>
                  el.getAttribute("title")?.trim() ||
                  [...(el.parentElement?.childNodes || [])]
                    .filter((n) => n.nodeType === Node.TEXT_NODE)
                    .map((n) => n.textContent)
                    .join(" ")
                    .replace(/\s+/g, " ")
              )
            );
      }
    }

    if (signedOut) {
      gzUser = "";
    } else if (!username && gzUser) {
      username = gzUser;
    }

    return { username, signedOut };
  }

  function getPageState() {
    const clamp = (v) => (Number.isFinite(v) ? Math.max(0, Math.min(1e6, Math.round(v))) : 0);
    return {
      visible: document.visibilityState === "visible",
      focused: document.hasFocus(),
      fullscreen: Boolean(document.fullscreenElement),
      width: clamp(window.innerWidth),
      height: clamp(window.innerHeight),
      pageWidth: clamp(document.documentElement?.scrollWidth || 0),
      pageHeight: clamp(document.documentElement?.scrollHeight || 0),
      screenWidth: clamp(window.screen.width),
      screenHeight: clamp(window.screen.height),
    };
  }

  function collectRendererInfo() {
    let gpu = null;
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      const ext = gl?.getExtension("WEBGL_debug_renderer_info");
      if (ext) {
        gpu = {
          renderer: gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || "",
          vendor: gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || "",
        };
      }
    } catch {
      gpu = null;
    }
    return {
      gpu,
      webdriver: navigator.webdriver === true,
    };
  }

  function closeModal() {
    dialogEl?.close();
    if (lockStyleSheet) {
      document.adoptedStyleSheets = document.adoptedStyleSheets.filter((s) => s !== lockStyleSheet);
      lockStyleSheet = null;
    }
  }

  function unmountOverlay() {
    closeModal();
    overlayHost?.remove();
    overlayHost = null;
  }

  async function onShareClick() {
    if (requestingShare || status.sharing || status.captureState === "selecting") return;
    requestingShare = true;
    shareError = "";
    renderOverlay();
    try {
      const next = await ipcRenderer.invoke("exam:open-capture", { read: true });
      if (next) applyStatus(next);
    } catch (err) {
      shareError = err?.message || "屏幕共享未建立，请重试";
    } finally {
      requestingShare = false;
      renderOverlay();
    }
  }

  function renderOverlay() {
    if (!enabled) {
      unmountOverlay();
      return;
    }
    if (!document.documentElement) return;

    if (!overlayHost || !overlayHost.isConnected) {
      overlayHost = document.createElement("div");
      overlayHost.style.cssText =
        "all:initial!important;position:fixed!important;inset:0!important;z-index:2147483647!important;display:block!important;pointer-events:none!important";
      const shadow = overlayHost.attachShadow({ mode: "closed" });

      const styleEl = document.createElement("style");
      styleEl.textContent = ExamStyles.page;

      mountExamToolbox(shadow);

      identityBanner = document.createElement("p");
      identityBanner.className = "identity-notice";
      identityBanner.setAttribute("role", "status");

      dialogEl = document.createElement("dialog");
      dialogEl.className = "panel";
      dialogEl.setAttribute("aria-labelledby", "exam-share-title");
      dialogEl.addEventListener("cancel", (e) => e.preventDefault());

      const header = document.createElement("div");
      header.className = "share-header";
      const icon = document.createElement("span");
      icon.className = "screen-icon";
      icon.setAttribute("aria-hidden", "true");
      const h2 = document.createElement("h2");
      h2.id = "exam-share-title";
      h2.textContent = "浙江经济职业技术学院 · 经院杯整屏监考";
      h2.tabIndex = -1;
      header.append(icon, h2);

      const card = document.createElement("div");
      card.className = "card";
      const noticeTitle = document.createElement("h2");
      noticeTitle.textContent = "考试须知";
      noticeTextEl = document.createElement("p");

      const row = document.createElement("label");
      row.className = "notice-row";
      agreeCheckbox = document.createElement("input");
      agreeCheckbox.type = "checkbox";
      agreeCheckbox.addEventListener("change", renderOverlay);
      row.append(agreeCheckbox, document.createTextNode("我已阅读并同意考试须知。"));

      shareBtn = document.createElement("button");
      shareBtn.type = "button";
      shareBtn.textContent = "阅读并分享整个屏幕";
      shareBtn.addEventListener("click", onShareClick);

      card.append(noticeTitle, noticeTextEl, row, shareBtn);
      dialogEl.append(header, card);
      shadow.append(styleEl, dialogEl, identityBanner);
    }

    const mountTarget = document.fullscreenElement || document.documentElement;
    if (overlayHost.parentNode !== mountTarget) {
      dialogEl.close();
      mountTarget.append(overlayHost);
    }

    if (status.sharing) {
      let bannerText = "";
      let bannerOk = false;
      if (status.identityUsername) {
        bannerText = status.wsConnected
          ? `经院杯实时监考在线 · 考生：${status.identityUsername}`
          : `整屏共享中 · 考生：${status.identityUsername}（正在连接监考服务…）`;
        bannerOk = Boolean(status.wsConnected);
      } else if (status.identityError) {
        bannerText = "考试账号接入失败，正在重试：" + status.identityError;
      } else {
        bannerText = "屏幕已共享，请登录考试平台以自动识别考生账号";
      }
      identityBanner.hidden = !bannerText;
      identityBanner.dataset.ok = String(bannerOk);
      if (identityBanner.textContent !== bannerText) {
        identityBanner.textContent = bannerText;
      }
      closeModal();
    } else {
      identityBanner.hidden = true;
      const notice =
        (status.examNotice || "请阅读考试须知并分享整个屏幕，开启共享后即可操作考试页面。") +
        (shareError || status.reason ? "\n\n提示：" + (shareError || status.reason) : "");
      if (noticeTextEl.textContent !== notice) {
        noticeTextEl.textContent = notice;
      }
      const busy = requestingShare || status.captureState === "selecting";
      shareBtn.textContent = busy ? "正在开启整屏共享…" : "阅读并分享整个屏幕";
      shareBtn.disabled = busy || !agreeCheckbox.checked;
      if (!dialogEl.open) {
        dialogEl.showModal();
      }
      if (!lockStyleSheet) {
        lockStyleSheet = new CSSStyleSheet();
        lockStyleSheet.replaceSync("html { overflow: hidden !important; }");
        document.adoptedStyleSheets = [...document.adoptedStyleSheets, lockStyleSheet];
      }
    }
  }

  function applyStatus(next) {
    if (!next || typeof next !== "object") return;
    if (next.enabled && typeof status.version === "number" && next.version < status.version) {
      return;
    }
    const wasEnabled = enabled;
    status = next;
    enabled = next.enabled === true;
    renderOverlay();
    if (enabled && !wasEnabled) {
      scheduleIdentityCheck();
    }
  }

  function pollGzProfile() {
    if (gzBusy || Date.now() - lastGzFetchAt < 2500) return;
    gzBusy = true;
    lastGzFetchAt = Date.now();
    fetch("/api/account/profile", { credentials: "include" })
      .then((res) => {
        if (res.status === 401 || res.status === 403) {
          if (gzUser || status.identityUsername) {
            gzUser = "";
            ipcRenderer.invoke("exam:identity", { signedOut: true }).then(applyStatus).catch(() => {});
          }
          return null;
        }
        return res.ok ? res.json() : null;
      })
      .then((json) => {
        if (!json) return;
        const u = cleanUsername(json.userName ?? json.username ?? json.name ?? "");
        if (u && u !== gzUser) {
          gzUser = u;
          scheduleIdentityCheck();
        }
      })
      .catch(() => {})
      .finally(() => {
        gzBusy = false;
      });
  }

  function scheduleIdentityCheck() {
    if (!enabled || identityBusy || identityTimer) return;
    identityTimer = setTimeout(async () => {
      identityTimer = null;
      if (!enabled) return;

      const { username, signedOut } = detectAccountDom();
      if (!signedOut && !username) {
        pollGzProfile();
      } else if (!signedOut && username && !status.identityUsername) {
        // already found username
      } else if (!signedOut && status.identityUsername) {
        // occasionally re-verify GZCTF session didn't sign out in SPA
        pollGzProfile();
      }

      if (signedOut && !status.identityUsername && !status.identityError) return;
      if (!signedOut && (!username || username === status.identityUsername)) return;

      const now = Date.now();
      if (lastSubmitted && lastSubmitted.username === username && now - lastSubmitted.at < 3500) {
        return;
      }

      lastSubmitted = { username, at: now };
      identityBusy = true;
      try {
        const next = await ipcRenderer.invoke(
          "exam:identity",
          signedOut
            ? { signedOut: true }
            : {
                identity: {
                  username,
                  platform: navigator.platform,
                  language: navigator.language,
                  timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
                  hardwareConcurrency: navigator.hardwareConcurrency,
                  screen: `${window.screen.width}x${window.screen.height}`,
                  colorDepth: window.screen.colorDepth,
                  userAgent: navigator.userAgent,
                  renderer: collectRendererInfo(),
                },
              }
        );
        applyStatus(next);
      } finally {
        identityBusy = false;
        scheduleIdentityCheck();
      }
    }, 150);
  }

  function sendPageEvent(eventName) {
    if (!enabled) return;
    ipcRenderer
      .invoke("exam:page-event", { eventName, state: getPageState() })
      .then(applyStatus)
      .catch(() => {});
  }

  ipcRenderer.on("exam:status", (_ev, next) => applyStatus(next));

  window.addEventListener(
    "focus",
    (e) => {
      if (e.isTrusted && e.target === window) sendPageEvent("page_focus");
    },
    true
  );
  window.addEventListener(
    "blur",
    (e) => {
      if (e.isTrusted && e.target === window) sendPageEvent("page_blur");
    },
    true
  );
  document.addEventListener(
    "visibilitychange",
    (e) => {
      if (e.isTrusted) sendPageEvent(document.hidden ? "hidden" : "visible");
    },
    true
  );
  document.addEventListener(
    "fullscreenchange",
    (e) => {
      if (e.isTrusted) {
        sendPageEvent(document.fullscreenElement ? "fullscreen_enter" : "fullscreen_exit");
        renderOverlay();
      }
    },
    true
  );

  let resizeTimer = null;
  window.addEventListener(
    "resize",
    () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        if (enabled) {
          ipcRenderer.invoke("exam:heartbeat", getPageState()).then(applyStatus).catch(() => {});
        }
      }, 500);
    },
    true
  );

  const observer = new MutationObserver((mutations) => {
    const relevant = mutations.some(({ target, addedNodes, removedNodes }) => {
      const parent = target.nodeType === Node.TEXT_NODE ? target.parentElement : target;
      if (parent?.closest?.(SEL_WATCH)) return true;
      for (const n of [...addedNodes, ...removedNodes]) {
        if (n?.matches?.(SEL_WATCH) || n?.querySelector?.(SEL_WATCH)) return true;
      }
      return false;
    });
    if (relevant) scheduleIdentityCheck();
  });

  function startObserver() {
    if (document.documentElement) {
      observer.observe(document.documentElement, {
        childList: true,
        subtree: true,
        attributes: true,
        characterData: true,
        attributeFilter: ["title", "class", "content", "name", "data-exam-account", "data-account-name", "hidden"],
      });
    }
  }

  function bootstrap() {
    startObserver();
    renderOverlay();
    ipcRenderer
      .invoke("exam:hello", getPageState())
      .then((next) => {
        applyStatus(next);
        scheduleIdentityCheck();
      })
      .catch(() => {});
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootstrap, { once: true });
  } else {
    bootstrap();
  }

  setInterval(() => {
    if (!enabled) return;
    renderOverlay();
    ipcRenderer.invoke("exam:heartbeat", getPageState()).then(applyStatus).catch(() => {});
    scheduleIdentityCheck();
  }, 4000);
})();

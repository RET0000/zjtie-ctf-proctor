import { closeTopbarAlertPanel, initTopbarGlobalControls, stopGlobalSync } from "./js/alerts.js";
import { setUnauthorizedHandler } from "./js/api.js";
import { closeLightbox, initLightbox, isLightboxOpen } from "./js/lightbox.js";
import { closeActiveModal, isModalOpen } from "./js/ui.js";
import { renderSessionDetail } from "./js/views/detail.js";
import { renderLogin } from "./js/views/login.js";
import { renderMaintenance } from "./js/views/maintenance.js";
import { renderSessions } from "./js/views/sessions.js";
import { renderSettings } from "./js/views/settings.js";

const appEl = document.getElementById("app");
const topbarEl = document.getElementById("topbar");
const navSessionsEl = document.getElementById("nav-sessions");
const navSettingsEl = document.getElementById("nav-settings");
const navMaintenanceEl = document.getElementById("nav-maintenance");
const logoutBtn = document.getElementById("logout-btn");

let pollTimer = null;
let activeCleanup = null;

function setActiveNav(navKey) {
  navSessionsEl?.classList.toggle("active", navKey === "sessions");
  navSettingsEl?.classList.toggle("active", navKey === "settings");
  navMaintenanceEl?.classList.toggle("active", navKey === "maintenance");
}

function clearPageState() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  if (activeCleanup) {
    try { activeCleanup(); } catch {}
    activeCleanup = null;
  }
}

function createRouteContext() {
  return {
    appEl,
    topbarEl,
    setActiveNav,
    registerCleanup(fn) {
      activeCleanup = fn;
    },
    setPollTimer(timerId) {
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = timerId;
    },
  };
}

function bindGlobalEscapeFallback() {
  window.addEventListener("keydown", (evt) => {
    if (evt.key !== "Escape" || isModalOpen() || isLightboxOpen()) return;
    if (closeTopbarAlertPanel()) {
      evt.preventDefault();
      return;
    }
    const active = document.activeElement;
    if (active instanceof HTMLElement && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName)) {
      active.blur();
    }
  });
}

function bindLogoutAction() {
  logoutBtn.addEventListener("click", async () => {
    stopGlobalSync();
    await fetch("/admin/api/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }).catch(() => {});
    location.hash = "#/login";
  });
}

function route() {
  clearPageState();
  closeActiveModal();
  if (isLightboxOpen()) closeLightbox();
  const ctx = createRouteContext();
  const hash = location.hash || "#/sessions";
  if (hash === "#/login") {
    renderLogin(ctx);
  } else if (hash === "#/settings") {
    renderSettings(ctx);
  } else if (hash === "#/maintenance") {
    renderMaintenance(ctx);
  } else if (hash.startsWith("#/session/")) {
    renderSessionDetail(ctx, decodeURIComponent(hash.slice("#/session/".length)));
  } else {
    renderSessions(ctx);
  }
}

setUnauthorizedHandler(() => {
  stopGlobalSync();
  location.hash = "#/login";
});
initLightbox();
initTopbarGlobalControls();
bindGlobalEscapeFallback();
bindLogoutAction();
window.addEventListener("hashchange", route);
route();

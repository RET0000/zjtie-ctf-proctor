import { closeTopbarAlertPanel, closeTopbarProctorPanel, initTopbarGlobalControls, startGlobalSync, stopGlobalSync } from "./js/alerts.js";
import { clearCurrentProctor, getCurrentProctor, setUnauthorizedHandler } from "./js/api.js";
import { closeLightbox, initLightbox, isLightboxOpen } from "./js/lightbox.js";
import { closeActiveModal, createElement, icon, isModalOpen, showToast } from "./js/ui.js";
import { renderLogin } from "./js/views/login.js";

const app = document.getElementById("app");
const topbar = document.getElementById("topbar");
const routes = {
  sessions: () => import("./js/views/sessions.js").then(m => m.renderSessions),
  session: () => import("./js/views/detail.js").then(m => m.renderSessionDetail),
  proctors: () => import("./js/views/proctors.js").then(m => m.renderProctors),
  settings: () => import("./js/views/settings.js").then(m => m.renderSettings),
  maintenance: () => import("./js/views/maintenance.js").then(m => m.renderMaintenance),
};

let currentPage;
function createPage() {
  currentPage?.abort();
  closeActiveModal();
  if (isLightboxOpen()) closeLightbox();
  closeTopbarAlertPanel();
  closeTopbarProctorPanel();

  // A late response may only modify the detached page that requested it.
  const controller = new AbortController();
  currentPage = controller;
  const { signal } = controller;
  const appEl = createElement("div", { class: "page-body" });
  app.replaceChildren(appEl);
  const registerCleanup = (fn) => {
    if (signal.aborted) fn();
    else signal.addEventListener("abort", fn, { once: true });
  };
  return { appEl, signal, registerCleanup, setPollTimer: id => registerCleanup(() => clearInterval(id)) };
}

async function route() {
  const ctx = createPage();
  const hash = location.hash;
  const key = hash.startsWith("#/session/") ? "session" : hash.slice(2);
  if (key === "login") {
    topbar.hidden = true;
    stopGlobalSync();
    clearCurrentProctor();
    renderLogin(ctx);
    return;
  }
  const page = Object.hasOwn(routes, key) ? key : "sessions";
  const active = page === "session" ? "sessions" : page;
  for (const link of topbar.querySelectorAll("nav > a")) {
    const selected = link.id === "nav-" + active;
    link.classList.toggle("active", selected);
    if (selected) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const loading = createElement("div", { class: "page-loading", role: "status", text: "正在加载…" });
  ctx.appEl.append(loading);
  try {
    // Check authentication once before starting the stream or loading protected data.
    await startGlobalSync();
    if (ctx.signal.aborted || hash !== location.hash) return;
    if (!getCurrentProctor()) throw new Error("无法获取登录信息，请重试");
    topbar.hidden = false;
    const render = await routes[page]();
    if (ctx.signal.aborted || hash !== location.hash) return;
    await render(ctx, page === "session" ? decodeURIComponent(hash.slice(10)) : undefined);
    loading.remove();
  } catch (err) {
    if (ctx.signal.aborted || hash !== location.hash) return;
    ctx.appEl.replaceChildren(createElement("div", { class: "alert alert-error", role: "alert" }, [
      err.message, createElement("button", { class: "btn btn-secondary btn-sm", text: "重试", onclick: route }),
    ]));
  }
}

function returnToLogin() {
  currentPage?.abort();
  stopGlobalSync();
  clearCurrentProctor();
  location.hash = "#/login";
}

document.getElementById("logout-btn").addEventListener("click", async () => {
  try {
    const res = await fetch("/admin/api/logout", {
      method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: "{}",
    });
    if (!res.ok && res.status !== 401) throw new Error();
    returnToLogin();
  } catch {
    showToast({ kind: "error", message: "退出登录失败，请检查网络后重试" });
  }
});

window.addEventListener("keydown", (evt) => {
  if (evt.key !== "Escape" || isModalOpen() || isLightboxOpen()) return;
  if (closeTopbarAlertPanel() || closeTopbarProctorPanel()) {
    evt.preventDefault();
    return;
  }
  const active = document.activeElement;
  if (active?.matches("input, textarea, select")) active.blur();
});

for (const item of topbar.querySelectorAll("[data-icon]")) item.prepend(icon(item.dataset.icon));
setUnauthorizedHandler(returnToLogin);
initLightbox();
initTopbarGlobalControls();
window.addEventListener("hashchange", route);
route();

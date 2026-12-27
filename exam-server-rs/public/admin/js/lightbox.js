import { isModalOpen } from "./ui.js";

export function shotUrl(sessionId, shot) {
  // A replacement can reuse a sequence number. Keep unchanged thumbnail URLs stable.
  const version = shot.receivedAt == null ? "" : `?v=${encodeURIComponent(shot.receivedAt)}`;
  return `/admin/api/sessions/${encodeURIComponent(sessionId)}/screenshots/${shot.seq}${version}`;
}

const lightboxEls = {
  root: document.getElementById("lightbox"),
  backdrop: document.querySelector("#lightbox .lightbox-backdrop"),
  stage: document.getElementById("lightbox-stage"),
  img: document.getElementById("lightbox-img"),
  caption: document.getElementById("lightbox-caption"),
  counter: document.getElementById("lightbox-counter"),
  prevBtn: document.getElementById("lightbox-prev"),
  nextBtn: document.getElementById("lightbox-next"),
  zoomOutBtn: document.getElementById("lightbox-zoom-out"),
  zoomInBtn: document.getElementById("lightbox-zoom-in"),
  zoomLabel: document.getElementById("lightbox-zoom-label"),
  fitBtn: document.getElementById("lightbox-fit-btn"),
  actualBtn: document.getElementById("lightbox-actual-btn"),
  downloadBtn: document.getElementById("lightbox-download-btn"),
  closeBtn: document.getElementById("lightbox-close"),
  burstControls: document.getElementById("lightbox-burst-controls"),
  playBtn: document.getElementById("lightbox-play-btn"),
  speedBtn: document.getElementById("lightbox-speed-btn"),
};

const lightboxState = {
  items: [],
  index: 0,
  isBurst: false,
  zoom: 1,
  zoomMode: "fit",
  panX: 0,
  panY: 0,
  dragging: false,
  dragStartX: 0,
  dragStartY: 0,
  dragOrigX: 0,
  dragOrigY: 0,
  playing: false,
  speed: 1,
  playTimer: null,
};

export function isLightboxOpen() {
  return Boolean(lightboxEls.root && !lightboxEls.root.hidden);
}

function stopLightboxPlayback() {
  if (lightboxState.playTimer) {
    clearInterval(lightboxState.playTimer);
    lightboxState.playTimer = null;
  }
  lightboxState.playing = false;
  lightboxEls.playBtn.textContent = "▶ 自动轮播";
}

function applyLightboxTransform() {
  const canPan = lightboxState.zoom > 1.01;
  if (!canPan) {
    lightboxState.panX = 0;
    lightboxState.panY = 0;
  }
  lightboxEls.img.style.transform = `translate(${lightboxState.panX}px, ${lightboxState.panY}px) scale(${lightboxState.zoom})`;
  lightboxEls.stage.classList.toggle("can-pan", canPan);
  lightboxEls.zoomLabel.textContent =
    lightboxState.zoomMode === "fit"
      ? "适应"
      : lightboxState.zoomMode === "actual"
        ? "1:1"
        : `${Math.round(lightboxState.zoom * 100)}%`;
}

function resetLightboxZoom() {
  lightboxState.zoom = 1;
  lightboxState.zoomMode = "fit";
  lightboxState.panX = 0;
  lightboxState.panY = 0;
  applyLightboxTransform();
}

function setLightboxActualZoom() {
  const natW = lightboxEls.img.naturalWidth || 0;
  const natH = lightboxEls.img.naturalHeight || 0;
  const curW = lightboxEls.img.clientWidth || 0;
  const curH = lightboxEls.img.clientHeight || 0;
  const ratio = natW && curW && natH && curH ? Math.max(natW / curW, natH / curH) : 1;
  lightboxState.zoom = Math.max(1, Math.min(8, ratio));
  lightboxState.zoomMode = "actual";
  lightboxState.panX = 0;
  lightboxState.panY = 0;
  applyLightboxTransform();
}

function adjustLightboxZoom(factor) {
  const nextZoom = Math.max(1, Math.min(8, lightboxState.zoom * factor));
  lightboxState.zoom = nextZoom <= 1.02 ? 1 : nextZoom;
  lightboxState.zoomMode = lightboxState.zoom === 1 ? "fit" : "custom";
  applyLightboxTransform();
}

function renderLightboxItem() {
  const total = lightboxState.items.length;
  if (total === 0) return;
  const item = lightboxState.items[lightboxState.index];
  lightboxEls.img.src = item.src;
  lightboxEls.caption.textContent = item.caption || "";
  lightboxEls.caption.title = item.caption || "";
  lightboxEls.counter.textContent = `${lightboxState.index + 1} / ${total}`;
  lightboxEls.downloadBtn.href = item.src;
  lightboxEls.downloadBtn.download = item.filename || `evidence-${lightboxState.index + 1}.jpg`;
  lightboxEls.prevBtn.disabled = lightboxState.index <= 0;
  lightboxEls.nextBtn.disabled = lightboxState.index >= total - 1;
  lightboxEls.prevBtn.hidden = total <= 1;
  lightboxEls.nextBtn.hidden = total <= 1;
  lightboxEls.burstControls.hidden = !(lightboxState.isBurst && total > 1);
  lightboxEls.speedBtn.textContent = `${lightboxState.speed}x`;
  resetLightboxZoom();
}

function stepLightbox(delta, wrap = false) {
  const total = lightboxState.items.length;
  if (total <= 1) return;
  let nextIdx = lightboxState.index + delta;
  if (wrap) nextIdx = (nextIdx + total) % total;
  else nextIdx = Math.max(0, Math.min(total - 1, nextIdx));
  if (nextIdx === lightboxState.index) return;
  lightboxState.index = nextIdx;
  renderLightboxItem();
}

function startLightboxPlaybackTimer() {
  if (lightboxState.playTimer) clearInterval(lightboxState.playTimer);
  const intervalMs = lightboxState.speed === 2 ? 600 : 1200;
  lightboxState.playTimer = setInterval(() => stepLightbox(1, true), intervalMs);
}

function toggleLightboxPlayback() {
  if (!lightboxState.isBurst || lightboxState.items.length <= 1) return;
  if (lightboxState.playing) {
    stopLightboxPlayback();
    return;
  }
  lightboxState.playing = true;
  lightboxEls.playBtn.textContent = "⏸ 暂停轮播";
  startLightboxPlaybackTimer();
}

function toggleLightboxSpeed() {
  lightboxState.speed = lightboxState.speed === 1 ? 2 : 1;
  lightboxEls.speedBtn.textContent = `${lightboxState.speed}x`;
  if (lightboxState.playing) startLightboxPlaybackTimer();
}

export function openLightbox(itemsOrSrc, indexOrCaption = 0, options = {}) {
  stopLightboxPlayback();
  if (Array.isArray(itemsOrSrc)) {
    lightboxState.items = itemsOrSrc.filter((item) => item && item.src);
    lightboxState.index = Math.max(0, Math.min(Number(indexOrCaption || 0), lightboxState.items.length - 1));
    lightboxState.isBurst = Boolean(options.isBurst);
  } else {
    lightboxState.items = [{ src: itemsOrSrc, caption: String(indexOrCaption || ""), filename: options.filename }];
    lightboxState.index = 0;
    lightboxState.isBurst = false;
  }
  if (lightboxState.items.length === 0) return;
  lightboxEls.root.hidden = false;
  renderLightboxItem();
}

export function closeLightbox() {
  stopLightboxPlayback();
  lightboxState.dragging = false;
  lightboxEls.stage.classList.remove("panning", "can-pan");
  lightboxEls.root.hidden = true;
  lightboxEls.img.removeAttribute("src");
}

function bindLightboxControls() {
  lightboxEls.closeBtn.addEventListener("click", closeLightbox);
  lightboxEls.backdrop.addEventListener("click", closeLightbox);
  lightboxEls.prevBtn.addEventListener("click", () => { stopLightboxPlayback(); stepLightbox(-1); });
  lightboxEls.nextBtn.addEventListener("click", () => { stopLightboxPlayback(); stepLightbox(1); });
  lightboxEls.zoomOutBtn.addEventListener("click", () => adjustLightboxZoom(1 / 1.25));
  lightboxEls.zoomInBtn.addEventListener("click", () => adjustLightboxZoom(1.25));
  lightboxEls.fitBtn.addEventListener("click", resetLightboxZoom);
  lightboxEls.actualBtn.addEventListener("click", setLightboxActualZoom);
  lightboxEls.playBtn.addEventListener("click", toggleLightboxPlayback);
  lightboxEls.speedBtn.addEventListener("click", toggleLightboxSpeed);
  lightboxEls.img.addEventListener("dblclick", () => {
    if (lightboxState.zoom > 1.05) resetLightboxZoom();
    else setLightboxActualZoom();
  });
}

function bindLightboxPanAndZoom() {
  lightboxEls.stage.addEventListener("wheel", (evt) => {
    if (!isLightboxOpen()) return;
    evt.preventDefault();
    adjustLightboxZoom(evt.deltaY < 0 ? 1.15 : 1 / 1.15);
  }, { passive: false });
  lightboxEls.stage.addEventListener("mousedown", (evt) => {
    if (evt.button !== 0 || lightboxState.zoom <= 1.01) return;
    if (evt.target instanceof HTMLElement && evt.target.closest("button")) return;
    evt.preventDefault();
    lightboxState.dragging = true;
    lightboxState.dragStartX = evt.clientX;
    lightboxState.dragStartY = evt.clientY;
    lightboxState.dragOrigX = lightboxState.panX;
    lightboxState.dragOrigY = lightboxState.panY;
    lightboxEls.stage.classList.add("panning");
  });
  window.addEventListener("mousemove", (evt) => {
    if (!lightboxState.dragging) return;
    lightboxState.panX = lightboxState.dragOrigX + (evt.clientX - lightboxState.dragStartX);
    lightboxState.panY = lightboxState.dragOrigY + (evt.clientY - lightboxState.dragStartY);
    applyLightboxTransform();
  });
  window.addEventListener("mouseup", () => {
    if (!lightboxState.dragging) return;
    lightboxState.dragging = false;
    lightboxEls.stage.classList.remove("panning");
  });
}

function bindLightboxKeyboard() {
  window.addEventListener("keydown", (evt) => {
    if (!isLightboxOpen() || isModalOpen()) return;
    if (evt.key === "Escape") { evt.preventDefault(); closeLightbox(); }
    else if (evt.key === "ArrowLeft") { evt.preventDefault(); stopLightboxPlayback(); stepLightbox(-1); }
    else if (evt.key === "ArrowRight") { evt.preventDefault(); stopLightboxPlayback(); stepLightbox(1); }
    else if (evt.key === " " && lightboxState.isBurst && lightboxState.items.length > 1) {
      evt.preventDefault();
      toggleLightboxPlayback();
    }
  });
}

export function initLightbox() {
  bindLightboxControls();
  bindLightboxPanAndZoom();
  bindLightboxKeyboard();
}

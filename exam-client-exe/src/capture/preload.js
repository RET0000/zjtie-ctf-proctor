"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("captureBridge", {
  getConfig: () => ipcRenderer.invoke("capture:get-config"),
  reportStatus: (state, error = "") => ipcRenderer.invoke("capture:status", { state, error }),
  allocateNextShot: (sessionId) => ipcRenderer.invoke("capture:next-shot", { sessionId }),
  sendTelemetry: (telemetry) => ipcRenderer.send("capture:telemetry", telemetry),
  onConfig: (cb) => ipcRenderer.on("capture:config", (_e, cfg) => cb(cfg)),
  onSwitchShot: (cb) => ipcRenderer.on("capture:switch-shot", (_e, payload) => cb(payload)),
  onStop: (cb) => ipcRenderer.on("capture:stop", (_e, payload) => cb(payload)),
});

"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("launcherBridge", {
  getInfo: () => ipcRenderer.invoke("launcher:get-info"),
  loadPolicy: () => ipcRenderer.invoke("launcher:load-policy"),
  openExam: () => ipcRenderer.invoke("launcher:open-exam"),
  endExam: () => ipcRenderer.invoke("launcher:end-exam"),
  onStatus: (cb) => ipcRenderer.on("proctor:status", (_e, status) => cb(status)),
});

"use strict";

const os = require("node:os");
const { execFile } = require("node:child_process");
const { screen } = require("electron");

const VM_HARDWARE_KEYWORDS = [
  "vmware",
  "virtualbox",
  "vbox",
  "innotek",
  "qemu",
  "bochs",
  "parallels",
  "xen",
  "kvm",
  "bhyve",
  "virtual machine",
  "openstack",
];

const VM_GPU_KEYWORDS = [
  "vmware",
  "virtualbox",
  "vbox",
  "svga3d",
  "qemu",
  "parallels",
  "virgl",
  "llvmpipe",
  "bochs",
];

function queryWindowsBiosRegistry() {
  if (process.platform !== "win32") {
    return Promise.resolve({});
  }
  return new Promise((resolve) => {
    execFile(
      "reg.exe",
      ["query", "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS"],
      { timeout: 2500, windowsHide: true },
      (err, stdout) => {
        if (err || !stdout) {
          resolve({});
          return;
        }
        const info = {};
        for (const line of stdout.split(/\r?\n/)) {
          const match = line.match(/^\s*([A-Za-z0-9_]+)\s+REG_SZ\s+(.*)$/);
          if (match) {
            info[match[1]] = match[2].trim();
          }
        }
        resolve(info);
      }
    );
  });
}

async function detectVM(rendererGpu = null) {
  const reasons = [];
  const bios = await queryWindowsBiosRegistry();
  const sysMfg = String(bios.SystemManufacturer || "");
  const sysProd = String(bios.SystemProductName || "");
  const biosVendor = String(bios.BIOSVendor || "");
  const baseBoard = String(bios.BaseBoardProduct || "");

  const hwText = `${sysMfg} ${sysProd} ${biosVendor} ${baseBoard}`.toLowerCase();
  for (const kw of VM_HARDWARE_KEYWORDS) {
    if (hwText.includes(kw)) {
      reasons.push(`系统硬件特征命中: ${kw}`);
      break;
    }
  }

  const cpus = os.cpus() || [];
  const cpuModel = String(cpus[0]?.model || "").toLowerCase();
  if (cpuModel.includes("qemu") || cpuModel.includes("virtual cpu") || cpuModel.includes("kvm")) {
    reasons.push(`CPU 型号特征命中: ${cpus[0]?.model}`);
  }

  const gpuRenderer = String(rendererGpu?.renderer || "").toLowerCase();
  const gpuVendor = String(rendererGpu?.vendor || "").toLowerCase();
  const gpuText = `${gpuVendor} ${gpuRenderer}`;
  for (const kw of VM_GPU_KEYWORDS) {
    if (gpuText.includes(kw)) {
      reasons.push(`GPU 渲染器特征命中: ${rendererGpu?.renderer || kw}`);
      break;
    }
  }

  return {
    checked: true,
    suspected: reasons.length > 0,
    reasons,
    systemManufacturer: sysMfg || null,
    systemProductName: sysProd || null,
  };
}

function collectSystemHardware() {
  const cpus = os.cpus() || [];
  const primaryDisplay = screen.getPrimaryDisplay();
  const displays = screen.getAllDisplays().map((d) => ({
    width: Math.round((d.bounds?.width || d.size?.width || 0) * (d.scaleFactor || 1)),
    height: Math.round((d.bounds?.height || d.size?.height || 0) * (d.scaleFactor || 1)),
    isPrimary: d.id === primaryDisplay.id,
    isInternal: Boolean(d.internal),
  }));

  return {
    cpu: {
      archName: process.arch,
      modelName: cpus[0]?.model ? cpus[0].model.trim() : "",
      numOfProcessors: cpus.length || os.availableParallelism?.() || 1,
    },
    memoryGiB: Math.max(1, Math.round(os.totalmem() / 1024 ** 3)),
    displays,
  };
}

async function buildDevicePayload(identity = {}, features = {}) {
  const base = {
    platform: identity.platform || `${process.platform} (${os.release()})`,
    browser: identity.userAgent || `ZJTIE-ExamClient/${process.versions.electron || "desktop"}`,
    language: identity.language || "zh-CN",
    timezone: identity.timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || null,
    hardwareConcurrency: identity.hardwareConcurrency || (os.cpus() || []).length || null,
    gpu: identity.renderer?.gpu || null,
    webdriver: identity.renderer?.webdriver === true,
    clientType: "desktop-exe",
  };

  let hardware = {};
  if (features.collectDevice !== false) {
    try {
      hardware = collectSystemHardware();
    } catch (err) {
      console.warn("[浙江经济职业技术学院][device] 硬件采集失败:", err.message);
    }
  }

  let vm = null;
  if (features.vmCheck !== false) {
    try {
      vm = await detectVM(identity.renderer?.gpu || null);
    } catch (err) {
      console.warn("[浙江经济职业技术学院][device] 虚拟机检测失败:", err.message);
    }
  }

  return {
    ...hardware,
    ...base,
    ...(vm ? { vm } : {}),
  };
}

module.exports = {
  detectVM,
  collectSystemHardware,
  buildDevicePayload,
};

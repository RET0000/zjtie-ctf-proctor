use crate::core::PolicyFeatures;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

const VM_HARDWARE_KEYWORDS: &[&str] = &[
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

const VM_GPU_KEYWORDS: &[&str] = &[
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub width: u32,
    pub height: u32,
    #[serde(rename = "isPrimary")]
    pub is_primary: bool,
    #[serde(rename = "isInternal")]
    pub is_internal: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuInfo {
    #[serde(rename = "archName")]
    pub arch_name: String,
    #[serde(rename = "modelName")]
    pub model_name: String,
    #[serde(rename = "numOfProcessors")]
    pub num_of_processors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuInfo {
    pub vendor: String,
    pub renderer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmCheckResult {
    pub checked: bool,
    pub suspected: bool,
    pub reasons: Vec<String>,
    #[serde(rename = "systemManufacturer")]
    pub system_manufacturer: Option<String>,
    #[serde(rename = "systemProductName")]
    pub system_product_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SystemSummary {
    pub cpu: CpuInfo,
    pub memory_gib: u64,
    pub displays: Vec<DisplayInfo>,
    pub gpu: GpuInfo,
    pub vm: VmCheckResult,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedState {
    #[serde(rename = "installationId")]
    installation_id: String,
}

fn state_file_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    let base = env::var("HOME")
        .map(|h| PathBuf::from(h).join("Library").join("Application Support"))
        .unwrap_or_else(|_| env::temp_dir());
    #[cfg(target_os = "linux")]
    let base = env::var("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|_| env::var("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
        .unwrap_or_else(|_| env::temp_dir());
    #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
    let base = env::var("LOCALAPPDATA")
        .or_else(|_| env::var("APPDATA"))
        .or_else(|_| env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::temp_dir());
    base.join("zjtie-exam-client-rs").join("proctor-state.json")
}

pub fn load_or_create_installation_id() -> String {
    let path = state_file_path();
    if let Ok(content) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<PersistedState>(&content) {
            let id = parsed.installation_id;
            if (8..=100).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return id;
            }
        }
    }
    let id = Uuid::new_v4().simple().to_string();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let payload = PersistedState {
        installation_id: id.clone(),
    };
    if let Ok(s) = serde_json::to_string_pretty(&payload) {
        let _ = fs::write(&path, format!("{s}\n"));
    }
    id
}

#[cfg(windows)]
fn read_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };

    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();

    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey)
            != ERROR_SUCCESS
        {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut size: u32 = 0;
        let rc1 = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut size,
        );
        if rc1 != ERROR_SUCCESS || reg_type != REG_SZ || size < 2 {
            RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (size as usize + 1) / 2];
        let rc2 = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        if rc2 != ERROR_SUCCESS {
            return None;
        }
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf).trim().to_string())
    }
}

#[cfg(not(windows))]
fn read_reg_sz(_subkey: &str, _value_name: &str) -> Option<String> {
    None
}

#[cfg(windows)]
pub fn enumerate_displays() -> Vec<DisplayInfo> {
    use windows_sys::Win32::Foundation::{BOOL, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
    };

    unsafe extern "system" fn callback(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        let displays = unsafe { &mut *(data as *mut Vec<DisplayInfo>) };
        let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if unsafe { GetMonitorInfoW(hmon, &mut info) } != 0 {
            let w = (info.rcMonitor.right - info.rcMonitor.left).max(0) as u32;
            let h = (info.rcMonitor.bottom - info.rcMonitor.top).max(0) as u32;
            let is_primary = (info.dwFlags & 1) != 0; // MONITORINFOF_PRIMARY = 1
            displays.push(DisplayInfo {
                width: w,
                height: h,
                is_primary,
                is_internal: false,
            });
        }
        1
    }

    let mut displays = Vec::new();
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(callback),
            (&mut displays as *mut Vec<DisplayInfo>) as LPARAM,
        );
    }
    displays
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn enumerate_displays() -> Vec<DisplayInfo> {
    crate::capture::list_display_rects()
        .into_iter()
        .map(|d| DisplayInfo {
            width: d.width,
            height: d.height,
            is_primary: d.is_primary,
            is_internal: false,
        })
        .collect()
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn enumerate_displays() -> Vec<DisplayInfo> {
    Vec::new()
}

#[cfg(windows)]
fn query_memory_gib() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    unsafe {
        let mut mem: MEMORYSTATUSEX = std::mem::zeroed();
        mem.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut mem) != 0 {
            let gib = ((mem.ullTotalPhys as f64) / (1024.0 * 1024.0 * 1024.0)).round() as u64;
            return gib.max(1);
        }
    }
    1
}

#[cfg(target_os = "macos")]
fn query_memory_gib() -> u64 {
    if let Ok(out) = std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
    {
        if let Ok(bytes) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
            return ((bytes as f64) / (1024.0 * 1024.0 * 1024.0)).round().max(1.0) as u64;
        }
    }
    8
}

#[cfg(target_os = "linux")]
fn query_memory_gib() -> u64 {
    if let Ok(content) = fs::read_to_string("/proc/meminfo") {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(kb_str) = rest.split_whitespace().next() {
                    if let Ok(kb) = kb_str.parse::<u64>() {
                        return ((kb as f64) / (1024.0 * 1024.0)).round().max(1.0) as u64;
                    }
                }
            }
        }
    }
    8
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
fn query_memory_gib() -> u64 {
    8
}

#[cfg(windows)]
fn query_primary_gpu() -> GpuInfo {
    use windows_sys::Win32::Graphics::Gdi::{
        EnumDisplayDevicesW, DISPLAY_DEVICEW, DISPLAY_DEVICE_ACTIVE,
    };
    let mut renderer = String::new();
    unsafe {
        let mut dev: DISPLAY_DEVICEW = std::mem::zeroed();
        dev.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
        for idx in 0..8 {
            if EnumDisplayDevicesW(std::ptr::null(), idx, &mut dev, 0) == 0 {
                break;
            }
            if (dev.StateFlags & DISPLAY_DEVICE_ACTIVE) != 0 {
                let len = dev
                    .DeviceString
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(dev.DeviceString.len());
                let name = String::from_utf16_lossy(&dev.DeviceString[..len])
                    .trim()
                    .to_string();
                if !name.is_empty() {
                    renderer = name;
                    break;
                }
            }
        }
    }
    let vendor = if renderer.to_ascii_lowercase().contains("nvidia") {
        "NVIDIA"
    } else if renderer.to_ascii_lowercase().contains("amd")
        || renderer.to_ascii_lowercase().contains("radeon")
    {
        "AMD"
    } else if renderer.to_ascii_lowercase().contains("intel") {
        "Intel"
    } else {
        "Unknown"
    };
    GpuInfo {
        vendor: vendor.to_string(),
        renderer,
    }
}

#[cfg(target_os = "macos")]
fn query_primary_gpu() -> GpuInfo {
    let mut renderer = String::new();
    if let Ok(out) = std::process::Command::new("system_profiler")
        .args(["SPDisplaysDataType", "-json"])
        .output()
    {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            if let Some(gpus) = val.get("SPDisplaysDataType").and_then(|v| v.as_array()) {
                if let Some(first) = gpus.first() {
                    renderer = first
                        .get("sppci_model")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                }
            }
        }
    }
    let lower = renderer.to_ascii_lowercase();
    let vendor = if lower.contains("apple") {
        "Apple"
    } else if lower.contains("amd") || lower.contains("radeon") {
        "AMD"
    } else if lower.contains("intel") {
        "Intel"
    } else {
        "Unknown"
    };
    GpuInfo {
        vendor: vendor.to_string(),
        renderer,
    }
}

#[cfg(target_os = "linux")]
fn query_primary_gpu() -> GpuInfo {
    let mut renderer = String::new();
    if let Ok(out) = std::process::Command::new("lspci").output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.contains("VGA compatible controller:")
                || line.contains("3D controller:")
                || line.contains("Display controller:")
            {
                if let Some((_, rest)) = line.split_once(": ") {
                    renderer = rest.trim().to_string();
                    break;
                }
            }
        }
    }
    let lower = renderer.to_ascii_lowercase();
    let vendor = if lower.contains("nvidia") {
        "NVIDIA"
    } else if lower.contains("amd") || lower.contains("radeon") {
        "AMD"
    } else if lower.contains("intel") {
        "Intel"
    } else {
        "Unknown"
    };
    GpuInfo {
        vendor: vendor.to_string(),
        renderer,
    }
}

#[cfg(target_os = "linux")]
fn query_cpu_and_hw_linux() -> (String, String, String, String, String) {
    let cpu = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Linux CPU ({})", env::consts::ARCH));
    let read_dmi = |name: &str| {
        fs::read_to_string(format!("/sys/class/dmi/id/{name}"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    (
        cpu,
        read_dmi("sys_vendor"),
        read_dmi("product_name"),
        read_dmi("bios_vendor"),
        read_dmi("board_name"),
    )
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
fn query_primary_gpu() -> GpuInfo {
    GpuInfo {
        vendor: "Unknown".to_string(),
        renderer: String::new(),
    }
}

#[cfg(target_os = "macos")]
fn query_cpu_and_hw_macos() -> (String, String, String) {
    let cpu = std::process::Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Apple Silicon / {}", env::consts::ARCH));
    let model = std::process::Command::new("sysctl")
        .args(["-n", "hw.model"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    (cpu, "Apple Inc.".to_string(), model)
}

pub fn collect_system_summary() -> SystemSummary {
    #[cfg(target_os = "macos")]
    let (cpu_model, sys_mfg, sys_prod, bios_vendor, base_board) = {
        let (c, m, p) = query_cpu_and_hw_macos();
        (c, m, p, String::new(), String::new())
    };
    #[cfg(target_os = "linux")]
    let (cpu_model, sys_mfg, sys_prod, bios_vendor, base_board) = query_cpu_and_hw_linux();
    #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
    let (cpu_model, sys_mfg, sys_prod, bios_vendor, base_board) = (
        read_reg_sz(
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        )
        .unwrap_or_else(|| "Unknown CPU".to_string()),
        read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer").unwrap_or_default(),
        read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName").unwrap_or_default(),
        read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVendor").unwrap_or_default(),
        read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardProduct").unwrap_or_default(),
    );
    let num_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let cpu = CpuInfo {
        arch_name: env::consts::ARCH.to_string(),
        model_name: cpu_model.clone(),
        num_of_processors: num_cpus,
    };

    let memory_gib = query_memory_gib();
    let displays = enumerate_displays();
    let gpu = query_primary_gpu();

    let mut reasons = Vec::new();
    let hw_text = format!("{sys_mfg} {sys_prod} {bios_vendor} {base_board}").to_ascii_lowercase();
    for kw in VM_HARDWARE_KEYWORDS {
        if hw_text.contains(kw) {
            reasons.push(format!("系统硬件特征命中: {kw}"));
            break;
        }
    }

    let cpu_lower = cpu_model.to_ascii_lowercase();
    if cpu_lower.contains("qemu") || cpu_lower.contains("virtual cpu") || cpu_lower.contains("kvm")
    {
        reasons.push(format!("CPU 型号特征命中: {cpu_model}"));
    }

    let gpu_text = format!("{} {}", gpu.vendor, gpu.renderer).to_ascii_lowercase();
    for kw in VM_GPU_KEYWORDS {
        if gpu_text.contains(kw) {
            let label = if gpu.renderer.is_empty() {
                *kw
            } else {
                gpu.renderer.as_str()
            };
            reasons.push(format!("GPU 渲染器特征命中: {label}"));
            break;
        }
    }

    let vm = VmCheckResult {
        checked: true,
        suspected: !reasons.is_empty(),
        reasons,
        system_manufacturer: if sys_mfg.is_empty() {
            None
        } else {
            Some(sys_mfg)
        },
        system_product_name: if sys_prod.is_empty() {
            None
        } else {
            Some(sys_prod)
        },
    };

    SystemSummary {
        cpu,
        memory_gib,
        displays,
        gpu,
        vm,
    }
}

pub fn compute_fingerprint(summary: &SystemSummary) -> String {
    let screen_str = summary
        .displays
        .iter()
        .find(|d| d.is_primary)
        .or_else(|| summary.displays.first())
        .map(|d| format!("{}x{}", d.width, d.height))
        .unwrap_or_default();
    let platform = format!("{} ({})", env::consts::OS, env::consts::ARCH);
    let payload = json!({
        "platform": platform,
        "language": "zh-CN",
        "timezone": "Asia/Shanghai",
        "hardwareConcurrency": summary.cpu.num_of_processors,
        "screen": screen_str,
        "colorDepth": 24,
        "userAgent": "ZJTIE-ExamClient-Rust/1.5.0",
        "cpu": summary.cpu.model_name,
        "gpu": summary.gpu.renderer,
    });
    let mut hasher = Sha256::new();
    hasher.update(payload.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

pub fn build_device_payload(summary: &SystemSummary, features: &PolicyFeatures) -> Value {
    let mut obj = serde_json::Map::new();
    if features.collect_device {
        obj.insert("cpu".to_string(), serde_json::to_value(&summary.cpu).unwrap());
        obj.insert("memoryGiB".to_string(), json!(summary.memory_gib));
        obj.insert(
            "displays".to_string(),
            serde_json::to_value(&summary.displays).unwrap(),
        );
    }
    obj.insert(
        "platform".to_string(),
        json!(format!("{} ({})", env::consts::OS, env::consts::ARCH)),
    );
    obj.insert("browser".to_string(), json!("ZJTIE-ExamClient-Rust/1.5.0"));
    obj.insert("language".to_string(), json!("zh-CN"));
    obj.insert("timezone".to_string(), json!("Asia/Shanghai"));
    obj.insert(
        "hardwareConcurrency".to_string(),
        json!(summary.cpu.num_of_processors),
    );
    obj.insert("gpu".to_string(), serde_json::to_value(&summary.gpu).unwrap());
    obj.insert("webdriver".to_string(), json!(false));
    obj.insert("clientType".to_string(), json!("desktop-rust"));

    if features.vm_check {
        obj.insert("vm".to_string(), serde_json::to_value(&summary.vm).unwrap());
    }
    Value::Object(obj)
}

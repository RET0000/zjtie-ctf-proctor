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

struct PlatformHardwareStrings {
    cpu_model: String,
    system_manufacturer: String,
    system_product: String,
    bios_vendor: String,
    base_board: String,
}

pub fn app_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    let base_dir = env::var("HOME")
        .map(|home_dir| PathBuf::from(home_dir).join("Library").join("Application Support"))
        .unwrap_or_else(|_| env::temp_dir());
    #[cfg(target_os = "linux")]
    let base_dir = env::var("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|_| env::var("HOME").map(|home_dir| PathBuf::from(home_dir).join(".local").join("share")))
        .unwrap_or_else(|_| env::temp_dir());
    #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
    let base_dir = env::var("LOCALAPPDATA")
        .or_else(|_| env::var("APPDATA"))
        .or_else(|_| env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::temp_dir());
    base_dir.join("zjtie-exam-client-rs")
}

fn state_file_path() -> PathBuf {
    app_data_dir().join("proctor-state.json")
}

pub fn load_or_create_installation_id() -> String {
    let state_path = state_file_path();
    if let Ok(content) = fs::read_to_string(&state_path) {
        if let Ok(parsed) = serde_json::from_str::<PersistedState>(&content) {
            let candidate_id = parsed.installation_id;
            if (8..=100).contains(&candidate_id.len())
                && candidate_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            {
                return candidate_id;
            }
        }
    }
    let installation_id = Uuid::new_v4().simple().to_string();
    if let Some(parent_dir) = state_path.parent() {
        let _ = fs::create_dir_all(parent_dir);
    }
    let payload = PersistedState {
        installation_id: installation_id.clone(),
    };
    if let Ok(serialized) = serde_json::to_string_pretty(&payload) {
        let _ = fs::write(&state_path, format!("{serialized}\n"));
    }
    installation_id
}

#[cfg(windows)]
fn query_reg_sz_from_key(
    reg_key: windows_sys::Win32::System::Registry::HKEY,
    value_name_wide: &[u16],
) -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegQueryValueExW, REG_SZ};

    let mut reg_type: u32 = 0;
    let mut byte_size: u32 = 0;
    let size_status = unsafe {
        RegQueryValueExW(
            reg_key, value_name_wide.as_ptr(), std::ptr::null(),
            &mut reg_type, std::ptr::null_mut(), &mut byte_size,
        )
    };
    if size_status != ERROR_SUCCESS || reg_type != REG_SZ || byte_size < 2 {
        return None;
    }
    let mut utf16_buffer = vec![0u16; (byte_size as usize).div_ceil(2)];
    let read_status = unsafe {
        RegQueryValueExW(
            reg_key, value_name_wide.as_ptr(), std::ptr::null(),
            &mut reg_type, utf16_buffer.as_mut_ptr() as *mut u8, &mut byte_size,
        )
    };
    if read_status != ERROR_SUCCESS {
        return None;
    }
    while utf16_buffer.last() == Some(&0) {
        utf16_buffer.pop();
    }
    Some(String::from_utf16_lossy(&utf16_buffer).trim().to_string())
}

#[cfg(windows)]
fn read_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };

    let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let value_name_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    let mut reg_key: HKEY = std::ptr::null_mut();
    let open_status = unsafe {
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey_wide.as_ptr(), 0, KEY_READ, &mut reg_key)
    };
    if open_status != ERROR_SUCCESS {
        return None;
    }
    let value = query_reg_sz_from_key(reg_key, &value_name_wide);
    unsafe { RegCloseKey(reg_key) };
    value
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
        monitor_handle: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        user_data: LPARAM,
    ) -> BOOL {
        let displays = unsafe { &mut *(user_data as *mut Vec<DisplayInfo>) };
        let mut monitor_info: MONITORINFO = unsafe { std::mem::zeroed() };
        monitor_info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if unsafe { GetMonitorInfoW(monitor_handle, &mut monitor_info) } != 0 {
            let width = (monitor_info.rcMonitor.right - monitor_info.rcMonitor.left).max(0) as u32;
            let height = (monitor_info.rcMonitor.bottom - monitor_info.rcMonitor.top).max(0) as u32;
            displays.push(DisplayInfo {
                width,
                height,
                is_primary: (monitor_info.dwFlags & 1) != 0,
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
        .map(|display| DisplayInfo {
            width: display.width,
            height: display.height,
            is_primary: display.is_primary,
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
        let mut memory_status: MEMORYSTATUSEX = std::mem::zeroed();
        memory_status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut memory_status) != 0 {
            let memory_gib =
                ((memory_status.ullTotalPhys as f64) / (1024.0 * 1024.0 * 1024.0)).round() as u64;
            return memory_gib.max(1);
        }
    }
    1
}

#[cfg(target_os = "macos")]
fn query_memory_gib() -> u64 {
    if let Ok(output) = std::process::Command::new("sysctl").args(["-n", "hw.memsize"]).output() {
        if let Ok(bytes) = String::from_utf8_lossy(&output.stdout).trim().parse::<u64>() {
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
                if let Some(kib) = rest.split_whitespace().next().and_then(|val| val.parse::<u64>().ok()) {
                    return ((kib as f64) / (1024.0 * 1024.0)).round().max(1.0) as u64;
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

fn infer_gpu_vendor(renderer: &str, prefer_apple: bool) -> &'static str {
    let lower = renderer.to_ascii_lowercase();
    if prefer_apple && lower.contains("apple") {
        "Apple"
    } else if !prefer_apple && lower.contains("nvidia") {
        "NVIDIA"
    } else if lower.contains("amd") || lower.contains("radeon") {
        "AMD"
    } else if lower.contains("intel") {
        "Intel"
    } else {
        "Unknown"
    }
}

#[cfg(windows)]
fn query_primary_gpu() -> GpuInfo {
    use windows_sys::Win32::Graphics::Gdi::{
        EnumDisplayDevicesW, DISPLAY_DEVICEW, DISPLAY_DEVICE_ACTIVE,
    };
    let mut renderer = String::new();
    unsafe {
        let mut display_device: DISPLAY_DEVICEW = std::mem::zeroed();
        display_device.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
        for device_index in 0..8 {
            if EnumDisplayDevicesW(std::ptr::null(), device_index, &mut display_device, 0) == 0 {
                break;
            }
            if (display_device.StateFlags & DISPLAY_DEVICE_ACTIVE) == 0 {
                continue;
            }
            let name_len = display_device
                .DeviceString
                .iter()
                .position(|&ch| ch == 0)
                .unwrap_or(display_device.DeviceString.len());
            let device_name = String::from_utf16_lossy(&display_device.DeviceString[..name_len])
                .trim()
                .to_string();
            if !device_name.is_empty() {
                renderer = device_name;
                break;
            }
        }
    }
    GpuInfo {
        vendor: infer_gpu_vendor(&renderer, false).to_string(),
        renderer,
    }
}

#[cfg(target_os = "macos")]
fn query_primary_gpu() -> GpuInfo {
    let renderer = std::process::Command::new("system_profiler")
        .args(["SPDisplaysDataType", "-json"])
        .output()
        .ok()
        .and_then(|output| serde_json::from_slice::<serde_json::Value>(&output.stdout).ok())
        .and_then(|val| {
            val.get("SPDisplaysDataType")?
                .as_array()?
                .first()?
                .get("sppci_model")?
                .as_str()
                .map(|text| text.trim().to_string())
        })
        .unwrap_or_default();
    GpuInfo {
        vendor: infer_gpu_vendor(&renderer, true).to_string(),
        renderer,
    }
}

#[cfg(target_os = "linux")]
fn query_primary_gpu() -> GpuInfo {
    let mut renderer = String::new();
    if let Ok(output) = std::process::Command::new("lspci").output() {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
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
    GpuInfo {
        vendor: infer_gpu_vendor(&renderer, false).to_string(),
        renderer,
    }
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
fn query_primary_gpu() -> GpuInfo {
    GpuInfo {
        vendor: "Unknown".to_string(),
        renderer: String::new(),
    }
}

#[cfg(target_os = "linux")]
fn collect_platform_hardware_strings() -> PlatformHardwareStrings {
    let cpu_model = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|content| {
            content
                .lines()
                .find(|line| line.starts_with("model name"))
                .and_then(|line| line.split_once(':'))
                .map(|(_, val)| val.trim().to_string())
        })
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| format!("Linux CPU ({})", env::consts::ARCH));
    let read_dmi = |field: &str| {
        fs::read_to_string(format!("/sys/class/dmi/id/{field}"))
            .map(|text| text.trim().to_string())
            .unwrap_or_default()
    };
    PlatformHardwareStrings {
        cpu_model,
        system_manufacturer: read_dmi("sys_vendor"),
        system_product: read_dmi("product_name"),
        bios_vendor: read_dmi("bios_vendor"),
        base_board: read_dmi("board_name"),
    }
}

#[cfg(target_os = "macos")]
fn collect_platform_hardware_strings() -> PlatformHardwareStrings {
    let cpu_model = std::process::Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| format!("Apple Silicon / {}", env::consts::ARCH));
    let system_product = std::process::Command::new("sysctl")
        .args(["-n", "hw.model"])
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_default();
    PlatformHardwareStrings {
        cpu_model,
        system_manufacturer: "Apple Inc.".to_string(),
        system_product,
        bios_vendor: String::new(),
        base_board: String::new(),
    }
}

#[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
fn collect_platform_hardware_strings() -> PlatformHardwareStrings {
    PlatformHardwareStrings {
        cpu_model: read_reg_sz(
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        )
        .unwrap_or_else(|| "Unknown CPU".to_string()),
        system_manufacturer: read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer")
            .unwrap_or_default(),
        system_product: read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName")
            .unwrap_or_default(),
        bios_vendor: read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVendor")
            .unwrap_or_default(),
        base_board: read_reg_sz(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardProduct")
            .unwrap_or_default(),
    }
}

fn detect_vm_result(hardware: PlatformHardwareStrings, gpu: &GpuInfo) -> VmCheckResult {
    let mut reasons = Vec::new();
    let hardware_summary = format!(
        "{} {} {} {}",
        hardware.system_manufacturer, hardware.system_product, hardware.bios_vendor, hardware.base_board
    )
    .to_ascii_lowercase();
    if let Some(&keyword) = VM_HARDWARE_KEYWORDS.iter().find(|&&kw| hardware_summary.contains(kw)) {
        reasons.push(format!("系统硬件特征命中: {keyword}"));
    }

    let cpu_lower = hardware.cpu_model.to_ascii_lowercase();
    if cpu_lower.contains("qemu") || cpu_lower.contains("virtual cpu") || cpu_lower.contains("kvm") {
        reasons.push(format!("CPU 型号特征命中: {}", hardware.cpu_model));
    }

    let gpu_text = format!("{} {}", gpu.vendor, gpu.renderer).to_ascii_lowercase();
    if let Some(&keyword) = VM_GPU_KEYWORDS.iter().find(|&&kw| gpu_text.contains(kw)) {
        let label = if gpu.renderer.is_empty() { keyword } else { gpu.renderer.as_str() };
        reasons.push(format!("GPU 渲染器特征命中: {label}"));
    }

    VmCheckResult {
        checked: true,
        suspected: !reasons.is_empty(),
        reasons,
        system_manufacturer: (!hardware.system_manufacturer.is_empty()).then_some(hardware.system_manufacturer),
        system_product_name: (!hardware.system_product.is_empty()).then_some(hardware.system_product),
    }
}

pub fn collect_system_summary() -> SystemSummary {
    let hardware = collect_platform_hardware_strings();
    let num_of_processors = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    let cpu = CpuInfo {
        arch_name: env::consts::ARCH.to_string(),
        model_name: hardware.cpu_model.clone(),
        num_of_processors,
    };
    let memory_gib = query_memory_gib();
    let displays = enumerate_displays();
    let gpu = query_primary_gpu();
    let vm = detect_vm_result(hardware, &gpu);
    SystemSummary { cpu, memory_gib, displays, gpu, vm }
}

pub fn compute_fingerprint(summary: &SystemSummary) -> String {
    let screen_str = summary
        .displays
        .iter()
        .find(|display| display.is_primary)
        .or_else(|| summary.displays.first())
        .map(|display| format!("{}x{}", display.width, display.height))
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
    let mut payload_map = serde_json::Map::new();
    if features.collect_device {
        payload_map.insert("cpu".to_string(), serde_json::to_value(&summary.cpu).unwrap());
        payload_map.insert("memoryGiB".to_string(), json!(summary.memory_gib));
        payload_map.insert("displays".to_string(), serde_json::to_value(&summary.displays).unwrap());
    }
    payload_map.insert("platform".to_string(), json!(format!("{} ({})", env::consts::OS, env::consts::ARCH)));
    payload_map.insert("browser".to_string(), json!("ZJTIE-ExamClient-Rust/1.5.0"));
    payload_map.insert("language".to_string(), json!("zh-CN"));
    payload_map.insert("timezone".to_string(), json!("Asia/Shanghai"));
    payload_map.insert("hardwareConcurrency".to_string(), json!(summary.cpu.num_of_processors));
    payload_map.insert("gpu".to_string(), serde_json::to_value(&summary.gpu).unwrap());
    payload_map.insert("webdriver".to_string(), json!(false));
    payload_map.insert("clientType".to_string(), json!("desktop-rust"));
    if features.vm_check {
        payload_map.insert("vm".to_string(), serde_json::to_value(&summary.vm).unwrap());
    }
    Value::Object(payload_map)
}

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundWindowInfo {
    pub hwnd: usize,
    pub pid: u32,
    pub process_name: String,
    pub title: String,
    pub is_browser: bool,
    pub is_self: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StealthWindowHit {
    pub hwnd: usize,
    pub pid: u32,
    pub process_name: String,
    pub title: String,
    pub width: i32,
    pub height: i32,
    pub reason: String,
}

const KNOWN_BROWSERS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "360chrome.exe",
    "360chromex.exe",
    "360se.exe",
    "qqbrowser.exe",
    "sogouexplorer.exe",
    "ucbrowser.exe",
    "arc.exe",
    // macOS / Linux browser names
    "google chrome",
    "safari",
    "microsoft edge",
    "firefox",
    "brave browser",
    "arc",
    "opera",
    "vivaldi",
    "chrome",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "brave",
    "firefox-esr",
];

#[cfg(windows)]
const SAFE_SYSTEM_SHELL_PROCS: &[&str] = &[
    "explorer.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "dwm.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "screenclippinghost.exe",
    "snippingtool.exe",
    "gamebar.exe",
    "nvidia overlay.exe",
    "nvcontainer.exe",
    "ctfmon.exe",
];

#[cfg(windows)]
pub fn process_name_for_pid(pid: u32) -> String {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return String::new();
    }
    unsafe {
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hproc.is_null() {
            return String::new();
        }
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let mut process_name = String::new();
        if QueryFullProcessImageNameW(hproc, 0, buf.as_mut_ptr(), &mut size) != 0 {
            let full = String::from_utf16_lossy(&buf[..size as usize]);
            process_name = Path::new(&full)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
        }
        CloseHandle(hproc);
        process_name
    }
}

#[cfg(target_os = "macos")]
pub fn process_name_for_pid(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    let Ok(out) = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
    else {
        return String::new();
    };
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Path::new(&raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&raw)
        .to_string()
}

#[cfg(target_os = "linux")]
pub fn process_name_for_pid(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        if let Some(name) = exe.file_name().and_then(|s| s.to_str()) {
            return name.to_string();
        }
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn process_name_for_pid(_pid: u32) -> String {
    String::new()
}

#[cfg(windows)]
pub fn process_cmdline_for_pid(pid: u32) -> Option<String> {
    use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PEB, PROCESS_BASIC_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_VM_READ, RTL_USER_PROCESS_PARAMETERS,
    };

    if pid == 0 {
        return None;
    }
    unsafe {
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        if hproc.is_null() {
            return None;
        }
        let result = (|| -> Option<String> {
            let mut pbi: PROCESS_BASIC_INFORMATION = std::mem::zeroed();
            let mut ret_len: u32 = 0;
            let status = NtQueryInformationProcess(
                hproc,
                ProcessBasicInformation,
                &mut pbi as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                &mut ret_len,
            );
            if status != 0 || pbi.PebBaseAddress.is_null() {
                return None;
            }

            let mut peb: PEB = std::mem::zeroed();
            let mut read: usize = 0;
            if ReadProcessMemory(
                hproc,
                pbi.PebBaseAddress as *const core::ffi::c_void,
                &mut peb as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<PEB>(),
                &mut read,
            ) == 0
                || peb.ProcessParameters.is_null()
            {
                return None;
            }

            let mut params: RTL_USER_PROCESS_PARAMETERS = std::mem::zeroed();
            if ReadProcessMemory(
                hproc,
                peb.ProcessParameters as *const core::ffi::c_void,
                &mut params as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<RTL_USER_PROCESS_PARAMETERS>(),
                &mut read,
            ) == 0
            {
                return None;
            }

            let byte_len = (params.CommandLine.Length as usize).min(4096);
            if byte_len < 2 || params.CommandLine.Buffer.is_null() {
                return None;
            }
            let u16_len = byte_len / 2;
            let mut buf = vec![0u16; u16_len];
            if ReadProcessMemory(
                hproc,
                params.CommandLine.Buffer as *const core::ffi::c_void,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                u16_len * 2,
                &mut read,
            ) == 0
            {
                return None;
            }
            let actual_u16 = (read / 2).min(u16_len);
            let cmd = String::from_utf16_lossy(&buf[..actual_u16])
                .trim_end_matches('\0')
                .trim()
                .to_string();
            if cmd.is_empty() {
                None
            } else {
                Some(cmd)
            }
        })();

        CloseHandle(hproc);
        result
    }
}

#[cfg(target_os = "macos")]
pub fn process_cmdline_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "args="])
        .output()
        .ok()?;
    let cmd = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if cmd.is_empty() {
        None
    } else {
        Some(cmd)
    }
}

#[cfg(target_os = "linux")]
pub fn process_cmdline_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let joined = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn process_cmdline_for_pid(_pid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len])
                    .trim()
                    .to_string();
                if entry.th32ProcessID != 0 && !name.is_empty() {
                    out.push((entry.th32ProcessID, name));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(target_os = "macos")]
pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    let Ok(out) = std::process::Command::new("ps")
        .args(["-axo", "pid=,comm="])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut list = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Ok(pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        let comm = parts.next().unwrap_or("").trim();
        let name = Path::new(comm)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(comm)
            .to_string();
        if pid != 0 && !name.is_empty() {
            list.push((pid, name));
        }
    }
    list
}

#[cfg(target_os = "linux")]
pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let Ok(fname) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = fname.parse::<u32>() else {
            continue;
        };
        let name = process_name_for_pid(pid);
        if pid != 0 && !name.is_empty() {
            list.push((pid, name));
        }
    }
    list
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    Vec::new()
}

/// Scan all visible top-level windows for anti-capture (`WDA_EXCLUDEFROMCAPTURE` / `WDA_MONITOR`)
/// or stealth click-through translucent topmost overlays.
#[cfg(windows)]
pub fn scan_stealth_windows() -> Vec<StealthWindowHit> {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetLayeredWindowAttributes, GetWindowDisplayAffinity, GetWindowLongW,
        GetWindowRect, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
        IsWindowVisible, GWL_EXSTYLE, LWA_ALPHA, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR,
        WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT,
    };

    struct Ctx {
        self_pid: u32,
        hits: Vec<StealthWindowHit>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = unsafe { &mut *(lparam as *mut Ctx) };
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }

        let mut pid: u32 = 0;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid == 0 || pid == 4 || pid == ctx.self_pid {
            return 1;
        }

        let mut rect: RECT = unsafe { std::mem::zeroed() };
        if unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
            return 1;
        }
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        if width < 120 || height < 80 {
            return 1;
        }

        let process_name = process_name_for_pid(pid);
        let proc_lower = process_name.to_ascii_lowercase();
        if SAFE_SYSTEM_SHELL_PROCS.iter().any(|&s| s == proc_lower) {
            return 1;
        }

        let mut affinity: u32 = 0;
        let has_affinity = unsafe { GetWindowDisplayAffinity(hwnd, &mut affinity) } != 0
            && (affinity == WDA_EXCLUDEFROMCAPTURE || affinity == WDA_MONITOR);

        let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
        let is_topmost = (ex_style & WS_EX_TOPMOST) != 0;
        let is_layered = (ex_style & WS_EX_LAYERED) != 0;
        let is_clickthrough = (ex_style & WS_EX_TRANSPARENT) != 0;
        let is_noactivate = (ex_style & WS_EX_NOACTIVATE) != 0;
        let is_tool = (ex_style & WS_EX_TOOLWINDOW) != 0;

        let mut alpha: u8 = 255;
        let mut is_translucent = false;
        if is_layered {
            let mut color_key: u32 = 0;
            let mut flags: u32 = 0;
            if unsafe { GetLayeredWindowAttributes(hwnd, &mut color_key, &mut alpha, &mut flags) }
                != 0
                && (flags & LWA_ALPHA) != 0
                && alpha > 0
                && alpha < 245
            {
                is_translucent = true;
            }
        }

        let is_stealth_overlay = is_topmost
            && width >= 200
            && height >= 120
            && ((is_clickthrough && is_translucent)
                || (is_noactivate && is_translucent && is_tool)
                || (is_clickthrough && is_noactivate));

        if !has_affinity && !is_stealth_overlay {
            return 1;
        }

        let title_len = unsafe { GetWindowTextLengthW(hwnd) };
        let title = if title_len > 0 {
            let mut buf = vec![0u16; (title_len as usize) + 1];
            let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
            String::from_utf16_lossy(&buf[..copied.max(0) as usize])
                .trim()
                .to_string()
        } else {
            String::new()
        };

        let reason = if has_affinity && is_stealth_overlay {
            format!(
                "同时开启系统防截屏保护(0x{affinity:x})与无焦点穿透置顶浮窗(exStyle=0x{ex_style:x}, alpha={alpha})"
            )
        } else if has_affinity {
            let mode = if affinity == WDA_EXCLUDEFROMCAPTURE {
                "WDA_EXCLUDEFROMCAPTURE"
            } else {
                "WDA_MONITOR"
            };
            format!("开启系统防截屏隐身保护 ({mode}=0x{affinity:x})")
        } else {
            format!("疑似无焦点/透明穿透置顶作弊浮窗 (exStyle=0x{ex_style:x}, alpha={alpha})")
        };

        ctx.hits.push(StealthWindowHit {
            hwnd: hwnd as usize,
            pid,
            process_name,
            title,
            width,
            height,
            reason,
        });
        1
    }

    let mut ctx = Ctx {
        self_pid: std::process::id(),
        hits: Vec::new(),
    };
    unsafe {
        EnumWindows(Some(enum_cb), (&mut ctx as *mut Ctx) as LPARAM);
    }
    ctx.hits
}

#[cfg(not(windows))]
pub fn scan_stealth_windows() -> Vec<StealthWindowHit> {
    Vec::new()
}

#[cfg(windows)]
pub fn get_foreground_window_info() -> Option<ForegroundWindowInfo> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    };

    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let self_pid = std::process::id();

        let title_len = GetWindowTextLengthW(hwnd);
        let title = if title_len > 0 {
            let mut buf = vec![0u16; (title_len as usize) + 1];
            let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            String::from_utf16_lossy(&buf[..copied.max(0) as usize])
                .trim()
                .to_string()
        } else {
            String::new()
        };

        let process_name = process_name_for_pid(pid);
        let lower = process_name.to_ascii_lowercase();
        let is_browser = KNOWN_BROWSERS.iter().any(|&b| b == lower);

        Some(ForegroundWindowInfo {
            hwnd: hwnd as usize,
            pid,
            process_name,
            title,
            is_browser,
            is_self: pid == self_pid,
        })
    }
}

#[cfg(target_os = "macos")]
pub fn get_foreground_window_info() -> Option<ForegroundWindowInfo> {
    let script = r#"tell application "System Events"
        set fp to first application process whose frontmost is true
        set pname to name of fp
        set ppid to unix id of fp
        set wtitle to ""
        try
            set wtitle to name of front window of fp
        end try
        return (ppid as string) & "|" & pname & "|" & wtitle
    end tell"#;
    let out = std::process::Command::new("osascript")
        .args(["-e", script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let mut parts = line.splitn(3, '|');
    let pid: u32 = parts.next()?.trim().parse().ok()?;
    let process_name = parts.next().unwrap_or("").trim().to_string();
    let title = parts.next().unwrap_or("").trim().to_string();
    let lower = process_name.to_ascii_lowercase();
    let is_browser = KNOWN_BROWSERS.iter().any(|&b| b == lower);
    let self_pid = std::process::id();
    Some(ForegroundWindowInfo {
        hwnd: pid as usize,
        pid,
        process_name,
        title,
        is_browser,
        is_self: pid == self_pid,
    })
}

#[cfg(target_os = "linux")]
pub fn get_foreground_window_info() -> Option<ForegroundWindowInfo> {
    let win_out = std::process::Command::new("xdotool")
        .arg("getactivewindow")
        .output()
        .ok()?;
    if !win_out.status.success() {
        return None;
    }
    let win_id_str = String::from_utf8_lossy(&win_out.stdout).trim().to_string();
    let hwnd = win_id_str.parse::<usize>().ok()?;
    let pid = std::process::Command::new("xdotool")
        .args(["getwindowpid", &win_id_str])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
        .unwrap_or(0);
    let title = std::process::Command::new("xdotool")
        .args(["getwindowname", &win_id_str])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let process_name = process_name_for_pid(pid);
    let lower = process_name.to_ascii_lowercase();
    let is_browser = KNOWN_BROWSERS.iter().any(|&b| b == lower);
    let self_pid = std::process::id();
    Some(ForegroundWindowInfo {
        hwnd,
        pid,
        process_name,
        title,
        is_browser,
        is_self: pid == self_pid,
    })
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn get_foreground_window_info() -> Option<ForegroundWindowInfo> {
    None
}

#[cfg(windows)]
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let op: Vec<u16> = "open\0".encode_utf16().collect();
    let target: Vec<u16> = url.encode_utf16().chain(Some(0)).collect();
    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        return Err("无法调用系统默认浏览器打开考试地址".to_string());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    let status = std::process::Command::new("open")
        .arg(url)
        .status()
        .map_err(|e| format!("无法调用默认浏览器：{e}"))?;
    if !status.success() {
        return Err("无法调用系统默认浏览器打开考试地址".to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    let status = std::process::Command::new("xdg-open")
        .arg(url)
        .status()
        .map_err(|e| format!("无法调用默认浏览器：{e}"))?;
    if !status.success() {
        return Err("无法调用系统默认浏览器打开考试地址".to_string());
    }
    Ok(())
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn open_url_in_browser(_url: &str) -> Result<(), String> {
    Err("当前系统暂不支持自动打开浏览器".to_string())
}

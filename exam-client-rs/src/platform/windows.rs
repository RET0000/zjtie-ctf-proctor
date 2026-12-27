use super::{is_known_browser, ForegroundWindowInfo, StealthWindowHit};
use std::path::Path;

const SAFE_SYSTEM_SHELL_PROCS: &[&str] = &[
    "explorer.exe", "shellexperiencehost.exe", "searchhost.exe", "searchapp.exe",
    "startmenuexperiencehost.exe", "textinputhost.exe", "lockapp.exe", "dwm.exe",
    "applicationframehost.exe", "systemsettings.exe", "screenclippinghost.exe",
    "snippingtool.exe", "gamebar.exe", "nvidia overlay.exe", "nvcontainer.exe", "ctfmon.exe",
];

pub fn process_name_for_pid(pid: u32) -> String {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return String::new();
    }
    unsafe {
        let process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process_handle.is_null() {
            return String::new();
        }
        let mut wide_buffer = vec![0u16; 1024];
        let mut buffer_len = wide_buffer.len() as u32;
        let mut process_name = String::new();
        if QueryFullProcessImageNameW(process_handle, 0, wide_buffer.as_mut_ptr(), &mut buffer_len) != 0 {
            let full_path = String::from_utf16_lossy(&wide_buffer[..buffer_len as usize]);
            process_name = Path::new(&full_path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("")
                .to_string();
        }
        CloseHandle(process_handle);
        process_name
    }
}

unsafe fn read_remote_struct<T>(
    process_handle: windows_sys::Win32::Foundation::HANDLE,
    remote_address: *const core::ffi::c_void,
) -> Option<T> {
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;

    let mut value: T = unsafe { std::mem::zeroed() };
    let mut bytes_read: usize = 0;
    let ok = unsafe {
        ReadProcessMemory(
            process_handle,
            remote_address,
            (&mut value as *mut T) as *mut core::ffi::c_void,
            std::mem::size_of::<T>(),
            &mut bytes_read,
        )
    };
    (ok != 0).then_some(value)
}

unsafe fn query_process_peb_address(
    process_handle: windows_sys::Win32::Foundation::HANDLE,
) -> Option<*const core::ffi::c_void> {
    use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
    use windows_sys::Win32::System::Threading::PROCESS_BASIC_INFORMATION;

    let mut process_basic_info: PROCESS_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let mut return_len: u32 = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            process_handle,
            ProcessBasicInformation,
            &mut process_basic_info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut return_len,
        )
    };
    if status != 0 || process_basic_info.PebBaseAddress.is_null() {
        return None;
    }
    Some(process_basic_info.PebBaseAddress as *const core::ffi::c_void)
}

unsafe fn read_remote_wide_string(
    process_handle: windows_sys::Win32::Foundation::HANDLE,
    remote_buffer: *const core::ffi::c_void,
    byte_len: usize,
) -> Option<String> {
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;

    let u16_len = byte_len / 2;
    let mut wide_buffer = vec![0u16; u16_len];
    let mut bytes_read: usize = 0;
    let read_ok = unsafe {
        ReadProcessMemory(
            process_handle,
            remote_buffer,
            wide_buffer.as_mut_ptr() as *mut core::ffi::c_void,
            u16_len * 2,
            &mut bytes_read,
        )
    };
    if read_ok == 0 {
        return None;
    }
    let actual_u16 = (bytes_read / 2).min(u16_len);
    let text = String::from_utf16_lossy(&wide_buffer[..actual_u16])
        .trim_end_matches('\0')
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

unsafe fn read_process_peb_cmdline(
    process_handle: windows_sys::Win32::Foundation::HANDLE,
) -> Option<String> {
    use windows_sys::Win32::System::Threading::{PEB, RTL_USER_PROCESS_PARAMETERS};

    let peb_address = unsafe { query_process_peb_address(process_handle)? };
    let process_env_block: PEB = unsafe { read_remote_struct(process_handle, peb_address)? };
    if process_env_block.ProcessParameters.is_null() {
        return None;
    }
    let params: RTL_USER_PROCESS_PARAMETERS =
        unsafe { read_remote_struct(process_handle, process_env_block.ProcessParameters as *const _)? };
    let byte_len = (params.CommandLine.Length as usize).min(4096);
    if byte_len < 2 || params.CommandLine.Buffer.is_null() {
        return None;
    }
    unsafe {
        read_remote_wide_string(
            process_handle,
            params.CommandLine.Buffer as *const core::ffi::c_void,
            byte_len,
        )
    }
}

pub fn process_cmdline_for_pid(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };

    if pid == 0 {
        return None;
    }
    unsafe {
        let process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        if process_handle.is_null() {
            return None;
        }
        let command_line = read_process_peb_cmdline(process_handle);
        CloseHandle(process_handle);
        command_line
    }
}

pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut processes = Vec::new();
    unsafe {
        let snapshot_handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot_handle == INVALID_HANDLE_VALUE || snapshot_handle.is_null() {
            return processes;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot_handle, &mut entry) != 0 {
            loop {
                let name_len = entry.szExeFile.iter().position(|&ch| ch == 0).unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]).trim().to_string();
                if entry.th32ProcessID != 0 && !name.is_empty() {
                    processes.push((entry.th32ProcessID, name));
                }
                if Process32NextW(snapshot_handle, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot_handle);
    }
    processes
}

struct StealthScanContext {
    self_pid: u32,
    hits: Vec<StealthWindowHit>,
}

unsafe fn read_window_title(hwnd: windows_sys::Win32::Foundation::HWND) -> String {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowTextLengthW, GetWindowTextW};

    let title_len = unsafe { GetWindowTextLengthW(hwnd) };
    if title_len <= 0 {
        return String::new();
    }
    let mut wide_buffer = vec![0u16; (title_len as usize) + 1];
    let copied = unsafe { GetWindowTextW(hwnd, wide_buffer.as_mut_ptr(), wide_buffer.len() as i32) };
    String::from_utf16_lossy(&wide_buffer[..copied.max(0) as usize])
        .trim()
        .to_string()
}

unsafe fn query_window_translucency(
    hwnd: windows_sys::Win32::Foundation::HWND,
    ex_style: u32,
) -> (bool, u8) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetLayeredWindowAttributes, LWA_ALPHA, WS_EX_LAYERED,
    };

    let mut alpha: u8 = 255;
    if (ex_style & WS_EX_LAYERED) == 0 {
        return (false, alpha);
    }
    let (mut color_key, mut flags) = (0u32, 0u32);
    let ok = unsafe { GetLayeredWindowAttributes(hwnd, &mut color_key, &mut alpha, &mut flags) };
    let is_translucent = ok != 0 && (flags & LWA_ALPHA) != 0 && alpha > 0 && alpha < 245;
    (is_translucent, alpha)
}

fn format_stealth_window_reason(
    has_affinity: bool,
    affinity: u32,
    is_stealth_overlay: bool,
    ex_style: u32,
    alpha: u8,
) -> Option<String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::WDA_EXCLUDEFROMCAPTURE;

    if has_affinity && is_stealth_overlay {
        Some(format!("同时开启系统防截屏保护(0x{affinity:x})与无焦点穿透置顶浮窗(exStyle=0x{ex_style:x}, alpha={alpha})"))
    } else if has_affinity {
        let mode = if affinity == WDA_EXCLUDEFROMCAPTURE { "WDA_EXCLUDEFROMCAPTURE" } else { "WDA_MONITOR" };
        Some(format!("开启系统防截屏隐身保护 ({mode}=0x{affinity:x})"))
    } else if is_stealth_overlay {
        Some(format!("疑似无焦点/透明穿透置顶作弊浮窗 (exStyle=0x{ex_style:x}, alpha={alpha})"))
    } else {
        None
    }
}

unsafe fn check_window_stealth_attributes(
    hwnd: windows_sys::Win32::Foundation::HWND,
    width: i32,
    height: i32,
) -> Option<String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowDisplayAffinity, GetWindowLongW, GWL_EXSTYLE, WDA_EXCLUDEFROMCAPTURE,
        WDA_MONITOR, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT,
    };

    let mut affinity: u32 = 0;
    let has_affinity = unsafe { GetWindowDisplayAffinity(hwnd, &mut affinity) } != 0
        && (affinity == WDA_EXCLUDEFROMCAPTURE || affinity == WDA_MONITOR);
    let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
    let (is_translucent, alpha) = unsafe { query_window_translucency(hwnd, ex_style) };
    let is_clickthrough = (ex_style & WS_EX_TRANSPARENT) != 0;
    let is_noactivate = (ex_style & WS_EX_NOACTIVATE) != 0;
    let is_stealth_overlay = (ex_style & WS_EX_TOPMOST) != 0
        && width >= 200
        && height >= 120
        && ((is_clickthrough && is_translucent)
            || (is_noactivate && is_translucent && (ex_style & WS_EX_TOOLWINDOW) != 0)
            || (is_clickthrough && is_noactivate));

    format_stealth_window_reason(has_affinity, affinity, is_stealth_overlay, ex_style, alpha)
}

unsafe fn read_visible_window_size(hwnd: windows_sys::Win32::Foundation::HWND) -> Option<(i32, i32)> {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowRect, IsWindowVisible};

    if unsafe { IsWindowVisible(hwnd) } == 0 {
        return None;
    }
    let mut rect: RECT = unsafe { std::mem::zeroed() };
    if unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
        return None;
    }
    let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
    (width >= 120 && height >= 80).then_some((width, height))
}

unsafe fn inspect_window_for_stealth(
    hwnd: windows_sys::Win32::Foundation::HWND,
    self_pid: u32,
) -> Option<StealthWindowHit> {
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;

    let (width, height) = unsafe { read_visible_window_size(hwnd)? };
    let mut pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == 0 || pid == 4 || pid == self_pid {
        return None;
    }
    let process_name = process_name_for_pid(pid);
    let proc_lower = process_name.to_ascii_lowercase();
    if SAFE_SYSTEM_SHELL_PROCS.iter().any(|&safe_proc| safe_proc == proc_lower) {
        return None;
    }
    let reason = unsafe { check_window_stealth_attributes(hwnd, width, height)? };
    Some(StealthWindowHit {
        hwnd: hwnd as usize,
        pid,
        process_name,
        title: unsafe { read_window_title(hwnd) },
        width,
        height,
        reason,
    })
}

unsafe extern "system" fn enumerate_stealth_window_cb(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    let scan_context = unsafe { &mut *(lparam as *mut StealthScanContext) };
    if let Some(hit) = unsafe { inspect_window_for_stealth(hwnd, scan_context.self_pid) } {
        scan_context.hits.push(hit);
    }
    1
}

pub fn scan_stealth_windows() -> Vec<StealthWindowHit> {
    use windows_sys::Win32::Foundation::LPARAM;
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;

    let mut scan_context = StealthScanContext {
        self_pid: std::process::id(),
        hits: Vec::new(),
    };
    unsafe {
        EnumWindows(
            Some(enumerate_stealth_window_cb),
            (&mut scan_context as *mut StealthScanContext) as LPARAM,
        );
    }
    scan_context.hits
}

pub fn get_foreground_window_info() -> Option<ForegroundWindowInfo> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let title = read_window_title(hwnd);
        let process_name = process_name_for_pid(pid);
        let is_browser = is_known_browser(&process_name);
        Some(ForegroundWindowInfo {
            hwnd: hwnd as usize,
            pid,
            process_name,
            title,
            is_browser,
            is_self: pid == std::process::id(),
        })
    }
}

pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb_wide: Vec<u16> = "open\0".encode_utf16().collect();
    let target_wide: Vec<u16> = url.encode_utf16().chain(Some(0)).collect();
    let shell_result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(), verb_wide.as_ptr(), target_wide.as_ptr(),
            std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL,
        )
    };
    if (shell_result as isize) <= 32 {
        return Err("无法调用系统默认浏览器打开考试地址".to_string());
    }
    Ok(())
}

pub fn play_warning_beep(severe: bool) {
    use windows_sys::Win32::System::Diagnostics::Debug::MessageBeep;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_ICONWARNING};

    unsafe {
        MessageBeep(if severe { MB_ICONERROR } else { MB_ICONWARNING });
    }
}

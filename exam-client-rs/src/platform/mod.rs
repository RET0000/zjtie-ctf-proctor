pub mod linux;
pub mod macos;
#[cfg(windows)]
pub mod windows;

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
    "360chrome.exe", "360chromex.exe", "360se.exe", "qqbrowser.exe", "sogouexplorer.exe",
    "ucbrowser.exe", "arc.exe",
    "google chrome", "safari", "microsoft edge", "firefox", "brave browser", "arc", "opera",
    "vivaldi", "chrome", "chromium", "chromium-browser", "microsoft-edge", "brave", "firefox-esr",
];

pub(crate) fn is_known_browser(process_name: &str) -> bool {
    let lower = process_name.trim().to_ascii_lowercase();
    KNOWN_BROWSERS.iter().any(|&browser_name| browser_name == lower)
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = reader.join().ok()?;
                return status.success().then_some(output);
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(15));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    }
}

pub fn process_name_for_pid(pid: u32) -> String {
    #[cfg(windows)]
    {
        windows::process_name_for_pid(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::process_name_for_pid(pid)
    }
    #[cfg(target_os = "linux")]
    {
        linux::process_name_for_pid(pid)
    }
    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
    {
        let _ = pid;
        String::new()
    }
}

pub fn process_cmdline_for_pid(pid: u32) -> Option<String> {
    #[cfg(windows)]
    {
        windows::process_cmdline_for_pid(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::process_cmdline_for_pid(pid)
    }
    #[cfg(target_os = "linux")]
    {
        linux::process_cmdline_for_pid(pid)
    }
    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    #[cfg(windows)]
    {
        windows::snapshot_running_processes()
    }
    #[cfg(target_os = "macos")]
    {
        macos::snapshot_running_processes()
    }
    #[cfg(target_os = "linux")]
    {
        linux::snapshot_running_processes()
    }
    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn scan_stealth_windows() -> Vec<StealthWindowHit> {
    #[cfg(windows)]
    {
        windows::scan_stealth_windows()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub fn get_foreground_window_info() -> Option<ForegroundWindowInfo> {
    #[cfg(windows)]
    {
        windows::get_foreground_window_info()
    }
    #[cfg(target_os = "macos")]
    {
        macos::get_foreground_window_info()
    }
    #[cfg(target_os = "linux")]
    {
        linux::get_foreground_window_info()
    }
    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
    {
        None
    }
}

pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows::open_url_in_browser(url)
    }
    #[cfg(target_os = "macos")]
    {
        macos::open_url_in_browser(url)
    }
    #[cfg(target_os = "linux")]
    {
        linux::open_url_in_browser(url)
    }
    #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
    {
        let _ = url;
        Err("当前系统暂不支持自动打开浏览器".to_string())
    }
}

pub fn play_warning_beep(severe: bool) {
    #[cfg(windows)]
    {
        windows::play_warning_beep(severe);
    }
    #[cfg(not(windows))]
    {
        let _ = severe;
    }
}

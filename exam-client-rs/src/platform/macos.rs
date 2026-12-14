#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use super::{is_known_browser, run_command_with_timeout, ForegroundWindowInfo};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::time::Duration;

const PS_TIMEOUT: Duration = Duration::from_millis(1500);
const LSOF_TIMEOUT: Duration = Duration::from_millis(3000);
const OSASCRIPT_TIMEOUT: Duration = Duration::from_millis(1500);

pub fn extract_comm_basename(raw_comm: &str) -> String {
    let trimmed = raw_comm.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    Path::new(trimmed)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

pub fn parse_ps_process_list(stdout: &str) -> Vec<(u32, String)> {
    let mut processes = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(Ok(pid)) = parts.next().map(|raw| raw.trim().parse::<u32>()) else { continue };
        let comm = parts.next().unwrap_or("").trim();
        let name = extract_comm_basename(comm);
        if pid != 0 && !name.is_empty() {
            processes.push((pid, name));
        }
    }
    processes
}

pub fn parse_osascript_foreground(stdout: &str, self_pid: u32) -> Option<ForegroundWindowInfo> {
    let line = stdout.trim();
    let mut parts = line.splitn(3, '|');
    let pid: u32 = parts.next()?.trim().parse().ok()?;
    let process_name = parts.next().unwrap_or("").trim().to_string();
    let title = parts.next().unwrap_or("").trim().to_string();
    if process_name.is_empty() {
        return None;
    }
    Some(ForegroundWindowInfo {
        hwnd: pid as usize,
        pid,
        is_browser: is_known_browser(&process_name),
        process_name,
        title,
        is_self: pid == self_pid,
    })
}

pub fn parse_lsof_host_port(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed == "*:*" || trimmed.is_empty() {
        return None;
    }
    if let Some(port_text) = trimmed.strip_prefix("*:") {
        let port: u16 = port_text.parse().ok()?;
        return Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)));
    }
    trimmed.parse::<SocketAddr>().ok()
}

fn build_lsof_tcp_conn(
    endpoint_str: &str,
    tcp_state: &str,
    pid: u32,
) -> Option<(SocketAddr, SocketAddr, u32, u32)> {
    let state = match tcp_state.trim() {
        "LISTEN" => 2,
        "ESTABLISHED" => 5,
        _ => return None,
    };
    if pid == 0 {
        return None;
    }
    if let Some((local_str, remote_str)) = endpoint_str.split_once("->") {
        let (local, remote) = (parse_lsof_host_port(local_str)?, parse_lsof_host_port(remote_str)?);
        return Some((local, remote, state, pid));
    }
    if state == 2 {
        let local = parse_lsof_host_port(endpoint_str)?;
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        return Some((local, remote, 2, pid));
    }
    None
}

pub fn parse_lsof_tcp_output(stdout: &str) -> Vec<(SocketAddr, SocketAddr, u32, u32)> {
    let mut connections = Vec::new();
    let mut current_pid: u32 = 0;
    let mut pending_endpoint: Option<String> = None;
    for line in stdout.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            current_pid = pid_str.trim().parse().unwrap_or(0);
            pending_endpoint = None;
        } else if let Some(endpoint_str) = line.strip_prefix('n') {
            pending_endpoint = Some(endpoint_str.trim().to_string());
        } else if let Some(tcp_state) = line.strip_prefix("TST=")
            && let Some(endpoint) = pending_endpoint.take()
            && let Some(conn) = build_lsof_tcp_conn(&endpoint, tcp_state, current_pid)
        {
            connections.push(conn);
        }
    }
    connections
}

pub fn process_name_for_pid(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    let pid_str = pid.to_string();
    let Some(output) = run_command_with_timeout("ps", &["-p", &pid_str, "-o", "comm="], PS_TIMEOUT) else {
        return String::new();
    };
    extract_comm_basename(&String::from_utf8_lossy(&output))
}

pub fn process_cmdline_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let pid_str = pid.to_string();
    let output = run_command_with_timeout("ps", &["-ww", "-p", &pid_str, "-o", "args="], PS_TIMEOUT)?;
    let cmdline: String = String::from_utf8_lossy(&output).trim().chars().take(4096).collect();
    (!cmdline.is_empty()).then_some(cmdline)
}

pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    let Some(output) = run_command_with_timeout("ps", &["-axo", "pid=,comm="], PS_TIMEOUT) else {
        return Vec::new();
    };
    parse_ps_process_list(&String::from_utf8_lossy(&output))
}

pub fn snapshot_tcp_connections_raw() -> Vec<(SocketAddr, SocketAddr, u32, u32)> {
    let Some(output) = run_command_with_timeout("lsof", &["-nP", "-iTCP", "-F", "pnT"], LSOF_TIMEOUT) else {
        return Vec::new();
    };
    parse_lsof_tcp_output(&String::from_utf8_lossy(&output))
}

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
    let output = run_command_with_timeout("osascript", &["-e", script], OSASCRIPT_TIMEOUT)?;
    parse_osascript_foreground(&String::from_utf8_lossy(&output), std::process::id())
}

pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    let status = std::process::Command::new("open")
        .arg(url)
        .status()
        .map_err(|err| format!("无法调用默认浏览器：{err}"))?;
    if !status.success() {
        return Err("无法调用系统默认浏览器打开考试地址".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ps_and_osascript_macos() {
        let ps_out = "  123 /Applications/Cherry Studio.app/Contents/MacOS/Cherry Studio\n  456 /usr/local/bin/ollama\n";
        let procs = parse_ps_process_list(ps_out);
        assert_eq!(procs, vec![(123, "Cherry Studio".to_string()), (456, "ollama".to_string())]);

        let fg = parse_osascript_foreground("789|Google Chrome|ChatGPT - OpenAI\n", 999).unwrap();
        assert_eq!(fg.pid, 789);
        assert_eq!(fg.process_name, "Google Chrome");
        assert_eq!(fg.title, "ChatGPT - OpenAI");
        assert!(fg.is_browser);
        assert!(!fg.is_self);
    }

    #[test]
    fn test_parse_lsof_tcp_output_macos() {
        let lsof_out = "p1001\nn*:11434\nTST=LISTEN\np1002\nn192.168.1.10:51234->104.18.32.47:443\nTST=ESTABLISHED\nn192.168.1.10:51235->1.2.3.4:443\nTST=CLOSE_WAIT\n";
        let conns = parse_lsof_tcp_output(lsof_out);
        assert_eq!(conns.len(), 2);
        assert_eq!(conns[0], ("0.0.0.0:11434".parse().unwrap(), "0.0.0.0:0".parse().unwrap(), 2, 1001));
        assert_eq!(conns[1], ("192.168.1.10:51234".parse().unwrap(), "104.18.32.47:443".parse().unwrap(), 5, 1002));
    }
}

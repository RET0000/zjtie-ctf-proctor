#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::{is_known_browser, run_command_with_timeout, ForegroundWindowInfo};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::Path;
use std::time::Duration;

const X11_CMD_TIMEOUT: Duration = Duration::from_millis(800);

pub fn parse_proc_cmdline(raw_bytes: &[u8]) -> Option<String> {
    let joined = raw_bytes
        .split(|&byte| byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).trim().to_string())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let clipped: String = joined.chars().take(4096).collect();
    (!clipped.is_empty()).then_some(clipped)
}

pub fn parse_proc_exe_basename(exe_path: &Path) -> Option<String> {
    let name = exe_path.file_name()?.to_str()?;
    let cleaned = name.strip_suffix(" (deleted)").unwrap_or(name).trim();
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

pub fn parse_proc_hex_addr(raw: &str, is_v6: bool) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = raw.trim().split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
        return Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(ip_u32.to_le_bytes()),
            port,
        )));
    }
    if ip_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word_index in 0..4 {
        let slice = &ip_hex[word_index * 8..(word_index + 1) * 8];
        let word = u32::from_str_radix(slice, 16).ok()?;
        bytes[word_index * 4..(word_index + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    Some(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from(bytes),
        port,
        0,
        0,
    )))
}

pub fn parse_proc_tcp_table(
    content: &str,
    is_v6: bool,
    inode_to_pid: &HashMap<u64, u32>,
) -> Vec<(SocketAddr, SocketAddr, u32, u32)> {
    let mut connections = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let state = match u8::from_str_radix(cols[3], 16).unwrap_or(0) {
            0x0A => 2,
            0x01 => 5,
            _ => continue,
        };
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        if let (Some(local), Some(remote), Some(&pid)) = (
            parse_proc_hex_addr(cols[1], is_v6),
            parse_proc_hex_addr(cols[2], is_v6),
            inode_to_pid.get(&inode),
        ) {
            connections.push((local, remote, state, pid));
        }
    }
    connections
}

pub fn parse_socket_inode_link(target: &str) -> Option<u64> {
    target
        .trim()
        .strip_prefix("socket:[")
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|digits| digits.parse::<u64>().ok())
}

pub fn parse_xprop_active_window_id(stdout: &str) -> Option<usize> {
    let hex_token = stdout
        .split_whitespace()
        .find(|token| token.starts_with("0x") || token.starts_with("0X"))?;
    let id = usize::from_str_radix(hex_token.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()?;
    (id != 0).then_some(id)
}

pub fn parse_xprop_window_props(stdout: &str) -> (u32, String) {
    let mut pid = 0u32;
    let mut title = String::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("_NET_WM_PID(CARDINAL) =") {
            pid = rest.trim().parse::<u32>().unwrap_or(0);
        } else if (line.starts_with("_NET_WM_NAME(") || (title.is_empty() && line.starts_with("WM_NAME(")))
            && let Some((_, val)) = line.split_once('=')
        {
            title = val.trim().trim_matches('"').to_string();
        }
    }
    (pid, title)
}

pub fn process_name_for_pid(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    if let Ok(exe_path) = std::fs::read_link(format!("/proc/{pid}/exe"))
        && let Some(name) = parse_proc_exe_basename(&exe_path)
    {
        return name;
    }
    if let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")) {
        let trimmed = comm.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    process_cmdline_for_pid(pid)
        .and_then(|cmd| cmd.split_whitespace().next().map(str::to_string))
        .and_then(|argv0| parse_proc_exe_basename(Path::new(&argv0)))
        .unwrap_or_default()
}

pub fn process_cmdline_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let raw_bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    parse_proc_cmdline(&raw_bytes)
}

pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut processes = Vec::new();
    for entry in entries.flatten() {
        let Ok(entry_name) = entry.file_name().into_string() else { continue };
        let Ok(pid) = entry_name.parse::<u32>() else { continue };
        let name = process_name_for_pid(pid);
        if pid != 0 && !name.is_empty() {
            processes.push((pid, name));
        }
    }
    processes
}

fn collect_linux_socket_inodes() -> HashMap<u64, u32> {
    let mut inode_to_pid = HashMap::new();
    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return inode_to_pid;
    };
    for entry in proc_entries.flatten() {
        let Ok(Ok(pid)) = entry.file_name().into_string().map(|name| name.parse::<u32>()) else {
            continue;
        };
        let Ok(fd_entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd_entry in fd_entries.flatten() {
            if let Ok(target) = std::fs::read_link(fd_entry.path())
                && let Some(inode) = target.to_str().and_then(parse_socket_inode_link)
            {
                inode_to_pid.insert(inode, pid);
            }
        }
    }
    inode_to_pid
}

pub fn snapshot_tcp_connections_raw() -> Vec<(SocketAddr, SocketAddr, u32, u32)> {
    let inode_to_pid = collect_linux_socket_inodes();
    let mut connections = Vec::new();
    if let Ok(v4_text) = std::fs::read_to_string("/proc/net/tcp") {
        connections.extend(parse_proc_tcp_table(&v4_text, false, &inode_to_pid));
    }
    if let Ok(v6_text) = std::fs::read_to_string("/proc/net/tcp6") {
        connections.extend(parse_proc_tcp_table(&v6_text, true, &inode_to_pid));
    }
    connections
}

fn foreground_via_xdotool() -> Option<ForegroundWindowInfo> {
    let win_out = run_command_with_timeout("xdotool", &["getactivewindow"], X11_CMD_TIMEOUT)?;
    let win_id_str = String::from_utf8_lossy(&win_out).trim().to_string();
    let hwnd = win_id_str.parse::<usize>().ok()?;
    let pid = run_command_with_timeout("xdotool", &["getwindowpid", &win_id_str], X11_CMD_TIMEOUT)
        .and_then(|out| String::from_utf8_lossy(&out).trim().parse::<u32>().ok())
        .unwrap_or(0);
    let title = run_command_with_timeout("xdotool", &["getwindowname", &win_id_str], X11_CMD_TIMEOUT)
        .map(|out| String::from_utf8_lossy(&out).trim().to_string())
        .unwrap_or_default();
    let process_name = process_name_for_pid(pid);
    Some(ForegroundWindowInfo {
        hwnd,
        pid,
        is_browser: is_known_browser(&process_name),
        process_name,
        title,
        is_self: pid == std::process::id(),
    })
}

fn foreground_via_xprop() -> Option<ForegroundWindowInfo> {
    let root_out = run_command_with_timeout("xprop", &["-root", "_NET_ACTIVE_WINDOW"], X11_CMD_TIMEOUT)?;
    let hwnd = parse_xprop_active_window_id(&String::from_utf8_lossy(&root_out))?;
    let hex_id = format!("0x{hwnd:x}");
    let prop_out = run_command_with_timeout(
        "xprop",
        &["-id", &hex_id, "_NET_WM_PID", "_NET_WM_NAME", "WM_NAME"],
        X11_CMD_TIMEOUT,
    )?;
    let (pid, title) = parse_xprop_window_props(&String::from_utf8_lossy(&prop_out));
    let process_name = process_name_for_pid(pid);
    Some(ForegroundWindowInfo {
        hwnd,
        pid,
        is_browser: is_known_browser(&process_name),
        process_name,
        title,
        is_self: pid == std::process::id(),
    })
}

pub fn get_foreground_window_info() -> Option<ForegroundWindowInfo> {
    std::env::var_os("DISPLAY")?;
    foreground_via_xdotool().or_else(foreground_via_xprop)
}

pub fn open_url_in_browser(url: &str) -> Result<(), String> {
    let status = std::process::Command::new("xdg-open")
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
    fn test_parse_proc_cmdline_and_exe_basename() {
        let raw = b"/usr/bin/node\0/opt/ai/claude-code.js\0--port\08080\0";
        assert_eq!(
            parse_proc_cmdline(raw).as_deref(),
            Some("/usr/bin/node /opt/ai/claude-code.js --port 8080")
        );
        assert_eq!(parse_proc_cmdline(b"\0\0"), None);
        assert_eq!(
            parse_proc_exe_basename(Path::new("/usr/local/bin/rustdesk (deleted)")).as_deref(),
            Some("rustdesk")
        );
    }

    #[test]
    fn test_parse_proc_hex_addr_v4_and_v6() {
        let v4 = parse_proc_hex_addr("0100007F:01BB", false).unwrap();
        assert_eq!(v4, "127.0.0.1:443".parse::<SocketAddr>().unwrap());

        let v4_pub = parse_proc_hex_addr("08080808:0D3D", false).unwrap();
        assert_eq!(v4_pub, "8.8.8.8:3389".parse::<SocketAddr>().unwrap());

        let v6_loopback = parse_proc_hex_addr("00000000000000000000000001000000:1F90", true).unwrap();
        assert_eq!(v6_loopback, "[::1]:8080".parse::<SocketAddr>().unwrap());

        let v6_mapped = parse_proc_hex_addr("0000000000000000FFFF00000100007F:170C", true).unwrap();
        assert_eq!(v6_mapped, "[::ffff:127.0.0.1]:5900".parse::<SocketAddr>().unwrap());

        assert!(parse_proc_hex_addr("ZZZZ:0050", false).is_none());
        assert!(parse_proc_hex_addr("0100:0050", false).is_none());
        assert!(parse_proc_hex_addr("0100007F:0050", true).is_none());
    }

    #[test]
    fn test_parse_proc_tcp_table_and_xprop_helpers() {
        let sample_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:2CA0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55101 1 0
   1: 0A14490A:C350 08080808:0D3D 01 00000000:00000000 00:00000000 00000000  1000        0 55102 1 0
   2: 0A14490A:C351 08080808:01BB 06 00000000:00000000 00:00000000 00000000  1000        0 55103 1 0";
        let mut inodes = HashMap::new();
        inodes.insert(55101, 2001);
        inodes.insert(55102, 2002);
        inodes.insert(55103, 2003);

        let parsed = parse_proc_tcp_table(sample_tcp, false, &inodes);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], ("127.0.0.1:11424".parse().unwrap(), "0.0.0.0:0".parse().unwrap(), 2, 2001));
        assert_eq!(parsed[1], ("10.73.20.10:50000".parse().unwrap(), "8.8.8.8:3389".parse().unwrap(), 5, 2002));
        assert_eq!(parse_socket_inode_link("socket:[55102]"), Some(55102));

        assert_eq!(parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x2400007"), Some(0x2400007));
        let (pid, title) = parse_xprop_window_props(
            "_NET_WM_PID(CARDINAL) = 4321\n_NET_WM_NAME(UTF8_STRING) = \"DeepSeek - Chromium\"\n",
        );
        assert_eq!(pid, 4321);
        assert_eq!(title, "DeepSeek - Chromium");
    }
}

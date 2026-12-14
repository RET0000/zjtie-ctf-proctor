use crate::db::DbPool;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;

pub const FOCUS_EVENT_TYPES: &[&str] = &[
    "page_blur",
    "page_focus",
    "hidden",
    "visible",
    "tab_away",
    "tab_back",
    "window_away",
    "window_back",
    "browser_blur",
    "minimized",
    "screen_switch",
    "fullscreen_enter",
    "fullscreen_exit",
    "window_fullscreen_enter",
    "window_fullscreen_exit",
];

pub const AI_EVENT_TYPES: &[&str] = &["ai_traffic", "ai_window"];
pub const STEALTH_EVENT_TYPES: &[&str] = &["stealth_window"];
pub const INTEGRITY_EVENT_TYPES: &[&str] = &["checksum_mismatch"];

#[derive(Debug, Clone, Serialize)]
pub struct RiskFlag {
    pub code: &'static str,
    pub level: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Default)]
pub struct CrossUseSets {
    pub cross_installations: HashSet<String>,
    pub cross_usernames: HashSet<String>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct EventStats {
    pub total_count: i64,
    pub warning_count: i64,
    pub switch_count: i64,
    pub screen_stop_count: i64,
    pub focus_count: i64,
    pub ai_count: i64,
    pub stealth_count: i64,
}

pub fn is_focus_event(event_type: &str) -> bool {
    FOCUS_EVENT_TYPES.contains(&event_type)
}

pub fn is_ai_event(event_type: &str) -> bool {
    AI_EVENT_TYPES.contains(&event_type)
}

pub fn is_stealth_event(event_type: &str) -> bool {
    STEALTH_EVENT_TYPES.contains(&event_type)
}

pub fn is_integrity_event(event_type: &str) -> bool {
    INTEGRITY_EVENT_TYPES.contains(&event_type)
}

fn query_distinct_column_set(conn: &rusqlite::Connection, sql: &str) -> HashSet<String> {
    let mut values = HashSet::new();
    let Ok(mut stmt) = conn.prepare(sql) else {
        return values;
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) else {
        return values;
    };
    for value in rows.flatten() {
        values.insert(value);
    }
    values
}

pub fn build_cross_use_sets(db: &DbPool) -> CrossUseSets {
    db.with_conn(|conn| {
        let cross_installations = query_distinct_column_set(
            conn,
            "SELECT installation_id
             FROM sessions
             WHERE installation_id IS NOT NULL AND installation_id != ''
             GROUP BY installation_id
             HAVING COUNT(DISTINCT username) > 1",
        );
        let cross_usernames = query_distinct_column_set(
            conn,
            "SELECT username
             FROM sessions
             WHERE installation_id IS NOT NULL AND installation_id != ''
             GROUP BY username
             HAVING COUNT(DISTINCT installation_id) > 1",
        );
        CrossUseSets {
            cross_installations,
            cross_usernames,
        }
    })
}

pub struct RiskInput<'a> {
    pub username: &'a str,
    pub installation_id: Option<&'a str>,
    pub device: Option<&'a Value>,
    pub event_stats: EventStats,
    pub last_screenshot_at: Option<i64>,
    pub publisher_online: bool,
    pub dedup_shot: bool,
    pub screenshot_interval_seconds: u64,
    pub cross_use_sets: &'a CrossUseSets,
    pub checksum_status: &'a str,
    pub checksum_whitelist_active: bool,
    pub now_ms: i64,
}

fn push_flag(risks: &mut Vec<RiskFlag>, code: &'static str, level: &'static str, label: &'static str) {
    risks.push(RiskFlag { code, level, label });
}

fn append_checksum_and_event_risks(input: &RiskInput<'_>, risks: &mut Vec<RiskFlag>) {
    if input.checksum_status == "mismatch" {
        push_flag(risks, "checksum_mismatch", "high", "检测到考生端被篡改/校验和不匹配");
    } else if input.checksum_whitelist_active && input.checksum_status == "missing" {
        push_flag(risks, "checksum_missing", "medium", "客户端未上报二进制校验和");
    }
    if input.event_stats.stealth_count > 0 {
        push_flag(risks, "stealth_window", "high", "检测到防截屏/隐身作弊窗口");
    }
    if input.event_stats.ai_count > 0 {
        push_flag(risks, "ai_detected", "high", "检测到疑似使用 AI 工具（流量/窗口）");
    }
}

fn append_device_risks(device: &Value, risks: &mut Vec<RiskFlag>) {
    if device
        .get("displays")
        .and_then(|val| val.as_array())
        .is_some_and(|displays| displays.is_empty())
    {
        push_flag(risks, "empty_displays", "high", "显示器列表为空，疑似插件被篡改");
    }
    if device.get("webdriver").and_then(|val| val.as_bool()) == Some(true) {
        push_flag(risks, "webdriver", "high", "自动化浏览器");
    }
    if device
        .get("vm")
        .and_then(|val| val.get("suspected"))
        .and_then(|val| val.as_bool())
        == Some(true)
    {
        push_flag(risks, "vm_suspected", "high", "考生端运行于疑似虚拟机环境");
    }
}

fn append_session_health_risks(input: &RiskInput<'_>, risks: &mut Vec<RiskFlag>) {
    let is_cross_installation = input
        .installation_id
        .is_some_and(|id| !id.is_empty() && input.cross_use_sets.cross_installations.contains(id));
    let is_cross_username =
        !input.username.is_empty() && input.cross_use_sets.cross_usernames.contains(input.username);
    if is_cross_installation || is_cross_username {
        push_flag(risks, "cross_device_or_account", "medium", "设备/账号交叉使用");
    }
    if input.event_stats.screen_stop_count > 0 {
        push_flag(risks, "screen_stop", "medium", "屏幕共享曾中断");
    }
    if let Some(last_screenshot_at) = input.last_screenshot_at.filter(|_| input.publisher_online) {
        let interval_secs = if input.screenshot_interval_seconds > 0 {
            input.screenshot_interval_seconds as i64
        } else {
            15
        };
        let stall_secs = if input.dedup_shot {
            (3 * interval_secs).max(150)
        } else {
            3 * interval_secs
        };
        if input.now_ms - last_screenshot_at > stall_secs * 1000 {
            push_flag(risks, "screenshot_stalled", "medium", "截图中断");
        }
    }
}

pub fn compute_risk_flags(input: RiskInput<'_>) -> Vec<RiskFlag> {
    let mut risks = Vec::new();
    append_checksum_and_event_risks(&input, &mut risks);
    if let Some(device) = input.device {
        append_device_risks(device, &mut risks);
    }
    append_session_health_risks(&input, &mut risks);
    risks
}

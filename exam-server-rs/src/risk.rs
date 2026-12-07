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

pub fn build_cross_use_sets(db: &DbPool) -> CrossUseSets {
    db.with_conn(|conn| {
        let mut cross_installations = HashSet::new();
        let mut cross_usernames = HashSet::new();

        if let Ok(mut stmt) = conn.prepare(
            "SELECT installation_id
             FROM sessions
             WHERE installation_id IS NOT NULL AND installation_id != ''
             GROUP BY installation_id
             HAVING COUNT(DISTINCT username) > 1",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                for r in rows.flatten() {
                    cross_installations.insert(r);
                }
            }
        }

        if let Ok(mut stmt) = conn.prepare(
            "SELECT username
             FROM sessions
             WHERE installation_id IS NOT NULL AND installation_id != ''
             GROUP BY username
             HAVING COUNT(DISTINCT installation_id) > 1",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                for r in rows.flatten() {
                    cross_usernames.insert(r);
                }
            }
        }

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
    pub screenshot_interval_seconds: u64,
    pub cross_use_sets: &'a CrossUseSets,
    pub checksum_status: &'a str,
    pub checksum_whitelist_active: bool,
    pub now_ms: i64,
}

pub fn compute_risk_flags(input: RiskInput<'_>) -> Vec<RiskFlag> {
    let mut risks = Vec::new();

    if input.checksum_status == "mismatch" {
        risks.push(RiskFlag {
            code: "checksum_mismatch",
            level: "high",
            label: "检测到考生端被篡改/校验和不匹配",
        });
    } else if input.checksum_whitelist_active && input.checksum_status == "missing" {
        risks.push(RiskFlag {
            code: "checksum_missing",
            level: "medium",
            label: "客户端未上报二进制校验和",
        });
    }

    if input.event_stats.stealth_count > 0 {
        risks.push(RiskFlag {
            code: "stealth_window",
            level: "high",
            label: "检测到防截屏/隐身作弊窗口",
        });
    }

    if input.event_stats.ai_count > 0 {
        risks.push(RiskFlag {
            code: "ai_detected",
            level: "high",
            label: "检测到疑似使用 AI 工具（流量/窗口）",
        });
    }

    if let Some(device) = input.device {
        if let Some(displays) = device.get("displays").and_then(|v| v.as_array()) {
            if displays.is_empty() {
                risks.push(RiskFlag {
                    code: "empty_displays",
                    level: "high",
                    label: "显示器列表为空，疑似插件被篡改",
                });
            }
        }

        if device.get("webdriver").and_then(|v| v.as_bool()) == Some(true) {
            risks.push(RiskFlag {
                code: "webdriver",
                level: "high",
                label: "自动化浏览器",
            });
        }

        if device
            .get("vm")
            .and_then(|v| v.get("suspected"))
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            risks.push(RiskFlag {
                code: "vm_suspected",
                level: "high",
                label: "考生端运行于疑似虚拟机环境",
            });
        }
    }

    let cross_inst = input
        .installation_id
        .map(|id| !id.is_empty() && input.cross_use_sets.cross_installations.contains(id))
        .unwrap_or(false);
    let cross_user =
        !input.username.is_empty() && input.cross_use_sets.cross_usernames.contains(input.username);
    if cross_inst || cross_user {
        risks.push(RiskFlag {
            code: "cross_device_or_account",
            level: "medium",
            label: "设备/账号交叉使用",
        });
    }

    if input.event_stats.screen_stop_count > 0 {
        risks.push(RiskFlag {
            code: "screen_stop",
            level: "medium",
            label: "屏幕共享曾中断",
        });
    }

    if input.publisher_online {
        if let Some(last_shot) = input.last_screenshot_at {
            let interval = if input.screenshot_interval_seconds > 0 {
                input.screenshot_interval_seconds as i64
            } else {
                15
            };
            let threshold_ms = 3 * interval * 1000;
            if input.now_ms - last_shot > threshold_ms {
                risks.push(RiskFlag {
                    code: "screenshot_stalled",
                    level: "medium",
                    label: "截图中断",
                });
            }
        }
    }

    risks
}

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const MAX_EVENTS: usize = 2000;
pub const DEFAULT_NOTICE: &str = "请阅读比赛监考须知。本场为 CTF 竞赛，允许自由切换解题工具与终端，但严禁使用任何 AI / Agent 工具、本地大模型或防截屏隐身窗口。";

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

const EVENT_NAME_TABLE: &[(&str, &str)] = &[
    ("start", "自动开始检测"),
    ("end", "结束检测"),
    ("tab_away", "切换到其他标签页"),
    ("tab_back", "返回考试标签页"),
    ("browser_blur", "窗口失去焦点"),
    ("window_away", "切换到其他窗口"),
    ("window_back", "考试窗口恢复焦点"),
    ("page_blur", "页面失去焦点"),
    ("page_focus", "页面恢复焦点"),
    ("hidden", "页面被隐藏"),
    ("visible", "页面恢复可见"),
    ("fullscreen_exit", "退出页面全屏"),
    ("fullscreen_enter", "进入页面全屏"),
    ("window_fullscreen_exit", "退出窗口全屏"),
    ("window_fullscreen_enter", "进入窗口全屏"),
    ("minimized", "窗口最小化"),
    ("navigation", "考试页面跳转或刷新"),
    ("screen_start", "整屏共享已开启"),
    ("screen_stop", "整屏共享已停止"),
    ("screen_error", "屏幕采集异常"),
    ("screenshot", "保存截图"),
    ("identity", "绑定考试账号"),
    ("vm_suspected", "检测到疑似虚拟机环境"),
    ("screen_switch", "切屏"),
    ("clipboard_blocked", "已阻止复制、剪切或粘贴"),
    ("contextmenu_blocked", "已阻止右键菜单"),
    ("drag_blocked", "已阻止拖放"),
    ("shortcut_blocked", "已阻止受限快捷键"),
    ("guard_start", "开启全屏考试模式"),
    ("guard_resume", "恢复全屏作答"),
    ("guard_end", "结束全屏考试模式"),
    ("ai_traffic", "检测到 AI 工具网络流量"),
    ("ai_window", "检测到 AI 工具窗口"),
    ("ai_monitor", "AI 流量检测已启动"),
    ("stealth_window", "检测到防截屏/隐身窗口工具"),
    ("checksum_mismatch", "客户端校验和异常"),
    ("proctor_warning", "监考老师发出违规警告"),
    ("proctor_warning_ack", "考生已确认违规警告"),
];

pub fn event_name(evt_type: &str) -> &'static str {
    EVENT_NAME_TABLE
        .iter()
        .find(|&&(event_code, _)| event_code == evt_type)
        .map(|&(_, display_name)| display_name)
        .unwrap_or("监考事件")
}

pub fn is_warning_type(evt_type: &str) -> bool {
    matches!(
        evt_type,
        "tab_away"
            | "browser_blur"
            | "window_away"
            | "hidden"
            | "window_fullscreen_exit"
            | "minimized"
            | "screen_stop"
            | "screen_error"
            | "vm_suspected"
            | "clipboard_blocked"
            | "contextmenu_blocked"
            | "drag_blocked"
            | "shortcut_blocked"
            | "ai_traffic"
            | "ai_window"
            | "stealth_window"
            | "checksum_mismatch"
            | "proctor_warning"
    )
}

pub fn is_switch_signal_type(evt_type: &str) -> bool {
    matches!(
        evt_type,
        "tab_away" | "browser_blur" | "window_away" | "page_blur" | "hidden" | "minimized"
    )
}

pub fn switch_signal_label(evt_type: &str) -> &'static str {
    match evt_type {
        "tab_away" => "切换标签页",
        "browser_blur" => "考试客户端失去焦点",
        "window_away" => "切换到其他窗口",
        "page_blur" => "考试页面失去焦点",
        "hidden" => "考试页面被隐藏",
        "minimized" => "考试窗口最小化",
        _ => "页面焦点或窗口状态变化",
    }
}

pub fn normalize_server_url(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "服务器地址格式无效".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("服务器地址必须是 HTTP/HTTPS 地址，不能包含凭证、参数或片段".to_string());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn normalize_ws_url(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "WebSocket 地址格式无效".to_string())?;
    if !matches!(parsed.scheme(), "ws" | "wss")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("WebSocket 地址必须是 WS/WSS 地址".to_string());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn safe_url(raw: &str) -> String {
    match Url::parse(raw.trim()) {
        Ok(parsed_url) => {
            let host = parsed_url.host_str().unwrap_or("");
            let origin = match parsed_url.port() {
                Some(port) => format!("{}://{host}:{port}", parsed_url.scheme()),
                None => format!("{}://{host}", parsed_url.scheme()),
            };
            format!("{origin}{}", parsed_url.path())
                .chars()
                .take(600)
                .collect()
        }
        Err(_) => String::new(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyFeatures {
    #[serde(rename = "collectDevice", default = "default_true")]
    pub collect_device: bool,
    #[serde(rename = "vmCheck", default = "default_true")]
    pub vm_check: bool,
    #[serde(rename = "blockSuspectedVM", default = "default_true")]
    pub block_suspected_vm: bool,
    #[serde(rename = "aiDetect", default = "default_true")]
    pub ai_detect: bool,
    #[serde(rename = "screenSwitchDetect", default)]
    pub screen_switch_detect: bool,
}

fn default_true() -> bool {
    true
}

impl Default for PolicyFeatures {
    fn default() -> Self {
        Self {
            collect_device: true,
            vm_check: true,
            block_suspected_vm: true,
            ai_detect: true,
            screen_switch_detect: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemotePolicy {
    pub enabled: bool,
    #[serde(rename = "examUrl")]
    pub exam_url: String,
    #[serde(rename = "allowedOrigins", default)]
    pub allowed_origins: Vec<String>,
    #[serde(rename = "screenshotIntervalSeconds", default = "default_interval")]
    pub screenshot_interval_seconds: u64,
    #[serde(rename = "examNotice", default = "default_notice")]
    pub exam_notice: String,
    #[serde(default)]
    pub features: PolicyFeatures,
}

fn default_interval() -> u64 {
    15
}

fn default_notice() -> String {
    DEFAULT_NOTICE.to_string()
}

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai_detect;
mod capture;
mod config;
mod core;
mod device;
mod integrity;
mod monitor;
mod platform;
mod ws_client;

use chrono::{Local, TimeZone};
use config::{derive_ws_url, load_deployment_config, DeploymentConfig};
use core::{normalize_server_url, normalize_ws_url, RemotePolicy, DEFAULT_NOTICE};
use device::{collect_system_summary, load_or_create_installation_id, SystemSummary};
use eframe::egui;
use integrity::{compute_self_integrity, BinaryIntegrity};
use monitor::{BurstTrigger, MonitorSnapshot, ProctorMonitor};
use platform::ForegroundWindowInfo;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

const LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");

const COL_BG: egui::Color32 = egui::Color32::from_rgb(9, 14, 26);
const COL_SURFACE: egui::Color32 = egui::Color32::from_rgb(17, 24, 39);
const COL_SURFACE_ALT: egui::Color32 = egui::Color32::from_rgb(22, 32, 51);
const COL_INPUT_BG: egui::Color32 = egui::Color32::from_rgb(12, 19, 34);
const COL_BORDER: egui::Color32 = egui::Color32::from_rgb(35, 49, 74);
const COL_BORDER_GLOW: egui::Color32 = egui::Color32::from_rgb(14, 165, 233);
const COL_PRIMARY: egui::Color32 = egui::Color32::from_rgb(37, 99, 235);
const COL_CYAN: egui::Color32 = egui::Color32::from_rgb(56, 189, 248);
const COL_CYAN_BG: egui::Color32 = egui::Color32::from_rgb(12, 36, 59);
const COL_TEXT: egui::Color32 = egui::Color32::from_rgb(241, 245, 249);
const COL_MUTED: egui::Color32 = egui::Color32::from_rgb(148, 163, 184);
const COL_OK: egui::Color32 = egui::Color32::from_rgb(52, 211, 153);
const COL_OK_BG: egui::Color32 = egui::Color32::from_rgb(6, 46, 37);
const COL_WARN: egui::Color32 = egui::Color32::from_rgb(251, 191, 36);
const COL_DANGER: egui::Color32 = egui::Color32::from_rgb(248, 113, 113);
const COL_DANGER_BTN: egui::Color32 = egui::Color32::from_rgb(220, 38, 38);
const COL_DANGER_BG: egui::Color32 = egui::Color32::from_rgb(56, 17, 24);
const COL_SLATE_BG: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);

#[derive(Default)]
struct SharedUiMessages {
    banner_ok: Option<String>,
    banner_err: Option<String>,
    busy: bool,
}

struct ForegroundObserverState {
    saw_browser: bool,
    in_browser: bool,
    last_hwnd: usize,
    last_title: String,
    last_ai_tool: Option<String>,
    last_ai_at: Instant,
}

impl Default for ForegroundObserverState {
    fn default() -> Self {
        Self {
            saw_browser: false,
            in_browser: false,
            last_hwnd: 0,
            last_title: String::new(),
            last_ai_tool: None,
            last_ai_at: Instant::now() - Duration::from_secs(120),
        }
    }
}

struct ExamClientApp {
    runtime: Arc<tokio::runtime::Runtime>,
    monitor: ProctorMonitor,
    system_summary: SystemSummary,
    installation_id: String,
    integrity: BinaryIntegrity,
    server_url_input: String,
    ws_url_input: String,
    token_input: String,
    expected_server_sha256_input: String,
    config_source: String,
    show_server_cfg: bool,
    username_input: String,
    notice_checked: bool,
    policy: Option<RemotePolicy>,
    stop_tx: Option<watch::Sender<bool>>,
    ui_msg: Arc<Mutex<SharedUiMessages>>,
    logo_texture: Option<egui::TextureHandle>,
}

fn load_logo_rgba() -> Option<(u32, u32, Vec<u8>)> {
    let image = image::load_from_memory(LOGO_PNG).ok()?.into_rgba8();
    let (width, height) = image.dimensions();
    Some((width, height, image.into_raw()))
}

fn format_timestamp(timestamp_ms: i64) -> String {
    match Local.timestamp_millis_opt(timestamp_ms).single() {
        Some(datetime) => datetime.format("%H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

fn platform_font_candidates() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/STHeiti Medium.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
            "/Library/Fonts/Arial Unicode.ttf",
        ]
    }
    #[cfg(target_os = "linux")]
    {
        &[
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        ]
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
    {
        &[
            r"C:\Windows\Fonts\msyh.ttc",
            r"C:\Windows\Fonts\msyh.ttf",
            r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\simsun.ttc",
        ]
    }
}

fn setup_chinese_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for path in platform_font_candidates() {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("zh_cn".to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
            fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "zh_cn".to_owned());
            fonts.families.entry(egui::FontFamily::Monospace).or_default().push("zh_cn".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

fn configure_visuals(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = COL_BG;
    visuals.panel_fill = COL_BG;
    visuals.extreme_bg_color = COL_INPUT_BG;
    visuals.faint_bg_color = COL_SURFACE_ALT;
    visuals.override_text_color = Some(COL_TEXT);
    visuals.selection.bg_fill = COL_PRIMARY;
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, COL_CYAN);
    visuals.widgets.noninteractive.bg_fill = COL_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, COL_BORDER);
    visuals.widgets.inactive.bg_fill = COL_SURFACE_ALT;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, COL_BORDER);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(30, 44, 68);
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.2_f32, COL_BORDER_GLOW);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(8);
    visuals.widgets.active.bg_fill = COL_PRIMARY;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.2_f32, COL_CYAN);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(8);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 9.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.text_edit_width = 290.0;
    ctx.set_style(style);
}

fn spawn_periodic_event_uploader(runtime: &tokio::runtime::Runtime, monitor: ProctorMonitor) {
    runtime.spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(4));
        loop {
            ticker.tick().await;
            if monitor.is_running() || monitor.has_pending_events() {
                let _ = monitor.flush_events().await;
            }
        }
    });
}

fn format_window_label(info: &ForegroundWindowInfo) -> String {
    if info.process_name.is_empty() {
        info.title.clone()
    } else if info.title.is_empty() {
        info.process_name.clone()
    } else {
        format!("{} — {}", info.process_name, info.title)
    }
}

fn check_foreground_ai_and_stealth(
    monitor: &ProctorMonitor,
    info: &ForegroundWindowInfo,
    label: &str,
    state: &mut ForegroundObserverState,
) {
    let detected = {
        let rules_handle = monitor.rules();
        let rules = rules_handle.read().expect("rules lock poisoned");
        rules
            .match_stealth_process(&info.process_name)
            .or_else(|| rules.match_stealth_title(&info.title))
            .map(|tool| ("stealth_window", tool.clone(), format!("前台窗口命中窗口隐藏/防截屏工具 {tool}：{label}")))
            .or_else(|| {
                rules
                    .match_window(&info.process_name, &info.title)
                    .map(|tool| ("ai_window", tool.clone(), format!("前台窗口命中 AI/远控工具 {tool}：{label}")))
            })
    };
    let Some((event_type, tool, detail)) = detected else {
        state.last_ai_tool = None;
        return;
    };
    if state.last_ai_tool.as_deref() != Some(tool.as_str()) || state.last_ai_at.elapsed() >= Duration::from_secs(60) {
        if monitor.record_ai_detection(event_type, &detail, true) {
            let flush_monitor = monitor.clone();
            tokio::spawn(async move {
                let _ = flush_monitor.flush_events_now().await;
            });
        }
        state.last_ai_tool = Some(tool);
        state.last_ai_at = Instant::now();
    }
}

fn track_browser_switch_events(
    monitor: &ProctorMonitor,
    info: ForegroundWindowInfo,
    label: &str,
    state: &mut ForegroundObserverState,
) {
    if info.is_browser {
        if !state.saw_browser {
            state.saw_browser = true;
            state.in_browser = true;
            monitor.record_event("page_focus", &format!("检测到考试浏览器获得焦点：{label}"));
        } else if !state.in_browser {
            state.in_browser = true;
            monitor.record_event("window_back", &format!("返回考试浏览器：{label}"));
        } else if info.hwnd != state.last_hwnd && state.last_hwnd != 0 {
            monitor.record_event("window_away", &format!("切换到其他浏览器窗口：{label}"));
        } else if !state.last_title.is_empty() && !info.title.is_empty() && info.title != state.last_title {
            monitor.record_event("navigation", &format!("浏览器页面标题变更：{}", info.title));
        }
        state.last_hwnd = info.hwnd;
        state.last_title = info.title;
    } else if !info.is_self && state.saw_browser && state.in_browser {
        state.in_browser = false;
        monitor.record_event("window_away", &format!("离开考试浏览器，切换到：{label}"));
        state.last_hwnd = info.hwnd;
        state.last_title = info.title;
    }
}

fn spawn_foreground_observer(
    runtime: &tokio::runtime::Runtime,
    foreground_monitor: ProctorMonitor,
    mut foreground_stop_rx: watch::Receiver<bool>,
    ai_enabled: bool,
    switch_detect_enabled: bool,
) {
    runtime.spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(300));
        let mut observer_state = ForegroundObserverState::default();
        loop {
            tokio::select! {
                _ = foreground_stop_rx.changed() => break,
                _ = ticker.tick() => {
                    if !foreground_monitor.is_running() { break; }
                    let Some(info) = platform::get_foreground_window_info() else { continue };
                    let label = format_window_label(&info);
                    foreground_monitor.set_foreground_label(label.clone());
                    if ai_enabled && !info.is_self {
                        check_foreground_ai_and_stealth(&foreground_monitor, &info, &label, &mut observer_state);
                    }
                    if switch_detect_enabled {
                        track_browser_switch_events(&foreground_monitor, info, &label, &mut observer_state);
                    }
                }
            }
        }
    });
}

fn spawn_session_workers(
    runtime: &tokio::runtime::Runtime,
    monitor: &ProctorMonitor,
    burst_rx: mpsc::UnboundedReceiver<BurstTrigger>,
    stop_rx: watch::Receiver<bool>,
) {
    let publisher_monitor = monitor.clone();
    let publisher_stop_rx = stop_rx.clone();
    runtime.spawn(async move {
        ws_client::run_publisher_loop(publisher_monitor, burst_rx, publisher_stop_rx).await;
    });
    let (ai_enabled, switch_detect_enabled) = monitor
        .get_policy()
        .map(|policy| (policy.features.ai_detect, policy.features.screen_switch_detect))
        .unwrap_or((true, false));
    if ai_enabled {
        let detector_monitor = monitor.clone();
        let detector_stop_rx = stop_rx.clone();
        runtime.spawn(async move {
            ai_detect::run_ai_traffic_loop(detector_monitor, detector_stop_rx).await;
        });
    }
    spawn_foreground_observer(runtime, monitor.clone(), stop_rx, ai_enabled, switch_detect_enabled);
}

fn format_displays_description(displays: &[device::DisplayInfo]) -> String {
    if displays.is_empty() {
        return "未检测到显示器".to_string();
    }
    displays
        .iter()
        .map(|display| format!("{}×{}{}", display.width, display.height, if display.is_primary { "(主)" } else { "" }))
        .collect::<Vec<_>>()
        .join("  /  ")
}

impl ExamClientApp {
    fn new(creation_ctx: &eframe::CreationContext<'_>) -> Self {
        setup_chinese_fonts(&creation_ctx.egui_ctx);
        configure_visuals(&creation_ctx.egui_ctx);
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to start tokio runtime"),
        );
        let deployment = load_deployment_config();
        let installation_id = load_or_create_installation_id();
        let system_summary = collect_system_summary();
        let integrity = compute_self_integrity();
        let monitor = ProctorMonitor::new(deployment.clone(), installation_id.clone(), integrity.clone());
        spawn_periodic_event_uploader(&runtime, monitor.clone());
        let logo_texture = load_logo_rgba().map(|(width, height, rgba)| {
            let color_img = egui::ColorImage::from_rgba_unmultiplied([width as usize, height as usize], &rgba);
            creation_ctx.egui_ctx.load_texture("app_logo", color_img, egui::TextureOptions::LINEAR)
        });
        let mut app = Self {
            runtime, monitor, system_summary, installation_id, integrity,
            server_url_input: deployment.server_url,
            ws_url_input: deployment.websocket_url,
            token_input: deployment.enrollment_token,
            expected_server_sha256_input: deployment.expected_server_sha256,
            config_source: deployment.source,
            show_server_cfg: false, username_input: String::new(), notice_checked: false,
            policy: None, stop_tx: None, ui_msg: Arc::new(Mutex::new(SharedUiMessages::default())),
            logo_texture,
        };
        app.trigger_fetch_policy();
        app
    }

    fn vm_blocked(&self) -> bool {
        let (vm_check, block_vm) = self
            .policy
            .as_ref()
            .map(|policy| (policy.features.vm_check, policy.features.block_suspected_vm))
            .unwrap_or((true, true));
        vm_check && block_vm && self.system_summary.vm.suspected
    }

    fn set_error_banner(&self, message: String) {
        let mut messages = self.ui_msg.lock().unwrap();
        messages.banner_err = Some(message);
        messages.banner_ok = None;
    }

    fn apply_config_inputs(&mut self) -> Result<DeploymentConfig, String> {
        let server_url = normalize_server_url(&self.server_url_input)?;
        let ws_url = if self.ws_url_input.trim().is_empty() {
            derive_ws_url(&server_url)?
        } else {
            normalize_ws_url(&self.ws_url_input)?
        };
        self.server_url_input = server_url.clone();
        self.ws_url_input = ws_url.clone();
        let deployment = DeploymentConfig {
            server_url,
            websocket_url: ws_url,
            enrollment_token: self.token_input.trim().chars().take(500).collect(),
            expected_server_sha256: self.expected_server_sha256_input.trim().to_ascii_lowercase(),
            source: self.config_source.clone(),
        };
        self.monitor.update_deployment(deployment.clone());
        Ok(deployment)
    }

    fn trigger_fetch_policy(&mut self) {
        if let Err(err) = self.apply_config_inputs() {
            self.set_error_banner(err);
            return;
        }
        {
            let mut messages = self.ui_msg.lock().unwrap();
            messages.busy = true;
            messages.banner_err = None;
        }
        let monitor = self.monitor.clone();
        let ui_msg = self.ui_msg.clone();
        self.runtime.spawn(async move {
            let fetch_result = monitor.fetch_policy().await;
            let mut messages = ui_msg.lock().unwrap();
            messages.busy = false;
            match fetch_result {
                Ok(policy) => {
                    messages.banner_ok = Some(format!(
                        "已接入监考服务端 · 平台 {} · 截图周期 {}s",
                        policy.exam_url, policy.screenshot_interval_seconds
                    ));
                    messages.banner_err = None;
                }
                Err(err) => {
                    messages.banner_err = Some(err);
                    messages.banner_ok = None;
                }
            }
        });
    }

    fn validate_start_inputs(&mut self) -> Option<String> {
        if self.vm_blocked() {
            self.set_error_banner(format!(
                "禁止在虚拟机内运行考生端！请在物理宿主机上运行：{}",
                self.system_summary.vm.reasons.join("；")
            ));
            return None;
        }
        if let Err(err) = self.apply_config_inputs() {
            self.set_error_banner(err);
            return None;
        }
        if !self.notice_checked {
            self.ui_msg.lock().unwrap().banner_err = Some("请先阅读并勾选“我已阅读并同意比赛监考须知”".to_string());
            return None;
        }
        let username = self.username_input.trim().to_string();
        if username.is_empty() {
            self.ui_msg.lock().unwrap().banner_err = Some("请先输入您的参赛账号 / 学号".to_string());
            return None;
        }
        Some(username)
    }

    fn trigger_start_exam(&mut self) {
        let Some(username) = self.validate_start_inputs() else { return };
        {
            let mut messages = self.ui_msg.lock().unwrap();
            messages.busy = true;
            messages.banner_err = None;
            messages.banner_ok = None;
        }
        let (stop_tx, stop_rx) = watch::channel(false);
        self.stop_tx = Some(stop_tx);
        let (burst_tx, burst_rx) = mpsc::unbounded_channel::<BurstTrigger>();
        self.monitor.set_burst_sender(Some(burst_tx));

        let monitor = self.monitor.clone();
        let summary = self.system_summary.clone();
        let ui_msg = self.ui_msg.clone();
        let runtime = self.runtime.clone();
        self.runtime.spawn(async move {
            match monitor.start_session(&username, &summary).await {
                Ok(remote) => {
                    {
                        let mut messages = ui_msg.lock().unwrap();
                        messages.busy = false;
                        messages.banner_ok = Some(format!(
                            "监考链路已激活（会话 {}），请保持本终端在后台运行。", remote.id
                        ));
                        messages.banner_err = None;
                    }
                    spawn_session_workers(&runtime, &monitor, burst_rx, stop_rx);
                }
                Err(err) => {
                    monitor.set_burst_sender(None);
                    let mut messages = ui_msg.lock().unwrap();
                    messages.busy = false;
                    messages.banner_err = Some(err);
                    messages.banner_ok = None;
                }
            }
        });
    }

    fn trigger_end_exam(&mut self) {
        if let Some(stop_sender) = self.stop_tx.take() {
            let _ = stop_sender.send(true);
        }
        self.monitor.set_burst_sender(None);
        {
            let mut messages = self.ui_msg.lock().unwrap();
            messages.busy = true;
            messages.banner_err = None;
        }
        let monitor = self.monitor.clone();
        let ui_msg = self.ui_msg.clone();
        self.runtime.spawn(async move {
            let end_result = monitor.end_exam("考生点击结束比赛").await;
            let mut messages = ui_msg.lock().unwrap();
            messages.busy = false;
            match end_result {
                Ok(()) => {
                    messages.banner_ok = Some("比赛已结束，监考数据已完整归档。".to_string());
                    messages.banner_err = None;
                }
                Err(err) => messages.banner_err = Some(err),
            }
        });
    }

    fn render_card<R>(ui: &mut egui::Ui, border: egui::Color32, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
        egui::Frame::new()
            .fill(COL_SURFACE)
            .stroke(egui::Stroke::new(1.0_f32, border))
            .corner_radius(egui::CornerRadius::same(12))
            .inner_margin(egui::Margin::same(16))
            .show(ui, add_contents)
            .inner
    }

    fn render_badge(ui: &mut egui::Ui, text: &str, fg: egui::Color32, bg: egui::Color32) {
        egui::Frame::new()
            .fill(bg)
            .stroke(egui::Stroke::new(1.0_f32, fg.gamma_multiply(0.35)))
            .corner_radius(egui::CornerRadius::same(99))
            .inner_margin(egui::Margin::symmetric(10, 4))
            .show(ui, |ui| {
                ui.colored_label(fg, egui::RichText::new(text).strong().size(12.0));
            });
    }

    fn render_metric_tile(ui: &mut egui::Ui, label: &str, value: &str, subtitle: &str, accent: egui::Color32) {
        egui::Frame::new()
            .fill(COL_SURFACE_ALT)
            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
            .corner_radius(egui::CornerRadius::same(10))
            .inner_margin(egui::Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_min_width(155.0);
                ui.label(egui::RichText::new(label).size(11.5).color(COL_MUTED));
                ui.add_space(2.0);
                ui.label(egui::RichText::new(value).strong().size(15.0).color(accent));
                if !subtitle.is_empty() {
                    ui.label(egui::RichText::new(subtitle).size(11.0).color(COL_MUTED));
                }
            });
    }

    fn render_banners(&self, ui: &mut egui::Ui, vm_blocked: bool, banner_ok: Option<String>, banner_err: Option<String>) {
        if vm_blocked {
            egui::Frame::new()
                .fill(COL_DANGER_BG)
                .stroke(egui::Stroke::new(1.5_f32, COL_DANGER))
                .corner_radius(egui::CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("⛔ 检测到虚拟机环境 — 禁止在虚拟机内运行考生端").strong().size(14.5).color(COL_DANGER));
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(format!(
                        "命中特征：{}。请将本监考客户端安装并运行在物理宿主机上（物理机内可正常打开 Kali / Ubuntu 等虚拟机解题）。",
                        self.system_summary.vm.reasons.join("；")
                    )).size(12.5).color(COL_TEXT));
                });
            ui.add_space(8.0);
        }
        if let Some(ok_msg) = banner_ok {
            Self::render_banner_box(ui, &ok_msg, COL_OK, COL_OK_BG, 0.5);
        }
        if let Some(err_msg) = banner_err {
            Self::render_banner_box(ui, &err_msg, COL_DANGER, COL_DANGER_BG, 0.6);
        }
    }

    fn render_banner_box(ui: &mut egui::Ui, text: &str, fg: egui::Color32, bg: egui::Color32, stroke_alpha: f32) {
        egui::Frame::new()
            .fill(bg)
            .stroke(egui::Stroke::new(1.0_f32, fg.gamma_multiply(stroke_alpha)))
            .corner_radius(egui::CornerRadius::same(9))
            .inner_margin(egui::Margin::symmetric(14, 9))
            .show(ui, |ui| {
                ui.colored_label(fg, egui::RichText::new(text).size(13.0));
            });
        ui.add_space(6.0);
    }

    fn render_telemetry_strip(&self, ui: &mut egui::Ui, snapshot: &MonitorSnapshot, vm_blocked: bool) {
        ui.columns(4, |cols| {
            let (status_value, status_subtitle, status_color) = if vm_blocked {
                ("环境受限", "虚拟机已拦截", COL_DANGER)
            } else if snapshot.running {
                ("监考中", "实时监控激活", COL_OK)
            } else if snapshot.ended {
                ("已结束", "会话已归档", COL_MUTED)
            } else {
                ("待机就绪", "等待启动", COL_CYAN)
            };
            Self::render_metric_tile(&mut cols[0], "运行状态", status_value, status_subtitle, status_color);

            let (stream_value, stream_subtitle, stream_color) = if snapshot.telemetry.ws_connected {
                ("在线推流", format!("看屏监考 {} 人", snapshot.telemetry.live_viewers), COL_OK)
            } else {
                ("离线", "未建立推流".to_string(), COL_MUTED)
            };
            Self::render_metric_tile(&mut cols[1], "推流链路", stream_value, &stream_subtitle, stream_color);

            let shot_subtitle = match snapshot.telemetry.last_shot_at {
                Some(ts) => format!("最近 {}", format_timestamp(ts)),
                None => format!("间隔 {}s", snapshot.telemetry.interval_secs),
            };
            Self::render_metric_tile(&mut cols[2], "已传截图", &format!("{} 张", snapshot.telemetry.shot_count), &shot_subtitle, COL_CYAN);

            let (checksum_value, checksum_color) = match snapshot.checksum_status.as_str() {
                "verified" => ("已通过", COL_OK),
                "mismatch" => ("校验异常", COL_DANGER),
                "unconfigured" => ("自动基准", COL_CYAN),
                _ => ("就绪", COL_CYAN),
            };
            Self::render_metric_tile(&mut cols[3], "完整性校验", checksum_value, &self.integrity.short_sha256(), checksum_color);
        });
    }

    fn render_server_config_panel(&mut self, ui: &mut egui::Ui, editable: bool) {
        egui::Frame::new()
            .fill(COL_SURFACE_ALT)
            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
            .corner_radius(egui::CornerRadius::same(9))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                egui::Grid::new("server_cfg_grid").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                    ui.label(egui::RichText::new("服务端 HTTP：").color(COL_MUTED));
                    ui.horizontal(|ui| {
                        ui.add_enabled(editable, egui::TextEdit::singleline(&mut self.server_url_input).desired_width(300.0));
                        let fetch_btn = egui::Button::new(egui::RichText::new("同步策略").color(COL_CYAN).strong())
                            .fill(COL_CYAN_BG)
                            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.55)));
                        if ui.add_enabled(editable, fetch_btn).clicked() {
                            self.trigger_fetch_policy();
                        }
                    });
                    ui.end_row();
                    ui.label(egui::RichText::new("推流 WebSocket：").color(COL_MUTED));
                    ui.add_enabled(editable, egui::TextEdit::singleline(&mut self.ws_url_input).desired_width(300.0));
                    ui.end_row();
                    ui.label(egui::RichText::new("接入令牌 (可选)：").color(COL_MUTED));
                    ui.add_enabled(editable, egui::TextEdit::singleline(&mut self.token_input).password(true).desired_width(300.0));
                    ui.end_row();
                    ui.label(egui::RichText::new("服务端校验和：").color(COL_MUTED));
                    ui.add_enabled(
                        editable,
                        egui::TextEdit::singleline(&mut self.expected_server_sha256_input)
                            .hint_text("可选 · 填入 64 位 SHA-256 校验服务端")
                            .desired_width(300.0),
                    );
                    ui.end_row();
                });
            });
        ui.add_space(10.0);
    }

    fn render_running_status_bar(ui: &mut egui::Ui, snapshot: &MonitorSnapshot) {
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(COL_INPUT_BG)
            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let fg_text = if snapshot.foreground_label.is_empty() { "监控中..." } else { &snapshot.foreground_label };
                    ui.label(
                        egui::RichText::new(format!(
                            "选手：{}   ·   会话：{}   ·   当前前台：{fg_text}",
                            snapshot.username, snapshot.remote_session_id
                        ))
                        .size(12.5)
                        .color(COL_MUTED),
                    );
                });
            });
    }

    fn render_exam_notice_box(&self, ui: &mut egui::Ui) {
        let notice = self.policy.as_ref().map(|policy| policy.exam_notice.as_str()).unwrap_or(DEFAULT_NOTICE);
        egui::Frame::new()
            .fill(COL_CYAN_BG.gamma_multiply(0.65))
            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.35)))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(11))
            .show(ui, |ui| {
                ui.label(egui::RichText::new("比赛监考须知").strong().size(12.5).color(COL_CYAN));
                ui.add_space(2.0);
                ui.label(egui::RichText::new(notice).size(12.5).color(COL_TEXT));
            });
    }

    fn render_candidate_and_notice(&mut self, ui: &mut egui::Ui, snapshot: &MonitorSnapshot, busy: bool, vm_blocked: bool) {
        egui::Grid::new("candidate_grid").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
            ui.label(egui::RichText::new("参赛账号 / 学号：").strong().color(COL_TEXT));
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !snapshot.running && !busy && !vm_blocked,
                    egui::TextEdit::singleline(&mut self.username_input)
                        .hint_text("请输入与比赛平台一致的账号 / 学号")
                        .desired_width(290.0),
                );
                if let Some(policy) = &self.policy {
                    let open_btn = egui::Button::new(egui::RichText::new("打开比赛平台 ↗").color(COL_CYAN).strong())
                        .fill(COL_CYAN_BG)
                        .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.5)));
                    if ui.add(open_btn).clicked()
                        && let Err(err) = platform::open_url_in_browser(&policy.exam_url)
                    {
                        self.ui_msg.lock().unwrap().banner_err = Some(err);
                    }
                }
            });
            ui.end_row();
        });
        ui.add_space(10.0);
        self.render_exam_notice_box(ui);
        ui.add_space(8.0);
        ui.add_enabled(
            !snapshot.running && !vm_blocked,
            egui::Checkbox::new(
                &mut self.notice_checked,
                "我已阅读并同意比赛监考须知，允许整屏实时采集、二进制完整性校验、AI 检测与防隐身反制",
            ),
        );
    }

    fn render_exam_action_buttons(&mut self, ui: &mut egui::Ui, running: bool, busy: bool, vm_blocked: bool) {
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if !running {
                let start_btn = egui::Button::new(egui::RichText::new("启动实时监考").color(egui::Color32::WHITE).strong().size(14.5))
                    .fill(if vm_blocked { COL_SLATE_BG } else { COL_PRIMARY })
                    .stroke(egui::Stroke::new(1.0_f32, if vm_blocked { COL_BORDER } else { COL_CYAN }))
                    .corner_radius(egui::CornerRadius::same(9))
                    .min_size(egui::vec2(168.0, 40.0));
                if ui.add_enabled(!busy && !vm_blocked, start_btn).clicked() {
                    self.trigger_start_exam();
                }
            } else {
                let end_btn = egui::Button::new(egui::RichText::new("结束比赛并退出监考").color(egui::Color32::WHITE).strong().size(14.5))
                    .fill(COL_DANGER_BTN)
                    .corner_radius(egui::CornerRadius::same(9))
                    .min_size(egui::vec2(182.0, 40.0));
                if ui.add_enabled(!busy, end_btn).clicked() {
                    self.trigger_end_exam();
                }
            }
        });
    }

    fn render_control_console(&mut self, ui: &mut egui::Ui, snapshot: &MonitorSnapshot, busy: bool, vm_blocked: bool) {
        let card_border = if snapshot.running { COL_BORDER_GLOW.gamma_multiply(0.65) } else { COL_BORDER };
        Self::render_card(ui, card_border, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("参赛认证与监考控制").strong().size(15.5).color(COL_TEXT));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let toggle_text = if self.show_server_cfg { "收起连接设置 ▲" } else { "连接设置 ▾" };
                    let toggle_btn = egui::Button::new(egui::RichText::new(toggle_text).size(12.0).color(COL_CYAN))
                        .fill(COL_CYAN_BG)
                        .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.5)));
                    if ui.add(toggle_btn).clicked() {
                        self.show_server_cfg = !self.show_server_cfg;
                    }
                });
            });
            if snapshot.running {
                Self::render_running_status_bar(ui, snapshot);
            }
            if !snapshot.telemetry.last_error.is_empty() {
                ui.add_space(6.0);
                ui.colored_label(COL_WARN, egui::RichText::new(format!("链路提示：{}", snapshot.telemetry.last_error)).size(12.5));
            }
            ui.add_space(8.0);
            if self.show_server_cfg || self.policy.is_none() {
                self.render_server_config_panel(ui, !snapshot.running && !busy);
            }
            self.render_candidate_and_notice(ui, snapshot, busy, vm_blocked);
            self.render_exam_action_buttons(ui, snapshot.running, busy, vm_blocked);
        });
    }

    fn render_environment_card(&self, ui: &mut egui::Ui, ctx: &egui::Context, snapshot: &MonitorSnapshot) {
        Self::render_card(ui, COL_BORDER, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("终端环境与二进制完整性").strong().size(14.5).color(COL_TEXT));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.system_summary.vm.suspected {
                        Self::render_badge(ui, "⛔ 疑似虚拟机", COL_DANGER, COL_DANGER_BG);
                    } else {
                        Self::render_badge(ui, "✓ 物理宿主机", COL_OK, COL_OK_BG);
                    }
                });
            });
            ui.add_space(6.0);
            self.render_environment_grid(ui, ctx, snapshot);
        });
    }

    fn render_environment_grid(&self, ui: &mut egui::Ui, ctx: &egui::Context, snapshot: &MonitorSnapshot) {
        let displays_desc = format_displays_description(&self.system_summary.displays);
        let gpu_label = if self.system_summary.gpu.renderer.is_empty() { "未知显卡" } else { &self.system_summary.gpu.renderer };
        egui::Grid::new("hw_grid").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
            ui.label(egui::RichText::new("硬件规格：").size(12.5).color(COL_MUTED));
            ui.label(egui::RichText::new(format!(
                "{} ({}核)  ·  {} GiB  ·  {gpu_label}",
                self.system_summary.cpu.model_name, self.system_summary.cpu.num_of_processors, self.system_summary.memory_gib
            )).size(12.5).color(COL_TEXT));
            ui.end_row();
            ui.label(egui::RichText::new("显示拓扑：").size(12.5).color(COL_MUTED));
            ui.label(egui::RichText::new(displays_desc).size(12.5).color(COL_TEXT));
            ui.end_row();
            ui.label(egui::RichText::new("客户端 SHA-256：").size(12.5).color(COL_MUTED));
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(&self.integrity.sha256).monospace().size(11.5).color(COL_CYAN));
                if ui.small_button("复制").clicked() {
                    ctx.copy_text(self.integrity.sha256.clone());
                    self.ui_msg.lock().unwrap().banner_ok = Some("已复制客户端完整 SHA-256 校验和".to_string());
                }
            });
            ui.end_row();
            if !snapshot.server_sha256.is_empty() {
                ui.label(egui::RichText::new("服务端 SHA-256：").size(12.5).color(COL_MUTED));
                ui.label(egui::RichText::new(&snapshot.server_sha256).monospace().size(11.5).color(COL_OK));
                ui.end_row();
            }
            ui.label(egui::RichText::new("终端标识：").size(12.5).color(COL_MUTED));
            ui.label(egui::RichText::new(format!(
                "{}  ·  {}  ·  配置源 {}", self.installation_id, self.integrity.platform(), self.config_source
            )).size(12.0).color(COL_MUTED));
            ui.end_row();
        });
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.policy = self.monitor.get_policy();
        let snapshot = self.monitor.snapshot();
        let vm_blocked = self.vm_blocked();
        let (banner_ok, banner_err, busy) = {
            let messages = self.ui_msg.lock().unwrap();
            (messages.banner_ok.clone(), messages.banner_err.clone(), messages.busy)
        };
        self.render_banners(ui, vm_blocked, banner_ok, banner_err);
        self.render_telemetry_strip(ui, &snapshot, vm_blocked);
        ui.add_space(10.0);
        self.render_control_console(ui, &snapshot, busy, vm_blocked);
        ui.add_space(10.0);
        self.render_environment_card(ui, ctx, &snapshot);
    }

    fn render_top_bar(&self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::new()
                    .fill(COL_SURFACE)
                    .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
                    .inner_margin(egui::Margin::symmetric(18, 11)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(logo_texture) = &self.logo_texture {
                        ui.image((logo_texture.id(), egui::vec2(34.0, 34.0)));
                        ui.add_space(6.0);
                    }
                    ui.vertical(|ui| {
                        ui.label(egui::RichText::new("浙江经济职业技术学院").strong().size(15.5).color(COL_TEXT));
                        ui.label(egui::RichText::new("经院杯 CTF 实时监考终端  ·  v1.5.0").size(11.5).color(COL_CYAN));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.vm_blocked() {
                            Self::render_badge(ui, "⛔ 虚拟机拦截", COL_DANGER, COL_DANGER_BG);
                        } else if self.monitor.is_running() {
                            Self::render_badge(ui, "● 实时监考中", COL_OK, COL_OK_BG);
                        } else {
                            Self::render_badge(ui, "● 待机就绪", COL_CYAN, COL_CYAN_BG);
                        }
                    });
                });
            });
    }
}

impl eframe::App for ExamClientApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(400));
        self.render_top_bar(ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(COL_BG).inner_margin(egui::Margin::symmetric(18, 14)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    self.render_dashboard(ui, ctx);
                });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(stop_sender) = self.stop_tx.take() {
            let _ = stop_sender.send(true);
        }
        if self.monitor.is_running() {
            let monitor = self.monitor.clone();
            self.runtime.block_on(async {
                let _ = tokio::time::timeout(Duration::from_secs(3), monitor.end_exam("考生关闭客户端")).await;
            });
        }
    }
}

fn main() -> eframe::Result<()> {
    if std::env::args().any(|arg| arg == "--print-sha256" || arg == "--sha256") {
        let info = compute_self_integrity();
        println!("{}  {}", info.sha256, info.exe_name);
        return Ok(());
    }
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("浙江经济职业技术学院 · 经院杯 CTF 监考终端")
        .with_inner_size([840.0, 610.0])
        .with_min_inner_size([700.0, 500.0]);
    if let Some((width, height, rgba)) = load_logo_rgba() {
        viewport = viewport.with_icon(Arc::new(egui::IconData { rgba, width, height }));
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native(
        "ZJTIE Exam Proctor Client (Rust)",
        options,
        Box::new(|creation_ctx| Ok(Box::new(ExamClientApp::new(creation_ctx)))),
    )
}

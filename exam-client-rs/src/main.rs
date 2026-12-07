#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai_detect;
mod capture;
mod config;
mod core;
mod device;
mod integrity;
mod monitor;
mod win32_monitor;
mod ws_client;

use chrono::{Local, TimeZone};
use config::{derive_ws_url, load_deployment_config, DeploymentConfig};
use core::{normalize_server_url, normalize_ws_url, RemotePolicy, DEFAULT_NOTICE};
use device::{collect_system_summary, load_or_create_installation_id, SystemSummary};
use eframe::egui;
use integrity::{compute_self_integrity, BinaryIntegrity};
use monitor::{BurstTrigger, ProctorMonitor};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

const LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");

// Cyber-Academic Dark Tech Palette
const COL_BG: egui::Color32 = egui::Color32::from_rgb(9, 14, 26); // #090E1A deep obsidian navy
const COL_SURFACE: egui::Color32 = egui::Color32::from_rgb(17, 24, 39); // #111827 elevated panel
const COL_SURFACE_ALT: egui::Color32 = egui::Color32::from_rgb(22, 32, 51); // #162033 sub-panel
const COL_INPUT_BG: egui::Color32 = egui::Color32::from_rgb(12, 19, 34); // #0C1322 input fill
const COL_BORDER: egui::Color32 = egui::Color32::from_rgb(35, 49, 74); // #23314A tech hairline
const COL_BORDER_GLOW: egui::Color32 = egui::Color32::from_rgb(14, 165, 233); // #0EA5E9 cyan highlight
const COL_PRIMARY: egui::Color32 = egui::Color32::from_rgb(37, 99, 235); // #2563EB electric cobalt
const COL_CYAN: egui::Color32 = egui::Color32::from_rgb(56, 189, 248); // #38BDF8 cyber cyan
const COL_CYAN_BG: egui::Color32 = egui::Color32::from_rgb(12, 36, 59);
const COL_TEXT: egui::Color32 = egui::Color32::from_rgb(241, 245, 249); // #F1F5F9
const COL_MUTED: egui::Color32 = egui::Color32::from_rgb(148, 163, 184); // #94A3B8
const COL_OK: egui::Color32 = egui::Color32::from_rgb(52, 211, 153); // #34D399 emerald
const COL_OK_BG: egui::Color32 = egui::Color32::from_rgb(6, 46, 37);
const COL_WARN: egui::Color32 = egui::Color32::from_rgb(251, 191, 36); // #FBBF24 amber
const COL_DANGER: egui::Color32 = egui::Color32::from_rgb(248, 113, 113); // #F87171 crimson
const COL_DANGER_BTN: egui::Color32 = egui::Color32::from_rgb(220, 38, 38);
const COL_DANGER_BG: egui::Color32 = egui::Color32::from_rgb(56, 17, 24);
const COL_SLATE_BG: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);

#[derive(Default)]
struct SharedUiMessages {
    banner_ok: Option<String>,
    banner_err: Option<String>,
    busy: bool,
}

struct ExamClientApp {
    rt: Arc<tokio::runtime::Runtime>,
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
    logo_tex: Option<egui::TextureHandle>,
}

fn load_logo_rgba() -> Option<(u32, u32, Vec<u8>)> {
    let img = image::load_from_memory(LOGO_PNG).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some((w, h, img.into_raw()))
}

fn format_ts(ms: i64) -> String {
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

fn setup_chinese_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    #[cfg(target_os = "macos")]
    let candidates = [
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
    ];
    #[cfg(target_os = "linux")]
    let candidates = [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    ];
    #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "zh_cn".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "zh_cn".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("zh_cn".to_owned());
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

impl ExamClientApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_chinese_fonts(&cc.egui_ctx);
        configure_visuals(&cc.egui_ctx);

        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to start tokio runtime"),
        );

        let deployment = load_deployment_config();
        let installation_id = load_or_create_installation_id();
        let system_summary = collect_system_summary();
        let integrity = compute_self_integrity();
        let monitor = ProctorMonitor::new(
            deployment.clone(),
            installation_id.clone(),
            integrity.clone(),
        );
        let ui_msg = Arc::new(Mutex::new(SharedUiMessages::default()));

        // Background periodic event uploader (every 4s)
        let upload_monitor = monitor.clone();
        rt.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(4));
            loop {
                ticker.tick().await;
                if upload_monitor.is_running() {
                    let _ = upload_monitor.flush_events().await;
                }
            }
        });

        let logo_tex = load_logo_rgba().map(|(w, h, rgba)| {
            let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
            cc.egui_ctx
                .load_texture("app_logo", img, egui::TextureOptions::LINEAR)
        });

        let mut app = Self {
            rt,
            monitor,
            system_summary,
            installation_id,
            integrity,
            server_url_input: deployment.server_url,
            ws_url_input: deployment.websocket_url,
            token_input: deployment.enrollment_token,
            expected_server_sha256_input: deployment.expected_server_sha256,
            config_source: deployment.source,
            show_server_cfg: false,
            username_input: String::new(),
            notice_checked: false,
            policy: None,
            stop_tx: None,
            ui_msg,
            logo_tex,
        };

        app.trigger_fetch_policy();
        app
    }

    fn vm_blocked(&self) -> bool {
        let (vm_check, block_vm) = self
            .policy
            .as_ref()
            .map(|p| (p.features.vm_check, p.features.block_suspected_vm))
            .unwrap_or((true, true));
        vm_check && block_vm && self.system_summary.vm.suspected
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
        let dep = DeploymentConfig {
            server_url,
            websocket_url: ws_url,
            enrollment_token: self.token_input.trim().chars().take(500).collect(),
            expected_server_sha256: self.expected_server_sha256_input.trim().to_ascii_lowercase(),
            source: self.config_source.clone(),
            external_config_path: config::get_external_config_path(),
        };
        self.monitor.update_deployment(dep.clone());
        Ok(dep)
    }

    fn trigger_fetch_policy(&mut self) {
        if let Err(e) = self.apply_config_inputs() {
            let mut m = self.ui_msg.lock().unwrap();
            m.banner_err = Some(e);
            m.banner_ok = None;
            return;
        }
        {
            let mut m = self.ui_msg.lock().unwrap();
            m.busy = true;
            m.banner_err = None;
        }
        let monitor = self.monitor.clone();
        let ui_msg = self.ui_msg.clone();
        self.rt.spawn(async move {
            let res = monitor.fetch_policy().await;
            let mut m = ui_msg.lock().unwrap();
            m.busy = false;
            match res {
                Ok(p) => {
                    m.banner_ok = Some(format!(
                        "已接入监考服务端 · 平台 {} · 截图周期 {}s",
                        p.exam_url, p.screenshot_interval_seconds
                    ));
                    m.banner_err = None;
                }
                Err(e) => {
                    m.banner_err = Some(e);
                    m.banner_ok = None;
                }
            }
        });
    }

    fn trigger_start_exam(&mut self) {
        if self.vm_blocked() {
            let mut m = self.ui_msg.lock().unwrap();
            m.banner_err = Some(format!(
                "禁止在虚拟机内运行考生端！请在物理宿主机上运行：{}",
                self.system_summary.vm.reasons.join("；")
            ));
            m.banner_ok = None;
            return;
        }
        if let Err(e) = self.apply_config_inputs() {
            let mut m = self.ui_msg.lock().unwrap();
            m.banner_err = Some(e);
            m.banner_ok = None;
            return;
        }
        if !self.notice_checked {
            let mut m = self.ui_msg.lock().unwrap();
            m.banner_err = Some("请先阅读并勾选“我已阅读并同意比赛监考须知”".to_string());
            return;
        }
        let username = self.username_input.trim().to_string();
        if username.is_empty() {
            let mut m = self.ui_msg.lock().unwrap();
            m.banner_err = Some("请先输入您的参赛账号 / 学号".to_string());
            return;
        }

        {
            let mut m = self.ui_msg.lock().unwrap();
            m.busy = true;
            m.banner_err = None;
            m.banner_ok = None;
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        self.stop_tx = Some(stop_tx);
        let (burst_tx, burst_rx) = mpsc::unbounded_channel::<BurstTrigger>();
        self.monitor.set_burst_sender(Some(burst_tx));

        let monitor = self.monitor.clone();
        let summary = self.system_summary.clone();
        let ui_msg = self.ui_msg.clone();
        let rt = self.rt.clone();

        self.rt.spawn(async move {
            match monitor.start_session(&username, &summary).await {
                Ok(remote) => {
                    {
                        let mut m = ui_msg.lock().unwrap();
                        m.busy = false;
                        m.banner_ok = Some(format!(
                            "监考链路已激活（会话 {}），请保持本终端在后台运行。",
                            remote.id
                        ));
                        m.banner_err = None;
                    }

                    // 1. WS publisher loop
                    let ws_monitor = monitor.clone();
                    let ws_stop = stop_rx.clone();
                    rt.spawn(async move {
                        ws_client::run_publisher_loop(ws_monitor, burst_rx, ws_stop).await;
                    });

                    // 2. AI traffic + stealth countermeasure loop
                    let (ai_enabled, switch_detect_enabled) = monitor
                        .get_policy()
                        .map(|p| (p.features.ai_detect, p.features.screen_switch_detect))
                        .unwrap_or((true, false));
                    if ai_enabled {
                        let ai_monitor = monitor.clone();
                        let ai_stop = stop_rx.clone();
                        rt.spawn(async move {
                            ai_detect::run_ai_traffic_loop(ai_monitor, ai_stop).await;
                        });
                    }

                    // 3. Foreground window observer (AI & stealth windows; switch events off by default in CTF)
                    let fg_monitor = monitor.clone();
                    let mut fg_stop = stop_rx;
                    rt.spawn(async move {
                        let mut ticker = tokio::time::interval(Duration::from_millis(300));
                        let mut saw_browser = false;
                        let mut in_browser = false;
                        let mut last_hwnd: usize = 0;
                        let mut last_title = String::new();
                        let mut last_ai_tool: Option<&'static str> = None;
                        let mut last_ai_at = Instant::now() - Duration::from_secs(120);

                        loop {
                            tokio::select! {
                                _ = fg_stop.changed() => break,
                                _ = ticker.tick() => {
                                    if !fg_monitor.is_running() {
                                        break;
                                    }
                                    if let Some(info) = win32_monitor::get_foreground_window_info() {
                                        let label = if info.process_name.is_empty() {
                                            info.title.clone()
                                        } else if info.title.is_empty() {
                                            info.process_name.clone()
                                        } else {
                                            format!("{} — {}", info.process_name, info.title)
                                        };
                                        fg_monitor.set_foreground_label(label.clone());

                                        if ai_enabled && !info.is_self {
                                            if let Some(stealth_tool) =
                                                ai_detect::match_stealth_process(&info.process_name)
                                                    .or_else(|| ai_detect::match_stealth_title(&info.title))
                                            {
                                                if last_ai_tool != Some(stealth_tool)
                                                    || last_ai_at.elapsed() >= Duration::from_secs(60)
                                                {
                                                    if fg_monitor.record_ai_detection(
                                                        "stealth_window",
                                                        &format!("前台窗口命中窗口隐藏/防截屏工具 {stealth_tool}：{label}"),
                                                        true,
                                                    ) {
                                                        let m = fg_monitor.clone();
                                                        tokio::spawn(async move {
                                                            let _ = m.flush_events_now().await;
                                                        });
                                                    }
                                                    last_ai_tool = Some(stealth_tool);
                                                    last_ai_at = Instant::now();
                                                }
                                            } else if let Some(tool) =
                                                ai_detect::match_ai_window(&info.process_name, &info.title)
                                            {
                                                if last_ai_tool != Some(tool)
                                                    || last_ai_at.elapsed() >= Duration::from_secs(60)
                                                {
                                                    if fg_monitor.record_ai_detection(
                                                        "ai_window",
                                                        &format!("前台窗口为 AI 工具 {tool}：{label}"),
                                                        true,
                                                    ) {
                                                        let m = fg_monitor.clone();
                                                        tokio::spawn(async move {
                                                            let _ = m.flush_events_now().await;
                                                        });
                                                    }
                                                    last_ai_tool = Some(tool);
                                                    last_ai_at = Instant::now();
                                                }
                                            } else {
                                                last_ai_tool = None;
                                            }
                                        }

                                        if switch_detect_enabled {
                                            if info.is_browser {
                                                if !saw_browser {
                                                    saw_browser = true;
                                                    in_browser = true;
                                                    fg_monitor.record_event(
                                                        "page_focus",
                                                        &format!("检测到考试浏览器获得焦点：{label}"),
                                                    );
                                                } else if !in_browser {
                                                    in_browser = true;
                                                    fg_monitor.record_event(
                                                        "window_back",
                                                        &format!("返回考试浏览器：{label}"),
                                                    );
                                                } else if info.hwnd != last_hwnd && last_hwnd != 0 {
                                                    fg_monitor.record_event(
                                                        "window_away",
                                                        &format!("切换到其他浏览器窗口：{label}"),
                                                    );
                                                } else if !last_title.is_empty()
                                                    && !info.title.is_empty()
                                                    && info.title != last_title
                                                {
                                                    fg_monitor.record_event(
                                                        "navigation",
                                                        &format!("浏览器页面标题变更：{}", info.title),
                                                    );
                                                }
                                                last_hwnd = info.hwnd;
                                                last_title = info.title;
                                            } else if !info.is_self && saw_browser && in_browser {
                                                in_browser = false;
                                                fg_monitor.record_event(
                                                    "window_away",
                                                    &format!("离开考试浏览器，切换到：{label}"),
                                                );
                                                last_hwnd = info.hwnd;
                                                last_title = info.title;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    monitor.set_burst_sender(None);
                    let mut m = ui_msg.lock().unwrap();
                    m.busy = false;
                    m.banner_err = Some(e);
                    m.banner_ok = None;
                }
            }
        });
    }

    fn trigger_end_exam(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        self.monitor.set_burst_sender(None);
        {
            let mut m = self.ui_msg.lock().unwrap();
            m.busy = true;
            m.banner_err = None;
        }
        let monitor = self.monitor.clone();
        let ui_msg = self.ui_msg.clone();
        self.rt.spawn(async move {
            let res = monitor.end_exam("考生点击结束比赛").await;
            let mut m = ui_msg.lock().unwrap();
            m.busy = false;
            match res {
                Ok(()) => {
                    m.banner_ok = Some("比赛已结束，监考数据已完整归档。".to_string());
                    m.banner_err = None;
                }
                Err(e) => {
                    m.banner_err = Some(e);
                }
            }
        });
    }

    fn render_card<R>(
        ui: &mut egui::Ui,
        border: egui::Color32,
        add_contents: impl FnOnce(&mut egui::Ui) -> R,
    ) -> R {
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

    fn render_metric_tile(
        ui: &mut egui::Ui,
        label: &str,
        value: &str,
        sub: &str,
        accent: egui::Color32,
    ) {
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
                if !sub.is_empty() {
                    ui.label(egui::RichText::new(sub).size(11.0).color(COL_MUTED));
                }
            });
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.policy = self.monitor.get_policy();
        let snap = self.monitor.snapshot();
        let vm_blocked = self.vm_blocked();
        let (banner_ok, banner_err, busy) = {
            let m = self.ui_msg.lock().unwrap();
            (m.banner_ok.clone(), m.banner_err.clone(), m.busy)
        };

        // Hard VM Block Alert Banner
        if vm_blocked {
            egui::Frame::new()
                .fill(COL_DANGER_BG)
                .stroke(egui::Stroke::new(1.5_f32, COL_DANGER))
                .corner_radius(egui::CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new("⛔ 检测到虚拟机环境 — 禁止在虚拟机内运行考生端")
                            .strong()
                            .size(14.5)
                            .color(COL_DANGER),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "命中特征：{}。请将本监考客户端安装并运行在物理宿主机上（物理机内可正常打开 Kali / Ubuntu 等虚拟机解题）。",
                            self.system_summary.vm.reasons.join("；")
                        ))
                        .size(12.5)
                        .color(COL_TEXT),
                    );
                });
            ui.add_space(8.0);
        }

        if let Some(ok) = banner_ok {
            egui::Frame::new()
                .fill(COL_OK_BG)
                .stroke(egui::Stroke::new(1.0_f32, COL_OK.gamma_multiply(0.5)))
                .corner_radius(egui::CornerRadius::same(9))
                .inner_margin(egui::Margin::symmetric(14, 9))
                .show(ui, |ui| {
                    ui.colored_label(COL_OK, egui::RichText::new(ok).size(13.0));
                });
            ui.add_space(6.0);
        }
        if let Some(err) = banner_err {
            egui::Frame::new()
                .fill(COL_DANGER_BG)
                .stroke(egui::Stroke::new(1.0_f32, COL_DANGER.gamma_multiply(0.6)))
                .corner_radius(egui::CornerRadius::same(9))
                .inner_margin(egui::Margin::symmetric(14, 9))
                .show(ui, |ui| {
                    ui.colored_label(COL_DANGER, egui::RichText::new(err).size(13.0));
                });
            ui.add_space(6.0);
        }

        // 1. Sleek 4-Tile Telemetry Strip
        ui.columns(4, |cols| {
            let (st_val, st_sub, st_col) = if vm_blocked {
                ("环境受限", "虚拟机已拦截", COL_DANGER)
            } else if snap.running {
                ("监考中", "实时监控激活", COL_OK)
            } else if snap.ended {
                ("已结束", "会话已归档", COL_MUTED)
            } else {
                ("待机就绪", "等待启动", COL_CYAN)
            };
            Self::render_metric_tile(&mut cols[0], "运行状态", st_val, st_sub, st_col);

            let (ws_val, ws_sub, ws_col) = if snap.telemetry.ws_connected {
                (
                    "在线推流",
                    format!("看屏监考 {} 人", snap.telemetry.live_viewers),
                    COL_OK,
                )
            } else {
                ("离线", "未建立推流".to_string(), COL_MUTED)
            };
            Self::render_metric_tile(&mut cols[1], "推流链路", ws_val, &ws_sub, ws_col);

            let shot_sub = match snap.telemetry.last_shot_at {
                Some(ts) => format!("最近 {}", format_ts(ts)),
                None => format!("间隔 {}s", snap.telemetry.interval_secs),
            };
            Self::render_metric_tile(
                &mut cols[2],
                "已传截图",
                &format!("{} 张", snap.telemetry.shot_count),
                &shot_sub,
                COL_CYAN,
            );

            let (chk_val, chk_col) = match snap.checksum_status.as_str() {
                "verified" => ("已通过", COL_OK),
                "mismatch" => ("校验异常", COL_DANGER),
                "unconfigured" => ("自动基准", COL_CYAN),
                _ => ("就绪", COL_CYAN),
            };
            Self::render_metric_tile(
                &mut cols[3],
                "完整性校验",
                chk_val,
                &self.integrity.short_sha256(),
                chk_col,
            );
        });

        ui.add_space(10.0);

        // 2. Primary Control Console Card
        let card_border = if snap.running {
            COL_BORDER_GLOW.gamma_multiply(0.65)
        } else {
            COL_BORDER
        };
        Self::render_card(ui, card_border, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("参赛认证与监考控制")
                        .strong()
                        .size(15.5)
                        .color(COL_TEXT),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let toggle_text = if self.show_server_cfg {
                        "收起连接设置 ▲"
                    } else {
                        "连接设置 ▾"
                    };
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new(toggle_text).size(12.0).color(COL_CYAN),
                            )
                            .fill(COL_CYAN_BG)
                            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.5))),
                        )
                        .clicked()
                    {
                        self.show_server_cfg = !self.show_server_cfg;
                    }
                });
            });

            if snap.running {
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(COL_INPUT_BG)
                    .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "选手：{}   ·   会话：{}   ·   当前前台：{}",
                                    snap.username,
                                    snap.remote_session_id,
                                    if snap.foreground_label.is_empty() {
                                        "监控中..."
                                    } else {
                                        &snap.foreground_label
                                    }
                                ))
                                .size(12.5)
                                .color(COL_MUTED),
                            );
                        });
                    });
            }

            if !snap.telemetry.last_error.is_empty() {
                ui.add_space(6.0);
                ui.colored_label(
                    COL_WARN,
                    egui::RichText::new(format!("链路提示：{}", snap.telemetry.last_error)).size(12.5),
                );
            }

            ui.add_space(8.0);

            if self.show_server_cfg || self.policy.is_none() {
                egui::Frame::new()
                    .fill(COL_SURFACE_ALT)
                    .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
                    .corner_radius(egui::CornerRadius::same(9))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        egui::Grid::new("server_cfg_grid")
                            .num_columns(2)
                            .spacing([14.0, 8.0])
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new("服务端 HTTP：").color(COL_MUTED));
                                ui.horizontal(|ui| {
                                    ui.add_enabled(
                                        !snap.running && !busy,
                                        egui::TextEdit::singleline(&mut self.server_url_input)
                                            .desired_width(300.0),
                                    );
                                    let fetch_btn = egui::Button::new(
                                        egui::RichText::new("同步策略").color(COL_CYAN).strong(),
                                    )
                                    .fill(COL_CYAN_BG)
                                    .stroke(egui::Stroke::new(
                                        1.0_f32,
                                        COL_BORDER_GLOW.gamma_multiply(0.55),
                                    ));
                                    if ui.add_enabled(!snap.running && !busy, fetch_btn).clicked() {
                                        self.trigger_fetch_policy();
                                    }
                                });
                                ui.end_row();

                                ui.label(egui::RichText::new("推流 WebSocket：").color(COL_MUTED));
                                ui.add_enabled(
                                    !snap.running && !busy,
                                    egui::TextEdit::singleline(&mut self.ws_url_input)
                                        .desired_width(300.0),
                                );
                                ui.end_row();

                                ui.label(egui::RichText::new("接入令牌 (可选)：").color(COL_MUTED));
                                ui.add_enabled(
                                    !snap.running && !busy,
                                    egui::TextEdit::singleline(&mut self.token_input)
                                        .password(true)
                                        .desired_width(300.0),
                                );
                                ui.end_row();

                                ui.label(egui::RichText::new("服务端校验和：").color(COL_MUTED));
                                ui.add_enabled(
                                    !snap.running && !busy,
                                    egui::TextEdit::singleline(&mut self.expected_server_sha256_input)
                                        .hint_text("可选 · 填入 64 位 SHA-256 校验服务端")
                                        .desired_width(300.0),
                                );
                                ui.end_row();
                            });
                    });
                ui.add_space(10.0);
            }

            egui::Grid::new("candidate_grid")
                .num_columns(2)
                .spacing([14.0, 8.0])
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("参赛账号 / 学号：").strong().color(COL_TEXT));
                    ui.horizontal(|ui| {
                        ui.add_enabled(
                            !snap.running && !busy && !vm_blocked,
                            egui::TextEdit::singleline(&mut self.username_input)
                                .hint_text("请输入与比赛平台一致的账号 / 学号")
                                .desired_width(290.0),
                        );
                        if let Some(p) = &self.policy {
                            let open_btn = egui::Button::new(
                                egui::RichText::new("打开比赛平台 ↗").color(COL_CYAN).strong(),
                            )
                            .fill(COL_CYAN_BG)
                            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.5)));
                            if ui.add(open_btn).clicked() {
                                if let Err(e) = win32_monitor::open_url_in_browser(&p.exam_url) {
                                    self.ui_msg.lock().unwrap().banner_err = Some(e);
                                }
                            }
                        }
                    });
                    ui.end_row();
                });

            ui.add_space(10.0);
            let notice = self
                .policy
                .as_ref()
                .map(|p| p.exam_notice.as_str())
                .unwrap_or(DEFAULT_NOTICE);
            egui::Frame::new()
                .fill(COL_CYAN_BG.gamma_multiply(0.65))
                .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.35)))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::same(11))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new("比赛监考须知")
                            .strong()
                            .size(12.5)
                            .color(COL_CYAN),
                    );
                    ui.add_space(2.0);
                    ui.label(egui::RichText::new(notice).size(12.5).color(COL_TEXT));
                });

            ui.add_space(8.0);
            ui.add_enabled(
                !snap.running && !vm_blocked,
                egui::Checkbox::new(
                    &mut self.notice_checked,
                    "我已阅读并同意比赛监考须知，允许整屏实时采集、二进制完整性校验、AI 检测与防隐身反制",
                ),
            );

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if !snap.running {
                    let start_btn = egui::Button::new(
                        egui::RichText::new("启动实时监考")
                            .color(egui::Color32::WHITE)
                            .strong()
                            .size(14.5),
                    )
                    .fill(if vm_blocked { COL_SLATE_BG } else { COL_PRIMARY })
                    .stroke(egui::Stroke::new(
                        1.0_f32,
                        if vm_blocked { COL_BORDER } else { COL_CYAN },
                    ))
                    .corner_radius(egui::CornerRadius::same(9))
                    .min_size(egui::vec2(168.0, 40.0));

                    if ui.add_enabled(!busy && !vm_blocked, start_btn).clicked() {
                        self.trigger_start_exam();
                    }
                } else {
                    let end_btn = egui::Button::new(
                        egui::RichText::new("结束比赛并退出监考")
                            .color(egui::Color32::WHITE)
                            .strong()
                            .size(14.5),
                    )
                    .fill(COL_DANGER_BTN)
                    .corner_radius(egui::CornerRadius::same(9))
                    .min_size(egui::vec2(182.0, 40.0));

                    if ui.add_enabled(!busy, end_btn).clicked() {
                        self.trigger_end_exam();
                    }
                }
            });
        });

        ui.add_space(10.0);

        // 3. Compact Environment & Binary Integrity Card
        Self::render_card(ui, COL_BORDER, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("终端环境与二进制完整性")
                        .strong()
                        .size(14.5)
                        .color(COL_TEXT),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.system_summary.vm.suspected {
                        Self::render_badge(ui, "⛔ 疑似虚拟机", COL_DANGER, COL_DANGER_BG);
                    } else {
                        Self::render_badge(ui, "✓ 物理宿主机", COL_OK, COL_OK_BG);
                    }
                });
            });
            ui.add_space(6.0);

            let displays_desc = if self.system_summary.displays.is_empty() {
                "未检测到显示器".to_string()
            } else {
                self.system_summary
                    .displays
                    .iter()
                    .map(|d| {
                        format!(
                            "{}×{}{}",
                            d.width,
                            d.height,
                            if d.is_primary { "(主)" } else { "" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("  /  ")
            };

            egui::Grid::new("hw_grid")
                .num_columns(2)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("硬件规格：").size(12.5).color(COL_MUTED));
                    ui.label(
                        egui::RichText::new(format!(
                            "{} ({}核)  ·  {} GiB  ·  {}",
                            self.system_summary.cpu.model_name,
                            self.system_summary.cpu.num_of_processors,
                            self.system_summary.memory_gib,
                            if self.system_summary.gpu.renderer.is_empty() {
                                "未知显卡"
                            } else {
                                &self.system_summary.gpu.renderer
                            }
                        ))
                        .size(12.5)
                        .color(COL_TEXT),
                    );
                    ui.end_row();

                    ui.label(egui::RichText::new("显示拓扑：").size(12.5).color(COL_MUTED));
                    ui.label(egui::RichText::new(displays_desc).size(12.5).color(COL_TEXT));
                    ui.end_row();

                    ui.label(egui::RichText::new("客户端 SHA-256：").size(12.5).color(COL_MUTED));
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(&self.integrity.sha256)
                                .monospace()
                                .size(11.5)
                                .color(COL_CYAN),
                        );
                        if ui.small_button("复制").clicked() {
                            ctx.copy_text(self.integrity.sha256.clone());
                            self.ui_msg.lock().unwrap().banner_ok =
                                Some("已复制客户端完整 SHA-256 校验和".to_string());
                        }
                    });
                    ui.end_row();

                    if !snap.server_sha256.is_empty() {
                        ui.label(egui::RichText::new("服务端 SHA-256：").size(12.5).color(COL_MUTED));
                        ui.label(
                            egui::RichText::new(&snap.server_sha256)
                                .monospace()
                                .size(11.5)
                                .color(COL_OK),
                        );
                        ui.end_row();
                    }

                    ui.label(egui::RichText::new("终端标识：").size(12.5).color(COL_MUTED));
                    ui.label(
                        egui::RichText::new(format!(
                            "{}  ·  {}  ·  配置源 {}",
                            self.installation_id,
                            self.integrity.platform(),
                            self.config_source
                        ))
                        .size(12.0)
                        .color(COL_MUTED),
                    );
                    ui.end_row();
                });
        });
    }
}

impl eframe::App for ExamClientApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(400));

        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::new()
                    .fill(COL_SURFACE)
                    .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
                    .inner_margin(egui::Margin::symmetric(18, 11)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(tex) = &self.logo_tex {
                        ui.image((tex.id(), egui::vec2(34.0, 34.0)));
                        ui.add_space(6.0);
                    }
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("浙江经济职业技术学院")
                                .strong()
                                .size(15.5)
                                .color(COL_TEXT),
                        );
                        ui.label(
                            egui::RichText::new("经院杯 CTF 实时监考终端  ·  v1.5.0")
                                .size(11.5)
                                .color(COL_CYAN),
                        );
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

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(COL_BG)
                    .inner_margin(egui::Margin::symmetric(18, 14)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    self.render_dashboard(ui, ctx);
                });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if self.monitor.is_running() {
            let monitor = self.monitor.clone();
            let _ = self.rt.block_on(async {
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    monitor.end_exam("考生关闭客户端"),
                )
                .await;
            });
        }
    }
}

fn main() -> eframe::Result<()> {
    if std::env::args().any(|a| a == "--print-sha256" || a == "--sha256") {
        let info = compute_self_integrity();
        println!("{}  {}", info.sha256, info.exe_name);
        return Ok(());
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("浙江经济职业技术学院 · 经院杯 CTF 监考终端")
        .with_inner_size([840.0, 610.0])
        .with_min_inner_size([700.0, 500.0]);

    if let Some((width, height, rgba)) = load_logo_rgba() {
        viewport = viewport.with_icon(Arc::new(egui::IconData {
            rgba,
            width,
            height,
        }));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "ZJTIE Exam Proctor Client (Rust)",
        options,
        Box::new(|cc| Ok(Box::new(ExamClientApp::new(cc)))),
    )
}

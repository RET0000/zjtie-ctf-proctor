#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai_detect;
mod capture;
mod config;
mod core;
mod device;
mod integrity;
mod monitor;
mod platform;
mod ui;
mod ws_client;

use config::{DeploymentConfig, derive_ws_url, load_deployment_config};
use core::{RemotePolicy, normalize_server_url, normalize_ws_url};
use device::{SystemSummary, collect_system_summary, load_or_create_installation_id};
use eframe::egui;
use integrity::{BinaryIntegrity, compute_self_integrity};
use monitor::{BurstTrigger, MonitorSnapshot, ProctorMonitor, ViolationWarning};
use platform::ForegroundWindowInfo;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

const LOGO_PNG: &[u8] = include_bytes!("../../assets/logo.png");

// A task owns the sender; only the GUI thread updates the visible message.
struct PendingAction {
    label: &'static str,
    result: tokio::sync::oneshot::Receiver<Result<String, String>>,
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
    policy: Option<Arc<RemotePolicy>>,
    stop_tx: Option<watch::Sender<bool>>,
    ctx: egui::Context,
    pending: Option<PendingAction>,
    banner: Option<Result<String, String>>,
    logo_texture: Option<egui::TextureHandle>,
    last_alerted_warning_id: Option<String>,
    window_pinned_on_top: bool,
}

fn load_logo_rgba() -> Option<(u32, u32, Vec<u8>)> {
    let image = image::load_from_memory(LOGO_PNG).ok()?.into_rgba8();
    let (width, height) = image.dimensions();
    Some((width, height, image.into_raw()))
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
            .map(|tool| {
                (
                    "stealth_window",
                    tool.clone(),
                    format!("前台窗口命中窗口隐藏/防截屏工具 {tool}：{label}"),
                )
            })
            .or_else(|| {
                rules.match_window(&info.process_name, &info.title).map(|tool| {
                    (
                        "ai_window",
                        tool.clone(),
                        format!("前台窗口命中 AI/远控工具 {tool}：{label}"),
                    )
                })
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
    warning_ack_rx: mpsc::UnboundedReceiver<String>,
    stop_rx: watch::Receiver<bool>,
) {
    let publisher_monitor = monitor.clone();
    let publisher_stop_rx = stop_rx.clone();
    runtime.spawn(async move {
        ws_client::run_publisher_loop(publisher_monitor, burst_rx, warning_ack_rx, publisher_stop_rx).await;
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

struct Startup {
    deployment: DeploymentConfig,
    installation_id: String,
    integrity: BinaryIntegrity,
    summary: SystemSummary,
}

impl Startup {
    fn prepare() -> Self {
        let deployment = load_deployment_config();
        let installation_id = load_or_create_installation_id();
        let integrity = compute_self_integrity();
        let summary = collect_system_summary();
        Self {
            deployment,
            installation_id,
            integrity,
            summary,
        }
    }
}

impl ExamClientApp {
    fn new(ctx: &egui::Context, data: Startup, logo_texture: Option<egui::TextureHandle>) -> Self {
        let Startup {
            deployment,
            installation_id,
            integrity,
            summary: system_summary,
        } = data;
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to start tokio runtime"),
        );
        let monitor = ProctorMonitor::new(deployment.clone(), installation_id.clone(), integrity.clone());
        spawn_periodic_event_uploader(&runtime, monitor.clone());
        let mut app = Self {
            runtime,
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
            ctx: ctx.clone(),
            pending: None,
            banner: None,
            logo_texture,
            last_alerted_warning_id: None,
            window_pinned_on_top: false,
        };
        app.trigger_fetch_policy();
        app
    }

    fn run_action(&mut self, label: &'static str, work: impl Future<Output = Result<String, String>> + Send + 'static) {
        debug_assert!(self.pending.is_none());
        let (sender, result) = tokio::sync::oneshot::channel();
        self.pending = Some(PendingAction { label, result });
        self.banner = None;
        let ctx = self.ctx.clone();
        self.runtime.spawn(async move {
            let outcome = work.await;
            let _ = sender.send(outcome);
            ctx.request_repaint();
        });
        self.ctx.request_repaint();
    }

    fn poll_action(&mut self) {
        use tokio::sync::oneshot::error::TryRecvError;
        let Some(task) = self.pending.as_mut() else { return };
        self.banner = Some(match task.result.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Closed) => Err("操作中断，请重试".into()),
        });
        self.pending = None;
    }

    fn vm_blocked(&self) -> bool {
        let (vm_check, block_vm) = self
            .policy
            .as_ref()
            .map(|policy| (policy.features.vm_check, policy.features.block_suspected_vm))
            .unwrap_or((true, true));
        vm_check && block_vm && self.system_summary.vm.suspected
    }

    fn set_error_banner(&mut self, message: String) {
        self.banner = Some(Err(message));
        self.ctx.request_repaint();
    }

    fn apply_config_inputs(&mut self) -> Result<(), String> {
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
        self.monitor.update_deployment(deployment);
        Ok(())
    }

    fn trigger_fetch_policy(&mut self) {
        if let Err(err) = self.apply_config_inputs() {
            self.set_error_banner(err);
            return;
        }
        self.notice_checked = false;
        let monitor = self.monitor.clone();
        self.run_action("正在同步比赛策略", async move {
            let policy = monitor.fetch_policy().await?;
            Ok(format!(
                "已连接监考服务器  ·  截图间隔 {} 秒",
                policy.screenshot_interval_seconds
            ))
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
        if self.monitor.get_policy().is_none() {
            self.trigger_fetch_policy();
            return None;
        }
        if !self.notice_checked {
            self.set_error_banner("请先阅读并同意比赛监考须知".into());
            return None;
        }
        let username = self.username_input.trim().to_string();
        if username.is_empty() {
            self.set_error_banner("请先输入参赛账号或学号".into());
            return None;
        }
        Some(username)
    }

    fn trigger_start_exam(&mut self) {
        let Some(username) = self.validate_start_inputs() else {
            return;
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        self.stop_tx = Some(stop_tx);
        let (burst_tx, burst_rx) = mpsc::unbounded_channel::<BurstTrigger>();
        self.monitor.set_burst_sender(Some(burst_tx));
        let (warning_ack_tx, warning_ack_rx) = mpsc::unbounded_channel::<String>();
        self.monitor.set_warning_ack_sender(Some(warning_ack_tx));
        self.last_alerted_warning_id = None;

        let monitor = self.monitor.clone();
        let summary = self.system_summary.clone();
        let runtime = self.runtime.clone();
        self.run_action("正在启动监考", async move {
            match monitor.start_session(&username, &summary).await {
                Ok(_) => {
                    spawn_session_workers(&runtime, &monitor, burst_rx, warning_ack_rx, stop_rx);
                    Ok("监考已启动，比赛期间请保持客户端运行。".into())
                }
                Err(err) => {
                    monitor.set_burst_sender(None);
                    monitor.set_warning_ack_sender(None);
                    Err(err)
                }
            }
        });
    }

    fn trigger_end_exam(&mut self) {
        if let Some(stop_sender) = self.stop_tx.take() {
            let _ = stop_sender.send(true);
        }
        self.monitor.set_burst_sender(None);
        self.monitor.set_warning_ack_sender(None);
        let monitor = self.monitor.clone();
        self.run_action("正在结束比赛", async move {
            monitor.end_exam("考生点击结束比赛").await?;
            Ok("比赛已结束，可以关闭客户端。".into())
        });
    }
}

// Let the native window and fonts initialize while the worker reads the
// executable and gathers device information. The GUI never waits on join().
struct ClientWindow {
    startup: std::sync::mpsc::Receiver<Startup>,
    logo: Option<egui::TextureHandle>,
    app: Option<ExamClientApp>,
}

impl eframe::App for ClientWindow {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.app.is_none() {
            match self.startup.try_recv() {
                Ok(data) => self.app = Some(ExamClientApp::new(ctx, data, self.logo.take())),
                Err(err) => {
                    ui::show_startup(ctx, err == std::sync::mpsc::TryRecvError::Disconnected);
                    return;
                }
            }
        }
        if let Some(app) = &mut self.app {
            app.poll_action();
            let snapshot = app.monitor.snapshot();
            app.policy = snapshot.policy.clone();
            if snapshot.running {
                ctx.request_repaint_after(Duration::from_millis(400));
            }
            app.draw(ctx, &snapshot);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let Some(app) = self.app.as_mut() else { return };
        if let Some(stop_sender) = app.stop_tx.take() {
            let _ = stop_sender.send(true);
        }
        if app.monitor.is_running() {
            let monitor = app.monitor.clone();
            app.runtime.block_on(async {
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
    let (tx, startup) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = tx.send(Startup::prepare());
    });
    let icon = load_logo_rgba().map(|(width, height, rgba)| Arc::new(egui::IconData { rgba, width, height }));
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("浙江经济职业技术学院 · 经院杯 CTF 监考终端")
        .with_inner_size([830.0, 620.0])
        .with_min_inner_size([700.0, 500.0]);
    if let Some(image) = &icon {
        viewport = viewport.with_icon(image.clone());
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "ZJTIE Exam Proctor Client (Rust)",
        options,
        Box::new(move |creation_ctx| {
            let ctx = &creation_ctx.egui_ctx;
            ui::configure_visuals(ctx);
            let logo = icon.map(|image| {
                let size = [image.width as usize, image.height as usize];
                let pixels = egui::ColorImage::from_rgba_unmultiplied(size, &image.rgba);
                ctx.load_texture("app_logo", pixels, egui::TextureOptions::LINEAR)
            });
            Ok(Box::new(ClientWindow {
                startup,
                logo,
                app: None,
            }))
        }),
    )
}

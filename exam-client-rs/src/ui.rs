use super::{ExamClientApp, MonitorSnapshot, ViolationWarning, device, platform};
use crate::core::DEFAULT_NOTICE;
use chrono::{Local, TimeZone};
use eframe::egui;
use std::sync::Arc;

const COL_BG: egui::Color32 = egui::Color32::from_rgb(12, 16, 25);
const COL_SURFACE: egui::Color32 = egui::Color32::from_rgb(21, 27, 40);
const COL_SURFACE_ALT: egui::Color32 = egui::Color32::from_rgb(30, 39, 57);
const COL_INPUT_BG: egui::Color32 = egui::Color32::from_rgb(15, 21, 33);
const COL_BORDER: egui::Color32 = egui::Color32::from_rgb(40, 51, 72);
const COL_BORDER_GLOW: egui::Color32 = egui::Color32::from_rgb(88, 124, 218);
const COL_PRIMARY: egui::Color32 = egui::Color32::from_rgb(73, 103, 236);
const COL_CYAN: egui::Color32 = egui::Color32::from_rgb(148, 179, 255);
const COL_CYAN_BG: egui::Color32 = egui::Color32::from_rgb(32, 51, 90);
const COL_TEXT: egui::Color32 = egui::Color32::from_rgb(242, 245, 252);
const COL_MUTED: egui::Color32 = egui::Color32::from_rgb(160, 175, 200);
const COL_OK: egui::Color32 = egui::Color32::from_rgb(83, 223, 181);
const COL_OK_BG: egui::Color32 = egui::Color32::from_rgb(16, 49, 47);
const COL_WARN: egui::Color32 = egui::Color32::from_rgb(255, 202, 114);
const COL_DANGER: egui::Color32 = egui::Color32::from_rgb(255, 135, 150);
const COL_DANGER_BTN: egui::Color32 = egui::Color32::from_rgb(190, 44, 70);
const COL_DANGER_BG: egui::Color32 = egui::Color32::from_rgb(56, 31, 43);

pub(super) fn show_startup(ctx: &egui::Context, failed: bool) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.add_space((ui.available_height() * 0.5 - 40.0).max(0.0));
        ui.vertical_centered(|ui| {
            if failed {
                ui.colored_label(COL_DANGER, "终端初始化失败，请重新打开客户端。");
            } else {
                ui.add(egui::Spinner::new().size(28.0).color(COL_CYAN));
                ui.label("正在准备比赛环境…");
            }
        });
    });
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

pub(super) fn configure_visuals(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    setup_chinese_fonts(ctx);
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
    visuals.widgets.inactive.weak_bg_fill = COL_SURFACE_ALT;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, COL_BORDER);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(40, 55, 84);
    visuals.widgets.hovered.weak_bg_fill = visuals.widgets.hovered.bg_fill;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.2_f32, COL_BORDER_GLOW);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(8);
    visuals.widgets.active.bg_fill = COL_PRIMARY;
    visuals.widgets.active.weak_bg_fill = COL_PRIMARY;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.2_f32, COL_CYAN);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(8);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(13.0));
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.text_edit_width = 290.0;
    ctx.set_style(style);
}

fn format_displays_description(displays: &[device::DisplayInfo]) -> String {
    if displays.is_empty() {
        return "未检测到显示器".to_string();
    }
    displays
        .iter()
        .map(|display| {
            format!(
                "{}×{}{}",
                display.width,
                display.height,
                if display.is_primary { "(主)" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .join("  /  ")
}

impl ExamClientApp {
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
                ui.set_min_width(ui.available_width());
                ui.label(egui::RichText::new(label).size(11.5).color(COL_MUTED));
                ui.add_space(2.0);
                ui.label(egui::RichText::new(value).strong().size(15.0).color(accent));
                if !subtitle.is_empty() {
                    ui.label(egui::RichText::new(subtitle).size(11.0).color(COL_MUTED));
                }
            });
    }

    fn render_banners(&self, ui: &mut egui::Ui, vm_blocked: bool) {
        if vm_blocked {
            egui::Frame::new()
                .fill(COL_DANGER_BG)
                .stroke(egui::Stroke::new(1.5_f32, COL_DANGER))
                .corner_radius(egui::CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("检测到虚拟机环境 — 禁止在虚拟机内运行考生端").strong().size(14.5).color(COL_DANGER));
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(format!(
                        "命中特征：{}。请将本监考客户端安装并运行在物理宿主机上（物理机内可正常打开 Kali / Ubuntu 等虚拟机解题）。",
                        self.system_summary.vm.reasons.join("；")
                    )).size(12.5).color(COL_TEXT));
                });
            ui.add_space(8.0);
        }
        if let Some(task) = &self.pending {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(16.0).color(COL_CYAN));
                ui.colored_label(COL_CYAN, task.label);
            });
        } else if let Some(banner) = &self.banner {
            match banner {
                Ok(msg) => Self::render_banner_box(ui, msg, COL_OK, COL_OK_BG, 0.4),
                Err(msg) => Self::render_banner_box(ui, msg, COL_DANGER, COL_DANGER_BG, 0.55),
            }
        }
    }

    fn render_banner_box(ui: &mut egui::Ui, text: &str, fg: egui::Color32, bg: egui::Color32, stroke_alpha: f32) {
        egui::Frame::new()
            .fill(bg)
            .stroke(egui::Stroke::new(1.0_f32, fg.gamma_multiply(stroke_alpha)))
            .corner_radius(egui::CornerRadius::same(9))
            .inner_margin(egui::Margin::symmetric(14, 9))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.colored_label(fg, egui::RichText::new(text).size(13.0));
            });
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
                (
                    "在线推流",
                    format!("看屏监考 {} 人", snapshot.telemetry.live_viewers),
                    COL_OK,
                )
            } else {
                ("离线", "未建立推流".to_string(), COL_MUTED)
            };
            Self::render_metric_tile(&mut cols[1], "推流链路", stream_value, &stream_subtitle, stream_color);

            let shot_subtitle = match snapshot.telemetry.last_shot_at {
                Some(ts) => format!("最近 {}", format_timestamp(ts)),
                None => format!("间隔 {}s", snapshot.telemetry.interval_secs),
            };
            Self::render_metric_tile(
                &mut cols[2],
                "已传截图",
                &format!("{} 张", snapshot.telemetry.shot_count),
                &shot_subtitle,
                COL_CYAN,
            );

            let (checksum_value, checksum_color) = match snapshot.checksum_status.as_str() {
                "verified" => ("已通过", COL_OK),
                "mismatch" => ("校验异常", COL_DANGER),
                "unconfigured" => ("自动基准", COL_CYAN),
                _ => ("就绪", COL_CYAN),
            };
            Self::render_metric_tile(
                &mut cols[3],
                "完整性校验",
                checksum_value,
                &self.integrity.short_sha256(),
                checksum_color,
            );
        });
    }

    fn render_server_config_panel(&mut self, ui: &mut egui::Ui, editable: bool) {
        egui::Frame::new()
            .fill(COL_SURFACE_ALT)
            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
            .corner_radius(egui::CornerRadius::same(9))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::Grid::new("server_cfg_grid")
                    .num_columns(2)
                    .spacing([14.0, 8.0])
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new("服务端 HTTP：").color(COL_MUTED));
                        ui.horizontal(|ui| {
                            let old_url = self.server_url_input.clone();
                            if ui
                                .add_enabled(
                                    editable,
                                    egui::TextEdit::singleline(&mut self.server_url_input).desired_width(300.0),
                                )
                                .changed()
                                && crate::config::derive_ws_url(&old_url).ok().as_ref() == Some(&self.ws_url_input)
                            {
                                // Preserve explicitly configured legacy WebSocket endpoints.
                                self.ws_url_input.clear();
                            }
                            let fetch_btn = egui::Button::new(egui::RichText::new("同步策略").color(COL_CYAN).strong())
                                .fill(COL_CYAN_BG)
                                .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.55)));
                            if ui.add_enabled(editable, fetch_btn).clicked() {
                                self.trigger_fetch_policy();
                            }
                        });
                        ui.end_row();
                        ui.label(egui::RichText::new("推流 WebSocket：").color(COL_MUTED));
                        ui.add_enabled(
                            editable,
                            egui::TextEdit::singleline(&mut self.ws_url_input)
                                .hint_text("留空时使用服务端地址的 /ws")
                                .desired_width(300.0),
                        );
                        ui.end_row();
                        ui.label(egui::RichText::new("接入令牌 (可选)：").color(COL_MUTED));
                        ui.add_enabled(
                            editable,
                            egui::TextEdit::singleline(&mut self.token_input)
                                .password(true)
                                .desired_width(300.0),
                        );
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
                    let fg_text = if snapshot.foreground_label.is_empty() {
                        "监控中..."
                    } else {
                        &snapshot.foreground_label
                    };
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
        let notice = self
            .policy
            .as_ref()
            .map(|policy| policy.exam_notice.as_str())
            .unwrap_or(DEFAULT_NOTICE);
        egui::Frame::new()
            .fill(COL_CYAN_BG.gamma_multiply(0.65))
            .stroke(egui::Stroke::new(1.0_f32, COL_BORDER_GLOW.gamma_multiply(0.35)))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(11))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(egui::RichText::new("比赛监考须知").strong().size(14.0).color(COL_CYAN));
                ui.add_space(2.0);
                ui.label(egui::RichText::new(notice).size(13.5).color(COL_TEXT));
            });
    }

    fn render_account(&mut self, ui: &mut egui::Ui, editable: bool) {
        ui.label(egui::RichText::new("参赛账号或学号").strong().size(14.0));
        ui.add_enabled(
            editable,
            egui::TextEdit::singleline(&mut self.username_input)
                .hint_text("请输入与比赛平台一致的账号")
                .font(egui::FontId::proportional(16.0))
                .margin(egui::Margin::symmetric(12, 9))
                .desired_width(f32::INFINITY),
        );
    }

    fn render_exam_action_buttons(&mut self, ui: &mut egui::Ui, running: bool, vm_blocked: bool) {
        let busy = self.pending.is_some();
        ui.horizontal(|ui| {
            let (caption, color) = if running {
                ("结束比赛并退出监考", COL_DANGER_BTN)
            } else if self.policy.is_none() {
                ("重新连接服务器", COL_PRIMARY)
            } else {
                ("启动实时监考", COL_PRIMARY)
            };
            let caption = self.pending.as_ref().map_or(caption, |task| task.label);
            let primary = egui::Button::new(
                egui::RichText::new(caption)
                    .color(egui::Color32::WHITE)
                    .strong()
                    .size(15.0),
            )
            .fill(color)
            .corner_radius(egui::CornerRadius::same(8))
            .min_size(egui::vec2(190.0, 42.0));
            let can_start = !vm_blocked && self.notice_checked && !self.username_input.trim().is_empty();
            if ui
                .add_enabled(!busy && (running || self.policy.is_none() || can_start), primary)
                .clicked()
            {
                if running {
                    self.trigger_end_exam();
                } else if self.policy.is_none() {
                    self.trigger_fetch_policy();
                } else {
                    self.trigger_start_exam();
                }
            }
            if let Some(policy) = &self.policy {
                let open = egui::Button::new(egui::RichText::new("打开比赛平台 ↗").color(COL_CYAN).strong())
                    .fill(COL_CYAN_BG)
                    .min_size(egui::vec2(144.0, 42.0));
                if ui.add_enabled(!busy, open).on_hover_text(&policy.exam_url).clicked()
                    && let Err(err) = platform::open_url_in_browser(&policy.exam_url)
                {
                    self.set_error_banner(err);
                }
            }
            if !running && !busy && self.policy.is_some() && !can_start && !vm_blocked {
                let hint = if self.username_input.trim().is_empty() {
                    "请先填写账号"
                } else {
                    "请阅读并勾选监考须知"
                };
                ui.colored_label(COL_MUTED, egui::RichText::new(hint).size(12.5));
            }
        });
    }

    fn render_control_console(&mut self, ui: &mut egui::Ui, snapshot: &MonitorSnapshot, vm_blocked: bool) {
        let busy = self.pending.is_some();
        let running = snapshot.running;
        Self::render_card(ui, COL_BORDER, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(if running { "当前比赛" } else { "参赛确认" })
                        .strong()
                        .size(18.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let label = if self.show_server_cfg {
                        "收起连接设置"
                    } else {
                        "连接设置"
                    };
                    if ui.button(egui::RichText::new(label).color(COL_CYAN)).clicked() {
                        self.show_server_cfg = !self.show_server_cfg;
                    }
                });
            });
            if self.show_server_cfg {
                self.render_server_config_panel(ui, !running && !busy);
            }
            if !snapshot.telemetry.last_error.is_empty() {
                ui.colored_label(COL_WARN, &snapshot.telemetry.last_error);
            }
            if running {
                Self::render_running_status_bar(ui, snapshot);
            } else {
                self.render_account(ui, !vm_blocked && (!busy || self.policy.is_none()));
            }
            ui.add_space(3.0);
            self.render_exam_notice_box(ui);
            if !running {
                ui.add_enabled(
                    !busy && !vm_blocked && self.policy.is_some(),
                    egui::Checkbox::new(
                        &mut self.notice_checked,
                        "我已阅读并同意比赛监考须知，允许整屏实时采集、客户端完整性校验、AI 检测与防隐身反制",
                    ),
                );
            }
            ui.add_space(4.0);
            self.render_exam_action_buttons(ui, running, vm_blocked);
        });
    }

    fn render_environment_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, snapshot: &MonitorSnapshot) {
        Self::render_card(ui, COL_BORDER, |ui| {
            ui.set_min_width(ui.available_width());
            egui::CollapsingHeader::new(egui::RichText::new("设备信息与完整性校验").strong().size(14.0))
                .id_salt("device-info")
                .show(ui, |ui| {
                    if self.system_summary.vm.suspected {
                        Self::render_badge(ui, "疑似虚拟机", COL_DANGER, COL_DANGER_BG);
                    } else {
                        Self::render_badge(ui, "未发现虚拟机特征", COL_OK, COL_OK_BG);
                    }
                    self.render_environment_grid(ui, ctx, snapshot);
                });
        });
    }

    fn render_environment_grid(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, snapshot: &MonitorSnapshot) {
        let displays_desc = format_displays_description(&self.system_summary.displays);
        let gpu_label = if self.system_summary.gpu.renderer.is_empty() {
            "未知显卡"
        } else {
            &self.system_summary.gpu.renderer
        };
        egui::Grid::new("hw_grid")
            .num_columns(2)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                ui.label(egui::RichText::new("硬件规格：").size(12.5).color(COL_MUTED));
                ui.label(
                    egui::RichText::new(format!(
                        "{} ({}核)  ·  {} GiB  ·  {gpu_label}",
                        self.system_summary.cpu.model_name,
                        self.system_summary.cpu.num_of_processors,
                        self.system_summary.memory_gib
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
                        self.banner = Some(Ok("已复制客户端 SHA-256 校验和".into()));
                    }
                });
                ui.end_row();
                if !snapshot.server_sha256.is_empty() {
                    ui.label(egui::RichText::new("服务端 SHA-256：").size(12.5).color(COL_MUTED));
                    ui.label(
                        egui::RichText::new(&snapshot.server_sha256)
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
    }

    fn render_warning_history_banner(ui: &mut egui::Ui, warnings: &[ViolationWarning]) {
        let Some(latest) = warnings.last() else { return };
        egui::Frame::new()
            .fill(COL_DANGER_BG)
            .stroke(egui::Stroke::new(1.2_f32, COL_DANGER))
            .corner_radius(egui::CornerRadius::same(9))
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("⚠ 本场已收到 {} 次监考违规警告", warnings.len()))
                            .strong()
                            .size(13.5)
                            .color(COL_DANGER),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "最近：{} · {}",
                                latest.proctor_name,
                                format_timestamp(latest.issued_at)
                            ))
                            .size(11.5)
                            .color(COL_MUTED),
                        );
                    });
                });
                ui.add_space(3.0);
                ui.label(egui::RichText::new(&latest.reason).size(12.5).color(COL_TEXT));
            });
        ui.add_space(8.0);
    }

    fn render_violation_warning_modal(&mut self, ctx: &egui::Context, warnings: &[ViolationWarning]) {
        let mut pending = warnings.iter().filter(|w| !w.acknowledged);
        let Some(active) = pending.next() else {
            if self.window_pinned_on_top {
                ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(egui::WindowLevel::Normal));
                self.window_pinned_on_top = false;
            }
            return;
        };

        if self.last_alerted_warning_id.as_deref() != Some(active.warning_id.as_str()) {
            self.last_alerted_warning_id = Some(active.warning_id.clone());
            self.window_pinned_on_top = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(egui::WindowLevel::AlwaysOnTop));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Critical,
            ));
        }

        let is_severe = active.severity == "severe";
        let title_text = if is_severe {
            "严重违规警告 — 请立即整改"
        } else {
            "⚠ 监考老师违规警告"
        };
        let ack_id = active.warning_id.clone();
        let remaining_count = pending.count() + 1;

        let modal_frame = egui::Frame::new()
            .fill(egui::Color32::from_rgb(28, 12, 18))
            .stroke(egui::Stroke::new(2.0_f32, COL_DANGER))
            .corner_radius(egui::CornerRadius::same(14))
            .inner_margin(egui::Margin::same(22));

        egui::Modal::new(egui::Id::new("proctor_violation_warning_modal"))
            .backdrop_color(egui::Color32::from_black_alpha(190))
            .frame(modal_frame)
            .show(ctx, |ui| {
                ui.set_min_width(460.0);
                ui.set_max_width(540.0);
                ui.label(egui::RichText::new(title_text).strong().size(18.0).color(COL_DANGER));
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(format!(
                        "发出监考员：{}   ·   时间：{}{}",
                        active.proctor_name,
                        format_timestamp(active.issued_at),
                        if remaining_count > 1 {
                            format!("   ·   待确认 {} 条", remaining_count)
                        } else {
                            String::new()
                        }
                    ))
                    .size(12.0)
                    .color(COL_MUTED),
                );
                ui.add_space(12.0);
                egui::Frame::new()
                    .fill(COL_DANGER_BG)
                    .stroke(egui::Stroke::new(1.0_f32, COL_DANGER.gamma_multiply(0.55)))
                    .corner_radius(egui::CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(14))
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(&active.reason).strong().size(15.0).color(COL_TEXT));
                    });
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new(
                        "本次违规警告已记录到监考审计日志。请立即停止违规行为并关闭无关软件，继续规范作答。",
                    )
                    .size(12.0)
                    .color(COL_WARN),
                );
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let confirm_btn = egui::Button::new(
                        egui::RichText::new("我已知晓，立即整改")
                            .strong()
                            .size(14.0)
                            .color(egui::Color32::WHITE),
                    )
                    .fill(COL_DANGER_BTN)
                    .corner_radius(egui::CornerRadius::same(8))
                    .min_size(egui::vec2(168.0, 38.0));
                    if ui.add(confirm_btn).clicked() {
                        self.monitor.acknowledge_violation_warning(&ack_id);
                    }
                });
            });
    }

    pub(super) fn draw(&mut self, ctx: &egui::Context, snapshot: &MonitorSnapshot) {
        let vm_blocked = self.vm_blocked();
        let badge = if vm_blocked {
            ("虚拟机拦截", COL_DANGER, COL_DANGER_BG)
        } else if snapshot.running {
            ("● 实时监考中", COL_OK, COL_OK_BG)
        } else if self.pending.is_some() {
            ("处理中", COL_CYAN, COL_CYAN_BG)
        } else if self.policy.is_none() {
            ("未连接", COL_DANGER, COL_DANGER_BG)
        } else if snapshot.ended {
            ("已结束", COL_MUTED, COL_SURFACE_ALT)
        } else {
            ("● 待机就绪", COL_CYAN, COL_CYAN_BG)
        };
        Self::render_top_bar(ctx, self.logo_texture.as_ref().map(|image| image.id()), badge);
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(COL_BG)
                    .inner_margin(egui::Margin::symmetric(20, 16)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 10.0;
                    Self::render_warning_history_banner(ui, &snapshot.warnings);
                    self.render_banners(ui, vm_blocked);
                    if snapshot.running || snapshot.ended {
                        self.render_telemetry_strip(ui, snapshot, vm_blocked);
                    }
                    self.render_control_console(ui, snapshot, vm_blocked);
                    self.render_environment_card(ui, ctx, snapshot);
                });
            });
        self.render_violation_warning_modal(ctx, &snapshot.warnings);
    }

    fn render_top_bar(
        ctx: &egui::Context,
        logo: Option<egui::TextureId>,
        (status, fg, bg): (&str, egui::Color32, egui::Color32),
    ) {
        egui::TopBottomPanel::top("top_bar")
            .default_height(72.0)
            .min_height(66.0)
            .frame(
                egui::Frame::new()
                    .fill(COL_SURFACE)
                    .stroke(egui::Stroke::new(1.0_f32, COL_BORDER))
                    .inner_margin(egui::Margin::symmetric(18, 11)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(id) = logo {
                        ui.image((id, egui::vec2(34.0, 34.0)));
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
                            egui::RichText::new(concat!("经院杯 · CTF 实时监考终端   v", env!("CARGO_PKG_VERSION")))
                                .size(11.5)
                                .color(COL_CYAN),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        Self::render_badge(ui, status, fg, bg);
                    });
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_light_theme_does_not_override_dark_panel_text() {
        let ctx = egui::Context::default();
        configure_visuals(&ctx);
        let input = egui::RawInput {
            system_theme: Some(egui::Theme::Light),
            ..Default::default()
        };
        let output = ctx.run(input, |ctx| {
            assert_eq!(ctx.theme(), egui::Theme::Dark);
            assert_eq!(ctx.style().visuals.override_text_color, Some(COL_TEXT));
            show_startup(ctx, false);
        });
        assert!(!output.shapes.is_empty());
    }

    #[test]
    fn header_fits_on_first_frame_at_minimum_and_default_sizes() {
        let sizes = (700..=900).step_by(10).flat_map(|width| {
            [500.0, 620.0].map(|height| egui::vec2(width as f32, height))
        });
        for size in sizes {
            let ctx = egui::Context::default();
            configure_visuals(&ctx);
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
            let input = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| {
                ExamClientApp::render_top_bar(ctx, Some(egui::TextureId::User(1)), ("● 实时监考中", COL_OK, COL_OK_BG));
            });
            let mut labels = 0;
            for clipped in output.shapes {
                if let egui::Shape::Text(text) = clipped.shape {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    let visible = screen.intersect(clipped.clip_rect).expand(1.0);
                    assert!(visible.contains_rect(bounds), "{bounds:?} exceeds {visible:?}");
                    labels += 1;
                }
            }
            assert_eq!(labels, 3, "title, subtitle and status must all be visible");
        }
    }
}

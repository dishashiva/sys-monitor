use crate::{analyze, Shared};
use eframe::egui;
use pulldown_cmark::{Event, Parser, Tag, TagEnd};
use std::{sync::mpsc, time::Duration};

use egui::{Color32, FontId, RichText, Stroke, TextStyle};

const BG: Color32 = Color32::from_rgb(245, 248, 252);
const SURFACE: Color32 = Color32::from_rgb(255, 255, 255);
const EDGE: Color32 = Color32::from_rgb(209, 220, 232);
const INK: Color32 = Color32::from_rgb(23, 37, 56);
const MUTED: Color32 = Color32::from_rgb(74, 91, 112);
const ACCENT: Color32 = Color32::from_rgb(0, 101, 76);

pub(crate) fn theme(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Light);
    let mut style = egui::Style::default();
    style.visuals = egui::Visuals::light();
    style.visuals.panel_fill = BG;
    style.visuals.override_text_color = Some(INK);
    style.visuals.selection.bg_fill = Color32::from_rgb(220, 242, 234);
    style.visuals.selection.stroke = Stroke::new(1., ACCENT);
    style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1., INK);
    style.visuals.widgets.inactive.weak_bg_fill = SURFACE;
    style.visuals.widgets.hovered.weak_bg_fill = EDGE;
    style.visuals.widgets.active.weak_bg_fill = Color32::from_rgb(203, 235, 224);
    style.visuals.widgets.active.bg_stroke = Stroke::new(1., ACCENT);
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1., MUTED);
    style.spacing.item_spacing = egui::vec2(12., 10.);
    style.spacing.interact_size.y = 32.;
    for widget in [
        &mut style.visuals.widgets.inactive,
        &mut style.visuals.widgets.hovered,
        &mut style.visuals.widgets.active,
    ] {
        widget.corner_radius = egui::CornerRadius::same(8);
    }
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1., EDGE);
    style.spacing.button_padding = egui::vec2(13., 8.);
    style
        .text_styles
        .insert(TextStyle::Body, FontId::proportional(15.));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::proportional(15.));
    style
        .text_styles
        .insert(TextStyle::Heading, FontId::proportional(24.));
    ctx.set_style_of(egui::Theme::Light, style);
}

fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1., EDGE))
        .corner_radius(12)
        .inner_margin(16)
}

fn empty_state(ui: &mut egui::Ui, title: &str, detail: &str) {
    card().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.strong(title);
        ui.label(RichText::new(detail).color(MUTED));
    });
}

fn finding_panel(ui: &mut egui::Ui, finding: &crate::Finding) {
    let severity_color = if finding.severity == "high" {
        Color32::from_rgb(151, 49, 42)
    } else {
        MUTED
    };
    card().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        egui::CollapsingHeader::new(RichText::new(&finding.title).size(16.).strong())
            .id_salt((&finding.time, &finding.detail))
            .show_background(true)
            .show_unindented(ui, |ui| {
                ui.add_space(6.);
                ui.label(RichText::new(&finding.detail).color(MUTED));
                ui.separator();
                markdown(ui, &finding.analysis);
                ui.separator();
                ui.label(RichText::new(&finding.action).size(13.).color(MUTED));
            });
        ui.label(
            RichText::new(&finding.severity)
                .size(12.)
                .strong()
                .color(severity_color),
        );
    });
}

fn page_title(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(34.).strong().color(INK));
    ui.label(RichText::new(subtitle).color(MUTED));
    ui.add_space(12.);
}

fn metric(ui: &mut egui::Ui, label: &str, value: &str, note: &str, usage: Option<f32>) {
    card().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(label).color(MUTED));
        ui.label(RichText::new(value).monospace().size(25.).strong());
        if let Some(usage) = usage {
            ui.add(
                egui::ProgressBar::new(usage.clamp(0., 1.))
                    .fill(ACCENT)
                    .desired_height(5.),
            );
        }
        ui.label(RichText::new(note).size(12.).color(MUTED));
    });
}

#[derive(PartialEq)]
enum View {
    Overview,
    Activity,
    Analysis,
}

enum ScanUpdate {
    Progress(&'static str),
    Finished(Result<(), String>),
}

pub(crate) struct Desktop {
    app: Shared,
    runtime: tokio::runtime::Handle,
    view: View,
    page: usize,
    scan: Option<mpsc::Receiver<ScanUpdate>>,
    status: String,
}

impl Desktop {
    pub(crate) fn new(app: Shared, runtime: tokio::runtime::Handle) -> Self {
        Self {
            app,
            runtime,
            view: View::Overview,
            page: 0,
            scan: None,
            status: String::new(),
        }
    }
}

impl eframe::App for Desktop {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_secs(1));
        if let Some(receiver) = &self.scan {
            match receiver.try_recv() {
                Ok(ScanUpdate::Progress(stage)) => {
                    self.status = stage.into();
                }
                Ok(ScanUpdate::Finished(result)) => {
                    self.status = result.err().unwrap_or_else(|| "Analysis complete.".into());
                    self.scan = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.status = "Analysis stopped unexpectedly.".into();
                    self.scan = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        egui::SidePanel::left("navigation")
            .resizable(false)
            .exact_width(166.)
            .frame(egui::Frame::new().fill(SURFACE).inner_margin(16))
            .show(ctx, |ui| {
                ui.label(RichText::new("Sentinel").size(24.).strong().color(ACCENT));
                ui.label(RichText::new("System monitor").size(12.).color(MUTED));
                ui.add_space(22.);
                for (view, label) in [
                    (View::Overview, "Overview"),
                    (View::Activity, "Activity"),
                    (View::Analysis, "AI analysis"),
                ] {
                    let selected = self.view == view;
                    let button = egui::Button::new(RichText::new(label).color(if selected {
                        ACCENT
                    } else {
                        INK
                    }))
                    .selected(selected)
                    .min_size(egui::vec2(ui.available_width(), 38.));
                    if ui.add(button).clicked() {
                        self.view = view;
                    }
                }
            });
        let snapshot = self.app.snapshot.lock().unwrap().clone();
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(24))
            .show(ctx, |ui| {
                let Some(snapshot) = snapshot else {
                    ui.spinner();
                    ui.label("Waiting for the first collection...");
                    return;
                };
                egui::ScrollArea::vertical()
                    .id_salt(match self.view {
                        View::Overview => "overview",
                        View::Activity => "activity",
                        View::Analysis => "analysis",
                    })
                    .show(ui, |ui| match self.view {
                        View::Overview => {
                            page_title(
                                ui,
                                "Overview",
                                &format!("{}  ·  {}", snapshot.hostname, snapshot.os),
                            );
                            let memory = snapshot.memory_used as f64 / 1_073_741_824.;
                            let total = snapshot.memory_total as f64 / 1_073_741_824.;
                            ui.columns(2, |columns| {
                                metric(
                                    &mut columns[0],
                                    "CPU usage",
                                    &format!("{:.1}%", snapshot.cpu),
                                    "Current utilization",
                                    Some(snapshot.cpu / 100.),
                                );
                                metric(
                                    &mut columns[1],
                                    "Memory",
                                    &format!("{memory:.1} GiB"),
                                    &format!("of {total:.1} GiB installed"),
                                    Some(if total > 0. {
                                        (memory / total) as f32
                                    } else {
                                        0.
                                    }),
                                );
                            });
                            ui.columns(2, |columns| {
                                metric(
                                    &mut columns[0],
                                    "Network traffic",
                                    &format!(
                                        "{:.1} MiB received",
                                        snapshot.network_rx as f64 / 1_048_576.
                                    ),
                                    &format!(
                                        "{:.1} MiB sent · interface totals",
                                        snapshot.network_tx as f64 / 1_048_576.
                                    ),
                                    None,
                                );
                                metric(
                                    &mut columns[1],
                                    "Running processes",
                                    &snapshot.processes.to_string(),
                                    "Processes on this device",
                                    None,
                                );
                            });
                            ui.add_space(10.);
                            card().show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.strong("Log collection");
                                ui.label(RichText::new(&snapshot.collector).color(MUTED));
                                if let Ok(time) =
                                    chrono::DateTime::parse_from_rfc3339(&snapshot.updated)
                                {
                                    ui.label(
                                        RichText::new(format!(
                                            "Last sampled {}",
                                            time.with_timezone(&chrono::Local).format("%H:%M:%S")
                                        ))
                                        .size(12.)
                                        .color(MUTED),
                                    );
                                }
                            });
                        }
                        View::Activity => {
                            page_title(ui, "Activity", &snapshot.collector);
                            let pages = snapshot.events.len().div_ceil(8).max(1);
                            self.page = self.page.min(pages - 1);
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled(self.page > 0, egui::Button::new("Previous"))
                                    .clicked()
                                {
                                    self.page -= 1;
                                }
                                ui.label(format!("Page {} of {pages}", self.page + 1));
                                if ui
                                    .add_enabled(self.page + 1 < pages, egui::Button::new("Next"))
                                    .clicked()
                                {
                                    self.page += 1;
                                }
                            });
                            if snapshot.events.is_empty() {
                                empty_state(ui, "No recent events", "New events appear after the next collection.");
                            }
                            for event in snapshot.events.iter().skip(self.page * 8).take(8) {
                                card().show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        let (foreground, background) = match event.severity.to_ascii_lowercase().as_str() {
                                            "warning" | "warn" => (Color32::from_rgb(112, 77, 0), Color32::from_rgb(255, 239, 180)),
                                            "error" | "err" | "critical" | "fatal" | "alert" | "emergency" => (Color32::from_rgb(145, 35, 39), Color32::from_rgb(255, 226, 226)),
                                            _ => (MUTED, BG),
                                        };
                                        egui::Frame::new().fill(background).corner_radius(6).inner_margin(egui::Margin::symmetric(8, 4)).show(ui, |ui| {
                                            ui.label(RichText::new(&event.severity).size(12.).strong().color(foreground));
                                        });
                                        if let Ok(time) = chrono::DateTime::parse_from_rfc3339(&event.time) {
                                            ui.label(RichText::new(time.with_timezone(&chrono::Local).format("%d %b %Y · %H:%M:%S").to_string()).size(12.).color(MUTED)).on_hover_text(&event.time);
                                        }
                                    });
                                    ui.strong(&event.source);
                                    ui.label(&event.message);
                                });
                            }
                        }
                        View::Analysis => {
                            page_title(
                                ui,
                                "AI analysis",
                                "Log reader  →  Root cause  →  Remediation",
                            );
                            card().show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.strong("Run an analysis");
                                ui.label(RichText::new(if snapshot.alerts_enabled {
                                    "Monitoring alerts enabled"
                                } else {
                                    "Monitoring alerts disabled"
                                }).color(MUTED));
                                let reason = if !snapshot.ai_enabled {
                                    Some("Enable AI and set the NVIDIA API key in .env, then restart Sentinel.")
                                } else if snapshot.events.is_empty() {
                                    Some("Waiting for events to analyze.")
                                } else {
                                    None
                                };
                                if let Some(reason) = reason {
                                    ui.label(RichText::new(reason).color(MUTED));
                                }
                                let ready = reason.is_none() && self.scan.is_none();
                                let button = if ready {
                                    egui::Button::new(RichText::new("Analyze logs").color(Color32::WHITE).strong()).fill(ACCENT)
                                } else {
                                    egui::Button::new(if self.scan.is_some() { "Analyzing logs…" } else { "Analyze logs" })
                                };
                                if ui.add_enabled(ready, button).clicked() {
                                    let (sender, receiver) = mpsc::channel();
                                    let app = self.app.clone();
                                    let ctx = ctx.clone();
                                    self.runtime.spawn(async move {
                                        let result = analyze(app, |stage| {
                                            let _ = sender.send(ScanUpdate::Progress(stage));
                                            ctx.request_repaint();
                                        }).await;
                                        let _ = sender.send(ScanUpdate::Finished(result));
                                        ctx.request_repaint();
                                    });
                                    self.scan = Some(receiver);
                                    self.status = "Starting analysis".into();
                                }
                                if self.scan.is_some() {
                                    ui.horizontal(|ui| {
                                        ui.spinner();
                                        ui.label(&self.status);
                                    });
                                } else if !self.status.is_empty() {
                                    ui.label(&self.status);
                                }
                            });
                            ui.add_space(10.);
                            ui.heading("Findings");
                            let findings = self.app.findings.lock().unwrap().clone();
                            if findings.is_empty() {
                                empty_state(ui, "No findings yet", "Analysis results and monitoring alerts will appear here.");
                            }
                            for finding in &findings {
                                finding_panel(ui, finding);
                            }
                        }
                    });
            });
    }
}

fn markdown(ui: &mut egui::Ui, source: &str) {
    let mut text = String::new();
    for event in Parser::new(source) {
        match event {
            Event::Start(Tag::Item) => text.push_str("• "),
            Event::Text(value) | Event::Code(value) => text.push_str(&value),
            Event::SoftBreak => text.push(' '),
            Event::HardBreak => text.push('\n'),
            Event::End(TagEnd::Paragraph | TagEnd::Item | TagEnd::CodeBlock) => {
                if !text.is_empty() {
                    ui.label(std::mem::take(&mut text));
                }
            }
            Event::End(TagEnd::Heading(_)) => {
                ui.label(RichText::new(std::mem::take(&mut text)).size(17.).strong());
            }
            _ => {}
        }
    }
    if !text.is_empty() {
        ui.label(text);
    }
}

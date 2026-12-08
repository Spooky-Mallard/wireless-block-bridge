//! Precision Storage Console main egui application shell (5 tabs + Setup Wizard modal).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use eframe::egui::{
    self, Align, Color32, CornerRadius, Key, KeyboardShortcut, Layout, Modifiers, RichText,
    ScrollArea, Stroke, Vec2,
};

use wblk_server::protocol::{CAP_O_DIRECT_ACTIVE, DRIVE_FLAG_O_DIRECT, DRIVE_FLAG_READ_ONLY};

use crate::backend::{
    check_net_buffers, detect_lan_ipv4, find_setup_net_script, find_wblk_server_bin,
    load_or_create_server_pubkey, make_log, scan_local_drives, BackendEvent, HostTarget,
    HostTelemetry, LocalDriveItem, LogEntry, LogLevel, NetBufferStatus, ServerController,
};
use crate::known_servers::{
    encode_pubkey_base64, parse_pubkey_base64, GuiPrefs, KnownServers,
};
use crate::theme::{
    accent_card_frame, apply_theme, body_text, caption_text, card_frame, copy_to_clipboard,
    danger_button, elevated_frame, format_bytes, metric_tile, mono_text, primary_button,
    secondary_text, status_pill, subhead_text, subtle_button, throughput_bar, title_text,
    ACCENT_COBALT, ACCENT_PRIMARY, BG_CANVAS, BG_ELEVATED, BG_SIDEBAR, BG_SURFACE,
    BG_SURFACE_HOVER, BORDER_ACCENT, BORDER_SUBTLE, CONTROL_HEIGHT, GRID_GAP, SIDEBAR_WIDTH,
    STATUS_DANGER, STATUS_SUCCESS, STATUS_WARNING, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::wblk_client::{
    probe_remote_server, run_remote_benchmark, BenchmarkReport, RemoteProbeResult, TrustMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarTab {
    Drives,
    HostServer,
    Benchmark,
    Security,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WizardRole {
    Host,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostMode {
    LocalDrives,
    TestImage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientTrustChoice {
    Tofu,
    ExplicitKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFilterSource {
    All,
    Server,
    Client,
    System,
}

pub struct WblkGuiApp {
    active_tab: SidebarTab,
    prefs: GuiPrefs,
    prefs_path: PathBuf,
    known_servers: KnownServers,

    // Setup Wizard Modal
    wizard_open: bool,
    wizard_step: u8,
    wizard_role: WizardRole,
    wizard_trust_choice: ClientTrustChoice,
    wizard_explicit_pubkey: String,
    wizard_probe_busy: bool,
    wizard_probe_error: Option<String>,
    wizard_probe_ok: Option<String>,

    // Host Server State
    lan_ip: String,
    host_port: String,
    host_mode: HostMode,
    host_read_only: bool,
    show_small_drives: bool,
    test_image_path: String,
    test_image_size_mb: String,
    local_drives: Vec<LocalDriveItem>,
    server_bin_path: Option<PathBuf>,
    setup_net_script: Option<PathBuf>,
    net_buffers: NetBufferStatus,
    identity_key_path: PathBuf,
    server_pubkey_b64: String,
    server_ctrl: ServerController,
    telemetry: HostTelemetry,
    active_session_label: Option<String>,

    // Remote Client & Drives State
    remote_endpoint: String,
    remote_use_tofu: bool,
    remote_probe_busy: bool,
    remote_probe_result: Option<RemoteProbeResult>,
    remote_error: Option<String>,

    // Benchmark State
    bench_drive_idx: usize,
    bench_window_blocks: u16,
    bench_transfer_mib: u64,
    bench_read_only: bool,
    bench_read_ahead: bool,
    bench_busy: bool,
    bench_status: String,
    bench_report: Option<BenchmarkReport>,

    // Security & Trust Editor State
    new_pin_endpoint: String,
    new_pin_pubkey: String,
    pin_form_msg: Option<(String, bool)>,

    // Activity & Logs State
    logs: VecDeque<LogEntry>,
    log_search: String,
    log_source_filter: LogFilterSource,
    log_auto_scroll: bool,

    // Toast feedback
    toast: Option<(String, std::time::Instant)>,

    // Background event channel
    tx: Sender<BackendEvent>,
    rx: Receiver<BackendEvent>,
}

impl WblkGuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_theme(&cc.egui_ctx);

        let (tx, rx) = mpsc::channel();
        let prefs_path = GuiPrefs::default_path();
        let prefs = GuiPrefs::load(&prefs_path);

        let known_path = KnownServers::default_path();
        let known_servers = KnownServers::load(&known_path).unwrap_or_else(|_| {
            KnownServers::load(&PathBuf::from("/tmp/wblk_known_servers_fallback")).unwrap()
        });

        let lan_ip = detect_lan_ipv4();
        let server_bin_path = find_wblk_server_bin();
        let setup_net_script = find_setup_net_script();
        let net_buffers = check_net_buffers();
        let local_drives = scan_local_drives(&[]);

        let (identity_key_path, server_pubkey_b64) = match load_or_create_server_pubkey() {
            Ok((p, k)) => (p, k),
            Err(e) => (
                wblk_server::crypto::IdentityKey::default_path(),
                format!("error: {e}"),
            ),
        };

        let first_run_unconfigured = !prefs.initialized && known_servers.entries().is_empty();

        let mut logs = VecDeque::with_capacity(1000);
        logs.push_back(make_log(
            "System",
            LogLevel::Info,
            format!(
                "Detected LAN IPv4: {lan_ip} | Local drives found: {}",
                local_drives.len()
            ),
        ));
        if let Some(ref bin) = server_bin_path {
            logs.push_back(make_log(
                "System",
                LogLevel::Info,
                format!("Using wblk-server binary: {}", bin.display()),
            ));
        } else {
            logs.push_back(make_log(
                "System",
                LogLevel::Warn,
                "wblk-server binary not found in PATH or target/release; build or install .deb",
            ));
        }

        let default_img = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join(".local/share/wblk/test-1gb.img")
            .display()
            .to_string();

        Self {
            active_tab: if prefs.last_role == "client" {
                SidebarTab::Drives
            } else {
                SidebarTab::HostServer
            },
            wizard_open: first_run_unconfigured,
            wizard_step: 1,
            wizard_role: if prefs.last_role == "client" {
                WizardRole::Client
            } else {
                WizardRole::Host
            },
            wizard_trust_choice: ClientTrustChoice::Tofu,
            wizard_explicit_pubkey: String::new(),
            wizard_probe_busy: false,
            wizard_probe_error: None,
            wizard_probe_ok: None,

            remote_endpoint: prefs.remote_endpoint.clone(),
            host_port: prefs.host_port.clone(),
            prefs,
            prefs_path,
            known_servers,

            lan_ip,
            host_mode: HostMode::LocalDrives,
            host_read_only: true,
            show_small_drives: false,
            test_image_path: default_img,
            test_image_size_mb: "1024".to_string(),
            local_drives,
            server_bin_path,
            setup_net_script,
            net_buffers,
            identity_key_path,
            server_pubkey_b64,
            server_ctrl: ServerController::new(),
            telemetry: HostTelemetry::default(),
            active_session_label: None,

            remote_use_tofu: true,
            remote_probe_busy: false,
            remote_probe_result: None,
            remote_error: None,

            bench_drive_idx: 0,
            bench_window_blocks: 64,
            bench_transfer_mib: 16,
            bench_read_only: true,
            bench_read_ahead: true,
            bench_busy: false,
            bench_status: "Ready".to_string(),
            bench_report: None,

            new_pin_endpoint: String::new(),
            new_pin_pubkey: String::new(),
            pin_form_msg: None,

            logs,
            log_search: String::new(),
            log_source_filter: LogFilterSource::All,
            log_auto_scroll: true,
            toast: None,
            tx,
            rx,
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), std::time::Instant::now()));
    }

    fn push_log(&mut self, entry: LogEntry) {
        if self.logs.len() >= 1500 {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }

    fn save_prefs(&mut self) {
        self.prefs.initialized = true;
        self.prefs.last_role = match self.wizard_role {
            WizardRole::Host => "host".to_string(),
            WizardRole::Client => "client".to_string(),
        };
        self.prefs.remote_endpoint = self.remote_endpoint.trim().to_string();
        self.prefs.host_port = self.host_port.trim().to_string();
        let _ = self.prefs.save(&self.prefs_path);
    }

    fn poll_events(&mut self) {
        if let Some(code) = self.server_ctrl.poll_exit() {
            self.push_log(make_log(
                "Server",
                if code == Some(0) || code.is_none() {
                    LogLevel::Info
                } else {
                    LogLevel::Warn
                },
                format!("wblk-server exited (code: {code:?})"),
            ));
            self.active_session_label = None;
        }

        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                BackendEvent::Log(entry) => self.push_log(entry),
                BackendEvent::Metrics(mut m) => {
                    let mut rh = std::mem::take(&mut self.telemetry.read_history);
                    let mut wh = std::mem::take(&mut self.telemetry.write_history);
                    if rh.len() >= 40 {
                        rh.pop_front();
                    }
                    if wh.len() >= 40 {
                        wh.pop_front();
                    }
                    rh.push_back(m.read_mb_s);
                    wh.push_back(m.write_mb_s);
                    m.read_history = rh;
                    m.write_history = wh;
                    self.telemetry = m;
                }
                BackendEvent::SessionConnected {
                    peer,
                    drive_id,
                    label,
                    fingerprint,
                } => {
                    self.active_session_label = Some(format!("{peer} • #{drive_id} ({label})"));
                    self.telemetry.key_fingerprint = fingerprint;
                }
                BackendEvent::ServerStopped(code) => {
                    self.server_ctrl.mark_stopped();
                    self.active_session_label = None;
                    self.push_log(make_log(
                        "Server",
                        LogLevel::Info,
                        format!("Server stopped (exit={code:?})"),
                    ));
                }
                BackendEvent::NetBuffersChecked(st) => {
                    self.net_buffers = st;
                }
                BackendEvent::RemoteProbeDone(res) => {
                    self.remote_probe_busy = false;
                    self.wizard_probe_busy = false;
                    match res {
                        Ok(probe) => {
                            if let Err(e) = self
                                .known_servers
                                .pin(&probe.endpoint, &probe.server_pubkey)
                            {
                                self.push_log(make_log(
                                    "Client",
                                    LogLevel::Warn,
                                    format!("Failed to persist pinned key: {e}"),
                                ));
                            }
                            let msg = format!(
                                "Handshake OK with {} in {:.1} ms ({} drives, KeyFP={})",
                                probe.endpoint,
                                probe.rtt_ms,
                                probe.body.drives.len(),
                                probe.session_fingerprint
                            );
                            self.push_log(make_log("Client", LogLevel::Success, &msg));
                            self.wizard_probe_ok = Some(msg);
                            self.wizard_probe_error = None;
                            self.remote_error = None;
                            self.remote_endpoint = probe.endpoint.clone();
                            self.remote_probe_result = Some(probe);
                            self.bench_drive_idx = 0;
                            self.save_prefs();
                        }
                        Err(err) => {
                            self.push_log(make_log("Client", LogLevel::Error, &err));
                            self.wizard_probe_error = Some(err.clone());
                            self.wizard_probe_ok = None;
                            self.remote_error = Some(err);
                        }
                    }
                }
                BackendEvent::BenchmarkProgress(msg) => {
                    self.bench_status = msg.clone();
                    self.push_log(make_log("Client", LogLevel::Info, msg));
                }
                BackendEvent::BenchmarkDone(res) => {
                    self.bench_busy = false;
                    match res {
                        Ok(rep) => {
                            self.bench_status = format!(
                                "Completed {} phases on #{} '{}' ({})",
                                rep.phases.len(),
                                rep.drive_id,
                                rep.drive_label,
                                rep.endpoint
                            );
                            self.bench_report = Some(rep);
                        }
                        Err(err) => {
                            self.bench_status = format!("Benchmark error: {err}");
                            self.push_log(make_log("Client", LogLevel::Error, err));
                        }
                    }
                }
            }
        }
    }

    fn start_host_server(&mut self) {
        let Some(bin) = self.server_bin_path.clone() else {
            self.push_log(make_log(
                "Server",
                LogLevel::Error,
                "Cannot start: wblk-server binary not found",
            ));
            return;
        };
        let port: u16 = self.host_port.trim().parse().unwrap_or(9876);
        let target = match self.host_mode {
            HostMode::LocalDrives => {
                let devs: Vec<PathBuf> = self
                    .local_drives
                    .iter()
                    .filter(|d| d.selected && d.protected_reason.is_none())
                    .map(|d| d.path.clone())
                    .collect();
                HostTarget::Devices(devs)
            }
            HostMode::TestImage => {
                let size_mb: u64 = self.test_image_size_mb.trim().parse().unwrap_or(1024);
                HostTarget::TestImage {
                    path: PathBuf::from(self.test_image_path.trim()),
                    size_mb: size_mb.max(4),
                }
            }
        };

        match self.server_ctrl.start(
            &bin,
            port,
            self.host_read_only,
            &self.identity_key_path,
            target,
            self.tx.clone(),
        ) {
            Ok(()) => {
                self.save_prefs();
                self.set_toast(format!("Hosting WBLK server on {}:{}", self.lan_ip, port));
            }
            Err(e) => {
                self.push_log(make_log("Server", LogLevel::Error, e.clone()));
                self.set_toast(e);
            }
        }
    }

    fn trigger_net_check(&mut self) {
        self.net_buffers = check_net_buffers();
        if let Some(script) = self.setup_net_script.clone() {
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                if let Ok(out) = std::process::Command::new(&script).arg("--check").output() {
                    let txt = String::from_utf8_lossy(&out.stdout);
                    for line in txt.lines().filter(|l| !l.trim().is_empty()) {
                        let _ = tx.send(BackendEvent::Log(make_log(
                            "System",
                            LogLevel::Info,
                            line.to_string(),
                        )));
                    }
                }
                let _ = tx.send(BackendEvent::NetBuffersChecked(check_net_buffers()));
            });
        }
    }

    fn trigger_apply_net_buffers(&mut self) {
        let Some(script) = self.setup_net_script.clone() else {
            self.push_log(make_log(
                "System",
                LogLevel::Error,
                "setup_net.sh not found; cannot tune UDP buffers",
            ));
            return;
        };
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(BackendEvent::Log(make_log(
                "System",
                LogLevel::Info,
                format!("Running pkexec {} --persist...", script.display()),
            )));
            match std::process::Command::new("pkexec")
                .arg(&script)
                .arg("--persist")
                .output()
            {
                Ok(out) => {
                    for line in String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .chain(String::from_utf8_lossy(&out.stderr).lines())
                    {
                        if !line.trim().is_empty() {
                            let _ = tx.send(BackendEvent::Log(make_log(
                                "System",
                                if out.status.success() {
                                    LogLevel::Success
                                } else {
                                    LogLevel::Error
                                },
                                line.to_string(),
                            )));
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(BackendEvent::Log(make_log(
                        "System",
                        LogLevel::Error,
                        format!("pkexec setup_net.sh failed: {e}"),
                    )));
                }
            }
            let _ = tx.send(BackendEvent::NetBuffersChecked(check_net_buffers()));
        });
    }

    fn trigger_remote_probe(&mut self, endpoint: String, trust: TrustMode, from_wizard: bool) {
        if self.remote_probe_busy || self.wizard_probe_busy {
            return;
        }
        if from_wizard {
            self.wizard_probe_busy = true;
            self.wizard_probe_error = None;
            self.wizard_probe_ok = None;
        } else {
            self.remote_probe_busy = true;
            self.remote_error = None;
        }

        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let res = probe_remote_server(&endpoint, 0, trust);
            let _ = tx.send(BackendEvent::RemoteProbeDone(res));
        });
    }

    fn trigger_benchmark(&mut self) {
        if self.bench_busy {
            return;
        }
        let endpoint = self.remote_endpoint.trim().to_string();
        let pinned = if let Some(ref probe) = self.remote_probe_result {
            if probe.endpoint == endpoint {
                Some(probe.server_pubkey)
            } else {
                self.known_servers.lookup(&endpoint)
            }
        } else {
            self.known_servers.lookup(&endpoint)
        };

        let Some(pinned_pk) = pinned else {
            self.bench_status = format!(
                "Server '{endpoint}' is not pinned yet. Scan Drives or pin its Ed25519 key first."
            );
            return;
        };

        let drive_id = self
            .remote_probe_result
            .as_ref()
            .and_then(|p| p.body.drives.get(self.bench_drive_idx))
            .map(|d| d.drive_id)
            .unwrap_or(0);

        self.bench_busy = true;
        self.bench_status = format!("Running WBLK encrypted benchmark against {endpoint}...");

        let win = self.bench_window_blocks;
        let mib = self.bench_transfer_mib;
        let ra = self.bench_read_ahead;
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let (ptx, prx) = mpsc::channel();
            let tx_fwd = tx.clone();
            let fwd = std::thread::spawn(move || {
                while let Ok(msg) = prx.recv() {
                    let _ = tx_fwd.send(BackendEvent::BenchmarkProgress(msg));
                }
            });
            let report = run_remote_benchmark(&endpoint, pinned_pk, drive_id, win, mib, ra, &ptx);
            drop(ptx);
            let _ = fwd.join();
            let _ = tx.send(BackendEvent::BenchmarkDone(report));
        });
    }
}

impl eframe::App for WblkGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();

        if self.server_ctrl.is_running()
            || self.remote_probe_busy
            || self.wizard_probe_busy
            || self.bench_busy
        {
            ctx.request_repaint_after(Duration::from_millis(120));
        } else {
            ctx.request_repaint_after(Duration::from_millis(400));
        }

        if ctx.input_mut(|i| {
            i.consume_shortcut(&KeyboardShortcut::new(
                Modifiers::CTRL | Modifiers::SHIFT,
                Key::N,
            ))
        }) {
            self.wizard_open = true;
            self.wizard_step = 1;
        }

        egui::SidePanel::left("wblk_sidebar")
            .exact_width(SIDEBAR_WIDTH)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui);
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(egui::Margin::same(22)),
            )
            .show(ctx, |ui| {
                if self.active_tab == SidebarTab::Logs {
                    self.render_logs_tab(ui, ctx);
                } else {
                    ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| match self.active_tab {
                            SidebarTab::Drives => self.render_drives_tab(ui, ctx),
                            SidebarTab::HostServer => self.render_host_tab(ui, ctx),
                            SidebarTab::Benchmark => self.render_benchmark_tab(ui),
                            SidebarTab::Security => self.render_security_tab(ui, ctx),
                            SidebarTab::Logs => unreachable!(),
                        });
                }
            });

        if self.wizard_open {
            self.render_setup_wizard_modal(ctx);
        }

        if let Some((msg, t0)) = self.toast.clone() {
            if t0.elapsed() < Duration::from_secs(3) {
                egui::Area::new(egui::Id::new("wblk_toast"))
                    .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-22.0, -22.0))
                    .show(ctx, |ui| {
                        accent_card_frame().show(ui, |ui| {
                            ui.label(RichText::new(msg).size(13.5).strong().color(ACCENT_PRIMARY));
                        });
                    });
            } else {
                self.toast = None;
            }
        }
    }
}

impl WblkGuiApp {
    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let full_w = ui.available_width();

        ui.vertical(|ui| {
            ui.set_width(full_w);

            // Brand header
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), egui::Sense::hover());
                let p = ui.painter();
                p.rect_filled(rect, CornerRadius::same(8), BG_ELEVATED);
                p.rect_stroke(
                    rect,
                    CornerRadius::same(8),
                    Stroke::new(1.0_f32, BORDER_ACCENT),
                    egui::StrokeKind::Inside,
                );
                p.circle_filled(rect.center() + Vec2::new(0.0, 4.0), 3.5, ACCENT_PRIMARY);
                p.line_segment(
                    [
                        rect.center() + Vec2::new(-8.0, 10.0),
                        rect.center() + Vec2::new(8.0, 10.0),
                    ],
                    Stroke::new(2.2_f32, TEXT_PRIMARY),
                );
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        RichText::new("Wireless Block")
                            .size(16.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(mono_text("WBLK v1 • Linux", 11.5, ACCENT_PRIMARY));
                });
            });

            ui.add_space(20.0);
            ui.label(caption_text("CONSOLE"));
            ui.add_space(6.0);

            let tabs = [
                (SidebarTab::Drives, "Drives"),
                (SidebarTab::HostServer, "Host Server"),
                (SidebarTab::Benchmark, "Benchmark / Telemetry"),
                (SidebarTab::Security, "Security & Trust"),
                (SidebarTab::Logs, "Activity & Logs"),
            ];

            for (tab, label) in tabs {
                let active = self.active_tab == tab;
                let fill = if active {
                    BG_SURFACE_HOVER
                } else {
                    Color32::TRANSPARENT
                };
                let stroke = if active {
                    Stroke::new(1.0_f32, BORDER_ACCENT)
                } else {
                    Stroke::NONE
                };

                let resp = egui::Frame::new()
                    .fill(fill)
                    .stroke(stroke)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(10, 9))
                    .show(ui, |ui| {
                        ui.set_width((full_w - 20.0).max(120.0));
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            let bar_col = if active {
                                ACCENT_PRIMARY
                            } else {
                                Color32::TRANSPARENT
                            };
                            let (bar_rect, _) =
                                ui.allocate_exact_size(Vec2::new(3.5, 18.0), egui::Sense::hover());
                            ui.painter().rect_filled(bar_rect, CornerRadius::same(2), bar_col);
                            ui.label(
                                RichText::new(label)
                                    .size(14.5)
                                    .strong()
                                    .color(if active { TEXT_PRIMARY } else { TEXT_SECONDARY }),
                            );
                        });
                    })
                    .response
                    .interact(egui::Sense::click());
                if resp.clicked() {
                    self.active_tab = tab;
                }
                ui.add_space(2.0);
            }

            ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                ui.set_width(full_w);
                ui.add_space(4.0);
                let setup_btn = egui::Button::new(
                    RichText::new("Setup Connection...")
                        .size(13.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                )
                .fill(BG_ELEVATED)
                .stroke(Stroke::new(1.0_f32, BORDER_ACCENT))
                .corner_radius(CornerRadius::same(8))
                .min_size(Vec2::new(full_w, 38.0));
                if ui.add(setup_btn).on_hover_text("Shortcut: Ctrl+Shift+N").clicked() {
                    self.wizard_open = true;
                    self.wizard_step = 1;
                }

                ui.add_space(12.0);
                elevated_frame().show(ui, |ui| {
                    ui.set_width((full_w - 24.0).max(120.0));
                    if self.server_ctrl.is_running() {
                        status_pill(ui, "HOSTING ACTIVE", STATUS_SUCCESS);
                        ui.add_space(6.0);
                        ui.label(mono_text(
                            &format!("{}:{}", self.lan_ip, self.host_port.trim()),
                            12.5,
                            TEXT_PRIMARY,
                        ));
                    } else if let Some(ref probe) = self.remote_probe_result {
                        status_pill(ui, "CLIENT LINKED", ACCENT_PRIMARY);
                        ui.add_space(6.0);
                        ui.label(mono_text(&probe.endpoint, 12.5, TEXT_PRIMARY));
                    } else {
                        status_pill(ui, "STANDBY", TEXT_MUTED);
                        ui.add_space(6.0);
                        ui.label(mono_text(&format!("LAN {}", self.lan_ip), 12.5, TEXT_SECONDARY));
                    }
                });
            });
        });
    }

    fn render_host_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(title_text("Host Server & Local Drives"));
        ui.add_space(2.0);
        ui.label(secondary_text(
            "Expose this HP Pavilion's unmounted local SSD/HDD partitions or a sparse image over encrypted UDP.",
        ));
        ui.add_space(14.0);

        // Card 1: Clean Endpoint Banner & Primary Actions
        let endpoint = format!("{}:{}", self.lan_ip, self.host_port.trim());
        let banner_frame = if self.server_ctrl.is_running() {
            accent_card_frame()
        } else {
            card_frame()
        };
        banner_frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(caption_text("LINUX HOST ENDPOINT"));
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        ui.label(
                            mono_text(
                                &endpoint,
                                19.0,
                                if self.server_ctrl.is_running() {
                                    ACCENT_PRIMARY
                                } else {
                                    TEXT_PRIMARY
                                },
                            )
                            .strong(),
                        );
                        if self.server_ctrl.is_running() {
                            status_pill(ui, "HOSTING • AES-256-GCM", STATUS_SUCCESS);
                        } else {
                            status_pill(ui, "STOPPED • AES-256-GCM", TEXT_MUTED);
                        }
                    });
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.server_ctrl.is_running() {
                        if ui.add(danger_button("Stop Server")).clicked() {
                            self.server_ctrl.stop(&self.tx);
                        }
                    } else if ui.add(primary_button("Start Server")).clicked() {
                        self.start_host_server();
                    }

                    if ui.add(subtle_button("Copy Client Cmd")).clicked() {
                        let cmd = format!(
                            "wblk-mount --server {endpoint} --server-pubkey '{}'",
                            self.server_pubkey_b64
                        );
                        copy_to_clipboard(ctx, &cmd);
                        self.set_toast("Copied client mount command");
                    }

                    if ui.add(subtle_button("Scan Local Drives")).clicked() {
                        self.local_drives = scan_local_drives(&self.local_drives);
                        self.push_log(make_log(
                            "System",
                            LogLevel::Info,
                            format!("Scanned {} local block targets", self.local_drives.len()),
                        ));
                    }
                });
            });
        });

        ui.add_space(12.0);

        // Card 2: Structured Target & Network Configuration
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 22.0;

                // Col 1: Port
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 5.0;
                    ui.label(caption_text("UDP PORT"));
                    ui.add_enabled(
                        !self.server_ctrl.is_running(),
                        egui::TextEdit::singleline(&mut self.host_port)
                            .desired_width(82.0)
                            .min_size(Vec2::new(82.0, CONTROL_HEIGHT))
                            .font(egui::TextStyle::Monospace),
                    );
                });

                // Col 2: Export Mode
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 5.0;
                    ui.label(caption_text("EXPORT TARGET"));
                    ui.add_enabled_ui(!self.server_ctrl.is_running(), |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.selectable_value(
                                &mut self.host_mode,
                                HostMode::LocalDrives,
                                "Local Unmounted Drives",
                            );
                            ui.selectable_value(
                                &mut self.host_mode,
                                HostMode::TestImage,
                                "Sparse Test Image",
                            );
                        });
                    });
                });

                // Col 3: Read-only Safety
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 5.0;
                    ui.label(caption_text("ACCESS MODE"));
                    ui.add_enabled_ui(!self.server_ctrl.is_running(), |ui| {
                        ui.checkbox(&mut self.host_read_only, "Read-Only (--read-only)");
                    });
                });

                // Col 4: UDP Buffer Tuning (right-aligned)
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 5.0;
                        ui.label(caption_text("KERNEL UDP BUFFERS"));
                        ui.horizontal(|ui| {
                            if self.net_buffers.tuned {
                                status_pill(ui, "16 MB Buffers OK", STATUS_SUCCESS);
                            } else {
                                status_pill(
                                    ui,
                                    &format!(
                                        "{} MB Buffers",
                                        self.net_buffers.rmem_max / (1024 * 1024)
                                    ),
                                    STATUS_WARNING,
                                );
                                if ui.add(subtle_button("Tune 16 MB")).clicked() {
                                    self.trigger_apply_net_buffers();
                                }
                            }
                            if ui.add(subtle_button("Check Net")).clicked() {
                                self.trigger_net_check();
                            }
                        });
                    });
                });
            });

            if self.host_mode == HostMode::TestImage {
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 16.0;
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.label(caption_text("SPARSE IMAGE PATH"));
                        ui.add_enabled(
                            !self.server_ctrl.is_running(),
                            egui::TextEdit::singleline(&mut self.test_image_path)
                                .desired_width(420.0)
                                .min_size(Vec2::new(420.0, CONTROL_HEIGHT))
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.label(caption_text("SIZE (MIB)"));
                        ui.add_enabled(
                            !self.server_ctrl.is_running(),
                            egui::TextEdit::singleline(&mut self.test_image_size_mb)
                                .desired_width(96.0)
                                .min_size(Vec2::new(96.0, CONTROL_HEIGHT))
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                });
            }
        });

        // Live Hosting Strip when active
        if self.server_ctrl.is_running() {
            ui.add_space(12.0);
            accent_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.columns(4, |cols| {
                    metric_tile(
                        &mut cols[0],
                        "READ THROUGHPUT",
                        &format!("{:.2} MB/s", self.telemetry.read_mb_s),
                        None,
                        ACCENT_PRIMARY,
                    );
                    metric_tile(
                        &mut cols[1],
                        "WRITE THROUGHPUT",
                        &format!("{:.2} MB/s", self.telemetry.write_mb_s),
                        None,
                        STATUS_SUCCESS,
                    );
                    metric_tile(
                        &mut cols[2],
                        "NACK RETRANSMITS",
                        &format!("{} ({:.2}%)", self.telemetry.nack_retx, self.telemetry.nack_pct),
                        None,
                        if self.telemetry.nack_retx > 0 {
                            STATUS_WARNING
                        } else {
                            TEXT_PRIMARY
                        },
                    );
                    metric_tile(
                        &mut cols[3],
                        "ACTIVE SESSIONS",
                        &format!("{}", self.telemetry.sessions),
                        self.active_session_label.as_deref(),
                        STATUS_SUCCESS,
                    );
                });
            });
        }

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.label(subhead_text("Local Drives Inventory (MountGuard Protected)"));
            let selected_cnt = self
                .local_drives
                .iter()
                .filter(|d| d.selected && d.protected_reason.is_none())
                .count();
            ui.label(secondary_text(&format!("({selected_cnt} selected)")));

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.checkbox(
                    &mut self.show_small_drives,
                    "Show small/system partitions (< 1 GiB)",
                );
            });
        });
        ui.add_space(8.0);

        let visible_indices: Vec<usize> = self
            .local_drives
            .iter()
            .enumerate()
            .filter(|(_, d)| {
                self.show_small_drives || d.size_bytes >= 1024 * 1024 * 1024 || d.selected
            })
            .map(|(i, _)| i)
            .collect();

        let is_running = self.server_ctrl.is_running();
        let ro_mode = self.host_read_only;

        for pair in visible_indices.chunks(2) {
            ui.columns(2, |cols| {
                for (slot, &idx) in pair.iter().enumerate() {
                    let drive = &mut self.local_drives[idx];
                    let is_safe = drive.protected_reason.is_none();
                    let frame = if drive.selected && is_safe {
                        accent_card_frame()
                    } else {
                        card_frame()
                    };
                    frame.show(&mut cols[slot], |ui| {
                        ui.set_width(ui.available_width());
                        ui.set_min_height(112.0);

                        // Row 1: Title + Status Pill
                        ui.horizontal(|ui| {
                            ui.label(subhead_text(&drive.label));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if is_safe {
                                    status_pill(ui, "SAFE (unmounted)", STATUS_SUCCESS);
                                } else {
                                    status_pill(ui, "PROTECTED", STATUS_DANGER);
                                }
                            });
                        });

                        ui.add_space(4.0);
                        // Row 2: Device path, size, type
                        ui.horizontal(|ui| {
                            ui.label(mono_text(
                                &drive.path.display().to_string(),
                                13.5,
                                ACCENT_PRIMARY,
                            ));
                            ui.label(secondary_text("•"));
                            ui.label(mono_text(
                                &format_bytes(drive.size_bytes),
                                13.5,
                                TEXT_PRIMARY,
                            ));
                            ui.label(secondary_text("•"));
                            ui.label(secondary_text(if drive.is_partition {
                                "Partition"
                            } else {
                                "Whole Disk"
                            }));
                        });

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(4.0);

                        // Row 3: Export toggle or Protection reason
                        ui.horizontal(|ui| {
                            if let Some(ref reason) = drive.protected_reason {
                                let short = truncate_end(reason, 44);
                                ui.label(
                                    RichText::new(format!("Refused: {short}"))
                                        .size(12.5)
                                        .color(STATUS_DANGER),
                                )
                                .on_hover_text(reason);
                            } else {
                                ui.add_enabled_ui(!is_running, |ui| {
                                    ui.checkbox(&mut drive.selected, "Include in export");
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let mode_col = if ro_mode {
                                        STATUS_WARNING
                                    } else {
                                        ACCENT_PRIMARY
                                    };
                                    ui.label(mono_text(
                                        if ro_mode { "RO" } else { "RW" },
                                        12.5,
                                        mode_col,
                                    ).strong());
                                });
                            }
                        });
                    });
                }
            });
            ui.add_space(GRID_GAP);
        }
    }

    fn render_drives_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(title_text("Remote Drives (WBLK Client)"));
        ui.add_space(2.0);
        ui.label(secondary_text(
            "Connect to another WBLK host (such as your MacBook running wblk-server-mac or this host on loopback) to inspect its encrypted drive catalog.",
        ));
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                ui.label(caption_text("SERVER ENDPOINT"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.remote_endpoint)
                        .desired_width(230.0)
                        .min_size(Vec2::new(230.0, CONTROL_HEIGHT))
                        .font(egui::TextStyle::Monospace),
                );
                ui.checkbox(&mut self.remote_use_tofu, "TOFU if unknown");

                if let Some(ref probe) = self.remote_probe_result {
                    status_pill(
                        ui,
                        &format!("AES-256-GCM • Ed25519 ({:.1} ms)", probe.rtt_ms),
                        STATUS_SUCCESS,
                    );
                } else if self.remote_probe_busy {
                    status_pill(ui, "Handshaking...", ACCENT_PRIMARY);
                } else if self.remote_error.is_some() {
                    status_pill(ui, "Error", STATUS_DANGER);
                } else {
                    status_pill(ui, "Offline", TEXT_MUTED);
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let scan_btn = primary_button(if self.remote_probe_busy {
                        "Scanning..."
                    } else {
                        "Scan Drives"
                    });
                    if ui.add_enabled(!self.remote_probe_busy, scan_btn).clicked() {
                        let ep = self.remote_endpoint.trim().to_string();
                        let trust = if let Some(pinned) = self.known_servers.lookup(&ep) {
                            TrustMode::PinnedKey(pinned)
                        } else if self.remote_use_tofu {
                            TrustMode::TrustOnFirstUse
                        } else {
                            self.remote_error = Some(
                                "Server not in known_servers; enable TOFU or pin key in Security & Trust".to_string(),
                            );
                            return;
                        };
                        self.trigger_remote_probe(ep, trust, false);
                    }
                });
            });

            if let Some(ref err) = self.remote_error {
                ui.add_space(8.0);
                ui.label(RichText::new(err).size(13.0).color(STATUS_DANGER));
            }
        });

        ui.add_space(16.0);

        if let Some(probe) = self.remote_probe_result.clone() {
            ui.horizontal(|ui| {
                ui.label(subhead_text(&format!(
                    "Remote Catalog ({} drives • KeyFP {})",
                    probe.body.drives.len(),
                    probe.session_fingerprint
                )));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(subtle_button("Copy Server Key")).clicked() {
                        copy_to_clipboard(ctx, &probe.server_pubkey_b64);
                        self.set_toast("Copied remote Ed25519 public key");
                    }
                });
            });
            ui.add_space(10.0);

            for pair in probe.body.drives.chunks(2) {
                ui.columns(2, |cols| {
                    for (slot, d) in pair.iter().enumerate() {
                        let is_ro = (d.flags & DRIVE_FLAG_READ_ONLY) != 0;
                        let is_odirect = (d.flags & DRIVE_FLAG_O_DIRECT) != 0
                            || (probe.body.capabilities & CAP_O_DIRECT_ACTIVE) != 0;
                        let total_bytes = d.total_blocks * d.block_size as u64;

                        card_frame().show(&mut cols[slot], |ui| {
                            ui.set_width(ui.available_width());
                            ui.set_min_height(122.0);
                            ui.horizontal(|ui| {
                                ui.label(subhead_text(&d.label));
                                ui.label(mono_text(
                                    &format!("ID #{}", d.drive_id),
                                    12.5,
                                    ACCENT_PRIMARY,
                                ));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    status_pill(
                                        ui,
                                        if is_ro { "Read-Only" } else { "Read/Write" },
                                        if is_ro { STATUS_WARNING } else { STATUS_SUCCESS },
                                    );
                                });
                            });
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.label(mono_text(&format_bytes(total_bytes), 14.0, TEXT_PRIMARY));
                                ui.label(secondary_text("•"));
                                ui.label(mono_text(
                                    &format!("{} B blocks", d.block_size),
                                    13.0,
                                    TEXT_SECONDARY,
                                ));
                                if is_odirect {
                                    ui.label(secondary_text("•"));
                                    ui.label(mono_text("O_DIRECT", 12.5, ACCENT_PRIMARY));
                                }
                            });
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                if ui.add(primary_button("Benchmark This Drive")).clicked() {
                                    if let Some(pos) = probe
                                        .body
                                        .drives
                                        .iter()
                                        .position(|x| x.drive_id == d.drive_id)
                                    {
                                        self.bench_drive_idx = pos;
                                    }
                                    self.active_tab = SidebarTab::Benchmark;
                                }
                            });
                        });
                    }
                });
                ui.add_space(GRID_GAP);
            }
        } else {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(subhead_text("No remote server connected yet"));
                ui.add_space(6.0);
                ui.label(secondary_text(
                    "Enter a WBLK endpoint above and click Scan Drives, or switch to Host Server to share this HP Pavilion's local drives.",
                ));
            });
        }
    }

    fn render_benchmark_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(title_text("Benchmark & Live Telemetry"));
        ui.add_space(2.0);
        ui.label(secondary_text(
            "Real-time server metrics from wblk-server plus direct encrypted UDP latency/throughput analysis.",
        ));
        ui.add_space(14.0);

        // Live Host Server Telemetry Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(subhead_text("Live Linux Server Telemetry"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.server_ctrl.is_running() {
                        status_pill(
                            ui,
                            &format!("{} active session(s)", self.telemetry.sessions),
                            STATUS_SUCCESS,
                        );
                    } else {
                        status_pill(ui, "Server Stopped", TEXT_MUTED);
                    }
                });
            });
            ui.add_space(12.0);

            ui.columns(4, |cols| {
                metric_tile(
                    &mut cols[0],
                    "READ THROUGHPUT",
                    &format!("{:.2} MB/s", self.telemetry.read_mb_s),
                    None,
                    ACCENT_PRIMARY,
                );
                cols[0].add_space(4.0);
                throughput_bar(&mut cols[0], self.telemetry.read_mb_s, 125.0, ACCENT_PRIMARY);

                metric_tile(
                    &mut cols[1],
                    "WRITE THROUGHPUT",
                    &format!("{:.2} MB/s", self.telemetry.write_mb_s),
                    None,
                    STATUS_SUCCESS,
                );
                cols[1].add_space(4.0);
                throughput_bar(&mut cols[1], self.telemetry.write_mb_s, 125.0, STATUS_SUCCESS);

                metric_tile(
                    &mut cols[2],
                    "NACK RETRANSMITS",
                    &format!("{} ({:.2}%)", self.telemetry.nack_retx, self.telemetry.nack_pct),
                    Some(&format!("Ring Miss: {}", self.telemetry.ring_misses)),
                    if self.telemetry.nack_retx > 0 {
                        STATUS_WARNING
                    } else {
                        TEXT_PRIMARY
                    },
                );

                let fp = if self.telemetry.key_fingerprint.is_empty() {
                    "none"
                } else {
                    &self.telemetry.key_fingerprint
                };
                metric_tile(
                    &mut cols[3],
                    "SECURITY & KEYFP",
                    &format!(
                        "{} / {}",
                        self.telemetry.auth_failures, self.telemetry.replays_dropped
                    ),
                    Some(&format!("KeyFP: {fp}")),
                    if self.telemetry.auth_failures + self.telemetry.replays_dropped > 0 {
                        STATUS_DANGER
                    } else {
                        STATUS_SUCCESS
                    },
                );
            });

            if !self.telemetry.read_history.is_empty() {
                ui.add_space(14.0);
                ui.label(caption_text("RECENT READ MB/S SPARKLINE"));
                ui.add_space(4.0);
                let (rect, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width().max(120.0), 40.0),
                    egui::Sense::hover(),
                );
                let p = ui.painter();
                p.rect_filled(rect, CornerRadius::same(6), BG_ELEVATED);
                let count = self.telemetry.read_history.len().max(1);
                let bw = (rect.width() - 8.0) / (count as f32);
                let max_val = self
                    .telemetry
                    .read_history
                    .iter()
                    .copied()
                    .fold(10.0f64, f64::max);
                for (i, &val) in self.telemetry.read_history.iter().enumerate() {
                    let frac = (val / max_val).clamp(0.05, 1.0) as f32;
                    let bh = (rect.height() - 8.0) * frac;
                    let x0 = rect.left() + 4.0 + (i as f32) * bw;
                    let bar = egui::Rect::from_min_max(
                        egui::pos2(x0 + 1.0, rect.bottom() - 4.0 - bh),
                        egui::pos2((x0 + bw - 1.0).max(x0 + 2.0), rect.bottom() - 4.0),
                    );
                    p.rect_filled(bar, CornerRadius::same(2), ACCENT_PRIMARY);
                }
            }
        });

        ui.add_space(14.0);

        // Remote Benchmark Runner Card
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(subhead_text("Encrypted UDP Benchmark Runner"));
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 18.0;

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.label(caption_text("ENDPOINT"));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.remote_endpoint)
                            .desired_width(210.0)
                            .min_size(Vec2::new(210.0, CONTROL_HEIGHT))
                            .font(egui::TextStyle::Monospace),
                    );
                });

                if let Some(ref probe) = self.remote_probe_result {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.label(caption_text("TARGET DRIVE"));
                        let sel_label = probe
                            .body
                            .drives
                            .get(self.bench_drive_idx)
                            .map(|d| format!("#{} {}", d.drive_id, d.label))
                            .unwrap_or_else(|| "Drive #0".to_string());
                        egui::ComboBox::from_id_salt("bench_drive_sel")
                            .selected_text(sel_label)
                            .show_ui(ui, |ui| {
                                for (idx, d) in probe.body.drives.iter().enumerate() {
                                    ui.selectable_value(
                                        &mut self.bench_drive_idx,
                                        idx,
                                        format!("#{} {}", d.drive_id, d.label),
                                    );
                                }
                            });
                    });
                }

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.label(caption_text("WINDOW BLOCKS"));
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        for w in [16u16, 32, 64, 128] {
                            ui.selectable_value(&mut self.bench_window_blocks, w, format!("{w}"));
                        }
                    });
                });

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.label(caption_text("TRANSFER SIZE"));
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        for m in [8u64, 16, 32, 64] {
                            ui.selectable_value(&mut self.bench_transfer_mib, m, format!("{m} MiB"));
                        }
                    });
                });
            });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 16.0;
                ui.checkbox(&mut self.bench_read_only, "Read-Only Safety");
                ui.checkbox(&mut self.bench_read_ahead, "32-Block Read-Ahead");
                ui.label(mono_text(&self.bench_status, 12.5, TEXT_SECONDARY));

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let btn = primary_button(if self.bench_busy {
                        "Benchmarking..."
                    } else {
                        "Run Benchmark"
                    });
                    if ui.add_enabled(!self.bench_busy, btn).clicked() {
                        self.trigger_benchmark();
                    }
                });
            });
        });

        if let Some(ref rep) = self.bench_report {
            ui.add_space(12.0);
            for phase in &rep.phases {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(subhead_text(&phase.name));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                mono_text(
                                    &format!(
                                        "{:.2} MB/s • {:.0} ops/s",
                                        phase.mb_per_sec, phase.ops_per_sec
                                    ),
                                    16.0,
                                    ACCENT_PRIMARY,
                                )
                                .strong(),
                            );
                        });
                    });
                    ui.add_space(8.0);
                    throughput_bar(ui, phase.mb_per_sec, 125.0, ACCENT_PRIMARY);
                    ui.add_space(10.0);
                    ui.label(mono_text(
                        &format!(
                            "avg {:.2} ms  |  p50 {:.2} ms  |  p95 {:.2} ms  |  p99 {:.2} ms  |  nacks {}  |  retx {}  |  loss {:.3}%  |  blocks {}",
                            phase.avg_ms,
                            phase.p50_ms,
                            phase.p95_ms,
                            phase.p99_ms,
                            phase.nacks,
                            phase.retransmits,
                            phase.loss_pct,
                            phase.blocks_completed,
                        ),
                        12.5,
                        TEXT_SECONDARY,
                    ));
                });
                ui.add_space(10.0);
            }
        }
    }

    fn render_security_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(title_text("Security & Trust"));
        ui.add_space(2.0);
        ui.label(secondary_text(
            "WBLK v1 cryptographic identity, hardware-accelerated AES-256-GCM parameters, and pinned servers.",
        ));
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(subhead_text("Immutable Cipher Profile"));
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);
                for pill in [
                    "X25519 Ephemeral ECDH",
                    "Ed25519 Server Pinning (TOFU)",
                    "HKDF-SHA256 Directional Keys",
                    "AES-256-GCM (24B AAD + 16B Tag)",
                    "256-Packet Anti-Replay",
                ] {
                    status_pill(ui, pill, ACCENT_PRIMARY);
                }
            });
        });

        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(subhead_text("This Machine's Server Identity (Ed25519)"));
            ui.add_space(8.0);
            ui.label(mono_text(
                &format!("Key File: {}", self.identity_key_path.display()),
                12.5,
                TEXT_SECONDARY,
            ));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(secondary_text("Pin PubKey:"));
                ui.label(mono_text(&self.server_pubkey_b64, 14.0, STATUS_SUCCESS).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button("Copy PubKey")).clicked() {
                        copy_to_clipboard(ctx, &self.server_pubkey_b64);
                        self.set_toast("Copied Ed25519 Pin PubKey");
                    }
                });
            });

            let client_cmd = format!(
                "wblk-mount --server {}:{} --server-pubkey '{}'",
                self.lan_ip,
                self.host_port.trim(),
                self.server_pubkey_b64
            );
            ui.add_space(10.0);
            elevated_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(mono_text(&client_cmd, 12.5, TEXT_PRIMARY));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(subtle_button("Copy Client Command")).clicked() {
                            copy_to_clipboard(ctx, &client_cmd);
                            self.set_toast("Copied macOS client command");
                        }
                    });
                });
            });
        });

        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(subhead_text("Pinned Remote Servers (~/.config/wblk/known_servers)"));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(subtle_button("Reload")).clicked() {
                        if let Ok(reloaded) = KnownServers::load(self.known_servers.path()) {
                            self.known_servers = reloaded;
                            self.set_toast("Reloaded known_servers");
                        }
                    }
                });
            });
            ui.add_space(10.0);

            let entries: Vec<(String, [u8; 32])> = self
                .known_servers
                .entries()
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();

            if entries.is_empty() {
                ui.label(secondary_text("No pinned remote endpoints yet."));
            } else {
                egui::Grid::new("known_servers_grid")
                    .num_columns(3)
                    .striped(true)
                    .spacing(Vec2::new(20.0, 10.0))
                    .show(ui, |ui| {
                        ui.label(caption_text("ENDPOINT"));
                        ui.label(caption_text("ED25519 PUBLIC KEY (BASE64)"));
                        ui.label(caption_text("ACTIONS"));
                        ui.end_row();

                        for (ep, pk) in entries {
                            let b64 = encode_pubkey_base64(&pk);
                            ui.label(mono_text(&ep, 13.5, ACCENT_PRIMARY));
                            ui.label(mono_text(&b64, 13.0, TEXT_PRIMARY));
                            ui.horizontal(|ui| {
                                if ui.add(subtle_button("Copy")).clicked() {
                                    copy_to_clipboard(ctx, &b64);
                                    self.set_toast("Copied key");
                                }
                                if ui.add(danger_button("Remove")).clicked() {
                                    let _ = self.known_servers.remove(&ep);
                                    self.set_toast(format!("Removed {ep}"));
                                }
                            });
                            ui.end_row();
                        }
                    });
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);
            ui.label(subhead_text("Add or Update Pinned Server"));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.label(secondary_text("Endpoint:"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_pin_endpoint)
                        .hint_text("192.168.100.50:9876")
                        .desired_width(190.0)
                        .min_size(Vec2::new(190.0, CONTROL_HEIGHT))
                        .font(egui::TextStyle::Monospace),
                );
                ui.label(secondary_text("PubKey:"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_pin_pubkey)
                        .hint_text("44-char base64 Ed25519 key")
                        .desired_width(340.0)
                        .min_size(Vec2::new(340.0, CONTROL_HEIGHT))
                        .font(egui::TextStyle::Monospace),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button("Pin Key")).clicked() {
                        let ep = self.new_pin_endpoint.trim().to_string();
                        if ep.is_empty() {
                            self.pin_form_msg =
                                Some(("Endpoint cannot be empty".to_string(), false));
                        } else {
                            match parse_pubkey_base64(&self.new_pin_pubkey) {
                                Ok(pk) => match self.known_servers.pin(&ep, &pk) {
                                    Ok(()) => {
                                        self.pin_form_msg =
                                            Some((format!("Pinned key for {ep}"), true));
                                        self.new_pin_endpoint.clear();
                                        self.new_pin_pubkey.clear();
                                    }
                                    Err(e) => {
                                        self.pin_form_msg =
                                            Some((format!("Save failed: {e}"), false));
                                    }
                                },
                                Err(e) => {
                                    self.pin_form_msg = Some((e, false));
                                }
                            }
                        }
                    }
                });
            });
            if let Some((ref msg, ok)) = self.pin_form_msg {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(msg)
                        .size(13.0)
                        .color(if ok { STATUS_SUCCESS } else { STATUS_DANGER }),
                );
            }
        });
    }

    fn render_logs_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(title_text("Activity & Logs"));
        ui.add_space(2.0);
        ui.label(secondary_text(
            "Real-time monospace event and daemon output stream.",
        ));
        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.label(secondary_text("Filter:"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.log_search)
                        .hint_text("Search text...")
                        .desired_width(210.0)
                        .min_size(Vec2::new(210.0, CONTROL_HEIGHT)),
                );
                ui.selectable_value(&mut self.log_source_filter, LogFilterSource::All, "All");
                ui.selectable_value(
                    &mut self.log_source_filter,
                    LogFilterSource::Server,
                    "Server",
                );
                ui.selectable_value(
                    &mut self.log_source_filter,
                    LogFilterSource::Client,
                    "Client",
                );
                ui.selectable_value(
                    &mut self.log_source_filter,
                    LogFilterSource::System,
                    "System",
                );
                ui.checkbox(&mut self.log_auto_scroll, "Auto-scroll");

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(danger_button("Clear")).clicked() {
                        self.logs.clear();
                    }
                    if ui.add(subtle_button("Copy All")).clicked() {
                        let all: String = self
                            .logs
                            .iter()
                            .map(|l| format!("[{}] [{}] {}\n", l.timestamp, l.source, l.message))
                            .collect();
                        copy_to_clipboard(ctx, &all);
                        self.set_toast("Copied log buffer");
                    }
                });
            });
        });

        ui.add_space(12.0);
        let q = self.log_search.trim().to_lowercase();
        let avail_h = (ui.available_height() - 16.0).max(300.0);

        egui::Frame::new()
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_min_height(avail_h);
                ScrollArea::vertical()
                    .max_height(avail_h)
                    .stick_to_bottom(self.log_auto_scroll)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for entry in &self.logs {
                            let src_ok = match self.log_source_filter {
                                LogFilterSource::All => true,
                                LogFilterSource::Server => entry.source == "Server",
                                LogFilterSource::Client => entry.source == "Client",
                                LogFilterSource::System => entry.source == "System",
                            };
                            if !src_ok {
                                continue;
                            }
                            if !q.is_empty()
                                && !entry.message.to_lowercase().contains(&q)
                                && !entry.source.to_lowercase().contains(&q)
                            {
                                continue;
                            }
                            let msg_col = match entry.level {
                                LogLevel::Info => TEXT_PRIMARY,
                                LogLevel::Warn => STATUS_WARNING,
                                LogLevel::Error => STATUS_DANGER,
                                LogLevel::Success => STATUS_SUCCESS,
                            };
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 12.0;
                                ui.add_sized(
                                    [74.0, 20.0],
                                    egui::Label::new(mono_text(
                                        &entry.timestamp,
                                        12.5,
                                        TEXT_MUTED,
                                    )),
                                );
                                ui.add_sized(
                                    [78.0, 20.0],
                                    egui::Label::new(mono_text(
                                        &format!("[{}]", entry.source),
                                        12.5,
                                        ACCENT_PRIMARY,
                                    )),
                                );
                                ui.add(
                                    egui::Label::new(mono_text(&entry.message, 13.0, msg_col))
                                        .wrap(),
                                );
                            });
                        }
                    });
            });
    }

    fn render_setup_wizard_modal(&mut self, ctx: &egui::Context) {
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("wizard_backdrop"))
            .fixed_pos(screen.min)
            .order(egui::Order::Middle)
            .show(ctx, |ui| {
                let (r, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    r,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(0, 0, 0, 175),
                );
            });

        egui::Window::new("Wireless Block Bridge — Setup & Initialization")
            .id(egui::Id::new("wblk_setup_wizard"))
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(720.0, 560.0))
            .collapsible(false)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0_f32, BORDER_ACCENT))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(title_text(if self.wizard_step == 1 {
                        "Choose Machine Role"
                    } else if self.wizard_role == WizardRole::Host {
                        "Configure Host Server"
                    } else {
                        "Connect to Remote WBLK Host"
                    }));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(subtle_button("Close")).clicked() {
                            self.wizard_open = false;
                            self.save_prefs();
                        }
                    });
                });
                ui.add_space(8.0);

                if self.wizard_step == 1 {
                    ui.label(secondary_text(
                        "Select how this HP Pavilion participates on your encrypted LAN / 5 GHz Wi-Fi storage bridge.",
                    ));
                    ui.add_space(16.0);

                    ui.columns(2, |cols| {
                        let host_sel = self.wizard_role == WizardRole::Host;
                        let hframe = if host_sel {
                            accent_card_frame()
                        } else {
                            elevated_frame()
                        };
                        let hresp = hframe
                            .show(&mut cols[0], |ui| {
                                ui.set_width(ui.available_width());
                                ui.set_min_height(225.0);
                                status_pill(ui, "RECOMMENDED FOR HP PAVILION", ACCENT_PRIMARY);
                                ui.add_space(10.0);
                                ui.label(subhead_text("Host This Machine (Server)"));
                                ui.add_space(8.0);
                                ui.label(secondary_text(
                                    "Expose local unmounted drives (Sage Cradle 2, Sage's Cradle, New Volume), an attached USB-C SSD, or a sparse test image to macOS over AES-256-GCM UDP.",
                                ));
                            })
                            .response
                            .interact(egui::Sense::click());
                        if hresp.clicked() {
                            self.wizard_role = WizardRole::Host;
                        }

                        let cli_sel = self.wizard_role == WizardRole::Client;
                        let cframe = if cli_sel {
                            accent_card_frame()
                        } else {
                            elevated_frame()
                        };
                        let cresp = cframe
                            .show(&mut cols[1], |ui| {
                                ui.set_width(ui.available_width());
                                ui.set_min_height(225.0);
                                status_pill(ui, "REMOTE STORAGE CLIENT", ACCENT_COBALT);
                                ui.add_space(10.0);
                                ui.label(subhead_text("Connect as Client"));
                                ui.add_space(8.0);
                                ui.label(secondary_text(
                                    "Connect to another WBLK v1 host (such as your MacBook running wblk-server-mac) with TOFU or explicit Ed25519 key pinning and UDP benchmarking.",
                                ));
                            })
                            .response
                            .interact(egui::Sense::click());
                        if cresp.clicked() {
                            self.wizard_role = WizardRole::Client;
                        }
                    });

                    ui.with_layout(Layout::bottom_up(Align::RIGHT), |ui| {
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add(primary_button("Next ->")).clicked() {
                                    self.wizard_step = 2;
                                }
                            });
                        });
                        ui.add_space(8.0);
                        ui.separator();
                    });
                } else if self.wizard_role == WizardRole::Host {
                    elevated_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 14.0;
                            ui.label(caption_text("TARGET"));
                            ui.selectable_value(
                                &mut self.host_mode,
                                HostMode::LocalDrives,
                                "Local Unmounted Drives",
                            );
                            ui.selectable_value(
                                &mut self.host_mode,
                                HostMode::TestImage,
                                "Sparse Test Image",
                            );
                            ui.label(caption_text("PORT"));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.host_port)
                                    .desired_width(72.0)
                                    .min_size(Vec2::new(72.0, CONTROL_HEIGHT))
                                    .font(egui::TextStyle::Monospace),
                            );
                            ui.checkbox(&mut self.host_read_only, "Read-Only");
                        });
                    });
                    ui.add_space(10.0);

                    if self.host_mode == HostMode::LocalDrives {
                        ui.label(body_text("Select Safe Unmounted Drives:"));
                        ui.add_space(4.0);
                        ScrollArea::vertical().max_height(165.0).show(ui, |ui| {
                            for d in &mut self.local_drives {
                                if d.protected_reason.is_none()
                                    && (self.show_small_drives
                                        || d.size_bytes >= 1024 * 1024 * 1024
                                        || d.selected)
                                {
                                    ui.horizontal(|ui| {
                                        ui.checkbox(
                                            &mut d.selected,
                                            format!("{} ({})", d.label, format_bytes(d.size_bytes)),
                                        );
                                        ui.label(mono_text(
                                            &d.path.display().to_string(),
                                            12.5,
                                            ACCENT_PRIMARY,
                                        ));
                                    });
                                }
                            }
                        });
                    } else {
                        ui.horizontal(|ui| {
                            ui.label(secondary_text("Path:"));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.test_image_path)
                                    .desired_width(380.0)
                                    .min_size(Vec2::new(380.0, CONTROL_HEIGHT))
                                    .font(egui::TextStyle::Monospace),
                            );
                            ui.label(secondary_text("MiB:"));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.test_image_size_mb)
                                    .desired_width(72.0)
                                    .min_size(Vec2::new(72.0, CONTROL_HEIGHT))
                                    .font(egui::TextStyle::Monospace),
                            );
                        });
                    }

                    ui.add_space(10.0);
                    elevated_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(mono_text(
                                &format!("LAN: {}:{}", self.lan_ip, self.host_port.trim()),
                                13.0,
                                ACCENT_PRIMARY,
                            ));
                            ui.separator();
                            if self.net_buffers.tuned {
                                status_pill(ui, "16 MB Buffers OK", STATUS_SUCCESS);
                            } else {
                                status_pill(ui, "Buffers < 16 MB", STATUS_WARNING);
                                if ui.add(subtle_button("Apply 16 MB Tuning")).clicked() {
                                    self.trigger_apply_net_buffers();
                                }
                            }
                        });
                        ui.add_space(6.0);
                        ui.label(mono_text(
                            &format!("Pin PubKey: {}", self.server_pubkey_b64),
                            12.5,
                            STATUS_SUCCESS,
                        ));
                    });

                    ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                        ui.horizontal(|ui| {
                            if ui.add(subtle_button("<- Back")).clicked() {
                                self.wizard_step = 1;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add(primary_button("Start Hosting Now")).clicked() {
                                    self.active_tab = SidebarTab::HostServer;
                                    self.wizard_open = false;
                                    self.start_host_server();
                                }
                            });
                        });
                        ui.add_space(8.0);
                        ui.separator();
                    });
                } else {
                    elevated_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(secondary_text("Remote Host (IP:Port):"));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.remote_endpoint)
                                    .desired_width(250.0)
                                    .min_size(Vec2::new(250.0, CONTROL_HEIGHT))
                                    .font(egui::TextStyle::Monospace),
                            );
                        });
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            ui.label(secondary_text("Trust Method:"));
                            ui.selectable_value(
                                &mut self.wizard_trust_choice,
                                ClientTrustChoice::Tofu,
                                "Trust on First Use (TOFU)",
                            );
                            ui.selectable_value(
                                &mut self.wizard_trust_choice,
                                ClientTrustChoice::ExplicitKey,
                                "Paste Server Ed25519 Key",
                            );
                        });
                        if self.wizard_trust_choice == ClientTrustChoice::ExplicitKey {
                            ui.add_space(8.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.wizard_explicit_pubkey)
                                    .hint_text("Base64 Ed25519 Pin PubKey")
                                    .desired_width(540.0)
                                    .min_size(Vec2::new(540.0, CONTROL_HEIGHT))
                                    .font(egui::TextStyle::Monospace),
                            );
                        }
                    });

                    ui.add_space(12.0);
                    if let Some(ref ok_msg) = self.wizard_probe_ok {
                        status_pill(ui, ok_msg, STATUS_SUCCESS);
                    } else if let Some(ref err_msg) = self.wizard_probe_error {
                        ui.label(RichText::new(err_msg).size(13.0).color(STATUS_DANGER));
                    }

                    ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                        ui.horizontal(|ui| {
                            if ui.add(subtle_button("<- Back")).clicked() {
                                self.wizard_step = 1;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add(subtle_button("Continue to Drives")).clicked() {
                                    self.active_tab = SidebarTab::Drives;
                                    self.wizard_open = false;
                                    self.save_prefs();
                                }
                                let test_btn = primary_button(if self.wizard_probe_busy {
                                    "Testing..."
                                } else {
                                    "Test Connection & Pin Key"
                                });
                                if ui.add_enabled(!self.wizard_probe_busy, test_btn).clicked() {
                                    let ep = self.remote_endpoint.trim().to_string();
                                    let trust = match self.wizard_trust_choice {
                                        ClientTrustChoice::Tofu => TrustMode::TrustOnFirstUse,
                                        ClientTrustChoice::ExplicitKey => {
                                            match parse_pubkey_base64(&self.wizard_explicit_pubkey)
                                            {
                                                Ok(k) => TrustMode::PinnedKey(k),
                                                Err(e) => {
                                                    self.wizard_probe_error = Some(e);
                                                    return;
                                                }
                                            }
                                        }
                                    };
                                    self.trigger_remote_probe(ep, trust, true);
                                }
                            });
                        });
                        ui.add_space(8.0);
                        ui.separator();
                    });
                }
            });
    }
}

fn truncate_end(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars || max_chars < 4 {
        return s.to_string();
    }
    let prefix: String = s.chars().take(max_chars - 3).collect();
    format!("{prefix}...")
}

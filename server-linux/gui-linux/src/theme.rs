//! Precision Storage Console design tokens and reusable egui theme helpers
//! matching `/design-system/tokens.json` and `/design-system/DESIGN_PATTERNS.md`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, RichText,
    Stroke, TextStyle, Vec2,
};

pub const BG_CANVAS: Color32 = Color32::from_rgb(0x0E, 0x11, 0x16);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(0x12, 0x16, 0x1D);
pub const BG_SURFACE: Color32 = Color32::from_rgb(0x16, 0x1B, 0x22);
pub const BG_SURFACE_HOVER: Color32 = Color32::from_rgb(0x1D, 0x24, 0x2E);
pub const BG_ELEVATED: Color32 = Color32::from_rgb(0x1F, 0x26, 0x30);

pub const BORDER_SUBTLE: Color32 = Color32::from_rgba_premultiplied(20, 20, 20, 20);
pub const BORDER_ACCENT: Color32 = Color32::from_rgba_premultiplied(20, 66, 87, 89);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF0, 0xF6, 0xFC);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0x8B, 0x94, 0x9E);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x6E, 0x76, 0x81);

pub const ACCENT_PRIMARY: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8);
pub const ACCENT_COBALT: Color32 = Color32::from_rgb(0x2F, 0x81, 0xF7);

pub const STATUS_SUCCESS: Color32 = Color32::from_rgb(0x3F, 0xB9, 0x50);
pub const STATUS_WARNING: Color32 = Color32::from_rgb(0xF0, 0xB4, 0x29);
pub const STATUS_DANGER: Color32 = Color32::from_rgb(0xF8, 0x51, 0x49);

pub const SIDEBAR_WIDTH: f32 = 240.0;
pub const GRID_GAP: f32 = 16.0;
pub const CARD_PADDING: i8 = 18;
pub const CARD_RADIUS: u8 = 12;
pub const CONTROL_RADIUS: u8 = 8;
pub const CONTROL_HEIGHT: f32 = 34.0;

fn load_first_existing_font(candidates: &[PathBuf]) -> Option<Vec<u8>> {
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }
    None
}

pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let sans_candidates = vec![
        PathBuf::from("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"),
        PathBuf::from("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
        PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    ];
    if let Some(bytes) = load_first_existing_font(&sans_candidates) {
        fonts
            .font_data
            .insert("system_sans".to_owned(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "system_sans".to_owned());
    }

    let mut mono_candidates = Vec::new();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        mono_candidates.push(
            home.join(".local/share/fonts/JetBrainsMonoNLNerdFontMono-Regular.ttf"),
        );
        mono_candidates.push(
            home.join(".local/share/fonts/JetBrainsMonoNerdFontMono-Regular.ttf"),
        );
    }
    mono_candidates.push(PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"));

    if let Some(bytes) = load_first_existing_font(&mono_candidates) {
        fonts
            .font_data
            .insert("system_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "system_mono".to_owned());
    }

    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &egui::Context) {
    configure_fonts(ctx);

    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();

    let mut text_styles: BTreeMap<TextStyle, FontId> = BTreeMap::new();
    text_styles.insert(TextStyle::Small, FontId::proportional(12.5));
    text_styles.insert(TextStyle::Body, FontId::proportional(14.5));
    text_styles.insert(TextStyle::Button, FontId::proportional(14.0));
    text_styles.insert(TextStyle::Monospace, FontId::monospace(13.5));
    text_styles.insert(TextStyle::Heading, FontId::proportional(23.0));
    style.text_styles = text_styles;

    let v = &mut style.visuals;
    v.window_fill = BG_CANVAS;
    v.panel_fill = BG_CANVAS;
    v.faint_bg_color = BG_SURFACE;
    v.extreme_bg_color = BG_CANVAS;
    v.code_bg_color = BG_ELEVATED;

    v.window_corner_radius = CornerRadius::same(CARD_RADIUS);
    v.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    v.menu_corner_radius = CornerRadius::same(CONTROL_RADIUS);

    v.widgets.noninteractive.bg_fill = BG_SURFACE;
    v.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(CONTROL_RADIUS);

    v.widgets.inactive.bg_fill = BG_ELEVATED;
    v.widgets.inactive.weak_bg_fill = BG_ELEVATED;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    v.widgets.inactive.corner_radius = CornerRadius::same(CONTROL_RADIUS);

    v.widgets.hovered.bg_fill = BG_SURFACE_HOVER;
    v.widgets.hovered.weak_bg_fill = BG_SURFACE_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_ACCENT);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    v.widgets.hovered.corner_radius = CornerRadius::same(CONTROL_RADIUS);

    v.widgets.active.bg_fill = BG_SURFACE_HOVER;
    v.widgets.active.weak_bg_fill = BG_SURFACE_HOVER;
    v.widgets.active.bg_stroke = Stroke::new(1.2_f32, ACCENT_PRIMARY);
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    v.widgets.active.corner_radius = CornerRadius::same(CONTROL_RADIUS);

    v.selection.bg_fill = Color32::from_rgba_unmultiplied(0x2F, 0x81, 0xF7, 90);
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT_PRIMARY);

    style.spacing.item_spacing = Vec2::new(12.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.spacing.interact_size = Vec2::new(40.0, CONTROL_HEIGHT);
    style.spacing.indent = 16.0;
    style.spacing.text_edit_width = 240.0;

    ctx.set_style(style);
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
}

pub fn accent_card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER_ACCENT))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
}

pub fn elevated_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(CONTROL_RADIUS))
        .inner_margin(Margin::same(12))
}

pub fn title_text(text: &str) -> RichText {
    RichText::new(text).size(23.0).strong().color(TEXT_PRIMARY)
}

pub fn subhead_text(text: &str) -> RichText {
    RichText::new(text).size(16.0).strong().color(TEXT_PRIMARY)
}

pub fn body_text(text: &str) -> RichText {
    RichText::new(text).size(14.5).color(TEXT_PRIMARY)
}

pub fn secondary_text(text: &str) -> RichText {
    RichText::new(text).size(13.5).color(TEXT_SECONDARY)
}

pub fn caption_text(text: &str) -> RichText {
    RichText::new(text).size(11.5).strong().color(TEXT_MUTED)
}

pub fn mono_text(text: &str, size: f32, color: Color32) -> RichText {
    RichText::new(text)
        .font(FontId::monospace(size))
        .color(color)
}

pub fn primary_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).size(13.5).strong().color(Color32::WHITE))
        .fill(ACCENT_COBALT)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x58, 0xA6, 0xFF)))
        .corner_radius(CornerRadius::same(CONTROL_RADIUS))
        .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

pub fn danger_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).size(13.5).strong().color(STATUS_DANGER))
        .fill(Color32::from_rgba_unmultiplied(0xF8, 0x51, 0x49, 28))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(0xF8, 0x51, 0x49, 120),
        ))
        .corner_radius(CornerRadius::same(CONTROL_RADIUS))
        .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

pub fn subtle_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).size(13.5).color(TEXT_PRIMARY))
        .fill(BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(CONTROL_RADIUS))
        .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

pub fn status_pill(ui: &mut egui::Ui, label: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 32);
    let border = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 100);
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(255))
        .inner_margin(Margin::symmetric(11, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 7.0;
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 4.0, color);
                ui.label(RichText::new(label).size(12.0).strong().color(color));
            });
        });
}

pub fn metric_tile(
    ui: &mut egui::Ui,
    title: &str,
    value: &str,
    sub_label: Option<&str>,
    color: Color32,
) {
    elevated_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(72.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.label(caption_text(title));
            ui.label(mono_text(value, 22.0, color).strong());
            if let Some(sub) = sub_label {
                ui.label(mono_text(sub, 12.0, TEXT_SECONDARY));
            }
        });
    });
}

pub fn throughput_bar(ui: &mut egui::Ui, value_mb_s: f64, scale_max_mb_s: f64, color: Color32) {
    let desired = Vec2::new(ui.available_width().max(60.0), 9.0);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(4), BG_ELEVATED);
    let ratio = (value_mb_s / scale_max_mb_s.max(1.0)).clamp(0.0, 1.0) as f32;
    if ratio > 0.0 {
        let mut fill_rect = rect;
        fill_rect.set_width((rect.width() * ratio).max(6.0));
        painter.rect_filled(fill_rect, CornerRadius::same(4), color);
    }
}

pub fn copy_to_clipboard(ctx: &egui::Context, text: &str) {
    ctx.copy_text(text.to_string());
    let owned = text.to_string();
    std::thread::spawn(move || {
        use std::io::Write;
        for (cmd, args) in [
            ("wl-copy", &[][..]),
            ("xclip", &["-selection", "clipboard"][..]),
        ] {
            if let Ok(mut child) = Command::new(cmd)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(owned.as_bytes());
                }
                let _ = child.wait();
                break;
            }
        }
    });
}

pub fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{bytes} B")
    }
}

/// Generates a 64x64 RGBA window icon matching the obsidian + cyan wireless-over-SSD aesthetic.
pub fn build_window_icon_rgba() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    let s = size as f32;

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;

            let pad = 3.0;
            let r = 14.0;
            let dx = (fx - s * 0.5).abs() - (s * 0.5 - pad - r);
            let dy = (fy - s * 0.5).abs() - (s * 0.5 - pad - r);
            let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - r;
            if dist > 0.8 {
                continue;
            }

            let alpha = ((0.8 - dist).clamp(0.0, 1.0) * 255.0) as u8;
            let t = (fx + fy) / (2.0 * s);
            let mut red = 20.0 * (1.0 - t) + 10.0 * t;
            let mut green = 28.0 * (1.0 - t) + 15.0 * t;
            let mut blue = 41.0 * (1.0 - t) + 23.0 * t;

            let glow_d = ((fx - s * 0.5).hypot(fy - s * 0.35) / (s * 0.45)).clamp(0.0, 1.0);
            let glow = (1.0 - glow_d) * (1.0 - glow_d) * 0.25;
            red += 56.0 * glow;
            green += 189.0 * glow;
            blue += 248.0 * glow;

            if dist > -1.3 {
                red = 56.0 * 0.65 + red * 0.35;
                green = 189.0 * 0.65 + green * 0.35;
                blue = 248.0 * 0.65 + blue * 0.35;
            }

            let in_drive_box = (14.0..=50.0).contains(&fx) && (38.0..=51.0).contains(&fy);
            if in_drive_box {
                let on_edge = fx <= 15.6 || fx >= 48.4 || fy <= 39.6 || fy >= 49.4;
                if on_edge {
                    red = 230.0;
                    green = 238.0;
                    blue = 248.0;
                } else {
                    red = 35.0;
                    green = 46.0;
                    blue = 62.0;
                }
                if (fx - 20.0).hypot(fy - 44.5) <= 2.1 {
                    red = 0x3F as f32;
                    green = 0xB9 as f32;
                    blue = 0x50 as f32;
                }
            }

            let adx = fx - 32.0;
            let ady = 35.0 - fy;
            if ady > 0.0 && adx.abs() <= ady * 1.15 {
                let ad = adx.hypot(ady);
                for arc_r in [8.5f32, 14.5f32, 20.5f32] {
                    if (ad - arc_r).abs() <= 1.35 {
                        red = 0x38 as f32;
                        green = 0xBD as f32;
                        blue = 0xF8 as f32;
                    }
                }
            }

            let idx = (y * size + x) * 4;
            rgba[idx] = red.clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = green.clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = blue.clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = alpha;
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

//! egui pencereleri. Her biri kendi sürecinde çalışır.

pub mod prompt;
pub mod settings;

use crate::{
    config::{Lang, Theme},
    icon,
};
use eframe::egui::{self, Color32, RichText};

pub const ACCENT: Color32 = Color32::from_rgb(15, 98, 196);
pub const OK: Color32 = Color32::from_rgb(22, 150, 80);
pub const WARN: Color32 = Color32::from_rgb(200, 120, 0);
pub const BAD: Color32 = Color32::from_rgb(214, 48, 49);

pub fn viewport(title: &str, size: [f32; 2]) -> egui::ViewportBuilder {
    egui::ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(size)
        .with_app_id("signmate")
        .with_icon(egui::IconData { rgba: icon::rgba(64, false), width: 64, height: 64 })
}

pub fn style(ctx: &egui::Context, theme: Theme) {
    ctx.set_theme(match theme {
        Theme::System => egui::ThemePreference::System,
        Theme::Light => egui::ThemePreference::Light,
        Theme::Dark => egui::ThemePreference::Dark,
    });
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 8.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 28.0;
        for (style, size) in [
            (egui::TextStyle::Body, 14.0),
            (egui::TextStyle::Button, 14.0),
            (egui::TextStyle::Small, 12.0),
            (egui::TextStyle::Monospace, 12.5),
            (egui::TextStyle::Heading, 20.0),
        ] {
            if let Some(f) = s.text_styles.get_mut(&style) {
                f.size = size;
            }
        }
    });
}

pub fn primary(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text).color(Color32::WHITE).strong()).fill(ACCENT)
}

/// Renkli durum noktası + metin.
pub fn dot(ui: &mut egui::Ui, color: Color32, text: impl Into<egui::WidgetText>) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 18.0), egui::Sense::hover());
        ui.painter().circle_filled(r.center(), 4.5, color);
        ui.add(egui::Label::new(text).wrap());
    });
}

pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::group(ui.style())
        .inner_margin(12)
        .corner_radius(8)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn date(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(|d| format!("{:02}.{:02}.{}", d.day(), u8::from(d.month()), d.year()))
        .unwrap_or_default()
}

/// Sertifikanın iki satırlık özeti.
pub fn cert_label(c: &crate::proto::Cert, lang: Lang) -> String {
    let mut s = format!("{}\n{} · {}", c.subject, c.issuer, date(c.not_after));
    if c.qualified {
        s += lang.t(" · nitelikli", " · qualified");
    }
    if c.expired {
        s += lang.t(" · SÜRESİ GEÇMİŞ", " · EXPIRED");
    }
    s
}

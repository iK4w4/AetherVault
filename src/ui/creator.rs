//! The credit line — "v2.0.0 · Made by iK4w4" with Telegram and
//! GitHub buttons — and the always-visible support handle.

use eframe::egui::Ui;

use super::fonts::{sans, Weight};
use super::icons::Icon;
use super::notices::Notices;
use super::style::Theme;
use super::widgets::button::Button;

pub const SUPPORT_HANDLE: &str = "@AskKawaBot";
const TELEGRAM_URL: &str = "https://t.me/iK4w4";
const SUPPORT_URL: &str = "https://t.me/AskKawaBot";
const GITHUB_URL: &str = "https://github.com/iK4w4";

fn open(url: &str, notices: &mut Notices) {
    if let Err(e) = crate::platform::open::url(url) {
        notices.toast(e);
    }
}

/// Centred credit row: version · Made by iK4w4 · [Telegram] [GitHub],
/// then the support line under it.
pub fn credit(ui: &mut Ui, th: &Theme, notices: &mut Notices) {
    let line = format!("v{} · Made by iK4w4", super::VERSION);
    let lg = super::widgets::galley(ui, &line, sans(11.0, Weight::Medium), th.muted);
    let width = lg.size().x + 8.0 + 30.0 + 8.0 + 30.0;
    ui.horizontal(|ui| {
        ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
        super::widgets::text(ui, &line, sans(11.0, Weight::Medium), th.muted);
        ui.add_space(8.0);
        if Button::icon_only(Icon::Telegram, 30.0)
            .icon_size(14.0)
            .size(30.0, 0.0, 10.0)
            .color(th.muted)
            .tooltip("Telegram: @iK4w4")
            .show(ui, th)
            .clicked()
        {
            open(TELEGRAM_URL, notices);
        }
        ui.add_space(8.0);
        if Button::icon_only(Icon::Github, 30.0)
            .icon_size(14.0)
            .size(30.0, 0.0, 10.0)
            .color(th.muted)
            .tooltip("GitHub: iK4w4")
            .show(ui, th)
            .clicked()
        {
            open(GITHUB_URL, notices);
        }
    });
    ui.add_space(2.0);
    let support = format!("Support: {SUPPORT_HANDLE}");
    let sg = super::widgets::galley(ui, &support, sans(11.0, Weight::SemiBold), th.accent);
    ui.horizontal(|ui| {
        ui.add_space(((ui.available_width() - sg.size().x - 16.0) / 2.0).max(0.0));
        if Button::new(&support)
            .kind(super::widgets::button::Kind::Link)
            .size(20.0, 8.0, 6.0)
            .font(sans(11.0, Weight::SemiBold))
            .tooltip("Open the support bot on Telegram")
            .show(ui, th)
            .clicked()
        {
            open(SUPPORT_URL, notices);
        }
    });
}

/// One-line credit for narrow windows (the sidebar is a rail there):
/// version · Made by iK4w4 [Telegram] [GitHub] · Support handle.
pub fn credit_inline(ui: &mut Ui, th: &Theme, notices: &mut Notices) {
    let left = format!("v{} · Made by iK4w4", super::VERSION);
    let right = format!("Support: {SUPPORT_HANDLE}");
    let lw = super::widgets::galley(ui, &left, sans(11.0, Weight::Medium), th.muted)
        .size()
        .x;
    let rw = super::widgets::galley(ui, &right, sans(11.0, Weight::SemiBold), th.accent)
        .size()
        .x
        + 12.0;
    let total = lw + 8.0 + 26.0 + 6.0 + 26.0 + 14.0 + rw;
    ui.horizontal_centered(|ui| {
        ui.add_space(((ui.available_width() - total) / 2.0).max(0.0));
        super::widgets::text(ui, &left, sans(11.0, Weight::Medium), th.muted);
        ui.add_space(8.0);
        if Button::icon_only(Icon::Telegram, 26.0)
            .icon_size(12.0)
            .size(26.0, 0.0, 9.0)
            .color(th.muted)
            .tooltip("Telegram: @iK4w4")
            .show(ui, th)
            .clicked()
        {
            open(TELEGRAM_URL, notices);
        }
        ui.add_space(6.0);
        if Button::icon_only(Icon::Github, 26.0)
            .icon_size(12.0)
            .size(26.0, 0.0, 9.0)
            .color(th.muted)
            .tooltip("GitHub: iK4w4")
            .show(ui, th)
            .clicked()
        {
            open(GITHUB_URL, notices);
        }
        ui.add_space(8.0);
        if Button::new(&right)
            .kind(super::widgets::button::Kind::Link)
            .size(20.0, 6.0, 6.0)
            .font(sans(11.0, Weight::SemiBold))
            .show(ui, th)
            .clicked()
        {
            open(SUPPORT_URL, notices);
        }
    });
}

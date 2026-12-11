//! The credit line — "v2.0.1 · Made by iK4w4" with Telegram and
//! GitHub buttons — and the always-visible support handle.
//!
//! One style everywhere, matching the sidebar footer's credit
//! and support rows: credit text on the left edge, ICON_BTN
//! Telegram and GitHub buttons ending on the right edge, then
//! a quiet support row (muted label, accent handle link).
//! Same 11 pt type, same `ui::layout` tokens, same
//! muted/accent tokens (both contrast-ensured to 4.5:1 in
//! `theme::palette`).
//!
//! Every row is painted into an exact, measured rect — no
//! horizontal flow layout and no `widgets::text` truncate
//! label, which used to claim the full row width and wrap the
//! support handle under its label, indented. Label and handle
//! are measured with `galley` and placed side by side, so
//! "Support: @AskKawaBot" is one row at any zoom.
//!
//! This module is also the single source of truth for the
//! three destinations; the sidebar footer imports them here.

use eframe::egui::{Id, Pos2, Rect, Sense, Ui, Vec2};

use super::fonts::{sans, Weight};
use super::icons::Icon;
use super::layout::{self, space};
use super::notices::Notices;
use super::style::Theme;
use super::widgets::button::{Button, Kind};

pub const SUPPORT_HANDLE: &str = "@AskKawaBot";
pub const TELEGRAM_URL: &str = "https://t.me/iK4w4";
pub const SUPPORT_URL: &str = "https://t.me/AskKawaBot";
pub const GITHUB_URL: &str = "https://github.com/iK4w4";

/// Both icon buttons plus the gap between them.
const ICON_PAIR_W: f32 = layout::ICON_BTN + space::XS + layout::ICON_BTN;

pub fn open(url: &str, notices: &mut Notices) {
    if let Err(e) = crate::platform::open::url(url) {
        notices.toast(e);
    }
}

fn credit_line() -> String {
    format!("v{} · Made by iK4w4", super::VERSION)
}

fn text_width(ui: &Ui, text: &str, weight: Weight, color: eframe::egui::Color32) -> f32 {
    super::widgets::galley(ui, text, sans(11.0, weight), color)
        .size()
        .x
}

/// The Telegram + GitHub pair ending flush at `right`, centred
/// on `center_y`. `salt` keeps the two surfaces' ids apart.
fn icon_pair(
    ui: &mut Ui,
    th: &Theme,
    notices: &mut Notices,
    salt: &str,
    right: f32,
    center_y: f32,
) {
    for (i, (icon, tip, url)) in [
        (Icon::Telegram, "Telegram: @iK4w4", TELEGRAM_URL),
        (Icon::Github, "GitHub: iK4w4", GITHUB_URL),
    ]
    .into_iter()
    .enumerate()
    {
        let x = right - ICON_PAIR_W + i as f32 * (layout::ICON_BTN + space::XS);
        let rect = Rect::from_min_size(
            Pos2::new(x, center_y - layout::ICON_BTN / 2.0),
            Vec2::splat(layout::ICON_BTN),
        );
        if Button::icon_only(icon, layout::ICON_BTN)
            .icon_size(layout::ICON_S)
            .size(layout::ICON_BTN, 0.0, layout::RADIUS_S)
            .color(th.muted)
            .tooltip(tip)
            .show_at(ui, th, rect, Id::unique(("creator", salt, tip)))
            .clicked()
        {
            open(url, notices);
        }
    }
}

/// Measured width of "Support: @AskKawaBot" (label + gap +
/// handle glyphs).
fn support_width(ui: &Ui, th: &Theme) -> f32 {
    text_width(ui, "Support:", Weight::Medium, th.muted)
        + space::XXS
        + text_width(ui, SUPPORT_HANDLE, Weight::SemiBold, th.accent)
}

/// "Support: @AskKawaBot" with the label's left edge at `left`,
/// centred on `center_y`, in a TEXT_ROW_H row. Always visible,
/// always one row: both parts are measured and placed, never
/// flowed. The link button centres its glyph in its rect
/// (with a 4 pt floor), so the rect is widened by XXS each
/// side to put the glyph exactly after the label gap.
fn support(ui: &mut Ui, th: &Theme, notices: &mut Notices, salt: &str, left: f32, center_y: f32) {
    let row = Rect::from_min_size(
        Pos2::new(left, center_y - layout::TEXT_ROW_H / 2.0),
        Vec2::new(support_width(ui, th), layout::TEXT_ROW_H),
    );
    let label_font = sans(11.0, Weight::Medium);
    let label_w = text_width(ui, "Support:", Weight::Medium, th.muted);
    super::widgets::text_in(
        ui,
        Rect::from_min_size(row.min, Vec2::new(label_w, row.height())),
        "Support:",
        label_font,
        th.muted,
    );
    let handle_font = sans(11.0, Weight::SemiBold);
    let handle_w = text_width(ui, SUPPORT_HANDLE, Weight::SemiBold, th.accent);
    let handle = Rect::from_min_size(
        Pos2::new(left + label_w, row.top()),
        Vec2::new(handle_w + 2.0 * space::XXS, row.height()),
    );
    if Button::new(SUPPORT_HANDLE)
        .kind(Kind::Link)
        .size(layout::TEXT_ROW_H, 0.0, layout::RADIUS_S)
        .font(handle_font)
        .tooltip("Open the support bot on Telegram")
        .show_at(ui, th, handle, Id::unique(("creator-support", salt)))
        .clicked()
    {
        open(SUPPORT_URL, notices);
    }
}

/// Lock-screen credit: the sidebar footer's credit and support
/// rows, in a column as wide as the lock card above them (the
/// card's own 448 pt cap and 48 pt window margin, owned by
/// `lock.rs`), so both rows share the card's left and right
/// edges. The caller centres the column; each row is allocated
/// at its exact token height and painted from the allocated
/// rect, so nothing here depends on flow layout.
pub fn credit(ui: &mut Ui, th: &Theme, notices: &mut Notices) {
    let col_w = 448.0f32.min((ui.available_width() - 48.0).max(0.0));
    let line = credit_line();

    let (row, _) = ui.allocate_exact_size(Vec2::new(col_w, layout::ICON_BTN), Sense::hover());
    let text_w = text_width(ui, &line, Weight::Medium, th.muted)
        .min((col_w - ICON_PAIR_W - space::XS).max(0.0));
    super::widgets::text_in(
        ui,
        Rect::from_min_size(row.min, Vec2::new(text_w, row.height())),
        &line,
        sans(11.0, Weight::Medium),
        th.muted,
    );
    icon_pair(ui, th, notices, "lock", row.right(), row.center().y);

    ui.add_space(space::XXS);
    let (row, _) = ui.allocate_exact_size(Vec2::new(col_w, layout::TEXT_ROW_H), Sense::hover());
    support(ui, th, notices, "lock", row.left(), row.center().y);
}

/// One-line credit for narrow windows (the sidebar is a rail
/// there): credit and support on the left, icon buttons on
/// the right, in the window's bottom strip. Insets are
/// PANE_PAD_X on both sides. The credit text is the only part
/// allowed to shrink (clipped in its measured rect); support
/// and the icon buttons always keep their full width, so the
/// strip can never wrap or push them off the edge.
pub fn credit_inline(ui: &mut Ui, th: &Theme, notices: &mut Notices) {
    let avail = ui.available_rect_before_wrap();
    let row_h = layout::ICON_BTN.min(avail.height().max(0.0));
    let row = Rect::from_min_size(
        Pos2::new(avail.left(), avail.center().y - row_h / 2.0),
        Vec2::new(avail.width(), row_h),
    );
    ui.allocate_rect(row, Sense::hover());

    let line = credit_line();
    let support_w = support_width(ui, th);
    let left = row.left() + layout::PANE_PAD_X;
    let right = row.right() - layout::PANE_PAD_X;
    // Credit gets what is left after support, the icon pair
    // and the gaps between the three groups.
    let credit_w = text_width(ui, &line, Weight::Medium, th.muted).min(
        (right - left - support_w - ICON_PAIR_W - space::M - space::XS).max(0.0),
    );
    super::widgets::text_in(
        ui,
        Rect::from_min_size(
            Pos2::new(left, row.top()),
            Vec2::new(credit_w, row.height()),
        ),
        &line,
        sans(11.0, Weight::Medium),
        th.muted,
    );
    support(
        ui,
        th,
        notices,
        "inline",
        left + credit_w + space::M,
        row.center().y,
    );
    icon_pair(ui, th, notices, "inline", right, row.center().y);
}

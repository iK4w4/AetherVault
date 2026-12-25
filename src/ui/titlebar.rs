//! The frameless window's title bar: mark, name, "ON THIS COMPUTER",
//! drag to move, double-click to maximise, and the three caption
//! buttons (minimise, maximise/restore, close — close quits).
//! Also the resize edges a frameless window needs.
//!
//! Layout is `ui::layout` tokens only: PANE_PAD_X left inset,
//! ICON_COL mark, XS gaps, ICON_BTN_L-wide caption buttons
//! flush with the right edge, everything vertically centred
//! on the bar height. All painted into exact rects — no flow
//! layout, so nothing can wrap or drift off the baseline.

use eframe::egui::{
    self, Color32, CursorIcon, Id, Pos2, Rect, ResizeDirection, Sense, Ui, Vec2, ViewportCommand,
};

use super::fonts::{sans, Weight};
use super::icons::{self, Icon};
use super::layout::{self, space};
use super::style::Theme;
use super::widgets::tooltip;

/// Bar height: the compact button height, so the mark and the
/// caption glyphs centre on the same row rhythm as the panes.
pub const HEIGHT: f32 = layout::BTN_H_S;
/// Caption button width (full bar height, standard Windows
/// caption proportions at this bar height).
const CAPTION_W: f32 = layout::ICON_BTN_L;

/// Returns true when the close button was pressed.
pub fn show(ui: &mut Ui, th: &Theme) -> bool {
    let full = ui.max_rect();
    let bar = Rect::from_min_size(full.min, Vec2::new(full.width(), HEIGHT));
    let ctx = ui.ctx().clone();
    let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

    // Drag surface only: not a tab stop (the caption buttons are).
    let drag = ui.interact(bar, Id::unique("titlebar-drag"), Sense::CLICK | Sense::DRAG);
    if drag.double_clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized));
    } else if drag.drag_started() {
        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
    }
    ui.painter().hline(
        bar.x_range(),
        bar.bottom(),
        egui::Stroke::new(1.0, th.divider),
    );

    // Mark on the PANE_PAD_X inset, centred on the bar; the
    // glyph is ICON inside it. Name after an XS gap, tag after
    // an S gap; both centred on the bar, so mark, name and tag
    // share one baseline row.
    let mark = Rect::from_center_size(
        Pos2::new(
            bar.left() + layout::PANE_PAD_X + layout::ICON_COL / 2.0,
            bar.center().y,
        ),
        Vec2::splat(layout::ICON_COL),
    );
    // The one brand tile, identical in light and dark (see
    // `sidebar::logo`) — not a theme-tinted glyph tile.
    super::vault::sidebar::logo(ui, th, mark);
    // Caption buttons own the right 3xCAPTION_W; nothing may
    // paint there (XS clear of them).
    let text_limit = bar.right() - 3.0 * CAPTION_W - space::XS;
    let name_x = mark.right() + space::XS;
    let nw = super::widgets::galley(ui, "AetherVault", sans(13.0, Weight::Bold), th.text)
        .size()
        .x;
    // Elides with "…" on a narrow window instead of a hard clip.
    super::widgets::text_in(
        ui,
        Rect::from_min_max(
            Pos2::new(name_x, bar.top()),
            Pos2::new(text_limit, bar.bottom()),
        ),
        "AetherVault",
        sans(13.0, Weight::Bold),
        th.text,
    );
    let mut job = egui::text::LayoutJob::default();
    job.append(
        "ON THIS COMPUTER",
        0.0,
        egui::TextFormat {
            font_id: sans(10.0, Weight::SemiBold),
            color: th.subtle,
            extra_letter_spacing: 1.8,
            ..Default::default()
        },
    );
    let tag = ui.painter().layout_job(job);
    let tag_x = name_x + nw + space::S;
    if tag_x + tag.size().x <= text_limit {
        ui.painter().galley(
            Pos2::new(tag_x, bar.center().y - tag.size().y / 2.0),
            tag,
            th.subtle,
        );
    }

    let mut closed = false;
    let buttons: [(Icon, &str, u8); 3] = [
        (Icon::Minus, "Minimize", 0),
        (
            if maximized {
                Icon::Minimize
            } else {
                Icon::Maximize
            },
            if maximized { "Restore" } else { "Maximize" },
            1,
        ),
        (Icon::X, "Close", 2),
    ];
    for (i, (icon, tip, which)) in buttons.iter().enumerate() {
        // Flush with the right edge, full bar height, glyph
        // centred: caption row and title row share the centre.
        let r = Rect::from_min_size(
            Pos2::new(bar.right() - (3 - i) as f32 * CAPTION_W, bar.top()),
            Vec2::new(CAPTION_W, HEIGHT),
        );
        let resp = ui.interact(r, Id::unique(("caption", which)), Sense::click());
        let close = *which == 2;
        let fg = if resp.hovered() {
            if close {
                ui.painter()
                    .rect_filled(r, 0.0, Color32::from_rgb(0xe8, 0x11, 0x23));
                Color32::WHITE
            } else {
                ui.painter().rect_filled(r, 0.0, th.hover_wash());
                th.text
            }
        } else {
            th.muted
        };
        icons::paint(
            ui.painter(),
            Rect::from_center_size(r.center(), Vec2::splat(layout::ICON_BTN_GLYPH)),
            *icon,
            fg,
            false,
            th.bg,
        );
        tooltip::show(ui, th, &resp, tip, true);
        if resp.has_focus() {
            super::widgets::focus_ring(ui, th, r.shrink(space::XXS), space::XS);
        }
        super::widgets::name_widget(&resp, egui::Role::Button, true, tip);
        if resp.clicked() {
            match which {
                0 => ctx.send_viewport_cmd(ViewportCommand::Minimized(true)),
                1 => ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized)),
                _ => closed = true,
            }
        }
    }
    closed
}

/// Invisible 5-pt resize handles along the window border.
pub fn resize_edges(ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    if ctx.input(|i| i.viewport().maximized.unwrap_or(false)) {
        return;
    }
    let r = ui.max_rect();
    // Hit-area slop, not visual layout: 5 pt edges, 10 pt corners.
    let e = 5.0;
    let zones = [
        (
            Rect::from_min_max(r.min, Pos2::new(r.left() + e * 2.0, r.top() + e * 2.0)),
            ResizeDirection::NorthWest,
            CursorIcon::ResizeNorthWest,
        ),
        (
            Rect::from_min_max(
                Pos2::new(r.right() - e * 2.0, r.top()),
                Pos2::new(r.right(), r.top() + e * 2.0),
            ),
            ResizeDirection::NorthEast,
            CursorIcon::ResizeNorthEast,
        ),
        (
            Rect::from_min_max(
                Pos2::new(r.left(), r.bottom() - e * 2.0),
                Pos2::new(r.left() + e * 2.0, r.bottom()),
            ),
            ResizeDirection::SouthWest,
            CursorIcon::ResizeSouthWest,
        ),
        (
            Rect::from_min_max(Pos2::new(r.right() - e * 2.0, r.bottom() - e * 2.0), r.max),
            ResizeDirection::SouthEast,
            CursorIcon::ResizeSouthEast,
        ),
        (
            Rect::from_min_max(r.min, Pos2::new(r.right(), r.top() + e)),
            ResizeDirection::North,
            CursorIcon::ResizeVertical,
        ),
        (
            Rect::from_min_max(Pos2::new(r.left(), r.bottom() - e), r.max),
            ResizeDirection::South,
            CursorIcon::ResizeVertical,
        ),
        (
            Rect::from_min_max(r.min, Pos2::new(r.left() + e, r.bottom())),
            ResizeDirection::West,
            CursorIcon::ResizeHorizontal,
        ),
        (
            Rect::from_min_max(Pos2::new(r.right() - e, r.top()), r.max),
            ResizeDirection::East,
            CursorIcon::ResizeHorizontal,
        ),
    ];
    for (i, (zone, dir, cursor)) in zones.into_iter().enumerate() {
        // Resize handles are pointer-only: never tab stops.
        let resp = ui
            .interact(zone, Id::unique(("resize", i)), Sense::DRAG)
            .on_hover_cursor(cursor);
        if resp.drag_started() {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
        }
    }
}

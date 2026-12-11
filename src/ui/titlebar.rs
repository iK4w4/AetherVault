//! The frameless window's title bar: mark, name, "LOCAL VAULT",
//! drag to move, double-click to maximise, and the three caption
//! buttons (minimise, maximise/restore, close — close quits).
//! Also the resize edges a frameless window needs.

use eframe::egui::{
    self, Color32, CursorIcon, Id, Pos2, Rect, ResizeDirection, Sense, Ui, Vec2, ViewportCommand,
};

use super::fonts::{sans, Weight};
use super::icons::{self, Icon};
use super::neu::{self, Depth};
use super::style::Theme;
use super::widgets::tooltip;

pub const HEIGHT: f32 = 36.0;

/// Returns true when the close button was pressed.
pub fn show(ui: &mut Ui, th: &Theme) -> bool {
    let full = ui.max_rect();
    let bar = Rect::from_min_size(full.min, Vec2::new(full.width(), HEIGHT));
    let ctx = ui.ctx().clone();
    let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

    let drag = ui.interact(bar, Id::unique("titlebar-drag"), Sense::click_and_drag());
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

    let mark = Rect::from_min_size(
        Pos2::new(bar.left() + 12.0, bar.center().y - 11.0),
        Vec2::splat(22.0),
    );
    neu::surface(ui.painter(), th, mark, 7.0, Depth::RaisedXs, th.bg);
    icons::paint(
        ui.painter(),
        mark.shrink(5.0),
        Icon::ShieldCheck,
        th.accent,
        false,
        th.bg,
    );
    let name = super::widgets::galley(ui, "AetherVault", sans(13.0, Weight::Bold), th.text);
    let nw = name.size().x;
    ui.painter().galley(
        Pos2::new(mark.right() + 10.0, bar.center().y - name.size().y / 2.0),
        name,
        th.text,
    );
    let mut job = egui::text::LayoutJob::default();
    job.append(
        "LOCAL VAULT",
        0.0,
        egui::TextFormat {
            font_id: sans(10.0, Weight::SemiBold),
            color: th.subtle,
            extra_letter_spacing: 1.8,
            ..Default::default()
        },
    );
    let tag = ui.painter().layout_job(job);
    ui.painter().galley(
        Pos2::new(
            mark.right() + 10.0 + nw + 10.0,
            bar.center().y - tag.size().y / 2.0,
        ),
        tag,
        th.subtle,
    );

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
        let r = Rect::from_min_size(
            Pos2::new(bar.right() - (3 - i) as f32 * 44.0, bar.top()),
            Vec2::new(44.0, HEIGHT),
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
            Rect::from_center_size(r.center(), Vec2::splat(15.0)),
            *icon,
            fg,
            false,
            th.bg,
        );
        tooltip::show(ui, th, &resp, tip, true);
        if resp.has_focus() {
            super::widgets::focus_ring(ui, th, r.shrink(4.0), 6.0);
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
        let resp = ui
            .interact(zone, Id::unique(("resize", i)), Sense::drag())
            .on_hover_cursor(cursor);
        if resp.drag_started() {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
        }
    }
}

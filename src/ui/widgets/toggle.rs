//! The switch row (`NeuSwitch`: an inset row with a groove and a
//! sliding knob) and the checkbox (`NeuCheckbox`).

use eframe::egui::{self, CursorIcon, Pos2, Rect, Response, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::icons::{self, Icon};
use super::super::neu::{self, Depth};
use super::super::style::{over, Theme};

pub fn switch_row(
    ui: &mut Ui,
    th: &Theme,
    on: &mut bool,
    label: &str,
    description: Option<&str>,
    enabled: bool,
) -> Response {
    let width = ui.available_width();
    let label_g = super::galley(ui, label, sans(14.0, Weight::Medium), th.text);
    let desc_g = description.map(|d| {
        ui.painter().layout(
            d.to_string(),
            sans(12.0, Weight::Regular),
            th.muted,
            width - 32.0 - 64.0,
        )
    });
    let h = 24.0 + label_g.size().y + desc_g.as_ref().map_or(0.0, |g| g.size().y + 2.0);
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(width, h.max(48.0)),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let mut painter = ui.painter().clone();
    if !enabled {
        painter.multiply_opacity(0.5);
    }
    neu::surface(&painter, th, rect, 14.0, Depth::InsetSm, th.bg);
    let text_h = label_g.size().y + desc_g.as_ref().map_or(0.0, |g| g.size().y + 2.0);
    let mut y = rect.center().y - text_h / 2.0;
    let lh = label_g.size().y;
    painter.galley(Pos2::new(rect.left() + 16.0, y), label_g, th.text);
    y += lh + 2.0;
    if let Some(g) = desc_g {
        painter.galley(Pos2::new(rect.left() + 16.0, y), g, th.muted);
    }
    let groove = Rect::from_center_size(
        Pos2::new(rect.right() - 16.0 - 24.0, rect.center().y),
        Vec2::new(48.0, 28.0),
    );
    neu::surface(
        &painter,
        th,
        groove,
        14.0,
        Depth::InsetSm,
        if *on {
            over(th.accent_soft, th.bg)
        } else {
            th.bg
        },
    );
    let knob_x = if *on {
        groove.left() + 4.0 + 20.0 + 10.0
    } else {
        groove.left() + 4.0 + 10.0
    };
    let knob = Rect::from_center_size(Pos2::new(knob_x, groove.center().y), Vec2::splat(20.0));
    if *on {
        neu::primary(&painter, th, knob, 10.0, th.accent, false);
        painter.circle_filled(knob.center(), 3.0, egui::Color32::from_white_alpha(242));
    } else {
        neu::surface(&painter, th, knob, 10.0, Depth::RaisedXs, th.bg);
    }
    if enabled && resp.has_focus() {
        super::focus_ring(ui, th, rect, 14.0);
    }
    super::name_toggle(&resp, egui::Role::Switch, enabled, *on, label);
    if enabled && resp.clicked() {
        *on = !*on;
    }
    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

pub fn checkbox(ui: &mut Ui, th: &Theme, on: &mut bool, label: &str) -> Response {
    let width = ui.available_width();
    let g = ui.painter().layout(
        label.to_string(),
        sans(12.0, Weight::Regular),
        th.muted,
        width - 30.0,
    );
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, g.size().y.max(20.0)), Sense::click());
    let boxr = Rect::from_min_size(Pos2::new(rect.left(), rect.top() + 1.0), Vec2::splat(20.0));
    neu::surface(
        ui.painter(),
        th,
        boxr,
        7.0,
        Depth::InsetSm,
        if *on {
            over(th.accent_soft, th.bg)
        } else {
            th.bg
        },
    );
    if *on {
        icons::paint(
            ui.painter(),
            boxr.shrink(3.0),
            Icon::Check,
            th.accent,
            false,
            th.bg,
        );
    }
    ui.painter()
        .galley(Pos2::new(rect.left() + 30.0, rect.top()), g, th.muted);
    if resp.has_focus() {
        super::focus_ring(ui, th, rect, 8.0);
    }
    super::name_toggle(&resp, egui::Role::CheckBox, true, *on, label);
    if resp.clicked() {
        *on = !*on;
    }
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

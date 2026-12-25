//! The switch row (`NeuSwitch`: an inset row with a groove and a
//! sliding knob) and the checkbox (`NeuCheckbox`).

use eframe::egui::{self, CursorIcon, Pos2, Rect, Response, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::icons::{self, Icon};
use super::super::layout::{space, PANE_PAD_X, RADIUS_CTRL, RADIUS_S, TEXT_ROW_H};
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
    let width = ui.available_width().max(0.0);
    // Groove: 48x28 pill, knob 20 with an XXS inset each side.
    let groove_w = 3.0 * space::M;
    // Text gets the row minus padding and the groove; a long
    // label wraps instead of running under the switch.
    let text_w = (width - 2.0 * PANE_PAD_X - space::M - groove_w).max(40.0);
    let label_g = super::wrap_galley(ui, label, sans(14.0, Weight::Medium), th.text, text_w);
    let desc_g = description.map(|d| {
        ui.painter()
            .layout(d.to_string(), sans(12.0, Weight::Regular), th.muted, text_w)
    });
    let h = 2.0 * space::S
        + label_g.size().y
        + desc_g.as_ref().map_or(0.0, |g| g.size().y + space::XXS);
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(width, h.max(48.0)),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    // Disabled is explicit colours, never an opacity wash.
    let painter = ui.painter().clone();
    let label_color = if enabled { th.text } else { th.disabled };
    let desc_color = if enabled { th.muted } else { th.disabled };
    neu::surface(&painter, th, rect, RADIUS_CTRL, Depth::InsetSm, th.bg);
    let text_h = label_g.size().y + desc_g.as_ref().map_or(0.0, |g| g.size().y + space::XXS);
    let mut y = rect.center().y - text_h / 2.0;
    let lh = label_g.size().y;
    painter.galley(Pos2::new(rect.left() + PANE_PAD_X, y), label_g, label_color);
    y += lh + space::XXS;
    if let Some(g) = desc_g {
        painter.galley(Pos2::new(rect.left() + PANE_PAD_X, y), g, desc_color);
    }
    let groove = Rect::from_center_size(
        Pos2::new(rect.right() - PANE_PAD_X - groove_w / 2.0, rect.center().y),
        Vec2::new(groove_w, 28.0),
    );
    // Paint-only smoothing: the knob glides, the state itself
    // flips the instant the row is clicked.
    let t = ui
        .ctx()
        .animate_bool_responsive(resp.id.with("switch"), *on);
    let groove_fill = if enabled {
        th.bg.lerp_to_gamma(over(th.accent_soft, th.bg), t)
    } else {
        th.bg
    };
    neu::surface(
        &painter,
        th,
        groove,
        RADIUS_CTRL,
        Depth::InsetSm,
        groove_fill,
    );
    let knob_x = egui::lerp(
        (groove.left() + space::XXS + 10.0)..=(groove.right() - space::XXS - 10.0),
        t,
    );
    let knob = Rect::from_center_size(Pos2::new(knob_x, groove.center().y), Vec2::splat(20.0));
    if enabled && t > 0.5 {
        neu::primary(&painter, th, knob, 10.0, th.accent, false);
        painter.circle_filled(knob.center(), 3.0, egui::Color32::from_white_alpha(242));
    } else {
        neu::surface(&painter, th, knob, 10.0, Depth::RaisedXs, th.bg);
    }
    if enabled && resp.has_focus() {
        super::focus_ring(ui, th, rect, RADIUS_CTRL);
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
    let width = ui.available_width().max(0.0);
    // Box column plus the standard small gap, then the label.
    let box_size = 20.0;
    let text_x = box_size + space::S;
    let g = ui.painter().layout(
        label.to_string(),
        sans(12.0, Weight::Regular),
        th.muted,
        (width - text_x).max(40.0),
    );
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, g.size().y.max(TEXT_ROW_H)), Sense::click());
    // Box centred on the first text line, label centred in the
    // row when it is a single line.
    let line_h = g.size().y / g.rows.len().max(1) as f32;
    let first_line_cy = rect.top() + (rect.height() - g.size().y).max(0.0) / 2.0 + line_h / 2.0;
    let boxr = Rect::from_center_size(
        Pos2::new(rect.left() + box_size / 2.0, first_line_cy),
        Vec2::splat(box_size),
    );
    let t = ui
        .ctx()
        .animate_bool_responsive(resp.id.with("checkbox"), *on);
    neu::surface(
        ui.painter(),
        th,
        boxr,
        7.0,
        Depth::InsetSm,
        th.bg.lerp_to_gamma(over(th.accent_soft, th.bg), t),
    );
    if t > 0.01 {
        icons::paint(
            ui.painter(),
            boxr.shrink(3.0 + (1.0 - t) * 2.0),
            Icon::Check,
            th.accent.gamma_multiply(t),
            false,
            th.bg,
        );
    }
    let text_y = rect.top() + (rect.height() - g.size().y).max(0.0) / 2.0;
    ui.painter()
        .galley(Pos2::new(rect.left() + text_x, text_y), g, th.muted);
    if resp.has_focus() {
        super::focus_ring(ui, th, rect, RADIUS_S);
    }
    super::name_toggle(&resp, egui::Role::CheckBox, true, *on, label);
    if resp.clicked() {
        *on = !*on;
    }
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

//! The stylesheet's custom tooltip: a dark pill (text colour on the
//! background colour) above the control — below it for the title
//! bar — after a 350 ms hover, or after the control has held
//! keyboard focus for the same beat (icon-only controls must not
//! be a mystery to keyboard users).

use eframe::egui::{self, Color32, LayerId, Order, Pos2, Rect, Response, Ui, Vec2};

use super::super::neu::{drop_shadow, Shadow};

use super::super::fonts::{sans, Weight};
use super::super::layout::{space, RADIUS_S};
use super::super::style::Theme;

pub fn show(ui: &Ui, th: &Theme, resp: &Response, text: &str, below: bool) {
    if resp.is_pointer_button_down_on() {
        return;
    }
    // Focus dwell: remember when this control took focus, forget
    // it the moment focus leaves, so tabbing quickly through a
    // row does not flash every tooltip in turn.
    let focus_id = resp.id.with("tip-focus-since");
    let now = ui.ctx().input(|i| i.time);
    let focus_ready = if resp.has_focus() {
        let since = ui
            .ctx()
            .data_mut(|d| *d.get_temp_mut_or_insert_with(focus_id, || now));
        if now - since >= 0.35 {
            true
        } else {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(
                    ((0.36 - (now - since)) * 1000.0).max(1.0) as u64,
                ));
            false
        }
    } else {
        ui.ctx().data_mut(|d| d.remove::<f64>(focus_id));
        false
    };
    let hover_ready = if resp.hovered() {
        let still = ui.ctx().input(|i| i.pointer.time_since_last_movement());
        if still < 0.35 {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(360));
            false
        } else {
            true
        }
    } else {
        false
    };
    if !hover_ready && !focus_ready {
        return;
    }
    let painter = ui
        .ctx()
        .layer_painter(LayerId::new(Order::Tooltip, resp.id.with("tip")));
    let screen = ui.ctx().content_rect();
    let g = painter.layout(
        text.to_string(),
        sans(11.0, Weight::SemiBold),
        th.bg,
        (screen.width() - 2.0 * (space::S + space::XXS)).max(40.0),
    );
    // S pad across, XS pad down; XS gap to the anchor, XXS
    // minimum margin to the screen edge.
    let size = g.size() + Vec2::new(2.0 * space::S, 2.0 * space::XS);
    let anchor = resp.rect;
    // Flip to the other side when the preferred side has no room.
    let below = if below {
        anchor.bottom() + space::XS + size.y <= screen.bottom() - space::XXS
            || anchor.top() - space::XS - size.y < screen.top() + space::XXS
    } else {
        !(anchor.top() - space::XS - size.y >= screen.top() + space::XXS
            || anchor.bottom() + space::XS + size.y > screen.bottom() - space::XXS)
    };
    let (center_y, arrow_y) = if below {
        (
            anchor.bottom() + space::XS + size.y / 2.0,
            anchor.bottom() + space::XS - 1.0,
        )
    } else {
        (
            anchor.top() - space::XS - size.y / 2.0,
            anchor.top() - space::XS + 1.0,
        )
    };
    let mut rect = Rect::from_center_size(Pos2::new(anchor.center().x, center_y), size);
    let dx = (screen.left() + space::XXS - rect.left()).max(0.0)
        + (screen.right() - space::XXS - rect.right()).min(0.0);
    let dy = (screen.top() + space::XXS - rect.top()).max(0.0)
        + (screen.bottom() - space::XXS - rect.bottom()).min(0.0);
    rect = rect.translate(Vec2::new(dx, dy));
    drop_shadow(
        &painter,
        rect,
        RADIUS_S,
        Shadow {
            offset: Vec2::new(0.0, 4.0),
            blur: 14.0,
            color: Color32::from_rgba_unmultiplied(15, 20, 35, 71),
        },
    );
    painter.rect_filled(rect, RADIUS_S, th.text);
    let arrow = Rect::from_center_size(Pos2::new(anchor.center().x, arrow_y), Vec2::splat(6.0));
    painter.add(egui::Shape::convex_polygon(
        vec![
            arrow.center_top(),
            arrow.right_center(),
            arrow.center_bottom(),
            arrow.left_center(),
        ],
        th.text,
        egui::Stroke::NONE,
    ));
    painter.galley(rect.center() - g.size() / 2.0, g, th.bg);
}

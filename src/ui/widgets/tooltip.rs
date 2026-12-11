//! The stylesheet's custom tooltip: a dark pill (text colour on the
//! background colour) above the control — below it for the title
//! bar — after a 350 ms hover.

use eframe::egui::{self, Color32, LayerId, Order, Pos2, Rect, Response, Ui, Vec2};

use super::super::neu::{drop_shadow, Shadow};

use super::super::fonts::{sans, Weight};
use super::super::style::Theme;

pub fn show(ui: &Ui, th: &Theme, resp: &Response, text: &str, below: bool) {
    if !resp.hovered() || resp.is_pointer_button_down_on() {
        return;
    }
    let still = ui.ctx().input(|i| i.pointer.time_since_last_movement());
    if still < 0.35 {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(360));
        return;
    }
    let painter = ui
        .ctx()
        .layer_painter(LayerId::new(Order::Tooltip, resp.id.with("tip")));
    let g = painter.layout_no_wrap(text.to_string(), sans(11.0, Weight::SemiBold), th.bg);
    let size = g.size() + Vec2::new(20.0, 14.0);
    let anchor = resp.rect;
    let (center_y, arrow_y) = if below {
        (anchor.bottom() + 9.0 + size.y / 2.0, anchor.bottom() + 8.0)
    } else {
        (anchor.top() - 9.0 - size.y / 2.0, anchor.top() - 8.0)
    };
    let screen = ui.ctx().content_rect();
    let mut rect = Rect::from_center_size(Pos2::new(anchor.center().x, center_y), size);
    let dx = (screen.left() + 4.0 - rect.left()).max(0.0)
        + (screen.right() - 4.0 - rect.right()).min(0.0);
    rect = rect.translate(Vec2::new(dx, 0.0));
    drop_shadow(
        &painter,
        rect,
        9.0,
        Shadow {
            offset: Vec2::new(0.0, 4.0),
            blur: 14.0,
            color: Color32::from_rgba_unmultiplied(15, 20, 35, 71),
        },
    );
    painter.rect_filled(rect, 9.0, th.text);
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

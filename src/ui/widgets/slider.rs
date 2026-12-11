//! The neumorphic range slider: an inset groove with the accent
//! fill left of the knob, and a raised knob with an accent core.
//! Returns `(changed, released)` so callers can commit on release.

use eframe::egui::{self, CursorIcon, Id, Key, Pos2, Rect, Sense, Ui, Vec2};

use super::super::layout::BTN_H_XS;
use super::super::neu::{self, Depth};
use super::super::style::Theme;

pub struct SliderOut {
    pub changed: bool,
    pub released: bool,
    pub dragging: bool,
    pub knob: Rect,
}

pub fn slider(ui: &mut Ui, th: &Theme, id: Id, value: &mut i32, min: i32, max: i32) -> SliderOut {
    let width = ui.available_width().max(0.0);
    // One interact for the whole track: allocating with a click
    // sense too would add a second, invisible Tab stop.
    // Row height on the button scale, so a slider beside a small
    // button shares its top and bottom edges; the knob (22) and
    // groove (10) are centred in it.
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, BTN_H_XS), Sense::hover());
    let resp = ui
        .interact(rect, id, Sense::click_and_drag())
        .on_hover_cursor(CursorIcon::PointingHand);
    let knob_r = 11.0f32.min(width / 2.0);
    let track = Rect::from_min_max(
        Pos2::new(rect.left() + knob_r, rect.center().y - 5.0),
        Pos2::new(rect.right() - knob_r, rect.center().y + 5.0),
    );
    let mut changed = false;
    let mut key_changed = false;
    if resp.is_pointer_button_down_on() || resp.dragged() {
        if let Some(p) = resp.interact_pointer_pos() {
            let t = ((p.x - track.left()) / track.width()).clamp(0.0, 1.0);
            let v = (min as f32 + t * (max - min) as f32).round() as i32;
            if v != *value {
                *value = v;
                changed = true;
            }
        }
    }
    if resp.has_focus() {
        let step = ui.input(|i| {
            if i.key_pressed(Key::ArrowRight) || i.key_pressed(Key::ArrowUp) {
                1
            } else if i.key_pressed(Key::ArrowLeft) || i.key_pressed(Key::ArrowDown) {
                -1
            } else if i.key_pressed(Key::PageUp) {
                10
            } else if i.key_pressed(Key::PageDown) {
                -10
            } else {
                0
            }
        });
        if step != 0 {
            let v = (*value + step).clamp(min, max);
            if v != *value {
                *value = v;
                changed = true;
                key_changed = true;
            }
        }
    }
    let t = (*value - min) as f32 / (max - min).max(1) as f32;
    let full = track.expand2(Vec2::new(knob_r, 0.0));
    neu::surface(ui.painter(), th, full, 5.0, Depth::Inset, th.bg);
    let fill = Rect::from_min_max(
        full.min,
        Pos2::new(track.left() + t * track.width(), full.bottom()),
    );
    ui.painter().rect_filled(fill, 5.0, th.accent);
    let center = Pos2::new(track.left() + t * track.width(), rect.center().y);
    let grow = if resp.dragged() { 1.12 } else { 1.0 };
    let knob = Rect::from_center_size(center, Vec2::splat(2.0 * knob_r * grow));
    neu::surface(
        ui.painter(),
        th,
        knob,
        knob_r * grow,
        Depth::RaisedSm,
        th.bg,
    );
    // Soft top-left light and the accent core.
    ui.painter().circle_filled(
        center + Vec2::new(-3.0, -4.0) * grow,
        5.0 * grow,
        egui::Color32::from_white_alpha(if th.dark { 18 } else { 60 }),
    );
    ui.painter()
        .circle_filled(center, knob_r * 0.42 * grow, th.accent);
    if resp.has_focus() {
        ui.painter().rect_stroke(
            full.expand(3.0),
            999.0,
            egui::Stroke::new(2.0, th.accent),
            egui::StrokeKind::Outside,
        );
    }
    let v = *value;
    resp.widget_info(move || egui::WidgetInfo::slider(true, f64::from(v), "Slider"));
    // A keyboard step commits at once; there is no release to wait for.
    let released = resp.drag_stopped() || resp.clicked() || key_changed;
    SliderOut {
        changed,
        released,
        dragging: resp.dragged(),
        knob,
    }
}

//! The neumorphic control set. Nothing here uses egui's default
//! widget look: every surface is painted by `ui::neu`.

pub mod button;
pub mod field;
pub mod meter;
pub mod ring;
pub mod segmented;
pub mod select;
pub mod slider;
pub mod toggle;
pub mod tooltip;

use eframe::egui::{
    self, Color32, FontId, Galley, Pos2, Rect, Response, RichText, Role, Stroke, StrokeKind, Ui,
    WidgetInfo,
};
use std::sync::Arc;

use super::fonts::{sans, Weight};
use super::style::Theme;

/// Keyboard focus ring, the same accent outline buttons paint.
/// Every `Sense::click()` control is Tab-focusable and egui turns
/// Space/Enter on a focused control into a click, so the ring is
/// what makes that reachable state visible.
pub fn focus_ring(ui: &Ui, th: &Theme, rect: Rect, radius: f32) {
    ui.painter().rect_stroke(
        rect.expand(3.0),
        radius + 3.0,
        Stroke::new(2.0, th.accent),
        StrokeKind::Outside,
    );
}

/// Name a custom control for screen readers (accesskit).
pub fn name_widget(resp: &Response, role: Role, enabled: bool, label: &str) {
    let label = label.to_string();
    resp.widget_info(move || WidgetInfo::labeled(role, enabled, label.clone()));
}

/// Name a toggle-like control, with its current state.
pub fn name_toggle(resp: &Response, role: Role, enabled: bool, selected: bool, label: &str) {
    let label = label.to_string();
    resp.widget_info(move || WidgetInfo::selected(role, enabled, selected, label.clone()));
}

pub fn galley(ui: &Ui, text: &str, font: FontId, color: Color32) -> Arc<Galley> {
    ui.painter().layout_no_wrap(text.to_string(), font, color)
}

/// Paint text left-aligned and vertically centred in `rect`,
/// clipped with an ellipsis-free hard clip (like `truncate`).
pub fn text_in(ui: &Ui, rect: Rect, text: &str, font: FontId, color: Color32) {
    let g = galley(ui, text, font, color);
    let pos = Pos2::new(rect.left(), rect.center().y - g.size().y / 2.0);
    ui.painter()
        .with_clip_rect(rect.intersect(ui.clip_rect()))
        .galley(pos, g, color);
}

/// A label that fits on one line, truncated with "…" when too wide.
pub fn truncated(ui: &mut Ui, text: &str, font: FontId, color: Color32) -> egui::Response {
    ui.add(egui::Label::new(RichText::new(text).font(font).color(color)).truncate())
}

/// A wrapping paragraph.
pub fn para(ui: &mut Ui, text: &str, size: f32, color: Color32) -> egui::Response {
    ui.add(
        egui::Label::new(
            RichText::new(text)
                .font(sans(size, Weight::Regular))
                .color(color),
        )
        .wrap(),
    )
}

pub fn text(ui: &mut Ui, text: &str, font: FontId, color: Color32) -> egui::Response {
    ui.add(egui::Label::new(RichText::new(text).font(font).color(color)).extend())
}

/// 1 px divider line across the available width.
pub fn divider(ui: &mut Ui, color: Color32) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, color);
}

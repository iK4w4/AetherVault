//! A segmented control: an inset track holding equal options; the
//! active one is a raised chip with accent text (tabs, theme toggle,
//! generator mode, editor category).

use eframe::egui::{CursorIcon, Id, Pos2, Rect, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::icons::{self, Icon};
use super::super::neu::{self, Depth};
use super::super::style::Theme;

pub struct Seg<'a> {
    pub label: &'a str,
    pub icon: Option<Icon>,
}

/// `fill`: stretch to the available width; otherwise each option is
/// as wide as its text. Returns the clicked index.
pub fn segmented(
    ui: &mut Ui,
    th: &Theme,
    id: Id,
    items: &[Seg],
    selected: usize,
    height: f32,
    fill: bool,
) -> Option<usize> {
    let pad = 6.0;
    let font = sans(12.0, Weight::SemiBold);
    let natural: Vec<f32> = items
        .iter()
        .map(|s| {
            super::galley(ui, s.label, font.clone(), th.text).size().x
                + 32.0
                + if s.icon.is_some() { 22.0 } else { 0.0 }
        })
        .collect();
    let total = if fill {
        ui.available_width()
    } else {
        natural.iter().sum::<f32>() + pad * 2.0 + 4.0 * (items.len() as f32 - 1.0)
    };
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total, height), Sense::hover());
    neu::surface(ui.painter(), th, rect, 16.0, Depth::InsetSm, th.bg);
    let inner = rect.shrink(pad);
    let gap = 6.0;
    let mut x = inner.left();
    let each = (inner.width() - gap * (items.len() as f32 - 1.0)) / items.len() as f32;
    let mut clicked = None;
    for (i, seg) in items.iter().enumerate() {
        let w = if fill { each } else { natural[i] };
        let r = Rect::from_min_size(Pos2::new(x, inner.top()), Vec2::new(w, inner.height()));
        x += w + gap;
        let resp = ui
            .interact(r, id.with(i), Sense::click())
            .on_hover_cursor(CursorIcon::PointingHand);
        let active = i == selected;
        if active {
            neu::surface(ui.painter(), th, r, 12.0, Depth::RaisedXs, th.bg);
        }
        let color = if active {
            th.accent
        } else if resp.hovered() {
            th.text
        } else {
            th.muted
        };
        let g = super::galley(ui, seg.label, font.clone(), color);
        let icon_w = if seg.icon.is_some() { 22.0 } else { 0.0 };
        let start = r.center().x - (g.size().x + icon_w) / 2.0;
        if let Some(icon) = seg.icon {
            icons::paint(
                ui.painter(),
                Rect::from_center_size(Pos2::new(start + 8.0, r.center().y), Vec2::splat(16.0)),
                icon,
                color,
                false,
                th.bg,
            );
        }
        ui.painter().galley(
            Pos2::new(start + icon_w, r.center().y - g.size().y / 2.0),
            g,
            color,
        );
        if resp.has_focus() {
            super::focus_ring(ui, th, r, 12.0);
        }
        super::name_toggle(&resp, eframe::egui::Role::RadioButton, true, active, seg.label);
        if resp.clicked() {
            clicked = Some(i);
        }
    }
    clicked
}

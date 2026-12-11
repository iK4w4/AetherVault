//! The four-bar strength meter with its label line.

use eframe::egui::{Pos2, Rect, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::neu::{self, Depth};
use super::super::style::Theme;
use crate::logic::strength::Strength;

pub fn meter(ui: &mut Ui, th: &Theme, strength: Option<&Strength>, compact: bool) {
    let width = ui.available_width();
    let (score, filled) = match strength {
        None => (0, 0),
        Some(s) => (s.score, s.score.max(1) as usize),
    };
    let color = match score {
        0 | 1 => th.danger,
        2 => th.warning,
        3 => th.accent,
        _ => th.success,
    };
    let (bars, _) = ui.allocate_exact_size(Vec2::new(width, 8.0), Sense::hover());
    let gap = 8.0;
    let bw = (width - 3.0 * gap) / 4.0;
    for i in 0..4 {
        let r = Rect::from_min_size(
            Pos2::new(bars.left() + i as f32 * (bw + gap), bars.top()),
            Vec2::new(bw, 8.0),
        );
        neu::surface(ui.painter(), th, r, 4.0, Depth::InsetSm, th.bg);
        if i < filled {
            ui.painter().rect_filled(r.shrink(1.0), 4.0, color);
        }
    }
    if compact {
        return;
    }
    ui.add_space(6.0);
    let Some(s) = strength else { return };
    let left = format!("{} · {} bits", s.label, s.entropy_bits);
    let lg = super::galley(ui, &left, sans(12.0, Weight::SemiBold), color);
    let (row, _) = ui.allocate_exact_size(Vec2::new(width, lg.size().y), Sense::hover());
    let lw = lg.size().x;
    ui.painter().galley(row.min, lg, color);
    let right = Rect::from_min_max(Pos2::new(row.left() + lw + 12.0, row.top()), row.max);
    let fg = super::galley(ui, &s.feedback, sans(12.0, Weight::Regular), th.muted);
    let x = (right.right() - fg.size().x).max(right.left());
    ui.painter()
        .with_clip_rect(right)
        .galley(Pos2::new(x, row.top()), fg, th.muted);
}

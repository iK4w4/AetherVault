//! The four-bar strength meter with its label line.

use eframe::egui::{Pos2, Rect, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::layout::space;
use super::super::neu::{self, Depth};
use super::super::style::Theme;
use crate::logic::strength::Strength;

pub fn meter(ui: &mut Ui, th: &Theme, strength: Option<&Strength>, compact: bool) {
    let width = ui.available_width().max(0.0);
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
    let (bars, _) = ui.allocate_exact_size(Vec2::new(width, space::XS), Sense::hover());
    let gap = space::XS;
    let bw = ((width - 3.0 * gap) / 4.0).max(0.0);
    for i in 0..4 {
        let r = Rect::from_min_size(
            Pos2::new(bars.left() + i as f32 * (bw + gap), bars.top()),
            Vec2::new(bw, space::XS),
        );
        neu::surface(ui.painter(), th, r, space::XXS, Depth::InsetSm, th.bg);
        if i < filled {
            ui.painter().rect_filled(r.shrink(1.0), space::XXS, color);
        }
    }
    if compact {
        return;
    }
    ui.add_space(space::XS);
    let Some(s) = strength else { return };
    let left = s.label.to_string();
    let lg = super::galley(ui, &left, sans(12.0, Weight::SemiBold), color);
    let lw = lg.size().x.min(width);
    // Feedback wraps in the space right of the label; as one
    // right-aligned line it ran off the card ("...or two. Uncon").
    let feedback_w = (width - lw - space::S).max(40.0);
    let fg = super::wrap_galley(
        ui,
        &s.feedback,
        sans(12.0, Weight::Regular),
        th.muted,
        feedback_w,
    );
    let row_h = lg.size().y.max(fg.size().y);
    let (row, _) = ui.allocate_exact_size(Vec2::new(width, row_h), Sense::hover());
    ui.painter().with_clip_rect(row).galley(row.min, lg, color);
    // Right-align the wrapped block as a whole.
    let x = (row.right() - fg.size().x).max(row.left() + lw + space::S);
    ui.painter().galley(Pos2::new(x, row.top()), fg, th.muted);
}

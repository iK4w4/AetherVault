//! The four-bar strength meter with its label line.

use eframe::egui::{Pos2, Rect, Role, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::layout::space;
use super::super::neu::{self, Depth};
use super::super::style::Theme;
use super::name_widget;
use crate::logic::strength::Strength;

/// What a screen reader announces for the meter. The bars and
/// the label/feedback line are painted with the painter, not real
/// widgets, so without this a screen reader sees nothing at all
/// where a sighted user reads "Strong" — the one place the app
/// tells the user whether their password is good enough.
pub fn accessible_text(strength: Option<&Strength>) -> String {
    match strength {
        None => "Password strength: not entered yet.".to_string(),
        Some(s) if s.feedback.is_empty() => format!("Password strength: {}.", s.label),
        Some(s) => format!("Password strength: {}. {}", s.label, s.feedback),
    }
}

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
    let (bars, bars_resp) = ui.allocate_exact_size(
        Vec2::new(width, space::XS),
        // Focusable only when a screen reader is on, like the
        // inline text widgets: otherwise the meter stays out of
        // the tab order, as before.
        if ui.memory(|mem| mem.options.screen_reader) {
            Sense::focusable_noninteractive()
        } else {
            Sense::hover()
        },
    );
    // The painted bars carry the whole reading — label plus
    // feedback — so the meter is announced once, here, and the
    // painted label row below is not named again.
    name_widget(&bars_resp, Role::Label, true, &accessible_text(strength));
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
    if width - lw - space::S < 80.0 {
        // Too narrow side by side: label, then feedback wrapped
        // under it at the full width — never clipped or painted
        // past the card edge.
        let fg = super::wrap_galley(
            ui,
            &s.feedback,
            sans(12.0, Weight::Regular),
            th.muted,
            width.max(40.0),
        );
        let row_h = lg.size().y + fg.size().y;
        let (row, row_resp) = ui.allocate_exact_size(Vec2::new(width, row_h), Sense::hover());
        let elided = super::text_in(
            ui,
            Rect::from_min_size(row.min, Vec2::new(width, lg.size().y)),
            &left,
            sans(12.0, Weight::SemiBold),
            color,
        );
        if elided {
            super::tooltip::show(ui, th, &row_resp, &left, false);
        }
        ui.painter()
            .galley(Pos2::new(row.left(), row.top() + lg.size().y), fg, th.muted);
        return;
    }
    // Feedback wraps in the space right of the label; as one
    // right-aligned line it ran off the card ("...or two. Uncon").
    let feedback_w = width - lw - space::S;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn strength(score: u8, label: &'static str, feedback: &str) -> Strength {
        Strength {
            score,
            label,
            feedback: feedback.to_string(),
        }
    }

    #[test]
    fn accessible_text_names_label_and_feedback() {
        // The painted meter is invisible to a screen reader, so
        // this text is the whole announcement: label first, then
        // the feedback the sighted user reads beside it.
        assert_eq!(
            accessible_text(Some(&strength(4, "Excellent", "Hard for anyone to guess."))),
            "Password strength: Excellent. Hard for anyone to guess."
        );
        assert_eq!(
            accessible_text(Some(&strength(0, "Very weak", ""))),
            "Password strength: Very weak."
        );
        assert_eq!(accessible_text(None), "Password strength: not entered yet.");
    }
}

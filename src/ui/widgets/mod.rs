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
    self, Align, Color32, FontId, Galley, Pos2, Rect, Response, Role, Sense, Stroke, StrokeKind,
    Ui, WidgetInfo,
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

/// Paint text left-aligned and vertically centred in `rect`.
/// Text wider than the rect elides with "…" instead of a hard
/// mid-glyph clip; returns whether it elided, so the caller can
/// offer the full text as a tooltip on its own response.
pub fn text_in(ui: &Ui, rect: Rect, text: &str, font: FontId, color: Color32) -> bool {
    let g = galley(ui, text, font.clone(), color);
    let elided = g.size().x > rect.width();
    let g = if elided {
        let mut job = egui::text::LayoutJob::default();
        job.wrap.max_width = rect.width().max(0.0);
        job.wrap.max_rows = 1;
        job.wrap.break_anywhere = true;
        job.append(
            text,
            0.0,
            egui::TextFormat {
                font_id: font,
                color,
                ..Default::default()
            },
        );
        ui.painter().layout_job(job)
    } else {
        g
    };
    let pos = Pos2::new(rect.left(), rect.center().y - g.size().y / 2.0);
    ui.painter()
        .with_clip_rect(rect.intersect(ui.clip_rect()))
        .galley(pos, g, color);
    elided
}

/// Click sense for one member of a roving-tabindex group: only
/// the group's single tab stop is focusable, the rest still take
/// mouse clicks (`Sense::CLICK` without `FOCUSABLE`).
pub fn group_sense(tab_stop: bool) -> Sense {
    if tab_stop {
        Sense::click()
    } else {
        Sense::CLICK
    }
}

/// Where an arrow/Home/End key lands in a one-dimensional group
/// of `len` items, wrapping at both ends. `delta` is -1/+1 for
/// the arrows; Home/End pass `home`/`end`. Pure, so every
/// group's keyboard behaviour is testable without a frame.
pub fn group_next(current: usize, len: usize, delta: i32, home: bool, end: bool) -> usize {
    if len == 0 {
        return 0;
    }
    if home {
        0
    } else if end {
        len - 1
    } else if delta < 0 {
        (current + len - 1) % len
    } else if delta > 0 {
        (current + 1) % len
    } else {
        current.min(len - 1)
    }
}

/// The arrow/Home/End keys pressed this frame, as
/// `(dx, dy, home, end)`, consumed so no other handler (the
/// entry list's arrow navigation) also acts on the same press.
/// One-dimensional groups use `dx + dy` as the `group_next`
/// delta; grids use the axes separately.
pub fn group_keys(ui: &Ui) -> (i32, i32, bool, bool) {
    ui.ctx().input_mut(|i| {
        let dx = if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowRight) {
            1
        } else if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowLeft) {
            -1
        } else {
            0
        };
        let dy = if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown) {
            1
        } else if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp) {
            -1
        } else {
            0
        };
        let home = i.consume_key(egui::Modifiers::NONE, egui::Key::Home);
        let end = i.consume_key(egui::Modifiers::NONE, egui::Key::End);
        (dx, dy, home, end)
    })
}

/// One line of inline text: allocates exactly its measured size
/// (clipped to the width actually available, truncating with "…"
/// past that) and never more.
///
/// This must not go through `egui::Label::truncate()`: a Label
/// lays out against `ui.available_width()` and inherits the
/// parent layout's justify flag, so in a justified or wrapping
/// row it claims the whole remaining width and the next item in
/// the row (the "@AskKawaBot" link after "Support:") is pushed
/// onto a second, indented line. Measuring the galley first and
/// allocating that exact size makes inline text safe in any row:
/// horizontal, right-to-left, justified or wrapping.
fn inline_text(ui: &mut Ui, text: &str, font: FontId, color: Color32) -> egui::Response {
    let avail = ui.available_width();
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = if avail.is_finite() {
        avail.max(0.0)
    } else {
        f32::INFINITY
    };
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    job.halign = Align::LEFT;
    job.justify = false;
    job.append(
        text,
        0.0,
        egui::TextFormat {
            font_id: font,
            color,
            ..Default::default()
        },
    );
    let g = ui.painter().layout_job(job);
    let sense = if ui.memory(|mem| mem.options.screen_reader) {
        Sense::focusable_noninteractive()
    } else {
        Sense::hover()
    };
    let (rect, mut resp) = ui.allocate_exact_size(g.size(), sense);
    resp.set_intrinsic_size(g.intrinsic_size());
    name_widget(&resp, Role::Label, ui.is_enabled(), text);
    if ui.is_rect_visible(rect) {
        // The rect is the galley's size, except when a justified
        // parent stretches it; then align inside it the way the
        // parent aligns its children. Vertically the galley is
        // centred on the rect, so its centre is the row's centre.
        let x = match ui.layout().horizontal_align() {
            Align::Min => rect.left(),
            Align::Center => rect.center().x - g.size().x / 2.0,
            Align::Max => rect.right() - g.size().x,
        };
        let pos = Pos2::new(x, rect.center().y - g.size().y / 2.0);
        ui.painter()
            .with_clip_rect(rect.intersect(ui.clip_rect()))
            .galley(pos, g.clone(), color);
    }
    if g.elided {
        resp = resp.on_hover_text(text.to_string());
    }
    resp
}

/// A single label that truncates with "…" when it is wider than
/// the space it is given (entry titles, meta lines). Same exact
/// measured allocation as `text`; the name marks the call sites
/// where truncation is the expected behaviour, not a fallback.
pub fn truncated(ui: &mut Ui, text: &str, font: FontId, color: Color32) -> egui::Response {
    inline_text(ui, text, font, color)
}

/// A wrapping paragraph. One type scale everywhere: body text
/// breathes at 1.45 line height, so multi-line prose in dialogs
/// and notices never reads as a dense block.
pub fn para(ui: &mut Ui, text: &str, size: f32, color: Color32) -> egui::Response {
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = ui.available_width().max(1.0);
    job.append(
        text,
        0.0,
        egui::TextFormat {
            font_id: sans(size, Weight::Regular),
            color,
            line_height: Some(size * 1.45),
            ..Default::default()
        },
    );
    let galley = ui.painter().layout_job(job);
    // Named like inline_text: dialog descriptions and notice
    // bodies are painted text, so without this a screen reader
    // hears the dialog title and buttons but never the prose
    // between them. Focusable only when a screen reader is on,
    // so the normal tab order is unchanged.
    let sense = if ui.memory(|mem| mem.options.screen_reader) {
        Sense::focusable_noninteractive()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(galley.size(), sense);
    name_widget(&resp, Role::Label, ui.is_enabled(), text);
    ui.painter().galley(rect.min, galley, color);
    resp
}

/// One line of text, safe inline in a horizontal row: it takes
/// exactly its measured width, so the next item sits right after
/// it on the same line. Only when the text is wider than the
/// space left does it truncate with "…" instead of painting over
/// the neighbouring control.
pub fn text(ui: &mut Ui, text: &str, font: FontId, color: Color32) -> egui::Response {
    inline_text(ui, text, font, color)
}

/// Wrap prose to `max_width` at word boundaries.
pub fn wrap_galley(
    ui: &Ui,
    text: &str,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> Arc<Galley> {
    wrap_galley_impl(ui, text, font, color, max_width, false)
}

/// Wrap an unspaced value (password, URL, recovery key) to
/// `max_width`, breaking inside it so the galley can never be
/// wider than the box it was measured for. Prose must use
/// `wrap_galley`: break-anywhere split ordinary words across
/// lines ("at ri/sk") in the health check.
pub fn wrap_galley_anywhere(
    ui: &Ui,
    text: &str,
    font: FontId,
    color: Color32,
    max_width: f32,
) -> Arc<Galley> {
    wrap_galley_impl(ui, text, font, color, max_width, true)
}

fn wrap_galley_impl(
    ui: &Ui,
    text: &str,
    font: FontId,
    color: Color32,
    max_width: f32,
    break_anywhere: bool,
) -> Arc<Galley> {
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = max_width.max(1.0);
    job.wrap.break_anywhere = break_anywhere;
    job.append(
        text,
        0.0,
        egui::TextFormat {
            line_height: Some(font.size * 1.45),
            font_id: font,
            color,
            ..Default::default()
        },
    );
    ui.painter().layout_job(job)
}

/// Two equal columns with a real gutter, stacking vertically
/// when the row is narrower than `stack_below`. `add` is called
/// once per column (0, then 1).
///
/// Never use `ui.columns` here: egui takes the column gutter
/// from `style.spacing.item_spacing.x`, which this app sets to
/// 0 (every gap is an explicit `add_space`), so `ui.columns`
/// produced columns that touched edge-to-edge — the Settings
/// dropdowns painted as one overlapping pair.
pub fn two_columns(ui: &mut Ui, gap: f32, stack_below: f32, mut add: impl FnMut(&mut Ui, usize)) {
    let width = ui.available_width();
    if width < stack_below {
        add(ui, 0);
        ui.add_space(gap);
        add(ui, 1);
        return;
    }
    let top_left = ui.cursor().min;
    let avail_h = ui.available_height().max(64.0);
    let col_w = (width - gap) / 2.0;
    let mut heights = [0.0f32; 2];
    for (i, x) in [top_left.x, top_left.x + col_w + gap]
        .into_iter()
        .enumerate()
    {
        let rect = Rect::from_min_size(Pos2::new(x, top_left.y), egui::vec2(col_w, avail_h));
        let mut col = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        col.set_width(col_w);
        add(&mut col, i);
        heights[i] = col.min_rect().height();
    }
    ui.allocate_exact_size(
        egui::vec2(width, heights[0].max(heights[1])),
        egui::Sense::hover(),
    );
}

/// 1 px divider line across the available width.
pub fn divider(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().max(0.0), 1.0),
        egui::Sense::hover(),
    );
    ui.painter().rect_filled(rect, 0.0, color);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_next_wraps_and_homes() {
        assert_eq!(group_next(0, 4, -1, false, false), 3);
        assert_eq!(group_next(3, 4, 1, false, false), 0);
        assert_eq!(group_next(2, 4, 1, false, false), 3);
        assert_eq!(group_next(2, 4, 0, true, false), 0);
        assert_eq!(group_next(2, 4, 0, false, true), 3);
        assert_eq!(group_next(9, 4, 0, false, false), 3);
        assert_eq!(group_next(0, 0, 1, false, false), 0);
    }

    #[test]
    fn group_sense_only_tab_stop_is_focusable() {
        assert!(group_sense(true).is_focusable());
        assert!(!group_sense(false).is_focusable());
        assert!(group_sense(false).senses_click());
    }
}

//! A segmented control: an inset track holding equal options; the
//! active one is a raised chip with accent text (tabs, theme toggle,
//! generator mode, editor category).

use eframe::egui::{CursorIcon, Id, Pos2, Rect, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::icons::{self, Icon};
use super::super::layout::{space, ICON_BTN_GLYPH, RADIUS_S};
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
    // Track pad XS, chip gap XXS, chip radius RADIUS_S; the track
    // radius is concentric (chip radius + pad). One gap value for
    // both the natural-width sum and the paint loop — they used
    // to disagree (4 vs 6), so a non-fill track's last chip
    // overflowed the track edge.
    let pad = space::XS;
    let gap = space::XXS;
    let icon_col = ICON_BTN_GLYPH + space::XS;
    let font = sans(12.0, Weight::SemiBold);
    let natural: Vec<f32> = items
        .iter()
        .map(|s| {
            super::galley(ui, s.label, font.clone(), th.text).size().x
                + 2.0 * space::M
                + if s.icon.is_some() { icon_col } else { 0.0 }
        })
        .collect();
    let total = if fill {
        ui.available_width().max(0.0)
    } else {
        natural.iter().sum::<f32>() + pad * 2.0 + gap * (items.len() as f32 - 1.0).max(0.0)
    };
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total, height), Sense::hover());
    neu::surface(
        ui.painter(),
        th,
        rect,
        RADIUS_S + pad,
        Depth::InsetSm,
        th.bg,
    );
    let inner = rect.shrink(pad);
    let mut x = inner.left();
    let each = (inner.width() - gap * (items.len() as f32 - 1.0)) / items.len() as f32;
    // Paint-only smoothing: the raised chip slides to the newly
    // selected option. Hit rects and selection change instantly.
    let widths: Vec<f32> = (0..items.len())
        .map(|i| if fill { each } else { natural[i] })
        .collect();
    let target_x = inner.left()
        + widths[..selected.min(widths.len().saturating_sub(1))]
            .iter()
            .sum::<f32>()
        + gap * selected.min(widths.len().saturating_sub(1)) as f32;
    let target_w = widths.get(selected).copied().unwrap_or(each).max(0.0);
    // The style's animation time, not a hard-coded one: a
    // reduced-motion style (animation_time 0) snaps the chip.
    let anim_t = ui.style().animation_time.min(0.18);
    let chip_x = ui
        .ctx()
        .animate_value_with_time(id.with("chip-x"), target_x, anim_t);
    let chip_w = ui
        .ctx()
        .animate_value_with_time(id.with("chip-w"), target_w, anim_t);
    if chip_w > 0.0 {
        neu::surface(
            ui.painter(),
            th,
            Rect::from_min_size(
                Pos2::new(chip_x, inner.top()),
                Vec2::new(chip_w, inner.height()),
            ),
            RADIUS_S,
            Depth::RaisedXs,
            th.bg,
        );
    }
    // One tab stop (the selected option); arrows/Home/End move
    // selection and focus together, radio-group style.
    let mut clicked = None;
    let mut pending_focus = None;
    let focused = (0..items.len()).find(|&i| ui.ctx().memory(|m| m.focused()) == Some(id.with(i)));
    if let Some(cur) = focused {
        let (dx, dy, home, end) = super::group_keys(ui);
        let delta = dx + dy;
        if delta != 0 || home || end {
            let next = super::group_next(cur, items.len(), delta, home, end);
            if next != cur {
                clicked = Some(next);
                // Focus is requested after the paint loop below:
                // requesting it now, the target still interacts
                // as non-focusable this frame (selection has not
                // updated yet) and egui drops the focus again.
                pending_focus = Some(next);
            }
        }
    }
    for (i, seg) in items.iter().enumerate() {
        let w = if fill { each } else { natural[i] };
        let r = Rect::from_min_size(Pos2::new(x, inner.top()), Vec2::new(w, inner.height()));
        x += w + gap;
        let resp = ui
            .interact(
                r,
                id.with(i),
                super::group_sense(i == selected.min(items.len().saturating_sub(1))),
            )
            .on_hover_cursor(CursorIcon::PointingHand);
        let active = i == selected;
        let color = if active {
            th.accent
        } else if resp.hovered() {
            th.text
        } else {
            th.muted
        };
        let g = super::galley(ui, seg.label, font.clone(), color);
        // On a narrow track the label alone may fill the chip:
        // drop the icon rather than paint over the neighbour.
        let show_icon = seg.icon.is_some() && g.size().x + icon_col <= r.width() - 2.0 * space::XXS;
        let icon_w = if show_icon { icon_col } else { 0.0 };
        let start = (r.center().x - (g.size().x + icon_w) / 2.0).max(r.left() + space::XXS);
        if let (true, Some(icon)) = (show_icon, seg.icon) {
            icons::paint(
                ui.painter(),
                Rect::from_center_size(
                    Pos2::new(start + ICON_BTN_GLYPH / 2.0, r.center().y),
                    Vec2::splat(ICON_BTN_GLYPH),
                ),
                icon,
                color,
                false,
                th.bg,
            );
        }
        let label_elided = g.size().x + icon_w > r.width() - 2.0 * space::XXS;
        let g = if label_elided {
            // Elide with "…" rather than a hard mid-glyph clip.
            let mut job = eframe::egui::text::LayoutJob::default();
            job.wrap.max_width = (r.width() - 2.0 * space::XXS - icon_w).max(0.0);
            job.wrap.max_rows = 1;
            job.wrap.break_anywhere = true;
            job.append(
                seg.label,
                0.0,
                eframe::egui::TextFormat {
                    font_id: font.clone(),
                    color,
                    ..Default::default()
                },
            );
            ui.painter().layout_job(job)
        } else {
            g
        };
        ui.painter()
            .with_clip_rect(r.shrink2(Vec2::new(space::XXS, 0.0)))
            .galley(
                Pos2::new(start + icon_w, r.center().y - g.size().y / 2.0),
                g,
                color,
            );
        if label_elided {
            super::tooltip::show(ui, th, &resp, seg.label, false);
        }
        if resp.has_focus() {
            super::focus_ring(ui, th, r, RADIUS_S);
        }
        super::name_toggle(
            &resp,
            eframe::egui::Role::RadioButton,
            true,
            active,
            seg.label,
        );
        if resp.clicked() {
            clicked = Some(i);
        }
    }
    if let Some(next) = pending_focus {
        ui.ctx().memory_mut(|m| m.request_focus(id.with(next)));
    }
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{Event, Key, Modifiers, RawInput, Rect};

    #[test]
    fn arrows_move_selection_and_focus_from_the_single_tab_stop() {
        let ctx = eframe::egui::Context::default();
        crate::ui::fonts::install(&ctx);
        let th = Theme::new("classic", false);
        let id = Id::unique("seg-test");
        let items = [
            Seg {
                label: "One",
                icon: None,
            },
            Seg {
                label: "Two",
                icon: None,
            },
            Seg {
                label: "Three",
                icon: None,
            },
        ];
        let mut selected = 0usize;
        // Frame 1: paint and take focus on the selected option.
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(
                eframe::egui::Pos2::ZERO,
                eframe::egui::vec2(400.0, 200.0),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            segmented(ui, &th, id, &items, selected, 36.0, true);
            ui.ctx().memory_mut(|m| m.request_focus(id.with(0)));
        });
        out.textures_delta.clear();
        // Frame 2: ArrowRight selects and focuses the next option.
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(
                eframe::egui::Pos2::ZERO,
                eframe::egui::vec2(400.0, 200.0),
            )),
            ..Default::default()
        };
        input.events.push(Event::Key {
            key: Key::ArrowRight,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        });
        let mut picked = None;
        let mut out = ctx.run_ui(input, |ui| {
            picked = segmented(ui, &th, id, &items, selected, 36.0, true);
        });
        out.textures_delta.clear();
        assert_eq!(picked, Some(1));
        selected = 1;
        assert_eq!(ctx.memory(|m| m.focused()), Some(id.with(1)));
        let _ = selected;
    }
}

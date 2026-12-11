//! The neumorphic dropdown (`NeuSelect`): an inset field showing the
//! choice, a raised list with a check on the selected option.
//! Closes on selection, outside click or Escape; opens upward when
//! there is no room below.

use eframe::egui::{self, Area, CursorIcon, Id, Key, Order, Pos2, Rect, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::icons::{self, Icon};
use super::super::neu::{self, Depth};
use super::super::style::Theme;

/// Returns the newly chosen index, if any.
pub fn select(ui: &mut Ui, th: &Theme, id: Id, options: &[&str], selected: usize) -> Option<usize> {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 42.0), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    let open_id = id.with("open");
    let mut open = ui.data(|d| d.get_temp::<bool>(open_id).unwrap_or(false));
    if resp.clicked() {
        open = !open;
    }
    neu::surface(ui.painter(), th, rect, 14.0, Depth::Inset, th.bg);
    if open || resp.has_focus() {
        ui.painter().rect_stroke(
            rect,
            14.0,
            egui::Stroke::new(2.0, th.accent.gamma_multiply(0.55)),
            egui::StrokeKind::Outside,
        );
    }
    let label = options.get(selected).copied().unwrap_or("Select…");
    super::name_widget(&resp, egui::Role::ComboBox, true, label);
    super::text_in(
        ui,
        Rect::from_min_max(
            rect.min + Vec2::new(16.0, 0.0),
            rect.max - Vec2::new(40.0, 0.0),
        ),
        label,
        sans(14.0, Weight::Regular),
        th.text,
    );
    let chevron = Rect::from_center_size(
        Pos2::new(rect.right() - 22.0, rect.center().y),
        Vec2::splat(16.0),
    );
    icons::paint(
        ui.painter(),
        chevron,
        if open {
            Icon::ChevronUp
        } else {
            Icon::ChevronDown
        },
        th.muted,
        false,
        th.bg,
    );

    let mut chosen = None;
    if open {
        let row_h = 36.0;
        let list_h = options.len() as f32 * row_h + 12.0;
        let room_below = ui.ctx().content_rect().bottom() - rect.bottom();
        let up = room_below < list_h + 16.0;
        let pos = if up {
            Pos2::new(rect.left(), rect.top() - 6.0 - list_h)
        } else {
            Pos2::new(rect.left(), rect.bottom() + 6.0)
        };
        let area = Area::new(id.with("list"))
            .order(Order::Foreground)
            .fixed_pos(pos)
            .show(ui.ctx(), |ui| {
                let (list, _) = ui.allocate_exact_size(Vec2::new(width, list_h), Sense::hover());
                neu::surface(ui.painter(), th, list, 14.0, Depth::Raised, th.bg);
                for (i, opt) in options.iter().enumerate() {
                    let r = Rect::from_min_size(
                        Pos2::new(list.left() + 6.0, list.top() + 6.0 + i as f32 * row_h),
                        Vec2::new(width - 12.0, row_h),
                    );
                    let row = ui
                        .interact(r, id.with(("opt", i)), Sense::click())
                        .on_hover_cursor(CursorIcon::PointingHand);
                    let is_sel = i == selected;
                    if is_sel || row.hovered() {
                        ui.painter().rect_filled(r, 10.0, th.accent_soft);
                    }
                    let (font, color) = if is_sel {
                        (sans(14.0, Weight::SemiBold), th.accent)
                    } else {
                        (sans(14.0, Weight::Regular), th.text)
                    };
                    super::text_in(
                        ui,
                        Rect::from_min_max(
                            r.min + Vec2::new(12.0, 0.0),
                            r.max - Vec2::new(30.0, 0.0),
                        ),
                        opt,
                        font,
                        color,
                    );
                    if is_sel {
                        icons::paint(
                            ui.painter(),
                            Rect::from_center_size(
                                Pos2::new(r.right() - 18.0, r.center().y),
                                Vec2::splat(16.0),
                            ),
                            Icon::Check,
                            th.accent,
                            false,
                            th.bg,
                        );
                    }
                    if row.has_focus() {
                        super::focus_ring(ui, th, r, 10.0);
                    }
                    super::name_toggle(&row, egui::Role::ListBoxOption, true, is_sel, opt);
                    if row.clicked() {
                        chosen = Some(i);
                    }
                }
            });
        let clicked_outside = ui.input(|i| i.pointer.any_pressed())
            && !area
                .response
                .rect
                .contains(ui.input(|i| i.pointer.interact_pos().unwrap_or_default()))
            && !rect.contains(ui.input(|i| i.pointer.interact_pos().unwrap_or_default()));
        if chosen.is_some() || clicked_outside || ui.input(|i| i.key_pressed(Key::Escape)) {
            open = false;
        }
    }
    ui.data_mut(|d| d.insert_temp(open_id, open));
    chosen
}

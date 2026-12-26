//! The neumorphic dropdown (`NeuSelect`): an inset field showing the
//! choice, a raised list with a check on the selected option.
//! Closes on selection, outside click or Escape; opens upward when
//! there is no room below. One tab stop: the field when closed,
//! the list when open — arrows/Home/End move the highlight,
//! Enter/Space chooses it, Escape closes back to the field.

use eframe::egui::{self, Area, CursorIcon, Id, Key, Order, Pos2, Rect, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::icons::{self, Icon};
use super::super::layout::{
    space, FIELD_PAD_ICON, FIELD_PAD_X, ICON_BTN_GLYPH, MENU_ROW_H, RADIUS_CTRL, RADIUS_S, SELECT_H,
};
use super::super::neu::{self, Depth};
use super::super::style::Theme;

fn any_open_id() -> Id {
    Id::unique("select-any-open")
}

fn rects_id() -> Id {
    Id::unique("select-open-rects")
}

/// Pre-pass (app `logic`, before the screen renders): a press
/// outside the open list (and its field) closes it AND is
/// consumed, so the control underneath never sees the
/// dismissing click.
pub fn dismiss_on_outside_press(ctx: &egui::Context) {
    let Some((list, field)) = ctx.data(|d| d.get_temp::<(Rect, Rect)>(rects_id())) else {
        return;
    };
    if super::super::consume_press_outside(ctx, &[list, field]) {
        close_all(ctx);
    }
}

/// Whether any dropdown is open (its list owns Escape and the
/// keyboard until it closes).
pub fn any_open(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<Id>(any_open_id()).is_some())
}

/// Forget any open dropdown (lock, section change).
pub fn close_all(ctx: &egui::Context) {
    if let Some(id) = ctx.data(|d| d.get_temp::<Id>(any_open_id())) {
        ctx.data_mut(|d| d.remove::<bool>(id.with("open")));
        ctx.data_mut(|d| d.remove::<usize>(id.with("highlight")));
        ctx.data_mut(|d| d.remove::<Id>(any_open_id()));
    }
    ctx.data_mut(|d| d.remove::<(Rect, Rect)>(rects_id()));
}

/// Returns the newly chosen index, if any.
pub fn select(ui: &mut Ui, th: &Theme, id: Id, options: &[&str], selected: usize) -> Option<usize> {
    let width = ui.available_width().max(0.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, SELECT_H), Sense::hover());
    // The field's own id, so focus can return to it when the
    // list closes (an auto id would not survive the round trip).
    let resp = ui
        .interact(rect, id, Sense::click())
        .on_hover_cursor(CursorIcon::PointingHand);
    let open_id = id.with("open");
    let highlight_id = id.with("highlight");
    let was_open = ui.data(|d| d.get_temp::<bool>(open_id).unwrap_or(false));
    let mut open = was_open;
    let mut highlight = ui
        .data(|d| d.get_temp::<usize>(highlight_id))
        .unwrap_or(selected)
        .min(options.len().saturating_sub(1));
    if resp.clicked() {
        if !open {
            // Only one dropdown at a time, keyboard included:
            // opening this one closes whichever was open.
            close_all(ui.ctx());
            highlight = selected.min(options.len().saturating_sub(1));
        }
        open = !open;
    }
    // Keyboard: arrows open a closed field; while open they move
    // the highlight, Enter/Space chooses, Escape closes. Only
    // when this select holds focus, so the keys are never stolen
    // from another control.
    let focused = ui.ctx().memory(|m| m.focused());
    let mut chosen = None;
    let mut close_to_field = false;
    if !open && focused == Some(id) {
        let (dx, dy, home, end) = super::group_keys(ui);
        if dx != 0 || dy != 0 || home || end {
            close_all(ui.ctx());
            open = true;
            highlight = selected.min(options.len().saturating_sub(1));
        }
    } else if open && (focused == Some(id) || focused == Some(id.with("listbox"))) {
        let (dx, dy, home, end) = super::group_keys(ui);
        let delta = dx + dy;
        if delta != 0 || home || end {
            highlight = super::group_next(highlight, options.len(), delta, home, end);
        }
        if ui.input_mut(|i| {
            i.consume_key(egui::Modifiers::NONE, Key::Enter)
                || i.consume_key(egui::Modifiers::NONE, Key::Space)
        }) && focused == Some(id.with("listbox"))
        {
            // Only from the list: Enter on the field itself is
            // egui's click, which toggles the list closed above.
            chosen = options.get(highlight).map(|_| highlight);
            open = false;
            close_to_field = true;
        }
    }
    if open && !was_open {
        // The list takes the single tab stop while it is open.
        ui.ctx().memory_mut(|m| m.request_focus(id.with("listbox")));
    }
    if close_to_field {
        ui.ctx().memory_mut(|m| m.request_focus(id));
    }
    ui.data_mut(|d| d.insert_temp(highlight_id, highlight));
    neu::surface(ui.painter(), th, rect, RADIUS_CTRL, Depth::Inset, th.bg);
    if open || resp.has_focus() {
        ui.painter().rect_stroke(
            rect,
            RADIUS_CTRL,
            egui::Stroke::new(2.0, th.accent), // full strength: see field.rs ring note
            egui::StrokeKind::Outside,
        );
    }
    let label = options.get(selected).copied().unwrap_or("Select…");
    super::name_widget(&resp, egui::Role::ComboBox, true, label);
    let label_elided = super::text_in(
        ui,
        Rect::from_min_max(
            rect.min + Vec2::new(FIELD_PAD_X, 0.0),
            rect.max - Vec2::new(FIELD_PAD_ICON, 0.0),
        ),
        label,
        sans(14.0, Weight::Regular),
        th.text,
    );
    if label_elided {
        super::tooltip::show(ui, th, &resp, label, false);
    }
    // Chevron mirrors the field's leading icon column: glyph
    // inset FIELD_PAD_X from the right edge, XS gap to the text.
    let chevron = Rect::from_center_size(
        Pos2::new(
            rect.right() - FIELD_PAD_X - ICON_BTN_GLYPH / 2.0,
            rect.center().y,
        ),
        Vec2::splat(ICON_BTN_GLYPH),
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

    if open {
        let row_h = MENU_ROW_H;
        let list_pad = space::XS;
        let list_h = options.len() as f32 * row_h + 2.0 * list_pad;
        let room_below = ui.ctx().content_rect().bottom() - rect.bottom();
        let up = room_below < list_h + space::M;
        let pos = if up {
            Pos2::new(rect.left(), rect.top() - space::XS - list_h)
        } else {
            Pos2::new(rect.left(), rect.bottom() + space::XS)
        };
        // Keep the whole list on screen even when the field sits
        // near an edge (right-hand column, short window).
        let screen = ui.ctx().content_rect();
        let pos = Pos2::new(
            pos.x.clamp(
                screen.left() + space::XS,
                (screen.right() - width - space::XS).max(screen.left() + space::XS),
            ),
            pos.y.clamp(
                screen.top() + space::XS,
                (screen.bottom() - list_h - space::XS).max(screen.top() + space::XS),
            ),
        );
        let area = Area::new(id.with("list"))
            .order(Order::Foreground)
            .fixed_pos(pos)
            .show(ui.ctx(), |ui| {
                let (list, _) = ui.allocate_exact_size(Vec2::new(width, list_h), Sense::hover());
                let list_resp =
                    ui.interact(list, id.with("listbox"), Sense::focusable_noninteractive());
                super::name_widget(&list_resp, egui::Role::ListBox, true, label);
                neu::surface(ui.painter(), th, list, RADIUS_CTRL, Depth::Raised, th.bg);
                for (i, opt) in options.iter().enumerate() {
                    let r = Rect::from_min_size(
                        Pos2::new(
                            list.left() + list_pad,
                            list.top() + list_pad + i as f32 * row_h,
                        ),
                        Vec2::new(width - 2.0 * list_pad, row_h),
                    );
                    // Options take mouse clicks but are not tab
                    // stops: the listbox holds the one stop.
                    let row = ui
                        .interact(r, id.with(("opt", i)), Sense::CLICK)
                        .on_hover_cursor(CursorIcon::PointingHand);
                    let is_sel = i == selected;
                    let is_highlight = i == highlight;
                    if is_highlight || row.hovered() {
                        ui.painter().rect_filled(r, RADIUS_S, th.accent_soft);
                    }
                    let (font, color) = if is_sel {
                        (sans(14.0, Weight::SemiBold), th.accent_on_soft)
                    } else {
                        (sans(14.0, Weight::Regular), th.text)
                    };
                    let opt_elided = super::text_in(
                        ui,
                        Rect::from_min_max(
                            r.min + Vec2::new(space::S, 0.0),
                            r.max - Vec2::new(space::S + ICON_BTN_GLYPH + space::XS, 0.0),
                        ),
                        opt,
                        font,
                        color,
                    );
                    if opt_elided {
                        super::tooltip::show(ui, th, &row, opt, false);
                    }
                    if is_sel {
                        icons::paint(
                            ui.painter(),
                            Rect::from_center_size(
                                Pos2::new(
                                    r.right() - space::S - ICON_BTN_GLYPH / 2.0,
                                    r.center().y,
                                ),
                                Vec2::splat(ICON_BTN_GLYPH),
                            ),
                            Icon::Check,
                            th.accent_on_soft,
                            false,
                            th.bg,
                        );
                    }
                    if is_highlight && list_resp.has_focus() {
                        super::focus_ring(ui, th, r, RADIUS_S);
                    }
                    super::name_toggle(&row, egui::Role::ListBoxOption, true, is_sel, opt);
                    if row.clicked() {
                        chosen = Some(i);
                    }
                }
            });
        ui.data_mut(|d| d.insert_temp(rects_id(), (area.response.rect, rect)));
        let clicked_outside = ui.input(|i| i.pointer.any_pressed())
            && !area
                .response
                .rect
                .contains(ui.input(|i| i.pointer.interact_pos().unwrap_or_default()))
            && !rect.contains(ui.input(|i| i.pointer.interact_pos().unwrap_or_default()));
        let escape = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Escape));
        if chosen.is_some() || clicked_outside || escape {
            // Escape is consumed here: it closes the list only.
            open = false;
            if chosen.is_some() || escape {
                // Focus returns to the field; an outside click
                // keeps focus wherever the user put it.
                ui.ctx().memory_mut(|m| m.request_focus(id));
            }
        }
    }
    ui.data_mut(|d| d.insert_temp(open_id, open));
    if open {
        ui.data_mut(|d| d.insert_temp(any_open_id(), id));
    } else if ui.data(|d| d.get_temp::<Id>(any_open_id())) == Some(id) {
        ui.data_mut(|d| d.remove::<Id>(any_open_id()));
        ui.data_mut(|d| d.remove::<(Rect, Rect)>(rects_id()));
    }
    chosen
}

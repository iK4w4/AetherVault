//! The custom right-click menu over text fields: Cut / Copy / Paste /
//! Select All. Copy and Cut go through the app's protected copy
//! (auto-clearing while the vault is unlocked), never straight to
//! the clipboard. Masked fields offer only Paste and Select All.

use eframe::egui::{
    self, text::CCursorRange, Area, Context, Id, Key, Order, Pos2, Rect, Sense, Vec2,
};

use super::fonts::{sans, Weight};
use super::icons::{self, Icon};
use super::layout::{self, space};
use super::neu::{self, Depth};
use super::style::Theme;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Action {
    Cut,
    Copy,
    Paste,
    SelectAll,
}

#[derive(Clone, Copy)]
struct Open {
    field: Id,
    pos: Pos2,
    masked: bool,
    has_selection: bool,
    /// The field was enabled when the menu opened; Paste (and
    /// Cut) must respect a disabled field.
    enabled: bool,
}

fn open_id() -> Id {
    Id::unique("ctx-menu-open")
}
fn pending_id() -> Id {
    Id::unique("ctx-menu-pending")
}
fn copy_id() -> Id {
    Id::unique("ctx-copy-request")
}
fn rect_id() -> Id {
    Id::unique("ctx-menu-rect")
}

/// Pre-pass (app `logic`, before the screen renders): a press
/// outside the open menu closes it AND is consumed, so the
/// control underneath never sees the dismissing click.
pub fn dismiss_on_outside_press(ctx: &Context) {
    if !is_open(ctx) {
        return;
    }
    let Some(rect) = ctx.data(|d| d.get_temp::<Rect>(rect_id())) else {
        return;
    };
    if super::consume_press_outside(ctx, &[rect]) {
        close(ctx);
    }
}

fn selection(ctx: &Context, field: Id) -> Option<std::ops::Range<usize>> {
    let st = egui::text_edit::TextEditState::load(ctx, field)?;
    let r = st.cursor.char_range()?;
    let range = r.as_sorted_char_range();
    (range.start.0 < range.end.0).then_some(range.start.0..range.end.0)
}

/// Called by a field on right-click.
pub fn open(ctx: &Context, field: Id, pos: Pos2, masked: bool, enabled: bool) {
    let has_selection = selection(ctx, field).is_some();
    ctx.data_mut(|d| {
        d.insert_temp(
            open_id(),
            Open {
                field,
                pos,
                masked,
                has_selection,
                enabled,
            },
        )
    });
}

pub fn is_open(ctx: &Context) -> bool {
    ctx.data(|d| d.get_temp::<Open>(open_id()).is_some())
}

/// A field asks whether the menu chose an action for it.
pub fn take_action(ctx: &Context, field: Id) -> Option<Action> {
    let pending = ctx.data(|d| d.get_temp::<(Id, Action)>(pending_id()))?;
    if pending.0 != field {
        return None;
    }
    ctx.data_mut(|d| d.remove::<(Id, Action)>(pending_id()));
    Some(pending.1)
}

fn byte_range(text: &str, chars: std::ops::Range<usize>) -> std::ops::Range<usize> {
    let mut idx = text
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(text.len()));
    let start = idx.clone().nth(chars.start).unwrap_or(text.len());
    let end = idx.nth(chars.end).unwrap_or(text.len());
    start..end
}

/// Apply `action` to the field's buffer. Paste keeps newlines in a
/// multiline field (normalised to `\n`, as Ctrl+V does) and
/// flattens them to spaces in a single-line field.
pub fn apply(
    ctx: &Context,
    field: Id,
    buf: &mut String,
    action: Action,
    masked: bool,
    multiline: bool,
) {
    let sel = selection(ctx, field);
    let mut caret = None;
    match action {
        Action::Copy | Action::Cut if !masked => {
            if let Some(chars) = sel {
                let bytes = byte_range(buf, chars.clone());
                request_copy(ctx, buf[bytes.clone()].to_string());
                if action == Action::Cut {
                    buf.replace_range(bytes, "");
                    caret = Some(chars.start);
                }
            }
        }
        Action::Paste => {
            if let Ok(text) = crate::vault::clipboard::read_clipboard_text() {
                let text = if multiline {
                    text.replace("\r\n", "\n").replace('\r', "\n")
                } else {
                    text.replace(['\r', '\n'], " ")
                };
                let chars = sel.unwrap_or_else(|| {
                    let at = egui::text_edit::TextEditState::load(ctx, field)
                        .and_then(|s| s.cursor.char_range())
                        .map_or(buf.chars().count(), |r| r.primary.index.0);
                    at..at
                });
                let bytes = byte_range(buf, chars.clone());
                buf.replace_range(bytes, &text);
                caret = Some(chars.start + text.chars().count());
            }
        }
        Action::SelectAll => {
            if let Some(mut st) = egui::text_edit::TextEditState::load(ctx, field) {
                st.cursor
                    .set_char_range(Some(CCursorRange::select_all_str(buf)));
                st.store(ctx, field);
            }
        }
        _ => {}
    }
    if let Some(at) = caret {
        if let Some(mut st) = egui::text_edit::TextEditState::load(ctx, field) {
            st.cursor
                .set_char_range(Some(CCursorRange::one(egui::text::CCursor::new(at))));
            st.store(ctx, field);
        }
    }
}

/// Text the user asked to copy (menu, Ctrl+C); the app routes it.
pub fn request_copy(ctx: &Context, text: String) {
    ctx.data_mut(|d| d.insert_temp(copy_id(), text));
}

pub fn take_copy(ctx: &Context) -> Option<String> {
    let t = ctx.data(|d| d.get_temp::<String>(copy_id()))?;
    ctx.data_mut(|d| d.remove::<String>(copy_id()));
    Some(t)
}

pub fn close(ctx: &Context) {
    ctx.data_mut(|d| d.remove::<Open>(open_id()));
    ctx.data_mut(|d| d.remove::<(Id, Action)>(pending_id()));
    ctx.data_mut(|d| d.remove::<Rect>(rect_id()));
}

/// Paint the open menu, if any.
///
/// One grid for every row: XS menu padding, XS row inset, a fixed
/// ICON_COL icon column, XS, the label (same x on every row), a
/// fixed label column, L, and the shortcut column whose right
/// edge is the same on every row. Row height is MENU_ROW_H.
pub fn show(ctx: &Context, th: &Theme) {
    let Some(open) = ctx.data(|d| d.get_temp::<Open>(open_id())) else {
        return;
    };
    let items: [(Action, &str, &str, Icon, bool); 4] = [
        (
            Action::Cut,
            "Cut",
            "Ctrl+X",
            Icon::Scissors,
            open.has_selection && !open.masked && open.enabled,
        ),
        (
            Action::Copy,
            "Copy",
            "Ctrl+C",
            Icon::Copy,
            open.has_selection && !open.masked,
        ),
        (
            Action::Paste,
            "Paste",
            "Ctrl+V",
            Icon::ClipboardPaste,
            open.enabled,
        ),
        (
            Action::SelectAll,
            "Select All",
            "Ctrl+A",
            Icon::WholeWord,
            true,
        ),
    ];
    // Fixed columns, derived from the tokens: menu pad + row
    // inset + icon column + gap + label column + gap + shortcut
    // column + row inset + menu pad.
    const LABEL_COL: f32 = 96.0;
    const SHORTCUT_COL: f32 = 48.0;
    let width = 2.0 * space::XS
        + 2.0 * space::XS
        + layout::ICON_COL
        + space::XS
        + LABEL_COL
        + space::L
        + SHORTCUT_COL;
    let size = Vec2::new(
        width,
        items.len() as f32 * layout::MENU_ROW_H + 2.0 * space::XS,
    );
    let screen = ctx.content_rect();
    let pos = Pos2::new(
        open.pos.x.clamp(
            screen.left() + space::XS,
            (screen.right() - size.x - space::XS).max(screen.left() + space::XS),
        ),
        open.pos.y.clamp(
            screen.top() + space::XS,
            (screen.bottom() - size.y - space::XS).max(screen.top() + space::XS),
        ),
    );
    ctx.data_mut(|d| d.insert_temp(rect_id(), Rect::from_min_size(pos, size)));
    let mut chosen = None;
    let area = Area::new(Id::unique("ctx-menu"))
        .order(Order::Foreground)
        .fixed_pos(pos)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
            neu::surface(
                ui.painter(),
                th,
                rect,
                layout::RADIUS_CTRL,
                Depth::Raised,
                th.bg,
            );
            for (i, (action, label, shortcut, icon, enabled)) in items.iter().enumerate() {
                let r = Rect::from_min_size(
                    Pos2::new(
                        rect.left() + space::XS,
                        rect.top() + space::XS + i as f32 * layout::MENU_ROW_H,
                    ),
                    Vec2::new(size.x - 2.0 * space::XS, layout::MENU_ROW_H),
                );
                let resp = ui.interact(
                    r,
                    Id::unique(("ctx-item", i)),
                    if *enabled {
                        Sense::click()
                    } else {
                        Sense::hover()
                    },
                );
                let color = if *enabled { th.text } else { th.subtle };
                if *enabled && resp.hovered() {
                    ui.painter()
                        .rect_filled(r, layout::RADIUS_S, th.accent_soft);
                }
                // Icon centred in its fixed column; label x and
                // shortcut right edge identical on every row.
                let icon_col = Rect::from_min_size(
                    Pos2::new(r.left() + space::XS, r.top()),
                    Vec2::new(layout::ICON_COL, r.height()),
                );
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(icon_col.center(), Vec2::splat(layout::ICON)),
                    *icon,
                    if *enabled && resp.hovered() {
                        // On the accent-soft hover wash the plain
                        // accent fails contrast; the on-soft token
                        // is the one measured against that wash.
                        th.accent_on_soft
                    } else {
                        color
                    },
                    false,
                    th.bg,
                );
                let label_x = icon_col.right() + space::XS;
                super::widgets::text_in(
                    ui,
                    Rect::from_min_max(
                        Pos2::new(label_x, r.top()),
                        Pos2::new(label_x + LABEL_COL, r.bottom()),
                    ),
                    label,
                    sans(13.0, Weight::Medium),
                    color,
                );
                let g = super::widgets::galley(ui, shortcut, sans(12.0, Weight::Regular), th.muted);
                ui.painter().galley(
                    Pos2::new(
                        r.right() - space::XS - g.size().x,
                        r.center().y - g.size().y / 2.0,
                    ),
                    g,
                    if *enabled { th.muted } else { th.subtle },
                );
                if *enabled && resp.has_focus() {
                    super::widgets::focus_ring(ui, th, r, layout::RADIUS_S);
                }
                super::widgets::name_widget(&resp, egui::Role::MenuItem, *enabled, label);
                if *enabled && resp.clicked() {
                    chosen = Some(*action);
                }
            }
        });
    let pointer = ctx.input(|i| i.pointer.interact_pos());
    let outside = ctx.input(|i| i.pointer.any_pressed())
        && pointer.is_some_and(|p| !area.response.rect.contains(p));
    if let Some(a) = chosen {
        ctx.data_mut(|d| d.insert_temp(pending_id(), (open.field, a)));
        close(ctx);
        ctx.request_repaint();
    } else if outside || ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Escape)) {
        // Consumed: Escape closed this menu only, nothing under it.
        close(ctx);
    }
}

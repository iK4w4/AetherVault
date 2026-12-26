//! Text fields: an inset groove (`neu-input`) around egui's text
//! editor, with focus and error rings, an optional leading icon and
//! trailing buttons (reveal, clear).

use eframe::egui::{
    self, Color32, Id, Key, Margin, Rect, Response, RichText, Sense, Stroke, StrokeKind, TextEdit,
    Ui, Vec2,
};

use super::super::fonts::{mono, sans, Weight};
use super::super::icons::{self, Icon};
use super::super::layout::{
    space, FIELD_H, FIELD_PAD_ICON, FIELD_PAD_X, ICON_BTN_GLYPH, ICON_BTN_M, RADIUS_CTRL, RADIUS_S,
};
use super::super::neu::{self, Depth};
use super::super::style::Theme;

pub struct Field<'a> {
    id: Id,
    buf: &'a mut String,
    hint: &'a str,
    password: bool,
    mono: bool,
    error: bool,
    height: f32,
    radius: f32,
    font_size: f32,
    leading: Option<Icon>,
    reveal: Option<&'a mut bool>,
    clear_button: bool,
    rows: usize,
    width: Option<f32>,
    focus: bool,
    enabled: bool,
}

pub struct FieldOutput {
    pub response: Response,
    pub changed: bool,
    pub submitted: bool,
}

fn registry_id() -> Id {
    Id::unique("field-undo-registry")
}

/// Every field that renders registers its id here, so the undo
/// history egui keeps per id (snapshots of the full text,
/// secrets included) can be cleared wholesale at the moments
/// the app wipes its own buffers: lock, unlock, a new editor
/// (entry switch), a credential prompt opening. Without this,
/// Ctrl+Z in a reopened field — same static id — resurrects
/// the previous entry's password, or the master password on
/// the lock screen itself.
pub fn clear_all_undoers(ctx: &egui::Context) {
    let ids: Vec<(Id, u64)> = ctx
        .data(|d| d.get_temp::<Vec<(Id, u64)>>(registry_id()))
        .unwrap_or_default();
    for (id, _) in ids {
        clear_undoer(ctx, id);
    }
}

fn clear_undoer(ctx: &egui::Context, id: Id) {
    if let Some(mut st) = egui::text_edit::TextEditState::load(ctx, id) {
        st.clear_undoer();
        st.store(ctx, id);
    }
}

/// A field that was absent for at least one full frame and
/// comes back is a new opening (dialog reopened, another
/// entry, tab switch): its old undo snapshots belong to
/// whatever the field held before, so they go. Undo within a
/// continuous editing session is untouched.
fn stale(last_seen: u64, now: u64) -> bool {
    now > last_seen + 1
}

fn register(ctx: &egui::Context, id: Id) {
    let now = ctx.cumulative_frame_nr();
    let mut clear = false;
    ctx.data_mut(|d| {
        let ids = d.get_temp_mut_or_default::<Vec<(Id, u64)>>(registry_id());
        match ids.iter_mut().find(|(i, _)| *i == id) {
            Some((_, last_seen)) => {
                clear = stale(*last_seen, now);
                *last_seen = now;
            }
            None => ids.push((id, now)),
        }
    });
    if clear {
        clear_undoer(ctx, id);
    }
}

impl<'a> Field<'a> {
    pub fn new(id: impl std::hash::Hash + std::fmt::Debug, buf: &'a mut String) -> Self {
        Self {
            id: Id::unique(id),
            buf,
            hint: "",
            password: false,
            mono: false,
            error: false,
            height: FIELD_H,
            radius: RADIUS_CTRL,
            font_size: 14.0,
            leading: None,
            reveal: None,
            clear_button: false,
            rows: 1,
            width: None,
            focus: false,
            enabled: true,
        }
    }
    pub fn hint(mut self, h: &'a str) -> Self {
        self.hint = h;
        self
    }
    /// Masked unless `reveal` is set to true.
    pub fn password(mut self, reveal: &'a mut bool) -> Self {
        self.password = true;
        self.reveal = Some(reveal);
        self
    }
    /// Masked with no reveal toggle of its own.
    pub fn masked(mut self, masked: bool) -> Self {
        self.password = masked;
        self
    }
    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }
    pub fn error(mut self, e: bool) -> Self {
        self.error = e;
        self
    }
    pub fn size(mut self, height: f32, font_size: f32) -> Self {
        self.height = height;
        self.font_size = font_size;
        self
    }
    pub fn radius(mut self, r: f32) -> Self {
        self.radius = r;
        self
    }
    pub fn leading(mut self, icon: Icon) -> Self {
        self.leading = Some(icon);
        self
    }
    pub fn clearable(mut self) -> Self {
        self.clear_button = true;
        self
    }
    pub fn rows(mut self, rows: usize) -> Self {
        self.rows = rows;
        self
    }
    pub fn width(mut self, w: f32) -> Self {
        self.width = Some(w);
        self
    }
    /// Request keyboard focus this frame.
    pub fn focus(mut self, f: bool) -> Self {
        self.focus = f;
        self
    }
    pub fn enabled(mut self, e: bool) -> Self {
        self.enabled = e;
        self
    }

    /// The accessible name for this field: the hint text a sighted
    /// user reads in the empty field, when one is set. egui's
    /// TextEdit reports role + value + hint but no name, so without
    /// this the field is announced as an unnamed text input — every
    /// field in the app (search, title, passwords, …) included.
    /// A field with no hint stays unnamed; wiring its visible label
    /// in is a per-call-site job, not this one.
    fn accessible_name(&self) -> Option<&str> {
        if self.hint.is_empty() {
            None
        } else {
            Some(self.hint)
        }
    }

    pub fn show(self, ui: &mut Ui, th: &Theme) -> FieldOutput {
        register(ui.ctx(), self.id);
        let width = self.width.unwrap_or_else(|| ui.available_width()).max(0.0);
        let line_h = self.font_size * 1.45;
        let height = if self.rows > 1 {
            self.rows as f32 * line_h + 2.0 * space::S
        } else {
            self.height
        };
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
        neu::surface(ui.painter(), th, rect, self.radius, Depth::Inset, th.bg);

        // Leading icon: FIELD_PAD_X inset, glyph column, XS gap,
        // then the text at FIELD_PAD_ICON — the same column the
        // select's chevron mirrors on the right.
        let left_pad: f32 = if self.leading.is_some() {
            FIELD_PAD_ICON
        } else {
            FIELD_PAD_X
        };
        // Reserve the trailing column whenever a trailing button
        // can appear, not only while it is showing: the clear
        // button popping in on the first typed character used to
        // shrink the text column and shift the text under it.
        let has_trailing = self.reveal.is_some() || self.clear_button;
        // Trailing button column: XS inset + ICON_BTN_M button +
        // XXS gap before the text.
        let right_pad = if has_trailing {
            space::XS + ICON_BTN_M + space::XXS
        } else {
            FIELD_PAD_X
        };
        if let Some(icon) = self.leading {
            let r = Rect::from_center_size(
                egui::pos2(
                    rect.left() + FIELD_PAD_X + ICON_BTN_GLYPH / 2.0,
                    rect.center().y,
                ),
                Vec2::splat(ICON_BTN_GLYPH),
            );
            icons::paint(ui.painter(), r, icon, th.subtle, false, th.bg);
        }
        let revealed = self.reveal.as_deref().copied().unwrap_or(false);
        let font = if self.mono {
            mono(self.font_size, Weight::Regular)
        } else {
            sans(self.font_size, Weight::Regular)
        };
        let inner = Rect::from_min_max(
            egui::pos2(rect.left() + left_pad.min(width), rect.top()),
            egui::pos2(
                (rect.right() - right_pad).max(rect.left() + left_pad.min(width)),
                rect.bottom(),
            ),
        );
        let mut edit = if self.rows > 1 {
            TextEdit::multiline(&mut *self.buf).desired_rows(self.rows)
        } else {
            TextEdit::singleline(&mut *self.buf)
                .align(egui::Align2::LEFT_CENTER)
                .min_size(inner.size())
        };
        edit = edit
            .id(self.id)
            .frame(egui::Frame::NONE)
            .margin(Margin::symmetric(
                0,
                if self.rows > 1 { space::S as i8 } else { 0 },
            ))
            .font(font.clone())
            .text_color(if self.enabled { th.text } else { th.disabled })
            .password(self.password && !revealed)
            .desired_width(inner.width())
            .hint_text(RichText::new(self.hint).font(font).color(th.subtle));
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(inner)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        let output = child
            .add_enabled_ui(self.enabled, |ui| {
                if self.rows > 1 {
                    egui::ScrollArea::vertical()
                        .id_salt(self.id.with("scroll"))
                        .max_height(inner.height())
                        .show(ui, |ui| edit.show(ui))
                        .inner
                } else {
                    edit.show(ui)
                }
            })
            .inner;
        let response = output.response.response;
        // Name the edit control from its hint, after egui's own
        // TextEdit info is set: `accessible_name` only sets the
        // accesskit label, so role, value and hint reporting are
        // untouched, and it is a no-op with no screen reader.
        let response = match self.accessible_name() {
            Some(name) => response.accessible_name(name),
            None => response,
        };
        let masked_now = self.password && !revealed;
        if response.secondary_clicked() {
            if self.enabled {
                response.request_focus();
            }
            if let Some(pos) = response.interact_pointer_pos() {
                crate::ui::menu::open(ui.ctx(), self.id, pos, masked_now, self.enabled);
            }
        }
        if let Some(action) = crate::ui::menu::take_action(ui.ctx(), self.id) {
            // A disabled field (a save in flight) takes no edits,
            // Paste included. Copy/Select All change nothing.
            if self.enabled
                || matches!(
                    action,
                    crate::ui::menu::Action::Copy | crate::ui::menu::Action::SelectAll
                )
            {
                crate::ui::menu::apply(
                    ui.ctx(),
                    self.id,
                    self.buf,
                    action,
                    masked_now,
                    self.rows > 1,
                );
            }
        }
        if self.focus {
            response.request_focus();
        }
        let submitted = response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));

        if let Some(reveal) = self.reveal {
            let r = Rect::from_center_size(
                egui::pos2(rect.right() - space::XS - ICON_BTN_M / 2.0, rect.center().y),
                Vec2::splat(ICON_BTN_M),
            );
            let b = ui.interact(
                r,
                self.id.with("eye"),
                if self.enabled {
                    Sense::click()
                } else {
                    Sense::hover()
                },
            );
            let b = if self.enabled {
                b.on_hover_cursor(egui::CursorIcon::PointingHand)
            } else {
                b
            };
            let color = if !self.enabled {
                th.disabled
            } else if b.hovered() {
                th.text
            } else {
                th.muted
            };
            icons::paint(
                ui.painter(),
                Rect::from_center_size(r.center(), Vec2::splat(ICON_BTN_GLYPH)),
                if *reveal { Icon::EyeOff } else { Icon::Eye },
                color,
                false,
                th.bg,
            );
            if b.has_focus() {
                super::focus_ring(ui, th, r, RADIUS_S);
            }
            super::name_widget(
                &b,
                egui::Role::Button,
                self.enabled,
                if *reveal { "Hide" } else { "Show" },
            );
            if self.enabled && b.clicked() {
                *reveal = !*reveal;
            }
        } else if self.clear_button && !self.buf.is_empty() {
            // Same size as the reveal button: one trailing-button
            // size everywhere, whichever button it is.
            let r = Rect::from_center_size(
                egui::pos2(rect.right() - space::XS - ICON_BTN_M / 2.0, rect.center().y),
                Vec2::splat(ICON_BTN_M),
            );
            let b = ui.interact(
                r,
                self.id.with("clear"),
                if self.enabled {
                    Sense::click()
                } else {
                    Sense::hover()
                },
            );
            let b = if self.enabled {
                b.on_hover_cursor(egui::CursorIcon::PointingHand)
            } else {
                b
            };
            let color = if !self.enabled {
                th.disabled
            } else if b.hovered() {
                th.text
            } else {
                th.muted
            };
            icons::paint(
                ui.painter(),
                Rect::from_center_size(r.center(), Vec2::splat(ICON_BTN_GLYPH)),
                Icon::X,
                color,
                false,
                th.bg,
            );
            if b.has_focus() {
                super::focus_ring(ui, th, r, RADIUS_S);
            }
            super::name_widget(&b, egui::Role::Button, self.enabled, "Clear");
            if self.enabled && b.clicked() {
                crate::ui::wipe(self.buf);
            }
        }
        // Full-strength ring: accent/danger are contrast-ensured
        // (>= 4.5:1 on bg) in every palette, while a 55% accent /
        // 48% danger wash measured only ~2.1:1 — under the 3:1
        // non-text benchmark, so keyboard focus was easy to lose.
        let ring = if self.error {
            Some(th.danger)
        } else if response.has_focus() {
            Some(th.accent)
        } else {
            None
        };
        if let Some(c) = ring {
            ui.painter()
                .rect_stroke(rect, self.radius, Stroke::new(2.0, c), StrokeKind::Outside);
        }
        FieldOutput {
            changed: response.changed(),
            submitted,
            response,
        }
    }
}

/// A form row: small muted label above the field.
pub fn label(ui: &mut Ui, th: &Theme, text: &str) {
    super::text(ui, text, sans(12.0, Weight::Medium), th.muted);
    ui.add_space(space::XS);
}

/// An error / warning line under a field.
pub fn message(ui: &mut Ui, color: Color32, text: &str) {
    ui.add_space(space::XS);
    ui.add(
        egui::Label::new(
            RichText::new(text)
                .font(sans(12.0, Weight::Medium))
                .color(color),
        )
        .wrap(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_all_undoers_drops_seeded_secret_history() {
        let ctx = egui::Context::default();
        let id = Id::unique("unlock-password");
        register(&ctx, id);
        // Seed the undo history the way typing a master
        // password would, then wipe the field buffer.
        let mut st = egui::text_edit::TextEditState::default();
        let mut undoer = st.undoer();
        let snapshot = (
            egui::text::CCursorRange::one(egui::text::CCursor::new(6)),
            "secret".to_string(),
        );
        undoer.add_undo(&snapshot);
        st.set_undoer(undoer);
        st.store(&ctx, id);
        let empty = (
            egui::text::CCursorRange::one(egui::text::CCursor::new(0)),
            String::new(),
        );
        assert!(
            egui::text_edit::TextEditState::load(&ctx, id)
                .unwrap()
                .undoer()
                .has_undo(&empty),
            "seeded history must be undoable before the clear"
        );
        clear_all_undoers(&ctx);
        let mut after = egui::text_edit::TextEditState::load(&ctx, id)
            .unwrap()
            .undoer();
        assert!(!after.has_undo(&empty));
        assert!(after.undo(&empty).is_none(), "Ctrl+Z must restore nothing");
    }

    #[test]
    fn reappearing_field_is_stale_continuous_field_is_not() {
        assert!(!stale(10, 10));
        assert!(!stale(10, 11));
        assert!(stale(10, 12));
    }

    #[test]
    fn accessible_name_is_the_hint_when_set() {
        let mut buf = String::new();
        let field = Field::new("test", &mut buf).hint("Search vault (Ctrl+K)");
        assert_eq!(field.accessible_name(), Some("Search vault (Ctrl+K)"));
    }

    #[test]
    fn accessible_name_is_none_without_a_hint() {
        let mut buf = String::new();
        let field = Field::new("test", &mut buf);
        assert_eq!(field.accessible_name(), None);
    }
}

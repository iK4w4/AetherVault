//! Modal dialogs on a raised card over a dimmed backdrop: the
//! confirm dialog (destructive ones require typing CONFIRM) and the
//! credential prompt (master password, or recovery key where
//! allowed) whose check runs in the backend.

use eframe::egui::{
    self, Context, Frame, Id, Key, Margin, Modal, Role, ScrollArea, Sense, Shape, Ui,
};

use super::fonts::{sans, Weight};
use super::icons::Icon;
use super::layout::{self, space};
use super::neu::{self, Depth};
use super::style::Theme;
use super::widgets::button::{Button, Kind};
use super::widgets::field::{self, Field};
use super::widgets::name_widget;

/// What a screen reader hears for a dialog title. The title is
/// painted as a galley, so without this a screen-reader user
/// tabbing into a dialog — a destructive confirm most of all —
/// never hears what the dialog is for.
pub fn title_accessible_text(title: &str) -> String {
    format!("Dialog: {title}")
}

/// The one word that confirms a destructive action, everywhere.
pub const CONFIRM_WORD: &str = "CONFIRM";

/// A modal card `width` wide. Returns the content's result and
/// whether Escape / a backdrop click asked to close.
pub fn modal<R>(
    ctx: &Context,
    th: &Theme,
    id: Id,
    width: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> (R, bool) {
    let overlay_was_open = super::menu::is_open(ctx) || super::widgets::select::any_open(ctx);
    // Never wider or taller than the window: at 150% zoom the
    // logical window can be ~613x413, where a fixed 640-wide
    // editor (or a tall credential card) clipped off both edges
    // with its buttons unreachable. Clamp the width and scroll
    // the body when it is taller than the screen.
    let screen = ctx.content_rect();
    // One M margin to the window edge on every side; DIALOG_PAD
    // inside the card. Title, body and footer all live in the
    // same content column, so their edges line up.
    let width = width.min((screen.width() - 2.0 * space::M).max(240.0));
    let max_body_h = (screen.height() - 2.0 * space::M - 2.0 * layout::DIALOG_PAD).max(120.0);
    // The area's sizing pass caps content at egui's default area
    // size (~400 tall) and the measured size then sticks: the
    // editor opened half-height with Save/Cancel below the fold.
    // Seed the sizing pass with the full height we allow; small
    // dialogs still shrink to their content.
    let area = Modal::default_area(id).default_size(egui::vec2(
        width,
        (screen.height() - 2.0 * space::M).max(120.0),
    ));
    let resp = Modal::new(id)
        .area(area)
        .backdrop_color(th.scrim)
        .frame(Frame::NONE)
        .show(ctx, |ui| {
            let bg = ui.painter().add(Shape::Noop);
            let inner = Frame::NONE
                .inner_margin(Margin::same(layout::DIALOG_PAD as i8))
                .show(ui, |ui| {
                    ui.set_width(width - 2.0 * layout::DIALOG_PAD);
                    ScrollArea::vertical()
                        .id_salt(id.with("modal-body"))
                        .max_height(max_body_h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            // XS reserved for the scrollbar so it
                            // never paints over the content column.
                            ui.set_width(width - 2.0 * layout::DIALOG_PAD - space::XS);
                            add(ui)
                        })
                        .inner
                });
            let rect = inner.response.rect;
            ui.painter().set(
                bg,
                neu::surface_shape(th, rect, layout::RADIUS_CARD, Depth::Raised, th.bg),
            );
            inner.inner
        });
    // Escape (or a backdrop click) that only closed the
    // right-click menu / an open dropdown must not also close
    // the dialog underneath it.
    let close = resp.should_close() && !overlay_was_open;
    (resp.inner, close)
}

pub fn title_row(ui: &mut Ui, th: &Theme, icon: Icon, title: &str, danger: bool) {
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(layout::ICON_BTN_L, layout::ICON_BTN_L),
            egui::Sense::hover(),
        );
        neu::surface(
            ui.painter(),
            th,
            rect,
            layout::RADIUS_CTRL,
            Depth::InsetSm,
            th.bg,
        );
        super::icons::paint(
            ui.painter(),
            egui::Rect::from_center_size(rect.center(), egui::vec2(layout::ICON, layout::ICON)),
            icon,
            if danger { th.danger } else { th.accent },
            false,
            th.bg,
        );
        ui.add_space(space::S);
        // Title measured to the remaining width and centred on
        // the icon box's axis; it never claims the full row.
        let text_w = ui.available_width().max(80.0);
        let g = super::widgets::wrap_galley(ui, title, sans(18.0, Weight::Bold), th.text, text_w);
        let h = g.size().y.max(layout::ICON_BTN_L);
        let (trect, title_resp) = ui.allocate_exact_size(
            egui::vec2(text_w, h),
            // Focusable only when a screen reader is on, like
            // the clipboard pill and the 2FA card: otherwise the
            // title stays out of the tab order.
            if ui.memory(|mem| mem.options.screen_reader) {
                Sense::focusable_noninteractive()
            } else {
                Sense::hover()
            },
        );
        // The title is painter-only, so without this a screen
        // reader never hears what the dialog is — including a
        // destructive confirm, whose CONFIRM field announces
        // only its own hint.
        name_widget(
            &title_resp,
            Role::Label,
            true,
            &title_accessible_text(title),
        );
        ui.painter().galley(
            egui::pos2(trect.left(), trect.center().y - g.size().y / 2.0),
            g,
            th.text,
        );
    });
    ui.add_space(space::M);
}

/// Width of a footer button: measured label plus M padding a
/// side (and the button widget's own 4 pt ink slack), so a
/// right-aligned footer lands exactly on the content edge.
fn footer_btn_w(ui: &Ui, label: &str) -> f32 {
    // Colour does not affect the measured width.
    super::widgets::galley(
        ui,
        label,
        sans(12.0, Weight::SemiBold),
        egui::Color32::WHITE,
    )
    .size()
    .x + 2.0 * space::M
        + 4.0
}

#[derive(Default)]
pub struct ConfirmState {
    typed: String,
    /// The CONFIRM field takes focus once, on open — never again,
    /// so Tab can leave it.
    focused: bool,
    /// Frame the dialog first appeared. Enter on that frame is
    /// the keypress that opened it (for example Enter on a dirty
    /// editor's Cancel button), never a confirmation.
    opened_frame: Option<u64>,
    last_shown_frame: Option<u64>,
}

pub enum ConfirmOutcome {
    Pending,
    Cancel,
    Confirm,
}

pub struct ConfirmSpec<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub description: &'a str,
    pub confirm_label: &'a str,
    /// Destructive: danger styling and the CONFIRM word gate.
    pub destructive: bool,
}

pub fn confirm(
    ctx: &Context,
    th: &Theme,
    state: &mut ConfirmState,
    spec: &ConfirmSpec,
) -> ConfirmOutcome {
    let frame = ctx.cumulative_frame_nr();
    let first_frame = state
        .last_shown_frame
        .is_none_or(|last| frame > last.saturating_add(1));
    if first_frame {
        state.opened_frame = Some(frame);
    }
    state.last_shown_frame = Some(frame);
    let (out, close) = modal(ctx, th, Id::unique(spec.id), 440.0, |ui| {
        title_row(
            ui,
            th,
            if spec.destructive {
                Icon::TriangleAlert
            } else {
                Icon::CircleCheck
            },
            spec.title,
            spec.destructive,
        );
        super::widgets::para(ui, spec.description, 13.0, th.muted);
        let mut submit = false;
        if spec.destructive {
            ui.add_space(space::M);
            field::label(ui, th, &format!("Type {CONFIRM_WORD} to continue"));
            let first = !state.focused;
            state.focused = true;
            let out = Field::new((spec.id, "confirm"), &mut state.typed)
                .hint(CONFIRM_WORD)
                .mono()
                .size(layout::FIELD_H, 13.0)
                .focus(first)
                .show(ui, th);
            submit = out.submitted;
        }
        let ready = !spec.destructive || state.typed == CONFIRM_WORD;
        ui.add_space(space::L);
        let mut result = ConfirmOutcome::Pending;
        // Footer: same BTN_H, S gap, right edge on the content edge.
        ui.horizontal(|ui| {
            let cancel_w = footer_btn_w(ui, "Cancel");
            let confirm_w = footer_btn_w(ui, spec.confirm_label);
            ui.add_space((ui.available_width() - cancel_w - space::S - confirm_w).max(0.0));
            if Button::new("Cancel")
                .width(cancel_w)
                .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                .font(sans(12.0, Weight::SemiBold))
                .show(ui, th)
                .clicked()
            {
                result = ConfirmOutcome::Cancel;
            }
            ui.add_space(space::S);
            let kind = if spec.destructive {
                Kind::Danger
            } else {
                Kind::Primary
            };
            let b = Button::new(spec.confirm_label)
                .kind(kind)
                .width(confirm_w)
                .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                .font(sans(12.0, Weight::SemiBold))
                .enabled(ready)
                .show(ui, th);
            if (b.clicked() || (submit && ready)) && ready {
                result = ConfirmOutcome::Confirm;
            }
        });
        // Enter confirms only when it did not just activate a
        // focused button (egui clicks the focused control on
        // Enter): a focused Cancel must stay a cancel.
        if !spec.destructive
            && !first_frame
            && matches!(result, ConfirmOutcome::Pending)
            && ui.input(|i| i.key_pressed(Key::Enter))
        {
            result = ConfirmOutcome::Confirm;
        }
        result
    });
    if close {
        state.typed.clear();
        state.focused = false;
        state.opened_frame = None;
        state.last_shown_frame = None;
        return ConfirmOutcome::Cancel;
    }
    if !matches!(out, ConfirmOutcome::Pending) {
        state.typed.clear();
        state.focused = false;
        state.opened_frame = None;
        state.last_shown_frame = None;
    }
    out
}

/// The credential prompt's own state.
#[derive(Default)]
pub struct CredentialState {
    pub secret: String,
    pub reveal: bool,
    pub use_recovery: bool,
    pub typed_confirm: String,
    pub error: String,
    pub busy: bool,
    /// `prefer_recovery` is applied once, when the dialog opens;
    /// after that the user's own toggle wins.
    pub opened: bool,
    /// The secret field takes focus once per open / toggle.
    pub focused: bool,
}

impl CredentialState {
    pub fn clear(&mut self) {
        super::wipe(&mut self.secret);
        self.typed_confirm.clear();
        self.error.clear();
        self.busy = false;
        self.reveal = false;
        self.use_recovery = false;
        self.opened = false;
        self.focused = false;
    }
}

pub struct CredentialSpec<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub description: &'a str,
    pub action_label: &'a str,
    pub allow_recovery: bool,
    /// Recovery key first (the vault was unlocked with it).
    pub prefer_recovery: bool,
    pub destructive: bool,
}

pub enum CredentialOutcome {
    Pending,
    Cancel,
    /// The typed secret; `true` when it is a recovery key.
    Submit(String, bool),
}

pub fn credential(
    ctx: &Context,
    th: &Theme,
    st: &mut CredentialState,
    spec: &CredentialSpec,
) -> CredentialOutcome {
    if !st.opened {
        st.opened = true;
        // A previous prompt's secret must not be Ctrl+Z-able
        // into this one (same static field ids).
        field::clear_all_undoers(ctx);
        if spec.prefer_recovery {
            st.use_recovery = true;
        }
    }
    let recovery = spec.allow_recovery && st.use_recovery;
    // The title (and a description that names only the master
    // password) must match the field actually shown.
    let title_owned;
    let title = if recovery && spec.title.contains("Master Password") {
        title_owned = spec.title.replace("Master Password", "Recovery Key");
        &title_owned
    } else {
        spec.title
    };
    let desc_owned;
    let description = if recovery
        && spec.description.contains("master password")
        && !spec.description.contains("recovery key")
    {
        desc_owned = spec.description.replace("master password", "recovery key");
        &desc_owned
    } else {
        spec.description
    };
    let (out, close) = modal(ctx, th, Id::unique(spec.id), 460.0, |ui| {
        title_row(
            ui,
            th,
            if spec.destructive {
                Icon::TriangleAlert
            } else {
                Icon::Lock
            },
            title,
            spec.destructive,
        );
        super::widgets::para(ui, description, 13.0, th.muted);
        ui.add_space(space::M);
        field::label(
            ui,
            th,
            if recovery {
                "Recovery Key"
            } else {
                "Master Password"
            },
        );
        let focus_once = !st.focused;
        st.focused = true;
        let submitted = if recovery {
            let out = Field::new((spec.id, "rk"), &mut st.secret)
                .size(layout::FIELD_H, 14.0)
                .hint("AEV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
                .mono()
                .error(!st.error.is_empty())
                .enabled(!st.busy)
                .focus(focus_once)
                .show(ui, th);
            if out.changed {
                let formatted = crate::logic::recovery_input::format_input(&st.secret);
                st.secret = formatted;
                st.error.clear();
            }
            out.submitted
        } else {
            let mut reveal = st.reveal;
            let out = Field::new((spec.id, "pw"), &mut st.secret)
                .size(layout::FIELD_H, 14.0)
                .hint("Enter master password")
                .password(&mut reveal)
                .error(!st.error.is_empty())
                .enabled(!st.busy)
                .focus(focus_once)
                .show(ui, th);
            st.reveal = reveal;
            if out.changed {
                st.error.clear();
            }
            out.submitted
        };
        if !st.error.is_empty() {
            field::message(ui, th.danger, &st.error);
        }
        if spec.destructive {
            ui.add_space(space::M);
            field::label(ui, th, &format!("Type {CONFIRM_WORD} to continue"));
            Field::new((spec.id, "confirm"), &mut st.typed_confirm)
                .hint(CONFIRM_WORD)
                .mono()
                .size(layout::FIELD_H, 13.0)
                .enabled(!st.busy)
                .show(ui, th);
        }
        if spec.allow_recovery {
            ui.add_space(space::XS);
            let label = if st.use_recovery {
                "Use master password instead"
            } else {
                "Use recovery key instead"
            };
            if Button::new(label)
                .kind(Kind::Link)
                .size(layout::TEXT_ROW_H, 0.0, layout::RADIUS_S)
                .font(sans(12.0, Weight::SemiBold))
                .enabled(!st.busy)
                .show(ui, th)
                .clicked()
            {
                st.use_recovery = !st.use_recovery;
                super::wipe(&mut st.secret);
                field::clear_all_undoers(ui.ctx());
                st.error.clear();
                st.focused = false;
            }
        }
        ui.add_space(space::L);
        let ready = !st.secret.trim().is_empty()
            && !st.busy
            && (!spec.destructive || st.typed_confirm == CONFIRM_WORD);
        let mut result = CredentialOutcome::Pending;
        // Footer: same BTN_H, S gap, right edge on the content edge.
        ui.horizontal(|ui| {
            let cancel_w = footer_btn_w(ui, "Cancel");
            let action_w = footer_btn_w(
                ui,
                if st.busy {
                    "Verifying..."
                } else {
                    spec.action_label
                },
            );
            ui.add_space((ui.available_width() - cancel_w - space::S - action_w).max(0.0));
            if Button::new("Cancel")
                .width(cancel_w)
                .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                .font(sans(12.0, Weight::SemiBold))
                .enabled(!st.busy)
                .show(ui, th)
                .clicked()
            {
                result = CredentialOutcome::Cancel;
            }
            ui.add_space(space::S);
            let kind = if spec.destructive {
                Kind::Danger
            } else {
                Kind::Primary
            };
            let label = if st.busy {
                "Verifying..."
            } else {
                spec.action_label
            };
            let b = Button::new(label)
                .kind(kind)
                .width(action_w)
                .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                .font(sans(12.0, Weight::SemiBold))
                .enabled(ready)
                .show(ui, th);
            if ready && (b.clicked() || submitted) {
                result = CredentialOutcome::Submit(st.secret.clone(), recovery);
            }
        });
        result
    });
    if close && !st.busy {
        st.clear();
        return CredentialOutcome::Cancel;
    }
    if matches!(out, CredentialOutcome::Cancel) {
        st.clear();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_accessible_text_names_the_dialog() {
        assert_eq!(
            title_accessible_text("Delete Forever?"),
            "Dialog: Delete Forever?"
        );
        assert_eq!(
            title_accessible_text("Save Your Recovery Key"),
            "Dialog: Save Your Recovery Key"
        );
    }
}

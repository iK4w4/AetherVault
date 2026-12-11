//! Modal dialogs on a raised card over a dimmed backdrop: the
//! confirm dialog (destructive ones require typing CONFIRM) and the
//! credential prompt (master password, or recovery key where
//! allowed) whose check runs in the backend.

use eframe::egui::{self, Context, Frame, Id, Key, Margin, Modal, Shape, Ui};

use super::fonts::{sans, Weight};
use super::icons::Icon;
use super::neu::{self, Depth};
use super::style::Theme;
use super::widgets::button::{Button, Kind};
use super::widgets::field::{self, Field};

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
    let resp = Modal::new(id)
        .backdrop_color(th.scrim)
        .frame(Frame::NONE)
        .show(ctx, |ui| {
            let bg = ui.painter().add(Shape::Noop);
            let inner = Frame::NONE.inner_margin(Margin::same(28)).show(ui, |ui| {
                ui.set_width(width - 56.0);
                add(ui)
            });
            let rect = inner.response.rect;
            ui.painter()
                .set(bg, neu::surface_shape(th, rect, 22.0, Depth::Raised, th.bg));
            inner.inner
        });
    let close = resp.should_close();
    (resp.inner, close)
}

pub fn title_row(ui: &mut Ui, th: &Theme, icon: Icon, title: &str, danger: bool) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(44.0, 44.0), egui::Sense::hover());
        neu::surface(ui.painter(), th, rect, 14.0, Depth::InsetSm, th.bg);
        super::icons::paint(
            ui.painter(),
            egui::Rect::from_center_size(rect.center(), egui::vec2(20.0, 20.0)),
            icon,
            if danger { th.danger } else { th.accent },
            false,
            th.bg,
        );
        ui.add_space(14.0);
        ui.vertical(|ui| {
            ui.add_space(10.0);
            super::widgets::text(ui, title, sans(18.0, Weight::Bold), th.text);
        });
    });
    ui.add_space(14.0);
}

#[derive(Default)]
pub struct ConfirmState {
    typed: String,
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
            ui.add_space(16.0);
            field::label(ui, th, &format!("Type {CONFIRM_WORD} to continue"));
            let first = state.typed.is_empty();
            let out = Field::new((spec.id, "confirm"), &mut state.typed)
                .hint(CONFIRM_WORD)
                .mono()
                .size(42.0, 13.0)
                .focus(first)
                .show(ui, th);
            submit = out.submitted;
        }
        let ready = !spec.destructive || state.typed == CONFIRM_WORD;
        ui.add_space(20.0);
        let mut result = ConfirmOutcome::Pending;
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 12.0) / 2.0;
            if Button::new("Cancel")
                .width(w)
                .size(42.0, 0.0, 14.0)
                .show(ui, th)
                .clicked()
            {
                result = ConfirmOutcome::Cancel;
            }
            ui.add_space(12.0);
            let kind = if spec.destructive {
                Kind::Danger
            } else {
                Kind::Primary
            };
            let b = Button::new(spec.confirm_label)
                .kind(kind)
                .width(w)
                .size(42.0, 0.0, 14.0)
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
            && matches!(result, ConfirmOutcome::Pending)
            && ui.input(|i| i.key_pressed(Key::Enter))
        {
            result = ConfirmOutcome::Confirm;
        }
        result
    });
    if close {
        state.typed.clear();
        return ConfirmOutcome::Cancel;
    }
    if !matches!(out, ConfirmOutcome::Pending) {
        state.typed.clear();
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
}

impl CredentialState {
    pub fn clear(&mut self) {
        super::wipe(&mut self.secret);
        self.typed_confirm.clear();
        self.error.clear();
        self.busy = false;
        self.reveal = false;
        self.use_recovery = false;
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
    if spec.prefer_recovery && st.secret.is_empty() && st.error.is_empty() && !st.busy {
        st.use_recovery = true;
    }
    let (out, close) = modal(ctx, th, Id::unique(spec.id), 460.0, |ui| {
        title_row(
            ui,
            th,
            if spec.destructive {
                Icon::TriangleAlert
            } else {
                Icon::Lock
            },
            spec.title,
            spec.destructive,
        );
        super::widgets::para(ui, spec.description, 13.0, th.muted);
        ui.add_space(16.0);
        let recovery = spec.allow_recovery && st.use_recovery;
        field::label(
            ui,
            th,
            if recovery {
                "Recovery Key"
            } else {
                "Master Password"
            },
        );
        let submitted = if recovery {
            let before = st.secret.clone();
            let out = Field::new((spec.id, "rk"), &mut st.secret)
                .hint("AEV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
                .mono()
                .error(!st.error.is_empty())
                .enabled(!st.busy)
                .focus(before.is_empty() && st.error.is_empty())
                .show(ui, th);
            if out.changed {
                let formatted = crate::logic::recovery_input::format_input(&st.secret);
                st.secret = formatted;
                st.error.clear();
            }
            out.submitted
        } else {
            let mut reveal = st.reveal;
            let first = st.secret.is_empty() && st.error.is_empty();
            let out = Field::new((spec.id, "pw"), &mut st.secret)
                .hint("Enter master password")
                .password(&mut reveal)
                .error(!st.error.is_empty())
                .enabled(!st.busy)
                .focus(first)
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
            ui.add_space(14.0);
            field::label(ui, th, &format!("Type {CONFIRM_WORD} to continue"));
            Field::new((spec.id, "confirm"), &mut st.typed_confirm)
                .hint(CONFIRM_WORD)
                .mono()
                .size(42.0, 13.0)
                .enabled(!st.busy)
                .show(ui, th);
        }
        if spec.allow_recovery {
            ui.add_space(10.0);
            let label = if st.use_recovery {
                "Use master password instead"
            } else {
                "Use recovery key instead"
            };
            if Button::new(label)
                .kind(Kind::Link)
                .size(24.0, 0.0, 6.0)
                .font(sans(12.0, Weight::SemiBold))
                .enabled(!st.busy)
                .show(ui, th)
                .clicked()
            {
                st.use_recovery = !st.use_recovery;
                super::wipe(&mut st.secret);
                st.error.clear();
            }
        }
        ui.add_space(18.0);
        let ready = !st.secret.trim().is_empty()
            && !st.busy
            && (!spec.destructive || st.typed_confirm == CONFIRM_WORD);
        let mut result = CredentialOutcome::Pending;
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 12.0) / 2.0;
            if Button::new("Cancel")
                .width(w)
                .size(42.0, 0.0, 14.0)
                .enabled(!st.busy)
                .show(ui, th)
                .clicked()
            {
                result = CredentialOutcome::Cancel;
            }
            ui.add_space(12.0);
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
                .width(w)
                .size(42.0, 0.0, 14.0)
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

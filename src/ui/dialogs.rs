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

/// Which slice of a sticky dialog is being painted. The header
/// (title) and footer (buttons) stay put; only the body scrolls,
/// so a tall dialog on a short window never scrolls its title
/// or its Cancel button off-screen.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DialogPart {
    Header,
    Body,
    Footer,
}

/// Height `dialog_footer` occupies, gap included: the reserve a
/// `modal_parts` caller passes for a standard footer.
pub const DIALOG_FOOTER_H: f32 = space::L + layout::BTN_H;

/// A modal card `width` wide with a sticky header and footer.
/// `add` is called once per part, in order; `footer_reserve` is
/// the footer's height (see `DIALOG_FOOTER_H`), reserved before
/// the body is measured so the card never outgrows the window.
/// Returns whether Escape / a backdrop click asked to close.
pub fn modal_parts(
    ctx: &Context,
    th: &Theme,
    id: Id,
    width: f32,
    footer_reserve: f32,
    mut add: impl FnMut(&mut Ui, DialogPart),
) -> bool {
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
    let max_card_h = (screen.height() - 2.0 * space::M).max(120.0);
    // The area's sizing pass caps content at egui's default area
    // size (~400 tall) and the measured size then sticks: the
    // editor opened half-height with Save/Cancel below the fold.
    // Seed the sizing pass with the full height we allow; small
    // dialogs still shrink to their content.
    let area = Modal::default_area(id).default_size(egui::vec2(width, max_card_h));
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
                    // XS reserved for the body's scrollbar so it
                    // never paints over the content column; the
                    // header and footer share the narrower column
                    // so all three edges line up.
                    let col_w = width - 2.0 * layout::DIALOG_PAD - space::XS;
                    let top = ui.cursor().min.y;
                    ui.scope(|ui| {
                        ui.set_width(col_w);
                        add(ui, DialogPart::Header);
                    });
                    let header_h = ui.cursor().min.y - top;
                    // Footer stays visible on short windows: the
                    // body minimum shrinks instead of pushing the
                    // footer past the card edge (80 forced header
                    // + 80 + a tall footer over the window at
                    // high zoom).
                    let max_body_h =
                        (max_card_h - 2.0 * layout::DIALOG_PAD - header_h - footer_reserve)
                            .max(0.0);
                    ScrollArea::vertical()
                        .id_salt(id.with("modal-body"))
                        .max_height(max_body_h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.set_width(col_w);
                            add(ui, DialogPart::Body);
                        });
                    ui.scope(|ui| {
                        ui.set_width(col_w);
                        add(ui, DialogPart::Footer);
                    });
                });
            let rect = inner.response.rect;
            ui.painter().set(
                bg,
                neu::surface_shape(th, rect, layout::RADIUS_CARD, Depth::Raised, th.bg),
            );
        });
    // Escape (or a backdrop click) that only closed the
    // right-click menu / an open dropdown must not also close
    // the dialog underneath it.
    resp.should_close() && !overlay_was_open
}

/// A modal card `width` wide, whole content in the scrolling
/// body. Prefer `modal_parts` for dialogs with a title and a
/// button footer, so neither scrolls away. Returns the
/// content's result and whether Escape / a backdrop click
/// asked to close.
pub fn modal<R>(
    ctx: &Context,
    th: &Theme,
    id: Id,
    width: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> (R, bool) {
    let mut add = Some(add);
    let mut result = None;
    let close = modal_parts(ctx, th, id, width, 0.0, |ui, part| {
        if part == DialogPart::Body {
            if let Some(add) = add.take() {
                result = Some(add(ui));
            }
        }
    });
    (result.expect("modal body painted"), close)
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

pub enum FooterAction {
    None,
    Cancel,
    Action,
}

/// The one dialog footer: Cancel and the action, same BTN_H,
/// S gap, right edge on the content edge, L gap above. Every
/// dialog footer goes through here so they cannot drift apart
/// in height, gap or alignment. Occupies `DIALOG_FOOTER_H`.
#[allow(clippy::too_many_arguments)]
pub fn dialog_footer(
    ui: &mut Ui,
    th: &Theme,
    cancel_label: &str,
    action_label: &str,
    action_icon: Option<Icon>,
    kind: Kind,
    action_enabled: bool,
    cancel_enabled: bool,
) -> FooterAction {
    ui.add_space(space::L);
    let mut out = FooterAction::None;
    ui.horizontal(|ui| {
        let cancel_w = footer_btn_w(ui, cancel_label);
        let mut action_w = footer_btn_w(ui, action_label);
        if action_icon.is_some() {
            action_w += layout::ICON_BTN_GLYPH + space::XS;
        }
        ui.add_space((ui.available_width() - cancel_w - space::S - action_w).max(0.0));
        if Button::new(cancel_label)
            .width(cancel_w)
            .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
            .font(sans(12.0, Weight::SemiBold))
            .enabled(cancel_enabled)
            .show(ui, th)
            .clicked()
        {
            out = FooterAction::Cancel;
        }
        ui.add_space(space::S);
        let mut b = Button::new(action_label)
            .kind(kind)
            .width(action_w)
            .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
            .font(sans(12.0, Weight::SemiBold))
            .enabled(action_enabled);
        if let Some(icon) = action_icon {
            b = b.icon(icon);
        }
        if b.show(ui, th).clicked() {
            out = FooterAction::Action;
        }
    });
    out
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
    let mut result = ConfirmOutcome::Pending;
    let mut submit = false;
    let close = modal_parts(
        ctx,
        th,
        Id::unique(spec.id),
        440.0,
        DIALOG_FOOTER_H,
        |ui, part| match part {
            DialogPart::Header => title_row(
                ui,
                th,
                if spec.destructive {
                    Icon::TriangleAlert
                } else {
                    Icon::CircleCheck
                },
                spec.title,
                spec.destructive,
            ),
            DialogPart::Body => {
                super::widgets::para(ui, spec.description, 13.0, th.muted);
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
            }
            DialogPart::Footer => {
                let ready = !spec.destructive || state.typed == CONFIRM_WORD;
                let kind = if spec.destructive {
                    Kind::Danger
                } else {
                    Kind::Primary
                };
                match dialog_footer(
                    ui,
                    th,
                    "Cancel",
                    spec.confirm_label,
                    None,
                    kind,
                    ready,
                    true,
                ) {
                    FooterAction::Cancel => result = ConfirmOutcome::Cancel,
                    FooterAction::Action => result = ConfirmOutcome::Confirm,
                    FooterAction::None => {}
                }
                if submit && ready {
                    result = ConfirmOutcome::Confirm;
                }
            }
        },
    );
    // Enter confirms only when it did not just activate a
    // focused button (egui clicks the focused control on
    // Enter): a focused Cancel must stay a cancel.
    if !spec.destructive
        && !first_frame
        && matches!(result, ConfirmOutcome::Pending)
        && ctx.input(|i| i.key_pressed(Key::Enter))
    {
        result = ConfirmOutcome::Confirm;
    }
    let out = result;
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
    let mut result = CredentialOutcome::Pending;
    let mut submitted = false;
    let close = modal_parts(
        ctx,
        th,
        Id::unique(spec.id),
        460.0,
        DIALOG_FOOTER_H,
        |ui, part| match part {
            DialogPart::Header => title_row(
                ui,
                th,
                if spec.destructive {
                    Icon::TriangleAlert
                } else {
                    Icon::Lock
                },
                title,
                spec.destructive,
            ),
            DialogPart::Body => {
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
                submitted = if recovery {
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
                        super::wipe(&mut st.secret);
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
            }
            DialogPart::Footer => {
                let ready = !st.secret.trim().is_empty()
                    && !st.busy
                    && (!spec.destructive || st.typed_confirm == CONFIRM_WORD);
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
                match dialog_footer(ui, th, "Cancel", label, None, kind, ready, !st.busy) {
                    FooterAction::Cancel => result = CredentialOutcome::Cancel,
                    FooterAction::Action => {
                        result = CredentialOutcome::Submit(st.secret.clone(), recovery)
                    }
                    FooterAction::None => {}
                }
                if ready && submitted {
                    result = CredentialOutcome::Submit(st.secret.clone(), recovery);
                }
            }
        },
    );
    let out = result;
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
    fn sticky_header_and_footer_stay_on_screen_with_a_tall_body() {
        let ctx = Context::default();
        super::super::fonts::install(&ctx);
        let th = Theme::new("classic", false);
        let mut header_top = f32::NAN;
        let mut footer_bottom = f32::NAN;
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(500.0, 400.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                modal_parts(
                    ui.ctx(),
                    &th,
                    Id::unique("sticky-test"),
                    440.0,
                    DIALOG_FOOTER_H,
                    |ui, part| match part {
                        DialogPart::Header => {
                            header_top = ui.cursor().min.y;
                            title_row(ui, &th, Icon::Lock, "Tall Dialog", false);
                        }
                        DialogPart::Body => {
                            ui.allocate_exact_size(
                                egui::vec2(ui.available_width(), 2000.0),
                                Sense::hover(),
                            );
                        }
                        DialogPart::Footer => {
                            dialog_footer(
                                ui,
                                &th,
                                "Cancel",
                                "Save",
                                None,
                                Kind::Primary,
                                true,
                                true,
                            );
                            footer_bottom = ui.cursor().min.y;
                        }
                    },
                );
            });
            out.textures_delta.clear();
        }
        assert!(header_top >= space::M, "header top {header_top}");
        assert!(
            footer_bottom <= 400.0 - space::M + 0.5,
            "footer bottom {footer_bottom} past the window"
        );
        assert!(footer_bottom > header_top);
    }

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

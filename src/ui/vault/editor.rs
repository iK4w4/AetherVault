//! The entry editor dialog. Details on one tab (category fields,
//! inline generator, 2FA preview), tags, custom fields and notes on
//! the other, so the dialog never becomes a long scrolling page.
//! Saving re-verifies the master password (or the recovery key when
//! the vault was unlocked with it) in the backend first.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Context, Id, Key, Modifiers, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};
use zeroize::Zeroizing;

use super::totp::TotpView;
use crate::logic::strength::StrengthCache;
use crate::logic::{card, ids::new_id, totp_input, validate};
use crate::model::{Category, CustomField, VaultEntry};
use crate::service::Service;
use crate::ui::dialogs::{self, CredentialOutcome, CredentialSpec, CredentialState};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::jobs::Job;
use crate::ui::layout::{
    space, BTN_H, BTN_H_S, FIELD_H, ICON_BTN_GLYPH, ICON_S, RADIUS_CTRL, RADIUS_S, TARGET_MIN,
};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::{Button, Kind};
use crate::ui::widgets::field::{self, Field};
use crate::ui::widgets::meter::meter;
use crate::ui::widgets::segmented::{segmented, Seg};
use crate::ui::widgets::slider::slider;
use crate::ui::wipe;
use crate::vault::generator::{
    generate_passphrase, generate_random, PassphraseOptions, RandomOptions,
};

pub struct Editor {
    original: Option<VaultEntry>,
    draft: VaultEntry,
    tab: usize,
    reveal_pw: bool,
    reveal_card: bool,
    gen_open: bool,
    gen_words: bool,
    gen_length: i32,
    gen_word_count: i32,
    gen_error: String,
    tag_input: String,
    errors: Vec<(&'static str, &'static str)>,
    prompt: Option<CredentialState>,
    verify_job: Job<bool>,
    pending: Option<(VaultEntry, Option<String>)>,
    totp: TotpView,
    copied_pw: Option<Instant>,
    focus_title: bool,
    /// Undo history from a previous entry (same static field ids)
    /// is cleared on this editor's first frame, before any field
    /// renders: Ctrl+Z must never resurrect another entry's secret.
    undo_cleared: bool,
    /// Discard confirmation is up (only ever for a dirty draft).
    confirm_discard: bool,
    discard_state: dialogs::ConfirmState,
}

// Returned once per frame and consumed at once, never stored.
#[allow(clippy::large_enum_variant)]
pub enum EditorOutcome {
    None,
    Close,
    /// Verified: persist this entry. The caller reports back with
    /// `save_failed` when the write did not land.
    Save {
        entry: VaultEntry,
        previous_password: Option<String>,
    },
    CopyPassword(String),
}

fn err<'a>(errors: &'a [(&'static str, &'static str)], key: &str) -> Option<&'a str> {
    errors.iter().find(|(k, _)| *k == key).map(|(_, m)| *m)
}

/// Inline text in a horizontal row: allocate only its measured
/// width, so it never claims the row or pushes the trailing
/// control off the shared right edge.
fn inline_text(ui: &mut Ui, text: &str, font: egui::FontId, color: egui::Color32) {
    crate::ui::widgets::text(ui, text, font, color);
}

impl Editor {
    pub fn new(
        original: Option<VaultEntry>,
        category: Category,
        prefill_password: Option<String>,
    ) -> Self {
        let draft = match &original {
            Some(e) => e.clone(),
            None => {
                let mut e = VaultEntry::new(
                    if prefill_password.is_some() {
                        Category::Login
                    } else {
                        category
                    },
                    0,
                );
                e.password = prefill_password;
                e
            }
        };
        let reveal_pw = original.is_none() && draft.password.is_some();
        Self {
            original,
            draft,
            tab: 0,
            reveal_pw,
            reveal_card: false,
            gen_open: false,
            gen_words: false,
            gen_length: 20,
            gen_word_count: 5,
            gen_error: String::new(),
            tag_input: String::new(),
            errors: Vec::new(),
            prompt: None,
            verify_job: Job::default(),
            pending: None,
            totp: TotpView::default(),
            copied_pw: None,
            focus_title: true,
            undo_cleared: false,
            confirm_discard: false,
            discard_state: dialogs::ConfirmState::default(),
        }
    }

    /// Zero the secret-bearing strings before the editor is
    /// dropped on lock (draft + original + TOTP preview + prompt).
    pub fn wipe(&mut self) {
        // The shared full-entry wipe (title/url/email/rest maps
        // included), not a secret-fields-only subset.
        super::wipe_entry(&mut self.draft);
        if let Some(e) = self.original.as_mut() {
            super::wipe_entry(e);
        }
        if let Some((e, prev)) = self.pending.as_mut() {
            super::wipe_entry(e);
            if let Some(p) = prev.as_mut() {
                wipe(p);
            }
        }
        self.pending = None;
        self.original = None;
        wipe(&mut self.tag_input);
        wipe(&mut self.gen_error);
        // Reset the verify job so a result landing after lock
        // is never polled into the next session.
        self.verify_job = Job::default();
        if let Some(p) = self.prompt.as_mut() {
            p.clear();
        }
        self.prompt = None;
        self.totp.wipe();
    }

    /// The write failed: keep the prompt open with the reason.
    /// The verified entry was handed to the caller and rolled
    /// back there, so rebuild `pending` from the (unchanged)
    /// draft: without it the retry's correct password could
    /// never produce a save.
    pub fn save_failed(&mut self, message: &str) {
        if self.pending.is_none() {
            self.pending = Some(self.build(crate::logic::ids::now_ms()));
        }
        let mut st = CredentialState {
            error: message.to_string(),
            ..CredentialState::default()
        };
        st.use_recovery = self.prompt.as_ref().is_some_and(|p| p.use_recovery);
        st.opened = true;
        self.prompt = Some(st);
    }

    fn generate(&mut self) {
        let result = if self.gen_words {
            generate_passphrase(&PassphraseOptions {
                words: self.gen_word_count as usize,
                separator: "-".into(),
                capitalize: false,
                append_digit: true,
            })
        } else {
            generate_random(&RandomOptions {
                length: self.gen_length as usize,
                ..RandomOptions::default()
            })
        };
        match result {
            Ok(mut v) => {
                if let Some(old) = self.draft.password.as_mut() {
                    wipe(old);
                }
                // Move, don't clone: the generated value ends
                // up in exactly one buffer (the draft's).
                self.draft.password = Some(std::mem::take(&mut *v));
                self.reveal_pw = true;
                self.gen_error.clear();
            }
            Err(e) => self.gen_error = crate::service::plain_error(&e),
        }
    }

    /// Unsaved work worth a discard warning: an existing entry
    /// that differs from the original, or a new entry with
    /// anything typed into it. An untouched editor closes quietly.
    pub(crate) fn dirty(&self) -> bool {
        if !self.tag_input.trim().is_empty() {
            return true;
        }
        match &self.original {
            Some(orig) => {
                let mut draft = self.draft.clone();
                // Empty extra-field rows are not work.
                draft
                    .custom_fields
                    .retain(|f| !f.label.trim().is_empty() || !f.value.trim().is_empty());
                let mut orig = orig.clone();
                orig.custom_fields
                    .retain(|f| !f.label.trim().is_empty() || !f.value.trim().is_empty());
                draft != orig
            }
            None => {
                let d = &self.draft;
                d.favorite
                    || !d.tags.is_empty()
                    || d.custom_fields
                        .iter()
                        .any(|f| !f.label.trim().is_empty() || !f.value.trim().is_empty())
                    || [
                        &d.title,
                        &d.notes,
                        &d.username,
                        &d.url,
                        &d.cardholder_name,
                        &d.card_number,
                        &d.full_name,
                        &d.email,
                        &d.phone,
                        &d.address,
                        &d.id_number,
                    ]
                    .iter()
                    .any(|s| !s.trim().is_empty())
                    || [
                        d.password.as_deref(),
                        d.totp_secret.as_deref(),
                        d.card_expiry.as_deref(),
                        d.card_cvv.as_deref(),
                        d.card_pin.as_deref(),
                    ]
                    .iter()
                    .any(|s| s.is_some_and(|v| !v.trim().is_empty()))
            }
        }
    }

    /// The copy did not land: drop the "Copied" tick.
    pub fn clear_copied(&mut self) {
        self.copied_pw = None;
        self.totp.clear_copied();
    }

    /// Build the entry to save, exactly as 1.1.0 shaped it: trimmed
    /// fields of the entry's own category, others cleared; unknown
    /// stored fields carried over untouched.
    fn build(&mut self, now: i64) -> (VaultEntry, Option<String>) {
        let mut e = self.draft.clone();
        if self.original.is_none() {
            e.id = new_id();
            e.created_at = now;
        }
        e.updated_at = now;
        e.title = e.title.trim().to_string();
        let mut tags: Vec<String> = Vec::new();
        for t in e
            .tags
            .iter()
            .cloned()
            .chain(validate::split_tags(&self.tag_input))
        {
            let t = t.trim().to_string();
            if !t.is_empty() && !tags.contains(&t) {
                tags.push(t);
            }
        }
        e.tags = tags;
        e.custom_fields
            .retain(|f| !f.label.trim().is_empty() || !f.value.trim().is_empty());
        let login = e.category == Category::Login;
        let card = e.category == Category::Card;
        let ident = e.category == Category::Identity;
        let keep = |on: bool, s: &str| {
            if on {
                s.trim().to_string()
            } else {
                String::new()
            }
        };
        e.username = keep(login, &e.username);
        e.url = keep(login, &e.url);
        if login {
            e.password = Some(e.password.clone().unwrap_or_default());
            e.totp_secret = Some(e.totp().trim().to_string());
        } else {
            e.password = None;
            e.totp_secret = None;
            e.password_history.clear();
            e.password_updated_at = None;
        }
        e.cardholder_name = keep(card, &e.cardholder_name);
        e.card_number = keep(card, &e.card_number);
        for f in [&mut e.card_expiry, &mut e.card_cvv, &mut e.card_pin] {
            *f = if card {
                Some(f.as_deref().unwrap_or("").trim().to_string())
            } else {
                None
            };
        }
        e.full_name = keep(ident, &e.full_name);
        e.email = keep(ident, &e.email);
        e.phone = keep(ident, &e.phone);
        e.address = keep(ident, &e.address);
        e.id_number = keep(ident, &e.id_number);
        let previous =
            crate::logic::entry_ops::apply_password_change(&mut e, self.original.as_ref(), now);
        (e, previous)
    }

    /// A credential check finished. `pending` is taken ONLY on
    /// success: a wrong password (or a worker error, handled by
    /// the caller) leaves it in place so the retry the prompt
    /// invites can still save. Taking it unconditionally bricked
    /// every retry with a misleading "isn't right" error.
    fn apply_verify(&mut self, ok: bool) -> Option<EditorOutcome> {
        if ok {
            if let Some((entry, previous)) = self.pending.take() {
                if let Some(p) = self.prompt.as_mut() {
                    p.busy = false;
                    wipe(&mut p.secret);
                }
                self.prompt = None;
                return Some(EditorOutcome::Save {
                    entry,
                    previous_password: previous,
                });
            }
        }
        if let Some(p) = self.prompt.as_mut() {
            p.busy = false;
            p.error = if !ok && p.use_recovery {
                "That recovery key isn't right. Check it and try again.".into()
            } else if !ok {
                "That master password isn't right. Check it and try again.".into()
            } else {
                // Verified, but nothing was waiting (should not
                // happen): say that, not "password isn't right".
                "Nothing is waiting to save. Close this and press Save Entry again.".into()
            };
            wipe(&mut p.secret);
        }
        None
    }

    pub fn show(
        &mut self,
        ctx: &Context,
        th: &Theme,
        svc: &Arc<Service>,
        via_recovery: bool,
        cache: &StrengthCache,
    ) -> EditorOutcome {
        if !self.undo_cleared {
            self.undo_cleared = true;
            field::clear_all_undoers(ctx);
        }
        match self.verify_job.poll() {
            Some(Err(e)) => {
                // Worker failure is not a wrong password; say so.
                // `pending` stays for the retry.
                if let Some(p) = self.prompt.as_mut() {
                    p.busy = false;
                    p.error = e;
                    wipe(&mut p.secret);
                }
            }
            Some(Ok(ok)) => {
                if let Some(outcome) = self.apply_verify(ok) {
                    return outcome;
                }
            }
            None => {}
        }
        let mut outcome = EditorOutcome::None;
        let title = if self.original.is_some() {
            "Edit Vault Entry"
        } else {
            "New Vault Entry"
        };
        let prompt_open = self.prompt.is_some();
        let (inner, close) = dialogs::modal(ctx, th, Id::unique("entry-editor"), 640.0, |ui| {
            let mut out = EditorOutcome::None;
            ui.horizontal(|ui| {
                inline_text(ui, title, sans(18.0, Weight::Bold), th.text);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::icon_only(Icon::X, BTN_H_S)
                        .icon_size(ICON_BTN_GLYPH)
                        .size(BTN_H_S, 0.0, RADIUS_S)
                        .tooltip("Close editor")
                        .show(ui, th)
                        .clicked()
                    {
                        out = EditorOutcome::Close;
                    }
                    ui.add_space(space::XS);
                    let fav = self.draft.favorite;
                    if Button::icon_only(Icon::Star, BTN_H_S)
                        .icon_size(ICON_BTN_GLYPH)
                        .size(BTN_H_S, 0.0, RADIUS_S)
                        .icon_filled(fav)
                        .icon_color(if fav { th.star } else { th.muted })
                        .pressed(fav)
                        .tooltip(if fav {
                            "Remove from favorites"
                        } else {
                            "Add to favorites"
                        })
                        .show(ui, th)
                        .clicked()
                    {
                        self.draft.favorite = !fav;
                    }
                });
            });
            ui.add_space(space::M);
            if let Some(i) = segmented(
                ui,
                th,
                Id::unique("editor-tabs"),
                &[
                    Seg {
                        label: "Details",
                        icon: None,
                    },
                    Seg {
                        label: "Tags, Extra Fields & Notes",
                        icon: None,
                    },
                ],
                self.tab,
                FIELD_H,
                true,
            ) {
                self.tab = i;
            }
            ui.add_space(space::L);
            let body_h = (ctx.content_rect().height() - 300.0).clamp(130.0, 470.0);
            ScrollArea::vertical()
                .id_salt(("editor-body", self.tab))
                .max_height(body_h)
                .min_scrolled_height(body_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(space::XXS);
                    // Reserve the scrollbar column so fields keep
                    // one right edge whether it shows or not.
                    ui.set_width(ui.available_width() - space::S);
                    if self.tab == 0 {
                        if let Some(code) = self.details(ui, th, svc, cache) {
                            out = EditorOutcome::CopyPassword(code);
                        }
                    } else {
                        self.extras(ui, th);
                    }
                    ui.add_space(space::XS);
                });
            ui.add_space(space::L);
            ui.horizontal(|ui| {
                if ui.available_width() >= 520.0 {
                    inline_text(
                        ui,
                        "Ctrl+S to save · Esc to close",
                        sans(12.0, Weight::Regular),
                        th.subtle,
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new("Save Entry")
                        .primary()
                        .size(BTN_H, space::L, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        self.request_save();
                    }
                    ui.add_space(space::S);
                    if Button::new("Cancel")
                        .size(BTN_H, space::L, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        out = EditorOutcome::Close;
                    }
                });
            });
            out
        });
        if !prompt_open && !self.confirm_discard {
            if close || matches!(inner, EditorOutcome::Close) {
                // Only unsaved work earns a warning; a clean
                // editor just closes.
                if self.dirty() {
                    self.confirm_discard = true;
                } else {
                    outcome = EditorOutcome::Close;
                }
            } else if !matches!(inner, EditorOutcome::None) {
                outcome = inner;
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::S)) {
                self.request_save();
            }
        }
        if self.confirm_discard {
            let spec = dialogs::ConfirmSpec {
                id: "editor-discard",
                title: "Discard Your Changes?",
                description:
                    "This entry has changes you have not saved. Closing now throws them away.",
                confirm_label: "Discard Changes",
                destructive: false,
            };
            match dialogs::confirm(ctx, th, &mut self.discard_state, &spec) {
                dialogs::ConfirmOutcome::Confirm => {
                    self.confirm_discard = false;
                    outcome = EditorOutcome::Close;
                }
                dialogs::ConfirmOutcome::Cancel => self.confirm_discard = false,
                dialogs::ConfirmOutcome::Pending => {}
            }
        }
        if let Some(st) = self.prompt.as_mut() {
            let spec = CredentialSpec {
                id: "editor-verify",
                title: "Confirm to Save",
                description: if via_recovery {
                    "Enter your recovery key to save this entry. Set a master password in Settings to use it here again."
                } else {
                    "Enter your master password to save this entry."
                },
                action_label: "Save Entry",
                allow_recovery: via_recovery,
                prefer_recovery: via_recovery,
                destructive: false,
            };
            match dialogs::credential(ctx, th, st, &spec) {
                CredentialOutcome::Cancel => {
                    self.prompt = None;
                    self.pending = None;
                }
                CredentialOutcome::Submit(secret, recovery) => {
                    st.busy = true;
                    let svc = svc.clone();
                    let secret = Zeroizing::new(secret);
                    self.verify_job = Job::start(ctx, move || {
                        if recovery {
                            svc.verify_recovery(&secret)
                        } else {
                            svc.verify_password(&secret)
                        }
                    });
                }
                CredentialOutcome::Pending => {}
            }
        }
        outcome
    }

    fn request_save(&mut self) {
        self.errors = validate::entry_errors(&self.draft);
        if !self.errors.is_empty() {
            self.tab = 0;
            return;
        }
        self.pending = Some(self.build(crate::logic::ids::now_ms()));
        self.prompt = Some(CredentialState::default());
    }

    fn details(
        &mut self,
        ui: &mut Ui,
        th: &Theme,
        svc: &Arc<Service>,
        cache: &StrengthCache,
    ) -> Option<String> {
        let mut copy = None;
        if self.original.is_none() {
            field::label(ui, th, "Entry Type");
            let cats = [
                Category::Login,
                Category::Note,
                Category::Card,
                Category::Identity,
            ];
            let sel = cats
                .iter()
                .position(|c| *c == self.draft.category)
                .unwrap_or(0);
            let segs = [
                Seg {
                    label: "Login",
                    icon: Some(Icon::Globe),
                },
                Seg {
                    label: "Secure Note",
                    icon: Some(Icon::FileText),
                },
                Seg {
                    label: "Card",
                    icon: Some(Icon::CreditCard),
                },
                Seg {
                    label: "Identity",
                    icon: Some(Icon::UserCheck),
                },
            ];
            if let Some(i) = segmented(ui, th, Id::unique("editor-cat"), &segs, sel, FIELD_H, true)
            {
                self.draft.category = cats[i];
                self.errors.clear();
            }
            ui.add_space(space::L);
        }
        field::label(ui, th, "Title");
        let focus = std::mem::take(&mut self.focus_title);
        let out = Field::new("entry-title", &mut self.draft.title)
            .hint("e.g. GitHub, Corporate Card, Passport")
            .error(err(&self.errors, "title").is_some())
            .focus(focus)
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "title");
        }
        if let Some(m) = err(&self.errors, "title") {
            field::message(ui, th.danger, m);
        }
        ui.add_space(space::M);
        match self.draft.category {
            Category::Login => copy = self.login_fields(ui, th, svc, cache),
            Category::Card => self.card_fields(ui, th),
            Category::Identity => self.identity_fields(ui, th),
            Category::Note => {
                field::label(ui, th, "Notes");
                let out = Field::new("entry-notes", &mut self.draft.notes)
                    .hint("Recovery instructions, security questions, or private notes...")
                    .rows(10)
                    .error(err(&self.errors, "notes").is_some())
                    .show(ui, th);
                if out.changed {
                    self.errors.retain(|(k, _)| *k != "notes");
                }
                if let Some(m) = err(&self.errors, "notes") {
                    field::message(ui, th.danger, m);
                }
            }
        }
        copy
    }

    fn login_fields(
        &mut self,
        ui: &mut Ui,
        th: &Theme,
        svc: &Arc<Service>,
        cache: &StrengthCache,
    ) -> Option<String> {
        let mut copy = None;
        field::label(ui, th, "Username or Email");
        Field::new("entry-username", &mut self.draft.username)
            .hint("name@example.com")
            .show(ui, th);
        ui.add_space(space::M);
        ui.horizontal(|ui| {
            inline_text(ui, "Password", sans(12.0, Weight::Medium), th.muted);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if Button::new("Options")
                    .icon(Icon::SlidersHorizontal)
                    .kind(Kind::Ghost)
                    .size(crate::ui::layout::TEXT_ROW_H, space::XXS, space::XXS)
                    .font(sans(12.0, Weight::SemiBold))
                    .icon_size(ICON_S)
                    .pressed(self.gen_open)
                    .show(ui, th)
                    .clicked()
                {
                    self.gen_open = !self.gen_open;
                }
                ui.add_space(space::S);
                if Button::new("Generate Strong Password")
                    .icon(Icon::RefreshCw)
                    .kind(Kind::Link)
                    .size(crate::ui::layout::TEXT_ROW_H, space::XXS, space::XXS)
                    .font(sans(12.0, Weight::SemiBold))
                    .icon_size(ICON_S)
                    .show(ui, th)
                    .clicked()
                {
                    self.generate();
                }
            });
        });
        ui.add_space(space::XS);
        let mut pw = self.draft.password.take().unwrap_or_default();
        ui.horizontal(|ui| {
            let w = ui.available_width() - FIELD_H - space::XS;
            let mut reveal = self.reveal_pw;
            Field::new("entry-password", &mut pw)
                .hint("Enter or generate a password")
                .password(&mut reveal)
                .error(err(&self.errors, "password").is_some())
                .mono()
                .width(w)
                .show(ui, th);
            self.reveal_pw = reveal;
            ui.add_space(space::XS);
            let copied = self
                .copied_pw
                .is_some_and(|t| t.elapsed() < Duration::from_millis(1500));
            if Button::icon_only(if copied { Icon::Check } else { Icon::Copy }, FIELD_H)
                .icon_size(ICON_BTN_GLYPH)
                .icon_color(if copied { th.success } else { th.muted })
                .enabled(!pw.is_empty())
                .tooltip("Copy password")
                .show(ui, th)
                .clicked()
            {
                self.copied_pw = Some(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_millis(1550));
                copy = Some(pw.clone());
            }
        });
        self.draft.password = Some(pw);
        if let Some(m) = err(&self.errors, "password") {
            field::message(ui, th.danger, m);
        }
        if !self.gen_error.is_empty() {
            field::message(ui, th.danger, &self.gen_error);
        }
        if self.gen_open {
            ui.add_space(space::S);
            let bg = ui.painter().add(egui::Shape::Noop);
            let r = egui::Frame::NONE
                .inner_margin(egui::Margin::same(space::M as i8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        if let Some(i) = segmented(
                            ui,
                            th,
                            Id::unique("gen-mode"),
                            &[
                                Seg {
                                    label: "Characters",
                                    icon: None,
                                },
                                Seg {
                                    label: "Passphrase",
                                    icon: None,
                                },
                            ],
                            usize::from(self.gen_words),
                            BTN_H_S,
                            false,
                        ) {
                            self.gen_words = i == 1;
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let t = if self.gen_words {
                                format!("{} words", self.gen_word_count)
                            } else {
                                format!("{} characters", self.gen_length)
                            };
                            inline_text(ui, &t, mono(12.0, Weight::SemiBold), th.accent);
                        });
                    });
                    ui.add_space(space::S);
                    if self.gen_words {
                        slider(
                            ui,
                            th,
                            Id::unique("gen-words"),
                            "Word count",
                            &mut self.gen_word_count,
                            3,
                            10,
                        );
                    } else {
                        slider(
                            ui,
                            th,
                            Id::unique("gen-len"),
                            "Password length",
                            &mut self.gen_length,
                            8,
                            64,
                        );
                    }
                });
            ui.painter().set(
                bg,
                neu::surface_shape(th, r.response.rect, RADIUS_CTRL, Depth::InsetSm, th.bg),
            );
        }
        let pw = self.draft.password();
        if !pw.is_empty() {
            ui.add_space(space::S);
            let s = cache.get(pw, &[&self.draft.title, &self.draft.username]);
            meter(ui, th, Some(&s), false);
        }
        ui.add_space(space::M);
        field::label(ui, th, "Website URL");
        let out = Field::new("entry-url", &mut self.draft.url)
            .hint("https://example.com")
            .error(err(&self.errors, "url").is_some())
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "url");
        }
        if let Some(m) = err(&self.errors, "url") {
            field::message(ui, th.danger, m);
        }
        ui.add_space(space::M);
        field::label(
            ui,
            th,
            "2FA Setup Key (from the site's authenticator setup)",
        );
        let mut secret = self.draft.totp_secret.take().unwrap_or_default();
        let out = Field::new("entry-totp", &mut secret)
            .hint("e.g. JBSWY3DPEHPK3PXP or otpauth://totp/...")
            .mono()
            .error(err(&self.errors, "totpSecret").is_some())
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "totpSecret");
        }
        if let Some(m) = err(&self.errors, "totpSecret") {
            field::message(ui, th.danger, m);
        }
        let trimmed = secret.trim().to_string();
        self.draft.totp_secret = Some(secret);
        // The detail view, list and search already
        // flag a site offering 2FA with no saved key, but the editor — where
        // the key gets added — showed nothing. A hint, not an error: the
        // save is not blocked. A saved (even broken) key shows no hint here;
        // the 2FA card shows its own error then.
        if let Some(hint) = crate::ui::vault::detail::totp_offer_hint(&self.draft) {
            field::message(ui, th.muted, &hint);
        }
        if !trimmed.is_empty() && totp_input::is_valid(&trimmed) {
            ui.add_space(space::S);
            if let Some(code) = self.totp.show_for_secret(ui, th, svc, &trimmed) {
                copy = Some(code);
            }
        }
        copy
    }

    fn card_fields(&mut self, ui: &mut Ui, th: &Theme) {
        let reveal = self.reveal_card;
        field::label(ui, th, "Cardholder Name");
        let out = Field::new("card-holder", &mut self.draft.cardholder_name)
            .hint("ELENA VANCE")
            .error(err(&self.errors, "cardholderName").is_some())
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "cardholderName");
        }
        if let Some(m) = err(&self.errors, "cardholderName") {
            field::message(ui, th.danger, m);
        }
        ui.add_space(space::M);
        let brand = card::detect_brand(&self.draft.card_number);
        ui.horizontal(|ui| {
            inline_text(ui, "Card Number", sans(12.0, Weight::Medium), th.muted);
            if let Some(b) = brand {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    inline_text(ui, b, sans(12.0, Weight::SemiBold), th.accent)
                });
            }
        });
        ui.add_space(space::XS);
        let mut show = reveal;
        let out = Field::new("card-number", &mut self.draft.card_number)
            .hint("4532 0000 0000 0000")
            .mono()
            .password(&mut show)
            .show(ui, th);
        if out.changed {
            self.draft.card_number = card::format_groups(&self.draft.card_number);
        }
        self.reveal_card = show;
        let digits = self
            .draft
            .card_number
            .chars()
            .filter(char::is_ascii_digit)
            .count();
        if digits >= 13 && !card::is_valid_luhn(&self.draft.card_number) {
            field::message(
                ui,
                th.warning,
                "This card number doesn't look right. Check it for typos.",
            );
        }
        ui.add_space(space::M);
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 2.0 * space::S) / 3.0;
            let mut col = |ui: &mut Ui,
                           label: &str,
                           id: &str,
                           value: &mut Option<String>,
                           hint: &str,
                           masked: bool,
                           expiry: bool| {
                ui.vertical(|ui| {
                    ui.set_width(w);
                    field::label(ui, th, label);
                    let mut v = value.take().unwrap_or_default();
                    let out = Field::new(id, &mut v)
                        .hint(hint)
                        .mono()
                        .masked(masked && !self.reveal_card)
                        .width(w)
                        .error(expiry && err(&self.errors, "cardExpiry").is_some())
                        .show(ui, th);
                    if expiry && out.changed {
                        v = card::format_expiry_input(&v);
                        self.errors.retain(|(k, _)| *k != "cardExpiry");
                    }
                    *value = Some(v);
                });
            };
            col(
                ui,
                "Expiry",
                "card-expiry",
                &mut self.draft.card_expiry,
                "MM/YY",
                false,
                true,
            );
            ui.add_space(space::S);
            col(
                ui,
                "CVV",
                "card-cvv",
                &mut self.draft.card_cvv,
                "123",
                true,
                false,
            );
            ui.add_space(space::S);
            col(
                ui,
                "PIN",
                "card-pin",
                &mut self.draft.card_pin,
                "0000",
                true,
                false,
            );
        });
        if let Some(m) = err(&self.errors, "cardExpiry") {
            field::message(ui, th.danger, m);
        }
        if let Some(w) = expiry_warning(&self.draft.card_expiry) {
            field::message(ui, th.warning, w);
        }
    }

    fn identity_fields(&mut self, ui: &mut Ui, th: &Theme) {
        field::label(ui, th, "Full Name");
        let out = Field::new("id-name", &mut self.draft.full_name)
            .hint("ELENA VANCE")
            .error(err(&self.errors, "fullName").is_some())
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "fullName");
        }
        if let Some(m) = err(&self.errors, "fullName") {
            field::message(ui, th.danger, m);
        }
        ui.add_space(space::M);
        field::label(ui, th, "Email");
        let out = Field::new("id-email", &mut self.draft.email)
            .hint("name@example.com")
            .error(err(&self.errors, "email").is_some())
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "email");
        }
        if let Some(m) = err(&self.errors, "email") {
            field::message(ui, th.danger, m);
        }
        ui.add_space(space::M);
        field::label(ui, th, "Phone");
        let out = Field::new("id-phone", &mut self.draft.phone)
            .hint("+1 555 0100")
            .mono()
            .error(err(&self.errors, "phone").is_some())
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "phone");
        }
        if let Some(m) = err(&self.errors, "phone") {
            field::message(ui, th.danger, m);
        }
        ui.add_space(space::M);
        field::label(ui, th, "Address");
        let out = Field::new("id-address", &mut self.draft.address)
            .hint("Street, city, postal code")
            .error(err(&self.errors, "address").is_some())
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "address");
        }
        if let Some(m) = err(&self.errors, "address") {
            field::message(ui, th.danger, m);
        }
        ui.add_space(space::M);
        field::label(ui, th, "ID / Passport Number");
        let out = Field::new("id-number", &mut self.draft.id_number)
            .hint("Passport or national ID")
            .mono()
            .error(err(&self.errors, "idNumber").is_some())
            .show(ui, th);
        if out.changed {
            self.errors.retain(|(k, _)| *k != "idNumber");
        }
        if let Some(m) = err(&self.errors, "idNumber") {
            field::message(ui, th.danger, m);
        }
    }

    fn extras(&mut self, ui: &mut Ui, th: &Theme) {
        field::label(ui, th, "Tags");
        if !self.draft.tags.is_empty() {
            ui.horizontal_wrapped(|ui| {
                let mut remove = None;
                for (i, t) in self.draft.tags.iter().enumerate() {
                    let g =
                        crate::ui::widgets::galley(ui, t, sans(12.0, Weight::Medium), th.accent);
                    // Icon column + label + remove column, on the grid.
                    let chip_w = (g.size().x + crate::ui::layout::ICON_COL + space::M + space::XS)
                        .min(ui.available_width().max(70.0));
                    let (r, chip_resp) = ui.allocate_exact_size(
                        Vec2::new(chip_w, crate::ui::layout::BTN_H_XS),
                        Sense::hover(),
                    );
                    neu::surface(ui.painter(), th, r, RADIUS_S, Depth::RaisedXs, th.bg);
                    icons::paint(
                        ui.painter(),
                        Rect::from_center_size(
                            Pos2::new(r.left() + space::S, r.center().y),
                            Vec2::splat(ICON_S),
                        ),
                        Icon::Tag,
                        th.accent,
                        false,
                        th.bg,
                    );
                    // Elide with "…" + tooltip, like the list's tag
                    // chips: a long tag used to hard-clip mid-glyph
                    // with no way to read the rest.
                    let elided = crate::ui::widgets::text_in(
                        ui,
                        Rect::from_min_max(
                            Pos2::new(r.left() + crate::ui::layout::ICON_COL, r.top()),
                            Pos2::new(r.right() - crate::ui::layout::ICON_COL, r.bottom()),
                        ),
                        t,
                        sans(12.0, Weight::Medium),
                        th.accent,
                    );
                    if elided {
                        crate::ui::widgets::tooltip::show(ui, th, &chip_resp, t, false);
                    }
                    let x = Rect::from_center_size(
                        Pos2::new(r.right() - space::S, r.center().y),
                        Vec2::splat(TARGET_MIN),
                    );
                    if Button::icon_only(Icon::X, TARGET_MIN)
                        .kind(Kind::Ghost)
                        .icon_size(ICON_S - space::XXS)
                        .tooltip("Remove tag")
                        .show_at(ui, th, x, Id::unique(("tag-x", i)))
                        .clicked()
                    {
                        remove = Some(i);
                    }
                    ui.add_space(space::XS);
                }
                if let Some(i) = remove {
                    self.draft.tags.remove(i);
                }
            });
            ui.add_space(space::S);
        }
        let out = Field::new("entry-tags", &mut self.tag_input)
            .hint("Add tag & press Enter...")
            .leading(Icon::Tag)
            .show(ui, th);
        let commit = out.submitted || self.tag_input.contains(',');
        if commit {
            for p in validate::split_tags(&self.tag_input) {
                if !self.draft.tags.iter().any(|t| t == &p) {
                    self.draft.tags.push(p);
                }
            }
            self.tag_input.clear();
            if out.submitted {
                out.response.request_focus();
            }
        }
        if out.response.has_focus()
            && self.tag_input.is_empty()
            && ui.input(|i| i.key_pressed(Key::Backspace))
        {
            self.draft.tags.pop();
        }
        ui.add_space(space::L);
        ui.horizontal(|ui| {
            inline_text(ui, "Extra Fields", sans(12.0, Weight::Medium), th.muted);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if Button::new("Add Field")
                    .icon(Icon::Plus)
                    .kind(Kind::Link)
                    .size(crate::ui::layout::TEXT_ROW_H, space::XXS, space::XXS)
                    .font(sans(12.0, Weight::SemiBold))
                    .icon_size(ICON_S)
                    .show(ui, th)
                    .clicked()
                {
                    self.draft.custom_fields.push(CustomField {
                        id: new_id(),
                        label: String::new(),
                        value: String::new(),
                        hidden: false,
                        rest: Default::default(),
                    });
                }
            });
        });
        ui.add_space(space::XS);
        let mut remove = None;
        for (i, f) in self.draft.custom_fields.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                let w = ui.available_width();
                let lw = (w * 0.34).floor();
                // Label + value + two square buttons, XS gaps:
                // every control in the row shares FIELD_H edges.
                let vw = w - lw - 3.0 * space::XS - 2.0 * FIELD_H;
                Field::new(("cf-label", &f.id), &mut f.label)
                    .hint("Label")
                    .width(lw)
                    .size(FIELD_H, 13.0)
                    .show(ui, th);
                ui.add_space(space::XS);
                Field::new(("cf-value", &f.id), &mut f.value)
                    .hint("Value")
                    .masked(f.hidden)
                    .mono()
                    .width(vw)
                    .size(FIELD_H, 13.0)
                    .show(ui, th);
                ui.add_space(space::XS);
                let (icon, tip) = if f.hidden {
                    (Icon::EyeOff, "Hidden field — click to show as plain text")
                } else {
                    (Icon::Eye, "Plain field — click to hide its value")
                };
                if Button::icon_only(icon, FIELD_H)
                    .icon_size(ICON_BTN_GLYPH)
                    .icon_color(if f.hidden { th.accent } else { th.muted })
                    .pressed(f.hidden)
                    .tooltip(tip)
                    .show(ui, th)
                    .clicked()
                {
                    f.hidden = !f.hidden;
                }
                ui.add_space(space::XS);
                if Button::icon_only(Icon::Trash, FIELD_H)
                    .icon_size(ICON_BTN_GLYPH)
                    .color(th.muted)
                    .tooltip("Remove field")
                    .show(ui, th)
                    .clicked()
                {
                    remove = Some(i);
                }
            });
            ui.add_space(space::XS);
        }
        if let Some(i) = remove {
            self.draft.custom_fields.remove(i);
        }
        if let Some(m) = err(&self.errors, "customField") {
            field::message(ui, th.danger, m);
        }
        if self.draft.category != Category::Note {
            ui.add_space(space::S);
            field::label(ui, th, "Notes");
            let out = Field::new("entry-notes", &mut self.draft.notes)
                .hint("Recovery instructions, security questions, or private notes...")
                .rows(5)
                .error(err(&self.errors, "notes").is_some())
                .show(ui, th);
            if out.changed {
                self.errors.retain(|(k, _)| *k != "notes");
            }
            if let Some(m) = err(&self.errors, "notes") {
                field::message(ui, th.danger, m);
            }
        }
    }
}

/// Warning under the expiry field when the draft card is already
/// expired, expires within the next two months, or is not a valid
/// MM/YY date — the detail view and the list row
/// flag expired cards, but the editor, where the user would fix it,
/// showed nothing, and nothing anywhere flagged a card
/// about to expire or an invalid format (the
/// save gate only speaks at save time). A warning, not an error:
/// the save is not blocked, the card may just be kept for reference.
fn expiry_warning(expiry: &Option<String>) -> Option<&'static str> {
    let x = expiry.as_deref()?;
    let (y, m) = card::current_year_month();
    if card::expiry_is_expired(x, y, m) {
        Some("This card has expired.")
    } else if card::expiry_is_expiring_soon(x, y, m) {
        Some("This card expires soon.")
    } else if !x.is_empty() && !card::expiry_has_valid_format(x) {
        // Unparseable input reads as not-expired above, so without
        // this branch a draft "13/29" or "12/299" showed nothing
        // until the save gate (valid_expiry) spoke at save time.
        Some("This expiry date is not a valid MM/YY date.")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untouched_new_entry_is_not_dirty() {
        let ed = Editor::new(None, Category::Login, None);
        assert!(!ed.dirty());
    }

    #[test]
    fn typed_new_entry_is_dirty() {
        let mut ed = Editor::new(None, Category::Login, None);
        ed.draft.title = "GitHub".into();
        assert!(ed.dirty());
    }

    #[test]
    fn prefilled_password_counts_as_work() {
        let ed = Editor::new(None, Category::Login, Some("generated".into()));
        assert!(ed.dirty());
    }

    #[test]
    fn unchanged_existing_entry_is_not_dirty_but_an_edit_is() {
        let mut entry = VaultEntry::new(Category::Login, 1);
        entry.title = "GitHub".into();
        let mut ed = Editor::new(Some(entry), Category::Login, None);
        assert!(!ed.dirty());
        ed.draft.username = "me".into();
        assert!(ed.dirty());
    }

    fn editor_awaiting_verify() -> Editor {
        let mut ed = Editor::new(None, Category::Login, None);
        ed.draft.title = "GitHub".into();
        ed.request_save();
        assert!(ed.pending.is_some() && ed.prompt.is_some());
        ed
    }

    #[test]
    fn wrong_password_then_right_still_saves() {
        let mut ed = editor_awaiting_verify();
        assert!(ed.apply_verify(false).is_none());
        assert!(
            ed.pending.is_some(),
            "pending must survive a wrong password"
        );
        assert!(matches!(
            ed.apply_verify(true),
            Some(EditorOutcome::Save { .. })
        ));
    }

    #[test]
    fn failed_write_then_right_still_saves_again() {
        let mut ed = editor_awaiting_verify();
        assert!(matches!(
            ed.apply_verify(true),
            Some(EditorOutcome::Save { .. })
        ));
        // The caller rolled the entry back and reports the
        // failed write; the retry must be able to save again.
        ed.save_failed("couldn't write");
        assert!(ed.pending.is_some() && ed.prompt.is_some());
        assert!(ed.apply_verify(false).is_none());
        assert!(matches!(
            ed.apply_verify(true),
            Some(EditorOutcome::Save { .. })
        ));
    }

    #[test]
    fn editor_warns_when_the_draft_card_is_expired() {
        // Expired (01/20) and live (12/99) bracket any real "now",
        // so the test does not depend on the clock — same bracket
        // the list-row test uses.
        assert_eq!(
            expiry_warning(&Some("01/20".to_string())),
            Some("This card has expired.")
        );
        assert_eq!(expiry_warning(&Some("12/99".to_string())), None);
        assert_eq!(expiry_warning(&None), None);
        // Expiring soon: built from the real clock, so it holds
        // whatever "now" is — next month's expiry warns, the
        // month after next warns, three months out does not.
        let (y, m) = card::current_year_month();
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        let (fy, fm) = if m >= 10 { (y + 1, m - 9) } else { (y, m + 3) };
        assert_eq!(
            expiry_warning(&Some(format!("{:02}/{:02}", nm, ny % 100))),
            Some("This card expires soon.")
        );
        assert_eq!(
            expiry_warning(&Some(format!("{:02}/{:02}", fm, fy % 100))),
            None
        );
        // Invalid format: the detail view, list,
        // search and audit all flag it, but the editor
        // — where the user would fix it — shows nothing until the
        // save gate (valid_expiry) speaks at save time.
        assert_eq!(
            expiry_warning(&Some("13/29".to_string())),
            Some("This expiry date is not a valid MM/YY date.")
        );
        assert_eq!(
            expiry_warning(&Some("12/299".to_string())),
            Some("This expiry date is not a valid MM/YY date.")
        );
        assert_eq!(
            expiry_warning(&Some("28.12".to_string())),
            Some("This expiry date is not a valid MM/YY date.")
        );
    }

    #[test]
    fn editor_hints_when_the_draft_site_offers_2fa_without_a_saved_key() {
        // The shared hint (detail.rs) fed with the editor's own
        // draft: github.com with no key typed hints, a saved key (valid or
        // broken) does not, and a non-directory domain does not.
        let mut ed = Editor::new(None, Category::Login, None);
        ed.draft.url = "https://github.com".to_string();
        assert!(crate::ui::vault::detail::totp_offer_hint(&ed.draft).is_some());
        ed.draft.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
        assert!(crate::ui::vault::detail::totp_offer_hint(&ed.draft).is_none());
        ed.draft.totp_secret = Some("JBSW!".to_string());
        assert!(crate::ui::vault::detail::totp_offer_hint(&ed.draft).is_none());
        ed.draft.totp_secret = None;
        ed.draft.url = "https://example.com".to_string();
        assert!(crate::ui::vault::detail::totp_offer_hint(&ed.draft).is_none());
    }
}

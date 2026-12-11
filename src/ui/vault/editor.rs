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
use crate::logic::{card, ids::new_id, strength, totp_input, validate};
use crate::model::{Category, CustomField, VaultEntry};
use crate::service::Service;
use crate::ui::dialogs::{self, CredentialOutcome, CredentialSpec, CredentialState};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::jobs::Job;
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
        }
    }

    pub fn editing_id(&self) -> Option<&str> {
        self.original.as_ref().map(|e| e.id.as_str())
    }

    /// Zero the secret-bearing strings before the editor is
    /// dropped on lock (draft + original + TOTP preview + prompt).
    pub fn wipe(&mut self) {
        fn wipe_entry(e: &mut VaultEntry) {
            for s in [
                &mut e.notes,
                &mut e.username,
                &mut e.card_number,
                &mut e.id_number,
            ] {
                wipe(s);
            }
            for s in [
                e.password.as_mut(),
                e.totp_secret.as_mut(),
                e.card_cvv.as_mut(),
                e.card_pin.as_mut(),
            ]
            .into_iter()
            .flatten()
            {
                wipe(s);
            }
            for h in &mut e.password_history {
                wipe(&mut h.password);
            }
            for f in &mut e.custom_fields {
                wipe(&mut f.value);
            }
        }
        wipe_entry(&mut self.draft);
        if let Some(e) = self.original.as_mut() {
            wipe_entry(e);
        }
        if let Some((e, prev)) = self.pending.as_mut() {
            wipe_entry(e);
            if let Some(p) = prev.as_mut() {
                wipe(p);
            }
        }
        if let Some(p) = self.prompt.as_mut() {
            p.clear();
        }
        self.totp.wipe();
    }

    /// The write failed: keep the prompt open with the reason.
    pub fn save_failed(&mut self, message: &str) {
        let mut st = CredentialState {
            error: message.to_string(),
            ..CredentialState::default()
        };
        st.use_recovery = self.prompt.as_ref().is_some_and(|p| p.use_recovery);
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
            Ok(v) => {
                if let Some(old) = self.draft.password.as_mut() {
                    wipe(old);
                }
                self.draft.password = Some(v);
                self.reveal_pw = true;
                self.gen_error.clear();
            }
            Err(e) => self.gen_error = e.to_string(),
        }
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
            .chain(self.tag_input.split(',').map(str::to_string))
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

    pub fn show(
        &mut self,
        ctx: &Context,
        th: &Theme,
        svc: &Arc<Service>,
        via_recovery: bool,
    ) -> EditorOutcome {
        match self.verify_job.poll() {
            Some(Err(e)) => {
                // Worker failure is not a wrong password; say so.
                if let Some(p) = self.prompt.as_mut() {
                    p.busy = false;
                    p.error = e;
                    wipe(&mut p.secret);
                }
            }
            Some(Ok(ok)) => match (ok, self.pending.take()) {
                (true, Some((entry, previous))) => {
                    if let Some(p) = self.prompt.as_mut() {
                        p.busy = false;
                        wipe(&mut p.secret);
                    }
                    self.prompt = None;
                    return EditorOutcome::Save {
                        entry,
                        previous_password: previous,
                    };
                }
                _ => {
                    if let Some(p) = self.prompt.as_mut() {
                        p.busy = false;
                        p.error = if p.use_recovery {
                            "Incorrect recovery key.".into()
                        } else {
                            "Incorrect master password.".into()
                        };
                        wipe(&mut p.secret);
                    }
                }
            },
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
                crate::ui::widgets::text(ui, title, sans(18.0, Weight::Bold), th.text);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::icon_only(Icon::X, 36.0)
                        .icon_size(16.0)
                        .size(36.0, 0.0, 12.0)
                        .tooltip("Close editor")
                        .show(ui, th)
                        .clicked()
                    {
                        out = EditorOutcome::Close;
                    }
                    ui.add_space(10.0);
                    let fav = self.draft.favorite;
                    if Button::icon_only(Icon::Star, 36.0)
                        .icon_size(16.0)
                        .size(36.0, 0.0, 12.0)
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
            ui.add_space(16.0);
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
                        label: "Tags, Fields & Notes",
                        icon: None,
                    },
                ],
                self.tab,
                44.0,
                true,
            ) {
                self.tab = i;
            }
            ui.add_space(18.0);
            let body_h = (ctx.content_rect().height() - 300.0).clamp(240.0, 470.0);
            ScrollArea::vertical()
                .id_salt(("editor-body", self.tab))
                .max_height(body_h)
                .min_scrolled_height(body_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    ui.set_width(ui.available_width() - 10.0);
                    if self.tab == 0 {
                        if let Some(code) = self.details(ui, th, svc) {
                            out = EditorOutcome::CopyPassword(code);
                        }
                    } else {
                        self.extras(ui, th);
                    }
                    ui.add_space(8.0);
                });
            ui.add_space(18.0);
            ui.horizontal(|ui| {
                crate::ui::widgets::text(
                    ui,
                    "Ctrl+S to save · Esc to close",
                    sans(12.0, Weight::Regular),
                    th.subtle,
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new("Save Entry")
                        .primary()
                        .size(40.0, 20.0, 14.0)
                        .show(ui, th)
                        .clicked()
                    {
                        self.request_save();
                    }
                    ui.add_space(12.0);
                    if Button::new("Cancel")
                        .size(40.0, 20.0, 14.0)
                        .show(ui, th)
                        .clicked()
                    {
                        out = EditorOutcome::Close;
                    }
                });
            });
            out
        });
        if !prompt_open {
            if close {
                outcome = EditorOutcome::Close;
            } else if !matches!(inner, EditorOutcome::None) {
                outcome = inner;
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::S)) {
                self.request_save();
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

    fn details(&mut self, ui: &mut Ui, th: &Theme, svc: &Arc<Service>) -> Option<String> {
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
            if let Some(i) = segmented(ui, th, Id::unique("editor-cat"), &segs, sel, 46.0, true) {
                self.draft.category = cats[i];
                self.errors.clear();
            }
            ui.add_space(18.0);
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
        ui.add_space(16.0);
        match self.draft.category {
            Category::Login => copy = self.login_fields(ui, th, svc),
            Category::Card => self.card_fields(ui, th),
            Category::Identity => self.identity_fields(ui, th),
            Category::Note => {
                field::label(ui, th, "Notes");
                Field::new("entry-notes", &mut self.draft.notes)
                    .hint("Recovery instructions, security questions, or private notes...")
                    .rows(10)
                    .show(ui, th);
            }
        }
        copy
    }

    fn login_fields(&mut self, ui: &mut Ui, th: &Theme, svc: &Arc<Service>) -> Option<String> {
        let mut copy = None;
        field::label(ui, th, "Username or Email");
        Field::new("entry-username", &mut self.draft.username)
            .hint("name@example.com")
            .show(ui, th);
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            crate::ui::widgets::text(ui, "Password", sans(12.0, Weight::Medium), th.muted);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if Button::new("Options")
                    .icon(Icon::SlidersHorizontal)
                    .kind(Kind::Ghost)
                    .size(22.0, 2.0, 4.0)
                    .font(sans(12.0, Weight::SemiBold))
                    .icon_size(12.0)
                    .pressed(self.gen_open)
                    .show(ui, th)
                    .clicked()
                {
                    self.gen_open = !self.gen_open;
                }
                ui.add_space(12.0);
                if Button::new("Generate Strong Password")
                    .icon(Icon::RefreshCw)
                    .kind(Kind::Link)
                    .size(22.0, 2.0, 4.0)
                    .font(sans(12.0, Weight::SemiBold))
                    .icon_size(12.0)
                    .show(ui, th)
                    .clicked()
                {
                    self.generate();
                }
            });
        });
        ui.add_space(6.0);
        let mut pw = self.draft.password.take().unwrap_or_default();
        ui.horizontal(|ui| {
            let w = ui.available_width() - 46.0 - 10.0;
            let mut reveal = self.reveal_pw;
            Field::new("entry-password", &mut pw)
                .hint("Enter or generate a password")
                .password(&mut reveal)
                .mono()
                .width(w)
                .show(ui, th);
            self.reveal_pw = reveal;
            ui.add_space(10.0);
            let copied = self
                .copied_pw
                .is_some_and(|t| t.elapsed() < Duration::from_millis(1500));
            if Button::icon_only(if copied { Icon::Check } else { Icon::Copy }, 46.0)
                .icon_size(16.0)
                .icon_color(if copied { th.success } else { th.muted })
                .enabled(!pw.is_empty())
                .tooltip("Copy password")
                .show(ui, th)
                .clicked()
            {
                self.copied_pw = Some(Instant::now());
                copy = Some(pw.clone());
            }
        });
        self.draft.password = Some(pw);
        if !self.gen_error.is_empty() {
            field::message(ui, th.danger, &self.gen_error);
        }
        if self.gen_open {
            ui.add_space(10.0);
            let bg = ui.painter().add(egui::Shape::Noop);
            let r = egui::Frame::NONE
                .inner_margin(egui::Margin::same(14))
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
                            36.0,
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
                            crate::ui::widgets::text(
                                ui,
                                &t,
                                mono(12.0, Weight::SemiBold),
                                th.accent,
                            );
                        });
                    });
                    ui.add_space(10.0);
                    if self.gen_words {
                        slider(
                            ui,
                            th,
                            Id::unique("gen-words"),
                            &mut self.gen_word_count,
                            3,
                            10,
                        );
                    } else {
                        slider(ui, th, Id::unique("gen-len"), &mut self.gen_length, 8, 64);
                    }
                });
            ui.painter().set(
                bg,
                neu::surface_shape(th, r.response.rect, 14.0, Depth::InsetSm, th.bg),
            );
        }
        let pw = self.draft.password();
        if !pw.is_empty() {
            ui.add_space(10.0);
            meter(
                ui,
                th,
                Some(&strength::evaluate(
                    pw,
                    &[&self.draft.title, &self.draft.username],
                )),
                false,
            );
        }
        ui.add_space(16.0);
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
        ui.add_space(16.0);
        field::label(ui, th, "Authenticator Secret (Base32 or otpauth:// URI)");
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
        if !trimmed.is_empty() && totp_input::is_valid(&trimmed) {
            ui.add_space(10.0);
            if let Some(code) = self.totp.show_for_secret(ui, th, svc, &trimmed) {
                copy = Some(code);
            }
        }
        copy
    }

    fn card_fields(&mut self, ui: &mut Ui, th: &Theme) {
        let reveal = self.reveal_card;
        field::label(ui, th, "Cardholder Name");
        Field::new("card-holder", &mut self.draft.cardholder_name)
            .hint("ELENA VANCE")
            .show(ui, th);
        ui.add_space(16.0);
        let brand = card::detect_brand(&self.draft.card_number);
        ui.horizontal(|ui| {
            crate::ui::widgets::text(ui, "Card Number", sans(12.0, Weight::Medium), th.muted);
            if let Some(b) = brand {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    crate::ui::widgets::text(ui, b, sans(12.0, Weight::SemiBold), th.accent)
                });
            }
        });
        ui.add_space(6.0);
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
                "This number fails the card checksum — check it for typos.",
            );
        }
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 24.0) / 3.0;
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
            ui.add_space(12.0);
            col(
                ui,
                "CVV",
                "card-cvv",
                &mut self.draft.card_cvv,
                "123",
                true,
                false,
            );
            ui.add_space(12.0);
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
    }

    fn identity_fields(&mut self, ui: &mut Ui, th: &Theme) {
        field::label(ui, th, "Full Name");
        Field::new("id-name", &mut self.draft.full_name)
            .hint("ELENA VANCE")
            .show(ui, th);
        ui.add_space(16.0);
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
        ui.add_space(16.0);
        field::label(ui, th, "Phone");
        Field::new("id-phone", &mut self.draft.phone)
            .hint("+1 555 0100")
            .mono()
            .show(ui, th);
        ui.add_space(16.0);
        field::label(ui, th, "Address");
        Field::new("id-address", &mut self.draft.address)
            .hint("Street, city, postal code")
            .show(ui, th);
        ui.add_space(16.0);
        field::label(ui, th, "ID / Passport Number");
        Field::new("id-number", &mut self.draft.id_number)
            .hint("Passport or national ID")
            .mono()
            .show(ui, th);
    }

    fn extras(&mut self, ui: &mut Ui, th: &Theme) {
        field::label(ui, th, "Tags");
        if !self.draft.tags.is_empty() {
            ui.horizontal_wrapped(|ui| {
                let mut remove = None;
                for (i, t) in self.draft.tags.iter().enumerate() {
                    let g =
                        crate::ui::widgets::galley(ui, t, sans(12.0, Weight::Medium), th.accent);
                    let (r, _) =
                        ui.allocate_exact_size(Vec2::new(g.size().x + 46.0, 30.0), Sense::hover());
                    neu::surface(ui.painter(), th, r, 10.0, Depth::RaisedXs, th.bg);
                    icons::paint(
                        ui.painter(),
                        Rect::from_center_size(
                            Pos2::new(r.left() + 14.0, r.center().y),
                            Vec2::splat(12.0),
                        ),
                        Icon::Tag,
                        th.accent,
                        false,
                        th.bg,
                    );
                    ui.painter().galley(
                        Pos2::new(r.left() + 24.0, r.center().y - g.size().y / 2.0),
                        g,
                        th.accent,
                    );
                    let x = Rect::from_center_size(
                        Pos2::new(r.right() - 12.0, r.center().y),
                        Vec2::splat(18.0),
                    );
                    if Button::icon_only(Icon::X, 18.0)
                        .kind(Kind::Ghost)
                        .icon_size(11.0)
                        .tooltip("Remove tag")
                        .show_at(ui, th, x, Id::unique(("tag-x", i)))
                        .clicked()
                    {
                        remove = Some(i);
                    }
                    ui.add_space(8.0);
                }
                if let Some(i) = remove {
                    self.draft.tags.remove(i);
                }
            });
            ui.add_space(10.0);
        }
        let out = Field::new("entry-tags", &mut self.tag_input)
            .hint("Add tag & press Enter...")
            .leading(Icon::Tag)
            .show(ui, th);
        let commit = out.submitted || self.tag_input.contains(',');
        if commit {
            for p in self
                .tag_input
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                if !self.draft.tags.iter().any(|t| t == p) {
                    self.draft.tags.push(p.to_string());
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
        ui.add_space(20.0);
        ui.horizontal(|ui| {
            crate::ui::widgets::text(ui, "Custom Fields", sans(12.0, Weight::Medium), th.muted);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if Button::new("Add Field")
                    .icon(Icon::Plus)
                    .kind(Kind::Link)
                    .size(22.0, 2.0, 4.0)
                    .font(sans(12.0, Weight::SemiBold))
                    .icon_size(12.0)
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
        ui.add_space(8.0);
        let mut remove = None;
        for (i, f) in self.draft.custom_fields.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                let w = ui.available_width();
                let lw = (w * 0.34).floor();
                let vw = w - lw - 10.0 - 10.0 - 42.0 - 8.0 - 42.0;
                Field::new(("cf-label", &f.id), &mut f.label)
                    .hint("Label")
                    .width(lw)
                    .size(42.0, 13.0)
                    .show(ui, th);
                ui.add_space(10.0);
                Field::new(("cf-value", &f.id), &mut f.value)
                    .hint("Value")
                    .masked(f.hidden)
                    .mono()
                    .width(vw)
                    .size(42.0, 13.0)
                    .show(ui, th);
                ui.add_space(10.0);
                let (icon, tip) = if f.hidden {
                    (Icon::EyeOff, "Hidden field — click to show as plain text")
                } else {
                    (Icon::Eye, "Plain field — click to hide its value")
                };
                if Button::icon_only(icon, 42.0)
                    .icon_size(15.0)
                    .icon_color(if f.hidden { th.accent } else { th.muted })
                    .pressed(f.hidden)
                    .tooltip(tip)
                    .show(ui, th)
                    .clicked()
                {
                    f.hidden = !f.hidden;
                }
                ui.add_space(8.0);
                if Button::icon_only(Icon::Trash, 42.0)
                    .icon_size(15.0)
                    .color(th.muted)
                    .tooltip("Remove field")
                    .show(ui, th)
                    .clicked()
                {
                    remove = Some(i);
                }
            });
            ui.add_space(10.0);
        }
        if let Some(i) = remove {
            self.draft.custom_fields.remove(i);
        }
        if self.draft.category != Category::Note {
            ui.add_space(10.0);
            field::label(ui, th, "Notes");
            Field::new("entry-notes", &mut self.draft.notes)
                .hint("Recovery instructions, security questions, or private notes...")
                .rows(5)
                .show(ui, th);
        }
    }
}

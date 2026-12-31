//! The lock screen: boot probe, create vault, the one-time recovery
//! key card, restore from an encrypted backup on a device with no
//! vault, unlock by master password or recovery key (with the
//! throttle countdown and damaged-file guidance), and Reset local
//! vault (credential checked in the backend, CONFIRM typed).

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Context, Id, Layout, Pos2, Rect, ScrollArea, Sense, Ui, UiBuilder, Vec2,
};
use serde_json::Value;
use zeroize::Zeroizing;

use super::dialogs::{self, CredentialOutcome, CredentialSpec, CredentialState};
use super::fonts::{mono, sans, Weight};
use super::icons::{self, Icon};
use super::jobs::Job;
use super::layout::{self, space};
use super::neu::{self, Depth};
use super::notices::Notices;
use super::style::Theme;
use super::widgets::button::{Button, Kind};
use super::widgets::field::{self, Field};
use super::widgets::meter::meter;
use super::widgets::toggle::switch_row;
use super::wipe;
use crate::logic::strength::{self, StrengthCache};
use crate::model::VaultPayload;
use crate::service::{Service, Unlocked};

/// Lock card width cap. The credit block below uses the same cap
/// (see `creator::credit`), so card and credit share left/right
/// edges; the window margin either side is `space::XL`.
const CARD_W: f32 = 448.0;
/// Smallest card width before the card stops shrinking.
const CARD_W_MIN: f32 = 240.0;
/// Logo box in the card header, centred on the card axis. The
/// one shared `sidebar::logo` draws it — identical navy tile +
/// violet A in light and dark; no tint or overlay here.
const LOGO: f32 = layout::ICON_BTN_L + layout::ICON_COL + space::XXS;
/// Height of the credit block under the card: icon-button row,
/// gap, support row (mirrors `creator::credit`).
const CREDIT_H: f32 = layout::ICON_BTN + space::XXS + layout::TEXT_ROW_H;

enum Stage {
    Boot,
    BootError,
    Setup,
    /// Recovery key shown once; the payload opens after "I saved it".
    RecoveryCard {
        key: Zeroizing<String>,
        payload: Value,
    },
    Restore {
        backup: Zeroizing<String>,
        exported: String,
    },
    Unlock,
}

impl Stage {
    /// The recovery card is showing but its session is gone
    /// (auto-lock fired while it sat unacknowledged): the
    /// card and its plaintext payload must come down and the
    /// unlock prompt take their place. The key itself is not
    /// lost — it is parked in the hold, quitting stays
    /// refused, and the vault screen re-presents it after the
    /// next unlock. Suppressing auto-lock while the card was
    /// up (the old per-frame activity note) instead left an
    /// unlocked session and the only key copy on screen
    /// indefinitely.
    fn locked_out(&self, session_unlocked: bool) -> bool {
        matches!(self, Stage::RecoveryCard { .. }) && !session_unlocked
    }
}

#[derive(PartialEq)]
enum Mode {
    Password,
    Recovery,
}

pub enum LockOutcome {
    None,
    Unlocked(Unlocked, bool),
    ToggleTheme,
}

/// Recovery key and payload of a created vault, or the error and the
/// step it belongs to.
type CreateResult = Result<(Zeroizing<String>, Value), (String, u8)>;

/// Park a freshly created vault's recovery key in the hold,
/// exactly like a rotated key: it is the only copy, so quitting
/// is refused while held (see `ui::app`) and an auto-lock
/// re-presents it on the next unlock (the card comes down,
/// the hold does not). Cleared only by the user's saved-it
/// confirmation, on the card or on the re-presented modal.
fn park_created_recovery_key(key: &str) {
    crate::autolock::hold_recovery_key(key);
}

fn acknowledge_created_recovery_key() {
    crate::autolock::clear_recovery_hold();
}

pub struct LockScreen {
    stage: Stage,
    mode: Mode,
    password: String,
    recovery: String,
    reveal: bool,
    error: String,
    damaged: bool,
    shake_until: Option<Instant>,
    lock_deadline: Option<Instant>,
    /// Failed unlock attempts since the last success (0 after a
    /// successful unlock or an expired lockout — the throttle
    /// store's effective count). Shown as a warning so the
    /// lockout at 5 never arrives unannounced.
    failed_attempts: u32,
    focus_next: bool,
    // Setup
    setup_pw: String,
    setup_confirm: String,
    setup_pw_error: String,
    setup_confirm_error: String,
    setup_reveal: bool,
    saved_confirmed: bool,
    copied_at: Option<Instant>,
    // Restore
    restore_pw: String,
    restore_new: String,
    restore_confirm: String,
    restore_reveal: bool,
    restore_pw_error: String,
    restore_new_error: String,
    restore_confirm_error: String,
    // Work
    unlock_job: Job<(Result<Unlocked, String>, bool)>,
    create_job: Job<CreateResult>,
    reset: Option<CredentialState>,
    reset_job: Job<Result<(), String>>,
    boot_job: Job<Result<bool, String>>,
    /// The payload to open once the recovery key card is dismissed.
    pending_open: Option<Value>,
    /// Cached strength for the setup/restore meters (cleared
    /// with the inputs; its keys are the typed passwords).
    strength: StrengthCache,
    /// Last frame's card height, for optical centring.
    card_h: f32,
}

impl LockScreen {
    pub fn new(ctx: &Context, svc: &Arc<Service>) -> Self {
        let mut s = Self {
            stage: Stage::Boot,
            mode: Mode::Password,
            password: String::new(),
            recovery: String::new(),
            reveal: false,
            error: String::new(),
            damaged: false,
            shake_until: None,
            lock_deadline: None,
            failed_attempts: 0,
            focus_next: true,
            setup_pw: String::new(),
            setup_confirm: String::new(),
            setup_pw_error: String::new(),
            setup_confirm_error: String::new(),
            setup_reveal: false,
            saved_confirmed: false,
            copied_at: None,
            restore_pw: String::new(),
            restore_new: String::new(),
            restore_confirm: String::new(),
            restore_reveal: false,
            restore_pw_error: String::new(),
            restore_new_error: String::new(),
            restore_confirm_error: String::new(),
            unlock_job: Job::default(),
            create_job: Job::default(),
            reset: None,
            reset_job: Job::default(),
            boot_job: Job::default(),
            pending_open: None,
            strength: StrengthCache::default(),
            card_h: 440.0,
        };
        s.boot(ctx, svc);
        s
    }

    fn boot(&mut self, ctx: &Context, svc: &Arc<Service>) {
        let svc = svc.clone();
        self.stage = Stage::Boot;
        self.boot_job = Job::start(ctx, move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| svc.vault_exists()))
                .map_err(|_| "probe failed".to_string())
        });
    }

    fn refresh_throttle(&mut self, svc: &Service) {
        let s = svc.throttle_status();
        self.failed_attempts = s.failed_attempts;
        self.lock_deadline = (s.remaining_secs > 0)
            .then(|| Instant::now() + Duration::from_secs(s.remaining_secs as u64));
    }

    fn lock_secs_left(&mut self, svc: &Service) -> u64 {
        let Some(deadline) = self.lock_deadline else {
            return 0;
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.refresh_throttle(svc);
            return 0;
        }
        left.as_secs_f32().ceil() as u64
    }

    fn fail(&mut self, msg: String) {
        let lower = msg.to_lowercase();
        self.damaged =
            lower.contains("corrupt") || lower.contains("damaged") || lower.contains("tampered");
        self.error = msg;
        self.shake_until = Some(Instant::now() + Duration::from_millis(420));
        self.focus_next = true;
    }

    fn wipe_inputs(&mut self) {
        self.strength.clear();
        for s in [
            &mut self.password,
            &mut self.recovery,
            &mut self.setup_pw,
            &mut self.setup_confirm,
            &mut self.restore_pw,
            &mut self.restore_new,
            &mut self.restore_confirm,
        ] {
            wipe(s);
        }
    }

    fn poll(&mut self, svc: &Arc<Service>) -> LockOutcome {
        // Worker failures flatten into the same error slot the
        // job's own result uses, so they are always shown.
        if let Some(r) = self.boot_job.poll().map(|r| r.and_then(|x| x)) {
            match r {
                Ok(true) => {
                    self.stage = Stage::Unlock;
                    self.refresh_throttle(svc);
                }
                Ok(false) => self.stage = Stage::Setup,
                Err(_) => self.stage = Stage::BootError,
            }
            self.focus_next = true;
        }
        match self.unlock_job.poll() {
            Some(Err(e)) => {
                self.wipe_inputs();
                self.fail(e);
                self.refresh_throttle(svc);
            }
            Some(Ok((result, via_recovery))) => match result {
                Ok(mut unlocked) => {
                    self.wipe_inputs();
                    // Auto-lock may have fired after the worker
                    // installed the session but before this
                    // poll: never hand plaintext to the vault
                    // screen for a session that is gone.
                    if !svc.is_unlocked() {
                        crate::model::json::wipe_value(&mut unlocked.payload);
                        self.stage = Stage::Unlock;
                        return LockOutcome::None;
                    }
                    self.error.clear();
                    self.damaged = false;
                    return LockOutcome::Unlocked(unlocked, via_recovery);
                }
                Err(e) => {
                    if via_recovery {
                        wipe(&mut self.recovery);
                    } else {
                        wipe(&mut self.password);
                    }
                    self.fail(e);
                    self.refresh_throttle(svc);
                }
            },
            None => {}
        }
        if let Some(r) = self
            .create_job
            .poll()
            .map(|r| r.unwrap_or_else(|e| Err((e, 0))))
        {
            match r {
                Ok((key, mut payload)) => {
                    self.wipe_inputs();
                    self.saved_confirmed = false;
                    // Park the only copy in the hold before the
                    // card shows, like a rotated key: quitting is
                    // refused while held, and a lock before the
                    // user confirms re-presents it on unlock.
                    park_created_recovery_key(&key);
                    if svc.is_unlocked() {
                        self.stage = Stage::RecoveryCard { key, payload };
                    } else {
                        // Locked before the result was polled:
                        // the held key re-presents on unlock;
                        // the plaintext payload must not render.
                        crate::model::json::wipe_value(&mut payload);
                        self.stage = Stage::Unlock;
                        self.copied_at = None;
                    }
                }
                // 0: general, 1: backup password, 2: new password.
                Err((e, 1)) => {
                    self.restore_pw_error = e;
                    wipe(&mut self.restore_pw);
                }
                Err((e, 2)) => self.restore_new_error = e,
                Err((e, _)) => {
                    if matches!(self.stage, Stage::Setup) {
                        self.setup_pw_error = e;
                    } else {
                        self.error = e;
                    }
                }
            }
        }
        if let Some(r) = self.reset_job.poll().map(|r| r.and_then(|x| x)) {
            match r {
                Ok(()) => {
                    self.reset = None;
                    self.wipe_inputs();
                    self.error.clear();
                    self.damaged = false;
                    self.stage = Stage::Setup;
                }
                Err(e) => {
                    if let Some(st) = self.reset.as_mut() {
                        st.busy = false;
                        st.error = e;
                        wipe(&mut st.secret);
                    } else {
                        self.error = e;
                    }
                }
            }
        }
        LockOutcome::None
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        th: &Theme,
        svc: &Arc<Service>,
        notices: &mut Notices,
    ) -> LockOutcome {
        let ctx = ui.ctx().clone();
        // Auto-lock may have fired while the recovery card
        // sat unacknowledged (it no longer suppresses the
        // idle clock): the session is gone, so neither the
        // card nor a queued open may hand the plaintext
        // payload to the vault screen. Drop both, wiped, and
        // fall back to the unlock prompt — the held key
        // re-presents after unlock, so nothing is lost.
        let session_unlocked = svc.is_unlocked();
        if !session_unlocked {
            if let Some(mut payload) = self.pending_open.take() {
                crate::model::json::wipe_value(&mut payload);
            }
            if self.stage.locked_out(session_unlocked) {
                if let Stage::RecoveryCard { payload, .. } =
                    std::mem::replace(&mut self.stage, Stage::Unlock)
                {
                    let mut payload = payload;
                    crate::model::json::wipe_value(&mut payload);
                }
                self.saved_confirmed = false;
                self.copied_at = None;
                self.wipe_inputs();
            }
        }
        if let Some(payload) = self.pending_open.take() {
            return LockOutcome::Unlocked(
                Unlocked {
                    payload,
                    notice: None,
                },
                false,
            );
        }
        let polled = self.poll(svc);
        if !matches!(polled, LockOutcome::None) {
            // Inputs were wiped in poll; their egui undo
            // history must go too, or Ctrl+Z in a same-id
            // field after locking could restore the secret.
            field::clear_all_undoers(&ctx);
            return polled;
        }
        let mut outcome = LockOutcome::None;
        let area = ui.max_rect();

        // Theme toggle, top right.
        let toggle = Rect::from_min_size(
            Pos2::new(
                area.right() - space::XL - layout::ICON_BTN_L,
                area.top() + space::XL,
            ),
            Vec2::splat(layout::ICON_BTN_L),
        );
        let (icon, tip) = if th.dark {
            (Icon::Sun, "Switch to light mode")
        } else {
            (Icon::Moon, "Switch to dark mode")
        };
        if Button::icon_only(icon, layout::ICON_BTN_L)
            .size(layout::ICON_BTN_L, 0.0, layout::RADIUS_CTRL)
            .icon_size(layout::ICON)
            .tooltip(tip)
            .show_at(ui, th, toggle, Id::unique("lock-theme"))
            .clicked()
        {
            outcome = LockOutcome::ToggleTheme;
        }

        let shake = self.shake_until.map_or(0.0, |u| {
            let left = u.saturating_duration_since(Instant::now()).as_secs_f32();
            if left > 0.0 {
                ctx.request_repaint();
                (left * 60.0).sin() * 8.0 * (left / 0.42)
            } else {
                0.0
            }
        });

        ScrollArea::vertical()
            .id_salt("lock-scroll")
            .show(ui, |ui| {
                ui.set_min_height(area.height());
                ui.with_layout(Layout::top_down(Align::Center), |ui| {
                    // One composed block — card, gap, credit bar —
                    // optically centred in the window at any size:
                    // no card pinned to the top, no footer stranded
                    // at the bottom. Card height is last frame's
                    // measured height (settles in one frame).
                    let block_h = self.card_h + space::XL + CREDIT_H;
                    let top = ((area.height() - block_h) / 2.0).max(space::L);
                    ui.add_space(top);
                    let card_w =
                        CARD_W.min((ui.available_width() - 2.0 * space::XL).max(CARD_W_MIN));
                    let bg = ui.painter().add(egui::Shape::Noop);
                    let start = ui.cursor().min;
                    let inner = ui
                        .scope_builder(
                            UiBuilder::new()
                                .max_rect(Rect::from_min_size(
                                    Pos2::new(
                                        area.center().x - card_w / 2.0 + layout::CARD_PAD + shake,
                                        start.y + layout::CARD_PAD,
                                    ),
                                    Vec2::new(card_w - 2.0 * layout::CARD_PAD, 4000.0),
                                ))
                                .layout(Layout::top_down(Align::Min)),
                            |ui| self.card(ui, th, svc, notices),
                        )
                        .response
                        .rect;
                    let card = Rect::from_min_max(
                        Pos2::new(inner.left() - layout::CARD_PAD, start.y),
                        Pos2::new(
                            inner.right() + layout::CARD_PAD,
                            inner.bottom() + layout::CARD_PAD,
                        ),
                    );
                    ui.painter().set(
                        bg,
                        neu::surface_shape(th, card, layout::RADIUS_CARD, Depth::Raised, th.bg),
                    );
                    ui.allocate_rect(
                        Rect::from_min_max(Pos2::new(card.left(), start.y), card.max),
                        Sense::hover(),
                    );
                    self.card_h = card.height();
                    // Credit bar directly under the card, same
                    // width, same left/right edges — one composed
                    // block. Laid out in a zone CARD_W + 2*XL wide
                    // centred on the card axis: `creator::credit`
                    // subtracts the 2*XL window margin itself, so
                    // its rows come out exactly card_w wide (at
                    // rest; the shake offset is the card's alone).
                    ui.add_space(space::XL);
                    let credit_zone = Rect::from_min_size(
                        Pos2::new(
                            area.center().x - (card_w + 2.0 * space::XL) / 2.0,
                            ui.cursor().min.y,
                        ),
                        Vec2::new(card_w + 2.0 * space::XL, CREDIT_H),
                    );
                    ui.scope_builder(
                        UiBuilder::new()
                            .max_rect(credit_zone)
                            .layout(Layout::top_down(Align::Center)),
                        |ui| super::creator::credit(ui, th, notices),
                    );
                    ui.allocate_rect(credit_zone, Sense::hover());
                    ui.add_space(space::L);
                });
            });

        if let Some(st) = self.reset.as_mut() {
            let spec = CredentialSpec {
                id: "reset-vault",
                title: "Reset Local Vault?",
                description: "This permanently deletes your vault on this computer so you can start fresh, including a copy beside the app that opens with the same password or recovery key. A copy that does not open with it is kept and will not be restored automatically. Everything in it will be gone unless you saved a backup first. Enter your master password or recovery key to prove this vault is yours.",
                action_label: "Erase & Start Fresh",
                allow_recovery: true,
                prefer_recovery: false,
                destructive: true,
            };
            match dialogs::credential(&ctx, th, st, &spec) {
                CredentialOutcome::Cancel => self.reset = None,
                CredentialOutcome::Submit(secret, _) => {
                    st.busy = true;
                    let svc = svc.clone();
                    let secret = Zeroizing::new(secret);
                    self.reset_job = Job::start(&ctx, move || svc.erase(&secret));
                }
                CredentialOutcome::Pending => {}
            }
        }
        if self.lock_deadline.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        outcome
    }

    fn header(&self, ui: &mut Ui, th: &Theme, subtitle: &str) {
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(LOGO), Sense::hover());
            super::vault::sidebar::logo(ui, th, rect);
            ui.add_space(space::S);
            super::widgets::text(ui, "AetherVault", sans(24.0, Weight::Bold), th.text);
            ui.add_space(space::XXS);
            ui.set_max_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    egui::RichText::new(subtitle)
                        .font(sans(13.0, Weight::Regular))
                        .color(th.muted),
                )
                .wrap()
                .halign(egui::Align::Center),
            );
        });
        ui.add_space(space::XL);
    }

    /// Warning line for the unlock form: how many failed attempts
    /// stand against the lockout at `MAX_FAILED_UNLOCKS` (5).
    /// `None` when there is nothing to warn about (no failures
    /// yet) or the lockout has already engaged — then the
    /// countdown and the error message say so instead.
    fn attempts_warning(failed: u32) -> Option<String> {
        let max = crate::vault::throttle::MAX_FAILED_UNLOCKS;
        if failed == 0 || failed >= max {
            return None;
        }
        Some(format!(
            "{} failed attempt{} — {} left before a lockout.",
            failed,
            if failed == 1 { "" } else { "s" },
            max - failed
        ))
    }

    /// The lockout countdown line: password unlock is paused, the
    /// recovery key still works. Pure so the wording is testable;
    /// the screen names it for screen readers at the call site.
    fn lockout_message(lock_left: u64) -> String {
        let t = if lock_left >= 60 {
            format!("{}m {}s", lock_left / 60, lock_left % 60)
        } else {
            format!("{lock_left}s")
        };
        format!("Too many wrong tries, so password unlock is paused for {t}. Your recovery key still works.")
    }

    /// A `field::message` line that a screen reader announces:
    /// same 12 px Medium rendering, but the label is named
    /// (Role::Label) and focusable while a screen reader is on —
    /// the same pattern as the strength meter. `field::message`
    /// is painter-only, so the attempts warning and
    /// the lockout countdown below were invisible to screen
    /// readers even though they are the two lines that say
    /// whether the vault can be unlocked right now.
    fn announced_message(ui: &mut Ui, color: egui::Color32, text: &str) {
        ui.add_space(space::XS);
        let resp = ui.add(
            egui::Label::new(
                egui::RichText::new(text)
                    .font(sans(12.0, Weight::Medium))
                    .color(color),
            )
            .wrap()
            .sense(if ui.memory(|mem| mem.options.screen_reader) {
                Sense::focusable_noninteractive()
            } else {
                Sense::hover()
            }),
        );
        super::widgets::name_widget(&resp, egui::Role::Label, true, text);
    }

    fn caps_hint(ui: &mut Ui, th: &Theme, has_focus: bool) {
        if has_focus && crate::platform::caps_lock_on() {
            field::message(ui, th.warning, "Caps Lock is on");
        }
    }

    fn card(&mut self, ui: &mut Ui, th: &Theme, svc: &Arc<Service>, notices: &mut Notices) {
        let ctx = ui.ctx().clone();
        match &self.stage {
            Stage::Boot => {
                ui.add_space(3.0 * space::XXL + space::XL);
            }
            Stage::BootError => {
                dialogs::title_row(
                    ui,
                    th,
                    Icon::TriangleAlert,
                    "Couldn't check for your vault",
                    true,
                );
                super::widgets::para(ui, "Something went wrong while looking for your vault on this computer. Your vault has NOT been changed, so don't create a new one over it. Try again.", 13.0, th.muted);
                ui.add_space(space::L);
                if Button::new("Retry")
                    .primary()
                    .width(ui.available_width())
                    .size(layout::BTN_H, 0.0, layout::RADIUS_CTRL)
                    .font(sans(14.0, Weight::SemiBold))
                    .show(ui, th)
                    .clicked()
                {
                    self.boot(&ctx, svc);
                }
            }
            Stage::RecoveryCard { .. } => self.recovery_card(ui, th, svc, notices),
            Stage::Restore { .. } => self.restore_form(ui, th, svc),
            Stage::Setup => self.setup_form(ui, th, svc),
            Stage::Unlock => self.unlock_form(ui, th, svc),
        }
    }

    fn unlock_form(&mut self, ui: &mut Ui, th: &Theme, svc: &Arc<Service>) {
        let ctx = ui.ctx().clone();
        let busy = self.unlock_job.busy();
        let password_mode = self.mode == Mode::Password;
        self.header(
            ui,
            th,
            if password_mode {
                "Enter your master password to unlock"
            } else {
                "Enter your recovery key"
            },
        );
        let lock_left = self.lock_secs_left(svc);
        let focus = std::mem::take(&mut self.focus_next);
        let submitted;
        if password_mode {
            field::label(ui, th, "Master Password");
            let mut reveal = self.reveal;
            let out = Field::new("unlock-password", &mut self.password)
                .size(layout::FIELD_H, 14.0)
                .hint("Enter master password")
                .password(&mut reveal)
                .leading(Icon::Lock)
                .error(!self.error.is_empty())
                .enabled(!busy)
                .focus(focus)
                .show(ui, th);
            self.reveal = reveal;
            if out.changed {
                self.error.clear();
            }
            submitted = out.submitted;
            Self::caps_hint(ui, th, out.response.has_focus());
        } else {
            field::label(ui, th, "Recovery Key");
            let out = Field::new("unlock-recovery", &mut self.recovery)
                .size(layout::FIELD_H, 14.0)
                .hint("AEV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
                .mono()
                .leading(Icon::KeyRound)
                .error(!self.error.is_empty())
                .enabled(!busy)
                .focus(focus)
                .show(ui, th);
            if out.changed {
                let formatted = crate::logic::recovery_input::format_input(&self.recovery);
                wipe(&mut self.recovery);
                self.recovery = formatted;
                self.error.clear();
            }
            submitted = out.submitted;
        }
        if !self.error.is_empty() {
            field::message(ui, th.danger, &self.error);
        }
        // Warn before the lockout, not after it: the throttle
        // locks the vault after MAX_FAILED_UNLOCKS failures, and
        // until now the screen never said how close the user was
        // — the lockout arrived as a surprise countdown. Shown
        // for both password and recovery-key unlocks (both count
        // failures). Not shown while locked out: the countdown +
        // error already say so, and the count is at the limit.
        if lock_left == 0 {
            if let Some(warning) = Self::attempts_warning(self.failed_attempts) {
                Self::announced_message(ui, th.warning, &warning);
            }
        }
        if self.damaged {
            ui.add_space(space::S);
            self.notice_box(
                ui,
                th,
                "Your vault looks damaged",
                "Trying the password again won't fix this. If you saved a backup file (.aevbackup), use \"Reset local vault\" below, then restore from that backup. Without a backup, resetting starts a fresh, empty vault.",
                th.danger,
            );
        }
        if lock_left > 0 && password_mode {
            ui.add_space(space::S);
            let text = Self::lockout_message(lock_left);
            let resp = super::widgets::para(ui, &text, 12.0, th.warning);
            super::widgets::name_widget(&resp, egui::Role::Label, true, &text);
        }
        ui.add_space(space::L);
        let can = !busy
            && if password_mode {
                !self.password.is_empty() && lock_left == 0
            } else {
                !self.recovery.trim().is_empty()
            };
        let label = if busy { "Unlocking..." } else { "Unlock Vault" };
        let b = Button::new(label)
            .icon(Icon::Lock)
            .primary()
            .width(ui.available_width())
            .size(layout::BTN_H, 0.0, layout::RADIUS_CTRL)
            .font(sans(14.0, Weight::SemiBold))
            .enabled(can)
            .show(ui, th);
        if can && (b.clicked() || submitted) {
            self.start_unlock(&ctx, svc);
        }
        ui.add_space(space::M);
        ui.vertical_centered(|ui| {
            let switch = if password_mode {
                "Use Recovery Key instead"
            } else {
                "Back to Master Password"
            };
            if Button::new(switch)
                .icon(Icon::KeyRound)
                .kind(Kind::Link)
                .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                .font(sans(12.0, Weight::SemiBold))
                .enabled(!busy)
                .show(ui, th)
                .clicked()
            {
                self.mode = if password_mode {
                    Mode::Recovery
                } else {
                    Mode::Password
                };
                // Neither secret (nor its undo history) carries
                // across the switch.
                wipe(&mut self.password);
                wipe(&mut self.recovery);
                field::clear_all_undoers(ui.ctx());
                self.error.clear();
                self.focus_next = true;
            }
            ui.add_space(space::XXS);
            if Button::new("Reset local vault")
                .kind(Kind::Ghost)
                .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                .font(sans(12.0, Weight::Medium))
                .enabled(!busy)
                .show(ui, th)
                .clicked()
            {
                self.reset = Some(CredentialState::default());
            }
        });
    }

    fn start_unlock(&mut self, ctx: &Context, svc: &Arc<Service>) {
        self.error.clear();
        self.damaged = false;
        let svc = svc.clone();
        if self.mode == Mode::Password {
            let pw = Zeroizing::new(self.password.clone());
            self.unlock_job = Job::start(ctx, move || (svc.unlock_password(&pw), false));
        } else {
            let key = Zeroizing::new(self.recovery.trim().to_string());
            if key.len() < 33 {
                self.fail("That key looks too short. Enter the full recovery key, including the AEV at the start and the dashes.".into());
                return;
            }
            self.unlock_job = Job::start(ctx, move || (svc.unlock_recovery(&key), true));
        }
    }

    fn notice_box(&self, ui: &mut Ui, th: &Theme, title: &str, body: &str, color: egui::Color32) {
        let bg = ui.painter().add(egui::Shape::Noop);
        let inner = egui::Frame::NONE
            .inner_margin(egui::Margin::same(space::M as i8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                super::widgets::text(ui, title, sans(13.0, Weight::SemiBold), color);
                ui.add_space(space::XXS);
                super::widgets::para(ui, body, 12.0, th.muted);
            });
        ui.painter().set(
            bg,
            neu::surface_shape(
                th,
                inner.response.rect,
                layout::RADIUS_CTRL,
                Depth::InsetSm,
                th.bg,
            ),
        );
    }

    fn setup_form(&mut self, ui: &mut Ui, th: &Theme, svc: &Arc<Service>) {
        let ctx = ui.ctx().clone();
        let busy = self.create_job.busy();
        self.header(
            ui,
            th,
            "Your passwords stay on this computer · No account, no internet needed",
        );
        let focus = std::mem::take(&mut self.focus_next);
        field::label(ui, th, "Master Password");
        let mut reveal = self.setup_reveal;
        let out = Field::new("setup-pw", &mut self.setup_pw)
            .size(layout::FIELD_H, 14.0)
            .hint("Minimum 8 characters")
            .password(&mut reveal)
            .error(!self.setup_pw_error.is_empty())
            .enabled(!busy)
            .focus(focus)
            .show(ui, th);
        self.setup_reveal = reveal;
        if out.changed {
            self.setup_pw_error.clear();
        }
        let mut caps = out.response.has_focus();
        if !self.setup_pw_error.is_empty() {
            field::message(ui, th.danger, &self.setup_pw_error);
        }
        if !self.setup_pw.is_empty() {
            ui.add_space(space::XS);
            let s = self.strength.get(&self.setup_pw, &[]);
            meter(ui, th, Some(&s), false);
        }
        ui.add_space(space::M);
        field::label(ui, th, "Confirm Master Password");
        let out2 = Field::new("setup-confirm", &mut self.setup_confirm)
            .size(layout::FIELD_H, 14.0)
            .hint("Re-enter master password")
            .masked(!self.setup_reveal)
            .error(!self.setup_confirm_error.is_empty())
            .enabled(!busy)
            .show(ui, th);
        if out2.changed {
            self.setup_confirm_error.clear();
        }
        caps |= out2.response.has_focus();
        Self::caps_hint(ui, th, caps);
        if !self.setup_confirm_error.is_empty() {
            field::message(ui, th.danger, &self.setup_confirm_error);
        }
        if !self.error.is_empty() {
            field::message(ui, th.danger, &self.error);
        }
        ui.add_space(space::L);
        let can = !busy && !self.setup_pw.is_empty() && !self.setup_confirm.is_empty();
        let b = Button::new(if busy {
            "Creating your vault..."
        } else {
            "Create My Vault"
        })
        .icon(Icon::ShieldCheck)
        .primary()
        .width(ui.available_width())
        .size(layout::BTN_H, 0.0, layout::RADIUS_CTRL)
        .font(sans(14.0, Weight::SemiBold))
        .enabled(can)
        .show(ui, th);
        if can && (b.clicked() || out2.submitted) {
            self.error.clear();
            if self.setup_pw != self.setup_confirm {
                self.setup_confirm_error =
                    "Those passwords don't match. Type the same password in both boxes.".into();
            } else if let Some(problem) =
                strength::master_password_problem(&self.setup_pw, "Master password")
            {
                self.setup_pw_error = problem;
            } else {
                let svc = svc.clone();
                let pw = Zeroizing::new(self.setup_pw.clone());
                self.create_job = Job::start(&ctx, move || {
                    let payload = VaultPayload::default().to_json();
                    svc.create(&pw, &payload)
                        .map(|k| (k, payload))
                        .map_err(|e| (e, 0))
                });
            }
        }
        ui.add_space(space::S);
        ui.vertical_centered(|ui| {
            if Button::new("Restore from a backup file")
                .icon(Icon::Upload)
                .kind(Kind::Link)
                .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                .font(sans(12.0, Weight::SemiBold))
                .enabled(!busy)
                .show(ui, th)
                .clicked()
            {
                self.pick_backup();
            }
        });
    }

    fn pick_backup(&mut self) {
        use crate::platform::files;
        let Some(path) = files::open(
            "Restore from backup",
            &files::Filter {
                name: "AetherVault backup",
                extensions: &["aevbackup", "json"],
            },
        ) else {
            return;
        };
        self.error.clear();
        let text = match files::read_text(&path) {
            Ok(t) => Zeroizing::new(t),
            Err(e) => {
                self.error = e;
                return;
            }
        };
        let parsed: Option<Value> = serde_json::from_str(&text).ok();
        let valid = parsed.as_ref().is_some_and(|v| {
            v.get("app").and_then(Value::as_str) == Some("AetherVault")
                && matches!(
                    v.get("format").and_then(Value::as_str),
                    Some("aev-backup-v1") | Some("aev-backup-v2")
                )
        });
        if !valid {
            self.error = "That file isn't an AetherVault backup. Pick a .aevbackup file you saved from AetherVault.".into();
            return;
        }
        let exported = parsed
            .as_ref()
            .and_then(|v| v.get("exportedAt"))
            .and_then(|v| crate::import::time::parse_imported_time(Some(v)))
            .map_or_else(
                || "an unknown date".to_string(),
                crate::platform::time::short_date,
            );
        self.restore_pw_error.clear();
        self.restore_new_error.clear();
        self.restore_confirm_error.clear();
        self.focus_next = true;
        self.stage = Stage::Restore {
            backup: text,
            exported,
        };
    }

    fn restore_form(&mut self, ui: &mut Ui, th: &Theme, svc: &Arc<Service>) {
        let ctx = ui.ctx().clone();
        let busy = self.create_job.busy();
        // Only the small date label is cloned per frame; the
        // backup itself is cloned once, when Restore is pressed.
        let Stage::Restore { exported, .. } = &self.stage else {
            return;
        };
        let exported = exported.clone();
        dialogs::title_row(ui, th, Icon::Upload, "Restore From Backup", false);
        super::widgets::text(
            ui,
            &format!("Backup from {exported}"),
            sans(12.0, Weight::Regular),
            th.muted,
        );
        ui.add_space(space::M);
        let focus = std::mem::take(&mut self.focus_next);
        let mut reveal = self.restore_reveal;
        field::label(ui, th, "Backup Password");
        let o1 = Field::new("restore-bk-pw", &mut self.restore_pw)
            .size(layout::FIELD_H, 14.0)
            .hint("The password you set for this backup")
            .password(&mut reveal)
            .error(!self.restore_pw_error.is_empty())
            .enabled(!busy)
            .focus(focus)
            .show(ui, th);
        self.restore_reveal = reveal;
        if o1.changed {
            self.restore_pw_error.clear();
        }
        if !self.restore_pw_error.is_empty() {
            field::message(ui, th.danger, &self.restore_pw_error);
        }
        ui.add_space(space::M);
        field::label(ui, th, "Master Password for This Device");
        let o2 = Field::new("restore-new-pw", &mut self.restore_new)
            .size(layout::FIELD_H, 14.0)
            .hint("Minimum 8 characters")
            .masked(!self.restore_reveal)
            .error(!self.restore_new_error.is_empty())
            .enabled(!busy)
            .show(ui, th);
        if o2.changed {
            self.restore_new_error.clear();
        }
        if !self.restore_new.is_empty() {
            ui.add_space(space::XS);
            let s = self.strength.get(&self.restore_new, &[]);
            meter(ui, th, Some(&s), true);
        }
        if !self.restore_new_error.is_empty() {
            field::message(ui, th.danger, &self.restore_new_error);
        }
        ui.add_space(space::M);
        field::label(ui, th, "Confirm Master Password");
        let o3 = Field::new("restore-confirm-pw", &mut self.restore_confirm)
            .size(layout::FIELD_H, 14.0)
            .hint("Re-enter the master password")
            .masked(!self.restore_reveal)
            .error(!self.restore_confirm_error.is_empty())
            .enabled(!busy)
            .show(ui, th);
        if o3.changed {
            self.restore_confirm_error.clear();
        }
        Self::caps_hint(
            ui,
            th,
            o1.response.has_focus() || o2.response.has_focus() || o3.response.has_focus(),
        );
        if !self.restore_confirm_error.is_empty() {
            field::message(ui, th.danger, &self.restore_confirm_error);
        }
        if !self.error.is_empty() {
            field::message(ui, th.danger, &self.error);
        }
        ui.add_space(space::L);
        let mut back = false;
        let mut go = false;
        ui.horizontal(|ui| {
            let w = (ui.available_width() - space::S) / 2.0;
            back = Button::new("Back")
                .width(w)
                .size(layout::BTN_H, 0.0, layout::RADIUS_CTRL)
                .font(sans(13.0, Weight::SemiBold))
                .enabled(!busy)
                .show(ui, th)
                .clicked();
            ui.add_space(space::S);
            let can = !busy
                && !self.restore_pw.is_empty()
                && !self.restore_new.is_empty()
                && !self.restore_confirm.is_empty();
            go = Button::new(if busy {
                "Restoring..."
            } else {
                "Restore My Vault"
            })
            .primary()
            .width(w)
            .size(layout::BTN_H, 0.0, layout::RADIUS_CTRL)
            .font(sans(13.0, Weight::SemiBold))
            .enabled(can)
            .show(ui, th)
            .clicked()
                || (can && o3.submitted);
        });
        if back {
            for s in [
                &mut self.restore_pw,
                &mut self.restore_new,
                &mut self.restore_confirm,
            ] {
                wipe(s);
            }
            self.error.clear();
            self.stage = Stage::Setup;
            return;
        }
        if go {
            if self.restore_new != self.restore_confirm {
                self.restore_confirm_error =
                    "Those passwords don't match. Type the same password in both boxes.".into();
                return;
            }
            if let Some(p) = strength::master_password_problem(&self.restore_new, "Master password")
            {
                self.restore_new_error = p;
                return;
            }
            let svc = svc.clone();
            let (bpw, npw) = (
                Zeroizing::new(self.restore_pw.clone()),
                Zeroizing::new(self.restore_new.clone()),
            );
            let Stage::Restore { backup, .. } = &self.stage else {
                return;
            };
            let backup = backup.clone();
            self.create_job = Job::start(&ctx, move || {
                let raw = svc.import_backup(&backup, &bpw).map_err(|e| (e, 1))?;
                let payload = VaultPayload::from_json(&raw).to_json();
                svc.create(&npw, &payload)
                    .map(|k| (k, payload))
                    .map_err(|e| (e, 2))
            });
        }
    }

    fn recovery_card(
        &mut self,
        ui: &mut Ui,
        th: &Theme,
        svc: &Arc<Service>,
        notices: &mut Notices,
    ) {
        let Stage::RecoveryCard { key, .. } = &self.stage else {
            return;
        };
        let key = key.clone();
        dialogs::title_row(ui, th, Icon::KeyRound, "Save Your Recovery Key", false);
        super::widgets::para(
            ui,
            "Save it now · It opens your vault if you forget your master password",
            12.0,
            th.muted,
        );
        ui.add_space(space::M);
        let g = super::widgets::wrap_galley_anywhere(
            ui,
            &key,
            mono(15.0, Weight::Bold),
            th.accent,
            (ui.available_width() - 2.0 * space::M).max(80.0),
        );
        let (rect, _) = ui.allocate_exact_size(
            Vec2::new(
                ui.available_width(),
                (g.size().y + 2.0 * space::M).max(2.0 * space::XXL),
            ),
            Sense::hover(),
        );
        neu::surface(
            ui.painter(),
            th,
            rect,
            layout::RADIUS_CTRL,
            Depth::Inset,
            th.bg,
        );
        ui.painter()
            .galley(rect.center() - g.size() / 2.0, g, th.accent);
        ui.add_space(space::S);
        let copied = self
            .copied_at
            .is_some_and(|t| t.elapsed() < Duration::from_millis(1500));
        ui.horizontal(|ui| {
            let w = (ui.available_width() - space::S) / 2.0;
            if Button::new(if copied { "Copied" } else { "Copy Key" })
                .icon(if copied { Icon::Check } else { Icon::Copy })
                .width(w)
                .size(layout::BTN_H_S, 0.0, layout::RADIUS_CTRL)
                .show(ui, th)
                .clicked()
            {
                match svc.copy_persistent(&key) {
                    Ok(()) => {
                        self.copied_at = Some(Instant::now());
                        // Persistent copy replaces any clearable
                        // one: its countdown pill must not linger
                        // (or its Clear wipe this key).
                        notices.clear_pill();
                    }
                    Err(e) => notices.toast(e),
                }
                ui.ctx().request_repaint_after(Duration::from_millis(1600));
            }
            ui.add_space(space::S);
            if Button::new("Save as .txt")
                .icon(Icon::Download)
                .width(w)
                .size(layout::BTN_H_S, 0.0, layout::RADIUS_CTRL)
                .show(ui, th)
                .clicked()
            {
                save_recovery_file(&key, "Created", notices);
            }
        });
        ui.add_space(space::XS);
        super::widgets::para(ui, "The copied key stays in your Windows clipboard history (Win+V) until you copy something else, so it can't disappear before you've saved it.", 11.0, th.muted);
        ui.add_space(space::S);
        ui.horizontal_top(|ui| {
            // Icon column + gap + text measured to the remaining
            // width: the paragraph never claims the full row.
            let text_w =
                (ui.available_width() - layout::ICON_COL - space::XS).max(80.0);
            let g = super::widgets::wrap_galley(
                ui,
                "Your vault works fully offline. There is no company server and no way to reset a forgotten password. If you lose both your master password and this recovery key, nobody can get your passwords back.",
                sans(12.0, Weight::Regular),
                th.muted,
                text_w,
            );
            let (col, _) =
                ui.allocate_exact_size(Vec2::new(layout::ICON_COL, g.size().y), Sense::hover());
            icons::paint(
                ui.painter(),
                Rect::from_center_size(
                    Pos2::new(col.center().x, col.top() + layout::ICON / 2.0),
                    Vec2::splat(layout::ICON),
                ),
                Icon::ShieldAlert,
                th.warning,
                false,
                th.bg,
            );
            ui.add_space(space::XS);
            let (trect, _) =
                ui.allocate_exact_size(Vec2::new(text_w, g.size().y), Sense::hover());
            ui.painter().galley(trect.min, g, th.muted);
        });
        ui.add_space(space::S);
        let mut confirmed = self.saved_confirmed;
        switch_row(
            ui,
            th,
            &mut confirmed,
            "I have saved my recovery key safely",
            None,
            true,
        );
        self.saved_confirmed = confirmed;
        ui.add_space(space::M);
        if Button::new("Open My Vault")
            .icon(Icon::ArrowRight)
            .icon_after()
            .primary()
            .width(ui.available_width())
            .size(layout::BTN_H, 0.0, layout::RADIUS_CTRL)
            .font(sans(14.0, Weight::SemiBold))
            .enabled(self.saved_confirmed)
            .show(ui, th)
            .clicked()
        {
            if let Stage::RecoveryCard { payload, .. } =
                std::mem::replace(&mut self.stage, Stage::Unlock)
            {
                // Saved-it confirmed (the button is disabled
                // until then): release the hold before opening,
                // so the vault screen does not re-present the
                // key as an unacknowledged rotated one.
                acknowledge_created_recovery_key();
                self.saved_confirmed = false;
                self.pending_open = Some(payload);
            }
        }
    }
}

/// Write the recovery-key text file wherever the user chooses.
pub fn save_recovery_file(key: &str, when: &str, notices: &mut Notices) {
    use crate::platform::files;
    let path = match files::save_outcome(
        "Save recovery key",
        &files::Filter {
            name: "Text file",
            extensions: &["txt"],
        },
        "aethervault-recovery-key.txt",
    ) {
        files::SaveOutcome::Picked(path) => path,
        files::SaveOutcome::Cancelled => return,
        files::SaveOutcome::Refused => {
            notices.toast(files::SAVE_REFUSED_MESSAGE);
            return;
        }
    };
    let text = Zeroizing::new(format!(
        "AetherVault Emergency Recovery Key\n===================================\n\nKeep this key somewhere safe and offline. Printed on paper is a good choice.\nIt replaces any older recovery key for this vault.\n\nRecovery Key: {key}\n{when}: {}",
        crate::vault::backup::iso8601_utc(crate::vault::now_unix())
    ));
    if files::write_atomic_verified(&path, text.as_bytes()).is_err() {
        notices.toast(
            "Couldn't save that file. Try again, or copy the key and paste it somewhere safe.",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{LockScreen, Stage};
    use zeroize::Zeroizing;

    #[test]
    fn recovery_card_stage_holds_the_unacknowledged_key() {
        // The create-flow card gets the rotated key's treatment:
        // parked in the hold (quit refused, re-presented after a
        // lock). It no longer suppresses auto-lock: if the idle
        // clock fires while the card is up, the card is locked
        // out (payload wiped, unlock prompt instead) and the
        // hold carries the key to the next unlock. The hold
        // itself is a process global other tests use, so this
        // pins the stage predicate + wiring, not the global's
        // contents.
        let card = Stage::RecoveryCard {
            key: Zeroizing::new("AEV-TEST".to_string()),
            payload: serde_json::json!({}),
        };
        assert!(!card.locked_out(true), "live session: card stays");
        assert!(card.locked_out(false), "auto-locked: card comes down");
        assert!(!Stage::Unlock.locked_out(false));
        assert!(!Stage::Setup.locked_out(false));
        let src = include_str!("lock.rs");
        assert!(src.contains("park_created_recovery_key(&key)"));
        assert!(src.contains("acknowledge_created_recovery_key()"));
        // No per-frame activity note may creep back: that was
        // the indefinite auto-lock suppression.
        assert!(!src.contains(concat!("autolock::note", "_activity")));
    }

    #[test]
    fn attempts_warning_counts_down_to_the_lockout() {
        assert_eq!(LockScreen::attempts_warning(0), None);
        assert_eq!(
            LockScreen::attempts_warning(1).as_deref(),
            Some("1 failed attempt — 4 left before a lockout.")
        );
        assert_eq!(
            LockScreen::attempts_warning(4).as_deref(),
            Some("4 failed attempts — 1 left before a lockout.")
        );
        // At the limit the lockout itself (countdown + error) is
        // the message, so no warning line.
        assert_eq!(LockScreen::attempts_warning(5), None);
        assert_eq!(LockScreen::attempts_warning(9), None);
    }

    #[test]
    fn lockout_message_counts_down_in_minutes_and_seconds() {
        assert_eq!(
            LockScreen::lockout_message(90),
            "Too many wrong tries, so password unlock is paused for 1m 30s. Your recovery key still works."
        );
        assert_eq!(
            LockScreen::lockout_message(45),
            "Too many wrong tries, so password unlock is paused for 45s. Your recovery key still works."
        );
        assert_eq!(
            LockScreen::lockout_message(60),
            "Too many wrong tries, so password unlock is paused for 1m 0s. Your recovery key still works."
        );
    }
}

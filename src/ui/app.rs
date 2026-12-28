//! The app shell: window chrome, lock screen ↔ vault, theme and zoom,
//! the tray, the protected copy path, and activity for auto-lock.

use std::sync::Arc;
use std::time::Instant;

use eframe::egui::{self, Context, OutputCommand, UiBuilder, ViewportCommand};

use super::lock::{LockOutcome, LockScreen};
use super::notices::{Notices, ToastAction};
use super::prefs::Prefs;
use super::style::Theme;
use super::update_ui::{UpdateEvent, UpdateUi};
use super::vault::{Vault, VaultEvent};
use crate::platform::tray::{Tray, TrayEvents};
use crate::service::Service;

/// Window geometry, on the 4 pt grid. The shell itself adds no
/// inset: titlebar on top, body flush below it, and the panes
/// inside the body own the shared pane padding/gaps (vault
/// layout), with the compact credit strip aligned to those pane
/// edges. Notices inset by the same pane margin (see notices).
/// Target logical size (egui points) at any zoom: the OS
/// window grows with the saved zoom so the layout the user
/// picked zoom for is the layout they get — at the fresh
/// 125 % default the sidebar still opens full and airy
/// instead of folding to a rail. Capped so the window fits
/// a 1080p screen; past the cap the responsive stages take
/// over.
const WINDOW_W: f32 = 1180.0;
const WINDOW_H: f32 = 900.0;
const WINDOW_MAX_W: f32 = 1500.0;
const WINDOW_MAX_H: f32 = 1060.0;
const WINDOW_MIN_W: f32 = 920.0;
const WINDOW_MIN_H: f32 = 620.0;

/// Inner size that keeps `content` (logical points at the
/// old zoom) the same logical size at `zoom`, clamped to the
/// window's opening bounds so a zoom-in on a small screen
/// cannot push the window past them.
fn zoomed_inner_size(content: egui::Vec2, zoom: f64) -> egui::Vec2 {
    egui::vec2(
        (content.x * zoom as f32).clamp(WINDOW_MIN_W, WINDOW_MAX_W),
        (content.y * zoom as f32).clamp(WINDOW_MIN_H, WINDOW_MAX_H),
    )
}

enum Screen {
    Lock(Box<LockScreen>),
    Vault(Box<Vault>),
}

/// Decides whether a frame's input counts as user activity
/// for auto-lock. Three guards, each closing a real hole:
///
/// * Only a shown window counts. While the window is hidden
///   to the tray, minimised or occluded, eframe runs no egui
///   pass and `App::logic` sees the LAST SHOWN frame's input
///   (eframe documents this) — counting it there re-noted
///   the same stale mouse/key events on every periodic
///   repaint, so the idle deadline never arrived and
///   auto-lock never fired in the tray.
/// * Each input frame counts at most once, keyed by its
///   egui input time: a replay of the same frame (logic-only
///   ticks while hidden) is not new activity, even when the
///   first sighting fell inside the throttle window below.
/// * Notes are throttled to one per 5 s; the idle timeout
///   is minutes, so finer notes buy nothing.
struct ActivityTracker {
    last_noted: Instant,
    last_seen_input_time_bits: Option<u64>,
}

impl ActivityTracker {
    fn new(now: Instant) -> Self {
        Self {
            last_noted: now,
            last_seen_input_time_bits: None,
        }
    }

    /// True when the caller should note activity now.
    fn observe(&mut self, active: bool, shown: bool, input_time: f64, now: Instant) -> bool {
        if !active || !shown {
            // Not marked seen: the same input arriving once
            // the window is shown again is real activity.
            return false;
        }
        let bits = input_time.to_bits();
        if self.last_seen_input_time_bits == Some(bits) {
            return false;
        }
        self.last_seen_input_time_bits = Some(bits);
        if now.duration_since(self.last_noted).as_secs() >= 5 {
            self.last_noted = now;
            true
        } else {
            false
        }
    }
}

pub struct AetherApp {
    svc: Arc<Service>,
    prefs: Prefs,
    theme: Theme,
    theme_key: (String, bool),
    zoom: f64,
    screen: Screen,
    notices: Notices,
    /// A toast action clicked after the vault painted (notices
    /// paint last, over modals); handed to the vault next frame.
    pending_toast_action: Option<ToastAction>,
    tray: Tray,
    hidden: bool,
    activity: ActivityTracker,
    started: Instant,
    first_frame_logged: bool,
    update: UpdateUi,
    /// Rollback / interrupted-swap notice from before this
    /// window existed, shown once on the first frame.
    update_notice: Option<String>,
    /// Vault-migration notice (managed install), shown once.
    data_notice: Option<String>,
    /// The update is installed and the new copy is reopening:
    /// closing now is the plan, not a quit to second-guess.
    update_quitting: bool,
}

impl AetherApp {
    pub fn new(cc: &eframe::CreationContext<'_>, svc: Arc<Service>, started: Instant) -> Self {
        let ctx = cc.egui_ctx.clone();
        super::fonts::install(&ctx);
        let prefs = Prefs::load();
        let theme = Theme::new(&prefs.palette, prefs.dark);
        theme.install(&ctx);
        super::depth::TextDepth::install(&ctx, &theme);
        ctx.set_zoom_factor(prefs.zoom as f32);
        // Zoom belongs to Settings (80–150 %): egui's keyboard
        // zoom would bypass that clamp and desync the slider.
        // Quit shortcuts likewise bypass the recovery-key hold.
        ctx.options_mut(|o| {
            o.zoom_with_keyboard = false;
            o.quit_shortcuts.clear();
        });
        let events = Arc::new(TrayEvents::default());
        let wake_ctx = ctx.clone();
        let tray = Tray::new(events, move || wake_ctx.request_repaint());
        let wake_ctx = ctx.clone();
        crate::autolock::spawn_watchdog(svc.clone(), move || wake_ctx.request_repaint());
        // Check-only on startup, and only if the user left it
        // on: a newer release shows as a banner, installing
        // always needs a click in the notes dialog.
        let mut update = UpdateUi::default();
        if prefs.update_check {
            update.start_check(&ctx, false);
        }
        Self {
            screen: Screen::Lock(Box::new(LockScreen::new(&ctx, &svc))),
            theme_key: (prefs.palette.clone(), prefs.dark),
            zoom: prefs.zoom,
            svc,
            prefs,
            theme,
            notices: Notices::default(),
            pending_toast_action: None,
            tray,
            hidden: false,
            activity: ActivityTracker::new(Instant::now()),
            started,
            first_frame_logged: false,
            update,
            update_notice: crate::update::take_update_notice(),
            data_notice: crate::install::take_data_notice(),
            update_quitting: false,
        }
    }

    fn show_lock_screen(&mut self, ctx: &Context) {
        if let Screen::Vault(v) = &mut self.screen {
            v.wipe();
        }
        // Lock clears the toast too, not only the pill: an Undo
        // or save-failure notice belongs to the unlocked session.
        self.notices.clear_all();
        self.pending_toast_action = None;
        super::menu::close(ctx);
        super::widgets::select::close_all(ctx);
        // egui keeps per-field undo snapshots of typed secrets;
        // wiping our buffers is not enough (Ctrl+Z on the lock
        // screen would restore the master password).
        super::widgets::field::clear_all_undoers(ctx);
        self.screen = Screen::Lock(Box::new(LockScreen::new(ctx, &self.svc)));
    }

    fn lock(&mut self, ctx: &Context) {
        self.svc.lock();
        crate::log::line("vault locked");
        self.show_lock_screen(ctx);
    }

    fn hide_to_tray(&mut self, ctx: &Context) {
        match self.tray.show() {
            Ok(()) => {
                self.hidden = true;
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            }
            Err(_) => ctx.send_viewport_cmd(ViewportCommand::Minimized(true)),
        }
    }

    fn restore(&mut self, ctx: &Context) {
        self.hidden = false;
        self.tray.hide();
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    fn quit(&mut self, ctx: &Context) {
        // The only copy of a rotated recovery key is held in
        // memory until acknowledged; exiting would destroy it
        // (the old key is already invalid). Refuse and show it.
        // Locking is fine — the hold survives and re-presents
        // on the next unlock — but quitting is not.
        if crate::autolock::recovery_key_held() {
            self.restore(ctx);
            self.notices.toast(
                "Save your new recovery key first — it's the only copy, and closing now would lose it.",
            );
            return;
        }
        if self.update.installing() {
            self.restore(ctx);
            self.notices.toast(if self.update.swapping() {
                "An update is being installed. Wait for it to finish."
            } else {
                "An update is being installed. Wait for it to finish, or cancel it first."
            });
            return;
        }
        self.svc.lock();
        crate::log::line("app quitting");
        self.tray.hide();
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    /// Why installing must wait right now, or None when safe.
    /// On the lock screen install always waits: setup, restore
    /// and unlock forms there may hold typed work that quitting
    /// for the swap would wipe, and the shell cannot tell a
    /// plain unlock prompt from a half-filled setup form.
    fn update_block_reason(&self) -> Option<&'static str> {
        if matches!(self.screen, Screen::Lock(_)) && !self.update.installing() {
            return Some("Unlock your vault first, then install the update. Nothing was changed.");
        }
        let (locked, unsaved) = match &self.screen {
            Screen::Lock(_) => (true, false),
            Screen::Vault(v) => (false, v.has_unsaved_work()),
        };
        crate::update::install_block_reason(locked, unsaved, crate::autolock::recovery_key_held())
    }

    fn handle_update_event(&mut self, ctx: &Context, event: UpdateEvent) {
        match event {
            UpdateEvent::Dismissed(version) => {
                self.prefs.update_dismissed = version;
                self.prefs.save();
            }
            UpdateEvent::InstallRequested => {
                if let Some(reason) = self.update_block_reason() {
                    self.notices.toast(reason);
                    return;
                }
                // Preflight + recheck first, vault still open:
                // a blocked or changed release never locks the
                // user out for nothing.
                self.update.begin_install(ctx);
            }
            UpdateEvent::InstallReady => {
                if let Some(reason) = self.update_block_reason() {
                    self.update.abort_install();
                    self.notices.toast(reason);
                    return;
                }
                // Lock before downloading: the vault stays locked
                // through the swap and the reopen, and nothing
                // unlocked is in memory while files move.
                if matches!(self.screen, Screen::Vault(_)) {
                    self.lock(ctx);
                }
                self.update.start_install(ctx);
            }
            UpdateEvent::Notice(message) => {
                self.notices.toast(message);
            }
            UpdateEvent::Installed(exe) => {
                crate::log::line("update installed; reopening");
                self.svc.lock();
                crate::vault::clipboard::clear_tracked_secret_final();
                self.tray.hide();
                match crate::update::relaunch_updated(&exe) {
                    Ok(()) => {
                        self.update_quitting = true;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }
                    Err(e) => {
                        // Installed but not reopened: leave the
                        // busy states so quitting works again,
                        // and say plainly what to do.
                        crate::log::line(&format!("update reopen failed: {e}"));
                        self.update_quitting = false;
                        self.update.relaunch_failed();
                    }
                }
            }
        }
    }

    fn apply_look(&mut self, ctx: &Context) {
        let key = (self.prefs.palette.clone(), self.prefs.dark);
        if key != self.theme_key {
            self.theme = Theme::new(&key.0, key.1);
            self.theme.install(ctx);
            super::depth::TextDepth::retheme(ctx, &self.theme);
            self.theme_key = key;
        }
        if (self.prefs.zoom - self.zoom).abs() > f64::EPSILON {
            // Resize with the zoom so the layout keeps the
            // logical size it had: content points times the
            // new zoom is the new inner size, clamped to the
            // same bounds the window opens within. A maximized
            // or fullscreen window is left alone.
            let content = ctx.content_rect().size();
            let maximized = ctx.input(|i| {
                let v = i.viewport();
                v.maximized.unwrap_or(false) || v.fullscreen.unwrap_or(false)
            });
            self.zoom = self.prefs.zoom;
            ctx.set_zoom_factor(self.zoom as f32);
            if !maximized {
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(zoomed_inner_size(
                    content, self.zoom,
                )));
            }
        }
    }

    /// Text copied from a field (Ctrl+C / Ctrl+X / the context menu)
    /// always goes through the protected, auto-clearing copy —
    /// never the plain clipboard, which would land in Windows
    /// clipboard history and cloud sync. That holds on the lock
    /// screen too: every field there is a secret (master password,
    /// recovery key, setup/restore passwords), and a revealed one
    /// must not leak by an incidental Ctrl+C. Masked fields offer
    /// no copy at all (the menu hides it; egui copies nothing from
    /// a password field). The deliberate recovery-key copy keeps
    /// its separate persistent path.
    fn route_copies(&mut self, ctx: &Context) {
        let mut texts: Vec<String> = Vec::new();
        ctx.output_mut(|o| {
            o.commands.retain(|c| match c {
                OutputCommand::CopyText(t) => {
                    texts.push(t.clone());
                    false
                }
                _ => true,
            })
        });
        if let Some(t) = super::menu::take_copy(ctx) {
            texts.push(t);
        }
        // One copy per frame is all a user can make; if several
        // commands somehow queued, the last one wins.
        let Some(text) = texts.pop() else {
            return;
        };
        if text.is_empty() {
            return;
        }
        match &self.screen {
            Screen::Vault(v) => {
                v.copy_value(&self.svc, &mut self.notices, &text, "Selection");
            }
            Screen::Lock(_) => {
                // Locked: no session, so no settings TTL — the
                // 20 s default. Straight to the clipboard module,
                // since the service copy is session-gated.
                let ttl = crate::service::clamp_ttl(0);
                match crate::vault::clipboard::copy_secret(
                    &text,
                    std::time::Duration::from_secs(ttl),
                ) {
                    Ok(()) => self.notices.copied("Selection", ttl),
                    Err(_) => self.notices.toast("Couldn't copy that. Try again."),
                }
            }
        }
    }
}

impl eframe::App for AetherApp {
    fn logic(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        // Overlay dismissal eats its press before any widget
        // under the menu/dropdown can act on it.
        super::menu::dismiss_on_outside_press(ctx);
        super::widgets::select::dismiss_on_outside_press(ctx);
        let events = self.tray.events().clone();
        if TrayEvents::take(&events.lock) && matches!(self.screen, Screen::Vault(_)) {
            self.lock(ctx);
        }
        if TrayEvents::take(&events.show) {
            self.restore(ctx);
        }
        if TrayEvents::take(&events.quit) {
            self.quit(ctx);
        }
        // The watchdog (or the tray) locked the session underneath us.
        if matches!(self.screen, Screen::Vault(_)) && !self.svc.is_unlocked() {
            self.show_lock_screen(ctx);
        }
        // A second launch showed the window: the tray icon goes.
        if self.hidden && ctx.input(|i| i.viewport().visible() == Some(true)) {
            self.hidden = false;
            self.tray.hide();
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.update_quitting {
                self.svc.lock();
            } else if self.update.installing() {
                // Same refusal as quit(): the swap must not be
                // interrupted halfway.
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                self.restore(ctx);
                self.notices.toast(if self.update.swapping() {
                    "An update is being installed. Wait for it to finish."
                } else {
                    "An update is being installed. Wait for it to finish, or cancel it first."
                });
            } else if crate::autolock::recovery_key_held() {
                // Same refusal as quit(): the held key is the
                // only copy and lives only in memory.
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                self.restore(ctx);
                self.notices.toast(
                    "Save your new recovery key first — it's the only copy, and closing now would lose it.",
                );
            } else {
                self.svc.lock();
            }
        }
        if let Some(event) = self.update.poll() {
            self.handle_update_event(ctx, event);
        }
        // 24h periodic / 1h retry while the app stays open.
        // This periodic repaint is also what kept ticking
        // `logic` while hidden — which is why activity is
        // NOT noted here: in a logic-only tick the input is
        // the last shown frame's, stale (see ActivityTracker).
        // Activity is noted in `ui`, on a real shown pass.
        let checks_enabled = self.prefs.update_check;
        self.update.maybe_periodic(ctx, checks_enabled);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // User activity for auto-lock, noted only on a real
        // shown pass: `ui` does not run while the window is
        // minimised/occluded, and the shown check covers a
        // pass that somehow runs while hidden to the tray.
        // Never note this in `logic` — there the input can be
        // the last shown frame's, replayed by every periodic
        // repaint while hidden (see ActivityTracker).
        let hidden = self.hidden;
        let (active, shown, input_time) = ctx.input(|i| {
            (
                !i.events.is_empty() || i.pointer.delta() != egui::Vec2::ZERO,
                !hidden && i.viewport().visible() != Some(false),
                i.time,
            )
        });
        if self
            .activity
            .observe(active, shown, input_time, Instant::now())
        {
            crate::autolock::note_activity();
        }
        self.apply_look(&ctx);
        let th = self.theme;
        let full = ui.max_rect();
        ui.painter().rect_filled(full, 0.0, th.bg);

        let bar =
            egui::Rect::from_min_size(full.min, egui::vec2(full.width(), super::titlebar::HEIGHT));
        let close = ui
            .scope_builder(UiBuilder::new().max_rect(bar), |ui| {
                super::titlebar::show(ui, &th)
            })
            .inner;
        if close {
            self.quit(&ctx);
        }
        let body = egui::Rect::from_min_max(egui::pos2(full.left(), bar.bottom()), full.max);
        let toast_action = self.pending_toast_action.take();
        match &mut self.screen {
            Screen::Lock(lock) => {
                let outcome = ui
                    .scope_builder(UiBuilder::new().max_rect(body), |ui| {
                        lock.show(ui, &th, &self.svc, &mut self.notices)
                    })
                    .inner;
                match outcome {
                    LockOutcome::Unlocked(unlocked, via_recovery) => {
                        // The vault opened under this version: if
                        // it was just installed by an update, that
                        // confirms it and the previous exe kept
                        // for rollback can go. Never on first
                        // frame — rendering proves nothing about
                        // opening the vault.
                        crate::update::confirm_update_started();
                        // A long-locked app checks again on use
                        // when the last check is stale.
                        let checks_enabled = self.prefs.update_check;
                        self.update.maybe_periodic(&ctx, checks_enabled);
                        // The typed master password / recovery key
                        // must not survive in field undo history.
                        super::widgets::field::clear_all_undoers(&ctx);
                        let vault = Vault::new(&unlocked.payload, via_recovery, &self.svc);
                        if crate::autolock::recovery_key_held() {
                            self.notices.toast(
                                "Your new recovery key still needs saving — it's shown now. Save it before closing.",
                            );
                        } else if let Some(note) = unlocked.notice {
                            self.notices.toast(note);
                        }
                        self.screen = Screen::Vault(Box::new(vault));
                    }
                    LockOutcome::ToggleTheme => {
                        self.prefs.dark = !self.prefs.dark;
                        self.prefs.save();
                    }
                    LockOutcome::None => {}
                }
            }
            Screen::Vault(vault) => {
                // A bug on one screen must not take the open vault (or
                // an unsaved editor) down with it: the panic is logged by
                // the hook, the frame is dropped, and the state carries on.
                let shown = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    ui.scope_builder(UiBuilder::new().max_rect(body), |ui| {
                        vault.show(
                            ui,
                            &th,
                            &self.svc,
                            &mut self.notices,
                            &mut self.prefs,
                            toast_action,
                            self.update.status(),
                        )
                    })
                    .inner
                }));
                let event = shown.unwrap_or_else(|_| {
                    self.notices.toast("Something went wrong on this screen. Your vault and anything you were editing are unchanged.");
                    None
                });
                match event {
                    Some(VaultEvent::Lock) => self.lock(&ctx),
                    Some(VaultEvent::HideToTray) => self.hide_to_tray(&ctx),
                    Some(VaultEvent::Erased) => {
                        self.show_lock_screen(&ctx);
                        self.notices
                            .toast("Your vault on this computer was erased.");
                    }
                    Some(VaultEvent::CheckUpdates) => {
                        self.update.start_check(&ctx, true);
                    }
                    Some(VaultEvent::OpenUpdate) => {
                        self.update.open_dialog();
                    }
                    Some(VaultEvent::ToggleUpdateCheck(on)) => {
                        self.prefs.update_check = on;
                        self.prefs.save();
                        if on {
                            self.update.start_check(&ctx, false);
                        }
                    }
                    None => {}
                }
            }
        }
        super::menu::show(&ctx, &th);
        super::titlebar::resize_edges(ui);
        self.route_copies(&ctx);
        let dismissed = self.prefs.update_dismissed.clone();
        let checks_enabled = self.prefs.update_check;
        // No banner over the lock/setup screen, a menu, or a
        // dropdown; it waits for a quiet vault screen.
        let banner_allowed = matches!(self.screen, Screen::Vault(_))
            && !super::menu::is_open(&ctx)
            && !super::widgets::select::any_open(&ctx);
        if let Some(event) =
            self.update
                .banner(&ctx, &th, &dismissed, checks_enabled, banner_allowed)
        {
            self.handle_update_event(&ctx, event);
        }
        // A non-urgent update dialog queues behind a vault
        // modal instead of stacking over it.
        let queued = matches!(self.screen, Screen::Vault(_))
            && ctx.memory(|m| m.top_modal_layer().is_some())
            && !self.update.dialog_shown_last_frame(&ctx);
        let block_reason = self.update_block_reason();
        if let Some(event) = self.update.dialog(&ctx, &th, block_reason, queued) {
            self.handle_update_event(&ctx, event);
        }
        // Notices paint after the vault and the update dialog:
        // a sticky failure toast stays visible over a modal, and
        // ordinary toasts/pill are suppressed by this frame's
        // modal state, not last frame's. A clicked toast action
        // is handed to the vault on the next frame.
        let (toast_action, pill_cleared) = self.notices.show(&ctx, &th);
        if matches!(self.screen, Screen::Vault(_)) {
            self.pending_toast_action = toast_action;
        }
        if pill_cleared {
            // Tracked sweep only: the pill stands for a clearable
            // copy, and Clear must not wipe whatever replaced it
            // (a persistent recovery-key copy, foreign content).
            // The pill also shows for lock-screen copies, where
            // the session-gated clear would do nothing.
            if matches!(self.screen, Screen::Vault(_)) {
                self.svc.clear_tracked_clipboard();
            } else {
                crate::vault::clipboard::clear_tracked_secret();
            }
            self.notices.clear_pill();
        }
        if let Some(notice) = crate::install::take_data_notice() {
            self.notices.sticky(notice, None);
        }
        if !self.first_frame_logged {
            self.first_frame_logged = true;
            // The new exe reached the UI: it starts, so it is
            // never rolled back for being closed while locked.
            crate::update::mark_update_started();
            if let Some(notice) = self.update_notice.take() {
                self.notices.toast(notice);
            }
            if let Some(notice) = self.data_notice.take() {
                // Sticky, not a 7.5 s toast: a migration or
                // two-vaults warning names folders the user
                // may need to act on, and must still be on
                // screen whenever they next look.
                self.notices.sticky(notice, None);
            }
            crate::log::line(&format!(
                "startup: first frame after {} ms",
                self.started.elapsed().as_millis()
            ));
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        self.theme.bg.to_normalized_gamma_f32()
    }
}

/// Swap watcher launch parsed from raw arguments, or None for
/// an ordinary launch. Raw OsString arguments throughout:
/// `std::env::args()` panics on a non-Unicode argument, and a
/// lossy exe path would point the watcher at the wrong file.
/// Only the marker and pid are compared/parsed lossily; the
/// exe path is kept exactly as passed.
fn swap_watcher_launch(args: &[std::ffi::OsString]) -> Option<Option<(u32, std::path::PathBuf)>> {
    let pos = args
        .iter()
        .position(|a| a.to_string_lossy() == crate::update::WATCH_ARG)?;
    Some(match (args.get(pos + 1), args.get(pos + 2)) {
        (Some(pid), Some(exe)) => pid
            .to_string_lossy()
            .parse::<u32>()
            .ok()
            .map(|pid| (pid, std::path::PathBuf::from(exe))),
        _ => None,
    })
}

/// Start the app. Returns when the window closes.
pub fn run(started: Instant) {
    // Swap watcher copy: no window, no instance claim, just
    // restore-and-reopen if the parent died mid-swap.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(watch) = swap_watcher_launch(&args) {
        if let Some((pid, exe)) = watch {
            crate::update::run_swap_watcher(pid, &exe);
        }
        return;
    }
    crate::log::install_panic_hook();
    crate::log::line(concat!(
        "app starting (AetherVault ",
        env!("CARGO_PKG_VERSION"),
        ")"
    ));
    // The copy an update just installed spawns while the old
    // copy is still closing: wait for the single-instance claim
    // to free instead of poking a dying window. Bounded, then
    // the normal already-running path.
    let updated_launch = std::env::args_os()
        .skip(1)
        .any(|a| a.to_string_lossy() == crate::update::UPDATED_ARG);
    let mut claimed = false;
    if updated_launch {
        for _ in 0..50 {
            if crate::platform::instance::try_acquire() {
                claimed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    if !claimed && !crate::platform::instance::acquire(super::WINDOW_TITLE) {
        crate::log::line("second instance: focused the running window and exited");
        return;
    }
    // A crash mid-swap can leave no exe, only the marked .old
    // copy. If that copy is what got launched, restore it to the
    // exe name and reopen from there. A .failed copy (the new
    // exe a rollback set aside) is never run as the app either:
    // reopen the real exe beside it, or exit.
    if let Ok(running) = std::env::current_exe() {
        let name = running
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = name
            .strip_suffix(".old")
            .or_else(|| name.strip_suffix(".failed"))
            .or_else(|| {
                // .failed2, .failed3, ... from repeated rollbacks.
                let (base, digits) = name.rsplit_once(".failed")?;
                (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(base)
            });
        if let Some(exe_name) = stem {
            let exe = running.with_file_name(exe_name);
            if crate::update::recover_interrupted_swap(&exe) {
                crate::log::line("update swap was interrupted; restored the previous version");
                if crate::update::relaunch_updated(&exe).is_ok() {
                    return;
                }
            }
            if exe.exists() && crate::update::relaunch_updated(&exe).is_ok() {
                crate::log::line("launched a set-aside update copy; reopened the real app");
                return;
            }
            crate::log::line(
                "launched a set-aside update copy with no real app beside it; exiting",
            );
            return;
        }
    }
    // With the claim held, count this start against a pending
    // update: a new exe whose launches keep dying without a
    // clean exit rolls back to the previous one after a few
    // failed starts. A second launch
    // beside a running copy never reaches here, so it can never
    // trigger a rollback under it.
    if let Ok(exe) = std::env::current_exe() {
        if crate::update::update_launch_attempt(&exe) {
            crate::log::line("update did not start; rolled back to the previous version");
            match crate::update::relaunch_updated(&exe) {
                Ok(()) => return,
                Err(e) => {
                    crate::log::line(&format!(
                        "rollback reopen failed ({e}); starting this copy instead"
                    ));
                }
            }
        }
    }
    // With the single-instance guard held for this folder, no
    // write can be in flight, so any stranded write_atomic temp
    // (plaintext CSV / recovery sheet after a crash) is safe to
    // sweep from the app folder and the usual export folders.
    // Managed (WinGet/Program Files) copies keep data in
    // %LOCALAPPDATA%\AetherVault: copy a beside-exe vault
    // there first (originals kept), now that the instance
    // claim means no other copy is writing. The claim above
    // covers only the data folder, so claim the exe folder
    // too whenever a beside-exe vault exists: a portable
    // twin running on that vault must stop this copy before
    // migration copies a moving target, and must not start
    // on the stale original while this copy runs on the
    // migrated one.
    let exe_dir = crate::vault::exe_dir();
    if !crate::install::same_dir(&exe_dir, &crate::vault::data_dir())
        && crate::install::vault_present(&exe_dir)
        && !crate::platform::instance::claim_dir(&exe_dir)
    {
        crate::platform::instance::poke_dir(&exe_dir);
        crate::log::line("second instance: the beside-app vault is open in another copy; exiting");
        return;
    }
    crate::install::prepare_data_dir();
    // Migration failure pins this run beside the exe. Claim
    // that final folder before opening anything: without it
    // a portable twin in the exe folder and this copy would
    // both open the same beside-exe vault, because the
    // first claim was keyed to the data folder.
    if !crate::platform::instance::try_acquire() {
        crate::platform::instance::poke_dir(&crate::vault::data_dir());
        crate::log::line("second instance: the vault folder is open in another copy; exiting");
        return;
    }
    let mut swept = crate::platform::files::sweep_stale_temps_on_startup(&crate::vault::data_dir());
    if crate::vault::data_dir() != crate::vault::exe_dir() {
        swept += crate::platform::files::sweep_stale_temps_on_startup(&crate::vault::exe_dir());
    }
    if swept > 0 {
        crate::log::line(&format!(
            "startup: swept {swept} stranded export temp file(s)"
        ));
    }
    let svc = Arc::new(Service::new(crate::vault::vault_path()));
    let zoom = Prefs::load().zoom as f32;
    let inner = [
        (WINDOW_W * zoom).min(WINDOW_MAX_W),
        (WINDOW_H * zoom).min(WINDOW_MAX_H),
    ];
    let (rgba, w, h) = crate::platform::icon_rgba();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(super::WINDOW_TITLE)
            .with_inner_size(inner)
            .with_min_inner_size([WINDOW_MIN_W, WINDOW_MIN_H])
            .with_decorations(false)
            .with_icon(egui::IconData {
                rgba,
                width: w,
                height: h,
            }),
        centered: true,
        ..Default::default()
    };
    let svc_for_exit = svc.clone();
    // A panic anywhere in the frame loop must not skip the final
    // lock and clipboard sweep below.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eframe::run_native(
            super::WINDOW_TITLE,
            options,
            Box::new(move |cc| Ok(Box::new(AetherApp::new(cc, svc, started)))),
        )
    }));
    // Closing the window exits: sweep the tracked clipboard secret
    // (never a persistent copy) and drop the session. The final
    // sweep retries synchronously: a background retry would be
    // killed by process exit before it could clear anything.
    svc_for_exit.lock();
    crate::vault::clipboard::clear_tracked_secret_final();
    match result {
        Ok(Ok(())) => {
            // Clean exit after reaching the UI: a pending update
            // opened locked and closed is not a failed start.
            // A panic or run failure below leaves the journal
            // "started-running" so the next launch counts it.
            crate::update::mark_update_clean_exit();
        }
        Ok(Err(e)) => crate::log::line(&format!("app failed to run: {e}")),
        Err(_) => crate::log::line("app stopped after an unexpected error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn stale_input_replayed_while_hidden_never_counts_as_activity() {
        // Regression: activity was noted in `logic` from
        // whatever input egui last held. Hidden/minimised,
        // eframe runs logic-only ticks (the 60 s periodic
        // update repaint) with the last shown frame's input,
        // so the same stale events re-noted activity every
        // minute and auto-lock never fired in the tray.
        let t0 = Instant::now();
        let mut tracker = ActivityTracker::new(t0);
        // A real shown frame with input notes activity.
        assert!(tracker.observe(true, true, 1.0, t0 + Duration::from_secs(6)));
        // The same frame replayed a minute later (hidden
        // logic-only tick) must not note it again...
        assert!(!tracker.observe(true, true, 1.0, t0 + Duration::from_secs(66)));
        // ...and neither must fresh-looking input while the
        // window is not shown.
        assert!(!tracker.observe(true, false, 2.0, t0 + Duration::from_secs(126)));
        // That input was not marked seen: shown again, it
        // counts.
        assert!(tracker.observe(true, true, 2.0, t0 + Duration::from_secs(127)));
        // Throttle: input 2 s after a note does not note,
        // but is marked seen, so its later replay (the
        // hidden-tick shape) cannot note either.
        assert!(!tracker.observe(true, true, 3.0, t0 + Duration::from_secs(129)));
        assert!(!tracker.observe(true, true, 3.0, t0 + Duration::from_secs(189)));
        // Genuinely new shown input after the throttle notes.
        assert!(tracker.observe(true, true, 4.0, t0 + Duration::from_secs(190)));
        // No input is never activity.
        assert!(!tracker.observe(false, true, 5.0, t0 + Duration::from_secs(300)));
    }

    #[test]
    fn zoomed_inner_size_keeps_logical_size_and_clamps() {
        // Opening layout at the 125 % default, zoomed to 100 %:
        // the window shrinks by the same ratio.
        assert_eq!(
            zoomed_inner_size(egui::vec2(1180.0, 900.0), 1.0),
            egui::vec2(1180.0, 900.0)
        );
        assert_eq!(
            zoomed_inner_size(egui::vec2(1180.0, 900.0), 1.25),
            egui::vec2(1475.0, 1060.0)
        );
        // Past the bounds both ways the clamp wins.
        assert_eq!(
            zoomed_inner_size(egui::vec2(2000.0, 2000.0), 1.5),
            egui::vec2(WINDOW_MAX_W, WINDOW_MAX_H)
        );
        assert_eq!(
            zoomed_inner_size(egui::vec2(500.0, 400.0), 0.8),
            egui::vec2(WINDOW_MIN_W, WINDOW_MIN_H)
        );
    }

    #[test]
    fn swap_watcher_args_tolerate_non_unicode() {
        // A non-Unicode argument (here also the exe path itself)
        // must not panic the way std::env::args() would, and the
        // path must survive exactly, not lossily.
        #[cfg(unix)]
        let non_unicode = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(vec![b'C', b':', 0xff, b'.', b'e', b'x', b'e'])
        };
        #[cfg(windows)]
        let non_unicode = {
            use std::os::windows::ffi::OsStringExt;
            std::ffi::OsString::from_wide(&[0x43, 0x3a, 0xd800, 0x2e, 0x65, 0x78, 0x65])
        };
        #[cfg(not(any(unix, windows)))]
        let non_unicode = std::ffi::OsString::from("C:\\AetherVault.exe");
        let args = vec![
            std::ffi::OsString::from("AetherVault.exe"),
            non_unicode.clone(),
            std::ffi::OsString::from(crate::update::WATCH_ARG),
            std::ffi::OsString::from("4242"),
            non_unicode.clone(),
        ];
        assert_eq!(
            swap_watcher_launch(&args),
            Some(Some((4242, std::path::PathBuf::from(non_unicode))))
        );
        // Ordinary launch, and a watcher marker with no pid/path.
        assert_eq!(swap_watcher_launch(&args[..2]), None);
        assert_eq!(
            swap_watcher_launch(&[std::ffi::OsString::from(crate::update::WATCH_ARG)]),
            Some(None)
        );
    }
}

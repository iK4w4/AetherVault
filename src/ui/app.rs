//! The app shell: window chrome, lock screen ↔ vault, theme and zoom,
//! the tray, the protected copy path, and activity for auto-lock.

use std::sync::Arc;
use std::time::Instant;

use eframe::egui::{self, Context, OutputCommand, UiBuilder, ViewportCommand};

use super::lock::{LockOutcome, LockScreen};
use super::notices::Notices;
use super::prefs::Prefs;
use super::style::Theme;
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

enum Screen {
    Lock(Box<LockScreen>),
    Vault(Box<Vault>),
}

pub struct AetherApp {
    svc: Arc<Service>,
    prefs: Prefs,
    theme: Theme,
    theme_key: (String, bool),
    zoom: f64,
    screen: Screen,
    notices: Notices,
    tray: Tray,
    hidden: bool,
    last_activity: Instant,
    started: Instant,
    first_frame_logged: bool,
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
        let events = Arc::new(TrayEvents::default());
        let wake_ctx = ctx.clone();
        let tray = Tray::new(events, move || wake_ctx.request_repaint());
        let wake_ctx = ctx.clone();
        crate::autolock::spawn_watchdog(svc.clone(), move || wake_ctx.request_repaint());
        Self {
            screen: Screen::Lock(Box::new(LockScreen::new(&ctx, &svc))),
            theme_key: (prefs.palette.clone(), prefs.dark),
            zoom: prefs.zoom,
            svc,
            prefs,
            theme,
            notices: Notices::default(),
            tray,
            hidden: false,
            last_activity: Instant::now(),
            started,
            first_frame_logged: false,
        }
    }

    fn show_lock_screen(&mut self, ctx: &Context) {
        if let Screen::Vault(v) = &mut self.screen {
            v.wipe();
        }
        self.notices.clear_pill();
        super::menu::close(ctx);
        super::widgets::select::close_all(ctx);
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
        self.svc.lock();
        crate::log::line("app quitting");
        self.tray.hide();
        ctx.send_viewport_cmd(ViewportCommand::Close);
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
            self.zoom = self.prefs.zoom;
            ctx.set_zoom_factor(self.zoom as f32);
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
            self.svc.lock();
        }
        let active = ctx.input(|i| !i.events.is_empty() || i.pointer.delta() != egui::Vec2::ZERO);
        if active && self.last_activity.elapsed().as_secs() >= 5 {
            self.last_activity = Instant::now();
            crate::autolock::note_activity();
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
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
        let (toast_action, pill_cleared) = self.notices.show(&ctx, &th);
        if pill_cleared {
            // The pill also shows for lock-screen copies, where the
            // session-gated clear would do nothing.
            if matches!(self.screen, Screen::Vault(_)) {
                self.svc.clear_clipboard();
            } else {
                crate::vault::clipboard::clear_clipboard();
            }
            self.notices.clear_pill();
        }
        match &mut self.screen {
            Screen::Lock(lock) => {
                let outcome = ui
                    .scope_builder(UiBuilder::new().max_rect(body), |ui| {
                        lock.show(ui, &th, &self.svc, &mut self.notices)
                    })
                    .inner;
                match outcome {
                    LockOutcome::Unlocked(unlocked, via_recovery) => {
                        let vault = Vault::new(&unlocked.payload, via_recovery, &self.svc);
                        if let Some(note) = unlocked.notice {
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
                    None => {}
                }
            }
        }
        super::menu::show(&ctx, &th);
        super::titlebar::resize_edges(ui);
        self.route_copies(&ctx);
        if !self.first_frame_logged {
            self.first_frame_logged = true;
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

/// Start the app. Returns when the window closes.
pub fn run(started: Instant) {
    crate::log::install_panic_hook();
    crate::log::line(concat!(
        "app starting (AetherVault ",
        env!("CARGO_PKG_VERSION"),
        ")"
    ));
    if !crate::platform::instance::acquire(super::WINDOW_TITLE) {
        crate::log::line("second instance: focused the running window and exited");
        return;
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
    let result = eframe::run_native(
        super::WINDOW_TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(AetherApp::new(cc, svc, started)))),
    );
    // Closing the window exits: sweep the tracked clipboard secret
    // (never a persistent copy) and drop the session.
    svc_for_exit.lock();
    if let Err(e) = result {
        crate::log::line(&format!("app failed to run: {e}"));
    }
}

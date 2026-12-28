//! The update surface: a quiet banner when a newer release is
//! waiting, and one dialog that shows the release notes before
//! anything is downloaded. Installing only ever starts from the
//! dialog's Install button; the startup check only looks.
//! Plain, short text throughout: what version, what happens,
//! what to do next.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Area, Context, Id, Order, Pos2, Rect, Role, ScrollArea, Sense, Ui, Vec2};

use super::dialogs;
use super::fonts::{mono, sans, Weight};
use super::icons::Icon;
use super::layout::{self, space};
use super::neu::{self, Depth};
use super::style::Theme;
use super::widgets::button::Button;
use super::widgets::name_widget;
use crate::update::{self, NoteBlock, Release, UpdateProgress, UpdateStatus};

enum DialogAction {
    Install,
    Later(String),
    ViewRelease(String),
    CancelDownload,
    Retry,
    CheckNow,
    Close,
}

enum UpdateMsg {
    Checked(Result<Release, String>),
    Installed(Result<PathBuf, String>),
}

/// What the app shell must do after polling/rendering updates.
pub enum UpdateEvent {
    /// Download, verify, and swap finished: reopen this exe and
    /// close.
    Installed(PathBuf),
    /// The user pressed Install: run preflight and recheck the
    /// latest release before anything locks or downloads.
    InstallRequested,
    /// Preflight and recheck passed: the shell rechecks the
    /// vault state, locks, and calls `start_install`.
    InstallReady,
    /// The user pressed Later: remember this version and stop
    /// asking about it. It stays in Settings.
    Dismissed(String),
    /// Plain message for a toast (for example View release
    /// could not open the browser).
    Notice(String),
}

pub struct UpdateUi {
    status: UpdateStatus,
    rx: Option<Receiver<UpdateMsg>>,
    progress: Arc<Mutex<Option<UpdateProgress>>>,
    cancel: Arc<AtomicBool>,
    manual: bool,
    dialog_open: bool,
    /// A version already swapped in by this copy: never offer to
    /// install it again (that would overwrite the rollback copy).
    installed_version: Option<String>,
    /// Last release seen, so a failure can still offer
    /// View release for the right page.
    last_release: Option<Release>,
    /// Install click is in its recheck phase.
    rechecking: bool,
    last_attempt: Option<Instant>,
    last_check_ok: bool,
    last_dialog_frame: Option<u64>,
}

impl Default for UpdateUi {
    fn default() -> Self {
        Self {
            status: UpdateStatus::Idle,
            rx: None,
            progress: Arc::new(Mutex::new(None)),
            cancel: Arc::new(AtomicBool::new(false)),
            manual: false,
            dialog_open: false,
            installed_version: None,
            last_release: None,
            rechecking: false,
            last_attempt: None,
            last_check_ok: false,
            last_dialog_frame: None,
        }
    }
}

impl UpdateUi {
    pub fn status(&self) -> &UpdateStatus {
        &self.status
    }

    /// Downloading, verifying, or swapping: closing now could
    /// interrupt the swap, so the shell refuses to quit.
    pub fn installing(&self) -> bool {
        matches!(
            self.status,
            UpdateStatus::Downloading { .. }
                | UpdateStatus::Verifying { .. }
                | UpdateStatus::Installing { .. }
                | UpdateStatus::Swapping { .. }
        )
    }

    /// The rename swap itself is running: no cancel is offered
    /// and quitting waits for it to finish.
    pub fn swapping(&self) -> bool {
        matches!(self.status, UpdateStatus::Swapping { .. })
    }

    /// The swap landed but reopening the new copy failed. The
    /// update is installed; the status must leave the busy
    /// states so quitting works, and must never read as
    /// up to date while this old copy is still running.
    pub fn relaunch_failed(&mut self) {
        let version = self
            .installed_version
            .clone()
            .or_else(|| self.status.release().map(|r| r.version.clone()))
            .unwrap_or_default();
        self.status = UpdateStatus::RestartNeeded(version);
        self.dialog_open = true;
    }

    /// The shell blocked the install after the recheck (the
    /// vault state changed meanwhile): back to the offer.
    pub fn abort_install(&mut self) {
        self.rechecking = false;
        if let UpdateStatus::Rechecking { release } = &self.status {
            self.status = UpdateStatus::Available(release.clone());
        }
    }

    pub fn open_dialog(&mut self) {
        self.dialog_open = true;
    }

    pub fn dialog_open(&self) -> bool {
        self.dialog_open
    }

    /// The update dialog itself was the modal on screen last
    /// frame, so a modal layer now is not a vault dialog
    /// queueing it.
    pub fn dialog_shown_last_frame(&self, ctx: &Context) -> bool {
        self.last_dialog_frame
            .is_some_and(|f| ctx.cumulative_frame_nr().saturating_sub(f) <= 1)
    }

    pub fn start_check(&mut self, ctx: &Context, manual: bool) {
        if self.status.busy() {
            if manual {
                self.dialog_open = true;
            }
            return;
        }
        // A restart-needed copy stays restart-needed: checking
        // again must not relabel it up to date.
        if matches!(self.status, UpdateStatus::RestartNeeded(_)) && !manual {
            return;
        }
        self.manual = manual;
        self.rechecking = false;
        if manual {
            self.dialog_open = true;
        }
        self.spawn_check(ctx);
    }

    fn spawn_check(&mut self, ctx: &Context) {
        self.cancel.store(false, Ordering::SeqCst);
        self.last_attempt = Some(Instant::now());
        if !self.rechecking {
            self.status = UpdateStatus::Checking;
        }
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("aethervault-update-check".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(update::check_latest)
                    .unwrap_or_else(|_| Err("the update check stopped without finishing".into()));
                let _ = tx.send(UpdateMsg::Checked(result));
                ctx.request_repaint();
            });
        if spawned.is_err() {
            self.rx = None;
            self.rechecking = false;
            self.status = if self.manual {
                UpdateStatus::Failed("The update check could not start.".into())
            } else {
                UpdateStatus::Idle
            };
        }
    }

    /// Install click: preflight first (asset, checksum, size,
    /// address, pending update, unmarked .old, writable folder),
    /// then recheck the latest release. The vault locks only
    /// after both pass (`UpdateEvent::InstallReady`).
    pub fn begin_install(&mut self, ctx: &Context) {
        let Some(release) = self.status.release().cloned() else {
            return;
        };
        if self.status.busy() || self.installed_version.as_deref() == Some(&release.version) {
            return;
        }
        if let Err(reason) = update::preflight_install(&release) {
            self.last_release = Some(release);
            self.status = UpdateStatus::Failed(reason);
            self.dialog_open = true;
            return;
        }
        self.manual = true;
        self.rechecking = true;
        self.status = UpdateStatus::Rechecking { release };
        self.spawn_check(ctx);
    }

    /// Periodic check while the app stays open: every 24 hours
    /// after a good check, retry after an hour when one failed.
    /// Also called on unlock, so a long-locked app checks when
    /// it is used again. Never while busy, never over a waiting
    /// update, and only when the user left checks on.
    pub fn maybe_periodic(&mut self, ctx: &Context, checks_enabled: bool) {
        ctx.request_repaint_after(Duration::from_secs(60));
        if !checks_enabled || self.status.busy() {
            return;
        }
        if !matches!(
            self.status,
            UpdateStatus::Idle | UpdateStatus::UpToDate | UpdateStatus::Failed(_)
        ) {
            return;
        }
        let Some(last) = self.last_attempt else {
            return;
        };
        let interval = if self.last_check_ok {
            Duration::from_secs(24 * 60 * 60)
        } else {
            Duration::from_secs(60 * 60)
        };
        if last.elapsed() >= interval {
            self.start_check(ctx, false);
        }
    }

    /// Start downloading the offered release. The shell has
    /// already checked the vault state and locked the vault.
    pub fn start_install(&mut self, ctx: &Context) {
        let Some(release) = self.status.release().cloned() else {
            return;
        };
        if self.status.busy() && !matches!(self.status, UpdateStatus::Rechecking { .. }) {
            return;
        }
        if self.installed_version.as_deref() == Some(&release.version) {
            return;
        }
        self.rechecking = false;
        self.cancel.store(false, Ordering::SeqCst);
        if let Ok(mut slot) = self.progress.lock() {
            *slot = None;
        }
        self.status = UpdateStatus::Downloading {
            total: release.asset.as_ref().map_or(0, |a| a.size),
            done: 0,
            release: release.clone(),
        };
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let cancel = self.cancel.clone();
        let progress = self.progress.clone();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("aethervault-update-install".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    update::download_and_install_progress(&release, &cancel, &mut |phase| {
                        if let Ok(mut slot) = progress.lock() {
                            *slot = Some(phase);
                        }
                        ctx.request_repaint();
                        !cancel.load(Ordering::SeqCst)
                    })
                }))
                .unwrap_or_else(|_| Err("the update stopped without finishing".into()));
                let _ = tx.send(UpdateMsg::Installed(result));
                ctx.request_repaint();
            });
        if spawned.is_err() {
            self.rx = None;
            self.status = UpdateStatus::Failed("The update could not start.".into());
        }
    }

    /// Fold worker results and progress into the status. Returns
    /// an event when the shell must act (reopen after install).
    pub fn poll(&mut self) -> Option<UpdateEvent> {
        if let Ok(mut slot) = self.progress.lock() {
            if let Some(phase) = slot.take() {
                if let Some(release) = self.status.release().cloned() {
                    self.status = match phase {
                        UpdateProgress::Downloading { done, total } => UpdateStatus::Downloading {
                            release,
                            done,
                            total,
                        },
                        UpdateProgress::Verifying => UpdateStatus::Verifying { release },
                        UpdateProgress::Installing => UpdateStatus::Installing { release },
                        UpdateProgress::Swapping => UpdateStatus::Swapping { release },
                    };
                }
            }
        }
        let rx = self.rx.as_ref()?;
        match rx.try_recv() {
            Ok(UpdateMsg::Checked(result)) => {
                self.rx = None;
                self.checked(result)
            }
            Ok(UpdateMsg::Installed(Ok(exe))) => {
                self.rx = None;
                if let Some(release) = self.status.release() {
                    self.installed_version = Some(release.version.clone());
                    self.last_release = Some(release.clone());
                }
                Some(UpdateEvent::Installed(exe))
            }
            Ok(UpdateMsg::Installed(Err(error))) => {
                self.rx = None;
                if let Some(release) = self.status.release().cloned() {
                    self.last_release = Some(release);
                }
                if error == "cancelled" {
                    if let Some(release) = self.last_release.clone() {
                        self.status = UpdateStatus::Available(release);
                    }
                } else {
                    self.status = UpdateStatus::Failed(error);
                    self.dialog_open = true;
                }
                None
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.rx = None;
                self.rechecking = false;
                if self.status.busy() {
                    self.status =
                        UpdateStatus::Failed("The update stopped without finishing.".into());
                    self.dialog_open = true;
                }
                None
            }
        }
    }

    fn checked(&mut self, result: Result<Release, String>) -> Option<UpdateEvent> {
        let was_rechecking = self.rechecking;
        self.rechecking = false;
        match result {
            Ok(release) => {
                self.last_check_ok = true;
                if was_rechecking {
                    if self.cancel.load(Ordering::SeqCst) {
                        // Cancelled during the recheck: back to
                        // the offer, nothing locked or downloaded.
                        if let Some(offered) = self.status.release().cloned() {
                            self.status = UpdateStatus::Available(offered);
                        }
                        return None;
                    }
                    let offered = self.status.release().cloned();
                    let same = offered.as_ref().is_some_and(|o| {
                        o.version == release.version
                            && o.tag == release.tag
                            && o.asset == release.asset
                    });
                    if same {
                        // Latest is still exactly what the user
                        // approved. The shell locks and installs.
                        return Some(UpdateEvent::InstallReady);
                    }
                    // The release changed under the dialog:
                    // show the new one, never install it unseen.
                    self.last_release = Some(release.clone());
                    self.dialog_open = true;
                    if update::update_offered(&release, update::CURRENT_VERSION) {
                        self.status = UpdateStatus::Available(release);
                        return Some(UpdateEvent::Notice(
                            "The latest release changed. Review it before installing.".into(),
                        ));
                    }
                    self.status = UpdateStatus::UpToDate;
                    return None;
                }
                self.last_release = Some(release.clone());
                if self.installed_version.as_deref() == Some(&release.version) {
                    self.status = UpdateStatus::RestartNeeded(release.version.clone());
                } else if update::update_offered(&release, update::CURRENT_VERSION) {
                    self.status = UpdateStatus::Available(release);
                } else {
                    self.status = UpdateStatus::UpToDate;
                }
                None
            }
            Err(error) => {
                self.last_check_ok = false;
                if was_rechecking {
                    if self.cancel.load(Ordering::SeqCst) {
                        if let Some(offered) = self.status.release().cloned() {
                            self.status = UpdateStatus::Available(offered);
                        }
                    } else {
                        self.status =
                            UpdateStatus::Failed(format!("{error} Nothing was installed."));
                        self.dialog_open = true;
                    }
                } else if self.manual {
                    self.status = UpdateStatus::Failed(error);
                } else {
                    // Auto-check fails silently (offline is normal).
                    crate::log::line(&format!("update check: {error}"));
                    if matches!(self.status, UpdateStatus::Checking) {
                        self.status = UpdateStatus::Idle;
                    }
                }
                None
            }
        }
    }

    fn available_version(&self) -> Option<&str> {
        match &self.status {
            UpdateStatus::Available(r) => Some(&r.version),
            _ => None,
        }
    }

    /// The quiet banner under the titlebar, while a newer release
    /// waits and this version was not dismissed with Later.
    /// `allowed` is false on the lock/setup screen and while a
    /// menu or dropdown is open; a modal also suppresses it.
    pub fn banner(
        &mut self,
        ctx: &Context,
        th: &Theme,
        dismissed: &str,
        checks_enabled: bool,
        allowed: bool,
    ) -> Option<UpdateEvent> {
        if !allowed
            || self.dialog_open
            || ctx.memory(|m| m.top_modal_layer().is_some())
            || !update::update_banner_visible(
                self.available_version(),
                dismissed,
                checks_enabled,
                self.manual,
            )
        {
            return None;
        }
        let version = self.available_version()?.to_string();
        let screen = ctx.content_rect();
        let width = 560.0_f32.min((screen.width() - 2.0 * space::M).max(280.0));
        let height = 52.0;
        let left = screen.center().x - width / 2.0;
        let top = screen.top() + super::titlebar::HEIGHT + space::S;
        let resp = Area::new(Id::unique("update-banner"))
            .order(Order::Foreground)
            .fixed_pos(Pos2::new(left, top))
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
                neu::surface(
                    ui.painter(),
                    th,
                    rect,
                    layout::RADIUS_CTRL,
                    Depth::Raised,
                    th.bg,
                );
                let msg = format!("AetherVault {version} is available");
                let g = super::widgets::galley(ui, &msg, sans(13.0, Weight::Medium), th.text);
                ui.painter().galley(
                    Pos2::new(rect.left() + space::M, rect.center().y - g.size().y / 2.0),
                    g,
                    th.text,
                );
                let mut event = None;
                let later_w = 72.0;
                let view_w = 128.0;
                let later = Rect::from_min_size(
                    Pos2::new(
                        rect.right() - space::S - later_w,
                        rect.center().y - layout::BTN_H_XS / 2.0,
                    ),
                    Vec2::new(later_w, layout::BTN_H_XS),
                );
                let view = Rect::from_min_size(
                    Pos2::new(
                        later.left() - space::XS - view_w,
                        rect.center().y - layout::BTN_H_XS / 2.0,
                    ),
                    Vec2::new(view_w, layout::BTN_H_XS),
                );
                if Button::new("View changes")
                    .primary()
                    .size(layout::BTN_H_XS, space::S, layout::RADIUS_S)
                    .show_at(ui, th, view, Id::unique("update-banner-view"))
                    .clicked()
                {
                    event = Some(DialogAction::CheckNow);
                }
                if Button::new("Later")
                    .size(layout::BTN_H_XS, space::S, layout::RADIUS_S)
                    .show_at(ui, th, later, Id::unique("update-banner-later"))
                    .clicked()
                {
                    event = Some(DialogAction::Later(version.clone()));
                }
                event
            });
        match resp.inner {
            Some(DialogAction::CheckNow) => {
                self.dialog_open = true;
                None
            }
            Some(DialogAction::Later(v)) => Some(UpdateEvent::Dismissed(v)),
            _ => None,
        }
    }

    /// The update dialog. `block_reason` is shown instead of
    /// installing when the vault is not in a safe state.
    /// `queued` holds a non-urgent dialog behind a vault modal
    /// instead of stacking over it; busy and failure states
    /// always show.
    pub fn dialog(
        &mut self,
        ctx: &Context,
        th: &Theme,
        block_reason: Option<&str>,
        queued: bool,
    ) -> Option<UpdateEvent> {
        if !self.dialog_open {
            return None;
        }
        let urgent = self.installing()
            || matches!(
                self.status,
                UpdateStatus::Failed(_) | UpdateStatus::RestartNeeded(_)
            );
        if queued && !urgent {
            return None;
        }
        self.last_dialog_frame = Some(ctx.cumulative_frame_nr());
        let status = self.status.clone();
        let last_release = self.last_release.clone();
        // Sticky header and footer: the version title and the
        // buttons never scroll away, however long the notes are.
        // The footer reserve covers status, trust lines and the
        // button row for the tallest state (Available).
        let screen = ctx.content_rect();
        let footer_reserve = footer_reserve(&status, screen.width(), screen.height());
        let mut event = None;
        let close = dialogs::modal_parts(
            ctx,
            th,
            Id::unique("update-dialog"),
            620.0,
            footer_reserve,
            |ui, part| {
                if let Some(action) =
                    dialog_part(ui, th, part, &status, last_release.as_ref(), block_reason)
                {
                    event = Some(action);
                }
            },
        );
        if close && !self.status.busy() {
            self.dialog_open = false;
            return None;
        }
        match event {
            Some(DialogAction::Install) => Some(UpdateEvent::InstallRequested),
            Some(DialogAction::Later(v)) => {
                self.dialog_open = false;
                Some(UpdateEvent::Dismissed(v))
            }
            Some(DialogAction::CancelDownload) => {
                self.cancel.store(true, Ordering::SeqCst);
                None
            }
            Some(DialogAction::Retry) | Some(DialogAction::CheckNow) => {
                self.start_check(ctx, true);
                None
            }
            Some(DialogAction::ViewRelease(url)) => {
                // The dialog stays up; a browser that will not
                // open is said plainly, never swallowed.
                match crate::platform::open::url(&url) {
                    Ok(()) => None,
                    Err(_) => Some(UpdateEvent::Notice(
                        "Could not open the release page in your browser.".into(),
                    )),
                }
            }
            Some(DialogAction::Close) => {
                self.dialog_open = false;
                None
            }
            None => None,
        }
    }
}

/// Footer height to reserve for `status` at this window size.
/// Narrow windows wrap the trust/status lines taller and stack
/// the buttons full-width (see `dialog_footer`), so the reserve
/// grows; short windows drop the non-essential lines instead
/// (the footer checks the same condition) so the buttons and
/// any block reason always fit.
fn footer_reserve(status: &UpdateStatus, width: f32, height: f32) -> f32 {
    let narrow = width < 560.0;
    let short = height < 520.0;
    match status {
        UpdateStatus::Available(_) => {
            if short {
                // Status + reason/trust (2 wrapped lines) + 3 stacked buttons.
                300.0
            } else if narrow {
                340.0
            } else {
                196.0
            }
        }
        UpdateStatus::Downloading { .. } => {
            if narrow {
                190.0
            } else {
                140.0
            }
        }
        _ => {
            if narrow {
                150.0
            } else {
                92.0
            }
        }
    }
}

/// Phase-aware title: the dialog always says where things stand.
fn dialog_title(status: &UpdateStatus) -> &'static str {
    match status {
        UpdateStatus::Available(_) => "Update available",
        UpdateStatus::Checking | UpdateStatus::Rechecking { .. } => "Checking for updates",
        UpdateStatus::Downloading { .. } => "Downloading update",
        UpdateStatus::Verifying { .. } => "Verifying update",
        UpdateStatus::Installing { .. } | UpdateStatus::Swapping { .. } => "Installing update",
        UpdateStatus::UpToDate => "You're up to date",
        UpdateStatus::RestartNeeded(_) => "Restart to finish",
        UpdateStatus::Failed(_) => "Update failed",
        UpdateStatus::Idle => "Updates",
    }
}

fn dialog_part(
    ui: &mut Ui,
    th: &Theme,
    part: dialogs::DialogPart,
    status: &UpdateStatus,
    last_release: Option<&Release>,
    block_reason: Option<&str>,
) -> Option<DialogAction> {
    let release = status.release().or(last_release);
    match part {
        dialogs::DialogPart::Header => {
            dialogs::title_row(ui, th, Icon::Download, dialog_title(status), false);
            if let Some(release) = status.release() {
                // Meta line: from → to, plus the download size.
                let size = release
                    .asset
                    .as_ref()
                    .map(|a| format!(" · {}", update::format_mb(a.size)))
                    .unwrap_or_default();
                super::widgets::para(
                    ui,
                    &format!(
                        "AetherVault {} → {}{size}",
                        update::CURRENT_VERSION,
                        release.version
                    ),
                    13.0,
                    th.muted,
                );
                // Breathing room before the notes: without it the
                // first section heading sat right under this line.
                ui.add_space(space::M);
            }
            None
        }
        dialogs::DialogPart::Body => dialog_body(ui, th, status),
        dialogs::DialogPart::Footer => dialog_footer(ui, th, status, release, block_reason),
    }
}

fn dialog_body(ui: &mut Ui, th: &Theme, status: &UpdateStatus) -> Option<DialogAction> {
    if let Some(release) = status.release() {
        // Notes in their own capped scroll area with a reserved
        // scrollbar gutter, so a long changelog reads in a calm
        // column instead of filling the whole window. The thumb
        // stays visible at rest (the app-wide floating bar is
        // invisible until hover): long notes must read as
        // scrollable, not as if they ended mid-section.
        ui.scope(|ui| {
            let scroll = &mut ui.style_mut().spacing.scroll;
            scroll.dormant_handle_opacity = 0.35;
            scroll.floating_width = 5.0;
            ScrollArea::vertical()
                .id_salt("update-notes")
                .max_height(330.0)
                .auto_shrink([false, true])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .show(ui, |ui| {
                    ui.set_width((ui.available_width() - space::S).max(80.0));
                    notes(ui, th, &release.notes);
                });
        });
    } else {
        match status {
            UpdateStatus::UpToDate => {
                super::widgets::para(
                    ui,
                    &format!(
                        "AetherVault {} is the latest version.",
                        update::CURRENT_VERSION
                    ),
                    13.0,
                    th.text,
                );
            }
            UpdateStatus::RestartNeeded(_) => {
                super::widgets::para(ui, &status.label(), 13.0, th.text);
                ui.add_space(space::S);
                super::widgets::para(ui, "Your vault was not changed.", 13.0, th.muted);
            }
            UpdateStatus::Failed(_) => {
                super::widgets::para(ui, &status.label(), 13.0, th.text);
                ui.add_space(space::S);
                super::widgets::para(ui, "Support: @AskKawaBot", 13.0, th.muted);
            }
            _ => {
                super::widgets::para(ui, &status.label(), 13.0, th.text);
            }
        };
    }
    None
}

fn dialog_footer(
    ui: &mut Ui,
    th: &Theme,
    status: &UpdateStatus,
    release: Option<&Release>,
    block_reason: Option<&str>,
) -> Option<DialogAction> {
    let mut event = None;
    // Sticky footer: divider, status, progress, short
    // trust/install lines, then the buttons.
    ui.add_space(space::M);
    let (line, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(line, 0.0, th.divider);
    ui.add_space(space::M);
    if let UpdateStatus::Downloading { done, total, .. } = status {
        progress_bar(ui, th, *done, *total);
        ui.add_space(space::S);
    }
    if status.release().is_some() {
        super::widgets::para(ui, &status.label(), 13.0, th.text);
    }
    let mut install_reason: Option<String> = block_reason.map(str::to_string);
    if matches!(status, UpdateStatus::Available(_)) {
        if let Some(release) = status.release() {
            if install_reason.is_none() {
                if let Ok(exe) = std::env::current_exe() {
                    install_reason = update::install_preflight_reason(release, &exe);
                }
            }
        }
        ui.add_space(space::S);
        if let Some(reason) = &install_reason {
            super::widgets::para(ui, reason, 13.0, th.warning);
        } else {
            super::widgets::para(
                ui,
                "From this project's GitHub release. The download must match its published SHA-256.",
                13.0,
                th.muted,
            );
            super::widgets::para(
                ui,
                "Installing locks your vault and reopens it locked. Your vault file is not changed.",
                13.0,
                th.muted,
            );
        }
        if ui.ctx().content_rect().height() >= 520.0 {
            ui.add_space(space::XS);
            super::widgets::para(
                ui,
                "Later hides the banner. This update stays in Settings.",
                12.0,
                th.muted,
            );
        }
    }
    ui.add_space(space::M);
    let view_url = release
        .map(|r| r.html_url.clone())
        .unwrap_or_else(|| update::RELEASES_PAGE.to_string());
    // (label, enabled, primary, action)
    let buttons: Vec<(&str, bool, bool, DialogAction)> = match status {
        UpdateStatus::Available(release) => vec![
            (
                "View release",
                true,
                false,
                DialogAction::ViewRelease(view_url),
            ),
            (
                "Later",
                true,
                false,
                DialogAction::Later(release.version.clone()),
            ),
            (
                "Install update",
                install_reason.is_none(),
                true,
                DialogAction::Install,
            ),
        ],
        UpdateStatus::Rechecking { .. }
        | UpdateStatus::Downloading { .. }
        | UpdateStatus::Verifying { .. }
        | UpdateStatus::Installing { .. } => {
            vec![("Cancel update", true, false, DialogAction::CancelDownload)]
        }
        // The swap itself: no cancel offered.
        UpdateStatus::Swapping { .. } => Vec::new(),
        UpdateStatus::Failed(_) => vec![
            (
                "View release",
                true,
                false,
                DialogAction::ViewRelease(view_url),
            ),
            ("Close", true, false, DialogAction::Close),
            ("Retry", true, true, DialogAction::Retry),
        ],
        UpdateStatus::RestartNeeded(_) => vec![
            (
                "View release",
                true,
                false,
                DialogAction::ViewRelease(view_url),
            ),
            ("Close", true, true, DialogAction::Close),
        ],
        UpdateStatus::Idle => vec![
            ("Close", true, false, DialogAction::Close),
            ("Check now", true, true, DialogAction::CheckNow),
        ],
        UpdateStatus::Checking | UpdateStatus::UpToDate => {
            vec![("Close", true, true, DialogAction::Close)]
        }
    };
    if !buttons.is_empty() {
        let widths: Vec<f32> = buttons
            .iter()
            .map(|(label, _, _, _)| {
                super::widgets::galley(ui, label, sans(12.0, Weight::SemiBold), th.text)
                    .size()
                    .x
                    + 2.0 * space::M
                    + 4.0
            })
            .collect();
        let total_w: f32 =
            widths.iter().sum::<f32>() + space::S * widths.len().saturating_sub(1) as f32;
        if total_w > ui.available_width() {
            // Narrow window: stack full-width instead of
            // overflowing the card edge (Install was clipped).
            let full = ui.available_width();
            for (label, enabled, primary, action) in buttons {
                let mut button = Button::new(label)
                    .width(full)
                    .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                    .font(sans(12.0, Weight::SemiBold))
                    .enabled(enabled);
                if primary {
                    button = button.primary();
                }
                if button.show(ui, th).clicked() {
                    event = Some(action);
                }
                ui.add_space(space::S);
            }
        } else {
            ui.horizontal(|ui| {
                ui.add_space((ui.available_width() - total_w).max(0.0));
                for (i, (label, enabled, primary, action)) in buttons.into_iter().enumerate() {
                    if i > 0 {
                        ui.add_space(space::S);
                    }
                    let mut button = Button::new(label)
                        .width(widths[i])
                        .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                        .font(sans(12.0, Weight::SemiBold))
                        .enabled(enabled);
                    if primary {
                        button = button.primary();
                    }
                    if button.show(ui, th).clicked() {
                        event = Some(action);
                    }
                }
            });
        }
    }
    event
}

fn progress_bar(ui: &mut Ui, th: &Theme, done: u64, total: u64) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 10.0), Sense::hover());
    neu::surface(ui.painter(), th, rect, 5.0, Depth::InsetSm, th.bg);
    if total > 0 && done > 0 {
        let frac = (done as f32 / total as f32).clamp(0.0, 1.0);
        let fill = Rect::from_min_size(rect.min, Vec2::new(rect.width() * frac, rect.height()));
        ui.painter().rect_filled(fill, 5.0, th.accent);
    }
}

/// Release notes as styled blocks; markup never shows raw.
/// Standard reading layout: section headings with a hairline,
/// hanging-indent bullets (wrapped lines align under the text,
/// not under the dot), bold leads, 1.5 line height and real
/// space between items — a changelog, not a wall of text.
fn notes(ui: &mut Ui, th: &Theme, text: &str) {
    let blocks = update::parse_notes(text);
    if blocks.is_empty() {
        super::widgets::para(ui, "No release notes were published.", 13.0, th.muted);
        return;
    }
    let mut first = true;
    for block in &blocks {
        match block {
            NoteBlock::Heading(t) => {
                // The dialog header already says the version;
                // the "What's different since" heading would
                // only repeat it.
                if t.starts_with("What's different") {
                    continue;
                }
                if !first {
                    ui.add_space(space::L);
                }
                super::widgets::text(ui, t, sans(15.0, Weight::Bold), th.text);
                ui.add_space(space::XS);
            }
            NoteBlock::Section(t) => {
                if !first {
                    ui.add_space(space::L);
                    let (line, _) = ui
                        .allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                    ui.painter().rect_filled(line, 0.0, th.divider);
                    ui.add_space(space::M);
                }
                super::widgets::text(ui, &t.to_uppercase(), sans(12.0, Weight::Bold), th.accent);
                ui.add_space(space::S);
            }
            NoteBlock::Bullet(spans) | NoteBlock::Para(spans) => {
                let bullet = matches!(block, NoteBlock::Bullet(_));
                let indent = if bullet { 20.0 } else { 0.0 };
                let text_w = (ui.available_width() - indent).max(80.0);
                let mut job = egui::text::LayoutJob::default();
                job.wrap.max_width = text_w;
                for span in spans {
                    let font = if span.code {
                        mono(12.5, Weight::Regular)
                    } else if span.bold {
                        sans(13.5, Weight::SemiBold)
                    } else {
                        sans(13.5, Weight::Regular)
                    };
                    job.append(
                        &span.text,
                        0.0,
                        egui::TextFormat {
                            font_id: font,
                            color: th.text,
                            line_height: Some(20.0),
                            ..Default::default()
                        },
                    );
                }
                let galley = ui.painter().layout_job(job);
                let (rect, resp) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), galley.size().y),
                    // Painter-only text: name it for screen
                    // readers (focusable only when one is on),
                    // or the notes' content is never announced.
                    if ui.memory(|mem| mem.options.screen_reader) {
                        Sense::focusable_noninteractive()
                    } else {
                        Sense::hover()
                    },
                );
                name_widget(&resp, Role::Label, true, &spans_plain_text(spans));
                if bullet {
                    let dot = super::widgets::galley(ui, "•", sans(13.5, Weight::Bold), th.accent);
                    ui.painter().galley(
                        Pos2::new(rect.left() + 2.0, rect.top() + 1.0),
                        dot,
                        th.accent,
                    );
                }
                ui.painter()
                    .galley(Pos2::new(rect.left() + indent, rect.top()), galley, th.text);
                ui.add_space(space::S);
            }
        }
        first = false;
    }
}

fn spans_plain_text(spans: &[update::NoteSpan]) -> String {
    spans.iter().map(|s| s.text.as_str()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(version: &str) -> Release {
        Release {
            version: version.into(),
            tag: format!("v{version}"),
            notes: String::new(),
            html_url: update::RELEASES_PAGE.into(),
            asset: None,
            draft: false,
            prerelease: false,
        }
    }

    #[test]
    fn relaunch_failure_is_restart_needed_not_up_to_date() {
        let mut ui = UpdateUi {
            status: UpdateStatus::Swapping {
                release: release("2.2.0"),
            },
            installed_version: Some("2.2.0".into()),
            ..Default::default()
        };
        assert!(ui.installing() && ui.swapping());
        ui.relaunch_failed();
        assert!(!ui.installing() && !ui.swapping());
        assert!(matches!(ui.status, UpdateStatus::RestartNeeded(_)));
        assert!(ui.dialog_open);
        // A later check finding the same version stays
        // restart-needed, never up to date.
        let _ = ui.checked(Ok(release("2.2.0")));
        assert!(matches!(ui.status, UpdateStatus::RestartNeeded(_)));
    }

    #[test]
    fn recheck_mismatch_never_installs_unseen() {
        let mut ui = UpdateUi {
            status: UpdateStatus::Rechecking {
                release: release("2.2.0"),
            },
            rechecking: true,
            ..Default::default()
        };
        // A newer release appeared: shown, not installed.
        let event = ui.checked(Ok(release("99.0.0")));
        assert!(matches!(event, Some(UpdateEvent::Notice(_))));
        assert!(matches!(ui.status, UpdateStatus::Available(_)));
        // Same release as approved: ready for the shell to lock.
        let mut ui = UpdateUi {
            status: UpdateStatus::Rechecking {
                release: release("2.2.0"),
            },
            rechecking: true,
            ..Default::default()
        };
        let event = ui.checked(Ok(release("2.2.0")));
        assert!(matches!(event, Some(UpdateEvent::InstallReady)));
    }

    #[test]
    fn footer_reserve_grows_for_narrow_and_short_windows() {
        let avail = UpdateStatus::Available(release("2.2.0"));
        assert_eq!(footer_reserve(&avail, 920.0, 620.0), 196.0);
        assert!(footer_reserve(&avail, 500.0, 620.0) > 196.0);
        assert!(footer_reserve(&avail, 613.0, 413.0) > 196.0);
        assert!(footer_reserve(&UpdateStatus::UpToDate, 500.0, 620.0) > 92.0);
        let spans = vec![
            update::NoteSpan {
                text: "Fixed ".into(),
                bold: true,
                code: false,
            },
            update::NoteSpan {
                text: "the thing".into(),
                bold: false,
                code: true,
            },
        ];
        assert_eq!(spans_plain_text(&spans), "Fixed the thing");
    }

    #[test]
    fn dialog_title_follows_phase() {
        assert_eq!(
            dialog_title(&UpdateStatus::Available(release("2.2.0"))),
            "Update available"
        );
        assert_eq!(
            dialog_title(&UpdateStatus::Checking),
            "Checking for updates"
        );
        assert_eq!(
            dialog_title(&UpdateStatus::Failed("x".into())),
            "Update failed"
        );
        assert_eq!(
            dialog_title(&UpdateStatus::RestartNeeded("2.2.0".into())),
            "Restart to finish"
        );
    }
}

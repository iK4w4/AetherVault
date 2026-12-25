//! The update surface: a quiet banner when a newer release is
//! waiting, and one dialog that shows the release notes before
//! anything is downloaded. Installing only ever starts from the
//! dialog's Install button; the startup check only looks.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};

use eframe::egui::{self, Area, Context, Id, Order, Pos2, Rect, Sense, Ui, Vec2};

use super::dialogs;
use super::fonts::{mono, sans, Weight};
use super::icons::Icon;
use super::layout::{self, space};
use super::neu::{self, Depth};
use super::style::Theme;
use super::widgets::button::Button;
use crate::update::{self, NoteBlock, Release, UpdateProgress, UpdateStatus};

enum DialogAction {
    Install,
    Later(String),
    ViewRelease,
    CancelDownload,
    Close,
}

enum UpdateMsg {
    Checked(Result<Release, String>),
    Installed(Result<PathBuf, String>),
}

/// What the app shell must do after polling/rendering updates.
pub enum UpdateEvent {
    /// Download, verify, and swap finished: reopen this exe and
    /// close. Also used when the swap landed but its rollback
    /// marker did not — reopening is the only safe next step.
    Installed(PathBuf),
    /// The user pressed Install in the dialog. The shell checks
    /// the vault state, locks, and calls `start_install`.
    InstallRequested,
    /// The user pressed Later on the banner or in the dialog:
    /// remember this version and stop asking about it.
    Dismissed(String),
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
    /// states so quitting is no longer blocked, and the dialog
    /// says plainly what to do.
    pub fn relaunch_failed(&mut self) {
        self.status = UpdateStatus::Failed(
            "the update is installed, but AetherVault could not reopen itself. Close AetherVault and open it again to use the new version"
                .into(),
        );
        self.dialog_open = true;
    }

    pub fn open_dialog(&mut self) {
        self.dialog_open = true;
    }

    pub fn start_check(&mut self, ctx: &Context, manual: bool) {
        if self.status.busy() {
            if manual {
                self.dialog_open = true;
            }
            return;
        }
        self.manual = manual;
        if manual {
            self.dialog_open = true;
        }
        self.status = UpdateStatus::Checking;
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
            self.status = if manual {
                UpdateStatus::Failed("the update check could not start".into())
            } else {
                UpdateStatus::Idle
            };
        }
    }

    /// Start downloading the offered release. The shell has
    /// already checked the vault state and locked the vault.
    pub fn start_install(&mut self, ctx: &Context) {
        let Some(release) = self.status.release().cloned() else {
            return;
        };
        if self.status.busy() || self.installed_version.as_deref() == Some(&release.version) {
            return;
        }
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
                    update::download_and_install_progress(&release, &mut |phase| {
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
            self.status = UpdateStatus::Failed("the update could not start".into());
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
            Ok(UpdateMsg::Checked(Ok(release))) => {
                self.rx = None;
                if update::update_offered(&release, update::CURRENT_VERSION)
                    && self.installed_version.as_deref() != Some(&release.version)
                {
                    self.status = UpdateStatus::Available(release);
                } else {
                    self.status = UpdateStatus::UpToDate;
                }
                None
            }
            Ok(UpdateMsg::Checked(Err(error))) => {
                self.rx = None;
                // Auto-check fails silently (offline is normal);
                // a manual check always answers plainly.
                if self.manual {
                    self.status = UpdateStatus::Failed(error);
                } else {
                    crate::log::line(&format!("update check: {error}"));
                    self.status = UpdateStatus::Idle;
                }
                None
            }
            Ok(UpdateMsg::Installed(Ok(exe))) => {
                self.rx = None;
                if let Some(release) = self.status.release() {
                    self.installed_version = Some(release.version.clone());
                }
                Some(UpdateEvent::Installed(exe))
            }
            Ok(UpdateMsg::Installed(Err(error))) => {
                self.rx = None;
                if let Some(rest) = error.strip_prefix("installed:") {
                    // Swapped in but unguarded: reopen, never retry.
                    if let Some(release) = self.status.release() {
                        self.installed_version = Some(release.version.clone());
                    }
                    self.status = UpdateStatus::Failed(rest.to_string());
                    self.dialog_open = true;
                    return std::env::current_exe().ok().map(UpdateEvent::Installed);
                }
                if error == "cancelled" {
                    if let Some(release) = self.status.release().cloned() {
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
                if self.status.busy() {
                    self.status =
                        UpdateStatus::Failed("the update stopped without finishing".into());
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
    pub fn banner(
        &mut self,
        ctx: &Context,
        th: &Theme,
        dismissed: &str,
        checks_enabled: bool,
    ) -> Option<UpdateEvent> {
        if self.dialog_open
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
                    event = Some(DialogAction::ViewRelease);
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
            Some(DialogAction::ViewRelease) => {
                self.dialog_open = true;
                None
            }
            Some(DialogAction::Later(v)) => Some(UpdateEvent::Dismissed(v)),
            _ => None,
        }
    }

    /// The notes dialog: what is new, then Install / Later.
    /// `block_reason` is shown instead of installing when the
    /// vault is not in a safe state.
    pub fn dialog(
        &mut self,
        ctx: &Context,
        th: &Theme,
        block_reason: Option<&str>,
    ) -> Option<UpdateEvent> {
        if !self.dialog_open {
            return None;
        }
        let status = self.status.clone();
        let (event, close) = dialogs::modal(ctx, th, Id::unique("update-dialog"), 560.0, |ui| {
            let mut event = None;
            match &status {
                UpdateStatus::Available(release)
                | UpdateStatus::Downloading { release, .. }
                | UpdateStatus::Verifying { release }
                | UpdateStatus::Installing { release }
                | UpdateStatus::Swapping { release } => {
                    dialogs::title_row(
                        ui,
                        th,
                        Icon::Download,
                        &format!("AetherVault {} is available", release.version),
                        false,
                    );
                    super::widgets::para(
                        ui,
                        &format!(
                            "You have {}. Your vault file is never changed by an update.",
                            update::CURRENT_VERSION
                        ),
                        13.0,
                        th.muted,
                    );
                    ui.add_space(space::M);
                    notes(ui, th, &release.notes);
                    ui.add_space(space::M);
                    if let UpdateStatus::Downloading { done, total, .. } = &status {
                        progress_bar(ui, th, *done, *total);
                        ui.add_space(space::S);
                    }
                    super::widgets::para(ui, &status.label(), 13.0, th.text);
                    if matches!(status, UpdateStatus::Available(_)) {
                        if let Some(reason) = block_reason {
                            ui.add_space(space::S);
                            super::widgets::para(ui, reason, 13.0, th.warning);
                        } else if release.asset.is_none() {
                            ui.add_space(space::S);
                            super::widgets::para(
                                ui,
                                "This release has no AetherVault.exe to install here. Use View release to download it by hand.",
                                13.0,
                                th.warning,
                            );
                        } else {
                            ui.add_space(space::S);
                            super::widgets::para(
                                ui,
                                "Installing locks your vault, downloads the new version from this project's GitHub release, checks it against the SHA-256 published with that release, and reopens AetherVault locked.",
                                13.0,
                                th.muted,
                            );
                        }
                    }
                    ui.add_space(space::L);
                    ui.horizontal(|ui| {
                        let busy = status.busy();
                        let can_install = matches!(status, UpdateStatus::Available(_))
                            && release.asset.is_some()
                            && block_reason.is_none();
                        let labels: Vec<(&str, bool)> =
                            if matches!(status, UpdateStatus::Swapping { .. }) {
                                // The swap itself: no cancel offered.
                                Vec::new()
                            } else if busy {
                                vec![("Cancel update", true)]
                            } else {
                                vec![
                                    ("View release", true),
                                    ("Later", true),
                                    ("Install update", can_install),
                                ]
                            };
                        let widths: Vec<f32> = labels
                            .iter()
                            .map(|(label, _)| {
                                super::widgets::galley(
                                    ui,
                                    label,
                                    sans(12.0, Weight::SemiBold),
                                    th.text,
                                )
                                .size()
                                .x + 2.0 * space::M
                                    + 4.0
                            })
                            .collect();
                        let total_w: f32 = widths.iter().sum::<f32>()
                            + space::S * widths.len().saturating_sub(1) as f32;
                        ui.add_space((ui.available_width() - total_w).max(0.0));
                        for (i, (label, enabled)) in labels.iter().enumerate() {
                            if i > 0 {
                                ui.add_space(space::S);
                            }
                            let mut button = Button::new(label)
                                .width(widths[i])
                                .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                                .font(sans(12.0, Weight::SemiBold))
                                .enabled(*enabled);
                            if *label == "Install update" {
                                button = button.primary();
                            }
                            if button.show(ui, th).clicked() {
                                event = Some(match *label {
                                    "Install update" => DialogAction::Install,
                                    "Later" => DialogAction::Later(release.version.clone()),
                                    "View release" => {
                                        let _ = crate::platform::open::url(&release.html_url);
                                        DialogAction::ViewRelease
                                    }
                                    _ => DialogAction::CancelDownload,
                                });
                            }
                        }
                    });
                }
                _ => {
                    dialogs::title_row(ui, th, Icon::RefreshCw, "Updates", false);
                    super::widgets::para(ui, &status.label(), 13.0, th.text);
                    if matches!(status, UpdateStatus::Failed(_)) {
                        ui.add_space(space::S);
                        super::widgets::para(ui, "Support: @AskKawaBot", 13.0, th.muted);
                    }
                    ui.add_space(space::L);
                    ui.horizontal(|ui| {
                        let w = super::widgets::galley(
                            ui,
                            "Close",
                            sans(12.0, Weight::SemiBold),
                            th.text,
                        )
                        .size()
                        .x + 2.0 * space::M
                            + 4.0;
                        ui.add_space((ui.available_width() - w).max(0.0));
                        if Button::new("Close")
                            .width(w)
                            .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                            .font(sans(12.0, Weight::SemiBold))
                            .show(ui, th)
                            .clicked()
                        {
                            event = Some(DialogAction::Close);
                        }
                    });
                }
            }
            event
        });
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
            Some(DialogAction::Close) => {
                self.dialog_open = false;
                None
            }
            // View release leaves the dialog up.
            Some(DialogAction::ViewRelease) | None => None,
        }
    }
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
fn notes(ui: &mut Ui, th: &Theme, text: &str) {
    let blocks = update::parse_notes(text);
    if blocks.is_empty() {
        super::widgets::para(ui, "No release notes were published.", 13.0, th.muted);
        return;
    }
    for block in &blocks {
        match block {
            NoteBlock::Heading(t) => {
                ui.add_space(space::S);
                super::widgets::text(ui, t, sans(15.0, Weight::Bold), th.text);
                ui.add_space(space::XS);
            }
            NoteBlock::Section(t) => {
                ui.add_space(space::S);
                super::widgets::text(ui, t, sans(13.0, Weight::SemiBold), th.accent);
                ui.add_space(space::XXS);
            }
            NoteBlock::Bullet(spans) | NoteBlock::Para(spans) => {
                let bullet = matches!(block, NoteBlock::Bullet(_));
                let mut job = egui::text::LayoutJob::default();
                job.wrap.max_width = ui.available_width().max(80.0);
                if bullet {
                    job.append(
                        "•  ",
                        0.0,
                        egui::TextFormat {
                            font_id: sans(13.0, Weight::Regular),
                            color: th.accent,
                            ..Default::default()
                        },
                    );
                }
                for span in spans {
                    let font = if span.code {
                        mono(12.0, Weight::Regular)
                    } else if span.bold {
                        sans(13.0, Weight::SemiBold)
                    } else {
                        sans(13.0, Weight::Regular)
                    };
                    job.append(
                        &span.text,
                        0.0,
                        egui::TextFormat {
                            font_id: font,
                            color: th.text,
                            ..Default::default()
                        },
                    );
                }
                let galley = ui.painter().layout_job(job);
                let (rect, _) = ui.allocate_exact_size(galley.size(), Sense::hover());
                ui.painter().galley(rect.min, galley, th.text);
                ui.add_space(space::XXS);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relaunch_failure_unblocks_quit() {
        let mut ui = UpdateUi {
            status: UpdateStatus::Swapping {
                release: Release {
                    version: "2.2.0".into(),
                    notes: String::new(),
                    html_url: update::RELEASES_PAGE.into(),
                    asset: None,
                    draft: false,
                    prerelease: false,
                },
            },
            ..Default::default()
        };
        assert!(ui.installing() && ui.swapping());
        ui.relaunch_failed();
        assert!(!ui.installing() && !ui.swapping());
        assert!(matches!(ui.status, UpdateStatus::Failed(_)));
        assert!(ui.dialog_open);
    }
}

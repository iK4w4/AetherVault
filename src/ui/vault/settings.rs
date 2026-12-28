//! Settings in three tabs — Security, Appearance, Backup & Import.
//! Each tab is one screen of compact rows; every multi-field flow
//! (change password, export, restore, import preview) opens as a
//! dialog instead of growing the page.

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Context, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::import::{ImportError, Source};
use crate::logic::strength::{self, StrengthCache};
use crate::model::{Category, VaultEntry, VaultPayload, VaultSettings};
use crate::platform::files;
use crate::service::{Service, SlotInfo};
use crate::theme::palette::{CLASSIC_ID, CLASSIC_SWATCH, PALETTES};
use crate::theme::zoom::{ZOOM_MAX, ZOOM_MIN};
use crate::ui::dialogs::{self, CredentialOutcome, CredentialSpec, CredentialState};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::jobs::Job;
use crate::ui::layout::{
    space, BTN_H, BTN_H_S, CARD_PAD, FIELD_H, ICON, ICON_S, RADIUS_CARD, RADIUS_CTRL, SELECT_H,
    TEXT_ROW_H,
};
use crate::ui::neu::{self, Depth};
use crate::ui::prefs::Prefs;
use crate::ui::style::Theme;
use crate::ui::widgets::button::{Button, Kind};
use crate::ui::widgets::field::{self, Field};
use crate::ui::widgets::meter::meter;
use crate::ui::widgets::segmented::{segmented, Seg};
use crate::ui::widgets::select::select;
use crate::ui::widgets::slider::slider;
use crate::ui::widgets::toggle::{checkbox, switch_row};
use crate::ui::wipe;
use crate::update::UpdateStatus;

/// Inline text in a horizontal row: allocate only its measured
/// width, so it never claims the row or pushes the trailing
/// control off the shared right edge.
fn inline_text(ui: &mut Ui, text: &str, font: egui::FontId, color: egui::Color32) {
    crate::ui::widgets::text(ui, text, font, color);
}

const AUTO_LOCK: [(u32, &str); 5] = [
    (1, "1 minute"),
    (5, "5 minutes"),
    (15, "15 minutes"),
    (30, "30 minutes"),
    (0, "Never (manual lock only)"),
];
/// The options for a stored value: the standard list, plus the
/// stored value itself when it is not one of them (a vault from
/// another version must show what it really holds, not a
/// neighbour). Returns (value, label) pairs and the selected row.
fn value_options(
    standard: &[(u32, &str)],
    stored: u32,
    extra_label: impl Fn(u32) -> String,
) -> (Vec<(u32, String)>, usize) {
    let mut opts: Vec<(u32, String)> = standard.iter().map(|(v, l)| (*v, l.to_string())).collect();
    if !opts.iter().any(|(v, _)| *v == stored) {
        opts.push((stored, extra_label(stored)));
    }
    let sel = opts.iter().position(|(v, _)| *v == stored).unwrap_or(0);
    (opts, sel)
}

const CLIPBOARD: [(u32, &str); 4] = [
    (10, "10 seconds"),
    (20, "20 seconds (Default)"),
    (30, "30 seconds"),
    (60, "60 seconds"),
];

#[derive(Default)]
struct PwForm {
    focused: bool,
    current: String,
    new: String,
    confirm: String,
    reveal: bool,
    current_error: String,
    new_error: String,
    confirm_error: String,
    error: String,
}

impl PwForm {
    fn wipe(&mut self) {
        for s in [
            &mut self.current,
            &mut self.new,
            &mut self.confirm,
            &mut self.current_error,
            &mut self.new_error,
            &mut self.confirm_error,
            &mut self.error,
        ] {
            wipe(s);
        }
        self.reveal = false;
        self.focused = false;
    }
}

struct Restore {
    json: Zeroizing<String>,
    exported: String,
    pw: String,
    reveal: bool,
    error: String,
    focused: bool,
}

struct Preview {
    source: Source,
    items: Vec<VaultEntry>,
    skipped: Vec<String>,
    /// Imported, but something was left behind (passkeys).
    /// Shown apart from `skipped`, never counted as failed.
    warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Verify {
    Rotate,
    Backup,
    Csv,
    Erase,
}

/// Which check ran, and the recovery key it may have produced.
type VerifyResult = (Verify, Result<Option<Zeroizing<String>>, String>);

/// How long a passed backup re-auth stays good. Backup is the
/// one verified flow with a second form after the check (choose
/// a backup password), so without a deadline the check could be
/// passed, the form left open, and the export finished much
/// later by whoever sat down next — the re-auth would prove
/// nothing about who exported. Five minutes is ample to type a
/// new password twice; after it the form closes (wiping what
/// was typed) and the check runs again. Submitting inside the
/// window is what counts: the Argon2 job and the file picker
/// that follow a timely submit are not cut off mid-flight.
const BACKUP_REAUTH_WINDOW: Duration = Duration::from_secs(5 * 60);

/// Fail closed: no recorded check is an expired check.
fn backup_reauth_expired(verified_at: Option<Instant>, now: Instant) -> bool {
    verified_at.is_none_or(|at| now.duration_since(at) >= BACKUP_REAUTH_WINDOW)
}

#[derive(Default)]
pub struct SettingsState {
    pw_form: Option<PwForm>,
    pw_job: Job<Result<(), String>>,
    verify: Option<(Verify, CredentialState)>,
    verify_job: Job<VerifyResult>,
    export: Option<PwForm>,
    /// When the backup re-auth passed; see BACKUP_REAUTH_WINDOW.
    export_verified_at: Option<Instant>,
    export_job: Job<Result<String, String>>,
    restore: Option<Restore>,
    restore_job: Job<Result<Value, String>>,
    source: usize,
    paste: Option<String>,
    /// (export text, password, error, reveal, focused)
    encrypted: Option<(Zeroizing<String>, String, String, bool, bool)>,
    /// An import was handed to the vault and its save has not
    /// reported back yet: the preview/restore form stays up
    /// (Confirm disabled) until the vault confirms the save.
    import_pending: bool,
    paste_focused: bool,
    preview_opened_frame: Option<u64>,
    decrypt_job: Job<Result<String, String>>,
    preview: Option<Preview>,
    skip_dupes: bool,
    import_error: String,
    pub slot_info: Option<SlotInfo>,
}

pub enum SettingsAction {
    ToggleTheme(bool),
    Palette(String),
    Zoom(f64),
    AutoLock(u32),
    ClipboardSeconds(u32),
    PasswordChanged,
    RecoveryRotated(Zeroizing<String>),
    /// Merge these entries; `notice` is the success toast.
    Import {
        entries: Vec<VaultEntry>,
        notice: String,
    },
    BackupSaved,
    ExportCsv,
    Erased,
    Notify(String),
    CheckUpdates,
    OpenUpdate,
    ToggleUpdateCheck(bool),
}

impl SettingsState {
    /// Any settings modal is up (change password, credential
    /// verify, export, restore, paste/encrypted import, import
    /// preview): global shortcuts must not leak behind it.
    pub fn modal_open(&self) -> bool {
        self.pw_form.is_some()
            || self.verify.is_some()
            || self.export.is_some()
            || self.restore.is_some()
            || self.paste.is_some()
            || self.encrypted.is_some()
            || self.preview.is_some()
    }

    pub fn new() -> Self {
        Self {
            skip_dupes: true,
            ..Self::default()
        }
    }

    pub fn wipe(&mut self) {
        if let Some(f) = self.pw_form.as_mut() {
            f.wipe();
        }
        if let Some(f) = self.export.as_mut() {
            f.wipe();
        }
        if let Some((_, c)) = self.verify.as_mut() {
            c.clear();
        }
        if let Some(r) = self.restore.as_mut() {
            wipe(&mut r.pw);
            wipe(&mut r.exported);
            wipe(&mut r.error);
        }
        if let Some(p) = self.paste.as_mut() {
            wipe(p);
        }
        if let Some((_, pw, error, _, _)) = self.encrypted.as_mut() {
            wipe(pw);
            wipe(error);
        }
        // The import preview holds whole entries plus the
        // skipped/warning lines (entry titles): wipe them all.
        if let Some(p) = self.preview.as_mut() {
            for e in &mut p.items {
                super::wipe_entry(e);
            }
            p.skipped.iter_mut().for_each(wipe);
            p.warnings.iter_mut().for_each(wipe);
        }
        wipe(&mut self.import_error);
        // Jobs reset via Self::new() below: dropping each
        // receiver means a result landing after lock is never
        // polled into the next session.
        *self = Self::new();
    }

    /// The vault reports that an import could not be saved.
    pub fn import_failed(&mut self, message: &str) {
        // The preview/restore form is still here; the user can
        // simply try Confirm again.
        self.import_pending = false;
        self.import_error = message.to_string();
    }

    /// The vault saved the import: now the preview may go.
    pub fn import_succeeded(&mut self) {
        self.import_pending = false;
        self.preview = None;
        self.preview_opened_frame = None;
        self.restore = None;
        self.import_error.clear();
    }
}

/// `btn_w` is the trailing button's width, reserved up front so
/// the title/body column can never run underneath it (the old
/// fixed 250 reserve both wasted space and, via the 160 floor,
/// let long titles paint over the button on narrow windows).
fn row(
    ui: &mut Ui,
    th: &Theme,
    icon: Icon,
    title: &str,
    body: &str,
    btn_w: f32,
    add: impl FnOnce(&mut Ui),
) {
    // Every settings row shares this geometry: M inset, BTN_H
    // icon tile, M gap, text column, M gap, control column whose
    // right edge is the row's inner right edge.
    let w = ui.available_width();
    let bg = ui.painter().add(egui::Shape::Noop);
    let r = egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(space::M as i8, space::M as i8))
        .show(ui, |ui| {
            ui.set_width(w - 2.0 * space::M);
            ui.horizontal(|ui| {
                let (ir, _) = ui.allocate_exact_size(Vec2::splat(BTN_H), Sense::hover());
                neu::surface(ui.painter(), th, ir, RADIUS_CTRL, Depth::RaisedXs, th.bg);
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(ir.center(), Vec2::splat(ICON)),
                    icon,
                    th.accent,
                    false,
                    th.bg,
                );
                ui.add_space(space::M);
                let text_w = (w - 2.0 * space::M - BTN_H - space::M - btn_w - space::M).max(120.0);
                ui.vertical(|ui| {
                    ui.set_width(text_w);
                    crate::ui::widgets::text(ui, title, sans(14.0, Weight::SemiBold), th.text);
                    ui.add_space(space::XXS);
                    crate::ui::widgets::para(ui, body, 12.0, th.muted);
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), add);
            });
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, r.response.rect, RADIUS_CARD, Depth::InsetSm, th.bg),
    );
    ui.add_space(space::S);
}

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut Ui,
    th: &Theme,
    st: &mut SettingsState,
    prefs: &mut Prefs,
    settings: &VaultSettings,
    entries: &[VaultEntry],
    svc: &Arc<Service>,
    via_recovery: bool,
    cache: &StrengthCache,
    update_status: &UpdateStatus,
) -> Option<SettingsAction> {
    let ctx = ui.ctx().clone();
    let mut action = poll(st, entries, svc);
    if st.slot_info.is_none() {
        st.slot_info = svc.slot_info();
    }
    let full = ui.available_width();
    let w = full.min(800.0);
    let rest_h = (ui.available_height() - space::XXS - FIELD_H - space::L).max(80.0);
    ui.add_space(space::XXS);
    let top = ui.cursor().min;
    let column = Rect::from_min_size(
        Pos2::new(ui.max_rect().left() + (full - w) / 2.0, top.y),
        Vec2::new(w, ui.available_height()),
    );
    ui.scope_builder(egui::UiBuilder::new().max_rect(column), |ui| {
        let segs = [
            Seg {
                label: "Security",
                icon: Some(Icon::Shield),
            },
            Seg {
                label: "Appearance",
                icon: Some(Icon::Palette),
            },
            Seg {
                label: "Backup & Import",
                icon: Some(Icon::FileUp),
            },
        ];
        if let Some(i) = segmented(
            ui,
            th,
            Id::unique("settings-tabs"),
            &segs,
            prefs.settings_tab as usize,
            FIELD_H,
            true,
        ) {
            if i as u8 != prefs.settings_tab {
                prefs.settings_tab = i as u8;
                prefs.save();
                st.import_error.clear();
            }
        }
        ui.add_space(space::L);
        let bg = ui.painter().add(egui::Shape::Noop);
        let card = egui::Frame::NONE
            .inner_margin(egui::Margin::same(CARD_PAD as i8))
            .show(ui, |ui| {
                ui.set_width(w - 2.0 * CARD_PAD);
                // The card fills the space under the tabs on
                // every tab, so switching tabs never jumps.
                ui.set_min_height((rest_h - 2.0 * CARD_PAD).max(40.0));
                ScrollArea::vertical()
                    .id_salt(("settings-body", prefs.settings_tab))
                    .max_height((rest_h - 2.0 * CARD_PAD).max(40.0))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Reserve the scrollbar column so section
                        // headers and control right edges keep one
                        // column whether it shows or not.
                        ui.set_width(w - 2.0 * CARD_PAD - space::S);
                        let a = match prefs.settings_tab {
                            0 => security(ui, th, st, prefs, settings, update_status),
                            1 => appearance(ui, th, prefs),
                            _ => backup(ui, th, st, settings),
                        };
                        if a.is_some() {
                            action = a;
                        }
                    });
            });
        ui.painter().set(
            bg,
            neu::surface_shape(th, card.response.rect, RADIUS_CARD, Depth::Raised, th.bg),
        );
    });
    if let Some(a) = dialogs_layer(&ctx, th, st, svc, via_recovery, entries, cache) {
        action = Some(a);
    }
    action
}

fn header(ui: &mut Ui, th: &Theme, title: &str, subtitle: &str) {
    // Same left edge as every section below it; the subtitle
    // wraps inside the column instead of truncating.
    crate::ui::widgets::text(ui, title, sans(18.0, Weight::SemiBold), th.text);
    ui.add_space(space::XXS);
    crate::ui::widgets::para(ui, subtitle, 12.0, th.muted);
    ui.add_space(space::L);
}

fn security(
    ui: &mut Ui,
    th: &Theme,
    st: &mut SettingsState,
    prefs: &Prefs,
    settings: &VaultSettings,
    update_status: &UpdateStatus,
) -> Option<SettingsAction> {
    let mut action = None;
    header(
        ui,
        th,
        "Security",
        "Updates, master password, recovery key, and automatic locking",
    );
    if let Some(a) = updates(ui, th, prefs, update_status) {
        action = Some(a);
    }
    row(
        ui,
        th,
        Icon::KeyRound,
        "Master Password",
        "Change the password you use to unlock your vault. Your saved entries stay as they are.",
        96.0,
        |ui| {
            if Button::new("Change…")
                .size(BTN_H_S, space::M, RADIUS_CTRL)
                .show(ui, th)
                .clicked()
            {
                st.pw_form = Some(PwForm::default());
            }
        },
    );
    row(
        ui,
        th,
        Icon::ShieldCheck,
        "Emergency Recovery Key",
        "Make a new recovery key. Your old key stops working right away.",
        126.0,
        |ui| {
            if Button::new("Regenerate…")
                .size(BTN_H_S, space::M, RADIUS_CTRL)
                .show(ui, th)
                .clicked()
            {
                st.verify = Some((Verify::Rotate, CredentialState::default()));
            }
        },
    );
    crate::ui::widgets::two_columns(ui, space::M, 500.0, |col, i| {
        if i == 0 {
            field::label(col, th, "Auto-Lock When Idle");
            let (opts, sel) = value_options(&AUTO_LOCK, settings.auto_lock_minutes, |m| {
                if m == 1 {
                    "1 minute".to_string()
                } else {
                    format!("{m} minutes")
                }
            });
            let labels: Vec<&str> = opts.iter().map(|(_, l)| l.as_str()).collect();
            if let Some(i) = select(col, th, Id::unique("autolock"), &labels, sel) {
                action = Some(SettingsAction::AutoLock(opts[i].0));
            }
        } else {
            field::label(col, th, "Clear Clipboard After Copying");
            let (opts, sel) = value_options(&CLIPBOARD, settings.clipboard_clear_seconds, |sec| {
                format!("{sec} seconds")
            });
            let labels: Vec<&str> = opts.iter().map(|(_, l)| l.as_str()).collect();
            if let Some(i) = select(col, th, Id::unique("clipboard"), &labels, sel) {
                action = Some(SettingsAction::ClipboardSeconds(opts[i].0));
            }
        }
    });
    ui.add_space(space::XL);
    crate::ui::widgets::text(
        ui,
        "Unlock Protection (Advanced)",
        sans(12.0, Weight::Medium),
        th.muted,
    );
    ui.add_space(space::XS);
    let info = st.slot_info.as_ref().map_or_else(
        || "Checking…".to_string(),
        |s| {
            let mut t = format!("Master password: {}", s.password_slot);
            if let Some(r) = &s.recovery_slot {
                t.push_str(&format!(" · Recovery key: {r}"));
            }
            t
        },
    );
    crate::ui::widgets::para(ui, &info, 12.0, th.text);
    action
}

/// Updates, grouped in one card at the top of Security:
/// version, status, last checked, Check now / View changes,
/// and the startup-check toggle. Installing happens in the
/// notes dialog the shell owns, so the changes are read first.
fn updates(
    ui: &mut Ui,
    th: &Theme,
    prefs: &Prefs,
    status: &UpdateStatus,
) -> Option<SettingsAction> {
    let mut action = None;
    let available = matches!(status, UpdateStatus::Available(_));
    let busy = status.busy();
    let w = ui.available_width();
    let bg = ui.painter().add(egui::Shape::Noop);
    let r = egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(space::M as i8, space::M as i8))
        .show(ui, |ui| {
            ui.set_width(w - 2.0 * space::M);
            ui.horizontal(|ui| {
                let (ir, _) = ui.allocate_exact_size(Vec2::splat(BTN_H), Sense::hover());
                neu::surface(ui.painter(), th, ir, RADIUS_CTRL, Depth::RaisedXs, th.bg);
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(ir.center(), Vec2::splat(ICON)),
                    Icon::Download,
                    th.accent,
                    false,
                    th.bg,
                );
                ui.add_space(space::M);
                // Reserve the buttons' column up front so the
                // status text can never run underneath them.
                let btn_reserve = if available { 272.0 } else { 124.0 };
                let text_w = (w - 2.0 * space::M - BTN_H - space::M - btn_reserve).max(140.0);
                ui.vertical(|ui| {
                    ui.set_width(text_w);
                    crate::ui::widgets::text(ui, "Updates", sans(14.0, Weight::SemiBold), th.text);
                    ui.add_space(space::XXS);
                    crate::ui::widgets::para(
                        ui,
                        &format!(
                            "Version {} · {}",
                            crate::update::CURRENT_VERSION,
                            status.label()
                        ),
                        12.0,
                        th.muted,
                    );
                    let last = crate::update::last_checked_ms();
                    let last_line = if last > 0 {
                        format!(
                            "Last checked: {}",
                            crate::platform::time::date_time(last)
                        )
                    } else {
                        "Last checked: never".to_string()
                    };
                    crate::ui::widgets::para(ui, &last_line, 12.0, th.muted);
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if available
                        && Button::new("View changes")
                            .primary()
                            .size(BTN_H_S, space::M, RADIUS_CTRL)
                            .show(ui, th)
                            .clicked()
                    {
                        action = Some(SettingsAction::OpenUpdate);
                    }
                    if available {
                        ui.add_space(space::XS);
                    }
                    if Button::new(if busy { "Checking…" } else { "Check now" })
                        .size(BTN_H_S, space::M, RADIUS_CTRL)
                        .enabled(!busy)
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(SettingsAction::CheckUpdates);
                    }
                });
            });
            ui.add_space(space::M);
            let mut check_on_start = prefs.update_check;
            if switch_row(
                ui,
                th,
                &mut check_on_start,
                "Check for updates at startup",
                Some("Asks GitHub for the latest release. Nothing about your vault is sent. Updates install only when you choose."),
                true,
            )
            .clicked()
            {
                action = Some(SettingsAction::ToggleUpdateCheck(check_on_start));
            }
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, r.response.rect, RADIUS_CARD, Depth::InsetSm, th.bg),
    );
    ui.add_space(space::S);
    action
}

fn appearance(ui: &mut Ui, th: &Theme, prefs: &mut Prefs) -> Option<SettingsAction> {
    let mut action = None;
    header(ui, th, "Appearance", "Colors, light or dark, and text size");
    if let Some(i) = segmented(
        ui,
        th,
        Id::unique("theme-mode"),
        &[
            Seg {
                label: "Soft Light",
                icon: Some(Icon::Sun),
            },
            Seg {
                label: "Soft Dark",
                icon: Some(Icon::Moon),
            },
        ],
        usize::from(prefs.dark),
        FIELD_H,
        true,
    ) {
        if (i == 1) != prefs.dark {
            action = Some(SettingsAction::ToggleTheme(i == 1));
        }
    }
    ui.add_space(space::XL);
    // Zoom: steppers, slider, reset; the value commits on release.
    let id = Id::unique("zoom-draft");
    let committed = (prefs.zoom * 100.0).round() as i32;
    // A leftover draft only counts while the committed zoom is
    // still the one it was drafted from; coming back after the
    // zoom changed elsewhere resyncs instead of reviving it.
    let mut draft = ui
        .data(|d| d.get_temp::<(i32, i32)>(id))
        .filter(|(_, base)| *base == committed)
        .map_or(committed, |(draft, _)| draft);
    ui.horizontal(|ui| {
        inline_text(ui, "Interface Zoom", sans(14.0, Weight::Medium), th.text);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // The reset slot is always reserved, so the % label
            // never shifts when Reset enables. Reset means the
            // fresh-install default: 125%.
            let reset_w = 118.0;
            ui.allocate_ui_with_layout(
                Vec2::new(reset_w, TEXT_ROW_H),
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    if Button::new("Reset to 125%")
                        .kind(Kind::Link)
                        .width(reset_w)
                        .size(TEXT_ROW_H, space::XXS, space::XS)
                        .font(sans(12.0, Weight::SemiBold))
                        .enabled(draft != 125)
                        .show(ui, th)
                        .clicked()
                    {
                        draft = 125;
                        action = Some(SettingsAction::Zoom(1.25));
                    }
                },
            );
            ui.add_space(space::XS);
            inline_text(
                ui,
                &format!("{draft}%"),
                mono(14.0, Weight::SemiBold),
                th.accent,
            );
        });
    });
    ui.add_space(space::S);
    ui.horizontal(|ui| {
        let lo = (ZOOM_MIN * 100.0) as i32;
        let hi = (ZOOM_MAX * 100.0) as i32;
        if Button::icon_only(Icon::Minus, BTN_H_S)
            .icon_size(ICON_S)
            .tooltip("Zoom out 5%")
            .show(ui, th)
            .clicked()
        {
            draft = (draft - 5).clamp(lo, hi);
            action = Some(SettingsAction::Zoom(f64::from(draft) / 100.0));
        }
        ui.add_space(space::S);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width() - BTN_H_S - space::S);
            // Centre the 28pt slider track on the stepper row.
            ui.add_space(space::XXS);
            let out = slider(
                ui,
                th,
                Id::unique("zoom-slider"),
                "Zoom",
                &mut draft,
                lo,
                hi,
            );
            if out.released {
                action = Some(SettingsAction::Zoom(f64::from(draft) / 100.0));
            }
            ui.horizontal(|ui| {
                let w = ui.available_width();
                for t in [80, 100, 125, 150] {
                    let frac = (t - lo) as f32 / (hi - lo) as f32;
                    let x = 11.0 + frac * (w - 22.0);
                    let g = crate::ui::widgets::galley(
                        ui,
                        &format!("{t}%"),
                        mono(11.0, Weight::Regular),
                        th.subtle,
                    );
                    // Hit rect at least TARGET_MIN in both
                    // dimensions (the label + 6 measured ~19 tall,
                    // under the app's own 24pt minimum); the label
                    // stays centred, so nothing moves visually.
                    let r = Rect::from_center_size(
                        Pos2::new(ui.min_rect().left() + x, ui.min_rect().top() + 12.0),
                        (g.size() + Vec2::splat(6.0))
                            .max(Vec2::splat(crate::ui::layout::TARGET_MIN)),
                    );
                    let resp = ui
                        .interact(r, Id::unique(("zoom-tick", t)), Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    ui.painter().galley(
                        r.center() - g.size() / 2.0,
                        g,
                        if resp.hovered() { th.accent } else { th.subtle },
                    );
                    if resp.has_focus() {
                        crate::ui::widgets::focus_ring(ui, th, r, 6.0);
                    }
                    crate::ui::widgets::name_widget(
                        &resp,
                        egui::Role::Button,
                        true,
                        &format!("Zoom {t}%"),
                    );
                    if resp.clicked() {
                        draft = t;
                        action = Some(SettingsAction::Zoom(f64::from(t) / 100.0));
                    }
                }
                ui.allocate_exact_size(Vec2::new(w, TEXT_ROW_H), Sense::hover());
            });
        });
        ui.add_space(space::S);
        if Button::icon_only(Icon::Plus, BTN_H_S)
            .icon_size(ICON_S)
            .tooltip("Zoom in 5%")
            .show(ui, th)
            .clicked()
        {
            draft = (draft + 5).clamp(lo, hi);
            action = Some(SettingsAction::Zoom(f64::from(draft) / 100.0));
        }
    });
    if matches!(action, Some(SettingsAction::Zoom(_))) || draft == committed {
        ui.data_mut(|d| d.remove::<(i32, i32)>(id));
    } else {
        ui.data_mut(|d| d.insert_temp(id, (draft, committed)));
    }
    ui.add_space(space::XL);
    crate::ui::widgets::text(ui, "Color Theme", sans(14.0, Weight::Medium), th.text);
    ui.add_space(space::XXS);
    crate::ui::widgets::para(
        ui,
        "Pick a color theme. It applies to the whole app, in both light and dark mode.",
        12.0,
        th.muted,
    );
    ui.add_space(space::S);
    let cards: Vec<(&str, &str, Vec<&str>)> =
        std::iter::once((CLASSIC_ID, "Classic", CLASSIC_SWATCH.to_vec()))
            .chain(PALETTES.iter().map(|p| (p.id, p.name, p.slots.to_vec())))
            .collect();
    let cols = palette_columns(ui.available_width());
    let gap = space::S;
    let cw = (ui.available_width() - gap * (cols as f32 - 1.0)) / cols as f32;
    for chunk in cards.chunks(cols) {
        ui.horizontal(|ui| {
            for (n, (id, name, swatch)) in chunk.iter().enumerate() {
                if n > 0 {
                    ui.add_space(gap);
                }
                let selected = prefs.palette == *id;
                let (r, resp) = ui.allocate_exact_size(
                    Vec2::new(cw, space::S + TEXT_ROW_H + space::XS + TEXT_ROW_H),
                    Sense::click(),
                );
                let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                neu::surface(
                    ui.painter(),
                    th,
                    r,
                    RADIUS_CTRL,
                    if selected {
                        Depth::InsetSm
                    } else {
                        Depth::RaisedXs
                    },
                    th.bg,
                );
                let bar = Rect::from_min_max(
                    r.min + Vec2::new(space::S, space::S),
                    Pos2::new(r.right() - space::S, r.top() + space::S + TEXT_ROW_H),
                );
                let seg = bar.width() / swatch.len() as f32;
                let mut mesh = egui::epaint::Mesh::default();
                let colors: Vec<egui::Color32> = swatch
                    .iter()
                    .map(|h| {
                        let c = crate::theme::palette::Rgb::parse(h).0;
                        egui::Color32::from_rgb(c[0], c[1], c[2])
                    })
                    .collect();
                for (i, c) in colors.iter().enumerate() {
                    let x0 = bar.left() + seg * i as f32;
                    let next = colors.get(i + 1).copied().unwrap_or(*c);
                    let base = mesh.vertices.len() as u32;
                    mesh.colored_vertex(Pos2::new(x0, bar.top()), *c);
                    mesh.colored_vertex(Pos2::new(x0 + seg, bar.top()), next);
                    mesh.colored_vertex(Pos2::new(x0 + seg, bar.bottom()), next);
                    mesh.colored_vertex(Pos2::new(x0, bar.bottom()), *c);
                    mesh.add_triangle(base, base + 1, base + 2);
                    mesh.add_triangle(base, base + 2, base + 3);
                }
                ui.painter()
                    .with_clip_rect(bar)
                    .add(egui::Shape::mesh(mesh));
                crate::ui::widgets::text_in(
                    ui,
                    Rect::from_min_max(
                        Pos2::new(
                            r.left() + space::S,
                            r.top() + space::S + TEXT_ROW_H + space::XS,
                        ),
                        Pos2::new(r.right() - space::S, r.bottom() - space::XXS),
                    ),
                    name,
                    sans(12.0, Weight::SemiBold),
                    if selected { th.accent } else { th.text },
                );
                if selected {
                    ui.painter().rect_stroke(
                        r.shrink(1.0),
                        RADIUS_CTRL - 1.0,
                        egui::Stroke::new(2.0, th.accent),
                        egui::StrokeKind::Inside,
                    );
                }
                if resp.has_focus() {
                    crate::ui::widgets::focus_ring(ui, th, r, RADIUS_CTRL);
                }
                crate::ui::widgets::name_toggle(
                    &resp,
                    egui::Role::RadioButton,
                    true,
                    selected,
                    &format!("{name} theme"),
                );
                if resp.clicked() && !selected {
                    action = Some(SettingsAction::Palette(id.to_string()));
                }
            }
        });
        ui.add_space(gap);
    }
    action
}

fn backup(
    ui: &mut Ui,
    th: &Theme,
    st: &mut SettingsState,
    settings: &VaultSettings,
) -> Option<SettingsAction> {
    header(
        ui,
        th,
        "Backup & Import",
        "Save a backup, bring entries in, or take them out",
    );
    let last = settings.last_backup_at.map_or_else(
        || "You haven't saved a backup yet.".to_string(),
        |t| format!("Last backup: {}", crate::platform::time::short_date(t)),
    );
    row(
        ui,
        th,
        Icon::Download,
        "Save an Encrypted Backup (.aevbackup)",
        &last,
        96.0,
        |ui| {
            if Button::new("Export…")
                .primary()
                .size(BTN_H_S, space::M, RADIUS_CTRL)
                .show(ui, th)
                .clicked()
            {
                // Same re-auth gate as CSV export: prove the
                // master password (or recovery key) before the
                // backup-password form opens.
                st.verify = Some((Verify::Backup, CredentialState::default()));
            }
        },
    );
    row(
        ui,
        th,
        Icon::Upload,
        "Restore From a Backup",
        "Bring back entries from a backup file you saved earlier. They'll be added to this vault.",
        126.0,
        |ui| {
            if Button::new("Choose File…")
                .size(BTN_H_S, space::M, RADIUS_CTRL)
                .show(ui, th)
                .clicked()
            {
                pick_restore(st);
            }
        },
    );
    // Import: one picker, then one way in — a file or pasted text.
    let w = ui.available_width();
    let bg = ui.painter().add(egui::Shape::Noop);
    let r = egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(space::M as i8, space::M as i8))
        .show(ui, |ui| {
            ui.set_width(w - 2.0 * space::M);
            crate::ui::widgets::text(
                ui,
                "Import From Another App",
                sans(14.0, Weight::SemiBold),
                th.text,
            );
            ui.add_space(space::S);
            let labels: Vec<&str> = Source::ALL.iter().map(|s| s.label()).collect();
            // Buttons need ~270pt; below that the picker would be
            // squeezed to a sliver, so stack: picker full width,
            // then the two buttons sharing a row.
            if ui.available_width() < 560.0 {
                if let Some(i) = select(ui, th, Id::unique("import-source"), &labels, st.source) {
                    st.source = i;
                    st.import_error.clear();
                }
                ui.add_space(space::S);
                ui.horizontal(|ui| {
                    let bw = (ui.available_width() - space::XS) / 2.0;
                    if Button::new("Choose File…")
                        .icon(Icon::FileUp)
                        .width(bw)
                        .size(BTN_H, 0.0, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        pick_import(st);
                    }
                    ui.add_space(space::XS);
                    if Button::new("Paste Text…")
                        .icon(Icon::ClipboardPaste)
                        .width(bw)
                        .size(BTN_H, 0.0, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        st.paste = Some(String::new());
                        st.paste_focused = false;
                        st.import_error.clear();
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    // Select + two fixed-width buttons share
                    // SELECT_H top/bottom edges and the right edge.
                    ui.vertical(|ui| {
                        ui.set_width(ui.available_width() - 2.0 * 136.0 - 2.0 * space::S);
                        if let Some(i) =
                            select(ui, th, Id::unique("import-source"), &labels, st.source)
                        {
                            st.source = i;
                            st.import_error.clear();
                        }
                    });
                    ui.add_space(space::S);
                    if Button::new("Choose File…")
                        .icon(Icon::FileUp)
                        .width(136.0)
                        .size(SELECT_H, 0.0, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        pick_import(st);
                    }
                    ui.add_space(space::S);
                    if Button::new("Paste Text…")
                        .icon(Icon::ClipboardPaste)
                        .width(136.0)
                        .size(SELECT_H, 0.0, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        st.paste = Some(String::new());
                        st.paste_focused = false;
                        st.import_error.clear();
                    }
                });
            }
            if !st.import_error.is_empty() {
                field::message(ui, th.danger, &st.import_error);
            }
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, r.response.rect, RADIUS_CARD, Depth::InsetSm, th.bg),
    );
    ui.add_space(space::S);
    row(ui, th, Icon::FileText, "Export as Plain CSV (Not Protected)", "Saves your entries to a CSV file that anyone can read, with no password on it. It includes card PINs and all tags. Entries in Trash and old passwords aren't included. Only use it to move to another app, then delete the file.", 116.0, |ui| {
        if Button::new("Export CSV…").size(BTN_H_S, space::M, RADIUS_CTRL).show(ui, th).clicked() {
            st.verify = Some((Verify::Csv, CredentialState::default()));
        }
    });
    row(
        ui,
        th,
        Icon::TriangleAlert,
        "Erase Local Vault",
        "Permanently deletes your vault and everything in it from this computer, including a copy beside the app that opens with the same password or recovery key.",
        102.0,
        |ui| {
            if Button::new("Erase…")
                .kind(Kind::Neu)
                .color(th.danger)
                .icon(Icon::Trash)
                .size(BTN_H_S, space::M, RADIUS_CTRL)
                .show(ui, th)
                .clicked()
            {
                st.verify = Some((Verify::Erase, CredentialState::default()));
            }
        },
    );
    None
}

fn pick_restore(st: &mut SettingsState) {
    let Some(path) = files::open(
        "Restore from backup",
        &files::Filter {
            name: "AetherVault backup",
            extensions: &["aevbackup", "json"],
        },
    ) else {
        return;
    };
    match files::read_text(&path) {
        Ok(text) => {
            let v: Option<Value> = serde_json::from_str(&text).ok();
            let ok = v.as_ref().is_some_and(|v| {
                v.get("app").and_then(Value::as_str) == Some("AetherVault")
                    && matches!(
                        v.get("format").and_then(Value::as_str),
                        Some("aev-backup-v1" | "aev-backup-v2")
                    )
            });
            if !ok {
                st.import_error = "That file isn't an AetherVault backup. Pick a .aevbackup file you saved from AetherVault.".into();
                return;
            }
            let exported = v
                .as_ref()
                .and_then(|v| crate::import::time::parse_imported_time(v.get("exportedAt")))
                .map_or_else(
                    || "an unknown date".to_string(),
                    crate::platform::time::date_time,
                );
            st.restore = Some(Restore {
                json: Zeroizing::new(text),
                exported,
                pw: String::new(),
                reveal: false,
                error: String::new(),
                focused: false,
            });
        }
        Err(e) => st.import_error = e,
    }
}

fn pick_import(st: &mut SettingsState) {
    let source = Source::ALL[st.source];
    let Some(path) = files::open(
        &format!("Import from {}", source.short()),
        &files::Filter {
            name: source.short(),
            extensions: source.extensions(),
        },
    ) else {
        return;
    };
    match files::read_text(&path) {
        Ok(text) => parse_import(st, source, &Zeroizing::new(text)),
        Err(e) => st.import_error = e,
    }
}

fn parse_import(st: &mut SettingsState, source: Source, text: &str) {
    st.import_error.clear();
    match source.import(text) {
        Ok(r) if r.entries.is_empty() && r.skipped.is_empty() && r.warnings.is_empty() => st
            .import_error =
            "No entries were found in that file. Check you picked the right export and try again."
                .into(),
        Ok(r) => {
            st.preview = Some(Preview {
                source,
                items: r.entries,
                skipped: r.skipped,
                warnings: r.warnings,
            });
            st.paste = None;
        }
        Err(ImportError::EncryptedBitwarden) => {
            st.encrypted = Some((
                Zeroizing::new(text.to_string()),
                String::new(),
                String::new(),
                false,
                false,
            ));
            st.paste = None;
        }
        Err(ImportError::Message(m)) => st.import_error = m,
    }
}

fn poll(st: &mut SettingsState, entries: &[VaultEntry], svc: &Service) -> Option<SettingsAction> {
    // Worker failures flatten into each job's own error slot (or
    // a toast when its form is already gone): never silence.
    if let Some(r) = st.pw_job.poll().map(|r| r.and_then(|x| x)) {
        match r {
            Ok(()) => {
                if let Some(f) = st.pw_form.as_mut() {
                    f.wipe();
                }
                st.pw_form = None;
                st.slot_info = None;
                return Some(SettingsAction::PasswordChanged);
            }
            Err(e) => {
                if let Some(f) = st.pw_form.as_mut() {
                    if e.to_lowercase().contains("weak") || e.contains("at least 8") {
                        f.new_error = e;
                    } else if e.to_lowercase().contains("incorrect")
                        || e.to_lowercase().contains("invalid")
                    {
                        f.current_error = "That current password isn't right. Try again.".into();
                        wipe(&mut f.current);
                    } else {
                        f.error = e;
                    }
                } else {
                    return Some(SettingsAction::Notify(e));
                }
            }
        }
    }
    match st.verify_job.poll() {
        Some(Err(e)) => {
            if let Some((_, c)) = st.verify.as_mut() {
                c.busy = false;
                c.error = e;
                wipe(&mut c.secret);
            } else {
                return Some(SettingsAction::Notify(e));
            }
        }
        Some(Ok((which, r))) => match r {
            Ok(key) => {
                if let Some((_, c)) = st.verify.as_mut() {
                    c.clear();
                }
                st.verify = None;
                if which == Verify::Backup {
                    st.export_verified_at = Some(Instant::now());
                }
                match which {
                    Verify::Rotate => {
                        st.slot_info = None;
                        if let Some(k) = key {
                            return Some(SettingsAction::RecoveryRotated(k));
                        }
                    }
                    Verify::Backup => st.export = Some(PwForm::default()),
                    Verify::Csv => return Some(SettingsAction::ExportCsv),
                    Verify::Erase => return Some(SettingsAction::Erased),
                }
            }
            Err(e) => {
                if let Some((_, c)) = st.verify.as_mut() {
                    c.busy = false;
                    c.error = e;
                    wipe(&mut c.secret);
                } else {
                    return Some(SettingsAction::Notify(e));
                }
            }
        },
        None => {}
    }
    if let Some(r) = st.export_job.poll().map(|r| r.and_then(|x| x)) {
        match r {
            Ok(json) => {
                let json = Zeroizing::new(json);
                let name = format!(
                    "aethervault-backup-{}.aevbackup",
                    &crate::vault::backup::iso8601_utc(crate::vault::now_unix())[..10]
                );
                if let Some(f) = st.export.as_mut() {
                    f.wipe();
                }
                st.export = None;
                st.export_verified_at = None;
                let picked = match files::save_outcome(
                    "Save backup",
                    &files::Filter {
                        name: "AetherVault backup",
                        extensions: &["aevbackup"],
                    },
                    &name,
                ) {
                    files::SaveOutcome::Picked(path) => Some(path),
                    files::SaveOutcome::Cancelled => None,
                    files::SaveOutcome::Refused => {
                        return Some(SettingsAction::Notify(files::SAVE_REFUSED_MESSAGE.into()));
                    }
                };
                if let Some(path) = picked {
                    // The native dialog blocked the UI while
                    // auto-lock kept running: if the vault
                    // locked meanwhile, write nothing.
                    if !svc.is_unlocked() {
                        return Some(SettingsAction::Notify(
                            "Your vault locked while you were choosing a file, so the backup wasn't saved. Unlock and export again.".into(),
                        ));
                    }
                    return Some(match files::write_atomic_verified(&path, json.as_bytes()) {
                        Ok(()) => SettingsAction::BackupSaved,
                        Err(_) => SettingsAction::Notify("Couldn't save a good backup file — the saved file didn't check out. Check the folder isn't read-only, then try again.".into()),
                    });
                }
            }
            Err(e) => {
                if let Some(f) = st.export.as_mut() {
                    f.error = e;
                } else {
                    return Some(SettingsAction::Notify(e));
                }
            }
        }
    }
    if let Some(r) = st.restore_job.poll().map(|r| r.and_then(|x| x)) {
        match r {
            Ok(v) => {
                let payload = VaultPayload::from_json(&v);
                // Honest counts: a backup whose entries
                // are all older/equal changes nothing, and the
                // notice must not claim they were restored.
                let (added, updated, unchanged, added_trashed) =
                    crate::logic::entry_ops::restore_counts(
                        entries,
                        &payload.entries,
                        crate::logic::ids::now_ms(),
                    );
                let mut notice = format!(
                    "Backup restored: {added} added, {updated} updated, {unchanged} already up to date."
                );
                if added_trashed > 0 {
                    notice.push_str(&format!(
                        " {added_trashed} of the added {} in Trash.",
                        if added_trashed == 1 {
                            "entry is"
                        } else {
                            "entries are"
                        }
                    ));
                }
                // Kept until the vault confirms the save
                // (import_succeeded / import_failed).
                st.import_pending = true;
                return Some(SettingsAction::Import {
                    entries: payload.entries.clone(),
                    notice,
                });
            }
            Err(e) => {
                if let Some(rs) = st.restore.as_mut() {
                    rs.error = e;
                    wipe(&mut rs.pw);
                } else {
                    return Some(SettingsAction::Notify(e));
                }
            }
        }
    }
    if let Some(r) = st.decrypt_job.poll().map(|r| r.and_then(|x| x)) {
        match r {
            Ok(plain) => {
                let plain = Zeroizing::new(plain);
                st.encrypted = None;
                parse_import(st, Source::Bitwarden, &plain);
            }
            Err(e) => {
                if let Some((_, pw, err, _, focused)) = st.encrypted.as_mut() {
                    *focused = false;
                    *err = e;
                    wipe(pw);
                } else {
                    return Some(SettingsAction::Notify(e));
                }
            }
        }
    }
    None
}

fn dialogs_layer(
    ctx: &Context,
    th: &Theme,
    st: &mut SettingsState,
    svc: &Arc<Service>,
    via_recovery: bool,
    entries: &[VaultEntry],
    cache: &StrengthCache,
) -> Option<SettingsAction> {
    let mut action = None;
    // Change / set master password.
    if let Some(f) = st.pw_form.as_mut() {
        let busy = st.pw_job.busy();
        let title = if via_recovery {
            "Set New Master Password"
        } else {
            "Change Master Password"
        };
        let mut submit = false;
        let mut cancel = false;
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("change-pw"), 480.0, |ui| {
            dialogs::title_row(ui, th, Icon::KeyRound, title, false);
            let mut reveal = f.reveal;
            let first = !f.focused;
            f.focused = true;
            let mut entered = false;
            if !via_recovery {
                field::label(ui, th, "Current Master Password");
                let o = Field::new("cur-pw", &mut f.current)
                    .hint("Enter current master password")
                    .password(&mut reveal)
                    .error(!f.current_error.is_empty())
                    .enabled(!busy)
                    .focus(first)
                    .show(ui, th);
                entered |= o.submitted;
                if !f.current_error.is_empty() {
                    field::message(ui, th.danger, &f.current_error);
                }
                ui.add_space(space::S);
            }
            field::label(ui, th, "New Master Password");
            // In recovery mode there is no current-password field
            // to carry the eye, so the new-password field gets it.
            let o = if via_recovery {
                Field::new("new-pw", &mut f.new)
                    .hint("Minimum 8 characters")
                    .password(&mut reveal)
                    .error(!f.new_error.is_empty())
                    .enabled(!busy)
                    .focus(first)
                    .show(ui, th)
            } else {
                Field::new("new-pw", &mut f.new)
                    .hint("Minimum 8 characters")
                    .masked(!reveal)
                    .error(!f.new_error.is_empty())
                    .enabled(!busy)
                    .show(ui, th)
            };
            if o.changed {
                f.new_error.clear();
            }
            entered |= o.submitted;
            if !f.new.is_empty() {
                ui.add_space(space::XS);
                let s = cache.get(&f.new, &[]);
                meter(ui, th, Some(&s), false);
            }
            if !f.new_error.is_empty() {
                field::message(ui, th.danger, &f.new_error);
            }
            ui.add_space(space::M);
            field::label(ui, th, "Confirm New Master Password");
            let o2 = Field::new("confirm-pw", &mut f.confirm)
                .hint("Re-enter new master password")
                .masked(!reveal)
                .error(!f.confirm_error.is_empty())
                .enabled(!busy)
                .show(ui, th);
            if o2.changed {
                f.confirm_error.clear();
            }
            if !f.confirm_error.is_empty() {
                field::message(ui, th.danger, &f.confirm_error);
            }
            if crate::platform::caps_lock_on() {
                field::message(ui, th.warning, "Caps Lock is on");
            }
            if !f.error.is_empty() {
                field::message(ui, th.danger, &f.error);
            }
            f.reveal = reveal;
            ui.add_space(space::L);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if busy {
                        "Updating..."
                    } else {
                        "Update Master Password"
                    })
                    .primary()
                    .size(BTN_H, space::M, RADIUS_CTRL)
                    .enabled(!busy && !f.new.is_empty() && !f.confirm.is_empty())
                    .show(ui, th)
                    .clicked()
                        || ((entered || o2.submitted) && !busy)
                    {
                        submit = true;
                    }
                    ui.add_space(space::XS);
                    if Button::new("Cancel")
                        .size(BTN_H, space::M, RADIUS_CTRL)
                        .enabled(!busy)
                        .show(ui, th)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
        });
        if submit {
            f.current_error.clear();
            f.new_error.clear();
            f.confirm_error.clear();
            f.error.clear();
            let mut bad = false;
            if !via_recovery && f.current.is_empty() {
                f.current_error = "Enter your current master password to continue.".into();
                bad = true;
            }
            if !via_recovery && !f.current.is_empty() && f.new == f.current {
                f.new_error =
                    "That's the same as your current password. Pick a different one.".into();
                bad = true;
            }
            if f.new != f.confirm {
                f.confirm_error =
                    "Those passwords don't match. Type the same password in both boxes.".into();
                bad = true;
            }
            if !bad {
                let svc = svc.clone();
                let (cur, new) = (
                    Zeroizing::new(f.current.clone()),
                    Zeroizing::new(f.new.clone()),
                );
                st.pw_job = Job::start(ctx, move || svc.change_password(&cur, &new));
            }
        }
        if (cancel || esc) && !busy {
            if let Some(f) = st.pw_form.as_mut() {
                f.wipe();
            }
            st.pw_form = None;
        }
    }
    // Credential checks: rotate key, backup export, CSV export, erase.
    if let Some((which, cred)) = st.verify.as_mut() {
        let which = *which;
        let spec = match which {
            Verify::Rotate => CredentialSpec { id: "verify-rotate", title: "Enter Your Master Password", description: "Enter your master password before making a new recovery key. Your old key will stop working.", action_label: "Generate Key", allow_recovery: via_recovery, prefer_recovery: via_recovery, destructive: false },
            Verify::Backup => CredentialSpec { id: "verify-backup", title: "Enter Your Master Password", description: "Enter your master password before saving an encrypted backup of every entry.", action_label: "Continue", allow_recovery: via_recovery, prefer_recovery: via_recovery, destructive: false },
            Verify::Csv => CredentialSpec { id: "verify-csv", title: "Enter Your Master Password", description: "Enter your master password to export every entry as a plain CSV file that anyone can read.", action_label: "Export CSV", allow_recovery: via_recovery, prefer_recovery: via_recovery, destructive: false },
            Verify::Erase => CredentialSpec { id: "verify-erase", title: "Erase Local Vault?", description: "This permanently deletes your vault and everything in it from this computer, including a copy beside the app that opens with the same password or recovery key. A copy that does not open with it is kept and will not be restored automatically. Save a backup first if you want to keep your data. Enter your master password or recovery key to prove this vault is yours.", action_label: "Erase Everything", allow_recovery: true, prefer_recovery: via_recovery, destructive: true },
        };
        match dialogs::credential(ctx, th, cred, &spec) {
            CredentialOutcome::Cancel => st.verify = None,
            CredentialOutcome::Submit(secret, recovery) => {
                cred.busy = true;
                let svc = svc.clone();
                let secret = Zeroizing::new(secret);
                st.verify_job = Job::start(ctx, move || {
                    let r = match which {
                        Verify::Erase => svc.erase(&secret).map(|()| None),
                        _ => {
                            let ok = if recovery {
                                svc.verify_recovery(&secret)
                            } else {
                                svc.verify_password(&secret)
                            };
                            if !ok {
                                Err(if recovery {
                                    "That recovery key isn't right. Check it and try again."
                                        .to_string()
                                } else {
                                    "That master password isn't right. Check it and try again."
                                        .to_string()
                                })
                            } else if which == Verify::Rotate {
                                svc.regenerate_recovery_key().map(Some)
                            } else {
                                Ok(None)
                            }
                        }
                    };
                    (which, r)
                });
            }
            CredentialOutcome::Pending => {}
        }
    }
    // Export encrypted backup. The re-auth that opened this
    // form expires (see BACKUP_REAUTH_WINDOW): an expired form
    // closes, wipes what was typed, and the check runs again
    // with the reason on it. A submit already in flight (busy)
    // was made inside the window and finishes.
    if st.export.is_some() && !st.export_job.busy() {
        let now = Instant::now();
        if backup_reauth_expired(st.export_verified_at, now) {
            if let Some(f) = st.export.as_mut() {
                f.wipe();
            }
            st.export = None;
            st.export_verified_at = None;
            let cred = CredentialState {
                error: "That check expired, so nothing was exported. Enter your master password again to continue."
                    .into(),
                ..CredentialState::default()
            };
            st.verify = Some((Verify::Backup, cred));
        } else if let Some(at) = st.export_verified_at {
            // Wake at the deadline even if the user sits idle,
            // so the form never outlives its check on screen.
            ctx.request_repaint_after(BACKUP_REAUTH_WINDOW - now.duration_since(at));
        }
    }
    if let Some(f) = st.export.as_mut() {
        let busy = st.export_job.busy();
        let mut submit = false;
        let mut cancel = false;
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("export-backup"), 480.0, |ui| {
            dialogs::title_row(ui, th, Icon::Download, "Save an Encrypted Backup", false);
            crate::ui::widgets::para(ui, "This backup is locked with a password you choose now. You'll need that exact password to restore it later, so write it down somewhere safe. It doesn't have to be your master password.", 12.0, th.muted);
            ui.add_space(space::M);
            let mut reveal = f.reveal;
            let first = !f.focused;
            f.focused = true;
            field::label(ui, th, "Backup Password");
            let o1 = Field::new("bk-pw", &mut f.new)
                .hint("Choose a password for this backup")
                .password(&mut reveal)
                .error(!f.error.is_empty())
                .enabled(!busy)
                .focus(first)
                .show(ui, th);
            if !f.new.is_empty() {
                ui.add_space(space::XS);
                let s = cache.get(&f.new, &[]);
                meter(ui, th, Some(&s), true);
            }
            ui.add_space(space::M);
            field::label(ui, th, "Confirm Backup Password");
            let o = Field::new("bk-confirm", &mut f.confirm)
                .hint("Confirm backup password")
                .masked(!reveal)
                .enabled(!busy)
                .show(ui, th);
            f.reveal = reveal;
            if !f.error.is_empty() {
                field::message(ui, th.danger, &f.error);
            }
            ui.add_space(space::L);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if busy {
                        "Saving backup..."
                    } else {
                        "Export Backup"
                    })
                    .primary()
                    .size(BTN_H, space::M, RADIUS_CTRL)
                    .enabled(!busy && !f.new.is_empty() && !f.confirm.is_empty())
                    .show(ui, th)
                    .clicked()
                        || ((o1.submitted || o.submitted) && !busy)
                    {
                        submit = true;
                    }
                    ui.add_space(space::XS);
                    if Button::new("Cancel")
                        .size(BTN_H, space::M, RADIUS_CTRL)
                        .enabled(!busy)
                        .show(ui, th)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
        });
        if submit {
            f.error.clear();
            if f.new != f.confirm {
                f.error =
                    "Those passwords don't match. Type the same password in both boxes.".into();
            } else if let Some(p) = strength::master_password_problem(&f.new, "Backup password") {
                f.error = p;
            } else {
                let svc = svc.clone();
                let pw = Zeroizing::new(f.new.clone());
                st.export_job = Job::start(ctx, move || svc.export_backup(&pw));
            }
        }
        if (cancel || esc) && !busy {
            if let Some(f) = st.export.as_mut() {
                f.wipe();
            }
            st.export = None;
            st.export_verified_at = None;
        }
    }
    // Restore (merge) from a backup.
    if let Some(rs) = st.restore.as_mut() {
        let busy = st.restore_job.busy() || st.import_pending;
        let mut submit = false;
        let mut cancel = false;
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("restore-backup"), 460.0, |ui| {
            dialogs::title_row(ui, th, Icon::Upload, "Restore From a Backup", false);
            crate::ui::widgets::para(
                ui,
                &format!(
                    "Backup from {} — its entries will be added to this vault.",
                    rs.exported
                ),
                12.0,
                th.muted,
            );
            ui.add_space(space::M);
            field::label(ui, th, "Backup Password");
            let mut reveal = rs.reveal;
            let first = !rs.focused;
            rs.focused = true;
            let o = Field::new("restore-pw", &mut rs.pw)
                .hint("Backup password")
                .password(&mut reveal)
                .error(!rs.error.is_empty())
                .enabled(!busy)
                .focus(first)
                .show(ui, th);
            rs.reveal = reveal;
            if !rs.error.is_empty() {
                field::message(ui, th.danger, &rs.error);
            }
            ui.add_space(space::L);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if busy {
                        "Restoring..."
                    } else {
                        "Restore Entries"
                    })
                    .primary()
                    .size(BTN_H, space::M, RADIUS_CTRL)
                    .enabled(!busy && !rs.pw.is_empty())
                    .show(ui, th)
                    .clicked()
                        || (o.submitted && !busy && !rs.pw.is_empty())
                    {
                        submit = true;
                    }
                    ui.add_space(space::XS);
                    if Button::new("Cancel")
                        .size(BTN_H, space::M, RADIUS_CTRL)
                        .enabled(!busy)
                        .show(ui, th)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
        });
        if submit {
            rs.error.clear();
            let svc = svc.clone();
            let (json, pw) = (rs.json.clone(), Zeroizing::new(rs.pw.clone()));
            st.restore_job = Job::start(ctx, move || svc.import_backup(&json, &pw));
        }
        if (cancel || esc) && !busy {
            st.restore = None;
        }
    }
    // Paste an export.
    if st.paste.is_some() {
        let source = Source::ALL[st.source];
        let mut go = None;
        let mut cancel = false;
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("paste-import"), 560.0, |ui| {
            dialogs::title_row(
                ui,
                th,
                Icon::ClipboardPaste,
                &format!("Paste {} Export", source.short()),
                false,
            );
            let text = st.paste.as_mut().expect("checked above");
            let first = !st.paste_focused;
            st.paste_focused = true;
            Field::new("paste-text", text)
                .hint("Paste the contents of your export file here…")
                .mono()
                .rows(8)
                .focus(first)
                .show(ui, th);
            if !st.import_error.is_empty() {
                field::message(ui, th.danger, &st.import_error);
            }
            ui.add_space(space::L);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new("Preview Import")
                        .primary()
                        .size(BTN_H, space::M, RADIUS_CTRL)
                        .enabled(!text.trim().is_empty())
                        .show(ui, th)
                        .clicked()
                    {
                        go = Some(Zeroizing::new(text.clone()));
                    }
                    ui.add_space(space::XS);
                    if Button::new("Cancel")
                        .size(BTN_H, space::M, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
        });
        if let Some(text) = go {
            parse_import(st, source, &text);
        }
        if cancel || esc {
            if let Some(p) = st.paste.as_mut() {
                wipe(p);
            }
            st.paste = None;
            st.import_error.clear();
        }
    }
    // Password-protected Bitwarden export.
    if let Some((json, pw, error, reveal_state, focused)) = st.encrypted.as_mut() {
        let busy = st.decrypt_job.busy();
        let mut submit = false;
        let mut cancel = false;
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("bw-encrypted"), 460.0, |ui| {
            dialogs::title_row(
                ui,
                th,
                Icon::Lock,
                "This Bitwarden export is password-protected",
                false,
            );
            crate::ui::widgets::para(ui, "Enter the password you set when you exported it from Bitwarden. It only unlocks the file on this computer. Nothing is sent anywhere.", 12.0, th.muted);
            ui.add_space(space::M);
            let mut reveal = *reveal_state;
            let first = !*focused;
            *focused = true;
            let o = Field::new("bw-pw", pw)
                .hint("Export password")
                .password(&mut reveal)
                .error(!error.is_empty())
                .enabled(!busy)
                .focus(first)
                .show(ui, th);
            *reveal_state = reveal;
            if !error.is_empty() {
                field::message(ui, th.danger, error);
            }
            ui.add_space(space::L);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if busy { "Opening..." } else { "Open & Preview" })
                        .primary()
                        .size(BTN_H, space::M, RADIUS_CTRL)
                        .enabled(!busy && !pw.is_empty())
                        .show(ui, th)
                        .clicked()
                        || (o.submitted && !busy && !pw.is_empty())
                    {
                        submit = true;
                    }
                    ui.add_space(space::XS);
                    if Button::new("Cancel")
                        .size(BTN_H, space::M, RADIUS_CTRL)
                        .enabled(!busy)
                        .show(ui, th)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
        });
        if submit {
            error.clear();
            let svc = svc.clone();
            let (j, p) = (json.clone(), Zeroizing::new(pw.clone()));
            st.decrypt_job = Job::start(ctx, move || svc.decrypt_bitwarden_export(&j, &p));
        }
        if (cancel || esc) && !busy {
            st.encrypted = None;
        }
    }
    // Import preview.
    if let Some(p) = st.preview.as_ref() {
        let mut confirm = false;
        let mut cancel = false;
        // Enter confirms, but never on the frame the preview
        // opened: that Enter belonged to whatever opened it.
        let frame = ctx.cumulative_frame_nr();
        let opened = *st.preview_opened_frame.get_or_insert(frame);
        if frame > opened
            && !st.import_pending
            && !p.items.is_empty()
            && ctx.input(|i| i.key_pressed(egui::Key::Enter))
        {
            confirm = true;
        }
        let count = |c: Category| p.items.iter().filter(|i| i.category == c).count();
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("import-preview"), 520.0, |ui| {
            dialogs::title_row(
                ui,
                th,
                Icon::FileUp,
                &format!(
                    "Ready to import {} items from {}",
                    p.items.len(),
                    p.source.short()
                ),
                false,
            );
            crate::ui::widgets::para(
                ui,
                &format!(
                    "Logins: {} · Cards: {} · Notes: {} · Identities: {}",
                    count(Category::Login),
                    count(Category::Card),
                    count(Category::Note),
                    count(Category::Identity)
                ),
                12.0,
                th.muted,
            );
            ui.add_space(space::S);
            let mut skip = st.skip_dupes;
            checkbox(
                ui,
                th,
                &mut skip,
                "Skip exact duplicates (same site, username and password)",
            );
            st.skip_dupes = skip;
            // Every skipped/warning line is shown, in a bounded
            // scroll area — never a take(5) with "…and N more"
            // hiding which items failed. Warnings (imported,
            // something left behind, e.g. a passkey) get their
            // own heading and are not counted as failed.
            let notes_list = |ui: &mut Ui,
                              salt: &'static str,
                              heading: String,
                              lines: &[String]| {
                ui.add_space(space::S);
                crate::ui::widgets::text(ui, &heading, sans(12.0, Weight::SemiBold), th.warning);
                ui.add_space(space::XS);
                ScrollArea::vertical()
                    .id_salt(("import-preview-notes", salt))
                    .max_height(160.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for s in lines {
                            crate::ui::widgets::para(ui, &format!("• {s}"), 12.0, th.muted);
                        }
                    });
            };
            if !p.skipped.is_empty() {
                notes_list(ui, "skipped", skipped_heading(p.skipped.len()), &p.skipped);
            }
            if !p.warnings.is_empty() {
                notes_list(
                    ui,
                    "warnings",
                    warnings_heading(p.warnings.len()),
                    &p.warnings,
                );
            }
            if !st.import_error.is_empty() {
                field::message(ui, th.danger, &st.import_error);
            }
            ui.add_space(space::L);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if st.import_pending {
                        "Saving..."
                    } else {
                        "Confirm Import"
                    })
                    .primary()
                    .size(BTN_H, space::M, RADIUS_CTRL)
                    .enabled(!p.items.is_empty() && !st.import_pending)
                    .show(ui, th)
                    .clicked()
                    {
                        confirm = true;
                    }
                    ui.add_space(space::XS);
                    if Button::new("Cancel")
                        .size(BTN_H, space::M, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
        });
        if confirm {
            // The preview stays until the vault confirms the save;
            // only a copy of the entries goes out for merging.
            let p = st.preview.as_ref().expect("checked above");
            let (items, skipped, updates) = if st.skip_dupes {
                crate::logic::entry_ops::dedupe_import(entries, p.items.clone())
            } else {
                (p.items.clone(), 0, 0)
            };
            let n = items.len();
            let notice = if n == 0 {
                format!("All {skipped} entries were already in your vault.")
            } else {
                let mut s = format!(
                    "Imported {n} {} from {}",
                    if n == 1 { "entry" } else { "entries" },
                    p.source.short()
                );
                if skipped > 0 {
                    s.push_str(&format!(
                        " ({skipped} exact duplicate{} skipped)",
                        if skipped == 1 { "" } else { "s" }
                    ));
                }
                if updates > 0 {
                    s.push_str(&format!(" — {updates} look{} like updated versions of existing entries and were imported as new entries", if updates == 1 { "s" } else { "" }));
                }
                s.push('.');
                s
            };
            st.import_pending = true;
            action = Some(SettingsAction::Import {
                entries: items,
                notice,
            });
        } else if (cancel || esc) && !st.import_pending {
            st.preview = None;
            st.preview_opened_frame = None;
            st.import_error.clear();
        }
    }
    action
}

/// Import-preview heading for items that did not import.
fn skipped_heading(n: usize) -> String {
    format!(
        "{n} item{} could not be imported:",
        if n == 1 { "" } else { "s" }
    )
}

/// Import-preview heading for warnings: those items DID import
/// (e.g. a passkey was left behind), so they are never counted
/// under "could not be imported".
fn warnings_heading(n: usize) -> String {
    format!(
        "{n} warning{} — these items will import:",
        if n == 1 { "" } else { "s" }
    )
}

/// Palette cards per row for the width on offer: four on a wide
/// pane, fewer when narrow or zoomed in, so names never crush.
fn palette_columns(width: f32) -> usize {
    if width >= 640.0 {
        4
    } else if width >= 460.0 {
        3
    } else {
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_value_outside_the_list_gets_its_own_option() {
        let (opts, sel) = value_options(&AUTO_LOCK, 10, |m| format!("{m} minutes"));
        assert_eq!(opts[sel], (10, "10 minutes".to_string()));
        let (opts, sel) = value_options(&CLIPBOARD, 45, |sec| format!("{sec} seconds"));
        assert_eq!(opts[sel].0, 45);
    }

    #[test]
    fn standard_value_selects_its_standard_row() {
        let (opts, sel) = value_options(&AUTO_LOCK, 5, |m| format!("{m} minutes"));
        assert_eq!(opts.len(), AUTO_LOCK.len());
        assert_eq!(opts[sel].1, "5 minutes");
    }

    #[test]
    fn csv_export_copy_matches_what_the_exporter_writes() {
        // the exporter writes card PINs and every tag,
        // and skips Trash. The Settings copy must say so.
        let src = include_str!("settings.rs");
        assert!(src.contains("It includes card PINs and all tags."));
        assert!(src.contains("Entries in Trash and old passwords aren't included."));
        assert!(!src.contains(concat!("only the first ", "tag")));
        assert!(!src.contains(concat!("Card PINs and old passwords ", "aren't included")));
    }

    #[test]
    fn import_preview_headings_keep_warnings_out_of_the_failed_count() {
        assert_eq!(skipped_heading(1), "1 item could not be imported:");
        assert_eq!(skipped_heading(3), "3 items could not be imported:");
        assert_eq!(warnings_heading(1), "1 warning — these items will import:");
        assert_eq!(warnings_heading(2), "2 warnings — these items will import:");
        // The preview shows every line in a scroll area, never
        // a truncated take(5) with the rest hidden.
        let src = include_str!("settings.rs");
        assert!(!src.contains(concat!("skipped.iter().take(", "5)")));
        assert!(src.contains("import-preview-notes"));
    }

    #[test]
    fn updates_card_copy_is_plain_and_exact() {
        let src = include_str!("settings.rs");
        assert!(src.contains("Check for updates at startup"));
        assert!(src.contains(
            "Asks GitHub for the latest release. Nothing about your vault is sent. Updates install only when you choose."
        ));
        assert!(src.contains("Last checked:"));
        assert!(src.contains("Check now"));
        assert!(src.contains("View changes"));
        assert!(src.contains("Reset to 125%"));
    }

    #[test]
    fn backup_export_requires_the_same_reauth_as_csv() {
        // The Export button must route through the credential
        // check (master password, recovery in a recovery
        // session — same spec fields as CSV); the
        // backup-password form opens only from a passed check,
        // in exactly one place.
        let src = include_str!("settings.rs");
        assert!(src.contains(concat!(
            "st.verify = Some((Verify::",
            "Backup, CredentialState::default()));"
        )));
        assert!(src.contains(concat!(
            "Verify::Backup => st.export = Some(PwForm::",
            "default()),"
        )));
        assert_eq!(
            src.matches(concat!("st.export = Some(PwForm::", "default())"))
                .count(),
            1
        );
        assert!(src.contains(concat!("id: \"verify-", "backup\"")));
        assert!(src.contains(concat!(
            "description: \"Enter your master password before saving an encrypted ",
            "backup of every entry.\""
        )));
    }

    #[test]
    fn backup_reauth_expires_and_fails_closed() {
        let now = Instant::now();
        assert!(backup_reauth_expired(None, now), "no check, no export");
        assert!(!backup_reauth_expired(Some(now), now));
        assert!(!backup_reauth_expired(
            Some(now - BACKUP_REAUTH_WINDOW + Duration::from_secs(1)),
            now
        ));
        assert!(backup_reauth_expired(Some(now - BACKUP_REAUTH_WINDOW), now));
        assert!(backup_reauth_expired(
            Some(now - Duration::from_secs(3600)),
            now
        ));
    }

    #[test]
    fn palette_grid_narrows_with_the_pane() {
        assert_eq!(palette_columns(760.0), 4);
        assert_eq!(palette_columns(520.0), 3);
        assert_eq!(palette_columns(400.0), 2);
        assert_eq!(palette_columns(240.0), 2);
    }
}

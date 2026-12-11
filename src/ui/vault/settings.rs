//! Settings in three tabs — Security, Appearance, Backup & Import.
//! Each tab is one screen of compact rows; every multi-field flow
//! (change password, export, restore, import preview) opens as a
//! dialog instead of growing the page.

use std::sync::Arc;

use eframe::egui::{self, Context, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::import::{ImportError, Source};
use crate::logic::strength;
use crate::model::{Category, VaultEntry, VaultPayload, VaultSettings};
use crate::platform::files;
use crate::service::{Service, SlotInfo};
use crate::theme::palette::{CLASSIC_ID, CLASSIC_SWATCH, PALETTES};
use crate::theme::zoom::{ZOOM_MAX, ZOOM_MIN};
use crate::ui::dialogs::{self, CredentialOutcome, CredentialSpec, CredentialState};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::jobs::Job;
use crate::ui::neu::{self, Depth};
use crate::ui::prefs::Prefs;
use crate::ui::style::Theme;
use crate::ui::widgets::button::{Button, Kind};
use crate::ui::widgets::field::{self, Field};
use crate::ui::widgets::meter::meter;
use crate::ui::widgets::segmented::{segmented, Seg};
use crate::ui::widgets::select::select;
use crate::ui::widgets::slider::slider;
use crate::ui::widgets::toggle::checkbox;
use crate::ui::wipe;

const AUTO_LOCK: [(u32, &str); 5] = [
    (1, "1 minute"),
    (5, "5 minutes"),
    (15, "15 minutes"),
    (30, "30 minutes"),
    (0, "Never (manual lock only)"),
];
const CLIPBOARD: [(u32, &str); 4] = [
    (10, "10 seconds"),
    (20, "20 seconds (Default)"),
    (30, "30 seconds"),
    (60, "60 seconds"),
];

#[derive(Default)]
struct PwForm {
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
        for s in [&mut self.current, &mut self.new, &mut self.confirm] {
            wipe(s);
        }
    }
}

struct Restore {
    json: Zeroizing<String>,
    exported: String,
    pw: String,
    reveal: bool,
    error: String,
}

struct Preview {
    source: Source,
    items: Vec<VaultEntry>,
    skipped: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Verify {
    Rotate,
    Csv,
    Erase,
}

/// Which check ran, and the recovery key it may have produced.
type VerifyResult = (Verify, Result<Option<Zeroizing<String>>, String>);

#[derive(Default)]
pub struct SettingsState {
    pw_form: Option<PwForm>,
    pw_job: Job<Result<(), String>>,
    verify: Option<(Verify, CredentialState)>,
    verify_job: Job<VerifyResult>,
    export: Option<PwForm>,
    export_job: Job<Result<String, String>>,
    restore: Option<Restore>,
    restore_job: Job<Result<Value, String>>,
    source: usize,
    paste: Option<String>,
    encrypted: Option<(Zeroizing<String>, String, String)>,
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
        }
        if let Some(p) = self.paste.as_mut() {
            wipe(p);
        }
        *self = Self::new();
    }

    /// The vault reports that an import could not be saved.
    pub fn import_failed(&mut self, message: &str) {
        self.import_error = message.to_string();
    }
}

fn row(ui: &mut Ui, th: &Theme, icon: Icon, title: &str, body: &str, add: impl FnOnce(&mut Ui)) {
    let w = ui.available_width();
    let bg = ui.painter().add(egui::Shape::Noop);
    let r = egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(18, 16))
        .show(ui, |ui| {
            ui.set_width(w - 36.0);
            ui.horizontal(|ui| {
                let (ir, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
                neu::surface(ui.painter(), th, ir, 13.0, Depth::RaisedXs, th.bg);
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(ir.center(), Vec2::splat(18.0)),
                    icon,
                    th.accent,
                    false,
                    th.bg,
                );
                ui.add_space(14.0);
                let text_w = (w - 36.0 - 54.0 - 250.0).max(160.0);
                ui.vertical(|ui| {
                    ui.set_width(text_w);
                    crate::ui::widgets::text(ui, title, sans(14.0, Weight::SemiBold), th.text);
                    ui.add_space(2.0);
                    crate::ui::widgets::para(ui, body, 12.0, th.muted);
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), add);
            });
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, r.response.rect, 18.0, Depth::InsetSm, th.bg),
    );
    ui.add_space(14.0);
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
) -> Option<SettingsAction> {
    let ctx = ui.ctx().clone();
    let mut action = poll(st);
    if st.slot_info.is_none() {
        st.slot_info = svc.slot_info();
    }
    let full = ui.available_width();
    let w = full.min(800.0);
    let rest_h = ui.available_height() - 4.0 - 50.0 - 22.0;
    ui.add_space(4.0);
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
            50.0,
            true,
        ) {
            if i as u8 != prefs.settings_tab {
                prefs.settings_tab = i as u8;
                prefs.save();
                st.import_error.clear();
            }
        }
        ui.add_space(22.0);
        let bg = ui.painter().add(egui::Shape::Noop);
        let card = egui::Frame::NONE
            .inner_margin(egui::Margin::same(28))
            .show(ui, |ui| {
                ui.set_width(w - 56.0);
                ScrollArea::vertical()
                    .id_salt(("settings-body", prefs.settings_tab))
                    .max_height(rest_h - 56.0 - 8.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.set_width(w - 56.0 - 10.0);
                        let a = match prefs.settings_tab {
                            0 => security(ui, th, st, settings),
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
            neu::surface_shape(th, card.response.rect, 22.0, Depth::Raised, th.bg),
        );
    });
    if let Some(a) = dialogs_layer(&ctx, th, st, svc, via_recovery, entries) {
        action = Some(a);
    }
    action
}

fn header(ui: &mut Ui, th: &Theme, title: &str, subtitle: &str) {
    crate::ui::widgets::text(ui, title, sans(18.0, Weight::SemiBold), th.text);
    ui.add_space(2.0);
    crate::ui::widgets::text(ui, subtitle, sans(12.0, Weight::Regular), th.muted);
    ui.add_space(20.0);
}

fn security(
    ui: &mut Ui,
    th: &Theme,
    st: &mut SettingsState,
    settings: &VaultSettings,
) -> Option<SettingsAction> {
    let mut action = None;
    header(
        ui,
        th,
        "Security",
        "Master password, recovery key, and automatic locking",
    );
    row(
        ui,
        th,
        Icon::KeyRound,
        "Master Password",
        "Re-wraps the vault key with a password of your choice; your entries are not re-encrypted.",
        |ui| {
            if Button::new("Change…")
                .size(38.0, 18.0, 14.0)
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
        "Rotates and replaces your previous recovery key immediately.",
        |ui| {
            if Button::new("Regenerate…")
                .size(38.0, 18.0, 14.0)
                .show(ui, th)
                .clicked()
            {
                st.verify = Some((Verify::Rotate, CredentialState::default()));
            }
        },
    );
    ui.columns(2, |cols| {
        field::label(&mut cols[0], th, "Auto-Lock After Inactivity");
        let sel = AUTO_LOCK
            .iter()
            .position(|(v, _)| *v == settings.auto_lock_minutes)
            .unwrap_or(1);
        let labels: Vec<&str> = AUTO_LOCK.iter().map(|(_, l)| *l).collect();
        if let Some(i) = select(&mut cols[0], th, Id::unique("autolock"), &labels, sel) {
            action = Some(SettingsAction::AutoLock(AUTO_LOCK[i].0));
        }
        field::label(&mut cols[1], th, "Clear Clipboard After Copy");
        let sel = CLIPBOARD
            .iter()
            .position(|(v, _)| *v == settings.clipboard_clear_seconds)
            .unwrap_or(1);
        let labels: Vec<&str> = CLIPBOARD.iter().map(|(_, l)| *l).collect();
        if let Some(i) = select(&mut cols[1], th, Id::unique("clipboard"), &labels, sel) {
            action = Some(SettingsAction::ClipboardSeconds(CLIPBOARD[i].0));
        }
    });
    ui.add_space(22.0);
    crate::ui::widgets::text(
        ui,
        "Unlock Strength (Argon2id)",
        sans(12.0, Weight::Medium),
        th.muted,
    );
    ui.add_space(6.0);
    let info = st.slot_info.as_ref().map_or_else(
        || "Reading key settings…".to_string(),
        |s| {
            let mut t = format!("Master password: {}", s.password_slot);
            if let Some(r) = &s.recovery_slot {
                t.push_str(&format!(" · Recovery key: {r}"));
            }
            t.push_str(&format!(" · Vault format v{}", s.format_version));
            t
        },
    );
    crate::ui::widgets::para(ui, &info, 12.0, th.text);
    action
}

fn appearance(ui: &mut Ui, th: &Theme, prefs: &mut Prefs) -> Option<SettingsAction> {
    let mut action = None;
    header(
        ui,
        th,
        "Appearance",
        "Tactile surface theme and interface scale",
    );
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
        48.0,
        true,
    ) {
        if (i == 1) != prefs.dark {
            action = Some(SettingsAction::ToggleTheme(i == 1));
        }
    }
    ui.add_space(26.0);
    // Zoom: steppers, slider, reset; the value commits on release.
    let id = Id::unique("zoom-draft");
    let committed = (prefs.zoom * 100.0).round() as i32;
    let mut draft = ui.data(|d| d.get_temp::<i32>(id)).unwrap_or(committed);
    ui.horizontal(|ui| {
        crate::ui::widgets::text(ui, "Interface Zoom", sans(14.0, Weight::Medium), th.text);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if draft != 100
                && Button::new("Reset")
                    .kind(Kind::Link)
                    .size(22.0, 4.0, 6.0)
                    .font(sans(12.0, Weight::SemiBold))
                    .show(ui, th)
                    .clicked()
            {
                draft = 100;
                action = Some(SettingsAction::Zoom(1.0));
            }
            ui.add_space(10.0);
            crate::ui::widgets::text(
                ui,
                &format!("{draft}%"),
                mono(14.0, Weight::SemiBold),
                th.accent,
            );
        });
    });
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        let lo = (ZOOM_MIN * 100.0) as i32;
        let hi = (ZOOM_MAX * 100.0) as i32;
        if Button::icon_only(Icon::Minus, 36.0)
            .icon_size(14.0)
            .tooltip("Zoom out 5%")
            .show(ui, th)
            .clicked()
        {
            draft = (draft - 5).clamp(lo, hi);
            action = Some(SettingsAction::Zoom(f64::from(draft) / 100.0));
        }
        ui.add_space(14.0);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width() - 50.0);
            ui.add_space(4.0);
            let out = slider(ui, th, Id::unique("zoom-slider"), &mut draft, lo, hi);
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
                    let r = Rect::from_center_size(
                        Pos2::new(ui.min_rect().left() + x, ui.min_rect().top() + 12.0),
                        g.size() + Vec2::splat(6.0),
                    );
                    let resp = ui
                        .interact(r, Id::unique(("zoom-tick", t)), Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    ui.painter().galley(
                        r.min + Vec2::splat(3.0),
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
                ui.allocate_exact_size(Vec2::new(w, 24.0), Sense::hover());
            });
        });
        ui.add_space(14.0);
        if Button::icon_only(Icon::Plus, 36.0)
            .icon_size(14.0)
            .tooltip("Zoom in 5%")
            .show(ui, th)
            .clicked()
        {
            draft = (draft + 5).clamp(lo, hi);
            action = Some(SettingsAction::Zoom(f64::from(draft) / 100.0));
        }
    });
    if matches!(action, Some(SettingsAction::Zoom(_))) {
        ui.data_mut(|d| d.remove::<i32>(id));
    } else if draft != committed {
        ui.data_mut(|d| d.insert_temp(id, draft));
    }
    ui.add_space(26.0);
    crate::ui::widgets::text(ui, "Color Palette", sans(14.0, Weight::Medium), th.text);
    ui.add_space(2.0);
    crate::ui::widgets::para(ui, "Seventeen palettes: Classic, plus sixteen color stacks. Every surface, shadow and accent is derived from the stack, in both light and dark.", 12.0, th.muted);
    ui.add_space(14.0);
    let cards: Vec<(&str, &str, Vec<&str>)> =
        std::iter::once((CLASSIC_ID, "Classic", CLASSIC_SWATCH.to_vec()))
            .chain(PALETTES.iter().map(|p| (p.id, p.name, p.slots.to_vec())))
            .collect();
    let cols = 4;
    let gap = 12.0;
    let cw = (ui.available_width() - gap * (cols as f32 - 1.0)) / cols as f32;
    for chunk in cards.chunks(cols) {
        ui.horizontal(|ui| {
            for (id, name, swatch) in chunk {
                let selected = prefs.palette == *id;
                let (r, resp) = ui.allocate_exact_size(Vec2::new(cw, 70.0), Sense::click());
                let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                neu::surface(
                    ui.painter(),
                    th,
                    r,
                    16.0,
                    if selected {
                        Depth::InsetSm
                    } else {
                        Depth::RaisedXs
                    },
                    th.bg,
                );
                let bar = Rect::from_min_max(
                    r.min + Vec2::new(10.0, 10.0),
                    Pos2::new(r.right() - 10.0, r.top() + 34.0),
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
                        Pos2::new(r.left() + 12.0, r.top() + 40.0),
                        Pos2::new(r.right() - 10.0, r.bottom() - 6.0),
                    ),
                    name,
                    sans(12.0, Weight::SemiBold),
                    if selected { th.accent } else { th.text },
                );
                if selected {
                    ui.painter().rect_stroke(
                        r.shrink(1.0),
                        15.0,
                        egui::Stroke::new(2.0, th.accent),
                        egui::StrokeKind::Inside,
                    );
                }
                if resp.has_focus() {
                    crate::ui::widgets::focus_ring(ui, th, r, 16.0);
                }
                crate::ui::widgets::name_toggle(
                    &resp,
                    egui::Role::RadioButton,
                    true,
                    selected,
                    &format!("{name} palette"),
                );
                if resp.clicked() && !selected {
                    action = Some(SettingsAction::Palette(id.to_string()));
                }
                ui.add_space(gap);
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
        "Encrypted offline backups, imports and exports",
    );
    let last = settings.last_backup_at.map_or_else(
        || "No backup exported from this vault yet.".to_string(),
        |t| format!("Last backup: {}", crate::platform::time::short_date(t)),
    );
    row(
        ui,
        th,
        Icon::Download,
        "Export Encrypted Backup (.aevbackup)",
        &last,
        |ui| {
            if Button::new("Export…")
                .primary()
                .size(38.0, 18.0, 14.0)
                .show(ui, th)
                .clicked()
            {
                st.export = Some(PwForm::default());
            }
        },
    );
    row(
        ui,
        th,
        Icon::Upload,
        "Restore Encrypted Backup",
        "Decrypts and merges entries from a previous .aevbackup file.",
        |ui| {
            if Button::new("Choose File…")
                .size(38.0, 18.0, 14.0)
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
        .inner_margin(egui::Margin::symmetric(18, 16))
        .show(ui, |ui| {
            ui.set_width(w - 36.0);
            crate::ui::widgets::text(ui, "Import Entries", sans(14.0, Weight::SemiBold), th.text);
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let labels: Vec<&str> = Source::ALL.iter().map(|s| s.label()).collect();
                ui.vertical(|ui| {
                    ui.set_width(ui.available_width() - 270.0);
                    if let Some(i) = select(ui, th, Id::unique("import-source"), &labels, st.source)
                    {
                        st.source = i;
                        st.import_error.clear();
                    }
                });
                ui.add_space(14.0);
                if Button::new("Choose File…")
                    .icon(Icon::FileUp)
                    .size(42.0, 14.0, 14.0)
                    .show(ui, th)
                    .clicked()
                {
                    pick_import(st);
                }
                ui.add_space(10.0);
                if Button::new("Paste Text…")
                    .icon(Icon::ClipboardPaste)
                    .size(42.0, 14.0, 14.0)
                    .show(ui, th)
                    .clicked()
                {
                    st.paste = Some(String::new());
                    st.import_error.clear();
                }
            });
            if !st.import_error.is_empty() {
                field::message(ui, th.danger, &st.import_error);
            }
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, r.response.rect, 18.0, Depth::InsetSm, th.bg),
    );
    ui.add_space(14.0);
    row(ui, th, Icon::FileText, "Export Unencrypted CSV", "A plain-text CSV of every entry in the common import layout — readable by anyone who gets the file. Delete it once you're done. Only the first tag is kept; card PINs and password history are not.", |ui| {
        if Button::new("Export CSV…").size(38.0, 18.0, 14.0).show(ui, th).clicked() {
            st.verify = Some((Verify::Csv, CredentialState::default()));
        }
    });
    row(
        ui,
        th,
        Icon::TriangleAlert,
        "Erase Local Vault",
        "Permanently deletes every encrypted entry and key on this device.",
        |ui| {
            if Button::new("Erase…")
                .kind(Kind::Neu)
                .color(th.danger)
                .icon(Icon::Trash)
                .size(38.0, 18.0, 14.0)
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
        "Restore encrypted backup",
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
                st.import_error = "Not a valid AetherVault .aevbackup file.".into();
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
        Ok(r) if r.entries.is_empty() && r.skipped.is_empty() => {
            st.import_error = "No entries were found in that export.".into()
        }
        Ok(r) => {
            st.preview = Some(Preview {
                source,
                items: r.entries,
                skipped: r.skipped,
            });
            st.paste = None;
        }
        Err(ImportError::EncryptedBitwarden) => {
            st.encrypted = Some((
                Zeroizing::new(text.to_string()),
                String::new(),
                String::new(),
            ));
            st.paste = None;
        }
        Err(ImportError::Message(m)) => st.import_error = m,
    }
}

fn poll(st: &mut SettingsState) -> Option<SettingsAction> {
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
                        f.current_error = "Current master password is incorrect.".into();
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
                match which {
                    Verify::Rotate => {
                        st.slot_info = None;
                        if let Some(k) = key {
                            return Some(SettingsAction::RecoveryRotated(k));
                        }
                    }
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
                if let Some(path) = files::save(
                    "Save encrypted backup",
                    &files::Filter {
                        name: "AetherVault backup",
                        extensions: &["aevbackup"],
                    },
                    &name,
                ) {
                    return Some(match std::fs::write(&path, json.as_bytes()) {
                        Ok(()) => SettingsAction::BackupSaved,
                        Err(_) => SettingsAction::Notify("Could not write the backup file.".into()),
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
                let n = payload.entries.len();
                st.restore = None;
                return Some(SettingsAction::Import {
                    entries: payload.entries.clone(),
                    notice: format!("Restored {n} entries from encrypted backup."),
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
                if let Some((_, pw, err)) = st.encrypted.as_mut() {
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
            if !via_recovery {
                field::label(ui, th, "Current Master Password");
                Field::new("cur-pw", &mut f.current)
                    .hint("Enter current master password")
                    .password(&mut reveal)
                    .error(!f.current_error.is_empty())
                    .enabled(!busy)
                    .show(ui, th);
                if !f.current_error.is_empty() {
                    field::message(ui, th.danger, &f.current_error);
                }
                ui.add_space(14.0);
            }
            field::label(ui, th, "New Master Password");
            let o = Field::new("new-pw", &mut f.new)
                .hint("Minimum 8 characters")
                .masked(!reveal)
                .error(!f.new_error.is_empty())
                .enabled(!busy)
                .show(ui, th);
            if o.changed {
                f.new_error.clear();
            }
            if !f.new.is_empty() {
                ui.add_space(8.0);
                meter(ui, th, Some(&strength::evaluate(&f.new, &[])), false);
            }
            if !f.new_error.is_empty() {
                field::message(ui, th.danger, &f.new_error);
            }
            ui.add_space(14.0);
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
            ui.add_space(20.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if busy {
                        "Updating..."
                    } else {
                        "Update Master Password"
                    })
                    .primary()
                    .size(42.0, 18.0, 14.0)
                    .enabled(!busy && !f.new.is_empty() && !f.confirm.is_empty())
                    .show(ui, th)
                    .clicked()
                        || (o2.submitted && !busy)
                    {
                        submit = true;
                    }
                    ui.add_space(10.0);
                    if Button::new("Cancel")
                        .size(42.0, 18.0, 14.0)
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
                f.current_error = "Enter your current master password.".into();
                bad = true;
            }
            if !via_recovery && !f.current.is_empty() && f.new == f.current {
                f.new_error = "The new password is the same as the current one.".into();
                bad = true;
            }
            if f.new != f.confirm {
                f.confirm_error = "New passwords do not match.".into();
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
    // Credential checks: rotate key, CSV export, erase.
    if let Some((which, cred)) = st.verify.as_mut() {
        let which = *which;
        let spec = match which {
            Verify::Rotate => CredentialSpec { id: "verify-rotate", title: "Verify Master Password", description: "Confirm your master password before generating a new recovery key.", action_label: "Generate Key", allow_recovery: via_recovery, prefer_recovery: via_recovery, destructive: false },
            Verify::Csv => CredentialSpec { id: "verify-csv", title: "Verify Master Password", description: "Confirm your master password before exporting every entry as an unencrypted CSV file.", action_label: "Export CSV", allow_recovery: via_recovery, prefer_recovery: via_recovery, destructive: false },
            Verify::Erase => CredentialSpec { id: "verify-erase", title: "Erase Local Vault?", description: "This permanently deletes all encrypted entries and keys stored on this device. Export a backup first if you want to keep your data. The credential is checked again before anything is erased.", action_label: "Erase Everything", allow_recovery: true, prefer_recovery: via_recovery, destructive: true },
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
                                    "Incorrect recovery key.".to_string()
                                } else {
                                    "Incorrect master password.".to_string()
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
    // Export encrypted backup.
    if let Some(f) = st.export.as_mut() {
        let busy = st.export_job.busy();
        let mut submit = false;
        let mut cancel = false;
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("export-backup"), 480.0, |ui| {
            dialogs::title_row(ui, th, Icon::Download, "Export Encrypted Backup", false);
            crate::ui::widgets::para(ui, "The backup is encrypted with this password (Argon2id + XChaCha20-Poly1305). You'll need it to restore — it is not your master password unless you choose it to be.", 12.0, th.muted);
            ui.add_space(16.0);
            let mut reveal = f.reveal;
            field::label(ui, th, "Backup Password");
            Field::new("bk-pw", &mut f.new)
                .hint("Choose backup encryption password")
                .password(&mut reveal)
                .error(!f.error.is_empty())
                .enabled(!busy)
                .show(ui, th);
            if !f.new.is_empty() {
                ui.add_space(8.0);
                meter(ui, th, Some(&strength::evaluate(&f.new, &[])), true);
            }
            ui.add_space(14.0);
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
            ui.add_space(20.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if busy {
                        "Encrypting..."
                    } else {
                        "Export Backup"
                    })
                    .primary()
                    .size(42.0, 18.0, 14.0)
                    .enabled(!busy && !f.new.is_empty() && !f.confirm.is_empty())
                    .show(ui, th)
                    .clicked()
                        || (o.submitted && !busy)
                    {
                        submit = true;
                    }
                    ui.add_space(10.0);
                    if Button::new("Cancel")
                        .size(42.0, 18.0, 14.0)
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
                f.error = "Backup passwords do not match.".into();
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
        }
    }
    // Restore (merge) from a backup.
    if let Some(rs) = st.restore.as_mut() {
        let busy = st.restore_job.busy();
        let mut submit = false;
        let mut cancel = false;
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("restore-backup"), 460.0, |ui| {
            dialogs::title_row(ui, th, Icon::Upload, "Restore Encrypted Backup", false);
            crate::ui::widgets::para(
                ui,
                &format!(
                    "Backup from {} — entries are merged into this vault.",
                    rs.exported
                ),
                12.0,
                th.muted,
            );
            ui.add_space(16.0);
            field::label(ui, th, "Backup Password");
            let mut reveal = rs.reveal;
            let first = rs.pw.is_empty() && rs.error.is_empty();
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
            ui.add_space(20.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if busy {
                        "Decrypting..."
                    } else {
                        "Restore Entries"
                    })
                    .primary()
                    .size(42.0, 18.0, 14.0)
                    .enabled(!busy && !rs.pw.is_empty())
                    .show(ui, th)
                    .clicked()
                        || (o.submitted && !busy && !rs.pw.is_empty())
                    {
                        submit = true;
                    }
                    ui.add_space(10.0);
                    if Button::new("Cancel")
                        .size(42.0, 18.0, 14.0)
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
            Field::new("paste-text", text)
                .hint("Paste the exported JSON or CSV contents here…")
                .mono()
                .rows(8)
                .show(ui, th);
            if !st.import_error.is_empty() {
                field::message(ui, th.danger, &st.import_error);
            }
            ui.add_space(18.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new("Preview Import")
                        .primary()
                        .size(42.0, 18.0, 14.0)
                        .enabled(!text.trim().is_empty())
                        .show(ui, th)
                        .clicked()
                    {
                        go = Some(Zeroizing::new(text.clone()));
                    }
                    ui.add_space(10.0);
                    if Button::new("Cancel")
                        .size(42.0, 18.0, 14.0)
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
    if let Some((json, pw, error)) = st.encrypted.as_mut() {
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
            crate::ui::widgets::para(ui, "Enter the password you set when exporting. It is only used to decrypt the file on this device.", 12.0, th.muted);
            ui.add_space(16.0);
            let mut reveal = false;
            let first = pw.is_empty() && error.is_empty();
            let o = Field::new("bw-pw", pw)
                .hint("Export password")
                .password(&mut reveal)
                .error(!error.is_empty())
                .enabled(!busy)
                .focus(first)
                .show(ui, th);
            if !error.is_empty() {
                field::message(ui, th.danger, error);
            }
            ui.add_space(20.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new(if busy {
                        "Decrypting..."
                    } else {
                        "Decrypt & Preview"
                    })
                    .primary()
                    .size(42.0, 18.0, 14.0)
                    .enabled(!busy && !pw.is_empty())
                    .show(ui, th)
                    .clicked()
                        || (o.submitted && !busy && !pw.is_empty())
                    {
                        submit = true;
                    }
                    ui.add_space(10.0);
                    if Button::new("Cancel")
                        .size(42.0, 18.0, 14.0)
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
            ui.add_space(14.0);
            let mut skip = st.skip_dupes;
            checkbox(
                ui,
                th,
                &mut skip,
                "Skip exact duplicates (same site, username and password)",
            );
            st.skip_dupes = skip;
            if !p.skipped.is_empty() {
                ui.add_space(14.0);
                let n = p.skipped.len();
                crate::ui::widgets::text(
                    ui,
                    &format!(
                        "{n} item{} could not be imported:",
                        if n == 1 { "" } else { "s" }
                    ),
                    sans(12.0, Weight::SemiBold),
                    th.warning,
                );
                ui.add_space(6.0);
                for s in p.skipped.iter().take(5) {
                    crate::ui::widgets::para(ui, &format!("• {s}"), 12.0, th.muted);
                }
                if n > 5 {
                    crate::ui::widgets::para(ui, &format!("…and {} more.", n - 5), 12.0, th.muted);
                }
            }
            if !st.import_error.is_empty() {
                field::message(ui, th.danger, &st.import_error);
            }
            ui.add_space(20.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new("Confirm Import")
                        .primary()
                        .size(42.0, 18.0, 14.0)
                        .enabled(!p.items.is_empty())
                        .show(ui, th)
                        .clicked()
                    {
                        confirm = true;
                    }
                    ui.add_space(10.0);
                    if Button::new("Cancel")
                        .size(42.0, 18.0, 14.0)
                        .show(ui, th)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });
        });
        if confirm {
            let p = st.preview.take().expect("checked above");
            let (items, skipped, updates) = if st.skip_dupes {
                crate::logic::entry_ops::dedupe_import(entries, p.items)
            } else {
                (p.items, 0, 0)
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
            action = Some(SettingsAction::Import {
                entries: items,
                notice,
            });
        } else if cancel || esc {
            st.preview = None;
            st.import_error.clear();
        }
    }
    action
}

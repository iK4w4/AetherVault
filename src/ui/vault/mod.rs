//! The unlocked vault: layout, keyboard shortcuts, and every action
//! the panels emit, applied to the payload and saved.

pub mod audit;
pub mod detail;
pub mod editor;
pub mod generator;
pub mod list;
pub mod settings;
pub mod sidebar;
pub mod totp;

use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Context, Id, Key, Modifiers, Pos2, Rect, Sense, Ui, UiBuilder, Vec2};
use zeroize::Zeroizing;

use crate::logic::audit::{compute, HealthReport};
use crate::logic::entry_ops;
use crate::logic::ids::now_ms;
use crate::logic::search::{self, Indexed};
use crate::logic::strength::StrengthCache;
use crate::model::{Category, ThemeMode, VaultEntry, VaultPayload};
use crate::service::Service;
use crate::ui::dialogs::{self, ConfirmOutcome, ConfirmSpec, ConfirmState};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::jobs::Job;
use crate::ui::layout::{self, space};
use crate::ui::neu::{self, Depth};
use crate::ui::notices::{Notices, ToastAction};
use crate::ui::prefs::Prefs;
use crate::ui::style::Theme;
use crate::ui::widgets::button::Button;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    All,
    Favorites,
    Totp,
    Login,
    Note,
    Card,
    Identity,
    Audit,
    Generator,
    Settings,
    Trash,
}

impl Section {
    fn category(self) -> Option<Category> {
        match self {
            Section::Login => Some(Category::Login),
            Section::Note => Some(Category::Note),
            Section::Card => Some(Category::Card),
            Section::Identity => Some(Category::Identity),
            _ => None,
        }
    }

    fn lists_entries(self) -> bool {
        !matches!(
            self,
            Section::Audit | Section::Generator | Section::Settings
        )
    }
}

/// What the vault asks the app shell to do.
pub enum VaultEvent {
    Lock,
    HideToTray,
    /// The vault was erased (credential verified in the backend).
    Erased,
    CheckUpdates,
    OpenUpdate,
    ToggleUpdateCheck(bool),
}

enum PendingConfirm {
    DeleteForever(String),
    EmptyTrash,
}

/// What the visible-row order depends on. `year_month` rides
/// along because search terms like "expired"/"expiring" are
/// baked into the index from the current month: a cached row
/// order from last month would keep answering with last
/// month's expiry state.
#[derive(PartialEq)]
struct VisibleKey {
    generation: u64,
    year_month: (u32, u32),
    section: Section,
    tag: Option<String>,
    search: String,
    sort_recent: bool,
}

/// The search-index rebuild key: vault generation AND current
/// month. The index bakes in month-dependent terms ("expired",
/// "expiring soon"), so a month rollover with no vault change
/// must still rebuild it.
fn index_rebuild_key(generation: u64, year_month: (u32, u32)) -> (u64, u32, u32) {
    (generation, year_month.0, year_month.1)
}

/// The CSV-saved toast, carrying what the format could not
/// carry exactly. Warnings are capped so a vault full of bad
/// expiries cannot paint a toast taller than the window; the
/// count stays honest.
fn export_saved_message(warnings: &[String]) -> String {
    let mut msg =
        "CSV saved. Anyone can read that file, so delete it as soon as you're done.".to_string();
    for warning in warnings.iter().take(2) {
        msg.push(' ');
        msg.push_str(warning);
    }
    if warnings.len() > 2 {
        msg.push_str(&format!(
            " And {} more entries have details the CSV format can't carry exactly.",
            warnings.len() - 2
        ));
    }
    msg
}

/// Zero every string an entry holds — title/url/email/etc.,
/// tags, custom-field labels+values, password history, the
/// unknown-category raw value and both `rest` maps (unknown
/// fields can carry secrets too). `VaultEntry`'s Drop does the
/// same; wiping explicitly before the drop keeps the lock path
/// from depending on drop order alone.
pub(crate) fn wipe_entry(e: &mut VaultEntry) {
    for s in [
        &mut e.id,
        &mut e.title,
        &mut e.notes,
        &mut e.username,
        &mut e.url,
        &mut e.cardholder_name,
        &mut e.card_number,
        &mut e.full_name,
        &mut e.email,
        &mut e.phone,
        &mut e.address,
        &mut e.id_number,
    ] {
        crate::ui::wipe(s);
    }
    for s in [
        e.password.as_mut(),
        e.totp_secret.as_mut(),
        e.card_expiry.as_mut(),
        e.card_cvv.as_mut(),
        e.card_pin.as_mut(),
    ]
    .into_iter()
    .flatten()
    {
        crate::ui::wipe(s);
    }
    e.tags.iter_mut().for_each(crate::ui::wipe);
    for f in &mut e.custom_fields {
        crate::ui::wipe(&mut f.id);
        crate::ui::wipe(&mut f.label);
        crate::ui::wipe(&mut f.value);
        crate::model::json::wipe_map(&mut f.rest);
    }
    for h in &mut e.password_history {
        crate::ui::wipe(&mut h.password);
        crate::model::json::wipe_map(&mut h.rest);
    }
    if let Some(raw) = &mut e.unknown_category {
        crate::model::json::wipe_value(raw);
    }
    crate::model::json::wipe_map(&mut e.rest);
}

/// Whether list arrow/Home/End navigation may run for the
/// current focus: nothing focused, the search field, or a list
/// row. Anything else (text field, sidebar, button) owns its
/// arrow keys. Pure, so the rule is testable without a frame.
fn list_nav_allowed(focused: Option<Id>, search_id: Id, row_focused: bool) -> bool {
    focused.is_none() || focused == Some(search_id) || row_focused
}

/// Where an arrow/Home/End press lands in the visible list.
/// Clamps at both ends (no wrap: Down on the last row stays).
fn list_nav_next(cur: Option<usize>, len: usize, down: bool, home: bool, end: bool) -> usize {
    debug_assert!(len > 0);
    if home {
        0
    } else if end {
        len - 1
    } else if down {
        cur.map_or(0, |c| (c + 1).min(len - 1))
    } else {
        cur.map_or(0, |c| c.saturating_sub(1))
    }
}

/// A pending Undo Change: the entry as it was before the edit,
/// plus a fingerprint of the entry as the edit left it. The
/// fingerprint is what makes Undo safe to offer at all: any
/// intervening change to that entry (favorite, trash, a second
/// edit, an import merge) changes it, and Undo then refuses
/// instead of silently reverting the intervening change too.
/// The copy lives only while its toast does — `show` wipes it
/// the frame the toast expires, is dismissed, or is replaced,
/// so a whole entry (password included) is never held for the
/// rest of the session just because Undo went unclicked.
struct UndoEdit {
    prev: VaultEntry,
    after_fingerprint: [u8; 32],
}

/// SHA-256 of an entry's JSON form. The serialized copy is
/// wiped; only the digest is kept.
fn entry_fingerprint(e: &VaultEntry) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut json = e.to_json();
    let text = Zeroizing::new(serde_json::to_string(&json).unwrap_or_default());
    crate::model::json::wipe_value(&mut json);
    Sha256::digest(text.as_bytes()).into()
}

pub struct Vault {
    payload: VaultPayload,
    via_recovery: bool,
    section: Section,
    selected: Option<String>,
    search: String,
    tag: Option<String>,
    sort_recent: bool,
    index: Vec<Indexed>,
    generation: u64,
    indexed_key: (u64, u32, u32),
    report: Option<Arc<HealthReport>>,
    report_generation: u64,
    audit_job: Job<(u64, HealthReport)>,
    strength: Arc<StrengthCache>,
    detail: detail::DetailState,
    /// Per-frame work cached against `generation` (and the view
    /// state that shapes it): sidebar counts, the visible row
    /// order, and the tag list. Rebuilt only when the key changes.
    counts_cache: Option<((u64, u64), sidebar::Counts)>,
    visible_cache: Option<(VisibleKey, Vec<usize>)>,
    tags_cache: Option<(u64, Arc<Vec<String>>)>,
    editor: Option<editor::Editor>,
    generator: generator::GeneratorState,
    settings: settings::SettingsState,
    audit_ui: audit::AuditState,
    confirm: Option<PendingConfirm>,
    confirm_state: ConfirmState,
    undo_edit: Option<UndoEdit>,
    rotated_key: Option<(Zeroizing<String>, Option<Instant>)>,
    focus_search: bool,
    scroll_to_selected: bool,
    show_detail_only: bool,
    /// Menu/dropdown state from the old section must not survive
    /// into the new one; cleared at the top of the next frame.
    clear_overlays: bool,
    /// The look (theme, palette, zoom) as last seen in prefs,
    /// synced into the payload whenever it is saved.
    look: Option<(bool, String, f64)>,
    /// A backup-copy warning from the last save, shown once
    /// the current toast clears so it never replaces (or is
    /// replaced by) the save's own Undo/confirmation toast.
    pending_backup_warning: Option<String>,
}

impl Vault {
    pub fn new(payload: &serde_json::Value, via_recovery: bool, svc: &Service) -> Self {
        let payload = VaultPayload::from_json(payload);
        svc.set_auto_lock_minutes(payload.settings.auto_lock_minutes);
        Self {
            payload,
            via_recovery,
            section: Section::All,
            selected: None,
            search: String::new(),
            tag: None,
            sort_recent: true,
            index: Vec::new(),
            generation: 1,
            indexed_key: (0, 0, 0),
            report: None,
            report_generation: 0,
            audit_job: Job::default(),
            strength: Arc::new(StrengthCache::default()),
            detail: detail::DetailState::default(),
            counts_cache: None,
            visible_cache: None,
            tags_cache: None,
            editor: None,
            generator: generator::GeneratorState::default(),
            settings: settings::SettingsState::new(),
            audit_ui: audit::AuditState::default(),
            confirm: None,
            confirm_state: ConfirmState::default(),
            undo_edit: None,
            // An unacknowledged rotated key survives lock in the
            // hold (see autolock) and is re-presented here.
            rotated_key: crate::autolock::held_recovery_key().map(|k| (k, None)),
            focus_search: false,
            scroll_to_selected: false,
            show_detail_only: false,
            clear_overlays: false,
            look: None,
            pending_backup_warning: None,
        }
    }

    /// Wipe everything secret this screen holds (on lock): the
    /// entries, the search index built from them, the audit
    /// report, detail/editor residue, and the view caches.
    pub fn wipe(&mut self) {
        for e in &mut self.payload.entries {
            wipe_entry(e);
        }
        self.payload.entries.clear();
        self.payload.entries.shrink_to_fit();
        crate::model::json::wipe_map(&mut self.payload.rest);
        crate::model::json::wipe_map(&mut self.payload.settings.rest);
        crate::ui::wipe(&mut self.payload.settings.palette);
        // The search index holds entry text: zero it explicitly.
        for indexed in &mut self.index {
            indexed.wipe();
        }
        self.index.clear();
        self.index.shrink_to_fit();
        self.indexed_key = (0, 0, 0);
        self.report = None;
        self.report_generation = 0;
        // Reset the audit job: its worker holds a clone of every
        // entry, and a result landing after lock must never be
        // polled into the next session. Dropping the receiver
        // makes the worker's send fail and its entry clone drop
        // (zeroizing) with the thread.
        self.audit_job = Job::default();
        self.audit_ui = audit::AuditState::default();
        self.detail.clear();
        self.counts_cache = None;
        // Cache keys carry the search text / tag: wipe before drop.
        if let Some((key, _)) = self.visible_cache.as_mut() {
            crate::ui::wipe(&mut key.search);
            if let Some(tag) = key.tag.as_mut() {
                crate::ui::wipe(tag);
            }
        }
        self.visible_cache = None;
        if let Some((_, tags)) = self.tags_cache.take() {
            if let Ok(mut tags) = Arc::try_unwrap(tags) {
                tags.iter_mut().for_each(crate::ui::wipe);
            }
        }
        if let Some(s) = self.selected.as_mut() {
            crate::ui::wipe(s);
        }
        self.selected = None;
        if let Some(s) = self.tag.as_mut() {
            crate::ui::wipe(s);
        }
        self.tag = None;
        self.confirm = None;
        self.confirm_state = ConfirmState::default();
        self.strength.clear();
        self.generator.wipe();
        self.settings.wipe();
        if let Some(ed) = self.editor.as_mut() {
            ed.wipe();
        }
        self.editor = None;
        self.clear_undo_edit();
        // Never drop the only copy of a rotated key on lock:
        // park it in the hold; it re-presents on next unlock
        // and only "I've saved it" clears it.
        if let Some((key, _)) = &self.rotated_key {
            crate::autolock::hold_recovery_key(key);
        }
        self.rotated_key = None;
        self.pending_backup_warning = None;
        crate::ui::wipe(&mut self.search);
    }

    /// Drop the pending Undo copy, wiping the entry it holds.
    fn clear_undo_edit(&mut self) {
        if let Some(undo) = self.undo_edit.as_mut() {
            wipe_entry(&mut undo.prev);
            use zeroize::Zeroize;
            undo.after_fingerprint.zeroize();
        }
        self.undo_edit = None;
    }

    /// Work that locking would wipe: a dirty editor, a settings
    /// form, a confirm, an audit merge, or a rotated key still
    /// on screen. An update install waits for none of these.
    pub fn has_unsaved_work(&self) -> bool {
        self.editor.as_ref().is_some_and(|e| e.dirty())
            || self.settings.modal_open()
            || self.confirm.is_some()
            || self.rotated_key.is_some()
            || self.audit_ui.modal_open()
    }

    fn clipboard_secs(&self) -> u64 {
        crate::service::clamp_ttl(u64::from(self.payload.settings.clipboard_clear_seconds))
    }

    /// Persist the payload; a failed write stays on screen. The
    /// current look rides along in the payload settings, so a
    /// backup carries it too.
    fn commit(&mut self, svc: &Service, notices: &mut Notices) -> bool {
        // The look rides along in the payload settings, so a
        // backup carries it too; snapshot it first so a failed
        // save rolls the payload back to what is on disk.
        let look_before = (
            self.payload.settings.theme,
            self.payload.settings.palette.clone(),
            self.payload.settings.zoom,
        );
        if let Some((dark, palette, zoom)) = &self.look {
            self.payload.settings.theme = if *dark {
                ThemeMode::Dark
            } else {
                ThemeMode::Light
            };
            self.payload.settings.palette = palette.clone();
            self.payload.settings.zoom = *zoom;
        }
        self.generation += 1;
        match svc.save(&self.payload.to_json()) {
            Ok(()) => {
                // The save landed but the backup copy may not
                // have: surface that once the current toast
                // clears (see show), never silently.
                if let Some(warning) = svc.take_backup_warning() {
                    self.pending_backup_warning = Some(warning);
                }
                true
            }
            Err(_) => {
                self.payload.settings.theme = look_before.0;
                self.payload.settings.palette = look_before.1;
                self.payload.settings.zoom = look_before.2;
                notices.sticky("Your last change couldn't be saved to this computer. Lock your vault and unlock it again before making more changes, so nothing gets out of step.", Some(("Lock", ToastAction::Relock)));
                false
            }
        }
    }

    fn copy_field(
        &self,
        svc: &Service,
        notices: &mut Notices,
        id: &str,
        spec: &str,
        label: &str,
    ) -> bool {
        let ttl = self.clipboard_secs();
        match svc.copy_entry_field(id, spec, ttl) {
            Ok(()) => {
                notices.copied(label, ttl);
                true
            }
            Err(_) => {
                notices.toast("Couldn't copy that. Try again.");
                false
            }
        }
    }

    pub fn copy_value(
        &self,
        svc: &Service,
        notices: &mut Notices,
        value: &str,
        label: &str,
    ) -> bool {
        let ttl = self.clipboard_secs();
        match svc.copy_secret(value, ttl) {
            Ok(()) => {
                notices.copied(label, ttl);
                true
            }
            Err(_) => {
                notices.toast("Couldn't copy that. Try again.");
                false
            }
        }
    }

    fn ensure_index(&mut self) {
        let key = index_rebuild_key(self.generation, crate::logic::card::current_year_month());
        if self.indexed_key != key {
            self.index = self
                .payload
                .entries
                .iter()
                .map(search::index_entry)
                .collect();
            self.indexed_key = key;
        }
    }

    fn ensure_audit(&mut self, ctx: &Context, notices: &mut Notices) {
        match self.audit_job.poll() {
            Some(Ok((gen, report))) => {
                self.report = Some(Arc::new(report));
                self.report_generation = gen;
            }
            Some(Err(e)) => {
                // Toast it, and do not respawn every frame: the
                // next vault change (new generation) retries.
                notices.toast(e);
                self.report_generation = self.generation;
            }
            None => {}
        }
        if self.report_generation != self.generation && !self.audit_job.busy() {
            let entries = self.payload.entries.clone();
            let cache = self.strength.clone();
            let gen = self.generation;
            self.audit_job = Job::start(ctx, move || (gen, compute(&entries, &cache)));
        }
    }

    /// Indices of the entries the current section shows, in order.
    /// Cached: the filter/sort/search runs only when the vault or
    /// the view state changed, not every frame.
    fn visible(&mut self) -> Vec<usize> {
        let year_month = crate::logic::card::current_year_month();
        let hit = self.visible_cache.as_ref().is_some_and(|(k, _)| {
            k.generation == self.generation
                && k.year_month == year_month
                && k.section == self.section
                && k.tag == self.tag
                && k.search == self.search
                && k.sort_recent == self.sort_recent
        });
        if !hit {
            let rows = self.compute_visible();
            self.visible_cache = Some((
                VisibleKey {
                    generation: self.generation,
                    year_month,
                    section: self.section,
                    tag: self.tag.clone(),
                    search: self.search.clone(),
                    sort_recent: self.sort_recent,
                },
                rows,
            ));
        }
        // Cloning row indices is the cheap part; the sort is not.
        self.visible_cache.as_ref().unwrap().1.clone()
    }

    fn compute_visible(&self) -> Vec<usize> {
        let trash = self.section == Section::Trash;
        let mut base: Vec<usize> = self
            .payload
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.is_trashed() == trash)
            .filter(|(_, e)| match self.section {
                Section::Favorites => e.favorite,
                Section::Totp => e.has_totp(),
                s => s.category().is_none_or(|c| e.category == c),
            })
            .filter(|(_, e)| trash || self.tag.as_ref().is_none_or(|t| e.tags.contains(t)))
            .map(|(i, _)| i)
            .collect();
        let entries = &self.payload.entries;
        if !self.search.trim().is_empty() {
            base.sort_by_key(|i| !entries[*i].favorite);
            return search::search(&self.index, &base, &self.search);
        }
        if self.sort_recent {
            base.sort_by(|a, b| {
                let (x, y) = (&entries[*a], &entries[*b]);
                y.favorite
                    .cmp(&x.favorite)
                    .then_with(|| y.updated_at.cmp(&x.updated_at))
            });
        } else {
            // Same order as favorite, then compare_titles — but
            // each title is folded once, not re-normalized on
            // every comparison (17 ms -> ~1 ms at 2000 entries).
            base.sort_by_cached_key(|i| {
                let e = &entries[*i];
                (
                    !e.favorite,
                    crate::logic::audit::title_fold(&e.title),
                    e.title.clone(),
                )
            });
        }
        base
    }

    fn counts(&mut self) -> sidebar::Counts {
        let key = (self.generation, self.report_generation);
        if let Some((k, c)) = self.counts_cache {
            if k == key {
                return c;
            }
        }
        // One pass, no intermediate vector.
        let mut c = sidebar::Counts {
            audit: self.report.as_ref().map_or(0, |r| r.issues.len()),
            ..sidebar::Counts::default()
        };
        for e in &self.payload.entries {
            if e.is_trashed() {
                c.trash += 1;
                continue;
            }
            c.all += 1;
            if e.favorite {
                c.favorites += 1;
            }
            if e.has_totp() {
                c.totp += 1;
            }
            match e.category {
                Category::Login => c.login += 1,
                Category::Note => c.note += 1,
                Category::Card => c.card += 1,
                Category::Identity => c.identity += 1,
            }
        }
        self.counts_cache = Some((key, c));
        c
    }

    fn all_tags(&mut self) -> Arc<Vec<String>> {
        if let Some((gen, tags)) = &self.tags_cache {
            if *gen == self.generation {
                return tags.clone();
            }
        }
        let mut t: Vec<String> = self
            .payload
            .entries
            .iter()
            .filter(|e| !e.is_trashed())
            .flat_map(|e| e.tags.iter().cloned())
            .collect();
        // Lowercase keys computed once, not per comparison.
        t.sort_by_cached_key(|s| s.to_lowercase());
        t.dedup();
        let tags = Arc::new(t);
        self.tags_cache = Some((self.generation, tags.clone()));
        tags
    }

    fn select_section(&mut self, s: Section) {
        if s != self.section {
            self.clear_overlays = true;
        }
        self.section = s;
        self.tag = None;
        self.show_detail_only = false;
        self.scroll_to_selected = true;
    }

    fn open_editor(&mut self, entry: Option<VaultEntry>, prefill: Option<String>) {
        let cat = self.section.category().unwrap_or(Category::Login);
        self.editor = Some(editor::Editor::new(entry, cat, prefill));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn show(
        &mut self,
        ui: &mut Ui,
        th: &Theme,
        svc: &Arc<Service>,
        notices: &mut Notices,
        prefs: &mut Prefs,
        toast_action: Option<ToastAction>,
        update_status: &crate::update::UpdateStatus,
    ) -> Option<VaultEvent> {
        let ctx = ui.ctx().clone();
        self.look = Some((prefs.dark, prefs.palette.clone(), prefs.zoom));
        if notices.toast.is_none() {
            if let Some(warning) = self.pending_backup_warning.take() {
                notices.toast(warning);
            }
        }
        if std::mem::take(&mut self.clear_overlays) {
            crate::ui::menu::close(&ctx);
            crate::ui::widgets::select::close_all(&ctx);
        }
        self.ensure_index();
        self.ensure_audit(&ctx, notices);
        let mut event = None;
        if let Some(a) = toast_action {
            event = self.toast_action(a, svc, notices);
        }
        // The Undo copy lives only while its toast does: once
        // the toast expires, is dismissed, or another toast
        // replaces it, wipe the held entry instead of keeping a
        // second copy of its secrets for the whole session.
        if let Some(undo) = &self.undo_edit {
            let toast_live = notices.toast.as_ref().is_some_and(|t| {
                matches!(&t.action, Some((_, ToastAction::UndoEdit(id))) if *id == undo.prev.id)
            });
            if !toast_live {
                self.clear_undo_edit();
            }
        }
        // Any modal — editor, confirm, rotated key, every settings
        // dialog, the audit merge — owns the keyboard; Ctrl+L/K/N
        // and list navigation must not leak behind it.
        let modal_open = self.editor.is_some()
            || self.confirm.is_some()
            || self.rotated_key.is_some()
            || self.settings.modal_open()
            || self.audit_ui.modal_open()
            || crate::ui::menu::is_open(&ctx)
            || crate::ui::widgets::select::any_open(&ctx);
        if !modal_open {
            if let Some(e) = self.shortcuts(&ctx) {
                event = Some(e);
            }
        }

        let area = ui.max_rect();
        let compact = area.width() < 1024.0;
        let single = area.width() < 820.0;
        // Window-edge inset and pane-to-pane gap; the panes
        // themselves inset their content by PANE_PAD_X/Y below.
        let pad = space::M;
        let footer_h = if compact {
            layout::TEXT_ROW_H + space::XXS
        } else {
            0.0
        };
        let mut top = area.top() + pad;
        if self.via_recovery {
            // The banner spans the body edge to edge, so its
            // sides line up with the sidebar and main pane below.
            let banner_w = area.width() - 2.0 * pad;
            let btn_w = crate::ui::widgets::galley(
                ui,
                "Set New Password",
                sans(12.0, Weight::SemiBold),
                th.text,
            )
            .size()
            .x + 2.0 * space::M
                + space::XXS;
            // Text wraps beside the button; the banner grows a
            // second line on narrow windows instead of hard-
            // clipping the sentence mid-word.
            let text_w = (banner_w
                - layout::CARD_PAD
                - layout::ICON_COL
                - space::M
                - btn_w
                - layout::CARD_PAD)
                .max(120.0);
            let msg = crate::ui::widgets::wrap_galley(
                ui,
                "You unlocked with your recovery key. Set a master password so you can unlock the normal way again.",
                sans(12.0, Weight::Medium),
                th.text,
                text_w,
            );
            let banner_h = (msg.size().y + 2.0 * space::S).max(layout::BTN_H_XS + 2.0 * space::S);
            let banner = Rect::from_min_size(
                Pos2::new(area.left() + pad, top),
                Vec2::new(banner_w, banner_h),
            );
            ui.scope_builder(UiBuilder::new().max_rect(banner), |ui| {
                neu::surface(
                    ui.painter(),
                    th,
                    banner,
                    layout::RADIUS_CARD,
                    Depth::RaisedSm,
                    th.bg,
                );
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(
                        Pos2::new(
                            banner.left() + layout::CARD_PAD + layout::ICON_COL / 2.0,
                            banner.center().y,
                        ),
                        Vec2::splat(layout::ICON),
                    ),
                    Icon::KeyRound,
                    th.warning,
                    false,
                    th.bg,
                );
                ui.painter().galley(
                    Pos2::new(
                        banner.left() + layout::CARD_PAD + layout::ICON_COL + space::M,
                        banner.center().y - msg.size().y / 2.0,
                    ),
                    msg,
                    th.text,
                );
                let br = Rect::from_min_max(
                    Pos2::new(
                        banner.right() - layout::CARD_PAD - btn_w,
                        banner.center().y - layout::BTN_H_XS / 2.0,
                    ),
                    Pos2::new(
                        banner.right() - layout::CARD_PAD,
                        banner.center().y + layout::BTN_H_XS / 2.0,
                    ),
                );
                if Button::new("Set New Password")
                    .primary()
                    .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                    .show_at(ui, th, br, Id::unique("recovery-banner"))
                    .clicked()
                {
                    self.select_section(Section::Settings);
                    prefs.settings_tab = 0;
                    prefs.save();
                }
            });
            top += banner_h + space::M;
        }
        let body = Rect::from_min_max(
            Pos2::new(area.left() + pad, top),
            Pos2::new(area.right() - pad, area.bottom() - pad - footer_h),
        );
        let side_w = if compact {
            sidebar::RAIL_WIDTH
        } else {
            sidebar::WIDTH
        };
        let side = Rect::from_min_size(body.min, Vec2::new(side_w, body.height()));
        let main = Rect::from_min_max(Pos2::new(side.right() + pad, body.top()), body.max);

        let counts = self.counts();
        let side_action = ui
            .scope_builder(
                UiBuilder::new().max_rect(side.shrink2(Vec2::new(
                    if compact {
                        space::XS
                    } else {
                        layout::PANE_PAD_X
                    },
                    layout::PANE_PAD_Y,
                ))),
                |ui| sidebar::show(ui, th, compact, self.section, &counts, notices),
            )
            .inner;
        match side_action {
            Some(sidebar::SidebarAction::Select(s)) => self.select_section(s),
            Some(sidebar::SidebarAction::ToggleTheme) => {
                prefs.dark = !prefs.dark;
                prefs.save();
            }
            Some(sidebar::SidebarAction::Lock) => event = Some(VaultEvent::Lock),
            Some(sidebar::SidebarAction::HideToTray) => event = Some(VaultEvent::HideToTray),
            None => {}
        }

        ui.scope_builder(UiBuilder::new().max_rect(main), |ui| match self.section {
            Section::Audit => {
                let report = self.report.clone();
                if let Some(a) = audit::show(ui, th, &mut self.audit_ui, report.as_deref(), &ctx) {
                    self.audit_action(a, svc, notices);
                }
            }
            Section::Generator => match generator::show(ui, th, &mut self.generator) {
                Some(generator::GeneratorAction::Copy(v, label)) => {
                    if !self.copy_value(svc, notices, &v, label) {
                        self.generator.clear_copied();
                    }
                }
                Some(generator::GeneratorAction::SaveAsLogin(v)) => {
                    // The editor draft is the one deliberate
                    // plain copy; it is wiped with the editor.
                    self.open_editor(None, Some((*v).clone()))
                }
                None => {}
            },
            Section::Settings => {
                let via = self.via_recovery;
                if let Some(a) = settings::show(
                    ui,
                    th,
                    &mut self.settings,
                    prefs,
                    &self.payload.settings,
                    &self.payload.entries,
                    svc,
                    via,
                    &self.strength,
                    update_status,
                ) {
                    if let Some(e) = self.settings_action(a, svc, notices, prefs) {
                        event = Some(e);
                    }
                }
            }
            _ => self.entries_view(ui, th, svc, notices, main, single),
        });

        if compact {
            let foot = Rect::from_min_max(
                Pos2::new(area.left(), area.bottom() - pad - footer_h),
                Pos2::new(area.right(), area.bottom() - space::XXS),
            );
            ui.scope_builder(UiBuilder::new().max_rect(foot), |ui| {
                crate::ui::creator::credit_inline(ui, th, notices)
            });
        }

        self.dialogs(&ctx, th, svc, notices);
        event
    }

    fn entries_view(
        &mut self,
        ui: &mut Ui,
        th: &Theme,
        svc: &Arc<Service>,
        notices: &mut Notices,
        main: Rect,
        single: bool,
    ) {
        let visible = self.visible();
        if let Some(sel) = &self.selected {
            if !visible.iter().any(|i| self.payload.entries[*i].id == *sel) {
                self.selected = None;
                self.show_detail_only = false;
            }
        }
        if self.selected.is_none() && !single {
            self.selected = visible.first().map(|i| self.payload.entries[*i].id.clone());
        }
        let list_w = if single {
            main.width()
        } else if main.width() + 300.0 >= 1280.0 {
            370.0
        } else {
            340.0
        };
        let gap = space::L;
        let list_rect = Rect::from_min_size(main.min, Vec2::new(list_w, main.height()));
        let detail_rect = if single {
            main
        } else {
            Rect::from_min_max(Pos2::new(list_rect.right() + gap, main.top()), main.max)
        };
        let show_list = !single || !self.show_detail_only;
        let show_detail = !single || self.show_detail_only;

        if show_list {
            neu::surface(
                ui.painter(),
                th,
                list_rect,
                layout::RADIUS_CARD,
                Depth::Raised,
                th.bg,
            );
            let all_tags = self.all_tags();
            let counts = self.counts();
            let total = counts.all;
            let view = list::ListView {
                section: self.section,
                entries: &self.payload.entries,
                visible: &visible,
                total,
                trash_total: counts.trash,
                selected: self.selected.as_deref(),
                sort_recent: self.sort_recent,
                tags: &all_tags,
                tag: self.tag.as_deref(),
                duplicates: self.report.as_ref().map_or(0, |r| r.duplicates.len()),
                focus_search: std::mem::take(&mut self.focus_search),
                scroll_to_selected: std::mem::take(&mut self.scroll_to_selected),
            };
            let mut search = std::mem::take(&mut self.search);
            // Change check without cloning the string every frame.
            let before = {
                use std::hash::{Hash, Hasher};
                let mut h = std::collections::hash_map::DefaultHasher::new();
                search.hash(&mut h);
                (search.len(), h.finish())
            };
            let action = ui
                .scope_builder(
                    UiBuilder::new().max_rect(
                        list_rect.shrink2(Vec2::new(layout::PANE_PAD_X, layout::PANE_PAD_Y)),
                    ),
                    |ui| list::show(ui, th, &view, &mut search),
                )
                .inner;
            let after = {
                use std::hash::{Hash, Hasher};
                let mut h = std::collections::hash_map::DefaultHasher::new();
                search.hash(&mut h);
                (search.len(), h.finish())
            };
            if after != before {
                self.scroll_to_selected = true;
            }
            self.search = search;
            match action {
                Some(list::ListAction::Select(id)) => {
                    self.selected = Some(id);
                    self.show_detail_only = single;
                }
                Some(list::ListAction::New) => self.open_editor(None, None),
                Some(list::ListAction::EmptyTrash) => {
                    self.confirm = Some(PendingConfirm::EmptyTrash)
                }
                Some(list::ListAction::ToggleSort) => self.sort_recent = !self.sort_recent,
                Some(list::ListAction::Tag(t)) => self.tag = t,
                Some(list::ListAction::GoToAudit) => {
                    self.select_section(Section::Audit);
                }
                None => {}
            }
        }
        if show_detail {
            neu::surface(
                ui.painter(),
                th,
                detail_rect,
                layout::RADIUS_CARD,
                Depth::Raised,
                th.bg,
            );
            // Same pane inset as the list pane (was 32, so the
            // two panes' content columns never lined up).
            let inner = detail_rect.shrink2(Vec2::new(layout::PANE_PAD_X, layout::PANE_PAD_Y));
            // Borrow the selected entry; cloning it (secrets and
            // history included) every frame was pure churn.
            let entry_idx = self
                .selected
                .as_ref()
                .and_then(|id| self.payload.entries.iter().position(|e| e.id == *id));
            let action = ui
                .scope_builder(UiBuilder::new().max_rect(inner), |ui| match entry_idx {
                    Some(i) => detail::show(
                        ui,
                        th,
                        &mut self.detail,
                        &self.payload.entries[i],
                        &self.strength,
                        svc,
                        single,
                    ),
                    None => {
                        detail::empty(ui, th);
                        None
                    }
                })
                .inner;
            if let (Some(a), Some(i)) = (action, entry_idx) {
                let id = self.payload.entries[i].id.clone();
                self.detail_action(a, &id, svc, notices);
            }
        }
    }

    fn shortcuts(&mut self, ctx: &Context) -> Option<VaultEvent> {
        let (lock, find, new) = ctx.input_mut(|i| {
            (
                i.consume_key(Modifiers::COMMAND, Key::L),
                i.consume_key(Modifiers::COMMAND, Key::K),
                i.consume_key(Modifiers::COMMAND, Key::N),
            )
        });
        if lock {
            return Some(VaultEvent::Lock);
        }
        if find && self.section.lists_entries() {
            self.focus_search = true;
        } else if find {
            self.select_section(Section::All);
            self.focus_search = true;
        }
        if new && self.section != Section::Trash {
            self.open_editor(None, None);
        }
        let focused = ctx.memory(|m| m.focused());
        // Arrows navigate from the search field, from a focused
        // list row, or with nothing focused. Any other focus (a
        // text field, the sidebar, a button) keeps its own arrow
        // keys. A focused row used to count as "typing", so
        // tabbing to a row and pressing Down did nothing.
        let search_id = Id::unique(list::SEARCH_ID);
        let row_focused = focused.is_some_and(|f| {
            self.payload
                .entries
                .iter()
                .any(|e| f == Id::unique(("row", &e.id)))
        });
        let nav_allowed = list_nav_allowed(focused, search_id, row_focused);
        // In the search field, Home/End are text keys (cursor to
        // start/end of the query) and only the arrows navigate
        // the list; with focus elsewhere Home/End jump the list.
        let search_focused = focused == Some(search_id);
        if self.section.lists_entries() && nav_allowed {
            let (down, up, home, end) = ctx.input(|i| {
                (
                    i.key_pressed(Key::ArrowDown),
                    i.key_pressed(Key::ArrowUp),
                    !search_focused && i.key_pressed(Key::Home),
                    !search_focused && i.key_pressed(Key::End),
                )
            });
            if down || up || home || end {
                let visible = self.visible();
                if !visible.is_empty() {
                    let ids: Vec<&str> = visible
                        .iter()
                        .map(|i| self.payload.entries[*i].id.as_str())
                        .collect();
                    let cur = self
                        .selected
                        .as_deref()
                        .and_then(|s| ids.iter().position(|x| *x == s));
                    let next = list_nav_next(cur, ids.len(), down, home, end);
                    self.selected = Some(ids[next].to_string());
                    self.scroll_to_selected = true;
                    if row_focused {
                        // Focus follows the selection, so the next
                        // arrow press keeps moving (the newly
                        // selected row is the list's Tab stop).
                        ctx.memory_mut(|m| {
                            m.request_focus(Id::unique(("row", ids[next])));
                        });
                    }
                }
            }
        }
        None
    }

    fn detail_action(
        &mut self,
        a: detail::DetailAction,
        id: &str,
        svc: &Arc<Service>,
        notices: &mut Notices,
    ) {
        use detail::DetailAction as A;
        let now = now_ms();
        let title = self
            .payload
            .entries
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.title.clone())
            .unwrap_or_default();
        match a {
            A::CopyField { spec, label } => {
                if !self.copy_field(svc, notices, id, &spec, &label) {
                    self.detail.clear_copied();
                }
            }
            A::CopyValue { value, label } => {
                if !self.copy_value(svc, notices, &value, &label) {
                    self.detail.clear_copied();
                }
            }
            A::ToggleFavorite => {
                entry_ops::toggle_favorite(&mut self.payload.entries, id, now);
                self.commit(svc, notices);
            }
            A::Edit => {
                // The one deliberate clone: the editor's draft.
                let entry = self.payload.entries.iter().find(|e| e.id == id).cloned();
                if let Some(e) = entry {
                    self.open_editor(Some(e), None);
                }
            }
            A::Trash => {
                entry_ops::move_to_trash(&mut self.payload.entries, id, now);
                if self.commit(svc, notices) {
                    notices.toast_action(
                        format!("\"{title}\" moved to Trash."),
                        "Undo",
                        ToastAction::UndoTrash(id.to_string()),
                    );
                }
            }
            A::Restore => {
                entry_ops::restore_from_trash(&mut self.payload.entries, id, now);
                if self.commit(svc, notices) {
                    notices.toast(format!("\"{title}\" restored."));
                }
            }
            A::DeleteForever => self.confirm = Some(PendingConfirm::DeleteForever(id.to_string())),
            A::RestoreHistory(pw) => {
                entry_ops::restore_password(&mut self.payload.entries, id, &pw, now);
                if self.commit(svc, notices) {
                    notices.toast(format!("Restored a previous password for \"{title}\"."));
                }
            }
            A::OpenUrl(url) => {
                if crate::platform::open::url(&url).is_err() {
                    notices.toast("Couldn't open that link.");
                }
            }
            A::Back => self.show_detail_only = false,
        }
    }

    fn audit_action(&mut self, a: audit::AuditAction, svc: &Arc<Service>, notices: &mut Notices) {
        match a {
            audit::AuditAction::Fix(id) => {
                self.select_section(Section::All);
                self.selected = Some(id.clone());
                if let Some(e) = self.payload.entries.iter().find(|e| e.id == id).cloned() {
                    self.open_editor(Some(e), None);
                }
            }
            audit::AuditAction::Mute(id) => {
                entry_ops::set_muted(&mut self.payload.entries, &id, true);
                if self.commit(svc, notices) {
                    notices.toast("Ignored. This problem won't count toward your score anymore.");
                }
            }
            audit::AuditAction::Unmute(id) => {
                entry_ops::set_muted(&mut self.payload.entries, &id, false);
                self.commit(svc, notices);
            }
            audit::AuditAction::Merge {
                primary,
                secondaries,
            } => {
                if let Some(n) = entry_ops::merge_duplicates(
                    &mut self.payload.entries,
                    &primary,
                    &secondaries,
                    now_ms(),
                ) {
                    if self.commit(svc, notices) {
                        notices.toast(format!("Merged {n} entries. Duplicates moved to Trash."));
                    }
                }
            }
        }
    }

    fn settings_action(
        &mut self,
        a: settings::SettingsAction,
        svc: &Arc<Service>,
        notices: &mut Notices,
        prefs: &mut Prefs,
    ) -> Option<VaultEvent> {
        use settings::SettingsAction as S;
        match a {
            S::ToggleTheme(dark) => {
                prefs.dark = dark;
                prefs.save();
            }
            S::Palette(p) => {
                prefs.palette = p;
                prefs.save();
            }
            S::Zoom(z) => {
                prefs.zoom = crate::theme::zoom::clamp_zoom(z);
                prefs.save();
            }
            S::AutoLock(m) => {
                // Runtime first would arm a timer the disk
                // never agreed to; a failed save rolls the
                // payload back and the old timer keeps running.
                let before = self.payload.settings.auto_lock_minutes;
                self.payload.settings.auto_lock_minutes = m;
                if self.commit(svc, notices) {
                    svc.set_auto_lock_minutes(m);
                } else {
                    self.payload.settings.auto_lock_minutes = before;
                }
            }
            S::ClipboardSeconds(s) => {
                // The clipboard delay is read from the payload
                // on every copy, so rolling the payload back
                // is what keeps a failed save from taking
                // effect anyway.
                let before = self.payload.settings.clipboard_clear_seconds;
                self.payload.settings.clipboard_clear_seconds = s;
                if !self.commit(svc, notices) {
                    self.payload.settings.clipboard_clear_seconds = before;
                }
            }
            S::PasswordChanged => {
                self.via_recovery = false;
                notices.toast("Your master password has been changed.");
            }
            S::RecoveryRotated(key) => self.rotated_key = Some((key, None)),
            S::Import { entries, notice } => {
                if !entries.is_empty() {
                    // Snapshot first: if the save fails,
                    // the in-memory merge is rolled back to what
                    // is on disk. Leaving the merged entries in
                    // memory made the retry dedupe against them,
                    // report "already in your vault" and skip the
                    // save entirely — success with nothing on
                    // disk. Rolled back, the preview/restore form
                    // still holds its items, so a retry re-merges
                    // and really writes.
                    let snapshot = self.payload.entries.clone();
                    entry_ops::import_merge(&mut self.payload.entries, entries, now_ms());
                    if !self.commit(svc, notices) {
                        self.payload.entries = snapshot;
                        self.generation += 1;
                        self.settings.import_failed(
                            "Those entries couldn't be saved, so nothing was imported. Check the app's folder isn't read-only or full, then try again.",
                        );
                        return None;
                    }
                }
                self.settings.import_succeeded();
                notices.toast(notice);
            }
            S::BackupSaved => {
                let before = self.payload.settings.last_backup_at;
                self.payload.settings.last_backup_at = Some(now_ms());
                if self.commit(svc, notices) {
                    notices.toast("Backup saved. Keep it somewhere safe.");
                } else {
                    self.payload.settings.last_backup_at = before;
                }
            }
            S::ExportCsv => self.export_csv(svc, notices),
            S::Erased => return Some(VaultEvent::Erased),
            S::Notify(m) => notices.toast(m),
            S::CheckUpdates => return Some(VaultEvent::CheckUpdates),
            S::OpenUpdate => return Some(VaultEvent::OpenUpdate),
            S::ToggleUpdateCheck(on) => return Some(VaultEvent::ToggleUpdateCheck(on)),
        }
        None
    }

    fn export_csv(&self, svc: &Service, notices: &mut Notices) {
        use crate::platform::files;
        let name = format!(
            "aethervault-export-{}.csv",
            &crate::vault::backup::iso8601_utc(crate::vault::now_unix())[..10]
        );
        let path = match files::save_outcome(
            "Export as plain CSV",
            &files::Filter {
                name: "CSV file",
                extensions: &["csv"],
            },
            &name,
        ) {
            files::SaveOutcome::Picked(path) => path,
            files::SaveOutcome::Cancelled => return,
            files::SaveOutcome::Refused => {
                notices.toast(files::SAVE_REFUSED_MESSAGE);
                return;
            }
        };
        // The native dialog blocked the UI while the auto-lock
        // watchdog kept running: if the vault locked meanwhile,
        // the authorising check is stale — write nothing.
        if !svc.is_unlocked() {
            notices.toast(
                "Your vault locked while you were choosing a file, so the CSV wasn't saved. Unlock and export again.",
            );
            return;
        }
        let warnings = crate::import::export::export_warnings(&self.payload.entries);
        let csv = Zeroizing::new(crate::import::export::bitwarden_csv(&self.payload.entries));
        match files::write_atomic_verified(&path, csv.as_bytes()) {
            Ok(()) => {
                crate::log::line("plaintext CSV export written");
                notices.toast(export_saved_message(&warnings));
            }
            Err(_) => notices.toast(
                "Couldn't save the CSV file. Check the folder isn't read-only, then try again.",
            ),
        }
    }

    fn toast_action(
        &mut self,
        a: ToastAction,
        svc: &Arc<Service>,
        notices: &mut Notices,
    ) -> Option<VaultEvent> {
        match a {
            ToastAction::UndoTrash(id) => {
                entry_ops::untrash(&mut self.payload.entries, &id);
                self.commit(svc, notices);
            }
            ToastAction::UndoEdit(id) => {
                if let Some(mut undo) = self.undo_edit.take().filter(|u| u.prev.id == id) {
                    let current = self.payload.entries.iter().find(|e| e.id == id);
                    // Refuse when anything changed the entry since
                    // the edit: restoring the snapshot would
                    // silently revert that intervening change
                    // (a favorite, a trash, a newer password).
                    if current.is_some_and(|e| entry_fingerprint(e) == undo.after_fingerprint) {
                        let after = current.cloned();
                        if let Some(slot) = self.payload.entries.iter_mut().find(|e| e.id == id) {
                            *slot = undo.prev;
                            if !self.commit(svc, notices) {
                                // The undo did not land: put the
                                // screen back to what is on disk.
                                if let (Some(slot), Some(after)) =
                                    (self.payload.entries.iter_mut().find(|e| e.id == id), after)
                                {
                                    *slot = after;
                                }
                            } else if let Some(mut after) = after {
                                wipe_entry(&mut after);
                            }
                        }
                    } else {
                        wipe_entry(&mut undo.prev);
                        notices.toast(
                            "That entry changed since the edit, so Undo was skipped to keep the newer change.",
                        );
                    }
                }
            }
            ToastAction::Relock => return Some(VaultEvent::Lock),
        }
        None
    }

    fn dialogs(&mut self, ctx: &Context, th: &Theme, svc: &Arc<Service>, notices: &mut Notices) {
        if let Some(ed) = self.editor.as_mut() {
            match ed.show(ctx, th, svc, self.via_recovery, &self.strength) {
                editor::EditorOutcome::Close => self.editor = None,
                editor::EditorOutcome::CopyPassword(v) => {
                    if !self.copy_value(svc, notices, &v, "Password") {
                        if let Some(ed) = self.editor.as_mut() {
                            ed.clear_copied();
                        }
                    }
                }
                editor::EditorOutcome::Save {
                    entry,
                    previous_password,
                } => {
                    let id = entry.id.clone();
                    let title = entry.title.clone();
                    let before = self.payload.entries.iter().find(|e| e.id == id).cloned();
                    let updated = entry_ops::upsert(
                        &mut self.payload.entries,
                        entry,
                        previous_password.as_deref(),
                    );
                    if self.commit(svc, notices) {
                        self.editor = None;
                        self.selected = Some(id.clone());
                        self.scroll_to_selected = true;
                        if updated {
                            // Replace any older Undo copy (wiped,
                            // not just dropped) and bind this one
                            // to the entry exactly as saved.
                            self.clear_undo_edit();
                            if let (Some(prev), Some(current)) =
                                (before, self.payload.entries.iter().find(|e| e.id == id))
                            {
                                self.undo_edit = Some(UndoEdit {
                                    after_fingerprint: entry_fingerprint(current),
                                    prev,
                                });
                            }
                            notices.toast_action(
                                format!("\"{title}\" updated."),
                                "Undo Change",
                                ToastAction::UndoEdit(id),
                            );
                        } else {
                            notices.toast(format!("\"{title}\" added to your vault."));
                        }
                    } else {
                        // Roll the screen back to what is on disk.
                        match before {
                            Some(b) => {
                                if let Some(slot) =
                                    self.payload.entries.iter_mut().find(|e| e.id == id)
                                {
                                    *slot = b;
                                }
                            }
                            None => self.payload.entries.retain(|e| e.id != id),
                        }
                        notices.toast = None;
                        if let Some(ed) = self.editor.as_mut() {
                            ed.save_failed("Nothing was saved. AetherVault couldn't write to its file. Make sure no other program is using it, then try again.");
                        }
                    }
                }
                editor::EditorOutcome::None => {}
            }
        }
        if let Some(pending) = &self.confirm {
            let n_trash = self
                .payload
                .entries
                .iter()
                .filter(|e| e.is_trashed())
                .count();
            let (spec, label_title) = match pending {
                PendingConfirm::DeleteForever(id) => {
                    let title = self
                        .payload
                        .entries
                        .iter()
                        .find(|e| e.id == *id)
                        .map(|e| e.title.clone())
                        .unwrap_or_default();
                    (
                        "delete-forever",
                        format!("\"{title}\" will be permanently erased and cannot be recovered."),
                    )
                }
                PendingConfirm::EmptyTrash => (
                    "empty-trash",
                    if n_trash == 1 {
                        "The 1 item in Trash will be permanently erased and cannot be recovered."
                            .to_string()
                    } else {
                        format!("All {n_trash} items in Trash will be permanently erased and cannot be recovered.")
                    },
                ),
            };
            let (title, confirm_label) = match pending {
                PendingConfirm::DeleteForever(_) => ("Delete Forever?", "Delete Forever"),
                PendingConfirm::EmptyTrash => ("Empty Trash Permanently?", "Empty Trash"),
            };
            let spec = ConfirmSpec {
                id: spec,
                title,
                description: &label_title,
                confirm_label,
                destructive: true,
            };
            match dialogs::confirm(ctx, th, &mut self.confirm_state, &spec) {
                ConfirmOutcome::Cancel => self.confirm = None,
                ConfirmOutcome::Confirm => {
                    match self.confirm.take() {
                        Some(PendingConfirm::DeleteForever(id)) => {
                            entry_ops::delete_forever(&mut self.payload.entries, &id)
                        }
                        Some(PendingConfirm::EmptyTrash) => {
                            entry_ops::empty_trash(&mut self.payload.entries)
                        }
                        None => {}
                    }
                    if self.commit(svc, notices) {
                        notices.toast("Permanently deleted.");
                    }
                }
                ConfirmOutcome::Pending => {}
            }
        }
        if let Some((key, copied)) = self.rotated_key.as_mut() {
            // No auto-lock suppression here: the old per-frame
            // activity note kept an unlocked session (and this
            // key) on screen indefinitely. If the idle clock
            // fires, the session locks and the hold re-presents
            // the key after the next unlock (see Vault::new);
            // only "I've saved it" clears it.
            let mut done = false;
            let mut save = false;
            let mut copy = false;
            dialogs::modal_parts(
                ctx,
                th,
                Id::unique("rotated-key"),
                520.0,
                dialogs::DIALOG_FOOTER_H,
                |ui, part| match part {
                    dialogs::DialogPart::Header => dialogs::title_row(
                        ui,
                        th,
                        Icon::KeyRound,
                        "New Recovery Key — save it now",
                        false,
                    ),
                    dialogs::DialogPart::Body => {
                        crate::ui::widgets::para(ui, "Your old recovery key no longer works. This is the only copy of the new one. If the vault locks, it is shown again after you unlock, until you confirm you've saved it.", 12.0, th.muted);
                        ui.add_space(space::S);
                        let g = crate::ui::widgets::wrap_galley_anywhere(
                            ui,
                            key,
                            mono(14.0, Weight::SemiBold),
                            th.text,
                            (ui.available_width() - 2.0 * layout::CARD_PAD).max(80.0),
                        );
                        let (r, _) = ui.allocate_exact_size(
                            Vec2::new(
                                ui.available_width(),
                                (g.size().y + 2.0 * space::M).max(layout::LIST_ROW_H + space::XXS),
                            ),
                            Sense::hover(),
                        );
                        neu::surface(
                            ui.painter(),
                            th,
                            r,
                            layout::RADIUS_CARD,
                            Depth::Inset,
                            th.bg,
                        );
                        ui.painter().galley(r.center() - g.size() / 2.0, g, th.text);
                        ui.add_space(space::S);
                        crate::ui::widgets::para(ui, "The copied key stays in your Windows clipboard history (Win+V) until you copy something else, so it can't disappear before you've saved it.", 11.0, th.muted);
                    }
                    dialogs::DialogPart::Footer => {
                        ui.add_space(space::L);
                        ui.horizontal(|ui| {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    done = Button::new("I've saved it")
                                        .primary()
                                        .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                                        .show(ui, th)
                                        .clicked();
                                    ui.add_space(space::S);
                                    let is_copied = copied
                                        .is_some_and(|t| t.elapsed() < Duration::from_millis(1800));
                                    copy = Button::new(if is_copied { "Copied" } else { "Copy" })
                                        .icon(Icon::Copy)
                                        .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                                        .show(ui, th)
                                        .clicked();
                                    ui.add_space(space::S);
                                    save = Button::new("Save .txt")
                                        .icon(Icon::Download)
                                        .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                                        .show(ui, th)
                                        .clicked();
                                },
                            );
                        });
                    }
                },
            );
            if copy {
                match svc.copy_persistent(key) {
                    Ok(()) => {
                        *copied = Some(Instant::now());
                        // Persistent copy replaces any clearable
                        // one: dismiss its countdown pill.
                        notices.clear_pill();
                        ctx.request_repaint_after(Duration::from_millis(1850));
                    }
                    Err(e) => notices.toast(e),
                }
            }
            if save {
                crate::ui::lock::save_recovery_file(key, "New key made", notices);
            }
            if done {
                self.rotated_key = None;
                crate::autolock::clear_recovery_hold();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CustomField, HistoryItem};

    #[test]
    fn undo_fingerprint_changes_on_any_intervening_change() {
        let mut e = VaultEntry::new(Category::Login, 1);
        e.title = "Bank".into();
        let fp = entry_fingerprint(&e);
        assert_eq!(entry_fingerprint(&e.clone()), fp);
        // Changes that do not bump updated_at (favorite is
        // stamped, trash/mute are not) must still break Undo.
        let mut trashed = e.clone();
        trashed.trashed_at = Some(2);
        assert_ne!(entry_fingerprint(&trashed), fp);
        let mut muted = e.clone();
        muted.audit_muted = Some(true);
        assert_ne!(entry_fingerprint(&muted), fp);
        e.favorite = true;
        assert_ne!(entry_fingerprint(&e), fp);
    }

    #[test]
    fn export_saved_message_carries_warnings_and_caps_them() {
        assert!(export_saved_message(&[]).starts_with("CSV saved."));
        let one = export_saved_message(&["one warning".to_string()]);
        assert!(one.contains("one warning"), "{one}");
        let many: Vec<String> = (0..5).map(|i| format!("warning {i}")).collect();
        let msg = export_saved_message(&many);
        assert!(
            msg.contains("warning 0") && msg.contains("warning 1"),
            "{msg}"
        );
        assert!(!msg.contains("warning 2"), "{msg}");
        assert!(msg.contains("3 more entries"), "{msg}");
    }

    #[test]
    fn list_arrows_work_from_a_focused_row() {
        // Regression: a focused row counted as "typing", so
        // tabbing to a row and pressing Down did nothing; and
        // every row was its own Tab stop.
        let search = Id::unique(list::SEARCH_ID);
        let row = Id::unique(("row", "abc"));
        let other = Id::unique("some-button");
        assert!(list_nav_allowed(None, search, false));
        assert!(list_nav_allowed(Some(search), search, false));
        assert!(list_nav_allowed(Some(row), search, true));
        assert!(!list_nav_allowed(Some(other), search, false));
        assert_eq!(list_nav_next(None, 5, true, false, false), 0);
        assert_eq!(list_nav_next(Some(0), 5, true, false, false), 1);
        assert_eq!(list_nav_next(Some(4), 5, true, false, false), 4);
        assert_eq!(list_nav_next(Some(0), 5, false, false, false), 0);
        assert_eq!(list_nav_next(Some(3), 5, false, true, false), 0);
        assert_eq!(list_nav_next(Some(1), 5, true, false, true), 4);
    }

    #[test]
    fn rotated_key_modal_does_not_suppress_auto_lock() {
        // Regression: the modal noted activity every frame,
        // so an unacknowledged rotated key kept the session
        // unlocked indefinitely. The hold re-presents it
        // after unlock instead (Vault::new reads it back).
        let src = include_str!("mod.rs");
        assert!(!src.contains(concat!("autolock::note", "_activity")));
        assert!(src.contains("held_recovery_key()"));
    }

    #[test]
    fn index_rebuild_key_changes_with_the_month() {
        // "expired"/"expiring" terms are baked into the index
        // from the current month, so the same generation in a
        // new month must rebuild; within a month it must not.
        assert_eq!(index_rebuild_key(7, (2026, 12)), (7, 2026, 12));
        assert_ne!(
            index_rebuild_key(7, (2026, 12)),
            index_rebuild_key(7, (2027, 1))
        );
        assert_ne!(
            index_rebuild_key(7, (2026, 12)),
            index_rebuild_key(8, (2026, 12))
        );
    }

    #[test]
    fn wipe_entry_zeroes_every_field_including_rest_maps() {
        let mut e = VaultEntry::new(Category::Identity, 1);
        e.title = "Title".into();
        e.notes = "notes".into();
        e.username = "user".into();
        e.password = Some("pw".into());
        e.url = "https://x.example.com".into();
        e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        e.cardholder_name = "Ada".into();
        e.card_number = "4111111111111111".into();
        e.card_expiry = Some("12/28".into());
        e.card_cvv = Some("321".into());
        e.card_pin = Some("9876".into());
        e.full_name = "Ada Lovelace".into();
        e.email = "ada@example.com".into();
        e.phone = "555".into();
        e.address = "1 Street".into();
        e.id_number = "P1".into();
        e.tags = vec!["bank".into()];
        e.custom_fields = vec![CustomField {
            id: "f1".into(),
            label: "Recovery".into(),
            value: "secret".into(),
            hidden: true,
            rest: serde_json::json!({"future": "field-secret"})
                .as_object()
                .unwrap()
                .clone(),
        }];
        e.password_history = vec![HistoryItem {
            password: "old-pw".into(),
            changed_at: 1,
            rest: serde_json::json!({"future": ["history-secret"]})
                .as_object()
                .unwrap()
                .clone(),
        }];
        e.unknown_category = Some(serde_json::json!("future-category"));
        e.rest = serde_json::json!({"future": {"nested": "rest-secret"}})
            .as_object()
            .unwrap()
            .clone();
        wipe_entry(&mut e);
        for s in [
            &e.id,
            &e.title,
            &e.notes,
            &e.username,
            &e.url,
            &e.cardholder_name,
            &e.card_number,
            &e.full_name,
            &e.email,
            &e.phone,
            &e.address,
            &e.id_number,
        ] {
            assert!(s.is_empty(), "{s:?}");
        }
        for s in [
            e.password.as_deref(),
            e.totp_secret.as_deref(),
            e.card_expiry.as_deref(),
            e.card_cvv.as_deref(),
            e.card_pin.as_deref(),
        ] {
            assert_eq!(s, Some(""));
        }
        assert!(e.tags.iter().all(|t| t.is_empty()));
        assert!(e.custom_fields[0].label.is_empty());
        assert!(e.custom_fields[0].value.is_empty());
        assert_eq!(e.custom_fields[0].rest["future"], "");
        assert!(e.password_history[0].password.is_empty());
        assert_eq!(e.password_history[0].rest["future"][0], "");
        assert_eq!(e.unknown_category, Some(serde_json::json!("")));
        assert_eq!(e.rest["future"]["nested"], "");
    }
}

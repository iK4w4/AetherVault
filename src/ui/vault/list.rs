//! The entry list column: section title, count and sort, New Entry
//! (or Empty Trash), search, tag chips, the duplicate-site banner,
//! and the rows — virtualised, so a large vault scrolls smoothly.

use eframe::egui::{self, CursorIcon, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};

use super::Section;
use crate::model::{Category, VaultEntry};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::{Button, Kind};
use crate::ui::widgets::field::Field;

pub const SEARCH_ID: &str = "vault-search";

pub enum ListAction {
    Select(String),
    New,
    EmptyTrash,
    ToggleSort,
    Tag(Option<String>),
    GoToAudit,
}

pub struct ListView<'a> {
    pub section: Section,
    /// All entries; `visible` picks and orders the shown ones, so
    /// no per-frame vector of references is built.
    pub entries: &'a [VaultEntry],
    pub visible: &'a [usize],
    pub total: usize,
    pub selected: Option<&'a str>,
    pub sort_recent: bool,
    pub tags: &'a [String],
    pub tag: Option<&'a str>,
    pub duplicates: usize,
    pub focus_search: bool,
    pub scroll_to_selected: bool,
}

fn subtitle(e: &VaultEntry) -> String {
    match e.category {
        Category::Login => [&e.username, &e.url]
            .iter()
            .find(|s| !s.is_empty())
            .map_or_else(|| "Login credential".to_string(), |s| s.to_string()),
        Category::Card => crate::logic::card::last_four(&e.card_number)
            .or_else(|| (!e.cardholder_name.is_empty()).then(|| e.cardholder_name.clone()))
            .unwrap_or_else(|| "Payment card".into()),
        Category::Identity => [&e.email, &e.full_name]
            .iter()
            .find(|s| !s.is_empty())
            .map_or_else(|| "Identity profile".to_string(), |s| s.to_string()),
        Category::Note => {
            let first: String = e
                .notes
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(48)
                .collect();
            if first.is_empty() {
                "Secure note".into()
            } else {
                first
            }
        }
    }
}

pub fn section_title(s: Section) -> &'static str {
    match s {
        Section::All => "All Items",
        Section::Favorites => "Favorites",
        Section::Totp => "2FA Authenticator",
        Section::Login => "Logins",
        Section::Note => "Secure Notes",
        Section::Card => "Payment Cards",
        Section::Identity => "Identities",
        Section::Audit => "Health Audit",
        Section::Generator => "Password Generator",
        Section::Settings => "Settings",
        Section::Trash => "Trash",
    }
}

fn empty_copy(s: Section) -> Option<(&'static str, &'static str)> {
    Some(match s {
        Section::Favorites => (
            "No favorites pinned yet",
            "Star your most-used logins or cards to keep them at the top of every list.",
        ),
        Section::Totp => (
            "No 2FA secrets stored yet",
            "Add an authenticator secret to any login for live verification codes.",
        ),
        Section::Note => (
            "No secure notes yet",
            "Store recovery codes, SSH keys, software licenses, or private instructions offline.",
        ),
        Section::Card => (
            "No payment cards yet",
            "Save card numbers, expiry dates, CVVs, and PINs behind master password protection.",
        ),
        Section::Identity => (
            "No identities saved yet",
            "Store addresses, contact details, and passport or ID numbers for quick copying.",
        ),
        _ => return None,
    })
}

fn avatar(ui: &Ui, th: &Theme, rect: Rect, e: &VaultEntry) {
    neu::surface(ui.painter(), th, rect, 14.0, Depth::RaisedXs, th.bg);
    let icon = match e.category {
        Category::Login => {
            if let Some(c) = e.title.trim().chars().next() {
                let initial: String = c.to_uppercase().collect();
                let g =
                    crate::ui::widgets::galley(ui, &initial, sans(14.0, Weight::Bold), th.accent);
                ui.painter()
                    .galley(rect.center() - g.size() / 2.0, g, th.accent);
                return;
            }
            Icon::Globe
        }
        Category::Card => Icon::CreditCard,
        Category::Identity => Icon::UserCheck,
        Category::Note => Icon::FileText,
    };
    icons::paint(
        ui.painter(),
        Rect::from_center_size(rect.center(), Vec2::splat(16.0)),
        icon,
        th.accent,
        false,
        th.bg,
    );
}

pub fn show(ui: &mut Ui, th: &Theme, view: &ListView, search: &mut String) -> Option<ListAction> {
    let mut action = None;
    let w = ui.available_width();
    // Header.
    ui.horizontal(|ui| {
        ui.add_space(4.0);
        ui.vertical(|ui| {
            crate::ui::widgets::text(
                ui,
                section_title(view.section),
                sans(16.0, Weight::SemiBold),
                th.text,
            );
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let n = view.visible.len();
                crate::ui::widgets::text(
                    ui,
                    &format!("{n} {}", if n == 1 { "item" } else { "items" }),
                    mono(12.0, Weight::Regular),
                    th.muted,
                );
                crate::ui::widgets::text(ui, "  ·  ", sans(12.0, Weight::Regular), th.muted);
                if Button::new(if view.sort_recent { "Recent" } else { "A–Z" })
                    .icon(Icon::ArrowUpDown)
                    .icon_size(12.0)
                    .kind(Kind::Ghost)
                    .size(18.0, 0.0, 4.0)
                    .font(sans(12.0, Weight::Regular))
                    .tooltip("Change sort order")
                    .show(ui, th)
                    .clicked()
                {
                    action = Some(ListAction::ToggleSort);
                }
            });
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if view.section == Section::Trash {
                let any = !view.visible.is_empty();
                if Button::new("Empty Trash")
                    .icon(Icon::Trash)
                    .size(36.0, 14.0, 14.0)
                    .color(if any { th.danger } else { th.muted })
                    .enabled(any)
                    .show(ui, th)
                    .clicked()
                {
                    action = Some(ListAction::EmptyTrash);
                }
            } else if Button::new("New Entry")
                .icon(Icon::Plus)
                .primary()
                .size(36.0, 14.0, 14.0)
                .tooltip("New Entry (Ctrl+N)")
                .show(ui, th)
                .clicked()
            {
                action = Some(ListAction::New);
            }
        });
    });
    ui.add_space(14.0);
    Field::new(SEARCH_ID, search)
        .hint("Search vault (Ctrl+K)")
        .leading(Icon::Search)
        .clearable()
        .size(42.0, 14.0)
        .focus(view.focus_search)
        .show(ui, th);

    if !view.tags.is_empty() && view.section != Section::Trash {
        ui.add_space(12.0);
        ScrollArea::horizontal()
            .id_salt("tag-chips")
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let chip = |ui: &mut Ui, label: &str, active: bool, icon: bool| {
                        let g = crate::ui::widgets::galley(
                            ui,
                            label,
                            sans(12.0, Weight::Medium),
                            th.text,
                        );
                        let width = g.size().x + 20.0 + if icon { 16.0 } else { 0.0 };
                        let (r, resp) =
                            ui.allocate_exact_size(Vec2::new(width, 28.0), Sense::click());
                        let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                        if active {
                            neu::surface(ui.painter(), th, r, 10.0, Depth::InsetSm, th.bg);
                        }
                        let c = if active {
                            th.accent
                        } else if resp.hovered() {
                            th.text
                        } else {
                            th.muted
                        };
                        let mut x = r.left() + 10.0;
                        if icon {
                            icons::paint(
                                ui.painter(),
                                Rect::from_center_size(
                                    Pos2::new(x + 6.0, r.center().y),
                                    Vec2::splat(12.0),
                                ),
                                Icon::Tag,
                                c,
                                false,
                                th.bg,
                            );
                            x += 16.0;
                        }
                        let g =
                            crate::ui::widgets::galley(ui, label, sans(12.0, Weight::Medium), c);
                        ui.painter()
                            .galley(Pos2::new(x, r.center().y - g.size().y / 2.0), g, c);
                        if resp.has_focus() {
                            crate::ui::widgets::focus_ring(ui, th, r, 10.0);
                        }
                        crate::ui::widgets::name_toggle(
                            &resp,
                            egui::Role::RadioButton,
                            true,
                            active,
                            label,
                        );
                        ui.add_space(6.0);
                        resp.clicked()
                    };
                    if chip(ui, "All Tags", view.tag.is_none(), false) {
                        action = Some(ListAction::Tag(None));
                    }
                    for t in view.tags {
                        let active = view.tag == Some(t.as_str());
                        if chip(ui, t, active, true) {
                            action =
                                Some(ListAction::Tag(if active { None } else { Some(t.clone()) }));
                        }
                    }
                });
            });
    }

    if view.duplicates > 0
        && matches!(view.section, Section::All | Section::Login)
        && search.is_empty()
    {
        ui.add_space(12.0);
        let (r, resp) = ui.allocate_exact_size(Vec2::new(w, 40.0), Sense::click());
        let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
        neu::surface(ui.painter(), th, r, 14.0, Depth::InsetSm, th.bg);
        icons::paint(
            ui.painter(),
            Rect::from_center_size(Pos2::new(r.left() + 22.0, r.center().y), Vec2::splat(14.0)),
            Icon::GitMerge,
            th.warning,
            false,
            th.bg,
        );
        let n = view.duplicates;
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(r.left() + 38.0, r.top()),
                Pos2::new(r.right() - 64.0, r.bottom()),
            ),
            &format!(
                "{n} duplicate {} detected",
                if n == 1 { "site" } else { "sites" }
            ),
            sans(12.0, Weight::Regular),
            th.text,
        );
        let m = crate::ui::widgets::galley(ui, "Merge", sans(12.0, Weight::SemiBold), th.accent);
        ui.painter().galley(
            Pos2::new(
                r.right() - 14.0 - m.size().x,
                r.center().y - m.size().y / 2.0,
            ),
            m,
            th.accent,
        );
        if resp.has_focus() {
            crate::ui::widgets::focus_ring(ui, th, r, 14.0);
        }
        crate::ui::widgets::name_widget(
            &resp,
            egui::Role::Button,
            true,
            "Review duplicate sites",
        );
        if resp.clicked() {
            action = Some(ListAction::GoToAudit);
        }
    }
    ui.add_space(12.0);

    if view.visible.is_empty() {
        let rest = ui.available_rect_before_wrap();
        ui.scope_builder(egui::UiBuilder::new().max_rect(rest).layout(egui::Layout::top_down(egui::Align::Center)), |ui| {
            ui.add_space((rest.height() / 2.0 - 90.0).max(20.0));
            let (r, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
            neu::surface(ui.painter(), th, r, 18.0, Depth::Inset, th.bg);
            icons::paint(ui.painter(), Rect::from_center_size(r.center(), Vec2::splat(24.0)), Icon::Sparkles, th.accent, false, th.bg);
            ui.add_space(16.0);
            let (title, body) = if view.total == 0 && view.section != Section::Trash {
                ("Your vault is empty", "Everything is encrypted locally with XChaCha20-Poly1305. Use New Entry to save logins, 2FA codes, cards, or secure notes.")
            } else if let (true, true, Some(c)) = (search.is_empty(), view.tag.is_none(), empty_copy(view.section)) {
                c
            } else if view.section == Section::Trash {
                ("Trash is empty", "Deleted items appear here until you restore or empty them.")
            } else {
                ("No matching items", "Try clearing your search or selecting another category.")
            };
            crate::ui::widgets::text(ui, title, sans(14.0, Weight::SemiBold), th.text);
            ui.add_space(6.0);
            ui.set_max_width(rest.width() - 32.0);
            ui.add(egui::Label::new(egui::RichText::new(body).font(sans(12.0, Weight::Regular)).color(th.muted)).wrap().halign(egui::Align::Center));
        });
        return action;
    }

    let row_h = 64.0;
    let gap = 8.0;
    let sel_index = view.selected.and_then(|id| {
        view.visible
            .iter()
            .position(|i| view.entries[*i].id == id)
    });
    let mut scroll = ScrollArea::vertical()
        .id_salt("entry-rows")
        .auto_shrink([false, false]);
    if view.scroll_to_selected {
        if let Some(i) = sel_index {
            let top = i as f32 * (row_h + gap);
            let state =
                egui::scroll_area::State::load(ui.ctx(), ui.make_persistent_id("entry-rows"));
            let viewport_h = ui.available_height();
            if let Some(st) = state {
                let off = st.clamped_offset().y;
                if top < off {
                    scroll = scroll.vertical_scroll_offset(top);
                } else if top + row_h > off + viewport_h {
                    scroll = scroll.vertical_scroll_offset(top + row_h - viewport_h);
                }
            }
        }
    }
    scroll.show_rows(ui, row_h + gap, view.visible.len(), |ui, range| {
        for i in range {
            let e = &view.entries[view.visible[i]];
            let (rect, _) = ui
                .allocate_exact_size(Vec2::new(ui.available_width(), row_h + gap), Sense::hover());
            let r = Rect::from_min_size(rect.min, Vec2::new(rect.width(), row_h));
            // One interact over the full row-plus-gap rect (the old
            // allocate+interact union was two Tab stops per row).
            let resp = ui
                .interact(rect, Id::unique(("row", &e.id)), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            let selected = view.selected == Some(e.id.as_str());
            if selected {
                neu::surface(ui.painter(), th, r, 16.0, Depth::RaisedSm, th.bg);
            } else if resp.hovered() {
                ui.painter().rect_filled(r, 16.0, th.hover_wash());
            }
            avatar(
                ui,
                th,
                Rect::from_min_size(
                    Pos2::new(r.left() + 14.0, r.center().y - 20.0),
                    Vec2::splat(40.0),
                ),
                e,
            );
            let text_left = r.left() + 14.0 + 40.0 + 12.0;
            let mut right = r.right() - 14.0;
            if e.favorite {
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(
                        Pos2::new(right - 7.0, r.top() + 22.0),
                        Vec2::splat(14.0),
                    ),
                    Icon::Star,
                    th.star,
                    true,
                    th.bg,
                );
                right -= 20.0;
            }
            if e.has_totp() {
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(
                        Pos2::new(right - 7.0, r.top() + 22.0),
                        Vec2::splat(14.0),
                    ),
                    Icon::ShieldCheck,
                    th.accent,
                    false,
                    th.bg,
                );
                right -= 20.0;
            }
            crate::ui::widgets::text_in(
                ui,
                Rect::from_min_max(
                    Pos2::new(text_left, r.top() + 12.0),
                    Pos2::new(right - 6.0, r.top() + 32.0),
                ),
                &e.title,
                sans(14.0, Weight::SemiBold),
                if selected { th.accent } else { th.text },
            );
            crate::ui::widgets::text_in(
                ui,
                Rect::from_min_max(
                    Pos2::new(text_left, r.top() + 34.0),
                    Pos2::new(r.right() - 14.0, r.top() + 52.0),
                ),
                &subtitle(e),
                sans(12.0, Weight::Regular),
                th.muted,
            );
            if resp.has_focus() {
                crate::ui::widgets::focus_ring(ui, th, r, 16.0);
            }
            crate::ui::widgets::name_toggle(
                &resp,
                egui::Role::ListBoxOption,
                true,
                selected,
                &e.title,
            );
            if resp.clicked() {
                action = Some(ListAction::Select(e.id.clone()));
            }
        }
    });
    action
}

//! The entry list column: section title, count and sort, New Entry
//! (or Empty Trash), search, tag chips, the duplicate-site banner,
//! and the rows — virtualised, so a large vault scrolls smoothly.

use eframe::egui::{self, CursorIcon, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};

use super::Section;
use crate::model::{Category, VaultEntry};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::layout::{self, space};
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
    pub trash_total: usize,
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
            .map_or_else(|| "Login".to_string(), |s| s.to_string()),
        Category::Card => crate::logic::card::last_four(&e.card_number)
            .or_else(|| (!e.cardholder_name.is_empty()).then(|| e.cardholder_name.clone()))
            .unwrap_or_else(|| "Payment card".into()),
        Category::Identity => [&e.email, &e.full_name]
            .iter()
            .find(|s| !s.is_empty())
            .map_or_else(|| "Identity".to_string(), |s| s.to_string()),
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
        Section::Totp => "2FA Codes",
        Section::Login => "Logins",
        Section::Note => "Secure Notes",
        Section::Card => "Payment Cards",
        Section::Identity => "Identities",
        Section::Audit => "Health Check",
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
            "No 2FA codes yet",
            "When a site gives you a 2FA setup key, save it on that login and its changing sign-in codes will show here.",
        ),
        Section::Note => (
            "No secure notes yet",
            "Save recovery codes, license keys, or anything private you want kept safe.",
        ),
        Section::Card => (
            "No payment cards yet",
            "Save card numbers, expiry dates, CVVs, and PINs, locked behind your master password.",
        ),
        Section::Identity => (
            "No identities saved yet",
            "Store addresses, contact details, and passport or ID numbers for quick copying.",
        ),
        _ => return None,
    })
}

fn avatar(ui: &Ui, th: &Theme, rect: Rect, e: &VaultEntry) {
    neu::surface(
        ui.painter(),
        th,
        rect,
        layout::RADIUS_CTRL,
        Depth::RaisedXs,
        th.bg,
    );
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
        Rect::from_center_size(rect.center(), Vec2::splat(layout::ICON_BTN_GLYPH)),
        icon,
        th.accent,
        false,
        th.bg,
    );
}

pub fn show(ui: &mut Ui, th: &Theme, view: &ListView, search: &mut String) -> Option<ListAction> {
    let mut action = None;
    let w = ui.available_width();
    // Header: title/meta on the pane's left edge, the action on
    // its right edge — the same edges search and rows use below.
    // Reserve the action button's measured width (icon + gap +
    // label + padding) so a long section title truncates instead
    // of sliding under it.
    let action_label = if view.section == Section::Trash {
        "Empty Trash"
    } else {
        "New Entry"
    };
    let action_w =
        crate::ui::widgets::galley(ui, action_label, sans(12.0, Weight::SemiBold), th.text)
            .size()
            .x
            + layout::ICON_S
            + space::XS
            + 2.0 * space::M
            + space::XXS;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_max_width((w - action_w - space::M).max(110.0));
            crate::ui::widgets::text(
                ui,
                section_title(view.section),
                sans(16.0, Weight::SemiBold),
                th.text,
            );
            ui.add_space(space::XXS);
            ui.horizontal(|ui| {
                // Inline text gets its measured width only, so the
                // sort button sits right after it on the same row
                // (a truncating label would claim the full width).
                let n = view.visible.len();
                let mut count_w = 0.0;
                for (label, font) in [
                    (
                        format!("{n} {}", if n == 1 { "item" } else { "items" }),
                        mono(12.0, Weight::Regular),
                    ),
                    ("  ·  ".to_string(), sans(12.0, Weight::Regular)),
                ] {
                    let g = crate::ui::widgets::galley(ui, &label, font, th.muted);
                    count_w += g.size().x;
                    let (r, _) = ui.allocate_exact_size(
                        Vec2::new(g.size().x, layout::TEXT_ROW_H),
                        Sense::hover(),
                    );
                    ui.painter().galley(
                        Pos2::new(r.left(), r.center().y - g.size().y / 2.0),
                        g,
                        th.muted,
                    );
                }
                if !search.trim().is_empty() {
                    // Search results are best matches first; the
                    // sort choice does not apply, so say so
                    // instead of showing a sort that is not used.
                    let g = crate::ui::widgets::galley(
                        ui,
                        "Best matches first",
                        sans(12.0, Weight::Regular),
                        th.muted,
                    );
                    let (r, _) = ui.allocate_exact_size(
                        Vec2::new(g.size().x, layout::TEXT_ROW_H),
                        Sense::hover(),
                    );
                    ui.painter().galley(
                        Pos2::new(r.left(), r.center().y - g.size().y / 2.0),
                        g,
                        th.muted,
                    );
                } else if Button::new({
                    // The full wording only where it fits beside
                    // the count without sliding under the action
                    // button (at the default list width it does
                    // not); the tooltip carries the full meaning.
                    let full = if view.sort_recent {
                        "Favorites, then recent"
                    } else {
                        "Favorites, then A–Z"
                    };
                    let sort_w =
                        crate::ui::widgets::galley(ui, full, sans(12.0, Weight::Regular), th.muted)
                            .size()
                            .x
                            + layout::ICON_BTN_GLYPH
                            + space::XS
                            + 3.0 * space::XXS;
                    if count_w + sort_w <= w - action_w - space::M {
                        full
                    } else if view.sort_recent {
                        "Recent"
                    } else {
                        "A–Z"
                    }
                })
                .icon(Icon::ArrowUpDown)
                .icon_size(layout::ICON_S)
                .kind(Kind::Ghost)
                .size(layout::TEXT_ROW_H, space::XXS, layout::RADIUS_S)
                .font(sans(12.0, Weight::Regular))
                .tooltip("Change sort order (favorites always stay on top)")
                .show(ui, th)
                .clicked()
                {
                    action = Some(ListAction::ToggleSort);
                }
            });
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if view.section == Section::Trash {
                // Empties the whole Trash, even while a search
                // hides some of it.
                let any = view.trash_total > 0;
                if Button::new("Empty Trash")
                    .icon(Icon::Trash)
                    .size(layout::BTN_H_S, space::M, layout::RADIUS_CTRL)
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
                .size(layout::BTN_H_S, space::M, layout::RADIUS_CTRL)
                .tooltip("New Entry (Ctrl+N)")
                .show(ui, th)
                .clicked()
            {
                action = Some(ListAction::New);
            }
        });
    });
    ui.add_space(space::M);
    Field::new(SEARCH_ID, search)
        .hint("Search vault (Ctrl+K)")
        .leading(Icon::Search)
        .clearable()
        .size(layout::FIELD_H, 14.0)
        .radius(layout::RADIUS_CTRL)
        .focus(view.focus_search)
        .show(ui, th);

    if !view.tags.is_empty() && view.section != Section::Trash {
        ui.add_space(space::S);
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
                        let width = g.size().x
                            + 2.0 * space::S
                            + if icon {
                                layout::ICON_S + space::XS
                            } else {
                                0.0
                            };
                        let (r, resp) = ui.allocate_exact_size(
                            Vec2::new(width, layout::BTN_H_XS),
                            Sense::click(),
                        );
                        let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                        if active {
                            neu::surface(
                                ui.painter(),
                                th,
                                r,
                                layout::RADIUS_S,
                                Depth::InsetSm,
                                th.bg,
                            );
                        }
                        let c = if active {
                            th.accent
                        } else if resp.hovered() {
                            th.text
                        } else {
                            th.muted
                        };
                        let mut x = r.left() + space::S;
                        if icon {
                            icons::paint(
                                ui.painter(),
                                Rect::from_center_size(
                                    Pos2::new(x + layout::ICON_S / 2.0, r.center().y),
                                    Vec2::splat(layout::ICON_S),
                                ),
                                Icon::Tag,
                                c,
                                false,
                                th.bg,
                            );
                            x += layout::ICON_S + space::XS;
                        }
                        let g =
                            crate::ui::widgets::galley(ui, label, sans(12.0, Weight::Medium), c);
                        ui.painter()
                            .galley(Pos2::new(x, r.center().y - g.size().y / 2.0), g, c);
                        if resp.has_focus() {
                            crate::ui::widgets::focus_ring(ui, th, r, layout::RADIUS_S);
                        }
                        crate::ui::widgets::name_toggle(
                            &resp,
                            egui::Role::RadioButton,
                            true,
                            active,
                            label,
                        );
                        ui.add_space(space::XS);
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
        ui.add_space(space::S);
        let (r, resp) = ui.allocate_exact_size(Vec2::new(w, layout::BTN_H), Sense::click());
        let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
        neu::surface(
            ui.painter(),
            th,
            r,
            layout::RADIUS_CTRL,
            Depth::InsetSm,
            th.bg,
        );
        icons::paint(
            ui.painter(),
            Rect::from_center_size(
                Pos2::new(
                    r.left() + layout::FIELD_PAD_X + layout::ICON_S / 2.0,
                    r.center().y,
                ),
                Vec2::splat(layout::ICON_S),
            ),
            Icon::GitMerge,
            th.warning,
            false,
            th.bg,
        );
        let n = view.duplicates;
        let m = crate::ui::widgets::galley(ui, "Merge", sans(12.0, Weight::SemiBold), th.accent);
        let merge_x = r.right() - layout::FIELD_PAD_X - m.size().x;
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(r.left() + layout::FIELD_PAD_X + layout::ICON_COL, r.top()),
                Pos2::new(merge_x - space::S, r.bottom()),
            ),
            &format!(
                "{n} duplicate {} detected",
                if n == 1 { "site" } else { "sites" }
            ),
            sans(12.0, Weight::Regular),
            th.text,
        );
        ui.painter().galley(
            Pos2::new(merge_x, r.center().y - m.size().y / 2.0),
            m,
            th.accent,
        );
        if resp.has_focus() {
            crate::ui::widgets::focus_ring(ui, th, r, layout::RADIUS_CTRL);
        }
        crate::ui::widgets::name_widget(&resp, egui::Role::Button, true, "Review duplicate sites");
        if resp.clicked() {
            action = Some(ListAction::GoToAudit);
        }
    }
    ui.add_space(space::S);

    if view.visible.is_empty() {
        let rest = ui.available_rect_before_wrap();
        ui.scope_builder(egui::UiBuilder::new().max_rect(rest).layout(egui::Layout::top_down(egui::Align::Center)), |ui| {
            ui.set_max_width((rest.width() - 2.0 * layout::PANE_PAD_X).max(120.0));
            ui.add_space(
                (rest.height() / 2.0 - (layout::LIST_ROW_H + space::XXL + space::XS))
                    .max(space::L),
            );
            let (r, _) =
                ui.allocate_exact_size(Vec2::splat(layout::LIST_ROW_H), Sense::hover());
            neu::surface(ui.painter(), th, r, layout::RADIUS_CARD, Depth::Inset, th.bg);
            icons::paint(ui.painter(), Rect::from_center_size(r.center(), Vec2::splat(layout::ICON_COL)), Icon::Sparkles, th.accent, false, th.bg);
            ui.add_space(space::M);
            let (title, body) = if !search.trim().is_empty() || view.tag.is_some() {
                ("No matching items", "Try clearing your search or selecting another category.")
            } else if view.total == 0 && view.section != Section::Trash {
                ("Your vault is empty", "Your passwords stay locked and encrypted on this computer, and only you can open them. Use New Entry to save a login, 2FA code, card, or private note.")
            } else if let Some(c) = empty_copy(view.section) {
                c
            } else if view.section == Section::Trash {
                ("Trash is empty", "Deleted items stay here until you bring them back or delete them for good.")
            } else {
                ("No matching items", "Try clearing your search or selecting another category.")
            };
            ui.add(
                egui::Label::new(
                    egui::RichText::new(title)
                        .font(sans(14.0, Weight::SemiBold))
                        .color(th.text),
                )
                .wrap()
                .halign(egui::Align::Center),
            );
            ui.add_space(space::XS);
            ui.add(egui::Label::new(egui::RichText::new(body).font(sans(12.0, Weight::Regular)).color(th.muted)).wrap().halign(egui::Align::Center));
        });
        return action;
    }

    let row_h = layout::LIST_ROW_H;
    let gap = space::XS;
    let sel_index = view
        .selected
        .and_then(|id| view.visible.iter().position(|i| view.entries[*i].id == id));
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
                neu::surface(
                    ui.painter(),
                    th,
                    r,
                    layout::RADIUS_CTRL,
                    Depth::RaisedSm,
                    th.bg,
                );
            } else if resp.hovered() {
                ui.painter()
                    .rect_filled(r, layout::RADIUS_CTRL, th.hover_wash());
            }
            // Fixed row structure on every row: avatar column,
            // title/subtitle at one x, and a two-slot badge column
            // (star, then 2FA) reserved whether or not the badges
            // are present, so text width never shifts row to row.
            let avatar_size = layout::LIST_ROW_H - space::M;
            avatar(
                ui,
                th,
                Rect::from_min_size(
                    Pos2::new(r.left() + space::M, r.center().y - avatar_size / 2.0),
                    Vec2::splat(avatar_size),
                ),
                e,
            );
            let text_left = r.left() + space::M + avatar_size + space::S;
            let badge_col_left = r.right() - space::M - 2.0 * layout::ICON_COL;
            let title_h = layout::TEXT_ROW_H;
            let sub_h = layout::TEXT_ROW_H - space::XXS;
            let text_top = r.center().y - (title_h + sub_h) / 2.0;
            let badge_y = text_top + title_h / 2.0;
            if e.favorite {
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(
                        Pos2::new(badge_col_left + layout::ICON_COL / 2.0, badge_y),
                        Vec2::splat(layout::ICON_S),
                    ),
                    Icon::Star,
                    th.star,
                    true,
                    th.bg,
                );
            }
            if e.has_totp() {
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(
                        Pos2::new(
                            badge_col_left + layout::ICON_COL + layout::ICON_COL / 2.0,
                            badge_y,
                        ),
                        Vec2::splat(layout::ICON_S),
                    ),
                    Icon::ShieldCheck,
                    th.accent,
                    false,
                    th.bg,
                );
            }
            let text_right = badge_col_left - space::XS;
            crate::ui::widgets::text_in(
                ui,
                Rect::from_min_max(
                    Pos2::new(text_left, text_top),
                    Pos2::new(text_right, text_top + title_h),
                ),
                &e.title,
                sans(14.0, Weight::SemiBold),
                if selected { th.accent } else { th.text },
            );
            crate::ui::widgets::text_in(
                ui,
                Rect::from_min_max(
                    Pos2::new(text_left, text_top + title_h),
                    Pos2::new(text_right, text_top + title_h + sub_h),
                ),
                &subtitle(e),
                sans(12.0, Weight::Regular),
                th.muted,
            );
            if resp.has_focus() {
                crate::ui::widgets::focus_ring(ui, th, r, layout::RADIUS_CTRL);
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

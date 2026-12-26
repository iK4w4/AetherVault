//! The entry list column: section title, count and sort, New Entry
//! (or Empty Trash), search, tag chips, the duplicate-site banner,
//! and the rows — virtualised, so a large vault scrolls smoothly.

use eframe::egui::{self, CursorIcon, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};

use super::Section;
use crate::logic::validate::{has_no_visible_characters, is_invisible_paste_mark};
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

/// What a surface shows for a title: an old-vault entry whose
/// title has no visible characters (only whitespace or invisible
/// paste marks) renders as "Untitled Entry" — the same fallback
/// the model uses for an empty title — instead of a blank heading
/// nobody can read or find by name. Shared by the list row, the
/// detail header and the health audit, which each used to paint
/// the raw title (blank outside the list).
pub(crate) fn display_title(title: &str) -> &str {
    if has_no_visible_characters(title) {
        "Untitled Entry"
    } else {
        title
    }
}

/// First character the avatar can actually draw: a title of only
/// invisible marks (or one starting with one) used to paint an
/// invisible glyph instead of falling back to the Globe icon.
fn avatar_initial(e: &VaultEntry) -> Option<char> {
    e.title
        .chars()
        .find(|c| !c.is_whitespace() && !is_invisible_paste_mark(*c))
}

fn subtitle(e: &VaultEntry) -> String {
    match e.category {
        Category::Login => {
            let base = [&e.username, &e.url]
                .iter()
                .find(|s| !has_no_visible_characters(s))
                .map_or_else(|| "Login".to_string(), |s| s.to_string());
            // Same "(invalid 2FA)" flag the audit, search
            // and detail view show: an entry whose 2FA setup key
            // does not parse never produces a code, but the list row
            // gave no hint — the user had to open it to find out.
            // Same validity check as the audit and search.
            if e.has_totp() && !crate::logic::totp_input::is_valid(e.totp()) {
                format!("{base} (invalid 2FA)")
            } else if !e.has_totp()
                && crate::logic::audit::normalize_domain(&e.url)
                    .is_some_and(|d| crate::logic::audit::domain_supports_totp(&d))
            {
                // Same "(2FA available)" hint the detail view shows
                // and search indexes: the site
                // offers 2FA but no setup key is saved, so the user
                // can tell at a glance which logins still need 2FA
                // turned on. A saved key (valid or not) never shows
                // this — it shows "(invalid 2FA)" above, or nothing.
                format!("{base} (2FA available)")
            } else {
                base
            }
        }
        Category::Card => {
            // Brand first when known: the detail view
            // and search both name it, but the list row
            // showed only "•••• 1111", so two cards ending in
            // the same digits from different networks looked
            // identical until opened. Unknown brand ("Card") adds
            // nothing, so no prefix; a card with no digits keeps
            // the cardholder / "Payment card" fallback unprefixed.
            let base = match crate::logic::card::last_four(&e.card_number) {
                Some(l4) => match crate::logic::card::detect_brand(&e.card_number) {
                    Some(brand) if brand != "Card" => format!("{brand} {l4}"),
                    _ => l4,
                },
                None => {
                    if !has_no_visible_characters(&e.cardholder_name) {
                        e.cardholder_name.clone()
                    } else {
                        "Payment card".into()
                    }
                }
            };
            // Same "(expired)" flag the detail view shows:
            // without it an expired card looks fine in the list
            // until the user opens it. Same for "(expiring soon)"
            //: the detail view, editor and search flag
            // it, the list row did not.
            let (y, m) = crate::logic::card::current_year_month();
            let expired = e
                .card_expiry
                .as_deref()
                .is_some_and(|x| crate::logic::card::expiry_is_expired(x, y, m));
            let expiring_soon = e
                .card_expiry
                .as_deref()
                .is_some_and(|x| crate::logic::card::expiry_is_expiring_soon(x, y, m));
            // Same for an invalid-format expiry: the audit
            // and search flag it, the list row did not. Empty expiry
            // is not flagged — no expiry set is not an invalid one.
            let invalid_expiry = e
                .card_expiry
                .as_deref()
                .is_some_and(|x| !x.is_empty() && !crate::logic::card::expiry_has_valid_format(x));
            // Same for a number that fails its Luhn checksum:
            // the audit, search and detail view flag it, the list row
            // did not. Shorter numbers are partial/legacy, not a failed
            // checksum — same 13-digit floor as the detail view.
            let invalid_number = crate::logic::card::number_is_invalid(&e.card_number);
            if expired {
                format!("{base} (expired)")
            } else if expiring_soon {
                format!("{base} (expiring soon)")
            } else if invalid_expiry {
                format!("{base} (invalid expiry)")
            } else if invalid_number {
                format!("{base} (invalid number)")
            } else {
                base
            }
        }
        Category::Identity => [&e.email, &e.full_name]
            .iter()
            .find(|s| !has_no_visible_characters(s))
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
            if has_no_visible_characters(&first) {
                "Secure note".into()
            } else {
                first
            }
        }
    }
}

/// Screen-reader name for a list row: the display title plus the
/// subtitle, so the flags the subtitle carries (expired card,
/// invalid 2FA, 2FA available, brand, …) are announced — the row
/// used to name only the title, so a screen-reader user heard
/// "GitHub" and never learned the entry's 2FA never produces a
/// code or its card is expired.
fn row_accessible_name(e: &VaultEntry) -> String {
    format!("{}, {}", display_title(&e.title), subtitle(e))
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
            if let Some(c) = avatar_initial(e) {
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
        // Chips wrap onto as many rows as they need (the old
        // hidden-scrollbar horizontal scroll hid every tag past
        // the pane edge), each with a real surface so it reads
        // as a control, capped in width with an ellipsis and a
        // tooltip for a long tag name.
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(space::XS, space::XS);
            ui.horizontal_wrapped(|ui| {
                let chip = |ui: &mut Ui, label: &str, active: bool, icon: bool| {
                    let g =
                        crate::ui::widgets::galley(ui, label, sans(12.0, Weight::Medium), th.text);
                    let icon_w = if icon {
                        layout::ICON_S + space::XS
                    } else {
                        0.0
                    };
                    let width = (g.size().x + 2.0 * space::S + icon_w)
                        .min(ui.available_width().max(64.0))
                        .min(240.0);
                    let (r, resp) =
                        ui.allocate_exact_size(Vec2::new(width, layout::BTN_H_XS), Sense::click());
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                    neu::surface(
                        ui.painter(),
                        th,
                        r,
                        layout::RADIUS_S,
                        if active {
                            Depth::InsetSm
                        } else {
                            Depth::RaisedXs
                        },
                        th.bg,
                    );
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
                        x += icon_w;
                    }
                    let elided = crate::ui::widgets::text_in(
                        ui,
                        Rect::from_min_max(
                            Pos2::new(x, r.top()),
                            Pos2::new(r.right() - space::S, r.bottom()),
                        ),
                        label,
                        sans(12.0, Weight::Medium),
                        c,
                    );
                    if elided {
                        crate::ui::widgets::tooltip::show(ui, th, &resp, label, false);
                    }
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
                    resp.clicked()
                };
                if chip(ui, "All Tags", view.tag.is_none(), false) {
                    action = Some(ListAction::Tag(None));
                }
                for t in view.tags {
                    let active = view.tag == Some(t.as_str());
                    if chip(ui, t, active, true) {
                        action = Some(ListAction::Tag(if active { None } else { Some(t.clone()) }));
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
        let banner = format!(
            "{n} duplicate {} detected",
            if n == 1 { "site" } else { "sites" }
        );
        let banner_elided = crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(r.left() + layout::FIELD_PAD_X + layout::ICON_COL, r.top()),
                Pos2::new(merge_x - space::S, r.bottom()),
            ),
            &banner,
            sans(12.0, Weight::Regular),
            th.text,
        );
        if banner_elided {
            crate::ui::widgets::tooltip::show(ui, th, &resp, &banner, false);
        }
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
            // allocate+interact union was two Tab stops per row),
            // and one Tab stop for the whole list: the selected
            // row (or the first, when nothing visible is selected)
            // is focusable, arrows move from there. Every row used
            // to be a Tab stop, so keyboard users tabbed through
            // the entire vault to get past the list.
            let tab_stop = i == sel_index.unwrap_or(0);
            let resp = ui
                .interact(
                    rect,
                    Id::unique(("row", &e.id)),
                    crate::ui::widgets::group_sense(tab_stop),
                )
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
            let title_elided = crate::ui::widgets::text_in(
                ui,
                Rect::from_min_max(
                    Pos2::new(text_left, text_top),
                    Pos2::new(text_right, text_top + title_h),
                ),
                display_title(&e.title),
                sans(14.0, Weight::SemiBold),
                if selected { th.accent } else { th.text },
            );
            let sub = subtitle(e);
            let sub_elided = crate::ui::widgets::text_in(
                ui,
                Rect::from_min_max(
                    Pos2::new(text_left, text_top + title_h),
                    Pos2::new(text_right, text_top + title_h + sub_h),
                ),
                &sub,
                sans(12.0, Weight::Regular),
                th.muted,
            );
            if title_elided || sub_elided {
                crate::ui::widgets::tooltip::show(ui, th, &resp, &row_accessible_name(e), false);
            }
            if resp.has_focus() {
                crate::ui::widgets::focus_ring(ui, th, r, layout::RADIUS_CTRL);
            }
            crate::ui::widgets::name_toggle(
                &resp,
                egui::Role::ListBoxOption,
                true,
                selected,
                &row_accessible_name(e),
            );
            if resp.clicked() {
                action = Some(ListAction::Select(e.id.clone()));
            }
        }
    });
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtitle_skips_fields_with_no_visible_characters() {
        // Login: invisible-only username falls through to the URL,
        // and an invisible-only URL falls through to "Login".
        let mut e = VaultEntry::new(Category::Login, 0);
        e.username = "\u{200c}".to_string();
        e.url = "example.com".to_string();
        assert_eq!(subtitle(&e), "example.com");
        e.url = "\u{200b}".to_string();
        assert_eq!(subtitle(&e), "Login");
        // Identity: invisible-only email falls through to the name.
        let mut id = VaultEntry::new(Category::Identity, 0);
        id.email = "\u{feff}".to_string();
        id.full_name = "Sara".to_string();
        assert_eq!(subtitle(&id), "Sara");
        // Note: an invisible-only first line is no preview.
        let mut n = VaultEntry::new(Category::Note, 0);
        n.notes = "\u{200b}\nreal second line".to_string();
        assert_eq!(subtitle(&n), "Secure note");
        // Visible values with a mark inside still show.
        let mut v = VaultEntry::new(Category::Login, 0);
        v.username = "ali\u{200c}ce".to_string();
        assert_eq!(subtitle(&v), "ali\u{200c}ce");
    }

    #[test]
    fn display_title_falls_back_for_invisible_only_titles() {
        let mut e = VaultEntry::new(Category::Login, 0);
        e.title = "\u{200c}".to_string();
        assert_eq!(display_title(&e.title), "Untitled Entry");
        e.title = String::new();
        assert_eq!(display_title(&e.title), "Untitled Entry");
        e.title = "Bank\u{200c}".to_string();
        assert_eq!(display_title(&e.title), "Bank\u{200c}");
    }

    #[test]
    fn card_subtitle_flags_an_expired_card() {
        // Expired (01/20) and live (12/99) bracket any real "now",
        // so the test does not depend on the clock.
        let mut old = VaultEntry::new(Category::Card, 0);
        old.card_number = "4111111111111111".to_string();
        old.card_expiry = Some("01/20".to_string());
        assert_eq!(subtitle(&old), "Visa •••• 1111 (expired)");
        let mut live = VaultEntry::new(Category::Card, 0);
        live.card_number = "4111111111111111".to_string();
        live.card_expiry = Some("12/99".to_string());
        assert_eq!(subtitle(&live), "Visa •••• 1111");
        // No expiry at all: no flag.
        let mut none = VaultEntry::new(Category::Card, 0);
        none.card_number = "4111111111111111".to_string();
        assert_eq!(subtitle(&none), "Visa •••• 1111");
    }

    #[test]
    fn card_subtitle_names_the_brand_before_the_last_four() {
        // The detail view and search both name
        // the brand, but the list row showed only "•••• 1111",
        // so two cards ending in the same digits from different
        // networks looked identical until opened.
        let mut visa = VaultEntry::new(Category::Card, 0);
        visa.card_number = "4111111111111111".to_string();
        assert_eq!(subtitle(&visa), "Visa •••• 1111");
        let mut mc = VaultEntry::new(Category::Card, 0);
        mc.card_number = "5500000000000004".to_string();
        assert_eq!(subtitle(&mc), "Mastercard •••• 0004");
        // Unknown brand: no prefix, same as before. (Luhn-valid so
        // the invalid-number flag stays out of this test's way.)
        let mut unknown = VaultEntry::new(Category::Card, 0);
        unknown.card_number = "9999999999999995".to_string();
        assert_eq!(subtitle(&unknown), "•••• 9995");
        // No digits at all: the cardholder fallback stays
        // unprefixed — there is no brand to name.
        let mut named = VaultEntry::new(Category::Card, 0);
        named.cardholder_name = "Sara".to_string();
        assert_eq!(subtitle(&named), "Sara");
    }

    #[test]
    fn card_subtitle_flags_a_card_expiring_soon() {
        // Dates built off the real clock, so the test never goes stale.
        let (y, m) = crate::logic::card::current_year_month();
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        let soon = format!("{:02}/{:02}", nm, ny % 100);
        let mut e = VaultEntry::new(Category::Card, 0);
        e.card_number = "4111111111111111".to_string();
        e.card_expiry = Some(soon);
        assert_eq!(subtitle(&e), "Visa •••• 1111 (expiring soon)");
        // Expired still wins over expiring soon.
        e.card_expiry = Some("01/20".to_string());
        assert_eq!(subtitle(&e), "Visa •••• 1111 (expired)");
    }

    #[test]
    fn card_subtitle_flags_a_card_with_an_invalid_expiry() {
        // "13/29" and "28.12" bracket no real clock: both are
        // unparseable in any month, so the test never goes stale.
        let mut bad = VaultEntry::new(Category::Card, 0);
        bad.card_number = "4111111111111111".to_string();
        bad.card_expiry = Some("13/29".to_string());
        assert_eq!(subtitle(&bad), "Visa •••• 1111 (invalid expiry)");
        bad.card_expiry = Some("28.12".to_string());
        assert_eq!(subtitle(&bad), "Visa •••• 1111 (invalid expiry)");
        // A live card and an empty expiry carry no flag.
        bad.card_expiry = Some("12/99".to_string());
        assert_eq!(subtitle(&bad), "Visa •••• 1111");
        bad.card_expiry = Some(String::new());
        assert_eq!(subtitle(&bad), "Visa •••• 1111");
    }

    #[test]
    fn card_subtitle_flags_a_card_with_an_invalid_number() {
        // "4111 1111 1111 1112" fails Luhn; the valid number and a
        // short number carry no flag — same 13-digit floor as the
        // detail view and the audit.
        let mut bad = VaultEntry::new(Category::Card, 0);
        bad.card_number = "4111 1111 1111 1112".to_string();
        assert_eq!(subtitle(&bad), "Visa •••• 1112 (invalid number)");
        bad.card_number = "4111111111111111".to_string();
        assert_eq!(subtitle(&bad), "Visa •••• 1111");
        bad.card_number = "4111 1111 111".to_string();
        assert_eq!(subtitle(&bad), "Visa •••• 1111");
    }

    #[test]
    fn login_subtitle_flags_an_invalid_totp_secret() {
        // "JBSW!" does not parse as a base32 secret; the valid secret
        // and no secret carry no flag — same validity check as the
        // audit and search.
        let mut bad = VaultEntry::new(Category::Login, 0);
        bad.username = "alice".to_string();
        bad.totp_secret = Some("JBSW!".to_string());
        assert_eq!(subtitle(&bad), "alice (invalid 2FA)");
        bad.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
        assert_eq!(subtitle(&bad), "alice");
        bad.totp_secret = None;
        assert_eq!(subtitle(&bad), "alice");
    }

    #[test]
    fn login_subtitle_flags_a_site_offering_2fa_without_a_saved_key() {
        // github.com is in the 2FA Directory; example.com is not.
        // Same check as the detail view's hint and the
        // search index.
        let mut e = VaultEntry::new(Category::Login, 0);
        e.username = "alice".to_string();
        e.url = "https://github.com".to_string();
        assert_eq!(subtitle(&e), "alice (2FA available)");
        e.url = "https://example.com".to_string();
        assert_eq!(subtitle(&e), "alice");
        e.url = "https://github.com".to_string();
        e.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
        assert_eq!(subtitle(&e), "alice");
        e.totp_secret = Some("JBSW!".to_string());
        assert_eq!(subtitle(&e), "alice (invalid 2FA)");
    }

    #[test]
    fn avatar_initial_skips_invisible_marks() {
        let mut e = VaultEntry::new(Category::Login, 0);
        e.title = "\u{200c}".to_string();
        assert_eq!(avatar_initial(&e), None);
        e.title = "\u{200c}Bank".to_string();
        assert_eq!(avatar_initial(&e), Some('B'));
        e.title = "Bank".to_string();
        assert_eq!(avatar_initial(&e), Some('B'));
    }

    #[test]
    fn row_accessible_name_carries_title_and_subtitle() {
        // The row used to announce only the title, so the flags the
        // subtitle carries were silent to screen readers.
        let mut bad = VaultEntry::new(Category::Login, 0);
        bad.title = "GitHub".to_string();
        bad.username = "alice".to_string();
        bad.totp_secret = Some("JBSW!".to_string());
        assert_eq!(row_accessible_name(&bad), "GitHub, alice (invalid 2FA)");
        let mut card = VaultEntry::new(Category::Card, 0);
        card.title = "My Card".to_string();
        card.card_number = "4111111111111111".to_string();
        card.card_expiry = Some("01/20".to_string());
        assert_eq!(
            row_accessible_name(&card),
            "My Card, Visa •••• 1111 (expired)"
        );
        let mut plain = VaultEntry::new(Category::Login, 0);
        plain.title = "Bank".to_string();
        plain.username = "bob".to_string();
        assert_eq!(row_accessible_name(&plain), "Bank, bob");
    }
}

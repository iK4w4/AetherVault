//! The entry detail panel: header, actions (favourite / Edit / Move
//! to Trash, or Restore / Delete Forever in the Trash), one inset row
//! per field with reveal, open and Copy, the live 2FA code, custom
//! fields, notes, and password history.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{self, Pos2, Rect, Role, ScrollArea, Sense, Ui, Vec2};

use super::totp::TotpView;
use crate::logic::card;
use crate::logic::strength::StrengthCache;
use crate::logic::validate::has_no_visible_characters;
use crate::model::{Category, VaultEntry};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::layout::{self, space};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::{Button, Kind};
use crate::ui::widgets::meter::meter;
use crate::ui::widgets::name_widget;

/// A revealed secret re-hides itself after this long.
const REVEAL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct DetailState {
    key: Option<(String, i64, usize)>,
    /// Revealed field keys, with when each was revealed.
    revealed: HashMap<String, Instant>,
    copied: Option<(String, Instant)>,
    show_history: bool,
    pub totp: TotpView,
}

pub enum DetailAction {
    /// Copy a stored field by its engine field spec.
    CopyField {
        spec: String,
        label: String,
    },
    /// Copy a value computed here (the current 2FA code).
    CopyValue {
        value: String,
        label: String,
    },
    ToggleFavorite,
    Edit,
    Trash,
    Restore,
    DeleteForever,
    RestoreHistory(String),
    OpenUrl(String),
    Back,
}

impl DetailState {
    /// Reveal state resets when the entry, its edit stamp or its
    /// history changes — a reveal never carries over.
    fn sync(&mut self, e: &VaultEntry) {
        let key = (e.id.clone(), e.updated_at, e.password_history.len());
        if self.key.as_ref() != Some(&key) {
            self.key = Some(key);
            self.revealed.clear();
            self.copied = None;
            self.show_history = false;
            self.totp = TotpView::default();
        }
    }

    /// The copy did not land: drop the "Copied" tick (and the
    /// 2FA card's, which copies through the same path).
    pub fn clear_copied(&mut self) {
        self.copied = None;
        self.totp.clear_copied();
    }

    pub fn clear(&mut self) {
        self.totp.wipe();
        *self = Self::default();
    }

    fn is_revealed(&self, key: &str) -> bool {
        self.revealed
            .get(key)
            .is_some_and(|t| t.elapsed() < REVEAL_TIMEOUT)
    }

    /// Drop expired reveals; returns how long until the next one
    /// expires, so the caller can schedule the repaint that hides it.
    fn prune_reveals(&mut self) -> Option<Duration> {
        self.revealed.retain(|_, t| t.elapsed() < REVEAL_TIMEOUT);
        self.revealed
            .values()
            .map(|t| REVEAL_TIMEOUT.saturating_sub(t.elapsed()))
            .min()
    }

    fn copied(&self, k: &str) -> bool {
        self.copied
            .as_ref()
            .is_some_and(|(f, t)| f == k && t.elapsed() < Duration::from_millis(1600))
    }
}

struct Row<'a> {
    label: String,
    value: &'a str,
    key: String,
    spec: String,
    mono: bool,
    masked: Option<String>,
    url: Option<String>,
}

impl<'a> Row<'a> {
    fn plain(label: &str, value: &'a str, spec: &str) -> Self {
        Self {
            label: label.into(),
            value,
            key: spec.into(),
            spec: spec.into(),
            mono: false,
            masked: None,
            url: None,
        }
    }
    fn mono(mut self) -> Self {
        self.mono = true;
        self
    }
    fn secret(mut self, shown_masked: String) -> Self {
        self.mono = true;
        self.masked = Some(shown_masked);
        self
    }
}

fn dots(value: &str) -> String {
    "•".repeat(value.chars().count().clamp(8, 18))
}

/// One Copy-button width for every card in this pane (field rows,
/// history, and — measured the same way — the 2FA card): sized for
/// the wider "Copied" label so the button never changes width or
/// right edge when it flips state.
pub(crate) fn copy_width(ui: &Ui) -> f32 {
    crate::ui::widgets::galley(
        ui,
        "Copied",
        sans(12.0, Weight::Medium),
        egui::Color32::WHITE,
    )
    .size()
    .x + layout::ICON_S
        + space::XS
        + 2.0 * space::S
        + space::XXS
}

fn row(ui: &mut Ui, th: &Theme, st: &mut DetailState, r: Row) -> Option<DetailAction> {
    if r.value.is_empty() {
        return None;
    }
    let mut action = None;
    let revealed = st.is_revealed(&r.key);
    let display = match (&r.masked, revealed) {
        (Some(m), false) => m.clone(),
        _ => r.value.to_string(),
    };
    let w = ui.available_width();
    let font = if r.mono {
        mono(14.0, Weight::Regular)
    } else {
        sans(14.0, Weight::Medium)
    };
    // Card grid: label/value at CARD_PAD on the left, the button
    // column ending at CARD_PAD on the right, every button
    // BTN_H_XS tall (eye/open are ICON_BTN_M squares).
    let copy_w = copy_width(ui);
    let icon_btns = usize::from(r.masked.is_some()) + usize::from(r.url.is_some());
    let buttons_w = copy_w + icon_btns as f32 * (layout::ICON_BTN_M + space::XS);
    let text_w = (w - 2.0 * layout::CARD_PAD - buttons_w - space::M).max(60.0);
    let g = crate::ui::widgets::wrap_galley_anywhere(ui, &display, font, th.text, text_w);
    let lg = crate::ui::widgets::galley(ui, &r.label, sans(12.0, Weight::Medium), th.muted);
    let h = (lg.size().y + space::XXS + g.size().y + 2.0 * space::S)
        .max(layout::LIST_ROW_H + space::XS);
    let (rect, card_resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    neu::surface(
        ui.painter(),
        th,
        rect,
        layout::RADIUS_CARD,
        Depth::Inset,
        th.bg,
    );
    let top = rect.center().y - (lg.size().y + space::XXS + g.size().y) / 2.0;
    let lgh = lg.size().y;
    // A long custom-field label elides before the buttons (it
    // used to hard-clip mid-glyph); the tooltip carries the rest.
    let label_elided = crate::ui::widgets::text_in(
        ui,
        Rect::from_min_size(
            Pos2::new(rect.left() + layout::CARD_PAD, top),
            Vec2::new(text_w, lgh),
        ),
        &r.label,
        sans(12.0, Weight::Medium),
        th.muted,
    );
    if label_elided {
        crate::ui::widgets::tooltip::show(ui, th, &card_resp, &r.label, false);
    }
    ui.painter().galley(
        Pos2::new(rect.left() + layout::CARD_PAD, top + lgh + space::XXS),
        g,
        th.text,
    );

    let mut x = rect.right() - layout::CARD_PAD;
    let copied = st.copied(&r.key);
    let copy_rect = Rect::from_min_max(
        Pos2::new(x - copy_w, rect.center().y - layout::BTN_H_XS / 2.0),
        Pos2::new(x, rect.center().y + layout::BTN_H_XS / 2.0),
    );
    let label = if copied { "Copied" } else { "Copy" };
    let mut b = Button::new(label)
        .icon(if copied { Icon::Check } else { Icon::Copy })
        .icon_size(layout::ICON_S)
        .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
        .font(sans(12.0, Weight::Medium));
    b = if copied {
        b.color(th.success)
    } else {
        b.icon_color(th.muted)
    };
    if b.show_at(ui, th, copy_rect, egui::Id::unique(("copy", &r.key)))
        .clicked()
    {
        st.copied = Some((r.key.clone(), Instant::now()));
        ui.ctx().request_repaint_after(Duration::from_millis(1650));
        action = Some(DetailAction::CopyField {
            spec: r.spec.clone(),
            label: r.label.clone(),
        });
    }
    x -= copy_w + space::XS;
    if let Some(url) = &r.url {
        let br = Rect::from_center_size(
            Pos2::new(x - layout::ICON_BTN_M / 2.0, rect.center().y),
            Vec2::splat(layout::ICON_BTN_M),
        );
        if Button::icon_only(Icon::ExternalLink, layout::ICON_BTN_M)
            .icon_size(layout::ICON_BTN_GLYPH)
            .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
            .color(th.muted)
            .tooltip("Open in browser")
            .show_at(ui, th, br, egui::Id::unique(("open", &r.key)))
            .clicked()
        {
            action = Some(DetailAction::OpenUrl(url.clone()));
        }
        x -= layout::ICON_BTN_M + space::XS;
    }
    if r.masked.is_some() {
        let br = Rect::from_center_size(
            Pos2::new(x - layout::ICON_BTN_M / 2.0, rect.center().y),
            Vec2::splat(layout::ICON_BTN_M),
        );
        let (icon, tip) = if revealed {
            (Icon::EyeOff, "Hide")
        } else {
            (Icon::Eye, "Show")
        };
        if Button::icon_only(icon, layout::ICON_BTN_M)
            .icon_size(layout::ICON_BTN_GLYPH)
            .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
            .color(th.muted)
            .tooltip(tip)
            .show_at(ui, th, br, egui::Id::unique(("reveal", &r.key)))
            .clicked()
        {
            if revealed {
                st.revealed.remove(&r.key);
            } else {
                st.revealed.insert(r.key.clone(), Instant::now());
                ui.ctx().request_repaint_after(REVEAL_TIMEOUT);
            }
        }
    }
    ui.add_space(space::S);
    action
}

fn heading(ui: &mut Ui, th: &Theme, text: &str) {
    // Headings sit on the pane edge, aligned with the cards'
    // outer edge below them.
    ui.add_space(space::XS);
    let g = crate::ui::widgets::galley(ui, text, sans(12.0, Weight::SemiBold), th.muted);
    let (r, _) = ui.allocate_exact_size(Vec2::new(g.size().x, layout::TEXT_ROW_H), Sense::hover());
    ui.painter().galley(
        Pos2::new(r.left(), r.center().y - g.size().y / 2.0),
        g,
        th.muted,
    );
    ui.add_space(space::XS);
}

pub fn empty(ui: &mut Ui, th: &Theme) {
    let rect = ui.max_rect();
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect).layout(egui::Layout::top_down(egui::Align::Center)), |ui| {
        ui.add_space(
            (rect.height() / 2.0 - (layout::LIST_ROW_H + space::XL)).max(space::S),
        );
        let (r, _) =
            ui.allocate_exact_size(Vec2::splat(layout::LIST_ROW_H + space::XS), Sense::hover());
        neu::surface(ui.painter(), th, r, layout::RADIUS_CARD, Depth::Inset, th.bg);
        icons::paint(ui.painter(), Rect::from_center_size(r.center(), Vec2::splat(layout::ICON_COL + space::XXS)), Icon::Globe, th.subtle, false, th.bg);
        ui.add_space(space::M);
        crate::ui::widgets::text(ui, "Pick an entry to see it here", sans(16.0, Weight::SemiBold), th.text);
        ui.add_space(space::XS);
        ui.set_max_width((rect.width() - 2.0 * layout::PANE_PAD_X).min(320.0));
        ui.add(egui::Label::new(egui::RichText::new("Use the Up and Down arrows to browse, or press Ctrl+K to jump straight to any entry.").font(sans(12.0, Weight::Regular)).color(th.muted)).wrap().halign(egui::Align::Center));
    });
}

#[allow(clippy::too_many_arguments)]
/// True when the detail panel has nothing visible to show for the
/// entry, so it renders the "this entry is empty" hint instead of
/// blank rows. Fields holding only whitespace or invisible paste
/// marks count as empty: an old-vault entry whose only content is
/// such marks shows nothing the user can see, so the hint is the
/// honest reading (the editor refuses new invisible-only values,
/// but old vaults still carry them).
/// Display text for a card expiry: flags an expired card, one
/// expiring soon, and one whose format cannot be read, same wording the editor warning uses —
/// the detail view is where the card is actually read, and it only
/// flagged expired while the editor + search already
/// flagged expiring-soon (runs 104–105).
fn expiry_display(expiry: &str, year: u32, month: u32) -> String {
    if card::expiry_is_expired(expiry, year, month) {
        format!("{expiry} (expired)")
    } else if card::expiry_is_expiring_soon(expiry, year, month) {
        format!("{expiry} (expiring soon)")
    } else if !expiry.is_empty() && !card::expiry_has_valid_format(expiry) {
        format!("{expiry} (invalid expiry)")
    } else {
        expiry.to_string()
    }
}

/// A login with no saved setup key whose site offers 2FA: the health
/// audit flags it (NoTwoFactor), but the detail view — where the entry
/// is actually read — said nothing about it. Same domain check as the
/// audit; an entry with a saved (even invalid) key is not hinted,
/// since the 2FA card already shows its setup-key error.
/// Shared with the editor: the same hint, shown where the key gets added.
/// Returns None when the entry already has a (valid or broken) key — the
/// 2FA card shows its own error then — or the site is not in the 2FA Directory.
pub(crate) fn totp_offer_hint(e: &VaultEntry) -> Option<String> {
    if e.category != Category::Login || e.has_totp() {
        return None;
    }
    let domain = crate::logic::audit::normalize_domain(&e.url)?;
    if !crate::logic::audit::domain_supports_totp(&domain) {
        return None;
    }
    Some(format!(
        "{domain} offers 2FA sign-in codes, but you haven't saved a setup key here. Turn on 2FA on the site, then add the setup key to this entry."
    ))
}

fn entry_is_visually_empty(e: &VaultEntry) -> bool {
    has_no_visible_characters(&e.username)
        && has_no_visible_characters(e.password())
        && !e.has_totp()
        && has_no_visible_characters(&e.url)
        && has_no_visible_characters(&e.cardholder_name)
        && has_no_visible_characters(&e.card_number)
        && has_no_visible_characters(e.card_expiry.as_deref().unwrap_or(""))
        && has_no_visible_characters(e.card_cvv.as_deref().unwrap_or(""))
        && has_no_visible_characters(e.card_pin.as_deref().unwrap_or(""))
        && has_no_visible_characters(&e.full_name)
        && has_no_visible_characters(&e.email)
        && has_no_visible_characters(&e.phone)
        && has_no_visible_characters(&e.address)
        && has_no_visible_characters(&e.id_number)
        && e.custom_fields
            .iter()
            .all(|f| has_no_visible_characters(&f.label) && has_no_visible_characters(&f.value))
        && has_no_visible_characters(&e.notes)
}

pub fn show(
    ui: &mut Ui,
    th: &Theme,
    st: &mut DetailState,
    e: &VaultEntry,
    cache: &StrengthCache,
    svc: &crate::service::Service,
    back: bool,
) -> Option<DetailAction> {
    st.sync(e);
    if let Some(left) = st.prune_reveals() {
        ui.ctx().request_repaint_after(left);
    }
    let mut action = None;
    ScrollArea::vertical()
        .id_salt("detail-scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if back {
                if Button::new("Back to list")
                    .icon(Icon::ArrowLeft)
                    .size(layout::BTN_H_S, space::M, layout::RADIUS_CTRL)
                    .show(ui, th)
                    .clicked()
                {
                    action = Some(DetailAction::Back);
                }
                ui.add_space(space::M);
            }
            // Header: mark, title and meta; the actions sit under it.
            let w = ui.available_width();
            ui.horizontal(|ui| {
                let (av, _) =
                    ui.allocate_exact_size(Vec2::splat(layout::LIST_ROW_H), Sense::hover());
                neu::surface(
                    ui.painter(),
                    th,
                    av,
                    layout::RADIUS_CARD,
                    Depth::RaisedSm,
                    th.bg,
                );
                let icon = match e.category {
                    Category::Login => Icon::Globe,
                    Category::Card => Icon::CreditCard,
                    Category::Identity => Icon::UserCheck,
                    Category::Note => Icon::FileText,
                };
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(av.center(), Vec2::splat(layout::ICON_COL)),
                    icon,
                    th.accent,
                    false,
                    th.bg,
                );
                ui.add_space(space::M);
                ui.vertical(|ui| {
                    ui.set_width((w - layout::LIST_ROW_H - space::M).max(80.0));
                    ui.add_space(space::XXS);
                    crate::ui::widgets::truncated(
                        ui,
                        super::list::display_title(&e.title),
                        sans(22.0, Weight::SemiBold),
                        th.text,
                    );
                    ui.add_space(space::XXS);
                    let kind = if e.category == Category::Card {
                        card::detect_brand(&e.card_number)
                            .unwrap_or("Card")
                            .to_string()
                    } else {
                        let s = e.category.as_str();
                        s[..1].to_uppercase() + &s[1..]
                    };
                    let mut meta = format!(
                        "{kind}  ·  Updated {}",
                        crate::platform::time::short_date(e.updated_at)
                    );
                    if !e.tags.is_empty() {
                        meta.push_str("  ·  ");
                        meta.push_str(&e.tags.join(" · "));
                    }
                    crate::ui::widgets::truncated(ui, &meta, sans(13.0, Weight::Regular), th.muted);
                });
            });
            ui.add_space(space::M);
            // One action row: every control BTN_H tall.
            ui.horizontal(|ui| {
                if e.is_trashed() {
                    if Button::new("Restore")
                        .icon(Icon::RotateCcw)
                        .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                        .icon_color(th.accent)
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::Restore);
                    }
                    ui.add_space(space::S);
                    if Button::new("Delete Forever")
                        .icon(Icon::Trash)
                        .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                        .color(th.danger)
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::DeleteForever);
                    }
                } else {
                    let fav = e.favorite;
                    if Button::icon_only(Icon::Star, layout::BTN_H)
                        .icon_size(layout::ICON_BTN_GLYPH)
                        .size(layout::BTN_H, 0.0, layout::RADIUS_CTRL)
                        .icon_filled(fav)
                        .icon_color(if fav { th.star } else { th.muted })
                        .pressed(fav)
                        .tooltip(if fav {
                            "Remove from favorites"
                        } else {
                            "Add to favorites"
                        })
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::ToggleFavorite);
                    }
                    ui.add_space(space::S);
                    if Button::new("Edit")
                        .icon(Icon::PenLine)
                        .size(layout::BTN_H, space::M, layout::RADIUS_CTRL)
                        .icon_color(th.accent)
                        .tooltip("Edit entry")
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::Edit);
                    }
                    ui.add_space(space::S);
                    if Button::icon_only(Icon::Trash, layout::BTN_H)
                        .icon_size(layout::ICON_BTN_GLYPH)
                        .size(layout::BTN_H, 0.0, layout::RADIUS_CTRL)
                        .color(th.text)
                        .tooltip("Move to Trash")
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::Trash);
                    }
                }
            });
            ui.add_space(space::L);
            crate::ui::widgets::divider(ui, th.divider);
            ui.add_space(space::XL);

            let mut push = |a: Option<DetailAction>| {
                if a.is_some() {
                    action = a;
                }
            };
            match e.category {
                Category::Login => {
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("Username / Email", &e.username, "username"),
                    ));
                    if !e.password().is_empty() {
                        push(row(
                            ui,
                            th,
                            st,
                            Row::plain("Password", e.password(), "password")
                                .secret(dots(e.password())),
                        ));
                        ui.add_space(-space::XS);
                        let s = cache.get(e.password(), &[&e.title, &e.username]);
                        // Meter spans the card's text column
                        // (CARD_PAD to CARD_PAD), under the label.
                        ui.horizontal(|ui| {
                            ui.add_space(layout::CARD_PAD);
                            ui.vertical(|ui| {
                                ui.set_width((w - 2.0 * layout::CARD_PAD).max(0.0));
                                meter(ui, th, Some(&s), false);
                            });
                        });
                        ui.add_space(space::S);
                    }
                    if e.has_totp() {
                        if let Some(code) = st.totp.show_for_entry(ui, th, svc, &e.id) {
                            push(Some(DetailAction::CopyValue {
                                value: code,
                                label: "2FA Code".into(),
                            }));
                        }
                        ui.add_space(space::S);
                    } else if let Some(hint) = totp_offer_hint(e) {
                        ui.add_space(space::XS);
                        let g = crate::ui::widgets::wrap_galley(
                            ui,
                            &hint,
                            sans(12.0, Weight::Regular),
                            th.muted,
                            (ui.available_width() - 2.0 * layout::CARD_PAD).max(40.0),
                        );
                        let (r, resp) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), g.size().y),
                            // Focusable only when a screen reader is on, like the
                            // strength meter: otherwise the hint stays out of the
                            // tab order, as before.
                            if ui.memory(|mem| mem.options.screen_reader) {
                                Sense::focusable_noninteractive()
                            } else {
                                Sense::hover()
                            },
                        );
                        // The hint is painter-only text, so a screen reader
                        // never heard it — name the region with the hint
                        // itself, announced once.
                        name_widget(&resp, Role::Label, true, &hint);
                        ui.painter()
                            .galley(r.min + Vec2::new(layout::CARD_PAD, 0.0), g, th.muted);
                        ui.add_space(space::S);
                    }
                    let mut url_row = Row::plain("Website URL", &e.url, "url");
                    url_row.url = crate::logic::validate::safe_href(&e.url);
                    push(row(ui, th, st, url_row));
                }
                Category::Card => {
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("Cardholder Name", &e.cardholder_name, "cardholderName"),
                    ));
                    let brand = card::detect_brand(&e.card_number);
                    let label = brand.map_or("Card Number".to_string(), |b| format!("{b} Number"));
                    let flag = if card::number_is_invalid(&e.card_number) {
                        " (invalid number)"
                    } else {
                        ""
                    };
                    let number = format!("{}{flag}", e.card_number);
                    let mut num = Row::plain("", &number, "cardNumber")
                        .secret(format!("{}{flag}", card::masked(&e.card_number)));
                    num.label = label;
                    push(row(ui, th, st, num));
                    let expiry = e.card_expiry.as_deref().unwrap_or("");
                    let (cy, cm) = card::current_year_month();
                    let expiry = expiry_display(expiry, cy, cm);
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("Expiry", &expiry, "cardExpiry").mono(),
                    ));
                    let cvv = e.card_cvv.as_deref().unwrap_or("");
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("CVV", cvv, "cardCvv").secret(dots(cvv)),
                    ));
                    let pin = e.card_pin.as_deref().unwrap_or("");
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("PIN", pin, "cardPin").secret(dots(pin)),
                    ));
                }
                Category::Identity => {
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("Full Name", &e.full_name, "fullName"),
                    ));
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("Email Address", &e.email, "email"),
                    ));
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("Phone Number", &e.phone, "phone").mono(),
                    ));
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("Address", &e.address, "address"),
                    ));
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain("ID / Passport Number", &e.id_number, "idNumber").mono(),
                    ));
                }
                Category::Note => {}
            }
            if !e.custom_fields.is_empty() {
                heading(ui, th, "Extra Fields");
                for f in &e.custom_fields {
                    let spec = format!("custom:{}", f.id);
                    let mut r = Row::plain(&f.label, &f.value, &spec);
                    if f.hidden {
                        r = r.secret(dots(&f.value));
                    }
                    push(row(ui, th, st, r));
                }
            }
            if !e.notes.is_empty() {
                ui.add_space(space::XS);
                ui.horizontal(|ui| {
                    let g = crate::ui::widgets::galley(
                        ui,
                        "Notes",
                        sans(12.0, Weight::SemiBold),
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
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let copied = st.copied("notes");
                        if Button::new(if copied { "Copied" } else { "Copy notes" })
                            .kind(Kind::Link)
                            .size(layout::TEXT_ROW_H, space::XXS, layout::RADIUS_S)
                            .font(sans(12.0, Weight::Medium))
                            .show(ui, th)
                            .clicked()
                        {
                            st.copied = Some(("notes".into(), Instant::now()));
                            ui.ctx().request_repaint_after(Duration::from_millis(1650));
                            push(Some(DetailAction::CopyField {
                                spec: "notes".into(),
                                label: "Notes".into(),
                            }));
                        }
                    });
                });
                ui.add_space(space::XS);
                let g = crate::ui::widgets::wrap_galley(
                    ui,
                    &e.notes,
                    sans(14.0, Weight::Regular),
                    th.text,
                    (ui.available_width() - 2.0 * layout::CARD_PAD).max(40.0),
                );
                let (r, resp) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), g.size().y + 2.0 * space::M),
                    // Focusable only when a screen reader is on,
                    // like the hint above: the notes body is
                    // painter-only text and was never announced.
                    if ui.memory(|mem| mem.options.screen_reader) {
                        Sense::focusable_noninteractive()
                    } else {
                        Sense::hover()
                    },
                );
                name_widget(&resp, Role::Label, true, &format!("Notes: {}", e.notes));
                neu::surface(
                    ui.painter(),
                    th,
                    r,
                    layout::RADIUS_CARD,
                    Depth::Inset,
                    th.bg,
                );
                ui.painter()
                    .galley(r.min + Vec2::new(layout::CARD_PAD, space::M), g, th.text);
                ui.add_space(space::S);
            }
            let empty = entry_is_visually_empty(e);
            if empty {
                let (r, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), layout::LIST_ROW_H + space::XS),
                    Sense::hover(),
                );
                neu::surface(
                    ui.painter(),
                    th,
                    r,
                    layout::RADIUS_CARD,
                    Depth::InsetSm,
                    th.bg,
                );
                let g = crate::ui::widgets::galley(
                    ui,
                    "No details saved for this entry yet.",
                    sans(12.0, Weight::Regular),
                    th.muted,
                );
                ui.painter()
                    .with_clip_rect(r.shrink2(Vec2::new(layout::CARD_PAD, space::S)))
                    .galley(r.center() - g.size() / 2.0, g, th.muted);
            }
            if !e.password_history.is_empty() {
                ui.add_space(space::XS);
                let n = e.password_history.len();
                let label = format!("Password History ({n})");
                if Button::new(&label)
                    .icon(Icon::History)
                    .icon_size(layout::ICON_S)
                    .kind(Kind::Ghost)
                    .size(layout::BTN_H_XS, space::XXS, layout::RADIUS_S)
                    .font(sans(12.0, Weight::SemiBold))
                    .show(ui, th)
                    .clicked()
                {
                    st.show_history = !st.show_history;
                }
                if st.show_history {
                    ui.add_space(space::XS);
                    for (i, h) in e.password_history.iter().enumerate() {
                        let key = format!("history:{i}");
                        let revealed = st.is_revealed(&key);
                        let w = ui.available_width();
                        // Same card grid as the field rows: text
                        // at CARD_PAD, BTN_H_XS buttons ending at
                        // CARD_PAD, Copy the shared width.
                        let copy_w = copy_width(ui);
                        let restore_w = crate::ui::widgets::galley(
                            ui,
                            "Restore",
                            sans(12.0, Weight::SemiBold),
                            th.text,
                        )
                        .size()
                        .x + 2.0 * space::S
                            + space::XXS;
                        let buttons_w = restore_w + copy_w + layout::ICON_BTN_M + 2.0 * space::XS;
                        let text_right = w - layout::CARD_PAD - buttons_w - space::M;
                        let (r, _) = ui
                            .allocate_exact_size(Vec2::new(w, layout::LIST_ROW_H), Sense::hover());
                        neu::surface(
                            ui.painter(),
                            th,
                            r,
                            layout::RADIUS_CTRL,
                            Depth::InsetSm,
                            th.bg,
                        );
                        let shown = if revealed {
                            h.password.clone()
                        } else {
                            dots(&h.password)
                        };
                        let line_h = layout::TEXT_ROW_H - space::XXS;
                        let date_h = layout::TEXT_ROW_H - space::XS;
                        let text_top = r.center().y - (line_h + date_h) / 2.0;
                        crate::ui::widgets::text_in(
                            ui,
                            Rect::from_min_max(
                                Pos2::new(r.left() + layout::CARD_PAD, text_top),
                                Pos2::new(r.left() + text_right, text_top + line_h),
                            ),
                            &shown,
                            mono(13.0, Weight::Regular),
                            th.text,
                        );
                        crate::ui::widgets::text_in(
                            ui,
                            Rect::from_min_max(
                                Pos2::new(r.left() + layout::CARD_PAD, text_top + line_h),
                                Pos2::new(r.left() + text_right, text_top + line_h + date_h),
                            ),
                            &format!("Changed {}", crate::platform::time::date_time(h.changed_at)),
                            sans(11.0, Weight::Regular),
                            th.muted,
                        );
                        let mut x = r.right() - layout::CARD_PAD;
                        let restore = Rect::from_min_max(
                            Pos2::new(x - restore_w, r.center().y - layout::BTN_H_XS / 2.0),
                            Pos2::new(x, r.center().y + layout::BTN_H_XS / 2.0),
                        );
                        if Button::new("Restore")
                            .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                            .color(th.accent)
                            .show_at(ui, th, restore, egui::Id::unique(("hist-restore", i)))
                            .clicked()
                        {
                            action = Some(DetailAction::RestoreHistory(h.password.clone()));
                        }
                        x -= restore_w + space::XS;
                        let copy = Rect::from_min_max(
                            Pos2::new(x - copy_w, r.center().y - layout::BTN_H_XS / 2.0),
                            Pos2::new(x, r.center().y + layout::BTN_H_XS / 2.0),
                        );
                        let copied = st.copied(&key);
                        if Button::new(if copied { "Copied" } else { "Copy" })
                            .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                            .show_at(ui, th, copy, egui::Id::unique(("hist-copy", i)))
                            .clicked()
                        {
                            st.copied = Some((key.clone(), Instant::now()));
                            ui.ctx().request_repaint_after(Duration::from_millis(1650));
                            action = Some(DetailAction::CopyField {
                                spec: key.clone(),
                                label: "Old password".into(),
                            });
                        }
                        x -= copy_w + space::XS;
                        let eye = Rect::from_center_size(
                            Pos2::new(x - layout::ICON_BTN_M / 2.0, r.center().y),
                            Vec2::splat(layout::ICON_BTN_M),
                        );
                        if Button::icon_only(
                            if revealed { Icon::EyeOff } else { Icon::Eye },
                            layout::ICON_BTN_M,
                        )
                        .icon_size(layout::ICON_S)
                        .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                        .color(th.muted)
                        .show_at(ui, th, eye, egui::Id::unique(("hist-eye", i)))
                        .clicked()
                        {
                            if revealed {
                                st.revealed.remove(&key);
                            } else {
                                st.revealed.insert(key.clone(), Instant::now());
                                ui.ctx().request_repaint_after(REVEAL_TIMEOUT);
                            }
                        }
                        ui.add_space(space::XS);
                    }
                }
            }
            ui.add_space(space::M);
        });
    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CustomField;

    fn entry_with_invisible_only_fields() -> VaultEntry {
        let mut e = VaultEntry::new(Category::Login, 0);
        e.username = "\u{200b}\u{feff}".to_string();
        e.password = Some("\u{200c}".to_string());
        e.url = "\u{200b}".to_string();
        e.custom_fields.push(CustomField {
            id: "1".to_string(),
            label: "\u{200b}".to_string(),
            value: "\u{feff}".to_string(),
            hidden: false,
            rest: Default::default(),
        });
        e
    }

    #[test]
    fn expiry_display_flags_expiring_soon() {
        // Fixed Dec 2026 clock, so the cases never go stale.
        assert_eq!(expiry_display("01/20", 2026, 12), "01/20 (expired)");
        assert_eq!(expiry_display("12/26", 2026, 12), "12/26 (expiring soon)");
        assert_eq!(expiry_display("02/27", 2026, 12), "02/27 (expiring soon)");
        assert_eq!(expiry_display("03/27", 2026, 12), "03/27");
        assert_eq!(expiry_display("12/99", 2026, 12), "12/99");
        assert_eq!(expiry_display("", 2026, 12), "");
        assert_eq!(expiry_display("13/29", 2026, 12), "13/29 (invalid expiry)");
        assert_eq!(expiry_display("28.12", 2026, 12), "28.12 (invalid expiry)");
    }

    #[test]
    fn totp_offer_hint_names_a_site_offering_2fa_without_a_saved_key() {
        let mut no_key = VaultEntry::new(Category::Login, 0);
        no_key.url = "https://github.com/login".to_string();
        assert_eq!(
            totp_offer_hint(&no_key),
            Some(
                "github.com offers 2FA sign-in codes, but you haven't saved a setup key here. Turn on 2FA on the site, then add the setup key to this entry."
                    .to_string()
            )
        );
        let mut other_site = VaultEntry::new(Category::Login, 0);
        other_site.url = "https://example.com/login".to_string();
        assert_eq!(totp_offer_hint(&other_site), None);
        let mut with_key = VaultEntry::new(Category::Login, 0);
        with_key.url = "https://github.com/login".to_string();
        with_key.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
        assert_eq!(totp_offer_hint(&with_key), None);
        let mut card = VaultEntry::new(Category::Card, 0);
        card.url = "https://github.com/login".to_string();
        assert_eq!(totp_offer_hint(&card), None);
        let no_url = VaultEntry::new(Category::Login, 0);
        assert_eq!(totp_offer_hint(&no_url), None);
    }

    #[test]
    fn entry_of_only_invisible_characters_is_visually_empty() {
        assert!(entry_is_visually_empty(&entry_with_invisible_only_fields()));
        let blank = VaultEntry::new(Category::Login, 0);
        assert!(entry_is_visually_empty(&blank));
        let mut visible = VaultEntry::new(Category::Login, 0);
        visible.username = "alice".to_string();
        assert!(!entry_is_visually_empty(&visible));
        let mut visible_custom = VaultEntry::new(Category::Login, 0);
        visible_custom.custom_fields.push(CustomField {
            id: "1".to_string(),
            label: "PIN".to_string(),
            value: "1234".to_string(),
            hidden: false,
            rest: Default::default(),
        });
        assert!(!entry_is_visually_empty(&visible_custom));
    }
}

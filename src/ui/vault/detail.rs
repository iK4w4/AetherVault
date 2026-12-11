//! The entry detail panel: header, actions (favourite / Edit / Move
//! to Trash, or Restore / Delete Forever in the Trash), one inset row
//! per field with reveal, open and Copy, the live 2FA code, custom
//! fields, notes, and password history.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{self, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};

use super::totp::TotpView;
use crate::logic::card;
use crate::logic::strength::StrengthCache;
use crate::model::{Category, VaultEntry};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::{Button, Kind};
use crate::ui::widgets::meter::meter;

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
    let buttons_w = 86.0
        + if r.masked.is_some() { 44.0 } else { 0.0 }
        + if r.url.is_some() { 44.0 } else { 0.0 };
    let text_w = (w - 32.0 - buttons_w - 12.0).max(60.0);
    let g = ui.painter().layout(display, font, th.text, text_w);
    let h = (g.size().y + 40.0).max(64.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    neu::surface(ui.painter(), th, rect, 16.0, Depth::Inset, th.bg);
    let lg = crate::ui::widgets::galley(ui, &r.label, sans(12.0, Weight::Medium), th.muted);
    let top = rect.center().y - (lg.size().y + 2.0 + g.size().y) / 2.0;
    let lgh = lg.size().y;
    ui.painter()
        .galley(Pos2::new(rect.left() + 16.0, top), lg, th.muted);
    ui.painter()
        .galley(Pos2::new(rect.left() + 16.0, top + lgh + 2.0), g, th.text);

    let mut x = rect.right() - 12.0;
    let copied = st.copied(&r.key);
    let copy_rect = Rect::from_min_max(
        Pos2::new(x - 80.0, rect.center().y - 18.0),
        Pos2::new(x, rect.center().y + 18.0),
    );
    let label = if copied { "Copied" } else { "Copy" };
    let mut b = Button::new(label)
        .icon(if copied { Icon::Check } else { Icon::Copy })
        .size(36.0, 0.0, 14.0)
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
    x -= 88.0;
    if let Some(url) = &r.url {
        let br = Rect::from_center_size(Pos2::new(x - 18.0, rect.center().y), Vec2::splat(36.0));
        if Button::icon_only(Icon::ExternalLink, 36.0)
            .icon_size(16.0)
            .color(th.muted)
            .tooltip("Open in browser")
            .show_at(ui, th, br, egui::Id::unique(("open", &r.key)))
            .clicked()
        {
            action = Some(DetailAction::OpenUrl(url.clone()));
        }
        x -= 44.0;
    }
    if r.masked.is_some() {
        let br = Rect::from_center_size(Pos2::new(x - 18.0, rect.center().y), Vec2::splat(36.0));
        let (icon, tip) = if revealed {
            (Icon::EyeOff, "Hide")
        } else {
            (Icon::Eye, "Show")
        };
        if Button::icon_only(icon, 36.0)
            .icon_size(16.0)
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
    ui.add_space(14.0);
    action
}

fn heading(ui: &mut Ui, th: &Theme, text: &str) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.add_space(4.0);
        crate::ui::widgets::text(ui, text, sans(12.0, Weight::SemiBold), th.muted);
    });
    ui.add_space(10.0);
}

pub fn empty(ui: &mut Ui, th: &Theme) {
    let rect = ui.max_rect();
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect).layout(egui::Layout::top_down(egui::Align::Center)), |ui| {
        ui.add_space(rect.height() / 2.0 - 80.0);
        let (r, _) = ui.allocate_exact_size(Vec2::splat(64.0), Sense::hover());
        neu::surface(ui.painter(), th, r, 20.0, Depth::Inset, th.bg);
        icons::paint(ui.painter(), Rect::from_center_size(r.center(), Vec2::splat(28.0)), Icon::Globe, th.subtle, false, th.bg);
        ui.add_space(16.0);
        crate::ui::widgets::text(ui, "Select an item to inspect", sans(16.0, Weight::SemiBold), th.text);
        ui.add_space(6.0);
        ui.set_max_width(300.0);
        ui.add(egui::Label::new(egui::RichText::new("Use Up and Down arrows to browse, or press Ctrl+K to jump directly to any credential.").font(sans(12.0, Weight::Regular)).color(th.muted)).wrap().halign(egui::Align::Center));
    });
}

#[allow(clippy::too_many_arguments)]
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
                    .size(34.0, 14.0, 14.0)
                    .show(ui, th)
                    .clicked()
                {
                    action = Some(DetailAction::Back);
                }
                ui.add_space(16.0);
            }
            // Header: mark, title and meta; the actions sit under it.
            let w = ui.available_width();
            ui.horizontal(|ui| {
                let (av, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
                neu::surface(ui.painter(), th, av, 18.0, Depth::RaisedSm, th.bg);
                let icon = match e.category {
                    Category::Login => Icon::Globe,
                    Category::Card => Icon::CreditCard,
                    Category::Identity => Icon::UserCheck,
                    Category::Note => Icon::FileText,
                };
                icons::paint(
                    ui.painter(),
                    Rect::from_center_size(av.center(), Vec2::splat(24.0)),
                    icon,
                    th.accent,
                    false,
                    th.bg,
                );
                ui.add_space(16.0);
                ui.vertical(|ui| {
                    ui.set_width((w - 72.0).max(120.0));
                    ui.add_space(2.0);
                    crate::ui::widgets::truncated(
                        ui,
                        &e.title,
                        sans(22.0, Weight::SemiBold),
                        th.text,
                    );
                    ui.add_space(4.0);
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
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                if e.is_trashed() {
                    if Button::new("Restore")
                        .icon(Icon::RotateCcw)
                        .size(40.0, 16.0, 14.0)
                        .icon_color(th.accent)
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::Restore);
                    }
                    ui.add_space(10.0);
                    if Button::new("Delete Forever")
                        .icon(Icon::Trash)
                        .size(40.0, 16.0, 14.0)
                        .color(th.danger)
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::DeleteForever);
                    }
                } else {
                    let fav = e.favorite;
                    if Button::icon_only(Icon::Star, 40.0)
                        .icon_size(16.0)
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
                    ui.add_space(10.0);
                    if Button::new("Edit")
                        .icon(Icon::PenLine)
                        .size(40.0, 16.0, 14.0)
                        .icon_color(th.accent)
                        .tooltip("Edit entry")
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::Edit);
                    }
                    ui.add_space(10.0);
                    if Button::icon_only(Icon::Trash, 40.0)
                        .icon_size(16.0)
                        .color(th.text)
                        .tooltip("Move to Trash")
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(DetailAction::Trash);
                    }
                }
            });
            ui.add_space(20.0);
            crate::ui::widgets::divider(ui, th.divider);
            ui.add_space(24.0);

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
                        ui.add_space(-4.0);
                        let s = cache.get(e.password(), &[&e.title, &e.username]);
                        ui.horizontal(|ui| {
                            ui.add_space(4.0);
                            ui.vertical(|ui| {
                                ui.set_width(w - 8.0);
                                meter(ui, th, Some(&s), false);
                            });
                        });
                        ui.add_space(14.0);
                    }
                    if e.has_totp() {
                        if let Some(code) = st.totp.show_for_entry(ui, th, svc, &e.id) {
                            push(Some(DetailAction::CopyValue {
                                value: code,
                                label: "2FA Code".into(),
                            }));
                        }
                        ui.add_space(14.0);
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
                    let mut num = Row::plain("", &e.card_number, "cardNumber")
                        .secret(card::masked(&e.card_number));
                    num.label = label;
                    push(row(ui, th, st, num));
                    push(row(
                        ui,
                        th,
                        st,
                        Row::plain(
                            "Expiry",
                            e.card_expiry.as_deref().unwrap_or(""),
                            "cardExpiry",
                        )
                        .mono(),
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
                heading(ui, th, "Custom Fields");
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
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(4.0);
                    crate::ui::widgets::text(ui, "Notes", sans(12.0, Weight::SemiBold), th.muted);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let copied = st.copied("notes");
                        if Button::new(if copied { "Copied" } else { "Copy notes" })
                            .kind(Kind::Link)
                            .size(20.0, 4.0, 4.0)
                            .font(sans(12.0, Weight::Medium))
                            .show(ui, th)
                            .clicked()
                        {
                            st.copied = Some(("notes".into(), Instant::now()));
                            push(Some(DetailAction::CopyField {
                                spec: "notes".into(),
                                label: "Notes".into(),
                            }));
                        }
                    });
                });
                ui.add_space(8.0);
                let g = ui.painter().layout(
                    e.notes.clone(),
                    sans(14.0, Weight::Regular),
                    th.text,
                    ui.available_width() - 32.0,
                );
                let (r, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), g.size().y + 32.0),
                    Sense::hover(),
                );
                neu::surface(ui.painter(), th, r, 16.0, Depth::Inset, th.bg);
                ui.painter().galley(r.min + Vec2::splat(16.0), g, th.text);
                ui.add_space(14.0);
            }
            let empty = e.username.is_empty()
                && e.password().is_empty()
                && !e.has_totp()
                && e.url.is_empty()
                && e.cardholder_name.is_empty()
                && e.card_number.is_empty()
                && e.card_expiry.as_deref().unwrap_or("").is_empty()
                && e.card_cvv.as_deref().unwrap_or("").is_empty()
                && e.card_pin.as_deref().unwrap_or("").is_empty()
                && e.full_name.is_empty()
                && e.email.is_empty()
                && e.phone.is_empty()
                && e.address.is_empty()
                && e.id_number.is_empty()
                && e.custom_fields.is_empty()
                && e.notes.is_empty();
            if empty {
                let (r, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 64.0), Sense::hover());
                neu::surface(ui.painter(), th, r, 16.0, Depth::InsetSm, th.bg);
                let g = crate::ui::widgets::galley(
                    ui,
                    "No details saved for this entry yet.",
                    sans(12.0, Weight::Regular),
                    th.muted,
                );
                ui.painter()
                    .galley(r.center() - g.size() / 2.0, g, th.muted);
            }
            if !e.password_history.is_empty() {
                ui.add_space(6.0);
                let n = e.password_history.len();
                let label = format!("Password History ({n})");
                if Button::new(&label)
                    .icon(Icon::History)
                    .kind(Kind::Ghost)
                    .size(28.0, 4.0, 8.0)
                    .font(sans(12.0, Weight::SemiBold))
                    .show(ui, th)
                    .clicked()
                {
                    st.show_history = !st.show_history;
                }
                if st.show_history {
                    ui.add_space(8.0);
                    for (i, h) in e.password_history.iter().enumerate() {
                        let key = format!("history:{i}");
                        let revealed = st.is_revealed(&key);
                        let w = ui.available_width();
                        let (r, _) = ui.allocate_exact_size(Vec2::new(w, 56.0), Sense::hover());
                        neu::surface(ui.painter(), th, r, 14.0, Depth::InsetSm, th.bg);
                        let shown = if revealed {
                            h.password.clone()
                        } else {
                            dots(&h.password)
                        };
                        crate::ui::widgets::text_in(
                            ui,
                            Rect::from_min_max(
                                Pos2::new(r.left() + 14.0, r.top() + 8.0),
                                Pos2::new(r.right() - 220.0, r.top() + 30.0),
                            ),
                            &shown,
                            mono(13.0, Weight::Regular),
                            th.text,
                        );
                        crate::ui::widgets::text_in(
                            ui,
                            Rect::from_min_max(
                                Pos2::new(r.left() + 14.0, r.top() + 30.0),
                                Pos2::new(r.right() - 220.0, r.bottom() - 6.0),
                            ),
                            &format!("Changed {}", crate::platform::time::date_time(h.changed_at)),
                            sans(11.0, Weight::Regular),
                            th.muted,
                        );
                        let mut x = r.right() - 10.0;
                        let restore = Rect::from_min_max(
                            Pos2::new(x - 74.0, r.center().y - 15.0),
                            Pos2::new(x, r.center().y + 15.0),
                        );
                        if Button::new("Restore")
                            .size(30.0, 0.0, 10.0)
                            .color(th.accent)
                            .show_at(ui, th, restore, egui::Id::unique(("hist-restore", i)))
                            .clicked()
                        {
                            action = Some(DetailAction::RestoreHistory(h.password.clone()));
                        }
                        x -= 82.0;
                        let copy = Rect::from_min_max(
                            Pos2::new(x - 64.0, r.center().y - 15.0),
                            Pos2::new(x, r.center().y + 15.0),
                        );
                        let copied = st.copied(&key);
                        if Button::new(if copied { "Copied" } else { "Copy" })
                            .size(30.0, 0.0, 10.0)
                            .show_at(ui, th, copy, egui::Id::unique(("hist-copy", i)))
                            .clicked()
                        {
                            st.copied = Some((key.clone(), Instant::now()));
                            action = Some(DetailAction::CopyField {
                                spec: key.clone(),
                                label: "Old password".into(),
                            });
                        }
                        x -= 72.0;
                        let eye = Rect::from_center_size(
                            Pos2::new(x - 15.0, r.center().y),
                            Vec2::splat(30.0),
                        );
                        if Button::icon_only(if revealed { Icon::EyeOff } else { Icon::Eye }, 30.0)
                            .icon_size(14.0)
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
                        ui.add_space(10.0);
                    }
                }
            }
            ui.add_space(8.0);
        });
    action
}

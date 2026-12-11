//! The sidebar: brand + theme toggle, vault views, categories, tools,
//! Lock Vault, Hide to Tray and the credit line. On a narrow window
//! it folds into an icon rail with tooltips.

use eframe::egui::{
    self, ColorImage, Context, CursorIcon, Id, Pos2, Rect, Sense, TextureHandle, TextureOptions,
    Ui, Vec2,
};

use super::Section;
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::neu::{self, Depth};
use crate::ui::notices::Notices;
use crate::ui::style::Theme;
use crate::ui::widgets::{button::Button, button::Kind, tooltip};

pub const WIDTH: f32 = 250.0;
pub const RAIL_WIDTH: f32 = 76.0;

/// The app mark (the bundled icon), drawn into `rect`.
pub fn logo(ui: &Ui, _th: &Theme, rect: Rect) {
    let tex = texture(ui.ctx());
    let radius = (rect.width() * 0.31) as u8;
    egui::Image::new(&tex)
        .corner_radius(radius)
        .paint_at(ui, rect);
}

fn texture(ctx: &Context) -> TextureHandle {
    let id = Id::unique("app-logo-texture");
    if let Some(t) = ctx.data(|d| d.get_temp::<TextureHandle>(id)) {
        return t;
    }
    let (rgba, w, h) = crate::platform::icon_rgba();
    let image = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    let tex = ctx.load_texture("app-logo", image, TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    tex
}

#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub all: usize,
    pub favorites: usize,
    pub totp: usize,
    pub login: usize,
    pub note: usize,
    pub card: usize,
    pub identity: usize,
    pub trash: usize,
    pub audit: usize,
}

pub enum SidebarAction {
    Select(Section),
    ToggleTheme,
    Lock,
    HideToTray,
}

fn nav_item(
    ui: &mut Ui,
    th: &Theme,
    compact: bool,
    active: bool,
    icon: Icon,
    label: &str,
    badge: Option<(usize, bool)>,
) -> bool {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 34.0), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    if active {
        neu::surface(ui.painter(), th, rect, 14.0, Depth::RaisedSm, th.bg);
    }
    let color = if active {
        th.accent
    } else if resp.hovered() {
        th.text
    } else {
        th.muted
    };
    if compact {
        icons::paint(
            ui.painter(),
            Rect::from_center_size(rect.center(), Vec2::splat(18.0)),
            icon,
            color,
            false,
            th.bg,
        );
        if let Some((_, danger)) = badge.filter(|b| b.0 > 0) {
            ui.painter().circle_filled(
                rect.right_top() + Vec2::new(-12.0, 10.0),
                3.5,
                if danger { th.danger } else { th.subtle },
            );
        }
        tooltip::show(ui, th, &resp, label, false);
    } else {
        icons::paint(
            ui.painter(),
            Rect::from_center_size(
                Pos2::new(rect.left() + 14.0 + 8.0, rect.center().y),
                Vec2::splat(16.0),
            ),
            icon,
            color,
            false,
            th.bg,
        );
        let font = sans(
            14.0,
            if active {
                Weight::SemiBold
            } else {
                Weight::Medium
            },
        );
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(rect.left() + 48.0, rect.top()),
                Pos2::new(rect.right() - 40.0, rect.bottom()),
            ),
            label,
            font,
            color,
        );
        if let Some((n, danger)) = badge.filter(|b| b.0 > 0) {
            let c = if danger {
                th.danger
            } else if active {
                th.accent
            } else {
                th.subtle
            };
            let g = crate::ui::widgets::galley(ui, &n.to_string(), mono(12.0, Weight::Regular), c);
            ui.painter().galley(
                Pos2::new(
                    rect.right() - 14.0 - g.size().x,
                    rect.center().y - g.size().y / 2.0,
                ),
                g,
                c,
            );
        }
    }
    if resp.has_focus() {
        crate::ui::widgets::focus_ring(ui, th, rect, 14.0);
    }
    crate::ui::widgets::name_toggle(&resp, eframe::egui::Role::Tab, true, active, label);
    ui.add_space(2.0);
    resp.clicked()
}

fn heading(ui: &mut Ui, th: &Theme, compact: bool, text: &str) {
    if compact {
        ui.add_space(8.0);
        crate::ui::widgets::divider(ui, th.divider);
        ui.add_space(8.0);
    } else {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.add_space(14.0);
            crate::ui::widgets::text(ui, text, sans(11.0, Weight::SemiBold), th.subtle);
        });
        ui.add_space(4.0);
    }
}

pub fn show(
    ui: &mut Ui,
    th: &Theme,
    compact: bool,
    active: Section,
    c: &Counts,
    notices: &mut Notices,
) -> Option<SidebarAction> {
    let mut action = None;
    let full = ui.max_rect();
    // Brand header.
    ui.add_space(4.0);
    if compact {
        ui.vertical_centered(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
            logo(ui, th, r);
        });
    } else {
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            let (r, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
            logo(ui, th, r);
            ui.add_space(12.0);
            let (tr, _) = ui
                .allocate_exact_size(Vec2::new(ui.available_width() - 40.0, 36.0), Sense::hover());
            crate::ui::widgets::text_in(ui, tr, "AetherVault", sans(15.0, Weight::Bold), th.text);
            let (icon, tip) = if th.dark {
                (Icon::Sun, "Switch to light mode")
            } else {
                (Icon::Moon, "Switch to dark mode")
            };
            if Button::icon_only(icon, 32.0)
                .size(32.0, 0.0, 10.0)
                .icon_size(14.0)
                .color(th.muted)
                .tooltip(tip)
                .show(ui, th)
                .clicked()
            {
                action = Some(SidebarAction::ToggleTheme);
            }
        });
    }
    ui.add_space(12.0);
    crate::ui::widgets::divider(ui, th.divider);

    let footer_h = if compact { 120.0 } else { 150.0 };
    let nav_rect = Rect::from_min_max(
        ui.cursor().min,
        Pos2::new(full.right(), full.bottom() - footer_h),
    );
    ui.scope_builder(egui::UiBuilder::new().max_rect(nav_rect), |ui| {
        egui::ScrollArea::vertical()
            .id_salt("sidebar-scroll")
            .show(ui, |ui| {
                ui.add_space(10.0);
                let mut item = |ui: &mut Ui,
                                s: Section,
                                icon: Icon,
                                label: &str,
                                badge: Option<(usize, bool)>| {
                    if nav_item(ui, th, compact, active == s, icon, label, badge) {
                        action = Some(SidebarAction::Select(s));
                    }
                };
                item(
                    ui,
                    Section::All,
                    Icon::KeyRound,
                    "All Items",
                    Some((c.all, false)),
                );
                item(
                    ui,
                    Section::Favorites,
                    Icon::Star,
                    "Favorites",
                    Some((c.favorites, false)),
                );
                item(
                    ui,
                    Section::Totp,
                    Icon::ShieldCheck,
                    "2FA Codes",
                    Some((c.totp, false)),
                );
                heading(ui, th, compact, "Categories");
                item(
                    ui,
                    Section::Login,
                    Icon::Globe,
                    "Logins",
                    Some((c.login, false)),
                );
                item(
                    ui,
                    Section::Note,
                    Icon::FileText,
                    "Secure Notes",
                    Some((c.note, false)),
                );
                item(
                    ui,
                    Section::Card,
                    Icon::CreditCard,
                    "Cards",
                    Some((c.card, false)),
                );
                item(
                    ui,
                    Section::Identity,
                    Icon::UserCheck,
                    "Identities",
                    Some((c.identity, false)),
                );
                heading(ui, th, compact, "Tools");
                item(
                    ui,
                    Section::Audit,
                    Icon::HeartPulse,
                    "Health Audit",
                    Some((c.audit, true)),
                );
                item(
                    ui,
                    Section::Generator,
                    Icon::WandSparkles,
                    "Generator",
                    None,
                );
                item(ui, Section::Settings, Icon::Settings, "Settings", None);
                item(
                    ui,
                    Section::Trash,
                    Icon::Trash,
                    "Trash",
                    Some((c.trash, false)),
                );
            });
    });

    // Footer.
    let foot = Rect::from_min_max(Pos2::new(full.left(), full.bottom() - footer_h), full.max);
    ui.scope_builder(egui::UiBuilder::new().max_rect(foot), |ui| {
        crate::ui::widgets::divider(ui, th.divider);
        ui.add_space(12.0);
        let w = ui.available_width();
        if compact {
            ui.vertical_centered(|ui| {
                if Button::icon_only(Icon::Lock, 44.0)
                    .icon_color(th.accent)
                    .tooltip("Lock Vault (Ctrl+L)")
                    .show(ui, th)
                    .clicked()
                {
                    action = Some(SidebarAction::Lock);
                }
                ui.add_space(10.0);
                if Button::icon_only(Icon::Minimize, 40.0)
                    .kind(Kind::Ghost)
                    .tooltip("Hide to Tray")
                    .show(ui, th)
                    .clicked()
                {
                    action = Some(SidebarAction::HideToTray);
                }
            });
        } else {
            if Button::new("Lock Vault")
                .icon(Icon::Lock)
                .icon_color(th.accent)
                .width(w)
                .size(38.0, 0.0, 14.0)
                .tooltip("Ctrl+L")
                .show(ui, th)
                .clicked()
            {
                action = Some(SidebarAction::Lock);
            }
            ui.add_space(4.0);
            if Button::new("Hide to Tray")
                .icon(Icon::Minimize)
                .kind(Kind::Ghost)
                .width(w)
                .size(30.0, 0.0, 14.0)
                .font(sans(12.0, Weight::Medium))
                .show(ui, th)
                .clicked()
            {
                action = Some(SidebarAction::HideToTray);
            }
            ui.add_space(4.0);
            crate::ui::creator::credit(ui, th, notices);
        }
    });
    action
}

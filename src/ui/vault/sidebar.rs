//! The sidebar: brand + theme toggle, vault views, categories, tools,
//! Lock Vault, Hide to Tray and the credit line. On a narrow window
//! it folds into an icon rail with tooltips.

use eframe::egui::{self, Color32, CursorIcon, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2};

use super::Section;
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::layout::{self, space};
use crate::ui::neu::{self, Depth, Shadow};
use crate::ui::notices::Notices;
use crate::ui::style::Theme;
use crate::ui::widgets::{button::Button, button::Kind, tooltip};

pub const WIDTH: f32 = 250.0;
pub const RAIL_WIDTH: f32 = 76.0;

// Every height below is derived from `ui::layout` tokens, never
// a magic number, and every row is painted into an exact rect:
// no horizontal flow layout anywhere in this file, so a label
// can never claim the row width and wrap its neighbour onto a
// second, indented line (the old footer support row did exactly
// that through the truncate label in `widgets::text`).
//
// The caller insets this pane by PANE_PAD_X / 12 pt; the XXS
// top/bottom gaps here bring the vertical inset to PANE_PAD_Y.

/// Brand row: top gap + logo/toggle row + gap + divider.
const HEADER_H: f32 = space::XXS + layout::BTN_H_S + space::S + 1.0;
/// Full footer: divider, Lock, Hide, divider, credit, support,
/// bottom gap. Lock and Hide share height, width and radius.
const FOOTER_H: f32 = 1.0
    + space::XS
    + layout::BTN_H_S
    + space::XS
    + layout::BTN_H_S
    + space::XS
    + 1.0
    + space::XS
    + layout::ICON_BTN
    + space::XXS
    + layout::TEXT_ROW_H
    + space::XXS;
/// Rail footer: divider, Lock, Hide, bottom gap (credit and
/// support live in the window's bottom strip there).
const FOOTER_RAIL_H: f32 =
    1.0 + space::XS + layout::ICON_BTN_L + space::XS + layout::ICON_BTN_L + space::XXS;
/// Section heading block: gap + one text row. The heading text
/// sits on the nav-label column (see `LABEL_X`).
const HEADING_H: f32 = space::XXS + layout::TEXT_ROW_H;
// Nav content height (rows touch; the row height is the
// pitch): XXS + 11xNAV_ROW_H + 2xHEADING_H = 456 — see the
// fit math at the nav rect in `show`.
/// Left inset of nav content inside the row surface.
const NAV_PAD_X: f32 = space::S;
/// The one label column: inset + fixed icon column + gap.
/// Nav labels, section headings and the brand title (logo
/// BTN_H_S + XS) all start at this x.
const LABEL_X: f32 = NAV_PAD_X + layout::ICON_COL + space::XS;
/// Badge right inset inside the row surface; identical on
/// every row, so badge right edges line up.
const BADGE_PAD_X: f32 = space::S;
/// Telegram + GitHub pair in the credit row.
const ICON_PAIR_W: f32 = layout::ICON_BTN + space::XS + layout::ICON_BTN;

/// The app mark, drawn as vectors into `rect`: a raised brand
/// tile (deep navy, violet-to-magenta A, the bundled icon's own
/// colours and proportions). It used to be the 256px PNG shrunk
/// to 36pt with plain bilinear filtering and no mipmaps, so its
/// baked blue rim and gloss aliased into a rough light fringe,
/// worst on dark palettes. Drawn, it is crisp at every zoom.
/// `assets/icon.png` itself is untouched: it is still the OS and
/// tray icon, where the shell does its own scaling.
///
/// ONE tile in both themes: tile gradient, A, counter and the
/// inner hairline are identical in light and dark — there is
/// no pale light-mode variant. Only the shadow/edge treatment
/// adapts to the surface under it (see below), so every caller
/// (sidebar, rail, lock screen, titlebar, empty states) shows
/// the same mark.
pub fn logo(ui: &Ui, th: &Theme, rect: Rect) {
    let painter = ui.painter();
    let size = rect.width().min(rect.height());
    let rect = Rect::from_center_size(rect.center(), Vec2::splat(size));
    let radius = size * 0.28;
    let ppp = ui.ctx().pixels_per_point().max(0.5);
    let feather = 1.0 / ppp;

    // Tile: brand navy with a soft top-to-bottom gradient (the
    // flat fill under the gradient's feathered edge is the
    // gradient's midpoint). The tile does NOT use the theme's
    // neumorphic shadow pair: in light palettes that pair's
    // light shadow is pure white, which put a pale washed halo
    // on the tile's top-left and made the same navy tile look
    // like a different, faded mark in light mode. Instead the
    // logo casts its own shadow — same offsets/blur in both
    // themes (the RaisedXs/RaisedSm geometry), coloured to sit
    // on the surface: a faint top-left light only on dark
    // (where it separates tile from background; on light it
    // would be the pale fringe), and a navy-tinted drop shadow
    // that grounds the tile on light surfaces without a grey
    // wash, deeper on dark where the background eats it.
    let tile_top = Color32::from_rgb(0x25, 0x2c, 0x55);
    let tile_bottom = Color32::from_rgb(0x10, 0x14, 0x2e);
    let (off, blur) = if size > 48.0 { (4.0, 9.0) } else { (2.0, 5.0) };
    if th.dark {
        neu::drop_shadow(
            painter,
            rect,
            radius,
            Shadow {
                offset: Vec2::splat(-off),
                blur,
                color: Color32::from_white_alpha(14),
            },
        );
    }
    neu::drop_shadow(
        painter,
        rect,
        radius,
        Shadow {
            offset: Vec2::splat(off),
            blur,
            color: if th.dark {
                Color32::from_rgba_unmultiplied(0x05, 0x07, 0x18, 120)
            } else {
                Color32::from_rgba_unmultiplied(0x1b, 0x22, 0x4d, 72)
            },
        },
    );
    painter.rect_filled(rect, radius, tile_top.lerp_to_gamma(tile_bottom, 0.5));
    let outline = rounded_outline(rect, radius);
    let tris = icons::svg::triangulate(&outline.iter().map(|p| [p.x, p.y]).collect::<Vec<_>>());
    icons::feathered_polygon(painter, &outline, &tris, feather, &|p| {
        tile_top.lerp_to_gamma(tile_bottom, (p.y - rect.top()) / size)
    });
    // A hairline of light inside the edge so the dark tile keeps
    // its shape on dark palettes, without the PNG's hard rim.
    // Part of the tile itself: identical in both themes.
    painter.rect_stroke(
        rect.shrink(0.75 / ppp),
        radius - 0.75 / ppp,
        Stroke::new(1.0 / ppp, Color32::from_white_alpha(28)),
        StrokeKind::Inside,
    );
    if !th.dark {
        // On light surfaces the soft shadow alone leaves the
        // navy edge slightly diffuse; a faint navy hairline
        // just outside the tile crisps it without changing the
        // tile. Dark surfaces need no such edge — the inner
        // hairline and the top-left light already separate it.
        painter.rect_stroke(
            rect,
            radius,
            Stroke::new(
                1.0 / ppp,
                Color32::from_rgba_unmultiplied(0x1b, 0x22, 0x4d, 40),
            ),
            StrokeKind::Outside,
        );
    }

    // The A, in the asset's proportions (apex flat, legs splayed,
    // crossbar low), over its own offset shadow.
    let at = |x: f32, y: f32| Pos2::new(rect.left() + x * size, rect.top() + y * size);
    let a: Vec<Pos2> = [
        (0.410, 0.258),
        (0.590, 0.258),
        (0.734, 0.734),
        (0.598, 0.734),
        (0.572, 0.660),
        (0.428, 0.660),
        (0.402, 0.734),
        (0.266, 0.734),
    ]
    .iter()
    .map(|&(x, y)| at(x, y))
    .collect();
    let a_tris = icons::svg::triangulate(&a.iter().map(|p| [p.x, p.y]).collect::<Vec<_>>());
    let shadow: Vec<Pos2> = a.iter().map(|p| *p + Vec2::splat(size * 0.030)).collect();
    icons::feathered_polygon(
        painter,
        &shadow,
        &a_tris,
        (size * 0.035).max(feather),
        &|_| Color32::from_black_alpha(110),
    );
    let a_top = Color32::from_rgb(0xa7, 0x65, 0xff);
    let a_bottom = Color32::from_rgb(0xd8, 0x5a, 0xe0);
    icons::feathered_polygon(painter, &a, &a_tris, feather, &|p| {
        a_top.lerp_to_gamma(a_bottom, ((p.y - rect.top()) / size - 0.258) / 0.476)
    });
    // The counter, in tile colour; its feathered edge blends
    // into the A instead of cutting a hard hole.
    let counter: Vec<Pos2> = [(0.500, 0.398), (0.553, 0.545), (0.447, 0.545)]
        .iter()
        .map(|&(x, y)| at(x, y))
        .collect();
    icons::feathered_polygon(painter, &counter, &[[0, 1, 2]], feather, &|p| {
        tile_top.lerp_to_gamma(tile_bottom, (p.y - rect.top()) / size)
    });
}

/// Points around a rounded rect, for the logo tile gradient.
fn rounded_outline(rect: Rect, radius: f32) -> Vec<Pos2> {
    let r = radius.min(rect.width() / 2.0).min(rect.height() / 2.0);
    let centers = [
        (Pos2::new(rect.right() - r, rect.top() + r), -90.0f32),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0),
        (Pos2::new(rect.left() + r, rect.bottom() - r), 90.0),
        (Pos2::new(rect.left() + r, rect.top() + r), 180.0),
    ];
    let mut pts = Vec::with_capacity(36);
    for (c, start) in centers {
        for i in 0..=8 {
            let a = (start + 90.0 * i as f32 / 8.0).to_radians();
            pts.push(c + Vec2::new(a.cos(), a.sin()) * r);
        }
    }
    pts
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
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, layout::NAV_ROW_H), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    if active {
        neu::surface(
            ui.painter(),
            th,
            rect,
            layout::RADIUS_CTRL,
            Depth::RaisedSm,
            th.bg,
        );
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
            Rect::from_center_size(rect.center(), Vec2::splat(layout::ICON)),
            icon,
            color,
            false,
            th.bg,
        );
        if let Some((_, danger)) = badge.filter(|b| b.0 > 0) {
            // Optical dot in the row's top-right corner.
            ui.painter().circle_filled(
                Pos2::new(rect.right() - space::S, rect.top() + space::S),
                3.5,
                if danger { th.danger } else { th.subtle },
            );
        }
        tooltip::show(ui, th, &resp, label, false);
    } else {
        // Icon centred in the fixed ICON_COL; label on LABEL_X.
        icons::paint(
            ui.painter(),
            Rect::from_center_size(
                Pos2::new(
                    rect.left() + NAV_PAD_X + layout::ICON_COL / 2.0,
                    rect.center().y,
                ),
                Vec2::splat(layout::ICON),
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
        // Badge measured first so the label rect ends before it;
        // the badge's right edge is BADGE_PAD_X from the row
        // edge on every row.
        let badge = badge.filter(|b| b.0 > 0).map(|(n, danger)| {
            let c = if danger {
                th.danger
            } else if active {
                th.accent
            } else {
                th.subtle
            };
            let g = crate::ui::widgets::galley(ui, &n.to_string(), mono(12.0, Weight::Regular), c);
            (g, c)
        });
        let label_right = match &badge {
            Some((g, _)) => rect.right() - BADGE_PAD_X - g.size().x - space::XS,
            None => rect.right() - BADGE_PAD_X,
        };
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(rect.left() + LABEL_X, rect.top()),
                Pos2::new(label_right.max(rect.left() + LABEL_X), rect.bottom()),
            ),
            label,
            font,
            color,
        );
        if let Some((g, c)) = badge {
            ui.painter().galley(
                Pos2::new(
                    rect.right() - BADGE_PAD_X - g.size().x,
                    rect.center().y - g.size().y / 2.0,
                ),
                g,
                c,
            );
        }
    }
    if resp.has_focus() {
        crate::ui::widgets::focus_ring(ui, th, rect, layout::RADIUS_CTRL);
    }
    crate::ui::widgets::name_toggle(&resp, eframe::egui::Role::Tab, true, active, label);
    resp.clicked()
}

fn heading(ui: &mut Ui, th: &Theme, compact: bool, text: &str) {
    let w = ui.available_width();
    if compact {
        ui.add_space(space::XXS);
        let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 1.0), Sense::hover());
        ui.painter().rect_filled(rect, 0.0, th.divider);
        ui.add_space(space::XXS);
    } else {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(w, HEADING_H), Sense::hover());
        let rect = Rect::from_min_max(Pos2::new(rect.left(), rect.top() + space::XXS), rect.max);
        // Same left edge as the nav labels below it.
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(Pos2::new(rect.left() + LABEL_X, rect.top()), rect.max),
            text,
            sans(11.0, Weight::SemiBold),
            th.subtle,
        );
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

    // Brand header: one exact row. Logo left edge = nav row
    // left edge, theme toggle right edge = nav row right edge,
    // title on the nav-label column, all vertically centred.
    let header = Rect::from_min_size(
        Pos2::new(full.left(), full.top() + space::XXS),
        Vec2::new(full.width(), layout::BTN_H_S),
    );
    if compact {
        logo(
            ui,
            th,
            Rect::from_center_size(header.center(), Vec2::splat(layout::BTN_H_S)),
        );
    } else {
        logo(
            ui,
            th,
            Rect::from_min_size(header.min, Vec2::splat(layout::BTN_H_S)),
        );
        let toggle = Rect::from_min_size(
            Pos2::new(header.right() - layout::BTN_H_S, header.top()),
            Vec2::splat(layout::BTN_H_S),
        );
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(full.left() + LABEL_X, header.top()),
                Pos2::new(toggle.left() - space::XS, header.bottom()),
            ),
            "AetherVault",
            sans(15.0, Weight::Bold),
            th.text,
        );
        let (icon, tip) = if th.dark {
            (Icon::Sun, "Switch to light mode")
        } else {
            (Icon::Moon, "Switch to dark mode")
        };
        if Button::icon_only(icon, layout::BTN_H_S)
            .size(layout::BTN_H_S, 0.0, layout::RADIUS_S)
            .icon_size(layout::ICON_BTN_GLYPH)
            .color(th.muted)
            .tooltip(tip)
            .show_at(ui, th, toggle, egui::Id::unique("sidebar-theme"))
            .clicked()
        {
            action = Some(SidebarAction::ToggleTheme);
        }
    }
    let divider = Rect::from_min_size(
        Pos2::new(full.left(), full.top() + HEADER_H - 1.0),
        Vec2::new(full.width(), 1.0),
    );
    ui.painter().rect_filled(divider, 0.0, th.divider);

    // Nav between header and footer; it scrolls instead of the
    // footer ever crowding or clipping. At the default
    // 1180x780 window the pane content is 680 pt tall
    // (780 - 36 titlebar - 2x20 vault pad - 2x12 pane inset),
    // so the nav gets 680 - HEADER_H(53) - FOOTER_H(166) = 461
    // for 456 pt of nav content: all eleven items fit, 5 pt slack.
    let footer_h = if compact { FOOTER_RAIL_H } else { FOOTER_H };
    let nav_rect = Rect::from_min_max(
        Pos2::new(full.left(), full.top() + HEADER_H),
        Pos2::new(full.right(), full.bottom() - footer_h),
    );
    ui.scope_builder(egui::UiBuilder::new().max_rect(nav_rect), |ui| {
        egui::ScrollArea::vertical()
            .id_salt("sidebar-scroll")
            .show(ui, |ui| {
                ui.add_space(space::XXS);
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
                    "Health Check",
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

    // Footer in its exact rect at the pane bottom.
    let foot = Rect::from_min_max(Pos2::new(full.left(), full.bottom() - footer_h), full.max);
    if let Some(a) = footer(ui, th, compact, foot, notices) {
        action = Some(a);
    }
    action
}

// Credit/support destinations live in `ui::creator` (single
// source of truth); the footer only lays its own rows out.

/// The footer, painted into exact rects derived from `foot`
/// (height FOOTER_H / FOOTER_RAIL_H — see the consts above):
///
/// 1. Actions — Lock Vault (primary) and Hide to Tray, same
///    width, height and radius, full pane width.
/// 2. Credit — version · Made by iK4w4 on the buttons' left
///    edge, Telegram and GitHub icon buttons ending on the
///    buttons' right edge, one row, vertically centred.
/// 3. Support — "Support: @AskKawaBot" on one row, label on
///    the same left edge as the credit row, handle measured
///    and placed beside it. No flow layout, so the handle can
///    never wrap under the label at any zoom.
fn footer(
    ui: &mut Ui,
    th: &Theme,
    compact: bool,
    foot: Rect,
    notices: &mut Notices,
) -> Option<SidebarAction> {
    let mut action = None;
    let mut y = foot.top();
    let divider = |ui: &Ui, y: f32| {
        ui.painter().rect_filled(
            Rect::from_min_size(Pos2::new(foot.left(), y), Vec2::new(foot.width(), 1.0)),
            0.0,
            th.divider,
        );
    };
    divider(ui, y);
    y += 1.0 + space::XS;

    if compact {
        // Rail actions centred in the rail, same size.
        for (icon, tip, primary, act) in [
            (Icon::Lock, "Lock Vault (Ctrl+L)", true, SidebarAction::Lock),
            (
                Icon::Minimize,
                "Hide to Tray",
                false,
                SidebarAction::HideToTray,
            ),
        ] {
            let rect = Rect::from_center_size(
                Pos2::new(foot.center().x, y + layout::ICON_BTN_L / 2.0),
                Vec2::splat(layout::ICON_BTN_L),
            );
            let mut b = Button::icon_only(icon, layout::ICON_BTN_L)
                .size(layout::ICON_BTN_L, 0.0, layout::RADIUS_CTRL)
                .icon_size(layout::ICON)
                .tooltip(tip);
            b = if primary {
                b.primary()
            } else {
                b.color(th.muted)
            };
            if b.show_at(ui, th, rect, egui::Id::unique(("sidebar-rail", tip)))
                .clicked()
            {
                action = Some(act);
            }
            y += layout::ICON_BTN_L + space::XS;
        }
        return action;
    }

    // 1. Actions: one width, one height, one radius.
    let lock = Rect::from_min_size(
        Pos2::new(foot.left(), y),
        Vec2::new(foot.width(), layout::BTN_H_S),
    );
    if Button::new("Lock Vault")
        .icon(Icon::Lock)
        .icon_size(layout::ICON_BTN_GLYPH)
        .primary()
        .size(layout::BTN_H_S, 0.0, layout::RADIUS_CTRL)
        .font(sans(13.0, Weight::SemiBold))
        .tooltip("Ctrl+L")
        .show_at(ui, th, lock, egui::Id::unique("sidebar-lock"))
        .clicked()
    {
        action = Some(SidebarAction::Lock);
    }
    y += layout::BTN_H_S + space::XS;
    let hide = Rect::from_min_size(
        Pos2::new(foot.left(), y),
        Vec2::new(foot.width(), layout::BTN_H_S),
    );
    if Button::new("Hide to Tray")
        .icon(Icon::Minimize)
        .icon_size(layout::ICON_BTN_GLYPH)
        .color(th.muted)
        .size(layout::BTN_H_S, 0.0, layout::RADIUS_CTRL)
        .font(sans(13.0, Weight::Medium))
        .show_at(ui, th, hide, egui::Id::unique("sidebar-hide"))
        .clicked()
    {
        action = Some(SidebarAction::HideToTray);
    }
    y += layout::BTN_H_S + space::XS;
    divider(ui, y);
    y += 1.0 + space::XS;

    // 2. Credit row: text on the left edge (measured, clipped
    // before the icon pair), icon buttons on the right edge.
    let credit = Rect::from_min_size(
        Pos2::new(foot.left(), y),
        Vec2::new(foot.width(), layout::ICON_BTN),
    );
    let line = format!("v{} · Made by iK4w4", crate::ui::VERSION);
    let font = sans(11.0, Weight::Medium);
    let text_w = crate::ui::widgets::galley(ui, &line, font.clone(), th.muted)
        .size()
        .x
        .min((foot.width() - ICON_PAIR_W - space::XS).max(0.0));
    crate::ui::widgets::text_in(
        ui,
        Rect::from_min_size(credit.min, Vec2::new(text_w, credit.height())),
        &line,
        font,
        th.muted,
    );
    for (i, (icon, tip, url)) in [
        (
            Icon::Telegram,
            "Telegram: @iK4w4",
            crate::ui::creator::TELEGRAM_URL,
        ),
        (Icon::Github, "GitHub: iK4w4", crate::ui::creator::GITHUB_URL),
    ]
    .into_iter()
    .enumerate()
    {
        // i=0 Telegram, i=1 GitHub ending flush right.
        let x = foot.right() - ICON_PAIR_W + i as f32 * (layout::ICON_BTN + space::XS);
        let rect = Rect::from_min_size(
            Pos2::new(x, credit.top()),
            Vec2::splat(layout::ICON_BTN),
        );
        if Button::icon_only(icon, layout::ICON_BTN)
            .icon_size(layout::ICON_S)
            .size(layout::ICON_BTN, 0.0, layout::RADIUS_S)
            .color(th.muted)
            .tooltip(tip)
            .show_at(ui, th, rect, egui::Id::unique(("sidebar-credit", tip)))
            .clicked()
        {
            crate::ui::creator::open(url, notices);
        }
    }
    y += layout::ICON_BTN + space::XXS;

    // 3. Support row: label and handle measured and placed on
    // one exact row, label on the credit row's left edge. The
    // link button centres its glyph in its rect (with a 4 pt
    // floor), so the rect is widened by 4 pt each side to put
    // the glyph exactly after the label gap.
    let support = Rect::from_min_size(
        Pos2::new(foot.left(), y),
        Vec2::new(foot.width(), layout::TEXT_ROW_H),
    );
    let label_font = sans(11.0, Weight::Medium);
    let label_w = crate::ui::widgets::galley(ui, "Support:", label_font.clone(), th.muted)
        .size()
        .x;
    crate::ui::widgets::text_in(
        ui,
        Rect::from_min_size(support.min, Vec2::new(label_w, support.height())),
        "Support:",
        label_font,
        th.muted,
    );
    let handle_font = sans(11.0, Weight::SemiBold);
    let handle_w =
        crate::ui::widgets::galley(ui, crate::ui::creator::SUPPORT_HANDLE, handle_font.clone(), th.accent)
            .size()
            .x;
    let handle = Rect::from_min_size(
        Pos2::new(support.left() + label_w, support.top()),
        Vec2::new(handle_w + 2.0 * space::XXS, support.height()),
    );
    if Button::new(crate::ui::creator::SUPPORT_HANDLE)
        .kind(Kind::Link)
        .size(layout::TEXT_ROW_H, 0.0, layout::RADIUS_S)
        .font(handle_font)
        .tooltip("Open the support bot on Telegram")
        .show_at(ui, th, handle, egui::Id::unique("sidebar-support"))
        .clicked()
    {
        crate::ui::creator::open(crate::ui::creator::SUPPORT_URL, notices);
    }
    action
}

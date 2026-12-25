//! The sidebar: brand + theme toggle, grouped-card nav
//! (Variant B), Lock Vault, Hide to Tray and the credit line.
//! On a narrow window it folds into an icon rail with
//! tooltips, keeping the grouped-card language.

use eframe::egui::{self, Color32, CursorIcon, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2};

use super::Section;
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::layout::{self, space};
use crate::ui::neu::{self, Depth, Shadow};
use crate::ui::notices::Notices;
use crate::ui::style::Theme;
use crate::ui::widgets::{button::Button, button::Kind, tooltip};

/// Sidebar pane width: 250 pt of content (the mockup column)
/// plus PANE_PAD_X each side. Fixed at every window width —
/// wide windows give the extra room to the main pane, rows
/// never stretch.
pub const WIDTH: f32 = 282.0;
pub const RAIL_WIDTH: f32 = 76.0;

// Mockup columns, from the card's left edge: chip centre,
// label, hairline start, badge right inset, heading label.
// Every row is painted into exact rects (no flow layout), so
// labels can never wrap a neighbour onto a second line.
const NAV_CHIP_CX: f32 = 32.0;
const NAV_LABEL_X: f32 = 54.0;
const NAV_DIVIDER_X: f32 = 56.0;
const NAV_BADGE_PAD: f32 = 20.0;
const NAV_HEADING_X: f32 = 12.0;
/// Telegram + GitHub pair in the credit row.
const ICON_PAIR_W: f32 = layout::ICON_BTN + space::XS + layout::ICON_BTN;

/// Footer density stages: full size normally, compressed on
/// short windows so the nav scrolls later. Support and credit
/// stay visible at every stage.
#[derive(Clone, Copy)]
struct FootMetrics {
    height: f32,
    btn: f32,
    gap: f32,
    credit_h: f32,
    support_h: f32,
    rail_btn: f32,
}

impl FootMetrics {
    fn solve(pane_h: f32, compact: bool) -> Self {
        if compact {
            let rail_btn = if pane_h < 560.0 {
                40.0
            } else {
                layout::ICON_BTN_L
            };
            let height = 1.0 + space::XS + rail_btn + space::XS + rail_btn + space::XXS;
            return Self {
                height,
                btn: rail_btn,
                gap: space::XS,
                credit_h: 0.0,
                support_h: 0.0,
                rail_btn,
            };
        }
        let (btn, gap, credit_h, support_h) = if pane_h >= 760.0 {
            (
                layout::BTN_H_S,
                space::XS,
                layout::ICON_BTN,
                layout::TEXT_ROW_H,
            )
        } else if pane_h >= 520.0 {
            // Credit/support rows never drop below the 24 pt
            // minimum target, however short the window.
            (32.0, space::XXS + 2.0, 28.0, 24.0)
        } else {
            (30.0, space::XXS, 28.0, 24.0)
        };
        let height = 1.0
            + gap
            + btn
            + gap
            + btn
            + gap
            + 1.0
            + gap
            + credit_h
            + space::XXS
            + support_h
            + space::XXS;
        Self {
            height,
            btn,
            gap,
            credit_h,
            support_h,
            rail_btn: layout::ICON_BTN_L,
        }
    }
}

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
    let mut pts = Vec::with_capacity(68);
    for (c, start) in centers {
        for i in 0..=16 {
            let a = (start + 90.0 * i as f32 / 16.0).to_radians();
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

/// Responsive nav metrics — Variant B grouped cards at every
/// window size. The geometry is solved from the height the
/// nav actually gets, in clear stages:
///
/// - **Comfort** (nav ≥ ~626 pt): exact mockup geometry —
///   46 pt pitch, 8 pt card pad, 32 pt heading blocks. Extra
///   height first widens the heading gaps (capped), then
///   centres the whole nav block, so tall windows stay
///   balanced with the footer pinned — no dead gap.
/// - **Standard / compact**: pitch, card pad and heading
///   blocks compress together so the whole nav still fits
///   with no scrolling; the chip steps down with the pitch.
/// - **Tight** (pitch would go under `NAV_PITCH_MIN`): pitch
///   floors at the minimum and the nav scrolls, with a fade
///   at the cut edge. Scrolling is the last resort, never
///   the first.
///
/// Zoom needs no special case: it shrinks the logical height,
/// which simply moves the nav down a stage.
#[derive(Clone, Copy)]
struct NavMetrics {
    pitch: f32,
    card_pad: f32,
    heading_h: f32,
    top_gap: f32,
    chip: f32,
    content_h: f32,
    scroll: bool,
}

impl NavMetrics {
    fn solve(nav_h: f32, compact: bool) -> Self {
        let (mut heading_h, card_pad, mut top_gap) = if compact {
            (16.0, 6.0, space::XS)
        } else if nav_h >= 560.0 {
            (layout::NAV_HEADING_H, layout::NAV_CARD_PAD, space::S)
        } else if nav_h >= 470.0 {
            (28.0, 7.0, space::XS)
        } else {
            (24.0, 6.0, space::XS)
        };
        // 11 rows, 3 cards, 2 headings.
        let fixed = top_gap + 2.0 * heading_h + 6.0 * card_pad;
        let pitch = ((nav_h - fixed) / 11.0).clamp(layout::NAV_PITCH_MIN, layout::NAV_PITCH);
        let mut content_h = fixed + 11.0 * pitch;
        let scroll = content_h > nav_h + 0.5;
        if !scroll && content_h < nav_h {
            let mut extra = nav_h - content_h;
            let grow = (extra / 2.0).min(24.0);
            heading_h += grow;
            extra -= 2.0 * grow;
            top_gap += extra / 2.0;
            content_h = nav_h;
        }
        let chip = if pitch >= 42.0 {
            layout::NAV_CHIP
        } else if pitch >= 37.0 {
            layout::NAV_CHIP - 1.0
        } else {
            layout::NAV_CHIP - 2.0
        };
        Self {
            pitch,
            card_pad,
            heading_h,
            top_gap,
            chip,
            content_h,
            scroll,
        }
    }

    fn card_h(&self, rows: usize) -> f32 {
        2.0 * self.card_pad + rows as f32 * self.pitch
    }
}

struct NavRow {
    section: Section,
    icon: Icon,
    label: &'static str,
    badge: Option<(usize, bool)>,
}

/// Paint one nav row's contents (chip, label, badge) into its
/// exact rect. Surfaces (card, hairlines, wash) are painted by
/// the caller first, in that order, so the selected wash sits
/// over the hairlines exactly like the mockup.
#[allow(clippy::too_many_arguments)]
fn nav_row_contents(
    ui: &mut Ui,
    th: &Theme,
    m: &NavMetrics,
    compact: bool,
    active: bool,
    hovered: bool,
    pressed: bool,
    rect: Rect,
    row: &NavRow,
) -> bool {
    let chip_center = if compact {
        rect.center()
    } else {
        Pos2::new(rect.left() + NAV_CHIP_CX, rect.center().y)
    };
    let chip = Rect::from_center_size(chip_center, Vec2::splat(m.chip));
    let chip_radius = layout::RADIUS_S - 1.0;
    let (glyph_color, hole) = if active {
        neu::primary(ui.painter(), th, chip, chip_radius, th.accent, pressed);
        (th.on_accent, th.accent)
    } else {
        neu::surface(ui.painter(), th, chip, chip_radius, Depth::RaisedXs, th.bg);
        if hovered {
            ui.painter().rect_filled(chip, chip_radius, th.accent_soft);
            (th.accent_on_soft, th.bg)
        } else {
            (th.muted, th.bg)
        }
    };
    icons::paint(
        ui.painter(),
        Rect::from_center_size(chip.center(), Vec2::splat(layout::ICON_BTN_GLYPH)),
        row.icon,
        glyph_color,
        false,
        hole,
    );
    if compact {
        if let Some((_, danger)) = row.badge.filter(|b| b.0 > 0) {
            let dot = Pos2::new(chip.right() - 2.0, chip.top() + 2.0);
            ui.painter().circle_filled(dot, 4.5, th.bg);
            ui.painter()
                .circle_filled(dot, 3.5, if danger { th.danger } else { th.accent });
        }
        return false;
    }
    // The active label sits on the accent-soft wash, so it takes
    // the on-soft token, not the plain accent.
    let label_color = if active { th.accent_on_soft } else { th.text };
    let font = sans(
        14.0,
        if active {
            Weight::SemiBold
        } else {
            Weight::Medium
        },
    );
    let badge = row.badge.filter(|b| b.0 > 0).map(|(n, danger)| {
        let (fg, fill) = if danger {
            (th.on_danger, Some(th.danger))
        } else if active {
            (th.on_accent, Some(th.accent))
        } else {
            (th.muted, None)
        };
        let g = crate::ui::widgets::galley(ui, &n.to_string(), mono(11.0, Weight::Medium), fg);
        let capsule_w = g.size().x + 2.0 * space::XS;
        (g, fg, fill, capsule_w)
    });
    let label_right = match &badge {
        Some((_, _, _, capsule_w)) => rect.right() - NAV_BADGE_PAD - capsule_w - space::XS,
        None => rect.right() - NAV_BADGE_PAD,
    };
    let label_elided = crate::ui::widgets::text_in(
        ui,
        Rect::from_min_max(
            Pos2::new(rect.left() + NAV_LABEL_X, rect.top()),
            Pos2::new(label_right.max(rect.left() + NAV_LABEL_X), rect.bottom()),
        ),
        row.label,
        font,
        label_color,
    );
    if let Some((g, fg, fill, capsule_w)) = badge {
        let capsule = Rect::from_center_size(
            Pos2::new(
                rect.right() - NAV_BADGE_PAD - capsule_w / 2.0,
                rect.center().y,
            ),
            Vec2::new(capsule_w, layout::NAV_BADGE_H),
        );
        match fill {
            Some(c) => neu::primary(
                ui.painter(),
                th,
                capsule,
                layout::NAV_BADGE_H / 2.0,
                c,
                false,
            ),
            None => neu::surface(
                ui.painter(),
                th,
                capsule,
                layout::NAV_BADGE_H / 2.0,
                Depth::InsetSm,
                th.bg,
            ),
        }
        ui.painter().galley(
            Pos2::new(
                capsule.center().x - g.size().x / 2.0,
                capsule.center().y - g.size().y / 2.0,
            ),
            g,
            fg,
        );
    }
    label_elided
}

/// Section heading above its card: small-caps label, hairline
/// to the card's right edge. Rail: short centred rule.
fn heading(ui: &Ui, th: &Theme, compact: bool, rect: Rect, text: &str) {
    if compact {
        let rule = Rect::from_center_size(
            Pos2::new(rect.center().x, rect.bottom() - space::XXS),
            Vec2::new((rect.width() - 2.0 * space::S).max(0.0), 1.0),
        );
        ui.painter().rect_filled(rule, 0.0, th.divider);
        return;
    }
    let text_rect = Rect::from_min_max(
        Pos2::new(rect.left() + NAV_HEADING_X, rect.bottom() - 18.0),
        rect.max,
    );
    let cy = text_rect.center().y;
    let label = text.to_uppercase();
    let font = sans(11.0, Weight::SemiBold);
    let label_w = crate::ui::widgets::galley(ui, &label, font.clone(), th.subtle)
        .size()
        .x;
    crate::ui::widgets::text_in(ui, text_rect, &label, font, th.subtle);
    let line_x = rect.left() + NAV_HEADING_X + label_w + space::S;
    if line_x < rect.right() - space::S {
        ui.painter().rect_filled(
            Rect::from_min_max(Pos2::new(line_x, cy), Pos2::new(rect.right(), cy + 1.0)),
            0.0,
            th.divider,
        );
    }
}

#[allow(clippy::too_many_arguments)]
/// The whole nav column painted into `origin`'s column at the
/// solved metrics. Returns the clicked section, if any.
fn nav_column(
    ui: &mut Ui,
    th: &Theme,
    compact: bool,
    active: Section,
    c: &Counts,
    m: &NavMetrics,
    origin: Pos2,
    width: f32,
) -> Option<Section> {
    macro_rules! row {
        ($s:expr, $i:expr, $l:expr, $b:expr) => {
            NavRow {
                section: $s,
                icon: $i,
                label: $l,
                badge: $b,
            }
        };
    }
    let groups: [(Option<&str>, Vec<NavRow>); 3] = [
        (
            None,
            vec![
                row!(
                    Section::All,
                    Icon::KeyRound,
                    "All Items",
                    Some((c.all, false))
                ),
                row!(
                    Section::Favorites,
                    Icon::Star,
                    "Favorites",
                    Some((c.favorites, false))
                ),
                row!(
                    Section::Totp,
                    Icon::ShieldCheck,
                    "2FA Codes",
                    Some((c.totp, false))
                ),
            ],
        ),
        (
            Some("Categories"),
            vec![
                row!(
                    Section::Login,
                    Icon::Globe,
                    "Logins",
                    Some((c.login, false))
                ),
                row!(
                    Section::Note,
                    Icon::FileText,
                    "Secure Notes",
                    Some((c.note, false))
                ),
                row!(
                    Section::Card,
                    Icon::CreditCard,
                    "Cards",
                    Some((c.card, false))
                ),
                row!(
                    Section::Identity,
                    Icon::UserCheck,
                    "Identities",
                    Some((c.identity, false))
                ),
            ],
        ),
        (
            Some("Tools"),
            vec![
                row!(
                    Section::Audit,
                    Icon::HeartPulse,
                    "Health Check",
                    Some((c.audit, true))
                ),
                row!(Section::Generator, Icon::WandSparkles, "Generator", None),
                row!(Section::Settings, Icon::Settings, "Settings", None),
                row!(Section::Trash, Icon::Trash, "Trash", Some((c.trash, false))),
            ],
        ),
    ];

    // One tab stop (the active section); Up/Down/Home/End move
    // selection and focus together, tab-list style.
    let order: Vec<(Section, &'static str)> = groups
        .iter()
        .flat_map(|(_, rows)| rows.iter().map(|r| (r.section, r.label)))
        .collect();
    let mut clicked = None;
    let mut scroll_to: Option<&'static str> = None;
    let focused = order.iter().position(|(_, label)| {
        ui.ctx().memory(|mem| mem.focused()) == Some(egui::Id::unique(("sidebar-nav", label)))
    });
    if let Some(cur) = focused {
        let (_dx, dy, home, end) = crate::ui::widgets::group_keys(ui);
        if dy != 0 || home || end {
            let next = crate::ui::widgets::group_next(cur, order.len(), dy, home, end);
            if next != cur {
                clicked = Some(order[next].0);
                scroll_to = Some(order[next].1);
                // Focus requested after the rows paint (below):
                // the target is still non-focusable this frame.
            }
        }
    }
    let mut y = origin.y + m.top_gap;
    for (title, rows) in &groups {
        if let Some(title) = title {
            let hrect = Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(width, m.heading_h));
            heading(ui, th, compact, hrect, title);
            y += m.heading_h;
        }
        let card = Rect::from_min_size(
            Pos2::new(origin.x, y),
            Vec2::new(width, m.card_h(rows.len())),
        );
        neu::surface(
            ui.painter(),
            th,
            card,
            layout::RADIUS_CARD,
            Depth::InsetSm,
            th.bg,
        );

        let mut states = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            let rect = Rect::from_min_size(
                Pos2::new(card.left(), card.top() + m.card_pad + i as f32 * m.pitch),
                Vec2::new(width, m.pitch),
            );
            let resp = ui
                .interact(
                    rect,
                    egui::Id::unique(("sidebar-nav", row.label)),
                    crate::ui::widgets::group_sense(active == row.section),
                )
                .on_hover_cursor(CursorIcon::PointingHand);
            if scroll_to == Some(row.label) {
                resp.scroll_to_me(Some(egui::Align::Center));
            }
            if compact {
                tooltip::show(ui, th, &resp, row.label, false);
            }
            crate::ui::widgets::name_toggle(
                &resp,
                egui::Role::Tab,
                true,
                active == row.section,
                row.label,
            );
            if resp.clicked() {
                clicked = Some(row.section);
            }
            states.push((rect, resp));
        }
        if !compact {
            for i in 1..rows.len() {
                let ly = card.top() + m.card_pad + i as f32 * m.pitch;
                ui.painter().rect_filled(
                    Rect::from_min_max(
                        Pos2::new(card.left() + NAV_DIVIDER_X, ly),
                        Pos2::new(card.right() - NAV_BADGE_PAD, ly + 1.0),
                    ),
                    0.0,
                    th.divider,
                );
            }
        }
        for (i, row) in rows.iter().enumerate() {
            let (rect, resp) = &states[i];
            let is_active = active == row.section;
            let hovered = resp.hovered();
            let pressed = resp.is_pointer_button_down_on();
            let inset_x = if compact { 6.0 } else { space::XS };
            let wash = Rect::from_min_max(
                Pos2::new(rect.left() + inset_x, rect.top() + 3.0),
                Pos2::new(rect.right() - inset_x, rect.bottom() - 3.0),
            );
            if is_active || pressed {
                ui.painter()
                    .rect_filled(wash, layout::RADIUS_CTRL, th.accent_soft);
            } else if hovered {
                ui.painter().rect_filled(
                    wash,
                    layout::RADIUS_CTRL,
                    th.accent_soft.gamma_multiply(0.55),
                );
            }
            let label_elided =
                nav_row_contents(ui, th, m, compact, is_active, hovered, pressed, *rect, row);
            if label_elided && !compact {
                tooltip::show(ui, th, resp, row.label, false);
            }
            if resp.has_focus() {
                crate::ui::widgets::focus_ring(ui, th, wash, layout::RADIUS_CTRL);
            }
        }
        y += m.card_h(rows.len());
    }
    if let Some(label) = scroll_to {
        ui.ctx()
            .memory_mut(|mem| mem.request_focus(egui::Id::unique(("sidebar-nav", label))));
    }
    clicked
}

/// Fade strip at a cut edge of the scrolling nav, so a clipped
/// card reads as "more below" instead of a hard crop.
fn edge_fade(ui: &Ui, th: &Theme, rect: Rect, top: bool) {
    let strips = 16;
    for i in 0..strips {
        let t = i as f32 / strips as f32;
        let alpha = if top { 1.0 - t } else { t };
        let h = rect.height() / strips as f32;
        let y = rect.top() + i as f32 * h;
        ui.painter().rect_filled(
            Rect::from_min_size(Pos2::new(rect.left(), y), Vec2::new(rect.width(), h + 1.0)),
            0.0,
            th.bg.gamma_multiply(alpha * 0.92),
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
    let dense = full.height() < 720.0;
    let header_btn = if dense { 32.0 } else { layout::BTN_H_S };
    // The rail header is two rows: logo, then the theme toggle
    // (the full sidebar's toggle sits beside the title; the rail
    // used to lose it entirely).
    let header_h = if compact {
        space::XXS + header_btn + space::XS + header_btn + space::S + 1.0
    } else {
        space::XXS + header_btn + space::S + 1.0
    };
    let fm = FootMetrics::solve(full.height(), compact);

    let header = Rect::from_min_size(
        Pos2::new(full.left(), full.top() + space::XXS),
        Vec2::new(full.width(), header_btn),
    );
    if compact {
        logo(
            ui,
            th,
            Rect::from_center_size(header.center(), Vec2::splat(header_btn)),
        );
        let toggle = Rect::from_center_size(
            Pos2::new(
                header.center().x,
                header.bottom() + space::XS + header_btn / 2.0,
            ),
            Vec2::splat(header_btn),
        );
        let (icon, tip) = if th.dark {
            (Icon::Sun, "Switch to light mode")
        } else {
            (Icon::Moon, "Switch to dark mode")
        };
        if Button::icon_only(icon, header_btn)
            .size(header_btn, 0.0, layout::RADIUS_S)
            .icon_size(layout::ICON_BTN_GLYPH)
            .color(th.muted)
            .tooltip(tip)
            .show_at(ui, th, toggle, egui::Id::unique("sidebar-theme-rail"))
            .clicked()
        {
            action = Some(SidebarAction::ToggleTheme);
        }
    } else {
        logo(
            ui,
            th,
            Rect::from_min_size(header.min, Vec2::splat(header_btn)),
        );
        let toggle = Rect::from_min_size(
            Pos2::new(header.right() - header_btn, header.top()),
            Vec2::splat(header_btn),
        );
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(full.left() + header_btn + space::XS, header.top()),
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
        if Button::icon_only(icon, header_btn)
            .size(header_btn, 0.0, layout::RADIUS_S)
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
        Pos2::new(full.left(), full.top() + header_h - 1.0),
        Vec2::new(full.width(), 1.0),
    );
    ui.painter().rect_filled(divider, 0.0, th.divider);

    let nav_rect = Rect::from_min_max(
        Pos2::new(full.left(), full.top() + header_h),
        Pos2::new(full.right(), full.bottom() - fm.height),
    );
    let m = NavMetrics::solve(nav_rect.height(), compact);
    let mut picked = None;
    if m.scroll {
        let out = ui.scope_builder(egui::UiBuilder::new().max_rect(nav_rect), |ui| {
            egui::ScrollArea::vertical()
                .id_salt("sidebar-scroll")
                .show(ui, |ui| {
                    let (rect, _) = ui.allocate_exact_size(
                        Vec2::new(nav_rect.width(), m.content_h),
                        Sense::hover(),
                    );
                    picked = nav_column(ui, th, compact, active, c, &m, rect.min, rect.width());
                })
        });
        let offset = out.inner.state.clamped_offset().y;
        let max_off = (m.content_h - nav_rect.height()).max(0.0);
        if offset > 1.0 {
            edge_fade(
                ui,
                th,
                Rect::from_min_size(nav_rect.min, Vec2::new(nav_rect.width(), 24.0)),
                true,
            );
        }
        if offset < max_off - 1.0 {
            edge_fade(
                ui,
                th,
                Rect::from_min_max(
                    Pos2::new(nav_rect.left(), nav_rect.bottom() - 24.0),
                    nav_rect.max,
                ),
                false,
            );
        }
    } else {
        ui.scope_builder(egui::UiBuilder::new().max_rect(nav_rect), |ui| {
            picked = nav_column(
                ui,
                th,
                compact,
                active,
                c,
                &m,
                nav_rect.min,
                nav_rect.width(),
            );
        });
    }
    if let Some(s) = picked {
        action = Some(SidebarAction::Select(s));
    }

    let foot = Rect::from_min_max(Pos2::new(full.left(), full.bottom() - fm.height), full.max);
    if let Some(a) = footer(ui, th, compact, foot, &fm, notices) {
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
    fm: &FootMetrics,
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
    y += 1.0 + fm.gap;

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
                Pos2::new(foot.center().x, y + fm.rail_btn / 2.0),
                Vec2::splat(fm.rail_btn),
            );
            let mut b = Button::icon_only(icon, fm.rail_btn)
                .size(fm.rail_btn, 0.0, layout::RADIUS_CTRL)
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
            y += fm.rail_btn + space::XS;
        }
        return action;
    }

    // 1. Actions: one width, one height, one radius.
    let lock = Rect::from_min_size(Pos2::new(foot.left(), y), Vec2::new(foot.width(), fm.btn));
    if Button::new("Lock Vault")
        .icon(Icon::Lock)
        .icon_size(layout::ICON_BTN_GLYPH)
        .primary()
        .size(fm.btn, 0.0, layout::RADIUS_CTRL)
        .font(sans(13.0, Weight::SemiBold))
        .tooltip("Ctrl+L")
        .show_at(ui, th, lock, egui::Id::unique("sidebar-lock"))
        .clicked()
    {
        action = Some(SidebarAction::Lock);
    }
    y += fm.btn + fm.gap;
    let hide = Rect::from_min_size(Pos2::new(foot.left(), y), Vec2::new(foot.width(), fm.btn));
    if Button::new("Hide to Tray")
        .icon(Icon::Minimize)
        .icon_size(layout::ICON_BTN_GLYPH)
        .color(th.muted)
        .size(fm.btn, 0.0, layout::RADIUS_CTRL)
        .font(sans(13.0, Weight::Medium))
        .show_at(ui, th, hide, egui::Id::unique("sidebar-hide"))
        .clicked()
    {
        action = Some(SidebarAction::HideToTray);
    }
    y += fm.btn + fm.gap;
    divider(ui, y);
    y += 1.0 + fm.gap;

    // 2. Credit row: text on the left edge (measured, clipped
    // before the icon pair), icon buttons on the right edge.
    let credit = Rect::from_min_size(
        Pos2::new(foot.left(), y),
        Vec2::new(foot.width(), fm.credit_h),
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
        (
            Icon::Github,
            "GitHub: iK4w4",
            crate::ui::creator::GITHUB_URL,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        // i=0 Telegram, i=1 GitHub ending flush right.
        let x = foot.right() - ICON_PAIR_W + i as f32 * (layout::ICON_BTN + space::XS);
        let rect = Rect::from_center_size(
            Pos2::new(x + layout::ICON_BTN / 2.0, credit.center().y),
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
    y += fm.credit_h + space::XXS;

    // 3. Support row: label and handle measured and placed on
    // one exact row, label on the credit row's left edge. The
    // link button centres its glyph in its rect (with a 4 pt
    // floor), so the rect is widened by 4 pt each side to put
    // the glyph exactly after the label gap.
    let support = Rect::from_min_size(
        Pos2::new(foot.left(), y),
        Vec2::new(foot.width(), fm.support_h),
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
    let handle_w = crate::ui::widgets::galley(
        ui,
        crate::ui::creator::SUPPORT_HANDLE,
        handle_font.clone(),
        th.accent,
    )
    .size()
    .x;
    let handle = Rect::from_min_size(
        Pos2::new(support.left() + label_w, support.top()),
        Vec2::new(handle_w + 2.0 * space::XXS, support.height()),
    );
    if Button::new(crate::ui::creator::SUPPORT_HANDLE)
        .kind(Kind::Link)
        .size(fm.support_h, 0.0, layout::RADIUS_S)
        .font(handle_font)
        .tooltip("Open the support bot on Telegram")
        .show_at(ui, th, handle, egui::Id::unique("sidebar-support"))
        .clicked()
    {
        crate::ui::creator::open(crate::ui::creator::SUPPORT_URL, notices);
    }
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f32, b: f32) {
        assert!((a - b).abs() < 0.01, "{a} != {b}");
    }

    #[test]
    fn nav_comfort_keeps_mockup_pitch_and_centres_surplus() {
        let m = NavMetrics::solve(700.0, false);
        close(m.pitch, layout::NAV_PITCH);
        close(m.card_pad, layout::NAV_CARD_PAD);
        close(m.chip, layout::NAV_CHIP);
        assert!(!m.scroll);
        close(m.content_h, 700.0);
        // Surplus widened the heading gaps (capped) and the
        // rest split above/below: painted height leaves the
        // same gap at the bottom as top_gap added at the top.
        let painted = m.top_gap + 2.0 * m.heading_h + 6.0 * m.card_pad + 11.0 * m.pitch;
        close(700.0 - painted, m.top_gap - space::S);
    }

    #[test]
    fn nav_compresses_before_it_scrolls() {
        for h in [560.0, 500.0, 470.0] {
            let m = NavMetrics::solve(h, false);
            assert!(!m.scroll, "h={h}");
            close(m.content_h, h);
            assert!(m.pitch >= layout::NAV_PITCH_MIN && m.pitch < layout::NAV_PITCH);
        }
        let tight = NavMetrics::solve(400.0, false);
        assert!(tight.scroll);
        close(tight.pitch, layout::NAV_PITCH_MIN);
        assert!(tight.content_h > 400.0);
    }

    #[test]
    fn nav_rail_uses_compact_metrics_and_scrolls_when_tight() {
        let m = NavMetrics::solve(500.0, true);
        assert!(!m.scroll);
        close(m.heading_h, 16.0);
        close(m.card_pad, 6.0);
        close(m.content_h, 500.0);
        let tight = NavMetrics::solve(300.0, true);
        assert!(tight.scroll);
        close(tight.pitch, layout::NAV_PITCH_MIN);
    }

    #[test]
    fn footer_density_stages_keep_credit_and_support() {
        let full = FootMetrics::solve(800.0, false);
        close(full.height, 166.0);
        close(full.btn, layout::BTN_H_S);
        let mid = FootMetrics::solve(600.0, false);
        close(mid.height, 150.0);
        let short = FootMetrics::solve(400.0, false);
        close(short.height, 138.0);
        for fm in [full, mid, short] {
            assert!(fm.credit_h >= layout::TARGET_MIN);
            assert!(fm.support_h >= layout::TARGET_MIN);
            assert!(fm.btn >= layout::TARGET_MIN);
        }
        close(FootMetrics::solve(800.0, true).height, 109.0);
        close(FootMetrics::solve(500.0, true).height, 101.0);
    }
}

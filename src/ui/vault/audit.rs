//! The health audit: a fixed score header with four filter cards,
//! then Findings / Duplicates / Muted tabs (one list per surface,
//! never one endless page), and the merge dialog.

use eframe::egui::{self, Context, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};

use crate::logic::audit::{DuplicateGroup, HealthReport, Issue, IssueKind, Severity};
use crate::ui::dialogs;
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::layout::{
    space, BTN_H, BTN_H_S, BTN_H_XS, CARD_PAD, FIELD_H, ICON, RADIUS_CARD, RADIUS_CTRL, TEXT_ROW_H,
};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::{Button, Kind};
use crate::ui::widgets::ring::ring;
use crate::ui::widgets::segmented::{segmented, Seg};

/// Inline text in a horizontal row: allocate only its measured
/// width, so it never claims the row or pushes the trailing
/// control off the shared right edge.
fn inline_text(ui: &mut Ui, text: &str, font: egui::FontId, color: egui::Color32) {
    crate::ui::widgets::text(ui, text, font, color);
}

#[derive(Default)]
pub struct AuditState {
    tab: usize,
    filter: Option<IssueKind>,
    merging: Option<(DuplicateGroup, String)>,
}

impl AuditState {
    /// A modal is up: global shortcuts must not leak behind it.
    pub fn modal_open(&self) -> bool {
        self.merging.is_some()
    }
}

pub enum AuditAction {
    Fix(String),
    Mute(String),
    Unmute(String),
    Merge {
        primary: String,
        secondaries: Vec<String>,
    },
}

fn issue_icon(k: IssueKind) -> Icon {
    match k {
        IssueKind::Weak => Icon::ShieldAlert,
        IssueKind::Reused => Icon::CopyCheck,
        IssueKind::InsecureUrl => Icon::Globe,
        IssueKind::NoTwoFactor => Icon::ShieldOff,
        IssueKind::InvalidTotp => Icon::ShieldAlert,
        IssueKind::ExpiredCard => Icon::CreditCard,
        IssueKind::ExpiringSoonCard => Icon::CreditCard,
        IssueKind::InvalidCardExpiry => Icon::CreditCard,
        IssueKind::InvalidCardNumber => Icon::CreditCard,
    }
}

fn card_frame<R>(ui: &mut Ui, th: &Theme, add: impl FnOnce(&mut Ui) -> R) -> R {
    let bg = ui.painter().add(egui::Shape::Noop);
    let r = egui::Frame::NONE
        .inner_margin(egui::Margin::same(CARD_PAD as i8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, r.response.rect, RADIUS_CARD, Depth::Raised, th.bg),
    );
    r.inner
}

pub fn show(
    ui: &mut Ui,
    th: &Theme,
    st: &mut AuditState,
    report: Option<&HealthReport>,
    ctx: &Context,
) -> Option<AuditAction> {
    let Some(report) = report else {
        let rect = ui.max_rect();
        let g = crate::ui::widgets::galley(
            ui,
            "Checking your passwords…",
            sans(14.0, Weight::Regular),
            th.muted,
        );
        ui.painter()
            .galley(rect.center() - g.size() / 2.0, g, th.muted);
        return None;
    };
    let mut action = None;
    // The whole page scrolls: at short logical heights (min
    // window at 150% zoom) header + tabs + list are taller than
    // the body, and without this the list painted off-screen.
    let page_h = ui.available_height();
    ScrollArea::vertical()
        .id_salt("audit-page")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let page_top = ui.cursor().min.y;
            ui.add_space(space::XXS);
            card_frame(ui, th, |ui| header(ui, th, st, report));
            ui.add_space(space::L);
            let tabs = [
                format!("Problems ({})", report.issues.len()),
                format!("Duplicates ({})", report.duplicates.len()),
                format!("Ignored ({})", report.muted_issues.len()),
            ];
            let segs: Vec<Seg> = tabs
                .iter()
                .map(|t| Seg {
                    label: t,
                    icon: None,
                })
                .collect();
            let fill_tabs = ui.available_width() < 460.0;
            if let Some(i) = segmented(
                ui,
                th,
                Id::unique("audit-tabs"),
                &segs,
                st.tab,
                FIELD_H,
                fill_tabs,
            ) {
                st.tab = i;
            }
            ui.add_space(space::M);
            // Remaining visible height, measured from the page
            // height: available_rect_before_wrap inside the
            // scroll area overstates it by the header/tabs, so
            // the card always ran past the bottom edge and the
            // page scrolled for nothing.
            let used = ui.cursor().min.y - page_top;
            let rest_h = (page_h - used).max(0.0);
            let rest =
                egui::Rect::from_min_size(ui.cursor().min, Vec2::new(ui.available_width(), rest_h));
            ui.scope_builder(egui::UiBuilder::new().max_rect(rest), |ui| {
                card_frame(ui, th, |ui| {
                    ui.set_min_height((rest.height() - 2.0 * CARD_PAD).max(220.0));
                    // show_viewport: rows outside the visible
                    // window are spaced, not painted, so a vault
                    // with thousands of findings stays smooth.
                    ScrollArea::vertical()
                        .id_salt(("audit-list", st.tab))
                        .auto_shrink([false, false])
                        .max_height((rest.height() - 2.0 * CARD_PAD).max(220.0))
                        .show_viewport(ui, |ui, viewport| {
                            // egui's viewport is content-relative
                            // (min = scroll offset); rows compare
                            // against the absolute cursor, so
                            // translate it into screen space or
                            // visible rows read as off-screen.
                            let viewport = viewport.translate(ui.cursor().min.to_vec2());
                            match st.tab {
                                0 => findings(ui, th, st, report, &mut action, viewport),
                                1 => duplicates(ui, th, st, report, viewport),
                                _ => muted(ui, th, report, &mut action, viewport),
                            }
                        });
                });
            });
        });

    if let Some((group, primary)) = st.merging.as_mut() {
        let mut close = false;
        let (_, esc) = dialogs::modal(ctx, th, Id::unique("merge-dialog"), 520.0, |ui| {
            dialogs::title_row(
                ui,
                th,
                Icon::GitMerge,
                &format!("Merge {}", group.label),
                false,
            );
            crate::ui::widgets::para(ui, "Pick the entry to keep. Tags, notes, extra fields, and any 2FA setup key will be combined into it, and the duplicates will move to Trash.", 12.0, th.muted);
            ui.add_space(space::M);
            for m in &group.members {
                let selected = *primary == m.id;
                let (r, resp) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), 2.0 * TEXT_ROW_H + space::S),
                    Sense::click(),
                );
                neu::surface(
                    ui.painter(),
                    th,
                    r,
                    RADIUS_CTRL,
                    if selected {
                        Depth::InsetSm
                    } else {
                        Depth::RaisedXs
                    },
                    th.bg,
                );
                let dot = Pos2::new(r.left() + space::L, r.center().y);
                ui.painter().circle_stroke(
                    dot,
                    8.0,
                    egui::Stroke::new(2.0, if selected { th.accent } else { th.subtle }),
                );
                if selected {
                    ui.painter().circle_filled(dot, 4.0, th.accent);
                }
                crate::ui::widgets::text_in(
                    ui,
                    Rect::from_min_max(
                        Pos2::new(
                            r.left() + space::L + crate::ui::layout::ICON_COL,
                            r.top() + space::XS,
                        ),
                        Pos2::new(r.right() - space::S, r.top() + space::XS + TEXT_ROW_H),
                    ),
                    &m.title,
                    sans(13.0, Weight::SemiBold),
                    th.text,
                );
                let mut meta = format!(
                    "{} · Updated {}",
                    if m.username.is_empty() {
                        "No username"
                    } else {
                        &m.username
                    },
                    crate::platform::time::short_date(m.updated_at)
                );
                if m.has_totp {
                    meta.push_str(" · Has 2FA");
                }
                meta.push_str(
                    &m.password_length
                        .map_or(" · No password".to_string(), |n| format!(" · {n} chars")),
                );
                crate::ui::widgets::text_in(
                    ui,
                    Rect::from_min_max(
                        Pos2::new(
                            r.left() + space::L + crate::ui::layout::ICON_COL,
                            r.top() + space::XS + TEXT_ROW_H,
                        ),
                        Pos2::new(r.right() - space::S, r.bottom() - space::XS),
                    ),
                    &meta,
                    sans(11.0, Weight::Regular),
                    th.muted,
                );
                if resp.has_focus() {
                    crate::ui::widgets::focus_ring(ui, th, r, RADIUS_CTRL);
                }
                crate::ui::widgets::name_toggle(
                    &resp,
                    egui::Role::RadioButton,
                    true,
                    selected,
                    &m.title,
                );
                if resp.clicked() {
                    *primary = m.id.clone();
                }
                ui.add_space(space::XS);
            }
            ui.add_space(space::XS);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new("Merge Entries")
                        .icon(Icon::GitMerge)
                        .primary()
                        .size(BTN_H, space::L, RADIUS_CTRL)
                        .enabled(!primary.is_empty())
                        .show(ui, th)
                        .clicked()
                    {
                        action = Some(AuditAction::Merge {
                            primary: primary.clone(),
                            secondaries: group
                                .members
                                .iter()
                                .filter(|m| m.id != *primary)
                                .map(|m| m.id.clone())
                                .collect(),
                        });
                        close = true;
                    }
                    ui.add_space(space::XS);
                    if Button::new("Cancel")
                        .size(BTN_H, space::L, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        close = true;
                    }
                });
            });
        });
        if close || esc {
            st.merging = None;
        }
    }
    action
}

fn header(ui: &mut Ui, th: &Theme, st: &mut AuditState, report: &HealthReport) {
    let avail = ui.available_width();
    let color = if report.score >= 85 {
        th.success
    } else if report.score >= 60 {
        th.warning
    } else {
        th.danger
    };
    let ring_block = |ui: &mut Ui| {
        // Score ring: one fixed diameter everywhere it appears.
        let ring_d = 128.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(ring_d), Sense::hover());
        neu::surface(ui.painter(), th, r, ring_d / 2.0, Depth::RaisedSm, th.bg);
        ring(
            ui.painter(),
            r.center(),
            50.0,
            10.0,
            th.divider,
            color,
            report.score as f32 / 100.0,
        );
        let g = crate::ui::widgets::galley(
            ui,
            &report.score.to_string(),
            mono(32.0, Weight::Bold),
            color,
        );
        let label =
            crate::ui::widgets::galley(ui, "Health Score", sans(11.0, Weight::Medium), th.muted);
        let gh = g.size().y;
        ui.painter().galley(
            Pos2::new(
                r.center().x - g.size().x / 2.0,
                r.center().y - (gh + label.size().y) / 2.0,
            ),
            g,
            color,
        );
        ui.painter().galley(
            Pos2::new(
                r.center().x - label.size().x / 2.0,
                r.center().y - (gh + label.size().y) / 2.0 + gh,
            ),
            label,
            th.muted,
        );
    };
    let cards = [
        (IssueKind::Weak, "Weak", th.warning),
        (IssueKind::Reused, "Reused", th.warning),
        (IssueKind::NoTwoFactor, "No 2FA", th.muted),
        (IssueKind::InvalidTotp, "Invalid 2FA", th.warning),
        (IssueKind::InsecureUrl, "Unsafe Site", th.muted),
        (IssueKind::ExpiredCard, "Expired", th.warning),
        (IssueKind::ExpiringSoonCard, "Expiring Soon", th.warning),
        (IssueKind::InvalidCardExpiry, "Invalid Expiry", th.warning),
        (IssueKind::InvalidCardNumber, "Invalid Number", th.warning),
    ];
    let mut card = |ui: &mut Ui, kind: IssueKind, label: &str, tone: egui::Color32, w: f32| {
        let count = report.count(kind);
        let active = st.filter == Some(kind);
        let (r, resp) =
            ui.allocate_exact_size(Vec2::new(w, 2.0 * FIELD_H - space::XXS), Sense::click());
        let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
        neu::surface(
            ui.painter(),
            th,
            r,
            RADIUS_CTRL,
            if active {
                Depth::InsetSm
            } else {
                Depth::RaisedXs
            },
            th.bg,
        );
        let c = if count > 0 { tone } else { th.success };
        let g = crate::ui::widgets::galley(ui, &count.to_string(), mono(24.0, Weight::Bold), c);
        ui.painter().with_clip_rect(r.shrink(space::XS)).galley(
            Pos2::new(r.left() + space::M, r.top() + space::S),
            g,
            c,
        );
        // Label clips inside its own card, never into the next.
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(r.left() + space::M, r.bottom() - space::S - TEXT_ROW_H),
                Pos2::new(r.right() - space::S, r.bottom() - space::S),
            ),
            label,
            sans(12.0, Weight::Medium),
            th.muted,
        );
        if resp.has_focus() {
            crate::ui::widgets::focus_ring(ui, th, r, RADIUS_CTRL);
        }
        crate::ui::widgets::name_toggle(
            &resp,
            egui::Role::CheckBox,
            true,
            active,
            &format!("{label}: {count}"),
        );
        if resp.clicked() {
            st.filter = if active { None } else { Some(kind) };
            st.tab = 0;
        }
    };
    let title_block = |ui: &mut Ui, wide: bool| {
        ui.horizontal(|ui| {
            let (ir, _) =
                ui.allocate_exact_size(Vec2::splat(crate::ui::layout::ICON_COL), Sense::hover());
            icons::paint(ui.painter(), ir, Icon::HeartPulse, th.accent, false, th.bg);
            ui.add_space(space::XS);
            inline_text(
                ui,
                "Password Health Check",
                sans(20.0, Weight::SemiBold),
                th.text,
            );
            if wide && report.total_logins > 0 {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    inline_text(ui, "2FA protected", sans(12.0, Weight::Regular), th.muted);
                    ui.add_space(space::XXS);
                    inline_text(
                        ui,
                        &format!("{}/{}", report.totp_protected, report.total_logins),
                        mono(12.0, Weight::SemiBold),
                        th.text,
                    );
                    ui.add_space(space::XS);
                    let (ir, _) = ui.allocate_exact_size(Vec2::splat(ICON), Sense::hover());
                    icons::paint(ui.painter(), ir, Icon::ShieldCheck, th.accent, false, th.bg);
                });
            }
        });
        ui.add_space(space::XXS);
        let n = report.total_logins;
        crate::ui::widgets::para(
            ui,
            &format!(
                "{n} {} checked on this computer · Worst problems first",
                if n == 1 { "login" } else { "logins" }
            ),
            12.0,
            th.muted,
        );
        if !wide && report.total_logins > 0 {
            ui.add_space(space::XXS);
            crate::ui::widgets::text(
                ui,
                &format!(
                    "{}/{} 2FA protected",
                    report.totp_protected, report.total_logins
                ),
                sans(12.0, Weight::Regular),
                th.muted,
            );
        }
    };
    // Ring + title + four cards in a row need ~760pt. Below that
    // (compact window, high zoom) the cards go 2x2 under the
    // header instead of squeezing to 60pt slivers whose labels
    // painted over each other.
    if avail >= 760.0 {
        ui.horizontal(|ui| {
            ring_block(ui);
            ui.add_space(space::XXL);
            ui.vertical(|ui| {
                ui.set_width(avail - 128.0 - space::XXL);
                title_block(ui, true);
                ui.add_space(space::M);
                // Nine cards wrap 5 + 4: one row of nine (or a
                // four-wide row holding all nine) overflows the
                // window and clips the last cards off-screen.
                for row in cards.chunks(5) {
                    ui.horizontal(|ui| {
                        let w = (ui.available_width() - 4.0 * space::S) / 5.0;
                        for (i, (kind, label, tone)) in row.iter().enumerate() {
                            if i > 0 {
                                ui.add_space(space::S);
                            }
                            card(ui, *kind, label, *tone, w);
                        }
                    });
                    ui.add_space(space::S);
                }
                ui.add_space(-space::S);
            });
        });
    } else {
        ui.horizontal(|ui| {
            ring_block(ui);
            ui.add_space(space::XL);
            ui.vertical(|ui| {
                ui.set_width((avail - 128.0 - space::XL).max(140.0));
                ui.add_space(space::S);
                title_block(ui, false);
            });
        });
        ui.add_space(space::M);
        for pair in cards.chunks(2) {
            ui.horizontal(|ui| {
                let w = (avail - space::S) / 2.0;
                for (i, (kind, label, tone)) in pair.iter().enumerate() {
                    if i > 0 {
                        ui.add_space(space::S);
                    }
                    card(ui, *kind, label, *tone, w);
                }
            });
            ui.add_space(space::S);
        }
        ui.add_space(-space::S);
    }
}

/// Row height + wrapped description, measured without painting.
/// The list uses it to space rows it does not paint.
fn issue_measure(
    ui: &Ui,
    th: &Theme,
    issue: &Issue,
    muted: bool,
) -> (f32, std::sync::Arc<egui::Galley>, bool) {
    let w = ui.available_width();
    let stacked = w < 560.0;
    let buttons_w = if stacked {
        0.0
    } else if muted {
        96.0 + space::M + space::S
    } else {
        92.0 + space::XS + 104.0 + space::M + space::S
    };
    let desc = if issue.username.is_empty() {
        issue.description.clone()
    } else {
        format!("{} · {}", issue.username, issue.description)
    };
    let g = crate::ui::widgets::wrap_galley(
        ui,
        &desc,
        sans(12.0, Weight::Regular),
        th.muted,
        (w - space::M - BTN_H - space::M - buttons_w).max(80.0),
    );
    let h = (g.size().y + TEXT_ROW_H + space::L + space::XS).max(80.0)
        + if stacked { BTN_H_XS + space::S } else { 0.0 };
    (h, g, stacked)
}

fn issue_row(
    ui: &mut Ui,
    th: &Theme,
    issue: &Issue,
    muted: bool,
    action: &mut Option<AuditAction>,
    viewport: Rect,
) {
    let w = ui.available_width();
    // Below ~560pt the buttons move under the text; beside it
    // they left the description a 79pt column at compact widths.
    // Action column: fixed button widths + XS gap + right inset,
    // identical on every row so right edges line up.
    let buttons_w = if w < 560.0 {
        0.0
    } else if muted {
        96.0 + space::M + space::S
    } else {
        92.0 + space::XS + 104.0 + space::M + space::S
    };
    let (h, g, stacked) = issue_measure(ui, th, issue, muted);
    // Virtualised: off-screen rows keep their exact height as
    // plain space — no paint, no buttons, no Tab stops.
    let top = ui.cursor().min.y;
    if top + h < viewport.top() || top > viewport.bottom() {
        ui.allocate_space(Vec2::new(w, h + space::S));
        return;
    }
    let (r, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    neu::surface(ui.painter(), th, r, RADIUS_CARD, Depth::InsetSm, th.bg);
    // Fixed icon column: tile at the M inset, text column starts
    // one M gap after it on every row.
    let ir = Rect::from_min_size(
        Pos2::new(r.left() + space::M, r.top() + space::M),
        Vec2::splat(BTN_H),
    );
    neu::surface(ui.painter(), th, ir, RADIUS_CTRL, Depth::RaisedXs, th.bg);
    let tone = match issue.severity {
        Severity::High => th.warning,
        Severity::Medium => th.muted,
    };
    icons::paint(
        ui.painter(),
        Rect::from_center_size(ir.center(), Vec2::splat(ICON)),
        issue_icon(issue.kind),
        tone,
        false,
        th.bg,
    );
    let x = ir.right() + space::M;
    // Title + severity share one line that ends before the
    // buttons; a long entry title used to paint under them.
    let line_right = r.right() - buttons_w;
    let sev = crate::ui::widgets::galley(
        ui,
        &format!("  ·  {}", issue.title),
        sans(12.0, Weight::SemiBold),
        tone,
    );
    let sev_w = sev.size().x.min((line_right - x).max(0.0));
    crate::ui::widgets::text_in(
        ui,
        Rect::from_min_max(
            Pos2::new(x, r.top() + space::S),
            Pos2::new((line_right - sev_w).max(x), r.top() + space::S + TEXT_ROW_H),
        ),
        &issue.entry_title,
        sans(14.0, Weight::SemiBold),
        th.text,
    );
    ui.painter()
        .with_clip_rect(Rect::from_min_max(
            Pos2::new(x, r.top()),
            Pos2::new(line_right, r.top() + space::S + TEXT_ROW_H + space::XXS),
        ))
        .galley(Pos2::new(line_right - sev_w, r.top() + space::M), sev, tone);
    ui.painter().galley(
        Pos2::new(x, r.top() + space::S + TEXT_ROW_H + space::XXS),
        g,
        th.muted,
    );
    let mut bx = r.right() - space::M;
    let by = if stacked {
        r.bottom() - space::S - BTN_H_XS / 2.0
    } else {
        r.center().y
    };
    if muted {
        let br = Rect::from_min_max(
            Pos2::new(bx - 96.0, by - BTN_H_XS / 2.0),
            Pos2::new(bx, by + BTN_H_XS / 2.0),
        );
        if Button::new("Stop Ignoring")
            .icon(Icon::BellRing)
            .size(BTN_H_XS, 0.0, RADIUS_CTRL)
            .show_at(ui, th, br, Id::unique(("unmute", &issue.id)))
            .clicked()
        {
            *action = Some(AuditAction::Unmute(issue.entry_id.clone()));
        }
    } else {
        let br = Rect::from_min_max(
            Pos2::new(bx - 104.0, by - BTN_H_XS / 2.0),
            Pos2::new(bx, by + BTN_H_XS / 2.0),
        );
        if Button::new("Fix Now")
            .icon(Icon::ArrowRight)
            .icon_after()
            .size(BTN_H_XS, 0.0, RADIUS_CTRL)
            .show_at(ui, th, br, Id::unique(("fix", &issue.id)))
            .clicked()
        {
            *action = Some(AuditAction::Fix(issue.entry_id.clone()));
        }
        bx -= 104.0 + space::XS;
        let mr = Rect::from_min_max(
            Pos2::new(bx - 92.0, by - BTN_H_XS / 2.0),
            Pos2::new(bx, by + BTN_H_XS / 2.0),
        );
        if Button::new("Ignore")
            .icon(Icon::BellOff)
            .kind(Kind::Ghost)
            .size(BTN_H_XS, 0.0, RADIUS_CTRL)
            .tooltip("Ignore this problem. It won't count toward your score.")
            .show_at(ui, th, mr, Id::unique(("mute", &issue.id)))
            .clicked()
        {
            *action = Some(AuditAction::Mute(issue.entry_id.clone()));
        }
    }
    ui.add_space(space::S);
}

fn empty_state(ui: &mut Ui, th: &Theme, title: &str, body: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(space::XXL);
        let (r, _) = ui.allocate_exact_size(Vec2::splat(FIELD_H + space::S), Sense::hover());
        neu::surface(ui.painter(), th, r, RADIUS_CARD, Depth::Inset, th.bg);
        icons::paint(
            ui.painter(),
            Rect::from_center_size(r.center(), Vec2::splat(crate::ui::layout::ICON_COL)),
            Icon::CircleCheck,
            th.success,
            false,
            th.bg,
        );
        ui.add_space(space::S);
        crate::ui::widgets::text(ui, title, sans(14.0, Weight::SemiBold), th.text);
        ui.add_space(space::XS);
        ui.set_max_width(ui.available_width().min(440.0));
        ui.add(
            egui::Label::new(
                egui::RichText::new(body)
                    .font(sans(12.0, Weight::Regular))
                    .color(th.muted),
            )
            .wrap()
            .halign(egui::Align::Center),
        );
    });
}

fn findings(
    ui: &mut Ui,
    th: &Theme,
    st: &mut AuditState,
    report: &HealthReport,
    action: &mut Option<AuditAction>,
    viewport: Rect,
) {
    ui.horizontal(|ui| {
        let heading = st.filter.map_or("All Problems", IssueKind::heading);
        inline_text(ui, heading, sans(16.0, Weight::SemiBold), th.text);
        if st.filter.is_some() {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if Button::new("Show all problems")
                    .kind(Kind::Link)
                    .size(TEXT_ROW_H, space::XXS, space::XS)
                    .font(sans(12.0, Weight::SemiBold))
                    .show(ui, th)
                    .clicked()
                {
                    st.filter = None;
                }
            });
        }
    });
    ui.add_space(space::M);
    let list: Vec<&Issue> = report
        .issues
        .iter()
        .filter(|i| st.filter.is_none_or(|f| i.kind == f))
        .collect();
    if list.is_empty() {
        if report.total_logins == 0 {
            empty_state(
                ui,
                th,
                "No logins to check yet",
                "Add some logins and AetherVault will check them for weak or reused passwords.",
            );
        } else {
            empty_state(ui, th, "Nothing wrong here", "These passwords look good.");
        }
    }
    for issue in list {
        issue_row(ui, th, issue, false, action, viewport);
    }
}

fn duplicates(ui: &mut Ui, th: &Theme, st: &mut AuditState, report: &HealthReport, viewport: Rect) {
    crate::ui::widgets::text(
        ui,
        "Duplicate Entries",
        sans(16.0, Weight::SemiBold),
        th.text,
    );
    ui.add_space(space::XXS);
    crate::ui::widgets::para(
        ui,
        "More than one entry points to the same site. Merge them to keep your vault tidy.",
        12.0,
        th.muted,
    );
    ui.add_space(space::M);
    if report.duplicates.is_empty() {
        empty_state(
            ui,
            th,
            "No duplicates",
            "Every site appears once in your vault.",
        );
    }
    for g in &report.duplicates {
        let w = ui.available_width();
        let stacked = w < 520.0;
        let row_h = if stacked {
            2.0 * TEXT_ROW_H + BTN_H_S + 2.0 * space::S + space::XS
        } else {
            2.0 * TEXT_ROW_H + space::M
        };
        let top = ui.cursor().min.y;
        if top + row_h < viewport.top() || top > viewport.bottom() {
            ui.allocate_space(Vec2::new(w, row_h + space::S));
            continue;
        }
        let text_right = if stacked {
            w - space::L
        } else {
            w - 198.0 - space::M - space::M
        };
        let (r, _) = ui.allocate_exact_size(
            Vec2::new(
                w,
                if stacked {
                    2.0 * TEXT_ROW_H + BTN_H_S + 2.0 * space::S + space::XS
                } else {
                    2.0 * TEXT_ROW_H + space::M
                },
            ),
            Sense::hover(),
        );
        neu::surface(ui.painter(), th, r, RADIUS_CARD, Depth::InsetSm, th.bg);
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(r.left() + space::L, r.top() + space::XS),
                Pos2::new(r.left() + text_right, r.top() + space::XS + TEXT_ROW_H),
            ),
            &g.label,
            sans(14.0, Weight::SemiBold),
            th.text,
        );
        let names = g
            .members
            .iter()
            .map(|m| m.title.as_str())
            .collect::<Vec<_>>()
            .join(" · ");
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(r.left() + space::L, r.top() + space::XS + TEXT_ROW_H),
                Pos2::new(
                    r.left() + text_right,
                    r.top() + space::XS + 2.0 * TEXT_ROW_H,
                ),
            ),
            &names,
            sans(12.0, Weight::Regular),
            th.muted,
        );
        let br = if stacked {
            Rect::from_min_max(
                Pos2::new(r.left() + space::M, r.bottom() - space::S - BTN_H_S),
                Pos2::new(r.right() - space::M, r.bottom() - space::S),
            )
        } else {
            Rect::from_min_max(
                Pos2::new(r.right() - space::M - 198.0, r.center().y - BTN_H_S / 2.0),
                Pos2::new(r.right() - space::M, r.center().y + BTN_H_S / 2.0),
            )
        };
        if Button::new(&format!("Review & Merge ({})", g.members.len()))
            .icon(Icon::GitMerge)
            .size(BTN_H_S, 0.0, RADIUS_CTRL)
            .show_at(ui, th, br, Id::unique(("merge", &g.label)))
            .clicked()
        {
            let mut sorted = g.members.clone();
            sorted.sort_by(|a, b| {
                b.has_totp
                    .cmp(&a.has_totp)
                    .then(b.updated_at.cmp(&a.updated_at))
            });
            st.merging = Some((
                g.clone(),
                sorted.first().map(|m| m.id.clone()).unwrap_or_default(),
            ));
        }
        ui.add_space(space::S);
    }
}

fn muted(
    ui: &mut Ui,
    th: &Theme,
    report: &HealthReport,
    action: &mut Option<AuditAction>,
    viewport: Rect,
) {
    crate::ui::widgets::text(
        ui,
        "Ignored Problems",
        sans(16.0, Weight::SemiBold),
        th.text,
    );
    ui.add_space(space::XXS);
    crate::ui::widgets::para(ui, "Ignored problems are still checked, but they don't count toward your score. Changing the password brings them back.", 12.0, th.muted);
    ui.add_space(space::M);
    if report.muted_issues.is_empty() {
        empty_state(
            ui,
            th,
            "Nothing ignored",
            "Use Ignore on a problem to set it aside.",
        );
    }
    for issue in &report.muted_issues {
        issue_row(ui, th, issue, true, action, viewport);
    }
}

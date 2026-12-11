//! The health audit: a fixed score header with four filter cards,
//! then Findings / Duplicates / Muted tabs (one list per surface,
//! never one endless page), and the merge dialog.

use eframe::egui::{self, Context, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};

use crate::logic::audit::{DuplicateGroup, HealthReport, Issue, IssueKind, Severity};
use crate::ui::dialogs;
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::{Button, Kind};
use crate::ui::widgets::ring::ring;
use crate::ui::widgets::segmented::{segmented, Seg};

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
    }
}

fn card_frame<R>(ui: &mut Ui, th: &Theme, margin: i8, add: impl FnOnce(&mut Ui) -> R) -> R {
    let bg = ui.painter().add(egui::Shape::Noop);
    let r = egui::Frame::NONE
        .inner_margin(egui::Margin::same(margin))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, r.response.rect, 22.0, Depth::Raised, th.bg),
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
            "Analysing your vault…",
            sans(14.0, Weight::Regular),
            th.muted,
        );
        ui.painter()
            .galley(rect.center() - g.size() / 2.0, g, th.muted);
        return None;
    };
    let mut action = None;
    ui.add_space(4.0);
    card_frame(ui, th, 28, |ui| header(ui, th, st, report));
    ui.add_space(22.0);
    let tabs = [
        format!("Findings ({})", report.issues.len()),
        format!("Duplicates ({})", report.duplicates.len()),
        format!("Muted ({})", report.muted_issues.len()),
    ];
    let segs: Vec<Seg> = tabs
        .iter()
        .map(|t| Seg {
            label: t,
            icon: None,
        })
        .collect();
    if let Some(i) = segmented(ui, th, Id::unique("audit-tabs"), &segs, st.tab, 44.0, false) {
        st.tab = i;
    }
    ui.add_space(18.0);
    let rest = ui.available_rect_before_wrap();
    ui.scope_builder(egui::UiBuilder::new().max_rect(rest), |ui| {
        card_frame(ui, th, 24, |ui| {
            ui.set_min_height(rest.height() - 48.0);
            ScrollArea::vertical()
                .id_salt(("audit-list", st.tab))
                .auto_shrink([false, false])
                .max_height(rest.height() - 48.0)
                .show(ui, |ui| match st.tab {
                    0 => findings(ui, th, st, report, &mut action),
                    1 => duplicates(ui, th, st, report),
                    _ => muted(ui, th, report, &mut action),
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
            crate::ui::widgets::para(ui, "Select which entry to keep as primary. Tags, notes, custom fields, and missing 2FA secrets will be combined; duplicates move to Trash.", 12.0, th.muted);
            ui.add_space(16.0);
            for m in &group.members {
                let selected = *primary == m.id;
                let (r, resp) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 60.0), Sense::click());
                neu::surface(
                    ui.painter(),
                    th,
                    r,
                    14.0,
                    if selected {
                        Depth::InsetSm
                    } else {
                        Depth::RaisedXs
                    },
                    th.bg,
                );
                let dot = Pos2::new(r.left() + 22.0, r.center().y);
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
                        Pos2::new(r.left() + 42.0, r.top() + 10.0),
                        Pos2::new(r.right() - 12.0, r.top() + 30.0),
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
                        Pos2::new(r.left() + 42.0, r.top() + 32.0),
                        Pos2::new(r.right() - 12.0, r.bottom() - 8.0),
                    ),
                    &meta,
                    sans(11.0, Weight::Regular),
                    th.muted,
                );
                if resp.has_focus() {
                    crate::ui::widgets::focus_ring(ui, th, r, 14.0);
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
                ui.add_space(10.0);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::new("Merge Entries")
                        .icon(Icon::GitMerge)
                        .primary()
                        .size(42.0, 20.0, 14.0)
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
                    ui.add_space(10.0);
                    if Button::new("Cancel")
                        .size(42.0, 20.0, 14.0)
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
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(128.0), Sense::hover());
        neu::surface(ui.painter(), th, r, 64.0, Depth::RaisedSm, th.bg);
        let color = if report.score >= 85 {
            th.success
        } else if report.score >= 60 {
            th.warning
        } else {
            th.danger
        };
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
            crate::ui::widgets::galley(ui, "Vault Score", sans(11.0, Weight::Medium), th.muted);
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
        ui.add_space(32.0);
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                let (ir, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                icons::paint(ui.painter(), ir, Icon::HeartPulse, th.accent, false, th.bg);
                ui.add_space(8.0);
                crate::ui::widgets::text(
                    ui,
                    "Password Health Audit",
                    sans(20.0, Weight::SemiBold),
                    th.text,
                );
                if report.total_logins > 0 {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        crate::ui::widgets::text(
                            ui,
                            "2FA protected",
                            sans(12.0, Weight::Regular),
                            th.muted,
                        );
                        ui.add_space(4.0);
                        crate::ui::widgets::text(
                            ui,
                            &format!("{}/{}", report.totp_protected, report.total_logins),
                            mono(12.0, Weight::SemiBold),
                            th.text,
                        );
                        let (ir, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        icons::paint(ui.painter(), ir, Icon::ShieldCheck, th.accent, false, th.bg);
                    });
                }
            });
            ui.add_space(4.0);
            let n = report.total_logins;
            crate::ui::widgets::text(
                ui,
                &format!(
                    "Offline analysis across {n} {} · Sorted by risk priority",
                    if n == 1 { "login" } else { "logins" }
                ),
                sans(12.0, Weight::Regular),
                th.muted,
            );
            ui.add_space(16.0);
            let cards = [
                (IssueKind::Weak, "Weak", th.warning),
                (IssueKind::Reused, "Reused", th.warning),
                (IssueKind::NoTwoFactor, "No 2FA", th.muted),
                (IssueKind::InsecureUrl, "Insecure URL", th.muted),
            ];
            ui.horizontal(|ui| {
                let w = (ui.available_width() - 3.0 * 14.0) / 4.0;
                for (kind, label, tone) in cards {
                    let count = report.count(kind);
                    let active = st.filter == Some(kind);
                    let (r, resp) = ui.allocate_exact_size(Vec2::new(w, 84.0), Sense::click());
                    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                    neu::surface(
                        ui.painter(),
                        th,
                        r,
                        16.0,
                        if active {
                            Depth::InsetSm
                        } else {
                            Depth::RaisedXs
                        },
                        th.bg,
                    );
                    let c = if count > 0 { tone } else { th.success };
                    let g = crate::ui::widgets::galley(
                        ui,
                        &count.to_string(),
                        mono(24.0, Weight::Bold),
                        c,
                    );
                    ui.painter()
                        .galley(Pos2::new(r.left() + 16.0, r.top() + 14.0), g, c);
                    let lg =
                        crate::ui::widgets::galley(ui, label, sans(12.0, Weight::Medium), th.muted);
                    ui.painter().galley(
                        Pos2::new(r.left() + 16.0, r.bottom() - 14.0 - lg.size().y),
                        lg,
                        th.muted,
                    );
                    if resp.has_focus() {
                        crate::ui::widgets::focus_ring(ui, th, r, 16.0);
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
                    ui.add_space(14.0);
                }
            });
        });
    });
}

fn issue_row(
    ui: &mut Ui,
    th: &Theme,
    issue: &Issue,
    muted: bool,
    action: &mut Option<AuditAction>,
) {
    let w = ui.available_width();
    let buttons_w = if muted { 110.0 } else { 220.0 };
    let desc = if issue.username.is_empty() {
        issue.description.clone()
    } else {
        format!("{} · {}", issue.username, issue.description)
    };
    let g = ui.painter().layout(
        desc,
        sans(12.0, Weight::Regular),
        th.muted,
        w - 32.0 - 56.0 - buttons_w,
    );
    let h = (g.size().y + 52.0).max(78.0);
    let (r, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    neu::surface(ui.painter(), th, r, 18.0, Depth::InsetSm, th.bg);
    let ir = Rect::from_min_size(
        Pos2::new(r.left() + 16.0, r.top() + 16.0),
        Vec2::splat(40.0),
    );
    neu::surface(ui.painter(), th, ir, 14.0, Depth::RaisedXs, th.bg);
    let tone = match issue.severity {
        Severity::Critical => th.danger,
        Severity::High => th.warning,
        Severity::Medium => th.muted,
    };
    icons::paint(
        ui.painter(),
        Rect::from_center_size(ir.center(), Vec2::splat(18.0)),
        issue_icon(issue.kind),
        tone,
        false,
        th.bg,
    );
    let x = ir.right() + 16.0;
    let t = crate::ui::widgets::galley(
        ui,
        &issue.entry_title,
        sans(14.0, Weight::SemiBold),
        th.text,
    );
    let tw = t.size().x;
    ui.painter()
        .galley(Pos2::new(x, r.top() + 14.0), t, th.text);
    let sev = crate::ui::widgets::galley(
        ui,
        &format!("  ·  {}", issue.title),
        sans(12.0, Weight::SemiBold),
        tone,
    );
    ui.painter()
        .galley(Pos2::new(x + tw, r.top() + 16.0), sev, tone);
    ui.painter()
        .galley(Pos2::new(x, r.top() + 38.0), g, th.muted);
    let mut bx = r.right() - 14.0;
    if muted {
        let br = Rect::from_min_max(
            Pos2::new(bx - 96.0, r.center().y - 17.0),
            Pos2::new(bx, r.center().y + 17.0),
        );
        if Button::new("Unmute")
            .icon(Icon::BellRing)
            .size(34.0, 0.0, 12.0)
            .show_at(ui, th, br, Id::unique(("unmute", &issue.id)))
            .clicked()
        {
            *action = Some(AuditAction::Unmute(issue.entry_id.clone()));
        }
    } else {
        let br = Rect::from_min_max(
            Pos2::new(bx - 104.0, r.center().y - 17.0),
            Pos2::new(bx, r.center().y + 17.0),
        );
        if Button::new("Fix Now")
            .icon(Icon::ArrowRight)
            .icon_after()
            .size(34.0, 0.0, 12.0)
            .show_at(ui, th, br, Id::unique(("fix", &issue.id)))
            .clicked()
        {
            *action = Some(AuditAction::Fix(issue.entry_id.clone()));
        }
        bx -= 112.0;
        let mr = Rect::from_min_max(
            Pos2::new(bx - 92.0, r.center().y - 17.0),
            Pos2::new(bx, r.center().y + 17.0),
        );
        if Button::new("Mute")
            .icon(Icon::BellOff)
            .kind(Kind::Ghost)
            .size(34.0, 0.0, 12.0)
            .tooltip("Stop counting this entry in the audit score")
            .show_at(ui, th, mr, Id::unique(("mute", &issue.id)))
            .clicked()
        {
            *action = Some(AuditAction::Mute(issue.entry_id.clone()));
        }
    }
    ui.add_space(12.0);
}

fn empty_state(ui: &mut Ui, th: &Theme, title: &str, body: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(30.0);
        let (r, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
        neu::surface(ui.painter(), th, r, 18.0, Depth::Inset, th.bg);
        icons::paint(
            ui.painter(),
            Rect::from_center_size(r.center(), Vec2::splat(24.0)),
            Icon::CircleCheck,
            th.success,
            false,
            th.bg,
        );
        ui.add_space(14.0);
        crate::ui::widgets::text(ui, title, sans(14.0, Weight::SemiBold), th.text);
        ui.add_space(6.0);
        crate::ui::widgets::text(ui, body, sans(12.0, Weight::Regular), th.muted);
    });
}

fn findings(
    ui: &mut Ui,
    th: &Theme,
    st: &mut AuditState,
    report: &HealthReport,
    action: &mut Option<AuditAction>,
) {
    ui.horizontal(|ui| {
        let heading = st
            .filter
            .map_or("All Security Findings", IssueKind::heading);
        crate::ui::widgets::text(ui, heading, sans(16.0, Weight::SemiBold), th.text);
        if st.filter.is_some() {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if Button::new("Show all findings")
                    .kind(Kind::Link)
                    .size(22.0, 4.0, 6.0)
                    .font(sans(12.0, Weight::SemiBold))
                    .show(ui, th)
                    .clicked()
                {
                    st.filter = None;
                }
            });
        }
    });
    ui.add_space(16.0);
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
                "No logins to audit yet",
                "Add login entries to check for weak or reused passwords.",
            );
        } else {
            empty_state(
                ui,
                th,
                "No issues found in this category",
                "Your credentials look clean and resilient.",
            );
        }
    }
    for issue in list {
        issue_row(ui, th, issue, false, action);
    }
}

fn duplicates(ui: &mut Ui, th: &Theme, st: &mut AuditState, report: &HealthReport) {
    crate::ui::widgets::text(
        ui,
        "Duplicate Sites Detected",
        sans(16.0, Weight::SemiBold),
        th.text,
    );
    ui.add_space(4.0);
    crate::ui::widgets::text(
        ui,
        "Multiple entries point to the same site. Merge them to keep your vault tidy.",
        sans(12.0, Weight::Regular),
        th.muted,
    );
    ui.add_space(16.0);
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
        let (r, _) = ui.allocate_exact_size(Vec2::new(w, 66.0), Sense::hover());
        neu::surface(ui.painter(), th, r, 18.0, Depth::InsetSm, th.bg);
        crate::ui::widgets::text_in(
            ui,
            Rect::from_min_max(
                Pos2::new(r.left() + 20.0, r.top() + 10.0),
                Pos2::new(r.right() - 230.0, r.top() + 34.0),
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
                Pos2::new(r.left() + 20.0, r.top() + 34.0),
                Pos2::new(r.right() - 230.0, r.bottom() - 8.0),
            ),
            &names,
            sans(12.0, Weight::Regular),
            th.muted,
        );
        let br = Rect::from_min_max(
            Pos2::new(r.right() - 214.0, r.center().y - 18.0),
            Pos2::new(r.right() - 16.0, r.center().y + 18.0),
        );
        if Button::new(&format!("Review & Merge ({})", g.members.len()))
            .icon(Icon::GitMerge)
            .size(36.0, 0.0, 12.0)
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
        ui.add_space(12.0);
    }
}

fn muted(ui: &mut Ui, th: &Theme, report: &HealthReport, action: &mut Option<AuditAction>) {
    crate::ui::widgets::text(ui, "Muted Findings", sans(16.0, Weight::SemiBold), th.text);
    ui.add_space(4.0);
    crate::ui::widgets::text(ui, "Muted entries are still audited but don't count toward the score. A password change unmutes them.", sans(12.0, Weight::Regular), th.muted);
    ui.add_space(16.0);
    if report.muted_issues.is_empty() {
        empty_state(
            ui,
            th,
            "Nothing muted",
            "Use Mute on a finding to set it aside.",
        );
    }
    for issue in &report.muted_issues {
        issue_row(ui, th, issue, true, action);
    }
}

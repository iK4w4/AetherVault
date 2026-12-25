//! Toasts (bottom-right, 7.5 s, sticky for save failures, optional
//! Undo) and the clipboard pill (what was copied and the countdown
//! to its auto-clear, with Clear).

use std::time::{Duration, Instant};

use eframe::egui::{self, Area, Context, Id, Order, Pos2, Role, Sense, Vec2};

use super::fonts::{mono, sans, Weight};
use super::icons::{self, Icon};
use super::layout::{self, space};
use super::neu::{self, Depth};
use super::style::Theme;
use super::widgets::button::{Button, Kind};
use super::widgets::name_widget;

/// What a toast's action button does; handled by the vault screen.
#[derive(Debug, Clone, PartialEq)]
pub enum ToastAction {
    UndoTrash(String),
    UndoEdit(String),
    Relock,
}

pub struct Toast {
    pub message: String,
    pub action: Option<(String, ToastAction)>,
    until: Option<Instant>,
}

pub struct Pill {
    pub label: String,
    total: u64,
    started: Instant,
}

/// Inset from the window's right/bottom edges: the same L the
/// vault panes sit inside, so toast/pill edges line up with the
/// pane edges above them.
const EDGE: f32 = space::M;
/// Clipboard pill height: small button plus XS above and below.
const PILL_H: f32 = layout::BTN_H_XS + 2.0 * space::XS;
const PILL_W: f32 = 336.0;
const TOAST_W: f32 = 384.0;

/// What a screen reader hears for a toast: the message plus, when
/// one exists, the action button's label, so the Undo/Relock choice
/// is announced with the news instead of staying silent.
pub fn accessible_text(message: &str, action: Option<&str>) -> String {
    match action {
        Some(label) => format!("Notification: {message} Action available: {label}."),
        None => format!("Notification: {message}"),
    }
}

/// What a screen reader hears for the clipboard pill: what was
/// copied. The countdown is deliberately not in the name — it
/// ticks every second and would re-announce constantly.
pub fn pill_accessible_text(label: &str) -> String {
    format!("Clipboard: {label} copied.")
}

#[derive(Default)]
pub struct Notices {
    pub toast: Option<Toast>,
    pub pill: Option<Pill>,
    /// Remaining life of an ordinary toast suppressed under a
    /// modal, restored when the modal closes so it is reshown
    /// for its full remaining time instead of expiring unseen.
    suppressed_remaining: Option<Duration>,
}

impl Notices {
    fn sticky_up(&self) -> bool {
        self.toast.as_ref().is_some_and(|t| t.until.is_none())
    }

    pub fn toast(&mut self, message: impl Into<String>) {
        self.suppressed_remaining = None;
        // A sticky toast (a failed save) stays until dismissed;
        // an ordinary toast must not replace it.
        if self.sticky_up() {
            return;
        }
        self.toast = Some(Toast {
            message: message.into(),
            action: None,
            until: Some(Instant::now() + Duration::from_millis(7500)),
        });
    }

    pub fn toast_action(&mut self, message: impl Into<String>, label: &str, action: ToastAction) {
        self.suppressed_remaining = None;
        if self.sticky_up() {
            return;
        }
        self.toast = Some(Toast {
            message: message.into(),
            action: Some((label.to_string(), action)),
            until: Some(Instant::now() + Duration::from_millis(7500)),
        });
    }

    /// Stays until dismissed (a failed save must still be on screen
    /// whenever the user next looks).
    pub fn sticky(&mut self, message: impl Into<String>, action: Option<(&str, ToastAction)>) {
        self.suppressed_remaining = None;
        self.toast = Some(Toast {
            message: message.into(),
            action: action.map(|(l, a)| (l.to_string(), a)),
            until: None,
        });
    }

    pub fn copied(&mut self, label: &str, total_secs: u64) {
        self.pill = Some(Pill {
            label: label.to_string(),
            total: total_secs,
            started: Instant::now(),
        });
    }

    pub fn clear_pill(&mut self) {
        self.pill = None;
    }

    /// Locking clears every notice: a toast (Undo, a save
    /// failure with its Lock action) belongs to the unlocked
    /// session and must not greet the lock screen.
    pub fn clear_all(&mut self) {
        self.toast = None;
        self.pill = None;
        self.suppressed_remaining = None;
    }

    /// Paint both; returns a clicked toast action and whether the
    /// pill's Clear was pressed.
    pub fn show(&mut self, ctx: &Context, th: &Theme) -> (Option<ToastAction>, bool) {
        let now = Instant::now();
        // A modal owns the bottom-right corner while it is open:
        // the pill and ordinary toasts would paint and click over
        // its footer. A sticky failure toast stays visible.
        // Painted after the vault (see app.rs), so the sticky
        // toast really is on top and the modal check sees this
        // frame's modal, not last frame's.
        let modal_open = ctx.memory(|m| m.top_modal_layer().is_some());
        // An ordinary toast under a modal is suppressed and
        // reshown with its remaining time, never expired unseen.
        if modal_open {
            if self.suppressed_remaining.is_none() {
                if let Some(until) = self.toast.as_ref().and_then(|t| t.until) {
                    self.suppressed_remaining = Some(until.saturating_duration_since(now));
                }
            }
        } else if let Some(remaining) = self.suppressed_remaining.take() {
            if let Some(t) = &mut self.toast {
                if t.until.is_some() {
                    t.until = Some(now + remaining);
                }
            }
        }
        if !modal_open
            && self
                .toast
                .as_ref()
                .is_some_and(|t| t.until.is_some_and(|u| now >= u))
        {
            self.toast = None;
        }
        let mut cleared = false;
        let mut action = None;
        let screen = ctx.content_rect();
        let mut bottom = screen.bottom() - EDGE;
        if let Some(p) = &self.pill {
            if modal_open {
                // Keep the countdown state; just do not paint or
                // take clicks over the modal this frame.
            } else {
                let left = p
                    .total
                    .saturating_sub(now.duration_since(p.started).as_secs());
                if left == 0 {
                    self.pill = None;
                } else {
                    let label = p.label.clone();
                    let pill_w = PILL_W.min((screen.width() - 2.0 * EDGE).max(200.0));
                    let resp = Area::new(Id::unique("clip-pill"))
                        .order(Order::Foreground)
                        .fixed_pos(Pos2::new(screen.right() - EDGE - pill_w, bottom - PILL_H))
                        .show(ctx, |ui| {
                            let (rect, pill_resp) = ui.allocate_exact_size(
                                Vec2::new(pill_w, PILL_H),
                                // Focusable only when a screen reader
                                // is on, like the 2FA card and the
                                // strength meter: otherwise the pill
                                // stays out of the tab order.
                                if ui.memory(|mem| mem.options.screen_reader) {
                                    Sense::focusable_noninteractive()
                                } else {
                                    Sense::hover()
                                },
                            );
                            // The pill text is painter-only galleys,
                            // so without this a screen reader never
                            // hears what was copied.
                            name_widget(
                                &pill_resp,
                                Role::Label,
                                true,
                                &pill_accessible_text(&label),
                            );
                            neu::surface(
                                ui.painter(),
                                th,
                                rect,
                                layout::RADIUS_CTRL,
                                Depth::Raised,
                                th.bg,
                            );
                            // Fixed icon column: M pad, ICON_COL, XS,
                            // then text — the same column rhythm as
                            // menu/nav rows.
                            let icon_col = egui::Rect::from_min_size(
                                Pos2::new(rect.left() + space::M, rect.top()),
                                Vec2::new(layout::ICON_COL, rect.height()),
                            );
                            icons::paint(
                                ui.painter(),
                                egui::Rect::from_center_size(
                                    icon_col.center(),
                                    Vec2::splat(layout::ICON),
                                ),
                                Icon::ClipboardCheck,
                                th.accent,
                                false,
                                th.bg,
                            );
                            let text_x = icon_col.right() + space::XS;
                            // Clear button measured from its label,
                            // S inset from the right edge, BTN_H_XS.
                            let clear_w = super::widgets::galley(
                                ui,
                                "Clear",
                                sans(11.0, Weight::SemiBold),
                                th.text,
                            )
                            .size()
                            .x + 2.0 * space::S
                                + 4.0;
                            let br = egui::Rect::from_min_size(
                                Pos2::new(
                                    rect.right() - space::S - clear_w,
                                    rect.center().y - layout::BTN_H_XS / 2.0,
                                ),
                                Vec2::new(clear_w, layout::BTN_H_XS),
                            );
                            let text = format!("{label} copied · Clears in ");
                            let g = super::widgets::galley(
                                ui,
                                &text,
                                sans(12.0, Weight::Medium),
                                th.text,
                            );
                            // Elide with "…" before the countdown
                            // and Clear button; the full label is
                            // the pill's tooltip.
                            let count_w = super::widgets::galley(
                                ui,
                                &format!("{left}s"),
                                mono(12.0, Weight::SemiBold),
                                th.text,
                            )
                            .size()
                            .x;
                            let room = (br.left() - space::XS - text_x - count_w).max(0.0);
                            let (g, elided) = if g.size().x > room {
                                let mut job = egui::text::LayoutJob::default();
                                job.wrap.max_width = room;
                                job.wrap.max_rows = 1;
                                job.wrap.break_anywhere = true;
                                job.append(
                                    &text,
                                    0.0,
                                    egui::TextFormat {
                                        font_id: sans(12.0, Weight::Medium),
                                        color: th.text,
                                        ..Default::default()
                                    },
                                );
                                (ui.painter().layout_job(job), true)
                            } else {
                                (g, false)
                            };
                            if elided {
                                super::widgets::tooltip::show(
                                    ui,
                                    th,
                                    &pill_resp,
                                    &format!("{label} copied"),
                                    false,
                                );
                            }
                            let gw = g.size().x;
                            let ty = rect.center().y - g.size().y / 2.0;
                            // Label + countdown clip before the Clear
                            // button; a long entry title used to paint
                            // straight under it. Both galleys share
                            // the same baseline (ty).
                            let clip = egui::Rect::from_min_max(
                                Pos2::new(text_x, rect.top()),
                                Pos2::new(br.left() - space::XS, rect.bottom()),
                            );
                            ui.painter().with_clip_rect(clip).galley(
                                Pos2::new(text_x, ty),
                                g,
                                th.text,
                            );
                            let n = super::widgets::galley(
                                ui,
                                &format!("{left}s"),
                                mono(12.0, Weight::SemiBold),
                                th.text,
                            );
                            ui.painter().with_clip_rect(clip).galley(
                                Pos2::new(text_x + gw, ty),
                                n,
                                th.text,
                            );
                            Button::new("Clear")
                                .size(layout::BTN_H_XS, space::S, layout::RADIUS_S)
                                .font(sans(11.0, Weight::SemiBold))
                                .show_at(ui, th, br, Id::unique("pill-clear"))
                                .clicked()
                        });
                    cleared = resp.inner;
                    bottom -= PILL_H + space::S;
                    ctx.request_repaint_after(Duration::from_millis(250));
                }
            }
        }
        if let Some(t) = &self.toast {
            if modal_open && t.until.is_some() {
                return (action, cleared);
            }
            let width = TOAST_W.min((screen.width() - 2.0 * EDGE).max(200.0));
            let msg = t.message.clone();
            let act = t.action.clone();
            let resp = Area::new(Id::unique("toast"))
                .order(Order::Foreground)
                .pivot(egui::Align2::LEFT_BOTTOM)
                .fixed_pos(Pos2::new(screen.right() - EDGE - width, bottom))
                .show(ctx, |ui| {
                    // Right-hand controls measured first so the
                    // text column ends exactly XS before them:
                    // [M pad][text][XS][action?][XS][close][S inset]
                    let close_w = layout::ICON_BTN;
                    let act_w = act.as_ref().map(|(label, _)| {
                        super::widgets::galley(ui, label, sans(12.0, Weight::SemiBold), th.text)
                            .size()
                            .x
                            + 2.0 * space::S
                            + 4.0
                    });
                    let controls_w = close_w + act_w.map_or(0.0, |w| w + space::XS) + space::S;
                    let text_w = (width - space::M - space::XS - controls_w).max(60.0);
                    let g = ui.painter().layout(
                        msg.clone(),
                        sans(13.0, Weight::Medium),
                        th.text,
                        text_w,
                    );
                    let h = (g.size().y + 2.0 * space::S).max(PILL_H);
                    let (rect, toast_resp) = ui.allocate_exact_size(
                        Vec2::new(width, h),
                        // Focusable only when a screen reader is on,
                        // like the 2FA card and the strength meter:
                        // otherwise the toast stays out of the tab
                        // order, as before.
                        if ui.memory(|mem| mem.options.screen_reader) {
                            Sense::focusable_noninteractive()
                        } else {
                            Sense::hover()
                        },
                    );
                    // The toast text is a painter-only galley, so
                    // without this a screen reader never hears a
                    // save, a copy, or a save failure.
                    name_widget(
                        &toast_resp,
                        Role::Label,
                        true,
                        &accessible_text(&msg, act.as_ref().map(|(label, _)| label.as_str())),
                    );
                    neu::surface(
                        ui.painter(),
                        th,
                        rect,
                        layout::RADIUS_CTRL,
                        Depth::Raised,
                        th.bg,
                    );
                    ui.painter().galley(
                        Pos2::new(rect.left() + space::M, rect.center().y - g.size().y / 2.0),
                        g,
                        th.text,
                    );
                    let mut clicked = None;
                    let close = egui::Rect::from_min_size(
                        Pos2::new(
                            rect.right() - space::S - close_w,
                            rect.center().y - close_w / 2.0,
                        ),
                        Vec2::splat(close_w),
                    );
                    if Button::icon_only(Icon::X, close_w)
                        .kind(Kind::Ghost)
                        .icon_size(layout::ICON_S)
                        .show_at(ui, th, close, Id::unique("toast-x"))
                        .clicked()
                    {
                        clicked = Some(None);
                    }
                    if let (Some((label, a)), Some(act_w)) = (act, act_w) {
                        let br = egui::Rect::from_min_size(
                            Pos2::new(
                                close.left() - space::XS - act_w,
                                rect.center().y - layout::BTN_H_XS / 2.0,
                            ),
                            Vec2::new(act_w, layout::BTN_H_XS),
                        );
                        if Button::new(&label)
                            .size(layout::BTN_H_XS, space::S, layout::RADIUS_S)
                            .font(sans(12.0, Weight::SemiBold))
                            .color(th.accent)
                            .show_at(ui, th, br, Id::unique("toast-act"))
                            .clicked()
                        {
                            clicked = Some(Some(a));
                        }
                    }
                    clicked
                });
            match resp.inner {
                Some(Some(a)) => {
                    action = Some(a);
                    self.toast = None;
                }
                Some(None) => self.toast = None,
                None => {}
            }
            if let Some(u) = self.toast.as_ref().and_then(|t| t.until) {
                ctx.request_repaint_after(u.saturating_duration_since(now));
            }
        }
        (action, cleared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessible_text_names_message_and_action() {
        assert_eq!(
            accessible_text("Vault saved.", None),
            "Notification: Vault saved."
        );
        assert_eq!(
            accessible_text("Entry moved to Trash.", Some("Undo")),
            "Notification: Entry moved to Trash. Action available: Undo."
        );
        assert_eq!(
            accessible_text("Save failed.", Some("Lock")),
            "Notification: Save failed. Action available: Lock."
        );
    }

    #[test]
    fn pill_accessible_text_names_what_was_copied() {
        assert_eq!(
            pill_accessible_text("Password"),
            "Clipboard: Password copied."
        );
        // No countdown in the name: it ticks every second and
        // would re-announce constantly.
        let text = pill_accessible_text("Password");
        assert!(!text.contains("Clears in"));
        assert!(!text.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn sticky_toast_is_not_overwritten_by_a_plain_one() {
        let mut n = Notices::default();
        n.sticky("save failed", Some(("Lock", ToastAction::Relock)));
        n.toast("copied");
        n.toast_action("moved", "Undo", ToastAction::UndoTrash("x".into()));
        assert_eq!(n.toast.as_ref().unwrap().message, "save failed");
        // A newer sticky may replace it.
        n.sticky("still failing", None);
        assert_eq!(n.toast.as_ref().unwrap().message, "still failing");
    }

    #[test]
    fn clear_all_drops_toast_and_pill_for_lock() {
        let mut n = Notices::default();
        n.sticky("save failed", Some(("Lock", ToastAction::Relock)));
        n.copied("Password", 20);
        n.clear_all();
        assert!(n.toast.is_none());
        assert!(n.pill.is_none());
    }

    #[test]
    fn plain_toast_replaces_plain_toast() {
        let mut n = Notices::default();
        n.toast("one");
        n.toast("two");
        assert_eq!(n.toast.as_ref().unwrap().message, "two");
    }
}

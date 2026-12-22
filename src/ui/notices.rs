//! Toasts (bottom-right, 7.5 s, sticky for save failures, optional
//! Undo) and the clipboard pill (what was copied and the countdown
//! to its auto-clear, with Clear).

use std::time::{Duration, Instant};

use eframe::egui::{self, Area, Context, Id, Order, Pos2, Sense, Vec2};

use super::fonts::{mono, sans, Weight};
use super::icons::{self, Icon};
use super::layout::{self, space};
use super::neu::{self, Depth};
use super::style::Theme;
use super::widgets::button::{Button, Kind};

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

#[derive(Default)]
pub struct Notices {
    pub toast: Option<Toast>,
    pub pill: Option<Pill>,
}

impl Notices {
    fn sticky_up(&self) -> bool {
        self.toast.as_ref().is_some_and(|t| t.until.is_none())
    }

    pub fn toast(&mut self, message: impl Into<String>) {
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

    /// Paint both; returns a clicked toast action and whether the
    /// pill's Clear was pressed.
    pub fn show(&mut self, ctx: &Context, th: &Theme) -> (Option<ToastAction>, bool) {
        let now = Instant::now();
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.until.is_some_and(|u| now >= u))
        {
            self.toast = None;
        }
        let mut cleared = false;
        let mut action = None;
        // A modal owns the bottom-right corner while it is open:
        // the pill and ordinary toasts would paint and click over
        // its footer. A sticky failure toast stays visible.
        let modal_open = ctx.memory(|m| m.top_modal_layer().is_some());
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
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::new(pill_w, PILL_H), Sense::hover());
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
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, h), Sense::hover());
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
    fn plain_toast_replaces_plain_toast() {
        let mut n = Notices::default();
        n.toast("one");
        n.toast("two");
        assert_eq!(n.toast.as_ref().unwrap().message, "two");
    }
}

//! Toasts (bottom-right, 7.5 s, sticky for save failures, optional
//! Undo) and the clipboard pill (what was copied and the countdown
//! to its auto-clear, with Clear).

use std::time::{Duration, Instant};

use eframe::egui::{self, Area, Context, Id, Order, Pos2, Sense, Vec2};

use super::fonts::{mono, sans, Weight};
use super::icons::{self, Icon};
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

#[derive(Default)]
pub struct Notices {
    pub toast: Option<Toast>,
    pub pill: Option<Pill>,
}

impl Notices {
    pub fn toast(&mut self, message: impl Into<String>) {
        self.toast = Some(Toast {
            message: message.into(),
            action: None,
            until: Some(Instant::now() + Duration::from_millis(7500)),
        });
    }

    pub fn toast_action(&mut self, message: impl Into<String>, label: &str, action: ToastAction) {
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
        let screen = ctx.content_rect();
        let mut bottom = screen.bottom() - 24.0;
        if let Some(p) = &self.pill {
            let left = p
                .total
                .saturating_sub(now.duration_since(p.started).as_secs());
            if left == 0 {
                self.pill = None;
            } else {
                let label = p.label.clone();
                let resp = Area::new(Id::unique("clip-pill"))
                    .order(Order::Foreground)
                    .fixed_pos(Pos2::new(screen.right() - 24.0 - 330.0, bottom - 48.0))
                    .show(ctx, |ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(330.0, 48.0), Sense::hover());
                        neu::surface(ui.painter(), th, rect, 16.0, Depth::Raised, th.bg);
                        icons::paint(
                            ui.painter(),
                            egui::Rect::from_center_size(
                                Pos2::new(rect.left() + 24.0, rect.center().y),
                                Vec2::splat(16.0),
                            ),
                            Icon::ClipboardCheck,
                            th.accent,
                            false,
                            th.bg,
                        );
                        let text = format!("{label} copied · Clearing in ");
                        let g =
                            super::widgets::galley(ui, &text, sans(12.0, Weight::Medium), th.text);
                        let gw = g.size().x;
                        let ty = rect.center().y - g.size().y / 2.0;
                        ui.painter()
                            .galley(Pos2::new(rect.left() + 42.0, ty), g, th.text);
                        let n = super::widgets::galley(
                            ui,
                            &format!("{left}s"),
                            mono(12.0, Weight::SemiBold),
                            th.text,
                        );
                        ui.painter()
                            .galley(Pos2::new(rect.left() + 42.0 + gw, ty), n, th.text);
                        let br = egui::Rect::from_center_size(
                            Pos2::new(rect.right() - 36.0, rect.center().y),
                            Vec2::new(52.0, 28.0),
                        );
                        Button::new("Clear")
                            .size(28.0, 10.0, 10.0)
                            .font(sans(11.0, Weight::SemiBold))
                            .show_at(ui, th, br, Id::unique("pill-clear"))
                            .clicked()
                    });
                cleared = resp.inner;
                bottom -= 60.0;
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
        if let Some(t) = &self.toast {
            let width = 380.0f32.min(screen.width() - 48.0);
            let msg = t.message.clone();
            let act = t.action.clone();
            let resp = Area::new(Id::unique("toast"))
                .order(Order::Foreground)
                .pivot(egui::Align2::LEFT_BOTTOM)
                .fixed_pos(Pos2::new(screen.right() - 24.0 - width, bottom))
                .show(ctx, |ui| {
                    let text_w = width - 32.0 - if act.is_some() { 80.0 } else { 0.0 } - 28.0;
                    let g = ui.painter().layout(
                        msg.clone(),
                        sans(13.0, Weight::Medium),
                        th.text,
                        text_w,
                    );
                    let h = (g.size().y + 28.0).max(52.0);
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, h), Sense::hover());
                    neu::surface(ui.painter(), th, rect, 16.0, Depth::Raised, th.bg);
                    ui.painter().galley(
                        Pos2::new(rect.left() + 18.0, rect.center().y - g.size().y / 2.0),
                        g,
                        th.text,
                    );
                    let mut clicked = None;
                    let close = egui::Rect::from_center_size(
                        Pos2::new(rect.right() - 20.0, rect.center().y),
                        Vec2::splat(24.0),
                    );
                    if Button::icon_only(Icon::X, 24.0)
                        .kind(Kind::Ghost)
                        .icon_size(14.0)
                        .show_at(ui, th, close, Id::unique("toast-x"))
                        .clicked()
                    {
                        clicked = Some(None);
                    }
                    if let Some((label, a)) = act {
                        let br = egui::Rect::from_center_size(
                            Pos2::new(rect.right() - 74.0, rect.center().y),
                            Vec2::new(68.0, 30.0),
                        );
                        if Button::new(&label)
                            .size(30.0, 10.0, 10.0)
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

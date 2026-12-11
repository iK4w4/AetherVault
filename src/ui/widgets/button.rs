//! Buttons: neumorphic (`neu-btn`), primary accent (`neu-btn-primary`),
//! danger, ghost (bare text) and link styles; text, icon, or both.

use eframe::egui::{self, Color32, CursorIcon, FontId, Pos2, Rect, Response, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::icons::{self, Icon};
use super::super::neu::{self, Depth};
use super::super::style::Theme;
use super::tooltip;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Neu,
    Primary,
    /// Solid danger fill (destructive confirm).
    Danger,
    /// No surface; muted text that brightens on hover.
    Ghost,
    /// No surface; accent text.
    Link,
}

pub struct Button<'a> {
    label: &'a str,
    icon: Option<Icon>,
    icon_fill: bool,
    kind: Kind,
    height: f32,
    pad_x: f32,
    radius: f32,
    font: FontId,
    icon_size: f32,
    text_color: Option<Color32>,
    icon_color: Option<Color32>,
    width: Option<f32>,
    enabled: bool,
    pressed: bool,
    tooltip: Option<&'a str>,
    trailing_icon: bool,
}

impl<'a> Button<'a> {
    pub fn new(label: &'a str) -> Self {
        Self {
            label,
            icon: None,
            icon_fill: false,
            kind: Kind::Neu,
            height: 40.0,
            pad_x: 16.0,
            radius: 14.0,
            font: sans(12.0, Weight::SemiBold),
            icon_size: 14.0,
            text_color: None,
            icon_color: None,
            width: None,
            enabled: true,
            pressed: false,
            tooltip: None,
            trailing_icon: false,
        }
    }

    /// Square icon-only button.
    pub fn icon_only(icon: Icon, size: f32) -> Self {
        let mut b = Self::new("");
        b.icon = Some(icon);
        b.height = size;
        b.width = Some(size);
        b.pad_x = 0.0;
        b.icon_size = (size * 0.4).clamp(14.0, 20.0);
        b
    }

    pub fn icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }
    pub fn icon_after(mut self) -> Self {
        self.trailing_icon = true;
        self
    }
    pub fn icon_filled(mut self, fill: bool) -> Self {
        self.icon_fill = fill;
        self
    }
    pub fn icon_size(mut self, s: f32) -> Self {
        self.icon_size = s;
        self
    }
    pub fn kind(mut self, k: Kind) -> Self {
        self.kind = k;
        self
    }
    pub fn primary(self) -> Self {
        self.kind(Kind::Primary)
    }
    pub fn size(mut self, height: f32, pad_x: f32, radius: f32) -> Self {
        self.height = height;
        self.pad_x = pad_x;
        self.radius = radius;
        self
    }
    pub fn font(mut self, f: FontId) -> Self {
        self.font = f;
        self
    }
    pub fn color(mut self, c: Color32) -> Self {
        self.text_color = Some(c);
        self
    }
    pub fn icon_color(mut self, c: Color32) -> Self {
        self.icon_color = Some(c);
        self
    }
    pub fn width(mut self, w: f32) -> Self {
        self.width = Some(w);
        self
    }
    pub fn enabled(mut self, e: bool) -> Self {
        self.enabled = e;
        self
    }
    pub fn pressed(mut self, p: bool) -> Self {
        self.pressed = p;
        self
    }
    pub fn tooltip(mut self, t: &'a str) -> Self {
        self.tooltip = Some(t);
        self
    }

    fn content_width(&self, ui: &Ui) -> f32 {
        let text_w = if self.label.is_empty() {
            0.0
        } else {
            super::galley(ui, self.label, self.font.clone(), Color32::WHITE)
                .size()
                .x
        };
        let icon_w = if self.icon.is_some() {
            self.icon_size
        } else {
            0.0
        };
        let gap = if text_w > 0.0 && icon_w > 0.0 {
            6.0
        } else {
            0.0
        };
        text_w + icon_w + gap
    }

    fn accessible_name(&self) -> String {
        if !self.label.is_empty() {
            self.label.to_string()
        } else if let Some(t) = self.tooltip {
            t.to_string()
        } else if let Some(icon) = self.icon {
            format!("{icon:?}")
        } else {
            "Button".to_string()
        }
    }

    pub fn show(self, ui: &mut Ui, th: &Theme) -> Response {
        let w = self
            .width
            .unwrap_or_else(|| self.content_width(ui) + 2.0 * self.pad_x);
        let (rect, resp) = ui.allocate_exact_size(
            Vec2::new(w, self.height),
            if self.enabled {
                Sense::click()
            } else {
                Sense::hover()
            },
        );
        super::name_widget(&resp, egui::Role::Button, self.enabled, &self.accessible_name());
        self.paint(ui, th, rect, &resp);
        let resp = if self.enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        };
        if let Some(t) = self.tooltip {
            tooltip::show(ui, th, &resp, t, false);
        }
        resp
    }

    /// Paint into a rect the caller already laid out.
    pub fn show_at(self, ui: &mut Ui, th: &Theme, rect: Rect, id: egui::Id) -> Response {
        let resp = ui.interact(
            rect,
            id,
            if self.enabled {
                Sense::click()
            } else {
                Sense::hover()
            },
        );
        super::name_widget(&resp, egui::Role::Button, self.enabled, &self.accessible_name());
        self.paint(ui, th, rect, &resp);
        let resp = if self.enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        };
        if let Some(t) = self.tooltip {
            tooltip::show(ui, th, &resp, t, false);
        }
        resp
    }

    fn paint(&self, ui: &Ui, th: &Theme, rect: Rect, resp: &Response) {
        let hovered = self.enabled && resp.hovered();
        let down = self.enabled && (resp.is_pointer_button_down_on() || self.pressed);
        let lift =
            if hovered && !down && matches!(self.kind, Kind::Neu | Kind::Primary | Kind::Danger) {
                -1.0
            } else {
                0.0
            };
        let rect = rect.translate(Vec2::new(0.0, lift));
        let painter = ui.painter().clone();
        let mut painter = painter;
        if !self.enabled {
            painter.multiply_opacity(0.48);
        }
        let glow = match self.kind {
            Kind::Primary => Some(th.accent),
            Kind::Danger => Some(th.danger),
            _ => None,
        };
        if !down && matches!(self.kind, Kind::Neu | Kind::Primary | Kind::Danger) {
            painter.add(neu::button_depth(th, rect, self.radius, glow, hovered));
        }
        let (fg, icon_fg) = match self.kind {
            Kind::Neu => {
                neu::surface(
                    &painter,
                    th,
                    rect,
                    self.radius,
                    if down {
                        Depth::InsetSm
                    } else {
                        Depth::RaisedSm
                    },
                    th.bg,
                );
                (
                    self.text_color.unwrap_or(th.text),
                    self.icon_color.or(self.text_color).unwrap_or(th.text),
                )
            }
            Kind::Primary => {
                let fill = if hovered { th.accent_hover } else { th.accent };
                neu::primary(&painter, th, rect, self.radius, fill, down);
                (th.on_accent, th.on_accent)
            }
            Kind::Danger => {
                neu::surface(&painter, th, rect, self.radius, Depth::RaisedSm, th.danger);
                (th.on_danger, th.on_danger)
            }
            Kind::Ghost => {
                let c = if hovered {
                    th.text
                } else {
                    self.text_color.unwrap_or(th.muted)
                };
                (c, self.icon_color.unwrap_or(c))
            }
            Kind::Link => {
                let c = self.text_color.unwrap_or(th.accent);
                (c, self.icon_color.unwrap_or(c))
            }
        };
        let content = self.content_width(ui);
        let mut x = rect.center().x - content / 2.0;
        let cy = rect.center().y;
        let draw_icon = |x: &mut f32| {
            if let Some(icon) = self.icon {
                let r = Rect::from_center_size(
                    Pos2::new(*x + self.icon_size / 2.0, cy),
                    Vec2::splat(self.icon_size),
                );
                icons::paint(&painter, r, icon, icon_fg, self.icon_fill, th.bg);
                *x += self.icon_size + 6.0;
            }
        };
        if !self.trailing_icon {
            draw_icon(&mut x);
        }
        if !self.label.is_empty() {
            let g = super::galley(ui, self.label, self.font.clone(), fg);
            let w = g.size().x;
            painter.galley(Pos2::new(x, cy - g.size().y / 2.0), g, fg);
            x += w + 6.0;
        }
        if self.trailing_icon {
            draw_icon(&mut x);
        }
        if resp.has_focus() && self.enabled {
            painter.rect_stroke(
                rect.expand(3.0),
                self.radius + 3.0,
                egui::Stroke::new(2.0, th.accent),
                egui::StrokeKind::Outside,
            );
        }
    }
}

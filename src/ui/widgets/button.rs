//! Buttons: neumorphic (`neu-btn`), primary accent (`neu-btn-primary`),
//! danger, ghost (bare text) and link styles; text, icon, or both.

use eframe::egui::{self, Color32, CursorIcon, FontId, Pos2, Rect, Response, Sense, Ui, Vec2};

use super::super::fonts::{sans, Weight};
use super::super::icons::{self, Icon};
use super::super::layout::{
    space, BTN_H, FIELD_PAD_X, ICON, ICON_BTN, ICON_BTN_GLYPH, ICON_BTN_L, ICON_S, RADIUS_CTRL,
};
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
    focusable: bool,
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
            height: BTN_H,
            pad_x: FIELD_PAD_X,
            radius: RADIUS_CTRL,
            font: sans(12.0, Weight::SemiBold),
            icon_size: ICON_BTN_GLYPH,
            text_color: None,
            icon_color: None,
            width: None,
            enabled: true,
            focusable: true,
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
        b.icon_size = if size <= ICON_BTN {
            ICON_S
        } else if size >= ICON_BTN_L {
            ICON
        } else {
            ICON_BTN_GLYPH
        };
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
    /// Roving-tabindex groups: only the group's tab stop stays
    /// focusable; the rest still take mouse clicks.
    pub fn focusable(mut self, f: bool) -> Self {
        self.focusable = f;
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

    /// The fixed icon column: every icon+text button reserves the
    /// same column (the glyph centred in it) plus the standard
    /// icon-to-text gap, so labels line up across buttons whose
    /// glyphs differ in size.
    fn icon_column(&self) -> f32 {
        self.icon_size.max(ICON_BTN_GLYPH)
    }

    fn content_width(&self, ui: &Ui) -> f32 {
        let text_w = if self.label.is_empty() {
            0.0
        } else {
            super::galley(ui, self.label, self.font.clone(), Color32::WHITE)
                .size()
                .x
        };
        if self.icon.is_none() {
            return text_w;
        }
        if text_w > 0.0 {
            text_w + self.icon_column() + space::XS
        } else {
            self.icon_size
        }
    }

    fn accessible_name(&self) -> String {
        if !self.label.is_empty() {
            self.label.to_string()
        } else if let Some(t) = self.tooltip {
            t.to_string()
        } else if let Some(icon) = self.icon {
            icon.accessible_name().to_string()
        } else {
            "Button".to_string()
        }
    }

    pub fn show(self, ui: &mut Ui, th: &Theme) -> Response {
        // +2*XXS slack (XXS a side): glyph ink runs a couple of
        // points past the measured advance. Paint reserves XXS a
        // side too, so adding only XXS total left zero-pad link
        // buttons 4pt short and their labels elided ("Use
        // Recovery Key inste…", "Reset local va…").
        let w = self
            .width
            .unwrap_or_else(|| self.content_width(ui) + 2.0 * self.pad_x + 2.0 * space::XXS);
        let (rect, resp) = ui.allocate_exact_size(
            Vec2::new(w, self.height),
            if self.enabled {
                super::group_sense(self.focusable)
            } else {
                Sense::hover()
            },
        );
        super::name_widget(
            &resp,
            egui::Role::Button,
            self.enabled,
            &self.accessible_name(),
        );
        let elided = self.paint(ui, th, rect, &resp);
        let resp = if self.enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        };
        // An elided label offers its full text; an explicit
        // tooltip always wins.
        if let Some(t) = self.tooltip.or(elided.then_some(self.label)) {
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
                super::group_sense(self.focusable)
            } else {
                Sense::hover()
            },
        );
        super::name_widget(
            &resp,
            egui::Role::Button,
            self.enabled,
            &self.accessible_name(),
        );
        let elided = self.paint(ui, th, rect, &resp);
        let resp = if self.enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        };
        if let Some(t) = self.tooltip.or(elided.then_some(self.label)) {
            tooltip::show(ui, th, &resp, t, false);
        }
        resp
    }

    /// Returns whether the label elided inside `rect`.
    fn paint(&self, ui: &Ui, th: &Theme, rect: Rect, resp: &Response) -> bool {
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
        // Disabled is explicit colours, never an opacity wash:
        // a wash's contrast depends on whatever is underneath,
        // and it faded the surface and shadows along with the text.
        let glow = if self.enabled {
            match self.kind {
                Kind::Primary => Some(th.accent),
                Kind::Danger => Some(th.danger),
                _ => None,
            }
        } else {
            None
        };
        if !down && matches!(self.kind, Kind::Neu | Kind::Primary | Kind::Danger) {
            painter.add(neu::button_depth(th, rect, self.radius, glow, hovered));
        }
        let (fg, icon_fg) = if !self.enabled {
            if matches!(self.kind, Kind::Neu | Kind::Primary | Kind::Danger) {
                neu::surface(&painter, th, rect, self.radius, Depth::InsetSm, th.bg);
            }
            (th.disabled, th.disabled)
        } else {
            match self.kind {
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
            }
        };
        let content = self
            .content_width(ui)
            .min((rect.width() - 2.0 * space::XXS).max(0.0));
        // A caller-fixed width narrower than the content clips
        // inside the button; it never paints over neighbours.
        let painter = painter.with_clip_rect(rect.expand(1.0));
        let mut x = (rect.center().x - content / 2.0).max(rect.left() + space::XXS);
        let cy = rect.center().y;
        // Icon centred in its fixed column, on the button's exact
        // vertical centre; the label's galley centre sits on the
        // same line, so icon and text share a centreline.
        let draw_icon = |x: &mut f32| {
            if let Some(icon) = self.icon {
                let col = if self.label.is_empty() {
                    self.icon_size
                } else {
                    self.icon_column()
                };
                let r = Rect::from_center_size(
                    Pos2::new(*x + col / 2.0, cy),
                    Vec2::splat(self.icon_size),
                );
                icons::paint(&painter, r, icon, icon_fg, self.icon_fill, th.bg);
                *x += col + space::XS;
            }
        };
        if !self.trailing_icon {
            draw_icon(&mut x);
        }
        let mut elided = false;
        if !self.label.is_empty() {
            let g = super::galley(ui, self.label, self.font.clone(), fg);
            // Room left for the label inside the button, after
            // the icon column already drawn (or still to come).
            let icon_room = if self.icon.is_some() {
                self.icon_column() + space::XS
            } else {
                0.0
            };
            let room = (rect.width() - 2.0 * space::XXS - icon_room).max(0.0);
            let g = if g.size().x > room {
                elided = true;
                let mut job = egui::text::LayoutJob::default();
                job.wrap.max_width = room;
                job.wrap.max_rows = 1;
                job.wrap.break_anywhere = true;
                job.append(
                    self.label,
                    0.0,
                    egui::TextFormat {
                        font_id: self.font.clone(),
                        color: fg,
                        ..Default::default()
                    },
                );
                painter.layout_job(job)
            } else {
                g
            };
            let w = g.size().x;
            painter.galley(Pos2::new(x, cy - g.size().y / 2.0), g, fg);
            x += w + space::XS;
        }
        if self.trailing_icon {
            draw_icon(&mut x);
        }
        if resp.has_focus() && self.enabled {
            super::focus_ring(ui, th, rect, self.radius);
        }
        elided
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_pad_button_is_wide_enough_for_its_label() {
        // Regression: auto width added XXS of slack while paint
        // reserved XXS a side, so zero-pad link/ghost buttons
        // elided their own labels by 4pt.
        let ctx = eframe::egui::Context::default();
        crate::ui::fonts::install(&ctx);
        let th = Theme::new("classic", false);
        let label = "Use Recovery Key instead";
        let font = sans(12.0, Weight::SemiBold);
        let mut widths = None;
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(600.0, 200.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            let label_w = super::super::galley(ui, label, font.clone(), Color32::WHITE)
                .size()
                .x;
            let resp = Button::new(label)
                .icon(Icon::KeyRound)
                .kind(Kind::Link)
                .size(32.0, 0.0, RADIUS_CTRL)
                .font(font.clone())
                .show(ui, &th);
            widths = Some((resp.rect.width(), label_w));
        });
        out.textures_delta.clear();
        let (rect_w, label_w) = widths.expect("frame ran");
        // Label + icon column + gap + XXS slack a side.
        let need = label_w + ICON_BTN_GLYPH + space::XS + 2.0 * space::XXS;
        assert!(rect_w >= need, "rect {rect_w} < needed {need}");
    }
}

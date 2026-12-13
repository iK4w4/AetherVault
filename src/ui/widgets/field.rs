//! Text fields: an inset groove (`neu-input`) around egui's text
//! editor, with focus and error rings, an optional leading icon and
//! trailing buttons (reveal, clear).

use eframe::egui::{
    self, Color32, Id, Key, Margin, Rect, Response, RichText, Sense, Stroke, StrokeKind, TextEdit,
    Ui, Vec2,
};

use super::super::fonts::{mono, sans, Weight};
use super::super::icons::{self, Icon};
use super::super::layout::{
    space, FIELD_H, FIELD_PAD_ICON, FIELD_PAD_X, ICON_BTN, ICON_BTN_GLYPH, ICON_BTN_M, ICON_S,
    RADIUS_CTRL, RADIUS_S,
};
use super::super::neu::{self, Depth};
use super::super::style::Theme;

pub struct Field<'a> {
    id: Id,
    buf: &'a mut String,
    hint: &'a str,
    password: bool,
    mono: bool,
    error: bool,
    height: f32,
    radius: f32,
    font_size: f32,
    leading: Option<Icon>,
    reveal: Option<&'a mut bool>,
    clear_button: bool,
    rows: usize,
    width: Option<f32>,
    focus: bool,
    enabled: bool,
}

pub struct FieldOutput {
    pub response: Response,
    pub changed: bool,
    pub submitted: bool,
}

impl<'a> Field<'a> {
    pub fn new(id: impl std::hash::Hash + std::fmt::Debug, buf: &'a mut String) -> Self {
        Self {
            id: Id::unique(id),
            buf,
            hint: "",
            password: false,
            mono: false,
            error: false,
            height: FIELD_H,
            radius: RADIUS_CTRL,
            font_size: 14.0,
            leading: None,
            reveal: None,
            clear_button: false,
            rows: 1,
            width: None,
            focus: false,
            enabled: true,
        }
    }
    pub fn hint(mut self, h: &'a str) -> Self {
        self.hint = h;
        self
    }
    /// Masked unless `reveal` is set to true.
    pub fn password(mut self, reveal: &'a mut bool) -> Self {
        self.password = true;
        self.reveal = Some(reveal);
        self
    }
    /// Masked with no reveal toggle of its own.
    pub fn masked(mut self, masked: bool) -> Self {
        self.password = masked;
        self
    }
    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }
    pub fn error(mut self, e: bool) -> Self {
        self.error = e;
        self
    }
    pub fn size(mut self, height: f32, font_size: f32) -> Self {
        self.height = height;
        self.font_size = font_size;
        self
    }
    pub fn radius(mut self, r: f32) -> Self {
        self.radius = r;
        self
    }
    pub fn leading(mut self, icon: Icon) -> Self {
        self.leading = Some(icon);
        self
    }
    pub fn clearable(mut self) -> Self {
        self.clear_button = true;
        self
    }
    pub fn rows(mut self, rows: usize) -> Self {
        self.rows = rows;
        self
    }
    pub fn width(mut self, w: f32) -> Self {
        self.width = Some(w);
        self
    }
    /// Request keyboard focus this frame.
    pub fn focus(mut self, f: bool) -> Self {
        self.focus = f;
        self
    }
    pub fn enabled(mut self, e: bool) -> Self {
        self.enabled = e;
        self
    }

    pub fn show(self, ui: &mut Ui, th: &Theme) -> FieldOutput {
        let width = self.width.unwrap_or_else(|| ui.available_width()).max(0.0);
        let line_h = self.font_size * 1.45;
        let height = if self.rows > 1 {
            self.rows as f32 * line_h + 2.0 * space::S
        } else {
            self.height
        };
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
        neu::surface(ui.painter(), th, rect, self.radius, Depth::Inset, th.bg);

        // Leading icon: FIELD_PAD_X inset, glyph column, XS gap,
        // then the text at FIELD_PAD_ICON — the same column the
        // select's chevron mirrors on the right.
        let left_pad: f32 = if self.leading.is_some() {
            FIELD_PAD_ICON
        } else {
            FIELD_PAD_X
        };
        let has_trailing = self.reveal.is_some() || (self.clear_button && !self.buf.is_empty());
        // Trailing button column: XS inset + ICON_BTN_M button +
        // XXS gap before the text.
        let right_pad = if has_trailing {
            space::XS + ICON_BTN_M + space::XXS
        } else {
            FIELD_PAD_X
        };
        if let Some(icon) = self.leading {
            let r = Rect::from_center_size(
                egui::pos2(
                    rect.left() + FIELD_PAD_X + ICON_BTN_GLYPH / 2.0,
                    rect.center().y,
                ),
                Vec2::splat(ICON_BTN_GLYPH),
            );
            icons::paint(ui.painter(), r, icon, th.subtle, false, th.bg);
        }
        let revealed = self.reveal.as_deref().copied().unwrap_or(false);
        let font = if self.mono {
            mono(self.font_size, Weight::Regular)
        } else {
            sans(self.font_size, Weight::Regular)
        };
        let inner = Rect::from_min_max(
            egui::pos2(rect.left() + left_pad.min(width), rect.top()),
            egui::pos2(
                (rect.right() - right_pad).max(rect.left() + left_pad.min(width)),
                rect.bottom(),
            ),
        );
        let mut edit = if self.rows > 1 {
            TextEdit::multiline(&mut *self.buf).desired_rows(self.rows)
        } else {
            TextEdit::singleline(&mut *self.buf)
                .align(egui::Align2::LEFT_CENTER)
                .min_size(inner.size())
        };
        edit = edit
            .id(self.id)
            .frame(egui::Frame::NONE)
            .margin(Margin::symmetric(
                0,
                if self.rows > 1 { space::S as i8 } else { 0 },
            ))
            .font(font.clone())
            .text_color(th.text)
            .password(self.password && !revealed)
            .desired_width(inner.width())
            .hint_text(RichText::new(self.hint).font(font).color(th.subtle));
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(inner)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        let output = child
            .add_enabled_ui(self.enabled, |ui| {
                if self.rows > 1 {
                    egui::ScrollArea::vertical()
                        .id_salt(self.id.with("scroll"))
                        .max_height(inner.height())
                        .show(ui, |ui| edit.show(ui))
                        .inner
                } else {
                    edit.show(ui)
                }
            })
            .inner;
        let response = output.response.response;
        let masked_now = self.password && !revealed;
        if response.secondary_clicked() {
            if self.enabled {
                response.request_focus();
            }
            if let Some(pos) = response.interact_pointer_pos() {
                crate::ui::menu::open(ui.ctx(), self.id, pos, masked_now, self.enabled);
            }
        }
        if let Some(action) = crate::ui::menu::take_action(ui.ctx(), self.id) {
            // A disabled field (a save in flight) takes no edits,
            // Paste included. Copy/Select All change nothing.
            if self.enabled
                || matches!(
                    action,
                    crate::ui::menu::Action::Copy | crate::ui::menu::Action::SelectAll
                )
            {
                crate::ui::menu::apply(
                    ui.ctx(),
                    self.id,
                    self.buf,
                    action,
                    masked_now,
                    self.rows > 1,
                );
            }
        }
        if self.focus {
            response.request_focus();
        }
        let submitted = response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));

        if let Some(reveal) = self.reveal {
            let r = Rect::from_center_size(
                egui::pos2(rect.right() - space::XS - ICON_BTN_M / 2.0, rect.center().y),
                Vec2::splat(ICON_BTN_M),
            );
            let b = ui
                .interact(r, self.id.with("eye"), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            let color = if b.hovered() { th.text } else { th.muted };
            icons::paint(
                ui.painter(),
                Rect::from_center_size(r.center(), Vec2::splat(ICON_BTN_GLYPH)),
                if *reveal { Icon::EyeOff } else { Icon::Eye },
                color,
                false,
                th.bg,
            );
            if b.has_focus() {
                super::focus_ring(ui, th, r, RADIUS_S);
            }
            super::name_widget(
                &b,
                egui::Role::Button,
                true,
                if *reveal { "Hide" } else { "Show" },
            );
            if b.clicked() {
                *reveal = !*reveal;
            }
        } else if self.clear_button && !self.buf.is_empty() {
            let r = Rect::from_center_size(
                egui::pos2(rect.right() - space::XS - ICON_BTN / 2.0, rect.center().y),
                Vec2::splat(ICON_BTN),
            );
            let b = ui
                .interact(r, self.id.with("clear"), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            let color = if b.hovered() { th.text } else { th.muted };
            icons::paint(
                ui.painter(),
                Rect::from_center_size(r.center(), Vec2::splat(ICON_S)),
                Icon::X,
                color,
                false,
                th.bg,
            );
            if b.has_focus() {
                super::focus_ring(ui, th, r, RADIUS_S);
            }
            super::name_widget(&b, egui::Role::Button, true, "Clear");
            if b.clicked() {
                crate::ui::wipe(self.buf);
            }
        }
        let ring = if self.error {
            Some(Color32::from_rgba_unmultiplied(
                th.danger.r(),
                th.danger.g(),
                th.danger.b(),
                122,
            ))
        } else if response.has_focus() {
            Some(th.accent.gamma_multiply(0.55))
        } else {
            None
        };
        if let Some(c) = ring {
            ui.painter()
                .rect_stroke(rect, self.radius, Stroke::new(2.0, c), StrokeKind::Outside);
        }
        FieldOutput {
            changed: response.changed(),
            submitted,
            response,
        }
    }
}

/// A form row: small muted label above the field.
pub fn label(ui: &mut Ui, th: &Theme, text: &str) {
    super::text(ui, text, sans(12.0, Weight::Medium), th.muted);
    ui.add_space(space::XS);
}

/// An error / warning line under a field.
pub fn message(ui: &mut Ui, color: Color32, text: &str) {
    ui.add_space(space::XS);
    ui.add(
        egui::Label::new(
            RichText::new(text)
                .font(sans(12.0, Weight::Medium))
                .color(color),
        )
        .wrap(),
    );
}

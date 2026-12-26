//! The painted colour set for the active palette + mode, and the
//! egui visuals derived from it (selection, text cursor, scroll bars).

use eframe::egui::{self, Color32, CornerRadius, Stroke};

use crate::theme::palette::{self, Rgb};

fn c(rgb: Rgb) -> Color32 {
    Color32::from_rgb(rgb.0[0], rgb.0[1], rgb.0[2])
}

fn ca(rgb: Rgb, alpha: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(rgb.0[0], rgb.0[1], rgb.0[2], (alpha * 255.0).round() as u8)
}

#[derive(Clone, Copy, PartialEq)]
pub struct Theme {
    pub dark: bool,
    pub bg: Color32,
    pub surface_alt: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub subtle: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_soft: Color32,
    /// Accent text on `accent_soft` (selected rows): the plain
    /// accent does not clear 4.5:1 on its own tint.
    pub accent_on_soft: Color32,
    /// Explicit disabled text/icon colour (never an opacity wash,
    /// whose contrast depends on whatever is underneath).
    pub disabled: Color32,
    pub on_accent: Color32,
    pub danger: Color32,
    pub on_danger: Color32,
    pub warning: Color32,
    pub success: Color32,
    pub divider: Color32,
    pub shadow_dark: [Color32; 4],
    pub shadow_light: Color32,
    pub btn_highlight: Color32,
    pub btn_active_dark: Color32,
    pub btn_active_light: Color32,
    /// The favourite star: the palette's warning amber, which is
    /// contrast-ensured (>= 4.5:1 on bg/surface_alt). The fixed
    /// amber-500 it replaced measured 1.76:1 on classic light bg.
    pub star: Color32,
    /// Dialog backdrop.
    pub scrim: Color32,
}

impl Theme {
    pub fn new(palette_id: &str, dark: bool) -> Self {
        let t = palette::tokens(palette_id, dark);
        Self {
            dark,
            bg: c(t.bg),
            surface_alt: c(t.surface_alt),
            text: c(t.text),
            muted: c(t.text_muted),
            subtle: c(t.text_subtle),
            accent: c(t.accent),
            accent_hover: c(t.accent_hover),
            accent_soft: ca(t.accent, t.accent_soft_alpha),
            accent_on_soft: c(t.accent_on_soft),
            disabled: c(t.text_muted),
            on_accent: c(t.on_accent),
            danger: c(t.danger),
            on_danger: c(t.on_danger),
            warning: c(t.warning),
            success: c(t.success),
            divider: ca(t.divider, t.divider_alpha),
            shadow_dark: t.shadow_dark.map(c),
            shadow_light: c(t.shadow_light),
            btn_highlight: ca(Rgb::WHITE, t.btn_highlight_alpha),
            btn_active_dark: c(t.btn_active_dark),
            btn_active_light: c(t.btn_active_light),
            star: c(t.warning),
            scrim: if dark {
                Color32::from_black_alpha(140)
            } else {
                Color32::from_black_alpha(64)
            },
        }
    }

    /// A barely-there hover wash for list rows and bare buttons.
    pub fn hover_wash(&self) -> Color32 {
        if self.dark {
            Color32::from_white_alpha(6)
        } else {
            Color32::from_black_alpha(6)
        }
    }

    /// Apply to egui's own widgets (text fields, scroll areas).
    pub fn install(&self, ctx: &egui::Context) {
        let theme = if self.dark {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        };
        ctx.set_theme(theme);
        let t = *self;
        ctx.all_styles_mut(move |style| {
            let v = &mut style.visuals;
            v.dark_mode = t.dark;
            // Unhinted outlines with sub-pixel placement: smooth glyph
            // edges and even spacing, as a browser draws this typeface,
            // instead of stems snapped (and stepped) to the pixel grid.
            v.text_options.font_hinting = false;
            v.text_options.subpixel_binning = true;
            v.override_text_color = Some(t.text);
            v.panel_fill = t.bg;
            v.window_fill = t.bg;
            v.extreme_bg_color = t.bg;
            v.faint_bg_color = t.bg;
            v.selection.bg_fill = t.accent_soft;
            v.selection.stroke = Stroke::new(1.0, t.accent);
            v.text_cursor.stroke = Stroke::new(1.5, t.accent);
            v.hyperlink_color = t.accent;
            for w in [
                &mut v.widgets.noninteractive,
                &mut v.widgets.inactive,
                &mut v.widgets.hovered,
                &mut v.widgets.active,
                &mut v.widgets.open,
            ] {
                w.bg_fill = Color32::TRANSPARENT;
                w.weak_bg_fill = Color32::TRANSPARENT;
                w.bg_stroke = Stroke::NONE;
                w.fg_stroke = Stroke::new(1.0, t.text);
                w.corner_radius = CornerRadius::same(255);
                w.expansion = 0.0;
            }
            // Scroll bar thumb: rgba(130,145,168,.35/.55), 7 px.
            v.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(130, 145, 168, 89);
            v.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(130, 145, 168, 140);
            v.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(130, 145, 168, 140);
            style.spacing.scroll = egui::style::ScrollStyle {
                bar_width: 7.0,
                floating: true,
                ..egui::style::ScrollStyle::floating()
            };
            style.spacing.item_spacing = egui::vec2(0.0, 0.0);
            style.spacing.button_padding = egui::vec2(0.0, 0.0);
            style.interaction.selectable_labels = false;
            style.url_in_tooltip = false;
        });
    }
}

/// Composite a translucent colour over an opaque base.
pub fn over(top: Color32, base: Color32) -> Color32 {
    let [r, g, b, a] = top.to_srgba_unmultiplied();
    let t = f32::from(a) / 255.0;
    let mix = |x: u8, y: u8| (f32::from(y) + (f32::from(x) - f32::from(y)) * t).round() as u8;
    Color32::from_rgb(mix(r, base.r()), mix(g, base.g()), mix(b, base.b()))
}

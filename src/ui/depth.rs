//! Text depth: every glyph on screen gets a soft two-step drop
//! shadow toward the bottom right, the same light direction as the
//! neumorphic surfaces. It is added once per frame to the finished
//! shape list, so labels, fields, menus, toasts and button captions
//! all get it without each widget opting in.

use std::sync::Arc;

use eframe::egui::{
    self,
    epaint::{text::Galley, ClippedShape, TextShape},
    Color32, Context, FullOutput, Shape, Vec2,
};

use super::style::Theme;

/// The shadow as two one-pixel steps (offset x, y in device pixels,
/// strength 0–1): straight down and diagonal, which together read as
/// a tight soft shadow instead of a second, offset copy of the text.
const STEPS: [(f32, f32, f32); 2] = [(0.0, 1.0, 0.6), (1.0, 1.0, 0.6)];

/// Colours the shadow is cast in, chosen per theme.
#[derive(Clone, Copy)]
struct Tint {
    /// Shadow under dark ink (light theme): the palette's own soft shadow.
    under_dark_ink: Color32,
    /// Strength under the darkest ink; lighter (muted) ink gets less,
    /// so secondary text stays crisp rather than doubled.
    dark_ink_alpha: f32,
    /// Strength under light ink (dark theme, and captions on accent fills).
    light_ink_alpha: f32,
}

impl Tint {
    fn of(th: &Theme) -> Self {
        Self {
            under_dark_ink: th.shadow_dark[1],
            dark_ink_alpha: if th.dark { 0.0 } else { 0.55 },
            light_ink_alpha: if th.dark { 0.55 } else { 0.30 },
        }
    }

    /// The shadow colour for ink of colour `ink`, at full step strength;
    /// `None` when the ink is too faint to need one.
    fn for_ink(&self, ink: Color32) -> Option<Color32> {
        let a = f32::from(ink.a()) / 255.0;
        if a < 0.1 {
            return None;
        }
        let [r, g, b, _] = ink.to_srgba_unmultiplied();
        let luma = (0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b)) / 255.0;
        let (base, strength) = if luma > 0.5 {
            (Color32::BLACK, self.light_ink_alpha)
        } else {
            let fade = ((0.55 - luma) / 0.4).clamp(0.0, 1.0);
            (self.under_dark_ink, self.dark_ink_alpha * fade)
        };
        let alpha = strength * a;
        if alpha <= 0.0 {
            return None;
        }
        let [br, bg, bb, _] = base.to_srgba_unmultiplied();
        Some(Color32::from_rgba_unmultiplied(
            br,
            bg,
            bb,
            (alpha * 255.0).round() as u8,
        ))
    }
}

/// The egui plugin that adds the shadows; installed once at start.
pub struct TextDepth {
    tint: Tint,
}

impl TextDepth {
    pub fn install(ctx: &Context, th: &Theme) {
        ctx.add_plugin(Self { tint: Tint::of(th) });
    }

    /// Follow a theme or palette change.
    pub fn retheme(ctx: &Context, th: &Theme) {
        ctx.with_plugin::<Self, _>(|p| p.tint = Tint::of(th));
    }

    /// Shadow colour for an icon drawn in `ink`, if any.
    pub fn icon_shadow(ctx: &Context, ink: Color32) -> Option<Color32> {
        ctx.with_plugin::<Self, _>(|p| p.tint.for_ink(ink))
            .flatten()
    }
}

/// Offsets of the shadow steps in points, whole device pixels each so
/// the copies land on the same pixel grid as the text itself.
pub fn step_offsets(pixels_per_point: f32) -> [(Vec2, f32); 2] {
    let px = 1.0 / pixels_per_point.max(0.5);
    STEPS.map(|(x, y, k)| (Vec2::new(x * px, y * px), k))
}

impl egui::Plugin for TextDepth {
    fn debug_name(&self) -> &'static str {
        "TextDepth"
    }

    fn output_hook(&mut self, _ctx: &Context, output: &mut FullOutput) {
        let steps = step_offsets(output.pixels_per_point);
        let tint = self.tint;
        for ClippedShape { shape, .. } in &mut output.shapes {
            deepen(shape, &tint, &steps);
        }
    }
}

fn deepen(shape: &mut Shape, tint: &Tint, steps: &[(Vec2, f32); 2]) {
    match shape {
        Shape::Vec(shapes) => {
            for s in shapes {
                deepen(s, tint, steps);
            }
        }
        Shape::Text(text) => {
            if text.angle != 0.0 || text.opacity_factor <= 0.0 {
                return;
            }
            let Some(shadow) = tint.for_ink(ink_of(text)) else {
                return;
            };
            let glyphs = glyphs_only(&text.galley);
            let mut layers: Vec<Shape> = steps
                .iter()
                .rev()
                .map(|(offset, k)| {
                    Shape::Text(TextShape {
                        pos: text.pos + *offset,
                        galley: glyphs.clone(),
                        underline: egui::Stroke::NONE,
                        fallback_color: Color32::TRANSPARENT,
                        override_text_color: Some(shadow.gamma_multiply(*k)),
                        opacity_factor: text.opacity_factor,
                        angle: 0.0,
                    })
                })
                .collect();
            layers.push(Shape::Text(text.clone()));
            *shape = Shape::Vec(layers);
        }
        _ => {}
    }
}

/// The colour the text is drawn in: the override, else the first
/// glyph's colour, else the shape's fallback.
fn ink_of(text: &TextShape) -> Color32 {
    if let Some(c) = text.override_text_color {
        return c;
    }
    let first = text.galley.rows.iter().find_map(|r| {
        let v = &r.row.visuals;
        v.mesh
            .vertices
            .get(v.glyph_vertex_range.start)
            .map(|v| v.color)
    });
    match first {
        Some(c) if c != Color32::PLACEHOLDER => c,
        _ => text.fallback_color,
    }
}

/// The galley with only its glyphs: selection highlights, section
/// backgrounds, underlines and strike-throughs cast no shadow.
fn glyphs_only(galley: &Arc<Galley>) -> Arc<Galley> {
    let clean = galley.rows.iter().all(|r| {
        let v = &r.row.visuals;
        v.glyph_vertex_range.start == 0 && v.glyph_vertex_range.end == v.mesh.vertices.len()
    });
    if clean {
        return galley.clone();
    }
    let mut g = (**galley).clone();
    for placed in &mut g.rows {
        let row = Arc::make_mut(&mut placed.row);
        let v = &mut row.visuals;
        let range = v.glyph_vertex_range.clone();
        let start = range.start as u32;
        let keep = |i: &u32| range.contains(&(*i as usize));
        let indices: Vec<u32> = v
            .mesh
            .indices
            .as_chunks::<3>()
            .0
            .iter()
            .filter(|t| t.iter().all(keep))
            .flat_map(|t| t.iter().map(|i| i - start))
            .collect();
        v.mesh.vertices = v.mesh.vertices[range.clone()].to_vec();
        v.mesh.indices = indices;
        v.glyph_index_start = 0;
        v.glyph_vertex_range = 0..v.mesh.vertices.len();
    }
    Arc::new(g)
}

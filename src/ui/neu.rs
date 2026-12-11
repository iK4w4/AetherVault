//! Neumorphic surfaces: CSS `box-shadow` (drop and inset) painted
//! as meshes with a Gaussian falloff, so raised and pressed
//! surfaces look like 1.1.0's stylesheet — same offsets, same blur
//! radii, same two-tone light/dark shadow pairs.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use eframe::egui::{epaint::Mesh, Color32, Painter, Pos2, Rect, Shape, Vec2};

use super::style::Theme;

/// One CSS shadow: offset, blur radius, colour.
#[derive(Clone, Copy)]
pub struct Shadow {
    pub offset: Vec2,
    pub blur: f32,
    pub color: Color32,
}

/// The depth presets of the stylesheet.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// `--neu-shadow-raised` (7 / 16)
    Raised,
    /// `--neu-shadow-raised-sm` (4 / 9)
    RaisedSm,
    /// `--neu-shadow-raised-xs` (2 / 5)
    RaisedXs,
    /// `--neu-shadow-inset` (4 / 8)
    Inset,
    /// `--neu-shadow-inset-sm` (2 / 5)
    InsetSm,
}

const CORNER_STEPS: usize = 8;

/// Standard normal CDF (Abramowitz–Stegun erf approximation).
fn phi(x: f32) -> f32 {
    let t = 1.0 / (1.0 + 0.327_591_1 * (x.abs() / std::f32::consts::SQRT_2));
    let y = 1.0
        - (((((1.061_405_4 * t - 1.453_152_1) * t) + 1.421_413_7) * t - 0.284_496_74) * t
            + 0.254_829_6)
            * t
            * (-(x * x) / 2.0).exp();
    if x >= 0.0 {
        0.5 * (1.0 + y)
    } else {
        0.5 * (1.0 - y)
    }
}

/// Points and outward normals around a rounded rect, a fixed count
/// for any radius so rings can be stitched together. Written into
/// a reused buffer: building a shadow used to allocate a vector
/// per ring.
fn outline_into(out: &mut Vec<(Pos2, Vec2)>, rect: Rect, radius: f32) {
    out.clear();
    let r = radius
        .max(0.0)
        .min(rect.width() / 2.0)
        .min(rect.height() / 2.0);
    let centers = [
        (Pos2::new(rect.right() - r, rect.top() + r), -90.0f32),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0),
        (Pos2::new(rect.left() + r, rect.bottom() - r), 90.0),
        (Pos2::new(rect.left() + r, rect.top() + r), 180.0),
    ];
    for (c, start) in centers {
        for i in 0..=CORNER_STEPS {
            let a = (start + 90.0 * i as f32 / CORNER_STEPS as f32).to_radians();
            let n = Vec2::new(a.cos(), a.sin());
            out.push((c + n * r, n));
        }
    }
}

const OUTLINE_POINTS: usize = 4 * (CORNER_STEPS + 1);

/// Stitch one ring of `OUTLINE_POINTS` coloured vertices into the
/// mesh, triangulating against the previous ring when there is one.
fn push_ring(mesh: &mut Mesh, ring: &[(Pos2, Color32)], prev: Option<u32>) {
    let base = mesh.vertices.len() as u32;
    for (p, c) in ring {
        mesh.colored_vertex(*p, *c);
    }
    if let Some(prev) = prev {
        let n = OUTLINE_POINTS as u32;
        for i in 0..n {
            let j = (i + 1) % n;
            let (a, b, c, d) = (prev + i, prev + j, base + i, base + j);
            mesh.add_triangle(a, b, c);
            mesh.add_triangle(b, d, c);
        }
    }
}

fn with_alpha(c: Color32, k: f32) -> Color32 {
    let k = k.clamp(0.0, 1.0);
    let [r, g, b, a] = c.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, (f32::from(a) * k).round() as u8)
}

/// Shadow shapes are pure functions of (rect, radius, offset,
/// blur, colour), and the same surfaces repaint every frame while
/// anything animates or scrolls. Cache the built shape; cloning
/// it is an `Arc` bump (the mesh inside `Shape::Mesh`), and egui's
/// opacity adjustment copy-on-writes, so a cached shape is never
/// mutated through a painter. Bounded: cleared wholesale when full
/// (a resize/zoom sweep mints many rects; they rebuild on demand).
#[derive(PartialEq, Eq, Hash)]
struct ShadowKey {
    inset: bool,
    rect: [u32; 4],
    radius: u32,
    offset: [u32; 2],
    blur: u32,
    color: [u8; 4],
}

fn cached_shadow(
    inset: bool,
    rect: Rect,
    radius: f32,
    s: Shadow,
    build: impl FnOnce() -> Shape,
) -> Shape {
    let key = ShadowKey {
        inset,
        rect: [
            rect.min.x.to_bits(),
            rect.min.y.to_bits(),
            rect.max.x.to_bits(),
            rect.max.y.to_bits(),
        ],
        radius: radius.to_bits(),
        offset: [s.offset.x.to_bits(), s.offset.y.to_bits()],
        blur: s.blur.to_bits(),
        color: s.color.to_srgba_unmultiplied(),
    };
    static CACHE: OnceLock<Mutex<HashMap<ShadowKey, Shape>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(shape) = map.get(&key) {
        return shape.clone();
    }
    if map.len() >= 512 {
        map.clear();
    }
    let shape = build();
    map.insert(key, shape.clone());
    shape
}

/// Grow (t > 0) or shrink (t < 0) a rounded rect: the offset curve
/// of a rounded rect is a rounded rect.
fn offset_rect(rect: Rect, radius: f32, t: f32) -> (Rect, f32) {
    let t = t
        .max(-rect.width() / 2.0 + 0.5)
        .max(-rect.height() / 2.0 + 0.5);
    (rect.expand(t), (radius + t).max(0.0))
}

/// A drop shadow (`box-shadow: x y blur color`).
pub fn drop_shadow(painter: &Painter, rect: Rect, radius: f32, s: Shadow) {
    painter.add(drop_shadow_shape(rect, radius, s));
}

pub fn drop_shadow_shape(rect: Rect, radius: f32, s: Shadow) -> Shape {
    cached_shadow(false, rect, radius, s, || {
        let sigma = (s.blur / 2.0).max(0.01);
        let shape = rect.translate(s.offset);
        let reach = 2.2 * sigma;
        let steps: [f32; 9] = [-1.0, -0.6, -0.3, 0.0, 0.25, 0.5, 0.75, 1.0, 1.4];
        let mut mesh = Mesh::default();
        let mut pts: Vec<(Pos2, Vec2)> = Vec::with_capacity(OUTLINE_POINTS);
        let mut ring: Vec<(Pos2, Color32)> = Vec::with_capacity(OUTLINE_POINTS);
        // Solid core under the innermost ring.
        let (core, core_r) = offset_rect(shape, radius, steps[0] * reach);
        let core_c = with_alpha(s.color, 1.0 - phi(steps[0] * reach / sigma));
        let center = mesh.vertices.len() as u32;
        mesh.colored_vertex(core.center(), core_c);
        outline_into(&mut pts, core, core_r);
        for (p, _) in &pts {
            mesh.colored_vertex(*p, core_c);
        }
        let n = OUTLINE_POINTS as u32;
        for i in 0..n {
            mesh.add_triangle(center, center + 1 + i, center + 1 + (i + 1) % n);
        }
        let mut prev = None;
        for f in steps {
            let t = f * reach;
            let (r, cr) = offset_rect(shape, radius, t);
            let c = with_alpha(s.color, 1.0 - phi(t / sigma));
            outline_into(&mut pts, r, cr);
            ring.clear();
            ring.extend(pts.iter().map(|(p, _)| (*p, c)));
            let base = mesh.vertices.len() as u32;
            push_ring(&mut mesh, &ring, prev);
            prev = Some(base);
        }
        Shape::mesh(mesh)
    })
}

/// An inset shadow (`box-shadow: inset x y blur color`), confined
/// to the rounded rect.
pub fn inset_shadow(painter: &Painter, rect: Rect, radius: f32, s: Shadow) {
    painter.add(inset_shadow_shape(rect, radius, s));
}

pub fn inset_shadow_shape(rect: Rect, radius: f32, s: Shadow) -> Shape {
    cached_shadow(true, rect, radius, s, || {
        let sigma = (s.blur / 2.0).max(0.01);
        let depth = (2.2 * sigma + s.offset.length()).min(rect.width().min(rect.height()) / 2.0);
        let steps = [0.0f32, 0.12, 0.25, 0.4, 0.6, 0.8, 1.0];
        let mut base: Vec<(Pos2, Vec2)> = Vec::with_capacity(OUTLINE_POINTS);
        outline_into(&mut base, rect, radius);
        let mut pts: Vec<(Pos2, Vec2)> = Vec::with_capacity(OUTLINE_POINTS);
        let mut ring: Vec<(Pos2, Color32)> = Vec::with_capacity(OUTLINE_POINTS);
        let mut mesh = Mesh::default();
        let mut prev = None;
        for f in steps {
            let inset = f * depth;
            let (r, cr) = offset_rect(rect, radius, -inset);
            outline_into(&mut pts, r, cr);
            ring.clear();
            ring.extend(pts.iter().zip(&base).map(|((p, _), (_, n))| {
                // Depth inside the shifted outside region's edge.
                let d = inset + n.dot(s.offset);
                (*p, with_alpha(s.color, 1.0 - phi(d / sigma)))
            }));
            let base_idx = mesh.vertices.len() as u32;
            push_ring(&mut mesh, &ring, prev);
            prev = Some(base_idx);
        }
        Shape::mesh(mesh)
    })
}

impl Theme {
    fn pair(&self, depth: Depth) -> (Shadow, Shadow) {
        let (o, blur, dark) = match depth {
            Depth::Raised => (7.0, 16.0, self.shadow_dark[0]),
            Depth::RaisedSm => (4.0, 9.0, self.shadow_dark[1]),
            Depth::RaisedXs => (2.0, 5.0, self.shadow_dark[2]),
            Depth::Inset => (4.0, 8.0, self.shadow_dark[0]),
            Depth::InsetSm => (2.0, 5.0, self.shadow_dark[1]),
        };
        (
            Shadow {
                offset: Vec2::splat(o),
                blur,
                color: dark,
            },
            Shadow {
                offset: Vec2::splat(-o),
                blur,
                color: self.shadow_light,
            },
        )
    }
}

/// A neumorphic surface as one shape: shadows for `depth`, then the fill.
pub fn surface_shape(
    theme: &Theme,
    rect: Rect,
    radius: f32,
    depth: Depth,
    fill_color: Color32,
) -> Shape {
    let (dark, light) = theme.pair(depth);
    let fill = Shape::rect_filled(rect, radius, fill_color);
    Shape::Vec(match depth {
        Depth::Raised | Depth::RaisedSm | Depth::RaisedXs => {
            vec![
                drop_shadow_shape(rect, radius, light),
                drop_shadow_shape(rect, radius, dark),
                fill,
            ]
        }
        Depth::Inset | Depth::InsetSm => {
            vec![
                fill,
                inset_shadow_shape(rect, radius, dark),
                inset_shadow_shape(rect, radius, light),
            ]
        }
    })
}

pub fn surface(
    painter: &Painter,
    theme: &Theme,
    rect: Rect,
    radius: f32,
    depth: Depth,
    fill_color: Color32,
) {
    painter.add(surface_shape(theme, rect, radius, depth, fill_color));
}

/// The primary (accent) button: raised shadow pair plus a soft inner
/// top-left light; pressed shows the accent's own inset pair.
pub fn primary(
    painter: &Painter,
    theme: &Theme,
    rect: Rect,
    radius: f32,
    fill_color: Color32,
    pressed: bool,
) {
    let fill = Shape::rect_filled(rect, radius, fill_color);
    let shapes = if pressed {
        vec![
            fill,
            inset_shadow_shape(
                rect,
                radius,
                Shadow {
                    offset: Vec2::splat(3.0),
                    blur: 7.0,
                    color: theme.btn_active_dark,
                },
            ),
            inset_shadow_shape(
                rect,
                radius,
                Shadow {
                    offset: Vec2::splat(-2.0),
                    blur: 5.0,
                    color: theme.btn_active_light,
                },
            ),
        ]
    } else {
        vec![
            drop_shadow_shape(
                rect,
                radius,
                Shadow {
                    offset: Vec2::splat(-5.0),
                    blur: 11.0,
                    color: theme.shadow_light,
                },
            ),
            drop_shadow_shape(
                rect,
                radius,
                Shadow {
                    offset: Vec2::splat(5.0),
                    blur: 11.0,
                    color: theme.shadow_dark[3],
                },
            ),
            fill,
            inset_shadow_shape(
                rect,
                radius,
                Shadow {
                    offset: Vec2::splat(1.0),
                    blur: 2.0,
                    color: theme.btn_highlight,
                },
            ),
        ]
    };
    painter.add(Shape::Vec(shapes));
}

/// The extra depth a button casts under its neumorphic pair: a tight
/// contact shadow that crisps its lower edge, deepening on hover; an
/// accent or danger button also casts a soft glow in its own colour.
pub fn button_depth(
    theme: &Theme,
    rect: Rect,
    radius: f32,
    glow: Option<Color32>,
    hovered: bool,
) -> Shape {
    let lift = if hovered { 1.6 } else { 1.0 };
    let mut shapes = vec![drop_shadow_shape(
        rect,
        radius,
        Shadow {
            offset: Vec2::new(1.0, 1.5) * lift,
            blur: 3.0 * lift,
            color: with_alpha(theme.shadow_dark[1], if theme.dark { 0.8 } else { 0.55 }),
        },
    )];
    if let Some(c) = glow {
        shapes.insert(
            0,
            drop_shadow_shape(
                rect.shrink2(Vec2::new(radius * 0.35, 0.0)),
                radius,
                Shadow {
                    offset: Vec2::new(0.0, 5.0 * lift),
                    blur: 12.0 * lift,
                    color: with_alpha(c, if theme.dark { 0.42 } else { 0.38 }),
                },
            ),
        );
    }
    Shape::Vec(shapes)
}

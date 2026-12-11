//! The icon set: lucide outlines drawn as round-capped strokes, and
//! the two brand marks drawn filled. Geometry is parsed once.

mod data;
pub mod svg;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use eframe::egui::{epaint::Mesh, Color32, Painter, Pos2, Rect, Shape, Stroke};

use super::depth::{step_offsets, TextDepth};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    KeyRound,
    Star,
    ShieldCheck,
    Globe,
    FileText,
    CreditCard,
    UserCheck,
    HeartPulse,
    WandSparkles,
    Settings,
    Trash,
    Lock,
    Minimize,
    Moon,
    Sun,
    Plus,
    Search,
    X,
    Tag,
    GitMerge,
    ArrowUpDown,
    Sparkles,
    Copy,
    Check,
    Eye,
    EyeOff,
    ExternalLink,
    PenLine,
    History,
    ChevronDown,
    ChevronUp,
    RotateCcw,
    RefreshCw,
    SlidersHorizontal,
    ArrowRight,
    LoaderCircle,
    ShieldAlert,
    Download,
    Upload,
    FileUp,
    Palette,
    Shield,
    Monitor,
    Minus,
    Maximize,
    ClipboardCheck,
    TriangleAlert,
    BellOff,
    BellRing,
    CircleCheck,
    CopyCheck,
    ShieldOff,
    ClipboardPaste,
    Scissors,
    WholeWord,
    ArrowLeft,
    Github,
    Telegram,
}

impl Icon {
    pub const ALL: [Icon; 58] = [
        Icon::KeyRound,
        Icon::Star,
        Icon::ShieldCheck,
        Icon::Globe,
        Icon::FileText,
        Icon::CreditCard,
        Icon::UserCheck,
        Icon::HeartPulse,
        Icon::WandSparkles,
        Icon::Settings,
        Icon::Trash,
        Icon::Lock,
        Icon::Minimize,
        Icon::Moon,
        Icon::Sun,
        Icon::Plus,
        Icon::Search,
        Icon::X,
        Icon::Tag,
        Icon::GitMerge,
        Icon::ArrowUpDown,
        Icon::Sparkles,
        Icon::Copy,
        Icon::Check,
        Icon::Eye,
        Icon::EyeOff,
        Icon::ExternalLink,
        Icon::PenLine,
        Icon::History,
        Icon::ChevronDown,
        Icon::ChevronUp,
        Icon::RotateCcw,
        Icon::RefreshCw,
        Icon::SlidersHorizontal,
        Icon::ArrowRight,
        Icon::LoaderCircle,
        Icon::ShieldAlert,
        Icon::Download,
        Icon::Upload,
        Icon::FileUp,
        Icon::Palette,
        Icon::Shield,
        Icon::Monitor,
        Icon::Minus,
        Icon::Maximize,
        Icon::ClipboardCheck,
        Icon::TriangleAlert,
        Icon::BellOff,
        Icon::BellRing,
        Icon::CircleCheck,
        Icon::CopyCheck,
        Icon::ShieldOff,
        Icon::ClipboardPaste,
        Icon::Scissors,
        Icon::WholeWord,
        Icon::ArrowLeft,
        Icon::Github,
        Icon::Telegram,
    ];

    fn is_brand(self) -> bool {
        matches!(self, Icon::Github | Icon::Telegram)
    }
}

struct Geometry {
    subs: Vec<svg::Subpath>,
    /// Triangles per subpath (filled icons only).
    tris: Vec<Vec<[u32; 3]>>,
}

fn geometry(icon: Icon) -> std::sync::Arc<Geometry> {
    static CACHE: OnceLock<Mutex<HashMap<Icon, std::sync::Arc<Geometry>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(icon)
        .or_insert_with(|| {
            let subs = svg::parse(data::markup(icon));
            let tris = if icon.is_brand() {
                subs.iter().map(|s| svg::triangulate(&s.points)).collect()
            } else {
                Vec::new()
            };
            std::sync::Arc::new(Geometry { subs, tris })
        })
        .clone()
}

/// Paint `icon` into the square `rect`. Outline icons use a 2/24
/// stroke with round caps and joins; `fill` paints the outline
/// filled too (the favourite star). Brand marks are filled: the
/// first subpath in `color`, later ones (holes) in `hole`. Each icon
/// casts the same soft drop shadow as text.
pub fn paint(painter: &Painter, rect: Rect, icon: Icon, color: Color32, fill: bool, hole: Color32) {
    if let Some(shadow) = TextDepth::icon_shadow(painter.ctx(), color) {
        for (offset, k) in step_offsets(painter.ctx().pixels_per_point())
            .into_iter()
            .rev()
        {
            draw(
                painter,
                rect.translate(offset),
                icon,
                shadow.gamma_multiply(k),
                fill,
                None,
            );
        }
    }
    draw(painter, rect, icon, color, fill, Some(hole));
}

/// One pass of `paint`; `hole: None` draws the silhouette only.
fn draw(
    painter: &Painter,
    rect: Rect,
    icon: Icon,
    color: Color32,
    fill: bool,
    hole: Option<Color32>,
) {
    let g = geometry(icon);
    let s = rect.width().min(rect.height()) / 24.0;
    let origin = rect.center() - eframe::egui::vec2(12.0 * s, 12.0 * s);
    let map = |p: [f32; 2]| Pos2::new(origin.x + p[0] * s, origin.y + p[1] * s);
    if icon.is_brand() {
        for (k, (sub, tris)) in g.subs.iter().zip(&g.tris).enumerate() {
            let c = match (k, hole) {
                (0, _) => color,
                (_, Some(h)) => h,
                (_, None) => break,
            };
            let mut mesh = Mesh::default();
            for p in &sub.points {
                mesh.colored_vertex(map(*p), c);
            }
            for t in tris {
                mesh.add_triangle(t[0], t[1], t[2]);
            }
            painter.add(Shape::mesh(mesh));
        }
        return;
    }
    let w = (2.0 * s).max(1.0);
    let silhouette = hole.is_none();
    for sub in &g.subs {
        let pts: Vec<Pos2> = sub.points.iter().map(|p| map(*p)).collect();
        if fill && sub.closed && pts.len() > 2 {
            let mut mesh = Mesh::default();
            let c = pts
                .iter()
                .fold(eframe::egui::Vec2::ZERO, |acc, p| acc + p.to_vec2())
                / pts.len() as f32;
            mesh.colored_vertex(c.to_pos2(), color);
            for p in &pts {
                mesh.colored_vertex(*p, color);
            }
            let n = pts.len() as u32;
            for i in 0..n {
                mesh.add_triangle(0, 1 + i, 1 + (i + 1) % n);
            }
            painter.add(Shape::mesh(mesh));
            if silhouette {
                continue;
            }
        }
        if pts.len() == 1 {
            painter.circle_filled(pts[0], w / 2.0, color);
            continue;
        }
        let stroke = Stroke::new(w, color);
        if sub.closed {
            painter.add(Shape::closed_line(pts.clone(), stroke));
        } else {
            painter.add(Shape::line(pts.clone(), stroke));
        }
        // Round joins and caps; a translucent shadow skips them so
        // the overlaps don't show as darker beads.
        if !silhouette {
            for p in &pts {
                painter.circle_filled(*p, w / 2.0, color);
            }
        }
    }
}

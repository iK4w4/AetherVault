//! The icon set: lucide outlines drawn as round-capped strokes, and
//! the two brand marks drawn filled. Geometry is parsed once.

mod data;
pub mod svg;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use eframe::egui::{epaint::Mesh, Color32, Painter, Pos2, Rect, Shape, Stroke, Vec2};

use super::depth::TextDepth;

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

    /// Human-readable name for screen readers: the accessible name
    /// of an icon-only button with no tooltip. The old fallback was
    /// the Rust enum name ("EyeOff", "X"), which a screen reader
    /// reads out verbatim — "Hide" and "Close" are what the user
    /// actually hears now. A tooltip or label still wins over this.
    pub fn accessible_name(self) -> &'static str {
        match self {
            Icon::KeyRound => "Key",
            Icon::Star => "Favorite",
            Icon::ShieldCheck => "Protected",
            Icon::Globe => "Website",
            Icon::FileText => "Note",
            Icon::CreditCard => "Card",
            Icon::UserCheck => "Username",
            Icon::HeartPulse => "Health",
            Icon::WandSparkles => "Generate",
            Icon::Settings => "Settings",
            Icon::Trash => "Delete",
            Icon::Lock => "Lock",
            Icon::Minimize => "Minimize",
            Icon::Moon => "Dark mode",
            Icon::Sun => "Light mode",
            Icon::Plus => "Add",
            Icon::Search => "Search",
            Icon::X => "Close",
            Icon::Tag => "Tag",
            Icon::GitMerge => "Merge",
            Icon::ArrowUpDown => "Sort",
            Icon::Sparkles => "Improve",
            Icon::Copy => "Copy",
            Icon::Check => "Done",
            Icon::Eye => "Show",
            Icon::EyeOff => "Hide",
            Icon::ExternalLink => "Open link",
            Icon::PenLine => "Edit",
            Icon::History => "History",
            Icon::ChevronDown => "Expand",
            Icon::ChevronUp => "Collapse",
            Icon::RotateCcw => "Reset",
            Icon::RefreshCw => "Regenerate",
            Icon::SlidersHorizontal => "Options",
            Icon::ArrowRight => "Next",
            Icon::LoaderCircle => "Loading",
            Icon::ShieldAlert => "Warning",
            Icon::Download => "Download",
            Icon::Upload => "Upload",
            Icon::FileUp => "Import file",
            Icon::Palette => "Appearance",
            Icon::Shield => "Security",
            Icon::Monitor => "System",
            Icon::Minus => "Decrease",
            Icon::Maximize => "Maximize",
            Icon::ClipboardCheck => "Copied",
            Icon::TriangleAlert => "Alert",
            Icon::BellOff => "Mute notifications",
            Icon::BellRing => "Notifications",
            Icon::CircleCheck => "Success",
            Icon::CopyCheck => "Copied",
            Icon::ShieldOff => "Unprotected",
            Icon::ClipboardPaste => "Paste",
            Icon::Scissors => "Cut",
            Icon::WholeWord => "Whole word",
            Icon::ArrowLeft => "Back",
            Icon::Github => "GitHub",
            Icon::Telegram => "Telegram",
        }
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
            let mut subs = svg::parse(data::markup(icon));
            for sub in &mut subs {
                clean(&mut sub.points, sub.closed);
            }
            // Brand marks and any closed outline (the filled star)
            // are painted as feathered filled meshes.
            let tris = subs
                .iter()
                .map(|s| {
                    if icon.is_brand() || s.closed {
                        svg::triangulate(&s.points)
                    } else {
                        Vec::new()
                    }
                })
                .collect();
            std::sync::Arc::new(Geometry { subs, tris })
        })
        .clone()
}

/// Drop consecutive duplicate points (arc joins repeat endpoints);
/// a zero-length edge would poison the feather normals and the
/// stroke joins.
fn clean(points: &mut Vec<[f32; 2]>, closed: bool) {
    points.dedup_by(|a, b| (a[0] - b[0]).abs() < 1e-4 && (a[1] - b[1]).abs() < 1e-4);
    if closed && points.len() > 1 {
        let (first, last) = (points[0], points[points.len() - 1]);
        if (first[0] - last[0]).abs() < 1e-4 && (first[1] - last[1]).abs() < 1e-4 {
            points.pop();
        }
    }
}

/// Fill a polygon as a mesh with a feathered edge: the boundary
/// ring is pulled in by half the feather at full colour and an
/// outer ring pushed out by half fades to transparent, the same
/// anti-aliasing egui's own tessellator gives filled shapes. A
/// plain mesh has hard aliased edges, worst on the small filled
/// brand marks. `feather` is in points (one device pixel).
pub(crate) fn feathered_polygon(
    painter: &Painter,
    pts: &[Pos2],
    tris: &[[u32; 3]],
    feather: f32,
    color: &dyn Fn(Pos2) -> Color32,
) {
    let n = pts.len();
    if n < 3 || tris.is_empty() {
        return;
    }
    // Winding decides which side of each edge is outside.
    let area: f32 = (0..n)
        .map(|i| {
            let (a, b) = (pts[i], pts[(i + 1) % n]);
            a.x * b.y - b.x * a.y
        })
        .sum();
    let sign = if area >= 0.0 { 1.0 } else { -1.0 };
    let edge_normal = |a: Pos2, b: Pos2| {
        let d = b - a;
        let len = d.length();
        if len < 1e-6 {
            Vec2::ZERO
        } else {
            Vec2::new(sign * d.y, -sign * d.x) / len
        }
    };
    let mut mesh = Mesh::default();
    for i in 0..n {
        let p = pts[i];
        let n1 = edge_normal(pts[(i + n - 1) % n], p);
        let n2 = edge_normal(p, pts[(i + 1) % n]);
        let miter = n1 + n2;
        let miter = if miter.length() < 1e-6 {
            n2
        } else {
            miter.normalized()
        };
        // Stretch along the miter so the feather keeps its width
        // across the edge; clamped so sharp notches don't spike.
        let stretch = (1.0 / miter.dot(n2).max(0.4)).min(2.5);
        let dm = miter * (0.5 * feather * stretch);
        mesh.colored_vertex(p - dm, color(p));
        mesh.colored_vertex(p + dm, Color32::TRANSPARENT);
    }
    for t in tris {
        mesh.add_triangle(t[0] * 2, t[1] * 2, t[2] * 2);
    }
    for i in 0..n as u32 {
        let j = (i + 1) % n as u32;
        mesh.add_triangle(i * 2, j * 2, j * 2 + 1);
        mesh.add_triangle(i * 2, j * 2 + 1, i * 2 + 1);
    }
    painter.add(Shape::mesh(mesh));
}

/// Paint `icon` into the square `rect`. Outline icons use a 2/24
/// stroke with round caps and joins; `fill` paints the outline
/// filled too (the favourite star). Brand marks are filled: the
/// first subpath in `color`, later ones (holes) in `hole`.
pub fn paint(painter: &Painter, rect: Rect, icon: Icon, color: Color32, fill: bool, hole: Color32) {
    let ppp = painter.ctx().pixels_per_point().max(0.5);
    // One soft shadow copy, offset a fraction of a pixel and well
    // under half strength. The two whole-pixel text steps at 60%
    // doubled every icon edge into a rough staircase: an icon
    // stroke is ~1.3 device pixels, so the shadow was nearly as
    // dark as the stroke and exactly one pixel off it.
    if let Some(shadow) = TextDepth::icon_shadow(painter.ctx(), color) {
        let offset = Vec2::new(0.3, 0.75) / ppp;
        draw(
            painter,
            rect.translate(offset),
            icon,
            shadow.gamma_multiply(0.25),
            fill,
            None,
            ppp,
        );
    }
    draw(painter, rect, icon, color, fill, Some(hole), ppp);
}

/// One pass of `paint`; `hole: None` draws the silhouette only.
fn draw(
    painter: &Painter,
    rect: Rect,
    icon: Icon,
    color: Color32,
    fill: bool,
    hole: Option<Color32>,
    ppp: f32,
) {
    let g = geometry(icon);
    let s = rect.width().min(rect.height()) / 24.0;
    let origin = rect.center() - Vec2::splat(12.0 * s);
    let map = |p: [f32; 2]| Pos2::new(origin.x + p[0] * s, origin.y + p[1] * s);
    let feather = 1.0 / ppp;
    if icon.is_brand() {
        for (k, (sub, tris)) in g.subs.iter().zip(&g.tris).enumerate() {
            let c = match (k, hole) {
                (0, _) => color,
                (_, Some(h)) => h,
                (_, None) => break,
            };
            let pts: Vec<Pos2> = sub.points.iter().map(|p| map(*p)).collect();
            feathered_polygon(painter, &pts, tris, feather, &|_| c);
        }
        return;
    }
    // 2/24 of the icon, but never under ~1.25 device pixels: a
    // thinner stroke is all feather and no core, so it washes out
    // and the shadow edge takes over.
    let w = (2.0 * s).max(1.25 / ppp);
    let silhouette = hole.is_none();
    for (sub, tris) in g.subs.iter().zip(&g.tris) {
        let pts: Vec<Pos2> = sub.points.iter().map(|p| map(*p)).collect();
        if fill && sub.closed && pts.len() > 2 {
            feathered_polygon(painter, &pts, tris, feather, &|_| color);
            if silhouette {
                continue;
            }
        }
        if pts.len() == 1 {
            painter.circle_filled(pts[0], w / 2.0, color);
            continue;
        }
        if pts.is_empty() {
            continue;
        }
        let stroke = Stroke::new(w, color);
        if sub.closed {
            painter.add(Shape::closed_line(pts.clone(), stroke));
        } else {
            painter.add(Shape::line(pts.clone(), stroke));
        }
        // Round caps and joins (egui strokes join with a plain
        // miter). Only where the path actually turns: a disc on
        // every flattened curve point is wasted tessellation, and
        // with a translucent colour the overlaps bead. A
        // translucent shadow skips them entirely so its overlaps
        // don't show as darker beads.
        if !silhouette {
            let n = pts.len();
            for i in 0..n {
                let cap = !sub.closed && (i == 0 || i == n - 1);
                let turn = if sub.closed || (i > 0 && i + 1 < n) {
                    let d1 = (pts[i] - pts[(i + n - 1) % n]).normalized();
                    let d2 = (pts[(i + 1) % n] - pts[i]).normalized();
                    d1.dot(d2) < 0.94
                } else {
                    false
                };
                if cap || turn {
                    painter.circle_filled(pts[i], w / 2.0, color);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Icon;

    #[test]
    fn accessible_names_are_human_readable() {
        // Every icon gets a non-empty name, and the ones whose
        // Debug name leaked to screen readers before ("EyeOff",
        // "X", "Check") now read as plain words.
        assert_eq!(Icon::ALL.len(), 58);
        for icon in Icon::ALL {
            let name = icon.accessible_name();
            assert!(!name.is_empty(), "{icon:?} has an empty accessible name");
            assert!(
                !name[1..].chars().any(char::is_uppercase)
                    || name == "GitHub"
                    || name == "Telegram",
                "{icon:?} name {name:?} still looks like a code identifier"
            );
        }
        assert_eq!(Icon::EyeOff.accessible_name(), "Hide");
        assert_eq!(Icon::Eye.accessible_name(), "Show");
        assert_eq!(Icon::X.accessible_name(), "Close");
        assert_eq!(Icon::Trash.accessible_name(), "Delete");
        assert_eq!(Icon::RefreshCw.accessible_name(), "Regenerate");
        assert_eq!(Icon::ExternalLink.accessible_name(), "Open link");
    }
}

//! A small SVG geometry reader for the icon set: path data (all
//! commands, arcs included), circle, ellipse, rect (rounded), line,
//! polyline, polygon — flattened to polylines in icon units.

#[derive(Debug, Clone)]
pub struct Subpath {
    pub points: Vec<[f32; 2]>,
    pub closed: bool,
}

/// Flattening density: roughly one segment per icon unit of
/// curve, so big curves (brand-mark circles, the globe) stay
/// round when zoomed without drowning small details in points
/// that tessellate every frame. A fixed 10 left visible facets
/// on the big curves; a fixed 18 doubled the point count.
fn curve_steps(control_len: f32) -> usize {
    (control_len.ceil() as usize).clamp(6, 28)
}

fn dist(a: [f32; 2], b: [f32; 2]) -> f32 {
    ((a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2)).sqrt()
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let key = format!(" {name}=\"");
    let start = tag.find(&key)? + key.len();
    let end = tag[start..].find('"')? + start;
    Some(&tag[start..end])
}

fn num_attr(tag: &str, name: &str) -> f32 {
    attr(tag, name).and_then(|v| v.parse().ok()).unwrap_or(0.0)
}

/// Every element of `markup`, flattened.
pub fn parse(markup: &str) -> Vec<Subpath> {
    let mut out = Vec::new();
    let mut rest = markup;
    while let Some(open) = rest.find('<') {
        let close = rest[open..].find("/>").map_or(rest.len(), |c| open + c);
        let tag = &rest[open..close];
        let name = tag[1..].split_whitespace().next().unwrap_or("");
        match name {
            "path" => out.extend(path(attr(tag, "d").unwrap_or(""))),
            "circle" => {
                let r = num_attr(tag, "r");
                out.push(ellipse(num_attr(tag, "cx"), num_attr(tag, "cy"), r, r));
            }
            "ellipse" => out.push(ellipse(
                num_attr(tag, "cx"),
                num_attr(tag, "cy"),
                num_attr(tag, "rx"),
                num_attr(tag, "ry"),
            )),
            "rect" => out.push(rect(tag)),
            "line" => out.push(Subpath {
                points: vec![
                    [num_attr(tag, "x1"), num_attr(tag, "y1")],
                    [num_attr(tag, "x2"), num_attr(tag, "y2")],
                ],
                closed: false,
            }),
            "polyline" | "polygon" => {
                let nums = numbers(attr(tag, "points").unwrap_or(""));
                out.push(Subpath {
                    points: nums
                        .chunks(2)
                        .filter(|c| c.len() == 2)
                        .map(|c| [c[0], c[1]])
                        .collect(),
                    closed: name == "polygon",
                });
            }
            _ => {}
        }
        rest = &rest[(close + 2).min(rest.len())..];
    }
    out
}

fn ellipse(cx: f32, cy: f32, rx: f32, ry: f32) -> Subpath {
    let n = curve_steps(std::f32::consts::TAU * rx.max(ry)).clamp(16, 64);
    Subpath {
        points: (0..n)
            .map(|i| {
                let t = i as f32 / n as f32 * std::f32::consts::TAU;
                [cx + rx * t.cos(), cy + ry * t.sin()]
            })
            .collect(),
        closed: true,
    }
}

fn rect(tag: &str) -> Subpath {
    let (x, y, w, h) = (
        num_attr(tag, "x"),
        num_attr(tag, "y"),
        num_attr(tag, "width"),
        num_attr(tag, "height"),
    );
    let rx = attr(tag, "rx")
        .and_then(|v| v.parse().ok())
        .or_else(|| attr(tag, "ry").and_then(|v| v.parse().ok()))
        .unwrap_or(0.0f32);
    let r = rx.min(w / 2.0).min(h / 2.0);
    if r <= 0.0 {
        return Subpath {
            points: vec![[x, y], [x + w, y], [x + w, y + h], [x, y + h]],
            closed: true,
        };
    }
    let mut pts = Vec::new();
    let corners = [
        (x + w - r, y + r, -90.0f32),
        (x + w - r, y + h - r, 0.0),
        (x + r, y + h - r, 90.0),
        (x + r, y + r, 180.0),
    ];
    let corner_steps = curve_steps(r * std::f32::consts::FRAC_PI_2).clamp(3, 10);
    for (cx, cy, start) in corners {
        for i in 0..=corner_steps {
            let a = (start + 90.0 * i as f32 / corner_steps as f32).to_radians();
            pts.push([cx + r * a.cos(), cy + r * a.sin()]);
        }
    }
    Subpath {
        points: pts,
        closed: true,
    }
}

/// Numbers in SVG syntax: "1.5-2.5.5e1" → [1.5, -2.5, 0.5e1 …].
fn numbers(s: &str) -> Vec<f32> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'-' || c == b'+' || c == b'.' || c.is_ascii_digit() {
            let start = i;
            let mut seen_dot = c == b'.';
            let mut seen_e = false;
            i += 1;
            while i < b.len() {
                let d = b[i];
                if d.is_ascii_digit() {
                    i += 1;
                } else if d == b'.' && !seen_dot && !seen_e {
                    seen_dot = true;
                    i += 1;
                } else if (d == b'e' || d == b'E') && !seen_e {
                    seen_e = true;
                    i += 1;
                    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
                        i += 1;
                    }
                } else {
                    break;
                }
            }
            if let Ok(v) = s[start..i].parse() {
                out.push(v);
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Arc flags are single characters and may be written without
/// separators ("a1 1 0 01.5 1"): read them one digit at a time.
fn arc_args(s: &str) -> Vec<f32> {
    let mut out = Vec::new();
    let mut rest = s;
    loop {
        let trimmed = rest.trim_start_matches([' ', ',', '\n', '\t']);
        if trimmed.is_empty() {
            break;
        }
        let slot = out.len() % 7;
        if slot == 3 || slot == 4 {
            let flag = trimmed.as_bytes()[0];
            out.push(if flag == b'1' { 1.0 } else { 0.0 });
            rest = &trimmed[1..];
            continue;
        }
        let nums = numbers(trimmed);
        let Some(&first) = nums.first() else { break };
        out.push(first);
        // Advance past exactly that number.
        let mut j = 0;
        let tb = trimmed.as_bytes();
        if j < tb.len() && (tb[j] == b'-' || tb[j] == b'+') {
            j += 1;
        }
        let mut seen_dot = false;
        while j < tb.len() && (tb[j].is_ascii_digit() || (tb[j] == b'.' && !seen_dot)) {
            seen_dot |= tb[j] == b'.';
            j += 1;
        }
        if j < tb.len() && (tb[j] == b'e' || tb[j] == b'E') {
            j += 1;
            if j < tb.len() && (tb[j] == b'-' || tb[j] == b'+') {
                j += 1;
            }
            while j < tb.len() && tb[j].is_ascii_digit() {
                j += 1;
            }
        }
        rest = &trimmed[j.max(1)..];
    }
    out
}

fn path(d: &str) -> Vec<Subpath> {
    let mut subs: Vec<Subpath> = Vec::new();
    let mut cur: Vec<[f32; 2]> = Vec::new();
    let (mut x, mut y) = (0.0f32, 0.0f32);
    let (mut sx, mut sy) = (0.0f32, 0.0f32);
    let mut last_ctrl: Option<[f32; 2]> = None;
    let mut last_cmd = b' ';
    let bytes = d.as_bytes();
    let mut i = 0;
    let flush = |cur: &mut Vec<[f32; 2]>, subs: &mut Vec<Subpath>, closed: bool| {
        if cur.len() > 1 || (cur.len() == 1 && !closed) {
            subs.push(Subpath {
                points: std::mem::take(cur),
                closed,
            });
        } else {
            cur.clear();
        }
    };
    while i < bytes.len() {
        let cmd = bytes[i];
        if !cmd.is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len()
            && !(bytes[end].is_ascii_alphabetic() && bytes[end] != b'e' && bytes[end] != b'E')
        {
            end += 1;
        }
        let arg_text = &d[start..end];
        i = end;
        let rel = cmd.is_ascii_lowercase();
        let up = cmd.to_ascii_uppercase();
        let args = if up == b'A' {
            arc_args(arg_text)
        } else {
            numbers(arg_text)
        };
        let (ox, oy) = (if rel { x } else { 0.0 }, if rel { y } else { 0.0 });
        // A drawing command right after Z continues from the start point.
        if up != b'M' && up != b'Z' && cur.is_empty() {
            cur.push([x, y]);
        }
        match up {
            b'M' => {
                flush(&mut cur, &mut subs, false);
                for (k, c) in args.chunks(2).filter(|c| c.len() == 2).enumerate() {
                    let (nx, ny) = (
                        if rel { x } else { 0.0 } + c[0],
                        if rel { y } else { 0.0 } + c[1],
                    );
                    x = nx;
                    y = ny;
                    if k == 0 {
                        sx = x;
                        sy = y;
                    }
                    cur.push([x, y]);
                }
                last_ctrl = None;
            }
            b'L' => {
                for c in args.chunks(2).filter(|c| c.len() == 2) {
                    x = if rel { x } else { 0.0 } + c[0];
                    y = if rel { y } else { 0.0 } + c[1];
                    cur.push([x, y]);
                }
                last_ctrl = None;
            }
            b'H' => {
                for v in &args {
                    x = if rel { x } else { 0.0 } + v;
                    cur.push([x, y]);
                }
                last_ctrl = None;
            }
            b'V' => {
                for v in &args {
                    y = if rel { y } else { 0.0 } + v;
                    cur.push([x, y]);
                }
                last_ctrl = None;
            }
            b'C' | b'S' => {
                let n = if up == b'C' { 6 } else { 4 };
                for c in args.chunks(n).filter(|c| c.len() == n) {
                    let (bx, by) = (if rel { x } else { 0.0 }, if rel { y } else { 0.0 });
                    let (c1, c2, p) = if up == b'C' {
                        (
                            [bx + c[0], by + c[1]],
                            [bx + c[2], by + c[3]],
                            [bx + c[4], by + c[5]],
                        )
                    } else {
                        let c1 = match (last_ctrl, matches!(last_cmd, b'C' | b'S')) {
                            (Some(lc), true) => [2.0 * x - lc[0], 2.0 * y - lc[1]],
                            _ => [x, y],
                        };
                        (c1, [bx + c[0], by + c[1]], [bx + c[2], by + c[3]])
                    };
                    let p0 = [x, y];
                    let steps = curve_steps(dist(p0, c1) + dist(c1, c2) + dist(c2, p));
                    for s in 1..=steps {
                        let t = s as f32 / steps as f32;
                        let mt = 1.0 - t;
                        let a = mt * mt * mt;
                        let b = 3.0 * mt * mt * t;
                        let cc = 3.0 * mt * t * t;
                        let dd = t * t * t;
                        cur.push([
                            a * p0[0] + b * c1[0] + cc * c2[0] + dd * p[0],
                            a * p0[1] + b * c1[1] + cc * c2[1] + dd * p[1],
                        ]);
                    }
                    x = p[0];
                    y = p[1];
                    last_ctrl = Some(c2);
                    last_cmd = up;
                }
            }
            b'Q' | b'T' => {
                let n = if up == b'Q' { 4 } else { 2 };
                for c in args.chunks(n).filter(|c| c.len() == n) {
                    let (bx, by) = (if rel { x } else { 0.0 }, if rel { y } else { 0.0 });
                    let (q, p) = if up == b'Q' {
                        ([bx + c[0], by + c[1]], [bx + c[2], by + c[3]])
                    } else {
                        let q = match (last_ctrl, matches!(last_cmd, b'Q' | b'T')) {
                            (Some(lc), true) => [2.0 * x - lc[0], 2.0 * y - lc[1]],
                            _ => [x, y],
                        };
                        (q, [bx + c[0], by + c[1]])
                    };
                    let p0 = [x, y];
                    let steps = curve_steps(dist(p0, q) + dist(q, p));
                    for s in 1..=steps {
                        let t = s as f32 / steps as f32;
                        let mt = 1.0 - t;
                        cur.push([
                            mt * mt * p0[0] + 2.0 * mt * t * q[0] + t * t * p[0],
                            mt * mt * p0[1] + 2.0 * mt * t * q[1] + t * t * p[1],
                        ]);
                    }
                    x = p[0];
                    y = p[1];
                    last_ctrl = Some(q);
                    last_cmd = up;
                }
            }
            b'A' => {
                for c in args.chunks(7).filter(|c| c.len() == 7) {
                    let p = [ox + c[5], oy + c[6]];
                    let p = if rel { [x + c[5], y + c[6]] } else { p };
                    arc(
                        &mut cur,
                        [x, y],
                        c[0],
                        c[1],
                        c[2],
                        c[3] != 0.0,
                        c[4] != 0.0,
                        p,
                    );
                    x = p[0];
                    y = p[1];
                }
                last_ctrl = None;
            }
            b'Z' => {
                flush(&mut cur, &mut subs, true);
                x = sx;
                y = sy;
                last_ctrl = None;
            }
            _ => {}
        }
        if !matches!(up, b'C' | b'S' | b'Q' | b'T') {
            last_cmd = up;
        }
    }
    flush(&mut cur, &mut subs, false);
    subs
}

/// Endpoint-parameterised arc → points (SVG implementation notes F.6).
#[allow(clippy::too_many_arguments)]
fn arc(
    out: &mut Vec<[f32; 2]>,
    p0: [f32; 2],
    rx: f32,
    ry: f32,
    angle_deg: f32,
    large: bool,
    sweep: bool,
    p1: [f32; 2],
) {
    let (mut rx, mut ry) = (rx.abs(), ry.abs());
    if rx == 0.0 || ry == 0.0 || (p0[0] == p1[0] && p0[1] == p1[1]) {
        out.push(p1);
        return;
    }
    let phi = angle_deg.to_radians();
    let (cos, sin) = (phi.cos(), phi.sin());
    let dx = (p0[0] - p1[0]) / 2.0;
    let dy = (p0[1] - p1[1]) / 2.0;
    let x1 = cos * dx + sin * dy;
    let y1 = -sin * dx + cos * dy;
    let lambda = (x1 * x1) / (rx * rx) + (y1 * y1) / (ry * ry);
    if lambda > 1.0 {
        rx *= lambda.sqrt();
        ry *= lambda.sqrt();
    }
    let num = rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1;
    let den = rx * rx * y1 * y1 + ry * ry * x1 * x1;
    let mut coef = (num / den).max(0.0).sqrt();
    if large == sweep {
        coef = -coef;
    }
    let cx1 = coef * rx * y1 / ry;
    let cy1 = -coef * ry * x1 / rx;
    let cx = cos * cx1 - sin * cy1 + (p0[0] + p1[0]) / 2.0;
    let cy = sin * cx1 + cos * cy1 + (p0[1] + p1[1]) / 2.0;
    let angle = |ux: f32, uy: f32, vx: f32, vy: f32| (ux * vy - uy * vx).atan2(ux * vx + uy * vy);
    let theta1 = angle(1.0, 0.0, (x1 - cx1) / rx, (y1 - cy1) / ry);
    let mut delta = angle(
        (x1 - cx1) / rx,
        (y1 - cy1) / ry,
        (-x1 - cx1) / rx,
        (-y1 - cy1) / ry,
    );
    if !sweep && delta > 0.0 {
        delta -= std::f32::consts::TAU;
    } else if sweep && delta < 0.0 {
        delta += std::f32::consts::TAU;
    }
    let steps = curve_steps(delta.abs() * rx.max(ry)).clamp(2, 64);
    for s in 1..=steps {
        let t = theta1 + delta * s as f32 / steps as f32;
        let (ct, st) = (t.cos(), t.sin());
        out.push([
            cos * rx * ct - sin * ry * st + cx,
            sin * rx * ct + cos * ry * st + cy,
        ]);
    }
}

/// Ear-clipping triangulation of one simple polygon. Returns index
/// triples into `pts`.
pub fn triangulate(pts: &[[f32; 2]]) -> Vec<[u32; 3]> {
    let n = pts.len();
    if n < 3 {
        return Vec::new();
    }
    let area: f32 = (0..n)
        .map(|i| {
            let (a, b) = (pts[i], pts[(i + 1) % n]);
            a[0] * b[1] - b[0] * a[1]
        })
        .sum();
    let ccw = area > 0.0;
    let mut idx: Vec<usize> = (0..n).collect();
    let mut tris = Vec::new();
    let cross = |o: [f32; 2], a: [f32; 2], b: [f32; 2]| {
        (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])
    };
    let mut guard = 0;
    while idx.len() > 3 && guard < n * n {
        guard += 1;
        let m = idx.len();
        let mut clipped = false;
        for k in 0..m {
            let (ia, ib, ic) = (idx[(k + m - 1) % m], idx[k], idx[(k + 1) % m]);
            let (a, b, c) = (pts[ia], pts[ib], pts[ic]);
            let c_val = cross(a, b, c);
            let convex = if ccw { c_val > 0.0 } else { c_val < 0.0 };
            if !convex {
                continue;
            }
            let inside = idx.iter().any(|&j| {
                if j == ia || j == ib || j == ic {
                    return false;
                }
                let p = pts[j];
                let (d1, d2, d3) = (cross(a, b, p), cross(b, c, p), cross(c, a, p));
                let neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
                let pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
                !(neg && pos)
            });
            if inside {
                continue;
            }
            tris.push([ia as u32, ib as u32, ic as u32]);
            idx.remove(k);
            clipped = true;
            break;
        }
        if !clipped {
            break;
        }
    }
    if idx.len() == 3 {
        tris.push([idx[0] as u32, idx[1] as u32, idx[2] as u32]);
    }
    tris
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_command_family() {
        let subs = parse(
            r#"<path d="M5 6v4"/> <circle cx="12" cy="12" r="3"/> <path d="m14 7 3 3a1 1 0 0 1-2 0z"/>"#,
        );
        assert_eq!(subs.len(), 3);
        assert_eq!(subs[0].points, vec![[5.0, 6.0], [5.0, 10.0]]);
        assert!(subs[1].closed && subs[2].closed);
    }

    #[test]
    fn every_icon_parses_to_geometry() {
        for icon in super::super::Icon::ALL {
            assert!(
                !parse(super::super::data::markup(icon)).is_empty(),
                "{icon:?}"
            );
        }
    }

    #[test]
    fn triangulates_a_square() {
        assert_eq!(
            triangulate(&[[0.0, 0.0], [1.0, 0.0], [1.0, 1.0], [0.0, 1.0]]).len(),
            2
        );
    }
}

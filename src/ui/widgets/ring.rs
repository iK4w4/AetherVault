//! A circular progress ring (TOTP countdown, vault score).

use eframe::egui::{Color32, Painter, Pos2, Shape, Stroke};

/// `progress` 0..=1, drawn clockwise from 12 o'clock.
pub fn ring(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    width: f32,
    track: Color32,
    color: Color32,
    progress: f32,
) {
    painter.circle_stroke(center, radius, Stroke::new(width, track));
    let p = progress.clamp(0.0, 1.0);
    if p <= 0.0 {
        return;
    }
    let n = (64.0 * p).ceil().max(2.0) as usize;
    let start = -std::f32::consts::FRAC_PI_2;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = start + std::f32::consts::TAU * p * i as f32 / n as f32;
            center + eframe::egui::vec2(a.cos(), a.sin()) * radius
        })
        .collect();
    let (first, last) = (pts[0], pts[pts.len() - 1]);
    painter.add(Shape::line(pts, Stroke::new(width, color)));
    // Round caps.
    painter.circle_filled(first, width / 2.0, color);
    painter.circle_filled(last, width / 2.0, color);
}

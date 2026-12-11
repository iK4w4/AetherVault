//! Fonts: Plus Jakarta Sans (UI) and JetBrains Mono (secrets, codes,
//! counts), both variable fonts embedded once and instanced per
//! weight. On Windows the system's Segoe UI is appended as a glyph
//! fallback (Arabic/Persian and other scripts in user data).

use std::sync::Arc;

use eframe::egui::{
    self,
    epaint::text::{FontData, FontDefinitions, FontTweak, VariationCoords},
    FontFamily, FontId,
};

const JAKARTA: &[u8] = include_bytes!("../../assets/PlusJakartaSans-var.ttf");
const MONO: &[u8] = include_bytes!("../../assets/JetBrainsMono-var.ttf");

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Weight {
    Regular,
    Medium,
    SemiBold,
    Bold,
}

impl Weight {
    fn value(self) -> f32 {
        match self {
            Weight::Regular => 400.0,
            Weight::Medium => 500.0,
            Weight::SemiBold => 600.0,
            Weight::Bold => 700.0,
        }
    }

    fn key(self) -> &'static str {
        match self {
            Weight::Regular => "400",
            Weight::Medium => "500",
            Weight::SemiBold => "600",
            Weight::Bold => "700",
        }
    }
}

const WEIGHTS: [Weight; 4] = [
    Weight::Regular,
    Weight::Medium,
    Weight::SemiBold,
    Weight::Bold,
];

fn family(prefix: &str, w: Weight) -> FontFamily {
    FontFamily::Name(Arc::from(format!("{prefix}-{}", w.key())))
}

/// UI text at `size` points.
pub fn sans(size: f32, w: Weight) -> FontId {
    FontId::new(size, family("sans", w))
}

/// Monospace (passwords, codes, counts).
pub fn mono(size: f32, w: Weight) -> FontId {
    FontId::new(size, family("mono", w))
}

fn instance(bytes: &'static [u8], w: Weight) -> FontData {
    FontData::from_static(bytes).tweak(FontTweak {
        coords: VariationCoords::new([(b"wght", w.value())]),
        ..FontTweak::default()
    })
}

/// System fonts read from disk as glyph fallback; nothing downloaded.
fn system_fallbacks() -> Vec<(String, Vec<u8>)> {
    let candidates: &[&str] = if cfg!(windows) {
        &[
            "C:\\Windows\\Fonts\\segoeui.ttf",
            "C:\\Windows\\Fonts\\seguisym.ttf",
        ]
    } else {
        &["/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]
    };
    candidates
        .iter()
        .filter_map(|p| std::fs::read(p).ok().map(|b| (p.to_string(), b)))
        .collect()
}

pub fn install(ctx: &egui::Context) {
    let mut defs = FontDefinitions::empty();
    let fallbacks = system_fallbacks();
    for (name, bytes) in &fallbacks {
        defs.font_data
            .insert(name.clone(), Arc::new(FontData::from_owned(bytes.clone())));
    }
    for (prefix, bytes) in [("sans", JAKARTA), ("mono", MONO)] {
        for w in WEIGHTS {
            let key = format!("{prefix}-{}", w.key());
            defs.font_data
                .insert(key.clone(), Arc::new(instance(bytes, w)));
            let mut chain = vec![key];
            chain.extend(fallbacks.iter().map(|(n, _)| n.clone()));
            defs.families.insert(family(prefix, w), chain);
        }
    }
    let base: Vec<String> = std::iter::once("sans-400".to_string())
        .chain(fallbacks.iter().map(|(n, _)| n.clone()))
        .collect();
    defs.families.insert(FontFamily::Proportional, base.clone());
    let mono_base: Vec<String> = std::iter::once("mono-400".to_string())
        .chain(fallbacks.iter().map(|(n, _)| n.clone()))
        .collect();
    defs.families.insert(FontFamily::Monospace, mono_base);
    ctx.set_fonts(defs);
}

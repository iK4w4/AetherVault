//! Colour palettes — 17 in all: Classic plus 16 stacks, each for
//! light and dark. A port of 1.1.0's `palettes.ts`: same slots and
//! mixing arithmetic (JavaScript rounding included). The contrast
//! floors are stricter than 1.1.0's: every text colour clears
//! 4.5:1 on both `bg` and `surface_alt` (see the test at the
//! bottom), which shifted a few Classic values and some derived
//! ones — each Classic shift is noted where it happens.

/// An sRGB colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub [u8; 3]);

impl Rgb {
    pub const WHITE: Rgb = Rgb([255, 255, 255]);
    pub const BLACK: Rgb = Rgb([0, 0, 0]);

    pub const fn hex(v: u32) -> Rgb {
        Rgb([(v >> 16) as u8, (v >> 8) as u8, v as u8])
    }

    pub fn parse(hex: &str) -> Rgb {
        let h = hex.trim().trim_start_matches('#');
        u32::from_str_radix(h, 16)
            .map(Rgb::hex)
            .unwrap_or(Rgb::BLACK)
    }

    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.0[0], self.0[1], self.0[2])
    }

    /// `mixHex(a, b, t)`: per channel `round(a + (b - a) * t)`.
    pub fn mix(self, other: Rgb, t: f64) -> Rgb {
        let c = |a: u8, b: u8| {
            let v = f64::from(a) + (f64::from(b) - f64::from(a)) * t;
            (v + 0.5).floor().clamp(0.0, 255.0) as u8
        };
        Rgb([
            c(self.0[0], other.0[0]),
            c(self.0[1], other.0[1]),
            c(self.0[2], other.0[2]),
        ])
    }

    pub fn luminance(self) -> f64 {
        let lin = |v: u8| {
            let s = f64::from(v) / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(self.0[0]) + 0.7152 * lin(self.0[1]) + 0.0722 * lin(self.0[2])
    }
}

pub fn contrast_ratio(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (a.luminance(), b.luminance());
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Black or white text for a background, by real contrast.
pub fn best_on(bg: Rgb) -> Rgb {
    let ink = Rgb::hex(0x14181f);
    if contrast_ratio(bg, Rgb::WHITE) >= contrast_ratio(bg, ink) {
        Rgb::WHITE
    } else {
        ink
    }
}

/// Push `fg` toward black/white until it clears `floor` on every
/// background in `bgs` (the page and the alternate surface — text
/// sits on both).
fn ensure_contrast(fg: Rgb, bgs: &[Rgb], floor: f64) -> Rgb {
    if bgs.iter().all(|bg| contrast_ratio(fg, *bg) >= floor) {
        return fg;
    }
    let toward = if bgs[0].luminance() > 0.35 {
        Rgb::BLACK
    } else {
        Rgb::WHITE
    };
    let mut out = fg;
    for _ in 0..24 {
        out = out.mix(toward, 0.08);
        if bgs.iter().all(|bg| contrast_ratio(out, *bg) >= floor) {
            break;
        }
    }
    out
}

fn ensure_accent_contrast(fill: Rgb, bgs: &[Rgb]) -> Rgb {
    let ok = |c: Rgb| {
        bgs.iter().all(|bg| contrast_ratio(c, *bg) >= 4.5) && contrast_ratio(c, best_on(c)) >= 4.5
    };
    if ok(fill) {
        return fill;
    }
    let toward = if bgs[0].luminance() > 0.35 {
        Rgb::BLACK
    } else {
        Rgb::WHITE
    };
    let mut out = fill;
    for _ in 0..40 {
        out = out.mix(toward, 0.07);
        if ok(out) {
            break;
        }
    }
    out
}

/// Accent as text on its own soft tint (selected nav/select rows):
/// the plain accent only clears 4.5:1 on `bg`, and the tint moves
/// the background toward the accent, so selected labels sat below
/// the floor. This token is pushed until it clears 4.5:1 on the
/// tint over both surfaces.
fn accent_on_soft(accent: Rgb, alpha: f32, bgs: &[Rgb]) -> Rgb {
    let soft: Vec<Rgb> = bgs
        .iter()
        .map(|bg| bg.mix(accent, f64::from(alpha)))
        .collect();
    ensure_contrast(accent, &soft, 4.5)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot6 {
    Accent2,
    Slate,
}

pub struct PaletteStack {
    pub id: &'static str,
    pub name: &'static str,
    pub slots: [&'static str; 6],
    pub slot6: Slot6,
}

pub const CLASSIC_ID: &str = "classic";

/// Swatches for the Classic card (its real key colours).
pub const CLASSIC_SWATCH: [&str; 6] = [
    "#e5e9f0", "#c3c9d4", "#445ed1", "#728cff", "#525d6e", "#1b2230",
];

pub const PALETTES: [PaletteStack; 16] = [
    PaletteStack {
        id: "forest",
        name: "Forest",
        slots: [
            "#0F1F17", "#1E3A2E", "#3E5A3F", "#6B7F67", "#C7CBB8", "#3D4337",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "ember",
        name: "Amber Navy",
        slots: [
            "#0B132B", "#1C2541", "#3A506B", "#5BC0DE", "#F4D6B0", "#D97706",
        ],
        slot6: Slot6::Accent2,
    },
    PaletteStack {
        id: "sage",
        name: "Sage Gold",
        slots: [
            "#0B0F0D", "#1F2A1F", "#3E5A3F", "#8CA98C", "#D9C7A3", "#B08D57",
        ],
        slot6: Slot6::Accent2,
    },
    PaletteStack {
        id: "lagoon",
        name: "Lagoon",
        slots: [
            "#0A0F14", "#0F3D3E", "#2E6F73", "#7FB3B8", "#EADCC8", "#C6601F",
        ],
        slot6: Slot6::Accent2,
    },
    PaletteStack {
        id: "ultraviolet",
        name: "Ultraviolet",
        slots: [
            "#1A0F2E", "#3B1B4F", "#7A2E6F", "#D6598F", "#F4D7D4", "#FF6B6B",
        ],
        slot6: Slot6::Accent2,
    },
    PaletteStack {
        id: "indigo",
        name: "Indigo Amber",
        slots: [
            "#1A1A1F", "#2D2B55", "#6A5ACD", "#A678B9", "#F0D9B5", "#F4A62A",
        ],
        slot6: Slot6::Accent2,
    },
    PaletteStack {
        id: "graphite",
        name: "Graphite Pink",
        slots: [
            "#121212", "#1F2937", "#334155", "#64748B", "#F1F5F9", "#EC4899",
        ],
        slot6: Slot6::Accent2,
    },
    PaletteStack {
        id: "violet",
        name: "Violet",
        slots: [
            "#0E0B1D", "#2A1E4D", "#5A3B8C", "#8B7CC7", "#C9C2E3", "#3A3A52",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "bronze",
        name: "Bronze",
        slots: [
            "#1A120E", "#3A2418", "#6B4A2E", "#A88462", "#D5C4AE", "#4A4A46",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "teal",
        name: "Deep Teal",
        slots: [
            "#0B3D3B", "#0E6860", "#14B8A6", "#99F6E4", "#E6FFFB", "#C0FBF0",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "mist",
        name: "Mist Slate",
        slots: [
            "#191D23", "#2F3A41", "#57707A", "#7B919C", "#989DAA", "#C5BAC4",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "lavender",
        name: "Lavender",
        slots: [
            "#0D0B2D", "#282177", "#5B4BFF", "#A78BFA", "#E6E0FF", "#C7B6FD",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "royal",
        name: "Royal Blue",
        slots: [
            "#0B1F3B", "#143779", "#2563EB", "#60A5FA", "#DBEAFE", "#9EC8FC",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "tangerine",
        name: "Tangerine",
        slots: [
            "#1F1D2B", "#6D3E1C", "#FF7A00", "#FFA94D", "#FFE4C7", "#FFC78A",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "amethyst",
        name: "Amethyst",
        slots: [
            "#5B21B6", "#6C36CC", "#8B5CF6", "#C7B3FF", "#EDE9FE", "#DACEFF",
        ],
        slot6: Slot6::Slate,
    },
    PaletteStack {
        id: "rose",
        name: "Rose",
        slots: [
            "#6D0D3F", "#99225F", "#EC4899", "#F9A8D4", "#FCE7F3", "#FBC8E4",
        ],
        slot6: Slot6::Slate,
    },
];

pub fn is_palette_id(id: &str) -> bool {
    id == CLASSIC_ID || PALETTES.iter().any(|p| p.id == id)
}

/// The full neumorphic token set for one palette + mode.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tokens {
    pub bg: Rgb,
    pub surface_alt: Rgb,
    pub text: Rgb,
    pub text_muted: Rgb,
    pub text_subtle: Rgb,
    pub accent: Rgb,
    pub accent_hover: Rgb,
    /// Accent text on the accent-soft tint (selected rows).
    pub accent_on_soft: Rgb,
    /// Accent at this alpha is the "soft" tint.
    pub accent_soft_alpha: f32,
    pub on_accent: Rgb,
    pub danger: Rgb,
    pub on_danger: Rgb,
    pub warning: Rgb,
    pub success: Rgb,
    pub divider: Rgb,
    pub divider_alpha: f32,
    /// Dark shadow per depth: raised, raised-sm, raised-xs, primary button.
    pub shadow_dark: [Rgb; 4],
    pub shadow_light: Rgb,
    /// Inner light highlight of the primary button (alpha on white).
    pub btn_highlight_alpha: f32,
    pub btn_active_dark: Rgb,
    pub btn_active_light: Rgb,
}

/// Classic: the stylesheet's own `:root` / `.dark` values, with the
/// smallest shifts that bring every text pair to 4.5:1 (the
/// stylesheet itself sat as low as 2.90:1). Backgrounds, surfaces
/// and shadows are untouched, so the neumorphic look is unchanged.
pub fn classic(dark: bool) -> Tokens {
    if dark {
        Tokens {
            bg: Rgb::hex(0x222630),
            surface_alt: Rgb::hex(0x272c37),
            text: Rgb::hex(0xe8ecf5),
            text_muted: Rgb::hex(0x9ea8b8),
            // Was #747e90 (3.42:1 on surface_alt).
            text_subtle: Rgb::hex(0x8c94a3),
            // Was #6c87ff (4.36:1 on surface_alt).
            accent: Rgb::hex(0x728cff),
            accent_hover: Rgb::hex(0x7f97ff),
            accent_on_soft: accent_on_soft(
                Rgb::hex(0x728cff),
                0.16,
                &[Rgb::hex(0x222630), Rgb::hex(0x272c37)],
            ),
            accent_soft_alpha: 0.16,
            // Dark ink, not white: white on this accent is 3.0:1,
            // and darkening the accent enough for white would drop
            // accent-as-text below 4.5:1 on the dark background.
            // The derived palettes solve it the same way (best_on).
            on_accent: Rgb::hex(0x14181f),
            danger: Rgb::hex(0xf06670),
            on_danger: Rgb::hex(0x14181f),
            warning: Rgb::hex(0xeab04e),
            success: Rgb::hex(0x39bd80),
            divider: Rgb::WHITE,
            divider_alpha: 0.065,
            shadow_dark: [
                Rgb::hex(0x171a22),
                Rgb::hex(0x171a22),
                Rgb::hex(0x171a22),
                Rgb::hex(0x161920),
            ],
            shadow_light: Rgb::hex(0x2d3240),
            btn_highlight_alpha: 0.22,
            btn_active_dark: Rgb::hex(0x475ec7),
            btn_active_light: Rgb::hex(0x8aa0ff),
        }
    } else {
        Tokens {
            bg: Rgb::hex(0xe5e9f0),
            surface_alt: Rgb::hex(0xedf0f5),
            text: Rgb::hex(0x1b2230),
            // Was #5a6578; darkened a step so subtle can stay the
            // lighter of the two while both clear 4.5:1.
            text_muted: Rgb::hex(0x525d6e),
            // Was #7c879a (2.98:1 on bg).
            text_subtle: Rgb::hex(0x5f6877),
            // Was #4b67e6 (3.94:1 on bg as text).
            accent: Rgb::hex(0x445ed1),
            accent_hover: Rgb::hex(0x3e59d6),
            accent_on_soft: accent_on_soft(
                Rgb::hex(0x445ed1),
                0.14,
                &[Rgb::hex(0xe5e9f0), Rgb::hex(0xedf0f5)],
            ),
            accent_soft_alpha: 0.14,
            on_accent: Rgb::WHITE,
            // Were #d43d48 / #c47614 / #168652 (3.78 / 2.90 /
            // 3.78:1 on bg).
            danger: Rgb::hex(0xbd3640),
            on_danger: Rgb::WHITE,
            warning: Rgb::hex(0x955a0f),
            success: Rgb::hex(0x147749),
            divider: Rgb::hex(0x9aa8be),
            divider_alpha: 0.34,
            shadow_dark: [
                Rgb::hex(0xc3c9d4),
                Rgb::hex(0xc4cad5),
                Rgb::hex(0xc5cbd6),
                Rgb::hex(0xc1c7d2),
            ],
            shadow_light: Rgb::WHITE,
            btn_highlight_alpha: 0.35,
            btn_active_dark: Rgb::hex(0x3348b0),
            btn_active_light: Rgb::hex(0x647ef5),
        }
    }
}

/// Derived tokens for a palette stack; `None` for Classic or an
/// unknown id (Classic is not derived).
pub fn derive(id: &str, dark: bool) -> Option<Tokens> {
    if id == CLASSIC_ID {
        return None;
    }
    let p = PALETTES.iter().find(|p| p.id == id)?;
    let s = p.slots.map(Rgb::parse);
    let [s1, s2, s3, s4, s5, s6] = s;
    let danger = match (p.slot6, dark) {
        (Slot6::Accent2, _) => s6,
        (Slot6::Slate, true) => Rgb::hex(0xf06670),
        (Slot6::Slate, false) => Rgb::hex(0xd43d48),
    };
    let shadows = |dark_shadow: Rgb, light_shadow: Rgb, accent: Rgb| {
        (
            [dark_shadow; 4],
            light_shadow,
            accent.mix(Rgb::BLACK, 0.3),
            accent.mix(Rgb::WHITE, 0.28),
        )
    };
    Some(if dark {
        let bg = s1;
        let surface_alt = s1.mix(s2, 0.45);
        let bgs = [bg, surface_alt];
        let accent = ensure_accent_contrast(s4, &bgs);
        let danger_text = ensure_accent_contrast(danger, &bgs);
        let (shadow_dark, shadow_light, btn_active_dark, btn_active_light) =
            shadows(bg.mix(Rgb::BLACK, 0.38), bg.mix(Rgb::WHITE, 0.075), accent);
        Tokens {
            bg,
            surface_alt,
            text: s5,
            text_muted: ensure_contrast(s5.mix(s4, 0.3), &bgs, 4.5),
            text_subtle: ensure_contrast(s5.mix(s4, 0.55), &bgs, 4.5),
            accent,
            accent_hover: accent.mix(Rgb::WHITE, 0.14),
            accent_on_soft: accent_on_soft(accent, 0.16, &bgs),
            accent_soft_alpha: 0.16,
            on_accent: best_on(accent),
            danger: danger_text,
            on_danger: best_on(danger_text),
            warning: ensure_contrast(Rgb::hex(0xeab04e), &bgs, 4.5),
            success: ensure_contrast(Rgb::hex(0x39bd80), &bgs, 4.5),
            divider: s5,
            divider_alpha: 0.09,
            shadow_dark,
            shadow_light,
            btn_highlight_alpha: 0.3,
            btn_active_dark,
            btn_active_light,
        }
    } else {
        let bg = s5.mix(Rgb::WHITE, 0.55);
        let surface_alt = bg.mix(Rgb::WHITE, 0.5);
        let bgs = [bg, surface_alt];
        let accent = ensure_accent_contrast(s3, &bgs);
        let danger_text = ensure_accent_contrast(danger, &bgs);
        let (shadow_dark, shadow_light, btn_active_dark, btn_active_light) =
            shadows(bg.mix(s1, 0.2), Rgb::WHITE, accent);
        Tokens {
            bg,
            surface_alt,
            text: s1,
            text_muted: ensure_contrast(s3.mix(s1, 0.35), &bgs, 4.5),
            text_subtle: ensure_contrast(s1.mix(bg, 0.45), &bgs, 4.5),
            accent,
            accent_hover: accent.mix(Rgb::BLACK, 0.1),
            accent_on_soft: accent_on_soft(accent, 0.13, &bgs),
            accent_soft_alpha: 0.13,
            on_accent: best_on(accent),
            danger: danger_text,
            on_danger: best_on(danger_text),
            warning: ensure_contrast(Rgb::hex(0xc47614), &bgs, 4.5),
            success: ensure_contrast(Rgb::hex(0x168652), &bgs, 4.5),
            divider: s1,
            divider_alpha: 0.16,
            shadow_dark,
            shadow_light,
            btn_highlight_alpha: 0.3,
            btn_active_dark,
            btn_active_light,
        }
    })
}

/// What the app paints with: Classic's own values, or the derived set.
pub fn tokens(id: &str, dark: bool) -> Tokens {
    derive(id, dark).unwrap_or_else(|| classic(dark))
}

#[cfg(test)]
mod tests {
    //! Ported from palettes.test.ts.
    use super::*;

    #[test]
    fn ships_the_sixteen_stacks_with_unique_ids() {
        assert_eq!(PALETTES.len(), 16);
        let ids: std::collections::HashSet<_> = PALETTES.iter().map(|p| p.id).collect();
        assert_eq!(ids.len(), 16);
        for p in &PALETTES {
            for slot in p.slots {
                assert!(
                    slot.len() == 7
                        && slot.starts_with('#')
                        && u32::from_str_radix(&slot[1..], 16).is_ok()
                );
            }
        }
    }

    #[test]
    fn derive_returns_nothing_for_classic_or_unknown_ids() {
        assert!(derive(CLASSIC_ID, true).is_none());
        assert!(derive(CLASSIC_ID, false).is_none());
        assert!(derive("nope", true).is_none());
    }

    #[test]
    fn recognizes_classic_and_palette_ids_rejects_strangers() {
        assert!(is_palette_id(CLASSIC_ID));
        assert!(is_palette_id("forest"));
        assert!(!is_palette_id("nope"));
        assert!(!is_palette_id(""));
    }

    #[test]
    fn derives_every_token_in_both_modes() {
        for p in &PALETTES {
            for dark in [false, true] {
                assert!(derive(p.id, dark).is_some(), "{}/{dark}", p.id);
            }
        }
    }

    #[test]
    fn dark_derives_from_slot_1_4_5_light_from_5_3_1() {
        let forest = &PALETTES[0];
        let dark = derive("forest", true).unwrap();
        assert_eq!(dark.bg, Rgb::parse(forest.slots[0]));
        assert_eq!(dark.text, Rgb::parse(forest.slots[4]));
        let light = derive("forest", false).unwrap();
        assert_eq!(light.text, Rgb::parse(forest.slots[0]));
    }

    /// All 17 palettes (Classic + the 16 stacks), light and dark:
    /// every text colour the theme defines clears 4.5:1 on the page
    /// background and on the alternate surface, button text clears
    /// it on the accent (resting and hovered) and danger fills, and
    /// body text clears it on the accent-soft selection tint.
    #[test]
    fn every_text_background_pair_in_every_palette_clears_4_5() {
        let mut all: Vec<(String, Tokens)> = Vec::new();
        for dark in [false, true] {
            all.push((format!("classic/{dark}"), classic(dark)));
        }
        for p in &PALETTES {
            for dark in [false, true] {
                all.push((format!("{}/{dark}", p.id), derive(p.id, dark).unwrap()));
            }
        }
        assert_eq!(all.len(), 34);
        for (name, v) in all {
            // The soft tint as painted: accent at its alpha over bg.
            let soft = v.bg.mix(v.accent, f64::from(v.accent_soft_alpha));
            let mut pairs = vec![
                ("on-accent", v.on_accent, v.accent),
                ("on-accent hover", v.on_accent, v.accent_hover),
                ("on-danger", v.on_danger, v.danger),
                ("text on accent-soft", v.text, soft),
                ("accent on accent-soft", v.accent_on_soft, soft),
                (
                    "accent on accent-soft (alt)",
                    v.accent_on_soft,
                    v.surface_alt.mix(v.accent, f64::from(v.accent_soft_alpha)),
                ),
            ];
            for (label, fg) in [
                ("text", v.text),
                ("muted", v.text_muted),
                ("subtle", v.text_subtle),
                ("accent as text", v.accent),
                ("danger as text", v.danger),
                ("warning as text", v.warning),
                ("success as text", v.success),
            ] {
                pairs.push((label, fg, v.bg));
                pairs.push((label, fg, v.surface_alt));
            }
            for (label, fg, back) in pairs {
                let ratio = contrast_ratio(fg, back);
                assert!(ratio >= 4.5, "{name} {label}: {ratio:.2}:1");
            }
        }
    }

    #[test]
    fn royal_dark_accent_is_its_slot_and_classic_is_the_stylesheet() {
        assert_eq!(tokens("royal", true).accent.to_hex(), "#60a5fa");
        assert_eq!(tokens(CLASSIC_ID, true), classic(true));
    }
}

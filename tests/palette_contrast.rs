//! Every palette the app ships — Classic plus the 16 stacks, in
//! light and dark — keeps all of its text at WCAG 4.5:1 or better.
//! The unit test in `theme::palette` checks the same pairs from
//! inside; this one guards the public surface the UI paints with.

use aethervault::theme::palette::{contrast_ratio, tokens, CLASSIC_ID, PALETTES};

#[test]
fn all_seventeen_palettes_clear_4_5_in_both_modes() {
    let mut ids: Vec<&str> = vec![CLASSIC_ID];
    ids.extend(PALETTES.iter().map(|p| p.id));
    assert_eq!(ids.len(), 17);
    for id in ids {
        for dark in [false, true] {
            let v = tokens(id, dark);
            let soft = v.bg.mix(v.accent, f64::from(v.accent_soft_alpha));
            let mut pairs = vec![
                ("on-accent", v.on_accent, v.accent),
                ("on-accent hover", v.on_accent, v.accent_hover),
                ("on-danger", v.on_danger, v.danger),
                ("text on accent-soft", v.text, soft),
            ];
            for (label, fg) in [
                ("text", v.text),
                ("muted", v.text_muted),
                ("subtle", v.text_subtle),
                ("accent", v.accent),
                ("danger", v.danger),
                ("warning", v.warning),
                ("success", v.success),
            ] {
                pairs.push((label, fg, v.bg));
                pairs.push((label, fg, v.surface_alt));
            }
            for (label, fg, back) in pairs {
                let ratio = contrast_ratio(fg, back);
                assert!(ratio >= 4.5, "{id} dark={dark} {label}: {ratio:.2}:1");
            }
        }
    }
}

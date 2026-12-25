//! The one layout system for the whole UI: spacing scale, insets,
//! row/control heights and icon columns. Every screen lays out on
//! these tokens — no per-screen magic numbers. If a gap, inset or
//! height is needed, it comes from here (or is derived from here),
//! so left/right edges line up down every column and rows share
//! baselines and heights across screens.
//!
//! The scale is a 4 pt grid. Optical nudges of 1–2 pt inside a
//! painted glyph are the only exception, and they stay inside the
//! widget that paints the glyph.

/// Spacing scale (gaps between blocks/rows/controls).
pub mod space {
    /// Hairline separation inside one control.
    pub const XXS: f32 = 4.0;
    /// Tight gap: label to value, icon to text in a row.
    pub const XS: f32 = 8.0;
    /// Small gap: rows in a group, chips.
    pub const S: f32 = 12.0;
    /// Default gap between sibling blocks.
    pub const M: f32 = 16.0;
    /// Gap between groups inside a card/pane.
    pub const L: f32 = 20.0;
    /// Gap between sections.
    pub const XL: f32 = 24.0;
    /// Large separation (empty states, dialog blocks).
    pub const XXL: f32 = 32.0;
}

/// Horizontal inset of a pane's content from the pane edge.
/// Sidebar, list pane and detail pane all use this, so their
/// content columns share the same rhythm.
pub const PANE_PAD_X: f32 = 16.0;
/// Vertical inset at the top/bottom of a pane's content.
pub const PANE_PAD_Y: f32 = 16.0;
/// Padding inside a card surface.
pub const CARD_PAD: f32 = 20.0;
/// Padding inside a dialog surface.
pub const DIALOG_PAD: f32 = 24.0;
/// Text inset inside fields/selects (left and right).
pub const FIELD_PAD_X: f32 = 16.0;
/// Text inset inside a field that has a leading icon: the icon
/// column plus the standard gap.
pub const FIELD_PAD_ICON: f32 = 40.0;

/// Primary/standard button height.
pub const BTN_H: f32 = 40.0;
/// Secondary/compact button height (same row = same height).
pub const BTN_H_S: f32 = 36.0;
/// Small inline button height (copy buttons, chips actions).
pub const BTN_H_XS: f32 = 32.0;
/// Minimum interactive target size (WCAG 2.2 AA, 24x24 CSS px):
/// no clickable control may be smaller than this in either
/// dimension. Glyphs inside may be smaller; the hit rect is
/// what counts.
pub const TARGET_MIN: f32 = 24.0;
/// Square icon-button size in credit/footer rows.
pub const ICON_BTN: f32 = 28.0;
/// Square icon-button size in toolbars/rows.
pub const ICON_BTN_M: f32 = 32.0;
/// Rail-mode action button size.
pub const ICON_BTN_L: f32 = 44.0;

/// Text field height (single line).
pub const FIELD_H: f32 = 44.0;
/// Select/dropdown height — matches fields so a field and a
/// select in one row share top and bottom edges.
pub const SELECT_H: f32 = 44.0;
/// Sidebar nav (grouped cards): row pitch at full comfort —
/// the mockup geometry. The pitch compresses in stages on
/// short windows (see `vault::sidebar::NavMetrics`) down to
/// NAV_PITCH_MIN, and only then does the nav scroll.
pub const NAV_PITCH: f32 = 46.0;
/// Smallest nav row pitch before scrolling takes over.
pub const NAV_PITCH_MIN: f32 = 32.0;
/// Padding inside a nav group card (top/bottom).
pub const NAV_CARD_PAD: f32 = 8.0;
/// Square icon chip inside a nav row (raised tile at rest,
/// filled accent when the row is selected).
pub const NAV_CHIP: f32 = 28.0;
/// Count badge height inside a nav row.
pub const NAV_BADGE_H: f32 = 20.0;
/// Nav section heading block (gap + label) at full comfort.
pub const NAV_HEADING_H: f32 = 32.0;
/// List row minimum height (entry rows).
pub const LIST_ROW_H: f32 = 56.0;
/// Menu row height.
pub const MENU_ROW_H: f32 = 36.0;
/// Small text row height (credit/support lines).
pub const TEXT_ROW_H: f32 = 24.0;

/// Fixed icon column width in nav/menu/list rows: every label in
/// the column starts at the same x.
pub const ICON_COL: f32 = 24.0;
/// Standard row icon size (inside ICON_COL).
pub const ICON: f32 = 18.0;
/// Small icon size (inline with 11–13 pt text).
pub const ICON_S: f32 = 14.0;
/// Button icon size.
pub const ICON_BTN_GLYPH: f32 = 16.0;

/// Corner radius: cards/panes.
pub const RADIUS_CARD: f32 = 20.0;
/// Corner radius: buttons/fields.
pub const RADIUS_CTRL: f32 = 14.0;
/// Corner radius: small buttons/chips.
pub const RADIUS_S: f32 = 10.0;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interactive_sizes_meet_minimum_target() {
        // WCAG 2.2 AA: every clickable control is at least
        // TARGET_MIN in both dimensions, so a small glyph never
        // means a small hit target (the tag remove "x" was 18).
        for (name, size) in [
            ("BTN_H", BTN_H),
            ("BTN_H_S", BTN_H_S),
            ("BTN_H_XS", BTN_H_XS),
            ("ICON_BTN", ICON_BTN),
            ("ICON_BTN_M", ICON_BTN_M),
            ("ICON_BTN_L", ICON_BTN_L),
            ("FIELD_H", FIELD_H),
            ("SELECT_H", SELECT_H),
            ("NAV_PITCH_MIN", NAV_PITCH_MIN),
            ("NAV_CHIP", NAV_CHIP),
            ("MENU_ROW_H", MENU_ROW_H),
            ("LIST_ROW_H", LIST_ROW_H),
        ] {
            assert!(
                size >= TARGET_MIN,
                "{name} is {size}, below TARGET_MIN {TARGET_MIN}"
            );
        }
        assert_eq!(TARGET_MIN, 24.0);
    }
}

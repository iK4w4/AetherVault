//! The native shell: an egui app whose every surface is painted
//! neumorphically (see `neu`). One window, no WebView.

pub mod app;
pub mod creator;
pub mod depth;
pub mod dialogs;
pub mod fonts;
pub mod icons;
pub mod jobs;
pub mod layout;
pub mod lock;
pub mod menu;
pub mod neu;
pub mod notices;
pub mod prefs;
pub mod style;
pub mod titlebar;
pub mod update_ui;
pub mod vault;
pub mod widgets;

use zeroize::Zeroize;

/// Overwrite and empty a string buffer that held a secret.
pub fn wipe(s: &mut String) {
    s.zeroize();
}

/// Overlay dismissal (context menu, dropdown) must eat the
/// dismissing press: overlays render after the screen, so a
/// press outside the overlay would otherwise also land on the
/// control underneath (Trash/Delete/Save) and activate it on
/// release. Called from the app's pre-pass (`logic`, before
/// any widget sees the frame's input): if a pointer press
/// landed outside every rect in `keep`, consume the press
/// event and return true so the caller closes the overlay.
pub fn consume_press_outside(ctx: &eframe::egui::Context, keep: &[eframe::egui::Rect]) -> bool {
    use eframe::egui::Event;
    let press_pos = ctx.input(|i| {
        i.events.iter().find_map(|e| match e {
            Event::PointerButton {
                pos, pressed: true, ..
            } => Some(*pos),
            _ => None,
        })
    });
    let Some(pos) = press_pos else {
        return false;
    };
    if keep.iter().any(|r| r.contains(pos)) {
        return false;
    }
    ctx.input_mut(|i| {
        i.events
            .retain(|e| !matches!(e, Event::PointerButton { pressed: true, .. }));
    });
    true
}

/// The window title — also how a second launch finds this window.
pub const WINDOW_TITLE: &str = "AetherVault";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{self, Event, Modifiers, PointerButton, Pos2, RawInput, Rect};

    fn press_at(ctx: &egui::Context, pos: Pos2, keep: &[Rect]) -> (bool, usize) {
        let mut input = RawInput::default();
        input.events.push(Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed: true,
            modifiers: Modifiers::NONE,
        });
        let mut result = (false, 0);
        let mut out = ctx.run_pass(input, |ctx| {
            let dismissed = consume_press_outside(ctx, keep);
            let remaining = ctx.input(|i| i.events.len());
            result = (dismissed, remaining);
        });
        out.textures_delta.clear();
        result
    }

    #[test]
    fn outside_press_is_consumed_inside_press_is_not() {
        let ctx = egui::Context::default();
        let menu = Rect::from_min_size(Pos2::new(100.0, 100.0), egui::vec2(200.0, 120.0));
        // Dismiss click on a control under the menu: eaten.
        assert_eq!(press_at(&ctx, Pos2::new(10.0, 10.0), &[menu]), (true, 0));
        // Click on a menu item: untouched.
        assert_eq!(press_at(&ctx, Pos2::new(150.0, 150.0), &[menu]), (false, 1));
    }
}

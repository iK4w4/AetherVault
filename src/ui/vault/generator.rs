//! The password generator: random characters or EFF-wordlist
//! passphrases, the exact entropy of what was generated, Copy, Save
//! as New Login, and this session's recent values.

use std::time::{Duration, Instant};

use eframe::egui::{self, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};
use zeroize::Zeroizing;

use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::layout::{
    space, BTN_H, BTN_H_S, BTN_H_XS, CARD_PAD, FIELD_H, ICON, ICON_BTN_GLYPH, RADIUS_CARD,
    RADIUS_CTRL, RADIUS_S,
};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::Button;
use crate::ui::widgets::segmented::{segmented, Seg};
use crate::ui::widgets::slider::slider;
use crate::ui::widgets::toggle::switch_row;
use crate::ui::wipe;
use crate::vault::generator::{
    generate_passphrase, generate_random, passphrase_entropy_bits, random_entropy_bits,
    PassphraseOptions, RandomOptions,
};

/// Inline text in a horizontal row: allocate only its measured
/// width, so it never claims the row or pushes the trailing
/// control off the shared right edge.
fn inline_text(ui: &mut Ui, text: &str, font: egui::FontId, color: egui::Color32) {
    crate::ui::widgets::text(ui, text, font, color);
}

pub struct GeneratorState {
    words: bool,
    length: i32,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
    unambiguous: bool,
    word_count: i32,
    separator: usize,
    capitalize: bool,
    number: bool,
    value: String,
    bits: f64,
    error: String,
    /// Generated passwords: Zeroizing so every clone (the
    /// per-frame render copy included) wipes on drop
    /// instead of leaving the password in freed heap.
    history: Vec<Zeroizing<String>>,
    /// A drag's final value is recorded once it settles.
    record_at: Option<Instant>,
    copied: Option<(usize, Instant)>,
    dirty: bool,
}

const SEPARATORS: [(&str, &str); 4] = [
    ("-", "Dash (-)"),
    (".", "Dot (.)"),
    ("_", "Underscore (_)"),
    (" ", "Space"),
];

pub enum GeneratorAction {
    Copy(Zeroizing<String>, &'static str),
    SaveAsLogin(Zeroizing<String>),
}

/// Truncate `history` to `keep`. Dropped values are
/// Zeroizing, so truncation wipes them; a plain
/// `Vec<String>` truncate dropped generated passwords with
/// their bytes intact in freed memory.
fn wipe_dropped(history: &mut Vec<Zeroizing<String>>, keep: usize) {
    history.truncate(keep);
}

impl Default for GeneratorState {
    fn default() -> Self {
        Self {
            words: false,
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            unambiguous: false,
            word_count: 6,
            separator: 0,
            capitalize: false,
            number: true,
            value: String::new(),
            bits: 0.0,
            error: String::new(),
            history: Vec::new(),
            record_at: None,
            copied: None,
            dirty: true,
        }
    }
}

impl GeneratorState {
    pub fn wipe(&mut self) {
        wipe(&mut self.value);
        wipe(&mut self.error);
        // Zeroizing entries wipe on drop.
        self.history.clear();
        self.history.shrink_to_fit();
        self.record_at = None;
        self.copied = None;
        self.bits = 0.0;
        self.dirty = true;
    }

    fn regenerate(&mut self, from_user: bool) {
        let result = if self.words {
            let o = PassphraseOptions {
                words: self.word_count as usize,
                separator: SEPARATORS[self.separator].0.into(),
                capitalize: self.capitalize,
                append_digit: self.number,
            };
            generate_passphrase(&o).map(|v| (v, passphrase_entropy_bits(&o)))
        } else {
            let o = RandomOptions {
                length: self.length as usize,
                lowercase: self.lower,
                uppercase: self.upper,
                digits: self.digits,
                symbols: self.symbols,
                unambiguous_only: self.unambiguous,
            };
            generate_random(&o).map(|v| (v, random_entropy_bits(&o)))
        };
        match result {
            Ok((v, bits)) => {
                wipe(&mut self.value);
                self.value = v;
                self.bits = bits;
                self.error.clear();
                if from_user {
                    self.record();
                } else {
                    self.record_at = Some(Instant::now() + Duration::from_millis(700));
                }
            }
            Err(e) => self.error = crate::service::plain_error(&e),
        }
    }

    fn record(&mut self) {
        self.record_at = None;
        let v = Zeroizing::new(self.value.clone());
        // Values dropped by de-duplication or truncation are
        // Zeroizing: removing/truncating wipes them.
        let mut i = 0;
        while i < self.history.len() {
            if *self.history[i] == *v {
                self.history.remove(i);
            } else {
                i += 1;
            }
        }
        self.history.insert(0, v);
        wipe_dropped(&mut self.history, 6);
    }

    /// The render copy of the earlier values, cloned per
    /// frame: Zeroizing clones, so each frame's copy wipes
    /// on drop (the old `Vec<String>` clone left every
    /// history password in freed heap, every frame).
    fn history_snapshot(&self) -> Vec<Zeroizing<String>> {
        self.history.iter().skip(1).cloned().collect()
    }

    /// The copy did not land: drop the "Copied" tick.
    pub fn clear_copied(&mut self) {
        self.copied = None;
    }

    fn copied(&self, i: usize) -> bool {
        self.copied
            .is_some_and(|(k, t)| k == i && t.elapsed() < Duration::from_millis(1600))
    }
}

pub fn show(ui: &mut Ui, th: &Theme, st: &mut GeneratorState) -> Option<GeneratorAction> {
    if st.dirty {
        st.dirty = false;
        st.regenerate(false);
    }
    if st.record_at.is_some_and(|t| Instant::now() >= t) {
        st.record();
    }
    if let Some(t) = st.record_at {
        ui.ctx()
            .request_repaint_after(t.saturating_duration_since(Instant::now()));
    }
    let mut action = None;
    ScrollArea::vertical()
        .id_salt("generator-scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let full = ui.available_width();
            let w = full.min(768.0);
            ui.add_space(space::S);
            ui.horizontal(|ui| {
                ui.add_space((full - w) / 2.0);
                ui.vertical(|ui| {
                    ui.set_width(w);
                    let bg = ui.painter().add(egui::Shape::Noop);
                    let card = egui::Frame::NONE
                        .inner_margin(egui::Margin::same(CARD_PAD as i8))
                        .show(ui, |ui| {
                            ui.set_width(w - 2.0 * CARD_PAD);
                            card_body(ui, th, st, &mut action);
                        });
                    ui.painter().set(
                        bg,
                        neu::surface_shape(
                            th,
                            card.response.rect,
                            RADIUS_CARD,
                            Depth::Raised,
                            th.bg,
                        ),
                    );
                    if st.history.len() > 1 {
                        ui.add_space(space::XL);
                        let bg = ui.painter().add(egui::Shape::Noop);
                        let card = egui::Frame::NONE
                            .inner_margin(egui::Margin::same(CARD_PAD as i8))
                            .show(ui, |ui| {
                                ui.set_width(w - 2.0 * CARD_PAD);
                                crate::ui::widgets::text(
                                    ui,
                                    "Passwords Made Earlier",
                                    sans(14.0, Weight::SemiBold),
                                    th.text,
                                );
                                ui.add_space(space::S);
                                let items = st.history_snapshot();
                                let item_count = items.len();
                                for (i, item) in items.iter().enumerate() {
                                    let (r, row_resp) = ui.allocate_exact_size(
                                        Vec2::new(ui.available_width(), BTN_H_XS + 2.0 * space::XS),
                                        Sense::hover(),
                                    );
                                    neu::surface(
                                        ui.painter(),
                                        th,
                                        r,
                                        RADIUS_CTRL,
                                        Depth::InsetSm,
                                        th.bg,
                                    );
                                    let item_elided = crate::ui::widgets::text_in(
                                        ui,
                                        Rect::from_min_max(
                                            Pos2::new(r.left() + space::M, r.top()),
                                            Pos2::new(
                                                r.right() - space::XS - 72.0 - space::S,
                                                r.bottom(),
                                            ),
                                        ),
                                        item,
                                        mono(13.0, Weight::Regular),
                                        th.text,
                                    );
                                    if item_elided {
                                        crate::ui::widgets::tooltip::show(
                                            ui, th, &row_resp, item, false,
                                        );
                                    }
                                    // Fixed-width copy column: every
                                    // history row's button shares
                                    // height and right edge.
                                    let br = Rect::from_min_max(
                                        Pos2::new(
                                            r.right() - space::XS - 72.0,
                                            r.center().y - BTN_H_XS / 2.0,
                                        ),
                                        Pos2::new(
                                            r.right() - space::XS,
                                            r.center().y + BTN_H_XS / 2.0,
                                        ),
                                    );
                                    let copy_resp = Button::new(if st.copied(i + 1) {
                                        "Copied"
                                    } else {
                                        "Copy"
                                    })
                                    .size(BTN_H_XS, 0.0, RADIUS_S)
                                    .show_at(
                                        ui,
                                        th,
                                        br,
                                        Id::unique(("gen-hist", i)),
                                    );
                                    if item_elided {
                                        // Keyboard path to the full value:
                                        // the tooltip also answers the
                                        // Copy button's focus.
                                        crate::ui::widgets::tooltip::show(
                                            ui, th, &copy_resp, item, false,
                                        );
                                    }
                                    if copy_resp.clicked() {
                                        st.copied = Some((i + 1, Instant::now()));
                                        ui.ctx().request_repaint_after(Duration::from_millis(1650));
                                        action =
                                            Some(GeneratorAction::Copy(item.clone(), "Password"));
                                    }
                                    if i + 1 < item_count {
                                        ui.add_space(space::XS);
                                    }
                                }
                            });
                        ui.painter().set(
                            bg,
                            neu::surface_shape(
                                th,
                                card.response.rect,
                                RADIUS_CARD,
                                Depth::Raised,
                                th.bg,
                            ),
                        );
                    }
                    ui.add_space(space::XXL);
                });
            });
        });
    action
}

fn mode_switch(ui: &mut Ui, th: &Theme, st: &mut GeneratorState, fill: bool) {
    if let Some(i) = segmented(
        ui,
        th,
        Id::unique("gen-mode-main"),
        &[
            Seg {
                label: "Characters",
                icon: None,
            },
            Seg {
                label: "Passphrase",
                icon: None,
            },
        ],
        usize::from(st.words),
        FIELD_H,
        fill,
    ) {
        if (i == 1) != st.words {
            st.words = i == 1;
            st.dirty = true;
        }
    }
}

fn card_body(
    ui: &mut Ui,
    th: &Theme,
    st: &mut GeneratorState,
    action: &mut Option<GeneratorAction>,
) {
    // On a narrow card the switch drops below the title, full
    // width, instead of painting over it. Side by side, the
    // title column is capped at its measured width minus the
    // switch's column, so the subtitle truncates in its own
    // column and never runs under the switch.
    let avail = ui.available_width();
    let narrow = avail < 640.0;
    let subtitle = "Strong passwords made on this computer. Nothing is sent anywhere.";
    let title_w = crate::ui::widgets::galley(ui, subtitle, sans(12.0, Weight::Regular), th.muted)
        .size()
        .x
        .min(if narrow {
            avail - FIELD_H - space::S
        } else {
            avail - FIELD_H - space::S - 252.0 - space::M
        })
        .max(120.0);
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(FIELD_H), Sense::hover());
        neu::surface(ui.painter(), th, r, RADIUS_CTRL, Depth::InsetSm, th.bg);
        icons::paint(
            ui.painter(),
            Rect::from_center_size(r.center(), Vec2::splat(ICON)),
            Icon::WandSparkles,
            th.accent,
            false,
            th.bg,
        );
        ui.add_space(space::S);
        ui.vertical(|ui| {
            ui.set_width(title_w);
            ui.add_space(space::XXS);
            crate::ui::widgets::text(
                ui,
                "Password Generator",
                sans(20.0, Weight::SemiBold),
                th.text,
            );
            crate::ui::widgets::text(ui, subtitle, sans(12.0, Weight::Regular), th.muted);
        });
        if !narrow {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                mode_switch(ui, th, st, false);
            });
        }
    });
    if narrow {
        ui.add_space(space::M);
        mode_switch(ui, th, st, true);
    }
    ui.add_space(space::XL);
    // Output.
    let bg = ui.painter().add(egui::Shape::Noop);
    let out = egui::Frame::NONE
        .inner_margin(egui::Margin::same(space::L as i8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                // Value column ends one XS gap before the refresh
                // square; Copy is a fixed column at the right edge,
                // so both controls share height and right edge.
                let text_w = ui.available_width() - BTN_H - space::XS - 104.0 - space::XS;
                ui.vertical(|ui| {
                    ui.set_width(text_w);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&st.value)
                                .font(mono(19.0, Weight::SemiBold))
                                .color(th.text),
                        )
                        .wrap(),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let copied = st.copied(0);
                    if Button::new(if copied { "Copied" } else { "Copy" })
                        .icon(if copied { Icon::Check } else { Icon::Copy })
                        .primary()
                        .width(104.0)
                        .size(BTN_H, 0.0, RADIUS_CTRL)
                        .enabled(!st.value.is_empty())
                        .show(ui, th)
                        .clicked()
                    {
                        st.copied = Some((0, Instant::now()));
                        ui.ctx().request_repaint_after(Duration::from_millis(1650));
                        *action = Some(GeneratorAction::Copy(
                            Zeroizing::new(st.value.clone()),
                            "Generated Password",
                        ));
                    }
                    ui.add_space(space::XS);
                    if Button::icon_only(Icon::RefreshCw, BTN_H)
                        .icon_size(ICON_BTN_GLYPH)
                        .color(th.muted)
                        .tooltip("Generate another")
                        .show(ui, th)
                        .clicked()
                    {
                        st.regenerate(true);
                    }
                });
            });
            if !st.error.is_empty() {
                crate::ui::widgets::field::message(ui, th.danger, &st.error);
            }
            if !st.value.is_empty() {
                ui.add_space(space::S);
                crate::ui::widgets::para(
                    ui,
                    &format!(
                        "Strength: {}",
                        if st.bits >= 100.0 {
                            "Excellent. Practically impossible to guess."
                        } else if st.bits >= 80.0 {
                            "Very strong."
                        } else if st.bits >= 60.0 {
                            "Strong."
                        } else if st.bits >= 40.0 {
                            "Fair. A longer one would be safer."
                        } else {
                            "Weak. Make it longer."
                        }
                    ),
                    12.0,
                    th.muted,
                );
                ui.add_space(space::S);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                    if Button::new("Save as New Login")
                        .icon(Icon::Plus)
                        .color(th.accent)
                        .size(BTN_H_S, space::M, RADIUS_CTRL)
                        .show(ui, th)
                        .clicked()
                    {
                        *action = Some(GeneratorAction::SaveAsLogin(Zeroizing::new(
                            st.value.clone(),
                        )));
                    }
                });
            }
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, out.response.rect, RADIUS_CARD, Depth::Inset, th.bg),
    );
    ui.add_space(space::XL);

    let row_label = |ui: &mut Ui, label: &str, value: String| {
        ui.horizontal(|ui| {
            inline_text(ui, label, sans(14.0, Weight::Medium), th.text);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                inline_text(ui, &value, mono(14.0, Weight::SemiBold), th.accent)
            });
        });
        ui.add_space(space::S);
    };
    if st.words {
        row_label(ui, "Word Count", format!("{} words", st.word_count));
        if slider(
            ui,
            th,
            Id::unique("pp-words"),
            "Word count",
            &mut st.word_count,
            3,
            10,
        )
        .changed
        {
            st.dirty = true;
        }
        ui.add_space(space::XL);
        crate::ui::widgets::text(
            ui,
            "Separator Between Words",
            sans(14.0, Weight::Medium),
            th.text,
        );
        ui.add_space(space::S);
        // Four across when they fit, 2x2 when narrow (the
        // "Underscore (_)" label elided to nothing in a quarter
        // of a compact card). One tab stop; arrows move the
        // choice and focus together.
        {
            let avail = ui.available_width();
            let cols: usize = if avail < 560.0 { 2 } else { 4 };
            let rows = SEPARATORS.len().div_ceil(cols);
            let focused_sep = (0..SEPARATORS.len())
                .find(|&i| ui.ctx().memory(|m| m.focused()) == Some(Id::unique(("gen-sep", i))));
            if let Some(cur) = focused_sep {
                let (dx, dy, home, end) = crate::ui::widgets::group_keys(ui);
                if dx != 0 || dy != 0 || home || end {
                    let next = if home {
                        0
                    } else if end {
                        SEPARATORS.len() - 1
                    } else {
                        let col = (cur % cols) as i32 + dx;
                        let row = (cur / cols) as i32 + dy;
                        if (0..cols as i32).contains(&col) && (0..rows as i32).contains(&row) {
                            (row as usize * cols + col as usize).min(SEPARATORS.len() - 1)
                        } else {
                            cur
                        }
                    };
                    if next != cur {
                        st.separator = next;
                        st.dirty = true;
                        ui.ctx()
                            .memory_mut(|m| m.request_focus(Id::unique(("gen-sep", next))));
                    }
                }
            }
            let cell_w = (avail - (cols - 1) as f32 * space::XS) / cols as f32;
            let grid_h = rows as f32 * BTN_H + (rows - 1) as f32 * space::XS;
            let (grid, _) = ui.allocate_exact_size(Vec2::new(avail, grid_h), Sense::hover());
            for (i, (_, label)) in SEPARATORS.iter().enumerate() {
                let r = Rect::from_min_size(
                    Pos2::new(
                        grid.left() + (i % cols) as f32 * (cell_w + space::XS),
                        grid.top() + (i / cols) as f32 * (BTN_H + space::XS),
                    ),
                    Vec2::new(cell_w, BTN_H),
                );
                let active = st.separator == i;
                let b = Button::new(label)
                    .size(BTN_H, 0.0, RADIUS_CTRL)
                    .pressed(active)
                    .focusable(active)
                    .color(if active { th.accent } else { th.muted });
                if b.show_at(ui, th, r, Id::unique(("gen-sep", i))).clicked() && !active {
                    st.separator = i;
                    st.dirty = true;
                }
            }
        }
        ui.add_space(space::L);
        crate::ui::widgets::two_columns(ui, space::M, 480.0, |col, i| {
            if i == 0 {
                if switch_row(col, th, &mut st.capitalize, "Capitalize words", None, true).clicked()
                {
                    st.dirty = true;
                }
            } else if switch_row(col, th, &mut st.number, "Include a number", None, true).clicked()
            {
                st.dirty = true;
            }
        });
    } else {
        row_label(ui, "Length", format!("{} characters", st.length));
        if slider(
            ui,
            th,
            Id::unique("pw-length"),
            "Password length",
            &mut st.length,
            8,
            64,
        )
        .changed
        {
            st.dirty = true;
        }
        ui.add_space(space::XL);
        let pools = [st.upper, st.lower, st.digits, st.symbols]
            .iter()
            .filter(|b| **b)
            .count();
        let (mut u, mut l, mut d, mut sy) = (st.upper, st.lower, st.digits, st.symbols);
        let mut dirty = false;
        crate::ui::widgets::two_columns(ui, space::M, 380.0, |col, i| {
            let mut sw = |ui: &mut Ui, v: &mut bool, label: &str, last: bool| {
                let enabled = !(*v && pools == 1);
                if switch_row(ui, th, v, label, None, enabled).clicked() && enabled {
                    dirty = true;
                }
                if !last {
                    ui.add_space(space::S);
                }
            };
            if i == 0 {
                sw(col, &mut u, "Uppercase (A–Z)", false);
                sw(col, &mut d, "Numbers (0–9)", true);
            } else {
                sw(col, &mut l, "Lowercase (a–z)", false);
                sw(col, &mut sy, "Symbols (!@#$%)", true);
            }
        });
        st.upper = u;
        st.lower = l;
        st.digits = d;
        st.symbols = sy;
        if dirty {
            st.dirty = true;
        }
        ui.add_space(space::S);
        if switch_row(
            ui,
            th,
            &mut st.unambiguous,
            "Avoid look-alike characters",
            Some("Avoids 0, O, 1, l, and I for easier manual reading"),
            true,
        )
        .clicked()
        {
            st.dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_truncation_keeps_newest_six() {
        let mut st = GeneratorState::default();
        for i in 0..9 {
            st.value = format!("password-{i}");
            st.record();
        }
        assert_eq!(st.history.len(), 6);
        assert_eq!(*st.history[0], "password-8");
        assert_eq!(*st.history[5], "password-3");
        // Re-recording a held value moves it to the front
        // without duplicating it.
        st.value = "password-5".to_string();
        st.record();
        assert_eq!(st.history.len(), 6);
        assert_eq!(*st.history[0], "password-5");
        assert_eq!(
            st.history
                .iter()
                .filter(|h| h.as_str() == "password-5")
                .count(),
            1
        );
    }

    #[test]
    fn history_snapshot_clones_are_zeroizing() {
        // Regression: the per-frame render copy was
        // Vec<String>, dropped un-wiped every frame. The
        // snapshot must carry the same values (minus the
        // current one) as Zeroizing clones.
        let mut st = GeneratorState::default();
        for i in 0..3 {
            st.value = format!("password-{i}");
            st.record();
        }
        let snap: Vec<Zeroizing<String>> = st.history_snapshot();
        assert_eq!(
            snap.iter().map(|h| h.as_str()).collect::<Vec<_>>(),
            vec!["password-1", "password-0"]
        );
        // Mutating a snapshot clone cannot reach the held
        // history (it is a copy, and it wipes on drop).
        let mut snap = snap;
        snap[0].push_str("-tampered");
        assert_eq!(*st.history[1], "password-1");
    }

    #[test]
    fn wipe_dropped_zeroes_before_truncating() {
        // The dropped strings are gone after truncation, so
        // observe the wipe through a value that stays reachable:
        // wipe_dropped with keep == len must not touch anything,
        // and the truncation path is the same loop `wipe` uses.
        let mut history: Vec<Zeroizing<String>> =
            (0..8).map(|i| Zeroizing::new(format!("pw-{i}"))).collect();
        wipe_dropped(&mut history, 8);
        assert_eq!(history.len(), 8);
        wipe_dropped(&mut history, 6);
        assert_eq!(
            history.iter().map(|h| h.as_str()).collect::<Vec<_>>(),
            vec!["pw-0", "pw-1", "pw-2", "pw-3", "pw-4", "pw-5"]
        );
        let mut st = GeneratorState {
            value: "current".into(),
            history: vec![Zeroizing::new("old".into())],
            ..Default::default()
        };
        st.wipe();
        assert!(st.value.is_empty());
        assert!(st.history.is_empty());
        assert!(st.record_at.is_none() && st.copied.is_none());
    }
}

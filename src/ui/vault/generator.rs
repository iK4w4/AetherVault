//! The password generator: random characters or EFF-wordlist
//! passphrases, the exact entropy of what was generated, Copy, Save
//! as New Login, and this session's recent values.

use std::time::{Duration, Instant};

use eframe::egui::{self, Id, Pos2, Rect, ScrollArea, Sense, Ui, Vec2};

use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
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
    history: Vec<String>,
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
    Copy(String, &'static str),
    SaveAsLogin(String),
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
        self.history.iter_mut().for_each(wipe);
        self.history.clear();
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
            Err(e) => self.error = e.to_string(),
        }
    }

    fn record(&mut self) {
        self.record_at = None;
        let v = self.value.clone();
        self.history.retain(|h| *h != v);
        self.history.insert(0, v);
        self.history.truncate(6);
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
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.add_space((full - w) / 2.0);
                ui.vertical(|ui| {
                    ui.set_width(w);
                    let bg = ui.painter().add(egui::Shape::Noop);
                    let card =
                        egui::Frame::NONE
                            .inner_margin(egui::Margin::same(32))
                            .show(ui, |ui| {
                                ui.set_width(w - 64.0);
                                card_body(ui, th, st, &mut action);
                            });
                    ui.painter().set(
                        bg,
                        neu::surface_shape(th, card.response.rect, 22.0, Depth::Raised, th.bg),
                    );
                    if st.history.len() > 1 {
                        ui.add_space(24.0);
                        let bg = ui.painter().add(egui::Shape::Noop);
                        let card =
                            egui::Frame::NONE
                                .inner_margin(egui::Margin::same(24))
                                .show(ui, |ui| {
                                    ui.set_width(w - 48.0);
                                    crate::ui::widgets::text(
                                        ui,
                                        "Recent This Session",
                                        sans(14.0, Weight::SemiBold),
                                        th.text,
                                    );
                                    ui.add_space(14.0);
                                    let items: Vec<String> =
                                        st.history.iter().skip(1).cloned().collect();
                                    for (i, item) in items.iter().enumerate() {
                                        let (r, _) = ui.allocate_exact_size(
                                            Vec2::new(ui.available_width(), 46.0),
                                            Sense::hover(),
                                        );
                                        neu::surface(
                                            ui.painter(),
                                            th,
                                            r,
                                            14.0,
                                            Depth::InsetSm,
                                            th.bg,
                                        );
                                        crate::ui::widgets::text_in(
                                            ui,
                                            Rect::from_min_max(
                                                Pos2::new(r.left() + 16.0, r.top()),
                                                Pos2::new(r.right() - 90.0, r.bottom()),
                                            ),
                                            item,
                                            mono(13.0, Weight::Regular),
                                            th.text,
                                        );
                                        let br = Rect::from_min_max(
                                            Pos2::new(r.right() - 80.0, r.center().y - 15.0),
                                            Pos2::new(r.right() - 10.0, r.center().y + 15.0),
                                        );
                                        if Button::new(if st.copied(i + 1) {
                                            "Copied"
                                        } else {
                                            "Copy"
                                        })
                                        .size(30.0, 0.0, 10.0)
                                        .show_at(ui, th, br, Id::unique(("gen-hist", i)))
                                        .clicked()
                                        {
                                            st.copied = Some((i + 1, Instant::now()));
                                            action = Some(GeneratorAction::Copy(
                                                item.clone(),
                                                "Password",
                                            ));
                                        }
                                        ui.add_space(8.0);
                                    }
                                });
                        ui.painter().set(
                            bg,
                            neu::surface_shape(th, card.response.rect, 22.0, Depth::Raised, th.bg),
                        );
                    }
                    ui.add_space(32.0);
                });
            });
        });
    action
}

fn card_body(
    ui: &mut Ui,
    th: &Theme,
    st: &mut GeneratorState,
    action: &mut Option<GeneratorAction>,
) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::hover());
        neu::surface(ui.painter(), th, r, 14.0, Depth::InsetSm, th.bg);
        icons::paint(
            ui.painter(),
            Rect::from_center_size(r.center(), Vec2::splat(20.0)),
            Icon::WandSparkles,
            th.accent,
            false,
            th.bg,
        );
        ui.add_space(14.0);
        ui.vertical(|ui| {
            ui.add_space(2.0);
            crate::ui::widgets::text(
                ui,
                "Password Generator",
                sans(20.0, Weight::SemiBold),
                th.text,
            );
            crate::ui::widgets::text(
                ui,
                "Cryptographically random offline generation",
                sans(12.0, Weight::Regular),
                th.muted,
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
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
                44.0,
                false,
            ) {
                if (i == 1) != st.words {
                    st.words = i == 1;
                    st.dirty = true;
                }
            }
        });
    });
    ui.add_space(24.0);
    // Output.
    let bg = ui.painter().add(egui::Shape::Noop);
    let out = egui::Frame::NONE
        .inner_margin(egui::Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let text_w = ui.available_width() - 44.0 - 10.0 - 110.0 - 10.0;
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
                        .size(44.0, 20.0, 14.0)
                        .enabled(!st.value.is_empty())
                        .show(ui, th)
                        .clicked()
                    {
                        st.copied = Some((0, Instant::now()));
                        *action = Some(GeneratorAction::Copy(
                            st.value.clone(),
                            "Generated Password",
                        ));
                    }
                    ui.add_space(10.0);
                    if Button::icon_only(Icon::RefreshCw, 44.0)
                        .icon_size(16.0)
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
                ui.add_space(14.0);
                ui.horizontal_wrapped(|ui| {
                    crate::ui::widgets::text(
                        ui,
                        "Strength: ",
                        sans(12.0, Weight::Regular),
                        th.muted,
                    );
                    crate::ui::widgets::text(
                        ui,
                        &format!("at least {} bits", st.bits.floor() as u64),
                        sans(12.0, Weight::SemiBold),
                        th.text,
                    );
                    crate::ui::widgets::text(
                        ui,
                        " — computed from how this was generated, not estimated.",
                        sans(12.0, Weight::Regular),
                        th.muted,
                    );
                });
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                    if Button::new("Save as New Login")
                        .icon(Icon::Plus)
                        .color(th.accent)
                        .size(36.0, 16.0, 14.0)
                        .show(ui, th)
                        .clicked()
                    {
                        *action = Some(GeneratorAction::SaveAsLogin(st.value.clone()));
                    }
                });
            }
        });
    ui.painter().set(
        bg,
        neu::surface_shape(th, out.response.rect, 18.0, Depth::Inset, th.bg),
    );
    ui.add_space(24.0);

    let row_label = |ui: &mut Ui, label: &str, value: String| {
        ui.horizontal(|ui| {
            crate::ui::widgets::text(ui, label, sans(14.0, Weight::Medium), th.text);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                crate::ui::widgets::text(ui, &value, mono(14.0, Weight::SemiBold), th.accent)
            });
        });
        ui.add_space(10.0);
    };
    if st.words {
        row_label(ui, "Word Count", format!("{} words", st.word_count));
        if slider(ui, th, Id::unique("pp-words"), &mut st.word_count, 3, 10).changed {
            st.dirty = true;
        }
        ui.add_space(22.0);
        crate::ui::widgets::text(ui, "Word Separator", sans(14.0, Weight::Medium), th.text);
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 30.0) / 4.0;
            for (i, (_, label)) in SEPARATORS.iter().enumerate() {
                let active = st.separator == i;
                let b = Button::new(label)
                    .width(w)
                    .size(40.0, 0.0, 14.0)
                    .pressed(active)
                    .color(if active { th.accent } else { th.muted });
                if b.show(ui, th).clicked() && !active {
                    st.separator = i;
                    st.dirty = true;
                }
                ui.add_space(10.0);
            }
        });
        ui.add_space(18.0);
        ui.columns(2, |cols| {
            if switch_row(
                &mut cols[0],
                th,
                &mut st.capitalize,
                "Capitalize words",
                None,
                true,
            )
            .clicked()
            {
                st.dirty = true;
            }
            if switch_row(
                &mut cols[1],
                th,
                &mut st.number,
                "Include a number",
                None,
                true,
            )
            .clicked()
            {
                st.dirty = true;
            }
        });
    } else {
        row_label(ui, "Length", format!("{} characters", st.length));
        if slider(ui, th, Id::unique("pw-length"), &mut st.length, 8, 64).changed {
            st.dirty = true;
        }
        ui.add_space(22.0);
        let pools = [st.upper, st.lower, st.digits, st.symbols]
            .iter()
            .filter(|b| **b)
            .count();
        ui.columns(2, |cols| {
            let mut sw = |ui: &mut Ui, v: &mut bool, label: &str| {
                let enabled = !(*v && pools == 1);
                if switch_row(ui, th, v, label, None, enabled).clicked() && enabled {
                    st.dirty = true;
                }
                ui.add_space(12.0);
            };
            let (mut u, mut l, mut d, mut s) = (st.upper, st.lower, st.digits, st.symbols);
            sw(&mut cols[0], &mut u, "Uppercase (A–Z)");
            sw(&mut cols[1], &mut l, "Lowercase (a–z)");
            sw(&mut cols[0], &mut d, "Numbers (0–9)");
            sw(&mut cols[1], &mut s, "Symbols (!@#$%)");
            st.upper = u;
            st.lower = l;
            st.digits = d;
            st.symbols = s;
        });
        if switch_row(
            ui,
            th,
            &mut st.unambiguous,
            "Exclude ambiguous characters",
            Some("Avoids 0, O, 1, l, and I for easier manual reading"),
            true,
        )
        .clicked()
        {
            st.dirty = true;
        }
    }
}

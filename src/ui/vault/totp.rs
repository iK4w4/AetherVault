//! The live 2FA code: countdown ring, the code (split for reading,
//! Steam codes whole), and Copy. Codes are computed by the engine
//! once per time window, never per frame.

use std::time::Duration;

use eframe::egui::{Id, Pos2, Rect, Sense, Ui, Vec2};

use crate::logic::totp_input;
use crate::service::{Service, TotpReading};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::layout::{self, space};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::Button;
use crate::ui::widgets::ring::ring;

#[derive(Default)]
pub struct TotpView {
    /// Hash of the source (entry id, or the editor's unsaved
    /// secret) — the secret itself is never held here.
    source: u64,
    until_unix: u64,
    reading: Option<Result<TotpReading, String>>,
    copied_until: Option<std::time::Instant>,
}

fn source_key(source: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    source.hash(&mut h);
    h.finish()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl TotpView {
    /// Drop the cached code (on lock / entry change).
    /// The copy did not land: drop the "Copied" tick.
    pub fn clear_copied(&mut self) {
        self.copied_until = None;
    }

    pub fn wipe(&mut self) {
        if let Some(Ok(r)) = self.reading.as_mut() {
            crate::ui::wipe(&mut r.code);
        }
        *self = Self::default();
    }

    fn refresh(&mut self, source: &str, compute: impl FnOnce() -> Result<TotpReading, String>) {
        let now = now_unix();
        let key = source_key(source);
        if self.source != key || now >= self.until_unix || self.reading.is_none() {
            let r = compute();
            self.until_unix = match &r {
                Ok(reading) => now + reading.remaining_secs.max(1),
                Err(_) => now + 1,
            };
            self.source = key;
            self.reading = Some(r);
        }
    }

    pub fn show_for_entry(
        &mut self,
        ui: &mut Ui,
        th: &Theme,
        svc: &Service,
        entry_id: &str,
    ) -> Option<String> {
        self.refresh(&format!("entry:{entry_id}"), || {
            svc.totp_for_entry(entry_id)
        });
        self.paint(ui, th, false)
    }

    /// Editor preview for an unsaved secret.
    pub fn show_for_secret(
        &mut self,
        ui: &mut Ui,
        th: &Theme,
        svc: &Service,
        secret: &str,
    ) -> Option<String> {
        let (period, digits, algorithm) = totp_input::request_params(secret, 30, 6);
        let algorithm = algorithm.replace('-', "");
        self.refresh(&format!("secret:{secret}"), || {
            svc.totp_for_secret(secret, period, digits, &algorithm)
        });
        self.paint(ui, th, true)
    }

    fn paint(&mut self, ui: &mut Ui, th: &Theme, compact: bool) -> Option<String> {
        let w = ui.available_width();
        let mut copy = None;
        match &self.reading {
            Some(Ok(r)) => {
                // Same card grid as the detail field rows: ring
                // column at CARD_PAD, Copy BTN_H_XS tall ending
                // at CARD_PAD with the shared Copy width.
                let h = if compact {
                    layout::LIST_ROW_H + space::XS
                } else {
                    layout::LIST_ROW_H + space::XL
                };
                let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
                neu::surface(
                    ui.painter(),
                    th,
                    rect,
                    layout::RADIUS_CARD,
                    Depth::Inset,
                    th.bg,
                );
                let now = now_unix();
                let remaining = self.until_unix.saturating_sub(now).max(1);
                let period = r.step.max(1);
                let urgent = remaining <= 5.min((period as f32 * 0.2).ceil() as u64);
                let radius = if compact {
                    (layout::ICON_BTN_M - space::XXS) / 2.0
                } else {
                    (layout::BTN_H - space::XXS) / 2.0
                };
                let c = Pos2::new(rect.left() + layout::CARD_PAD + radius, rect.center().y);
                ring(
                    ui.painter(),
                    c,
                    radius,
                    3.0,
                    th.divider,
                    if urgent { th.danger } else { th.accent },
                    remaining as f32 / period as f32,
                );
                let n = crate::ui::widgets::galley(
                    ui,
                    &remaining.to_string(),
                    mono(11.0, Weight::Bold),
                    if urgent { th.danger } else { th.text },
                );
                ui.painter().galley(c - n.size() / 2.0, n, th.text);
                let x = c.x + radius + space::M;
                let code = &r.code;
                let shown = if r.steam || code.len() < 6 {
                    code.to_string()
                } else {
                    let split = if code.len() == 8 { 4 } else { 3 };
                    format!("{} {}", &code[..split], &code[split..])
                };
                let label_g = crate::ui::widgets::galley(
                    ui,
                    "2FA Sign-In Code",
                    sans(12.0, Weight::Medium),
                    th.muted,
                );
                let code_g = crate::ui::widgets::galley(
                    ui,
                    &shown,
                    mono(if compact { 20.0 } else { 26.0 }, Weight::Bold),
                    th.text,
                );
                let top = rect.center().y - (label_g.size().y + space::XXS + code_g.size().y) / 2.0;
                icons::paint(
                    ui.painter(),
                    Rect::from_min_size(
                        Pos2::new(x, top + (label_g.size().y - layout::ICON_S) / 2.0),
                        Vec2::splat(layout::ICON_S),
                    ),
                    Icon::ShieldCheck,
                    th.accent,
                    false,
                    th.bg,
                );
                let lh = label_g.size().y;
                let copy_w = super::detail::copy_width(ui);
                // Label and code clip before the Copy button.
                let clip = Rect::from_min_max(
                    Pos2::new(x, rect.top()),
                    Pos2::new(
                        rect.right() - layout::CARD_PAD - copy_w - space::M,
                        rect.bottom(),
                    ),
                );
                ui.painter().with_clip_rect(clip).galley(
                    Pos2::new(x + layout::ICON_S + space::XXS, top),
                    label_g,
                    th.muted,
                );
                ui.painter().with_clip_rect(clip).galley(
                    Pos2::new(x, top + lh + space::XXS),
                    code_g,
                    th.text,
                );
                let copied = self
                    .copied_until
                    .is_some_and(|t| t > std::time::Instant::now());
                let br = Rect::from_min_max(
                    Pos2::new(
                        rect.right() - layout::CARD_PAD - copy_w,
                        rect.center().y - layout::BTN_H_XS / 2.0,
                    ),
                    Pos2::new(
                        rect.right() - layout::CARD_PAD,
                        rect.center().y + layout::BTN_H_XS / 2.0,
                    ),
                );
                let mut b = Button::new(if copied { "Copied" } else { "Copy" })
                    .icon(if copied { Icon::Check } else { Icon::Copy })
                    .icon_size(layout::ICON_S)
                    .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                    .font(sans(12.0, Weight::Medium));
                b = if copied {
                    b.color(th.success)
                } else {
                    b.icon_color(th.muted)
                };
                if b.show_at(ui, th, br, Id::unique(("totp-copy", &self.source)))
                    .clicked()
                {
                    self.copied_until =
                        Some(std::time::Instant::now() + Duration::from_millis(1600));
                    copy = Some(code.to_string());
                }
                ui.ctx().request_repaint_after(Duration::from_millis(250));
            }
            Some(Err(_)) | None => {
                let retry_w =
                    crate::ui::widgets::galley(ui, "Retry", sans(12.0, Weight::SemiBold), th.text)
                        .size()
                        .x
                        + 2.0 * space::S
                        + space::XXS;
                // Wrap the message beside Retry: at the default
                // detail width it is wider than the space left,
                // and a hard clip cut it mid-word.
                let text_w =
                    (w - 2.0 * layout::CARD_PAD - if compact { 0.0 } else { retry_w + space::M })
                        .max(80.0);
                let msg = crate::ui::widgets::wrap_galley(
                    ui,
                    "That 2FA setup key doesn't work. Open Edit and check it for typos.",
                    sans(12.0, Weight::Regular),
                    th.danger,
                    text_w,
                );
                let row_h = (msg.size().y + 2.0 * space::S).max(layout::FIELD_H + space::XXS);
                let (rect, _) = ui.allocate_exact_size(Vec2::new(w, row_h), Sense::hover());
                neu::surface(
                    ui.painter(),
                    th,
                    rect,
                    layout::RADIUS_CTRL,
                    Depth::InsetSm,
                    th.bg,
                );
                ui.painter().galley(
                    Pos2::new(
                        rect.left() + layout::CARD_PAD,
                        rect.center().y - msg.size().y / 2.0,
                    ),
                    msg,
                    th.danger,
                );
                if !compact {
                    let br = Rect::from_min_max(
                        Pos2::new(
                            rect.right() - layout::CARD_PAD - retry_w,
                            rect.center().y - layout::BTN_H_XS / 2.0,
                        ),
                        Pos2::new(
                            rect.right() - layout::CARD_PAD,
                            rect.center().y + layout::BTN_H_XS / 2.0,
                        ),
                    );
                    if Button::new("Retry")
                        .size(layout::BTN_H_XS, 0.0, layout::RADIUS_S)
                        .show_at(ui, th, br, Id::unique("totp-retry"))
                        .clicked()
                    {
                        self.reading = None;
                    }
                }
            }
        }
        copy
    }
}

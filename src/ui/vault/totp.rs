//! The live 2FA code: countdown ring, the code (split for reading,
//! Steam codes whole), and Copy. Codes are computed by the engine
//! once per time window, never per frame.

use std::time::Duration;

use eframe::egui::{Id, Pos2, Rect, Role, Sense, Ui, Vec2};

use crate::logic::totp_input;
use crate::service::{totp_cache_key, Service, TotpReading};
use crate::ui::fonts::{mono, sans, Weight};
use crate::ui::icons::{self, Icon};
use crate::ui::layout::{self, space};
use crate::ui::neu::{self, Depth};
use crate::ui::style::Theme;
use crate::ui::widgets::button::Button;
use crate::ui::widgets::name_widget;
use crate::ui::widgets::ring::ring;

#[derive(Default)]
pub struct TotpView {
    /// Hash of the secret and code parameters (see
    /// `service::totp_cache_key`) — the secret itself is never
    /// held here, and editing an entry's secret changes the
    /// key, so a stale code is never served from the cache.
    source: u64,
    until_unix: u64,
    reading: Option<Result<TotpReading, String>>,
    copied_until: Option<std::time::Instant>,
}

/// What a screen reader announces for the live code. The code,
/// label and countdown are painted with the painter, not real
/// widgets, so without this a screen reader sees nothing at all
/// where a sighted user reads the code — the one value this card
/// exists for.
pub fn accessible_text(code: &str, remaining_secs: u64) -> String {
    if remaining_secs == 1 {
        format!("2FA sign-in code: {code}. 1 second left.")
    } else {
        format!("2FA sign-in code: {code}. {remaining_secs} seconds left.")
    }
}

/// The setup-key error, painted in the error branch and announced
/// to screen readers there. Only the fallback: when the engine
/// returned a reason, its own plain-words message is painted
/// instead (see `error_message`).
const ERROR_MESSAGE: &str = "That 2FA setup key doesn't work. Open Edit and check it for typos.";

/// What the error branch paints: the engine's own plain-words
/// reason when there is one, the generic fallback when the reading
/// never arrived. The service already maps every TOTP failure to a
/// specific fix ("counter-based key", "missing the secret part",
/// "too short", …), but the card discarded it and always showed the
/// generic "check it for typos" — so a counter-based key and a
/// mistyped secret looked identical, and the user had no way to
/// know which fix to try.
fn error_message(reading: &Option<Result<TotpReading, String>>) -> String {
    match reading {
        Some(Err(msg)) => msg.clone(),
        _ => ERROR_MESSAGE.to_string(),
    }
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

    fn refresh(&mut self, key: u64, compute: impl FnOnce() -> Result<TotpReading, String>) {
        let now = now_unix();
        if self.source != key || now >= self.until_unix || self.reading.is_none() {
            let r = compute();
            // Expiry comes from the reading's own generation
            // sample, not from `now` sampled before computing:
            // across a window boundary the two disagree, and
            // now + remaining kept a dead code alive (or killed
            // a live one early).
            self.until_unix = match &r {
                Ok(reading) => reading.valid_until_unix,
                Err(_) => now_unix() + 1,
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
        self.refresh(svc.totp_cache_key_for_entry(entry_id), || {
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
        self.refresh(totp_cache_key(secret, period, digits, &algorithm), || {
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
                let (rect, resp) = ui.allocate_exact_size(
                    Vec2::new(w, h),
                    // Focusable only when a screen reader is on,
                    // like the strength meter: otherwise the card
                    // stays out of the tab order, as before.
                    if ui.memory(|mem| mem.options.screen_reader) {
                        Sense::focusable_noninteractive()
                    } else {
                        Sense::hover()
                    },
                );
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
                // The painted code carries the whole reading — code
                // plus seconds left — so it is announced once,
                // here, and the painted label/ring are not named
                // again.
                name_widget(
                    &resp,
                    Role::Label,
                    true,
                    &accessible_text(&shown, remaining),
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
                let message = error_message(&self.reading);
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
                    &message,
                    sans(12.0, Weight::Regular),
                    th.danger,
                    text_w,
                );
                let row_h = (msg.size().y + 2.0 * space::S).max(layout::FIELD_H + space::XXS);
                let (rect, resp) = ui.allocate_exact_size(
                    Vec2::new(w, row_h),
                    if ui.memory(|mem| mem.options.screen_reader) {
                        Sense::focusable_noninteractive()
                    } else {
                        Sense::hover()
                    },
                );
                // The error is painted, not a real widget, so a
                // screen reader would otherwise miss it entirely.
                name_widget(&resp, Role::Label, true, &message);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessible_text_names_code_and_seconds_left() {
        // The painted code is invisible to a screen reader, so
        // this text is the whole announcement: the code as shown
        // (spaced for reading) plus how long it lasts.
        assert_eq!(
            accessible_text("123 456", 18),
            "2FA sign-in code: 123 456. 18 seconds left."
        );
        assert_eq!(
            accessible_text("123 456", 1),
            "2FA sign-in code: 123 456. 1 second left."
        );
        assert_eq!(
            accessible_text("ABCDEF", 30),
            "2FA sign-in code: ABCDEF. 30 seconds left."
        );
    }

    #[test]
    fn error_message_names_the_engine_reason() {
        // The card used to paint the generic fallback for every
        // failure, so a counter-based key and a mistyped secret
        // looked identical. The engine's own plain-words reason
        // is painted now; only a reading that never arrived falls
        // back to the generic message.
        let hotp = "That is a counter-based setup key, which AetherVault doesn't support. \
            Use the time-based 2FA setup key from the site instead.";
        assert_eq!(error_message(&Some(Err(hotp.to_string()))), hotp,);
        assert_eq!(
            error_message(&Some(Err("Vault is locked.".to_string()))),
            "Vault is locked.",
        );
        assert_eq!(error_message(&None), ERROR_MESSAGE);
    }

    #[test]
    fn cache_key_follows_secret_and_until_comes_from_sample() {
        let reading = |valid_until: u64| {
            Ok(TotpReading {
                code: zeroize::Zeroizing::new("123456".to_string()),
                remaining_secs: 30,
                step: 30,
                steam: false,
                valid_until_unix: valid_until,
            })
        };
        let mut view = TotpView::default();
        let key_a = totp_cache_key("JBSWY3DPEHPK3PXP", 30, 6, "SHA1");
        let key_b = totp_cache_key("GEZDGNBVGY3TQOJQ", 30, 6, "SHA1");
        assert_ne!(key_a, key_b);
        assert_ne!(key_a, totp_cache_key("JBSWY3DPEHPK3PXP", 60, 6, "SHA1"));
        let until = now_unix() + 3600;
        view.refresh(key_a, || reading(until));
        // Same key inside the window: cached, not recomputed.
        view.refresh(key_a, || panic!("recomputed inside window"));
        assert_eq!(view.until_unix, until);
        // A changed secret is a changed key: recompute even
        // though the old code's window has not ended.
        let until_b = until + 30;
        view.refresh(key_b, || reading(until_b));
        assert_eq!(view.until_unix, until_b);
        // Expiry is the reading's sampled valid-until, not
        // refresh-time + remaining (which would be ~now + 30).
        assert!(view.until_unix > now_unix() + 3000);
    }
}

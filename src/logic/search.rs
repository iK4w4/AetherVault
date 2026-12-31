//! Vault search: multi-token AND, ranked by where tokens hit
//! (title > username/site/email/tags > other fields), diacritics
//! folded, Arabic yeh/kaf unified with Persian, Arabic-Indic and
//! Persian digits folded. Never indexes what the UI keeps masked:
//! passwords, TOTP secrets, hidden custom-field values, CVV/PIN,
//! identity numbers, full card numbers (last 4 only). A custom
//! field whose label names a secret is treated as masked even
//! when its hidden flag is off (the editor lets that happen; the
//! importers already force such fields hidden), and a custom
//! value that is a URL — by label or by shape — indexes its host
//! only, never the path/query a reset link carries.

use unicode_normalization::UnicodeNormalization;

use crate::model::VaultEntry;

pub fn normalize(input: &str) -> String {
    // ASCII fast path (most titles/usernames/hosts): NFKD is the
    // identity on ASCII, none of the fold arms below match an
    // ASCII char, and ASCII lowercase is the whole case fold —
    // only control characters are stripped, exactly as below.
    if input.is_ascii() {
        let mut out = String::with_capacity(input.len());
        for b in input.bytes() {
            if !b.is_ascii_control() {
                out.push(b.to_ascii_lowercase() as char);
            }
        }
        return out;
    }
    let mut out = String::with_capacity(input.len());
    for c in input.nfkd() {
        // Combining marks, Arabic vowel marks, tatweel and the
        // zero-width joiners Persian/Arabic text is typed with
        // (ZWNJ in می‌خواهم) carry no search meaning. Same for a
        // BOM or zero-width space pasted in from a web page, and
        // for the other invisible formatting marks web/RTL text
        // carries: soft hyphen, LRM/RLM, bidi controls, bidi
        // isolates U+2066–U+2069, invisible operators
        // U+2061–U+2064, word joiner — all invisible, none of
        // them whitespace.
        // NFKD also yields combining marks outside U+0300–U+036F
        // (U+1AB0–U+1AFF, U+1DC0–U+1DFF, U+20D0–U+20F0,
        // U+FE20–U+FE2F) and variation selectors U+FE00–U+FE0F
        // (pasted from web/emoji text) — same treatment, or a
        // title carrying one is unfindable by its own title.
        if c.is_control()
            || ('\u{300}'..='\u{36f}').contains(&c)
            || ('\u{1ab0}'..='\u{1aff}').contains(&c)
            || ('\u{1dc0}'..='\u{1dff}').contains(&c)
            || ('\u{20d0}'..='\u{20f0}').contains(&c)
            || ('\u{fe00}'..='\u{fe0f}').contains(&c)
            || ('\u{e0100}'..='\u{e01ef}').contains(&c)
            || ('\u{fe20}'..='\u{fe2f}').contains(&c)
            || ('\u{64b}'..='\u{65f}').contains(&c)
            || ('\u{6d6}'..='\u{6ed}').contains(&c)
            || matches!(
                c,
                '\u{ad}'
                    | '\u{640}'
                    | '\u{200b}'
                    | '\u{200c}'
                    | '\u{200d}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{670}'
                    | '\u{feff}'
                    | '\u{2060}'
            )
            || ('\u{202a}'..='\u{202e}').contains(&c)
            || ('\u{2061}'..='\u{2064}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
            || c == '\u{61c}'
            || c == '\u{180e}'
        {
            continue;
        }
        match c {
            'ي' | 'ى' | 'ئ' => out.push('ی'),
            'ك' => out.push('ک'),
            // Alef variants all fold to plain alef; teh marbuta
            // to heh; waw-with-hamza to waw.
            'آ' | 'أ' | 'إ' | 'ٱ' => out.push('ا'),
            'ة' => out.push('ه'),
            'ؤ' => out.push('و'),
            '٠'..='٩' => out.push(char::from(b'0' + (c as u32 - 0x660) as u8)),
            '۰'..='۹' => out.push(char::from(b'0' + (c as u32 - 0x6f0) as u8)),
            // Letters NFKD does not decompose.
            // Greek final sigma folds to sigma (case folding,
            // not lowercasing: "ΟΔΟΣ" vs typed "οδος").
            'ς' => out.push('σ'),
            'ß' | 'ẞ' => out.push_str("ss"),
            'æ' | 'Æ' => out.push_str("ae"),
            'œ' | 'Œ' => out.push_str("oe"),
            'ø' | 'Ø' => out.push('o'),
            'ł' | 'Ł' => out.push('l'),
            'đ' | 'Đ' => out.push('d'),
            other => out.extend(other.to_lowercase()),
        }
    }
    out
}

struct Field {
    text: String,
    weight: u32,
}

impl Drop for Field {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.text.zeroize();
    }
}

/// One entry's searchable text, built once per vault change.
pub struct Indexed(Vec<Field>);

impl Indexed {
    /// Zero every indexed string now (on lock), instead of
    /// relying on drop order alone. `Field`'s own Drop does the
    /// same when the index is cleared; this makes the wipe
    /// explicit and testable.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        for f in &mut self.0 {
            f.text.zeroize();
        }
        self.0.clear();
        self.0.shrink_to_fit();
    }
}

pub fn index_entry(e: &VaultEntry) -> Indexed {
    let mut fields = Vec::new();
    // Macros, not a closure, so a pre-normalized field (the host,
    // the phone digits) can push directly without a second
    // normalize pass or a borrow fight with the closure.
    macro_rules! add {
        ($text:expr, $weight:expr) => {
            if !$text.is_empty() {
                fields.push(Field {
                    text: normalize($text),
                    weight: $weight,
                });
            }
        };
    }
    macro_rules! add_normalized {
        ($text:expr, $weight:expr) => {
            if !$text.is_empty() {
                fields.push(Field {
                    text: $text,
                    weight: $weight,
                });
            }
        };
    }
    // The host, extracted once: the 2FA-available check below and
    // the host field further down both need it, and
    // normalize_domain allocates on every call.
    let host = super::audit::normalize_domain(&e.url);
    // A title with no visible characters is displayed as
    // "Untitled Entry" in the list — index it under
    // that name so searching "untitled" finds it, the same
    // fold compare_titles uses.
    if super::validate::has_no_visible_characters(&e.title) {
        add!("Untitled Entry", 5);
    } else {
        add!(&e.title, 5);
    }
    // The kind itself ("card", "note", …): the list groups by
    // it, but search could not find an entry by it unless the
    // word happened to appear in a field. Weight 1, lowest —
    // a title match still outranks a category match.
    add!(e.category.as_str(), 1);
    // 2FA presence: the detail view shows a live code for entries
    // with a TOTP secret, but nothing in the index said so, so
    // "2fa"/"totp" found nothing. Weight 1, lowest — the secret
    // itself is never indexed, only its presence.
    if e.has_totp() {
        add!("2fa totp", 1);
    }
    // Invalid TOTP: the audit flags a stored secret that does not
    // validate (a typo'd base32 secret never generates a code, and
    // the detail view shows the setup-key error), but the index
    // never said so, so "invalid" found nothing for it. Weight 1,
    // lowest — same synthetic-field pattern as "invalid number"
    // below. Separate if, not else-if: the entry still has 2FA, so
    // "2fa"/"totp" still match it. Same validity check as the
    // audit's has_valid_totp.
    if e.has_totp() && !super::totp_input::is_valid(e.totp()) {
        add!("invalid totp", 1);
    }
    // 2FA on offer: the audit flags a login whose site offers 2FA
    // but no setup key is saved (NoTwoFactor), and the detail view
    // hints at it, but the index never said so, so
    // searching "2fa available" found nothing for it. Weight 1,
    // lowest — same synthetic-field pattern as "2fa totp".
    // Only logins: a card/note has no site login to protect, and
    // only when no secret is saved at all — a saved key, valid or
    // not, already indexes under "2fa totp"/"invalid totp".
    if !e.has_totp()
        && e.category.as_str() == "login"
        && host
            .as_deref()
            .is_some_and(super::audit::domain_supports_totp)
    {
        add!("2fa available", 1);
    }
    // Favorite: the detail view stars it and the list can filter
    // to favorites, but the index never said so, so "favorite"
    // found nothing. Weight 1, lowest — same synthetic-field
    // pattern as kind and 2FA. Both spellings,
    // since the UI says "Favorite" and the code says "favourite".
    if e.favorite {
        add!("favorite favourite", 1);
    }
    add!(&e.username, 3);
    // Host only: userinfo, path, query and fragment can all
    // carry secrets (reset links put tokens in the path), and
    // this index never holds what the UI keeps masked. The
    // audit's normalize_domain is the one host extractor:
    // backslash counts as a path delimiter there too, and an
    // opaque scheme (mailto:, data:, otpauth:, …) has no host,
    // so it indexes nothing instead of its secret body.
    if let Some(host) = &host {
        add!(host, 3);
    }
    add!(&e.email, 3);
    for t in &e.tags {
        add!(t, 3);
    }
    add!(&e.cardholder_name, 2);
    add!(&e.full_name, 2);
    // Normalized once: the digits-only check below compares
    // against this same form instead of normalizing again.
    let phone_normalized = normalize(&e.phone);
    add_normalized!(phone_normalized.clone(), 2);
    // Digits-only form, so typing the number without spaces,
    // dashes or a leading "+" ("15551234567", "5551234567")
    // finds the identity too: the query tokenizes to one token
    // and no field contained it. Same gap an earlier fix closed for
    // card expiry; the phone is shown in plain text in the
    // detail view, so indexing its digits adds no exposure.
    // Skipped when it duplicates the stored form.
    // From the folded form, so Arabic-Indic/Persian digits
    // count too (extracting from the raw phone missed them).
    let phone_digits: String = phone_normalized
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    if phone_digits.len() > 2 && phone_normalized != phone_digits {
        // ASCII digits: normalize is the identity on them.
        add_normalized!(phone_digits, 2);
    }
    add!(&e.address, 1);
    add!(&e.notes, 1);
    let digits = zeroize::Zeroizing::new(
        e.card_number
            .chars()
            .filter(char::is_ascii_digit)
            .collect::<String>(),
    );
    // Last 4 only, and only when there is more than that to
    // hide: a 4–5 digit "card number" would be indexed whole.
    if digits.len() >= 6 {
        add_normalized!(digits[digits.len() - 4..].to_string(), 2);
    }
    // Expiry is shown in plain text in the detail view, like the
    // cardholder name above — but it was the one card field the
    // index skipped, so a card could not be found by the date it
    // expires ("12/28"). Same weight as the cardholder name; the
    // value is MM/YY, no secret in it.
    if let Some(exp) = &e.card_expiry {
        add!(exp, 2);
        // Digits-only form, so typing the expiry without the
        // slash ("1228", "122029") finds the card too: the query
        // tokenizes to one token and no field contained it.
        let exp_digits: String = exp.chars().filter(char::is_ascii_digit).collect();
        if exp_digits.len() > 2 {
            add_normalized!(exp_digits, 2);
        }
        // Expired state: the detail view and the list
        // row both flag it, but the index never said
        // so, so "expired" found nothing. Weight 1, lowest —
        // same synthetic-field pattern as kind, 2FA
        // and favorite. The expiry itself is
        // already indexed above, so this adds no exposure.
        let (year, month) = super::card::current_year_month();
        if super::card::expiry_is_expired(exp, year, month) {
            add!("expired", 1);
        } else if super::card::expiry_is_expiring_soon(exp, year, month) {
            // Expiring soon: the editor warns the card
            // expires soon, but the index never said so, so
            // "expiring" found nothing. Weight 1, lowest — same
            // synthetic-field pattern as "expired" above. An
            // already-expired card is not expiring soon, so the
            // two words never both match one card.
            add!("expiring soon", 1);
        } else if !super::card::expiry_has_valid_format(exp) {
            // Invalid format: the audit flags a card
            // whose expiry cannot be read ("13/29", "28.12"),
            // but the index never said so, so "invalid" found
            // nothing. Weight 1, lowest — same synthetic-field
            // pattern as "expired" and "expiring soon" above.
            // Unparseable input reads as not expired and not
            // expiring soon, so the three words never both match
            // one card.
            add!("invalid expiry", 1);
        }
    }
    // Invalid number: the audit flags a card whose
    // number fails the Luhn checksum, but the index never said
    // so, so "invalid" found nothing for it. Weight 1, lowest —
    // same synthetic-field pattern as "invalid expiry" above.
    // Separate if, not else-if: a card can carry both a bad
    // number and a bad expiry. Same 13-digit floor as the audit:
    // shorter numbers are partial/legacy, not a failed checksum.
    if super::card::number_is_invalid(&e.card_number) {
        add!("invalid number", 1);
    }
    // Brand is shown in plain text in the detail view and the
    // editor ("Visa" for a 4111… card), like the expiry above —
    // but the index never said so, so searching "visa" found
    // nothing. Weight 1, lowest — a title match still outranks
    // a brand match. The "Card" fallback for an unknown brand
    // is the same word the category index already adds.
    if let Some(brand) = super::card::detect_brand(&e.card_number) {
        add!(brand, 1);
    }
    for f in &e.custom_fields {
        add!(&f.label, 2);
        if f.hidden || crate::import::is_sensitive_label(&f.label) {
            // Masked, or labelled as a secret whatever the flag
            // says: the label stays searchable, the value never
            // enters the index.
            continue;
        }
        if url_like_label(&f.label) || value_looks_like_url(&f.value) {
            // Same rule as the entry URL: host only, never the
            // path/query a reset link carries. The old check
            // matched only the exact "Additional URL" prefix, so
            // "additional url", "Website", "Reset link" — and a
            // URL pasted under any other label — indexed whole.
            if let Some(host) = super::audit::normalize_domain(f.value.trim()) {
                add!(&host, 1);
            }
        } else {
            add!(&f.value, 1);
        }
    }
    Indexed(fields)
}

/// A custom-field label that says the value is a link, in any
/// spelling the importers or the editor produce ("Additional
/// URL 2", "website_url", "Reset Link", …). Token-based, like
/// the sensitive-label judge, so "curly" is not a URL.
fn url_like_label(label: &str) -> bool {
    normalize(label)
        .split(|c: char| !c.is_alphanumeric())
        .any(|t| {
            matches!(
                t,
                "url"
                    | "urls"
                    | "uri"
                    | "link"
                    | "links"
                    | "website"
                    | "webpage"
                    | "homepage"
                    | "site"
            )
        })
}

/// A custom value that is a URL by shape, whatever its label:
/// a scheme, a protocol-relative or www. start, an opaque
/// scheme body (otpauth:, mailto:), or a bare host carrying a
/// path/query/fragment. Such a value indexes host-only (or
/// nothing, for opaque schemes) instead of whole.
fn value_looks_like_url(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() || v.chars().any(char::is_whitespace) {
        return false;
    }
    let lower = zeroize::Zeroizing::new(v.to_ascii_lowercase());
    if lower.contains("://")
        || lower.starts_with("//")
        || lower.starts_with("\\\\")
        || lower.starts_with("www.")
    {
        return true;
    }
    // scheme:body with no authority — an opaque URI whose body
    // can be a secret. A host:port is not a scheme.
    if let Some(colon) = v.find(':') {
        let scheme = &v[..colon];
        let after = &v[colon + 1..];
        let scheme_shaped = scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
        let port_like = {
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            digits > 0
                && after[digits..]
                    .chars()
                    .next()
                    .is_none_or(|c| matches!(c, '/' | '\\' | '?' | '#'))
        };
        if scheme_shaped && !port_like {
            return true;
        }
    }
    // Bare host with a path, query or fragment
    // ("example.com/reset/TOKEN", "example.com/reset?t=…"):
    // a dot before the first delimiter makes it URL-shaped,
    // so the path secret is not indexed whole. A plain
    // "docs/readme" path (no dot) stays searchable text.
    let first_delim = v.find(['/', '\\', '?', '#']);
    match first_delim {
        Some(i) => {
            let head = &v[..i];
            head.contains('.')
                && (matches!(v.as_bytes()[i], b'/' | b'\\')
                    || v[i..].contains(['?', '#'])
                    || head.contains('@'))
        }
        None => false,
    }
}

fn score(fields: &Indexed, tokens: &[String]) -> Option<u32> {
    let mut total = 0;
    for token in tokens {
        let best = fields
            .0
            .iter()
            .filter(|f| f.text.contains(token.as_str()))
            .map(|f| {
                f.weight
                    + if f.weight >= 5 && f.text.starts_with(token.as_str()) {
                        3
                    } else {
                        0
                    }
            })
            .max()?;
        total += best;
    }
    Some(total)
}

pub fn tokens(query: &str) -> Vec<String> {
    // Dedupe (order kept): "bank bank" must not double-count in
    // the score or require the token twice. Split on punctuation
    // as well as whitespace: a query pasted from a page or typed
    // as "bank,github" or "bank/github" is two tokens, not one
    // unmatchable blob. Fields keep their punctuation, so a split
    // token still matches inside "h.example" via `contains`.
    // HashSet dedupe (linear) + a token cap: a pasted query
    // with tens of thousands of unique tokens made dedupe
    // and per-token scoring hang the UI.
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for t in normalize(query).split(|c: char| !c.is_alphanumeric()) {
        if t.is_empty() || out.len() >= 64 {
            continue;
        }
        if seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

/// Filter + rank `candidates` (indices into `index`) for `query`.
/// Ties keep the caller's order. A blank query (empty or only
/// whitespace) returns the input; a query with no searchable
/// characters in it — only punctuation, e.g. "..." — matches
/// nothing, it does not return the whole vault.
pub fn search(index: &[Indexed], candidates: &[usize], query: &str) -> Vec<usize> {
    let toks = tokens(query);
    if toks.is_empty() {
        if query.trim().is_empty() {
            return candidates.to_vec();
        }
        return Vec::new();
    }
    let mut scored: Vec<(u32, usize, usize)> = candidates
        .iter()
        .enumerate()
        .filter_map(|(order, &i)| score(&index[i], &toks).map(|s| (s, order, i)))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, i)| i).collect()
}

#[cfg(test)]
mod tests {
    //! Ported from search.test.ts.
    use super::*;
    use crate::model::{Category, CustomField};

    fn entry(f: impl FnOnce(&mut VaultEntry)) -> VaultEntry {
        let mut e = VaultEntry::new(Category::Login, 1);
        e.title = "Entry".into();
        f(&mut e);
        e
    }

    fn run(entries: &[VaultEntry], q: &str) -> Vec<usize> {
        let index: Vec<Indexed> = entries.iter().map(index_entry).collect();
        let all: Vec<usize> = (0..entries.len()).collect();
        search(&index, &all, q)
    }

    #[test]
    fn folds_diacritics_and_case() {
        assert_eq!(normalize("Café Über"), "cafe uber");
    }

    #[test]
    fn unifies_arabic_yeh_kaf_to_persian() {
        assert_eq!(normalize("علي كريم"), normalize("علی کریم"));
    }

    #[test]
    fn folds_arabic_indic_and_persian_digits() {
        assert_eq!(normalize("١٢٣ ۴۵۶"), "123 456");
    }

    #[test]
    fn folds_zwnj_alef_teh_tatweel_and_latin_ligature_letters() {
        // ZWNJ-joined Persian matches the joined spelling.
        assert_eq!(normalize("می‌خواهم"), normalize("میخواهم"));
        assert_eq!(normalize("أحمد إبراهيم آدم"), normalize("احمد ابراهيم ادم"));
        assert_eq!(normalize("مدرسة"), normalize("مدرسه"));
        assert_eq!(normalize("کتـــاب"), normalize("کتاب"));
        assert_eq!(normalize("Straße Æsop Øya Łódź"), "strasse aesop oya lodz");
        assert_eq!(tokens("bank Bank bank"), vec!["bank".to_string()]);
    }

    #[test]
    fn folds_zero_width_space_and_bom() {
        // Titles pasted from a web page can carry a BOM or a
        // zero-width space; neither is whitespace, so without the
        // strip the entry was unfindable by its own title.
        assert_eq!(normalize("\u{feff}Bank\u{200b}"), "bank");
        assert_eq!(normalize("Bank"), normalize("\u{feff}Ba\u{200b}nk"));
        assert_eq!(tokens("\u{feff}bank\u{200b}"), vec!["bank".to_string()]);
    }

    #[test]
    fn folds_invisible_formatting_marks() {
        // Soft hyphen (web copy), LRM/RLM and bidi controls
        // (RTL text pasted from a page), word joiner: all
        // invisible, none whitespace, so without the strip the
        // entry was unfindable by its own title.
        assert_eq!(normalize("Bank\u{ad}"), "bank");
        assert_eq!(normalize("\u{200e}Bank\u{200f}"), "bank");
        assert_eq!(normalize("\u{202a}Bank\u{202c}"), "bank");
        assert_eq!(normalize("Ba\u{2060}nk"), "bank");
        assert_eq!(
            normalize("Bank"),
            normalize("\u{ad}Ba\u{200e}n\u{202b}k\u{2060}")
        );
        // Arabic letter mark (bidi control in Arabic/Persian
        // text) and Mongolian vowel separator (Cf, renders
        // invisible): same class, both missed until now.
        assert_eq!(normalize("Ba\u{61c}nk"), "bank");
        assert_eq!(normalize("Ba\u{180e}nk"), "bank");
        // Bidi isolates (LRI/RLI/FSI/PDI, pasted from RTL text)
        // and invisible operators (function application,
        // invisible times/separator/plus, pasted from math
        // text): Cf, invisible, not whitespace, not control.
        assert_eq!(normalize("Ba\u{2066}nk"), "bank");
        assert_eq!(normalize("Ba\u{2069}nk"), "bank");
        assert_eq!(normalize("Ba\u{2061}nk"), "bank");
        assert_eq!(normalize("Ba\u{2064}nk"), "bank");
        // Control characters (BEL, DEL, C1 NEL): invisible, not
        // whitespace — the editor refuses them at save time, but
        // an old vault can still hold one, and the strip missed
        // them, so the title was unfindable by its own title.
        assert_eq!(normalize("Ba\u{7}nk"), "bank");
        assert_eq!(normalize("\u{7f}Bank"), "bank");
        assert_eq!(normalize("Ba\u{85}nk"), "bank");
    }

    #[test]
    fn folds_variation_selectors_and_extra_combining_marks() {
        // Variation selectors (U+FE00–U+FE0F, pasted from
        // web/emoji text) and combining marks outside the
        // U+0300–U+036F block NFKD yields (U+1AB0, U+1DC0,
        // U+20D0, U+FE20 ranges) are invisible and carry no
        // search meaning — without the strip the entry was
        // unfindable by its own title.
        assert_eq!(normalize("Ba\u{fe0f}nk"), "bank");
        assert_eq!(normalize("Bank\u{fe0e}"), "bank");
        // Variation selectors supplement (U+E0100-U+E01EF,
        // pasted from emoji text): Mn, invisible, and NFKD
        // does not decompose them, so without the strip a
        // title carrying one is unfindable by its own title.
        assert_eq!(normalize("Ba\u{e0100}nk"), "bank");
        assert_eq!(normalize("Bank\u{e01ef}"), "bank");
        assert_eq!(normalize("a\u{20d0}"), "a");
        assert_eq!(normalize("e\u{1ab0}"), "e");
        assert_eq!(normalize("o\u{1dc0}"), "o");
        assert_eq!(normalize("u\u{fe20}"), "u");
        assert_eq!(tokens("ba\u{fe0f}nk"), vec!["bank".to_string()]);
    }

    #[test]
    fn wipe_zeroes_the_indexed_text() {
        let e = entry(|e| {
            e.title = "Alpha Bank".into();
            e.username = "john".into();
            e.notes = "secret-ish note".into();
        });
        let mut index = vec![index_entry(&e)];
        assert_eq!(search(&index, &[0], "alpha"), vec![0]);
        index[0].wipe();
        assert!(index[0].0.is_empty());
        assert!(search(&index, &[0], "alpha").is_empty());
    }

    #[test]
    fn multi_token_and_across_different_fields() {
        let a = entry(|e| {
            e.title = "GitHub".into();
            e.username = "john".into();
        });
        let b = entry(|e| {
            e.title = "GitLab".into();
            e.username = "jane".into();
        });
        assert_eq!(run(&[a, b], "git john"), vec![0]);
    }

    #[test]
    fn ranks_title_hits_above_notes_hits() {
        let in_notes = entry(|e| {
            e.title = "Other".into();
            e.notes = "my bank login".into();
        });
        let in_title = entry(|e| e.title = "Bank".into());
        assert_eq!(run(&[in_notes, in_title], "bank"), vec![1, 0]);
    }

    #[test]
    fn does_not_index_hidden_custom_field_values_or_full_card_numbers() {
        let secret = entry(|e| {
            e.title = "Vault".into();
            e.custom_fields.push(CustomField {
                id: "f1".into(),
                label: "Recovery".into(),
                value: "hidden-treasure".into(),
                hidden: true,
                rest: Default::default(),
            });
        });
        assert!(run(std::slice::from_ref(&secret), "hidden-treasure").is_empty());
        assert_eq!(run(std::slice::from_ref(&secret), "recovery").len(), 1);
        let card = entry(|e| {
            e.category = Category::Card;
            e.title = "Visa".into();
            e.card_number = "4111 1111 1111 1111".into();
        });
        assert!(run(std::slice::from_ref(&card), "4111111111111111").is_empty());
        assert_eq!(run(std::slice::from_ref(&card), "1111").len(), 1);
    }

    #[test]
    fn custom_url_and_sensitive_label_values_never_index_whole() {
        let field = |id: &str, label: &str, value: &str| CustomField {
            id: id.into(),
            label: label.into(),
            value: value.into(),
            hidden: false,
            rest: Default::default(),
        };
        // URL by label, in spellings the old exact-prefix check
        // missed; URL by shape under an innocent label; a
        // sensitive label with the hidden flag off. None may
        // index its secret part; hosts and labels still match.
        let e = entry(|e| {
            e.custom_fields = vec![
                field("1", "additional url", "https://a.example/reset/TOK1"),
                field("2", "Website", "https://b.example/x?t=TOK2"),
                field("3", "Reset link", "c.example/reset?t=TOK3"),
                field("4", "Homepage", "www.d.example/p#TOK4"),
                field("5", "Note", "https://e.example/reset/TOK5"),
                field("6", "Mirror", "otpauth://totp/x?secret=TOK6"),
                field("7", "Recovery code", "TOK7-plain"),
                field("8", "api_key", "TOK8plain"),
                field("9", "Nickname", "sunnyvale"),
            ];
        });
        for secret in [
            "tok1",
            "tok2",
            "tok3",
            "tok4",
            "tok5",
            "tok6",
            "tok7",
            "tok8plain",
        ] {
            assert!(run(std::slice::from_ref(&e), secret).is_empty(), "{secret}");
        }
        for host in [
            "a.example",
            "b.example",
            "c.example",
            "d.example",
            "e.example",
        ] {
            assert_eq!(run(std::slice::from_ref(&e), host).len(), 1, "{host}");
        }
        assert_eq!(run(std::slice::from_ref(&e), "recovery").len(), 1);
        assert_eq!(run(std::slice::from_ref(&e), "sunnyvale").len(), 1);
    }

    #[test]
    fn does_not_match_the_url_scheme_as_a_token() {
        let e = entry(|e| {
            e.title = "Site".into();
            e.url = "https://github.com/login".into();
        });
        assert!(run(std::slice::from_ref(&e), "https").is_empty());
        assert_eq!(run(std::slice::from_ref(&e), "github").len(), 1);
    }

    #[test]
    fn does_not_index_url_userinfo_query_or_fragment() {
        // A URL-embedded password/token is a secret; only the
        // host is searchable.
        let e = entry(|e| {
            e.title = "Site".into();
            e.url = "https://user:sekrit@h.example/signin?t=tok123#frag456".into();
        });
        for secret in ["sekrit", "tok123", "frag456", "user"] {
            assert!(run(std::slice::from_ref(&e), secret).is_empty(), "{secret}");
        }
        assert_eq!(run(std::slice::from_ref(&e), "h.example").len(), 1);
        // The path is not indexed ("signin" matches nothing) —
        // "login" would match now, but only via the category
        // index, not via this URL's path.
        assert!(run(std::slice::from_ref(&e), "signin").is_empty());
        let reset = entry(|e| {
            e.title = "Site".into();
            e.url = "https://x.example/reset/SECRETTOKEN123".into();
        });
        assert!(run(std::slice::from_ref(&reset), "secrettoken123").is_empty());
        assert_eq!(run(std::slice::from_ref(&reset), "x.example").len(), 1);
        // A short card number is not indexed whole as "last 4".
        let short = entry(|e| {
            e.category = Category::Card;
            e.title = "Card".into();
            e.card_number = "12345".into();
        });
        assert!(run(std::slice::from_ref(&short), "2345").is_empty());
    }

    #[test]
    fn backslash_url_and_opaque_schemes_index_no_secret() {
        // Backslash is a path delimiter to browsers: the reset
        // token after it must not glue onto the indexed host.
        let e = entry(|e| {
            e.title = "Site".into();
            e.url = r"https://h.example\reset\SECRETTOKEN123".into();
        });
        assert!(run(std::slice::from_ref(&e), "secrettoken123").is_empty());
        assert!(run(std::slice::from_ref(&e), "reset").is_empty());
        assert_eq!(run(std::slice::from_ref(&e), "h.example").len(), 1);
        // Opaque schemes index nothing from the URL at all.
        for url in [
            "mailto:alice@sekrit.example",
            "data:text/plain,SECRETTOKEN123",
            "javascript:SECRETTOKEN123",
            "otpauth://totp/X?secret=SECRETTOKEN123",
            "tel:+1555SECRETTOKEN123",
        ] {
            let e = entry(|e| {
                e.title = "Site".into();
                e.url = url.into();
            });
            assert!(
                run(std::slice::from_ref(&e), "secrettoken123").is_empty(),
                "{url}"
            );
            assert!(run(std::slice::from_ref(&e), "sekrit").is_empty(), "{url}");
        }
        // Additional URL fields get the same host-only rule.
        let e = entry(|e| {
            e.title = "Site".into();
            e.custom_fields.push(CustomField {
                id: "f1".into(),
                label: "Additional URL".into(),
                value: r"https://alt.example\reset\SECRETTOKEN123".into(),
                hidden: false,
                rest: Default::default(),
            });
        });
        assert!(run(std::slice::from_ref(&e), "secrettoken123").is_empty());
        assert_eq!(run(std::slice::from_ref(&e), "alt.example").len(), 1);
    }

    #[test]
    fn never_indexes_passwords() {
        let e = entry(|e| {
            e.title = "Site".into();
            e.password = Some("supersecretvalue".into());
        });
        assert!(run(&[e], "supersecretvalue").is_empty());
    }

    #[test]
    fn matches_persian_text_typed_with_arabic_letters() {
        let e = entry(|e| {
            e.title = "بانک ملی".into();
            e.username = "کاوه".into();
        });
        assert_eq!(run(&[e], "بانك").len(), 1);
    }

    #[test]
    fn index_stays_correct_across_repeated_searches_and_entry_replacement() {
        let e = entry(|e| {
            e.title = "Alpha Bank".into();
            e.username = "john".into();
        });
        assert_eq!(run(std::slice::from_ref(&e), "alpha").len(), 1);
        assert_eq!(run(std::slice::from_ref(&e), "alpha").len(), 1);
        assert!(run(std::slice::from_ref(&e), "gamma").is_empty());
        let mut edited = e.clone();
        edited.title = "Gamma Bank".into();
        assert_eq!(run(std::slice::from_ref(&edited), "gamma").len(), 1);
        assert!(run(std::slice::from_ref(&edited), "alpha").is_empty());
    }

    #[test]
    fn multi_byte_url_prefix_does_not_panic_and_www_still_strips() {
        // Byte 4 falls inside the second '€' — this used to panic
        // in index_entry, every frame, blanking the vault screen.
        let e = entry(|e| {
            e.title = "Site".into();
            e.url = "€€example.com".into();
        });
        assert_eq!(run(std::slice::from_ref(&e), "example").len(), 1);
        let w = entry(|e| {
            e.title = "Site".into();
            e.url = "https://www.€xample.com".into();
        });
        assert_eq!(run(std::slice::from_ref(&w), "€xample").len(), 1);
        assert!(run(std::slice::from_ref(&w), "www").is_empty());
    }

    #[test]
    fn empty_query_returns_input_order_untouched() {
        let a = entry(|_| {});
        let b = entry(|_| {});
        assert_eq!(run(&[a, b], "  "), vec![0, 1]);
    }

    #[test]
    fn punctuation_only_query_matches_nothing() {
        // "..." / "!!!" used to return the whole vault: tokens()
        // yields nothing for them, and search() treated no tokens
        // as an empty query. A blank query still returns
        // everything; a typed-but-unsearchable one must not.
        let e = entry(|e| {
            e.title = "GitHub Bank".into();
        });
        assert!(run(std::slice::from_ref(&e), "...").is_empty());
        assert!(run(std::slice::from_ref(&e), "!!!").is_empty());
        assert!(run(std::slice::from_ref(&e), ",,,").is_empty());
        // Invisible-only query: same, no searchable characters.
        assert!(run(std::slice::from_ref(&e), "\u{200c}").is_empty());
        // Blank query still returns the input untouched.
        assert_eq!(run(std::slice::from_ref(&e), "   ").len(), 1);
    }

    #[test]
    fn card_brand_is_searchable() {
        // The brand is shown in plain text in the detail view and
        // the editor ("Visa" for a 4111… card), like the expiry
        // the index already covers — but searching "visa" found
        // nothing, so a card could not be found by its brand.
        let a = entry(|e| {
            e.category = Category::Card;
            e.title = "Bank Card".into();
            e.card_number = "4111 1111 1111 1111".into();
        });
        let b = entry(|e| {
            e.category = Category::Card;
            e.title = "Other Card".into();
            e.card_number = "5500 0000 0000 0004".into();
        });
        assert_eq!(run(&[a.clone(), b.clone()], "visa"), vec![0]);
        assert_eq!(run(&[a.clone(), b.clone()], "mastercard"), vec![1]);
        // No card number stored: no brand, no match, no panic.
        let c = entry(|e| {
            e.category = Category::Card;
            e.title = "Empty Card".into();
        });
        assert!(run(std::slice::from_ref(&c), "visa").is_empty());
    }

    #[test]
    fn card_expiry_is_searchable() {
        // A card's expiry is shown in plain text in the detail
        // view, like the cardholder name the index already
        // covers — but searching "12/28" found nothing, so a
        // card could not be found by the date it expires.
        let a = entry(|e| {
            e.category = Category::Card;
            e.title = "Visa".into();
            e.card_expiry = Some("12/28".into());
        });
        let b = entry(|e| {
            e.title = "Other".into();
        });
        assert_eq!(run(&[a.clone(), b.clone()], "12/28"), vec![0]);
        assert_eq!(run(&[a.clone(), b.clone()], "28"), vec![0]);
        // No expiry stored: no match, and no panic on None.
        let c = entry(|e| {
            e.category = Category::Card;
            e.title = "Amex".into();
        });
        assert!(run(std::slice::from_ref(&c), "12/28").is_empty());
    }

    #[test]
    fn card_expiry_is_searchable_by_digits_only() {
        // The expiry is indexed as "12/28", but a user typing
        // the digits without the slash ("1228") found nothing:
        // the query tokenizes to one token "1228" and no field
        // contains it. Same for a 4-digit year ("12/2029").
        let a = entry(|e| {
            e.category = Category::Card;
            e.title = "Visa".into();
            e.card_expiry = Some("12/28".into());
        });
        let b = entry(|e| {
            e.title = "Other".into();
        });
        assert_eq!(run(&[a.clone(), b.clone()], "1228"), vec![0]);
        let c = entry(|e| {
            e.category = Category::Card;
            e.title = "Visa".into();
            e.card_expiry = Some("12/2029".into());
        });
        assert_eq!(run(&[c.clone(), b.clone()], "122029"), vec![0]);
        // The slash form still works, and a bare year alone
        // still matches via the stored form.
        assert_eq!(run(&[a.clone(), b.clone()], "12/28"), vec![0]);
        assert_eq!(run(&[c.clone(), b.clone()], "2029"), vec![0]);
    }

    #[test]
    fn expired_cards_are_searchable_by_expired() {
        // The detail view and the list row
        // both flag an expired card, but searching "expired"
        // found nothing: the index never said the card was
        // expired, so a user with several cards could not pull
        // up the dead ones. Same synthetic-field pattern as
        // kind, 2FA and favorite.
        let a = entry(|e| {
            e.category = Category::Card;
            e.title = "Old Visa".into();
            e.card_expiry = Some("01/20".into());
        });
        let b = entry(|e| {
            e.category = Category::Card;
            e.title = "Live Visa".into();
            e.card_expiry = Some("12/99".into());
        });
        let c = entry(|e| {
            e.title = "Other".into();
        });
        assert_eq!(run(&[a.clone(), b.clone(), c.clone()], "expired"), vec![0]);
        // A live card is not expired, and no expiry stored
        // means no match either.
        assert!(run(std::slice::from_ref(&b), "expired").is_empty());
        assert!(run(std::slice::from_ref(&c), "expired").is_empty());
    }

    #[test]
    fn expiring_soon_cards_are_searchable_by_expiring() {
        // The editor warns a card expires soon, but
        // searching "expiring" found nothing: the index only
        // said "expired", never "expiring soon". Same
        // synthetic-field pattern as "expired".
        // Dates are built off the real clock so the test never
        // goes stale: next month is always expiring soon, three
        // months out never is, last month is expired, not soon.
        let (year, month) = crate::logic::card::current_year_month();
        let expiry_in = |months: i64| {
            let total = (year as i64) * 12 + (month as i64 - 1) + months;
            let y = total.div_euclid(12) as u32;
            let m = total.rem_euclid(12) as u32 + 1;
            format!("{:02}/{:02}", m, y % 100)
        };
        let soon = entry(|e| {
            e.category = Category::Card;
            e.title = "Soon Visa".into();
            e.card_expiry = Some(expiry_in(1));
        });
        let later = entry(|e| {
            e.category = Category::Card;
            e.title = "Later Visa".into();
            e.card_expiry = Some(expiry_in(3));
        });
        let dead = entry(|e| {
            e.category = Category::Card;
            e.title = "Dead Visa".into();
            e.card_expiry = Some(expiry_in(-1));
        });
        assert_eq!(
            run(&[soon.clone(), later.clone(), dead.clone()], "expiring"),
            vec![0]
        );
        assert_eq!(
            run(
                &[soon.clone(), later.clone(), dead.clone()],
                "expiring soon"
            ),
            vec![0]
        );
        assert!(run(std::slice::from_ref(&later), "expiring").is_empty());
        assert!(run(std::slice::from_ref(&dead), "expiring").is_empty());
    }

    #[test]
    fn invalid_expiry_cards_are_searchable_by_invalid() {
        // The audit flags a card whose expiry has an
        // invalid format, but searching "invalid" found nothing:
        // the index never said the card's expiry was invalid,
        // so a user with several cards could not pull up the
        // ones whose expiry needs fixing. Same synthetic-field
        // pattern as "expired" and "expiring soon"
        //. "13/29" has no month 13, "28.12" is not
        // MM/YY at all; "12/99" is valid, no expiry means no
        // match either.
        let bad_month = entry(|e| {
            e.category = Category::Card;
            e.title = "Bad Month Visa".into();
            e.card_expiry = Some("13/29".into());
        });
        let bad_shape = entry(|e| {
            e.category = Category::Card;
            e.title = "Bad Shape Visa".into();
            e.card_expiry = Some("28.12".into());
        });
        let good = entry(|e| {
            e.category = Category::Card;
            e.title = "Good Visa".into();
            e.card_expiry = Some("12/99".into());
        });
        let none = entry(|e| {
            e.title = "Other".into();
        });
        let all = [
            bad_month.clone(),
            bad_shape.clone(),
            good.clone(),
            none.clone(),
        ];
        assert_eq!(run(&all, "invalid"), vec![0, 1]);
        assert_eq!(run(&all, "invalid expiry"), vec![0, 1]);
        assert!(run(std::slice::from_ref(&good), "invalid").is_empty());
        assert!(run(std::slice::from_ref(&none), "invalid").is_empty());
    }

    #[test]
    fn invalid_number_cards_are_searchable_by_invalid() {
        // The audit flags a card whose number fails
        // the Luhn checksum, but searching "invalid" found
        // nothing: the index never said the card's number was
        // invalid, so a user with several cards could not pull
        // up the ones whose number needs fixing. Same
        // synthetic-field pattern as "invalid expiry".
        // "4111 1111 1111 1112" fails the checksum by one digit;
        // "4111 1111 1111 1111" is valid, a 5-digit number is a
        // partial/legacy entry, not a failed checksum.
        let bad = entry(|e| {
            e.category = Category::Card;
            e.title = "Bad Number Visa".into();
            e.card_number = "4111 1111 1111 1112".into();
        });
        let good = entry(|e| {
            e.category = Category::Card;
            e.title = "Good Visa".into();
            e.card_number = "4111 1111 1111 1111".into();
        });
        let short = entry(|e| {
            e.category = Category::Card;
            e.title = "Short Number".into();
            e.card_number = "12345".into();
        });
        let none = entry(|e| {
            e.title = "Other".into();
        });
        let all = [bad.clone(), good.clone(), short.clone(), none.clone()];
        assert_eq!(run(&all, "invalid"), vec![0]);
        assert_eq!(run(&all, "invalid number"), vec![0]);
        assert!(run(std::slice::from_ref(&good), "invalid").is_empty());
        assert!(run(std::slice::from_ref(&short), "invalid").is_empty());
        assert!(run(std::slice::from_ref(&none), "invalid").is_empty());
    }

    #[test]
    fn phone_is_searchable_by_digits_only() {
        // The phone is indexed as stored ("+1 555-123-4567"),
        // but a user typing just the digits ("15551234567" or
        // "5551234567") found nothing: the query tokenizes to
        // one token and no field contains it. Same gap an earlier fix
        // closed for card expiry; the phone is shown in plain
        // text in the detail view, so indexing its digits adds
        // no exposure.
        let a = entry(|e| {
            e.category = Category::Identity;
            e.title = "Me".into();
            e.phone = "+1 555-123-4567".into();
        });
        let b = entry(|e| {
            e.title = "Other".into();
        });
        assert_eq!(run(&[a.clone(), b.clone()], "15551234567"), vec![0]);
        assert_eq!(run(&[a.clone(), b.clone()], "5551234567"), vec![0]);
        // The stored form still works, and a phone already
        // stored digits-only still matches.
        assert_eq!(run(&[a.clone(), b.clone()], "555-123-4567"), vec![0]);
        let c = entry(|e| {
            e.category = Category::Identity;
            e.title = "Plain".into();
            e.phone = "5551234567".into();
        });
        assert_eq!(run(&[c.clone(), b.clone()], "5551234567"), vec![0]);
    }

    #[test]
    fn category_name_is_searchable() {
        // The list groups entries by kind, but the search box
        // could not find them by it: a card titled "Visa" with
        // no "card" in any field never matched "card", so the
        // user could not pull up all their cards (or notes) by
        // typing the kind. Weight 1, lowest — a title match
        // still outranks a category match.
        let a = entry(|e| {
            e.category = Category::Card;
            e.title = "Visa".into();
        });
        let b = entry(|e| {
            e.title = "Other".into();
        });
        assert_eq!(run(&[a.clone(), b.clone()], "card"), vec![0]);
        let n = entry(|e| {
            e.category = Category::Note;
            e.title = "Shopping".into();
        });
        assert_eq!(run(&[n.clone(), b.clone()], "note"), vec![0]);
        // A login entry is not a card: no cross-kind match.
        assert!(run(std::slice::from_ref(&b), "card").is_empty());
    }

    #[test]
    fn untitled_entry_is_findable_by_its_display_name() {
        // The list row displays a title with no visible
        // characters as "Untitled Entry", but the
        // index held the raw invisible title, so searching
        // "untitled" found nothing.
        let untitled = entry(|e| {
            e.title = "\u{200c}".into();
        });
        let other = entry(|e| {
            e.title = "Other".into();
        });
        assert_eq!(run(&[untitled.clone(), other.clone()], "untitled"), vec![0]);
        assert_eq!(
            run(&[untitled.clone(), other.clone()], "untitled entry"),
            vec![0]
        );
        // "untitled" does not match a titled entry.
        assert!(run(std::slice::from_ref(&other), "untitled").is_empty());
    }

    #[test]
    fn entries_with_two_factor_are_findable_by_2fa() {
        // The detail view shows a live 2FA code for entries with
        // a TOTP secret, but the index held no trace of it, so
        // typing "2fa" or "totp" found nothing and the user could
        // not pull up all their 2FA entries.
        let a = entry(|e| {
            e.title = "GitHub".into();
            e.totp_secret = Some("AAAAAAAAAAAAAAAA".into());
        });
        let b = entry(|e| {
            e.title = "Other".into();
        });
        assert_eq!(run(&[a.clone(), b.clone()], "2fa"), vec![0]);
        assert_eq!(run(&[a.clone(), b.clone()], "totp"), vec![0]);
        // No TOTP secret: no match.
        assert!(run(std::slice::from_ref(&b), "2fa").is_empty());
    }

    #[test]
    fn invalid_totp_secrets_are_searchable_by_invalid() {
        // The audit flags a stored TOTP secret that does not
        // validate (a typo'd base32 secret never generates a code),
        // but the index never said so, so searching "invalid"
        // found nothing for it — same synthetic-field pattern as
        // "invalid number".
        let bad = entry(|e| {
            e.title = "GitHub".into();
            e.totp_secret = Some("JBSW!".into());
        });
        let good = entry(|e| {
            e.title = "Other".into();
            e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        });
        let none = entry(|e| {
            e.title = "Plain".into();
        });
        assert_eq!(run(&[bad.clone(), good.clone()], "invalid"), vec![0]);
        assert_eq!(run(&[bad.clone(), good.clone()], "invalid totp"), vec![0]);
        // A valid secret is still 2FA, not invalid; no secret at
        // all matches neither.
        assert!(run(std::slice::from_ref(&good), "invalid").is_empty());
        assert!(run(std::slice::from_ref(&none), "invalid").is_empty());
        assert_eq!(run(&[bad.clone(), good.clone()], "2fa"), vec![0, 1]);
    }

    #[test]
    fn logins_offering_2fa_without_a_saved_key_are_searchable() {
        // The audit flags a login whose site offers 2FA but no
        // setup key is saved (NoTwoFactor), and the detail view
        // hints at it, but the index never said so, so
        // searching "2fa available" found nothing for it.
        let offered = entry(|e| {
            e.title = "GitHub".into();
            e.url = "https://github.com".into();
        });
        let keyed = entry(|e| {
            e.title = "Keyed".into();
            e.url = "https://github.com".into();
            e.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        });
        let plain = entry(|e| {
            e.title = "Plain".into();
            e.url = "https://example.com".into();
        });
        assert_eq!(
            run(
                &[offered.clone(), keyed.clone(), plain.clone()],
                "2fa available"
            ),
            vec![0]
        );
        assert_eq!(
            run(
                &[offered.clone(), keyed.clone(), plain.clone()],
                "available"
            ),
            vec![0]
        );
        // A saved key (valid or not) already indexes under
        // "2fa totp"/"invalid totp", never under "available".
        assert!(run(std::slice::from_ref(&keyed), "available").is_empty());
        assert!(run(std::slice::from_ref(&plain), "available").is_empty());
    }

    #[test]
    fn favorites_are_findable_by_favorite() {
        // The detail view stars a favorite and the list can filter
        // to them, but the index held no trace of it, so typing
        // "favorite" found nothing and the user could not pull up
        // all their starred entries.
        let a = entry(|e| {
            e.title = "GitHub".into();
            e.favorite = true;
        });
        let b = entry(|e| {
            e.title = "Other".into();
        });
        assert_eq!(run(&[a.clone(), b.clone()], "favorite"), vec![0]);
        assert_eq!(run(&[a.clone(), b.clone()], "favourite"), vec![0]);
        // Not a favorite: no match.
        assert!(run(std::slice::from_ref(&b), "favorite").is_empty());
    }

    #[test]
    fn bare_host_path_secret_is_url_shaped_and_tokens_capped() {
        assert!(value_looks_like_url("example.com/reset/SECRETTOKEN"));
        assert!(!value_looks_like_url("docs/readme"));
        let many = (0..500)
            .map(|i| format!("tok{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(tokens(&many).len(), 64);
    }

    #[test]
    fn tokens_split_on_punctuation_not_just_whitespace() {
        // A pasted or hastily typed "bank,github" is two tokens,
        // not one blob that matches nothing.
        assert_eq!(
            tokens("bank,github"),
            vec!["bank".to_string(), "github".to_string()]
        );
        assert_eq!(
            tokens("bank/github; bank"),
            vec!["bank".to_string(), "github".to_string()]
        );
        assert_eq!(tokens("..."), Vec::<String>::new());
        let e = entry(|e| {
            e.title = "GitHub Bank".into();
        });
        assert_eq!(run(std::slice::from_ref(&e), "bank,github"), vec![0]);
        // Dotted hosts still match: "h.example" splits into two
        // tokens, both contained in the indexed host.
        let h = entry(|e| {
            e.title = "Site".into();
            e.url = "https://h.example/login".into();
        });
        assert_eq!(run(std::slice::from_ref(&h), "h.example"), vec![0]);
    }
}

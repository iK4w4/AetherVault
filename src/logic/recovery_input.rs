//! Live formatting of a typed recovery key into `AEV-XXXX-…`,
//! the same rule 1.1.0's `formatRecoveryKeyInput` applied.
//!
//! The formatter's output replaces the field, so it must never
//! invent or drop characters: filtering is ASCII-only before
//! uppercasing (full Unicode uppercase turned ß into SS and
//! ﬀ into FF, characters `try_normalize_recovery_key` would
//! have dropped), and an overlong body is shown overlong
//! instead of silently truncated into a well-formed wrong key.

pub fn format_input(raw: &str) -> String {
    // ASCII first, exactly like `try_normalize_recovery_key`.
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.is_empty() {
        return String::new();
    }
    if clean == "A" || clean == "AE" || clean == "AEV" {
        return clean;
    }
    let explicit_prefix = raw
        .trim_start_matches(|c: char| {
            c.is_whitespace()
                || super::validate::is_invisible_paste_mark(c)
                || super::validate::is_combining_mark(c)
        })
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("AEV-"));
    // A bare 24 characters starting with AEV is what
    // normalisation rejects as a truncated full key, so it is
    // grouped as typed — never dressed up with an added `AEV-`
    // prefix that makes it look like a complete key.
    if !explicit_prefix && clean.len() == 24 && clean.starts_with("AEV") {
        return group(&clean);
    }
    // The AEV prefix is stripped when it was typed explicitly,
    // or when the length rules out a bare 24-char body (typing
    // a full key without dashes, partial or overlong). At
    // exactly 24 without an explicit prefix the bare-body
    // reading wins — handled above for the AEV-starting case.
    let body = if clean.starts_with("AEV") && (explicit_prefix || clean.len() != 24) {
        &clean[3..]
    } else {
        &clean[..]
    };
    if body.is_empty() {
        return "AEV".to_string();
    }
    format!("AEV-{}", group(body))
}

fn group(body: &str) -> String {
    body.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::format_input;

    #[test]
    fn formats_like_1_1_0() {
        assert_eq!(format_input("aev"), "AEV");
        assert_eq!(format_input("2u9mdrn5"), "AEV-2U9M-DRN5");
        assert_eq!(
            format_input("AEV-2U9M-DRN5-4LHA-DK8U-836Y-ECTG"),
            "AEV-2U9M-DRN5-4LHA-DK8U-836Y-ECTG"
        );
        assert_eq!(
            format_input("2U9MDRN54LHADK8U836YECTG"),
            "AEV-2U9M-DRN5-4LHA-DK8U-836Y-ECTG"
        );
    }

    #[test]
    fn unicode_uppercase_expansions_are_dropped_not_kept() {
        // ß→SS, ﬀ→FF, ſ→S, ı→I under full Unicode
        // uppercase; normalisation drops all of them.
        assert_eq!(format_input("ß"), "");
        assert_eq!(format_input("ﬀ"), "");
        assert_eq!(format_input("ſı"), "");
        assert_eq!(format_input("aev-ß2u9m"), "AEV-2U9M");
    }

    #[test]
    fn overlong_input_is_shown_not_truncated() {
        // 30-char body: every character survives formatting, so
        // the length error at submit is about what was pasted.
        let body = "2U9MDRN54LHADK8U836YECTGABCD12";
        assert_eq!(body.len(), 30);
        let formatted = format_input(body);
        assert_eq!(formatted, "AEV-2U9M-DRN5-4LHA-DK8U-836Y-ECTG-ABCD-12");
        assert_eq!(format_input(&formatted), formatted);
        let prefixed = format_input(&format!("AEV-{body}"));
        assert_eq!(prefixed, formatted);
    }

    #[test]
    fn leading_invisible_mark_does_not_hide_explicit_prefix() {
        // A recovery key pasted from a web page can carry a BOM,
        // zero-width space or LRM before "AEV-"; trim_start does
        // not strip those (not whitespace), so the prefix check
        // missed and a truncated 24-char key was grouped as a
        // bare body ("AEV2-U9MD-…") instead of the prefixed
        // reading ("AEV-2U9M-…") the same key shows clean.
        let clean = "AEV-2U9MDRN54LHADK8U836YE";
        let expected = "AEV-2U9M-DRN5-4LHA-DK8U-836Y-E";
        assert_eq!(format_input(clean), expected);
        assert_eq!(format_input("\u{feff}AEV-2U9MDRN54LHADK8U836YE"), expected);
        assert_eq!(format_input("\u{200b}AEV-2U9MDRN54LHADK8U836YE"), expected);
        assert_eq!(format_input("\u{200e}AEV-2U9MDRN54LHADK8U836YE"), expected);
    }

    #[test]
    fn leading_combining_mark_does_not_hide_explicit_prefix() {
        // Same display bug an earlier fix closed for BOM/ZWSP/LRM, now for
        // a leading combining mark (that set): a pasted key
        // carrying one before "AEV-" had its prefix missed, so a
        // truncated 24-char key grouped as a bare body instead of
        // the prefixed reading the same key shows clean.
        let clean = "AEV-2U9MDRN54LHADK8U836YE";
        let expected = "AEV-2U9M-DRN5-4LHA-DK8U-836Y-E";
        assert_eq!(format_input("\u{301}AEV-2U9MDRN54LHADK8U836YE"), expected);
        assert_eq!(format_input("\u{20d0}AEV-2U9MDRN54LHADK8U836YE"), expected);
        assert_eq!(format_input(clean), expected);
    }

    #[test]
    fn bare_24_starting_with_aev_is_not_dressed_as_complete() {
        // Normalisation rejects this as a truncated full key;
        // the preview must not add the prefix that would make
        // it look complete.
        let bare = "AEV2U9MDRN54LHADK8U836YE";
        assert_eq!(bare.len(), 24);
        let formatted = format_input(bare);
        assert_eq!(formatted, "AEV2-U9MD-RN54-LHAD-K8U8-36YE");
        assert_eq!(format_input(&formatted), formatted);
    }
}

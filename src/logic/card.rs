//! Card helpers: brand detection, Luhn check, grouping, masking.

fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

/// True when the digit prefix falls in `lo..=hi` (same width).
/// A partial prefix (still being typed) matches when it could
/// still grow into the range.
fn prefix_in(d: &str, lo: u32, hi: u32) -> bool {
    if d.len() < 2 {
        return false;
    }
    let width = lo.to_string().len().max(hi.to_string().len());
    if d.len() >= width {
        return d[..width]
            .parse::<u32>()
            .is_ok_and(|v| (lo..=hi).contains(&v));
    }
    let scale = 10u32.pow((width - d.len()) as u32);
    let Ok(v) = d.parse::<u32>() else {
        return false;
    };
    v * scale <= hi && (v + 1) * scale > lo
}

pub fn detect_brand(card_number: &str) -> Option<&'static str> {
    let d = digits(card_number);
    if d.is_empty() {
        return None;
    }
    Some(if d.starts_with('4') {
        "Visa"
    } else if prefix_in(&d, 51, 55) || prefix_in(&d, 2221, 2720) {
        // Mastercard 2-series is 2221–2720, not all of 22–27.
        "Mastercard"
    } else if prefix_in(&d, 34, 34) || prefix_in(&d, 37, 37) {
        "Amex"
    } else if d.starts_with("6011")
        || prefix_in(&d, 622126, 622925)
        || prefix_in(&d, 644, 649)
        || d.starts_with("65")
    {
        "Discover"
    } else if prefix_in(&d, 300, 305) || prefix_in(&d, 36, 36) || prefix_in(&d, 38, 39) {
        "Diners Club"
    } else if prefix_in(&d, 3528, 3589) {
        "JCB"
    } else if prefix_in(&d, 50, 50)
        || prefix_in(&d, 56, 58)
        || prefix_in(&d, 6304, 6304)
        || prefix_in(&d, 6759, 6759)
        || prefix_in(&d, 6761, 6763)
    {
        // Maestro: 50, 56–58, 6304, 6759, 6761–6763. No overlap
        // with the brands above (Mastercard starts 51–55, Discover
        // 644–649/65, UnionPay 62), so order here is free.
        "Maestro"
    } else if d.starts_with("62") {
        "UnionPay"
    } else {
        "Card"
    })
}

pub fn is_valid_luhn(card_number: &str) -> bool {
    let d = digits(card_number);
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for c in d.bytes().rev() {
        let mut v = u32::from(c - b'0');
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Whether a card number fails its Luhn checksum: 13 or more
/// digits — ISO/IEC 7812 caps real cards at 19, and
/// `is_valid_luhn` already rejects anything past that, so a
/// stored 20-digit number is invalid by definition, not a
/// partial draft. Shorter numbers are partial/legacy, not a
/// failed checksum. One shared predicate so the four surfaces
/// can never drift apart again.
pub fn number_is_invalid(card_number: &str) -> bool {
    let digit_len = card_number.chars().filter(char::is_ascii_digit).count();
    digit_len >= 13 && !is_valid_luhn(card_number)
}

pub fn format_groups(card_number: &str) -> String {
    let d = digits(card_number);
    if d.is_empty() {
        return String::new();
    }
    if d.starts_with("34") || d.starts_with("37") {
        // Amex 4-6-5, but never truncate: digits past 15 (a
        // longer number with an Amex prefix) keep grouping by 4
        // instead of being silently dropped in the editor.
        let mut parts: Vec<&str> = vec![
            &d[..d.len().min(4)],
            d.get(4..d.len().min(10)).unwrap_or(""),
            d.get(10..d.len().min(15)).unwrap_or(""),
        ];
        if d.len() > 15 {
            parts.extend(
                d.as_bytes()[15..]
                    .chunks(4)
                    .map(|c| std::str::from_utf8(c).unwrap_or("")),
            );
        }
        return parts
            .iter()
            .filter(|p| !p.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
    }
    if detect_brand(&d) == Some("Diners Club") {
        // Diners Club 4-6-4, same never-truncate overflow as
        // Amex above: digits past 14 keep grouping by 4.
        let mut parts: Vec<&str> = vec![
            &d[..d.len().min(4)],
            d.get(4..d.len().min(10)).unwrap_or(""),
            d.get(10..d.len().min(14)).unwrap_or(""),
        ];
        if d.len() > 14 {
            parts.extend(
                d.as_bytes()[14..]
                    .chunks(4)
                    .map(|c| std::str::from_utf8(c).unwrap_or("")),
            );
        }
        return parts
            .iter()
            .filter(|p| !p.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
    }
    d.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn masked(card_number: &str) -> String {
    let d = digits(card_number);
    if d.len() < 4 {
        return "•••• ••••".to_string();
    }
    format!("•••• •••• •••• {}", &d[d.len() - 4..])
}

/// "•••• 1234" list subtitle, or `None` with fewer than 4 digits.
pub fn last_four(card_number: &str) -> Option<String> {
    let d = digits(card_number);
    (d.len() >= 4).then(|| format!("•••• {}", &d[d.len() - 4..]))
}

/// The editor's live MM/YY formatting of typed digits. A month
/// that can never be valid (00, or 13–99) is clamped into 01–12
/// as it is typed, instead of showing "13/29" live and only
/// failing at save time (`valid_expiry` rejects it there).
/// Keeps up to a 4-digit year: `valid_expiry` accepts MM/YYYY,
/// but taking only 4 digits turned a typed "12/2029" into
/// "12/20" — a different, past year.
pub fn format_expiry_input(raw: &str) -> String {
    let d: String = digits(raw).chars().take(6).collect();
    if d.len() > 2 {
        let month: u32 = d[..2].parse().unwrap_or(0);
        format!("{:02}/{}", month.clamp(1, 12), &d[2..])
    } else {
        d
    }
}

/// Parse an MM/YY or MM/YYYY expiry into (year, month). A 2-digit
/// year is 20YY. Unparseable input (bad month, wrong year length)
/// is None — format is `valid_expiry`'s job, not this one's.
fn parse_expiry(expiry: &str) -> Option<(u32, u32)> {
    let (m, y) = expiry.split_once('/')?;
    let mo: u32 = m.parse().ok()?;
    let mut yr: u32 = y.parse().ok()?;
    if !(1..=12).contains(&mo) {
        return None;
    }
    if y.len() == 2 {
        yr += 2000;
    } else if y.len() != 4 {
        return None;
    }
    Some((yr, mo))
}

/// True when an expiry parses as a real MM/YY or MM/YYYY date.
/// `expiry_is_expired`/`expiry_is_expiring_soon` both read
/// unparseable input as not-expired, so an imported card carrying
/// one ("13/29", "28.12" — `normalize_expiry` leaves shapes it
/// cannot read raw) needs its own check.
pub fn expiry_has_valid_format(expiry: &str) -> bool {
    parse_expiry(expiry).is_some()
}

/// True when a card expiry (MM/YY or MM/YYYY) is already past
/// the given current year/month. A card stays valid through its
/// expiry month, so the same month reads as not expired. A
/// 2-digit year is 20YY; unparseable input reads as not expired
/// — format is `valid_expiry`'s job, not this one's.
pub fn expiry_is_expired(expiry: &str, year: u32, month: u32) -> bool {
    let Some((yr, mo)) = parse_expiry(expiry) else {
        return false;
    };
    yr < year || (yr == year && mo < month)
}

/// True when a card expires soon: not already expired, and its
/// expiry month is this month or one of the next two — the card
/// stops working at the end of that month, so a card expiring
/// next month deserves a heads-up before it is expired. Same
/// parse rules as `expiry_is_expired`.
pub fn expiry_is_expiring_soon(expiry: &str, year: u32, month: u32) -> bool {
    let Some((yr, mo)) = parse_expiry(expiry) else {
        return false;
    };
    if yr < year || (yr == year && mo < month) {
        return false;
    }
    let months_until = (yr as i64 - year as i64) * 12 + (mo as i64 - month as i64);
    (0..=2).contains(&months_until)
}

/// Current (year, month) from the system clock, no external date
/// dependency — days since the epoch to a civil date (Hinnant's
/// algorithm), so the detail view can flag an expired card.
pub fn current_year_month() -> (u32, u32) {
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y } as u32;
    (y, m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brands_luhn_and_formatting() {
        assert_eq!(detect_brand("4111 1111 1111 1111"), Some("Visa"));
        assert_eq!(detect_brand("5500 0000 0000 0004"), Some("Mastercard"));
        assert_eq!(detect_brand("2221000000000009"), Some("Mastercard"));
        assert_eq!(detect_brand("378282246310005"), Some("Amex"));
        assert_eq!(detect_brand("6011111111111117"), Some("Discover"));
        // Brand range edges, not just first-two approximations.
        assert_eq!(detect_brand("2720990000000000"), Some("Mastercard"));
        assert_eq!(detect_brand("2721000000000000"), Some("Card"));
        assert_eq!(detect_brand("2220000000000000"), Some("Card"));
        assert_eq!(detect_brand("5600000000000000"), Some("Maestro"));
        assert_eq!(detect_brand("6229250000000000"), Some("Discover"));
        assert_eq!(detect_brand("6229260000000000"), Some("UnionPay"));
        assert_eq!(detect_brand("6440000000000000"), Some("Discover"));
        assert_eq!(detect_brand("3528000000000000"), Some("JCB"));
        assert_eq!(detect_brand("30000000000000"), Some("Diners Club"));
        assert_eq!(detect_brand("9999"), Some("Card"));
        assert_eq!(detect_brand(""), None);
        assert!(is_valid_luhn("4111 1111 1111 1111"));
        assert!(!is_valid_luhn("4111 1111 1111 1112"));
        assert_eq!(format_groups("378282246310005"), "3782 822463 10005");
        // Past 15 digits nothing is truncated away.
        assert_eq!(format_groups("37828224631000599"), "3782 822463 10005 99");
        assert_eq!(format_groups("41111111"), "4111 1111");
        assert_eq!(masked("4111111111111111"), "•••• •••• •••• 1111");
        assert_eq!(format_expiry_input("1229"), "12/29");
        assert_eq!(format_expiry_input("1"), "1");
    }

    #[test]
    fn number_is_invalid_flags_only_a_full_length_failing_checksum() {
        assert!(number_is_invalid("4111 1111 1111 1112"));
        assert!(!number_is_invalid("4111 1111 1111 1111"));
        assert!(!number_is_invalid("4111 1111 111"));
        assert!(!number_is_invalid(""));
    }

    #[test]
    fn number_is_invalid_flags_a_number_longer_than_any_real_card() {
        // ISO/IEC 7812 caps payment cards at 19 digits, so a
        // stored 20-digit number cannot be a real card — but the
        // predicate only flagged 13–19 digits, so it read as
        // fine on every surface (audit, search, detail, list)
        // while the editor still warned about it live.
        assert!(number_is_invalid("4111 1111 1111 1111 1111"));
        assert!(number_is_invalid("41111111111111111111"));
        // 19 digits that pass Luhn still read as valid.
        assert!(!number_is_invalid("4111 1111 1111 1111 110"));
    }

    #[test]
    fn maestro_cards_are_named() {
        // Maestro (50, 56–58, 6304, 6759, 6761–6763) fell through
        // to the generic "Card" fallback while every other major
        // brand was named — so a Maestro card showed no brand in
        // the detail view and "maestro" found nothing in search.
        assert_eq!(detect_brand("5000000000000000"), Some("Maestro"));
        assert_eq!(detect_brand("5600000000000000"), Some("Maestro"));
        assert_eq!(detect_brand("5899999999999999"), Some("Maestro"));
        assert_eq!(detect_brand("6304000000000000"), Some("Maestro"));
        assert_eq!(detect_brand("6759000000000000"), Some("Maestro"));
        assert_eq!(detect_brand("6761000000000000"), Some("Maestro"));
        assert_eq!(detect_brand("6763000000000000"), Some("Maestro"));
        // Edges: just outside the ranges stays generic.
        assert_eq!(detect_brand("5100000000000000"), Some("Mastercard"));
        assert_eq!(detect_brand("5900000000000000"), Some("Card"));
        assert_eq!(detect_brand("6305000000000000"), Some("Card"));
        assert_eq!(detect_brand("6760000000000000"), Some("Card"));
        assert_eq!(detect_brand("6764000000000000"), Some("Card"));
    }

    #[test]
    fn diners_club_cards_group_four_six_four() {
        // Diners Club numbers are 14 digits grouped 4-6-4, but
        // format_groups only special-cased Amex 4-6-5 — a Diners
        // card came out 4-4-4-2 in the editor.
        assert_eq!(format_groups("30569309025904"), "3056 930902 5904");
        assert_eq!(format_groups("36148900647913"), "3614 890064 7913");
        // Past 14 digits nothing is truncated away.
        assert_eq!(format_groups("3056930902590499"), "3056 930902 5904 99");
    }

    #[test]
    fn format_expiry_input_clamps_invalid_month() {
        assert_eq!(format_expiry_input("1329"), "12/29");
        assert_eq!(format_expiry_input("9929"), "12/29");
        assert_eq!(format_expiry_input("0029"), "01/29");
        assert_eq!(format_expiry_input("1229"), "12/29");
        assert_eq!(format_expiry_input("129"), "12/9");
        assert_eq!(format_expiry_input("1"), "1");
    }

    #[test]
    fn format_expiry_input_keeps_a_four_digit_year() {
        // `valid_expiry` accepts a 2–4 digit year, but the live
        // formatter kept only 4 digits total — typing 12/2029
        // came out as "12/20", a different (past) year.
        assert_eq!(format_expiry_input("122029"), "12/2029");
        assert_eq!(format_expiry_input("12/2029"), "12/2029");
        assert_eq!(format_expiry_input("132029"), "12/2029");
        assert_eq!(format_expiry_input("1229"), "12/29");
    }

    #[test]
    fn expired_card_expiries_are_detected() {
        // An expired card saved years ago shows its expiry raw in the
        // detail view with nothing marking it expired — `valid_expiry`
        // is format-only, so "01/20" saves fine and reads fine.
        // A card is expired when its month has passed: same month
        // still counts as valid, the month before does not.
        assert!(expiry_is_expired("01/20", 2026, 12));
        assert!(expiry_is_expired("11/26", 2026, 12));
        assert!(!expiry_is_expired("12/26", 2026, 12));
        assert!(!expiry_is_expired("01/27", 2026, 12));
        assert!(!expiry_is_expired("12/2029", 2026, 12));
        assert!(expiry_is_expired("12/2020", 2026, 12));
        // Unparseable input is not ours to flag here — `valid_expiry`
        // owns format, so it reads as not-expired, never as expired.
        assert!(!expiry_is_expired("", 2026, 12));
        assert!(!expiry_is_expired("13/29", 2026, 12));
    }

    #[test]
    fn expiring_soon_covers_current_and_next_two_months() {
        // "now" is Dec 2026: the current month and the next two
        // are soon, the third is not, last month is expired
        // (never soon), unparseable is never soon.
        assert!(expiry_is_expiring_soon("12/26", 2026, 12));
        assert!(expiry_is_expiring_soon("01/27", 2026, 12));
        assert!(expiry_is_expiring_soon("02/27", 2026, 12));
        assert!(expiry_is_expiring_soon("12/2026", 2026, 12));
        assert!(!expiry_is_expiring_soon("03/27", 2026, 12));
        assert!(!expiry_is_expiring_soon("12/99", 2026, 12));
        assert!(!expiry_is_expiring_soon("11/26", 2026, 12));
        assert!(!expiry_is_expiring_soon("01/20", 2026, 12));
        assert!(!expiry_is_expiring_soon("", 2026, 12));
        assert!(!expiry_is_expiring_soon("13/29", 2026, 12));
    }
}

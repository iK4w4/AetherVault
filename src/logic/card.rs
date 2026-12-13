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

/// The editor's live MM/YY formatting of typed digits.
pub fn format_expiry_input(raw: &str) -> String {
    let d: String = digits(raw).chars().take(4).collect();
    if d.len() > 2 {
        format!("{}/{}", &d[..2], &d[2..])
    } else {
        d
    }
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
        assert_eq!(detect_brand("5600000000000000"), Some("Card"));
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
}

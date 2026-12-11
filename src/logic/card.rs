//! Card helpers: brand detection, Luhn check, grouping, masking.

fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

pub fn detect_brand(card_number: &str) -> Option<&'static str> {
    let d = digits(card_number);
    if d.is_empty() {
        return None;
    }
    let first_two: u32 = d.get(..2).and_then(|s| s.parse().ok()).unwrap_or(0);
    Some(if d.starts_with('4') {
        "Visa"
    } else if (51..=55).contains(&first_two) || (22..=27).contains(&first_two) {
        "Mastercard"
    } else if first_two == 34 || first_two == 37 {
        "Amex"
    } else if d.starts_with("6011") || d.starts_with("65") {
        "Discover"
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
        let parts = [
            &d[..d.len().min(4)],
            d.get(4..d.len().min(10)).unwrap_or(""),
            d.get(10..d.len().min(15)).unwrap_or(""),
        ];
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
        assert_eq!(detect_brand("9999"), Some("Card"));
        assert_eq!(detect_brand(""), None);
        assert!(is_valid_luhn("4111 1111 1111 1111"));
        assert!(!is_valid_luhn("4111 1111 1111 1112"));
        assert_eq!(format_groups("378282246310005"), "3782 822463 10005");
        assert_eq!(format_groups("41111111"), "4111 1111");
        assert_eq!(masked("4111111111111111"), "•••• •••• •••• 1111");
        assert_eq!(format_expiry_input("1229"), "12/29");
        assert_eq!(format_expiry_input("1"), "1");
    }
}

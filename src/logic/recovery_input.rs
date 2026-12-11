//! Live formatting of a typed recovery key into `AEV-XXXX-…`,
//! the same rule 1.1.0's `formatRecoveryKeyInput` applied.

pub fn format_input(raw: &str) -> String {
    let upper = raw.to_uppercase();
    let clean: String = upper
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if clean.is_empty() {
        return String::new();
    }
    if clean == "A" || clean == "AE" || clean == "AEV" {
        return clean;
    }
    let has_prefix = upper.trim_start().starts_with("AEV-")
        || clean.len() > 24
        || (clean.starts_with("AEV") && clean.len() != 24);
    let body = if has_prefix && clean.starts_with("AEV") {
        &clean[3..]
    } else {
        &clean[..]
    };
    let body: String = body.chars().take(24).collect();
    let chunks: Vec<&str> = body
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect();
    if chunks.is_empty() {
        String::new()
    } else {
        format!("AEV-{}", chunks.join("-"))
    }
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
}

//! Source timestamps → epoch milliseconds (ISO strings, or epochs
//! in seconds / milliseconds / microseconds). Anything implausible
//! is `None`, so callers fall back to the import time.

use serde_json::Value;

pub fn parse_imported_time(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => from_number(n.as_f64()?),
        Value::String(s) => parse_str(s),
        _ => None,
    }
}

pub fn parse_imported_time_str(s: &str) -> Option<i64> {
    parse_str(s)
}

fn from_number(v: f64) -> Option<i64> {
    if !v.is_finite() || v == 0.0 {
        return None;
    }
    if v > 1e14 {
        return Some((v / 1000.0).floor() as i64);
    }
    if v > 1e11 {
        return Some(v.floor() as i64);
    }
    if v >= 1e8 {
        return Some((v * 1000.0).floor() as i64);
    }
    if v < 0.0 && v > -1e10 {
        return Some((v * 1000.0).floor() as i64);
    }
    None
}

fn parse_str(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return from_number(s.parse::<f64>().ok()?);
    }
    parse_iso(s).or_else(|| parse_display(s))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn num(s: &str) -> Option<i64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn valid_date(y: i64, m: i64, d: i64) -> bool {
    (1..=12).contains(&m) && (1..=31).contains(&d) && y > 0
}

/// Offset like `Z`, `+03:30`, `-0500`, in minutes.
fn offset_minutes(s: &str) -> Option<i64> {
    if s.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let sign = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = s[1..].chars().filter(|c| *c != ':').collect();
    // ASCII digits only, checked before slicing: "+a€" is 4 bytes
    // with no char boundary at byte 2, and slicing it panicked.
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(sign * (num(&digits[..2])? * 60 + num(&digits[2..])?))
}

/// ISO 8601: `YYYY-MM-DD` (UTC), `YYYY-MM-DDTHH:MM[:SS[.fff]][Z|±HH:MM]`
/// (no offset = UTC here; exports always carry one).
fn parse_iso(s: &str) -> Option<i64> {
    let (date, time) = match s.find(['T', 't', ' ']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let mut dp = date.split('-');
    let (y, m, d) = (num(dp.next()?)?, num(dp.next()?)?, num(dp.next()?)?);
    if dp.next().is_some() || !valid_date(y, m, d) {
        return None;
    }
    let mut ms = days_from_civil(y, m, d) * 86_400_000;
    if let Some(t) = time {
        let split = t.find(['Z', 'z', '+', '-']).unwrap_or(t.len());
        let (clock, zone) = t.split_at(split);
        let mut cp = clock.split(':');
        let h = num(cp.next()?)?;
        let mi = num(cp.next()?)?;
        let (sec, frac) = match cp.next() {
            Some(sp) => match sp.split_once('.') {
                Some((a, b)) => (num(a)?, num(&b.chars().take(3).collect::<String>())?),
                None => (num(sp)?, 0),
            },
            None => (0, 0),
        };
        if h > 23 || mi > 59 || sec > 60 {
            return None;
        }
        let off = if zone.is_empty() {
            0
        } else {
            offset_minutes(zone)?
        };
        ms += ((h * 60 + mi - off) * 60 + sec) * 1000 + frac;
    }
    Some(ms)
}

/// The human display form some exports carry:
/// `Fri 2021-01-01 3:30 AM (UTC+03:30)`.
fn parse_display(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    let (date, clock, ampm, zone) = match parts.as_slice() {
        [_, d, c, ap, z] => (*d, *c, *ap, *z),
        [d, c, ap, z] => (*d, *c, *ap, *z),
        _ => return None,
    };
    let zone = zone.strip_prefix("(UTC")?.strip_suffix(')')?;
    let (h, mi) = clock.split_once(':')?;
    let (mut h, mi) = (num(h)?, num(mi)?);
    if !(1..=12).contains(&h) || mi > 59 {
        return None;
    }
    match ampm {
        "AM" | "am" => h %= 12,
        "PM" | "pm" => h = h % 12 + 12,
        _ => return None,
    }
    let base = parse_iso(date)?;
    let off = if zone.is_empty() {
        0
    } else {
        offset_minutes(zone)?
    };
    Some(base + ((h * 60 + mi - off) * 60_000))
}

#[cfg(test)]
mod tests {
    //! Ported from importers.test.ts (parseImportedTime).
    use super::*;
    use serde_json::json;

    #[test]
    fn handles_iso_strings_and_epoch_seconds_ms_us() {
        assert_eq!(
            parse_imported_time(Some(&json!("Fri 2021-01-01 3:30 AM (UTC+03:30)"))),
            Some(1609459200000)
        );
        assert_eq!(
            parse_imported_time(Some(&json!("2021-01-01T00:00:00Z"))),
            Some(1609459200000)
        );
        assert_eq!(
            parse_imported_time(Some(&json!(1609459200))),
            Some(1609459200000)
        );
        assert_eq!(
            parse_imported_time(Some(&json!(1609459200000_i64))),
            Some(1609459200000)
        );
        assert_eq!(
            parse_imported_time(Some(&json!(1609459200000000_i64))),
            Some(1609459200000)
        );
        assert_eq!(
            parse_imported_time(Some(&json!("1609459200"))),
            Some(1609459200000)
        );
    }

    #[test]
    fn multi_byte_offset_is_none_not_a_panic() {
        // "+a€" is 4 bytes; byte 2 is inside '€'. Slicing the
        // collected digits there used to panic on imported dates.
        assert_eq!(
            parse_imported_time(Some(&json!("2021-01-01T00:00:00+a€"))),
            None
        );
        assert_eq!(
            parse_imported_time(Some(&json!("Fri 2021-01-01 3:30 AM (UTC+a€)"))),
            None
        );
        // A real offset still parses.
        assert_eq!(
            parse_imported_time(Some(&json!("2021-01-01T03:30:00+03:30"))),
            Some(1609459200000)
        );
    }

    #[test]
    fn returns_none_for_junk() {
        assert_eq!(parse_imported_time(Some(&json!("not a date"))), None);
        assert_eq!(parse_imported_time(Some(&json!(0))), None);
        assert_eq!(parse_imported_time(None), None);
        assert_eq!(parse_imported_time(Some(&Value::Null)), None);
    }
}

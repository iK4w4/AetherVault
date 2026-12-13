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

/// Plausible epoch-ms window: year 1 to year 9999. Anything
/// outside is junk, not a saturated i64.
const MIN_MS: f64 = -62_135_596_800_000.0;
const MAX_MS: f64 = 253_402_300_799_999.0;

fn from_number(v: f64) -> Option<i64> {
    if !v.is_finite() || v == 0.0 {
        return None;
    }
    let ms = if v > 1e14 {
        (v / 1000.0).floor()
    } else if v > 1e11 {
        v.floor()
    } else if v >= 1e8 || (v < 0.0 && v > -1e10) {
        (v * 1000.0).floor()
    } else {
        return None;
    };
    (MIN_MS..=MAX_MS).contains(&ms).then_some(ms as i64)
}

fn parse_str(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return from_number(s.parse::<f64>().ok()?);
    }
    // A bare numeric epoch with a fraction/sign ("1609459200.5").
    if s.chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+'))
        && s.bytes().any(|b| b.is_ascii_digit())
    {
        if let Ok(v) = s.parse::<f64>() {
            return from_number(v);
        }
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
    // Real calendar, bounded year: Feb 30 and year 999999999 are
    // junk (and the latter overflowed the day arithmetic).
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    d <= days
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
    // "+03" (hour only) is accepted too.
    if !matches!(digits.len(), 2 | 4) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (hh, mm) = if digits.len() == 2 {
        (num(&digits)?, 0)
    } else {
        (num(&digits[..2])?, num(&digits[2..])?)
    };
    // Real zone offsets: at most 14 hours, minutes under 60.
    if mm > 59 || hh * 60 + mm > 14 * 60 {
        return None;
    }
    Some(sign * (hh * 60 + mm))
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
    let mut ms = days_from_civil(y, m, d).checked_mul(86_400_000)?;
    if let Some(t) = time {
        let split = t.find(['Z', 'z', '+', '-']).unwrap_or(t.len());
        let (clock, zone) = t.split_at(split);
        let mut cp = clock.split(':');
        let h = num(cp.next()?)?;
        let mi = num(cp.next()?)?;
        if cp.clone().count() > 1 {
            return None;
        }
        let (sec, frac) = match cp.next() {
            Some(sp) => match sp.split_once(['.', ',']) {
                Some((a, b)) => {
                    // Fraction scales to milliseconds: .5 is 500,
                    // .05 is 50, .1234 truncates to 123.
                    if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) {
                        return None;
                    }
                    let scaled: String = b.chars().take(3).collect();
                    let frac = num(&format!("{scaled:0<3}"))?;
                    (num(a)?, frac)
                }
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
        ms = ms.checked_add(((h * 60 + mi - off) * 60 + sec) * 1000 + frac)?;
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
    base.checked_add((h * 60 + mi - off) * 60_000)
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
    fn fractional_seconds_scale_and_calendar_is_real() {
        let t = |s: &str| parse_imported_time(Some(&json!(s)));
        assert_eq!(t("2021-01-01T00:00:00.5Z"), Some(1609459200500));
        assert_eq!(t("2021-01-01T00:00:00.05Z"), Some(1609459200050));
        assert_eq!(t("2021-01-01T00:00:00.123456Z"), Some(1609459200123));
        assert_eq!(t("2021-02-29T00:00:00Z"), None);
        assert_eq!(t("2020-02-29T00:00:00Z"), Some(1582934400000));
        assert_eq!(t("2021-04-31T00:00:00Z"), None);
        assert_eq!(t("2021-01-01T00:00:00+15:00"), None);
        assert_eq!(t("2021-01-01T00:00:00+03:60"), None);
        assert_eq!(t("2021-01-01T03:00:00+03"), Some(1609459200000));
        assert_eq!(t("999999999-01-01T00:00:00Z"), None);
        assert_eq!(t("10000-01-01T00:00:00Z"), None);
        assert_eq!(parse_imported_time(Some(&json!(1e300))), None);
        assert_eq!(t("1609459200.5"), Some(1609459200500));
    }

    #[test]
    fn returns_none_for_junk() {
        assert_eq!(parse_imported_time(Some(&json!("not a date"))), None);
        assert_eq!(parse_imported_time(Some(&json!(0))), None);
        assert_eq!(parse_imported_time(None), None);
        assert_eq!(parse_imported_time(Some(&Value::Null)), None);
    }
}

//! Dates in the user's own format (Windows regional settings), the
//! way 1.1.0's `toLocaleDateString` showed them.

/// Short date for an epoch-milliseconds timestamp.
pub fn short_date(ms: i64) -> String {
    format_impl(clamp_ms(ms), false)
}

/// Short date and time.
pub fn date_time(ms: i64) -> String {
    format_impl(clamp_ms(ms), true)
}

/// Keep timestamps inside the range both formatters handle
/// exactly (1970..=9999): a corrupt or far-future value must
/// clamp, never overflow the FILETIME math or slice the ISO
/// string at the wrong offsets.
fn clamp_ms(ms: i64) -> i64 {
    ms.clamp(0, 253_402_300_799_999)
}

#[cfg(windows)]
fn format_impl(ms: i64, with_time: bool) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::Globalization::{
        GetDateFormatEx, GetTimeFormatEx, DATE_SHORTDATE, TIME_NOSECONDS,
    };
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    // Unix ms → FILETIME (100 ns ticks since 1601).
    let ticks = (ms as u64)
        .saturating_mul(10_000)
        .saturating_add(116_444_736_000_000_000);
    let ft = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut buf = [0u16; 256];
    // SAFETY: plain out-parameters on stack structs; the buffer
    // length passed matches the buffer.
    unsafe {
        if FileTimeToSystemTime(&ft, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0
        {
            return String::new();
        }
        let n = GetDateFormatEx(
            std::ptr::null(),
            DATE_SHORTDATE,
            &local,
            std::ptr::null(),
            buf.as_mut_ptr(),
            buf.len() as i32,
            std::ptr::null(),
        );
        // n includes the NUL; n <= 0 is a formatting failure —
        // return empty rather than a partial/garbled date.
        if n <= 0 {
            return String::new();
        }
        let mut out = String::from_utf16_lossy(&buf[..((n - 1) as usize).min(buf.len())]);
        if with_time {
            let n = GetTimeFormatEx(
                std::ptr::null(),
                TIME_NOSECONDS,
                &local,
                std::ptr::null(),
                buf.as_mut_ptr(),
                buf.len() as i32,
            );
            if n > 0 {
                out.push_str(", ");
                out.push_str(&String::from_utf16_lossy(
                    &buf[..((n - 1) as usize).min(buf.len())],
                ));
            }
        }
        out
    }
}

#[cfg(not(windows))]
fn format_impl(ms: i64, with_time: bool) -> String {
    let iso = crate::vault::backup::iso8601_utc(ms.div_euclid(1000));
    let (y, m, d) = (
        &iso[0..4],
        iso[5..7].trim_start_matches('0'),
        iso[8..10].trim_start_matches('0'),
    );
    if with_time {
        format!("{m}/{d}/{y}, {}", &iso[11..16])
    } else {
        format!("{m}/{d}/{y}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_ms_bounds() {
        assert_eq!(clamp_ms(i64::MIN), 0);
        assert_eq!(clamp_ms(-1), 0);
        assert_eq!(clamp_ms(0), 0);
        assert_eq!(clamp_ms(i64::MAX), 253_402_300_799_999);
    }

    #[cfg(not(windows))]
    #[test]
    fn format_edges_do_not_panic() {
        assert_eq!(short_date(0), "1/1/1970");
        assert_eq!(short_date(-86_400_000), "1/1/1970");
        assert!(date_time(i64::MAX).starts_with("12/31/9999"));
        assert!(short_date(1_700_000_000_000).ends_with("/2023"));
    }
}

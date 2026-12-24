//! Retry eligibility, backoff, `Retry-After`, and poll waits.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::results::RunFailure;

/// Sleep between polls in short slices so cancellation stays responsive.
pub(super) fn poll_wait(
    interval: Duration,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(), RunFailure> {
    let deadline = Instant::now() + interval;
    loop {
        if is_cancelled() {
            return Err(RunFailure::Config("run cancelled".to_string()));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

const MAX_RETRY_DELAY_MS: u64 = 60_000;

const RETRY_JITTER_DIVISOR: u64 = 5;

pub(super) fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// Delay before attempt `attempt` (>= 2): `base * factor^(attempt - 2)`, capped at 60s.
fn retry_delay_ms(base_ms: u64, factor: u32, attempt: u32) -> u64 {
    let mut delay = base_ms.min(MAX_RETRY_DELAY_MS);
    for _ in 0..attempt.saturating_sub(2) {
        delay = delay
            .saturating_mul(u64::from(factor))
            .min(MAX_RETRY_DELAY_MS);
    }
    delay
}

/// Backoff delay plus bounded jitter (up to 20%), capped at 60s.
pub(super) fn retry_delay_with_jitter(
    base_ms: u64,
    factor: u32,
    attempt: u32,
    jitter_seed: u64,
) -> u64 {
    let delay = retry_delay_ms(base_ms, factor, attempt);
    let max_extra = delay / RETRY_JITTER_DIVISOR;
    let extra = if max_extra == 0 {
        0
    } else {
        jitter_seed % (max_extra + 1)
    };
    delay.saturating_add(extra).min(MAX_RETRY_DELAY_MS)
}

pub(super) fn retry_jitter_seed() -> u64 {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map(|()| u64::from_le_bytes(bytes))
        .unwrap_or(0)
}

/// Parse Retry-After (delta-seconds or HTTP-date) into a delay capped at 60s.
pub(super) fn parse_retry_after_ms(value: &str, now: SystemTime) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        let seconds = value.parse::<u64>().unwrap_or(u64::MAX);
        return Some(seconds.min(MAX_RETRY_DELAY_MS / 1_000) * 1_000);
    }
    let target = parse_http_date_epoch(value)?;
    let now_secs = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    if target <= now_secs {
        return Some(0);
    }
    Some(((target - now_secs) as u64).min(MAX_RETRY_DELAY_MS / 1_000) * 1_000)
}

fn parse_http_date_epoch(value: &str) -> Option<i64> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    let (year, month, day, time) = match parts.as_slice() {
        [weekday, day, month, year, time, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            if year.len() != 4 {
                return None;
            }
            let year = parse_http_number(year, 4)? as i64;
            let month = http_month(month)?;
            let day = parse_http_number(day, 2)?;
            (year, month, day, *time)
        }
        [weekday, date, time, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            let mut date_parts = date.split('-');
            let day = parse_http_number(date_parts.next()?, 2)?;
            let month = http_month(date_parts.next()?)?;
            let year_token = date_parts.next()?;
            if date_parts.next().is_some() || year_token.len() != 2 {
                return None;
            }
            let short_year = parse_http_number(year_token, 2)?;
            let year = 1900 + i64::from(short_year) + if short_year >= 70 { 0 } else { 100 };
            (year, month, day, *time)
        }
        [weekday_token, month, day, time, year]
            if weekday_token.len() == 3 && !weekday_token.ends_with(',') =>
        {
            if year.len() != 4 {
                return None;
            }
            let year = parse_http_number(year, 4)? as i64;
            let month = http_month(month)?;
            let day = parse_http_number(day, 2)?;
            (year, month, day, *time)
        }
        _ => return None,
    };
    let (hour, minute, second) = parse_http_time(time)?;
    if !valid_http_date(year, month, day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let epoch = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    Some(epoch)
}

fn parse_http_number(token: &str, max_len: usize) -> Option<u32> {
    if token.is_empty() || token.len() > max_len || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<u32>().ok()
}

fn parse_http_time(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split(':');
    let hour = parse_http_number(parts.next()?, 2)?;
    let minute = parse_http_number(parts.next()?, 2)?;
    let second = parse_http_number(parts.next()?, 2)?;
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some((hour, minute, second))
}

fn http_month(value: &str) -> Option<u32> {
    for (index, month) in [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .enumerate()
    {
        if value.eq_ignore_ascii_case(month) {
            return Some(index as u32 + 1);
        }
    }
    None
}

fn valid_http_date(year: i64, month: u32, day: u32) -> bool {
    if year < 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let days = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= days
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_applies_backoff_and_caps_at_60s() {
        assert_eq!(retry_delay_ms(250, 1, 2), 250);
        assert_eq!(retry_delay_ms(250, 2, 2), 250);
        assert_eq!(retry_delay_ms(250, 2, 3), 500);
        assert_eq!(retry_delay_ms(250, 2, 4), 1000);
        assert_eq!(retry_delay_ms(500, 10, 5), 60_000);
        assert_eq!(retry_delay_ms(120_000, 1, 2), 60_000);
        assert_eq!(retry_delay_ms(u64::MAX, 10, 10), 60_000);
    }

    #[test]
    fn retry_jitter_is_bounded_and_deterministic() {
        assert_eq!(retry_delay_with_jitter(250, 2, 3, 0), 500);
        assert_eq!(retry_delay_with_jitter(250, 2, 3, 100), 600);
        for seed in [1, 50, 99, u64::MAX] {
            let delay = retry_delay_with_jitter(250, 2, 3, seed);
            assert!((500..=600).contains(&delay), "seed={seed} delay={delay}");
        }
        assert_eq!(retry_delay_with_jitter(120_000, 1, 2, u64::MAX), 60_000);
        assert_eq!(retry_delay_with_jitter(500, 10, 5, 1), 60_000);
        assert_eq!(retry_delay_with_jitter(1, 1, 2, u64::MAX), 1);
    }

    #[test]
    fn retry_after_parses_seconds_http_dates_caps_and_invalid() {
        let now = UNIX_EPOCH + Duration::from_secs(784_111_773);
        assert_eq!(parse_retry_after_ms("5", now), Some(5_000));
        assert_eq!(parse_retry_after_ms(" 0 ", now), Some(0));
        assert_eq!(parse_retry_after_ms("300", now), Some(60_000));
        assert_eq!(
            parse_retry_after_ms("999999999999999999999999999", now),
            Some(60_000)
        );
        assert_eq!(
            parse_retry_after_ms("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(4_000)
        );
        assert_eq!(
            parse_retry_after_ms("Sunday, 06-Nov-94 08:49:37 GMT", now),
            Some(4_000)
        );
        assert_eq!(
            parse_retry_after_ms("Sun Nov  6 08:49:37 1994", now),
            Some(4_000)
        );
        let earlier = UNIX_EPOCH + Duration::from_secs(784_111_700);
        assert_eq!(
            parse_retry_after_ms("Sun, 06 Nov 1994 08:49:37 GMT", earlier),
            Some(60_000)
        );
        let later = UNIX_EPOCH + Duration::from_secs(784_111_800);
        assert_eq!(
            parse_retry_after_ms("Sun, 06 Nov 1994 08:49:37 GMT", later),
            Some(0)
        );
        for invalid in [
            "",
            "abc",
            "-1",
            "5.5",
            "Sun, 32 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 PST",
            "Sun, 06 Nov 94 08:49:37 GMT",
            "Sunday, 06-Nov-1994 08:49:37 GMT",
            "Sun Nov  6 08:49:37",
        ] {
            assert_eq!(
                parse_retry_after_ms(invalid, now),
                None,
                "invalid value {invalid:?}"
            );
        }
    }

    #[test]
    fn retryable_statuses_are_exactly_the_five_contract_codes() {
        for status in [429, 500, 502, 503, 504] {
            assert!(is_retryable_status(status), "{status}");
        }
        for status in [200, 204, 400, 401, 404, 408, 501, 505] {
            assert!(!is_retryable_status(status), "{status}");
        }
    }
}

//! Date formatting without a date crate (UTC, proleptic Gregorian).

const fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD`.
pub fn fmt_date(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
pub fn fmt_ts(secs: i64) -> String {
    let rem = secs.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        fmt_date(secs),
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

const fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `n` ASCII digits and nothing else (no sign, no space).
fn digits(s: &str, n: usize) -> Option<i64> {
    (s.len() == n && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// Parses exactly `YYYY-MM-DD` (a real day of the calendar) to the start of that day.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.trim().split('-');
    let (y, m, d) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() {
        return None;
    }
    let (y, m, d) = (digits(y, 4)?, digits(m, 2)?, digits(d, 2)?);
    ((1970..=9999).contains(&y) && (1..=12).contains(&m) && (1..=days_in_month(y, m)).contains(&d))
        .then(|| days_from_civil(y, m, d) * 86_400)
}

/// `YYYY-MM-DD HH:MM`, UTC (the form the store's messages use).
pub fn fmt_minute(secs: i64) -> String {
    let rem = secs.rem_euclid(86_400);
    format!(
        "{} {:02}:{:02}",
        fmt_date(secs),
        rem / 3600,
        rem % 3600 / 60
    )
}

/// Parses exactly `HH:MM` or `HH:MM:SS` (what an HTML time input sends) to seconds into the
/// day. The seconds are dropped.
pub fn parse_time(s: &str) -> Option<i64> {
    let mut it = s.trim().split(':');
    let (h, m) = (digits(it.next()?, 2)?, digits(it.next()?, 2)?);
    if let Some(sec) = it.next()
        && digits(sec, 2)? >= 60
    {
        return None;
    }
    if it.next().is_some() {
        return None;
    }
    ((0..24).contains(&h) && (0..60).contains(&m)).then_some(h * 3600 + m * 60)
}

/// "Expires in N days": the nearest whole day; under 24 hours, whole hours (at least 1).
pub fn expires_in(left_secs: i64) -> String {
    let plural = |n: i64, unit: &str| format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
    if left_secs < 86_400 {
        plural((left_secs + 1800).div_euclid(3600).max(1), "hour")
    } else {
        plural((left_secs + 43_200).div_euclid(86_400), "day")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minutes_and_times() {
        assert_eq!(fmt_minute(1_797_424_496), "2026-12-16 12:34");
        assert_eq!(parse_time("14:00"), Some(50_400));
        assert_eq!(parse_time("14:00:30"), Some(50_400));
        assert_eq!(parse_time("24:00"), None);
        assert_eq!(parse_time("9"), None);
        for bad in [
            "14:00x",
            "14:0059",
            "14:00:61",
            "14:00:30:01",
            "1:00",
            "+1:00",
            "14:+0",
            "",
        ] {
            assert_eq!(parse_time(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn dates_are_strict() {
        assert_eq!(parse_date("2026-12-18"), Some(1_797_552_000));
        assert_eq!(parse_date("2028-02-29"), Some(1_835_395_200));
        for bad in [
            "2027-02-31",
            "2027-02-29",
            "2026-04-31",
            "2026-12-18x",
            "2026-12-18-01",
            "2026-1-01",
            "+026-12-18",
            "2026-12",
            "",
            "1969-12-31",
            "2026-13-01",
            "2026-00-10",
            "2026-12-00",
        ] {
            assert_eq!(parse_date(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn relative_expiry_rounds_to_the_nearest_unit() {
        assert_eq!(expires_in(23 * 86_400 + 85_000), "24 days");
        assert_eq!(expires_in(12 * 86_400 + 5_000), "12 days");
        assert_eq!(expires_in(86_400), "1 day");
        assert_eq!(expires_in(86_399), "24 hours");
        assert_eq!(expires_in(3_600), "1 hour");
        assert_eq!(expires_in(60), "1 hour");
        assert_eq!(expires_in(5 * 3600 + 20 * 60), "5 hours");
    }
}

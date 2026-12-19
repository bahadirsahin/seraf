//! The command-line forms of an expiry and of reminders (ADR 0024), and the words the
//! `var` lifecycle commands and the daemon use about them.
//!
//! No time crate: an RFC 3339 time is read here, and the civil date is turned into Unix
//! seconds by the day count. Expiry is always judged by serafd's clock: these parsers only
//! read what was typed and never look at the time.

use seraf_core::format_utc;
use seraf_store::{EXPIRY_PRESET_DAYS, ExpirySpec, REMINDER_DAYS, Reminders};

/// What `--expires` asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryArg {
    /// `never`: no expiry.
    Never,
    /// `30d`, `90d` or `365d`, counted from saving on the server.
    Days(u32),
    /// A UTC time, Unix seconds.
    At(i64),
}

impl ExpiryArg {
    /// The change the store applies.
    #[must_use]
    pub const fn spec(self) -> ExpirySpec {
        match self {
            Self::Never => ExpirySpec::Never,
            Self::Days(d) => ExpirySpec::Days(d),
            Self::At(t) => ExpirySpec::At(t),
        }
    }
}

/// The longest value of a date option that is worth reading.
const MAX_ARG_LEN: usize = 40;

/// `30d`, `90d` or `365d` as days.
///
/// # Errors
///
/// A fixed text when the value is anything else; it does not repeat the value.
pub fn parse_preset(text: &str) -> Result<u32, String> {
    let digits = text
        .strip_suffix('d')
        .ok_or_else(|| texts::BAD_IN.to_owned())?;
    match digits.parse::<u32>() {
        Ok(d) if EXPIRY_PRESET_DAYS.contains(&d) && digits == d.to_string() => Ok(d),
        _ => Err(texts::BAD_IN.to_owned()),
    }
}

/// A `--expires` value: a preset, `never` or an RFC 3339 time.
///
/// # Errors
///
/// A fixed text when the value is none of them; it does not repeat the value.
pub fn parse_expires(text: &str) -> Result<ExpiryArg, String> {
    if text == "never" {
        return Ok(ExpiryArg::Never);
    }
    if let Ok(days) = parse_preset(text) {
        return Ok(ExpiryArg::Days(days));
    }
    parse_rfc3339(text)
        .map(ExpiryArg::At)
        .ok_or_else(|| texts::BAD_EXPIRES.to_owned())
}

/// An `--at` value: an RFC 3339 time.
///
/// # Errors
///
/// A fixed text when it is not one.
pub fn parse_at(text: &str) -> Result<i64, String> {
    parse_rfc3339(text).ok_or_else(|| texts::BAD_AT.to_owned())
}

/// One reminder: a day count from 30, 14, 7, 3 and 1, or `none` (as 0).
///
/// # Errors
///
/// A fixed text when it is neither.
pub fn parse_remind_day(text: &str) -> Result<u32, String> {
    if text == "none" {
        return Ok(0);
    }
    match text.parse::<u32>() {
        Ok(d) if REMINDER_DAYS.contains(&d) && text == d.to_string() => Ok(d),
        _ => Err(texts::BAD_REMIND.to_owned()),
    }
}

/// The reminders the days on the command line ask for. `None` if `--remind` was not given;
/// `none` alone is the empty set.
///
/// # Errors
///
/// A fixed text when `none` is combined with days.
pub fn reminders_from_args(days: &[u32]) -> Result<Option<Reminders>, String> {
    if days.is_empty() {
        return Ok(None);
    }
    if days.contains(&0) {
        return if days.iter().all(|d| *d == 0) {
            Ok(Some(Reminders::NONE))
        } else {
            Err(texts::REMIND_NONE_ALONE.to_owned())
        };
    }
    Reminders::from_days(days)
        .map(Some)
        .map_err(|_| texts::BAD_REMIND.to_owned())
}

/// A `--within` value: 1 to 3650 days.
///
/// # Errors
///
/// A fixed text for anything else.
pub fn parse_within(text: &str) -> Result<u32, String> {
    match text.parse::<u32>() {
        Ok(d) if (1..=3650).contains(&d) && text == d.to_string() => Ok(d),
        _ => Err(texts::BAD_WITHIN.to_owned()),
    }
}

/// The text of a value that may be shown in an error. Only exact shapes qualify, so a number,
/// token or password typed into the wrong place is never printed: a day count (`30d`, one to
/// four digits), an RFC 3339 date-time with `Z` or an offset, `never` or `none`, or a
/// reminder list of the preset days (30, 14, 7, 3, 1), each at most once. A bare number is
/// never shown.
#[must_use]
pub fn showable(value: &str) -> Option<&str> {
    let shown = matches!(value, "never" | "none")
        || is_day_count(value)
        || is_rfc3339_shape(value)
        || is_reminder_list(value);
    shown.then_some(value)
}

fn is_day_count(v: &str) -> bool {
    v.strip_suffix('d')
        .is_some_and(|n| (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

fn is_reminder_list(v: &str) -> bool {
    let mut seen = Vec::new();
    for part in v.split(',') {
        match part {
            "30" | "14" | "7" | "3" | "1" if !seen.contains(&part) => seen.push(part),
            _ => return false,
        }
    }
    true
}

/// `YYYY-MM-DD[T t space]HH:MM[:SS[.f{1,9}]]` followed by `Z`, `z` or `+-HH:MM`.
fn is_rfc3339_shape(v: &str) -> bool {
    let b = v.as_bytes();
    let digits = |from: usize, len: usize| {
        b.get(from..from + len)
            .is_some_and(|p| p.iter().all(u8::is_ascii_digit))
    };
    if !(digits(0, 4)
        && b.get(4) == Some(&b'-')
        && digits(5, 2)
        && b.get(7) == Some(&b'-')
        && digits(8, 2)
        && matches!(b.get(10), Some(b'T' | b't' | b' '))
        && digits(11, 2)
        && b.get(13) == Some(&b':')
        && digits(14, 2))
    {
        return false;
    }
    let mut at = 16;
    if b.get(at) == Some(&b':') {
        if !digits(at + 1, 2) {
            return false;
        }
        at += 3;
        if b.get(at) == Some(&b'.') {
            let n = b[at + 1..]
                .iter()
                .take_while(|d| d.is_ascii_digit())
                .count();
            if !(1..=9).contains(&n) {
                return false;
            }
            at += 1 + n;
        }
    }
    match &b[at..] {
        [b'Z' | b'z'] => true,
        [b'+' | b'-', ..] => {
            b.len() == at + 6 && digits(at + 1, 2) && b[at + 3] == b':' && digits(at + 4, 2)
        }
        _ => false,
    }
}

/// An RFC 3339 time as Unix seconds: `2027-03-18T14:00Z`, with optional seconds and fraction
/// (dropped), and `Z` or an offset such as `+03:00`. The seconds may be left out, as in the
/// documentation's examples.
#[must_use]
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 17 || b.len() > MAX_ARG_LEN || !text.is_ascii() {
        return None;
    }
    let num = |from: usize, len: usize| -> Option<i64> {
        let part = b.get(from..from + len)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0_i64, |n, d| n * 10 + i64::from(d - b'0')))
    };
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    if b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') || b[13] != b':' {
        return None;
    }
    let (hour, minute) = (num(11, 2)?, num(14, 2)?);
    let mut at = 16;
    let mut second = 0;
    if b.get(at) == Some(&b':') {
        second = num(at + 1, 2)?;
        at += 3;
        if b.get(at) == Some(&b'.') {
            let digits = b[at + 1..]
                .iter()
                .take_while(|d| d.is_ascii_digit())
                .count();
            if digits == 0 {
                return None;
            }
            at += 1 + digits;
        }
    }
    let offset = match b.get(at..)? {
        b"Z" | b"z" => 0,
        [sign @ (b'+' | b'-'), rest @ ..] if rest.len() == 5 && rest[2] == b':' => {
            let (h, m) = (num(at + 1, 2)?, num(at + 4, 2)?);
            if h > 23 || m > 59 {
                return None;
            }
            let secs = h * 3600 + m * 60;
            if *sign == b'+' { secs } else { -secs }
        }
        _ => return None,
    };
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
        || year < 1970
    {
        return None;
    }
    let secs =
        days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset;
    (secs >= 0).then_some(secs)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (the inverse of the civil-date
/// conversion in `seraf-core`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The mask of a set of reminders as it goes on the wire: bit 0 is 1 day, then 3, 7, 14 and 30.
#[must_use]
pub fn reminder_mask(reminders: Reminders) -> u8 {
    REMINDER_DAYS.iter().fold(0, |mask, d| {
        if reminders.contains(*d) {
            mask | match d {
                1 => 1,
                3 => 2,
                7 => 4,
                14 => 8,
                _ => 16,
            }
        } else {
            mask
        }
    })
}

/// The set of a wire mask; `None` for a mask with bits that mean nothing.
#[must_use]
pub fn reminders_from_mask(mask: u8) -> Option<Reminders> {
    if mask > 31 {
        return None;
    }
    let days: Vec<u32> = [(1_u8, 1_u32), (2, 3), (4, 7), (8, 14), (16, 30)]
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, d)| *d)
        .collect();
    Reminders::from_days(&days).ok()
}

/// `30, 7, 1 days before`, or `none`.
#[must_use]
pub fn describe_reminders(reminders: Reminders) -> String {
    if reminders.is_empty() {
        return "none".to_owned();
    }
    let days: Vec<String> = reminders.days().iter().map(ToString::to_string).collect();
    let unit = if days == ["1"] { "day" } else { "days" };
    format!("{} {unit} before", days.join(", "))
}

/// The words of the lifecycle commands. Each says what to do next, and every `serafd`
/// command and flag named here is checked against the command tree by `tests/messages.rs`.
pub mod texts {
    use super::format_utc;

    /// `--expires` that is not an expiry; the value is not repeated.
    pub const BAD_EXPIRES: &str =
        "not a valid expiry: use 30d, 90d, 365d, never, or a UTC time such as 2027-03-18T14:00Z";
    /// `--at` that is not a time.
    pub const BAD_AT: &str =
        "not a valid time: use a UTC time such as 2027-03-18T14:00Z, or use --in or --never";
    /// `--in` that is not a preset.
    pub const BAD_IN: &str =
        "not an expiry preset: use 30d, 90d or 365d, or choose a time with --at, or use --never";
    /// `--remind` that is not a reminder list.
    pub const BAD_REMIND: &str =
        "not a reminder list: use days from 30, 14, 7, 3 and 1, separated by commas, or none";
    /// `--remind none` with days.
    pub const REMIND_NONE_ALONE: &str = "`none` cannot be combined with days: use --remind none, or list days from 30, 14, 7, 3 and 1";
    /// `--within` that is not a day count.
    pub const BAD_WITHIN: &str = "not a day count: use a whole number from 1 to 3650 with --within";
    /// Reminders without an expiry.
    pub const REMINDERS_NEED_EXPIRY: &str = "reminders need an expiry: choose one with --expires (var set) or --at or --in (var expire), or leave out --remind";
    /// The variable ended up with a lifecycle the filter cannot judge.
    pub const UNVERIFIED_FILTER: &str = "cannot filter by expiry: the access data failed its integrity check, so the expiry dates are not trusted: run `serafd access verify`";

    /// A refused value of a date option, with the value only if it is safe to show.
    #[must_use]
    pub fn rejected(flag: &str, value: Option<&str>, text: &str) -> String {
        match value {
            Some(v) => format!("{flag} `{v}`: {text}"),
            None => format!("{flag} (value not shown): {text}"),
        }
    }

    /// A change that would put the expiry in the past.
    #[must_use]
    pub fn expiry_in_past(at: i64, now: i64, never: &str) -> String {
        format!(
            "the expiry must be in the future: {} UTC has already passed (now: {} UTC); choose a later time, or use {never} for no expiry",
            format_utc(at),
            format_utc(now)
        )
    }

    /// An expiry more than ten years ahead.
    #[must_use]
    pub fn expiry_too_far(never: &str) -> String {
        format!(
            "the expiry must be within 10 years: choose an earlier time, or use {never} for no expiry"
        )
    }

    /// A preset day count the store does not know (a client of another build).
    #[must_use]
    pub fn bad_preset(days: u32) -> String {
        format!("{days} days is not an expiry preset: use 30d, 90d or 365d with --in or --expires")
    }

    /// A reminder day count the store does not know (a client of another build).
    #[must_use]
    pub fn bad_reminder(days: u32) -> String {
        format!(
            "{days} days is not a reminder: choose from 30, 14, 7, 3 and 1 days before the expiry"
        )
    }

    /// The access data failed its check, so a lifecycle change is refused.
    #[must_use]
    pub fn access_failed(name: &str) -> String {
        format!(
            "cannot change {name}: the access data failed its integrity check: run `serafd access verify`, then `serafd access accept` or `serafd access reset`"
        )
    }

    /// No such variable in the target.
    #[must_use]
    pub fn no_such_variable(name: &str, target: &str) -> String {
        format!("{name} does not exist in {target}: see `serafd var ls`")
    }

    /// No such repository, for a command that never creates one.
    #[must_use]
    pub fn no_such_repository(repository: &str) -> String {
        format!(
            "repository '{repository}' does not exist: check the spelling (names are case-sensitive), or see `serafd var ls`"
        )
    }

    /// No such environment, for a command that never creates one.
    #[must_use]
    pub fn no_such_environment(repository: &str, environment: &str) -> String {
        format!(
            "environment '{environment}' does not exist in repository '{repository}': check the spelling (names are case-sensitive), or see `serafd var ls`"
        )
    }

    /// A variable switched on that is still withheld because its expiry has passed.
    #[must_use]
    pub fn enabled_but_expired(name: &str, expired_at: i64) -> String {
        format!(
            "{name} is enabled, but it expired on {} UTC, so runners still get \"not found\": set a new expiry with `serafd var expire`",
            format_utc(expired_at)
        )
    }

    /// A variable asked to be switched on that already is, but whose expiry has passed.
    #[must_use]
    pub fn already_enabled_but_expired(name: &str, target: &str, expired_at: i64) -> String {
        format!(
            "{name} in {target} is already enabled, but it expired on {} UTC, so runners still get \"not found\": set a new expiry with `serafd var expire`",
            format_utc(expired_at)
        )
    }

    /// A variable that is switched off.
    #[must_use]
    pub fn is_disabled(name: &str) -> String {
        format!(
            "{name} is disabled, so runners get \"not found\": switch it on with `serafd var enable`"
        )
    }

    /// A variable that is already in the state asked for.
    #[must_use]
    pub fn nothing_to_change(name: &str, target: &str, state: &str) -> String {
        format!("{name} in {target} is already {state}: nothing changed, see `serafd var ls`")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(text: &str) -> i64 {
        parse_rfc3339(text).unwrap_or_else(|| panic!("{text}"))
    }

    #[test]
    fn rfc3339_times_are_read_as_utc() {
        assert_eq!(secs("1970-01-01T00:00Z"), 0);
        assert_eq!(secs("1970-01-02T00:00:00Z"), 86_400);
        assert_eq!(secs("2000-03-01T00:00:00Z"), 951_868_800);
        assert_eq!(secs("2027-03-18T14:00Z"), 1_805_378_400);
        // The same time with a seconds field, a fraction (dropped), lower-case letters and an offset.
        for same in [
            "2027-03-18T14:00:00Z",
            "2027-03-18T14:00:00.750Z",
            "2027-03-18t14:00:00z",
            "2027-03-18T17:00:00+03:00",
            "2027-03-18T09:30:00-04:30",
        ] {
            assert_eq!(secs(same), 1_805_378_400, "{same}");
        }
        // A leap day exists in 2028 and 2000, not in 2027 or 1900.
        assert!(parse_rfc3339("2028-02-29T00:00Z").is_some());
        assert!(parse_rfc3339("2027-02-29T00:00Z").is_none());
        assert!(parse_rfc3339("2100-02-29T00:00Z").is_none());
    }

    #[test]
    fn the_inverse_matches_the_formatter_of_seraf_core() {
        for at in [
            0,
            86_399,
            951_868_800,
            1_805_378_400,
            4_102_444_800,
            7_258_118_400,
        ] {
            let text = format_utc(at).replace(' ', "T") + "Z";
            assert_eq!(secs(&text), at - at % 60, "{text}");
        }
    }

    #[test]
    fn what_is_not_rfc3339_is_refused() {
        for bad in [
            "",
            "2027-03-18",
            "2027-03-18 14:00",
            "2027-03-18T14:00",
            "2027-03-18T14:00:00",
            "2027-03-18T24:00Z",
            "2027-03-18T14:60Z",
            "2027-03-18T14:00:60Z",
            "2027-13-18T14:00Z",
            "2027-00-18T14:00Z",
            "2027-04-31T14:00Z",
            "2027-03-18T14:00:00.Z",
            "2027-03-18T14:00+0300",
            "2027-03-18T14:00+24:00",
            "2027-3-18T14:00Z",
            "1969-12-31T23:59Z",
            "+2027-03-18T14:00Z",
            "2027-03-18T14:00Zjunk",
            "nextweek",
            "２０２７-03-18T14:00Z",
        ] {
            assert!(parse_rfc3339(bad).is_none(), "{bad:?}");
        }
        let long = format!("2027-03-18T14:00:00.{}Z", "0".repeat(40));
        assert!(parse_rfc3339(&long).is_none());
    }

    #[test]
    fn expires_values() {
        assert_eq!(parse_expires("30d"), Ok(ExpiryArg::Days(30)));
        assert_eq!(parse_expires("90d"), Ok(ExpiryArg::Days(90)));
        assert_eq!(parse_expires("365d"), Ok(ExpiryArg::Days(365)));
        assert_eq!(parse_expires("never"), Ok(ExpiryArg::Never));
        assert_eq!(
            parse_expires("2027-03-18T14:00Z"),
            Ok(ExpiryArg::At(1_805_378_400))
        );
        for bad in [
            "60d", "30", "0d", "030d", "+30d", "30D", "Never", "30days", "hunter2", "",
        ] {
            let err = parse_expires(bad).unwrap_err();
            assert_eq!(err, texts::BAD_EXPIRES);
        }
        assert!(!parse_expires("hunter2").unwrap_err().contains("hunter2"));
        assert_eq!(ExpiryArg::Days(30).spec(), ExpirySpec::Days(30));
        assert_eq!(ExpiryArg::Never.spec(), ExpirySpec::Never);
        assert_eq!(ExpiryArg::At(5).spec(), ExpirySpec::At(5));
    }

    #[test]
    fn in_and_at_values() {
        assert_eq!(parse_preset("90d"), Ok(90));
        assert!(parse_preset("91d").is_err());
        assert!(parse_preset("never").is_err());
        assert_eq!(parse_at("2027-03-18T14:00Z"), Ok(1_805_378_400));
        assert!(parse_at("30d").is_err());
    }

    #[test]
    fn reminders_are_presets_only() {
        for day in [30, 14, 7, 3, 1] {
            assert_eq!(parse_remind_day(&day.to_string()), Ok(day));
        }
        for bad in ["5", "0", "31", "07", "+7", "1d", "", "-1", "all"] {
            assert_eq!(
                parse_remind_day(bad),
                Err(texts::BAD_REMIND.to_owned()),
                "{bad}"
            );
        }
        assert_eq!(parse_remind_day("none"), Ok(0));
        assert_eq!(reminders_from_args(&[]), Ok(None));
        assert_eq!(reminders_from_args(&[0]), Ok(Some(Reminders::NONE)));
        assert_eq!(
            reminders_from_args(&[30, 7, 1]),
            Ok(Some(Reminders::DEFAULT))
        );
        assert_eq!(
            reminders_from_args(&[30, 7, 7, 1]),
            Ok(Some(Reminders::DEFAULT))
        );
        assert_eq!(
            reminders_from_args(&[0, 7]),
            Err(texts::REMIND_NONE_ALONE.to_owned())
        );
    }

    #[test]
    fn the_wire_mask_roundtrips_for_every_set() {
        for mask in 0..=31_u8 {
            let reminders = reminders_from_mask(mask).unwrap();
            assert_eq!(reminder_mask(reminders), mask);
        }
        assert!(reminders_from_mask(32).is_none());
        assert_eq!(reminder_mask(Reminders::DEFAULT), 0b1_0101);
        assert_eq!(
            describe_reminders(Reminders::DEFAULT),
            "30, 7, 1 days before"
        );
        assert_eq!(describe_reminders(Reminders::NONE), "none");
        assert_eq!(
            describe_reminders(Reminders::from_days(&[1]).unwrap()),
            "1 day before"
        );
        assert_eq!(
            describe_reminders(Reminders::from_days(&[3]).unwrap()),
            "3 days before"
        );
    }

    #[test]
    fn within_is_a_day_count() {
        assert_eq!(parse_within("1"), Ok(1));
        assert_eq!(parse_within("3650"), Ok(3650));
        for bad in ["0", "3651", "-1", "1d", "", "+5", "x"] {
            assert!(parse_within(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_exact_shapes_may_be_shown() {
        for ok in [
            "30d",
            "365d",
            "2027-01-02T03:04:05Z",
            "2027-03-18T14:00Z",
            "2027-03-18 14:00+03:00",
            "2027-03-18T14:00:05.123-05:30",
            "30,7,1",
            "30,14,7,3,1",
            "never",
            "none",
        ] {
            assert_eq!(showable(ok), Some(ok), "{ok}");
        }
        for hidden in [
            "123456",
            "2027",
            "dZtT",
            "dZtT-1",
            "1,2,3,4,5,6",
            "d d d",
            "483920174",
            "hunter2",
            "60",
            "5,3",
            "7,7",
            "30,",
            "12345d",
            "d",
            "1,2,3",
            "2027-03-18T14:00",
            "2027-03-18T14:00+0300",
            "2027-03-18T14:00:05.Z",
            "2027-03-18T14:00:05.1234567890Z",
            "",
            &"1".repeat(41),
        ] {
            assert_eq!(showable(hidden), None, "{hidden}");
        }
    }

    #[test]
    fn offsets_cannot_reach_before_the_epoch_and_are_bounded() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00+01:00"), None);
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00-00:00"), Some(0));
        assert_eq!(parse_rfc3339("1970-01-01T01:00+01:00"), Some(0));
        let z = parse_rfc3339("2027-03-18T00:00:00Z").unwrap();
        assert_eq!(
            parse_rfc3339("2027-03-18T23:59:59+14:00"),
            Some(z + 86_399 - 14 * 3600)
        );
        assert_eq!(
            parse_rfc3339("2027-03-18T23:59:59-14:00"),
            Some(z + 86_399 + 14 * 3600)
        );
        assert_eq!(
            parse_rfc3339("2027-03-18T12:00:00+23:59"),
            Some(z + 12 * 3600 - (23 * 3600 + 59 * 60))
        );
        assert_eq!(parse_rfc3339("2027-03-18T12:00:00+14:60"), None);
        assert_eq!(parse_rfc3339("2027-03-18T12:00:00+24:00"), None);
        assert_eq!(parse_rfc3339("2027-03-18T12:00:00-24:00"), None);
    }

    #[test]
    fn the_texts_say_what_to_do_next() {
        let past = texts::expiry_in_past(1_797_000_000, 1_797_424_496, "--never");
        assert!(past.contains("must be in the future"), "{past}");
        assert!(past.contains("(now: "), "{past}");
        assert!(past.contains("--never"), "{past}");
    }
}

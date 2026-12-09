//! The civil calendar: seconds since the Unix epoch to a UTC date and time
//! of day in the proleptic Gregorian calendar, and back.
//!
//! By the era arithmetic every calendar library uses (Howard Hinnant's
//! `days_from_civil` and `civil_from_days`): four-hundred-year eras of
//! 146 097 days, the year within the era, the day within a year that
//! starts on the first of March. Until 2026-09-24 the SAML and Kerberos
//! readers, AS4, HTTP, syslog and the archive each carried one direction
//! of it, and HTTP and the location authorizer each their own weekday.
//! How a moment is written as text — RFC 1123, `x-amz-date`, a SAML
//! `dateTime` — stays with the protocol; RFC 3339, which four of them
//! write, is here, and so are its date, time and offset read one by one:
//! the JSON Schema and XML Schema contracts check those formats with them.
//! The moment is always a parameter: this reads no clock. The one clock is
//! `xcore::Clock`, read where a moment is taken (ADR-0068, amendment
//! 2026-11-14).

use std::fmt::Write as _;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds in a civil day; a leap second is not one of them.
pub const SECONDS_A_DAY: i64 = 86_400;

/// A moment in UTC, to the second.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct CivilTime {
    /// The year; 0 is 1 BC.
    pub year: i64,
    /// 1 to 12.
    pub month: u32,
    /// 1 to the month's length.
    pub day: u32,
    /// 0 to 23.
    pub hour: u32,
    /// 0 to 59.
    pub minute: u32,
    /// 0 to 59, or 60 for a leap second.
    pub second: u32,
}

impl CivilTime {
    /// The moment these fields name, or `None` where one is out of its
    /// range: the thirtieth of February, the twenty-fourth hour.
    #[must_use]
    pub fn new(
        year: i64,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> Option<Self> {
        let valid = (1..=12).contains(&month)
            && day >= 1
            && day <= days_in_month(year, month)
            && hour < 24
            && minute < 60
            && second <= 60;
        valid.then_some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// The moment `seconds` after the epoch, before it where negative.
    #[must_use]
    pub fn from_unix(seconds: i64) -> Self {
        let (year, month, day) = civil_from_days(seconds.div_euclid(SECONDS_A_DAY));
        let of_day = seconds.rem_euclid(SECONDS_A_DAY);
        let part = |value: i64| u32::try_from(value).unwrap_or(0);
        Self {
            year,
            month,
            day,
            hour: part(of_day / 3_600),
            minute: part(of_day % 3_600 / 60),
            second: part(of_day % 60),
        }
    }

    /// The moment `unix_nanos` after the epoch, to the whole second: a part
    /// of a second is cut.
    #[must_use]
    pub fn from_unix_nanos(unix_nanos: i128) -> Self {
        let seconds = unix_nanos.div_euclid(NANOS_A_SECOND);
        Self::from_unix(i64::try_from(seconds).unwrap_or(0))
    }

    /// The moment `at`, to the whole second. A moment before the epoch,
    /// which no clock this runs under reports, is the epoch itself.
    #[must_use]
    pub fn from_system_time(at: SystemTime) -> Self {
        Self::from_unix(unix_seconds(at))
    }

    /// Seconds since the epoch; a leap second is the second after it.
    #[must_use]
    pub fn unix(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day) * SECONDS_A_DAY
            + i64::from(self.hour) * 3_600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }

    /// The day of the week, 0 Monday to 6 Sunday, as ISO 8601 orders them.
    #[must_use]
    pub fn weekday(&self) -> u32 {
        weekday(days_from_civil(self.year, self.month, self.day))
    }

    /// RFC 3339 in UTC to the whole second: `2026-09-10T12:00:00Z`.
    #[must_use]
    pub fn rfc3339(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// ISO 8601's basic format in UTC to the whole second, no separators:
    /// `20260910T120000Z`, as AWS's `x-amz-date` writes a moment.
    #[must_use]
    pub fn basic(&self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Nanoseconds in a second.
pub const NANOS_A_SECOND: i128 = 1_000_000_000;

/// RFC 3339 in UTC to the nanosecond, `unix_nanos` after the epoch:
/// `2026-09-10T12:00:00.000000042Z`. What an audit record and an
/// Event's `time` are stamped with.
#[must_use]
pub fn rfc3339_nanos(unix_nanos: i128) -> String {
    let nanos = unix_nanos.rem_euclid(NANOS_A_SECOND);
    let mut text = CivilTime::from_unix_nanos(unix_nanos).rfc3339();
    // The fraction is written over the `Z`, into the same text.
    text.truncate(text.len() - 1);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "writing to a String cannot fail"
    )]
    let _ = write!(text, ".{nanos:09}Z");
    text
}

/// A time of day to the nanosecond, as RFC 3339's `partial-time` writes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeOfDay {
    /// 0 to 23.
    pub hour: u32,
    /// 0 to 59.
    pub minute: u32,
    /// 0 to 59, or 60 for a leap second.
    pub second: u32,
    /// 0 to 999 999 999; a fraction finer than a nanosecond is cut.
    pub nanos: u32,
}

/// The number `text` spells in ASCII digits and nothing else: no sign, no
/// space, where `parse` would take a `+`.
fn digits<T: FromStr>(text: &str) -> Option<T> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())?
}

/// An RFC 3339 `full-date`, `2026-09-27`: year, month and day, each field
/// in its range, so the thirty-first of February is none.
#[must_use]
pub fn read_date(text: &str) -> Option<(i64, u32, u32)> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let (year, month, day) = (
        digits::<i64>(&text[..4])?,
        digits::<u32>(&text[5..7])?,
        digits::<u32>(&text[8..])?,
    );
    let valid = (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month);
    valid.then_some((year, month, day))
}

/// An RFC 3339 `partial-time` at the start of `text`, `13:45:00.25`, and
/// what follows it: the offset, or nothing.
#[must_use]
pub fn read_time(text: &str) -> Option<(TimeOfDay, &str)> {
    let bytes = text.as_bytes();
    if bytes.len() < 8 || bytes[2] != b':' || bytes[5] != b':' {
        return None;
    }
    let (hour, minute, second) = (
        digits::<u32>(text.get(..2)?)?,
        digits::<u32>(text.get(3..5)?)?,
        digits::<u32>(text.get(6..8)?)?,
    );
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut at = 8;
    let mut nanos = 0;
    if bytes.get(at) == Some(&b'.') {
        let start = at + 1;
        at = start;
        while bytes.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        let fraction = &text[start..at];
        if fraction.is_empty() {
            return None;
        }
        let kept = &fraction[..fraction.len().min(9)];
        nanos = digits::<u32>(kept)? * 10_u32.pow(9 - u32::try_from(kept.len()).ok()?);
    }
    let time = TimeOfDay {
        hour,
        minute,
        second,
        nanos,
    };
    Some((time, &text[at..]))
}

/// An RFC 3339 `time-offset`, `Z` or `+02:00`, as seconds east of UTC.
#[must_use]
pub fn read_offset(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    match bytes {
        [b'Z' | b'z'] => Some(0),
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let hours = digits::<u32>(&text[1..3])?;
            let minutes = digits::<u32>(&text[4..])?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let east = i64::from(hours) * 3_600 + i64::from(minutes) * 60;
            Some(if *sign == b'-' { -east } else { east })
        }
        _ => None,
    }
}

/// An RFC 3339 `date-time` (section 5.6) as nanoseconds since the epoch:
/// a fraction of any length to the nanosecond, `Z` or a numeric offset,
/// `T` or `t` between. `None` for anything else, or a field out of range.
#[must_use]
pub fn read_rfc3339(text: &str) -> Option<i128> {
    let (date, rest) = (text.get(..10)?, text.get(10..)?);
    let rest = rest.strip_prefix(['T', 't'])?;
    let (year, month, day) = read_date(date)?;
    let (time, zone) = read_time(rest)?;
    let offset = read_offset(zone)?;
    let moment = CivilTime::new(year, month, day, time.hour, time.minute, time.second)?;
    Some(i128::from(moment.unix() - offset) * NANOS_A_SECOND + i128::from(time.nanos))
}

/// An ISO 8601 duration, `P1DT2H30M` or `PT0.5S`, as nanoseconds: weeks,
/// days, hours, minutes and seconds, a fraction on the seconds alone.
/// `None` for anything else, and for years and months, whose length is
/// the calendar's to say and never a fixed number of seconds.
#[must_use]
pub fn read_duration(text: &str) -> Option<u64> {
    let rest = text.strip_prefix(['P', 'p'])?;
    let (date, time) = match rest.split_once(['T', 't']) {
        Some((date, time)) if !time.is_empty() => (date, Some(time)),
        Some(_) => return None,
        None => (rest, None),
    };
    if date.is_empty() && time.is_none() {
        return None;
    }
    let mut nanos: u64 = 0;
    for (amount, unit) in duration_parts(date)? {
        let seconds = match unit {
            'W' => 604_800,
            'D' => 86_400,
            _ => return None,
        };
        nanos = nanos.checked_add(digits::<u64>(amount)?.checked_mul(seconds * 1_000_000_000)?)?;
    }
    for (amount, unit) in duration_parts(time.unwrap_or(""))? {
        let part = match (unit, amount.split_once('.')) {
            ('S', Some((seconds, fraction))) => {
                let kept = fraction.get(..fraction.len().min(9))?;
                let scale = 10_u64.pow(9 - u32::try_from(kept.len()).ok()?);
                let fraction = if kept.is_empty() {
                    0
                } else {
                    digits::<u64>(kept)? * scale
                };
                digits::<u64>(seconds)?
                    .checked_mul(1_000_000_000)?
                    .checked_add(fraction)?
            }
            ('H', None) => digits::<u64>(amount)?.checked_mul(3_600_000_000_000)?,
            ('M', None) => digits::<u64>(amount)?.checked_mul(60_000_000_000)?,
            ('S', None) => digits::<u64>(amount)?.checked_mul(1_000_000_000)?,
            _ => return None,
        };
        nanos = nanos.checked_add(part)?;
    }
    Some(nanos)
}

/// A duration's parts, each its amount and its unit, in order.
fn duration_parts(text: &str) -> Option<Vec<(&str, char)>> {
    let mut parts = Vec::new();
    let mut start = 0;
    for (at, c) in text.char_indices() {
        if c.is_ascii_digit() || c == '.' {
            continue;
        }
        let amount = &text[start..at];
        if amount.is_empty() {
            return None;
        }
        parts.push((amount, c.to_ascii_uppercase()));
        start = at + c.len_utf8();
    }
    (start == text.len()).then_some(parts)
}

/// Whole seconds from the epoch to `at`, zero for a moment before it.
#[must_use]
pub fn unix_seconds(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or(0)
}

/// Days from 1970-01-01 to the civil date `year`-`month`-`day`, negative
/// before it. The date is taken as given; [`CivilTime::new`] checks one.
#[must_use]
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let (month, day) = (i64::from(month), i64::from(day));
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The civil date `days` after 1970-01-01: year, month 1 to 12, day 1 to 31.
#[must_use]
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let part = |value: i64| u32::try_from(value).unwrap_or(0);
    (year, part(month), part(day))
}

/// The day of the week `days` after 1970-01-01, a Thursday: 0 Monday to 6
/// Sunday.
#[must_use]
pub fn weekday(days: i64) -> u32 {
    u32::try_from((days + 3).rem_euclid(7)).unwrap_or(0)
}

/// Days in `month` of `year`.
#[must_use]
fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> CivilTime {
        CivilTime::new(year, month, day, hour, minute, second)
            .expect("a test's fields should name a real moment")
    }

    #[test]
    fn known_moments_are_their_seconds_since_the_epoch_both_ways() {
        let known = [
            (at(1970, 1, 1, 0, 0, 0), 0),
            (at(1994, 11, 6, 8, 49, 37), 784_111_777),
            (at(2000, 2, 29, 1, 1, 1), 951_782_400 + 3_661),
            (at(2020, 9, 13, 12, 26, 40), 1_600_000_000),
            (at(2024, 2, 29, 0, 0, 0), 1_709_164_800),
            (at(2027, 1, 15, 8, 0, 0), 1_800_000_000),
            (at(1969, 12, 31, 23, 59, 59), -1),
            (at(1900, 3, 1, 0, 0, 0), -2_203_891_200),
        ];
        for (moment, seconds) in known {
            assert_eq!(moment.unix(), seconds, "{moment:?}");
            assert_eq!(CivilTime::from_unix(seconds), moment, "{seconds}");
        }
        // AWS's own worked examples date their requests so.
        assert_eq!(
            CivilTime::from_unix(1_369_353_600).basic(),
            "20130524T000000Z"
        );
        assert_eq!(at(2000, 2, 29, 1, 1, 1).basic(), "20000229T010101Z");
    }

    #[test]
    fn every_day_for_eight_centuries_reads_back_as_itself() {
        let first = days_from_civil(1600, 1, 1);
        let last = days_from_civil(2400, 12, 31);
        let mut previous = civil_from_days(first - 1);
        for days in first..=last {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days);
            assert!(day <= days_in_month(year, month));
            assert!((year, month, day) > previous);
            previous = (year, month, day);
        }
    }

    #[test]
    fn a_field_out_of_its_range_is_no_moment() {
        assert!(CivilTime::new(2027, 13, 15, 8, 0, 0).is_none());
        assert!(CivilTime::new(2027, 2, 29, 8, 0, 0).is_none());
        assert!(CivilTime::new(2028, 2, 29, 8, 0, 0).is_some());
        assert!(CivilTime::new(1900, 2, 29, 0, 0, 0).is_none());
        assert!(CivilTime::new(2000, 2, 29, 0, 0, 0).is_some());
        assert!(CivilTime::new(2027, 4, 31, 0, 0, 0).is_none());
        assert!(CivilTime::new(2027, 1, 0, 0, 0, 0).is_none());
        assert!(CivilTime::new(2027, 1, 1, 24, 0, 0).is_none());
        assert!(CivilTime::new(2027, 1, 1, 0, 60, 0).is_none());
        assert!(CivilTime::new(2016, 12, 31, 23, 59, 60).is_some());
        assert!(CivilTime::new(2016, 12, 31, 23, 59, 61).is_none());
    }

    #[test]
    fn the_epoch_was_a_thursday_and_rfc_3339_is_written_whole_seconds() {
        assert_eq!(weekday(0), 3);
        assert_eq!(at(1994, 11, 6, 8, 49, 37).weekday(), 6, "a Sunday");
        assert_eq!(at(2026, 9, 24, 0, 0, 0).weekday(), 3, "a Thursday");
        assert_eq!(weekday(-1), 2);
        assert_eq!(at(2026, 9, 10, 12, 0, 0).rfc3339(), "2026-09-10T12:00:00Z");
        let before = UNIX_EPOCH
            .checked_sub(Duration::from_secs(5))
            .expect("five seconds before the epoch should be a moment");
        assert_eq!(CivilTime::from_system_time(before), at(1970, 1, 1, 0, 0, 0));
        assert_eq!(CivilTime::from_unix(-5), at(1969, 12, 31, 23, 59, 55));
        let then = CivilTime::from_unix_nanos(1_800_000_000_999_999_999);
        assert_eq!(then, at(2027, 1, 15, 8, 0, 0), "a part of a second cut");
        assert_eq!(CivilTime::from_unix_nanos(-1), at(1969, 12, 31, 23, 59, 59));
    }

    #[test]
    fn rfc_3339_to_the_nanosecond_is_written_and_read_back() {
        let moment = i128::from(at(2026, 9, 10, 12, 0, 0).unix()) * 1_000_000_000 + 42;

        assert_eq!(rfc3339_nanos(moment), "2026-09-10T12:00:00.000000042Z");
        assert_eq!(read_rfc3339(&rfc3339_nanos(moment)), Some(moment));
        assert_eq!(read_rfc3339("2026-09-10T12:00:00Z"), Some(moment - 42));
        assert_eq!(
            read_rfc3339("2026-09-10T14:00:00.5+02:00"),
            Some(moment - 42 + 500_000_000),
            "an offset is taken off, a short fraction is tenths"
        );
        assert_eq!(
            read_rfc3339("2018-04-05T17:31:00Z").map(|n| n % 1_000_000_000),
            Some(0)
        );
        for wrong in [
            "",
            "2026-09-10",
            "2026-09-10 12:00:00Z",
            "2026-13-10T12:00:00Z",
            "2026-09-10T12:00:00",
            "2026-09-10T12:00:00.Z",
            "2026-09-10T12:00:00+2:00",
        ] {
            assert_eq!(read_rfc3339(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_date_a_time_and_an_offset_are_read_each_in_its_range() {
        assert_eq!(read_date("2028-02-29"), Some((2028, 2, 29)));
        for wrong in [
            "2026-02-29",
            "2026-02-31",
            "2026-04-31",
            "2026-99-01",
            "2026-01-99",
            "2026-00-10",
            "2026-1-10",
            "2026-01-10Z",
            "+026-01-10",
        ] {
            assert_eq!(read_date(wrong), None, "{wrong}");
        }
        let (time, rest) = read_time("13:45:00.25+02:00").expect("13:45:00.25 should be a time");
        assert_eq!((time.hour, time.minute, time.second), (13, 45, 0));
        assert_eq!(time.nanos, 250_000_000);
        assert_eq!(rest, "+02:00");
        assert_eq!(
            read_time("23:59:60").map(|(t, r)| (t.second, r)),
            Some((60, ""))
        );
        for wrong in [
            "24:00:00",
            "12:60:00",
            "12:00:61",
            "12:00",
            "12:00:00.",
            "1a:00:00",
        ] {
            assert_eq!(read_time(wrong), None, "{wrong}");
        }
        assert_eq!(read_offset("Z"), Some(0));
        assert_eq!(read_offset("-01:30"), Some(-5_400));
        for wrong in ["", "+2:00", "+24:00", "+02:60", "02:00", "+02:00Z"] {
            assert_eq!(read_offset(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_duration_reads_as_nanoseconds_and_a_calendar_one_is_none() {
        let second = 1_000_000_000;
        assert_eq!(read_duration("PT5M"), Some(300 * second));
        assert_eq!(read_duration("P1DT2H30M"), Some((86_400 + 9_000) * second));
        assert_eq!(read_duration("P2W"), Some(1_209_600 * second));
        assert_eq!(read_duration("PT0.25S"), Some(second / 4));
        for wrong in ["", "P", "PT", "P1Y", "P1M", "PT1.5M", "5M", "PT-1S", "PTM"] {
            assert_eq!(read_duration(wrong), None, "{wrong}");
        }
    }
}

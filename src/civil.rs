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

mod read;

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

pub use read::{TimeOfDay, read_date, read_duration, read_offset, read_rfc3339, read_time};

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

    /// Seconds since the epoch; a leap second is the second after it. A
    /// year past what an `i64` of seconds counts is its first or last one.
    #[must_use]
    pub fn unix(&self) -> i64 {
        self.seconds()
            .unwrap_or(if self.year < 0 { i64::MIN } else { i64::MAX })
    }

    /// Seconds since the epoch, `None` past what an `i64` counts.
    fn seconds(&self) -> Option<i64> {
        days_from_civil(self.year, self.month, self.day)?
            .checked_mul(SECONDS_A_DAY)?
            .checked_add(i64::from(self.hour).checked_mul(3_600)?)?
            .checked_add(i64::from(self.minute).checked_mul(60)?)?
            .checked_add(i64::from(self.second))
    }

    /// The day of the week, 0 Monday to 6 Sunday, as ISO 8601 orders them;
    /// 0 for a year past what an `i64` of days counts.
    #[must_use]
    pub fn weekday(&self) -> u32 {
        days_from_civil(self.year, self.month, self.day).map_or(0, weekday)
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
    text.pop();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "writing to a String cannot fail"
    )]
    let _ = write!(text, ".{nanos:09}Z");
    text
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
/// before it; `None` past what an `i64` counts. The date is taken as
/// given; [`CivilTime::new`] checks one.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let (month, day) = (i64::from(month), i64::from(day));
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let march_based = month.checked_add(9)? % 12;
    let day_of_year = (march_based.checked_mul(153)?.checked_add(2)? / 5)
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era / 4)?
        .checked_sub(year_of_era / 100)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

/// The civil date `days` after 1970-01-01: year, month 1 to 12, day 1 to 31.
#[must_use]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "`days` is an i64 of seconds in whole days, under 1.1e14 either way, and \
              no step from it comes near i64's range"
)]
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
    let from_thursday = days.rem_euclid(7).checked_add(3).map_or(0, |day| day % 7);
    u32::try_from(from_thursday).unwrap_or(0)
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
        let count = "a date of these centuries should count";
        let first = days_from_civil(1600, 1, 1).expect(count);
        let last = days_from_civil(2400, 12, 31).expect(count);
        let mut previous = civil_from_days(first - 1);
        for days in first..=last {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), Some(days));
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

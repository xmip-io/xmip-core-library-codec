//! RFC 3339's date, time and offset read one by one and as one moment, and
//! an ISO 8601 duration: text a Party wrote, each field held to its range
//! and every number checked.

use std::str::FromStr;

use super::{CivilTime, NANOS_A_SECOND, days_in_month};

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
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let (year, month, day) = (
        digits::<i64>(text.get(..4)?)?,
        digits::<u32>(text.get(5..7)?)?,
        digits::<u32>(text.get(8..)?)?,
    );
    let valid = (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month);
    valid.then_some((year, month, day))
}

/// An RFC 3339 `partial-time` at the start of `text`, `13:45:00.25`, and
/// what follows it: the offset, or nothing.
#[must_use]
pub fn read_time(text: &str) -> Option<(TimeOfDay, &str)> {
    let bytes = text.as_bytes();
    if bytes.get(2) != Some(&b':') || bytes.get(5) != Some(&b':') {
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
    let mut rest = text.get(8..)?;
    let mut nanos = 0;
    if let Some(after) = rest.strip_prefix('.') {
        let length = after.bytes().take_while(u8::is_ascii_digit).count();
        let (fraction, then) = after.split_at_checked(length)?;
        // A fraction finer than a nanosecond is cut; an empty one is none.
        let kept = fraction.get(..9).unwrap_or(fraction);
        let scale = 10_u32.checked_pow(9_u32.checked_sub(u32::try_from(kept.len()).ok()?)?)?;
        nanos = digits::<u32>(kept)?.checked_mul(scale)?;
        rest = then;
    }
    let time = TimeOfDay {
        hour,
        minute,
        second,
        nanos,
    };
    Some((time, rest))
}

/// An RFC 3339 `time-offset`, `Z` or `+02:00`, as seconds east of UTC.
#[must_use]
pub fn read_offset(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    match bytes {
        [b'Z' | b'z'] => Some(0),
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let hours = digits::<u32>(text.get(1..3)?)?;
            let minutes = digits::<u32>(text.get(4..)?)?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let east = i64::from(hours)
                .checked_mul(3_600)?
                .checked_add(i64::from(minutes).checked_mul(60)?)?;
            Some(if *sign == b'-' {
                east.checked_neg()?
            } else {
                east
            })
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
    i128::from(moment.seconds()?.checked_sub(offset)?)
        .checked_mul(NANOS_A_SECOND)?
        .checked_add(i128::from(time.nanos))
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
        let unit_nanos: u64 = match unit {
            'W' => 604_800_000_000_000,
            'D' => 86_400_000_000_000,
            _ => return None,
        };
        nanos = nanos.checked_add(digits::<u64>(amount)?.checked_mul(unit_nanos)?)?;
    }
    for (amount, unit) in duration_parts(time.unwrap_or(""))? {
        let part = match (unit, amount.split_once('.')) {
            ('S', Some((seconds, fraction))) => {
                let kept = fraction.get(..fraction.len().min(9))?;
                let scale =
                    10_u64.checked_pow(9_u32.checked_sub(u32::try_from(kept.len()).ok()?)?)?;
                let fraction = if kept.is_empty() {
                    0
                } else {
                    digits::<u64>(kept)?.checked_mul(scale)?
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
        let amount = text.get(start..at)?;
        if amount.is_empty() {
            return None;
        }
        parts.push((amount, c.to_ascii_uppercase()));
        start = at.checked_add(c.len_utf8())?;
    }
    (start == text.len()).then_some(parts)
}

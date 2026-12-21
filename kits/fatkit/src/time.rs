//! FAT date and time words (`docs/sources.md` S23) and the creation-tenths byte (S20).
//!
//! Every 16-bit pattern is classified: it decodes to a value, or it is an error naming the field that is out of
//! range. Nothing here panics and nothing allocates. The crate has no clock, so a decoded value is plain fields,
//! never an instant.

use crate::Error;

/// Largest valid value of the creation-tenths byte (S20: 0 to 199 inclusive).
pub const MAX_TENTHS: u8 = 199;

/// A decoded date: the fields of a date word whose every field is in range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Date {
    /// Calendar year, 1980 to 2107 (S23: the years-since-1980 field is 0 to 127).
    pub year: u16,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of the month, 1 up to the length of that month.
    pub day: u8,
}

/// A decoded time of day with a granularity of two seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
    /// Second, an even number 0 to 58 (the field counts units of two seconds, 0 to 29).
    pub second: u8,
}

/// A date, a time and the creation-tenths byte, kept apart because the specification does not say how the
/// tenths combine with the seconds (its text calls the unit tenths of a second and the range 0 to 199).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    /// The date part.
    pub date: Date,
    /// The time part.
    pub time: Time,
    /// The raw creation-tenths byte, 0 to [`MAX_TENTHS`].
    pub tenths: u8,
}

/// The low byte of `v`; callers mask or shift first so nothing is lost.
const fn low8(v: u16) -> u8 {
    v.to_le_bytes()[0]
}

/// Whether `year` is a leap year in the proleptic Gregorian calendar.
///
/// The FAT specification gives the day range 1 to 31 but no month lengths; this is calendar knowledge, not a FAT
/// fact. The range 1980 to 2107 contains 2100, which is not a leap year.
const fn is_leap(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// The number of days in `month` (1 to 12) of `year`; 0 for a month outside 1 to 12.
const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Decode a date word (S23: bits 0-4 day, bits 5-8 month, bits 9-15 years since 1980).
///
/// Returns `Ok(None)` for the all-zero word, which S23 says marks a date that is not supported.
///
/// # Errors
///
/// [`Error::Invalid`] when the month is 0 or above 12, or the day is 0 or beyond the length of the month.
pub fn decode_date(word: u16) -> Result<Option<Date>, Error> {
    if word == 0 {
        return Ok(None);
    }
    let day = low8(word & 0x1F);
    let month = low8((word >> 5) & 0x0F);
    let year = 1980 + (word >> 9);
    if month == 0 || month > 12 {
        return Err(Error::Invalid("date month"));
    }
    if day == 0 || day > days_in_month(year, month) {
        return Err(Error::Invalid("date day"));
    }
    Ok(Some(Date { year, month, day }))
}

/// Decode a time word (S23: bits 0-4 two-second count, bits 5-10 minutes, bits 11-15 hours).
///
/// The all-zero word is midnight, 00:00:00, which is a valid time of day, so unlike [`decode_date`] it is a
/// value here; whether a stamp is absent is decided on its date (see [`decode_timestamp`]).
///
/// # Errors
///
/// [`Error::Invalid`] when the two-second count is 30 or 31, the minutes exceed 59 or the hours exceed 23.
pub fn decode_time(word: u16) -> Result<Time, Error> {
    let units = low8(word & 0x1F);
    let minute = low8((word >> 5) & 0x3F);
    let hour = low8(word >> 11);
    if units > 29 {
        return Err(Error::Invalid("time seconds"));
    }
    if minute > 59 {
        return Err(Error::Invalid("time minutes"));
    }
    if hour > 23 {
        return Err(Error::Invalid("time hours"));
    }
    Ok(Time {
        hour,
        minute,
        second: units * 2,
    })
}

/// Check the creation-tenths byte (S20: valid range 0 to 199 inclusive) and return it.
///
/// # Errors
///
/// [`Error::Invalid`] when the byte is above [`MAX_TENTHS`].
pub fn decode_tenths(byte: u8) -> Result<u8, Error> {
    if byte > MAX_TENTHS {
        return Err(Error::Invalid("creation tenths"));
    }
    Ok(byte)
}

/// Decode a date word, a time word and the tenths byte together.
///
/// Returns `Ok(None)` when the date word is zero: S23 says an unsupported stamp is written as zero, and a real
/// stamp has a date, so a zero date means absent whatever the time word holds.
///
/// # Errors
///
/// The first error of [`decode_date`], [`decode_time`] or [`decode_tenths`].
pub fn decode_timestamp(date: u16, time: u16, tenths: u8) -> Result<Option<Timestamp>, Error> {
    let Some(date) = decode_date(date)? else {
        return Ok(None);
    };
    let time = decode_time(time)?;
    let tenths = decode_tenths(tenths)?;
    Ok(Some(Timestamp { date, time, tenths }))
}

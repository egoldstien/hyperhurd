//! The two date and time formats of ECMA-119: the 17-byte volume form (9.4.27.2, Table 5) and the
//! 7-byte recording form of a directory record (10.1.6, Table 9).

use crate::Error;

/// Lowest offset from Greenwich Mean Time, in 15-minute intervals (Table 5 RBP 17, Table 9 RBP 7).
const MIN_OFFSET: i8 = -48;
/// Highest offset from Greenwich Mean Time, in 15-minute intervals.
const MAX_OFFSET: i8 = 52;

/// A decoded date and time, as recorded: local time and the offset that turns it into GMT. The value is
/// checked against the ranges of the tables, not against a calendar: 31 February is a day "from 1 to 31".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTime {
    /// Year: 1 to 9999 in the 17-byte form, 1900 to 2155 in the 7-byte form.
    pub year: u16,
    /// Month of the year, 1 to 12.
    pub month: u8,
    /// Day of the month, 1 to 31.
    pub day: u8,
    /// Hour of the day, 0 to 23.
    pub hour: u8,
    /// Minute of the hour, 0 to 59.
    pub minute: u8,
    /// Second of the minute, 0 to 59.
    pub second: u8,
    /// Hundredths of a second, 0 to 99; always 0 in the 7-byte form, which has no such field.
    pub hundredths: u8,
    /// Offset from Greenwich Mean Time in 15-minute intervals, -48 (west) to +52 (east).
    pub gmt_offset: i8,
}

impl DateTime {
    /// The offset from Greenwich Mean Time in minutes: [`gmt_offset`](Self::gmt_offset) times 15.
    #[must_use]
    pub fn offset_minutes(&self) -> i16 {
        i16::from(self.gmt_offset) * 15
    }

    /// Decode the 17-byte form of a volume descriptor (Table 5). `Ok(None)` is the value that means the
    /// date and time are not specified: sixteen ASCII zero digits and a zero offset byte. A byte that is
    /// not a digit, a field out of its range or an offset outside -48 to +52 is [`Error::BadDateTime`].
    ///
    /// # Errors
    ///
    /// [`Error::BadDateTime`] as described above.
    pub fn from_volume_bytes(raw: &[u8; 17]) -> Result<Option<Self>, Error> {
        let (digits, offset) = raw.split_at(16);
        if digits.iter().all(|&b| b == b'0') && offset == [0] {
            return Ok(None);
        }
        let year = decimal(&digits[0..4])?;
        let month = decimal(&digits[4..6])?;
        let day = decimal(&digits[6..8])?;
        let hour = decimal(&digits[8..10])?;
        let minute = decimal(&digits[10..12])?;
        let second = decimal(&digits[12..14])?;
        let hundredths = decimal(&digits[14..16])?;
        if year == 0 {
            return Err(Error::BadDateTime("year"));
        }
        // Two digits give at most 99, so the narrowing below cannot lose anything once checked.
        Self::checked(
            year,
            small(month),
            small(day),
            small(hour),
            small(minute),
            small(second),
            small(hundredths),
            signed(raw[16]),
        )
    }

    /// Decode the 7-byte form of a directory record (Table 9): years since 1900, then month, day, hour,
    /// minute, second and the offset, each one byte. `Ok(None)` is seven zero bytes, which means the date
    /// and time are not specified.
    ///
    /// # Errors
    ///
    /// [`Error::BadDateTime`] for a field out of its range or an offset outside -48 to +52.
    pub fn from_recording_bytes(raw: &[u8; 7]) -> Result<Option<Self>, Error> {
        if raw.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        Self::checked(
            1900 + u16::from(raw[0]),
            raw[1],
            raw[2],
            raw[3],
            raw[4],
            raw[5],
            0,
            signed(raw[6]),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn checked(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        hundredths: u8,
        gmt_offset: i8,
    ) -> Result<Option<Self>, Error> {
        if !(1..=12).contains(&month) {
            return Err(Error::BadDateTime("month"));
        }
        if !(1..=31).contains(&day) {
            return Err(Error::BadDateTime("day"));
        }
        if hour > 23 {
            return Err(Error::BadDateTime("hour"));
        }
        if minute > 59 {
            return Err(Error::BadDateTime("minute"));
        }
        if second > 59 {
            return Err(Error::BadDateTime("second"));
        }
        if !(MIN_OFFSET..=MAX_OFFSET).contains(&gmt_offset) {
            return Err(Error::BadDateTime("offset from GMT"));
        }
        Ok(Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            hundredths,
            gmt_offset,
        }))
    }
}

/// Digits, most significant first, as a number; anything but an ASCII digit is an error.
fn decimal(digits: &[u8]) -> Result<u16, Error> {
    digits.iter().try_fold(0u16, |n, &b| {
        if b.is_ascii_digit() {
            Ok(n * 10 + u16::from(b - b'0'))
        } else {
            Err(Error::BadDateTime("not a digit"))
        }
    })
}

/// A value of at most two decimal digits.
#[allow(clippy::cast_possible_truncation)] // at most 99
fn small(n: u16) -> u8 {
    n as u8
}

/// A byte as the 8-bit two's complement number it records (8.1.3).
#[allow(clippy::cast_possible_wrap)]
const fn signed(b: u8) -> i8 {
    b as i8
}

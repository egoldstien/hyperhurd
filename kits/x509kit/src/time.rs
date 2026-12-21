//! `Time` and `Validity`, with first-party calendar arithmetic. RFC 5280 4.1.2.5, 4.1.2.5.1, 4.1.2.5.2.
//!
//! berkit parses the two text forms (`YYMMDDHHMMSSZ` with the 50 pivot, `YYYYMMDDHHMMSSZ` without a fraction).
//! This module checks that the day exists and converts to seconds since 1970-01-01T00:00:00Z. The conversion is
//! the proleptic Gregorian day count, written here (no calendar crate). A leap second is not a time of the
//! profile's text forms and berkit refuses second 60.

use berkit::time::{Fields, parse_rfc5280_generalized_time, parse_rfc5280_utc_time};

use crate::der::{GENERALIZED_TIME, UTC_TIME, content_base, inside, is_universal, unexpected};
use crate::error::{Error, StructureKind};
use berkit::tlv::Tlv;

/// `Time` contents, which alternative was chosen, and the instant it names. RFC 5280 A.1 (`Time`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time<'a> {
    /// `UTCTime` or `GeneralizedTime`.
    pub kind: TimeKind,
    /// The contents octets, not the identifier or length.
    pub content: &'a [u8],
    /// Seconds since 1970-01-01T00:00:00Z. Negative before 1970 (a `UTCTime` year of 50 to 69 is 1950 to 1969).
    pub unix: i64,
}

/// The two alternatives of `Time`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeKind {
    /// Universal tag 23. Contents are `YYMMDDHHMMSSZ` (RFC 5280 4.1.2.5.1).
    Utc,
    /// Universal tag 24. Contents are `YYYYMMDDHHMMSSZ` (RFC 5280 4.1.2.5.2).
    Generalized,
}

impl Time<'_> {
    /// True when the encoding is the one RFC 5280 4.1.2.5 paragraph 2 requires for the instant: `UTCTime`
    /// through 2049, `GeneralizedTime` from 2050. A profile check on CAs, not a reader rule: a certificate that
    /// fails it is still read.
    #[must_use]
    pub fn uses_profile_alternative(&self) -> bool {
        // 2050-01-01T00:00:00Z.
        const Y2050: i64 = 2_524_608_000;
        match self.kind {
            TimeKind::Utc => self.unix < Y2050,
            TimeKind::Generalized => self.unix >= Y2050,
        }
    }

    /// The civil fields of the instant, UTC.
    #[must_use]
    pub fn civil(&self) -> Civil {
        let days = self.unix.div_euclid(86_400);
        let rem = self.unix.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        // `rem` is below 86 400, so each quotient below fits `u8`.
        let hour = u8::try_from(rem / 3600).unwrap_or(0);
        let minute = u8::try_from(rem % 3600 / 60).unwrap_or(0);
        let second = u8::try_from(rem % 60).unwrap_or(0);
        Civil {
            year: y,
            month: m,
            day: d,
            hour,
            minute,
            second,
        }
    }
}

/// A calendar date and time of day, UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Civil {
    /// The year.
    pub year: i32,
    /// 1 to 12.
    pub month: u8,
    /// 1 to 31.
    pub day: u8,
    /// 0 to 23.
    pub hour: u8,
    /// 0 to 59.
    pub minute: u8,
    /// 0 to 59.
    pub second: u8,
}

/// `notBefore` and `notAfter`. RFC 5280 4.1.2.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity<'a> {
    /// The first time.
    pub not_before: Time<'a>,
    /// The second time.
    pub not_after: Time<'a>,
}

impl Validity<'_> {
    /// True when `unix` lies from `notBefore` through `notAfter`, inclusive (RFC 5280 4.1.2.5 paragraph 3).
    /// Arithmetic on two instants; whether to trust the certificate is not decided here.
    #[must_use]
    pub const fn contains(&self, unix: i64) -> bool {
        self.not_before.unix <= unix && unix <= self.not_after.unix
    }
}

/// `UTCTime` or `GeneralizedTime`, primitive (DER keeps the base's primitive form, X.690 10.2).
pub(crate) fn time<'a>(field: &Tlv<'a>) -> Result<Time<'a>, Error> {
    let (kind, fields) = if is_universal(field, UTC_TIME, false) {
        (
            TimeKind::Utc,
            parse_rfc5280_utc_time(field.content()).map_err(|e| inside(e, field))?,
        )
    } else if is_universal(field, GENERALIZED_TIME, false) {
        (
            TimeKind::Generalized,
            parse_rfc5280_generalized_time(field.content()).map_err(|e| inside(e, field))?,
        )
    } else {
        return Err(unexpected(field));
    };
    if !fields.is_calendar_date() {
        return Err(Error::structure(
            StructureKind::NotACalendarDate,
            content_base(field),
        ));
    }
    Ok(Time {
        kind,
        content: field.content(),
        unix: to_unix(&fields),
    })
}

fn to_unix(f: &Fields<'_>) -> i64 {
    let days = days_from_civil(i32::from(f.year), f.month, f.day);
    days * 86_400
        + i64::from(f.hour) * 3600
        + i64::from(f.minute.unwrap_or(0)) * 60
        + i64::from(f.second.unwrap_or(0))
}

/// Days from 1970-01-01 to the proleptic Gregorian date (month 1 to 12, day 1 to 31).
///
/// The days-from-civil algorithm: years are counted from 1 March so that the leap day is the last day of the
/// year, a 400-year era has 146 097 days, and a year of the era has `(153 * m + 2) / 5 + d - 1` days before the
/// day within March-based months.
#[must_use]
pub fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The inverse of [`days_from_civil`].
#[must_use]
pub fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    // Month 1 to 12 and day 1 to 31 by the algorithm; the year is within `i32` for any `days` a certificate
    // time can produce (the fallbacks are never reached for those).
    (
        i32::try_from(year).unwrap_or(i32::MAX),
        u8::try_from(m).unwrap_or(0),
        u8::try_from(d).unwrap_or(0),
    )
}

//! Tests of the `fat.time` row of ROADMAP.md (S20, S23). The expected classification below is written
//! out separately from the decoder: field extraction by shifts and a hand-written month table.

use fatkit::Error;
use fatkit::time::{
    Date, MAX_TENTHS, Time, decode_date, decode_tenths, decode_time, decode_timestamp,
};

/// Independent month table, years given as the full calendar year. 2100 is not a leap year.
fn month_len(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

#[test]
fn every_u16_date_decodes_or_errors() {
    let mut valid = 0u32;
    for w in 0..=u16::MAX {
        let day = u32::from(w & 31);
        let month = u32::from((w >> 5) & 15);
        let year = 1980 + u32::from(w >> 9);
        let got = decode_date(w);
        if w == 0 {
            assert_eq!(got, Ok(None));
        } else if month == 0 || month > 12 || day == 0 || day > month_len(year, month) {
            assert!(
                matches!(got, Err(Error::Invalid(_))),
                "word {w:#06x}: {got:?}"
            );
        } else {
            valid += 1;
            let d = got.unwrap().unwrap();
            assert_eq!(
                (u32::from(d.year), u32::from(d.month), u32::from(d.day)),
                (year, month, day),
                "word {w:#06x}"
            );
        }
    }
    // 128 years of 365 days, plus a leap day in each of the 31 leap years of 1980..=2107
    // (32 years divisible by 4 from 1980 to 2104, less 2100).
    assert_eq!(valid, 128 * 365 + 31);
}

#[test]
fn every_u16_time_decodes_or_errors() {
    let mut valid = 0u32;
    for w in 0..=u16::MAX {
        let units = u32::from(w & 31);
        let minute = u32::from((w >> 5) & 63);
        let hour = u32::from(w >> 11);
        let got = decode_time(w);
        if units > 29 || minute > 59 || hour > 23 {
            assert!(
                matches!(got, Err(Error::Invalid(_))),
                "word {w:#06x}: {got:?}"
            );
        } else {
            valid += 1;
            let t = got.unwrap();
            assert_eq!(
                (u32::from(t.hour), u32::from(t.minute), u32::from(t.second)),
                (hour, minute, units * 2),
                "word {w:#06x}"
            );
        }
    }
    assert_eq!(valid, 30 * 60 * 24);
}

#[test]
fn time_zero_is_midnight_and_date_zero_means_absent() {
    assert_eq!(
        decode_time(0),
        Ok(Time {
            hour: 0,
            minute: 0,
            second: 0
        })
    );
    // A zero date makes the whole stamp absent, whatever the time and tenths hold.
    assert_eq!(decode_timestamp(0, 0x6000, 5), Ok(None));
    // A real date with a zero time is midnight on that day.
    let ts = decode_timestamp(0x0021, 0, 0).unwrap().unwrap();
    assert_eq!(
        ts.date,
        Date {
            year: 1980,
            month: 1,
            day: 1
        }
    );
    assert_eq!(ts.time.hour, 0);
}

#[test]
fn tenths_byte_range() {
    for b in 0..=u8::MAX {
        let got = decode_tenths(b);
        if b <= 199 {
            assert_eq!(got, Ok(b));
        } else {
            assert!(matches!(got, Err(Error::Invalid(_))), "byte {b}");
        }
    }
    assert_eq!(MAX_TENTHS, 199);
    assert!(decode_timestamp(0x0021, 0, 200).is_err());
    assert_eq!(
        decode_timestamp(0x0021, 0, 199).unwrap().unwrap().tenths,
        199
    );
}

#[test]
fn year_base_boundaries() {
    // years field 0 is 1980, 127 is 2107; month 12, day 31 is 0b1100_11111 in the low nine bits.
    let low = (12 << 5) | 31;
    assert_eq!(decode_date(low).unwrap().unwrap().year, 1980);
    let top = (127 << 9) | low;
    let d = decode_date(top).unwrap().unwrap();
    assert_eq!((d.year, d.month, d.day), (2107, 12, 31));
    // 29 February: leap in 1980 and 2000 (field 20), not in 1981, not in 2100 (field 120).
    let feb29 = |years: u16| (years << 9) | 0x5D;
    assert!(decode_date(feb29(0)).unwrap().is_some());
    assert!(decode_date(feb29(20)).unwrap().is_some());
    assert!(decode_date(feb29(1)).is_err());
    assert!(decode_date(feb29(120)).is_err());
    // Last time of day: 23:59:58.
    let t = decode_time(0xBF7D).unwrap();
    assert_eq!((t.hour, t.minute, t.second), (23, 59, 58));
    // One past: 30 in the seconds field, 60 minutes, 24 hours.
    assert!(decode_time(30).is_err());
    assert!(decode_time(60 << 5).is_err());
    assert!(decode_time(24 << 11).is_err());
}

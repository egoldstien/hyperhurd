//! `Time`: the two RFC 5280 text forms, the calendar check, and conversion to Unix seconds. Expected values come
//! from Python's `calendar.timegm`, computed once, not from this crate.
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::redundant_clone,
    clippy::too_many_lines,
    clippy::cast_sign_loss,
    clippy::similar_names,
    clippy::many_single_char_names
)]

mod common;

use common::*;
use x509kit::display::Iso;
use x509kit::{Error, StructureKind, TimeKind, civil_from_days, days_from_civil, read};

fn validity(a: Vec<u8>, b: Vec<u8>) -> Vec<u8> {
    Cert {
        validity: seq(&[&a, &b]),
        ..Cert::default()
    }
    .build()
}

fn unix_of(t: Vec<u8>) -> Result<i64, Error> {
    let der = validity(t, utc("490101000000Z"));
    read(&der).map(|c| c.tbs.validity.not_before.unix)
}

#[test]
fn unix_seconds_match_python_timegm() {
    let table: &[(&str, i64)] = &[
        ("19700101000000Z", 0),
        ("19691231235959Z", -1),
        ("19500101000000Z", -631_152_000),
        ("20000229000000Z", 951_782_400),
        ("20380119031407Z", 2_147_483_647),
        ("20491231235959Z", 2_524_607_999),
        ("20500101000000Z", 2_524_608_000),
        ("21000228000000Z", 4_107_456_000),
        ("21000301000000Z", 4_107_542_400),
        ("99991231235959Z", 253_402_300_799),
        ("19000301000000Z", -2_203_891_200),
        ("00010101000000Z", -62_135_596_800),
    ];
    for &(text, want) in table {
        assert_eq!(unix_of(gen_time(text)).unwrap(), want, "{text}");
    }
}

#[test]
fn utc_time_century_pivot_is_50() {
    // RFC 5280 4.1.2.5.1: YY >= 50 is 19YY, YY < 50 is 20YY.
    assert_eq!(unix_of(utc("500101000000Z")).unwrap(), -631_152_000);
    assert_eq!(unix_of(utc("491231235959Z")).unwrap(), 2_524_607_999);
    assert_eq!(unix_of(utc("700101000000Z")).unwrap(), 0);
    assert_eq!(unix_of(utc("000101000000Z")).unwrap(), 946_684_800);
    let der = validity(utc("260101000000Z"), gen_time("20500101000000Z"));
    let c = read(&der).unwrap();
    assert_eq!(c.tbs.validity.not_before.kind, TimeKind::Utc);
    assert_eq!(c.tbs.validity.not_after.kind, TimeKind::Generalized);
}

#[test]
fn days_that_do_not_exist_are_refused() {
    for bad in [
        "20260230000000Z",
        "20260431000000Z",
        "21000229000000Z", // 2100 is not a leap year
        "19000229000000Z",
        "20261301000000Z",
        "20260001000000Z",
        "20260100000000Z",
    ] {
        let err = unix_of(gen_time(bad)).unwrap_err();
        assert!(
            matches!(&err, Error::Structure(s) if s.kind == StructureKind::NotACalendarDate)
                || matches!(err, Error::Der(_)),
            "{bad}: {err}"
        );
    }
    for good in ["20000229000000Z", "20240229235959Z"] {
        assert!(unix_of(gen_time(good)).is_ok(), "{good}");
    }
    // Specifically the day-of-month rule, not berkit's range rule: 31 April has a valid day number.
    let err = unix_of(gen_time("20260431000000Z")).unwrap_err();
    assert!(matches!(err, Error::Structure(s) if s.kind == StructureKind::NotACalendarDate));
}

#[test]
fn text_forms_outside_the_profile_are_refused() {
    for bad in [
        utc("2601010000Z"),            // no seconds
        utc("260101000000+0100"),      // an offset
        utc("260101000000"),           // no zone
        gen_time("20260101000000.5Z"), // a fraction
        gen_time("2026010100Z"),
        utc("26010100000aZ"),
    ] {
        assert!(unix_of(bad).is_err());
    }
    // Wrong tag, and the constructed form.
    assert!(unix_of(tlv(0x04, b"260101000000Z")).is_err());
    assert!(unix_of(tlv(0x37, b"260101000000Z")).is_err());
}

#[test]
fn the_profile_alternative_is_utc_through_2049_and_generalized_from_2050() {
    let c = |a: Vec<u8>, b: Vec<u8>| validity(a, b);
    let der = c(utc("491231235959Z"), gen_time("20500101000000Z"));
    let v = read(&der).unwrap().tbs.validity;
    assert!(v.not_before.uses_profile_alternative());
    assert!(v.not_after.uses_profile_alternative());
    // GeneralizedTime for a 2049 instant, and UTCTime for a 1950 instant (which UTCTime can only mean as 19YY).
    let der = c(gen_time("20491231235959Z"), utc("500101000000Z"));
    let v = read(&der).unwrap().tbs.validity;
    assert!(!v.not_before.uses_profile_alternative());
    assert!(v.not_after.uses_profile_alternative());
    // 9999-12-31T23:59:59Z, the "no well-defined expiration" value (RFC 5280 4.1.2.5 paragraph 5).
    let der = c(utc("260101000000Z"), gen_time("99991231235959Z"));
    let v = read(&der).unwrap().tbs.validity;
    assert!(v.not_after.uses_profile_alternative());
    assert_eq!(v.not_after.unix, 253_402_300_799);
}

#[test]
fn validity_contains_is_inclusive_at_both_ends() {
    let der = validity(utc("260101000000Z"), utc("260101000010Z"));
    let v = read(&der).unwrap().tbs.validity;
    let (a, b) = (v.not_before.unix, v.not_after.unix);
    assert_eq!(b - a, 10);
    assert!(!v.contains(a - 1));
    assert!(v.contains(a));
    assert!(v.contains(b));
    assert!(!v.contains(b + 1));
}

#[test]
fn civil_conversion_round_trips_every_day_of_every_year() {
    let mut prev = days_from_civil(1, 1, 1);
    let mut days_seen = 0u32;
    for year in 1..=9999 {
        for month in 1..=12u8 {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            let n = match month {
                2 if leap => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            for day in 1..=n {
                let d = days_from_civil(year, month, day);
                if (year, month, day) != (1, 1, 1) {
                    assert_eq!(d, prev + 1, "{year}-{month}-{day}");
                }
                prev = d;
                assert_eq!(civil_from_days(d), (year, month, day));
                days_seen += 1;
            }
        }
    }
    // Leap years in 1..=9999: 9999/4 - 9999/100 + 9999/400 = 2499 - 99 + 24 = 2424.
    assert_eq!(days_seen, 365 * 9999 + 2424);
    assert_eq!(days_from_civil(1970, 1, 1), 0);
}

#[test]
fn civil_fields_and_display_of_an_instant() {
    let der = validity(utc("040430142534Z"), utc("050430142534Z"));
    let t = read(&der).unwrap().tbs.validity.not_before;
    let c = t.civil();
    assert_eq!(
        (c.year, c.month, c.day, c.hour, c.minute, c.second),
        (2004, 4, 30, 14, 25, 34)
    );
    assert_eq!(Iso(t).to_string(), "2004-04-30T14:25:34Z");
    let der = validity(utc("500101000000Z"), utc("500101000001Z"));
    let t = read(&der).unwrap().tbs.validity.not_before;
    assert_eq!(Iso(t).to_string(), "1950-01-01T00:00:00Z");
}

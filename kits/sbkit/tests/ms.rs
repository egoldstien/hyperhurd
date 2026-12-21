//! Tests for the `ms` group of rows in ROADMAP.md. The certificates here are fake byte strings, not certificates: sbkit
//! compares bytes and parses no DER, and no real certificate or Microsoft name is committed. A test that needs real
//! data keeps its `#[ignore]` reason and says what is missing.

use sbkit::model::Time;
use sbkit::ms::{Expiry, NamedCertificate, NotAfterReader, expiry, name_certificate, report};

const CERT_A: &[u8] = b"fake-cert-a";
const CERT_B: &[u8] = b"fake-cert-b";

fn t(year: u16, month: u8, day: u8) -> Time {
    Time {
        year,
        month,
        day,
        hour: 0,
        minute: 0,
        second: 0,
    }
}

#[test]
fn known_certificate_is_named_in_the_trace() {
    let table = [
        NamedCertificate {
            name: "first",
            der: CERT_A,
        },
        NamedCertificate {
            name: "second",
            der: CERT_B,
        },
    ];
    assert_eq!(name_certificate(&table, CERT_B), Some("second"));
    assert_eq!(name_certificate(&table, CERT_A), Some("first"));
}

#[test]
fn unknown_certificate_has_no_name() {
    let table = [NamedCertificate {
        name: "first",
        der: CERT_A,
    }];
    assert_eq!(name_certificate(&table, CERT_B), None);
    // One byte longer or shorter is a different certificate.
    assert_eq!(name_certificate(&table, b"fake-cert-"), None);
    assert_eq!(name_certificate(&table, b"fake-cert-a\0"), None);
    // An empty table names nothing, and an empty input is never named even by an empty entry.
    assert_eq!(name_certificate(&[], CERT_A), None);
    let empty = [NamedCertificate {
        name: "x",
        der: b"",
    }];
    assert_eq!(name_certificate(&empty, b""), None);
}

struct FakeReader(Option<Time>);

impl NotAfterReader for FakeReader {
    fn not_after(&self, der: &[u8]) -> Option<Time> {
        if der == CERT_A { self.0 } else { None }
    }
}

#[test]
fn expiry_is_read_from_the_certificate_not_from_a_table() {
    // The table carries only names and bytes; the date comes from the reader, so changing the reader's answer changes
    // the result with the table fixed.
    let table = [NamedCertificate {
        name: "first",
        der: CERT_A,
    }];
    let now = t(2030, 6, 1);
    let early = report(&table, &FakeReader(Some(t(2029, 1, 1))), CERT_A, now);
    assert_eq!(early.name, Some("first"));
    assert_eq!(
        early.expiry,
        Expiry::Expired {
            not_after: t(2029, 1, 1)
        }
    );
    let late = report(&table, &FakeReader(Some(t(2031, 1, 1))), CERT_A, now);
    assert_eq!(
        late.expiry,
        Expiry::NotExpired {
            not_after: t(2031, 1, 1)
        }
    );
    // A certificate the reader cannot read has no expiry answer, named or not.
    let unread = report(&table, &FakeReader(Some(t(2031, 1, 1))), CERT_B, now);
    assert_eq!(unread.name, None);
    assert_eq!(unread.expiry, Expiry::Unknown);
}

#[test]
fn expiry_boundary_and_bad_times_are_not_fail_open() {
    let n = t(2030, 1, 1);
    assert_eq!(expiry(Some(n), n), Expiry::NotExpired { not_after: n });
    let mut later = n;
    later.second = 1;
    assert_eq!(expiry(Some(n), later), Expiry::Expired { not_after: n });
    assert_eq!(expiry(None, n), Expiry::Unknown);
    assert_eq!(expiry(Some(Time::default()), n), Expiry::Unknown);
    assert_eq!(expiry(Some(t(2030, 13, 1)), n), Expiry::Unknown);
    assert_eq!(expiry(Some(t(2030, 1, 0)), n), Expiry::Unknown);
    assert_eq!(expiry(Some(n), Time::default()), Expiry::Unknown);
}

#[test]
#[ignore = "sb.ms.authorities: open; needs the Microsoft .der files (collections 2 and 5) to name the real authorities; the library holds no table by design"]
fn real_microsoft_authorities_are_named_from_the_der_files() {}

#[test]
#[ignore = "sb.ms.expiry: open; needs a real certificate and an x509kit-backed NotAfterReader (collections 2 and 5) to check real dates"]
fn real_certificate_expiry_is_read_by_x509kit() {}

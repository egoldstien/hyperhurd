//! The berkit types a consumer needs, re-exported (ROADMAP M6). Type equality is shown by passing a value of the
//! berkit type to a function that takes the re-export, and the other way round: it only compiles when they are one type.

// Test code: format arguments kept readable.
#![allow(clippy::pedantic)]

use pemkit::KeyError;

fn takes_pemkit_error(e: pemkit::der::Error) -> usize {
    e.offset
}
fn takes_berkit_error(e: berkit::Error) -> usize {
    e.offset
}
fn takes_pemkit_class(c: pemkit::der::ErrorClass) -> &'static str {
    c.name()
}
fn takes_berkit_class(c: berkit::ErrorClass) -> &'static str {
    c.name()
}
fn takes_pemkit_mode(m: pemkit::der::Mode) -> bool {
    m == berkit::Mode::Der
}
fn takes_alias(e: pemkit::DerError) -> berkit::Error {
    e
}

#[test]
fn the_reexports_are_berkit_s_own_types() {
    let e = berkit::Error::new(berkit::ErrorClass::Truncated, 7);
    assert_eq!(takes_pemkit_error(e), 7);
    let e: pemkit::der::Error = berkit::Error::new(berkit::ErrorClass::TrailingData, 3);
    assert_eq!(takes_berkit_error(e), 3);
    assert_eq!(
        takes_pemkit_class(berkit::ErrorClass::Truncated),
        takes_berkit_class(pemkit::der::ErrorClass::Truncated)
    );
    assert!(takes_pemkit_mode(berkit::Mode::Der));
    assert!(!takes_pemkit_mode(berkit::Mode::Ber));
    let a = takes_alias(berkit::Error::new(berkit::ErrorClass::WrongForm, 1));
    assert_eq!(a.class, berkit::ErrorClass::WrongForm);
}

#[test]
fn a_consumer_can_match_a_key_error_without_naming_berkit() {
    // A truncated PKCS 8 key: the Der payload is the re-exported type, and its class is matchable through it.
    let err = pemkit::key::parse_pkcs8(&[0x30, 0x05, 0x02], pemkit::Encoding::Der).unwrap_err();
    let KeyError::Der(inner) = err else {
        panic!("expected the Der variant, got {err:?}");
    };
    let inner: pemkit::DerError = inner;
    assert_eq!(inner.class, pemkit::der::ErrorClass::Truncated);
}

//! Base64: RFC 4648 §10 vectors and the strict refusals.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

use pemkit::PemError;
use pemkit::base64;

#[test]
fn rfc4648_section_10_base64_vectors() {
    // RFC 4648 §10¶1 to ¶7.
    for (plain, coded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64::encode(plain.as_bytes()), coded);
        assert_eq!(base64::decode(coded.as_bytes()).unwrap(), plain.as_bytes());
    }
}

#[test]
fn the_alphabet_is_table_1_of_rfc_4648() {
    // Table 1: 0..25 A-Z, 26..51 a-z, 52..61 0-9, 62 '+', 63 '/'. Encode every 6-bit value as the first character.
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (v, ch) in alphabet.chars().enumerate() {
        let first = (v as u8) << 2;
        let enc = base64::encode(&[first]);
        assert_eq!(enc.chars().next(), Some(ch), "value {v}");
    }
}

#[test]
fn base64_is_strict() {
    // Non-canonical trailing bits (RFC 4648 §3.5¶2 lets a decoder refuse): "Zh==" would also decode to "f".
    assert_eq!(base64::decode(b"Zh=="), Err(PemError::NonCanonical));
    assert_eq!(base64::decode(b"Zm9="), Err(PemError::NonCanonical));
    // Length, padding and alphabet.
    assert_eq!(base64::decode(b"Zg="), Err(PemError::BadPadding));
    assert_eq!(base64::decode(b"Zg"), Err(PemError::BadPadding));
    assert_eq!(base64::decode(b"Z==="), Err(PemError::BadPadding));
    assert_eq!(base64::decode(b"Zg==Zg=="), Err(PemError::BadBase64));
    assert_eq!(base64::decode(b"Zm9v\n"), Err(PemError::BadPadding));
    assert_eq!(base64::decode(b"Zm 9"), Err(PemError::BadBase64));
    assert_eq!(base64::decode(b"Zm-_"), Err(PemError::BadBase64));
    assert_eq!(base64::decode(b"=Zg="), Err(PemError::BadBase64));
}

#[test]
fn every_length_round_trips() {
    for len in 0..=130usize {
        let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let text = base64::encode(&data);
        assert_eq!(text.len(), len.div_ceil(3) * 4);
        assert_eq!(base64::decode(text.as_bytes()).unwrap(), data, "len {len}");
    }
}

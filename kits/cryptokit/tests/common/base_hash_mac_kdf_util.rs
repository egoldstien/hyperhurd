//! Helpers for the hash, MAC and KDF tests (from `tlskit` 3e0632a `tests/common/mod.rs`).
#![allow(dead_code, reason = "each test crate uses a different subset")]

/// Decode hex, ignoring ASCII whitespace.
pub fn unhex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len() % 2 == 0, "odd hex length");
    digits
        .chunks(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).expect("hex digit");
            let lo = (p[1] as char).to_digit(16).expect("hex digit");
            u8::try_from(hi * 16 + lo).unwrap()
        })
        .collect()
}

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

/// A deterministic test pattern, byte i = (7i + 3) mod 256.
pub fn pattern(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from((i * 7 + 3) & 0xff).unwrap())
        .collect()
}

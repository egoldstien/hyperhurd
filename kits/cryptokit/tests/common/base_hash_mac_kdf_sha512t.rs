//! SHA-512/t for any t (FIPS 180-4 5.3.6).

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::too_many_lines
)]

use cryptokit::error::Error;
use cryptokit::hash::Hash;
use cryptokit::sha2::{Sha512_224, Sha512_256, Sha512T, sha512_t};

pub fn all() {
    // the two approved values are the types that exist, whose initial values are FIPS 180-4's printed ones
    for data in [&b""[..], b"abc", &[0x5a; 300]] {
        assert_eq!(sha512_t(224, data).unwrap(), Sha512_224::digest(data));
        assert_eq!(sha512_t(256, data).unwrap(), Sha512_256::digest(data));
    }
    // any other t: the length is ceil (t / 8) and the last octet keeps only its leftmost bits; no value is a prefix of another
    // t, because the initial values differ
    for t in [1usize, 8, 9, 64, 128, 160, 200, 255, 383, 385, 511] {
        let d = sha512_t(t, b"abc").unwrap();
        assert_eq!(d.len(), t.div_ceil(8), "t = {t}");
        if t % 8 != 0 {
            assert_eq!(
                d.as_bytes()[d.len() - 1] << (t % 8),
                0,
                "t = {t}: low bits are zero"
            );
        }
        assert_ne!(
            d.as_bytes(),
            &Sha512_256::digest(b"abc").as_bytes()[..d.len().min(32)],
            "t = {t}"
        );
    }
    for bad in [0usize, 384, 512, 513, 1000] {
        assert_eq!(
            sha512_t(bad, b"").err(),
            Some(Error::Invalid("SHA-512/t needs 0 < t < 512 and t not 384")),
            "t = {bad}"
        );
    }
    let mut h = Sha512T::new(224).unwrap();
    h.update(b"a");
    h.update(b"bc");
    assert_eq!(h.finalize(), Sha512_224::digest(b"abc"));
}

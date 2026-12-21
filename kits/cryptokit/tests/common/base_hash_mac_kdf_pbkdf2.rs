//! PBKDF2 (RFC 6070, RFC 7914 section 11, RFC 8018 5.2) and PBKDF1 (RFC 8018 5.1) cases. The Wycheproof files are in
//! `tests/wycheproof_kdf.rs`.

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::too_many_lines
)]

use crate::util::hex;
use cryptokit::error::Error;
use cryptokit::pbkdf2::{pbkdf1, pbkdf2};
use cryptokit::sha1::Sha1;
use cryptokit::sha2::Sha256;

fn derive<H: cryptokit::hash::Hash>(p: &[u8], s: &[u8], c: u64, len: usize) -> String {
    let mut out = vec![0u8; len];
    pbkdf2::<H>(p, s, c, &mut out).unwrap();
    hex(&out)
}

pub fn all() {
    rfc6070();
    rfc7914();
    edges();
    pbkdf1_matches_the_definition();
}

/// RFC 6070 section 2, except the 16,777,216-iteration case, which `tests/wycheproof_kdf.rs` runs (it is tcId 4 of the
/// SHA-1 file).
fn rfc6070() {
    let cases: [(&[u8], &[u8], u64, usize, &str); 5] = [
        (
            b"password",
            b"salt",
            1,
            20,
            "0c60c80f961f0e71f3a9b524af6012062fe037a6",
        ),
        (
            b"password",
            b"salt",
            2,
            20,
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
        ),
        (
            b"password",
            b"salt",
            4096,
            20,
            "4b007901b765489abead49d926f721d065a429c1",
        ),
        (
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            25,
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
        ),
        (
            b"pass\0word",
            b"sa\0lt",
            4096,
            16,
            "56fa6aa75548099dcc37d7f03425e0c3",
        ),
    ];
    for (p, s, c, len, want) in cases {
        assert_eq!(derive::<Sha1>(p, s, c, len), want, "c={c}");
    }
}

/// RFC 7914 section 11: PBKDF2-HMAC-SHA-256.
fn rfc7914() {
    let want1 = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";
    assert_eq!(derive::<Sha256>(b"passwd", b"salt", 1, 64), want1);
    let want2 = "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d";
    assert_eq!(derive::<Sha256>(b"Password", b"NaCl", 80000, 64), want2);
}

fn edges() {
    // a derived key that is not a multiple of the hash output is the prefix of the longer one
    let long = derive::<Sha256>(b"pw", b"salt", 3, 100);
    for len in [1usize, 31, 32, 33, 63, 64, 65, 99] {
        assert_eq!(
            derive::<Sha256>(b"pw", b"salt", 3, len),
            long[..2 * len],
            "{len}"
        );
    }
    // empty password, empty salt and an empty output are accepted; no iterations and too long an output are not
    let mut none = [0u8; 0];
    assert!(pbkdf2::<Sha256>(b"", b"", 1, &mut none).is_ok());
    assert!(!derive::<Sha256>(b"", b"", 1, 32).is_empty());
    let mut out = [0u8; 8];
    assert_eq!(
        pbkdf2::<Sha256>(b"p", b"s", 0, &mut out),
        Err(Error::Invalid("PBKDF2 needs at least one iteration"))
    );
    // a password longer than the block is hashed first, as HMAC does
    let long_pw = vec![0x61u8; 200];
    let hashed = cryptokit::sha2::sha256(&long_pw);
    assert_eq!(
        derive::<Sha256>(&long_pw, b"s", 2, 32),
        derive::<Sha256>(&hashed, b"s", 2, 32)
    );
}

/// PBKDF1 is `Hash` iterated over `P || S` (RFC 8018 5.1): checked against the iteration written out.
fn pbkdf1_matches_the_definition() {
    use cryptokit::hash::Hash;
    let mut t = Sha1::digest(b"passwordsalt");
    for _ in 1..5 {
        t = Sha1::digest(t.as_bytes());
    }
    let mut out = [0u8; 16];
    pbkdf1::<Sha1>(b"password", b"salt", 5, &mut out).unwrap();
    assert_eq!(&out[..], &t.as_bytes()[..16]);
    let mut too_long = [0u8; 21];
    assert!(pbkdf1::<Sha1>(b"p", b"s", 1, &mut too_long).is_err());
    assert!(pbkdf1::<Sha1>(b"p", b"s", 0, &mut out).is_err());
    // one iteration is the hash of P || S itself
    let mut one = [0u8; 20];
    pbkdf1::<Sha1>(b"password", b"salt", 1, &mut one).unwrap();
    assert_eq!(&one[..], Sha1::digest(b"passwordsalt").as_bytes());
}

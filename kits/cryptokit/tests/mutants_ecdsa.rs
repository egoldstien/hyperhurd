//! Tests added for hand mutants of the `ecdsa_curve!` (`src/ecdsa.rs`) and `nist_curve_api!` (`src/weier.rs`) macro
//! bodies that the rest of the suite let through. `cargo mutants` does not mutate inside `macro_rules!`, so each
//! mutant was applied by hand. Each test names the mutants it kills.
//!
//! No expected value is copied from a standard: the DER octets follow from the layout `encode_der` itself writes, the
//! error texts are the library's own, and signatures are checked by the crate's own round trip. The mutants of
//! `x_mod_n` are killed by a unit test in `src/ecdsa.rs`, the function being private.

#![cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
// Test code, as in the other EC test crates.
#![allow(clippy::pedantic)]

#[path = "common/ec.rs"]
mod ec_support;

use cryptokit::ecdsa::{Hmac, p256 as e256, p384 as e384, p521 as e521};
use cryptokit::error::Error;
use cryptokit::p256;
use ec_support::{HmacSha, sha256};

/// `MAX_DER_LEN` is the length of the widest encoding: both integers full width with a pad octet.
///
/// Kills: the `{ 3 } else { 2 }` arm and the `2 + $len + 1` term of `MAX_DER_LEN`.
#[test]
fn max_der_len_is_the_length_of_the_widest_encoding() {
    let widest = |der: Result<Vec<u8>, Error>| der.unwrap().len();
    assert_eq!(
        widest(e256::encode_der(&[0xff; e256::SIGNATURE_LEN])),
        e256::MAX_DER_LEN
    );
    assert_eq!(
        widest(e384::encode_der(&[0xff; e384::SIGNATURE_LEN])),
        e384::MAX_DER_LEN
    );
    assert_eq!(
        widest(e521::encode_der(&[0xff; e521::SIGNATURE_LEN])),
        e521::MAX_DER_LEN
    );
}

/// A MAC of a chosen output length: nothing, or the first `len` octets of HMAC-SHA-256.
struct Truncated(usize);

impl Hmac for Truncated {
    fn output_len(&self) -> usize {
        self.0
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        assert_ne!(
            self.0, 0,
            "a zero-length MAC must be refused before it is used"
        );
        HmacSha { bits: 256 }.mac(key, parts)[..self.0].to_vec()
    }
}

/// Only a zero-length HMAC is refused by `sign_deterministic`; it is refused before the first call.
///
/// Kills: the `hlen == 0` check dropped (the nonce loop would never end) and `hlen <= 1`.
#[test]
fn only_a_zero_length_hmac_is_refused() {
    let key = p256::SecretKey::from_bytes(&[0x11; 32]).unwrap();
    let digest = sha256(b"hmac length");
    assert!(matches!(
        e256::sign_deterministic(&key, &digest, &Truncated(0)),
        Err(Error::Unsupported(_))
    ));
    let sig = e256::sign_deterministic(&key, &digest, &Truncated(1)).unwrap();
    e256::verify(&key.public_key(), &digest, &sig).unwrap();
}

/// An empty digest is a digest like any other: a signature over something else does not verify against it.
///
/// Kills: an early `Ok(())` in `verify` for an empty digest.
#[test]
fn an_empty_digest_does_not_accept_another_signature() {
    let key = p256::SecretKey::from_bytes(&[0x11; 32]).unwrap();
    let sig = e256::sign_deterministic(&key, &sha256(b"message"), &HmacSha { bits: 256 }).unwrap();
    assert_eq!(
        e256::verify(&key.public_key(), &[], &sig),
        Err(Error::Invalid("signature rejected"))
    );
}

/// `parse_der` tells a broken encoding from a cut-off one at the shortest inputs.
///
/// Kills: `der.len() < 2` as `<= 2` and `der.len() < 3` as `<= 3` in `parse_der`; `input.len() < 2` in
/// `take_integer` as `<= 2`; the long-form check of an INTEGER length dropped.
#[test]
fn short_inputs_are_refused_for_the_right_reason() {
    // two octets that are not a SEQUENCE
    assert_eq!(
        e256::parse_der(&[0x31, 0]),
        Err(Error::Invalid("signature is not a SEQUENCE"))
    );
    // a long-form SEQUENCE length that is already known to be non-minimal
    assert_eq!(
        e256::parse_der(&[0x30, 0x81, 5]),
        Err(Error::Invalid("non-minimal or oversized DER length"))
    );
    // a complete but empty second INTEGER
    assert_eq!(
        e256::parse_der(&[0x30, 5, 2, 1, 1, 2, 0]),
        Err(Error::Invalid("empty INTEGER"))
    );
    // a long-form INTEGER length
    assert_eq!(
        e256::parse_der(&[0x30, 4, 2, 0x81, 1, 1]),
        Err(Error::Invalid("non-minimal or oversized DER length"))
    );
}

/// Two content octets of which the first is a redundant zero.
///
/// Kills: `len > 1` in `take_integer` turned into `len > 2`.
#[test]
fn a_two_octet_integer_with_a_redundant_zero_is_refused() {
    for der in [
        [0x30, 7, 2, 2, 0, 1, 2, 1, 1],
        [0x30, 7, 2, 1, 1, 2, 2, 0, 1],
    ] {
        assert_eq!(
            e256::parse_der(&der),
            Err(Error::Invalid("non-minimal INTEGER"))
        );
    }
}

/// A P-521 signature whose SEQUENCE body is `body` octets: a full-width `r` and a shorter `s`.
fn p521_with_body(body: usize) -> [u8; e521::SIGNATURE_LEN] {
    let s_len = body - 2 - 66 - 2;
    let mut raw = [0u8; e521::SIGNATURE_LEN];
    raw[..66].fill(0x11);
    raw[0] = 1;
    raw[e521::SIGNATURE_LEN - s_len..].fill(0x22);
    raw
}

/// The one-octet long form starts at a body of exactly 128 octets, in both directions.
///
/// Kills: `body.len() >= 0x80` as `> 0x80` in `encode_der`; `der[2] < 0x80` as `<= 0x80` or `< 0x7f` in `parse_der`.
#[test]
fn the_long_form_length_starts_at_128() {
    let raw = p521_with_body(128);
    let der = e521::encode_der(&raw).unwrap();
    assert_eq!(der[..3], [0x30, 0x81, 0x80]);
    assert_eq!(der.len(), 3 + 128);
    assert_eq!(e521::parse_der(&der).unwrap(), raw);

    let raw = p521_with_body(127);
    let der = e521::encode_der(&raw).unwrap();
    assert_eq!(der[..2], [0x30, 0x7f]);
    assert_eq!(e521::parse_der(&der).unwrap(), raw);
    let mut long_form = vec![0x30, 0x81, 0x7f];
    long_form.extend_from_slice(&der[2..]);
    assert!(matches!(
        e521::parse_der(&long_form),
        Err(Error::Invalid(_))
    ));
}

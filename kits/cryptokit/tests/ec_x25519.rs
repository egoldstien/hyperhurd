//! X25519 tests. Vector sources are listed in tlskit 3e0632a docs/notes/ec-curves.md.
#![cfg(all(
    feature = "x25519",
    feature = "ecc",
    feature = "hmac",
    feature = "sha2"
))]
// Test code: pedantic style lints (literal separators on copied vectors, short names from the specifications,
// narrowing casts on small test values) add noise without catching defects here, so they are allowed for this
// test crate only; the library itself is held to the full lint table.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

#[path = "common/ec.rs"]
mod ec_support;

use cryptokit::x25519::{BASEPOINT, SecretKey, diffie_hellman, x25519};
use ec_support::{Rng, hex32, x25519_ref};

/// RFC 7748 5.2, the two X25519 input/output pairs.
#[test]
fn rfc7748_5_2_single_vectors() {
    let cases = [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        (
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        ),
    ];
    for (k, u, out) in cases {
        assert_eq!(x25519(&hex32(k), &hex32(u)), hex32(out));
    }
}

fn iterate(n: usize) -> [u8; 32] {
    let (mut k, mut u) = (BASEPOINT, BASEPOINT);
    for _ in 0..n {
        let next = x25519(&k, &u);
        u = k;
        k = next;
    }
    k
}

/// RFC 7748 5.2, iterated: one and 1,000 iterations.
#[test]
fn rfc7748_5_2_iterated_1_and_1000() {
    assert_eq!(
        iterate(1),
        hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
    );
    assert_eq!(
        iterate(1000),
        hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );
}

/// RFC 7748 5.2, one million iterations. Minutes in a debug build, so it is skipped there; `cargo test --release` runs it.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug")]
fn rfc7748_5_2_iterated_1000000() {
    assert_eq!(
        iterate(1_000_000),
        hex32("7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424")
    );
}

/// RFC 7748 6.1 Diffie-Hellman example.
#[test]
fn rfc7748_6_1_diffie_hellman() {
    let a = SecretKey::from_random_octets(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b = SecretKey::from_random_octets(hex32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let (ka, kb) = (a.public_key(), b.public_key());
    assert_eq!(
        ka,
        hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        kb,
        hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let k = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(diffie_hellman(&a, &kb).unwrap().as_bytes(), &k);
    assert_eq!(diffie_hellman(&b, &ka).unwrap().as_bytes(), &k);
}

/// RFC 8448 section 3: the X25519 key shares and the shared secret (the IKM of "extract secret handshake").
#[test]
fn rfc8448_3_x25519_key_shares() {
    let c = SecretKey::from_random_octets(hex32(
        "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005",
    ));
    let s = SecretKey::from_random_octets(hex32(
        "b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e",
    ));
    let cpub = hex32("99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c");
    let spub = hex32("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f");
    assert_eq!(c.public_key(), cpub);
    assert_eq!(s.public_key(), spub);
    let z = hex32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    assert_eq!(diffie_hellman(&c, &spub).unwrap().as_bytes(), &z);
    assert_eq!(diffie_hellman(&s, &cpub).unwrap().as_bytes(), &z);
}

/// RFC 8448 section 5 (HelloRetryRequest): the client's first X25519 share.
#[test]
fn rfc8448_5_x25519_client_share() {
    let c = SecretKey::from_random_octets(hex32(
        "0ed02f8e8117efc75ca7ac32aa7e34eda64cdc0ddad154a5e85289f959f63204",
    ));
    assert_eq!(
        c.public_key(),
        hex32("e8e8e3f3b93a25ed97a14a7dcacb8a272c6288e585c6484d05262fcad062ad1f")
    );
}

/// RFC 8446 7.4.2 and RFC 7748 6.1: small-order peer values give an all-zero output and are refused.
/// The list is the zero point, the identity-adjacent points and the order-8 points, plus the non-canonical
/// encodings of those (p, p+1, p-1 as 255-bit values, and values with bit 255 set). Octets are from memory
/// of the commonly cited list; each is checked by the test itself, which fails if the output is not zero.
#[test]
fn small_order_points_are_refused() {
    let low: [&str; 7] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let mut rng = Rng(7);
    for _ in 0..3 {
        let sk = SecretKey::from_random_octets(rng.bytes(32).try_into().unwrap());
        for p in low {
            let u = hex32(p);
            let mut high = u;
            high[31] |= 0x80;
            for point in [u, high] {
                let raw = x25519(&hex32(&hex_of(&rng.bytes(32))), &point);
                assert_eq!(raw, [0u8; 32], "raw function on {p}");
                assert!(
                    diffie_hellman(&sk, &point).is_err(),
                    "diffie_hellman accepted {p}"
                );
            }
        }
    }
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// RFC 7748 5: non-canonical u (p + 9) and a set bit 255 are accepted and equal the reduced value.
#[test]
fn non_canonical_u_is_accepted() {
    let k = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let expected = x25519(&k, &BASEPOINT);
    let p_plus_9 = hex32("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert_eq!(x25519(&k, &p_plus_9), expected);
    let mut hi = BASEPOINT;
    hi[31] |= 0x80;
    assert_eq!(x25519(&k, &hi), expected);
}

/// Independent slow reference (different big-integer arithmetic) agrees on random scalars and points.
#[test]
fn matches_slow_reference_on_random_inputs() {
    let mut rng = Rng(0x25519);
    for _ in 0..6 {
        let k: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let u: [u8; 32] = rng.bytes(32).try_into().unwrap();
        assert_eq!(x25519(&k, &u), x25519_ref(&k, &u));
        assert_eq!(x25519(&k, &BASEPOINT), x25519_ref(&k, &BASEPOINT));
    }
}

#[test]
fn agreement_is_symmetric_on_random_keys() {
    let mut rng = Rng(99);
    for _ in 0..4 {
        let a = SecretKey::from_random_octets(rng.bytes(32).try_into().unwrap());
        let b = SecretKey::from_random_octets(rng.bytes(32).try_into().unwrap());
        let ab = diffie_hellman(&a, &b.public_key()).unwrap();
        let ba = diffie_hellman(&b, &a.public_key()).unwrap();
        assert_eq!(ab.as_bytes(), ba.as_bytes());
    }
}

#[test]
fn secrets_are_redacted_from_debug() {
    let a = SecretKey::from_random_octets([0x5a; 32]);
    let s = diffie_hellman(&a, &SecretKey::from_random_octets([0x33; 32]).public_key()).unwrap();
    for text in [format!("{a:?}"), format!("{s:?}")] {
        assert!(!text.contains("5a") && !text.contains("90"), "{text}");
        assert!(text.ends_with("(..)"));
    }
}

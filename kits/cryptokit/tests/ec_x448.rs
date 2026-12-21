//! X448 tests: the vectors of RFC 7748 sections 5.2 and 6.2, small-order inputs, the policy wrapper. Project Wycheproof's
//! `x448_test.json` is in `tests/wycheproof_x448.rs`.
#![cfg(feature = "x448")]
#![allow(clippy::pedantic)]

use cryptokit::x448::{BASEPOINT, KEY_LEN, SecretKey, diffie_hellman, x448};

fn hex56(s: &str) -> [u8; KEY_LEN] {
    let s: String = s.split_whitespace().collect();
    assert_eq!(s.len(), 2 * KEY_LEN, "{s}");
    let mut out = [0u8; KEY_LEN];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// RFC 7748 5.2, the two X448 input/output pairs.
#[test]
fn rfc7748_5_2_single_vectors() {
    let cases = [
        (
            "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121 700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
            "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9 814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
            "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f",
        ),
        (
            "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5 38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
            "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b 165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
            "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7 ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d",
        ),
    ];
    for (k, u, out) in cases {
        assert_eq!(x448(&hex56(k), &hex56(u)), hex56(out));
    }
}

fn iterate(n: usize) -> [u8; KEY_LEN] {
    let (mut k, mut u) = (BASEPOINT, BASEPOINT);
    for _ in 0..n {
        let next = x448(&k, &u);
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
        hex56(
            "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a 4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113"
        )
    );
    assert_eq!(
        iterate(1000),
        hex56(
            "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4 af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"
        )
    );
}

/// RFC 7748 5.2, one million iterations. Far too slow in debug builds (`cargo test --release` runs it).
#[test]
#[cfg_attr(debug_assertions, ignore = "slow in debug")]
fn rfc7748_5_2_iterated_1000000() {
    assert_eq!(
        iterate(1_000_000),
        hex56(
            "077f453681caca3693198420bbe515cae0002472519b3e67661a7e89 cab94695c8f4bcd66e61b9b9c946da8d524de3d69bd9d9d66b997e37"
        )
    );
}

/// RFC 7748 6.2 Diffie-Hellman example.
#[test]
fn rfc7748_6_2_diffie_hellman() {
    let a = SecretKey::from_random_octets(hex56(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
    ));
    let b = SecretKey::from_random_octets(hex56(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d 6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
    ));
    let (ka, kb) = (a.public_key(), b.public_key());
    assert_eq!(
        ka,
        hex56(
            "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c 22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
        )
    );
    assert_eq!(
        kb,
        hex56(
            "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430 27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
        )
    );
    let k = hex56(
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
    );
    assert_eq!(diffie_hellman(&a, &kb).unwrap().as_bytes(), &k);
    assert_eq!(diffie_hellman(&b, &ka).unwrap().as_bytes(), &k);
}

/// RFC 7748 6.2 and RFC 9846 7.4.2: `u = 0` (order 2) and `u = 1` (order 4) give an all-zero output, and so do
/// the non-canonical encodings of the same values, `p` and `p + 1` (RFC 7748 section 5: they are "processed as if
/// they had been reduced"). The raw function returns the zeros and `diffie_hellman` refuses them.
#[test]
fn small_order_inputs_are_refused_including_their_non_canonical_forms() {
    let mut zero = [0u8; KEY_LEN];
    let mut one = zero;
    one[0] = 1;
    // p = 2^448 - 2^224 - 1, little-endian: octets 0..28 ff, 28 is fe, 29..56 ff
    let mut p = [0xffu8; KEY_LEN];
    p[28] = 0xfe;
    // p + 1 = 2^448 - 2^224 = (2^224 - 1) * 2^224: octets 28..56 are ff, the rest 0
    let mut p_plus_1 = [0u8; KEY_LEN];
    p_plus_1[28..].fill(0xff);
    let key = SecretKey::from_random_octets([0x5a; KEY_LEN]);
    for (name, u) in [("0", zero), ("1", one), ("p", p), ("p + 1", p_plus_1)] {
        assert_eq!(x448(&[0x5a; KEY_LEN], &u), [0u8; KEY_LEN], "{name}");
        assert!(diffie_hellman(&key, &u).is_err(), "{name}");
    }
    // a point of large order is not refused
    assert!(diffie_hellman(&key, &BASEPOINT).is_ok());
    zero[0] = 2;
    assert!(
        diffie_hellman(&key, &zero).is_ok(),
        "u = 2 is not of small order"
    );
}

/// The scalar is clamped: the bits that `decodeScalar448` forces make no difference.
#[test]
fn clamping_ignores_the_forced_bits() {
    let mut k = [0x77u8; KEY_LEN];
    let base = x448(&k, &BASEPOINT);
    k[0] ^= 0b11;
    assert_eq!(
        x448(&k, &BASEPOINT),
        base,
        "two low bits of the first octet"
    );
    k[55] ^= 0x80;
    assert_eq!(x448(&k, &BASEPOINT), base, "top bit of the last octet");
    k[0] ^= 0b100;
    assert_ne!(x448(&k, &BASEPOINT), base, "bit 2 is part of the scalar");
}

#[test]
fn keys_and_secrets_are_redacted_from_debug() {
    let a = SecretKey::from_random_octets([0x42; KEY_LEN]);
    assert_eq!(format!("{a:?}"), "X448 SecretKey(..)");
    let z = diffie_hellman(
        &a,
        &SecretKey::from_random_octets([7; KEY_LEN]).public_key(),
    )
    .unwrap();
    assert_eq!(format!("{z:?}"), "X448 SharedSecret(..)");
}

#[test]
fn the_policy_wrapper_refuses_when_the_algorithm_is_off() {
    use cryptokit::policy::{Alg, Policy};
    let a = SecretKey::from_random_octets([0x42; KEY_LEN]);
    let peer = SecretKey::from_random_octets([7; KEY_LEN]).public_key();
    assert!(cryptokit::x448::diffie_hellman_under_policy(&a, &peer, &Policy::PERMISSIVE).is_ok());
    let mut off = Policy::PERMISSIVE;
    off.algs = off.algs.without(Alg::X448);
    assert!(cryptokit::x448::diffie_hellman_under_policy(&a, &peer, &off).is_err());
    assert!(cryptokit::x448::diffie_hellman_under_policy(&a, &peer, &Policy::FIPS).is_err());
}

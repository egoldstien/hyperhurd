//! The RIPEMD family (feature `ripemd`): RIPEMD-160 and RIPEMD-128 against the **published** HMAC test cases of RFC 2286 (every
//! case, through the generic HMAC), RIPEMD-160 against OpenSSL and `hashlib` (an **oracle**, `tests/data/ripemd_oracle.tsv`),
//! and RIPEMD-256 and RIPEMD-320 against nothing but the digests as recalled in `src/ripemd.rs` (no source, no oracle).
#![cfg(all(feature = "ripemd", feature = "hmac"))]
#![allow(clippy::pedantic)]

use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::policy::{HashId, HashIdentity};
use cryptokit::ripemd::{Ripemd128, Ripemd160, Ripemd256, Ripemd320, ripemd160};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 2286 sections 2 and 3: (key, data, HMAC-RIPEMD160, HMAC-RIPEMD128).
fn cases() -> Vec<(Vec<u8>, Vec<u8>, &'static str, &'static str)> {
    vec![
        (
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668",
            "fbf61f9492aa4bbf81c172e84e0734db",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "dda6c0213a485a9e24f4742064a7f033b43c4069",
            "875f828862b6b334b427c55f9f7ff09b",
        ),
        (
            vec![0xaa; 20],
            vec![0xdd; 50],
            "b0b105360de759960ab4f35298e116e295d8e7c1",
            "09f0b2846d2f543da363cbec8d62a38d",
        ),
        (
            (1..=25).collect(),
            vec![0xcd; 50],
            "d5ca862f4d21d5e610e18b4cf1beb97a4365ecf4",
            "bdbbd7cf03e44b5aa60af815be4d2294",
        ),
        (
            vec![0x0c; 20],
            b"Test With Truncation".to_vec(),
            "7619693978f91d90539ae786500ff3d8e0518e39",
            "e79808f24b25fd031c155f0d551d9a3a",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "6466ca07ac5eac29e1bd523e5ada7605b791fd8b",
            "dc732928de98104a1f59d373c150acbb",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data".to_vec(),
            "69ea60798d71616cce5fd0871e23754cd75d5a0a",
            "5c6bec96793e16d40690c237635f30c5",
        ),
    ]
}

#[test]
fn rfc2286_hmac_ripemd160_every_case() {
    for (i, (key, data, want, _)) in cases().iter().enumerate() {
        // RIPEMD-160's HMAC key for cases 1 and 5 is 20 octets; RIPEMD-128's is 16 (the RFC truncates the 0x0b run)
        assert_eq!(
            Hmac::<Ripemd160>::mac(key, data).as_bytes(),
            &unhex(want)[..],
            "case {}",
            i + 1
        );
    }
}

#[test]
fn rfc2286_hmac_ripemd128_every_case() {
    for (i, (key, data, _, want)) in cases().iter().enumerate() {
        let key = if key.len() == 20 && i != 3 {
            &key[..16]
        } else {
            &key[..]
        };
        assert_eq!(
            Hmac::<Ripemd128>::mac(key, data).as_bytes(),
            &unhex(want)[..],
            "case {}",
            i + 1
        );
    }
    // case 5 also prints the 96-bit truncation
    let (key, data, _, _) = &cases()[4];
    let full = Hmac::<Ripemd128>::mac(&key[..16], data);
    assert_eq!(
        &full.as_bytes()[..12],
        &unhex("e79808f24b25fd031c155f0d")[..]
    );
}

#[test]
fn ripemd160_matches_the_oracle_for_every_length() {
    let mut n = 0;
    for l in include_str!("data/ripemd_oracle.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (m, d) = l.split_once('\t').unwrap();
        let msg = if m == "million_a" {
            vec![b'a'; 1_000_000]
        } else {
            unhex(m)
        };
        assert_eq!(ripemd160(&msg).to_vec(), unhex(d), "{} octets", msg.len());
        // in two pieces
        let mut h = Ripemd160::new();
        let cut = msg.len() / 3;
        h.update(&msg[..cut]);
        h.update(&msg[cut..]);
        assert_eq!(h.finalize().as_bytes(), &unhex(d)[..]);
        n += 1;
    }
    assert_eq!(n, 139);
}

/// RIPEMD-256 and -320 have no oracle: the structure the two lines share with RIPEMD-128 and -160 is checked instead (a different
/// digest for any single-bit change, any split, and the widths).
#[test]
fn the_wide_ones_are_consistent() {
    assert_eq!((Ripemd256::OUTPUT_LEN, Ripemd320::OUTPUT_LEN), (32, 40));
    let msg: Vec<u8> = (0..300u32).map(|i| (i * 13) as u8).collect();
    for cut in [0usize, 1, 63, 64, 65, 200, 300] {
        let mut a = Ripemd320::new();
        a.update(&msg[..cut]);
        a.update(&msg[cut..]);
        assert_eq!(a.finalize(), Ripemd320::digest(&msg));
        let mut b = Ripemd256::new();
        b.update(&msg[..cut]);
        b.update(&msg[cut..]);
        assert_eq!(b.finalize(), Ripemd256::digest(&msg));
    }
    let mut flipped = msg.clone();
    flipped[100] ^= 1;
    assert_ne!(Ripemd320::digest(&msg), Ripemd320::digest(&flipped));
    assert_ne!(Ripemd256::digest(&msg), Ripemd256::digest(&flipped));
    assert_ne!(
        Ripemd256::digest(&msg).as_bytes(),
        &Ripemd128::digest(&msg).as_bytes().repeat(2)[..]
    );
}

#[test]
fn a_policy_can_tell_them_apart_from_sha1_and_md5() {
    assert_eq!(Ripemd160::IDENTITY, HashIdentity::Is(HashId::Ripemd160));
    assert_eq!(Ripemd128::IDENTITY, HashIdentity::Is(HashId::Ripemd128));
    assert_eq!(Ripemd256::IDENTITY, HashIdentity::Is(HashId::Ripemd256));
    assert_eq!(Ripemd320::IDENTITY, HashIdentity::Is(HashId::Ripemd320));
}

/// RIPEMD-256 and RIPEMD-320 against a vector from a served source or an oracle: neither exists (OpenSSL, `hashlib` and `cryptography` have
/// neither hash; the digests in the unit tests are as recalled from the designers' page). Open until a source is served.
#[test]
#[ignore = "no served source and no oracle for RIPEMD-256 and RIPEMD-320 (ROADMAP hash.ripemd256_320)"]
fn ripemd256_and_320_against_a_published_vector() {
    unreachable!("an open row");
}

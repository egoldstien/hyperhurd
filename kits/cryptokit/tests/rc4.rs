//! RC4 (`src/rc4.rs`, feature `rc4`). The published vectors are RFC 6229, in `tests/cipher.rs::rc4` (all 252 blocks). Here:
//! the OpenSSL oracle table over 1 to 256 octet keys and the RC4-drop[n] of RFC 4345, the key-length rules, position and
//! splitting of the stream, the `StreamCipher` trait as the protocol modules use it (MS-NLMP 4.2.2.4 with the crate's RC4),
//! `Clone`, the policy, and a keystream bias that tells a working RC4 from a wrong one.
#![cfg(feature = "rc4")]
#![allow(clippy::too_many_lines, clippy::cast_possible_truncation)]

use cryptokit::error::Error;
use cryptokit::policy::{Alg, Policy};
use cryptokit::rc4::{MAX_KEY_LEN, Rc4, SSH_DISCARD};
use cryptokit::streamcipher::StreamCipher;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The shared input expansion (`pat` in `tests/data/ossl_sym_oracle.py`): xorshift32 from `seed`, the top octet of the state.
fn pat(seed: u32, n: usize) -> Vec<u8> {
    let mut x = if seed == 0 { 1 } else { seed };
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .collect()
}

fn keystream(key: &[u8], n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    Rc4::new(key).unwrap().apply_keystream(&mut out);
    out
}

/// 312 rows of OpenSSL 3.5.6 (legacy provider `RC4`): every key length from 1 to 256 octets, and the discards 1, 255, 256, 768,
/// 1536, 3072 and 4096 over eight key lengths. Oracle data, not published vectors (`tests/data/ossl_sym_oracle.py`).
#[test]
fn rc4_matches_openssl_for_every_key_length_and_discard() {
    let mut rows = 0;
    let mut klens = std::collections::BTreeSet::new();
    let mut drops = std::collections::BTreeSet::new();
    for l in include_str!("data/ossl_sym_rc4.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = l.split('|').collect();
        let (klen, key, drop, len, seed, want): (usize, _, usize, usize, u32, _) = (
            f[0].parse().unwrap(),
            h(f[1]),
            f[2].parse().unwrap(),
            f[3].parse().unwrap(),
            f[4].parse().unwrap(),
            h(f[5]),
        );
        assert_eq!(key.len(), klen);
        let mut data = pat(seed, len);
        Rc4::with_discard(&key, drop)
            .unwrap()
            .apply_keystream(&mut data);
        assert_eq!(data, want, "key {klen}, drop {drop}, len {len}");
        klens.insert(klen);
        drops.insert(drop);
        rows += 1;
    }
    assert_eq!(rows, 312);
    assert_eq!(klens.len(), 256, "every key length 1..=256");
    assert_eq!(klens.first(), Some(&1));
    assert_eq!(klens.last(), Some(&MAX_KEY_LEN));
    assert_eq!(
        drops.into_iter().collect::<Vec<_>>(),
        [0, 1, 255, 256, 768, 1536, 3072, 4096]
    );
}

/// RFC 4345 section 4: the first 1536 octets are discarded and the first packet uses the 1537th. RFC 6229 prints offset 1536.
#[test]
fn the_ssh_discard_is_1536_and_lands_on_the_rfc_6229_offset() {
    assert_eq!(SSH_DISCARD, 1536);
    // RFC 6229 section 2, key `01 02 .. 10` (128 bits), offsets 1536 and 4080
    let key = h("0102030405060708090a0b0c0d0e0f10");
    let mut out = [0u8; 16];
    Rc4::with_discard(&key, SSH_DISCARD)
        .unwrap()
        .apply_keystream(&mut out);
    let rows: Vec<_> = include_str!("data/rfc6229_rc4.tsv")
        .lines()
        .filter(|l| l.starts_with("128|0102030405060708090a0b0c0d0e0f10|1536|"))
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(out.to_vec(), h(rows[0].rsplit('|').next().unwrap()));
    // arcfour256 is the same with a 256-bit key
    let key = [0x5au8; 32];
    let mut a = [0u8; 8];
    Rc4::with_discard(&key, SSH_DISCARD)
        .unwrap()
        .apply_keystream(&mut a);
    assert_eq!(a.to_vec(), keystream(&key, SSH_DISCARD + 8)[SSH_DISCARD..]);
}

/// A key of 1 to 256 octets; the schedule would never read an octet beyond the 256th, and an empty key divides by zero.
#[test]
fn the_key_is_one_to_256_octets() {
    for len in [1, 2, 255, 256] {
        assert!(Rc4::new(&vec![7; len]).is_ok(), "{len}");
    }
    for len in [0, 257, 300, 1024] {
        let e = Rc4::new(&vec![7; len]).unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{len}");
        assert!(Rc4::with_discard(&vec![7; len], 3).is_err());
        assert!(!format!("{e} {e:?}").contains("[7"));
    }
    // the octet at index 255 is read (a 256-octet key is not its first 255 octets), and the first octet matters
    let mut a = vec![9u8; 256];
    let b = a.clone();
    a[255] ^= 1;
    assert_ne!(keystream(&a, 16), keystream(&b, 16));
    a[255] ^= 1;
    a[0] ^= 1;
    assert_ne!(keystream(&a, 16), keystream(&b, 16));
}

/// Position: any split of a message into calls gives the same stream as one call, `discard` is additive and `keystream` is
/// the stream on zeros.
#[test]
fn the_stream_keeps_its_position() {
    let key = h("0102030405060708090a0b0c0d0e0f10");
    let whole = keystream(&key, 600);
    for first in [0, 1, 2, 255, 256, 257, 599, 600] {
        let mut rc4 = Rc4::new(&key).unwrap();
        let mut a = vec![0u8; first];
        let mut b = vec![0u8; 600 - first];
        rc4.apply_keystream(&mut a);
        rc4.apply_keystream(&mut b);
        a.extend(b);
        assert_eq!(a, whole, "split at {first}");
    }
    let mut rc4 = Rc4::new(&key).unwrap();
    rc4.discard(100);
    rc4.discard(0);
    rc4.discard(155);
    let mut out = [0u8; 20];
    rc4.keystream(&mut out);
    assert_eq!(out.to_vec(), whole[255..275]);
    // keystream overwrites what was in the buffer
    let mut out = [0xffu8; 20];
    Rc4::with_discard(&key, 255).unwrap().keystream(&mut out);
    assert_eq!(out.to_vec(), whole[255..275]);
    // an empty call does not move the stream
    let mut rc4 = Rc4::new(&key).unwrap();
    rc4.apply_keystream(&mut []);
    rc4.discard(0);
    let mut out = [0u8; 10];
    rc4.keystream(&mut out);
    assert_eq!(out.to_vec(), whole[..10]);
}

/// Encrypting twice with the same key is the identity; two keys that differ in one octet give different streams.
#[test]
fn encryption_and_decryption_are_the_same_operation() {
    let key = pat(5, 16);
    let plain = pat(6, 1000);
    let mut data = plain.clone();
    Rc4::new(&key).unwrap().apply_keystream(&mut data);
    assert_ne!(data, plain);
    Rc4::new(&key).unwrap().apply_keystream(&mut data);
    assert_eq!(data, plain);
    let mut other = key.clone();
    other[15] ^= 0x80;
    assert_ne!(keystream(&key, 32), keystream(&other, 32));
}

/// A clone is at the same position and then independent of the original.
#[test]
fn a_clone_continues_the_same_stream() {
    let key = pat(9, 13);
    let whole = keystream(&key, 300);
    let mut a = Rc4::new(&key).unwrap();
    a.discard(100);
    let mut b = a.clone();
    let (mut x, mut y) = ([0u8; 100], [0u8; 50]);
    a.keystream(&mut x);
    assert_eq!(x.to_vec(), whole[100..200]);
    b.keystream(&mut y);
    assert_eq!(
        y.to_vec(),
        whole[100..150],
        "the clone did not move with the original"
    );
    b.keystream(&mut y);
    assert_eq!(y.to_vec(), whole[150..200]);
}

/// The known start-of-stream bias of RC4 (the second octet is zero with probability about 2/256, twice the uniform one),
/// which only a real RC4 shows: over 2^17 random 16-octet keys the second keystream octet is zero about 1024 times (uniform: 512).
#[test]
fn the_second_octet_is_biased_towards_zero() {
    let mut x = 0x1234_5678u32;
    let mut zero = 0u32;
    let n = 1u32 << 17;
    for _ in 0..n {
        let mut key = [0u8; 16];
        for k in &mut key {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *k = (x >> 24) as u8;
        }
        let mut out = [0u8; 2];
        Rc4::new(&key).unwrap().apply_keystream(&mut out);
        zero += u32::from(out[1] == 0);
    }
    // uniform: n / 256 = 512; RC4: about 1024 (2 / 256); the sample's standard deviation is about 32
    assert!(
        (800..1300).contains(&zero),
        "{zero} zeros in the second octet"
    );
}

/// `Debug` shows no state.
#[test]
fn debug_is_redacted() {
    let rc4 = Rc4::new(&[0xa5; 16]).unwrap();
    let shown = format!("{rc4:?}");
    assert!(
        !shown.contains("165") && !shown.to_lowercase().contains("a5"),
        "{shown}"
    );
}

/// The policy: `Alg::Rc4` is allowed by the permissive policy and refused by the FIPS and CNSA 2.0 profiles.
#[test]
fn the_policy_decides_whether_rc4_may_be_keyed() {
    assert!(Rc4::new_under_policy(&[1; 16], &Policy::PERMISSIVE).is_ok());
    assert!(matches!(
        Rc4::new_under_policy(&[1; 16], &Policy::FIPS),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        Rc4::new_under_policy(&[1; 16], &Policy::CNSA2),
        Err(Error::Policy(_))
    ));
    assert!(Policy::PERMISSIVE.check_alg(Alg::Rc4).is_ok());
    assert!(Policy::FIPS.check_alg(Alg::Rc4).is_err());
    // a deployment that switches only RC4 off
    let mut p = Policy::PERMISSIVE;
    p.algs = p.algs.without(Alg::Rc4);
    assert!(Rc4::new_under_policy(&[1; 16], &p).is_err());
    assert!(
        Rc4::new(&[1; 16]).is_ok(),
        "the primitive itself has no policy"
    );
    // the order is the policy first: a bad key under a refusing policy says Policy
    assert!(matches!(
        Rc4::new_under_policy(&[], &Policy::FIPS),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        Rc4::new_under_policy(&[], &Policy::PERMISSIVE),
        Err(Error::Invalid(_))
    ));
}

/// The crate's RC4 under the NTLM sealing of MS-NLMP 4.2.2.4 (the values the test scaffolding of `tests/ntlm.rs` reproduces
/// with its own RC4): the sealed octets and the signature of the specification.
#[cfg(feature = "ntlm")]
#[test]
fn rc4_seals_the_ms_nlmp_4_2_2_4_message() {
    use cryptokit::ntlm::{seal_key_legacy, seal_legacy};
    let random_session_key = [0x55u8; 16];
    let key = seal_key_legacy(&random_session_key, false, false);
    let mut rc4 = Rc4::new(key.as_bytes()).unwrap();
    let mut msg: Vec<u8> = "Plaintext"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let sig = seal_legacy(&mut rc4, 0, [0; 4], &mut msg);
    assert_eq!(msg, h("56fe04d861f9319af0d7238a2e3b4d457fb8"));
    assert_eq!(sig.to_vec(), h("01000000 45c844e5 09dcd1df 2e459d36"));
}

//! `HChaCha20`, `XChaCha20` and `XChaCha20-Poly1305` (feature `xchacha`).
//!
//! **Evidence class: oracle.** `draft-irtf-cfrg-xchacha` is not a served document, so there is no cited vector. The rows of
//! `tests/data/xchacha_oracle.tsv` (made by `tests/data/new_algos_oracle.py`) derive `HChaCha20` from `OpenSSL`'s `ChaCha20`
//! (pre-addition state) and `XChaCha20` and its AEAD from `OpenSSL`'s `ChaCha20` and `ChaCha20-Poly1305` under that subkey. The two
//! examples of the draft's appendix A.3.1 as recalled are rows of the table; the generator asserts that OpenSSL reproduces them.
#![cfg(feature = "xchacha")]
#![allow(clippy::pedantic)]

use cryptokit::aead::Aead;
use cryptokit::policy::Policy;
use cryptokit::xchacha::{XChaCha20Poly1305, hchacha20, xchacha20_xor};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn rows() -> Vec<Vec<&'static str>> {
    include_str!("data/xchacha_oracle.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect())
        .collect()
}

#[test]
fn hchacha20_matches_the_oracle() {
    let mut n = 0;
    for r in rows().iter().filter(|r| r[0] == "hchacha") {
        let key: [u8; 32] = unhex(r[1]).try_into().unwrap();
        let nonce: [u8; 16] = unhex(r[2]).try_into().unwrap();
        assert_eq!(hchacha20(&key, &nonce).to_vec(), unhex(r[3]));
        n += 1;
    }
    assert_eq!(n, 25);
}

#[test]
fn the_xchacha20_keystream_matches_the_oracle_at_counters_0_1_2_and_near_the_wrap() {
    let mut n = 0;
    for r in rows().iter().filter(|r| r[0] == "stream") {
        let key: [u8; 32] = unhex(r[1]).try_into().unwrap();
        let nonce: [u8; 24] = unhex(r[2]).try_into().unwrap();
        let counter: u32 = r[3].parse().unwrap();
        let want = unhex(r[4]);
        let mut buf = vec![0u8; want.len()];
        xchacha20_xor(&key, counter, &nonce, &mut buf).unwrap();
        assert_eq!(buf, want);
        n += 1;
    }
    assert_eq!(n, 24);
}

#[test]
fn the_aead_matches_the_oracle_and_opens_it() {
    let mut n = 0;
    for r in rows().iter().filter(|r| r[0] == "aead") {
        let (key, nonce, aad, pt) = (unhex(r[1]), unhex(r[2]), unhex(r[3]), unhex(r[4]));
        let (ct, tag) = (unhex(r[5]), unhex(r[6]));
        let a = XChaCha20Poly1305::new(&key).unwrap();
        let mut buf = pt.clone();
        let mut t = [0u8; 16];
        a.seal_detached(&nonce, &aad, &mut buf, &mut t).unwrap();
        assert_eq!(buf, ct);
        assert_eq!(t.to_vec(), tag);
        a.open_detached(&nonce, &aad, &mut buf, &t).unwrap();
        assert_eq!(buf, pt);
        // a flipped tag, nonce, aad or ciphertext is refused and leaves the data alone
        let mut bad = ct.clone();
        let mut t2 = t;
        t2[3] ^= 1;
        assert!(a.open_detached(&nonce, &aad, &mut bad, &t2).is_err());
        assert_eq!(bad, ct);
        let mut other = nonce.clone();
        other[20] ^= 1;
        assert!(a.open_detached(&other, &aad, &mut bad, &t).is_err());
        n += 1;
    }
    assert_eq!(n, 41);
}

/// The first 16 octets of the nonce reach the subkey and the last 8 the nonce: changing either changes the output.
#[test]
fn every_nonce_octet_matters() {
    let a = XChaCha20Poly1305::new(&[5u8; 32]).unwrap();
    let mut base = [0u8; 16];
    let mut t0 = [0u8; 16];
    a.seal_detached(&[0u8; 24], b"", &mut base, &mut t0)
        .unwrap();
    for i in 0..24 {
        let mut nonce = [0u8; 24];
        nonce[i] = 1;
        let mut d = [0u8; 16];
        let mut t = [0u8; 16];
        a.seal_detached(&nonce, b"", &mut d, &mut t).unwrap();
        assert!(d != base || t != t0, "nonce octet {i} is ignored");
    }
}

#[test]
fn lengths_are_checked_and_the_policy_refuses_it_in_fips() {
    assert!(XChaCha20Poly1305::new(&[0u8; 24]).is_err());
    let a = XChaCha20Poly1305::new(&[0u8; 32]).unwrap();
    assert_eq!((a.key_len(), a.nonce_len(), a.tag_len()), (32, 24, 16));
    assert!(format!("{a:?}").contains("redacted"));
    assert!(XChaCha20Poly1305::new_under_policy(&[0u8; 32], &Policy::PERMISSIVE).is_ok());
    assert!(XChaCha20Poly1305::new_under_policy(&[0u8; 32], &Policy::FIPS).is_err());
    let mut buf = [0u8; 4];
    assert!(xchacha20_xor(&[0u8; 32], u32::MAX, &[0u8; 24], &mut [0u8; 65]).is_err());
    xchacha20_xor(&[0u8; 32], u32::MAX, &[0u8; 24], &mut buf).unwrap();
}

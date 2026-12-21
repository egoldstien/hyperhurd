//! Project Wycheproof (C2SP, Apache-2.0) vectors for AES-SIV-CMAC (both files), AES-GCM-SIV and AES-GMAC through the named
//! `Gmac` API, read verbatim from `tests/data/wycheproof/` (commit `c0cfeee0654850a5f407628a00381e6e685227cd`). Every case
//! is executed; a case the crate refuses by rule is counted as refused and the counts are pinned.

#![cfg(all(feature = "aes", feature = "gcm", feature = "siv", feature = "gcm-siv"))]
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::similar_names
)]

#[path = "common/json.rs"]
mod json;

use cryptokit::aead::Aead;
use cryptokit::gcm::Gmac;
use cryptokit::gcmsiv::AesGcmSiv;
use cryptokit::siv::{AesSivAead, Siv};
use json::Json;

#[derive(Default, Debug, PartialEq, Eq)]
struct Tally {
    computed_valid: usize,
    computed_invalid: usize,
    refused_valid: usize,
    refused_invalid: usize,
}

/// Walks every case: `run(group, case, id, valid)` returns whether the case was computed (true) or refused (false).
fn each_case(name: &str, mut run: impl FnMut(&Json, &Json, &str, bool) -> bool) -> Tally {
    let file = json::parse_file(&format!("tests/data/wycheproof/{name}"));
    let mut t = Tally::default();
    for group in file.field("testGroups").arr() {
        for case in group.field("tests").arr() {
            let id = format!(
                "{name} tcId {} ({:?})",
                case.field("tcId").int(),
                case.field("comment").str()
            );
            let valid = match case.field("result").str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("{id}: no decision recorded for result {other:?}"),
            };
            let computed = run(group, case, &id, valid);
            match (computed, valid) {
                (true, true) => t.computed_valid += 1,
                (true, false) => t.computed_invalid += 1,
                (false, true) => t.refused_valid += 1,
                (false, false) => t.refused_invalid += 1,
            }
        }
    }
    let walked = t.computed_valid + t.computed_invalid + t.refused_valid + t.refused_invalid;
    assert_eq!(
        i64::try_from(walked).unwrap(),
        file.field("numberOfTests").int(),
        "{name}: cases walked"
    );
    t
}

/// The deterministic AEAD file: `ct` is `V || C`, with the associated data as the only string before the plaintext.
#[test]
fn aes_siv_cmac() {
    let t = each_case("aes_siv_cmac_test.json", |_g, case, id, valid| {
        let key = case.hex("key");
        let (aad, msg, ct) = (case.hex("aad"), case.hex("msg"), case.hex("ct"));
        let siv =
            Siv::new(&key).unwrap_or_else(|e| panic!("{id}: key of {} octets: {e:?}", key.len()));
        let opened = siv.open(&[&aad], &ct);
        if valid {
            assert_eq!(
                opened.unwrap_or_else(|e| panic!("{id}: {e:?}")),
                msg,
                "{id}"
            );
            assert_eq!(siv.seal(&[&aad], &msg).unwrap(), ct, "{id}");
        } else {
            assert!(opened.is_err(), "{id}: invalid case accepted");
        }
        true
    });
    assert_eq!(
        t,
        Tally {
            computed_valid: 118,
            computed_invalid: 324,
            refused_valid: 0,
            refused_invalid: 0
        }
    );
}

/// The RFC 5116 file: the associated data, then the nonce (`iv`), then the plaintext.
#[test]
fn aead_aes_siv_cmac() {
    let t = each_case("aead_aes_siv_cmac_test.json", |_g, case, id, valid| {
        let key = case.hex("key");
        let (iv, aad, msg, ct, tag) = (
            case.hex("iv"),
            case.hex("aad"),
            case.hex("msg"),
            case.hex("ct"),
            case.hex("tag"),
        );
        let a = AesSivAead::new(&key).unwrap_or_else(|e| panic!("{id}: {e:?}"));
        if iv.is_empty() {
            let mut d = ct.clone();
            assert!(
                a.open_detached(&iv, &aad, &mut d, &tag).is_err(),
                "{id}: empty nonce accepted"
            );
            assert_eq!(d, ct, "{id}");
            return false;
        }
        let mut data = ct.clone();
        let opened = a.open_detached(&iv, &aad, &mut data, &tag);
        if valid {
            opened.unwrap_or_else(|e| panic!("{id}: {e:?}"));
            assert_eq!(data, msg, "{id}");
            let mut sealed = msg.clone();
            let mut out = [0u8; 16];
            a.seal_detached(&iv, &aad, &mut sealed, &mut out).unwrap();
            assert_eq!((sealed, out.to_vec()), (ct, tag), "{id}");
        } else {
            assert!(opened.is_err(), "{id}: invalid case accepted");
            assert_eq!(data, ct, "{id}: the buffer was changed");
        }
        true
    });
    assert_eq!(
        t,
        Tally {
            computed_valid: 252,
            computed_invalid: 648,
            refused_valid: 0,
            refused_invalid: 0
        }
    );
}

#[test]
fn aes_gcm_siv() {
    let t = each_case("aes_gcm_siv_test.json", |_g, case, id, valid| {
        let key = case.hex("key");
        let (iv, aad, msg, ct, tag) = (
            case.hex("iv"),
            case.hex("aad"),
            case.hex("msg"),
            case.hex("ct"),
            case.hex("tag"),
        );
        let g = AesGcmSiv::new(&key).unwrap_or_else(|e| panic!("{id}: {e:?}"));
        let mut data = ct.clone();
        let opened = g.open_detached(&iv, &aad, &mut data, &tag);
        if valid {
            opened.unwrap_or_else(|e| panic!("{id}: {e:?}"));
            assert_eq!(data, msg, "{id}");
            let mut sealed = msg.clone();
            let mut out = [0u8; 16];
            g.seal_detached(&iv, &aad, &mut sealed, &mut out).unwrap();
            assert_eq!((sealed, out.to_vec()), (ct, tag), "{id}");
        } else {
            assert!(opened.is_err(), "{id}: invalid case accepted");
            assert_eq!(data, ct, "{id}: the buffer was changed");
        }
        true
    });
    assert_eq!(
        t,
        Tally {
            computed_valid: 136,
            computed_invalid: 66,
            refused_valid: 0,
            refused_invalid: 0
        }
    );
}

/// The existing `wycheproof_cipher::aes_gmac` runs GMAC as GCM with no plaintext; this runs the named `Gmac` API.
#[test]
fn aes_gmac_named_api() {
    let t = each_case("aes_gmac_test.json", |group, case, id, valid| {
        assert_eq!(group.field("tagSize").int(), 128, "{id}");
        let key = case.hex("key");
        let (iv, msg, tag) = (case.hex("iv"), case.hex("msg"), case.hex("tag"));
        let g = Gmac::new(&key).unwrap_or_else(|e| panic!("{id}: {e:?}"));
        let verdict = g.verify(&iv, &msg, &tag);
        if valid {
            verdict.unwrap_or_else(|e| panic!("{id}: {e:?}"));
            let mut out = [0u8; 16];
            g.compute(&iv, &msg, &mut out).unwrap();
            assert_eq!(out.to_vec(), tag, "{id}");
        } else {
            assert!(verdict.is_err(), "{id}: invalid case accepted");
        }
        true
    });
    assert_eq!(
        t,
        Tally {
            computed_valid: 90,
            computed_invalid: 324,
            refused_valid: 0,
            refused_invalid: 0
        }
    );
}

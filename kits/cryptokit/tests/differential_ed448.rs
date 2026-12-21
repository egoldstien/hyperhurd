//! A differential check of `cryptokit::ed448` against an independent model of RFC 8032 section 5.2, written in Python
//! outside this repository (affine Edwards addition, square roots as `p^((p+1)/4)`, `hashlib` SHAKE256), whose output
//! is `tests/data/ed448_differential.tsv`. The model reproduces the nine vectors of section 7.4 first.
//!
//! `sign` rows: the model's key and signature must be ours exactly. `verify` rows: the model's verdict, under the policy
//! of the module documentation, must be ours, for signatures with one flipped bit, a malleable or out-of-range `S`,
//! non-canonical encodings, points off the curve, keys of small order, and a torsion component in `R` or the key.
#![cfg(feature = "ed448")]

use cryptokit::ed448::{SecretKey, verify_with_context};

#[path = "common/json.rs"]
mod json;

#[test]
fn the_model_and_the_crate_agree() {
    let (mut signed, mut accepted, mut refused) = (0, 0, 0);
    let mut kinds = std::collections::BTreeSet::new();
    for line in include_str!("data/ed448_differential.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let c: Vec<&str> = line.split('\t').collect();
        match c[0] {
            "sign" => {
                let seed: [u8; 57] = json::unhex(c[1]).try_into().unwrap();
                let (context, message) = (json::unhex(c[3]), json::unhex(c[4]));
                let key = SecretKey::from_seed(seed);
                assert_eq!(key.public_key().to_vec(), json::unhex(c[2]), "{line:.80}");
                let signature = key.sign_with_context(&context, &message).unwrap();
                assert_eq!(signature.to_vec(), json::unhex(c[5]), "{line:.80}");
                verify_with_context(&key.public_key(), &context, &message, &signature).unwrap();
                signed += 1;
            }
            "verify" => {
                let public: [u8; 57] = json::unhex(c[2]).try_into().unwrap();
                let signature: [u8; 114] = json::unhex(c[5]).try_into().unwrap();
                let got = verify_with_context(
                    &public,
                    &json::unhex(c[3]),
                    &json::unhex(c[4]),
                    &signature,
                )
                .is_ok();
                assert_eq!(got, c[6] == "01", "{}: {:.60}", c[1], c[2]);
                kinds.insert(
                    c[1].trim_end_matches(|ch: char| ch.is_ascii_digit())
                        .to_owned(),
                );
                if got {
                    accepted += 1;
                } else {
                    refused += 1;
                }
            }
            other => panic!("unknown row {other}"),
        }
    }
    assert_eq!((signed, accepted, refused), (96, 200, 655));
    assert!(kinds.len() > 30, "{} kinds of case: {kinds:?}", kinds.len());
}

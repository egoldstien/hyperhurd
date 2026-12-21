//! Project Wycheproof (`C2SP/wycheproof` `c0cfeee`) HMAC and HKDF files, verbatim under `tests/data/wycheproof/`, every
//! case executed. `tests/data/wycheproof/manifest/base-hash-mac-kdf.tsv` lists what is run and what is not.
//!
//! Neither family has an `acceptable` case. The crate has no truncated-tag operation: a tag shorter than the hash output
//! is judged by comparing the leading octets of `Hmac::mac` with `ct::eq` (the truncation of RFC 2104 section 5, done by
//! the caller), and `Hmac::verify` must refuse it whatever the verdict.

#![cfg(all(feature = "sha1", feature = "sha2", feature = "hmac", feature = "hkdf"))]

#[path = "common/json.rs"]
mod json;

use cryptokit::ct;
use cryptokit::error::Error;
use cryptokit::hash::Hash;
use cryptokit::hkdf;
use cryptokit::hmac::Hmac;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use json::{Json, parse_file};

/// Cases executed, by verdict.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    valid: usize,
    invalid: usize,
    acceptable: usize,
}

const fn tally(valid: usize, invalid: usize) -> Tally {
    Tally {
        valid,
        invalid,
        acceptable: 0,
    }
}

/// Runs `case` on every test of the file and counts what ran; the count must also be the file's own total.
/// `case` is given the group, the test and whether the verdict is `valid`.
fn each_case(name: &str, algorithm: &str, mut case: impl FnMut(&Json, &Json, bool, &str)) -> Tally {
    let file = parse_file(&format!("tests/data/wycheproof/{name}.json"));
    assert_eq!(file.field("algorithm").str(), algorithm, "{name}");
    let mut done = Tally::default();
    for group in file.field("testGroups").arr() {
        for test in group.field("tests").arr() {
            let id = format!(
                "{name} tcId {} {:?} {:?}",
                test.field("tcId").int(),
                test.field("flags"),
                test.field("comment").str()
            );
            match test.field("result").str() {
                "valid" => {
                    case(group, test, true, &id);
                    done.valid += 1;
                }
                "invalid" => {
                    case(group, test, false, &id);
                    done.invalid += 1;
                }
                other => panic!("{id}: no decision for the verdict {other}"),
            }
        }
    }
    let total = usize::try_from(file.field("numberOfTests").int()).unwrap();
    assert_eq!(
        done.valid + done.invalid + done.acceptable,
        total,
        "{name}: cases executed"
    );
    done
}

fn bits(group: &Json, key: &str) -> usize {
    usize::try_from(group.field(key).int()).unwrap() / 8
}

fn hmac_file<H: Hash>(name: &str, algorithm: &str, want: Tally) {
    let done = each_case(name, algorithm, |group, test, valid, id| {
        let (key, msg, tag) = (test.hex("key"), test.hex("msg"), test.hex("tag"));
        let tag_len = bits(group, "tagSize");
        assert_eq!(key.len(), bits(group, "keySize"), "{id}");
        assert_eq!(tag.len(), tag_len, "{id}");
        let full = Hmac::<H>::mac(&key, &msg);
        assert_eq!(ct::eq(&full.as_bytes()[..tag_len], &tag), valid, "{id}");
        let mut streamed = Hmac::<H>::new(&key);
        streamed.update(&msg);
        assert_eq!(
            streamed.verify(&tag),
            valid && tag_len == H::OUTPUT_LEN,
            "{id}: verify"
        );
    });
    assert_eq!(done, want, "{name}");
}

#[test]
fn hmac() {
    hmac_file::<Sha1>("hmac_sha1_test", "HMACSHA1", tally(66, 104));
    hmac_file::<Sha224>("hmac_sha224_test", "HMACSHA224", tally(66, 106));
    hmac_file::<Sha256>("hmac_sha256_test", "HMACSHA256", tally(66, 108));
    hmac_file::<Sha384>("hmac_sha384_test", "HMACSHA384", tally(66, 108));
    hmac_file::<Sha512>("hmac_sha512_test", "HMACSHA512", tally(66, 108));
    hmac_file::<Sha512_224>("hmac_sha512_224_test", "HMACSHA512/224", tally(66, 107));
    hmac_file::<Sha512_256>("hmac_sha512_256_test", "HMACSHA512/256", tally(66, 109));
}

/// The only invalid cases ask for more than 255 hash lengths (`SizeTooLarge`): `expand` must refuse them.
fn hkdf_file<H: Hash>(name: &str, algorithm: &str, want: Tally) {
    let done = each_case(name, algorithm, |group, test, valid, id| {
        let (ikm, salt, info, okm) = (
            test.hex("ikm"),
            test.hex("salt"),
            test.hex("info"),
            test.hex("okm"),
        );
        assert_eq!(ikm.len(), bits(group, "keySize"), "{id}");
        let size = usize::try_from(test.field("size").int()).unwrap();
        let prk = hkdf::extract::<H>(&salt, &ikm);
        let mut out = vec![0u8; size];
        let got = hkdf::expand::<H>(prk.as_bytes(), &info, &mut out);
        if valid {
            assert_eq!(got, Ok(()), "{id}");
            assert_eq!(out, okm, "{id}");
        } else {
            assert!(size > 255 * H::OUTPUT_LEN, "{id}: not a size case");
            assert!(matches!(got, Err(Error::TooLong(_))), "{id}: {got:?}");
        }
    });
    assert_eq!(done, want, "{name}");
}

#[test]
fn hkdf() {
    hkdf_file::<Sha1>("hkdf_sha1_test", "HKDF-SHA-1", tally(84, 3));
    hkdf_file::<Sha256>("hkdf_sha256_test", "HKDF-SHA-256", tally(83, 3));
    hkdf_file::<Sha384>("hkdf_sha384_test", "HKDF-SHA-384", tally(80, 3));
    hkdf_file::<Sha512>("hkdf_sha512_test", "HKDF-SHA-512", tally(80, 3));
}

//! Project Wycheproof (`C2SP/wycheproof` `c0cfeee`) PBKDF2, HMAC-SHA-3 and KMAC files, verbatim under
//! `tests/data/wycheproof/`, every case executed. `tests/data/wycheproof/manifest/base-hash-mac-kdf.tsv` lists them.
//!
//! The PBKDF2 and HMAC files have no `acceptable` and no `invalid` case but the modified tags of the MAC files; the KMAC
//! files are the "no customization" ones (the customization string `S` is empty, the name `"KMAC"` is not), a tag of
//! `tagSize` bits, which the crate gives as `L = tagSize` (KMAC's output depends on `L`).

#![cfg(all(
    feature = "pbkdf2",
    feature = "hmac",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "cshake"
))]

#[path = "common/json.rs"]
mod json;

use cryptokit::cshake::{Kmac128, Kmac256};
use cryptokit::ct;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::pbkdf2::pbkdf2;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512};
use cryptokit::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use json::{Json, parse_file};

/// `(valid, invalid)` executed.
type Tally = (usize, usize);

fn each_case(name: &str, algorithm: &str, mut case: impl FnMut(&Json, &Json, bool, &str)) -> Tally {
    let file = parse_file(&format!("tests/data/wycheproof/{name}.json"));
    assert_eq!(file.field("algorithm").str(), algorithm, "{name}");
    let (mut valid, mut invalid) = (0, 0);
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
                    valid += 1;
                }
                "invalid" => {
                    case(group, test, false, &id);
                    invalid += 1;
                }
                other => panic!("{id}: no decision for the verdict {other}"),
            }
        }
    }
    let total = usize::try_from(file.field("numberOfTests").int()).unwrap();
    assert_eq!(valid + invalid, total, "{name}: cases executed");
    (valid, invalid)
}

fn pbkdf2_file<H: Hash>(name: &str, algorithm: &str, want: Tally) {
    let done = each_case(name, algorithm, |_, test, valid, id| {
        assert!(valid, "{id}: PBKDF2 files have only valid cases");
        let (password, salt, dk) = (test.hex("password"), test.hex("salt"), test.hex("dk"));
        let iterations = u64::try_from(test.field("iterationCount").int()).unwrap();
        assert_eq!(
            dk.len(),
            usize::try_from(test.field("dkLen").int()).unwrap(),
            "{id}"
        );
        let mut out = vec![0u8; dk.len()];
        pbkdf2::<H>(&password, &salt, iterations, &mut out).unwrap();
        assert_eq!(out, dk, "{id}");
    });
    assert_eq!(done, want, "{name}");
}

#[test]
fn pbkdf2_hmacsha1_pbkdf2_hmacsha224_pbkdf2_hmacsha256_pbkdf2_hmacsha384_pbkdf2_hmacsha512() {
    pbkdf2_file::<Sha1>("pbkdf2_hmacsha1_test", "PBKDF2-HMACSHA1", (64, 0));
    pbkdf2_file::<Sha224>("pbkdf2_hmacsha224_test", "PBKDF2-HMACSHA224", (58, 0));
    pbkdf2_file::<Sha256>("pbkdf2_hmacsha256_test", "PBKDF2-HMACSHA256", (60, 0));
    pbkdf2_file::<Sha384>("pbkdf2_hmacsha384_test", "PBKDF2-HMACSHA384", (58, 0));
    pbkdf2_file::<Sha512>("pbkdf2_hmacsha512_test", "PBKDF2-HMACSHA512", (58, 0));
}

/// The same tests as `wycheproof_hmac_hkdf.rs::hmac_file`, over the SHA-3 types now that they implement `Hash`.
fn hmac_file<H: Hash>(name: &str, algorithm: &str, want: Tally) {
    let done = each_case(name, algorithm, |group, test, valid, id| {
        let (key, msg, tag) = (test.hex("key"), test.hex("msg"), test.hex("tag"));
        let tag_len = usize::try_from(group.field("tagSize").int()).unwrap() / 8;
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
fn hmac_sha3_224_hmac_sha3_256_hmac_sha3_384_hmac_sha3_512() {
    hmac_file::<Sha3_224>("hmac_sha3_224_test", "HMACSHA3-224", (66, 106));
    hmac_file::<Sha3_256>("hmac_sha3_256_test", "HMACSHA3-256", (66, 108));
    hmac_file::<Sha3_384>("hmac_sha3_384_test", "HMACSHA3-384", (66, 108));
    hmac_file::<Sha3_512>("hmac_sha3_512_test", "HMACSHA3-512", (66, 108));
}

macro_rules! kmac_file {
    ($name:literal, $algorithm:literal, $ty:ident, $want:expr) => {{
        let done = each_case($name, $algorithm, |group, test, valid, id| {
            let (key, msg, tag) = (test.hex("key"), test.hex("msg"), test.hex("tag"));
            let tag_len = usize::try_from(group.field("tagSize").int()).unwrap() / 8;
            assert_eq!(tag.len(), tag_len, "{id}");
            let mut mac = $ty::new(&key, b"");
            mac.update(&msg);
            let mut out = vec![0u8; tag_len];
            mac.clone().finalize_into(&mut out);
            assert_eq!(out == tag, valid, "{id}");
            assert_eq!(mac.verify(&tag), valid, "{id}: verify");
        });
        assert_eq!(done, $want, $name);
    }};
}

#[test]
fn kmac128_no_customization_kmac256_no_customization() {
    kmac_file!(
        "kmac128_no_customization_test",
        "KMAC128",
        Kmac128,
        (66, 108)
    );
    kmac_file!(
        "kmac256_no_customization_test",
        "KMAC256",
        Kmac256,
        (99, 162)
    );
}

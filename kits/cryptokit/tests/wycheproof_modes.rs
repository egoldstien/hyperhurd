//! Project Wycheproof (C2SP, Apache-2.0) vectors for the modes built over `BlockCipher`: AES-CCM, AES-CMAC, AES key wrap
//! and key wrap with padding, read verbatim from `tests/data/wycheproof/` (commit
//! `c0cfeee0654850a5f407628a00381e6e685227cd`). Every case of every file is executed. A case that asks for something the
//! modes do not define (a CCM nonce of 6 or 14 octets, a tag of 2 or 5 octets, a CMAC key of 5 octets, a key of 8 octets
//! to wrap) must be refused, and each test pins how many cases were computed and how many refused, by verdict. The
//! decisions are in `docs/notes/cipher.md`.

#![cfg(feature = "ccm")]
#![cfg(feature = "cmac")]
#![cfg(feature = "kw")]

#[path = "common/json.rs"]
mod json;

use cryptokit::Error;
use cryptokit::aes::Aes;
use cryptokit::ccm::Ccm;
use cryptokit::cmac::Cmac;
use cryptokit::keywrap;
use json::Json;

/// Cases by verdict, and what was done with them.
#[derive(Default, Debug, PartialEq, Eq)]
struct Tally {
    computed_valid: usize,
    computed_invalid: usize,
    refused_valid: usize,
    refused_invalid: usize,
    acceptable_refused: usize,
}

#[derive(Clone, Copy)]
enum Outcome {
    Computed,
    Refused,
}

/// Walks every case of `name`; `run` is given the group, the case, its identification and the verdict
/// (`valid`, `invalid` or `acceptable`). Panics unless the number walked is `numberOfTests`.
fn each_case(name: &str, mut run: impl FnMut(&Json, &Json, &str, &str) -> Outcome) -> Tally {
    let file = json::parse_file(&format!("tests/data/wycheproof/{name}"));
    let mut tally = Tally::default();
    let mut walked = 0usize;
    for group in file.field("testGroups").arr() {
        for case in group.field("tests").arr() {
            let id = format!(
                "{name} tcId {} {:?} ({:?})",
                case.field("tcId").int(),
                case.field("flags"),
                case.field("comment").str()
            );
            let verdict = case.field("result").str();
            let outcome = run(group, case, &id, verdict);
            walked += 1;
            match (outcome, verdict) {
                (Outcome::Computed, "valid") => tally.computed_valid += 1,
                (Outcome::Computed, "invalid") => tally.computed_invalid += 1,
                (Outcome::Refused, "valid") => tally.refused_valid += 1,
                (Outcome::Refused, "invalid") => tally.refused_invalid += 1,
                (Outcome::Refused, "acceptable") => tally.acceptable_refused += 1,
                (_, other) => panic!("{id}: verdict {other:?} not handled"),
            }
        }
    }
    assert_eq!(
        i64::try_from(walked).unwrap(),
        file.field("numberOfTests").int(),
        "{name}: cases walked"
    );
    tally
}

fn bits(group: &Json, key: &str) -> usize {
    usize::try_from(group.field(key).int()).unwrap()
}

/// CCM. A nonce of 7 to 13 octets and a tag of 4, 6, ..., 16 are the parameters of SP 800-38C appendix A.1 and RFC 3610
/// section 2.1; anything else must be refused by seal and open alike, and neither may touch the buffer.
#[test]
fn aes_ccm() {
    let tally = each_case("aes_ccm_test.json", |group, case, id, verdict| {
        let key = case.hex("key");
        assert_eq!(key.len() * 8, bits(group, "keySize"), "{id}");
        let ccm = Ccm::from_aes_key(&key).unwrap();
        let (nonce, aad, msg, ct, tag) = (
            case.hex("iv"),
            case.hex("aad"),
            case.hex("msg"),
            case.hex("ct"),
            case.hex("tag"),
        );
        assert_eq!(nonce.len() * 8, bits(group, "ivSize"), "{id}");
        assert_eq!(tag.len() * 8, bits(group, "tagSize"), "{id}");
        let supported =
            (7..=13).contains(&nonce.len()) && (4..=16).contains(&tag.len()) && tag.len() % 2 == 0;
        if !supported {
            assert_eq!(
                verdict, "invalid",
                "{id}: a parameter CCM does not define is not valid"
            );
            let mut data = ct.clone();
            assert!(
                matches!(
                    ccm.open_detached(&nonce, &aad, &mut data, &tag),
                    Err(Error::Invalid(_))
                ),
                "{id}: open accepted nonce {} tag {}",
                nonce.len(),
                tag.len()
            );
            assert_eq!(data, ct, "{id}: refused open modified the buffer");
            let mut data = msg.clone();
            let mut out = vec![0u8; tag.len()];
            assert!(
                matches!(
                    ccm.seal_detached(&nonce, &aad, &mut data, &mut out),
                    Err(Error::Invalid(_))
                ),
                "{id}: seal accepted nonce {} tag {}",
                nonce.len(),
                tag.len()
            );
            assert_eq!(data, msg, "{id}: refused seal modified the buffer");
            return Outcome::Refused;
        }
        let mut data = ct.clone();
        let opened = ccm.open_detached(&nonce, &aad, &mut data, &tag);
        match verdict {
            "valid" => {
                opened.unwrap_or_else(|e| panic!("{id}: valid case refused: {e:?}"));
                assert_eq!(data, msg, "{id}: wrong plaintext");
                let mut sealed = msg.clone();
                let mut out = vec![0u8; tag.len()];
                ccm.seal_detached(&nonce, &aad, &mut sealed, &mut out)
                    .unwrap_or_else(|e| panic!("{id}: seal refused: {e:?}"));
                assert_eq!(sealed, ct, "{id}: wrong ciphertext");
                assert_eq!(out, tag, "{id}: wrong tag");
            }
            "invalid" => {
                assert!(opened.is_err(), "{id}: invalid case accepted");
                assert_eq!(data, ct, "{id}: failed open released or changed data");
            }
            other => panic!("{id}: verdict {other:?}"),
        }
        Outcome::Computed
    });
    assert_eq!(tally, EXPECT_CCM, "{tally:?}");
}

const EXPECT_CCM: Tally = Tally {
    computed_valid: 405,
    computed_invalid: 81,
    refused_valid: 0,
    refused_invalid: 66,
    acceptable_refused: 0,
};

/// CMAC. The five key sizes that are not 128, 192 or 256 bits are refused by `Aes::new`; the others compute.
#[test]
fn aes_cmac() {
    let tally = each_case("aes_cmac_test.json", |group, case, id, verdict| {
        let key = case.hex("key");
        assert_eq!(key.len() * 8, bits(group, "keySize"), "{id}");
        let (msg, tag) = (case.hex("msg"), case.hex("tag"));
        let Ok(aes) = Aes::new(&key) else {
            assert_eq!(verdict, "invalid", "{id}");
            assert!(
                case.field("flags")
                    .arr()
                    .iter()
                    .any(|f| f.str() == "InvalidKeySize"),
                "{id}"
            );
            return Outcome::Refused;
        };
        let cmac = Cmac::new(&aes).unwrap();
        let verified = cmac.verify(&msg, &tag);
        match verdict {
            "valid" => {
                verified.unwrap_or_else(|e| panic!("{id}: valid tag refused: {e:?}"));
                assert_eq!(cmac.mac(&msg).to_vec(), tag, "{id}");
                // a one-shot and a split computation agree
                let at = msg.len() / 3;
                assert_eq!(
                    cmac.mac_parts(&[&msg[..at], &msg[at..]]).to_vec(),
                    tag,
                    "{id}: parts"
                );
            }
            "invalid" => assert!(verified.is_err(), "{id}: invalid tag accepted"),
            other => panic!("{id}: verdict {other:?}"),
        }
        Outcome::Computed
    });
    assert_eq!(tally, EXPECT_CMAC, "{tally:?}");
}

const EXPECT_CMAC: Tally = Tally {
    computed_valid: 63,
    computed_invalid: 243,
    refused_valid: 0,
    refused_invalid: 5,
    acceptable_refused: 0,
};

/// Key wrap with padding: every valid case wraps to `ct` and unwraps to `msg`; an invalid one does not unwrap.
#[test]
fn aes_kwp() {
    let tally = each_case("aes_kwp_test.json", |group, case, id, verdict| {
        let key = case.hex("key");
        assert_eq!(key.len() * 8, bits(group, "keySize"), "{id}");
        let kek = Aes::new(&key).unwrap();
        let (msg, ct) = (case.hex("msg"), case.hex("ct"));
        let unwrapped = keywrap::unwrap_with_padding(&kek, &ct);
        match verdict {
            "valid" => {
                assert_eq!(
                    unwrapped.unwrap_or_else(|e| panic!("{id}: {e:?}")),
                    msg,
                    "{id}: unwrap"
                );
                assert_eq!(
                    keywrap::wrap_with_padding(&kek, &msg).unwrap(),
                    ct,
                    "{id}: wrap"
                );
            }
            "invalid" => assert!(unwrapped.is_err(), "{id}: invalid ciphertext unwrapped"),
            other => panic!("{id}: verdict {other:?}"),
        }
        Outcome::Computed
    });
    assert_eq!(tally, EXPECT_KWP, "{tally:?}");
}

const EXPECT_KWP: Tally = Tally {
    computed_valid: 77,
    computed_invalid: 177,
    refused_valid: 0,
    refused_invalid: 0,
    acceptable_refused: 0,
};

/// Key wrap: a valid case wraps to `ct` and unwraps to `msg`; an invalid one does not unwrap, and a plaintext that is not
/// a whole number of at least two 64-bit blocks is not wrapped. The three `acceptable` cases wrap 8 octets "by one block
/// encryption", which RFC 3394 section 2 leaves out of the algorithm ("n be at least two") and SP 800-38F does not
/// define; both directions are refused here and the file allows it.
#[test]
fn aes_wrap() {
    let tally = each_case("aes_wrap_test.json", |group, case, id, verdict| {
        let key = case.hex("key");
        assert_eq!(key.len() * 8, bits(group, "keySize"), "{id}");
        let kek = Aes::new(&key).unwrap();
        let (msg, ct) = (case.hex("msg"), case.hex("ct"));
        let unwrapped = keywrap::unwrap(&kek, &ct);
        let wrapped = keywrap::wrap(&kek, &msg);
        match verdict {
            "valid" => {
                assert_eq!(
                    unwrapped.unwrap_or_else(|e| panic!("{id}: {e:?}")),
                    msg,
                    "{id}: unwrap"
                );
                assert_eq!(wrapped.unwrap(), ct, "{id}: wrap");
                Outcome::Computed
            }
            "invalid" => {
                assert!(unwrapped.is_err(), "{id}: invalid ciphertext unwrapped");
                if msg.len() % 8 != 0 || msg.len() < 16 {
                    assert!(
                        wrapped.is_err(),
                        "{id}: wrapped a plaintext of {} octets",
                        msg.len()
                    );
                }
                Outcome::Computed
            }
            "acceptable" => {
                assert_eq!(msg.len(), 8, "{id}");
                assert!(wrapped.is_err() && unwrapped.is_err(), "{id}");
                Outcome::Refused
            }
            other => panic!("{id}: verdict {other:?}"),
        }
    });
    assert_eq!(tally, EXPECT_WRAP, "{tally:?}");
}

const EXPECT_WRAP: Tally = Tally {
    computed_valid: 36,
    computed_invalid: 126,
    refused_valid: 0,
    refused_invalid: 0,
    acceptable_refused: 3,
};

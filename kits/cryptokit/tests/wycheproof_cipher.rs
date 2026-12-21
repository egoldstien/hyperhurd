//! Project Wycheproof (C2SP, Apache-2.0) vectors for the cipher family, read verbatim from `tests/data/wycheproof/`
//! (commit `c0cfeee0654850a5f407628a00381e6e685227cd`). Every case of every file is executed. A case that asks for
//! something the crate does not have (a ChaCha20-Poly1305 nonce that is not 96 bits, `XChaCha20`) must be refused; each test
//! pins how many cases were computed and how many refused, by verdict. The decisions are in `docs/notes/cipher.md`.

#![cfg(all(feature = "aes", feature = "gcm", feature = "chacha"))]

#[path = "common/json.rs"]
mod json;

use cryptokit::Error;
use cryptokit::aead::Aead;
use cryptokit::aes::Aes;
use cryptokit::cbc;
use cryptokit::chacha::{ChaCha20Poly1305, chacha20_xor};
use cryptokit::gcm::{Aes128Gcm, Aes192Gcm, Aes256Gcm};
use json::Json;

/// Cases by verdict.
#[derive(Default, Debug, PartialEq, Eq, Clone, Copy)]
struct Count {
    valid: usize,
    invalid: usize,
    acceptable: usize,
}

const fn count(valid: usize, invalid: usize) -> Count {
    Count {
        valid,
        invalid,
        acceptable: 0,
    }
}

/// What a file's run did: `computed` cases went through the primitive, `refused` asked for something the crate does
/// not have and were turned away.
#[derive(Default, Debug, PartialEq, Eq)]
struct Tally {
    computed: Count,
    refused: Count,
}

#[derive(Clone, Copy)]
enum Outcome {
    Computed,
    Refused,
}

/// Walks every case of `name`; `run` is given the group, the case, its identification and whether it is `valid`.
/// Panics on an `acceptable` case (none of these files has one) and unless the number walked is `numberOfTests`.
fn each_case(name: &str, mut run: impl FnMut(&Json, &Json, &str, bool) -> Outcome) -> Tally {
    let file = json::parse_file(&format!("tests/data/wycheproof/{name}"));
    let mut tally = Tally::default();
    for group in file.field("testGroups").arr() {
        for case in group.field("tests").arr() {
            let id = format!(
                "{name} tcId {} {:?} ({:?})",
                case.field("tcId").int(),
                case.field("flags"),
                case.field("comment").str()
            );
            let valid = match case.field("result").str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("{id}: no decision recorded for result {other:?}"),
            };
            let outcome = run(group, case, &id, valid);
            let c = match outcome {
                Outcome::Computed => &mut tally.computed,
                Outcome::Refused => &mut tally.refused,
            };
            if valid {
                c.valid += 1;
            } else {
                c.invalid += 1;
            }
        }
    }
    let walked =
        tally.computed.valid + tally.computed.invalid + tally.refused.valid + tally.refused.invalid;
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

/// The GCM object for `key`; for AES-192, after checking that the other two sizes refuse it.
fn gcm_for(key: &[u8], id: &str) -> Box<dyn Aead> {
    match key.len() {
        16 => Box::new(Aes128Gcm::new(key).unwrap()),
        32 => Box::new(Aes256Gcm::new(key).unwrap()),
        24 => {
            assert!(
                matches!(Aes128Gcm::new(key), Err(Error::Invalid(_)))
                    && matches!(Aes256Gcm::new(key), Err(Error::Invalid(_))),
                "{id}: a 24-octet key was not refused by the other two sizes"
            );
            Box::new(Aes192Gcm::new(key).unwrap())
        }
        n => panic!("{id}: key of {n} octets"),
    }
}

/// A nonce that is not 96 bits is refused by seal and open alike, and neither touches the buffer.
fn assert_nonce_refused(
    cipher: &dyn Aead,
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
    ct: &[u8],
    tag: &[u8],
    id: &str,
) {
    assert_ne!(nonce.len(), 12, "{id}");
    let mut data = ct.to_vec();
    assert!(
        matches!(
            cipher.open_detached(nonce, aad, &mut data, tag),
            Err(Error::Invalid(_))
        ),
        "{id}: open accepted a {}-octet nonce",
        nonce.len()
    );
    assert_eq!(data, ct, "{id}: refused open modified the buffer");
    let mut data = msg.to_vec();
    let mut out = [0u8; 16];
    assert!(
        matches!(
            cipher.seal_detached(nonce, aad, &mut data, &mut out),
            Err(Error::Invalid(_))
        ),
        "{id}: seal accepted a {}-octet nonce",
        nonce.len()
    );
    assert_eq!(data, msg, "{id}: refused seal modified the buffer");
}

/// A valid case opens to `msg` and seals to `ct` and `tag`; an invalid one is refused and releases nothing.
#[allow(clippy::too_many_arguments)]
fn aead_computed(
    cipher: &dyn Aead,
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
    ct: &[u8],
    tag: &[u8],
    valid: bool,
    id: &str,
) {
    let mut data = ct.to_vec();
    let opened = cipher.open_detached(nonce, aad, &mut data, tag);
    if valid {
        opened.unwrap_or_else(|e| panic!("{id}: valid case refused: {e:?}"));
        assert_eq!(data, msg, "{id}: wrong plaintext");
        let mut sealed = msg.to_vec();
        let mut out = [0u8; 16];
        cipher
            .seal_detached(nonce, aad, &mut sealed, &mut out)
            .unwrap_or_else(|e| panic!("{id}: seal refused: {e:?}"));
        assert_eq!(sealed, ct, "{id}: wrong ciphertext");
        assert_eq!(out.as_slice(), tag, "{id}: wrong tag");
    } else {
        assert!(opened.is_err(), "{id}: invalid case accepted");
        assert_eq!(data, ct, "{id}: failed open released or changed data");
    }
}

#[test]
fn aes_gcm() {
    let tally = each_case("aes_gcm_test.json", |group, case, id, valid| {
        let key = case.hex("key");
        assert_eq!(key.len() * 8, bits(group, "keySize"), "{id}");
        assert_eq!(bits(group, "tagSize"), 128, "{id}");
        let cipher = gcm_for(&key, id);
        let (nonce, aad, msg, ct, tag) = (
            case.hex("iv"),
            case.hex("aad"),
            case.hex("msg"),
            case.hex("ct"),
            case.hex("tag"),
        );
        // Every IV size of the file is computed: the crate takes any IV length (SP 800-38D section 7.1), and these are the
        // published vectors for the 8-, 16-, 64- and 1024-bit-style sizes it used to refuse.
        aead_computed(cipher.as_ref(), &nonce, &aad, &msg, &ct, &tag, valid, id);
        Outcome::Computed
    });
    assert_eq!(
        tally,
        Tally {
            computed: count(229, 87),
            refused: count(0, 0),
        }
    );
}

/// GMAC is GCM with an empty plaintext and the message as additional data (SP 800-38D section 5.2).
#[test]
fn aes_gmac() {
    let tally = each_case("aes_gmac_test.json", |group, case, id, valid| {
        let key = case.hex("key");
        assert_eq!(key.len() * 8, bits(group, "keySize"), "{id}");
        assert_eq!(bits(group, "tagSize"), 128, "{id}");
        let cipher = gcm_for(&key, id);
        let (nonce, msg, tag) = (case.hex("iv"), case.hex("msg"), case.hex("tag"));
        aead_computed(cipher.as_ref(), &nonce, &msg, &[], &[], &tag, valid, id);
        Outcome::Computed
    });
    assert_eq!(
        tally,
        Tally {
            computed: count(90, 324),
            refused: count(0, 0),
        }
    );
}

#[test]
fn chacha20_poly1305() {
    let tally = each_case("chacha20_poly1305_test.json", |group, case, id, valid| {
        assert_eq!(bits(group, "keySize"), 256, "{id}");
        assert_eq!(bits(group, "tagSize"), 128, "{id}");
        let cipher = ChaCha20Poly1305::new(&case.hex("key")).unwrap();
        let (nonce, aad, msg, ct, tag) = (
            case.hex("iv"),
            case.hex("aad"),
            case.hex("msg"),
            case.hex("ct"),
            case.hex("tag"),
        );
        if bits(group, "ivSize") != 96 {
            assert_nonce_refused(&cipher, &nonce, &aad, &msg, &ct, &tag, id);
            return Outcome::Refused;
        }
        aead_computed(&cipher, &nonce, &aad, &msg, &ct, &tag, valid, id);
        Outcome::Computed
    });
    assert_eq!(
        tally,
        Tally {
            computed: count(256, 60),
            refused: count(0, 9),
        }
    );
}

/// The raw `ChaCha20` stream at the top of its block counter. `initialCounter` is the counter as little-endian octets.
/// The `XChaCha20` groups (192-bit nonce, 64-bit counter) cannot be asked of `chacha20_xor`, whose parameter types
/// are a 96-bit nonce and a 32-bit counter; what can be checked at run time is that the nonce does not convert and
/// that the AEAD refuses it. Nothing of the `XChaCha20` keystream is tested.
#[test]
fn chacha20_counter() {
    let tally = each_case("chacha20_counter_test.json", |group, case, id, valid| {
        let key: [u8; 32] = case.hex("key").try_into().unwrap();
        let (iv, msg, counter) = (case.hex("iv"), case.hex("msg"), case.hex("initialCounter"));
        match group.field("algorithm").str() {
            "XChaCha20" => {
                assert!(<[u8; 12]>::try_from(iv.as_slice()).is_err(), "{id}");
                assert_eq!((iv.len(), counter.len()), (24, 8), "{id}");
                let cipher = ChaCha20Poly1305::new(&key).unwrap();
                let mut data = msg.clone();
                assert!(
                    matches!(
                        cipher.seal_detached(&iv, &[], &mut data, &mut [0u8; 16]),
                        Err(Error::Invalid(_))
                    ),
                    "{id}: a 192-bit nonce was accepted"
                );
                assert_eq!(data, msg, "{id}");
                Outcome::Refused
            }
            "ChaCha20-IETF" => {
                let nonce: [u8; 12] = iv.try_into().unwrap();
                let counter = u32::from_le_bytes(counter.try_into().unwrap());
                let mut data = msg.clone();
                let r = chacha20_xor(&key, counter, &nonce, &mut data);
                if valid {
                    r.unwrap_or_else(|e| panic!("{id}: valid case refused: {e:?}"));
                    assert_eq!(data, case.hex("ct"), "{id}: wrong ciphertext");
                    chacha20_xor(&key, counter, &nonce, &mut data).unwrap();
                    assert_eq!(data, msg, "{id}: wrong plaintext");
                } else {
                    assert!(
                        matches!(r, Err(Error::TooLong(_))),
                        "{id}: the counter was allowed to wrap: {r:?}"
                    );
                    assert_eq!(data, msg, "{id}: refused call modified the buffer");
                }
                Outcome::Computed
            }
            other => panic!("{id}: unknown algorithm {other}"),
        }
    });
    assert_eq!(
        tally,
        Tally {
            computed: count(11, 3),
            refused: count(25, 3),
        }
    );
}

/// PKCS #5 padding for a 16-octet block (RFC 8018 appendix B.2.5). The crate's CBC is raw, so this is the test's own.
fn pkcs5_pad(msg: &[u8]) -> Vec<u8> {
    let n = 16 - msg.len() % 16;
    let mut out = msg.to_vec();
    out.resize(msg.len() + n, u8::try_from(n).unwrap());
    out
}

/// The message, or `None` when the decrypted octets do not end in exactly that padding. Not constant time.
fn pkcs5_strip(plain: &[u8]) -> Option<&[u8]> {
    let n = usize::from(*plain.last()?);
    if !(1..=16).contains(&n) || n > plain.len() {
        return None;
    }
    let (msg, pad) = plain.split_at(plain.len() - n);
    pad.iter().all(|&b| usize::from(b) == n).then_some(msg)
}

#[test]
fn aes_cbc_pkcs5() {
    let tally = each_case("aes_cbc_pkcs5_test.json", |group, case, id, valid| {
        let aes = Aes::new(&case.hex("key")).unwrap();
        assert_eq!(aes.key_len() * 8, bits(group, "keySize"), "{id}");
        let iv: [u8; 16] = case.hex("iv").try_into().unwrap();
        let (msg, ct) = (case.hex("msg"), case.hex("ct"));
        let mut data = ct.clone();
        cbc::decrypt_in_place(&aes, &iv, &mut data)
            .unwrap_or_else(|e| panic!("{id}: decrypt refused: {e:?}"));
        if valid {
            assert_eq!(pkcs5_strip(&data), Some(msg.as_slice()), "{id}: plaintext");
            let mut sealed = pkcs5_pad(&msg);
            cbc::encrypt_in_place(&aes, &iv, &mut sealed).unwrap();
            assert_eq!(sealed, ct, "{id}: ciphertext");
        } else {
            assert_eq!(pkcs5_strip(&data), None, "{id}: bad padding accepted");
            // The raw decryption itself is right: encrypting its output gives the ciphertext back.
            cbc::encrypt_in_place(&aes, &iv, &mut data).unwrap();
            assert_eq!(data, ct, "{id}: raw CBC round trip");
        }
        Outcome::Computed
    });
    assert_eq!(
        tally,
        Tally {
            computed: count(72, 144),
            refused: count(0, 0),
        }
    );
}

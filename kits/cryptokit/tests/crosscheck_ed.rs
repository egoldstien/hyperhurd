//! Ed25519 (pure, ctx, ph), Ed448 (pure with a context, ph), X25519 and X448 against OpenSSL 3.5.6 as a second, independent
//! implementation.
//!
//! `tests/data/ossl_ed.tsv` and `tests/data/ossl_x.tsv` are ORACLE DATA made by `tests/data/ossl_ed_oracle.py` with the OpenSSL
//! command line (`pkeyutl -sign -rawin -pkeyopt instance:Ed25519ph` and so on, a context by `hexcontext-string`); this test
//! reads only them and needs no OpenSSL. Per row: the public key of the seed is OpenSSL's, cryptokit's signature is OpenSSL's
//! bit for bit (the schemes are deterministic), and cryptokit's verifier accepts OpenSSL's signature and refuses it with a bit
//! flipped, under the same instance and context and under no other (a ph signature does not verify as pure, a context
//! signature not without its context). For the X functions: both public keys are OpenSSL's `d G` and both sides derive
//! OpenSSL's shared secret, for scalars that need clamping and for one of 0xff octets. The other direction is
//! `tests/crosscheck_emit.rs` plus `ossl_ed_oracle.py back`, run by hand, result in `docs/notes/crosscheck-pk.md`.
//!
//! The command line refuses an empty message (`Could not allocate 0 bytes`), so none is here; RFC 8032's own vectors have one.

#![allow(clippy::pedantic)]
#![allow(
    dead_code,
    unused_variables,
    unused_mut,
    unused_imports,
    reason = "built under feature subsets: the parts for an absent feature are unused"
)]
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn lines(path: &str) -> Vec<Vec<String>> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().unwrap()
}

#[cfg(feature = "ed25519")]
#[test]
fn ed25519_agrees_with_openssl_3_5_6() {
    use cryptokit::ed25519::{SecretKey, verify, verify_ctx, verify_ph};
    let mut n = 0;
    for r in lines("tests/data/ossl_ed.tsv")
        .into_iter()
        .filter(|r| r[0] == "ed25519")
    {
        let key = SecretKey::from_seed(arr(&unhex(&r[2])));
        let pubk: [u8; 32] = arr(&unhex(&r[3]));
        assert_eq!(key.public_key(), pubk);
        let (ctx, msg, theirs) = (unhex(&r[4]), unhex(&r[5]), unhex(&r[6]));
        let theirs: [u8; 64] = arr(&theirs);
        let mut bad = theirs;
        bad[40] ^= 0x01;
        match r[1].as_str() {
            "pure" => {
                assert_eq!(key.sign(&msg), theirs);
                verify(&pubk, &msg, &theirs).unwrap();
                assert!(verify(&pubk, &msg, &bad).is_err());
                assert!(verify_ph(&pubk, &[], &msg, &theirs).is_err());
            }
            "ctx" => {
                assert_eq!(key.sign_ctx(&ctx, &msg).unwrap(), theirs);
                verify_ctx(&pubk, &ctx, &msg, &theirs).unwrap();
                assert!(verify_ctx(&pubk, &ctx, &msg, &bad).is_err());
                let mut other = ctx.clone();
                other[0] ^= 1;
                assert!(verify_ctx(&pubk, &other, &msg, &theirs).is_err());
                assert!(verify(&pubk, &msg, &theirs).is_err());
            }
            "ph" => {
                assert_eq!(key.sign_ph(&ctx, &msg).unwrap(), theirs);
                verify_ph(&pubk, &ctx, &msg, &theirs).unwrap();
                assert!(verify_ph(&pubk, &ctx, &msg, &bad).is_err());
                assert!(verify(&pubk, &msg, &theirs).is_err());
            }
            k => panic!("{k}"),
        }
        n += 1;
    }
    assert_eq!(n, 3 * (1 + 3 + 4)); // pure (no context), ctx (non-empty), ph
}

#[cfg(feature = "ed448")]
#[test]
fn ed448_agrees_with_openssl_3_5_6() {
    use cryptokit::ed448::{SecretKey, verify_ph, verify_with_context};
    let mut n = 0;
    for r in lines("tests/data/ossl_ed.tsv")
        .into_iter()
        .filter(|r| r[0] == "ed448")
    {
        let key = SecretKey::from_seed(arr(&unhex(&r[2])));
        let pubk: [u8; 57] = arr(&unhex(&r[3]));
        assert_eq!(key.public_key(), pubk);
        let (ctx, msg, theirs) = (unhex(&r[4]), unhex(&r[5]), unhex(&r[6]));
        let theirs: [u8; 114] = arr(&theirs);
        let mut bad = theirs;
        bad[60] ^= 0x01;
        match r[1].as_str() {
            "pure" => {
                assert_eq!(key.sign_with_context(&ctx, &msg).unwrap(), theirs);
                verify_with_context(&pubk, &ctx, &msg, &theirs).unwrap();
                assert!(verify_with_context(&pubk, &ctx, &msg, &bad).is_err());
                assert!(verify_ph(&pubk, &ctx, &msg, &theirs).is_err());
            }
            "ph" => {
                assert_eq!(key.sign_ph(&ctx, &msg).unwrap(), theirs);
                verify_ph(&pubk, &ctx, &msg, &theirs).unwrap();
                assert!(verify_ph(&pubk, &ctx, &msg, &bad).is_err());
                assert!(verify_with_context(&pubk, &ctx, &msg, &theirs).is_err());
            }
            k => panic!("{k}"),
        }
        n += 1;
    }
    assert_eq!(n, 3 * (4 + 4));
}

#[cfg(feature = "x25519")]
#[test]
fn x25519_agrees_with_openssl_3_5_6() {
    use cryptokit::x25519::{SecretKey, diffie_hellman};
    let mut n = 0;
    for r in lines("tests/data/ossl_x.tsv")
        .into_iter()
        .filter(|r| r[0] == "x25519")
    {
        let (a, b) = (
            SecretKey::from_random_octets(arr(&unhex(&r[1]))),
            SecretKey::from_random_octets(arr(&unhex(&r[3]))),
        );
        let (pa, pb): ([u8; 32], [u8; 32]) = (arr(&unhex(&r[2])), arr(&unhex(&r[4])));
        assert_eq!(a.public_key(), pa);
        assert_eq!(b.public_key(), pb);
        let z = unhex(&r[5]);
        assert_eq!(&diffie_hellman(&a, &pb).unwrap().as_bytes()[..], &z[..]);
        assert_eq!(&diffie_hellman(&b, &pa).unwrap().as_bytes()[..], &z[..]);
        n += 1;
    }
    assert_eq!(n, 6);
}

#[cfg(feature = "x448")]
#[test]
fn x448_agrees_with_openssl_3_5_6() {
    use cryptokit::x448::{SecretKey, diffie_hellman};
    let mut n = 0;
    for r in lines("tests/data/ossl_x.tsv")
        .into_iter()
        .filter(|r| r[0] == "x448")
    {
        let (a, b) = (
            SecretKey::from_random_octets(arr(&unhex(&r[1]))),
            SecretKey::from_random_octets(arr(&unhex(&r[3]))),
        );
        let (pa, pb): ([u8; 56], [u8; 56]) = (arr(&unhex(&r[2])), arr(&unhex(&r[4])));
        assert_eq!(a.public_key(), pa);
        assert_eq!(b.public_key(), pb);
        let z = unhex(&r[5]);
        assert_eq!(&diffie_hellman(&a, &pb).unwrap().as_bytes()[..], &z[..]);
        assert_eq!(&diffie_hellman(&b, &pa).unwrap().as_bytes()[..], &z[..]);
        n += 1;
    }
    assert_eq!(n, 6);
}

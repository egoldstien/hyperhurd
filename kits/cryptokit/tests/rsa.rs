//! RSA tests: published vectors (RFC 8448 traces), signature, encryption and forgery behaviour on
//! test-only generated keys (small deterministic primes, never real key material).
#![cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#![allow(clippy::many_single_char_names)] // hash and number-theory notation
#![allow(clippy::doc_markdown)] // docs name protocol fields such as CertificateVerify

#[path = "common/public_key_support.rs"]
mod common;
#[path = "common/public_key_rfc8448.rs"]
mod rfc8448;

use common::{
    ALL_HASHES, Rng, TestHasher, TestKey, digest, gen_key, sha1, sha256, sha384, sha512, unhex,
};
use cryptokit::bignum::Uint;
use cryptokit::error::Error;
use cryptokit::rsa::{HashAlg, RsaHasher, RsaPrivateKey, RsaPublicKey, RsaVerifyPolicy};
use rfc8448::*;
use std::fmt::Write as _;
use std::sync::OnceLock;

const BAD_SIG: Error = Error::Invalid("rsa signature invalid");

fn test_key() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| gen_key(0x5eed_0001, 1024, 65537))
}

fn e3_key() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| gen_key(0x5eed_0003, 1024, 3))
}

fn private(k: &TestKey) -> RsaPrivateKey {
    RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap()
}

fn public(k: &TestKey) -> RsaPublicKey {
    RsaPublicKey::from_be_bytes(&k.n, &k.e).unwrap()
}

/// The raw private operation, for crafting signatures over messages the API would never encode.
fn raw_sign(k: &TestKey, em: &[u8]) -> Vec<u8> {
    let n = Uint::from_be_bytes(&k.n).unwrap();
    Uint::from_be_bytes(em)
        .unwrap()
        .mod_exp(&Uint::from_be_bytes(&k.d).unwrap(), &n)
        .unwrap()
        .to_be_bytes_padded(k.n.len())
        .unwrap()
}

/// The raw public operation.
fn raw_public(k: &TestKey, x: &[u8]) -> Vec<u8> {
    let n = Uint::from_be_bytes(&k.n).unwrap();
    Uint::from_be_bytes(x)
        .unwrap()
        .mod_exp(&Uint::from_be_bytes(&k.e).unwrap(), &n)
        .unwrap()
        .to_be_bytes_padded(k.n.len())
        .unwrap()
}

/// An independent construction of EMSA-PKCS1-v1_5 for the tests.
fn em_v15(k: usize, alg: HashAlg, digest: &[u8]) -> Vec<u8> {
    let t: Vec<u8> = [alg.digest_info_prefix(), digest].concat();
    let mut em = vec![0, 1];
    em.extend(std::iter::repeat_n(0xff, k - t.len() - 3));
    em.push(0);
    em.extend(t);
    em
}

#[test]
fn test_hashes_match_known_digests() {
    // Digests of "abc" and of 200 x 'a' from an independent implementation.
    assert_eq!(
        sha1(b"abc"),
        unhex("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
    assert_eq!(
        sha1(&[b'a'; 200]),
        unhex("e61cfffe0d9195a525fc6cf06ca2d77119c24a40")
    );
    assert_eq!(
        sha256(b"abc"),
        unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(&[b'a'; 200]),
        unhex("c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5")
    );
    assert_eq!(
        sha384(b"abc"),
        unhex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        )
    );
    assert_eq!(
        sha384(&[b'a'; 200]),
        unhex(
            "0691b6e978614b67d60557b2a2cddd53406508522efa21c624dbbfa8ab6e726d5c586b489c7c09f24109a64c10211d48"
        )
    );
    assert_eq!(
        sha512(b"abc"),
        unhex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    assert_eq!(
        sha512(&[b'a'; 200]),
        unhex(
            "4b11459c33f52a22ee8236782714c150a3b2c60994e9acee17fe68947a3e6789f31e7668394592da7bef827cddca88c4e6f86e4df7ed1ae6cba71f3e98faee9f"
        )
    );
}

// ---- RFC 8448 vectors ----

struct Pss {
    n: &'static str,
    e: u32,
    sig: &'static str,
    th: &'static str,
    role: &'static str,
}

fn pss_cases() -> Vec<Pss> {
    vec![
        Pss {
            n: RFC8448_0_N,
            e: RFC8448_0_E,
            sig: RFC8448_0_SIG,
            th: RFC8448_0_TRANSCRIPT_HASH,
            role: RFC8448_0_ROLE,
        },
        Pss {
            n: RFC8448_3_N,
            e: RFC8448_3_E,
            sig: RFC8448_3_SIG,
            th: RFC8448_3_TRANSCRIPT_HASH,
            role: RFC8448_3_ROLE,
        },
        Pss {
            n: RFC8448_4_N,
            e: RFC8448_4_E,
            sig: RFC8448_4_SIG,
            th: RFC8448_4_TRANSCRIPT_HASH,
            role: RFC8448_4_ROLE,
        },
    ]
}

/// The CertificateVerify signed content digest: 64 spaces, the context string, a zero octet and
/// the transcript hash.
fn cv_digest(role: &str, th: &str) -> Vec<u8> {
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(format!("TLS 1.3, {role} CertificateVerify").as_bytes());
    content.push(0);
    content.extend_from_slice(&unhex(th));
    sha256(&content)
}

#[test]
fn rfc8448_rsa_pss_rsae_sha256_certificate_verify() {
    for c in pss_cases() {
        let key = RsaPublicKey::from_be_bytes(&unhex(c.n), &c.e.to_be_bytes()).unwrap();
        assert_eq!(key.modulus_bits(), 1024);
        let d = cv_digest(c.role, c.th);
        key.verify_pss(
            &TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            32,
            &d,
            &unhex(c.sig),
        )
        .unwrap();
    }
}

#[test]
fn rfc8448_pss_is_refused_when_anything_changes() {
    let c = &pss_cases()[0];
    let key = RsaPublicKey::from_be_bytes(&unhex(c.n), &c.e.to_be_bytes()).unwrap();
    let d = cv_digest(c.role, c.th);
    let sig = unhex(c.sig);
    let v =
        |alg, mgf, salt, dg: &[u8], s: &[u8]| key.verify_pss(&TestHasher, alg, mgf, salt, dg, s);
    // wrong salt length, wrong MGF hash, wrong role string, wrong digest length
    assert_eq!(
        v(HashAlg::Sha256, HashAlg::Sha256, 20, &d, &sig),
        Err(BAD_SIG)
    );
    assert_eq!(
        v(HashAlg::Sha256, HashAlg::Sha256, 0, &d, &sig),
        Err(BAD_SIG)
    );
    assert_eq!(
        v(HashAlg::Sha256, HashAlg::Sha384, 32, &d, &sig),
        Err(BAD_SIG)
    );
    assert_eq!(
        v(
            HashAlg::Sha256,
            HashAlg::Sha256,
            32,
            &cv_digest("client", c.th),
            &sig
        ),
        Err(BAD_SIG)
    );
    assert!(v(HashAlg::Sha256, HashAlg::Sha256, 32, &d[..31], &sig).is_err());
    // every single-bit change of the signature
    for i in 0..sig.len() {
        let mut s = sig.clone();
        s[i] ^= 0x10;
        assert!(
            v(HashAlg::Sha256, HashAlg::Sha256, 32, &d, &s).is_err(),
            "byte {i}"
        );
    }
}

#[test]
fn rfc8448_certificate_signature_pkcs1_v15_sha256() {
    // The certificate in RFC 8448 is signed by its own key with sha256WithRSAEncryption.
    for (n, e, sig, tbs) in [
        (
            RFC8448_0_N,
            RFC8448_0_E,
            RFC8448_0_CERT_SIG,
            RFC8448_0_CERT_TBS_SHA256,
        ),
        (
            RFC8448_3_N,
            RFC8448_3_E,
            RFC8448_3_CERT_SIG,
            RFC8448_3_CERT_TBS_SHA256,
        ),
        (
            RFC8448_4_N,
            RFC8448_4_E,
            RFC8448_4_CERT_SIG,
            RFC8448_4_CERT_TBS_SHA256,
        ),
    ] {
        let key = RsaPublicKey::from_be_bytes(&unhex(n), &e.to_be_bytes()).unwrap();
        let (sig, d) = (unhex(sig), unhex(tbs));
        key.verify_pkcs1_v15(HashAlg::Sha256, &d, &sig).unwrap();
        // the wrong hash identity, the wrong digest and a damaged signature are all refused
        assert!(key.verify_pkcs1_v15(HashAlg::Sha1, &d[..20], &sig).is_err());
        assert!(
            key.verify_pkcs1_v15(HashAlg::Sha384, &[0; 48], &sig)
                .is_err()
        );
        let mut other = d.clone();
        other[0] ^= 1;
        assert_eq!(
            key.verify_pkcs1_v15(HashAlg::Sha256, &other, &sig),
            Err(BAD_SIG)
        );
        let mut bad = sig.clone();
        bad[64] ^= 1;
        assert_eq!(
            key.verify_pkcs1_v15(HashAlg::Sha256, &d, &bad),
            Err(BAD_SIG)
        );
    }
}

// ---- Generated keys: round trips ----

#[test]
fn generated_key_is_consistent() {
    let k = test_key();
    assert_eq!(k.n.len(), 128);
    let p = private(k);
    assert!(p.check_pair().unwrap());
    assert_eq!(p.public_key().modulus_bits(), 1024);
    assert_eq!(p.public_key().modulus_len(), 128);
    assert!(p.public_key().has_conventional_exponent());
    assert!(!public(e3_key()).has_conventional_exponent());
    // a wrong private exponent is detected, and refuses to sign
    let d = Uint::from_be_bytes(&k.d)
        .unwrap()
        .sub(&Uint::from_u64(2))
        .unwrap();
    let wrong = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &d.to_be_bytes()).unwrap();
    assert!(!wrong.check_pair().unwrap());
    assert!(wrong.sign_pkcs1_v15(HashAlg::Sha256, &[7; 32]).is_err());
}

#[test]
fn pkcs1_v15_sign_verify_all_hashes_and_both_exponents() {
    for k in [test_key(), e3_key()] {
        let (p, q) = (private(k), public(k));
        for alg in ALL_HASHES {
            let d = digest(alg, b"hello tls");
            let sig = p.sign_pkcs1_v15(alg, &d).unwrap();
            assert_eq!(sig.len(), 128);
            assert_eq!(sig, raw_sign(k, &em_v15(128, alg, &d)));
            q.verify_pkcs1_v15(alg, &d, &sig).unwrap();
            let other = digest(alg, b"hello tlt");
            assert_eq!(q.verify_pkcs1_v15(alg, &other, &sig), Err(BAD_SIG));
        }
    }
}

#[test]
fn pss_sign_verify_all_hashes_and_salt_lengths() {
    let k = test_key();
    let (p, q) = (private(k), public(k));
    let mut rng = Rng(9);
    for alg in ALL_HASHES {
        let d = digest(alg, b"pss message");
        for salt_len in [0, 1, alg.digest_len(), 20] {
            if alg.digest_len() + salt_len + 2 > 128 {
                continue; // does not fit a 1024-bit modulus
            }
            let salt = rng.bytes(salt_len);
            let sig = p.sign_pss(&TestHasher, alg, alg, &d, &salt).unwrap();
            q.verify_pss(&TestHasher, alg, alg, salt_len, &d, &sig)
                .unwrap();
            // the salt length is part of the check
            assert_eq!(
                q.verify_pss(&TestHasher, alg, alg, salt_len + 1, &d, &sig),
                Err(BAD_SIG)
            );
            // a different MGF1 hash is a different scheme
            let mgf = if alg == HashAlg::Sha256 {
                HashAlg::Sha512
            } else {
                HashAlg::Sha256
            };
            assert_eq!(
                q.verify_pss(&TestHasher, alg, mgf, salt_len, &d, &sig),
                Err(BAD_SIG)
            );
        }
    }
    // SHA-512 with a digest-length salt needs 130 octets of block: too much for 1024 bits
    let d = sha512(b"x");
    assert!(
        p.sign_pss(&TestHasher, HashAlg::Sha512, HashAlg::Sha512, &d, &[1; 64])
            .is_err()
    );
}

#[test]
fn pss_modulus_with_bit_length_multiple_of_eight_plus_one() {
    // 1025-bit modulus: emBits = 1024, emLen = 128 and the top bit rule has zero unused bits.
    let k = gen_key(0x5eed_0101, 1026, 65537);
    let (p, q) = (private(&k), public(&k));
    assert_eq!(q.modulus_bits(), 1026);
    let d = sha256(b"m");
    let sig = p
        .sign_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, &d, &[5; 32])
        .unwrap();
    q.verify_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, 32, &d, &sig)
        .unwrap();
}

#[test]
fn every_single_byte_change_of_the_encoded_message_is_refused() {
    let k = test_key();
    let q = public(k);
    let d = sha256(b"flip");
    let em = em_v15(128, HashAlg::Sha256, &d);
    raw_sign(k, &em); // sanity: the unmodified block is what the API itself signs
    q.verify_pkcs1_v15(HashAlg::Sha256, &d, &raw_sign(k, &em))
        .unwrap();
    for i in 0..em.len() {
        let mut e = em.clone();
        e[i] ^= 0x01;
        let sig = raw_sign(k, &e);
        assert!(
            q.verify_pkcs1_v15(HashAlg::Sha256, &d, &sig).is_err(),
            "pkcs1 byte {i}"
        );
    }
    // the same for a PSS block, recovered with the public operation and re-signed raw
    let sig = private(k)
        .sign_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, &d, &[3; 32])
        .unwrap();
    let em = raw_public(k, &sig);
    q.verify_pss(
        &TestHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        32,
        &d,
        &raw_sign(k, &em),
    )
    .unwrap();
    for i in 0..em.len() {
        for bit in [0x01u8, 0x80] {
            let mut e = em.clone();
            e[i] ^= bit;
            let s = raw_sign(k, &e);
            assert!(
                q.verify_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, 32, &d, &s)
                    .is_err(),
                "pss byte {i} bit {bit:#x}"
            );
        }
    }
}

// ---- Forgeries and malformed encodings ----

#[test]
fn crafted_pkcs1_blocks_with_valid_rsa_but_wrong_encoding_are_refused() {
    let k = test_key();
    let q = public(k);
    let d = sha256(b"crafted");
    let t: Vec<u8> = [HashAlg::Sha256.digest_info_prefix(), &d].concat();
    let check = |em: Vec<u8>| {
        assert_eq!(em.len(), 128);
        q.verify_pkcs1_v15(HashAlg::Sha256, &d, &raw_sign(k, &em))
    };
    // sanity: a well-formed block passes through the same helper
    check(em_v15(128, HashAlg::Sha256, &d)).unwrap();

    let block = |ps: usize, tail: &[u8], head: [u8; 2]| {
        let mut em = head.to_vec();
        em.extend(std::iter::repeat_n(0xffu8, ps));
        em.push(0);
        em.extend_from_slice(&t);
        em.extend_from_slice(tail);
        em
    };
    let ps_full = 128 - 3 - t.len();
    // trailing garbage after the digest (with a correspondingly shorter PS)
    assert_eq!(
        check(block(ps_full - 4, &[1, 2, 3, 4], [0, 1])),
        Err(BAD_SIG)
    );
    assert_eq!(check(block(ps_full - 1, &[0], [0, 1])), Err(BAD_SIG));
    // padding shorter than eight octets, filled out with trailing bytes
    assert_eq!(
        check(block(7, &vec![0u8; ps_full - 7], [0, 1])),
        Err(BAD_SIG)
    );
    assert_eq!(
        check(block(7, &vec![0xffu8; ps_full - 7], [0, 1])),
        Err(BAD_SIG)
    );
    // wrong block type, wrong leading octet
    assert_eq!(check(block(ps_full, &[], [0, 2])), Err(BAD_SIG));
    assert_eq!(check(block(ps_full, &[], [1, 1])), Err(BAD_SIG));
    // a zero inside the padding
    let mut em = em_v15(128, HashAlg::Sha256, &d);
    em[20] = 0;
    assert_eq!(check(em), Err(BAD_SIG));
    // a DigestInfo without the NULL parameters (a real, shorter encoding)
    let mut short_t = unhex("302f300b06096086480165030402010420");
    short_t.extend_from_slice(&d);
    let mut em = vec![0, 1];
    em.extend(std::iter::repeat_n(0xffu8, 128 - 3 - short_t.len()));
    em.push(0);
    em.extend(short_t);
    assert_eq!(check(em), Err(BAD_SIG));
    // a SHA-1 block presented to a SHA-256 verifier
    let d1 = sha1(b"crafted");
    let sig1 = raw_sign(k, &em_v15(128, HashAlg::Sha1, &d1));
    q.verify_pkcs1_v15(HashAlg::Sha1, &d1, &sig1).unwrap();
    assert_eq!(q.verify_pkcs1_v15(HashAlg::Sha256, &d, &sig1), Err(BAD_SIG));
    assert!(q.verify_pkcs1_v15(HashAlg::Sha256, &d1, &sig1).is_err());
}

#[test]
fn signature_representative_out_of_range_is_refused() {
    let k = test_key();
    let q = public(k);
    let d = sha256(b"range");
    let n = Uint::from_be_bytes(&k.n).unwrap();
    let good = private(k).sign_pkcs1_v15(HashAlg::Sha256, &d).unwrap();
    q.verify_pkcs1_v15(HashAlg::Sha256, &d, &good).unwrap();
    // s = 0, s = 1, s = n, s = n + 1 (residue 1, out of range), all-ones
    let s_n = n.to_be_bytes_padded(128).unwrap();
    let s_plus = n
        .add(&Uint::one())
        .unwrap()
        .to_be_bytes_padded(128)
        .unwrap();
    // a malleated twin of a real signature: s + n has the same residue. Find a message whose
    // signature is small enough for s + n to still fit in k octets.
    let (twin_digest, twin) = (0u32..10_000)
        .map(|i| sha256(&i.to_be_bytes()))
        .map(|dg| {
            let sig = private(k).sign_pkcs1_v15(HashAlg::Sha256, &dg).unwrap();
            (dg, sig)
        })
        .find(|(_, sig)| sig[0] < 0x40)
        .unwrap();
    q.verify_pkcs1_v15(HashAlg::Sha256, &twin_digest, &twin)
        .unwrap();
    let twin_plus = n
        .add(&Uint::from_be_bytes(&twin).unwrap())
        .unwrap()
        .to_be_bytes_padded(128)
        .unwrap();
    assert_eq!(
        q.verify_pkcs1_v15(HashAlg::Sha256, &twin_digest, &twin_plus),
        Err(BAD_SIG)
    );
    let mut one = vec![0u8; 128];
    one[127] = 1;
    for sig in [vec![0u8; 128], one, s_n, s_plus, vec![0xff; 128]] {
        assert_eq!(q.verify_pkcs1_v15(HashAlg::Sha256, &d, &sig), Err(BAD_SIG));
        assert!(
            q.verify_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, 32, &d, &sig)
                .is_err()
        );
    }
    // wrong lengths: short, long, leading zeros stripped, empty
    assert_eq!(
        q.verify_pkcs1_v15(HashAlg::Sha256, &d, &good[..127]),
        Err(BAD_SIG)
    );
    let mut long = vec![0u8];
    long.extend_from_slice(&good);
    assert_eq!(q.verify_pkcs1_v15(HashAlg::Sha256, &d, &long), Err(BAD_SIG));
    assert_eq!(q.verify_pkcs1_v15(HashAlg::Sha256, &d, &[]), Err(BAD_SIG));
    assert!(
        q.verify_pkcs1_v15(HashAlg::Sha256, &d[..31], &good)
            .is_err()
    );
}

/// The smallest `s` with `s^3 >= t`.
fn ceil_cbrt(t: &Uint) -> Uint {
    let (mut lo, mut hi) = (Uint::zero(), Uint::one().shl(t.bits() / 3 + 2).unwrap());
    while lo < hi {
        let mid = lo.add(&hi).unwrap().shr(1);
        if mid.mul(&mid).unwrap().mul(&mid).unwrap() >= *t {
            hi = mid;
        } else {
            lo = mid.add(&Uint::one()).unwrap();
        }
    }
    lo
}

/// What a verifier that *parses* the block would accept: leading 00 01, FF run, 00, the
/// DigestInfo and the digest, and then anything at all.
fn lenient_accepts(em: &[u8], alg: HashAlg, digest: &[u8]) -> bool {
    if em.len() < 3 || em[0] != 0 || em[1] != 1 {
        return false;
    }
    let ff = em[2..].iter().take_while(|&&b| b == 0xff).count();
    let rest = &em[2 + ff..];
    let t = [alg.digest_info_prefix(), digest].concat();
    ff >= 1 && rest.first() == Some(&0) && rest[1..].starts_with(&t)
}

#[test]
fn bleichenbacher_exponent_three_forgery_is_refused() {
    let mut rng = Rng(0xb1eb);
    // Any odd 2048-bit modulus will do: the forgery never wraps around it.
    let mut n = rng.uint(2048);
    if !n.is_odd() {
        n = n.add(&Uint::one()).unwrap();
    }
    let key = RsaPublicKey::new(n.clone(), Uint::from_u64(3)).unwrap();
    for alg in [HashAlg::Sha1, HashAlg::Sha256] {
        let d = digest(alg, b"forged message");
        // 00 01 FF 00 DigestInfo digest, then room for garbage
        let mut target = vec![0u8, 1, 0xff, 0];
        target.extend_from_slice(alg.digest_info_prefix());
        target.extend_from_slice(&d);
        target.resize(256, 0);
        let s = ceil_cbrt(&Uint::from_be_bytes(&target).unwrap());
        let cube = s.mul(&s).unwrap().mul(&s).unwrap();
        assert!(cube < n, "the forgery must not wrap");
        let em = cube.to_be_bytes_padded(256).unwrap();
        // the vector is meaningful: a parsing verifier is fooled by it ...
        assert!(
            lenient_accepts(&em, alg, &d),
            "{alg:?}: the forgery should fool a lenient parser"
        );
        // ... and ours is not.
        let sig = s.to_be_bytes_padded(256).unwrap();
        assert_eq!(key.verify_pkcs1_v15(alg, &d, &sig), Err(BAD_SIG), "{alg:?}");
    }
}

#[test]
fn exponent_three_keys_verify_honest_signatures() {
    let k = e3_key();
    let d = sha256(b"honest");
    let sig = private(k).sign_pkcs1_v15(HashAlg::Sha256, &d).unwrap();
    public(k)
        .verify_pkcs1_v15(HashAlg::Sha256, &d, &sig)
        .unwrap();
}

#[test]
fn a_hasher_returning_the_wrong_length_is_refused() {
    struct Short;
    impl RsaHasher for Short {
        fn digest(&self, _: HashAlg, _: &[&[u8]]) -> Vec<u8> {
            vec![0; 5]
        }
    }
    let k = test_key();
    let d = sha256(b"h");
    let sig = private(k)
        .sign_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, &d, &[1; 32])
        .unwrap();
    let r = public(k).verify_pss(&Short, HashAlg::Sha256, HashAlg::Sha256, 32, &d, &sig);
    assert_eq!(
        r,
        Err(Error::Invalid("hasher returned the wrong digest length"))
    );
    let r = private(k).sign_pss(&Short, HashAlg::Sha256, HashAlg::Sha256, &d, &[1; 32]);
    assert!(r.is_err());
}

// ---- Key validation ----

#[test]
fn key_validation() {
    let k = test_key();
    let n = Uint::from_be_bytes(&k.n).unwrap();
    let e = |v: u64| Uint::from_u64(v);
    assert!(RsaPublicKey::new(n.clone(), e(65537)).is_ok());
    assert!(RsaPublicKey::new(n.clone(), e(3)).is_ok());
    // exponents: even, one, zero, two, four
    for bad in [0u64, 1, 2, 4, 65536] {
        assert!(
            matches!(RsaPublicKey::new(n.clone(), e(bad)), Err(Error::Invalid(_))),
            "e={bad}"
        );
    }
    // an exponent of 257 bits is a key like any other (RFC 3110 section 2 allows 4096); the old ceiling is a policy
    let long_e = Uint::one().shl(256).unwrap().add(&Uint::one()).unwrap();
    assert!(RsaPublicKey::new(n.clone(), long_e).is_ok());
    // an even modulus
    assert!(matches!(
        RsaPublicKey::new(n.add(&Uint::one()).unwrap(), e(65537)),
        Err(Error::Invalid(_))
    ));
    // short moduli are keys (RFC 5702 section 2.1 allows 512 bits); a floor is a policy, in `tests/policy.rs`
    let small = gen_key(0x5eed_0512, 512, 65537);
    assert!(RsaPublicKey::from_be_bytes(&small.n, &small.e).is_ok());
    assert!(RsaPublicKey::new(Uint::from_u64(15), e(3)).is_ok());
    // but a modulus that is not above the exponent is not a key
    assert!(matches!(
        RsaPublicKey::new(Uint::from_u64(3), e(3)),
        Err(Error::Invalid(_))
    ));
    let almost = Uint::one().shl(1023).unwrap().sub(&Uint::one()).unwrap();
    assert!(RsaPublicKey::new(almost, e(65537)).is_ok());
    // largest accepted, and beyond it
    let max = Uint::one().shl(16384).unwrap().sub(&Uint::one()).unwrap();
    assert!(RsaPublicKey::new(max, e(65537)).is_ok());
    let mut huge = vec![1u8];
    huge.extend(vec![0xff; 2048]);
    assert!(matches!(
        RsaPublicKey::from_be_bytes(&huge, &[1, 0, 1]),
        Err(Error::TooLong(_))
    ));
    // a DER INTEGER carries a leading zero octet; it is ignored
    let mut der = vec![0u8];
    der.extend_from_slice(&k.n);
    assert_eq!(RsaPublicKey::from_be_bytes(&der, &k.e).unwrap(), public(k));
}

#[test]
fn private_key_validation_and_redaction() {
    let k = test_key();
    // even d, d = n
    let mut even = k.d.clone();
    *even.last_mut().unwrap() &= 0xfe;
    assert!(RsaPrivateKey::from_be_bytes(&k.n, &k.e, &even).is_err());
    assert!(RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.n).is_err());
    let p = private(k);
    assert_eq!(
        format!("{p:?}"),
        "RsaPrivateKey { modulus_bits: 1024, d: <redacted> }"
    );
    let dbg = format!("{:?}", public(k));
    assert_eq!(
        dbg,
        "RsaPublicKey { modulus_bits: 1024, exponent: Uint(<17 bits>) }"
    );
    // the exponent shown is only its size; no key bytes appear in either form
    let mut d_hex = String::new();
    for b in &k.d[..8] {
        write!(d_hex, "{b:02x}").unwrap();
    }
    assert!(!format!("{p:?}").contains(&d_hex));
}

// ---- RSAES-PKCS1-v1_5 ----

#[test]
fn encrypt_decrypt_round_trip_and_refusals() {
    let k = test_key();
    let (p, q) = (private(k), public(k));
    let mut rng = Rng(11);
    for len in [0usize, 1, 48, 117] {
        let msg = rng.bytes(len);
        let ps = rng.nonzero_bytes(128 - len - 3);
        let ct = q.encrypt_pkcs1_v15(&msg, &ps).unwrap();
        assert_eq!(ct.len(), 128);
        assert_eq!(p.decrypt_pkcs1_v15(&ct).unwrap(), msg);
        // the padded block is exactly 00 02 PS 00 M
        let em = raw_sign(k, &ct);
        assert_eq!(&em[..2], &[0, 2]);
        assert_eq!(&em[2..2 + ps.len()], &ps[..]);
        assert_eq!(&em[3 + ps.len()..], &msg[..]);
    }
    // 118 bytes leaves only 7 bytes of padding
    assert!(matches!(
        q.encrypt_pkcs1_v15(&[0; 118], &[1; 7]),
        Err(Error::TooLong(_))
    ));
    // PS: wrong length, a zero octet
    assert!(q.encrypt_pkcs1_v15(&[0; 10], &[1; 100]).is_err());
    let mut ps = vec![1u8; 115];
    ps[50] = 0;
    assert!(q.encrypt_pkcs1_v15(&[0; 10], &ps).is_err());
}

#[test]
fn generic_decrypt_refuses_bad_padding_with_one_error() {
    let k = test_key();
    let p = private(k);
    let bad = Error::Invalid("rsa decryption error");
    let enc = |em: &[u8]| raw_public(k, em);
    let mut em = vec![0u8, 2];
    em.extend(vec![7u8; 100]);
    em.push(0);
    em.extend(vec![9u8; 25]);
    assert_eq!(p.decrypt_pkcs1_v15(&enc(&em)).unwrap(), vec![9u8; 25]);
    let mut t1 = em.clone();
    t1[1] = 1;
    let mut short_ps = vec![0u8, 2];
    short_ps.extend(vec![7u8; 7]);
    short_ps.push(0);
    short_ps.resize(128, 9);
    let mut no_sep = vec![0u8, 2];
    no_sep.resize(128, 7);
    let mut lead = em.clone();
    lead[0] = 1;
    for e in [t1, short_ps, no_sep, lead] {
        assert_eq!(p.decrypt_pkcs1_v15(&enc(&e)), Err(bad));
    }
    assert_eq!(p.decrypt_pkcs1_v15(&[0; 127]), Err(bad));
    assert_eq!(p.decrypt_pkcs1_v15(&[0xff; 128]), Err(bad));
}

#[test]
fn fixed_length_decrypt_substitutes_the_fallback_on_every_defect() {
    let k = test_key();
    let (p, q) = (private(k), public(k));
    let mut rng = Rng(13);
    let msg = rng.bytes(48);
    let fallback = vec![0xaa; 48];
    let ct = q
        .encrypt_pkcs1_v15(&msg, &rng.nonzero_bytes(128 - 48 - 3))
        .unwrap();
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&ct, &fallback), msg);

    let enc = |em: &[u8]| raw_public(k, em);
    let good = |ps: &[u8], body: &[u8]| {
        let mut em = vec![0u8, 2];
        em.extend_from_slice(ps);
        em.push(0);
        em.extend_from_slice(body);
        em
    };
    let ps = rng.nonzero_bytes(128 - 48 - 3);
    let mut variants = vec![];
    // message one byte too long or too short, bad type, bad lead, zero in PS, no separator
    variants.push(good(&rng.nonzero_bytes(128 - 47 - 3), &msg[..47]));
    variants.push(good(
        &rng.nonzero_bytes(128 - 49 - 3),
        &[msg.clone(), vec![1]].concat(),
    ));
    let mut v = good(&ps, &msg);
    v[1] = 1;
    variants.push(v);
    let mut v = good(&ps, &msg);
    v[0] = 1;
    variants.push(v);
    let mut v = good(&ps, &msg);
    v[40] = 0;
    variants.push(v);
    let mut v = good(&ps, &msg);
    v[128 - 49] = 5;
    variants.push(v);
    for em in variants {
        assert_eq!(p.decrypt_pkcs1_v15_fixed(&enc(&em), &fallback), fallback);
    }
    // wrong ciphertext lengths and an out-of-range ciphertext
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&ct[..127], &fallback), fallback);
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&[0xff; 128], &fallback), fallback);
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&k.n, &fallback), fallback);
    // a ciphertext that decrypts to garbage
    let mut broken = ct.clone();
    broken[5] ^= 1;
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&broken, &fallback), fallback);
}

#[test]
fn unused_helpers_stay_referenced() {
    // keeps the shared support module's other helpers exercised in this binary
    assert_eq!(digest(HashAlg::Sha256, b"abc"), sha256(b"abc"));
}

// ---------------------------------------------------------------------------------------------------------------
// RFC 5246 section 4.7: a DigestInfo without NULL parameters (policy `RsaVerifyPolicy`, decision D23)

/// DER of a length.
#[allow(clippy::cast_possible_truncation)]
fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n < 0x100 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, n as u8]
    }
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(body.len()));
    v.extend_from_slice(body);
    v
}

/// The hash OID content octets (2.16.840.1.101.3.4.2.x for SHA-2; 1.3.14.3.2.26 for SHA-1), written out here and not
/// taken from the crate.
fn oid_of(alg: HashAlg) -> Vec<u8> {
    match alg {
        HashAlg::Sha1 => vec![0x2b, 0x0e, 0x03, 0x02, 0x1a],
        HashAlg::Sha256 => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
        HashAlg::Sha384 => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
        HashAlg::Sha512 => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        _ => unreachable!("a hash these tests do not use"),
    }
}

/// `DigestInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }`, built from scratch, with or without the NULL.
fn digest_info(oid: &[u8], with_null: bool, d: &[u8]) -> Vec<u8> {
    let mut alg = der(0x06, oid);
    if with_null {
        alg.extend([0x05, 0x00]);
    }
    let mut body = der(0x30, &alg);
    body.extend(der(0x04, d));
    der(0x30, &body)
}

/// `00 01 FF.. 00 || t`, signed with the private key without any other encoding.
fn sign_block(k: &TestKey, t: &[u8]) -> Vec<u8> {
    let mut em = vec![0, 1];
    em.extend(std::iter::repeat_n(0xff, k.n.len() - t.len() - 3));
    em.push(0);
    em.extend_from_slice(t);
    raw_sign(k, &em)
}

/// RFC 5246 section 4.7 ("implementations MUST accept both without parameters and with NULL parameters"): the default
/// refuses the absent form, the opt-in accepts it for every hash, and in both modes the NULL form verifies.
#[test]
fn digestinfo_without_null_is_refused_by_default_and_accepted_by_the_opt_in() {
    use cryptokit::rsa::RsaVerifyPolicy::{AcceptMissingNullParameters as Accept, Strict};
    assert_eq!(RsaVerifyPolicy::default(), Strict);
    let k = test_key();
    let key = public(k);
    for alg in ALL_HASHES {
        let d = digest(alg, b"a signed message");
        let with_null = sign_block(k, &digest_info(&oid_of(alg), true, &d));
        let without = sign_block(k, &digest_info(&oid_of(alg), false, &d));
        // The crate's own signer writes the NULL form, which is the one the independent encoder produced.
        assert_eq!(with_null, private(k).sign_pkcs1_v15(alg, &d).unwrap());
        for policy in [Strict, Accept] {
            assert_eq!(
                key.verify_pkcs1_v15_with_policy(alg, &d, &with_null, policy),
                Ok(()),
                "{alg:?} {policy:?}: NULL form"
            );
        }
        assert_eq!(
            key.verify_pkcs1_v15_with_policy(alg, &d, &without, Strict),
            Err(BAD_SIG),
            "{alg:?}: absent form under the default"
        );
        assert_eq!(key.verify_pkcs1_v15(alg, &d, &without), Err(BAD_SIG));
        assert_eq!(
            key.verify_pkcs1_v15_with_policy(alg, &d, &without, Accept),
            Ok(()),
            "{alg:?}: absent form with the opt-in"
        );
        // The digest still matters.
        let other = digest(alg, b"another message");
        assert_eq!(
            key.verify_pkcs1_v15_with_policy(alg, &other, &without, Accept),
            Err(BAD_SIG)
        );
        // And so does the hash: the absent form of one hash does not verify as another.
        for other_alg in ALL_HASHES {
            if other_alg != alg {
                let od = digest(other_alg, b"a signed message");
                assert_eq!(
                    key.verify_pkcs1_v15_with_policy(other_alg, &od, &without, Accept),
                    Err(BAD_SIG),
                    "{alg:?} signature checked as {other_alg:?}"
                );
            }
        }
    }
}

/// The opt-in admits exactly one more block. Every other defect of the DigestInfo is refused in both modes: the
/// verifier compares whole blocks, so there is no parser to be lenient.
#[test]
#[allow(clippy::too_many_lines)] // one table of defects, each a few lines
fn the_opt_in_admits_no_other_digestinfo_deviation() {
    use cryptokit::rsa::RsaVerifyPolicy::{AcceptMissingNullParameters as Accept, Strict};
    let k = test_key();
    let key = public(k);
    let alg = HashAlg::Sha256;
    let d = digest(alg, b"m");
    let oid = oid_of(alg);
    let good = digest_info(&oid, false, &d);
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    // NULL with a body, a different NULL-like parameter, an empty SEQUENCE as parameters.
    let alg_id = |params: &[u8]| {
        let mut a = der(0x06, &oid);
        a.extend_from_slice(params);
        der(0x30, &[der(0x30, &a), der(0x04, &d)].concat())
    };
    cases.push(("NULL with one content octet", alg_id(&[0x05, 0x01, 0x00])));
    cases.push(("empty SEQUENCE parameters", alg_id(&[0x30, 0x00])));
    cases.push(("OCTET STRING parameters", alg_id(&[0x04, 0x00])));
    cases.push(("two NULLs", alg_id(&[0x05, 0x00, 0x05, 0x00])));
    // BER: non-minimal lengths in the otherwise absent form.
    let mut ber = good.clone();
    ber.splice(1..2, [0x81, good[1]]);
    cases.push(("long-form outer length", ber));
    let mut ber = good.clone();
    ber.splice(3..4, [0x81, good[3]]);
    cases.push(("long-form inner length", ber));
    // Trailing data after the digest (inside and outside the outer SEQUENCE).
    let mut t = good.clone();
    t.push(0);
    cases.push(("octet after the DigestInfo", t));
    let mut t = good.clone();
    t.extend([0x05, 0x00]);
    t[1] += 2;
    cases.push(("NULL after the digest, inside", t));
    // Digest of the wrong length, a missing OCTET STRING tag.
    cases.push(("short digest", digest_info(&oid, false, &d[..d.len() - 1])));
    let mut t = good.clone();
    let at = t.len() - d.len() - 2;
    t[at] = 0x05;
    cases.push(("digest not an OCTET STRING", t));
    // The padding string: too short, and a zero inside it.
    for (why, tweak) in [("short padding", 0usize), ("zero in padding", 1)] {
        let mut em = vec![0, 1];
        if tweak == 0 {
            em.extend(std::iter::repeat_n(0xff, 7));
            em.push(0);
            em.extend_from_slice(&good);
            em.resize(k.n.len(), 0);
            // Too short padding with the remainder filled after: a block that is not the canonical one.
            let sig = raw_sign(k, &em);
            for policy in [Strict, Accept] {
                assert_eq!(
                    key.verify_pkcs1_v15_with_policy(alg, &d, &sig, policy),
                    Err(BAD_SIG),
                    "{why} {policy:?}"
                );
            }
        } else {
            em.extend(std::iter::repeat_n(0xff, k.n.len() - good.len() - 3));
            em[10] = 0;
            em.push(0);
            em.extend_from_slice(&good);
            let sig = raw_sign(k, &em);
            for policy in [Strict, Accept] {
                assert_eq!(
                    key.verify_pkcs1_v15_with_policy(alg, &d, &sig, policy),
                    Err(BAD_SIG),
                    "{why} {policy:?}"
                );
            }
        }
    }
    for (why, t) in cases {
        let sig = sign_block(k, &t);
        for policy in [Strict, Accept] {
            assert_eq!(
                key.verify_pkcs1_v15_with_policy(alg, &d, &sig, policy),
                Err(BAD_SIG),
                "{why} {policy:?}"
            );
        }
    }
    // One octet of the digest wrong, at either end: still refused under the opt-in (the whole block is compared).
    for at in [0, d.len() / 2, d.len() - 1] {
        let mut bad = d.clone();
        bad[at] ^= 0x01;
        for with_null in [false, true] {
            let sig = sign_block(k, &digest_info(&oid, with_null, &bad));
            assert_eq!(
                key.verify_pkcs1_v15_with_policy(alg, &d, &sig, Accept),
                Err(BAD_SIG),
                "digest octet {at}, with_null {with_null}"
            );
        }
    }
    // Block type 0 / 2 headers around the absent form are no better.
    for bt in [0u8, 2] {
        let mut em = vec![0, bt];
        em.extend(std::iter::repeat_n(0xff, k.n.len() - good.len() - 3));
        em.push(0);
        em.extend_from_slice(&good);
        let sig = raw_sign(k, &em);
        assert_eq!(
            key.verify_pkcs1_v15_with_policy(alg, &d, &sig, Accept),
            Err(BAD_SIG),
            "block type {bt}"
        );
    }
    // A signature that is not the full width, and a representative past the modulus, as before.
    let ok = sign_block(k, &good);
    assert_eq!(
        key.verify_pkcs1_v15_with_policy(alg, &d, &ok[1..], Accept),
        Err(BAD_SIG)
    );
    assert_eq!(
        key.verify_pkcs1_v15_with_policy(alg, &d, &k.n, Accept),
        Err(BAD_SIG)
    );
    assert_eq!(
        key.verify_pkcs1_v15_with_policy(alg, &d, &ok, Accept),
        Ok(())
    );
}

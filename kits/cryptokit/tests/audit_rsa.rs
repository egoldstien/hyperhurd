//! Audit tests for `rsa` and `bignum`: one negative test per verification step of RFC 8017 sections
//! 8.1.2/9.1.2 and 8.2.2/9.2, each over a signature that is a *valid RSA operation* on a crafted
//! encoded message (so only the encoding check can refuse it), plus killers for mutations that
//! the first-pass tests let survive. See `docs/notes/audit-rsa.md`.
#![cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#![allow(clippy::many_single_char_names)]
#![allow(clippy::doc_markdown)]

#[path = "common/public_key_support.rs"]
mod common;

use common::{ALL_HASHES, Rng, TestHasher, TestKey, digest, gen_key, sha256};
use cryptokit::bignum::Uint;
use cryptokit::error::Error;
use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
use std::sync::OnceLock;

const BAD_SIG: Error = Error::Invalid("rsa signature invalid");

fn key() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| gen_key(0x5eed_0001, 1024, 65537))
}

/// A 1025-bit modulus: `em_bits` is a multiple of eight, so `emLen = k - 1`.
fn key1025() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| {
        let mut rng = Rng(0x1025);
        let e = Uint::from_u64(65537);
        let mut prime = |bits: usize| loop {
            let mut c = rng.uint(bits);
            if !c.bit(bits - 2) {
                c = c.add(&Uint::one().shl(bits - 2).unwrap()).unwrap();
            }
            if !c.is_odd() {
                c = c.add(&Uint::one()).unwrap();
            }
            if c.sub(&Uint::one()).unwrap().rem(&e).unwrap().is_zero() {
                continue;
            }
            if common::is_probable_prime(&c) {
                break c;
            }
        };
        loop {
            let (p, q) = (prime(512), prime(513));
            let phi = p
                .sub(&Uint::one())
                .unwrap()
                .mul(&q.sub(&Uint::one()).unwrap())
                .unwrap();
            if let Ok(d) = e.mod_inverse(&phi) {
                return TestKey {
                    n: p.mul(&q).unwrap().to_be_bytes(),
                    e: e.to_be_bytes(),
                    d: d.to_be_bytes(),
                };
            }
        }
    })
}

fn private(k: &TestKey) -> RsaPrivateKey {
    RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap()
}

fn public(k: &TestKey) -> RsaPublicKey {
    RsaPublicKey::from_be_bytes(&k.n, &k.e).unwrap()
}

fn uint(b: &[u8]) -> Uint {
    Uint::from_be_bytes(b).unwrap()
}

/// `x^exp mod n` as `k` octets; `None` when `x >= n` (a crafted block must be a real residue).
fn raw(k: &TestKey, x: &[u8], exp: &[u8]) -> Option<Vec<u8>> {
    let n = uint(&k.n);
    let x = uint(x);
    if x >= n {
        return None;
    }
    Some(
        x.mod_exp(&uint(exp), &n)
            .unwrap()
            .to_be_bytes_padded(k.n.len())
            .unwrap(),
    )
}

fn raw_sign(k: &TestKey, em: &[u8]) -> Vec<u8> {
    raw(k, em, &k.d).expect("crafted block must be below the modulus")
}

fn v15_ok(k: &TestKey, alg: HashAlg, d: &[u8], sig: &[u8]) -> bool {
    public(k).verify_pkcs1_v15(alg, d, sig).is_ok()
}

fn pss_ok(k: &TestKey, alg: HashAlg, mgf: HashAlg, salt: usize, d: &[u8], sig: &[u8]) -> bool {
    public(k)
        .verify_pss(&TestHasher, alg, mgf, salt, d, sig)
        .is_ok()
}

/// A DER-correct EM for `alg`, built independently of the crate.
fn em_v15(k: usize, prefix: &[u8], d: &[u8]) -> Vec<u8> {
    let t = [prefix, d].concat();
    let mut em = vec![0, 1];
    em.extend(std::iter::repeat_n(0xff, k - t.len() - 3));
    em.push(0);
    em.extend(t);
    em
}

// ---------------------------------------------------------------- PKCS#1 v1.5, RFC 8017 8.2.2

#[test]
fn v15_control_hand_built_block_verifies() {
    let k = key();
    for alg in ALL_HASHES {
        let d = digest(alg, b"control");
        let em = em_v15(128, alg.digest_info_prefix(), &d);
        assert!(v15_ok(k, alg, &d, &raw_sign(k, &em)));
    }
}

#[test]
fn v15_step1_signature_length_must_be_k() {
    let k = key();
    let d = sha256(b"len");
    let good = private(k).sign_pkcs1_v15(HashAlg::Sha256, &d).unwrap();
    let q = public(k);
    for bad in [
        good[1..].to_vec(),
        [&[0u8][..], &good].concat(),
        [&good[..], &[0u8][..]].concat(),
        good[..64].to_vec(),
        Vec::new(),
    ] {
        assert_eq!(q.verify_pkcs1_v15(HashAlg::Sha256, &d, &bad), Err(BAD_SIG));
    }
    // a signature with a leading zero octet is valid only at full length
    let small = (0u32..4000)
        .map(|i| sha256(&i.to_be_bytes()))
        .find(|dg| private(k).sign_pkcs1_v15(HashAlg::Sha256, dg).unwrap()[0] == 0)
        .unwrap();
    let sig = private(k).sign_pkcs1_v15(HashAlg::Sha256, &small).unwrap();
    q.verify_pkcs1_v15(HashAlg::Sha256, &small, &sig).unwrap();
    assert_eq!(
        q.verify_pkcs1_v15(HashAlg::Sha256, &small, &sig[1..]),
        Err(BAD_SIG)
    );
}

#[test]
fn v15_step2_representative_range() {
    let k = key();
    let q = public(k);
    let d = sha256(b"range");
    let n = uint(&k.n);
    let pad = |u: &Uint| u.to_be_bytes_padded(128).unwrap();
    // s = n - 1 is in range (and not the signature), s = n, n + 1 and 2^1024 - 1 are not
    let n_minus_1 = n.sub(&Uint::one()).unwrap();
    assert_eq!(
        q.verify_pkcs1_v15(HashAlg::Sha256, &d, &pad(&n_minus_1)),
        Err(BAD_SIG)
    );
    for s in [
        pad(&n),
        pad(&n.add(&Uint::one()).unwrap()),
        vec![0xff; 128],
        vec![0; 128],
    ] {
        assert_eq!(q.verify_pkcs1_v15(HashAlg::Sha256, &d, &s), Err(BAD_SIG));
        assert!(
            q.verify_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, 32, &d, &s)
                .is_err()
        );
    }
}

#[test]
fn v15_step4_leading_octets() {
    let k = key();
    let alg = HashAlg::Sha256;
    let d = sha256(b"lead");
    let good = em_v15(128, alg.digest_info_prefix(), &d);
    assert!(v15_ok(k, alg, &d, &raw_sign(k, &good)));
    // first octet, block type, and each of the two octets set to every neighbouring value
    for (pos, val) in [(0, 1), (1, 0), (1, 2), (1, 0xff), (2, 0xfe), (2, 0)] {
        let mut em = good.clone();
        em[pos] = val;
        if let Some(sig) = raw(k, &em, &k.d) {
            assert!(!v15_ok(k, alg, &d, &sig), "em[{pos}] = {val:#x} accepted");
        }
    }
    // PS shorter by one with a zero where the 0xff would be (the separator moved left)
    let mut em = good.clone();
    let sep = 128 - 19 - 32 - 1;
    em[sep] = 0xff;
    em[sep - 1] = 0;
    assert!(!v15_ok(k, alg, &d, &raw_sign(k, &em)));
}

#[test]
fn v15_digestinfo_wrong_hash_or_shape() {
    let k = key();
    let d = sha256(b"digestinfo");
    let ok = HashAlg::Sha256.digest_info_prefix();
    let build = |prefix: &[u8], dg: &[u8]| em_v15(128, prefix, dg);
    // control
    assert!(v15_ok(k, HashAlg::Sha256, &d, &raw_sign(k, &build(ok, &d))));
    // OID of SHA-384 with a 32-octet digest, length octets adjusted to stay self-consistent
    let mut wrong_oid = ok.to_vec();
    wrong_oid[14] = 0x02; // ...04 02 01 -> ...04 02 02
    assert!(!v15_ok(
        k,
        HashAlg::Sha256,
        &d,
        &raw_sign(k, &build(&wrong_oid, &d))
    ));
    // each prefix octet changed in turn
    for i in 0..ok.len() {
        let mut p = ok.to_vec();
        p[i] ^= 0x01;
        assert!(
            !v15_ok(k, HashAlg::Sha256, &d, &raw_sign(k, &build(&p, &d))),
            "prefix octet {i}"
        );
    }
    // a different hash's whole DigestInfo around the same bytes
    for other in [HashAlg::Sha1, HashAlg::Sha384, HashAlg::Sha512] {
        let dg = digest(other, b"digestinfo");
        let sig = raw_sign(k, &build(other.digest_info_prefix(), &dg));
        assert!(v15_ok(k, other, &dg, &sig));
        assert!(!v15_ok(k, HashAlg::Sha256, &d, &sig));
        // the SHA-256 prefix but the other hash's digest bytes, and the reverse
        let mixed = build(ok, &dg);
        assert!(!v15_ok(k, HashAlg::Sha256, &d, &raw_sign(k, &mixed)));
    }
    // missing NULL parameters: 30 2f 30 0b 06 09 <oid> 04 20
    let no_null: Vec<u8> = [&[0x30, 0x2f, 0x30, 0x0b][..], &ok[4..15], &[0x04, 0x20]].concat();
    assert!(!v15_ok(
        k,
        HashAlg::Sha256,
        &d,
        &raw_sign(k, &build(&no_null, &d))
    ));
}

#[test]
fn v15_trailing_garbage_and_short_padding() {
    let k = key();
    let alg = HashAlg::Sha256;
    let d = sha256(b"garbage");
    let prefix = alg.digest_info_prefix();
    for glen in [1usize, 2, 8, 20] {
        // T || garbage, with PS shortened to keep the block k octets long
        let t = [prefix, &d[..]].concat();
        let ps = 128 - 3 - t.len() - glen;
        let mut em = vec![0, 1];
        em.extend(std::iter::repeat_n(0xff, ps));
        em.push(0);
        em.extend(&t);
        em.extend(std::iter::repeat_n(0xaa, glen));
        assert_eq!(em.len(), 128);
        assert!(!v15_ok(k, alg, &d, &raw_sign(k, &em)), "garbage {glen}");
    }
    // PS of 7, 0 and 1 octets (below the minimum of 8): fill the surplus with zero octets
    // between the separator and T, and with 0xff after the 00 01.
    for ps in [0usize, 1, 7] {
        let t = [prefix, &d[..]].concat();
        let mut em = vec![0, 1];
        em.extend(std::iter::repeat_n(0xff, ps));
        em.push(0);
        em.extend(std::iter::repeat_n(0, 128 - 3 - ps - t.len()));
        em.extend(&t);
        assert_eq!(em.len(), 128);
        assert!(!v15_ok(k, alg, &d, &raw_sign(k, &em)), "short ps {ps}");
    }
    // digest of the wrong length is an error, not "valid"
    let sig = private(k).sign_pkcs1_v15(alg, &d).unwrap();
    assert!(public(k).verify_pkcs1_v15(alg, &d[..31], &sig).is_err());
    assert!(
        public(k)
            .verify_pkcs1_v15(alg, &[&d[..], &[0]].concat(), &sig)
            .is_err()
    );
    // the digest of another hash under the right alg name has the wrong length
    assert!(
        public(k)
            .verify_pkcs1_v15(alg, &digest(HashAlg::Sha384, b"x"), &sig)
            .is_err()
    );
}

// ---------------------------------------------------------------- RSASSA-PSS, RFC 8017 8.1.2/9.1.2

fn pss_sig(k: &TestKey, alg: HashAlg, mgf: HashAlg, d: &[u8], salt: &[u8]) -> Vec<u8> {
    private(k).sign_pss(&TestHasher, alg, mgf, d, salt).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn pss_each_step_is_enforced() {
    let k = key();
    let q = public(k);
    let alg = HashAlg::Sha256;
    let d = sha256(b"pss audit");
    let mut rng = Rng(77);
    // control, with salt lengths other than the digest length
    for salt_len in [0usize, 20, 32, 90] {
        let salt = rng.bytes(salt_len);
        let sig = pss_sig(k, alg, alg, &d, &salt);
        assert!(pss_ok(k, alg, alg, salt_len, &d, &sig));
    }
    let salt = rng.bytes(32);
    let sig = pss_sig(k, alg, alg, &d, &salt);
    // wrong length signature
    for bad in [&sig[1..], &sig[..64], &[]] {
        assert_eq!(
            q.verify_pss(&TestHasher, alg, alg, 32, &d, bad),
            Err(BAD_SIG)
        );
    }
    let long = [&[0u8][..], &sig].concat();
    assert_eq!(
        q.verify_pss(&TestHasher, alg, alg, 32, &d, &long),
        Err(BAD_SIG)
    );
    // salt length mismatch, both directions and zero
    for wrong in [0usize, 31, 33, 64] {
        assert_eq!(
            q.verify_pss(&TestHasher, alg, alg, wrong, &d, &sig),
            Err(BAD_SIG),
            "salt_len {wrong}"
        );
    }
    // hash / MGF mismatch
    assert!(!pss_ok(k, alg, HashAlg::Sha384, 32, &d, &sig));
    assert!(!pss_ok(k, alg, HashAlg::Sha1, 32, &d, &sig));
    let d384 = digest(HashAlg::Sha384, b"pss audit");
    assert!(!pss_ok(k, HashAlg::Sha384, alg, 32, &d384, &sig));
    assert!(!pss_ok(
        k,
        HashAlg::Sha384,
        HashAlg::Sha384,
        32,
        &d384,
        &sig
    ));
    // signing with a distinct MGF hash verifies only with that pair
    let sig_m = pss_sig(k, alg, HashAlg::Sha384, &d, &salt);
    assert!(pss_ok(k, alg, HashAlg::Sha384, 32, &d, &sig_m));
    assert!(!pss_ok(k, alg, alg, 32, &d, &sig_m));
    // wrong message digest
    assert!(!pss_ok(k, alg, alg, 32, &sha256(b"other"), &sig));
    // digest of the wrong length for `alg`
    assert!(
        q.verify_pss(&TestHasher, alg, alg, 32, &d[..31], &sig)
            .is_err()
    );
    assert!(
        q.verify_pss(&TestHasher, alg, alg, 32, &d384, &sig)
            .is_err()
    );

    // crafted blocks: recover EM, change one thing, re-sign with the private exponent
    let em = raw(k, &sig, &k.e).unwrap();
    assert_eq!(em.len(), 128);
    let attempts: &[(&str, usize, u8)] = &[
        ("trailer 0xbc -> 0xcc", 127, 0xcc),
        ("trailer 0xbc -> 0x00", 127, 0x00),
        ("trailer 0xbc -> 0xbd", 127, 0xbd),
        ("H bit", 127 - 1, 0x01),
        ("masked DB first octet", 1, 0x01),
        ("masked DB middle octet", 60, 0x01),
    ];
    for &(what, pos, x) in attempts {
        let mut e2 = em.clone();
        if pos == 127 {
            e2[pos] = x;
        } else {
            e2[pos] ^= x;
        }
        if let Some(s2) = raw(k, &e2, &k.d) {
            assert!(!pss_ok(k, alg, alg, 32, &d, &s2), "{what}");
        }
    }
}

#[test]
fn pss_top_bit_above_embits_is_refused() {
    // 1024-bit modulus: emBits = 1023, so the top bit of EM must be zero (RFC 8017 9.1.2 step 6).
    let k = key();
    let alg = HashAlg::Sha256;
    let d = sha256(b"topbit");
    let mut rng = Rng(5);
    let mut hits = 0;
    for _ in 0..40 {
        let salt = rng.bytes(32);
        let sig = pss_sig(k, alg, alg, &d, &salt);
        let mut em = raw(k, &sig, &k.e).unwrap();
        assert_eq!(em[0] & 0x80, 0);
        em[0] |= 0x80;
        if let Some(s2) = raw(k, &em, &k.d) {
            assert!(!pss_ok(k, alg, alg, 32, &d, &s2));
            hits += 1;
        }
    }
    assert!(hits > 0, "no crafted block fit below the modulus");
}

#[test]
#[allow(clippy::too_many_lines)]
fn pss_db_padding_and_separator_are_checked() {
    // Build EM by hand (independent of the crate) with deviations in DB, over the 1024-bit key.
    let k = key();
    let alg = HashAlg::Sha256;
    let d = sha256(b"db");
    let hl = 32usize;
    let em_len = 128usize;
    let mgf = |seed: &[u8], len: usize| -> Vec<u8> {
        let mut out = Vec::new();
        let mut c = 0u32;
        while out.len() < len {
            out.extend(sha256(&[seed, &c.to_be_bytes()].concat()));
            c += 1;
        }
        out.truncate(len);
        out
    };
    let build = |db_plain: &[u8], h_override: Option<&[u8]>| -> Vec<u8> {
        // db_plain is the unmasked DB (em_len - hl - 1 octets)
        let salt_start = db_plain.iter().position(|&b| b == 1);
        let salt = salt_start.map_or(&[][..], |p| &db_plain[p + 1..]);
        let h = sha256(&[&[0u8; 8][..], &d, salt].concat());
        let h = h_override.map_or(h, <[u8]>::to_vec);
        let mask = mgf(&h, db_plain.len());
        let mut masked: Vec<u8> = db_plain.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
        masked[0] &= 0x7f;
        let mut em = masked;
        em.extend(&h);
        em.push(0xbc);
        assert_eq!(em.len(), em_len);
        em
    };
    let salt = [0x5au8; 32];
    let db_len = em_len - hl - 1;
    let mut good = vec![0u8; db_len - 32 - 1];
    good.push(1);
    good.extend(salt);
    // control: hand-built block agrees with the crate
    assert!(pss_ok(
        k,
        alg,
        alg,
        32,
        &d,
        &raw_sign(k, &build(&good, None))
    ));
    // a nonzero octet in the zero padding of DB (first, middle, last)
    for pos in [0usize, 10, db_len - 32 - 2] {
        let mut db = good.clone();
        db[pos] = 0x02;
        assert!(
            !pss_ok(k, alg, alg, 32, &d, &raw_sign(k, &build(&db, None))),
            "pad {pos}"
        );
    }
    // separator 0x01 replaced by 0x00, 0x03 and a second 0x01 moved one place
    for repl in [0x00u8, 0x03] {
        let mut db = good.clone();
        db[db_len - 33] = repl;
        assert!(!pss_ok(
            k,
            alg,
            alg,
            32,
            &d,
            &raw_sign(k, &build(&db, None))
        ));
    }
    // separator one octet early (salt length 33 on the wire) and one late (31)
    let mut early = vec![0u8; db_len - 33 - 1];
    early.push(1);
    early.extend([0x5au8; 33]);
    assert!(!pss_ok(
        k,
        alg,
        alg,
        32,
        &d,
        &raw_sign(k, &build(&early, None))
    ));
    assert!(pss_ok(
        k,
        alg,
        alg,
        33,
        &d,
        &raw_sign(k, &build(&early, None))
    ));
    let mut late = vec![0u8; db_len - 31 - 1];
    late.push(1);
    late.extend([0x5au8; 31]);
    assert!(!pss_ok(
        k,
        alg,
        alg,
        32,
        &d,
        &raw_sign(k, &build(&late, None))
    ));
    // a wrong H' (tampered hash octet) with an otherwise consistent block
    let mut h = sha256(&[&[0u8; 8][..], &d, &salt].concat());
    h[31] ^= 1;
    assert!(!pss_ok(
        k,
        alg,
        alg,
        32,
        &d,
        &raw_sign(k, &build(&good, Some(&h)))
    ));
    // the eight zero octets of M' matter: hash without them (not reachable through the API,
    // but the block below uses a different prefix and must be refused)
    let h_bad = sha256(&[&[1u8; 8][..], &d, &salt].concat());
    assert!(!pss_ok(
        k,
        alg,
        alg,
        32,
        &d,
        &raw_sign(k, &build(&good, Some(&h_bad)))
    ));
}

#[test]
fn pss_modulus_of_1025_bits_uses_one_octet_less() {
    // modBits = 1025 gives emBits = 1024 (a multiple of eight), emLen = 128 = k - 1 (8.1.1 note).
    let k = key1025();
    let q = public(k);
    let bits = q.modulus_bits();
    assert_eq!(bits, 1025);
    let alg = HashAlg::Sha256;
    let d = sha256(b"1025");
    let mut rng = Rng(3);
    for salt_len in [0usize, 32] {
        let salt = rng.bytes(salt_len);
        let sig = pss_sig(k, alg, alg, &d, &salt);
        assert_eq!(sig.len(), bits.div_ceil(8));
        assert!(pss_ok(k, alg, alg, salt_len, &d, &sig));
        assert!(!pss_ok(k, alg, alg, salt_len + 1, &d, &sig));
        // the top bit of the (k-1)-octet EM is not constrained by emBits when emBits % 8 == 0,
        // but a nonzero first octet of the k-octet integer is out of the EM length
        let em = raw(k, &sig, &k.e).unwrap();
        assert_eq!(em[0], 0);
    }
}

#[test]
fn pss_salt_too_long_for_modulus_is_refused() {
    let k = key();
    let q = public(k);
    let alg = HashAlg::Sha512;
    let d = digest(alg, b"salt");
    // emLen = 128; 64 + salt + 2 > 128 when salt > 62
    let salt = vec![7u8; 62];
    let sig = pss_sig(k, alg, alg, &d, &salt);
    assert!(pss_ok(k, alg, alg, 62, &d, &sig));
    assert!(!pss_ok(k, alg, alg, 63, &d, &sig));
    assert!(
        private(k)
            .sign_pss(&TestHasher, alg, alg, &d, &[7u8; 63])
            .is_err()
    );
    assert!(
        q.verify_pss(&TestHasher, alg, alg, usize::MAX / 2, &d, &sig)
            .is_err()
    );
}

// ---------------------------------------------------------------- RSAES-PKCS1-v1_5, 7.2.2 boundaries

#[test]
fn decrypt_boundaries() {
    let k = key();
    let p = private(k);
    let q = p.public_key();
    let n_len = 128;
    // message of the maximum length k - 11 (PS = 8) round-trips; PS of 7 does not exist via the API
    let msg = vec![0x42u8; n_len - 11];
    let ps = vec![0x11u8; 8];
    let ct = q.encrypt_pkcs1_v15(&msg, &ps).unwrap();
    assert_eq!(p.decrypt_pkcs1_v15(&ct).unwrap(), msg);
    let fallback = vec![0xeeu8; n_len - 11];
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&ct, &fallback), msg);
    // empty message
    let ps = vec![0x11u8; n_len - 3];
    let ct0 = q.encrypt_pkcs1_v15(&[], &ps).unwrap();
    assert_eq!(p.decrypt_pkcs1_v15(&ct0).unwrap(), Vec::<u8>::new());
    assert!(q.encrypt_pkcs1_v15(&[0u8; 118], &[1u8; 7]).is_err());
    // crafted EMs with a valid RSA operation: PS of 7 and block types 0/1/3, no separator
    let seal = |em: &[u8]| raw(k, em, &k.e).unwrap();
    let mk = |bt: u8, ps: usize, m: usize| {
        let mut em = vec![0, bt];
        em.extend(std::iter::repeat_n(0x33, ps));
        em.push(0);
        em.extend(std::iter::repeat_n(0x44, m));
        em
    };
    assert!(p.decrypt_pkcs1_v15(&seal(&mk(2, 8, 128 - 11))).is_ok());
    assert!(p.decrypt_pkcs1_v15(&seal(&mk(2, 7, 128 - 10))).is_err());
    assert!(p.decrypt_pkcs1_v15(&seal(&mk(1, 8, 128 - 11))).is_err());
    assert!(p.decrypt_pkcs1_v15(&seal(&mk(3, 8, 128 - 11))).is_err());
    let mut no_sep = mk(2, 8, 128 - 11);
    no_sep[10] = 0x44;
    assert!(p.decrypt_pkcs1_v15(&seal(&no_sep)).is_err());
    let mut first = mk(2, 8, 128 - 11);
    first[0] = 1;
    assert!(p.decrypt_pkcs1_v15(&seal(&first)).is_err());
    // ciphertext of the wrong length or >= n
    assert!(p.decrypt_pkcs1_v15(&ct[1..]).is_err());
    assert!(p.decrypt_pkcs1_v15(&[&ct[..], &[0][..]].concat()).is_err());
    assert!(p.decrypt_pkcs1_v15(&k.n).is_err());
    assert!(p.decrypt_pkcs1_v15(&[0xff; 128]).is_err());
    // fixed variant: fallback is returned on a defect, and must be exactly the fallback
    let fb = vec![0xeeu8; 48];
    let good48 = q
        .encrypt_pkcs1_v15(&[0x42; 48], &[0x11u8; 128 - 48 - 3])
        .unwrap();
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&good48, &fb), vec![0x42; 48]);
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&good48[1..], &fb), fb);
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&k.n, &fb), fb);
    // a message of the wrong length for the expected one (47 where 48 expected) -> fallback
    let short = q
        .encrypt_pkcs1_v15(&[0x42; 47], &[0x11u8; 128 - 47 - 3])
        .unwrap();
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&short, &fb), fb);
    // PS containing a zero (the separator moves left) -> fallback; one nonzero byte in each place
    for (pos, v) in [(0usize, 1u8), (1, 1), (2, 0), (50, 0), (79, 1)] {
        let mut em = [&[0u8, 2][..], &[0x11u8; 128 - 48 - 3], &[0], &[0x42; 48]].concat();
        em[pos] = v;
        let ct = seal(&em);
        assert_eq!(p.decrypt_pkcs1_v15_fixed(&ct, &fb), fb, "pos {pos}");
    }
    // PS of exactly 8 with 48-byte message needs k = 59: not representable here, but the
    // largest message accepted by the fixed variant is k - 11
    assert_eq!(
        p.decrypt_pkcs1_v15_fixed(&q.encrypt_pkcs1_v15(&msg, &[0x11; 8]).unwrap(), &fallback),
        msg
    );
    // fallback longer than k - 11 is returned as is
    let huge = vec![9u8; 118];
    assert_eq!(p.decrypt_pkcs1_v15_fixed(&ct, &huge), huge);
}

// ---------------------------------------------------------------- key validation boundaries

#[test]
fn key_validation_boundaries() {
    let k = key();
    let n = uint(&k.n);
    // exponent boundary values
    let ok = |e: &Uint| RsaPublicKey::new(n.clone(), e.clone());
    assert!(ok(&Uint::from_u64(3)).is_ok());
    assert!(ok(&Uint::from_u64(65537)).is_ok());
    for bad in [0u64, 1, 2, 4, 65536] {
        assert!(ok(&Uint::from_u64(bad)).is_err(), "e = {bad}");
    }
    // e = n - 2 (n is odd, so n - 2 is odd) is below n: structurally a key since the exponent ceiling became a policy
    assert!(ok(&n.sub(&Uint::from_u64(2)).unwrap()).is_ok());
    // e = n is not below n
    assert!(ok(&n).is_err());
    // 256-bit and 257-bit odd exponents are both accepted
    let e256 = Uint::one().shl(255).unwrap().add(&Uint::one()).unwrap();
    let e257 = Uint::one().shl(256).unwrap().add(&Uint::one()).unwrap();
    assert!(ok(&e256).is_ok());
    assert!(ok(&e257).is_ok());
    // exponent equal to the modulus is refused even when it is small: use a tiny-exponent check
    // through the private key path: d must be odd and below n
    assert!(RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.n).is_err());
    let d_even = uint(&k.d).add(&Uint::one()).unwrap();
    assert!(RsaPrivateKey::from_be_bytes(&k.n, &k.e, &d_even.to_be_bytes()).is_err());
    let d_n_minus = n.sub(&Uint::from_u64(2)).unwrap();
    assert!(RsaPrivateKey::from_be_bytes(&k.n, &k.e, &d_n_minus.to_be_bytes()).is_ok());
    // modulus: 1023 bits and 1024 bits accepted, even refused
    let m1023 = Uint::one().shl(1022).unwrap().add(&Uint::one()).unwrap();
    assert!(RsaPublicKey::new(m1023, Uint::from_u64(3)).is_ok());
    let m1024 = Uint::one().shl(1023).unwrap().add(&Uint::one()).unwrap();
    assert!(RsaPublicKey::new(m1024.clone(), Uint::from_u64(3)).is_ok());
    let even = m1024.add(&Uint::one()).unwrap();
    assert_eq!(
        RsaPublicKey::new(even, Uint::from_u64(3)),
        Err(Error::Invalid("rsa modulus is even"))
    );
    // largest modulus (16384 bits) accepted, 16385 refused
    let big = Uint::one().shl(16383).unwrap().add(&Uint::one()).unwrap();
    assert!(RsaPublicKey::new(big, Uint::from_u64(65537)).is_ok());
    let bigger = Uint::one().shl(16384).unwrap().add(&Uint::one()).unwrap();
    assert!(RsaPublicKey::new(bigger, Uint::from_u64(65537)).is_err());
    // conventional exponent boundary
    assert!(
        RsaPublicKey::new(m1024.clone(), Uint::from_u64(65537))
            .unwrap()
            .has_conventional_exponent()
    );
    assert!(
        !RsaPublicKey::new(m1024, Uint::from_u64(65535))
            .unwrap()
            .has_conventional_exponent()
    );
    // modulus_len for a 1025..1032-bit modulus is 129
    let m1025 = Uint::one().shl(1024).unwrap().add(&Uint::one()).unwrap();
    let key = RsaPublicKey::new(m1025, Uint::from_u64(3)).unwrap();
    assert_eq!((key.modulus_bits(), key.modulus_len()), (1025, 129));
}

#[test]
fn encrypt_padding_string_checks() {
    let k = key();
    let q = public(k);
    let msg = [5u8; 20];
    let n_ps = 128 - 20 - 3;
    assert!(q.encrypt_pkcs1_v15(&msg, &vec![9u8; n_ps]).is_ok());
    assert!(q.encrypt_pkcs1_v15(&msg, &vec![9u8; n_ps - 1]).is_err());
    assert!(q.encrypt_pkcs1_v15(&msg, &vec![9u8; n_ps + 1]).is_err());
    let mut ps = vec![9u8; n_ps];
    ps[n_ps - 1] = 0;
    assert!(q.encrypt_pkcs1_v15(&msg, &ps).is_err());
    // message length boundary k - 11
    assert!(q.encrypt_pkcs1_v15(&[1u8; 117], &[9u8; 8]).is_ok());
    assert_eq!(
        q.encrypt_pkcs1_v15(&[1u8; 118], &[9u8; 7]),
        Err(Error::TooLong("message for rsa encryption"))
    );
    // output is the full k octets even when the integer is small
    let ct = q.encrypt_pkcs1_v15(&msg, &vec![9u8; n_ps]).unwrap();
    assert_eq!(ct.len(), 128);
}

#[test]
fn debug_and_signing_edges() {
    let k = key();
    let p = private(k);
    let d = sha256(b"edge");
    // wrong digest length at the signer
    assert!(p.sign_pkcs1_v15(HashAlg::Sha256, &d[..31]).is_err());
    assert!(
        p.sign_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, &d[..31], &[])
            .is_err()
    );
    // debug of a public key shows the size and no more than the exponent
    let s = format!("{:?}", p.public_key());
    assert!(s.contains("1024"));
    // digest_len values and prefix lengths are self-consistent (DER length octet = len - 2 + digest)
    for alg in ALL_HASHES {
        let pre = alg.digest_info_prefix();
        assert_eq!(usize::from(pre[1]), pre.len() - 2 + alg.digest_len());
        assert_eq!(usize::from(*pre.last().unwrap()), alg.digest_len());
    }
    assert_eq!(
        [
            HashAlg::Sha1,
            HashAlg::Sha256,
            HashAlg::Sha384,
            HashAlg::Sha512
        ]
        .map(HashAlg::digest_len),
        [20, 32, 48, 64]
    );
}

// ---------------------------------------------------------------- killers for first-pass survivors

#[test]
fn digest_info_prefixes_are_the_rfc_octets() {
    // RFC 8017 section 9.2 note 1 (read through rfc_read, cite RFC 8017 section 9.2), copied by
    // hand so that the tests above, which build blocks from the crate's own prefix, are not circular.
    let sha1 = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    let sha256 = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let sha384 = [
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        0x05, 0x00, 0x04, 0x30,
    ];
    let sha512 = [
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        0x05, 0x00, 0x04, 0x40,
    ];
    assert_eq!(HashAlg::Sha1.digest_info_prefix(), &sha1[..]);
    assert_eq!(HashAlg::Sha256.digest_info_prefix(), &sha256[..]);
    assert_eq!(HashAlg::Sha384.digest_info_prefix(), &sha384[..]);
    assert_eq!(HashAlg::Sha512.digest_info_prefix(), &sha512[..]);
}

#[test]
fn over_long_digest_is_an_error_not_a_mismatch() {
    let k = key();
    let long = [0x11u8; 33];
    let msg = Error::Invalid("digest length does not match the hash");
    let sig = vec![1u8; 128];
    assert_eq!(
        public(k).verify_pkcs1_v15(HashAlg::Sha256, &long, &sig),
        Err(msg)
    );
    assert_eq!(
        public(k).verify_pss(
            &TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            32,
            &long,
            &sig
        ),
        Err(msg)
    );
    assert_eq!(private(k).sign_pkcs1_v15(HashAlg::Sha256, &long), Err(msg));
    assert_eq!(
        private(k).sign_pss(&TestHasher, HashAlg::Sha256, HashAlg::Sha256, &long, &[]),
        Err(msg)
    );
}

#[test]
fn bignum_work_size_boundaries_are_exact() {
    use cryptokit::bignum::WORK_BITS;
    // shl: a result of exactly WORK_BITS bits is allowed, one more is not
    let one = Uint::one();
    assert_eq!(one.shl(WORK_BITS - 1).unwrap().bits(), WORK_BITS);
    assert!(one.shl(WORK_BITS).is_err());
    // mul: 2^16384 (16385 bits) * 2^16383 (16384 bits) = 2^32767 has exactly WORK_BITS bits
    let a = one.shl(WORK_BITS / 2).unwrap();
    let b = one.shl(WORK_BITS / 2 - 1).unwrap();
    assert_eq!(a.mul(&b).unwrap().bits(), WORK_BITS);
    assert!(a.mul(&a).is_err());
}

#[test]
fn zero_result_is_reduced_to_zero_not_the_modulus() {
    // p^2 with p = 2^521 - 1: p^2 mod p^2 = 0 must come back as 0, never as the modulus.
    let p = Uint::one().shl(521).unwrap().sub(&Uint::one()).unwrap();
    let n = p.mul(&p).unwrap();
    let two = Uint::from_u64(2);
    assert!(p.mod_exp(&two, &n).unwrap().is_zero());
    assert!(p.mod_exp_secret(&two, &n).unwrap().is_zero());
    let big = p.mul(&Uint::from_u64(3)).unwrap();
    assert!(big.mod_exp(&two, &n).unwrap() < n);
}

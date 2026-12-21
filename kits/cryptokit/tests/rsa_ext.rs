//! RSAES-OAEP, raw RSA, Chinese-remainder keys, key generation and the wider hash set of `rsa::HashAlg`.
//!
//! Evidence here: a table made by python `cryptography` (OpenSSL) as a clearly labelled oracle
//! (`tests/data/rsa_ext_oracle.tsv`, made by `tests/data/rsa_ext_oracle.py`); an independent encoder of EME-OAEP and of
//! `DigestInfo` written in this file from RFC 8017 and the OIDs, so that the crate is not only checked against itself;
//! the Manger-style battery (every way an OAEP block can be wrong gives the same error); equivalence of the CRT path
//! with the plain `d` path on edge inputs; the rejections of the component constructors; key generation at odd sizes.
//! The Wycheproof files are in `tests/wycheproof_rsa.rs`.
#![cfg(all(
    feature = "rsa",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "md2",
    feature = "md5"
))]
#![allow(clippy::many_single_char_names)]

#[path = "common/rsa_hashes.rs"]
mod hashes;

use cryptokit::error::Error;
use cryptokit::policy::{Alg, AlgSet, Policy};
use cryptokit::random::{Random, RandomError};
use cryptokit::rsa::{HashAlg, RsaKeyGenError, RsaPrivateKey, RsaPublicKey};
use hashes::{AllHasher, EVERY_HASH, SplitMix, digest};
use std::sync::OnceLock;

const BAD: Error = Error::Invalid("rsa decryption error");

fn be(hex: &str) -> Vec<u8> {
    let hex = if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex.to_string()
    };
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hash_named(name: &str) -> HashAlg {
    match name {
        "sha1" => HashAlg::Sha1,
        "sha224" => HashAlg::Sha224,
        "sha256" => HashAlg::Sha256,
        "sha384" => HashAlg::Sha384,
        "sha512" => HashAlg::Sha512,
        "sha512_224" => HashAlg::Sha512_224,
        "sha512_256" => HashAlg::Sha512_256,
        "sha3_224" => HashAlg::Sha3_224,
        "sha3_256" => HashAlg::Sha3_256,
        "sha3_384" => HashAlg::Sha3_384,
        "sha3_512" => HashAlg::Sha3_512,
        other => panic!("unknown hash {other}"),
    }
}

#[derive(Clone)]
struct Components {
    n: Vec<u8>,
    e: Vec<u8>,
    d: Vec<u8>,
    p: Vec<u8>,
    q: Vec<u8>,
    dp: Vec<u8>,
    dq: Vec<u8>,
    qinv: Vec<u8>,
}

impl Components {
    fn from_hex(f: &[&str]) -> Self {
        Self {
            n: be(f[0]),
            e: be(f[1]),
            d: be(f[2]),
            p: be(f[3]),
            q: be(f[4]),
            dp: be(f[5]),
            dq: be(f[6]),
            qinv: be(f[7]),
        }
    }
    /// The key with its components: the CRT path.
    fn crt(&self) -> RsaPrivateKey {
        RsaPrivateKey::from_components_be_bytes(
            &self.n, &self.e, &self.d, &self.p, &self.q, &self.dp, &self.dq, &self.qinv,
        )
        .unwrap()
    }
    /// The key with `d` only: the plain path.
    fn plain(&self) -> RsaPrivateKey {
        RsaPrivateKey::from_be_bytes(&self.n, &self.e, &self.d).unwrap()
    }
}

struct Oracle {
    keys: Vec<(String, Components)>,
    oaep: Vec<[String; 6]>,
    pkcs1: Vec<[String; 4]>,
    pss: Vec<[String; 5]>,
}

fn oracle() -> &'static Oracle {
    static O: OnceLock<Oracle> = OnceLock::new();
    O.get_or_init(|| {
        let text = include_str!("data/rsa_ext_oracle.tsv");
        let mut o = Oracle {
            keys: vec![],
            oaep: vec![],
            pkcs1: vec![],
            pss: vec![],
        };
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = line.split('\t').collect();
            let owned = |r: &[&str]| r.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
            match f[0] {
                "key" => o
                    .keys
                    .push((f[1].to_string(), Components::from_hex(&f[2..]))),
                "oaep" => o.oaep.push(owned(&f[1..]).try_into().unwrap()),
                "pkcs1" => o.pkcs1.push(owned(&f[1..]).try_into().unwrap()),
                "pss" => o.pss.push(owned(&f[1..]).try_into().unwrap()),
                other => panic!("unknown row {other}"),
            }
        }
        o
    })
}

fn oracle_key(name: &str) -> &'static Components {
    &oracle().keys.iter().find(|(n, _)| n == name).unwrap().1
}

#[test]
fn the_oracle_table_is_read_in_full() {
    let o = oracle();
    assert_eq!(o.keys.len(), 3);
    assert!(o.oaep.len() >= 40 && o.pkcs1.len() >= 30 && o.pss.len() >= 90);
}

/// OAEP ciphertexts of OpenSSL decrypt here (CRT, plain and recovered-factor keys alike), with every hash OpenSSL
/// offers for OAEP, labels, and an MGF1 hash that differs from the label hash.
#[test]
fn oracle_oaep_ciphertexts_decrypt() {
    for [key, hash, mgf, label, msg, ct] in &oracle().oaep {
        let c = oracle_key(key);
        let (alg, mgf_alg) = (hash_named(hash), hash_named(mgf));
        let (label, msg, ct) = (be(label), be(msg), be(ct));
        for k in [
            c.crt(),
            c.plain(),
            RsaPrivateKey::from_be_bytes_with_factors(&c.n, &c.e, &c.d).unwrap(),
        ] {
            assert_eq!(
                k.decrypt_oaep(&AllHasher, alg, mgf_alg, &label, &ct)
                    .unwrap(),
                msg,
                "{key} {hash}/{mgf}"
            );
        }
    }
}

/// Our ciphertext is the oracle's when the seed is the same: recover the seed from the oracle ciphertext
/// independently (the test's own decoder), re-encrypt with it, and compare octet for octet.
#[test]
fn oaep_encryption_reproduces_the_oracle_ciphertext_from_its_seed() {
    for [key, hash, mgf, label, msg, ct] in &oracle().oaep {
        let c = oracle_key(key);
        let (alg, mgf_alg) = (hash_named(hash), hash_named(mgf));
        let (label, msg, ct) = (be(label), be(msg), be(ct));
        let em = c.plain().decrypt_raw(&ct).unwrap();
        let hlen = alg.digest_len();
        let masked_seed = &em[1..=hlen];
        let masked_db = &em[hlen + 1..];
        let seed_mask = mgf1(mgf_alg, masked_db, hlen);
        let seed: Vec<u8> = masked_seed
            .iter()
            .zip(&seed_mask)
            .map(|(a, b)| a ^ b)
            .collect();
        let public = RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap();
        let mine = public
            .encrypt_oaep(&AllHasher, alg, mgf_alg, &label, &msg, &seed)
            .unwrap();
        assert_eq!(mine, ct, "{key} {hash}/{mgf}");
    }
}

/// PKCS #1 v1.5 signatures are deterministic: ours equal OpenSSL's for every hash it offers, from the CRT key and
/// from the plain key, and they verify.
#[test]
fn oracle_pkcs1_signatures_are_reproduced() {
    for [key, hash, msg, sig] in &oracle().pkcs1 {
        let c = oracle_key(key);
        let alg = hash_named(hash);
        let (msg, sig) = (be(msg), be(sig));
        let dg = digest(alg, &msg);
        for k in [c.crt(), c.plain()] {
            assert_eq!(k.sign_pkcs1_v15(alg, &dg).unwrap(), sig, "{key} {hash}");
        }
        c.crt()
            .public_key()
            .verify_pkcs1_v15(alg, &dg, &sig)
            .unwrap();
    }
}

/// PSS signatures of OpenSSL (MGF1 with the same hash, salt of 0, 7 and the digest length) verify here.
#[test]
fn oracle_pss_signatures_verify() {
    for [key, hash, salt, msg, sig] in &oracle().pss {
        let c = oracle_key(key);
        let alg = hash_named(hash);
        let (salt, msg, sig) = (salt.parse::<usize>().unwrap(), be(msg), be(sig));
        let dg = digest(alg, &msg);
        let public = RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap();
        public
            .verify_pss(&AllHasher, alg, alg, salt, &dg, &sig)
            .unwrap_or_else(|e| panic!("{key} {hash} salt {salt}: {e:?}"));
        // a different salt length is refused
        assert!(
            public
                .verify_pss(&AllHasher, alg, alg, salt + 1, &dg, &sig)
                .is_err()
        );
    }
}

// ---- an independent EME-OAEP encoder (RFC 8017 section 7.1.1 and B.2.1), for the mutation batteries ----

fn mgf1(alg: HashAlg, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 0u32;
    while out.len() < len {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&digest(alg, &input));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// The encoded message EM for `k` octets, with the pieces a test may corrupt.
struct Em {
    y: u8,
    lhash: Vec<u8>,
    ps_len: usize,
    ps_fill: u8,
    separator: u8,
    msg: Vec<u8>,
}

impl Em {
    fn proper(alg: HashAlg, label: &[u8], msg: &[u8], k: usize) -> Self {
        let hlen = alg.digest_len();
        Self {
            y: 0,
            lhash: digest(alg, label),
            ps_len: k - msg.len() - 2 * hlen - 2,
            ps_fill: 0,
            separator: 1,
            msg: msg.to_vec(),
        }
    }
    fn encode(&self, alg: HashAlg, mgf_alg: HashAlg, seed: &[u8]) -> Vec<u8> {
        let mut db = self.lhash.clone();
        db.extend(std::iter::repeat_n(self.ps_fill, self.ps_len));
        db.push(self.separator);
        db.extend_from_slice(&self.msg);
        let mask = mgf1(mgf_alg, seed, db.len());
        let masked_db: Vec<u8> = db.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
        let seed_mask = mgf1(mgf_alg, &masked_db, alg.digest_len());
        let masked_seed: Vec<u8> = seed.iter().zip(&seed_mask).map(|(a, b)| a ^ b).collect();
        let mut em = vec![self.y];
        em.extend(masked_seed);
        em.extend(masked_db);
        em
    }
}

fn seed_for(alg: HashAlg, salt: u8) -> Vec<u8> {
    (0..alg.digest_len())
        .map(|i| u8::try_from(i).unwrap().wrapping_mul(31).wrapping_add(salt))
        .collect()
}

/// Every hash, in three MGF1 roles, with and without a label, at the longest message and at zero length: the
/// crate's encryption equals the test's own encoder, and decryption inverts it.
#[test]
fn oaep_round_trip_and_agreement_with_the_independent_encoder() {
    let c = oracle_key("k2048");
    let (key, public) = (c.crt(), RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap());
    let k = public.modulus_len();
    let usable: Vec<HashAlg> = EVERY_HASH.into_iter().filter(|a| !a.is_shake()).collect();
    for &alg in &usable {
        for &mgf_alg in &[alg, HashAlg::Sha1, HashAlg::Sha256] {
            for label in [&b""[..], b"a label"] {
                let max = public.oaep_max_message_len(alg).unwrap();
                assert_eq!(max, k - 2 * alg.digest_len() - 2);
                for msg in [vec![], b"x".to_vec(), vec![0xa5; max]] {
                    let seed = seed_for(alg, 3);
                    let ct = public
                        .encrypt_oaep(&AllHasher, alg, mgf_alg, label, &msg, &seed)
                        .unwrap();
                    let em = Em::proper(alg, label, &msg, k).encode(alg, mgf_alg, &seed);
                    assert_eq!(ct, public.encrypt_raw(&em).unwrap(), "{alg:?}/{mgf_alg:?}");
                    assert_eq!(
                        key.decrypt_oaep(&AllHasher, alg, mgf_alg, label, &ct)
                            .unwrap(),
                        msg
                    );
                }
            }
        }
    }
}

#[test]
fn oaep_length_and_argument_errors() {
    let c = oracle_key("k1024");
    let public = RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap();
    let alg = HashAlg::Sha256;
    let seed = seed_for(alg, 0);
    let max = public.oaep_max_message_len(alg).unwrap();
    assert_eq!(max, 128 - 66);
    assert!(
        public
            .encrypt_oaep(&AllHasher, alg, alg, b"", &vec![0; max], &seed)
            .is_ok()
    );
    assert!(matches!(
        public.encrypt_oaep(&AllHasher, alg, alg, b"", &vec![0; max + 1], &seed),
        Err(Error::TooLong(_))
    ));
    for bad in [0usize, 31, 33, 64] {
        assert!(matches!(
            public.encrypt_oaep(&AllHasher, alg, alg, b"", b"m", &vec![7; bad]),
            Err(Error::Invalid(_))
        ));
    }
    // SHA-512 needs 130 octets and a 1024-bit key has 128
    assert_eq!(public.oaep_max_message_len(HashAlg::Sha512), None);
    assert!(matches!(
        public.encrypt_oaep(
            &AllHasher,
            HashAlg::Sha512,
            HashAlg::Sha512,
            b"",
            b"",
            &[0; 64]
        ),
        Err(Error::TooLong(_))
    ));
    // SHAKE has no OAEP
    for shake in [HashAlg::Shake128, HashAlg::Shake256] {
        assert!(matches!(
            public.encrypt_oaep(&AllHasher, shake, alg, b"", b"", &seed),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            c.crt().decrypt_oaep(&AllHasher, alg, shake, b"", &[0; 128]),
            Err(Error::Unsupported(_))
        ));
    }
}

/// Manger's attack needs to tell "the first octet is not zero" from "the rest is wrong". Every way the block can be
/// wrong, built with the independent encoder and encrypted raw, gives the one error, for the hash pairs in the list.
#[test]
fn every_malformed_oaep_block_gives_the_same_error() {
    let c = oracle_key("k2048");
    let (key, public) = (c.crt(), RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap());
    let k = public.modulus_len();
    for (alg, mgf_alg) in [
        (HashAlg::Sha256, HashAlg::Sha256),
        (HashAlg::Sha1, HashAlg::Sha256),
        (HashAlg::Sha3_256, HashAlg::Sha3_256),
        (HashAlg::Md5, HashAlg::Md5),
    ] {
        let seed = seed_for(alg, 9);
        let label = b"label";
        let msg = b"attack at dawn";
        let ok = |em: &Em| {
            let ct = public.encrypt_raw(&em.encode(alg, mgf_alg, &seed)).unwrap();
            key.decrypt_oaep(&AllHasher, alg, mgf_alg, label, &ct)
        };
        assert_eq!(ok(&Em::proper(alg, label, msg, k)).unwrap(), msg);
        let mutate = |f: &dyn Fn(&mut Em)| {
            let mut e = Em::proper(alg, label, msg, k);
            f(&mut e);
            e
        };
        let cases: Vec<(&str, Em)> = vec![
            ("Y = 1", mutate(&|e| e.y = 1)),
            ("Y = 0x80", mutate(&|e| e.y = 0x80)),
            ("first octet of lHash", mutate(&|e| e.lhash[0] ^= 1)),
            (
                "last octet of lHash",
                mutate(&|e| *e.lhash.last_mut().unwrap() ^= 0x80),
            ),
            ("separator 0x00", mutate(&|e| e.separator = 0)),
            ("separator 0x02", mutate(&|e| e.separator = 2)),
            ("PS of 0xff", mutate(&|e| e.ps_fill = 0xff)),
            (
                "no 0x01 anywhere",
                mutate(&|e| {
                    e.msg = vec![];
                    e.ps_len += msg.len();
                    e.separator = 0;
                }),
            ),
            ("another label", Em::proper(alg, b"other", msg, k)),
        ];
        for (name, em) in &cases {
            assert_eq!(ok(em), Err(BAD), "{alg:?}/{mgf_alg:?}: {name}");
        }
        // the first 0x01 ends the padding: a message that itself holds 0x01 is not a malformed block
        let two = Em::proper(alg, label, &[1, 1, 1, 2], k);
        assert_eq!(ok(&two).unwrap(), [1, 1, 1, 2]);
        // PS of 0x01 is just a longer message after an early separator, which RFC 8017 7.1.2 step 3.g accepts
        let ones = mutate(&|e| e.ps_fill = 1);
        assert_eq!(ok(&ones).unwrap().len(), k - 2 * alg.digest_len() - 2);
    }
}

#[test]
fn every_wrong_ciphertext_gives_the_same_error() {
    let c = oracle_key("k1024");
    let (key, public) = (c.crt(), RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap());
    let alg = HashAlg::Sha256;
    let ct = public
        .encrypt_oaep(&AllHasher, alg, alg, b"", b"hello", &seed_for(alg, 1))
        .unwrap();
    assert_eq!(
        key.decrypt_oaep(&AllHasher, alg, alg, b"", &ct).unwrap(),
        b"hello"
    );
    assert_eq!(key.decrypt_oaep(&AllHasher, alg, alg, b"x", &ct), Err(BAD));
    assert_eq!(
        key.decrypt_oaep(&AllHasher, HashAlg::Sha1, alg, b"", &ct),
        Err(BAD)
    );
    assert_eq!(
        key.decrypt_oaep(&AllHasher, alg, HashAlg::Sha1, b"", &ct),
        Err(BAD)
    );
    // wrong length, empty, too long, not below n, zero, one, n itself
    assert_eq!(
        key.decrypt_oaep(&AllHasher, alg, alg, b"", &ct[1..]),
        Err(BAD)
    );
    assert_eq!(key.decrypt_oaep(&AllHasher, alg, alg, b"", &[]), Err(BAD));
    let mut long = vec![0u8];
    long.extend_from_slice(&ct);
    assert_eq!(key.decrypt_oaep(&AllHasher, alg, alg, b"", &long), Err(BAD));
    assert_eq!(key.decrypt_oaep(&AllHasher, alg, alg, b"", &c.n), Err(BAD));
    assert_eq!(
        key.decrypt_oaep(&AllHasher, alg, alg, b"", &[0xff; 128]),
        Err(BAD)
    );
    assert_eq!(
        key.decrypt_oaep(&AllHasher, alg, alg, b"", &[0; 128]),
        Err(BAD)
    );
    let mut one = [0u8; 128];
    one[127] = 1;
    assert_eq!(key.decrypt_oaep(&AllHasher, alg, alg, b"", &one), Err(BAD));
    // a modulus too short for the hash is the same error on decryption
    assert_eq!(
        key.decrypt_oaep(&AllHasher, HashAlg::Sha512, HashAlg::Sha512, b"", &ct),
        Err(BAD)
    );
    // the ciphertext is exactly `k` octets: one with its leading zero octet taken off is refused, though its value is the
    // same (RFC 8017 7.1.2 step 1.b)
    let em_of = |salt: u8| {
        let seed = seed_for(alg, salt);
        public
            .encrypt_oaep(&AllHasher, alg, alg, b"", b"zero", &seed)
            .unwrap()
    };
    let with_zero = (0..=255u8)
        .map(em_of)
        .find(|c| c[0] == 0)
        .expect("a ciphertext starting with a zero octet among 256 seeds");
    assert_eq!(
        key.decrypt_oaep(&AllHasher, alg, alg, b"", &with_zero)
            .unwrap(),
        b"zero"
    );
    assert_eq!(
        key.decrypt_oaep(&AllHasher, alg, alg, b"", &with_zero[1..]),
        Err(BAD)
    );
    // every single-bit flip of the ciphertext (1024 of them)
    for bit in 0..ct.len() * 8 {
        let mut m = ct.clone();
        m[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            key.decrypt_oaep(&AllHasher, alg, alg, b"", &m),
            Err(BAD),
            "bit {bit}"
        );
    }
}

/// The CRT key and the plain key agree on every outcome, good or bad (the trace of the Montgomery code is checked in
/// the crate's unit tests).
#[test]
fn crt_and_plain_keys_decrypt_alike() {
    let c = oracle_key("k1024");
    let (crt, plain) = (c.crt(), c.plain());
    let alg = HashAlg::Sha1;
    let public = RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap();
    let ct = public
        .encrypt_oaep(&AllHasher, alg, alg, b"", b"m", &seed_for(alg, 2))
        .unwrap();
    for bit in 0..64 {
        let mut m = ct.clone();
        m[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            crt.decrypt_oaep(&AllHasher, alg, alg, b"", &m),
            plain.decrypt_oaep(&AllHasher, alg, alg, b"", &m)
        );
    }
}

#[test]
fn raw_rsa_round_trips_and_checks_its_input() {
    let c = oracle_key("k1024");
    let (key, public) = (c.crt(), RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap());
    for m in [
        vec![0u8],
        vec![1],
        b"short".to_vec(),
        vec![0x7f; 100],
        vec![0; 128],
    ] {
        let ct = public.encrypt_raw(&m).unwrap();
        assert_eq!(ct.len(), 128);
        let back = key.decrypt_raw(&ct).unwrap();
        assert_eq!(back.len(), 128, "the result has the width of the modulus");
        let start = back.len() - m.len();
        assert_eq!(&back[start..], &m[..]);
        assert!(back[..start].iter().all(|b| *b == 0));
    }
    // m must be below n
    assert!(public.encrypt_raw(&c.n).is_err());
    assert!(public.encrypt_raw(&[0xff; 128]).is_err());
    assert!(key.decrypt_raw(&c.n).is_err());
    let mut n_minus_1 = c.n.clone();
    *n_minus_1.last_mut().unwrap() -= 1;
    assert_eq!(
        key.decrypt_raw(&public.encrypt_raw(&n_minus_1).unwrap())
            .unwrap(),
        n_minus_1
    );
}

// ---- Chinese-remainder keys ----

fn mersenne(swapped: bool) -> Components {
    if swapped {
        Components::from_hex(&[
            "3ffffffffffffffdffffffe000000000000001",
            "10001",
            "87ff780087ff77f80807f770088ff770089",
            "1ffffffffffffffffffffff",
            "1fffffffffffffff",
            "17f80807f7f80807f7f807f",
            "1777888877778887",
            "16b5ad6b6b5ad6b6b5ad6b5",
        ])
    } else {
        Components::from_hex(&[
            "3ffffffffffffffdffffffe000000000000001",
            "10001",
            "87ff780087ff77f80807f770088ff770089",
            "1fffffffffffffff",
            "1ffffffffffffffffffffff",
            "1777888877778887",
            "17f80807f7f80807f7f807f",
            "94a529494a52949",
        ])
    }
}

fn small_key(swapped: bool) -> Components {
    if swapped {
        Components::from_hex(&["ca1", "11", "19d", "35", "3d", "31", "35", "14"])
    } else {
        Components::from_hex(&["ca1", "11", "19d", "3d", "35", "35", "31", "26"])
    }
}

fn edge_inputs(c: &Components) -> Vec<Vec<u8>> {
    use cryptokit::bignum::Uint;
    let n = Uint::from_be_bytes(&c.n).unwrap();
    let p = Uint::from_be_bytes(&c.p).unwrap();
    let q = Uint::from_be_bytes(&c.q).unwrap();
    let one = Uint::one();
    let mut v: Vec<Uint> = vec![Uint::from_u64(0), Uint::from_u64(1), Uint::from_u64(2)];
    v.push(n.sub(&one).unwrap());
    v.push(n.sub(&Uint::from_u64(2)).unwrap());
    for f in [&p, &q] {
        v.push(f.clone());
        v.push(f.sub(&one).unwrap());
        v.push(f.add(&one).unwrap());
        for m in 2..6u64 {
            v.push(f.mul(&Uint::from_u64(m)).unwrap());
        }
    }
    v.into_iter()
        .filter(|x| *x < n)
        .map(|x| x.to_be_bytes_padded(c.n.len()).unwrap())
        .collect()
}

/// The CRT path and the plain path give the same result for every input, including the multiples of a prime, 0, 1,
/// `n - 1`, with `p < q` and `p > q`, with prime factors of different widths.
#[test]
fn the_crt_path_equals_the_plain_path_on_edge_inputs() {
    for c in [
        mersenne(false),
        mersenne(true),
        small_key(false),
        small_key(true),
        oracle_key("k1024").clone(),
    ] {
        let (crt, plain) = (c.crt(), c.plain());
        assert!(crt.has_crt() && !plain.has_crt());
        let inputs = edge_inputs(&c);
        assert!(inputs.len() >= 8);
        for input in inputs {
            assert_eq!(
                crt.decrypt_raw(&input).unwrap(),
                plain.decrypt_raw(&input).unwrap(),
                "{input:02x?}"
            );
        }
    }
}

#[test]
fn small_and_swapped_keys_round_trip() {
    // the text-book key: p = 61, q = 53, e = 17, d = 413: 65 -> 2790 (0x0ae6) -> 65
    for swapped in [false, true] {
        let c = small_key(swapped);
        let key = c.crt();
        let public = RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap();
        let ct = public.encrypt_raw(&[65]).unwrap();
        assert_eq!(ct, be("0ae6"));
        assert_eq!(key.decrypt_raw(&ct).unwrap(), be("0041"));
    }
    for swapped in [false, true] {
        let c = mersenne(swapped);
        let key = c.crt();
        let public = RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap();
        for m in [&b"\x01"[..], b"\x02\x03\x04", &[0x3f; 18]] {
            let ct = public.encrypt_raw(m).unwrap();
            let back = key.decrypt_raw(&ct).unwrap();
            assert!(back.ends_with(m));
        }
    }
}

#[test]
fn the_component_constructors_refuse_inconsistent_keys() {
    let c = mersenne(false);
    let build = |p: &[u8], q: &[u8], dp: &[u8], dq: &[u8], qinv: &[u8]| {
        RsaPrivateKey::from_crt_be_bytes(&c.e, p, q, dp, dq, qinv)
    };
    assert!(build(&c.p, &c.q, &c.dp, &c.dq, &c.qinv).is_ok());
    // a key built from components alone has no d, and still works
    assert!(build(&c.p, &c.q, &c.dp, &c.dq, &c.qinv).unwrap().has_crt());
    let wrong = |v: &[u8]| {
        let mut w = v.to_vec();
        *w.last_mut().unwrap() ^= 2;
        w
    };
    assert!(build(&c.p, &c.q, &wrong(&c.dp), &c.dq, &c.qinv).is_err());
    assert!(build(&c.p, &c.q, &c.dp, &wrong(&c.dq), &c.qinv).is_err());
    assert!(build(&c.p, &c.q, &c.dp, &c.dq, &wrong(&c.qinv)).is_err());
    assert!(build(&wrong(&c.p), &c.q, &c.dp, &c.dq, &c.qinv).is_err());
    assert!(build(&c.p, &wrong(&c.q), &c.dp, &c.dq, &c.qinv).is_err());
    // p == q, even factors, zero, one, empty
    assert!(build(&c.p, &c.p, &c.dp, &c.dp, &[1]).is_err());
    assert!(build(&be("10"), &c.q, &c.dp, &c.dq, &c.qinv).is_err());
    assert!(build(&c.p, &be("1ffffffffffffffffffffe"), &c.dp, &c.dq, &c.qinv).is_err());
    assert!(build(&[0], &c.q, &c.dp, &c.dq, &c.qinv).is_err());
    assert!(build(&[1], &c.q, &c.dp, &c.dq, &c.qinv).is_err());
    assert!(build(&[], &c.q, &c.dp, &c.dq, &c.qinv).is_err());
    // the exponent: even, zero, one
    for e in [&[0u8][..], &[1], &[2], &[4]] {
        assert!(RsaPrivateKey::from_crt_be_bytes(e, &c.p, &c.q, &c.dp, &c.dq, &c.qinv).is_err());
    }
    // the full constructor also checks n and d against the components
    let full = |n: &[u8], d: &[u8]| {
        RsaPrivateKey::from_components_be_bytes(n, &c.e, d, &c.p, &c.q, &c.dp, &c.dq, &c.qinv)
    };
    assert!(full(&c.n, &c.d).is_ok());
    assert!(full(&wrong(&c.n), &c.d).is_err());
    assert!(full(&c.n, &wrong(&c.d)).is_err());
    assert!(full(&c.n, &[0]).is_err());
}

#[test]
fn factor_recovery_finds_the_primes_or_refuses() {
    for c in [mersenne(false), mersenne(true), small_key(false)] {
        let k = RsaPrivateKey::from_be_bytes_with_factors(&c.n, &c.e, &c.d).unwrap();
        assert!(k.has_crt());
        for input in edge_inputs(&c) {
            assert_eq!(
                k.decrypt_raw(&input).unwrap(),
                c.plain().decrypt_raw(&input).unwrap()
            );
        }
    }
    let c = mersenne(false);
    // a d that is not an inverse of e: refused
    let mut bad_d = c.d.clone();
    *bad_d.last_mut().unwrap() ^= 2;
    assert!(RsaPrivateKey::from_be_bytes_with_factors(&c.n, &c.e, &bad_d).is_err());
    // a modulus that is a prime: nothing to recover
    assert!(RsaPrivateKey::from_be_bytes_with_factors(&c.p, &c.e, &c.d).is_err());
    // an even d is refused by the plain constructor already
    assert!(RsaPrivateKey::from_be_bytes_with_factors(&c.n, &c.e, &[2]).is_err());
}

// ---- key generation ----

struct FailingRandom(usize);
impl Random for FailingRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        if self.0 == 0 {
            return Err(RandomError);
        }
        self.0 -= 1;
        out.fill(0x5a);
        Ok(())
    }
}

struct Constant(u8);
impl Random for Constant {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        out.fill(self.0);
        Ok(())
    }
}

fn exercise(key: &RsaPrivateKey, bits: usize) {
    let public = key.public_key();
    assert_eq!(
        public.modulus_bits(),
        bits,
        "the modulus has exactly the size asked for"
    );
    assert!(key.has_crt());
    let k = public.modulus_len();
    for m in [vec![1u8], vec![2, 3], vec![0x01; k - 1]] {
        let ct = public.encrypt_raw(&m).unwrap();
        let back = key.decrypt_raw(&ct).unwrap();
        assert!(back.ends_with(&m) && back[..back.len() - m.len()].iter().all(|b| *b == 0));
    }
}

#[test]
fn keygen_at_many_sizes_and_exponents() {
    let mut rng = SplitMix(0x6b65_7967);
    for bits in [
        16usize, 17, 24, 31, 32, 33, 63, 64, 65, 100, 127, 128, 129, 255, 256, 257, 512, 768, 1000,
        1024,
    ] {
        for e in [&[3u8][..], &[0x01, 0x00, 0x01], &[0x11]] {
            match RsaPrivateKey::generate(bits, e, &mut rng) {
                Ok(key) => exercise(&key, bits),
                // 65537 is not below a modulus of 16 to 23 bits; 3 and 17 are below every size here
                Err(err) => assert!(e.len() == 3 && bits < 24, "{bits} bits, e {e:?}: {err}"),
            }
        }
    }
}

#[test]
fn keygen_with_a_large_and_an_unusual_exponent() {
    let mut rng = SplitMix(77);
    // 2^64 + 13 is odd; as an exponent it is not below a 64-bit modulus, and is fine at 512
    let e = be("01000000000000000d");
    assert!(RsaPrivateKey::generate(64, &e, &mut rng).is_err());
    let key = RsaPrivateKey::generate(512, &e, &mut rng).unwrap();
    exercise(&key, 512);
    // an odd exponent that is not prime is fine when it is coprime to p - 1 and q - 1 (the search retries primes)
    let key = RsaPrivateKey::generate(256, &[9], &mut rng).unwrap();
    exercise(&key, 256);
}

#[test]
fn keygen_refuses_what_cannot_be_a_key() {
    let mut rng = SplitMix(5);
    for e in [&[][..], &[0], &[1], &[2], &[4], &[0x10, 0x00]] {
        assert!(
            matches!(
                RsaPrivateKey::generate(512, e, &mut rng),
                Err(RsaKeyGenError::Parameters(_))
            ),
            "e {e:?}"
        );
    }
    for bits in [0usize, 1, 8, 15] {
        assert!(matches!(
            RsaPrivateKey::generate(bits, &[3], &mut rng),
            Err(RsaKeyGenError::Parameters(_))
        ));
    }
    assert!(matches!(
        RsaPrivateKey::generate(1 << 20, &[3], &mut rng),
        Err(RsaKeyGenError::Parameters(_))
    ));
}

#[test]
fn keygen_reports_a_failing_and_a_degenerate_random_source() {
    assert!(matches!(
        RsaPrivateKey::generate(512, &[3], &mut FailingRandom(0)),
        Err(RsaKeyGenError::Random)
    ));
    // it fails later, in the middle of a prime
    for after in [1usize, 2, 5, 40] {
        let r = RsaPrivateKey::generate(1024, &[3], &mut FailingRandom(after));
        assert!(
            matches!(r, Err(RsaKeyGenError::Random | RsaKeyGenError::Exhausted)),
            "after {after}"
        );
    }
    // a constant source can never make two different primes
    for byte in [0u8, 0xff, 0x5a] {
        assert!(
            matches!(
                RsaPrivateKey::generate(256, &[3], &mut Constant(byte)),
                Err(RsaKeyGenError::Exhausted)
            ),
            "constant {byte:#x}"
        );
    }
}

#[test]
fn keygen_is_deterministic_in_the_random_octets() {
    let make = |seed| {
        let key = RsaPrivateKey::generate(384, &[1, 0, 1], &mut SplitMix(seed)).unwrap();
        key.public_key().encrypt_raw(&[2]).unwrap()
    };
    assert_eq!(make(1), make(1));
    assert_ne!(make(1), make(2));
    assert_eq!(
        RsaKeyGenError::Random.to_string(),
        "rsa key generation: the random source failed"
    );
}

#[test]
fn a_generated_key_signs_and_decrypts_with_every_scheme() {
    let key = RsaPrivateKey::generate(2048, &[1, 0, 1], &mut SplitMix(2048)).unwrap();
    let public = key.public_key();
    assert_eq!(public.modulus_bits(), 2048);
    let alg = HashAlg::Sha256;
    let dg = digest(alg, b"hello");
    let sig = key.sign_pkcs1_v15(alg, &dg).unwrap();
    public.verify_pkcs1_v15(alg, &dg, &sig).unwrap();
    let salt = seed_for(alg, 4);
    let sig = key.sign_pss(&AllHasher, alg, alg, &dg, &salt).unwrap();
    public
        .verify_pss(&AllHasher, alg, alg, salt.len(), &dg, &sig)
        .unwrap();
    let ct = public
        .encrypt_oaep(&AllHasher, alg, alg, b"l", b"secret", &seed_for(alg, 6))
        .unwrap();
    assert_eq!(
        key.decrypt_oaep(&AllHasher, alg, alg, b"l", &ct).unwrap(),
        b"secret"
    );
}

// ---- the wider hash set ----

/// The `DigestInfo` built here from the OIDs (RFC 8017 note 1 of section 9.2 for MD2, MD5, SHA-1 and the SHA-2
/// family, RFC 9688 section 2 for SHA-3), put into EMSA-PKCS1-v1_5 by hand and signed with the raw private operation:
/// the crate must verify it. The same OIDs are what OpenSSL and the Wycheproof files agree with.
fn digest_info(alg: HashAlg, dg: &[u8]) -> Vec<u8> {
    let sha2 = |last: u8| vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last];
    let oid = match alg {
        HashAlg::Md2 => vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x02],
        HashAlg::Md5 => vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
        HashAlg::Sha1 => vec![0x2b, 0x0e, 0x03, 0x02, 0x1a],
        HashAlg::Sha256 => sha2(1),
        HashAlg::Sha384 => sha2(2),
        HashAlg::Sha512 => sha2(3),
        HashAlg::Sha224 => sha2(4),
        HashAlg::Sha512_224 => sha2(5),
        HashAlg::Sha512_256 => sha2(6),
        HashAlg::Sha3_224 => sha2(7),
        HashAlg::Sha3_256 => sha2(8),
        HashAlg::Sha3_384 => sha2(9),
        HashAlg::Sha3_512 => sha2(10),
        other => panic!("no DigestInfo for {other:?}"),
    };
    let mut algid = vec![0x06, u8::try_from(oid.len()).unwrap()];
    algid.extend(oid);
    algid.extend([0x05, 0x00]);
    let mut seq = vec![0x30, u8::try_from(algid.len()).unwrap()];
    seq.extend(algid);
    seq.extend([0x04, u8::try_from(dg.len()).unwrap()]);
    seq.extend_from_slice(dg);
    let mut out = vec![0x30, u8::try_from(seq.len()).unwrap()];
    out.extend(seq);
    out
}

fn emsa(alg: HashAlg, dg: &[u8], k: usize) -> Vec<u8> {
    let t = digest_info(alg, dg);
    let mut em = vec![0, 1];
    em.extend(std::iter::repeat_n(0xff, k - t.len() - 3));
    em.push(0);
    em.extend(t);
    em
}

#[test]
fn every_digest_info_matches_the_one_built_from_the_oids() {
    let c = oracle_key("k2048");
    let (key, public) = (c.crt(), RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap());
    for alg in EVERY_HASH.into_iter().filter(|a| !a.is_shake()) {
        let dg = digest(alg, b"abc");
        assert_eq!(dg.len(), alg.digest_len(), "{alg:?}");
        let by_hand = key.decrypt_raw(&emsa(alg, &dg, 256)).unwrap();
        public.verify_pkcs1_v15(alg, &dg, &by_hand).unwrap();
        // and the crate's signature is the same octets
        assert_eq!(key.sign_pkcs1_v15(alg, &dg).unwrap(), by_hand, "{alg:?}");
        // a signature of another hash with the same digest length does not cross over
        for other in EVERY_HASH
            .into_iter()
            .filter(|a| !a.is_shake() && *a != alg)
        {
            if other.digest_len() == alg.digest_len() {
                assert!(
                    public.verify_pkcs1_v15(other, &dg, &by_hand).is_err(),
                    "{alg:?} as {other:?}"
                );
            }
        }
    }
    // SHAKE has no DigestInfo
    for shake in [HashAlg::Shake128, HashAlg::Shake256] {
        assert!(matches!(
            key.sign_pkcs1_v15(shake, &digest(shake, b"abc")),
            Err(Error::Unsupported(_))
        ));
    }
}

/// The same blocks with the `parameters` field of the `AlgorithmIdentifier` absent (RFC 5246 section 4.7): accepted
/// under `AcceptMissingNullParameters` and refused by default, for every hash.
#[test]
fn every_digest_info_without_the_null_matches_the_one_built_from_the_oids() {
    use cryptokit::rsa::RsaVerifyPolicy;
    let c = oracle_key("k2048");
    let (key, public) = (c.crt(), RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap());
    for alg in EVERY_HASH.into_iter().filter(|a| !a.is_shake()) {
        let dg = digest(alg, b"abc");
        // drop the `05 00` and shorten the two enclosing lengths by two
        let full = digest_info(alg, &dg);
        let oid_end = full.len() - dg.len() - 2 - 2;
        let mut t = full[..oid_end].to_vec();
        t.extend_from_slice(&full[oid_end + 2..]);
        t[1] -= 2;
        t[3] -= 2;
        let mut em = vec![0, 1];
        em.extend(std::iter::repeat_n(0xff, 256 - t.len() - 3));
        em.push(0);
        em.extend(&t);
        let sig = key.decrypt_raw(&em).unwrap();
        public
            .verify_pkcs1_v15_with_policy(
                alg,
                &dg,
                &sig,
                RsaVerifyPolicy::AcceptMissingNullParameters,
            )
            .unwrap_or_else(|e| panic!("{alg:?}: {e:?}"));
        assert!(
            public.verify_pkcs1_v15(alg, &dg, &sig).is_err(),
            "{alg:?}: the strict default refuses the absent parameters"
        );
    }
}

#[test]
fn pss_round_trips_for_every_hash_pair_and_salt() {
    let c = oracle_key("k2048");
    let (key, public) = (c.crt(), RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap());
    for alg in EVERY_HASH {
        let dg = digest(alg, b"pss message");
        let mgfs: Vec<HashAlg> = if alg.is_shake() {
            vec![alg]
        } else {
            vec![alg, HashAlg::Sha1, HashAlg::Sha256]
        };
        for mgf_alg in mgfs {
            for salt_len in [0, 1, alg.digest_len(), 20] {
                let salt = seed_for(alg, 5)
                    .into_iter()
                    .cycle()
                    .take(salt_len)
                    .collect::<Vec<u8>>();
                let sig = key.sign_pss(&AllHasher, alg, mgf_alg, &dg, &salt).unwrap();
                public
                    .verify_pss(&AllHasher, alg, mgf_alg, salt_len, &dg, &sig)
                    .unwrap_or_else(|e| panic!("{alg:?}/{mgf_alg:?} salt {salt_len}: {e:?}"));
                let mut wrong = dg.clone();
                wrong[0] ^= 1;
                assert!(
                    public
                        .verify_pss(&AllHasher, alg, mgf_alg, salt_len, &wrong, &sig)
                        .is_err()
                );
                assert!(
                    public
                        .verify_pss(&AllHasher, alg, mgf_alg, salt_len + 1, &dg, &sig)
                        .is_err()
                );
            }
        }
    }
}

/// A hasher that offers no SHAKE output (the default of `RsaHasher::xof`) is an error, not a wrong signature.
#[test]
fn a_hasher_without_shake_output_is_refused() {
    use cryptokit::rsa::RsaHasher;
    struct NoXof;
    impl RsaHasher for NoXof {
        fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
            digest(alg, &parts.concat())
        }
    }
    let c = oracle_key("k2048");
    let key = c.crt();
    let dg = digest(HashAlg::Shake256, b"m");
    assert!(
        key.sign_pss(&NoXof, HashAlg::Shake256, HashAlg::Shake256, &dg, &[0; 64])
            .is_err()
    );
}

/// A hasher whose SHAKE output has the wrong length is an error: neither a longer nor a shorter mask is used.
#[test]
fn a_shake_output_of_the_wrong_length_is_refused() {
    use cryptokit::rsa::RsaHasher;
    struct Skewed(isize);
    impl RsaHasher for Skewed {
        fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
            digest(alg, &parts.concat())
        }
        fn xof(&self, alg: HashAlg, parts: &[&[u8]], out_len: usize) -> Option<Vec<u8>> {
            let len = out_len.checked_add_signed(self.0).unwrap();
            Some(hashes::xof(alg, &parts.concat(), len))
        }
    }
    let c = oracle_key("k2048");
    let key = c.crt();
    let dg = digest(HashAlg::Shake256, b"m");
    for skew in [-1isize, 1] {
        assert!(
            key.sign_pss(
                &Skewed(skew),
                HashAlg::Shake256,
                HashAlg::Shake256,
                &dg,
                &[0; 64]
            )
            .is_err(),
            "skew {skew}"
        );
    }
    assert!(
        key.sign_pss(
            &Skewed(0),
            HashAlg::Shake256,
            HashAlg::Shake256,
            &dg,
            &[0; 64]
        )
        .is_ok()
    );
}

// ---- the policy ----

#[test]
fn the_policy_governs_oaep_raw_rsa_and_keygen() {
    let c = oracle_key("k1024");
    let (key, public) = (c.crt(), RsaPublicKey::from_be_bytes(&c.n, &c.e).unwrap());
    let alg = HashAlg::Sha256;
    let seed = seed_for(alg, 8);
    let p = Policy::PERMISSIVE;
    let ct = public
        .encrypt_oaep_under_policy(&AllHasher, alg, alg, b"", b"m", &seed, &p)
        .unwrap();
    assert_eq!(
        key.decrypt_oaep_under_policy(&AllHasher, alg, alg, b"", &ct, &p)
            .unwrap(),
        b"m"
    );
    let raw = public.encrypt_raw_under_policy(&[1], &p).unwrap();
    assert_eq!(
        key.decrypt_raw_under_policy(&raw, &p).unwrap().last(),
        Some(&1)
    );

    let mut no_oaep = Policy::PERMISSIVE;
    no_oaep.algs = AlgSet::ALL.without(Alg::RsaOaep).without(Alg::RsaNoPadding);
    assert!(matches!(
        public.encrypt_oaep_under_policy(&AllHasher, alg, alg, b"", b"m", &seed, &no_oaep),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        key.decrypt_oaep_under_policy(&AllHasher, alg, alg, b"", &ct, &no_oaep),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        public.encrypt_raw_under_policy(&[1], &no_oaep),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        key.decrypt_raw_under_policy(&raw, &no_oaep),
        Err(Error::Policy(_))
    ));

    // the policy names the hash of each `HashAlg`, not a neighbour
    {
        use cryptokit::policy::{HashId, HashSet};
        let big = RsaPrivateKey::generate(2048, &[1, 0, 1], &mut SplitMix(1)).unwrap();
        let mut only = Policy::PERMISSIVE;
        only.sign_hashes = HashSet::of(&[HashId::Sha3_256, HashId::Md2, HashId::Shake128]);
        only.verify_hashes = only.sign_hashes;
        for (alg, ok) in [
            (HashAlg::Sha3_256, true),
            (HashAlg::Md2, true),
            (HashAlg::Shake128, true),
            (HashAlg::Sha3_224, false),
            (HashAlg::Sha3_384, false),
            (HashAlg::Sha3_512, false),
            (HashAlg::Shake256, false),
            (HashAlg::Md5, false),
            (HashAlg::Sha256, false),
        ] {
            let dg = digest(alg, b"m");
            let r = big.sign_pss_under_policy(&AllHasher, alg, alg, &dg, &[], &only);
            assert_eq!(r.is_ok(), ok, "{alg:?}: {:?}", r.map(|_| ()));
            if let Ok(sig) = r {
                big.public_key()
                    .verify_pss_under_policy(&AllHasher, alg, alg, 0, &dg, &sig, &only)
                    .unwrap();
            }
        }
    }
    // FIPS profile: no unpadded RSA, and a 1024-bit key may not decrypt
    assert!(matches!(
        public.encrypt_raw_under_policy(&[1], &Policy::FIPS),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        key.decrypt_oaep_under_policy(&AllHasher, alg, alg, b"", &ct, &Policy::FIPS),
        Err(Error::Policy(_))
    ));
    // key generation under a policy: size, exponent and the algorithm
    let mut rng = SplitMix(9);
    assert!(matches!(
        RsaPrivateKey::generate_under_policy(1024, &[1, 0, 1], &mut rng, &Policy::FIPS),
        Err(RsaKeyGenError::Parameters(Error::Policy(_)))
    ));
    assert!(matches!(
        RsaPrivateKey::generate_under_policy(2048, &[3], &mut rng, &Policy::FIPS),
        Err(RsaKeyGenError::Parameters(Error::Policy(_)))
    ));
    let mut none = Policy::PERMISSIVE;
    none.algs = AlgSet::NONE;
    assert!(matches!(
        RsaPrivateKey::generate_under_policy(512, &[1, 0, 1], &mut rng, &none),
        Err(RsaKeyGenError::Parameters(Error::Policy(_)))
    ));
    assert!(
        RsaPrivateKey::generate_under_policy(512, &[1, 0, 1], &mut rng, &Policy::PERMISSIVE)
            .is_ok()
    );
}

//! XMSS and XMSS^MT verification (RFC 8391, NIST SP 800-208) against the published certificates of RFC 9802, the
//! parameter tables of the standards and hostile input.
//!
//! Evidence independent of `src/xmss.rs`: the XMSS-SHA2_10_256 and XMSSMT-SHA2_20/2_256 self-signed certificates of RFC 9802
//! Appendix B and C (`tests/data/xmss/rfc9802_certs.txt`, cut out of the RFC text by a script outside the repository), made by
//! another implementation. RFC 8391 prints no test vectors and ACVP has no XMSS: **every other parameter set (SHA2-512,
//! SHAKE128, SHAKE256 and the 192-bit sets) is verified only against this crate's own signer** (`tests/xmss_sign.rs`), not
//! against an outside signature. The identifier tables below are typed from the RFC 8391 section 8 tables and SP 800-208
//! Tables 12 to 17; the signature sizes from RFC 8391 Tables 3 and 5.

#![cfg(feature = "xmss")]
#![allow(
    clippy::cast_possible_truncation,
    clippy::unreadable_literal,
    reason = "test patterns and the sizes as the RFC tables print them"
)]

use cryptokit::Error;
use cryptokit::xmss::{
    self, Family, Verifier, XMSS_PARAMS, XMSSMT_PARAMS, xmss_params, xmssmt_params,
};
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn certs() -> HashMap<String, Vec<u8>> {
    include_str!("data/xmss/rfc9802_certs.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (k, v) = l.split_once('\t').unwrap();
            (k.to_string(), unhex(v))
        })
        .collect()
}

/// (identifier, name, n, len, h, d) of every XMSS parameter set.
const XMSS_TABLE: [(u32, &str, usize, usize, u32, u32); 21] = [
    (0x01, "XMSS-SHA2_10_256", 32, 67, 10, 1),
    (0x02, "XMSS-SHA2_16_256", 32, 67, 16, 1),
    (0x03, "XMSS-SHA2_20_256", 32, 67, 20, 1),
    (0x04, "XMSS-SHA2_10_512", 64, 131, 10, 1),
    (0x05, "XMSS-SHA2_16_512", 64, 131, 16, 1),
    (0x06, "XMSS-SHA2_20_512", 64, 131, 20, 1),
    (0x07, "XMSS-SHAKE_10_256", 32, 67, 10, 1),
    (0x08, "XMSS-SHAKE_16_256", 32, 67, 16, 1),
    (0x09, "XMSS-SHAKE_20_256", 32, 67, 20, 1),
    (0x0A, "XMSS-SHAKE_10_512", 64, 131, 10, 1),
    (0x0B, "XMSS-SHAKE_16_512", 64, 131, 16, 1),
    (0x0C, "XMSS-SHAKE_20_512", 64, 131, 20, 1),
    (0x0D, "XMSS-SHA2_10_192", 24, 51, 10, 1),
    (0x0E, "XMSS-SHA2_16_192", 24, 51, 16, 1),
    (0x0F, "XMSS-SHA2_20_192", 24, 51, 20, 1),
    (0x10, "XMSS-SHAKE256_10_256", 32, 67, 10, 1),
    (0x11, "XMSS-SHAKE256_16_256", 32, 67, 16, 1),
    (0x12, "XMSS-SHAKE256_20_256", 32, 67, 20, 1),
    (0x13, "XMSS-SHAKE256_10_192", 24, 51, 10, 1),
    (0x14, "XMSS-SHAKE256_16_192", 24, 51, 16, 1),
    (0x15, "XMSS-SHAKE256_20_192", 24, 51, 20, 1),
];

/// (identifier, name, n, len, h, d) of every XMSS^MT parameter set.
const XMSSMT_TABLE: [(u32, &str, usize, usize, u32, u32); 56] = [
    (0x01, "XMSSMT-SHA2_20/2_256", 32, 67, 20, 2),
    (0x02, "XMSSMT-SHA2_20/4_256", 32, 67, 20, 4),
    (0x03, "XMSSMT-SHA2_40/2_256", 32, 67, 40, 2),
    (0x04, "XMSSMT-SHA2_40/4_256", 32, 67, 40, 4),
    (0x05, "XMSSMT-SHA2_40/8_256", 32, 67, 40, 8),
    (0x06, "XMSSMT-SHA2_60/3_256", 32, 67, 60, 3),
    (0x07, "XMSSMT-SHA2_60/6_256", 32, 67, 60, 6),
    (0x08, "XMSSMT-SHA2_60/12_256", 32, 67, 60, 12),
    (0x09, "XMSSMT-SHA2_20/2_512", 64, 131, 20, 2),
    (0x0A, "XMSSMT-SHA2_20/4_512", 64, 131, 20, 4),
    (0x0B, "XMSSMT-SHA2_40/2_512", 64, 131, 40, 2),
    (0x0C, "XMSSMT-SHA2_40/4_512", 64, 131, 40, 4),
    (0x0D, "XMSSMT-SHA2_40/8_512", 64, 131, 40, 8),
    (0x0E, "XMSSMT-SHA2_60/3_512", 64, 131, 60, 3),
    (0x0F, "XMSSMT-SHA2_60/6_512", 64, 131, 60, 6),
    (0x10, "XMSSMT-SHA2_60/12_512", 64, 131, 60, 12),
    (0x11, "XMSSMT-SHAKE_20/2_256", 32, 67, 20, 2),
    (0x12, "XMSSMT-SHAKE_20/4_256", 32, 67, 20, 4),
    (0x13, "XMSSMT-SHAKE_40/2_256", 32, 67, 40, 2),
    (0x14, "XMSSMT-SHAKE_40/4_256", 32, 67, 40, 4),
    (0x15, "XMSSMT-SHAKE_40/8_256", 32, 67, 40, 8),
    (0x16, "XMSSMT-SHAKE_60/3_256", 32, 67, 60, 3),
    (0x17, "XMSSMT-SHAKE_60/6_256", 32, 67, 60, 6),
    (0x18, "XMSSMT-SHAKE_60/12_256", 32, 67, 60, 12),
    (0x19, "XMSSMT-SHAKE_20/2_512", 64, 131, 20, 2),
    (0x1A, "XMSSMT-SHAKE_20/4_512", 64, 131, 20, 4),
    (0x1B, "XMSSMT-SHAKE_40/2_512", 64, 131, 40, 2),
    (0x1C, "XMSSMT-SHAKE_40/4_512", 64, 131, 40, 4),
    (0x1D, "XMSSMT-SHAKE_40/8_512", 64, 131, 40, 8),
    (0x1E, "XMSSMT-SHAKE_60/3_512", 64, 131, 60, 3),
    (0x1F, "XMSSMT-SHAKE_60/6_512", 64, 131, 60, 6),
    (0x20, "XMSSMT-SHAKE_60/12_512", 64, 131, 60, 12),
    (0x21, "XMSSMT-SHA2_20/2_192", 24, 51, 20, 2),
    (0x22, "XMSSMT-SHA2_20/4_192", 24, 51, 20, 4),
    (0x23, "XMSSMT-SHA2_40/2_192", 24, 51, 40, 2),
    (0x24, "XMSSMT-SHA2_40/4_192", 24, 51, 40, 4),
    (0x25, "XMSSMT-SHA2_40/8_192", 24, 51, 40, 8),
    (0x26, "XMSSMT-SHA2_60/3_192", 24, 51, 60, 3),
    (0x27, "XMSSMT-SHA2_60/6_192", 24, 51, 60, 6),
    (0x28, "XMSSMT-SHA2_60/12_192", 24, 51, 60, 12),
    (0x29, "XMSSMT-SHAKE256_20/2_256", 32, 67, 20, 2),
    (0x2A, "XMSSMT-SHAKE256_20/4_256", 32, 67, 20, 4),
    (0x2B, "XMSSMT-SHAKE256_40/2_256", 32, 67, 40, 2),
    (0x2C, "XMSSMT-SHAKE256_40/4_256", 32, 67, 40, 4),
    (0x2D, "XMSSMT-SHAKE256_40/8_256", 32, 67, 40, 8),
    (0x2E, "XMSSMT-SHAKE256_60/3_256", 32, 67, 60, 3),
    (0x2F, "XMSSMT-SHAKE256_60/6_256", 32, 67, 60, 6),
    (0x30, "XMSSMT-SHAKE256_60/12_256", 32, 67, 60, 12),
    (0x31, "XMSSMT-SHAKE256_20/2_192", 24, 51, 20, 2),
    (0x32, "XMSSMT-SHAKE256_20/4_192", 24, 51, 20, 4),
    (0x33, "XMSSMT-SHAKE256_40/2_192", 24, 51, 40, 2),
    (0x34, "XMSSMT-SHAKE256_40/4_192", 24, 51, 40, 4),
    (0x35, "XMSSMT-SHAKE256_40/8_192", 24, 51, 40, 8),
    (0x36, "XMSSMT-SHAKE256_60/3_192", 24, 51, 60, 3),
    (0x37, "XMSSMT-SHAKE256_60/6_192", 24, 51, 60, 6),
    (0x38, "XMSSMT-SHAKE256_60/12_192", 24, 51, 60, 12),
];

#[test]
fn parameter_tables_match_the_standards() {
    assert_eq!(XMSS_PARAMS.len(), XMSS_TABLE.len());
    for (row, p) in XMSS_TABLE.iter().zip(XMSS_PARAMS.iter()) {
        assert_eq!((p.oid, p.name, p.n, p.len, p.h, p.d), *row, "{}", row.1);
        assert_eq!(xmss_params(row.0).unwrap(), p);
        assert_eq!(p.family.n(), p.n);
    }
    assert_eq!(XMSSMT_PARAMS.len(), XMSSMT_TABLE.len());
    for (row, p) in XMSSMT_TABLE.iter().zip(XMSSMT_PARAMS.iter()) {
        assert_eq!((p.oid, p.name, p.n, p.len, p.h, p.d), *row, "{}", row.1);
        assert_eq!(xmssmt_params(row.0).unwrap(), p);
    }
    // identifier 0 is reserved and the numbers after the last assigned one are unassigned
    assert!(
        xmss_params(0).is_none() && xmss_params(22).is_none() && xmss_params(u32::MAX).is_none()
    );
    assert!(
        xmssmt_params(0).is_none()
            && xmssmt_params(57).is_none()
            && xmssmt_params(u32::MAX).is_none()
    );
    // SP 800-208 footnote 5: the SHA2-512, SHAKE128 and SHAKE256-512 sets are not approved
    for p in XMSS_PARAMS.iter().chain(XMSSMT_PARAMS.iter()) {
        let approved = !(p.name.contains("_512") || p.name.contains("-SHAKE_"));
        assert_eq!(p.sp800_208_approved(), approved, "{}", p.name);
    }
    assert_eq!(Family::Sha256Trunc192.n(), 24);
}

#[test]
fn signature_sizes_match_the_rfc_8391_tables() {
    // RFC 8391 Table 3 (XMSS) and Table 5 (XMSS^MT), the SHA2 rows
    for (oid, size) in [
        (1u32, 2500usize),
        (2, 2692),
        (3, 2820),
        (4, 9092),
        (5, 9476),
        (6, 9732),
    ] {
        let p = xmss_params(oid).unwrap();
        assert_eq!(p.signature_len(), size, "{}", p.name);
        assert_eq!(p.public_key_len(), 4 + 2 * p.n);
    }
    for (oid, size) in [
        (1u32, 4963usize),
        (2, 9251),
        (3, 5605),
        (4, 9893),
        (5, 18469),
        (6, 8392),
        (7, 14824),
        (8, 27688),
        (9, 18115),
        (10, 34883),
        (11, 19397),
        (12, 36165),
        (13, 69701),
        (14, 29064),
        (15, 54216),
        (16, 104_520),
    ] {
        let p = xmssmt_params(oid).unwrap();
        assert_eq!(p.signature_len(), size, "{}", p.name);
    }
    // the index field of XMSS^MT is ceil(h / 8) octets: 3 for h = 20, 5 for 40, 8 for 60 (and 4 for XMSS)
    assert_eq!(xmssmt_params(1).unwrap().index_len(), 3);
    assert_eq!(xmssmt_params(3).unwrap().index_len(), 5);
    assert_eq!(xmssmt_params(6).unwrap().index_len(), 8);
    assert_eq!(xmss_params(1).unwrap().index_len(), 4);
}

struct Cert {
    tbs: Vec<u8>,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

fn cert(name: &str) -> Cert {
    let v = certs();
    Cert {
        tbs: v[&format!("{name}_tbs")].clone(),
        public_key: v[&format!("{name}_pub")].clone(),
        signature: v[&format!("{name}_sig")].clone(),
    }
}

#[test]
fn rfc9802_appendix_b_xmss_certificate_signature_verifies() {
    let c = cert("xmss");
    // OID 1 = XMSS-SHA2_10_256: a 68-octet key and a 2500-octet signature
    assert_eq!(&c.public_key[..4], &[0, 0, 0, 1]);
    assert_eq!(c.public_key.len(), 68);
    assert_eq!(c.signature.len(), 2500);
    xmss::verify(&c.public_key, &c.tbs, &c.signature).unwrap();
}

#[test]
fn rfc9802_appendix_c_xmssmt_certificate_signature_verifies() {
    let c = cert("xmssmt");
    // OID 1 = XMSSMT-SHA2_20/2_256: a 68-octet key and a 4963-octet signature, leaf index 0 in a 3-octet field
    assert_eq!(&c.public_key[..4], &[0, 0, 0, 1]);
    assert_eq!(c.signature.len(), 4963);
    assert_eq!(&c.signature[..3], &[0, 0, 0]);
    xmss::verify_mt(&c.public_key, &c.tbs, &c.signature).unwrap();
}

#[test]
fn the_scheme_is_part_of_the_verification() {
    // the identifier 1 names a set in both registries; a key is only valid for the scheme it belongs to
    let x = cert("xmss");
    let m = cert("xmssmt");
    assert!(xmss::verify_mt(&x.public_key, &x.tbs, &x.signature).is_err());
    assert!(xmss::verify(&m.public_key, &m.tbs, &m.signature).is_err());
    // a signature under the other key and the other scheme's certificate body
    assert!(xmss::verify(&x.public_key, &m.tbs, &x.signature).is_err());
    assert!(xmss::verify(&x.public_key, &x.tbs, &m.signature).is_err());
}

#[test]
fn streaming_verifier_equals_the_one_shot_for_every_split() {
    let x = cert("xmss");
    let m = cert("xmssmt");
    for step in [1usize, 5, 64, 1000] {
        let mut v = Verifier::xmss(&x.public_key, &x.signature).unwrap();
        for chunk in x.tbs.chunks(step) {
            v.update(chunk);
        }
        v.finish().unwrap();
        let mut v = Verifier::xmss_mt(&m.public_key, &m.signature).unwrap();
        for chunk in m.tbs.chunks(step) {
            v.update(chunk);
        }
        v.finish().unwrap();
    }
    let mut v = Verifier::xmss(&x.public_key, &x.signature).unwrap();
    v.update(&x.tbs[..x.tbs.len() - 1]);
    assert!(v.finish().is_err());
}

fn no_panic<T>(what: &str, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| panic!("panic: {what}"))
}

#[test]
fn a_wrong_message_or_key_is_refused() {
    for (name, mt) in [("xmss", false), ("xmssmt", true)] {
        let c = cert(name);
        let check = |key: &[u8], msg: &[u8], sig: &[u8]| {
            if mt {
                xmss::verify_mt(key, msg, sig)
            } else {
                xmss::verify(key, msg, sig)
            }
        };
        let mut msg = c.tbs.clone();
        msg[7] ^= 1;
        assert!(check(&c.public_key, &msg, &c.signature).is_err());
        let mut longer = c.tbs.clone();
        longer.push(0);
        assert!(check(&c.public_key, &longer, &c.signature).is_err());
        assert!(check(&c.public_key, &[], &c.signature).is_err());
        // every octet of the root and of SEED matters; the identifier selects another parameter set
        for i in 4..c.public_key.len() {
            let mut key = c.public_key.clone();
            key[i] ^= 0x80;
            assert!(
                check(&key, &c.tbs, &c.signature).is_err(),
                "{name} key octet {i}"
            );
        }
        for oid in [
            0u32,
            2,
            3,
            4,
            7,
            0x0D,
            0x21,
            0x38,
            0x39,
            0xDDDD_DDDD,
            u32::MAX,
        ] {
            let mut key = c.public_key.clone();
            key[..4].copy_from_slice(&oid.to_be_bytes());
            let r = no_panic("other oid", || check(&key, &c.tbs, &c.signature));
            assert!(r.is_err(), "{name} oid {oid:#x}");
        }
    }
}

#[test]
fn structural_rules_refuse_what_the_standard_refuses() {
    let x = cert("xmss");
    // idx_sig at or beyond 2^h (h = 10) is refused whatever the rest says
    for idx in [1024u32, 1025, 0x8000_0000, u32::MAX] {
        let mut sig = x.signature.clone();
        sig[..4].copy_from_slice(&idx.to_be_bytes());
        assert!(
            matches!(
                xmss::verify(&x.public_key, &x.tbs, &sig),
                Err(Error::Invalid("xmss: leaf index outside the tree"))
            ),
            "idx {idx}"
        );
    }
    // another leaf index in range: the one-time signature no longer matches
    let mut sig = x.signature.clone();
    sig[3] ^= 1;
    assert!(xmss::verify(&x.public_key, &x.tbs, &sig).is_err());
    // lengths: exact for the key and the signature
    let mut k = x.public_key.clone();
    k.push(0);
    assert!(xmss::verify(&k, &x.tbs, &x.signature).is_err());
    assert!(xmss::verify(&x.public_key[..67], &x.tbs, &x.signature).is_err());
    let mut s = x.signature.clone();
    s.push(0);
    assert!(xmss::verify(&x.public_key, &x.tbs, &s).is_err());
    assert!(xmss::verify(&x.public_key, &x.tbs, &x.signature[..2499]).is_err());
    // XMSS^MT: the index field is 3 octets for h = 20, so a leaf index of 2^20 does not exist
    let m = cert("xmssmt");
    let mut sig = m.signature.clone();
    sig[..3].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    assert!(xmss::verify_mt(&m.public_key, &m.tbs, &sig).is_err());
    // the parameter set with h = 20 has a 3-octet index; a key naming h = 60 (8-octet index) cannot take this signature
    let mut key = m.public_key.clone();
    key[..4].copy_from_slice(&6u32.to_be_bytes());
    assert!(xmss::verify_mt(&key, &m.tbs, &m.signature).is_err());
}

#[test]
fn hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic() {
    for (name, mt) in [("xmss", false), ("xmssmt", true)] {
        let c = cert(name);
        let check = |key: &[u8], msg: &[u8], sig: &[u8]| {
            if mt {
                xmss::verify_mt(key, msg, sig)
            } else {
                xmss::verify(key, msg, sig)
            }
        };
        let sig = &c.signature;
        let mut lengths: Vec<usize> = (0..40).collect();
        lengths.extend((40..sig.len()).step_by(211));
        lengths.extend(sig.len() - 40..sig.len());
        for len in lengths {
            let r = no_panic("truncated", || check(&c.public_key, &c.tbs, &sig[..len]));
            assert!(r.is_err(), "{name} truncated to {len}");
        }
        for len in 0..c.public_key.len() {
            assert!(no_panic("short key", || check(&c.public_key[..len], &c.tbs, sig)).is_err());
        }
        let mut positions: Vec<usize> = (0..40).collect();
        positions.extend(sig.len() - 40..sig.len());
        positions.extend((40..sig.len()).step_by(97));
        for (n, at) in positions.into_iter().enumerate() {
            let mut bad = sig.clone();
            bad[at] ^= 1 << (n % 8);
            let r = no_panic("flip", || check(&c.public_key, &c.tbs, &bad));
            assert!(r.is_err(), "{name} bit flip at {at} verified");
        }
        for garbage in [
            vec![],
            vec![0u8; 3],
            vec![0u8; 4],
            vec![0xFF; 100],
            vec![0u8; 5000],
            vec![0xFF; 70_000],
        ] {
            assert!(
                no_panic("garbage signature", || check(&c.public_key, b"m", &garbage)).is_err()
            );
            assert!(no_panic("garbage key", || check(&garbage, b"m", &garbage)).is_err());
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the keyed functions of every family against a direct computation from the standards' text

/// `Hash(toByte(x, pad) || KEY || M)` computed straight from `sha2` and `sha3`, `pad` and the hash from RFC 8391 section 5.1
/// (SHA2-256 and SHA2-512 with `pad = n`, SHAKE128 and SHAKE256 with `pad = n`) and SP 800-208 sections 5.2 to 5.4
/// (SHA-256/192 and SHAKE256/192 with `pad = 4`, SHAKE256/256 with `pad = 32`).
fn direct(family: Family, x: u8, key: &[u8], message: &[u8]) -> Vec<u8> {
    use cryptokit::hash::Hash;
    let (pad, out) = match family {
        Family::Sha256 | Family::Shake128 | Family::Shake256N32 => (32, 32),
        Family::Sha512 | Family::Shake256N64 => (64, 64),
        Family::Sha256Trunc192 | Family::Shake256N24 => (4, 24),
    };
    let mut input = vec![0u8; pad];
    input[pad - 1] = x;
    input.extend_from_slice(key);
    input.extend_from_slice(message);
    match family {
        Family::Sha256 => cryptokit::sha2::Sha256::digest(&input).as_bytes().to_vec(),
        Family::Sha256Trunc192 => cryptokit::sha2::Sha256::digest(&input).as_bytes()[..24].to_vec(),
        Family::Sha512 => cryptokit::sha2::Sha512::digest(&input).as_bytes().to_vec(),
        Family::Shake128 => {
            let mut o = vec![0u8; out];
            cryptokit::sha3::shake128(&input, &mut o);
            o
        }
        Family::Shake256N64 | Family::Shake256N32 | Family::Shake256N24 => {
            let mut o = vec![0u8; out];
            cryptokit::sha3::shake256(&input, &mut o);
            o
        }
    }
}

#[test]
fn the_keyed_functions_match_a_direct_computation_for_every_family() {
    use xmss::{KeyedFunction, keyed_hash};
    let families = [
        Family::Sha256,
        Family::Sha512,
        Family::Shake128,
        Family::Shake256N64,
        Family::Sha256Trunc192,
        Family::Shake256N32,
        Family::Shake256N24,
    ];
    let functions = [
        (KeyedFunction::F, 0u8),
        (KeyedFunction::H, 1),
        (KeyedFunction::HMsg, 2),
        (KeyedFunction::Prf, 3),
        (KeyedFunction::PrfKeygen, 4),
    ];
    for family in families {
        let n = family.n();
        for (function, x) in functions {
            assert_eq!(function.number(), x);
            for (key_len, msg_len) in [(n, 0usize), (n, 32), (n, 2 * n), (3 * n, 1), (3 * n, 300)] {
                let key: Vec<u8> = (0..key_len).map(|i| (i * 5 + 1) as u8).collect();
                let msg: Vec<u8> = (0..msg_len).map(|i| (i * 11 + 3) as u8).collect();
                assert_eq!(
                    keyed_hash(family, function, &key, &msg),
                    direct(family, x, &key, &msg),
                    "{family:?} function {x} key {key_len} message {msg_len}"
                );
            }
        }
    }
}

#[test]
#[ignore = "not implemented: no outside XMSS or XMSS^MT signature exists for a leaf index above 0 or for the SHA2-512, SHAKE and 192-bit parameter sets (RFC 8391 prints no vectors, ACVP has no XMSS)"]
fn outside_xmss_signatures_at_leaf_above_zero_and_for_other_parameter_sets() {}

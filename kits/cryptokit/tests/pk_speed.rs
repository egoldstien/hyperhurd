//! Differential tests for the fast public-key paths: the windowed constant-time scalar multiplication, the
//! variable-time double-scalar ECDSA verification and the allocation-free Montgomery `mod_exp` and
//! `mod_exp_secret`, each against a slow from-the-definition reference (`tests/ec_support` of `tlskit` for the curves,
//! schoolbook square-and-multiply over `Uint::mul`/`rem` for the integers).
#![cfg(all(
    feature = "ecc",
    feature = "rsa",
    feature = "hmac",
    feature = "sha1",
    feature = "sha2"
))]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

#[path = "common/public_key_support.rs"]
mod common;
#[path = "common/ec.rs"]
mod ec_support;

use cryptokit::bignum::Uint;
use cryptokit::{ecdsa, p256 as lib256, p384 as lib384};
use ec_support::{Ec, HmacSha, Pt, b_from_be, b_to_be, p256, p384, sha256, sha384};

// ------------------------------------------------------------------------------------------------ curves

/// Scalars that exercise the 4-bit windows: all-zero windows, all-ones, one set nibble at each end, the
/// smallest values and the group order's neighbours, then random ones.
fn scalars(ec: &Ec, rng: &mut ec_support::Rng, random: usize) -> Vec<Vec<u8>> {
    let len = ec.len;
    let n = b_to_be(&ec.n, len);
    let dec = |mut v: Vec<u8>, by: u8| {
        let last = v.len() - 1;
        v[last] -= by;
        v
    };
    let mut out = vec![];
    let mut one = vec![0u8; len];
    one[len - 1] = 1;
    out.push(one.clone());
    let mut two = one.clone();
    two[len - 1] = 2;
    out.push(two);
    let mut fifteen = one.clone();
    fifteen[len - 1] = 15;
    out.push(fifteen);
    let mut sixteen = one.clone();
    sixteen[len - 1] = 16;
    out.push(sixteen);
    let mut high = vec![0u8; len];
    high[0] = 0x10; // one non-zero nibble, everything below it zero
    out.push(high);
    let mut mid = vec![0u8; len];
    mid[len / 2] = 0xf0;
    out.push(mid);
    out.push(vec![0x0f; len]); // alternating zero / fifteen nibbles
    out.push(dec(n.clone(), 1)); // n - 1
    out.push(dec(n, 2)); // n - 2
    for _ in 0..random {
        loop {
            let b = rng.bytes(len);
            let v = b_from_be(&b);
            if !ec_support::is_zero(&v) && ec_support::cmp(&v, &ec.n) == std::cmp::Ordering::Less {
                out.push(b);
                break;
            }
        }
    }
    out
}

fn pt_of(ec: &Ec, enc: &[u8]) -> Pt {
    let l = ec.len;
    Some((b_from_be(&enc[1..=l]), b_from_be(&enc[1 + l..])))
}

macro_rules! curve_body {
    ($lib:ident, $curve:expr, $slen:literal) => {{
        let ec = $curve;
        let mut rng = ec_support::Rng(0x5eed_0001 ^ $slen as u64);
        let q_scalar = {
            let mut b = vec![0u8; ec.len];
            b[ec.len - 1] = 7;
            b
        };
        let q = $lib::SecretKey::from_bytes(&q_scalar).unwrap().public_key();
        let q_pt = pt_of(&ec, &q.to_sec1_uncompressed());
        for d in scalars(&ec, &mut rng, 3) {
            let sk = $lib::SecretKey::from_bytes(&d).unwrap();
            let dl = b_from_be(&d);
            // k * G (fixed-base use of the secret-scalar path).
            let want = ec.encode(&ec.mul_pt(&dl, &ec.g()));
            assert_eq!(
                sk.public_key().to_sec1_uncompressed().to_vec(),
                want,
                "d*G {d:02x?}"
            );
            // ECDH: x(d * Q).
            let shared = $lib::ecdh(&sk, &q).unwrap();
            let (x, _) = ec.mul_pt(&dl, &q_pt).unwrap();
            assert_eq!(
                shared.as_bytes().to_vec(),
                b_to_be(&x, ec.len),
                "ecdh {d:02x?}"
            );
        }
    }};
}

#[test]
fn p256_windowed_mul_matches_reference() {
    curve_body!(lib256, p256(), 32);
}

#[test]
fn p384_windowed_mul_matches_reference() {
    curve_body!(lib384, p384(), 48);
}

macro_rules! verify_body {
    ($lib:ident, $ecdsa:ident, $curve:expr, $hash:ident, $bits:literal) => {{
            let ec = $curve;
            let mut rng = ec_support::Rng(0xec_d5a ^ $bits as u64);
            let hm = HmacSha { bits: $bits };
            let mut keys = scalars(&ec, &mut rng, 1);
            keys.truncate(0);
            // d = 1 makes Q = G (the two chains add equal points), d = n - 1 makes Q = -G.
            let mut one = vec![0u8; ec.len];
            one[ec.len - 1] = 1;
            keys.push(one);
            keys.push({
                let mut v = b_to_be(&ec.n, ec.len);
                let l = v.len() - 1;
                v[l] -= 1;
                v
            });
            keys.push(
                rng.bytes(ec.len)
                    .into_iter()
                    .enumerate()
                    .map(|(i, b)| if i == 0 { b & 0x7f } else { b })
                    .collect(),
            );
            let digests: Vec<Vec<u8>> = vec![
                vec![0u8; $bits / 8], // e = 0: the u * G chain is empty
                $hash(b"pk_speed one"),
                $hash(b"pk_speed two"),
                vec![0xff; $bits / 8], // e >= n before reduction
            ];
            for d in &keys {
                let sk = $lib::SecretKey::from_bytes(d).unwrap();
                let pk = sk.public_key();
                let qp = pt_of(&ec, &pk.to_sec1_uncompressed());
                for dig in &digests {
                    let sig = $ecdsa::sign_deterministic(&sk, dig, &hm).unwrap();
                    let (r, s) = (b_from_be(&sig[..ec.len]), b_from_be(&sig[ec.len..]));
                    assert!(ec.verify(&qp, dig, &r, &s), "reference accepts");
                    assert!(
                        $ecdsa::verify(&pk, dig, &sig).is_ok(),
                        "fast path accepts {d:02x?}"
                    );
                    // Wrong digest, flipped bit in r, flipped bit in s: verdicts must agree with the reference.
                    let mut other = dig.clone();
                    other[0] ^= 1;
                    for (dd, ss) in [
                        (&other, sig.clone()),
                        (dig, {
                            let mut t = sig.clone();
                            t[3] ^= 0x10;
                            t
                        }),
                        (dig, {
                            let mut t = sig.clone();
                            t[ec.len + 5] ^= 0x04;
                            t
                        }),
                    ] {
                        let (r, s) = (b_from_be(&ss[..ec.len]), b_from_be(&ss[ec.len..]));
                        let want = ec.verify(&qp, dd, &r, &s);
                        assert_eq!($ecdsa::verify(&pk, dd, &ss).is_ok(), want);
                        assert!(!want, "tampering must be caught");
                    }
                }
            }
            // A signature made for one key is refused under another.
            let a = $lib::SecretKey::from_bytes(&keys[2]).unwrap();
            let b = $lib::SecretKey::from_bytes(&keys[1]).unwrap();
            let sig = $ecdsa::sign_deterministic(&a, &digests[1], &hm).unwrap();
            assert!($ecdsa::verify(&b.public_key(), &digests[1], &sig).is_err());
    }};
}

#[test]
fn p256_double_scalar_verify_matches_reference() {
    verify_body!(lib256, e256, p256(), sha256, 256);
}

#[test]
fn p384_double_scalar_verify_matches_reference() {
    verify_body!(lib384, e384, p384(), sha384, 384);
}
use ecdsa::p256 as e256;
use ecdsa::p384 as e384;

// ------------------------------------------------------------------------------------------------ integers

/// Schoolbook `base ^ exp mod m` through `Uint::mul` and `rem`, nothing from the Montgomery code.
fn ref_pow(base: &Uint, exp: &Uint, m: &Uint) -> Uint {
    let mut acc = Uint::one().rem(m).unwrap();
    let b = base.rem(m).unwrap();
    for i in (0..exp.bits()).rev() {
        acc = acc.mod_mul(&acc, m).unwrap();
        if exp.bit(i) {
            acc = acc.mod_mul(&b, m).unwrap();
        }
    }
    acc
}

fn odd_modulus(rng: &mut common::Rng, bits: usize) -> Uint {
    let mut m = rng.uint(bits).to_be_bytes();
    *m.last_mut().unwrap() |= 1;
    Uint::from_be_bytes(&m).unwrap()
}

#[test]
fn mod_exp_matches_schoolbook_for_many_widths() {
    let mut rng = common::Rng(0x9d_ef01);
    // Limb counts 1..=5 and a few larger, with bit lengths that leave the top limb full and nearly empty.
    for bits in [
        2usize, 3, 63, 64, 65, 127, 128, 129, 191, 192, 255, 256, 257, 320, 512, 1024,
    ] {
        let m = odd_modulus(&mut rng, bits);
        for exp_bits in [0usize, 1, 2, 17, 32, 33, 64, 100] {
            let e = if exp_bits == 0 {
                Uint::zero()
            } else {
                rng.uint(exp_bits)
            };
            let base = if bits > 1 {
                rng.uint(bits - 1).rem(&m).unwrap()
            } else {
                Uint::one()
            };
            assert_eq!(
                base.mod_exp(&e, &m).unwrap(),
                ref_pow(&base, &e, &m),
                "{bits}-bit modulus, {exp_bits}-bit exponent"
            );
        }
    }
}

#[test]
fn mod_exp_edge_bases_and_exponents() {
    let mut rng = common::Rng(0x77aa);
    for bits in [64usize, 128, 192, 2048] {
        let m = odd_modulus(&mut rng, bits);
        let m1 = m.sub(&Uint::one()).unwrap();
        for base in [Uint::zero(), Uint::one(), m1.clone(), Uint::from_u64(2)] {
            for e in [
                Uint::zero(),
                Uint::one(),
                Uint::from_u64(65537),
                Uint::from_u64(0x1_0000_0000),
                Uint::from_u64(u64::MAX),
            ] {
                assert_eq!(
                    base.mod_exp(&e, &m).unwrap(),
                    ref_pow(&base, &e, &m),
                    "{bits} bits, base {base:?}"
                );
            }
        }
    }
    // The all-ones modulus 2^(64 k) - 1 (R mod n is as small as it gets) and 2^(64 k - 1) + 1.
    for k in [1usize, 2, 3, 8] {
        let all = Uint::from_be_bytes(&vec![0xff; 8 * k]).unwrap();
        let mut low = vec![0u8; 8 * k];
        low[0] = 0x80;
        *low.last_mut().unwrap() |= 1;
        let low = Uint::from_be_bytes(&low).unwrap();
        for m in [all, low] {
            let e = rng.uint(40);
            let base = rng.uint(8 * k * 8 - 1);
            assert_eq!(base.mod_exp(&e, &m).unwrap(), ref_pow(&base, &e, &m));
        }
    }
}

#[test]
fn mod_exp_secret_matches_schoolbook_and_public_path() {
    let mut rng = common::Rng(0x5ec2e7);
    for bits in [2usize, 3, 64, 65, 128, 130, 257, 512, 1024, 2048] {
        let m = odd_modulus(&mut rng, bits);
        let mut exps = vec![
            Uint::zero(),
            Uint::one(),
            Uint::from_u64(15),
            Uint::from_u64(16),
        ];
        if bits > 4 {
            // all-zero windows below one set bit, all-ones, and random full-width values
            exps.push(Uint::one().shl(bits - 2).unwrap());
            exps.push(
                Uint::one()
                    .shl(bits - 1)
                    .unwrap()
                    .sub(&Uint::one())
                    .unwrap(),
            );
            exps.push(rng.uint(bits));
            exps.push(rng.uint(bits - 1));
        }
        for e in exps {
            if e.bits() > m.bits() {
                continue;
            }
            let base = rng.uint(bits.max(2) - 1).rem(&m).unwrap();
            let want = if bits <= 1024 || e.bits() <= 40 {
                ref_pow(&base, &e, &m)
            } else {
                base.mod_exp(&e, &m).unwrap()
            };
            assert_eq!(
                base.mod_exp_secret(&e, &m).unwrap(),
                want,
                "{bits}-bit modulus, {}-bit exponent",
                e.bits()
            );
            assert_eq!(base.mod_exp(&e, &m).unwrap(), want);
        }
    }
}

#[test]
fn rsa_public_op_with_conventional_exponent_roundtrips_at_2048() {
    // e = 65537 verify (public path) against the secret-exponent path: x^d^e == x.
    let k = common::gen_key(2048, 2048, 65537);
    let (n, e, d) = (
        Uint::from_be_bytes(&k.n).unwrap(),
        Uint::from_be_bytes(&k.e).unwrap(),
        Uint::from_be_bytes(&k.d).unwrap(),
    );
    let mut rng = common::Rng(42);
    for _ in 0..3 {
        let x = rng.uint(2040).rem(&n).unwrap();
        let s = x.mod_exp_secret(&d, &n).unwrap();
        assert_eq!(s.mod_exp(&e, &n).unwrap(), x);
        assert_eq!(s, x.mod_exp(&d, &n).unwrap());
    }
}

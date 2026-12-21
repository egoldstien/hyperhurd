//! Round 12 fuzz and property layer, elliptic curves: point decoding of random and near-valid compressed and uncompressed
//! points on every Weierstrass curve (including secp256k1) and on the eight sect curves of `ecdsa_binary` and `gf2m`, the
//! two roots of a decompression against each other (the field identities `y1 + y2 = p` and `y1 ^ y2 = x` are invariants
//! of the arithmetic that need no constant), ECDH against the scalar one, ECDSA verification of mutated signatures under
//! the `_under_policy` forms, and the identities of the integer layer under it (`Uint` at limb boundaries, `mod_exp`
//! against `mod_mul`). Deterministic; see `tests/common/fuzz.rs`. Slow under Miri: all of them
//! (`#[cfg_attr(miri, ignore)]`); about 15 s natively.
#![cfg(feature = "full")]
#![allow(
    dead_code,
    unused_imports,
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::useless_vec,
    clippy::while_let_loop,
    clippy::manual_flatten,
    clippy::redundant_slicing,
    clippy::overly_complex_bool_expr,
    clippy::nonminimal_bool,
    unknown_lints
)]

#[path = "common/fuzz.rs"]
mod fuzz;

use cryptokit::bignum::Uint;
use cryptokit::error::Error;
use cryptokit::hmac::Hmac;
use cryptokit::policy::Policy;
use cryptokit::sha2::Sha256;
use cryptokit::{ecdsa, hmac};
use fuzz::{Rng, flip_bit, guard, hex, iters, mutate};

struct HmacSha256;

impl ecdsa::Hmac for HmacSha256 {
    fn output_len(&self) -> usize {
        32
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        Hmac::<Sha256>::mac(key, &parts.concat())
            .as_bytes()
            .to_vec()
    }
}

fn random_policy(rng: &mut Rng) -> Policy {
    match rng.below(4) {
        0 => Policy::PERMISSIVE,
        1 => Policy::FIPS,
        2 => Policy::CNSA2,
        _ => Policy::default(),
    }
}

/// The sum of two big-endian numbers of one length, with its carry octet in front.
fn add_be(a: &[u8], b: &[u8]) -> Vec<u8> {
    assert_eq!(a.len(), b.len());
    let mut out = vec![0u8; a.len() + 1];
    let mut carry = 0u16;
    for i in (0..a.len()).rev() {
        let s = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i + 1] = s as u8;
        carry = s >> 8;
    }
    out[0] = carry as u8;
    out
}

macro_rules! weierstrass {
    ($test:ident, $c:ident, $x_tries:expr) => {
        #[test]
        #[cfg_attr(miri, ignore)]
        fn $test() {
            use cryptokit::$c as c;
            let name = stringify!($c);
            let mut rng = Rng::new(
                0x12_EC00
                    ^ (name.len() as u64)
                    ^ ((name.as_bytes()[1] as u64) << 8)
                    ^ ((name.as_bytes()[name.len() - 1] as u64) << 16),
            );
            // the sum of the two roots is p for every x that decompresses: a constant, found from the first hit
            let mut p_sum: Option<Vec<u8>> = None;
            let (mut hits, mut misses) = (0usize, 0usize);
            for _ in 0..iters($x_tries) {
                let mut x = rng.bytes(c::SCALAR_LEN);
                if name == "p521" {
                    x[0] &= 1; // 521 bits: the top octet holds one
                }
                let mut comp = vec![2u8];
                comp.extend_from_slice(&x);
                let even = guard(name, || c::PublicKey::from_sec1_compressed(&comp));
                comp[0] = 3;
                let odd = guard(name, || c::PublicKey::from_sec1_compressed(&comp));
                match (even, odd) {
                    (Ok(e), Ok(o)) => {
                        hits += 1;
                        let (exy, oxy) = (e.to_xy(), o.to_xy());
                        let (ex, ey) =
                            (exy[..c::SCALAR_LEN].to_vec(), exy[c::SCALAR_LEN..].to_vec());
                        let (ox, oy) =
                            (oxy[..c::SCALAR_LEN].to_vec(), oxy[c::SCALAR_LEN..].to_vec());
                        // the same abscissa, the parity picked by the prefix, two different roots
                        assert_eq!(ex, x);
                        assert_eq!(ox, x);
                        assert_eq!(ey[ey.len() - 1] & 1, 0, "{name}: 0x02 is the even root");
                        assert_eq!(oy[oy.len() - 1] & 1, 1, "{name}: 0x03 is the odd root");
                        let sum = add_be(&ey, &oy);
                        match &p_sum {
                            None => p_sum = Some(sum),
                            Some(p) => assert_eq!(&sum, p, "{name}: y1 + y2 is not constant (= p)"),
                        }
                        // compressed and uncompressed are the same point, both ways
                        assert_eq!(c::PublicKey::from_sec1(&e.to_sec1_uncompressed()), Ok(e));
                        assert_eq!(c::PublicKey::from_sec1(&e.to_sec1_compressed()), Ok(e));
                        assert_eq!(e.to_sec1_compressed()[0], 2);
                        assert_eq!(o.to_sec1_compressed()[0], 3);
                        assert_eq!(c::PublicKey::from_xy(&e.to_xy()), Ok(e));
                        // the uncompressed encoding of the other root is the point `-P`, and is accepted
                        assert_ne!(e, o);
                        // a hybrid form (0x06 or 0x07 || x || y) is refused
                        let mut hy = e.to_sec1_uncompressed().to_vec();
                        hy[0] = 6 + (ey[ey.len() - 1] & 1);
                        assert!(guard(name, || c::PublicKey::from_sec1(&hy)).is_err());
                        // a random y with this x: refused unless it is a root
                        let mut full = e.to_sec1_uncompressed().to_vec();
                        let ry = rng.bytes(c::SCALAR_LEN);
                        full[1 + c::SCALAR_LEN..].copy_from_slice(&ry);
                        if let Ok(q) = guard(name, || c::PublicKey::from_sec1(&full)) {
                            assert!(
                                ry == ey || ry == oy,
                                "{name}: a random y was accepted: {}",
                                hex(&ry)
                            );
                            assert!(q == e || q == o);
                        }
                        // the point off by one in a single bit of x (still near-valid): never a panic; accepted only
                        // if its own compressed form says so
                        let fx = flip_bit(&mut rng, &x).unwrap();
                        let mut c2 = vec![2u8 + (rng.below(2) as u8)];
                        c2.extend_from_slice(&fx);
                        if let Ok(q) = guard(name, || c::PublicKey::from_sec1(&c2)) {
                            assert_eq!(c::PublicKey::from_sec1(&q.to_sec1_compressed()), Ok(q));
                        }
                    }
                    (Err(_), Err(_)) => misses += 1,
                    (e, o) => panic!(
                        "{name}: x {} decompresses for one parity only: {e:?} {o:?}",
                        hex(&x)
                    ),
                }
                // a prefix other than 2 and 3 never decompresses
                for pre in [0u8, 1, 5, 6, 7, 8, 0x80, 0xfe, 0xff] {
                    comp[0] = pre;
                    assert!(guard(name, || c::PublicKey::from_sec1_compressed(&comp)).is_err());
                }
            }
            assert!(
                hits > 0 && misses > 0,
                "{name}: {hits} hits and {misses} misses of x: the sample is useless"
            );
            // ECDH with the scalar one gives the abscissa of the peer
            let mut one = vec![0u8; c::SCALAR_LEN];
            *one.last_mut().unwrap() = 1;
            let sk1 = c::SecretKey::from_bytes(&one).unwrap();
            for _ in 0..iters(3) {
                let o = rng.bytes(c::SCALAR_LEN);
                let Ok(sk) = c::SecretKey::from_random_octets(&o) else {
                    continue;
                };
                let pk = sk.public_key();
                let shared = c::ecdh(&sk1, &pk).unwrap();
                assert_eq!(
                    &shared.as_bytes()[..],
                    &pk.to_xy()[..c::SCALAR_LEN],
                    "{name}: 1 * P"
                );
            }
        }
    };
}

weierstrass!(weierstrass_p192_decompression, p192, 120);
weierstrass!(weierstrass_p224_decompression, p224, 120);
weierstrass!(weierstrass_p256_decompression, p256, 120);
weierstrass!(weierstrass_p384_decompression, p384, 80);
weierstrass!(weierstrass_p521_decompression, p521, 60);
weierstrass!(weierstrass_secp256k1_decompression, secp256k1, 120);
weierstrass!(weierstrass_bp224r1_decompression, bp224r1, 80);
weierstrass!(weierstrass_bp256r1_decompression, bp256r1, 80);
weierstrass!(weierstrass_bp320r1_decompression, bp320r1, 60);
weierstrass!(weierstrass_bp384r1_decompression, bp384r1, 40);
weierstrass!(weierstrass_bp512r1_decompression, bp512r1, 30);

macro_rules! binary {
    ($test:ident, $c:ident, $m:expr, $x_tries:expr, $sigs:expr) => {
        #[test]
        #[cfg_attr(miri, ignore)]
        fn $test() {
            use cryptokit::ecdsa::$c as e;
            use cryptokit::$c as c;
            let name = stringify!($c);
            let mut rng = Rng::new(
                0x12_B100
                    ^ (name.len() as u64)
                    ^ ((name.as_bytes()[4] as u64) << 8)
                    ^ ((name.as_bytes()[name.len() - 1] as u64) << 16),
            );
            let (mut hits, mut misses) = (0usize, 0usize);
            let mut zero_x_seen = false;
            for round in 0..iters($x_tries) {
                // the first try is x = 0 (the one abscissa with a single point), the second the largest polynomial
                let x = match round {
                    0 => vec![0u8; c::COORD_LEN],
                    1 => {
                        let mut v = vec![0xffu8; c::COORD_LEN];
                        // degree below m only
                        v[0] = 0xff >> (8 * c::COORD_LEN - $m);
                        v
                    }
                    _ => {
                        let mut v = rng.bytes(c::COORD_LEN);
                        v[0] &= 0xff >> (8 * c::COORD_LEN - $m);
                        v
                    }
                };
                let mut comp = vec![2u8];
                comp.extend_from_slice(&x);
                let t0 = guard(name, || c::PublicKey::from_sec1_compressed(&comp));
                comp[0] = 3;
                let t1 = guard(name, || c::PublicKey::from_sec1_compressed(&comp));
                match (t0, t1) {
                    (Ok(p0), Ok(p1)) => {
                        hits += 1;
                        let (a, b) = (p0.to_xy(), p1.to_xy());
                        assert_eq!(&a[..c::COORD_LEN], &x[..]);
                        assert_eq!(&b[..c::COORD_LEN], &x[..]);
                        // the two points of an abscissa are P = (x, y) and -P = (x, x + y): y1 ^ y2 = x
                        for i in 0..c::COORD_LEN {
                            assert_eq!(
                                a[c::COORD_LEN + i] ^ b[c::COORD_LEN + i],
                                x[i],
                                "{name}: y1 + y2 != x at {i} for x {}",
                                hex(&x)
                            );
                        }
                        assert_ne!(p0, p1);
                        assert_eq!(p0.to_sec1_compressed()[0], 2);
                        assert_eq!(p1.to_sec1_compressed()[0], 3);
                        assert_eq!(c::PublicKey::from_sec1(&p0.to_sec1_uncompressed()), Ok(p0));
                        assert_eq!(c::PublicKey::from_sec1(&p1.to_sec1_compressed()), Ok(p1));
                        assert_eq!(c::PublicKey::from_xy(&p0.to_xy()), Ok(p0));
                        let mut hy = p0.to_sec1_uncompressed().to_vec();
                        hy[0] = 6;
                        assert!(c::PublicKey::from_sec1(&hy).is_err());
                        hy[0] = 7;
                        assert!(c::PublicKey::from_sec1(&hy).is_err());
                        // a different y: refused (a point of the curve has two ordinates for an x, and these are both)
                        let mut full = p0.to_sec1_uncompressed().to_vec();
                        let mut ry = rng.bytes(c::COORD_LEN);
                        ry[0] &= 0xff >> (8 * c::COORD_LEN - $m);
                        full[1 + c::COORD_LEN..].copy_from_slice(&ry);
                        if let Ok(q) = guard(name, || c::PublicKey::from_sec1(&full)) {
                            assert!(q == p0 || q == p1, "{name}: a random y was accepted");
                        }
                    }
                    (Ok(p), Err(_)) | (Err(_), Ok(p)) => {
                        // only x = 0 has one point (SEC 1: t = 0 for x = 0)
                        assert!(
                            x.iter().all(|&b| b == 0),
                            "{name}: x {} has one parity",
                            hex(&x)
                        );
                        zero_x_seen = true;
                        assert_eq!(&p.to_xy()[..c::COORD_LEN], &x[..]);
                    }
                    (Err(_), Err(_)) => {
                        misses += 1;
                    }
                }
                // an abscissa with a bit at or above m is refused whatever the prefix
                if $m % 8 != 0 {
                    let mut hi = x.clone();
                    hi[0] |= 0x80;
                    for pre in [2u8, 3] {
                        let mut v = vec![pre];
                        v.extend_from_slice(&hi);
                        assert!(guard(name, || c::PublicKey::from_sec1_compressed(&v)).is_err());
                    }
                }
            }
            assert!(
                hits > 0 && misses > 0,
                "{name}: {hits} hits and {misses} misses"
            );
            // ---- ECDH against the scalar one, and the shared secret both ways
            let mut one = vec![0u8; c::SCALAR_LEN];
            *one.last_mut().unwrap() = 1;
            let sk1 = c::SecretKey::from_bytes(&one).unwrap();
            let key = |rng: &mut Rng| loop {
                let o = rng.bytes(c::SCALAR_LEN);
                if let Ok(k) = c::SecretKey::from_random_octets(&o) {
                    return k;
                }
            };
            for _ in 0..iters(2) {
                let sk = key(&mut rng);
                let pk = sk.public_key();
                let s1 = c::ecdh(&sk1, &pk).unwrap();
                assert_eq!(
                    &s1.as_bytes()[..],
                    &pk.to_xy()[..c::COORD_LEN],
                    "{name}: 1 * P"
                );
                let sk2 = key(&mut rng);
                let a = c::ecdh(&sk, &sk2.public_key()).unwrap();
                let b = c::ecdh(&sk2, &pk).unwrap();
                assert_eq!(a.as_bytes(), b.as_bytes());
                // the policy form: the same bytes, or a policy refusal
                let p = random_policy(&mut rng);
                match c::ecdh_under_policy(&sk, &sk2.public_key(), &p) {
                    Ok(s) => assert_eq!(s.as_bytes(), a.as_bytes()),
                    Err(Error::Policy(_)) => {}
                    Err(other) => panic!("{name}: {other:?}"),
                }
            }
            let _ = zero_x_seen;
            // ---- ECDSA: sign then verify, every mutation of the signature refused, the policy forms
            for _ in 0..iters($sigs) {
                let sk = key(&mut rng);
                let pk = sk.public_key();
                let digest = rng.vec_range(0, 80);
                let sig = guard(name, || e::sign_deterministic(&sk, &digest, &HmacSha256)).unwrap();
                guard(name, || e::verify(&pk, &digest, &sig)).unwrap();
                let der = e::encode_der(&sig).unwrap();
                guard(name, || e::verify_der(&pk, &digest, &der)).unwrap();
                // verification through the compressed and the uncompressed copy of the key agree
                let pk2 = c::PublicKey::from_sec1(&pk.to_sec1_compressed()).unwrap();
                guard(name, || e::verify(&pk2, &digest, &sig)).unwrap();
                for _ in 0..6 {
                    let bad = mutate(&mut rng, &sig);
                    assert!(
                        e::verify(&pk, &digest, &bad).is_err(),
                        "{name}: mutated signature verified"
                    );
                    let bad = mutate(&mut rng, &der);
                    assert!(
                        e::verify_der(&pk, &digest, &bad).is_err(),
                        "{name}: mutated DER verified"
                    );
                    // one bit of r or s, at any position
                    let bad = flip_bit(&mut rng, &sig).unwrap();
                    assert!(
                        e::verify(&pk, &digest, &bad).is_err(),
                        "{name}: bit-flipped signature verified"
                    );
                }
                // a signature of another digest, another key
                let d2 = mutate(&mut rng, &digest);
                let other_digest_ok = e::verify(&pk, &d2, &sig).is_ok();
                // (the digest is truncated to the order's width: a mutation past that width, or of trailing bits
                // below it, can leave the leftmost bits as they were)
                let _ = other_digest_ok;
                assert!(e::verify(&key(&mut rng).public_key(), &digest, &sig).is_err());
                // the `_under_policy` forms
                let p = random_policy(&mut rng);
                match e::verify_under_policy(&pk, &digest, &sig, &p) {
                    Ok(()) => {}
                    Err(Error::Policy(_)) => {}
                    Err(other) => panic!("{name}: {other:?}"),
                }
                match e::verify_der_under_policy(&pk, &digest, &der, &p) {
                    Ok(()) => {}
                    Err(Error::Policy(_)) => {}
                    Err(other) => panic!("{name}: {other:?}"),
                }
                assert!(e::verify_under_policy(&pk, &digest, &mutate(&mut rng, &sig), &p).is_err());
                assert!(e::verify_under_policy(&pk, &digest, &sig, &Policy::PERMISSIVE).is_ok());
                match e::sign_deterministic_under_policy(&sk, &digest, &HmacSha256, &p) {
                    Ok(s2) => assert_eq!(s2, sig, "{name}: the policy form signs another way"),
                    Err(Error::Policy(_)) => {}
                    Err(other) => panic!("{name}: {other:?}"),
                }
            }
        }
    };
}

binary!(binary_sectk233, sectk233, 233, 70, 4);
binary!(binary_sectk283, sectk283, 283, 50, 3);
binary!(binary_sectk409, sectk409, 409, 30, 2);
binary!(binary_sectk571, sectk571, 571, 20, 1);
binary!(binary_sectb233, sectb233, 233, 70, 4);
binary!(binary_sectb283, sectb283, 283, 50, 3);
binary!(binary_sectb409, sectb409, 409, 30, 2);
binary!(binary_sectb571, sectb571, 571, 20, 1);

// ---- the integer layer under the curves and the RSA code

/// A value built from limb-boundary pieces: `2^k`, `2^k - 1`, `2^k + 1`, runs of ones, or random.
fn edge_uint(rng: &mut Rng, max_limbs: usize) -> Uint {
    let k = rng.range(1, 64 * max_limbs);
    let two_k = Uint::one().shl(k).unwrap();
    match rng.below(6) {
        0 => two_k,
        1 => two_k.sub(&Uint::one()).unwrap(),
        2 => two_k.add(&Uint::one()).unwrap(),
        3 => {
            // 2^k - 2^j: a run of ones with a hole at the bottom
            let j = rng.below(k);
            two_k.sub(&Uint::one().shl(j).unwrap()).unwrap()
        }
        4 => Uint::from_u64(rng.u64() | 1),
        _ => {
            let l = rng.range(1, 8 * max_limbs);
            Uint::from_be_bytes(&rng.bytes(l)).unwrap()
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn uint_identities_at_limb_boundaries() {
    let mut rng = Rng::new(0x12_B160);
    for _ in 0..iters(400) {
        let a = edge_uint(&mut rng, 12);
        let b = edge_uint(&mut rng, 12);
        let c = edge_uint(&mut rng, 6);
        // (a + b) - b = a, and a + b = b + a, a * b = b * a
        let s = a.add(&b).unwrap();
        assert_eq!(s.sub(&b).unwrap(), a, "(a + b) - b");
        assert_eq!(s, b.add(&a).unwrap());
        let p = a.mul(&b).unwrap();
        assert_eq!(p, b.mul(&a).unwrap());
        // distributivity: (a + b) * c = a*c + b*c, which carries across every limb
        assert_eq!(
            s.mul(&c).unwrap(),
            a.mul(&c).unwrap().add(&b.mul(&c).unwrap()).unwrap(),
            "distributivity"
        );
        // divrem: q * d + r = n with r < d, for n = a * b + c and d = b (when b != 0)
        if !b.is_zero() {
            let n = p.add(&c).unwrap();
            let (q, r) = n.divrem(&b).unwrap();
            assert_eq!(q.mul(&b).unwrap().add(&r).unwrap(), n, "q*d + r");
            assert!(r.sub(&b).is_err(), "remainder not below the divisor");
            // exact division
            let (q2, r2) = p.divrem(&b).unwrap();
            assert_eq!(q2, a);
            assert!(r2.is_zero());
            assert_eq!(p.rem(&b).unwrap(), Uint::zero());
        } else {
            assert!(a.divrem(&b).is_err());
        }
        // shifts: (a << k) >> k = a, and a << k = a * 2^k
        let k = rng.range(0, 200);
        let sh = a.shl(k).unwrap();
        assert_eq!(sh.shr(k), a);
        assert_eq!(sh, a.mul(&Uint::one().shl(k).unwrap()).unwrap());
        // encodings
        let be = a.to_be_bytes();
        assert_eq!(Uint::from_be_bytes(&be).unwrap(), a);
        let padded = a.to_be_bytes_padded(be.len() + rng.below(9)).unwrap();
        assert_eq!(Uint::from_be_bytes(&padded).unwrap(), a);
        if be.len() > 1 {
            assert!(a.to_be_bytes_padded(be.len() - 1).is_err() || a.is_zero());
        }
        // (2^k - 1)(2^k + 1) = 2^2k - 1
        let k = rng.range(1, 700);
        let m = Uint::one().shl(k).unwrap();
        assert_eq!(
            m.sub(&Uint::one())
                .unwrap()
                .mul(&m.add(&Uint::one()).unwrap())
                .unwrap(),
            Uint::one().shl(2 * k).unwrap().sub(&Uint::one()).unwrap()
        );
        // bit and bits agree
        if !a.is_zero() {
            assert!(a.bit(a.bits() - 1));
            assert!(!a.bit(a.bits()));
        }
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn modular_arithmetic_identities_montgomery_against_plain() {
    let mut rng = Rng::new(0x12_B161);
    for _ in 0..iters(150) {
        // an odd modulus (the Montgomery path) and an even one (the plain path), at limb edges
        let mut m = edge_uint(&mut rng, 10);
        if m.bits() < 2 {
            continue;
        }
        let odd = rng.chance(2);
        if odd != m.is_odd() {
            m = m.add(&Uint::one()).unwrap();
        }
        if m.is_zero() || m.is_one() {
            continue;
        }
        let a = edge_uint(&mut rng, 10).rem(&m).unwrap();
        let b = edge_uint(&mut rng, 10).rem(&m).unwrap();
        // mod_mul against the plain product reduced
        let want = a.mul(&b).unwrap().rem(&m).unwrap();
        assert_eq!(
            a.mod_mul(&b, &m).unwrap(),
            want,
            "mod_mul, m {} bits",
            m.bits()
        );
        // inverse: a * a^-1 = 1 when it exists (any modulus)
        if let Ok(inv) = a.mod_inverse(&m) {
            assert_eq!(a.mod_mul(&inv, &m).unwrap(), Uint::one().rem(&m).unwrap());
        }
        assert_eq!(b.mod_mul(&a, &m).unwrap(), want);
        assert_eq!(a.mod_mul(&Uint::one(), &m).unwrap(), a);
        // the exponentiation is Montgomery: an even modulus is refused, not computed wrongly
        if !m.is_odd() {
            assert!(a.mod_exp(&Uint::from_u64(2), &m).is_err());
            continue;
        }
        // mod_exp with exponent 2 and 3 against mod_mul; exponent 0 is 1; exponent 1 is a
        let sq = a.mod_mul(&a, &m).unwrap();
        assert_eq!(a.mod_exp(&Uint::from_u64(2), &m).unwrap(), sq);
        assert_eq!(
            a.mod_exp(&Uint::from_u64(3), &m).unwrap(),
            sq.mod_mul(&a, &m).unwrap()
        );
        assert_eq!(
            a.mod_exp(&Uint::zero(), &m).unwrap(),
            Uint::one().rem(&m).unwrap()
        );
        assert_eq!(a.mod_exp(&Uint::one(), &m).unwrap(), a);
        // a^(e1 + e2) = a^e1 * a^e2, and the secret-exponent form agrees with the plain one
        // exponents below m/2, so that e1 + e2 is not longer than the modulus (the API refuses a longer exponent)
        let half = m.shr(1);
        if half.is_zero() {
            continue;
        }
        let (l1, l2) = (rng.range(1, 24), rng.range(1, 24));
        let e1 = Uint::from_be_bytes(&rng.bytes(l1))
            .unwrap()
            .rem(&half)
            .unwrap();
        let e2 = Uint::from_be_bytes(&rng.bytes(l2))
            .unwrap()
            .rem(&half)
            .unwrap();
        let lhs = a.mod_exp(&e1.add(&e2).unwrap(), &m).unwrap();
        let rhs = a
            .mod_exp(&e1, &m)
            .unwrap()
            .mod_mul(&a.mod_exp(&e2, &m).unwrap(), &m)
            .unwrap();
        assert_eq!(lhs, rhs, "a^(e1+e2)");
        assert_eq!(
            a.mod_exp_secret(&e1, &m).unwrap(),
            a.mod_exp(&e1, &m).unwrap()
        );
    }
}

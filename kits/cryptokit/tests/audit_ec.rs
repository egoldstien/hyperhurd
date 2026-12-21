//! Mutation-audit tests for the EC modules (see docs/notes/audit-ec.md): each test here was added because a
//! mutation of `x25519`, `p256`, `p384`, `ecdsa`, `mont` or `weier` survived the merge suite, or because a
//! boundary was only covered by review.
#![cfg(all(
    feature = "ecc",
    feature = "x25519",
    feature = "hmac",
    feature = "sha2"
))]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

#[path = "common/ec.rs"]
mod ec_support;

use std::cell::Cell;
use std::cmp::Ordering;

use cryptokit::ecdsa::Hmac;
use cryptokit::error::Error;
use cryptokit::x25519::{BASEPOINT, x25519};
use ec_support::{
    B, Ec, HmacSha, Rng, add, b_from_be, b_hex, b_to_be, cmp, hex, mulmod, p256, p384, powmod,
    sha256, sub, submod, x25519_ref,
};

const X256: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const X384: &str = "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5";

/// Points with a tiny `y`, so that `y + p` still fits the coordinate width: `(x, y)` with `y = 5` on P-256 and
/// `y = 1` on P-384. Produced once outside the repository (tlskit 3e0632a docs/notes/oracles.md); each test re-checks the curve
/// equation with the independent reference before relying on it.
const SMALL_Y_256: (&str, u32) = (
    "d7325d7646cd60d80a92738ceb345f844cffaf35841022cab176f692de8de1d7",
    5,
);
const SMALL_Y_384: (&str, u32) = (
    "2261b2bf605c22f2f3aef6338719b2c486388ad5240719a5257315969ef01ba27f0a104c89704773a81fdabee6ab5c78",
    1,
);

fn small(v: u32) -> B {
    let mut t = [0u32; 14];
    t[0] = v;
    t
}

/// HMAC over the crate's SHA-2 that replaces the output of chosen calls (counted from 0) with scripted values,
/// so the RFC 6979 retry loop can be driven into states a real HMAC reaches only with probability 2^-32 or less.
struct Scripted {
    bits: u32,
    forced: Vec<(usize, Vec<u8>)>,
    count: Cell<usize>,
}

impl Scripted {
    fn new(bits: u32, forced: Vec<(usize, Vec<u8>)>) -> Self {
        Self {
            bits,
            forced,
            count: Cell::new(0),
        }
    }
}

impl Hmac for Scripted {
    fn output_len(&self) -> usize {
        (self.bits / 8) as usize
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let i = self.count.get();
        self.count.set(i + 1);
        if let Some((_, v)) = self.forced.iter().find(|(j, _)| *j == i) {
            return v.clone();
        }
        HmacSha { bits: self.bits }.mac(key, parts)
    }
}

/// RFC 6979 3.2 steps b to h, written from the RFC text with the reference big integers. Returns the first
/// acceptable `k` and the number of candidate values tried.
fn ref_k(ec: &Ec, x: &[u8], digest: &[u8], h: &Scripted) -> (Vec<u8>, usize) {
    let len = ec.len;
    let d = if digest.len() > len {
        &digest[..len]
    } else {
        digest
    };
    let mut e = b_from_be(d);
    if cmp(&e, &ec.n) != Ordering::Less {
        e = sub(&e, &ec.n);
    }
    let bits2octets = b_to_be(&e, len);
    let hlen = h.output_len();
    let mut v = vec![1u8; hlen];
    let mut k = vec![0u8; hlen];
    k = h.mac(&k, &[&v, &[0], x, &bits2octets]);
    v = h.mac(&k, &[&v]);
    k = h.mac(&k, &[&v, &[1], x, &bits2octets]);
    v = h.mac(&k, &[&v]);
    let mut tries = 0;
    loop {
        let mut t = Vec::new();
        while t.len() < len {
            v = h.mac(&k, &[&v]);
            t.extend_from_slice(&v);
        }
        tries += 1;
        let cand = t[..len].to_vec();
        let kb = b_from_be(&cand);
        if !ec_support::is_zero(&kb) && cmp(&kb, &ec.n) == Ordering::Less {
            return (cand, tries);
        }
        k = h.mac(&k, &[&v, &[0]]);
        v = h.mac(&k, &[&v]);
    }
}

/// Forces the T blocks of the candidate that starts at HMAC call `start` to `target` (a `len`-octet value).
fn force_candidate(start: usize, target: &[u8], hlen: usize) -> Vec<(usize, Vec<u8>)> {
    let nb = target.len().div_ceil(hlen);
    let mut big = target.to_vec();
    big.resize(nb * hlen, 0xaa);
    (0..nb)
        .map(|i| (start + i, big[i * hlen..(i + 1) * hlen].to_vec()))
        .collect()
}

macro_rules! suite {
    ($modname:ident, $lib:ident, $ecdsa:ident, $ec:expr, $key:expr, $small:expr) => {
        mod $modname {
            use super::*;
            use cryptokit::ecdsa::$ecdsa as ecdsa;
            use cryptokit::$lib as lib;

            fn ec() -> Ec {
                $ec
            }

            fn sk() -> lib::SecretKey {
                lib::SecretKey::from_bytes(&hex($key)).unwrap()
            }

            fn n_plus(ec: &Ec, t: u32) -> Vec<u8> {
                b_to_be(&add(&ec.n, &small(t)), ec.len)
            }

            fn n_minus(ec: &Ec, t: u32) -> Vec<u8> {
                b_to_be(&sub(&ec.n, &small(t)), ec.len)
            }

            fn sec1(x: &B, y: &B, len: usize) -> Vec<u8> {
                let mut v = vec![4];
                v.extend(b_to_be(x, len));
                v.extend(b_to_be(y, len));
                v
            }

            fn parse(bytes: &[u8]) -> Result<lib::PublicKey, Error> {
                lib::PublicKey::from_sec1_uncompressed(bytes)
            }

            fn small_y_point(ec: &Ec) -> (B, B) {
                let (xh, y) = $small;
                let (x, y) = (b_hex(xh), small(y));
                assert!(ec.on_curve(&x, &y), "constant is a point (reference)");
                (x, y)
            }

            /// r or s equal to 0 or not below n never reaches the arithmetic: the range error, with its own
            /// message, comes back. (The arithmetic alone would also refuse r = 0 or s = 0 but with the
            /// "signature rejected" message, and s = 0 would go through a field inversion of zero.)
            #[test]
            fn verify_range_errors_are_the_range_error() {
                let ec = ec();
                let len = ec.len;
                let key = sk();
                let pk = key.public_key();
                let h = sha256(b"audit");
                let sig = ecdsa::sign_deterministic(&key, &h, &HmacSha { bits: 256 }).unwrap();
                ecdsa::verify(&pk, &h, &sig).unwrap();
                let (r, s) = sig.split_at(len);
                let join = |r: &[u8], s: &[u8]| [r, s].concat();
                let range = || Err(Error::Invalid("r or s outside [1, n-1]"));
                let bad = [
                    vec![0u8; len],
                    b_to_be(&ec.n, len),
                    n_plus(&ec, 1),
                    vec![0xffu8; len],
                ];
                for b in &bad {
                    assert_eq!(ecdsa::verify(&pk, &h, &join(b, s)), range(), "r = {b:02x?}");
                    assert_eq!(ecdsa::verify(&pk, &h, &join(r, b)), range(), "s = {b:02x?}");
                }
                assert_eq!(ecdsa::verify(&pk, &h, &join(&bad[0], &bad[0])), range());
                // In range but wrong: 1, 1 and n-1, n-1 are rejected by the equation, not by the range check.
                let one = b_to_be(&small(1), len);
                let nm1 = n_minus(&ec, 1);
                for v in [&one, &nm1] {
                    assert_eq!(
                        ecdsa::verify(&pk, &h, &join(v, v)),
                        Err(Error::Invalid("signature rejected"))
                    );
                }
                // The other half of the pair: (r, n - s) is a valid signature too (no low-s rule).
                let neg_s = b_to_be(&sub(&ec.n, &b_from_be(s)), len);
                ecdsa::verify(&pk, &h, &join(r, &neg_s)).unwrap();
            }

            /// Nonce range, with the exact diagnostic: k = 0 would also come back as an error through the
            /// identity check inside signing, but with the other message, so the message pins which check ran.
            #[test]
            fn nonce_range_is_checked_before_signing() {
                let ec = ec();
                let len = ec.len;
                let key = sk();
                let pk = key.public_key();
                let h = sha256(b"audit");
                for k in [
                    vec![0u8; len],
                    b_to_be(&ec.n, len),
                    n_plus(&ec, 1),
                    vec![0xff; len],
                ] {
                    assert_eq!(
                        ecdsa::sign_with_nonce(&key, &h, &k),
                        Err(Error::Invalid("nonce outside [1, n-1]")),
                        "k = {k:02x?}"
                    );
                }
                let k1 = b_to_be(&small(1), len);
                let km1 = n_minus(&ec, 1);
                let s1 = ecdsa::sign_with_nonce(&key, &h, &k1).unwrap();
                let s2 = ecdsa::sign_with_nonce(&key, &h, &km1).unwrap();
                ecdsa::verify(&pk, &h, &s1).unwrap();
                ecdsa::verify(&pk, &h, &s2).unwrap();
                // x(-G) = x(G), so k = 1 and k = n - 1 give the same r and different s.
                assert_eq!(s1[..len], s2[..len]);
                assert_ne!(s1[len..], s2[len..]);
            }

            /// A nonce whose signature has s = 0 is refused. Constructible on the real curves: r depends only
            /// on k, so choose the digest as e = -r d mod n. (r = 0 would need a point kG with x = 0 mod n,
            /// which needs a discrete logarithm: only a toy curve can reach it.)
            #[test]
            fn nonce_giving_s_zero_is_refused() {
                let ec = ec();
                let len = ec.len;
                let key = sk();
                let pk = key.public_key();
                let d = b_from_be(&hex($key));
                let k = vec![7u8; len];
                let probe = ecdsa::sign_with_nonce(&key, &sha256(b"probe"), &k).unwrap();
                let r = b_from_be(&probe[..len]);
                let e = submod(&[0; 14], &mulmod(&r, &d, &ec.n), &ec.n);
                let digest = b_to_be(&e, len);
                assert_eq!(
                    ecdsa::sign_with_nonce(&key, &digest, &k),
                    Err(Error::Invalid("nonce gives r or s equal to zero"))
                );
                // Control: the next digest value signs fine and verifies.
                let digest1 = b_to_be(&add(&e, &small(1)), len);
                let ok = ecdsa::sign_with_nonce(&key, &digest1, &k).unwrap();
                ecdsa::verify(&pk, &digest1, &ok).unwrap();
                assert_eq!(ok[..len], probe[..len]);
                assert!(ok[len..].iter().any(|b| *b != 0));
            }

            /// bits2int of RFC 6979 2.3.2 for whole-octet curves: leftmost `len` octets, zero extension on the
            /// left, and one conditional subtraction of n; for signing with a nonce, deterministic signing
            /// and verification alike.
            #[test]
            fn digest_conversion() {
                let ec = ec();
                let len = ec.len;
                let key = sk();
                let pk = key.public_key();
                let k = vec![0x42u8; len];
                let sign = |d: &[u8]| ecdsa::sign_with_nonce(&key, d, &k).unwrap();
                let det =
                    |d: &[u8]| ecdsa::sign_deterministic(&key, d, &HmacSha { bits: 256 }).unwrap();
                let mut rng = Rng(99);
                let t = rng.bytes(len);
                // Truncation keeps the leftmost octets.
                let mut long = t.clone();
                long.extend(rng.bytes(16));
                assert_eq!(sign(&long), sign(&t));
                assert_eq!(det(&long), det(&t));
                let mut shifted = rng.bytes(16);
                shifted.extend(&t);
                assert_ne!(
                    sign(&shifted),
                    sign(&t),
                    "the rightmost octets are the ones dropped"
                );
                // Extension: a short digest is the same integer as its left-padded form.
                let short = rng.bytes(20);
                let mut padded = vec![0u8; len - 20];
                padded.extend(&short);
                assert_eq!(sign(&short), sign(&padded));
                assert_eq!(det(&short), det(&padded));
                assert_eq!(sign(&[]), sign(&vec![0u8; len]));
                assert_eq!(det(&[]), det(&vec![0u8; len]));
                ecdsa::verify(&pk, &short, &sign(&short)).unwrap();
                ecdsa::verify(&pk, &[], &sign(&[])).unwrap();
                // One conditional subtraction: digest n + t is the integer t, digest n is 0, all-ones is 2^k-1-n.
                let big = |t: u32| n_plus(&ec, t);
                assert_eq!(sign(&big(0)), sign(&vec![0u8; len]));
                assert_eq!(sign(&big(5)), sign(&b_to_be(&small(5), len)));
                assert_eq!(det(&big(5)), det(&b_to_be(&small(5), len)));
                let ones = vec![0xffu8; len];
                let reduced = b_to_be(&sub(&b_from_be(&ones), &ec.n), len);
                assert_eq!(sign(&ones), sign(&reduced));
                assert_eq!(det(&ones), det(&reduced));
                // Verification applies the same conversion, and the reference (which reduces once) agrees.
                let sig = sign(&big(5));
                ecdsa::verify(&pk, &big(5), &sig).unwrap();
                ecdsa::verify(&pk, &b_to_be(&small(5), len), &sig).unwrap();
                let pkb = pk.to_sec1_uncompressed();
                let q = Some((b_from_be(&pkb[1..=len]), b_from_be(&pkb[1 + len..])));
                assert!(ec.verify(
                    &q,
                    &big(5),
                    &b_from_be(&sig[..len]),
                    &b_from_be(&sig[len..])
                ));
                // n - 1 as a digest is not reduced and differs from 0.
                assert_ne!(sign(&n_minus(&ec, 1)), sign(&vec![0u8; len]));
            }

            /// RFC 6979 3.2 step h: candidates outside [1, n-1] are skipped with K = HMAC(V || 0x00) and a V
            /// update, and T is built from as many HMAC blocks as qlen needs. Real HMAC reaches this with
            /// probability 2^-32 (P-256) or less, so the HMAC is scripted; the expected k is computed by an
            /// independent transcription of the RFC and the call counts must match.
            #[test]
            fn rfc6979_retry_loop() {
                let ec = ec();
                let len = ec.len;
                let key = sk();
                let pk = key.public_key();
                let x = hex($key);
                for hbits in [256u32, 384] {
                    let hlen = (hbits / 8) as usize;
                    let nb = len.div_ceil(hlen);
                    let h = sha256(b"retry");
                    let candidates: [Vec<u8>; 3] =
                        [b_to_be(&ec.n, len), vec![0u8; len], vec![0xffu8; len]];
                    for rejected in 0..=3usize {
                        let mut forced = Vec::new();
                        for (i, c) in candidates.iter().take(rejected).enumerate() {
                            forced.extend(force_candidate(4 + i * (nb + 2), c, hlen));
                        }
                        let reference = Scripted::new(hbits, forced.clone());
                        let (k, tries) = ref_k(&ec, &x, &h, &reference);
                        assert_eq!(tries, rejected + 1, "P-{} hmac {hbits}", len * 8);
                        let want = ecdsa::sign_with_nonce(&key, &h, &k).unwrap();
                        let lib_hmac = Scripted::new(hbits, forced);
                        let got = ecdsa::sign_deterministic(&key, &h, &lib_hmac).unwrap();
                        assert_eq!(got, want, "P-{} hmac {hbits} rejected {rejected}", len * 8);
                        assert_eq!(
                            lib_hmac.count.get(),
                            reference.count.get(),
                            "same number of HMAC calls"
                        );
                        ecdsa::verify(&pk, &h, &got).unwrap();
                    }
                }
            }

            /// A coordinate in [p, 2^k) is refused even for y, when the residue is a valid point. The point
            /// with y = 5 (P-256) or y = 1 (P-384) makes y + p fit the coordinate width.
            #[test]
            fn y_not_below_p_is_refused() {
                let ec = ec();
                let len = ec.len;
                let (x, y) = small_y_point(&ec);
                assert!(parse(&sec1(&x, &y, len)).is_ok(), "the point itself");
                let neg = sub(&ec.p, &y);
                assert!(parse(&sec1(&x, &neg, len)).is_ok(), "its negation");
                let yp = add(&y, &ec.p);
                assert_eq!(b_to_be(&yp, len + 1)[0], 0, "y + p fits in {len} octets");
                let range = Err(Error::Invalid("coordinate not below p"));
                assert_eq!(parse(&sec1(&x, &yp, len)), range);
                assert_eq!(parse(&sec1(&x, &ec.p, len)), range);
                assert_eq!(parse(&sec1(&ec.p, &y, len)), range);
                assert_eq!(parse(&sec1(&ec.p, &ec.p, len)), range);
                let ones = b_from_be(&vec![0xff; len]);
                assert_eq!(parse(&sec1(&ones, &ones, len)), range);
                // p - 1 is below p: refused by the equation, not by the range check.
                let pm1 = sub(&ec.p, &small(1));
                assert_eq!(
                    parse(&sec1(&pm1, &pm1, len)),
                    Err(Error::Invalid("point not on the curve"))
                );
                // x + p for the smallest-x point: same, for x.
                let (x1, y1) = ec.small_x_point();
                assert_eq!(parse(&sec1(&add(&x1, &ec.p), &y1, len)), range);
            }

            /// Coordinates equal to zero, and every spelling of the point at infinity.
            #[test]
            fn zero_coordinates_and_infinity_encodings() {
                let ec = ec();
                let len = ec.len;
                let off = || Err(Error::Invalid("point not on the curve"));
                let zero = small(0);
                assert_eq!(parse(&sec1(&zero, &zero, len)), off());
                // Prime order: no point has y = 0, whatever x is.
                let (x0, _) = small_y_point(&ec);
                for x in [small(0), small(1), small(2), x0, sub(&ec.p, &small(1))] {
                    assert_eq!(parse(&sec1(&x, &zero, len)), off(), "(x, 0)");
                }
                // x = 0 is a point exactly when b is a square (p = 3 mod 4: the root is b^((p+1)/4)); the
                // reference decides, and the library must agree for every y it is offered.
                let e = ec_support::shr1(&ec_support::shr1(&add(&ec.p, &small(1))));
                let root = powmod(&ec.b, &e, &ec.p);
                let b_is_square = mulmod(&root, &root, &ec.p) == ec.b;
                let neg_root = sub(&ec.p, &root);
                for y in [small(1), small(2), small(3), root, neg_root] {
                    assert_eq!(
                        parse(&sec1(&zero, &y, len)).is_ok(),
                        ec.on_curve(&zero, &y),
                        "(0, y)"
                    );
                }
                assert_eq!(parse(&sec1(&zero, &root, len)).is_ok(), b_is_square);
                // Infinity: SEC1 writes it as the single octet 0x00 (and ISO/X9.62 sometimes as padding).
                assert_eq!(parse(&[0]), Err(Error::Truncated));
                assert_eq!(parse(&[4]), Err(Error::Truncated));
                assert_eq!(
                    parse(&vec![0u8; 1 + 2 * len]),
                    Err(Error::Invalid("not an uncompressed point")),
                    "0x00 form octet at full length"
                );
                let mut long = vec![0u8];
                long.resize(2 + 2 * len, 0);
                assert!(matches!(parse(&long), Err(Error::TooLong(_))));
                // The projective identity (0 : 1 : 0) written as affine (0, 1), and as (0, p), (p, 0).
                assert_eq!(parse(&sec1(&zero, &small(1), len)), off());
                assert_eq!(
                    parse(&sec1(&zero, &ec.p, len)),
                    Err(Error::Invalid("coordinate not below p"))
                );
            }

            /// n and n + 1 are not private keys, whichever constructor is used; n - 1 and 1 are.
            #[test]
            fn private_scalars_n_and_n_plus_1() {
                let ec = ec();
                let len = ec.len;
                let range = || Err(Error::Invalid("private scalar outside [1, n-1]"));
                for bad in [
                    vec![0u8; len],
                    b_to_be(&ec.n, len),
                    n_plus(&ec, 1),
                    vec![0xff; len],
                ] {
                    assert_eq!(lib::SecretKey::from_bytes(&bad).map(|_| ()), range());
                    assert_eq!(
                        lib::SecretKey::from_random_octets(&bad).map(|_| ()),
                        range()
                    );
                }
                let one = lib::SecretKey::from_bytes(&b_to_be(&small(1), len)).unwrap();
                let nm1 = lib::SecretKey::from_bytes(&n_minus(&ec, 1)).unwrap();
                // (n-1)P = -P has the same x as P: ECDH with d = 1 and d = n - 1 gives equal secrets, and
                // for the small-x point the secret has leading zero octets that must all be kept.
                let (x1, y1) = ec.small_x_point();
                let peer = parse(&sec1(&x1, &y1, len)).unwrap();
                let a = lib::ecdh(&one, &peer).unwrap();
                let b = lib::ecdh(&nm1, &peer).unwrap();
                assert_eq!(a.as_bytes().as_slice(), b_to_be(&x1, len).as_slice());
                assert_eq!(a.as_bytes(), b.as_bytes());
                assert!(a.as_bytes()[..len - 2].iter().all(|v| *v == 0));
                // Public keys of 1 and n - 1 are G and -G.
                let g = ec.encode(&ec.g());
                assert_eq!(
                    one.public_key().to_sec1_uncompressed().as_slice(),
                    g.as_slice()
                );
            }

            /// A signature whose `R = u G + v Q` has an x-coordinate in [n, p) must verify, comparing
            /// `x mod n` with r. Real signers reach this with probability 2^-32 (P-256) or 2^-190 (P-384),
            /// so the signature is constructed: pick a point P with x = n + t, digest e, s = 1, r = t, and
            /// the public key Q = r^-1 (P - e G), which makes `e G + r Q = P`.
            #[test]
            fn verify_accepts_x_between_n_and_p() {
                let ec = ec();
                let len = ec.len;
                let root_e = ec_support::shr1(&ec_support::shr1(&add(&ec.p, &small(1))));
                let mut t = 1u32;
                let (x, y) = loop {
                    let x = add(&ec.n, &small(t));
                    assert_eq!(cmp(&x, &ec.p), Ordering::Less);
                    let m = &ec.p;
                    let rhs = ec_support::addmod(
                        &submod(
                            &mulmod(&mulmod(&x, &x, m), &x, m),
                            &mulmod(&small(3), &x, m),
                            m,
                        ),
                        &ec.b,
                        m,
                    );
                    let y = powmod(&rhs, &root_e, m);
                    if mulmod(&y, &y, m) == rhs {
                        break (x, y);
                    }
                    t += 1;
                };
                assert!(ec.on_curve(&x, &y));
                let (r, one, e) = (small(t), small(1), small(12345));
                let eg = ec.mul_pt(&e, &ec.g()).map(|(gx, gy)| (gx, sub(&ec.p, &gy)));
                let diff = ec.add_pt(&Some((x, y)), &eg);
                let q = ec.mul_pt(&ec_support::invmod(&r, &ec.n), &diff);
                let pk = parse(&ec.encode(&q)).unwrap();
                let digest = b_to_be(&e, len);
                let sig = [b_to_be(&r, len), b_to_be(&one, len)].concat();
                assert!(ec.verify(&q, &digest, &r, &one), "reference agrees");
                ecdsa::verify(&pk, &digest, &sig).unwrap();
                let wrong = [b_to_be(&small(t + 1), len), b_to_be(&one, len)].concat();
                assert_eq!(
                    ecdsa::verify(&pk, &digest, &wrong),
                    Err(Error::Invalid("signature rejected"))
                );
            }

            /// `e + r d = 0 (mod n)` makes `u G + v Q` the identity: refused, not mistaken for a point.
            #[test]
            fn verify_identity_sum_is_rejected() {
                let ec = ec();
                let len = ec.len;
                let key = sk();
                let pk = key.public_key();
                let d = b_from_be(&hex($key));
                for rv in [1u32, 0x1234] {
                    let r = small(rv);
                    let e = submod(&[0; 14], &mulmod(&r, &d, &ec.n), &ec.n);
                    let digest = b_to_be(&e, len);
                    for s in [1u32, 77] {
                        let sig = [b_to_be(&r, len), b_to_be(&small(s), len)].concat();
                        assert_eq!(
                            ecdsa::verify(&pk, &digest, &sig),
                            Err(Error::Invalid("signature rejected")),
                            "r = {rv}, s = {s}"
                        );
                    }
                }
            }

            /// A shared secret with a zero leading octet found by search, against the slow reference.
            #[test]
            fn ecdh_random_leading_zero_octet() {
                let ec = ec();
                let len = ec.len;
                let mut rng = Rng(0x1ead);
                let peer_d = lib::SecretKey::from_bytes(&hex($key)).unwrap();
                let peer = peer_d.public_key();
                let q = {
                    let b = peer.to_sec1_uncompressed();
                    Some((b_from_be(&b[1..=len]), b_from_be(&b[1 + len..])))
                };
                for _ in 0..20_000 {
                    let mut d = rng.bytes(len);
                    d[0] &= 0x7f;
                    let Ok(sk) = lib::SecretKey::from_bytes(&d) else {
                        continue;
                    };
                    let z = lib::ecdh(&sk, &peer).unwrap();
                    assert_eq!(z.as_bytes().len(), len);
                    if z.as_bytes()[0] == 0 {
                        let (rx, _) = ec.mul_pt(&b_from_be(&d), &q).unwrap();
                        assert_eq!(z.as_bytes().as_slice(), b_to_be(&rx, len).as_slice());
                        return;
                    }
                }
                panic!("no leading-zero secret found");
            }
        }
    };
}

suite!(p256_audit, p256, p256, p256(), X256, SMALL_Y_256);
suite!(p384_audit, p384, p384, p384(), X384, SMALL_Y_384);

/// All 32 combinations of the clamped bits (three low bits of the first octet, bits 254 and 255 of the last):
/// every one clamps to the same scalar, so all give the same output, and it equals the reference's.
#[test]
fn x25519_all_clamping_patterns() {
    let mut rng = Rng(25519);
    let mut points: Vec<[u8; 32]> = vec![BASEPOINT];
    for _ in 0..2 {
        points.push(rng.bytes(32).try_into().unwrap());
    }
    for u in &points {
        for _ in 0..2 {
            let base: [u8; 32] = rng.bytes(32).try_into().unwrap();
            let mut standard = base;
            standard[0] &= 0xf8;
            standard[31] = (standard[31] & 0x3f) | 0x40;
            let want = x25519_ref(&standard, u);
            assert_eq!(x25519(&standard, u), want);
            let mut seen = 0;
            for low in 0..8u8 {
                for top in 0..4u8 {
                    let mut k = base;
                    k[0] = (k[0] & 0xf8) | low;
                    k[31] = (k[31] & 0x3f) | (top << 6);
                    assert_eq!(x25519(&k, u), want, "low {low:03b} top {top:02b}");
                    seen += 1;
                }
            }
            assert_eq!(seen, 32);
            // The bits that are not clamped do matter.
            let mut k = standard;
            k[1] ^= 1;
            assert_ne!(x25519(&k, u), want);
            let mut k = standard;
            k[31] ^= 0x01;
            assert_ne!(x25519(&k, u), want);
            let mut k = standard;
            k[0] ^= 0x08;
            assert_ne!(x25519(&k, u), want);
        }
    }
}

/// `diffie_hellman` refuses an all-zero secret only: a secret whose octets XOR to zero (or whose maximum is
/// small) is still a secret. Found by search: about one key in 256 gives a nonzero output with XOR 0.
#[test]
fn x25519_secret_with_zero_xor_is_accepted() {
    use cryptokit::x25519::{SecretKey, diffie_hellman};
    let mut rng = Rng(0xfeed);
    for _ in 0..20_000 {
        let k: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let out = x25519(&k, &BASEPOINT);
        let xor = out.iter().fold(0u8, |a, b| a ^ b);
        if xor == 0 && out.iter().any(|b| *b != 0) {
            let z = diffie_hellman(&SecretKey::from_random_octets(k), &BASEPOINT).unwrap();
            assert_eq!(z.as_bytes(), &out);
            return;
        }
    }
    panic!("no key with XOR-zero output found");
}

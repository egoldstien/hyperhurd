//! Ed25519, the `PureEdDSA` instance over edwards25519 (RFC 8032 section 5.1): key derivation from a 32-octet
//! seed, signing and verification, and the two other instances of that section: Ed25519ctx (a context string,
//! [`SecretKey::sign_ctx`], [`verify_ctx`]) and Ed25519ph (the message hashed with SHA-512 first, [`SecretKey::sign_ph`],
//! [`verify_ph`]). The three share one key and one equation and differ in `dom2` only (RFC 8032 section 2), which is
//! why a signature of one never verifies as another. The FIPS mode refuses Ed25519ctx (FIPS 186-5 section 7 names
//! Ed25519 and Ed25519ph) and, for want of a self-test of its own, Ed25519ph.
//!
//! **What [`verify`] accepts**, since implementations differ:
//! * `S` must be below the group order `L` and both points must be canonically encoded (RFC 8032 5.1.3, 5.1.7).
//! * The equation checked is the one section 5.1.7 gives first, `[8][S]B = [8]R + [8][k]A'`. A verifier that
//!   checks `[S]B = R + [k]A'` instead (the RFC allows either) refuses some signatures made with a key or an `R`
//!   that has a low-order component; no signature [`SecretKey::sign`] makes is affected.
//! * A public key of small order (`[8]A` is the identity) is refused, which the RFC does not ask for: under such
//!   a key one signature verifies for every message. No key derived from a seed has small order.
//!
//! Field arithmetic is the crate's generic Montgomery code (`mont.rs`) instantiated twice, for `p = 2^255 - 19`
//! and for `L`. Secret scalars go through one fixed-window multiplication whose table is read in full with masks;
//! the addition formulas are complete, so no point needs a special case. Verification uses the same code, so
//! nothing here is variable-time on a scalar.
//!
//! <!-- example: ed25519 rfc8032 7.1 test 1 -->
//! # Example
//!
//! RFC 8032 section 7.1, test 1 (the empty message): the public key from a 32-octet seed, the signature, and verification.
//!
//! ```
//! use cryptokit::ed25519::{SecretKey, verify};
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let seed: [u8; 32] = hex("9d61b19deffd5a60ba844af492ec2cc4 4449c5697b326919703bac031cae7f60")
//!     .try_into()
//!     .unwrap();
//! let key = SecretKey::from_seed(seed);
//! let public = key.public_key();
//! assert_eq!(
//!     public.to_vec(),
//!     hex("d75a980182b10ab7d54bfed3c964073a 0ee172f3daa62325af021a68f707511a")
//! );
//!
//! let signature = key.sign(b"");
//! assert_eq!(
//!     signature.to_vec(),
//!     hex("e5564300c360ac729086e2cc806e828a 84877f1eb8e5d974d873e06522490155
//!          5fb8821590a33bacc61e39701cf9b46b d25bf5f0595bbe24655141438e7a100b")
//! );
//! verify(&public, b"", &signature).unwrap();
//! assert!(verify(&public, b"x", &signature).is_err());
//! ```

// Justified allows for this module: names such as `a`, `b`, `r`, `s`, `k` mirror the published formulas so the code
// can be read against them line by line; `from_mont` and `to_mont` are field operations taking `&self` (the
// modulus), not conversions of `self`.
#![allow(clippy::many_single_char_names, clippy::wrong_self_convention)]

use crate::ct::{Secret, Wipe, zeroize};
use crate::error::Error;
use crate::hash::Hash;
use crate::mont::{
    Field, SecretLimbs, hex_limbs, is_zero_bit, limbs_from_le, limbs_to_le, lt, mask, select,
    to_mont_const,
};
use crate::sha2::Sha512;

/// Octets in a private key seed (the RFC's "private key").
pub const SEED_LEN: usize = 32;

/// Octets in an encoded public key.
pub const PUBLIC_KEY_LEN: usize = 32;

/// Octets in a signature: the encodings of `R` and `S`.
pub const SIGNATURE_LEN: usize = 64;

/// `p = 2^255 - 19`.
const P_LIMBS: [u64; 4] =
    hex_limbs("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
const P: Field<4> = Field::new(P_LIMBS);

/// The group order `L = 2^252 + 27742317777372353535851937790883648493` (RFC 8032 section 5.1, table 1).
const ORDER: Field<4> = Field::new(hex_limbs(
    "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
));

/// An element of GF(p) from its integer value, in Montgomery form.
const fn element(hex: &str) -> [u64; 4] {
    to_mont_const(&hex_limbs(hex), &P_LIMBS)
}

/// `d` of edwards25519 (RFC 7748 section 4.1). A unit test recomputes it as `-121665/121666`.
const D: [u64; 4] = element("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3");
/// `2 d mod p`.
const D2: [u64; 4] = element("2406d9dc56dffce7198e80f2eef3d13000e0149a8283b156ebd69b9426b2f159");
/// `2^((p - 1) / 4)`, a square root of -1 (RFC 8032 section 5.1.3, step 3).
const SQRT_M1: [u64; 4] =
    element("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0");
/// The exponent `(p - 5) / 8`: a plain integer, not a field element.
const P58: [u64; 4] = hex_limbs("0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd");
/// The base point `B`, `X(P)` and `Y(P)` of RFC 7748 section 4.1.
const BASE_X: [u64; 4] =
    element("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a");
const BASE_Y: [u64; 4] =
    element("6666666666666666666666666666666666666666666666666666666666666658");

/// A point in extended homogeneous coordinates: `x = X/Z`, `y = Y/Z`, `x y = T/Z` (RFC 8032 section 5.1.4).
#[derive(Clone, Copy)]
struct Point {
    x: [u64; 4],
    y: [u64; 4],
    z: [u64; 4],
    t: [u64; 4],
}

impl Wipe for Point {
    fn wipe(&mut self) {
        for limbs in [&mut self.x, &mut self.y, &mut self.z, &mut self.t] {
            limbs.wipe();
        }
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        [self.x, self.y, self.z, self.t] == [[0; 4]; 4]
    }
}

impl Point {
    fn identity() -> Self {
        Self {
            x: [0; 4],
            y: P.one(),
            z: P.one(),
            t: [0; 4],
        }
    }

    fn base() -> Self {
        Self::from_affine(BASE_X, BASE_Y)
    }

    fn from_affine(x: [u64; 4], y: [u64; 4]) -> Self {
        Self {
            x,
            y,
            z: P.one(),
            t: P.mul(&x, &y),
        }
    }

    /// Complete addition: any two points of the curve, equal or not, the identity included.
    fn add(&self, q: &Self) -> Self {
        let a = P.mul(&P.sub(&self.y, &self.x), &P.sub(&q.y, &q.x));
        let b = P.mul(&P.add(&self.y, &self.x), &P.add(&q.y, &q.x));
        let c = P.mul(&P.mul(&self.t, &D2), &q.t);
        let zz = P.mul(&self.z, &q.z);
        let d = P.add(&zz, &zz);
        let e = P.sub(&b, &a);
        let f = P.sub(&d, &c);
        let g = P.add(&d, &c);
        let h = P.add(&b, &a);
        Self {
            x: P.mul(&e, &f),
            y: P.mul(&g, &h),
            z: P.mul(&f, &g),
            t: P.mul(&e, &h),
        }
    }

    fn double(&self) -> Self {
        let a = P.sqr(&self.x);
        let b = P.sqr(&self.y);
        let zz = P.sqr(&self.z);
        let c = P.add(&zz, &zz);
        let h = P.add(&a, &b);
        let e = P.sub(&h, &P.sqr(&P.add(&self.x, &self.y)));
        let g = P.sub(&a, &b);
        let f = P.add(&c, &g);
        Self {
            x: P.mul(&e, &f),
            y: P.mul(&g, &h),
            z: P.mul(&f, &g),
            t: P.mul(&e, &h),
        }
    }

    fn neg(&self) -> Self {
        Self {
            x: P.sub(&[0; 4], &self.x),
            y: self.y,
            z: self.z,
            t: P.sub(&[0; 4], &self.t),
        }
    }

    /// `[k] self` for the little-endian integer `k`, which may be secret: 4-bit windows, the same operations
    /// for every `k`, and every table entry read for every window.
    fn mul(&self, k: &[u8; 32]) -> Self {
        let mut table = [Self::identity(); 16];
        for i in 1..16 {
            table[i] = table[i - 1].add(self);
        }
        // Which entry was selected, and every partial product, are functions of `k`.
        let mut r = Secret::new(Self::identity());
        let mut entry = Secret::new(Self::identity());
        for &octet in k.iter().rev() {
            for digit in [octet >> 4, octet & 15] {
                for _ in 0..4 {
                    *r = r.double();
                }
                Self::lookup(&table, digit, &mut entry);
                *r = r.add(&entry);
            }
        }
        *r
    }

    /// `table[digit]` for `digit < 16` written into `out`, reading every entry and combining them with masks.
    fn lookup(table: &[Self; 16], digit: u8, out: &mut Self) {
        *out = Self::identity();
        for (i, entry) in (0u64..).zip(table) {
            let m = mask(is_zero_bit(&[i ^ u64::from(digit)]));
            out.x = select(m, &entry.x, &out.x);
            out.y = select(m, &entry.y, &out.y);
            out.z = select(m, &entry.z, &out.z);
            out.t = select(m, &entry.t, &out.t);
        }
    }

    /// Whether `[8] self` is the identity. Public points only: the comparison is not constant-time.
    fn has_small_order(&self) -> bool {
        let p = self.double().double().double();
        // `y = 1` holds for the identity only, since the curve equation then forces `x = 0`.
        p.y == p.z
    }

    /// The 32-octet encoding (RFC 8032 section 5.1.2).
    fn encode(&self) -> [u8; 32] {
        // The projective `Z` of a point multiplied by a secret says more about the scalar than the point does.
        let z_inv = SecretLimbs::new(P.inv(&self.z));
        let x = P.from_mont(&P.mul(&self.x, &z_inv));
        let y = P.from_mont(&P.mul(&self.y, &z_inv));
        let mut out = [0u8; 32];
        limbs_to_le(&y, &mut out);
        out[31] |= u8::from(x[0] & 1 == 1) << 7;
        out
    }

    /// Decoding (RFC 8032 section 5.1.3), for public encodings only: it branches on the value. `None` for a `y`
    /// not below `p`, a `y` with no point on the curve, or `x = 0` with the sign bit set.
    fn decode(bytes: &[u8; 32]) -> Option<Self> {
        let sign = u64::from(bytes[31] >> 7);
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = limbs_from_le::<4>(&y_bytes);
        if !lt(&y, &P.m) {
            return None;
        }
        let y = P.to_mont(&y);
        let yy = P.sqr(&y);
        let u = P.sub(&yy, &P.one());
        let v = P.add(&P.mul(&D, &yy), &P.one());
        let v3 = P.mul(&P.sqr(&v), &v);
        let v7 = P.mul(&P.sqr(&v3), &v);
        let mut x = P.mul(&P.mul(&u, &v3), &P.pow(&P.mul(&u, &v7), &P58));
        let vxx = P.mul(&v, &P.sqr(&x));
        if vxx != u {
            if vxx != P.sub(&[0; 4], &u) {
                return None;
            }
            x = P.mul(&x, &SQRT_M1);
        }
        let plain = P.from_mont(&x);
        if plain == [0; 4] && sign == 1 {
            return None;
        }
        if plain[0] & 1 != sign {
            x = P.sub(&[0; 4], &x);
        }
        Some(Self::from_affine(x, y))
    }
}

/// `SHA-512` of the parts in order.
fn sha512(parts: &[&[u8]]) -> Secret<[u8; 64]> {
    let mut h = Sha512::new();
    for part in parts {
        h.update(part);
    }
    let mut out = Secret::new([0u8; 64]);
    // the gate of the FIPS mode is at the public functions here, which require the SHA-512 self-test too
    out.copy_from_slice(h.finalize_reset_unchecked().as_bytes());
    out
}

/// A 512-bit little-endian integer reduced modulo `L`, without a branch on its value.
fn reduce_wide(bytes: &[u8; 64]) -> SecretLimbs<4> {
    let lo = SecretLimbs::new(limbs_from_le::<4>(&bytes[..32]));
    let hi = SecretLimbs::new(limbs_from_le::<4>(&bytes[32..]));
    let lo = SecretLimbs::new(ORDER.to_mont(&lo));
    let lo = SecretLimbs::new(ORDER.from_mont(&lo));
    // `to_mont` multiplies by 2^256 modulo `L`, which is the weight of the high half.
    let hi = SecretLimbs::new(ORDER.to_mont(&hi));
    SecretLimbs::new(ORDER.add(&lo, &hi))
}

/// `(r + k s) mod L` for `r` and `k` below `L` and any `s`.
fn mul_add(k: &[u64; 4], s: &[u64; 4], r: &[u64; 4]) -> [u64; 4] {
    // `k` is public in a signature, so `k s` gives away `s`.
    let ks = SecretLimbs::new(ORDER.mul(&ORDER.to_mont(k), s));
    ORDER.add(r, &ks)
}

/// A signing key, expanded from its seed. Redacted from `Debug`, overwritten on drop (best effort).
pub struct SecretKey {
    /// The clamped secret scalar `s`, little-endian.
    scalar: Secret<[u8; 32]>,
    /// The second half of `SHA-512(seed)`, from which each nonce is derived.
    prefix: Secret<[u8; 32]>,
    /// The encoding of `[s]B`.
    public: [u8; PUBLIC_KEY_LEN],
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed25519 SecretKey(..)")
    }
}

impl SecretKey {
    /// Expands a 32-octet seed (RFC 8032 section 5.1.5). A new seed must come from a cryptographically secure
    /// source supplied by the caller (this crate has none); every 32-octet string is a valid one.
    #[must_use]
    ///
    /// # Panics
    ///
    /// With `fips-mode`, after `fips::enable`: in the error state, or if a self-test or the pair-wise consistency
    /// test of the key fails.
    pub fn from_seed(mut seed: [u8; SEED_LEN]) -> Self {
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::ED25519_KEY);
        let key = Self::from_seed_unchecked(&seed);
        zeroize(&mut seed);
        // a new key and an imported one come in the same way, so each is tested (IG 10.3.A Additional Comment 1)
        #[cfg(feature = "fips-mode")]
        if crate::fips::is_enabled() {
            let consistent = key.signs_for(&key.public);
            assert!(
                crate::fips::pairwise(crate::selftest::Test::Ed25519Sign, consistent).is_ok(),
                "cryptokit: FIPS mode: the module is in the error state"
            );
        }
        key
    }

    /// [`from_seed`](Self::from_seed) without the gate of the FIPS mode, for that mode's own self-tests.
    pub(crate) fn from_seed_unchecked(seed: &[u8; SEED_LEN]) -> Self {
        let h = sha512(&[seed]);
        let mut key = Self {
            scalar: Secret::new([0; 32]),
            prefix: Secret::new([0; 32]),
            public: [0; PUBLIC_KEY_LEN],
        };
        key.scalar.copy_from_slice(&h[..32]);
        key.prefix.copy_from_slice(&h[32..]);
        key.scalar[0] &= 0xf8;
        key.scalar[31] &= 0x7f;
        key.scalar[31] |= 0x40;
        let a = Secret::new(Point::base().mul(&key.scalar));
        key.public = a.encode();
        key
    }

    /// The encoded public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }

    /// The signature of `message` (RFC 8032 section 5.1.6). Deterministic: no randomness is used.
    ///
    /// # Panics
    ///
    /// With `fips-mode`, after `fips::enable`: in the error state.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::ED25519_SIGN);
        self.sign_unchecked(message)
    }

    /// [`SecretKey::sign`] after the rules of `policy`: [`crate::policy::Alg::Ed25519`] allowed.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal.
    ///
    /// # Panics
    ///
    /// As [`SecretKey::sign`].
    pub fn sign_under_policy(
        &self,
        message: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        policy.check_alg(crate::policy::Alg::Ed25519)?;
        Ok(self.sign(message))
    }

    /// Whether `public` verifies a signature of this key.
    #[cfg(feature = "fips-mode")]
    pub(crate) fn signs_for(&self, public: &[u8; PUBLIC_KEY_LEN]) -> bool {
        const MESSAGE: &[u8] = b"pair-wise consistency test";
        verify_unchecked(public, MESSAGE, &self.sign_unchecked(MESSAGE)).is_ok()
    }

    /// [`sign`](Self::sign) without the gate of the FIPS mode.
    pub(crate) fn sign_unchecked(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.sign_dom(&[], &[], message)
    }

    /// The signature with `dom2(F, C)` given as its two parts (`dom2_prefix(F, C)` and `C`); both empty for Ed25519.
    fn sign_dom(&self, dom: &[u8], context: &[u8], message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let r = reduce_wide(&sha512(&[dom, context, &*self.prefix, message]));
        let mut r_bytes = Secret::new([0u8; 32]);
        limbs_to_le(&r, &mut *r_bytes);
        let big_r = Secret::new(Point::base().mul(&r_bytes)).encode();
        let k = reduce_wide(&sha512(&[dom, context, &big_r, &self.public, message]));
        let s = SecretLimbs::new(limbs_from_le::<4>(&*self.scalar));
        let big_s = mul_add(&k, &s, &r);
        let mut signature = [0u8; SIGNATURE_LEN];
        signature[..32].copy_from_slice(&big_r);
        limbs_to_le(&big_s, &mut signature[32..]);
        #[cfg(test)]
        if crate::fault::armed() {
            signature[40] ^= 1;
        }
        self_check(&self.public, dom, context, message, &signature);
        signature
    }

    /// Ed25519ctx (RFC 8032 section 5.1.6 with `F = 0`): the signature of `message` under `context`, at most 255
    /// octets (RFC 8032 says it SHOULD NOT be empty; an empty one is accepted and differs from Ed25519). Deterministic.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a context over 255 octets; in the FIPS mode [`Error::Fips`] (not in FIPS 186-5).
    pub fn sign_ctx(&self, context: &[u8], message: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, "FIPS mode: Ed25519ctx is not in FIPS 186-5")?;
        let dom = dom2_prefix(0, context)?;
        Ok(self.sign_dom(&dom, context, message))
    }

    /// Ed25519ph (RFC 8032 section 5.1.6 with `F = 1`): the signature of the SHA-512 hash of `message` under `context`
    /// (at most 255 octets, possibly empty).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a context over 255 octets; in the FIPS mode [`Error::Fips`] (no self-test of this variant).
    pub fn sign_ph(&self, context: &[u8], message: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
        self.sign_ph_digest(context, &prehash(message))
    }

    /// [`SecretKey::sign_ph`] over a SHA-512 digest the caller computed (`PH(M)`), for a message too large or too
    /// streamed to hold.
    ///
    /// # Errors
    ///
    /// As [`SecretKey::sign_ph`].
    pub fn sign_ph_digest(
        &self,
        context: &[u8],
        digest: &[u8; 64],
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: Ed25519ph has no self-test in this crate and is refused",
        )?;
        let dom = dom2_prefix(1, context)?;
        Ok(self.sign_dom(&dom, context, digest))
    }

    /// [`SecretKey::sign_ctx`] after the rules of `policy`: [`crate::policy::Alg::Ed25519Ctx`] allowed.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`SecretKey::sign_ctx`].
    pub fn sign_ctx_under_policy(
        &self,
        context: &[u8],
        message: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        policy.check_alg(crate::policy::Alg::Ed25519Ctx)?;
        self.sign_ctx(context, message)
    }

    /// [`SecretKey::sign_ph`] after the rules of `policy`: [`crate::policy::Alg::Ed25519Ph`] allowed.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`SecretKey::sign_ph`].
    pub fn sign_ph_under_policy(
        &self,
        context: &[u8],
        message: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        policy.check_alg(crate::policy::Alg::Ed25519Ph)?;
        self.sign_ph(context, message)
    }
}

/// `"SigEd25519 no Ed25519 collisions" || octet(F) || octet(OLEN(C))`, the part of `dom2(F, C)` before the context
/// (RFC 8032 section 2).
fn dom2_prefix(flag: u8, context: &[u8]) -> Result<[u8; 34], Error> {
    let len = u8::try_from(context.len())
        .map_err(|_| Error::Invalid("Ed25519 context longer than 255 octets"))?;
    let mut out = [0u8; 34];
    out[..32].copy_from_slice(b"SigEd25519 no Ed25519 collisions");
    out[32] = flag;
    out[33] = len;
    Ok(out)
}

/// `PH(M)` of Ed25519ph: SHA-512.
fn prehash(message: &[u8]) -> [u8; 64] {
    let h = sha512(&[message]);
    *h
}

/// Ed25519ctx verification (RFC 8032 section 5.1.7 with `F = 0`) under `context`; the acceptance rules are those of
/// [`verify`].
///
/// # Errors
///
/// As [`verify`], and [`Error::Invalid`] for a context over 255 octets; in the FIPS mode [`Error::Fips`].
pub fn verify_ctx(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, "FIPS mode: Ed25519ctx is not in FIPS 186-5")?;
    let dom = dom2_prefix(0, context)?;
    verify_dom(public, &dom, context, message, signature)
}

/// Ed25519ph verification (RFC 8032 section 5.1.7 with `F = 1`) of the SHA-512 hash of `message` under `context`.
///
/// # Errors
///
/// As [`verify_ctx`].
pub fn verify_ph(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    verify_ph_digest(public, context, &prehash(message), signature)
}

/// [`verify_ph`] over a SHA-512 digest the caller computed.
///
/// # Errors
///
/// As [`verify_ctx`].
pub fn verify_ph_digest(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    digest: &[u8; 64],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: Ed25519ph has no self-test in this crate and is refused",
    )?;
    let dom = dom2_prefix(1, context)?;
    verify_dom(public, &dom, context, digest, signature)
}

/// [`verify_ctx`] after the rules of `policy`: [`crate::policy::Alg::Ed25519Ctx`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`verify_ctx`].
pub fn verify_ctx_under_policy(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Ed25519Ctx)?;
    verify_ctx(public, context, message, signature)
}

/// [`verify_ph`] after the rules of `policy`: [`crate::policy::Alg::Ed25519Ph`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`verify_ph`].
pub fn verify_ph_under_policy(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Ed25519Ph)?;
    verify_ph(public, context, message, signature)
}

/// Verifies a signature of `message` under `public` (RFC 8032 section 5.1.7); the module documentation says
/// exactly which signatures and keys are accepted.
///
/// # Errors
///
/// [`Error::Invalid`] for a public key that does not decode or has small order, an `R` that does not decode, an
/// `S` not below the group order, or a signature that does not satisfy the equation. With `fips-mode`, after
/// `fips::enable`, `Error::Fips` in the error state.
pub fn verify(
    public: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::ED25519_VERIFY)?;
    verify_unchecked(public, message, signature)
}

/// [`verify`] after the rules of `policy`: [`crate::policy::Alg::Ed25519`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`verify`].
pub fn verify_under_policy(
    public: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Ed25519)?;
    verify(public, message, signature)
}

/// [`verify`] without the gate of the FIPS mode.
pub(crate) fn verify_unchecked(
    public: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    verify_dom(public, &[], &[], message, signature)
}

/// The `sign-verify` check: the signature just made verifies under the public key of the signer. `EdDSA` signing returns an
/// array, not a `Result`, so a fault in the signing computation (which would leak the secret scalar to anyone who also
/// holds a correct signature of the same message) stops here with a panic instead of releasing the signature. Without the
/// feature it does nothing.
///
/// # Panics
///
/// When the signature does not verify.
#[cfg_attr(not(feature = "sign-verify"), allow(unused_variables))]
fn self_check(
    public: &[u8; PUBLIC_KEY_LEN],
    dom: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) {
    #[cfg(test)]
    #[allow(
        clippy::needless_return,
        reason = "nothing follows without `sign-verify`"
    )]
    if crate::fault::check_skipped() {
        return;
    }
    #[cfg(feature = "sign-verify")]
    assert!(
        verify_dom(public, dom, context, message, signature).is_ok(),
        "signature failed its self-check"
    );
}

/// The verification with `dom2(F, C)` given as its two parts, both empty for Ed25519.
fn verify_dom(
    public: &[u8; PUBLIC_KEY_LEN],
    dom: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    let a = Point::decode(public).ok_or(Error::Invalid("Ed25519 public key encoding"))?;
    if a.has_small_order() {
        return Err(Error::Invalid("Ed25519 public key of small order"));
    }
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);
    let r = Point::decode(&r_bytes).ok_or(Error::Invalid("Ed25519 signature R encoding"))?;
    if !lt(&limbs_from_le::<4>(&s_bytes), &ORDER.m) {
        return Err(Error::Invalid(
            "Ed25519 signature S is not below the group order",
        ));
    }
    let k = reduce_wide(&sha512(&[dom, context, &r_bytes, public, message]));
    let mut k_bytes = [0u8; 32];
    limbs_to_le(&k, &mut k_bytes);
    // [S]B - [k]A - R, which the cofactor must take to the identity.
    let difference = Point::base()
        .mul(&s_bytes)
        .add(&a.mul(&k_bytes).neg())
        .add(&r.neg());
    if difference.has_small_order() {
        Ok(())
    } else {
        Err(Error::Invalid("Ed25519 signature does not verify"))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::mont::trace;

    fn small(n: u64) -> [u64; 4] {
        P.to_mont(&[n, 0, 0, 0])
    }

    #[test]
    fn constants_match_their_definitions() {
        let minus = |x| P.sub(&[0; 4], &x);
        assert_eq!(D, P.mul(&minus(small(121_665)), &P.inv(&small(121_666))));
        assert_eq!(D2, P.add(&D, &D));
        assert_eq!(P.sqr(&SQRT_M1), minus(P.one()));
        // 8 (p - 5) / 8 + 5 = p
        let mut eight = P58;
        for _ in 0..3 {
            eight = crate::mont::add_n(&eight, &eight).0;
        }
        assert_eq!(crate::mont::add_n(&eight, &[5, 0, 0, 0]).0, P.m);
        // B is (x, 4/5) with x even, on -x^2 + y^2 = 1 + d x^2 y^2.
        assert_eq!(BASE_Y, P.mul(&small(4), &P.inv(&small(5))));
        let (xx, yy) = (P.sqr(&BASE_X), P.sqr(&BASE_Y));
        assert_eq!(
            P.sub(&yy, &xx),
            P.add(&P.one(), &P.mul(&D, &P.mul(&xx, &yy)))
        );
        assert_eq!(P.from_mont(&BASE_X)[0] & 1, 0);
    }

    #[test]
    fn the_base_point_has_order_l() {
        let mut l = [0u8; 32];
        limbs_to_le(&ORDER.m, &mut l);
        let identity = Point::identity().encode();
        assert_eq!(Point::base().mul(&l).encode(), identity);
        assert_ne!(Point::base().encode(), identity);
        assert!(!Point::base().has_small_order());
    }

    #[test]
    fn multiplication_agrees_with_repeated_addition() {
        let base = Point::base();
        let mut sum = Point::identity();
        for n in 0..40u8 {
            let mut k = [0u8; 32];
            k[0] = n;
            assert_eq!(base.mul(&k).encode(), sum.encode(), "{n}");
            assert_eq!(sum.double().encode(), sum.add(&sum).encode(), "{n}");
            sum = sum.add(&base);
        }
    }

    #[cfg(feature = "bignum")]
    #[test]
    fn wide_reduction_matches_the_big_integer_one() {
        use crate::bignum::Uint;
        let mut l = [0u8; 32];
        for (chunk, limb) in l.chunks_mut(8).zip(ORDER.m.iter().rev()) {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        let l = Uint::from_be_bytes(&l).unwrap();
        let mut seed = [0u8; 64];
        for fill in [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff] {
            seed.fill(fill);
            for i in 0..4 {
                seed[63 - i] ^= 0x5a;
                let mut got = [0u8; 32];
                limbs_to_le(&reduce_wide(&seed), &mut got);
                got.reverse();
                let mut be = seed;
                be.reverse();
                let want = Uint::from_be_bytes(&be).unwrap().rem(&l).unwrap();
                assert_eq!(
                    want.to_be_bytes_padded(32).unwrap()[..],
                    got[..],
                    "{fill:#x} {i}"
                );
            }
        }
    }

    /// Wycheproof at the pin has no signature that tells the two equations of section 5.1.7 apart, so one is made
    /// here: `R` gets the point of order 2 added, and `S` is computed for that `R`.
    #[test]
    fn verification_is_cofactored() {
        let key = SecretKey::from_seed([3; 32]);
        let message = b"message";
        // (0, -1): y = p - 1.
        let mut order_2 = [0xff; 32];
        order_2[0] = 0xec;
        order_2[31] = 0x7f;
        let order_2 = Point::decode(&order_2).unwrap();
        let r = [5, 0, 0, 0];
        let mut r_bytes = [0u8; 32];
        limbs_to_le(&r, &mut r_bytes);
        let big_r = Point::base().mul(&r_bytes).add(&order_2);
        let encoded = big_r.encode();
        let k = reduce_wide(&sha512(&[&encoded, &key.public, message]));
        let s = mul_add(&k, &limbs_from_le::<4>(&*key.scalar), &r);
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&encoded);
        limbs_to_le(&s, &mut signature[32..]);
        // Without the cofactor this signature does not hold.
        let mut k_bytes = [0u8; 32];
        limbs_to_le(&k, &mut k_bytes);
        let mut s_bytes = [0u8; 32];
        limbs_to_le(&s, &mut s_bytes);
        let a = Point::decode(&key.public).unwrap();
        let difference = Point::base()
            .mul(&s_bytes)
            .add(&a.mul(&k_bytes).neg())
            .add(&big_r.neg());
        assert_ne!(difference.encode(), Point::identity().encode());
        assert_eq!(verify(&key.public, message, &signature), Ok(()));
    }

    /// The eight points whose order divides 8, `[i]T` for a `T` of order 8. Computed, not listed: `[L]Q` is such a
    /// point for every `Q` of the curve.
    fn torsion() -> [Point; 8] {
        let mut l = [0u8; 32];
        limbs_to_le(&ORDER.m, &mut l);
        let identity = Point::identity().encode();
        for y in 2..=u8::MAX {
            let mut bytes = [0; 32];
            bytes[0] = y;
            let Some(q) = Point::decode(&bytes) else {
                continue;
            };
            let t = q.mul(&l);
            if t.double().double().encode() != identity {
                let mut all = [Point::identity(); 8];
                for i in 1..8 {
                    all[i] = all[i - 1].add(&t);
                }
                return all;
            }
        }
        panic!("no point of order 8 found");
    }

    /// `R` and `S = r + k a` for the key `public` whose part in the prime-order group is `[a]B`.
    fn signature_with(
        a: &[u8; 32],
        public: &[u8; 32],
        message: &[u8],
        r: u64,
        big_r: Point,
    ) -> [u8; 64] {
        let encoded = big_r.encode();
        let k = reduce_wide(&sha512(&[&encoded, public, message]));
        let s = mul_add(&k, &limbs_from_le::<4>(a), &[r, 0, 0, 0]);
        let mut signature = [0; 64];
        signature[..32].copy_from_slice(&encoded);
        limbs_to_le(&s, &mut signature[32..]);
        signature
    }

    fn times_base(r: u64) -> Point {
        let mut k = [0; 32];
        limbs_to_le(&[r, 0, 0, 0], &mut k);
        Point::base().mul(&k)
    }

    #[test]
    fn every_point_of_small_order_is_refused_as_a_key() {
        let points = torsion();
        let mut encodings = points.map(|p| p.encode());
        // R = identity and S = 0: under a key of small order the equation would hold for every message.
        let mut forged = [0; 64];
        forged[0] = 1;
        for (point, encoding) in points.iter().zip(&encodings) {
            assert!(point.has_small_order());
            assert!(!Point::base().add(point).has_small_order());
            assert_eq!(
                verify(encoding, b"anything", &forged),
                Err(Error::Invalid("Ed25519 public key of small order"))
            );
        }
        encodings.sort_unstable();
        assert!(encodings.windows(2).all(|w| w[0] != w[1]));
    }

    /// The cofactor is 8 and not 2 or 4: `R` may carry a component of any order dividing 8.
    #[test]
    fn an_r_with_a_component_of_small_order_verifies() {
        let key = SecretKey::from_seed([3; 32]);
        let base = times_base(5);
        for (i, t) in torsion().iter().enumerate() {
            let signature = signature_with(&key.scalar, &key.public, b"m", 5, base.add(t));
            assert_eq!(verify(&key.public, b"m", &signature), Ok(()), "[{i}]T");
        }
    }

    /// A key of mixed order, `[a]B` plus a point of small order, is not a key of small order.
    #[test]
    fn a_key_of_mixed_order_is_accepted() {
        let key = SecretKey::from_seed([3; 32]);
        let a = Point::decode(&key.public).unwrap();
        let big_r = times_base(5);
        for (i, t) in torsion().iter().enumerate().skip(1) {
            let public = a.add(t).encode();
            let mut signature = signature_with(&key.scalar, &public, b"m", 5, big_r);
            assert_eq!(verify(&public, b"m", &signature), Ok(()), "[{i}]T");
            signature[32] ^= 1;
            assert_eq!(
                verify(&public, b"m", &signature),
                Err(Error::Invalid("Ed25519 signature does not verify"))
            );
        }
    }

    /// A `y` decodes exactly when `x^2 = (y^2 - 1) / (d y^2 + 1)` has a root, told by Euler's criterion, and a root
    /// of zero takes no sign bit.
    #[test]
    fn decoding_agrees_with_the_curve_equation() {
        // (p - 1) / 2.
        let mut half = P.m;
        for i in 0..4 {
            half[i] >>= 1;
            if i < 3 {
                half[i] |= P.m[i + 1] << 63;
            }
        }
        let (mut on, mut off) = (0, 0);
        for n in 0..24u8 {
            let yy = P.sqr(&small(u64::from(n)));
            let u = P.sub(&yy, &P.one());
            let xx = P.mul(&u, &P.inv(&P.add(&P.mul(&D, &yy), &P.one())));
            let square = u == [0; 4] || P.pow(&xx, &half) == P.one();
            for sign in [0, 0x80] {
                let mut bytes = [0; 32];
                bytes[0] = n;
                bytes[31] = sign;
                let point = Point::decode(&bytes);
                assert_eq!(
                    point.is_some(),
                    square && !(u == [0; 4] && sign != 0),
                    "y = {n}, sign {sign:#x}"
                );
                match point {
                    Some(point) => {
                        assert_eq!(P.sqr(&point.x), xx);
                        assert_eq!(point.encode(), bytes);
                        on += 1;
                    }
                    None => off += 1,
                }
            }
        }
        assert!(on > 8 && off > 8, "{on} on the curve, {off} off it");
    }

    #[test]
    fn signing_performs_the_same_operations_for_every_secret() {
        let message = [0x5a; 100];
        let run = |fill: u8| {
            let (ops, sig) = trace::of(|| {
                crate::fault::without_check(|| SecretKey::from_seed([fill; 32]).sign(&message))
            });
            (ops, sig)
        };
        let (first, sig) = run(0);
        assert!(first.0 > 1000, "the recorder saw {} operations", first.0);
        for fill in [1, 0x55, 0xaa, 0xff] {
            let (ops, other) = run(fill);
            assert_ne!(other, sig);
            assert_eq!(ops, first, "seed of {fill:#x}");
        }
    }

    #[test]
    fn dropping_the_key_and_signing_wipe_their_secrets() {
        use crate::ct::observe;
        let before = observe::nonzero_drops();
        let key = SecretKey::from_seed([7; 32]);
        // The digest of the seed; the running point and selected entry of [s]B; [s]B; the inverse of its `Z`, the
        // power table and the running power behind it.
        assert_eq!(observe::nonzero_drops() - before, 7);
        let before = observe::nonzero_drops();
        let _ = crate::fault::without_check(|| key.sign(b"message"));
        // The nonce digest; the six values of its reduction, the last being the nonce; the nonce as octets; the
        // running point and selected entry of [r]B; [r]B; the inverse of its `Z`, the power table and the running
        // power; the
        // challenge digest and the six of its reduction (public, wiped by the same code); the scalar as limbs;
        // `k s`.
        assert_eq!(observe::nonzero_drops() - before, 23);
        // The scalar and the nonce prefix.
        let before = observe::nonzero_drops();
        drop(key);
        assert_eq!(observe::nonzero_drops() - before, 2);
    }

    /// A fault in the signing computation (the injected flip of one bit of `S`) is not released under `sign-verify`: the
    /// signing function panics, because it returns an array. Without the feature the faulty signature comes out and does
    /// not verify.
    #[test]
    fn a_faulty_signature_is_not_released() {
        let key = SecretKey::from_seed([0x42; SEED_LEN]);
        let good = key.sign(b"msg");
        assert!(verify_unchecked(&key.public_key(), b"msg", &good).is_ok());
        #[cfg(feature = "sign-verify")]
        {
            let r = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
                crate::fault::inject(|| key.sign(b"msg"))
            }));
            assert!(r.is_err(), "the faulty signature was returned");
        }
        #[cfg(not(feature = "sign-verify"))]
        {
            let bad = crate::fault::inject(|| key.sign(b"msg"));
            assert!(verify_unchecked(&key.public_key(), b"msg", &bad).is_err());
        }
    }
}

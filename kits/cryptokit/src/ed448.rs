//! Ed448, the `PureEdDSA` instance over edwards448 (RFC 8032 section 5.2): key derivation from a 57-octet seed,
//! signing and verification, with an optional context string, and Ed448ph (`HashEdDSA`: the message hashed with
//! SHAKE256 to 64 octets first, [`SecretKey::sign_ph`], [`verify_ph`]). The two differ in `dom4` only (RFC 8032
//! section 2), so a signature of one never verifies as the other. The FIPS mode refuses Ed448ph for want of a self-test
//! of its own.
//!
//! **What [`verify`] and [`verify_with_context`] accept**, since implementations differ, and the same policy as
//! `ed25519`:
//! * `S` must be below the group order `L` (so its last octet is zero too), the 455-bit `y` of both points must be
//!   below `p`, the seven spare bits of the last octet of an encoding must be zero, and `x = 0` takes no sign bit
//!   (RFC 8032 5.2.3, 5.2.7).
//! * The equation checked is the one section 5.2.7 gives first, `[4][S]B = [4]R + [4][k]A'`. A verifier that
//!   checks `[S]B = R + [k]A'` instead (the RFC allows either) refuses some signatures made with a key or an `R`
//!   that has a low-order component; no signature [`SecretKey::sign`] makes is affected.
//! * A public key of small order (`[4]A` is the identity) is refused, which the RFC does not ask for: under such
//!   a key one signature verifies for every message. No key derived from a seed has small order.
//! * The context is at most 255 octets and is empty by default. A signature made under one context does not verify
//!   under another, the empty one included, since `dom4` is hashed in both of the hashes of the scheme.
//!
//! Field arithmetic is the crate's generic Montgomery code (`mont.rs`) instantiated twice, for `p = 2^448 - 2^224 - 1`
//! and for `L`, over seven limbs. Secret scalars go through one fixed-window multiplication whose table is read in
//! full with masks; the addition formulas are complete (edwards448 is untwisted, `a = 1`, with a `d` that is not a
//! square), so no point needs a special case. Verification uses the same code, so nothing here is variable-time on a
//! scalar. The hash is SHAKE256 with 114 octets of output.

// Justified allows for this module: names such as `a`, `b`, `r`, `s`, `k` mirror the published formulas so the code
// can be read against them line by line; `from_mont` and `to_mont` are field operations taking `&self` (the
// modulus), not conversions of `self`.
#![allow(clippy::many_single_char_names, clippy::wrong_self_convention)]

use crate::ct::{Secret, Wipe, zeroize};
use crate::error::Error;
use crate::mont::{
    Field, SecretLimbs, hex_limbs, is_zero_bit, limbs_from_le, limbs_to_le, lt, mask, select,
    to_mont_const,
};
use crate::sha3::Shake256;

/// Octets in a private key seed (the RFC's "private key").
pub const SEED_LEN: usize = 57;

/// Octets in an encoded public key.
pub const PUBLIC_KEY_LEN: usize = 57;

/// Octets in a signature: the encodings of `R` and `S`.
pub const SIGNATURE_LEN: usize = 114;

/// Octets in the longest context (RFC 8032 section 5.2).
pub const MAX_CONTEXT_LEN: usize = 255;

/// Octets of the integers: `y` and the scalars fit in 448 bits, and the 57th octet of an encoding holds only the sign.
const WIDTH: usize = 56;

/// Octets of the digest `H` (RFC 8032 section 5.2, table 2).
const DIGEST_LEN: usize = 114;

/// `p = 2^448 - 2^224 - 1` (RFC 8032 section 5.2, table 2).
pub(crate) const P_LIMBS: [u64; 7] = hex_limbs(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
);
const P: Field<7> = Field::new(P_LIMBS);

/// The group order `L = 2^446 - 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d` (RFC 8032 section 5.2,
/// table 2; RFC 7748 section 4.2). A unit test recomputes it from that form.
const ORDER: Field<7> = Field::new(hex_limbs(
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
));

/// An element of GF(p) from its integer value, in Montgomery form.
const fn element(hex: &str) -> [u64; 7] {
    to_mont_const(&hex_limbs(hex), &P_LIMBS)
}

/// `d = -39081` of edwards448 (RFC 7748 section 4.2), as `p - 39081`. A unit test recomputes it.
const D: [u64; 7] = element(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffff6756",
);
/// The exponent `(p - 3) / 4`: a plain integer, not a field element (RFC 8032 section 5.2.3, step 2).
const P34: [u64; 7] = hex_limbs(
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffffffffffffffffffffffffffffffff",
);
/// The base point `B`, `X(P)` and `Y(P)` of edwards448 in RFC 7748 section 4.2 (decimal there, hexadecimal here).
const BASE_X: [u64; 7] = element(
    "4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e",
);
const BASE_Y: [u64; 7] = element(
    "693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14",
);

/// A point in projective coordinates: `x = X/Z`, `y = Y/Z` (RFC 8032 section 5.2.4).
#[derive(Clone, Copy)]
struct Point {
    x: [u64; 7],
    y: [u64; 7],
    z: [u64; 7],
}

impl Wipe for Point {
    fn wipe(&mut self) {
        for limbs in [&mut self.x, &mut self.y, &mut self.z] {
            limbs.wipe();
        }
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        [self.x, self.y, self.z] == [[0; 7]; 3]
    }
}

impl Point {
    /// `(0, 1)`, in projective coordinates `(0, Z, Z)`.
    fn identity() -> Self {
        Self {
            x: [0; 7],
            y: P.one(),
            z: P.one(),
        }
    }

    fn base() -> Self {
        Self {
            x: BASE_X,
            y: BASE_Y,
            z: P.one(),
        }
    }

    /// Complete addition: any two points of the curve, equal or not, the identity included.
    fn add(&self, q: &Self) -> Self {
        let a = P.mul(&self.z, &q.z);
        let b = P.sqr(&a);
        let c = P.mul(&self.x, &q.x);
        let d = P.mul(&self.y, &q.y);
        let e = P.mul(&P.mul(&D, &c), &d);
        let f = P.sub(&b, &e);
        let g = P.add(&b, &e);
        let h = P.mul(&P.add(&self.x, &self.y), &P.add(&q.x, &q.y));
        Self {
            x: P.mul(&a, &P.mul(&f, &P.sub(&P.sub(&h, &c), &d))),
            y: P.mul(&a, &P.mul(&g, &P.sub(&d, &c))),
            z: P.mul(&f, &g),
        }
    }

    fn double(&self) -> Self {
        let b = P.sqr(&P.add(&self.x, &self.y));
        let c = P.sqr(&self.x);
        let d = P.sqr(&self.y);
        let e = P.add(&c, &d);
        let h = P.sqr(&self.z);
        let j = P.sub(&P.sub(&e, &h), &h);
        Self {
            x: P.mul(&P.sub(&b, &e), &j),
            y: P.mul(&e, &P.sub(&c, &d)),
            z: P.mul(&e, &j),
        }
    }

    fn neg(&self) -> Self {
        Self {
            x: P.sub(&[0; 7], &self.x),
            y: self.y,
            z: self.z,
        }
    }

    /// `[k] self` for the little-endian integer `k`, which may be secret: 4-bit windows, the same operations
    /// for every `k`, and every table entry read for every window.
    fn mul(&self, k: &[u8; WIDTH]) -> Self {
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
        }
    }

    /// Whether `[4] self` is the identity. Public points only: the comparison is not constant-time.
    fn has_small_order(&self) -> bool {
        let p = self.double().double();
        // the identity is `(0, Z, Z)`; the other point with `x = 0` is `(0, -Z, Z)`
        p.x == [0; 7] && p.y == p.z
    }

    /// The 57-octet encoding (RFC 8032 section 5.2.2).
    fn encode(&self) -> [u8; PUBLIC_KEY_LEN] {
        // The projective `Z` of a point multiplied by a secret says more about the scalar than the point does.
        let z_inv = SecretLimbs::new(P.inv(&self.z));
        let x = P.from_mont(&P.mul(&self.x, &z_inv));
        let y = P.from_mont(&P.mul(&self.y, &z_inv));
        let mut out = [0u8; PUBLIC_KEY_LEN];
        limbs_to_le(&y, &mut out[..WIDTH]);
        out[WIDTH] = u8::from(x[0] & 1 == 1) << 7;
        out
    }

    /// Decoding (RFC 8032 section 5.2.3), for public encodings only: it branches on the value. `None` for a `y`
    /// not below `p` (the seven spare bits of the last octet included), a `y` with no point on the curve, or
    /// `x = 0` with the sign bit set.
    fn decode(bytes: &[u8; PUBLIC_KEY_LEN]) -> Option<Self> {
        let sign = u64::from(bytes[WIDTH] >> 7);
        // bits 448 to 454 belong to `y`, which is then not below `p`
        if bytes[WIDTH] & 0x7f != 0 {
            return None;
        }
        let y = limbs_from_le::<7>(&bytes[..WIDTH]);
        if !lt(&y, &P.m) {
            return None;
        }
        let y = P.to_mont(&y);
        let yy = P.sqr(&y);
        let u = P.sub(&yy, &P.one());
        let v = P.sub(&P.mul(&D, &yy), &P.one());
        // x = u^3 v (u^5 v^3)^((p - 3) / 4)
        let u2 = P.sqr(&u);
        let u3 = P.mul(&u2, &u);
        let u5 = P.mul(&u3, &u2);
        let v3 = P.mul(&P.sqr(&v), &v);
        let mut x = P.mul(&P.mul(&u3, &v), &P.pow(&P.mul(&u5, &v3), &P34));
        // `v x^2 = u` or there is no square root
        if P.mul(&v, &P.sqr(&x)) != u {
            return None;
        }
        let plain = P.from_mont(&x);
        if plain == [0; 7] && sign == 1 {
            return None;
        }
        if plain[0] & 1 != sign {
            x = P.sub(&[0; 7], &x);
        }
        Some(Self { x, y, z: P.one() })
    }
}

/// `SHAKE256` of the parts in order, 114 octets of it.
fn shake256(parts: &[&[u8]]) -> Secret<[u8; DIGEST_LEN]> {
    let mut h = Shake256::new();
    for part in parts {
        h.absorb(part);
    }
    let mut out = Secret::new([0u8; DIGEST_LEN]);
    // the gate of the FIPS mode is at the public functions here, which require the SHAKE256 self-test too
    h.finalize_xof_unchecked().squeeze_unchecked(&mut *out);
    out
}

/// The octets `"SigEd448" || octet(0) || octet(OLEN(context))` of `dom4(0, context)` (RFC 8032 section 2), which the
/// context itself follows. `phflag` is 0: this is `PureEdDSA`.
fn dom4_prefix(context: &[u8]) -> Result<[u8; 10], Error> {
    dom4_prefix_flag(0, context)
}

/// `"SigEd448" || octet(F) || octet(OLEN(context))` of `dom4(F, context)`: `F` is 0 for Ed448 and 1 for Ed448ph.
fn dom4_prefix_flag(flag: u8, context: &[u8]) -> Result<[u8; 10], Error> {
    let len = u8::try_from(context.len())
        .map_err(|_| Error::Invalid("Ed448 context longer than 255 octets"))?;
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(b"SigEd448");
    out[8] = flag;
    out[9] = len;
    Ok(out)
}

/// `PH(M)` of Ed448ph: `SHAKE256(M, 64)`.
fn prehash(message: &[u8]) -> [u8; 64] {
    let mut h = Shake256::new();
    h.absorb(message);
    let mut out = [0u8; 64];
    h.finalize_xof_unchecked().squeeze_unchecked(&mut out);
    out
}

/// A 912-bit little-endian integer (114 octets) reduced modulo `L`, without a branch on its value.
fn reduce_wide(bytes: &[u8; DIGEST_LEN]) -> SecretLimbs<7> {
    let lo = SecretLimbs::new(limbs_from_le::<7>(&bytes[..WIDTH]));
    let mid = SecretLimbs::new(limbs_from_le::<7>(&bytes[WIDTH..2 * WIDTH]));
    let hi = SecretLimbs::new(limbs_from_le::<7>(&bytes[2 * WIDTH..]));
    let lo = SecretLimbs::new(ORDER.to_mont(&lo));
    let lo = SecretLimbs::new(ORDER.from_mont(&lo));
    // `to_mont` multiplies by 2^448 modulo `L`, which is the weight of the middle part, and twice is that of the top.
    let mid = SecretLimbs::new(ORDER.to_mont(&mid));
    let hi = SecretLimbs::new(ORDER.to_mont(&hi));
    let hi = SecretLimbs::new(ORDER.to_mont(&hi));
    let sum = SecretLimbs::new(ORDER.add(&lo, &mid));
    SecretLimbs::new(ORDER.add(&sum, &hi))
}

/// `(r + k s) mod L` for `r` and `k` below `L` and any `s`.
fn mul_add(k: &[u64; 7], s: &[u64; 7], r: &[u64; 7]) -> [u64; 7] {
    // `k` is public in a signature, so `k s` gives away `s`.
    let ks = SecretLimbs::new(ORDER.mul(&ORDER.to_mont(k), s));
    ORDER.add(r, &ks)
}

/// A signing key, expanded from its seed. Redacted from `Debug`, overwritten on drop (best effort).
pub struct SecretKey {
    /// The pruned secret scalar `s`, little-endian (the 57th octet of the pruned buffer is zero and not kept).
    scalar: Secret<[u8; WIDTH]>,
    /// The second half of `SHAKE256(seed, 114)`, from which each nonce is derived.
    prefix: Secret<[u8; 57]>,
    /// The encoding of `[s]B`.
    public: [u8; PUBLIC_KEY_LEN],
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed448 SecretKey(..)")
    }
}

impl SecretKey {
    /// Expands a 57-octet seed (RFC 8032 section 5.2.5). A new seed must come from a cryptographically secure
    /// source supplied by the caller (this crate has none); every 57-octet string is a valid one.
    ///
    /// # Panics
    ///
    /// With `fips-mode`, after `fips::enable`: in the error state, or if a self-test or the pair-wise consistency
    /// test of the key fails.
    #[must_use]
    pub fn from_seed(mut seed: [u8; SEED_LEN]) -> Self {
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::ED448_KEY);
        let key = Self::from_seed_unchecked(&seed);
        zeroize(&mut seed);
        // a new key and an imported one come in the same way, so each is tested (IG 10.3.A Additional Comment 1)
        #[cfg(feature = "fips-mode")]
        if crate::fips::is_enabled() {
            let consistent = key.signs_for(&key.public);
            assert!(
                crate::fips::pairwise(crate::selftest::Test::Ed448Sign, consistent).is_ok(),
                "cryptokit: FIPS mode: the module is in the error state"
            );
        }
        key
    }

    /// [`from_seed`](Self::from_seed) without the gate of the FIPS mode, for that mode's own self-tests.
    pub(crate) fn from_seed_unchecked(seed: &[u8; SEED_LEN]) -> Self {
        let h = shake256(&[seed]);
        let mut key = Self {
            scalar: Secret::new([0; WIDTH]),
            prefix: Secret::new([0; 57]),
            public: [0; PUBLIC_KEY_LEN],
        };
        key.scalar.copy_from_slice(&h[..WIDTH]);
        key.prefix.copy_from_slice(&h[57..]);
        // the two low bits of the first octet are cleared, the whole last octet (not kept) is cleared, and the top
        // bit of the one before is set (RFC 8032 section 5.2.5, step 2)
        key.scalar[0] &= 0xfc;
        key.scalar[WIDTH - 1] |= 0x80;
        let a = Secret::new(Point::base().mul(&key.scalar));
        key.public = a.encode();
        key
    }

    /// The encoded public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }

    /// The signature of `message` under the empty context (RFC 8032 section 5.2.6). Deterministic: no randomness
    /// is used.
    ///
    /// # Panics
    ///
    /// With `fips-mode`, after `fips::enable`: in the error state.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::ED448_SIGN);
        self.sign_unchecked(&[], message)
    }

    /// [`sign`](Self::sign) under a context of at most [`MAX_CONTEXT_LEN`] octets. The signature verifies only under
    /// the same context.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a longer context.
    ///
    /// # Panics
    ///
    /// With `fips-mode`, after `fips::enable`: in the error state.
    pub fn sign_with_context(
        &self,
        context: &[u8],
        message: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::ED448_SIGN);
        dom4_prefix(context)?;
        Ok(self.sign_unchecked(context, message))
    }

    /// Whether `public` verifies a signature of this key.
    #[cfg(feature = "fips-mode")]
    pub(crate) fn signs_for(&self, public: &[u8; PUBLIC_KEY_LEN]) -> bool {
        const MESSAGE: &[u8] = b"pair-wise consistency test";
        verify_unchecked(public, &[], MESSAGE, &self.sign_unchecked(&[], MESSAGE)).is_ok()
    }

    /// [`sign`](Self::sign) without the gate of the FIPS mode, for a context of at most 255 octets (which the
    /// callers have checked).
    pub(crate) fn sign_unchecked(&self, context: &[u8], message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.sign_flagged(0, context, message)
    }

    /// The signature with `dom4(flag, context)`; `message` is `PH(M)` for Ed448ph.
    fn sign_flagged(&self, flag: u8, context: &[u8], message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let dom4 = dom4_prefix_flag(flag, context)
            .expect("the callers have checked the length of the context");
        let r = reduce_wide(&shake256(&[&dom4, context, &*self.prefix, message]));
        let mut r_bytes = Secret::new([0u8; WIDTH]);
        limbs_to_le(&r, &mut *r_bytes);
        let big_r = Secret::new(Point::base().mul(&r_bytes)).encode();
        let k = reduce_wide(&shake256(&[&dom4, context, &big_r, &self.public, message]));
        let s = SecretLimbs::new(limbs_from_le::<7>(&*self.scalar));
        let big_s = mul_add(&k, &s, &r);
        let mut signature = [0u8; SIGNATURE_LEN];
        signature[..PUBLIC_KEY_LEN].copy_from_slice(&big_r);
        // the 57th octet of `S` is zero
        limbs_to_le(
            &big_s,
            &mut signature[PUBLIC_KEY_LEN..PUBLIC_KEY_LEN + WIDTH],
        );
        #[cfg(test)]
        if crate::fault::armed() {
            signature[PUBLIC_KEY_LEN + 8] ^= 1;
        }
        self_check(&self.public, flag, context, message, &signature);
        signature
    }

    /// Ed448ph (RFC 8032 section 5.2.6 with `F = 1`): the signature of `SHAKE256(message, 64)` under `context`, at
    /// most [`MAX_CONTEXT_LEN`] octets (possibly empty). Deterministic.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a longer context; in the FIPS mode [`Error::Fips`] (no self-test of this variant).
    pub fn sign_ph(&self, context: &[u8], message: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
        self.sign_ph_digest(context, &prehash(message))
    }

    /// [`SecretKey::sign_ph`] over a `SHAKE256(M, 64)` digest the caller computed.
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
            "FIPS mode: Ed448ph has no self-test in this crate and is refused",
        )?;
        dom4_prefix_flag(1, context)?;
        Ok(self.sign_flagged(1, context, digest))
    }

    /// [`SecretKey::sign`] after the rules of `policy`: [`crate::policy::Alg::Ed448`] allowed.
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
        policy.check_alg(crate::policy::Alg::Ed448)?;
        Ok(self.sign(message))
    }

    /// [`SecretKey::sign_ph`] after the rules of `policy`: [`crate::policy::Alg::Ed448Ph`] allowed.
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
        policy.check_alg(crate::policy::Alg::Ed448Ph)?;
        self.sign_ph(context, message)
    }
}

/// Ed448ph verification (RFC 8032 section 5.2.7 with `F = 1`) of `SHAKE256(message, 64)` under `context`; the acceptance
/// rules are those of [`verify`].
///
/// # Errors
///
/// As [`verify_with_context`]; in the FIPS mode [`Error::Fips`].
pub fn verify_ph(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    verify_ph_digest(public, context, &prehash(message), signature)
}

/// [`verify_ph`] over a `SHAKE256(M, 64)` digest the caller computed.
///
/// # Errors
///
/// As [`verify_ph`].
pub fn verify_ph_digest(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    digest: &[u8; 64],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: Ed448ph has no self-test in this crate and is refused",
    )?;
    verify_flagged(public, 1, context, digest, signature)
}

/// [`verify`] after the rules of `policy`: [`crate::policy::Alg::Ed448`] allowed.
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
    policy.check_alg(crate::policy::Alg::Ed448)?;
    verify(public, message, signature)
}

/// [`verify_ph`] after the rules of `policy`: [`crate::policy::Alg::Ed448Ph`] allowed.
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
    policy.check_alg(crate::policy::Alg::Ed448Ph)?;
    verify_ph(public, context, message, signature)
}

/// Verifies a signature of `message` under `public` and the empty context (RFC 8032 section 5.2.7); the module
/// documentation says exactly which signatures and keys are accepted.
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
    verify_with_context(public, &[], message, signature)
}

/// [`verify`] under a context of at most [`MAX_CONTEXT_LEN`] octets.
///
/// # Errors
///
/// As [`verify`], and [`Error::Invalid`] for a longer context.
pub fn verify_with_context(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::ED448_VERIFY)?;
    verify_unchecked(public, context, message, signature)
}

/// [`verify_with_context`] without the gate of the FIPS mode.
pub(crate) fn verify_unchecked(
    public: &[u8; PUBLIC_KEY_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    verify_flagged(public, 0, context, message, signature)
}

/// The `sign-verify` check: the signature just made verifies under the public key of the signer. `EdDSA` signing returns an
/// array, not a `Result`, so a fault in the signing computation stops here with a panic instead of releasing the
/// signature. Without the feature it does nothing.
///
/// # Panics
///
/// When the signature does not verify.
#[cfg_attr(not(feature = "sign-verify"), allow(unused_variables))]
fn self_check(
    public: &[u8; PUBLIC_KEY_LEN],
    flag: u8,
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
        verify_flagged(public, flag, context, message, signature).is_ok(),
        "signature failed its self-check"
    );
}

/// The verification with `dom4(flag, context)`; `message` is `PH(M)` for Ed448ph.
fn verify_flagged(
    public: &[u8; PUBLIC_KEY_LEN],
    flag: u8,
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    let dom4 = dom4_prefix_flag(flag, context)?;
    let a = Point::decode(public).ok_or(Error::Invalid("Ed448 public key encoding"))?;
    if a.has_small_order() {
        return Err(Error::Invalid("Ed448 public key of small order"));
    }
    let mut r_bytes = [0u8; PUBLIC_KEY_LEN];
    r_bytes.copy_from_slice(&signature[..PUBLIC_KEY_LEN]);
    let r = Point::decode(&r_bytes).ok_or(Error::Invalid("Ed448 signature R encoding"))?;
    // `S` is 57 octets and below `L`, which has 446 bits: the last octet is zero
    let mut s_bytes = [0u8; WIDTH];
    s_bytes.copy_from_slice(&signature[PUBLIC_KEY_LEN..PUBLIC_KEY_LEN + WIDTH]);
    if signature[SIGNATURE_LEN - 1] != 0 || !lt(&limbs_from_le::<7>(&s_bytes), &ORDER.m) {
        return Err(Error::Invalid(
            "Ed448 signature S is not below the group order",
        ));
    }
    let k = reduce_wide(&shake256(&[&dom4, context, &r_bytes, public, message]));
    let mut k_bytes = [0u8; WIDTH];
    limbs_to_le(&k, &mut k_bytes);
    // [S]B - [k]A - R, which the cofactor must take to the identity.
    let difference = Point::base()
        .mul(&s_bytes)
        .add(&a.mul(&k_bytes).neg())
        .add(&r.neg());
    if difference.has_small_order() {
        Ok(())
    } else {
        Err(Error::Invalid("Ed448 signature does not verify"))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::mont::{add_n, trace};

    fn small(n: u64) -> [u64; 7] {
        P.to_mont(&[n, 0, 0, 0, 0, 0, 0])
    }

    /// A decimal integer below `2^448`, as RFC 7748 and RFC 8032 print the constants.
    fn decimal(digits: &str) -> [u64; 7] {
        let mut out = [0u64; 7];
        for digit in digits.bytes() {
            let mut carry = u128::from(digit - b'0');
            for limb in &mut out {
                let t = u128::from(*limb) * 10 + carry;
                *limb = u64::try_from(t & u128::from(u64::MAX)).unwrap();
                carry = t >> 64;
            }
            assert_eq!(carry, 0, "the integer does not fit");
        }
        out
    }

    const X_DECIMAL: &str = concat!(
        "22458004029592430018760433409989603624678964163256413424612",
        "54616869504154674060329090291928693579532825780320751",
        "46446173674602635247710"
    );
    const Y_DECIMAL: &str = concat!(
        "2988192100784814926760179304",
        "43930673437544040154080242095928241372331506189835876",
        "00353687865541878473398230323350346250053154506283266",
        "0"
    );
    const L_DECIMAL: &str = concat!(
        "13818",
        "06680989511535200738674851542688033669247488217860989",
        "4547503885"
    );

    /// `2^n` as limbs.
    fn power_of_two(n: usize) -> [u64; 7] {
        let mut out = [0u64; 7];
        out[n / 64] = 1 << (n % 64);
        out
    }

    #[test]
    fn constants_match_their_definitions() {
        let minus = |x| P.sub(&[0; 7], &x);
        // p = 2^448 - 2^224 - 1: the sum with 2^224 + 1 is 2^448, which leaves no limb of 7 and carries out.
        let (sum, carry) = add_n(&P.m, &add_n(&power_of_two(224), &small_plain(1)).0);
        assert_eq!((sum, carry), ([0; 7], 1));
        // d = -39081
        assert_eq!(D, minus(small(39_081)));
        // 4 (p - 3) / 4 + 3 = p
        let mut four = P34;
        for _ in 0..2 {
            four = add_n(&four, &four).0;
        }
        assert_eq!(add_n(&four, &small_plain(3)).0, P.m);
        // L = 2^446 - 0x8335dc16... (RFC 7748 section 4.2) and its decimal form (RFC 8032 table 2)
        let tail = hex_limbs::<7>(
            "000000000000000000000000000000000000000000000000000000008335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d",
        );
        assert_eq!(add_n(&ORDER.m, &tail).0, power_of_two(446));
        assert_eq!(add_n(&ORDER.m, &decimal(L_DECIMAL)).0, power_of_two(446));
        // B in decimal, and on x^2 + y^2 = 1 + d x^2 y^2
        assert_eq!(BASE_X, P.to_mont(&decimal(X_DECIMAL)));
        assert_eq!(BASE_Y, P.to_mont(&decimal(Y_DECIMAL)));
        let (xx, yy) = (P.sqr(&BASE_X), P.sqr(&BASE_Y));
        assert_eq!(
            P.add(&xx, &yy),
            P.add(&P.one(), &P.mul(&D, &P.mul(&xx, &yy)))
        );
        // d is not a square, which is what makes the addition formulas complete: Euler's criterion gives -1.
        let mut half = P.m;
        for i in 0..7 {
            half[i] >>= 1;
            if i < 6 {
                half[i] |= P.m[i + 1] << 63;
            }
        }
        assert_eq!(P.pow(&D, &half), minus(P.one()));
    }

    fn small_plain(n: u64) -> [u64; 7] {
        [n, 0, 0, 0, 0, 0, 0]
    }

    #[test]
    fn the_base_point_has_order_l() {
        let mut l = [0u8; WIDTH];
        limbs_to_le(&ORDER.m, &mut l);
        let identity = Point::identity().encode();
        assert_eq!(Point::base().mul(&l).encode(), identity);
        assert_ne!(Point::base().encode(), identity);
        assert!(!Point::base().has_small_order());
        // the encoding of the identity is y = 1 with the sign clear
        assert_eq!(identity[0], 1);
        assert!(identity[1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn multiplication_agrees_with_repeated_addition() {
        let base = Point::base();
        let mut sum = Point::identity();
        for n in 0..40u8 {
            let mut k = [0u8; WIDTH];
            k[0] = n;
            assert_eq!(base.mul(&k).encode(), sum.encode(), "{n}");
            assert_eq!(sum.double().encode(), sum.add(&sum).encode(), "{n}");
            sum = sum.add(&base);
        }
    }

    #[test]
    fn the_addition_is_complete_and_the_group_laws_hold() {
        let a = Point::base().double().add(&Point::base());
        let b = Point::base().double().double();
        let identity = Point::identity().encode();
        assert_eq!(a.add(&Point::identity()).encode(), a.encode());
        assert_eq!(Point::identity().add(&a).encode(), a.encode());
        assert_eq!(a.add(&a.neg()).encode(), identity);
        assert_eq!(a.add(&b).encode(), b.add(&a).encode());
        assert_eq!(
            a.add(&b).add(&Point::base()).encode(),
            a.add(&b.add(&Point::base())).encode()
        );
        assert_eq!(Point::identity().double().encode(), identity);
        // [2^446] B is a multiple the loop above does not reach: B has order L, so [L - 1] B = -B
        let mut l1 = [0u8; WIDTH];
        limbs_to_le(&ORDER.sub(&ORDER.m, &small_plain(1)), &mut l1);
        assert_eq!(
            Point::base().mul(&l1).encode(),
            Point::base().neg().encode()
        );
    }

    #[cfg(feature = "bignum")]
    #[test]
    fn wide_reduction_matches_the_big_integer_one() {
        use crate::bignum::Uint;
        let mut l = [0u8; WIDTH];
        for (chunk, limb) in l.chunks_mut(8).zip(ORDER.m.iter().rev()) {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        let l = Uint::from_be_bytes(&l).unwrap();
        let mut seed = [0u8; DIGEST_LEN];
        for fill in [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff] {
            seed.fill(fill);
            for i in 0..4 {
                seed[DIGEST_LEN - 1 - i] ^= 0x5a;
                seed[WIDTH + i] ^= 0xa5;
                seed[WIDTH - 1 - i] ^= 0x33;
                let mut got = [0u8; WIDTH];
                limbs_to_le(&reduce_wide(&seed), &mut got);
                got.reverse();
                let mut be = seed;
                be.reverse();
                let want = Uint::from_be_bytes(&be).unwrap().rem(&l).unwrap();
                assert_eq!(
                    want.to_be_bytes_padded(WIDTH).unwrap()[..],
                    got[..],
                    "{fill:#x} {i}"
                );
            }
        }
    }

    /// The four points whose order divides 4, `[i]T` for a `T` of order 4. Computed, not listed: `[L]Q` is such a
    /// point for every `Q` of the curve.
    fn torsion() -> [Point; 4] {
        let mut l = [0u8; WIDTH];
        limbs_to_le(&ORDER.m, &mut l);
        let identity = Point::identity().encode();
        for y in 2..=u8::MAX {
            let mut bytes = [0; PUBLIC_KEY_LEN];
            bytes[0] = y;
            let Some(q) = Point::decode(&bytes) else {
                continue;
            };
            let t = q.mul(&l);
            if t.double().encode() != identity {
                let mut all = [Point::identity(); 4];
                for i in 1..4 {
                    all[i] = all[i - 1].add(&t);
                }
                return all;
            }
        }
        panic!("no point of order 4 found");
    }

    #[test]
    fn the_torsion_group_is_cyclic_of_order_4() {
        let points = torsion();
        let identity = Point::identity().encode();
        let encodings = points.map(|p| p.encode());
        assert_eq!(encodings[0], identity);
        // (0, -1) is the point of order 2, and the two of order 4 are (1, 0) and (-1, 0)
        assert_eq!(points[2].encode(), {
            let mut minus_one = [0xff; PUBLIC_KEY_LEN];
            minus_one[0] = 0xfe;
            minus_one[28] = 0xfe;
            minus_one[56] = 0;
            minus_one
        });
        for (i, p) in points.iter().enumerate() {
            assert_eq!(p.double().double().encode(), identity, "[{i}]T");
            assert!(p.has_small_order());
            assert_eq!(p.double().encode() == identity, i % 2 == 0, "[{i}]T");
        }
        let mut sorted = encodings;
        sorted.sort_unstable();
        assert!(sorted.windows(2).all(|w| w[0] != w[1]));
    }

    /// `R` and `S = r + k a` for the key `public` whose part in the prime-order group is `[a]B`.
    fn signature_with(
        a: &[u8; WIDTH],
        public: &[u8; PUBLIC_KEY_LEN],
        context: &[u8],
        message: &[u8],
        r: u64,
        big_r: Point,
    ) -> [u8; SIGNATURE_LEN] {
        let encoded = big_r.encode();
        let dom4 = dom4_prefix(context).unwrap();
        let k = reduce_wide(&shake256(&[&dom4, context, &encoded, public, message]));
        let s = mul_add(&k, &limbs_from_le::<7>(a), &small_plain(r));
        let mut signature = [0; SIGNATURE_LEN];
        signature[..PUBLIC_KEY_LEN].copy_from_slice(&encoded);
        limbs_to_le(&s, &mut signature[PUBLIC_KEY_LEN..PUBLIC_KEY_LEN + WIDTH]);
        signature
    }

    fn times_base(r: u64) -> Point {
        let mut k = [0; WIDTH];
        limbs_to_le(&small_plain(r), &mut k);
        Point::base().mul(&k)
    }

    /// Wycheproof at the pin has no signature that tells the two equations of section 5.2.7 apart, so one is made
    /// here: `R` gets the point of order 2 added, and `S` is computed for that `R`.
    #[test]
    fn verification_is_cofactored() {
        let key = SecretKey::from_seed([3; 57]);
        let message = b"message";
        let big_r = times_base(5).add(&torsion()[2]);
        let signature = signature_with(&key.scalar, &key.public, b"", message, 5, big_r);
        // Without the cofactor this signature does not hold.
        let a = Point::decode(&key.public).unwrap();
        let k = reduce_wide(&shake256(&[
            &dom4_prefix(b"").unwrap(),
            &signature[..PUBLIC_KEY_LEN],
            &key.public,
            message,
        ]));
        let mut k_bytes = [0u8; WIDTH];
        limbs_to_le(&k, &mut k_bytes);
        let mut s_bytes = [0u8; WIDTH];
        s_bytes.copy_from_slice(&signature[PUBLIC_KEY_LEN..PUBLIC_KEY_LEN + WIDTH]);
        let difference = Point::base()
            .mul(&s_bytes)
            .add(&a.mul(&k_bytes).neg())
            .add(&big_r.neg());
        assert_ne!(difference.encode(), Point::identity().encode());
        assert_eq!(verify(&key.public, message, &signature), Ok(()));
    }

    #[test]
    fn every_point_of_small_order_is_refused_as_a_key() {
        let points = torsion();
        let mut encodings = points.map(|p| p.encode());
        // R = identity and S = 0: under a key of small order the equation would hold for every message.
        let mut forged = [0; SIGNATURE_LEN];
        forged[0] = 1;
        for (point, encoding) in points.iter().zip(&encodings) {
            assert!(point.has_small_order());
            assert!(!Point::base().add(point).has_small_order());
            assert_eq!(
                verify(encoding, b"anything", &forged),
                Err(Error::Invalid("Ed448 public key of small order"))
            );
        }
        encodings.sort_unstable();
        assert!(encodings.windows(2).all(|w| w[0] != w[1]));
    }

    /// The cofactor is 4 and not 2: `R` may carry a component of any order dividing 4.
    #[test]
    fn an_r_with_a_component_of_small_order_verifies() {
        let key = SecretKey::from_seed([3; 57]);
        let base = times_base(5);
        for (i, t) in torsion().iter().enumerate() {
            let signature = signature_with(&key.scalar, &key.public, b"c", b"m", 5, base.add(t));
            assert_eq!(
                verify_with_context(&key.public, b"c", b"m", &signature),
                Ok(()),
                "[{i}]T"
            );
        }
    }

    /// A key of mixed order, `[a]B` plus a point of small order, is not a key of small order.
    #[test]
    fn a_key_of_mixed_order_is_accepted() {
        let key = SecretKey::from_seed([3; 57]);
        let a = Point::decode(&key.public).unwrap();
        let big_r = times_base(5);
        for (i, t) in torsion().iter().enumerate().skip(1) {
            let public = a.add(t).encode();
            let mut signature = signature_with(&key.scalar, &public, b"", b"m", 5, big_r);
            assert_eq!(verify(&public, b"m", &signature), Ok(()), "[{i}]T");
            signature[PUBLIC_KEY_LEN] ^= 1;
            assert_eq!(
                verify(&public, b"m", &signature),
                Err(Error::Invalid("Ed448 signature does not verify"))
            );
        }
    }

    /// A `y` decodes exactly when `x^2 = (y^2 - 1) / (d y^2 - 1)` has a root, told by Euler's criterion, and a root
    /// of zero takes no sign bit.
    #[test]
    fn decoding_agrees_with_the_curve_equation() {
        // (p - 1) / 2.
        let mut half = P.m;
        for i in 0..7 {
            half[i] >>= 1;
            if i < 6 {
                half[i] |= P.m[i + 1] << 63;
            }
        }
        let (mut on, mut off) = (0, 0);
        for n in 0..24u8 {
            let yy = P.sqr(&small(u64::from(n)));
            let u = P.sub(&yy, &P.one());
            let xx = P.mul(&u, &P.inv(&P.sub(&P.mul(&D, &yy), &P.one())));
            let square = u == [0; 7] || P.pow(&xx, &half) == P.one();
            for sign in [0, 0x80] {
                let mut bytes = [0; PUBLIC_KEY_LEN];
                bytes[0] = n;
                bytes[WIDTH] = sign;
                let point = Point::decode(&bytes);
                assert_eq!(
                    point.is_some(),
                    square && !(u == [0; 7] && sign != 0),
                    "y = {n}, sign {sign:#x}"
                );
                match point {
                    Some(point) => {
                        assert_eq!(P.sqr(&P.mul(&point.x, &P.inv(&point.z))), xx, "y = {n}");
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
                crate::fault::without_check(|| SecretKey::from_seed([fill; 57]).sign(&message))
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
        let key = SecretKey::from_seed([7; 57]);
        // The digest of the seed; the running point and selected entry of [s]B; [s]B; the inverse of its `Z`, the
        // power table and the running power behind it.
        assert_eq!(observe::nonzero_drops() - before, 7);
        let before = observe::nonzero_drops();
        let _ = crate::fault::without_check(|| key.sign(b"message"));
        // The nonce digest; the ten values of its reduction (`reduce_wide`: the three parts, their three Montgomery
        // forms, a second form of the top part, the two partial sums), the last being the nonce; the nonce as
        // octets; the running point and selected entry of [r]B; [r]B; the inverse of its `Z`, the power table and
        // the running power; the challenge digest and the ten of its reduction (public, wiped by the same code);
        // the scalar as limbs; `k s`.
        assert_eq!(observe::nonzero_drops() - before, 31);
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
        assert!(verify_unchecked(&key.public_key(), &[], b"msg", &good).is_ok());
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
            assert!(verify_unchecked(&key.public_key(), &[], b"msg", &bad).is_err());
        }
    }
}

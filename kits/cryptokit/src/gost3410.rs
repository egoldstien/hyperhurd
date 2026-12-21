//! GOST R 34.10-2012 and GOST R 34.10-2001 signatures (RFC 7091, RFC 5832), the VKO key agreement and the key
//! derivations of RFC 7836, and the key agreement of the GOST `IKEv2` and TLS profiles (RFC 9385, RFC 9189).
//!
//! The group is the short Weierstrass curve `y^2 = x^3 + a x + b` of the `weier` engine with any `a`; the twisted
//! Edwards sets of RFC 7836 are used in their Weierstrass form, which the RFC prints beside them. Every parameter set the
//! RFCs of this crate's sources print is here ([`ParamSet`]); the constants are generated from the served RFC text by
//! `tools/gen_gost_constants.py` (`gost3410_params`), and the unit and integration tests re-derive for each that `p`
//! and `q` are prime, that the base point is on the curve, that `q P` is the zero point and what the cofactor is.
//!
//! # What the standard does
//!
//! Signing (RFC 7091 section 6.1): `e = alpha mod q` for the integer `alpha` of the digest, and `1` when that is zero;
//! `C = k P`, `r = x_C mod q`, `s = (r d + k e) mod q`; the signature is the pair `(r, s)`. Verifying (section 6.2):
//! `0 < r, s < q`, `v = e^-1`, `z1 = s v`, `z2 = -r v`, `C = z1 P + z2 Q`, accept when `x_C mod q = r`. The digest is the
//! caller's: this crate has no hash here, and the digest of GOST R 34.11-2012 must have as many bits as `q` (256 for the
//! 256-bit sets, 512 for the 512-bit sets), as RFC 7091 section 5.2 says. The digest octets of [`crate::streebog`] are
//! read as a little-endian integer (RFC 6986 prints a digest with its high-order octet first; see that module).
//!
//! # Wire forms
//!
//! The RFCs differ and each is a function here:
//!
//! * public key `x || y`, each little-endian: RFC 9558 section 2 (DNSKEY, algorithm 23), RFC 5933 section 2
//!   ([`PublicKey::from_xy_le`], [`PublicKey::to_xy_le`]), the same as the `IKEv2` key exchange data of RFC 9385 section 6
//!   and the TLS 1.3 `PlainPointRepresentation` of RFC 9367;
//! * signature `s || r`, each big-endian: RFC 4490 as RFC 5933 section 3 quotes it, RFC 9385 section 7
//!   ([`Signature::from_s_r_be`]); `r || s`, each little-endian: RFC 9367 section 5.3
//!   ([`Signature::from_r_s_le`]); `r || s` each big-endian: the vector `R || S` of RFC 7091 section 6.1 step 6
//!   ([`Signature::from_r_s_be`]). Which one RFC 9558 uses is recorded in `docs/notes/gost.md`.
//!
//! # Key agreement
//!
//! [`vko_256`] and [`vko_512`] are `VKO_GOSTR3410_2012_256` and `_512` of RFC 7836 section 4.3: the hash of the
//! point `K = (m/q * UKM * x mod q) * Q`, the coordinates `x` then `y` little-endian (RFC 7836 section 3). [`keg`] is the
//! `KEG` of RFC 9189 section 8.3.1 over [`kdf_tree_256`]; [`shared_x_le`] is the unhashed `x` of RFC 9385 section 6.
//! The peer public key is validated (on the curve, and in the subgroup of order `q`: RFC 9189 section 8.3.1 step 1,
//! RFC 9385 section 6.1) when a [`PublicKey`] is made.
//!
//! The GOST 28147-89 and Kuznyechik parts of RFC 9189 (`KExp15`, `KExp28147`, `CPDivers`, the CTR-OMAC and CNT-IMIT
//! modes) are not here: they need those block ciphers.
//!
//! # Side channels
//!
//! The scalar multiplications by a private scalar or a nonce use the constant-time fixed-window code of `weier`
//! (`docs/notes/ec-curves.md`); `r` and `s` are computed with Montgomery arithmetic; verification, which holds only
//! public values, uses the variable-time double multiplication. A nonce must come from a cryptographically secure
//! source and never repeat; this crate draws none ([`SecretKey::sign_with_nonce`]).
//!
//! GOST R 34.10 is not approved by FIPS 140-3: the mode of this crate refuses every operation here, and
//! [`crate::policy::Policy::FIPS`] leaves the algorithm and the curves out.

#![allow(clippy::many_single_char_names)] // the notation of RFC 7091: d, e, k, q, r, s, x, y

use alloc::vec::Vec;

use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use crate::gost3410_params as raw;
use crate::hash::Hash;
use crate::hmac::Hmac;
use crate::mont::{
    SecretLimbs, add_n, is_zero_bit, limbs_from_be, limbs_from_le, limbs_to_be, limbs_to_le, lt,
};
use crate::streebog::{Streebog256, Streebog512};
use crate::weier::Curve;

/// A parameter set: the curve, the base point, the order `q`. The names follow the groups of RFC 9189 section 6
/// (`GC256A` to `GC512C`); each doc line names the object identifiers the RFCs give it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParamSet {
    /// `id-GostR3410-2001-TestParamSet` (RFC 4357 section 11.4): the test curve of RFC 7091 section 7.
    Test,
    /// `GC256A`: `id-tc26-gost-3410-2012-256-paramSetA` (RFC 7836 appendix A.2, twisted Edwards, cofactor 4); the set of
    /// RFC 9558 and RFC 9385.
    Gc256A,
    /// `GC256B`: `id-GostR3410-2001-CryptoPro-A-ParamSet` and `-XchA-` (RFC 4357), `id-tc26-gost-3410-2012-256-paramSetB`
    /// (RFC 9189 section 10); the set of RFC 5933.
    Gc256B,
    /// `GC256C`: `id-GostR3410-2001-CryptoPro-B-ParamSet` (RFC 4357), `id-tc26-gost-3410-2012-256-paramSetC`.
    Gc256C,
    /// `GC256D`: `id-GostR3410-2001-CryptoPro-C-ParamSet` and `-XchB-` (RFC 4357), `id-tc26-gost-3410-2012-256-paramSetD`.
    Gc256D,
    /// `GC512A`: `id-tc26-gost-3410-12-512-paramSetA` (RFC 7836 appendix A.1).
    Gc512A,
    /// `GC512B`: `id-tc26-gost-3410-12-512-paramSetB` (RFC 7836 appendix A.1).
    Gc512B,
    /// `GC512C`: `id-tc26-gost-3410-2012-512-paramSetC` (RFC 7836 appendix A.2, twisted Edwards, cofactor 4).
    Gc512C,
}

const TEST_CURVE: Curve<4> = curve4(&raw::TEST);
const GC256A_CURVE: Curve<4> = curve4(&raw::GC256A);
const GC256B_CURVE: Curve<4> = curve4(&raw::GC256B);
const GC256C_CURVE: Curve<4> = curve4(&raw::GC256C);
const GC256D_CURVE: Curve<4> = curve4(&raw::GC256D);
const GC512A_CURVE: Curve<8> = curve8(&raw::GC512A);
const GC512B_CURVE: Curve<8> = curve8(&raw::GC512B);
const GC512C_CURVE: Curve<8> = curve8(&raw::GC512C);

const fn curve4(r: &raw::Raw) -> Curve<4> {
    Curve::with_a(r.p, r.q, r.a, r.b, r.x, r.y)
}

const fn curve8(r: &raw::Raw) -> Curve<8> {
    Curve::with_a(r.p, r.q, r.a, r.b, r.x, r.y)
}

/// Runs `$body` with `$c` bound to the curve of the set, so that the generic code is compiled for 4 and 8 limbs.
macro_rules! on_curve {
    ($set:expr, $c:ident => $body:expr) => {
        match $set {
            ParamSet::Test => {
                let $c = &TEST_CURVE;
                $body
            }
            ParamSet::Gc256A => {
                let $c = &GC256A_CURVE;
                $body
            }
            ParamSet::Gc256B => {
                let $c = &GC256B_CURVE;
                $body
            }
            ParamSet::Gc256C => {
                let $c = &GC256C_CURVE;
                $body
            }
            ParamSet::Gc256D => {
                let $c = &GC256D_CURVE;
                $body
            }
            ParamSet::Gc512A => {
                let $c = &GC512A_CURVE;
                $body
            }
            ParamSet::Gc512B => {
                let $c = &GC512B_CURVE;
                $body
            }
            ParamSet::Gc512C => {
                let $c = &GC512C_CURVE;
                $body
            }
        }
    };
}

/// The longest scalar, coordinate or digest: 64 octets.
const MAX_LEN: usize = 64;

/// Decodes the fixed-width lowercase hex of the generated constants.
fn hex_bytes(s: &str) -> Vec<u8> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    };
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| digit(p[0]) << 4 | digit(p[1]))
        .collect()
}

impl ParamSet {
    /// Every parameter set.
    pub const ALL: [Self; 8] = [
        Self::Test,
        Self::Gc256A,
        Self::Gc256B,
        Self::Gc256C,
        Self::Gc256D,
        Self::Gc512A,
        Self::Gc512B,
        Self::Gc512C,
    ];

    fn raw(self) -> &'static raw::Raw {
        match self {
            Self::Test => &raw::TEST,
            Self::Gc256A => &raw::GC256A,
            Self::Gc256B => &raw::GC256B,
            Self::Gc256C => &raw::GC256C,
            Self::Gc256D => &raw::GC256D,
            Self::Gc512A => &raw::GC512A,
            Self::Gc512B => &raw::GC512B,
            Self::Gc512C => &raw::GC512C,
        }
    }

    /// How a [`crate::policy::Policy`] names this set.
    #[must_use]
    pub const fn curve_id(self) -> crate::policy::Curve {
        use crate::policy::Curve;
        match self {
            Self::Test => Curve::GostTest,
            Self::Gc256A => Curve::Gost256A,
            Self::Gc256B => Curve::Gost256B,
            Self::Gc256C => Curve::Gost256C,
            Self::Gc256D => Curve::Gost256D,
            Self::Gc512A => Curve::Gost512A,
            Self::Gc512B => Curve::Gost512B,
            Self::Gc512C => Curve::Gost512C,
        }
    }

    /// The length in octets of a scalar, a coordinate and the digest to sign: 32 for the 256-bit sets, 64 for the
    /// 512-bit sets.
    #[must_use]
    pub const fn scalar_len(self) -> usize {
        match self {
            Self::Test | Self::Gc256A | Self::Gc256B | Self::Gc256C | Self::Gc256D => 32,
            Self::Gc512A | Self::Gc512B | Self::Gc512C => 64,
        }
    }

    /// The cofactor `m / q`: the group order the RFC prints over the order of the subgroup of the base point.
    #[must_use]
    pub fn cofactor(self) -> u64 {
        self.raw().cofactor
    }

    /// The prime `p` of the field, big-endian, `scalar_len` octets.
    #[must_use]
    pub fn p(self) -> Vec<u8> {
        hex_bytes(self.raw().p)
    }

    /// The coefficient `a`, big-endian, `scalar_len` octets.
    #[must_use]
    pub fn a(self) -> Vec<u8> {
        hex_bytes(self.raw().a)
    }

    /// The coefficient `b`, big-endian, `scalar_len` octets.
    #[must_use]
    pub fn b(self) -> Vec<u8> {
        hex_bytes(self.raw().b)
    }

    /// The order `q` of the subgroup of the base point, big-endian, `scalar_len` octets.
    #[must_use]
    pub fn q(self) -> Vec<u8> {
        hex_bytes(self.raw().q)
    }

    /// The `x` of the base point, big-endian.
    #[must_use]
    pub fn base_x(self) -> Vec<u8> {
        hex_bytes(self.raw().x)
    }

    /// The `y` of the base point, big-endian.
    #[must_use]
    pub fn base_y(self) -> Vec<u8> {
        hex_bytes(self.raw().y)
    }

    /// `(e, d, u, v)` of the twisted Edwards form (`e u^2 + v^2 = 1 + d u^2 v^2`) where RFC 7836 gives one, each
    /// big-endian: [`ParamSet::Gc256A`] and [`ParamSet::Gc512C`].
    #[must_use]
    pub fn edwards(self) -> Option<[Vec<u8>; 4]> {
        self.raw()
            .edwards
            .map(|[e, d, u, v]| [hex_bytes(e), hex_bytes(d), hex_bytes(u), hex_bytes(v)])
    }

    /// Whether the base point is on the curve and `q` times it is the zero point (a self-check of the constants).
    #[must_use]
    pub fn base_point_has_order_q(self) -> bool {
        on_curve!(self, c => base_point_has_order_q(c))
    }
}

fn base_point_has_order_q<const N: usize>(c: &Curve<N>) -> bool {
    let g = c.generator();
    let (gx, gy) = (g.x, g.y);
    let on = c.on_curve(&gx, &gy);
    let qg = c.mul(c.order(), &g);
    let at_zero = is_zero_bit(&qg.z) == 1;
    on && at_zero
}

#[cfg(feature = "fips-mode")]
fn fips_gate() -> Result<()> {
    crate::fips::restrict(
        false,
        "FIPS mode: GOST R 34.10 is not approved (and has no self-test in this crate)",
    )
}

#[cfg(feature = "fips-mode")]
fn fips_assert() {
    crate::fips::forbid("FIPS mode: GOST R 34.10 is not approved");
}

/// `x mod q` for any `x < 2^(64 N)`: the Montgomery form of `x` is fully reduced, so there and back is the residue.
fn reduce_q<const N: usize>(c: &Curve<N>, x: &[u64; N]) -> [u64; N] {
    c.fnn.from_mont(&c.fnn.to_mont(x))
}

/// `e` of RFC 7091 section 6.1 step 2: the digest, little-endian, modulo `q`, with `0` replaced by `1`.
fn digest_scalar<const N: usize>(c: &Curve<N>, digest: &[u8]) -> Result<[u64; N]> {
    if digest.len() < 8 * N {
        return Err(Error::Truncated);
    }
    if digest.len() > 8 * N {
        return Err(Error::TooLong("digest longer than the order"));
    }
    let mut e = reduce_q(c, &limbs_from_le::<N>(digest));
    if is_zero_bit(&e) == 1 {
        e = [0; N];
        e[0] = 1;
    }
    Ok(e)
}

/// A private key: an integer `d` with `0 < d < q` for one parameter set, held as big-endian octets.
///
/// Never printed by `Debug`; overwritten when dropped (best effort, see [`crate::ct`]).
pub struct SecretKey {
    set: ParamSet,
    d: [u8; MAX_LEN],
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GOST R 34.10 SecretKey(..)")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        ct::zeroize(&mut self.d);
    }
}

/// A validated public key: a point of the curve that is not the zero point and lies in the subgroup of order `q`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    set: ParamSet,
    x: [u8; MAX_LEN],
    y: [u8; MAX_LEN],
}

/// A signature `(r, s)`, both integers in `(0, q)`, held as big-endian octets of `scalar_len` each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    len: usize,
    r: [u8; MAX_LEN],
    s: [u8; MAX_LEN],
}

fn in_range<const N: usize>(c: &Curve<N>, v: &[u64; N]) -> bool {
    is_zero_bit(v) == 0 && lt(v, c.order())
}

impl SecretKey {
    /// A private key from its big-endian octets: exactly `scalar_len` octets, an integer in `[1, q - 1]`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::TooLong`] for another length, [`Error::Invalid`] outside `[1, q - 1]`;
    /// [`Error::Fips`] in the FIPS mode.
    pub fn from_be_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        fips_gate()?;
        let len = set.scalar_len();
        if bytes.len() < len {
            return Err(Error::Truncated);
        }
        if bytes.len() > len {
            return Err(Error::TooLong("private scalar"));
        }
        let ok = on_curve!(set, c => {
            let d = Secret::new(limbs_from_be_dyn(c, bytes));
            in_range(c, &d)
        });
        if !ok {
            return Err(Error::Invalid("private scalar outside [1, q-1]"));
        }
        let mut key = Self {
            set,
            d: [0; MAX_LEN],
        };
        key.d[..len].copy_from_slice(bytes);
        Ok(key)
    }

    /// [`SecretKey::from_be_bytes`] for the little-endian form that RFC 9385 appendix A.2 and the PKCS #8 example of RFC 9558
    /// section 2.2 use for a private key.
    ///
    /// # Errors
    ///
    /// As [`SecretKey::from_be_bytes`].
    pub fn from_le_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self> {
        // A longer input must not be cut to the buffer: the length rule of `from_be_bytes` is the one that applies.
        if bytes.len() > set.scalar_len() {
            #[cfg(feature = "fips-mode")]
            fips_gate()?;
            return Err(Error::TooLong("private scalar"));
        }
        let mut be = Secret::new([0u8; MAX_LEN]);
        let n = bytes.len().min(MAX_LEN);
        be[..n].copy_from_slice(&bytes[..n]);
        be[..n].reverse();
        Self::from_be_bytes(set, &be[..bytes.len().min(MAX_LEN)])
    }

    /// Key generation by rejection sampling: `scalar_len` octets from a cryptographically secure source (this crate has
    /// none), with the bits above the length of `q` cleared, are the key when they lie in `[1, q - 1]`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the octets fall outside the range (up to one draw in two for a set whose `q` is just over
    /// a power of two; the caller draws again and never reuses rejected octets); otherwise as
    /// [`SecretKey::from_be_bytes`].
    pub fn from_random_octets(set: ParamSet, octets: &[u8]) -> Result<Self> {
        let len = set.scalar_len();
        if octets.len() != len {
            return Self::from_be_bytes(set, octets);
        }
        let q = set.q();
        let qbits = 8 * len
            - q.iter().take_while(|&&b| b == 0).count() * 8
            - q.iter()
                .find(|&&b| b != 0)
                .map_or(0, |b| b.leading_zeros() as usize);
        let excess = 8 * len - qbits;
        let mut masked = Secret::new([0u8; MAX_LEN]);
        masked[..len].copy_from_slice(octets);
        // the bits above `qbits` of the first octet (`excess` is at most 7 for these sets)
        masked[0] &= 0xffu8 >> excess;
        Self::from_be_bytes(set, &masked[..len])
    }

    /// The parameter set of the key.
    #[must_use]
    pub const fn param_set(&self) -> ParamSet {
        self.set
    }

    /// The scalar as big-endian octets. Handle with the care owed to the key itself.
    #[must_use]
    pub fn expose_be_bytes(&self) -> Vec<u8> {
        self.d[..self.set.scalar_len()].to_vec()
    }

    /// The scalar as little-endian octets. Handle with the care owed to the key itself.
    #[must_use]
    pub fn expose_le_bytes(&self) -> Vec<u8> {
        let mut v = self.expose_be_bytes();
        v.reverse();
        v
    }

    /// The public key `Q = d P`.
    ///
    /// # Panics
    ///
    /// Never for a key made by this crate (`d` is in `[1, q - 1]`, so `d P` is not the zero point); in the FIPS mode, always.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        #[cfg(feature = "fips-mode")]
        fips_assert();
        let set = self.set;
        on_curve!(set, c => {
            let d = Secret::new(limbs_from_be_dyn(c, &self.d[..set.scalar_len()]));
            let q = Secret::new(c.mul(&d, &c.generator()));
            let (x, y) = c.to_affine(&q).expect("d in [1, q-1] cannot give the zero point");
            PublicKey::from_mont(set, c, &x, &y)
        })
    }

    /// Signs `digest` with the caller's nonce `k` (RFC 7091 section 6.1): `digest` is `scalar_len` octets, the
    /// output of the hash of GOST R 34.11-2012 of the same size as `q` (read little-endian, see the module
    /// documentation) and `nonce` is `k` as `scalar_len` big-endian octets in `[1, q - 1]`.
    ///
    /// The nonce must be uniformly random and secret; reusing or biasing it reveals the private key. There is no
    /// deterministic mode: no GOST standard defines one.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::TooLong`] for a wrong digest or nonce length, [`Error::Invalid`] when `k` is outside
    /// `[1, q - 1]` or gives `r = 0` or `s = 0` (the standard says to draw another one); [`Error::Fips`] in the FIPS mode.
    pub fn sign_with_nonce(&self, digest: &[u8], nonce: &[u8]) -> Result<Signature> {
        #[cfg(feature = "fips-mode")]
        fips_gate()?;
        let set = self.set;
        let len = set.scalar_len();
        if nonce.len() < len {
            return Err(Error::Truncated);
        }
        if nonce.len() > len {
            return Err(Error::TooLong("nonce"));
        }
        let (r, s) = on_curve!(set, c => {
            let k = Secret::new(limbs_from_be_dyn(c, nonce));
            if !in_range(c, &k) {
                return Err(Error::Invalid("nonce outside [1, q-1]"));
            }
            let e = digest_scalar(c, digest)?;
            let d = Secret::new(limbs_from_be_dyn(c, &self.d[..len]));
            match sign_scalar(c, &d, &e, &k) {
                Some((r, s)) => {
                    let (mut rb, mut sb) = ([0u8; MAX_LEN], [0u8; MAX_LEN]);
                    limbs_to_be(&r, &mut rb[..len]);
                    limbs_to_be(&s, &mut sb[..len]);
                    (rb, sb)
                }
                None => return Err(Error::Invalid("nonce gives r or s equal to zero")),
            }
        });
        Ok(Signature { len, r, s })
    }

    /// [`SecretKey::sign_with_nonce`] after the rules of `policy`: [`crate::policy::Alg::Gost3410`] allowed and this
    /// set allowed ([`crate::policy::Policy::curves`]).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`SecretKey::sign_with_nonce`].
    pub fn sign_with_nonce_under_policy(
        &self,
        digest: &[u8],
        nonce: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<Signature> {
        policy.check_alg(crate::policy::Alg::Gost3410)?;
        policy.check_curve(self.set.curve_id())?;
        self.sign_with_nonce(digest, nonce)
    }

    /// The shared point of `Q` and this key as the RFC 9385 section 6 shared secret: the `x` coordinate, little-endian,
    /// of `((m / q) d) Q` ([`shared_x_le`]).
    ///
    /// # Errors
    ///
    /// As [`shared_x_le`].
    pub fn agree_x_le(&self, peer: &PublicKey) -> Result<SharedSecret> {
        shared_x_le(self, peer)
    }
}

/// A key-agreement result or a key derived from one: wiped when dropped, shown by `Debug` as its length only.
#[derive(Clone)]
pub struct SharedSecret {
    buf: [u8; MAX_LEN],
    len: usize,
}

impl SharedSecret {
    fn from_slice(bytes: &[u8]) -> Self {
        let mut buf = [0u8; MAX_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Self {
            buf,
            len: bytes.len(),
        }
    }

    /// The octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        ct::eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for SharedSecret {}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SharedSecret({} bytes, redacted)", self.len)
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        ct::zeroize(&mut self.buf);
    }
}

/// Whether the affine point `(x, y)` (Montgomery form, on the curve) satisfies `q P = O`, by textbook affine
/// double-and-add with every exceptional case written out. **Public data only** (it branches on the point).
///
/// The sets of cofactor 4 have points of order 2 and 4, and the complete projective formulas of `weier` are complete
/// only on groups without a point of order 2: for such a point `q P` through them can come out as the all-zero triple
/// and be mistaken for the zero point. The test `small_subgroup_public_keys_are_refused` pins the case. The sets of
/// cofactor 1 have prime order, no such point, and use the engine.
fn in_subgroup_affine<const N: usize>(
    c: &Curve<N>,
    a: &[u64; N],
    x: &[u64; N],
    y: &[u64; N],
) -> bool {
    let f = &c.fp;
    let add = |p: Option<([u64; N], [u64; N])>, q: Option<([u64; N], [u64; N])>| match (p, q) {
        (None, r) | (r, None) => r,
        (Some((x1, y1)), Some((x2, y2))) => {
            let lambda = if x1 == x2 {
                if is_zero_bit(&f.add(&y1, &y2)) == 1 {
                    return None;
                }
                // doubling: (3 x^2 + a) / (2 y)
                let x2sq = f.sqr(&x1);
                let num = f.add(&f.add(&f.add(&x2sq, &x2sq), &x2sq), a);
                f.mul(&num, &f.inv(&f.add(&y1, &y1)))
            } else {
                f.mul(&f.sub(&y2, &y1), &f.inv(&f.sub(&x2, &x1)))
            };
            let x3 = f.sub(&f.sub(&f.sqr(&lambda), &x1), &x2);
            let y3 = f.sub(&f.mul(&lambda, &f.sub(&x1, &x3)), &y1);
            Some((x3, y3))
        }
    };
    let q = c.order();
    let mut acc: Option<([u64; N], [u64; N])> = None;
    for i in (0..64 * N).rev() {
        acc = add(acc, acc);
        if (q[i / 64] >> (i % 64)) & 1 == 1 {
            acc = add(acc, Some((*x, *y)));
        }
    }
    acc.is_none()
}

/// Reads big-endian octets (at most `8 N`) as limbs for the curve `c` (the type of `c` fixes `N`).
fn limbs_from_be_dyn<const N: usize>(_c: &Curve<N>, bytes: &[u8]) -> [u64; N] {
    limbs_from_be::<N>(bytes)
}

/// RFC 7091 section 6.1 steps 4 to 5 for a given `k`: `None` when `r` or `s` is zero.
fn sign_scalar<const N: usize>(
    c: &Curve<N>,
    d: &[u64; N],
    e: &[u64; N],
    k: &[u64; N],
) -> Option<([u64; N], [u64; N])> {
    // `C = k P` and its y are functions of the nonce; only `r` is published
    let cp = Secret::new(c.mul(k, &c.generator()));
    let mut x = SecretLimbs::<N>::new([0; N]);
    let mut y = SecretLimbs::<N>::new([0; N]);
    c.to_affine_into(&cp, &mut x, &mut y)?;
    let r = reduce_q(c, &c.fp.from_mont(&x));
    if is_zero_bit(&r) == 1 {
        return None;
    }
    let f = &c.fnn;
    let rm = f.to_mont(&r);
    let dm = SecretLimbs::<N>::new(f.to_mont(d));
    let km = SecretLimbs::<N>::new(f.to_mont(k));
    let em = f.to_mont(e);
    // `r d` and `k e` are each a known multiple of a secret
    let rd = SecretLimbs::<N>::new(f.mul(&rm, &dm));
    let ke = SecretLimbs::<N>::new(f.mul(&km, &em));
    let sm = SecretLimbs::<N>::new(f.add(&rd, &ke));
    let s = f.from_mont(&sm);
    if is_zero_bit(&s) == 1 {
        return None;
    }
    Some((r, s))
}

/// RFC 7091 section 6.2 for a public key `pk` of the curve `c`.
fn verify_core<const N: usize>(
    c: &Curve<N>,
    pk: &PublicKey,
    digest: &[u8],
    sig: &Signature,
) -> Result<bool> {
    let len = 8 * N;
    let e = digest_scalar(c, digest)?;
    let (r, s) = (
        limbs_from_be::<N>(&sig.r[..len]),
        limbs_from_be::<N>(&sig.s[..len]),
    );
    if !in_range(c, &r) || !in_range(c, &s) {
        return Ok(false);
    }
    let f = &c.fnn;
    let v = f.inv(&f.to_mont(&e));
    let z1 = f.from_mont(&f.mul(&f.to_mont(&s), &v));
    // `-r v`: the Montgomery form of zero is zero
    let z2 = f.from_mont(&f.sub(&[0; N], &f.mul(&f.to_mont(&r), &v)));
    let (qx, qy) = pk.affine_mont(c);
    let q = c.from_affine(&qx, &qy);
    let pt = c.mul_add_vartime(&z1, &c.generator(), &z2, &q);
    Ok(match c.to_affine(&pt) {
        None => false,
        Some((x, _)) => reduce_q(c, &c.fp.from_mont(&x)) == r,
    })
}

impl PublicKey {
    fn from_mont<const N: usize>(set: ParamSet, c: &Curve<N>, x: &[u64; N], y: &[u64; N]) -> Self {
        let len = 8 * N;
        let (mut xb, mut yb) = ([0u8; MAX_LEN], [0u8; MAX_LEN]);
        limbs_to_be(&c.fp.from_mont(x), &mut xb[..len]);
        limbs_to_be(&c.fp.from_mont(y), &mut yb[..len]);
        Self { set, x: xb, y: yb }
    }

    /// Validates the affine point `(x, y)` (big-endian, `scalar_len` octets each): both coordinates below `p`, on the
    /// curve, and `q` times the point the zero point (for the sets of cofactor 4 this excludes the small subgroup).
    fn from_xy_be(set: ParamSet, x: &[u8], y: &[u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        fips_gate()?;
        let len = set.scalar_len();
        if x.len() != len || y.len() != len {
            return Err(Error::Invalid("coordinate length"));
        }
        let ok = on_curve!(set, c => {
            let (xl, yl) = (limbs_from_be_dyn(c, x), limbs_from_be_dyn(c, y));
            if !lt(&xl, &c.fp.m) || !lt(&yl, &c.fp.m) {
                false
            } else {
                let (xm, ym) = (c.fp.to_mont(&xl), c.fp.to_mont(&yl));
                if c.on_curve(&xm, &ym) {
                    if set.cofactor() == 1 {
                        let p = c.from_affine(&xm, &ym);
                        is_zero_bit(&c.mul(c.order(), &p).z) == 1
                    } else {
                        let a = c.fp.to_mont(&limbs_from_be_dyn(c, &set.a()));
                        in_subgroup_affine(c, &a, &xm, &ym)
                    }
                } else {
                    false
                }
            }
        });
        if !ok {
            return Err(Error::Invalid("point not on the curve or not of order q"));
        }
        let mut key = Self {
            set,
            x: [0; MAX_LEN],
            y: [0; MAX_LEN],
        };
        key.x[..len].copy_from_slice(x);
        key.y[..len].copy_from_slice(y);
        Ok(key)
    }

    /// A public key from `x || y`, each coordinate big-endian of `scalar_len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length or a point that is not on the curve, or not in the subgroup of order `q`;
    /// [`Error::Fips`] in the FIPS mode.
    pub fn from_xy_be_bytes(set: ParamSet, bytes: &[u8]) -> Result<Self> {
        let len = set.scalar_len();
        if bytes.len() != 2 * len {
            return Err(Error::Invalid("public key length"));
        }
        Self::from_xy_be(set, &bytes[..len], &bytes[len..])
    }

    /// A public key from `x || y`, each coordinate **little-endian** of `scalar_len` octets: the form of a DNSKEY
    /// (RFC 9558 section 2, RFC 5933 section 2), of the `IKEv2` key exchange data (RFC 9385 section 6) and of the TLS 1.3
    /// key share (RFC 9367 section 6.1.1.3).
    ///
    /// # Errors
    ///
    /// As [`PublicKey::from_xy_be_bytes`].
    pub fn from_xy_le(set: ParamSet, bytes: &[u8]) -> Result<Self> {
        let len = set.scalar_len();
        if bytes.len() != 2 * len {
            return Err(Error::Invalid("public key length"));
        }
        let (mut x, mut y) = (bytes[..len].to_vec(), bytes[len..].to_vec());
        x.reverse();
        y.reverse();
        Self::from_xy_be(set, &x, &y)
    }

    /// The parameter set of the key.
    #[must_use]
    pub const fn param_set(&self) -> ParamSet {
        self.set
    }

    /// `x || y`, each coordinate little-endian (see [`PublicKey::from_xy_le`]).
    #[must_use]
    pub fn to_xy_le(&self) -> Vec<u8> {
        let len = self.set.scalar_len();
        let mut out = Vec::with_capacity(2 * len);
        out.extend(self.x[..len].iter().rev());
        out.extend(self.y[..len].iter().rev());
        out
    }

    /// `x || y`, each coordinate big-endian.
    #[must_use]
    pub fn to_xy_be_bytes(&self) -> Vec<u8> {
        let len = self.set.scalar_len();
        let mut out = Vec::with_capacity(2 * len);
        out.extend_from_slice(&self.x[..len]);
        out.extend_from_slice(&self.y[..len]);
        out
    }

    fn affine_mont<const N: usize>(&self, c: &Curve<N>) -> ([u64; N], [u64; N]) {
        let len = 8 * N;
        (
            c.fp.to_mont(&limbs_from_be::<N>(&self.x[..len])),
            c.fp.to_mont(&limbs_from_be::<N>(&self.y[..len])),
        )
    }

    /// Verifies `sig` over `digest` (RFC 7091 section 6.2); `digest` is as for [`SecretKey::sign_with_nonce`].
    ///
    /// `Ok(false)` is a signature that does not verify, including `r` or `s` outside `(0, q)`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::TooLong`] for a digest of another length than `scalar_len`; [`Error::Invalid`]
    /// when the signature belongs to a set of another size; [`Error::Fips`] in the FIPS mode.
    pub fn verify(&self, digest: &[u8], sig: &Signature) -> Result<bool> {
        #[cfg(feature = "fips-mode")]
        fips_gate()?;
        let len = self.set.scalar_len();
        if sig.len != len {
            return Err(Error::Invalid("signature of another size than the key"));
        }
        on_curve!(self.set, c => verify_core(c, self, digest, sig))
    }

    /// [`PublicKey::verify`] after the rules of `policy`: [`crate::policy::Alg::Gost3410`] allowed and this set allowed
    /// to verify ([`crate::policy::Policy::check_verify_curve`]).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`PublicKey::verify`].
    pub fn verify_under_policy(
        &self,
        digest: &[u8],
        sig: &Signature,
        policy: &crate::policy::Policy,
    ) -> Result<bool> {
        policy.check_alg(crate::policy::Alg::Gost3410)?;
        policy.check_verify_curve(self.set.curve_id())?;
        self.verify(digest, sig)
    }
}

impl Signature {
    /// The `r` as big-endian octets.
    #[must_use]
    pub fn r_be(&self) -> &[u8] {
        &self.r[..self.len]
    }

    /// The `s` as big-endian octets.
    #[must_use]
    pub fn s_be(&self) -> &[u8] {
        &self.s[..self.len]
    }

    fn from_parts(set: ParamSet, r: &[u8], s: &[u8]) -> Result<Self> {
        let len = set.scalar_len();
        if r.len() != len || s.len() != len {
            return Err(Error::Invalid("signature length"));
        }
        let mut sig = Self {
            len,
            r: [0; MAX_LEN],
            s: [0; MAX_LEN],
        };
        sig.r[..len].copy_from_slice(r);
        sig.s[..len].copy_from_slice(s);
        Ok(sig)
    }

    fn split(set: ParamSet, bytes: &[u8]) -> Result<(&[u8], &[u8])> {
        let len = set.scalar_len();
        if bytes.len() != 2 * len {
            return Err(Error::Invalid("signature length"));
        }
        Ok(bytes.split_at(len))
    }

    /// `R || S`, each big-endian: the vector of RFC 7091 section 6.1 step 6.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `bytes` is `2 * scalar_len` octets. The range of `r` and `s` is checked when
    /// verifying.
    pub fn from_r_s_be(set: ParamSet, bytes: &[u8]) -> Result<Self> {
        let (r, s) = Self::split(set, bytes)?;
        Self::from_parts(set, r, s)
    }

    /// `s || r`, each big-endian: RFC 4490 section 3.2 as RFC 5933 section 3 quotes it, and the AUTH payload of RFC 9385
    /// section 7.
    ///
    /// # Errors
    ///
    /// As [`Signature::from_r_s_be`].
    pub fn from_s_r_be(set: ParamSet, bytes: &[u8]) -> Result<Self> {
        let (s, r) = Self::split(set, bytes)?;
        Self::from_parts(set, r, s)
    }

    /// `r || s`, each little-endian: the signature value of RFC 9367 section 5.3.
    ///
    /// # Errors
    ///
    /// As [`Signature::from_r_s_be`].
    pub fn from_r_s_le(set: ParamSet, bytes: &[u8]) -> Result<Self> {
        let (r, s) = Self::split(set, bytes)?;
        let (mut r, mut s) = (r.to_vec(), s.to_vec());
        r.reverse();
        s.reverse();
        Self::from_parts(set, &r, &s)
    }

    /// `R || S`, each big-endian (see [`Signature::from_r_s_be`]).
    #[must_use]
    pub fn to_r_s_be(&self) -> Vec<u8> {
        [self.r_be(), self.s_be()].concat()
    }

    /// `s || r`, each big-endian (see [`Signature::from_s_r_be`]).
    #[must_use]
    pub fn to_s_r_be(&self) -> Vec<u8> {
        [self.s_be(), self.r_be()].concat()
    }

    /// `r || s`, each little-endian (see [`Signature::from_r_s_le`]).
    #[must_use]
    pub fn to_r_s_le(&self) -> Vec<u8> {
        let mut v = self.to_r_s_be();
        let len = self.len;
        v[..len].reverse();
        v[len..].reverse();
        v
    }
}

// ------------------------------------------------------------------------------------------------ key agreement

/// `((m / q) * ukm * d mod q)`-scaled point `K = t * Q` of RFC 7836 section 4.3 with `t = (m / q) (ukm d mod q)`, as
/// `x || y`, each little-endian (RFC 7836 section 3): the input of the hash. `ukm` is a little-endian integer of at most
/// `scalar_len` octets, nonzero.
fn vko_point<const N: usize>(
    c: &Curve<N>,
    cofactor: u64,
    d: &[u8],
    peer: &PublicKey,
    ukm: Option<&[u8]>,
) -> Result<Secret<[u8; MAX_LEN * 2]>> {
    let len = 8 * N;
    let dl = Secret::new(limbs_from_be::<N>(d));
    let f = &c.fnn;
    // the multiplier of the secret: ukm, or 1 when there is none (the cofactor key agreement of RFC 9385 section 6)
    let t = match ukm {
        Some(u) => {
            let ul = limbs_from_le::<N>(u);
            if is_zero_bit(&reduce_q(c, &ul)) == 1 {
                return Err(Error::Invalid("UKM is zero modulo q"));
            }
            SecretLimbs::<N>::new(f.from_mont(&f.mul(&f.to_mont(&ul), &f.to_mont(&dl))))
        }
        None => SecretLimbs::<N>::new(*dl),
    };
    // `h * t` fits in `64 N` bits: `t < q` and `h q` is the group order, below `2^(64 N)` for every set here
    let mut scaled = SecretLimbs::<N>::new([0; N]);
    for _ in 0..cofactor {
        let (sum, carry) = add_n(&scaled, &t);
        debug_assert_eq!(carry, 0);
        *scaled = sum;
    }
    let (qx, qy) = peer.affine_mont(c);
    let shared = Secret::new(c.mul(&scaled, &c.from_affine(&qx, &qy)));
    let mut x = SecretLimbs::<N>::new([0; N]);
    let mut y = SecretLimbs::<N>::new([0; N]);
    if c.to_affine_into(&shared, &mut x, &mut y).is_none() {
        return Err(Error::Invalid("shared point is the zero point"));
    }
    let mut out = Secret::new([0u8; MAX_LEN * 2]);
    limbs_to_le(&c.fp.from_mont(&x), &mut out[..len]);
    limbs_to_le(&c.fp.from_mont(&y), &mut out[len..2 * len]);
    Ok(out)
}

fn key_point(
    key: &SecretKey,
    peer: &PublicKey,
    ukm: Option<&[u8]>,
) -> Result<(Secret<[u8; 128]>, usize)> {
    #[cfg(feature = "fips-mode")]
    fips_gate()?;
    if key.set != peer.set {
        return Err(Error::Invalid("keys of different parameter sets"));
    }
    let set = key.set;
    let len = set.scalar_len();
    if let Some(u) = ukm {
        if u.len() > len {
            return Err(Error::TooLong("UKM longer than the order"));
        }
    }
    let h = set.cofactor();
    let d = &key.d[..len];
    let out = on_curve!(set, c => vko_point(c, h, d, peer, ukm))?;
    Ok((out, 2 * len))
}

/// `VKO_GOSTR3410_2012_256` (RFC 7836 section 4.3.1): `H_256(K)` for `K = (m/q * UKM * d mod q) * Q`, the coordinates of
/// `K` little-endian, `x` first. It applies to the sets of either size. `ukm` is a **little-endian** integer, nonzero,
/// of at most `scalar_len` octets (the standard's default is 1). RFC 7836 appendix B examples 7 and 8 are the tests.
///
/// # Errors
///
/// [`Error::Invalid`] for keys of different sets, a zero UKM or a zero point; [`Error::TooLong`] for a long UKM;
/// [`Error::Fips`] in the FIPS mode.
pub fn vko_256(key: &SecretKey, peer: &PublicKey, ukm: &[u8]) -> Result<SharedSecret> {
    let (point, n) = key_point(key, peer, Some(ukm))?;
    Ok(SharedSecret::from_slice(
        Streebog256::digest(&point[..n]).as_bytes(),
    ))
}

/// `VKO_GOSTR3410_2012_512` (RFC 7836 section 4.3.2): as [`vko_256`] with `H_512`, for the 512-bit sets only.
///
/// # Errors
///
/// [`Error::Unsupported`] for a 256-bit set; otherwise as [`vko_256`].
pub fn vko_512(key: &SecretKey, peer: &PublicKey, ukm: &[u8]) -> Result<SharedSecret> {
    if key.set.scalar_len() != 64 {
        return Err(Error::Unsupported(
            "VKO_GOSTR3410_2012_512 needs a 512-bit parameter set",
        ));
    }
    let (point, n) = key_point(key, peer, Some(ukm))?;
    Ok(SharedSecret::from_slice(
        Streebog512::digest(&point[..n]).as_bytes(),
    ))
}

/// The unhashed key agreement of the GOST `IKEv2` profile (RFC 9385 section 6): the `x` coordinate, little-endian, of
/// `((m / q) d) Q`; 32 octets for a 256-bit set and 64 for a 512-bit set. An identity result fails.
///
/// # Errors
///
/// [`Error::Invalid`] for keys of different sets or when the result is the zero point; [`Error::Fips`] in the FIPS
/// mode.
pub fn shared_x_le(key: &SecretKey, peer: &PublicKey) -> Result<SharedSecret> {
    let (point, n) = key_point(key, peer, None)?;
    Ok(SharedSecret::from_slice(&point[..n / 2]))
}

/// `KDF_GOSTR3411_2012_256 (K_in, label, seed)` (RFC 7836 section 4.5): `HMAC_GOSTR3411_2012_256 (K_in, 0x01 | label |
/// 0x00 | seed | 0x01 | 0x00)`.
#[must_use]
pub fn kdf_256(k_in: &[u8], label: &[u8], seed: &[u8]) -> SharedSecret {
    let mut m = Hmac::<Streebog256>::new_unchecked(k_in);
    m.update(&[0x01]);
    m.update(label);
    m.update(&[0x00]);
    m.update(seed);
    m.update(&[0x01, 0x00]);
    SharedSecret::from_slice(m.finalize_wiping_unchecked().as_bytes())
}

/// `KDF_TREE_GOSTR3411_2012_256 (K_in, label, seed, R)` (RFC 7836 section 4.4) with `L = 8 * out.len()`:
/// `K(i) = HMAC_GOSTR3411_2012_256 (K_in, [i]_R | label | 0x00 | seed | [L]_b)` concatenated, `[L]_b` the bit length
/// as a big-endian integer without leading zero octets.
///
/// # Errors
///
/// [`Error::Invalid`] for `r` outside 1 to 4; [`Error::TooLong`] when `out` needs `2^(8 r)` blocks or more.
pub fn kdf_tree_256(
    k_in: &[u8],
    label: &[u8],
    seed: &[u8],
    r: usize,
    out: &mut [u8],
) -> Result<()> {
    if !(1..=4).contains(&r) {
        return Err(Error::Invalid("R of KDF_TREE is 1 to 4"));
    }
    let blocks = out.len().div_ceil(32);
    if (blocks as u64) >= 1u64 << (8 * r) {
        return Err(Error::TooLong(
            "KDF_TREE output exceeds 256 (2^(8 R) - 1) bits",
        ));
    }
    let l_bits = (out.len() as u64) * 8;
    let l_be = l_bits.to_be_bytes();
    let skip = l_be.iter().take_while(|&&b| b == 0).count().min(7);
    let keyed = Hmac::<Streebog256>::new_unchecked(k_in);
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let counter = ((i + 1) as u64).to_be_bytes();
        let mut m = keyed.clone();
        m.update(&counter[8 - r..]);
        m.update(label);
        m.update(&[0x00]);
        m.update(seed);
        m.update(&l_be[skip..]);
        let t = m.finalize_wiping_unchecked();
        chunk.copy_from_slice(&t.as_bytes()[..chunk.len()]);
    }
    Ok(())
}

/// `KEG` (RFC 9189 section 8.3.1): 64 octets of key material from the private key, the peer's public key and the 32
/// octets `H` (the two random values of the handshake hashed together). A 256-bit set gives `KDFTREE_256 (VKO_256 (d, Q,
/// UKM), "kdf tree", H[17..24], 1)` with `L = 512`; a 512-bit set gives `VKO_512 (d, Q, UKM)`. `UKM = INT (H[1..16])`
/// (big-endian), or 1 when that is zero.
///
/// # Errors
///
/// As [`vko_256`] and [`kdf_tree_256`].
pub fn keg(key: &SecretKey, peer: &PublicKey, h: &[u8; 32]) -> Result<SharedSecret> {
    let mut ukm = [0u8; 16];
    ukm.copy_from_slice(&h[..16]);
    // UKM is passed little-endian
    ukm.reverse();
    if ukm.iter().all(|&b| b == 0) {
        ukm[0] = 1;
    }
    if key.set.scalar_len() == 32 {
        let k_exp = vko_256(key, peer, &ukm)?;
        let mut out = Secret::new([0u8; 64]);
        kdf_tree_256(k_exp.as_bytes(), b"kdf tree", &h[16..24], 1, &mut *out)?;
        Ok(SharedSecret::from_slice(&*out))
    } else {
        vko_512(key, peer, &ukm)
    }
}

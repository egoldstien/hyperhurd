//! ML-DSA (FIPS 204, the Module-Lattice-Based Digital Signature Standard), all three parameter sets: ML-DSA-44,
//! ML-DSA-65 and ML-DSA-87, first-party, `no_std` with `alloc`.
//!
//! Everything is read from FIPS 204 (`docs/notes/pq.md`): the parameter sets of Table 1 and the sizes of Table 2,
//! the external functions of section 5 (`KeyGen`, `Sign`, `Verify`, `HashML-DSA.Sign` and `Verify`), the internal functions
//! of section 6 (Algorithms 6, 7 and 8), the encodings of section 7 (Algorithms 9 to 28), the sampling of section 7.3,
//! the rounding and hint functions of section 7.4, the NTT of section 7.5 and Appendix A (Montgomery arithmetic). The
//! zetas are not typed in: the table `ZETAS` is evaluated at compile time from the definition `zeta^BitRev8(k) mod q` with the
//! primitive 512th root `1753`, and a test compares entries with the table of Appendix B.
//!
//! # API
//!
//! * [`ParameterSet`] names the set and gives the sizes of Table 2.
//! * [`MlDsaKey`] is a key pair: [`MlDsaKey::generate`] (`ML-DSA.KeyGen`, Algorithm 1, the caller supplies the
//!   randomness), [`MlDsaKey::from_seed`] (`KeyGen_internal`, Algorithm 6) and [`MlDsaKey::from_private_key_bytes`]
//!   (`skDecode` with a full consistency check). Its signing methods are [`MlDsaKey::sign`] (hedged, Algorithm 2),
//!   [`MlDsaKey::sign_deterministic`] (`rnd` of 32 zero octets), [`MlDsaKey::sign_prehash`] (`HashML-DSA`, Algorithm 4),
//!   [`MlDsaKey::sign_mu`] (the external-mu variant: the caller computed `mu` with [`compute_mu`]) and
//!   [`MlDsaKey::sign_internal`] (Algorithm 7, for known-answer tests).
//! * [`PublicKey`] and [`verify`] are verification (Algorithms 3, 5 and 8) with the length checks of section 3.6.2.
//! * [`PreHash`] names the pre-hash functions of `HashML-DSA` (section 5.4) with their DER-encoded OIDs.
//!
//! The pure interface is the one a protocol should use ("In general, the 'pure' ML-DSA version is preferred", section
//! 5.4). `HashML-DSA` is **not** permitted by the CNSA 2.0 profiles (`tlskit`'s `docs/notes/cnsa2.md`) and is implemented because it
//! is part of FIPS 204; the external-mu interface is allowed.
//!
//! # Constant time and secrets
//!
//! Key generation and signing do their ring arithmetic with the Montgomery reduction of Appendix A (Algorithm 49), a
//! Barrett-style `reduce32`, shifts, masks and multiplications by constants: no `%` or `/` by a value that is not a
//! power of two, no branch and no index on a secret coefficient. `Decompose`, `Power2Round`, `MakeHint` and the four
//! norm checks of the rejection loop are branch-free arithmetic and all four checks are evaluated on every attempt, so
//! the time of an attempt does not say which check failed. What is left is the outcome of an attempt of the rejection
//! loop (section 6.2: each attempt "either produces a valid signature or an invalid signature whose release would leak
//! information about the private key"), which the standard treats as public once a signature is released, the number of
//! attempts, and the accept or reject decision of the two rejection samplers `RejBoundedPoly` (secret seed) and
//! `RejNTTPoly` (public seed); the discarded samples are independent of the accepted ones. `docs/notes/pq.md` states
//! the argument. Verification works on public data and is variable time only where the data are public. The secret
//! types ([`MlDsaKey`] and every intermediate vector of key generation and signing) are wiped on drop, best effort
//! (`ct`), and have a `Debug` that prints no octet.
//!
//! # Example
//!
//! ```
//! use cryptokit::mldsa::{MlDsaKey, ParameterSet, PublicKey};
//!
//! let seed = [7u8; 32]; // the caller's random octets
//! let key = MlDsaKey::from_seed(ParameterSet::MlDsa65, &seed);
//! let sig = key.sign_deterministic(b"message", b"").unwrap();
//! assert_eq!(sig.len(), ParameterSet::MlDsa65.signature_len());
//! let public = PublicKey::from_bytes(key.public_key().as_bytes()).unwrap();
//! public.verify(b"message", b"", &sig).unwrap();
//! assert!(public.verify(b"other", b"", &sig).is_err());
//! ```
//!
//!
//! <!-- example: mldsa acvp keygen 44 -->
//! # Example: a published key pair and hedged signing
//!
//! The seed of NIST ACVP `ML-DSA-keyGen-FIPS204` test case 1 (ML-DSA-44) expands to the public key that ACVP publishes
//! (compared by its SHA3-256 here; the key is 1312 octets). [`MlDsaKey::sign`] takes the caller's randomness as a closure
//! for the hedged form of FIPS 204 Algorithm 2.
//!
//! ```
//! use cryptokit::mldsa::{MlDsaKey, ParameterSet};
//! use cryptokit::sha3::sha3_256;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let seed: [u8; 32] = hex("0B12FA1C4D28BC2EE27D7973AE400991B26C7D97497B4F4EEF66D2D945BDD22B").try_into().unwrap();
//! let key = MlDsaKey::from_seed(ParameterSet::MlDsa44, &seed);
//! assert_eq!(
//!     sha3_256(key.public_key().as_bytes()).to_vec(),
//!     hex("4452b9fcddbaabd86e515527daab8fc61f328c61320c45f3d1d0f795c66b9ba9")
//! );
//!
//! let mut fill = |out: &mut [u8]| {
//!     out.fill(0x5a); // a demonstration only: NOT a random source
//!     Ok(())
//! };
//! let signature = key.sign(b"message", b"context", &mut fill).unwrap();
//! key.public_key().verify(b"message", b"context", &signature).unwrap();
//! assert!(key.public_key().verify(b"message", b"other context", &signature).is_err());
//! ```
//!
//! # Not built
//!
//! The expanded-key caching of the standard's remarks and the alternative rejection checks of reference \[6\].
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::too_many_arguments
)]

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::ct::{self, Secret, Wipe};
use crate::error::{Error, Result};
use crate::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use crate::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};

// ---------------------------------------------------------------------------------------------------------------------
// Constants (Table 1, section 2.5, section 7.5, Appendix A)
// ---------------------------------------------------------------------------------------------------------------------

/// The modulus `q = 2^23 - 2^13 + 1` (Table 1).
const Q: i32 = 8_380_417;
/// The degree of the ring `R_q = Z_q[X] / (X^256 + 1)`.
const N: usize = 256;
/// The number of dropped bits of `t`, `d` (Table 1).
const D: u32 = 13;
/// The primitive 512th root of unity `zeta` (Table 1, section 2.5).
const ROOT: u64 = 1753;
/// `q^-1 mod 2^32` (Algorithm 49, `QINV`).
const QINV: i32 = 58_728_449;
/// `2^32 mod q`: the Montgomery radix.
const R_MOD_Q: u64 = 4_193_792;
/// `256^-1 mod q` (Algorithm 42, step 21).
const INV_256: u64 = 8_347_681;

const _: () = {
    // QINV really is the inverse of q modulo 2^32 (Algorithm 49).
    assert!((Q as u32).wrapping_mul(QINV as u32) == 1);
    // R_MOD_Q is 2^32 mod q, and q is 2^23 - 2^13 + 1.
    assert!((1u64 << 32) % (Q as u64) == R_MOD_Q);
    assert!(Q == (1 << 23) - (1 << 13) + 1);
    // 256 * (256^-1) is 1 mod q (Algorithm 42, step 21).
    assert!((256 * INV_256) % (Q as u64) == 1);
};

/// `base^exp mod q`.
const fn pow_q(base: u64, exp: u32) -> u64 {
    let mut result = 1u64;
    let mut b = base % (Q as u64);
    let mut e = exp;
    while e > 0 {
        if e & 1 == 1 {
            result = result * b % (Q as u64);
        }
        b = b * b % (Q as u64);
        e >>= 1;
    }
    result
}

/// The zetas of Appendix B in the form this implementation uses: `zeta^BitRev8(k) * 2^32 mod q` (Montgomery form with
/// multiplier `2^32`, Appendix A), taken in `(-q/2, q/2]`. Entry `k` of the table of Appendix B is
/// `zeta^BitRev8(k) mod q`, which is what [`zeta_plain`] gives; this table is evaluated from that definition, not typed.
const ZETAS: [i32; N] = {
    let mut z = [0i32; N];
    let mut k = 0usize;
    while k < N {
        let plain = pow_q(ROOT, (k as u8).reverse_bits() as u32);
        let mont = plain * R_MOD_Q % (Q as u64);
        z[k] = if mont > ((Q as u64) - 1) / 2 {
            mont as i32 - Q
        } else {
            mont as i32
        };
        k += 1;
    }
    z
};

/// `zeta^BitRev8(k) mod q`, the entry `zetas[k]` of Appendix B.
#[cfg(test)]
const fn zeta_plain(k: usize) -> u64 {
    pow_q(ROOT, (k as u8).reverse_bits() as u32)
}

/// The factor of the last step of `NTT^-1` in this implementation: `2^64 / 256 mod q`. The pointwise product (Algorithm
/// 45 with a Montgomery reduction) leaves a factor `2^-32`, and the Montgomery multiplication by this constant removes
/// it and applies the `256^-1` of Algorithm 42 (steps 21 to 24).
const INV_NTT_FACTOR: i32 = {
    let r = R_MOD_Q;
    let v = r * r % (Q as u64) * INV_256 % (Q as u64);
    if v > ((Q as u64) - 1) / 2 {
        v as i32 - Q
    } else {
        v as i32
    }
};

/// The bound on the number of attempts of the rejection loop of `Sign_internal` (Algorithm 7, step 10).
///
/// FIPS 204 does not bound the loop; Appendix C, Table 3, says an implementation that does must not use a limit below
/// 814, a figure at which the probability of reaching it in a correct implementation is about `2^-256`. 1000 is above
/// it. The counter `kappa` grows by `l <= 7` per attempt, so `kappa + r` stays far below `2^16` (it is encoded in two
/// octets by `ExpandMask`). Reaching the bound returns [`Error::Invalid`] and no other output.
pub const MAX_SIGN_ATTEMPTS: u32 = 1000;

/// The bound on the octets drawn from the XOF by one `RejNTTPoly` (Appendix C, Table 3: 894 is the minimum).
const REJ_NTT_MAX_OCTETS: usize = 168 * 16;
/// The bound on the octets drawn from the XOF by one `RejBoundedPoly` (Appendix C: 481 is the minimum).
const REJ_BOUNDED_MAX_OCTETS: usize = 136 * 8;
/// The bound on the octets drawn from the XOF by one `SampleInBall` (Appendix C: 221 is the minimum).
const SAMPLE_IN_BALL_MAX_OCTETS: usize = 136 * 8;

// ---------------------------------------------------------------------------------------------------------------------
// Parameter sets (Table 1, Table 2)
// ---------------------------------------------------------------------------------------------------------------------

/// The three parameter sets of FIPS 204 (Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// ML-DSA-44, security category 2: `(k, l) = (4, 4)`.
    MlDsa44,
    /// ML-DSA-65, security category 3: `(k, l) = (6, 5)`.
    MlDsa65,
    /// ML-DSA-87, security category 5: `(k, l) = (8, 7)`. The CNSA 2.0 parameter set.
    MlDsa87,
}

/// Table 1, one column.
struct Params {
    name: &'static str,
    /// Rows of `A`.
    k: usize,
    /// Columns of `A`.
    l: usize,
    /// The private key range `eta`.
    eta: i32,
    /// The number of `+-1` in the challenge `c`.
    tau: usize,
    /// `beta = tau * eta`.
    beta: i32,
    /// `log2(gamma1)`: 17 or 19.
    gamma1_bits: u32,
    /// The low-order rounding range `gamma2`.
    gamma2: i32,
    /// The maximum number of 1s in the hint.
    omega: usize,
    /// The length of the commitment hash `c~` in octets, `lambda / 4`.
    ctilde: usize,
}

const P44: Params = Params {
    name: "ML-DSA-44",
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    beta: 78,
    gamma1_bits: 17,
    gamma2: (Q - 1) / 88,
    omega: 80,
    ctilde: 32,
};
const P65: Params = Params {
    name: "ML-DSA-65",
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    beta: 196,
    gamma1_bits: 19,
    gamma2: (Q - 1) / 32,
    omega: 55,
    ctilde: 48,
};
const P87: Params = Params {
    name: "ML-DSA-87",
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    beta: 120,
    gamma1_bits: 19,
    gamma2: (Q - 1) / 32,
    omega: 75,
    ctilde: 64,
};

impl Params {
    fn gamma1(&self) -> i32 {
        1 << self.gamma1_bits
    }
    /// `bitlen(2 * eta)`: the width of a packed coefficient of `s1` and `s2`.
    fn eta_bits(&self) -> u32 {
        if self.eta == 2 { 3 } else { 4 }
    }
    /// `bitlen((q - 1) / (2 * gamma2) - 1)`: the width of a packed coefficient of `w1`.
    fn w1_bits(&self) -> u32 {
        if self.gamma2 == (Q - 1) / 88 { 6 } else { 4 }
    }
    fn pk_len(&self) -> usize {
        32 + 32 * self.k * (23 - D as usize)
    }
    fn sk_len(&self) -> usize {
        32 + 32 + 64 + 32 * ((self.l + self.k) * self.eta_bits() as usize + D as usize * self.k)
    }
    fn sig_len(&self) -> usize {
        self.ctilde + self.l * 32 * (1 + self.gamma1_bits as usize) + self.omega + self.k
    }
}

impl ParameterSet {
    fn params(self) -> &'static Params {
        match self {
            Self::MlDsa44 => &P44,
            Self::MlDsa65 => &P65,
            Self::MlDsa87 => &P87,
        }
    }

    /// The name's number: 44, 65 or 87.
    #[must_use]
    pub const fn number(self) -> u16 {
        match self {
            Self::MlDsa44 => 44,
            Self::MlDsa65 => 65,
            Self::MlDsa87 => 87,
        }
    }

    /// Whether `policy` lets this parameter set be used: [`crate::policy::Alg::MlDsa`] allowed and the set at least
    /// `mldsa_min_param`. Call it before generating, importing or verifying with a key; the functions themselves
    /// refuse nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub const fn check_under_policy(self, policy: &crate::policy::Policy) -> Result<()> {
        policy.check_mldsa(self.number())
    }

    /// The name of the set, such as `ML-DSA-87`.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// The length of an encoded public key (Table 2): 1312, 1952 or 2592 octets.
    #[must_use]
    pub fn public_key_len(self) -> usize {
        self.params().pk_len()
    }

    /// The length of an encoded private key (Table 2): 2560, 4032 or 4896 octets.
    #[must_use]
    pub fn private_key_len(self) -> usize {
        self.params().sk_len()
    }

    /// The length of a signature (Table 2): 2420, 3309 or 4627 octets.
    #[must_use]
    pub fn signature_len(self) -> usize {
        self.params().sig_len()
    }

    /// The set whose public key has `len` octets, if any (the three lengths differ).
    #[must_use]
    pub fn from_public_key_len(len: usize) -> Option<Self> {
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|p| p.public_key_len() == len)
    }

    /// The last octet of the OID `2.16.840.1.101.3.4.3.n` of the algorithm: 17, 18 or 19 (RFC 9881, `docs/notes/pq.md`).
    #[must_use]
    pub fn oid_arc(self) -> u8 {
        match self {
            Self::MlDsa44 => 17,
            Self::MlDsa65 => 18,
            Self::MlDsa87 => 19,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Arithmetic (section 7.4, section 7.5, Appendix A)
// ---------------------------------------------------------------------------------------------------------------------

type Poly = [i32; N];

/// Overwrites `buf` with zeros, best effort (as `ct::zeroize`).
fn wipe_i32(buf: &mut [i32]) {
    buf.fill(0);
    core::hint::black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

impl Wipe for Poly {
    fn wipe(&mut self) {
        wipe_i32(self);
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.iter().all(|&b| b == 0)
    }
}

/// A vector of polynomials, wiped when dropped. Public and secret values both use it; wiping a public one is harmless.
struct Vector(Vec<Poly>);

impl Vector {
    fn zero(n: usize) -> Self {
        Self(vec![[0i32; N]; n])
    }
}

impl Drop for Vector {
    fn drop(&mut self) {
        for p in &mut self.0 {
            wipe_i32(p);
        }
    }
}

/// `a * 2^-32 mod q` (Algorithm 49): for `|a| <= 2^31 * q` the result is in `(-q, q)`.
///
/// The low 32 bits of `a` times `QINV` give `t` with `a - t * q` divisible by `2^32`; `|t| <= 2^31`, so the quotient is
/// at most `(2^31 * q + 2^31 * q) / 2^32 = q` in absolute value, and strictly less because `q` does not divide either
/// term evenly.
#[inline]
fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - i64::from(t) * i64::from(Q)) >> 32) as i32
}

/// `a * b * 2^-32 mod q`, in `(-q, q)`, for `|a * b| <= 2^31 * q`.
#[inline]
fn mont_mul(a: i32, b: i32) -> i32 {
    montgomery_reduce(i64::from(a) * i64::from(b))
}

/// `a mod q` in `[-6283009, 6283008]` for `a <= 2^31 - 2^22 - 1`: subtracts `q` times the rounded `a / 2^23`.
///
/// `2^23 = q + 2^13 - 1`, so `a - round(a / 2^23) * q = a - t * 2^23 + t * (2^13 - 1)` with `|a - t * 2^23| <= 2^22` and
/// `|t| <= 2^8`, giving `|result| <= 2^22 + 2^8 * 2^13 = 6291456`; the tight bound is the figure above.
#[inline]
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Adds `q` when `a` is negative, without a branch: `a` in `(-q, q)` becomes `a mod q` in `[0, q)`.
#[inline]
fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// `a mod q` in `[0, q)` for `|a| <= 2^31 - 2^22 - 1`.
#[inline]
fn freeze(a: i32) -> i32 {
    trace::record(trace::FREEZE);
    caddq(reduce32(a))
}

/// `a mod+- q` in `[-(q-1)/2, (q-1)/2]` for `a` in `[0, q)`: subtracts `q` when `a > (q - 1) / 2`, without a branch.
#[inline]
fn center(a: i32) -> i32 {
    trace::record(trace::CENTER);
    a - ((((Q - 1) / 2 - a) >> 31) & Q)
}

/// `|a|` for `|a| < 2^31`, without a branch.
#[inline]
fn abs(a: i32) -> i32 {
    let m = a >> 31;
    (a ^ m) - m
}

/// 1 when `|a| >= bound` and 0 otherwise, without a branch (`a` and `bound` in `[0, 2^30)` in absolute value).
#[inline]
fn norm_violation(a: i32, bound: i32) -> u32 {
    trace::record(trace::NORM_CHECK);
    // (bound - 1 - |a|) is negative exactly when |a| >= bound.
    ((bound - 1 - abs(a)) >> 31) as u32 & 1
}

/// `max(acc, |a|)` without a branch, for `|a| < 2^30` and `0 <= acc < 2^30`: one step of a running infinity norm.
#[inline]
fn norm_max(acc: i32, a: i32) -> i32 {
    trace::record(trace::NORM_CHECK);
    let d = abs(a) - acc;
    // d is positive exactly when |a| is the new maximum; the mask keeps d then and drops it otherwise.
    acc + (d & !(d >> 31))
}

/// Whether an attempt of the rejection loop is rejected (Algorithm 7, steps 23 and 28), from the infinity norms of
/// `z`, of `r0 = LowBits(w - cs2)` and of `ct0` and from the number of ones in the hint: `||z|| >= gamma1 - beta`,
/// `||r0|| >= gamma2 - beta`, `||ct0|| >= gamma2` or more than `omega` hints. All four are evaluated, then combined.
#[inline]
fn attempt_rejected(p: &Params, z_norm: i32, r0_norm: i32, ct0_norm: i32, hints: u32) -> bool {
    let bad = norm_violation(z_norm, p.gamma1() - p.beta)
        | norm_violation(r0_norm, p.gamma2 - p.beta)
        | norm_violation(ct0_norm, p.gamma2)
        | u32::from(hints > p.omega as u32);
    bad != 0
}

/// Algorithm 41, `NTT`, in place. Input `|a| < q`; output `|a| < 9q`, then reduced to `[-6283009, 6283008]`.
///
/// The twiddle multiplication is a Montgomery multiplication by `zeta * 2^32`, so it multiplies by the plain `zeta`.
fn ntt(a: &mut Poly) {
    trace::record(trace::NTT);
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = mont_mul(z, a[j + len]);
                a[j + len] = a[j] - t;
                a[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    for c in a.iter_mut() {
        *c = reduce32(*c);
    }
}

/// Algorithm 42, `NTT^-1`, in place, for an input that is a pointwise Montgomery product (it carries a factor
/// `2^-32`, which the last step removes; see [`INV_NTT_FACTOR`]). Input `|a| <= q`; output in `(-q, q)`.
fn inv_ntt(a: &mut Poly) {
    trace::record(trace::INV_NTT);
    let mut m = N;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            m -= 1;
            let z = -ZETAS[m];
            for j in start..start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = mont_mul(z, t - a[j + len]);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in a.iter_mut() {
        *c = mont_mul(INV_NTT_FACTOR, *c);
    }
}

/// Algorithm 45, `MultiplyNTT`, with the Montgomery reduction: `a[i] * b[i] * 2^-32`.
fn pointwise(a: &Poly, b: &Poly, out: &mut Poly) {
    trace::record(trace::POINTWISE);
    for i in 0..N {
        out[i] = mont_mul(a[i], b[i]);
    }
}

/// `out += a * b` pointwise (the inner step of Algorithm 48), for the accumulation of at most seven products.
fn pointwise_acc(a: &Poly, b: &Poly, out: &mut Poly) {
    trace::record(trace::POINTWISE_ACC);
    for i in 0..N {
        out[i] += mont_mul(a[i], b[i]);
    }
}

/// Algorithm 35, `Power2Round`, on `a` in `[0, q)`: returns `(a1, a0)` with `a = a1 * 2^13 + a0`, `a0` in `(-2^12, 2^12]`.
///
/// `a1 = (a + 2^12 - 1) >> 13` rounds `a / 2^13` with ties (`a0 = 2^12`) going down, which is `mod+-` of section 2.
#[inline]
fn power2round(a: i32) -> (i32, i32) {
    trace::record(trace::POWER2ROUND);
    let a1 = (a + (1 << (D - 1)) - 1) >> D;
    (a1, a - (a1 << D))
}

/// Algorithm 36, `Decompose`, on `a` in `[0, q)`: returns `(a1, a0)` with `a = a1 * 2 * gamma2 + a0` mod `q`.
///
/// There is no division: `a1 = round(a / (2 * gamma2))` is computed with a fixed-point multiplication for each of the two
/// values of `gamma2` (the reference implementation's constants), valid for every `a` in `[0, q)` (the unit test
/// `decompose_matches_the_definition_for_every_input` checks all `q` inputs against Algorithm 36 written with `%`).
/// The special case of Algorithm 36 (`a+ - a0 = q - 1`, so `a1 = 0` and `a0 = a0 - 1`) falls out of `a1 = 44` or `16`
/// being folded to 0 and `a0` being taken modulo `q`.
#[inline]
fn decompose(a: i32, gamma2: i32) -> (i32, i32) {
    trace::record(trace::DECOMPOSE);
    let mut a1 = (a + 127) >> 7;
    if gamma2 == (Q - 1) / 32 {
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else {
        a1 = (a1 * 11275 + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
    }
    let mut a0 = a - a1 * 2 * gamma2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    (a1, a0)
}

/// Algorithm 39, `MakeHint`, written as the reference does: 1 when adding `z` to `r` changes the high bits of `r`. Both
/// arguments are reduced first, so any `|r|, |z| <= 2^30` works.
#[inline]
fn make_hint(z: i32, r: i32, gamma2: i32) -> i32 {
    trace::record(trace::MAKE_HINT);
    let r1 = decompose(freeze(r), gamma2).0;
    let v1 = decompose(freeze(r + z), gamma2).0;
    i32::from(r1 != v1)
}

/// Algorithm 40, `UseHint`.
fn use_hint(h: bool, r: i32, gamma2: i32) -> i32 {
    let m = (Q - 1) / (2 * gamma2);
    let (r1, r0) = decompose(freeze(r), gamma2);
    if !h {
        r1
    } else if r0 > 0 {
        (r1 + 1) % m
    } else {
        (r1 + m - 1) % m
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Bit packing (Algorithms 16 to 19, 20, 21)
// ---------------------------------------------------------------------------------------------------------------------

/// Packs 256 values of `bits` bits each, least significant bit first (Algorithms 9, 12, 16, 17).
fn pack_bits(vals: &[u32; N], bits: u32, out: &mut [u8]) {
    debug_assert_eq!(out.len(), N * bits as usize / 8);
    let mut acc = 0u64;
    let mut have = 0u32;
    let mut at = 0usize;
    for &v in vals {
        acc |= u64::from(v) << have;
        have += bits;
        while have >= 8 {
            out[at] = acc as u8;
            at += 1;
            acc >>= 8;
            have -= 8;
        }
    }
}

/// Unpacks 256 values of `bits` bits each (Algorithms 13, 10, 18, 19).
fn unpack_bits(inp: &[u8], bits: u32, out: &mut [u32; N]) {
    debug_assert_eq!(inp.len(), N * bits as usize / 8);
    let mask = (1u64 << bits) - 1;
    let mut acc = 0u64;
    let mut have = 0u32;
    let mut at = 0usize;
    for o in out.iter_mut() {
        while have < bits {
            acc |= u64::from(inp[at]) << have;
            at += 1;
            have += 8;
        }
        *o = (acc & mask) as u32;
        acc >>= bits;
        have -= bits;
    }
}

/// `BitPack(w, a, b)` (Algorithm 17) with `a + b = 2^bits - 1`-style ranges: stores `b - w[i]`.
fn bit_pack(w: &Poly, b: i32, bits: u32, out: &mut [u8]) {
    let mut v = [0u32; N];
    for i in 0..N {
        v[i] = (b - w[i]) as u32;
    }
    pack_bits(&v, bits, out);
    ct::zeroize_u32(&mut v);
}

/// `BitUnpack(v, a, b)` (Algorithm 19): `w[i] = b - bits(i)`.
fn bit_unpack(inp: &[u8], b: i32, bits: u32, out: &mut Poly) {
    let mut v = [0u32; N];
    unpack_bits(inp, bits, &mut v);
    for i in 0..N {
        out[i] = b - v[i] as i32;
    }
    ct::zeroize_u32(&mut v);
}

fn simple_bit_pack(w: &Poly, bits: u32, out: &mut [u8]) {
    // Also packs `w1` of a rejected attempt, which is never published.
    let mut v = Secret::new([0u32; N]);
    for i in 0..N {
        v[i] = w[i] as u32;
    }
    pack_bits(&v, bits, out);
}

fn simple_bit_unpack(inp: &[u8], bits: u32, out: &mut Poly) {
    let mut v = [0u32; N];
    unpack_bits(inp, bits, &mut v);
    for i in 0..N {
        out[i] = v[i] as i32;
    }
}

/// Algorithm 20, `HintBitPack`: `omega + k` octets. The hint is public once the signature is accepted.
fn hint_bit_pack(h: &Vector, omega: usize, out: &mut [u8]) {
    debug_assert_eq!(out.len(), omega + h.0.len());
    out.fill(0);
    let mut index = 0usize;
    for (i, poly) in h.0.iter().enumerate() {
        for (j, &c) in poly.iter().enumerate() {
            if c != 0 {
                out[index] = j as u8;
                index += 1;
            }
        }
        out[omega + i] = index as u8;
    }
}

/// Algorithm 21, `HintBitUnpack`: `None` is the symbol `⊥` for a malformed hint.
fn hint_bit_unpack(y: &[u8], k: usize, omega: usize) -> Option<Vector> {
    debug_assert_eq!(y.len(), omega + k);
    let mut h = Vector::zero(k);
    let mut index = 0usize;
    for i in 0..k {
        let end = usize::from(y[omega + i]);
        if end < index || end > omega {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            h.0[i][usize::from(y[index])] = 1;
            index += 1;
        }
    }
    if y[index..omega].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

// ---------------------------------------------------------------------------------------------------------------------
// Hashing and sampling (sections 3.7 and 7.3)
// ---------------------------------------------------------------------------------------------------------------------

/// `H(parts concatenated, out.len())`: SHAKE256 (section 3.7).
fn h_into(parts: &[&[u8]], out: &mut [u8]) {
    let mut s = Shake256::new();
    for p in parts {
        s.absorb(p);
    }
    s.finalize_into(out);
}

/// Algorithm 14, `CoeffFromThreeBytes`: `None` is `⊥`.
#[inline]
fn coeff_from_three_bytes(b0: u8, b1: u8, b2: u8) -> Option<i32> {
    let z = (u32::from(b2 & 0x7f) << 16) | (u32::from(b1) << 8) | u32::from(b0);
    if z < Q as u32 { Some(z as i32) } else { None }
}

/// Algorithm 15, `CoeffFromHalfByte`, without a branch on the value except the accept decision of the rejection sampler
/// (`None` is `⊥`). `z mod 5` for `z < 15` is `z - 5 * ((z * 13) >> 6)`, checked for every `z` by a test.
#[inline]
fn coeff_from_half_byte(z: u8, eta: i32) -> Option<i32> {
    trace::record(trace::HALF_BYTE);
    let z = i32::from(z);
    if eta == 2 {
        if z < 15 {
            let q5 = (z * 13) >> 6;
            Some(2 - (z - 5 * q5))
        } else {
            None
        }
    } else if z < 9 {
        Some(4 - z)
    } else {
        None
    }
}

/// Algorithm 30, `RejNTTPoly`, over the public seed `rho || s || r`. The sampling is variable time in the number of
/// octets drawn, which depends only on the public seed.
fn rej_ntt_poly(seed: &[u8; 34], out: &mut Poly) -> Result<()> {
    let mut g = Shake128::new();
    g.absorb(seed);
    let mut xof = g.finalize_xof();
    let mut buf = [0u8; 168];
    let mut pos = buf.len();
    let mut drawn = 0usize;
    let mut j = 0usize;
    while j < N {
        if pos == buf.len() {
            if drawn >= REJ_NTT_MAX_OCTETS {
                return Err(Error::Invalid("ML-DSA RejNTTPoly bound"));
            }
            xof.squeeze(&mut buf);
            drawn += buf.len();
            pos = 0;
        }
        if let Some(c) = coeff_from_three_bytes(buf[pos], buf[pos + 1], buf[pos + 2]) {
            out[j] = c;
            j += 1;
        }
        pos += 3;
    }
    Ok(())
}

/// Algorithm 32, `ExpandA`: `k * l` polynomials in the NTT domain, row-major.
fn expand_a(rho: &[u8; 32], k: usize, l: usize) -> Result<Vector> {
    let mut a = Vector::zero(k * l);
    for r in 0..k {
        for s in 0..l {
            let mut seed = [0u8; 34];
            seed[..32].copy_from_slice(rho);
            seed[32] = s as u8;
            seed[33] = r as u8;
            rej_ntt_poly(&seed, &mut a.0[r * l + s])?;
        }
    }
    Ok(a)
}

/// Algorithm 31, `RejBoundedPoly`, over the secret seed `rho' || IntegerToBytes(i, 2)`.
///
/// The accept decision for each half-octet depends on the secret XOF output: a rejected half-octet is discarded and the
/// accepted ones are uniform on the accepted set whatever was rejected, so the time reveals nothing about the
/// coefficients (`docs/notes/pq.md`). The coefficient itself is computed without a branch.
fn rej_bounded_poly(seed: &Secret<[u8; 66]>, eta: i32, out: &mut Poly) -> Result<()> {
    let mut h = Shake256::new();
    h.absorb(&seed[..]);
    // the state holds the secret seed: it is finished and wiped where it was built, also on the error return
    h.finalize_xof_with(|xof| {
        let mut buf = Secret::new([0u8; 136]);
        let mut pos = buf.len();
        let mut drawn = 0usize;
        let mut j = 0usize;
        while j < N {
            if pos == buf.len() {
                if drawn >= REJ_BOUNDED_MAX_OCTETS {
                    return Err(Error::Invalid("ML-DSA RejBoundedPoly bound"));
                }
                xof.squeeze(&mut buf[..]);
                drawn += buf.len();
                pos = 0;
            }
            let b = buf[pos];
            pos += 1;
            if let Some(c) = coeff_from_half_byte(b & 15, eta) {
                out[j] = c;
                j += 1;
            }
            if j < N {
                if let Some(c) = coeff_from_half_byte(b >> 4, eta) {
                    out[j] = c;
                    j += 1;
                }
            }
        }
        Ok(())
    })
}

/// Algorithm 33, `ExpandS`: `(s1, s2)` from the 64-octet secret seed `rho'`.
fn expand_s(rho_prime: &Secret<[u8; 64]>, p: &Params) -> Result<(Vector, Vector)> {
    let mut s1 = Vector::zero(p.l);
    let mut s2 = Vector::zero(p.k);
    let mut seed = Secret::new([0u8; 66]);
    seed[..64].copy_from_slice(&rho_prime[..]);
    for (r, poly) in s1.0.iter_mut().enumerate() {
        seed[64..].copy_from_slice(&(r as u16).to_le_bytes());
        rej_bounded_poly(&seed, p.eta, poly)?;
    }
    for (r, poly) in s2.0.iter_mut().enumerate() {
        seed[64..].copy_from_slice(&((r + p.l) as u16).to_le_bytes());
        rej_bounded_poly(&seed, p.eta, poly)?;
    }
    Ok((s1, s2))
}

/// Algorithm 34, `ExpandMask`: the vector `y` with coefficients in `[-gamma1 + 1, gamma1]` from the secret seed `rho''`
/// and the counter `kappa`. A fixed amount of XOF output is used, so there is no rejection.
fn expand_mask(rho2: &Secret<[u8; 64]>, kappa: u32, p: &Params) -> Vector {
    trace::record(trace::EXPAND_MASK);
    let c = 1 + p.gamma1_bits;
    let mut y = Vector::zero(p.l);
    let mut buf = Secret::new([0u8; 32 * 20]);
    for (r, poly) in y.0.iter_mut().enumerate() {
        let ctr = (kappa + r as u32) as u16;
        let n = 32 * c as usize;
        h_into(&[&rho2[..], &ctr.to_le_bytes()], &mut buf[..n]);
        bit_unpack(&buf[..n], p.gamma1(), c, poly);
    }
    y
}

/// Algorithm 29, `SampleInBall`: the challenge `c` with `tau` coefficients `+-1` from the public commitment hash.
fn sample_in_ball(ctilde: &[u8], tau: usize, c: &mut Poly) -> Result<()> {
    let mut xof = {
        let mut h = Shake256::new();
        h.absorb(ctilde);
        h.finalize_xof()
    };
    let mut signs = [0u8; 8];
    xof.squeeze(&mut signs);
    let mut h = u64::from_le_bytes(signs);
    let mut drawn = 8usize;
    c.fill(0);
    for i in (N - tau)..N {
        let j = loop {
            if drawn >= SAMPLE_IN_BALL_MAX_OCTETS {
                return Err(Error::Invalid("ML-DSA SampleInBall bound"));
            }
            let mut b = [0u8; 1];
            xof.squeeze(&mut b);
            drawn += 1;
            if usize::from(b[0]) <= i {
                break usize::from(b[0]);
            }
        };
        c[i] = c[j];
        c[j] = 1 - 2 * (h & 1) as i32;
        h >>= 1;
    }
    ct::zeroize(&mut signs);
    h = 0;
    core::hint::black_box(&h);
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------------
// Keys (Algorithms 6, 22 to 25)
// ---------------------------------------------------------------------------------------------------------------------

/// The components of a private key (Algorithm 25, `skDecode`), the vectors in the normal domain.
struct SecretParts {
    rho: [u8; 32],
    key: Secret<[u8; 32]>,
    tr: [u8; 64],
    s1: Vector,
    s2: Vector,
    t0: Vector,
}

/// Algorithm 25, `skDecode`. Does not check the ranges of `s1` and `s2` (the caller does when the key is untrusted).
fn sk_decode(p: &Params, sk: &[u8]) -> SecretParts {
    debug_assert_eq!(sk.len(), p.sk_len());
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&sk[..32]);
    let mut key = Secret::new([0u8; 32]);
    key.copy_from_slice(&sk[32..64]);
    let mut tr = [0u8; 64];
    tr.copy_from_slice(&sk[64..128]);
    let eb = p.eta_bits();
    let step = 32 * eb as usize;
    let mut at = 128usize;
    let mut s1 = Vector::zero(p.l);
    for poly in &mut s1.0 {
        bit_unpack(&sk[at..at + step], p.eta, eb, poly);
        at += step;
    }
    let mut s2 = Vector::zero(p.k);
    for poly in &mut s2.0 {
        bit_unpack(&sk[at..at + step], p.eta, eb, poly);
        at += step;
    }
    let mut t0 = Vector::zero(p.k);
    for poly in &mut t0.0 {
        bit_unpack(&sk[at..at + 32 * D as usize], 1 << (D - 1), D, poly);
        at += 32 * D as usize;
    }
    SecretParts {
        rho,
        key,
        tr,
        s1,
        s2,
        t0,
    }
}

/// `t = NTT^-1(A * NTT(s1)) + s2` in `[0, q)` (Algorithm 6, step 5, and the public-key check of `from_private_key_bytes`).
fn compute_t(p: &Params, a: &Vector, s1: &Vector, s2: &Vector) -> Vector {
    let mut s1h = Vector::zero(p.l);
    for (h, s) in s1h.0.iter_mut().zip(&s1.0) {
        *h = *s;
        ntt(h);
    }
    let mut t = Vector::zero(p.k);
    for r in 0..p.k {
        let mut acc = [0i32; N];
        for s in 0..p.l {
            pointwise_acc(&a.0[r * p.l + s], &s1h.0[s], &mut acc);
        }
        for c in &mut acc {
            *c = reduce32(*c);
        }
        inv_ntt(&mut acc);
        for i in 0..N {
            t.0[r][i] = freeze(acc[i] + s2.0[r][i]);
        }
        wipe_i32(&mut acc);
    }
    t
}

/// What key generation produces.
struct Generated {
    pk: Vec<u8>,
    sk: Secret<Vec<u8>>,
}

/// Algorithm 6, `ML-DSA.KeyGen_internal`.
fn keygen_internal(p: &Params, xi: &[u8; 32]) -> Result<Generated> {
    // Step 1: H(xi || k || l, 128) = (rho, rho', K), with the dimensions as single octets (domain separation).
    let mut expanded = Secret::new([0u8; 128]);
    h_into(&[xi, &[p.k as u8], &[p.l as u8]], &mut expanded[..]);
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&expanded[..32]);
    let mut rho_prime = Secret::new([0u8; 64]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    let mut key = Secret::new([0u8; 32]);
    key.copy_from_slice(&expanded[96..]);

    let a = expand_a(&rho, p.k, p.l)?;
    let (s1, s2) = expand_s(&rho_prime, p)?;
    let t = compute_t(p, &a, &s1, &s2);

    // Step 6: Power2Round on every coefficient.
    let mut t1 = Vector::zero(p.k);
    let mut t0 = Vector::zero(p.k);
    for r in 0..p.k {
        for i in 0..N {
            let (hi, lo) = power2round(t.0[r][i]);
            t1.0[r][i] = hi;
            t0.0[r][i] = lo;
        }
    }
    let pk = pk_encode(p, &rho, &t1);
    let mut tr = [0u8; 64];
    h_into(&[&pk], &mut tr);
    let sk = sk_encode(p, &rho, &key, &tr, &s1, &s2, &t0);
    Ok(Generated { pk, sk })
}

/// Algorithm 22, `pkEncode`.
fn pk_encode(p: &Params, rho: &[u8; 32], t1: &Vector) -> Vec<u8> {
    let mut pk = vec![0u8; p.pk_len()];
    pk[..32].copy_from_slice(rho);
    for (i, poly) in t1.0.iter().enumerate() {
        let at = 32 + 320 * i;
        simple_bit_pack(poly, 10, &mut pk[at..at + 320]);
    }
    pk
}

/// Algorithm 24, `skEncode`.
fn sk_encode(
    p: &Params,
    rho: &[u8; 32],
    key: &[u8; 32],
    tr: &[u8; 64],
    s1: &Vector,
    s2: &Vector,
    t0: &Vector,
) -> Secret<Vec<u8>> {
    let mut sk = Secret::new(vec![0u8; p.sk_len()]);
    sk[..32].copy_from_slice(rho);
    sk[32..64].copy_from_slice(key);
    sk[64..128].copy_from_slice(tr);
    let eb = p.eta_bits();
    let step = 32 * eb as usize;
    let mut at = 128usize;
    for poly in s1.0.iter().chain(&s2.0) {
        bit_pack(poly, p.eta, eb, &mut sk[at..at + step]);
        at += step;
    }
    for poly in &t0.0 {
        bit_pack(poly, 1 << (D - 1), D, &mut sk[at..at + 32 * D as usize]);
        at += 32 * D as usize;
    }
    sk
}

/// Algorithm 23, `pkDecode`.
fn pk_decode(p: &Params, pk: &[u8]) -> ([u8; 32], Vector) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);
    let mut t1 = Vector::zero(p.k);
    for (i, poly) in t1.0.iter_mut().enumerate() {
        let at = 32 + 320 * i;
        simple_bit_unpack(&pk[at..at + 320], 10, poly);
    }
    (rho, t1)
}

// ---------------------------------------------------------------------------------------------------------------------
// Signing (Algorithm 7)
// ---------------------------------------------------------------------------------------------------------------------

/// Algorithm 28, `w1Encode`.
fn w1_encode(w1: &Vector, p: &Params) -> Vec<u8> {
    let bits = p.w1_bits();
    let step = 32 * bits as usize;
    let mut out = vec![0u8; step * p.k];
    for (i, poly) in w1.0.iter().enumerate() {
        simple_bit_pack(poly, bits, &mut out[i * step..(i + 1) * step]);
    }
    out
}

/// What an attempt of the rejection loop needs: the NTT forms of the secret vectors, the matrix and `rho''`.
struct Signer<'a> {
    p: &'a Params,
    s1h: Vector,
    s2h: Vector,
    t0h: Vector,
    a: Vector,
    rho2: Secret<[u8; 64]>,
}

/// The NTT form of each polynomial of `v`.
fn ntt_all(v: &Vector) -> Vector {
    let mut out = Vector::zero(v.0.len());
    for (h, s) in out.0.iter_mut().zip(&v.0) {
        *h = *s;
        ntt(h);
    }
    out
}

impl<'a> Signer<'a> {
    /// Steps 2 to 5 and 7 of Algorithm 7: the NTTs of `s1`, `s2` and `t0`, `ExpandA`, and `rho'' = H(K || rnd || mu, 64)`.
    fn new(p: &'a Params, parts: &SecretParts, mu: &[u8; 64], rnd: &[u8; 32]) -> Result<Self> {
        let mut rho2 = Secret::new([0u8; 64]);
        h_into(&[&parts.key[..], rnd, mu], &mut rho2[..]);
        Ok(Self {
            p,
            s1h: ntt_all(&parts.s1),
            s2h: ntt_all(&parts.s2),
            t0h: ntt_all(&parts.t0),
            a: expand_a(&parts.rho, p.k, p.l)?,
            rho2,
        })
    }

    /// `w = NTT^-1(A * NTT(y))` in `[0, q)`, and `w1 = HighBits(w)` (steps 12 and 13).
    fn commitment(&self, y: &Vector) -> (Vector, Vector) {
        let (k, l) = (self.p.k, self.p.l);
        let yh = ntt_all(y);
        let mut w = Vector::zero(k);
        let mut w1 = Vector::zero(k);
        for r in 0..k {
            let mut acc = [0i32; N];
            for s in 0..l {
                pointwise_acc(&self.a.0[r * l + s], &yh.0[s], &mut acc);
            }
            for c in &mut acc {
                *c = reduce32(*c);
            }
            inv_ntt(&mut acc);
            for i in 0..N {
                w.0[r][i] = freeze(acc[i]);
                w1.0[r][i] = decompose(w.0[r][i], self.p.gamma2).0;
            }
            wipe_i32(&mut acc);
        }
        (w, w1)
    }

    /// One attempt of the rejection loop (steps 11 to 31): `Some(signature)` when it is valid, `None` when it must be
    /// rejected. Every check of steps 23 and 28 is evaluated on every attempt, none is skipped; the only branch on
    /// the outcome is the final one (section 6.2).
    fn attempt(&self, mu: &[u8; 64], kappa: u32) -> Result<Option<Vec<u8>>> {
        let p = self.p;
        let (k, l) = (p.k, p.l);
        let (gamma1, gamma2) = (p.gamma1(), p.gamma2);
        let y = expand_mask(&self.rho2, kappa, p);
        let (w, w1) = self.commitment(&y);
        // Step 15: c~ = H(mu || w1Encode(w1), lambda / 4); step 16: c = SampleInBall(c~).
        let w1e = Secret::new(w1_encode(&w1, p));
        // `c~` and the challenge of a rejected attempt are never published, so they are wiped with the rest.
        let mut ctilde = Secret::new(vec![0u8; p.ctilde]);
        h_into(&[mu, &w1e], &mut ctilde);
        let mut ch = Secret::new([0i32; N]);
        sample_in_ball(&ctilde, p.tau, &mut ch)?;
        ntt(&mut ch);

        let mut z_norm = 0i32;
        let mut z = Vector::zero(l);
        for s in 0..l {
            let mut cs1 = [0i32; N];
            pointwise(&ch, &self.s1h.0[s], &mut cs1);
            inv_ntt(&mut cs1);
            for i in 0..N {
                let zi = center(freeze(y.0[s][i] + cs1[i]));
                z.0[s][i] = zi;
                z_norm = norm_max(z_norm, zi);
            }
            wipe_i32(&mut cs1);
        }
        let mut h = Vector::zero(k);
        let (mut r0_norm, mut ct0_norm, mut hint_count) = (0i32, 0i32, 0u32);
        for r in 0..k {
            let mut cs2 = [0i32; N];
            pointwise(&ch, &self.s2h.0[r], &mut cs2);
            inv_ntt(&mut cs2);
            let mut ct0 = [0i32; N];
            pointwise(&ch, &self.t0h.0[r], &mut ct0);
            inv_ntt(&mut ct0);
            for i in 0..N {
                // r_i = w - cs2 (mod q); r0 = LowBits(r_i) must be below gamma2 - beta.
                let ri = freeze(w.0[r][i] - cs2[i]);
                let r0 = decompose(ri, gamma2).1;
                r0_norm = norm_max(r0_norm, r0);
                // ct0 as a centred integer must be below gamma2.
                let ct0i = center(freeze(ct0[i]));
                ct0_norm = norm_max(ct0_norm, ct0i);
                // h = MakeHint(-ct0, w - cs2 + ct0).
                let hi = make_hint(-ct0i, ri + ct0i, gamma2);
                h.0[r][i] = hi;
                hint_count += hi as u32;
            }
            wipe_i32(&mut cs2);
            wipe_i32(&mut ct0);
        }
        if attempt_rejected(p, z_norm, r0_norm, ct0_norm, hint_count) {
            return Ok(None);
        }
        // Step 33: sigEncode(c~, z mod+- q, h).
        let mut sig = vec![0u8; p.sig_len()];
        sig[..p.ctilde].copy_from_slice(&ctilde);
        let zb = 32 * (1 + p.gamma1_bits) as usize;
        let mut at = p.ctilde;
        for poly in &z.0 {
            bit_pack(poly, gamma1, 1 + p.gamma1_bits, &mut sig[at..at + zb]);
            at += zb;
        }
        hint_bit_pack(&h, p.omega, &mut sig[at..]);
        Ok(Some(sig))
    }
}

/// The signing core: Algorithm 7 from step 5, with `mu` already computed (step 6, which the standard says "may
/// optionally be computed in a different cryptographic module"). `max_attempts` bounds the rejection loop.
fn sign_core(
    p: &Params,
    parts: &SecretParts,
    mu: &[u8; 64],
    rnd: &[u8; 32],
    max_attempts: u32,
) -> Result<Vec<u8>> {
    let signer = Signer::new(p, parts, mu, rnd)?;
    let mut kappa = 0u32;
    for _ in 0..max_attempts {
        trace::start_attempt();
        if let Some(sig) = signer.attempt(mu, kappa)? {
            return Ok(sig);
        }
        kappa += p.l as u32;
    }
    Err(Error::Invalid("ML-DSA signing attempt bound"))
}

/// Algorithm 7 with the formatted message: `mu = H(tr || M', 64)` then the core.
fn sign_internal_with(
    p: &Params,
    sk: &[u8],
    m_prime: &[&[u8]],
    rnd: &[u8; 32],
    max_attempts: u32,
) -> Result<Vec<u8>> {
    let parts = sk_decode(p, sk);
    let mut mu = Secret::new([0u8; 64]);
    let mut absorbed: Vec<&[u8]> = Vec::with_capacity(m_prime.len() + 1);
    absorbed.push(&parts.tr);
    absorbed.extend_from_slice(m_prime);
    h_into(&absorbed, &mut mu[..]);
    sign_core(p, &parts, &mu, rnd, max_attempts)
}

// ---------------------------------------------------------------------------------------------------------------------
// Verification (Algorithm 8)
// ---------------------------------------------------------------------------------------------------------------------

const BAD_SIGNATURE: Error = Error::Invalid("ML-DSA signature");
const BAD_PK_LEN: Error = Error::Invalid("ML-DSA public key length");
const BAD_SIG_LEN: Error = Error::Invalid("ML-DSA signature length");
const CTX_TOO_LONG: Error = Error::TooLong("ML-DSA context string");

/// Algorithm 8 with `mu` computed: everything after step 7.
fn verify_core(p: &Params, pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> Result<()> {
    if pk.len() != p.pk_len() {
        return Err(BAD_PK_LEN);
    }
    if sig.len() != p.sig_len() {
        return Err(BAD_SIG_LEN);
    }
    let (rho, t1) = pk_decode(p, pk);
    // sigDecode (Algorithm 27).
    let ctilde = &sig[..p.ctilde];
    let zb = 32 * (1 + p.gamma1_bits) as usize;
    let mut z = Vector::zero(p.l);
    let mut at = p.ctilde;
    for poly in &mut z.0 {
        bit_unpack(&sig[at..at + zb], p.gamma1(), 1 + p.gamma1_bits, poly);
        at += zb;
    }
    let Some(h) = hint_bit_unpack(&sig[at..], p.k, p.omega) else {
        return Err(BAD_SIGNATURE);
    };
    // Step 13, first conjunct: ||z||_inf < gamma1 - beta.
    let mut bad = 0u32;
    for poly in &z.0 {
        for &c in poly {
            bad |= norm_violation(c, p.gamma1() - p.beta);
        }
    }
    if bad != 0 {
        return Err(BAD_SIGNATURE);
    }
    let a = expand_a(&rho, p.k, p.l)?;
    let mut ch = [0i32; N];
    sample_in_ball(ctilde, p.tau, &mut ch)?;
    ntt(&mut ch);
    // z mod q in [0, q) for the NTT (the values are small and may be negative).
    let mut zh = Vector::zero(p.l);
    for (hz, s) in zh.0.iter_mut().zip(&z.0) {
        *hz = *s;
        ntt(hz);
    }
    let mut w1p = Vector::zero(p.k);
    for r in 0..p.k {
        let mut acc = [0i32; N];
        for s in 0..p.l {
            pointwise_acc(&a.0[r * p.l + s], &zh.0[s], &mut acc);
        }
        // t1 * 2^d, in the NTT domain, times c.
        let mut t1d = [0i32; N];
        for i in 0..N {
            t1d[i] = t1.0[r][i] << D;
        }
        ntt(&mut t1d);
        let mut ct = [0i32; N];
        pointwise(&ch, &t1d, &mut ct);
        for i in 0..N {
            acc[i] = reduce32(acc[i] - ct[i]);
        }
        inv_ntt(&mut acc);
        for i in 0..N {
            w1p.0[r][i] = use_hint(h.0[r][i] != 0, acc[i], p.gamma2);
        }
    }
    let w1e = w1_encode(&w1p, p);
    let mut ctilde2 = vec![0u8; p.ctilde];
    h_into(&[mu, &w1e], &mut ctilde2);
    if ct::eq(ctilde, &ctilde2) {
        Ok(())
    } else {
        Err(BAD_SIGNATURE)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Pre-hash (section 5.4)
// ---------------------------------------------------------------------------------------------------------------------

/// The pre-hash function `PH` of `HashML-DSA` (Algorithms 4 and 5), with its DER-encoded OID.
///
/// Algorithm 4 prints SHA-256, SHA-512 and SHAKE128 and says it "may be used with other hash functions or XOFs"; the
/// others are the approved functions of FIPS 180-4 and FIPS 202 whose OIDs are `2.16.840.1.101.3.4.2.n`
/// (`docs/notes/pq.md`). A XOF is used with its standard output length: 256 bits for SHAKE128 (Algorithm 4, step 19)
/// and 512 bits for SHAKE256.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreHash {
    /// SHA-224, OID `2.16.840.1.101.3.4.2.4`.
    Sha224,
    /// SHA-256, OID `2.16.840.1.101.3.4.2.1`.
    Sha256,
    /// SHA-384, OID `2.16.840.1.101.3.4.2.2`.
    Sha384,
    /// SHA-512, OID `2.16.840.1.101.3.4.2.3`.
    Sha512,
    /// SHA-512/224, OID `2.16.840.1.101.3.4.2.5`.
    Sha512_224,
    /// SHA-512/256, OID `2.16.840.1.101.3.4.2.6`.
    Sha512_256,
    /// SHA3-224, OID `2.16.840.1.101.3.4.2.7`.
    Sha3_224,
    /// SHA3-256, OID `2.16.840.1.101.3.4.2.8`.
    Sha3_256,
    /// SHA3-384, OID `2.16.840.1.101.3.4.2.9`.
    Sha3_384,
    /// SHA3-512, OID `2.16.840.1.101.3.4.2.10`.
    Sha3_512,
    /// SHAKE128 with a 256-bit output, OID `2.16.840.1.101.3.4.2.11`.
    Shake128,
    /// SHAKE256 with a 512-bit output, OID `2.16.840.1.101.3.4.2.12`.
    Shake256,
}

impl PreHash {
    /// Whether `policy` lets the pre-hash form be used with this hash: [`crate::policy::Alg::HashMlDsa`] allowed and
    /// the hash in `sign_hashes` (SHAKE128 and SHAKE256 are named in the policy as such). It does not check the
    /// strength rule of [`PreHash::is_strong_enough_for`]; that stays the caller's call.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub const fn check_under_policy(self, policy: &crate::policy::Policy) -> Result<()> {
        use crate::policy::HashId;
        if let Err(e) = policy.check_alg(crate::policy::Alg::HashMlDsa) {
            return Err(e);
        }
        policy.check_sign_hash(match self {
            Self::Sha224 => HashId::Sha224,
            Self::Sha256 => HashId::Sha256,
            Self::Sha384 => HashId::Sha384,
            Self::Sha512 => HashId::Sha512,
            Self::Sha512_224 => HashId::Sha512_224,
            Self::Sha512_256 => HashId::Sha512_256,
            Self::Sha3_224 => HashId::Sha3_224,
            Self::Sha3_256 => HashId::Sha3_256,
            Self::Sha3_384 => HashId::Sha3_384,
            Self::Sha3_512 => HashId::Sha3_512,
            Self::Shake128 => HashId::Shake128,
            Self::Shake256 => HashId::Shake256,
        })
    }

    /// The DER encoding of the OID, tag and length included (Algorithm 4, steps 12, 15 and 18).
    #[must_use]
    pub fn der_oid(self) -> [u8; 11] {
        let last = match self {
            Self::Sha256 => 0x01,
            Self::Sha384 => 0x02,
            Self::Sha512 => 0x03,
            Self::Sha224 => 0x04,
            Self::Sha512_224 => 0x05,
            Self::Sha512_256 => 0x06,
            Self::Sha3_224 => 0x07,
            Self::Sha3_256 => 0x08,
            Self::Sha3_384 => 0x09,
            Self::Sha3_512 => 0x0a,
            Self::Shake128 => 0x0b,
            Self::Shake256 => 0x0c,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    }

    /// The length in bits of `PH(M)`.
    #[must_use]
    pub fn digest_bits(self) -> usize {
        match self {
            Self::Sha224 | Self::Sha512_224 | Self::Sha3_224 => 224,
            Self::Sha256 | Self::Sha512_256 | Self::Sha3_256 | Self::Shake128 => 256,
            Self::Sha384 | Self::Sha3_384 => 384,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 512,
        }
    }

    /// Whether the digest is at least `2 * lambda` bits, the length section 5.4 (footnote 6) asks for so that the
    /// pre-hash keeps the collision strength of the parameter set (256, 384 and 512 bits for the three sets). The
    /// signing and verifying functions do not enforce it: the standard says "needs to be" and the check belongs to the
    /// caller's policy.
    #[must_use]
    pub fn is_strong_enough_for(self, set: ParameterSet) -> bool {
        self.digest_bits() >= 8 * set.params().ctilde
    }

    fn digest(self, msg: &[u8]) -> Vec<u8> {
        use crate::hash::Hash;
        match self {
            Self::Sha224 => Sha224::digest(msg).as_bytes().to_vec(),
            Self::Sha512_224 => Sha512_224::digest(msg).as_bytes().to_vec(),
            Self::Sha512_256 => Sha512_256::digest(msg).as_bytes().to_vec(),
            Self::Sha3_224 => {
                let mut h = Sha3_224::new();
                h.update(msg);
                h.finalize().to_vec()
            }
            Self::Sha256 => Sha256::digest(msg).as_bytes().to_vec(),
            Self::Sha384 => Sha384::digest(msg).as_bytes().to_vec(),
            Self::Sha512 => Sha512::digest(msg).as_bytes().to_vec(),
            Self::Sha3_256 => {
                let mut h = Sha3_256::new();
                h.update(msg);
                h.finalize().to_vec()
            }
            Self::Sha3_384 => {
                let mut h = Sha3_384::new();
                h.update(msg);
                h.finalize().to_vec()
            }
            Self::Sha3_512 => {
                let mut h = Sha3_512::new();
                h.update(msg);
                h.finalize().to_vec()
            }
            Self::Shake128 => {
                let mut out = vec![0u8; 32];
                crate::sha3::shake128(msg, &mut out);
                out
            }
            Self::Shake256 => {
                let mut out = vec![0u8; 64];
                crate::sha3::shake256(msg, &mut out);
                out
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Message formatting (Algorithms 2, 3, 4, 5)
// ---------------------------------------------------------------------------------------------------------------------

/// The formatted message of the pure interface: `M' = 0 || len(ctx) || ctx || M` (Algorithm 2, step 10; Algorithm 3,
/// step 5). Refuses a context longer than 255 octets (Algorithm 2, steps 1 to 3).
fn format_pure(ctx: &[u8], msg: &[u8]) -> Result<Secret<Vec<u8>>> {
    if ctx.len() > 255 {
        return Err(CTX_TOO_LONG);
    }
    // A copy of the message: wiped by the guard, and at its final size so that no growth leaves another.
    let mut m = Secret::new(Vec::with_capacity(2 + ctx.len() + msg.len()));
    m.push(0);
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(msg);
    Ok(m)
}

/// The formatted message of `HashML-DSA`: `M' = 1 || len(ctx) || ctx || OID || PH(M)` (Algorithm 4, step 23).
fn format_prehash(ctx: &[u8], msg: &[u8], ph: PreHash) -> Result<Secret<Vec<u8>>> {
    if ctx.len() > 255 {
        return Err(CTX_TOO_LONG);
    }
    let digest = Secret::new(ph.digest(msg));
    let mut m = Secret::new(Vec::with_capacity(2 + ctx.len() + 11 + digest.len()));
    m.push(1);
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&ph.der_oid());
    m.extend_from_slice(&digest);
    Ok(m)
}

/// `mu = H(tr || M', 64)` (Algorithm 7, step 6; Algorithm 8, step 7) for the pure interface, so that a caller can
/// compute `mu` away from the key (the external-mu interface). `tr` is [`PublicKey::tr`] (`H(pk, 64)`).
///
/// # Errors
///
/// [`Error::TooLong`] when `ctx` is longer than 255 octets.
pub fn compute_mu(tr: &[u8; 64], ctx: &[u8], msg: &[u8]) -> Result<[u8; 64]> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::SHA3)?;
    let m = format_pure(ctx, msg)?;
    let mut mu = [0u8; 64];
    h_into(&[tr, &m], &mut mu);
    Ok(mu)
}

/// The same for a `HashML-DSA` signature.
///
/// # Errors
///
/// [`Error::TooLong`] when `ctx` is longer than 255 octets.
pub fn compute_mu_prehash(tr: &[u8; 64], ctx: &[u8], msg: &[u8], ph: PreHash) -> Result<[u8; 64]> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::SHA3)?;
    // `tr` does not say the parameter set, so only a hash that is too weak for every set can be refused
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        ph.is_strong_enough_for(ParameterSet::MlDsa44),
        "FIPS mode: the pre-hash is weaker than every parameter set (FIPS 204 section 5.4)",
    )?;
    let m = format_prehash(ctx, msg, ph)?;
    let mut mu = [0u8; 64];
    h_into(&[tr, &m], &mut mu);
    Ok(mu)
}

// ---------------------------------------------------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------------------------------------------------

/// An ML-DSA public key (`pkEncode`, Algorithm 22): `rho || t1`, 1312, 1952 or 2592 octets.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    set: ParameterSet,
    bytes: Vec<u8>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKey({}, {} octets)",
            self.set.name(),
            self.bytes.len()
        )
    }
}

impl PublicKey {
    /// Takes an encoded public key. The parameter set is the one whose public key has this length (Table 2); any other
    /// length is refused (section 3.6.2). Every byte string of the right length is a valid public key encoding
    /// (Algorithm 23: "This is always in the correct range").
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a length that is none of 1312, 1952 and 2592.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let set = ParameterSet::from_public_key_len(bytes.len()).ok_or(BAD_PK_LEN)?;
        Ok(Self {
            set,
            bytes: bytes.to_vec(),
        })
    }

    /// The same, for a known parameter set.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the length is not that of `set`.
    pub fn from_bytes_for(set: ParameterSet, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != set.public_key_len() {
            return Err(BAD_PK_LEN);
        }
        Ok(Self {
            set,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The parameter set.
    #[must_use]
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    /// `tr = H(pk, 64)` (Algorithm 6, step 9): the value `compute_mu` hashes in front of the message.
    #[must_use]
    pub fn tr(&self) -> [u8; 64] {
        let mut tr = [0u8; 64];
        h_into(&[&self.bytes], &mut tr);
        tr
    }

    /// `ML-DSA.Verify` (Algorithm 3): the pure interface with a context of 0 to 255 octets.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a context over 255 octets, [`Error::Invalid`] for a signature of the wrong length, a
    /// malformed hint or a signature that does not verify.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::MLDSA_VERIFY)?;
        self.verify_unchecked(msg, ctx, sig)
    }

    /// [`verify`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn verify_unchecked(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
        let m = format_pure(ctx, msg)?;
        self.verify_internal_unchecked(&m, sig)
    }

    /// `HashML-DSA.Verify` (Algorithm 5).
    ///
    /// # Errors
    ///
    /// As [`verify`](Self::verify).
    pub fn verify_prehash(&self, msg: &[u8], ctx: &[u8], ph: PreHash, sig: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::MLDSA_VERIFY)?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            ph.is_strong_enough_for(self.parameter_set()),
            "FIPS mode: the pre-hash is weaker than the parameter set (FIPS 204 section 5.4)",
        )?;
        let m = format_prehash(ctx, msg, ph)?;
        self.verify_internal_unchecked(&m, sig)
    }

    /// `ML-DSA.Verify_internal` (Algorithm 8) over a formatted message `M'`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] as for [`verify`](Self::verify).
    pub fn verify_internal(&self, m_prime: &[u8], sig: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: ML-DSA internal interfaces are not for applications (FIPS 204 section 6)",
        )?;
        self.verify_internal_unchecked(m_prime, sig)
    }

    /// [`verify_internal`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn verify_internal_unchecked(&self, m_prime: &[u8], sig: &[u8]) -> Result<()> {
        let mut mu = [0u8; 64];
        h_into(&[&self.tr(), m_prime], &mut mu);
        verify_core(self.set.params(), &self.bytes, &mu, sig)
    }

    /// Verification of a signature over a precomputed `mu` (the external-mu interface, [`compute_mu`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] as for [`verify`](Self::verify).
    pub fn verify_mu(&self, mu: &[u8; 64], sig: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::MLDSA_VERIFY)?;
        verify_core(self.set.params(), &self.bytes, mu, sig)
    }
}

/// `ML-DSA.Verify` over an encoded public key whose parameter set is taken from its length (Table 2).
///
/// # Errors
///
/// [`Error::Invalid`] for a public key whose length is not 1312, 1952 or 2592, or a signature of the wrong length for
/// it, or one that does not verify; [`Error::TooLong`] for a context over 255 octets.
pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
    PublicKey::from_bytes(pk)?.verify(msg, ctx, sig)
}

/// An ML-DSA key pair: the private key in the expanded encoding of Algorithm 24 (`skEncode`: 2560, 4032 or 4896 octets),
/// its public key, and the 32-octet seed `xi` when the key came from one.
///
/// The private octets and the seed are wiped on drop (best effort) and `Debug` prints neither.
pub struct MlDsaKey {
    set: ParameterSet,
    sk: Secret<Vec<u8>>,
    /// Boxed so that moving the key moves a pointer and leaves no copy of the seed behind.
    seed: Option<Box<Secret<[u8; 32]>>>,
    public: PublicKey,
}

impl fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaKey({}, ..)", self.set.name())
    }
}

impl MlDsaKey {
    /// `ML-DSA.KeyGen` (Algorithm 1): draws the 32-octet seed `xi` from `rng` and runs `KeyGen_internal`. The seed
    /// "shall be a fresh random value generated using an approved RBG" with at least the security strength of the set
    /// (section 3.6.1); that is the caller's source.
    ///
    /// `rng` fills the slice it is given completely or returns an error, which is returned unchanged (Algorithm 1, steps
    /// 2 to 4).
    ///
    /// # Errors
    ///
    /// The error of `rng`.
    pub fn generate(
        set: ParameterSet,
        rng: &mut impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::MLDSA_KEYGEN)?;
        let mut xi = Secret::new([0u8; 32]);
        rng(&mut xi[..])?;
        let key = Self::try_from_seed_unchecked(set, &xi)?;
        #[cfg(feature = "fips-mode")]
        key.check_new_key()?;
        Ok(key)
    }

    /// In the mode, the pair-wise consistency test of a new key (IG 10.3.A Additional Comment 1): it signs, and its
    /// public key verifies.
    #[cfg(feature = "fips-mode")]
    fn check_new_key(&self) -> Result<()> {
        if !crate::fips::is_enabled() {
            return Ok(());
        }
        crate::fips::pairwise(
            crate::selftest::Test::MlDsaKeyGen,
            self.signs_for(&self.public),
        )
    }

    /// Whether `public` verifies a signature of this key.
    #[cfg(feature = "fips-mode")]
    pub(crate) fn signs_for(&self, public: &PublicKey) -> bool {
        const MESSAGE: &[u8] = b"pair-wise consistency test";
        format_pure(&[], MESSAGE)
            .and_then(|m| self.sign_internal_unchecked(&m, &[0; 32]))
            .is_ok_and(|signature| public.verify_unchecked(MESSAGE, &[], &signature).is_ok())
    }

    /// `ML-DSA.KeyGen_internal` (Algorithm 6) from the seed `xi`.
    ///
    /// # Panics
    ///
    /// Never in practice: the public-matrix sampler can only fail with probability about `2^-256`, and then this
    /// function panics rather than return a key (use [`try_from_seed`](Self::try_from_seed) to receive the error).
    #[must_use]
    pub fn from_seed(set: ParameterSet, xi: &[u8; 32]) -> Self {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(
            "FIPS mode: ML-DSA.KeyGen_internal is not for applications (FIPS 204 section 6); use generate",
        );
        Self::try_from_seed_unchecked(set, xi).expect("ML-DSA sampling bound reached")
    }

    /// As [`from_seed`](Self::from_seed), returning the error of the sampling bounds of Appendix C instead of panicking.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a rejection sampler reaches its bound (probability about `2^-256`).
    pub fn try_from_seed(set: ParameterSet, xi: &[u8; 32]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: ML-DSA.KeyGen_internal is not for applications (FIPS 204 section 6); use generate",
        )?;
        Self::try_from_seed_unchecked(set, xi)
    }

    /// [`try_from_seed`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn try_from_seed_unchecked(set: ParameterSet, xi: &[u8; 32]) -> Result<Self> {
        let g = keygen_internal(set.params(), xi)?;
        let mut seed = Box::new(Secret::new([0u8; 32]));
        seed.copy_from_slice(xi);
        Ok(Self {
            set,
            sk: g.sk,
            seed: Some(seed),
            public: PublicKey { set, bytes: g.pk },
        })
    }

    /// Takes a private key in the encoding of Algorithm 24 and checks it completely: the length (Table 2), that every
    /// coefficient of `s1` and `s2` is in `[-eta, eta]` (`skDecode` "should only be run on inputs that come from trusted
    /// sources"), and that `t0` and `tr` agree with the public key recomputed from `rho`, `s1` and `s2`. The public key
    /// is derived. The key has no seed.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length or an inconsistent key.
    pub fn from_private_key_bytes(set: ParameterSet, sk: &[u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::SHA3)?;
        let p = set.params();
        if sk.len() != p.sk_len() {
            return Err(Error::Invalid("ML-DSA private key length"));
        }
        let parts = sk_decode(p, sk);
        let mut out_of_range = 0u32;
        for poly in parts.s1.0.iter().chain(&parts.s2.0) {
            for &c in poly {
                out_of_range |= norm_violation(c, p.eta + 1);
            }
        }
        if out_of_range != 0 {
            return Err(Error::Invalid("ML-DSA private key coefficient range"));
        }
        let a = expand_a(&parts.rho, p.k, p.l)?;
        let t = compute_t(p, &a, &parts.s1, &parts.s2);
        let mut t1 = Vector::zero(p.k);
        let mut consistent = 0u32;
        for r in 0..p.k {
            for i in 0..N {
                let (hi, lo) = power2round(t.0[r][i]);
                t1.0[r][i] = hi;
                consistent |= (lo ^ parts.t0.0[r][i]) as u32;
            }
        }
        let pk = pk_encode(p, &parts.rho, &t1);
        let mut tr = [0u8; 64];
        h_into(&[&pk], &mut tr);
        consistent |= u32::from(!ct::eq(&tr, &parts.tr));
        if consistent != 0 {
            return Err(Error::Invalid("ML-DSA private key is inconsistent"));
        }
        Ok(Self {
            set,
            sk: Secret::new(sk.to_vec()),
            seed: None,
            public: PublicKey { set, bytes: pk },
        })
    }

    /// The parameter set.
    #[must_use]
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The private key in the encoding of Algorithm 24: **secret**.
    #[must_use]
    pub fn private_key_bytes(&self) -> &[u8] {
        &self.sk
    }

    /// The seed `xi` the key was made from, if it was: **secret**.
    #[must_use]
    pub fn seed(&self) -> Option<&[u8; 32]> {
        self.seed.as_ref().map(|seed| &***seed)
    }

    /// `ML-DSA.Sign` (Algorithm 2), the default **hedged** variant: draws 32 random octets `rnd` from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a context over 255 octets; the error of `rng`; [`Error::Invalid`] if the rejection loop
    /// reaches [`MAX_SIGN_ATTEMPTS`] (probability about `2^-256`).
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::MLDSA_SIGN)?;
        let m = format_pure(ctx, msg)?;
        let mut rnd = Secret::new([0u8; 32]);
        rng(&mut rnd[..])?;
        self.sign_internal_unchecked(&m, &rnd)
    }

    /// `ML-DSA.Sign` with the deterministic variant: `rnd` is 32 zero octets (Algorithm 2, step 4).
    ///
    /// # Errors
    ///
    /// As [`sign`](Self::sign) except for the random source.
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_rnd(msg, ctx, &[0u8; 32])
    }

    /// `ML-DSA.Sign` with a given `rnd` (for known-answer tests and for callers with their own randomness).
    ///
    /// # Errors
    ///
    /// As [`sign_deterministic`](Self::sign_deterministic).
    pub fn sign_with_rnd(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::MLDSA_SIGN)?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            crate::ct::eq(rnd, &[0; 32]),
            "FIPS mode: ML-DSA takes no signing randomness from the caller; use sign or sign_deterministic",
        )?;
        let m = format_pure(ctx, msg)?;
        self.sign_internal_unchecked(&m, rnd)
    }

    /// `HashML-DSA.Sign` (Algorithm 4) with a given `rnd` (32 zero octets for the deterministic variant).
    ///
    /// # Errors
    ///
    /// As [`sign_deterministic`](Self::sign_deterministic).
    pub fn sign_prehash(
        &self,
        msg: &[u8],
        ctx: &[u8],
        ph: PreHash,
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::MLDSA_SIGN)?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            crate::ct::eq(rnd, &[0; 32]),
            "FIPS mode: ML-DSA takes no signing randomness from the caller; use sign or sign_deterministic",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            ph.is_strong_enough_for(self.set),
            "FIPS mode: the pre-hash is weaker than the parameter set (FIPS 204 section 5.4)",
        )?;
        let m = format_prehash(ctx, msg, ph)?;
        self.sign_internal_unchecked(&m, rnd)
    }

    /// `ML-DSA.Sign_internal` (Algorithm 7) over a formatted message `M'`. FIPS 204 section 6 says the internal
    /// interfaces "should not be made available to applications" (they are the interface of the known-answer tests): an
    /// application calls [`sign`](Self::sign), [`sign_deterministic`](Self::sign_deterministic) or [`sign_mu`](Self::sign_mu).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the rejection loop reaches [`MAX_SIGN_ATTEMPTS`].
    pub fn sign_internal(&self, m_prime: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: ML-DSA internal interfaces are not for applications (FIPS 204 section 6)",
        )?;
        self.sign_internal_unchecked(m_prime, rnd)
    }

    /// [`sign_internal`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn sign_internal_unchecked(
        &self,
        m_prime: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>> {
        self.sign_internal_bounded_unchecked(m_prime, rnd, MAX_SIGN_ATTEMPTS)
    }

    /// As [`sign_internal`](Self::sign_internal) with an explicit bound on the attempts of the rejection loop (a test
    /// hook: a bound of 1 shows that the error is returned and not a partial signature).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the loop does not finish within `max_attempts` attempts.
    pub fn sign_internal_bounded(
        &self,
        m_prime: &[u8],
        rnd: &[u8; 32],
        max_attempts: u32,
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: ML-DSA internal interfaces are not for applications (FIPS 204 section 6)",
        )?;
        self.sign_internal_bounded_unchecked(m_prime, rnd, max_attempts)
    }

    /// [`sign_internal_bounded`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn sign_internal_bounded_unchecked(
        &self,
        m_prime: &[u8],
        rnd: &[u8; 32],
        max_attempts: u32,
    ) -> Result<Vec<u8>> {
        sign_internal_with(self.set.params(), &self.sk, &[m_prime], rnd, max_attempts)
    }

    /// Signs a precomputed `mu` (the external-mu interface, section 6.2 Algorithm 7 from step 7): `mu` is
    /// `H(tr || M', 64)` from [`compute_mu`] with this key's [`tr`](PublicKey::tr).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the rejection loop reaches [`MAX_SIGN_ATTEMPTS`].
    pub fn sign_mu(&self, mu: &[u8; 64], rnd: &[u8; 32]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::MLDSA_SIGN)?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            crate::ct::eq(rnd, &[0; 32]),
            "FIPS mode: ML-DSA takes no signing randomness from the caller; use sign or sign_deterministic",
        )?;
        let parts = sk_decode(self.set.params(), &self.sk);
        sign_core(self.set.params(), &parts, mu, rnd, MAX_SIGN_ATTEMPTS)
    }
}

/// The operation trace of the tests: in a test build every ring operation and every rounding, norm and hint step records
/// its kind, so that a test can assert that the sequence of operations of an attempt of the rejection loop is the same
/// for every key and message (`docs/notes/constant-time.md`, "Operation traces"). In a normal build the functions are
/// empty.
mod trace {
    pub(crate) const NTT: usize = 0;
    pub(crate) const INV_NTT: usize = 1;
    pub(crate) const POINTWISE: usize = 2;
    pub(crate) const POINTWISE_ACC: usize = 3;
    pub(crate) const DECOMPOSE: usize = 4;
    pub(crate) const POWER2ROUND: usize = 5;
    pub(crate) const MAKE_HINT: usize = 6;
    pub(crate) const NORM_CHECK: usize = 7;
    pub(crate) const FREEZE: usize = 8;
    pub(crate) const CENTER: usize = 9;
    pub(crate) const EXPAND_MASK: usize = 10;
    /// A half-octet drawn by `RejBoundedPoly`: data dependent by design (the rejection sampler).
    pub(crate) const HALF_BYTE: usize = 11;
    #[cfg(test)]
    pub(crate) const KINDS: usize = 12;

    #[cfg(not(test))]
    #[inline(always)]
    pub(crate) fn record(_kind: usize) {}
    #[cfg(not(test))]
    #[inline(always)]
    pub(crate) fn start_attempt() {}

    #[cfg(test)]
    pub(crate) use recorder::{Snapshot, record, start_attempt, take};

    #[cfg(test)]
    mod recorder {
        extern crate std;
        use super::KINDS;
        use std::cell::RefCell;
        use std::vec::Vec;

        /// The counts of each kind and an FNV-1a hash of the order, since the last mark.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) struct Snapshot {
            pub(crate) counts: [u64; KINDS],
            pub(crate) order: u64,
        }

        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

        const EMPTY: Snapshot = Snapshot {
            counts: [0; KINDS],
            order: FNV_OFFSET,
        };

        std::thread_local! {
            static STATE: RefCell<(Snapshot, Vec<Snapshot>)> = const { RefCell::new((EMPTY, Vec::new())) };
        }

        pub(crate) fn record(kind: usize) {
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                s.0.counts[kind] += 1;
                s.0.order = (s.0.order ^ kind as u64).wrapping_mul(FNV_PRIME);
            });
        }

        /// Closes the segment recorded so far (the prologue, or the previous attempt) and starts a new one.
        pub(crate) fn start_attempt() {
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                let done = s.0;
                s.1.push(done);
                s.0 = EMPTY;
            });
        }

        /// The closed segments and the open one, and resets the recorder.
        pub(crate) fn take() -> Vec<Snapshot> {
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                let open = s.0;
                let mut all = core::mem::take(&mut s.1);
                all.push(open);
                s.0 = EMPTY;
                all
            })
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    /// Algorithm 36 written exactly as the standard does, with `%`.
    fn decompose_spec(r: i64, gamma2: i64) -> (i64, i64) {
        let q = i64::from(Q);
        let rp = r.rem_euclid(q);
        let m = 2 * gamma2;
        let mut r0 = rp.rem_euclid(m);
        if r0 > m / 2 {
            r0 -= m;
        }
        if rp - r0 == q - 1 {
            (0, r0 - 1)
        } else {
            ((rp - r0) / m, r0)
        }
    }

    #[test]
    fn decompose_matches_the_definition_for_every_input() {
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            for a in 0..Q {
                let (a1, a0) = decompose(a, gamma2);
                let (s1, s0) = decompose_spec(i64::from(a), i64::from(gamma2));
                assert_eq!((i64::from(a1), i64::from(a0)), (s1, s0), "a={a}");
            }
        }
    }

    #[test]
    fn power2round_matches_the_definition_for_every_input() {
        for a in 0..Q {
            let (a1, a0) = power2round(a);
            // Algorithm 35: a0 = a mod+- 2^13 in (-2^12, 2^12], a1 = (a - a0) / 2^13.
            let mut r0 = a % (1 << 13);
            if r0 > 1 << 12 {
                r0 -= 1 << 13;
            }
            assert_eq!((a1, a0), ((a - r0) >> 13, r0), "a={a}");
        }
    }

    #[test]
    fn reductions_stay_in_range() {
        for a in (-(1i64 << 31) + (1 << 22) + 1..(1i64 << 31) - (1 << 22)).step_by(9973) {
            let a = a as i32;
            let r = reduce32(a);
            assert!((-6_283_009..=6_283_008).contains(&r), "a={a} r={r}");
            assert_eq!(
                i64::from(r).rem_euclid(i64::from(Q)),
                i64::from(a).rem_euclid(i64::from(Q))
            );
            let f = freeze(a);
            assert_eq!(i64::from(f), i64::from(a).rem_euclid(i64::from(Q)));
        }
        for a in [0, 1, Q - 1, (Q - 1) / 2, (Q - 1) / 2 + 1] {
            let c = center(a);
            assert!(c.abs() <= (Q - 1) / 2);
            assert_eq!(i64::from(c).rem_euclid(i64::from(Q)), i64::from(a));
        }
    }

    #[test]
    fn montgomery_reduce_divides_by_two_to_the_32() {
        let mut x = 0x1234_5678_9abc_def0u64;
        for _ in 0..100_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // a random value with |a| <= 2^31 * q.
            let a = (x as i64) % (i64::from(Q) << 31);
            let r = montgomery_reduce(a);
            assert!(r.abs() < Q);
            let lhs = i128::from(r) << 32;
            assert_eq!((lhs - i128::from(a)).rem_euclid(i128::from(Q)), 0);
        }
    }

    #[test]
    fn mod_five_by_multiplication_is_exact() {
        for z in 0..15 {
            assert_eq!(z - 5 * ((z * 13) >> 6), z % 5);
        }
    }

    #[test]
    fn zetas_follow_the_definition_and_appendix_b() {
        // 1753 is a primitive 512th root of unity: its 256th power is -1.
        assert_eq!(pow_q(ROOT, 256), (Q - 1) as u64);
        assert_eq!(pow_q(ROOT, 512), 1);
        // A few entries of the table of Appendix B (lines 3000 and following of the corpus text).
        assert_eq!(zeta_plain(0), 1);
        assert_eq!(zeta_plain(1), 4_808_194);
        assert_eq!(zeta_plain(2), 3_765_607);
        assert_eq!(zeta_plain(3), 3_761_513);
        assert_eq!(zeta_plain(128), 1753);
        assert_eq!(zeta_plain(255), 7_648_983);
        // The Montgomery form is the plain value times 2^32, centred.
        for (k, &z) in ZETAS.iter().enumerate() {
            let want = (zeta_plain(k) as i64 * (1i64 << 32)).rem_euclid(i64::from(Q));
            assert_eq!(i64::from(z).rem_euclid(i64::from(Q)), want);
            assert!(z.abs() <= (Q - 1) / 2);
        }
        assert_eq!(INV_NTT_FACTOR.rem_euclid(Q), 41_978);
    }

    /// The product in `Z_q[X] / (X^256 + 1)` by the schoolbook method.
    fn schoolbook(a: &Poly, b: &Poly) -> [i64; N] {
        let q = i64::from(Q);
        let mut out = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let prod = i64::from(a[i]) * i64::from(b[j]) % q;
                if i + j < N {
                    out[i + j] = (out[i + j] + prod).rem_euclid(q);
                } else {
                    out[i + j - N] = (out[i + j - N] - prod).rem_euclid(q);
                }
            }
        }
        out
    }

    #[test]
    fn ntt_multiplication_is_the_ring_product() {
        let mut x = 0xdead_beef_1234_5678u64;
        let mut rnd = |m: i32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % u64::from(m as u32)) as i32
        };
        for _ in 0..10 {
            let mut a = [0i32; N];
            let mut b = [0i32; N];
            for i in 0..N {
                a[i] = rnd(Q);
                b[i] = rnd(Q);
            }
            let want = schoolbook(&a, &b);
            let (mut ah, mut bh) = (a, b);
            ntt(&mut ah);
            ntt(&mut bh);
            let mut c = [0i32; N];
            pointwise(&ah, &bh, &mut c);
            inv_ntt(&mut c);
            for i in 0..N {
                assert_eq!(
                    i64::from(c[i]).rem_euclid(i64::from(Q)),
                    want[i],
                    "coefficient {i}"
                );
            }
        }
    }

    #[test]
    fn bit_packing_round_trips() {
        for bits in [3u32, 4, 6, 10, 13, 18, 20] {
            let mut v = [0u32; N];
            for (i, c) in v.iter_mut().enumerate() {
                *c = ((i as u32).wrapping_mul(2_654_435_761) >> 7) & ((1 << bits) - 1);
            }
            let mut buf = vec![0u8; N * bits as usize / 8];
            pack_bits(&v, bits, &mut buf);
            let mut back = [0u32; N];
            unpack_bits(&buf, bits, &mut back);
            assert_eq!(v, back, "bits={bits}");
        }
    }

    #[test]
    fn parameter_sizes_are_table_2() {
        let t = [
            (ParameterSet::MlDsa44, 1312, 2560, 2420),
            (ParameterSet::MlDsa65, 1952, 4032, 3309),
            (ParameterSet::MlDsa87, 2592, 4896, 4627),
        ];
        for (s, pk, sk, sig) in t {
            assert_eq!(s.public_key_len(), pk);
            assert_eq!(s.private_key_len(), sk);
            assert_eq!(s.signature_len(), sig);
        }
    }

    /// The segments of the signing loop: segment 0 is the prologue (key decode, NTTs of `s1`, `s2`, `t0`), each later one
    /// an attempt of the rejection loop.
    fn attempts_of(segs: &[trace::Snapshot]) -> &[trace::Snapshot] {
        &segs[1..]
    }

    /// A secret key with chosen shapes of `s1`, `s2` and `t0` (not a valid key: the signing core does not check one).
    fn shaped_parts(p: &Params, s: i32, t: i32, seed: u8) -> SecretParts {
        let mut key = Secret::new([0u8; 32]);
        key.fill(seed);
        let mut parts = SecretParts {
            rho: [seed ^ 0x5a; 32],
            key,
            tr: [seed ^ 0xa5; 64],
            s1: Vector::zero(p.l),
            s2: Vector::zero(p.k),
            t0: Vector::zero(p.k),
        };
        let shape = |i: usize, base: i32, alt: bool| {
            if alt {
                if i % 2 == 0 { base } else { -base }
            } else {
                base
            }
        };
        for poly in parts.s1.0.iter_mut().chain(&mut parts.s2.0) {
            for (i, c) in poly.iter_mut().enumerate() {
                *c = shape(i, s, s == 1);
            }
        }
        for poly in &mut parts.t0.0 {
            for (i, c) in poly.iter_mut().enumerate() {
                *c = shape(i, t, t == 1);
            }
        }
        parts
    }

    #[test]
    fn every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret() {
        for set in [
            ParameterSet::MlDsa44,
            ParameterSet::MlDsa65,
            ParameterSet::MlDsa87,
        ] {
            let p = set.params();
            let mut reference: Option<(trace::Snapshot, trace::Snapshot)> = None;
            let mut attempts_seen = 0usize;
            let mut signatures = 0usize;
            // Shapes of the secret vectors: all zero, all +eta, all -eta, alternating +-1 (the marker value 1 selects the
            // alternating shape in `shaped_parts`), and extreme t0 values (all zero, 2^12, -(2^12 - 1)).
            let shapes = [
                (0, 0),
                (p.eta, 4096),
                (-p.eta, -4095),
                (1, 1),
                (p.eta, 0),
                (0, 4096),
            ];
            for (si, (s, t)) in shapes.into_iter().enumerate() {
                let parts = shaped_parts(p, s, t, si as u8);
                for msg in 0..3u8 {
                    let mut mu = [0u8; 64];
                    mu.fill(msg.wrapping_mul(37));
                    mu[0] = si as u8;
                    trace::take();
                    // The result does not matter (these keys are not valid, so a bound could be reached only by chance).
                    let sig = sign_core(p, &parts, &mu, &[msg; 32], MAX_SIGN_ATTEMPTS).unwrap();
                    assert_eq!(sig.len(), p.sig_len());
                    let segs = trace::take();
                    signatures += 1;
                    let (prologue, rest) = (segs[0], attempts_of(&segs));
                    assert_ne!(rest.len(), 0);
                    attempts_seen += rest.len();
                    let want = reference.get_or_insert((prologue, rest[0]));
                    assert_eq!(
                        prologue, want.0,
                        "{set:?} shape {si} msg {msg}: the prologue differs"
                    );
                    for (n, a) in rest.iter().enumerate() {
                        assert_eq!(
                            *a, want.1,
                            "{set:?} shape {si} msg {msg} attempt {n}: the operations differ"
                        );
                    }
                }
            }
            assert!(
                attempts_seen > signatures,
                "{set:?}: no signature needed a second attempt"
            );
            // The first attempt does what the standard's three phases need: l + 2k... forward NTTs etc.
            let a = reference.unwrap().1;
            assert_eq!(
                a.counts[trace::NTT],
                (1 + p.l) as u64,
                "NTT(y) per component and NTT(c)"
            );
            assert_eq!(a.counts[trace::EXPAND_MASK], 1);
            // Every one of the four rejection checks is evaluated on every attempt: a norm step per coefficient (l * 256 for
            // z, k * 256 each for r0 and ct0) and the three comparisons of `attempt_rejected`.
            assert_eq!(
                a.counts[trace::NORM_CHECK],
                ((p.l + 2 * p.k) * N + 3) as u64
            );
        }
    }

    #[test]
    fn the_recorder_sees_data_dependent_work_when_there_is_some() {
        // Control 1: the rejection sampler of the secret vectors draws a number of half-octets that depends on the seed.
        let mut counts = std::collections::BTreeSet::new();
        let mut other = std::collections::BTreeSet::new();
        for b in 0..6u8 {
            trace::take();
            keygen_internal(&P44, &[b; 32]).unwrap();
            let seg = trace::take()[0];
            counts.insert(seg.counts[trace::HALF_BYTE]);
            // ... while everything else in key generation is the same for every seed.
            other.insert((
                seg.counts[trace::NTT],
                seg.counts[trace::INV_NTT],
                seg.counts[trace::POINTWISE_ACC],
                seg.counts[trace::POWER2ROUND],
            ));
        }
        assert!(
            counts.len() > 1,
            "the sampler's half-octet count never varied: {counts:?}"
        );
        assert_eq!(other.len(), 1, "{other:?}");
        // Control 2: verification of a signature whose z is out of range stops before the NTTs.
        let g = keygen_internal(&P44, &[3; 32]).unwrap();
        let mu = [7u8; 64];
        let sig = sign_core(
            &P44,
            &sk_decode(&P44, &g.sk),
            &mu,
            &[0; 32],
            MAX_SIGN_ATTEMPTS,
        )
        .unwrap();
        trace::take();
        verify_core(&P44, &g.pk, &mu, &sig).unwrap();
        let good = trace::take()[0];
        let mut bad = sig.clone();
        // z[0] coefficient 0: set all of its bits so that it is out of range.
        bad[P44.ctilde..P44.ctilde + 3].fill(0);
        assert!(verify_core(&P44, &g.pk, &mu, &bad).is_err());
        let after = trace::take()[0];
        assert_ne!(good, after);
    }

    #[test]
    fn the_hint_decoder_refuses_every_malformation_of_algorithm_21() {
        // k = 4, omega = 80: 80 position octets then 4 counts.
        let (k, omega) = (4usize, 80usize);
        let valid = |positions: &[&[u8]]| {
            let mut y = vec![0u8; omega + k];
            let mut at = 0;
            for (i, ps) in positions.iter().enumerate() {
                for &p in *ps {
                    y[at] = p;
                    at += 1;
                }
                y[omega + i] = at as u8;
            }
            y
        };
        let ok = valid(&[&[1, 5, 200], &[], &[0], &[255]]);
        let h = hint_bit_unpack(&ok, k, omega).unwrap();
        assert_eq!(
            (h.0[0][1], h.0[0][5], h.0[0][200], h.0[2][0], h.0[3][255]),
            (1, 1, 1, 1, 1)
        );
        assert_eq!(h.0.iter().flatten().filter(|&&c| c != 0).count(), 5);
        // The packer is its inverse.
        let mut again = vec![0u8; omega + k];
        hint_bit_pack(&h, omega, &mut again);
        assert_eq!(again, ok);
        // Positions in one polynomial must be strictly increasing: equal and decreasing are refused.
        assert!(hint_bit_unpack(&valid(&[&[5, 5], &[], &[], &[]]), k, omega).is_none());
        assert!(hint_bit_unpack(&valid(&[&[6, 5], &[], &[], &[]]), k, omega).is_none());
        // ... but a decrease across two polynomials is fine.
        assert!(hint_bit_unpack(&valid(&[&[9], &[3], &[], &[]]), k, omega).is_some());
        // A count that goes backwards, or past omega, is refused.
        let mut y = ok.clone();
        y[omega + 1] = 1; // below the running index 3
        assert!(hint_bit_unpack(&y, k, omega).is_none());
        let mut y = valid(&[&[], &[], &[], &[]]);
        y[omega] = (omega + 1) as u8;
        assert!(hint_bit_unpack(&y, k, omega).is_none());
        // A count above omega is refused even when the octets it makes the decoder read (past the position octets, into the
        // counts) happen to be strictly increasing: positions 0 to 79, then the count 81 itself.
        let mut y = vec![0u8; omega + k];
        for (i, b) in y[..omega].iter_mut().enumerate() {
            *b = i as u8;
        }
        y[omega] = (omega + 1) as u8;
        for c in &mut y[omega + 1..] {
            *c = (omega + 1) as u8;
        }
        assert!(hint_bit_unpack(&y, k, omega).is_none());
        // Exactly omega hints are fine; octets after the last used position must be zero.
        let all: Vec<u8> = (0..omega as u8).collect();
        assert!(hint_bit_unpack(&valid(&[&all, &[], &[], &[]]), k, omega).is_some());
        let mut y = ok.clone();
        y[omega - 1] = 1;
        assert!(hint_bit_unpack(&y, k, omega).is_none());
        let mut y = ok.clone();
        y[5] = 1; // a leftover octet after the five used ones
        assert!(hint_bit_unpack(&y, k, omega).is_none());
    }

    #[test]
    fn verify_core_checks_both_lengths_itself() {
        let g = keygen_internal(&P44, &[1; 32]).unwrap();
        let mu = [3u8; 64];
        let sig = sign_core(
            &P44,
            &sk_decode(&P44, &g.sk),
            &mu,
            &[0; 32],
            MAX_SIGN_ATTEMPTS,
        )
        .unwrap();
        verify_core(&P44, &g.pk, &mu, &sig).unwrap();
        assert_eq!(verify_core(&P44, &g.pk[1..], &mu, &sig), Err(BAD_PK_LEN));
        assert_eq!(verify_core(&P44, &g.pk, &mu, &sig[1..]), Err(BAD_SIG_LEN));
        let mut long = g.pk.clone();
        long.push(0);
        assert_eq!(verify_core(&P44, &long, &mu, &sig), Err(BAD_PK_LEN));
        // The parameter set's lengths are the other sets' too: a 65-length signature is no 44 signature.
        assert_eq!(
            verify_core(&P44, &g.pk, &mu, &vec![0u8; P65.sig_len()]),
            Err(BAD_SIG_LEN)
        );
    }

    #[test]
    fn wipe_zeroes_a_vector_and_a_vector_is_wiped_by_drop() {
        let mut p = [0x1234_5678i32; N];
        wipe_i32(&mut p);
        assert!(p.iter().all(|&c| c == 0));
        // `Vector::drop` is the one place the polynomial vectors are wiped: it must call `wipe_i32` on every polynomial.
        let src = include_str!("mldsa.rs");
        let at = src.find("impl Drop for Vector").unwrap();
        let body = &src[at..at + 200];
        assert!(body.contains("wipe_i32(p)"), "{body}");
    }

    #[test]
    fn an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7() {
        for set in [
            ParameterSet::MlDsa44,
            ParameterSet::MlDsa65,
            ParameterSet::MlDsa87,
        ] {
            let p = set.params();
            let (z_ok, r0_ok, ct0_ok) =
                (p.gamma1() - p.beta - 1, p.gamma2 - p.beta - 1, p.gamma2 - 1);
            let omega = p.omega as u32;
            assert!(
                !attempt_rejected(p, z_ok, r0_ok, ct0_ok, omega),
                "{set:?}: the largest accepted values"
            );
            assert!(!attempt_rejected(p, 0, 0, 0, 0));
            // Each check alone, at its bound.
            assert!(
                attempt_rejected(p, z_ok + 1, r0_ok, ct0_ok, omega),
                "{set:?}: ||z|| = gamma1 - beta"
            );
            assert!(
                attempt_rejected(p, z_ok, r0_ok + 1, ct0_ok, omega),
                "{set:?}: ||r0|| = gamma2 - beta"
            );
            assert!(
                attempt_rejected(p, z_ok, r0_ok, ct0_ok + 1, omega),
                "{set:?}: ||ct0|| = gamma2"
            );
            assert!(
                attempt_rejected(p, z_ok, r0_ok, ct0_ok, omega + 1),
                "{set:?}: omega + 1 hints"
            );
            // Far outside, too.
            assert!(attempt_rejected(p, p.gamma1(), 0, 0, 0));
            assert!(attempt_rejected(p, 0, p.gamma2, 0, 0));
            assert!(attempt_rejected(p, 0, 0, p.gamma2 + 5, 0));
        }
        // The running norm is the maximum of absolute values.
        let mut m = 0;
        for a in [3i32, -7, 5, 0, -7, 2, 100, -99] {
            let want = a.abs().max(m);
            m = norm_max(m, a);
            assert_eq!(m, want);
        }
    }

    #[test]
    fn make_hint_and_use_hint_agree() {
        // UseHint(MakeHint(-z, r + z... )): for r and a small z, UseHint(h, r) = HighBits(r + z).
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            for _ in 0..20_000 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let r = (x % Q as u64) as i32;
                let z = ((x >> 32) % (2 * gamma2 as u64 - 2)) as i32 - gamma2 + 1;
                let h = make_hint(z, r, gamma2);
                let want = decompose(freeze(r + z), gamma2).0;
                assert_eq!(use_hint(h == 1, r, gamma2), want);
            }
        }
    }

    #[test]
    fn two_failed_checks_do_not_cancel() {
        for p in [&P44, &P65, &P87] {
            assert!(attempt_rejected(p, 0, p.gamma2, p.gamma2, 0));
            assert!(attempt_rejected(p, 0, 0, p.gamma2, p.omega as u32 + 1));
        }
    }

    /// The formatted message `M'` (a copy of the message) and, on every attempt, rejected ones included, the
    /// commitment hash `c~` and the challenge are wiped.
    #[test]
    fn signing_wipes_the_message_copy_and_each_attempts_challenge() {
        use crate::ct::observe;
        let key = MlDsaKey::from_seed(ParameterSet::MlDsa44, &[5; 32]);
        let msg = [6u8; 64];
        // `M' = 0 || 0 || M`; each attempt wipes `w1Encode(w1)` (768 octets) and `c~` (32).
        let (m_prime, per_attempt) = (2 + msg.len(), 768 + 32);
        let (drops, octets) = (observe::nonzero_drops(), observe::vec_octets());
        key.sign_deterministic(&msg, b"").unwrap();
        let drops = observe::nonzero_drops() - drops;
        let octets = observe::vec_octets() - octets;
        assert_eq!((octets - m_prime) % per_attempt, 0, "{octets}");
        let attempts = (octets - m_prime) / per_attempt;
        assert!(attempts > 1, "the case must include a rejected attempt");
        assert_eq!(drops, DROPS_PER_SIGNATURE + DROPS_PER_ATTEMPT * attempts);
    }
    /// `K` from the private key, `mu`, `rho''` and `M'`.
    const DROPS_PER_SIGNATURE: usize = 4;
    /// The `ExpandMask` output, `w1Encode(w1)`, `c~`, the challenge and the packing buffer of each of the `k = 4`
    /// polynomials of `w1`.
    const DROPS_PER_ATTEMPT: usize = 4 + 4;

    /// The seed is the whole private key; it is behind a pointer, so moving an `MlDsaKey` leaves no copy of it.
    #[test]
    fn moving_a_key_does_not_copy_its_seed() {
        let key = MlDsaKey::from_seed(ParameterSet::MlDsa44, &[5; 32]);
        assert!(core::mem::size_of_val(&key.seed) <= core::mem::size_of::<usize>());
        assert_eq!(key.seed(), Some(&[5; 32]));
    }
}

//! ML-KEM (FIPS 203, August 2024, final): the module-lattice key-encapsulation mechanism, all three parameter sets
//! (ML-KEM-512, ML-KEM-768, ML-KEM-1024), first-party.
//!
//! This is the standardised algorithm, not the round-3 CRYSTALS-Kyber submission: FIPS 203 changed the hashing and the
//! domain separation (Appendix C of the standard), and the two do not interoperate. No draft Kyber variant is built.
//!
//! # Interface
//!
//! The TLS key schedule uses the three functions [`generate`], [`encapsulate`] and [`decapsulate`]; the caller supplies
//! the randomness through [`crate::random::Random`] (this crate has no random source). The deterministic forms
//! [`generate_from_seed`] (`ML-KEM.KeyGen_internal(d, z)`) and [`encapsulate_with_message`]
//! (`ML-KEM.Encaps_internal(ek, m)`) exist for the known-answer tests and for re-expanding a stored seed (FIPS 203
//! section 3.3); the standard says they should not be offered to applications for anything else.
//!
//! Every input is checked as section 7.2 and 7.3 require, and every failure is a typed [`MlKemError`] and no key:
//! an encapsulation key of the wrong length or with a coefficient not below `q` is refused
//! ([`EncapsulationKey::from_bytes`]); a decapsulation key of the wrong length or whose embedded `H(ek)` does not match
//! its embedded `ek` is refused ([`DecapsulationKey::from_bytes`]); a ciphertext of the wrong length is refused
//! ([`decapsulate`]). Nothing panics on any input length.
//!
//! # Decapsulation and implicit rejection
//!
//! A ciphertext of the right length that was not produced for this key does not fail: `decapsulate` returns the
//! pseudorandom value `J(z || c)` (Algorithm 18, "implicit rejection"), so the caller cannot learn from an error
//! whether a ciphertext was well formed. The comparison of the re-encrypted ciphertext and the selection between
//! `K'` and `J(z || c)` are constant time (`ct::eq`, `ct::select_bytes`).
//!
//! # Constant time (decision D6)
//!
//! No branch or index depends on the decapsulation key, the message `m`, the shared secret, the seeds `d` and `z` or a
//! noise polynomial. Reduction modulo `q = 3329` is a multiply and shift (no `%`, no `/` on a runtime value:
//! `div_q` with the range proof beside it), `Compress` and `Decompress` use the same exact division, the
//! butterflies use mask-based modular addition and subtraction, the centred binomial sampler and the byte encoders index
//! by public positions only. `SampleNTT` rejects on the output of SHAKE128 over the public seed `rho` and the two public
//! indices, so its data-dependent loop length is public (FIPS 203 Appendix B). This is a source statement checked by the
//! operation trace test of `decapsulate`, which sees the same sequence of operations for valid and corrupted
//! ciphertexts, and by the timing measurement in `tests/constant_time.rs`; it is not a disassembly review.
//!
//! # Secrets
//!
//! [`DecapsulationKey`] and [`SharedSecret`] have a redacting `Debug` and are overwritten when dropped, as are the
//! secret intermediates the code names (the vectors `s`, `y`, `e`, `e1`, the polynomial `e2`, the message, `K`, `r`,
//! the partial sums and the re-encrypted ciphertext). The overwrite is best effort, as everywhere in this crate
//! (`crate::ct`): values moved, held in registers or spilled by the compiler are not reached
//! (`docs/notes/secret-flow.md`).
//!
//! <!-- example: mlkem acvp keygen 768 -->
//! # Example
//!
//! Key generation, encapsulation and decapsulation of ML-KEM-768. The randomness is the caller's: the `Counter` below is a
//! demonstration source and **not** secure; use the operating system's generator. The first part is a known-answer check:
//! the seed `(d, z)` of NIST ACVP `ML-KEM-keyGen-FIPS203` test case 26 (ML-KEM-768) expands to the keys that ACVP
//! publishes, shown here by the SHA3-256 of each (the keys are 1184 and 2400 octets).
//!
//! ```
//! use cryptokit::mlkem::{ParameterSet, decapsulate, encapsulate, generate, generate_from_seed};
//! use cryptokit::random::{Random, RandomError};
//! use cryptokit::sha3::sha3_256;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! // ACVP, ML-KEM-768, tcId 26: the published seed and the SHA3-256 of the published keys.
//! let d: [u8; 32] = hex("662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB").try_into().unwrap();
//! let z: [u8; 32] = hex("C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05").try_into().unwrap();
//! let (ek, dk) = generate_from_seed(ParameterSet::MlKem768, &d, &z);
//! assert_eq!(sha3_256(ek.as_bytes()).to_vec(), hex("fc9cb40f71a8c3d42287012fa224bba234ce4ca619b72a9a5641e610ebb871e5"));
//! assert_eq!(sha3_256(dk.as_bytes()).to_vec(), hex("9a9ad7b1d349aebd64272a4a9a7deca30d83b4be65ce0468f87295025bfb4def"));
//!
//! // The real flow: a source of randomness supplied by the caller.
//! struct Counter(u8);
//!
//! impl Random for Counter {
//!     fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
//!         for b in out.iter_mut() {
//!             self.0 = self.0.wrapping_mul(37).wrapping_add(11);
//!             *b = self.0; // a demonstration only: NOT a random source
//!         }
//!         Ok(())
//!     }
//! }
//!
//! let mut rng = Counter(1);
//! let (ek, dk) = generate(ParameterSet::MlKem768, &mut rng).unwrap();
//! let (ciphertext, sent) = encapsulate(&ek, &mut rng).unwrap();
//! let received = decapsulate(&dk, &ciphertext).unwrap();
//! assert_eq!(sent.as_bytes(), received.as_bytes());
//!
//! // A ciphertext that was not made for this key does not fail: it decapsulates to an unrelated secret (implicit
//! // rejection), so the caller cannot learn from an error whether it was well formed.
//! let mut tampered = ciphertext.clone();
//! tampered[0] ^= 1;
//! let other = decapsulate(&dk, &tampered).unwrap();
//! assert_ne!(sent.as_bytes(), other.as_bytes());
//! ```

#![allow(clippy::cast_possible_truncation)] // every narrowing cast is on a value whose range is argued beside it
#![allow(clippy::many_single_char_names)] // FIPS 203's own names: A, s, e, y, t, u, v, m, r, c, d, z, p

use crate::ct::{self, Secret, Wipe};
use crate::random::Random;
use crate::sha3::{Shake128, Shake256, sha3_256};
use alloc::vec::Vec;
use core::fmt;

/// The ring modulus `q = 3329 = 2^8 * 13 + 1` (FIPS 203 section 2.4).
const Q: u32 = 3329;
/// The number of coefficients of a polynomial.
const N: usize = 256;
/// The length of a shared secret key in octets.
pub const SHARED_SECRET_LEN: usize = 32;
/// The length of the seed `d || z` of `ML-KEM.KeyGen_internal` in octets.
pub const SEED_LEN: usize = 64;

/// A polynomial of `R_q` or `T_q`: 256 coefficients, each below `q`.
type Poly = [u32; N];

// ---- the parameter sets ----------------------------------------------------------------------------------------

/// The three approved parameter sets (FIPS 203 Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// ML-KEM-512: `k = 2`, `eta1 = 3`, `eta2 = 2`, `d_u = 10`, `d_v = 4`.
    MlKem512,
    /// ML-KEM-768: `k = 3`, `eta1 = 2`, `eta2 = 2`, `d_u = 10`, `d_v = 4`.
    MlKem768,
    /// ML-KEM-1024: `k = 4`, `eta1 = 2`, `eta2 = 2`, `d_u = 11`, `d_v = 5`.
    MlKem1024,
}

impl ParameterSet {
    /// The name's number: 512, 768 or 1024.
    #[must_use]
    pub const fn number(self) -> u16 {
        match self {
            Self::MlKem512 => 512,
            Self::MlKem768 => 768,
            Self::MlKem1024 => 1024,
        }
    }

    /// Whether `policy` lets this parameter set be used: [`crate::policy::Alg::MlKem`] allowed and the set at least
    /// `mlkem_min_param`. Call it before [`generate`] or a key import; the functions themselves refuse nothing.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error::Policy`].
    pub const fn check_under_policy(
        self,
        policy: &crate::policy::Policy,
    ) -> crate::error::Result<()> {
        policy.check_mlkem(self.number())
    }

    /// The module dimension `k`.
    #[must_use]
    pub const fn k(self) -> usize {
        match self {
            Self::MlKem512 => 2,
            Self::MlKem768 => 3,
            Self::MlKem1024 => 4,
        }
    }

    const fn eta1(self) -> usize {
        match self {
            Self::MlKem512 => 3,
            _ => 2,
        }
    }

    #[allow(clippy::unused_self)] // eta2 is 2 in every set; the method keeps the call sites uniform
    const fn eta2(self) -> usize {
        2
    }

    const fn du(self) -> u32 {
        match self {
            Self::MlKem1024 => 11,
            _ => 10,
        }
    }

    const fn dv(self) -> u32 {
        match self {
            Self::MlKem1024 => 5,
            _ => 4,
        }
    }

    /// The length of an encapsulation key, `384k + 32` (Table 3: 800, 1184, 1568).
    #[must_use]
    pub const fn encapsulation_key_len(self) -> usize {
        384 * self.k() + 32
    }

    /// The length of a decapsulation key, `768k + 96` (Table 3: 1632, 2400, 3168).
    #[must_use]
    pub const fn decapsulation_key_len(self) -> usize {
        768 * self.k() + 96
    }

    /// The length of a ciphertext, `32(d_u k + d_v)` (Table 3: 768, 1088, 1568).
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        32 * (self.du() as usize * self.k() + self.dv() as usize)
    }

    /// The name of the parameter set as FIPS 203 writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }
}

// ---- errors ----------------------------------------------------------------------------------------------------

/// Why an ML-KEM operation refused its input (FIPS 203 sections 7.1 to 7.3). Carries no input octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemError {
    /// The FIPS mode refused (the `fips-mode` feature, after `fips::enable`).
    #[cfg(feature = "fips-mode")]
    Fips(&'static str),
    /// The encapsulation key is not `384k + 32` octets (type check, section 7.2).
    EncapsulationKeyLength,
    /// An encapsulation key coefficient is not below `q`: `ByteEncode12(ByteDecode12(t)) != t` (modulus check,
    /// section 7.2).
    EncapsulationKeyModulus,
    /// The decapsulation key is not `768k + 96` octets (type check, section 7.3).
    DecapsulationKeyLength,
    /// `H(dk[384k : 768k + 32])` is not the hash stored in the decapsulation key (hash check, section 7.3).
    DecapsulationKeyHash,
    /// The ciphertext is not `32(d_u k + d_v)` octets (type check, section 7.3).
    CiphertextLength,
    /// The caller's random source failed (Algorithms 19 and 20 return `⊥`).
    RandomSource,
}

impl MlKemError {
    /// The mode's refusal as an ML-KEM error.
    #[cfg(feature = "fips-mode")]
    fn from_fips(error: crate::error::Error) -> Self {
        match error {
            crate::error::Error::Fips(why) => Self::Fips(why),
            _ => Self::Fips("FIPS mode: refused"),
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::EncapsulationKeyLength => "ML-KEM encapsulation key has the wrong length",
            Self::EncapsulationKeyModulus => {
                "ML-KEM encapsulation key has a coefficient not below q"
            }
            Self::DecapsulationKeyLength => "ML-KEM decapsulation key has the wrong length",
            Self::DecapsulationKeyHash => {
                "ML-KEM decapsulation key hash does not match its encapsulation key"
            }
            Self::CiphertextLength => "ML-KEM ciphertext has the wrong length",
            Self::RandomSource => "random source failed",
            #[cfg(feature = "fips-mode")]
            Self::Fips(why) => why,
        }
    }
}

impl fmt::Display for MlKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl From<MlKemError> for crate::error::Error {
    fn from(e: MlKemError) -> Self {
        #[cfg(feature = "fips-mode")]
        if let MlKemError::Fips(why) = e {
            return Self::Fips(why);
        }
        Self::Invalid(e.message())
    }
}

// ---- constants computed from the definition --------------------------------------------------------------------

/// `b^e mod q`, at compile time.
const fn pow_mod(mut b: u32, mut e: u32) -> u32 {
    let mut r = 1u32;
    b %= Q;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q;
        }
        b = b * b % Q;
        e >>= 1;
    }
    r
}

/// `BitRev7(i)`: the 7-bit value `i` with its bits reversed (section 4.3).
const fn bitrev7(i: u32) -> u32 {
    let mut r = 0;
    let mut k = 0;
    while k < 7 {
        r |= ((i >> k) & 1) << (6 - k);
        k += 1;
    }
    r
}

/// `zeta^BitRev7(i) mod q` for `i` in `0..128`, with `zeta = 17`, a primitive 256th root of unity modulo `q`
/// (section 4.3; the table is Appendix A, which `tests/mlkem.rs` compares with this one entry by entry).
const ZETAS: [u32; 128] = {
    let mut t = [0u32; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow_mod(17, bitrev7(i as u32));
        i += 1;
    }
    t
};

/// `zeta^(2 BitRev7(i) + 1) mod q` for `i` in `0..128`, the moduli of the base case multiplications (Algorithm 11).
const GAMMAS: [u32; 128] = {
    let mut t = [0u32; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow_mod(17, 2 * bitrev7(i as u32) + 1);
        i += 1;
    }
    t
};

/// `ceil(2^40 / q)`, the multiplier of the exact division by `q`.
const DIV_M: u64 = (1u64 << 40).div_ceil(Q as u64);

// ---- constant-time modular arithmetic --------------------------------------------------------------------------

/// `floor(n / q)` for `n < 2^28`, without a division instruction.
///
/// Range proof. Let `M = ceil(2^40 / q) = (2^40 + e) / q` with `0 <= e < q` (`e = M q - 2^40`). Then
/// `n M / 2^40 = n / q + n e / (q 2^40)`, and the second term is below `n / 2^40 < 2^-12` for `n < 2^28`. The
/// fractional part of `n / q` is at most `1 - 1/q` and `1/q > 2^-12` (`q < 2^12`), so adding the second term never
/// reaches the next integer: `floor(n M / 2^40) = floor(n / q)`. `n M` is below `2^28 * 2^29` and fits a `u64`. The
/// boundary cases `n = k q - 1` and `n = k q` for every `k` are checked by `tests/mlkem.rs`.
#[inline]
fn div_q(n: u32) -> u32 {
    ((u64::from(n) * DIV_M) >> 40) as u32
}

/// `x mod q` for `x < 2^28` (every product of two coefficients, `< q^2 < 2^24`, and every sum of two such products).
#[inline]
fn reduce(x: u32) -> u32 {
    x - div_q(x) * Q
}

/// `x - q` when `x >= q` and `x` otherwise, for `x < 2q`, without a branch.
#[inline]
fn csubq(x: u32) -> u32 {
    let t = x.wrapping_sub(Q);
    // `t` wrapped (bit 31 set) exactly when `x < q`; the mask then adds `q` back.
    let mask = core::hint::black_box(0u32.wrapping_sub(t >> 31));
    t.wrapping_add(Q & mask)
}

/// `(a + b) mod q` for `a, b < q`.
#[inline]
fn add(a: u32, b: u32) -> u32 {
    csubq(a + b)
}

/// `(a - b) mod q` for `a, b < q`.
#[inline]
fn sub(a: u32, b: u32) -> u32 {
    csubq(a + Q - b)
}

/// `(a * b) mod q` for `a, b < q`.
#[inline]
fn mul(a: u32, b: u32) -> u32 {
    reduce(a * b)
}

/// `Compress_d(x) = round(2^d x / q) mod 2^d` for `x < q` and `1 <= d <= 11` (equation 4.7).
///
/// `round(2^d x / q) = floor((2^d x + (q - 1)/2) / q)`: the two differ only if `2^d x / q` had a fractional part of
/// exactly one half, which is impossible for odd `q` (the fractional part is a multiple of `1/q`; the first form adds
/// `1664/q`, the second `1/2`, and both cross an integer exactly when the remainder is at least 1665). The numerator is
/// below `2^11 * 3329 + 1664 < 2^23`, inside the range of [`div_q`].
#[inline]
fn compress(d: u32, x: u32) -> u32 {
    div_q((x << d) + (Q - 1) / 2) & ((1 << d) - 1)
}

/// `Decompress_d(y) = round(q y / 2^d)` for `y < 2^d` (equation 4.8): `floor((q y + 2^(d-1)) / 2^d)`.
#[inline]
fn decompress(d: u32, y: u32) -> u32 {
    (Q * y + (1 << (d - 1))) >> d
}

// ---- wiping ----------------------------------------------------------------------------------------------------

impl<const K: usize> Wipe for [Poly; K] {
    fn wipe(&mut self) {
        for p in self.iter_mut() {
            ct::zeroize_u32(p);
        }
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.iter().all(|p| p.iter().all(|&b| b == 0))
    }
}

// ---- the operation trace (test builds only) --------------------------------------------------------------------

/// The kinds of operation the trace of the tests records.
mod op {
    pub(super) const NTT: u8 = 1;
    pub(super) const INTT: u8 = 2;
    pub(super) const MULTIPLY: u8 = 3;
    pub(super) const COMPRESS: u8 = 4;
    pub(super) const DECOMPRESS: u8 = 5;
    pub(super) const CBD: u8 = 6;
    pub(super) const SAMPLE_NTT: u8 = 7;
    pub(super) const ENCODE: u8 = 8;
    pub(super) const DECODE: u8 = 9;
    pub(super) const HASH_G: u8 = 10;
    pub(super) const HASH_H: u8 = 11;
    pub(super) const HASH_J: u8 = 12;
    pub(super) const PRF: u8 = 13;
    pub(super) const COMPARE: u8 = 14;
    pub(super) const SELECT: u8 = 15;
    pub(super) const DECRYPT: u8 = 16;
    pub(super) const ENCRYPT: u8 = 17;
}

#[cfg(test)]
pub(crate) mod trace {
    extern crate std;
    use core::cell::Cell;

    std::thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
        static HASH: Cell<u64> = const { Cell::new(0xcbf2_9ce4_8422_2325) };
    }

    /// Records one operation of kind `op` (FNV-1a over the kinds, in order).
    pub(crate) fn event(op: u8) {
        COUNT.with(|c| c.set(c.get() + 1));
        HASH.with(|h| h.set((h.get() ^ u64::from(op)).wrapping_mul(0x0100_0000_01b3)));
    }

    /// Runs `f` and returns the `(count, hash)` of the operations it recorded on this thread.
    pub(crate) fn of<R>(f: impl FnOnce() -> R) -> ((u64, u64), R) {
        let (c0, h0) = (COUNT.with(Cell::get), HASH.with(Cell::get));
        COUNT.with(|c| c.set(0));
        HASH.with(|h| h.set(0xcbf2_9ce4_8422_2325));
        let r = f();
        let out = (COUNT.with(Cell::get), HASH.with(Cell::get));
        COUNT.with(|c| c.set(c0));
        HASH.with(|h| h.set(h0));
        (out, r)
    }
}

#[inline]
fn ev(kind: u8) {
    #[cfg(test)]
    trace::event(kind);
    #[cfg(not(test))]
    let _ = kind;
}

// ---- the number-theoretic transform (section 4.3) --------------------------------------------------------------

/// Algorithm 9: the NTT, in place.
fn ntt(f: &mut Poly) {
    ev(op::NTT);
    let mut k = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            for j in start..start + len {
                let t = mul(zeta, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// Algorithm 10: the inverse NTT, in place, including the final multiplication by `128^-1 = 3303`.
fn inverse_ntt(f: &mut Poly) {
    ev(op::INTT);
    let mut k = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[k];
            k -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(zeta, sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = mul(*c, 3303);
    }
}

// The polynomial operations below write into a caller-owned polynomial and return none: a returned array would
// leave a copy of a secret on the stack that nothing wipes.

/// Algorithms 11 and 12: adds the product of two NTT representations, `a x b` in `T_q`, to `acc`.
fn multiply_accumulate(acc: &mut Poly, a: &Poly, b: &Poly) {
    ev(op::MULTIPLY);
    for i in 0..128 {
        let (a0, a1, b0, b1) = (a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]);
        // `a1 b1 gamma`: reduce the first product so the sum below stays under 2^25, inside `reduce`'s range.
        acc[2 * i] = add(acc[2 * i], reduce(a0 * b0 + mul(a1, b1) * GAMMAS[i]));
        acc[2 * i + 1] = add(acc[2 * i + 1], reduce(a0 * b1 + a1 * b0));
    }
}

fn add_assign(acc: &mut Poly, b: &Poly) {
    for i in 0..N {
        acc[i] = add(acc[i], b[i]);
    }
}

// ---- encoding and sampling (sections 4.2.1 and 4.2.2) ---------------------------------------------------------

/// Algorithm 5, `ByteEncode_d`: writes `32 d` octets. Every coefficient must be below `2^d` (below `q` for `d = 12`).
fn byte_encode(f: &Poly, d: u32, out: &mut [u8]) {
    ev(op::ENCODE);
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut pos = 0;
    for &c in f {
        acc |= c << bits;
        bits += d;
        while bits >= 8 {
            out[pos] = acc as u8;
            acc >>= 8;
            bits -= 8;
            pos += 1;
        }
    }
}

/// Algorithm 6, `ByteDecode_d`: reads `32 d` octets; for `d = 12` every 12-bit value is reduced modulo `q`.
fn byte_decode(input: &[u8], d: u32, f: &mut Poly) {
    ev(op::DECODE);
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut idx = 0;
    for &b in input.iter().take(32 * d as usize) {
        acc |= u32::from(b) << bits;
        bits += 8;
        while bits >= d {
            if idx < N {
                f[idx] = acc & ((1 << d) - 1);
            }
            acc >>= d;
            bits -= d;
            idx += 1;
        }
    }
    if d == 12 {
        // A 12-bit value is below 4096, inside the range of `reduce`.
        for c in f {
            *c = reduce(*c);
        }
    }
}

/// Algorithm 7, `SampleNTT`: rejection sampling from SHAKE128 over the public `rho || j || i`. The loop length depends on
/// that public stream only.
fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    ev(op::SAMPLE_NTT);
    let mut xof = {
        let mut h = Shake128::new();
        h.absorb(rho);
        h.absorb(&[j, i]);
        h.finalize_xof()
    };
    let mut a = [0u32; N];
    let mut count = 0;
    // 168 octets, the SHAKE128 rate, hold 56 whole triples.
    let mut buf = [0u8; 168];
    while count < N {
        xof.squeeze(&mut buf);
        for c in buf.chunks_exact(3) {
            let d1 = u32::from(c[0]) + 256 * (u32::from(c[1]) % 16);
            let d2 = u32::from(c[1]) / 16 + 16 * u32::from(c[2]);
            if d1 < Q && count < N {
                a[count] = d1;
                count += 1;
            }
            if d2 < Q && count < N {
                a[count] = d2;
                count += 1;
            }
        }
    }
    a
}

/// Algorithm 8, `SamplePolyCBD_eta`, over `64 eta` octets (`eta` is 2 or 3). The index is public; the value is not.
fn sample_poly_cbd(eta: usize, bytes: &[u8], f: &mut Poly) {
    ev(op::CBD);
    let bit = |pos: usize| u32::from((bytes[pos >> 3] >> (pos & 7)) & 1);
    for (i, c) in f.iter_mut().enumerate() {
        let mut x = 0;
        let mut y = 0;
        for j in 0..eta {
            x += bit(2 * i * eta + j);
            y += bit(2 * i * eta + eta + j);
        }
        // `x - y mod q` with `0 <= x, y <= 3`: `x + q - y` is below `2q`.
        *c = csubq(x + Q - y);
    }
}

/// `PRF_eta(s, b) = SHAKE256(s || b, 8 * 64 * eta)` (equation 4.3), into the first `64 eta` octets.
fn prf(eta: usize, s: &[u8; 32], b: u8) -> Secret<[u8; 192]> {
    ev(op::PRF);
    let mut out = Secret::new([0u8; 192]);
    let mut h = Shake256::new();
    h.absorb(s);
    h.absorb(&[b]);
    h.finalize_into(&mut out[..64 * eta]);
    out
}

/// `Â[i][j] = SampleNTT(rho || j || i)` (Algorithm 13 line 5, Algorithm 14 line 6): the public matrix.
fn sample_matrix<const K: usize>(rho: &[u8; 32]) -> [[Poly; K]; K] {
    let mut a = [[[0u32; N]; K]; K];
    for (i, row) in a.iter_mut().enumerate() {
        for (j, e) in row.iter_mut().enumerate() {
            *e = sample_ntt(rho, j as u8, i as u8);
        }
    }
    a
}

fn hash_g(parts: &[&[u8]]) -> Secret<[u8; 64]> {
    ev(op::HASH_G);
    let mut h = crate::sha3::Sha3_512::new();
    for p in parts {
        h.update(p);
    }
    Secret::new(h.finalize_reset())
}

fn hash_h(data: &[u8]) -> [u8; 32] {
    ev(op::HASH_H);
    sha3_256(data)
}

// ---- K-PKE (section 5) -----------------------------------------------------------------------------------------

/// Algorithm 13, `K-PKE.KeyGen(d)`: returns `(ek_PKE, dk_PKE)`.
fn k_pke_keygen<const K: usize>(p: ParameterSet, d: &[u8; 32]) -> (Vec<u8>, Secret<Vec<u8>>) {
    // `(rho, sigma) <- G(d || k)`.
    let g = hash_g(&[d, &[K as u8]]);
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    let mut sigma = Secret::new([0u8; 32]);
    sigma.copy_from_slice(&g[32..]);

    let a = sample_matrix::<K>(&rho);
    let mut n = 0u8;
    let mut s = Secret::new([[0u32; N]; K]);
    for si in s.iter_mut() {
        sample_poly_cbd(p.eta1(), &prf(p.eta1(), &sigma, n)[..64 * p.eta1()], si);
        n += 1;
    }
    let mut e = Secret::new([[0u32; N]; K]);
    for ei in e.iter_mut() {
        sample_poly_cbd(p.eta1(), &prf(p.eta1(), &sigma, n)[..64 * p.eta1()], ei);
        n += 1;
    }
    for si in s.iter_mut() {
        ntt(si);
    }
    for ei in e.iter_mut() {
        ntt(ei);
    }
    // `t = A s + e` in the NTT domain.
    let mut ek = alloc::vec![0u8; 384 * K + 32];
    for i in 0..K {
        // `t` is public once `e` is added; the partial sums before that are not.
        let mut t = Secret::new([0u32; N]);
        for j in 0..K {
            multiply_accumulate(&mut t, &a[i][j], &s[j]);
        }
        add_assign(&mut t, &e[i]);
        byte_encode(&t, 12, &mut ek[384 * i..384 * (i + 1)]);
    }
    ek[384 * K..].copy_from_slice(&rho);
    let mut dk = Secret::new(alloc::vec![0u8; 384 * K]);
    for i in 0..K {
        byte_encode(&s[i], 12, &mut dk[384 * i..384 * (i + 1)]);
    }
    (ek, dk)
}

/// Algorithm 14, `K-PKE.Encrypt(ek_PKE, m, r)`. `ek` is `384k + 32` octets (the callers checked).
fn k_pke_encrypt<const K: usize>(
    p: ParameterSet,
    ek: &[u8],
    m: &[u8; 32],
    r: &[u8; 32],
) -> Vec<u8> {
    ev(op::ENCRYPT);
    let mut t_hat = [[0u32; N]; K];
    for (i, t) in t_hat.iter_mut().enumerate() {
        byte_decode(&ek[384 * i..384 * (i + 1)], 12, t);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[384 * K..384 * K + 32]);
    let a = sample_matrix::<K>(&rho);

    let mut n = 0u8;
    let mut y = Secret::new([[0u32; N]; K]);
    for yi in y.iter_mut() {
        sample_poly_cbd(p.eta1(), &prf(p.eta1(), r, n)[..64 * p.eta1()], yi);
        n += 1;
    }
    let mut e1 = Secret::new([[0u32; N]; K]);
    for ei in e1.iter_mut() {
        sample_poly_cbd(p.eta2(), &prf(p.eta2(), r, n)[..64 * p.eta2()], ei);
        n += 1;
    }
    let mut e2 = Secret::new([0u32; N]);
    sample_poly_cbd(p.eta2(), &prf(p.eta2(), r, n)[..64 * p.eta2()], &mut e2);

    for yi in y.iter_mut() {
        ntt(yi);
    }
    // `u = NTT^-1(A^T y) + e1`; `A^T[i][j] = A[j][i]`.
    let mut u = Secret::new([[0u32; N]; K]);
    for i in 0..K {
        for j in 0..K {
            multiply_accumulate(&mut u[i], &a[j][i], &y[j]);
        }
        inverse_ntt(&mut u[i]);
        add_assign(&mut u[i], &e1[i]);
    }
    // `mu = Decompress_1(ByteDecode_1(m))`.
    let mut mu = Secret::new([0u32; N]);
    byte_decode(m, 1, &mut mu);
    ev(op::DECOMPRESS);
    for c in mu.iter_mut() {
        *c = decompress(1, *c);
    }
    // `v = NTT^-1(t^T y) + e2 + mu`.
    let mut v = Secret::new([0u32; N]);
    for j in 0..K {
        multiply_accumulate(&mut v, &t_hat[j], &y[j]);
    }
    inverse_ntt(&mut v);
    add_assign(&mut v, &e2);
    add_assign(&mut v, &mu);

    let (du, dv) = (p.du(), p.dv());
    let mut c = alloc::vec![0u8; p.ciphertext_len()];
    let c1_len = 32 * du as usize;
    // The compressed coefficients are those of `c`, which for a rejected ciphertext is as secret as `u` and `v`.
    let mut z = Secret::new([0u32; N]);
    ev(op::COMPRESS);
    for i in 0..K {
        for (zc, uc) in z.iter_mut().zip(u[i].iter()) {
            *zc = compress(du, *uc);
        }
        byte_encode(&z, du, &mut c[c1_len * i..c1_len * (i + 1)]);
    }
    ev(op::COMPRESS);
    for (zc, vc) in z.iter_mut().zip(v.iter()) {
        *zc = compress(dv, *vc);
    }
    byte_encode(&z, dv, &mut c[c1_len * K..]);
    c
}

/// Algorithm 15, `K-PKE.Decrypt(dk_PKE, c)`: the 32-octet message. `c` is `32(d_u k + d_v)` octets.
fn k_pke_decrypt<const K: usize>(p: ParameterSet, dk_pke: &[u8], c: &[u8]) -> Secret<[u8; 32]> {
    ev(op::DECRYPT);
    let (du, dv) = (p.du(), p.dv());
    let c1_len = 32 * du as usize;
    let mut u = [[0u32; N]; K];
    ev(op::DECOMPRESS);
    for (i, ui) in u.iter_mut().enumerate() {
        byte_decode(&c[c1_len * i..c1_len * (i + 1)], du, ui);
        for x in ui.iter_mut() {
            *x = decompress(du, *x);
        }
    }
    ev(op::DECOMPRESS);
    let mut v = [0u32; N];
    byte_decode(&c[c1_len * K..c1_len * K + 32 * dv as usize], dv, &mut v);
    for x in &mut v {
        *x = decompress(dv, *x);
    }
    let mut s = Secret::new([[0u32; N]; K]);
    for (i, si) in s.iter_mut().enumerate() {
        byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12, si);
    }
    for ui in &mut u {
        ntt(ui);
    }
    let mut acc = Secret::new([0u32; N]);
    for j in 0..K {
        multiply_accumulate(&mut acc, &s[j], &u[j]);
    }
    inverse_ntt(&mut acc);
    // `w = v - NTT^-1(s^T u)`.
    let mut w = Secret::new([0u32; N]);
    for i in 0..N {
        w[i] = sub(v[i], acc[i]);
    }
    ev(op::COMPRESS);
    for x in w.iter_mut() {
        *x = compress(1, *x);
    }
    let mut m = Secret::new([0u8; 32]);
    byte_encode(&w, 1, &mut *m);
    m
}

// ---- ML-KEM internal algorithms (section 6) --------------------------------------------------------------------

/// Algorithm 16, `ML-KEM.KeyGen_internal(d, z)`: `(ek, dk)` as octets.
fn keygen_internal<const K: usize>(
    p: ParameterSet,
    d: &[u8; 32],
    z: &[u8; 32],
) -> (Vec<u8>, Secret<Vec<u8>>) {
    let (ek, dk_pke) = k_pke_keygen::<K>(p, d);
    let h = hash_h(&ek);
    let mut dk = Secret::new(Vec::with_capacity(p.decapsulation_key_len()));
    dk.extend_from_slice(&dk_pke);
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&h);
    dk.extend_from_slice(z);
    (ek, dk)
}

/// Algorithm 17, `ML-KEM.Encaps_internal(ek, m)`: `(c, K)`.
fn encaps_internal<const K: usize>(
    p: ParameterSet,
    ek: &[u8],
    m: &[u8; 32],
) -> (Vec<u8>, Secret<[u8; 32]>) {
    let h = hash_h(ek);
    let g = hash_g(&[m, &h]);
    let mut key = Secret::new([0u8; 32]);
    key.copy_from_slice(&g[..32]);
    let mut r = Secret::new([0u8; 32]);
    r.copy_from_slice(&g[32..]);
    let c = k_pke_encrypt::<K>(p, ek, m, &r);
    (c, key)
}

/// Algorithm 18, `ML-KEM.Decaps_internal(dk, c)`, with the lengths of `dk` and `c` already checked.
fn decaps_internal<const K: usize>(p: ParameterSet, dk: &[u8], c: &[u8]) -> Secret<[u8; 32]> {
    let dk_pke = &dk[..384 * K];
    let ek_pke = &dk[384 * K..768 * K + 32];
    let h = &dk[768 * K + 32..768 * K + 64];
    let z = &dk[768 * K + 64..768 * K + 96];

    let m_prime = k_pke_decrypt::<K>(p, dk_pke, c);
    let g = hash_g(&[&*m_prime, h]);
    let mut k_prime = Secret::new([0u8; 32]);
    k_prime.copy_from_slice(&g[..32]);
    let mut r_prime = Secret::new([0u8; 32]);
    r_prime.copy_from_slice(&g[32..]);

    // `K-bar = J(z || c)`, always computed.
    ev(op::HASH_J);
    let mut k_bar = Secret::new([0u8; 32]);
    {
        let mut h = Shake256::new();
        h.absorb(z);
        h.absorb(c);
        h.finalize_into(&mut *k_bar);
    }
    // For a rejected ciphertext `c'` is the encryption of a secret-dependent message: wiped like the rest.
    let c_prime = Secret::new(k_pke_encrypt::<K>(p, ek_pke, &m_prime, &r_prime));
    ev(op::COMPARE);
    let same = ct::eq(c, &c_prime);
    // The implicit rejection flag is destroyed with this frame: it is never returned or branched on.
    ev(op::SELECT);
    let mut out = Secret::new([0u8; 32]);
    ct::select_bytes(same, &*k_prime, &*k_bar, &mut *out);
    out
}

macro_rules! by_params {
    ($p:expr, $f:ident, $($arg:expr),*) => {
        match $p {
            ParameterSet::MlKem512 => $f::<2>($p, $($arg),*),
            ParameterSet::MlKem768 => $f::<3>($p, $($arg),*),
            ParameterSet::MlKem1024 => $f::<4>($p, $($arg),*),
        }
    };
}

// ---- the public types ------------------------------------------------------------------------------------------

/// A checked ML-KEM encapsulation key: `384k + 32` octets, every coefficient below `q`. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsulationKey {
    params: ParameterSet,
    bytes: Vec<u8>,
}

impl EncapsulationKey {
    /// Parses and checks an encapsulation key (FIPS 203 section 7.2: the type check and the modulus check).
    ///
    /// # Errors
    ///
    /// [`MlKemError::EncapsulationKeyLength`] if `bytes` is not `384k + 32` octets,
    /// [`MlKemError::EncapsulationKeyModulus`] if `ByteEncode12(ByteDecode12(t)) != t`.
    pub fn from_bytes(params: ParameterSet, bytes: &[u8]) -> Result<Self, MlKemError> {
        if bytes.len() != params.encapsulation_key_len() {
            return Err(MlKemError::EncapsulationKeyLength);
        }
        // `ek` is public, so the comparison may be an ordinary one; `ct::eq` costs nothing and keeps one habit.
        let mut ok = true;
        let mut buf = [0u8; 384];
        for chunk in bytes[..384 * params.k()].chunks_exact(384) {
            let mut t = [0u32; N];
            byte_decode(chunk, 12, &mut t);
            byte_encode(&t, 12, &mut buf);
            ok &= ct::eq(&buf, chunk);
        }
        if !ok {
            return Err(MlKemError::EncapsulationKeyModulus);
        }
        Ok(Self {
            params,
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
    pub const fn params(&self) -> ParameterSet {
        self.params
    }
}

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EncapsulationKey({}, {} octets)",
            self.params.name(),
            self.bytes.len()
        )
    }
}

/// A checked ML-KEM decapsulation key (`768k + 96` octets: `dk_PKE || ek || H(ek) || z`). Secret: redacted from
/// `Debug`, overwritten on drop.
pub struct DecapsulationKey {
    params: ParameterSet,
    bytes: Secret<Vec<u8>>,
}

impl DecapsulationKey {
    /// Parses and checks a decapsulation key (FIPS 203 section 7.3: the type check and the hash check).
    ///
    /// # Errors
    ///
    /// [`MlKemError::DecapsulationKeyLength`] if `bytes` is not `768k + 96` octets,
    /// [`MlKemError::DecapsulationKeyHash`] if `H(dk[384k : 768k + 32])` differs from `dk[768k + 32 : 768k + 64]`.
    pub fn from_bytes(params: ParameterSet, bytes: &[u8]) -> Result<Self, MlKemError> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::SHA3).map_err(MlKemError::from_fips)?;
        let k = params.k();
        if bytes.len() != params.decapsulation_key_len() {
            return Err(MlKemError::DecapsulationKeyLength);
        }
        let test = hash_h(&bytes[384 * k..768 * k + 32]);
        if !ct::eq(&test, &bytes[768 * k + 32..768 * k + 64]) {
            return Err(MlKemError::DecapsulationKeyHash);
        }
        Ok(Self {
            params,
            bytes: Secret::new(bytes.to_vec()),
        })
    }

    /// The encoded key (secret).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The parameter set.
    #[must_use]
    pub const fn params(&self) -> ParameterSet {
        self.params
    }

    /// The encapsulation key embedded in this decapsulation key, `dk[384k : 768k + 32]`.
    #[must_use]
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        let k = self.params.k();
        EncapsulationKey {
            params: self.params,
            bytes: self.bytes[384 * k..768 * k + 32].to_vec(),
        }
    }
}

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DecapsulationKey({}, ..)", self.params.name())
    }
}

/// An ML-KEM shared secret key, 32 octets. Redacted from `Debug`, overwritten on drop.
pub struct SharedSecret(Secret<[u8; SHARED_SECRET_LEN]>);

impl SharedSecret {
    /// The secret octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ML-KEM SharedSecret(..)")
    }
}

// ---- the functions ---------------------------------------------------------------------------------------------

fn draw32(rng: &mut dyn Random) -> Result<Secret<[u8; 32]>, MlKemError> {
    let mut b = Secret::new([0u8; 32]);
    rng.fill(&mut *b).map_err(|_| MlKemError::RandomSource)?;
    Ok(b)
}

/// `ML-KEM.KeyGen()` (Algorithm 19): draws `d` and `z` from `rng` and returns the key pair.
///
/// # Errors
///
/// [`MlKemError::RandomSource`] if the source fails (the standard returns `⊥`; no key is produced).
pub fn generate(
    params: ParameterSet,
    rng: &mut dyn Random,
) -> Result<(EncapsulationKey, DecapsulationKey), MlKemError> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::MLKEM_KEYGEN).map_err(MlKemError::from_fips)?;
    let d = draw32(rng)?;
    let z = draw32(rng)?;
    let keys = generate_from_seed_unchecked(params, &d, &z);
    #[cfg(feature = "fips-mode")]
    check_new_keys(&keys.0, &keys.1, rng)?;
    Ok(keys)
}

/// The pair-wise consistency test of a new key pair (IG 10.3.A Additional Comment 1): what is encapsulated to `ek` is
/// what `dk` decapsulates.
#[cfg(feature = "fips-mode")]
pub(crate) fn pairwise_consistent(
    ek: &EncapsulationKey,
    dk: &DecapsulationKey,
    m: &[u8; 32],
) -> bool {
    let (c, sent) = encapsulate_with_message_unchecked(ek, m);
    decapsulate_unchecked(dk, &c).is_ok_and(|received| ct::eq(sent.as_bytes(), received.as_bytes()))
}

/// In the mode, tests a new key pair before it is handed out.
#[cfg(feature = "fips-mode")]
fn check_new_keys(
    ek: &EncapsulationKey,
    dk: &DecapsulationKey,
    rng: &mut dyn Random,
) -> Result<(), MlKemError> {
    if !crate::fips::is_enabled() {
        return Ok(());
    }
    let m = draw32(rng)?;
    crate::fips::pairwise(
        crate::selftest::Test::MlKemKeyGen,
        pairwise_consistent(ek, dk, &m),
    )
    .map_err(MlKemError::from_fips)
}

/// `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16): the key pair for a seed. Deterministic; the seed is as sensitive as
/// the decapsulation key (section 7.1). For the known-answer tests and for re-expanding a stored seed only.
#[must_use]
pub fn generate_from_seed(
    params: ParameterSet,
    d: &[u8; 32],
    z: &[u8; 32],
) -> (EncapsulationKey, DecapsulationKey) {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid(
        "FIPS mode: ML-KEM.KeyGen_internal is not for applications (FIPS 203 section 3.3)",
    );
    generate_from_seed_unchecked(params, d, z)
}

/// [`generate_from_seed`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
pub(crate) fn generate_from_seed_unchecked(
    params: ParameterSet,
    d: &[u8; 32],
    z: &[u8; 32],
) -> (EncapsulationKey, DecapsulationKey) {
    let (ek, dk) = by_params!(params, keygen_internal, d, z);
    (
        EncapsulationKey { params, bytes: ek },
        DecapsulationKey { params, bytes: dk },
    )
}

/// `ML-KEM.Encaps(ek)` (Algorithm 20): draws `m` from `rng` and returns `(ciphertext, shared secret)`. The key was
/// checked when it was built ([`EncapsulationKey::from_bytes`]).
///
/// # Errors
///
/// [`MlKemError::RandomSource`] if the source fails.
pub fn encapsulate(
    ek: &EncapsulationKey,
    rng: &mut dyn Random,
) -> Result<(Vec<u8>, SharedSecret), MlKemError> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::MLKEM_ENCAPS).map_err(MlKemError::from_fips)?;
    let m = draw32(rng)?;
    Ok(encapsulate_with_message_unchecked(ek, &m))
}

/// `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17): deterministic encapsulation of the message `m`. For the
/// known-answer tests only; a repeated or guessable `m` gives a repeated or guessable shared secret.
#[must_use]
pub fn encapsulate_with_message(ek: &EncapsulationKey, m: &[u8; 32]) -> (Vec<u8>, SharedSecret) {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid(
        "FIPS mode: ML-KEM.Encaps_internal is not for applications (FIPS 203 section 3.3)",
    );
    encapsulate_with_message_unchecked(ek, m)
}

/// [`encapsulate_with_message`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
pub(crate) fn encapsulate_with_message_unchecked(
    ek: &EncapsulationKey,
    m: &[u8; 32],
) -> (Vec<u8>, SharedSecret) {
    let (c, key) = by_params!(ek.params, encaps_internal, &ek.bytes, m);
    (c, SharedSecret(key))
}

/// `ML-KEM.Decaps(dk, c)` (Algorithm 21). A ciphertext of the right length that is not a valid encapsulation for `dk`
/// yields the implicit-rejection value `J(z || c)`, not an error.
///
/// # Errors
///
/// [`MlKemError::CiphertextLength`] if `ciphertext` is not `32(d_u k + d_v)` octets.
pub fn decapsulate(dk: &DecapsulationKey, ciphertext: &[u8]) -> Result<SharedSecret, MlKemError> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::MLKEM_DECAPS).map_err(MlKemError::from_fips)?;
    decapsulate_unchecked(dk, ciphertext)
}

/// [`decapsulate`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
pub(crate) fn decapsulate_unchecked(
    dk: &DecapsulationKey,
    ciphertext: &[u8],
) -> Result<SharedSecret, MlKemError> {
    if ciphertext.len() != dk.params.ciphertext_len() {
        return Err(MlKemError::CiphertextLength);
    }
    let key = by_params!(dk.params, decaps_internal, &dk.bytes, ciphertext);
    Ok(SharedSecret(key))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    // Unit tests of the arithmetic live here (they need the private functions); the known answers and the interface
    // are in `tests/mlkem.rs`.

    fn naive_negacyclic(a: &Poly, b: &Poly) -> Poly {
        let mut r = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let p = i64::from(a[i]) * i64::from(b[j]);
                if i + j < N {
                    r[i + j] += p;
                } else {
                    r[i + j - N] -= p;
                }
            }
        }
        let mut out = [0u32; N];
        for i in 0..N {
            out[i] = u32::try_from(r[i].rem_euclid(i64::from(Q))).unwrap();
        }
        out
    }

    fn pseudo(seed: u32) -> Poly {
        let mut x = seed;
        let mut f = [0u32; N];
        for c in &mut f {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *c = (x >> 8) % Q;
        }
        f
    }

    // The two tables of FIPS 203 Appendix A (pages 44 and 45), extracted from the standard's text by a script, not typed.
    const APPENDIX_A_ZETAS: [i32; 128] = [
        1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
        296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
        289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
        2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
        17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
        1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
        1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
        2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885,
        2154,
    ];
    const APPENDIX_A_GAMMAS: [i32; 128] = [
        17, -17, 2761, -2761, 583, -583, 2649, -2649, 1637, -1637, 723, -723, 2288, -2288, 1100,
        -1100, 1409, -1409, 2662, -2662, 3281, -3281, 233, -233, 756, -756, 2156, -2156, 3015,
        -3015, 3050, -3050, 1703, -1703, 1651, -1651, 2789, -2789, 1789, -1789, 1847, -1847, 952,
        -952, 1461, -1461, 2687, -2687, 939, -939, 2308, -2308, 2437, -2437, 2388, -2388, 733,
        -733, 2337, -2337, 268, -268, 641, -641, 1584, -1584, 2298, -2298, 2037, -2037, 3220,
        -3220, 375, -375, 2549, -2549, 2090, -2090, 1645, -1645, 1063, -1063, 319, -319, 2773,
        -2773, 757, -757, 2099, -2099, 561, -561, 2466, -2466, 2594, -2594, 2804, -2804, 1092,
        -1092, 403, -403, 1026, -1026, 1143, -1143, 2150, -2150, 2775, -2775, 886, -886, 1722,
        -1722, 1212, -1212, 1874, -1874, 1029, -1029, 2110, -2110, 2935, -2935, 885, -885, 2154,
        -2154,
    ];

    #[test]
    fn computed_tables_equal_appendix_a() {
        for i in 0..128 {
            assert_eq!(
                i64::from(ZETAS[i]),
                i64::from(APPENDIX_A_ZETAS[i]),
                "zeta {i}"
            );
            let g = i64::from(APPENDIX_A_GAMMAS[i]).rem_euclid(i64::from(Q));
            assert_eq!(i64::from(GAMMAS[i]), g, "gamma {i}");
        }
    }

    #[test]
    fn zeta_17_is_a_primitive_256th_root_of_unity() {
        assert_eq!(pow_mod(17, 256), 1);
        assert_eq!(pow_mod(17, 128), Q - 1);
        assert_eq!(ZETAS[0], 1);
        assert_eq!(ZETAS[1], 1729);
    }

    #[test]
    fn division_by_q_is_exact_at_every_boundary() {
        // The proof in `div_q` covers n < 2^28; the worst cases are the multiples of q and one below each.
        let mut k = 0u32;
        while k * Q < (1 << 28) {
            let n = k * Q;
            assert_eq!(div_q(n), k);
            if n > 0 {
                assert_eq!(div_q(n - 1), k - 1);
            }
            assert_eq!(div_q(n + Q - 1), k);
            k += 1;
        }
        for n in 0..200_000 {
            assert_eq!(div_q(n), n / Q);
            assert_eq!(reduce(n), n % Q);
        }
    }

    #[test]
    fn compress_and_decompress_match_the_rational_definition() {
        // round(2^d x / q) mod 2^d with the half rounded up, in integers: floor((2^(d+1) x + q) / (2q)).
        for d in [1u32, 4, 5, 10, 11] {
            for x in 0..Q {
                let want = ((u64::from(x) << (d + 1)) + u64::from(Q)) / (2 * u64::from(Q));
                let want = u32::try_from(want & ((1 << d) - 1)).unwrap();
                assert_eq!(compress(d, x), want, "d {d} x {x}");
            }
            for y in 0..(1u32 << d) {
                let want = ((u64::from(Q) * u64::from(y) * 2 + (1 << d)) / (1 << (d + 1))) as u32;
                assert_eq!(decompress(d, y), want, "d {d} y {y}");
                // Section 4.2.1: Compress(Decompress(y)) = y.
                assert_eq!(compress(d, decompress(d, y)), y, "round trip d {d} y {y}");
            }
        }
    }

    #[test]
    fn modular_add_and_sub_cover_the_whole_range() {
        for a in (0..Q).step_by(7) {
            for b in 0..Q {
                assert_eq!(add(a, b), (a + b) % Q);
                assert_eq!(sub(a, b), (a + Q - b) % Q);
            }
        }
    }

    #[test]
    fn ntt_round_trips_and_multiplies_like_the_negacyclic_product() {
        for seed in 1..4 {
            let a = pseudo(seed);
            let b = pseudo(seed + 100);
            let mut f = a;
            ntt(&mut f);
            assert_ne!(f, a);
            inverse_ntt(&mut f);
            assert_eq!(f, a, "NTT^-1(NTT(a)) = a");
            let (mut fa, mut fb) = (a, b);
            ntt(&mut fa);
            ntt(&mut fb);
            let mut h = multiply_ntts(&fa, &fb);
            inverse_ntt(&mut h);
            assert_eq!(h, naive_negacyclic(&a, &b), "equation 4.9");
        }
    }

    // By-value forms of the helpers that write into the caller's polynomial, for the tests below.
    fn multiply_ntts(a: &Poly, b: &Poly) -> Poly {
        let mut h = [0u32; N];
        multiply_accumulate(&mut h, a, b);
        h
    }

    fn byte_decode(input: &[u8], d: u32) -> Poly {
        let mut f = [0u32; N];
        super::byte_decode(input, d, &mut f);
        f
    }

    fn sample_poly_cbd(eta: usize, bytes: &[u8]) -> Poly {
        let mut f = [0u32; N];
        super::sample_poly_cbd(eta, bytes, &mut f);
        f
    }

    #[test]
    fn byte_encode_and_decode_round_trip_for_every_width() {
        for d in 1..=12u32 {
            let mut f = pseudo(d);
            let bound = if d == 12 { Q } else { 1 << d };
            for c in &mut f {
                *c %= bound;
            }
            let mut out = alloc::vec![0u8; 32 * d as usize];
            byte_encode(&f, d, &mut out);
            assert_eq!(byte_decode(&out, d), f, "d {d}");
        }
        // Section 4.2.1: the 11-bit-set pattern 4095 decodes to 4095 mod q.
        let ones = [0xffu8; 384];
        assert!(byte_decode(&ones, 12).iter().all(|&c| c == 4095 - Q));
    }

    #[test]
    fn centred_binomial_sampler_follows_algorithm_8() {
        // eta = 2: all zero bits give 0; all one bits give x - y = 0; bits 0,1 set (x = 2, y = 0) give 2; bits 2,3
        // set (x = 0, y = 2) give q - 2.
        let zero = [0u8; 128];
        assert!(sample_poly_cbd(2, &zero).iter().all(|&c| c == 0));
        let ones = [0xffu8; 128];
        assert!(sample_poly_cbd(2, &ones).iter().all(|&c| c == 0));
        let mut b = [0u8; 128];
        b[0] = 0b0000_0011; // coefficient 0: x = 2, y = 0; coefficient 1 bits 4..8 are zero
        b[1] = 0b0000_1100; // coefficient 2 (bits 8..12): x = 0, y = 2
        let f = sample_poly_cbd(2, &b);
        assert_eq!((f[0], f[1], f[2]), (2, 0, Q - 2));
        // eta = 3: six bits per coefficient. Bits 0..3 set: coefficient 0 is x = 3, y = 0. Stream bit 11 (byte 1, bit 3) is
        // the last bit of coefficient 1 (bits 6..12), a `y` bit: x = 0, y = 1.
        let mut b = [0u8; 192];
        b[0] = 0b0000_0111;
        b[1] = 0b0000_1000;
        let f = sample_poly_cbd(3, &b);
        assert_eq!((f[0], f[1], f[2]), (3, Q - 1, 0));
    }

    #[test]
    fn sizes_follow_table_3() {
        let t = [
            (ParameterSet::MlKem512, 800, 1632, 768),
            (ParameterSet::MlKem768, 1184, 2400, 1088),
            (ParameterSet::MlKem1024, 1568, 3168, 1568),
        ];
        for (p, ek, dk, c) in t {
            assert_eq!(p.encapsulation_key_len(), ek);
            assert_eq!(p.decapsulation_key_len(), dk);
            assert_eq!(p.ciphertext_len(), c);
        }
    }

    #[test]
    fn decapsulation_performs_the_same_operations_for_valid_and_corrupted_ciphertexts() {
        for p in [
            ParameterSet::MlKem512,
            ParameterSet::MlKem768,
            ParameterSet::MlKem1024,
        ] {
            let (ek, dk) = generate_from_seed(p, &[7u8; 32], &[9u8; 32]);
            let (c, ss) = encapsulate_with_message(&ek, &[3u8; 32]);
            let (reference, good) = trace::of(|| decapsulate(&dk, &c).unwrap());
            assert_eq!(good.as_bytes(), ss.as_bytes());
            assert!(
                reference.0 > 40,
                "the trace must see the work: {reference:?}"
            );
            for pos in [0, 1, c.len() / 2, c.len() - 1] {
                for flip in [0x01u8, 0x80, 0xff] {
                    let mut bad = c.clone();
                    bad[pos] ^= flip;
                    let (t, out) = trace::of(|| decapsulate(&dk, &bad).unwrap());
                    assert_eq!(t, reference, "{} pos {pos} flip {flip}", p.name());
                    assert_ne!(out.as_bytes(), ss.as_bytes(), "implicit rejection");
                }
            }
            // The control: the trace does see a different amount of work for a different operation.
            let (t_enc, _) = trace::of(|| encapsulate_with_message(&ek, &[3u8; 32]));
            assert_ne!(t_enc, reference);
        }
    }

    #[test]
    fn secrets_are_overwritten_when_dropped() {
        let (ek, dk) = generate_from_seed(ParameterSet::MlKem512, &[1u8; 32], &[2u8; 32]);
        let (c, ss) = encapsulate_with_message(&ek, &[4u8; 32]);
        let before = ct::observe::nonzero_drops();
        drop(ss);
        assert_eq!(ct::observe::nonzero_drops() - before, 1, "shared secret");
        let before = ct::observe::nonzero_drops();
        drop(dk);
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            1,
            "decapsulation key"
        );
        // One decapsulation wipes every intermediate it held.
        let (_, dk) = generate_from_seed(ParameterSet::MlKem512, &[1u8; 32], &[2u8; 32]);
        let before = ct::observe::nonzero_drops();
        let octets = ct::observe::vec_octets();
        let out = decapsulate(&dk, &c).unwrap();
        // The only byte vector among them is the re-encrypted ciphertext `c'`.
        assert_eq!(ct::observe::vec_octets() - octets, c.len(), "c'");
        let wiped = ct::observe::nonzero_drops() - before;
        // The last of them is the scratch buffer of the compression, which holds coefficients of `c'`.
        assert_eq!(
            wiped, 21,
            "every non-zero intermediate guard of ML-KEM-512 decapsulation is wiped"
        );
        drop(out);
    }
}

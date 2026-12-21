//! Unsigned big integers for RSA and, later, elliptic-curve support.
//!
//! [`Uint`] is a little-endian vector of 64-bit limbs with no most-significant zero limb. Every
//! operation that can grow a number returns [`Result`] instead of panicking, and refuses results
//! beyond [`WORK_BITS`]. Numbers read from the wire are refused beyond [`MAX_BITS`].
//!
//! # Timing
//!
//! Stated plainly, because "constant time" is easy to overclaim:
//!
//! * [`Uint::mod_exp_secret`] is built to avoid secret-dependent branches and secret-dependent
//!   memory addresses: fixed 4-bit windows over a trip count fixed by the *modulus* width, a table
//!   select that reads and masks all 16 entries (so no address depends on a secret digit, though the
//!   whole table is touched on every window), and a branch-free final subtraction in every Montgomery
//!   product. The work done is the same for every exponent (a unit test counts the Montgomery products and
//!   table selects for exponents of every weight and shape) and `tests/constant_time.rs` measures it, but
//!   the compiler is free to undo it and the `u128` multiply used for limb products is not guaranteed
//!   constant time on every target. There is no base blinding (this crate has no randomness source).
//!   The *result* of [`Uint::mod_exp_secret`] is a trimmed [`Uint`]: building it branches on the number of
//!   leading zero limbs of the result, so it must be public (a signature, a DH public value). A secret
//!   result (an RSA decryption) is produced by the crate-private fixed-width path `rsa_private_block`
//!   instead, which never builds a [`Uint`] (`docs/notes/secret-flow.md`, finding R2).
//! * Everything else (`add`, `sub`, `mul`, `divrem`, `mod_inverse`, [`Uint::mod_exp`], comparison,
//!   `Ord`, `PartialEq`) is variable time and must only be given public values. `mod_inverse` and
//!   `divrem` in particular branch on their operands.
//! * The *length* of a number is never hidden: limb vectors are trimmed, and
//!   [`Uint::to_be_bytes`] reveals the bit length of the value.
//!
//! [`Uint`] zeroes its limbs on drop on a best-effort basis (`Vec` growth and moves may leave
//! copies behind); its `Debug` shows only the bit length.

use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

mod crt;

/// The largest number accepted from outside, in bits.
pub const MAX_BITS: usize = 16384;

/// The largest result any arithmetic operation will produce, in bits.
pub const WORK_BITS: usize = 2 * MAX_BITS;

const LIMB_BITS: usize = 64;

/// The low 64 bits of a double limb.
#[allow(clippy::cast_possible_truncation)] // truncation is the point
const fn lo(x: u128) -> u64 {
    x as u64
}

/// The high 64 bits of a double limb.
const fn hi(x: u128) -> u64 {
    lo(x >> 64)
}

/// An unsigned big integer.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Uint {
    limbs: Vec<u64>,
}

impl fmt::Debug for Uint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uint(<{} bits>)", self.bits())
    }
}

impl Drop for Uint {
    fn drop(&mut self) {
        self.limbs.fill(0);
        core::hint::black_box(&self.limbs);
    }
}

impl PartialOrd for Uint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Uint {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_limbs(&self.limbs, &other.limbs)
    }
}

/// Compare two trimmed limb slices.
fn cmp_limbs(a: &[u64], b: &[u64]) -> Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn trim(v: &mut Vec<u64>) {
    while v.last() == Some(&0) {
        v.pop();
    }
}

impl Uint {
    /// Zero.
    #[must_use]
    pub const fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    /// One.
    #[must_use]
    pub fn one() -> Self {
        Self::from_u64(1)
    }

    /// A small value.
    #[must_use]
    pub fn from_u64(v: u64) -> Self {
        let mut limbs = Vec::new();
        if v != 0 {
            limbs.push(v);
        }
        Self { limbs }
    }

    /// Build from limbs (little endian), trimming and applying the working-size limit.
    fn from_limbs(mut limbs: Vec<u64>) -> Result<Self> {
        trim(&mut limbs);
        let n = Self { limbs };
        if n.bits() > WORK_BITS {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        Ok(n)
    }

    /// Read a big-endian unsigned integer. Leading zero octets are ignored (so a DER INTEGER with
    /// its sign octet can be passed as is). More than [`MAX_BITS`] significant bits is
    /// [`Error::TooLong`].
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the value has more than [`MAX_BITS`] bits.
    pub fn from_be_bytes(bytes: &[u8]) -> Result<Self> {
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        let bytes = &bytes[skip..];
        if bytes.len() > MAX_BITS / 8 {
            return Err(Error::TooLong("integer exceeds the maximum accepted size"));
        }
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        for chunk in bytes.rchunks(8) {
            let mut v = 0u64;
            for &b in chunk {
                v = (v << 8) | u64::from(b);
            }
            limbs.push(v);
        }
        trim(&mut limbs);
        Ok(Self { limbs })
    }

    /// The minimal big-endian encoding; zero is the empty string.
    #[must_use]
    pub fn to_be_bytes(&self) -> Vec<u8> {
        let len = self.bits().div_ceil(8);
        self.encode(len)
    }

    /// Big-endian, left-padded with zeros to exactly `len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the value does not fit.
    pub fn to_be_bytes_padded(&self, len: usize) -> Result<Vec<u8>> {
        if self.bits().div_ceil(8) > len {
            return Err(Error::Invalid("integer does not fit the requested length"));
        }
        Ok(self.encode(len))
    }

    fn encode(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, byte) in out.iter_mut().rev().enumerate() {
            let limb = self.limbs.get(i / 8).copied().unwrap_or(0);
            *byte = limb.to_le_bytes()[i % 8];
        }
        out
    }

    /// The number of significant bits (zero has none).
    #[must_use]
    pub fn bits(&self) -> usize {
        self.limbs.last().map_or(0, |&top| {
            self.limbs.len() * LIMB_BITS - top.leading_zeros() as usize
        })
    }

    /// Is this zero?
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// Is this one?
    #[must_use]
    pub fn is_one(&self) -> bool {
        self.limbs == [1]
    }

    /// Is the low bit set?
    #[must_use]
    pub fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|l| l & 1 == 1)
    }

    /// Bit `i`, counting from the least significant; bits past the top are zero.
    #[must_use]
    pub fn bit(&self, i: usize) -> bool {
        self.limbs
            .get(i / LIMB_BITS)
            .is_some_and(|l| (l >> (i % LIMB_BITS)) & 1 == 1)
    }

    /// `self + other`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past [`WORK_BITS`].
    pub fn add(&self, other: &Self) -> Result<Self> {
        let (a, b) = if self.limbs.len() >= other.limbs.len() {
            (&self.limbs, &other.limbs)
        } else {
            (&other.limbs, &self.limbs)
        };
        let mut out = Vec::with_capacity(a.len() + 1);
        let mut carry = false;
        for (i, &x) in a.iter().enumerate() {
            let y = b.get(i).copied().unwrap_or(0);
            let (s1, c1) = x.overflowing_add(y);
            let (s2, c2) = s1.overflowing_add(u64::from(carry));
            out.push(s2);
            carry = c1 | c2;
        }
        if carry {
            out.push(1);
        }
        Self::from_limbs(out)
    }

    /// `self - other`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `other > self`.
    pub fn sub(&self, other: &Self) -> Result<Self> {
        if self < other {
            return Err(Error::Invalid("subtraction would be negative"));
        }
        let mut out = self.limbs.clone();
        sub_in_place(&mut out, &other.limbs);
        Self::from_limbs(out)
    }

    /// `self * other`, schoolbook.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the product could exceed [`WORK_BITS`].
    pub fn mul(&self, other: &Self) -> Result<Self> {
        if self.is_zero() || other.is_zero() {
            return Ok(Self::zero());
        }
        let (al, bl) = (self.limbs.len(), other.limbs.len());
        // The product has at least `a + b - 1` bits; refuse before allocating if that is too many.
        if self.bits() + other.bits() > WORK_BITS + 1 {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        let mut out = vec![0u64; al + bl];
        for (i, &x) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &y) in other.limbs.iter().enumerate() {
                let t = u128::from(out[i + j]) + u128::from(x) * u128::from(y) + u128::from(carry);
                out[i + j] = lo(t);
                carry = hi(t);
            }
            out[i + bl] = carry;
        }
        Self::from_limbs(out)
    }

    /// `self << n`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past [`WORK_BITS`].
    pub fn shl(&self, n: usize) -> Result<Self> {
        if self.is_zero() {
            return Ok(Self::zero());
        }
        if self.bits().saturating_add(n) > WORK_BITS {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        let (limb_shift, bit_shift) = (n / LIMB_BITS, n % LIMB_BITS);
        let mut out = vec![0u64; limb_shift];
        let mut carry = 0u64;
        for &x in &self.limbs {
            if bit_shift == 0 {
                out.push(x);
            } else {
                out.push((x << bit_shift) | carry);
                carry = x >> (LIMB_BITS - bit_shift);
            }
        }
        if carry != 0 {
            out.push(carry);
        }
        Self::from_limbs(out)
    }

    /// `self >> n`.
    #[must_use]
    pub fn shr(&self, n: usize) -> Self {
        let (limb_shift, bit_shift) = (n / LIMB_BITS, n % LIMB_BITS);
        if limb_shift >= self.limbs.len() {
            return Self::zero();
        }
        let src = &self.limbs[limb_shift..];
        let mut out = Vec::with_capacity(src.len());
        for (i, &x) in src.iter().enumerate() {
            if bit_shift == 0 {
                out.push(x);
            } else {
                let next = src.get(i + 1).copied().unwrap_or(0);
                out.push((x >> bit_shift) | (next << (LIMB_BITS - bit_shift)));
            }
        }
        trim(&mut out);
        Self { limbs: out }
    }

    /// Quotient and remainder by binary long division. Variable time, `O(bits * limbs)`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] on division by zero.
    pub fn divrem(&self, d: &Self) -> Result<(Self, Self)> {
        if d.is_zero() {
            return Err(Error::Invalid("division by zero"));
        }
        if self < d {
            return Ok((Self::zero(), self.clone()));
        }
        let dl = d.limbs.len();
        let mut r = vec![0u64; dl + 1];
        let mut q = vec![0u64; self.limbs.len()];
        for i in (0..self.bits()).rev() {
            let mut carry = u64::from(self.bit(i));
            for x in &mut r {
                let next = *x >> 63;
                *x = (*x << 1) | carry;
                carry = next;
            }
            if ge_wide(&r, &d.limbs) {
                sub_in_place(&mut r, &d.limbs);
                q[i / LIMB_BITS] |= 1 << (i % LIMB_BITS);
            }
        }
        Ok((Self::from_limbs(q)?, Self::from_limbs(r)?))
    }

    /// `self mod m`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `m` is zero.
    pub fn rem(&self, m: &Self) -> Result<Self> {
        self.divrem(m).map(|(_, r)| r)
    }

    /// `self * other mod m`. Variable time.
    ///
    /// # Errors
    ///
    /// As [`Uint::mul`] and [`Uint::rem`].
    pub fn mod_mul(&self, other: &Self, m: &Self) -> Result<Self> {
        self.mul(other)?.rem(m)
    }

    /// The inverse of `self` modulo `m` (`m > 1`), by the extended Euclidean algorithm. Variable
    /// time: use it only on public values or where timing is not a concern (key generation in
    /// tests, curve parameters).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `m <= 1` or `self` is not invertible modulo `m`.
    pub fn mod_inverse(&self, m: &Self) -> Result<Self> {
        if m.bits() < 2 {
            return Err(Error::Invalid("modulus must exceed one"));
        }
        let mut r0 = m.clone();
        let mut r1 = self.rem(m)?;
        let mut t0 = Self::zero();
        let mut t1 = Self::one();
        while !r1.is_zero() {
            let (q, r) = r0.divrem(&r1)?;
            let qt = q.mod_mul(&t1, m)?;
            // t0 - q*t1 (mod m)
            let t2 = if t0 >= qt {
                t0.sub(&qt)?
            } else {
                t0.add(m)?.sub(&qt)?
            };
            r0 = r1;
            r1 = r;
            t0 = t1;
            t1 = t2;
        }
        if r0.is_one() {
            Ok(t0)
        } else {
            Err(Error::Invalid("value is not invertible"))
        }
    }

    /// `self ^ exp mod m` for an odd modulus `m > 1`. **Variable time** in `exp` (and everything else):
    /// this is the path for a **public** exponent such as 65537, where it costs about `bits(exp)` Montgomery
    /// squarings and one multiplication per set bit plus a few setup products, with no allocation per
    /// product. Exponents wider than 32 bits use 4-bit windows and skip zero digits.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an even modulus; [`Error::Invalid`] for `m <= 1`.
    pub fn mod_exp(&self, exp: &Self, m: &Self) -> Result<Self> {
        let mont = Mont::new(m)?;
        let k = mont.k;
        // The base may be secret (RSA encryption raises the padded plaintext), so everything derived from it is wiped.
        let mut scratch = Secret::new(vec![0u64; 3 * k + 2]);
        let base = Secret::new(mont.to_mont(&self.rem(m)?, &mut scratch));
        let mut acc = Secret::new(mont.one.clone());
        let mut tmp = Secret::new(vec![0u64; k]);
        if exp.bits() <= 32 {
            for i in (0..exp.bits()).rev() {
                mont.sqr(&acc, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
                if exp.bit(i) {
                    mont.mul(&acc, &base, &mut tmp, &mut scratch);
                    core::mem::swap(&mut acc, &mut tmp);
                }
            }
        } else {
            let table = Secret::new(mont.window_table(&base, &mut scratch));
            for w in (0..exp.bits().div_ceil(WINDOW)).rev() {
                for _ in 0..WINDOW {
                    mont.sqr(&acc, &mut tmp, &mut scratch);
                    core::mem::swap(&mut acc, &mut tmp);
                }
                let digit = (0..WINDOW).fold(0usize, |d, b| {
                    d | (usize::from(exp.bit(w * WINDOW + b)) << b)
                });
                if digit != 0 {
                    mont.mul(
                        &acc,
                        &table[digit * k..(digit + 1) * k],
                        &mut tmp,
                        &mut scratch,
                    );
                    core::mem::swap(&mut acc, &mut tmp);
                }
            }
        }
        mont.finish(&acc, &mut scratch)
    }

    /// `self ^ exp mod m` for an odd modulus `m > 1` with a **secret** exponent: fixed 4-bit windows with a
    /// trip count fixed by the width of `m`. Each window is four Montgomery squarings, one constant-time
    /// table select that reads and masks all 16 entries (no secret-indexed address, no secret branch) and one
    /// Montgomery multiplication; a zero digit multiplies by one, so every window does the same work. See
    /// the module documentation for what this does and does not promise.
    ///
    /// The exponent may be secret; the **result must not be**: it is returned as a trimmed [`Uint`], and
    /// trimming branches on the number of leading zero limbs of the result (about 2^-64 per limb for a
    /// random residue, certain for a small one). Use it where the result is public. The fixed-width form
    /// that keeps a secret result secret is crate-private (`rsa_private_block`, used by
    /// `rsa::RsaPrivateKey::decrypt_pkcs1_v15_fixed`).
    ///
    /// `self` must already be reduced (`self < m`) and `exp` must have at most as many bits as
    /// `m`; neither is reduced here, because reducing a secret would branch on it.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an even modulus; [`Error::Invalid`] for `m <= 1`, an unreduced
    /// base or an over-long exponent.
    pub fn mod_exp_secret(&self, exp: &Self, m: &Self) -> Result<Self> {
        let mont = Mont::new(m)?;
        let limbs = self.secret_pow(&mont, exp, m)?;
        Self::from_limbs(limbs.to_vec())
    }

    /// The core of [`Uint::mod_exp_secret`]: the result as exactly `k` limbs (no trimming, so no length
    /// depends on the value), in a guard that wipes it. Every intermediate that holds the exponent, the
    /// window table, the running product or the scratch space is also in a guard, so an early `?` return
    /// and a panic wipe them too. The exponent copy is allocated at its final width, so no earlier,
    /// shorter copy of it is left behind by a reallocation.
    fn secret_pow(&self, mont: &Mont, exp: &Self, m: &Self) -> Result<Secret<Vec<u64>>> {
        self.secret_pow_bits(mont, exp, m, m.bits())
    }

    /// [`Uint::secret_pow`] with the number of exponent bits the ladder walks fixed by the caller (a public width)
    /// instead of by the width of `m`: the work depends on `exp_bits` only, never on the value of `exp`. `exp_bits`
    /// must not exceed the width of `m`, and `exp` must have at most `exp_bits` bits.
    fn secret_pow_bits(
        &self,
        mont: &Mont,
        exp: &Self,
        m: &Self,
        exp_bits: usize,
    ) -> Result<Secret<Vec<u64>>> {
        if self >= m {
            return Err(Error::Invalid("base is not reduced"));
        }
        if exp_bits == 0 || exp_bits > m.bits() {
            return Err(Error::Invalid("exponent width outside the modulus width"));
        }
        let nbits = exp_bits;
        if exp.bits() > nbits {
            return Err(Error::Invalid("exponent longer than the modulus"));
        }
        let mut e = Secret::new(vec![0u64; mont.k]);
        e[..exp.limbs.len()].copy_from_slice(&exp.limbs);
        Ok(self.secret_pow_core(mont, &e, nbits))
    }

    /// [`Uint::secret_pow_bits`] with the exponent given as big-endian octets: exactly `ceil(exp_bits / 8)` of them, with
    /// no bit above `exp_bits` set. The octets go straight into the fixed-width limb guard, so the exponent never
    /// becomes a trimmed [`Uint`] whose limb count would depend on its value.
    fn secret_pow_octets(
        &self,
        mont: &Mont,
        exp: &[u8],
        m: &Self,
        exp_bits: usize,
    ) -> Result<Secret<Vec<u64>>> {
        if self >= m {
            return Err(Error::Invalid("base is not reduced"));
        }
        if exp_bits == 0 || exp_bits > m.bits() {
            return Err(Error::Invalid("exponent width outside the modulus width"));
        }
        if exp.len() != exp_bits.div_ceil(8) || u32::from(exp[0]) >> ((exp_bits - 1) % 8 + 1) != 0 {
            return Err(Error::Invalid(
                "exponent octets do not match the exponent width",
            ));
        }
        let mut e = Secret::new(vec![0u64; mont.k]);
        for (i, byte) in exp.iter().rev().enumerate() {
            e[i / 8] |= u64::from(*byte) << (8 * (i % 8));
        }
        Ok(self.secret_pow_core(mont, &e, exp_bits))
    }

    /// The ladder of [`Uint::secret_pow_bits`] over an exponent already in a guard of `k` limbs, `nbits` of them used.
    fn secret_pow_core(&self, mont: &Mont, e: &[u64], nbits: usize) -> Secret<Vec<u64>> {
        let mut scratch = Secret::new(vec![0u64; 3 * mont.k + 2]);
        let base = Secret::new(mont.to_mont(self, &mut scratch));
        let acc = Self::ladder(mont, &base, e, nbits, &mut scratch);
        Secret::new(mont.finish_fixed(&acc, &mut scratch))
    }

    /// The fixed-window ladder over a base already in the Montgomery domain: the result is still in the Montgomery
    /// domain, in a guard. `e` is `k` limbs, `nbits` of them used.
    fn ladder(
        mont: &Mont,
        base: &[u64],
        e: &[u64],
        nbits: usize,
        scratch: &mut [u64],
    ) -> Secret<Vec<u64>> {
        let k = mont.k;
        let table = Secret::new(mont.window_table(base, scratch));
        let digit = |w: usize| (e[(w * WINDOW) / LIMB_BITS] >> ((w * WINDOW) % LIMB_BITS)) & 0xf;
        let top = nbits.div_ceil(WINDOW) - 1;
        let mut sel = Secret::new(vec![0u64; k]);
        let mut acc = Secret::new(vec![0u64; k]);
        let mut tmp = Secret::new(vec![0u64; k]);
        ct_select(&table, digit(top), &mut acc);
        for w in (0..top).rev() {
            for _ in 0..WINDOW {
                mont.sqr(&acc, &mut tmp, scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
            ct_select(&table, digit(w), &mut sel);
            mont.mul(&acc, &sel, &mut tmp, scratch);
            core::mem::swap(&mut acc, &mut tmp);
        }
        acc
    }

    /// `self ^ exp mod m` for a **secret** exponent of at most `exp_bits` bits (a public width) and a result that is
    /// public (a finite-field Diffie-Hellman public value): [`Uint::mod_exp_secret`] with the ladder length set by
    /// `exp_bits`, not by the width of `m`, so a short exponent does not pay for the full modulus width.
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret`]; [`Error::Invalid`] when `exp_bits` is zero or wider than `m`.
    pub(crate) fn mod_exp_secret_bits(
        &self,
        exp: &Self,
        exp_bits: usize,
        m: &Self,
    ) -> Result<Self> {
        let mont = Mont::new(m)?;
        let limbs = self.secret_pow_bits(&mont, exp, m, exp_bits)?;
        Self::from_limbs(limbs.to_vec())
    }

    /// [`Uint::mod_exp_secret_bits`] with the exponent as `ceil(exp_bits / 8)` big-endian octets (no bit above `exp_bits`
    /// set), never held as a trimmed [`Uint`]: what a Diffie-Hellman private exponent or a DSA nonce is.
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret_bits`]; [`Error::Invalid`] when the octets do not match `exp_bits`.
    pub(crate) fn mod_exp_secret_octets(
        &self,
        exp: &[u8],
        exp_bits: usize,
        m: &Self,
    ) -> Result<Self> {
        let mont = Mont::new(m)?;
        let limbs = self.secret_pow_octets(&mont, exp, m, exp_bits)?;
        Self::from_limbs(limbs.to_vec())
    }

    /// [`Uint::mod_exp_secret_block`] with the exponent as octets, as [`Uint::mod_exp_secret_octets`].
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret_octets`].
    pub(crate) fn mod_exp_secret_block_octets(
        &self,
        exp: &[u8],
        exp_bits: usize,
        m: &Self,
    ) -> Result<Secret<Vec<u8>>> {
        let mont = Mont::new(m)?;
        let limbs = self.secret_pow_octets(&mont, exp, m, exp_bits)?;
        Ok(Secret::new(encode_limbs_be(&limbs, m.bits().div_ceil(8))))
    }

    /// `self ^ exp mod m` for a secret exponent of at most `exp_bits` bits and a **secret result** (a finite-field
    /// Diffie-Hellman shared secret): exactly `ceil(bits(m) / 8)` big-endian octets in a guard that wipes them. The
    /// result is never built as a [`Uint`], so nothing trims or branches on it.
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret_bits`].
    pub(crate) fn mod_exp_secret_block(
        &self,
        exp: &Self,
        exp_bits: usize,
        m: &Self,
    ) -> Result<Secret<Vec<u8>>> {
        let mont = Mont::new(m)?;
        let limbs = self.secret_pow_bits(&mont, exp, m, exp_bits)?;
        Ok(Secret::new(encode_limbs_be(&limbs, m.bits().div_ceil(8))))
    }

    /// The RSA private operation `self ^ d mod n` followed by the public re-check `x ^ e == self`, with the
    /// result as exactly `ceil(bits(n) / 8)` big-endian octets in a guard that wipes it.
    ///
    /// For a decryption the result is the padded plaintext, a secret, so nothing here treats it as a
    /// [`Uint`]: no compare against `n`, no `rem`, no trim, no `bits()`. The value stays a fixed-width limb
    /// vector from the ladder through the re-check (a public-exponent Montgomery exponentiation of the
    /// limbs, branching on the bits of `e` only) to the encoding, and the re-check compares fixed-width
    /// encodings with [`ct::eq`]. `self` is the (public) ciphertext or encoded message, `e` and `n` are
    /// public. The one branch that depends on the secret is the outcome of the re-check, which only
    /// reports a fault.
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret`]; [`Error::Invalid`] when the re-check fails.
    #[allow(clippy::many_single_char_names)] // RSA notation: `d`, `e`, `n`, `m`
    pub(crate) fn rsa_private_block(
        &self,
        d: &Self,
        e: &Self,
        n: &Self,
    ) -> Result<Secret<Vec<u8>>> {
        let mont = Mont::new(n)?;
        let k = mont.k;
        let m = self.secret_pow(&mont, d, n)?;
        let mut scratch = Secret::new(vec![0u64; 3 * k + 2]);
        let mut padded = Secret::new(vec![0u64; k]);
        padded.copy_from_slice(&m);
        let base = Secret::new(mont.to_mont_limbs(&padded, &mut scratch));
        let mut acc = Secret::new(mont.one.clone());
        let mut tmp = Secret::new(vec![0u64; k]);
        for i in (0..e.bits()).rev() {
            mont.sqr(&acc, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
            if e.bit(i) {
                mont.mul(&acc, &base, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        let back = Secret::new(mont.finish_fixed(&acc, &mut scratch));
        let len = n.bits().div_ceil(8);
        let mut c_limbs = vec![0u64; k];
        c_limbs[..self.limbs.len()].copy_from_slice(&self.limbs);
        let back_bytes = Secret::new(encode_limbs_be(&back, len));
        let ok = ct::eq(&back_bytes, &encode_limbs_be(&c_limbs, len));
        if !ok {
            return Err(Error::Invalid(
                "rsa private operation failed its self-check",
            ));
        }
        Ok(Secret::new(encode_limbs_be(&m, len)))
    }

    /// Miller-Rabin probable-prime test (FIPS 186-5 B.3.1) after trial division by the primes below 100, with `rounds`
    /// bases, **deterministic** (no randomness source): the bases are the primes 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31
    /// and 37 in that order, and from the thirteenth round on bases drawn from a stream seeded by the tested number
    /// itself. `rounds` is therefore the number of bases (zero is one: base 2). **Variable time: for public numbers
    /// only** (a group's `p` and `q`, a modulus under validation).
    ///
    /// # What this does and does not prove
    ///
    /// FIPS 186-5 B.3.1 draws every base at random from a DRBG, and the error bound `4^-t` of C.1 (read in the same
    /// document: "for sufficiently large k (e.g., k >= 51)", under the assumption that "candidates selected for testing
    /// will be chosen uniformly at random") is a statement about randomly chosen candidates and randomly generated
    /// bases. Neither holds here against an adversary: the bases are a fixed, public sequence, so a composite can be
    /// **built** to pass them. The smallest strong pseudoprime to the first twelve prime bases (computed; see
    /// `tests/round10_open.rs`) is 318665857834031151167461 = 399165290221 * 798330580441, and this function accepts it
    /// at 12 rounds. Use it for numbers nobody chose against it (a published group, a number you generated); for a
    /// number a stranger sent, use [`Uint::is_probable_prime_random`], whose bases the sender cannot predict. For an
    /// odd composite at most a quarter of the bases in `[2, n - 2]` are strong liars (Rabin's theorem, textbook; not
    /// read in a served text), so with bases the adversary does not know `rounds` independent rounds err with
    /// probability at most `4^-rounds`.
    #[must_use]
    pub fn is_probable_prime(&self, rounds: usize) -> bool {
        const FIXED: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
        let Some(setup) = self.mr_setup() else {
            return self.mr_settled_verdict();
        };
        // The deterministic stream of later bases: splitmix64 seeded by the low limb and the width of the number.
        let mut state = self.limbs[0] ^ ((self.bits() as u64) << 32) ^ 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let Ok(span) = self.sub(&Self::from_u64(3)) else {
            return false;
        };
        for round in 0..rounds.max(1) {
            let base = if let Some(&b) = FIXED.get(round) {
                Self::from_u64(b)
            } else {
                let octets: Vec<u8> = (0..self.bits().div_ceil(8) + 8)
                    .map(|_| next().to_be_bytes()[0])
                    .collect();
                let Ok(wide) = Self::from_be_bytes(&octets) else {
                    return false;
                };
                // `b` in `[2, n - 2]`
                match wide.rem(&span).and_then(|r| r.add(&Self::from_u64(2))) {
                    Ok(b) => b,
                    Err(_) => return false,
                }
            };
            if self.mr_round_is_composite(&base, &setup) != Some(false) {
                return false;
            }
        }
        true
    }

    /// Miller-Rabin as FIPS 186-5 B.3.1 has it: `rounds` bases **drawn from `rng`**, each uniform in `[2, n - 2]` (a
    /// draw of `bits(n)` bits, redrawn when out of range, step 4.2), after the same trial division as
    /// [`Uint::is_probable_prime`]. Zero rounds is one. Because the tested number's author cannot know the bases,
    /// an odd composite is accepted with probability at most `4^-rounds` (Rabin's bound, textbook; FIPS 186-5 C.1
    /// states `4^-t` for validation under its assumptions) **whoever chose the number**: this is the form for a number
    /// a stranger sent (`Group::validate_strong_random`, `Parameters::validate_strong_random`). The bases are public
    /// values, so the source need not be secret, only unpredictable to the sender. Variable time, public numbers only.
    /// Numbers settled by trial division consume no randomness.
    ///
    /// # Errors
    ///
    /// [`crate::random::RandomError`] when `rng` fails, or when it gives no base in range after 1000 draws (a source
    /// that returns constants); never a silent fall back to the deterministic bases.
    pub fn is_probable_prime_random(
        &self,
        rounds: usize,
        rng: &mut dyn crate::random::Random,
    ) -> core::result::Result<bool, crate::random::RandomError> {
        let Some(setup) = self.mr_setup() else {
            return Ok(self.mr_settled_verdict());
        };
        let width = self.bits();
        let one = Self::one();
        let mut buf = alloc::vec![0u8; width.div_ceil(8)];
        for _ in 0..rounds.max(1) {
            let mut tries = 0usize;
            let base = loop {
                rng.fill(&mut buf)?;
                buf[0] &= 0xff >> (8 * buf.len() - width);
                let Ok(b) = Self::from_be_bytes(&buf) else {
                    return Ok(false);
                };
                if b > one && b < setup.n_minus_1 {
                    break b;
                }
                tries += 1;
                if tries > 1000 {
                    return Err(crate::random::RandomError);
                }
            };
            if self.mr_round_is_composite(&base, &setup) != Some(false) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `Some(setup)` when `self` is odd and above the small primes, so Miller-Rabin rounds are to be run; `None` when
    /// trial division or the size settled it (then [`Self::mr_settled_verdict`] is the answer).
    fn mr_setup(&self) -> Option<MrSetup> {
        if self.bits() < 2 || self.is_small_prime() || self.has_small_factor() {
            return None;
        }
        let n_minus_1 = self.sub(&Self::one()).ok()?;
        let mut a = 0usize;
        while !n_minus_1.bit(a) {
            a += 1;
        }
        let d = n_minus_1.shr(a);
        Some(MrSetup { n_minus_1, a, d })
    }

    const SMALL_PRIMES: [u64; 25] = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97,
    ];

    fn is_small_prime(&self) -> bool {
        Self::SMALL_PRIMES
            .iter()
            .any(|&sp| *self == Self::from_u64(sp))
    }

    fn has_small_factor(&self) -> bool {
        Self::SMALL_PRIMES.iter().any(|&sp| {
            // a failed division is not a proof of anything: treat as a factor so that the number is refused
            self.rem(&Self::from_u64(sp)).map_or(true, |r| r.is_zero())
        })
    }

    /// The answer when `mr_setup` returned `None`: true only for a small prime.
    fn mr_settled_verdict(&self) -> bool {
        self.bits() >= 2 && self.is_small_prime()
    }

    /// One Miller-Rabin round with `base`: `Some(true)` when `base` proves `self` composite, `Some(false)` when it is
    /// passed, `None` when the arithmetic failed (taken as not prime by the callers).
    fn mr_round_is_composite(&self, base: &Self, setup: &MrSetup) -> Option<bool> {
        let mut z = base.mod_exp(&setup.d, self).ok()?;
        if z.is_one() || z == setup.n_minus_1 {
            return Some(false);
        }
        for _ in 1..setup.a {
            z = z.mod_mul(&z, self).ok()?;
            if z == setup.n_minus_1 {
                return Some(false);
            }
            if z.is_one() {
                break;
            }
        }
        Some(true)
    }

    /// `self mod m` for an **odd** `m`, in time that depends only on the *widths*: `self` is read as `limbs` limbs
    /// (zero-extended, so its own length, which is trimmed, is not what sets the work) and reduced by Horner steps over
    /// the `k`-limb chunks of the modulus width in Montgomery arithmetic, whose products and final subtractions are
    /// branch free. Nothing branches on, divides by or compares a value. Use it where the dividend is a function of a
    /// secret (the `w = g^k mod p` of DSA) and the modulus is public; [`Uint::rem`] is variable time.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an even `m`, [`Error::Invalid`] for `m <= 1` or when `self` is wider than `limbs`.
    pub fn rem_odd_fixed_width(&self, m: &Self, limbs: usize) -> Result<Self> {
        if self.limbs.len() > limbs {
            return Err(Error::Invalid("dividend wider than the stated width"));
        }
        let mont = Mont::new(m)?;
        let mut wide = Secret::new(vec![0u64; limbs]);
        wide[..self.limbs.len()].copy_from_slice(&self.limbs);
        let out = mont.rem_fixed(&wide);
        Self::from_limbs(out.to_vec())
    }

    /// `(g^k mod p) mod q` for a **secret** exponent `k` (`ceil(k_bits / 8)` octets, as [`Uint::mod_exp_secret_octets`]),
    /// a public odd `q` and a public odd `p`: the DSA `r`. The intermediate `g^k mod p` stays a fixed-width limb guard
    /// (never a trimmed [`Uint`]) and is reduced by [`Uint::rem_odd_fixed_width`]'s method at the width of `p`, so the
    /// whole computation has a trip count set by the widths of `k`, `p` and `q`. Only the result `r` becomes a [`Uint`].
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret_octets`] and [`Uint::rem_odd_fixed_width`].
    pub(crate) fn mod_exp_secret_octets_rem(
        &self,
        exp: &[u8],
        exp_bits: usize,
        p: &Self,
        q: &Self,
    ) -> Result<Self> {
        let mont = Mont::new(p)?;
        let w = self.secret_pow_octets(&mont, exp, p, exp_bits)?;
        let qmont = Mont::new(q)?;
        let r = qmont.rem_fixed(&w);
        Self::from_limbs(r.to_vec())
    }

    /// The DSA signature scalar `s = k^-1 (h + x r) mod q` (FIPS 186 / RFC 6979 2.4) for a **secret** nonce `k` and
    /// **secret** private key `x`, given as big-endian octets that the caller has already checked to be below `q` with a
    /// fixed-width compare ([`ct_lt_be`]), and public `r` and `h` (both below `q`), as exactly `ceil(bits(q) / 8)` octets
    /// in a guard that wipes them. `q` is an odd prime of at least 3 (public). The secrets never become a [`Uint`]: they go
    /// from the octets into limb guards, so nothing is trimmed and nothing is compared with `q`.
    ///
    /// Everything that touches `k` or `x` is Montgomery arithmetic modulo `q` on fixed-width limbs: the product `x r`,
    /// the modular sum, and the inverse `k^(q-2)` by Fermat's little theorem, whose exponent is the public `q - 2` so
    /// the sequence of squarings and products depends on `q` only. No divide, no trim, no compare against a secret.
    /// The last step multiplies the result back by `k` and compares the fixed-width encodings with [`ct::eq`], which
    /// catches a composite `q` (no inverse) and a fault.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a public operand not below `q`, a secret one wider than `q`, `q < 3`, or a failed self-check
    /// (a nonce of zero, a composite `q`); [`Error::Unsupported`] for an
    /// even `q`.
    #[allow(clippy::many_single_char_names)] // DSA notation: `k`, `x`, `r`, `h`, `q`
    pub(crate) fn dsa_sign_s(
        k: &[u8],
        x: &[u8],
        r: &Self,
        h: &Self,
        q: &Self,
    ) -> Result<Secret<Vec<u8>>> {
        if q.bits() < 2 || *q == Self::from_u64(2) {
            return Err(Error::Invalid("dsa order below 3"));
        }
        if r >= q || h >= q {
            return Err(Error::Invalid("dsa operand is not reduced"));
        }
        let mont = Mont::new(q)?;
        let kl = mont.k;
        if k.len() > 8 * kl || x.len() > 8 * kl {
            return Err(Error::Invalid("dsa secret operand wider than the order"));
        }
        let mut scratch = Secret::new(vec![0u64; 3 * kl + 2]);
        let km = Secret::new(mont.octets_to_mont(k, &mut scratch));
        let xm = Secret::new(mont.octets_to_mont(x, &mut scratch));
        let rm = Secret::new(mont.to_mont(r, &mut scratch));
        let hm = Secret::new(mont.to_mont(h, &mut scratch));
        let mut xr = Secret::new(vec![0u64; kl]);
        mont.mul(&xm, &rm, &mut xr, &mut scratch);
        let mut sum = Secret::new(vec![0u64; kl]);
        mont.add(&xr, &hm, &mut sum);
        // k^(q-2): the exponent is public, so the loop branches on its bits.
        let e = q.sub(&Self::from_u64(2))?;
        let mut acc = Secret::new(mont.one.clone());
        let mut tmp = Secret::new(vec![0u64; kl]);
        for i in (0..e.bits()).rev() {
            mont.sqr(&acc, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
            if e.bit(i) {
                mont.mul(&acc, &km, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        let mut s = Secret::new(vec![0u64; kl]);
        mont.mul(&acc, &sum, &mut s, &mut scratch);
        // s * k must give back h + x r
        mont.mul(&s, &km, &mut tmp, &mut scratch);
        let len = q.bits().div_ceil(8);
        let want = Secret::new(encode_limbs_be(&sum, 8 * kl));
        let got = Secret::new(encode_limbs_be(&tmp, 8 * kl));
        if !ct::eq(&want, &got) {
            return Err(Error::Invalid(
                "dsa order is not prime or nonce not invertible",
            ));
        }
        let plain = Secret::new(mont.finish_fixed(&s, &mut scratch));
        Ok(Secret::new(encode_limbs_be(&plain, len)))
    }
}

/// Whether the big-endian number `a` is less than `b`, for two slices of the same length, with no branch and no
/// early exit on the values: the borrow of `a - b` computed from the low octet up.
pub(crate) fn ct_lt_be(a: &[u8], b: &[u8]) -> bool {
    debug_assert_eq!(a.len(), b.len());
    let mut borrow = 0u32;
    for (x, y) in a.iter().zip(b).rev() {
        let d = u32::from(*x)
            .wrapping_sub(u32::from(*y))
            .wrapping_sub(borrow);
        borrow = core::hint::black_box((d >> 31) & 1);
    }
    borrow == 1
}

/// A private scalar by testing candidates (SP 800-56A Rev. 3 5.6.1.1.4): `c` holds `ceil(bits / 8)` random octets; the
/// bits above `bits` are cleared, the candidate is refused when it exceeds `M - 2` with `M = min(2^bits, bound)`, and
/// otherwise `c` becomes `c + 1`, so the scalar is in `[1, M - 1]`. The comparison is [`ct_lt_be`]: only the refusal is
/// visible. `bound` is public (a group order or `p - 1`), `bits` is public.
///
/// # Errors
///
/// [`Error::Invalid`] for a refused candidate (the caller draws fresh octets), and for `bits` of zero, or octets that
/// are not `ceil(bits / 8)` of them.
pub(crate) fn private_candidate(c: &mut [u8], bits: usize, bound: &Uint) -> Result<()> {
    if bits == 0 || c.len() != bits.div_ceil(8) || bits > bound.bits() {
        return Err(Error::Invalid("private scalar width"));
    }
    c[0] &= 0xff >> (8 * c.len() - bits);
    let m = if bits >= bound.bits() {
        bound.clone()
    } else {
        Uint::one().shl(bits)?
    };
    let max_c = m.sub(&Uint::from_u64(2))?.to_be_bytes_padded(c.len())?;
    if ct_lt_be(&max_c, c) {
        return Err(Error::Invalid(
            "private scalar candidate out of range: draw fresh random octets",
        ));
    }
    // c <= M - 2 < 2^bits, so the carry never leaves the octets.
    let mut carry = 1u16;
    for b in c.iter_mut().rev() {
        let t = u16::from(*b) + carry;
        *b = t.to_be_bytes()[1];
        carry = t >> 8;
    }
    Ok(())
}

/// Whether every octet of `a` is zero, with no early exit.
pub(crate) fn ct_is_zero_be(a: &[u8]) -> bool {
    let acc = a.iter().fold(0u8, |acc, x| acc | x);
    ct::is_zero_u8(core::hint::black_box(acc))
}

/// Big-endian encoding of fixed-width limbs into exactly `len` octets (`len` at most `8 * limbs.len()`).
fn encode_limbs_be(limbs: &[u64], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, byte) in out.iter_mut().rev().enumerate() {
        *byte = limbs[i / 8].to_le_bytes()[i % 8];
    }
    out
}

/// Window width in bits of the exponentiation routines.
const WINDOW: usize = 4;

/// Writes entry `digit` of the flat 16-entry `table` into `out`, reading every entry and combining them with
/// masks: the addresses touched do not depend on `digit`, and nothing branches on it.
fn ct_select(table: &[u64], digit: u64, out: &mut [u64]) {
    #[cfg(test)]
    crate::mont::trace::event(9);
    let k = out.len();
    out.fill(0);
    for (i, entry) in (0u64..16).zip(table.chunks_exact(k)) {
        // 1 when `digit == i`; both are below 16, so `(digit ^ i) - 1` only wraps when they are equal.
        let mask = ((digit ^ i).wrapping_sub(1) >> 63).wrapping_neg();
        let mask = core::hint::black_box(mask);
        for (o, &t) in out.iter_mut().zip(entry) {
            *o |= t & mask;
        }
    }
}

/// Is the (dl+1)-limb `r` at least the dl-limb `d`?
fn ge_wide(r: &[u64], d: &[u64]) -> bool {
    let dl = d.len();
    if r[dl] != 0 {
        return true;
    }
    for i in (0..dl).rev() {
        if r[i] != d[i] {
            return r[i] > d[i];
        }
    }
    true
}

/// `a -= b` in place, where `a >= b` numerically and `a.len() >= b.len()`.
fn sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = false;
    for (i, x) in a.iter_mut().enumerate() {
        let y = b.get(i).copied().unwrap_or(0);
        let (d1, b1) = x.overflowing_sub(y);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        *x = d2;
        borrow = b1 | b2;
    }
}

/// Montgomery arithmetic modulo an odd `n`, with `R = 2^(64 k)`.
struct Mont {
    n: Vec<u64>,
    k: usize,
    /// `-n^{-1} mod 2^64`.
    n0inv: u64,
    /// `R^2 mod n`.
    rr: Vec<u64>,
    /// `R mod n`, that is, one in the Montgomery domain.
    one: Vec<u64>,
}

impl Mont {
    fn new(m: &Uint) -> Result<Self> {
        if m.bits() < 2 {
            return Err(Error::Invalid("modulus must exceed one"));
        }
        if !m.is_odd() {
            return Err(Error::Unsupported("even modulus"));
        }
        let n = m.limbs.clone();
        let k = n.len();
        let mut inv = n[0];
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
        }
        let n0inv = inv.wrapping_neg();
        // `R mod n` and `2^64 R mod n` by doubling from `2^(bits - 1)`, which is below `n`: at most
        // `64 k + 64` doublings of a `k`-limb number, instead of the `2 * 64 k` of starting from one.
        let nbits = m.bits();
        let mut x = vec![0u64; k + 1];
        x[(nbits - 1) / LIMB_BITS] = 1 << ((nbits - 1) % LIMB_BITS);
        // The modulus may be secret (an RSA prime for the CRT): the doubling and the conditional subtraction are
        // masked, so the sequence of subtractions, which is the binary expansion of `R / n`, is not visible in time.
        let double_mod = |x: &mut Vec<u64>| {
            let mut carry = 0u64;
            for l in x.iter_mut() {
                let next = *l >> 63;
                *l = (*l << 1) | carry;
                carry = next;
            }
            let mut diff = vec![0u64; k + 1];
            let mut borrow = 0u64;
            for (j, d) in diff.iter_mut().enumerate() {
                let (d1, b1) = x[j].overflowing_sub(n.get(j).copied().unwrap_or(0));
                let (d2, b2) = d1.overflowing_sub(borrow);
                *d = d2;
                borrow = u64::from(b1 | b2);
            }
            // keep the difference unless it borrowed
            let mask = core::hint::black_box(borrow.wrapping_sub(1));
            for (l, d) in x.iter_mut().zip(diff.iter()) {
                *l = (*d & mask) | (*l & !mask);
            }
            ct::zeroize_u64(&mut diff);
        };
        for _ in 0..k * LIMB_BITS - (nbits - 1) {
            double_mod(&mut x);
        }
        let one = x[..k].to_vec();
        for _ in 0..LIMB_BITS {
            double_mod(&mut x);
        }
        let two64 = x[..k].to_vec();
        let mut mont = Self {
            n,
            k,
            n0inv,
            rr: Vec::new(),
            one,
        };
        // `R^2 mod n` is the Montgomery form of `(2^64)^k = R`: raise the Montgomery form of `2^64` to the
        // power `k` by square-and-multiply, `O(log k)` products. The modulus is public.
        let mut scratch = vec![0u64; 3 * k + 2];
        let mut acc = two64.clone();
        let mut tmp = vec![0u64; k];
        for i in (0..usize::BITS - k.leading_zeros() - 1).rev() {
            mont.sqr(&acc, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
            if (k >> i) & 1 == 1 {
                mont.mul(&acc, &two64, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        mont.rr = acc;
        Ok(mont)
    }

    #[allow(clippy::many_single_char_names)] // the CIOS algorithm's own notation
    /// Montgomery product `a * b / R mod n` (CIOS), with a branch-free final subtraction. `a`, `b` and `out`
    /// are `k` limbs and `out` must not alias them; `scratch` is at least `3 k + 2` limbs and is clobbered, so
    /// no product allocates.
    fn mul(&self, a: &[u64], b: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        #[cfg(test)]
        crate::mont::trace::event(7);
        let k = self.k;
        let (t, diff) = scratch[..2 * k + 2].split_at_mut(k + 2);
        t.fill(0);
        for &ai in a {
            let mut carry = 0u64;
            for (tj, &bj) in t.iter_mut().zip(b) {
                let v = u128::from(*tj) + u128::from(ai) * u128::from(bj) + u128::from(carry);
                *tj = lo(v);
                carry = hi(v);
            }
            let v = u128::from(t[k]) + u128::from(carry);
            t[k] = lo(v);
            t[k + 1] = hi(v);
            let m = t[0].wrapping_mul(self.n0inv);
            let v = u128::from(t[0]) + u128::from(m) * u128::from(self.n[0]);
            let mut carry = hi(v);
            for j in 1..k {
                let v =
                    u128::from(t[j]) + u128::from(m) * u128::from(self.n[j]) + u128::from(carry);
                t[j - 1] = lo(v);
                carry = hi(v);
            }
            let v = u128::from(t[k]) + u128::from(carry);
            t[k - 1] = lo(v);
            t[k] = t[k + 1] + hi(v);
        }
        // t < 2n: subtract n once, keeping the subtraction iff t >= n, with masks.
        let mut borrow = 0u64;
        for j in 0..k {
            let (d1, b1) = t[j].overflowing_sub(self.n[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        let keep_diff = t[k] | (borrow ^ 1);
        let mask = core::hint::black_box(keep_diff.wrapping_neg());
        for j in 0..k {
            out[j] = (diff[j] & mask) | (t[j] & !mask);
        }
    }

    /// Montgomery square `a * a / R mod n`: the off-diagonal products are computed once and doubled, then
    /// one word-by-word reduction. Same contract as [`Mont::mul`]; `scratch` is at least `3 k + 2` limbs.
    #[allow(clippy::many_single_char_names)] // the algorithm's own notation
    fn sqr(&self, a: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        #[cfg(test)]
        crate::mont::trace::event(8);
        let k = self.k;
        let (t, diff) = scratch[..=3 * k].split_at_mut(2 * k + 1);
        t.fill(0);
        for i in 0..k {
            let mut carry = 0u64;
            for j in i + 1..k {
                let v =
                    u128::from(t[i + j]) + u128::from(a[i]) * u128::from(a[j]) + u128::from(carry);
                t[i + j] = lo(v);
                carry = hi(v);
            }
            t[i + k] = carry;
        }
        let mut top = 0u64;
        for x in &mut t[..2 * k] {
            let next = *x >> 63;
            *x = (*x << 1) | top;
            top = next;
        }
        let mut carry = 0u64;
        for i in 0..k {
            let sq = u128::from(a[i]) * u128::from(a[i]);
            let v = u128::from(t[2 * i]) + u128::from(lo(sq)) + u128::from(carry);
            t[2 * i] = lo(v);
            let v = u128::from(t[2 * i + 1]) + u128::from(hi(sq)) + u128::from(hi(v));
            t[2 * i + 1] = lo(v);
            carry = hi(v);
        }
        // Reduction: add `m_i * n << (64 i)` for each limb; the carry out of the top limb lands in t[2k].
        for i in 0..k {
            let m = t[i].wrapping_mul(self.n0inv);
            let mut carry = 0u64;
            for (tj, &nj) in t[i..i + k].iter_mut().zip(&self.n) {
                let v = u128::from(*tj) + u128::from(m) * u128::from(nj) + u128::from(carry);
                *tj = lo(v);
                carry = hi(v);
            }
            for x in &mut t[i + k..=2 * k] {
                let v = u128::from(*x) + u128::from(carry);
                *x = lo(v);
                carry = hi(v);
            }
        }
        let mut borrow = 0u64;
        for j in 0..k {
            let (d1, b1) = t[k + j].overflowing_sub(self.n[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        let keep_diff = t[2 * k] | (borrow ^ 1);
        let mask = core::hint::black_box(keep_diff.wrapping_neg());
        for j in 0..k {
            out[j] = (diff[j] & mask) | (t[k + j] & !mask);
        }
    }

    /// `(a + b) mod n` for reduced `a` and `b` of `k` limbs, with a branch-free final subtraction (works on the
    /// Montgomery forms, which are residues like any other).
    #[allow(clippy::many_single_char_names)] // limb arithmetic
    fn add(&self, a: &[u64], b: &[u64], out: &mut [u64]) {
        #[cfg(test)]
        crate::mont::trace::event(10);
        let k = self.k;
        let mut t = Secret::new(vec![0u64; k + 1]);
        let mut carry = 0u64;
        for j in 0..k {
            let v = u128::from(a[j]) + u128::from(b[j]) + u128::from(carry);
            t[j] = lo(v);
            carry = hi(v);
        }
        t[k] = carry;
        let mut diff = Secret::new(vec![0u64; k]);
        let mut borrow = 0u64;
        for j in 0..k {
            let (d1, b1) = t[j].overflowing_sub(self.n[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        let keep_diff = t[k] | (borrow ^ 1);
        let mask = core::hint::black_box(keep_diff.wrapping_neg());
        for j in 0..k {
            out[j] = (diff[j] & mask) | (t[j] & !mask);
        }
    }

    /// `[1, x, x^2, ..., x^15]` in the Montgomery domain, as one flat `16 k`-limb vector.
    fn window_table(&self, x: &[u64], scratch: &mut [u64]) -> Vec<u64> {
        let k = self.k;
        let mut table = vec![0u64; 16 * k];
        table[..k].copy_from_slice(&self.one);
        table[k..2 * k].copy_from_slice(x);
        let mut tmp = Secret::new(vec![0u64; k]);
        for i in 2..16 {
            self.mul(&table[(i - 1) * k..i * k], x, &mut tmp, scratch);
            table[i * k..(i + 1) * k].copy_from_slice(&tmp);
        }
        table
    }

    /// Into the Montgomery domain; `x` must be reduced.
    fn to_mont(&self, x: &Uint, scratch: &mut [u64]) -> Vec<u64> {
        let mut padded = Secret::new(vec![0u64; self.k]);
        padded[..x.limbs.len()].copy_from_slice(&x.limbs);
        self.to_mont_limbs(&padded, scratch)
    }

    /// Into the Montgomery domain from big-endian octets (at most `8 k` of them) of a value the caller has already
    /// checked to be below the modulus, through a limb guard: no `Uint`, so no trimming of the value.
    fn octets_to_mont(&self, octets: &[u8], scratch: &mut [u64]) -> Vec<u64> {
        let mut padded = Secret::new(vec![0u64; self.k]);
        for (i, byte) in octets.iter().rev().enumerate() {
            padded[i / 8] |= u64::from(*byte) << (8 * (i % 8));
        }
        self.to_mont_limbs(&padded, scratch)
    }

    /// Into the Montgomery domain from exactly `k` limbs (no `Uint`, so no trimming of the value).
    fn to_mont_limbs(&self, x: &[u64], scratch: &mut [u64]) -> Vec<u64> {
        let mut out = vec![0u64; self.k];
        self.mul(x, &self.rr, &mut out, scratch);
        out
    }

    /// The plain residue modulo `n` of the little-endian number `x` (any number of limbs), as exactly `k` limbs, with
    /// a trip count set by the lengths only: the Horner pass of `reduce_wide` (`bignum/crt.rs`, written for the
    /// secret prime of the RSA CRT) and one product out of the Montgomery domain.
    fn rem_fixed(&self, x: &[u64]) -> Secret<Vec<u64>> {
        let mut scratch = Secret::new(vec![0u64; 3 * self.k + 2]);
        let acc = self.reduce_wide(x, &mut scratch);
        Secret::new(self.finish_fixed(&acc, &mut scratch))
    }

    /// Out of the Montgomery domain, as exactly `k` limbs (leading zero limbs kept).
    fn finish_fixed(&self, x: &[u64], scratch: &mut [u64]) -> Vec<u64> {
        let mut one = vec![0u64; self.k];
        one[0] = 1;
        let mut out = vec![0u64; self.k];
        self.mul(x, &one, &mut out, scratch);
        out
    }

    /// Out of the Montgomery domain.
    fn finish(&self, x: &[u64], scratch: &mut [u64]) -> Result<Uint> {
        Uint::from_limbs(self.finish_fixed(x, scratch))
    }
}

/// The numbers a Miller-Rabin round needs: `n - 1 = d * 2^a` with `d` odd.
struct MrSetup {
    n_minus_1: Uint,
    a: usize,
    d: Uint,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::many_single_char_names)] // RSA notation
    use super::*;

    /// `2^61 - 1` and `2^89 - 1` are prime: a 150-bit modulus of three limbs whose RSA exponent pair is
    /// computed here with the (variable-time, public-value) `mod_inverse`, so no outside tool is involved.
    fn key() -> (Uint, Uint, Uint) {
        let one = Uint::one();
        let p = Uint::one().shl(61).unwrap().sub(&one).unwrap();
        let q = Uint::one().shl(89).unwrap().sub(&one).unwrap();
        let n = p.mul(&q).unwrap();
        let phi = p.sub(&one).unwrap().mul(&q.sub(&one).unwrap()).unwrap();
        let e = Uint::from_u64(65537);
        let d = e.mod_inverse(&phi).unwrap();
        (n, e, d)
    }

    #[test]
    fn the_private_block_has_fixed_width_and_keeps_leading_zeros() {
        let (n, e, d) = key();
        let len = n.bits().div_ceil(8);
        assert_eq!(len, 19);
        // A small message: the result has two zero limbs on top and several zero octets in front.
        let m = Uint::from_u64(0x0102_0304_0506);
        let c = m.mod_exp(&e, &n).unwrap();
        let block = c.rsa_private_block(&d, &e, &n).unwrap();
        let mut want = vec![0u8; len - 6];
        want.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
        assert_eq!(&**block, &want);
        // Agrees with the variable-time public path on a full-width message too.
        let m2 = n.sub(&Uint::from_u64(12345)).unwrap();
        let c2 = m2.mod_exp(&e, &n).unwrap();
        let block2 = c2.rsa_private_block(&d, &e, &n).unwrap();
        assert_eq!(&**block2, &m2.to_be_bytes_padded(len).unwrap());
    }

    #[test]
    fn the_private_block_reports_a_failed_self_check_and_bad_inputs() {
        let (n, e, d) = key();
        let c = Uint::from_u64(0xdead_beef);
        // A wrong public exponent: the re-check cannot reproduce `c`.
        assert!(c.rsa_private_block(&d, &Uint::from_u64(65539), &n).is_err());
        // Not reduced.
        assert!(n.rsa_private_block(&d, &e, &n).is_err());
        // An exponent wider than the modulus.
        let wide = n.shl(1).unwrap();
        assert!(c.rsa_private_block(&wide, &e, &n).is_err());
    }

    #[test]
    fn a_short_exponent_works_without_a_reallocation_copy() {
        // `d` has one limb, the modulus three: the exponent copy is allocated at its final width.
        let (n, _, _) = key();
        let base = Uint::from_u64(0x1234_5678_9abc);
        let exp = Uint::from_u64(0xffff_fff1);
        assert_eq!(
            base.mod_exp_secret(&exp, &n).unwrap(),
            base.mod_exp(&exp, &n).unwrap()
        );
    }

    /// The ladder's exponent copy, window table, base, selected entry, accumulator, spare accumulator and
    /// scratch space, and the result, are all in guards (`secret_pow`), plus the padded base in `to_mont` and
    /// the scratch product of `window_table`.
    /// `rsa_private_block` adds the re-check's scratch, padded input, base, accumulators, the re-encrypted
    /// block, and the result bytes. A guard removed from either lowers the count.
    #[test]
    fn the_secret_exponentiation_wipes_every_intermediate() {
        let (n, e, d) = key();
        let c = Uint::from_u64(0xdead_beef);
        let before = ct::observe::nonzero_drops();
        let _ = c.mod_exp_secret(&d, &n).unwrap();
        let ladder = ct::observe::nonzero_drops() - before;
        // e, scratch, base, table, sel, acc, tmp, result, `to_mont`'s padded base and `window_table`'s product.
        assert_eq!(ladder, 10);
        let before = ct::observe::nonzero_drops();
        let block = c.rsa_private_block(&d, &e, &n).unwrap();
        let all = ct::observe::nonzero_drops() - before;
        // the ladder's 10 (its result is the `m` limbs, dropped inside), then scratch, padded, base, acc, tmp,
        // back, back_bytes; the output block is still alive.
        assert_eq!(all, 10 + 7);
        let live = block.iter().any(|&b| b != 0);
        assert!(live);
        let before = ct::observe::nonzero_drops();
        drop(block);
        assert_eq!(ct::observe::nonzero_drops() - before, 1, "the result block");
    }

    /// The Montgomery products, squarings and table selects `secret_pow` and `rsa_private_block` perform, as a
    /// count and a hash of their order, are the same for every exponent and every base: weight 0, weight 1,
    /// all ones, a single top bit, alternating bits and a scatter, against bases 0, 1, 2, `n - 1` and a
    /// scatter. A secret-dependent skipped multiplication or select changes the trace. The control is the
    /// public-exponent `mod_exp`, whose trace does depend on its exponent, so the probe can see a difference.
    #[test]
    fn secret_exponentiation_performs_the_same_operations_for_every_secret() {
        use crate::mont::trace;
        let (n, e, d) = key();
        let top = n.bits() - 1;
        let all_ones = Uint::one().shl(top).unwrap().sub(&Uint::one()).unwrap();
        let exps = [
            Uint::zero(),
            Uint::one(),
            Uint::from_u64(2),
            Uint::from_u64(0xf),
            Uint::from_u64(0xaaaa_aaaa_aaaa_aaaa),
            Uint::one().shl(top - 1).unwrap(),
            all_ones,
            d.clone(),
        ];
        let bases = [
            Uint::zero(),
            Uint::one(),
            Uint::from_u64(2),
            n.sub(&Uint::one()).unwrap(),
            Uint::from_u64(0xdead_beef_0bad_cafe).shl(40).unwrap(),
        ];
        let (reference, _) = trace::of(|| bases[2].mod_exp_secret(&exps[1], &n).unwrap());
        assert!(
            reference.0 > 4 * 37,
            "the trace must see the ladder: {reference:?}"
        );
        for x in &bases {
            for ex in &exps {
                let (t, _) = trace::of(|| x.mod_exp_secret(ex, &n).unwrap());
                assert_eq!(t, reference, "exponent {ex:?} base {x:?}");
            }
        }
        // The RSA private block: the ladder, the re-check over the public exponent, the encoding.
        let (reference, _) = trace::of(|| bases[2].rsa_private_block(&d, &e, &n));
        for x in [&bases[1], &bases[3], &bases[4]] {
            // Only a value that is a valid private-operation input matters here: a self-check failure is the
            // same trace as a success, because the check runs to its end either way.
            let (t, _) = trace::of(|| x.rsa_private_block(&d, &e, &n));
            assert_eq!(t, reference, "base {x:?}");
        }
        // Control: the public path does different work for different exponents.
        let b = Uint::from_u64(3);
        let (t_low, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0x10001), &n).unwrap());
        let (t_high, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0xffff_ffff), &n).unwrap());
        assert_ne!(t_low, t_high);
    }

    #[test]
    fn a_zero_base_modulus_with_no_exponent_bits_is_refused() {
        let base = Uint::from_u64(2);
        assert!(
            base.mod_exp_secret_bits(&Uint::zero(), 0, &Uint::from_u64(5))
                .is_err()
        );
    }

    /// `2^89 - 1`, a Mersenne prime of two limbs, as the DSA order of the tests below.
    fn q89() -> Uint {
        Uint::one().shl(89).unwrap().sub(&Uint::one()).unwrap()
    }

    /// The DSA scalar `k^-1 (h + x r) mod q` against the definition computed with the variable-time operations, over
    /// every shape of operand, and the inputs it refuses.
    #[test]
    fn the_dsa_scalar_matches_the_definition() {
        let oct = |u: &Uint| u.to_be_bytes_padded(12).unwrap();
        let q = q89();
        let big = q.sub(&Uint::one()).unwrap();
        let shapes = [
            Uint::one(),
            Uint::from_u64(2),
            Uint::from_u64(0xdead_beef_0bad_cafe),
            Uint::one().shl(64).unwrap(),
            Uint::one().shl(88).unwrap(),
            big.clone(),
            big.sub(&Uint::one()).unwrap(),
        ];
        for k in &shapes {
            for x in &shapes {
                for (r, h) in [
                    (Uint::one(), Uint::zero()),
                    (big.clone(), big.clone()),
                    (Uint::from_u64(12345), Uint::one().shl(70).unwrap()),
                ] {
                    let got = Uint::dsa_sign_s(&oct(k), &oct(x), &r, &h, &q).unwrap();
                    let want = k
                        .mod_inverse(&q)
                        .unwrap()
                        .mod_mul(
                            &h.add(&x.mod_mul(&r, &q).unwrap()).unwrap().rem(&q).unwrap(),
                            &q,
                        )
                        .unwrap();
                    assert_eq!(**got, want.to_be_bytes_padded(12).unwrap());
                }
            }
        }
        let one = Uint::one();
        let o1 = oct(&one);
        // refusals: a public operand not below q, a secret one wider than q, q below 3, an even q, a composite q (no
        // inverse, caught by the check)
        assert!(Uint::dsa_sign_s(&o1, &o1, &q, &one, &q).is_err());
        assert!(Uint::dsa_sign_s(&o1, &o1, &one, &q, &q).is_err());
        assert!(Uint::dsa_sign_s(&[1; 17], &o1, &one, &one, &q).is_err());
        assert!(Uint::dsa_sign_s(&o1, &[1; 17], &one, &one, &q).is_err());
        assert!(Uint::dsa_sign_s(&o1, &o1, &one, &one, &Uint::from_u64(2)).is_err());
        assert!(Uint::dsa_sign_s(&o1, &o1, &one, &one, &Uint::from_u64(8)).is_err());
        let composite = Uint::from_u64(91);
        let err = Uint::dsa_sign_s(&[5], &o1, &one, &one, &composite);
        assert!(err.is_err(), "a composite order has no Fermat inverse");
        // k = 0 has no inverse either
        assert!(Uint::dsa_sign_s(&[0; 12], &o1, &one, &one, &q).is_err());
    }

    /// The Montgomery products, squarings and modular additions of the DSA scalar are the same for every nonce, key,
    /// `r` and `h`; the inverse is Fermat's with the public exponent `q - 2`. The control is the public `mod_exp`.
    #[test]
    fn the_dsa_scalar_performs_the_same_operations_for_every_secret() {
        use crate::mont::trace;
        let oct = |u: &Uint| u.to_be_bytes_padded(12).unwrap();
        let q = q89();
        let big = q.sub(&Uint::one()).unwrap();
        let shapes = [
            Uint::one(),
            Uint::from_u64(2),
            Uint::from_u64(0xaaaa_aaaa_aaaa_aaaa),
            Uint::one().shl(88).unwrap(),
            big.clone(),
            big.sub(&Uint::one()).unwrap(),
        ];
        let (reference, _) = trace::of(|| {
            Uint::dsa_sign_s(
                &oct(&shapes[2]),
                &oct(&shapes[3]),
                &shapes[0],
                &shapes[1],
                &q,
            )
            .unwrap()
        });
        assert!(
            reference.0 > 100,
            "the trace must see the inversion: {reference:?}"
        );
        for k in &shapes {
            for x in &shapes {
                for (r, h) in [
                    (&shapes[0], &shapes[4]),
                    (&shapes[4], &shapes[0]),
                    (&shapes[3], &shapes[3]),
                ] {
                    let (t, _) =
                        trace::of(|| Uint::dsa_sign_s(&oct(k), &oct(x), r, h, &q).unwrap());
                    assert_eq!(t, reference, "k {k:?} x {x:?}");
                }
            }
        }
        let b = Uint::from_u64(3);
        let (low, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0x10001), &q).unwrap());
        let (high, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0xffff_ffff), &q).unwrap());
        assert_ne!(low, high, "control");
    }

    /// Every intermediate that holds the nonce, the key or a value derived from them is in a guard that wipes it:
    /// the scratch space, the four Montgomery forms, `x r`, the sum, the running power, the spare, `s`, the two
    /// encodings of the check, `s` out of the domain, the padded operand of each `to_mont` (four), and the
    /// temporaries of the modular addition (two). A guard removed from the code lowers the count.
    #[test]
    fn the_dsa_scalar_wipes_every_intermediate() {
        let q = q89();
        let (k, x) = (
            Uint::from_u64(0x1234_5678_9abc),
            Uint::from_u64(0x0fed_cba9_8765),
        );
        let (k, x) = (
            k.to_be_bytes_padded(12).unwrap(),
            x.to_be_bytes_padded(12).unwrap(),
        );
        let (r, h) = (Uint::from_u64(0x1111), Uint::from_u64(0x2222));
        let before = ct::observe::nonzero_drops();
        let s = Uint::dsa_sign_s(&k, &x, &r, &h, &q).unwrap();
        let all = ct::observe::nonzero_drops() - before;
        // scratch, km, xm, rm, hm, xr, sum, acc, tmp, s_m, want, got, plain: 13; four `to_mont` padded copies; the
        // addition's `t` and `diff`; the result guard is returned and still alive
        assert_eq!(all, 13 + 4 + 2);
        let before = ct::observe::nonzero_drops();
        drop(s);
        assert_eq!(ct::observe::nonzero_drops() - before, 1, "the result");
    }

    /// Moduli of one, two and three limbs (odd, with a top limb that is full, half and a single bit), and dividends of
    /// every shape, for the fixed-width reduction.
    fn rem_cases() -> (Vec<Uint>, Vec<Uint>) {
        let moduli = vec![
            Uint::from_u64(3),
            Uint::from_u64(0xffff_ffff_ffff_ffc5),
            q89(),
            Uint::one().shl(127).unwrap().sub(&Uint::one()).unwrap(),
            Uint::one().shl(128).unwrap().add(&Uint::one()).unwrap(),
            Uint::one()
                .shl(150)
                .unwrap()
                .sub(&Uint::from_u64(3))
                .unwrap(),
        ];
        let mut dividends = vec![Uint::zero(), Uint::one(), Uint::from_u64(u64::MAX)];
        // a pseudo-random sequence of widths 1 to 6 limbs, plus all-ones and a single high bit
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in 1..=6usize {
            for _ in 0..3 {
                let mut limbs = Vec::new();
                for _ in 0..len {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    limbs.push(state);
                }
                dividends.push(Uint::from_limbs(limbs).unwrap());
            }
            dividends.push(Uint::one().shl(64 * len - 1).unwrap());
            dividends.push(
                Uint::one()
                    .shl(64 * len)
                    .unwrap()
                    .sub(&Uint::one())
                    .unwrap(),
            );
        }
        (moduli, dividends)
    }

    /// The fixed-width Montgomery reduction against the long division, for every modulus and dividend of the shapes
    /// above, at the natural width of the dividend and at wider ones (zero extension), including a dividend that is
    /// a multiple of the modulus, one below it, and one equal to it.
    #[test]
    fn the_fixed_width_reduction_matches_long_division() {
        let (moduli, mut dividends) = rem_cases();
        for m in &moduli {
            dividends.push(m.clone());
            dividends.push(m.sub(&Uint::one()).unwrap());
            dividends.push(m.mul(m).unwrap());
            dividends.push(m.mul(&Uint::from_u64(0xabcd_ef12_3456_789a)).unwrap());
        }
        for m in &moduli {
            for w in &dividends {
                let want = w.rem(m).unwrap();
                let natural = w.limbs.len().max(1);
                for width in [natural, natural + 1, natural + 5] {
                    assert_eq!(
                        w.rem_odd_fixed_width(m, width).unwrap(),
                        want,
                        "{w:?} mod {m:?} at {width} limbs"
                    );
                }
            }
        }
        // refusals: an even modulus, a modulus of one, a dividend wider than the stated width
        let w = Uint::one().shl(130).unwrap();
        assert!(w.rem_odd_fixed_width(&Uint::from_u64(10), 3).is_err());
        assert!(w.rem_odd_fixed_width(&Uint::one(), 3).is_err());
        assert!(w.rem_odd_fixed_width(&Uint::from_u64(7), 2).is_err());
    }

    /// `(g^k mod p) mod q` of the DSA `r` against the variable-time definition.
    #[test]
    fn the_dsa_r_matches_the_definition() {
        let p = Uint::one().shl(127).unwrap().sub(&Uint::one()).unwrap();
        let q = q89();
        let g = Uint::from_u64(0x1234_5678_9abc_def1);
        for k in [1u64, 2, 3, 0xdead_beef, 0x7fff_ffff_ffff_ffff] {
            let exp = Uint::from_u64(k).to_be_bytes_padded(11).unwrap();
            let want = g.mod_exp(&Uint::from_u64(k), &p).unwrap().rem(&q).unwrap();
            assert_eq!(g.mod_exp_secret_octets_rem(&exp, 88, &p, &q).unwrap(), want);
        }
    }

    /// The Montgomery operations of the reduction depend on the widths only: every dividend of one width, zero and
    /// all-ones and a multiple of the modulus included, gives the same trace. Control: a wider dividend gives a
    /// different trace (the recorder does see the work).
    #[test]
    fn the_fixed_width_reduction_performs_the_same_operations_for_every_value() {
        use crate::mont::trace;
        let (moduli, dividends) = rem_cases();
        for m in &moduli {
            let (reference, _) = trace::of(|| Uint::zero().rem_odd_fixed_width(m, 6).unwrap());
            assert!(
                reference.0 >= 3,
                "the recorder saw the products: {reference:?}"
            );
            let mut values = dividends.clone();
            values.push(m.mul(m).unwrap());
            values.push(m.clone());
            for w in values.iter().filter(|w| w.limbs.len() <= 6) {
                let (t, _) = trace::of(|| w.rem_odd_fixed_width(m, 6).unwrap());
                assert_eq!(t, reference, "{w:?} mod {m:?}");
            }
            let (wider, _) = trace::of(|| Uint::zero().rem_odd_fixed_width(m, 12).unwrap());
            assert_ne!(wider, reference, "control: more limbs, more work");
        }
    }

    /// Miller-Rabin: primes of every shape pass, composites fail, and a strong pseudoprime to base 2 is caught by the
    /// derived bases.
    #[test]
    fn miller_rabin_separates_primes_from_composites() {
        let p127 = Uint::one().shl(127).unwrap().sub(&Uint::one()).unwrap();
        for prime in [
            2u64,
            3,
            5,
            97,
            101,
            65537,
            2_147_483_647,
            0xffff_ffff_ffff_ffc5,
        ] {
            assert!(Uint::from_u64(prime).is_probable_prime(8), "{prime}");
        }
        assert!(p127.is_probable_prime(8));
        assert!(q89().is_probable_prime(8));
        for composite in [
            0u64,
            1,
            4,
            9,
            91,
            561,
            1105,
            41041,
            825_265,
            3_215_031_751,
            0xffff_ffff_ffff_ffc7,
        ] {
            assert!(
                !Uint::from_u64(composite).is_probable_prime(8),
                "{composite}"
            );
        }
        // the product of two primes of 64 bits, and 2^128 + 1 = 59649589127497217 * 5704689200685129054721
        let semiprime = Uint::from_u64(0xffff_ffff_ffff_ffc5)
            .mul(&Uint::from_u64(0xffff_ffff_ffff_ffa3))
            .unwrap();
        assert!(!semiprime.is_probable_prime(8));
        assert!(
            !Uint::one()
                .shl(128)
                .unwrap()
                .add(&Uint::one())
                .unwrap()
                .is_probable_prime(8)
        );
        // 42799 = 127 * 337 and 49141 = 157 * 313 are strong pseudoprimes to base 2 with no factor below 100: one round
        // (base 2) accepts them, the derived bases refuse them
        for n in [42799u64, 49141] {
            let n = Uint::from_u64(n);
            assert!(n.is_probable_prime(1), "{n:?}");
            assert!(!n.is_probable_prime(8), "{n:?}");
        }
    }

    /// The fixed-width compare and zero test: against `Ord` on every pair of one and two octets, and on lengths
    /// that differ only in the last octet.
    #[test]
    fn the_fixed_width_compare_agrees_with_the_order() {
        for a in 0u16..=0x1ff {
            for b in [
                0u16,
                1,
                0x7f,
                0x80,
                0xff,
                0x100,
                0x101,
                0x1ff,
                0xabc & 0x1ff,
            ] {
                let (ab, bb) = (a.to_be_bytes(), b.to_be_bytes());
                assert_eq!(ct_lt_be(&ab, &bb), a < b, "{a} < {b}");
                assert_eq!(ct_lt_be(&ab[1..], &bb[1..]), (a & 0xff) < (b & 0xff));
            }
            assert_eq!(ct_is_zero_be(&a.to_be_bytes()), a == 0);
        }
        assert!(!ct_lt_be(&[], &[]));
        assert!(ct_is_zero_be(&[]));
        assert!(ct_lt_be(
            &[0, 0, 0, 0, 0, 0, 0, 1],
            &[0, 0, 0, 0, 0, 0, 0, 2]
        ));
        assert!(!ct_lt_be(
            &[1, 0, 0, 0, 0, 0, 0, 0],
            &[0, 255, 255, 255, 255, 255, 255, 255]
        ));
    }

    /// The candidate test of SP 800-56A 5.6.1.1.4: the width, the masking, the bound `M - 2` for `M = q` and for `M = 2^bits`,
    /// and the increment with its carry.
    #[test]
    fn a_private_candidate_is_masked_tested_and_incremented() {
        let q = Uint::from_u64(0x0100_0000_000b); // 41 bits
        let run = |bytes: &[u8], bits: usize| -> Result<Vec<u8>> {
            let mut c = bytes.to_vec();
            private_candidate(&mut c, bits, &q)?;
            Ok(c)
        };
        // 41 bits: six octets, the top seven bits of the first masked off
        assert_eq!(run(&[0, 0, 0, 0, 0, 0], 41).unwrap(), [0, 0, 0, 0, 0, 1]);
        assert_eq!(
            run(&[0xfe, 0, 0, 0, 0, 0], 41).unwrap(),
            [0, 0, 0, 0, 0, 1],
            "masked: bit 40 is clear"
        );
        // c = q - 2 is the largest accepted; q - 1 is not
        let q_minus_2 = [0x01, 0, 0, 0, 0, 0x09];
        assert_eq!(run(&q_minus_2, 41).unwrap(), [0x01, 0, 0, 0, 0, 0x0a]);
        assert!(run(&[0x01, 0, 0, 0, 0, 0x0a], 41).is_err());
        assert!(run(&[0x01, 0xff, 0xff, 0xff, 0xff, 0xff], 41).is_err());
        // a carry through several octets
        let wide = Uint::one().shl(100).unwrap();
        let mut c = [
            0u8, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        private_candidate(&mut c, 100, &wide).unwrap();
        assert_eq!(
            c,
            [0, 0, 0x1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "2^80 - 1 plus one"
        );
        // M = 2^bits for a shorter width: c may be 2^bits - 2, not 2^bits - 1
        let mut c = [0x7f];
        private_candidate(&mut c, 7, &q).unwrap_err();
        let mut c = [0x7e];
        private_candidate(&mut c, 7, &q).unwrap();
        assert_eq!(c, [0x7f]);
        // widths
        assert!(run(&[0; 5], 41).is_err());
        assert!(run(&[0; 6], 0).is_err());
        assert!(run(&[0; 7], 42).is_err(), "wider than q");
    }
}

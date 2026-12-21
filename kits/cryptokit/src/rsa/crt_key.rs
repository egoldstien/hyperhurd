//! Private keys from the Chinese-remainder components of RFC 8017 section 3.2, and the recovery of those components from
//! `(n, e, d)` (NIST SP 800-56B Rev. 2 appendix C.1).
//!
//! Importing a key checks its arithmetic with the variable-time [`Uint`] operations: the checks run once, on a key the
//! caller already holds, and are not part of the private operation, whose constant-time discipline is in
//! `bignum::crt`. Primality of `p` and `q` is **not** tested here (it costs a full key generation): a composite
//! "prime" makes the re-check of the private operation fail (in all but contrived cases), and a failed re-check releases nothing.

// RSA notation: `n`, `e`, `d`, `p`, `q` are the names of RFC 8017.
#![allow(clippy::many_single_char_names)]

use super::{CrtParts, RsaPrivateKey, RsaPublicKey};
use crate::bignum::Uint;
use crate::error::{Error, Result};

const BAD: Error = Error::Invalid("rsa crt components are inconsistent");

/// `gcd(a, b)` by Euclid's algorithm. Variable time: for the key-import checks only.
fn gcd(a: &Uint, b: &Uint) -> Result<Uint> {
    let (mut a, mut b) = (a.clone(), b.clone());
    while !b.is_zero() {
        let r = a.rem(&b)?;
        a = b;
        b = r;
    }
    Ok(a)
}

impl RsaPrivateKey {
    /// Build from `e` and the Chinese-remainder components, all big-endian: `n = p q` is computed. `dp` is `d mod (p -
    /// 1)`, `dq` is `d mod (q - 1)` and `qinv` is `q ^ -1 mod p` (the `exponent1`, `exponent2` and `coefficient` of a
    /// PKCS #1 `RSAPrivateKey`; this crate parses no ASN.1). A key built this way has no `d`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `p` or `q` is even or below 3 or `p == q`, when `e * dp` is not 1 modulo `p - 1` (or `e *
    /// dq` modulo `q - 1`), when `q * qinv` is not 1 modulo `p`, or for a modulus or exponent [`RsaPublicKey::new`]
    /// refuses; [`Error::TooLong`] for oversized integers.
    pub fn from_crt_be_bytes(
        e: &[u8],
        p: &[u8],
        q: &[u8],
        dp: &[u8],
        dq: &[u8],
        qinv: &[u8],
    ) -> Result<Self> {
        let parts = CrtParts {
            p: Uint::from_be_bytes(p)?,
            q: Uint::from_be_bytes(q)?,
            dp: Uint::from_be_bytes(dp)?,
            dq: Uint::from_be_bytes(dq)?,
            qinv: Uint::from_be_bytes(qinv)?,
        };
        Self::from_parts(Uint::from_be_bytes(e)?, parts, None)
    }

    /// Build from everything a PKCS #1 `RSAPrivateKey` holds: `n`, `e`, `d` and the components. The components are
    /// checked against `n` and `d` as well as against each other, and the private operations use the components.
    ///
    /// # Errors
    ///
    /// As [`RsaPrivateKey::from_crt_be_bytes`]; also when `p q != n`, or `dp` or `dq` is not `d` reduced.
    #[allow(
        clippy::too_many_arguments,
        reason = "the eight fields of RSAPrivateKey"
    )]
    pub fn from_components_be_bytes(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        p: &[u8],
        q: &[u8],
        dp: &[u8],
        dq: &[u8],
        qinv: &[u8],
    ) -> Result<Self> {
        let n = Uint::from_be_bytes(n)?;
        let d = Uint::from_be_bytes(d)?;
        let parts = CrtParts {
            p: Uint::from_be_bytes(p)?,
            q: Uint::from_be_bytes(q)?,
            dp: Uint::from_be_bytes(dp)?,
            dq: Uint::from_be_bytes(dq)?,
            qinv: Uint::from_be_bytes(qinv)?,
        };
        let key = Self::from_parts(Uint::from_be_bytes(e)?, parts, Some(d))?;
        if key.public.n != n {
            return Err(Error::Invalid("rsa modulus is not p times q"));
        }
        Ok(key)
    }

    /// Build from `(n, e, d)` and recover `p` and `q` (SP 800-56B Rev. 2 appendix C.1) so that the private operations
    /// take the Chinese-remainder path and its fault check. The "random" integer `g` of the recovery is the sequence
    /// 2, 3, 4, ... (they need not be secret, and the probability that a value reveals the factors is at least one half
    /// for a random `g`; for a modulus that is not a product of two primes, or an inconsistent `d`, none does).
    ///
    /// Variable time, on a secret `d`: it is a one-time import step, as the checks of the other constructors are.
    ///
    /// # Errors
    ///
    /// As [`RsaPrivateKey::from_be_bytes`]; [`Error::Invalid`] ("prime factors not found") when no value of `g` reveals
    /// a factor.
    pub fn from_be_bytes_with_factors(n: &[u8], e: &[u8], d: &[u8]) -> Result<Self> {
        let key = Self::from_be_bytes(n, e, d)?;
        key.with_factors_recovered()
    }

    /// This key with `p` and `q` recovered from `(n, e, d)` and the private operations switched to them (the key must
    /// hold `d`).
    ///
    /// # Errors
    ///
    /// As [`RsaPrivateKey::from_be_bytes_with_factors`].
    pub fn with_factors_recovered(self) -> Result<Self> {
        let Some(d) = &self.d else {
            return Ok(self);
        };
        let n = &self.public.n;
        let one = Uint::one();
        // m = d e - 1 = 2^t r, with r odd
        let m = d.mul(&self.public.e)?.sub(&one)?;
        if m.is_zero() {
            return Err(BAD);
        }
        let mut t = 0usize;
        while !m.bit(t) {
            t += 1;
        }
        let r = m.shr(t);
        let n_minus_1 = n.sub(&one)?;
        for g in 2u64..102 {
            let mut y = Uint::from_u64(g).mod_exp(&r, n)?;
            if y.is_one() || y == n_minus_1 {
                continue;
            }
            let mut found = false;
            let mut root_of_minus_one = false;
            for _ in 0..t {
                let x = y.mod_mul(&y, n)?;
                if x.is_one() {
                    found = true;
                    break;
                }
                if x == n_minus_1 {
                    root_of_minus_one = true;
                    break;
                }
                y = x;
            }
            if !found {
                // `g^m` is not 1 and `g` is a unit: no `d` with `d e = 1` modulo the order of the group gives that (every
                // key that this function can return does), so the next 99 values of `g` cannot succeed either. Stopping
                // here is what bounds the cost of a hostile `(n, e, d)` to one exponentiation instead of a hundred.
                if !root_of_minus_one && gcd(&Uint::from_u64(g), n)?.is_one() {
                    break;
                }
                continue;
            }
            let p = gcd(&y.sub(&one)?, n)?;
            if p.is_one() {
                continue;
            }
            let (q, _) = n.divrem(&p)?;
            let (p, q) = if p >= q { (p, q) } else { (q, p) };
            return Self::from_derived(self.public.e.clone(), n, d, p, q);
        }
        Err(Error::Invalid("prime factors not found"))
    }

    /// The components of `d` modulo the two primes, and the coefficient, then the key.
    fn from_derived(e: Uint, n: &Uint, d: &Uint, p: Uint, q: Uint) -> Result<Self> {
        let one = Uint::one();
        let dp = d.rem(&p.sub(&one)?)?;
        let dq = d.rem(&q.sub(&one)?)?;
        let qinv = q.rem(&p)?.mod_inverse(&p)?;
        let key = Self::from_parts(e, CrtParts { p, q, dp, dq, qinv }, Some(d.clone()))?;
        if key.public.n != *n {
            return Err(BAD);
        }
        Ok(key)
    }

    /// The checks of the module documentation, then the key.
    pub(super) fn from_parts(e: Uint, parts: CrtParts, d: Option<Uint>) -> Result<Self> {
        let one = Uint::one();
        let CrtParts { p, q, dp, dq, qinv } = &parts;
        if !p.is_odd() || !q.is_odd() || p.bits() < 2 || q.bits() < 2 || p == q {
            return Err(BAD);
        }
        let p1 = p.sub(&one)?;
        let q1 = q.sub(&one)?;
        // `d e = 1` modulo `p - 1` and `q - 1`
        if !e.mod_mul(dp, &p1)?.is_one() && p1 != one {
            return Err(BAD);
        }
        if !e.mod_mul(dq, &q1)?.is_one() && q1 != one {
            return Err(BAD);
        }
        if dp >= p || dq >= q || dp.is_zero() || dq.is_zero() {
            return Err(BAD);
        }
        if qinv >= p || !q.mod_mul(qinv, p)?.is_one() {
            return Err(BAD);
        }
        if let Some(d) = &d {
            if d.rem(&p1)? != *dp || d.rem(&q1)? != *dq || !d.is_odd() {
                return Err(BAD);
            }
        }
        let public = RsaPublicKey::new(p.mul(q)?, e)?;
        Ok(Self {
            public,
            d,
            crt: Some(parts),
        })
    }

    /// Whether the private operations use the Chinese-remainder components.
    #[must_use]
    pub const fn has_crt(&self) -> bool {
        self.crt.is_some()
    }
}

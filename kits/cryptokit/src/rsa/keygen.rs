//! RSA key generation: random probable primes by FIPS 186-5 appendix A.1.3 with the Miller-Rabin test of appendix B.3.1.
//!
//! The crate has no randomness of its own: every random octet comes from the caller's [`crate::random::Random`], for
//! the candidates and for the Miller-Rabin bases alike (the standard draws both from a DRBG). The two primes have
//! `ceil(bits / 2)` and `floor(bits / 2)` bits; the two most significant bits of each candidate are set (step 4.2.1
//! allows it), which guarantees a modulus of exactly `bits` bits. The key is built with its Chinese-remainder
//! components and `d`.
//!
//! # Parameters
//!
//! Any modulus size from 16 to [`crate::bignum::MAX_BITS`] bits and any odd exponent of at least 3 that is below the modulus
//! generate a key; what a deployment refuses is a policy ([`RsaPrivateKey::generate_under_policy`]) or, with the
//! `fips-mode` feature entered, the rules of FIPS 186-5 appendix A.1.3 (2048 bits or more, `2^16 < e < 2^256`) and the
//! pair-wise consistency test that FIPS 140-3 asks of a generated key pair.
//!
//! # Timing
//!
//! The Miller-Rabin exponentiations use the fixed-window ladder of [`crate::bignum`] with the Montgomery setup masked
//! for a secret modulus; the trial division, the `gcd` against `e`, the inversions that give `d`, `dP`, `dQ` and the
//! comparison steps are **variable time** on the secret primes. Key generation runs once per key and the
//! observable (the number of candidates drawn) depends on the random stream; what these steps could leak
//! to a timing observer of the generating machine is not analysed here, and `docs/notes/secret-flow.md` lists it as a
//! known limit rather than a finding.

// RSA and Miller-Rabin notation: `w`, `a`, `m`, `b`, `e`, `p`, `q`, `d` are the names of the standards.
#![allow(clippy::many_single_char_names)]

use super::{CrtParts, Policy, RsaPrivateKey};
use crate::bignum::{MAX_BITS, Uint};
use crate::ct::Secret;
use crate::error::Error;
use crate::policy::Alg;
use crate::random::Random;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Why a key was not generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RsaKeyGenError {
    /// The size or the exponent is not one a key can have, or the FIPS mode or a policy refuses it. Carries the rule.
    Parameters(Error),
    /// The random source failed.
    Random,
    /// No prime was found within the iteration limit of FIPS 186-5 appendix A.1.3 (a bad random source, or a tiny size).
    Exhausted,
}

impl fmt::Display for RsaKeyGenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parameters(e) => write!(f, "rsa key generation: {e}"),
            Self::Random => f.write_str("rsa key generation: the random source failed"),
            Self::Exhausted => f.write_str("rsa key generation: no prime found within the limit"),
        }
    }
}

impl core::error::Error for RsaKeyGenError {}

impl From<Error> for RsaKeyGenError {
    fn from(e: Error) -> Self {
        Self::Parameters(e)
    }
}

/// The odd primes below 2000, by a sieve (appendix B.7 trial division: a limit between 10^3 and 10^5).
fn small_primes() -> Vec<u32> {
    const LIMIT: usize = 2000;
    let mut composite = vec![false; LIMIT + 1];
    let mut out = Vec::new();
    for i in 2..=LIMIT {
        if !composite[i] {
            out.push(u32::try_from(i).unwrap_or(0));
            for j in (i * i..=LIMIT).step_by(i) {
                composite[j] = true;
            }
        }
    }
    out
}

/// `c mod sp` for a big-endian `c`: the remainder octet by octet, taken 32 bits at a time (the leading `len % 4` octets
/// first), which is the same number with a quarter of the divisions. It does what the octet loop did: the same early exit
/// is the caller's, and no table is indexed by `c`.
fn rem_be(c: &[u8], sp: u32) -> u32 {
    let sp = u64::from(sp);
    let head = c.len() % 4;
    let r = c[..head]
        .iter()
        .fold(0u64, |r, &b| (r * 256 + u64::from(b)) % sp);
    let r = c[head..].chunks_exact(4).fold(r, |r, w| {
        let word = u64::from(u32::from_be_bytes([w[0], w[1], w[2], w[3]]));
        ((r << 32) | word) % sp
    });
    u32::try_from(r).unwrap_or(0)
}

/// The Miller-Rabin rounds for a prime of `bits` bits: the larger column of Table B.1 of FIPS 186-5 (4 from 1536 bits,
/// 5 at 1024), and 16 below 1024 bits, where the table has no row.
const fn mr_rounds(bits: usize) -> usize {
    if bits >= 1536 {
        4
    } else if bits >= 1024 {
        5
    } else {
        16
    }
}

fn fill(rng: &mut dyn Random, buf: &mut [u8]) -> Result<(), RsaKeyGenError> {
    rng.fill(buf).map_err(|_| RsaKeyGenError::Random)
}

/// `bits` random bits as a number, from `ceil(bits / 8)` octets: the high bits of the first octet are cleared.
fn random_bits(rng: &mut dyn Random, bits: usize) -> Result<Secret<Vec<u8>>, RsaKeyGenError> {
    let mut buf = Secret::new(vec![0u8; bits.div_ceil(8)]);
    fill(rng, &mut buf)?;
    buf[0] &= 0xff >> (8 * buf.len() - bits);
    Ok(buf)
}

/// Appendix B.3.1: `rounds` iterations of Miller-Rabin on the odd `w` with random bases from `rng`.
fn miller_rabin(w: &Uint, rounds: usize, rng: &mut dyn Random) -> Result<bool, RsaKeyGenError> {
    let one = Uint::one();
    let w_minus_1 = w.sub(&one)?;
    let mut a = 0usize;
    while !w_minus_1.bit(a) {
        a += 1;
    }
    let m = w_minus_1.shr(a);
    let two = Uint::from_u64(2);
    for _ in 0..rounds {
        // 4.1, 4.2: a base `b` with 1 < b < w - 1, redrawn when out of range
        let mut tries = 0usize;
        let b = loop {
            let octets = random_bits(rng, w.bits())?;
            let b = Uint::from_be_bytes(&octets)?;
            if b > one && b < w_minus_1 {
                break b;
            }
            tries += 1;
            if tries > 1000 {
                return Err(RsaKeyGenError::Exhausted);
            }
        };
        let mut z = b.mod_exp_secret(&m, w)?;
        if z.is_one() || z == w_minus_1 {
            continue;
        }
        let mut witness = true;
        for _ in 1..a {
            z = z.mod_exp_secret(&two, w)?;
            if z == w_minus_1 {
                witness = false;
                break;
            }
            if z.is_one() {
                break;
            }
        }
        if witness {
            return Ok(false);
        }
    }
    Ok(true)
}

/// FIPS 186-5 appendix A.1.1 step 3.(a): `d` is above `2^(nlen / 2)`.
fn d_is_large_enough(d: &Uint, bits: usize) -> Result<bool, Error> {
    Ok(*d > Uint::one().shl(bits / 2)?)
}

/// `gcd(a, b)`, variable time.
fn gcd(a: &Uint, b: &Uint) -> Result<Uint, Error> {
    let (mut a, mut b) = (a.clone(), b.clone());
    while !b.is_zero() {
        let r = a.rem(&b)?;
        a = b;
        b = r;
    }
    Ok(a)
}

/// Appendix A.1.3 steps 4.2 to 4.7 (and 5.2 to 5.8 with `other`): a random probable prime of `bits` bits, `gcd(p - 1,
/// e) = 1`, and for the second prime `|p - q|` above `2^(nlen / 2 - 100)`.
fn random_prime(
    rng: &mut dyn Random,
    bits: usize,
    e: &Uint,
    nlen: usize,
    limit: usize,
    other: Option<&Uint>,
    small: &[u32],
) -> Result<Uint, RsaKeyGenError> {
    let one = Uint::one();
    let rounds = mr_rounds(bits);
    for _ in 0..limit {
        let mut c = random_bits(rng, bits)?;
        // the two most significant bits set, the least significant bit set
        let top = (bits - 1) % 8;
        c[0] |= 1 << top;
        if bits >= 2 {
            let second = bits - 2;
            let idx = c.len() - 1 - second / 8;
            c[idx] |= 1 << (second % 8);
        }
        let last = c.len() - 1;
        c[last] |= 1;
        let p = Uint::from_be_bytes(&c)?;
        if let Some(q) = other {
            let bound = if nlen / 2 > 100 {
                Uint::one().shl(nlen / 2 - 100)?
            } else {
                Uint::zero()
            };
            let diff = if p >= *q { p.sub(q)? } else { q.sub(&p)? };
            if diff <= bound {
                continue;
            }
        }
        // trial division: a remainder of zero is a factor, unless the candidate is that small prime
        let mut composite = false;
        for &sp in small {
            let r = rem_be(&c, sp);
            if r == 0 && p != Uint::from_u64(u64::from(sp)) {
                composite = true;
                break;
            }
        }
        if composite {
            continue;
        }
        if !gcd(&p.sub(&one)?, e)?.is_one() {
            continue;
        }
        if miller_rabin(&p, rounds, rng)? {
            return Ok(p);
        }
    }
    Err(RsaKeyGenError::Exhausted)
}

impl RsaPrivateKey {
    /// Generates a key of `bits` bits with public exponent `e` (big-endian) from the caller's random source, by FIPS
    /// 186-5 appendix A.1.3 (see the module documentation for what is and is not done). The key holds `d` and the
    /// Chinese-remainder components, so its private operations take the fault-checked CRT path.
    ///
    /// # Errors
    ///
    /// [`RsaKeyGenError::Parameters`] for a size under 16 or over [`crate::bignum::MAX_BITS`], an even or tiny exponent or one
    /// not below the modulus, and, in the FIPS mode, for a size under 2048 bits or an exponent outside `2^16 < e <
    /// 2^256`; [`RsaKeyGenError::Random`]; [`RsaKeyGenError::Exhausted`].
    pub fn generate(bits: usize, e: &[u8], rng: &mut dyn Random) -> Result<Self, RsaKeyGenError> {
        let e = Uint::from_be_bytes(e)?;
        Self::generate_exponent(bits, &e, rng)
    }

    /// [`RsaPrivateKey::generate`] after the rules of `policy` for a signing key: [`Alg::Rsa`], the modulus and exponent
    /// limits and the rule on the parity of the modulus length.
    ///
    /// # Errors
    ///
    /// [`RsaKeyGenError::Parameters`] carrying [`Error::Policy`] for a refusal; otherwise as [`RsaPrivateKey::generate`].
    pub fn generate_under_policy(
        bits: usize,
        e: &[u8],
        rng: &mut dyn Random,
        policy: &Policy,
    ) -> Result<Self, RsaKeyGenError> {
        let exponent = Uint::from_be_bytes(e)?;
        policy.check_alg(Alg::Rsa)?;
        policy.check_rsa_private(bits, exponent.bits(), exponent >= Uint::from_u64(65537))?;
        Self::generate_exponent(bits, &exponent, rng)
    }

    fn generate_exponent(
        bits: usize,
        e: &Uint,
        rng: &mut dyn Random,
    ) -> Result<Self, RsaKeyGenError> {
        #[cfg(feature = "fips-mode")]
        {
            crate::fips::restrict(
                bits >= 2048,
                "FIPS mode: RSA key generation needs a modulus of 2048 bits or more (FIPS 186-5 A.1.3)",
            )?;
            crate::fips::restrict(
                e.is_odd()
                    && e.bits() > 16
                    && (e > &Uint::from_u64(1 << 16))
                    && e.bits() <= 256
                    && *e < Uint::one().shl(256)?,
                "FIPS mode: the RSA public exponent is odd and between 2^16 and 2^256 (FIPS 186-5 A.1.3)",
            )?;
            crate::fips::require(crate::fips::needs::RSA_SIGN)?;
        }
        if !(16..=MAX_BITS).contains(&bits) {
            return Err(Error::Invalid("rsa modulus size outside 16..=16384 bits").into());
        }
        if !e.is_odd() || e.bits() < 2 {
            return Err(Error::Invalid("rsa public exponent must be odd and at least 3").into());
        }
        let (pb, qb) = (bits.div_ceil(2), bits / 2);
        let small = small_primes();
        let one = Uint::one();
        // a key that fails the `d` bound is regenerated; the bound only fails for sizes where it can
        for _ in 0..16 {
            let p = random_prime(rng, pb, e, bits, (5 * bits).max(1000), None, &small)?;
            let q = random_prime(rng, qb, e, bits, (10 * bits).max(2000), Some(&p), &small)?;
            let (p, q) = if p >= q { (p, q) } else { (q, p) };
            let p1 = p.sub(&one)?;
            let q1 = q.sub(&one)?;
            let g = gcd(&p1, &q1)?;
            let (lambda, _) = p1.mul(&q1)?.divrem(&g)?;
            let d = e.mod_inverse(&lambda)?;
            // FIPS 186-5 A.1.1 3.(a): d above 2^(nlen/2)
            if !d_is_large_enough(&d, bits)? {
                continue;
            }
            let dp = d.rem(&p1)?;
            let dq = d.rem(&q1)?;
            // `q < p`, so `q` is reduced: Fermat's inverse with the fixed-width ladder
            let qinv = q.mod_exp_secret(&p.sub(&Uint::from_u64(2))?, &p)?;
            let key = Self::from_parts(e.clone(), CrtParts { p, q, dp, dq, qinv }, Some(d))?;
            // pair-wise consistency: a private operation on a probe, undone with the public key
            let consistent = key.check_pair().unwrap_or(false);
            #[cfg(feature = "fips-mode")]
            crate::fips::pairwise(crate::selftest::Test::RsaSign, consistent)?;
            if !consistent {
                return Err(RsaKeyGenError::Exhausted);
            }
            return Ok(key);
        }
        Err(RsaKeyGenError::Exhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::RandomError;

    /// The word-at-a-time remainder is the octet-at-a-time one, for every length mod 4 and the primes of the sieve.
    #[test]
    fn rem_be_matches_the_octet_loop() {
        let mut rng = Mix(7);
        let primes = small_primes();
        for len in 1..40usize {
            let mut c = vec![0u8; len];
            rng.fill(&mut c).unwrap();
            for &sp in &primes {
                let want = c.iter().fold(0u32, |r, &b| (r * 256 + u32::from(b)) % sp);
                assert_eq!(rem_be(&c, sp), want, "len {len} sp {sp}");
            }
        }
    }

    /// `SplitMix64`: a deterministic test source, not a CSPRNG.
    struct Mix(u64);
    impl Random for Mix {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            for b in out {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *b = (z ^ (z >> 31)).to_le_bytes()[0];
            }
            Ok(())
        }
    }

    /// The first fill is `first`, then `Mix`.
    struct First(Option<Vec<u8>>, Mix);
    impl Random for First {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            match self.0.take() {
                Some(bytes) => {
                    assert_eq!(bytes.len(), out.len());
                    out.copy_from_slice(&bytes);
                    Ok(())
                }
                None => self.1.fill(out),
            }
        }
    }

    /// Every fill is the integer 1.
    struct One;
    impl Random for One {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            out.fill(0);
            if let Some(last) = out.last_mut() {
                *last = 1;
            }
            Ok(())
        }
    }

    fn hex(s: &str) -> Uint {
        let s = if s.len() % 2 == 1 {
            alloc::format!("0{s}")
        } else {
            s.into()
        };
        let bytes: Vec<u8> = (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        Uint::from_be_bytes(&bytes).unwrap()
    }

    #[test]
    fn miller_rabin_accepts_primes_and_refuses_composites() {
        let mut rng = Mix(1);
        // 65537 is `2^16 + 1` (`a = 16` squarings), 7681 is `15 * 2^9 + 1`, 786433 is `3 * 2^18 + 1`
        for prime in [
            "1fffffffffffffff",
            "1ffffffffffffffffffffff",
            "7fffffffffffffffffffffffffffffff",
            "10001",
            "1e01",
            "c0001",
            "f4243",
            "5",
        ] {
            assert!(miller_rabin(&hex(prime), 16, &mut rng).unwrap(), "{prime}");
        }
        // Carmichael numbers 561, 1105, 41041, 825265, the strong pseudoprime 3215031751 to the bases 2, 3, 5, 7, small
        // composites, a semiprime of two Mersenne primes, 101 * 9901
        for composite in [
            "231",
            "451",
            "a051",
            "c97b1",
            "bfbc2c47",
            "9",
            "f",
            "19",
            "3ffffffffffffffdffffffe000000000000001",
            "f4241",
        ] {
            assert!(
                !miller_rabin(&hex(composite), 16, &mut rng).unwrap(),
                "{composite}"
            );
        }
    }

    /// A base of 1 is never drawn (appendix B.3.1 step 4.2 asks for `1 < b < w - 1`): a source that gives only 1
    /// can never test anything.
    #[test]
    fn the_base_is_above_one() {
        assert_eq!(
            miller_rabin(&hex("231"), 4, &mut One),
            Err(RsaKeyGenError::Exhausted)
        );
        assert_eq!(
            miller_rabin(&hex("10001"), 4, &mut One),
            Err(RsaKeyGenError::Exhausted)
        );
    }

    #[test]
    fn d_must_exceed_two_to_the_half_size() {
        let bound = Uint::one().shl(8).unwrap();
        assert!(!d_is_large_enough(&bound, 16).unwrap());
        assert!(!d_is_large_enough(&bound.sub(&Uint::one()).unwrap(), 16).unwrap());
        assert!(d_is_large_enough(&bound.add(&Uint::one()).unwrap(), 16).unwrap());
        let big = Uint::one().shl(1024).unwrap();
        assert!(!d_is_large_enough(&big, 2048).unwrap());
        assert!(d_is_large_enough(&big.add(&Uint::one()).unwrap(), 2048).unwrap());
        assert!(!d_is_large_enough(&Uint::from_u64(3), 2048).unwrap());
    }

    /// A second prime within `2^(nlen / 2 - 100)` of the first is refused (A.1.3 step 5.4), even though it is a
    /// prime in every other respect; the next candidate is taken.
    #[test]
    fn a_second_prime_close_to_the_first_is_refused() {
        let small = small_primes();
        let e = Uint::from_u64(65537);
        let p = random_prime(&mut Mix(7), 256, &e, 512, 5000, None, &small).unwrap();
        let mut near = None;
        for delta in (2u64..4000).step_by(2) {
            let cand = p.add(&Uint::from_u64(delta)).unwrap();
            if cand.bits() == 256
                && gcd(&cand.sub(&Uint::one()).unwrap(), &e).unwrap().is_one()
                && miller_rabin(&cand, 16, &mut Mix(3)).unwrap()
            {
                near = Some(cand);
                break;
            }
        }
        let near = near.expect("a prime within 4000 of p");
        let mut rng = First(Some(near.to_be_bytes_padded(32).unwrap()), Mix(11));
        let q = random_prime(&mut rng, 256, &e, 512, 5000, Some(&p), &small).unwrap();
        assert_ne!(q, near);
        let diff = if q >= p {
            q.sub(&p).unwrap()
        } else {
            p.sub(&q).unwrap()
        };
        assert!(diff > Uint::one().shl(512 / 2 - 100).unwrap());
    }

    /// The trial division spares a candidate that is itself a small prime: an 8-bit prime has to be found for a
    /// 16-bit key.
    #[test]
    fn a_small_prime_is_not_its_own_factor() {
        let small = small_primes();
        let p = random_prime(&mut Mix(5), 8, &Uint::from_u64(3), 16, 1000, None, &small).unwrap();
        assert!(p.bits() == 8 && p.is_odd());
        assert!(small.contains(&u32::from(p.to_be_bytes_padded(1).unwrap()[0])));
    }

    #[test]
    fn the_sieve_and_the_round_counts() {
        let small = small_primes();
        assert_eq!(small.len(), 303, "the primes below 2000");
        assert_eq!((small[0], small[1], small[302]), (2, 3, 1999));
        assert_eq!(
            (
                mr_rounds(512),
                mr_rounds(1023),
                mr_rounds(1024),
                mr_rounds(1535),
                mr_rounds(1536),
                mr_rounds(4096)
            ),
            (16, 16, 5, 5, 4, 4)
        );
    }
}

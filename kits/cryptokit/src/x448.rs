//! X448 (RFC 7748 section 5): the Montgomery ladder over GF(2^448 - 2^224 - 1), with the all-zero shared-secret
//! rejection that TLS 1.3 requires (RFC 9846 7.4.2; RFC 7748 6.2).
//!
//! It follows `x25519` line for line with the constants of RFC 7748: 56-octet scalars and u-coordinates, 448
//! ladder steps, `a24 = 39081`, the scalar clamping of `decodeScalar448` (clear the two low bits of the first octet,
//! set the top bit of the last) and, unlike X25519, no masking of the top bit of `u`. Non-canonical `u`, from
//! `p = 2^448 - 2^224 - 1` to `2^448 - 1`, is processed as if reduced (RFC 7748 section 5), which is what the
//! Montgomery form does on entry.
//!
//! The prime is the one of `ed448`: this module builds its own constant rather than reaching into that one,
//! so that the `x448` feature does not need SHAKE256; a unit test checks the two agree when both features are on.
//! Field arithmetic is the crate's generic Montgomery code at seven limbs, the ladder swaps with masks and performs
//! the same field operations for every scalar (see `mont.rs` for what Rust does and does not promise).

// Justified allows for this module: names such as `a`, `b`, `x2` mirror the published formulas so the code can
// be read against them line by line; `from_mont` and `to_mont` are field operations taking `&self` (the modulus),
// not conversions of `self`.
#![allow(clippy::many_single_char_names, clippy::wrong_self_convention)]

use crate::ct::Secret;
use crate::error::Error;
use crate::mont::{Field, cswap, hex_limbs, limbs_from_le, limbs_to_le, mask, wipe};

/// Octets in a scalar, a u-coordinate and a shared secret.
pub const KEY_LEN: usize = 56;

/// The u-coordinate of the base point: 5 followed by 55 zero octets (RFC 7748 section 6.2).
pub const BASEPOINT: [u8; KEY_LEN] = {
    let mut b = [0u8; KEY_LEN];
    b[0] = 5;
    b
};

/// `p = 2^448 - 2^224 - 1` (RFC 7748 section 4.2).
pub(crate) const P_LIMBS: [u64; 7] = hex_limbs::<7>(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
);
const P: Field<7> = Field::new(P_LIMBS);

/// `a24 = (156326 - 2) / 4 = 39081` (RFC 7748 section 5).
const A24: u64 = 39081;

/// The raw `X448(k, u)` function of RFC 7748: clamps `k`, accepts non-canonical `u`, and returns the 56-octet
/// little-endian u-coordinate. The result may be all zeros for a low-order `u`; use [`diffie_hellman`] for key
/// agreement.
#[must_use]
pub fn x448(k: &[u8; KEY_LEN], u: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid("FIPS mode: X448 is not approved (SP 800-56A)");
    let mut kc = *k;
    kc[0] &= 0xfc;
    kc[55] |= 0x80;

    let f = &P;
    let x1 = f.to_mont(&limbs_from_le::<7>(u));
    let mut a24 = [0u64; 7];
    a24[0] = A24;
    let a24 = f.to_mont(&a24);

    let mut x2 = f.one();
    let mut z2 = [0u64; 7];
    let mut x3 = x1;
    let mut z3 = f.one();
    let mut swap = 0u64;
    // The ladder's intermediates live outside the loop so that they can be wiped with the rest of its state.
    let [
        mut a,
        mut aa,
        mut b,
        mut bb,
        mut e,
        mut c,
        mut d,
        mut da,
        mut cb,
    ] = [[0u64; 7]; 9];
    for t in (0..448).rev() {
        let kt = u64::from((kc[t / 8] >> (t % 8)) & 1);
        swap ^= kt;
        let m = mask(swap);
        cswap(m, &mut x2, &mut x3);
        cswap(m, &mut z2, &mut z3);
        swap = kt;

        a = f.add(&x2, &z2);
        aa = f.sqr(&a);
        b = f.sub(&x2, &z2);
        bb = f.sqr(&b);
        e = f.sub(&aa, &bb);
        c = f.add(&x3, &z3);
        d = f.sub(&x3, &z3);
        da = f.mul(&d, &a);
        cb = f.mul(&c, &b);
        x3 = f.sqr(&f.add(&da, &cb));
        z3 = f.mul(&x1, &f.sqr(&f.sub(&da, &cb)));
        x2 = f.mul(&aa, &bb);
        z2 = f.mul(&e, &f.add(&aa, &f.mul(&a24, &e)));
    }
    let m = mask(swap);
    cswap(m, &mut x2, &mut x3);
    cswap(m, &mut z2, &mut z3);
    let zi = Secret::new(f.inv(&z2));
    let um = Secret::new(f.mul(&x2, &zi));
    let mut out = f.from_mont(&um);
    let mut bytes = [0u8; KEY_LEN];
    limbs_to_le(&out, &mut bytes);
    wipe(&mut kc);
    // Ladder state and the unreduced result are functions of the scalar.
    for limbs in [
        &mut x2, &mut z2, &mut x3, &mut z3, &mut out, &mut a, &mut aa, &mut b, &mut bb, &mut e,
        &mut c, &mut d, &mut da, &mut cb,
    ] {
        crate::ct::zeroize_u64(limbs);
    }
    bytes
}

/// A private key: 56 random octets, clamped when used. Redacted from `Debug`, overwritten on drop (best effort).
pub struct SecretKey([u8; KEY_LEN]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X448 SecretKey(..)")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl SecretKey {
    /// Takes 56 octets from a cryptographically secure source supplied by the caller (this crate has none).
    /// Every 56-octet string is a valid key; clamping happens in the ladder.
    #[must_use]
    pub fn from_random_octets(mut octets: [u8; KEY_LEN]) -> Self {
        let key = Self(octets);
        wipe(&mut octets); // the parameter is a copy; the caller's array is theirs to clear
        key
    }

    /// The matching public u-coordinate, `X448(k, 5)`.
    #[must_use]
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: X448 is not approved (SP 800-56A)");
        x448(&self.0, &BASEPOINT)
    }
}

/// The shared secret `X448(k, peer)`, never all zero. Redacted from `Debug`, overwritten on drop.
pub struct SharedSecret([u8; KEY_LEN]);

impl SharedSecret {
    /// The secret octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X448 SharedSecret(..)")
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// X448 key agreement. Aborts with an error when the result is all zero, which happens exactly when `peer` has
/// small order (RFC 7748 6.2, a MAY there; a MUST in TLS 1.3 by RFC 9846 7.4.2). The test ORs every octet together so
/// the check itself does not branch per octet.
///
/// # Errors
///
/// [`Error::Invalid`] for an all-zero result.
pub fn diffie_hellman(secret: &SecretKey, peer: &[u8; KEY_LEN]) -> Result<SharedSecret, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, "FIPS mode: X448 is not approved (SP 800-56A)")?;
    let mut out = x448(&secret.0, peer);
    let acc = out.iter().fold(0u8, |a, b| a | b);
    if acc == 0 {
        wipe(&mut out);
        return Err(Error::Invalid("all-zero X448 shared secret"));
    }
    let shared = SharedSecret(out);
    wipe(&mut out); // `out` is `Copy`: the guard holds its own copy, this one is cleared here
    Ok(shared)
}

/// [`diffie_hellman`] after the rules of `policy`: [`crate::policy::Alg::X448`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`diffie_hellman`].
pub fn diffie_hellman_under_policy(
    secret: &SecretKey,
    peer: &[u8; KEY_LEN],
    policy: &crate::policy::Policy,
) -> Result<SharedSecret, Error> {
    policy.check_alg(crate::policy::Alg::X448)?;
    diffie_hellman(secret, peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::observe;

    /// The power table and running power of the inversion, the inverse of `z2` and the product `x2 / z2` are wiped. The ladder's
    /// own intermediates are plain locals overwritten at the end, which no test can observe.
    #[test]
    fn the_inversion_and_the_product_are_wiped() {
        let before = observe::nonzero_drops();
        let _ = x448(&[0x42; KEY_LEN], &BASEPOINT);
        assert_eq!(observe::nonzero_drops() - before, 4);
    }

    /// The prime is the one of Ed448 (both are RFC 7748 section 4.2 and RFC 8032 section 5.2).
    #[cfg(feature = "ed448")]
    #[test]
    fn the_prime_is_the_one_of_ed448() {
        assert_eq!(P_LIMBS, crate::ed448::P_LIMBS);
    }

    /// `p = 2^448 - 2^224 - 1`, from the formula and not from the hexadecimal string.
    #[test]
    fn the_prime_is_two_to_the_448_minus_two_to_the_224_minus_one() {
        let mut p = [u64::MAX; 7];
        // 2^448 - 1 has every bit set; subtract 2^224, which is bit 224 = limb 3, bit 32
        p[3] &= !(1u64 << 32);
        assert_eq!(P_LIMBS, p);
    }
}

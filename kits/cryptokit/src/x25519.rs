//! X25519 (RFC 7748 section 5): the Montgomery ladder over GF(2^255 - 19), with the all-zero shared-secret
//! rejection that TLS 1.3 requires (RFC 9846 7.4.2, same number in the obsolete RFC 8446; RFC 7748 6.1).
//!
//! Field arithmetic is the crate's generic Montgomery code instantiated at four limbs for `p = 2^255 - 19`; it
//! is not specialised for that prime, so it is slower than a dedicated 51-bit-limb implementation and is
//! chosen for having one audited multiplier. The ladder performs the same field operations for every scalar and
//! swaps with masks (see `mont.rs` for what Rust does and does not promise).
//!
//! <!-- example: x25519 rfc7748 6.1 -->
//! # Example
//!
//! The key agreement of RFC 7748 section 6.1: both sides derive public values from 32 random octets, and both compute the
//! same shared secret. [`diffie_hellman`] refuses an all-zero result (a peer value of small order).
//!
//! ```
//! use cryptokit::x25519::{SecretKey, diffie_hellman};
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! fn key(h: &str) -> [u8; 32] {
//!     let mut k = [0u8; 32];
//!     k.copy_from_slice(&hex(h));
//!     k
//! }
//!
//! let alice = SecretKey::from_random_octets(key(
//!     "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
//! ));
//! let bob = SecretKey::from_random_octets(key(
//!     "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
//! ));
//! let alice_public = alice.public_key();
//! let bob_public = bob.public_key();
//! assert_eq!(
//!     alice_public.to_vec(),
//!     hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
//! );
//! assert_eq!(
//!     bob_public.to_vec(),
//!     hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
//! );
//!
//! let k_alice = diffie_hellman(&alice, &bob_public).unwrap();
//! let k_bob = diffie_hellman(&bob, &alice_public).unwrap();
//! let want = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
//! assert_eq!(k_alice.as_bytes().to_vec(), want);
//! assert_eq!(k_bob.as_bytes().to_vec(), want);
//! ```

// Justified allows for this module: names such as `a`, `b`, `x2` mirror the published formulas so the code can
// be read against them line by line; the `as` casts split a wide product into limbs or take one octet of a limb
// and are lossless by construction (the discarded bits are handled by the paired high half); `from_mont` and
// `to_mont` are field operations taking `&self` (the modulus), not conversions of `self`.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::wrong_self_convention
)]

use crate::ct::Secret;
use crate::error::Error;
use crate::mont::{Field, cswap, limbs_from_le, limbs_to_le, mask, wipe};

/// Octets in a scalar, a u-coordinate and a shared secret.
pub const KEY_LEN: usize = 32;

/// The u-coordinate of the base point: 9 followed by 31 zero octets.
pub const BASEPOINT: [u8; KEY_LEN] = {
    let mut b = [0u8; KEY_LEN];
    b[0] = 9;
    b
};

const P: Field<4> = Field::new(crate::mont::hex_limbs::<4>(
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
));

/// The raw `X25519(k, u)` function of RFC 7748: clamps `k`, masks the top bit of `u`, accepts non-canonical
/// `u`, and returns the 32-octet little-endian u-coordinate. The result may be all zeros for a low-order `u`;
/// use [`diffie_hellman`] for key agreement.
#[must_use]
pub fn x25519(k: &[u8; KEY_LEN], u: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid("FIPS mode: X25519 is not approved (SP 800-56A)");
    let mut kc = *k;
    kc[0] &= 0xf8;
    kc[31] &= 0x7f;
    kc[31] |= 0x40;
    let mut ub = *u;
    ub[31] &= 0x7f;

    let f = &P;
    let x1 = f.to_mont(&limbs_from_le::<4>(&ub));
    let mut a24 = [0u64; 4];
    a24[0] = 0x1_db41;
    let a24 = f.to_mont(&a24);

    let mut x2 = f.one();
    let mut z2 = [0u64; 4];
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
    ] = [[0u64; 4]; 9];
    for t in (0..255).rev() {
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

/// A private key: 32 random octets, clamped when used. Redacted from `Debug`, overwritten on drop (best effort).
pub struct SecretKey([u8; KEY_LEN]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519 SecretKey(..)")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl SecretKey {
    /// Takes 32 octets from a cryptographically secure source supplied by the caller (this crate has none).
    /// Every 32-octet string is a valid key; clamping happens in the ladder.
    #[must_use]
    pub fn from_random_octets(mut octets: [u8; KEY_LEN]) -> Self {
        let key = Self(octets);
        wipe(&mut octets); // the parameter is a copy; the caller's array is theirs to clear
        key
    }

    /// The matching public u-coordinate, `X25519(k, 9)`.
    #[must_use]
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: X25519 is not approved (SP 800-56A)");
        x25519(&self.0, &BASEPOINT)
    }
}

/// The shared secret `X25519(k, peer)`, never all zero. Redacted from `Debug`, overwritten on drop.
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
        f.write_str("X25519 SharedSecret(..)")
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// X25519 key agreement. Aborts with an error when the result is all zero, which happens exactly when `peer`
/// has small order (RFC 7748 6.1, a MAY there; a MUST in TLS 1.3 by RFC 9846 7.4.2). The test ORs every octet together
/// so the check itself does not branch per octet.
///
/// # Errors
///
/// [`Error::Invalid`] for an all-zero result.
pub fn diffie_hellman(secret: &SecretKey, peer: &[u8; KEY_LEN]) -> Result<SharedSecret, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, "FIPS mode: X25519 is not approved (SP 800-56A)")?;
    let mut out = x25519(&secret.0, peer);
    let acc = out.iter().fold(0u8, |a, b| a | b);
    if acc == 0 {
        wipe(&mut out);
        return Err(Error::Invalid("all-zero X25519 shared secret"));
    }
    let shared = SharedSecret(out);
    wipe(&mut out); // `out` is `Copy`: the guard holds its own copy, this one is cleared here
    Ok(shared)
}

/// [`diffie_hellman`] after the rules of `policy`: [`crate::policy::Alg::X25519`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`diffie_hellman`].
pub fn diffie_hellman_under_policy(
    secret: &SecretKey,
    peer: &[u8; KEY_LEN],
    policy: &crate::policy::Policy,
) -> Result<SharedSecret, Error> {
    policy.check_alg(crate::policy::Alg::X25519)?;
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
        let _ = x25519(&[0x42; KEY_LEN], &BASEPOINT);
        assert_eq!(observe::nonzero_drops() - before, 4);
    }
}

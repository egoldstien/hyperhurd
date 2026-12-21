//! ECDSA (FIPS 186-5 6.4) over the prime-field Weierstrass curves of this crate (P-256, P-384, P-521, P-224, and with
//! their features P-192 and the Brainpool curves): verification, signing with a caller-supplied nonce, and
//! deterministic signing per RFC 6979.
//!
//! The crate has no hash function here: callers pass the already-computed digest `H(M)`. Digests longer than the
//! group order are truncated to the leftmost bits and shorter ones are zero-extended on the left (FIPS 186-5
//! 6.4.1 step 2, RFC 6979 2.3.2). Signatures are the raw fixed-width `r || s` (the form of DNSSEC, RFC 6605 section
//! 4, and of SSH-less P1363) or the DER `ECDSA-Sig-Value` (RFC 3279 2.2.3, RFC 5480), parsed here by hand under strict
//! DER rules.
//!
//! **Malleability.** `(r, s)` and `(r, n - s)` verify for the same message: this module checks the ranges `1 <= r, s <=
//! n - 1` of FIPS 186-5 section 6.4.2 and nothing more, and **does not normalise `s` to the lower half** (the "low-s"
//! rule of Bitcoin's BIP 62 and 146 is a rule of that protocol, not of FIPS 186-5 or RFC 6979, so signing here produces
//! whichever `s` the algorithm gives). A protocol that needs a unique signature adds the rule itself; a caller must not
//! use the signature bytes as an identifier.
//!
//! **Fault check.** With the `sign-verify` feature (on by default) every signature is verified under the public key of
//! the signer before it is returned; a signature that does not verify is an `Error::Invalid`, not an output. A faulty ECDSA
//! signature can reveal the private key, so the check costs one fixed-base multiplication and one verification (see
//! `docs/notes/review-round10.md` for the measured cost).
//!
//! <!-- example: ecdsa p256 rfc6979 a25 -->
//! # Example
//!
//! Deterministic ECDSA on P-256 with SHA-256 (RFC 6979 appendix A.2.5, message `sample`), then verification. The module
//! asks the caller for the HMAC of RFC 6979 section 3.2 through the [`Hmac`] trait, so that the crate does not pick an
//! implementation for you; the adapter below is all it takes. The example needs the `hmac` and `sha2` features as well.
//!
//! ```
//! # #[cfg(all(feature = "hmac", feature = "sha2"))]
//! # {
//! use cryptokit::ecdsa::{self, p256 as ecdsa_p256};
//! use cryptokit::p256::SecretKey;
//! use cryptokit::sha2::{Sha256, sha256};
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! /// HMAC-SHA-256 for RFC 6979, over this crate's own `hmac`.
//! struct HmacSha256;
//!
//! impl ecdsa::Hmac for HmacSha256 {
//!     fn output_len(&self) -> usize {
//!         32
//!     }
//!     fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
//!         let mut mac = cryptokit::hmac::Hmac::<Sha256>::new(key);
//!         for part in parts {
//!             mac.update(part);
//!         }
//!         mac.finalize().as_bytes().to_vec()
//!     }
//! }
//!
//! let key = SecretKey::from_bytes(&hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"))
//!     .unwrap();
//! let digest = sha256(b"sample");
//! let signature = ecdsa_p256::sign_deterministic(&key, &digest, &HmacSha256).unwrap();
//! assert_eq!(
//!     signature.to_vec(),
//!     hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
//!          f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
//! );
//!
//! let public = key.public_key();
//! ecdsa_p256::verify(&public, &digest, &signature).unwrap();
//! assert!(ecdsa_p256::verify(&public, &sha256(b"test"), &signature).is_err());
//! # }
//! ```

use alloc::vec::Vec;

/// A keyed MAC supplied by the caller for RFC 6979 deterministic signing. It must be HMAC over the same hash
/// that produced the digest being signed (RFC 6979 3.2 uses one hash for everything).
///
/// The `key` and the `parts` handed to [`Hmac::mac`] include the private scalar and the RFC 6979 state `K`
/// and `V`; this crate wipes its own copies, but what the implementation keeps (its key schedule, its
/// buffers, the returned `Vec` before this crate wipes it) is out of this crate's hands, so an implementation
/// should wipe its own state too.
pub trait Hmac {
    /// Set by this crate's own HMAC, for the FIPS mode; an implementation outside the crate cannot set it.
    #[cfg(feature = "fips-mode")]
    #[doc(hidden)]
    fn module_hash(&self) -> Option<crate::fips::ModuleHash> {
        None
    }

    /// Output length in octets, the hash length.
    fn output_len(&self) -> usize;
    /// HMAC of the concatenation of `parts` under `key`.
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8>;
}

/// Whether `len` octets is the output length of a hash function (or XOF at its ECDSA length) that FIPS 186-5 section 6.4
/// and SP 800-131A rev. 2 table 8 allow for **verification**: SHA-1 (legacy use, 20), SHA-224, SHA-512/224 and SHA3-224
/// (28), SHA-256, SHA-512/256, SHA3-256 and SHAKE128 at 256 bits (32), SHA-384 and SHA3-384 (48), SHA-512, SHA3-512 and
/// SHAKE256 at 512 bits (64). A digest alone cannot say which function made it, so this is the most the FIPS mode can
/// check of it; any other length is not the digest of an approved hash.
#[cfg(feature = "fips-mode")]
const fn approved_digest_len(len: usize) -> bool {
    matches!(len, 20 | 28 | 32 | 48 | 64)
}

/// Generates the ECDSA API of one curve as a module of this one.
macro_rules! ecdsa_curve {
    ($modname:ident, $curve:ident, $n:literal, $len:literal, $qbits:literal, $top:literal,
     fips_sign: $fips_sign:expr, fips_verify: $fips_verify:expr, fips_needs: $fips_needs:expr) => {
        /// ECDSA over the curve of the same name.
        pub mod $modname {
            use super::Hmac;
            use crate::$curve::{CURVE, PublicKey, SecretKey};
            use crate::ct::Secret;
            use crate::error::Error;
            use crate::mont::{
                SecretLimbs, is_zero_bit, limbs_from_be, limbs_to_be, lt,
            };
            use alloc::vec::Vec;

            /// Octets in `r`, in `s`, and in a digest-sized integer on this curve.
            pub const SCALAR_LEN: usize = $len;
            /// Octets in a raw `r || s` signature.
            pub const SIGNATURE_LEN: usize = 2 * $len;
            /// Largest DER `ECDSA-Sig-Value` for this curve (both integers full width with a pad octet, and the
            /// one-octet long-form length of the SEQUENCE when the body reaches 128 octets, as on P-521).
            pub const MAX_DER_LEN: usize = 2 * (2 + $len + 1) + if 2 * (2 + $len + 1) >= 0x80 { 3 } else { 2 };

            /// Bits of the last octet of an order-sized integer that exceed the order's bit length (0 for P-256 and
            /// P-384, 7 for P-521, whose order has 521 bits in 66 octets).
            const EXCESS_BITS: u32 = 8 * $len as u32 - $qbits;

            /// `x >> EXCESS_BITS` for a whole-width integer: `bits2int` of RFC 6979 2.3.2 keeps the leftmost
            /// `qlen` bits of an input that is longer than `qlen`.
            /// In place, because `x` may be a nonce candidate: a by-value copy would be left behind.
            fn drop_excess_bits(x: &mut [u64; $n]) {
                if EXCESS_BITS == 0 {
                    return;
                }
                for i in 0..$n {
                    let hi = if i + 1 < $n { x[i + 1] } else { 0 };
                    x[i] = (x[i] >> EXCESS_BITS) | (hi << (64 - EXCESS_BITS));
                }
            }

            /// `bits2int` of RFC 6979 2.3.2 followed by one conditional subtraction of `n`. An input of at least
            /// [`SCALAR_LEN`] octets keeps its leftmost `qlen` bits (the first [`SCALAR_LEN`] octets, shifted right by
            /// the excess); a shorter one is taken as it is.
            fn digest_to_scalar(digest: &[u8]) -> [u64; $n] {
                let e = if digest.len() >= $len {
                    let mut e = limbs_from_be::<$n>(&digest[..$len]);
                    drop_excess_bits(&mut e);
                    e
                } else {
                    limbs_from_be::<$n>(digest)
                };
                CURVE.fnn.reduce_once(&e)
            }

            fn x_mod_n(x_mont: &[u64; $n]) -> [u64; $n] {
                CURVE.fnn.reduce_once(&CURVE.fp.from_mont(x_mont))
            }

            /// Core of FIPS 186-5 6.4.1 steps 4 to 9 for a given `k`; `None` when `r` or `s` is zero.
            fn sign_scalar(d: &SecretKey, e: &[u64; $n], k: &[u64; $n]) -> Option<([u64; $n], [u64; $n])> {
                // `rp = k * G` and its affine y are functions of the nonce; only `x` (as `r`) is published.
                let rp = Secret::new(CURVE.mul(k, &CURVE.generator()));
                let mut x = SecretLimbs::<$n>::new([0; $n]);
                let mut y = SecretLimbs::<$n>::new([0; $n]);
                CURVE.to_affine_into(&rp, &mut x, &mut y)?;
                let r = x_mod_n(&x);
                if is_zero_bit(&r) == 1 {
                    return None;
                }
                let f = &CURVE.fnn;
                let km = SecretLimbs::<$n>::new(f.to_mont(k));
                let kinv = SecretLimbs::<$n>::new(f.inv(&km));
                let rm = f.to_mont(&r);
                let dm = SecretLimbs::<$n>::new(f.to_mont(&d.limbs()));
                let em = f.to_mont(e);
                // `r` and `e` are public, so `r d` and `e + r d` each give away `d`.
                let rd = SecretLimbs::<$n>::new(f.mul(&rm, &dm));
                let sum = SecretLimbs::<$n>::new(f.add(&em, &rd));
                let sm = SecretLimbs::<$n>::new(f.mul(&kinv, &sum));
                let s = f.from_mont(&sm);
                if is_zero_bit(&s) == 1 {
                    return None;
                }
                #[cfg(test)]
                let s = {
                    let mut s = s;
                    if crate::fault::armed() {
                        s[0] ^= 1;
                    }
                    s
                };
                Some((r, s))
            }

            /// The `sign-verify` check: the signature just made verifies under the public key of `key`. A fault in
            /// the signing computation (a flipped bit in `r` or `s`) makes this fail, and a faulty signature of ECDSA
            /// leaks the private key, so the signature is not released. Without the feature it does nothing.
            #[cfg_attr(not(feature = "sign-verify"), allow(clippy::unnecessary_wraps, unused_variables))]
            fn self_check(
                key: &SecretKey,
                digest: &[u8],
                signature: [u8; SIGNATURE_LEN],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                // The public key is derived from the secret: one more full base-point multiplication.
                #[cfg(feature = "sign-verify")]
                let signature = self_check_with(&key.public_key_unchecked(), digest, signature)?;
                Ok(signature)
            }

            /// [`self_check`] under a public key the caller already holds, which saves the multiplication that derives it.
            /// A key that is not the signer's fails the check and the signature is withheld: the check is never skipped.
            #[cfg_attr(not(feature = "sign-verify"), allow(clippy::unnecessary_wraps, unused_variables))]
            fn self_check_with(
                public: &PublicKey,
                digest: &[u8],
                signature: [u8; SIGNATURE_LEN],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                #[cfg(feature = "sign-verify")]
                if verify_unchecked(public, digest, &signature).is_err() {
                    return Err(Error::Invalid("signature failed its self-check"));
                }
                Ok(signature)
            }

            fn pack(r: &[u64; $n], s: &[u64; $n]) -> [u8; SIGNATURE_LEN] {
                let mut out = [0u8; SIGNATURE_LEN];
                let (rb, sb) = out.split_at_mut($len);
                limbs_to_be(r, rb);
                limbs_to_be(s, sb);
                out
            }

            fn in_range(v: &[u64; $n]) -> bool {
                is_zero_bit(v) == 0 && lt(v, CURVE.order())
            }

            /// Signs `digest` with the caller-chosen nonce `k` (big-endian, [`SCALAR_LEN`] octets).
            ///
            /// The nonce must be uniformly random and secret, or derived by RFC 6979; reusing or biasing it
            /// reveals the private key. Prefer [`sign_deterministic`].
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`]/[`Error::TooLong`] for the wrong nonce width, [`Error::Invalid`] when `k`
            /// is outside `[1, n-1]` or yields `r = 0` or `s = 0` (choose another nonce).
            pub fn sign_with_nonce(
                key: &SecretKey,
                digest: &[u8],
                k: &[u8],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(false, "FIPS mode: an ECDSA nonce is not chosen by the caller; use sign_deterministic (FIPS 186-5)")?;
                sign_with_nonce_unchecked(key, digest, k)
            }

            /// [`sign_with_nonce`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
            pub(crate) fn sign_with_nonce_unchecked(
                key: &SecretKey,
                digest: &[u8],
                k: &[u8],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                self_check(key, digest, sign_with_nonce_core(key, digest, k)?)
            }

            /// [`sign_with_nonce_unchecked`] without the `sign-verify` check: what the wipe and trace tests measure.
            fn sign_with_nonce_core(
                key: &SecretKey,
                digest: &[u8],
                k: &[u8],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                if k.len() < $len {
                    return Err(Error::Truncated);
                }
                if k.len() > $len {
                    return Err(Error::TooLong("nonce"));
                }
                let kl = SecretLimbs::<$n>::new(limbs_from_be::<$n>(k));
                if !in_range(&kl) {
                    return Err(Error::Invalid("nonce outside [1, n-1]"));
                }
                let e = digest_to_scalar(digest);
                match sign_scalar(key, &e, &kl) {
                    Some((r, s)) => Ok(pack(&r, &s)),
                    None => Err(Error::Invalid("nonce gives r or s equal to zero")),
                }
            }

            /// The FIPS-mode rules of [`sign_deterministic`], shared with [`sign_deterministic_with_public`].
            #[cfg_attr(not(feature = "fips-mode"), allow(clippy::unnecessary_wraps, unused_variables))]
            fn sign_deterministic_gate<H: Hmac>(digest: &[u8], hmac: &H) -> Result<(), Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(hmac.module_hash().is_some(), "FIPS mode: deterministic ECDSA needs the HMAC of this crate (fips::HmacSha256 and the like)")?;
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(
                    digest.len() >= if $len < 64 { $len } else { 64 },
                    "FIPS mode: the hash is at least as strong as the curve (FIPS 186-5)",
                )?;
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(
                    digest.len() == hmac.output_len(),
                    "FIPS mode: the HMAC is that of the hash of the digest (FIPS 186-5 A.3.3)",
                )?;
                #[cfg(feature = "fips-mode")]
                crate::fips::require(hmac.module_hash().map_or(&[], |hash| hash.0))?;
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(
                    $fips_sign,
                    "FIPS mode: this curve is not approved for ECDSA signature generation (FIPS 186-5 table 1, SP 800-131A rev. 2 table 2)",
                )?;
                #[cfg(feature = "fips-mode")]
                crate::fips::require($fips_needs)?;
                #[cfg(feature = "fips-mode")]
                crate::fips::require(crate::fips::needs::ECDSA_SIGN)?;
                Ok(())
            }

            /// Deterministic ECDSA (RFC 6979 3.2) using the caller's HMAC. Like RFC 6979 3.4 it loops on `r = 0`, and
            /// it also loops on `s = 0`, where FIPS 186-5 6.4.1 step 11 says to output failure (both about 2^-256). `digest` is `H(M)` and `hmac` must
            /// be HMAC with the same `H`.
            ///
            /// # Errors
            ///
            /// [`Error::Unsupported`] when the HMAC output length is zero.
            pub fn sign_deterministic<H: Hmac>(
                key: &SecretKey,
                digest: &[u8],
                hmac: &H,
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                sign_deterministic_gate(digest, hmac)?;
                sign_deterministic_unchecked(key, digest, hmac)
            }

            /// [`sign_deterministic`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
            pub(crate) fn sign_deterministic_unchecked<H: Hmac>(
                key: &SecretKey,
                digest: &[u8],
                hmac: &H,
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                self_check(key, digest, sign_deterministic_core(key, digest, hmac)?)
            }

            /// [`sign_deterministic`] for a caller that already holds the public key of `key`: the `sign-verify` check
            /// (see the module documentation) verifies the signature under `public` instead of deriving the public key from
            /// the secret again, which is one full base-point multiplication, about a third of the cost of a signature. The
            /// signature is bit-identical to [`sign_deterministic`]'s. If `public` is not the public key of `key` the
            /// check fails and nothing is returned, so a wrong key is an error, never a weaker check. Without the
            /// `sign-verify` feature `public` is not used.
            ///
            /// # Errors
            ///
            /// As [`sign_deterministic`]; [`Error::Invalid`] also when the signature does not verify under `public`.
            pub fn sign_deterministic_with_public<H: Hmac>(
                key: &SecretKey,
                public: &PublicKey,
                digest: &[u8],
                hmac: &H,
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                sign_deterministic_gate(digest, hmac)?;
                self_check_with(public, digest, sign_deterministic_core(key, digest, hmac)?)
            }

            /// [`sign_deterministic_with_public`] after the rules of `policy`.
            ///
            /// # Errors
            ///
            /// [`Error::Policy`] for a refusal; otherwise as [`sign_deterministic_with_public`].
            pub fn sign_deterministic_with_public_under_policy<H: Hmac>(
                key: &SecretKey,
                public: &PublicKey,
                digest: &[u8],
                hmac: &H,
                policy: &crate::policy::Policy,
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                policy.check_alg(crate::policy::Alg::Ecdsa)?;
                policy.check_curve(crate::$curve::CURVE_ID)?;
                sign_deterministic_with_public(key, public, digest, hmac)
            }

            /// [`sign_with_nonce`] for a caller that already holds the public key of `key`; the `sign-verify` check uses
            /// `public` as [`sign_deterministic_with_public`] describes.
            ///
            /// # Errors
            ///
            /// As [`sign_with_nonce`]; [`Error::Invalid`] also when the signature does not verify under `public`.
            pub fn sign_with_nonce_with_public(
                key: &SecretKey,
                public: &PublicKey,
                digest: &[u8],
                k: &[u8],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(false, "FIPS mode: an ECDSA nonce is not chosen by the caller; use sign_deterministic (FIPS 186-5)")?;
                self_check_with(public, digest, sign_with_nonce_core(key, digest, k)?)
            }

            /// [`sign_deterministic_unchecked`] without the `sign-verify` check: what the wipe tests measure.
            fn sign_deterministic_core<H: Hmac>(
                key: &SecretKey,
                digest: &[u8],
                hmac: &H,
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                let hlen = hmac.output_len();
                if hlen == 0 {
                    return Err(Error::Unsupported("zero-length HMAC"));
                }
                // A full copy of the private scalar; wiped when `x` drops, on every exit.
                let x = Secret::new(key.expose_bytes());
                let e = digest_to_scalar(digest);
                let mut h_oct = [0u8; $len];
                limbs_to_be(&e, &mut h_oct);

                // `K` and `V` of RFC 6979: each is wiped when it is replaced and on every exit.
                let mut v = Secret::new(alloc::vec![1u8; hlen]);
                let mut kk = Secret::new(alloc::vec![0u8; hlen]);
                for tag in [0u8, 1u8] {
                    kk = Secret::new(hmac.mac(&kk, &[&v, &[tag], &x[..], &h_oct]));
                    v = Secret::new(hmac.mac(&kk, &[&v]));
                }
                let result = loop {
                    let mut t = Secret::new(Vec::with_capacity($len + hlen));
                    while t.len() < $len {
                        v = Secret::new(hmac.mac(&kk, &[&v]));
                        t.extend_from_slice(&v);
                    }
                    // RFC 6979 3.2 step h.3: `k = bits2int(T)`, the leftmost `qlen` bits of `T`.
                    let mut k = SecretLimbs::<$n>::new(limbs_from_be::<$n>(&t[..$len]));
                    drop_excess_bits(&mut k);
                    drop(t);
                    if in_range(&k) {
                        if let Some((r, s)) = sign_scalar(key, &e, &k) {
                            break pack(&r, &s);
                        }
                    }
                    kk = Secret::new(hmac.mac(&kk, &[&v, &[0u8]]));
                    v = Secret::new(hmac.mac(&kk, &[&v]));
                };
                Ok(result)
            }

            /// Verifies a raw `r || s` signature over `digest` (FIPS 186-5 6.4.2).
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`]/[`Error::TooLong`] for a wrong signature width and [`Error::Invalid`]
            /// when `r` or `s` is outside `[1, n-1]` or the signature does not verify.
            pub fn verify(key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<(), Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(super::approved_digest_len(digest.len()), "FIPS mode: the digest is not the length of the output of an approved hash (FIPS 186-5 section 6.4, SP 800-131A rev. 2 table 8)")?;
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(
                    $fips_verify,
                    "FIPS mode: this curve is not approved for ECDSA signature verification (FIPS 186-5 table 1, SP 800-131A rev. 2 table 2)",
                )?;
                #[cfg(feature = "fips-mode")]
                crate::fips::require($fips_needs)?;
                #[cfg(feature = "fips-mode")]
                crate::fips::require(crate::fips::needs::ECDSA_VERIFY)?;
                verify_unchecked(key, digest, signature)
            }

            /// [`verify`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
            pub(crate) fn verify_unchecked(key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<(), Error> {
                if signature.len() < SIGNATURE_LEN {
                    return Err(Error::Truncated);
                }
                if signature.len() > SIGNATURE_LEN {
                    return Err(Error::TooLong("signature"));
                }
                let r = limbs_from_be::<$n>(&signature[..$len]);
                let s = limbs_from_be::<$n>(&signature[$len..]);
                if !in_range(&r) || !in_range(&s) {
                    return Err(Error::Invalid("r or s outside [1, n-1]"));
                }
                let f = &CURVE.fnn;
                let e = digest_to_scalar(digest);
                let sinv = f.inv(&f.to_mont(&s));
                let u = f.from_mont(&f.mul(&f.to_mont(&e), &sinv));
                let v = f.from_mont(&f.mul(&f.to_mont(&r), &sinv));
                let (qx, qy) = key.affine_mont();
                // Everything here is public, so the variable-time double-scalar path is used (see
                // `Curve::mul_add_vartime`): u * G + v * Q in one chain of doublings.
                let sum = CURVE.mul_add_vartime(
                    &u,
                    &CURVE.generator(),
                    &v,
                    &CURVE.from_affine(&qx, &qy),
                );
                if x_matches_r(&sum, &r) {
                    Ok(())
                } else {
                    Err(Error::Invalid("signature rejected"))
                }
            }

            /// `x(P) mod n == r` for a projective `P`, without inverting `Z`: `x = X / Z`, and `x mod n` is
            /// `r` exactly when `x == r` or `x == r + n` (the latter only when `r + n < p`). The identity
            /// (`Z == 0`) never matches. Public data only.
            fn x_matches_r(p: &crate::weier::Proj<$n>, r: &[u64; $n]) -> bool {
                let fp = &CURVE.fp;
                if is_zero_bit(&p.z) == 1 {
                    return false;
                }
                if fp.mul(&fp.to_mont(r), &p.z) == p.x {
                    return true;
                }
                let (rn, carry) = crate::mont::add_n(r, CURVE.order());
                carry == 0
                    && lt(&rn, &fp.m)
                    && fp.mul(&fp.to_mont(&rn), &p.z) == p.x
            }

            #[cfg(test)]
            mod tests {
                use super::{CURVE, x_matches_r};
                use crate::weier::Proj;

                /// The `r + n` branch of the inversion-free check needs a point whose x lies in `[n, p)`, which
                /// a real signature reaches with probability about 2^-128 on these curves; so the function is
                /// driven directly with a projective `(X : Y : Z)` built from chosen values.
                #[test]
                fn x_matches_r_accepts_r_and_r_plus_n_only() {
                    let fp = &CURVE.fp;
                    let at = |v: &[u64; $n], z: &[u64; $n]| Proj {
                        x: fp.mul(&fp.to_mont(v), z),
                        y: fp.one(),
                        z: *z,
                    };
                    let mut r = [0u64; $n];
                    r[0] = 5;
                    let mut zl = [0u64; $n];
                    zl[0] = 7;
                    zl[1] = 3;
                    let z = fp.to_mont(&zl);
                    assert!(x_matches_r(&at(&r, &z), &r), "x == r");
                    let (rn, carry) = crate::mont::add_n(&r, CURVE.order());
                    assert_eq!(carry, 0);
                    assert!(x_matches_r(&at(&rn, &z), &r), "x == r + n");
                    let mut r2 = r;
                    r2[0] += 1;
                    assert!(!x_matches_r(&at(&r, &z), &r2));
                    assert!(!x_matches_r(&at(&rn, &z), &r2));
                    let mut big = *CURVE.order();
                    big[0] -= 1; // n - 1: n - 1 + n is not below p, so only x == r can match
                    assert!(x_matches_r(&at(&big, &z), &big));
                    let mut inf = at(&r, &z);
                    inf.z = [0; $n];
                    assert!(!x_matches_r(&inf, &r), "the identity never matches");
                }

                /// Signing publishes `x(k G) mod n`. A nonce whose point has `x` in `[n, p)` cannot be built (it needs a
                /// discrete logarithm), so the private function is driven directly.
                #[test]
                fn x_mod_n_reduces_modulo_the_group_order() {
                    let fp = &CURVE.fp;
                    let of = |v: &[u64; $n]| super::x_mod_n(&fp.to_mont(v));
                    let mut five = [0u64; $n];
                    five[0] = 5;
                    let (above, carry) = crate::mont::add_n(&five, CURVE.order());
                    assert_eq!(carry, 0);
                    assert_eq!(of(&above), five, "n + 5");
                    assert_eq!(of(CURVE.order()), [0; $n], "n");
                    assert_eq!(of(&five), five, "below n");
                }

                /// A deterministic stand-in MAC (not HMAC: only the signing control flow is under test here).
                struct FakeMac;

                impl super::Hmac for FakeMac {
                    fn output_len(&self) -> usize {
                        32
                    }
                    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> alloc::vec::Vec<u8> {
                        let mut out = [0u8; 32];
                        let mut s = 0x9e37_79b9_7f4a_7c15u64;
                        for b in key.iter().chain(parts.iter().flat_map(|p| p.iter())) {
                            s = (s ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3).rotate_left(13);
                        }
                        for (i, o) in out.iter_mut().enumerate() {
                            s = s.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(i as u64 + 1);
                            *o = (s >> 56) as u8;
                        }
                        out.to_vec()
                    }
                }

                fn test_key() -> super::SecretKey {
                    let mut d = [0x5au8; $len];
                    d[0] = 0x11 & $top;
                    super::SecretKey::from_bytes(&d).expect("in range")
                }

                /// A fault in the signing computation (the injected flip of one bit of `s`) is not released: both signing
                /// paths return an error under `sign-verify`, and without the feature the faulty signature comes out
                /// and does not verify (which is what the check is there to prevent).
                #[test]
                fn a_faulty_signature_is_not_released() {
                    let key = test_key();
                    let digest = [0x42u8; 32];
                    let mut k = [0x33u8; $len];
                    k[0] = 0x01;
                    let by_nonce = crate::fault::inject(|| super::sign_with_nonce(&key, &digest, &k));
                    let by_rfc6979 = crate::fault::inject(|| super::sign_deterministic(&key, &digest, &FakeMac));
                    #[cfg(feature = "sign-verify")]
                    {
                        assert_eq!(by_nonce, Err(super::Error::Invalid("signature failed its self-check")));
                        assert_eq!(by_rfc6979, Err(super::Error::Invalid("signature failed its self-check")));
                    }
                    #[cfg(not(feature = "sign-verify"))]
                    for sig in [by_nonce.unwrap(), by_rfc6979.unwrap()] {
                        assert!(super::verify(&key.public_key(), &digest, &sig).is_err());
                    }
                    // and with no fault the check passes
                    let sig = super::sign_with_nonce(&key, &digest, &k).unwrap();
                    assert!(super::verify(&key.public_key(), &digest, &sig).is_ok());
                }

                /// The `_with_public` signers return the very signature the plain ones do, keep the fault check (a faulty
                /// signature is not released, with the caller's public key as with the derived one), and treat a public key
                /// that is not the signer's as an error, not as a reason to skip the check.
                #[test]
                fn signing_with_the_public_key_in_hand_is_bit_identical_and_keeps_the_fault_check() {
                    let key = test_key();
                    let public = key.public_key();
                    let digest = [0x42u8; 32];
                    let mut k = [0x33u8; $len];
                    k[0] = 0x01;
                    assert_eq!(
                        super::sign_with_nonce_with_public(&key, &public, &digest, &k),
                        super::sign_with_nonce(&key, &digest, &k)
                    );
                    assert_eq!(
                        super::sign_deterministic_with_public(&key, &public, &digest, &FakeMac),
                        super::sign_deterministic(&key, &digest, &FakeMac)
                    );
                    assert_eq!(
                        super::sign_deterministic_with_public_under_policy(
                            &key,
                            &public,
                            &digest,
                            &FakeMac,
                            &crate::policy::Policy::PERMISSIVE
                        ),
                        super::sign_deterministic(&key, &digest, &FakeMac)
                    );
                    let by_nonce = crate::fault::inject(|| super::sign_with_nonce_with_public(&key, &public, &digest, &k));
                    let by_rfc6979 =
                        crate::fault::inject(|| super::sign_deterministic_with_public(&key, &public, &digest, &FakeMac));
                    let mut other = key.expose_bytes();
                    other[$len - 1] ^= 1;
                    let other = super::SecretKey::from_bytes(&other).expect("in range");
                    let wrong_nonce = super::sign_with_nonce_with_public(&key, &other.public_key(), &digest, &k);
                    let wrong_rfc6979 = super::sign_deterministic_with_public(&key, &other.public_key(), &digest, &FakeMac);
                    #[cfg(feature = "sign-verify")]
                    for r in [by_nonce, by_rfc6979, wrong_nonce, wrong_rfc6979] {
                        assert_eq!(r, Err(super::Error::Invalid("signature failed its self-check")));
                    }
                    #[cfg(not(feature = "sign-verify"))]
                    {
                        for sig in [by_nonce.unwrap(), by_rfc6979.unwrap()] {
                            assert!(super::verify(&public, &digest, &sig).is_err());
                        }
                        // the public key is not consulted
                        assert!(wrong_nonce.is_ok() && wrong_rfc6979.is_ok());
                    }
                }

                /// The secret values `sign_deterministic` holds are in wiping guards: the copy of the private
                /// scalar, the nonce, its inverse, `d`, `r d`, `e + r d` and the product in Montgomery form, and
                /// the point `k * G`. Each guard that drops holding a non-zero value is counted (see `ct::observe`), so
                /// removing a guard from `sign_scalar` or `sign_deterministic` lowers the count. Wiping itself is
                /// not observable from safe Rust except through the guard's own post-condition, which the guard
                /// asserts in test builds.
                #[test]
                fn deterministic_signing_wipes_key_nonce_and_inverse() {
                    let key = test_key();
                    // x (key copy), k, rp, the two of `Curve::mul` (running point, selected entry), x, y, the inverse
                    // of Z with the power table and running power behind it, km, kinv with its power table and running
                    // power, dm and the `limbs()` it came from, r d, e + r d, sm (19). Then `V` after the first round of step d-g, `K` and `V` after the second, one `V`
                    // per 32 octets of `T`, `T` itself, and the final `K` and `V`.
                    let expected = 19 + 6 + usize::div_ceil($len, 32);
                    // A curve whose order is well below a power of two (Brainpool: 55 to 84 percent of it) rejects the
                    // first candidate `k` of RFC 6979 for some digests, and every rejection runs the loop of step h
                    // again, with its own guards. The count is exact for a digest that draws no rejection, and never
                    // lower: a removed guard fails for every digest, because one rejection adds at least five.
                    let mut checked = false;
                    for fill in 0xa5u8..0xe5 {
                        let digest = [fill; 32];
                        let before = crate::ct::observe::nonzero_drops();
                        let sig = super::sign_deterministic_core(&key, &digest, &FakeMac).expect("signs");
                        let wiped = crate::ct::observe::nonzero_drops() - before;
                        assert!(wiped >= expected, "guards that held a secret when dropped: {wiped} for {expected}");
                        if wiped == expected {
                            let again = super::sign_deterministic_core(&key, &digest, &FakeMac).expect("signs");
                            assert_eq!(sig, again, "deterministic");
                            assert!(super::verify(&key.public_key(), &digest, &sig).is_ok());
                            checked = true;
                            break;
                        }
                    }
                    assert!(checked, "no digest drew an acceptable first nonce, or a guard is missing");
                }

                #[test]
                fn signing_with_a_nonce_wipes_the_nonce_and_its_inverse() {
                    let key = test_key();
                    let mut k = [0x33u8; $len];
                    k[0] = 0x01;
                    let before = crate::ct::observe::nonzero_drops();
                    let sig = super::sign_with_nonce_core(&key, &[7u8; 32], &k).expect("signs");
                    let wiped = crate::ct::observe::nonzero_drops() - before;
                    // kl, rp, the two of `Curve::mul`, x, y, the inverse of Z with its power table and running
                    // power, km, kinv with its power table and running power, dm and its `limbs()`, r d, e + r d, sm.
                    assert_eq!(wiped, 18);
                    assert!(super::verify(&key.public_key(), &[7u8; 32], &sig).is_ok());
                }

                /// Scalars as big-endian octets for the trace tests: one, two, `n - 1`, the weight-one top bit, all
                /// bits set below the top byte, an alternating pattern and a scatter.
                fn shapes() -> alloc::vec::Vec<[u8; $len]> {
                    let mut out = alloc::vec::Vec::new();
                    for last in [1u8, 2] {
                        let mut v = [0u8; $len];
                        v[$len - 1] = last;
                        out.push(v);
                    }
                    let mut nm1 = *CURVE.order();
                    nm1[0] -= 1;
                    let mut v = [0u8; $len];
                    crate::mont::limbs_to_be(&nm1, &mut v);
                    out.push(v);
                    let mut v = [0u8; $len];
                    v[0] = ($top >> 1) + 1;
                    out.push(v);
                    let mut v = [0xffu8; $len];
                    v[0] = $top >> 1;
                    out.push(v);
                    let mut v = [0xa5u8; $len];
                    v[0] &= $top;
                    out.push(v);
                    let mut v = [0u8; $len];
                    for (i, b) in v.iter_mut().enumerate() {
                        *b = u8::try_from(i & 0xff).unwrap().wrapping_mul(37).wrapping_add(11);
                    }
                    v[0] = 0x31 & $top;
                    out.push(v);
                    out
                }

                /// The secret-scalar operations (the multiplier, the nonce inversion by a fixed exponent, the
                /// signature scalars) perform the same sequence of field operations and table selects for every
                /// private key, nonce and digest: the trace of `sign_with_nonce`, `ecdh` and `public_key` is
                /// the same for scalars of every shape. A skipped addition on a zero window digit, a
                /// short-cut inversion or a conditional field operation changes it. The control is
                /// `mul_add_vartime`, which does depend on its (public) scalars.
                #[test]
                fn secret_scalar_operations_perform_the_same_operations_for_every_secret() {
                    use crate::mont::trace;
                    let shapes = shapes();
                    let peer = test_key().public_key();
                    let digest = [0x42u8; 32];
                    let (sign_ref, _) = trace::of(|| super::sign_with_nonce_core(&test_key(), &digest, &shapes[2]).unwrap());
                    let (ecdh_ref, _) = trace::of(|| crate::$curve::ecdh(&test_key(), &peer).unwrap());
                    let (pub_ref, _) = trace::of(|| test_key().public_key());
                    assert!(sign_ref.0 > 1000 && ecdh_ref.0 > 1000 && pub_ref.0 > 1000, "the trace must see the multiplier");
                    for d in &shapes {
                        let key = super::SecretKey::from_bytes(d).expect("in range");
                        let (t, _) = trace::of(|| crate::$curve::ecdh(&key, &peer).unwrap());
                        assert_eq!(t, ecdh_ref, "ecdh, scalar {d:?}");
                        let (t, _) = trace::of(|| key.public_key());
                        assert_eq!(t, pub_ref, "public_key, scalar {d:?}");
                        for k in &shapes {
                            let (t, r) = trace::of(|| super::sign_with_nonce_core(&key, &digest, k));
                            r.expect("signs");
                            assert_eq!(t, sign_ref, "sign, key {d:?} nonce {k:?}");
                        }
                    }
                    for dg in [&[0u8; 32][..], &[0xffu8; 32][..], &[1u8][..], &[]] {
                        let (t, r) = trace::of(|| super::sign_with_nonce_core(&test_key(), dg, &shapes[5]));
                        r.expect("signs");
                        assert_eq!(t, sign_ref, "digest {dg:?}");
                    }
                    // Control: the verification path skips zero windows, so its work depends on its scalars.
                    let g = CURVE.generator();
                    let (lo, _) = trace::of(|| CURVE.mul_add_vartime(&[1; $n], &g, &[1; $n], &g));
                    let (hi, _) = trace::of(|| CURVE.mul_add_vartime(&[u64::MAX; $n], &g, &[u64::MAX; $n], &g));
                    assert_ne!(lo, hi);
                }

                #[test]
                fn key_import_and_public_key_wipe_the_scalar_and_the_projective_point() {
                    let mut d = [0x5au8; $len];
                    d[0] = 0x11 & $top;
                    let before = crate::ct::observe::nonzero_drops();
                    let key = super::SecretKey::from_bytes(&d).expect("in range");
                    assert_eq!(crate::ct::observe::nonzero_drops() - before, 1, "the limbs of d");
                    let before = crate::ct::observe::nonzero_drops();
                    let _ = key.public_key();
                    // the scalar limbs, the two of `Curve::mul`, `d * G`, the inverse of Z, its power table and running
                    // power.
                    assert_eq!(crate::ct::observe::nonzero_drops() - before, 7);
                }

                #[test]
                fn ecdh_wipes_the_scalar_copy_and_the_shared_point() {
                    let a = test_key();
                    let mut other = [0x77u8; $len];
                    other[0] = 0x01;
                    let b = super::SecretKey::from_bytes(&other).expect("in range");
                    let peer = b.public_key();
                    let before = crate::ct::observe::nonzero_drops();
                    let s1 = crate::$curve::ecdh(&a, &peer).expect("agrees");
                    let wiped = crate::ct::observe::nonzero_drops() - before;
                    // the scalar limbs, the two of `Curve::mul`, the shared point, the inverse of Z, its power
                    // table and running power, the affine x and y, the plain x.
                    assert_eq!(wiped, 10);
                    let s2 = crate::$curve::ecdh(&b, &a.public_key()).expect("agrees");
                    assert_eq!(s1.as_bytes(), s2.as_bytes());
                }
            }

            /// [`verify`] after the rules of `policy`: ECDSA allowed and this curve allowed.
            ///
            /// # Errors
            ///
            /// [`Error::Policy`] for a refusal; otherwise as [`verify`].
            pub fn verify_under_policy(
                key: &PublicKey,
                digest: &[u8],
                signature: &[u8],
                policy: &crate::policy::Policy,
            ) -> Result<(), Error> {
                policy.check_alg(crate::policy::Alg::Ecdsa)?;
                policy.check_verify_curve(crate::$curve::CURVE_ID)?;
                verify(key, digest, signature)
            }

            /// [`verify_der`] after the rules of `policy`.
            ///
            /// # Errors
            ///
            /// [`Error::Policy`] for a refusal; otherwise as [`verify_der`].
            pub fn verify_der_under_policy(
                key: &PublicKey,
                digest: &[u8],
                der: &[u8],
                policy: &crate::policy::Policy,
            ) -> Result<(), Error> {
                policy.check_alg(crate::policy::Alg::Ecdsa)?;
                policy.check_verify_curve(crate::$curve::CURVE_ID)?;
                verify_der(key, digest, der)
            }

            /// [`sign_deterministic`] after the rules of `policy`.
            ///
            /// # Errors
            ///
            /// [`Error::Policy`] for a refusal; otherwise as [`sign_deterministic`].
            pub fn sign_deterministic_under_policy<H: Hmac>(
                key: &SecretKey,
                digest: &[u8],
                hmac: &H,
                policy: &crate::policy::Policy,
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                policy.check_alg(crate::policy::Alg::Ecdsa)?;
                policy.check_curve(crate::$curve::CURVE_ID)?;
                sign_deterministic(key, digest, hmac)
            }

            /// Verifies a DER `ECDSA-Sig-Value` signature; see [`parse_der`] for the strictness applied.
            ///
            /// # Errors
            ///
            /// Everything [`parse_der`] and [`verify`] return.
            pub fn verify_der(key: &PublicKey, digest: &[u8], der: &[u8]) -> Result<(), Error> {
                verify(key, digest, &parse_der(der)?)
            }

            /// Decodes `SEQUENCE { INTEGER r, INTEGER s }` to raw `r || s` under strict DER.
            ///
            /// Refused: any tag other than `30`/`02`; non-minimal lengths and every long form but the one-octet `81 LL` of a
            /// SEQUENCE body of at least 128 octets (only P-521 reaches it; INTEGER lengths are always short form); length mismatches and trailing
            /// octets; empty integers; negative integers; redundant leading zero octets; integers wider than
            /// the group order. Range (`1..n-1`) is checked by [`verify`].
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`] or [`Error::Invalid`].
            pub fn parse_der(der: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
                if der.len() < 2 {
                    return Err(Error::Truncated);
                }
                if der[0] != 0x30 {
                    return Err(Error::Invalid("signature is not a SEQUENCE"));
                }
                // Short form below 128; the one-octet long form `81 LL` only for LL >= 128 (minimal DER), which a
                // P-521 signature needs (its body can reach 138 octets). Anything else is refused.
                let (body_len, header) = if der[1] & 0x80 == 0 {
                    (usize::from(der[1]), 2)
                } else {
                    if der[1] != 0x81 {
                        return Err(Error::Invalid("non-minimal or oversized DER length"));
                    }
                    if der.len() < 3 {
                        return Err(Error::Truncated);
                    }
                    if der[2] < 0x80 {
                        return Err(Error::Invalid("non-minimal or oversized DER length"));
                    }
                    (usize::from(der[2]), 3)
                };
                let body = &der[header..];
                if body.len() < body_len {
                    return Err(Error::Truncated);
                }
                if body.len() > body_len {
                    return Err(Error::Invalid("trailing octets after signature"));
                }
                let (r, rest) = take_integer(body)?;
                let (s, rest) = take_integer(rest)?;
                if !rest.is_empty() {
                    return Err(Error::Invalid("trailing octets inside signature"));
                }
                let mut out = [0u8; SIGNATURE_LEN];
                out[$len - r.len()..$len].copy_from_slice(r);
                out[SIGNATURE_LEN - s.len()..].copy_from_slice(s);
                Ok(out)
            }

            /// One DER INTEGER; returns its magnitude without the pad octet, and the remainder.
            fn take_integer(input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
                if input.len() < 2 {
                    return Err(Error::Truncated);
                }
                if input[0] != 0x02 {
                    return Err(Error::Invalid("expected INTEGER"));
                }
                if input[1] & 0x80 != 0 {
                    return Err(Error::Invalid("non-minimal or oversized DER length"));
                }
                let len = usize::from(input[1]);
                if input.len() < 2 + len {
                    return Err(Error::Truncated);
                }
                if len == 0 {
                    return Err(Error::Invalid("empty INTEGER"));
                }
                let (content, rest) = input[2..].split_at(len);
                if content[0] & 0x80 != 0 {
                    return Err(Error::Invalid("negative INTEGER"));
                }
                let mag = if content[0] == 0 && len > 1 {
                    if content[1] & 0x80 == 0 {
                        return Err(Error::Invalid("non-minimal INTEGER"));
                    }
                    &content[1..]
                } else {
                    content
                };
                if mag.len() > $len {
                    return Err(Error::Invalid("INTEGER wider than the group order"));
                }
                Ok((mag, rest))
            }

            /// Encodes a raw `r || s` signature as DER `ECDSA-Sig-Value`.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`]/[`Error::TooLong`] for the wrong width.
            pub fn encode_der(signature: &[u8]) -> Result<Vec<u8>, Error> {
                if signature.len() < SIGNATURE_LEN {
                    return Err(Error::Truncated);
                }
                if signature.len() > SIGNATURE_LEN {
                    return Err(Error::TooLong("signature"));
                }
                let mut body = Vec::with_capacity(MAX_DER_LEN);
                for part in signature.chunks($len) {
                    let first = part.iter().position(|b| *b != 0).unwrap_or($len - 1);
                    let mag = &part[first..];
                    body.push(0x02);
                    let pad = mag[0] & 0x80 != 0;
                    body.push(u8::try_from(mag.len() + usize::from(pad)).expect("short length"));
                    if pad {
                        body.push(0);
                    }
                    body.extend_from_slice(mag);
                }
                let mut out = Vec::with_capacity(body.len() + 3);
                out.push(0x30);
                if body.len() >= 0x80 {
                    out.push(0x81);
                }
                out.push(u8::try_from(body.len()).expect("one-octet length"));
                out.extend_from_slice(&body);
                Ok(out)
            }
        }
    };
}

ecdsa_curve!(p256, p256, 4, 32, 256, 0xff, fips_sign: true, fips_verify: true, fips_needs: &[]);
ecdsa_curve!(p384, p384, 6, 48, 384, 0xff, fips_sign: true, fips_verify: true, fips_needs: &[]);
ecdsa_curve!(p521, p521, 9, 66, 521, 0x01, fips_sign: true, fips_verify: true, fips_needs: &[]);
// P-224: len(n) = 224 is the smallest ECDSA size FIPS 186-5 table 1 lists.
ecdsa_curve!(p224, p224, 4, 28, 224, 0xff, fips_sign: true, fips_verify: true, fips_needs: crate::fips::needs::EC_SMALL);
// P-192: len(n) = 192 is below 224, so SP 800-131A rev. 2 table 2 allows verification only, as legacy use.
#[cfg(feature = "ecc-p192")]
ecdsa_curve!(p192, p192, 3, 24, 192, 0xff, fips_sign: false, fips_verify: true, fips_needs: crate::fips::needs::EC_SMALL);
// Brainpool: SP 800-186 appendix H.1 allows the curves, but this crate's mode refuses them (docs/notes/ec-curves.md).
#[cfg(feature = "brainpool")]
ecdsa_curve!(bp224r1, bp224r1, 4, 28, 224, 0xff, fips_sign: false, fips_verify: false, fips_needs: &[]);
#[cfg(feature = "brainpool")]
ecdsa_curve!(bp256r1, bp256r1, 4, 32, 256, 0xff, fips_sign: false, fips_verify: false, fips_needs: &[]);
#[cfg(feature = "brainpool")]
ecdsa_curve!(bp320r1, bp320r1, 5, 40, 320, 0xff, fips_sign: false, fips_verify: false, fips_needs: &[]);
// The order of brainpoolP384r1 starts 0x8c, so the test scalars with a leading 0xa5 would not be below it: mask 0x7f.
#[cfg(feature = "brainpool")]
ecdsa_curve!(bp384r1, bp384r1, 6, 48, 384, 0x7f, fips_sign: false, fips_verify: false, fips_needs: &[]);
#[cfg(feature = "brainpool")]
ecdsa_curve!(bp512r1, bp512r1, 8, 64, 512, 0xff, fips_sign: false, fips_verify: false, fips_needs: &[]);

// secp256k1: SP 800-186 appendix H.2 allows it for blockchain-related applications only, so the FIPS mode refuses it.
#[cfg(feature = "secp256k1")]
ecdsa_curve!(secp256k1, secp256k1, 4, 32, 256, 0xff, fips_sign: false, fips_verify: false, fips_needs: &[]);
// The binary-field curves (feature ecc-binary): src/ecdsa_binary.rs.
#[cfg(feature = "ecc-binary")]
pub use crate::ecdsa_binary::{
    sectb233, sectb283, sectb409, sectb571, sectk233, sectk283, sectk409, sectk571,
};

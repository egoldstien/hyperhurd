//! ECDSA (FIPS 186-5 6.4) over the binary-field curves of [`crate::gf2m`]: the same surface as the prime curves of
//! [`crate::ecdsa`] (signing with a caller-supplied nonce, deterministic signing per RFC 6979, raw `r || s` and DER
//! signatures, verification), generated per curve. Re-exported as `ecdsa::sectk233` and the like.
//!
//! `r` is the x-coordinate of `k G` as an integer (the polynomial-basis bit string read as a number, as RFC 6979's binary
//! examples do) reduced modulo `n`; the orders of these curves are below `2^m` by a factor of at most four, so the
//! reduction is done by the Montgomery conversion, which accepts any 64 N-bit input.

use crate::error::Error;
use alloc::vec::Vec;

/// The DER `ECDSA-Sig-Value` parser shared by every curve: `len` is the octet length of `r` and `s`. The rules are those of
/// [`crate::ecdsa`]'s `parse_der`.
pub(crate) fn parse_der(der: &[u8], len: usize, out: &mut [u8]) -> Result<(), Error> {
    if der.len() < 2 {
        return Err(Error::Truncated);
    }
    if der[0] != 0x30 {
        return Err(Error::Invalid("signature is not a SEQUENCE"));
    }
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
    let (r, rest) = take_integer(body, len)?;
    let (s, rest) = take_integer(rest, len)?;
    if !rest.is_empty() {
        return Err(Error::Invalid("trailing octets inside signature"));
    }
    out.fill(0);
    out[len - r.len()..len].copy_from_slice(r);
    out[2 * len - s.len()..].copy_from_slice(s);
    Ok(())
}

/// One DER INTEGER; its magnitude without the pad octet, and the remainder.
fn take_integer(input: &[u8], len: usize) -> Result<(&[u8], &[u8]), Error> {
    if input.len() < 2 {
        return Err(Error::Truncated);
    }
    if input[0] != 0x02 {
        return Err(Error::Invalid("expected INTEGER"));
    }
    if input[1] & 0x80 != 0 {
        return Err(Error::Invalid("non-minimal or oversized DER length"));
    }
    let n = usize::from(input[1]);
    if input.len() < 2 + n {
        return Err(Error::Truncated);
    }
    if n == 0 {
        return Err(Error::Invalid("empty INTEGER"));
    }
    let (content, rest) = input[2..].split_at(n);
    if content[0] & 0x80 != 0 {
        return Err(Error::Invalid("negative INTEGER"));
    }
    let mag = if content[0] == 0 && n > 1 {
        if content[1] & 0x80 == 0 {
            return Err(Error::Invalid("non-minimal INTEGER"));
        }
        &content[1..]
    } else {
        content
    };
    if mag.len() > len {
        return Err(Error::Invalid("INTEGER wider than the group order"));
    }
    Ok((mag, rest))
}

/// Encodes a raw `r || s` signature of `2 len` octets as DER.
pub(crate) fn encode_der(signature: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    if signature.len() < 2 * len {
        return Err(Error::Truncated);
    }
    if signature.len() > 2 * len {
        return Err(Error::TooLong("signature"));
    }
    let mut body = Vec::with_capacity(2 * (len + 3));
    for part in signature.chunks(len) {
        let first = part.iter().position(|b| *b != 0).unwrap_or(len - 1);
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

/// Generates the ECDSA API of one binary curve as a module of this one.
macro_rules! ecdsa_binary_curve {
    ($modname:ident, $curve:ident, $n:literal, $len:literal, $qbits:literal, $top:literal) => {
        /// ECDSA over the curve of the same name.
        pub mod $modname {
            use crate::ecdsa::Hmac;
            use crate::ct::Secret;
            use crate::error::Error;
            use crate::mont::{SecretLimbs, is_zero_bit, limbs_from_be, limbs_to_be, lt};
            use crate::$curve::{CURVE, PublicKey, SecretKey};
            use alloc::vec::Vec;

            /// Octets in `r`, in `s`, and in a digest-sized integer on this curve: `ceil(len(n) / 8)`.
            pub const SCALAR_LEN: usize = $len;
            /// Octets in a raw `r || s` signature.
            pub const SIGNATURE_LEN: usize = 2 * $len;
            /// Largest DER `ECDSA-Sig-Value` for this curve.
            pub const MAX_DER_LEN: usize = 2 * (2 + $len + 1) + if 2 * (2 + $len + 1) >= 0x80 { 3 } else { 2 };

            /// Bits of the last octet of an order-sized integer that exceed the order's bit length.
            const EXCESS_BITS: u32 = 8 * $len as u32 - $qbits;

            /// `x >> EXCESS_BITS` for a whole-width integer, in place (`bits2int` of RFC 6979 2.3.2 keeps the leftmost
            /// `qlen` bits of a longer input).
            fn drop_excess_bits(x: &mut [u64; $n]) {
                if EXCESS_BITS == 0 {
                    return;
                }
                for i in 0..$n {
                    let hi = if i + 1 < $n { x[i + 1] } else { 0 };
                    x[i] = (x[i] >> EXCESS_BITS) | (hi << (64 - EXCESS_BITS));
                }
            }

            /// `bits2int` followed by one conditional subtraction of `n`.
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

            /// A field element (a coordinate, below `2^m`) reduced modulo the group order.
            fn x_mod_n(x: &[u64; $n]) -> [u64; $n] {
                CURVE.fnn.from_mont(&CURVE.fnn.to_mont(x))
            }

            /// Core of FIPS 186-5 6.4.1 steps 4 to 9 for a given `k`; `None` when `r` or `s` is zero.
            fn sign_scalar(d: &SecretKey, e: &[u64; $n], k: &[u64; $n]) -> Option<([u64; $n], [u64; $n])> {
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

            /// The `sign-verify` check: the signature just made verifies under the public key of `key` (see the
            /// prime-curve `ecdsa`). Without the feature it does nothing.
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
            /// The nonce must be uniformly random and secret, or derived by RFC 6979; reusing or biasing it reveals the
            /// private key. Prefer [`sign_deterministic`].
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`]/[`Error::TooLong`] for the wrong nonce width, [`Error::Invalid`] when `k` is outside
            /// `[1, n-1]` or yields `r = 0` or `s = 0` (choose another nonce).
            pub fn sign_with_nonce(
                key: &SecretKey,
                digest: &[u8],
                k: &[u8],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(false, "FIPS mode: this curve has no self-test and no caller-chosen nonce is allowed")?;
                sign_with_nonce_unchecked(key, digest, k)
            }

            /// [`sign_with_nonce`] without the gate of the FIPS mode.
            pub(crate) fn sign_with_nonce_unchecked(
                key: &SecretKey,
                digest: &[u8],
                k: &[u8],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                self_check(key, digest, sign_with_nonce_core(key, digest, k)?)
            }

            /// [`sign_with_nonce_unchecked`] without the `sign-verify` check: what the wipe tests measure.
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

            /// Deterministic ECDSA (RFC 6979 3.2) using the caller's HMAC. Loops on `r = 0` and `s = 0`. `digest` is
            /// `H(M)` and `hmac` must be HMAC with the same `H`.
            ///
            /// # Errors
            ///
            /// [`Error::Unsupported`] when the HMAC output length is zero.
            pub fn sign_deterministic<H: Hmac>(
                key: &SecretKey,
                digest: &[u8],
                hmac: &H,
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(
                    false,
                    "FIPS mode: this curve has no self-test (SP 800-186 section 3.3 deprecates it)",
                )?;
                sign_deterministic_unchecked(key, digest, hmac)
            }

            /// [`sign_deterministic`] without the gate of the FIPS mode.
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
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(
                    false,
                    "FIPS mode: this curve has no self-test (SP 800-186 section 3.3 deprecates it)",
                )?;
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
                crate::fips::restrict(false, "FIPS mode: this curve has no self-test and no caller-chosen nonce is allowed")?;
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
                let x = Secret::new(key.expose_bytes());
                let e = digest_to_scalar(digest);
                let mut h_oct = [0u8; $len];
                limbs_to_be(&e, &mut h_oct);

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
            /// [`Error::Truncated`]/[`Error::TooLong`] for a wrong signature width and [`Error::Invalid`] when `r` or `s`
            /// is outside `[1, n-1]` or the signature does not verify.
            pub fn verify(key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<(), Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(
                    false,
                    "FIPS mode: this curve has no self-test (SP 800-186 section 3.3 deprecates it)",
                )?;
                verify_unchecked(key, digest, signature)
            }

            /// [`verify`] without the gate of the FIPS mode.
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
                let (qx, qy) = key.affine();
                // Everything here is public: the variable-time double-scalar path, `u G + v Q`.
                let sum = CURVE.mul_add_vartime(
                    &u,
                    &CURVE.generator(),
                    &v,
                    &crate::gf2m::BinCurve::<$n>::from_affine(&qx, &qy),
                );
                match CURVE.to_affine(&sum) {
                    Some((x, _)) if x_mod_n(&x) == r => Ok(()),
                    _ => Err(Error::Invalid("signature rejected")),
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

            /// Decodes `SEQUENCE { INTEGER r, INTEGER s }` to raw `r || s` under strict DER (the rules of
            /// [`crate::ecdsa::p256::parse_der`]). Range (`1..n-1`) is checked by [`verify`].
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`] or [`Error::Invalid`].
            pub fn parse_der(der: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
                let mut out = [0u8; SIGNATURE_LEN];
                super::parse_der(der, $len, &mut out)?;
                Ok(out)
            }

            /// Encodes a raw `r || s` signature as DER `ECDSA-Sig-Value`.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`]/[`Error::TooLong`] for the wrong width.
            pub fn encode_der(signature: &[u8]) -> Result<Vec<u8>, Error> {
                super::encode_der(signature, $len)
            }

            #[cfg(test)]
            mod tests {
                use super::{CURVE, SecretKey};

                /// A deterministic stand-in MAC (not HMAC: only the signing control flow is under test).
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

                fn test_key() -> SecretKey {
                    let mut d = [0x5au8; $len];
                    d[0] = ($top >> 1) & 0x01;
                    SecretKey::from_bytes(&d).expect("in range")
                }

                /// `x mod n` reduces a coordinate that can be up to four times the order.
                #[test]
                fn x_mod_n_reduces_modulo_the_group_order() {
                    let n = *CURVE.order();
                    let mut five = [0u64; $n];
                    five[0] = 5;
                    assert_eq!(super::x_mod_n(&five), five, "below n");
                    assert_eq!(super::x_mod_n(&n), [0; $n], "n");
                    let (above, c) = crate::mont::add_n(&n, &five);
                    assert_eq!(c, 0);
                    assert_eq!(super::x_mod_n(&above), five, "n + 5");
                    let (two, c) = crate::mont::add_n(&above, &n);
                    assert_eq!(c, 0);
                    assert_eq!(super::x_mod_n(&two), five, "2 n + 5");
                    let (three, c) = crate::mont::add_n(&two, &n);
                    assert_eq!(c, 0);
                    assert_eq!(super::x_mod_n(&three), five, "3 n + 5");
                }

                /// The secret scalar operations perform the same sequence of field operations, point operations and
                /// table selects for every private key, nonce and digest.
                #[test]
                fn secret_scalar_operations_perform_the_same_operations_for_every_secret() {
                    use crate::mont::trace;
                    let digest = [0x42u8; 32];
                    let mut shapes: alloc::vec::Vec<[u8; $len]> = alloc::vec::Vec::new();
                    for last in [1u8, 2] {
                        let mut v = [0u8; $len];
                        v[$len - 1] = last;
                        shapes.push(v);
                    }
                    let mut nm1 = *CURVE.order();
                    nm1[0] -= 1;
                    let mut v = [0u8; $len];
                    crate::mont::limbs_to_be(&nm1, &mut v);
                    shapes.push(v);
                    let mut v = [0xa5u8; $len];
                    v[0] &= $top >> 1;
                    shapes.push(v);
                    let mut v = [0u8; $len];
                    for (i, b) in v.iter_mut().enumerate() {
                        *b = u8::try_from(i & 0xff).unwrap().wrapping_mul(37).wrapping_add(11);
                    }
                    v[0] = ($top >> 1) & 0x01;
                    shapes.push(v);
                    let (reference, _) =
                        trace::of(|| super::sign_with_nonce_core(&test_key(), &digest, &shapes[2]).unwrap());
                    assert!(reference.0 > 1000, "the trace must see the multiplier");
                    for d in &shapes {
                        let key = SecretKey::from_bytes(d).expect("in range");
                        for k in &shapes {
                            let (t, r) = trace::of(|| super::sign_with_nonce_core(&key, &digest, k));
                            r.expect("signs");
                            assert_eq!(t, reference, "sign, key {d:?} nonce {k:?}");
                        }
                        let (t1, _) = trace::of(|| key.public_key());
                        let (t0, _) = trace::of(|| test_key().public_key());
                        assert_eq!(t0, t1, "public key {d:?}");
                    }
                    // The multiplier does the same work for the scalars 0 and n - 1 (a short cut for zero would show).
                    let (tz, _) = trace::of(|| CURVE.mul(&[0; $n], &CURVE.generator()));
                    let (tn, _) = trace::of(|| CURVE.mul(&nm1, &CURVE.generator()));
                    assert_eq!(tz, tn, "scalar 0 and scalar n - 1");
                    // Control: the verification path skips zero windows, so its work depends on its scalars.
                    let g = CURVE.generator();
                    let (lo, _) = trace::of(|| CURVE.mul_add_vartime(&[1; $n], &g, &[1; $n], &g));
                    let (hi, _) =
                        trace::of(|| CURVE.mul_add_vartime(&[u64::MAX; $n], &g, &[u64::MAX; $n], &g));
                    assert_ne!(lo, hi);
                }

                /// The secrets `sign_*` holds are in wiping guards: removing one lowers the count of guards that held a
                /// non-zero value when dropped.
                #[test]
                fn signing_wipes_the_key_copy_the_nonce_and_its_inverse() {
                    let key = test_key();
                    let mut k = [0x33u8; $len];
                    k[0] = ($top >> 1) & 0x01;
                    let before = crate::ct::observe::nonzero_drops();
                    let sig = super::sign_with_nonce_core(&key, &[7u8; 32], &k).expect("signs");
                    let wiped = crate::ct::observe::nonzero_drops() - before;
                    assert_eq!(wiped, WIPED_BY_SIGN_WITH_NONCE, "guards that held a secret when dropped");
                    assert!(super::verify(&key.public_key(), &[7u8; 32], &sig).is_ok());
                    let before = crate::ct::observe::nonzero_drops();
                    let sig = super::sign_deterministic_core(&key, &[9u8; 32], &FakeMac).expect("signs");
                    let wiped = crate::ct::observe::nonzero_drops() - before;
                    assert!(wiped >= WIPED_BY_SIGN_WITH_NONCE + 8, "{wiped} guards: the signing core plus the key copy, K, V and the candidate buffer");
                    assert!(super::verify(&key.public_key(), &[9u8; 32], &sig).is_ok());
                }

                /// A fault in the signing computation is not released under `sign-verify` (see the prime-curve test).
                #[test]
                fn a_faulty_signature_is_not_released() {
                    let key = test_key();
                    let digest = [0x42u8; 32];
                    let mut k = [0x33u8; $len];
                    k[0] = ($top >> 1) & 0x01;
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
                    k[0] = ($top >> 1) & 0x01;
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

                const WIPED_BY_SIGN_WITH_NONCE: usize = 17;
            }
        }
    };
}

ecdsa_binary_curve!(sectk233, sectk233, 4, 29, 232, 0xff);
ecdsa_binary_curve!(sectk283, sectk283, 5, 36, 281, 0x01);
ecdsa_binary_curve!(sectk409, sectk409, 7, 51, 407, 0x7f);
ecdsa_binary_curve!(sectk571, sectk571, 9, 72, 570, 0x03);
ecdsa_binary_curve!(sectb233, sectb233, 4, 30, 233, 0x01);
ecdsa_binary_curve!(sectb283, sectb283, 5, 36, 282, 0x03);
ecdsa_binary_curve!(sectb409, sectb409, 7, 52, 409, 0x01);
ecdsa_binary_curve!(sectb571, sectb571, 9, 72, 570, 0x03);

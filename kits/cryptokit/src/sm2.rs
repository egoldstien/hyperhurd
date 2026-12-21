//! SM2 (GB/T 32918, ISO/IEC 14888-3 and 18033-2): the Chinese elliptic-curve signature and public-key encryption over `curveSM2`.
//!
//! SM2 is the signature of the `ShangMi` TLS 1.3 suites (`sm2sig_sm3`, RFC 8998 section 3.2.1), of the SM2 DNSSEC algorithm
//! (RFC 9563) and of Chinese certificates; the encryption is the standard's public-key encryption. The curve is the prime
//! field curve of RFC 8998 section 3.2.1 (a 256-bit prime, `a = p - 3`, cofactor 1), run on the Weierstrass engine of `ecc`
//! (`crate::weier`) with the constant-time scalar multiplication; the hash is SM3 ([`crate::sm3`]). A deployment's refusal is
//! `Alg::Sm2` of [`crate::policy`]; the `fips-mode` feature refuses it.
//!
//! **Built:** the signature (sign with a caller nonce, verify), the identity hash `Z_A`, and the public-key encryption and decryption
//! in both the `C1 || C3 || C2` order of the current standard and the `C1 || C2 || C3` of the first edition. **Not built:** the SM2
//! key exchange protocol (GB/T 32918.3): neither the specification nor an oracle that implements it is available, and RFC 8998
//! section 3.4 forbids it in TLS 1.3. The caller supplies every random value (the nonce `k`), as everywhere in this crate.
//!
//! **Evidence.** The parameters of the curve are from RFC 8998 section 3.2.1 (served, read). The SM2 algorithms are in no served
//! document (GB/T 32918.2 and .4, ISO/IEC 14888-3 and 18033-2 are not served; RFC 8998 and RFC 9563 name SM2 without defining
//! it), so they are written from the published description and held to an **oracle**, OpenSSL 3.5's SM2: for 12 keys,
//! identities and messages, `tests/data/sm2_oracle.tsv` carries a signature that OpenSSL **produced** (this module verifies it) and a
//! signature this module's algorithm (a second, textbook big-integer implementation in the generator) made from a chosen nonce and
//! that OpenSSL **verified** (this module reproduces it bit for bit, which a nonce-driven sign function can be held to), and the same for the
//! encryption (a ciphertext OpenSSL made is decrypted here; one made from a chosen nonce and decrypted by OpenSSL is
//! reproduced here). Generator: `tests/data/new_algos_oracle.py sm2` (it needs the `openssl` command line).
//!
//! # Constant time
//!
//! Scalar multiplication by a secret (`d`, the nonce) is the engine's fixed-window constant-time one; the inversion of
//! `1 + d` and the products of the signing equation are Montgomery operations on guarded limbs, wiped when dropped.
//! Verification and the public part of encryption (`s G + t P`) are variable time on public values. Decryption's
//! `d C1` is constant time; the final comparison of `C3` is [`crate::ct::eq`].

#![allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    reason = "the names of the standard: d, k, r, s, t, e, P, G, C1, C2, C3"
)]

use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::mont::{SecretLimbs, is_zero_bit, limbs_from_be, limbs_to_be, lt};
use crate::sm3::Sm3;
use crate::weier::Curve;
use alloc::vec::Vec;

/// The length of a field element, a scalar and a coordinate in octets.
pub const SCALAR_LEN: usize = 32;
/// The default identity of RFC 8998 section 3.2.1 for certificates: `1234567812345678`.
pub const DEFAULT_ID: &[u8; 16] = b"1234567812345678";
/// The identity RFC 8998 section 3.2.1 uses for the TLS 1.3 handshake: `TLSv1.3+GM+Cipher+Suite`.
pub const TLS13_ID: &[u8; 23] = b"TLSv1.3+GM+Cipher+Suite";

/// The curve `curveSM2` (RFC 8998 section 3.2.1; `a = p - 3`).
const CURVE: Curve<4> = Curve::with_a(
    "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff",
    "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123",
    "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc",
    "28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93",
    "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
    "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0",
);

/// `a` and `b` of the curve, as octets (for `Z_A`).
const A_BYTES: [u8; 32] = {
    // p - 3: the words fffffffe, ffffffff x4, 00000000, ffffffff, fffffffc
    let mut a = [0xffu8; 32];
    a[3] = 0xfe;
    a[20] = 0;
    a[21] = 0;
    a[22] = 0;
    a[23] = 0;
    a[31] = 0xfc;
    a
};

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: SM2 is not an approved algorithm";

#[cfg_attr(not(feature = "fips-mode"), allow(clippy::unnecessary_wraps))]
fn fips_gate() -> Result<()> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, NOT_APPROVED)?;
    Ok(())
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0);
    }
    out
}

fn in_range(v: &[u64; 4]) -> bool {
    is_zero_bit(v) == 0 && lt(v, CURVE.order())
}

/// A private key: an integer `d` with `1 <= d <= n - 2`, as 32 big-endian octets. Never printed; wiped when dropped.
pub struct SecretKey {
    d: [u8; 32],
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SM2 SecretKey(..)")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        ct::zeroize(&mut self.d);
    }
}

/// A public key: a point of the curve other than the point at infinity, as `x` and `y`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    x: [u8; 32],
    y: [u8; 32],
}

/// A signature `(r, s)`, both in `[1, n - 1]`, as 64 octets `r || s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    r: [u8; 32],
    s: [u8; 32],
}

/// The order of the three parts of an SM2 ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherLayout {
    /// `C1 || C3 || C2` (GM/T 0009-2012 and ISO/IEC 18033-2 as published later; what OpenSSL's DER structure carries).
    C1C3C2,
    /// `C1 || C2 || C3` (the first edition of GB/T 32918.4).
    C1C2C3,
}

impl SecretKey {
    /// A private key from 32 big-endian octets: an integer in `[1, n - 2]`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another length or an integer outside the range; [`Error::Fips`] in the FIPS mode.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        fips_gate()?;
        let b: &[u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Invalid("SM2 private key length"))?;
        let d = Secret::new(limbs_from_be::<4>(b));
        // [1, n - 2]: nonzero, below n, and d + 1 below n or equal n is excluded by 1 + d != 0 mod n
        let f = &CURVE.fnn;
        let one_plus_d = f.add(&f.to_mont(&[1, 0, 0, 0]), &f.to_mont(&d));
        if !in_range(&d) || is_zero_bit(&one_plus_d) == 1 {
            return Err(Error::Invalid("SM2 private key outside [1, n-2]"));
        }
        let mut out = Self { d: [0; 32] };
        out.d.copy_from_slice(b);
        Ok(out)
    }

    fn limbs(&self) -> Secret<[u64; 4]> {
        Secret::new(limbs_from_be::<4>(&self.d))
    }

    /// The public key `P = d G`.
    ///
    /// # Panics
    ///
    /// Never for a key made by this crate; in the FIPS mode, always.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        let d = self.limbs();
        let q = Secret::new(CURVE.mul(&d, &CURVE.generator()));
        let (x, y) = CURVE
            .to_affine(&q)
            .expect("d in [1, n-2] cannot give the point at infinity");
        PublicKey::from_mont(&x, &y)
    }

    /// Signs `message` under the identity `id` with the caller's nonce `k` (32 big-endian octets in `[1, n - 1]`): GB/T 32918.2
    /// section 6.1, `e = SM3(Z_A || M)`, `r = (e + x1) mod n`, `s = ((1 + d)^-1 (k - r d)) mod n`.
    ///
    /// The nonce must be uniformly random and secret; reusing or biasing it reveals the private key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce outside the range or one that gives `r = 0`, `r + k = n` or `s = 0` (the standard says to
    /// draw another); [`Error::TooLong`] for an identity of 8192 octets or more; [`Error::Fips`] in the FIPS mode.
    pub fn sign_with_nonce(&self, id: &[u8], message: &[u8], nonce: &[u8]) -> Result<Signature> {
        fips_gate()?;
        let nonce: &[u8; 32] = nonce
            .try_into()
            .map_err(|_| Error::Invalid("SM2 nonce length"))?;
        let k = Secret::new(limbs_from_be::<4>(nonce));
        if !in_range(&k) {
            return Err(Error::Invalid("SM2 nonce outside [1, n-1]"));
        }
        let za = identity_hash(id, &self.public_key())?;
        let e = limbs_from_be::<4>(&digest2(&za, message));
        let d = self.limbs();
        let cp = Secret::new(CURVE.mul(&k, &CURVE.generator()));
        let mut x = SecretLimbs::<4>::new([0; 4]);
        let mut y = SecretLimbs::<4>::new([0; 4]);
        CURVE
            .to_affine_into(&cp, &mut x, &mut y)
            .ok_or(Error::Invalid("SM2 nonce gives the point at infinity"))?;
        let f = &CURVE.fnn;
        let x1 = CURVE.fp.from_mont(&x);
        let r = f.from_mont(&f.add(&f.to_mont(&e), &f.to_mont(&x1)));
        let rk = f.from_mont(&f.add(&f.to_mont(&r), &f.to_mont(&k)));
        if is_zero_bit(&r) == 1 || rk == *CURVE.order() || is_zero_bit(&rk) == 1 {
            return Err(Error::Invalid("SM2 nonce gives r = 0 or r + k = n"));
        }
        let rm = f.to_mont(&r);
        let dm = SecretLimbs::<4>::new(f.to_mont(&d));
        let km = SecretLimbs::<4>::new(f.to_mont(&k));
        let rd = SecretLimbs::<4>::new(f.mul(&rm, &dm));
        let num = SecretLimbs::<4>::new(f.sub(&km, &rd));
        let inv = SecretLimbs::<4>::new(f.inv(&f.add(&f.to_mont(&[1, 0, 0, 0]), &dm)));
        let sm = SecretLimbs::<4>::new(f.mul(&inv, &num));
        let s = f.from_mont(&sm);
        if is_zero_bit(&s) == 1 {
            return Err(Error::Invalid("SM2 nonce gives s = 0"));
        }
        let (mut rb, mut sb) = ([0u8; 32], [0u8; 32]);
        limbs_to_be(&r, &mut rb);
        limbs_to_be(&s, &mut sb);
        Ok(Signature { r: rb, s: sb })
    }

    /// [`SecretKey::sign_with_nonce`] after the rules of `policy` (`Alg::Sm2`; `curveSM2` has no policy member of its own).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`SecretKey::sign_with_nonce`].
    pub fn sign_with_nonce_under_policy(
        &self,
        id: &[u8],
        message: &[u8],
        nonce: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<Signature> {
        policy.check_alg(crate::policy::Alg::Sm2)?;
        self.sign_with_nonce(id, message, nonce)
    }

    /// Decrypts an SM2 ciphertext (GB/T 32918.4 section 7.1): `C1` is the point `04 || x1 || y1` (65 octets), `C3` the 32-octet SM3
    /// check value and `C2` the masked message. The check value is compared in constant time and nothing is returned when it differs.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] for a ciphertext under 97 octets; [`Error::Invalid`] for a `C1` that is not a point of the curve, a key
    /// stream of zeros, or a check value that does not match; [`Error::Fips`] in the FIPS mode.
    pub fn decrypt(&self, ciphertext: &[u8], layout: CipherLayout) -> Result<Vec<u8>> {
        fips_gate()?;
        if ciphertext.len() < 65 + 32 {
            return Err(Error::Truncated);
        }
        let c1 = PublicKey::from_sec1_uncompressed(&ciphertext[..65])
            .map_err(|_| Error::Invalid("SM2 C1 is not a point of the curve"))?;
        let rest = &ciphertext[65..];
        let (c2, c3) = match layout {
            CipherLayout::C1C3C2 => (&rest[32..], &rest[..32]),
            CipherLayout::C1C2C3 => (&rest[..rest.len() - 32], &rest[rest.len() - 32..]),
        };
        let d = self.limbs();
        let (xm, ym) = c1.affine_mont();
        let shared = Secret::new(CURVE.mul(&d, &CURVE.from_affine(&xm, &ym)));
        let mut x = SecretLimbs::<4>::new([0; 4]);
        let mut y = SecretLimbs::<4>::new([0; 4]);
        CURVE
            .to_affine_into(&shared, &mut x, &mut y)
            .ok_or(Error::Invalid("SM2 shared point is at infinity"))?;
        let mut xy = Secret::new([0u8; 64]);
        limbs_to_be(&CURVE.fp.from_mont(&x), &mut xy[..32]);
        limbs_to_be(&CURVE.fp.from_mont(&y), &mut xy[32..]);
        let mut t = Secret::new(kdf(&*xy, c2.len()));
        if !t.is_empty() && t.iter().all(|&b| b == 0) {
            return Err(Error::Invalid("SM2 key stream is all zeros"));
        }
        let mut m = Secret::new(c2.to_vec());
        for (b, k) in m.iter_mut().zip(t.iter()) {
            *b ^= k;
        }
        let u = check_value(&xy[..32], &m, &xy[32..]);
        ct::zeroize(&mut t);
        if !ct::eq(&u, c3) {
            return Err(Error::Invalid("SM2 check value does not match"));
        }
        Ok(core::mem::take(&mut *m))
    }
}

/// `Z_A = SM3(ENTL_A || ID_A || a || b || x_G || y_G || x_A || y_A)` (GB/T 32918.2 section 5.5), `ENTL_A` the bit length of the
/// identity in two octets.
///
/// # Errors
///
/// [`Error::TooLong`] for an identity of 8192 octets or more (its bit length must fit in 16 bits).
pub fn identity_hash(id: &[u8], public_key: &PublicKey) -> Result<[u8; 32]> {
    let entl = u16::try_from(id.len() * 8).map_err(|_| Error::TooLong("SM2 identity"))?;
    let mut h = Sm3::new();
    h.update(&entl.to_be_bytes());
    h.update(id);
    h.update(&A_BYTES);
    h.update(&hex32(
        "28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93",
    ));
    h.update(&hex32(
        "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
    ));
    h.update(&hex32(
        "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0",
    ));
    h.update(&public_key.x);
    h.update(&public_key.y);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    Ok(out)
}

fn digest2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sm3::new();
    h.update(a);
    h.update(b);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    out
}

/// The key derivation function of GB/T 32918.4 section 5.4.3: `SM3(Z || ct)` for `ct` = 1, 2, ... as 32-bit big-endian counters.
fn kdf(z: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter = 1u32;
    while out.len() < len {
        let mut h = Sm3::new();
        h.update(z);
        h.update(&counter.to_be_bytes());
        out.extend_from_slice(h.finalize().as_bytes());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// `C3 = SM3(x2 || M || y2)`.
fn check_value(x2: &[u8], m: &[u8], y2: &[u8]) -> [u8; 32] {
    let mut h = Sm3::new();
    h.update(x2);
    h.update(m);
    h.update(y2);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    out
}

impl PublicKey {
    fn from_mont(x: &[u64; 4], y: &[u64; 4]) -> Self {
        let (mut xb, mut yb) = ([0u8; 32], [0u8; 32]);
        limbs_to_be(&CURVE.fp.from_mont(x), &mut xb);
        limbs_to_be(&CURVE.fp.from_mont(y), &mut yb);
        Self { x: xb, y: yb }
    }

    fn affine_mont(&self) -> ([u64; 4], [u64; 4]) {
        (
            CURVE.fp.to_mont(&limbs_from_be::<4>(&self.x)),
            CURVE.fp.to_mont(&limbs_from_be::<4>(&self.y)),
        )
    }

    /// A public key from `x || y` (64 octets): both coordinates below `p` and the point on the curve (the cofactor is 1, so that is
    /// the whole check).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another length, a coordinate not below `p` or a point off the curve; [`Error::Fips`] in the FIPS mode.
    pub fn from_xy(bytes: &[u8]) -> Result<Self> {
        fips_gate()?;
        if bytes.len() != 64 {
            return Err(Error::Invalid("SM2 public key length"));
        }
        let (xl, yl) = (
            limbs_from_be::<4>(&bytes[..32]),
            limbs_from_be::<4>(&bytes[32..]),
        );
        if !lt(&xl, &CURVE.fp.m) || !lt(&yl, &CURVE.fp.m) {
            return Err(Error::Invalid("SM2 coordinate not below p"));
        }
        if !CURVE.on_curve(&CURVE.fp.to_mont(&xl), &CURVE.fp.to_mont(&yl)) {
            return Err(Error::Invalid("SM2 point not on the curve"));
        }
        let mut k = Self {
            x: [0; 32],
            y: [0; 32],
        };
        k.x.copy_from_slice(&bytes[..32]);
        k.y.copy_from_slice(&bytes[32..]);
        Ok(k)
    }

    /// A public key from the SEC 1 uncompressed point `04 || x || y` (65 octets).
    ///
    /// # Errors
    ///
    /// As [`PublicKey::from_xy`], and for a first octet other than `04`.
    pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self> {
        match bytes.split_first() {
            Some((0x04, rest)) => Self::from_xy(rest),
            _ => Err(Error::Invalid("SM2 point is not uncompressed")),
        }
    }

    /// `x || y`, 64 octets.
    #[must_use]
    pub fn to_xy(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.x);
        out[32..].copy_from_slice(&self.y);
        out
    }

    /// `04 || x || y`, 65 octets.
    #[must_use]
    pub fn to_sec1_uncompressed(&self) -> [u8; 65] {
        let mut out = [4u8; 65];
        out[1..].copy_from_slice(&self.to_xy());
        out
    }

    /// Checks `signature` over `message` under the identity `id` (GB/T 32918.2 section 7.1).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for an identity of 8192 octets or more; [`Error::Fips`] in the FIPS mode. A bad signature is `Ok(false)`.
    pub fn verify(&self, id: &[u8], message: &[u8], signature: &Signature) -> Result<bool> {
        fips_gate()?;
        let za = identity_hash(id, self)?;
        let e = limbs_from_be::<4>(&digest2(&za, message));
        let (r, s) = (
            limbs_from_be::<4>(&signature.r),
            limbs_from_be::<4>(&signature.s),
        );
        if !in_range(&r) || !in_range(&s) {
            return Ok(false);
        }
        let f = &CURVE.fnn;
        let t = f.from_mont(&f.add(&f.to_mont(&r), &f.to_mont(&s)));
        if is_zero_bit(&t) == 1 {
            return Ok(false);
        }
        let (xm, ym) = self.affine_mont();
        let p = CURVE.from_affine(&xm, &ym);
        let pt = CURVE.mul_add_vartime(&s, &CURVE.generator(), &t, &p);
        Ok(match CURVE.to_affine(&pt) {
            None => false,
            Some((x, _)) => {
                let x1 = CURVE.fp.from_mont(&x);
                f.from_mont(&f.add(&f.to_mont(&e), &f.to_mont(&x1))) == r
            }
        })
    }

    /// [`PublicKey::verify`] after the rules of `policy` (`Alg::Sm2`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`PublicKey::verify`].
    pub fn verify_under_policy(
        &self,
        id: &[u8],
        message: &[u8],
        signature: &Signature,
        policy: &crate::policy::Policy,
    ) -> Result<bool> {
        policy.check_alg(crate::policy::Alg::Sm2)?;
        self.verify(id, message, signature)
    }

    /// Encrypts `message` with the caller's nonce `k` (32 octets in `[1, n - 1]`; GB/T 32918.4 section 6.1). The ciphertext is
    /// `C1 || C3 || C2` or `C1 || C2 || C3` ([`CipherLayout`]) with `C1 = 04 || (k G)`, `C2 = M xor KDF(x2 || y2)`,
    /// `C3 = SM3(x2 || M || y2)` and `(x2, y2) = k P`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce outside the range or one whose key stream is all zeros (draw another); [`Error::Fips`] in the FIPS
    /// mode.
    pub fn encrypt_with_nonce(
        &self,
        message: &[u8],
        nonce: &[u8],
        layout: CipherLayout,
    ) -> Result<Vec<u8>> {
        fips_gate()?;
        let nonce: &[u8; 32] = nonce
            .try_into()
            .map_err(|_| Error::Invalid("SM2 nonce length"))?;
        let k = Secret::new(limbs_from_be::<4>(nonce));
        if !in_range(&k) {
            return Err(Error::Invalid("SM2 nonce outside [1, n-1]"));
        }
        let c1 = Secret::new(CURVE.mul(&k, &CURVE.generator()));
        let (x1, y1) = CURVE
            .to_affine(&c1)
            .ok_or(Error::Invalid("SM2 nonce gives the point at infinity"))?;
        let c1 = PublicKey::from_mont(&x1, &y1);
        let (xm, ym) = self.affine_mont();
        let shared = Secret::new(CURVE.mul(&k, &CURVE.from_affine(&xm, &ym)));
        let mut x = SecretLimbs::<4>::new([0; 4]);
        let mut y = SecretLimbs::<4>::new([0; 4]);
        CURVE
            .to_affine_into(&shared, &mut x, &mut y)
            .ok_or(Error::Invalid("SM2 shared point is at infinity"))?;
        let mut xy = Secret::new([0u8; 64]);
        limbs_to_be(&CURVE.fp.from_mont(&x), &mut xy[..32]);
        limbs_to_be(&CURVE.fp.from_mont(&y), &mut xy[32..]);
        let t = Secret::new(kdf(&*xy, message.len()));
        if !message.is_empty() && t.iter().all(|&b| b == 0) {
            return Err(Error::Invalid("SM2 key stream is all zeros"));
        }
        let mut c2 = Vec::with_capacity(message.len());
        c2.extend(message.iter().zip(t.iter()).map(|(m, k)| m ^ k));
        let c3 = check_value(&xy[..32], message, &xy[32..]);
        let mut out = Vec::with_capacity(65 + 32 + message.len());
        out.extend_from_slice(&c1.to_sec1_uncompressed());
        match layout {
            CipherLayout::C1C3C2 => {
                out.extend_from_slice(&c3);
                out.extend_from_slice(&c2);
            }
            CipherLayout::C1C2C3 => {
                out.extend_from_slice(&c2);
                out.extend_from_slice(&c3);
            }
        }
        Ok(out)
    }

    /// [`PublicKey::encrypt_with_nonce`] after the rules of `policy` (`Alg::Sm2`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`PublicKey::encrypt_with_nonce`].
    pub fn encrypt_with_nonce_under_policy(
        &self,
        message: &[u8],
        nonce: &[u8],
        layout: CipherLayout,
        policy: &crate::policy::Policy,
    ) -> Result<Vec<u8>> {
        policy.check_alg(crate::policy::Alg::Sm2)?;
        self.encrypt_with_nonce(message, nonce, layout)
    }
}

impl Signature {
    /// A signature from `r || s` (64 octets). The range of `r` and `s` is checked by [`PublicKey::verify`], which answers `false`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(Error::Invalid("SM2 signature length"));
        }
        let mut s = Self {
            r: [0; 32],
            s: [0; 32],
        };
        s.r.copy_from_slice(&bytes[..32]);
        s.s.copy_from_slice(&bytes[32..]);
        Ok(s)
    }

    /// `r || s`, 64 octets.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.r);
        out[32..].copy_from_slice(&self.s);
        out
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::nonminimal_bool)]
mod tests {
    use super::*;

    /// The parameters of RFC 8998 section 3.2.1 are a curve: the base point is on it and has order `n`, and `a = p - 3`.
    #[test]
    fn the_base_point_has_order_n_and_a_is_minus_3() {
        let g = CURVE.generator();
        assert!(CURVE.to_affine(&CURVE.mul(CURVE.order(), &g)).is_none());
        let (x, y) = CURVE.to_affine(&g).unwrap();
        assert!(CURVE.on_curve(&x, &y));
        let n_minus_1 = CURVE
            .fnn
            .from_mont(&CURVE.fnn.sub(&[0; 4], &CURVE.fnn.to_mont(&[1, 0, 0, 0])));
        let (x2, y2) = CURVE.to_affine(&CURVE.mul(&n_minus_1, &g)).unwrap();
        assert_eq!(x2, x);
        assert_eq!(CURVE.fp.add(&y2, &y), [0; 4]);
        assert_eq!(A_BYTES, {
            let mut a = [0u8; 32];
            let p = hex32("fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff");
            a.copy_from_slice(&p);
            a[31] -= 3;
            a
        });
    }

    #[test]
    fn sign_verify_encrypt_round_trip() {
        let sk = SecretKey::from_bytes(&[7u8; 32]).unwrap();
        let pk = sk.public_key();
        let sig = sk
            .sign_with_nonce(DEFAULT_ID, b"message", &[9u8; 32])
            .unwrap();
        assert!(pk.verify(DEFAULT_ID, b"message", &sig).unwrap());
        assert!(!pk.verify(DEFAULT_ID, b"messagf", &sig).unwrap());
        assert!(!pk.verify(b"other id", b"message", &sig).unwrap());
        for layout in [CipherLayout::C1C3C2, CipherLayout::C1C2C3] {
            for len in [0usize, 1, 31, 32, 33, 100] {
                let m: Vec<u8> = (0..len as u8).collect();
                let c = pk.encrypt_with_nonce(&m, &[5u8; 32], layout).unwrap();
                assert_eq!(c.len(), 97 + len);
                assert_eq!(sk.decrypt(&c, layout).unwrap(), m);
            }
        }
    }
}

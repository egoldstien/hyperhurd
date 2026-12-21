//! The password-based schemes of PKCS #5 (RFC 8018) at the level of their already-parsed parameters, and PBMAC1 as used
//! in PKCS #12 (RFC 9879, which obsoletes RFC 9579): PBES1 key and IV (section 6.1), PBES2 key (6.2) with the
//! PBKDF2 pseudorandom functions of appendix A.2, and PBMAC1 (7.1). **No ASN.1 is parsed here**: the caller reads the
//! `PBKDF2-params`, `PBEParameter` or `PBMAC1-params` and passes the values; the encryption and the decryption with the
//! derived key are the caller's (`aes` and `cbc`, `des`), as is padding.
//!
//! Read from RFC 8018: PBKDF1 (5.1) and PBKDF2 (5.2), PBES1 (6.1: `DK = PBKDF1 (P, S, c, 16)`, key the first eight
//! octets and IV the next eight, an eight-octet salt), PBES2 (6.2), PBMAC1 (7.1), `PBKDF2-params` (A.2: `keyLength` is
//! optional and "the field is provided for convenience only; the key length is not cryptographically protected", the
//! seven PRFs of `PBKDF2-PRFs`, the default `hmacWithSHA1`), `PBEParameter` (A.3) and `PBMAC1-params` (A.5). From RFC
//! 9879 (the current text; RFC 9579 is obsolete): section 4 (the macSalt and iterations of the `MacData` are ignored for PBMAC1), section 5
//! (`keyLength` MUST be present and MUST NOT be omitted for PBKDF2; the key SHOULD be the size of the HMAC output;
//! implementations MAY refuse key lengths under 20 octets, which is RECOMMENDED) and section 9.
//!
//! **Password encoding differs by scheme and by RFC.** RFC 9879 section 6 says that, unlike PBES1 and the RFC 7292 MAC
//! (BMPString with a NUL), the passwords of PBMAC1 in PKCS #12 are UTF-8 with no NUL and no byte order mark. RFC 9579
//! section 6, which it replaces, said BMPString with a NUL for PBMAC1 too: that sentence was **changed** by the
//! replacement, and the test vector of RFC 9879 appendix A.1 confirms UTF-8 (the vector's PBES2 encryption also derives
//! its key from the UTF-8 password). This module takes the password as octets and does not encode it.
//!
//! The PRFs available are SHA-1 (with the `sha1` feature) and the SHA-2 ones of the list; another hash goes through
//! [`crate::pbkdf2::pbkdf2`] directly. In the FIPS mode these functions are refused with PBKDF2 itself, which has no
//! self-test here.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::{Digest, Hash};
use crate::hmac::Hmac;
use crate::pbkdf2::{pbkdf1, pbkdf2};
use crate::policy::Policy;

/// The pseudorandom functions of `PBKDF2-PRFs` (RFC 8018 appendix A.2): HMAC over the named hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Prf {
    /// `id-hmacWithSHA1`, the default of `PBKDF2-params` (needs the `sha1` feature).
    #[cfg(feature = "sha1")]
    HmacSha1,
    /// `id-hmacWithSHA224`.
    HmacSha224,
    /// `id-hmacWithSHA256`.
    HmacSha256,
    /// `id-hmacWithSHA384`.
    HmacSha384,
    /// `id-hmacWithSHA512`.
    HmacSha512,
    /// `id-hmacWithSHA512-224`.
    HmacSha512_224,
    /// `id-hmacWithSHA512-256`.
    HmacSha512_256,
}

impl Prf {
    /// The output length of the PRF in octets.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            #[cfg(feature = "sha1")]
            Self::HmacSha1 => 20,
            Self::HmacSha224 | Self::HmacSha512_224 => 28,
            Self::HmacSha256 | Self::HmacSha512_256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    fn hash_id(self) -> crate::policy::HashId {
        use crate::policy::HashId;
        match self {
            #[cfg(feature = "sha1")]
            Self::HmacSha1 => HashId::Sha1,
            Self::HmacSha224 => HashId::Sha224,
            Self::HmacSha256 => HashId::Sha256,
            Self::HmacSha384 => HashId::Sha384,
            Self::HmacSha512 => HashId::Sha512,
            Self::HmacSha512_224 => HashId::Sha512_224,
            Self::HmacSha512_256 => HashId::Sha512_256,
        }
    }

    /// PBKDF2 over this PRF.
    fn pbkdf2(
        self,
        password: &[u8],
        salt: &[u8],
        iterations: u64,
        out: &mut [u8],
    ) -> Result<(), Error> {
        use crate::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
        match self {
            #[cfg(feature = "sha1")]
            Self::HmacSha1 => pbkdf2::<crate::sha1::Sha1>(password, salt, iterations, out),
            Self::HmacSha224 => pbkdf2::<Sha224>(password, salt, iterations, out),
            Self::HmacSha256 => pbkdf2::<Sha256>(password, salt, iterations, out),
            Self::HmacSha384 => pbkdf2::<Sha384>(password, salt, iterations, out),
            Self::HmacSha512 => pbkdf2::<Sha512>(password, salt, iterations, out),
            Self::HmacSha512_224 => pbkdf2::<Sha512_224>(password, salt, iterations, out),
            Self::HmacSha512_256 => pbkdf2::<Sha512_256>(password, salt, iterations, out),
        }
    }

    /// HMAC over this PRF's hash of `data` under `key`.
    fn hmac(self, key: &[u8], data: &[u8]) -> Digest {
        use crate::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
        fn run<H: Hash>(key: &[u8], data: &[u8]) -> Digest {
            let mut m = Hmac::<H>::new_unchecked(key);
            m.update(data);
            m.finalize_wiping_unchecked()
        }
        match self {
            #[cfg(feature = "sha1")]
            Self::HmacSha1 => run::<crate::sha1::Sha1>(key, data),
            Self::HmacSha224 => run::<Sha224>(key, data),
            Self::HmacSha256 => run::<Sha256>(key, data),
            Self::HmacSha384 => run::<Sha384>(key, data),
            Self::HmacSha512 => run::<Sha512>(key, data),
            Self::HmacSha512_224 => run::<Sha512_224>(key, data),
            Self::HmacSha512_256 => run::<Sha512_256>(key, data),
        }
    }
}

/// The key and the initial value of PBES1 (RFC 8018 section 6.1): eight octets each, wiped when dropped, `Debug` shows
/// neither.
pub struct Pbes1KeyIv {
    dk: ct::Secret<[u8; 16]>,
}

impl Pbes1KeyIv {
    /// `K = DK<0..7>`: the DES key (parity bits ignored) or the RC2 key (64 effective key bits).
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.dk[..8]
    }

    /// `IV = DK<8..15>`.
    #[must_use]
    pub fn iv(&self) -> &[u8] {
        &self.dk[8..]
    }
}

impl core::fmt::Debug for Pbes1KeyIv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pbes1KeyIv { .. }")
    }
}

/// PBES1 key and IV (RFC 8018 6.1.1 and 6.1.2 steps 2 and 3): `DK = PBKDF1 (P, S, c, 16)` over the hash `H` (MD2, MD5 or
/// SHA-1 in the RFC; any hash of 16 or more octets of output works), split into key and IV.
///
/// # Errors
///
/// [`Error::Invalid`] when `salt` is not eight octets or the iteration count is 0; [`Error::TooLong`] when `H` outputs
/// under 16 octets; [`Error::Fips`] in the FIPS mode.
pub fn pbes1_key_iv<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
) -> Result<Pbes1KeyIv, Error> {
    if salt.len() != 8 {
        return Err(Error::Invalid("PBES1 salt is eight octets"));
    }
    let mut dk = ct::Secret::new([0u8; 16]);
    pbkdf1::<H>(password, salt, iterations, &mut dk[..])?;
    Ok(Pbes1KeyIv { dk })
}

/// The parameters of `PBKDF2-params` (RFC 8018 A.2) as the caller parsed them. Not secret.
#[derive(Clone, Copy, Debug)]
pub struct Pbkdf2Params<'a> {
    /// The `specified` salt.
    pub salt: &'a [u8],
    /// `iterationCount`.
    pub iterations: u64,
    /// `keyLength` when present.
    pub key_length: Option<usize>,
    /// `prf`, `Prf::HmacSha1` when the field is absent (needs the `sha1` feature; without it, name the PRF).
    pub prf: Prf,
}

/// The key of PBES2 (RFC 8018 6.2): `DK = PBKDF2 (P, S, c, dkLen)` with `dkLen = out.len ()`, the key length of the
/// encryption scheme the caller named. A `keyLength` present in `params` that is not `out.len ()` is refused: the field
/// is not protected (A.2), and a mismatch is how a truncated-key attack starts (section 4.1 of the RFC).
///
/// # Errors
///
/// [`Error::Invalid`] for a `keyLength` that differs from `out.len ()`; otherwise as [`pbkdf2`].
pub fn pbes2_key(params: &Pbkdf2Params<'_>, password: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if params.key_length.is_some_and(|n| n != out.len()) {
        return Err(Error::Invalid(
            "PBKDF2 keyLength differs from the key length of the encryption scheme",
        ));
    }
    params
        .prf
        .pbkdf2(password, params.salt, params.iterations, out)
}

/// [`pbes2_key`] after the rules of `policy`: [`crate::policy::Alg::Pbkdf2`] allowed, the PRF's hash in `mac_hashes`, the
/// salt, the iteration count and the key at least the policy's minima.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`pbes2_key`].
pub fn pbes2_key_under_policy(
    params: &Pbkdf2Params<'_>,
    password: &[u8],
    out: &mut [u8],
    policy: &Policy,
) -> Result<(), Error> {
    policy.check_kdf(
        crate::policy::Alg::Pbkdf2,
        params.salt.len(),
        params.iterations,
        out.len(),
    )?;
    policy.check_mac_hash(params.prf.hash_id())?;
    pbes2_key(params, password, out)
}

/// RFC 9879 section 9: key lengths under this many octets are RECOMMENDED to be rejected.
pub const RECOMMENDED_MIN_MAC_KEY_LEN: usize = 20;

/// The longest `keyLength` [`pbmac1_pkcs12`] allocates: 64 KiB. The value comes from the file being opened, and the key is
/// allocated before the derivation runs, so a `keyLength` of 2^40 would be an allocation the caller never agreed to. An
/// HMAC key over the block length of its hash is hashed down to the digest length, so a longer key adds no strength.
pub const MAX_MAC_KEY_LEN: usize = 1 << 16;

/// PBMAC1 (RFC 8018 7.1) with PBKDF2 and HMAC, as the RFC 9879 profile for PKCS #12 has it: `DK = PBKDF2 (P, S, c, dkLen)`
/// and `T = HMAC (DK, message)`. `params.key_length` is **required** (RFC 9879 section 5: implementations "MUST NOT
/// accept PBKDF2 KDF with PBKDF2-params that omit the keyLength field") and is `dkLen`; it is refused under `min_key_len`
/// octets (pass [`RECOMMENDED_MIN_MAC_KEY_LEN`], or 1 to accept any, or 0 for no floor: RFC 9879 section 9 makes the
/// floor a recommendation). `mac` is the HMAC of `messageAuthScheme`.
///
/// # Errors
///
/// [`Error::Invalid`] for a missing, zero or too short `keyLength`; [`Error::TooLong`] for one over
/// [`MAX_MAC_KEY_LEN`], before anything is allocated; otherwise as [`pbkdf2`].
pub fn pbmac1_pkcs12(
    params: &Pbkdf2Params<'_>,
    mac: Prf,
    min_key_len: usize,
    password: &[u8],
    message: &[u8],
) -> Result<Digest, Error> {
    let Some(len) = params.key_length else {
        return Err(Error::Invalid(
            "PBMAC1 in PKCS #12 needs the keyLength of PBKDF2-params",
        ));
    };
    if len == 0 || len < min_key_len {
        return Err(Error::Invalid("PBMAC1 keyLength under the allowed minimum"));
    }
    if len > MAX_MAC_KEY_LEN {
        return Err(Error::TooLong("PBMAC1 keyLength over the bound"));
    }
    let mut dk = ct::Secret::new(alloc::vec![0u8; len]);
    params
        .prf
        .pbkdf2(password, params.salt, params.iterations, &mut dk)?;
    Ok(mac.hmac(&dk, message))
}

/// [`pbmac1_pkcs12`] after the rules of `policy`, checked **before** the derived key is allocated: [`crate::policy::Alg::Pbkdf2`]
/// allowed, the PRF's hash and the MAC's hash in `mac_hashes`, and the salt, the iteration count and `keyLength` within
/// the policy's minima and maxima (`kdf_max_output_len` bounds the allocation a hostile `keyLength` asks for;
/// `kdf_max_iterations` bounds the work). The caller of an untrusted PKCS #12 file should use this form.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`pbmac1_pkcs12`].
pub fn pbmac1_pkcs12_under_policy(
    params: &Pbkdf2Params<'_>,
    mac: Prf,
    min_key_len: usize,
    password: &[u8],
    message: &[u8],
    policy: &Policy,
) -> Result<Digest, Error> {
    if let Some(len) = params.key_length {
        policy.check_kdf(
            crate::policy::Alg::Pbkdf2,
            params.salt.len(),
            params.iterations,
            len,
        )?;
    }
    policy.check_mac_hash(params.prf.hash_id())?;
    policy.check_mac_hash(mac.hash_id())?;
    pbmac1_pkcs12(params, mac, min_key_len, password, message)
}

/// [`pbmac1_pkcs12_verify`] after the rules of `policy`, as [`pbmac1_pkcs12_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`pbmac1_pkcs12_verify`].
pub fn pbmac1_pkcs12_verify_under_policy(
    params: &Pbkdf2Params<'_>,
    mac: Prf,
    min_key_len: usize,
    password: &[u8],
    message: &[u8],
    expected: &[u8],
    policy: &Policy,
) -> Result<(), Error> {
    let tag = pbmac1_pkcs12_under_policy(params, mac, min_key_len, password, message, policy)?;
    if ct::eq(tag.as_bytes(), expected) {
        Ok(())
    } else {
        Err(Error::Invalid("PBMAC1 MAC does not match"))
    }
}

/// [`pbmac1_pkcs12`] compared in constant time with `expected`, the whole MAC.
///
/// # Errors
///
/// As [`pbmac1_pkcs12`]; [`Error::Invalid`] when the MAC differs (no detail is given).
pub fn pbmac1_pkcs12_verify(
    params: &Pbkdf2Params<'_>,
    mac: Prf,
    min_key_len: usize,
    password: &[u8],
    message: &[u8],
    expected: &[u8],
) -> Result<(), Error> {
    let tag = pbmac1_pkcs12(params, mac, min_key_len, password, message)?;
    if ct::eq(tag.as_bytes(), expected) {
        Ok(())
    } else {
        Err(Error::Invalid("PBMAC1 MAC does not match"))
    }
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;

    /// The derived MAC key is held in a guard: one per call, and the PBKDF2 accumulators (`ceil (32 / 32)` of them).
    #[test]
    fn the_mac_key_is_wiped() {
        let params = Pbkdf2Params {
            salt: b"saltsalt",
            iterations: 2,
            key_length: Some(32),
            prf: Prf::HmacSha256,
        };
        let before = ct::observe::nonzero_drops();
        pbmac1_pkcs12(&params, Prf::HmacSha256, 20, b"pw", b"msg").unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 1 + 1);
    }
}

//! The Camellia encryption types of Kerberos 5, RFC 6803 (feature `kerberos-camellia`): `camellia128-cts-cmac` (25) and
//! `camellia256-cts-cmac` (26) with their checksums `cmac-camellia128` (17) and `cmac-camellia256` (18).
//!
//! It is the counterpart of [`crate::kerberos`] for Camellia, in its own file so that the AES types do not change: the
//! key derivation is `KDF-FEEDBACK-CMAC` (SP 800-108 section 5.2 with CMAC, RFC 6803 section 3), the string-to-key is the
//! PBKDF2 of RFC 3962 with the enctype name in the salt and 32768 default iterations (section 4), the encryption is
//! CBC-CTS with a CMAC of `conf | plaintext` appended (section 6) and the checksum is a CMAC under `Kc` (section 7).
//! Like the rest of Kerberos here it is legacy: [`crate::kerberos::check_policy`] is the deployment's switch and the FIPS
//! mode refuses it.
//!
//! **Where each value comes from.** The RFC's section 10 gives the string-to-key, the `Kc`, `Ke` and `Ki` of usage 2, the
//! encryptions and the checksums; they are in `tests/kerberos_camellia.rs`. The encryption samples print no key usage
//! (erratum 4326, reported and not verified, adds usage 0 and 1 for the first two); the test finds the usage by trying the
//! numbers 0 to 20 and records the one that reproduces each sample, so the usage is data of the test, not of the RFC.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (KDF, CMAC, PBKDF2) are prose, not code"
)]

use crate::camellia::Camellia;
use crate::cmac::Cmac;
use crate::ct;
use crate::cts;
use crate::error::Error;
use crate::kerberos::Key;
use crate::pbkdf2::pbkdf2;
use crate::sha1::Sha1;
use alloc::vec::Vec;

#[allow(
    clippy::unnecessary_wraps,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
fn gate() -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: the Kerberos encryption types have no self-test here",
    )?;
    Ok(())
}

/// The Camellia encryption types of RFC 6803 section 9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CamelliaEnctype {
    /// `camellia128-cts-cmac` (25), checksum `cmac-camellia128` (17).
    Camellia128CtsCmac,
    /// `camellia256-cts-cmac` (26), checksum `cmac-camellia256` (18).
    Camellia256CtsCmac,
}

impl CamelliaEnctype {
    /// The length of the protocol key in octets.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Camellia128CtsCmac => 16,
            Self::Camellia256CtsCmac => 32,
        }
    }

    /// The registered etype number.
    #[must_use]
    pub const fn etype(self) -> u32 {
        match self {
            Self::Camellia128CtsCmac => 25,
            Self::Camellia256CtsCmac => 26,
        }
    }

    const fn key_bits(self) -> u32 {
        match self {
            Self::Camellia128CtsCmac => 128,
            Self::Camellia256CtsCmac => 256,
        }
    }

    const fn name(self) -> &'static [u8] {
        match self {
            Self::Camellia128CtsCmac => b"camellia128-cts-cmac",
            Self::Camellia256CtsCmac => b"camellia256-cts-cmac",
        }
    }
}

/// The block length, the confounder, the cipher state and the CMAC, in octets.
pub const BLOCK_LEN: usize = 16;

fn cmac_of(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 16], Error> {
    let c = Cmac::new(Camellia::new(key)?)?;
    Ok(c.mac_parts(parts))
}

/// `KDF-FEEDBACK-CMAC (key, constant)` of RFC 6803 section 3 with `k` bits of output (128 or 256): `K(i) = CMAC (key, K(i-1)
/// | i | constant | 0x00 | k)`, `i` and `k` four octets big-endian, `K(0)` sixteen zero octets as the RFC writes it.
///
/// # Errors
///
/// [`Error::Invalid`] for a key that is not 16 or 32 octets or `bits` over 256.
pub fn kdf_feedback_cmac(key: &Key, constant: &[u8], bits: u32) -> Result<Key, Error> {
    gate()?;
    if bits == 0 || bits > 256 || bits % 8 != 0 {
        return Err(Error::Invalid("KDF-FEEDBACK-CMAC output length"));
    }
    let blocks = bits.div_ceil(128);
    let mut out = ct::Secret::new(Vec::with_capacity(32));
    let mut prev = ct::Secret::new([0u8; 16]);
    for i in 1..=blocks {
        let r = cmac_of(
            key.as_bytes(),
            &[
                &prev[..],
                &i.to_be_bytes(),
                constant,
                &[0],
                &bits.to_be_bytes(),
            ],
        )?;
        prev.copy_from_slice(&r);
        out.extend_from_slice(&r);
    }
    out.truncate((bits / 8) as usize);
    Ok(Key::new(&out))
}

/// The string-to-key of RFC 6803 section 4: `saltp = enctype-name | 0x00 | salt`, `tkey = PBKDF2-HMAC-SHA1 (passphrase,
/// saltp, iter_count, keylength)`, `key = KDF-FEEDBACK-CMAC (tkey, "kerberos")`. `params` is the four-octet iteration
/// count, `None` for the default 32768 (`00 00 80 00`).
///
/// # Errors
///
/// [`Error::Invalid`] for an iteration count of zero octets of 2^32 that this crate does not run (`00 00 00 00`).
pub fn string_to_key(
    enctype: CamelliaEnctype,
    password: &[u8],
    salt: &[u8],
    params: Option<[u8; 4]>,
) -> Result<Key, Error> {
    gate()?;
    let iterations = match params {
        None => 32768,
        Some(p) => match u32::from_be_bytes(p) {
            0 => return Err(Error::Invalid("iteration count 2^32 is not supported")),
            n => u64::from(n),
        },
    };
    let mut saltp = Vec::with_capacity(salt.len() + 21);
    saltp.extend_from_slice(enctype.name());
    saltp.push(0);
    saltp.extend_from_slice(salt);
    let mut tkey = ct::Secret::new(alloc::vec![0u8; enctype.key_len()]);
    pbkdf2::<Sha1>(password, &saltp, iterations, &mut tkey)?;
    kdf_feedback_cmac(&Key::new(&tkey), b"kerberos", enctype.key_bits())
}

/// [`string_to_key`] after the rules of `policy`: [`crate::policy::Alg::Kerberos`] allowed, and the iteration count of the
/// parameters between `kdf_min_iterations` and `kdf_max_iterations` before any of the work is done.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`string_to_key`].
pub fn string_to_key_under_policy(
    enctype: CamelliaEnctype,
    password: &[u8],
    salt: &[u8],
    params: Option<[u8; 4]>,
    policy: &crate::policy::Policy,
) -> Result<Key, Error> {
    let iterations = match params {
        None => 32768,
        Some(p) => match u32::from_be_bytes(p) {
            0 => 1 << 32,
            n => u64::from(n),
        },
    };
    policy.check_kdf(
        crate::policy::Alg::Kerberos,
        salt.len(),
        iterations,
        enctype.key_len(),
    )?;
    string_to_key(enctype, password, salt, params)
}

/// `Kc`, `Ke` and `Ki` for one key usage (RFC 6803 section 6: `KDF-FEEDBACK-CMAC (base-key, usage | 0x99, 0xAA, 0x55)`).
pub struct UsageKeys {
    /// The checksum key.
    pub kc: Key,
    /// The encryption key.
    pub ke: Key,
    /// The integrity key.
    pub ki: Key,
}

impl core::fmt::Debug for UsageKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UsageKeys { .. }")
    }
}

/// The keys of the simplified profile for `usage`.
///
/// # Errors
///
/// [`Error::Invalid`] for a base key of the wrong length.
pub fn usage_keys(
    enctype: CamelliaEnctype,
    base_key: &Key,
    usage: u32,
) -> Result<UsageKeys, Error> {
    gate()?;
    if base_key.len() != enctype.key_len() {
        return Err(Error::Invalid(
            "base key length does not match the encryption type",
        ));
    }
    let bits = enctype.key_bits();
    let mut c = [0u8; 5];
    c[..4].copy_from_slice(&usage.to_be_bytes());
    let mut derive = |tag: u8| {
        c[4] = tag;
        kdf_feedback_cmac(base_key, &c, bits)
    };
    Ok(UsageKeys {
        kc: derive(0x99)?,
        ke: derive(0xaa)?,
        ki: derive(0x55)?,
    })
}

/// `get_mic` of RFC 6803 section 7: `CMAC (Kc, message)`, 16 octets.
///
/// # Errors
///
/// As [`usage_keys`].
pub fn checksum(
    enctype: CamelliaEnctype,
    base_key: &Key,
    usage: u32,
    message: &[u8],
) -> Result<[u8; 16], Error> {
    let keys = usage_keys(enctype, base_key, usage)?;
    cmac_of(keys.kc.as_bytes(), &[message])
}

/// The encryption function of RFC 6803 section 6: `C = CBC-CTS (Ke, conf | plaintext)` with the cipher state `iv`, `M = CMAC
/// (Ki, conf | plaintext)`, the result `C | M`.
///
/// # Errors
///
/// [`Error::Invalid`] for a confounder or IV that is not a block or a base key of the wrong length.
pub fn encrypt(
    enctype: CamelliaEnctype,
    base_key: &Key,
    usage: u32,
    confounder: &[u8],
    plaintext: &[u8],
    iv: &[u8],
) -> Result<Vec<u8>, Error> {
    if confounder.len() != BLOCK_LEN || iv.len() != BLOCK_LEN {
        return Err(Error::Invalid("confounder and cipher state are one block"));
    }
    let keys = usage_keys(enctype, base_key, usage)?;
    let mut buf = ct::Secret::new(Vec::with_capacity(BLOCK_LEN + plaintext.len()));
    buf.extend_from_slice(confounder);
    buf.extend_from_slice(plaintext);
    let tag = cmac_of(keys.ki.as_bytes(), &[&buf])?;
    let cipher = Camellia::new(keys.ke.as_bytes())?;
    let iv16: [u8; 16] = iv.try_into().map_err(|_| Error::Invalid("IV"))?;
    cts::encrypt_in_place(&cipher, &iv16, cts::Variant::Cs3, &mut buf)?;
    let mut out = buf.to_vec();
    out.extend_from_slice(&tag);
    Ok(out)
}

/// The cipher state that follows an encryption or decryption of `ciphertext_without_mac` (RFC 6803 section 6: CBC-CTS
/// "with the next-to-last block used as the CBC-style ivec, or the last block if there is only one").
///
/// # Errors
///
/// [`Error::Invalid`] for under one block.
pub fn next_cipher_state(ciphertext_without_mac: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(cts::cs3_next_iv::<Camellia>(ciphertext_without_mac)?.to_vec())
}

/// The decryption function of RFC 6803 section 6; the CMAC is checked in constant time and the confounder removed.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad length, IV or base key or a CMAC that does not match (with no detail).
pub fn decrypt(
    enctype: CamelliaEnctype,
    base_key: &Key,
    usage: u32,
    ciphertext: &[u8],
    iv: &[u8],
) -> Result<Vec<u8>, Error> {
    if iv.len() != BLOCK_LEN || ciphertext.len() < 2 * BLOCK_LEN {
        return Err(Error::Invalid(
            "ciphertext too short or cipher state of the wrong length",
        ));
    }
    let keys = usage_keys(enctype, base_key, usage)?;
    let (c, tag) = ciphertext.split_at(ciphertext.len() - BLOCK_LEN);
    let mut buf = ct::Secret::new(c.to_vec());
    let cipher = Camellia::new(keys.ke.as_bytes())?;
    let iv16: [u8; 16] = iv.try_into().map_err(|_| Error::Invalid("IV"))?;
    cts::decrypt_in_place(&cipher, &iv16, cts::Variant::Cs3, &mut buf)?;
    let want = cmac_of(keys.ki.as_bytes(), &[&buf])?;
    if !ct::eq(&want, tag) {
        return Err(Error::Invalid("Kerberos message integrity check failed"));
    }
    Ok(buf[BLOCK_LEN..].to_vec())
}

/// The pseudo-random function of RFC 6803 section 6: `Kp = KDF-FEEDBACK-CMAC (protocol-key, "prf")`, `PRF = CMAC (Kp,
/// octet-string)`.
///
/// # Errors
///
/// [`Error::Invalid`] for a key of the wrong length.
pub fn prf(enctype: CamelliaEnctype, key: &Key, input: &[u8]) -> Result<[u8; 16], Error> {
    gate()?;
    if key.len() != enctype.key_len() {
        return Err(Error::Invalid(
            "key length does not match the encryption type",
        ));
    }
    let kp = kdf_feedback_cmac(key, b"prf", enctype.key_bits())?;
    cmac_of(kp.as_bytes(), &[input])
}

/// `octetstring2key (x)` of RFC 4556 section 3.2.3.1 for a Camellia AS reply key: the first `key_len` octets of
/// `SHA1 (0x00 | x) | SHA1 (0x01 | x) | ...` (the key-generation seed length is the key size and `random-to-key` the
/// identity, RFC 6803 section 6). See [`crate::kerberos::octetstring2key`].
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn octetstring2key(x: &[u8], enctype: CamelliaEnctype) -> Result<Key, Error> {
    gate()?;
    crate::kerberos::octetstring2key_seed(x, enctype.key_len())
}

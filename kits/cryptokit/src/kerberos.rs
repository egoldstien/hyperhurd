//! The cryptography of Kerberos 5 encryption types: the n-fold, `DR` and `DK` of RFC 3961 section 5.1, the simplified
//! profile of 5.3 and 5.4 (the keys `Kc`, `Ke`, `Ki`, the encryption, the decryption and the checksum), the string-to-key
//! functions of `des3-cbc-hmac-sha1-kd` (RFC 3961 6.3.1) and of `aes128/256-cts-hmac-sha1-96` (RFC 3962 section 4, PBKDF2
//! with HMAC-SHA-1), the AES-SHA2 types of RFC 8009 (`KDF-HMAC-SHA2`, string-to-key, encryption, checksum, PRF), and the
//! `rc4-hmac` types of RFC 4757 (string-to-key, the checksum, the encryption and decryption around a caller's RC4). No
//! ASN.1 and no message layout: the protocol (`EncryptedData`, key usages) is the caller's.
//!
//! **Legacy, and refused in the FIPS mode.** RFC 8429 deprecates the DES-based, 3DES and RC4 types; the AES-SHA1 types
//! are widespread and the AES-SHA2 types are current, but no part of this module has a self-test, so the FIPS mode
//! refuses all of it (the primitives are the approved AES, SHA-2 and HMAC, the composition is not validated here), and
//! [`crate::policy::Alg::Kerberos`] lets a [`crate::policy::Policy`] switch it off ([`check_policy`]).
//!
//! **RC4 is not in this crate**; the `rc4-hmac` functions take the stream through [`StreamCipher`] and a constructor.
//! **Camellia (RFC 6803) is not here**: it is built by another module of this crate's family and this one does not depend
//! on it.
//!
//! **Where each value comes from.** RFC 3961 appendix A gives test vectors for n-fold (A.1), for `DR` and `DK` of
//! `des3` (A.3) and for the des3 string-to-key (A.4); RFC 3962 appendix B gives PBKDF2 and AES string-to-key values and
//! CBC-CTS vectors; RFC 8009 appendix A gives the string-to-key (with its `saltp`), key derivation, encryption, checksum and
//! PRF vectors. They are in `tests/kerberos.rs`. RFC 4757 has one string-to-key value (`"foo"`) and no other vector; its
//! checksum and encryption are tested against an independent Python implementation (oracle data) and the errata of the RFC
//! are applied (eid 2628: the checksum is over `confounder || data`; eid 1646: `memset (K1 + 7, 0xAB, 9)`). The
//! simplified-profile encryption of des3 and AES-SHA1 has no published vector in RFC 3961 or 3962: it is checked against
//! oracle data from Python (`cryptography` for the ciphers, `hmac` for the MACs) written from the RFC text.
//!
//! **Weak DES keys.** The `des3` random-to-key corrects the parity and XORs the last octet with `0xF0` of a key that is one
//! of the DES weak or semi-weak keys (RFC 3961 6.2 and 6.3.1); those 16 keys are the list of NIST SP 800-67 Rev. 2 section
//! 3.3.2 (the RFC refers to the DES specification, which was not served).
//!
//! **Secrets.** Keys are [`Key`]s (wiped, `Debug` prints nothing); the password-derived buffers, the folded key, the
//! `DR` blocks, the confounder-and-plaintext buffer and the derived keys are in wiping guards. Nothing is compared with
//! `==` on a secret: the MAC check is [`crate::ct::eq`].

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "the names of RFC 3961 and RFC 8009 (E, H, K1, k, c, m, h)"
)]

use crate::aes::Aes;
use crate::blockcipher::BlockCipher;
use crate::cbc;
use crate::ct;
use crate::cts;
use crate::des::TripleDes;
use crate::error::Error;
use crate::hash::{Digest, Hash};
use crate::hmac::Hmac;
use crate::md4::Md4;
use crate::md5::Md5;
use crate::pbkdf2::pbkdf2;
use crate::policy::{Alg, Policy};
use crate::sha1::Sha1;
use crate::sha2::{Sha256, Sha384};
use alloc::vec;
use alloc::vec::Vec;

pub use crate::streamcipher::StreamCipher;

/// A key of Kerberos: wiped when dropped, `Debug` prints nothing.
pub struct Key {
    bytes: ct::Secret<Vec<u8>>,
}

impl Key {
    /// A key of these octets.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: ct::Secret::new(bytes.to_vec()),
        }
    }

    /// The octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The number of octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` for no octets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key { .. }")
    }
}

/// Whether the caller's policy allows Kerberos encryption types.
///
/// # Errors
///
/// [`Error::Policy`] when [`Alg::Kerberos`] is not allowed.
pub fn check_policy(policy: &Policy) -> Result<(), Error> {
    policy.check_alg(Alg::Kerberos)
}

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

fn gcd(a: usize, b: usize) -> usize {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// Passes of end-around carry in [`nfold`]: one to bring every limb under 256 and one more for each octet of the carry
/// out of the top, then the ripple of the last carry; 8 passes cover inputs of up to `2^32` octets.
const CARRY_PASSES: usize = 8;

/// `n-fold` of RFC 3961 section 5.1 (Blumenthal 1996): `input` replicated to the least common multiple of its length and
/// `out.len ()` octets, the input rotated right by 13 bits before each repetition, the `out.len ()`-octet pieces added
/// with one's-complement (end-around carry) addition into `out`. Octets are big-endian numbers.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty input or output.
pub fn nfold(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let (m, n) = (input.len(), out.len());
    if m == 0 || n == 0 {
        return Err(Error::Invalid("n-fold of nothing"));
    }
    let lcm = m / gcd(m, n) * n;
    let mut acc = ct::Secret::new(vec![0u64; n]);
    for p in 0..lcm {
        let (copy, q) = (p / m, p % m);
        // copy `copy` is the input rotated right by 13 * copy bits
        let r = (13 * copy) % (8 * m);
        let (s, b) = (r / 8, r % 8);
        let wide =
            (u16::from(input[(q + 2 * m - s - 1) % m]) << 8) | u16::from(input[(q + m - s) % m]);
        let byte = u64::from((wide >> b).to_le_bytes()[0]);
        acc[p % n] += byte;
    }
    // End-around carry, in a fixed number of passes: the input of `des3_string_to_key` is the password, so a loop that
    // stops when the carry is zero would take a number of steps that depends on it. A limb holds at most `255 m`, each
    // pass divides what is left to carry by 256 or more, and `CARRY_PASSES` is enough for an input of up to `2^32`
    // octets; a pass with no carry changes nothing.
    for _ in 0..CARRY_PASSES {
        let mut carry = 0u64;
        for a in acc.iter_mut().rev() {
            let t = *a + carry;
            *a = t & 0xff;
            carry = t >> 8;
        }
        acc[n - 1] += carry;
    }
    for (o, a) in out.iter_mut().zip(acc.iter()) {
        *o = a.to_le_bytes()[0];
    }
    Ok(())
}

/// `DR (Key, Constant)` of RFC 3961 section 5.1 over the block cipher `cipher` keyed with the key: `K1 = E (n-fold
/// (Constant))`, `K2 = E (K1)`, and so on, truncated to `out.len ()` octets. `E` here is one block under a zero
/// initial state, which for Triple DES in outer-CBC and for AES-CBC-CTS is the cipher on one block.
///
/// # Errors
///
/// [`Error::Invalid`] when the constant is empty or longer than a block (RFC 3961 5.1: it "must not be larger than c").
pub fn dr<C: BlockCipher>(cipher: &C, constant: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let bl = C::BLOCK_LEN;
    if constant.is_empty() || constant.len() > bl {
        return Err(Error::Invalid("DR constant is one to a block of octets"));
    }
    let mut block = C::Block::default();
    nfold(constant, block.as_mut())?;
    for chunk in out.chunks_mut(bl) {
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block.as_ref()[..chunk.len()]);
    }
    ct::zeroize(block.as_mut());
    Ok(())
}

/// The DES weak and semi-weak keys (NIST SP 800-67 Rev. 2 section 3.3.2), with odd parity.
const WEAK_KEYS: [[u8; 8]; 16] = [
    [0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01],
    [0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe],
    [0xe0, 0xe0, 0xe0, 0xe0, 0xf1, 0xf1, 0xf1, 0xf1],
    [0x1f, 0x1f, 0x1f, 0x1f, 0x0e, 0x0e, 0x0e, 0x0e],
    [0x01, 0x1f, 0x01, 0x1f, 0x01, 0x0e, 0x01, 0x0e],
    [0x1f, 0x01, 0x1f, 0x01, 0x0e, 0x01, 0x0e, 0x01],
    [0x01, 0xe0, 0x01, 0xe0, 0x01, 0xf1, 0x01, 0xf1],
    [0xe0, 0x01, 0xe0, 0x01, 0xf1, 0x01, 0xf1, 0x01],
    [0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe],
    [0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01, 0xfe, 0x01],
    [0x1f, 0xe0, 0x1f, 0xe0, 0x0e, 0xf1, 0x0e, 0xf1],
    [0xe0, 0x1f, 0xe0, 0x1f, 0xf1, 0x0e, 0xf1, 0x0e],
    [0x1f, 0xfe, 0x1f, 0xfe, 0x0e, 0xfe, 0x0e, 0xfe],
    [0xfe, 0x1f, 0xfe, 0x1f, 0xfe, 0x0e, 0xfe, 0x0e],
    [0xe0, 0xfe, 0xe0, 0xfe, 0xf1, 0xfe, 0xf1, 0xfe],
    [0xfe, 0xe0, 0xfe, 0xe0, 0xfe, 0xf1, 0xfe, 0xf1],
];

/// Odd parity in the low bit of every octet, and a weak or semi-weak key `XOR 0x...F0` (RFC 3961 6.2 `key_correction`).
fn key_correction(k: &mut [u8; 8]) {
    for b in k.iter_mut() {
        *b = (*b & 0xfe) | u8::from((*b >> 1).count_ones() % 2 == 0);
    }
    // constant time over the table: no early exit
    let mut weak = 0u8;
    for w in &WEAK_KEYS {
        weak |= u8::from(ct::eq(k, w));
    }
    k[7] ^= 0xf0 * weak;
}

/// `DES3random-to-key` of RFC 3961 6.3.1: 168 bits (21 octets) to a 24-octet key, each 56 bits expanded to 64 with the
/// table of the RFC (the eighth octet carries the low bits of the seven source octets, last first), odd parity, and a
/// weak or semi-weak key corrected.
#[must_use]
pub fn des3_random_to_key(seed: &[u8; 21]) -> Key {
    let mut out = ct::Secret::new([0u8; 24]);
    for g in 0..3 {
        let s = &seed[7 * g..7 * g + 7];
        let mut k = ct::Secret::new([0u8; 8]);
        let mut last = 0u8;
        for (i, &b) in s.iter().enumerate() {
            k[i] = b & 0xfe;
            // the eighth octet, highest bit first, is the low bit of source octets 7, 6, ..., 1 (counting from 1)
            last |= (s[6 - i] & 1) << (7 - i);
        }
        k[7] = last & 0xfe;
        key_correction(&mut k);
        out[8 * g..8 * g + 8].copy_from_slice(&*k);
    }
    Key::new(&*out)
}

/// `DK (Key, Constant)` of `des3-cbc-hmac-sha1-kd`: `DES3random-to-key (DR (Key, Constant))` with the 21 octets of `DR`.
///
/// # Errors
///
/// [`Error::Invalid`] for a key that is not 24 octets or a constant over 8 octets; [`Error::Fips`] in the FIPS mode.
pub fn des3_dk(base_key: &Key, constant: &[u8]) -> Result<Key, Error> {
    gate()?;
    if base_key.len() != 24 {
        return Err(Error::Invalid("des3 key is 24 octets"));
    }
    let cipher = TripleDes::new(base_key.as_bytes())?;
    let mut seed = ct::Secret::new([0u8; 21]);
    dr(&cipher, constant, &mut *seed)?;
    Ok(des3_random_to_key(&seed))
}

const KERBEROS: &[u8; 8] = b"kerberos";

/// `DES3string-to-key (password, salt)` of RFC 3961 6.3.1: `DK (DES3random-to-key (168-fold (password || salt)),
/// "kerberos")`. The string-to-key parameters of this type are empty. The password and salt are UTF-8 octets.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn des3_string_to_key(password: &[u8], salt: &[u8]) -> Result<Key, Error> {
    gate()?;
    let mut s = ct::Secret::new(Vec::with_capacity(password.len() + salt.len()));
    s.extend_from_slice(password);
    s.extend_from_slice(salt);
    let mut folded = ct::Secret::new([0u8; 21]);
    nfold(&s, &mut *folded)?;
    let tmp = des3_random_to_key(&folded);
    des3_dk(&tmp, KERBEROS)
}

/// `DK` for the AES types: `DR` over AES (key of 16 or 32 octets) with `out.len () = key.len ()`.
///
/// # Errors
///
/// [`Error::Invalid`] for a key of another length or a constant over 16 octets; [`Error::Fips`] in the FIPS mode.
pub fn aes_dk(base_key: &Key, constant: &[u8]) -> Result<Key, Error> {
    gate()?;
    let aes = Aes::new(base_key.as_bytes())?;
    if base_key.len() != 16 && base_key.len() != 32 {
        return Err(Error::Invalid("AES Kerberos key is 16 or 32 octets"));
    }
    let mut out = ct::Secret::new(vec![0u8; base_key.len()]);
    dr(&aes, constant, &mut out)?;
    Ok(Key::new(&out))
}

/// The iteration count of the string-to-key parameters of RFC 3962 section 4 (four octets, big-endian; `00 00 00 00`
/// is 2^32; absent is 4096) and of RFC 8009 section 4 (absent is 32768).
fn iterations(params: Option<[u8; 4]>, default: u64) -> u64 {
    match params {
        None => default,
        Some(p) => match u32::from_be_bytes(p) {
            0 => 1 << 32,
            n => u64::from(n),
        },
    }
}

/// The string-to-key of `aes128-cts-hmac-sha1-96` and `aes256-cts-hmac-sha1-96` (RFC 3962 section 4): `DK (PBKDF2-HMAC-SHA1
/// (passphrase, salt, iter_count, keylength), "kerberos")`. `params` is the four-octet string-to-key parameter, `None` for
/// the default of 4096 iterations.
///
/// # Errors
///
/// [`Error::Invalid`] for a key length other than 16 or 32; [`Error::Fips`] in the FIPS mode.
pub fn aes_sha1_string_to_key(
    password: &[u8],
    salt: &[u8],
    params: Option<[u8; 4]>,
    key_len: usize,
) -> Result<Key, Error> {
    gate()?;
    if key_len != 16 && key_len != 32 {
        return Err(Error::Invalid("AES Kerberos key is 16 or 32 octets"));
    }
    let mut tkey = ct::Secret::new(vec![0u8; key_len]);
    pbkdf2::<Sha1>(password, salt, iterations(params, 4096), &mut tkey)?;
    aes_dk(&Key::new(&tkey), KERBEROS)
}

/// [`aes_sha1_string_to_key`] after the rules of `policy`: [`Alg::Kerberos`] allowed, and the iteration count the
/// parameters ask for (2^32 for `00 00 00 00`) between `kdf_min_iterations` and `kdf_max_iterations` before any of the
/// work is done. The four octets come from the KDC's pre-authentication reply, so a hostile one is hours of PBKDF2.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`aes_sha1_string_to_key`].
pub fn aes_sha1_string_to_key_under_policy(
    password: &[u8],
    salt: &[u8],
    params: Option<[u8; 4]>,
    key_len: usize,
    policy: &Policy,
) -> Result<Key, Error> {
    policy.check_kdf(Alg::Kerberos, salt.len(), iterations(params, 4096), key_len)?;
    aes_sha1_string_to_key(password, salt, params, key_len)
}

/// The AES-SHA2 encryption types of RFC 8009.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AesSha2 {
    /// `aes128-cts-hmac-sha256-128`.
    Aes128Sha256,
    /// `aes256-cts-hmac-sha384-192`.
    Aes256Sha384,
}

impl AesSha2 {
    const fn name(self) -> &'static [u8] {
        match self {
            Self::Aes128Sha256 => b"aes128-cts-hmac-sha256-128",
            Self::Aes256Sha384 => b"aes256-cts-hmac-sha384-192",
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Sha256 => 16,
            Self::Aes256Sha384 => 32,
        }
    }
}

fn hmac_of<H: Hash>(key: &[u8], parts: &[&[u8]]) -> Digest {
    let mut m = Hmac::<H>::new_unchecked(key);
    for p in parts {
        m.update(p);
    }
    m.finalize_wiping_unchecked()
}

/// `KDF-HMAC-SHA2 (key, label, [context,] k)` of RFC 8009 section 3: `HMAC (key, 0x00000001 | label | 0x00 | [context |]
/// k)` truncated to `k` bits, `k` as 4 big-endian octets; SHA-256 for the 128-bit type and SHA-384 for the 256-bit type.
///
/// # Errors
///
/// [`Error::Invalid`] when `bits` is over the hash length in bits or is not a whole number of octets; [`Error::Fips`] in
/// the FIPS mode.
pub fn kdf_hmac_sha2(
    kind: AesSha2,
    key: &[u8],
    label: &[u8],
    context: Option<&[u8]>,
    bits: u32,
) -> Result<Key, Error> {
    gate()?;
    let max = match kind {
        AesSha2::Aes128Sha256 => 256,
        AesSha2::Aes256Sha384 => 384,
    };
    if bits == 0 || bits > max || bits % 8 != 0 {
        return Err(Error::Invalid("KDF-HMAC-SHA2 output length"));
    }
    let k = bits.to_be_bytes();
    let parts: [&[u8]; 6] = [&[0, 0, 0, 1], label, &[0], context.unwrap_or(&[]), &k, &[]];
    let d = match kind {
        AesSha2::Aes128Sha256 => hmac_of::<Sha256>(key, &parts),
        AesSha2::Aes256Sha384 => hmac_of::<Sha384>(key, &parts),
    };
    Ok(Key::new(
        &d.as_bytes()[..usize::try_from(bits / 8).map_err(|_| Error::TooLong("k"))?],
    ))
}

/// The string-to-key of RFC 8009 section 4: `saltp = enctype-name | 0x00 | salt`, `tkey = PBKDF2 (passphrase, saltp,
/// iter_count, keylength)` with HMAC-SHA-256 or HMAC-SHA-384, `base-key = KDF-HMAC-SHA2 (tkey, "kerberos", keylength)`;
/// `params` absent means 32768 iterations.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn aes_sha2_string_to_key(
    kind: AesSha2,
    password: &[u8],
    salt: &[u8],
    params: Option<[u8; 4]>,
) -> Result<Key, Error> {
    gate()?;
    let mut saltp = Vec::with_capacity(kind.name().len() + 1 + salt.len());
    saltp.extend_from_slice(kind.name());
    saltp.push(0);
    saltp.extend_from_slice(salt);
    let n = iterations(params, 32768);
    let mut tkey = ct::Secret::new(vec![0u8; kind.key_len()]);
    match kind {
        AesSha2::Aes128Sha256 => pbkdf2::<Sha256>(password, &saltp, n, &mut tkey)?,
        AesSha2::Aes256Sha384 => pbkdf2::<Sha384>(password, &saltp, n, &mut tkey)?,
    }
    let bits = u32::try_from(8 * kind.key_len()).map_err(|_| Error::TooLong("key"))?;
    kdf_hmac_sha2(kind, &tkey, KERBEROS, None, bits)
}

/// [`aes_sha2_string_to_key`] after the rules of `policy`; see [`aes_sha1_string_to_key_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`aes_sha2_string_to_key`].
pub fn aes_sha2_string_to_key_under_policy(
    kind: AesSha2,
    password: &[u8],
    salt: &[u8],
    params: Option<[u8; 4]>,
    policy: &Policy,
) -> Result<Key, Error> {
    policy.check_kdf(
        Alg::Kerberos,
        salt.len(),
        iterations(params, 32768),
        kind.key_len(),
    )?;
    aes_sha2_string_to_key(kind, password, salt, params)
}

/// The PRF of RFC 8009 section 5: `KDF-HMAC-SHA2 (input-key, "prf", octet-string, 256 or 384)`.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn aes_sha2_prf(kind: AesSha2, key: &Key, input: &[u8]) -> Result<Key, Error> {
    let bits = match kind {
        AesSha2::Aes128Sha256 => 256,
        AesSha2::Aes256Sha384 => 384,
    };
    kdf_hmac_sha2(kind, key.as_bytes(), b"prf", Some(input), bits)
}

/// The encryption types of the simplified profile that this module computes (RFC 3961 5.3, 6.3; RFC 3962; RFC 8009).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Enctype {
    /// `des3-cbc-hmac-sha1-kd` (16): Triple DES outer-CBC, HMAC-SHA-1 of the whole 160 bits, a 24-octet key.
    Des3CbcSha1Kd,
    /// `aes128-cts-hmac-sha1-96` (17).
    Aes128CtsSha1,
    /// `aes256-cts-hmac-sha1-96` (18).
    Aes256CtsSha1,
    /// `aes128-cts-hmac-sha256-128` (19).
    Aes128CtsSha256,
    /// `aes256-cts-hmac-sha384-192` (20).
    Aes256CtsSha384,
}

impl Enctype {
    /// The size of the cipher block, which is also the confounder and the cipher state, in octets.
    #[must_use]
    pub const fn block_len(self) -> usize {
        match self {
            Self::Des3CbcSha1Kd => 8,
            _ => 16,
        }
    }

    /// The length of the protocol key in octets.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Des3CbcSha1Kd => 24,
            Self::Aes128CtsSha1 | Self::Aes128CtsSha256 => 16,
            Self::Aes256CtsSha1 | Self::Aes256CtsSha384 => 32,
        }
    }

    /// The length of the transmitted HMAC `h` in octets.
    #[must_use]
    pub const fn mac_len(self) -> usize {
        match self {
            Self::Des3CbcSha1Kd => 20,
            Self::Aes128CtsSha1 | Self::Aes256CtsSha1 => 12,
            Self::Aes128CtsSha256 => 16,
            Self::Aes256CtsSha384 => 24,
        }
    }
}

/// `Kc`, `Ke` and `Ki` for one key usage.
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

/// The keys of the simplified profile for `usage` (RFC 3961 5.3: `DK (base-key, usage | 0x99, 0xAA, 0x55)` with the
/// usage as four big-endian octets; RFC 8009 section 5: `KDF-HMAC-SHA2` with the 128-bit type's lengths 128, 128 and 128
/// and the 256-bit type's 192, 256 and 192).
///
/// # Errors
///
/// [`Error::Invalid`] for a base key of the wrong length; [`Error::Fips`] in the FIPS mode.
pub fn usage_keys(enctype: Enctype, base_key: &Key, usage: u32) -> Result<UsageKeys, Error> {
    gate()?;
    if base_key.len() != enctype.key_len() {
        return Err(Error::Invalid(
            "base key length does not match the encryption type",
        ));
    }
    let mut c = [0u8; 5];
    c[..4].copy_from_slice(&usage.to_be_bytes());
    let mut derive = |tag: u8, bits: u32| -> Result<Key, Error> {
        c[4] = tag;
        match enctype {
            Enctype::Des3CbcSha1Kd => des3_dk(base_key, &c),
            Enctype::Aes128CtsSha1 | Enctype::Aes256CtsSha1 => aes_dk(base_key, &c),
            Enctype::Aes128CtsSha256 => {
                kdf_hmac_sha2(AesSha2::Aes128Sha256, base_key.as_bytes(), &c, None, bits)
            }
            Enctype::Aes256CtsSha384 => {
                kdf_hmac_sha2(AesSha2::Aes256Sha384, base_key.as_bytes(), &c, None, bits)
            }
        }
    };
    let ke_bits = if enctype == Enctype::Aes256CtsSha384 {
        256
    } else {
        128
    };
    let other_bits = if enctype == Enctype::Aes256CtsSha384 {
        192
    } else {
        128
    };
    Ok(UsageKeys {
        kc: derive(0x99, other_bits)?,
        ke: derive(0xaa, ke_bits)?,
        ki: derive(0x55, other_bits)?,
    })
}

fn hmac_sha1_or_2(enctype: Enctype, key: &[u8], parts: &[&[u8]]) -> Digest {
    match enctype {
        Enctype::Aes128CtsSha256 => hmac_of::<Sha256>(key, parts),
        Enctype::Aes256CtsSha384 => hmac_of::<Sha384>(key, parts),
        _ => hmac_of::<Sha1>(key, parts),
    }
}

/// `get_mic` of the simplified profile (RFC 3961 5.4, RFC 8009 section 6): `HMAC (Kc, message)[1..h]`.
///
/// # Errors
///
/// As [`usage_keys`].
pub fn checksum(
    enctype: Enctype,
    base_key: &Key,
    usage: u32,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let keys = usage_keys(enctype, base_key, usage)?;
    let d = hmac_sha1_or_2(enctype, keys.kc.as_bytes(), &[message]);
    Ok(d.as_bytes()[..enctype.mac_len()].to_vec())
}

/// The encryption function of the simplified profile (RFC 3961 5.3, RFC 3962 section 6, RFC 8009 section 5): `conf |
/// plaintext | pad` is encrypted under `Ke` with the cipher state `iv` and the HMAC is appended. For des3 the pad is
/// zero octets to a multiple of 8 and the HMAC is over the plaintext (`HMAC (Ki, conf | plaintext | pad)`, 20 octets);
/// for AES-SHA1 there is no pad (CBC-CTS), the HMAC is over the plaintext and is cut to 12 octets; for AES-SHA2 there
/// is no pad and the HMAC is over `iv | ciphertext`, cut to 16 or 24 octets. `confounder` is the caller's random
/// string of [`Enctype::block_len`] octets; `iv` is the cipher state (zero for a first message; [`next_cipher_state`]
/// gives the next).
///
/// # Errors
///
/// [`Error::Invalid`] for a confounder, an IV or a base key of the wrong length; [`Error::Fips`] in the FIPS mode.
pub fn encrypt(
    enctype: Enctype,
    base_key: &Key,
    usage: u32,
    confounder: &[u8],
    plaintext: &[u8],
    iv: &[u8],
) -> Result<Vec<u8>, Error> {
    let bl = enctype.block_len();
    if confounder.len() != bl || iv.len() != bl {
        return Err(Error::Invalid("confounder and cipher state are one block"));
    }
    let keys = usage_keys(enctype, base_key, usage)?;
    let mut buf = ct::Secret::new(Vec::with_capacity(bl + plaintext.len() + 8));
    buf.extend_from_slice(confounder);
    buf.extend_from_slice(plaintext);
    let tag: Vec<u8> = match enctype {
        Enctype::Des3CbcSha1Kd => {
            while buf.len() % 8 != 0 {
                buf.push(0);
            }
            let tag = hmac_sha1_or_2(enctype, keys.ki.as_bytes(), &[&buf])
                .as_bytes()
                .to_vec();
            let des = TripleDes::new(keys.ke.as_bytes())?;
            let iv8: [u8; 8] = iv.try_into().map_err(|_| Error::Invalid("IV"))?;
            cbc::encrypt_in_place(&des, &iv8, &mut buf)?;
            tag
        }
        Enctype::Aes128CtsSha1 | Enctype::Aes256CtsSha1 => {
            let tag =
                hmac_sha1_or_2(enctype, keys.ki.as_bytes(), &[&buf]).as_bytes()[..12].to_vec();
            let aes = Aes::new(keys.ke.as_bytes())?;
            let iv16: [u8; 16] = iv.try_into().map_err(|_| Error::Invalid("IV"))?;
            cts::encrypt_in_place(&aes, &iv16, cts::Variant::Cs3, &mut buf)?;
            tag
        }
        Enctype::Aes128CtsSha256 | Enctype::Aes256CtsSha384 => {
            let aes = Aes::new(keys.ke.as_bytes())?;
            let iv16: [u8; 16] = iv.try_into().map_err(|_| Error::Invalid("IV"))?;
            cts::encrypt_in_place(&aes, &iv16, cts::Variant::Cs3, &mut buf)?;
            let h = hmac_sha1_or_2(enctype, keys.ki.as_bytes(), &[iv, &buf]);
            h.as_bytes()[..enctype.mac_len()].to_vec()
        }
    };
    let mut out = buf.to_vec();
    out.extend_from_slice(&tag);
    Ok(out)
}

/// The cipher state that follows an encryption or a decryption of `ciphertext_without_mac` (RFC 3962 section 5, RFC 8009
/// section 5): the next-to-last block, or the only block. Pass the ciphertext **without** the trailing HMAC.
///
/// # Errors
///
/// [`Error::Invalid`] for under one block.
pub fn next_cipher_state(
    enctype: Enctype,
    ciphertext_without_mac: &[u8],
) -> Result<Vec<u8>, Error> {
    if enctype == Enctype::Des3CbcSha1Kd {
        // outer CBC: the last ciphertext block
        let n = ciphertext_without_mac.len();
        if n < 8 {
            return Err(Error::Invalid("ciphertext under one block"));
        }
        return Ok(ciphertext_without_mac[n - 8..].to_vec());
    }
    Ok(cts::cs3_next_iv::<Aes>(ciphertext_without_mac)?.to_vec())
}

/// The decryption function of the simplified profile: the inverse of [`encrypt`]. The HMAC is checked in constant time
/// before the plaintext is returned (AES-SHA2) or after the decryption (des3 and AES-SHA1, whose HMAC is over the
/// plaintext). The confounder is removed; for des3 the zero pad is **not** (the length is the protocol's). The plaintext
/// is the caller's to wipe.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad length, IV or base key, or an HMAC that does not match (with no detail); [`Error::Fips`]
/// in the FIPS mode.
pub fn decrypt(
    enctype: Enctype,
    base_key: &Key,
    usage: u32,
    ciphertext: &[u8],
    iv: &[u8],
) -> Result<Vec<u8>, Error> {
    let bl = enctype.block_len();
    let h = enctype.mac_len();
    if iv.len() != bl || ciphertext.len() < bl + h {
        return Err(Error::Invalid(
            "ciphertext too short or cipher state of the wrong length",
        ));
    }
    let keys = usage_keys(enctype, base_key, usage)?;
    let (c, tag) = ciphertext.split_at(ciphertext.len() - h);
    let mut buf = ct::Secret::new(c.to_vec());
    let want = match enctype {
        Enctype::Des3CbcSha1Kd => {
            if buf.len() % 8 != 0 {
                return Err(Error::Invalid("des3 ciphertext is whole blocks"));
            }
            let des = TripleDes::new(keys.ke.as_bytes())?;
            let iv8: [u8; 8] = iv.try_into().map_err(|_| Error::Invalid("IV"))?;
            cbc::decrypt_in_place(&des, &iv8, &mut buf)?;
            hmac_sha1_or_2(enctype, keys.ki.as_bytes(), &[&buf])
        }
        Enctype::Aes128CtsSha1 | Enctype::Aes256CtsSha1 => {
            let aes = Aes::new(keys.ke.as_bytes())?;
            let iv16: [u8; 16] = iv.try_into().map_err(|_| Error::Invalid("IV"))?;
            cts::decrypt_in_place(&aes, &iv16, cts::Variant::Cs3, &mut buf)?;
            hmac_sha1_or_2(enctype, keys.ki.as_bytes(), &[&buf])
        }
        Enctype::Aes128CtsSha256 | Enctype::Aes256CtsSha384 => {
            let d = hmac_sha1_or_2(enctype, keys.ki.as_bytes(), &[iv, c]);
            let aes = Aes::new(keys.ke.as_bytes())?;
            let iv16: [u8; 16] = iv.try_into().map_err(|_| Error::Invalid("IV"))?;
            // the HMAC is checked before anything is decrypted; the decryption below happens either way so that the time
            // does not tell which check failed
            let ok = ct::eq(&d.as_bytes()[..h], tag);
            cts::decrypt_in_place(&aes, &iv16, cts::Variant::Cs3, &mut buf)?;
            if !ok {
                return Err(Error::Invalid("Kerberos message integrity check failed"));
            }
            return Ok(buf[bl..].to_vec());
        }
    };
    if !ct::eq(&want.as_bytes()[..h], tag) {
        return Err(Error::Invalid("Kerberos message integrity check failed"));
    }
    Ok(buf[bl..].to_vec())
}

/// `String2Key (password) = MD4 (UNICODE (password))` of RFC 4757 section 2 (UTF-16 little-endian, no terminator).
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn rc4_hmac_string_to_key(password: &str) -> Result<Key, Error> {
    gate()?;
    let mut u = ct::Secret::new(Vec::with_capacity(2 * password.len()));
    for c in password.encode_utf16() {
        u.extend_from_slice(&c.to_le_bytes());
    }
    Ok(Key::new(Md4::digest(&u).as_bytes()))
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> Digest {
    hmac_of::<Md5>(key, parts)
}

/// `CHKSUM (K, T, data)` of RFC 4757 section 4 (checksum type `KERB_CHECKSUM_HMAC_MD5`, -138): `Ksign = HMAC (K,
/// "signaturekey\0")`, `tmp = MD5 (T || data)`, `HMAC (Ksign, tmp)`. `t` is the message type of the RFC's table in
/// section 3 (not the key usage number), a little-endian 32-bit integer.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn rc4_hmac_checksum(key: &Key, t: u32, data: &[u8]) -> Result<[u8; 16], Error> {
    gate()?;
    let ksign = Key::new(hmac_md5(key.as_bytes(), &[b"signaturekey\0"]).as_bytes());
    let mut h = Md5::new();
    h.update(&t.to_le_bytes());
    h.update(data);
    let tmp = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(hmac_md5(ksign.as_bytes(), &[tmp.as_bytes()]).as_bytes());
    Ok(out)
}

/// `K1` and `K2` of RFC 4757 section 5: `K1 = HMAC (K, T)` (or, for the export type, `HMAC (K, "fortybits\0" || T)`
/// with the last 9 octets of `K1` replaced by `0xAB`, erratum 1646 of the RFC), `K2 = ` the unmodified `HMAC` value.
fn rc4_keys(key: &Key, export: bool, t: u32) -> (Key, Key) {
    let tle = t.to_le_bytes();
    let k2 = if export {
        hmac_md5(key.as_bytes(), &[b"fortybits\0", &tle])
    } else {
        hmac_md5(key.as_bytes(), &[&tle])
    };
    let mut k1 = ct::Secret::new([0u8; 16]);
    k1.copy_from_slice(k2.as_bytes());
    if export {
        k1[7..].fill(0xab);
    }
    (Key::new(&*k1), Key::new(k2.as_bytes()))
}

/// `ENCRYPT (K, export, T, data)` of RFC 4757 section 5: the header `Checksum[16] || Confounder[8]` and the data
/// encrypted with RC4 keyed with `K3 = HMAC (K1, Checksum)`, the confounder and the data in one stream. The checksum is
/// `HMAC (K2, confounder || data)` (erratum 2628). `new_rc4` builds the caller's RC4 from a key.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn rc4_hmac_encrypt<C: StreamCipher>(
    key: &Key,
    export: bool,
    t: u32,
    confounder: &[u8; 8],
    data: &[u8],
    new_rc4: impl Fn(&[u8]) -> C,
) -> Result<Vec<u8>, Error> {
    gate()?;
    let (k1, k2) = rc4_keys(key, export, t);
    let checksum = hmac_md5(k2.as_bytes(), &[confounder, data]);
    let k3 = Key::new(hmac_md5(k1.as_bytes(), &[checksum.as_bytes()]).as_bytes());
    let mut body = ct::Secret::new(Vec::with_capacity(8 + data.len()));
    body.extend_from_slice(confounder);
    body.extend_from_slice(data);
    new_rc4(k3.as_bytes()).apply_keystream(&mut body);
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(checksum.as_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// `DECRYPT (K, export, T, edata)` of RFC 4757 section 5. The checksum is compared in constant time, and the plaintext is
/// returned (without the confounder) only when it matches.
///
/// # Errors
///
/// [`Error::Invalid`] for under 24 octets or a checksum that does not match; [`Error::Fips`] in the FIPS mode.
pub fn rc4_hmac_decrypt<C: StreamCipher>(
    key: &Key,
    export: bool,
    t: u32,
    edata: &[u8],
    new_rc4: impl Fn(&[u8]) -> C,
) -> Result<Vec<u8>, Error> {
    gate()?;
    if edata.len() < 24 {
        return Err(Error::Invalid("rc4-hmac data is under the 24-octet header"));
    }
    let (k1, k2) = rc4_keys(key, export, t);
    let (checksum, body) = edata.split_at(16);
    let k3 = Key::new(hmac_md5(k1.as_bytes(), &[checksum]).as_bytes());
    let mut plain = ct::Secret::new(body.to_vec());
    new_rc4(k3.as_bytes()).apply_keystream(&mut plain);
    let want = hmac_md5(k2.as_bytes(), &[&plain]);
    if !ct::eq(want.as_bytes(), checksum) {
        return Err(Error::Invalid("Kerberos message integrity check failed"));
    }
    Ok(plain[8..].to_vec())
}

/// The most octets of seed that [`octetstring2key_seed`] makes: the counter of RFC 4556 3.2.3.1 is one octet, so 256
/// SHA-1 blocks.
pub const OCTETSTRING2KEY_MAX_SEED: usize = 256 * 20;

/// `K-truncate (SHA1 (0x00 | x) | SHA1 (0x01 | x) | SHA1 (0x02 | x) | ...)` to `seed_len` octets: the seed of
/// `octetstring2key` of RFC 4556 section 3.2.3.1 before the `random-to-key` of the enctype, which is the caller's for an
/// enctype this module has no name for (RFC 4556 Appendix B prints this seed for 32 octets). `seed_len` is the
/// key-generation seed length of the AS reply key's enctype in octets.
///
/// # Errors
///
/// [`Error::Invalid`] for a `seed_len` of 0 or over [`OCTETSTRING2KEY_MAX_SEED`]; [`Error::Fips`] in the FIPS mode.
pub fn octetstring2key_seed(x: &[u8], seed_len: usize) -> Result<Key, Error> {
    gate()?;
    if seed_len == 0 || seed_len > OCTETSTRING2KEY_MAX_SEED {
        return Err(Error::Invalid("octetstring2key seed length"));
    }
    let mut seed = ct::Secret::new(Vec::with_capacity(seed_len.div_ceil(20) * 20));
    let mut counter = 0u8;
    while seed.len() < seed_len {
        let mut h = Sha1::new();
        h.update(&[counter]);
        h.update(x);
        seed.extend_from_slice(h.finalize().as_bytes());
        counter = counter.wrapping_add(1);
    }
    Ok(Key::new(&seed[..seed_len]))
}

/// `octetstring2key (x) = random-to-key (K-truncate (SHA1 (0x00 | x) | SHA1 (0x01 | x) | ...))` of RFC 4556 section
/// 3.2.3.1 for the enctype of the AS reply key. The key-generation seed length is the key size and `random-to-key` the
/// identity for the AES types (RFC 3962 section 6, RFC 8009 section 5); for `des3-cbc-hmac-sha1-kd` it is 168 bits and
/// [`des3_random_to_key`] (RFC 3961 6.3.1). `rc4-hmac` is not here: RFC 4757 states no seed length (use
/// [`octetstring2key_seed`] with the 16 octets of the key if you take the RC4 key to be that, which is not read here).
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn octetstring2key(x: &[u8], enctype: Enctype) -> Result<Key, Error> {
    if enctype == Enctype::Des3CbcSha1Kd {
        let seed = octetstring2key_seed(x, 21)?;
        let mut s = ct::Secret::new([0u8; 21]);
        s.copy_from_slice(seed.as_bytes());
        return Ok(des3_random_to_key(&s));
    }
    octetstring2key_seed(x, enctype.key_len())
}

/// The AS reply key of RFC 4556 section 3.2.3.1 with Diffie-Hellman (and of RFC 5349 section 4 with ECDH): `k =
/// octetstring2key (DHSharedSecret | n_c | n_k)`. `dh_shared_secret` is `ZZ` padded with leading zeros to the size of
/// the modulus, big-endian ([`crate::dh::SharedSecret::as_bytes`] and the `ffdh` shared secret are that), or for ECDH the
/// x-coordinate as the field-element octet string of fixed length. `client_dh_nonce` and `server_dh_nonce` are the
/// `clientDHNonce` and `serverDHNonce` when the KDC reuses its DH keys, and empty otherwise.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn pkinit_dh_reply_key(
    dh_shared_secret: &[u8],
    client_dh_nonce: &[u8],
    server_dh_nonce: &[u8],
    enctype: Enctype,
) -> Result<Key, Error> {
    let mut x = ct::Secret::new(Vec::with_capacity(
        dh_shared_secret.len() + client_dh_nonce.len() + server_dh_nonce.len(),
    ));
    x.extend_from_slice(dh_shared_secret);
    x.extend_from_slice(client_dh_nonce);
    x.extend_from_slice(server_dh_nonce);
    octetstring2key(&x, enctype)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn keys_are_wiped_and_silent() {
        let before = ct::observe::nonzero_drops();
        drop(Key::new(&[1, 2, 3]));
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
        assert_eq!(format!("{:?}", Key::new(&[1])), "Key { .. }");
    }

    /// The only key a refused call holds is none.
    #[test]
    fn a_refused_call_holds_nothing() {
        let before = ct::observe::drops();
        assert!(dr(&Aes::new(&[0; 16]).unwrap(), &[], &mut [0; 16]).is_err());
        assert_eq!(ct::observe::drops() - before, 0);
    }
}

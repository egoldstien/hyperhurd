//! # pemkit-crypt
//!
//! The decryption extra for `pemkit` (`ROADMAP.md` rows M5): the two things the `pemkit` core refuses with
//! [`pemkit::KeyError::Encrypted`] because they need cryptography the core must not contain.
//!
//! 1. **PBES2** (RFC 8018 section 6.2): a PKCS #8 `EncryptedPrivateKeyInfo` (`-----BEGIN ENCRYPTED PRIVATE KEY-----`,
//!    RFC 7468 section 11) protected by PBKDF2 with HMAC-SHA-1, -SHA-224, -SHA-256, -SHA-384 or -SHA-512 and
//!    AES-128, AES-192 or AES-256 in CBC mode. See [`decrypt_pkcs8`], [`decrypt_pkcs8_pem`], [`load_pkcs8`].
//! 2. **OpenSSL's legacy encrypted PEM** (`Proc-Type: 4,ENCRYPTED` and `DEK-Info`, the RFC 1421 header syntax, both
//!    RFC 1421 and 1423 HISTORIC) with `AES-128-CBC`, `AES-192-CBC` or `AES-256-CBC` and the `EVP_BytesToKey`
//!    derivation over MD5. See [`decrypt_legacy_pem`] and [`load_pem`]. DES, triple DES and the other legacy ciphers
//!    are refused with a typed error ([`Unsupported::LegacyCipher`]).
//!
//! Every primitive is first-party: tlskit's HMAC, SHA-1, SHA-2 and AES-CBC, and an MD5 written here from RFC 1321.
//! No crate of any other origin is used. The PBES2 iteration count is capped ([`Options::max_iterations`], default
//! [`DEFAULT_MAX_ITERATIONS`]) so a hostile file cannot cost unbounded CPU; the caller raises it on purpose.
//!
//! A wrong password and damaged ciphertext give the one error [`CryptError::WrongPassword`]: the padding is checked
//! without a secret-dependent branch, the plaintext is also checked to be the start of a key structure, and both
//! checks always run. No error, `Debug` or `Display` carries a password, key or plaintext octet.

mod error;
pub mod legacy;
pub mod md5;
pub mod oids;
mod pad;
mod pbes2;
pub mod pbkdf2;
mod secret;

pub use error::{CryptError, Unsupported};
pub use legacy::{LegacyKey, bytes_to_key};
pub use pbkdf2::{Prf, pbkdf2};
pub use secret::{DerivedKey, Password};

use pemkit::zeroize::Secret;
use pemkit::{Encoding, PrivateKey, key};
use secret::Wiped;
use tlskit::aes::Aes;
use tlskit::cbc;

/// The default cap on the PBKDF2 iteration count: 2 000 000 (policy). OpenSSL writes 2048 by default and current
/// guidance asks for hundreds of thousands, so real files fit; the cap bounds the work a hostile file can ask for
/// to a few seconds. [`Options::max_iterations`] raises or lowers it.
pub const DEFAULT_MAX_ITERATIONS: u32 = 2_000_000;

/// How an encrypted key is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// The largest PBKDF2 iteration count accepted; a file asking for more is refused with
    /// [`CryptError::IterationLimit`] before any work is done.
    pub max_iterations: u32,
    /// The encoding rules of the `EncryptedPrivateKeyInfo` and of the decrypted key (DER by default, as in pemkit).
    pub encoding: Encoding,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_iterations: DEFAULT_MAX_ITERATIONS,
            encoding: Encoding::Der,
        }
    }
}

/// AES-CBC decryption of `ciphertext` (a whole number of blocks) into a wiping buffer; no padding is removed.
pub(crate) fn cbc_decrypt(
    key: &[u8],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Wiped, CryptError> {
    let aes = Aes::new(key).map_err(|_| CryptError::Malformed("AES key length"))?;
    let mut buf = Wiped(ciphertext.to_vec());
    cbc::decrypt_in_place(&aes, iv, &mut buf.0)
        .map_err(|_| CryptError::Malformed("ciphertext is not a whole number of AES blocks"))?;
    Ok(buf)
}

/// The raw AES-CBC step: decrypt `ciphertext` (a whole number of 16-octet blocks, at least one) under `key` (16, 24
/// or 32 octets) and `iv`, remove nothing. NIST SP 800-38A section F.2 vectors run through this function.
///
/// # Errors
///
/// [`CryptError::Malformed`] for a bad key length or a ciphertext that is empty or not a whole number of blocks.
pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Result<Secret, CryptError> {
    if ciphertext.is_empty() {
        return Err(CryptError::Malformed("empty ciphertext"));
    }
    let mut plain = cbc_decrypt(key, iv, ciphertext)?;
    Ok(Secret::new(core::mem::take(&mut plain.0)))
}

/// Decrypt a DER (or BER, see [`Options::encoding`]) `EncryptedPrivateKeyInfo` and return the octets of the
/// `PrivateKeyInfo` inside, which `pemkit::key::parse_pkcs8` reads.
///
/// # Errors
///
/// [`CryptError::Unsupported`] for PBES1, another KDF, another PRF or a cipher other than AES-CBC,
/// [`CryptError::IterationLimit`], [`CryptError::Malformed`] and [`CryptError::Der`] for a bad structure, and
/// [`CryptError::WrongPassword`] when the padding or the plaintext shape is wrong.
pub fn decrypt_pkcs8(
    encrypted: &[u8],
    password: &Password,
    opts: &Options,
) -> Result<Secret, CryptError> {
    pbes2::decrypt(encrypted, password, *opts)
}

/// [`decrypt_pkcs8`] for the first `ENCRYPTED PRIVATE KEY` block of PEM `text`.
///
/// # Errors
///
/// As [`decrypt_pkcs8`], and [`CryptError::NotEncrypted`] when the text has no such block.
pub fn decrypt_pkcs8_pem(
    text: &str,
    password: &Password,
    opts: &Options,
) -> Result<Secret, CryptError> {
    for b in legacy::scan(text)? {
        if b.label == "ENCRYPTED PRIVATE KEY" {
            let der = Wiped(legacy::body_octets(&b.lines)?);
            return decrypt_pkcs8(&der.0, password, opts);
        }
    }
    Err(CryptError::NotEncrypted)
}

/// Decrypt an `EncryptedPrivateKeyInfo` and load the key with `pemkit::key::parse_pkcs8`.
///
/// # Errors
///
/// As [`decrypt_pkcs8`], and [`CryptError::Key`] when the password was right and pemkit refuses the key.
pub fn load_pkcs8(
    encrypted: &[u8],
    password: &Password,
    opts: &Options,
) -> Result<PrivateKey, CryptError> {
    let plain = decrypt_pkcs8(encrypted, password, opts)?;
    Ok(key::parse_pkcs8(plain.expose(), opts.encoding)?)
}

/// Decrypt the first legacy encrypted block (`Proc-Type: 4,ENCRYPTED`) of PEM `text`; other blocks are skipped.
///
/// # Errors
///
/// [`CryptError::NotEncrypted`] when no block has that header, [`CryptError::Unsupported`] for DES and the other
/// legacy ciphers and for headers beyond `Proc-Type` and `DEK-Info`, [`CryptError::Malformed`] for a bad
/// `DEK-Info` or body, and [`CryptError::WrongPassword`].
pub fn decrypt_legacy_pem(text: &str, password: &Password) -> Result<LegacyKey, CryptError> {
    legacy::decrypt_first(text, password)
}

/// Load the first private key of PEM `text`, whatever protects it: an `ENCRYPTED PRIVATE KEY` block, a legacy
/// `Proc-Type` block or a plain key block (which `pemkit` loads without the password). Other blocks are skipped.
///
/// # Errors
///
/// As [`decrypt_pkcs8`] and [`decrypt_legacy_pem`], [`CryptError::Key`] for a refused plain or decrypted key, and
/// [`CryptError::Key`] with `KeyError::NoKey` when the text holds no key block.
pub fn load_pem(text: &str, password: &Password, opts: &Options) -> Result<PrivateKey, CryptError> {
    for b in legacy::scan(text)? {
        if b.label == "ENCRYPTED PRIVATE KEY" {
            let der = Wiped(legacy::body_octets(&b.lines)?);
            return load_pkcs8(&der.0, password, opts);
        }
        if b.label.ends_with("PRIVATE KEY") {
            if legacy::is_legacy(&b) {
                let k = legacy::decrypt_block(&b, password)?;
                return legacy::load(&k, *opts);
            }
            let lines = b.lines.join("\n");
            let plain = format!("-----BEGIN {0}-----\n{lines}\n-----END {0}-----\n", b.label);
            let one = key::parse_pem(
                &plain,
                key::Options {
                    encoding: opts.encoding,
                    ..key::Options::default()
                },
            )?;
            return Ok(one);
        }
    }
    Err(CryptError::Key(pemkit::KeyError::NoKey))
}

//! OpenSSL's legacy encrypted PEM: `Proc-Type: 4,ENCRYPTED`, `DEK-Info: <cipher>,<IV in hex>`, a blank line, base64.
//!
//! What is an RFC and what is not (`docs/notes/decryption.md`, `docs/sources.md`):
//!
//! - RFC 1421 section 4.6.1.1 (lines 1303-1336): `Proc-Type:` is the first encapsulated header, with the decimal
//!   `4` and a second subfield, `ENCRYPTED` among them, which needs `DEK-Info:`. Section 4.6.1.3 (lines 1449-1465):
//!   `DEK-Info:` carries the algorithm and mode, then its parameters, after a comma. RFC 1421 and RFC 1423 are both
//!   **HISTORIC** (`rfc_info`, 2026-12-05). RFC 7468 section 2 paragraph 5 says its textual encoding "does *not*
//!   define or permit headers", so pemkit's reader refuses these blocks and this module reads them itself.
//! - RFC 1423 section 1.1 (lines 105-192): `DES-CBC` with the IV as 16 hexadecimal digits and `8 - (n mod 8)` padding.
//!   It knows no AES name and no password-based key derivation.
//! - **Not an RFC:** the `AES-128-CBC`, `AES-192-CBC` and `AES-256-CBC` names, the 32 hex digit IV, and the key
//!   derivation `EVP_BytesToKey` with MD5, the first 8 octets of the IV as salt and one iteration, are OpenSSL's own
//!   format. Padding is PKCS #7 (16 octets per block, as for PBES2). The derivation is deliberately weak (one MD5
//!   round, no work factor) and the format has no integrity check: a wrong password is told from a right one only by
//!   the padding and by the plaintext shape.
//!
//! `D_1 = MD5 (password || salt)`, `D_i = MD5 (D_{i-1} || password || salt)`, the key is `D_1 || D_2 || ...` cut to
//! the key length; the IV is not derived but taken from the header.

use crate::error::{CryptError, Unsupported};
use crate::md5::md5;
use crate::pad::{Shape, looks_like, unpad};
use crate::secret::{DerivedKey, Password, Wiped};
use crate::{Options, cbc_decrypt};
use pemkit::pem::MAX_INPUT;
use pemkit::zeroize::Secret;
use pemkit::{PrivateKey, base64, key};

/// The key length in octets of a `DEK-Info` cipher name, or the typed refusal.
pub(crate) fn cipher_key_len(name: &str) -> Result<usize, CryptError> {
    match name {
        "AES-128-CBC" => Ok(16),
        "AES-192-CBC" => Ok(24),
        "AES-256-CBC" => Ok(32),
        // Single DES, triple DES and the other classic OpenSSL names: legacy, out of scope.
        n if n.starts_with("DES")
            || n.starts_with("RC2")
            || n.starts_with("RC4")
            || n.starts_with("BF") =>
        {
            Err(CryptError::Unsupported(Unsupported::LegacyCipher))
        }
        _ => Err(CryptError::Unsupported(Unsupported::Cipher)),
    }
}

/// `EVP_BytesToKey` with MD5 and one iteration: the first `key_len` octets of `D_1 || D_2 || ...`.
#[must_use]
pub fn bytes_to_key(password: &Password, salt: &[u8; 8], key_len: usize) -> DerivedKey {
    let mut out = Wiped(Vec::with_capacity(key_len + 16));
    let mut prev: Option<[u8; 16]> = None;
    while out.0.len() < key_len {
        let mut input = Wiped(Vec::new());
        if let Some(p) = prev {
            input.0.extend_from_slice(&p);
        }
        input.0.extend_from_slice(password.expose());
        input.0.extend_from_slice(salt);
        let d = md5(&input.0);
        out.0.extend_from_slice(&d);
        prev = Some(d);
    }
    out.0.truncate(key_len);
    DerivedKey::new(core::mem::take(&mut out.0))
}

/// A decrypted legacy block: the label of its boundary lines (which says what the octets are) and the octets.
/// `Debug` shows the label and the length only; the octets are wiped on drop.
pub struct LegacyKey {
    /// The label, for example `RSA PRIVATE KEY` or `EC PRIVATE KEY`.
    pub label: String,
    /// The decrypted DER (or BER) octets.
    pub data: Secret,
}

impl core::fmt::Debug for LegacyKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "LegacyKey {{ label: {:?}, data: <{} octets> }}",
            self.label,
            self.data.len()
        )
    }
}

/// One boundary-delimited block of text: its label and the lines between the boundaries.
pub(crate) struct RawBlock<'a> {
    pub(crate) label: &'a str,
    pub(crate) lines: Vec<&'a str>,
}

/// Every block of `text`, in order, without decoding. Text outside the boundaries is ignored (RFC 7468 section 2
/// paragraph 1 requires parsers not to malfunction on it). An unterminated block is an error.
pub(crate) fn scan(text: &str) -> Result<Vec<RawBlock<'_>>, CryptError> {
    if text.len() > MAX_INPUT {
        return Err(CryptError::Malformed("PEM text is too large"));
    }
    let mut blocks = Vec::new();
    let mut open: Option<RawBlock<'_>> = None;
    for raw in text.lines() {
        let line = raw.trim_end();
        match &mut open {
            None => {
                if let Some(label) = line
                    .strip_prefix("-----BEGIN ")
                    .and_then(|r| r.strip_suffix("-----"))
                {
                    if blocks.len() >= pemkit::pem::MAX_BLOCKS {
                        return Err(CryptError::Malformed("too many PEM blocks"));
                    }
                    open = Some(RawBlock {
                        label,
                        lines: Vec::new(),
                    });
                }
            }
            Some(b) => {
                let is_end = line
                    .strip_prefix("-----END ")
                    .and_then(|r| r.strip_suffix("-----"))
                    .is_some_and(|l| l == b.label);
                if is_end {
                    blocks.extend(open.take());
                } else {
                    b.lines.push(line);
                }
            }
        }
    }
    if open.is_some() {
        return Err(CryptError::Malformed("PEM block without an END line"));
    }
    Ok(blocks)
}

/// Whether `block` is a legacy encrypted block: a private key label and a first line `Proc-Type:`.
pub(crate) fn is_legacy(block: &RawBlock<'_>) -> bool {
    block.label.ends_with("PRIVATE KEY")
        && block
            .lines
            .iter()
            .find(|l| !l.trim().is_empty())
            .is_some_and(|l| l.starts_with("Proc-Type:"))
}

/// The octets of the base64 lines of a block (no whitespace inside a line), decoded strictly by pemkit.
pub(crate) fn body_octets(lines: &[&str]) -> Result<Vec<u8>, CryptError> {
    let mut joined = String::new();
    for l in lines {
        joined.push_str(l.trim());
    }
    Ok(base64::decode(joined.as_bytes())?)
}

fn hex_iv(text: &str) -> Result<[u8; 16], CryptError> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 {
        return Err(CryptError::Malformed(
            "DEK-Info IV is not 32 hexadecimal digits",
        ));
    }
    let mut iv = [0u8; 16];
    for (dst, pair) in iv.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        let (Some(hi), Some(lo)) = (hi, lo) else {
            return Err(CryptError::Malformed("DEK-Info IV is not hexadecimal"));
        };
        #[allow(clippy::cast_possible_truncation)]
        {
            *dst = (hi * 16 + lo) as u8;
        }
    }
    Ok(iv)
}

/// Decrypt a legacy block: headers, then the body (everything after the first blank line).
pub(crate) fn decrypt_block(
    block: &RawBlock<'_>,
    password: &Password,
) -> Result<LegacyKey, CryptError> {
    let mut lines = block
        .lines
        .iter()
        .copied()
        .skip_while(|l| l.trim().is_empty());
    let proc_type = lines.next().ok_or(CryptError::NotEncrypted)?;
    if proc_type.strip_prefix("Proc-Type:").map(str::trim) != Some("4,ENCRYPTED") {
        return Err(CryptError::Unsupported(Unsupported::LegacyHeader));
    }
    let dek = lines.next().unwrap_or("");
    let Some(info) = dek.strip_prefix("DEK-Info:") else {
        return Err(CryptError::Malformed("DEK-Info must follow Proc-Type"));
    };
    if lines.next() != Some("") {
        // A third header, or no blank line between the headers and the body.
        return Err(CryptError::Unsupported(Unsupported::LegacyHeader));
    }
    let Some((name, iv_text)) = info.trim().split_once(',') else {
        return Err(CryptError::Malformed("DEK-Info needs a cipher and an IV"));
    };
    let key_len = cipher_key_len(name.trim())?;
    let iv = hex_iv(iv_text.trim())?;
    let body: Vec<&str> = lines.collect();
    let ciphertext = Wiped(body_octets(&body)?);
    // A length that is not a whole number of blocks is refused by the CBC step.
    if ciphertext.0.len() < 16 {
        return Err(CryptError::Malformed(
            "ciphertext is not a whole number of AES blocks",
        ));
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&iv[..8]);
    let derived = bytes_to_key(password, &salt, key_len);
    let plain = cbc_decrypt(derived.expose(), &iv, &ciphertext.0)?;
    let (n, padding_ok) = unpad(&plain.0);
    let shape_ok = looks_like(&plain.0[..n], Shape::of_label(block.label));
    if padding_ok & shape_ok {
        Ok(LegacyKey {
            label: block.label.to_owned(),
            data: Secret::new(plain.0[..n].to_vec()),
        })
    } else {
        Err(CryptError::WrongPassword)
    }
}

/// Decrypt the first legacy encrypted block of `text`.
pub(crate) fn decrypt_first(text: &str, password: &Password) -> Result<LegacyKey, CryptError> {
    for b in scan(text)? {
        if is_legacy(&b) {
            return decrypt_block(&b, password);
        }
    }
    Err(CryptError::NotEncrypted)
}

/// Load the key a decrypted legacy block holds, by its label (as pemkit's PEM reader does).
pub(crate) fn load(legacy: &LegacyKey, opts: Options) -> Result<PrivateKey, CryptError> {
    let data = legacy.data.expose();
    Ok(match legacy.label.as_str() {
        "RSA PRIVATE KEY" => PrivateKey::Rsa(key::parse_rsa_pkcs1(data, opts.encoding)?),
        "EC PRIVATE KEY" => PrivateKey::Ec(key::parse_ec_sec1(data, opts.encoding, None)?),
        "PRIVATE KEY" => key::parse_pkcs8(data, opts.encoding)?,
        _ => return Err(CryptError::Unsupported(Unsupported::Label)),
    })
}

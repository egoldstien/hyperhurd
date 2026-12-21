//! PBES2 decryption of a PKCS #8 `EncryptedPrivateKeyInfo` (RFC 8018 section 6.2.2, RFC 5958 section 3).
//!
//! ```text
//! EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING }
//! PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier, encryptionScheme AlgorithmIdentifier }
//! PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER (1..MAX), keyLength INTEGER (1..MAX)
//!                              OPTIONAL, prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }
//! ```
//!
//! Sources (RFC 8018, `docs/sources.md`): section 6.2.2 (decryption steps), Appendix A.2 (`PBKDF2-params`: the salt
//! is an OCTET STRING or an `otherSource` reserved for the future, the maximum iteration count "depends on the
//! implementation", `keyLength` is "for convenience only", `prf` defaults to `hmacWithSHA1` whose parameters are
//! NULL), A.4 (`PBES2-params`, the KDF "shall consist of id-PBKDF2"), B.2.5 (AES-CBC-Pad: key 16, 24 or 32 octets,
//! IV 16 octets, `OCTET STRING (SIZE(16))` parameters), Appendix C (the OIDs) and the errata (only the ASN.1
//! module's `|` and `,` and the A.5 wording, none about what is read here).
//!
//! Choices that are policy, not the RFC: a `prf` with absent parameters is accepted as well as NULL (some
//! encoders omit them); a `keyLength` that differs from the cipher's key length is refused; `encryptedData` must be
//! a primitive OCTET STRING (a BER constructed one is refused as malformed); the iteration count is capped.

use crate::error::{CryptError, Unsupported};
use crate::oids;
use crate::pad::{LIMITS, Shape, looks_like, unpad};
use crate::pbkdf2::{Prf, pbkdf2};
use crate::secret::{Password, Wiped};
use crate::{Options, cbc_decrypt};
use berkit::Mode;
use berkit::integer;
use berkit::oid::ObjectIdentifier;
use berkit::tag::{Class, Tag};
use berkit::tlv::Tlv;
use pemkit::Encoding;
use pemkit::zeroize::Secret;

const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
const INTEGER: Tag = Tag::new(Class::Universal, false, 2);
const OCTET_STRING: Tag = Tag::new(Class::Universal, false, 4);
const NULL: Tag = Tag::new(Class::Universal, false, 5);
const OID: Tag = Tag::new(Class::Universal, false, 6);

/// The AES-CBC schemes: the key length in octets is the one thing that differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AesCbc {
    pub(crate) key_len: usize,
}

/// What an `EncryptedPrivateKeyInfo` asks for, parsed and bounded, before any key derivation.
#[derive(Debug)]
pub(crate) struct Params<'a> {
    pub(crate) salt: &'a [u8],
    pub(crate) iterations: u64,
    pub(crate) prf: Prf,
    pub(crate) cipher: AesCbc,
    pub(crate) iv: [u8; 16],
    pub(crate) ciphertext: &'a [u8],
}

fn mode_of(enc: Encoding) -> Mode {
    match enc {
        Encoding::Der => Mode::Der,
        Encoding::Ber => Mode::Ber,
    }
}

fn children<'a>(t: &Tlv<'a>, what: &'static str) -> Result<Vec<Tlv<'a>>, CryptError> {
    if t.tag() != SEQUENCE {
        return Err(CryptError::Malformed(what));
    }
    let mut out = Vec::new();
    for c in t.children() {
        out.push(c?);
    }
    Ok(out)
}

fn oid_of<'a>(t: &Tlv<'a>, mode: Mode, what: &'static str) -> Result<&'a [u8], CryptError> {
    if t.tag() != OID {
        return Err(CryptError::Malformed(what));
    }
    Ok(ObjectIdentifier::decode(t.content(), mode)?.contents())
}

/// An `AlgorithmIdentifier`: the OID contents and the parameters element, if any.
fn algorithm<'a>(
    t: &Tlv<'a>,
    mode: Mode,
    what: &'static str,
) -> Result<(&'a [u8], Option<Tlv<'a>>), CryptError> {
    let kids = children(t, what)?;
    match kids.as_slice() {
        [oid] => Ok((oid_of(oid, mode, what)?, None)),
        [oid, params] => Ok((oid_of(oid, mode, what)?, Some(*params))),
        _ => Err(CryptError::Malformed(what)),
    }
}

fn prf_of(oid: &[u8]) -> Result<Prf, CryptError> {
    Ok(match oid {
        o if o == oids::HMAC_SHA1 => Prf::HmacSha1,
        o if o == oids::HMAC_SHA224 => Prf::HmacSha224,
        o if o == oids::HMAC_SHA256 => Prf::HmacSha256,
        o if o == oids::HMAC_SHA384 => Prf::HmacSha384,
        o if o == oids::HMAC_SHA512 => Prf::HmacSha512,
        _ => return Err(CryptError::Unsupported(Unsupported::Prf)),
    })
}

/// A cipher OID: AES-CBC, a legacy cipher (refused by name) or something unknown.
pub(crate) fn cipher_of(oid: &[u8]) -> Result<AesCbc, CryptError> {
    if oid == oids::AES128_CBC {
        Ok(AesCbc { key_len: 16 })
    } else if oid == oids::AES192_CBC {
        Ok(AesCbc { key_len: 24 })
    } else if oid == oids::AES256_CBC {
        Ok(AesCbc { key_len: 32 })
    } else if [
        oids::DES_EDE3_CBC,
        oids::RC2_CBC,
        oids::RC5_CBC_PAD,
        oids::DES_CBC,
    ]
    .contains(&oid)
    {
        Err(CryptError::Unsupported(Unsupported::LegacyCipher))
    } else {
        Err(CryptError::Unsupported(Unsupported::Cipher))
    }
}

fn is_pbes1(oid: &[u8]) -> bool {
    oid.len() == oids::PKCS5_PREFIX.len() + 1
        && oid.starts_with(oids::PKCS5_PREFIX)
        && oids::PBES1_ARCS.contains(&oid[oid.len() - 1])
}

/// Parse and bound an `EncryptedPrivateKeyInfo`. Nothing is derived or decrypted.
pub(crate) fn parse(
    data: &[u8],
    enc: Encoding,
    max_iterations: u32,
) -> Result<Params<'_>, CryptError> {
    let mode = mode_of(enc);
    let top = Tlv::parse_exact(data, mode, &LIMITS)?;
    let kids = children(&top, "EncryptedPrivateKeyInfo is not a SEQUENCE")?;
    let [alg, body] = kids.as_slice() else {
        return Err(CryptError::Malformed(
            "EncryptedPrivateKeyInfo needs an algorithm and the data",
        ));
    };
    if body.tag() != OCTET_STRING {
        return Err(CryptError::Malformed(
            "encryptedData is not a primitive OCTET STRING",
        ));
    }
    let (scheme, params) = algorithm(alg, mode, "encryptionAlgorithm")?;
    if scheme != oids::ID_PBES2 {
        return Err(CryptError::Unsupported(if is_pbes1(scheme) {
            Unsupported::Pbes1
        } else {
            Unsupported::Scheme
        }));
    }
    let params = params.ok_or(CryptError::Malformed("PBES2 without parameters"))?;
    let pbes2 = children(&params, "PBES2-params")?;
    let [kdf, scheme] = pbes2.as_slice() else {
        return Err(CryptError::Malformed("PBES2-params needs two algorithms"));
    };

    // keyDerivationFunc
    let (kdf_oid, kdf_params) = algorithm(kdf, mode, "keyDerivationFunc")?;
    if kdf_oid != oids::ID_PBKDF2 {
        return Err(CryptError::Unsupported(Unsupported::Kdf));
    }
    let kdf_params = kdf_params.ok_or(CryptError::Malformed("PBKDF2 without parameters"))?;
    let kp = children(&kdf_params, "PBKDF2-params")?;
    let mut it = kp.iter();
    let salt = it
        .next()
        .ok_or(CryptError::Malformed("PBKDF2-params is empty"))?;
    if salt.tag() == SEQUENCE {
        return Err(CryptError::Unsupported(Unsupported::SaltSource));
    }
    if salt.tag() != OCTET_STRING {
        return Err(CryptError::Malformed("PBKDF2 salt"));
    }
    let count = it
        .next()
        .ok_or(CryptError::Malformed("PBKDF2 iterationCount missing"))?;
    let iterations = iteration_count(count, mode, max_iterations)?;
    let mut rest = it.peekable();
    let mut key_length = None;
    if rest.peek().is_some_and(|t| t.tag() == INTEGER) {
        let t = rest
            .next()
            .ok_or(CryptError::Malformed("PBKDF2 keyLength"))?;
        let v = integer::decode(t.content(), mode)?;
        key_length = Some(v.to_u64().filter(|&n| n >= 1).ok_or(CryptError::Malformed(
            "PBKDF2 keyLength is not a positive integer",
        ))?);
    }
    let prf = match rest.next() {
        None => Prf::HmacSha1,
        Some(t) => {
            let (oid, p) = algorithm(t, mode, "PBKDF2 prf")?;
            if let Some(p) = p {
                if p.tag() != NULL || !p.content().is_empty() {
                    return Err(CryptError::Malformed("PRF parameters are not NULL"));
                }
            }
            prf_of(oid)?
        }
    };
    if rest.next().is_some() {
        return Err(CryptError::Malformed("PBKDF2-params has trailing elements"));
    }

    // encryptionScheme
    let (enc_oid, enc_params) = algorithm(scheme, mode, "encryptionScheme")?;
    let cipher = cipher_of(enc_oid)?;
    if let Some(n) = key_length {
        if n != cipher.key_len as u64 {
            return Err(CryptError::Malformed(
                "PBKDF2 keyLength differs from the cipher key length",
            ));
        }
    }
    let iv = enc_params.ok_or(CryptError::Malformed("AES-CBC without an IV"))?;
    if iv.tag() != OCTET_STRING {
        return Err(CryptError::Malformed(
            "AES-CBC parameters are not an OCTET STRING",
        ));
    }
    let iv: [u8; 16] = iv
        .content()
        .try_into()
        .map_err(|_| CryptError::Malformed("AES-CBC IV is not 16 octets"))?;

    Ok(Params {
        salt: salt.content(),
        iterations,
        prf,
        cipher,
        iv,
        ciphertext: body.content(),
    })
}

/// The iteration count, refused unless in `1..=max`. A count too large for `u64` is saturated in the error.
fn iteration_count(t: &Tlv<'_>, mode: Mode, max: u32) -> Result<u64, CryptError> {
    if t.tag() != INTEGER {
        return Err(CryptError::Malformed(
            "PBKDF2 iterationCount is not an INTEGER",
        ));
    }
    let v = integer::decode(t.content(), mode)?;
    if v.is_negative() || v.is_zero() {
        return Err(CryptError::Malformed(
            "PBKDF2 iterationCount is not positive",
        ));
    }
    let n = v.to_u64().unwrap_or(u64::MAX);
    if n > u64::from(max) {
        return Err(CryptError::IterationLimit {
            requested: n,
            limit: max,
        });
    }
    Ok(n)
}

/// Decrypt the `EncryptedPrivateKeyInfo` in `data` (RFC 8018 section 6.2.2) and return the octets of the
/// `PrivateKeyInfo` it held.
pub(crate) fn decrypt(
    data: &[u8],
    password: &Password,
    opts: Options,
) -> Result<Secret, CryptError> {
    let p = parse(data, opts.encoding, opts.max_iterations)?;
    // A length that is not a whole number of blocks is refused by the CBC step.
    if p.ciphertext.len() < 16 {
        return Err(CryptError::Malformed(
            "ciphertext is not a whole number of AES blocks",
        ));
    }
    // The bound was checked in `parse`, so the narrowing cannot lose bits.
    let iterations =
        u32::try_from(p.iterations).map_err(|_| CryptError::Malformed("iteration count"))?;
    let key = pbkdf2(p.prf, password, p.salt, iterations, p.cipher.key_len)?;
    let plain = cbc_decrypt(key.expose(), &p.iv, p.ciphertext)?;
    finish(&plain)
}

/// Remove the padding and check the plaintext shape, in one answer for both failures.
pub(crate) fn finish(plain: &Wiped) -> Result<Secret, CryptError> {
    let (n, padding_ok) = unpad(&plain.0);
    // Both checks always run, so the time does not say which one failed.
    let shape_ok = looks_like(&plain.0[..n], Shape::Pkcs8);
    if padding_ok & shape_ok {
        Ok(Secret::new(plain.0[..n].to_vec()))
    } else {
        Err(CryptError::WrongPassword)
    }
}

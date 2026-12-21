//! Writers for the containers [`crate::key`] reads: PKCS #8, PKCS #1 and SEC1 DER, and the same in PEM.
//!
//! Output is DER (RFC 5958 §2¶1, RFC 5915 §4¶1: generators SHOULD use DER). Every writer validates its input
//! first and returns a typed error, never a malformed encoding. Intermediate buffers are wiped; the returned
//! [`Secret`] wipes itself. PEM text is a `String` and is **not** wiped: it is the caller's copy.
//!
//! Choice recorded in `docs/notes/encodings.md`: a PKCS #8 `ECPrivateKey` omits its own `parameters` (the
//! `AlgorithmIdentifier` carries the curve, RFC 5915 §1¶4 a) and so does OpenSSL, which the oracle test compares
//! byte for byte), while a bare SEC1 key includes them (RFC 5915 §3¶5: implementations "MUST always include the
//! parameters field").

use crate::der::{self, Buf};
use crate::error::KeyError;
use crate::key::{CurvePrivate, EcPrivate, OtherPrivate, PrivateKey, RsaPrivate};
use crate::label::Label;
use crate::oids;
use crate::pem;
use crate::pq::{PqPrivate, PqSecret};
use crate::zeroize::Secret;
use alloc::string::String;
use berkit::Mode;
use berkit::oid::ObjectIdentifier;

fn nonzero(v: &[u8]) -> bool {
    v.iter().any(|&b| b != 0)
}

fn check_oid(contents: &[u8], what: &'static str) -> Result<(), KeyError> {
    ObjectIdentifier::decode(contents, Mode::Der)
        .map(|_| ())
        .map_err(|_| KeyError::Invalid(what))
}

fn finish(b: &Buf) -> Secret {
    Secret::new(b.0.clone())
}

/// A PKCS #1 `RSAPrivateKey` (RFC 8017 A.1.2), version 0.
///
/// # Errors
///
/// [`KeyError::Invalid`] if a number is zero (every field must be positive).
pub fn rsa_pkcs1(key: &RsaPrivate) -> Result<Secret, KeyError> {
    let fields = [
        &key.n, &key.e, &key.d, &key.p, &key.q, &key.dp, &key.dq, &key.qinv,
    ];
    if fields.iter().any(|f| !nonzero(f)) {
        return Err(KeyError::Invalid("RSA key field is zero"));
    }
    let mut body = Buf::default();
    body.0.extend_from_slice(&der::unsigned_integer(&[0]).0);
    for f in fields {
        body.0.extend_from_slice(&der::unsigned_integer(f).0);
    }
    Ok(finish(&der::wrap(&der::SEQUENCE, &body.0)))
}

fn ec_private_key(key: &EcPrivate, with_parameters: bool) -> Result<Buf, KeyError> {
    check_oid(&key.curve_oid, "EC curve is not an OBJECT IDENTIFIER")?;
    if key.scalar.is_empty() {
        return Err(KeyError::Invalid("EC private key is empty"));
    }
    if let Some(p) = &key.public {
        if !matches!(p.first(), Some(0x02..=0x04)) {
            return Err(KeyError::Invalid("EC public key is not an ECPoint"));
        }
    }
    let mut body = Buf::default();
    body.0.extend_from_slice(&der::unsigned_integer(&[1]).0);
    body.0
        .extend_from_slice(&der::wrap(&der::OCTET_STRING, &key.scalar).0);
    if with_parameters {
        let oid = der::wrap(&der::OID, &key.curve_oid);
        body.0
            .extend_from_slice(&der::wrap(&der::ctx_constructed(0), &oid.0).0);
    }
    if let Some(p) = &key.public {
        let mut bits = alloc::vec![0u8];
        bits.extend_from_slice(p);
        let bs = der::wrap(&der::BIT_STRING, &bits);
        body.0
            .extend_from_slice(&der::wrap(&der::ctx_constructed(1), &bs.0).0);
    }
    Ok(der::wrap(&der::SEQUENCE, &body.0))
}

/// A bare SEC1 `ECPrivateKey` (RFC 5915 §3) with its `parameters` field.
///
/// # Errors
///
/// [`KeyError::Invalid`] for a curve that is not a valid OID, an empty scalar or a public key whose first octet
/// is not `02`, `03` or `04`.
pub fn ec_sec1(key: &EcPrivate) -> Result<Secret, KeyError> {
    Ok(finish(&ec_private_key(key, true)?))
}

/// What [`pkcs8`] assembles a package from: version, algorithm OID, parameters element, privateKey contents, publicKey.
type Parts<'a> = (u64, &'a [u8], Option<Buf>, Buf, Option<&'a [u8]>);

/// The pieces of a PKCS #8 package for an RFC 8410 key: no `parameters` (§3¶7), the key wrapped in a
/// `CurvePrivateKey` OCTET STRING (§7¶5), version 1 when a public key is present (RFC 5958 §2¶15).
fn curve_parts(k: &CurvePrivate) -> Result<Parts<'_>, KeyError> {
    if k.private_key.len() != k.kind.private_len() {
        return Err(KeyError::Invalid(
            "CurvePrivateKey has the wrong length for its algorithm",
        ));
    }
    if k.public_key
        .as_ref()
        .is_some_and(|p| p.len() != k.kind.public_len())
    {
        return Err(KeyError::Invalid(
            "publicKey has the wrong length for its algorithm",
        ));
    }
    Ok((
        u64::from(k.public_key.is_some()),
        k.kind.oid(),
        None,
        der::wrap(&der::OCTET_STRING, &k.private_key),
        k.public_key.as_deref(),
    ))
}

/// The pieces of a PKCS #8 package for a post-quantum key: no `parameters` (RFC 9881 §2¶8, RFC 9935 §3¶6, RFC 9909
/// §3¶11), the `CHOICE` of RFC 9881 §6¶5 (seed `[0]` implicit, `expandedKey` OCTET STRING, `both` SEQUENCE) or the raw
/// SLH-DSA octets, and version 1 when a public key is present.
fn pq_parts(k: &PqPrivate) -> Result<Parts<'_>, KeyError> {
    k.validate()?;
    let octets = |v: &[u8]| der::wrap(&der::OCTET_STRING, v);
    let inner = match &k.secret {
        PqSecret::Seed(s) => der::wrap(&der::ctx_primitive(0), s),
        PqSecret::Expanded(e) => octets(e),
        PqSecret::Both { seed, expanded } => {
            let mut body = octets(seed);
            body.0.extend_from_slice(&octets(expanded).0);
            der::wrap(&der::SEQUENCE, &body.0)
        }
        PqSecret::Raw(r) => Buf(r.clone()),
    };
    Ok((
        u64::from(k.public_key.is_some()),
        k.kind.oid(),
        None,
        inner,
        k.public_key.as_deref(),
    ))
}

/// A PKCS #8 `PrivateKeyInfo` (RFC 5958 §2), version 0, or version 1 when an [`OtherPrivate`] has a public key.
///
/// RSA gets `rsaEncryption` with NULL parameters (RFC 8017 A.1¶2); EC gets `id-ecPublicKey` with the curve as
/// parameters; a [`CurvePrivate`] gets its RFC 8410 OID with no parameters and the key wrapped twice (§7¶5), and
/// version 1 when it carries a public key.
///
/// # Errors
///
/// As [`rsa_pkcs1`] and [`ec_sec1`]; [`KeyError::Invalid`] for an `OtherPrivate` whose OID or `parameters`
/// element is not valid, and for a [`CurvePrivate`] whose key or public key has the wrong length.
pub fn pkcs8(key: &PrivateKey) -> Result<Secret, KeyError> {
    let (version, alg_oid, params, inner, public): Parts<'_> = match key {
        PrivateKey::Rsa(k) => {
            let inner = Buf(rsa_pkcs1(k)?.expose().to_vec());
            (
                0,
                oids::RSA_ENCRYPTION,
                Some(der::wrap(&der::NULL, &[])),
                inner,
                None,
            )
        }
        PrivateKey::Ec(k) => (
            0,
            oids::EC_PUBLIC_KEY,
            Some(der::wrap(&der::OID, &k.curve_oid)),
            ec_private_key(k, false)?,
            None,
        ),
        PrivateKey::Curve(k) => curve_parts(k)?,
        PrivateKey::Pq(k) => pq_parts(k)?,
        PrivateKey::Other(OtherPrivate {
            algorithm_oid,
            parameters,
            private_key,
            public_key,
        }) => {
            check_oid(algorithm_oid, "algorithm is not an OBJECT IDENTIFIER")?;
            let params = match parameters {
                Some(p) => {
                    berkit::tlv::Tlv::parse_exact(p, Mode::Der, &der::LIMITS)?;
                    Some(Buf(p.clone()))
                }
                None => None,
            };
            (
                u64::from(public_key.is_some()),
                algorithm_oid.as_slice(),
                params,
                Buf(private_key.clone()),
                public_key.as_deref(),
            )
        }
    };
    let mut alg = Buf::default();
    alg.0.extend_from_slice(&der::wrap(&der::OID, alg_oid).0);
    if let Some(p) = &params {
        alg.0.extend_from_slice(&p.0);
    }
    let mut body = Buf::default();
    body.0
        .extend_from_slice(&der::unsigned_integer(&[u8::try_from(version).unwrap_or(0)]).0);
    body.0
        .extend_from_slice(&der::wrap(&der::SEQUENCE, &alg.0).0);
    body.0
        .extend_from_slice(&der::wrap(&der::OCTET_STRING, &inner.0).0);
    if let Some(p) = public {
        let mut bits = alloc::vec![0u8];
        bits.extend_from_slice(p);
        body.0
            .extend_from_slice(&der::wrap(&der::ctx_primitive(1), &bits).0);
    }
    Ok(finish(&der::wrap(&der::SEQUENCE, &body.0)))
}

/// PEM text of [`pkcs8`], label `PRIVATE KEY` (RFC 7468 §10).
///
/// # Errors
///
/// As [`pkcs8`].
pub fn pkcs8_pem(key: &PrivateKey) -> Result<String, KeyError> {
    Ok(pem::encode_labeled(
        Label::PrivateKey,
        pkcs8(key)?.expose(),
    )?)
}

/// PEM text of [`rsa_pkcs1`], label `RSA PRIVATE KEY` (convention, see [`Label::RsaPrivateKey`]).
///
/// # Errors
///
/// As [`rsa_pkcs1`].
pub fn rsa_pkcs1_pem(key: &RsaPrivate) -> Result<String, KeyError> {
    Ok(pem::encode_labeled(
        Label::RsaPrivateKey,
        rsa_pkcs1(key)?.expose(),
    )?)
}

/// PEM text of [`ec_sec1`], label `EC PRIVATE KEY` (RFC 5915 §4¶4).
///
/// # Errors
///
/// As [`ec_sec1`].
pub fn ec_sec1_pem(key: &EcPrivate) -> Result<String, KeyError> {
    Ok(pem::encode_labeled(
        Label::EcPrivateKey,
        ec_sec1(key)?.expose(),
    )?)
}

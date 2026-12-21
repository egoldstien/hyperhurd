//! Private key containers into neutral typed structs: PKCS #8 `PrivateKeyInfo` (RFC 5958 §2, which obsoletes
//! RFC 5208), PKCS #1 `RSAPrivateKey` (RFC 8017 A.1.2) and `ECPrivateKey` (RFC 5915 §3).
//!
//! The structs hold big-endian octets and know no arithmetic: whether `p * q = n` or a scalar is in range is for
//! the crate that turns the key into a cryptographic object. Secret fields are wiped when the struct is dropped
//! and `Debug` shows no key material (best effort, see [`crate::zeroize`]).
//!
//! **Encodings.** RFC 5958 §2¶1 says generators SHOULD use DER and receivers MUST support BER; RFC 5915 §4¶1 says
//! receivers SHOULD be prepared to handle BER. The default here is strict DER ([`Encoding::Der`]); [`Encoding::Ber`]
//! runs berkit in its BER mode and so accepts indefinite and non-minimal lengths and a constructed `privateKey`
//! OCTET STRING. Even in BER a non-minimal INTEGER is refused (berkit's policy) and a constructed BIT STRING
//! `publicKey` is [`KeyError::Unsupported`]. Decision record: `docs/notes/encodings.md`.
//!
//! **Edwards and Montgomery keys** (RFC 8410: Ed25519, Ed448, X25519, X448) load as [`CurvePrivate`]: the
//! `privateKey` OCTET STRING of the PKCS #8 package wraps a `CurvePrivateKey` OCTET STRING (RFC 8410 §7¶5, ¶6), the
//! `parameters` of the algorithm identifier must be absent (§3¶7), and the key and the optional `publicKey` have
//! the fixed lengths of [`oids::CurveKind`]. Attributes are skipped, as for every PKCS #8 key.
//!
//! **Encrypted keys** are refused with [`KeyError::Encrypted`]; decryption (RFC 8018 PBES2) is an open row.

use crate::der::{self, Mode};
use crate::error::{KeyError, PemError};
use crate::label::Label;
use crate::oids;
use crate::pem;
use crate::pq::{PqKind, PqPrivate, PqSecret};
use crate::zeroize::zeroize_vec;
use alloc::vec::Vec;
use core::fmt;

/// Which encoding rules the container is read with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Encoding {
    /// Distinguished encoding rules (the default): one encoding per value.
    #[default]
    Der,
    /// Basic encoding rules, as RFC 5958 §2¶1 requires of a receiver; see the module documentation for the limits.
    Ber,
}

impl Encoding {
    pub(crate) const fn mode(self) -> Mode {
        match self {
            Self::Der => Mode::Der,
            Self::Ber => Mode::Ber,
        }
    }
}

/// How PEM text is read into keys.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// The encoding rules of each block's contents.
    pub encoding: Encoding,
    /// What to do with text outside the PEM boundaries.
    pub pem: pem::Mode,
}

/// An RSA private key, all numbers as big-endian magnitudes without leading zero octets.
#[derive(Clone)]
pub struct RsaPrivate {
    /// Modulus `n` (public).
    pub n: Vec<u8>,
    /// Public exponent `e` (public).
    pub e: Vec<u8>,
    /// Private exponent `d` (secret).
    pub d: Vec<u8>,
    /// Prime `p` (secret).
    pub p: Vec<u8>,
    /// Prime `q` (secret).
    pub q: Vec<u8>,
    /// `d mod (p - 1)` (secret).
    pub dp: Vec<u8>,
    /// `d mod (q - 1)` (secret).
    pub dq: Vec<u8>,
    /// `q^-1 mod p` (secret).
    pub qinv: Vec<u8>,
}

impl RsaPrivate {
    /// Length of the modulus in bits (zero for an empty modulus).
    #[must_use]
    pub fn modulus_bits(&self) -> usize {
        let lead = self.n.iter().take_while(|&&b| b == 0).count();
        match self.n.get(lead) {
            Some(&top) => (self.n.len() - lead) * 8 - top.leading_zeros() as usize,
            None => 0,
        }
    }
}

impl Drop for RsaPrivate {
    fn drop(&mut self) {
        for v in [
            &mut self.n,
            &mut self.e,
            &mut self.d,
            &mut self.p,
            &mut self.q,
            &mut self.dp,
            &mut self.dq,
            &mut self.qinv,
        ] {
            zeroize_vec(v);
        }
    }
}

impl fmt::Debug for RsaPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPrivate {{ modulus_bits: {}, .. }}",
            self.modulus_bits()
        )
    }
}

/// An elliptic curve private key.
#[derive(Clone)]
pub struct EcPrivate {
    /// The `namedCurve` OBJECT IDENTIFIER as DER contents octets (see [`oids::NamedCurve::from_oid`]).
    pub curve_oid: Vec<u8>,
    /// The private octet string exactly as encoded: RFC 5915 §3¶4 makes it `ceiling(log2(n)/8)` octets, leading
    /// zeros kept (secret). Its length is **not** checked against the curve here.
    pub scalar: Vec<u8>,
    /// The `publicKey` `ECPoint` octets if present (first octet `02`, `03` or `04`, RFC 5480 §2.2¶5).
    pub public: Option<Vec<u8>>,
}

impl Drop for EcPrivate {
    fn drop(&mut self) {
        zeroize_vec(&mut self.scalar);
    }
}

impl fmt::Debug for EcPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EcPrivate {{ curve: {:?}, .. }}",
            oids::dotted(&self.curve_oid)
        )
    }
}

/// A PKCS #8 key of an algorithm this crate has no structure for (Ed25519 and so on): the pieces, untouched.
#[derive(Clone)]
pub struct OtherPrivate {
    /// The `privateKeyAlgorithm` OID as DER contents octets.
    pub algorithm_oid: Vec<u8>,
    /// The `parameters` element, whole (tag, length and value), if present.
    pub parameters: Option<Vec<u8>>,
    /// The contents of the `privateKey` OCTET STRING (secret).
    pub private_key: Vec<u8>,
    /// The contents of the `[1] publicKey` BIT STRING of a version 1 package (`OneAsymmetricKey`), if present.
    pub public_key: Option<Vec<u8>>,
}

impl Drop for OtherPrivate {
    fn drop(&mut self) {
        zeroize_vec(&mut self.private_key);
    }
}

impl fmt::Debug for OtherPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OtherPrivate {{ algorithm: {:?}, .. }}",
            oids::dotted(&self.algorithm_oid)
        )
    }
}

/// An Edwards or Montgomery curve private key (RFC 8410): the algorithm, the key octets and the optional public key.
#[derive(Clone)]
pub struct CurvePrivate {
    /// Which of the four algorithms.
    pub kind: oids::CurveKind,
    /// The `CurvePrivateKey` octets (secret): [`oids::CurveKind::private_len`] of them.
    pub private_key: Vec<u8>,
    /// The octets of the `[1] publicKey` BIT STRING of a version 1 package (`OneAsymmetricKey`), if present:
    /// [`oids::CurveKind::public_len`] of them. Whether it belongs to the private key is the caller's check (the
    /// public key is computed differently for `EdDSA` and for the Montgomery functions, RFC 8410 §4¶5).
    pub public_key: Option<Vec<u8>>,
}

impl Drop for CurvePrivate {
    fn drop(&mut self) {
        zeroize_vec(&mut self.private_key);
    }
}

impl fmt::Debug for CurvePrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CurvePrivate {{ kind: {:?}, has_public_key: {}, .. }}",
            self.kind,
            self.public_key.is_some()
        )
    }
}

/// A loaded private key. `Debug` shows the kind and public facts only.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum PrivateKey {
    /// `rsaEncryption`.
    Rsa(RsaPrivate),
    /// `id-ecPublicKey`.
    Ec(EcPrivate),
    /// `id-Ed25519`, `id-Ed448`, `id-X25519` or `id-X448` (RFC 8410).
    Curve(CurvePrivate),
    /// `id-ml-dsa-*`, `id-alg-ml-kem-*` and the SLH-DSA identifiers (RFC 9881, RFC 9935, RFC 9909): see [`crate::pq`].
    /// These loaded as [`PrivateKey::Other`] before the module existed.
    Pq(PqPrivate),
    /// Any other PKCS #8 algorithm.
    Other(OtherPrivate),
}

// ---- PEM -----------------------------------------------------------------------------------------------------

pub(crate) fn read_blocks(text: &str, opts: Options) -> Result<Vec<pem::Block>, KeyError> {
    match pem::parse_all_with(text, opts.pem) {
        Ok(b) => Ok(b),
        Err(PemError::EncapsulatedHeader) if text.contains("ENCRYPTED") => Err(KeyError::Encrypted),
        Err(e) => Err(e.into()),
    }
}

fn parse_block(b: &pem::Block, enc: Encoding) -> Result<Option<PrivateKey>, KeyError> {
    Ok(match b.kind() {
        Label::EncryptedPrivateKey => return Err(KeyError::Encrypted),
        Label::PrivateKey => Some(parse_pkcs8(&b.data, enc)?),
        Label::RsaPrivateKey => Some(PrivateKey::Rsa(parse_rsa_pkcs1(&b.data, enc)?)),
        Label::EcPrivateKey => Some(PrivateKey::Ec(parse_ec_sec1(&b.data, enc, None)?)),
        _ => None,
    })
}

/// The first private key of a PEM text; other blocks (a certificate, `EC PARAMETERS`) are skipped, so a combined
/// file works. Labels: `PRIVATE KEY` (PKCS #8), `RSA PRIVATE KEY` (PKCS #1, convention) and `EC PRIVATE KEY`
/// (SEC1, RFC 5915 §4¶4).
///
/// # Errors
///
/// [`KeyError::Encrypted`] for `ENCRYPTED PRIVATE KEY` or a legacy `Proc-Type: 4,ENCRYPTED` block (met before a
/// key), [`KeyError::NoKey`] if no private key block exists, and whatever the loaders return.
pub fn parse_pem(text: &str, opts: Options) -> Result<PrivateKey, KeyError> {
    for b in &read_blocks(text, opts)? {
        if let Some(k) = parse_block(b, opts.encoding)? {
            return Ok(k);
        }
    }
    Err(KeyError::NoKey)
}

/// Every private key of a PEM text, in order; other blocks are skipped.
///
/// # Errors
///
/// As [`parse_pem`]; an encrypted block anywhere is an error, never skipped.
pub fn parse_pem_all(text: &str, opts: Options) -> Result<Vec<PrivateKey>, KeyError> {
    let mut keys = Vec::new();
    for b in &read_blocks(text, opts)? {
        if let Some(k) = parse_block(b, opts.encoding)? {
            keys.push(k);
        }
    }
    if keys.is_empty() {
        return Err(KeyError::NoKey);
    }
    Ok(keys)
}

// ---- PKCS #8 -------------------------------------------------------------------------------------------------

/// Read a `PrivateKeyInfo` / `OneAsymmetricKey` (RFC 5958 §2). Versions 0 (`v1`) and 1 (`v2`) are accepted;
/// `attributes [0]` are skipped unread, `publicKey [1]` only in version 1 and only the shape is checked.
///
/// # Errors
///
/// [`KeyError::Encrypted`] if the structure is an `EncryptedPrivateKeyInfo`, [`KeyError::Unsupported`] for a
/// version above 1, explicit or implicit EC parameters and multi-prime RSA, [`KeyError::Invalid`] and
/// [`KeyError::Der`] for malformed input.
#[allow(clippy::too_many_lines)]
pub fn parse_pkcs8(data: &[u8], enc: Encoding) -> Result<PrivateKey, KeyError> {
    let mode = enc.mode();
    let top = der::parse_exact(data, mode)?;
    let kids = der::sequence(&top, "PrivateKeyInfo is not a SEQUENCE")?;
    // EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING }
    if let [alg, body] = kids.as_slice() {
        if alg.tag() == der::SEQUENCE && der::is_universal_octet_string(body) {
            return Err(KeyError::Encrypted);
        }
    }
    let [version, alg, key, rest @ ..] = kids.as_slice() else {
        return Err(KeyError::Invalid(
            "PrivateKeyInfo needs version, algorithm and key",
        ));
    };
    let version = der::small_unsigned(version, "PrivateKeyInfo version")?;
    if version > 1 {
        return Err(KeyError::Unsupported("PrivateKeyInfo version above 1"));
    }
    let mut public_key: Option<&[u8]> = None;
    let mut seen_attr = false;
    for t in rest {
        if t.tag() == der::ctx_constructed(0) && !seen_attr && public_key.is_none() {
            seen_attr = true;
        } else if t.tag() == der::ctx_constructed(1) && public_key.is_none() {
            return Err(KeyError::Unsupported("constructed BIT STRING"));
        } else if t.tag() == der::ctx_primitive(1) && public_key.is_none() {
            if version == 0 {
                return Err(KeyError::Invalid("PrivateKeyInfo v1 carries a publicKey"));
            }
            public_key = Some(der::bit_string_octets(
                t.content(),
                "PrivateKeyInfo publicKey",
            )?);
        } else {
            return Err(KeyError::Invalid(
                "unexpected field after the PrivateKeyInfo key",
            ));
        }
    }
    let alg_kids = der::sequence(alg, "privateKeyAlgorithm is not a SEQUENCE")?;
    let (alg_oid, params) = match alg_kids.as_slice() {
        [o] => (der::oid(o, "algorithm is not an OBJECT IDENTIFIER")?, None),
        [o, p] => (
            der::oid(o, "algorithm is not an OBJECT IDENTIFIER")?,
            Some(p),
        ),
        _ => {
            return Err(KeyError::Invalid(
                "AlgorithmIdentifier needs one or two fields",
            ));
        }
    };
    let inner = der::octet_string(key, mode, "privateKey is not an OCTET STRING")?;
    if alg_oid == oids::RSA_ENCRYPTION {
        match params {
            Some(p) if p.tag() == der::NULL && p.content().is_empty() => {}
            _ => return Err(KeyError::Invalid("rsaEncryption parameters must be NULL")),
        }
        return Ok(PrivateKey::Rsa(parse_rsa_pkcs1(inner.expose(), enc)?));
    }
    if alg_oid == oids::EC_PUBLIC_KEY {
        let p = params.ok_or(KeyError::Invalid("id-ecPublicKey needs parameters"))?;
        if p.tag() != der::OID {
            return Err(KeyError::Unsupported(
                "EC parameters other than a namedCurve",
            ));
        }
        let curve = der::oid(p, "EC parameters must be a namedCurve")?;
        return Ok(PrivateKey::Ec(parse_ec_sec1(
            inner.expose(),
            enc,
            Some(curve),
        )?));
    }
    if let Some(kind) = oids::CurveKind::from_oid(alg_oid) {
        if params.is_some() {
            return Err(KeyError::Invalid(
                "the parameters of an RFC 8410 algorithm must be absent",
            ));
        }
        return Ok(PrivateKey::Curve(parse_curve_private_key(
            kind,
            inner.expose(),
            public_key,
            mode,
        )?));
    }
    if let Some(kind) = PqKind::from_oid(alg_oid) {
        if params.is_some() {
            return Err(KeyError::Invalid(
                "the parameters of a post-quantum algorithm must be absent",
            ));
        }
        return Ok(PrivateKey::Pq(parse_pq_private_key(
            kind,
            inner.expose(),
            public_key,
            mode,
        )?));
    }
    Ok(PrivateKey::Other(OtherPrivate {
        algorithm_oid: alg_oid.to_vec(),
        parameters: params.map(|p| p.encoding().to_vec()),
        private_key: inner.expose().to_vec(),
        public_key: public_key.map(<[u8]>::to_vec),
    }))
}

/// The private key of a post-quantum algorithm inside the `privateKey` field: the `CHOICE` of RFC 9881 §6¶5 and
/// RFC 9935 §6¶5 (the tag says which variant, never the length: RFC 9881 §6¶13), or for SLH-DSA the raw octets
/// (RFC 9909 §7¶4). Every length is checked.
fn parse_pq_private_key(
    kind: PqKind,
    inner: &[u8],
    public_key: Option<&[u8]>,
    mode: Mode,
) -> Result<PqPrivate, KeyError> {
    let secret = if kind.seed_len().is_none() {
        PqSecret::Raw(inner.to_vec())
    } else {
        parse_pq_choice(inner, mode)?
    };
    let key = PqPrivate {
        kind,
        secret,
        public_key: public_key.map(<[u8]>::to_vec),
    };
    key.validate()?;
    Ok(key)
}

fn parse_pq_choice(inner: &[u8], mode: Mode) -> Result<PqSecret, KeyError> {
    let t = der::parse_exact(inner, mode)?;
    if t.tag() == der::ctx_primitive(0) {
        Ok(PqSecret::Seed(t.content().to_vec()))
    } else if der::is_universal_octet_string(&t) {
        let e = der::octet_string(&t, mode, "expandedKey is not an OCTET STRING")?;
        Ok(PqSecret::Expanded(e.expose().to_vec()))
    } else if t.tag() == der::SEQUENCE {
        let kids = der::sequence(&t, "both is not a SEQUENCE")?;
        let [seed, expanded] = kids.as_slice() else {
            return Err(KeyError::Invalid("both needs a seed and an expandedKey"));
        };
        let seed = der::octet_string(seed, mode, "seed is not an OCTET STRING")?;
        let expanded = der::octet_string(expanded, mode, "expandedKey is not an OCTET STRING")?;
        Ok(PqSecret::Both {
            seed: seed.expose().to_vec(),
            expanded: expanded.expose().to_vec(),
        })
    } else {
        Err(KeyError::Invalid(
            "the post-quantum private key is none of seed, expandedKey and both",
        ))
    }
}

/// The `CurvePrivateKey` (RFC 8410 §7¶5, ¶6) inside the `privateKey` field, and the optional public key octets.
fn parse_curve_private_key(
    kind: oids::CurveKind,
    inner: &[u8],
    public_key: Option<&[u8]>,
    mode: Mode,
) -> Result<CurvePrivate, KeyError> {
    let wrapped = der::parse_exact(inner, mode)?;
    let key = der::octet_string(&wrapped, mode, "CurvePrivateKey is not an OCTET STRING")?;
    if key.len() != kind.private_len() {
        return Err(KeyError::Invalid(
            "CurvePrivateKey has the wrong length for its algorithm",
        ));
    }
    if public_key.is_some_and(|p| p.len() != kind.public_len()) {
        return Err(KeyError::Invalid(
            "publicKey has the wrong length for its algorithm",
        ));
    }
    Ok(CurvePrivate {
        kind,
        private_key: key.expose().to_vec(),
        public_key: public_key.map(<[u8]>::to_vec),
    })
}

// ---- PKCS #1 -------------------------------------------------------------------------------------------------

/// Read an `RSAPrivateKey` (RFC 8017 A.1.2): version 0 only and the eight integers after it, each positive.
///
/// # Errors
///
/// [`KeyError::Unsupported`] for multi-prime keys (version 1), [`KeyError::Invalid`] / [`KeyError::Der`] for
/// malformed input, including a field that is zero or negative.
pub fn parse_rsa_pkcs1(data: &[u8], enc: Encoding) -> Result<RsaPrivate, KeyError> {
    let top = der::parse_exact(data, enc.mode())?;
    let kids = der::sequence(&top, "RSAPrivateKey is not a SEQUENCE")?;
    let [version, fields @ ..] = kids.as_slice() else {
        return Err(KeyError::Invalid("RSAPrivateKey is empty"));
    };
    match der::small_unsigned(version, "RSAPrivateKey version")? {
        0 => {}
        1 => return Err(KeyError::Unsupported("multi-prime RSA")),
        _ => return Err(KeyError::Invalid("RSAPrivateKey version")),
    }
    let mut vals: Vec<Vec<u8>> = Vec::with_capacity(8);
    let mut result = Ok(());
    if fields.len() != 8 {
        result = Err(KeyError::Invalid(
            "RSAPrivateKey needs eight integers after the version",
        ));
    }
    for f in fields {
        if result.is_err() {
            break;
        }
        match der::unsigned(f, "RSAPrivateKey field is not a positive INTEGER") {
            Ok(m) if m == [0] => result = Err(KeyError::Invalid("RSAPrivateKey field is zero")),
            Ok(m) => vals.push(m.to_vec()),
            Err(e) => result = Err(e),
        }
    }
    if let Err(e) = result {
        for v in &mut vals {
            zeroize_vec(v);
        }
        return Err(e);
    }
    let mut it = vals.drain(..);
    let mut next = || it.next().unwrap_or_default();
    Ok(RsaPrivate {
        n: next(),
        e: next(),
        d: next(),
        p: next(),
        q: next(),
        dp: next(),
        dq: next(),
        qinv: next(),
    })
}

// ---- SEC1 ----------------------------------------------------------------------------------------------------

/// Read an `ECPrivateKey` (RFC 5915 §3).
///
/// `curve_hint` is the curve named by an enclosing PKCS #8 `AlgorithmIdentifier`; inside PKCS #8 the `parameters`
/// field is usually absent. If both are present they must name the same OID; if neither is, the key has no curve
/// and is refused. An embedded `publicKey` must be a BIT STRING of whole octets starting `02`, `03` or `04`
/// (RFC 5480 §2.2¶5, which RFC 5915 §3¶6 points at). The scalar length is not checked.
///
/// # Errors
///
/// [`KeyError::Invalid`] / [`KeyError::Der`] for malformed input or a conflicting curve,
/// [`KeyError::Unsupported`] for parameters that are not a `namedCurve`.
pub fn parse_ec_sec1(
    data: &[u8],
    enc: Encoding,
    curve_hint: Option<&[u8]>,
) -> Result<EcPrivate, KeyError> {
    let mode = enc.mode();
    let top = der::parse_exact(data, mode)?;
    let kids = der::sequence(&top, "ECPrivateKey is not a SEQUENCE")?;
    let [version, secret, rest @ ..] = kids.as_slice() else {
        return Err(KeyError::Invalid(
            "ECPrivateKey needs version and privateKey",
        ));
    };
    if der::small_unsigned(version, "ECPrivateKey version")? != 1 {
        return Err(KeyError::Invalid("ECPrivateKey version must be 1"));
    }
    let scalar = der::octet_string(secret, mode, "ECPrivateKey privateKey")?;
    if scalar.is_empty() {
        return Err(KeyError::Invalid("ECPrivateKey privateKey is empty"));
    }
    let mut curve = curve_hint;
    let mut public: Option<&[u8]> = None;
    let mut seen_params = false;
    for t in rest {
        if t.tag() == der::ctx_constructed(0) && !seen_params && public.is_none() {
            seen_params = true;
            let inner = single_child(t)?;
            if inner.tag() != der::OID {
                return Err(KeyError::Unsupported(
                    "EC parameters other than a namedCurve",
                ));
            }
            let named = der::oid(&inner, "ECPrivateKey parameters must be a namedCurve")?;
            if curve.is_some_and(|c| c != named) {
                return Err(KeyError::Invalid(
                    "EC curve differs between the key and its algorithm",
                ));
            }
            curve = Some(named);
        } else if t.tag() == der::ctx_constructed(1) && public.is_none() {
            let inner = single_child(t)?;
            let point = der::whole_octets_bit_string(&inner, "ECPrivateKey publicKey")?;
            if !matches!(point.first(), Some(0x02..=0x04)) {
                return Err(KeyError::Invalid(
                    "ECPrivateKey publicKey is not an ECPoint",
                ));
            }
            public = Some(point);
        } else {
            return Err(KeyError::Invalid("unexpected field in ECPrivateKey"));
        }
    }
    let curve = curve.ok_or(KeyError::Invalid("EC private key without a curve"))?;
    Ok(EcPrivate {
        curve_oid: curve.to_vec(),
        scalar: scalar.expose().to_vec(),
        public: public.map(<[u8]>::to_vec),
    })
}

/// The one child of an EXPLICIT tag.
fn single_child<'a>(t: &berkit::tlv::Tlv<'a>) -> Result<berkit::tlv::Tlv<'a>, KeyError> {
    let mut it = t.children();
    match (it.next(), it.next()) {
        (Some(Ok(c)), None) => Ok(c),
        (Some(Err(e)), _) | (_, Some(Err(e))) => Err(KeyError::Der(e)),
        _ => Err(KeyError::Invalid(
            "an EXPLICIT tag must wrap exactly one element",
        )),
    }
}

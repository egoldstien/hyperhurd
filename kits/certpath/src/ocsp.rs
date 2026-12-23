//! OCSP response checking: RFC 6960 `OCSPResponse` and `BasicOCSPResponse` read, authorised and verified, and turned
//! into the [`OcspRecord`] the revocation code consumes. RFC 6960 2.2, 3.2, 4.2.1, 4.2.2, 4.4.1 as amended by RFC 9654
//! 2.1 (the nonce), with the lightweight profile of RFC 9919 5 for responses without a nonce.
//!
//! [`check_response`] is the whole job: given the response octets, what the caller expects ([`Expected`]: the
//! certificate, its issuer, the time, the nonce policy), the caller's [`SignatureVerifier`] and a
//! [`DigestProvider`], it returns a [`Verified`] answer or a typed [`Error`]. It fails closed: a response that is not
//! `successful`, not `id-pkix-ocsp-basic`, not exactly DER, not signed by the issuer or by a responder the issuer
//! delegated to, not about this certificate, outside its window or with an unrecognised critical extension is an
//! error and yields no record. Nothing is fetched, no clock is read, nothing is hashed or verified here: the digests
//! and the signature are the caller's (`docs/notes/ocsp.md`).

use alloc::vec::Vec;
use core::cell::Cell;

use berkit::Mode;
use berkit::tag::Class;
use berkit::tlv::{Children, Tlv};
use x509kit::crl::CrlReason;
use x509kit::extvals::ExtendedKeyUsage;
use x509kit::{
    AlgorithmIdentifier, BitString, Decoded, HashAlgorithm, Name, ObjectIdentifier, Policy,
    SubjectPublicKeyInfo, days_from_civil, oids,
};

use crate::algorithm_profile::AlgorithmProfile;
use crate::anchor::TrustAnchor;
use crate::critical::{self, Position};
use crate::names;
use crate::reader::CertView;
use crate::revocation::{OcspRecord, OcspStatus, skips_status_check};
use crate::sig::{self, SignatureRequest, SignatureVerifier, Verdict, WorkingKey};
use crate::validity;

/// `id-pkix-ocsp-basic`, `{ id-pkix-ocsp 1 }` (RFC 6960 4.2.1, B.2).
pub const ID_PKIX_OCSP_BASIC: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 1];
/// `id-pkix-ocsp-nonce`, `{ id-pkix-ocsp 2 }` (RFC 6960 4.4.1, RFC 9654 2.1).
pub const ID_PKIX_OCSP_NONCE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 2];
/// `id-pkix-ocsp-extended-revoke`, `{ id-pkix-ocsp 9 }` (RFC 6960 B.2).
pub const ID_PKIX_OCSP_EXTENDED_REVOKE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 9];

/// The shortest and longest nonce (RFC 9654 2.1: at least 1 octet, up to 128).
pub const NONCE_LENGTHS: core::ops::RangeInclusive<usize> = 1..=128;

/// Most certificates read from `BasicOCSPResponse.certs`; a longer list is refused.
const MAX_CERTS: usize = 8;
/// Most `SingleResponse` elements read; a longer list is refused.
const MAX_SINGLES: usize = 128;
/// Most extensions in one `Extensions`; a longer list is refused.
const MAX_EXTENSIONS: usize = 16;

/// The caller's digests, for `CertID` and for the `KeyHash` of a `ResponderID`. certpath hashes nothing.
pub trait DigestProvider {
    /// The digest of `data` under `algorithm`, written to the start of `out`; its length, or `None` when the
    /// algorithm is not implemented. A length other than the algorithm's output length is treated as `None`.
    fn digest(
        &self,
        algorithm: &HashAlgorithm<'_>,
        data: &[u8],
        out: &mut [u8; 64],
    ) -> Option<usize>;
}

/// The certification authority the response must speak for: the name and key of the certificate's issuer.
#[derive(Clone, Copy, Debug)]
pub struct Issuer<'a> {
    name: Name<'a>,
    key: WorkingKey<'a>,
}

impl<'a> Issuer<'a> {
    /// An issuer from its name and the key (and parameters) that verifies what it signs.
    #[must_use]
    pub const fn new(name: Name<'a>, key: WorkingKey<'a>) -> Self {
        Self { name, key }
    }

    /// The issuer a path validation knows as `anchor`.
    #[must_use]
    pub fn from_anchor(anchor: &TrustAnchor<'a>) -> Self {
        Self::new(anchor.name(), WorkingKey::from_spki(anchor.key()))
    }

    /// The issuer a certificate is: its subject and its key.
    #[must_use]
    pub fn from_certificate(cert: &CertView<'a>) -> Self {
        Self::new(cert.subject(), WorkingKey::from_spki(cert.spki()))
    }
}

/// What the caller did about a nonce in the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nonce<'a> {
    /// No nonce was sent. A nonce in the response is ignored (RFC 9919 5 paragraph 4).
    NotSent,
    /// This nonce was sent. A response nonce that differs is refused; a response without one falls back to the time
    /// check (RFC 9919 5 paragraph 3: a client SHOULD NOT reject solely for the absence).
    Prefer(&'a [u8]),
    /// This nonce was sent. A response nonce that differs, or none, is refused.
    Require(&'a [u8]),
}

/// What the caller expects of the response.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    /// The complete DER of the certificate whose status was asked for. The record this module returns is about it.
    pub certificate: &'a [u8],
    /// The certificate's issuer.
    pub issuer: Issuer<'a>,
    /// The validation time, seconds since 1970-01-01T00:00:00Z. The response must be current then, and a delegated
    /// responder's certificate valid then.
    pub time: i64,
    /// The nonce policy.
    pub nonce: Nonce<'a>,
    /// The freshness window in seconds for a response without `nextUpdate` (see [`OcspRecord`]); with `None` such a
    /// response is refused.
    pub max_age: Option<i64>,
    /// Accept a delegated responder whose certificate carries no `id-pkix-ocsp-nocheck` (RFC 6960 4.2.2.2.1 leaves
    /// its revocation check to local policy; certpath cannot make it). Default `false`: refused.
    pub accept_unchecked_responder: bool,
    /// How the certificates and names inside the response are read.
    pub read_policy: Policy,
    /// The algorithm profile the response's signature, its signer's key and a delegated responder's certificate
    /// must meet ([`Error::AlgorithmNotAllowed`]); [`AlgorithmProfile::Any`] by default.
    pub algorithm_profile: AlgorithmProfile,
}

impl<'a> Expected<'a> {
    /// Expectations for `certificate` under `issuer` at `time`: no nonce sent, no `max_age`, an unchecked delegated
    /// responder refused, strict reading.
    #[must_use]
    pub const fn new(certificate: &'a [u8], issuer: Issuer<'a>, time: i64) -> Self {
        Self {
            certificate,
            issuer,
            time,
            nonce: Nonce::NotSent,
            max_age: None,
            accept_unchecked_responder: false,
            read_policy: Policy::STRICT,
            algorithm_profile: AlgorithmProfile::Any,
        }
    }
}

/// `OCSPResponseStatus` other than `successful` (RFC 6960 4.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseStatus {
    /// `malformedRequest` (1).
    MalformedRequest,
    /// `internalError` (2).
    InternalError,
    /// `tryLater` (3).
    TryLater,
    /// `sigRequired` (5).
    SigRequired,
    /// `unauthorized` (6).
    Unauthorized,
}

/// Why the responder's certificate does not give it the issuer's authority (RFC 6960 4.2.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotAuthorized {
    /// The certificate has an extension certpath cannot process (unparsed, undecodable, or critical and unknown).
    Unusable,
    /// Not issued by the issuer: another issuer name, or a signature that does not verify under the issuer's key.
    NotIssuedByIssuer,
    /// The certificate being checked is not signed by that same key (RFC 6960 4.2.2.2 paragraph 5).
    TargetSignedByOtherKey,
    /// Outside the validity period at the validation time.
    Validity,
    /// No `id-kp-OCSPSigning` in an `extKeyUsage` extension.
    NoOcspSigningUsage,
    /// No `id-pkix-ocsp-nocheck` and [`Expected::accept_unchecked_responder`] is false.
    RevocationUnchecked,
}

/// How the nonce check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NonceFault {
    /// The nonce the caller gave is not 1 to 128 octets.
    BadExpected,
    /// The response's nonce extension is not an `OCTET STRING` of 1 to 128 octets.
    Malformed,
    /// The response carries a different nonce.
    Mismatch,
    /// [`Nonce::Require`] and the response has none.
    Missing,
}

/// Why the response is not current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Freshness {
    /// `thisUpdate` is after the validation time.
    NotYetValid,
    /// The validation time is after `nextUpdate`, or after `max_age` past `thisUpdate`.
    Stale,
    /// No `nextUpdate` and no `max_age`.
    NoWindow,
}

/// Why a response was refused. Nothing in it copies the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Not DER, or not the structure of RFC 6960 4.2.1 and B.2, or a value outside what it allows.
    Malformed,
    /// The certificate or the issuer's input could not be read.
    Certificate,
    /// The responder answered with an error status and no response.
    Status(ResponseStatus),
    /// `responseType` is not `id-pkix-ocsp-basic`.
    UnsupportedResponseType,
    /// `ResponseData.version` is not `v1`.
    UnsupportedVersion,
    /// The certificate's issuer name is not the issuer's name.
    IssuerMismatch,
    /// No certificate (the issuer's, or one in `certs`) matches the `ResponderID`.
    ResponderNotFound,
    /// A certificate matches the `ResponderID` but is not authorised to sign for the issuer.
    ResponderNotAuthorized(NotAuthorized),
    /// The signature does not verify.
    SignatureRejected,
    /// The verifier does not implement the signature algorithm or the key.
    SignatureUnsupported,
    /// The response's signature algorithm, or a delegated responder certificate's, is not allowed by
    /// [`Expected::algorithm_profile`].
    AlgorithmNotAllowed,
    /// The key that signed the response (the issuer's, or a delegated responder's) is not allowed by
    /// [`Expected::algorithm_profile`].
    KeyNotAllowed,
    /// The digest provider could not hash what a comparison needed.
    DigestUnsupported,
    /// No `SingleResponse` is about the certificate.
    NoMatchingResponse,
    /// Several `SingleResponse` elements are about the certificate and differ.
    ConflictingResponses,
    /// A critical extension certpath does not understand.
    CriticalExtension,
    /// The nonce check failed.
    Nonce(NonceFault),
    /// The response is not current.
    Freshness(Freshness),
}

/// Whose key signed the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// The issuer itself (RFC 6960 2.2, 4.2.2.2 criterion 2).
    Issuer,
    /// A responder certificate in `certs`, issued directly by the issuer, with `id-kp-OCSPSigning` (criterion 3).
    Delegated,
}

/// A response that passed every check, and the record it yields.
#[derive(Clone, Copy, Debug)]
pub struct Verified<'a> {
    /// The answer for [`Expected::certificate`], current at [`Expected::time`].
    pub record: OcspRecord<'a>,
    /// `producedAt`.
    pub produced_at: i64,
    /// Whose key signed.
    pub signer: Signer,
    /// True when the response carried the nonce the caller sent.
    pub nonce_matched: bool,
}

// ---------------------------------------------------------------------------------------------------------------
// Reading.

struct Kids<'a>(Children<'a>);

impl<'a> Kids<'a> {
    fn of(t: &Tlv<'a>) -> Self {
        Self(t.children())
    }

    fn next(&mut self) -> Result<Option<Tlv<'a>>, Error> {
        match self.0.next() {
            None => Ok(None),
            Some(Ok(t)) => Ok(Some(t)),
            Some(Err(_)) => Err(Error::Malformed),
        }
    }

    fn peek(&self) -> Result<Option<Tlv<'a>>, Error> {
        Self(self.0.clone()).next()
    }

    fn need(&mut self) -> Result<Tlv<'a>, Error> {
        self.next()?.ok_or(Error::Malformed)
    }

    fn end(&mut self) -> Result<(), Error> {
        match self.next()? {
            None => Ok(()),
            Some(_) => Err(Error::Malformed),
        }
    }
}

fn is(t: &Tlv<'_>, class: Class, number: u64, constructed: bool) -> bool {
    let g = t.tag();
    g.class == class && g.number == number && g.constructed == constructed
}

fn universal(t: &Tlv<'_>, number: u64, constructed: bool) -> bool {
    is(t, Class::Universal, number, constructed)
}

fn context(t: &Tlv<'_>, number: u64, constructed: bool) -> bool {
    is(t, Class::ContextSpecific, number, constructed)
}

/// `[number] EXPLICIT`: the single element inside the context-tagged one.
fn explicit<'a>(t: &Tlv<'a>) -> Result<Tlv<'a>, Error> {
    let mut k = Kids::of(t);
    let inner = k.need()?;
    k.end()?;
    Ok(inner)
}

fn sequence<'a>(t: &Tlv<'a>) -> Result<Kids<'a>, Error> {
    if universal(t, 16, true) {
        Ok(Kids::of(t))
    } else {
        Err(Error::Malformed)
    }
}

fn octet_string<'a>(t: &Tlv<'a>) -> Result<&'a [u8], Error> {
    if universal(t, 4, false) {
        Ok(t.content())
    } else {
        Err(Error::Malformed)
    }
}

fn oid<'a>(t: &Tlv<'a>) -> Result<ObjectIdentifier<'a>, Error> {
    if !universal(t, 6, false) {
        return Err(Error::Malformed);
    }
    ObjectIdentifier::decode(t.content(), Mode::Der).map_err(|_| Error::Malformed)
}

/// A `GeneralizedTime` in the RFC 5280 4.1.2.5.2 form (RFC 6960 4.2.2.1), as seconds since the epoch.
fn generalized_time(t: &Tlv<'_>) -> Result<i64, Error> {
    if !universal(t, 24, false) {
        return Err(Error::Malformed);
    }
    let f =
        berkit::time::parse_rfc5280_generalized_time(t.content()).map_err(|_| Error::Malformed)?;
    if !f.is_calendar_date() {
        return Err(Error::Malformed);
    }
    let (Some(minute), Some(second)) = (f.minute, f.second) else {
        return Err(Error::Malformed);
    };
    Ok(days_from_civil(i32::from(f.year), f.month, f.day) * 86_400
        + i64::from(f.hour) * 3600
        + i64::from(minute) * 60
        + i64::from(second))
}

fn algorithm<'a>(t: &Tlv<'a>) -> Result<AlgorithmIdentifier<'a>, Error> {
    AlgorithmIdentifier::decode(t.encoding()).map_err(|_| Error::Malformed)
}

struct Extension<'a> {
    oid: ObjectIdentifier<'a>,
    critical: bool,
    value: &'a [u8],
}

/// `Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension`, each extension at most once, `critical` encoded only when
/// TRUE (X.690 11.5).
fn extensions<'a>(t: &Tlv<'a>) -> Result<Vec<Extension<'a>>, Error> {
    let mut out: Vec<Extension<'a>> = Vec::new();
    let mut list = sequence(t)?;
    while let Some(e) = list.next()? {
        if out.len() == MAX_EXTENSIONS {
            return Err(Error::Malformed);
        }
        let mut k = sequence(&e)?;
        let id = oid(&k.need()?)?;
        let mut next = k.need()?;
        let mut critical = false;
        if universal(&next, 1, false) {
            if next.content() != [0xff] {
                return Err(Error::Malformed);
            }
            critical = true;
            next = k.need()?;
        }
        let value = octet_string(&next)?;
        k.end()?;
        if out.iter().any(|o| o.oid == id) {
            return Err(Error::Malformed);
        }
        out.push(Extension {
            oid: id,
            critical,
            value,
        });
    }
    if out.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct CertId<'a> {
    hash: HashAlgorithm<'a>,
    name_hash: &'a [u8],
    key_hash: &'a [u8],
    serial: &'a [u8],
}

fn cert_id<'a>(t: &Tlv<'a>) -> Result<CertId<'a>, Error> {
    let mut k = sequence(t)?;
    let alg = algorithm(&k.need()?)?;
    let hash = HashAlgorithm::from_identifier(&alg).map_err(|_| Error::Malformed)?;
    let name_hash = octet_string(&k.need()?)?;
    let key_hash = octet_string(&k.need()?)?;
    let serial = k.need()?;
    k.end()?;
    if !universal(&serial, 2, false) {
        return Err(Error::Malformed);
    }
    berkit::integer::decode(serial.content(), Mode::Der).map_err(|_| Error::Malformed)?;
    Ok(CertId {
        hash,
        name_hash,
        key_hash,
        serial: serial.content(),
    })
}

struct Single<'a> {
    id: CertId<'a>,
    status: OcspStatus,
    this_update: i64,
    next_update: Option<i64>,
    extensions: Vec<Extension<'a>>,
}

fn single<'a>(t: &Tlv<'a>, policy: &Policy) -> Result<Single<'a>, Error> {
    let mut k = sequence(t)?;
    let id = cert_id(&k.need()?)?;
    let st = k.need()?;
    let status = if context(&st, 0, false) && st.content().is_empty() {
        OcspStatus::Good
    } else if context(&st, 2, false) && st.content().is_empty() {
        OcspStatus::Unknown
    } else if context(&st, 1, true) {
        // RevokedInfo: revocationTime, [0] EXPLICIT CRLReason OPTIONAL.
        let mut r = Kids::of(&st);
        generalized_time(&r.need()?)?;
        if let Some(reason) = r.next()? {
            if !context(&reason, 0, true) {
                return Err(Error::Malformed);
            }
            let inner = explicit(&reason)?;
            CrlReason::decode(inner.encoding(), policy).map_err(|_| Error::Malformed)?;
        }
        r.end()?;
        OcspStatus::Revoked
    } else {
        return Err(Error::Malformed);
    };
    let this_update = generalized_time(&k.need()?)?;
    let mut next_update = None;
    if let Some(p) = k.peek()? {
        if context(&p, 0, true) {
            k.need()?;
            next_update = Some(generalized_time(&explicit(&p)?)?);
        }
    }
    let mut ext = Vec::new();
    if let Some(p) = k.peek()? {
        if context(&p, 1, true) {
            k.need()?;
            ext = extensions(&explicit(&p)?)?;
        }
    }
    k.end()?;
    if next_update.is_some_and(|n| n < this_update) {
        return Err(Error::Malformed);
    }
    Ok(Single {
        id,
        status,
        this_update,
        next_update,
        extensions: ext,
    })
}

enum ResponderId<'a> {
    Name(Name<'a>),
    Key(&'a [u8]),
}

struct Basic<'a> {
    tbs: &'a [u8],
    responder: ResponderId<'a>,
    produced_at: i64,
    singles: Vec<Single<'a>>,
    extensions: Vec<Extension<'a>>,
    sig_alg: AlgorithmIdentifier<'a>,
    signature: &'a [u8],
    certs: Vec<CertView<'a>>,
}

/// `OCSPResponse` to the DER of its `BasicOCSPResponse`.
fn basic_octets<'a>(response: &'a [u8], policy: &Policy) -> Result<&'a [u8], Error> {
    let top =
        Tlv::parse_exact(response, Mode::Der, &policy.limits).map_err(|_| Error::Malformed)?;
    let mut k = sequence(&top)?;
    let status = k.need()?;
    if !universal(&status, 10, false) {
        return Err(Error::Malformed);
    }
    let value = berkit::integer::decode(status.content(), Mode::Der)
        .map_err(|_| Error::Malformed)?
        .to_u64()
        .ok_or(Error::Malformed)?;
    let bytes = k.next()?;
    k.end()?;
    let refusal = match value {
        0 => None,
        1 => Some(ResponseStatus::MalformedRequest),
        2 => Some(ResponseStatus::InternalError),
        3 => Some(ResponseStatus::TryLater),
        5 => Some(ResponseStatus::SigRequired),
        6 => Some(ResponseStatus::Unauthorized),
        _ => return Err(Error::Malformed),
    };
    if let Some(s) = refusal {
        // "If the value of responseStatus is one of the error conditions, the responseBytes field is not set."
        return if bytes.is_none() {
            Err(Error::Status(s))
        } else {
            Err(Error::Malformed)
        };
    }
    let wrapper = bytes.ok_or(Error::Malformed)?;
    if !context(&wrapper, 0, true) {
        return Err(Error::Malformed);
    }
    let mut rb = sequence(&explicit(&wrapper)?)?;
    let kind = oid(&rb.need()?)?;
    let octets = octet_string(&rb.need()?)?;
    rb.end()?;
    if oids::is(&kind, ID_PKIX_OCSP_BASIC) {
        Ok(octets)
    } else {
        Err(Error::UnsupportedResponseType)
    }
}

fn basic<'a>(octets: &'a [u8], policy: &Policy) -> Result<Basic<'a>, Error> {
    let top = Tlv::parse_exact(octets, Mode::Der, &policy.limits).map_err(|_| Error::Malformed)?;
    let mut k = sequence(&top)?;
    let tbs = k.need()?;
    let sig_alg = algorithm(&k.need()?)?;
    let bits = k.need()?;
    if !universal(&bits, 3, false) {
        return Err(Error::Malformed);
    }
    let bits = BitString::decode(bits.content(), Mode::Der, false).map_err(|_| Error::Malformed)?;
    if bits.unused_bits() != 0 {
        return Err(Error::Malformed);
    }
    let mut certs = Vec::new();
    if let Some(c) = k.next()? {
        if !context(&c, 0, true) {
            return Err(Error::Malformed);
        }
        let mut list = sequence(&explicit(&c)?)?;
        while let Some(cert) = list.next()? {
            if certs.len() == MAX_CERTS {
                return Err(Error::Malformed);
            }
            certs.push(CertView::read(cert.encoding(), policy).map_err(|_| Error::Malformed)?);
        }
        if certs.is_empty() {
            return Err(Error::Malformed);
        }
    }
    k.end()?;

    // ResponseData.
    let mut d = sequence(&tbs)?;
    let mut next = d.need()?;
    if context(&next, 0, true) {
        // `DEFAULT v1`: DER omits it when it is v1 (X.690 11.5), so a present value is v2 or later, or a default
        // encoded.
        let v = explicit(&next)?;
        if !universal(&v, 2, false) {
            return Err(Error::Malformed);
        }
        let n = berkit::integer::decode(v.content(), Mode::Der).map_err(|_| Error::Malformed)?;
        return Err(if n.to_u64() == Some(0) {
            Error::Malformed
        } else {
            Error::UnsupportedVersion
        });
    }
    let responder = if context(&next, 1, true) {
        let name = explicit(&next)?;
        ResponderId::Name(Name::decode(name.encoding(), policy).map_err(|_| Error::Malformed)?)
    } else if context(&next, 2, true) {
        ResponderId::Key(octet_string(&explicit(&next)?)?)
    } else {
        return Err(Error::Malformed);
    };
    next = d.need()?;
    let produced_at = generalized_time(&next)?;
    let list = d.need()?;
    let mut singles = Vec::new();
    let mut each = sequence(&list)?;
    while let Some(s) = each.next()? {
        if singles.len() == MAX_SINGLES {
            return Err(Error::Malformed);
        }
        singles.push(single(&s, policy)?);
    }
    let mut ext = Vec::new();
    if let Some(p) = d.next()? {
        if !context(&p, 1, true) {
            return Err(Error::Malformed);
        }
        ext = extensions(&explicit(&p)?)?;
    }
    d.end()?;
    Ok(Basic {
        tbs: tbs.encoding(),
        responder,
        produced_at,
        singles,
        extensions: ext,
        sig_alg,
        signature: bits.data(),
        certs,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Checking.

struct Digests<'d> {
    provider: &'d dyn DigestProvider,
    /// Set when the provider could not answer something asked of it.
    refused: Cell<bool>,
}

impl Digests<'_> {
    /// The digest, or `None` (and the refusal noted) when the provider cannot give one of the right length.
    fn of(&self, algorithm: &HashAlgorithm<'_>, data: &[u8]) -> Option<([u8; 64], usize)> {
        let want = algorithm.output_octets()?;
        let mut out = [0u8; 64];
        match self.provider.digest(algorithm, data, &mut out) {
            Some(n) if n == want && n <= out.len() => Some((out, n)),
            _ => {
                self.refused.set(true);
                None
            }
        }
    }

    fn equals(&self, algorithm: &HashAlgorithm<'_>, data: &[u8], expected: &[u8]) -> bool {
        self.of(algorithm, data)
            .is_some_and(|(d, n)| d[..n] == *expected)
    }
}

fn der_header(content_len: usize) -> Vec<u8> {
    let mut h = Vec::new();
    h.push(0x30);
    if content_len < 128 {
        h.push(u8::try_from(content_len).unwrap_or(0));
    } else {
        let be = content_len.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        h.push(0x80 | u8::try_from(be.len() - skip).unwrap_or(0));
        h.extend_from_slice(&be[skip..]);
    }
    h
}

/// Does `id` identify `target` as issued by the issuer whose key bits are `key_bits`? RFC 6960 4.1.1: the name hash
/// is over the DER of the issuer field of the certificate checked, the key hash over the `subjectPublicKey` value
/// (tag, length and unused-bits octet excluded) of the issuer's certificate, the serial the certificate's.
fn cert_id_matches(
    id: &CertId<'_>,
    target: &CertView<'_>,
    key_bits: &[u8],
    d: &Digests<'_>,
) -> bool {
    if target.serial_number() != id.serial {
        return false;
    }
    let content = target.issuer().content();
    let mut name = der_header(content.len());
    name.extend_from_slice(content);
    d.equals(&id.hash, &name, id.name_hash) && d.equals(&id.hash, key_bits, id.key_hash)
}

fn responder_matches(
    id: &ResponderId<'_>,
    name: Name<'_>,
    spki: &SubjectPublicKeyInfo<'_>,
    d: &Digests<'_>,
) -> bool {
    match id {
        ResponderId::Name(n) => names::dn_matches(*n, name).unwrap_or(false),
        // RFC 6960 errata 6166, 6167: the hash is over the BIT STRING value without its unused-bits octet.
        ResponderId::Key(h) => {
            spki.public_key.unused_bits() == 0
                && d.equals(&HashAlgorithm::Sha1, spki.public_key.data(), h)
        }
    }
}

fn verify(
    verifier: &dyn SignatureVerifier,
    key: &WorkingKey<'_>,
    algorithm: AlgorithmIdentifier<'_>,
    signed: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if oids::is(&algorithm.oid, sig::ID_ALG_UNSIGNED) {
        return Err(Error::SignatureRejected);
    }
    let request = SignatureRequest {
        key,
        signature_algorithm: algorithm,
        signed,
        signature,
    };
    match verifier.verify(&request) {
        Verdict::Accepted => Ok(()),
        Verdict::Unsupported => Err(Error::SignatureUnsupported),
        _ => Err(Error::SignatureRejected),
    }
}

fn certificate_signed_by(
    cert: &CertView<'_>,
    key: &WorkingKey<'_>,
    verifier: &dyn SignatureVerifier,
) -> bool {
    cert.signature().is_some_and(|signature| {
        verify(
            verifier,
            key,
            cert.signature_algorithm(),
            cert.tbs_der(),
            signature,
        )
        .is_ok()
    })
}

/// RFC 6960 4.2.2.2 criterion 3 for the responder certificate `cert`.
fn authorise_delegate(
    cert: &CertView<'_>,
    expected: &Expected<'_>,
    target: &CertView<'_>,
    verifier: &dyn SignatureVerifier,
) -> Result<(), NotAuthorized> {
    if critical::check(cert, Position::Target).is_err() {
        return Err(NotAuthorized::Unusable);
    }
    let issuer = &expected.issuer;
    if !names::dn_matches(cert.issuer(), issuer.name).unwrap_or(false)
        || !certificate_signed_by(cert, &issuer.key, verifier)
    {
        return Err(NotAuthorized::NotIssuedByIssuer);
    }
    // 4.2.2.2 paragraph 5: the delegation certificate counts as the CA's only when it and the certificate being
    // checked were signed by the same key.
    if !certificate_signed_by(target, &issuer.key, verifier) {
        return Err(NotAuthorized::TargetSignedByOtherKey);
    }
    if validity::check(&cert.validity(), expected.time).is_err() {
        return Err(NotAuthorized::Validity);
    }
    let signs = matches!(
        cert.decoded(oids::EXT_KEY_USAGE),
        Ok(Some((_, Decoded::ExtendedKeyUsage(eku)))) if has_ocsp_signing(&eku)
    );
    if !signs {
        return Err(NotAuthorized::NoOcspSigningUsage);
    }
    if !(skips_status_check(cert) || expected.accept_unchecked_responder) {
        return Err(NotAuthorized::RevocationUnchecked);
    }
    Ok(())
}

fn has_ocsp_signing(eku: &ExtendedKeyUsage<'_>) -> bool {
    eku.iter().any(|p| oids::is(&p, oids::KP_OCSP_SIGNING))
}

/// Find the key that signed `basic` and check that it may, then verify the signature.
fn authorise_and_verify(
    basic: &Basic<'_>,
    expected: &Expected<'_>,
    target: &CertView<'_>,
    verifier: &dyn SignatureVerifier,
    d: &Digests<'_>,
) -> Result<Signer, Error> {
    let issuer = &expected.issuer;
    let mut failure: Option<Error> = None;
    let mut note = |e: Error| {
        if failure.is_none() {
            failure = Some(e);
        }
    };
    if responder_matches(&basic.responder, issuer.name, &issuer.key.spki, d) {
        if expected
            .algorithm_profile
            .check_key(&issuer.key.spki, false)
            .is_err()
        {
            note(Error::KeyNotAllowed);
        } else {
            match verify(
                verifier,
                &issuer.key,
                basic.sig_alg,
                basic.tbs,
                basic.signature,
            ) {
                Ok(()) => return Ok(Signer::Issuer),
                Err(e) => note(e),
            }
        }
    }
    for cert in &basic.certs {
        let is_issuer = names::dn_matches(cert.subject(), issuer.name).unwrap_or(false)
            && cert.spki().encoding == issuer.key.spki.encoding;
        if is_issuer || !responder_matches(&basic.responder, cert.subject(), &cert.spki(), d) {
            continue;
        }
        let profile = expected.algorithm_profile;
        if profile
            .check_signature(&cert.signature_algorithm())
            .is_err()
        {
            note(Error::AlgorithmNotAllowed);
            continue;
        }
        if profile.check_key(&cert.spki(), false).is_err() {
            note(Error::KeyNotAllowed);
            continue;
        }
        if let Err(why) = authorise_delegate(cert, expected, target, verifier) {
            note(Error::ResponderNotAuthorized(why));
            continue;
        }
        let key = WorkingKey::from_spki(cert.spki());
        match verify(verifier, &key, basic.sig_alg, basic.tbs, basic.signature) {
            Ok(()) => return Ok(Signer::Delegated),
            Err(e) => note(e),
        }
    }
    Err(failure.unwrap_or(if d.refused.get() {
        Error::DigestUnsupported
    } else {
        Error::ResponderNotFound
    }))
}

/// RFC 6960 4.1.2 paragraph 2: a critical extension that is not understood is refused. Understood here: the nonce
/// (whose value is checked by [`nonce_check`]) and `id-pkix-ocsp-extended-revoke` (value `NULL`).
fn understood(extension: &Extension<'_>) -> Result<(), Error> {
    if oids::is(&extension.oid, ID_PKIX_OCSP_EXTENDED_REVOKE) {
        return if extension.value == [0x05, 0x00] {
            Ok(())
        } else {
            Err(Error::Malformed)
        };
    }
    if oids::is(&extension.oid, ID_PKIX_OCSP_NONCE) || !extension.critical {
        Ok(())
    } else {
        Err(Error::CriticalExtension)
    }
}

/// The nonce of a response: `extnValue` is the DER `OCTET STRING` of the nonce (RFC 9654 2.1 example), 1 to 128 octets.
fn response_nonce<'a>(extensions: &[Extension<'a>]) -> Result<Option<&'a [u8]>, Error> {
    let Some(e) = extensions
        .iter()
        .find(|e| oids::is(&e.oid, ID_PKIX_OCSP_NONCE))
    else {
        return Ok(None);
    };
    let fault = Error::Nonce(NonceFault::Malformed);
    let t =
        Tlv::parse_exact(e.value, Mode::Der, &berkit::tlv::Limits::DEFAULT).map_err(|_| fault)?;
    let nonce = octet_string(&t).map_err(|_| fault)?;
    if NONCE_LENGTHS.contains(&nonce.len()) {
        Ok(Some(nonce))
    } else {
        Err(fault)
    }
}

/// `Ok(true)` when the response carried the expected nonce.
fn nonce_check(policy: Nonce<'_>, extensions: &[Extension<'_>]) -> Result<bool, Error> {
    let (sent, strict) = match policy {
        Nonce::NotSent => return Ok(false),
        Nonce::Prefer(n) => (n, false),
        Nonce::Require(n) => (n, true),
    };
    if !NONCE_LENGTHS.contains(&sent.len()) {
        return Err(Error::Nonce(NonceFault::BadExpected));
    }
    match response_nonce(extensions)? {
        Some(got) if got == sent => Ok(true),
        Some(_) => Err(Error::Nonce(NonceFault::Mismatch)),
        None if strict => Err(Error::Nonce(NonceFault::Missing)),
        None => Ok(false),
    }
}

/// Check one OCSP response for one certificate.
///
/// In order: the status and response type (RFC 6960 4.2.1); the structure (4.2.1, B.2); the certificate's issuer name
/// against the issuer; the signer and its signature (2.2, 4.2.2.2): the issuer itself, or a certificate in `certs`
/// issued directly by the issuer with `id-kp-OCSPSigning`, valid at `time`, with `id-pkix-ocsp-nocheck` unless
/// [`Expected::accept_unchecked_responder`], both certificates signed by the issuer's key; the nonce (RFC 9654 2.1,
/// RFC 9919 5); the `SingleResponse` for the certificate by `CertID` (hash algorithm, `issuerNameHash`,
/// `issuerKeyHash`, serial); critical extensions; and the window (4.2.2.1): `thisUpdate <= time <= nextUpdate`, or
/// with no `nextUpdate` `time - thisUpdate <= max_age`.
///
/// `producedAt` is parsed and returned but is not compared to the time: RFC 6960 3.2 asks for `thisUpdate` to be
/// sufficiently recent and `nextUpdate` to be in the future, and says nothing of `producedAt`.
///
/// # Errors
/// [`Error`], the first check that failed; see its variants.
pub fn check_response<'a>(
    response: &[u8],
    expected: &Expected<'a>,
    verifier: &dyn SignatureVerifier,
    digests: &dyn DigestProvider,
) -> Result<Verified<'a>, Error> {
    let policy = expected.read_policy;
    let target = CertView::read(expected.certificate, &policy).map_err(|_| Error::Certificate)?;
    let octets = basic_octets(response, &policy)?;
    let basic = basic(octets, &policy)?;
    if !names::dn_matches(target.issuer(), expected.issuer.name).unwrap_or(false) {
        return Err(Error::IssuerMismatch);
    }
    let d = Digests {
        provider: digests,
        refused: Cell::new(false),
    };
    let profile = expected.algorithm_profile;
    if profile.check_signature(&basic.sig_alg).is_err() {
        return Err(Error::AlgorithmNotAllowed);
    }
    let signer = authorise_and_verify(&basic, expected, &target, verifier, &d)?;

    let nonce_matched = nonce_check(expected.nonce, &basic.extensions)?;
    for e in &basic.extensions {
        understood(e)?;
    }

    let key = expected.issuer.key.spki.public_key;
    if key.unused_bits() != 0 {
        return Err(Error::Certificate);
    }
    let matched: Vec<&Single<'_>> = basic
        .singles
        .iter()
        .filter(|s| cert_id_matches(&s.id, &target, key.data(), &d))
        .collect();
    let Some(first) = matched.first() else {
        return Err(if d.refused.get() {
            Error::DigestUnsupported
        } else {
            Error::NoMatchingResponse
        });
    };
    for other in &matched {
        if other.status != first.status
            || other.this_update != first.this_update
            || other.next_update != first.next_update
        {
            return Err(Error::ConflictingResponses);
        }
        for e in &other.extensions {
            understood(e)?;
        }
    }

    let record = OcspRecord {
        certificate: expected.certificate,
        status: first.status,
        this_update: first.this_update,
        next_update: first.next_update,
        max_age: expected.max_age,
    };
    if first.this_update > expected.time {
        return Err(Error::Freshness(Freshness::NotYetValid));
    }
    match (first.next_update, expected.max_age) {
        (Some(next), _) if expected.time > next => {
            return Err(Error::Freshness(Freshness::Stale));
        }
        (None, None) => return Err(Error::Freshness(Freshness::NoWindow)),
        (None, Some(_)) if !record.is_current(expected.time) => {
            return Err(Error::Freshness(Freshness::Stale));
        }
        _ => {}
    }
    Ok(Verified {
        record,
        produced_at: basic.produced_at,
        signer,
        nonce_matched,
    })
}

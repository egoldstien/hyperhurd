//! RFC 5914 trust anchor formats: `TrustAnchorInfo`, `TrustAnchorChoice` and `TrustAnchorList`, read from DER and
//! mapped onto the inputs the validator already has (RFC 5937 is the mapping that [`crate::inputs::AnchorConstraints`]
//! implements, backlog B6).
//!
//! # What is read
//!
//! - [`TrustAnchorInfo`] (RFC 5914 2): `version`, `pubKey`, `keyId`, `taTitle`, `certPath` ([`CertPathControls`]),
//!   `exts` and `taTitleLangTag`. The module is `IMPLICIT TAGS` (A.1), so `[0] Certificate`, `[1] CertificatePolicies`,
//!   `[2] CertPolicyFlags`, `[3] NameConstraints` and `[4] INTEGER` replace the tags of their types, while the two
//!   `EXPLICIT` ones (`exts [1]`, and in the choice `tbsCert [1]` and `taInfo [2]`) keep them. An implicitly tagged
//!   constructed type is copied once with its universal `SEQUENCE` tag restored, because the decoders of x509kit and
//!   the validator read a whole `SEQUENCE`; the signature of an embedded certificate covers its `tbsCertificate`, which is
//!   not touched.
//! - [`TrustAnchorChoice`] (RFC 5914 3): a `Certificate`, a `tbsCert` (the certificate without its signature: it is read
//!   as a certificate whose signature is a placeholder that no step reads, because an anchor is trusted, not verified),
//!   or a `taInfo`.
//! - [`TrustAnchorList`] (RFC 5914 3): one or more `TrustAnchorChoice`. The CMS `SignedData` that RFC 5914 3 says
//!   may protect a list (content type [`ID_CT_TRUST_ANCHOR_LIST`]) is not read: certpath has no CMS and no PEM, and the
//!   bytes handed to [`TrustAnchorList::decode`] are the `TrustAnchorList` itself.
//!
//! # What is checked, and fails closed
//!
//! DER throughout. A `version` that is the default is refused (X.690 11.5), a `version` that is not 1 is
//! [`Error::UnsupportedVersion`]. `taName` must not be empty (2.5 paragraph 3). An embedded certificate must carry
//! the same subject as `taName`, the same `SubjectPublicKeyInfo` as `pubKey`, and the same `subjectKeyIdentifier` as `keyId` when it
//! has one (2.5 paragraph 4). `policySet` must have no `policyQualifiers` (2.5 paragraph 14) and no policy twice (RFC 5280
//! 4.2.1.4). `requireExplicitPolicy` must be false when `policySet` is absent (2.5 paragraph 18). `policyFlags` has three
//! named bits and no more. `pathLenConstraint` is not negative. `exts` is a non-empty, duplicate-free extension list.
//! The sizes are bounded: [`MAX_INPUT_OCTETS`], [`MAX_LIST_ENTRIES`], [`MAX_POLICIES`] and [`MAX_EXTENSIONS`]. Errors are
//! fixed values; no input is copied into one.
//!
//! # What the controls do
//!
//! [`TrustAnchorInfo::anchor`] gives a [`TrustAnchor`] whose name is `taName` and whose key is `pubKey`. Its
//! [`CertPathControls`] are **always** enforced when the anchor is used (RFC 5937 2 paragraph 2 "MUST be processed ...
//! in all cases"; RFC 5914 2.5 paragraph 4 "always enforced"), whatever `Inputs::anchor_constraints` says; they are
//! mapped into the initial inputs by [`crate::inputs::PathState::initialise`], exactly as RFC 5937 3.2 maps the
//! extensions of a certificate: `nameConstr` into the initial subtrees, `policySet` into the user-initial-policy-set
//! (by intersection), the three `policyFlags` into the three initial booleans (a set flag only ever makes the path
//! stricter), `pathLenConstraint` into `max_path_length`. An embedded certificate's own extensions follow
//! `Inputs::anchor_constraints` as for any anchor certificate, except that a control replaces the corresponding
//! extension (RFC 5914 2.5 paragraph 4: the extension is enforced "only if there is no corresponding value"). An
//! unrecognised critical extension in `exts` refuses the path (RFC 5937 2 paragraph 2); the four extensions that
//! RFC 5914 2.6 says must not appear in `exts` are ignored, critical or not.
//!
//! The mapping is a function of the inputs and the anchor and nothing else, so `tests/trust_anchor_info.rs` shows each one
//! equal to the same inputs written by hand. A `TrustAnchorInfo` without `certPath` "cannot be used to validate the
//! signature on an X.509 certificate" (2.5 paragraph 2): [`TrustAnchorInfo::anchor`] refuses it.

use alloc::vec::Vec;
use core::fmt;

use berkit::Mode;
use berkit::tag::Class;
use berkit::tlv::{Limits, Tlv};
use x509kit::extvals::{CertificatePolicies, NameConstraints};
use x509kit::{Name, ObjectIdentifier, Policy, SubjectPublicKeyInfo, oids};

use crate::anchor::TrustAnchor;
use crate::critical::{self, Class as ExtensionClass, Position};
use crate::reader::CertView;

/// `id-ct-trustAnchorList`, `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) id-smime(16) id-ct(1) 34 }`
/// (RFC 5914 A.1): the CMS content type of a `TrustAnchorList`. certpath reads no CMS; the constant is here so that a
/// caller that does can name the payload.
pub const ID_CT_TRUST_ANCHOR_LIST: &[u64] = &[1, 2, 840, 113_549, 1, 9, 16, 1, 34];

/// The largest input the decoders read, in octets (16 MiB). A list of the size of a large root store is a few hundred
/// kilobytes.
pub const MAX_INPUT_OCTETS: usize = 16 * 1024 * 1024;
/// The most `TrustAnchorChoice` entries a list may hold.
pub const MAX_LIST_ENTRIES: usize = 10_000;
/// The most policies `policySet` may name.
pub const MAX_POLICIES: usize = 1024;
/// The most extensions `exts` may hold.
pub const MAX_EXTENSIONS: usize = 256;
/// The deepest nesting the DER reader follows (a certificate is far shallower).
const MAX_DEPTH: usize = 32;

/// `id-ce-certificatePolicies`, `-policyConstraints`, `-inhibitAnyPolicy` and `-nameConstraints`: the extensions that
/// RFC 5914 2.6 says must not appear in `exts` and are ignored if they do.
const IGNORED_IN_EXTS: [&[u64]; 4] = [
    oids::CERTIFICATE_POLICIES,
    oids::POLICY_CONSTRAINTS,
    oids::INHIBIT_ANY_POLICY,
    oids::NAME_CONSTRAINTS,
];

/// Why a trust anchor structure was refused. Fixed values: no input is copied into one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input is larger than [`MAX_INPUT_OCTETS`].
    TooLarge,
    /// The input is not one DER element, or an element inside it is not DER.
    NotDer,
    /// An element has a tag that the syntax does not allow at its place, a required one is missing, or one is left over.
    UnexpectedStructure,
    /// A `TrustAnchorList` has no entry or more than [`MAX_LIST_ENTRIES`].
    ListSize,
    /// `version` is encoded although it is the default (X.690 11.5).
    DefaultVersionEncoded,
    /// `version` is not 1, the only version RFC 5914 defines.
    UnsupportedVersion,
    /// `pubKey` is not a `SubjectPublicKeyInfo`.
    BadPublicKey,
    /// `taTitle` or `taTitleLangTag` is not valid UTF-8, or `taTitle` is not 1 to 64 characters.
    BadTitle,
    /// `taName` is not a name, or is empty (RFC 5914 2.5 paragraph 3).
    BadName,
    /// The embedded certificate is not a certificate x509kit reads.
    BadCertificate,
    /// The embedded certificate's subject, public key or subject key identifier is not `taName`, `pubKey` or `keyId`
    /// (RFC 5914 2.5 paragraph 4).
    CertificateMismatch,
    /// `policySet` is not a non-empty `CertificatePolicies`, or carries `policyQualifiers` (2.5 paragraph 14), or names a
    /// policy twice, or names more than [`MAX_POLICIES`].
    BadPolicySet,
    /// `policyFlags` is not a named bit list of at most three bits.
    BadPolicyFlags,
    /// `requireExplicitPolicy` is true while `policySet` is absent (2.5 paragraph 18).
    ExplicitPolicyWithoutPolicySet,
    /// `nameConstr` is not a `NameConstraints`.
    BadNameConstraints,
    /// `pathLenConstraint` is negative or not an `INTEGER`.
    BadPathLength,
    /// `exts` is empty, malformed, holds a duplicate or more than [`MAX_EXTENSIONS`], or an extension whose `critical`
    /// is the encoded default.
    BadExtensions,
    /// The `TrustAnchorInfo` has no `certPath`, so it "cannot be used to validate the signature on an X.509 certificate"
    /// (RFC 5914 2.5 paragraph 2).
    NoCertPathControls,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "trust anchor information refused: {self:?}")
    }
}

impl core::error::Error for Error {}

/// An [`Error`] of one entry of a [`TrustAnchorList`], with the position of the entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListError {
    /// The position of the entry in the list, 0 for the first. For an error of the list itself, 0.
    pub index: usize,
    /// Why.
    pub error: Error,
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "trust anchor list refused at entry {}: {:?}",
            self.index, self.error
        )
    }
}

impl core::error::Error for ListError {}

/// The three flags of `CertPolicyFlags` (RFC 5914 2.5 paragraphs 15 to 19): the initial inputs of RFC 5280 6.1.1 (e), (f),
/// (g) that the anchor sets to true.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyFlags {
    /// `inhibitPolicyMapping (0)`: `initial-policy-mapping-inhibit`.
    pub inhibit_policy_mapping: bool,
    /// `requireExplicitPolicy (1)`: `initial-explicit-policy`.
    pub require_explicit_policy: bool,
    /// `inhibitAnyPolicy (2)`: `initial-any-policy-inhibit`.
    pub inhibit_any_policy: bool,
}

/// `CertPathControls` (RFC 5914 2.5): the controls that initialise certification path validation.
#[derive(Clone, Debug)]
pub struct CertPathControls<'a> {
    name: Name<'a>,
    /// The embedded certificate, copied once with its `SEQUENCE` tag restored (see the module documentation).
    certificate: Option<Vec<u8>>,
    policy_set: Option<Vec<Vec<u64>>>,
    flags: Option<PolicyFlags>,
    /// `nameConstr`, copied once with its `SEQUENCE` tag restored.
    name_constraints: Option<Vec<u8>>,
    path_len: Option<u64>,
    policy: Policy,
}

impl<'a> CertPathControls<'a> {
    /// `taName`: the trusted issuer name, never empty.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.name
    }

    /// The embedded certificate, read under the policy the information was decoded with. Its subject, key and key
    /// identifier agree with `taName`, `pubKey` and `keyId`.
    #[must_use]
    pub fn certificate(&self) -> Option<CertView<'_>> {
        let der = self.certificate.as_deref()?;
        CertView::read(der, &self.policy).ok()
    }

    /// `policySet`: the policy identifiers (arcs), `None` when absent, which stands for `anyPolicy`.
    #[must_use]
    pub fn policy_set(&self) -> Option<&[Vec<u64>]> {
        self.policy_set.as_deref()
    }

    /// `policyFlags`, `None` when absent, which stands for all three false.
    #[must_use]
    pub const fn policy_flags(&self) -> Option<PolicyFlags> {
        self.flags
    }

    /// `nameConstr`, decoded.
    #[must_use]
    pub fn name_constraints(&self) -> Option<NameConstraints<'_>> {
        let der = self.name_constraints.as_deref()?;
        NameConstraints::decode(der, &self.policy).ok()
    }

    /// `pathLenConstraint`, `None` when absent (no limit). A value that does not fit a `u64` is `u64::MAX`: no
    /// path is that long.
    #[must_use]
    pub const fn path_len_constraint(&self) -> Option<u64> {
        self.path_len
    }
}

/// One extension of `TrustAnchorInfo.exts`, not interpreted.
#[derive(Clone, Copy, Debug)]
pub struct InfoExtension<'a> {
    /// `extnID`.
    pub oid: ObjectIdentifier<'a>,
    /// `critical`.
    pub critical: bool,
    /// The contents of `extnValue`.
    pub value: &'a [u8],
}

/// `TrustAnchorInfo` (RFC 5914 2).
#[derive(Clone, Debug)]
pub struct TrustAnchorInfo<'a> {
    pub_key: SubjectPublicKeyInfo<'a>,
    key_id: &'a [u8],
    title: Option<&'a str>,
    controls: Option<CertPathControls<'a>>,
    extensions: Vec<InfoExtension<'a>>,
    title_lang_tag: Option<&'a str>,
}

impl<'a> TrustAnchorInfo<'a> {
    /// Read one `TrustAnchorInfo` from `der`, which must be exactly that element.
    ///
    /// # Errors
    /// See [`Error`].
    pub fn decode(der: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let tlv = parse(der)?;
        info(&tlv, policy)
    }

    /// `pubKey`: the key and algorithm of the anchor.
    #[must_use]
    pub const fn public_key(&self) -> SubjectPublicKeyInfo<'a> {
        self.pub_key
    }

    /// `keyId`: the key identifier octets.
    #[must_use]
    pub const fn key_id(&self) -> &'a [u8] {
        self.key_id
    }

    /// `taTitle`.
    #[must_use]
    pub const fn title(&self) -> Option<&'a str> {
        self.title
    }

    /// `taTitleLangTag`.
    #[must_use]
    pub const fn title_lang_tag(&self) -> Option<&'a str> {
        self.title_lang_tag
    }

    /// `certPath`.
    #[must_use]
    pub const fn controls(&self) -> Option<&CertPathControls<'a>> {
        self.controls.as_ref()
    }

    /// `exts`, in the order encoded; empty when absent.
    #[must_use]
    pub fn extensions(&self) -> &[InfoExtension<'a>] {
        &self.extensions
    }

    /// True when `exts` holds a critical extension that is not recognised (RFC 5937 2 paragraph 2: a path whose anchor has
    /// one is rejected when the constraints are enforced). The four extensions of RFC 5914 2.6 are ignored.
    #[must_use]
    pub fn has_unrecognised_critical_extension(&self) -> bool {
        self.extensions.iter().any(|e| {
            e.critical
                && !IGNORED_IN_EXTS.iter().any(|arcs| oids::is(&e.oid, arcs))
                && critical::classify(&e.oid, Position::Intermediate)
                    == ExtensionClass::Unrecognised
        })
    }

    /// The anchor for [`crate::validate`]: the name is `taName`, the key is `pubKey`, the embedded certificate (if any) is
    /// the anchor certificate, and the controls are enforced (see the module documentation).
    ///
    /// # Errors
    /// [`Error::NoCertPathControls`] when `certPath` is absent.
    pub fn anchor(&self) -> Result<TrustAnchor<'_>, Error> {
        let controls = self.controls.as_ref().ok_or(Error::NoCertPathControls)?;
        Ok(TrustAnchor {
            name: controls.name,
            key: self.pub_key,
            certificate: controls.certificate(),
            info: Some(self),
        })
    }
}

/// A `tbsCert` entry: a `TBSCertificate` without a signature (RFC 5914 3).
///
/// It is held as a certificate whose signature is a placeholder: the signature algorithm is the `signature` field of the
/// `TBSCertificate`, the value is one zero octet. No step of the validator verifies an anchor's signature.
#[derive(Clone, Debug)]
pub struct TbsAnchor {
    der: Vec<u8>,
    policy: Policy,
}

impl TbsAnchor {
    /// The `TBSCertificate` as a certificate view.
    #[must_use]
    pub fn certificate(&self) -> Option<CertView<'_>> {
        CertView::read(&self.der, &self.policy).ok()
    }
}

/// `TrustAnchorChoice` (RFC 5914 3).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum TrustAnchorChoice<'a> {
    /// `certificate`: a certificate with no associated constraints beyond its own extensions.
    Certificate(CertView<'a>),
    /// `tbsCert [1]`.
    TbsCert(TbsAnchor),
    /// `taInfo [2]`.
    TaInfo(TrustAnchorInfo<'a>),
}

impl<'a> TrustAnchorChoice<'a> {
    /// Read one `TrustAnchorChoice` from `der`, which must be exactly that element.
    ///
    /// # Errors
    /// See [`Error`].
    pub fn decode(der: &'a [u8], policy: &Policy) -> Result<Self, Error> {
        let tlv = parse(der)?;
        choice(&tlv, policy)
    }

    /// The anchor for [`crate::validate`].
    ///
    /// For a `certificate` and a `tbsCert` it is [`TrustAnchor::from_certificate`], so its constraints are the
    /// certificate's own and follow `Inputs::anchor_constraints` (RFC 5937 3.1); for a `taInfo` it is
    /// [`TrustAnchorInfo::anchor`].
    ///
    /// # Errors
    /// [`Error::NoCertPathControls`] for a `taInfo` without `certPath`, [`Error::BadCertificate`] for a `tbsCert` that
    /// no longer reads (not producible after a successful decode).
    pub fn anchor(&self) -> Result<TrustAnchor<'_>, Error> {
        match self {
            Self::Certificate(view) => Ok(TrustAnchor::from_certificate(view)),
            Self::TbsCert(tbs) => {
                let view = tbs.certificate().ok_or(Error::BadCertificate)?;
                Ok(TrustAnchor::from_certificate(&view))
            }
            Self::TaInfo(info) => info.anchor(),
        }
    }
}

/// `TrustAnchorList` (RFC 5914 3): one or more [`TrustAnchorChoice`].
#[derive(Clone, Debug)]
pub struct TrustAnchorList<'a> {
    entries: Vec<TrustAnchorChoice<'a>>,
}

impl<'a> TrustAnchorList<'a> {
    /// Read a `TrustAnchorList` from `der`, which must be exactly that element. Every entry is read and checked; the
    /// first one that is refused is reported with its position.
    ///
    /// # Errors
    /// [`ListError`]: `index` is the entry, or 0 for an error of the list (size, not DER, not a sequence).
    pub fn decode(der: &'a [u8], policy: &Policy) -> Result<Self, ListError> {
        let at_list = |error| ListError { index: 0, error };
        let tlv = parse(der).map_err(at_list)?;
        if !universal(&tlv, 16, true) {
            return Err(at_list(Error::UnexpectedStructure));
        }
        let mut entries: Vec<TrustAnchorChoice<'a>> = Vec::new();
        for (index, child) in tlv.children().enumerate() {
            if index >= MAX_LIST_ENTRIES {
                return Err(at_list(Error::ListSize));
            }
            let child = child.map_err(|_| at_list(Error::NotDer))?;
            let entry = choice(&child, policy).map_err(|error| ListError { index, error })?;
            entries.push(entry);
        }
        if entries.is_empty() {
            return Err(at_list(Error::ListSize));
        }
        Ok(Self { entries })
    }

    /// The entries in the order encoded, at least one.
    #[must_use]
    pub fn entries(&self) -> &[TrustAnchorChoice<'a>] {
        &self.entries
    }

    /// The number of entries, at least one.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Always false: a list has at least one entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------------------------------

fn parse(der: &[u8]) -> Result<Tlv<'_>, Error> {
    if der.len() > MAX_INPUT_OCTETS {
        return Err(Error::TooLarge);
    }
    let limits = Limits {
        max_depth: MAX_DEPTH,
        ..Limits::DEFAULT
    };
    Tlv::parse_exact(der, Mode::Der, &limits).map_err(|_| Error::NotDer)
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

/// The children of `t` (at most `max`), each already framed as DER.
fn children<'a>(t: &Tlv<'a>, max: usize) -> Result<Vec<Tlv<'a>>, Error> {
    let mut out = Vec::new();
    for child in t.children() {
        if out.len() == max {
            return Err(Error::UnexpectedStructure);
        }
        out.push(child.map_err(|_| Error::NotDer)?);
    }
    Ok(out)
}

/// The one element inside an `EXPLICIT` tag.
fn explicit<'a>(t: &Tlv<'a>) -> Result<Tlv<'a>, Error> {
    let mut inner = children(t, 1)?;
    inner.pop().ok_or(Error::UnexpectedStructure)
}

/// A copy of `t`'s encoding with its identifier octet replaced by the universal `SEQUENCE` one: the implicit tag of a
/// constructed `SEQUENCE` type taken off. Only a single identifier octet (tag numbers below 31) is ever passed.
fn as_sequence(t: &Tlv<'_>) -> Vec<u8> {
    let mut copy = t.encoding().to_vec();
    copy[0] = 0x30;
    copy
}

fn choice<'a>(t: &Tlv<'a>, policy: &Policy) -> Result<TrustAnchorChoice<'a>, Error> {
    if universal(t, 16, true) {
        let view = CertView::read(t.encoding(), policy).map_err(|_| Error::BadCertificate)?;
        Ok(TrustAnchorChoice::Certificate(view))
    } else if context(t, 1, true) {
        let tbs = explicit(t)?;
        Ok(TrustAnchorChoice::TbsCert(tbs_anchor(&tbs, policy)?))
    } else if context(t, 2, true) {
        let inner = explicit(t)?;
        Ok(TrustAnchorChoice::TaInfo(info(&inner, policy)?))
    } else {
        Err(Error::UnexpectedStructure)
    }
}

/// The length octets of a definite DER length.
fn der_length(len: usize) -> Vec<u8> {
    if len < 128 {
        return alloc::vec![u8::try_from(len).unwrap_or(0)];
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut out = alloc::vec![0x80 | u8::try_from(bytes.len() - first).unwrap_or(0)];
    out.extend_from_slice(&bytes[first..]);
    out
}

/// A `TBSCertificate` as a certificate: `SEQUENCE { tbs, signature algorithm of the tbs, BIT STRING 00 }`.
fn tbs_anchor(tbs: &Tlv<'_>, policy: &Policy) -> Result<TbsAnchor, Error> {
    if !universal(tbs, 16, true) {
        return Err(Error::UnexpectedStructure);
    }
    // version [0] OPTIONAL, serialNumber, signature: the third untagged field is the algorithm.
    let fields = children(tbs, 64).map_err(|_| Error::BadCertificate)?;
    let mut at = usize::from(fields.first().is_some_and(|f| context(f, 0, true)));
    at += 1;
    let algorithm = fields
        .get(at)
        .filter(|f| universal(f, 16, true))
        .ok_or(Error::BadCertificate)?;
    let mut body = tbs.encoding().to_vec();
    body.extend_from_slice(algorithm.encoding());
    body.extend_from_slice(&[0x03, 0x01, 0x00]);
    let mut der = alloc::vec![0x30];
    der.extend(der_length(body.len()));
    der.extend(body);
    if CertView::read(&der, policy).is_err() {
        return Err(Error::BadCertificate);
    }
    Ok(TbsAnchor {
        der,
        policy: *policy,
    })
}

fn utf8<'a>(t: &Tlv<'a>) -> Result<&'a str, Error> {
    core::str::from_utf8(t.content()).map_err(|_| Error::BadTitle)
}

fn info<'a>(t: &Tlv<'a>, policy: &Policy) -> Result<TrustAnchorInfo<'a>, Error> {
    if !universal(t, 16, true) {
        return Err(Error::UnexpectedStructure);
    }
    let fields = children(t, 7)?;
    let mut rest = fields.iter().peekable();
    if let Some(version) = rest.next_if(|f| universal(f, 2, false)) {
        // `version INTEGER { v1(1) } DEFAULT v1`: encoding the default is a DER error, and v1 is the only version.
        let value =
            berkit::integer::decode(version.content(), Mode::Der).map_err(|_| Error::NotDer)?;
        return Err(if value.to_u64() == Some(1) {
            Error::DefaultVersionEncoded
        } else {
            Error::UnsupportedVersion
        });
    }
    let pub_key = rest
        .next_if(|f| universal(f, 16, true))
        .ok_or(Error::UnexpectedStructure)?;
    let pub_key = SubjectPublicKeyInfo::decode_with(pub_key.encoding(), policy)
        .map_err(|_| Error::BadPublicKey)?;
    let key_id = rest
        .next_if(|f| universal(f, 4, false))
        .ok_or(Error::UnexpectedStructure)?
        .content();
    let title = match rest.next_if(|f| universal(f, 12, false)) {
        Some(f) => {
            let s = utf8(f)?;
            let n = s.chars().count();
            if !(1..=64).contains(&n) {
                return Err(Error::BadTitle);
            }
            Some(s)
        }
        None => None,
    };
    let controls = match rest.next_if(|f| universal(f, 16, true)) {
        Some(f) => Some(controls(f, &pub_key, key_id, policy)?),
        None => None,
    };
    let extensions = match rest.next_if(|f| context(f, 1, true)) {
        Some(f) => extensions(&explicit(f)?)?,
        None => Vec::new(),
    };
    let title_lang_tag = match rest.next_if(|f| context(f, 2, false)) {
        Some(f) => Some(utf8(f)?),
        None => None,
    };
    if rest.next().is_some() {
        return Err(Error::UnexpectedStructure);
    }
    Ok(TrustAnchorInfo {
        pub_key,
        key_id,
        title,
        controls,
        extensions,
        title_lang_tag,
    })
}

fn controls<'a>(
    t: &Tlv<'a>,
    pub_key: &SubjectPublicKeyInfo<'_>,
    key_id: &[u8],
    policy: &Policy,
) -> Result<CertPathControls<'a>, Error> {
    let fields = children(t, 6)?;
    let mut rest = fields.iter().peekable();
    let name = rest
        .next_if(|f| universal(f, 16, true))
        .ok_or(Error::BadName)?;
    let name = Name::decode(name.encoding(), policy).map_err(|_| Error::BadName)?;
    if name.is_empty() {
        return Err(Error::BadName);
    }
    let certificate = match rest.next_if(|f| context(f, 0, true)) {
        Some(f) => {
            let der = as_sequence(f);
            let view = CertView::read(&der, policy).map_err(|_| Error::BadCertificate)?;
            certificate_agrees(&view, name, pub_key, key_id)?;
            Some(der)
        }
        None => None,
    };
    let policy_set = match rest.next_if(|f| context(f, 1, true)) {
        Some(f) => Some(policy_set(&as_sequence(f), policy)?),
        None => None,
    };
    let flags = match rest.next_if(|f| context(f, 2, false)) {
        Some(f) => Some(policy_flags(f)?),
        None => None,
    };
    let name_constraints = match rest.next_if(|f| context(f, 3, true)) {
        Some(f) => {
            let der = as_sequence(f);
            NameConstraints::decode(&der, policy).map_err(|_| Error::BadNameConstraints)?;
            Some(der)
        }
        None => None,
    };
    let path_len = match rest.next_if(|f| context(f, 4, false)) {
        Some(f) => Some(path_len(f)?),
        None => None,
    };
    if rest.next().is_some() {
        return Err(Error::UnexpectedStructure);
    }
    if flags.is_some_and(|f| f.require_explicit_policy) && policy_set.is_none() {
        return Err(Error::ExplicitPolicyWithoutPolicySet);
    }
    Ok(CertPathControls {
        name,
        certificate,
        policy_set,
        flags,
        name_constraints,
        path_len,
        policy: *policy,
    })
}

/// RFC 5914 2.5 paragraph 4: the certificate's subject is `taName` exactly, its key is `pubKey` exactly, and its
/// `subjectKeyIdentifier` is `keyId` exactly when it has one.
fn certificate_agrees(
    view: &CertView<'_>,
    name: Name<'_>,
    pub_key: &SubjectPublicKeyInfo<'_>,
    key_id: &[u8],
) -> Result<(), Error> {
    if view.subject().content() != name.content() || view.spki().encoding != pub_key.encoding {
        return Err(Error::CertificateMismatch);
    }
    match view.decoded(oids::SUBJECT_KEY_IDENTIFIER) {
        Ok(None) => Ok(()),
        Ok(Some((_, x509kit::Decoded::SubjectKeyIdentifier(ski)))) if ski == key_id => Ok(()),
        _ => Err(Error::CertificateMismatch),
    }
}

fn policy_set(der: &[u8], policy: &Policy) -> Result<Vec<Vec<u64>>, Error> {
    let policies = CertificatePolicies::decode(der, policy).map_err(|_| Error::BadPolicySet)?;
    let mut out: Vec<Vec<u64>> = Vec::new();
    for information in &policies {
        if out.len() == MAX_POLICIES || information.qualifiers().next().is_some() {
            return Err(Error::BadPolicySet);
        }
        let arcs: Option<Vec<u64>> = information
            .policy_identifier
            .arcs()
            .map(|a| a.to_u64())
            .collect();
        let arcs = arcs.ok_or(Error::BadPolicySet)?;
        if out.contains(&arcs) {
            return Err(Error::BadPolicySet);
        }
        out.push(arcs);
    }
    Ok(out)
}

fn policy_flags(t: &Tlv<'_>) -> Result<PolicyFlags, Error> {
    let bits = berkit::bitstring::BitString::decode(t.content(), Mode::Der, true)
        .map_err(|_| Error::BadPolicyFlags)?;
    if bits.bit_len() > 3 {
        return Err(Error::BadPolicyFlags);
    }
    let bit = |n: usize| bits.bit(n).unwrap_or(false);
    Ok(PolicyFlags {
        inhibit_policy_mapping: bit(0),
        require_explicit_policy: bit(1),
        inhibit_any_policy: bit(2),
    })
}

fn path_len(t: &Tlv<'_>) -> Result<u64, Error> {
    let value =
        berkit::integer::decode(t.content(), Mode::Der).map_err(|_| Error::BadPathLength)?;
    if value.is_negative() {
        return Err(Error::BadPathLength);
    }
    Ok(value.to_u64().unwrap_or(u64::MAX))
}

/// `Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension`, checked for structure and duplicates only.
fn extensions<'a>(t: &Tlv<'a>) -> Result<Vec<InfoExtension<'a>>, Error> {
    if !universal(t, 16, true) {
        return Err(Error::BadExtensions);
    }
    let mut out: Vec<InfoExtension<'a>> = Vec::new();
    for item in t.children() {
        let item = item.map_err(|_| Error::NotDer)?;
        if out.len() == MAX_EXTENSIONS || !universal(&item, 16, true) {
            return Err(Error::BadExtensions);
        }
        let parts = children(&item, 3).map_err(|_| Error::BadExtensions)?;
        let mut rest = parts.iter().peekable();
        let id = rest
            .next_if(|f| universal(f, 6, false))
            .ok_or(Error::BadExtensions)?;
        let oid =
            ObjectIdentifier::decode(id.content(), Mode::Der).map_err(|_| Error::BadExtensions)?;
        let critical = match rest.next_if(|f| universal(f, 1, false)) {
            Some(f) => match berkit::boolean::decode(f.content(), Mode::Der) {
                // `critical BOOLEAN DEFAULT FALSE`: an encoded FALSE is a DER error.
                Ok(true) => true,
                _ => return Err(Error::BadExtensions),
            },
            None => false,
        };
        let value = rest
            .next_if(|f| universal(f, 4, false))
            .ok_or(Error::BadExtensions)?;
        if rest.next().is_some() || out.iter().any(|e| e.oid.contents() == oid.contents()) {
            return Err(Error::BadExtensions);
        }
        out.push(InfoExtension {
            oid,
            critical,
            value: value.content(),
        });
    }
    if out.is_empty() {
        return Err(Error::BadExtensions);
    }
    Ok(out)
}

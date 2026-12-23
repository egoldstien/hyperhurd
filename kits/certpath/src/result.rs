//! Typed errors, the output, and the entry point that wires RFC 5280 6.1 in the order of its figure 2.
//!
//! An [`Error`] names the section 6 step, the path position and a fixed reason; it carries no input. Position 0 is
//! the certificate issued by the trust anchor. The first failing certificate and, within it, the first failing step
//! is the one reported, the steps running in this order: 6.1.3 (a) (1) to (4), (b), (c), (d) to (f); for a
//! certificate before the target 6.1.4 (a), (b), (c) to (f), (g), (h) to (j), (k), (l), (m), (n), (o); for the
//! target 6.1.5 (c) to (e), (f), the opt-in purpose check, then (a), (b), (g) after the last certificate. Figure 2 of
//! RFC 5280 draws initialization, then per certificate basic processing and, except for the last, preparation, then
//! wrap-up.

use alloc::vec::Vec;
use core::fmt;

use crate::anchor::TrustAnchor;
use crate::basic;
use crate::chain;
use crate::critical::{self, Position};
use crate::inputs::{Inputs, PathState};
use crate::names::{self, NameError};
use crate::policy::{PolicyFailure, PolicyOutput};
use crate::profile;
use crate::reader::CertView;
use crate::revocation::{self, RevocationStatus, Status};
use crate::sig::{self, SignatureRequest, SignatureVerifier, Verdict, WorkingKey};
use crate::usage;
use crate::validity::{self, Outside};
use x509kit::oids;

/// The step of RFC 5280 section 6 that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// 6.1.1: the inputs (path length, duplicates, unsupported inputs).
    Inputs,
    /// Reading the certificate (RFC 5280 4.1) before any step applies.
    Reading,
    /// 6.1.3 (a) (1): the signature.
    Signature,
    /// 6.1.3 (a) (2): the validity period.
    Validity,
    /// 6.1.3 (a) (3): revocation status.
    Revocation,
    /// 6.1.3 (a) (4): the issuer name.
    IssuerName,
    /// 6.1.3 (b) and (c), and 6.1.4 (g): name constraints.
    NameConstraints,
    /// 6.1.4 (k): basic constraints.
    BasicConstraints,
    /// 6.1.4 (l) and (m): the path length.
    PathLength,
    /// 6.1.4 (n): key usage.
    KeyUsage,
    /// 6.1.4 (o) and 6.1.5 (f): extensions.
    Extensions,
    /// The opt-in purpose check on the target.
    Purpose,
    /// The opt-in strict profile ([`Inputs::strict_profile`]): x509kit's profile lint over a certificate of the path.
    /// Not a step of RFC 5280 section 6.
    Profile,
    /// The opt-in algorithm profile ([`Inputs::algorithm_profile`]): the signature algorithm and public key of a
    /// certificate, and under CNSA 2.0 its certificate profile. Not a step of RFC 5280 section 6.
    Algorithm,
    /// Policy processing: 6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j), 6.1.5 (a), (b), (g) and the outcome.
    Policy,
}

/// A fixed reason. No variant carries input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// The path is empty.
    EmptyPath,
    /// The path is longer than [`Inputs::max_path_len`].
    PathTooLong,
    /// The same certificate appears twice in the path.
    DuplicateCertificate,
    /// The user-initial-policy-set holds something that is not an object identifier, or holds `anyPolicy`.
    InvalidPolicyInput,
    /// x509kit refused the certificate.
    Unreadable,
    /// The signature value is not a whole number of octets.
    MalformedSignature,
    /// The certificate is signed with `id-alg-unsigned` (RFC 9925 4), which is never a valid signature.
    UnsignedAlgorithm,
    /// The verifier rejected the signature.
    SignatureRejected,
    /// The verifier does not support the algorithm or key.
    SignatureUnsupported,
    /// The time is before `notBefore`.
    NotYetValid,
    /// The time is after `notAfter`.
    Expired,
    /// The caller's lookup says the certificate is revoked.
    Revoked,
    /// The caller's lookup could not tell.
    RevocationUnknown,
    /// The certificate carries `noRevAvail` and is a CA, or also points at revocation information (RFC 9608 3).
    NoRevAvailMisused,
    /// The issuer is not the working issuer name.
    IssuerMismatch,
    /// A name comparison needs preparation tables this crate does not have, or a value is malformed.
    NameComparisonUnsupported,
    /// An intermediate is not a CA by its `basicConstraints` (or is version 1 or 2 and not vouched for).
    NotCa,
    /// `max_path_length` is exhausted.
    PathLengthExceeded,
    /// `keyUsage` is present without `keyCertSign` in an intermediate.
    KeyCertSignMissing,
    /// x509kit could not parse an extension, so its criticality is unknown.
    UnparsedExtension,
    /// A recognised extension does not decode.
    UndecodableExtension,
    /// A critical extension is not recognised.
    UnrecognisedCriticalExtension,
    /// An extension whose processing is not built (none at present).
    UnsupportedExtension,
    /// `explicit_policy` is zero and the `valid_policy_graph` is NULL (6.1.3 (f)), or it is zero and the
    /// `user_constrained_policy_set` is empty (the outcome paragraph of RFC 9618 5.5).
    PolicyRequired,
    /// `anyPolicy` appears as an `issuerDomainPolicy` or a `subjectDomainPolicy` (6.1.4 (a)).
    PolicyMappingAnyPolicy,
    /// A policy appears twice in one `certificatePolicies` extension (RFC 5280 4.2.1.4).
    DuplicatePolicy,
    /// The policy graph or the work done for it exceeded `PolicyLimits`.
    PolicyGraphTooLarge,
    /// The policy steps were called out of order (not producible through [`validate`]).
    PolicyStepOrder,
    /// A name is not within any permitted subtree of its type (6.1.3 (b)).
    NameNotPermitted,
    /// A name is within an excluded subtree (6.1.3 (c)).
    NameExcluded,
    /// A constraint, or a constrained name form, that this crate does not process: an `otherName`, `x400Address`,
    /// `ediPartyName` or `registeredID` constraint when such a name appears, a constraint whose syntax the matching
    /// rules do not define, or a name with text outside the supported subset.
    NameConstraintUnsupported,
    /// A critical or non-critical name constraint with a nonzero `minimum` or a `maximum` for a name form that
    /// appears (RFC 5280 4.2.1.10): not processed, so rejected.
    NameConstraintBaseDistance,
    /// A name or a constraint that cannot be interpreted: an empty label, a URI without a host name that is a fully
    /// qualified domain name, a mailbox without a host, an `iPAddress` mask that is not a prefix.
    NameMalformed,
    /// The name constraint state grew past [`crate::name_constraints::MAX_SUBTREES`] subtrees of one type.
    NameConstraintLimit,
    /// The target does not permit the caller's purpose.
    PurposeNotPermitted,
    /// Under [`Inputs::strict_profile`]: an attribute of the issuer or subject name breaks the `SIZE` constraint of
    /// its type in RFC 5280 Appendix A.1 (the `ub-*` upper bounds, [`crate::profile::Bound`]).
    UpperBoundExceeded,
    /// Under [`Inputs::strict_profile`]: the certificate's `authorityKeyIdentifier` `keyIdentifier` differs from the
    /// `subjectKeyIdentifier` of its issuer (RFC 5280 4.2.1.1, 4.2.1.2).
    KeyIdentifierMismatch,
    /// Under [`Inputs::strict_profile`]: x509kit's profile lint reports this finding on the certificate and the
    /// mapping ([`crate::profile::disposition`]) makes it fatal: a MUST of RFC 5280 (or RFC 9608) on a conforming CA.
    /// The value is the finding, a fixed identifier of the lint; nothing of the certificate is copied.
    ProfileViolation(x509kit::profile::Finding),
    /// Under [`Inputs::algorithm_profile`]: the signature algorithm is not one the profile allows.
    AlgorithmNotAllowed,
    /// Under [`Inputs::algorithm_profile`]: a public key (the anchor's or a certificate's) is not one the profile allows.
    KeyNotAllowed,
    /// Under [`crate::AlgorithmProfile::Cnsa2`]: x509kit's `cnsa2::lint_cnsa2` reports this MUST finding of
    /// `draft-jenkins-cnsa2-pkix-profile-08` (an Internet-Draft, work in progress) on the certificate.
    Cnsa2Profile(x509kit::cnsa2::Cnsa2Finding),
}

/// A failed validation: the step, the path position and the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// The step that failed.
    pub step: Step,
    /// The path position, 0 for the certificate issued by the anchor.
    pub index: usize,
    /// Why.
    pub reason: Reason,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "path validation failed at certificate {} in step {:?}: {:?}",
            self.index, self.step, self.reason
        )
    }
}

impl core::error::Error for Error {}

/// What a successful validation returns (RFC 9618 5.6 in place of RFC 5280 6.1.6): the policy sets, the target's
/// public key and the path length. The `valid_policy_tree` output is deprecated and not computed.
#[derive(Clone, Debug)]
pub struct Output<'a> {
    /// `working_public_key`, its algorithm and parameters after the target: the target's key.
    pub working_key: WorkingKey<'a>,
    /// The number of certificates in the path.
    pub path_len: usize,
    /// The authority-constrained and user-constrained policy sets and the explicit-policy indicator.
    pub policy: PolicyOutput<'a>,
    /// Under [`Inputs::strict_profile`]: the SHOULD-level findings of x509kit's profile lint on the certificates of
    /// the path ([`crate::profile::disposition`] says which findings are warnings), in path order and then the
    /// order of the lint, less the ones named in [`Inputs::profile_waived`]. Empty when the strict profile is off.
    pub warnings: Vec<profile::Warning>,
}

const fn err(step: Step, index: usize, reason: Reason) -> Error {
    Error {
        step,
        index,
        reason,
    }
}

fn name_reason(_: NameError) -> Reason {
    Reason::NameComparisonUnsupported
}

/// 6.1.1 (a): the path is not empty, not longer than the caller allows, and holds no certificate twice (6.1 paragraph 12).
fn check_path(path: &[&[u8]], inputs: &Inputs<'_>) -> Result<(), Error> {
    if path.is_empty() {
        return Err(err(Step::Inputs, 0, Reason::EmptyPath));
    }
    if path.len() > inputs.max_path_len {
        return Err(err(Step::Inputs, 0, Reason::PathTooLong));
    }
    for (i, c) in path.iter().enumerate() {
        if path[..i].contains(c) {
            return Err(err(Step::Inputs, i, Reason::DuplicateCertificate));
        }
    }
    Ok(())
}

/// Validate `path` (ordered from the certificate issued by the anchor to the target) against `anchor` at
/// `inputs.time`, following RFC 5280 6.1 in the order of its figure 2.
///
/// # Errors
/// The first [`Error`] in path and step order.
pub fn validate<'a>(
    path: &[&'a [u8]],
    anchor: &TrustAnchor<'a>,
    inputs: &Inputs<'a>,
    verifier: &dyn SignatureVerifier,
    revocation: &dyn RevocationStatus,
) -> Result<Output<'a>, Error> {
    check_path(path, inputs)?;
    let n = path.len();
    // 6.1.2: every state variable, from the inputs and the anchor.
    let PathState {
        mut policy,
        name_constraints: mut subtrees,
        working_key: mut key,
        working_issuer_name: mut issuer_name,
        mut max_path_length,
    } = PathState::initialise(n, anchor, inputs)?;
    // The certificate that issued the one being read: the anchor's, when it was taken from a certificate.
    let mut previous: Option<CertView<'a>> = anchor.certificate;
    let mut warnings: Vec<profile::Warning> = Vec::new();
    for (i, der) in path.iter().enumerate() {
        let last = i + 1 == n;
        let cert = CertView::read(der, &inputs.read_policy)
            .map_err(|_| err(Step::Reading, i, Reason::Unreadable))?;
        // Opt-in algorithm profile (`Inputs::algorithm_profile`): not a step of RFC 5280 section 6.
        if inputs.algorithm_profile.is_restricted() {
            algorithm_profile_step(i, last, &cert, anchor, inputs)?;
        }
        // Opt-in strict profile (`Inputs::strict_profile`): not a step of RFC 5280 section 6.
        if inputs.strict_profile {
            strict_profile(i, &cert, previous.as_ref(), inputs, &mut warnings)?;
        }
        previous = Some(cert);
        // 6.1.3 (a) (1)
        signature_step(&cert, &key, verifier).map_err(|r| err(Step::Signature, i, r))?;
        // 6.1.3 (a) (2)
        validity::check(&cert.validity(), inputs.time).map_err(|o| {
            err(
                Step::Validity,
                i,
                match o {
                    Outside::NotYetValid => Reason::NotYetValid,
                    Outside::Expired => Reason::Expired,
                },
            )
        })?;
        // RFC 9608 3: noRevAvail in a CA certificate or beside revocation pointers makes the certificate invalid.
        if revocation::no_rev_avail_misused(&cert) {
            return Err(err(Step::Revocation, i, Reason::NoRevAvailMisused));
        }
        // 6.1.3 (a) (3), skipped by RFC 9608 4 for a certificate with noRevAvail or ocsp-nocheck.
        if !revocation::skips_status_check(&cert) {
            match revocation.status(i, &cert, inputs.time) {
                Status::NotRevoked => {}
                Status::Revoked => return Err(err(Step::Revocation, i, Reason::Revoked)),
                _ => return Err(err(Step::Revocation, i, Reason::RevocationUnknown)),
            }
        }
        // 6.1.3 (a) (4)
        if !chain::issuer_is_working_name_with(cert.issuer(), issuer_name, inputs.name_options())
            .map_err(|e| err(Step::IssuerName, i, name_reason(e)))?
        {
            return Err(err(Step::IssuerName, i, Reason::IssuerMismatch));
        }
        // 6.1.3 (b), (c): skipped for a self-issued certificate unless it is the last in the path.
        let self_issued = if last {
            false
        } else {
            names::self_issued_with(cert.subject(), cert.issuer(), inputs.name_options())
                .map_err(|e| err(Step::PathLength, i, name_reason(e)))?
        };
        if !self_issued {
            subtrees
                .check(&cert)
                .map_err(|r| err(Step::NameConstraints, i, r))?;
        }
        // 6.1.3 (d) to (f), and for certificates before the target 6.1.4 (a), (b).
        policy
            .process_basic(&cert, self_issued)
            .map_err(|PolicyFailure { step, reason }| err(step, i, reason))?;
        if last {
            // 6.1.5 (c) to (e), (f).
            key = key.handoff(cert.spki());
            critical::check(&cert, Position::Target).map_err(|r| err(Step::Extensions, i, r))?;
            usage::check_purpose(&cert, &inputs.purpose).map_err(|r| err(Step::Purpose, i, r))?;
        } else {
            // 6.1.4 (c) to (f).
            issuer_name = cert.subject();
            key = key.handoff(cert.spki());
            // 6.1.4 (g): applies to a self-issued certificate too.
            subtrees
                .apply(&cert)
                .map_err(|r| err(Step::NameConstraints, i, r))?;
            // 6.1.4 (h), (i), (j).
            policy
                .prepare_counters(&cert, self_issued)
                .map_err(|PolicyFailure { step, reason }| err(step, i, reason))?;
            // 6.1.4 (k), (l), (m), (n), (o).
            let constraint =
                basic::intermediate_must_assert_ca(&cert, inputs.accept_v1_v2_intermediates)
                    .map_err(|r| err(Step::BasicConstraints, i, r))?;
            basic::path_length_step(&mut max_path_length, self_issued, constraint)
                .map_err(|r| err(Step::PathLength, i, r))?;
            basic::key_cert_sign_when_key_usage_present(&cert)
                .map_err(|r| err(Step::KeyUsage, i, r))?;
            critical::check(&cert, Position::Intermediate)
                .map_err(|r| err(Step::Extensions, i, r))?;
        }
    }
    // 6.1.5 (a), (b), (g) and the outcome paragraph.
    let policy = policy
        .finish()
        .map_err(|PolicyFailure { step, reason }| err(step, n - 1, reason))?;
    Ok(Output {
        working_key: key,
        path_len: n,
        policy,
        warnings,
    })
}

/// The opt-in algorithm profile for the certificate at `index`: the anchor's key first (for the first certificate), then
/// the signature algorithm, the subject key (an ML-KEM key only in the target) and, under CNSA 2.0, the certificate
/// profile of the draft.
fn algorithm_profile_step(
    index: usize,
    last: bool,
    cert: &CertView<'_>,
    anchor: &TrustAnchor<'_>,
    inputs: &Inputs<'_>,
) -> Result<(), Error> {
    let profile = inputs.algorithm_profile;
    if index == 0 && profile.check_key(&anchor.key(), false).is_err() {
        return Err(err(Step::Algorithm, 0, Reason::KeyNotAllowed));
    }
    if profile
        .check_signature(&cert.signature_algorithm())
        .is_err()
    {
        return Err(err(Step::Algorithm, index, Reason::AlgorithmNotAllowed));
    }
    if profile.check_key(&cert.spki(), last).is_err() {
        return Err(err(Step::Algorithm, index, Reason::KeyNotAllowed));
    }
    if profile == crate::algorithm_profile::AlgorithmProfile::Cnsa2 {
        if let Some(f) = cert.cnsa2_findings().iter().find(|f| f.is_must()) {
            return Err(err(Step::Algorithm, index, Reason::Cnsa2Profile(f)));
        }
    }
    Ok(())
}

/// The opt-in strict profile checks of [`crate::profile`] for the certificate at `index`, whose issuer is `issuer`
/// when known: the upper bounds on both names, then the key identifier consistency, then the findings of x509kit's
/// profile lint (the fatal one refuses, the others are appended to `warnings`).
fn strict_profile(
    index: usize,
    cert: &CertView<'_>,
    issuer: Option<&CertView<'_>>,
    inputs: &Inputs<'_>,
    warnings: &mut Vec<profile::Warning>,
) -> Result<(), Error> {
    let teletex = inputs.teletex_mapping;
    if profile::first_violation(cert.issuer(), teletex).is_some()
        || profile::first_violation(cert.subject(), teletex).is_some()
    {
        return Err(err(Step::Reading, index, Reason::UpperBoundExceeded));
    }
    if issuer.is_some_and(|issuer| profile::key_identifier_mismatch(cert, issuer)) {
        return Err(err(Step::Extensions, index, Reason::KeyIdentifierMismatch));
    }
    if let Some(finding) = profile::lint(cert, index, inputs.profile_waived, warnings) {
        return Err(err(Step::Profile, index, Reason::ProfileViolation(finding)));
    }
    Ok(())
}

fn signature_step(
    cert: &CertView<'_>,
    key: &WorkingKey<'_>,
    verifier: &dyn SignatureVerifier,
) -> Result<(), Reason> {
    let algorithm = cert.signature_algorithm();
    if oids::is(&algorithm.oid, sig::ID_ALG_UNSIGNED) {
        return Err(Reason::UnsignedAlgorithm);
    }
    let signature = cert.signature().ok_or(Reason::MalformedSignature)?;
    let request = SignatureRequest {
        key,
        signature_algorithm: algorithm,
        signed: cert.tbs_der(),
        signature,
    };
    match verifier.verify(&request) {
        Verdict::Accepted => Ok(()),
        Verdict::Rejected => Err(Reason::SignatureRejected),
        _ => Err(Reason::SignatureUnsupported),
    }
}

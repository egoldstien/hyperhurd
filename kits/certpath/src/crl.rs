//! CRL based revocation checking, RFC 5280 6.1.3 (a) (3) by the algorithm of 6.3 (as amended by RFC 10007 for the
//! key usage of the CRL issuer), over CRLs the caller hands in. Nothing is fetched, cached or refreshed: where 6.3.3
//! (a) says to obtain a newer CRL, the answer is "no applicable CRL", and the caller's [`MissingInfo`] policy decides.
//!
//! [`CrlChecker`] implements [`RevocationStatus`], so it plugs into [`crate::validate`] in the place the caller's
//! lookup already has. It is built from the same path, anchor, inputs and verifier that `validate` gets, because the
//! CRL signature check needs the key that signed the certificate (6.3.3 (f)) and the verifier.
//!
//! Choices this module makes where the text leaves room are listed in `docs/notes/revocation.md`.

use alloc::vec::Vec;
use core::cmp::Ordering;

use x509kit::crl::{self, CertificateList, CrlEntryExtension, CrlExtension, CrlReason};
use x509kit::extvals::{
    CrlDistributionPoints, DistributionPoint, DistributionPointName, KeyUsageBit,
};
use x509kit::{Decoded, Extension, GeneralName, GeneralNames, Name, Policy, Rdn, oids};

use crate::anchor::TrustAnchor;
use crate::inputs::{Inputs, Purpose};
use crate::names;
use crate::reader::CertView;
use crate::result::validate;
use crate::revocation::{
    AssumeNotRevoked, MissingInfo, OcspRecord, OcspStatus, RevocationStatus, Status,
};
use crate::sig::{self, SignatureRequest, SignatureVerifier, Verdict, WorkingKey};
use x509kit::BitString;

/// The eight legal members of `reasons_mask` (RFC 5280 6.3.2 (a)): `ReasonFlags` bits 1 to 8, which is
/// every reason but `unspecified` (bit 0 of `ReasonFlags` is `unused`).
const ALL_REASONS: u16 = 0b1_1111_1110;

/// One CRL the caller supplies, with the way to establish its issuer's key.
#[derive(Clone, Copy, Debug)]
pub struct CrlInput<'a> {
    /// The complete DER of the `CertificateList`.
    pub der: &'a [u8],
    /// Empty: the CRL is signed by the key that signed the certificate being checked (the CA's own CRL). Otherwise
    /// a certification path from the same trust anchor, in the order `validate` takes, whose last certificate is the
    /// CRL issuer's (6.3.3 (f): a delegated or indirect CRL issuer). The path is validated with the caller's
    /// verifier at the validation time, its certificates' revocation status included (the same CRLs and options).
    pub issuer_path: &'a [&'a [u8]],
}

impl<'a> CrlInput<'a> {
    /// A CRL signed by the issuing CA's key.
    #[must_use]
    pub const fn by_ca(der: &'a [u8]) -> Self {
        Self {
            der,
            issuer_path: &[],
        }
    }

    /// A CRL whose issuer's certificate is the last of `issuer_path`.
    #[must_use]
    pub const fn delegated(der: &'a [u8], issuer_path: &'a [&'a [u8]]) -> Self {
        Self { der, issuer_path }
    }
}

/// The CRLs the caller has, complete and delta alike. Certpath chooses among them; it never fetches one.
#[derive(Clone, Copy, Debug, Default)]
pub struct CrlSet<'a> {
    crls: &'a [CrlInput<'a>],
}

impl<'a> CrlSet<'a> {
    /// A set over `crls`.
    #[must_use]
    pub const fn new(crls: &'a [CrlInput<'a>]) -> Self {
        Self { crls }
    }

    /// The number of CRLs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.crls.len()
    }

    /// True when there is none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.crls.is_empty()
    }
}

/// Why the status of a certificate could not be established (RFC 5280 6.3.3 `UNDETERMINED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cause {
    /// No supplied CRL is applicable to the certificate: none matched an issuer and scope, was current, was signed
    /// by a permitted key, or was acceptable.
    NoApplicableCrl,
    /// Applicable CRLs were found but together they do not cover every reason (`reasons_mask` is not all-reasons).
    ReasonsNotCovered,
    /// The certificate or the CRL names a freshest CRL (a delta CRL source) and no applicable delta CRL was
    /// supplied, so the complete CRL cannot be taken as current.
    DeltaRequired,
    /// The path position or the certificate is not what the checker was built over, or an extension of the
    /// certificate could not be read.
    CertificateUnusable,
}

/// The outcome of the lookup before the caller's policy is applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Assessment {
    /// Not revoked at the time.
    NotRevoked,
    /// Revoked, with the reason of the entry (`Unspecified` when the entry has no reason code). `CertificateHold`
    /// is a revocation for this purpose (RFC 5280 6.3.3 (j): any `cert_status` other than UNREVOKED).
    Revoked(CrlReason),
    /// Could not be established.
    Undetermined(Cause),
}

/// A CRL checker over one path.
///
/// Build it with [`CrlChecker::new`] from the arguments given to [`crate::validate`], then pass it as the
/// `revocation` argument. With no checker the crate does no revocation checking at all (the caller supplies
/// [`AssumeNotRevoked`] or its own lookup); with one, the default policy [`MissingInfo::HardFail`] makes a certificate
/// without an applicable CRL a failure.
#[derive(Clone, Copy)]
pub struct CrlChecker<'a> {
    path: &'a [&'a [u8]],
    anchor: TrustAnchor<'a>,
    anchor_certificate: Option<&'a [u8]>,
    inputs: Inputs<'a>,
    verifier: &'a dyn SignatureVerifier,
    crls: CrlSet<'a>,
    ocsp: &'a [OcspRecord<'a>],
    use_deltas: bool,
    missing: MissingInfo,
    /// How many issuer paths deep this checker is (0 for the caller's own path).
    depth: u8,
    /// The issuer paths being validated by the checkers above this one, outermost first.
    active: [&'a [&'a [u8]]; MAX_ISSUER_DEPTH as usize],
}

/// The deepest chain of issuer paths: a CRL whose issuer's path needs a CRL whose issuer's path needs ... Beyond it the
/// CRL is not used.
const MAX_ISSUER_DEPTH: u8 = 3;

impl<'a> CrlChecker<'a> {
    /// A checker for `path` under `anchor`, reading under `inputs.read_policy`, verifying CRL signatures with
    /// `verifier`, over `crls`. Delta CRLs are used (6.3.1 (b) `use-deltas` true) and missing information is a hard
    /// failure.
    #[must_use]
    pub fn new(
        path: &'a [&'a [u8]],
        anchor: TrustAnchor<'a>,
        inputs: &Inputs<'a>,
        verifier: &'a dyn SignatureVerifier,
        crls: CrlSet<'a>,
    ) -> Self {
        let mut own = *inputs;
        own.purpose = Purpose::default();
        own.policy.initial_explicit_policy = false;
        Self {
            path,
            anchor,
            anchor_certificate: None,
            inputs: own,
            verifier,
            crls,
            ocsp: &[],
            use_deltas: true,
            missing: MissingInfo::HardFail,
            depth: 0,
            active: [&[]; MAX_ISSUER_DEPTH as usize],
        }
    }

    /// The anchor's certificate, when the caller has it, so that the key usage of a CRL signed directly by the
    /// anchor's key is checked (RFC 10007 4). Without it that check cannot be made: an anchor is a name and a key
    /// (RFC 5280 6.1.1 (d)), and it is skipped for a CRL signed by the anchor.
    #[must_use]
    pub const fn with_anchor_certificate(mut self, der: &'a [u8]) -> Self {
        self.anchor_certificate = Some(der);
        self
    }

    /// OCSP answers the caller already holds (see [`OcspRecord`]).
    #[must_use]
    pub const fn with_ocsp(mut self, records: &'a [OcspRecord<'a>]) -> Self {
        self.ocsp = records;
        self
    }

    /// RFC 5280 6.3.1 (b) `use-deltas`. Default `true`.
    #[must_use]
    pub const fn with_use_deltas(mut self, use_deltas: bool) -> Self {
        self.use_deltas = use_deltas;
        self
    }

    /// What to do when the status cannot be established. Default [`MissingInfo::HardFail`].
    #[must_use]
    pub const fn with_missing_info(mut self, missing: MissingInfo) -> Self {
        self.missing = missing;
        self
    }

    /// The lookup for the certificate at path position `index`, before the caller's policy.
    #[must_use]
    pub fn assess(&self, index: usize, certificate: &CertView<'_>, time: i64) -> Assessment {
        if self.path.get(index).copied() != Some(certificate.der()) {
            return Assessment::Undetermined(Cause::CertificateUnusable);
        }
        // OCSP answers: revoked wins, good only stands in for a missing CRL answer.
        let mut ocsp_good = false;
        for r in self
            .ocsp
            .iter()
            .filter(|r| r.certificate == certificate.der())
        {
            match r.status_at(time) {
                OcspStatus::Revoked => return Assessment::Revoked(CrlReason::Unspecified),
                OcspStatus::Good => ocsp_good = true,
                _ => {}
            }
        }
        let crl_answer = Run::new(self, index, certificate, time).assess();
        match crl_answer {
            Assessment::Undetermined(_) if ocsp_good => Assessment::NotRevoked,
            other => other,
        }
    }
}

impl RevocationStatus for CrlChecker<'_> {
    fn status(&self, index: usize, certificate: &CertView<'_>, time: i64) -> Status {
        match self.assess(index, certificate, time) {
            Assessment::NotRevoked => Status::NotRevoked,
            Assessment::Revoked(_) => Status::Revoked,
            Assessment::Undetermined(_) => self.missing.for_undetermined(),
        }
    }
}

/// A CRL read once and checked for the things 5.2 and 5.3 say make it unusable.
pub(crate) struct Prepared<'a> {
    pub(crate) crl: CertificateList<'a>,
    pub(crate) idp: Option<x509kit::crl::IssuingDistributionPoint<'a>>,
    idp_raw: Option<&'a [u8]>,
    aki_raw: Option<&'a [u8]>,
    pub(crate) number: Option<&'a [u8]>,
    delta_base: Option<&'a [u8]>,
    pub(crate) has_freshest: bool,
    /// The decoded `freshestCRL` extension (RFC 5280 5.2.6), when the CRL has one.
    pub(crate) freshest: Option<CrlDistributionPoints<'a>>,
    pub(crate) has_remove_from_crl: bool,
    has_certificate_issuer: bool,
}

impl<'a> Prepared<'a> {
    /// Read `der`. `None` when the CRL cannot be used for any certificate: it does not read, a recognised extension
    /// does not decode, an extension x509kit could not parse is present, or an extension (CRL or entry) that is
    /// critical is not one this module processes (RFC 5280 5.2 paragraph 1, 5.3 paragraph 1).
    pub(crate) fn read(der: &'a [u8], policy: &Policy) -> Option<Self> {
        let crl = crl::read_crl_with(der, policy).ok()?;
        let mut p = Prepared {
            crl,
            idp: None,
            idp_raw: None,
            aki_raw: None,
            number: None,
            delta_base: None,
            has_freshest: false,
            freshest: None,
            has_remove_from_crl: false,
            has_certificate_issuer: false,
        };
        for e in &crl.tbs.extensions {
            let Extension::Parsed(ext) = e else {
                return None;
            };
            match CrlExtension::decode(&ext, policy).ok()? {
                CrlExtension::CrlNumber(n) => p.number = Some(n.magnitude()),
                CrlExtension::DeltaCrlIndicator(n) => p.delta_base = Some(n.magnitude()),
                CrlExtension::IssuingDistributionPoint(i) => {
                    p.idp = Some(i);
                    p.idp_raw = Some(ext.value);
                }
                CrlExtension::AuthorityKeyIdentifier(_) => p.aki_raw = Some(ext.value),
                CrlExtension::FreshestCrl(f) => {
                    p.has_freshest = true;
                    p.freshest = Some(f);
                }
                CrlExtension::IssuerAltName(_) | CrlExtension::AuthorityInfoAccess(_) => {}
                _ if ext.critical => return None,
                _ => {}
            }
        }
        for entry in &crl.tbs.revoked {
            for e in &entry.extensions {
                let Extension::Parsed(ext) = e else {
                    return None;
                };
                match CrlEntryExtension::decode(&ext, policy).ok()? {
                    CrlEntryExtension::ReasonCode(r) => {
                        p.has_remove_from_crl |= r == CrlReason::RemoveFromCrl;
                    }
                    CrlEntryExtension::CertificateIssuer(_) => p.has_certificate_issuer = true,
                    CrlEntryExtension::InvalidityDate(_)
                    | CrlEntryExtension::HoldInstructionCode(_) => {}
                    _ if ext.critical => return None,
                    _ => {}
                }
            }
        }
        // A certificateIssuer entry extension belongs to an indirect CRL (5.3.3). In any other CRL an entry's
        // attribution would be ambiguous: not usable.
        if p.has_certificate_issuer && !p.idp.is_some_and(|i| i.indirect_crl) {
            return None;
        }
        Some(p)
    }

    pub(crate) const fn is_delta(&self) -> bool {
        self.delta_base.is_some()
    }

    pub(crate) fn indirect(&self) -> bool {
        self.idp.is_some_and(|i| i.indirect_crl)
    }

    /// `thisUpdate <= time <= nextUpdate`; a CRL with no `nextUpdate` is never current (RFC 5280 5.1.2.5 paragraph 2
    /// leaves that unspecified, so it is not used).
    pub(crate) fn current_at(&self, time: i64) -> bool {
        self.crl.tbs.this_update.unix <= time
            && self.crl.tbs.next_update.is_some_and(|n| time <= n.unix)
    }

    /// `thisUpdate` is not after the time.
    pub(crate) fn started(&self, time: i64) -> bool {
        self.crl.tbs.this_update.unix <= time
    }
}

pub(crate) fn cmp_number(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn reasons_of(bits: &BitString<'_>) -> u16 {
    let mut m = 0u16;
    for i in 1..=8usize {
        if bits.bit(i) == Some(true) {
            m |= 1 << i;
        }
    }
    m
}

/// Two general names are the same name: directory names by the RFC 5280 7.1 match, anything else by identical
/// content (RFC 5280 5.2.5 paragraph 5: the identical encoding is used in the certificate and the CRL). A name
/// comparison outside the supported subset is "not the same".
fn same_general_name(a: &GeneralName<'_>, b: &GeneralName<'_>) -> bool {
    match (a, b) {
        (GeneralName::DirectoryName(x), GeneralName::DirectoryName(y)) => {
            names::dn_matches(*x, *y).unwrap_or(false)
        }
        _ => a == b,
    }
}

fn any_common_name(a: &GeneralNames<'_>, b: &GeneralNames<'_>) -> bool {
    a.iter()
        .any(|x| b.iter().any(|y| same_general_name(&x, &y)))
}

fn names_include_dn(set: &GeneralNames<'_>, dn: Name<'_>) -> bool {
    set.iter().any(|g| match g {
        GeneralName::DirectoryName(n) => names::dn_matches(n, dn).unwrap_or(false),
        _ => false,
    })
}

/// The facts about the certificate being checked, decoded once.
pub(crate) struct Subject<'c> {
    pub(crate) issuer: Name<'c>,
    serial: &'c [u8],
    is_ca: bool,
    pub(crate) dps: Option<Vec<DistributionPoint<'c>>>,
    issuer_alt: Option<GeneralNames<'c>>,
    pub(crate) has_freshest: bool,
}

impl<'c> Subject<'c> {
    /// The facts about `cert` that 6.3.3 looks at, or `None` when one cannot be read.
    pub(crate) fn read(cert: &CertView<'c>, policy: &Policy) -> Option<Self> {
        let full = x509kit::read_with(cert.der(), policy).ok()?;
        let is_ca = match cert.decoded(oids::BASIC_CONSTRAINTS).ok()? {
            None => false,
            Some((_, Decoded::BasicConstraints(bc))) => bc.ca,
            Some(_) => return None,
        };
        let dps = match cert.decoded(oids::CRL_DISTRIBUTION_POINTS).ok()? {
            None => None,
            Some((_, Decoded::CrlDistributionPoints(d))) => Some(d.iter().collect()),
            Some(_) => return None,
        };
        let issuer_alt = match cert.decoded(oids::ISSUER_ALT_NAME).ok()? {
            None => None,
            Some((_, Decoded::IssuerAltName(n))) => Some(n),
            Some(_) => return None,
        };
        let has_freshest = cert.extension(oids::FRESHEST_CRL).ok()?.is_some();
        Some(Self {
            issuer: cert.issuer(),
            serial: full.tbs.serial_number,
            is_ca,
            dps,
            issuer_alt,
            has_freshest,
        })
    }
}

/// The checking of one certificate: the state variables of RFC 5280 6.3.2.
struct Run<'r, 'a, 'c> {
    checker: &'r CrlChecker<'a>,
    index: usize,
    time: i64,
    cert: &'r CertView<'c>,
    prepared: Vec<Option<Prepared<'a>>>,
    /// Per CRL input, the signer once resolved.
    signers: Vec<Slot<'a>>,
    delta_missing: bool,
    applicable: bool,
}

struct Signer<'a> {
    key: WorkingKey<'a>,
}

enum Slot<'a> {
    Unresolved,
    Unusable,
    Ready(Signer<'a>),
}

impl<'r, 'a, 'c> Run<'r, 'a, 'c> {
    fn new(checker: &'r CrlChecker<'a>, index: usize, cert: &'r CertView<'c>, time: i64) -> Self {
        let policy = checker.inputs.read_policy;
        let prepared = checker
            .crls
            .crls
            .iter()
            .map(|c| Prepared::read(c.der, &policy))
            .collect();
        let signers = (0..checker.crls.crls.len())
            .map(|_| Slot::Unresolved)
            .collect();
        Self {
            checker,
            index,
            time,
            cert,
            prepared,
            signers,
            delta_missing: false,
            applicable: false,
        }
    }

    fn subject(&self) -> Option<Subject<'c>> {
        Subject::read(self.cert, &self.checker.inputs.read_policy)
    }

    /// RFC 5280 6.3.3.
    fn assess(&mut self) -> Assessment {
        let Some(subject) = self.subject() else {
            return Assessment::Undetermined(Cause::CertificateUnusable);
        };
        let mut reasons_mask = 0u16;
        // The distribution points of the certificate, then the assumed one (6.3.3 paragraph 35).
        let dp_count = subject.dps.as_ref().map_or(0, Vec::len);
        for d in 0..=dp_count {
            let dp = subject.dps.as_ref().and_then(|v| v.get(d));
            for k in 0..self.prepared.len() {
                if reasons_mask == ALL_REASONS {
                    break;
                }
                let Some(found) = self.one_crl(k, &subject, dp, reasons_mask) else {
                    continue;
                };
                if let Some(reason) = found.status {
                    return Assessment::Revoked(reason);
                }
                reasons_mask |= found.interim;
            }
            if reasons_mask == ALL_REASONS {
                return Assessment::NotRevoked;
            }
        }
        if self.delta_missing {
            Assessment::Undetermined(Cause::DeltaRequired)
        } else if self.applicable {
            Assessment::Undetermined(Cause::ReasonsNotCovered)
        } else {
            Assessment::Undetermined(Cause::NoApplicableCrl)
        }
    }

    /// Steps (a) to (l) for the complete CRL `k` against `dp` (`None` is the assumed distribution point). `None`
    /// when the CRL is skipped.
    fn one_crl(
        &mut self,
        k: usize,
        subject: &Subject<'c>,
        dp: Option<&DistributionPoint<'c>>,
        reasons_mask: u16,
    ) -> Option<Found> {
        let time = self.time;
        let use_deltas = self.checker.use_deltas;
        let p = self.prepared[k].as_ref()?;
        if p.is_delta() || !p.started(time) || p.crl.tbs.next_update.is_none() {
            return None;
        }
        // (a): a CRL past nextUpdate is replaced by a delta only; otherwise it is stale and unusable.
        let stale = !p.current_at(time);
        let wants_delta = use_deltas && (subject.has_freshest || p.has_freshest);
        if stale && !wants_delta {
            return None;
        }
        // (b) issuer and scope.
        if !in_scope(p, subject, dp) {
            return None;
        }
        // (d) interim_reasons_mask, (e).
        let idp_reasons = p
            .idp
            .and_then(|i| i.only_some_reasons.as_ref().map(reasons_of));
        let dp_reasons = dp.and_then(|d| d.reasons.as_ref().map(reasons_of));
        let interim = match (idp_reasons, dp_reasons) {
            (Some(a), Some(b)) => a & b,
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => ALL_REASONS,
        };
        if interim & !reasons_mask == 0 {
            return None;
        }
        // A removeFromCRL entry is only meaningful in a delta CRL (5.3.1 paragraph 2): this CRL is not used.
        if p.has_remove_from_crl {
            return None;
        }
        // The CRL is in scope for this certificate; (f) and (g).
        let signer_ok = self.verified_signer(k).is_some();
        let p = self.prepared[k].as_ref()?;
        if !signer_ok || !self.signature_ok(k, p) {
            return None;
        }
        self.applicable = true;
        // The delta CRL, when deltas are in use and the CRL (or certificate) points at them.
        let mut delta_idx = None;
        if use_deltas {
            delta_idx = self.best_delta(k);
            if delta_idx.is_none() && wants_delta {
                // Revoked entries on the complete CRL still stand; "not revoked" cannot be concluded.
                let status = self.entry_status(subject, None, k);
                return match status {
                    Some(s) if s != CrlReason::RemoveFromCrl => Some(Found {
                        status: Some(s),
                        interim,
                    }),
                    _ => {
                        self.delta_missing = true;
                        None
                    }
                };
            }
        }
        // (i), (j), (k).
        let status = self.entry_status(subject, delta_idx, k);
        let status = match status {
            Some(CrlReason::RemoveFromCrl) | None => None,
            Some(r) => Some(r),
        };
        Some(Found { status, interim })
    }

    /// The `cert_status` for the certificate from the delta CRL (step (i)) and then the complete CRL (step (j));
    /// `removeFromCRL` is returned as it stands for the caller to map to UNREVOKED (step (k)).
    fn entry_status(
        &self,
        subject: &Subject<'c>,
        delta: Option<usize>,
        complete: usize,
    ) -> Option<CrlReason> {
        if let Some(p) = delta.and_then(|d| self.prepared[d].as_ref()) {
            if let Some(r) = find_entry(p, subject) {
                return Some(r);
            }
        }
        let p = self.prepared[complete].as_ref()?;
        find_entry(p, subject)
    }

    /// The delta CRL for the complete CRL `k`, if any: RFC 5280 5.2.4 paragraph 7 (a) to (d), 6.3.3 (c) and (h), and
    /// the current delta with the latest `thisUpdate` (5.2.4 paragraph 23).
    fn best_delta(&mut self, k: usize) -> Option<usize> {
        let time = self.time;
        let mut best: Option<usize> = None;
        for d in 0..self.prepared.len() {
            if d == k {
                continue;
            }
            let (Some(c), Some(p)) = (self.prepared[k].as_ref(), self.prepared[d].as_ref()) else {
                continue;
            };
            if !delta_matches(c, p) || !p.current_at(time) {
                continue;
            }
            if let Some(b) = best {
                let bt = self.prepared[b].as_ref()?.crl.tbs.this_update.unix;
                if p.crl.tbs.this_update.unix <= bt {
                    continue;
                }
            }
            // (h): the delta's signature, by the key of the complete CRL's issuer.
            let signer_ok = self.verified_signer(k).is_some();
            let p = self.prepared[d].as_ref()?;
            if signer_ok && self.signature_ok(k, p) {
                best = Some(d);
            }
        }
        best
    }

    /// Step (f): the key that signs CRL `k` and its certificate's `cRLSign` (RFC 10007 4), memoised.
    fn verified_signer(&mut self, k: usize) -> Option<&Signer<'a>> {
        if matches!(self.signers[k], Slot::Unresolved) {
            self.signers[k] = match self.resolve_signer(k) {
                Some(s) => Slot::Ready(s),
                None => Slot::Unusable,
            };
        }
        match &self.signers[k] {
            Slot::Ready(s) => Some(s),
            _ => None,
        }
    }

    fn resolve_signer(&self, k: usize) -> Option<Signer<'a>> {
        let ck = self.checker;
        let input = &ck.crls.crls[k];
        let p = self.prepared[k].as_ref()?;
        let policy = ck.inputs.read_policy;
        let (signer_cert, subject, key): (Option<CertView<'a>>, Name<'a>, WorkingKey<'a>) =
            if input.issuer_path.is_empty() {
                // The CRL is signed by the key that signed the certificate at `index`.
                let mut key = WorkingKey::from_spki(ck.anchor.key());
                let mut last: Option<CertView<'a>> = None;
                for der in &ck.path[..self.index] {
                    let v = CertView::read(der, &policy).ok()?;
                    key = key.handoff(v.spki());
                    last = Some(v);
                }
                if let Some(v) = last {
                    let s = v.subject();
                    (Some(v), s, key)
                } else {
                    let cert = match ck.anchor_certificate {
                        Some(der) => Some(CertView::read(der, &policy).ok()?),
                        None => None,
                    };
                    (cert, ck.anchor.name(), key)
                }
            } else {
                // The issuer's certification path, from the same anchor, revocation included (6.3.3 (f)): the same
                // checker over that path, one level deeper.
                if ck.depth >= MAX_ISSUER_DEPTH {
                    return None;
                }
                let mut inputs = ck.inputs;
                inputs.time = self.time;
                let mut nested = CrlChecker {
                    path: input.issuer_path,
                    depth: ck.depth + 1,
                    ..*ck
                };
                nested.active[usize::from(ck.depth)] = input.issuer_path;
                // A certificate whose own status comes from the CRL it signs (PKITS 4.14.30) would need that CRL
                // validated to validate it: the path being validated by a checker above this one is taken as it
                // stands (its signatures and chain are still verified), and the CRL's entries still revoke it.
                let in_progress = ck.active[..usize::from(ck.depth)].contains(&input.issuer_path);
                let out = if in_progress {
                    validate(
                        input.issuer_path,
                        &ck.anchor,
                        &inputs,
                        ck.verifier,
                        &AssumeNotRevoked,
                    )
                } else {
                    validate(input.issuer_path, &ck.anchor, &inputs, ck.verifier, &nested)
                }
                .ok()?;
                let der = input.issuer_path.last()?;
                let v = CertView::read(der, &policy).ok()?;
                let s = v.subject();
                (Some(v), s, out.working_key)
            };
        // The CRL's issuer is the holder of that certificate.
        if !names::dn_matches(p.crl.tbs.issuer, subject).unwrap_or(false) {
            return None;
        }
        // RFC 10007 4: a v3 CRL issuer certificate has keyUsage with cRLSign. Version 1 and 2 certificates have no
        // extensions and are not checked.
        if let Some(v) = &signer_cert {
            if v.version() == x509kit::Version::V3 {
                match v.decoded(oids::KEY_USAGE) {
                    Ok(Some((_, Decoded::KeyUsage(ku)))) if ku.has(KeyUsageBit::CrlSign) => {}
                    _ => return None,
                }
            }
        }
        Some(Signer { key })
    }

    /// Step (g) and (h): the signature on `p` by the key of CRL `k`'s signer.
    fn signature_ok(&self, k: usize, p: &Prepared<'a>) -> bool {
        let Slot::Ready(signer) = &self.signers[k] else {
            return false;
        };
        let algorithm = p.crl.signature_algorithm;
        if x509kit::oids::is(&algorithm.oid, sig::ID_ALG_UNSIGNED) {
            return false;
        }
        let bits = p.crl.signature_value;
        if bits.unused_bits() != 0 {
            return false;
        }
        // The opt-in algorithm profile: the CRL's signature algorithm and its signer's key (RFC 9881 and the
        // CNSA 2.0 draft §8: a CRL is signed like a certificate).
        let profile = self.checker.inputs.algorithm_profile;
        if profile.check_signature(&algorithm).is_err()
            || profile.check_key(&signer.key.spki, false).is_err()
        {
            return false;
        }
        let request = SignatureRequest {
            key: &signer.key,
            signature_algorithm: algorithm,
            signed: p.crl.tbs_cert_list,
            signature: bits.data(),
        };
        self.checker.verifier.verify(&request) == Verdict::Accepted
    }
}

/// RFC 5280 6.3.3 (b): the issuer and the scope of the complete CRL `p` for the certificate `subject` under the
/// distribution point `dp` (`None` is the assumed distribution point of paragraph 35). Shared with the selection of
/// CRLs from a pool ([`crate::crl_select`]).
pub(crate) fn in_scope(
    p: &Prepared<'_>,
    subject: &Subject<'_>,
    dp: Option<&DistributionPoint<'_>>,
) -> bool {
    let crl_issuer = p.crl.tbs.issuer;
    match dp.and_then(|d| d.crl_issuer.as_ref()) {
        Some(names) => {
            if !names_include_dn(names, crl_issuer) || !p.indirect() {
                return false;
            }
        }
        None => {
            if !names::dn_matches(crl_issuer, subject.issuer).unwrap_or(false) {
                return false;
            }
        }
    }
    if let Some(idp) = &p.idp {
        if idp.only_contains_attribute_certs {
            return false;
        }
        if idp.only_contains_user_certs && subject.is_ca {
            return false;
        }
        if idp.only_contains_ca_certs && !subject.is_ca {
            return false;
        }
        if let Some(idp_name) = &idp.distribution_point {
            if !idp_name_matches(idp_name, dp, subject, crl_issuer) {
                return false;
            }
        }
    }
    true
}

/// RFC 5280 5.2.4 paragraph 7 (a) to (d) and 6.3.3 (c): the delta CRL `d` may be combined with the complete CRL
/// `c` (same issuer, same IDP, same authority key identifier, the complete CRL number at least the delta's
/// `BaseCRLNumber` and below the delta's own number). Currency and signatures are not looked at.
pub(crate) fn delta_matches(c: &Prepared<'_>, d: &Prepared<'_>) -> bool {
    let (Some(base), Some(delta_number), Some(complete_number)) =
        (d.delta_base, d.number, c.number)
    else {
        return false;
    };
    names::dn_matches(d.crl.tbs.issuer, c.crl.tbs.issuer).unwrap_or(false)
        && d.idp_raw == c.idp_raw
        && d.aki_raw == c.aki_raw
        && cmp_number(complete_number, base) != Ordering::Less
        && cmp_number(complete_number, delta_number) == Ordering::Less
}

/// What one CRL contributed.
struct Found {
    /// `Some` when the certificate is revoked by this CRL (after step (k)).
    status: Option<CrlReason>,
    interim: u16,
}

/// The entry for the certificate on `p`, attributed by 5.3.3: the certificate issuer of an entry is the CRL issuer
/// until an entry names another, and then stays that one for the entries after it. The serial number is compared
/// as the encoded integer.
fn find_entry(p: &Prepared<'_>, subject: &Subject<'_>) -> Option<CrlReason> {
    let policy = Policy::LENIENT;
    let mut current: Option<GeneralNames<'_>> = None;
    for entry in &p.crl.tbs.revoked {
        if p.has_certificate_issuer {
            if let Ok(Some(names)) = entry.certificate_issuer(&policy) {
                current = Some(names);
            }
        }
        let issuer_matches = match &current {
            None => names::dn_matches(p.crl.tbs.issuer, subject.issuer).unwrap_or(false),
            Some(n) => names_include_dn(n, subject.issuer),
        };
        if issuer_matches && entry.serial_number == subject.serial {
            return Some(
                entry
                    .reason_code(&policy)
                    .ok()
                    .flatten()
                    .unwrap_or(CrlReason::Unspecified),
            );
        }
    }
    None
}

/// The directory name `dn` is `base` with `fragment` appended (RFC 5280 4.2.1.13 paragraph 6): one more RDN, the
/// leading RDNs matching `base` by the 7.1 rules and the last one encoded identically to the fragment.
fn is_base_plus(dn: Name<'_>, base: Name<'_>, fragment: &Rdn<'_>) -> bool {
    dn.rdns().count() == base.rdns().count() + 1
        && names::dn_within(dn, base).unwrap_or(false)
        && dn.rdns().last().is_some_and(|last| last == *fragment)
}

fn any_directory_name_is_base_plus(
    set: &GeneralNames<'_>,
    base: Name<'_>,
    fragment: &Rdn<'_>,
) -> bool {
    set.iter().any(|g| match g {
        GeneralName::DirectoryName(n) => is_base_plus(n, base, fragment),
        _ => false,
    })
}

/// The name a distribution point's relative name is appended to: the DN in its `cRLIssuer` if it has one (the first
/// directory name), else the certificate issuer.
fn relative_base<'n>(dp: &DistributionPoint<'n>, issuer: Name<'n>) -> Name<'n> {
    dp.crl_issuer
        .as_ref()
        .and_then(|names| {
            names.iter().find_map(|g| match g {
                GeneralName::DirectoryName(n) => Some(n),
                _ => None,
            })
        })
        .unwrap_or(issuer)
}

/// 6.3.3 (b) (2) (i): when the IDP names a distribution point, one of its names matches one of the DP's names, or,
/// with the DP's `distributionPoint` omitted, one of the DP's `cRLIssuer` names. For the assumed distribution point
/// (`dp` is `None`) the names are the certificate issuer and its `issuerAltName` (6.3.3 paragraph 35).
///
/// A `nameRelativeToCRLIssuer` is made a full name by appending it to the CRL issuer's name (4.2.1.13 paragraph 6;
/// for a DP, to the DN in its `cRLIssuer` when it has one) and compared with the other side's directory names; two
/// relative names match when encoded identically.
fn idp_name_matches(
    idp_name: &DistributionPointName<'_>,
    dp: Option<&DistributionPoint<'_>>,
    subject: &Subject<'_>,
    crl_issuer: Name<'_>,
) -> bool {
    use DistributionPointName::{FullName, NameRelativeToCrlIssuer};
    match (idp_name, dp) {
        (FullName(idp), Some(d)) => match &d.distribution_point {
            Some(FullName(names)) => any_common_name(idp, names),
            Some(NameRelativeToCrlIssuer(r)) => {
                any_directory_name_is_base_plus(idp, relative_base(d, subject.issuer), r)
            }
            _ => d
                .crl_issuer
                .as_ref()
                .is_some_and(|names| any_common_name(idp, names)),
        },
        (NameRelativeToCrlIssuer(idp), Some(d)) => match &d.distribution_point {
            Some(NameRelativeToCrlIssuer(r)) => r == idp,
            Some(FullName(names)) => any_directory_name_is_base_plus(names, crl_issuer, idp),
            _ => false,
        },
        (FullName(idp), None) => {
            names_include_dn(idp, subject.issuer)
                || subject
                    .issuer_alt
                    .as_ref()
                    .is_some_and(|alt| any_common_name(idp, alt))
        }
        _ => false,
    }
}

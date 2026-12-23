//! Revocation status as data the caller gives. RFC 5280 6.1.3 (a) (3). No CRL or OCSP response is parsed here.

use crate::reader::CertView;

/// The caller's answer for one certificate at the validation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// Known not to be revoked at the time.
    NotRevoked,
    /// Revoked at or before the time.
    Revoked,
    /// The caller could not find out. A distinct failure; the caller's policy decides whether to map it.
    Unknown,
}

/// The caller's revocation lookup.
pub trait RevocationStatus {
    /// The status of the certificate at path position `index` (0 is the one issued by the anchor) at `time`.
    fn status(&self, index: usize, certificate: &CertView<'_>, time: i64) -> Status;
}

/// A lookup that vouches for everything. Use it only when revocation is checked by other means, and say so.
#[derive(Clone, Copy, Debug, Default)]
pub struct AssumeNotRevoked;

impl RevocationStatus for AssumeNotRevoked {
    fn status(&self, _index: usize, _certificate: &CertView<'_>, _time: i64) -> Status {
        Status::NotRevoked
    }
}

/// What the caller's policy does with "could not find out" (RFC 5280 6.3.3 `UNDETERMINED`, RFC 6960 `unknown`, a
/// stale or absent response). A revoked answer is never softened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum MissingInfo {
    /// Missing or unusable revocation information fails the path ([`Status::Unknown`]). The default whenever a
    /// revocation source is supplied.
    #[default]
    HardFail,
    /// Missing or unusable revocation information is treated as not revoked. The caller accepts the risk.
    SoftFail,
}

impl MissingInfo {
    /// The status the policy gives to information that could not be found.
    #[must_use]
    pub const fn for_undetermined(self) -> Status {
        match self {
            Self::HardFail => Status::Unknown,
            Self::SoftFail => Status::NotRevoked,
        }
    }
}

/// An OCSP `CertStatus` (RFC 6960 2.2: good, revoked, unknown). The caller read it out of a response it verified;
/// this crate parses no OCSP response and checks no OCSP signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspStatus {
    /// `good`.
    Good,
    /// `revoked`, with the reason certificateHold or any other.
    Revoked,
    /// `unknown`.
    Unknown,
}

/// A caller-supplied OCSP answer for one certificate, with its own freshness window.
///
/// The answer applies to the path certificate whose complete DER equals `certificate`. It is used only while it is
/// current at the validation time: `this_update` at or before the time, and the time at or before `next_update`
/// (RFC 6960 4.2.2.1 says a response outside that interval is unreliable). With no `next_update` the responder is
/// saying newer information is always available (RFC 6960 4.2.2.1), so the answer counts only when the caller gives
/// a `max_age` and the time is within `max_age` seconds after `this_update`.
#[derive(Clone, Copy, Debug)]
pub struct OcspRecord<'a> {
    /// The complete DER of the path certificate this answer is about.
    pub certificate: &'a [u8],
    /// The status the responder gave.
    pub status: OcspStatus,
    /// `thisUpdate`, seconds since 1970-01-01T00:00:00Z.
    pub this_update: i64,
    /// `nextUpdate`, when the response has one.
    pub next_update: Option<i64>,
    /// The caller's freshness window in seconds, used only when `next_update` is `None`.
    pub max_age: Option<i64>,
}

impl OcspRecord<'_> {
    /// True when the answer may be used at `time`.
    #[must_use]
    pub fn is_current(&self, time: i64) -> bool {
        if self.this_update > time {
            return false;
        }
        match (self.next_update, self.max_age) {
            (Some(next), _) => time <= next,
            (None, Some(age)) => time.saturating_sub(self.this_update) <= age,
            (None, None) => false,
        }
    }

    /// The answer at `time`: its status while current, [`OcspStatus::Unknown`] otherwise.
    #[must_use]
    pub fn status_at(&self, time: i64) -> OcspStatus {
        if self.is_current(time) {
            self.status
        } else {
            OcspStatus::Unknown
        }
    }
}

/// `id-pkix-ocsp-nocheck`, `{ id-pkix-ocsp 5 }` with `id-pkix-ocsp` = `id-ad-ocsp` = 1.3.6.1.5.5.7.48.1 (RFC 6960
/// 4.2.2.2.1, B.1; RFC 5280 4.2.2, A.1 for the arcs).
pub const ID_PKIX_OCSP_NOCHECK: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 5];

/// RFC 9608 3: a certificate that carries `noRevAvail` and is a CA, or also carries a CRL distribution points, a
/// freshest CRL or an authority information access with an OCSP access method, "is invalid" for the relying party.
///
/// Read through x509kit's profile lint (`NoRevAvailInCa`, `NoRevAvailWithRevocationInfo`). A certificate that has
/// `noRevAvail` and an extension the lint could not decode is treated the same way, because the lint cannot tell
/// whether the undecodable extension is one of those. A certificate without `noRevAvail`, and one whose extension
/// list x509kit could not parse (the skip is not honoured for it either, and it fails 6.1.4 (o) or 6.1.5 (f)), is
/// not reported here.
#[must_use]
pub fn no_rev_avail_misused(cert: &CertView<'_>) -> bool {
    use x509kit::profile::Finding;
    // Only the extension as defined (a DER NULL): any other value is not `noRevAvail`, skips nothing, and the
    // certificate is checked as usual.
    match cert.extension(x509kit::oids::NO_REV_AVAIL) {
        Ok(Some(p)) if p.value == [0x05, 0x00] => {}
        _ => return false,
    }
    let found = cert.profile_findings();
    found.contains(Finding::NoRevAvailInCa)
        || found.contains(Finding::NoRevAvailWithRevocationInfo)
        || found.contains(Finding::MalformedExtension)
}

/// RFC 9608 4: step (a)(3) is skipped when the certificate carries `noRevAvail` or `ocsp-nocheck`.
///
/// Deliberate narrowing, fail closed: the skip is honoured only when the extension value is the DER `NULL` both
/// extensions are defined with (RFC 9608 2, RFC 6960 4.2.2.2.1) and the certificate is not a CA by its
/// `basicConstraints` (RFC 9608 2: the extension MUST NOT be in a CA certificate), and never when x509kit could not
/// parse every extension. Anything else is checked as usual.
#[must_use]
pub fn skips_status_check(cert: &CertView<'_>) -> bool {
    let is_ca = match cert.decoded(x509kit::oids::BASIC_CONSTRAINTS) {
        Ok(None) => false,
        Ok(Some((_, x509kit::Decoded::BasicConstraints(bc)))) => bc.ca,
        _ => return false,
    };
    if is_ca {
        return false;
    }
    let null = |arcs: &[u64]| match cert.extension(arcs) {
        Ok(Some(p)) => p.value == [0x05, 0x00],
        _ => false,
    };
    null(x509kit::oids::NO_REV_AVAIL) || null(ID_PKIX_OCSP_NOCHECK)
}

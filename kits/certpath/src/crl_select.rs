//! Where to get a certificate's CRLs, and which of the CRLs a caller has fetched to use: the part of RFC 5280 6.3.3
//! (a) that needs no I/O. Fetching itself is the caller's (`extras/certpath-fetch` does it over HTTP); this module
//! only says what to ask for and what is still missing.
//!
//! * [`pointers`] lists the URIs of a certificate's `cRLDistributionPoints` (4.2.1.13) and `freshestCRL` (4.2.1.15,
//!   the delta CRL pointers) and [`crl_pointers`] those of a complete CRL's own `freshestCRL` (5.2.6).
//! * [`select`] takes a pool of CRLs (DER, in any order, fetched by anyone) and, for each distribution point of the
//!   certificate, picks the complete CRL and the delta CRL 6.3.3 would use, or says by a typed [`Missing`] what has to
//!   be fetched (or fetched again, because its `nextUpdate` has passed) before the revocation status can be decided.
//!
//! The selection uses the same rules as [`crate::CrlChecker`]: the CRL issuer and scope of 6.3.3 (b) (issuer, IDP
//! distribution point name, user and CA certificate flags), the delta CRL combination of 5.2.4 paragraph 7 and 6.3.3
//! (c) (issuer, IDP, authority key identifier, CRL number against `BaseCRLNumber`), and currency. It verifies no
//! signature: that is the checker's step (f) to (h), which looks at every CRL again, so a CRL selected here can still
//! be refused there, and the caller who fetched what this module asked for hands the whole pool to the checker.
//! `docs/notes/revocation.md` says which choices the text leaves open.

use alloc::vec::Vec;
use core::cmp::Ordering;

use x509kit::extvals::{CrlDistributionPoints, DistributionPoint, DistributionPointName};
use x509kit::{Decoded, GeneralName, Policy, oids};

use crate::crl::{Prepared, Subject, cmp_number, delta_matches, in_scope};
use crate::reader::{CertView, LookupError};

/// A complete CRL or a delta CRL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlKind {
    /// A complete CRL (RFC 5280 5.1).
    Complete,
    /// A delta CRL (RFC 5280 5.2.4).
    Delta,
}

/// Which extension a pointer was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PointerSource {
    /// The certificate's `cRLDistributionPoints` (4.2.1.13): complete CRLs.
    CrlDistributionPoints,
    /// The certificate's `freshestCRL` (4.2.1.15): delta CRLs.
    CertificateFreshestCrl,
    /// The `freshestCRL` of a complete CRL (5.2.6): delta CRLs for that CRL.
    CrlFreshestCrl,
}

/// One URI a CRL can be fetched from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer<'a> {
    /// The `uniformResourceIdentifier`, as encoded (an `IA5String`). Its scheme decides how to fetch it: 4.2.1.13
    /// paragraph 5 names `http`, `ftp` and `ldap`.
    pub uri: &'a str,
    /// What the URI points at.
    pub kind: CrlKind,
    /// The extension it came from.
    pub source: PointerSource,
    /// The position of its distribution point in that extension, from 0. Every URI of one distribution point is the
    /// same CRL by another route (4.2.1.13 paragraph 3).
    pub distribution_point: usize,
    /// The distribution point has a `reasons` field: the CRL covers only those reasons (always `false` for a
    /// `freshestCRL`, where 5.2.6 paragraph 2 says the field is not meaningful).
    pub limited_reasons: bool,
    /// The distribution point has a `cRLIssuer` field: the CRL is issued by another entity than the certificate's
    /// issuer, so it is an indirect CRL (always `false` for a `freshestCRL`).
    pub crl_issuer: bool,
}

/// The URIs a certificate or a CRL points at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pointers<'a> {
    /// The URIs, the distribution points in encoded order and each point's names in encoded order.
    pub uris: Vec<Pointer<'a>>,
    /// How many distribution points name no URI at all (a `directoryName`, a relative name, a point with only a
    /// `cRLIssuer`): nothing here can fetch them (4.2.1.13 paragraph 4 leaves the directory to local configuration).
    pub points_without_uri: usize,
}

impl<'a> Pointers<'a> {
    /// The URIs of one distribution point of one extension, in encoded order.
    pub fn of_point(
        &self,
        source: PointerSource,
        distribution_point: usize,
    ) -> impl Iterator<Item = &Pointer<'a>> {
        self.uris
            .iter()
            .filter(move |p| p.source == source && p.distribution_point == distribution_point)
    }

    /// The URIs of a kind, in encoded order.
    pub fn of_kind(&self, kind: CrlKind) -> impl Iterator<Item = &Pointer<'a>> {
        self.uris.iter().filter(move |p| p.kind == kind)
    }
}

/// Why pointers or a selection could not be made. Fails closed: nothing here is read as "no pointers".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The certificate or CRL has an extension x509kit could not parse, or one of the extensions read here does not
    /// decode: the absence of a pointer is not established.
    Unreadable,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unreadable => "an extension holding distribution points could not be read",
        })
    }
}

impl core::error::Error for Error {}

fn collect<'a>(
    points: &CrlDistributionPoints<'a>,
    kind: CrlKind,
    source: PointerSource,
    out: &mut Pointers<'a>,
) {
    for (i, dp) in points.iter().enumerate() {
        let mut any = false;
        if let Some(DistributionPointName::FullName(names)) = &dp.distribution_point {
            for n in names {
                if let GeneralName::Uri(uri) = n {
                    any = true;
                    out.uris.push(Pointer {
                        uri,
                        kind,
                        source,
                        distribution_point: i,
                        // 5.2.6 paragraph 2: in a freshestCRL only the distribution point field is meaningful.
                        limited_reasons: kind == CrlKind::Complete && dp.reasons.is_some(),
                        crl_issuer: kind == CrlKind::Complete && dp.crl_issuer.is_some(),
                    });
                }
            }
        }
        if !any {
            out.points_without_uri += 1;
        }
    }
}

/// The URIs a certificate's `cRLDistributionPoints` (complete CRLs) and `freshestCRL` (delta CRLs) name, RFC 5280
/// 4.2.1.13 and 4.2.1.15. A certificate with neither extension has no pointers (6.3.3 paragraph 35 then assumes a
/// distribution point named by the issuer, which no URI names).
///
/// # Errors
/// [`Error::Unreadable`] when an extension of the certificate was not parsed or one of these two does not decode.
pub fn pointers<'a>(cert: &CertView<'a>) -> Result<Pointers<'a>, Error> {
    let mut out = Pointers::default();
    match cert.decoded(oids::CRL_DISTRIBUTION_POINTS) {
        Ok(None) => {}
        Ok(Some((_, Decoded::CrlDistributionPoints(d)))) => collect(
            &d,
            CrlKind::Complete,
            PointerSource::CrlDistributionPoints,
            &mut out,
        ),
        Ok(Some(_)) | Err(LookupError::Unparsed | LookupError::Undecodable) => {
            return Err(Error::Unreadable);
        }
    }
    match cert.decoded(oids::FRESHEST_CRL) {
        Ok(None) => {}
        Ok(Some((_, Decoded::FreshestCrl(d)))) => collect(
            &d,
            CrlKind::Delta,
            PointerSource::CertificateFreshestCrl,
            &mut out,
        ),
        Ok(Some(_)) | Err(LookupError::Unparsed | LookupError::Undecodable) => {
            return Err(Error::Unreadable);
        }
    }
    Ok(out)
}

/// The URIs a complete CRL's own `freshestCRL` names: where its delta CRLs are (RFC 5280 5.2.6). The extension MUST
/// NOT be in a delta CRL, so a delta CRL has no pointers here.
///
/// # Errors
/// [`Error::Unreadable`] when the CRL does not read or is not one this crate would use (`docs/notes/revocation.md`).
pub fn crl_pointers<'a>(crl: &'a [u8], policy: &Policy) -> Result<Pointers<'a>, Error> {
    let p = Prepared::read(crl, policy).ok_or(Error::Unreadable)?;
    let mut out = Pointers::default();
    if !p.is_delta() {
        if let Some(f) = &p.freshest {
            collect(f, CrlKind::Delta, PointerSource::CrlFreshestCrl, &mut out);
        }
    }
    Ok(out)
}

/// What a distribution point still lacks before its CRL can decide the certificate's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Missing {
    /// No complete CRL of the pool is in scope for the certificate at this distribution point (issuer, IDP, flags)
    /// and already issued. Fetch one.
    CompleteCrl,
    /// A complete CRL is in scope but its `nextUpdate` has passed (6.3.3 (a) (1)), and no delta CRL can bring it up to
    /// date. Fetch a newer complete CRL.
    CompleteCrlExpired,
    /// Deltas are in use and the certificate or the complete CRL names a `freshestCRL` (6.3.3 (a) (1) (i), (2)), and no
    /// delta CRL of the pool combines with the complete CRL. Fetch the current delta CRL.
    DeltaCrl,
    /// A delta CRL of the pool combines with the complete CRL but its `nextUpdate` has passed. Fetch a newer one.
    DeltaCrlExpired,
}

/// What [`select`] chose for one distribution point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointSelection {
    /// The position of the distribution point in the certificate's `cRLDistributionPoints`, or `None` for the
    /// assumed distribution point of 6.3.3 paragraph 35 when the certificate has none.
    pub distribution_point: Option<usize>,
    /// The index in the pool of the complete CRL chosen.
    pub complete: Option<usize>,
    /// The index in the pool of the delta CRL chosen to update it.
    pub delta: Option<usize>,
    /// What is still lacking, in the order 6.3.3 (a) asks for it. Empty when this point is covered.
    pub missing: Vec<Missing>,
}

/// The choice for every distribution point of one certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// One entry per distribution point of the certificate, in encoded order; a single entry for the assumed
    /// distribution point when it has none.
    pub points: Vec<PointSelection>,
    /// Indices of the pool entries that were not read (not a CRL, or a critical extension this crate does not
    /// process, `docs/notes/revocation.md`): they were ignored.
    pub ignored: Vec<usize>,
}

impl Selection {
    /// True when every distribution point has what it needs. (6.3.3 stops once the reasons are covered, so a caller
    /// can need fewer points than there are; this is the strict reading, every point.)
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.points.iter().all(|p| p.missing.is_empty())
    }

    /// Every `(distribution point, what is lacking)` pair, in order.
    pub fn missing(&self) -> impl Iterator<Item = (Option<usize>, Missing)> + '_ {
        self.points
            .iter()
            .flat_map(|p| p.missing.iter().map(move |m| (p.distribution_point, *m)))
    }

    /// The pool indices chosen (complete and delta CRLs), each once, in increasing order.
    #[must_use]
    pub fn used(&self) -> Vec<usize> {
        let mut v: Vec<usize> = self
            .points
            .iter()
            .flat_map(|p| [p.complete, p.delta])
            .flatten()
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }
}

/// How [`select`] reads.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// RFC 5280 6.3.1 (b) `use-deltas`; the default `true`. With `false` no delta CRL is chosen or asked for.
    pub use_deltas: bool,
    /// How the certificate and the CRLs are read.
    pub policy: Policy,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            use_deltas: true,
            policy: Policy::STRICT,
        }
    }
}

/// Choose, from `pool` (CRLs in DER, as fetched), the CRLs that decide the status of `cert` at `time`, for each of its
/// distribution points, and say what is missing.
///
/// For a distribution point: the complete CRLs in scope (6.3.3 (b)), already issued (`thisUpdate` not after `time`),
/// with a `nextUpdate`, and without `removeFromCRL` entries, are the candidates; a current one is preferred to an
/// expired one, then the higher `cRLNumber`, then the later `thisUpdate`. When deltas are in use and the certificate
/// or the chosen CRL has a `freshestCRL`, the delta CRL is the current one combinable with it (5.2.4 paragraph 7) with
/// the latest `thisUpdate` (5.2.4 paragraph 23). An expired complete CRL stands only with a current delta, as in
/// 6.3.3 (a) (1) (i), and otherwise is [`Missing::CompleteCrlExpired`].
///
/// # Errors
/// [`Error::Unreadable`] when the certificate cannot be read for this purpose.
pub fn select(
    pool: &[&[u8]],
    cert: &CertView<'_>,
    time: i64,
    options: &Options,
) -> Result<Selection, Error> {
    let subject = Subject::read(cert, &options.policy).ok_or(Error::Unreadable)?;
    let mut prepared: Vec<Option<Prepared<'_>>> = Vec::with_capacity(pool.len());
    let mut ignored = Vec::new();
    for (i, der) in pool.iter().enumerate() {
        let p = Prepared::read(der, &options.policy);
        if p.is_none() {
            ignored.push(i);
        }
        prepared.push(p);
    }
    let points: Vec<Option<&DistributionPoint<'_>>> = match &subject.dps {
        Some(list) => list.iter().map(Some).collect(),
        None => alloc::vec![None],
    };
    let mut out = Selection {
        points: Vec::with_capacity(points.len()),
        ignored,
    };
    for (n, dp) in points.iter().enumerate() {
        let index = subject.dps.as_ref().map(|_| n);
        out.points
            .push(select_point(&prepared, &subject, *dp, index, time, options));
    }
    Ok(out)
}

fn select_point(
    prepared: &[Option<Prepared<'_>>],
    subject: &Subject<'_>,
    dp: Option<&DistributionPoint<'_>>,
    index: Option<usize>,
    time: i64,
    options: &Options,
) -> PointSelection {
    let mut sel = PointSelection {
        distribution_point: index,
        complete: None,
        delta: None,
        missing: Vec::new(),
    };
    // The complete CRL: in scope, issued, with a nextUpdate; the best one first.
    let mut best: Option<(usize, &Prepared<'_>)> = None;
    for (k, p) in prepared.iter().enumerate() {
        let Some(p) = p else { continue };
        if p.is_delta()
            || !p.started(time)
            || p.crl.tbs.next_update.is_none()
            || p.has_remove_from_crl
            || !in_scope(p, subject, dp)
        {
            continue;
        }
        if best.is_none_or(|(_, b)| better_complete(p, b, time)) {
            best = Some((k, p));
        }
    }
    let Some((k, c)) = best else {
        sel.missing.push(Missing::CompleteCrl);
        return sel;
    };
    sel.complete = Some(k);
    let wants_delta = options.use_deltas && (subject.has_freshest || c.has_freshest);
    let expired = !c.current_at(time);
    // The delta CRL: current, combinable with the complete CRL, the latest thisUpdate.
    let mut combinable_expired = false;
    if wants_delta {
        for (d, p) in prepared.iter().enumerate() {
            let Some(p) = p else { continue };
            if d == k || !delta_matches(c, p) || !p.started(time) {
                continue;
            }
            if !p.current_at(time) {
                combinable_expired = true;
                continue;
            }
            let later = match sel.delta.and_then(|b| prepared[b].as_ref()) {
                Some(b) => p.crl.tbs.this_update.unix > b.crl.tbs.this_update.unix,
                None => true,
            };
            if later {
                sel.delta = Some(d);
            }
        }
    }
    if expired && sel.delta.is_none() {
        // 6.3.3 (a) (1) (ii): a current complete CRL; and (i) a delta CRL if deltas are in use.
        sel.missing.push(Missing::CompleteCrlExpired);
    }
    if wants_delta && sel.delta.is_none() {
        sel.missing.push(if combinable_expired {
            Missing::DeltaCrlExpired
        } else {
            Missing::DeltaCrl
        });
    }
    sel
}

/// `candidate` is a better complete CRL than `chosen`: current before expired, the higher CRL number, the later
/// `thisUpdate`.
fn better_complete(candidate: &Prepared<'_>, chosen: &Prepared<'_>, time: i64) -> bool {
    let a = candidate.current_at(time);
    let b = chosen.current_at(time);
    if a != b {
        return a;
    }
    let by_number = match (candidate.number, chosen.number) {
        (Some(x), Some(y)) => cmp_number(x, y),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    };
    match by_number {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => candidate.crl.tbs.this_update.unix > chosen.crl.tbs.this_update.unix,
    }
}

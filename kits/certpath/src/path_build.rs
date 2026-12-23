//! Certification path building: from a target certificate, a pool of candidate certificates and the trust anchors to
//! the paths [`crate::validate`] can be asked about. No I/O: the pool is whatever the caller has (the chain a server
//! sent, a local store, certificates fetched from `caIssuers` URIs by `extras/certpath-fetch`), and it is **untrusted**
//! data. A pool certificate is never an anchor and nothing here decides trust; a path is valid only when the
//! caller's validation says so.
//!
//! The method is RFC 4158 (informational; read 2026-12-05, `docs/notes/pathbuild.md`): a depth-first search from the
//! target towards the anchors, one certificate at a time, with **backtracking** (RFC 4158 5.1, the dead end of its
//! figure 14), so that a certificate with several issuers is not given up on at the first.
//!
//! * **Chaining** is the RFC 5280 7.1 name match of the certificate's issuer against the candidate's subject
//!   ([`crate::names::dn_matches_with`], under the caller's [`Inputs::name_options`]). It is what builds the tree
//!   (RFC 4158 3.5 paragraph 3).
//! * **Key identifiers are hints, never eliminations** (RFC 4158 5.3 paragraph 1): among the candidates for one
//!   step, those whose `subjectKeyIdentifier` equals the subordinate's `authorityKeyIdentifier` come first, those
//!   with nothing to compare next, those that differ last. The `authorityCertIssuer` and serial number form is used
//!   only for that ordering, and only as a hint (5.3 paragraph 2). A candidate that cannot match is still tried
//!   last; the signature check of the validation decides.
//! * **Order** at a step: an anchor before an intermediate (the shorter path), then the key identifier evidence, then
//!   a certificate that is valid at the validation time before one that is not, then one that looks like a CA
//!   (`basicConstraints` `cA`, RFC 4158 3.5.1 and 3.5.4) before one that does not, then the caller's order.
//! * **Loops** (RFC 4158 5.2): a certificate is never in a path twice, and neither is a subject name and public key
//!   pair that is already in it (a re-issued certificate of the same CA key would otherwise lead round again).
//! * **Dead ends and failures**: every candidate path that reaches an anchor is handed to the caller's `try_path`
//!   (normally [`crate::validate`], with the revocation lookup of that path); the first that succeeds is returned,
//!   and when none does the failure that got **deepest** (the highest path index, [`crate::Error::index`]; the first
//!   of equals) is returned with the typed reason of the whole search ([`NoPath`]).
//! * **Work is bounded** ([`Limits`]): a depth of 32 certificates (and never more than
//!   [`Inputs::max_path_len`]), at most 4096 pool certificates entered, at most 64 candidate paths handed to
//!   `try_path`. The name comparisons of one search are bounded by the memoised issuer lists, at most one comparison
//!   per ordered pair of certificates and anchors. When a budget runs out the search stops and says so
//!   ([`NotFound::exhausted`]); it never claims there is no path.
//!
//! RFC 4158 8.1 paragraph 5 and 6 (a large key in a spurious certificate costs time when used) is why the
//! signature of a candidate is checked only by `try_path`, after the whole path from the anchor is known: nothing
//! here uses a key.

use alloc::vec::Vec;

use crate::anchor::TrustAnchor;
use crate::inputs::Inputs;
use crate::names::dn_matches_with;
use crate::reader::CertView;
use crate::result::{Error, Reason, Step};
use crate::validity;
use x509kit::{Decoded, oids};

/// The deepest path built: the certificates between the anchor and the target, the target included
/// (`Inputs::max_path_len` is also a limit, the lower of the two applies).
pub const DEFAULT_MAX_DEPTH: usize = 32;
/// The most candidate paths handed to `try_path`.
pub const DEFAULT_MAX_ATTEMPTS: usize = 64;
/// The most pool certificates the search enters, over all its branches.
pub const DEFAULT_MAX_STEPS: usize = 4096;

/// The work budget of one search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most certificates in a path, the target included (default [`DEFAULT_MAX_DEPTH`]).
    pub max_depth: usize,
    /// The most candidate paths handed to the caller (default [`DEFAULT_MAX_ATTEMPTS`]).
    pub max_attempts: usize,
    /// The most times a pool certificate is entered, over the whole search (default [`DEFAULT_MAX_STEPS`]).
    pub max_steps: usize,
}

impl Limits {
    /// The documented defaults.
    pub const DEFAULT: Self = Self {
        max_depth: DEFAULT_MAX_DEPTH,
        max_attempts: DEFAULT_MAX_ATTEMPTS,
        max_steps: DEFAULT_MAX_STEPS,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// One path from an anchor to the target: the certificates in the order [`crate::validate`] takes (the one the anchor
/// issued first, the target last), and the index of the anchor in the slice given to the search.
#[derive(Clone, Debug)]
pub struct Candidate<'a> {
    /// The certificates, the anchor not among them.
    pub certificates: Vec<CertView<'a>>,
    /// The index of the anchor that issued `certificates[0]`.
    pub anchor: usize,
}

impl<'a> Candidate<'a> {
    /// The DER of every certificate, in order: the `path` argument of [`crate::validate`].
    #[must_use]
    pub fn path(&self) -> Vec<&'a [u8]> {
        self.certificates.iter().map(CertView::der).collect()
    }
}

/// Why no path was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoPath {
    /// The target is itself one of the anchors (a path has the anchor outside it).
    TargetIsAnchor,
    /// No path reaches an anchor and the deepest dead end was a certificate no anchor or pool certificate issued.
    NoIssuer {
        /// The position of that certificate counted from the target, which is 0.
        position: usize,
        /// The certificate is self-issued (its issuer is its own subject): a root that is not an anchor.
        self_signed: bool,
    },
    /// Every branch that was not a dead end reached the depth limit first.
    TooLong,
    /// Paths reached an anchor and `try_path` refused every one ([`NotFound::best`] is the deepest failure).
    AllFailed,
    /// A budget of [`Limits`] ran out before any path reached an anchor.
    Exhausted,
}

/// A candidate path `try_path` refused, with what it returned.
#[derive(Clone, Debug)]
pub struct Failure<'a, T> {
    /// The path.
    pub candidate: Candidate<'a>,
    /// The error of the validation.
    pub error: Error,
    /// What `try_path` returned with it.
    pub value: T,
}

/// A search that found a path `try_path` accepted.
#[derive(Clone, Debug)]
pub struct Found<'a, T> {
    /// The path.
    pub candidate: Candidate<'a>,
    /// What `try_path` returned with it.
    pub value: T,
    /// The candidate paths handed to `try_path`, this one included.
    pub attempts: usize,
    /// The pool certificates entered.
    pub steps: usize,
}

/// A search that found none.
#[derive(Clone, Debug)]
pub struct NotFound<'a, T> {
    /// Why.
    pub reason: NoPath,
    /// The failure that got deepest ([`Error::index`] highest, the first of equals), when a path reached an anchor.
    pub best: Option<Failure<'a, T>>,
    /// A budget of [`Limits`] ran out: the search did not look at everything, so the absence of a path is not
    /// established.
    pub exhausted: bool,
    /// The candidate paths handed to `try_path`.
    pub attempts: usize,
    /// The pool certificates entered.
    pub steps: usize,
}

/// What stands in `try_path`'s place when the paths are only listed ([`candidates`]).
const NOT_TRIED: Error = Error {
    step: Step::Inputs,
    index: 0,
    reason: Reason::EmptyPath,
};

/// Search for a path from `target` to one of `anchors` through `pool` and hand every candidate to `try_path`, which
/// returns its verdict (normally the result of [`crate::validate`] over `candidate.path()`) and a value of the
/// caller's (the output, the revocation facts) that comes back with the found path or with the best failure.
///
/// The first candidate whose verdict is `Ok` is returned. `pool` may hold duplicates, the target, or an anchor's
/// certificate: they are ignored. See the module documentation for the order, the loop rule and the budget.
///
/// # Errors
/// [`NotFound`], with the reason and the deepest failure.
pub fn find<'a, T>(
    target: &CertView<'a>,
    pool: &[CertView<'a>],
    anchors: &[TrustAnchor<'a>],
    inputs: &Inputs<'_>,
    limits: &Limits,
    try_path: impl FnMut(&Candidate<'a>) -> (Result<(), Error>, T),
) -> Result<Found<'a, T>, NotFound<'a, T>> {
    if anchors
        .iter()
        .any(|a| a.certificate.is_some_and(|c| c.der() == target.der()))
    {
        return Err(NotFound {
            reason: NoPath::TargetIsAnchor,
            best: None,
            exhausted: false,
            attempts: 0,
            steps: 0,
        });
    }
    // Node 0 is the target, then the distinct pool certificates that are neither the target nor an anchor.
    let mut nodes: Vec<CertView<'a>> = Vec::with_capacity(pool.len() + 1);
    nodes.push(*target);
    for c in pool {
        let known = nodes.iter().any(|n| n.der() == c.der())
            || anchors
                .iter()
                .any(|a| a.certificate.is_some_and(|ac| ac.der() == c.der()));
        if !known {
            nodes.push(*c);
        }
    }
    let mut search = Search {
        issuers: (0..nodes.len()).map(|_| None).collect(),
        nodes,
        anchors,
        inputs,
        depth_limit: limits.max_depth.min(inputs.max_path_len),
        limits: *limits,
        steps: 0,
        attempts: 0,
        exhausted: false,
        dead_end: None,
        best: None,
        found: None,
        try_path,
    };
    let mut chain = alloc::vec![0usize];
    search.walk(&mut chain);
    let Search {
        steps,
        attempts,
        exhausted,
        dead_end,
        best,
        found,
        ..
    } = search;
    if let Some((candidate, value)) = found {
        return Ok(Found {
            candidate,
            value,
            attempts,
            steps,
        });
    }
    let reason = if attempts > 0 {
        NoPath::AllFailed
    } else if exhausted {
        NoPath::Exhausted
    } else {
        match dead_end {
            Some(DeadEnd::TooLong) => NoPath::TooLong,
            Some(DeadEnd::NoIssuer {
                position,
                self_signed,
            }) => NoPath::NoIssuer {
                position,
                self_signed,
            },
            // The target has no issuer in the pool and no anchor: the first dead end, recorded at position 0.
            None => NoPath::NoIssuer {
                position: 0,
                self_signed: false,
            },
        }
    };
    Err(NotFound {
        reason,
        best: best.map(|(candidate, error, value)| Failure {
            candidate,
            error,
            value,
        }),
        exhausted,
        attempts,
        steps,
    })
}

/// Every candidate path from `target` to an anchor, in the order [`find`] would try them, up to the budget: the path
/// building without the validation. The flag is true when a budget ran out, so the list may be incomplete.
#[must_use]
pub fn candidates<'a>(
    target: &CertView<'a>,
    pool: &[CertView<'a>],
    anchors: &[TrustAnchor<'a>],
    inputs: &Inputs<'_>,
    limits: &Limits,
) -> (Vec<Candidate<'a>>, bool) {
    let mut all = Vec::new();
    let result = find(target, pool, anchors, inputs, limits, |c| {
        all.push(c.clone());
        (Err::<(), _>(NOT_TRIED), ())
    });
    let exhausted = match result {
        Ok(_) => false,
        Err(nf) => nf.exhausted,
    };
    (all, exhausted)
}

/// The deepest dead end seen.
#[derive(Clone, Copy)]
enum DeadEnd {
    NoIssuer { position: usize, self_signed: bool },
    TooLong,
}

/// One way to extend a chain: to an anchor (ends the path) or to a pool node (index into `Search::nodes`).
#[derive(Clone, Copy)]
enum Edge {
    Anchor(usize),
    Node(usize),
}

/// The sort key of an issuer: kind, key identifier evidence, outside validity, not a CA, position.
type Rank = (u8, u8, u8, u8, usize);

type Best<'a, T> = Option<(Candidate<'a>, Error, T)>;

struct Search<'s, 'a, T, F> {
    nodes: Vec<CertView<'a>>,
    anchors: &'s [TrustAnchor<'a>],
    inputs: &'s Inputs<'s>,
    limits: Limits,
    depth_limit: usize,
    /// Per node, its ordered issuers, computed once.
    issuers: Vec<Option<Vec<Edge>>>,
    steps: usize,
    attempts: usize,
    exhausted: bool,
    /// The deepest dead end.
    dead_end: Option<DeadEnd>,
    best: Best<'a, T>,
    found: Option<(Candidate<'a>, T)>,
    try_path: F,
}

impl<'a, T, F> Search<'_, 'a, T, F>
where
    F: FnMut(&Candidate<'a>) -> (Result<(), Error>, T),
{
    fn name_matches(&self, subject: x509kit::Name<'_>, issuer: x509kit::Name<'_>) -> bool {
        dn_matches_with(subject, issuer, self.inputs.name_options()).unwrap_or(false)
    }

    /// The anchors and pool nodes that chain to `node`, in the order they are tried.
    fn ordered_issuers(&self, node: usize) -> Vec<Edge> {
        let cert = self.nodes[node];
        let wanted = key_hint(&cert);
        // (kind, evidence, outside validity, not a CA, original position)
        let mut found: Vec<(Rank, Edge)> = Vec::new();
        for (j, a) in self.anchors.iter().enumerate() {
            if self.name_matches(a.name(), cert.issuer()) {
                let evidence = a.certificate.as_ref().map_or(1, |c| evidence(&wanted, c));
                found.push(((0, evidence, 0, 0, j), Edge::Anchor(j)));
            }
        }
        for (k, c) in self.nodes.iter().enumerate().skip(1) {
            if k != node && self.name_matches(c.subject(), cert.issuer()) {
                let outside = u8::from(validity::check(&c.validity(), self.inputs.time).is_err());
                let not_ca = u8::from(!looks_like_ca(c));
                found.push(((1, evidence(&wanted, c), outside, not_ca, k), Edge::Node(k)));
            }
        }
        found.sort_by_key(|(key, _)| *key);
        found.into_iter().map(|(_, e)| e).collect()
    }

    fn edges(&mut self, node: usize) -> Vec<Edge> {
        if self.issuers[node].is_none() {
            let e = self.ordered_issuers(node);
            self.issuers[node] = Some(e);
        }
        self.issuers[node].clone().unwrap_or_default()
    }

    /// True when the loop rule of RFC 4158 5.2 refuses `k` after `chain`.
    fn repeats(&self, chain: &[usize], k: usize) -> bool {
        let c = self.nodes[k];
        chain.iter().any(|&m| {
            let n = self.nodes[m];
            n.der() == c.der()
                || (n.spki().encoding == c.spki().encoding
                    && self.name_matches(n.subject(), c.subject()))
        })
    }

    fn note_dead_end(&mut self, end: DeadEnd) {
        let deeper = match (&self.dead_end, end) {
            (Some(DeadEnd::TooLong), _) => false,
            (Some(DeadEnd::NoIssuer { position, .. }), DeadEnd::NoIssuer { position: p, .. }) => {
                p > *position
            }
            (None, _) | (Some(DeadEnd::NoIssuer { .. }), DeadEnd::TooLong) => true,
        };
        if deeper {
            self.dead_end = Some(end);
        }
    }

    /// Depth first from the last node of `chain`. True when the search is over (a path was found or a budget ran out).
    fn walk(&mut self, chain: &mut Vec<usize>) -> bool {
        let Some(&cur) = chain.last() else {
            return true;
        };
        let mut extended = false;
        for edge in self.edges(cur) {
            match edge {
                Edge::Anchor(j) => {
                    if self.attempts >= self.limits.max_attempts {
                        self.exhausted = true;
                        return true;
                    }
                    extended = true;
                    self.attempts += 1;
                    let candidate = Candidate {
                        certificates: chain.iter().rev().map(|&n| self.nodes[n]).collect(),
                        anchor: j,
                    };
                    let (verdict, value) = (self.try_path)(&candidate);
                    match verdict {
                        Ok(()) => {
                            self.found = Some((candidate, value));
                            return true;
                        }
                        Err(error) => {
                            if self
                                .best
                                .as_ref()
                                .is_none_or(|(_, b, _)| error.index > b.index)
                            {
                                self.best = Some((candidate, error, value));
                            }
                        }
                    }
                }
                Edge::Node(k) => {
                    if chain.len() >= self.depth_limit {
                        self.note_dead_end(DeadEnd::TooLong);
                        continue;
                    }
                    if self.repeats(chain, k) {
                        continue;
                    }
                    if self.steps >= self.limits.max_steps {
                        self.exhausted = true;
                        return true;
                    }
                    extended = true;
                    self.steps += 1;
                    chain.push(k);
                    let stop = self.walk(chain);
                    chain.pop();
                    if stop {
                        return true;
                    }
                }
            }
        }
        if !extended {
            let position = chain.len() - 1;
            let c = self.nodes[cur];
            let self_signed = self.name_matches(c.subject(), c.issuer());
            self.note_dead_end(DeadEnd::NoIssuer {
                position,
                self_signed,
            });
        }
        false
    }
}

/// What a certificate says about its issuer's key: the `keyIdentifier` of its `authorityKeyIdentifier`, and the
/// serial number of the `authorityCertIssuer` form.
struct KeyHint<'a> {
    key_identifier: Option<&'a [u8]>,
    serial: Option<&'a [u8]>,
}

fn key_hint<'a>(cert: &CertView<'a>) -> KeyHint<'a> {
    match cert.decoded(oids::AUTHORITY_KEY_IDENTIFIER) {
        Ok(Some((_, Decoded::AuthorityKeyIdentifier(aki)))) => KeyHint {
            key_identifier: aki.key_identifier,
            serial: aki.authority_cert_serial_number,
        },
        _ => KeyHint {
            key_identifier: None,
            serial: None,
        },
    }
}

/// 0 when the candidate agrees with the hint, 1 when there is nothing to compare, 2 when it differs.
fn evidence(hint: &KeyHint<'_>, candidate: &CertView<'_>) -> u8 {
    if let Some(wanted) = hint.key_identifier {
        return match candidate.decoded(oids::SUBJECT_KEY_IDENTIFIER) {
            Ok(Some((_, Decoded::SubjectKeyIdentifier(have)))) => {
                if have == wanted {
                    0
                } else {
                    2
                }
            }
            _ => 1,
        };
    }
    match hint.serial {
        Some(s) if candidate.serial_number() == s => 0,
        Some(_) => 2,
        None => 1,
    }
}

/// A certificate that can be an intermediate by `basicConstraints`: `cA` true, or no way to tell (a version 1 or 2
/// certificate, which `Inputs::accept_v1_v2_intermediates` may vouch for, or an extension that does not read).
fn looks_like_ca(cert: &CertView<'_>) -> bool {
    match cert.decoded(oids::BASIC_CONSTRAINTS) {
        Ok(Some((_, Decoded::BasicConstraints(bc)))) => bc.ca,
        Ok(None) => cert.version() != x509kit::Version::V3,
        _ => true,
    }
}

//! Certificate policy processing. RFC 5280 6.1.2 (a), (d), (e), (f), 6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j) and
//! 6.1.5 (a), (b), (g), **as updated by RFC 9618**: the `valid_policy_tree` is a `valid_policy_graph` (a directed
//! acyclic graph with one node per policy per depth), and the output is the `user_constrained_policy_set` (with the
//! `authority_constrained_policy_set` and the explicit-policy indicator beside it), never the tree.
//!
//! [`PolicyState`] holds the state variables of 6.1.2 that concern policy: the graph and the counters
//! `explicit_policy`, `policy_mapping` and `inhibit_anyPolicy`. [`PolicyState::process`] is called once per
//! certificate in path order (6.1.3 (d) to (f) and, except for the target, 6.1.4 (a), (b), (h), (i), (j));
//! [`PolicyState::finish`] is the wrap-up (6.1.5 (a), (b), (g) and the outcome paragraph).
//!
//! Cost. The graph is bounded in memory and in work by [`PolicyLimits`]: a path whose graph or whose bookkeeping
//! exceeds a limit fails with [`Reason::PolicyGraphTooLarge`] instead of consuming the memory it asks for. The graph
//! itself grows linearly with the number of policies and mappings per depth (RFC 9618 4.1); edges grow with the
//! product of two adjacent depths at worst.
//!
//! Qualifiers are kept as the raw octets x509kit hands out and are returned only when
//! [`PolicyInputs::collect_qualifiers`] is set; the collection of RFC 9618 5.5 (g) (4) (ii) is skipped otherwise.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use x509kit::extvals::{CertificatePolicies, PolicyQualifierInfo};
use x509kit::extvals_more::Qualifier;
use x509kit::{Decoded, ObjectIdentifier, Policy, oids};

use crate::basic;
use crate::reader::CertView;
use crate::result::{Reason, Step};

/// An object identifier as the contents octets of its DER encoding (X.690 8.19), the form in which policies are
/// compared (the reader accepts only minimal encodings, so equal identifiers have equal octets).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PolicyOid(Vec<u8>);

impl PolicyOid {
    /// The identifier with these arcs, or `None` when they are not an object identifier (fewer than two arcs, a first
    /// arc above 2, or a second arc above 39 under a first arc of 0 or 1: X.690 8.19.4) or a packed value overflows.
    #[must_use]
    pub fn from_arcs(arcs: &[u64]) -> Option<Self> {
        let (&a, rest) = arcs.split_first()?;
        let (&b, rest) = rest.split_first()?;
        if a > 2 || (a < 2 && b > 39) {
            return None;
        }
        let first = a.checked_mul(40)?.checked_add(b)?;
        let mut out = Vec::new();
        for v in core::iter::once(first).chain(rest.iter().copied()) {
            push_subidentifier(&mut out, v);
        }
        Some(Self(out))
    }

    /// The contents octets of the DER encoding (without tag and length).
    #[must_use]
    pub fn contents(&self) -> &[u8] {
        &self.0
    }

    /// True for `anyPolicy` (RFC 5280 4.2.1.4).
    #[must_use]
    pub fn is_any_policy(&self) -> bool {
        Self::from_arcs(oids::ANY_POLICY).is_some_and(|a| a == *self)
    }
}

/// X.690 8.19.2: base 128, most significant group first, bit 8 set on every octet but the last, fewest octets.
fn push_subidentifier(out: &mut Vec<u8>, v: u64) {
    let mut groups = [0u8; 10];
    let mut count = 0;
    let mut rest = v;
    loop {
        groups[count] = u8::try_from(rest & 0x7f).unwrap_or_default();
        count += 1;
        rest >>= 7;
        if rest == 0 {
            break;
        }
    }
    for k in (0..count).rev() {
        out.push(groups[k] | if k > 0 { 0x80 } else { 0 });
    }
}

/// A policy inside the graph: `anyPolicy`, or an identifier borrowed from a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pol<'a> {
    Any,
    Oid(&'a [u8]),
}

fn pol_of<'a>(oid: &ObjectIdentifier<'a>) -> Pol<'a> {
    if oids::is(oid, oids::ANY_POLICY) {
        Pol::Any
    } else {
        Pol::Oid(oid.contents())
    }
}

fn owned(p: Pol<'_>) -> PolicyOid {
    match p {
        Pol::Any => PolicyOid::from_arcs(oids::ANY_POLICY).unwrap_or(PolicyOid(Vec::new())),
        Pol::Oid(b) => PolicyOid(b.to_vec()),
    }
}

/// The user-initial-policy-set of RFC 5280 6.1.1 (c).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserPolicySet<'a> {
    /// The special value any-policy: the user is not concerned about certificate policy.
    Any,
    /// The acceptable policies, each as the arcs of its identifier (must not include `anyPolicy`; an empty set
    /// accepts no policy, so only an `explicit_policy` above zero lets the path succeed).
    Set(&'a [&'a [u64]]),
}

/// Bounds on the policy graph and the work done for it. A limit that is reached fails the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyLimits {
    /// Nodes created over the whole path.
    pub max_nodes: usize,
    /// Parent edges created over the whole path.
    pub max_edges: usize,
    /// Elementary steps (expected-set entries visited, edges scanned) over the whole path.
    pub max_work: u64,
}

impl PolicyLimits {
    /// 20 000 nodes, 1 000 000 edges and 50 000 000 steps: far above any real path (a path of 32 certificates with 100
    /// policies each and a full mapping at every depth stays below them) and low enough that a hostile path fails in
    /// milliseconds and a few megabytes.
    pub const DEFAULT: Self = Self {
        max_nodes: 20_000,
        max_edges: 1_000_000,
        max_work: 50_000_000,
    };
}

/// The policy inputs of RFC 5280 6.1.1 (c), (e), (f), (g), and the output and cost options.
// The four booleans are the RFC's own inputs (c), (e), (f), (g) and the output option: a state machine would hide them.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug)]
pub struct PolicyInputs<'a> {
    /// (c) user-initial-policy-set. Default: any-policy.
    pub user_initial_policy_set: UserPolicySet<'a>,
    /// (e) initial-policy-mapping-inhibit. Default `false`.
    pub initial_policy_mapping_inhibit: bool,
    /// (f) initial-explicit-policy. Default `false`.
    pub initial_explicit_policy: bool,
    /// (g) initial-any-policy-inhibit. Default `false`.
    pub initial_any_policy_inhibit: bool,
    /// Return the qualifiers with each policy of the output sets (RFC 9618 5.5 (g) (4) (ii)). Default `false`.
    pub collect_qualifiers: bool,
    /// The bounds on graph size and work.
    pub limits: PolicyLimits,
}

impl PolicyInputs<'_> {
    /// The defaults named on each field.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            user_initial_policy_set: UserPolicySet::Any,
            initial_policy_mapping_inhibit: false,
            initial_explicit_policy: false,
            initial_any_policy_inhibit: false,
            collect_qualifiers: false,
            limits: PolicyLimits::DEFAULT,
        }
    }
}

impl Default for PolicyInputs<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// A failed policy step: which step and why. The caller adds the path position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyFailure {
    /// The step.
    pub step: Step,
    /// The reason.
    pub reason: Reason,
}

const fn fail(step: Step, reason: Reason) -> PolicyFailure {
    PolicyFailure { step, reason }
}

/// One policy of an output set with its qualifiers (empty unless [`PolicyInputs::collect_qualifiers`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEntry<'a> {
    /// The policy identifier. May be `anyPolicy` in the authority-constrained set.
    pub policy: PolicyOid,
    /// The raw qualifiers (RFC 9618 5.5 (g) (4) (ii)): those of the node, its ancestors and its descendants, each
    /// once.
    pub qualifiers: Vec<PolicyQualifierInfo<'a>>,
}

/// What policy processing returns on success (RFC 9618 5.6 in place of RFC 5280 6.1.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyOutput<'a> {
    /// The `authority_constrained_policy_set` of 6.1.5 (g) (4), ordered by identifier.
    pub authority_constrained: Vec<PolicyEntry<'a>>,
    /// The `user_constrained_policy_set` of 6.1.5 (g) (5), (6), ordered by identifier.
    pub user_constrained: Vec<PolicyEntry<'a>>,
    /// True when `explicit_policy` is zero after 6.1.5 (a) and (b): a policy was required of the path. (This crate's
    /// reading of the X.509 "explicit-policy indicator"; X.509 itself was not available to read.)
    pub explicit_policy_indicator: bool,
}

/// The three counters of 6.1.2 (d), (e), (f).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counters {
    /// `explicit_policy`.
    pub explicit_policy: u64,
    /// `policy_mapping`.
    pub policy_mapping: u64,
    /// `inhibit_anyPolicy`.
    pub inhibit_any_policy: u64,
}

/// How much the processing has used so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GraphStats {
    /// Nodes created.
    pub nodes: usize,
    /// Parent edges created.
    pub edges: usize,
    /// Elementary steps.
    pub work: u64,
}

/// A node as a test or a caller may inspect it (see [`PolicyState::snapshot`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSnapshot {
    /// `valid_policy`.
    pub policy: PolicyOid,
    /// `expected_policy_set`.
    pub expected: Vec<PolicyOid>,
    /// The indexes of the parents among the nodes of the previous depth, as listed in the snapshot.
    pub parents: Vec<usize>,
    /// The number of qualifiers in `qualifier_set` (always 0 unless qualifiers are collected).
    pub qualifier_count: usize,
}

struct Node<'a> {
    policy: Pol<'a>,
    q: usize,
    expected: Vec<Pol<'a>>,
    parents: Vec<usize>,
}

struct Budget {
    limits: PolicyLimits,
    stats: GraphStats,
}

impl Budget {
    fn work(&mut self, n: usize) -> Result<(), PolicyFailure> {
        self.stats.work = self.stats.work.saturating_add(n as u64);
        if self.stats.work > self.limits.max_work {
            return Err(fail(Step::Policy, Reason::PolicyGraphTooLarge));
        }
        Ok(())
    }

    fn node(&mut self, parents: usize) -> Result<(), PolicyFailure> {
        self.stats.nodes += 1;
        self.stats.edges = self.stats.edges.saturating_add(parents);
        self.work(parents + 1)?;
        if self.stats.nodes > self.limits.max_nodes || self.stats.edges > self.limits.max_edges {
            return Err(fail(Step::Policy, Reason::PolicyGraphTooLarge));
        }
        Ok(())
    }
}

/// `levels[d]` holds the nodes of depth `d`.
struct Graph<'a> {
    levels: Vec<Vec<Node<'a>>>,
}

impl<'a> Graph<'a> {
    /// RFC 9618 5.2 (a): one node, `anyPolicy`, no qualifiers, expected `{anyPolicy}`, at depth zero.
    fn initial() -> Self {
        Self {
            levels: vec![vec![Node {
                policy: Pol::Any,
                q: 0,
                expected: vec![Pol::Any],
                parents: Vec::new(),
            }]],
        }
    }

    /// RFC 9618 5.3 (d) (3): delete, repeatedly, every node of the depths below the last that has no child. Only
    /// levels that lose a node are rewritten; the walk stops at the first level that loses none.
    fn prune(&mut self, b: &mut Budget) -> Result<(), PolicyFailure> {
        let Some(top) = self.levels.len().checked_sub(1) else {
            return Ok(());
        };
        for d in (0..top).rev() {
            let edges: usize = self.levels[d + 1].iter().map(|n| n.parents.len()).sum();
            b.work(edges + self.levels[d].len())?;
            let mut has_child = vec![false; self.levels[d].len()];
            for node in &self.levels[d + 1] {
                for &p in &node.parents {
                    has_child[p] = true;
                }
            }
            if has_child.iter().all(|&h| h) {
                break;
            }
            let mut remap = vec![usize::MAX; has_child.len()];
            let mut next = 0;
            for (k, &h) in has_child.iter().enumerate() {
                if h {
                    remap[k] = next;
                    next += 1;
                }
            }
            let old = core::mem::take(&mut self.levels[d]);
            self.levels[d] = old
                .into_iter()
                .zip(&has_child)
                .filter_map(|(n, &h)| h.then_some(n))
                .collect();
            for node in &mut self.levels[d + 1] {
                for p in &mut node.parents {
                    *p = remap[*p];
                }
            }
        }
        Ok(())
    }

    /// RFC 9618 5.3 (d) (1) and (2) for certificate `i`, then (3). Returns false when no node of depth `i` remains
    /// (the graph is then NULL).
    fn expand(
        &mut self,
        b: &mut Budget,
        allow_any_expansion: bool,
        policies: &CertPolicies<'a>,
    ) -> Result<bool, PolicyFailure> {
        let prev = self.levels.len() - 1;
        // Which nodes of depth i-1 expect each policy.
        let mut expecting: BTreeMap<Pol<'a>, Vec<usize>> = BTreeMap::new();
        for (idx, node) in self.levels[prev].iter().enumerate() {
            b.work(node.expected.len() + 1)?;
            for &e in &node.expected {
                expecting.entry(e).or_default().push(idx);
            }
        }
        let any_parent = expecting.get(&Pol::Any).and_then(|v| v.first().copied());
        let mut created: BTreeSet<Pol<'a>> = BTreeSet::new();
        let mut new: Vec<Node<'a>> = Vec::new();
        // (d) (1) (i) and (ii).
        for &(pol, q) in &policies.entries {
            let parents = match expecting.get(&pol) {
                Some(v) if !v.is_empty() => v.clone(),
                _ => match any_parent {
                    Some(a) => vec![a],
                    None => continue,
                },
            };
            b.node(parents.len())?;
            created.insert(pol);
            new.push(Node {
                policy: pol,
                q,
                expected: vec![pol],
                parents,
            });
        }
        // (d) (2).
        if let Some(ap_q) = policies.any_q {
            if allow_any_expansion {
                for (pol, parents) in &expecting {
                    if created.contains(pol) {
                        continue;
                    }
                    b.node(parents.len())?;
                    new.push(Node {
                        policy: *pol,
                        q: ap_q,
                        expected: vec![*pol],
                        parents: parents.clone(),
                    });
                }
            }
        }
        if new.is_empty() {
            return Ok(false);
        }
        self.levels.push(new);
        // (d) (3).
        self.prune(b)?;
        Ok(true)
    }

    /// RFC 9618 5.4 (b) for the last depth `i`. Returns false when no node of depth `i` remains.
    fn map(
        &mut self,
        b: &mut Budget,
        policy_mapping: u64,
        mappings: &BTreeMap<Pol<'a>, Vec<Pol<'a>>>,
    ) -> Result<bool, PolicyFailure> {
        let d = self.levels.len() - 1;
        let mut at: BTreeMap<Pol<'a>, usize> = BTreeMap::new();
        for (k, node) in self.levels[d].iter().enumerate() {
            b.work(1)?;
            at.insert(node.policy, k);
        }
        if policy_mapping > 0 {
            for (id_p, subs) in mappings {
                b.work(subs.len() + 1)?;
                if let Some(&k) = at.get(id_p) {
                    // (b) (1)
                    self.levels[d][k].expected.clone_from(subs);
                } else if let Some(&any_k) = at.get(&Pol::Any) {
                    // (b) (2): a child of the anyPolicy node of depth i-1, with the qualifiers of anyPolicy.
                    let any = &self.levels[d][any_k];
                    let (q, parent) = (any.q, any.parents.first().copied());
                    let Some(parent) = parent else { continue };
                    b.node(1)?;
                    self.levels[d].push(Node {
                        policy: *id_p,
                        q,
                        expected: subs.clone(),
                        parents: vec![parent],
                    });
                }
            }
            Ok(true)
        } else {
            // (b) (3): delete the node of depth i of each issuerDomainPolicy, then prune.
            let doomed: BTreeSet<usize> = mappings
                .keys()
                .filter_map(|id_p| at.get(id_p).copied())
                .collect();
            if !doomed.is_empty() {
                let old = core::mem::take(&mut self.levels[d]);
                self.levels[d] = old
                    .into_iter()
                    .enumerate()
                    .filter_map(|(k, n)| (!doomed.contains(&k)).then_some(n))
                    .collect();
                if self.levels[d].is_empty() {
                    return Ok(false);
                }
                self.prune(b)?;
            }
            Ok(true)
        }
    }
}

/// The certificate policies of one certificate in the form the graph steps use.
struct CertPolicies<'a> {
    /// Each policy other than `anyPolicy` with its qualifier set (an index into the state's qualifier sets).
    entries: Vec<(Pol<'a>, usize)>,
    /// The qualifier set of `anyPolicy` when the extension asserts it.
    any_q: Option<usize>,
}

/// The policy state variables of RFC 5280 6.1.2 and the steps that change them.
pub struct PolicyState<'a> {
    n: usize,
    processed: usize,
    graph: Option<Graph<'a>>,
    counters: Counters,
    qsets: Vec<Vec<PolicyQualifierInfo<'a>>>,
    user: UserSet,
    collect: bool,
    read_policy: Policy,
    budget: Budget,
    target_requires_explicit_zero: bool,
}

enum UserSet {
    Any,
    Set(Vec<PolicyOid>),
}

impl<'a> PolicyState<'a> {
    /// 6.1.2 for a path of `n` certificates: the graph is a single `anyPolicy` node and each counter is 0 when its
    /// initial input is set and `n + 1` otherwise. `read_policy` is the x509kit policy the certificates are read under.
    ///
    /// # Errors
    /// [`Reason::InvalidPolicyInput`] when the user-initial-policy-set holds something that is not an object
    /// identifier or holds `anyPolicy`.
    pub fn new(
        n: usize,
        inputs: &PolicyInputs<'_>,
        read_policy: Policy,
    ) -> Result<Self, PolicyFailure> {
        let user = match inputs.user_initial_policy_set {
            UserPolicySet::Any => UserSet::Any,
            UserPolicySet::Set(list) => {
                let mut out = Vec::with_capacity(list.len());
                for arcs in list {
                    match PolicyOid::from_arcs(arcs) {
                        Some(o) if !o.is_any_policy() => out.push(o),
                        _ => return Err(fail(Step::Inputs, Reason::InvalidPolicyInput)),
                    }
                }
                UserSet::Set(out)
            }
        };
        let start = |inhibited: bool| if inhibited { 0 } else { n as u64 + 1 };
        Ok(Self {
            n,
            processed: 0,
            graph: Some(Graph::initial()),
            counters: Counters {
                explicit_policy: start(inputs.initial_explicit_policy),
                policy_mapping: start(inputs.initial_policy_mapping_inhibit),
                inhibit_any_policy: start(inputs.initial_any_policy_inhibit),
            },
            qsets: vec![Vec::new()],
            user,
            collect: inputs.collect_qualifiers,
            read_policy,
            budget: Budget {
                limits: inputs.limits,
                stats: GraphStats::default(),
            },
            target_requires_explicit_zero: false,
        })
    }

    /// The counters now.
    #[must_use]
    pub const fn counters(&self) -> Counters {
        self.counters
    }

    /// True when the graph is NULL.
    #[must_use]
    pub const fn graph_is_null(&self) -> bool {
        self.graph.is_none()
    }

    /// What has been used so far.
    #[must_use]
    pub const fn stats(&self) -> GraphStats {
        self.budget.stats
    }

    /// The graph by depth, or `None` when it is NULL.
    #[must_use]
    pub fn snapshot(&self) -> Option<Vec<Vec<NodeSnapshot>>> {
        let g = self.graph.as_ref()?;
        Some(
            g.levels
                .iter()
                .map(|level| {
                    level
                        .iter()
                        .map(|n| NodeSnapshot {
                            policy: owned(n.policy),
                            expected: n.expected.iter().map(|&e| owned(e)).collect(),
                            parents: n.parents.clone(),
                            qualifier_count: self.qsets[n.q].len(),
                        })
                        .collect()
                })
                .collect(),
        )
    }

    /// Process the next certificate of the path: 6.1.3 (d), (e), (f) and, when it is not the target, 6.1.4 (a), (b),
    /// (h), (i), (j). `self_issued` is whether the certificate is self-issued (RFC 5280 6.1); it is read for
    /// certificates before the target only. This is [`PolicyState::process_basic`] followed by
    /// [`PolicyState::prepare_counters`]; the entry point calls the two apart so that 6.1.4 (c) to (g) run between
    /// them, as in the figure 2 order.
    ///
    /// # Errors
    /// [`Reason::PolicyRequired`] (6.1.3 (f)), [`Reason::PolicyMappingAnyPolicy`] (6.1.4 (a)),
    /// [`Reason::DuplicatePolicy`], [`Reason::PolicyGraphTooLarge`], an extension reading reason, or
    /// [`Reason::PolicyStepOrder`] when called more than `n` times.
    pub fn process(&mut self, cert: &CertView<'a>, self_issued: bool) -> Result<(), PolicyFailure> {
        self.process_basic(cert, self_issued)?;
        self.prepare_counters(cert, self_issued)
    }

    /// 6.1.3 (d), (e), (f) and, when the certificate is not the target, 6.1.4 (a) and (b) (the mappings). Counts one
    /// certificate; call [`PolicyState::prepare_counters`] for it after 6.1.4 (g).
    ///
    /// # Errors
    /// As for [`PolicyState::process`].
    pub fn process_basic(
        &mut self,
        cert: &CertView<'a>,
        self_issued: bool,
    ) -> Result<(), PolicyFailure> {
        if self.processed >= self.n {
            return Err(fail(Step::Policy, Reason::PolicyStepOrder));
        }
        self.processed += 1;
        let last = self.processed == self.n;
        let policies = self.read_certificate_policies(cert)?;
        let constraints = match lookup(cert, oids::POLICY_CONSTRAINTS)? {
            Some((_, Decoded::PolicyConstraints(pc))) => Some(pc),
            _ => None,
        };
        // 6.1.3 (d), (e): a missing extension nulls the graph; a NULL graph stays NULL.
        match &policies {
            None => self.graph = None,
            Some(p) => {
                if let Some(mut g) = self.graph.take() {
                    let allow = self.counters.inhibit_any_policy > 0 || (!last && self_issued);
                    if g.expand(&mut self.budget, allow, p)? {
                        self.graph = Some(g);
                    }
                }
            }
        }
        // 6.1.3 (f)
        if self.counters.explicit_policy == 0 && self.graph.is_none() {
            return Err(fail(Step::Policy, Reason::PolicyRequired));
        }
        if last {
            self.target_requires_explicit_zero =
                constraints.is_some_and(|c| c.require_explicit_policy == Some(0));
            return Ok(());
        }
        let mappings = match lookup(cert, oids::POLICY_MAPPINGS)? {
            Some((_, Decoded::PolicyMappings(pm))) => {
                let mut by_issuer: BTreeMap<Pol<'a>, Vec<Pol<'a>>> = BTreeMap::new();
                for pair in &pm {
                    let (id_p, subject) = (
                        pol_of(&pair.issuer_domain_policy),
                        pol_of(&pair.subject_domain_policy),
                    );
                    // 6.1.4 (a): anyPolicy neither as issuerDomainPolicy nor as subjectDomainPolicy. Checked
                    // whether or not the graph is NULL: the certificate is malformed either way.
                    if id_p == Pol::Any || subject == Pol::Any {
                        return Err(fail(Step::Policy, Reason::PolicyMappingAnyPolicy));
                    }
                    let subs = by_issuer.entry(id_p).or_default();
                    if !subs.contains(&subject) {
                        subs.push(subject);
                    }
                }
                Some(by_issuer)
            }
            _ => None,
        };
        // 6.1.4 (b)
        if let Some(m) = &mappings {
            if let Some(mut g) = self.graph.take() {
                if g.map(&mut self.budget, self.counters.policy_mapping, m)? {
                    self.graph = Some(g);
                }
            }
        }
        Ok(())
    }

    /// 6.1.4 (h), (i), (j) for the certificate [`PolicyState::process_basic`] last processed: decrement the counters
    /// (unless self-issued) and lower them by `policyConstraints` and `inhibitAnyPolicy`. Nothing for the target.
    ///
    /// # Errors
    /// An extension reading reason, or [`Reason::PolicyStepOrder`] when no certificate has been processed.
    pub fn prepare_counters(
        &mut self,
        cert: &CertView<'a>,
        self_issued: bool,
    ) -> Result<(), PolicyFailure> {
        if self.processed == 0 {
            return Err(fail(Step::Policy, Reason::PolicyStepOrder));
        }
        if self.processed == self.n {
            return Ok(());
        }
        let constraints = match lookup(cert, oids::POLICY_CONSTRAINTS)? {
            Some((_, Decoded::PolicyConstraints(pc))) => Some(pc),
            _ => None,
        };
        // 6.1.4 (h)
        if !self_issued {
            for c in [
                &mut self.counters.explicit_policy,
                &mut self.counters.policy_mapping,
                &mut self.counters.inhibit_any_policy,
            ] {
                *c = c.saturating_sub(1);
            }
        }
        // 6.1.4 (i)
        if let Some(pc) = constraints {
            if let Some(r) = pc.require_explicit_policy {
                self.counters.explicit_policy = self.counters.explicit_policy.min(r);
            }
            if let Some(m) = pc.inhibit_policy_mapping {
                self.counters.policy_mapping = self.counters.policy_mapping.min(m);
            }
        }
        // 6.1.4 (j)
        if let Some((_, Decoded::InhibitAnyPolicy(ia))) = lookup(cert, oids::INHIBIT_ANY_POLICY)? {
            self.counters.inhibit_any_policy = self.counters.inhibit_any_policy.min(ia.skip_certs);
        }
        Ok(())
    }

    fn read_certificate_policies(
        &mut self,
        cert: &CertView<'a>,
    ) -> Result<Option<CertPolicies<'a>>, PolicyFailure> {
        let Some((critical, Decoded::CertificatePolicies(cp))) =
            lookup(cert, oids::CERTIFICATE_POLICIES)?
        else {
            return Ok(None);
        };
        self.certificate_policies(critical, &cp).map(Some)
    }

    fn certificate_policies(
        &mut self,
        critical: bool,
        cp: &CertificatePolicies<'a>,
    ) -> Result<CertPolicies<'a>, PolicyFailure> {
        let mut seen: BTreeSet<Pol<'a>> = BTreeSet::new();
        let mut out = CertPolicies {
            entries: Vec::new(),
            any_q: None,
        };
        for info in cp {
            self.budget.work(1)?;
            let pol = pol_of(&info.policy_identifier);
            // 4.2.1.4 paragraph 1: a policy OID MUST NOT appear more than once.
            if !seen.insert(pol) {
                return Err(fail(Step::Policy, Reason::DuplicatePolicy));
            }
            let mut set = Vec::new();
            for q in info.qualifiers() {
                if critical {
                    // 4.2.1.4 paragraph 3: a critical extension must be interpreted, qualifiers included.
                    match q.typed(&self.read_policy) {
                        Ok(Qualifier::CpsUri(_) | Qualifier::UserNotice(_)) => {}
                        _ => {
                            return Err(fail(
                                Step::Extensions,
                                Reason::UnrecognisedCriticalExtension,
                            ));
                        }
                    }
                }
                if self.collect {
                    self.budget.work(1)?;
                    set.push(q);
                }
            }
            let idx = if self.collect {
                self.qsets.push(set);
                self.qsets.len() - 1
            } else {
                0
            };
            match pol {
                Pol::Any => out.any_q = Some(idx),
                Pol::Oid(_) => out.entries.push((pol, idx)),
            }
        }
        Ok(out)
    }

    /// The wrap-up: 6.1.5 (a), (b), (g) and the outcome paragraph of RFC 9618 5.5.
    ///
    /// # Errors
    /// [`Reason::PolicyRequired`] when `explicit_policy` is zero and the `user_constrained_policy_set` is empty;
    /// [`Reason::PolicyGraphTooLarge`]; [`Reason::PolicyStepOrder`] when the target has not been processed.
    pub fn finish(mut self) -> Result<PolicyOutput<'a>, PolicyFailure> {
        if self.processed != self.n {
            return Err(fail(Step::Policy, Reason::PolicyStepOrder));
        }
        // 6.1.5 (a), (b)
        self.counters.explicit_policy = self.counters.explicit_policy.saturating_sub(1);
        if self.target_requires_explicit_zero {
            self.counters.explicit_policy = 0;
        }
        let authority = self.authority_constrained()?;
        // 6.1.5 (g) (5), (6)
        let user_constrained: BTreeMap<PolicyOid, Vec<PolicyQualifierInfo<'a>>> = match &self.user {
            UserSet::Any => authority.clone(),
            UserSet::Set(list) => {
                let mut kept: BTreeMap<PolicyOid, Vec<PolicyQualifierInfo<'a>>> = authority
                    .iter()
                    .filter(|(p, _)| list.contains(p))
                    .map(|(p, q)| (p.clone(), q.clone()))
                    .collect();
                let any = PolicyOid::from_arcs(oids::ANY_POLICY);
                if let Some(ap_q) = any.and_then(|a| authority.get(&a)) {
                    for p in list {
                        kept.entry(p.clone()).or_insert_with(|| ap_q.clone());
                    }
                }
                kept
            }
        };
        let entries = |m: BTreeMap<PolicyOid, Vec<PolicyQualifierInfo<'a>>>| {
            m.into_iter()
                .map(|(policy, qualifiers)| PolicyEntry { policy, qualifiers })
                .collect::<Vec<_>>()
        };
        if self.counters.explicit_policy == 0 && user_constrained.is_empty() {
            return Err(fail(Step::Policy, Reason::PolicyRequired));
        }
        Ok(PolicyOutput {
            authority_constrained: entries(authority),
            user_constrained: entries(user_constrained),
            explicit_policy_indicator: self.counters.explicit_policy == 0,
        })
    }

    /// RFC 9618 5.5 (g) (1) to (4).
    fn authority_constrained(
        &mut self,
    ) -> Result<BTreeMap<PolicyOid, Vec<PolicyQualifierInfo<'a>>>, PolicyFailure> {
        let mut out: BTreeMap<PolicyOid, Vec<PolicyQualifierInfo<'a>>> = BTreeMap::new();
        let Some(g) = self.graph.as_ref() else {
            return Ok(out);
        };
        let mut selected: Vec<(usize, usize)> = Vec::new();
        for (d, level) in g.levels.iter().enumerate().skip(1) {
            self.budget.work(level.len())?;
            for (k, node) in level.iter().enumerate() {
                let sole_any_parent =
                    node.parents.len() == 1 && g.levels[d - 1][node.parents[0]].policy == Pol::Any;
                if (node.policy != Pol::Any && sole_any_parent)
                    || (node.policy == Pol::Any && d == self.n)
                {
                    selected.push((d, k));
                }
            }
        }
        for &(d, k) in &selected {
            let node = &g.levels[d][k];
            let entry = out.entry(owned(node.policy)).or_default();
            if self.collect {
                let found = collect_qualifiers(g, &self.qsets, &mut self.budget, d, k)?;
                for q in found {
                    if !entry.contains(&q) {
                        entry.push(q);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// The qualifiers of the node at depth `d`, position `k`, of its ancestors and of its descendants.
fn collect_qualifiers<'a>(
    g: &Graph<'a>,
    qsets: &[Vec<PolicyQualifierInfo<'a>>],
    b: &mut Budget,
    d: usize,
    k: usize,
) -> Result<Vec<PolicyQualifierInfo<'a>>, PolicyFailure> {
    let total: usize = g
        .levels
        .iter()
        .map(|l| l.len() + l.iter().map(|n| n.parents.len()).sum::<usize>())
        .sum();
    b.work(total)?;
    let fresh = || -> Vec<Vec<bool>> { g.levels.iter().map(|l| vec![false; l.len()]).collect() };
    // Ancestors: walk the parents.
    let mut up = fresh();
    up[d][k] = true;
    let mut stack = vec![(d, k)];
    while let Some((dd, kk)) = stack.pop() {
        if dd == 0 {
            continue;
        }
        for &p in &g.levels[dd][kk].parents {
            if !up[dd - 1][p] {
                up[dd - 1][p] = true;
                stack.push((dd - 1, p));
            }
        }
    }
    // Descendants: a node of the next depth is a child when it lists the node as a parent, so sweep down the depths.
    let mut down = fresh();
    down[d][k] = true;
    for dd in d..g.levels.len().saturating_sub(1) {
        for (kk, node) in g.levels[dd + 1].iter().enumerate() {
            if node.parents.iter().any(|&p| down[dd][p]) {
                down[dd + 1][kk] = true;
            }
        }
    }
    let mut seen: BTreeMap<(&[u8], &[u8]), PolicyQualifierInfo<'a>> = BTreeMap::new();
    for (dd, level) in g.levels.iter().enumerate() {
        for (kk, node) in level.iter().enumerate() {
            if up[dd][kk] || down[dd][kk] {
                for q in &qsets[node.q] {
                    seen.entry((q.id.contents(), q.qualifier)).or_insert(*q);
                }
            }
        }
    }
    Ok(seen.into_values().collect())
}

/// The extension with these arcs, decoded, mapping a lookup failure to the extension step's reasons.
fn lookup<'a>(
    cert: &CertView<'a>,
    arcs: &[u64],
) -> Result<Option<(bool, Decoded<'a>)>, PolicyFailure> {
    cert.decoded(arcs)
        .map_err(|e| fail(Step::Extensions, basic::extension(e)))
}

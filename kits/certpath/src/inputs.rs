//! The inputs of RFC 5280 6.1.1 that this crate processes, and the state variables of 6.1.2 they initialise
//! ([`PathState`]). The path is a slice of DER certificates, ordered from the one issued by the trust anchor to the
//! target (RFC 5280 6.1.1 (a)); the time is the caller's (6.1.1 (b)).

use alloc::vec::Vec;

use crate::algorithm_profile::AlgorithmProfile;
use crate::anchor::TrustAnchor;
use crate::basic;
use crate::critical::{self, Position};
use crate::name_constraints::{DEFAULT_WORK_LIMIT, NameConstraintState, NameKind};
use crate::names::{NameOptions, TeletexMapping};
use crate::policy::{PolicyInputs, PolicyOid, PolicyState, UserPolicySet};
use crate::reader::CertView;
use crate::result::{Error, Reason, Step};
use crate::sig::WorkingKey;
use crate::trust_anchor_info::{CertPathControls, TrustAnchorInfo};
use x509kit::profile::Finding;
use x509kit::{Decoded, GeneralName, Name, Policy, oids};

/// The upper bound on the path length n when the caller names none.
pub const DEFAULT_MAX_PATH_LEN: usize = 32;

/// An opt-in purpose check on the target certificate. Not part of RFC 5280 section 6; both extensions apply on
/// their own (RFC 5280 4.2.1.12 says an application checks both).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Purpose<'a> {
    /// A key usage bit that must be asserted when the target carries a `keyUsage` extension.
    pub key_usage: Option<x509kit::extvals::KeyUsageBit>,
    /// A key purpose (the arcs of a `KeyPurposeId`) that the target's `extKeyUsage` must name, when it has one.
    pub extended_key_usage: Option<&'a [u64]>,
    /// Accept `anyExtendedKeyUsage` as naming the purpose.
    pub allow_any_extended_key_usage: bool,
}

/// The initial name inputs of RFC 5280 6.1.1 (h) and (i): `initial-permitted-subtrees` and
/// `initial-excluded-subtrees`, each a list of `GeneralName` bases (an `iPAddress` base is an address and a mask, 8 or
/// 32 octets). A type with no permitted base is unrestricted, unless it is named in `permit_no_names_of`, which is the
/// empty permitted set of 6.1.1 (h): any name of that type invalidates the path.
#[derive(Clone, Copy, Debug)]
pub struct NameInputs<'a> {
    /// (h) `initial-permitted-subtrees`.
    pub initial_permitted_subtrees: &'a [GeneralName<'a>],
    /// (i) `initial-excluded-subtrees`.
    pub initial_excluded_subtrees: &'a [GeneralName<'a>],
    /// The name types whose permitted set is empty.
    pub permit_no_names_of: &'a [NameKind],
}

impl NameInputs<'_> {
    /// No initial restriction.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initial_permitted_subtrees: &[],
            initial_excluded_subtrees: &[],
            permit_no_names_of: &[],
        }
    }
}

impl Default for NameInputs<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// `enforceTrustAnchorConstraints` of RFC 5937 3.1. RFC 5280 6.2 paragraph 3 leaves the constraints a self-signed
/// trust anchor certificate carries to the implementation: the default here is to ignore them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnchorConstraints {
    /// The anchor contributes its name and key only.
    #[default]
    Ignore,
    /// Map the constraints of the anchor certificate into the initial inputs, as RFC 5937 3.2 does (the mapping is
    /// [`PathState::initialise`], a function of the inputs and the anchor certificate and nothing else): its name
    /// constraints into the initial subtrees (intersection of the permitted, union of the excluded), its
    /// `certificatePolicies` into the user-initial-policy-set (intersection), the presence of `inhibitAnyPolicy`,
    /// `requireExplicitPolicy` and `inhibitPolicyMapping` into the three initial booleans, and a
    /// `pathLenConstraint` into `max_path_length`. A critical extension the crate does not recognise refuses the path
    /// (RFC 5937 2 paragraph 2). An anchor not taken from a certificate has nothing to map.
    Enforce,
}

/// The caller's inputs besides the path and the anchor.
#[derive(Clone, Copy, Debug)]
pub struct Inputs<'a> {
    /// The validation time, seconds since 1970-01-01T00:00:00Z. No clock is read anywhere in the crate.
    pub time: i64,
    /// The largest path length accepted.
    pub max_path_len: usize,
    /// How strictly x509kit reads each certificate.
    pub read_policy: Policy,
    /// Accept version 1 and 2 certificates as intermediates (the caller vouches they are CAs by out-of-band
    /// means, RFC 5280 6.1.4 (k)). Default `false`.
    pub accept_v1_v2_intermediates: bool,
    /// The policy inputs of RFC 5280 6.1.1 (c), (e), (f), (g) and the limits on the policy graph.
    pub policy: PolicyInputs<'a>,
    /// The opt-in purpose check on the target.
    pub purpose: Purpose<'a>,
    /// The initial name inputs of 6.1.1 (h), (i).
    pub names: NameInputs<'a>,
    /// Whether the constraints of an anchor certificate are mapped into the initial inputs. Default: ignored.
    pub anchor_constraints: AnchorConstraints,
    /// The budget of name matching work for the whole path ([`DEFAULT_WORK_LIMIT`] by default): a path that needs
    /// more is refused with [`Reason::NameConstraintLimit`].
    pub name_work_limit: u64,
    /// What a `TeletexString` in a name means when names are compared for chaining, self-issuance and name
    /// constraints (RFC 4518 2.1 leaves it local): [`TeletexMapping::Refuse`] by default, which fails closed.
    pub teletex_mapping: TeletexMapping,
    /// Opt-in strict profile checks, off by default because real certificates break them (see
    /// [`crate::profile`]): the ASN.1 upper bounds of RFC 5280 Appendix A on the issuer and subject names
    /// ([`Reason::UpperBoundExceeded`]) and the consistency of `authorityKeyIdentifier` with the issuer's
    /// `subjectKeyIdentifier` ([`Reason::KeyIdentifierMismatch`]), and x509kit's profile lint over every certificate
    /// of the path: a finding the lint says is a MUST of RFC 5280 on a conforming CA refuses the path
    /// ([`Reason::ProfileViolation`], [`Step::Profile`]), a SHOULD is a warning in [`crate::Output::warnings`]
    /// ([`crate::profile::disposition`] is the mapping). Not part of RFC 5280 section 6, which asks a validator for
    /// none of this (6.1 checks signatures, validity, names, constraints and policy, not whether the issuer wrote a
    /// conforming certificate), so it is off by default: real certificates break these rules.
    pub strict_profile: bool,
    /// Findings of the profile lint that the strict profile accepts anyway: neither refused nor reported. Only read
    /// when `strict_profile` is set. Empty by default.
    pub profile_waived: &'a [Finding],
    /// Which signature algorithms and public keys the path, and the CRLs checked for it, may use. [`AlgorithmProfile::Any`]
    /// by default; the CNSA 2.0 and CNSA 1.0 profiles refuse a path that uses anything else ([`Reason::AlgorithmNotAllowed`],
    /// [`Reason::KeyNotAllowed`], [`Reason::Cnsa2Profile`], [`Step::Algorithm`]). Not part of RFC 5280 section 6.
    pub algorithm_profile: AlgorithmProfile,
}

impl Inputs<'_> {
    /// Defaults at `time`: strict reading, no purpose check, no v1 or v2 intermediates.
    #[must_use]
    pub const fn new(time: i64) -> Self {
        Self {
            time,
            max_path_len: DEFAULT_MAX_PATH_LEN,
            read_policy: Policy::STRICT,
            accept_v1_v2_intermediates: false,
            policy: PolicyInputs::new(),
            purpose: Purpose {
                key_usage: None,
                extended_key_usage: None,
                allow_any_extended_key_usage: false,
            },
            names: NameInputs::new(),
            anchor_constraints: AnchorConstraints::Ignore,
            name_work_limit: DEFAULT_WORK_LIMIT,
            teletex_mapping: TeletexMapping::Refuse,
            strict_profile: false,
            profile_waived: &[],
            algorithm_profile: AlgorithmProfile::Any,
        }
    }

    /// The local choices of the name comparison these inputs select.
    #[must_use]
    pub const fn name_options(&self) -> NameOptions {
        NameOptions {
            teletex: self.teletex_mapping,
        }
    }
}

/// The state variables of RFC 5280 6.1.2 (with RFC 9618 5.1 for the policy graph), initialised from the inputs and
/// the trust anchor by [`PathState::initialise`]: `valid_policy_graph`, `explicit_policy`, `inhibit_anyPolicy` and
/// `policy_mapping` (in [`PathState::policy`]), `permitted_subtrees` and `excluded_subtrees`
/// ([`PathState::name_constraints`]), `max_path_length`, `working_public_key` with its algorithm and parameters,
/// and `working_issuer_name`.
pub struct PathState<'a> {
    /// 6.1.2 (a), (d), (e), (f): the policy graph and the three counters.
    pub policy: PolicyState<'a>,
    /// 6.1.2 (b), (c): the permitted and excluded subtrees.
    pub name_constraints: NameConstraintState<'a>,
    /// 6.1.2 (g), (h), (i): the working public key, its algorithm and its parameters, from the anchor.
    pub working_key: WorkingKey<'a>,
    /// 6.1.2 (j): the working issuer name, from the anchor.
    pub working_issuer_name: Name<'a>,
    /// 6.1.2 (k): `max_path_length`, `n` unless an anchor constraint lowers it.
    pub max_path_length: usize,
}

/// What the anchor's constraints add to the inputs while [`PathState::initialise`] builds the state: the policy inputs
/// (the three booleans), `max_path_length`, and the policies of the anchor to intersect with the user's set.
struct Mapped<'a> {
    policy_inputs: PolicyInputs<'a>,
    max_path_length: usize,
    anchor_policies: Option<Vec<Vec<u64>>>,
}

impl<'a> Mapped<'a> {
    /// The `CertPathControls` of a `TrustAnchorInfo` (RFC 5914 2.5).
    fn controls(
        &mut self,
        names: &mut NameConstraintState<'a>,
        c: &'a CertPathControls<'a>,
    ) -> Result<(), Reason> {
        if let Some(nc) = c.name_constraints() {
            names.apply_extension(&nc)?;
        }
        if let Some(flags) = c.policy_flags() {
            self.policy_inputs.initial_policy_mapping_inhibit |= flags.inhibit_policy_mapping;
            self.policy_inputs.initial_explicit_policy |= flags.require_explicit_policy;
            self.policy_inputs.initial_any_policy_inhibit |= flags.inhibit_any_policy;
        }
        if let Some(len) = c.path_len_constraint() {
            self.max_path_length = usize::try_from(len).unwrap_or(usize::MAX);
        }
        if let Some(set) = c.policy_set() {
            let any = set
                .iter()
                .any(|arcs| PolicyOid::from_arcs(arcs).is_some_and(|o| o.is_any_policy()));
            if !any {
                self.anchor_policies = Some(set.to_vec());
            }
        }
        Ok(())
    }

    /// The extensions of an anchor certificate (RFC 5937 3.2), except those a control replaces.
    fn certificate(
        &mut self,
        names: &mut NameConstraintState<'a>,
        cert: &CertView<'a>,
        controls: Option<&CertPathControls<'a>>,
    ) -> Result<(), Reason> {
        let has = |f: fn(&CertPathControls<'_>) -> bool| controls.is_some_and(f);
        critical::check(cert, Position::Intermediate)?;
        if !has(|c| c.name_constraints().is_some()) {
            names.apply(cert)?;
        }
        let found = |arcs: &[u64]| cert.decoded(arcs).map_err(basic::extension);
        // The policy flags correspond to both policyConstraints and inhibitAnyPolicy.
        if !has(|c| c.policy_flags().is_some()) {
            if found(oids::INHIBIT_ANY_POLICY)?.is_some() {
                self.policy_inputs.initial_any_policy_inhibit = true;
            }
            if let Some((_, Decoded::PolicyConstraints(pc))) = found(oids::POLICY_CONSTRAINTS)? {
                self.policy_inputs.initial_explicit_policy |= pc.require_explicit_policy.is_some();
                self.policy_inputs.initial_policy_mapping_inhibit |=
                    pc.inhibit_policy_mapping.is_some();
            }
        }
        if !has(|c| c.path_len_constraint().is_some()) {
            if let Some((_, Decoded::BasicConstraints(bc))) = found(oids::BASIC_CONSTRAINTS)? {
                if let Some(len) = bc.path_len_constraint {
                    self.max_path_length = usize::try_from(len).unwrap_or(usize::MAX);
                }
            }
        }
        if !has(|c| c.policy_set().is_some()) {
            if let Some((_, Decoded::CertificatePolicies(cp))) = found(oids::CERTIFICATE_POLICIES)?
            {
                let mut list: Vec<Vec<u64>> = Vec::new();
                let mut any = false;
                for info in &cp {
                    let arcs: Option<Vec<u64>> =
                        info.policy_identifier.arcs().map(|a| a.to_u64()).collect();
                    let arcs = arcs.ok_or(Reason::InvalidPolicyInput)?;
                    any |= PolicyOid::from_arcs(&arcs).is_some_and(|o| o.is_any_policy());
                    list.push(arcs);
                }
                if !any {
                    self.anchor_policies = Some(list);
                }
            }
        }
        Ok(())
    }
}

impl<'a> PathState<'a> {
    /// RFC 5280 6.1.2 for a path of `n` certificates under `inputs` from `anchor`. The step is the only place the
    /// inputs become state; with [`AnchorConstraints::Enforce`] the anchor certificate's constraints are folded into
    /// the inputs here (RFC 5937 3.2) before the state is built.
    ///
    /// # Errors
    /// [`Step::Inputs`] at position 0: [`Reason::InvalidPolicyInput`] for a user-initial-policy-set that is not a set
    /// of policy identifiers; the reasons of [`NameConstraintState::with_initial`] for an initial subtree the matching
    /// rules do not define; with `Enforce`, the reasons of reading the anchor certificate's extensions.
    pub fn initialise(
        n: usize,
        anchor: &TrustAnchor<'a>,
        inputs: &Inputs<'a>,
    ) -> Result<Self, Error> {
        let fail = |step: Step, reason: Reason| Error {
            step,
            index: 0,
            reason,
        };
        let at_inputs = |r: Reason| fail(Step::Inputs, r);
        // 6.1.1 (h), (i) -> 6.1.2 (b), (c).
        let mut name_constraints = NameConstraintState::with_initial(
            inputs.names.initial_permitted_subtrees,
            inputs.names.initial_excluded_subtrees,
        )
        .map_err(at_inputs)?;
        for &kind in inputs.names.permit_no_names_of {
            name_constraints.permit_nothing(kind);
        }
        name_constraints.set_work_limit(inputs.name_work_limit);
        name_constraints.set_name_options(inputs.name_options());
        let mut mapped = Mapped {
            policy_inputs: inputs.policy,
            max_path_length: n,
            anchor_policies: None,
        };
        // RFC 5914 and RFC 5937 2 paragraph 2: the CertPathControls of a TrustAnchorInfo are processed in all cases, whatever
        // `anchor_constraints` says, and an unrecognised critical extension of the information refuses the path.
        let info = anchor.info;
        let controls = info.and_then(TrustAnchorInfo::controls);
        if info.is_some_and(TrustAnchorInfo::has_unrecognised_critical_extension) {
            return Err(at_inputs(Reason::UnrecognisedCriticalExtension));
        }
        if let Some(c) = controls {
            mapped
                .controls(&mut name_constraints, c)
                .map_err(at_inputs)?;
        }
        // RFC 5937 3.2, only when the caller opted in and the anchor came from a certificate. A control replaces the
        // extension it corresponds to (RFC 5914 2.5 paragraph 4: a certificate's extension is enforced "only if there is
        // no corresponding value" in the TrustAnchorInfo).
        if inputs.anchor_constraints == AnchorConstraints::Enforce {
            if let Some(cert) = &anchor.certificate {
                mapped
                    .certificate(&mut name_constraints, cert, controls)
                    .map_err(at_inputs)?;
            }
        }
        let Mapped {
            mut policy_inputs,
            max_path_length,
            anchor_policies,
        } = mapped;
        // The intersection with the user-initial-policy-set, in storage that outlives `PolicyState::new` (which
        // copies what it keeps).
        let kept: Option<Vec<Vec<u64>>> =
            anchor_policies.map(|mine| match policy_inputs.user_initial_policy_set {
                UserPolicySet::Any => mine,
                UserPolicySet::Set(user) => mine
                    .into_iter()
                    .filter(|p| user.contains(&p.as_slice()))
                    .collect(),
            });
        let refs: Vec<&[u64]> = kept.iter().flatten().map(Vec::as_slice).collect();
        if kept.is_some() {
            policy_inputs.user_initial_policy_set = UserPolicySet::Set(&refs);
        }
        let policy = PolicyState::new(n, &policy_inputs, inputs.read_policy)
            .map_err(|f| fail(f.step, f.reason))?;
        Ok(Self {
            policy,
            name_constraints,
            working_key: WorkingKey::from_spki(anchor.key),
            working_issuer_name: anchor.name,
            max_path_length,
        })
    }
}

//! The evaluation: the rules of the other modules combined into one [`Report`] (rows `sb.sig.multi`,
//! `sb.verdict.shape`, `sb.sbat.in-verdict`).
//!
//! Order (UEFI 2.11 32.5.3.3): the mode decides whether policy applies; `dbx` is asked about the image hash and about
//! every present signature before any `db` match can count; `db` is asked for the image hash and for each verified
//! signer chain; shim's SBAT comparison is a separate stage afterwards. A question that could not be asked never turns
//! into `Allowed`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::authorize::{Selection, cert_match, select};
use crate::hash::{HashAlg, find};
use crate::mode::{Enforcement, Modes};
use crate::model::{Database, Image, ImageDigest, Signature};
use crate::revocation::{
    HashPolicy, TimestampFacts, TimestampOutcome, certificate_hits, image_hash_hits, tbs_hash_hits,
    timestamp_rule,
};
use crate::sbat::{self, ImageEntry, LevelEntry, LoaderKind, MissingSection};
use crate::seam::{
    CertificateReader, Failure, Hasher, Outcome, Pkcs7Verifier, SignerResult, TimestampEvidence,
    VerifyRequest, verify_with,
};
use crate::verdict::{Gap, Reason, Rule, Shortfall, Step, Trace, Verdict};

/// The most certificate-table entries evaluated; an image with more is never answered `Allowed`.
pub const MAX_SIGNATURES: usize = 32;
/// The most certificates of one chain evaluated; a longer chain is never answered `Allowed`.
pub const MAX_CHAIN: usize = 32;

/// What the caller's crates supply (D1). Every one is optional; what is missing is reported, never assumed.
#[derive(Clone, Copy, Default)]
pub struct Seam<'a> {
    /// PKCS #7 verification.
    pub verifier: Option<&'a dyn Pkcs7Verifier>,
    /// Certificate field reading.
    pub reader: Option<&'a dyn CertificateReader>,
    /// Hashing, for the To-Be-Signed hashes of `dbx`.
    pub hasher: Option<&'a dyn Hasher>,
}

/// What is known about the image's `.sbat` section.
#[derive(Clone, Copy, Debug)]
pub enum SbatSection<'a> {
    /// The image has no `.sbat` section.
    Missing,
    /// There is a section but it could not be parsed (an error of [`sbat::parse_image`]). Always refused. sbkit
    /// refuses text that is not UTF-8, which is stricter than the parsing rule it follows.
    Unreadable,
    /// The parsed rows.
    Rows(&'a [ImageEntry<'a>]),
}

/// The SBAT inputs.
#[derive(Clone, Copy, Debug)]
pub struct SbatInput<'a> {
    /// The image's `.sbat` section.
    pub image: SbatSection<'a>,
    /// The parsed `SbatLevel` payload. A payload that does not parse has no representation here: do not pass an empty
    /// level for it, treat the image as not checked.
    pub level: &'a [LevelEntry<'a>],
    /// Which loader is modelled (it matters only for a missing section).
    pub loader: LoaderKind,
}

/// Everything one evaluation reads.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// The image's digests and signatures.
    pub image: Image<'a>,
    /// The authorised database.
    pub db: Database<'a>,
    /// The forbidden database.
    pub dbx: Database<'a>,
    /// The timestamp database.
    pub dbt: Database<'a>,
    /// The mode variables.
    pub modes: Modes,
    /// Whether the policy being modelled verifies timestamps (32.5.1: firmware "should").
    pub timestamps_supported: bool,
    /// The SBAT stage's inputs, if it is to run.
    pub sbat: Option<SbatInput<'a>>,
}

/// The SBAT stage's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SbatStage {
    /// No component is revoked (or the level is empty).
    Pass,
    /// The image's generation of a component is below the level's (0 when unparseable).
    Revoked {
        /// The component.
        component: String,
        /// The image's generation.
        image: u16,
        /// The level's generation.
        level: u16,
    },
    /// The image's generation is above the maximum shim accepts.
    AboveMaximum {
        /// The component.
        component: String,
        /// The image's generation.
        image: u16,
    },
    /// The image has no `.sbat` section and this loader refuses that.
    MissingSection,
    /// The image's `.sbat` section could not be parsed.
    Unreadable,
}

/// The answer of [`evaluate`].
#[derive(Clone, Debug)]
pub struct Report {
    /// The answer over both stages.
    pub verdict: Verdict,
    /// The answer of the UEFI stage alone.
    pub uefi: Verdict,
    /// The SBAT stage; `None` when it did not run.
    pub sbat: Option<SbatStage>,
    /// Audit Mode: nothing is enforced and `verdict` is what enforcement would have said.
    pub audit: bool,
    /// The steps, in order.
    pub trace: Trace,
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // four independent facts collected while walking the rules
struct State {
    trace: Trace,
    forbidden: bool,
    authorised: bool,
    needs_verifier: bool,
    blocked: bool,
}

impl State {
    fn step(&mut self, rule: Rule, result: Verdict) {
        self.trace.push(Step::new(rule, result));
    }

    fn could_not_ask(&mut self, rule: Rule, signature: Option<usize>, why: Shortfall) {
        self.trace.push(Step {
            signature,
            ..Step::firmware(rule, Reason::CouldNotAsk(why))
        });
    }

    fn matched(
        &mut self,
        rule: Rule,
        result: Verdict,
        entry: usize,
        owner: [u8; 16],
        signature: Option<usize>,
        chain_index: Option<usize>,
    ) {
        self.trace.push(Step {
            entry: Some(entry),
            owner: Some(owner),
            signature,
            chain_index,
            ..Step::new(rule, result)
        });
    }
}

/// Evaluate one image.
#[must_use]
pub fn evaluate(input: &Input<'_>, seam: &Seam<'_>) -> Report {
    let mut s = State::default();
    let mut audit = false;
    match input.modes.enforcement() {
        Enforcement::Enforced => {}
        Enforcement::AuditReport => audit = true,
        Enforcement::NotEnforced(_) => {
            s.step(Rule::Mode, Verdict::NotEnforced);
            return Report {
                verdict: Verdict::NotEnforced,
                uefi: Verdict::NotEnforced,
                sbat: None,
                audit,
                trace: s.trace,
            };
        }
        Enforcement::Inconsistent(_) => {
            s.could_not_ask(Rule::Mode, None, Shortfall::InconsistentModes);
            return Report {
                verdict: Verdict::FirmwareDefined,
                uefi: Verdict::FirmwareDefined,
                sbat: None,
                audit,
                trace: s.trace,
            };
        }
    }

    image_hashes(input, &mut s);
    if input.image.signatures.len() > MAX_SIGNATURES {
        s.blocked = true;
        s.could_not_ask(Rule::Signature, None, Shortfall::TooManySignatures);
    }
    for (index, signature) in input
        .image
        .signatures
        .iter()
        .take(MAX_SIGNATURES)
        .enumerate()
    {
        one_signature(input, seam, index, signature, &mut s);
    }

    let uefi = if s.forbidden {
        Verdict::Forbidden
    } else if s.needs_verifier {
        Verdict::NeedsVerifier
    } else if s.blocked {
        Verdict::FirmwareDefined
    } else if s.authorised {
        Verdict::Allowed
    } else {
        s.step(Rule::NoMatch, Verdict::NotFound);
        Verdict::NotFound
    };

    let sbat = input.sbat.map(|i| sbat_stage(&i));
    let mut verdict = uefi;
    if let Some(stage) = &sbat {
        let refused = !matches!(stage, SbatStage::Pass);
        s.step(
            Rule::Sbat,
            if refused {
                Verdict::Forbidden
            } else {
                Verdict::Allowed
            },
        );
        if refused {
            verdict = Verdict::Forbidden;
        }
    }
    Report {
        verdict,
        uefi,
        sbat,
        audit,
        trace: s.trace,
    }
}

/// The image-hash questions: `dbx` first, then `db`.
fn image_hashes(input: &Input<'_>, s: &mut State) {
    let digests: &[ImageDigest<'_>] = input.image.digests;
    if digests.is_empty() {
        // Nothing can be compared with a hash entry, so no `dbx` question was answered.
        s.blocked = true;
        s.could_not_ask(Rule::DbxHash, None, Shortfall::NoDigest);
        return;
    }
    let scan = image_hash_hits(input.dbx.hashes, digests, HashPolicy::default());
    for hit in &scan.hits {
        s.forbidden = true;
        s.matched(
            Rule::DbxHash,
            Verdict::Forbidden,
            hit.entry_index,
            hit.owner,
            None,
            None,
        );
    }
    if !scan.problems.is_empty() {
        s.blocked = true;
        s.could_not_ask(Rule::DbxHash, None, Shortfall::DbxHashUnanswerable);
    }
    if input.dbx.unhandled > 0 {
        s.blocked = true;
        s.could_not_ask(Rule::DbxHash, None, Shortfall::UnhandledDatabaseEntries);
    }
    for digest in digests {
        if let Some(hit) = find(input.db.hashes, digest.alg, digest.digest) {
            s.authorised = true;
            s.matched(
                Rule::DbHash,
                Verdict::Allowed,
                hit.index,
                hit.owner,
                None,
                None,
            );
            break;
        }
    }
}

/// One certificate-table entry: what `dbx` says about it, then what `db` says.
fn one_signature(
    input: &Input<'_>,
    seam: &Seam<'_>,
    index: usize,
    sig: &Signature<'_>,
    s: &mut State,
) {
    let dbx_has_certificates =
        !input.dbx.certificates.is_empty() || !input.dbx.revocations.is_empty();
    let note = |s: &mut State, rule, result| {
        s.trace.push(Step {
            signature: Some(index),
            ..Step::new(rule, result)
        });
    };
    if !matches!(
        select(sig.certificate_type, sig.cert_type),
        Selection::Supported(_)
    ) {
        // Unknown or legacy form: its revocation cannot be checked.
        s.could_not_ask(
            Rule::CertificateType,
            Some(index),
            Shortfall::UnknownCertificateType,
        );
        s.blocked |= dbx_has_certificates;
        return;
    }
    let trust: Vec<&[u8]> = input.db.certificates.iter().map(|c| c.der).collect();
    let candidates: Vec<&[u8]> = input.dbx.certificates.iter().map(|c| c.der).collect();
    let timestamp_trust: Vec<&[u8]> = input.dbt.certificates.iter().map(|c| c.der).collect();
    let mut outcome = Outcome::NeedsVerifier;
    let mut used_alg: Option<HashAlg> = None;
    for d in input.image.digests {
        outcome = verify_with(
            seam.verifier,
            &VerifyRequest {
                signature: sig.blob,
                digest: d.digest,
                alg: d.alg,
                trust: &trust,
                candidates: &candidates,
                timestamp_trust: &timestamp_trust,
            },
        );
        used_alg = Some(d.alg);
        if !matches!(outcome, Outcome::Failed(Failure::DigestMismatch)) {
            break;
        }
    }
    let signer = match outcome {
        Outcome::Verified(r) => r,
        Outcome::NeedsVerifier => {
            note(s, Rule::Signature, Verdict::NeedsVerifier);
            // Without a verifier a present signature cannot be matched: it matters if `dbx` could revoke it, or if
            // nothing else authorises the image.
            s.needs_verifier |= dbx_has_certificates || !s.authorised;
            return;
        }
        Outcome::Unsupported(_) => {
            s.could_not_ask(Rule::Signature, Some(index), Shortfall::VerifierUnsupported);
            s.blocked |= dbx_has_certificates || !s.authorised;
            return;
        }
        Outcome::Failed(_) => {
            // With one signature the failure is the verifier's answer; with several, UEFI does not say whether a bad
            // signature blocks the others (docs/sources.md).
            let reason = if input.image.signatures.len() > 1 {
                Reason::LeftToFirmware(Gap::FailingSignatureAmongSeveral)
            } else {
                Reason::CouldNotAsk(Shortfall::VerificationFailed)
            };
            s.trace.push(Step {
                signature: Some(index),
                ..Step::firmware(Rule::Signature, reason)
            });
            s.blocked |= dbx_has_certificates || !s.authorised;
            return;
        }
    };
    if signer.signed_alg.is_some_and(|a| Some(a) != used_alg) {
        s.could_not_ask(
            Rule::Signature,
            Some(index),
            Shortfall::DigestAlgorithmMismatch,
        );
        s.blocked = true;
        return;
    }
    if signer.chain.len() > MAX_CHAIN {
        s.could_not_ask(Rule::Signature, Some(index), Shortfall::ChainTooLong);
        s.blocked = true;
        return;
    }
    if dbx_has_certificates {
        revoked(input, seam, index, &signer, s);
    }
    if let Some(m) = cert_match(&signer, &input.db) {
        s.authorised = true;
        s.matched(
            Rule::DbCertificate,
            Verdict::Allowed,
            m.entry,
            m.owner,
            Some(index),
            Some(m.chain_index),
        );
    }
}

/// The `dbx` certificate rules (32.5.3.3 B and C) for one verified signer chain.
fn revoked(input: &Input<'_>, seam: &Seam<'_>, index: usize, signer: &SignerResult, s: &mut State) {
    let (Some(reader), Some(hasher)) = (seam.reader, seam.hasher) else {
        s.needs_verifier = true;
        s.trace.push(Step {
            signature: Some(index),
            ..Step::new(Rule::DbxTbsHash, Verdict::NeedsVerifier)
        });
        return;
    };
    // The signer certificate is asked about even if the verifier left it out of the chain.
    let mut chain = signer.chain.clone();
    if !signer.signer_cert_der.is_empty() && !chain.contains(&signer.signer_cert_der) {
        chain.push(signer.signer_cert_der.clone());
    }
    let tbs = tbs_hash_hits(reader, hasher, &chain, input.dbx.revocations);
    let certs = certificate_hits(reader, hasher, &chain, input.dbx.certificates);
    let facts = timestamp_facts(input, seam, signer.verified_timestamp.as_ref());
    for hit in &tbs.hits {
        match timestamp_rule(hit.time_of_revocation, &facts) {
            TimestampOutcome::Forbidden(_) => {
                s.forbidden = true;
                s.matched(
                    Rule::DbxTbsHash,
                    Verdict::Forbidden,
                    hit.entry_index,
                    hit.owner,
                    Some(index),
                    Some(hit.chain_index),
                );
            }
            TimestampOutcome::Rescued { .. } => s.matched(
                Rule::Timestamp,
                Verdict::Allowed,
                hit.entry_index,
                hit.owner,
                Some(index),
                Some(hit.chain_index),
            ),
        }
    }
    for hit in &certs.hits {
        s.forbidden = true;
        s.matched(
            Rule::DbxCertificate,
            Verdict::Forbidden,
            hit.entry_index,
            hit.owner,
            Some(index),
            Some(hit.chain_index),
        );
    }
    if !tbs.problems.is_empty() || !certs.problems.is_empty() {
        s.blocked = true;
        s.could_not_ask(
            Rule::DbxTbsHash,
            Some(index),
            Shortfall::DbxCertificateUnanswerable,
        );
    }
}

/// What `dbt` and `dbx` say about the timestamp authority's chain. 32.5.1 wants the timestamp verified against `dbt`
/// **and** `dbx`, so `dbx` is asked about every certificate of that chain by all three of its certificate rules. A
/// chain that is missing, too long, or that `dbx` cannot be asked about counts as forbidden.
fn timestamp_facts(
    input: &Input<'_>,
    seam: &Seam<'_>,
    evidence: Option<&TimestampEvidence>,
) -> TimestampFacts {
    let chain: &[Vec<u8>] = evidence.map_or(&[], |e| &e.tsa_chain);
    let authorised = chain
        .iter()
        .any(|t| input.dbt.certificates.iter().any(|c| c.der == t.as_slice()));
    let forbidden = evidence.is_some() && timestamp_forbidden(input, seam, chain);
    TimestampFacts::from_evidence(input.timestamps_supported, evidence, authorised, forbidden)
}

fn timestamp_forbidden(input: &Input<'_>, seam: &Seam<'_>, chain: &[Vec<u8>]) -> bool {
    if chain.is_empty() || chain.len() > MAX_CHAIN {
        return true;
    }
    if chain
        .iter()
        .any(|t| input.dbx.certificates.iter().any(|c| c.der == t.as_slice()))
    {
        return true;
    }
    let (Some(reader), Some(hasher)) = (seam.reader, seam.hasher) else {
        return true;
    };
    let tbs = tbs_hash_hits(reader, hasher, chain, input.dbx.revocations);
    let certs = certificate_hits(reader, hasher, chain, input.dbx.certificates);
    !(tbs.hits.is_empty()
        && certs.hits.is_empty()
        && tbs.problems.is_empty()
        && certs.problems.is_empty())
}

fn sbat_stage(i: &SbatInput<'_>) -> SbatStage {
    match i.image {
        SbatSection::Unreadable => SbatStage::Unreadable,
        SbatSection::Rows(rows) => match sbat::evaluate(rows, i.level) {
            sbat::Verdict::Pass => SbatStage::Pass,
            sbat::Verdict::Revoked {
                component,
                image,
                level,
            } => SbatStage::Revoked {
                component: component.into(),
                image,
                level,
            },
            sbat::Verdict::AboveMaximum { component, image } => SbatStage::AboveMaximum {
                component: component.into(),
                image,
            },
        },
        SbatSection::Missing => match sbat::evaluate_missing_section(i.level, i.loader) {
            MissingSection::Accepted => SbatStage::Pass,
            MissingSection::Refused => SbatStage::MissingSection,
        },
    }
}

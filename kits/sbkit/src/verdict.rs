//! The verdict and its trace (row `sb.verdict.shape`): the answer and every step that led to it, as data. sbkit formats
//! no text; a caller renders the trace.

use alloc::vec::Vec;

/// The answer. `Allowed` is only ever produced by a db match with no dbx hit (and, for a signature, a verifier).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Authorised by db and not forbidden by dbx.
    Allowed,
    /// Forbidden by dbx (or, in its own stage, SBAT).
    Forbidden,
    /// Neither a hash nor a signature is found in db.
    NotFound,
    /// Secure Boot enforcement is off; policy was not applied.
    NotEnforced,
    /// A certificate question could not be asked because no verifier was supplied.
    NeedsVerifier,
    /// The answer is not `Allowed` and sbkit does not decide it; see the trace. Every [`Step`] with this result carries a
    /// [`Reason`] that says whether UEFI leaves the point to the firmware or sbkit could not ask the question.
    FirmwareDefined,
}

/// The rule a step applied, with its source section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rule {
    /// Mode variables decide whether policy is enforced.
    Mode,
    /// dbx holds the image hash.
    DbxHash,
    /// dbx holds the To-Be-Signed hash of a chain certificate.
    DbxTbsHash,
    /// dbx holds a chain certificate (same issuer, serial and To-Be-Signed hash).
    DbxCertificate,
    /// db holds the image hash.
    DbHash,
    /// db holds a chain certificate.
    DbCertificate,
    /// A timestamp was considered against a revocation time.
    Timestamp,
    /// The signature could not be verified or the verifier lacks a capability.
    Signature,
    /// A certificate-table entry of an unknown or unsupported form.
    CertificateType,
    /// No entry matched.
    NoMatch,
    /// The SBAT stage (shim's rule, not UEFI's).
    Sbat,
}

impl Rule {
    /// The section or source the rule comes from.
    #[must_use]
    pub const fn cite(self) -> &'static str {
        match self {
            Self::Mode => "UEFI 2.11 3.3, 32.3",
            Self::DbxHash => {
                "UEFI 2.11 32.5.3.3 A (SHA-256; other hash types are sbkit's D4 policy)"
            }
            Self::DbxTbsHash => "UEFI 2.11 32.5.3.3 B",
            Self::DbxCertificate => "UEFI 2.11 32.5.3.3 C",
            Self::DbHash => "UEFI 2.11 32.5.3.3 step 3",
            Self::DbCertificate => "UEFI 2.11 32.5.3.3 step 3, 32.2.4.1",
            Self::Timestamp => "UEFI 2.11 32.5.1",
            Self::Signature => "UEFI 2.11 32.2.4",
            Self::CertificateType => "UEFI 2.11 32.2.4.1 Table 32.4",
            Self::NoMatch => "UEFI 2.11 32.5.3.3",
            Self::Sbat => "shim sbat.c (not UEFI policy)",
        }
    }
}

/// Why a step is [`Verdict::FirmwareDefined`]. The two kinds are different statements: one is about UEFI, the other
/// about what the caller gave sbkit. Neither ever allows the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// UEFI leaves this point to the firmware.
    LeftToFirmware(Gap),
    /// UEFI has a rule, but sbkit could not put the question: something was missing or beyond what sbkit handles.
    CouldNotAsk(Shortfall),
}

impl Reason {
    /// The section or source that bears on the reason. For [`Reason::CouldNotAsk`] it is the rule whose question went
    /// unasked, not a claim that UEFI is silent.
    #[must_use]
    pub const fn cite(self) -> &'static str {
        match self {
            Self::LeftToFirmware(g) => g.cite(),
            Self::CouldNotAsk(m) => m.cite(),
        }
    }
}

/// A point UEFI does not decide (recorded in `docs/sources.md`, "What UEFI says and does not say").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gap {
    /// An image has several signatures and one of them fails verification: the text does not say whether a bad but
    /// unused signature blocks the others.
    FailingSignatureAmongSeveral,
}

impl Gap {
    /// The section the gap is in.
    #[must_use]
    pub const fn cite(self) -> &'static str {
        match self {
            Self::FailingSignatureAmongSeveral => {
                "UEFI 2.11 32.2.4 (silent on a failing signature among several; docs/sources.md)"
            }
        }
    }
}

/// What sbkit lacked or could not handle when it could not ask a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Shortfall {
    /// The caller passed no image digest, so no hash entry could be compared.
    NoDigest,
    /// The caller passed no digest of an algorithm that a `dbx` hash entry uses, or an entry was the wrong size.
    DbxHashUnanswerable,
    /// `Database::unhandled` is above zero: the caller could not pass some `dbx` entries.
    UnhandledDatabaseEntries,
    /// A `dbx` certificate question could not be answered (unreadable certificate, hash failure, empty chain, or a
    /// wrong-sized entry).
    DbxCertificateUnanswerable,
    /// More signatures than [`crate::evaluate::MAX_SIGNATURES`].
    TooManySignatures,
    /// A signing chain longer than [`crate::evaluate::MAX_CHAIN`].
    ChainTooLong,
    /// The verifier lacks a capability the signature needs.
    VerifierUnsupported,
    /// The verifier reported that the signature does not verify.
    VerificationFailed,
    /// The signature's signed digest algorithm is not the one sbkit verified with.
    DigestAlgorithmMismatch,
    /// A certificate-table entry of a type sbkit does not read, so its revocation cannot be checked.
    UnknownCertificateType,
    /// The mode variables fit no state of Figure 32.4, so sbkit does not know whether policy applies.
    InconsistentModes,
}

impl Shortfall {
    /// The rule whose question was not asked.
    #[must_use]
    pub const fn cite(self) -> &'static str {
        match self {
            Self::NoDigest | Self::DbxHashUnanswerable | Self::UnhandledDatabaseEntries => {
                Rule::DbxHash.cite()
            }
            Self::DbxCertificateUnanswerable => "UEFI 2.11 32.5.3.3 B, C",
            Self::TooManySignatures
            | Self::ChainTooLong
            | Self::VerifierUnsupported
            | Self::VerificationFailed
            | Self::DigestAlgorithmMismatch => Rule::Signature.cite(),
            Self::UnknownCertificateType => Rule::CertificateType.cite(),
            Self::InconsistentModes => Rule::Mode.cite(),
        }
    }
}

/// One step of the trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// The rule applied.
    pub rule: Rule,
    /// What the step concluded about the image at this point.
    pub result: Verdict,
    /// Which signature of the image (table order), if the step is about one.
    pub signature: Option<usize>,
    /// Which certificate of that signature's chain (0 is the leaf).
    pub chain_index: Option<usize>,
    /// Index of the database entry that matched, within the slice the caller passed.
    pub entry: Option<usize>,
    /// That entry's `SignatureOwner`.
    pub owner: Option<[u8; 16]>,
    /// Why the step is [`Verdict::FirmwareDefined`]; `None` for every other result.
    pub reason: Option<Reason>,
}

impl Step {
    /// A step with only a rule and a result.
    #[must_use]
    pub const fn new(rule: Rule, result: Verdict) -> Self {
        Self {
            rule,
            result,
            signature: None,
            chain_index: None,
            entry: None,
            owner: None,
            reason: None,
        }
    }

    /// A [`Verdict::FirmwareDefined`] step with the reason it is.
    #[must_use]
    pub const fn firmware(rule: Rule, reason: Reason) -> Self {
        Self {
            reason: Some(reason),
            ..Self::new(rule, Verdict::FirmwareDefined)
        }
    }
}

/// The most steps a trace keeps (row `sb.hostile.alloc`); later steps are dropped and [`Trace::truncated`] says so.
pub const MAX_STEPS: usize = 256;

/// The ordered steps, capped. A full trace drops the **latest** steps, which may include the deciding one, so an
/// evaluator keeps its verdict outside the trace and never derives it from [`Trace::steps`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    steps: Vec<Step>,
    truncated: bool,
}

impl Trace {
    /// Append a step unless the cap is reached.
    pub fn push(&mut self, step: Step) {
        if self.steps.len() < MAX_STEPS {
            self.steps.push(step);
        } else {
            self.truncated = true;
        }
    }

    /// The steps kept, in order.
    #[must_use]
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// True when a step was dropped.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}

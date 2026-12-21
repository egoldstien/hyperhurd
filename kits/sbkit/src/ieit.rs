//! Image Execution Information actions (UEFI 2.11 32.4.2, Table 32.5).
//!
//! The table of images the firmware did not start (or, in Audit Mode, every image) carries an `Action` word per image.
//! Its low three bits say how the authentication attempt ended; one further bit says whether the image was initialized.
//! This module holds the numeric values and a pure function from the evidence a caller already has to the status code
//! Table 32.5 prescribes. It performs no verification itself: the caller supplies the evidence.
//!
//! Table 32.5 does not cover every combination. Where it states nothing, [`Outcome::Gap`] is returned rather than a
//! guess. Where its wording overlaps, the precedence in [`classify`] is this project's reading, not the specification's.

/// Mask of the authentication-attempt field of the `Action` word (UEFI 2.11 32.4.2: `EFI_IMAGE_EXECUTION_AUTHENTICATION`).
pub const AUTHENTICATION: u32 = 0x0000_0007;

/// The bit that says the image was initialized (UEFI 2.11 32.4.2: `EFI_IMAGE_EXECUTION_INITIALIZED`).
pub const INITIALIZED: u32 = 0x0000_0008;

/// The result of the authentication attempt (UEFI 2.11 32.4.2, Table 32.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// `EFI_IMAGE_EXECUTION_AUTH_UNTESTED`, 0: the image contained no certificates.
    AuthUntested,
    /// `EFI_IMAGE_EXECUTION_AUTH_SIG_FAILED`, 1: a certificate or its digest is forbidden, or the signature check failed.
    SigFailed,
    /// `EFI_IMAGE_EXECUTION_AUTH_SIG_PASSED`, 2: a certificate or the image digest is authorized.
    SigPassed,
    /// `EFI_IMAGE_EXECUTION_AUTH_SIG_NOT_FOUND`, 3: neither a certificate nor the image digest is authorized.
    SigNotFound,
    /// `EFI_IMAGE_EXECUTION_AUTH_SIG_FOUND`, 4: the image digest is in the forbidden database.
    SigFound,
    /// `EFI_IMAGE_EXECUTION_POLICY_FAILED`, 5: authentication failed because of unspecified firmware policy.
    PolicyFailed,
}

impl Action {
    /// The value of the authentication field for this action.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::AuthUntested => 0,
            Self::SigFailed => 1,
            Self::SigPassed => 2,
            Self::SigNotFound => 3,
            Self::SigFound => 4,
            Self::PolicyFailed => 5,
        }
    }

    /// Decode an `Action` word, ignoring the [`INITIALIZED`] bit.
    ///
    /// Returns `None` when the authentication field holds a value the table does not define (6 and 7), or when any bit
    /// outside [`AUTHENTICATION`] and [`INITIALIZED`] is set (the text defines none).
    #[must_use]
    pub const fn from_u32(word: u32) -> Option<Self> {
        if word & !(AUTHENTICATION | INITIALIZED) != 0 {
            return None;
        }
        match word & AUTHENTICATION {
            0 => Some(Self::AuthUntested),
            1 => Some(Self::SigFailed),
            2 => Some(Self::SigPassed),
            3 => Some(Self::SigNotFound),
            4 => Some(Self::SigFound),
            5 => Some(Self::PolicyFailed),
            _ => None,
        }
    }

    /// The full `Action` word: the authentication value, with [`INITIALIZED`] set when `initialized` is true.
    #[must_use]
    pub const fn to_word(self, initialized: bool) -> u32 {
        self.to_u32() | if initialized { INITIALIZED } else { 0 }
    }
}

/// Whether an `Action` word has the [`INITIALIZED`] bit set.
#[must_use]
pub const fn is_initialized(word: u32) -> bool {
    word & INITIALIZED != 0
}

/// What the caller knows about one image. Each flag is a fact the caller established; none is computed here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts from Table 32.5, not a state machine
pub struct Evidence {
    /// How many certificates the image carries.
    pub certificate_count: usize,
    /// An image certificate, or a digest of one, is in the forbidden database (`dbx`).
    pub certificate_or_digest_in_dbx: bool,
    /// The image signature check failed.
    pub signature_check_failed: bool,
    /// An image certificate is in the authorized database (`db`).
    pub certificate_in_db: bool,
    /// The image digest is in `db`.
    pub image_digest_in_db: bool,
    /// The image digest is in `dbx`.
    pub image_digest_in_dbx: bool,
    /// Authentication failed because of firmware security policy.
    pub policy_failure: bool,
}

/// A combination Table 32.5 states no action for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    /// The image has no certificates but something else was established about it (a digest in `db` or `dbx`, a
    /// certificate match, or a failed signature check). Every row of the table except `AUTH_UNTESTED` requires at least
    /// one certificate, so none of them says what to record about a digest of an unsigned image. `AUTH_UNTESTED` itself
    /// only requires "no certificates"; returning this gap instead is this project's choice, so the digest evidence is
    /// not dropped. In Audit Mode 32.4.2 also logs one element per digest, compared with the databases on its own; those
    /// elements are not modelled here.
    UnsignedWithEvidence,
}

/// The answer of [`classify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Table 32.5 prescribes this action.
    Action(Action),
    /// Table 32.5 states nothing for this combination.
    Gap(Gap),
}

/// Map evidence to the action Table 32.5 prescribes.
///
/// Precedence, which is this project's reading where the table's wording overlaps (the table gives no order):
///
/// 1. `policy_failure` gives [`Action::PolicyFailed`], whatever else is known.
/// 2. With no certificates: [`Action::AuthUntested`] when no other evidence is set, otherwise
///    [`Gap::UnsignedWithEvidence`].
/// 3. A certificate (or its digest) in `dbx` gives [`Action::SigFailed`].
/// 4. The image digest in `dbx` gives [`Action::SigFound`], ahead of a failed signature check: the specific forbidden
///    hit is reported rather than the generic failure. The table's `SIG_FAILED` and `SIG_FOUND` rows both fit here.
/// 5. A failed signature check gives [`Action::SigFailed`].
/// 6. A certificate or the image digest in `db` gives [`Action::SigPassed`]. A forbidden hit (3, 4) always wins.
/// 7. Otherwise [`Action::SigNotFound`].
#[must_use]
pub const fn classify(e: &Evidence) -> Outcome {
    if e.policy_failure {
        return Outcome::Action(Action::PolicyFailed);
    }
    if e.certificate_count == 0 {
        let other = e.certificate_or_digest_in_dbx
            || e.signature_check_failed
            || e.certificate_in_db
            || e.image_digest_in_db
            || e.image_digest_in_dbx;
        return if other {
            Outcome::Gap(Gap::UnsignedWithEvidence)
        } else {
            Outcome::Action(Action::AuthUntested)
        };
    }
    Outcome::Action(if e.certificate_or_digest_in_dbx {
        Action::SigFailed
    } else if e.image_digest_in_dbx {
        Action::SigFound
    } else if e.signature_check_failed {
        Action::SigFailed
    } else if e.certificate_in_db || e.image_digest_in_db {
        Action::SigPassed
    } else {
        Action::SigNotFound
    })
}

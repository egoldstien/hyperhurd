//! Secure Boot modes: whether policy is enforced, and the legal changes between modes (UEFI 2.11 3.3, 32.3 to 32.3.4,
//! Figure 32.4 as transcribed in `docs/sources.md`).
//!
//! Everything here is a pure function of values the caller read from the platform. Nothing is read or written.
//! Three kinds of statement are kept apart in the documentation:
//!
//! * **Spec**: taken from the text or from Figure 32.4 (the four states, their variable values and read-only markings,
//!   and the arrows between them).
//! * **Inference**: this project's reading, labelled "inference". In particular "`SetupMode` = 1 never enforces" is an
//!   inference: the text only fixes `SecureBoot` to 0 at initialisation in Setup Mode and Audit Mode.
//! * **Left open**: not decided here. Whether a transition takes effect immediately or only after a reset is not
//!   modelled; the caller learns the resulting state and decides when it applies.

/// The RW and RO markings of Figure 32.4. "RW" means writable **before `ExitBootServices()`**: UEFI 2.11 3.3 makes
/// `AuditMode` and `DeployedMode` read-only after it, so an operating system cannot write them in any mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Marked "RW" in the figure.
    ReadWrite,
    /// Marked "RO" in the figure.
    ReadOnly,
}

/// A mode variable's value together with its access marking in a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Var {
    /// The value (0 is `false`, 1 is `true`).
    pub value: bool,
    /// The access marking.
    pub access: Access,
}

/// The variable values of one state of Figure 32.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateVars {
    /// Whether the platform key exists (`PKpub != NULL`).
    pub pk_present: bool,
    /// `AuditMode`.
    pub audit_mode: Var,
    /// `DeployedMode`.
    pub deployed_mode: Var,
    /// `SetupMode`.
    pub setup_mode: Var,
    /// True when the figure fixes `SecureBoot` to 0 in this state (Setup and Audit Mode). In User and Deployed Mode the
    /// figure does not give a `SecureBoot` value, so it is left to the caller's input.
    pub secure_boot_zero: bool,
}

/// One of the four modes of Figure 32.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// User Mode: PK present, all three mode variables 0; `AuditMode` and `DeployedMode` writable.
    User,
    /// Deployed Mode: PK present, `DeployedMode` 1; all three mode variables read-only.
    Deployed,
    /// Setup Mode: no PK, `SetupMode` 1, `AuditMode` 0 and `DeployedMode` 0, `SecureBoot` 0.
    Setup,
    /// Audit Mode: no PK, `AuditMode` 1 and `SetupMode` 1, `DeployedMode` 0, `SecureBoot` 0. It is not "Setup Mode",
    /// although `SetupMode` is 1 in both.
    Audit,
}

const fn var(value: bool, writable: bool) -> Var {
    Var {
        value,
        access: if writable {
            Access::ReadWrite
        } else {
            Access::ReadOnly
        },
    }
}

impl State {
    /// The variable values and read-only markings of this state, as transcribed from Figure 32.4.
    #[must_use]
    pub const fn vars(self) -> StateVars {
        match self {
            Self::Deployed => StateVars {
                pk_present: true,
                audit_mode: var(false, false),
                deployed_mode: var(true, false),
                setup_mode: var(false, false),
                secure_boot_zero: false,
            },
            Self::User => StateVars {
                pk_present: true,
                audit_mode: var(false, true),
                deployed_mode: var(false, true),
                setup_mode: var(false, false),
                secure_boot_zero: false,
            },
            Self::Setup => StateVars {
                pk_present: false,
                audit_mode: var(false, true),
                deployed_mode: var(false, false),
                setup_mode: var(true, false),
                secure_boot_zero: true,
            },
            Self::Audit => StateVars {
                pk_present: false,
                audit_mode: var(true, false),
                deployed_mode: var(false, false),
                setup_mode: var(true, false),
                secure_boot_zero: true,
            },
        }
    }
}

/// An event that can change the mode (the arrow labels of Figure 32.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A platform key is enrolled ("Enroll `PKpub`").
    EnrollPk,
    /// The platform key is removed, by the platform-specific clear or by deleting it ("Platform Specific `PKpub` Clear
    /// OR Delete `PKpub`").
    DeletePk,
    /// `AuditMode` is set to 1.
    SetAuditMode,
    /// `DeployedMode` is set to 1.
    SetDeployedMode,
    /// The platform-specific `DeployedMode` clear.
    PlatformDeployedClear,
}

/// The event is not an arrow out of the current state in Figure 32.4.
///
/// This does not say the platform misbehaved: it says the figure has no such transition. Replacing a PK while already in
/// User or Deployed Mode, for example, is not drawn, so it is reported here rather than guessed (left open).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoSuchTransition {
    /// The state the event was applied to.
    pub from: State,
    /// The event.
    pub event: Event,
}

/// The state after `event` in `from`, or [`NoSuchTransition`] when Figure 32.4 draws no such arrow.
///
/// The arrows used: User to Deployed on `DeployedMode` := 1; Deployed to User on the platform `DeployedMode` clear; User
/// or Deployed to Setup on PK clear or delete; User to Audit on `AuditMode` := 1 (the figure lists deleting the PK as a
/// side effect); Setup to User on enrolling a PK; Setup to Audit on `AuditMode` := 1; Audit to Deployed on enrolling a PK.
/// There is no arrow out of Audit Mode except enrolling a PK, and none from Setup Mode straight to Deployed Mode.
///
/// The Deployed to Setup arrow runs round the edge of the picture into the User one; that it applies from Deployed Mode
/// is the reading of the picture, consistent with the text that deleting the PK leaves Deployed Mode.
///
/// Whether a transition takes effect immediately or after a reset is not modelled (left open).
///
/// # Errors
/// [`NoSuchTransition`] for every pair not listed above.
pub const fn transition(from: State, event: Event) -> Result<State, NoSuchTransition> {
    use Event::{DeletePk, EnrollPk, PlatformDeployedClear, SetAuditMode, SetDeployedMode};
    use State::{Audit, Deployed, Setup, User};
    match (from, event) {
        (User, SetDeployedMode) | (Audit, EnrollPk) => Ok(Deployed),
        (Deployed, PlatformDeployedClear) | (Setup, EnrollPk) => Ok(User),
        (User | Deployed, DeletePk) => Ok(Setup),
        (User | Setup, SetAuditMode) => Ok(Audit),
        _ => Err(NoSuchTransition { from, event }),
    }
}

/// The mode-related values the caller read from the platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one bool per platform variable"
)]
pub struct Modes {
    /// `SecureBoot` is 1.
    pub secure_boot: bool,
    /// `SetupMode` is 1.
    pub setup_mode: bool,
    /// `AuditMode` is 1.
    pub audit_mode: bool,
    /// `DeployedMode` is 1.
    pub deployed_mode: bool,
    /// A platform key is enrolled.
    pub pk_present: bool,
}

/// Why a combination of values fits no state of Figure 32.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inconsistency {
    /// `AuditMode` 1 with `SetupMode` 0 (Audit Mode has `SetupMode` 1).
    AuditWithoutSetupMode,
    /// `DeployedMode` 1 with `SetupMode` 1 (Deployed Mode has `SetupMode` 0).
    DeployedWithSetupMode,
    /// `SetupMode` 1 with a PK present (Setup and Audit Mode have no PK).
    SetupModeWithPk,
    /// `SetupMode` 0 with no PK (User and Deployed Mode have a PK).
    NoPkOutsideSetupMode,
    /// `SecureBoot` 1 while `SetupMode` is 1. The text fixes `SecureBoot` to 0 at initialisation in Setup and Audit Mode;
    /// treating a later 1 as inconsistent rather than as enforcing is this project's inference.
    SecureBootInSetupOrAudit,
}

/// Why policy does not apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotEnforcedReason {
    /// `SecureBoot` is 0 in User or Deployed Mode: policy does not apply, which is not the same as "allowed by policy".
    SecureBootDisabled,
    /// Setup Mode. That it never enforces is this project's inference (see the module documentation).
    SetupMode,
}

/// The enforcement answer for a set of [`Modes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enforcement {
    /// Policy applies: `SecureBoot` is 1 in User or Deployed Mode.
    Enforced,
    /// Policy does not apply, for the stated reason.
    NotEnforced(NotEnforcedReason),
    /// Audit Mode: nothing is enforced (32.3.3); the caller should evaluate policy and report what it would have said.
    AuditReport,
    /// The values fit no state of Figure 32.4. Reported, never repaired.
    Inconsistent(Inconsistency),
}

impl Modes {
    /// The state of Figure 32.4 these values describe, or why they describe none. `SecureBoot` is checked only against
    /// the Setup and Audit Mode rule (see [`Inconsistency::SecureBootInSetupOrAudit`]).
    ///
    /// # Errors
    /// The [`Inconsistency`] for the first rule broken, in the order of its variants.
    pub const fn state(&self) -> Result<State, Inconsistency> {
        if self.audit_mode && !self.setup_mode {
            return Err(Inconsistency::AuditWithoutSetupMode);
        }
        if self.deployed_mode && self.setup_mode {
            return Err(Inconsistency::DeployedWithSetupMode);
        }
        if self.setup_mode && self.pk_present {
            return Err(Inconsistency::SetupModeWithPk);
        }
        if !self.setup_mode && !self.pk_present {
            return Err(Inconsistency::NoPkOutsideSetupMode);
        }
        if self.setup_mode && self.secure_boot {
            return Err(Inconsistency::SecureBootInSetupOrAudit);
        }
        Ok(if self.setup_mode {
            if self.audit_mode {
                State::Audit
            } else {
                State::Setup
            }
        } else if self.deployed_mode {
            State::Deployed
        } else {
            State::User
        })
    }

    /// Whether image policy applies. `DeployedMode` changes no image rule: it only selects between User and Deployed
    /// Mode, which answer alike.
    #[must_use]
    pub const fn enforcement(&self) -> Enforcement {
        match self.state() {
            Err(what) => Enforcement::Inconsistent(what),
            Ok(State::Audit) => Enforcement::AuditReport,
            Ok(State::Setup) => Enforcement::NotEnforced(NotEnforcedReason::SetupMode),
            Ok(State::User | State::Deployed) => {
                if self.secure_boot {
                    Enforcement::Enforced
                } else {
                    Enforcement::NotEnforced(NotEnforcedReason::SecureBootDisabled)
                }
            }
        }
    }
}

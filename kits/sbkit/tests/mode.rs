//! Tests for the `mode` group of rows in ROADMAP.md (`sb.mode.enforcement`, `sb.mode.transitions`).

use sbkit::mode::{
    Access, Enforcement, Event, Inconsistency, Modes, NoSuchTransition, NotEnforcedReason, State,
    transition,
};

const USER: Modes = Modes {
    secure_boot: true,
    setup_mode: false,
    audit_mode: false,
    deployed_mode: false,
    pk_present: true,
};
const DEPLOYED: Modes = Modes {
    deployed_mode: true,
    ..USER
};
const SETUP: Modes = Modes {
    secure_boot: false,
    setup_mode: true,
    pk_present: false,
    ..USER
};
const AUDIT: Modes = Modes {
    audit_mode: true,
    ..SETUP
};

const STATES: [State; 4] = [State::User, State::Deployed, State::Setup, State::Audit];
const EVENTS: [Event; 5] = [
    Event::EnrollPk,
    Event::DeletePk,
    Event::SetAuditMode,
    Event::SetDeployedMode,
    Event::PlatformDeployedClear,
];

#[test]
fn secure_boot_zero_is_not_enforced() {
    assert_eq!(USER.enforcement(), Enforcement::Enforced);
    let off = Modes {
        secure_boot: false,
        ..USER
    };
    assert_eq!(
        off.enforcement(),
        Enforcement::NotEnforced(NotEnforcedReason::SecureBootDisabled)
    );
    let off = Modes {
        secure_boot: false,
        ..DEPLOYED
    };
    assert_eq!(
        off.enforcement(),
        Enforcement::NotEnforced(NotEnforcedReason::SecureBootDisabled)
    );
    // Setup Mode does not enforce either (inference), with its own reason.
    assert_eq!(
        SETUP.enforcement(),
        Enforcement::NotEnforced(NotEnforcedReason::SetupMode)
    );
}

#[test]
fn audit_mode_reports_the_would_be_verdict() {
    assert_eq!(AUDIT.enforcement(), Enforcement::AuditReport);
    assert_ne!(
        AUDIT.enforcement(),
        SETUP.enforcement(),
        "Audit Mode is not Setup Mode"
    );
    assert_eq!(AUDIT.state(), Ok(State::Audit));
    assert_eq!(SETUP.state(), Ok(State::Setup));
}

#[test]
fn setup_mode_with_secure_boot_one_is_flagged() {
    let flagged = Enforcement::Inconsistent(Inconsistency::SecureBootInSetupOrAudit);
    assert_eq!(
        Modes {
            secure_boot: true,
            ..SETUP
        }
        .enforcement(),
        flagged
    );
    assert_eq!(
        Modes {
            secure_boot: true,
            ..AUDIT
        }
        .enforcement(),
        flagged
    );
    // Other impossible combinations are reported, not repaired.
    let m = Modes {
        audit_mode: true,
        ..USER
    };
    assert_eq!(
        m.enforcement(),
        Enforcement::Inconsistent(Inconsistency::AuditWithoutSetupMode)
    );
    let m = Modes {
        deployed_mode: true,
        ..SETUP
    };
    assert_eq!(
        m.enforcement(),
        Enforcement::Inconsistent(Inconsistency::DeployedWithSetupMode)
    );
    let m = Modes {
        setup_mode: true,
        ..USER
    };
    assert_eq!(
        m.enforcement(),
        Enforcement::Inconsistent(Inconsistency::SetupModeWithPk)
    );
    let m = Modes {
        pk_present: false,
        ..USER
    };
    assert_eq!(
        m.enforcement(),
        Enforcement::Inconsistent(Inconsistency::NoPkOutsideSetupMode)
    );
}

#[test]
fn deployed_mode_changes_no_image_rule() {
    for secure_boot in [false, true] {
        let u = Modes {
            secure_boot,
            ..USER
        };
        let d = Modes {
            secure_boot,
            ..DEPLOYED
        };
        assert_eq!(u.enforcement(), d.enforcement());
    }
    assert_eq!(DEPLOYED.state(), Ok(State::Deployed));
    assert_eq!(DEPLOYED.enforcement(), Enforcement::Enforced);
}

#[test]
fn enrolling_pk_in_setup_mode_enters_user_mode() {
    assert_eq!(transition(State::Setup, Event::EnrollPk), Ok(State::User));
    // The states' variable values and markings, as transcribed from Figure 32.4.
    let v = State::User.vars();
    assert!(v.pk_present && !v.setup_mode.value && !v.audit_mode.value && !v.deployed_mode.value);
    assert_eq!(v.setup_mode.access, Access::ReadOnly);
    assert_eq!(v.audit_mode.access, Access::ReadWrite);
    assert_eq!(v.deployed_mode.access, Access::ReadWrite);
    let s = State::Setup.vars();
    assert!(!s.pk_present && s.setup_mode.value && s.secure_boot_zero);
    assert_eq!(s.audit_mode.access, Access::ReadWrite);
    assert_eq!(s.deployed_mode.access, Access::ReadOnly);
    // Each state's variables agree with the Modes that classify as that state.
    for (st, m) in [
        (State::User, USER),
        (State::Deployed, DEPLOYED),
        (State::Setup, SETUP),
        (State::Audit, AUDIT),
    ] {
        let v = st.vars();
        assert_eq!(m.state(), Ok(st));
        assert_eq!(
            (
                v.pk_present,
                v.setup_mode.value,
                v.audit_mode.value,
                v.deployed_mode.value
            ),
            (m.pk_present, m.setup_mode, m.audit_mode, m.deployed_mode)
        );
    }
}

#[test]
fn deployed_mode_is_left_by_platform_method_or_pk_deletion() {
    assert_eq!(
        transition(State::User, Event::SetDeployedMode),
        Ok(State::Deployed)
    );
    assert_eq!(
        transition(State::Deployed, Event::PlatformDeployedClear),
        Ok(State::User)
    );
    assert_eq!(
        transition(State::Deployed, Event::DeletePk),
        Ok(State::Setup)
    );
    // Nothing else leaves Deployed Mode.
    for e in [Event::EnrollPk, Event::SetAuditMode, Event::SetDeployedMode] {
        assert_eq!(
            transition(State::Deployed, e),
            Err(NoSuchTransition {
                from: State::Deployed,
                event: e
            })
        );
    }
    let v = State::Deployed.vars();
    assert!(v.deployed_mode.value);
    assert_eq!(
        [
            v.audit_mode.access,
            v.deployed_mode.access,
            v.setup_mode.access
        ],
        [Access::ReadOnly; 3]
    );
}

#[test]
fn audit_mode_is_left_only_by_enrolling_a_pk() {
    assert_eq!(
        transition(State::Audit, Event::EnrollPk),
        Ok(State::Deployed)
    );
    for e in EVENTS {
        if e != Event::EnrollPk {
            assert!(
                transition(State::Audit, e).is_err(),
                "{e:?} must not leave Audit Mode"
            );
        }
    }
    // Audit Mode is entered from User or Setup Mode only.
    assert_eq!(
        transition(State::User, Event::SetAuditMode),
        Ok(State::Audit)
    );
    assert_eq!(
        transition(State::Setup, Event::SetAuditMode),
        Ok(State::Audit)
    );
    assert!(transition(State::Deployed, Event::SetAuditMode).is_err());
}

#[test]
fn setup_mode_cannot_reach_deployed_mode_directly() {
    for e in EVENTS {
        assert_ne!(transition(State::Setup, e), Ok(State::Deployed), "{e:?}");
    }
    // The way is through User Mode.
    let user = transition(State::Setup, Event::EnrollPk).unwrap();
    assert_eq!(
        transition(user, Event::SetDeployedMode),
        Ok(State::Deployed)
    );
}

#[test]
fn the_transition_table_has_exactly_the_figures_arrows() {
    let n = STATES
        .iter()
        .flat_map(|&s| EVENTS.iter().map(move |&e| (s, e)))
        .filter(|&(s, e)| transition(s, e).is_ok())
        .count();
    // User to Deployed, Deployed to User, User and Deployed to Setup, User and Setup to Audit, Setup to User, Audit to Deployed.
    assert_eq!(n, 8);
}

//! Tests added after a `cargo-mutants` run over `src/mldsa.rs`.

#![cfg(feature = "mldsa")]

use cryptokit::mldsa::{MlDsaKey, ParameterSet, PublicKey};

/// Kills `ParameterSet::name` replaced by `""` or `"xyzzy"`: the names of FIPS 204, Table 1. The `Debug` forms carry
/// them, and a check that a `Debug` form contains `set.name()` holds for an empty name.
#[test]
fn parameter_sets_are_named_as_in_table_1() {
    for (set, name) in [
        (ParameterSet::MlDsa44, "ML-DSA-44"),
        (ParameterSet::MlDsa65, "ML-DSA-65"),
        (ParameterSet::MlDsa87, "ML-DSA-87"),
    ] {
        assert_eq!(set.name(), name);
    }
}

/// Kills either `Debug::fmt` (of `PublicKey` or of `MlDsaKey`) replaced by one that writes nothing: each form names its
/// type and the parameter set. Checked one at a time, so that the name in one does not stand in for the other.
#[test]
fn each_debug_form_names_its_type_and_set() {
    let key = MlDsaKey::from_seed(ParameterSet::MlDsa44, &[0; 32]);
    let public: &PublicKey = key.public_key();
    for (text, kind) in [
        (format!("{key:?}"), "MlDsaKey"),
        (format!("{public:?}"), "PublicKey"),
    ] {
        assert!(text.contains(kind) && text.contains("ML-DSA-44"), "{text}");
    }
}

//! Tests added for the survivors of `cargo mutants` over `src/mlkem.rs` and `src/sha3.rs`. Each one names the mutants
//! it kills.

#![cfg(feature = "mlkem")]

use cryptokit::Error;
use cryptokit::mlkem::{MlKemError, ParameterSet, encapsulate_with_message, generate_from_seed};

/// Each refusal says which object it is about, no two read alike, and the crate's `Error` carries the same words.
///
/// Kills: `MlKemError::message` replaced with `"xyzzy"`.
#[test]
fn every_error_says_what_was_refused() {
    let cases = [
        (MlKemError::EncapsulationKeyLength, "encapsulation key"),
        (MlKemError::EncapsulationKeyModulus, "encapsulation key"),
        (MlKemError::DecapsulationKeyLength, "decapsulation key"),
        (MlKemError::DecapsulationKeyHash, "decapsulation key"),
        (MlKemError::CiphertextLength, "ciphertext"),
        (MlKemError::RandomSource, "random source"),
    ];
    for (i, (error, subject)) in cases.iter().enumerate() {
        let shown = error.to_string();
        assert!(shown.contains(subject), "{error:?}: {shown:?}");
        assert!(
            matches!(Error::from(*error), Error::Invalid(why) if why == shown),
            "{error:?}"
        );
        for (other, _) in &cases[..i] {
            assert_ne!(shown, other.to_string(), "{error:?} and {other:?}");
        }
    }
}

/// A redacting `Debug` still says what the value is.
///
/// Kills: `Debug::fmt` of `EncapsulationKey`, `DecapsulationKey` and `SharedSecret` replaced with
/// `Ok(Default::default())`.
#[test]
fn debug_names_the_type_and_the_parameter_set() {
    for p in [
        ParameterSet::MlKem512,
        ParameterSet::MlKem768,
        ParameterSet::MlKem1024,
    ] {
        let (ek, dk) = generate_from_seed(p, &[1; 32], &[2; 32]);
        let (_, shared) = encapsulate_with_message(&ek, &[3; 32]);
        let shown = format!("{ek:?}");
        assert!(shown.contains("EncapsulationKey"), "{shown}");
        assert!(shown.contains(p.name()), "{shown}");
        assert!(
            shown.contains(&p.encapsulation_key_len().to_string()),
            "{shown}"
        );
        let shown = format!("{dk:?}");
        assert!(shown.contains("DecapsulationKey"), "{shown}");
        assert!(shown.contains(p.name()), "{shown}");
        assert!(format!("{shared:?}").contains("SharedSecret"));
    }
}

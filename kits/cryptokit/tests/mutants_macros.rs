//! Tests for the survivors of hand mutation of the `macro_rules!` bodies (`sha3_hash!`, `shake!`, `gcm_type!`), which
//! `cargo mutants` does not mutate. Each one names the mutant it kills.

#[cfg(feature = "sha3")]
mod sha3 {
    use cryptokit::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};

    /// `Default` is the fresh state: the same digest as `new` for the same input.
    ///
    /// Kills: `Default::default` of `sha3_hash!` returning a state that has already absorbed something.
    #[test]
    fn a_default_hash_is_a_fresh_one() {
        macro_rules! check {
            ($($name:ident),*) => {$(
                assert_eq!($name::default().finalize(), $name::new().finalize(), "{}", stringify!($name));
            )*};
        }
        check!(Sha3_224, Sha3_256, Sha3_384, Sha3_512);
    }

    /// The same for SHAKE.
    ///
    /// Kills: `Default::default` of `shake!` returning a state that has already absorbed something.
    #[test]
    fn a_default_xof_is_a_fresh_one() {
        macro_rules! check {
            ($($name:ident),*) => {$(
                let (mut from_default, mut from_new) = ([0u8; 64], [0u8; 64]);
                $name::default().finalize_xof().squeeze(&mut from_default);
                $name::new().finalize_xof().squeeze(&mut from_new);
                assert_eq!(from_default, from_new, "{}", stringify!($name));
            )*};
        }
        check!(Shake128, Shake256);
    }
}

#[cfg(feature = "gcm")]
mod gcm {
    use cryptokit::Error;
    use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};

    /// A key of the wrong length is refused as such, including the other AES key sizes.
    ///
    /// Kills: the error of `gcm_type!`'s length check replaced with another text.
    #[test]
    fn a_wrong_key_length_is_named_in_the_error() {
        for n in [0, 15, 17, 24, 31, 33] {
            for refused in [
                Aes128Gcm::new(&vec![0u8; n]).err(),
                Aes256Gcm::new(&vec![0u8; n]).err(),
            ] {
                assert!(
                    matches!(refused, Some(Error::Invalid("AEAD key length"))),
                    "{n}: {refused:?}"
                );
            }
        }
    }

    /// `Debug` says which of the two ciphers it is.
    ///
    /// Kills: `gcm_type!`'s `Debug` writing one fixed name for both types.
    #[test]
    fn debug_names_the_type() {
        let a = format!("{:?}", Aes128Gcm::new(&[0u8; 16]).unwrap());
        let b = format!("{:?}", Aes256Gcm::new(&[0u8; 32]).unwrap());
        assert!(a.starts_with("Aes128Gcm"), "{a}");
        assert!(b.starts_with("Aes256Gcm"), "{b}");
    }
}

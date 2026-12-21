//! An opt-in mode that gates this crate's operations the way FIPS 140-3 asks a module's approved mode to: the
//! `fips-mode` feature.
//!
//! **This crate is not FIPS 140-3 validated.** It has no CMVP certificate, no laboratory has tested it, and it has no
//! software integrity test. Turning this mode on does not make a product compliant, and nothing here may be presented
//! as a validated module. `docs/notes/fips-selftests.md` lists what the mode does, what it refuses and what is missing.
//!
//! The feature alone changes nothing. A program calls [`enable`] to enter the mode, and there is no way out. In the
//! mode:
//!
//! * each approved algorithm runs its self-test ([`crate::selftest`]) before it is first used;
//! * a failed self-test or pair-wise consistency test latches the error state, after which no operation produces output;
//! * algorithms and uses that are not approved are refused;
//! * a generated key pair passes a pair-wise consistency test before it is returned.
//!
//! A function that can fail returns an error (`Error::Fips`, or the module's own error type). A function that cannot
//! fail **panics** with a fixed message that starts `cryptokit: FIPS mode:`; `docs/notes/fips-selftests.md` lists them, so
//! that a program can avoid them or know what it accepts.
//!
//! The error state and the record of passed tests are atomics, only loaded and stored: the target needs atomic load
//! and store of 8 and 32 bits (`target_has_atomic_load_store`), not compare-and-swap. A failure latched by one thread
//! stops every later call; a call that another thread has already let in runs to its end.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::error::Error;
use crate::selftest::{self, SelfTestError, TESTS, Test};

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Which tests of [`TESTS`] have passed on first use, by position.
static PASSED: [AtomicBool; TESTS.len()] = [const { AtomicBool::new(false) }; TESTS.len()];

const ERROR_STATE: &str = "FIPS mode: the module is in the error state";

/// Enters the mode, for the rest of the life of the program and for every thread. Calls already running are not
/// affected. This does not run any test: each runs before its algorithm's first use; [`crate::selftest::run_all`] runs
/// them all at once.
pub fn enable() {
    ENABLED.store(true, Ordering::SeqCst);
}

/// Whether [`enable`] has been called.
#[must_use]
pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

/// Whether the module is in the error state: [`crate::selftest::status`].
///
/// # Errors
///
/// [`SelfTestError`] naming the failed test.
pub fn status() -> Result<(), SelfTestError> {
    selftest::status()
}

/// In the mode: refuses in the error state, and runs each of `tests` that has not passed yet.
pub(crate) fn require(tests: &[Test]) -> Result<(), Error> {
    if !is_enabled() {
        return Ok(());
    }
    selftest::status().map_err(|_| Error::Fips(ERROR_STATE))?;
    for &test in tests {
        // the variants are consecutive from 0 under the same `cfg`s as `TESTS`
        let passed = &PASSED[test as usize];
        if !passed.load(Ordering::SeqCst) {
            selftest::run(test).map_err(|_| Error::Fips(ERROR_STATE))?;
            passed.store(true, Ordering::SeqCst);
        }
    }
    Ok(())
}

/// Whether `test` has run on first use.
#[cfg(test)]
pub(crate) fn passed(test: Test) -> bool {
    PASSED[test as usize].load(Ordering::SeqCst)
}

/// [`require`] for a function that has no way to return an error.
///
/// # Panics
///
/// In the mode, in the error state or when a test fails.
#[track_caller]
pub(crate) fn assert(tests: &[Test]) {
    assert!(
        require(tests).is_ok(),
        "cryptokit: FIPS mode: the module is in the error state"
    );
}

/// In the mode, refuses unless `allowed`.
pub(crate) fn restrict(allowed: bool, why: &'static str) -> Result<(), Error> {
    if is_enabled() && !allowed {
        return Err(Error::Fips(why));
    }
    Ok(())
}

/// [`restrict`] for a function that has no way to return an error.
///
/// # Panics
///
/// In the mode.
#[track_caller]
pub(crate) fn forbid(why: &'static str) {
    assert!(!is_enabled(), "cryptokit: {why}");
}

/// [`forbid`] unless `allowed`.
///
/// # Panics
///
/// In the mode, when not `allowed`.
#[track_caller]
pub(crate) fn forbid_unless(allowed: bool, why: &'static str) {
    assert!(allowed || !is_enabled(), "cryptokit: {why}");
}

/// How many pair-wise consistency tests have run, so that a test can see that key generation runs one.
#[cfg(test)]
pub(crate) static PAIRWISE_RUNS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// The verdict of a pair-wise consistency test (IG 10.3.A Additional Comment 1): a failure latches the error state,
/// recorded as `test`.
pub(crate) fn pairwise(test: Test, passed: bool) -> Result<(), Error> {
    #[cfg(test)]
    PAIRWISE_RUNS.fetch_add(1, Ordering::SeqCst);
    if passed {
        return Ok(());
    }
    // `run` of a failing check is the latch
    selftest::fail(test);
    Err(Error::Fips(ERROR_STATE))
}

mod sealed {
    /// That a hash implementation is this crate's own, with the self-tests it rests on. Code outside the crate can
    /// neither name nor make one, so its implementations of `Hash`, `ecdsa::Hmac` and `RsaHasher` are not approved.
    #[derive(Clone, Copy, Debug)]
    pub struct ModuleHash(pub(crate) &'static [crate::selftest::Test]);
}
pub(crate) use sealed::ModuleHash;

/// The self-tests each gated service needs, the ones it rests on first.
pub(crate) mod needs {
    use crate::selftest::Test;

    #[cfg(feature = "sha1")]
    pub(crate) const SHA1: &[Test] = &[Test::Sha1];
    #[cfg(feature = "sha2")]
    pub(crate) const SHA256: &[Test] = &[Test::Sha256];
    #[cfg(feature = "sha2")]
    pub(crate) const SHA512: &[Test] = &[Test::Sha512];
    #[cfg(feature = "sha3")]
    pub(crate) const SHA3: &[Test] = &[Test::Shake256];
    #[cfg(all(feature = "hmac", any(feature = "sha1", feature = "sha2")))]
    pub(crate) const HMAC: &[Test] = &[Test::Hmac];
    #[cfg(all(feature = "hmac", not(any(feature = "sha1", feature = "sha2"))))]
    pub(crate) const HMAC: &[Test] = &[];
    #[cfg(all(feature = "hkdf", any(feature = "sha1", feature = "sha2")))]
    pub(crate) const HKDF: &[Test] = &[Test::Hkdf];
    #[cfg(all(feature = "hkdf", not(any(feature = "sha1", feature = "sha2"))))]
    pub(crate) const HKDF: &[Test] = &[];
    #[cfg(feature = "aes")]
    pub(crate) const AES_ENCRYPT: &[Test] = &[Test::AesEncrypt];
    #[cfg(feature = "aes")]
    pub(crate) const AES_DECRYPT: &[Test] = &[Test::AesDecrypt];
    #[cfg(feature = "gcm")]
    pub(crate) const GCM_DECRYPT: &[Test] = &[Test::AesEncrypt, Test::GcmDecrypt];
    #[cfg(feature = "cmac")]
    pub(crate) const CMAC: &[Test] = &[Test::AesEncrypt, Test::CmacAes];
    #[cfg(feature = "ccm")]
    pub(crate) const CCM_ENCRYPT: &[Test] = &[Test::AesEncrypt, Test::CcmEncrypt];
    #[cfg(feature = "ccm")]
    pub(crate) const CCM_DECRYPT: &[Test] = &[Test::AesEncrypt, Test::CcmDecrypt];
    #[cfg(feature = "kw")]
    pub(crate) const KW_WRAP: &[Test] = &[Test::AesEncrypt, Test::KwWrap];
    #[cfg(feature = "kw")]
    pub(crate) const KW_UNWRAP: &[Test] = &[Test::AesDecrypt, Test::KwUnwrap];
    /// Key derivations (IG 10.3.A item 8): the hash and the HMAC under each, then the derivation's own test.
    #[cfg(all(feature = "pbkdf2", feature = "sha2"))]
    pub(crate) const PBKDF2: &[Test] = &[Test::Sha256, Test::Hmac, Test::Pbkdf2];
    #[cfg(all(feature = "kbkdf", feature = "sha2"))]
    pub(crate) const KBKDF: &[Test] = &[Test::Sha256, Test::Hmac, Test::Kbkdf];
    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    pub(crate) const KDF_ONE_STEP: &[Test] = &[Test::Sha256, Test::Hmac, Test::KdfOneStep];
    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    pub(crate) const KDF_TWO_STEP: &[Test] =
        &[Test::Sha256, Test::Hmac, Test::Kbkdf, Test::KdfTwoStep];
    #[cfg(all(feature = "x963kdf", feature = "sha2"))]
    pub(crate) const KDF_X963: &[Test] = &[Test::Sha256, Test::KdfX963];
    #[cfg(all(feature = "x942kdf", feature = "sha2"))]
    pub(crate) const KDF_X942: &[Test] = &[Test::Sha256, Test::KdfX942];
    #[cfg(all(feature = "tlsprf", feature = "sha2"))]
    pub(crate) const TLS12_PRF: &[Test] = &[Test::Sha256, Test::Hmac, Test::TlsPrf12];
    #[cfg(all(feature = "ikeprf", feature = "sha2"))]
    pub(crate) const IKE_PRF_PLUS: &[Test] = &[Test::Sha256, Test::Hmac, Test::IkePrfPlus];
    #[cfg(feature = "dsa")]
    pub(crate) const DSA_VERIFY: &[Test] = &[Test::DsaVerify];
    #[cfg(feature = "rsa")]
    pub(crate) const RSA_SIGN: &[Test] = &[Test::RsaSign];
    #[cfg(feature = "rsa")]
    pub(crate) const RSA_VERIFY: &[Test] = &[Test::RsaVerify];
    #[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
    pub(crate) const ECDSA_SIGN: &[Test] = &[Test::EcdsaSignDeterministic];
    #[cfg(all(feature = "ecc", not(all(feature = "hmac", feature = "sha2"))))]
    pub(crate) const ECDSA_SIGN: &[Test] = &[];
    #[cfg(feature = "ecc")]
    pub(crate) const ECDSA_VERIFY: &[Test] = &[Test::EcdsaVerify];
    #[cfg(feature = "ed25519")]
    pub(crate) const ED25519_KEY: &[Test] = &[Test::Sha512, Test::Ed25519Sign, Test::Ed25519Verify];
    #[cfg(feature = "ed25519")]
    pub(crate) const ED25519_SIGN: &[Test] = &[Test::Sha512, Test::Ed25519Sign];
    #[cfg(feature = "ed25519")]
    pub(crate) const ED25519_VERIFY: &[Test] = &[Test::Sha512, Test::Ed25519Verify];
    #[cfg(feature = "ed448")]
    pub(crate) const ED448_KEY: &[Test] = &[Test::Shake256, Test::Ed448Sign, Test::Ed448Verify];
    #[cfg(feature = "ed448")]
    pub(crate) const ED448_SIGN: &[Test] = &[Test::Shake256, Test::Ed448Sign];
    #[cfg(feature = "ed448")]
    pub(crate) const ED448_VERIFY: &[Test] = &[Test::Shake256, Test::Ed448Verify];
    #[cfg(feature = "ecc")]
    pub(crate) const ECDH: &[Test] = &[Test::Ecdh];
    /// The smaller prime curves (P-224, P-192), whose constants the P-256 tests do not reach.
    #[cfg(feature = "ecc")]
    pub(crate) const EC_SMALL: &[Test] = &[Test::EcSmall];
    #[cfg(feature = "ffdh")]
    pub(crate) const FFDH: &[Test] = &[Test::Ffdh];
    #[cfg(feature = "mlkem")]
    pub(crate) const MLKEM_KEYGEN: &[Test] = &[
        Test::Shake256,
        Test::MlKemKeyGen,
        Test::MlKemEncaps,
        Test::MlKemDecaps,
    ];
    #[cfg(feature = "mlkem")]
    pub(crate) const MLKEM_ENCAPS: &[Test] = &[Test::Shake256, Test::MlKemEncaps];
    #[cfg(feature = "mlkem")]
    pub(crate) const MLKEM_DECAPS: &[Test] = &[Test::Shake256, Test::MlKemDecaps];
    #[cfg(feature = "mldsa")]
    pub(crate) const MLDSA_KEYGEN: &[Test] = &[
        Test::Sha256,
        Test::Sha512,
        Test::Shake256,
        Test::MlDsaKeyGen,
        Test::MlDsaSign,
        Test::MlDsaVerify,
    ];
    #[cfg(feature = "mldsa")]
    pub(crate) const MLDSA_SIGN: &[Test] =
        &[Test::Sha256, Test::Sha512, Test::Shake256, Test::MlDsaSign];
    #[cfg(feature = "mldsa")]
    pub(crate) const MLDSA_VERIFY: &[Test] = &[
        Test::Sha256,
        Test::Sha512,
        Test::Shake256,
        Test::MlDsaVerify,
    ];
    #[cfg(feature = "lms")]
    pub(crate) const LMS_VERIFY: &[Test] = &[Test::Sha256, Test::Shake256, Test::LmsVerify];
    /// SLH-DSA signing (and key generation) over the SHA-2 parameter sets: the hashes and HMAC, then the known answer.
    #[cfg(feature = "slhdsa")]
    pub(crate) const SLHDSA_SIGN_SHA2: &[Test] = &[
        Test::Sha256,
        Test::Sha512,
        Test::Hmac,
        Test::SlhDsaSign,
        Test::SlhDsaVerify,
    ];
    /// SLH-DSA signing (and key generation) over the SHAKE parameter sets.
    #[cfg(feature = "slhdsa")]
    pub(crate) const SLHDSA_SIGN_SHAKE: &[Test] = &[
        Test::Shake256,
        Test::SlhDsaShakeSign,
        Test::SlhDsaShakeVerify,
    ];
    /// SLH-DSA verification over the SHA-2 parameter sets.
    #[cfg(feature = "slhdsa")]
    pub(crate) const SLHDSA_VERIFY_SHA2: &[Test] =
        &[Test::Sha256, Test::Sha512, Test::SlhDsaVerify];
    /// SLH-DSA verification over the SHAKE parameter sets.
    #[cfg(feature = "slhdsa")]
    pub(crate) const SLHDSA_VERIFY_SHAKE: &[Test] = &[Test::Shake256, Test::SlhDsaShakeVerify];
    #[cfg(feature = "xmss")]
    pub(crate) const XMSS_VERIFY: &[Test] =
        &[Test::Sha256, Test::Sha512, Test::Shake256, Test::XmssVerify];
}

/// This crate's HMAC for [`crate::ecdsa::Hmac`]: the only kind deterministic ECDSA signing accepts in the mode.
#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
macro_rules! module_hmac {
    ($(#[$doc:meta])* $name:ident, $hash:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $name;

        impl crate::ecdsa::Hmac for $name {
            fn output_len(&self) -> usize {
                <crate::sha2::$hash as crate::hash::Hash>::OUTPUT_LEN
            }

            fn mac(&self, key: &[u8], parts: &[&[u8]]) -> alloc::vec::Vec<u8> {
                // the key of RFC 6979 is at least as long as the hash output
                let mut hmac = crate::hmac::Hmac::<crate::sha2::$hash>::new(key);
                for part in parts {
                    hmac.update(part);
                }
                hmac.finalize_wiping().as_bytes().to_vec()
            }

            fn module_hash(&self) -> Option<ModuleHash> {
                <crate::sha2::$hash as crate::hash::Hash>::MODULE_HASH
            }
        }
    };
}

#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
module_hmac!(
    /// HMAC-SHA-224, for signing on P-224.
    HmacSha224,
    Sha224
);
#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
module_hmac!(
    /// HMAC-SHA-256, for signing on P-256.
    HmacSha256,
    Sha256
);
#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
module_hmac!(
    /// HMAC-SHA-384, for signing on P-384.
    HmacSha384,
    Sha384
);
#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
module_hmac!(
    /// HMAC-SHA-512, for signing on P-521.
    HmacSha512,
    Sha512
);

/// This crate's hashes for [`crate::rsa::RsaHasher`]: the only kind RSASSA-PSS accepts in the mode. SHA-1 is computed
/// only when the `sha1` feature is on; without it the empty result makes the RSA code refuse.
#[cfg(all(feature = "rsa", feature = "sha2"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct ModuleHasher;

#[cfg(all(feature = "rsa", feature = "sha2"))]
impl crate::rsa::RsaHasher for ModuleHasher {
    fn digest(&self, alg: crate::rsa::HashAlg, parts: &[&[u8]]) -> alloc::vec::Vec<u8> {
        use crate::hash::Hash;
        use crate::rsa::HashAlg;
        fn over<H: Hash>(parts: &[&[u8]]) -> alloc::vec::Vec<u8> {
            let mut hash = H::new();
            for part in parts {
                hash.update(part);
            }
            hash.finalize().as_bytes().to_vec()
        }
        match alg {
            #[cfg(feature = "sha1")]
            HashAlg::Sha1 => over::<crate::sha1::Sha1>(parts),
            #[cfg(not(feature = "sha1"))]
            HashAlg::Sha1 => alloc::vec::Vec::new(),
            HashAlg::Sha224 => over::<crate::sha2::Sha224>(parts),
            HashAlg::Sha256 => over::<crate::sha2::Sha256>(parts),
            HashAlg::Sha384 => over::<crate::sha2::Sha384>(parts),
            HashAlg::Sha512 => over::<crate::sha2::Sha512>(parts),
            // no SHA-512/t or MD5 in the approved set: an empty digest is refused by the length check
            HashAlg::Md2
            | HashAlg::Md5
            | HashAlg::Sha512_224
            | HashAlg::Sha512_256
            | HashAlg::Sha3_224
            | HashAlg::Sha3_256
            | HashAlg::Sha3_384
            | HashAlg::Sha3_512
            | HashAlg::Shake128
            | HashAlg::Shake256 => alloc::vec::Vec::new(),
        }
    }

    fn module_hash(&self) -> Option<ModuleHash> {
        Some(ModuleHash(needs::SHA256))
    }
}

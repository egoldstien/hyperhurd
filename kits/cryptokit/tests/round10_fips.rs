//! Round 10, in the FIPS mode (its own test binary: the switch is one way). **Not a FIPS 140-3 validation.**
//!
//! ECDSA verification takes a digest, so the mode can judge it only by its length. FIPS 186-5 section 6.4 requires "an
//! approved hash function or XOF" and SP 800-131A rev. 2 table 8 allows SHA-1 for verification as legacy use, so the
//! digest lengths of SHA-1 (20), SHA-224, SHA-512/224 and SHA3-224 (28), SHA-256, SHA-512/256, SHA3-256 and SHAKE128 at
//! 256 bits (32), SHA-384 and SHA3-384 (48), and SHA-512, SHA3-512 and SHAKE256 at 512 bits (64) are accepted. A length
//! that no approved function outputs (21, 27, 33, 49, 65, 100 ...) is not the digest of an approved hash and is
//! refused; the old rule accepted anything of 20 octets or more. The length cannot say *which* hash made a digest of
//! 20 or 32 octets: that is a limit of a digest-only interface.
#![cfg(all(feature = "fips-mode", feature = "full"))]

use cryptokit::error::Error;
use cryptokit::fips::{self, HmacSha256};
use cryptokit::sha2::sha256;
use cryptokit::{ecdsa, p256};

fn is_fips_refusal<T: core::fmt::Debug>(r: &Result<T, Error>) -> bool {
    matches!(r, Err(Error::Fips(_)))
}

#[test]
fn ecdsa_verify_takes_only_digests_of_approved_hash_lengths() {
    fips::enable();
    let key = p256::SecretKey::from_random_octets(&[5; 32]).unwrap();
    let digest = sha256(b"message");
    let digest = &digest[..];
    let signature = ecdsa::p256::sign_deterministic(&key, digest, &HmacSha256).unwrap();
    let public = key.public_key();
    ecdsa::p256::verify(&public, digest, &signature).unwrap();
    let padded = [digest, &[0u8; 80][..]].concat();
    for len in 0..=100usize {
        let candidate = if len <= 32 {
            &digest[..len]
        } else {
            &padded[..len]
        };
        let result = ecdsa::p256::verify(&public, candidate, &signature);
        if [20, 28, 32, 48, 64].contains(&len) {
            // the length is acceptable: the answer is the signature's, never a refusal of the mode
            assert!(!is_fips_refusal(&result), "{len}: {result:?}");
        } else {
            assert!(is_fips_refusal(&result), "{len}: {result:?}");
        }
    }
}

//! RSA for TLS: signature verification, encryption to a public key and, for a later server role,
//! the private-key operations.
//!
//! Schemes (RFC 8017): RSASSA-PKCS1-v1_5 (section 8.2), RSASSA-PSS (section 8.1, EMSA-PSS in
//! section 9.1, MGF1 in appendix B.2.1), RSAES-OAEP (section 7.1) and RSAES-PKCS1-v1_5 (section 7.2); key
//! generation is in [`RsaPrivateKey::generate`]. The caller extracts the
//! modulus and exponent from the certificate; this crate parses no X.509.
//!
//! # Design
//!
//! * Verification is **re-encode and compare**: the expected encoded message is built from the
//!   claimed hash and compared whole with the one recovered from the signature. Nothing is ever
//!   parsed out of the recovered block, which is what defeats Bleichenbacher-style forgeries with
//!   a small public exponent. All verification failures return one error value, so the caller
//!   cannot tell padding failures from digest failures.
//! * Verification functions take the **message digest** the caller computed, plus the [`HashAlg`]
//!   that names it. RSASSA-PSS must hash internally (MGF1 and the salted hash), so those functions
//!   also take an [`RsaHasher`], a one-method trait the caller implements over its hash module.
//! * There is no randomness here. Encryption and PSS signing take the random bytes (`PS`, the
//!   salt) from the caller.
//! * Keys are checked on construction for **structure only**: an odd modulus of at most 16384 bits ([`MAX_BITS`], the
//!   working size of [`crate::bignum`]) and an odd public exponent of at least 3 and below the modulus. Nothing about
//!   strength is refused: DNSSEC keys of 512 bits (RFC 5702 section 2.1) and exponents of up to 4096 bits
//!   (RFC 3110 section 2) are keys like any other, and exponent 3 is accepted (certificates with it exist and must
//!   verify). What a deployment refuses (a modulus under 2048 bits, an exponent of 3, SHA-1, a PSS salt longer than the
//!   digest) is a [`crate::policy::Policy`], applied by the `*_under_policy` functions of this module; the plain
//!   functions apply [`crate::policy::Policy::PERMISSIVE`]. **Signing with a weak key or hash through a plain function
//!   works and is the caller's risk**: use the policy variants, or the `fips-mode` feature, to be refused.
//!
//! RSA key exchange in TLS 1.2 is deprecated (RFC 10015, section 4: clients MUST NOT offer and
//! servers MUST NOT select RSA cipher suites). [`RsaPublicKey::encrypt_pkcs1_v15`] and the matching
//! decrypt are kept as primitives only; a handshake engine should refuse that key exchange unless
//! the caller sets an explicit flag.
//!
//! # Private keys and timing
//!
//! [`RsaPrivateKey`] holds `(n, e, d)`, or the Chinese-remainder components (`p`, `q`, `dP`, `dQ`, `qInv`),
//! or both. With the components the private operation takes the CRT path (`Uint::rsa_crt_block`); with `(n, e, d)`
//! alone it exponentiates with [`Uint::mod_exp_secret`]. Either way the result is re-checked with the public
//! exponent before it is released, so a fault gives an error and not a signature that reveals a factor. No blinding. See [`crate::bignum`] for the honest limits of the constant-time
//! claim; padding checks in [`RsaPrivateKey::decrypt_pkcs1_v15_fixed`] are mask based, the generic
//! [`RsaPrivateKey::decrypt_pkcs1_v15`] is not and is an oracle if misused.
//!
//! The private operation keeps the decrypted block on fixed-width limbs from the exponentiation through
//! the public-exponent re-check to its encoding: no comparison against `n`, no `rem`, no trimming and no
//! `bits()` is applied to it, so none of those variable-time `Uint` operations sees a plaintext. The block,
//! the exponent copy and every intermediate of the ladder live in guards that overwrite them when they drop
//! (`fill(0)` plus [`core::hint::black_box`]; safe Rust has no volatile store, so this is best effort and does
//! not reach copies in registers or earlier stack slots). The one branch that depends on the secret is
//! the outcome of the re-check, which reports a fault and nothing about the plaintext.
//!
//! <!-- example: rsa pss rfc8448 and oaep -->
//! # Examples
//!
//! The hashing that RSASSA-PSS and RSAES-OAEP need is supplied by the caller through [`RsaHasher`], so that the key code
//! does not choose a hash implementation for you. The adapter below answers for SHA-256 only (an unknown hash gets an empty
//! answer, which the RSA code refuses). Both examples need the `sha2` feature as well.
//!
//! **RSASSA-PSS verification** (RFC 8017 section 8.1.2) of the TLS 1.3 `CertificateVerify` of the server in the trace of RFC
//! 8448 (its 1024-bit key, `rsa_pss_rsae_sha256`: SHA-256 for the message and for MGF1, a 32-octet salt). The signed digest
//! is that of 64 spaces, the context string, a zero octet and the transcript hash (RFC 9846 section 4.3.3).
//!
//! ```
//! # #[cfg(feature = "sha2")]
//! # {
//! use cryptokit::rsa::{HashAlg, RsaHasher, RsaPublicKey};
//! use cryptokit::sha2::sha256;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! struct Sha256Only;
//!
//! impl RsaHasher for Sha256Only {
//!     fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
//!         match alg {
//!             HashAlg::Sha256 => sha256(&parts.concat()).to_vec(),
//!             _ => Vec::new(),
//!         }
//!     }
//! }
//!
//! let n = hex("b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137a\
//! ce6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda43084674\
//! 8030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f");
//! let key = RsaPublicKey::from_be_bytes(&n, &[0x01, 0x00, 0x01]).unwrap();
//! assert_eq!(key.modulus_bits(), 1024);
//!
//! let mut signed = vec![0x20u8; 64];
//! signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
//! signed.extend_from_slice(&hex("764d6632b3c35c3f3205e3499ac3edbaabb88295fba751461d3678e2e5ea0687"));
//! let digest = sha256(&signed);
//!
//! let signature = hex("5a747c5d88fa9bd2e55ab085a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a\
//! 078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c\
//! 9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea20d53dfacd42f74f3");
//! let (sha256_alg, salt_len) = (HashAlg::Sha256, 32);
//! key.verify_pss(&Sha256Only, sha256_alg, sha256_alg, salt_len, &digest, &signature)
//!     .unwrap();
//! // A different salt length, or a different message, is one error.
//! assert!(key.verify_pss(&Sha256Only, sha256_alg, sha256_alg, 20, &digest, &signature).is_err());
//! assert!(key.verify_pss(&Sha256Only, sha256_alg, sha256_alg, salt_len, &sha256(b"x"), &signature).is_err());
//! # }
//! ```
//!
//! **RSAES-OAEP** (RFC 8017 section 7.1) with SHA-256 and MGF1-SHA-256 and no label, on a 1024-bit key. The ciphertext is
//! OpenSSL's, read from `tests/data/rsa_ext_oracle.tsv` (oracle data, not a published vector): the example decrypts it.
//! Encrypting takes a seed of `hLen` fresh random octets from the caller, for every message, in
//! [`encrypt_oaep`](RsaPublicKey::encrypt_oaep); `tests/rsa_ext.rs` reproduces the oracle's ciphertext from its seed.
//!
//! ```
//! # #[cfg(feature = "sha2")]
//! # {
//! use cryptokit::rsa::{HashAlg, RsaHasher, RsaPrivateKey};
//! use cryptokit::sha2::sha256;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! struct Sha256Only;
//!
//! impl RsaHasher for Sha256Only {
//!     fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
//!         match alg {
//!             HashAlg::Sha256 => sha256(&parts.concat()).to_vec(),
//!             _ => Vec::new(),
//!         }
//!     }
//! }
//!
//! let n = hex("d85782ba1a89a2eae1ba9c90c75c2aa8c41dd944ddeb2a3c326f422ffecde09752210ac0db26a5dc914b818d\
//! 0115af96577df10cdffa53401f453e8af34579644b350fbcc26c9c21c5a0e9fb2ca8277383b81bfbd34d2230\
//! bad8f376262a7ecdef55617173813a6a2e89a900487cd2f903449bec890b19863ec68fa4113ea987");
//! let d = hex("c1aab5503c6971faaa500fd05b675a98f1d776a47bb5057e15f81b5c33d1c1783501774ae5e4571e78c30b1a\
//! 5b1a3ab16f6942dcafb4bbc9ef3461a4a9da4baba3743eec349c1bb8a74bc1948c7ca001dc5c38e4550e79e8\
//! 51b2323e3db805405007a6b63cc4df6aea309cfdd1697ec42cf1f25a5bba47c8f5d83713ac9c3b61");
//! let key = RsaPrivateKey::from_be_bytes(&n, &[0x01, 0x00, 0x01], &d).unwrap();
//! let ciphertext = hex("ab0e4357c77f306c5beacea71f3d54fe690e6917897b3949af4ac988f08f15468ea22e8189f18bb6604503d7\
//! 76cd38d7fb9441e92ead549592c80fa251530e52fcc101c1a334b34195c01f98c52849fd3606e09351838ad1\
//! ed93add6d55c2224150a9fac8a73b260a7828c05665364604ea2d56e2b0c31f17ec77929e4e9a3e4");
//!
//! let message = key
//!     .decrypt_oaep(&Sha256Only, HashAlg::Sha256, HashAlg::Sha256, b"", &ciphertext)
//!     .unwrap();
//! assert_eq!(message, hex("8206c61a279e77a73ce24fc9462d67d912a3b79c"));
//!
//! // Every malformed or mismatched ciphertext is the same error.
//! let mut bad = ciphertext.clone();
//! bad[5] ^= 1;
//! assert!(key.decrypt_oaep(&Sha256Only, HashAlg::Sha256, HashAlg::Sha256, b"", &bad).is_err());
//! assert!(key.decrypt_oaep(&Sha256Only, HashAlg::Sha256, HashAlg::Sha256, b"label", &ciphertext).is_err());
//! # }
//! ```

use crate::bignum::{MAX_BITS, Uint};
use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::policy::{Alg, Policy};

/// The smallest modulus the crate used to accept, in bits. **No longer enforced**: key construction checks structure
/// only. The value is kept for callers that build a [`crate::policy::Policy`] with the old floor
/// (`rsa_min_verify_bits`); RFC 5702 section 2.1 allows 512.
pub const MIN_MODULUS_BITS: usize = 1024;

/// The longest public exponent the crate used to accept, in bits. **No longer enforced**: RFC 3110 section 2 allows
/// exponents of up to 4096 bits. The value is kept for callers that build a [`crate::policy::Policy`] with the old
/// ceiling (`rsa_max_exponent_bits`); [`crate::policy::Policy::FIPS`] has it.
pub const MAX_EXPONENT_BITS: usize = 256;

const BAD_SIGNATURE: Error = Error::Invalid("rsa signature invalid");

/// A hash function named in a `DigestInfo` or used inside RSASSA-PSS and RSAES-OAEP. The nine of RFC 8017 appendix B.1
/// are here, with SHA3-224 to SHA3-512 (RFC 9688 sections 2 and 3.1) and SHAKE128 and SHAKE256 (RFC 8692 section 4.1.1;
/// RSASSA-PSS only: no `DigestInfo` is defined for them).
///
/// The variants name hash functions for the caller's [`RsaHasher`]: the RSA code itself hashes nothing, so a variant is
/// available whether or not the crate's own hash feature is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HashAlg {
    /// MD2 (legacy: `md2WithRSAEncryption` certificates, RFC 8017 section 9.2 note 1).
    Md2,
    /// MD5 (legacy: `md5WithRSAEncryption` certificates, RFC 8017 section 9.2 note 1).
    Md5,
    /// SHA-1 (legacy; certificates only).
    Sha1,
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA-512/224. Only the `DigestInfo` and the length are here: this crate has no SHA-512/t hasher for PSS.
    Sha512_224,
    /// SHA-512/256. As [`HashAlg::Sha512_224`].
    Sha512_256,
    /// SHA3-224 (RFC 9688 section 2).
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128 at the 32-octet output RSASSA-PSS fixes for it (RFC 8692 section 4.1.1), and natively as the mask
    /// generation function ([`RsaHasher::xof`]). RSASSA-PSS only.
    Shake128,
    /// SHAKE256 at 64 octets. As [`HashAlg::Shake128`].
    Shake256,
}

impl HashAlg {
    /// The name of this hash for a [`crate::policy::Policy`].
    #[must_use]
    pub const fn hash_id(self) -> crate::policy::HashId {
        use crate::policy::HashId;
        match self {
            Self::Md2 => HashId::Md2,
            Self::Sha3_224 => HashId::Sha3_224,
            Self::Sha3_256 => HashId::Sha3_256,
            Self::Sha3_384 => HashId::Sha3_384,
            Self::Sha3_512 => HashId::Sha3_512,
            Self::Shake128 => HashId::Shake128,
            Self::Shake256 => HashId::Shake256,
            Self::Md5 => HashId::Md5,
            Self::Sha1 => HashId::Sha1,
            Self::Sha224 => HashId::Sha224,
            Self::Sha256 => HashId::Sha256,
            Self::Sha384 => HashId::Sha384,
            Self::Sha512 => HashId::Sha512,
            Self::Sha512_224 => HashId::Sha512_224,
            Self::Sha512_256 => HashId::Sha512_256,
        }
    }

    /// The digest length in octets.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Md2 | Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha224 | Self::Sha512_224 | Self::Sha3_224 => 28,
            Self::Sha256 | Self::Sha512_256 | Self::Sha3_256 | Self::Shake128 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 64,
        }
    }

    /// Whether this hash is a SHAKE, whose mask generation function in RSASSA-PSS is the XOF itself and not MGF1
    /// (RFC 8692 section 4.1.1).
    #[must_use]
    pub const fn is_shake(self) -> bool {
        matches!(self, Self::Shake128 | Self::Shake256)
    }

    /// Whether a `DigestInfo` is defined for this hash (RSASSA-PKCS1-v1_5): every variant except the two SHAKEs.
    #[must_use]
    pub const fn has_digest_info(self) -> bool {
        !self.is_shake()
    }

    /// The DER `DigestInfo` up to, but excluding, the digest (RFC 8017 section 9.2, note 1).
    #[must_use]
    pub const fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Md2 => &[
                0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x02,
                0x05, 0x00, 0x04, 0x10,
            ],
            Self::Sha3_224 => &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x07, 0x05, 0x00, 0x04, 0x1c,
            ],
            Self::Sha3_256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x08, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha3_384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x09, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha3_512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x0a, 0x05, 0x00, 0x04, 0x40,
            ],
            Self::Shake128 | Self::Shake256 => &[],
            Self::Md5 => &[
                0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
                0x05, 0x00, 0x04, 0x10,
            ],
            Self::Sha224 => &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x04, 0x05, 0x00, 0x04, 0x1c,
            ],
            Self::Sha512_224 => &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x05, 0x05, 0x00, 0x04, 0x1c,
            ],
            Self::Sha512_256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x06, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    /// The DER `DigestInfo` up to, but excluding, the digest, with the `AlgorithmIdentifier.parameters` field absent
    /// (RFC 5246 section 4.7): the same as [`HashAlg::digest_info_prefix`] without the two octets `05 00`, and the two
    /// enclosing lengths two less.
    #[must_use]
    pub const fn digest_info_prefix_without_null(self) -> &'static [u8] {
        match self {
            Self::Md2 => &[
                0x30, 0x1e, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x02,
                0x04, 0x10,
            ],
            Self::Sha3_224 => &[
                0x30, 0x2b, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x07, 0x04, 0x1c,
            ],
            Self::Sha3_256 => &[
                0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x08, 0x04, 0x20,
            ],
            Self::Sha3_384 => &[
                0x30, 0x3f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x09, 0x04, 0x30,
            ],
            Self::Sha3_512 => &[
                0x30, 0x4f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x0a, 0x04, 0x40,
            ],
            Self::Shake128 | Self::Shake256 => &[],
            Self::Md5 => &[
                0x30, 0x1e, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
                0x04, 0x10,
            ],
            Self::Sha224 => &[
                0x30, 0x2b, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x04, 0x04, 0x1c,
            ],
            Self::Sha512_224 => &[
                0x30, 0x2b, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x05, 0x04, 0x1c,
            ],
            Self::Sha512_256 => &[
                0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x06, 0x04, 0x20,
            ],
            Self::Sha1 => &[
                0x30, 0x1f, 0x30, 0x07, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x04, 0x14,
            ],
            Self::Sha256 => &[
                0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x3f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x4f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x04, 0x40,
            ],
        }
    }
}

/// How [`RsaPublicKey::verify_pkcs1_v15_with_policy`] treats the `DigestInfo` of an RSASSA-PKCS1-v1_5 signature.
///
/// RFC 5246 section 4.7 says an implementation MUST accept a `DigestInfo` whose `AlgorithmIdentifier.parameters` are
/// absent as well as the NULL that RFC 8017 section 9.2 writes (a statement of TLS 1.2; RFC 9846 Appendix D keeps the
/// TLS 1.2 wire text). Accepting the absent form is also what lets a forger widen the set of blocks a verifier takes,
/// and the Wycheproof suite files the case under `acceptable` with the flag `MissingNull`. The default is therefore
/// [`RsaVerifyPolicy::Strict`], a documented deviation from RFC 5246 section 4.7 (decision D23) until the owner flips
/// it. Under either value the check stays a whole-block comparison against the canonical encoding(s): there is no
/// `DigestInfo` parser, so no other deviation (BER lengths, extra fields, trailing data) is ever accepted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RsaVerifyPolicy {
    /// Only the DER block of RFC 8017 section 9.2 with the explicit NULL parameters verifies (the default).
    #[default]
    Strict,
    /// Also accept the one other canonical DER encoding, with the `parameters` field absent (RFC 5246 section 4.7).
    AcceptMissingNullParameters,
}

/// The hashing RSASSA-PSS needs, supplied by the caller from its hash implementations.
pub trait RsaHasher {
    /// Set by this crate's own hasher, for the FIPS mode; an implementation outside the crate cannot set it.
    #[cfg(feature = "fips-mode")]
    #[doc(hidden)]
    fn module_hash(&self) -> Option<crate::fips::ModuleHash> {
        None
    }

    /// The digest of the concatenation of `parts` under `alg`. It must return exactly
    /// [`HashAlg::digest_len`] octets; the RSA code refuses anything else.
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8>;

    /// `out_len` octets of the extendable-output function of `alg` ([`HashAlg::Shake128`] or [`HashAlg::Shake256`])
    /// over the concatenation of `parts`: the mask generation function of RSASSA-PSS with SHAKE (RFC 8692 section
    /// 4.1.1). The default is `None`, which the RSA code treats as an error: an implementation that offers SHAKE
    /// overrides it.
    fn xof(&self, alg: HashAlg, parts: &[&[u8]], out_len: usize) -> Option<Vec<u8>> {
        let _ = (alg, parts, out_len);
        None
    }
}

/// An RSA public key.
#[derive(Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    n: Uint,
    e: Uint,
    k: usize,
}

impl fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPublicKey {{ modulus_bits: {}, exponent: {:?} }}",
            self.n.bits(),
            self.e
        )
    }
}

impl RsaPublicKey {
    /// Build a key from the big-endian modulus and exponent as they appear in a certificate (a
    /// leading zero octet is fine).
    ///
    /// # Errors
    ///
    /// As [`RsaPublicKey::new`], plus [`Error::TooLong`] for oversized integers.
    pub fn from_be_bytes(n: &[u8], e: &[u8]) -> Result<Self> {
        Self::new(Uint::from_be_bytes(n)?, Uint::from_be_bytes(e)?)
    }

    /// [`RsaPublicKey::new`], then the key rules of `policy` for checking a signature.
    ///
    /// # Errors
    ///
    /// As [`RsaPublicKey::new`]; [`Error::Policy`] when `policy` refuses RSA or this key's size.
    pub fn new_under_policy(n: Uint, e: Uint, policy: &Policy) -> Result<Self> {
        let key = Self::new(n, e)?;
        key.check_under_policy(policy)?;
        Ok(key)
    }

    /// [`RsaPublicKey::from_be_bytes`], then the key rules of `policy` for checking a signature.
    ///
    /// # Errors
    ///
    /// As [`RsaPublicKey::new_under_policy`], plus [`Error::TooLong`] for oversized integers.
    pub fn from_be_bytes_under_policy(n: &[u8], e: &[u8], policy: &Policy) -> Result<Self> {
        Self::new_under_policy(Uint::from_be_bytes(n)?, Uint::from_be_bytes(e)?, policy)
    }

    /// Whether `policy` lets this key check a signature: RSA allowed, modulus at least `rsa_min_verify_bits`, exponent
    /// at most `rsa_max_exponent_bits`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_under_policy(&self, policy: &Policy) -> Result<()> {
        policy.check_alg(Alg::Rsa)?;
        policy.check_rsa_public(self.n.bits(), self.e.bits())
    }

    /// The exponent's length in bits.
    #[must_use]
    pub fn exponent_bits(&self) -> usize {
        self.e.bits()
    }

    /// Build a key, applying the structural rules of the module documentation and no strength floor.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an even modulus, an even or tiny exponent, or an exponent not below the modulus;
    /// [`Error::TooLong`] for a modulus over [`MAX_BITS`].
    pub fn new(n: Uint, e: Uint) -> Result<Self> {
        let bits = n.bits();
        if bits > MAX_BITS {
            return Err(Error::TooLong("rsa modulus"));
        }
        if !n.is_odd() {
            return Err(Error::Invalid("rsa modulus is even"));
        }
        if !e.is_odd() || e.bits() < 2 {
            return Err(Error::Invalid(
                "rsa public exponent must be odd and at least 3",
            ));
        }
        if e >= n {
            return Err(Error::Invalid("rsa public exponent not below the modulus"));
        }
        Ok(Self {
            k: bits.div_ceil(8),
            n,
            e,
        })
    }

    /// The modulus length in bits.
    #[must_use]
    pub fn modulus_bits(&self) -> usize {
        self.n.bits()
    }

    /// The modulus length in octets (`k` in RFC 8017).
    #[must_use]
    pub const fn modulus_len(&self) -> usize {
        self.k
    }

    /// Is the exponent 65537 or larger, as every current certificate authority issues?
    #[must_use]
    pub fn has_conventional_exponent(&self) -> bool {
        self.e >= Uint::from_u64(65537)
    }

    /// RSAEP / RSAVP1: `x ^ e mod n` for `0 <= x < n`.
    fn public_op(&self, x: &Uint) -> Result<Uint> {
        if *x >= self.n {
            return Err(Error::Invalid("rsa representative out of range"));
        }
        x.mod_exp(&self.e, &self.n)
    }

    /// Steps 1 and 2 of the verification operations: length check, OS2IP, RSAVP1.
    fn recover(&self, sig: &[u8]) -> Result<Uint> {
        if sig.len() != self.k {
            return Err(BAD_SIGNATURE);
        }
        let s = Uint::from_be_bytes(sig)?;
        if s.is_zero() {
            return Err(BAD_SIGNATURE);
        }
        self.public_op(&s).map_err(|_| BAD_SIGNATURE)
    }

    /// RSASSA-PKCS1-v1_5-VERIFY (RFC 8017 section 8.2.2) over a digest the caller computed.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the signature does not verify or the digest length does not match
    /// `alg`; [`Error::Unsupported`] if the modulus is too short for the encoding.
    pub fn verify_pkcs1_v15(&self, alg: HashAlg, digest: &[u8], sig: &[u8]) -> Result<()> {
        self.verify_pkcs1_v15_with_policy(alg, digest, sig, RsaVerifyPolicy::Strict)
    }

    /// As [`RsaPublicKey::verify_pkcs1_v15`], with the `DigestInfo` policy chosen by the caller: under
    /// [`RsaVerifyPolicy::AcceptMissingNullParameters`] the block with absent hash parameters also verifies
    /// (RFC 5246 section 4.7, which says a TLS 1.2 implementation MUST accept it). The two canonical blocks are
    /// compared in full and in constant time; nothing else is parsed or accepted.
    ///
    /// # Errors
    ///
    /// As [`RsaPublicKey::verify_pkcs1_v15`].
    pub fn verify_pkcs1_v15_with_policy(
        &self,
        alg: HashAlg,
        digest: &[u8],
        sig: &[u8],
        policy: RsaVerifyPolicy,
    ) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::RSA_VERIFY)?;
        self.verify_pkcs1_v15_with_policy_unchecked(alg, digest, sig, policy)
    }

    /// [`verify_pkcs1_v15_with_policy`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn verify_pkcs1_v15_with_policy_unchecked(
        &self,
        alg: HashAlg,
        digest: &[u8],
        sig: &[u8],
        policy: RsaVerifyPolicy,
    ) -> Result<()> {
        let expected = emsa_pkcs1_v15(alg.digest_info_prefix(), alg, digest, self.k)?;
        let absent = match policy {
            RsaVerifyPolicy::Strict => None,
            RsaVerifyPolicy::AcceptMissingNullParameters => Some(emsa_pkcs1_v15(
                alg.digest_info_prefix_without_null(),
                alg,
                digest,
                self.k,
            )?),
        };
        let m = self.recover(sig)?;
        let em = m.to_be_bytes_padded(self.k).map_err(|_| BAD_SIGNATURE)?;
        let with_null = crate::ct::eq(&em, &expected);
        let without_null = absent.is_some_and(|a| crate::ct::eq(&em, &a));
        if with_null | without_null {
            Ok(())
        } else {
            Err(BAD_SIGNATURE)
        }
    }

    /// PKCS #1 v1.5 block-type-1 verification of `data` **without** a `DigestInfo` (RFC 2246 section 4.7: TLS 1.0
    /// and 1.1 sign the 36 octets `MD5(m) || SHA-1(m)` this way). Block type 0 is not accepted (erratum 1075 of
    /// RFC 4346). Only the legacy TLS engines call it; it is no general signature scheme.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the signature does not verify; [`Error::Unsupported`] if the modulus is too short.
    pub fn verify_pkcs1_v15_raw(&self, data: &[u8], sig: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: RSA PKCS#1 v1.5 without a DigestInfo is not approved (FIPS 186-5)",
        )?;
        let expected = emsa_pkcs1_v15_raw(data, self.k)?;
        let m = self.recover(sig)?;
        let em = m.to_be_bytes_padded(self.k).map_err(|_| BAD_SIGNATURE)?;
        if crate::ct::eq(&em, &expected) {
            Ok(())
        } else {
            Err(BAD_SIGNATURE)
        }
    }

    /// RSASSA-PSS-VERIFY (RFC 8017 section 8.1.2) over a digest the caller computed.
    ///
    /// `alg` hashes the message and the salted block, `mgf_alg` is the hash inside MGF1 and
    /// `salt_len` the salt length. TLS 1.3 (RFC 9846 section 4.3.3) uses the same hash for both
    /// and a salt as long as the digest.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the signature does not verify or the digest or hasher output has the
    /// wrong length.
    pub fn verify_pss<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        salt_len: usize,
        digest: &[u8],
        sig: &[u8],
    ) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            hasher.module_hash().is_some(),
            "FIPS mode: RSASSA-PSS needs the hashes of this crate (fips::ModuleHasher)",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::require(hasher.module_hash().map_or(&[], |hash| hash.0))?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            salt_len <= alg.digest_len(),
            "FIPS mode: the PSS salt is no longer than the digest (FIPS 186-5)",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::RSA_VERIFY)?;
        let hlen = alg.digest_len();
        if digest.len() != hlen {
            return Err(Error::Invalid("digest length does not match the hash"));
        }
        let m = self.recover(sig)?;
        let em_bits = self.n.bits() - 1;
        let em_len = em_bits.div_ceil(8);
        let em = m.to_be_bytes_padded(em_len).map_err(|_| BAD_SIGNATURE)?;
        // Steps 3 to 14 of EMSA-PSS-VERIFY.
        if em_len < hlen.saturating_add(salt_len).saturating_add(2) || em[em_len - 1] != 0xbc {
            return Err(BAD_SIGNATURE);
        }
        let (masked_db, rest) = em.split_at(em_len - hlen - 1);
        let h = &rest[..hlen];
        let top_mask = 0xffu8 >> (8 * em_len - em_bits);
        if masked_db[0] & !top_mask != 0 {
            return Err(BAD_SIGNATURE);
        }
        let mut db = mgf1(hasher, mgf_alg, h, masked_db.len())?;
        for (d, m) in db.iter_mut().zip(masked_db) {
            *d ^= m;
        }
        db[0] &= top_mask;
        let sep = em_len - hlen - salt_len - 2;
        if db[..sep].iter().any(|&b| b != 0) || db[sep] != 1 {
            return Err(BAD_SIGNATURE);
        }
        let salt = &db[sep + 1..];
        let h2 = hash_checked(hasher, alg, &[&[0u8; 8], digest, salt])?;
        if crate::ct::eq(h, &h2) {
            Ok(())
        } else {
            Err(BAD_SIGNATURE)
        }
    }

    /// RSAES-PKCS1-V1_5-ENCRYPT (RFC 8017 section 7.2.1). Kept as a primitive; see the module
    /// documentation on the deprecation of RSA key exchange.
    ///
    /// `ps` is the padding string: exactly `k - msg.len() - 3` octets, all nonzero and, by the
    /// caller's duty, random. It is a parameter because this crate has no randomness source.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if `msg` is longer than `k - 11`; [`Error::Invalid`] if `ps` has the
    /// wrong length or contains a zero octet.
    pub fn encrypt_pkcs1_v15(&self, msg: &[u8], ps: &[u8]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: RSAES-PKCS1-v1_5 is not approved (IG D.G)",
        )?;
        if msg.len() + 11 > self.k {
            return Err(Error::TooLong("message for rsa encryption"));
        }
        if ps.len() != self.k - msg.len() - 3 || ps.contains(&0) {
            return Err(Error::Invalid("rsa padding string"));
        }
        // The padded plaintext: allocated at its final size, so no growth leaves a copy, and wiped on every exit.
        let mut em = Secret::new(Vec::with_capacity(self.k));
        em.extend_from_slice(&[0, 2]);
        em.extend_from_slice(ps);
        em.push(0);
        em.extend_from_slice(msg);
        let c = self.public_op(&Uint::from_be_bytes(&em)?)?;
        c.to_be_bytes_padded(self.k)
    }
}

// ---- the operations under a policy -----------------------------------------------------------------------------
//
// Each is the plain operation after the rules of a [`Policy`] have been checked. The checks read public values only
// (sizes, the hash name, the choice of scheme), so they add no secret-dependent branch.

impl RsaPublicKey {
    /// [`RsaPublicKey::verify_pkcs1_v15_with_policy`] after the rules of `policy`: RSA allowed, the key's size and
    /// exponent, and `alg` in `verify_hashes`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPublicKey::verify_pkcs1_v15`].
    pub fn verify_pkcs1_v15_under_policy(
        &self,
        alg: HashAlg,
        digest: &[u8],
        sig: &[u8],
        digest_info: RsaVerifyPolicy,
        policy: &Policy,
    ) -> Result<()> {
        self.check_under_policy(policy)?;
        policy.check_verify_hash(alg.hash_id())?;
        self.verify_pkcs1_v15_with_policy(alg, digest, sig, digest_info)
    }

    /// [`RsaPublicKey::verify_pkcs1_v15_raw`] after the rules of `policy`: [`Alg::RsaPkcs1Raw`] and the key rules.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPublicKey::verify_pkcs1_v15_raw`].
    pub fn verify_pkcs1_v15_raw_under_policy(
        &self,
        data: &[u8],
        sig: &[u8],
        policy: &Policy,
    ) -> Result<()> {
        policy.check_alg(Alg::RsaPkcs1Raw)?;
        self.check_under_policy(policy)?;
        self.verify_pkcs1_v15_raw(data, sig)
    }

    /// [`RsaPublicKey::verify_pss`] after the rules of `policy`: the key rules, `alg` and `mgf_alg` in
    /// `verify_hashes`, and the salt rule.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPublicKey::verify_pss`].
    #[allow(clippy::too_many_arguments, reason = "`verify_pss` and a policy")]
    pub fn verify_pss_under_policy<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        salt_len: usize,
        digest: &[u8],
        sig: &[u8],
        policy: &Policy,
    ) -> Result<()> {
        self.check_under_policy(policy)?;
        policy.check_verify_hash(alg.hash_id())?;
        policy.check_verify_hash(mgf_alg.hash_id())?;
        policy.check_pss_salt(salt_len, alg.digest_len())?;
        self.verify_pss(hasher, alg, mgf_alg, salt_len, digest, sig)
    }

    /// [`RsaPublicKey::encrypt_pkcs1_v15`] after the rules of `policy`: [`Alg::RsaPkcs1Encryption`] and the key rules.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPublicKey::encrypt_pkcs1_v15`].
    pub fn encrypt_pkcs1_v15_under_policy(
        &self,
        msg: &[u8],
        ps: &[u8],
        policy: &Policy,
    ) -> Result<Vec<u8>> {
        policy.check_alg(Alg::RsaPkcs1Encryption)?;
        self.check_under_policy(policy)?;
        self.encrypt_pkcs1_v15(msg, ps)
    }
}

impl RsaPrivateKey {
    /// Whether `policy` lets this key sign or decrypt: RSA allowed, and the signing rules for the modulus, the
    /// exponent and the parity of the modulus length.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_under_policy(&self, policy: &Policy) -> Result<()> {
        policy.check_alg(Alg::Rsa)?;
        policy.check_rsa_private(
            self.public.n.bits(),
            self.public.e.bits(),
            self.public.has_conventional_exponent(),
        )
    }

    /// [`RsaPrivateKey::sign_pkcs1_v15`] after the rules of `policy`: the signing rules for the key and `alg` in
    /// `sign_hashes`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPrivateKey::sign_pkcs1_v15`].
    pub fn sign_pkcs1_v15_under_policy(
        &self,
        alg: HashAlg,
        digest: &[u8],
        policy: &Policy,
    ) -> Result<Vec<u8>> {
        self.check_under_policy(policy)?;
        policy.check_sign_hash(alg.hash_id())?;
        self.sign_pkcs1_v15(alg, digest)
    }

    /// [`RsaPrivateKey::sign_pkcs1_v15_raw`] after the rules of `policy`: [`Alg::RsaPkcs1Raw`] and the signing rules.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPrivateKey::sign_pkcs1_v15_raw`].
    pub fn sign_pkcs1_v15_raw_under_policy(&self, data: &[u8], policy: &Policy) -> Result<Vec<u8>> {
        policy.check_alg(Alg::RsaPkcs1Raw)?;
        self.check_under_policy(policy)?;
        self.sign_pkcs1_v15_raw(data)
    }

    /// [`RsaPrivateKey::sign_pss`] after the rules of `policy`: the signing rules, `alg` and `mgf_alg` in
    /// `sign_hashes`, and the salt rule.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPrivateKey::sign_pss`].
    pub fn sign_pss_under_policy<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        digest: &[u8],
        salt: &[u8],
        policy: &Policy,
    ) -> Result<Vec<u8>> {
        self.check_under_policy(policy)?;
        policy.check_sign_hash(alg.hash_id())?;
        policy.check_sign_hash(mgf_alg.hash_id())?;
        policy.check_pss_salt(salt.len(), alg.digest_len())?;
        self.sign_pss(hasher, alg, mgf_alg, digest, salt)
    }

    /// [`RsaPrivateKey::decrypt_pkcs1_v15_fixed`] after the rules of `policy`: [`Alg::RsaPkcs1Encryption`] and the
    /// signing rules for the key. The refusal is returned as an error before the ciphertext is looked at; the
    /// fallback behaviour of the plain function is unchanged for everything the policy allows.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; the decryption itself never fails.
    pub fn decrypt_pkcs1_v15_fixed_under_policy(
        &self,
        ct: &[u8],
        fallback: &[u8],
        policy: &Policy,
    ) -> Result<Vec<u8>> {
        policy.check_alg(Alg::RsaPkcs1Encryption)?;
        self.check_under_policy(policy)?;
        Ok(self.decrypt_pkcs1_v15_fixed(ct, fallback))
    }

    /// [`RsaPrivateKey::decrypt_pkcs1_v15`] after the rules of `policy`; as for the plain function, it is
    /// oracle-shaped and not for a peer's ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPrivateKey::decrypt_pkcs1_v15`].
    pub fn decrypt_pkcs1_v15_under_policy(&self, ct: &[u8], policy: &Policy) -> Result<Vec<u8>> {
        policy.check_alg(Alg::RsaPkcs1Encryption)?;
        self.check_under_policy(policy)?;
        self.decrypt_pkcs1_v15(ct)
    }
}

/// EMSA-PKCS1-v1_5-ENCODE (RFC 8017 section 9.2) over a digest.
fn emsa_pkcs1_v15(prefix: &[u8], alg: HashAlg, digest: &[u8], em_len: usize) -> Result<Vec<u8>> {
    if digest.len() != alg.digest_len() {
        return Err(Error::Invalid("digest length does not match the hash"));
    }
    if !alg.has_digest_info() {
        return Err(Error::Unsupported("no DigestInfo is defined for SHAKE"));
    }
    let t_len = prefix.len() + digest.len();
    if em_len < t_len + 11 {
        return Err(Error::Unsupported("rsa modulus too short for the encoding"));
    }
    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&[0, 1]);
    em.resize(em_len - t_len - 1, 0xff);
    em.push(0);
    em.extend_from_slice(prefix);
    em.extend_from_slice(digest);
    Ok(em)
}

/// The block-type-1 encoding of RFC 2246 section 4.7 and RFC 8017 section 9.2 **without** a `DigestInfo`: `00 01 FF..FF
/// 00 || data`, with at least eight `FF` octets. TLS 1.0 and 1.1 sign the 36 octets `MD5 || SHA-1` this way.
fn emsa_pkcs1_v15_raw(data: &[u8], em_len: usize) -> Result<Vec<u8>> {
    if em_len < data.len() + 11 {
        return Err(Error::Unsupported("rsa modulus too short for the encoding"));
    }
    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&[0, 1]);
    em.resize(em_len - data.len() - 1, 0xff);
    em.push(0);
    em.extend_from_slice(data);
    Ok(em)
}

fn hash_checked<H: RsaHasher>(hasher: &H, alg: HashAlg, parts: &[&[u8]]) -> Result<Vec<u8>> {
    let out = hasher.digest(alg, parts);
    if out.len() == alg.digest_len() {
        Ok(out)
    } else {
        Err(Error::Invalid("hasher returned the wrong digest length"))
    }
}

/// The mask generation function for `alg`: MGF1 over `alg` (RFC 8017 appendix B.2.1), or for a SHAKE the XOF itself
/// (RFC 8692 section 4.1.1).
fn mgf1<H: RsaHasher>(hasher: &H, alg: HashAlg, seed: &[u8], len: usize) -> Result<Vec<u8>> {
    if alg.is_shake() {
        let out = hasher
            .xof(alg, &[seed], len)
            .ok_or(Error::Unsupported("the hasher offers no SHAKE output"))?;
        return if out.len() == len {
            Ok(out)
        } else {
            Err(Error::Invalid("hasher returned the wrong mask length"))
        };
    }
    let mut out = Vec::with_capacity(len + alg.digest_len());
    let mut counter = 0u32;
    while out.len() < len {
        // The seed of a decryption is secret, and so is every block of its mask: wipe each after it is copied.
        let mut block = hash_checked(hasher, alg, &[seed, &counter.to_be_bytes()])?;
        out.extend_from_slice(&block);
        ct::zeroize(&mut block);
        counter = counter.checked_add(1).ok_or(Error::TooLong("mgf1 mask"))?;
    }
    out.truncate(len);
    Ok(out)
}

/// The low octet of a word; the callers have masked it already.
#[allow(clippy::cast_possible_truncation)]
const fn lo8(x: u32) -> u8 {
    x as u8
}

mod crt_key;
mod encrypt;
mod keygen;
pub use keygen::RsaKeyGenError;

/// The Chinese-remainder form of a private key (RFC 8017 section 3.2, second representation): the two primes, `dP = d
/// mod (p - 1)`, `dQ = d mod (q - 1)` and `qInv = q ^ -1 mod p`.
#[derive(Clone)]
struct CrtParts {
    p: Uint,
    q: Uint,
    dp: Uint,
    dq: Uint,
    qinv: Uint,
}

/// An RSA private key: `(n, e, d)`, or the Chinese-remainder components (`p`, `q`, `dP`, `dQ`, `qInv`), or both. With
/// the components every private operation exponentiates modulo the two primes (about four times faster than modulo `n`)
/// and is **re-checked with the public exponent before it is released**, so a fault in one half cannot leak a factor
/// of `n`. `Debug` prints nothing secret.
#[derive(Clone)]
pub struct RsaPrivateKey {
    public: RsaPublicKey,
    d: Option<Uint>,
    crt: Option<CrtParts>,
}

impl fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPrivateKey {{ modulus_bits: {}, d: <redacted> }}",
            self.public.modulus_bits()
        )
    }
}

impl RsaPrivateKey {
    /// Build from big-endian `n`, `e` and `d`.
    ///
    /// # Errors
    ///
    /// As [`RsaPublicKey::new`]; [`Error::Invalid`] if `d` is even (it is coprime to an even
    /// group order, so it must be odd) or not below `n`. Consistency of `d` with the unknown
    /// factorisation cannot be checked here; use [`RsaPrivateKey::check_pair`].
    pub fn from_be_bytes(n: &[u8], e: &[u8], d: &[u8]) -> Result<Self> {
        let public = RsaPublicKey::from_be_bytes(n, e)?;
        let d = Uint::from_be_bytes(d)?;
        if !d.is_odd() || d >= public.n {
            return Err(Error::Invalid("rsa private exponent"));
        }
        Ok(Self {
            public,
            d: Some(d),
            crt: None,
        })
    }

    /// The matching public key.
    #[must_use]
    pub const fn public_key(&self) -> &RsaPublicKey {
        &self.public
    }

    /// Run a private operation on a fixed sample and the public operation back, returning
    /// whether `(n, e, d)` are mutually consistent for that sample.
    ///
    /// # Errors
    ///
    /// Only for internal size failures.
    pub fn check_pair(&self) -> Result<bool> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::RSA_SIGN)?;
        // a fixed probe below `n`; half of `n` for a modulus of 57 bits or fewer
        let probe = Uint::from_u64(0x0123_4567_89ab_cdef);
        let probe = if probe < self.public.n {
            probe
        } else {
            self.public.n.shr(1)
        };
        match self.private_op(&probe) {
            Ok(back) => Ok(self.public.public_op(&back)? == probe),
            Err(_) => Ok(false),
        }
    }

    /// RSADP / RSASP1: `c ^ d mod n` for `0 <= c < n`, re-checked with the public exponent.
    ///
    /// The result is the fixed-width encoding of the representative, in a guard that wipes it. For a
    /// decryption it is the padded plaintext, so it is never handed to a variable-time [`Uint`] operation:
    /// the ladder, the re-check and the encoding stay on fixed-width limbs (`Uint::rsa_private_block`).
    fn private_block(&self, c: &Uint) -> Result<Secret<Vec<u8>>> {
        match (&self.crt, &self.d) {
            (Some(k), _) => c.rsa_crt_block(
                &k.p,
                &k.q,
                &k.dp,
                &k.dq,
                &k.qinv,
                &self.public.e,
                &self.public.n,
            ),
            (None, Some(d)) => c.rsa_private_block(d, &self.public.e, &self.public.n),
            (None, None) => Err(Error::Invalid("rsa private key has no exponent")),
        }
    }

    /// [`RsaPrivateKey::private_block`] as a [`Uint`], for callers whose result is public (a signature, the
    /// key-pair probe). Never use it on a decrypted block: `Uint` trims and compares in variable time.
    fn private_op(&self, c: &Uint) -> Result<Uint> {
        Uint::from_be_bytes(&self.private_block(c)?)
    }

    /// RSASSA-PKCS1-v1_5-SIGN over a digest.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a digest of the wrong length or a failed self-check;
    /// [`Error::Unsupported`] if the modulus is too short.
    pub fn sign_pkcs1_v15(&self, alg: HashAlg, digest: &[u8]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            !matches!(alg, HashAlg::Sha1 | HashAlg::Md2 | HashAlg::Md5),
            "FIPS mode: SHA-1, MD5 and MD2 are not used to generate signatures",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            self.public.n.bits() >= 2048 && self.public.n.bits() % 2 == 0,
            "FIPS mode: RSA signing needs a modulus of an even number of bits, 2048 or more",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            self.public.has_conventional_exponent() && self.public.e.bits() <= 256,
            "FIPS mode: the RSA public exponent is between 2^16 and 2^256",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::RSA_SIGN)?;
        self.sign_pkcs1_v15_unchecked(alg, digest)
    }

    /// [`sign_pkcs1_v15`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn sign_pkcs1_v15_unchecked(&self, alg: HashAlg, digest: &[u8]) -> Result<Vec<u8>> {
        let k = self.public.k;
        let em = emsa_pkcs1_v15(alg.digest_info_prefix(), alg, digest, k)?;
        let s = self.private_block(&Uint::from_be_bytes(&em)?)?;
        Ok(s.to_vec()) // a signature: public
    }

    /// The signing counterpart of [`RsaPublicKey::verify_pkcs1_v15_raw`]: a block-type-1 signature over `data` with
    /// no `DigestInfo`, for the legacy TLS test peer.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the modulus is too short; [`Error::Invalid`] for a failed self-check.
    pub fn sign_pkcs1_v15_raw(&self, data: &[u8]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: RSA PKCS#1 v1.5 without a DigestInfo is not approved (FIPS 186-5)",
        )?;
        let k = self.public.k;
        let em = emsa_pkcs1_v15_raw(data, k)?;
        let s = self.private_block(&Uint::from_be_bytes(&em)?)?;
        Ok(s.to_vec())
    }

    /// RSASSA-PSS-SIGN over a digest, with the salt supplied by the caller.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong digest length, a modulus too short for the salt, or a
    /// failed self-check.
    pub fn sign_pss<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        digest: &[u8],
        salt: &[u8],
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            hasher.module_hash().is_some(),
            "FIPS mode: RSASSA-PSS needs the hashes of this crate (fips::ModuleHasher)",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            alg != HashAlg::Sha1,
            "FIPS mode: SHA-1 is not used to generate signatures",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            mgf_alg != HashAlg::Sha1,
            "FIPS mode: SHA-1 is not used to generate signatures",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::require(hasher.module_hash().map_or(&[], |hash| hash.0))?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            salt.len() <= alg.digest_len(),
            "FIPS mode: the PSS salt is no longer than the digest (FIPS 186-5)",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            self.public.n.bits() >= 2048 && self.public.n.bits() % 2 == 0,
            "FIPS mode: RSA signing needs a modulus of an even number of bits, 2048 or more",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            self.public.has_conventional_exponent() && self.public.e.bits() <= 256,
            "FIPS mode: the RSA public exponent is between 2^16 and 2^256",
        )?;
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::RSA_SIGN)?;
        let hlen = alg.digest_len();
        if digest.len() != hlen {
            return Err(Error::Invalid("digest length does not match the hash"));
        }
        let em_bits = self.public.n.bits() - 1;
        let em_len = em_bits.div_ceil(8);
        if em_len < hlen + salt.len() + 2 {
            return Err(Error::Invalid("rsa modulus too short for the salt"));
        }
        let h = hash_checked(hasher, alg, &[&[0u8; 8], digest, salt])?;
        let sep = em_len - hlen - salt.len() - 2;
        let mut db = vec![0u8; sep];
        db.push(1);
        db.extend_from_slice(salt);
        let mask = mgf1(hasher, mgf_alg, &h, db.len())?;
        for (d, m) in db.iter_mut().zip(&mask) {
            *d ^= m;
        }
        db[0] &= 0xffu8 >> (8 * em_len - em_bits);
        let mut em = db;
        em.extend_from_slice(&h);
        em.push(0xbc);
        let s = self.private_block(&Uint::from_be_bytes(&em)?)?;
        Ok(s.to_vec()) // a signature: public
    }

    /// RSAES-PKCS1-V1_5-DECRYPT (RFC 8017 section 7.2.2) with a single verdict.
    ///
    /// **Oracle-shaped by its interface: do not use this on ciphertext from a peer.** The padding is checked
    /// by a scan that visits every octet of the block with masks (no `position`, no early return), so the
    /// time of the parse does not depend on where the separator is or on which check failed; what is left is
    /// the verdict itself. The single error says only that the padding was bad, which is exactly the
    /// success-or-failure bit a Bleichenbacher attacker needs, and the length of the message is the length of
    /// the returned vector. Both are the interface, not the timing: any caller that acts on them hands them to
    /// whoever can observe the action. For TLS, where the peer chooses the ciphertext, use
    /// [`RsaPrivateKey::decrypt_pkcs1_v15_fixed`], the form that returns a fallback instead of an error.
    /// RSA key exchange is itself refused by default (decision D9, RFC 10015).
    ///
    /// # Errors
    ///
    /// One [`Error::Invalid`] for every malformed ciphertext or padding.
    #[allow(
        clippy::needless_bitwise_bool,
        reason = "`&` computes every term: `&&` could branch on a value derived from the decrypted block"
    )]
    pub fn decrypt_pkcs1_v15(&self, ct: &[u8]) -> Result<Vec<u8>> {
        const BAD: Error = Error::Invalid("rsa decryption error");
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: RSAES-PKCS1-v1_5 is not approved (IG D.G)",
        )?;
        let k = self.public.k;
        if ct.len() != k || k < 11 {
            return Err(BAD);
        }
        let c = Uint::from_be_bytes(ct)?;
        let em = self.private_block(&c).map_err(|_| BAD)?;
        // The first zero octet after the two header octets, by a masked scan of the whole block.
        let mut sep = 0u64;
        let mut seen = false;
        for (i, &b) in (2u64..).zip(&em[2..]) {
            let zero = ct::is_zero_u8(b);
            sep = ct::select_u64(zero & !seen, i, sep);
            seen |= zero;
        }
        // `sep >= 10` (at least eight padding octets) without a comparison branch: `sep` is below 2^63.
        let long_enough = (sep.wrapping_sub(10) >> 63) == 0;
        let header = ct::is_zero_u8(em[0] | (em[1] ^ 2));
        // `&`, not `&&`: every term is computed.
        if !(header & seen & long_enough) {
            return Err(BAD);
        }
        let sep = usize::try_from(sep).map_err(|_| BAD)?;
        Ok(em[sep + 1..].to_vec())
    }

    /// Decrypt a message of known length, returning `fallback` (same length) instead of any
    /// error, as TLS 1.2 requires for the premaster secret (RFC 5246 section 7.4.7.1, unverified
    /// in detail; that RFC is obsoleted by RFC 9846). The padding is checked with masks, with no
    /// branch on the decrypted bytes; whether the ciphertext length and range are acceptable is
    /// public.
    ///
    /// The caller must make `fallback` fresh random per connection.
    ///
    /// This is the documented safe form: the one to use for ciphertext chosen by a peer. The decrypted
    /// block is wiped before this returns; only the returned copy of the message (or the fallback) outlives
    /// the call, and it is the caller's to wipe.
    #[must_use]
    pub fn decrypt_pkcs1_v15_fixed(&self, ct: &[u8], fallback: &[u8]) -> Vec<u8> {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: RSAES-PKCS1-v1_5 is not approved (IG D.G)");
        let k = self.public.k;
        let l = fallback.len();
        if ct.len() != k || l + 11 > k {
            return fallback.to_vec();
        }
        let em = Uint::from_be_bytes(ct).and_then(|c| self.private_block(&c));
        let Ok(em) = em else {
            return fallback.to_vec();
        };
        let sep = k - l - 1;
        let mut bad = u32::from(em[0]) | u32::from(em[1] ^ 2) | u32::from(em[sep]);
        for &b in &em[2..sep] {
            bad |= (u32::from(b).wrapping_sub(1) >> 8) & 1;
        }
        // 0xff if anything was wrong, else 0x00, without branching.
        let mask = lo8(core::hint::black_box(
            ((bad | bad.wrapping_neg()) >> 31).wrapping_neg(),
        ));
        fallback
            .iter()
            .zip(&em[k - l..])
            .map(|(&f, &m)| (f & mask) | (m & !mask))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 1128-bit modulus from two Mersenne primes (`2^521 - 1`, `2^607 - 1`), 141 octets, with the exponent
    /// pair from the variable-time `mod_inverse` on public values (no outside tool).
    fn key() -> RsaPrivateKey {
        let one = Uint::one();
        let p = Uint::one().shl(521).unwrap().sub(&one).unwrap();
        let q = Uint::one().shl(607).unwrap().sub(&one).unwrap();
        let phi = p.sub(&one).unwrap().mul(&q.sub(&one).unwrap()).unwrap();
        let e = Uint::from_u64(65537);
        let d = e.mod_inverse(&phi).unwrap();
        RsaPrivateKey::from_be_bytes(
            &p.mul(&q).unwrap().to_be_bytes(),
            &e.to_be_bytes(),
            &d.to_be_bytes(),
        )
        .unwrap()
    }

    fn encrypt_block(key: &RsaPrivateKey, em: &[u8]) -> Vec<u8> {
        let public = key.public_key();
        let c = Uint::from_be_bytes(em)
            .unwrap()
            .mod_exp(&public.e, &public.n)
            .unwrap();
        c.to_be_bytes_padded(public.k).unwrap()
    }

    /// The decrypted block (the whole padded plaintext, premaster secret included) is held in a guard that
    /// wipes it, on the success path and on the substitution path, and the decryption is correct.
    #[test]
    fn decryption_wipes_the_decrypted_block() {
        let key = key();
        assert_eq!(key.public.k, 141);
        let mut em = vec![0u8, 2];
        em.extend_from_slice(&[0x11; 130]);
        em.push(0);
        em.extend_from_slice(b"secret!!");
        let c = encrypt_block(&key, &em);
        let fallback = [0xeeu8; 8];
        let before = crate::ct::observe::nonzero_drops();
        assert_eq!(key.decrypt_pkcs1_v15_fixed(&c, &fallback), b"secret!!");
        let blocks = crate::ct::observe::nonzero_drops() - before;
        // The ladder and re-check guards (17) plus the decrypted block itself.
        assert_eq!(blocks, 18);
        let mut bad = em.clone();
        bad[1] = 1;
        let c = encrypt_block(&key, &bad);
        let before = crate::ct::observe::nonzero_drops(); // after the public-key encryption, which has guards too
        assert_eq!(key.decrypt_pkcs1_v15_fixed(&c, &fallback), fallback);
        assert_eq!(crate::ct::observe::nonzero_drops() - before, 18);
        // The generic form decrypts the same block and also wipes it.
        let c = encrypt_block(&key, &em);
        assert_eq!(key.decrypt_pkcs1_v15(&c).unwrap(), b"secret!!");
    }

    /// Encryption wipes the padded plaintext and what the public exponentiation derives from it.
    #[test]
    fn encryption_wipes_the_padded_block() {
        use crate::ct::observe;
        let key = key();
        let k = key.public.k;
        let ps = vec![0x11; k - 8 - 3];
        let (drops, octets) = (observe::nonzero_drops(), observe::vec_octets());
        key.public.encrypt_pkcs1_v15(b"secret!!", &ps).unwrap();
        // The block, `to_mont`'s padded base, the scratch space, the base and two accumulators.
        assert_eq!(observe::nonzero_drops() - drops, 6);
        assert_eq!(observe::vec_octets() - octets, k, "the padded block");
    }

    /// The private operation performs the same Montgomery products and selects whatever the padded block
    /// holds: a valid block with the separator early or late, a bad header, no separator, a short padding
    /// string, an empty message, and for both decrypting forms and for signing. (The masked parse after the
    /// private operation does no field work; its structure is in the source and is measured in
    /// `tests/constant_time.rs`.) The trace is of the whole call, so a branch that skipped the private
    /// operation for a block that is going to be rejected would change it.
    #[test]
    fn the_private_operation_performs_the_same_operations_for_every_block() {
        use crate::mont::trace;
        let key = key();
        let k = key.public.k;
        let block = |kind: u8, sep: usize| {
            let mut em = vec![0u8, 2];
            em.extend_from_slice(&vec![0x11; sep - 2]);
            em.push(0);
            em.resize(k, 0x77);
            match kind {
                1 => em[1] = 1,
                2 => em[0] = 1,
                3 => em[2..].fill(0x11),
                _ => {}
            }
            em
        };
        let fallback = [0xeeu8; 8];
        let blocks = [
            block(0, k - 9),
            block(0, 10),
            block(0, 9),
            block(0, 2),
            block(0, k - 1),
            block(1, 40),
            block(2, 40),
            block(3, 40),
        ];
        let mut reference = None;
        for em in &blocks {
            let c = encrypt_block(&key, em);
            let (t, _) = trace::of(|| key.decrypt_pkcs1_v15_fixed(&c, &fallback));
            let (t2, _) = trace::of(|| key.decrypt_pkcs1_v15(&c));
            assert_eq!(t, t2, "the two forms do the same private operation");
            assert_eq!(*reference.get_or_insert(t), t, "block {:?}", &em[..12]);
            assert!(t.0 > 100);
        }
        let digest = [0x5au8; 32];
        let (a, _) = trace::of(|| key.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap());
        let (b, _) = trace::of(|| key.sign_pkcs1_v15(HashAlg::Sha256, &[0u8; 32]).unwrap());
        assert_eq!(a, b);
    }
}

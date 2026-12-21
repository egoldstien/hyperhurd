//! Policy: what a caller refuses, kept apart from what the primitives can do.
//!
//! **The rule (owner, 2026-12-16): cryptokit is an implementation, not a preference.** A primitive accepts every
//! algorithm, key size and parameter that a published protocol uses (DNSSEC's 512-bit RSA keys, an RSA public exponent
//! of 4096 bits, a truncated MAC, SHA-1 in a certificate) and refuses only input that is malformed or that breaks a
//! security property every protocol needs (a point off the curve, a non-canonical Ed25519 `S`, an even RSA modulus).
//! What a *deployment* refuses (no RSA under 3072 bits, no SHA-1, only ML-KEM-1024) is a [`Policy`], a small `Copy`
//! value the caller builds or picks and passes to the `*_under_policy` variants of the operations. There is no global
//! policy and nothing here allocates.
//!
//! The ready-made profiles are constants:
//!
//! * [`Policy::PERMISSIVE`], the default of every function that takes no policy: structural validity only.
//! * [`Policy::FIPS`], a static rendering of the **subset** of the rules of the `fips-mode` feature that are limits on
//!   inputs (key sizes, hashes, algorithms). The run-time mode (self-tests, the error state, pair-wise tests, refusing
//!   caller-chosen nonces) stays in `crate::fips` and is unchanged. Neither is a FIPS 140-3 validation.
//! * [`Policy::CNSA2`], the algorithm set of the Commercial National Security Algorithm Suite 2.0 **as the IETF profile
//!   draft states it**; see the documentation of the constant for what was read and what was not.
//!
//! A profile is a starting point: the fields are public, so `let mut p = Policy::PERMISSIVE; p.rsa_min_sign_bits = 3072;`
//! builds a custom one (the struct is `non_exhaustive`, so a new field is not a breaking change).
//!
//! # What a policy does not do
//!
//! A policy refuses an operation; it never makes one safer. It cannot see a key's origin or how many times it was used,
//! and it is checked where a `*_under_policy` function is called: a caller that calls the plain function has chosen
//! [`Policy::PERMISSIVE`].
//!
//! <!-- example: policy pbkdf2 -->
//! # Example
//!
//! The same call under three policies. The plain function derives whatever it is given, `Policy::FIPS` asks for a 16-octet
//! salt and 1000 iterations (SP 800-132) and refuses before it computes, and a custom profile is a copy of one with a field
//! changed. The example needs the `pbkdf2` and `sha2` features.
//!
//! ```
//! # #[cfg(all(feature = "pbkdf2", feature = "sha2"))]
//! # {
//! use cryptokit::error::Error;
//! use cryptokit::pbkdf2::pbkdf2_under_policy;
//! use cryptokit::policy::Policy;
//! use cryptokit::sha2::Sha256;
//!
//! let mut out = [0u8; 64];
//! // Permissive: the first vector of RFC 7914 section 11 (one iteration, a 4-octet salt).
//! pbkdf2_under_policy::<Sha256>(b"passwd", b"salt", 1, &mut out, &Policy::PERMISSIVE).unwrap();
//! assert_eq!(out[..4], [0x55, 0xac, 0x04, 0x6e]);
//!
//! // FIPS: refused, with the reason, and nothing is written.
//! let mut refused = [0u8; 64];
//! let err = pbkdf2_under_policy::<Sha256>(b"passwd", b"salt", 1, &mut refused, &Policy::FIPS).unwrap_err();
//! assert!(matches!(err, Error::Policy(_)));
//! assert_eq!(refused, [0u8; 64]);
//!
//! // A custom profile: start from one and change what you need.
//! let mut mine = Policy::PERMISSIVE;
//! mine.kdf_min_iterations = 100_000;
//! assert!(pbkdf2_under_policy::<Sha256>(b"passwd", b"salt", 1, &mut refused, &mine).is_err());
//! assert!(pbkdf2_under_policy::<Sha256>(b"passwd", b"salt", 100_000, &mut refused, &mine).is_ok());
//! # }
//! ```
//!
//! A plain function never consults a policy: `pbkdf2::pbkdf2` would have accepted the one iteration under all three.

use crate::error::{Error, Result};

/// Defines a set of a small `Copy` enum as a bit mask, with `const` constructors so that profiles can be constants.
macro_rules! bit_set {
    ($(#[$meta:meta])* $set:ident of $item:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $set(u128);

        impl $set {
            /// The empty set.
            pub const NONE: Self = Self(0);
            /// Every member, present and future.
            pub const ALL: Self = Self(u128::MAX);

            /// The set of exactly `items`.
            #[must_use]
            pub const fn of(items: &[$item]) -> Self {
                let mut bits = 0u128;
                let mut i = 0;
                while i < items.len() {
                    bits |= 1u128 << (items[i] as u32);
                    i += 1;
                }
                Self(bits)
            }

            /// Whether `item` is a member.
            #[must_use]
            pub const fn contains(self, item: $item) -> bool {
                self.0 & (1u128 << (item as u32)) != 0
            }

            /// This set with `item` added.
            #[must_use]
            pub const fn with(self, item: $item) -> Self {
                Self(self.0 | (1u128 << (item as u32)))
            }

            /// This set with `item` removed.
            #[must_use]
            pub const fn without(self, item: $item) -> Self {
                Self(self.0 & !(1u128 << (item as u32)))
            }
        }
    };
}

/// A kind of operation or algorithm family a policy can switch off as a whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Alg {
    /// RSA signatures: RSASSA-PKCS1-v1_5 with a `DigestInfo` and RSASSA-PSS.
    Rsa,
    /// RSAES-PKCS1-v1_5 encryption and decryption (TLS 1.2 key exchange, deprecated by RFC 10015).
    RsaPkcs1Encryption,
    /// Block-type-1 RSA signatures without a `DigestInfo` (TLS 1.0 and 1.1).
    RsaPkcs1Raw,
    /// RSAES-OAEP encryption and decryption (RFC 8017 section 7.1).
    RsaOaep,
    /// RSA with no padding: the bare RSAEP and RSADP primitives (RFC 8017 section 5.1).
    RsaNoPadding,
    /// ECDSA.
    Ecdsa,
    /// ECDH over the NIST curves.
    Ecdh,
    /// Finite-field Diffie-Hellman.
    Ffdh,
    /// DSA: legacy, and verify-only in FIPS 186-5 (see [`Policy::check_dsa_sign`], [`Policy::check_dsa_verify`]).
    Dsa,
    /// X25519.
    X25519,
    /// X448.
    X448,
    /// Ed25519.
    Ed25519,
    /// Ed25519ctx (RFC 8032 section 5.1): not in FIPS 186-5.
    Ed25519Ctx,
    /// Ed25519ph (RFC 8032 section 5.1; `HashEdDSA` of FIPS 186-5 section 7.8).
    Ed25519Ph,
    /// Ed448 (RFC 8032 section 5.2), with or without a context.
    Ed448,
    /// Ed448ph (RFC 8032 section 5.2).
    Ed448Ph,
    /// ML-KEM.
    MlKem,
    /// ML-DSA, pure.
    MlDsa,
    /// HashML-DSA, the pre-hash form.
    HashMlDsa,
    /// SLH-DSA, pure.
    SlhDsa,
    /// HashSLH-DSA, the pre-hash form.
    HashSlhDsa,
    /// LMS and HSS.
    Lms,
    /// XMSS and XMSS^MT.
    Xmss,
    /// HMAC.
    Hmac,
    /// HKDF.
    Hkdf,
    /// PBKDF2 and PBKDF1 (RFC 8018, SP 800-132).
    Pbkdf2,
    /// The key derivations over a PRF: SP 800-108 (counter, feedback, double-pipeline), `IKEv2` `prf+`, the TLS PRF and
    /// the SSH key derivation.
    Kbkdf,
    /// KMAC, and the KDF built on it (SP 800-185, SP 800-108 section 4.4).
    Kmac,
    /// AES in Galois/Counter Mode.
    AesGcm,
    /// AES in cipher block chaining mode.
    AesCbc,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
    /// AES in counter mode (SP 800-38A section 6.5; RFC 3686, RFC 4344).
    AesCtr,
    /// AES-CMAC (SP 800-38B, RFC 4493) and the CMAC-based functions over it.
    AesCmac,
    /// AES-CCM (SP 800-38C, RFC 3610).
    AesCcm,
    /// AES key wrap and key wrap with padding (SP 800-38F, RFC 3394, RFC 5649).
    AesKeyWrap,
    /// AES in CBC with ciphertext stealing (the addendum to SP 800-38A, RFC 3962).
    AesCts,
    /// Single DES (FIPS 46-3), withdrawn.
    Des,
    /// Triple DES (the TDEA of SP 800-67 Rev. 2), withdrawn.
    TripleDes,
    /// GOST R 34.10-2012 and GOST R 34.10-2001 signatures, and the VKO key agreement over them.
    Gost3410,
    /// AES in ECB (SP 800-38A section 6.1): no chaining, equal blocks give equal ciphertext.
    AesEcb,
    /// AES in CFB (SP 800-38A section 6.3), segment sizes of 1, 8 and 128 bits.
    AesCfb,
    /// AES in OFB (SP 800-38A section 6.4).
    AesOfb,
    /// GMAC (SP 800-38D section 8.2, RFC 4543): GCM with no plaintext.
    AesGmac,
    /// AES-XCBC-MAC-96 and AES-XCBC-PRF-128 (RFC 3566, RFC 4434): not an approved MAC.
    AesXcbc,
    /// AES-OCB3 (RFC 7253): not approved.
    AesOcb,
    /// AES-SIV and AES-SIV-PRF (RFC 5297): not approved.
    AesSiv,
    /// AES-GCM-SIV (RFC 8452): not approved.
    AesGcmSiv,
    /// Camellia (RFC 3713), in any mode.
    Camellia,
    /// ARIA (RFC 5794), in any mode.
    Aria,
    /// SEED (RFC 4269), in any mode.
    Seed,
    /// RC2 (RFC 2268), legacy.
    Rc2,
    /// CAST-128 (RFC 2144), legacy.
    Cast128,
    /// RC5 (RFC 2040), legacy.
    Rc5,
    /// RC4 (ARCFOUR), legacy: prohibited for TLS by RFC 7465, and not approved.
    Rc4,
    /// Kuznyechik (GOST R 34.12-2015, RFC 7801), in any mode.
    Kuznyechik,
    /// Magma (GOST R 34.12-2015, RFC 8891), in any mode.
    Magma,
    /// Multilinear Galois Mode (RFC 9058), the AEAD, over any cipher.
    Mgm,
    /// scrypt (RFC 7914).
    Scrypt,
    /// Argon2d, Argon2i and Argon2id (RFC 9106).
    Argon2,
    /// The one-step, two-step and Concat key-derivation functions of SP 800-56C and SP 800-56A.
    Sp80056c,
    /// The ANSI X9.63 key-derivation function (SEC 1 section 3.6.1): `Hash (Z || counter || SharedInfo)`.
    X963Kdf,
    /// The ASN.1 key-derivation function of ANSI X9.42 (RFC 2631 section 2.1.2): `Hash (ZZ || OtherInfo)`.
    X942Kdf,
    /// The Kerberos encryption and checksum types (RFC 3961, RFC 3962, RFC 4757, RFC 8009): legacy.
    Kerberos,
    /// NTLM (MS-NLMP) hashes, responses and session keys: legacy.
    Ntlm,
    /// RDP Standard Security key derivation and MAC (MS-RDPBCGR section 5.3): legacy.
    RdpStandardSecurity,
    /// The PKCS #12 key and MAC derivation (RFC 7292 appendix B).
    Pkcs12Kdf,
    /// GOST 28147-89 (RFC 5830) with the parameter sets of RFC 4357 and RFC 7836, in any mode, and `gost28147IMIT`.
    Gost28147,
    /// A hybrid or composite key establishment: ML-KEM with X25519, X448 or an NIST curve (RFC 10024 TLS groups, RFC 10042
    /// SSH methods, RFC 9980 `OpenPGP`). Each component must also be allowed by its own member.
    HybridKem,
    /// A composite signature: ML-DSA with Ed25519 or Ed448, both verified (RFC 9980 section 5). Each component must also be
    /// allowed by its own member.
    CompositeSig,
    /// UMAC (RFC 4418) in any of its tag lengths: not approved.
    Umac,
    /// Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 (NIST SP 800-232).
    Ascon,
    /// BLAKE3 (the C2SP specification): hash, keyed hash, key derivation and extendable output; not approved.
    Blake3,
    /// The RDP licensing key schedule and MAC (MS-RDPELE section 5.1): legacy.
    RdpLicensing,
    /// XChaCha20-Poly1305 (`draft-irtf-cfrg-xchacha`), and `XChaCha20`: not approved.
    XChaCha20Poly1305,
    /// SM4 (GB/T 32907-2016) in any mode (ECB, CBC, CTR, GCM, CCM, XTS ...).
    Sm4,
    /// SM2 (GB/T 32918): signature, key exchange and public-key encryption over the curve of RFC 8998 section 3.2.1.
    Sm2,
    /// AES-XTS (IEEE 1619, SP 800-38E): the XEX tweakable mode with ciphertext stealing, for storage; no authentication.
    AesXts,
    /// Blowfish, in any mode: legacy (64-bit blocks), not approved.
    Blowfish,
    /// Twofish, in any mode: not approved.
    Twofish,
    /// Serpent, in any mode: not approved.
    Serpent,
    /// IDEA, in any mode: legacy (64-bit blocks), not approved.
    Idea,
    /// `bcrypt_pbkdf`, the key derivation of OpenSSH private keys (over Blowfish): not approved.
    BcryptPbkdf,
    /// The `chacha20-poly1305@openssh.com` construction of SSH (two `ChaCha20` keys, an encrypted length): not approved.
    SshChaCha20Poly1305,
}

bit_set! {
    /// A set of [`Alg`].
    AlgSet of Alg
}

/// A hash function by name, for the sets of a policy. Not every one is implemented by every module that takes a
/// policy; the policy only says which are allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashId {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA-512/224.
    Sha512_224,
    /// SHA-512/256.
    Sha512_256,
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128 at its fixed 256-bit output (HashML-DSA).
    Shake128,
    /// SHAKE256 at its fixed 512-bit output (HashML-DSA).
    Shake256,
    /// MD4.
    Md4,
    /// MD2.
    Md2,
    /// `BLAKE2b` with a 160-bit output.
    Blake2b160,
    /// `BLAKE2b` with a 256-bit output.
    Blake2b256,
    /// `BLAKE2b` with a 384-bit output.
    Blake2b384,
    /// `BLAKE2b` with a 512-bit output.
    Blake2b512,
    /// `BLAKE2s` with a 128-bit output.
    Blake2s128,
    /// `BLAKE2s` with a 160-bit output.
    Blake2s160,
    /// `BLAKE2s` with a 224-bit output.
    Blake2s224,
    /// `BLAKE2s` with a 256-bit output.
    Blake2s256,
    /// GOST R 34.11-2012 with a 256-bit output (RFC 6986).
    Streebog256,
    /// GOST R 34.11-2012 with a 512-bit output (RFC 6986).
    Streebog512,
    /// GOST R 34.11-94 (RFC 5831), with either parameter set of RFC 4357 section 11.2.
    Gost341194,
    /// SM3 (GB/T 32905-2016, ISO/IEC 10118-3).
    Sm3,
    /// RIPEMD-160 (ISO/IEC 10118-3).
    Ripemd160,
    /// RIPEMD-128 (ISO/IEC 10118-3).
    Ripemd128,
    /// RIPEMD-256 (a 256-bit extension of RIPEMD-128, not a stronger hash).
    Ripemd256,
    /// RIPEMD-320 (a 320-bit extension of RIPEMD-160, not a stronger hash).
    Ripemd320,
    /// Whirlpool (ISO/IEC 10118-3).
    Whirlpool,
}

/// How a [`crate::hash::Hash`] is named to a policy. A hash of this crate whose output and block lengths equal another's
/// (`BLAKE2s-256` and SHA-256, `BLAKE2b-512` and SHA-512, MD4 and MD5) says which it is, so that a policy that allows one
/// does not allow the other; one that says nothing is identified by [`HashId::from_lengths`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashIdentity {
    /// Identified by its output and block lengths, as a [`crate::hash::Hash`] outside the crate is.
    ByLengths,
    /// This hash.
    Is(HashId),
    /// A hash of this crate with no [`HashId`] (a BLAKE2 size or a SHA-512/t that the registry does not list).
    Unlisted,
}

bit_set! {
    /// A set of [`HashId`].
    HashSet of HashId
}

impl HashId {
    /// The hash with these output and block lengths in octets, among those implemented as [`crate::hash::Hash`] by
    /// this crate. The pairs are distinct for every hash here (for example SHA-256 is 32/64, SHA-512/256 is 32/128 and
    /// SHA3-256 is 32/136), but a [`crate::hash::Hash`] implemented outside the crate with the same pair is taken for
    /// it; a pair that matches none is `None`.
    #[must_use]
    pub const fn from_lengths(output_len: usize, block_len: usize) -> Option<Self> {
        Some(match (output_len, block_len) {
            (16, 64) => Self::Md5,
            (20, 64) => Self::Sha1,
            (28, 64) => Self::Sha224,
            (32, 64) => Self::Sha256,
            (48, 128) => Self::Sha384,
            (64, 128) => Self::Sha512,
            (28, 128) => Self::Sha512_224,
            (32, 128) => Self::Sha512_256,
            (28, 144) => Self::Sha3_224,
            (32, 136) => Self::Sha3_256,
            (48, 104) => Self::Sha3_384,
            (64, 72) => Self::Sha3_512,
            _ => return None,
        })
    }
}

/// A prime-field Weierstrass curve of the `crate::ecdsa` and ECDH modules. (X25519, X448, Ed25519 and Ed448 are
/// algorithms, not members of this set: see [`Alg`].)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Curve {
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
    /// NIST P-521 (secp521r1).
    P521,
    /// NIST P-224 (secp224r1).
    P224,
    /// NIST P-192 (secp192r1), legacy.
    P192,
    /// brainpoolP224r1 (RFC 5639).
    BrainpoolP224r1,
    /// brainpoolP256r1 (RFC 5639).
    BrainpoolP256r1,
    /// brainpoolP320r1 (RFC 5639).
    BrainpoolP320r1,
    /// brainpoolP384r1 (RFC 5639).
    BrainpoolP384r1,
    /// brainpoolP512r1 (RFC 5639).
    BrainpoolP512r1,
    /// secp256k1 (SEC 2; parameters in docs/notes/ec-binary.md).
    Secp256k1,
    /// NIST K-233 (sect233k1; binary field, SP 800-186 section 3.3, deprecated there).
    SectK233,
    /// NIST K-283 (sect283k1; binary field, SP 800-186 section 3.3, deprecated there).
    SectK283,
    /// NIST K-409 (sect409k1; binary field, SP 800-186 section 3.3, deprecated there).
    SectK409,
    /// NIST K-571 (sect571k1; binary field, SP 800-186 section 3.3, deprecated there).
    SectK571,
    /// NIST B-233 (sect233r1; binary field, SP 800-186 section 3.3, deprecated there).
    SectB233,
    /// NIST B-283 (sect283r1; binary field, SP 800-186 section 3.3, deprecated there).
    SectB283,
    /// NIST B-409 (sect409r1; binary field, SP 800-186 section 3.3, deprecated there).
    SectB409,
    /// NIST B-571 (sect571r1; binary field, SP 800-186 section 3.3, deprecated there).
    SectB571,
    /// The GOST R 34.10-2001 test parameter set (RFC 4357 section 11.4, RFC 7091 section 7.1).
    GostTest,
    /// `id-tc26-gost-3410-2012-256-paramSetA` (RFC 7836), GC256A of RFC 9189.
    Gost256A,
    /// `id-GostR3410-2001-CryptoPro-A-ParamSet` (RFC 4357), GC256B of RFC 9189.
    Gost256B,
    /// `id-GostR3410-2001-CryptoPro-B-ParamSet` (RFC 4357), GC256C of RFC 9189.
    Gost256C,
    /// `id-GostR3410-2001-CryptoPro-C-ParamSet` (RFC 4357), GC256D of RFC 9189.
    Gost256D,
    /// `id-tc26-gost-3410-12-512-paramSetA` (RFC 7836), GC512A of RFC 9189.
    Gost512A,
    /// `id-tc26-gost-3410-12-512-paramSetB` (RFC 7836), GC512B of RFC 9189.
    Gost512B,
    /// `id-tc26-gost-3410-2012-512-paramSetC` (RFC 7836), GC512C of RFC 9189.
    Gost512C,
}

/// The curves the FIPS mode and [`Policy::FIPS`] approve for ECDSA signature generation: P-224, P-256, P-384 and P-521
/// (FIPS 186-5 table 1 lists `len(n)` from 224; SP 800-186 section 3.2.1).
const FIPS_CURVES: CurveSet = CurveSet::of(&[Curve::P224, Curve::P256, Curve::P384, Curve::P521]);

bit_set! {
    /// A set of [`Curve`].
    CurveSet of Curve
}

/// What a caller refuses. See the [module documentation](self).
///
/// A numeric floor of `0` and a numeric ceiling of `usize::MAX` mean "no limit from the policy"; the structural limits
/// of the primitive (an odd modulus, `e < n`, the working size of `crate::bignum`) apply regardless.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent switch of a profile"
)]
pub struct Policy {
    /// A name for logs and tests. Never parsed.
    pub name: &'static str,
    /// The algorithm families that may be used at all.
    pub algs: AlgSet,
    /// Hashes that may be used to **make** a signature (digest in RSASSA, `MGF1`, PSS).
    pub sign_hashes: HashSet,
    /// Hashes that may be used to **check** a signature. Wider than [`Self::sign_hashes`] in profiles that keep
    /// legacy verification (FIPS 186-5 and SP 800-131A allow verifying SHA-1 signatures made before the transition).
    pub verify_hashes: HashSet,
    /// Hashes that may key an HMAC or an HKDF.
    pub mac_hashes: HashSet,
    /// The smallest RSA modulus, in bits, that may check a signature or encrypt.
    pub rsa_min_verify_bits: usize,
    /// The smallest RSA modulus, in bits, that may sign or decrypt.
    pub rsa_min_sign_bits: usize,
    /// The largest RSA public exponent, in bits.
    pub rsa_max_exponent_bits: usize,
    /// Signing and decrypting need an exponent of at least 65537 (so not 3). Verification is not affected.
    pub rsa_sign_conventional_exponent: bool,
    /// Signing needs a modulus of an even number of bits (FIPS 186-5 section 5.1).
    pub rsa_sign_even_modulus_bits: bool,
    /// An RSASSA-PSS salt may not be longer than the digest (FIPS 186-5 section 5.4).
    pub rsa_pss_salt_at_most_digest: bool,
    /// The smallest finite-field Diffie-Hellman group, in bits of the prime.
    pub ffdh_min_prime_bits: usize,
    /// The smallest DSA `L` (bits of `p`) that may **sign**; `usize::MAX` refuses every DSA signature.
    pub dsa_min_sign_l: usize,
    /// The smallest DSA `N` (bits of `q`) that may sign.
    pub dsa_min_sign_n: usize,
    /// The smallest DSA `L` that may check a signature.
    pub dsa_min_verify_l: usize,
    /// The smallest DSA `N` that may check a signature.
    pub dsa_min_verify_n: usize,
    /// The curves that may be used.
    pub curves: CurveSet,
    /// Curves outside [`Self::curves`] that may still **check** an ECDSA signature (and nothing else). Empty in every
    /// profile but [`Policy::FIPS`], which keeps P-192 here: SP 800-186 section 3.2.1.1 calls it "legacy-use only" and
    /// SP 800-131A rev. 2 table 2 allows verification with `160 <= len(n) < 224` as legacy use. Restricting
    /// [`Self::curves`] alone therefore restricts verification too, as it always did.
    pub legacy_verify_curves: CurveSet,
    /// The shortest AES key, in bytes (16, 24 or 32).
    pub aes_min_key_len: usize,
    /// The shortest authentication tag of an AEAD, in bytes.
    pub aead_min_tag_len: usize,
    /// The shortest HMAC key, in bytes.
    pub mac_min_key_len: usize,
    /// The shortest truncated HMAC tag that may be accepted, in bytes.
    pub mac_min_tag_len: usize,
    /// The smallest ML-KEM parameter set by name: 512, 768 or 1024.
    pub mlkem_min_param: u16,
    /// The smallest ML-DSA parameter set by name: 44, 65 or 87.
    pub mldsa_min_param: u16,
    /// The shortest salt of a password-based derivation, in bytes.
    pub kdf_min_salt_len: usize,
    /// The smallest iteration count of a password-based derivation.
    pub kdf_min_iterations: u64,
    /// The largest iteration count of a password-based derivation: the bound a hostile parameter set (an untrusted
    /// PKCS #12 or PKCS #8 file names its own count) meets. For scrypt it is compared with `N * p`, for Argon2 with `t`.
    pub kdf_max_iterations: u64,
    /// The largest derived key of a password-based derivation, in bytes: checked before the output is allocated, so a
    /// hostile `keyLength` is refused instead of allocated.
    pub kdf_max_output_len: usize,
    /// The shortest derived key of a password-based derivation, in bytes.
    pub kdf_min_output_len: usize,
    /// The least working memory of a memory-hard derivation (scrypt, Argon2), in bytes.
    pub kdf_min_memory_bytes: usize,
    /// The most working memory of a memory-hard derivation, in bytes: the bound a hostile parameter set meets.
    pub kdf_max_memory_bytes: usize,
    /// The shortest pseudorandom key `HKDF-Expand` may be keyed with, in bytes. `0` is no floor: HMAC takes a key of any
    /// length, and the primitive `crate::hkdf::expand` accepts one.
    pub hkdf_min_prk_len: usize,
    /// Whether `HKDF-Expand` needs a key of at least the hash output length: RFC 5869 section 2.3 lists the input as "a
    /// pseudorandom key of at least `HashLen` octets". A rule of the specification that the primitive does not enforce;
    /// a deployment that wants it says so here.
    pub hkdf_prk_at_least_hash_len: bool,
    /// An XTS key needs two different halves (`K1 != K2`): IEEE 1619-2018 and FIPS 140-3 IG C.I; the primitive accepts
    /// two equal halves, which IEEE 1619-2007 allowed.
    pub xts_distinct_key_halves: bool,
    /// The most blocks of 128 bits one XTS data unit may have: SP 800-38E section 4 says `2^20`, IEEE 1619 section 5.1
    /// recommends it. `u64::MAX` is no limit.
    pub xts_max_data_unit_blocks: u64,
}

const SHA2_LONG: HashSet = HashSet::of(&[HashId::Sha384, HashId::Sha512]);

const FIPS_SIGN_HASHES: HashSet = HashSet::of(&[
    HashId::Sha224,
    HashId::Sha256,
    HashId::Sha384,
    HashId::Sha512,
    HashId::Sha512_224,
    HashId::Sha512_256,
    HashId::Sha3_224,
    HashId::Sha3_256,
    HashId::Sha3_384,
    HashId::Sha3_512,
    HashId::Shake128,
    HashId::Shake256,
]);

impl Policy {
    /// Structural validity only: every algorithm, every hash, every key size the primitive can compute, a truncated MAC
    /// tag down to 4 octets (SRTP's 32-bit tag, RFC 3711, is the shortest in use) and an AEAD tag down to 4 octets
    /// (SP 800-38D's shortest, and SRTP's AES-GCM). This is what every function without a policy argument does.
    pub const PERMISSIVE: Self = Self {
        name: "permissive",
        algs: AlgSet::ALL,
        sign_hashes: HashSet::ALL,
        verify_hashes: HashSet::ALL,
        mac_hashes: HashSet::ALL,
        rsa_min_verify_bits: 0,
        rsa_min_sign_bits: 0,
        rsa_max_exponent_bits: usize::MAX,
        rsa_sign_conventional_exponent: false,
        rsa_sign_even_modulus_bits: false,
        rsa_pss_salt_at_most_digest: false,
        ffdh_min_prime_bits: 0,
        dsa_min_sign_l: 0,
        dsa_min_sign_n: 0,
        dsa_min_verify_l: 0,
        dsa_min_verify_n: 0,
        curves: CurveSet::ALL,
        legacy_verify_curves: CurveSet::NONE,
        aes_min_key_len: 16,
        aead_min_tag_len: 4,
        mac_min_key_len: 0,
        mac_min_tag_len: 4,
        mlkem_min_param: 0,
        mldsa_min_param: 0,
        kdf_min_salt_len: 0,
        kdf_min_iterations: 0,
        kdf_max_iterations: u64::MAX,
        kdf_max_output_len: usize::MAX,
        kdf_min_output_len: 0,
        kdf_min_memory_bytes: 0,
        kdf_max_memory_bytes: usize::MAX,
        hkdf_min_prk_len: 0,
        hkdf_prk_at_least_hash_len: false,
        xts_distinct_key_halves: false,
        xts_max_data_unit_blocks: u64::MAX,
    };

    /// The input limits that the `fips-mode` feature applies, as data. It mirrors, for the operations that take a
    /// policy: no X25519 or X448 (SP 800-56A), only P-224, P-256, P-384 and P-521 to sign or agree and P-192 only to
    /// verify (as legacy use) and no Brainpool curve, no RSAES-PKCS1-v1_5 (IG D.G), no PKCS #1 v1.5 signature without a `DigestInfo`
    /// (FIPS 186-5), no SHA-1 or MD5 to **sign** while SHA-1 may still **verify** (SP 800-131A, legacy use), RSA
    /// signing from 2048 bits, an even number of bits, an exponent from 65537 to 256 bits, a PSS salt no longer than the
    /// digest, an HMAC key of at least 112 bits (14 octets). It adds nothing the mode does not already say; the mode's
    /// self-tests, error state and refusal of caller-chosen nonces are not part of it and stay in `crate::fips`.
    ///
    /// DES and Triple DES are not approved either (`docs/notes/fips-selftests.md`).
    ///
    /// ChaCha20-Poly1305 and MD5 are not approved, so they are not in the sets; the AEAD tag floor is left at the
    /// permissive 4 octets because the mode itself only offers 16-octet tags and nothing read here set another floor.
    pub const FIPS: Self = Self {
        name: "fips",
        algs: AlgSet::ALL
            .without(Alg::X25519)
            .without(Alg::X448)
            .without(Alg::RsaPkcs1Encryption)
            .without(Alg::RsaPkcs1Raw)
            .without(Alg::RsaNoPadding)
            .without(Alg::Ed25519Ctx)
            .without(Alg::ChaCha20Poly1305)
            .without(Alg::Des)
            .without(Alg::TripleDes)
            .without(Alg::Gost3410)
            .without(Alg::AesXcbc)
            .without(Alg::AesOcb)
            .without(Alg::AesSiv)
            .without(Alg::AesGcmSiv)
            .without(Alg::Camellia)
            .without(Alg::Aria)
            .without(Alg::Seed)
            .without(Alg::Rc2)
            .without(Alg::Cast128)
            .without(Alg::Rc5)
            .without(Alg::Rc4)
            .without(Alg::Kuznyechik)
            .without(Alg::Magma)
            .without(Alg::Mgm)
            .without(Alg::Scrypt)
            .without(Alg::Argon2)
            .without(Alg::Kerberos)
            .without(Alg::Ntlm)
            .without(Alg::RdpStandardSecurity)
            .without(Alg::Pkcs12Kdf)
            .without(Alg::Gost28147)
            .without(Alg::CompositeSig)
            .without(Alg::Umac)
            .without(Alg::Blake3)
            .without(Alg::XChaCha20Poly1305)
            .without(Alg::Sm4)
            .without(Alg::Sm2)
            .without(Alg::RdpLicensing)
            .without(Alg::Blowfish)
            .without(Alg::Twofish)
            .without(Alg::Serpent)
            .without(Alg::Idea)
            .without(Alg::BcryptPbkdf)
            .without(Alg::SshChaCha20Poly1305),
        sign_hashes: FIPS_SIGN_HASHES,
        verify_hashes: FIPS_SIGN_HASHES.with(HashId::Sha1),
        mac_hashes: FIPS_SIGN_HASHES.with(HashId::Sha1),
        rsa_min_verify_bits: 1024,
        rsa_min_sign_bits: 2048,
        rsa_max_exponent_bits: 256,
        rsa_sign_conventional_exponent: true,
        rsa_sign_even_modulus_bits: true,
        rsa_pss_salt_at_most_digest: true,
        ffdh_min_prime_bits: 2048,
        dsa_min_sign_l: usize::MAX,
        dsa_min_sign_n: usize::MAX,
        dsa_min_verify_l: 512,
        dsa_min_verify_n: 160,
        curves: FIPS_CURVES,
        legacy_verify_curves: CurveSet::of(&[Curve::P192]),
        aes_min_key_len: 16,
        aead_min_tag_len: 4,
        mac_min_key_len: 14,
        mac_min_tag_len: 4,
        mlkem_min_param: 0,
        mldsa_min_param: 0,
        // SP 800-132 section 5.1 (the random part of the salt, 128 bits), section 5.2 (an iteration count of 1000 is
        // "recommended", not required) and section 5 (kLen at least 112 bits)
        kdf_min_salt_len: 16,
        kdf_min_iterations: 1000,
        // No ceiling is read from SP 800-132, which sets none for the count; 1024 octets is an operational bound (no
        // key or MAC key of an approved scheme is longer), not a specification value.
        kdf_max_iterations: u64::MAX,
        kdf_max_output_len: 1024,
        kdf_min_output_len: 14,
        kdf_min_memory_bytes: 0,
        kdf_max_memory_bytes: usize::MAX,
        // The `fips-mode` feature keeps the RFC 5869 section 2.3 rule for HKDF-Expand (a key of at least HashLen octets);
        // this profile mirrors it. No NIST text read here (SP 800-56C Rev. 2, SP 800-108 Rev. 1) states a floor on the
        // key-derivation key of the HMAC-based functions beyond the security strength, so the source of this entry is the
        // RFC, and the mirror of the mode.
        hkdf_min_prk_len: 0,
        hkdf_prk_at_least_hash_len: true,
        xts_distinct_key_halves: true,
        xts_max_data_unit_blocks: 1 << 20,
    };

    /// The CNSA 2.0 algorithm set, **read second-hand and partial**.
    ///
    /// What was read: `draft-becker-cnsa2-tls-profile-07` (an IETF Internet-Draft, a work in progress, not the NSA
    /// advisory) section 3 says "ML-DSA-87 and ML-KEM-1024 together with SHA-384, SHA-512, AES-256, LMS, and XMSS
    /// comprise the CNSA Suite 2.0", and section 4 requires AES with 256-bit keys in GCM, ML-KEM-1024, ML-DSA-87 (pure,
    /// "HashML-DSA is not permitted") and SHA-384 for HKDF. This profile is exactly that: no RSA, ECDSA, ECDH,
    /// finite-field DH, X25519 or Ed25519; AES-256 only; ML-KEM-1024 and ML-DSA-87 only; no HashML-DSA; SHA-384 and
    /// SHA-512 as the signature and MAC hashes; no ChaCha20-Poly1305 (not listed).
    ///
    /// What was **not** read: the NSA's own CNSA 2.0 advisory and FAQ, so any parameter they set that the draft does
    /// not repeat is absent here and not guessed: the LMS/XMSS parameter sets (not restricted), the hashes inside LMS
    /// and XMSS (they are internal and not governed by [`Self::sign_hashes`]), tag lengths, the date by which each
    /// algorithm becomes mandatory, and whether SHA-256 is accepted anywhere (it is absent from the draft's list, so it
    /// is refused as a signature or MAC hash, which may be stricter than the advisory). A deployment that needs the
    /// advisory's exact text should treat this constant as a stub to be completed, not as a compliance statement.
    pub const CNSA2: Self = Self {
        name: "cnsa2",
        algs: AlgSet::of(&[
            Alg::MlKem,
            Alg::MlDsa,
            Alg::Lms,
            Alg::Xmss,
            Alg::Hmac,
            Alg::Hkdf,
            Alg::AesGcm,
            Alg::AesCbc,
        ]),
        sign_hashes: SHA2_LONG,
        verify_hashes: SHA2_LONG,
        mac_hashes: SHA2_LONG,
        rsa_min_verify_bits: usize::MAX,
        rsa_min_sign_bits: usize::MAX,
        rsa_max_exponent_bits: 0,
        rsa_sign_conventional_exponent: false,
        rsa_sign_even_modulus_bits: false,
        rsa_pss_salt_at_most_digest: false,
        ffdh_min_prime_bits: usize::MAX,
        dsa_min_sign_l: usize::MAX,
        dsa_min_sign_n: usize::MAX,
        dsa_min_verify_l: usize::MAX,
        dsa_min_verify_n: usize::MAX,
        curves: CurveSet::NONE,
        legacy_verify_curves: CurveSet::NONE,
        aes_min_key_len: 32,
        aead_min_tag_len: 4,
        mac_min_key_len: 0,
        mac_min_tag_len: 4,
        mlkem_min_param: 1024,
        mldsa_min_param: 87,
        kdf_min_salt_len: 0,
        kdf_min_iterations: 0,
        kdf_max_iterations: u64::MAX,
        kdf_max_output_len: 1024, // operational bound, as in FIPS
        kdf_min_output_len: 0,
        kdf_min_memory_bytes: 0,
        kdf_max_memory_bytes: usize::MAX,
        hkdf_min_prk_len: 0,
        hkdf_prk_at_least_hash_len: false,
        xts_distinct_key_halves: true,
        xts_max_data_unit_blocks: 1 << 20,
    };

    /// Whether the algorithm family is allowed at all.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when it is not.
    pub const fn check_alg(&self, alg: Alg) -> Result<()> {
        if self.algs.contains(alg) {
            Ok(())
        } else {
            Err(Error::Policy("algorithm not allowed"))
        }
    }

    /// Whether `hash` may make a signature.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when it may not.
    pub const fn check_sign_hash(&self, hash: HashId) -> Result<()> {
        if self.sign_hashes.contains(hash) {
            Ok(())
        } else {
            Err(Error::Policy("hash not allowed to sign"))
        }
    }

    /// Whether `hash` may check a signature.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when it may not.
    pub const fn check_verify_hash(&self, hash: HashId) -> Result<()> {
        if self.verify_hashes.contains(hash) {
            Ok(())
        } else {
            Err(Error::Policy("hash not allowed to verify"))
        }
    }

    /// [`Policy::check_mac_hash`] for the hash type `H`, identified by [`HashId::from_lengths`]. A hash that is not
    /// recognised is refused unless the policy allows every hash.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when it may not.
    pub fn check_mac_hash_type<H: crate::hash::Hash>(&self) -> Result<()> {
        let id = match H::IDENTITY {
            HashIdentity::Is(id) => Some(id),
            HashIdentity::ByLengths => HashId::from_lengths(H::OUTPUT_LEN, H::BLOCK_LEN),
            HashIdentity::Unlisted => None,
        };
        match id {
            Some(id) => self.check_mac_hash(id),
            None if self.mac_hashes == HashSet::ALL => Ok(()),
            None => Err(Error::Policy("hash not recognised by the policy")),
        }
    }

    /// Whether a password-based or key-based derivation with a salt of `salt_len` octets, `iterations` iterations (1
    /// for a derivation that has none) and `out_len` octets of output may be used: [`Alg::Pbkdf2`] allowed and the three
    /// limits met.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] naming the first rule broken.
    pub const fn check_kdf(
        &self,
        alg: Alg,
        salt_len: usize,
        iterations: u64,
        out_len: usize,
    ) -> Result<()> {
        if !self.algs.contains(alg) {
            return Err(Error::Policy("algorithm not allowed"));
        }
        if salt_len < self.kdf_min_salt_len {
            return Err(Error::Policy("salt under the policy minimum"));
        }
        if iterations < self.kdf_min_iterations {
            return Err(Error::Policy("iteration count under the policy minimum"));
        }
        if iterations > self.kdf_max_iterations {
            return Err(Error::Policy("iteration count over the policy maximum"));
        }
        if out_len < self.kdf_min_output_len {
            return Err(Error::Policy("derived key under the policy minimum"));
        }
        if out_len > self.kdf_max_output_len {
            return Err(Error::Policy("derived key over the policy maximum"));
        }
        Ok(())
    }

    /// Whether `HKDF-Expand` may be keyed with `prk_len` octets when the hash outputs `hash_len`: at least
    /// [`Self::hkdf_min_prk_len`], and at least `hash_len` when [`Self::hkdf_prk_at_least_hash_len`] is set (RFC 5869
    /// section 2.3).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] naming the rule broken.
    pub const fn check_hkdf_prk(&self, prk_len: usize, hash_len: usize) -> Result<()> {
        if prk_len < self.hkdf_min_prk_len {
            return Err(Error::Policy("HKDF key under the policy minimum"));
        }
        if self.hkdf_prk_at_least_hash_len && prk_len < hash_len {
            return Err(Error::Policy("HKDF key shorter than the hash output"));
        }
        Ok(())
    }

    /// [`Policy::check_kdf`] and then the working memory of a memory-hard derivation (scrypt, Argon2): `memory_bytes`
    /// at least `kdf_min_memory_bytes` and at most `kdf_max_memory_bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] naming the first rule broken.
    pub const fn check_memory_kdf(
        &self,
        alg: Alg,
        salt_len: usize,
        iterations: u64,
        out_len: usize,
        memory_bytes: usize,
    ) -> Result<()> {
        if let Err(e) = self.check_kdf(alg, salt_len, iterations, out_len) {
            return Err(e);
        }
        if memory_bytes < self.kdf_min_memory_bytes {
            return Err(Error::Policy("working memory under the policy minimum"));
        }
        if memory_bytes > self.kdf_max_memory_bytes {
            return Err(Error::Policy("working memory over the policy maximum"));
        }
        Ok(())
    }

    /// Whether `hash` may key an HMAC or HKDF.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when it may not.
    pub const fn check_mac_hash(&self, hash: HashId) -> Result<()> {
        if self.mac_hashes.contains(hash) {
            Ok(())
        } else {
            Err(Error::Policy("hash not allowed for HMAC or HKDF"))
        }
    }

    /// Whether an RSA key of `modulus_bits` and `exponent_bits` may check a signature or encrypt.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a modulus under [`Self::rsa_min_verify_bits`] or an exponent over
    /// [`Self::rsa_max_exponent_bits`].
    pub const fn check_rsa_public(&self, modulus_bits: usize, exponent_bits: usize) -> Result<()> {
        if modulus_bits < self.rsa_min_verify_bits {
            return Err(Error::Policy("rsa modulus under the policy minimum"));
        }
        if exponent_bits > self.rsa_max_exponent_bits {
            return Err(Error::Policy("rsa exponent over the policy maximum"));
        }
        Ok(())
    }

    /// Whether an RSA key may sign or decrypt: [`Self::check_rsa_public`] with the signing floor and the signing-only
    /// rules. `exponent_conventional` is whether the exponent is at least 65537.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] naming the first rule broken.
    pub const fn check_rsa_private(
        &self,
        modulus_bits: usize,
        exponent_bits: usize,
        exponent_conventional: bool,
    ) -> Result<()> {
        if modulus_bits < self.rsa_min_sign_bits {
            return Err(Error::Policy(
                "rsa modulus under the policy signing minimum",
            ));
        }
        if exponent_bits > self.rsa_max_exponent_bits {
            return Err(Error::Policy("rsa exponent over the policy maximum"));
        }
        if self.rsa_sign_even_modulus_bits && modulus_bits % 2 != 0 {
            return Err(Error::Policy(
                "rsa signing needs an even number of modulus bits",
            ));
        }
        if self.rsa_sign_conventional_exponent && !exponent_conventional {
            return Err(Error::Policy(
                "rsa signing needs an exponent of at least 65537",
            ));
        }
        Ok(())
    }

    /// Whether a PSS salt of `salt_len` octets under a digest of `digest_len` octets is allowed.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a salt longer than the digest when [`Self::rsa_pss_salt_at_most_digest`] is set.
    pub const fn check_pss_salt(&self, salt_len: usize, digest_len: usize) -> Result<()> {
        if self.rsa_pss_salt_at_most_digest && salt_len > digest_len {
            return Err(Error::Policy("pss salt longer than the digest"));
        }
        Ok(())
    }

    /// Whether `curve` may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when it may not.
    pub const fn check_curve(&self, curve: Curve) -> Result<()> {
        if self.curves.contains(curve) {
            Ok(())
        } else {
            Err(Error::Policy("curve not allowed"))
        }
    }

    /// Whether `curve` may check an ECDSA signature: it is in [`Self::curves`] or in [`Self::legacy_verify_curves`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when it may not.
    pub const fn check_verify_curve(&self, curve: Curve) -> Result<()> {
        if self.curves.contains(curve) || self.legacy_verify_curves.contains(curve) {
            Ok(())
        } else {
            Err(Error::Policy("curve not allowed to verify"))
        }
    }

    /// Whether a finite-field group with a prime of `prime_bits` bits may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a prime under [`Self::ffdh_min_prime_bits`].
    pub const fn check_ffdh_prime(&self, prime_bits: usize) -> Result<()> {
        if prime_bits < self.ffdh_min_prime_bits {
            Err(Error::Policy("ffdh prime under the policy minimum"))
        } else {
            Ok(())
        }
    }

    /// Whether a DSA key with parameters of `l` and `n` bits may **sign**.
    ///
    /// [`Policy::FIPS`] refuses every signature: FIPS 186-5 section 4 no longer approves DSA for generation, whatever the
    /// size (SP 800-131A Rev. 2 table 2 allowed `(2048, 224)`, `(2048, 256)` and `(3072, 256)` under FIPS 186-4, which is
    /// the standard the table was written for and which is not served).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for an `L` under [`Self::dsa_min_sign_l`] or an `N` under [`Self::dsa_min_sign_n`].
    pub const fn check_dsa_sign(&self, l: usize, n: usize) -> Result<()> {
        if l < self.dsa_min_sign_l || n < self.dsa_min_sign_n {
            Err(Error::Policy(
                "dsa parameters under the policy signing minimum",
            ))
        } else {
            Ok(())
        }
    }

    /// Whether a DSA key with parameters of `l` and `n` bits may check a signature. [`Policy::FIPS`] allows legacy
    /// verification from `L = 512` and `N = 160`, the lower bounds of SP 800-131A Rev. 2 table 2.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for an `L` under [`Self::dsa_min_verify_l`] or an `N` under [`Self::dsa_min_verify_n`].
    pub const fn check_dsa_verify(&self, l: usize, n: usize) -> Result<()> {
        if l < self.dsa_min_verify_l || n < self.dsa_min_verify_n {
            Err(Error::Policy(
                "dsa parameters under the policy verification minimum",
            ))
        } else {
            Ok(())
        }
    }

    /// Whether an AES key of `key_len` octets may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a key under [`Self::aes_min_key_len`].
    pub const fn check_aes_key(&self, key_len: usize) -> Result<()> {
        if key_len < self.aes_min_key_len {
            Err(Error::Policy("aes key under the policy minimum"))
        } else {
            Ok(())
        }
    }

    /// Whether an XTS key whose two halves are equal (`halves_equal`) may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for equal halves under [`Self::xts_distinct_key_halves`].
    pub const fn check_xts_keys(&self, halves_equal: bool) -> Result<()> {
        if halves_equal && self.xts_distinct_key_halves {
            Err(Error::Policy("xts key halves are equal"))
        } else {
            Ok(())
        }
    }

    /// Whether an XTS data unit of `len` octets may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a data unit of more blocks than [`Self::xts_max_data_unit_blocks`].
    pub const fn check_xts_data_unit(&self, len: usize) -> Result<()> {
        if len.div_ceil(16) as u64 > self.xts_max_data_unit_blocks {
            Err(Error::Policy("xts data unit over the policy maximum"))
        } else {
            Ok(())
        }
    }

    /// Whether an AEAD tag of `tag_len` octets may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a tag under [`Self::aead_min_tag_len`].
    pub const fn check_aead_tag(&self, tag_len: usize) -> Result<()> {
        if tag_len < self.aead_min_tag_len {
            Err(Error::Policy("aead tag under the policy minimum"))
        } else {
            Ok(())
        }
    }

    /// Whether an HMAC key of `key_len` octets may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a key under [`Self::mac_min_key_len`].
    pub const fn check_mac_key(&self, key_len: usize) -> Result<()> {
        if key_len < self.mac_min_key_len {
            Err(Error::Policy("hmac key under the policy minimum"))
        } else {
            Ok(())
        }
    }

    /// Whether a truncated HMAC tag of `tag_len` octets may be accepted.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a tag under [`Self::mac_min_tag_len`].
    pub const fn check_mac_tag(&self, tag_len: usize) -> Result<()> {
        if tag_len < self.mac_min_tag_len {
            Err(Error::Policy("hmac tag under the policy minimum"))
        } else {
            Ok(())
        }
    }

    /// Whether the ML-KEM parameter set named `param` (512, 768 or 1024) may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a set under [`Self::mlkem_min_param`], or when ML-KEM is not allowed.
    pub const fn check_mlkem(&self, param: u16) -> Result<()> {
        if !self.algs.contains(Alg::MlKem) {
            return Err(Error::Policy("algorithm not allowed"));
        }
        if param < self.mlkem_min_param {
            Err(Error::Policy(
                "ml-kem parameter set under the policy minimum",
            ))
        } else {
            Ok(())
        }
    }

    /// Whether the ML-DSA parameter set named `param` (44, 65 or 87) may be used.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a set under [`Self::mldsa_min_param`], or when ML-DSA is not allowed.
    pub const fn check_mldsa(&self, param: u16) -> Result<()> {
        if !self.algs.contains(Alg::MlDsa) {
            return Err(Error::Policy("algorithm not allowed"));
        }
        if param < self.mldsa_min_param {
            Err(Error::Policy(
                "ml-dsa parameter set under the policy minimum",
            ))
        } else {
            Ok(())
        }
    }
}

impl Default for Policy {
    /// [`Policy::PERMISSIVE`].
    fn default() -> Self {
        Self::PERMISSIVE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_identify_each_hash_once() {
        use HashId::*;
        let all = [
            Md5, Sha1, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256, Sha3_224, Sha3_256,
            Sha3_384, Sha3_512,
        ];
        let lens = [
            (16, 64),
            (20, 64),
            (28, 64),
            (32, 64),
            (48, 128),
            (64, 128),
            (28, 128),
            (32, 128),
            (28, 144),
            (32, 136),
            (48, 104),
            (64, 72),
        ];
        for (id, (o, b)) in all.iter().zip(lens) {
            assert_eq!(HashId::from_lengths(o, b), Some(*id));
        }
        assert_eq!(HashId::from_lengths(32, 99), None);
    }

    #[test]
    fn sets_add_remove_and_contain() {
        let s = HashSet::of(&[HashId::Sha256]).with(HashId::Sha1);
        assert!(s.contains(HashId::Sha1) && s.contains(HashId::Sha256));
        assert!(!s.without(HashId::Sha1).contains(HashId::Sha1));
        assert!(!HashSet::NONE.contains(HashId::Md5));
        assert!(HashSet::ALL.contains(HashId::Sha3_512));
    }

    /// The sets are one `u128` each: a 129th variant would shift out of range (a panic in debug, an alias of variant 0 in
    /// release). The last variant of each enum must stay below 128; this fails when one is added past it.
    #[test]
    fn every_set_member_has_a_bit_in_the_mask() {
        assert!(
            (Alg::SshChaCha20Poly1305 as u32) < 128,
            "Alg fills the 128-bit mask: widen AlgSet first"
        );
        assert!((HashId::Gost341194 as u32) < 128);
        assert!((Curve::Gost512C as u32) < 128);
    }

    #[test]
    fn permissive_refuses_nothing() {
        let p = Policy::PERMISSIVE;
        assert!(p.check_rsa_public(512, 4096).is_ok());
        assert!(p.check_rsa_private(513, 2, false).is_ok());
        assert!(p.check_sign_hash(HashId::Md5).is_ok());
        assert!(p.check_mac_tag(4).is_ok());
        assert!(p.check_alg(Alg::ChaCha20Poly1305).is_ok());
        assert_eq!(Policy::default(), p);
    }

    #[test]
    fn fips_keeps_legacy_verification_and_refuses_weak_signing() {
        let p = Policy::FIPS;
        assert!(p.check_rsa_public(1024, 17).is_ok());
        assert!(p.check_rsa_public(1023, 17).is_err());
        assert!(p.check_rsa_private(2048, 17, true).is_ok());
        assert!(p.check_rsa_private(1024, 17, true).is_err());
        assert!(p.check_rsa_private(2049, 17, true).is_err());
        assert!(p.check_rsa_private(2048, 2, false).is_err());
        assert!(p.check_verify_hash(HashId::Sha1).is_ok());
        assert!(p.check_sign_hash(HashId::Sha1).is_err());
        assert!(p.check_pss_salt(33, 32).is_err());
        assert!(p.check_pss_salt(32, 32).is_ok());
        assert!(p.check_alg(Alg::X25519).is_err());
        assert!(p.check_mac_key(13).is_err());
        assert!(p.check_mac_key(14).is_ok());
    }

    #[test]
    fn fips_keeps_the_approved_curves_and_p192_only_to_verify() {
        let p = Policy::FIPS;
        for c in [Curve::P224, Curve::P256, Curve::P384, Curve::P521] {
            assert!(p.check_curve(c).is_ok() && p.check_verify_curve(c).is_ok());
        }
        assert!(p.check_curve(Curve::P192).is_err());
        assert!(p.check_verify_curve(Curve::P192).is_ok());
        assert!(p.check_curve(Curve::BrainpoolP256r1).is_err());
        assert!(p.check_verify_curve(Curve::BrainpoolP256r1).is_err());
        assert!(p.check_alg(Alg::X448).is_err());
        // narrowing `curves` alone narrows verification too
        let mut only = Policy::PERMISSIVE;
        only.curves = CurveSet::of(&[Curve::P384]);
        assert!(only.check_verify_curve(Curve::P256).is_err());
        assert!(only.check_verify_curve(Curve::P384).is_ok());
        only.legacy_verify_curves = CurveSet::of(&[Curve::P256]);
        assert!(only.check_verify_curve(Curve::P256).is_ok());
        assert!(only.check_curve(Curve::P256).is_err());
    }

    #[test]
    fn dsa_signing_is_refused_by_fips_and_verification_keeps_its_legacy_floor() {
        let p = Policy::FIPS;
        assert!(p.check_alg(Alg::Dsa).is_ok());
        assert!(p.check_dsa_sign(2048, 256).is_err());
        assert!(p.check_dsa_sign(3072, 256).is_err());
        assert!(p.check_dsa_verify(512, 160).is_ok());
        assert!(p.check_dsa_verify(2048, 224).is_ok());
        assert!(p.check_dsa_verify(511, 160).is_err());
        assert!(p.check_dsa_verify(1024, 159).is_err());
        let permissive = Policy::PERMISSIVE;
        assert!(permissive.check_dsa_sign(512, 160).is_ok());
        assert!(permissive.check_dsa_verify(1, 1).is_ok());
        let mut custom = Policy::PERMISSIVE;
        custom.dsa_min_sign_l = 2048;
        custom.dsa_min_sign_n = 224;
        assert!(custom.check_dsa_sign(1024, 160).is_err());
        assert!(custom.check_dsa_sign(2048, 224).is_ok());
        assert!(Policy::CNSA2.check_alg(Alg::Dsa).is_err());
        assert!(Policy::CNSA2.check_dsa_verify(3072, 256).is_err());
    }

    #[test]
    fn cnsa2_keeps_only_what_the_draft_lists() {
        let p = Policy::CNSA2;
        for alg in [
            Alg::Rsa,
            Alg::Ecdsa,
            Alg::Ecdh,
            Alg::Ffdh,
            Alg::Dsa,
            Alg::X25519,
            Alg::Ed25519,
            Alg::HashMlDsa,
        ] {
            assert!(p.check_alg(alg).is_err(), "{alg:?}");
        }
        assert!(p.check_rsa_public(16384, 2).is_err());
        assert!(p.check_curve(Curve::P384).is_err());
        assert!(p.check_aes_key(16).is_err() && p.check_aes_key(24).is_err());
        assert!(p.check_aes_key(32).is_ok());
        assert!(p.check_mlkem(768).is_err() && p.check_mlkem(1024).is_ok());
        assert!(p.check_mldsa(65).is_err() && p.check_mldsa(87).is_ok());
        assert!(p.check_sign_hash(HashId::Sha256).is_err());
        assert!(p.check_sign_hash(HashId::Sha384).is_ok());
        assert!(p.check_mac_hash(HashId::Sha384).is_ok());
    }
}

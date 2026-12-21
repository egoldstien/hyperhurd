//! Cryptographic algorithm self-tests (CASTs): a known-answer test per approved algorithm, modelled on FIPS 140-3
//! Implementation Guidance 10.3.A, and a latched error state.
//!
//! This is not FIPS 140-3 validation, which applies to one built module tested by an accredited laboratory, and these
//! tests alone do not make this crate conform to FIPS 140-3. `docs/notes/fips-selftests.md` maps each test to the
//! guidance and lists what is missing.
//!
//! What a caller gets:
//!
//! * one function per test (such as `sha256` or `aes_encrypt`), present when the algorithm's feature is on;
//! * [`run`] and [`run_all`], usable as a self-test on demand, and [`TESTS`], the tests of this build;
//! * [`status`]: once a test has failed, the error state stays for the life of the program. Every later call of this
//!   module returns the failed test and runs nothing.
//!
//! What a caller does **not** get from this feature: nothing runs by itself, and no other module of this crate looks at
//! the error state. The caller runs the tests before it uses an algorithm and stops using the crate when one fails. The
//! `fips-mode` feature (module `fips`) adds gating on both, for a caller that asks for it. The tests compare the answer
//! here, inside this module; a panic in the code under test is not caught.
//!
//! The keys, seeds and nonces of the tests are published or fixed test values. They protect nothing, and a signature of
//! a stateful test key uses the same one-time key every time, which is harmless only because the key is public.
//!
//! <!-- example: selftest run_all -->
//! # Example
//!
//! Running every known-answer test of this build on demand. The tests do not need `fips-mode`; the mode only makes the
//! other modules run them before first use and refuse output after a failure. **This is not a FIPS 140-3 validation.**
//!
//! ```
//! use cryptokit::selftest;
//!
//! selftest::run_all().expect("every known-answer test passes");
//! assert!(selftest::status().is_ok());
//! ```

// a build with no algorithm has no vector, and so uses none of the macros
#![cfg_attr(not(feature = "full"), allow(unused_macros))]

use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::ct;

/// The number of octets a hexadecimal literal stands for.
const fn hex_len(s: &str) -> usize {
    assert!(s.len() % 2 == 0, "odd number of hexadecimal digits");
    s.len() / 2
}

/// Decodes a hexadecimal literal at compile time; a malformed one does not compile.
const fn hex<const N: usize>(s: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not a lower-case hexadecimal digit"),
        }
    }
    let s = s.as_bytes();
    assert!(s.len() == 2 * N, "length of a hexadecimal literal");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(s[2 * i]) << 4) | nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

macro_rules! hx {
    ($s:literal) => {{
        const BYTES: [u8; hex_len($s)] = hex($s);
        &BYTES
    }};
}

/// The inputs and expected outputs of one kind of test.
macro_rules! vector {
    ($(#[$cfg:meta])* $name:ident { $($field:ident),+ }) => {
        $(#[$cfg])*
        #[derive(Clone, Copy)]
        struct $name<'a> {
            $($field: &'a [u8]),+
        }

        $(#[$cfg])*
        #[cfg(test)]
        impl<'a> $name<'a> {
            /// Every input and expected output, for the test that each of them matters.
            fn fields(&mut self) -> alloc::vec::Vec<(&'static str, &mut &'a [u8])> {
                alloc::vec![$((stringify!($field), &mut self.$field)),+]
            }
        }
    };
}

vector!(
    #[cfg(any(feature = "sha1", feature = "sha2", feature = "sha3"))]
    Digest { input, output }
);
vector!(
    #[cfg(all(feature = "hmac", any(feature = "sha1", feature = "sha2")))]
    Mac { key, data, tag }
);
vector!(
    #[cfg(all(feature = "hkdf", any(feature = "sha1", feature = "sha2")))]
    Kdf {
        ikm,
        salt,
        info,
        prk,
        okm
    }
);
vector!(
    #[cfg(feature = "aes")]
    Block {
        key,
        plaintext,
        ciphertext
    }
);
vector!(
    #[cfg(feature = "gcm")]
    Gcm {
        key,
        nonce,
        aad,
        plaintext,
        ciphertext,
        tag
    }
);
vector!(
    #[cfg(feature = "cmac")]
    Cmac { key, data, tag }
);
vector!(
    #[cfg(feature = "ccm")]
    Ccm {
        key,
        nonce,
        aad,
        plaintext,
        ciphertext,
        tag
    }
);
vector!(
    #[cfg(feature = "kw")]
    KeyWrap {
        kek,
        key,
        wrapped,
        kwp_kek,
        kwp_key,
        kwp_wrapped
    }
);
vector!(
    #[cfg(all(feature = "pbkdf2", feature = "sha2"))]
    Pbkdf2 {
        password,
        salt,
        iterations,
        dk
    }
);
vector!(
    #[cfg(all(feature = "kbkdf", feature = "sha2"))]
    Kbkdf {
        key,
        label,
        context,
        okm
    }
);
vector!(
    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    OneStep { z, info, okm }
);
vector!(
    #[cfg(all(feature = "x963kdf", feature = "sha2"))]
    X963 { z, info, okm }
);
vector!(
    #[cfg(all(feature = "x942kdf", feature = "sha2"))]
    X942 {
        zz,
        oid,
        party_a,
        supp_pub,
        okm
    }
);
vector!(
    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    TwoStep {
        z,
        salt,
        label,
        context,
        okm
    }
);
vector!(
    #[cfg(all(feature = "tlsprf", feature = "sha2"))]
    TlsPrf {
        secret,
        label,
        seed,
        okm
    }
);
vector!(
    #[cfg(all(feature = "ikeprf", feature = "sha2"))]
    IkePrf { key, seed, okm }
);
vector!(
    #[cfg(feature = "dsa")]
    DsaVerifyKat {
        p,
        q,
        g,
        y,
        digest,
        signature
    }
);
vector!(
    #[cfg(feature = "rsa")]
    RsaSign {
        n,
        e,
        d,
        digest,
        signature
    }
);
vector!(
    #[cfg(feature = "rsa")]
    RsaVerify {
        n,
        e,
        digest,
        signature
    }
);
/// The one published ECDSA example, from which each ECDSA test takes its parts.
#[cfg(feature = "ecc")]
struct Ecdsa<'a> {
    private: &'a [u8],
    public: &'a [u8],
    nonce: &'a [u8],
    digest: &'a [u8],
    signature: &'a [u8],
}
vector!(
    #[cfg(feature = "ecc")]
    EcdsaSign {
        private,
        nonce,
        digest,
        signature
    }
);
vector!(
    #[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
    EcdsaDeterministic {
        private,
        digest,
        signature
    }
);
vector!(
    #[cfg(feature = "ecc")]
    EcdsaVerify {
        public,
        digest,
        signature
    }
);
vector!(
    #[cfg(feature = "ecc")]
    EcSmall {
        p224_private,
        p224_public,
        p224_digest,
        p224_signature,
        p224_ecdh_private,
        p224_ecdh_peer,
        p224_ecdh_shared,
        p192_public,
        p192_signature
    }
);
vector!(
    #[cfg(any(feature = "ed25519", feature = "ed448"))]
    EddsaSign {
        seed,
        public,
        message,
        signature
    }
);
vector!(
    #[cfg(any(feature = "ecc", feature = "ffdh"))]
    Agreement {
        private,
        peer,
        shared
    }
);
vector!(
    #[cfg(feature = "mlkem")]
    KemKeygen { d, z, dk }
);
vector!(
    #[cfg(feature = "mlkem")]
    KemEncaps { ek, m, c, k }
);
vector!(
    #[cfg(feature = "mlkem")]
    KemDecaps {
        dk,
        c,
        k,
        dk_reject,
        c_reject,
        k_reject
    }
);
vector!(
    #[cfg(feature = "mldsa")]
    DsaKeygen { seed, sk }
);
vector!(
    #[cfg(feature = "mldsa")]
    DsaSign {
        seed,
        message,
        signature_sha256
    }
);
vector!(
    #[cfg(feature = "mldsa")]
    DsaVerify {
        pk,
        message,
        context,
        signature
    }
);
vector!(
    #[cfg(feature = "slhdsa")]
    SlhSign {
        sk_seed,
        sk_prf,
        pk_seed,
        message,
        signature_sha256
    }
);
vector!(
    #[cfg(feature = "slhdsa")]
    SlhVerify {
        pk,
        message,
        signature
    }
);
vector!(
    #[cfg(feature = "lms")]
    HssKeygen {
        seed,
        id,
        public_key
    }
);
vector!(
    #[cfg(feature = "lms")]
    HssSign {
        seed0,
        id0,
        seed1,
        id1,
        message,
        randomizer,
        signature_sha256
    }
);
vector!(
    #[cfg(feature = "xmss")]
    XmssKeygen {
        s_xmss,
        seed,
        public_key
    }
);
vector!(
    #[cfg(feature = "xmss")]
    XmssSign {
        sk_prf,
        s_xmss,
        seed,
        message,
        signature_sha256
    }
);
vector!(
    #[cfg(any(
        feature = "ed25519",
        feature = "ed448",
        feature = "lms",
        feature = "xmss"
    ))]
    Signed {
        public_key,
        message,
        signature
    }
);

mod vectors;

/// The vectors of tests that share a published example: each takes the parts it uses.
#[cfg(feature = "rsa")]
const RSA_VERIFY: RsaVerify<'static> = RsaVerify {
    n: vectors::RSA2048.n,
    e: vectors::RSA2048.e,
    digest: vectors::RSA2048.digest,
    signature: vectors::RSA2048.signature,
};
#[cfg(feature = "ecc")]
const ECDSA_SIGN: EcdsaSign<'static> = EcdsaSign {
    private: vectors::ECDSA_P256.private,
    nonce: vectors::ECDSA_P256.nonce,
    digest: vectors::ECDSA_P256.digest,
    signature: vectors::ECDSA_P256.signature,
};
#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
const ECDSA_DETERMINISTIC: EcdsaDeterministic<'static> = EcdsaDeterministic {
    private: vectors::ECDSA_P256.private,
    digest: vectors::ECDSA_P256.digest,
    signature: vectors::ECDSA_P256.signature,
};
#[cfg(feature = "ecc")]
const ECDSA_VERIFY: EcdsaVerify<'static> = EcdsaVerify {
    public: vectors::ECDSA_P256.public,
    digest: vectors::ECDSA_P256.digest,
    signature: vectors::ECDSA_P256.signature,
};
#[cfg(feature = "ed25519")]
const ED25519_VERIFY: Signed<'static> = Signed {
    public_key: vectors::ED25519.public,
    message: vectors::ED25519.message,
    signature: vectors::ED25519.signature,
};
#[cfg(feature = "ed448")]
const ED448_VERIFY: Signed<'static> = Signed {
    public_key: vectors::ED448.public,
    message: vectors::ED448.message,
    signature: vectors::ED448.signature,
};

#[cfg(all(feature = "hkdf", feature = "sha1", not(feature = "sha2")))]
use self::vectors::HKDF_SHA1 as HKDF;
#[cfg(all(feature = "hkdf", feature = "sha2"))]
use self::vectors::HKDF_SHA256 as HKDF;
#[cfg(all(feature = "hmac", feature = "sha1", not(feature = "sha2")))]
use self::vectors::HMAC_SHA1 as HMAC;
/// The hash under the HMAC and HKDF tests: SHA-256, or SHA-1 in a build without SHA-2.
#[cfg(all(feature = "hmac", feature = "sha2"))]
use self::vectors::HMAC_SHA256 as HMAC;
#[cfg(all(feature = "hmac", feature = "sha1", not(feature = "sha2")))]
use crate::sha1::Sha1 as MacHash;
#[cfg(all(feature = "hmac", feature = "sha2"))]
use crate::sha2::Sha256 as MacHash;

/// The comparisons of the tests. Each returns whether the module computed the expected answer.
mod check {
    #[allow(
        clippy::wildcard_imports,
        reason = "the vector types, whichever the features leave"
    )]
    use super::*;

    #[cfg(feature = "sha1")]
    pub(super) fn sha1(v: &Digest<'_>) -> bool {
        use crate::hash::Hash;
        let mut hash = crate::sha1::Sha1::new();
        hash.update(v.input);
        ct::eq(hash.finalize_unchecked().as_bytes(), v.output)
    }

    #[cfg(feature = "sha2")]
    pub(super) fn sha256(v: &Digest<'_>) -> bool {
        use crate::hash::Hash;
        let mut hash = crate::sha2::Sha256::new();
        hash.update(v.input);
        ct::eq(hash.finalize_unchecked().as_bytes(), v.output)
    }

    #[cfg(feature = "sha2")]
    pub(super) fn sha512(v: &Digest<'_>) -> bool {
        use crate::hash::Hash;
        let mut hash = crate::sha2::Sha512::new();
        hash.update(v.input);
        ct::eq(hash.finalize_unchecked().as_bytes(), v.output)
    }

    #[cfg(feature = "sha3")]
    pub(super) fn shake256(v: &Digest<'_>) -> bool {
        let mut out = [0u8; 32];
        let mut shake = crate::sha3::Shake256::new();
        shake.absorb(v.input);
        shake.finalize_xof_unchecked().squeeze_unchecked(&mut out);
        ct::eq(&out, v.output)
    }

    #[cfg(all(feature = "hmac", any(feature = "sha1", feature = "sha2")))]
    pub(super) fn hmac(v: &Mac<'_>) -> bool {
        let mut hmac = crate::hmac::Hmac::<MacHash>::new_unchecked(v.key);
        hmac.update(v.data);
        ct::eq(hmac.finalize_unchecked().as_bytes(), v.tag)
    }

    #[cfg(all(feature = "hkdf", any(feature = "sha1", feature = "sha2")))]
    pub(super) fn hkdf(v: &Kdf<'_>) -> bool {
        let prk = crate::hkdf::extract_unchecked::<MacHash>(v.salt, v.ikm);
        let mut okm = alloc::vec![0u8; v.okm.len()];
        ct::eq(prk.as_bytes(), v.prk)
            && crate::hkdf::expand_unchecked::<MacHash>(prk.as_bytes(), v.info, &mut okm).is_ok()
            && ct::eq(&okm, v.okm)
    }

    #[cfg(all(feature = "pbkdf2", feature = "sha2"))]
    pub(super) fn pbkdf2(v: &Pbkdf2<'_>) -> bool {
        let Ok(iterations) = <[u8; 2]>::try_from(v.iterations) else {
            return false;
        };
        let mut dk = alloc::vec![0u8; v.dk.len()];
        crate::pbkdf2::pbkdf2_unchecked::<crate::sha2::Sha256>(
            v.password,
            v.salt,
            u64::from(u16::from_be_bytes(iterations)),
            &mut dk,
        )
        .is_ok()
            && ct::eq(&dk, v.dk)
    }

    #[cfg(all(feature = "kbkdf", feature = "sha2"))]
    pub(super) fn kbkdf(v: &Kbkdf<'_>) -> bool {
        let prf = crate::prf::HmacPrf::<crate::sha2::Sha256>::new_unchecked(v.key);
        let mut okm = alloc::vec![0u8; v.okm.len()];
        crate::kbkdf::counter_mode_unchecked(
            &prf,
            &crate::kbkdf::Layout::SP800_108,
            v.label,
            v.context,
            &mut okm,
        )
        .is_ok()
            && ct::eq(&okm, v.okm)
    }

    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    pub(super) fn kdf_one_step(v: &OneStep<'_>) -> bool {
        let mut okm = alloc::vec![0u8; v.okm.len()];
        crate::sp80056c::one_step_hash_unchecked::<crate::sha2::Sha256>(v.z, v.info, &mut okm)
            .is_ok()
            && ct::eq(&okm, v.okm)
    }

    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    pub(super) fn kdf_two_step(v: &TwoStep<'_>) -> bool {
        let mut okm = alloc::vec![0u8; v.okm.len()];
        crate::sp80056c::two_step_hmac_unchecked::<crate::sha2::Sha256>(
            v.z,
            v.salt,
            &crate::sp80056c::Expansion::Counter,
            &crate::kbkdf::Layout::SP800_108,
            v.label,
            v.context,
            &mut okm,
        )
        .is_ok()
            && ct::eq(&okm, v.okm)
    }

    #[cfg(all(feature = "x963kdf", feature = "sha2"))]
    pub(super) fn kdf_x963(v: &X963<'_>) -> bool {
        let mut okm = alloc::vec![0u8; v.okm.len()];
        crate::x963kdf::derive_unchecked::<crate::sha2::Sha256>(v.z, v.info, &mut okm).is_ok()
            && ct::eq(&okm, v.okm)
    }

    #[cfg(all(feature = "x942kdf", feature = "sha2"))]
    pub(super) fn kdf_x942(v: &X942<'_>) -> bool {
        let mut okm = alloc::vec![0u8; v.okm.len()];
        crate::x942kdf::OtherInfo::new(v.oid).is_ok_and(|info| {
            let info = info.party_a_info(v.party_a).supp_pub_info(v.supp_pub);
            crate::x942kdf::derive_asn1_unchecked::<crate::sha2::Sha256>(v.zz, &info, &mut okm)
                .is_ok()
                && ct::eq(&okm, v.okm)
        })
    }

    #[cfg(all(feature = "tlsprf", feature = "sha2"))]
    pub(super) fn tls12_prf(v: &TlsPrf<'_>) -> bool {
        let mut okm = alloc::vec![0u8; v.okm.len()];
        crate::tlsprf::prf_tls12_unchecked::<crate::sha2::Sha256>(
            v.secret,
            v.label,
            &[v.seed],
            &mut okm,
        );
        ct::eq(&okm, v.okm)
    }

    #[cfg(all(feature = "ikeprf", feature = "sha2"))]
    pub(super) fn ike_prf_plus(v: &IkePrf<'_>) -> bool {
        let prf = crate::prf::HmacPrf::<crate::sha2::Sha256>::new_unchecked(v.key);
        let mut okm = alloc::vec![0u8; v.okm.len()];
        crate::ikeprf::prf_plus_unchecked(&prf, v.seed, &mut okm).is_ok() && ct::eq(&okm, v.okm)
    }

    #[cfg(feature = "dsa")]
    pub(super) fn dsa_verify(v: &DsaVerifyKat<'_>) -> bool {
        let Ok(params) = crate::dsa::Parameters::new(v.p, v.q, v.g) else {
            return false;
        };
        crate::dsa::PublicKey::from_bytes(&params, v.y)
            .and_then(|key| crate::dsa::verify_unchecked(&key, v.digest, v.signature))
            .is_ok()
    }

    #[cfg(feature = "aes")]
    fn block(key: &[u8], input: &[u8], expected: &[u8], decrypt: bool) -> bool {
        let (Ok(aes), Ok(mut block)) = (crate::aes::Aes::new(key), <[u8; 16]>::try_from(input))
        else {
            return false;
        };
        if decrypt {
            aes.decrypt_blocks_unchecked(core::slice::from_mut(&mut block));
        } else {
            aes.encrypt_blocks_unchecked(core::slice::from_mut(&mut block));
        }
        ct::eq(&block, expected)
    }

    #[cfg(feature = "aes")]
    pub(super) fn aes_encrypt(v: &Block<'_>) -> bool {
        block(v.key, v.plaintext, v.ciphertext, false)
    }

    #[cfg(feature = "aes")]
    pub(super) fn aes_decrypt(v: &Block<'_>) -> bool {
        block(v.key, v.ciphertext, v.plaintext, true)
    }

    #[cfg(feature = "gcm")]
    pub(super) fn gcm_encrypt(v: &Gcm<'_>) -> bool {
        let Ok(gcm) = crate::gcm::Aes128Gcm::new(v.key) else {
            return false;
        };
        let mut data = v.plaintext.to_vec();
        let mut tag = [0u8; 16];
        gcm.seal_unchecked(v.nonce, v.aad, &mut data, &mut tag)
            .is_ok()
            && ct::eq(&data, v.ciphertext)
            && ct::eq(&tag, v.tag)
    }

    #[cfg(feature = "gcm")]
    pub(super) fn gcm_decrypt(v: &Gcm<'_>) -> bool {
        let Ok(gcm) = crate::gcm::Aes128Gcm::new(v.key) else {
            return false;
        };
        let mut data = v.ciphertext.to_vec();
        gcm.open_unchecked(v.nonce, v.aad, &mut data, v.tag).is_ok() && ct::eq(&data, v.plaintext)
    }

    #[cfg(feature = "cmac")]
    pub(super) fn cmac_aes(v: &Cmac<'_>) -> bool {
        let Ok(aes) = crate::aes::Aes::new(v.key) else {
            return false;
        };
        crate::cmac::Cmac::new_unchecked(&aes)
            .is_ok_and(|cmac| ct::eq(cmac.mac(v.data).as_ref(), v.tag))
    }

    #[cfg(feature = "ccm")]
    pub(super) fn ccm_encrypt(v: &Ccm<'_>) -> bool {
        let Ok(ccm) = crate::ccm::Ccm::from_aes_key(v.key) else {
            return false;
        };
        let mut data = v.plaintext.to_vec();
        let mut tag = alloc::vec![0u8; v.tag.len()];
        ccm.seal_unchecked(v.nonce, v.aad, &mut data, &mut tag)
            .is_ok()
            && ct::eq(&data, v.ciphertext)
            && ct::eq(&tag, v.tag)
    }

    #[cfg(feature = "ccm")]
    pub(super) fn ccm_decrypt(v: &Ccm<'_>) -> bool {
        let Ok(ccm) = crate::ccm::Ccm::from_aes_key(v.key) else {
            return false;
        };
        let mut data = v.ciphertext.to_vec();
        ccm.open_unchecked(v.nonce, v.aad, &mut data, v.tag).is_ok() && ct::eq(&data, v.plaintext)
    }

    #[cfg(feature = "kw")]
    pub(super) fn kw_wrap(v: &KeyWrap<'_>) -> bool {
        let (Ok(kek), Ok(kwp_kek)) = (crate::aes::Aes::new(v.kek), crate::aes::Aes::new(v.kwp_kek))
        else {
            return false;
        };
        crate::keywrap::wrap_unchecked(&kek, crate::keywrap::DEFAULT_IV, v.key)
            .is_ok_and(|c| ct::eq(&c, v.wrapped))
            && crate::keywrap::wrap_with_padding_unchecked(&kwp_kek, v.kwp_key)
                .is_ok_and(|c| ct::eq(&c, v.kwp_wrapped))
    }

    #[cfg(feature = "kw")]
    pub(super) fn kw_unwrap(v: &KeyWrap<'_>) -> bool {
        let (Ok(kek), Ok(kwp_kek)) = (crate::aes::Aes::new(v.kek), crate::aes::Aes::new(v.kwp_kek))
        else {
            return false;
        };
        crate::keywrap::unwrap_unchecked(&kek, crate::keywrap::DEFAULT_IV, v.wrapped)
            .is_ok_and(|k| ct::eq(&k, v.key))
            && crate::keywrap::unwrap_with_padding_unchecked(&kwp_kek, v.kwp_wrapped)
                .is_ok_and(|k| ct::eq(&k, v.kwp_key))
    }

    #[cfg(feature = "rsa")]
    pub(super) fn rsa_sign(v: &RsaSign<'_>) -> bool {
        use crate::rsa::{HashAlg, RsaPrivateKey};
        RsaPrivateKey::from_be_bytes(v.n, v.e, v.d)
            .and_then(|key| key.sign_pkcs1_v15_unchecked(HashAlg::Sha256, v.digest))
            .is_ok_and(|signature| ct::eq(&signature, v.signature))
    }

    #[cfg(feature = "rsa")]
    pub(super) fn rsa_verify(v: &RsaVerify<'_>) -> bool {
        use crate::rsa::{HashAlg, RsaPublicKey};
        RsaPublicKey::from_be_bytes(v.n, v.e)
            .and_then(|key| {
                key.verify_pkcs1_v15_with_policy_unchecked(
                    HashAlg::Sha256,
                    v.digest,
                    v.signature,
                    crate::rsa::RsaVerifyPolicy::Strict,
                )
            })
            .is_ok()
    }

    #[cfg(feature = "ecc")]
    pub(super) fn ecdsa_sign(v: &EcdsaSign<'_>) -> bool {
        crate::p256::SecretKey::from_bytes(v.private)
            .and_then(|key| crate::ecdsa::p256::sign_with_nonce_unchecked(&key, v.digest, v.nonce))
            .is_ok_and(|signature| ct::eq(&signature, v.signature))
    }

    #[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
    pub(super) fn ecdsa_sign_deterministic(v: &EcdsaDeterministic<'_>) -> bool {
        /// RFC 6979 takes its HMAC from the caller; this is the crate's HMAC-SHA-256.
        struct HmacSha256;
        impl crate::ecdsa::Hmac for HmacSha256 {
            fn output_len(&self) -> usize {
                32
            }
            fn mac(&self, key: &[u8], parts: &[&[u8]]) -> alloc::vec::Vec<u8> {
                let mut hmac = crate::hmac::Hmac::<crate::sha2::Sha256>::new_unchecked(key);
                for part in parts {
                    hmac.update(part);
                }
                hmac.finalize_unchecked().as_bytes().to_vec()
            }
        }
        crate::p256::SecretKey::from_bytes(v.private)
            .and_then(|key| {
                crate::ecdsa::p256::sign_deterministic_unchecked(&key, v.digest, &HmacSha256)
            })
            .is_ok_and(|signature| ct::eq(&signature, v.signature))
    }

    #[cfg(feature = "ecc")]
    pub(super) fn ecdsa_verify(v: &EcdsaVerify<'_>) -> bool {
        crate::p256::PublicKey::from_sec1_uncompressed(v.public)
            .and_then(|key| crate::ecdsa::p256::verify_unchecked(&key, v.digest, v.signature))
            .is_ok()
    }

    #[cfg(feature = "ed25519")]
    pub(super) fn ed25519_sign(v: &EddsaSign<'_>) -> bool {
        let Ok(seed) = v.seed.try_into() else {
            return false;
        };
        let key = crate::ed25519::SecretKey::from_seed_unchecked(seed);
        ct::eq(&key.public_key(), v.public) && ct::eq(&key.sign_unchecked(v.message), v.signature)
    }

    #[cfg(feature = "ed25519")]
    pub(super) fn ed25519_verify(v: &Signed<'_>) -> bool {
        let (Ok(public), Ok(signature)) = (v.public_key.try_into(), v.signature.try_into()) else {
            return false;
        };
        crate::ed25519::verify_unchecked(public, v.message, signature).is_ok()
    }

    #[cfg(feature = "ed448")]
    pub(super) fn ed448_sign(v: &EddsaSign<'_>) -> bool {
        let Ok(seed) = v.seed.try_into() else {
            return false;
        };
        let key = crate::ed448::SecretKey::from_seed_unchecked(seed);
        ct::eq(&key.public_key(), v.public)
            && ct::eq(&key.sign_unchecked(&[], v.message), v.signature)
    }

    #[cfg(feature = "ed448")]
    pub(super) fn ed448_verify(v: &Signed<'_>) -> bool {
        let (Ok(public), Ok(signature)) = (v.public_key.try_into(), v.signature.try_into()) else {
            return false;
        };
        crate::ed448::verify_unchecked(public, &[], v.message, signature).is_ok()
    }

    #[cfg(feature = "ecc")]
    pub(super) fn ecdh(v: &Agreement<'_>) -> bool {
        let (Ok(private), Ok(peer)) = (
            crate::p256::SecretKey::from_bytes(v.private),
            crate::p256::PublicKey::from_sec1_uncompressed(v.peer),
        ) else {
            return false;
        };
        crate::p256::ecdh_unchecked(&private, &peer).is_ok_and(|z| ct::eq(z.as_bytes(), v.shared))
    }

    #[cfg(feature = "ecc")]
    pub(super) fn ec_small(v: &EcSmall<'_>) -> bool {
        let (Ok(public), Ok(private), Ok(peer)) = (
            crate::p224::PublicKey::from_sec1_uncompressed(v.p224_public),
            crate::p224::SecretKey::from_bytes(v.p224_ecdh_private),
            crate::p224::PublicKey::from_sec1_uncompressed(v.p224_ecdh_peer),
        ) else {
            return false;
        };
        let mut ok =
            crate::ecdsa::p224::verify_unchecked(&public, v.p224_digest, v.p224_signature).is_ok();
        ok &= crate::p224::ecdh_unchecked(&private, &peer)
            .is_ok_and(|z| ct::eq(z.as_bytes(), v.p224_ecdh_shared));
        #[cfg(all(feature = "hmac", feature = "sha2"))]
        {
            /// RFC 6979 takes its HMAC from the caller; this is the crate's HMAC-SHA-256.
            struct HmacSha256;
            impl crate::ecdsa::Hmac for HmacSha256 {
                fn output_len(&self) -> usize {
                    32
                }
                fn mac(&self, key: &[u8], parts: &[&[u8]]) -> alloc::vec::Vec<u8> {
                    let mut hmac = crate::hmac::Hmac::<crate::sha2::Sha256>::new_unchecked(key);
                    for part in parts {
                        hmac.update(part);
                    }
                    hmac.finalize_unchecked().as_bytes().to_vec()
                }
            }
            ok &= crate::p224::SecretKey::from_bytes(v.p224_private)
                .and_then(|key| {
                    crate::ecdsa::p224::sign_deterministic_unchecked(
                        &key,
                        v.p224_digest,
                        &HmacSha256,
                    )
                })
                .is_ok_and(|signature| ct::eq(&signature, v.p224_signature));
        }
        #[cfg(feature = "ecc-p192")]
        {
            ok &= crate::p192::PublicKey::from_sec1_uncompressed(v.p192_public)
                .and_then(|key| {
                    crate::ecdsa::p192::verify_unchecked(&key, v.p224_digest, v.p192_signature)
                })
                .is_ok();
        }
        ok
    }

    #[cfg(feature = "ffdh")]
    pub(super) fn ffdh(v: &Agreement<'_>) -> bool {
        use crate::ffdhe::{Group, PublicKey, SecretKey, agree_unchecked};
        let (Ok(private), Ok(peer)) = (
            SecretKey::from_random_octets_unchecked(Group::Ffdhe2048, v.private),
            PublicKey::from_bytes(Group::Ffdhe2048, v.peer),
        ) else {
            return false;
        };
        agree_unchecked(&private, &peer).is_ok_and(|z| ct::eq(z.as_bytes(), v.shared))
    }

    #[cfg(feature = "mlkem")]
    pub(super) fn mlkem_keygen(v: &KemKeygen<'_>) -> bool {
        use crate::mlkem::{ParameterSet, generate_from_seed_unchecked};
        let (Ok(d), Ok(z)) = (v.d.try_into(), v.z.try_into()) else {
            return false;
        };
        let (_, dk) = generate_from_seed_unchecked(ParameterSet::MlKem512, d, z);
        ct::eq(dk.as_bytes(), v.dk)
    }

    #[cfg(feature = "mlkem")]
    pub(super) fn mlkem_encaps(v: &KemEncaps<'_>) -> bool {
        use crate::mlkem::{EncapsulationKey, ParameterSet, encapsulate_with_message_unchecked};
        let (Ok(ek), Ok(m)) = (
            EncapsulationKey::from_bytes(ParameterSet::MlKem512, v.ek),
            v.m.try_into(),
        ) else {
            return false;
        };
        let (c, k) = encapsulate_with_message_unchecked(&ek, m);
        ct::eq(&c, v.c) && ct::eq(k.as_bytes(), v.k)
    }

    #[cfg(feature = "mlkem")]
    pub(super) fn mlkem_decaps(v: &KemDecaps<'_>) -> bool {
        use crate::mlkem::{DecapsulationKey, ParameterSet, decapsulate_unchecked};
        let one = |dk: &[u8], c: &[u8], k: &[u8]| {
            DecapsulationKey::from_bytes(ParameterSet::MlKem512, dk)
                .and_then(|dk| decapsulate_unchecked(&dk, c))
                .is_ok_and(|shared| ct::eq(shared.as_bytes(), k))
        };
        // the ciphertext that re-encrypts to itself, then the one that takes the implicit-rejection path
        one(v.dk, v.c, v.k) && one(v.dk_reject, v.c_reject, v.k_reject)
    }

    #[cfg(feature = "mldsa")]
    fn mldsa_key(seed: &[u8]) -> Option<crate::mldsa::MlDsaKey> {
        use crate::mldsa::{MlDsaKey, ParameterSet};
        MlDsaKey::try_from_seed_unchecked(ParameterSet::MlDsa44, seed.try_into().ok()?).ok()
    }

    #[cfg(feature = "mldsa")]
    pub(super) fn mldsa_keygen(v: &DsaKeygen<'_>) -> bool {
        mldsa_key(v.seed).is_some_and(|key| ct::eq(key.private_key_bytes(), v.sk))
    }

    #[cfg(feature = "mldsa")]
    pub(super) fn mldsa_sign(v: &DsaSign<'_>) -> bool {
        // the answer is held as a digest, so SHA-256 is tested first (IG 10.3.A GeneralNote7)
        sha256(&vectors::SHA256)
            && mldsa_key(v.seed)
                .and_then(|key| key.sign_internal_unchecked(v.message, &[0; 32]).ok())
                .is_some_and(|signature| {
                    ct::eq(&crate::sha2::sha256(&signature), v.signature_sha256)
                })
    }

    #[cfg(feature = "mldsa")]
    pub(super) fn mldsa_verify(v: &DsaVerify<'_>) -> bool {
        crate::mldsa::PublicKey::from_bytes(v.pk)
            .and_then(|key| key.verify_unchecked(v.message, v.context, v.signature))
            .is_ok()
    }

    /// Deterministic SLH-DSA signing of `v.message` under the empty context, compared by its SHA-256 (so SHA-256 is tested
    /// first, IG 10.3.A `GeneralNote7`). The key is made from its three seeds, so the root of the hypertree is tested too.
    #[cfg(feature = "slhdsa")]
    fn slhdsa_sign(set: crate::slhdsa::ParameterSet, v: &SlhSign<'_>) -> bool {
        sha256(&vectors::SHA256)
            && crate::slhdsa::SlhDsaKey::from_seeds_unchecked(set, v.sk_seed, v.sk_prf, v.pk_seed)
                .and_then(|key| key.sign_unchecked(v.message, &[], None))
                .is_ok_and(|signature| ct::eq(&crate::sha2::sha256(&signature), v.signature_sha256))
    }

    #[cfg(feature = "slhdsa")]
    pub(super) fn slhdsa_sha2_sign(v: &SlhSign<'_>) -> bool {
        slhdsa_sign(crate::slhdsa::ParameterSet::Sha2_128f, v)
    }

    #[cfg(feature = "slhdsa")]
    pub(super) fn slhdsa_shake_sign(v: &SlhSign<'_>) -> bool {
        slhdsa_sign(crate::slhdsa::ParameterSet::Shake128f, v)
    }

    #[cfg(feature = "slhdsa")]
    fn slhdsa_verify(set: crate::slhdsa::ParameterSet, v: &SlhVerify<'_>) -> bool {
        crate::slhdsa::PublicKey::from_bytes(set, v.pk)
            .and_then(|key| key.verify_unchecked(v.message, &[], v.signature))
            .is_ok()
    }

    #[cfg(feature = "slhdsa")]
    pub(super) fn slhdsa_sha2_verify(v: &SlhVerify<'_>) -> bool {
        slhdsa_verify(crate::slhdsa::ParameterSet::Sha2_128s, v)
    }

    #[cfg(feature = "slhdsa")]
    pub(super) fn slhdsa_shake_verify(v: &SlhVerify<'_>) -> bool {
        slhdsa_verify(crate::slhdsa::ParameterSet::Shake128s, v)
    }

    /// The state of a test key: the key is public and its signature is only compared, so an index may be used again.
    #[cfg(any(feature = "lms", feature = "xmss"))]
    struct Counter(u64);

    #[cfg(any(feature = "lms", feature = "xmss"))]
    impl crate::lms::StateStore for Counter {
        fn reserve(&mut self, count: u64) -> Result<u64, crate::lms::StoreError> {
            let first = self.0;
            self.0 = first
                .checked_add(count)
                .ok_or(crate::lms::StoreError::Exhausted)?;
            Ok(first)
        }
    }

    /// A two-level HSS key, `LMS_SHA256_M24_H5` with `LMOTS_SHA256_N24_W8` at both levels.
    #[cfg(feature = "lms")]
    fn hss_key(seeds: [(&[u8], &[u8]); 2]) -> Option<crate::lms::HssPrivateKey<Counter>> {
        use crate::lms::{HssPrivateKey, LevelParams, LevelSeed};
        let level = LevelParams {
            lms_type: 0x0a,
            lmots_type: 0x08,
        };
        let mut levels = alloc::vec::Vec::with_capacity(2);
        for (seed, id) in seeds {
            levels.push(LevelSeed::new(seed, id.try_into().ok()?));
        }
        HssPrivateKey::from_level_seeds_unchecked(&[level, level], levels, Counter(0), 1).ok()
    }

    #[cfg(feature = "lms")]
    pub(super) fn lms_keygen(v: &HssKeygen<'_>) -> bool {
        // the public key depends on the top level alone; the second seed is that of the signing test
        let second = (vectors::HSS_SIGN.seed1, vectors::HSS_SIGN.id1);
        hss_key([(v.seed, v.id), second])
            .is_some_and(|key| ct::eq(&key.public_key().to_bytes(), v.public_key))
    }

    #[cfg(feature = "lms")]
    pub(super) fn lms_sign(v: &HssSign<'_>) -> bool {
        sha256(&vectors::SHA256)
            && hss_key([(v.seed0, v.id0), (v.seed1, v.id1)])
                .and_then(|mut key| {
                    key.sign_with_randomizer_unchecked(v.message, v.randomizer)
                        .ok()
                })
                .is_some_and(|signature| {
                    ct::eq(&crate::sha2::sha256(&signature), v.signature_sha256)
                })
    }

    #[cfg(feature = "lms")]
    pub(super) fn lms_verify(v: &Signed<'_>) -> bool {
        crate::lms::Verifier::hss_unchecked(v.public_key, v.signature)
            .and_then(|mut verifier| {
                verifier.update(v.message);
                verifier.finish_unchecked()
            })
            .is_ok()
    }

    /// An XMSSMT-SHA2_20/4_256 key (OID 2).
    #[cfg(feature = "xmss")]
    fn xmss_key(
        sk_prf: &[u8],
        s_xmss: &[u8],
        seed: &[u8],
    ) -> Option<crate::xmss::PrivateKey<Counter>> {
        crate::xmss::PrivateKey::generate_unchecked(true, 2, sk_prf, s_xmss, seed, Counter(0), 1)
            .ok()
    }

    #[cfg(feature = "xmss")]
    pub(super) fn xmss_keygen(v: &XmssKeygen<'_>) -> bool {
        // SK_PRF is not part of the public key; it is that of the signing test
        xmss_key(vectors::XMSSMT_SIGN.sk_prf, v.s_xmss, v.seed)
            .is_some_and(|key| ct::eq(&key.public_key(), v.public_key))
    }

    #[cfg(feature = "xmss")]
    pub(super) fn xmss_sign(v: &XmssSign<'_>) -> bool {
        sha256(&vectors::SHA256)
            && xmss_key(v.sk_prf, v.s_xmss, v.seed)
                .and_then(|mut key| key.sign_unchecked(v.message).ok())
                .is_some_and(|signature| {
                    ct::eq(&crate::sha2::sha256(&signature), v.signature_sha256)
                })
    }

    #[cfg(feature = "xmss")]
    pub(super) fn xmss_verify(v: &Signed<'_>) -> bool {
        crate::xmss::Verifier::xmss_mt_unchecked(v.public_key, v.signature)
            .and_then(|mut verifier| {
                verifier.update(v.message);
                verifier.finish_unchecked()
            })
            .is_ok()
    }
}

/// Fault injection for the tests of this crate: makes the next run of one test panic, as a bug in the code under test
/// could.
#[cfg(test)]
mod fault {
    use super::{AtomicU32, Ordering, TESTS, Test};

    static ARMED: AtomicU32 = AtomicU32::new(0);

    /// The next run of `test` panics.
    #[allow(dead_code, reason = "used only by the child-process fault test")]
    pub(crate) fn arm(test: Test) {
        if let Some((_, code)) = TESTS.iter().zip(1u32..).find(|&(&t, _)| t == test) {
            ARMED.store(code, Ordering::SeqCst);
        }
    }

    pub(super) fn take(test: Test) -> bool {
        let code = ARMED.load(Ordering::SeqCst);
        let hit = TESTS
            .iter()
            .zip(1u32..)
            .any(|(&t, at)| t == test && at == code);
        if hit {
            ARMED.store(0, Ordering::SeqCst);
        }
        hit
    }
}

/// Declares the tests once: the variant, its name, its function and its vector, all under one `cfg`.
macro_rules! tests {
    ($($(#[doc = $doc:literal])+ #[cfg($cfg:meta)] $variant:ident, $function:ident, $name:literal, $vector:expr;)+) => {
        /// A self-test of this build. The variants present depend on the features.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Test {
            $($(#[doc = $doc])+ #[cfg($cfg)] $variant,)+
        }

        impl Test {
            /// The name of the algorithm and, where it has more than one test, the operation.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(#[cfg($cfg)] Self::$variant => $name,)+
                }
            }

            fn passes(self) -> bool {
                #[cfg(test)]
                assert!(!fault::take(self), "injected fault in {}", self.name());
                match self {
                    $(#[cfg($cfg)] Self::$variant => check::$function(core::hint::black_box(&$vector)),)+
                }
            }
        }

        /// The tests of this build, in the order [`run_all`] takes them: hashes first.
        pub const TESTS: &[Test] = &[$(#[cfg($cfg)] Test::$variant,)+];

        $(
            $(#[doc = $doc])+
            ///
            /// # Errors
            ///
            /// [`SelfTestError`] if this test fails, or if the module was already in the error state.
            #[cfg($cfg)]
            pub fn $function() -> Result<(), SelfTestError> {
                run(Test::$variant)
            }
        )+
    };
}

tests! {
    /// SHA-1 known-answer test.
    #[cfg(feature = "sha1")]
    Sha1, sha1, "SHA-1", vectors::SHA1;
    /// SHA-256 known-answer test (also the SHA-224 code).
    #[cfg(feature = "sha2")]
    Sha256, sha256, "SHA-256", vectors::SHA256;
    /// SHA-512 known-answer test (also the SHA-384 and SHA-512/t code).
    #[cfg(feature = "sha2")]
    Sha512, sha512, "SHA-512", vectors::SHA512;
    /// SHAKE256 known-answer test: the one FIPS 202 test (every SHA-3 function and SHAKE shares its permutation).
    #[cfg(feature = "sha3")]
    Shake256, shake256, "SHAKE256", vectors::SHAKE256;
    /// HMAC known-answer test, over SHA-256 (over SHA-1 in a build without SHA-2).
    #[cfg(all(feature = "hmac", any(feature = "sha1", feature = "sha2")))]
    Hmac, hmac, "HMAC", HMAC;
    /// HKDF (the SP 800-56C two-step derivation) known-answer test, over the hash of the HMAC test.
    #[cfg(all(feature = "hkdf", any(feature = "sha1", feature = "sha2")))]
    Hkdf, hkdf, "HKDF", HKDF;
    /// PBKDF2 (SP 800-132 section 5.3) known-answer test with HMAC-SHA-256: the derivation of the master key.
    #[cfg(all(feature = "pbkdf2", feature = "sha2"))]
    Pbkdf2, pbkdf2, "PBKDF2-HMAC-SHA-256", vectors::PBKDF2_SHA256;
    /// SP 800-108 key derivation, counter mode with HMAC-SHA-256, known-answer test.
    #[cfg(all(feature = "kbkdf", feature = "sha2"))]
    Kbkdf, kbkdf, "SP 800-108 KBKDF counter mode HMAC-SHA-256", vectors::KBKDF_COUNTER;
    /// SP 800-56C one-step key derivation with a hash (the Concat KDF) over SHA-256, known-answer test.
    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    KdfOneStep, kdf_one_step, "SP 800-56C one-step KDF", vectors::KDF_ONE_STEP;
    /// SP 800-56C two-step key derivation with HMAC-SHA-256 for extraction and counter-mode expansion, known-answer test.
    #[cfg(all(feature = "sp80056c", feature = "sha2"))]
    KdfTwoStep, kdf_two_step, "SP 800-56C two-step KDF", vectors::KDF_TWO_STEP;
    /// The ANSI X9.63 key derivation (SEC 1 section 3.6.1, RFC 8418 section 2.1) over SHA-256, known-answer test.
    #[cfg(all(feature = "x963kdf", feature = "sha2"))]
    KdfX963, kdf_x963, "ANSI X9.63 KDF", vectors::KDF_X963;
    /// The ASN.1 key derivation of ANSI X9.42 (RFC 2631 section 2.1.2) over SHA-256, known-answer test.
    #[cfg(all(feature = "x942kdf", feature = "sha2"))]
    KdfX942, kdf_x942, "ANSI X9.42 ASN.1 KDF", vectors::KDF_X942;
    /// The TLS 1.2 key derivation (the PRF with `P_SHA256`), known-answer test.
    #[cfg(all(feature = "tlsprf", feature = "sha2"))]
    TlsPrf12, tls12_prf, "TLS 1.2 PRF", vectors::TLS12_PRF;
    /// `IKEv2` `prf+` over HMAC-SHA-256, known-answer test.
    #[cfg(all(feature = "ikeprf", feature = "sha2"))]
    IkePrfPlus, ike_prf_plus, "IKEv2 prf+", vectors::IKE_PRF_PLUS;
    /// DSA (2048/256, SHA-256) verification of a known signature.
    #[cfg(feature = "dsa")]
    DsaVerify, dsa_verify, "DSA signature verification", vectors::DSA_VERIFY;
    /// AES-128 forward cipher known-answer test.
    #[cfg(feature = "aes")]
    AesEncrypt, aes_encrypt, "AES-128 encrypt", vectors::AES128;
    /// AES-128 inverse cipher known-answer test.
    #[cfg(feature = "aes")]
    AesDecrypt, aes_decrypt, "AES-128 decrypt", vectors::AES128;
    /// AES-128-GCM authenticated encryption known-answer test.
    #[cfg(feature = "gcm")]
    GcmEncrypt, gcm_encrypt, "AES-128-GCM encrypt", vectors::AES128_GCM;
    /// AES-128-GCM authenticated decryption known-answer test.
    #[cfg(feature = "gcm")]
    GcmDecrypt, gcm_decrypt, "AES-128-GCM decrypt", vectors::AES128_GCM;
    /// AES-128-CMAC known-answer test (SP 800-38B, RFC 4493).
    #[cfg(feature = "cmac")]
    CmacAes, cmac_aes, "AES-128-CMAC", vectors::AES128_CMAC;
    /// AES-128-CCM generation-encryption known-answer test (SP 800-38C).
    #[cfg(feature = "ccm")]
    CcmEncrypt, ccm_encrypt, "AES-128-CCM encrypt", vectors::AES128_CCM;
    /// AES-128-CCM decryption-verification known-answer test (SP 800-38C).
    #[cfg(feature = "ccm")]
    CcmDecrypt, ccm_decrypt, "AES-128-CCM decrypt", vectors::AES128_CCM;
    /// AES key wrap and key wrap with padding, known-answer test of the wrapping direction (SP 800-38F).
    #[cfg(feature = "kw")]
    KwWrap, kw_wrap, "AES key wrap", vectors::AES_KEY_WRAP;
    /// AES key wrap and key wrap with padding, known-answer test of the unwrapping direction (SP 800-38F).
    #[cfg(feature = "kw")]
    KwUnwrap, kw_unwrap, "AES key unwrap", vectors::AES_KEY_WRAP;
    /// RSASSA-PKCS1-v1_5 signature known-answer test (2048-bit, SHA-256 digest).
    #[cfg(feature = "rsa")]
    RsaSign, rsa_sign, "RSA signature generation", vectors::RSA2048;
    /// RSASSA-PKCS1-v1_5 verification of a known signature (2048-bit, SHA-256 digest).
    #[cfg(feature = "rsa")]
    RsaVerify, rsa_verify, "RSA signature verification", RSA_VERIFY;
    /// ECDSA P-256 signing with a given nonce, known-answer test.
    #[cfg(feature = "ecc")]
    EcdsaSign, ecdsa_sign, "ECDSA P-256 signature generation", ECDSA_SIGN;
    /// Deterministic ECDSA (RFC 6979) P-256 signing with this crate's HMAC-SHA-256, known-answer test.
    #[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
    EcdsaSignDeterministic, ecdsa_sign_deterministic, "deterministic ECDSA P-256", ECDSA_DETERMINISTIC;
    /// ECDSA P-256 verification of a known signature.
    #[cfg(feature = "ecc")]
    EcdsaVerify, ecdsa_verify, "ECDSA P-256 signature verification", ECDSA_VERIFY;
    /// Ed25519 key derivation from a seed and signing, known-answer test.
    #[cfg(feature = "ed25519")]
    Ed25519Sign, ed25519_sign, "Ed25519 signature generation", vectors::ED25519;
    /// Ed25519 verification of a known signature.
    #[cfg(feature = "ed25519")]
    Ed25519Verify, ed25519_verify, "Ed25519 signature verification", ED25519_VERIFY;
    /// Ed448 key derivation from a seed and signing under the empty context, known-answer test.
    #[cfg(feature = "ed448")]
    Ed448Sign, ed448_sign, "Ed448 signature generation", vectors::ED448;
    /// Ed448 verification of a known signature.
    #[cfg(feature = "ed448")]
    Ed448Verify, ed448_verify, "Ed448 signature verification", ED448_VERIFY;
    /// ECDH P-256 shared secret known-answer test.
    #[cfg(feature = "ecc")]
    Ecdh, ecdh, "ECDH P-256", vectors::ECDH_P256;
    /// The smaller prime curves, on which the other curves of this crate rest no test: P-224 ECDSA verification,
    /// deterministic signing (with HMAC-SHA-256 when the build has it) and ECDH, and P-192 ECDSA verification (with
    /// the `ecc-p192` feature).
    #[cfg(feature = "ecc")]
    EcSmall, ec_small, "ECDSA and ECDH P-224, ECDSA P-192", vectors::EC_SMALL;
    /// Finite-field DH ffdhe2048 shared secret known-answer test.
    #[cfg(feature = "ffdh")]
    Ffdh, ffdh, "DH ffdhe2048", vectors::FFDHE2048;
    /// ML-KEM-512 key generation from a seed, comparing the decapsulation key.
    #[cfg(feature = "mlkem")]
    MlKemKeyGen, mlkem_keygen, "ML-KEM-512 key generation", vectors::MLKEM512_KEYGEN;
    /// ML-KEM-512 encapsulation of a given message, comparing ciphertext and shared secret.
    #[cfg(feature = "mlkem")]
    MlKemEncaps, mlkem_encaps, "ML-KEM-512 encapsulation", vectors::MLKEM512_ENCAPS;
    /// ML-KEM-512 decapsulation of a valid and of a modified ciphertext (implicit rejection).
    #[cfg(feature = "mlkem")]
    MlKemDecaps, mlkem_decaps, "ML-KEM-512 decapsulation", vectors::MLKEM512_DECAPS;
    /// ML-DSA-44 key generation from a seed, comparing the private key.
    #[cfg(feature = "mldsa")]
    MlDsaKeyGen, mldsa_keygen, "ML-DSA-44 key generation", vectors::MLDSA44_KEYGEN;
    /// ML-DSA-44 deterministic signing, over an input whose rejection loop takes every rejection check.
    #[cfg(feature = "mldsa")]
    MlDsaSign, mldsa_sign, "ML-DSA-44 signature generation", vectors::MLDSA44_SIGN;
    /// ML-DSA-44 verification of a known signature.
    #[cfg(feature = "mldsa")]
    MlDsaVerify, mldsa_verify, "ML-DSA-44 signature verification", vectors::MLDSA44_VERIFY;
    /// HSS/LMS key generation from given seeds (two levels, SHA-256/192, height 5).
    #[cfg(feature = "lms")]
    LmsKeyGen, lms_keygen, "HSS/LMS key generation", vectors::HSS_KEYGEN;
    /// HSS/LMS signing through two levels with a given randomizer.
    #[cfg(feature = "lms")]
    LmsSign, lms_sign, "HSS/LMS signature generation", vectors::HSS_SIGN;
    /// HSS/LMS verification of a known signature.
    #[cfg(feature = "lms")]
    LmsVerify, lms_verify, "HSS/LMS signature verification", vectors::HSS_VERIFY;
    /// XMSS^MT key generation from given seeds (XMSSMT-SHA2_20/4_256).
    #[cfg(feature = "xmss")]
    XmssKeyGen, xmss_keygen, "XMSS^MT key generation", vectors::XMSSMT_KEYGEN;
    /// XMSS^MT signing at the first index (XMSSMT-SHA2_20/4_256).
    #[cfg(feature = "xmss")]
    XmssSign, xmss_sign, "XMSS^MT signature generation", vectors::XMSSMT_SIGN;
    /// XMSS^MT verification of a known signature.
    #[cfg(feature = "xmss")]
    XmssVerify, xmss_verify, "XMSS^MT signature verification", vectors::XMSSMT_VERIFY;
    /// SLH-DSA-SHA2-128f key generation from three seeds and deterministic signing, comparing the signature's digest.
    #[cfg(feature = "slhdsa")]
    SlhDsaSign, slhdsa_sha2_sign, "SLH-DSA-SHA2-128f signature generation", vectors::SLHDSA_SHA2_128F_SIGN;
    /// SLH-DSA-SHA2-128s verification of the signature of the example certificate of RFC 9909, Appendix C.3.
    #[cfg(feature = "slhdsa")]
    SlhDsaVerify, slhdsa_sha2_verify, "SLH-DSA-SHA2-128s signature verification", vectors::SLHDSA_SHA2_128S_VERIFY;
    /// SLH-DSA-SHAKE-128f key generation from three seeds and deterministic signing, comparing the signature's digest.
    #[cfg(feature = "slhdsa")]
    SlhDsaShakeSign, slhdsa_shake_sign, "SLH-DSA-SHAKE-128f signature generation", vectors::SLHDSA_SHAKE_128F_SIGN;
    /// SLH-DSA-SHAKE-128s verification of a signature made by the independent oracle of `tests/data/slhdsa_oracle.py`.
    #[cfg(feature = "slhdsa")]
    SlhDsaShakeVerify, slhdsa_shake_verify, "SLH-DSA-SHAKE-128s signature verification", vectors::SLHDSA_SHAKE_128S_VERIFY;
}

/// A self-test failed: the module is in the error state. It names the test and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfTestError {
    test: Test,
}

impl SelfTestError {
    /// The test that failed.
    #[must_use]
    pub const fn test(self) -> Test {
        self.test
    }
}

impl fmt::Display for SelfTestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cryptographic self-test failed: {}", self.test.name())
    }
}

impl core::error::Error for SelfTestError {}

/// The error indicator. 0 is "no test has failed"; otherwise one more than the position in [`TESTS`] of the failed test.
/// Only loads and stores, so that targets without compare-and-swap have it; nothing stores 0 after creation.
struct ErrorState(AtomicU32);

impl ErrorState {
    const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    fn status(&self) -> Result<(), SelfTestError> {
        let code = self.0.load(Ordering::SeqCst);
        match TESTS.iter().zip(1u32..).find(|&(_, at)| at == code) {
            Some((&test, _)) => Err(SelfTestError { test }),
            None => Ok(()),
        }
    }

    /// Latches `test` as the failure.
    fn latch(&self, test: Test) {
        if let Some((_, code)) = TESTS.iter().zip(1u32..).find(|&(&t, _)| t == test) {
            self.0.store(code, Ordering::SeqCst);
        }
    }

    /// Runs `passes` unless a test has failed already, and latches `test` if it returns false **or does not return**:
    /// a panic that unwinds out of the code under test drops the guard below, which latches the failure (a build with
    /// `panic = "abort"` ends the process, which is no state to be in). ISO/IEC 19790 AS10.07 as quoted in IG 10.3.A
    /// asks for the error state on a failed self-test; the IG says nothing of a test that panics, and treating the
    /// panic as a failure is this crate's decision.
    fn run(&self, test: Test, passes: impl FnOnce() -> bool) -> Result<(), SelfTestError> {
        /// Latches the test when dropped before `finished`.
        struct Unfinished<'a> {
            state: &'a ErrorState,
            test: Test,
            finished: bool,
        }

        impl Drop for Unfinished<'_> {
            fn drop(&mut self) {
                if !self.finished {
                    self.state.latch(self.test);
                }
            }
        }

        self.status()?;
        let mut guard = Unfinished {
            state: self,
            test,
            finished: false,
        };
        let ok = passes();
        guard.finished = true;
        drop(guard);
        if !ok {
            self.latch(test);
        }
        // another thread may have latched a failure while this test ran
        self.status()
    }
}

static STATE: ErrorState = ErrorState::new();

/// Whether the module is in the error state. `Ok` says only that no test has failed, not that any has run.
///
/// # Errors
///
/// [`SelfTestError`] naming the failed test, from the first failure until the program ends.
pub fn status() -> Result<(), SelfTestError> {
    STATE.status()
}

/// Latches `test` as failed, for a failed pair-wise consistency test.
#[cfg(feature = "fips-mode")]
pub(crate) fn fail(test: Test) {
    // the verdict is the latch itself
    let _ = STATE.run(test, || false);
}

/// Runs one test.
///
/// # Errors
///
/// [`SelfTestError`] if the test fails, or if the module was already in the error state (the test then does not run).
pub fn run(test: Test) -> Result<(), SelfTestError> {
    STATE.run(test, || test.passes())
}

/// Runs every test of this build, in the order of [`TESTS`], and stops at the first failure.
///
/// # Errors
///
/// [`SelfTestError`] naming the failed test, or the earlier one if the module was already in the error state.
// with no algorithm in the build there is no test and the error type has no value
#[cfg_attr(not(feature = "full"), allow(clippy::must_use_candidate))]
pub fn run_all() -> Result<(), SelfTestError> {
    status()?;
    TESTS.iter().try_for_each(|&test| run(test))
}

#[cfg(all(test, feature = "fips-mode", feature = "full"))]
mod fips_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Flips one bit of every input and expected output of the vector of a test in turn, and requires the test to fail
    /// and to latch each time.
    macro_rules! corrupt {
        ($test:ident, $vector:expr, $check:path) => {{
            let good = $vector;
            assert!($check(&good), "{} fails on its own vector", $test.name());
            let mut all = good;
            for at in 0..all.fields().len() {
                let mut original = good;
                let (name, bytes) = original.fields().swap_remove(at);
                let mut copy = bytes.to_vec();
                // the implicit-rejection key depends on z, the last 32 octets of dk, and not on the rest of it
                let octet = if name == "dk_reject" { copy.len() - 1 } else { 0 };
                if copy.is_empty() {
                    // an empty field (a context) is corrupted by giving it a value
                    copy.push(1);
                } else {
                    copy[octet] ^= 1;
                }
                let mut bad = good;
                *bad.fields().swap_remove(at).1 = &copy;
                let state = ErrorState::new();
                let failed = Err(SelfTestError { test: $test });
                assert_eq!(
                    state.run($test, || $check(&bad)),
                    failed,
                    "{}: a corrupted {name} is not detected",
                    $test.name()
                );
                assert_eq!(state.status(), failed);
                assert_eq!(state.run($test, || $check(&good)), failed);
            }
        }};
    }

    /// Exhaustive over [`Test`], so that a new test cannot be added without its vector being corrupted here.
    #[allow(clippy::too_many_lines)]
    fn corrupt_every_field(test: Test) {
        match test {
            #[cfg(feature = "sha1")]
            Test::Sha1 => corrupt!(test, vectors::SHA1, check::sha1),
            #[cfg(feature = "sha2")]
            Test::Sha256 => corrupt!(test, vectors::SHA256, check::sha256),
            #[cfg(feature = "sha2")]
            Test::Sha512 => corrupt!(test, vectors::SHA512, check::sha512),
            #[cfg(feature = "sha3")]
            Test::Shake256 => corrupt!(test, vectors::SHAKE256, check::shake256),
            #[cfg(all(feature = "hmac", any(feature = "sha1", feature = "sha2")))]
            Test::Hmac => corrupt!(test, HMAC, check::hmac),
            #[cfg(all(feature = "hkdf", any(feature = "sha1", feature = "sha2")))]
            Test::Hkdf => corrupt!(test, HKDF, check::hkdf),
            #[cfg(all(feature = "pbkdf2", feature = "sha2"))]
            Test::Pbkdf2 => corrupt!(test, vectors::PBKDF2_SHA256, check::pbkdf2),
            #[cfg(all(feature = "kbkdf", feature = "sha2"))]
            Test::Kbkdf => corrupt!(test, vectors::KBKDF_COUNTER, check::kbkdf),
            #[cfg(all(feature = "sp80056c", feature = "sha2"))]
            Test::KdfOneStep => corrupt!(test, vectors::KDF_ONE_STEP, check::kdf_one_step),
            #[cfg(all(feature = "sp80056c", feature = "sha2"))]
            Test::KdfTwoStep => corrupt!(test, vectors::KDF_TWO_STEP, check::kdf_two_step),
            #[cfg(all(feature = "x963kdf", feature = "sha2"))]
            Test::KdfX963 => corrupt!(test, vectors::KDF_X963, check::kdf_x963),
            #[cfg(all(feature = "x942kdf", feature = "sha2"))]
            Test::KdfX942 => corrupt!(test, vectors::KDF_X942, check::kdf_x942),
            #[cfg(all(feature = "tlsprf", feature = "sha2"))]
            Test::TlsPrf12 => corrupt!(test, vectors::TLS12_PRF, check::tls12_prf),
            #[cfg(all(feature = "ikeprf", feature = "sha2"))]
            Test::IkePrfPlus => corrupt!(test, vectors::IKE_PRF_PLUS, check::ike_prf_plus),
            #[cfg(feature = "dsa")]
            Test::DsaVerify => corrupt!(test, vectors::DSA_VERIFY, check::dsa_verify),
            #[cfg(feature = "aes")]
            Test::AesEncrypt => corrupt!(test, vectors::AES128, check::aes_encrypt),
            #[cfg(feature = "aes")]
            Test::AesDecrypt => corrupt!(test, vectors::AES128, check::aes_decrypt),
            #[cfg(feature = "gcm")]
            Test::GcmEncrypt => corrupt!(test, vectors::AES128_GCM, check::gcm_encrypt),
            #[cfg(feature = "gcm")]
            Test::GcmDecrypt => corrupt!(test, vectors::AES128_GCM, check::gcm_decrypt),
            #[cfg(feature = "cmac")]
            Test::CmacAes => corrupt!(test, vectors::AES128_CMAC, check::cmac_aes),
            #[cfg(feature = "ccm")]
            Test::CcmEncrypt => corrupt!(test, vectors::AES128_CCM, check::ccm_encrypt),
            #[cfg(feature = "ccm")]
            Test::CcmDecrypt => corrupt!(test, vectors::AES128_CCM, check::ccm_decrypt),
            #[cfg(feature = "kw")]
            Test::KwWrap => corrupt!(test, vectors::AES_KEY_WRAP, check::kw_wrap),
            #[cfg(feature = "kw")]
            Test::KwUnwrap => corrupt!(test, vectors::AES_KEY_WRAP, check::kw_unwrap),
            #[cfg(feature = "rsa")]
            Test::RsaSign => corrupt!(test, vectors::RSA2048, check::rsa_sign),
            #[cfg(feature = "rsa")]
            Test::RsaVerify => corrupt!(test, RSA_VERIFY, check::rsa_verify),
            #[cfg(feature = "ecc")]
            Test::EcdsaSign => corrupt!(test, ECDSA_SIGN, check::ecdsa_sign),
            #[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
            Test::EcdsaSignDeterministic => {
                corrupt!(test, ECDSA_DETERMINISTIC, check::ecdsa_sign_deterministic);
            }
            #[cfg(feature = "ecc")]
            Test::EcdsaVerify => corrupt!(test, ECDSA_VERIFY, check::ecdsa_verify),
            #[cfg(feature = "ed25519")]
            Test::Ed25519Sign => corrupt!(test, vectors::ED25519, check::ed25519_sign),
            #[cfg(feature = "ed25519")]
            Test::Ed25519Verify => corrupt!(test, ED25519_VERIFY, check::ed25519_verify),
            #[cfg(feature = "ed448")]
            Test::Ed448Sign => corrupt!(test, vectors::ED448, check::ed448_sign),
            #[cfg(feature = "ed448")]
            Test::Ed448Verify => corrupt!(test, ED448_VERIFY, check::ed448_verify),
            #[cfg(feature = "ecc")]
            Test::Ecdh => corrupt!(test, vectors::ECDH_P256, check::ecdh),
            #[cfg(feature = "ecc")]
            Test::EcSmall => corrupt!(test, vectors::EC_SMALL, check::ec_small),
            #[cfg(feature = "ffdh")]
            Test::Ffdh => corrupt!(test, vectors::FFDHE2048, check::ffdh),
            #[cfg(feature = "mlkem")]
            Test::MlKemKeyGen => corrupt!(test, vectors::MLKEM512_KEYGEN, check::mlkem_keygen),
            #[cfg(feature = "mlkem")]
            Test::MlKemEncaps => corrupt!(test, vectors::MLKEM512_ENCAPS, check::mlkem_encaps),
            #[cfg(feature = "mlkem")]
            Test::MlKemDecaps => corrupt!(test, vectors::MLKEM512_DECAPS, check::mlkem_decaps),
            #[cfg(feature = "mldsa")]
            Test::MlDsaKeyGen => corrupt!(test, vectors::MLDSA44_KEYGEN, check::mldsa_keygen),
            #[cfg(feature = "mldsa")]
            Test::MlDsaSign => corrupt!(test, vectors::MLDSA44_SIGN, check::mldsa_sign),
            #[cfg(feature = "mldsa")]
            Test::MlDsaVerify => corrupt!(test, vectors::MLDSA44_VERIFY, check::mldsa_verify),
            #[cfg(feature = "lms")]
            Test::LmsKeyGen => corrupt!(test, vectors::HSS_KEYGEN, check::lms_keygen),
            #[cfg(feature = "lms")]
            Test::LmsSign => corrupt!(test, vectors::HSS_SIGN, check::lms_sign),
            #[cfg(feature = "lms")]
            Test::LmsVerify => corrupt!(test, vectors::HSS_VERIFY, check::lms_verify),
            #[cfg(feature = "xmss")]
            Test::XmssKeyGen => corrupt!(test, vectors::XMSSMT_KEYGEN, check::xmss_keygen),
            #[cfg(feature = "xmss")]
            Test::XmssSign => corrupt!(test, vectors::XMSSMT_SIGN, check::xmss_sign),
            #[cfg(feature = "xmss")]
            Test::XmssVerify => corrupt!(test, vectors::XMSSMT_VERIFY, check::xmss_verify),
            #[cfg(feature = "slhdsa")]
            Test::SlhDsaSign => {
                corrupt!(
                    test,
                    vectors::SLHDSA_SHA2_128F_SIGN,
                    check::slhdsa_sha2_sign
                );
            }
            #[cfg(feature = "slhdsa")]
            Test::SlhDsaVerify => corrupt!(
                test,
                vectors::SLHDSA_SHA2_128S_VERIFY,
                check::slhdsa_sha2_verify
            ),
            #[cfg(feature = "slhdsa")]
            Test::SlhDsaShakeSign => {
                corrupt!(
                    test,
                    vectors::SLHDSA_SHAKE_128F_SIGN,
                    check::slhdsa_shake_sign
                );
            }
            #[cfg(feature = "slhdsa")]
            Test::SlhDsaShakeVerify => corrupt!(
                test,
                vectors::SLHDSA_SHAKE_128S_VERIFY,
                check::slhdsa_shake_verify
            ),
        }
    }

    /// The tests that are quick enough to run in Miri.
    fn symmetric(test: Test) -> bool {
        let name = test.name();
        ["SHA", "HMAC", "HKDF", "AES"]
            .iter()
            .any(|family| name.starts_with(family))
    }

    #[test]
    fn a_corrupted_symmetric_vector_is_detected_and_latched() {
        for &test in TESTS.iter().filter(|&&t| symmetric(t)) {
            corrupt_every_field(test);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "public-key arithmetic, many times over")]
    fn a_corrupted_public_key_vector_is_detected_and_latched() {
        for &test in TESTS.iter().filter(|&&t| !symmetric(t)) {
            corrupt_every_field(test);
        }
    }

    /// A test that panics instead of answering latches like one that answers wrongly.
    #[test]
    fn a_panicking_test_latches_the_error_state() {
        extern crate std;
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let Some(&test) = TESTS.first() else {
            return;
        };
        let state = ErrorState::new();
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _ = state.run(test, || panic!("a bug in the code under test"));
        }));
        assert!(panicked.is_err(), "the panic is not swallowed");
        assert_eq!(state.status(), Err(SelfTestError { test }));
        assert_eq!(
            state.run(test, || unreachable!("no test runs in the error state")),
            Err(SelfTestError { test })
        );
        // a test that returns does not latch
        let fresh = ErrorState::new();
        assert_eq!(fresh.run(test, || true), Ok(()));
        assert_eq!(fresh.status(), Ok(()));
    }

    #[test]
    fn the_error_state_latches_the_most_recent_failure_and_runs_nothing_more() {
        let state = ErrorState::new();
        assert_eq!(state.status(), Ok(()));
        let (Some(&first), Some(&last)) = (TESTS.first(), TESTS.last()) else {
            return;
        };
        assert_eq!(state.run(first, || true), Ok(()));
        let failed = Err(SelfTestError { test: last });
        assert_eq!(state.run(last, || false), failed);
        assert_eq!(state.status(), failed);
        assert_eq!(
            state.run(first, || unreachable!("no test runs in the error state")),
            failed
        );
    }
}

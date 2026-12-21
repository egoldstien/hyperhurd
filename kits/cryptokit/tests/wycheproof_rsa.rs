//! Project Wycheproof RSA: RSASSA-PKCS1-v1_5 signing and verification, RSASSA-PSS verification (MGF1 and the SHAKE
//! form of RFC 8692), RSAES-PKCS1-v1_5 decryption and RSAES-OAEP decryption (two-prime and three-prime keys). Every
//! hash of the files is a `rsa::HashAlg` now; the three-prime keys are used through `(n, e, d)`. Decisions:
//! `docs/notes/public_key.md`.
#![cfg(all(
    feature = "rsa",
    feature = "sha1",
    feature = "sha2",
    feature = "sha3",
    feature = "md2",
    feature = "md5"
))]

#[path = "common/rsa_hashes.rs"]
mod hashes;
#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey, RsaVerifyPolicy};
use hashes::{AllHasher as Hasher, digest};
use wp::{Case, Verdict, check, judge, unhex};

fn alg(name: &str) -> HashAlg {
    match name {
        "SHA-1" => HashAlg::Sha1,
        "SHA-224" => HashAlg::Sha224,
        "SHA-256" => HashAlg::Sha256,
        "SHA-384" => HashAlg::Sha384,
        "SHA-512" => HashAlg::Sha512,
        "SHA-512/224" => HashAlg::Sha512_224,
        "SHA-512/256" => HashAlg::Sha512_256,
        "SHA3-224" => HashAlg::Sha3_224,
        "SHA3-256" => HashAlg::Sha3_256,
        "SHA3-384" => HashAlg::Sha3_384,
        "SHA3-512" => HashAlg::Sha3_512,
        "SHAKE128" => HashAlg::Shake128,
        "SHAKE256" => HashAlg::Shake256,
        other => panic!("unexpected hash {other}"),
    }
}

fn number(c: &Case<'_>, key: &str, name: &str) -> Vec<u8> {
    unhex(c.group.field(key).field(name).str())
}

fn public_key(c: &Case<'_>) -> Result<RsaPublicKey, String> {
    RsaPublicKey::from_be_bytes(
        &number(c, "publicKey", "modulus"),
        &number(c, "publicKey", "publicExponent"),
    )
    .map_err(|e| format!("key refused: {e:?}"))
}

fn private_key(c: &Case<'_>) -> Result<RsaPrivateKey, String> {
    RsaPrivateKey::from_be_bytes(
        &number(c, "privateKey", "modulus"),
        &number(c, "privateKey", "publicExponent"),
        &number(c, "privateKey", "privateExponent"),
    )
    .map_err(|e| format!("key refused: {e:?}"))
}

/// The same key through its Chinese-remainder components, for the two-prime keys of the files (a three-prime key has
/// `otherPrimeInfos`, which a two-prime key type cannot hold).
fn crt_key(c: &Case<'_>) -> Result<Option<RsaPrivateKey>, String> {
    let k = c.group.field("privateKey");
    if k.get("prime1").is_none()
        || k.get("otherPrimeInfos")
            .is_some_and(|o| !o.arr().is_empty())
    {
        return Ok(None);
    }
    let f = |name: &str| number(c, "privateKey", name);
    RsaPrivateKey::from_components_be_bytes(
        &f("modulus"),
        &f("publicExponent"),
        &f("privateExponent"),
        &f("prime1"),
        &f("prime2"),
        &f("exponent1"),
        &f("exponent2"),
        &f("coefficient"),
    )
    .map(Some)
    .map_err(|e| format!("crt key refused: {e:?}"))
}

/// Under the default policy the `MissingNull` case (the only `acceptable` one) is refused; under the opt-in it
/// verifies. Both run over every case.
fn pkcs1_verify(file: &str) {
    for (policy, acceptable) in [
        (RsaVerifyPolicy::Strict, false),
        (RsaVerifyPolicy::AcceptMissingNullParameters, true),
    ] {
        wp::run(file, |c| {
            let key = public_key(c)?;
            let alg = alg(c.group_str("sha"));
            let d = digest(alg, &c.hex("msg"));
            let sig = c.hex("sig");
            let ok = key
                .verify_pkcs1_v15_with_policy(alg, &d, &sig, policy)
                .is_ok();
            if policy == RsaVerifyPolicy::Strict {
                check(
                    ok == key.verify_pkcs1_v15(alg, &d, &sig).is_ok(),
                    "verify_pkcs1_v15 differs from the Strict policy",
                )?;
            }
            if c.verdict == Verdict::Acceptable {
                check(c.has_flag("MissingNull"), "acceptable without MissingNull")?;
            }
            judge(c, ok, Some(acceptable)).map_err(|e| format!("{policy:?}: {e}"))
        });
    }
}

/// Signs what the file signed, with the `(n, e, d)` key and with the same key through its components.
fn pkcs1_sign(file: &str) {
    wp::run(file, |c| {
        let key = private_key(c)?;
        let crt = crt_key(c)?;
        let (msg, want) = (c.hex("msg"), c.hex("sig"));
        let alg = alg(c.group_str("sha"));
        let d = digest(alg, &msg);
        let got = key
            .sign_pkcs1_v15(alg, &d)
            .map_err(|e| format!("sign: {e:?}"))?;
        // `acceptable` (small modulus, SHA-1, small exponent): the crate signs them, so the value must match.
        judge(c, got == want, Some(true))?;
        if let Some(crt) = crt {
            check(
                crt.sign_pkcs1_v15(alg, &d).map_err(|e| format!("{e:?}"))? == got,
                "the component form signs differently",
            )?;
        }
        check(
            key.public_key().verify_pkcs1_v15(alg, &d, &want).is_ok(),
            "the file's signature does not verify",
        )
    });
}

fn pss(file: &str) {
    wp::run(file, |c| {
        let key = public_key(c)?;
        let salt_len = usize::try_from(c.group.field("sLen").int()).map_err(|e| e.to_string())?;
        let (msg, sig) = (c.hex("msg"), c.hex("sig"));
        let h = alg(c.group_str("sha"));
        // MGF1 over `mgfSha`, or for a SHAKE the XOF itself under the hash's own name (RFC 8692 section 4.1.1)
        let mgf = if h.is_shake() {
            check(
                c.group_str("mgf") == c.group_str("sha"),
                "SHAKE with another MGF",
            )?;
            h
        } else {
            check(c.group_str("mgf") == "MGF1", "not MGF1")?;
            alg(c.group_str("mgfSha"))
        };
        let ok = key
            .verify_pss(&Hasher, h, mgf, salt_len, &digest(h, &msg), &sig)
            .is_ok();
        judge(c, ok, None)
    });
}

fn decrypt(file: &str) {
    wp::run(file, |c| {
        let key = private_key(c)?;
        let (msg, ct) = (c.hex("msg"), c.hex("ct"));
        let got = key.decrypt_pkcs1_v15(&ct);
        judge(c, got.is_ok(), None)?;
        if let Some(crt) = crt_key(c)? {
            check(
                crt.decrypt_pkcs1_v15(&ct) == got,
                "the component form decrypts differently",
            )?;
        }
        if let Ok(m) = got {
            check(m == msg, "wrong plaintext")?;
            let fallback = vec![0xa5; msg.len()];
            check(
                key.decrypt_pkcs1_v15_fixed(&ct, &fallback) == msg,
                "fixed form, valid",
            )
        } else {
            let fallback = [0x5a; 16];
            check(
                key.decrypt_pkcs1_v15_fixed(&ct, &fallback) == fallback,
                "fixed form, invalid: not the fallback",
            )
        }
    });
}

/// RSAES-OAEP decryption: valid ciphertexts give the file's message, invalid ones the one error, through the `(n, e, d)`
/// key and the components alike; and what decrypts re-encrypts to the same message under a fresh seed.
fn oaep(file: &str) {
    wp::run(file, |c| {
        let key = private_key(c)?;
        let (h, mgf) = (alg(c.group_str("sha")), alg(c.group_str("mgfSha")));
        let (msg, ct, label) = (c.hex("msg"), c.hex("ct"), c.hex("label"));
        let got = key.decrypt_oaep(&Hasher, h, mgf, &label, &ct);
        // `acceptable`: a ciphertext that is a small integer (many leading zero octets) is still a ciphertext of `k`
        // octets below `n`, which RFC 8017 section 7.1.2 takes
        judge(c, got.is_ok(), Some(true))?;
        if let Some(crt) = crt_key(c)? {
            check(
                crt.decrypt_oaep(&Hasher, h, mgf, &label, &ct) == got,
                "the component form decrypts differently",
            )?;
        }
        match got {
            Ok(m) => {
                check(m == msg, "wrong plaintext")?;
                let seed = vec![0x5c; h.digest_len()];
                let again = key
                    .public_key()
                    .encrypt_oaep(&Hasher, h, mgf, &label, &m, &seed)
                    .map_err(|e| format!("encrypt: {e:?}"))?;
                check(
                    key.decrypt_oaep(&Hasher, h, mgf, &label, &again) == Ok(msg),
                    "re-encryption does not decrypt",
                )
            }
            Err(e) => check(
                e == cryptokit::error::Error::Invalid("rsa decryption error"),
                "not the one decryption error",
            ),
        }
    });
}

/// One run function per kind, chosen by the file name.
fn run(file: &str) {
    if file.ends_with("_sig_gen_test") {
        pkcs1_sign(file);
    } else if file.starts_with("rsa_signature_") {
        pkcs1_verify(file);
    } else if file.starts_with("rsa_pss_") {
        pss(file);
    } else if file.contains("oaep") {
        oaep(file);
    } else {
        decrypt(file);
    }
}

wp::files!(
    run,
    prefixes ["rsa_"],
    sig_gen_1024 => "rsa_pkcs1_1024_sig_gen_test",
    sig_gen_1536 => "rsa_pkcs1_1536_sig_gen_test",
    sig_gen_2048 => "rsa_pkcs1_2048_sig_gen_test",
    sig_gen_3072 => "rsa_pkcs1_3072_sig_gen_test",
    sig_gen_4096 => "rsa_pkcs1_4096_sig_gen_test",
    decrypt_2048 => "rsa_pkcs1_2048_test",
    decrypt_3072 => "rsa_pkcs1_3072_test",
    decrypt_4096 => "rsa_pkcs1_4096_test",
    pss_2048_sha1_params => "rsa_pss_2048_sha1_mgf1_20_params_test",
    pss_2048_sha1 => "rsa_pss_2048_sha1_mgf1_20_test",
    pss_2048_sha256_salt0_params => "rsa_pss_2048_sha256_mgf1_0_params_test",
    pss_2048_sha256_salt0 => "rsa_pss_2048_sha256_mgf1_0_test",
    pss_2048_sha256_params => "rsa_pss_2048_sha256_mgf1_32_params_test",
    pss_2048_sha256 => "rsa_pss_2048_sha256_mgf1_32_test",
    pss_2048_sha256_mgf1sha1 => "rsa_pss_2048_sha256_mgf1sha1_20_test",
    pss_2048_sha384 => "rsa_pss_2048_sha384_mgf1_48_test",
    pss_2048_sha512_mgf1sha256_params => "rsa_pss_2048_sha512_mgf1sha256_32_params_test",
    pss_3072_sha256_params => "rsa_pss_3072_sha256_mgf1_32_params_test",
    pss_3072_sha256 => "rsa_pss_3072_sha256_mgf1_32_test",
    pss_4096_sha256 => "rsa_pss_4096_sha256_mgf1_32_test",
    pss_4096_sha384 => "rsa_pss_4096_sha384_mgf1_48_test",
    pss_4096_sha512_salt32_params => "rsa_pss_4096_sha512_mgf1_32_params_test",
    pss_4096_sha512_salt32 => "rsa_pss_4096_sha512_mgf1_32_test",
    pss_4096_sha512_salt64_params => "rsa_pss_4096_sha512_mgf1_64_params_test",
    pss_4096_sha512_salt64 => "rsa_pss_4096_sha512_mgf1_64_test",
    pss_misc_params => "rsa_pss_misc_params_test",
    pss_misc => "rsa_pss_misc_test",
    sign_2048_sha256 => "rsa_signature_2048_sha256_test",
    sign_2048_sha384 => "rsa_signature_2048_sha384_test",
    sign_2048_sha512 => "rsa_signature_2048_sha512_test",
    sign_3072_sha256 => "rsa_signature_3072_sha256_test",
    sign_3072_sha384 => "rsa_signature_3072_sha384_test",
    sign_3072_sha512 => "rsa_signature_3072_sha512_test",
    sign_4096_sha256 => "rsa_signature_4096_sha256_test",
    sign_4096_sha384 => "rsa_signature_4096_sha384_test",
    sign_4096_sha512 => "rsa_signature_4096_sha512_test",
    sign_8192_sha256 => "rsa_signature_8192_sha256_test",
    sign_8192_sha384 => "rsa_signature_8192_sha384_test",
    sign_8192_sha512 => "rsa_signature_8192_sha512_test",
    x_oaep_2048_sha1_mgf1sha1 => "rsa_oaep_2048_sha1_mgf1sha1_test",
    x_oaep_2048_sha224_mgf1sha1 => "rsa_oaep_2048_sha224_mgf1sha1_test",
    x_oaep_2048_sha224_mgf1sha224 => "rsa_oaep_2048_sha224_mgf1sha224_test",
    x_oaep_2048_sha256_mgf1sha1 => "rsa_oaep_2048_sha256_mgf1sha1_test",
    x_oaep_2048_sha256_mgf1sha256 => "rsa_oaep_2048_sha256_mgf1sha256_test",
    x_oaep_2048_sha384_mgf1sha1 => "rsa_oaep_2048_sha384_mgf1sha1_test",
    x_oaep_2048_sha384_mgf1sha384 => "rsa_oaep_2048_sha384_mgf1sha384_test",
    x_oaep_2048_sha512_224_mgf1sha1 => "rsa_oaep_2048_sha512_224_mgf1sha1_test",
    x_oaep_2048_sha512_224_mgf1sha512_224 => "rsa_oaep_2048_sha512_224_mgf1sha512_224_test",
    x_oaep_2048_sha512_mgf1sha1 => "rsa_oaep_2048_sha512_mgf1sha1_test",
    x_oaep_2048_sha512_mgf1sha512 => "rsa_oaep_2048_sha512_mgf1sha512_test",
    x_oaep_3072_sha256_mgf1sha1 => "rsa_oaep_3072_sha256_mgf1sha1_test",
    x_oaep_3072_sha256_mgf1sha256 => "rsa_oaep_3072_sha256_mgf1sha256_test",
    x_oaep_3072_sha512_256_mgf1sha1 => "rsa_oaep_3072_sha512_256_mgf1sha1_test",
    x_oaep_3072_sha512_256_mgf1sha512_256 => "rsa_oaep_3072_sha512_256_mgf1sha512_256_test",
    x_oaep_3072_sha512_mgf1sha1 => "rsa_oaep_3072_sha512_mgf1sha1_test",
    x_oaep_3072_sha512_mgf1sha512 => "rsa_oaep_3072_sha512_mgf1sha512_test",
    x_oaep_4096_sha256_mgf1sha1 => "rsa_oaep_4096_sha256_mgf1sha1_test",
    x_oaep_4096_sha256_mgf1sha256 => "rsa_oaep_4096_sha256_mgf1sha256_test",
    x_oaep_4096_sha512_mgf1sha1 => "rsa_oaep_4096_sha512_mgf1sha1_test",
    x_oaep_4096_sha512_mgf1sha512 => "rsa_oaep_4096_sha512_mgf1sha512_test",
    x_oaep_misc => "rsa_oaep_misc_test",
    x_pss_2048_sha512_224_mgf1_28 => "rsa_pss_2048_sha512_224_mgf1_28_test",
    x_pss_2048_sha512_256_mgf1_32 => "rsa_pss_2048_sha512_256_mgf1_32_test",
    x_pss_2048_shake128 => "rsa_pss_2048_shake128_test",
    x_pss_2048_shake256 => "rsa_pss_2048_shake256_test",
    x_pss_3072_shake128 => "rsa_pss_3072_shake128_test",
    x_pss_3072_shake256 => "rsa_pss_3072_shake256_test",
    x_pss_4096_shake256 => "rsa_pss_4096_shake256_test",
    x_signature_2048_sha224 => "rsa_signature_2048_sha224_test",
    x_signature_2048_sha3_224 => "rsa_signature_2048_sha3_224_test",
    x_signature_2048_sha3_256 => "rsa_signature_2048_sha3_256_test",
    x_signature_2048_sha3_384 => "rsa_signature_2048_sha3_384_test",
    x_signature_2048_sha3_512 => "rsa_signature_2048_sha3_512_test",
    x_signature_2048_sha512_224 => "rsa_signature_2048_sha512_224_test",
    x_signature_2048_sha512_256 => "rsa_signature_2048_sha512_256_test",
    x_signature_3072_sha3_256 => "rsa_signature_3072_sha3_256_test",
    x_signature_3072_sha3_384 => "rsa_signature_3072_sha3_384_test",
    x_signature_3072_sha3_512 => "rsa_signature_3072_sha3_512_test",
    x_signature_3072_sha512_256 => "rsa_signature_3072_sha512_256_test",
    x_signature_4096_sha512_256 => "rsa_signature_4096_sha512_256_test",
    x_tp_oaep_2048_sha1_mgf1sha1 => "rsa_three_primes_oaep_2048_sha1_mgf1sha1_test",
    x_tp_oaep_3072_sha224_mgf1sha224 => "rsa_three_primes_oaep_3072_sha224_mgf1sha224_test",
    x_tp_oaep_4096_sha256_mgf1sha256 => "rsa_three_primes_oaep_4096_sha256_mgf1sha256_test",
);

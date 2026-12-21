//! `crate.api_paths`: what `tlskit` 0.1.0 (the published crate) exposed in the moved modules is still here under the
//! same names, so `tlskit` can re-export it. Generated once from that source (0.1.0 predates `lms` and `xmss`). Items
//! are checked by the compiler, associated functions by name. The TLS 1.2 padding functions and the TLS labels of
//! `hkdf` stayed in `tlskit`. The error type changed (`cryptokit::Error` has no alert): the announced 0.2.0 break.
#![cfg(feature = "full")]

mod aead_items {
    #[allow(unused_imports)]
    use cryptokit::aead::Aead as _;
}

mod aes_items {
    #[allow(unused_imports)]
    use cryptokit::aes::Aes as _;
    #[allow(unused_imports)]
    use cryptokit::aes::BACKEND as _;
    #[allow(unused_imports)]
    use cryptokit::aes::BLOCK_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::aes::Backend as _;
}

mod bignum_items {
    #[allow(unused_imports)]
    use cryptokit::bignum::MAX_BITS as _;
    #[allow(unused_imports)]
    use cryptokit::bignum::Uint as _;
    #[allow(unused_imports)]
    use cryptokit::bignum::WORK_BITS as _;
}

mod cbc_items {
    #[allow(unused_imports)]
    use cryptokit::cbc::BLOCK_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::cbc::decrypt_in_place as _;
    #[allow(unused_imports)]
    use cryptokit::cbc::encrypt_in_place as _;
}

mod chacha_items {
    #[allow(unused_imports)]
    use cryptokit::chacha::ChaCha20Poly1305 as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::KEY_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::MAX_PLAINTEXT_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::NONCE_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::Poly1305 as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::TAG_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::chacha20_block as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::chacha20_xor as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::poly1305 as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::poly1305_key_gen as _;
    #[allow(unused_imports)]
    use cryptokit::chacha::quarter_round_words as _;
}

mod ct_items {
    #[allow(unused_imports)]
    use cryptokit::ct::eq as _;
    #[allow(unused_imports)]
    use cryptokit::ct::is_zero_u8 as _;
    #[allow(unused_imports)]
    use cryptokit::ct::mask_u64 as _;
    #[allow(unused_imports)]
    use cryptokit::ct::select_bytes as _;
    #[allow(unused_imports)]
    use cryptokit::ct::select_u32 as _;
    #[allow(unused_imports)]
    use cryptokit::ct::select_u64 as _;
    #[allow(unused_imports)]
    use cryptokit::ct::zeroize as _;
    #[allow(unused_imports)]
    use cryptokit::ct::zeroize_u32 as _;
    #[allow(unused_imports)]
    use cryptokit::ct::zeroize_u64 as _;
}

mod ecdsa_items {
    #[allow(unused_imports)]
    use cryptokit::ecdsa::Hmac as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::MAX_DER_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::SCALAR_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::SIGNATURE_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::encode_der as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::parse_der as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::sign_deterministic as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::sign_with_nonce as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::verify as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p256::verify_der as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::MAX_DER_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::SCALAR_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::SIGNATURE_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::encode_der as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::parse_der as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::sign_deterministic as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::sign_with_nonce as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::verify as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p384::verify_der as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::MAX_DER_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::SCALAR_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::SIGNATURE_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::encode_der as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::parse_der as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::sign_deterministic as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::sign_with_nonce as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::verify as _;
    #[allow(unused_imports)]
    use cryptokit::ecdsa::p521::verify_der as _;
}

mod ffdhe_items {
    #[allow(unused_imports)]
    use cryptokit::ffdhe::Group as _;
    #[allow(unused_imports)]
    use cryptokit::ffdhe::PublicKey as _;
    #[allow(unused_imports)]
    use cryptokit::ffdhe::SecretKey as _;
    #[allow(unused_imports)]
    use cryptokit::ffdhe::SharedSecret as _;
    #[allow(unused_imports)]
    use cryptokit::ffdhe::agree as _;
}

mod gcm_items {
    #[allow(unused_imports)]
    use cryptokit::gcm::MAX_AAD_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::gcm::MAX_PLAINTEXT_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::gcm::NONCE_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::gcm::TAG_LEN as _;
}

mod hash_items {
    #[allow(unused_imports)]
    use cryptokit::hash::Digest as _;
    #[allow(unused_imports)]
    use cryptokit::hash::Hash as _;
    #[allow(unused_imports)]
    use cryptokit::hash::MAX_BLOCK_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::hash::MAX_OUTPUT_LEN as _;
}

mod hkdf_items {
    #[allow(unused_imports)]
    use cryptokit::hkdf::expand as _;
    #[allow(unused_imports)]
    use cryptokit::hkdf::extract as _;
}

mod hmac_items {
    #[allow(unused_imports)]
    use cryptokit::hmac::Hmac as _;
}

mod md5_items {
    #[allow(unused_imports)]
    use cryptokit::md5::Md5 as _;
    #[allow(unused_imports)]
    use cryptokit::md5::md5 as _;
}

mod rsa_items {
    #[allow(unused_imports)]
    use cryptokit::rsa::HashAlg as _;
    #[allow(unused_imports)]
    use cryptokit::rsa::MAX_EXPONENT_BITS as _;
    #[allow(unused_imports)]
    use cryptokit::rsa::MIN_MODULUS_BITS as _;
    #[allow(unused_imports)]
    use cryptokit::rsa::RsaHasher as _;
    #[allow(unused_imports)]
    use cryptokit::rsa::RsaPrivateKey as _;
    #[allow(unused_imports)]
    use cryptokit::rsa::RsaPublicKey as _;
    #[allow(unused_imports)]
    use cryptokit::rsa::RsaVerifyPolicy as _;
}

mod sha1_items {
    #[allow(unused_imports)]
    use cryptokit::sha1::Sha1 as _;
    #[allow(unused_imports)]
    use cryptokit::sha1::sha1 as _;
}

mod sha2_items {
    #[allow(unused_imports)]
    use cryptokit::sha2::sha224 as _;
    #[allow(unused_imports)]
    use cryptokit::sha2::sha256 as _;
    #[allow(unused_imports)]
    use cryptokit::sha2::sha384 as _;
    #[allow(unused_imports)]
    use cryptokit::sha2::sha512 as _;
}

mod x25519_items {
    #[allow(unused_imports)]
    use cryptokit::x25519::BASEPOINT as _;
    #[allow(unused_imports)]
    use cryptokit::x25519::KEY_LEN as _;
    #[allow(unused_imports)]
    use cryptokit::x25519::SecretKey as _;
    #[allow(unused_imports)]
    use cryptokit::x25519::SharedSecret as _;
    #[allow(unused_imports)]
    use cryptokit::x25519::diffie_hellman as _;
    #[allow(unused_imports)]
    use cryptokit::x25519::x25519 as _;
}

const FUNCTIONS: &[(&str, &str)] = &[
    (
        "aes",
        "new key_len encrypt_blocks decrypt_blocks encrypt_block decrypt_block",
    ),
    (
        "bignum",
        "zero one from_u64 from_be_bytes to_be_bytes to_be_bytes_padded bits is_zero is_one is_odd bit add sub mul shl shr divrem rem mod_mul mod_inverse mod_exp mod_exp_secret",
    ),
    ("chacha", "new update finalize"),
    (
        "ecdsa",
        "sign_with_nonce sign_deterministic verify verify_der parse_der encode_der",
    ),
    (
        "ffdhe",
        "code_point from_code_point prime_len min_exponent_bits exponent_len prime_be from_random_octets group public_key from_bytes as_bytes",
    ),
    ("gcm", "new"),
    ("hash", "as_bytes len is_empty"),
    ("hmac", "new update finalize verify mac"),
    (
        "rsa",
        "digest_len digest_info_prefix digest_info_prefix_without_null from_be_bytes new modulus_bits modulus_len has_conventional_exponent verify_pkcs1_v15 verify_pkcs1_v15_with_policy verify_pkcs1_v15_raw verify_pss encrypt_pkcs1_v15 public_key check_pair sign_pkcs1_v15 sign_pkcs1_v15_raw sign_pss decrypt_pkcs1_v15 decrypt_pkcs1_v15_fixed",
    ),
    ("x25519", "from_random_octets public_key as_bytes"),
];

#[test]
fn paths_of_tlskit_0_1_exist() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0;
    for (module, names) in FUNCTIONS {
        let text =
            std::fs::read_to_string(src.join(format!("{module}.rs"))).expect("a moved module");
        for name in names.split(' ') {
            let found = ["(", "<"].iter().any(|open| {
                text.contains(&format!("pub fn {name}{open}"))
                    || text.contains(&format!("pub const fn {name}{open}"))
            });
            assert!(found, "{module}::{name} of tlskit 0.1.0 is gone");
            checked += 1;
        }
    }
    assert_eq!(checked, 80);
}

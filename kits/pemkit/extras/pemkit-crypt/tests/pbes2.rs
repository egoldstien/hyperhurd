//! PBES2 `EncryptedPrivateKeyInfo` decryption: fixtures OpenSSL wrote (docs/notes/oracles.md), the RFC 7468
//! Figure 13 example, structures built here, and every refusal.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod common;
use common::{Spec, alg_null, core_data, data, der_of, int, null, oct, oid, pw, seq, tlv};
use pemkit::{KeyError, PrivateKey};
use pemkit_crypt::{
    CryptError, Options, Prf, Unsupported, decrypt_pkcs8, decrypt_pkcs8_pem, load_pem, load_pkcs8,
    oids,
};

const SALT: &[u8] = b"0123456789abcdef";
const IV: [u8; 16] = *b"fedcba9876543210";

/// RFC 7468 section 11 Figure 13 (lines 691-709 of the RFC text): PBKDF2 with a 8 octet salt, 2048 iterations
/// and `des-EDE3-CBC`. The password is not given, so the example is only parsed.
const RFC7468_FIGURE_13: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHNMEAGCSqGSIb3DQEFDTAzMBsGCSqGSIb3DQEFDDAOBAghhICA6T/51QICCAAw
FAYIKoZIhvcNAwcECBCxDgvI59i9BIGIY3CAqlMNBgaSI5QiiWVNJ3IpfLnEiEsW
Z0JIoHyRmKK/+cr9QPLnzxImm0TR9s4JrG3CilzTWvb0jIvbG3hu0zyFPraoMkap
8eRzWsIvC5SVel+CSjoS2mVS87cyjlD+txrmrXOVYDE+eTgMLbrLmsWh3QkCTRtF
QC7k0NNzUHTV9yGDwfqMbw==
-----END ENCRYPTED PRIVATE KEY-----
";

fn opts() -> Options {
    Options::default()
}

/// (fixture, where its plaintext key is, password).
fn fixtures() -> Vec<(&'static str, String, &'static str)> {
    let p256 = core_data("p256.pk8.pem");
    let mut v: Vec<(&'static str, String, &'static str)> = [
        "p256.enc-aes192-sha1.pem",
        "p256.enc-aes128-sha224.pem",
        "p256.enc-aes256-sha256.pem",
        "p256.enc-aes256-sha384.pem",
        "p256.enc-aes128-sha512.pem",
    ]
    .iter()
    .map(|f| (*f, p256.clone(), "pemkit"))
    .collect();
    v.push(("p256.enc-utf8pw.pem", p256, "pässwörd"));
    v.push((
        "genpkey-ec-aes256.pem",
        data("genpkey-ec-aes256.plain.pem"),
        "pemkit",
    ));
    v.push((
        "genpkey-ed25519-aes128.pem",
        data("genpkey-ed25519-aes128.plain.pem"),
        "pemkit",
    ));
    v
}

fn read(f: &str) -> String {
    if f == "p256.enc.pem" {
        core_data(f)
    } else {
        data(f)
    }
}

#[test]
fn pbes2_decrypts_an_encrypted_pkcs8_key() {
    // Every PRF (SHA-1 as the absent default, SHA-224, -256, -384, -512) and every AES key size, with OpenSSL's
    // output as the oracle: the decrypted octets are the PrivateKeyInfo that OpenSSL encrypted.
    for (file, plain, password) in fixtures() {
        let got = decrypt_pkcs8_pem(&read(file), &pw(password), &opts())
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(got.expose(), der_of(&plain).as_slice(), "{file}");
        // The octets are what pemkit's PKCS 8 reader parses, and the loader agrees with loading the plain file.
        let key = load_pkcs8(&der_of(&read(file)), &pw(password), &opts()).unwrap();
        let direct = pemkit::key::parse_pem(&plain, pemkit::key::Options::default()).unwrap();
        assert_eq!(format!("{key:?}"), format!("{direct:?}"), "{file}");
    }
    // The fixture the core repository already carried (PBKDF2-HMAC-SHA256 with AES-128-CBC, 2048 iterations).
    let got = decrypt_pkcs8_pem(&core_data("p256.enc.pem"), &pw("pemkit"), &opts()).unwrap();
    assert_eq!(got.expose(), der_of(&core_data("p256.pk8.pem")).as_slice());
    // Both key kinds come back as pemkit's neutral structs.
    assert!(matches!(
        load_pkcs8(
            &der_of(&data("genpkey-ec-aes256.pem")),
            &pw("pemkit"),
            &opts()
        ),
        Ok(PrivateKey::Ec(_))
    ));
    assert!(matches!(
        load_pkcs8(
            &der_of(&data("genpkey-ed25519-aes128.pem")),
            &pw("pemkit"),
            &opts()
        ),
        Ok(PrivateKey::Curve(_))
    ));
}

#[test]
fn the_core_still_refuses_what_this_package_opens() {
    // The two packages are complementary: the core says Encrypted, this package decrypts the same text.
    let text = data("p256.enc-aes256-sha256.pem");
    assert_eq!(
        pemkit::key::parse_pem(&text, pemkit::key::Options::default()).unwrap_err(),
        KeyError::Encrypted
    );
    assert!(load_pem(&text, &pw("pemkit"), &opts()).is_ok());
}

#[test]
fn a_wrong_password_is_one_typed_error() {
    for (file, _, _) in fixtures() {
        for wrong in ["", "pemki", "pemkit ", "PEMKIT", "pemkitt", "x"] {
            let text = read(file);
            let e = decrypt_pkcs8_pem(&text, &pw(wrong), &opts()).unwrap_err();
            assert_eq!(e, CryptError::WrongPassword, "{file} with {wrong:?}");
            assert_eq!(
                load_pkcs8(&der_of(&text), &pw(wrong), &opts()).unwrap_err(),
                CryptError::WrongPassword
            );
        }
    }
}

/// A structure encrypted by this package's own encryptor around chosen plaintext.
fn crafted(plain: &[u8], password: &str) -> Vec<u8> {
    let ct = common::encrypt(plain, password, SALT, 1000, Prf::HmacSha1, 16, &IV);
    Spec::aes(oids::AES128_CBC, &IV).build(&ct)
}

#[test]
fn padding_failure_and_shape_failure_are_the_same_error() {
    let key = der_of(&core_data("p256.pk8.pem"));
    // 1. Right password, plaintext that is no key (valid padding, not a SEQUENCE).
    let not_a_key = crafted(b"hello hello hello", "pw");
    // 2. Right password, a key-shaped plaintext, but the padding is damaged: encrypt without padding rules.
    let key_bad_pad = {
        let mut buf = key.clone();
        buf.resize(buf.len().div_ceil(16) * 16, 0); // zero padding: the last octet 0 is not a pad length
        let k = pemkit_crypt::pbkdf2(Prf::HmacSha1, &pw("pw"), SALT, 1000, 16).unwrap();
        let aes = tlskit::aes::Aes::new(k.expose()).unwrap();
        tlskit::cbc::encrypt_in_place(&aes, &IV, &mut buf).unwrap();
        Spec::aes(oids::AES128_CBC, &IV).build(&buf)
    };
    // 3. Wrong password over a good file.
    let good = crafted(&key, "pw");
    assert!(decrypt_pkcs8(&good, &pw("pw"), &opts()).is_ok());
    let a = decrypt_pkcs8(&not_a_key, &pw("pw"), &opts()).unwrap_err();
    let b = decrypt_pkcs8(&key_bad_pad, &pw("pw"), &opts()).unwrap_err();
    let c = decrypt_pkcs8(&good, &pw("other"), &opts()).unwrap_err();
    assert_eq!(a, CryptError::WrongPassword);
    assert_eq!(b, CryptError::WrongPassword);
    assert_eq!(c, CryptError::WrongPassword);
    assert_eq!(a.to_string(), b.to_string());
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

/// A PrivateKeyInfo-shaped plaintext with `k` octets of key.
fn shell(k: usize) -> Vec<u8> {
    seq(&[&int(0), &alg_null(oids::HMAC_SHA1), &oct(&vec![7u8; k])])
}

/// Encrypt `buf` as it is (no padding added) and wrap it as an `EncryptedPrivateKeyInfo`.
fn raw_encrypted(buf: &[u8]) -> Vec<u8> {
    let k = pemkit_crypt::pbkdf2(Prf::HmacSha1, &pw("pw"), SALT, 1000, 16).unwrap();
    let aes = tlskit::aes::Aes::new(k.expose()).unwrap();
    let mut b = buf.to_vec();
    tlskit::cbc::encrypt_in_place(&aes, &IV, &mut b).unwrap();
    Spec::aes(oids::AES128_CBC, &IV).build(&b)
}

#[test]
fn padding_values_at_the_edges_are_judged_exactly() {
    // Plaintexts of every length mod 16 (so pads of 1 to 16 octets, 16 being a whole block) come back exactly.
    for k in 0..40usize {
        let plain = shell(k);
        let enc = crafted(&plain, "pw");
        assert_eq!(
            decrypt_pkcs8(&enc, &pw("pw"), &opts()).unwrap().expose(),
            plain.as_slice(),
            "k={k}"
        );
    }
    // A plaintext 11 octets into a block takes a pad of 5; forge each way the last block can be wrong.
    let plain = (0..64usize)
        .map(shell)
        .find(|p| p.len() % 16 == 11)
        .unwrap();
    let with_pad = |pad: &[u8]| [plain.as_slice(), pad].concat();
    assert!(decrypt_pkcs8(&raw_encrypted(&with_pad(&[5; 5])), &pw("pw"), &opts()).is_ok());
    for (what, buf) in [
        ("last octet zero", with_pad(&[5, 5, 5, 5, 0])),
        ("last octet 17", with_pad(&[17; 5])),
        ("last octet 255", with_pad(&[255; 5])),
        ("pad longer than the octets that follow", with_pad(&[6; 5])),
        ("an inner pad octet differs", with_pad(&[5, 4, 5, 5, 5])),
        ("the first pad octet differs", with_pad(&[4, 5, 5, 5, 5])),
        ("pad 4 over 5 octets", with_pad(&[5, 5, 5, 5, 4])),
        ("pad 1 leaves garbage", with_pad(&[5, 5, 5, 5, 1])),
    ] {
        assert_eq!(
            decrypt_pkcs8(&raw_encrypted(&buf), &pw("pw"), &opts()).unwrap_err(),
            CryptError::WrongPassword,
            "{what}"
        );
    }
    // A pad of 16 on a block-aligned key: a whole block of 0x10, and a block of 0x11 or 0x0f.
    let aligned = (0..64usize).map(shell).find(|p| p.len() % 16 == 0).unwrap();
    assert!(
        decrypt_pkcs8(
            &raw_encrypted(&[aligned.as_slice(), &[16; 16]].concat()),
            &pw("pw"),
            &opts()
        )
        .is_ok()
    );
    for bad in [[17u8; 16], [15u8; 16]] {
        assert!(
            decrypt_pkcs8(
                &raw_encrypted(&[aligned.as_slice(), &bad].concat()),
                &pw("pw"),
                &opts()
            )
            .is_err()
        );
    }
    // A pad of 17 is out of range even when the last 16 octets agree and the octets before them are a whole key.
    let fifteen = (0..64usize)
        .map(shell)
        .find(|p| p.len() % 16 == 15)
        .unwrap();
    assert_eq!(
        decrypt_pkcs8(
            &raw_encrypted(&[fifteen.as_slice(), &[17u8; 17]].concat()),
            &pw("pw"),
            &opts()
        )
        .unwrap_err(),
        CryptError::WrongPassword
    );
    // Only the deepest pad octet is wrong: a block whose last octet is 16 and whose first is 15.
    let mut deepest = [16u8; 16];
    deepest[0] = 15;
    assert_eq!(
        decrypt_pkcs8(
            &raw_encrypted(&[aligned.as_slice(), &deepest].concat()),
            &pw("pw"),
            &opts()
        )
        .unwrap_err(),
        CryptError::WrongPassword
    );
    // A short plaintext: a single block of nothing but padding is not a key.
    assert_eq!(
        decrypt_pkcs8(&raw_encrypted(&[16; 16]), &pw("pw"), &opts()).unwrap_err(),
        CryptError::WrongPassword
    );
}

#[test]
fn unsupported_schemes_are_refused_by_type() {
    // OpenSSL: triple DES (`-v2 des3`) and PBKDF2 with HMAC-SHA-512/256.
    assert_eq!(
        decrypt_pkcs8_pem(&data("p256.enc-des3.pem"), &pw("pemkit"), &opts()).unwrap_err(),
        CryptError::Unsupported(Unsupported::LegacyCipher)
    );
    assert_eq!(
        decrypt_pkcs8_pem(&data("p256.enc-prf-sha512-256.pem"), &pw("pemkit"), &opts())
            .unwrap_err(),
        CryptError::Unsupported(Unsupported::Prf)
    );
    // RFC 7468 Figure 13 names des-EDE3-CBC too.
    assert_eq!(
        decrypt_pkcs8_pem(RFC7468_FIGURE_13, &pw("x"), &opts()).unwrap_err(),
        CryptError::Unsupported(Unsupported::LegacyCipher)
    );
    // Crafted: every other OID.
    let ct = [0u8; 32];
    let with = |f: &dyn Fn(&mut Spec)| {
        let mut s = Spec::aes(oids::AES128_CBC, &IV);
        f(&mut s);
        decrypt_pkcs8(&s.build(&ct), &pw("pw"), &opts()).unwrap_err()
    };
    let pbes1 = [oids::PKCS5_PREFIX, &[10]].concat(); // pbeWithSHA1AndDES-CBC
    assert_eq!(
        with(&|s| s.scheme = pbes1.clone()),
        CryptError::Unsupported(Unsupported::Pbes1)
    );
    for arc in oids::PBES1_ARCS {
        let o = [oids::PKCS5_PREFIX, &[arc]].concat();
        assert_eq!(
            with(&|s| s.scheme = o.clone()),
            CryptError::Unsupported(Unsupported::Pbes1),
            "arc {arc}"
        );
    }
    // pkcs-5 14 (PBMAC1) and a PKCS #12 pbe OID are some other scheme, not PBES1.
    let pbmac1 = [oids::PKCS5_PREFIX, &[14]].concat();
    assert_eq!(
        with(&|s| s.scheme = pbmac1.clone()),
        CryptError::Unsupported(Unsupported::Scheme)
    );
    let p12 = hex_oid("2a864886f70d010c010301"); // 1.2.840.113549.1.12.1.3
    assert_eq!(
        with(&|s| s.scheme = p12.clone()),
        CryptError::Unsupported(Unsupported::Scheme)
    );
    // An OID of the length of a PBES1 one whose last arc is in the PBES1 list but whose prefix is not pkcs-5:
    // rsaEncryption (1.2.840.113549.1.1.1) is some other scheme.
    let rsa = hex_oid("2a864886f70d010101");
    assert_eq!(
        with(&|s| s.scheme = rsa.clone()),
        CryptError::Unsupported(Unsupported::Scheme)
    );
    let scrypt = hex_oid("2b06010401da470b"); // 1.3.6.1.4.1.11591.4.11 (not named by RFC 8018)
    assert_eq!(
        with(&|s| s.kdf = scrypt.clone()),
        CryptError::Unsupported(Unsupported::Kdf)
    );
    for (c, want) in [
        (oids::DES_EDE3_CBC, Unsupported::LegacyCipher),
        (oids::DES_CBC, Unsupported::LegacyCipher),
        (oids::RC2_CBC, Unsupported::LegacyCipher),
        (oids::RC5_CBC_PAD, Unsupported::LegacyCipher),
        (&[0x2a, 0x03][..], Unsupported::Cipher),
    ] {
        assert_eq!(
            with(&|s| s.cipher = c.to_vec()),
            CryptError::Unsupported(want)
        );
    }
    // A salt given as `otherSource` (an AlgorithmIdentifier SEQUENCE).
    assert_eq!(
        with(&|s| s.salt = alg_null(oids::HMAC_SHA1)),
        CryptError::Unsupported(Unsupported::SaltSource)
    );
    // An unknown PRF, and a PRF that is a legacy-named hash (hmacWithSHA512-224).
    let h512_224 = [&oids::HMAC_SHA1[..7], &[12]].concat();
    assert_eq!(
        with(&|s| s.prf = Some(alg_null(&h512_224))),
        CryptError::Unsupported(Unsupported::Prf)
    );
    assert_eq!(
        with(&|s| s.prf = Some(alg_null(&[0x2a, 0x03]))),
        CryptError::Unsupported(Unsupported::Prf)
    );
}

#[test]
fn the_wrong_password_message_is_fixed() {
    assert_eq!(
        CryptError::WrongPassword.to_string(),
        "wrong password or damaged data"
    );
}

fn hex_oid(h: &str) -> Vec<u8> {
    common::hex(h)
}

#[test]
fn the_iteration_count_is_capped_before_any_work() {
    let ct = [0u8; 32];
    let build = |iterations: Vec<u8>| {
        let mut s = Spec::aes(oids::AES128_CBC, &IV);
        s.iterations = iterations;
        s.build(&ct)
    };
    // The documented default.
    assert_eq!(pemkit_crypt::DEFAULT_MAX_ITERATIONS, 2_000_000);
    assert_eq!(Options::default().max_iterations, 2_000_000);
    assert_eq!(Options::default().encoding, pemkit::Encoding::Der);
    let started = std::time::Instant::now();
    let e = decrypt_pkcs8(&build(int(4_000_000_000)), &pw("pw"), &opts()).unwrap_err();
    assert_eq!(
        e,
        CryptError::IterationLimit {
            requested: 4_000_000_000,
            limit: pemkit_crypt::DEFAULT_MAX_ITERATIONS
        }
    );
    // One more than the default is refused; the default itself passes the cap (and then fails on the password).
    let d = u64::from(pemkit_crypt::DEFAULT_MAX_ITERATIONS);
    assert!(matches!(
        decrypt_pkcs8(&build(int(d + 1)), &pw("pw"), &opts()),
        Err(CryptError::IterationLimit { .. })
    ));
    // A count too large for 64 bits is saturated, a count of 2^64 - 1 is reported exactly.
    let huge = tlv(
        0x02,
        &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    );
    assert_eq!(
        decrypt_pkcs8(&build(huge), &pw("pw"), &opts()).unwrap_err(),
        CryptError::IterationLimit {
            requested: u64::MAX,
            limit: pemkit_crypt::DEFAULT_MAX_ITERATIONS
        }
    );
    assert!(
        started.elapsed().as_secs() < 5,
        "the cap must refuse without computing"
    );
    // The caller can lower it and raise it.
    let low = Options {
        max_iterations: 10,
        ..Options::default()
    };
    assert_eq!(
        decrypt_pkcs8(&build(int(11)), &pw("pw"), &low).unwrap_err(),
        CryptError::IterationLimit {
            requested: 11,
            limit: 10
        }
    );
    assert_eq!(
        decrypt_pkcs8(&build(int(10)), &pw("pw"), &low).unwrap_err(),
        CryptError::WrongPassword
    );
    // A real file with a count above a lowered cap is refused, and opens once the cap is raised.
    let text = data("p256.enc-aes256-sha384.pem"); // 5000 iterations
    let tight = Options {
        max_iterations: 4999,
        ..Options::default()
    };
    assert_eq!(
        decrypt_pkcs8_pem(&text, &pw("pemkit"), &tight).unwrap_err(),
        CryptError::IterationLimit {
            requested: 5000,
            limit: 4999
        }
    );
    let exact = Options {
        max_iterations: 5000,
        ..Options::default()
    };
    assert!(decrypt_pkcs8_pem(&text, &pw("pemkit"), &exact).is_ok());
    // Zero and negative counts are malformed, not a limit.
    assert!(matches!(
        decrypt_pkcs8(&build(int(0)), &pw("pw"), &opts()),
        Err(CryptError::Malformed(_))
    ));
    assert!(matches!(
        decrypt_pkcs8(&build(tlv(0x02, &[0xff])), &pw("pw"), &opts()),
        Err(CryptError::Malformed(_))
    ));
    assert!(matches!(
        decrypt_pkcs8(&build(oct(&[1])), &pw("pw"), &opts()),
        Err(CryptError::Malformed(_))
    ));
}

#[test]
fn key_length_and_prf_parameter_shapes() {
    let key = der_of(&core_data("p256.pk8.pem"));
    // 32-octet key, AES-256, keyLength present and equal: accepted; PRF explicit NULL, absent parameters.
    let ct256 = common::encrypt(&key, "pw", SALT, 1000, Prf::HmacSha256, 32, &IV);
    let mut s = Spec::aes(oids::AES256_CBC, &IV);
    s.key_length = Some(int(32));
    s.prf = Some(alg_null(oids::HMAC_SHA256));
    assert_eq!(
        decrypt_pkcs8(&s.build(&ct256), &pw("pw"), &opts())
            .unwrap()
            .expose(),
        key.as_slice()
    );
    s.prf = Some(seq(&[&oid(oids::HMAC_SHA256)]));
    assert_eq!(
        decrypt_pkcs8(&s.build(&ct256), &pw("pw"), &opts())
            .unwrap()
            .expose(),
        key.as_slice()
    );
    // keyLength different from the cipher's: refused (not a wrong password).
    s.key_length = Some(int(16));
    assert!(matches!(
        decrypt_pkcs8(&s.build(&ct256), &pw("pw"), &opts()),
        Err(CryptError::Malformed(_))
    ));
    s.key_length = Some(int(0));
    assert!(matches!(
        decrypt_pkcs8(&s.build(&ct256), &pw("pw"), &opts()),
        Err(CryptError::Malformed(_))
    ));
    // PRF parameters that are not NULL.
    s.key_length = None;
    s.prf = Some(seq(&[&oid(oids::HMAC_SHA256), &oct(b"x")]));
    assert!(matches!(
        decrypt_pkcs8(&s.build(&ct256), &pw("pw"), &opts()),
        Err(CryptError::Malformed(_))
    ));
    // The PRF selects the key: SHA-1 key tried under a SHA-256 label is a wrong password, not a structure error.
    s.prf = Some(alg_null(oids::HMAC_SHA1));
    assert_eq!(
        decrypt_pkcs8(&s.build(&ct256), &pw("pw"), &opts()).unwrap_err(),
        CryptError::WrongPassword
    );
    // The IV selects the first block: a different IV with the right key corrupts block one only, which breaks the
    // key shape (the SEQUENCE header lives there) and so is a wrong password too.
    let mut other_iv = IV;
    other_iv[0] ^= 0x80;
    let mut t = Spec::aes(oids::AES256_CBC, &other_iv);
    t.prf = Some(alg_null(oids::HMAC_SHA256));
    assert!(decrypt_pkcs8(&t.build(&ct256), &pw("pw"), &opts()).is_err());
}

#[test]
fn malformed_structures_are_refused_with_a_typed_error() {
    let good = crafted(&der_of(&core_data("p256.pk8.pem")), "pw");
    assert!(decrypt_pkcs8(&good, &pw("pw"), &opts()).is_ok());
    let ct = [0u8; 32];
    let spec = || Spec::aes(oids::AES128_CBC, &IV);
    let m = |d: Vec<u8>| decrypt_pkcs8(&d, &pw("pw"), &opts()).unwrap_err();
    let is_bad = |e: CryptError| matches!(e, CryptError::Malformed(_) | CryptError::Der(_));
    assert!(is_bad(m(vec![])));
    assert!(is_bad(m(vec![0x30])));
    assert!(is_bad(m(null())));
    assert!(is_bad(m(seq(&[]))));
    assert!(is_bad(m(seq(&[&null(), &null()]))));
    // Not a primitive OCTET STRING for the data.
    let body = spec().build(&ct);
    let (head, _) = body.split_at(body.len() - 34);
    let wrong_tag = [head, &tlv(0x03, &ct)].concat();
    assert!(is_bad(m(rewrap(&wrong_tag))));
    // Missing parameters; a third element in the EncryptedPrivateKeyInfo.
    let no_params = seq(&[&seq(&[&oid(oids::ID_PBES2)]), &oct(&ct)]);
    assert!(is_bad(m(no_params)));
    let extra = seq(&[&seq(&[&oid(oids::ID_PBES2), &seq(&[])]), &oct(&ct), &null()]);
    assert!(is_bad(m(extra)));
    // PBES2-params with one algorithm; PBKDF2 without parameters or with an empty one.
    let one = seq(&[
        &seq(&[&oid(oids::ID_PBES2), &seq(&[&alg_null(oids::HMAC_SHA1)])]),
        &oct(&ct),
    ]);
    assert!(is_bad(m(one)));
    let kdf_no_params = seq(&[&oid(oids::ID_PBKDF2)]);
    let enc = seq(&[&oid(oids::AES128_CBC), &oct(&IV)]);
    let wrap = |kdf: &[u8]| seq(&[&seq(&[&oid(oids::ID_PBES2), &seq(&[kdf, &enc])]), &oct(&ct)]);
    assert!(is_bad(m(wrap(&kdf_no_params))));
    assert!(is_bad(m(wrap(&seq(&[&oid(oids::ID_PBKDF2), &seq(&[])])))));
    assert!(is_bad(m(wrap(&seq(&[
        &oid(oids::ID_PBKDF2),
        &seq(&[&oct(SALT)])
    ])))));
    // A salt that is neither an OCTET STRING nor an AlgorithmIdentifier; trailing elements in PBKDF2-params.
    let mut s = spec();
    s.salt = null();
    assert!(is_bad(m(s.build(&ct))));
    let mut s = spec();
    s.trailing_in_pbkdf2 = vec![null()];
    assert!(is_bad(m(s.build(&ct))));
    // Trailing elements after a well formed prf.
    let mut s = spec();
    s.prf = Some(alg_null(oids::HMAC_SHA256));
    s.trailing_in_pbkdf2 = vec![int(1)];
    assert!(is_bad(m(s.build(&ct))));
    // The OID position holds something else; the IV is wrong.
    let mut s = spec();
    s.cipher = vec![];
    assert!(is_bad(m(s.build(&ct))));
    for bad_iv in [
        oct(&IV[..15]),
        oct(&[IV.as_slice(), &[0]].concat()),
        null(),
        oct(&[]),
    ] {
        let mut s = spec();
        s.iv_element = bad_iv;
        assert!(is_bad(m(s.build(&ct))));
    }
    // An absent IV (the scheme has no parameters): built by hand.
    let enc_no_iv = seq(&[&oid(oids::AES128_CBC)]);
    let kdf = seq(&[&oid(oids::ID_PBKDF2), &seq(&[&oct(SALT), &int(10)])]);
    let d = seq(&[
        &seq(&[&oid(oids::ID_PBES2), &seq(&[&kdf, &enc_no_iv])]),
        &oct(&ct),
    ]);
    assert!(is_bad(m(d)));
    // Ciphertext that is empty, too short or not a whole number of blocks.
    for n in [0usize, 1, 15, 17, 31, 33] {
        assert!(is_bad(m(spec().build(&vec![0u8; n]))), "{n}");
    }
    // A DER-only violation (indefinite length) is refused in DER and accepted in BER.
    let content = &good[header_len(&good)..];
    let mut indef2 = vec![0x30, 0x80];
    indef2.extend_from_slice(content);
    indef2.extend([0, 0]);
    assert!(matches!(m(indef2.clone()), CryptError::Der(_)));
    let ber = Options {
        encoding: pemkit::Encoding::Ber,
        ..Options::default()
    };
    assert_eq!(
        decrypt_pkcs8(&indef2, &pw("pw"), &ber).unwrap().expose(),
        der_of(&core_data("p256.pk8.pem")).as_slice()
    );
    // Trailing octets after the structure.
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(is_bad(m(trailing)));
}

fn header_len(d: &[u8]) -> usize {
    if d[1] < 0x80 {
        2
    } else {
        2 + usize::from(d[1] & 0x7f)
    }
}

/// Re-wrap the content of a (malformed) body into the outer SEQUENCE after the algorithm, for the wrong-tag test.
fn rewrap(inner_with_bad_tag: &[u8]) -> Vec<u8> {
    // `inner_with_bad_tag` is the tail of a build without its outer SEQUENCE header: take the header from the
    // original length, so the result is a SEQUENCE whose content is the given octets.
    let hl = header_len(inner_with_bad_tag);
    tlv(0x30, &inner_with_bad_tag[hl..])
}

#[test]
fn decrypt_pem_finds_the_block_and_reports_its_absence() {
    let text = format!(
        "some text\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{}",
        data("p256.enc-aes256-sha256.pem")
    );
    assert!(decrypt_pkcs8_pem(&text, &pw("pemkit"), &opts()).is_ok());
    assert_eq!(
        decrypt_pkcs8_pem(&core_data("p256.pk8.pem"), &pw("pemkit"), &opts()).unwrap_err(),
        CryptError::NotEncrypted
    );
    assert_eq!(
        decrypt_pkcs8_pem("", &pw("x"), &opts()).unwrap_err(),
        CryptError::NotEncrypted
    );
    // A block with a bad base64 body is a PEM error, an unterminated block is malformed.
    let bad = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n!!!!\n-----END ENCRYPTED PRIVATE KEY-----\n";
    assert!(matches!(
        decrypt_pkcs8_pem(bad, &pw("x"), &opts()),
        Err(CryptError::Pem(_))
    ));
    let open = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n";
    assert!(matches!(
        decrypt_pkcs8_pem(open, &pw("x"), &opts()),
        Err(CryptError::Malformed(_))
    ));
    // CRLF line ends are accepted.
    let crlf = data("p256.enc-aes256-sha256.pem").replace('\n', "\r\n");
    assert!(decrypt_pkcs8_pem(&crlf, &pw("pemkit"), &opts()).is_ok());
}

//! OpenSSL's legacy encrypted PEM (`Proc-Type: 4,ENCRYPTED`, `DEK-Info`): fixtures OpenSSL wrote, every header
//! refusal, and the dispatch of `load_pem`.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod common;
use common::{core_data, data, der_of, pw};
use pemkit::{KeyError, PrivateKey};
use pemkit_crypt::{CryptError, Options, Unsupported, decrypt_legacy_pem, load_pem};

fn opts() -> Options {
    Options::default()
}

fn rsa_plain() -> Vec<u8> {
    der_of(&core_data("rsa512.pk1.pem"))
}

#[test]
fn a_legacy_proc_type_pem_block_is_decrypted() {
    // Fixtures `openssl rsa -aes128|-aes192|-aes256 -traditional` and `openssl ec -aes256` wrote (the 128, 192 and 256
    // bit keys of the EVP_BytesToKey derivation: 16 octets is one MD5 block, 24 and 32 need a second).
    for f in [
        "rsa512.legacy-aes128.pem",
        "rsa512.legacy-aes192.pem",
        "rsa512.legacy-aes256.pem",
    ] {
        let k = decrypt_legacy_pem(&data(f), &pw("pemkit")).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert_eq!(k.label, "RSA PRIVATE KEY", "{f}");
        assert_eq!(k.data.expose(), rsa_plain().as_slice(), "{f}");
        let key = load_pem(&data(f), &pw("pemkit"), &opts()).unwrap();
        let direct = pemkit::key::parse_pem(
            &core_data("rsa512.pk1.pem"),
            pemkit::key::Options::default(),
        )
        .unwrap();
        assert_eq!(format!("{key:?}"), format!("{direct:?}"), "{f}");
    }
    let ec = decrypt_legacy_pem(&data("p256.legacy-aes256.pem"), &pw("pemkit")).unwrap();
    assert_eq!(ec.label, "EC PRIVATE KEY");
    assert_eq!(
        ec.data.expose(),
        der_of(&core_data("p256.sec1.pem")).as_slice()
    );
    assert!(matches!(
        load_pem(&data("p256.legacy-aes256.pem"), &pw("pemkit"), &opts()),
        Ok(PrivateKey::Ec(_))
    ));
    // The core repository's own fixture (`openssl ec -aes128`, checked once by hand against EVP_BytesToKey).
    let old = decrypt_legacy_pem(&core_data("p256.legacyenc.pem"), &pw("pemkit")).unwrap();
    assert_eq!(
        old.data.expose(),
        der_of(&core_data("p256.sec1.pem")).as_slice()
    );
    // The core refuses them by name; this package opens them.
    assert_eq!(
        pemkit::key::parse_pem(
            &data("rsa512.legacy-aes128.pem"),
            pemkit::key::Options::default()
        )
        .unwrap_err(),
        KeyError::Encrypted
    );
}

#[test]
fn a_wrong_password_on_a_legacy_block_is_one_typed_error() {
    for f in [
        "rsa512.legacy-aes128.pem",
        "rsa512.legacy-aes192.pem",
        "rsa512.legacy-aes256.pem",
        "p256.legacy-aes256.pem",
    ] {
        for wrong in ["", "pemki", "Pemkit", "pemkit\0", "x"] {
            assert_eq!(
                decrypt_legacy_pem(&data(f), &pw(wrong)).unwrap_err(),
                CryptError::WrongPassword,
                "{f} with {wrong:?}"
            );
            assert_eq!(
                load_pem(&data(f), &pw(wrong), &opts()).unwrap_err(),
                CryptError::WrongPassword
            );
        }
    }
}

#[test]
fn des_and_the_other_legacy_ciphers_are_refused_by_type() {
    // `openssl rsa -des3` wrote DEK-Info: DES-EDE3-CBC.
    let text = data("rsa512.legacy-des3.pem");
    assert!(text.contains("DEK-Info: DES-EDE3-CBC,"));
    let want = CryptError::Unsupported(Unsupported::LegacyCipher);
    assert_eq!(decrypt_legacy_pem(&text, &pw("pemkit")).unwrap_err(), want);
    assert_eq!(load_pem(&text, &pw("pemkit"), &opts()).unwrap_err(), want);
    // The names that pick the typed refusal, and one that is merely unknown.
    for name in [
        "DES-CBC",
        "DES-EDE-CBC",
        "DES-EDE3-CBC",
        "RC2-40-CBC",
        "RC2-CBC",
        "BF-CBC",
    ] {
        let t = swap(&data("rsa512.legacy-aes128.pem"), "AES-128-CBC", name);
        assert_eq!(
            decrypt_legacy_pem(&t, &pw("pemkit")).unwrap_err(),
            want,
            "{name}"
        );
    }
    for name in [
        "CAMELLIA-128-CBC",
        "AES-128-ECB",
        "AES-128-CFB",
        "aes-128-cbc",
        "",
    ] {
        let t = swap(&data("rsa512.legacy-aes128.pem"), "AES-128-CBC", name);
        assert_eq!(
            decrypt_legacy_pem(&t, &pw("pemkit")).unwrap_err(),
            CryptError::Unsupported(Unsupported::Cipher),
            "{name:?}"
        );
    }
}

fn swap(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from));
    text.replacen(from, to, 1)
}

fn malformed(e: CryptError) -> bool {
    matches!(e, CryptError::Malformed(_) | CryptError::Pem(_))
}

#[test]
fn header_and_body_problems_are_typed() {
    let good = data("rsa512.legacy-aes128.pem");
    let iv = good
        .lines()
        .nth(2)
        .unwrap()
        .split(',')
        .nth(1)
        .unwrap()
        .to_owned();
    assert_eq!(iv.len(), 32);
    let p = pw("pemkit");

    // Proc-Type other than 4,ENCRYPTED, or extra headers.
    for pt in [
        "4,MIC-ONLY",
        "4,MIC-CLEAR",
        "3,ENCRYPTED",
        "4,ENCRYPTED,x",
        "4, ENCRYPTED2",
    ] {
        let t = swap(&good, "Proc-Type: 4,ENCRYPTED", &format!("Proc-Type: {pt}"));
        assert_eq!(
            decrypt_legacy_pem(&t, &p).unwrap_err(),
            CryptError::Unsupported(Unsupported::LegacyHeader),
            "{pt}"
        );
    }
    let extra = swap(&good, "\n\n", "\nX-Extra: 1\n\n");
    assert_eq!(
        decrypt_legacy_pem(&extra, &p).unwrap_err(),
        CryptError::Unsupported(Unsupported::LegacyHeader)
    );
    let no_blank = swap(&good, "\n\n", "\n");
    assert!(decrypt_legacy_pem(&no_blank, &p).is_err());
    // DEK-Info missing, in the wrong place, or without an IV.
    let no_dek = good
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 2)
        .map(|(_, l)| l)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(malformed(decrypt_legacy_pem(&no_dek, &p).unwrap_err()));
    let no_iv = swap(&good, &format!("AES-128-CBC,{iv}"), "AES-128-CBC");
    assert!(malformed(decrypt_legacy_pem(&no_iv, &p).unwrap_err()));
    // IV problems: short, long, non-hex, empty, lower case is fine.
    for bad in [
        &iv[..30],
        &format!("{iv}00"),
        &format!("{}G", &iv[..31]),
        "",
        &format!(" {}", &iv[..31]),
    ] {
        let t = swap(&good, &iv, bad);
        assert!(
            malformed(decrypt_legacy_pem(&t, &p).unwrap_err()),
            "{bad:?}"
        );
    }
    let lower = swap(&good, &iv, &iv.to_ascii_lowercase());
    assert!(decrypt_legacy_pem(&lower, &p).is_ok());
    // Blanks around the values are tolerated (OpenSSL writes none).
    let spaced = swap(
        &good,
        "DEK-Info: AES-128-CBC,",
        "DEK-Info:   AES-128-CBC , ",
    );
    assert!(decrypt_legacy_pem(&spaced, &p).is_ok());
    // Body: bad base64, not a whole number of blocks, empty.
    let lines: Vec<&str> = good.lines().collect();
    let body_start = 4;
    let mut bad64 = lines.clone();
    bad64[body_start] = "!!!!";
    assert!(malformed(
        decrypt_legacy_pem(&bad64.join("\n"), &p).unwrap_err()
    ));
    let mut short = lines.clone();
    short[body_start] = "AAAAAAAA"; // 6 octets
    short.truncate(body_start + 1);
    short.push(lines[lines.len() - 1]);
    assert!(malformed(
        decrypt_legacy_pem(&short.join("\n"), &p).unwrap_err()
    ));
    let empty = [&lines[..body_start], &lines[lines.len() - 1..]]
        .concat()
        .join("\n");
    assert!(malformed(decrypt_legacy_pem(&empty, &p).unwrap_err()));
    // An unterminated block; a mismatched END label.
    let open = lines[..lines.len() - 1].join("\n");
    assert!(malformed(decrypt_legacy_pem(&open, &p).unwrap_err()));
    let mismatched = swap(&good, "END RSA PRIVATE KEY", "END EC PRIVATE KEY");
    assert!(malformed(decrypt_legacy_pem(&mismatched, &p).unwrap_err()));
}

#[test]
fn text_shapes_are_tolerated_and_absence_is_reported() {
    let good = data("rsa512.legacy-aes256.pem");
    let p = pw("pemkit");
    // CRLF, text around the block, a certificate before it, trailing blanks on lines.
    assert!(decrypt_legacy_pem(&good.replace('\n', "\r\n"), &p).is_ok());
    let wrapped = format!(
        "notes\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{good}trailing text\n"
    );
    assert_eq!(
        decrypt_legacy_pem(&wrapped, &p).unwrap().data.expose(),
        rsa_plain().as_slice()
    );
    let blanks = good.replace('\n', "  \n");
    assert!(decrypt_legacy_pem(&blanks, &p).is_ok());
    // Nothing to decrypt: a plain key, a PBES2 block, an empty text.
    for t in [
        core_data("rsa512.pk1.pem"),
        data("p256.enc-aes256-sha256.pem"),
        String::new(),
        "junk".into(),
    ] {
        assert_eq!(
            decrypt_legacy_pem(&t, &p).unwrap_err(),
            CryptError::NotEncrypted
        );
    }
    // Two blocks: the first legacy one wins and the second is not touched.
    let two = format!("{good}{}", data("rsa512.legacy-aes128.pem"));
    assert!(decrypt_legacy_pem(&two, &p).is_ok());
    // A legacy block with another label is decrypted, and loading it is refused by label.
    let dsa = good.replace("RSA PRIVATE KEY", "DSA PRIVATE KEY");
    assert_eq!(
        decrypt_legacy_pem(&dsa, &p).unwrap().label,
        "DSA PRIVATE KEY"
    );
    assert_eq!(
        load_pem(&dsa, &p, &opts()).unwrap_err(),
        CryptError::Unsupported(Unsupported::Label)
    );
    // A block with Proc-Type but a label that is not a private key is skipped.
    let cert = good.replace("RSA PRIVATE KEY", "CERTIFICATE");
    assert_eq!(
        decrypt_legacy_pem(&cert, &p).unwrap_err(),
        CryptError::NotEncrypted
    );
}

#[test]
fn load_pem_takes_whatever_protects_the_first_key() {
    let p = pw("pemkit");
    // PBES2, legacy and plain blocks all load; a plain key needs no password; the first key block decides.
    assert!(matches!(
        load_pem(&data("p256.enc-aes256-sha256.pem"), &p, &opts()),
        Ok(PrivateKey::Ec(_))
    ));
    assert!(matches!(
        load_pem(&data("rsa512.legacy-aes128.pem"), &p, &opts()),
        Ok(PrivateKey::Rsa(_))
    ));
    assert!(matches!(
        load_pem(&core_data("p256.pk8.pem"), &pw("anything"), &opts()),
        Ok(PrivateKey::Ec(_))
    ));
    assert!(matches!(
        load_pem(&core_data("rsa512.pk1.pem"), &pw(""), &opts()),
        Ok(PrivateKey::Rsa(_))
    ));
    let cert_first = format!(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{}",
        data("rsa512.legacy-aes192.pem")
    );
    assert!(matches!(
        load_pem(&cert_first, &p, &opts()),
        Ok(PrivateKey::Rsa(_))
    ));
    let plain_then_enc = format!(
        "{}{}",
        core_data("p256.pk8.pem"),
        data("rsa512.legacy-aes128.pem")
    );
    assert!(matches!(
        load_pem(&plain_then_enc, &pw("wrong"), &opts()),
        Ok(PrivateKey::Ec(_))
    ));
    // No key at all.
    assert_eq!(
        load_pem(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            &p,
            &opts()
        )
        .unwrap_err(),
        CryptError::Key(KeyError::NoKey)
    );
    assert_eq!(
        load_pem("", &p, &opts()).unwrap_err(),
        CryptError::Key(KeyError::NoKey)
    );
    // The right password but a key pemkit refuses is a Key error, not a wrong password: an RSAPrivateKey shell with
    // the right version and a second INTEGER passes the shape check and fails pemkit's PKCS 1 loader.
    let shell = common::seq(&[&common::int(0), &common::int(5)]);
    let text = common::legacy_block("RSA PRIVATE KEY", &shell, "pemkit", &[3; 16]);
    assert!(matches!(
        load_pem(&text, &p, &opts()),
        Err(CryptError::Key(_))
    ));
    assert_eq!(
        decrypt_legacy_pem(&text, &p).unwrap().data.expose(),
        shell.as_slice()
    );
    // The same plaintext under the wrong label's shape rules is a wrong password: an EC shell needs version 1.
    let ec = common::legacy_block("EC PRIVATE KEY", &shell, "pemkit", &[3; 16]);
    assert_eq!(
        decrypt_legacy_pem(&ec, &p).unwrap_err(),
        CryptError::WrongPassword
    );
}

#[test]
fn the_shape_rules_follow_the_label() {
    let p = pw("pemkit");
    let iv = [4u8; 16];
    let int = common::int;
    let oct = common::oct;
    let seq = common::seq;
    let alg = seq(&[&common::oid(pemkit_crypt::oids::HMAC_SHA1)]);
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("RSA PRIVATE KEY", seq(&[&int(0), &int(5)]), true),
        ("RSA PRIVATE KEY", seq(&[&int(1), &int(5)]), true),
        ("RSA PRIVATE KEY", seq(&[&int(2), &int(5)]), false),
        ("RSA PRIVATE KEY", seq(&[&int(0), &oct(b"x")]), false),
        ("RSA PRIVATE KEY", seq(&[&int(0)]), false),
        ("RSA PRIVATE KEY", seq(&[]), false),
        ("EC PRIVATE KEY", seq(&[&int(1), &oct(b"k")]), true),
        ("EC PRIVATE KEY", seq(&[&int(0), &oct(b"k")]), false),
        ("EC PRIVATE KEY", seq(&[&int(1), &int(1)]), false),
        ("PRIVATE KEY", seq(&[&int(0), &alg, &oct(b"k")]), true),
        ("PRIVATE KEY", seq(&[&int(1), &alg, &oct(b"k")]), true),
        ("PRIVATE KEY", seq(&[&int(2), &alg, &oct(b"k")]), false),
        ("PRIVATE KEY", seq(&[&int(0), &seq(&[]), &oct(b"k")]), false),
        (
            "PRIVATE KEY",
            seq(&[&int(0), &seq(&[&int(7)]), &oct(b"k")]),
            false,
        ),
        // The algorithm is a SET, not a SEQUENCE; and an algorithm whose second element claims more octets than exist.
        (
            "PRIVATE KEY",
            seq(&[
                &int(0),
                &common::tlv(0x31, &common::oid(&[0x2a, 0x03])),
                &oct(b"k"),
            ]),
            false,
        ),
        (
            "PRIVATE KEY",
            seq(&[
                &int(0),
                &common::tlv(
                    0x30,
                    &[common::oid(&[0x2a, 0x03]), vec![0x04, 0x09]].concat(),
                ),
                &oct(b"k"),
            ]),
            false,
        ),
        ("PRIVATE KEY", seq(&[&int(0), &alg]), false),
        ("PRIVATE KEY", seq(&[&int(0), &alg, &int(1)]), false),
        ("DSA PRIVATE KEY", seq(&[&int(0), &int(1)]), true),
        ("DSA PRIVATE KEY", seq(&[&oct(b"x")]), false),
        ("RSA PRIVATE KEY", common::oct(b"not a sequence"), false),
        // Well framed at the top, broken underneath: a SEQUENCE whose child claims more octets than exist.
        (
            "RSA PRIVATE KEY",
            vec![0x30, 0x05, 0x02, 0x01, 0x00, 0x02, 0x09],
            false,
        ),
    ];
    for (label, plain, ok) in cases {
        let text = common::legacy_block(label, &plain, "pemkit", &iv);
        assert_eq!(
            decrypt_legacy_pem(&text, &p).is_ok(),
            ok,
            "{label} {plain:02x?}"
        );
    }
}

#[test]
fn input_size_is_bounded() {
    let big = "x".repeat(pemkit::pem::MAX_INPUT + 1);
    assert!(matches!(
        decrypt_legacy_pem(&big, &pw("x")),
        Err(CryptError::Malformed(_))
    ));
    let many = "-----BEGIN A-----\n-----END A-----\n".repeat(pemkit::pem::MAX_BLOCKS + 1);
    assert!(matches!(
        decrypt_legacy_pem(&many, &pw("x")),
        Err(CryptError::Malformed(_))
    ));
}

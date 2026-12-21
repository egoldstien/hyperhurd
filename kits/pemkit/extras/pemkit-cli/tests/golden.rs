//! Golden outputs of every subcommand on the repository's own fixtures (the OpenSSL-made files of `tests/data`).

// Test code: narrowing casts on small test values and long fixtures tables.
#![allow(clippy::pedantic)]

mod common;

use common::{bin, code, core_data, crypt_data, err, out, read};

fn run_on(sub: &str, f: &std::path::Path) -> (i32, String, String) {
    let o = bin(&[sub, f.to_str().unwrap()], b"", &[]);
    (code(&o), out(&o), err(&o))
}

#[test]
fn inspect_describes_every_fixture_without_key_material() {
    let want = [
        (
            "p256.pk8.pem",
            "1: PRIVATE KEY (138 octets) - EC private key, curve P-256 (secp256r1)\n",
        ),
        (
            "p256.sec1.pem",
            "1: EC PRIVATE KEY (121 octets) - EC private key, curve P-256 (secp256r1)\n",
        ),
        (
            "p384.pk8.pem",
            "1: PRIVATE KEY (185 octets) - EC private key, curve P-384 (secp384r1)\n",
        ),
        (
            "p521.sec1.pem",
            "1: EC PRIVATE KEY (223 octets) - EC private key, curve P-521 (secp521r1)\n",
        ),
        (
            "p256.pub.pem",
            "1: PUBLIC KEY (91 octets) - EC public key, curve P-256 (secp256r1)\n",
        ),
        (
            "rsa512.pk8.pem",
            "1: PRIVATE KEY (344 octets) - RSA private key, 512-bit modulus\n",
        ),
        (
            "rsa512.pk1.pem",
            "1: RSA PRIVATE KEY (318 octets) - RSA private key, 512-bit modulus\n",
        ),
        (
            "rsa512.pk1pub.pem",
            "1: RSA PUBLIC KEY (74 octets) - RSA public key, 512-bit modulus\n",
        ),
        (
            "rsa512.pub.pem",
            "1: PUBLIC KEY (94 octets) - RSA public key, 512-bit modulus\n",
        ),
        (
            "ed25519.pk8.pem",
            "1: PRIVATE KEY (48 octets) - Ed25519 private key\n",
        ),
        (
            "ed448.pub.pem",
            "1: PUBLIC KEY (69 octets) - Ed448 public key\n",
        ),
        (
            "x25519.pk8.pem",
            "1: PRIVATE KEY (48 octets) - X25519 private key\n",
        ),
        (
            "x448.pk8.pem",
            "1: PRIVATE KEY (72 octets) - X448 private key\n",
        ),
        (
            "p256.enc.pem",
            "1: ENCRYPTED PRIVATE KEY (247 octets) - encrypted private key, not decrypted\n",
        ),
        (
            "p256.legacyenc.pem",
            "1: EC PRIVATE KEY (128 octets) - legacy encrypted PEM (Proc-Type, DEK-Info), not decrypted\n",
        ),
    ];
    for (f, line) in want {
        assert_eq!(
            run_on("inspect", &core_data(f)),
            (0, line.to_owned(), String::new()),
            "{f}"
        );
    }
}

#[test]
fn inspect_lists_a_bundle_and_reads_der_and_standard_input() {
    let bundle = format!(
        "some text before\n{}{}{}",
        read(&core_data("p256.pub.pem")),
        "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
        read(&core_data("rsa512.pk8.pem"))
    );
    let o = bin(&["inspect"], bundle.as_bytes(), &[]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(
        out(&o),
        "1: PUBLIC KEY (91 octets) - EC public key, curve P-256 (secp256r1)\n\
         2: CERTIFICATE (2 octets)\n\
         3: PRIVATE KEY (344 octets) - RSA private key, 512-bit modulus\n"
    );
    // The same through `-` and a DER file.
    let o = bin(&["inspect", "-"], bundle.as_bytes(), &[]);
    assert_eq!(out(&o).lines().count(), 3);
    let s = common::Scratch::new();
    let conv = bin(
        &[
            "convert",
            "--to",
            "der",
            core_data("p256.pub.pem").to_str().unwrap(),
        ],
        b"",
        &[],
    );
    assert_eq!(code(&conv), 0);
    let der = s.write("p256.pub.der", &conv.stdout);
    let o = bin(&["inspect", der.to_str().unwrap()], b"", &[]);
    assert_eq!(
        out(&o),
        "1: (DER, 91 octets) - EC public key, curve P-256 (secp256r1)\n"
    );
}

#[test]
fn fingerprint_is_sha256_of_the_der_subject_public_key_info() {
    // The values were computed independently with Python's hashlib over the base64-decoded DER of the `.pub.pem`.
    let sha = [
        (
            "p256.pub.pem",
            "56974e64fce79b618de5db5fa157dbd7114c76606cf73cd5ff7801d9b6f007ec",
        ),
        (
            "rsa512.pub.pem",
            "e3de5004e7116c0e6e1245c7b520451cb3eb25c4c9641cb91a781a5a379983fe",
        ),
        (
            "ed25519.pub.pem",
            "7c71c926e0edb81fd5d5b03825b7ffa0409e74488b15e5e5b012ed6afc4e077f",
        ),
        // A private key is fingerprinted through its public half: the same value as its public key.
        (
            "p256.pk8.pem",
            "56974e64fce79b618de5db5fa157dbd7114c76606cf73cd5ff7801d9b6f007ec",
        ),
        (
            "p256.sec1.pem",
            "56974e64fce79b618de5db5fa157dbd7114c76606cf73cd5ff7801d9b6f007ec",
        ),
        (
            "rsa512.pk8.pem",
            "e3de5004e7116c0e6e1245c7b520451cb3eb25c4c9641cb91a781a5a379983fe",
        ),
        (
            "rsa512.pk1.pem",
            "e3de5004e7116c0e6e1245c7b520451cb3eb25c4c9641cb91a781a5a379983fe",
        ),
        // The bare RSAPublicKey is wrapped into the rsaEncryption SubjectPublicKeyInfo first.
        (
            "rsa512.pk1pub.pem",
            "e3de5004e7116c0e6e1245c7b520451cb3eb25c4c9641cb91a781a5a379983fe",
        ),
    ];
    for (f, hex) in sha {
        let (c, o, e) = run_on("fingerprint", &core_data(f));
        assert_eq!((c, e.as_str()), (0, ""), "{f}");
        assert!(o.starts_with(&format!("sha256:{hex}  1: ")), "{f}: {o}");
    }
}

#[test]
fn fingerprint_refuses_what_it_cannot_derive() {
    // An RFC 8410 key without the optional public key: computing it needs curve arithmetic.
    let (c, o, e) = run_on("fingerprint", &core_data("ed25519.pk8.pem"));
    assert_eq!((c, o.as_str()), (1, ""));
    assert!(e.contains("holds no public key"), "{e}");
    // An encrypted key, and a file with no key at all.
    let (c, _, e) = run_on("fingerprint", &core_data("p256.enc.pem"));
    assert_eq!(c, 1);
    assert!(e.contains("decrypt it first"), "{e}");
    let o = bin(
        &["fingerprint"],
        b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
        &[],
    );
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("no key block"));
}

#[test]
fn check_is_silent_on_success_and_names_the_block_on_failure() {
    for f in [
        "p256.pk8.pem",
        "rsa512.pk1.pem",
        "p384.pub.pem",
        "x448.pk8.pem",
        "p256.enc.pem",
        "p256.legacyenc.pem",
    ] {
        assert_eq!(
            run_on("check", &core_data(f)),
            (0, String::new(), String::new()),
            "{f}"
        );
    }
    // Wrong label for the content, a damaged key and a PEM error.
    let swapped = read(&core_data("p256.pub.pem")).replace("PUBLIC KEY", "PRIVATE KEY");
    let o = bin(&["check"], swapped.as_bytes(), &[]);
    assert_eq!(code(&o), 1);
    assert!(
        err(&o).starts_with("pemkit: block 1 (PRIVATE KEY): "),
        "{}",
        err(&o)
    );
    let o = bin(&["check"], b"-----BEGIN PRIVATE KEY-----\nMAA=\n", &[]);
    assert_eq!((code(&o), out(&o)), (1, String::new()));
    // A plain key given the ENCRYPTED label is refused.
    let lie = read(&core_data("p256.pk8.pem")).replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
    assert_eq!(code(&bin(&["check"], lie.as_bytes(), &[])), 1);
    // Strict text: stray text between blocks is refused by `check`, accepted by `inspect`.
    let stray = format!(
        "{}stray\n{}",
        read(&core_data("p256.pk8.pem")),
        read(&core_data("p256.pub.pem"))
    );
    assert_eq!(code(&bin(&["check"], stray.as_bytes(), &[])), 1);
    assert_eq!(code(&bin(&["inspect"], stray.as_bytes(), &[])), 0);
}

#[test]
fn convert_round_trips_and_reaches_pkcs8() {
    let s = common::Scratch::new();
    for f in ["p256.pub.pem", "rsa512.pub.pem", "p256.pk8.pem"] {
        let src = core_data(f);
        let secret = f.contains("pk8");
        // PEM -> DER (a private key only to a file) -> PEM again, byte for byte.
        let der = s.path(&format!("{f}.der"));
        let o = if secret {
            bin(
                &[
                    "convert",
                    "--to",
                    "der",
                    "--output",
                    der.to_str().unwrap(),
                    src.to_str().unwrap(),
                ],
                b"",
                &[],
            )
        } else {
            bin(&["convert", "--to", "der", src.to_str().unwrap()], b"", &[])
        };
        assert_eq!(code(&o), 0, "{f}: {}", err(&o));
        let der_bytes = if secret {
            std::fs::read(&der).unwrap()
        } else {
            o.stdout.clone()
        };
        let back = s.path(&format!("{f}.again.pem"));
        let o = bin(
            &[
                "convert",
                "--to",
                "pem",
                "--output",
                back.to_str().unwrap(),
                s.write(&format!("{f}.in"), &der_bytes).to_str().unwrap(),
            ],
            b"",
            &[],
        );
        assert_eq!(code(&o), 0, "{f}: {}", err(&o));
        assert_eq!(read(&back), read(&src), "{f}");
    }
    // PKCS #1 and SEC1 become the PKCS #8 OpenSSL wrote.
    for (from, to) in [
        ("rsa512.pk1.pem", "rsa512.pk8.pem"),
        ("p256.sec1.pem", "p256.pk8.pem"),
        ("p384.sec1.pem", "p384.pk8.pem"),
    ] {
        let o = bin(
            &[
                "convert",
                "--to",
                "pkcs8",
                "--output",
                "-",
                core_data(from).to_str().unwrap(),
            ],
            b"",
            &[],
        );
        assert_eq!(code(&o), 0, "{from}: {}", err(&o));
        assert_eq!(out(&o), read(&core_data(to)), "{from}");
    }
}

#[test]
fn convert_selects_blocks_and_names_unknown_der() {
    let bundle = format!(
        "{}{}",
        read(&core_data("p256.pub.pem")),
        read(&core_data("rsa512.pub.pem"))
    );
    let o = bin(&["convert", "--to", "der"], bundle.as_bytes(), &[]);
    assert_eq!(code(&o), 1);
    assert!(
        err(&o).contains("2 blocks: choose one with --index N"),
        "{}",
        err(&o)
    );
    let o = bin(
        &["convert", "--to", "der", "--index", "2"],
        bundle.as_bytes(),
        &[],
    );
    assert_eq!((code(&o), o.stdout.len()), (0, 94));
    let o = bin(&["convert", "--to", "pem"], bundle.as_bytes(), &[]);
    assert_eq!(out(&o), bundle);
    // DER that is no key structure needs a label; a label makes it a block.
    let o = bin(&["convert", "--to", "pem"], &[0x30, 0x00], &[]);
    assert_eq!(code(&o), 1);
    let o = bin(
        &["convert", "--to", "pem", "--label", "CERTIFICATE"],
        &[0x30, 0x00],
        &[],
    );
    assert_eq!(
        (code(&o), out(&o).as_str()),
        (
            0,
            "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"
        )
    );
    // DER nobody recognised may be a key: it goes to standard output only with a label that says it is not private.
    let o = bin(&["convert", "--to", "der"], &[0x30, 0x00], &[]);
    assert_eq!((code(&o), o.stdout.len()), (2, 0));
    let o = bin(
        &["convert", "--to", "der", "--label", "CERTIFICATE"],
        &[0x30, 0x00],
        &[],
    );
    assert_eq!((code(&o), o.stdout), (0, vec![0x30, 0x00]));
    let o = bin(
        &["convert", "--to", "der", "--label", "PRIVATE KEY"],
        &[0x30, 0x00],
        &[],
    );
    assert_eq!(code(&o), 2);
    // --label is for DER only; an encrypted key is not converted.
    assert_eq!(
        code(&bin(
            &["convert", "--to", "pem", "--label", "X"],
            bundle.as_bytes(),
            &[]
        )),
        2
    );
    let o = bin(
        &[
            "convert",
            "--to",
            "pkcs8",
            "--output",
            "-",
            core_data("p256.enc.pem").to_str().unwrap(),
        ],
        b"",
        &[],
    );
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("pemkit decrypt"));
}

#[test]
fn decrypt_opens_the_pbes2_and_legacy_fixtures_to_pkcs8() {
    let s = common::Scratch::new();
    let cases = [
        (
            core_data("p256.enc.pem"),
            core_data("p256.pk8.pem"),
            "pemkit",
        ),
        (
            crypt_data("p256.enc-aes192-sha1.pem"),
            core_data("p256.pk8.pem"),
            "pemkit",
        ),
        (
            crypt_data("p256.enc-aes128-sha512.pem"),
            core_data("p256.pk8.pem"),
            "pemkit",
        ),
        (
            crypt_data("p256.enc-utf8pw.pem"),
            core_data("p256.pk8.pem"),
            "p\u{e4}ssw\u{f6}rd",
        ),
        (
            crypt_data("genpkey-ec-aes256.pem"),
            crypt_data("genpkey-ec-aes256.plain.pem"),
            "pemkit",
        ),
        (
            crypt_data("rsa512.legacy-aes128.pem"),
            core_data("rsa512.pk8.pem"),
            "pemkit",
        ),
        (
            core_data("p256.legacyenc.pem"),
            core_data("p256.pk8.pem"),
            "pemkit",
        ),
    ];
    for (i, (enc, plain, pw)) in cases.iter().enumerate() {
        let dest = s.path(&format!("out{i}.pem"));
        let o = bin(
            &[
                "decrypt",
                "--password-env",
                "PK_TEST_PW",
                "--output",
                dest.to_str().unwrap(),
                enc.to_str().unwrap(),
            ],
            b"",
            &[("PK_TEST_PW", pw)],
        );
        assert_eq!(
            (code(&o), out(&o), err(&o)),
            (0, String::new(), String::new()),
            "{}",
            enc.display()
        );
        assert_eq!(read(&dest), read(plain), "{}", enc.display());
    }
}

#[test]
fn the_three_password_sources_agree() {
    let s = common::Scratch::new();
    let enc = core_data("p256.enc.pem");
    let want = read(&core_data("p256.pk8.pem"));
    // File (with a trailing CRLF, which is not part of the password).
    let pwf = s.write("pw.txt", b"pemkit\r\n");
    let o = bin(
        &[
            "decrypt",
            "--password-file",
            pwf.to_str().unwrap(),
            "--output",
            "-",
            enc.to_str().unwrap(),
        ],
        b"",
        &[],
    );
    assert_eq!((code(&o), out(&o)), (0, want.clone()), "{}", err(&o));
    // Standard input, the key from a file (the first line only is the password).
    let o = bin(
        &[
            "decrypt",
            "--password-stdin",
            "--output",
            "-",
            enc.to_str().unwrap(),
        ],
        b"pemkit\nignored",
        &[],
    );
    assert_eq!((code(&o), out(&o)), (0, want), "{}", err(&o));
}

#[test]
fn a_wrong_password_and_a_plain_key_are_exit_one() {
    let enc = core_data("p256.enc.pem");
    let o = bin(
        &[
            "decrypt",
            "--password-env",
            "PK_TEST_PW",
            "--output",
            "-",
            enc.to_str().unwrap(),
        ],
        b"",
        &[("PK_TEST_PW", "zq9-not-the-password")],
    );
    assert_eq!((code(&o), out(&o)), (1, String::new()));
    assert_eq!(err(&o), "pemkit: wrong password, or the data is damaged\n");
    let o = bin(
        &[
            "decrypt",
            "--password-env",
            "PK_TEST_PW",
            "--output",
            "-",
            core_data("p256.pk8.pem").to_str().unwrap(),
        ],
        b"",
        &[("PK_TEST_PW", "pemkit")],
    );
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("not encrypted"));
}

#[test]
fn usage_and_exit_codes_are_documented_ones() {
    assert_eq!(code(&bin(&["--help"], b"", &[])), 0);
    assert!(
        out(&bin(&["help"], b"", &[])).contains("exit codes: 0 success; 1 the input was refused")
    );
    assert!(out(&bin(&["--version"], b"", &[])).starts_with("pemkit 0.1.0"));
    for args in [
        &[][..],
        &["nosuch"],
        &["inspect", "--nosuch"],
        &["inspect", "a", "b"],
        &["convert"],
        &["convert", "--to", "x509"],
        &["inspect", "/no/such/file.pem"],
    ] {
        assert_eq!(code(&bin(args, b"", &[])), 2, "{args:?}");
    }
}

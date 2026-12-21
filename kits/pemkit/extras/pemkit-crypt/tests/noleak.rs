//! Secrets never appear in `Debug`, `Display` or an error: the password, the derived key, the decrypted octets.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod common;
use common::{core_data, data, der_of, pw, to_hex};
use pemkit_crypt::{
    CryptError, Options, Password, Prf, Unsupported, bytes_to_key, decrypt_legacy_pem,
    decrypt_pkcs8_pem, load_pem, pbkdf2,
};

/// Strings the detector must not find in any rendering: the password as text, and the hex and decimal listings of
/// the key octets.
fn leaks(rendering: &str, secrets: &[Vec<u8>]) -> bool {
    secrets.iter().any(|s| {
        let h = to_hex(s);
        let dec = s.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
        let dec2 = format!("{s:?}");
        rendering.contains(&h)
            || rendering.contains(&dec)
            || rendering.contains(&dec2)
            || rendering.to_lowercase().contains(&h)
    })
}

#[test]
fn the_detector_sees_every_rendering() {
    let secret = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
    assert!(leaks(
        "key deadbeef01020304 end",
        std::slice::from_ref(&secret)
    ));
    assert!(leaks(&format!("{secret:?}"), std::slice::from_ref(&secret)));
    assert!(leaks(
        "222, 173, 190, 239, 1, 2, 3, 4",
        std::slice::from_ref(&secret)
    ));
    assert!(!leaks("Password(<redacted>)", &[secret]));
}

#[test]
fn password_and_derived_key_redact_debug() {
    let password = Password::from("correct horse battery staple");
    let d = format!("{password:?}");
    let a = format!("{password:#?}");
    for r in [&d, &a] {
        assert!(!r.contains("correct") && !r.contains("horse"), "{r}");
        assert!(
            !r.contains(&"correct horse battery staple".len().to_string()),
            "no length either: {r}"
        );
        assert!(r.contains("redacted"));
    }
    let key = pbkdf2(Prf::HmacSha256, &password, b"salt", 2, 32).unwrap();
    let octets = key.expose().to_vec();
    for r in [format!("{key:?}"), format!("{key:#?}")] {
        assert!(!leaks(&r, std::slice::from_ref(&octets)), "{r}");
        assert!(r.contains("redacted"));
    }
    let md5key = bytes_to_key(&password, b"saltsalt", 16);
    let r = format!("{md5key:?} {md5key:#?}");
    assert!(!leaks(&r, &[md5key.expose().to_vec()]));
}

#[test]
fn decrypted_octets_and_legacy_keys_show_no_material() {
    let plain = der_of(&core_data("p256.pk8.pem"));
    let k = decrypt_pkcs8_pem(
        &data("p256.enc-aes256-sha256.pem"),
        &pw("pemkit"),
        &Options::default(),
    )
    .unwrap();
    let r = format!("{k:?} {k:#?}");
    assert!(
        !leaks(&r, std::slice::from_ref(&plain)) && !r.contains("pemkit"),
        "{r}"
    );
    let l = decrypt_legacy_pem(&data("rsa512.legacy-aes128.pem"), &pw("pemkit")).unwrap();
    let r = format!("{l:?} {l:#?}");
    assert!(r.contains("RSA PRIVATE KEY") && r.contains("octets"));
    assert!(!leaks(&r, &[l.data.expose().to_vec()]), "{r}");
    // The loaded key structs of pemkit already redact (its own no-leak suite); check through this package too.
    let key = load_pem(
        &data("rsa512.legacy-aes128.pem"),
        &pw("pemkit"),
        &Options::default(),
    )
    .unwrap();
    let r = format!("{key:?} {key:#?}");
    assert!(!leaks(&r, &[l.data.expose().to_vec()]), "{r}");
}

#[test]
fn errors_carry_no_password_key_or_input_octets() {
    let text = data("p256.enc-aes256-sha256.pem");
    let enc = der_of(&text);
    let password = "a distinctive wrong password";
    let mut errors: Vec<CryptError> = vec![
        decrypt_pkcs8_pem(&text, &pw(password), &Options::default()).unwrap_err(),
        decrypt_legacy_pem(&data("rsa512.legacy-aes128.pem"), &pw(password)).unwrap_err(),
        decrypt_legacy_pem(&data("rsa512.legacy-des3.pem"), &pw(password)).unwrap_err(),
        decrypt_pkcs8_pem(
            &data("p256.enc-des3.pem"),
            &pw(password),
            &Options::default(),
        )
        .unwrap_err(),
        decrypt_pkcs8_pem(
            &core_data("p256.pk8.pem"),
            &pw(password),
            &Options::default(),
        )
        .unwrap_err(),
        CryptError::IterationLimit {
            requested: 99,
            limit: 5,
        },
        CryptError::Unsupported(Unsupported::Pbes1),
    ];
    // Truncated and flipped inputs produce structure errors; none may echo octets.
    for n in [0, 1, 10, 40, enc.len() - 1] {
        errors.push(
            pemkit_crypt::decrypt_pkcs8(&enc[..n], &pw(password), &Options::default()).unwrap_err(),
        );
    }
    // Octets of the salt, IV and ciphertext as they appear in the file, in hex and decimal.
    let secrets = vec![
        enc[30..46].to_vec(),
        enc[enc.len() - 32..].to_vec(),
        password.as_bytes().to_vec(),
    ];
    for e in &errors {
        for r in [format!("{e}"), format!("{e:?}"), format!("{e:#?}")] {
            assert!(!leaks(&r, &secrets), "{r}");
            assert!(!r.contains("distinctive"), "{r}");
        }
    }
}

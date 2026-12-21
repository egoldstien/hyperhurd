//! Passwords come from an environment variable's name, a file or standard input, never from the command line; key
//! material is written only where `--output` says; nothing secret reaches a message.

// Test code: narrowing casts on small test values and long fixtures tables.
#![allow(clippy::pedantic)]

mod common;

use common::{bin, code, core_data, crypt_data, err, lib, out, read};

const PW: &str = "zq9-secret-passw0rd";

#[test]
fn no_option_takes_a_password_value() {
    let enc = core_data("p256.enc.pem");
    let enc = enc.to_str().unwrap();
    for args in [
        vec!["decrypt", "--password", PW, "--output", "-", enc],
        vec![
            "decrypt",
            "--password=zq9-secret-passw0rd",
            "--output",
            "-",
            enc,
        ],
        vec!["decrypt", "--passphrase", PW, "--output", "-", enc],
        vec![
            "decrypt",
            "--password-value=zq9-secret-passw0rd",
            "--output",
            "-",
            enc,
        ],
        vec!["decrypt", "-p", PW, "--output", "-", enc],
        vec!["inspect", "--password", PW, enc],
        vec![
            "convert",
            "--to",
            "der",
            "--password=zq9-secret-passw0rd",
            enc,
        ],
    ] {
        let o = bin(&args, b"", &[]);
        assert_eq!(code(&o), 2, "{args:?}");
        assert_eq!(out(&o), "", "{args:?}");
        assert!(
            !err(&o).contains(PW),
            "the password was echoed: {}",
            err(&o)
        );
        assert!(
            err(&o).contains("never accepted on the command line"),
            "{}",
            err(&o)
        );
    }
    // The three sources take a name or a file, and exactly one is required.
    for args in [
        vec!["decrypt", "--output", "-", enc],
        vec![
            "decrypt",
            "--password-env",
            "A",
            "--password-file",
            "b",
            "--output",
            "-",
            enc,
        ],
        vec![
            "decrypt",
            "--password-env",
            "A",
            "--password-stdin",
            "--output",
            "-",
            enc,
        ],
    ] {
        assert_eq!(code(&bin(&args, b"", &[])), 2, "{args:?}");
    }
    // The source code has no such flag either.
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/args.rs")).unwrap();
    assert!(!src.contains("\"--password\""), "a --password flag exists");
}

#[test]
fn password_sources_are_checked() {
    let enc = core_data("p256.enc.pem");
    let enc = enc.to_str().unwrap();
    // An unset variable, an empty one, a missing file, an empty file, and stdin used for both.
    let o = bin(
        &[
            "decrypt",
            "--password-env",
            "PK_NO_SUCH_VAR_9",
            "--output",
            "-",
            enc,
        ],
        b"",
        &[],
    );
    assert_eq!(code(&o), 2);
    let o = bin(
        &[
            "decrypt",
            "--password-env",
            "PK_EMPTY",
            "--output",
            "-",
            enc,
        ],
        b"",
        &[("PK_EMPTY", "")],
    );
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("empty"));
    assert_eq!(
        code(&bin(
            &[
                "decrypt",
                "--password-file",
                "/no/such/pw",
                "--output",
                "-",
                enc
            ],
            b"",
            &[]
        )),
        2
    );
    let s = common::Scratch::new();
    let empty = s.write("empty.txt", b"\n");
    assert_eq!(
        code(&bin(
            &[
                "decrypt",
                "--password-file",
                empty.to_str().unwrap(),
                "--output",
                "-",
                enc
            ],
            b"",
            &[]
        )),
        2
    );
    let o = bin(
        &["decrypt", "--password-stdin", "--output", "-"],
        b"pemkit\n",
        &[],
    );
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("must come from a FILE"));
    // An over-long password file or line.
    let long = s.write("long.txt", &vec![b'a'; 5000]);
    assert_eq!(
        code(&bin(
            &[
                "decrypt",
                "--password-file",
                long.to_str().unwrap(),
                "--output",
                "-",
                enc
            ],
            b"",
            &[]
        )),
        2
    );
    assert_eq!(
        code(&bin(
            &["decrypt", "--password-stdin", "--output", "-", enc],
            &vec![b'a'; 5000],
            &[]
        )),
        2
    );
}

#[test]
fn key_material_goes_only_where_output_says() {
    let enc = core_data("p256.enc.pem");
    let enc = enc.to_str().unwrap();
    let key = core_data("p256.pk8.pem");
    let key = key.to_str().unwrap();
    // No --output: refused before anything is read (exit 2) for decrypt; for convert a private key is refused.
    assert_eq!(
        code(&bin(
            &["decrypt", "--password-env", "PK_TEST_PW", enc],
            b"",
            &[("PK_TEST_PW", "pemkit")]
        )),
        2
    );
    for to in ["der", "pem", "pkcs8"] {
        let o = bin(&["convert", "--to", to, key], b"", &[]);
        assert_eq!((code(&o), o.stdout.len()), (2, 0), "{to}");
        assert!(err(&o).contains("--output"), "{to}: {}", err(&o));
    }
    // A terminal is refused even when asked for with `-`, in process: secret and binary output both.
    for args in [
        vec!["convert", "--to", "pkcs8", "--output", "-", key],
        vec!["convert", "--to", "der", "--output", "-", key],
        vec![
            "convert",
            "--to",
            "der",
            core_data("p256.pub.pem").to_str().unwrap(),
        ],
    ] {
        let (c, so, se) = lib(&args, b"", true);
        assert_eq!((c, so.len()), (2, 0), "{args:?}");
        assert!(
            String::from_utf8_lossy(&se).contains("terminal"),
            "{args:?}"
        );
    }
    // Public text may go to a terminal.
    let (c, so, _) = lib(
        &[
            "convert",
            "--to",
            "pem",
            core_data("p256.pub.pem").to_str().unwrap(),
        ],
        b"",
        true,
    );
    assert_eq!(c, 0);
    assert_ne!(so, Vec::<u8>::new());
    // inspect and fingerprint never print key material, even for a private key.
    let (_, so, _) = lib(&["inspect", key], b"", true);
    let text = read(&core_data("p256.pk8.pem"));
    let body: Vec<&str> = text.lines().filter(|l| !l.starts_with("---")).collect();
    for l in &body {
        assert!(!String::from_utf8_lossy(&so).contains(&l[..16]));
    }
}

#[test]
fn an_output_file_is_new_owner_only_and_never_replaced() {
    let s = common::Scratch::new();
    let enc = core_data("p256.enc.pem");
    let dest = s.path("key.pem");
    let args = [
        "decrypt",
        "--password-env",
        "PK_TEST_PW",
        "--output",
        dest.to_str().unwrap(),
        enc.to_str().unwrap(),
    ];
    let o = bin(&args, b"", &[("PK_TEST_PW", "pemkit")]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // A second run does not overwrite it, and the first content is intact.
    let before = std::fs::read(&dest).unwrap();
    let o = bin(&args, b"", &[("PK_TEST_PW", "pemkit")]);
    assert_eq!(code(&o), 2);
    assert_eq!(std::fs::read(&dest).unwrap(), before);
    // A failed decryption leaves no file behind.
    let dest2 = s.path("none.pem");
    let args2 = [
        "decrypt",
        "--password-env",
        "PK_TEST_PW",
        "--output",
        dest2.to_str().unwrap(),
        enc.to_str().unwrap(),
    ];
    let o = bin(&args2, b"", &[("PK_TEST_PW", PW)]);
    assert_eq!(code(&o), 1);
    assert!(!dest2.exists());
}

#[test]
fn no_message_carries_a_password_or_key_octets() {
    // Every command over every fixture with the wrong password in the environment: stdout and stderr (apart from
    // the one command whose job is to print a key) never contain the password or a run of the key's base64.
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(core_data(""))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    files.extend(
        std::fs::read_dir(crypt_data(""))
            .unwrap()
            .flatten()
            .map(|e| e.path()),
    );
    assert!(files.len() > 30);
    for f in files {
        let text = read(&f);
        let windows: Vec<&str> = text
            .lines()
            .filter(|l| !l.starts_with("---") && !l.contains(':') && l.len() >= 40)
            .map(|l| &l[4..24])
            .collect();
        for sub in ["inspect", "check", "fingerprint"] {
            let (_, so, se) = lib(&[sub, f.to_str().unwrap()], b"", false);
            let all = format!(
                "{}{}",
                String::from_utf8_lossy(&so),
                String::from_utf8_lossy(&se)
            );
            for w in &windows {
                assert!(!all.contains(w), "{sub} {} printed key text", f.display());
            }
        }
        let s = common::Scratch::new();
        let dest = s.path("x.pem");
        let o = bin(
            &[
                "decrypt",
                "--password-env",
                "PK_TEST_PW",
                "--output",
                dest.to_str().unwrap(),
                f.to_str().unwrap(),
            ],
            b"",
            &[("PK_TEST_PW", PW)],
        );
        let all = format!("{}{}", out(&o), err(&o));
        assert!(!all.contains(PW), "{}", f.display());
        assert!(
            code(&o) == 1 || code(&o) == 2,
            "{}: {}",
            f.display(),
            code(&o)
        );
        assert!(!dest.exists(), "{}", f.display());
    }
}

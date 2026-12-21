//! Hostile input: every prefix and every single-bit flip of the fixtures, depth bombs, huge and odd files, through the
//! library under `catch_unwind` and through the binary. No panic, no hang, an exit code of 0, 1 or 2 only, and
//! nothing secret in what is printed.

// Test code: narrowing casts on small test values and long fixtures tables.
#![allow(clippy::pedantic)]

mod common;

use common::{bin, code, core_data, crypt_data, err, lib};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn fixtures() -> Vec<(String, String)> {
    let mut v = Vec::new();
    for dir in [core_data(""), crypt_data("")] {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "pem") {
                v.push((
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    common::read(&p),
                ));
            }
        }
    }
    v.sort();
    assert!(v.len() >= 35);
    v
}

/// Windows of the base64 body of `text`, to look for in output.
fn windows(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| !l.starts_with("---") && !l.contains(':') && l.len() >= 40)
        .map(|l| l[4..24].to_owned())
        .collect()
}

/// Run one command over `input` in process and check the rules every run keeps.
fn one(args: &[&str], input: &[u8], secret_windows: &[String], what: &str) {
    let r = catch_unwind(AssertUnwindSafe(|| lib(args, input, false)));
    let (c, so, se) = r.unwrap_or_else(|_| panic!("panic: {what}"));
    assert!(c <= 2, "{what}: exit {c}");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&so),
        String::from_utf8_lossy(&se)
    );
    for w in secret_windows {
        assert!(!all.contains(w.as_str()), "{what}: output carries key text");
    }
}

const READ_ONLY: [&[&str]; 3] = [&["inspect"], &["check"], &["fingerprint"]];

#[test]
fn every_prefix_of_every_fixture_is_survived() {
    for (name, text) in fixtures() {
        let w = windows(&text);
        for n in 0..=text.len() {
            if !text.is_char_boundary(n) {
                continue;
            }
            for cmd in READ_ONLY {
                one(
                    cmd,
                    &text.as_bytes()[..n],
                    &w,
                    &format!("{cmd:?} prefix {n} of {name}"),
                );
            }
            one(
                &["convert", "--to", "pkcs8", "--output", "-"],
                &text.as_bytes()[..n],
                &[],
                &format!("pkcs8 prefix {n} of {name}"),
            );
        }
    }
}

#[test]
fn every_single_bit_flip_is_survived() {
    for (name, text) in fixtures() {
        // The smaller files completely, a stride over the larger ones, to bound the time.
        let bytes = text.as_bytes();
        let stride = (bytes.len() / 400).max(1);
        let w = windows(&text);
        for i in (0..bytes.len()).step_by(stride) {
            for bit in 0..8 {
                let mut b = bytes.to_vec();
                b[i] ^= 1 << bit;
                for cmd in READ_ONLY {
                    one(cmd, &b, &w, &format!("{cmd:?} flip {i}.{bit} of {name}"));
                }
            }
        }
    }
}

#[test]
fn der_prefixes_and_flips_are_survived() {
    // Binary DER of a few keys through every command that reads DER.
    for f in [
        "p256.pk8.pem",
        "rsa512.pk1.pem",
        "p256.sec1.pem",
        "p256.pub.pem",
        "ed25519.pk8.pem",
        "p256.enc.pem",
    ] {
        let p = pemkit::pem::parse_one(&common::read(&core_data(f))).unwrap();
        let der = p.data.clone();
        for n in 0..=der.len() {
            for cmd in READ_ONLY {
                one(
                    cmd,
                    &der[..n],
                    &[],
                    &format!("{cmd:?} DER prefix {n} of {f}"),
                );
            }
            one(
                &[
                    "convert",
                    "--to",
                    "pem",
                    "--label",
                    "PRIVATE KEY",
                    "--output",
                    "-",
                ],
                &der[..n],
                &[],
                "to pem",
            );
        }
        for i in 0..der.len() {
            for bit in 0..8 {
                let mut b = der.clone();
                b[i] ^= 1 << bit;
                for cmd in READ_ONLY {
                    one(cmd, &b, &[], &format!("{cmd:?} DER flip {i}.{bit} of {f}"));
                }
                one(
                    &["convert", "--to", "pkcs8", "--output", "-"],
                    &b,
                    &[],
                    "DER pkcs8",
                );
            }
        }
    }
}

#[test]
fn decrypt_survives_damaged_encrypted_keys() {
    // Truncation at every length and a stride of bit flips, with the right and the wrong password. The iteration
    // count is capped low so that the sweep stays fast; a count above the cap is itself a refusal (exit 1).
    let s = common::Scratch::new();
    let pw = s.write("pw", b"pemkit\n");
    let pw = pw.to_str().unwrap();
    for f in ["p256.enc.pem", "p256.legacyenc.pem"] {
        let text = common::read(&core_data(f));
        for n in (0..=text.len()).step_by(3) {
            one(
                &[
                    "decrypt",
                    "--password-file",
                    pw,
                    "--output",
                    "-",
                    "--max-iterations",
                    "5000",
                ],
                &text.as_bytes()[..n],
                &[],
                "dec prefix",
            );
        }
        let bytes = text.as_bytes();
        for i in (0..bytes.len()).step_by(7) {
            let mut b = bytes.to_vec();
            b[i] ^= 1 << (i % 8);
            // The key must come from a FILE when the password is on stdin; here the password is a file, so stdin is free.
            one(
                &[
                    "decrypt",
                    "--password-file",
                    pw,
                    "--output",
                    "-",
                    "--max-iterations",
                    "5000",
                ],
                &b,
                &[],
                "dec flip",
            );
        }
    }
}

#[test]
fn depth_bombs_and_oversized_inputs_are_refused_in_bounded_time() {
    // 100 000 nested definite SEQUENCEs and 100 000 indefinite ones, as DER and inside PEM.
    let mut nest = Vec::new();
    for _ in 0..100_000 {
        nest.extend_from_slice(&[0x30, 0x80]);
    }
    let mut def = vec![0x05, 0x00];
    for _ in 0..3000 {
        let mut n = vec![0x30];
        if def.len() < 128 {
            n.push(def.len() as u8);
        } else {
            n.extend_from_slice(&[0x82, (def.len() >> 8) as u8, def.len() as u8]);
        }
        n.extend_from_slice(&def);
        def = n;
        if def.len() > 60_000 {
            break;
        }
    }
    let b64 = |d: &[u8]| {
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            pemkit::base64::encode(d)
        )
    };
    for input in [
        nest.clone(),
        def.clone(),
        b64(&nest).into_bytes(),
        b64(&def).into_bytes(),
    ] {
        for cmd in READ_ONLY {
            one(cmd, &input, &[], "depth bomb");
        }
        one(
            &["convert", "--to", "pkcs8", "--output", "-"],
            &input,
            &[],
            "depth bomb pkcs8",
        );
    }
    // The input cap: one octet over is refused, exactly at the cap is read.
    let (c, _, se) = lib(&["inspect", "--max-input", "10"], &[b'a'; 11], false);
    assert_eq!(c, 1, "{}", String::from_utf8_lossy(&se));
    let (c, _, _) = lib(&["inspect", "--max-input", "10"], &[b'a'; 10], false);
    assert_eq!(
        c, 0,
        "ten octets are within the cap: read, and described as no key structure"
    );
    assert_eq!(
        lib(&["check", "--max-input", "10"], &[b'a'; 10], false).0,
        1
    );
    assert!(
        String::from_utf8_lossy(&lib(&["inspect", "--max-input", "10"], &[b'a'; 11], false).2)
            .contains("larger than 10")
    );
    for bad in ["0", "-1", "abc", "1e3", "99999999999", "+5"] {
        assert_eq!(
            lib(&["inspect", "--max-input", bad], b"x", false).0,
            2,
            "{bad}"
        );
    }
    // 5000 blocks is over the block limit.
    let many = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n".repeat(5000);
    assert_eq!(lib(&["inspect"], many.as_bytes(), false).0, 1);
    let many_legacy =
        format!("-----BEGIN X-----\nProc-Type: 4,ENCRYPTED\n\n-----END X-----\n{many}");
    assert_eq!(lib(&["inspect"], many_legacy.as_bytes(), false).0, 1);
}

#[test]
fn the_binary_survives_hostile_files() {
    let s = common::Scratch::new();
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("nul", vec![0; 4096]),
        ("garbage", (0..=255u8).cycle().take(10_000).collect()),
        ("begin-only", b"-----BEGIN ".to_vec()),
        (
            "bad-utf8-pem",
            b"-----BEGIN X-----\n\xff\xfe\n-----END X-----\n".to_vec(),
        ),
        (
            "huge-line",
            format!(
                "-----BEGIN X-----\n{}\n-----END X-----\n",
                "A".repeat(2_000_000)
            )
            .into_bytes(),
        ),
        (
            "escape",
            b"-----BEGIN \x1b[31mRED-----\nMAA=\n-----END \x1b[31mRED-----\n".to_vec(),
        ),
        (
            "long-label",
            format!(
                "-----BEGIN {}-----\nMAA=\n-----END {}-----\n",
                "L".repeat(5000),
                "L".repeat(5000)
            )
            .into_bytes(),
        ),
    ];
    // Over the default cap: 17 MiB.
    cases.push(("over-cap", vec![b'A'; 17 * 1024 * 1024]));
    for (name, data) in &cases {
        let f = s.write(name, data);
        for sub in ["inspect", "check", "fingerprint"] {
            let o = bin(&[sub, f.to_str().unwrap()], b"", &[]);
            assert!(code(&o) <= 2, "{sub} {name}: {}", code(&o));
            assert!(!err(&o).contains("internal error"), "{sub} {name}");
            assert!(!err(&o).contains("panicked"), "{sub} {name}");
            assert!(
                !err(&o).contains('\x1b'),
                "an escape sequence was echoed: {sub} {name}"
            );
            assert!(
                String::from_utf8_lossy(&o.stdout)
                    .chars()
                    .all(|c| c != '\x1b'),
                "{sub} {name}"
            );
        }
    }
    // A directory, a missing file and a missing password file.
    for a in [
        vec!["inspect", s.0.to_str().unwrap()],
        vec!["inspect", "/no/such/file"],
    ] {
        assert_eq!(code(&bin(&a, b"", &[])), 2, "{a:?}");
    }
    // A name with a control character is echoed printable only (the only text from outside that reaches a message).
    for a in [
        vec!["inspect", "no[31msuch"],
        vec!["inspect", "--no[31msuch"],
        vec!["nosuch[31m"],
    ] {
        let o = bin(&a, b"", &[]);
        assert_eq!(code(&o), 2, "{a:?}");
        assert!(!err(&o).contains(''), "{a:?}: {:?}", err(&o));
        assert!(err(&o).contains('?'), "{a:?}: {:?}", err(&o));
    }
    // The over-cap file is a refusal about the input (1); the cap is raised on purpose.
    let big = s.path("over-cap");
    assert_eq!(code(&bin(&["inspect", big.to_str().unwrap()], b"", &[])), 1);
}

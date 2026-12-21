//! Hostile input: the commands must never panic, never print a control character, never exceed their output
//! bound and never echo a private key. The sweeps run every command on every truncation and on bit flips of the
//! fixtures under `catch_unwind`; the binary is run on hostile files in a second test.

mod common;

use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::{Command, Stdio};

use common::{all_der, cli, der_len, fixture, is_clean, pem, wrap};

/// Run one command line on `input` and check what every run must satisfy.
fn check(args: &[&str], input: &[u8], what: &str) {
    let r = catch_unwind(AssertUnwindSafe(|| cli(args, input)));
    let Ok((status, out, err)) = r else {
        panic!("{what}: {args:?} panicked");
    };
    assert!(
        status == 0 || status == 1,
        "{what}: {args:?} exited {status}"
    );
    assert!(
        is_clean(&out) && is_clean(&err),
        "{what}: {args:?} printed a control character"
    );
    assert!(
        out.len() <= x509kit_cli::out::MAX_OUTPUT + 64,
        "{what}: {args:?} printed {} octets",
        out.len()
    );
}

const COMMANDS: &[&[&str]] = &[
    &["dump", "--der"],
    &[
        "dump",
        "--der",
        "--policy",
        "lenient",
        "--teletex",
        "latin1",
    ],
    &["lint", "--der"],
    &["lint", "--der", "--json", "--policy", "lenient"],
    &["names", "--der", "--policy", "lenient"],
    &["crl", "--der"],
    &["crl", "--der", "--policy", "lenient"],
];

#[test]
fn every_truncation_of_every_fixture_is_survived() {
    let mut runs = 0usize;
    for (label, der) in all_der() {
        // Every length for the small fixtures; a stride for the larger ones, always including the last octets.
        let step = if der.len() <= 1200 { 1 } else { 7 };
        let mut cut = 0;
        while cut < der.len() {
            for args in COMMANDS {
                check(args, &der[..cut], &format!("{label} cut at {cut}"));
                runs += 1;
            }
            cut += step;
        }
    }
    assert!(runs > 20_000, "only {runs} runs");
}

#[test]
fn bit_flips_of_the_fixtures_are_survived() {
    let mut runs = 0usize;
    for (label, der) in all_der() {
        let bits = der.len() * 8;
        let step = if bits <= 4000 { 1 } else { 13 };
        let mut bit = 0;
        while bit < bits {
            let mut mutated = der.clone();
            mutated[bit / 8] ^= 1 << (bit % 8);
            // Two commands per mutation keep the sweep affordable; the truncation sweep runs all seven.
            check(COMMANDS[1], &mutated, &format!("{label} bit {bit}"));
            check(COMMANDS[5], &mutated, &format!("{label} bit {bit}"));
            runs += 2;
            bit += step;
        }
    }
    assert!(runs > 50_000, "only {runs} runs");
}

#[test]
fn a_flipped_octet_in_pem_form_is_survived() {
    let der = fixture("ec_full.der");
    let text = pem("CERTIFICATE", &der).into_bytes();
    for i in 0..text.len() {
        let mut m = text.clone();
        m[i] ^= 0x20;
        check(&["dump"], &m, &format!("pem octet {i}"));
        check(&["lint", "--json"], &m, &format!("pem octet {i}"));
    }
}

#[test]
fn a_private_key_block_is_refused_without_being_decoded() {
    // The body is a recognisable run of base64 that decodes to a marker string: if any output holds the marker
    // or the base64 text, the block was decoded or echoed.
    let secret = b"SECRET-KEY-MATERIAL-0123456789-SECRET-KEY-MATERIAL";
    let der_cert = fixture("ed25519.der");
    for label in [
        "PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
    ] {
        let key = pem(label, secret);
        let body: String = key.lines().nth(1).unwrap().to_owned();
        // The key alone, and the key after a certificate that would otherwise be displayed.
        let mixed = format!("{}{key}", pem("CERTIFICATE", &der_cert));
        for (input, name) in [
            (key.as_str(), "alone"),
            (mixed.as_str(), "after a certificate"),
        ] {
            for args in [
                &["dump"][..],
                &["lint"],
                &["names"],
                &["crl"],
                &["dump", "--pem"],
            ] {
                let (status, out, err) = cli(args, input.as_bytes());
                assert_eq!(status, 1, "{label} {name} {args:?}");
                assert!(out.is_empty(), "{label} {name} {args:?}: printed {out}");
                assert!(err.contains("PRIVATE KEY"), "{err}");
                for text in [&out, &err] {
                    assert!(
                        !text.contains(&body) && !text.contains("SECRET"),
                        "{label}: echoed"
                    );
                }
            }
        }
    }
}

#[test]
fn input_over_16_mib_is_refused() {
    let big = vec![0u8; (16 << 20) + 1];
    let (status, out, err) = cli(&["dump", "--der"], &big);
    assert_eq!(status, 1);
    assert_eq!(out, "");
    assert!(err.contains("larger than"), "{err}");
    // Exactly 16 MiB is read (and then refused by the DER reader for what it is).
    let at_limit = vec![0u8; 16 << 20];
    let (status, _, err) = cli(&["dump", "--der"], &at_limit);
    assert_eq!(status, 1);
    assert!(!err.contains("larger than"), "{err}");
}

#[test]
fn many_pem_blocks_are_bounded() {
    let der = fixture("ed25519.der");
    let one = pem("CERTIFICATE", &der);
    let text = one.repeat(100);
    let (status, out, err) = cli(&["names"], text.as_bytes());
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out.matches("Certificate ").count(),
        x509kit_cli::input::MAX_OBJECTS
    );
    assert!(err.contains("36 further"), "{err}");
    // More blocks than pemkit reads at all is a refused input, not a crash.
    let (status, _, err) = cli(&["names"], one.repeat(5000).as_bytes());
    assert_eq!(status, 1);
    assert!(err.contains("malformed PEM"), "{err}");
}

#[test]
fn other_blocks_are_skipped_with_a_note() {
    let text = format!(
        "{}{}",
        pem("CERTIFICATE REQUEST", &[0x30, 0x00]),
        pem("CERTIFICATE", &fixture("ed25519.der"))
    );
    let (status, out, err) = cli(&["names"], text.as_bytes());
    assert_eq!(status, 0, "{err}");
    assert!(out.contains("Subject: CN=Ed Test"));
    assert!(
        err.contains("skipped a `CERTIFICATE REQUEST` block"),
        "{err}"
    );
    let (status, _, err) = cli(&["crl"], text.as_bytes());
    assert_eq!(status, 1);
    assert!(err.contains("no X509 CRL block"), "{err}");
}

#[test]
fn a_control_character_in_a_name_cannot_reach_the_terminal() {
    // The dNSName `ed.example.com` of the fixture with its `x` replaced by ESC: still an IA5String, so it is
    // read and displayed, and the escape must not come out raw.
    let mut der = fixture("ed25519.der");
    let at = der
        .windows(14)
        .position(|w| w == b"ed.example.com")
        .unwrap();
    der[at + 4] = 0x1b;
    der[at + 5] = b'[';
    let (status, out, _) = cli(&["dump"], &der);
    assert_eq!(status, 0);
    assert!(is_clean(&out));
    assert!(out.contains("DNS:ed.e\\u{1B}[mple.com"), "{out}");
    let (_, json, _) = cli(&["lint", "--json"], &der);
    assert!(is_clean(&json));
}

/// The Ed25519 fixture with its extensions replaced by one subjectAltName whose `GeneralNames` content is `names`.
fn with_san(names: &[u8]) -> Vec<u8> {
    let template = fixture("ed25519.der");
    let san = wrap(0x04, &wrap(0x30, names));
    let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
    ext.extend(&san);
    let exts = wrap(0xa3, &wrap(0x30, &wrap(0x30, &ext)));
    // The fixture is `30 82 01 40` (outer) then `30 81 f3` (tbsCertificate); its extensions field starts at `a3 6e`.
    let ext_start = template.windows(2).position(|w| w == [0xa3, 0x6e]).unwrap();
    let mut tbs_inner = template[7..ext_start].to_vec();
    tbs_inner.extend(&exts);
    let mut body = wrap(0x30, &tbs_inner);
    body.extend([0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    body.extend([0x03, 0x41, 0x00]);
    body.extend([0u8; 64]);
    wrap(0x30, &body)
}

#[test]
fn a_huge_name_is_cut() {
    // A 100 000 octet IA5String dNSName: the displayed value is bounded.
    let mut name = vec![0x82];
    name.extend(der_len(100_000));
    name.extend(vec![b'a'; 100_000]);
    let (status, out, err) = cli(&["names"], &with_san(&name));
    assert_eq!(status, 0, "{err}");
    assert!(out.len() < 4096, "{} octets", out.len());
    assert!(out.contains("...(+"), "{out}");
}

#[test]
fn a_long_list_of_names_is_capped() {
    let mut names = Vec::new();
    for i in 0..300 {
        names.extend(wrap(0x82, format!("h{i}.example").as_bytes()));
    }
    let (status, out, err) = cli(&["names"], &with_san(&names));
    assert_eq!(status, 0, "{err}");
    assert_eq!(out.matches("DNS:").count(), x509kit_cli::out::MAX_ITEMS);
    assert!(out.contains("... 44 more not shown"), "{out}");
    // Exactly the cap is not cut.
    let mut names = Vec::new();
    for i in 0..x509kit_cli::out::MAX_ITEMS {
        names.extend(wrap(0x82, format!("h{i}.example").as_bytes()));
    }
    let (_, out, _) = cli(&["names"], &with_san(&names));
    assert_eq!(out.matches("DNS:").count(), x509kit_cli::out::MAX_ITEMS);
    assert!(!out.contains("not shown"));
}

fn binary(args: &[&str], stdin: &[u8]) -> (Option<i32>, Vec<u8>, Vec<u8>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_x509kit"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn x509kit");
    let mut stdin_pipe = child.stdin.take().unwrap();
    let data = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin_pipe.write_all(&data);
    });
    let output = child.wait_with_output().expect("wait");
    let _ = writer.join();
    (output.status.code(), output.stdout, output.stderr)
}

#[test]
fn the_binary_survives_hostile_files_and_reports_documented_exit_codes() {
    let dir = std::env::temp_dir().join(format!("x509kit-cli-hostile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let good = fixture("ec_full.der");
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), Vec::new()),
        ("zeros".into(), vec![0; 4096]),
        ("ff".into(), vec![0xff; 4096]),
        (
            "deep".into(),
            [[0x30, 0x80].repeat(50_000), [0, 0].repeat(50_000)].concat(),
        ),
        (
            "long-length".into(),
            vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 1, 2, 3],
        ),
        (
            "pem-garbage".into(),
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".to_vec(),
        ),
        (
            "pem-no-end".into(),
            b"-----BEGIN CERTIFICATE-----\nAAAA\n".to_vec(),
        ),
        (
            "utf16".into(),
            "-----BEGIN CERTIFICATE-----"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        ),
        ("truncated".into(), good[..good.len() / 2].to_vec()),
        ("trailing".into(), [good.clone(), vec![0; 10]].concat()),
    ];
    for i in (0..good.len()).step_by(11) {
        let mut m = good.clone();
        m[i] ^= 0x80;
        cases.push((format!("flip{i}"), m));
    }
    for (name, data) in &cases {
        let path = dir.join(name);
        std::fs::write(&path, data).unwrap();
        for command in ["dump", "lint", "crl", "names"] {
            let (code, out, err) = binary(&[command, path.to_str().unwrap()], b"");
            assert!(
                matches!(code, Some(0 | 1)),
                "{name} {command}: exit {code:?}"
            );
            assert!(
                !String::from_utf8_lossy(&err).contains("panicked"),
                "{name} {command}"
            );
            assert!(out.len() <= x509kit_cli::out::MAX_OUTPUT + 64);
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_binary_reads_standard_input_and_reports_usage_errors() {
    let der = fixture("ed25519.der");
    let (code, out, _) = binary(&["names", "-"], &der);
    assert_eq!(code, Some(0));
    assert!(String::from_utf8_lossy(&out).contains("Subject: CN=Ed Test"));
    let (code, out, _) = binary(&["lint"], &der);
    assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&out));
    let (code, _, err) = binary(&["frobnicate"], b"");
    assert_eq!(code, Some(2));
    assert!(String::from_utf8_lossy(&err).contains("unknown command"));
    let (code, _, _) = binary(&[], b"");
    assert_eq!(code, Some(2));
    let (code, out, _) = binary(&["--help"], b"");
    assert_eq!(code, Some(0));
    assert!(String::from_utf8_lossy(&out).starts_with("usage: x509kit"));
    let (code, _, err) = binary(&["dump", "/no/such/file/at/all.pem"], b"");
    assert_eq!(code, Some(1));
    assert!(String::from_utf8_lossy(&err).contains("cannot read the input"));
}

#[test]
fn every_fixture_is_displayed_or_refused_with_status_zero_or_one() {
    for (label, der) in all_der() {
        for args in [
            &["dump", "--der", "--policy", "lenient"][..],
            &["crl", "--der", "--policy", "lenient"],
        ] {
            let (status, out, _) = cli(args, &der);
            assert!(status == 0 || status == 1, "{label}");
            assert_eq!(status == 0, !out.is_empty(), "{label} {args:?}");
        }
    }
}

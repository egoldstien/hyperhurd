//! Golden outputs: the exact text of each command on fixtures of the core crate. Set `X509KIT_BLESS=1` to rewrite
//! the files under `tests/golden`, then read the diff: a golden file is evidence only when someone read it, and
//! `oracle.rs` checks the same displays against the recorded OpenSSL output.

mod common;

use common::{cli, fixture, is_clean};

fn golden(name: &str, actual: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("X509KIT_BLESS").is_some() {
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .replace("\r\n", "\n");
    assert_eq!(actual, want, "{name} differs from its golden file");
}

fn stdout_of(args: &[&str], fixture_name: &str) -> String {
    let (status, out, err) = cli(args, &fixture(fixture_name));
    assert_eq!(status, 0, "stderr: {err}");
    assert!(err.is_empty(), "stderr: {err}");
    assert!(is_clean(&out));
    out
}

#[test]
fn dump_of_an_ed25519_certificate_is_the_golden_text() {
    golden("dump_ed25519.txt", &stdout_of(&["dump"], "ed25519.der"));
}

#[test]
fn dump_of_a_certificate_with_every_extension_is_the_golden_text() {
    golden("dump_ec_full.txt", &stdout_of(&["dump"], "ec_full.der"));
}

#[test]
fn dump_of_an_rsa_certificate_is_the_golden_text() {
    golden("dump_rsa1024.txt", &stdout_of(&["dump"], "rsa1024.der"));
}

#[test]
fn crl_of_a_delta_crl_is_the_golden_text() {
    golden("crl_delta.txt", &stdout_of(&["crl"], "crl_delta.der"));
}

#[test]
fn names_of_a_multi_valued_name_is_the_golden_text() {
    golden("names_multi.txt", &stdout_of(&["names"], "multi.der"));
}

#[test]
fn names_lists_the_subject_alternative_names() {
    golden("names_ec_full.txt", &stdout_of(&["names"], "ec_full.der"));
}

#[test]
fn lint_text_is_the_golden_text() {
    let (status, out, _) = cli(&["lint"], &fixture("ed25519.der"));
    assert_eq!(status, 1, "a CA without keyUsage is a MUST finding");
    golden("lint_ed25519.txt", &out);
}

#[test]
fn lint_json_is_the_golden_text() {
    let (status, out, _) = cli(&["lint", "--json"], &fixture("ed25519.der"));
    assert_eq!(status, 1);
    golden("lint_ed25519.json", &out);
}

#[test]
fn teletex_latin1_changes_the_rendering_of_a_teletex_name() {
    let der = fixture("more_legacy_names.der");
    let (s1, hex, _) = cli(&["names", "--policy", "lenient"], &der);
    let (s2, latin, _) = cli(
        &["names", "--policy", "lenient", "--teletex", "latin1"],
        &der,
    );
    assert_eq!((s1, s2), (0, 0));
    assert_ne!(
        hex, latin,
        "the Latin-1 option must change a TeletexString value"
    );
    golden("names_legacy_hex.txt", &hex);
    golden("names_legacy_latin1.txt", &latin);
}

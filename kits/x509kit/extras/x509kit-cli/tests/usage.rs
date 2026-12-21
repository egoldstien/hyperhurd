//! Arguments, exit codes, the lint's waivers and report formats, and the bounds of the output type.

mod common;

use common::{cli, crl_with_entries, fixture, is_clean, pem};
use x509kit_cli::out::{Out, clip, colon_hex, sanitise};

#[test]
fn usage_errors_exit_two_and_name_the_problem() {
    let der = fixture("ed25519.der");
    for (args, needle) in [
        (vec![], "no command"),
        (vec!["nope"], "unknown command"),
        (vec!["dump", "--frob"], "unknown option"),
        (vec!["dump", "--json"], "unknown option"),
        (vec!["lint", "--teletex", "hex"], "unknown option"),
        (vec!["dump", "--policy"], "needs strict or lenient"),
        (vec!["dump", "--policy", "sloppy"], "unknown policy"),
        (vec!["dump", "--teletex", "ebcdic"], "unknown teletex mode"),
        (vec!["dump", "--pem", "--der"], "at most one"),
        (vec!["dump", "a", "b"], "more than one input file"),
        (
            vec!["lint", "--waive", "no-such-finding"],
            "unknown finding",
        ),
        (vec!["lint", "--waive"], "needs a comma separated list"),
        (vec!["dump", "--pem=yes"], "takes no value"),
    ] {
        let (status, out, err) = cli(&args, &der);
        assert_eq!(status, 2, "{args:?}");
        assert!(out.is_empty(), "{args:?}");
        assert!(err.contains(needle), "{args:?}: {err}");
    }
}

#[test]
fn help_and_version_exit_zero() {
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["help"],
        vec!["dump", "--help"],
    ] {
        let (status, out, _) = cli(&args, b"");
        assert_eq!(status, 0);
        assert!(out.starts_with("usage: x509kit"));
        assert!(out.contains("exit status"));
    }
    let (status, out, _) = cli(&["--version"], b"");
    assert_eq!(status, 0);
    assert!(out.starts_with("x509kit 0."));
}

#[test]
fn options_may_take_their_value_after_an_equals_sign_and_double_dash_ends_options() {
    let der = fixture("ed25519.der");
    let (status, out, _) = cli(
        &["names", "--policy=lenient", "--teletex=latin1", "--der"],
        &der,
    );
    assert_eq!(status, 0);
    assert!(out.contains("CN=Ed Test"));
    // After `--` a word that looks like an option is a file name: here one that does not exist.
    let (status, _, err) = cli(&["names", "--", "--pem"], &der);
    assert_eq!(status, 1);
    assert!(err.contains("cannot read the input"), "{err}");
    // Without it the same word is the option, and the input is read from standard input.
    let (status, out, _) = cli(&["names", "--pem"], pem("CERTIFICATE", &der).as_bytes());
    assert_eq!(status, 0, "{out}");
}

#[test]
fn lint_exits_one_on_a_must_finding_and_zero_otherwise() {
    let ca_without_key_usage = fixture("ed25519.der");
    let (status, out, _) = cli(&["lint"], &ca_without_key_usage);
    assert_eq!(status, 1);
    assert!(
        out.contains("ca-without-key-usage MUST RFC 5280 4.2.1.3"),
        "{out}"
    );
    // A certificate with no MUST finding exits 0 even when SHOULD findings remain: find one among the fixtures.
    let mut clean = 0;
    let mut should_only = 0;
    for (label, der) in common::all_der() {
        let (status, out, _) = cli(&["lint", "--der", "--policy", "lenient"], &der);
        if status == 0 && out.contains("no findings") {
            clean += 1;
        } else if status == 0 {
            assert!(out.contains(" SHOULD "), "{label}: {out}");
            assert!(!out.contains(" MUST "), "{label}: {out}");
            should_only += 1;
        } else {
            assert!(out.contains(" MUST ") || out.is_empty(), "{label}: {out}");
        }
    }
    assert!(clean + should_only > 0, "no fixture without a MUST finding");
}

#[test]
fn waiving_the_finding_makes_lint_exit_zero_and_reports_the_waiver() {
    let der = fixture("ed25519.der");
    let (status, out, _) = cli(&["lint", "--waive", "ca-without-key-usage"], &der);
    assert_eq!(status, 0, "{out}");
    assert!(out.contains("ca-without-key-usage waived"), "{out}");
    assert!(!out.contains("MUST"), "{out}");
    let (status, out, _) = cli(
        &[
            "lint",
            "--waive",
            "serial-too-long,ca-without-key-usage",
            "--json",
        ],
        &der,
    );
    assert_eq!(status, 0);
    assert!(
        out.contains("\"must\":0") && out.contains("\"waived\":[\"ca-without-key-usage\"]"),
        "{out}"
    );
    // Waiving an unrelated finding changes nothing.
    let (status, _, _) = cli(&["lint", "--waive", "serial-too-long"], &der);
    assert_eq!(status, 1);
}

#[test]
fn lint_json_has_the_documented_shape() {
    let der = fixture("ed25519.der");
    let text = format!(
        "{}{}",
        pem("CERTIFICATE", &der),
        pem("CERTIFICATE", &fixture("ec_full.der"))
    );
    let (status, out, _) = cli(&["lint", "--json"], text.as_bytes());
    assert_eq!(status, 1);
    assert!(
        out.starts_with(
            "[{\"certificate\":1,\"must\":1,\"findings\":[{\"id\":\"ca-without-key-usage\""
        ),
        "{out}"
    );
    assert!(out.contains("},{\"certificate\":2,"), "{out}");
    assert!(out.ends_with("]\n"));
    assert_eq!(out.matches('{').count(), out.matches('}').count());
    assert_eq!(out.matches('[').count(), out.matches(']').count());
}

#[test]
fn json_strings_are_escaped() {
    use x509kit_cli::lintcmd::json_string;
    assert_eq!(
        json_string("a\"b\\c\nd\te\u{1}"),
        "\"a\\\"b\\\\c\\nd\\te\\u0001\""
    );
    assert_eq!(json_string("plain"), "\"plain\"");
}

#[test]
fn several_certificates_in_one_pem_text_are_all_displayed() {
    let text = format!(
        "{}{}",
        pem("CERTIFICATE", &fixture("ed25519.der")),
        pem("CERTIFICATE", &fixture("rsa1024.der"))
    );
    let (status, out, err) = cli(&["names"], text.as_bytes());
    assert_eq!((status, err.as_str()), (0, ""));
    assert!(
        out.contains("Certificate 1 of 2:") && out.contains("Certificate 2 of 2:"),
        "{out}"
    );
    // One bad object among good ones: the others are shown and the status is 1.
    let bad = format!(
        "{}{}",
        pem("CERTIFICATE", &[0x30, 0x00]),
        pem("CERTIFICATE", &fixture("ed25519.der"))
    );
    let (status, out, err) = cli(&["names"], bad.as_bytes());
    assert_eq!(status, 1);
    assert!(out.contains("Certificate 2 of 2:"), "{out}");
    assert!(err.contains("object 1:"), "{err}");
}

#[test]
fn pem_and_der_inputs_give_the_same_display() {
    let der = fixture("ec_full.der");
    let (s1, from_der, _) = cli(&["dump"], &der);
    let (s2, from_pem, _) = cli(&["dump", "--pem"], pem("CERTIFICATE", &der).as_bytes());
    let (s3, auto, _) = cli(&["dump"], pem("CERTIFICATE", &der).as_bytes());
    assert_eq!((s1, s2, s3), (0, 0, 0));
    assert_eq!(from_der, from_pem);
    assert_eq!(from_der, auto);
    // `--pem` on binary input and `--der` on text are errors, not guesses.
    let (status, _, err) = cli(&["dump", "--pem"], &der);
    assert_eq!(status, 1, "{err}");
    let (status, _, _) = cli(&["dump", "--der"], pem("CERTIFICATE", &der).as_bytes());
    assert_eq!(status, 1);
}

#[test]
fn an_unknown_extension_is_its_identifier_and_length_only() {
    let (status, out, _) = cli(&["dump"], &fixture("ec_full.der"));
    assert_eq!(status, 0);
    assert!(
        out.contains("Unknown extension (1.2.3.99): 4 octets\n"),
        "{out}"
    );
    assert!(
        out.contains("Unknown extension (1.2.3.98) critical: 2 octets\n"),
        "{out}"
    );
}

#[test]
fn the_policy_option_changes_what_is_read() {
    // Version 3 encoded as the integer 5: strict refuses it, lenient reads it as an unknown version
    // (`Policy::accept_any_version`).
    let mut der = fixture("ed25519.der");
    let at = der
        .windows(5)
        .position(|w| w == [0xa0, 0x03, 0x02, 0x01, 0x02])
        .unwrap();
    der[at + 4] = 0x05;
    let (strict, out, err) = cli(&["dump", "--policy", "strict"], &der);
    assert_eq!((strict, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("version is not 1, 2 or 3"), "{err}");
    let (default, _, _) = cli(&["dump"], &der);
    assert_eq!(default, 1, "strict is the default");
    let (lenient, out, err) = cli(&["dump", "--policy", "lenient"], &der);
    assert_eq!(lenient, 0, "{err}");
    assert!(out.contains("Version: unknown (0x5)"), "{out}");
}

#[test]
fn crl_entries_are_bounded() {
    let crl = crl_with_entries(1500);
    let (status, out, err) = cli(&["crl"], &crl);
    assert_eq!(status, 0, "{err}");
    assert!(out.contains("Revoked certificates: 1500"), "{out}");
    assert_eq!(
        out.matches("Serial Number:").count(),
        x509kit_cli::crlcmd::MAX_ENTRIES
    );
    assert!(out.contains("... 500 more entries not shown"), "{out}");
    let (status, out, _) = cli(&["crl"], &crl_with_entries(3));
    assert_eq!(status, 0);
    assert_eq!(out.matches("Serial Number:").count(), 3);
    assert!(!out.contains("more entries"));
}

#[test]
fn the_output_is_bounded_and_says_so() {
    let mut out = Out::with_limit(40);
    out.line(0, "0123456789");
    out.line(1, "0123456789");
    assert!(!out.is_truncated());
    out.line(0, "this line does not fit in the limit");
    out.line(0, "nor does a later short one");
    assert!(out.is_truncated());
    let text = out.finish();
    assert!(text.starts_with("0123456789\n  0123456789\n"), "{text}");
    assert!(
        text.ends_with("[output truncated at 40 octets]\n"),
        "{text}"
    );
    assert_eq!(text.lines().count(), 3);
}

#[test]
fn sanitise_escapes_what_could_move_a_terminal() {
    assert_eq!(sanitise("a\u{1b}[31mb"), "a\\u{1B}[31mb");
    assert_eq!(
        sanitise("x\ny\r\u{7f}\u{85}\u{202e}\u{2028}"),
        "x\\u{A}y\\u{D}\\u{7F}\\u{85}\\u{202E}\\u{2028}"
    );
    assert_eq!(sanitise("plain \u{e9}\u{4e2d}"), "plain \u{e9}\u{4e2d}");
    let mut out = Out::new();
    out.line(0, "forged\nCertificate 9 of 9:");
    assert_eq!(out.finish(), "forged\\u{A}Certificate 9 of 9:\n");
}

#[test]
fn hex_and_clip_are_bounded() {
    assert_eq!(colon_hex(&[1, 0xab, 0xff]), "01:AB:FF");
    assert_eq!(colon_hex(&[]), "");
    let long = vec![0u8; 100];
    let s = colon_hex(&long);
    assert!(s.ends_with(":... (100 octets)"), "{s}");
    assert_eq!(s.split(':').filter(|p| *p == "00").count(), 64);
    assert_eq!(clip("abcdef", 3), "abc...(+3 chars)");
    assert_eq!(clip("abc", 3), "abc");
    assert!(is_clean(&clip(&"x".repeat(5000), 1024)));
}

#[test]
fn integers_print_as_a_number_when_small_and_as_octets_when_not() {
    use x509kit_cli::render::integer;
    assert_eq!(integer(&[0x08]), "8 (0x8)");
    assert_eq!(integer(&[]), "(empty)");
    // Eight octets with the high bit clear are still a number, nine are not, and a set high bit is negative.
    assert_eq!(
        integer(&[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        "9223372036854775807 (0x7fffffffffffffff)"
    );
    assert_eq!(integer(&[0x01; 8]), "72340172838076673 (0x101010101010101)");
    assert_eq!(integer(&[0x01; 9]), "01:01:01:01:01:01:01:01:01");
    assert_eq!(integer(&[0x80, 0x01]), "80:01 (negative)");
    assert_eq!(integer(&[0x00, 0x80]), "128 (0x80)");
}

#[test]
fn bit_lengths_count_from_the_highest_set_bit() {
    use x509kit_cli::dump::bits_of;
    assert_eq!(bits_of(&[]), 0);
    assert_eq!(bits_of(&[0x80]), 8);
    assert_eq!(bits_of(&[0x01]), 1);
    assert_eq!(bits_of(&[0x01, 0x00]), 9);
    assert_eq!(bits_of(&[0x7f, 0xff]), 15);
}

#[test]
fn a_signature_shows_sixteen_octets_and_an_ellipsis_only_after_more() {
    use x509kit_cli::render::signature;
    let sixteen = [0xabu8; 16];
    let s = signature(128, &sixteen);
    assert!(
        s.starts_with("128 bits, AB:AB") && !s.ends_with("..."),
        "{s}"
    );
    let seventeen = [0xabu8; 17];
    let s = signature(136, &seventeen);
    assert!(s.ends_with("AB:..."), "{s}");
    assert_eq!(s.matches("AB").count(), 16);
}

#[test]
fn an_algorithm_with_non_null_parameters_says_so_and_a_null_does_not() {
    // sha256WithRSAEncryption carries NULL parameters: no note. The EC public key algorithm carries a curve.
    let (_, out, _) = cli(&["dump"], &fixture("rsa1024.der"));
    assert!(
        out.contains("Signature Algorithm: sha256WithRSAEncryption (1.2.840.113549.1.1.11)\n"),
        "{out}"
    );
    let (_, out, _) = cli(&["dump"], &fixture("alg_pss_sha256.der"));
    assert!(out.contains("parameters: "), "{out}");
}

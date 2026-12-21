//! The displays against the OpenSSL `-text` output recorded beside each fixture (`docs/notes/oracles.md` of the
//! core crate). The formats differ, so the comparison is of facts: version, serial, validity, key size and curve,
//! the names, and the extension list with its criticality. A mismatch names the fixture and the fact.

mod common;

use std::path::Path;

use common::{cli, fixture, fixture_text};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `Dec  4 21:55:19 2026 GMT` to `2026-12-04T21:55:19Z`.
fn openssl_time(text: &str) -> String {
    let parts: Vec<&str> = text.split_whitespace().collect();
    let month = MONTHS.iter().position(|m| *m == parts[0]).expect("month") + 1;
    let day: u32 = parts[1].parse().unwrap();
    format!("{}-{month:02}-{day:02}T{}Z", parts[3], parts[2])
}

fn field<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.trim_start().strip_prefix(prefix))
        .map(str::trim)
}

/// The fixtures whose oracle is a certificate text.
fn cert_oracles() -> Vec<String> {
    let mut stems: Vec<String> = std::fs::read_dir(common::data_dir())
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            Path::new(n).extension().is_some_and(|e| e == "txt")
                && !n.ends_with(".names.txt")
                && !n.starts_with("crl_")
        })
        .map(|n| n.trim_end_matches(".txt").to_owned())
        .filter(|s| fixture_text(&format!("{s}.txt")).starts_with("Certificate:"))
        .collect();
    stems.sort();
    stems
}

/// Our extension headers: `(name, critical)` for each depth-1 line under `Extensions`.
fn our_extensions(out: &str) -> Vec<(String, bool)> {
    let mut v = Vec::new();
    let mut inside = false;
    for l in out.lines() {
        if l.starts_with("Extensions (") {
            inside = true;
        } else if !l.starts_with(' ') {
            inside = false;
        } else if inside && l.starts_with("  ") && !l.starts_with("   ") {
            let critical = l.contains(" critical");
            let name = l.trim().split(" (").next().unwrap().to_owned();
            v.push((name, critical));
        }
    }
    v
}

fn openssl_extensions(text: &str) -> Vec<(String, bool)> {
    let mut v = Vec::new();
    let mut inside = false;
    for l in text.lines() {
        if l.trim() == "X509v3 extensions:" {
            inside = true;
        } else if inside && l.starts_with("    ") && !l.starts_with("     ") {
            inside = false;
        } else if inside && l.starts_with("            ") && !l.starts_with("             ") {
            let t = l.trim();
            let critical = t.ends_with("critical");
            let name = t
                .split(':')
                .next()
                .unwrap()
                .trim_start_matches("X509v3 ")
                .to_owned();
            v.push((name, critical));
        }
    }
    v
}

fn normalised_names(openssl: &str) -> String {
    // OpenSSL prints the RDNs first to last separated by `, ` and multi-valued RDNs with ` + `; RFC 4514 reverses.
    let mut rdns: Vec<&str> = openssl.split(", ").collect();
    rdns.reverse();
    rdns.join(",").replace(" + ", "+")
}

#[test]
#[allow(clippy::too_many_lines)] // one pass over the fixtures, one assertion per fact
fn dump_agrees_with_the_openssl_text_of_every_certificate_fixture() {
    let stems = cert_oracles();
    assert!(
        stems.len() >= 45,
        "found only {} certificate oracles",
        stems.len()
    );
    let mut names_compared = 0;
    let mut extensions_compared = 0;
    for stem in &stems {
        let oracle = fixture_text(&format!("{stem}.txt"));
        let (status, out, err) = cli(
            &["dump", "--policy", "lenient"],
            &fixture(&format!("{stem}.der")),
        );
        assert_eq!(status, 0, "{stem}: {err}");
        let ours = |p: &str| field(&out, p).map(str::to_owned);
        assert_eq!(
            ours("Version:"),
            field(&oracle, "Version:").map(str::to_owned),
            "{stem}: version"
        );
        // Serial: a small one prints as `8 (0x8)` on one line in both; a long one is colon separated hex.
        let serial_pos = oracle.find("Serial Number:").unwrap();
        let first = oracle[serial_pos..].lines().next().unwrap();
        let want = first.trim_start_matches("Serial Number:").trim();
        if want.is_empty() {
            let hex = oracle[serial_pos..]
                .lines()
                .nth(1)
                .unwrap()
                .trim()
                .to_ascii_lowercase();
            let mine = ours("Serial Number:").unwrap().to_ascii_lowercase();
            let strip = |s: &str| s.trim_start_matches("00:").to_owned();
            assert_eq!(
                strip(&mine).trim_end_matches(" (negative)"),
                strip(&hex),
                "{stem}: serial"
            );
        } else {
            assert_eq!(ours("Serial Number:").unwrap(), want, "{stem}: serial");
        }
        assert_eq!(
            ours("Not Before:").unwrap(),
            openssl_time(field(&oracle, "Not Before:").unwrap()),
            "{stem}: not before"
        );
        assert_eq!(
            ours("Not After :").unwrap(),
            openssl_time(field(&oracle, "Not After :").unwrap()),
            "{stem}: not after"
        );
        if let Some(bits) = field(&oracle, "Public-Key: (") {
            let n: String = bits.chars().take_while(char::is_ascii_digit).collect();
            let line = out
                .lines()
                .find(|l| l.contains("public key:"))
                .unwrap_or_else(|| panic!("{stem}: no key line"));
            // OpenSSL reports the bit length of the group order for a binary curve (232 for sect233k1) and this
            // display the field size in the curve's name (233): the two differ by design, so the size is compared
            // for every other key and the curve name for the binary ones.
            let binary = field(&oracle, "ASN1 OID:").is_some_and(|c| c.starts_with("sect"));
            assert!(
                binary || line.contains(&format!("{n} bits")),
                "{stem}: key size {n} not in {line}"
            );
            if let Some(curve) = field(&oracle, "ASN1 OID:") {
                // OpenSSL's names for the two curves SEC 2 and X9.62 both name.
                let curve = match curve {
                    "prime192v1" => "secp192r1",
                    "prime256v1" => "secp256r1",
                    other => other,
                };
                assert!(line.contains(curve), "{stem}: curve {curve} not in {line}");
            }
        }
        if let Some(exp) = field(&oracle, "Exponent:") {
            assert!(
                out.contains(&format!("Exponent: {exp}")),
                "{stem}: exponent {exp}"
            );
        }
        for key in ["Issuer:", "Subject:"] {
            let theirs = field(&oracle, key).unwrap();
            if theirs.is_ascii() && !theirs.contains(['\\', '"']) {
                assert_eq!(
                    ours(key).unwrap(),
                    normalised_names(theirs),
                    "{stem}: {key}"
                );
                names_compared += 1;
            }
        }
        let (mine, theirs) = (our_extensions(&out), openssl_extensions(&oracle));
        assert_eq!(
            mine.len(),
            theirs.len(),
            "{stem}: extension count\n{mine:?}\n{theirs:?}"
        );
        for ((m, mc), (t, tc)) in mine.iter().zip(&theirs) {
            assert_eq!(mc, tc, "{stem}: criticality of {t}");
            if t.starts_with(|c: char| c.is_ascii_digit()) {
                assert_eq!(m, "Unknown extension", "{stem}: {t}");
            } else if stem.starts_with("more_san_utf8") {
                // A non-ASCII dNSName or rfc822Name is not an IA5String: this reader refuses the value and the
                // display says so, where OpenSSL prints it; the extension is still listed, critical flag and all.
                assert!(out.contains("malformed value"), "{stem}: {out}");
            } else {
                assert_eq!(m, t, "{stem}: extension name");
            }
            extensions_compared += 1;
        }
    }
    assert!(names_compared >= 40, "only {names_compared} names compared");
    assert!(
        extensions_compared >= 20,
        "only {extensions_compared} extensions compared"
    );
}

#[test]
fn crl_agrees_with_the_openssl_text_of_every_crl_fixture() {
    let mut compared = 0;
    for stem in [
        "crl_delta",
        "crl_empty",
        "crl_full",
        "crl_gen",
        "crl_idp_ca",
        "crl_noext",
    ] {
        let oracle = fixture_text(&format!("{stem}.txt"));
        let (status, out, err) = cli(
            &["crl", "--policy", "lenient"],
            &fixture(&format!("{stem}.der")),
        );
        assert_eq!(status, 0, "{stem}: {err}");
        assert_eq!(
            field(&out, "This Update:").unwrap(),
            openssl_time(field(&oracle, "Last Update:").unwrap()),
            "{stem}: this update"
        );
        match field(&oracle, "Next Update:") {
            Some(n) => assert_eq!(
                field(&out, "Next Update:").unwrap(),
                openssl_time(n),
                "{stem}: next"
            ),
            None => assert_eq!(
                field(&out, "Next Update:").unwrap(),
                "(absent)",
                "{stem}: next"
            ),
        }
        let revoked = oracle
            .lines()
            .filter(|l| l.starts_with("    Serial Number:"))
            .count();
        let line = field(&out, "Revoked certificates:").unwrap();
        assert_eq!(
            line.parse::<usize>().unwrap(),
            revoked,
            "{stem}: revoked count"
        );
        let ours = out
            .lines()
            .filter(|l| l.starts_with("  Serial Number:"))
            .count();
        assert_eq!(ours, revoked, "{stem}: listed entries");
        let reasons = oracle
            .lines()
            .filter(|l| l.contains("CRL Reason Code"))
            .count();
        assert_eq!(
            out.lines()
                .filter(|l| l.trim_start().starts_with("Reason:"))
                .count(),
            reasons,
            "{stem}: reasons"
        );
        let delta = oracle.contains("Delta CRL Indicator");
        assert_eq!(
            out.contains("Delta CRL Indicator"),
            delta,
            "{stem}: delta indicator"
        );
        compared += 1;
    }
    assert_eq!(compared, 6);
}

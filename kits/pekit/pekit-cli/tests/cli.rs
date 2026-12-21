//! End-to-end tests of the `pekit` binary on hand-built images (none is a capture): the comparison matches when the
//! blob carries the computed digest, mismatches when the image changes, and hostile input fails with an error, not a panic.

use std::path::PathBuf;
use std::process::Command;

const E_LFANEW: usize = 0x40;
const OPT: usize = E_LFANEW + 24;

fn put32(v: &mut [u8], at: usize, x: u32) {
    v[at..at + 4].copy_from_slice(&x.to_le_bytes());
}

fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match c.len() {
        n if n < 0x80 => v.push(u8::try_from(n).unwrap()),
        n => {
            v.push(0x82);
            v.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    v.extend_from_slice(c);
    v
}

/// A `ContentInfo` shaped like Authenticode's, carrying `digest` as the digest of `SpcIndirectDataContent`, of the
/// algorithm its length gives: 32 bytes SHA-256, 48 SHA-384, 64 SHA-512.
fn blob(digest: &[u8]) -> Vec<u8> {
    blob_with(digest, &[])
}

/// `szOID_NESTED_SIGNATURE`, 1.3.6.1.4.1.311.2.4.1 (docs/sources.md, "Nested signatures").
const NESTED_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];

/// Like [`blob`], with a `SignerInfo` whose unsigned attributes hold one nested-signature attribute per element of
/// `nested` (each a whole `ContentInfo`, or anything else to be unreadable). 16 bytes is MD5, 20 SHA-1.
fn blob_with(digest: &[u8], nested: &[Vec<u8>]) -> Vec<u8> {
    blob_full(digest, nested, &[], &[])
}
/// `signed` and `unsigned` are extra attributes (whole `Attribute` elements) for the first `SignerInfo`.
fn blob_full(digest: &[u8], nested: &[Vec<u8>], signed: &[u8], unsigned: &[u8]) -> Vec<u8> {
    let oid: Vec<u8> = match digest.len() {
        16 => vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
        20 => vec![0x2b, 0x0e, 0x03, 0x02, 0x1a],
        n => vec![
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x02,
            match n {
                32 => 0x01,
                48 => 0x02,
                _ => 0x03,
            },
        ],
    };
    let alg = tlv(0x30, &[tlv(0x06, &oid), tlv(0x05, &[])].concat());
    let digest_info = tlv(0x30, &[alg, tlv(0x04, digest)].concat());
    let spc = tlv(0x30, &[tlv(0x30, &[]), digest_info].concat());
    // SPC_INDIRECT_DATA_OBJID, 1.3.6.1.4.1.311.2.1.4 (docs/sources.md A3).
    let content_type = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
    let encap = tlv(0x30, &[tlv(0x06, &content_type), tlv(0xa0, &spc)].concat());
    let mut sd = [tlv(0x02, &[1]), tlv(0x31, &[]), encap].concat();
    if !nested.is_empty() || !signed.is_empty() || !unsigned.is_empty() {
        let mut attrs: Vec<u8> = nested
            .iter()
            .flat_map(|n| tlv(0x30, &[tlv(0x06, &NESTED_OID), tlv(0x31, n)].concat()))
            .collect();
        attrs.extend_from_slice(unsigned);
        let mut si = vec![tlv(0x02, &[1]), tlv(0x30, &[]), tlv(0x30, &[])];
        if !signed.is_empty() {
            si.push(tlv(0xa0, signed));
        }
        si.extend([tlv(0x30, &[]), tlv(0x04, &[0; 4]), tlv(0xa1, &attrs)]);
        let info = si.concat();
        sd.extend(tlv(0x31, &tlv(0x30, &info)));
    }
    let sd = tlv(0x30, &sd);
    // id-signedData, 1.2.840.113549.1.7.2 (RFC 5652 section 5.1).
    let signed_data = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    tlv(0x30, &[tlv(0x06, &signed_data), tlv(0xa0, &sd)].concat())
}

/// A small PE32+ with one section and, when `digest` is given, a certificate table holding `blob(digest)`.
fn image(digest: Option<&[u8]>, text_byte: u8) -> Vec<u8> {
    image_of(digest.map(blob), text_byte)
}

/// The same image with `blob` itself as the table's one entry.
fn image_of(blob: Option<Vec<u8>>, text_byte: u8) -> Vec<u8> {
    let mut v = vec![0u8; 0x200];
    v[0..2].copy_from_slice(b"MZ");
    put32(&mut v, 0x3c, 0x40);
    v[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
    v[E_LFANEW + 4..E_LFANEW + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    v[E_LFANEW + 6..E_LFANEW + 8].copy_from_slice(&1u16.to_le_bytes());
    v[E_LFANEW + 20..E_LFANEW + 22].copy_from_slice(&240u16.to_le_bytes());
    v[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    put32(&mut v, OPT + 32, 0x1000);
    put32(&mut v, OPT + 36, 0x200);
    put32(&mut v, OPT + 56, 0x2000);
    put32(&mut v, OPT + 60, 0x200);
    v[OPT + 68..OPT + 70].copy_from_slice(&10u16.to_le_bytes());
    put32(&mut v, OPT + 108, 16);
    let sec = OPT + 240;
    v[sec..sec + 5].copy_from_slice(b".text");
    put32(&mut v, sec + 16, 0x20);
    put32(&mut v, sec + 20, 0x200);
    v.extend_from_slice(&[text_byte; 0x20]);
    if let Some(mut b) = blob {
        while (b.len() + 8) % 8 != 0 {
            b.push(0);
        }
        let at = u32::try_from(v.len()).unwrap();
        let total = u32::try_from(b.len() + 8).unwrap();
        put32(&mut v, OPT + 144, at);
        put32(&mut v, OPT + 148, total);
        v.extend_from_slice(&total.to_le_bytes());
        v.extend_from_slice(&[0, 2, 2, 0]);
        v.extend_from_slice(&b);
    }
    v
}

fn run(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_pekit"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn file(name: &str, bytes: &[u8]) -> PathBuf {
    let p = std::env::temp_dir().join(format!("pekit-cli-test-{}-{name}", std::process::id()));
    std::fs::write(&p, bytes).unwrap();
    p
}

/// The digest of `image(_, 0x90)`, learnt from an image that carries a placeholder.
fn computed_digest(name: &str) -> [u8; 32] {
    let probe = file(name, &image(Some(&[0; 32]), 0x90));
    let (code, out, _) = run(&["digest", probe.to_str().unwrap()]);
    assert_eq!(code, 3, "{out}");
    let hex = out
        .lines()
        .next()
        .unwrap()
        .strip_prefix("computed sha256 ")
        .unwrap()
        .to_string();
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let _ = std::fs::remove_file(probe);
    d
}

#[test]
fn the_comparison_matches_then_mismatches_when_the_image_changes() {
    let d = computed_digest("probe.efi");
    let good = file("good.efi", &image(Some(&d), 0x90));
    let (code, out, _) = run(&["digest", "--json", good.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("\"outcome\": \"match\"") && out.contains("\"signature_verified\": false"),
        "{out}"
    );
    assert!(out.contains("NOT verified"));
    let changed = file("changed.efi", &image(Some(&d), 0x91));
    let (code, out, _) = run(&["digest", changed.to_str().unwrap()]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("MISMATCH"));
    for p in [good, changed] {
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn sha384_and_sha512_blobs_match_then_mismatch_when_the_image_changes() {
    for (name, len) in [("sha384", 48), ("sha512", 64)] {
        let probe = file(
            &format!("probe-{name}.efi"),
            &image(Some(&vec![0; len]), 0x90),
        );
        let (code, out, _) = run(&["digest", probe.to_str().unwrap()]);
        assert_eq!(code, 3, "{out}");
        assert!(out.contains(&format!(": {name} signed ")), "{out}");
        let hex = out
            .split_once(" computed ")
            .and_then(|(_, rest)| rest.split_once(" -> "))
            .unwrap()
            .0;
        assert_eq!(hex.len(), 2 * len, "{out}");
        let d: Vec<u8> = (0..len)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let good = file(&format!("good-{name}.efi"), &image(Some(&d), 0x90));
        let (code, out, _) = run(&["digest", "--json", good.to_str().unwrap()]);
        assert_eq!(code, 0, "{out}");
        assert!(
            out.contains("\"outcome\": \"match\"")
                && out.contains(&format!("\"algorithm\": \"{name}\"")),
            "{out}"
        );
        let changed = file(&format!("changed-{name}.efi"), &image(Some(&d), 0x91));
        let (code, out, _) = run(&["digest", changed.to_str().unwrap()]);
        assert_eq!(code, 3, "{out}");
        assert!(out.contains("MISMATCH"), "{out}");
        for p in [probe, good, changed] {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[test]
fn an_unsigned_image_has_nothing_to_compare() {
    let p = file("unsigned.efi", &image(None, 0x90));
    let (code, out, _) = run(&["digest", p.to_str().unwrap()]);
    assert_eq!(code, 4, "{out}");
    let (code, out, _) = run(&["inspect", "--json", p.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(
        out.contains("\"subsystem_name\": \"EFI_APPLICATION\"")
            && out.contains("\"certificate_table\": null"),
        "{out}"
    );
    let _ = std::fs::remove_file(p);
}

#[test]
fn hostile_and_missing_input_is_an_error_not_a_panic() {
    let good = image(Some(&[0; 32]), 0x90);
    for n in [0, 1, 2, 0x3f, 0x40, 0x100, 0x1ff, 0x230, good.len() - 1] {
        let p = file("trunc.bin", &good[..n]);
        let (code, _, err) = run(&["inspect", p.to_str().unwrap()]);
        assert!(code == 0 || code == 1, "len {n}: code {code} {err}");
        assert!(!err.contains("panicked"), "len {n}: {err}");
        let (code, _, err) = run(&["digest", p.to_str().unwrap()]);
        assert!(code <= 4 && code != 2, "len {n}: code {code} {err}");
        assert!(!err.contains("panicked"), "len {n}: {err}");
        let _ = std::fs::remove_file(p);
    }
    assert_eq!(run(&["inspect", "/no/such/file"]).0, 1);
    assert_eq!(run(&["inspect"]).0, 2);
    assert_eq!(run(&["frobnicate", "x"]).0, 2);
    assert_eq!(run(&["digest", "--trailing", "maybe", "x"]).0, 2);
    assert_eq!(run(&["--help"]).0, 0);
}

#[test]
fn survey_reports_each_mz_file_and_totals_without_recursing() {
    let d = computed_digest("survey-probe.efi");
    let dir = std::env::temp_dir().join(format!("pekit-cli-test-{}-survey", std::process::id()));
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let put = |name: &str, bytes: &[u8]| std::fs::write(dir.join(name), bytes).unwrap();
    put("good.efi", &image(Some(&d), 0x90));
    put("plain.efi", &image(None, 0x90));
    put("broken\u{7f}.efi", b"MZ truncated");
    put("notes.txt", b"not a PE file");
    put("empty", b"");
    put("sub/nested.efi", &image(Some(&d), 0x91));
    let path = dir.to_str().unwrap();

    let (code, out, err) = run(&["survey", path]);
    assert_eq!(code, 0, "{out}{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    assert!(
        lines[0].starts_with("broken?.efi: error: not a readable PE image"),
        "{out}"
    );
    assert!(
        lines[1].starts_with("good.efi: 0x8664")
            && lines[1].contains("PE32+, subsystem 10 EFI_APPLICATION, signed, sha256 MATCH"),
        "{out}"
    );
    assert!(
        lines[2].starts_with("plain.efi:") && lines[2].ends_with(", unsigned"),
        "{out}"
    );
    assert_eq!(
        lines[3],
        "total 3 MZ files, match 1, mismatch 0, unsupported-algorithm 0, no-digest-found 0, unsigned 1, error 1"
    );
    assert!(lines[4].contains("NOT verified"), "{out}");

    put("changed.efi", &image(Some(&d), 0x91));
    let (code, out, _) = run(&["survey", "--json", path]);
    assert_eq!(code, 3, "{out}");
    for want in [
        "\"name\": \"changed.efi\"",
        "\"name\": \"broken\\u007f.efi\"",
        "\"outcome\": \"mismatch\"",
        "\"algorithm\": \"sha256\"",
        "\"signature_verified\": false",
        "\"match\": 1,",
        "\"mismatch\": 1,",
        "\"unsigned\": 1,",
        "\"error\": 1\n",
        "\"files_listed\": 4",
        "\"truncated\": false",
        "NOT verified",
    ] {
        assert!(out.contains(want), "{want}: {out}");
    }
    assert!(
        !out.contains("nested.efi") && !out.contains("notes.txt"),
        "{out}"
    );
    assert_eq!(run(&["survey", path]).0, 3);

    let not_a_dir = dir.join("good.efi");
    assert_eq!(run(&["survey", not_a_dir.to_str().unwrap()]).0, 1);
    assert_eq!(run(&["survey", "/no/such/directory"]).0, 1);
    assert_eq!(run(&["survey"]).0, 2);
    assert_eq!(run(&["survey", "--trailing", "skip", path]).0, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Append one more PKCS #7 entry holding `blob` to the table of a signed `image`.
fn add_entry(v: &mut Vec<u8>, blob: &[u8]) {
    let mut entry = u32::try_from(blob.len() + 8)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    entry.extend_from_slice(&[0, 2, 2, 0]);
    entry.extend_from_slice(blob);
    while entry.len() % 8 != 0 {
        entry.push(0);
    }
    let size = u32::from_le_bytes(v[OPT + 148..OPT + 152].try_into().unwrap());
    put32(v, OPT + 148, size + u32::try_from(entry.len()).unwrap());
    v.extend_from_slice(&entry);
}

#[test]
fn a_matching_entry_does_not_make_up_for_one_that_cannot_be_compared() {
    let d = computed_digest("two-probe.efi");
    // An unreadable first entry, then a good second one.
    let mut v = image(Some(&d), 0x90);
    let start = v.len()
        - usize::try_from(u32::from_le_bytes(
            v[OPT + 148..OPT + 152].try_into().unwrap(),
        ))
        .unwrap();
    let good = v.split_off(start);
    put32(&mut v, OPT + 148, 0);
    add_entry(&mut v, &[0x30, 0x03, 0x02, 0x01, 0x01]);
    add_entry(&mut v, &good[8..]);
    let p = file("two.efi", &v);
    let (code, out, _) = run(&["digest", p.to_str().unwrap()]);
    assert_eq!(code, 4, "{out}");
    assert!(
        out.contains("NO-DIGEST-FOUND") && out.contains("result: NO-DIGEST-FOUND"),
        "{out}"
    );
    let _ = std::fs::remove_file(p);
}

#[test]
fn skip_does_not_call_a_file_with_left_out_bytes_a_match() {
    let d = computed_digest("skip-probe.efi");
    let mut v = image(Some(&d), 0x90);
    v.extend_from_slice(b"appended after the table");
    let p = file("appended.efi", &v);
    let path = p.to_str().unwrap();
    assert_eq!(run(&["digest", path]).0, 3);
    let (code, out, _) = run(&["digest", "--trailing", "skip", path]);
    assert_eq!(code, 4, "{out}");
    assert!(
        out.contains("result: PARTIAL-MATCH") && out.contains("not at the end of the file"),
        "{out}"
    );
    let _ = std::fs::remove_file(p);
}

#[test]
fn a_huge_digest_is_not_echoed_and_names_cannot_steer_the_terminal() {
    // A 100-byte "SHA-256" is not a digest: nothing to compare, nothing echoed.
    let mut v = image(Some(&[0x5a; 100]), 0x90);
    v[OPT + 240..OPT + 245].copy_from_slice(b"\x1b[2J\xe2");
    let p = file("huge.efi", &v);
    let path = p.to_str().unwrap();
    let (code, out, _) = run(&["digest", "--json", path]);
    assert_eq!(code, 4, "{out}");
    assert!(!out.contains("5a5a5a5a"), "{out}");
    let (_, out, _) = run(&["inspect", path]);
    assert!(
        out.is_ascii() && out.contains("\\x1b[2J\\xe2") && !out.contains('\x1b'),
        "{out}"
    );
    // `--` ends the options.
    assert_eq!(run(&["inspect", "--", path]).0, 0);
    let _ = std::fs::remove_file(p);
}

/// The digest `algorithm` (a `digest` entry label) computes over `image_of(_, 0x90)`, learnt with a placeholder.
fn learn(len: usize, name: &str) -> Vec<u8> {
    let probe = file(name, &image(Some(&vec![0; len]), 0x90));
    let (_, out, _) = run(&["digest", probe.to_str().unwrap()]);
    let _ = std::fs::remove_file(probe);
    let hex = out
        .split_once(" computed ")
        .and_then(|(_, rest)| rest.split_once(" -> "))
        .unwrap()
        .0;
    assert_eq!(hex.len(), 2 * len, "{out}");
    (0..len)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn nested_signatures_are_compared_and_a_nested_mismatch_is_a_mismatch() {
    let d256 = computed_digest("nested-probe.efi");
    let md5 = learn(16, "nested-md5.efi");
    let sha1 = learn(20, "nested-sha1.efi");
    // MD5 primary with a nested SHA-256, as on the Office file the measurement found: both match.
    let good = file(
        "nested-good.efi",
        &image_of(Some(blob_with(&md5, &[blob(&d256)])), 0x90),
    );
    let (code, out, _) = run(&["digest", good.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(": md5 signed ")
            && out.contains("nested signature, level 1: sha256 signed")
            && out.contains("result: MATCH"),
        "{out}"
    );
    let (_, out, _) = run(&["digest", "--json", good.to_str().unwrap()]);
    assert!(
        out.contains("\"nested_signatures\": [") && out.contains("\"level\": 1"),
        "{out}"
    );
    // A SHA-1 primary that matches and a nested SHA-256 that does not: the file mismatches.
    let bad = file(
        "nested-bad.efi",
        &image_of(Some(blob_with(&sha1, &[blob(&[0x11; 32])])), 0x90),
    );
    let (code, out, _) = run(&["digest", bad.to_str().unwrap()]);
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("-> MATCH") && out.contains("-> MISMATCH") && out.contains("result: MISMATCH"),
        "{out}"
    );
    let dir = std::env::temp_dir().join(format!("pekit-cli-test-{}-nested", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(&bad, dir.join("bad.efi")).unwrap();
    let (code, out, _) = run(&["survey", dir.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("nested sha256 MISMATCH"), "{out}");
    for p in [good, bad] {
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn an_unreadable_nested_signature_does_not_downgrade_a_primary_match() {
    let d256 = computed_digest("nested-probe2.efi");
    // The nested value is not a SignedData; the other one names an algorithm that is not compared.
    let junk = tlv(0x30, &[tlv(0x02, &[1])].concat());
    let p = file(
        "nested-junk.efi",
        &image_of(Some(blob_with(&d256, &[junk])), 0x90),
    );
    let (code, out, _) = run(&["digest", p.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("nested signature, level 1:") && out.contains("NO-DIGEST-FOUND"),
        "{out}"
    );
    assert!(out.contains("result: MATCH"), "{out}");
    let _ = std::fs::remove_file(p);
}

#[test]
fn nested_signatures_are_capped_and_the_output_stays_ascii() {
    let d256 = computed_digest("nested-probe3.efi");
    let many: Vec<Vec<u8>> = (0..20).map(|_| blob(&d256)).collect();
    let p = file(
        "nested-many.efi",
        &image_of(Some(blob_with(&d256, &many)), 0x90),
    );
    let (code, out, _) = run(&["digest", p.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.matches("nested signature, level").count(), 8, "{out}");
    assert!(
        out.contains("more than 8 nested signatures") && out.is_ascii(),
        "{out}"
    );
    // A nested signature that itself nests: followed one level further, then no more.
    let l3 = blob(&d256);
    let l2 = blob_with(&d256, &[l3]);
    let l1 = blob_with(&d256, &[l2]);
    let q = file(
        "nested-deep.efi",
        &image_of(Some(blob_with(&d256, &[l1])), 0x90),
    );
    let (_, out, _) = run(&["digest", q.to_str().unwrap()]);
    assert!(
        out.contains("level 1:") && out.contains("level 2:") && !out.contains("level 3:"),
        "{out}"
    );
    for f in [p, q] {
        let _ = std::fs::remove_file(f);
    }
}

#[test]
fn signing_time_and_counter_signatures_are_reported_and_never_change_the_result() {
    let d256 = computed_digest("times-probe.efi");
    // PKCS #9 signingTime 1.2.840.113549.1.9.5 and counterSignature 1.2.840.113549.1.9.6 (RFC 5652 sections 11.3, 11.4).
    let time = |utc: &[u8]| {
        tlv(
            0x30,
            &[
                tlv(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05],
                ),
                tlv(0x31, &tlv(0x17, utc)),
            ]
            .concat(),
        )
    };
    let counter_signer = tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            tlv(0xa0, &time(b"220102030405Z")),
            tlv(0x30, &[]),
            tlv(0x04, &[0]),
        ]
        .concat(),
    );
    let counter = tlv(
        0x30,
        &[
            tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06],
            ),
            tlv(0x31, &counter_signer),
        ]
        .concat(),
    );
    let good = file(
        "times-good.efi",
        &image_of(
            Some(blob_full(&d256, &[], &time(b"210304050607Z"), &counter)),
            0x90,
        ),
    );
    let (code, out, _) = run(&["digest", good.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("informational, not verified: signing time 2021-03-04T05:06:07Z, 1 counter-signature(s), counter-signature time 2022-01-02T03:04:05Z")
            && out.contains("result: MATCH"),
        "{out}"
    );
    let (_, out, _) = run(&["digest", "--json", good.to_str().unwrap()]);
    assert!(
        out.contains("\"signing_time\": \"2021-03-04T05:06:07Z\"")
            && out.contains("\"counter_signatures\": 1")
            && out.contains("\"counter_signature_time\": \"2022-01-02T03:04:05Z\"")
            && out.contains("\"verified\": false"),
        "{out}"
    );
    // A malformed time is not shown, and a mismatching image stays a mismatch whatever the times say.
    let bad = file(
        "times-bad.efi",
        &image_of(
            Some(blob_full(
                &[0x22; 32],
                &[],
                &time(b"211304050607Z"),
                &counter,
            )),
            0x90,
        ),
    );
    let (code, out, _) = run(&["digest", bad.to_str().unwrap()]);
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("result: MISMATCH") && !out.contains("signing time"),
        "{out}"
    );
    for f in [good, bad] {
        let _ = std::fs::remove_file(f);
    }
}

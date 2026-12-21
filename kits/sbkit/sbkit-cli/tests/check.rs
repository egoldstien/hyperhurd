//! `sbkit-cli check` as a child process. The PE image is **hand-built** (the builder follows the one in pekit's
//! `tests/digest.rs`; it is not a real file) and carries a `.sbat` section. The signature databases are hand-built lists
//! (type GUIDs taken from `efikit`). The pinned SHA-256 of the image was computed on 2026-12-05 by Python `hashlib` over
//! the byte stream pekit hands to the digest function, so the hashing pipeline is checked against an independent
//! implementation (the range selection itself is pekit's, tested there against real signed binaries). No real db, dbx or
//! signed binary is used (ROADMAP.md `sb.real.*`).

use std::path::PathBuf;
use std::process::Command;

use efikit::sig::SignatureType;

const E_LFANEW: usize = 0x40;
const OPT: usize = E_LFANEW + 24;
const OPT_SIZE: usize = 112 + 16 * 8;
const CERT_ENTRY: usize = OPT + 144;
const SECTION_TABLE: usize = OPT + OPT_SIZE;
const HEADERS: usize = 0x200;

/// PE32+ with one `.sbat` section at 0x200 holding `sbat` (NUL padded to 0x200), optionally a certificate table.
fn image(sbat: &[u8], signed: bool) -> Vec<u8> {
    let mut v = vec![0xA5u8; HEADERS];
    v[0..2].copy_from_slice(b"MZ");
    v[0x3c..0x40].copy_from_slice(&u32::try_from(E_LFANEW).unwrap().to_le_bytes());
    v[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
    let coff = E_LFANEW + 4;
    v[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    v[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    v[coff + 16..coff + 18].copy_from_slice(&u16::try_from(OPT_SIZE).unwrap().to_le_bytes());
    v[OPT..OPT + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    v[OPT + 32..OPT + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    v[OPT + 36..OPT + 40].copy_from_slice(&0x200u32.to_le_bytes());
    v[OPT + 56..OPT + 60].copy_from_slice(&0x10000u32.to_le_bytes());
    v[OPT + 60..OPT + 64].copy_from_slice(&u32::try_from(HEADERS).unwrap().to_le_bytes());
    v[OPT + 108..OPT + 112].copy_from_slice(&16u32.to_le_bytes());
    v[OPT + 112..OPT + 112 + 128].fill(0);
    v[SECTION_TABLE..SECTION_TABLE + 40].fill(0);
    v[SECTION_TABLE..SECTION_TABLE + 5].copy_from_slice(b".sbat");
    v[SECTION_TABLE + 16..SECTION_TABLE + 20].copy_from_slice(&0x200u32.to_le_bytes());
    v[SECTION_TABLE + 20..SECTION_TABLE + 24].copy_from_slice(&0x200u32.to_le_bytes());
    let mut data = sbat.to_vec();
    data.resize(0x200, 0);
    v.extend_from_slice(&data);
    if signed {
        let mut t = 16u32.to_le_bytes().to_vec();
        t.extend_from_slice(&0x0200u16.to_le_bytes());
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(b"SIGNATUR");
        let at = u32::try_from(v.len()).unwrap();
        v[CERT_ENTRY..CERT_ENTRY + 4].copy_from_slice(&at.to_le_bytes());
        v[CERT_ENTRY + 4..CERT_ENTRY + 8].copy_from_slice(&16u32.to_le_bytes());
        v.extend_from_slice(&t);
    }
    v
}

/// One signature list of `kind` with fixed-size entries `(owner, data)`.
fn list(kind: SignatureType, entries: &[([u8; 16], Vec<u8>)]) -> Vec<u8> {
    let sig = u32::try_from(16 + entries[0].1.len()).unwrap();
    let total = 28 + sig * u32::try_from(entries.len()).unwrap();
    let mut v = kind.guid().as_bytes().to_vec();
    v.extend_from_slice(&total.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&sig.to_le_bytes());
    for (owner, data) in entries {
        v.extend_from_slice(owner);
        v.extend_from_slice(data);
    }
    v
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sbkit-cli-check-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn file(name: &str, bytes: &[u8]) -> String {
    let p = temp(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_str().unwrap().to_string()
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sbkit-cli"))
        .arg("check")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

/// A strict-enough JSON check without a dependency: balanced brackets outside strings, valid string escapes.
fn assert_json(s: &str) {
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for c in s.trim_end().chars() {
        if in_str {
            assert!(c >= ' ', "raw control character in a string");
            if esc {
                assert!("\"\\/bfnrtu".contains(c), "bad escape {c}");
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
        } else {
            match c {
                '"' => in_str = true,
                '{' | '[' => depth += 1,
                '}' | ']' => depth -= 1,
                _ => {}
            }
            assert!(depth >= 0);
        }
    }
    assert!(!in_str && depth == 0, "unbalanced: {s}");
    assert!(s.starts_with('{') && s.ends_with("}\n"));
}

/// SHA-256 of the Authenticode stream of `image(GRUB, false)`, from Python hashlib.
const GRUB: &[u8] = b"sbat,1,SBAT Version,sbat,1,https://example.invalid\ngrub,1,Free Software Foundation,grub,2.04,https://www.gnu.org/software/grub/\n";
const PINNED: &str = "bad51937230a4ca7ba1c725f9c9c202605f38b38bf59d0514c18722072d4585a";

fn sha256_entry(d: &[u8; 32]) -> Vec<([u8; 16], Vec<u8>)> {
    vec![([7; 16], d.to_vec())]
}

#[test]
fn image_digest_matches_an_independent_sha256() {
    let img = file("a.efi", &image(GRUB, false));
    let (code, out, _) = run(&["--image", &img]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(PINNED), "{out}");
}

#[test]
fn dbx_hash_forbids_and_wins_over_db_and_json_is_valid() {
    let d = [0x5Au8; 32];
    let db = file("db1", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let dbx = file("dbx1", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let h = hex(&d);
    let (code, out, _) = run(&["--digest", &h, "--db", &db, "--dbx", &dbx]);
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("forbidden-by-dbx-hash") && out.contains("dbx-wins"),
        "{out}"
    );
    let (code, js, _) = run(&["--digest", &h, "--db", &db, "--dbx", &dbx, "--json"]);
    assert_eq!(code, 3);
    assert_json(&js);
    assert!(
        js.contains("\"hash_decision\":\"forbidden-by-dbx-hash\""),
        "{js}"
    );
    // The reasoning is steps in order: digest, dbx contents, dbx hash, db contents, db hash, precedence.
    let ids: Vec<usize> = ["image.digest", "dbx.hash", "db.hash", "precedence"]
        .iter()
        .map(|id| js.find(id).unwrap_or_else(|| panic!("{id} missing")))
        .collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "{js}");
    assert!(js.contains("not_evaluated") && js.contains("any one firmware"));
}

#[test]
fn db_hash_alone_is_allowed_by_hash_and_absence_is_no_decision() {
    let d = [0x5Au8; 32];
    let db = file("db2", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let h = hex(&d);
    let (code, out, _) = run(&["--digest", &h, "--db", &db]);
    assert_eq!(code, 0);
    assert!(out.contains("hash decision: allowed-by-db-hash"), "{out}");
    let other = hex(&[0x5Bu8; 32]);
    let (code, out, _) = run(&["--digest", &other, "--db", &db]);
    assert_eq!(code, 0);
    assert!(
        out.contains("hash decision: no-hash-decision") && out.contains("could still authorise"),
        "{out}"
    );
    assert!(out.len() < 4000, "output is bounded: {}", out.len());
}

#[test]
fn certificate_entries_are_never_evaluated_and_a_signed_image_is_caveated() {
    let d = [0x5Au8; 32];
    let mut db = list(SignatureType::Sha256, &sha256_entry(&d));
    db.extend(list(
        SignatureType::X509,
        &[([1; 16], vec![0x30, 0x03, 0x02, 0x01, 0x00])],
    ));
    let db = file("db3", &db);
    let (code, out, _) = run(&["--digest", &hex(&d), "--db", &db]);
    assert_eq!(code, 0);
    assert!(out.contains("db.certificates [not-evaluated]"), "{out}");
    let img = file("signed.efi", &image(GRUB, true));
    let (_, out, _) = run(&["--image", &img]);
    assert!(
        out.contains("present-not-verified") && out.contains("not verified"),
        "{out}"
    );
    assert!(out.len() < 4000, "output is bounded: {}", out.len());
}

#[test]
fn sbat_comparison_from_the_image_section() {
    let img = file("b.efi", &image(GRUB, false));
    let level = file("level", b"sbat,1,2026102600\nshim,4\ngrub,7\n");
    let (code, out, _) = run(&["--image", &img, "--sbat-level", &level, "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_json(&out);
    assert!(
        out.contains("\"sbat\":\"revoked\"")
            && out.contains("grub generation 1 is below the level's 7"),
        "{out}"
    );
    let ok = file("level2", b"grub,1\n");
    let (code, out, _) = run(&["--image", &img, "--sbat-level", &ok]);
    assert_eq!(code, 0);
    assert!(out.contains("sbat: pass"), "{out}");
}

#[test]
fn bad_usage_and_hostile_input_never_panic() {
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["--digest", "00", "--image", "x"]).0, 2);
    assert_eq!(run(&["--bogus"]).0, 2);
    assert_eq!(
        run(&["--digest", &hex(&[1; 32]), "--digest", &hex(&[1; 32])]).0,
        2
    );
    assert_eq!(run(&["--digest", "zz"]).0, 2);
    let junk = file("junk", &[0xFFu8; 300]);
    assert_eq!(run(&["--digest", &hex(&[1; 32]), "--db", &junk]).0, 2);
    assert_eq!(run(&["--image", &junk]).0, 2);
    assert_eq!(run(&["--image", "no-such-file"]).0, 2);
    // Truncate a valid image and a valid database at many lengths; flip bytes of the headers. Exit status is 0, 2 or 3
    // (never a panic, which exits 101) and the output stays small.
    let img = image(GRUB, true);
    let level = file("lv", b"grub,7\n");
    let mut db = list(SignatureType::Sha256, &sha256_entry(&[1; 32]));
    db.extend(list(SignatureType::X509, &[([1; 16], vec![1; 40])]));
    for cut in (0..img.len()).step_by(13).chain([img.len() - 1]) {
        let f = file("cut.efi", &img[..cut]);
        let (code, out, _) = run(&["--image", &f, "--sbat-level", &level]);
        assert!([0, 2, 3].contains(&code), "cut {cut}: {code}");
        assert!(out.len() < 20_000);
    }
    for cut in 0..db.len() {
        let f = file("cutdb", &db[..cut]);
        let (code, out, _) = run(&["--digest", &hex(&[1; 32]), "--dbx", &f]);
        assert!([0, 2, 3].contains(&code), "db cut {cut}: {code}");
        assert!(out.len() < 20_000);
    }
    for i in 0..0x150usize {
        let mut m = img.clone();
        m[i] ^= 0xFF;
        let f = file("flip.efi", &m);
        let (code, _, _) = run(&["--image", &f, "--sbat-level", &level]);
        assert!([0, 2, 3].contains(&code), "flip {i}: {code}");
    }
}

#[test]
fn many_matches_are_counted_not_listed() {
    let d = [9u8; 32];
    let many: Vec<_> = (0..200u8).map(|i| ([i; 16], d.to_vec())).collect();
    let dbx = file("many", &list(SignatureType::Sha256, &many));
    let (code, out, _) = run(&["--digest", &hex(&d), "--dbx", &dbx]);
    assert_eq!(code, 3);
    assert!(
        out.contains("200 matching dbx entries") && out.contains("and 184 more"),
        "{out}"
    );
    assert!(out.len() < 4000, "output is bounded: {}", out.len());
}

#[test]
fn unchecked_dbx_entries_withhold_the_allowed_decision() {
    let d = [0x5Au8; 32];
    let db = file("db4", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let dbx = file(
        "dbx4",
        &list(
            SignatureType::X509,
            &[([1; 16], vec![0x30, 0x03, 0x02, 0x01, 0x00])],
        ),
    );
    // A bare digest says nothing about signatures, so a dbx certificate entry might apply.
    let (code, out, _) = run(&["--digest", &hex(&d), "--db", &db, "--dbx", &dbx]);
    assert_eq!(code, 0);
    assert!(
        out.contains("hash decision: no-hash-decision") && out.contains("not reported allowed"),
        "{out}"
    );
    // The same for a signed image whose digest is in db, and not for an unsigned one.
    for (signed, expected) in [(true, "no-hash-decision"), (false, "allowed-by-db-hash")] {
        let img = file(&format!("x509-{signed}.efi"), &image(GRUB, signed));
        let (_, out, _) = run(&["--image", &img]);
        let digest = out
            .split("SHA-256 ")
            .nth(1)
            .and_then(|s| s.get(..64))
            .unwrap_or_else(|| panic!("no digest in {out}"));
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let db = file(
            &format!("db-{signed}"),
            &list(
                SignatureType::Sha256,
                &sha256_entry(&bytes.try_into().unwrap()),
            ),
        );
        let (_, out, _) = run(&["--image", &img, "--db", &db, "--dbx", &dbx]);
        assert!(out.contains(&format!("hash decision: {expected}")), "{out}");
    }
}

#[test]
fn another_algorithm_in_dbx_or_a_missing_dbx_is_said() {
    let d = [0x5Au8; 32];
    let db = file("db5", &list(SignatureType::Sha256, &sha256_entry(&d)));
    let h = hex(&d);
    let (_, out, _) = run(&["--digest", &h, "--db", &db]);
    assert!(
        out.contains("allowed-by-db-hash") && out.contains("no dbx was given"),
        "{out}"
    );
    // dbx holds only a SHA-384 entry: the SHA-256 digest looked up says nothing about it.
    let dbx = file(
        "dbx5",
        &list(SignatureType::Sha384, &[([1; 16], vec![9u8; 48])]),
    );
    let (_, out, _) = run(&["--digest", &h, "--db", &db, "--dbx", &dbx]);
    assert!(
        out.contains("hash decision: no-hash-decision") && out.contains("not reported allowed"),
        "{out}"
    );
}

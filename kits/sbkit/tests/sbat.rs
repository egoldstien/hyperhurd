//! Rows `sb.sbat.parse-seam` and `sb.sbat.compare` (built) and the other SBAT rows (stubs below). The rules are read
//! from `rhboot/shim` at 70f6c63f (`sbat.c`, `csv.c`); `docs/sources.md` says the text is web-read. The level payload
//! below is the October 2026 entry of `SbatLevel_Variable.txt`; the image row is the grub example of `SBAT.md`.
//! Unverified against shim: quoting and empty tokens inside `strntoken` (not read); this crate refuses empty fields.

use sbkit::sbat::{
    Error, GENERATION_MAX, LoaderKind, MissingSection, ORIGINAL_DATESTAMP, SbatPolicy, Verdict,
    datestamp, evaluate, evaluate_missing_section, parse_image, parse_level,
};

const LEVEL: &[u8] = b"sbat,1,2026102600\nshim,4\ngrub,7\nfwupd-efi,2\n";
const GRUB_IMAGE: &[u8] = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\ngrub,1,Free Software Foundation,grub,2.04,https://www.gnu.org/software/grub/\n";

#[test]
fn image_csv_parses_six_columns() {
    let rows = parse_image(GRUB_IMAGE).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].component, "grub");
    assert_eq!(rows[1].generation, "1");
    assert_eq!(
        rows[1].vendor,
        [
            "Free Software Foundation",
            "grub",
            "2.04",
            "https://www.gnu.org/software/grub/"
        ]
    );
    // NUL padding after the text (a section is padded), CRLF line ends and a UTF-8 BOM are tolerated as shim does.
    let mut padded = b"\xEF\xBB\xBFgrub,1,a,b,c,d\r\n\r\n".to_vec();
    padded.extend_from_slice(&[0; 16]);
    assert_eq!(parse_image(&padded).unwrap().len(), 1);
}

#[test]
fn header_row_is_an_ordinary_entry_and_short_rows_are_refused() {
    // shim does not require the `sbat,1,...` row: it is an ordinary entry. A row with too few columns is refused.
    assert_eq!(
        parse_image(b"grub,1,a,b,c\n"),
        Err(Error::TooFewColumns { row: 0 })
    );
    let level = parse_level(LEVEL).unwrap();
    assert_eq!(level[0].component, "sbat");
    assert_eq!(level[0].datestamp, Some("2026102600"));
    assert_eq!(level[1].datestamp, None);
    // A level row needs two columns.
    assert_eq!(parse_level(b"shim\n"), Err(Error::TooFewColumns { row: 0 }));
}

#[test]
fn empty_field_is_refused() {
    assert_eq!(
        parse_image(b"grub,1,,b,c,d\n"),
        Err(Error::EmptyField { row: 0 })
    );
    assert_eq!(parse_level(b"shim,\n"), Err(Error::EmptyField { row: 0 }));
    assert_eq!(parse_image(b"\xFF\xFE"), Err(Error::NotUtf8));
}

#[test]
fn lower_generation_is_revoked() {
    let image = parse_image(GRUB_IMAGE).unwrap();
    let level = parse_level(LEVEL).unwrap();
    assert_eq!(
        evaluate(&image, &level),
        Verdict::Revoked {
            component: "grub",
            image: 1,
            level: 7
        }
    );
}

#[test]
fn equal_generation_passes() {
    let image = parse_image(b"grub,7,a,b,c,d\n").unwrap();
    let level = parse_level(LEVEL).unwrap();
    assert_eq!(evaluate(&image, &level), Verdict::Pass);
    let newer = parse_image(b"grub,8,a,b,c,d\n").unwrap();
    assert_eq!(evaluate(&newer, &level), Verdict::Pass);
}

#[test]
fn unlisted_component_passes() {
    let image = parse_image(b"other,0,a,b,c,d\n").unwrap();
    let level = parse_level(LEVEL).unwrap();
    assert_eq!(evaluate(&image, &level), Verdict::Pass);
    // An empty parsed level passes everything. An absent or unreadable variable is not that case: see `parse_level`.
    assert_eq!(
        evaluate(&parse_image(GRUB_IMAGE).unwrap(), &[]),
        Verdict::Pass
    );
    // Component names are compared as exact bytes: case matters.
    let upper = parse_image(b"GRUB,1,a,b,c,d\n").unwrap();
    assert_eq!(evaluate(&upper, &level), Verdict::Pass);
}

#[test]
fn overlong_generation_is_refused() {
    let level = parse_level(LEVEL).unwrap();
    // Above UINT16_MAX - 1 an image is refused outright (it could never be revoked).
    let max = parse_image(b"grub,65535,a,b,c,d\n").unwrap();
    assert_eq!(
        evaluate(&max, &level),
        Verdict::AboveMaximum {
            component: "grub",
            image: u16::MAX
        }
    );
    let edge = parse_image(b"grub,65534,a,b,c,d\n").unwrap();
    assert_eq!(evaluate(&edge, &level), Verdict::Pass);
    assert_eq!(GENERATION_MAX, 65534);
    // An unparseable generation counts as 0, so it is revoked by any non-zero level; so is a value over 16 bits and a
    // negative one.
    for bad in ["x", "-1", "70000", "1.5", "1 "] {
        let text = format!("grub,{bad},a,b,c,d\n");
        let image = parse_image(text.as_bytes()).unwrap();
        assert_eq!(
            evaluate(&image, &level),
            Verdict::Revoked {
                component: "grub",
                image: 0,
                level: 7
            },
            "{bad}"
        );
    }
    // A first matching level row decides; later rows for the same component are not consulted.
    let two = parse_level(b"grub,1\ngrub,9\n").unwrap();
    assert_eq!(
        evaluate(&parse_image(b"grub,1,a,b,c,d\n").unwrap(), &two),
        Verdict::Pass
    );
}

#[test]
fn missing_section_with_nonempty_level_by_loader_kind() {
    // pe.c verify_sbat_section: `return in_protocol ? EFI_SUCCESS : EFI_SECURITY_VIOLATION;`
    let level = parse_level(LEVEL).unwrap();
    assert_eq!(
        evaluate_missing_section(&level, LoaderKind::Shim),
        MissingSection::Refused
    );
    assert_eq!(
        evaluate_missing_section(&level, LoaderKind::ShimLockProtocol),
        MissingSection::Accepted
    );
    // The header row is an ordinary entry, so a header-only level is not empty to shim (`list_empty`).
    let header_only = parse_level(b"sbat,1,2021030218\n").unwrap();
    assert_eq!(
        evaluate_missing_section(&header_only, LoaderKind::Shim),
        MissingSection::Refused
    );
}

#[test]
fn empty_level_accepts_a_missing_section() {
    // pe.c: `if (list_empty(&sbat_var)) return EFI_SUCCESS;` comes before the missing-section test.
    for loader in [LoaderKind::Shim, LoaderKind::ShimLockProtocol] {
        assert_eq!(
            evaluate_missing_section(&[], loader),
            MissingSection::Accepted
        );
    }
}

// Entries of SbatLevel_Variable.txt at rhboot/shim 70f6c63f (BSD-2-Clause-Patent), as the variable payload.
const LEVEL_ORIGINAL: &[u8] = b"sbat,1,2021030218\n";
const LEVEL_2024_04: &[u8] = b"sbat,1,2024040900\nshim,4\ngrub,4\ngrub.peimage,2\n";
const LEVEL_2026_10: &[u8] = b"sbat,1,2026102600\nshim,4\ngrub,7\nfwupd-efi,2\n";

#[test]
fn level_payload_header_carries_the_datestamp() {
    let level = parse_level(LEVEL_2024_04).unwrap();
    assert_eq!(level[0].component, "sbat");
    assert_eq!(level[0].generation, "1");
    assert_eq!(datestamp(&level), Some("2024040900"));
    assert_eq!(
        datestamp(&parse_level(LEVEL_ORIGINAL).unwrap()),
        Some(ORIGINAL_DATESTAMP)
    );
    // Not validated: shim does not check the shape, so neither do we.
    assert_eq!(datestamp(&parse_level(b"sbat,1,x\n").unwrap()), Some("x"));
    // Only a first row named `sbat` carries one (preserve_sbat_uefi_variable requires the "sbat," prefix).
    assert_eq!(
        datestamp(&parse_level(b"grub,2,2024040900\n").unwrap()),
        None
    );
    assert_eq!(datestamp(&parse_level(b"sbat,1\n").unwrap()), None);
    assert_eq!(datestamp(&[]), None);
}

#[test]
fn policy_values_are_pinned() {
    // include/sbat.h: POLICY_LATEST 1, POLICY_AUTOMATIC 2, POLICY_RESET 3, POLICY_NOTREAD 255.
    assert_eq!(SbatPolicy::Latest.to_byte(), 1);
    assert_eq!(SbatPolicy::Automatic.to_byte(), 2);
    assert_eq!(SbatPolicy::Reset.to_byte(), 3);
    for p in [SbatPolicy::Latest, SbatPolicy::Automatic, SbatPolicy::Reset] {
        assert_eq!(SbatPolicy::from_byte(p.to_byte()), Some(p));
    }
    for other in [0, 4, 254, 255] {
        assert_eq!(SbatPolicy::from_byte(other), None);
    }
}

#[test]
fn level_history_entries_parse() {
    // The original, a mid-history entry with a dotted component name, and the newest.
    let original = parse_level(LEVEL_ORIGINAL).unwrap();
    assert_eq!(original.len(), 1);
    assert_eq!(datestamp(&original), Some("2021030218"));

    let mid = parse_level(LEVEL_2024_04).unwrap();
    let names: Vec<_> = mid.iter().map(|e| (e.component, e.generation)).collect();
    assert_eq!(
        names,
        [
            ("sbat", "1"),
            ("shim", "4"),
            ("grub", "4"),
            ("grub.peimage", "2")
        ]
    );
    assert_eq!(datestamp(&mid), Some("2024040900"));

    let newest = parse_level(LEVEL_2026_10).unwrap();
    assert_eq!(newest.len(), 4);
    assert_eq!(newest[3].component, "fwupd-efi");
    assert_eq!(datestamp(&newest), Some("2026102600"));

    // The payloads drive the comparison: grub generation 4 passes the 2024 entry and is revoked by the 2026 one.
    let image = parse_image(b"grub,4,a,b,c,d\n").unwrap();
    assert_eq!(evaluate(&image, &mid), Verdict::Pass);
    assert_eq!(
        evaluate(&image, &newest),
        Verdict::Revoked {
            component: "grub",
            image: 4,
            level: 7
        }
    );
    assert_eq!(evaluate(&image, &original), Verdict::Pass);
}

#[test]
fn a_nul_after_a_blank_line_does_not_hide_later_rows() {
    // shim's csv.c consumes a NUL it meets after skipping blank delimiters and reads on; stopping there would pass an
    // image, or a level, that shim refuses.
    let level = parse_level(LEVEL).unwrap();
    let image = parse_image(b"sbat,1,a,b,c,d\r\n\0grub,1,a,b,c,d\n").unwrap();
    assert_eq!(image.len(), 2);
    assert!(matches!(evaluate(&image, &level), Verdict::Revoked { .. }));
    let hidden = parse_level(b"sbat,1,2026102600\n\n\0grub,7\n").unwrap();
    assert_eq!(hidden.len(), 2);
    let grub = parse_image(GRUB_IMAGE).unwrap();
    assert!(matches!(evaluate(&grub, &hidden), Verdict::Revoked { .. }));
    assert_eq!(parse_level(b"\n\0shim,4\n").unwrap().len(), 1);
}

#[test]
fn a_nul_ending_a_line_or_following_its_terminator_ends_the_text() {
    for text in [
        &b"grub,7\0shim,4\n"[..],
        b"grub,7\n\0shim,4\n",
        b"grub,7\n\n\0\0shim,4\n",
        b"\0grub,7\n",
    ] {
        let rows = parse_level(text).unwrap();
        assert!(rows.iter().all(|r| r.component == "grub"), "{text:?}");
    }
    assert_eq!(parse_level(b"\0grub,7\n").unwrap().len(), 0);
}

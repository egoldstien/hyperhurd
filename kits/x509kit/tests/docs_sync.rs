//! The documentation set stays in step with the matrix: every RFC the matrix names is in `docs/sources.md`, and every
//! file under `docs/notes` is listed in `docs/layout.md`.

use std::collections::BTreeSet;
use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Every `RFC <digits>` in `text`, as the digits.
fn rfc_numbers(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = text;
    while let Some(i) = rest.find("RFC ") {
        let digits: String = rest[i + 4..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if !digits.is_empty() {
            out.insert(digits);
        }
        rest = &rest[i + 4..];
    }
    out
}

#[test]
fn every_rfc_in_the_matrix_is_in_sources() {
    let table_lines: String = read("ROADMAP.md")
        .lines()
        .filter(|l| l.trim_start().starts_with('|'))
        .collect::<Vec<_>>()
        .join("\n");
    let cited = rfc_numbers(&table_lines);
    assert!(cited.len() > 5, "found too few RFCs: {cited:?}");
    let sources = rfc_numbers(&read("docs/sources.md"));
    let missing: Vec<_> = cited.difference(&sources).collect();
    assert!(
        missing.is_empty(),
        "not in docs/sources.md: RFC {missing:?}"
    );
    // The scanner reads a number after `RFC ` and nothing else.
    assert_eq!(
        rfc_numbers("RFC 5280 §6 and RFCs 12, RFC x, RFC 9618."),
        BTreeSet::from(["5280".to_owned(), "9618".to_owned()])
    );
}

#[test]
fn every_note_is_listed_in_layout() {
    let layout = read("docs/layout.md");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/notes");
    let mut n = 0;
    for entry in std::fs::read_dir(dir).expect("docs/notes").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        n += 1;
        assert!(
            layout.contains(&format!("`{name}`")),
            "docs/layout.md does not list docs/notes/{name}"
        );
    }
    assert!(n >= 5, "docs/notes holds {n} files");
}

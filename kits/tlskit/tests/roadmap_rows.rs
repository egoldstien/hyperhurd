//! The obligation matrix in `ROADMAP.md` is checked against the test suite.
//!
//! Every row of the `Status | Obligation | Anchor | Test` table must have a status of `[ok]` or `[open]`, and
//! name tests as `module::test_name`, where `tests/<module>.rs` holds a `#[test] fn test_name`, or, for a test in a
//! member crate of the workspace, as `<member>/tests/<module>::test_name` (the path from this directory, `<member>`
//! being a `tlskit-*` directory). An `[ok]` row's
//! tests are live; an `[open]` row's first test is an `#[ignore = "not implemented..."]` stub. Row ids derived from the
//! Obligation text by the `projecthub` rule (see `docs/notes/roadmap-rows.md`) are unique, a test is named by one row,
//! and every path an Anchor cell names exists. Anything `projecthub sync --check` would refuse (an unknown status, a
//! row whose cells do not split into four, an empty Obligation, an `[ok]` row naming no test, a second table with a
//! `Status | Obligation` header) is reported here first.
//!
//! Known mismatches are listed in [`KNOWN`], one entry each. A new mismatch fails the test, and so does an entry
//! that no longer matches anything, so the table cannot go stale. Rows named here are the parent's to fix;
//! `docs/notes/roadmap-rows.md` explains the rules.

mod cryptokit_src;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use tlskit::sha1::sha1;

const ROADMAP: &str = include_str!("../ROADMAP.md");

/// Rows whose Test cell may say `review, no test` instead of naming a test. None today.
const REVIEW_ONLY: &[&str] = &[];

/// Tests that more than one row may name, because the rows describe the same behaviour from two sides.
const SHARED_TESTS: &[&str] = &[];

/// Known mismatches, each `"<kind>: <subject>"`. Known mismatch, parent to fix.
const KNOWN: &[&str] = &[];

struct Row {
    /// 1-based line in `ROADMAP.md`.
    line: usize,
    status: String,
    obligation: String,
    anchor: String,
    tests: Vec<String>,
    test_cell: String,
}

/// Cells between pipes, as `projecthub` splits them: a backslash-escaped pipe does not split a cell.
fn cells(line: &str) -> Vec<String> {
    let b = line.as_bytes();
    let bars: Vec<usize> = (0..b.len())
        .filter(|&i| b[i] == b'|' && (i == 0 || b[i - 1] != b'\\'))
        .collect();
    bars.windows(2)
        .map(|w| line[w[0] + 1..w[1]].trim().to_owned())
        .collect()
}

fn is_separator(line: &str) -> bool {
    let c = cells(line);
    !c.is_empty()
        && c.iter()
            .all(|x| x.contains('-') && x.chars().all(|ch| "-: ".contains(ch)))
}

const HEADER: [&str; 4] = ["status", "obligation", "anchor", "test"];

/// Rows of every table `projecthub` would read as an obligation matrix (a table of consecutive lines starting
/// with a pipe, whose header begins `Status` and has an `Obligation` column), plus the problems with the table
/// shape itself. `projecthub` locates columns by header name; here the header must be exactly the four columns.
fn rows_and_shape(text: &str) -> (Vec<Row>, Vec<String>) {
    let lines: Vec<&str> = text.lines().collect();
    let mut runs: Vec<Vec<usize>> = Vec::new();
    let mut cur: Vec<usize> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if l.trim_start().starts_with('|') {
            cur.push(i);
        } else if !cur.is_empty() {
            runs.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        runs.push(cur);
    }
    let (mut out, mut shape) = (Vec::new(), Vec::new());
    for run in runs {
        if run.len() < 2 || !is_separator(lines[run[1]]) {
            continue;
        }
        let header: Vec<String> = cells(lines[run[0]])
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        if header.first().map(String::as_str) != Some("status")
            || !header.iter().any(|h| h == "obligation")
        {
            continue;
        }
        let at = run[0] + 1;
        if header != HEADER {
            shape.push(format!(
                "table header: line {at} is {header:?}, projecthub reads it as a matrix but this crate's rows are Status | Obligation | Anchor | Test"
            ));
            continue;
        }
        for &i in &run[2..] {
            let c = cells(lines[i]);
            if c.len() != 4 {
                shape.push(format!(
                    "cell count: line {} has {} cells, a row has four (an unescaped `|` inside a cell shifts the columns projecthub reads)",
                    i + 1,
                    c.len()
                ));
                continue;
            }
            let tests = c[3]
                .split(';')
                .map(|t| t.trim().trim_matches('`').trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect();
            out.push(Row {
                line: i + 1,
                status: c[0].clone(),
                obligation: c[1].clone(),
                anchor: c[2].clone(),
                tests,
                test_cell: c[3].clone(),
            });
        }
    }
    (out, shape)
}

fn rows() -> Vec<Row> {
    rows_and_shape(ROADMAP).0
}

/// The words of an Obligation as `projecthub` takes them: lower-cased, maximal runs of `[a-z0-9]`.
fn words(obligation: &str) -> Vec<String> {
    obligation
        .to_ascii_lowercase()
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The `projecthub` id of a row, without the scope (`roadmap.` for the top-level ROADMAP.md) and without the
/// `-2` collision suffix: the first six words joined by `-` and cut at 40 characters (then stripped of `-`; `row`
/// when empty), then six hex digits of the SHA-1 of the first 80 characters of the words joined by one space.
fn derived_id(obligation: &str) -> String {
    let w = words(obligation);
    let mut slug = w.iter().take(6).cloned().collect::<Vec<_>>().join("-");
    slug.truncate(40);
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "row" } else { slug };
    let joined = w.join(" ");
    let head = &joined.as_bytes()[..joined.len().min(80)];
    let d = sha1(head);
    format!("{slug}-{:02x}{:02x}{:02x}", d[0], d[1], d[2])
}

/// `projecthub`'s `names_a_test`: an empty Test cell, `none` and `none: why` name nothing.
fn names_a_test(cell: &str) -> bool {
    let t = cell
        .trim()
        .trim_matches(|c| c == '`' || c == '*')
        .trim()
        .to_ascii_lowercase();
    let none = t.strip_prefix("none").is_some_and(|rest| {
        !rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    !t.is_empty() && !none
}

struct TestFn {
    ignored: bool,
    ignore_reason: String,
    has_test_attr: bool,
}

/// Find `fn <name>(` at the start of a line (after `pub`) in a test file and read the attributes above it.
fn find_fn(source: &str, name: &str) -> Option<TestFn> {
    let lines: Vec<&str> = source.lines().collect();
    let needle = format!("fn {name}(");
    let at = lines.iter().position(|l| {
        let t = l.trim_start();
        let t = t.strip_prefix("pub ").unwrap_or(t);
        t.starts_with(&needle)
    })?;
    let mut f = TestFn {
        ignored: false,
        ignore_reason: String::new(),
        has_test_attr: false,
    };
    let mut j = at;
    while j > 0 {
        j -= 1;
        let t = lines[j].trim();
        if t == "#[test]" {
            f.has_test_attr = true;
        } else if let Some(rest) = t.strip_prefix("#[ignore") {
            f.ignored = true;
            f.ignore_reason = rest
                .trim_start_matches([' ', '='])
                .trim_start_matches('"')
                .to_owned();
        } else if !(t.starts_with("#[") || t.starts_with("///")) {
            break;
        }
    }
    Some(f)
}

/// The file a test cell's module part names: `tests/<module>.rs` of this crate, or `<member>/tests/<module>.rs` for the
/// path-qualified form. `None` for any other shape (so `..` or a deeper path is a missing file, not a read).
fn test_file(root: &Path, module: &str) -> Option<std::path::PathBuf> {
    let ident = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    match module.split('/').collect::<Vec<_>>().as_slice() {
        [m] if ident(m) => Some(root.join("tests").join(format!("{m}.rs"))),
        [member, "tests", m]
            if member.starts_with("tlskit-") && ident(&member.replace('-', "_")) && ident(m) =>
        {
            Some(root.join(member).join("tests").join(format!("{m}.rs")))
        }
        _ => None,
    }
}

fn read_test_file(
    root: &Path,
    module: &str,
    cache: &mut BTreeMap<String, Option<String>>,
) -> Option<String> {
    cache
        .entry(module.to_owned())
        .or_insert_with(|| test_file(root, module).and_then(|p| std::fs::read_to_string(p).ok()))
        .clone()
}

/// Paths an Anchor cell names between backticks: `src/..`, `docs/..`, `tests/..`, `tlskit-<member>/..`.
fn anchor_paths(anchor: &str) -> Vec<String> {
    anchor
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|s| {
            ["src/", "docs/", "tests/", "tlskit-"]
                .iter()
                .any(|p| s.starts_with(p))
        })
        .map(str::to_owned)
        .collect()
}

/// Every ignored test under tests/ must be the first test of some open row.
fn orphan_stubs(root: &Path, all: &[Row], out: &mut Vec<String>) {
    let open_first: BTreeSet<String> = all
        .iter()
        .filter(|r| r.status == "[open]")
        .filter_map(|r| r.tests.first().cloned())
        .collect();
    // This crate's tests (named `module`) and each member crate's (named `<member>/tests/<module>`).
    let mut dirs = vec![(root.join("tests"), String::new())];
    let mut members: Vec<String> = std::fs::read_dir(root)
        .expect("crate root")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("tlskit-") && root.join(n).join("tests").is_dir())
        .collect();
    members.sort();
    for m in members {
        dirs.push((root.join(&m).join("tests"), format!("{m}/tests/")));
    }
    let mut files: Vec<(std::path::PathBuf, String)> = Vec::new();
    for (dir, prefix) in dirs {
        let mut here: Vec<_> = std::fs::read_dir(&dir)
            .expect("tests directory")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
            .collect();
        here.sort();
        files.extend(here.into_iter().map(|p| (p, prefix.clone())));
    }
    for (path, prefix) in files {
        let module = format!(
            "{prefix}{}",
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
        );
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if !l.trim_start().starts_with("#[ignore") {
                continue;
            }
            // Timing smoke tests are slow and noise-prone by nature; they are run by hand and no row names them.
            if l.contains("#[ignore = \"timing smoke test") {
                continue;
            }
            let name = lines[i + 1..]
                .iter()
                .find_map(|l| l.trim_start().strip_prefix("fn "))
                .and_then(|r| r.split('(').next())
                .unwrap_or("?");
            let full = format!("{module}::{name}");
            if !open_first.contains(&full) {
                out.push(format!(
                    "orphan stub: {full} is #[ignore]d but no open row names it first"
                ));
            }
        }
    }
}

fn problems() -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cache = BTreeMap::new();
    let (all, mut out) = rows_and_shape(ROADMAP);
    assert!(all.len() > 20, "the matrix was not found in ROADMAP.md");

    let mut ids: BTreeMap<String, String> = BTreeMap::new();
    let mut named: BTreeMap<String, String> = BTreeMap::new();

    for row in &all {
        let id = derived_id(&row.obligation);
        let who = format!("row {id} (line {})", row.line);
        if row.obligation.is_empty() {
            out.push(format!("empty obligation: {who}"));
        }
        if row.status == "[ok]" && !names_a_test(&row.test_cell) {
            out.push(format!(
                "ok without test: {who} names no test, projecthub refuses it"
            ));
        }
        if row.status != "[ok]" && row.status != "[open]" {
            out.push(format!("status: {who} has status {:?}", row.status));
        }
        if let Some(first) = ids.insert(id.clone(), row.line.to_string()) {
            out.push(format!(
                "duplicate id: {who} repeats line {first} (projecthub would suffix it -2 and the issue would follow file order)"
            ));
        }
        for p in anchor_paths(&row.anchor) {
            // A primitive's source is in `cryptokit`, the crate this one is built against (2026-12-12).
            if !root.join(&p).exists() && !cryptokit_src::dir().join(&p).exists() {
                out.push(format!("anchor path: {who} names missing {p}"));
            }
        }

        let review = row
            .test_cell
            .trim_matches('`')
            .starts_with("review, no test");
        if review {
            if !REVIEW_ONLY.iter().any(|w| row.obligation.starts_with(w)) {
                out.push(format!(
                    "review row: {who} says `review, no test` but is not allowed"
                ));
            }
            continue;
        }
        if row.tests.is_empty() {
            out.push(format!("no test: {who} names no test"));
        }
        for (n, t) in row.tests.iter().enumerate() {
            let Some((module, name)) = t.rsplit_once("::") else {
                out.push(format!(
                    "test form: {who} names {t:?}, not module::test_name"
                ));
                continue;
            };
            if module.is_empty() || name.contains("::") || name.is_empty() {
                out.push(format!(
                    "test form: {who} names {t:?}, not module::test_name"
                ));
                continue;
            }
            if let Some(first) = named.insert(t.clone(), id.clone()) {
                if !SHARED_TESTS.contains(&t.as_str()) {
                    out.push(format!("shared test: {t} named by {first} and {id}"));
                }
            }
            let Some(source) = read_test_file(root, module, &mut cache) else {
                out.push(format!(
                    "missing file: {who}: {t} has no {}",
                    test_file(root, module).map_or_else(
                        || format!("test file for module {module:?}"),
                        |p| p.strip_prefix(root).unwrap_or(&p).display().to_string()
                    )
                ));
                continue;
            };
            let Some(f) = find_fn(&source, name) else {
                out.push(format!("missing test: {who}: {t} has no fn {name}"));
                continue;
            };
            if !f.has_test_attr && !f.ignored {
                out.push(format!("not a test: {who}: {t} has no #[test]"));
            }
            if row.status == "[ok]" && f.ignored {
                out.push(format!("ok but ignored: {who}: {t}"));
            }
            if row.status == "[open]" && n == 0 {
                if !f.ignored {
                    out.push(format!("open but live: {who}: {t} is not #[ignore]d"));
                } else if !f.ignore_reason.starts_with("not implemented") {
                    out.push(format!(
                        "ignore reason: {who}: {t} does not begin `not implemented`",
                    ));
                }
            }
        }
    }

    orphan_stubs(root, &all, &mut out);
    out
}

#[test]
fn roadmap_rows_match_the_test_suite() {
    let found = problems();
    let known: BTreeSet<&str> = KNOWN.iter().copied().collect();
    // KNOWN entries omit the ` (line N)` a problem carries, so that inserting a row does not stale them.
    let bare = |p: &str| match (p.find(" (line "), p.find(')')) {
        (Some(a), Some(b)) if a < b => format!("{}{}", &p[..a], &p[b + 1..]),
        _ => p.to_owned(),
    };
    let unexpected: Vec<&String> = found
        .iter()
        .filter(|p| !known.contains(bare(p).as_str()))
        .collect();
    let stale: Vec<&&str> = known
        .iter()
        .filter(|k| !found.iter().any(|p| bare(p) == **k))
        .collect();
    assert!(
        unexpected.is_empty() && stale.is_empty(),
        "new mismatches (fix the row or the test):\n{}\nstale KNOWN entries (delete them):\n{}",
        unexpected
            .iter()
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n"),
        stale
            .iter()
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
}

#[test]
fn derived_id_matches_the_projecthub_rule() {
    // Values computed with `projecthub.db.parser.derived_id` (hashlib.sha1) on 2026-12-04, scope removed.
    assert_eq!(
        derived_id("Class 0 X.224 Connection Request: TPKT header, fixed part (rung 1)"),
        "class-0-x-224-connection-request-934f3e"
    );
    // Seven-plus long words: the slug is cut at 40 characters.
    assert_eq!(
        derived_id(
            "Supercalifragilisticexpialidocious extraordinarily antidisestablishmentarianism word"
        ),
        "supercalifragilisticexpialidocious-extra-0a370b"
    );
    // No word at all: slug `row`, hash of the empty string.
    assert_eq!(derived_id("!!!"), "row-da39a3");
    // Case and punctuation do not matter; an edit after the first 80 normalised characters does not rename.
    assert_eq!(derived_id("A, B; C!"), derived_id("a b c"));
    let base = "word ".repeat(20);
    assert_eq!(
        derived_id(&format!("{base}tail one")),
        derived_id(&format!("{base}tail two"))
    );
    assert_ne!(
        derived_id("alpha beta gamma"),
        derived_id("alpha beta delta")
    );
}

#[test]
fn names_a_test_follows_projecthub() {
    assert!(names_a_test("`hash::x`"));
    assert!(names_a_test("review, no test"));
    assert!(!names_a_test(""));
    assert!(!names_a_test("none"));
    assert!(!names_a_test("`None: reason`"));
    assert!(names_a_test("nonexistent::t"));
}

#[test]
fn table_shape_problems_are_reported() {
    let ok =
        "| Status | Obligation | Anchor | Test |\n|---|---|---|---|\n| [ok] | a | b | `m::t` |\n";
    let (r, s) = rows_and_shape(ok);
    assert_eq!((r.len(), s.len()), (1, 0));
    // An unescaped pipe inside a cell, and an escaped one.
    let bad = format!("{ok}| [ok] | a | b | c | `m::t` |\n");
    assert_eq!(rows_and_shape(&bad).1.len(), 1);
    let esc = format!("{ok}| [ok] | a \\| b | b | `m::t` |\n");
    assert_eq!(rows_and_shape(&esc).1.len(), 0);
    // A second table projecthub would read as a matrix, with other columns.
    let other =
        format!("{ok}\ntext\n\n| Status | Obligation | Test |\n|---|---|---|\n| [ok] | a | t |\n");
    assert_eq!(rows_and_shape(&other).1.len(), 1);
}

#[test]
fn every_row_parses() {
    let all = rows();
    assert!(
        all.iter()
            .all(|r| !r.obligation.is_empty() && !r.anchor.is_empty())
    );
}

#[test]
fn test_cells_name_a_file_of_this_crate_or_of_a_member() {
    let root = Path::new("/r");
    let at = |m: &str| test_file(root, m).map(|p| p.to_string_lossy().replace(char::from(92), "/"));
    assert_eq!(at("hash").as_deref(), Some("/r/tests/hash.rs"));
    assert_eq!(
        at("tlskit-io/tests/tcp").as_deref(),
        Some("/r/tlskit-io/tests/tcp.rs")
    );
    for bad in [
        "",
        "../x",
        "tlskit-io/tests/../x",
        "tlskit-io/tests/a/b",
        "tlskit-io/src/os",
        "other/tests/tcp",
        "tlskit-io/tests/",
        "tests/hash",
        "Hash",
    ] {
        assert_eq!(at(bad), None, "{bad:?}");
    }
}

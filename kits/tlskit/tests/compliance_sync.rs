//! The conformance matrices under `docs/compliance/*.tsv` are checked against the test suite (std only).
//!
//! Every `*.tsv` file there is a matrix of one specification: one row per normative statement, with the columns
//! `id`, `level`, `role`, `requirement`, `status`, `test` and an optional `note` (`docs/compliance/README.md` says how
//! to read one). The test iterates over every file in the directory, so a new matrix needs no edit here.
//!
//! What it enforces:
//!
//! * the header, the number of columns, a non-empty unique `id`, a known `level`, `role` and `status`, a non-empty
//!   `requirement`;
//! * `ok`, `partial` and `deviation` rows name at least one test, and every test named exists as a `#[test]` function
//!   that is **not** `#[ignore]`d (the test cell is `module::test_name`, with the same meaning as in `ROADMAP.md`:
//!   `tests/<module>.rs`, or `<member>/tests/<module>` for a member crate);
//! * `open` rows name nothing (`-`) or an `#[ignore = "not implemented ..."]` stub, so a built behaviour cannot hide
//!   behind an `open` row and an unbuilt one cannot be claimed by a live test;
//! * `na` rows name no test and give a reason in the `note`; `deviation` rows cite an owner decision (`D<n>`) in the
//!   `note`;
//! * the summary table of `docs/compliance/README.md`, where it has a line for a file, carries that file's counts.

#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const LEVELS: &[&str] = &[
    "MUST",
    "MUST NOT",
    "REQUIRED",
    "SHALL",
    "SHALL NOT",
    "SHOULD",
    "SHOULD NOT",
    "RECOMMENDED",
    "NOT RECOMMENDED",
    "OPTIONAL",
    "MAY",
];
const ROLES: &[&str] = &["client", "server", "both"];
const STATUSES: &[&str] = &["ok", "partial", "open", "na", "deviation"];
const HEADER: [&str; 6] = ["id", "level", "role", "requirement", "status", "test"];

struct Row {
    line: usize,
    id: String,
    level: String,
    role: String,
    requirement: String,
    status: String,
    tests: Vec<String>,
    note: String,
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn matrices() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(root().join("docs/compliance"))
        .expect("docs/compliance exists")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "tsv"))
        .collect();
    v.sort();
    v
}

/// The rows of one matrix and the problems with its shape.
fn parse(text: &str) -> (Vec<Row>, Vec<String>) {
    let mut rows = Vec::new();
    let mut problems = Vec::new();
    let mut seen_header = false;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if !seen_header {
            seen_header = true;
            if f.len() < 6 || f[..6] != HEADER || f.len() > 7 || (f.len() == 7 && f[6] != "note") {
                problems.push(format!(
                    "line {}: the header must be id, level, role, requirement, status, test[, note]",
                    i + 1
                ));
            }
            continue;
        }
        if f.len() != 6 && f.len() != 7 {
            problems.push(format!(
                "line {}: {} columns, a row has six or seven",
                i + 1,
                f.len()
            ));
            continue;
        }
        let tests = f[5]
            .split(';')
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != "-")
            .map(str::to_owned)
            .collect();
        rows.push(Row {
            line: i + 1,
            id: f[0].trim().to_owned(),
            level: f[1].trim().to_owned(),
            role: f[2].trim().to_owned(),
            requirement: f[3].trim().to_owned(),
            status: f[4].trim().to_owned(),
            tests,
            note: f.get(6).map_or(String::new(), |n| n.trim().to_owned()),
        });
    }
    if !seen_header {
        problems.push("no header row".to_owned());
    }
    (rows, problems)
}

struct TestFn {
    ignored: bool,
    ignore_reason: String,
    has_test_attr: bool,
}

/// `fn <name>(` at the start of a line in a test file, with the attributes above it (as `tests/roadmap_rows.rs`).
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

/// The file a test cell's module part names, or `None` for any shape other than `tests/<module>.rs` of this crate or
/// `<member>/tests/<module>.rs` of a `tlskit-*` member.
fn test_file(module: &str) -> Option<PathBuf> {
    let ident = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    match module.split('/').collect::<Vec<_>>().as_slice() {
        [m] if ident(m) => Some(root().join("tests").join(format!("{m}.rs"))),
        [member, "tests", m]
            if member.starts_with("tlskit-") && ident(&member.replace('-', "_")) && ident(m) =>
        {
            Some(root().join(member).join("tests").join(format!("{m}.rs")))
        }
        _ => None,
    }
}

/// Every problem of one matrix (`name` is the file name, used in the messages).
fn problems_of(name: &str, text: &str, readme: &str) -> Vec<String> {
    let (rows, mut out) = parse(text);
    let mut ids = BTreeSet::new();
    let mut cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &rows {
        let at = format!("{name}:{} ({})", r.line, r.id);
        if r.id.is_empty() || r.id.contains(char::is_whitespace) {
            out.push(format!("{at}: the id is empty or has a space"));
        } else if !ids.insert(r.id.clone()) {
            out.push(format!("{at}: duplicate id"));
        }
        if !LEVELS.contains(&r.level.as_str()) {
            out.push(format!("{at}: unknown level {:?}", r.level));
        }
        if !ROLES.contains(&r.role.as_str()) {
            out.push(format!("{at}: unknown role {:?}", r.role));
        }
        if r.requirement.is_empty() {
            out.push(format!("{at}: empty requirement"));
        }
        let Some(status) = STATUSES.iter().find(|s| **s == r.status) else {
            out.push(format!("{at}: unknown or missing status {:?}", r.status));
            continue;
        };
        *counts.entry(status).or_default() += 1;
        match *status {
            "na" => {
                if !r.tests.is_empty() {
                    out.push(format!("{at}: an na row names no test"));
                }
                if r.note.is_empty() {
                    out.push(format!("{at}: an na row gives its reason in the note"));
                }
            }
            "deviation" => {
                let has_decision = r.note.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
                    w.len() >= 2
                        && w.starts_with('D')
                        && w[1..]
                            .trim_end_matches(|c: char| c.is_ascii_lowercase())
                            .chars()
                            .all(|c| c.is_ascii_digit())
                        && w[1..].starts_with(|c: char| c.is_ascii_digit())
                });
                if !has_decision {
                    out.push(format!(
                        "{at}: a deviation cites its decision (D<n>) in the note"
                    ));
                }
            }
            _ => {}
        }
        if matches!(*status, "ok" | "partial" | "deviation") && r.tests.is_empty() {
            out.push(format!("{at}: a {status} row names a test"));
        }
        for t in &r.tests {
            let Some((module, fname)) = t.rsplit_once("::") else {
                out.push(format!("{at}: test {t:?} is not module::name"));
                continue;
            };
            let src = cache
                .entry(module.to_owned())
                .or_insert_with(|| test_file(module).and_then(|p| std::fs::read_to_string(p).ok()))
                .clone();
            let Some(src) = src else {
                out.push(format!("{at}: no test file for {t}"));
                continue;
            };
            let Some(f) = find_fn(&src, fname) else {
                out.push(format!("{at}: {t} does not exist"));
                continue;
            };
            if !f.has_test_attr {
                out.push(format!("{at}: {t} is not a #[test]"));
            }
            if *status == "open" {
                if !(f.ignored && f.ignore_reason.starts_with("not implemented")) {
                    out.push(format!(
                        "{at}: an open row names an #[ignore = \"not implemented...\"] stub, {t} is not one"
                    ));
                }
            } else if f.ignored {
                out.push(format!("{at}: {t} is #[ignore]d, so it proves nothing"));
            }
        }
    }
    if rows.is_empty() {
        out.push(format!("{name}: no rows"));
    }
    // The README's summary line for this file, when there is one: `| `file.tsv` | total | ok | partial | open | na | deviation |`.
    let key = format!("| `{name}` |");
    if let Some(l) = readme.lines().find(|l| l.starts_with(&key)) {
        let cells: Vec<&str> = l.split('|').map(str::trim).collect();
        let want = [
            rows.len(),
            counts.get("ok").copied().unwrap_or(0),
            counts.get("partial").copied().unwrap_or(0),
            counts.get("open").copied().unwrap_or(0),
            counts.get("na").copied().unwrap_or(0),
            counts.get("deviation").copied().unwrap_or(0),
        ];
        let got: Vec<usize> = cells
            .iter()
            .skip(2)
            .take(6)
            .filter_map(|c| c.parse().ok())
            .collect();
        if got != want {
            out.push(format!(
                "docs/compliance/README.md: the summary line of {name} says {got:?} (total, ok, partial, open, na, deviation), the matrix has {want:?}"
            ));
        }
    }
    out
}

#[test]
fn every_matrix_row_is_well_formed_and_its_tests_exist() {
    let readme =
        std::fs::read_to_string(root().join("docs/compliance/README.md")).unwrap_or_default();
    let files = matrices();
    assert!(!files.is_empty(), "docs/compliance holds no matrix");
    let mut all = Vec::new();
    for p in files {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&p).expect("matrix readable");
        all.extend(problems_of(&name, &text, &readme));
    }
    assert!(
        all.is_empty(),
        "{} problem(s):\n{}",
        all.len(),
        all.join("\n")
    );
}

/// The checker has teeth: each kind of fault is reported on a small synthetic matrix.
#[test]
fn the_checker_reports_each_kind_of_fault() {
    let head = "id\tlevel\trole\trequirement\tstatus\ttest\tnote\n";
    let probe = |rows: &str| problems_of("x.tsv", &format!("{head}{rows}"), "").join("\n");
    // A good row naming a real, live test.
    let good =
        "1-p1-s1\tMUST\tboth\tr\tok\tcompliance_sync::the_checker_reports_each_kind_of_fault\t\n";
    assert_eq!(probe(good), "");
    // An open row may name a stub, and only a stub.
    let stub = "1-p1-s1\tMUST\tboth\tr\topen\tcompliance_rfc9846::server_supported_groups_and_certificate_authorities_not_implemented\t\n";
    assert_eq!(probe(stub), "");
    assert_eq!(probe("1-p1-s1\tMUST\tboth\tr\topen\t-\t\n"), "");
    for (rows, what) in [
        (
            "1-p1-s1\tMUST\tboth\tr\t\t-\t\n",
            "unknown or missing status",
        ),
        ("1-p1-s1\tMUST\tboth\tr\tok\t-\t\n", "names a test"),
        (
            "1-p1-s1\tMUST\tboth\tr\tok\tnosuch::test\t\n",
            "no test file",
        ),
        (
            "1-p1-s1\tMUST\tboth\tr\tok\tcompliance_rfc9846::server_supported_groups_and_certificate_authorities_not_implemented\t\n",
            "#[ignore]d",
        ),
        (
            "1-p1-s1\tMUST\tboth\tr\tpartial\tcompliance_rfc9846::server_supported_groups_and_certificate_authorities_not_implemented\t\n",
            "#[ignore]d",
        ),
        (
            "1-p1-s1\tMUST\tboth\tr\tok\tcompliance_sync::nosuchfn\t\n",
            "does not exist",
        ),
        ("1-p1-s1\tMUST\tboth\tr\tna\t-\t\n", "reason in the note"),
        (
            "1-p1-s1\tMUST\tboth\tr\tdeviation\tcompliance_sync::the_checker_reports_each_kind_of_fault\tno id\n",
            "cites its decision",
        ),
        ("1-p1-s1\tSHOUT\tboth\tr\tna\t-\twhy\n", "unknown level"),
        ("1-p1-s1\tMUST\tnobody\tr\tna\t-\twhy\n", "unknown role"),
        (
            "1-p1-s1\tMUST\tboth\tr\tna\t-\twhy\n1-p1-s1\tMUST\tboth\tr\tna\t-\twhy\n",
            "duplicate id",
        ),
        ("1-p1-s1\tMUST\tboth\tr\tna\n", "columns"),
        (
            "1-p1-s1\tMUST\tboth\tr\topen\tcompliance_sync::the_checker_reports_each_kind_of_fault\t\n",
            "stub",
        ),
    ] {
        let p = probe(rows);
        assert!(p.contains(what), "{what}: got {p:?}");
    }
    // A summary line that disagrees with the matrix is reported; one that agrees is not.
    let rows = format!("{head}{good}");
    let wrong = "| `x.tsv` | 9 | 9 | 0 | 0 | 0 | 0 |\n";
    assert!(
        problems_of("x.tsv", &rows, wrong)
            .join("\n")
            .contains("summary line")
    );
    let right = "| `x.tsv` | 1 | 1 | 0 | 0 | 0 | 0 |\n";
    assert!(problems_of("x.tsv", &rows, right).is_empty());
}

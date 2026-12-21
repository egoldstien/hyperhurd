//! The obligation matrix in `ROADMAP.md` is checked against the test suite.
//!
//! Every row of the `Status | Obligation | Anchor | Test` table must have a status of `[ok]` or `[open]`, and
//! name tests as `module::test_name`, where `tests/<module>.rs` holds a `#[test] fn test_name`. An `[ok]` row's
//! tests are live; an `[open]` row's first test is an `#[ignore = "not implemented..."]` stub. Row ids derived from the
//! Obligation text by the `projecthub` rule (see `docs/notes/roadmap-rows.md`) are unique, a test is named by one row,
//! every path an Anchor cell names exists, and every `Depends on:` entry names a test of the same or an earlier
//! milestone. Anything `projecthub sync --check` would refuse (an unknown status, a row whose cells do not split into
//! four, an empty Obligation, an `[ok]` row naming no test, a second table with a `Status | Obligation` header) is
//! reported here first.
//!
//! The crate has no SHA-1 and may add no dependency, so the row-id hash is a std-only SHA-1 written below from RFC 3174
//! sections 4 to 6 and checked against the RFC 3174 section 7.3 vectors.
//!
//! Known mismatches are listed in [`KNOWN`], one entry each. A new mismatch fails the test, and so does an entry
//! that no longer matches anything, so the table cannot go stale.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const ROADMAP: &str = include_str!("../ROADMAP.md");

/// A module written `pemkit-crypt/<file>` in a Test cell is `extras/pemkit-crypt/tests/<file>.rs`: the decryption
/// extra is a separate package (it needs tlskit, which the core must not name), and its tests live in its own
/// directory. `pemkit-cli/<file>` is `extras/pemkit-cli/tests/<file>.rs`, the command line package, in the same way.
const MEMBERS: &[(&str, &str)] = &[
    ("pemkit-crypt/", "extras/pemkit-crypt/tests"),
    ("pemkit-cli/", "extras/pemkit-cli/tests"),
];

/// Rows whose Test cell may say `review, no test` instead of naming a test. None.
const REVIEW_ONLY: &[&str] = &[];

/// Tests that more than one row may name. None.
const SHARED_TESTS: &[&str] = &[];

/// Known mismatches, each `"<kind>: <subject>"`. None.
const KNOWN: &[&str] = &[];

/// SHA-1 of `data`, RFC 3174 section 4 (padding), section 5 (functions and constants) and section 6.1 (method 1).
// The names are those of RFC 3174 section 6.1 (A to E, H, W, K, f).
#[allow(clippy::many_single_char_names)]
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (t, word) in block.chunks_exact(4).enumerate() {
            w[t] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (t, wt) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(*wt)
                .wrapping_add(k);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hex(d: &[u8]) -> String {
    use std::fmt::Write as _;
    d.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02X}");
        s
    })
}

struct Row {
    /// 1-based line in the roadmap text.
    line: usize,
    /// Index of the `### M<n>` heading above the table, `usize::MAX` when none.
    milestone: usize,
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

/// The milestone number of a `### M<n> ...` heading line.
fn milestone_of(line: &str) -> Option<usize> {
    let rest = line.strip_prefix("### M")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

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
        let milestone = lines[..run[0]]
            .iter()
            .rev()
            .find_map(|l| milestone_of(l))
            .unwrap_or(usize::MAX);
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
                milestone,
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

/// The words of an Obligation as `projecthub` takes them: lower-cased, maximal runs of `[a-z0-9]`.
fn words(obligation: &str) -> Vec<String> {
    obligation
        .to_ascii_lowercase()
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The `projecthub` id of a row, without the scope and without the `-2` collision suffix: the first six words
/// joined by `-` and cut at 40 characters (then stripped of `-`; `row` when empty), then six hex digits of the SHA-1
/// of the first 80 characters of the words joined by one space.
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

/// The `Depends on:` entries at the end of an Obligation: `None` when the marker is missing, an empty list for
/// `Depends on: nothing.`
fn dependencies(obligation: &str) -> Option<Vec<String>> {
    let at = obligation.rfind("Depends on:")?;
    let list = obligation[at + "Depends on:".len()..]
        .trim()
        .trim_end_matches('.');
    if list.trim() == "nothing" {
        return Some(Vec::new());
    }
    Some(list.split(',').map(|s| s.trim().to_owned()).collect())
}

/// Problems with the `Depends on:` lists of a roadmap text: a missing list, an unknown test, a dependency on the
/// row's own test, and an edge to a later milestone.
fn dependency_problems(text: &str) -> Vec<String> {
    let (rows, _) = rows_and_shape(text);
    let mut at: BTreeMap<&str, usize> = BTreeMap::new();
    for row in &rows {
        for t in &row.tests {
            at.insert(t.as_str(), row.milestone);
        }
    }
    let mut out = Vec::new();
    for row in &rows {
        let who = format!("row {} (line {})", derived_id(&row.obligation), row.line);
        let Some(deps) = dependencies(&row.obligation) else {
            out.push(format!("no dependency list: {who} has no `Depends on:`"));
            continue;
        };
        for d in deps {
            if row.tests.contains(&d) {
                out.push(format!("self dependency: {who} depends on its own {d}"));
            }
            match at.get(d.as_str()) {
                None => out.push(format!("unknown dependency: {who} depends on {d}")),
                Some(&m) if m > row.milestone => out.push(format!(
                    "forward dependency: {who} depends on {d} of a later milestone"
                )),
                Some(_) => {}
            }
        }
    }
    out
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

fn read_test_file(
    root: &Path,
    module: &str,
    cache: &mut BTreeMap<String, Option<String>>,
) -> Option<String> {
    // `pemkit-crypt/<file>` names a test of the extra package, `extras/pemkit-crypt/tests/<file>.rs`; the same for
    // `pemkit-cli/<file>`.
    let member = MEMBERS
        .iter()
        .find_map(|(prefix, dir)| module.strip_prefix(prefix).map(|file| (dir, file)));
    let path = match member {
        Some((dir, file)) => root.join(dir).join(format!("{file}.rs")),
        None => root.join("tests").join(format!("{module}.rs")),
    };
    cache
        .entry(module.to_owned())
        .or_insert_with(|| std::fs::read_to_string(path).ok())
        .clone()
}

/// Paths an Anchor cell names between backticks: `src/..`, `docs/..`, `tests/..`.
fn anchor_paths(anchor: &str) -> Vec<String> {
    anchor
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|s| ["src/", "docs/", "tests/"].iter().any(|p| s.starts_with(p)))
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
    let dir = root.join("tests");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("tests directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();
    files.sort();
    for path in files {
        let module = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if !l.trim_start().starts_with("#[ignore") {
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
        if row.milestone == usize::MAX {
            out.push(format!(
                "no milestone: {who} is under no `### M<n>` heading"
            ));
        }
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
            if !root.join(&p).exists() {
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
            let Some((module, name)) = t.split_once("::") else {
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
                out.push(format!("missing file: {who}: {t} has no tests/{module}.rs"));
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

    out.extend(dependency_problems(ROADMAP));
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
fn sha1_matches_the_rfc_3174_vectors() {
    // RFC 3174 section 7.3 TEST1 to TEST4 and their results.
    assert_eq!(
        hex(&sha1(b"abc")),
        "A9993E364706816ABA3E25717850C26C9CD0D89D"
    );
    assert_eq!(
        hex(&sha1(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "84983E441C3BD26EBAAE4AA1F95129E5E54670F1"
    );
    assert_eq!(
        hex(&sha1(&vec![b'a'; 1_000_000])),
        "34AA973CD4C4DAA4F61EEB2BDBAD27316534016F"
    );
    let block = "01234567012345670123456701234567".repeat(2).repeat(10);
    assert_eq!(
        hex(&sha1(block.as_bytes())),
        "DEA356A2CDDD90C7A7ECEDC5EBB563934F460452"
    );
    // Empty input (padding alone): the value tlskit's test pins as `row-da39a3` from projecthub's hashlib run.
    assert_eq!(&hex(&sha1(b""))[..6], "DA39A3");
    // Padding edges: 55, 56 and 64 octets change the block count; they must differ from each other.
    let edges: BTreeSet<String> = [55usize, 56, 63, 64, 65]
        .iter()
        .map(|&n| hex(&sha1(&vec![b'x'; n])))
        .collect();
    assert_eq!(edges.len(), 5);
}

#[test]
fn derived_id_matches_the_projecthub_rule() {
    // Values computed with `projecthub.db.parser.derived_id` (hashlib.sha1) on 2026-12-04 and pinned by tlskit's
    // `tests/roadmap_rows.rs`, copied here; pemkit's own rows were not run through projecthub.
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
fn dependency_check_rejects_a_forward_edge() {
    let table = |m1: &str, m2: &str| {
        format!(
            "### M1 First\n\n| Status | Obligation | Anchor | Test |\n|---|---|---|---|\n| [open] | one. {m1} | a | `x::one` |\n\n### M2 Second\n\n| Status | Obligation | Anchor | Test |\n|---|---|---|---|\n| [open] | two. {m2} | a | `x::two` |\n"
        )
    };
    // Backward and nothing: fine.
    assert_eq!(
        dependency_problems(&table("Depends on: nothing.", "Depends on: x::one.")),
        Vec::<String>::new()
    );
    // A forward edge, an unknown test, a self edge and a missing list are each one problem.
    let fwd = dependency_problems(&table("Depends on: x::two.", "Depends on: nothing."));
    assert_eq!(fwd.len(), 1, "{fwd:?}");
    assert!(fwd[0].starts_with("forward dependency"));
    let unk = dependency_problems(&table("Depends on: x::nope.", "Depends on: nothing."));
    assert!(unk[0].starts_with("unknown dependency"), "{unk:?}");
    let slf = dependency_problems(&table("Depends on: x::one.", "Depends on: nothing."));
    assert!(slf[0].starts_with("self dependency"), "{slf:?}");
    let none = dependency_problems(&table("", "Depends on: nothing."));
    assert!(none[0].starts_with("no dependency list"), "{none:?}");
    // The real matrix has none of these.
    assert_eq!(dependency_problems(ROADMAP), Vec::<String>::new());
}

#[test]
fn member_qualified_tests_are_read_from_the_extra_package() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cache = BTreeMap::new();
    // `pemkit-crypt/<file>` is `extras/pemkit-crypt/tests/<file>.rs`, not `tests/<file>.rs`.
    let pbes2 = read_test_file(root, "pemkit-crypt/pbes2", &mut cache).expect("pbes2.rs");
    let f = find_fn(&pbes2, "pbes2_decrypts_an_encrypted_pkcs8_key").expect("the PBES2 test");
    assert!(f.has_test_attr && !f.ignored);
    assert!(read_test_file(root, "pemkit-crypt/no_such_file", &mut cache).is_none());
    // The core has no file of that name, so the unqualified form does not find it.
    assert!(read_test_file(root, "pbes2", &mut cache).is_none());
    // A prefix is a prefix of the whole module name, not a substring.
    assert!(read_test_file(root, "xpemkit-crypt/pbes2", &mut cache).is_none());
    // The command line package has its own directory, and the two prefixes are not interchangeable.
    let golden = read_test_file(root, "pemkit-cli/golden", &mut cache).expect("golden.rs");
    let f = find_fn(
        &golden,
        "inspect_describes_every_fixture_without_key_material",
    )
    .expect("the inspect test");
    assert!(f.has_test_attr && !f.ignored);
    assert!(read_test_file(root, "pemkit-crypt/golden", &mut cache).is_none());
    assert!(read_test_file(root, "pemkit-cli/pbes2", &mut cache).is_none());
    assert!(read_test_file(root, "golden", &mut cache).is_none());
}

#[test]
fn every_row_parses() {
    let (all, _) = rows_and_shape(ROADMAP);
    assert!(
        all.iter()
            .all(|r| !r.obligation.is_empty() && !r.anchor.is_empty())
    );
}

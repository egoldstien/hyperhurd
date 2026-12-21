//! `tests/path_map.tsv` says which tests belong to which source file; this test keeps it true (std only).
//!
//! It covers the root package `tlskit` (paths `src/x.rs`, tests `name`) and every workspace member, a directory with its
//! own `Cargo.toml` (paths `<member>/src/x.rs`, tests `<member>:name`, run with `cargo test -p <member>`):
//!
//! * every `src/*.rs` file has exactly one row, and no row names a file that is gone;
//! * every test a row names exists as `tests/<name>.rs`, and every `tests/*.rs` file is named by some row;
//! * the row of a `pub mod` is exactly the set of tests that name that module through the crate path (in the test
//!   file or in the support directories it declares with `mod`), so a new test that uses a module, or a test that stops
//!   using it, fails here until the map is edited;
//! * a private module's row (`=a,b`) names public modules whose source really uses it.
//!
//! The map is the reviewable statement of the layout (`docs/layout.md`, `docs/notes/ci-affected.md`); the selector in
//! `.github/workflows/ci.yml` still derives the full dependency closure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A package of the workspace: the root package (`dir` empty) or a member directory.
struct Pkg {
    dir: String,
    /// The crate name as written in a path: `tlskit`, `tlskit_der`.
    ident: String,
}

impl Pkg {
    /// `src/x.rs` or `<member>/src/x.rs`.
    fn rel(&self, p: &str) -> String {
        if self.dir.is_empty() {
            p.to_owned()
        } else {
            format!("{}/{p}", self.dir)
        }
    }
    /// How a row names a test: `name` for the root package, `<member>:name` for a member.
    fn test_id(&self, name: &str) -> String {
        if self.dir.is_empty() {
            name.to_owned()
        } else {
            format!("{}:{name}", self.dir)
        }
    }
    /// The catch-all row: `*` or `<member>/*`.
    fn star(&self) -> String {
        self.rel("*")
    }
}

fn packages() -> Vec<Pkg> {
    let mut v = vec![Pkg {
        dir: String::new(),
        ident: "tlskit".to_owned(),
    }];
    let mut members: Vec<String> = fs::read_dir(root())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.path().is_dir()
                && e.path().join("Cargo.toml").is_file()
                && e.path().join("src").is_dir()
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    members.sort();
    v.extend(members.into_iter().map(|d| Pkg {
        ident: d.replace('-', "_"),
        dir: d,
    }));
    v
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The file stems of `<dir>/*.rs`.
fn stems(dir: &str) -> BTreeSet<String> {
    fs::read_dir(root().join(dir))
        .unwrap_or_else(|e| panic!("{dir}: {e}"))
        .filter_map(Result::ok)
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_suffix(".rs")
                .map(str::to_owned)
        })
        .collect()
}

/// Source lines that are not comment-only.
fn code(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `pub mod` and private `mod` names of the package's `src/lib.rs`, and its root re-exports (`pub use m::{A, B};`)
/// mapped to the module they come from.
fn lib_mods(pkg: &Pkg) -> (BTreeSet<String>, BTreeSet<String>, BTreeMap<String, String>) {
    let (mut public, mut private, mut reexports) =
        (BTreeSet::new(), BTreeSet::new(), BTreeMap::new());
    for l in read(&pkg.rel("src/lib.rs")).lines() {
        if let Some(r) = l.strip_prefix("pub use ").and_then(|l| l.strip_suffix(';')) {
            let (m, names) = r.split_once("::").unwrap_or((r, ""));
            for n in names.trim_matches(|c| c == '{' || c == '}').split(',') {
                reexports.insert(n.trim().to_owned(), m.to_owned());
            }
            continue;
        }
        if let Some(n) = l.strip_prefix("pub mod ").and_then(|l| l.strip_suffix(';')) {
            public.insert(n.to_owned());
        } else if let Some(n) = l.strip_prefix("mod ").and_then(|l| l.strip_suffix(';')) {
            private.insert(n.to_owned());
        }
    }
    (public, private, reexports)
}

/// Every `.rs` file under `dir`, read and concatenated.
fn read_tree(dir: &PathBuf, out: &mut String) {
    let mut entries: Vec<_> = fs::read_dir(dir).unwrap().filter_map(Result::ok).collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for e in entries {
        let p = e.path();
        if p.is_dir() {
            read_tree(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push_str(&code(&fs::read_to_string(p).unwrap()));
            out.push('\n');
        }
    }
}

/// A test file's code plus the support directories (`mod name;` with `tests/name/`) and `#[path]` files it declares.
fn test_text(pkg: &Pkg, name: &str) -> String {
    let own = read(&pkg.rel(&format!("tests/{name}.rs")));
    let lines: Vec<&str> = own.lines().collect();
    let mut text = code(&own);
    for (i, l) in lines.iter().enumerate() {
        let Some(m) = l
            .trim()
            .strip_prefix("mod ")
            .and_then(|l| l.strip_suffix(';'))
        else {
            continue;
        };
        let dir = root().join(pkg.rel("tests")).join(m);
        if dir.is_dir() {
            read_tree(&dir, &mut text);
        } else if i > 0 {
            let prev = lines[i - 1].trim();
            if let Some(p) = prev
                .strip_prefix("#[path = \"")
                .and_then(|p| p.strip_suffix("\"]"))
            {
                text.push_str(&code(&read(&pkg.rel(&format!("tests/{p}")))));
            }
        }
    }
    text
}

fn ident(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    &s[..end]
}

/// The first identifier after each `<crate>::` and, for a `{ ... }` list, of each top-level item.
fn crate_paths(text: &str, krate: &str) -> BTreeSet<String> {
    let needle = format!("{krate}::");
    let needle = needle.as_str();
    let mut found = BTreeSet::new();
    let mut rest = text;
    while let Some(at) = rest.find(needle) {
        let at_ident =
            at == 0 || !rest[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
        rest = &rest[at + needle.len()..];
        if !at_ident {
            continue;
        }
        if let Some(group) = rest.strip_prefix('{') {
            let (mut depth, mut item_start, mut end) = (1usize, 0usize, group.len());
            let mut items = Vec::new();
            for (i, c) in group.char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            items.push(&group[item_start..i]);
                            end = i;
                            break;
                        }
                    }
                    ',' if depth == 1 => {
                        items.push(&group[item_start..i]);
                        item_start = i + 1;
                    }
                    _ => {}
                }
            }
            for it in items {
                found.insert(ident(it.trim_start()).to_owned());
            }
            rest = &group[end..];
        } else {
            found.insert(ident(rest).to_owned());
        }
    }
    found
}

/// One row: the path column, and the tests column split on commas.
struct Row {
    path: String,
    /// `=a,b` rows (private modules) name public modules rather than tests.
    owners: bool,
    tests: Vec<String>,
}

fn rows() -> Vec<Row> {
    read("tests/path_map.tsv")
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let cols: Vec<&str> = l.split('\t').collect();
            assert_eq!(
                cols.len(),
                2,
                "path_map.tsv: want PATH<TAB>TESTS, got {l:?}"
            );
            let (owners, list) = cols[1]
                .strip_prefix('=')
                .map_or((false, cols[1]), |l| (true, l));
            Row {
                path: cols[0].to_owned(),
                owners,
                tests: list.split(',').map(str::to_owned).collect(),
            }
        })
        .collect()
}

#[test]
fn every_source_file_has_one_row_and_no_row_is_stale() {
    let mut want = BTreeSet::new();
    for pkg in packages() {
        want.extend(
            stems(&pkg.rel("src"))
                .into_iter()
                .map(|s| pkg.rel(&format!("src/{s}.rs"))),
        );
        want.insert(pkg.star());
    }
    let mut seen = BTreeSet::new();
    for r in rows() {
        assert!(
            seen.insert(r.path.clone()),
            "path_map.tsv: {} has two rows",
            r.path
        );
    }
    let missing: Vec<_> = want.difference(&seen).collect();
    let stale: Vec<_> = seen.difference(&want).collect();
    assert!(
        missing.is_empty(),
        "path_map.tsv has no row for {missing:?}"
    );
    assert!(
        stale.is_empty(),
        "path_map.tsv names files that do not exist: {stale:?}"
    );
}

#[test]
fn every_named_test_exists_and_every_test_is_named() {
    let mut have = BTreeSet::new();
    for pkg in packages() {
        have.extend(
            stems(&pkg.rel("tests"))
                .into_iter()
                .map(|t| pkg.test_id(&t)),
        );
    }
    let mut named = BTreeSet::new();
    for r in rows() {
        for t in &r.tests {
            if t == "-" || r.owners {
                continue;
            }
            assert!(
                have.contains(t),
                "path_map.tsv row {}: test `{t}` does not exist",
                r.path
            );
            named.insert(t.clone());
        }
    }
    let unnamed: Vec<_> = have.difference(&named).collect();
    assert!(
        unnamed.is_empty(),
        "test files named by no row of path_map.tsv: {unnamed:?}"
    );
}

#[test]
fn a_public_module_row_is_exactly_the_tests_that_name_it() {
    let by_path: BTreeMap<String, Row> = rows().into_iter().map(|r| (r.path.clone(), r)).collect();
    for pkg in packages() {
        let (public, _, reexports) = lib_mods(&pkg);
        let mut users: BTreeMap<String, BTreeSet<String>> = public
            .iter()
            .map(|m| (m.clone(), BTreeSet::new()))
            .collect();
        for t in stems(&pkg.rel("tests")) {
            for used in crate_paths(&test_text(&pkg, &t), &pkg.ident) {
                let m = reexports.get(&used).cloned().unwrap_or(used);
                if let Some(set) = users.get_mut(&m) {
                    set.insert(pkg.test_id(&t));
                }
            }
        }
        for m in &public {
            let path = pkg.rel(&format!("src/{m}.rs"));
            let row = by_path
                .get(&path)
                .unwrap_or_else(|| panic!("no row for {path}"));
            let listed: BTreeSet<String> =
                row.tests.iter().filter(|t| *t != "-").cloned().collect();
            let used = &users[m];
            assert_eq!(
                &listed, used,
                "{path}: row lists {listed:?}, tests naming the module are {used:?}"
            );
        }
    }
}

#[test]
fn a_private_module_row_names_public_modules_that_use_it() {
    let all = packages();
    for r in rows().into_iter().filter(|r| r.owners) {
        let pkg = all
            .iter()
            .rev()
            .find(|p| p.dir.is_empty() || r.path.starts_with(&format!("{}/", p.dir)))
            .expect("a package");
        let src_prefix = pkg.rel("src/");
        let stem = r
            .path
            .strip_prefix(&src_prefix)
            .and_then(|p| p.strip_suffix(".rs"))
            .expect("a src row");
        let (public, private, _) = lib_mods(pkg);
        assert!(
            private.contains(stem) || stem == "tls12_resume",
            "{}: `=` rows are for private modules only",
            r.path
        );
        for owner in &r.tests {
            assert!(
                public.contains(owner.as_str()),
                "{}: `{owner}` is not a pub mod",
                r.path
            );
            let src = code(&read(&pkg.rel(&format!("src/{owner}.rs"))));
            let uses_it = src.contains(&format!("{stem}::"))
                || src
                    .lines()
                    .any(|l| l.trim_start().starts_with("use ") && l.contains(stem));
            // a module attached with #[path] is part of its parent's file
            let attached = src.contains(&format!("\"{stem}.rs\""));
            assert!(
                uses_it || attached,
                "{}: {} does not use `{stem}`",
                r.path,
                pkg.rel(&format!("src/{owner}.rs"))
            );
        }
    }
}

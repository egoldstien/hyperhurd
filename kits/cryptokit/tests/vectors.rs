//! The vector obligations of `ROADMAP.md` (`docs/vectors.md`). What each case must do is asserted by the family tests;
//! these check that no file is missing, altered or unaccounted for.
#![cfg(feature = "sha2")]

#[path = "common/json.rs"]
mod json;

use cryptokit::hash::Hash;
use cryptokit::sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const PIN: &str = "c0cfeee0654850a5f407628a00381e6e685227cd";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn data() -> PathBuf {
    root().join("tests/data")
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn hex_digest(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Sha256::digest(&bytes)
        .as_bytes()
        .iter()
        .fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
}

/// The data rows of a tab-separated file: comment lines and the header line are skipped.
fn rows(path: &Path) -> Vec<Vec<String>> {
    text(path)
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .skip(1)
        .map(|l| l.split('\t').map(str::to_owned).collect())
        .collect()
}

/// `file -> (sha256, cases)` for every upstream file at the pin.
fn upstream() -> BTreeMap<String, (String, usize)> {
    rows(&data().join("wycheproof/UPSTREAM.tsv"))
        .into_iter()
        .map(|r| (r[0].clone(), (r[1].clone(), r[2].parse().unwrap())))
        .collect()
}

/// `file -> (status, reason)` over all manifests; a file listed twice fails.
fn accounted() -> BTreeMap<String, (String, String)> {
    let mut all = BTreeMap::new();
    for entry in std::fs::read_dir(data().join("wycheproof/manifest")).unwrap() {
        for r in rows(&entry.unwrap().path()) {
            let previous = all.insert(r[0].clone(), (r[1].clone(), r[2].clone()));
            assert!(previous.is_none(), "{} is listed twice", r[0]);
        }
    }
    all
}

fn run_files() -> Vec<String> {
    accounted()
        .into_iter()
        .filter(|(_, (status, _))| status == "run")
        .map(|(file, _)| file)
        .collect()
}

#[test]
fn wycheproof_every_file_accounted() {
    let (up, listed) = (upstream(), accounted());
    assert_eq!(up.len(), 359);
    assert_eq!(
        up.keys().collect::<Vec<_>>(),
        listed.keys().collect::<Vec<_>>()
    );
    for (file, (status, reason)) in &listed {
        assert!(matches!(status.as_str(), "run" | "excluded"), "{file}");
        assert!(!reason.trim().is_empty(), "{file} has no reason");
        let path = data().join("wycheproof").join(file);
        if status == "run" {
            assert_eq!(
                hex_digest(&path),
                up[file].0,
                "{file} is not the upstream file"
            );
        } else {
            assert!(!path.exists(), "{file} is here but listed as excluded");
        }
    }
    for entry in std::fs::read_dir(data().join("wycheproof")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if Path::new(&name).extension().is_some_and(|e| e == "json") {
            assert_eq!(listed[&name].0, "run", "{name}");
        }
    }
}

#[test]
fn wycheproof_no_case_dropped() {
    let up = upstream();
    // Every test source, the shared runners included.
    let mut sources = String::new();
    for dir in ["tests", "tests/common"] {
        for entry in std::fs::read_dir(root().join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("vectors.rs") {
                sources.push_str(&text(&path));
            }
        }
    }
    let run = run_files();
    assert!(run.len() >= 102, "only {} files are run", run.len());
    for file in run {
        let doc = json::parse(&text(&data().join("wycheproof").join(&file)));
        let cases: usize = doc
            .field("testGroups")
            .arr()
            .iter()
            .map(|g| g.field("tests").arr().len())
            .sum();
        assert_eq!(cases, up[&file].1, "{file}");
        let stem = file.trim_end_matches(".json").trim_end_matches("_test");
        // A runner may build the name from the parameter set.
        let sizes = ["44", "65", "87", "512", "768", "1024"];
        let named = sources.contains(stem)
            || sizes.iter().any(|size| {
                ["ks", "n"].iter().any(|var| {
                    let pattern = stem.replacen(&format!("_{size}"), &format!("_{{{var}}}"), 1);
                    pattern != stem && sources.contains(&pattern)
                })
            });
        assert!(named, "no test names {file}");
    }
}

#[test]
fn tlskit_vector_sets_carried() {
    let listed = accounted();
    let sets = rows(&data().join("tlskit_vectors.tsv"));
    assert!(sets.len() > 60);
    for r in sets {
        let (from, sha, here) = (&r[0], &r[1], &r[2]);
        if sha == "-" {
            // tlskit held a converted or copied form of an upstream file: the upstream file itself is run here.
            let file = here.trim_start_matches("wycheproof/");
            assert_eq!(listed[file].0, "run", "{from}");
        } else {
            assert_eq!(&hex_digest(&data().join(here)), sha, "{from}");
        }
    }
}

#[test]
fn drift_check_names_the_pinned_commit() {
    let workflow = text(&root().join(".github/workflows/wycheproof-drift.yml"));
    assert!(workflow.contains("schedule:"));
    assert!(workflow.contains("tests/data/wycheproof/UPSTREAM.tsv"));
    assert!(text(&data().join("wycheproof/UPSTREAM.tsv")).contains(PIN));
    assert!(workflow.contains(PIN));
}

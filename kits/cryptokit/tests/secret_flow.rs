//! Carried from tlskit 3e0632a `tests/robustness.rs` (its `secret_flow` module and the two tests that use it). The
//! file inventory it checks is in `docs/notes/secret-flow.md`. It reads source text only, so it needs no feature;
//! it fingerprints every `src/*.rs` whatever is enabled. The panic-freedom sweeps of that file are not here.

/// The review of `docs/notes/secret-flow.md` is tied to the source by a fingerprint, so that a change to a
/// reviewed file cannot go unreviewed. The note holds one table, "File inventory": every `src/*.rs` file with its
/// class (`secret`: reads or computes on secret values; `engine`: handles secrets but delegates the arithmetic;
/// `public`: only public values; `plan`: no code that matters), the number of branch sites in a `secret` file and
/// the number of `ct::eq(` call sites in every file. The test recomputes both numbers from the source (outside
/// the `#[cfg(test)]` module, comments skipped) and fails when a file is missing from the table, a table row
/// names no file, or a number differs. The fix for a failure is to re-read the changed code against the
/// questions at the end of the note, and then to update the table. What a "branch site" is: an occurrence of the
/// words `if`, `match`, `while`, `loop`, `return`, `break`, `continue`, or of `&&`, `||`, `?`, `.position(`,
/// `.rposition(`, `.any(`, `.all(`, `.find(`, `.contains(`, `.min(`, `.max(`, `unwrap_or`. It is a coarse
/// fingerprint: it notices that code changed, not that the change leaks.
mod secret_flow {
    use std::collections::BTreeMap;
    use std::path::Path;

    fn code_of(text: &str) -> String {
        // The unit-test module: the first `#[cfg(test)]` that is followed by `mod` (a `#[cfg(test)]` on a single item
        // earlier in the file, such as a test-only trait method, does not end the code).
        let end = text
            .match_indices("#[cfg(test)]")
            .find(|(i, m)| text[i + m.len()..].trim_start().starts_with("mod "))
            .map_or(text.len(), |(i, _)| i);
        text[..end]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn branch_sites(text: &str) -> usize {
        let code = code_of(text);
        let words = [
            "if", "match", "while", "loop", "return", "break", "continue",
        ];
        let mut n = 0;
        for w in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if words.contains(&w) {
                n += 1;
            }
        }
        for pat in [
            "&&",
            "||",
            "?",
            ".position(",
            ".rposition(",
            ".any(",
            ".all(",
            ".find(",
            ".contains(",
            ".min(",
            ".max(",
            "unwrap_or",
        ] {
            n += code.matches(pat).count();
        }
        n
    }

    pub fn eq_sites(text: &str) -> usize {
        code_of(text).matches("ct::eq(").count()
    }

    /// `file -> (class, branch sites, ct::eq sites)` from the note's inventory table.
    pub fn inventory(note: &str) -> BTreeMap<String, (String, Option<usize>, usize)> {
        let mut out = BTreeMap::new();
        for line in note.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            if cells.len() != 6 || !cells[1].starts_with("`src/") {
                continue;
            }
            let file = cells[1].trim_matches('`').to_owned();
            let sites = cells[3].parse().ok();
            let eqs = cells[4].parse().expect("ct::eq column is a number");
            out.insert(file, (cells[2].to_owned(), sites, eqs));
        }
        out
    }

    pub fn problems(root: &Path) -> Vec<String> {
        let note = std::fs::read_to_string(root.join("docs/notes/secret-flow.md")).expect("note");
        let table = inventory(&note);
        let mut out = Vec::new();
        let mut seen = Vec::new();
        let mut files: Vec<_> = std::fs::read_dir(root.join("src"))
            .expect("src")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
            .collect();
        files.sort();
        for path in files {
            let name = format!("src/{}", path.file_name().unwrap().to_str().unwrap());
            let text = std::fs::read_to_string(&path).unwrap();
            seen.push(name.clone());
            if std::env::var_os("CRYPTOKIT_PRINT_SECRET_FLOW").is_some() {
                println!(
                    "| `{name}` | CLASS | {} | {} |",
                    branch_sites(&text),
                    eq_sites(&text)
                );
            }
            let Some((class, sites, eqs)) = table.get(&name) else {
                out.push(format!(
                    "{name} is not in the File inventory of docs/notes/secret-flow.md"
                ));
                continue;
            };
            if !["secret", "engine", "public", "plan"].contains(&class.as_str()) {
                out.push(format!(
                    "{name}: class {class:?} is not secret, engine, public or plan"
                ));
            }
            let (have_eq, have_sites) = (eq_sites(&text), branch_sites(&text));
            if *eqs != have_eq {
                out.push(format!(
                    "{name}: the note says {eqs} ct::eq call sites, the source has {have_eq}"
                ));
            }
            match (class.as_str(), sites) {
                ("secret", Some(n)) if *n != have_sites => out.push(format!(
                    "{name}: the note says {n} branch sites, the source has {have_sites}"
                )),
                ("secret", None) => {
                    out.push(format!("{name}: a secret file needs a branch-site count"));
                }
                _ => {}
            }
        }
        for name in table.keys() {
            if !seen.contains(name) {
                out.push(format!("the note lists {name}, which is not in src/"));
            }
        }
        out
    }
}

#[test]
fn secret_dependent_branches_reviewed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let problems = secret_flow::problems(root);
    assert!(
        problems.is_empty(),
        "docs/notes/secret-flow.md (File inventory) no longer matches src/:\n  {}\n\
         Re-read the changed code against the questions at the end of the note, then update the table.",
        problems.join("\n  ")
    );
}

/// The fingerprint functions themselves, so that the test above cannot pass by counting nothing: a new branch, a
/// new early return, a new `ct::eq` call and a new `position` each move a count, comments and the test module
/// do not.
#[test]
fn secret_flow_fingerprint_counts_what_it_claims() {
    use secret_flow::{branch_sites, eq_sites};
    let base = "fn f(x: u8, y: u8) -> bool {\n    ct::eq(&[x], &[y])\n}\n";
    assert_eq!((branch_sites(base), eq_sites(base)), (0, 1));
    let branchy = "fn f(x: u8) -> u8 {\n    if x == 0 { return 1; }\n    x\n}\n";
    assert_eq!(branch_sites(branchy), 2);
    let lookup = "fn f(v: &[u8]) -> Option<usize> {\n    v.iter().position(|&b| b == 0)\n}\n";
    assert_eq!(branch_sites(lookup), 1);
    let short = "fn f(a: bool, b: bool) -> bool { a && b || a }\n";
    assert_eq!(branch_sites(short), 2);
    let commented = "// if x { return; } ct::eq(a, b)\nfn f() {}\n#[cfg(test)]\nmod t { fn g() { if true { ct::eq(a, b); } } }\n";
    assert_eq!((branch_sites(commented), eq_sites(commented)), (0, 0));
    // The table parser reads the note's row format.
    let t = secret_flow::inventory(
        "| File | Class | Branch sites | `ct::eq` sites |\n|---|---|---|---|\n| `src/aes.rs` | secret | 12 | 0 |\n| `src/error.rs` | engine | - | 1 |\n",
    );
    assert_eq!(
        t.get("src/aes.rs"),
        Some(&("secret".to_owned(), Some(12), 0))
    );
    assert_eq!(t.get("src/error.rs"), Some(&("engine".to_owned(), None, 1)));
}

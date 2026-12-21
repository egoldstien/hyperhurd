//! `pekit survey`: the digest comparison of `verify.rs` over every `MZ` file directly in one directory, read-only.
//! No recursion, symbolic links are not followed, one file is in memory at a time, and at most [`MAX_LISTED`] files are
//! listed. Like `digest`, it does NOT verify any signature.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use pekit::digest::Trailing;
use pekit::{Image, Limits};

use crate::json::J;
use crate::verify;

/// The most files one survey lists; the totals cover the listed files only.
const MAX_LISTED: usize = 10_000;

/// The result of one file as a whole; the totals count these, so they add up to the files listed.
const RESULTS: [(&str, &str); 6] = [
    ("match", "match"),
    ("mismatch", "mismatch"),
    ("unsupported-algorithm", "unsupported_algorithm"),
    ("no-digest-found", "no_digest_found"),
    ("unsigned", "unsigned"),
    ("error", "error"),
];

struct Header {
    machine: u16,
    machine_name: Option<&'static str>,
    pe32_plus: bool,
    subsystem: u16,
    subsystem_name: Option<&'static str>,
}

struct Comparison {
    algorithm: Option<&'static str>,
    outcome: &'static str,
    entries: u64,
    /// True for a signature nested in an entry, counted apart from the primary ones.
    nested: bool,
}

#[derive(Default)]
struct Row {
    name: String,
    header: Option<Header>,
    /// Distinct (algorithm, outcome) pairs, so a file with thousands of entries stays one short line.
    comparisons: Vec<Comparison>,
    error: Option<String>,
    /// The file-level result of the comparison, when one ran.
    compared: Option<&'static str>,
}

impl Row {
    fn has(&self, outcome: &str) -> bool {
        self.comparisons.iter().any(|c| c.outcome == outcome)
    }

    fn result(&self) -> &'static str {
        match self.compared {
            Some(r) if self.error.is_none() => r,
            _ => "error",
        }
    }
}

/// The `MZ` candidates of a directory: the first `cap` names in sort order, and whether any were left out.
struct Candidates {
    names: BTreeSet<OsString>,
    truncated: bool,
}

/// True for a file starting `MZ`; an error when its start cannot be read.
fn starts_mz(path: &Path) -> std::io::Result<bool> {
    let mut start = Vec::with_capacity(2);
    File::open(path)?.take(2).read_to_end(&mut start)?;
    Ok(start == b"MZ")
}

fn candidates(dir: &Path, cap: usize) -> Result<Candidates, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut c = Candidates {
        names: BTreeSet::new(),
        truncated: false,
    };
    for entry in std::fs::read_dir(dir).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        // `file_type` does not follow links, so links to files and to directories are both left out.
        if !entry.file_type().map_err(fail)?.is_file() {
            continue;
        }
        // A file whose start cannot be read is kept, so that it is reported rather than silently dropped.
        if starts_mz(&entry.path()).unwrap_or(true) {
            c.names.insert(entry.file_name());
            if c.names.len() > cap {
                c.names.pop_last();
                c.truncated = true;
            }
        }
    }
    Ok(c)
}

fn examine(dir: &Path, name: &OsString) -> Row {
    let path = dir.join(name);
    let mut row = Row {
        name: name.to_string_lossy().into_owned(),
        ..Row::default()
    };
    let buf = match crate::read_file(&path) {
        Ok(b) => b,
        Err(e) => {
            let prefix = format!("{}: ", path.display());
            row.error = Some(e.strip_prefix(&prefix).unwrap_or(&e).to_string());
            return row;
        }
    };
    let img = match Image::parse(&buf, &Limits::default()) {
        Ok(i) => i,
        Err(e) => {
            row.error = Some(format!("not a readable PE image ({e:?})"));
            return row;
        }
    };
    let h = img.headers();
    row.header = Some(Header {
        machine: h.machine(),
        machine_name: h.machine_name(),
        pe32_plus: h.is_pe32_plus(),
        subsystem: h.subsystem(),
        subsystem_name: h.subsystem_name(),
    });
    match verify::run(&img, Trailing::Hash) {
        Ok(report) => {
            row.compared = Some(report.result());
            for e in &report.entries {
                let all = std::iter::once((false, e.algorithm, e.outcome))
                    .chain(e.nested.iter().map(|n| (true, n.algorithm, n.outcome)));
                for (nested, algorithm, outcome) in all {
                    let same = row.comparisons.iter_mut().find(|c| {
                        c.nested == nested && c.algorithm == algorithm && c.outcome == outcome
                    });
                    if let Some(c) = same {
                        c.entries += 1;
                    } else {
                        row.comparisons.push(Comparison {
                            algorithm,
                            outcome,
                            entries: 1,
                            nested,
                        });
                    }
                }
            }
        }
        Err(e) => row.error = Some(e),
    }
    row
}

struct Survey {
    rows: Vec<Row>,
    truncated: bool,
    cap: usize,
}

impl Survey {
    fn read(dir: &Path, cap: usize) -> Result<Survey, String> {
        let c = candidates(dir, cap)?;
        Ok(Survey {
            rows: c.names.iter().map(|n| examine(dir, n)).collect(),
            truncated: c.truncated,
            cap,
        })
    }

    fn total(&self, result: &str) -> u64 {
        self.rows.iter().filter(|r| r.result() == result).count() as u64
    }

    fn exit_code(&self) -> u8 {
        if self.rows.iter().any(|r| r.has("mismatch")) {
            3
        } else {
            0
        }
    }

    fn json(&self) -> J {
        let files = self.rows.iter().map(|r| {
            let h = r.header.as_ref();
            J::Obj(vec![
                ("name", J::s(r.name.as_str())),
                (
                    "machine",
                    h.map_or(J::Null, |h| J::Num(u64::from(h.machine))),
                ),
                ("machine_name", J::opt_s(h.and_then(|h| h.machine_name))),
                ("pe32_plus", h.map_or(J::Null, |h| J::Bool(h.pe32_plus))),
                (
                    "subsystem",
                    h.map_or(J::Null, |h| J::Num(u64::from(h.subsystem))),
                ),
                ("subsystem_name", J::opt_s(h.and_then(|h| h.subsystem_name))),
                (
                    "signed",
                    h.map_or(J::Null, |_| J::Bool(!r.comparisons.is_empty())),
                ),
                (
                    "comparisons",
                    J::Arr(
                        r.comparisons
                            .iter()
                            .map(|c| {
                                J::Obj(vec![
                                    ("nested", J::Bool(c.nested)),
                                    ("algorithm", J::opt_s(c.algorithm)),
                                    ("outcome", J::s(c.outcome)),
                                    ("entries", J::Num(c.entries)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                ("result", J::s(r.result())),
                ("error", J::opt_s(r.error.as_deref())),
            ])
        });
        J::Obj(vec![
            ("notice", J::s(verify::NOTICE)),
            ("signature_verified", J::Bool(false)),
            ("files", J::Arr(files.collect())),
            (
                "totals",
                J::Obj(
                    RESULTS
                        .iter()
                        .map(|&(result, key)| (key, J::Num(self.total(result))))
                        .collect(),
                ),
            ),
            ("files_listed", J::Num(self.rows.len() as u64)),
            ("file_cap", J::Num(self.cap as u64)),
            ("truncated", J::Bool(self.truncated)),
            ("exit_code", J::Num(u64::from(self.exit_code()))),
        ])
    }

    fn text(&self) -> String {
        let mut o = String::new();
        for r in &self.rows {
            o.push_str(&clean(&r.name));
            if let Some(h) = &r.header {
                o.push_str(&format!(
                    ": {:#06x} {}, {}, subsystem {} {}, {}",
                    h.machine,
                    h.machine_name.unwrap_or("(unnamed)"),
                    if h.pe32_plus { "PE32+" } else { "PE32" },
                    h.subsystem,
                    h.subsystem_name.unwrap_or("(unnamed)"),
                    if r.comparisons.is_empty() {
                        "unsigned"
                    } else {
                        "signed"
                    },
                ));
            } else {
                o.push(':');
            }
            for c in &r.comparisons {
                o.push_str(&format!(
                    ", {}{} {}",
                    if c.nested { "nested " } else { "" },
                    c.algorithm.unwrap_or("(algorithm unknown or unsupported)"),
                    c.outcome.to_uppercase()
                ));
                if c.entries > 1 {
                    o.push_str(&format!(" x{}", c.entries));
                }
            }
            if let Some(e) = &r.error {
                o.push_str(&format!(" error: {}", clean(e)));
            }
            o.push('\n');
        }
        o.push_str(&format!("total {} MZ files", self.rows.len()));
        for (result, _) in RESULTS {
            o.push_str(&format!(", {result} {}", self.total(result)));
        }
        o.push('\n');
        if self.truncated {
            o.push_str(&format!(
                "file cap reached: only the first {} files by name are listed and counted\n",
                self.cap
            ));
        }
        o.push_str(&format!("{}\n", verify::NOTICE));
        o
    }
}

/// Text from the file system, made safe for a terminal: control characters and the bidirectional overrides become `?`.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// The output and exit code of `pekit survey`; an error only when the directory itself cannot be read.
pub fn run(dir: &Path, json: bool) -> Result<(String, u8), String> {
    let s = Survey::read(dir, MAX_LISTED)?;
    let out = if json { s.json().render() } else { s.text() };
    Ok((out, s.exit_code()))
}

#[cfg(test)]
mod tests {
    use super::{Survey, clean};

    #[test]
    fn the_file_cap_keeps_the_first_names_and_says_so() {
        let dir = std::env::temp_dir().join(format!("pekit-cli-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for n in ["c", "a", "b"] {
            std::fs::write(dir.join(n), b"MZ").unwrap();
        }
        std::fs::write(dir.join("0-not-mz"), b"text").unwrap();
        let cut = Survey::read(&dir, 2).unwrap();
        let whole = Survey::read(&dir, 3).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<&str> = cut.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert!(cut.truncated && cut.text().contains("file cap reached"));
        assert!(cut.json().render().contains("\"truncated\": true"));
        assert!(!whole.truncated && !whole.text().contains("file cap reached"));
    }

    #[test]
    fn terminal_controls_are_replaced() {
        assert_eq!(clean("a\n\u{1b}[2J\u{7f}\u{85}\u{202e}b"), "a??[2J???b");
    }
}

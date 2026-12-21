//! Row `docs_policy`: `docs/policy.md` states every choice `PLAN.md` lists, and its worked examples run.
//!
//! Each fenced `policy` block in the document is executed against the library, so the document cannot drift from
//! the code. See the head of `docs/policy.md` for the block format.

// Helpers here are test code, which the lint table exempts only inside `#[test]` functions.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::cast_possible_truncation
)]

use std::fs;
use std::path::PathBuf;

use jsoncore::{
    BigIntegers, DuplicateKeys, EncodeOptions, ErrorKind, LimitKind, Options, encode, parse,
};

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    fs::read_to_string(workspace().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The `Question` cells of the PLAN.md policy table.
fn plan_questions() -> Vec<String> {
    let plan = read("PLAN.md");
    let mut in_section = false;
    let mut out = Vec::new();
    for line in plan.lines() {
        if line.starts_with("## ") {
            in_section =
                line.trim() == "## Policies (the RFC leaves these open; each has a test row)";
            continue;
        }
        if in_section && line.starts_with('|') {
            let cell = line.split('|').nth(1).unwrap_or("").trim().to_string();
            if cell != "Question" && !cell.starts_with("---") && !cell.is_empty() {
                out.push(cell);
            }
        }
    }
    out
}

struct Block {
    section: String,
    fields: Vec<(String, String)>,
}

impl Block {
    fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Every fenced block tagged `policy`, with the level-two heading it sits under.
fn blocks(doc: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut section = String::new();
    let mut current: Option<Block> = None;
    for line in doc.lines() {
        if let Some(b) = current.as_mut() {
            if line.trim_end() == "```" {
                out.push(current.take().expect("open block"));
            } else {
                let (k, v) = line.split_once(' ').unwrap_or((line, ""));
                b.fields.push((k.to_string(), v.to_string()));
            }
        } else if line.trim_end() == "```policy" {
            current = Some(Block {
                section: section.clone(),
                fields: Vec::new(),
            });
        } else if let Some(h) = line.strip_prefix("## ") {
            section = h.trim().to_string();
        }
    }
    assert!(current.is_none(), "unterminated policy block");
    out
}

fn hex_bytes(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|h| u8::from_str_radix(h, 16).unwrap_or_else(|_| panic!("bad hex byte {h:?}")))
        .collect()
}

fn options(spec: &str) -> Options {
    let mut o = Options::default();
    for word in spec.split_whitespace() {
        match word {
            "default" => {}
            "duplicate_keys=first_wins" => o.duplicate_keys = DuplicateKeys::FirstWins,
            "duplicate_keys=last_wins" => o.duplicate_keys = DuplicateKeys::LastWins,
            "big_integers=lossy" => o.big_integers = BigIntegers::LossyF64,
            other => panic!("unknown option {other:?}"),
        }
    }
    o
}

fn kind(name: &str) -> ErrorKind {
    match name {
        "UnexpectedEnd" => ErrorKind::UnexpectedEnd,
        "UnexpectedByte" => ErrorKind::UnexpectedByte,
        "TrailingContent" => ErrorKind::TrailingContent,
        "InvalidUtf8" => ErrorKind::InvalidUtf8,
        "ByteOrderMark" => ErrorKind::ByteOrderMark,
        "BadEscape" => ErrorKind::BadEscape,
        "ControlCharacter" => ErrorKind::ControlCharacter,
        "BadSurrogate" => ErrorKind::BadSurrogate,
        "BadNumber" => ErrorKind::BadNumber,
        "IntegerRange" => ErrorKind::IntegerRange,
        "FloatRange" => ErrorKind::FloatRange,
        "DuplicateKey" => ErrorKind::DuplicateKey,
        "NonFinite" => ErrorKind::NonFinite,
        "Limit(Input)" => ErrorKind::Limit(LimitKind::Input),
        "Limit(Depth)" => ErrorKind::Limit(LimitKind::Depth),
        "Limit(String)" => ErrorKind::Limit(LimitKind::String),
        "Limit(ArrayLen)" => ErrorKind::Limit(LimitKind::ArrayLen),
        "Limit(ObjectLen)" => ErrorKind::Limit(LimitKind::ObjectLen),
        "Limit(Nodes)" => ErrorKind::Limit(LimitKind::Nodes),
        "Limit(NumberLen)" => ErrorKind::Limit(LimitKind::NumberLen),
        other => panic!("unknown error kind {other:?}"),
    }
}

fn run(b: &Block) {
    let label = format!("[{}] {:?}", b.section, b.fields);
    if let Some(json) = b.get("encode") {
        let value = parse(json.as_bytes(), &Options::default())
            .unwrap_or_else(|e| panic!("{label}: example value does not parse: {e}"));
        let mut eo = EncodeOptions::default();
        for word in b
            .get("encode_options")
            .unwrap_or("default")
            .split_whitespace()
        {
            match word {
                "default" => {}
                "sort_keys" => eo.sort_keys = true,
                other => panic!("{label}: unknown encode option {other:?}"),
            }
        }
        let want = b
            .get("output")
            .unwrap_or_else(|| panic!("{label}: encode block without output"));
        let got = encode(&value, &eo).unwrap_or_else(|e| panic!("{label}: encode failed: {e}"));
        assert_eq!(String::from_utf8_lossy(&got), want, "{label}");
        return;
    }
    let input: Vec<u8> = match (b.get("input"), b.get("hex")) {
        (Some(t), None) => t.as_bytes().to_vec(),
        (None, Some(h)) => hex_bytes(h),
        _ => panic!("{label}: needs exactly one of input and hex"),
    };
    let opts = options(b.get("options").unwrap_or("default"));
    let result = b
        .get("result")
        .unwrap_or_else(|| panic!("{label}: no result line"));
    let got = parse(&input, &opts);
    if let Some(json) = result.strip_prefix("ok ") {
        let want = parse(json.as_bytes(), &Options::default())
            .unwrap_or_else(|e| panic!("{label}: expected value does not parse: {e}"));
        match got {
            Ok(v) => assert_eq!(v, want, "{label}"),
            Err(e) => panic!("{label}: expected a value, got {e}"),
        }
    } else if let Some(name) = result.strip_prefix("error ") {
        match got {
            Err(e) => assert_eq!(e.kind, kind(name), "{label}: {e}"),
            Ok(v) => panic!("{label}: expected {name}, parsed {v:?}"),
        }
    } else {
        panic!("{label}: result must start with `ok ` or `error `");
    }
}

#[test]
fn plan_policy_table_is_read() {
    let q = plan_questions();
    assert!(q.len() >= 10, "PLAN.md policy table not found: {q:?}");
    assert!(q.iter().any(|c| c == "`-0`"));
}

#[test]
fn policy_md_has_a_section_and_an_example_for_every_plan_policy() {
    let doc = read("docs/policy.md");
    let headings: Vec<&str> = doc.lines().filter_map(|l| l.strip_prefix("## ")).collect();
    let all = blocks(&doc);
    for q in plan_questions() {
        assert!(
            headings.iter().any(|h| h.trim() == q),
            "docs/policy.md has no `## {q}` section"
        );
        let n = all.iter().filter(|b| b.section == q).count();
        assert!(n >= 1, "section `{q}` has no worked example");
    }
}

#[test]
fn policy_md_names_the_rfc_clauses() {
    let doc = read("docs/policy.md").to_lowercase();
    for clause in [
        "section 4",
        "section 6",
        "section 8.1",
        "section 8.2",
        "section 2",
        "section 7",
    ] {
        assert!(doc.contains(clause), "docs/policy.md never cites {clause}");
    }
}

#[test]
fn policy_md_examples_run() {
    let doc = read("docs/policy.md");
    let all = blocks(&doc);
    assert!(all.len() >= 30, "only {} examples", all.len());
    for b in &all {
        run(b);
    }
}

#[test]
fn a_wrong_example_would_fail() {
    let b = Block {
        section: "t".into(),
        fields: vec![
            ("input".into(), "{\"a\":1,\"a\":2}".into()),
            ("options".into(), "default".into()),
            ("result".into(), "ok {\"a\":2}".into()),
        ],
    };
    assert!(std::panic::catch_unwind(|| run(&b)).is_err());
}

#[test]
fn row_docs_policy() {
    let doc = read("docs/policy.md");
    let all = blocks(&doc);
    for q in plan_questions() {
        assert!(all.iter().any(|b| b.section == q), "no example for `{q}`");
    }
    for b in &all {
        run(b);
    }
}

//! Row `corpus_conformance`: the hand-written corpus under `tests/corpus/`.
//!
//! `y_` files must parse, `n_` files must be refused, `i_` files are pinned to this crate's policy by the table
//! below. `tests/corpus/README.md` maps every file to the RFC 8259 clause it exercises.

// Helpers here are test code, which the lint table exempts only inside `#[test]` functions.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use jsoncore::{BigIntegers, DuplicateKeys, ErrorKind, LimitKind, Number, Options, Value, parse};

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

/// Every `*.json` file in the corpus, sorted by name.
fn files() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(corpus_dir()).expect("corpus directory") {
        let path = entry.expect("entry").path();
        let name = path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .to_string();
        if name.ends_with(".json") {
            out.push((name, fs::read(&path).expect("read corpus file")));
        }
    }
    out.sort();
    out
}

fn opts(duplicate_keys: DuplicateKeys, big_integers: BigIntegers) -> Options {
    Options {
        duplicate_keys,
        big_integers,
        ..Options::default()
    }
}

/// What a policy case expects.
enum Expect {
    Ok(Value),
    Err(ErrorKind),
}

fn int(n: i64) -> Value {
    Value::Number(Number::I64(n))
}
fn float(n: f64) -> Value {
    Value::Number(Number::F64(n))
}
fn object(members: &[(&str, Value)]) -> Value {
    Value::Object(
        members
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect(),
    )
}
fn nested_arrays(depth: usize) -> Value {
    let mut v = Value::Array(Vec::new());
    for _ in 1..depth {
        v = Value::Array(vec![v]);
    }
    v
}
fn nested_objects(depth: usize) -> Value {
    let mut v = int(1);
    for _ in 0..depth {
        v = object(&[("a", v)]);
    }
    v
}

/// The pinned policy: for each `i_` file, the options and the expected result. A file may appear in several cases.
fn policy() -> Vec<(&'static str, Options, Expect)> {
    use BigIntegers::{LossyF64, Reject as NoBig};
    use DuplicateKeys::{FirstWins, LastWins, Reject};
    let d = Options::default();
    let mut v: Vec<(&'static str, Options, Expect)> = Vec::new();
    let bom = |name| (name, d, Expect::Err(ErrorKind::ByteOrderMark));
    v.push(bom("i_bom_utf8.json"));
    v.push(bom("i_bom_utf8_before_scalar.json"));
    for name in [
        "i_surrogate_lone_high.json",
        "i_surrogate_lone_low.json",
        "i_surrogate_reversed.json",
        "i_surrogate_high_then_escape.json",
        "i_surrogate_high_then_raw.json",
        "i_surrogate_high_then_high.json",
        "i_surrogate_high_at_end.json",
        "i_surrogate_low_last.json",
        "i_surrogate_in_name.json",
    ] {
        v.push((name, d, Expect::Err(ErrorKind::BadSurrogate)));
    }
    let dup = ErrorKind::DuplicateKey;
    v.push((
        "i_duplicate_key_policies.json",
        opts(Reject, NoBig),
        Expect::Err(dup),
    ));
    v.push((
        "i_duplicate_key_policies.json",
        opts(FirstWins, NoBig),
        Expect::Ok(object(&[("a", int(1))])),
    ));
    v.push((
        "i_duplicate_key_policies.json",
        opts(LastWins, NoBig),
        Expect::Ok(object(&[("a", int(2))])),
    ));
    v.push((
        "i_duplicate_key_last_wins_position.json",
        opts(Reject, NoBig),
        Expect::Err(dup),
    ));
    v.push((
        "i_duplicate_key_last_wins_position.json",
        opts(LastWins, NoBig),
        Expect::Ok(object(&[("a", int(2)), ("b", int(3))])),
    ));
    v.push((
        "i_duplicate_key_last_wins_position.json",
        opts(FirstWins, NoBig),
        Expect::Ok(object(&[("a", int(1)), ("b", int(3))])),
    ));
    v.push((
        "i_duplicate_key_escaped_equal.json",
        opts(Reject, NoBig),
        Expect::Err(dup),
    ));
    v.push((
        "i_duplicate_key_escaped_equal.json",
        opts(LastWins, NoBig),
        Expect::Ok(object(&[("a\\b", int(2))])),
    ));
    v.push((
        "i_duplicate_key_nested_last_wins.json",
        opts(Reject, NoBig),
        Expect::Err(dup),
    ));
    v.push((
        "i_duplicate_key_nested_last_wins.json",
        opts(LastWins, NoBig),
        Expect::Ok(object(&[
            ("x", object(&[("k", int(2))])),
            ("x2", Value::Array(vec![object(&[("k", int(2))])])),
        ])),
    ));
    v.push((
        "i_big_integer_above_u64.json",
        d,
        Expect::Err(ErrorKind::IntegerRange),
    ));
    v.push((
        "i_big_integer_above_u64.json",
        opts(Reject, LossyF64),
        Expect::Ok(float(18_446_744_073_709_551_616.0)),
    ));
    v.push((
        "i_big_integer_below_i64.json",
        d,
        Expect::Err(ErrorKind::IntegerRange),
    ));
    v.push((
        "i_big_integer_below_i64.json",
        opts(Reject, LossyF64),
        Expect::Ok(float(-9_223_372_036_854_775_809.0)),
    ));
    v.push(("i_int_i64_min.json", d, Expect::Ok(int(i64::MIN))));
    v.push(("i_int_i64_max.json", d, Expect::Ok(int(i64::MAX))));
    v.push((
        "i_int_above_i64_max.json",
        d,
        Expect::Ok(Value::Number(Number::U64(9_223_372_036_854_775_808))),
    ));
    v.push((
        "i_int_u64_max.json",
        d,
        Expect::Ok(Value::Number(Number::U64(u64::MAX))),
    ));
    v.push((
        "i_int_in_interoperable_range.json",
        d,
        Expect::Ok(int(9_007_199_254_740_991)),
    ));
    v.push((
        "i_int_above_2_53.json",
        d,
        Expect::Ok(int(9_007_199_254_740_993)),
    ));
    // `-0` is checked for its sign bit separately; the value compares equal to 0.0 here.
    v.push(("i_neg_zero.json", d, Expect::Ok(float(-0.0))));
    v.push(("i_neg_zero_fraction.json", d, Expect::Ok(float(-0.0))));
    v.push(("i_number_exp_integral.json", d, Expect::Ok(float(100.0))));
    v.push(("i_number_frac_zero.json", d, Expect::Ok(float(1.0))));
    let fr = ErrorKind::FloatRange;
    v.push(("i_float_overflow.json", d, Expect::Err(fr)));
    v.push(("i_float_overflow_negative.json", d, Expect::Err(fr)));
    v.push(("i_float_overflow_in_array.json", d, Expect::Err(fr)));
    v.push(("i_float_underflow.json", d, Expect::Ok(float(0.0))));
    // Refused either as a float out of range or as an over-long lexeme; both are policy, neither may hang.
    v.push((
        "i_float_exponent_huge.json",
        d,
        Expect::Err(ErrorKind::Limit(LimitKind::NumberLen)),
    ));
    v.push((
        "i_number_lexeme_too_long.json",
        d,
        Expect::Err(ErrorKind::Limit(LimitKind::NumberLen)),
    ));
    v.push(("i_depth_64.json", d, Expect::Ok(nested_arrays(64))));
    v.push((
        "i_depth_65.json",
        d,
        Expect::Err(ErrorKind::Limit(LimitKind::Depth)),
    ));
    v.push((
        "i_depth_65_objects.json",
        d,
        Expect::Err(ErrorKind::Limit(LimitKind::Depth)),
    ));
    v.push((
        "i_depth_hostile.json",
        d,
        Expect::Err(ErrorKind::Limit(LimitKind::Depth)),
    ));
    v.push(("i_scalar_top_levels.json", d, Expect::Ok(Value::Null)));
    v
}

/// The manifest rows: (file name, clause cell).
fn manifest() -> Vec<(String, String)> {
    let text = fs::read_to_string(corpus_dir().join("README.md")).expect("README.md");
    text.lines()
        .filter(|l| l.starts_with("| `"))
        .map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            let name = cells[1].trim_matches('`').to_string();
            (name, cells[2].to_string())
        })
        .collect()
}

#[test]
fn corpus_names_follow_the_scheme() {
    for (name, _) in files() {
        assert!(
            ["y_", "n_", "i_"].iter().any(|p| name.starts_with(p)),
            "{name}: file name must start with y_, n_ or i_"
        );
    }
}

#[test]
fn corpus_size_and_balance() {
    let f = files();
    let count = |p: &str| f.iter().filter(|(n, _)| n.starts_with(p)).count();
    assert!(f.len() >= 80, "corpus has {} files", f.len());
    assert!(count("y_") >= 20 && count("n_") >= 40 && count("i_") >= 10);
}

#[test]
fn manifest_lists_every_file_with_a_clause() {
    let listed = manifest();
    let names: BTreeSet<&str> = listed.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names.len(), listed.len(), "a file is listed twice");
    let on_disk: BTreeSet<String> = files().into_iter().map(|(n, _)| n).collect();
    for n in &on_disk {
        assert!(names.contains(n.as_str()), "{n} is not in README.md");
    }
    for (n, clause) in &listed {
        assert!(
            on_disk.contains(n),
            "README.md lists {n}, which does not exist"
        );
        assert!(
            clause.starts_with("RFC 8259 section "),
            "{n}: clause cell is {clause:?}"
        );
    }
}

#[test]
fn every_i_file_has_a_policy_case() {
    let cased: BTreeSet<&str> = policy().iter().map(|(n, _, _)| *n).collect();
    for (name, _) in files().iter().filter(|(n, _)| n.starts_with("i_")) {
        assert!(cased.contains(name.as_str()), "{name} has no policy case");
    }
    let on_disk: BTreeSet<String> = files().into_iter().map(|(n, _)| n).collect();
    for n in cased {
        assert!(on_disk.contains(n), "policy case for missing file {n}");
    }
}

#[test]
fn y_files_are_accepted() {
    for (name, data) in files().iter().filter(|(n, _)| n.starts_with("y_")) {
        if let Err(e) = parse(data, &Options::default()) {
            panic!("{name}: must be accepted, got {e}");
        }
    }
}

#[test]
fn n_files_are_refused_with_a_position_in_range() {
    for (name, data) in files().iter().filter(|(n, _)| n.starts_with("n_")) {
        match parse(data, &Options::default()) {
            Ok(v) => panic!("{name}: must be refused, parsed as {v:?}"),
            Err(e) => {
                assert!(
                    e.offset <= data.len(),
                    "{name}: offset {} > {}",
                    e.offset,
                    data.len()
                );
                assert!(e.line >= 1 && e.column >= 1, "{name}: position {e}");
            }
        }
    }
}

/// The error kind is pinned only where the grammar leaves no doubt which kind is right.
#[test]
fn n_files_with_a_pinned_kind() {
    let pinned: &[(&str, ErrorKind)] = &[
        ("n_empty.json", ErrorKind::UnexpectedEnd),
        ("n_ws_only.json", ErrorKind::UnexpectedEnd),
        ("n_trailing_second_value.json", ErrorKind::TrailingContent),
        ("n_trailing_garbage.json", ErrorKind::TrailingContent),
        ("n_trailing_two_arrays.json", ErrorKind::TrailingContent),
        ("n_string_unterminated.json", ErrorKind::UnexpectedEnd),
        ("n_array_unclosed.json", ErrorKind::UnexpectedEnd),
        ("n_object_unclosed.json", ErrorKind::UnexpectedEnd),
        ("n_string_raw_lf.json", ErrorKind::ControlCharacter),
        ("n_string_raw_tab.json", ErrorKind::ControlCharacter),
        ("n_string_raw_nul.json", ErrorKind::ControlCharacter),
        ("n_string_raw_us.json", ErrorKind::ControlCharacter),
        ("n_string_escape_unknown.json", ErrorKind::BadEscape),
        ("n_string_escape_a.json", ErrorKind::BadEscape),
        ("n_string_escape_u_nonhex.json", ErrorKind::BadEscape),
        ("n_utf8_overlong_2_c0.json", ErrorKind::InvalidUtf8),
        ("n_utf8_overlong_3_e0.json", ErrorKind::InvalidUtf8),
        ("n_utf8_surrogate_low_end.json", ErrorKind::InvalidUtf8),
        ("n_utf8_above_max_f4.json", ErrorKind::InvalidUtf8),
        ("n_utf8_byte_ff.json", ErrorKind::InvalidUtf8),
        ("n_duplicate_key.json", ErrorKind::DuplicateKey),
        (
            "n_duplicate_key_escaped_equal.json",
            ErrorKind::DuplicateKey,
        ),
        (
            "n_duplicate_key_surrogate_pair.json",
            ErrorKind::DuplicateKey,
        ),
    ];
    let all = files();
    for (name, kind) in pinned {
        let data = &all
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("{name} missing"))
            .1;
        let e = parse(data, &Options::default()).expect_err(name);
        assert_eq!(e.kind, *kind, "{name}: {e}");
    }
}

#[test]
fn invalid_utf8_offset_is_the_start_of_the_bad_sequence() {
    // `"` then the bad byte: the sequence starts at offset 1.
    let e = parse(b"\"\xff\"", &Options::default()).expect_err("0xFF");
    assert_eq!((e.kind, e.offset), (ErrorKind::InvalidUtf8, 1));
    let e = parse(b"\"ab\xc0\x80\"", &Options::default()).expect_err("overlong");
    assert_eq!((e.kind, e.offset), (ErrorKind::InvalidUtf8, 3));
}

#[test]
fn i_files_follow_the_pinned_policy() {
    let all = files();
    for (name, options, expect) in policy() {
        let data = &all
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("{name} missing"))
            .1;
        let got = parse(data, &options);
        match (expect, got) {
            (Expect::Ok(want), Ok(have)) => {
                assert_eq!(have, want, "{name} under {options:?}");
            }
            (Expect::Err(want), Err(e)) => {
                if name == "i_float_exponent_huge.json" {
                    assert!(
                        matches!(
                            e.kind,
                            ErrorKind::FloatRange | ErrorKind::Limit(LimitKind::NumberLen)
                        ),
                        "{name}: {e}"
                    );
                } else {
                    assert_eq!(e.kind, want, "{name} under {options:?}: {e}");
                }
                assert!(e.offset <= data.len(), "{name}: offset out of range");
            }
            (Expect::Ok(want), Err(e)) => {
                panic!("{name} under {options:?}: expected {want:?}, got error {e}");
            }
            (Expect::Err(want), Ok(have)) => {
                panic!("{name} under {options:?}: expected {want:?}, got {have:?}");
            }
        }
    }
}

#[test]
fn policy_pins_the_sign_of_negative_zero() {
    for name in ["-0", "-0.0"] {
        let v = parse(name.as_bytes(), &Options::default()).expect(name);
        match v {
            Value::Number(Number::F64(x)) => assert!(x.is_sign_negative() && x == 0.0, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn policy_depth_64_of_objects_is_accepted() {
    let mut text = "{\"a\":".repeat(64);
    text.push('1');
    text.push_str(&"}".repeat(64));
    let ok = parse(text.as_bytes(), &Options::default()).expect("64 objects");
    assert_eq!(ok, nested_objects(64));
}

#[test]
fn row_corpus_conformance() {
    // The three classes are separate tests above so a failure names its class; this row passes only if the
    // corpus is complete and every class holds, which `cargo test` has just checked. Re-run the cheap parts here
    // so that running this one name alone is still a meaningful check.
    let f = files();
    assert!(f.len() >= 80);
    for (name, data) in &f {
        let r = parse(data, &Options::default());
        if name.starts_with("y_") {
            assert!(r.is_ok(), "{name}");
        } else if name.starts_with("n_") {
            assert!(r.is_err(), "{name}");
        }
    }
}

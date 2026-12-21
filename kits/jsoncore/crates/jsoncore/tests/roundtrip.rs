//! Row `roundtrip`: `encode(parse(x))` parses back equal, and encoding is a fixed point.
//!
//! The corpus gives the hand-written cases; a seeded xorshift generator gives values no one wrote by hand.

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

use jsoncore::{BigIntegers, DuplicateKeys, EncodeOptions, Number, Options, Value, encode, parse};

fn corpus() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).expect("corpus directory") {
        let path = entry.expect("entry").path();
        let name = path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .to_string();
        if name.ends_with(".json") {
            out.push((name, fs::read(&path).expect("read")));
        }
    }
    out.sort();
    out
}

/// Seeded xorshift64*: deterministic across platforms.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn permissive() -> Options {
    Options {
        duplicate_keys: DuplicateKeys::LastWins,
        big_integers: BigIntegers::LossyF64,
        ..Options::default()
    }
}

fn sorted() -> EncodeOptions {
    EncodeOptions {
        sort_keys: true,
        ..EncodeOptions::default()
    }
}

fn pretty() -> EncodeOptions {
    EncodeOptions {
        indent: Some(2),
        ..EncodeOptions::default()
    }
}

/// The full round-trip contract for one value parsed under `options`.
fn check_value(label: &str, v: &Value, options: &Options) {
    let b = encode(v, &EncodeOptions::default())
        .unwrap_or_else(|e| panic!("{label}: encode failed: {e}"));
    assert_eq!(
        encode(v, &EncodeOptions::default()).expect("again"),
        b,
        "{label}: encoding is not deterministic"
    );
    let v2 = parse(&b, options).unwrap_or_else(|e| {
        panic!(
            "{label}: own output refused: {e}\n{}",
            String::from_utf8_lossy(&b)
        )
    });
    assert_eq!(&v2, v, "{label}: re-parse differs");
    let b2 = encode(&v2, &EncodeOptions::default()).expect("encode 2");
    assert_eq!(b2, b, "{label}: not a fixed point");

    let p = encode(v, &pretty()).unwrap_or_else(|e| panic!("{label}: pretty encode failed: {e}"));
    assert_eq!(
        &parse(&p, options).unwrap_or_else(|e| panic!("{label}: pretty output refused: {e}")),
        v,
        "{label}: pretty re-parse differs"
    );

    let s = encode(v, &sorted()).unwrap_or_else(|e| panic!("{label}: sorted encode failed: {e}"));
    let vs = parse(&s, options).unwrap_or_else(|e| panic!("{label}: sorted output refused: {e}"));
    assert_eq!(
        encode(&vs, &sorted()).expect("sorted 2"),
        s,
        "{label}: sorted output is not a fixed point"
    );
}

#[test]
fn row_roundtrip() {
    let mut accepted = 0;
    for (name, data) in corpus() {
        // Default policy, then the permissive one (LastWins, LossyF64) so `i_` files that need an opt-in join in.
        for options in [Options::default(), permissive()] {
            if let Ok(v) = parse(&data, &options) {
                check_value(&name, &v, &options);
                accepted += 1;
            }
        }
    }
    assert!(
        accepted >= 60,
        "only {accepted} corpus parses fed the round trip"
    );
}

#[test]
fn y_files_all_round_trip_under_the_default_policy() {
    for (name, data) in corpus().iter().filter(|(n, _)| n.starts_with("y_")) {
        let v = parse(data, &Options::default()).expect(name);
        check_value(name, &v, &Options::default());
    }
}

#[test]
fn member_order_survives_the_round_trip() {
    let v = parse(br#"{"z":1,"a":2,"m":3}"#, &Options::default()).expect("parse");
    assert_eq!(
        encode(&v, &EncodeOptions::default()).expect("encode"),
        br#"{"z":1,"a":2,"m":3}"#
    );
    assert_eq!(
        encode(&v, &sorted()).expect("encode"),
        br#"{"a":2,"m":3,"z":1}"#
    );
}

fn gen_string(r: &mut Rng) -> String {
    const SPECIAL: [u32; 16] = [
        0x22, 0x5C, 0x2F, 0x7F, 0x2028, 0x2029, 0xE9, 0xD7FF, 0xE000, 0xFFFD, 0xFFFF, 0x1_F600,
        0x1_D11E, 0x10_FFFF, 0x0, 0x1F,
    ];
    let len = r.below(12);
    let mut s = String::new();
    for _ in 0..len {
        let cp = match r.below(4) {
            0 => u32::try_from(r.below(0x20)).unwrap_or(0),
            1 => u32::try_from(0x20 + r.below(0x5F)).unwrap_or(0x20),
            2 => SPECIAL[usize::try_from(r.below(SPECIAL.len() as u64)).unwrap_or(0)],
            _ => u32::try_from(r.below(0x11_0000)).unwrap_or(0x41),
        };
        // Surrogates are not scalar values; replace them.
        s.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
    }
    s
}

fn gen_number(r: &mut Rng) -> Number {
    match r.below(5) {
        0 => Number::I64(i64::from_ne_bytes(r.next().to_ne_bytes())),
        1 => Number::I64(i64::try_from(r.below(2000)).unwrap_or(0) - 1000),
        2 => Number::U64(r.next() | (1 << 63)),
        3 => {
            Number::F64(f64::from(i32::try_from(r.below(2_000_000)).unwrap_or(0) - 1_000_000) / 8.0)
        }
        _ => {
            let x = f64::from_bits(r.next());
            Number::F64(if x.is_finite() { x } else { -0.0 })
        }
    }
}

fn gen_value(r: &mut Rng, depth: usize) -> Value {
    let kinds = if depth >= 5 { 4 } else { 6 };
    match r.below(kinds) {
        0 => Value::Null,
        1 => Value::Bool(r.below(2) == 1),
        2 => Value::Number(gen_number(r)),
        3 => Value::String(gen_string(r)),
        4 => Value::Array((0..r.below(5)).map(|_| gen_value(r, depth + 1)).collect()),
        _ => Value::Object(
            (0..r.below(5))
                .map(|i| (format!("{}#{i}", gen_string(r)), gen_value(r, depth + 1)))
                .collect(),
        ),
    }
}

#[test]
fn generated_values_round_trip() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    for i in 0..3000 {
        let v = gen_value(&mut r, 0);
        check_value(&format!("generated #{i}"), &v, &Options::default());
    }
}

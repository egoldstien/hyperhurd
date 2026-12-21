//! Rows `no_panic_mutation` and `no_panic_every_prefix`: `parse` under tight limits never panics on a damaged
//! corpus, every error offset is inside the input, and every `Ok` result re-encodes and re-parses equal.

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

use jsoncore::{BigIntegers, DuplicateKeys, EncodeOptions, Limits, Options, encode, parse};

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
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).unwrap_or(0)
    }
    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

fn tight() -> Limits {
    Limits {
        max_input_bytes: 4096,
        max_depth: 8,
        max_string_bytes: 256,
        max_array_len: 32,
        max_object_len: 32,
        max_nodes: 256,
        max_number_len: 32,
    }
}

fn option_sets() -> [Options; 3] {
    let base = Options {
        limits: tight(),
        ..Options::default()
    };
    [
        base,
        Options {
            duplicate_keys: DuplicateKeys::LastWins,
            ..base
        },
        Options {
            duplicate_keys: DuplicateKeys::FirstWins,
            big_integers: BigIntegers::LossyF64,
            ..base
        },
    ]
}

/// Parses `input` and checks the contract. Returns whether it parsed.
fn check(label: &str, input: &[u8], options: &Options) -> bool {
    match parse(input, options) {
        Ok(v) => {
            let b = encode(&v, &EncodeOptions::default())
                .unwrap_or_else(|e| panic!("{label}: parsed value does not encode: {e}"));
            let v2 =
                parse(&b, options).unwrap_or_else(|e| panic!("{label}: own output refused: {e}"));
            assert_eq!(v2, v, "{label}: re-parse differs");
            true
        }
        Err(e) => {
            assert!(
                e.offset <= input.len(),
                "{label}: offset {} beyond input of {} bytes",
                e.offset,
                input.len()
            );
            assert!(e.line >= 1 && e.column >= 1, "{label}: position {e}");
            false
        }
    }
}

#[test]
fn row_no_panic_every_prefix() {
    let [strict, last_wins, _] = option_sets();
    let mut prefixes = 0usize;
    let mut substitutions = 0usize;
    for (name, doc) in corpus() {
        for end in 0..=doc.len() {
            let p = doc.get(..end).unwrap_or(&[]);
            check(&format!("{name} prefix {end}"), p, &strict);
            check(&format!("{name} prefix {end} (LastWins)"), p, &last_wins);
            prefixes += 1;
        }
        // Every single-byte substitution; long documents are sampled at a stride so the run stays quick.
        let stride = (doc.len() / 1024).max(1);
        let mut buf = doc.clone();
        for pos in (0..doc.len()).step_by(stride) {
            let orig = buf.get(pos).copied().unwrap_or(0);
            for b in 0..=255u8 {
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b;
                }
                check(&format!("{name} byte {pos}={b:#04x}"), &buf, &strict);
                substitutions += 1;
            }
            if let Some(slot) = buf.get_mut(pos) {
                *slot = orig;
            }
        }
    }
    assert!(
        prefixes > 1000 && substitutions > 10_000,
        "{prefixes} {substitutions}"
    );
}

fn mutate(r: &mut Rng, docs: &[(String, Vec<u8>)], doc: &[u8]) -> Vec<u8> {
    let mut v = doc.to_vec();
    for _ in 0..=r.below(4) {
        match r.below(6) {
            0 if !v.is_empty() => {
                let i = r.below(v.len());
                let bit = r.below(8);
                if let Some(b) = v.get_mut(i) {
                    *b ^= 1 << bit;
                }
            }
            1 => {
                let i = r.below(v.len() + 1);
                v.insert(i, r.byte());
            }
            2 if !v.is_empty() => {
                let i = r.below(v.len());
                v.remove(i);
            }
            3 => {
                let n = r.below(v.len() + 1);
                v.truncate(n);
            }
            4 => {
                let other = &docs[r.below(docs.len())].1;
                let a = r.below(v.len() + 1);
                let b = r.below(other.len() + 1);
                v.truncate(a);
                v.extend_from_slice(other.get(b..).unwrap_or(&[]));
            }
            _ => {
                // A structural byte is the likeliest to change the parse path.
                let i = r.below(v.len() + 1);
                let pick = b"{}[],:\"\\-+.eE0 /u";
                v.insert(i, pick[r.below(pick.len())]);
            }
        }
    }
    v
}

#[test]
fn row_no_panic_mutation() {
    let docs = corpus();
    let sets = option_sets();
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut accepted = 0usize;
    for i in 0..60_000 {
        let (name, doc) = &docs[r.below(docs.len())];
        let m = mutate(&mut r, &docs, doc);
        let options = &sets[i % sets.len()];
        if check(&format!("mutation #{i} of {name}"), &m, options) {
            accepted += 1;
        }
    }
    // The re-encode check only means something if some mutants still parse.
    assert!(accepted > 500, "only {accepted} mutants parsed");
}

#[test]
fn mutation_is_deterministic() {
    let docs = corpus();
    let run = || {
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        (0..50)
            .map(|_| {
                let doc = &docs[r.below(docs.len())].1;
                mutate(&mut r, &docs, doc)
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(run(), run());
}

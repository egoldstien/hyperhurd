# jsoncore plan

Written 2026-12-20. A small, dependency-free, strict, bounded JSON codec for Rust: parse bytes to a `Value`, encode a
`Value` to bytes, under limits the caller sets. It is a general-purpose library. No feature exists for one consumer.

It was started because a sibling project (`symsrvkit`, whose MCP interface speaks JSON-RPC) found no reusable first-party
JSON library in the workspace (fit check 2026-12-20; `jsoncore` repeats the per-project check of Cargo manifests and
ROADMAPs and found none either). The seeds are `berkit/crates/berkit/tests/common/json.rs` (a test-only parser: depth
limit, surrogate pairs, exact `u64`; no input, string or entry limits, no duplicate-key policy) and
`tlskit/tlskit-cli/src/json.rs` (an encoder: its escaping rule, including U+2028 and U+2029, is the one kept here).
They are read, not copied; neither is modified.

## Name

`jsonkit` is taken on crates.io (0.3.0, checked with `projecthub shells names --crates`); `jsoncore` is free on crates.io
and PyPI. The crate stays `publish = false`; publishing is the owner's call.

## Source

RFC 8259 (Internet Standard, STD 90, obsoletes RFC 7159), read through `primarysource` only. `docs/rfc-map.md` lists
the clauses and the verified errata used. Where the prose and the ABNF disagree the ABNF governs (eid 7600, 5318).

## Shape

One crate, no dependencies, no `unsafe`, `std` only.

- `Value`: `Null`, `Bool(bool)`, `Number(Number)`, `String(String)`, `Array(Vec<Value>)`, `Object(Vec<(String, Value)>)`
  (ordered, source order, after the duplicate-key policy is applied).
- `Number`: `I64(i64)`, `U64(u64)` (only above `i64::MAX`), `F64(f64)` (finite). Typing is canonical so equal values
  are equal variants and integers are never routed through `f64`.
- `parse(&[u8], &Options) -> Result<Value, Error>`; `Options { limits: Limits, duplicate_keys: DuplicateKeys,
  big_integers: BigIntegers }`. `Options::default()` is the strict set.
- `Limits { max_input_bytes, max_depth, max_string_bytes, max_array_len, max_object_len, max_nodes }`, each checked
  before the allocation it guards.
- `encode(&Value, &EncodeOptions) -> Result<Vec<u8>, Error>`; `EncodeOptions { sort_keys, indent: Option<usize>, max_depth }`.
- `Error { kind: ErrorKind, offset, line, column }`. `Display` never echoes input bytes.

## Policies (the RFC leaves these open; each has a test row)

| Question | Choice | Why |
|---|---|---|
| Duplicate names | `Reject` default; `FirstWins`, `LastWins` opt-in | RFC 8259 section 4: behaviour is unpredictable; a strict reader refuses |
| Lone surrogate escape | refused | section 8.2: unpredictable; a Rust `String` cannot hold one |
| Invalid UTF-8 | refused | section 8.1 |
| UTF-8 BOM | refused | section 8.1 makes ignoring it a MAY; strict is the default |
| Integer beyond `u64`/`i64` | error; opt-in lossy `F64` | section 6 allows limits; never silent rounding |
| `-0` | `F64(-0.0)` | an `i64` cannot keep the sign |
| Float overflow to infinity | error | section 6 forbids Infinity |
| Top-level scalar | accepted | section 2 |
| U+2028, U+2029 on output | escaped | valid either way; safe for `eval`-like consumers (section 12) |
| `/` on output | not escaped | section 7 makes it optional |

## Errors, limits and no panics

Limits are enforced before allocation: input length before the first byte, string length while scanning and before
`String` growth, collection length on each push, depth on entry to a container. The library denies `unwrap_used`,
`expect_used`, `panic` and `indexing_slicing` by lint, forbids `unsafe`, and the mutation rows run a seeded corpus
mutation that must never panic. Parsing is recursive with the depth limit bounding the stack (default 64); `Drop` of a
deep value is made iterative so a hand-built value cannot overflow it.

## Ladder

1. M0 (this shell): plan, roadmap, stubs, RFC map.
2. M1: `Value`, `Number`, `Error`, `Limits`; grammar, strict rejects, UTF-8, escapes, surrogates (rows `grammar_values` to `surrogates`).
3. M2: numbers, duplicate keys, limits (rows `numbers_exact` to `limit_hostile_alloc`).
4. M3: encoder and round trip.
5. M4: corpus, mutation, hygiene, policy doc; then the owner decides on publishing.

## Deliberate non-goals

Streaming parser, serde, comments or JSON5, bignums, JSON Pointer or Schema, `no_std`. They are `[no]` rows in
`ROADMAP.md` so they are visible rather than forgotten.

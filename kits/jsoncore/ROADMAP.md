# jsoncore roadmap: the obligation matrix

Written 2026-12-20. `jsoncore` is a Rust workspace; `PLAN.md` holds the design, `docs/rfc-map.md` the RFC 8259 clauses
read through `primarysource`. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects. Every row is `[open]`: the crate holds only its scaffold.

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not built; the test cell names the `#[ignore]` stub, or says `none` for a row whose work is not code.
- `[no]` a deliberate non-goal, listed under Deliberate non-goals.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell. That id ties a row to
its GitHub issue, so do not reword the start of a row that has an issue; edit after the first 80 characters.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | grammar_values: The parser accepts exactly the RFC 8259 grammar for values: `false`, `null`, `true` lowercase only, objects, arrays, numbers, strings; any scalar is a valid JSON text; `ws` is only space, HT, LF, CR | RFC 8259 sections 2, 3 | `crates/jsoncore/tests/parse.rs` `row_grammar_values` (passed 2026-12-20) |
| [ok] | reject_extensions: The parser refuses comments, trailing commas, single quotes, unquoted names, leading `+`, leading zeros, `.5`, `5.`, `NaN`, `Infinity`, a bare `-`, and any byte after the value other than `ws` | RFC 8259 sections 2, 6, 9; eid 7600 | `crates/jsoncore/tests/parse.rs` `row_reject_extensions` (passed 2026-12-20) |
| [ok] | empty_and_ws: Empty input and whitespace-only input are errors, not a null value; a document with leading and trailing `ws` is accepted | RFC 8259 section 2 | `crates/jsoncore/tests/parse.rs` `row_empty_and_ws` (passed 2026-12-20) |
| [ok] | utf8_only: `parse` takes bytes; invalid UTF-8 (overlongs, surrogates encoded in UTF-8, bytes above U+10FFFF, truncated sequences) is refused with the byte offset; a UTF-8 BOM is refused by default (policy: RFC 8259 section 8.1 makes ignoring it a MAY) | RFC 8259 section 8.1; RFC 3629 | `crates/jsoncore/tests/parse.rs` `row_utf8_only` (passed 2026-12-20) |
| [ok] | string_escapes: Every escape of section 7 decodes: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX` with either hex case; an unknown escape, a short `\u`, and a raw control character U+0000 to U+001F are refused; raw `/`, DEL and U+2028 are accepted | RFC 8259 section 7; eid 5318 | `crates/jsoncore/tests/parse.rs` `row_string_escapes` (passed 2026-12-20) |
| [ok] | surrogates: A `\u` high surrogate must be followed by a `\u` low surrogate and becomes one code point; a lone high, a lone low, a reversed pair and a high followed by a non-surrogate are refused (policy: RFC 8259 section 8.2 calls them unpredictable, so the codec never builds a string that is not Unicode) | RFC 8259 sections 7, 8.2; eid 7603 | `crates/jsoncore/tests/parse.rs` `row_surrogates` (passed 2026-12-20) |
| [ok] | numbers_exact: Integers without fraction or exponent parse to `I64`, or `U64` only above `i64::MAX`, so no integer up to `u64::MAX` loses a digit; a larger integer is an error `IntegerRange` unless the caller opted in to `F64` approximation; `-0` is `F64(-0.0)`; every number text is canonical-typed (equal values, equal variants) | RFC 8259 section 6 | `crates/jsoncore/tests/parse.rs` `row_numbers_exact` (passed 2026-12-20) |
| [ok] | numbers_float: Numbers with a fraction or exponent parse to the nearest `f64`; a result that overflows to infinity is an error, an underflow to zero is accepted and counted in no state; a number lexeme is capped in length before any conversion | RFC 8259 section 6 (1E400 is called out as an interoperability risk) | `crates/jsoncore/tests/parse.rs` `row_numbers_float` (passed 2026-12-20) |
| [ok] | duplicate_keys: The duplicate-key policy is a caller option with the default `Reject` (error naming the key's byte offset); `LastWins` and `FirstWins` are opt-in; names compare after unescaping, by code point, so `a\\b` equals `a\u005Cb`; surviving members keep the order of their first occurrence (`LastWins` puts the last value in the first one's position) | RFC 8259 sections 4, 8.3 | `crates/jsoncore/tests/parse.rs` `row_duplicate_keys` (passed 2026-12-20) |
| [ok] | limit_input: `Limits::max_input_bytes` is checked against the slice length before the first byte is read; over the limit is `Error::Limit(Input)` and nothing is allocated | RFC 8259 section 9 | `crates/jsoncore/tests/limits.rs` `row_limit_input` (passed 2026-12-20) |
| [ok] | limit_depth: `Limits::max_depth` is enforced on entry to each array or object (default 64); a million nested `[` returns an error, with no stack overflow, on a 2 MiB thread stack | RFC 8259 section 9 | `crates/jsoncore/tests/limits.rs` `row_limit_depth` (passed 2026-12-20) |
| [ok] | limit_string: `Limits::max_string_bytes` is checked while scanning, before the decoded string is allocated and `String::with_capacity` never takes an unchecked input length; names and values are limited alike | RFC 8259 section 9 | `crates/jsoncore/tests/limits.rs` `row_limit_string` (passed 2026-12-20) |
| [ok] | limit_entries: `Limits::max_array_len` and `Limits::max_object_len` are checked on each push so a flood of `1,1,1,` stops at the limit; `Limits::max_nodes` bounds the whole document | RFC 8259 section 9 | `crates/jsoncore/tests/limits.rs` `row_limit_entries` (passed 2026-12-20) |
| [open] | limit_hostile_alloc: No limit-checked input makes the parser allocate more than a stated multiple of the limits (documented bound); a test counts allocations with a counting global allocator | docs/limits.md | `crates/jsoncore/tests/limits.rs` stub `row_limit_hostile_alloc` (`#[ignore]`) |
| [ok] | error_offset: Every error carries a byte offset, line and column, a kind that is an enum, and a `Display` that never echoes input text; `Error` is `Clone + Eq` | PLAN.md section Errors | `crates/jsoncore/tests/error.rs` `row_error_offset` (passed 2026-12-20) |
| [ok] | value_model: `Value` is `Null`, `Bool`, `Number`, `String`, `Array(Vec)`, `Object` as an ordered list of members; `get`, `as_str`, `as_i64`, `as_u64`, `as_f64`, `as_bool`, `as_array`, `as_object` never panic; `Object` lookup is documented O(n) | RFC 8259 section 5; RFC 8259 section 4 (order may or may not be visible) | `crates/jsoncore/tests/value.rs` `row_value_model`, passed 2026-12-20 |
| [ok] | encode_compact: The encoder is deterministic: compact output, members in the order held, no trailing newline; the same `Value` always gives the same bytes | RFC 8259 section 10 | `crates/jsoncore/tests/encode.rs` `row_encode_compact`, passed 2026-12-20 |
| [ok] | encode_escape: String escaping: `"` and `\\` escaped; U+0000 to U+001F as `\b \f \n \r \t` or lowercase `\u00xx`; `/` is not escaped; U+2028 and U+2029 are escaped as `\u2028`, `\u2029`; everything else is written as UTF-8 | RFC 8259 sections 7, 12 (U+2028 and U+2029); eid 5318 | `crates/jsoncore/tests/encode.rs` `row_encode_escape`, passed 2026-12-20 |
| [ok] | encode_numbers: Integers print exactly; an `F64` prints as the shortest decimal that parses back to the same bits and always contains `.` or an exponent so it re-parses as `F64`; `-0.0` prints `-0.0`; NaN and infinity are `Error::NonFinite`, never `null` | RFC 8259 section 6 | `crates/jsoncore/tests/encode.rs` `row_encode_numbers`, passed 2026-12-20 |
| [ok] | encode_sorted: An opt-in `sort_keys` option orders members by code point of the name for canonical output; a `pretty` option indents with a stated width; both are still deterministic | RFC 8259 section 10 | `crates/jsoncore/tests/encode.rs` `row_encode_sorted`, passed 2026-12-20 |
| [open] | encode_limits: The encoder takes the same depth limit so a hand-built deep `Value` returns an error rather than overflowing the stack, and `Drop` of a deep `Value` is iterative | RFC 8259 section 9 | `crates/jsoncore/tests/encode.rs` `row_encode_limits` covers the depth limit and the iterative writer (passes 2026-12-20); left open because `Drop` of a deep `Value` is still recursive: an iterative `Drop` needs `impl Drop for Value`, which forbids moving out of variants in every module, so it needs a decision |
| [ok] | roundtrip: For every document in the corpus, `encode(parse(x))` parses back to an equal `Value`, and `encode(parse(encode(v)))` equals `encode(v)` (a fixed point) | RFC 8259 section 10 | `crates/jsoncore/tests/roundtrip.rs` `row_roundtrip`, passed 2026-12-20 |
| [ok] | no_panic_mutation: A mutation test over the corpus (bit flips, byte insertion and deletion, truncation at every offset, splice of two documents, a seeded xorshift generator, fixed seed and count) runs `parse` with tight limits and never panics; every `Ok` result re-encodes and re-parses equal | RFC 8259 section 9 | `crates/jsoncore/tests/mutation.rs` `row_no_panic_mutation`, passed 2026-12-20 |
| [ok] | no_panic_every_prefix: `parse` on every prefix and every single-byte substitution of each corpus document returns `Ok` or `Err`, never panics, and each error offset is within the input length | RFC 8259 section 9 | `crates/jsoncore/tests/mutation.rs` `row_no_panic_every_prefix`, passed 2026-12-20 |
| [ok] | corpus_conformance: A hand-written corpus under `tests/corpus/` in the `y_` (must accept), `n_` (must refuse) and `i_` (implementation-defined, pinned to this crate's policy) naming scheme, every file with a line saying which RFC clause it exercises; no third-party suite is vendored | RFC 8259 sections 2 to 10 | `crates/jsoncore/tests/corpus.rs` `row_corpus_conformance`, passed 2026-12-20 |
| [ok] | no_unsafe_no_deps: `unsafe_code` is forbidden, `Cargo.toml` lists no dependency, and the panic lints (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing`) are denied for the library; a test reads the manifest and fails on a `[dependencies]` entry | AGENTS.md | `crates/jsoncore/tests/hygiene.rs` `row_no_unsafe_no_deps`, passed 2026-12-20 |
| [ok] | docs_policy: `docs/policy.md` states every choice the RFC leaves open: duplicate keys, lone surrogates, BOM, number range, `-0`, U+2028 escaping, top-level scalars; each is a test above | RFC 8259 sections 4, 6, 8, 9 | `crates/jsoncore/tests/docs.rs` `row_docs_policy`, passed 2026-12-20 |
| [open] | reuse_review: Before the first release the crate is read against the workspace seeds (`berkit` `tests/common/json.rs`, `tlskit-cli/src/json.rs`) and each divergence is recorded in `docs/seeds.md`; the seeds are not changed by this project | none: review | none: review |
| [open] | publish: Publishing to crates.io (the name `jsoncore` was free on 2026-12-20; `jsonkit` was taken) is the owner's decision; until then `publish = false` | none: owner decision | none: owner decision |

## Deliberate non-goals

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [no] | Streaming or incremental (pull) parsing; revisit when a consumer needs it | PLAN.md | none |
| [no] | `serde` integration, derive macros, a typed-struct layer | PLAN.md | none |
| [no] | Comments, trailing commas, JSON5, JSONC, NDJSON framing, any extension accepted by section 9's MAY | RFC 8259 section 9 | none |
| [no] | Arbitrary-precision numbers: a number outside `i64`, `u64` and `f64` is an error or an explicit lossy opt-in, never silently rounded | RFC 8259 section 6 | none |
| [no] | JSON Pointer, JSON Schema, JSON Patch: other documents, other crates | PLAN.md | none |
| [no] | `no_std`: the first release uses `std` (`String`, `Vec`); `alloc`-only is a later row if wanted | PLAN.md | none |

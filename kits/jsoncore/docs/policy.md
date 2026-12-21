# Policy

RFC 8259 leaves some choices to the implementation. `PLAN.md`, section Policies, lists them; this file states each one
with worked examples. The heading of each section is the `Question` cell of that table, verbatim.

The examples are not prose: `crates/jsoncore/tests/docs.rs` runs every `policy` block below against `jsoncore::parse`
and `jsoncore::encode` and fails when the text and the code disagree, and when a section has no example. A block is a
set of `key value` lines:

- `input <text>` or `hex <bytes>`: the document to parse (`hex` for bytes that are not text, and for any input
  that begins or ends with whitespace; a bare `hex` is empty input).
- `options default | <name>=<value> ...`: `duplicate_keys=first_wins|last_wins`, `big_integers=lossy`. `default` is
  `Options::default()`, the strict set.
- `result ok <json>`: parsing succeeds; the value equals the parse of `<json>` under the default options. Number
  variants are therefore compared too: `-0.0` is `F64`, `5` is `I64`.
- `result error <Kind>`: parsing fails with that `ErrorKind`: `Limit(Depth)` and the other `Limit(..)` kinds are spelled
  out.
- `encode <json>`, `encode_options default | sort_keys`, `output <text>`: the value, the encoder options, and the exact
  bytes written.

The row that tests each choice is named after the heading; the corpus files that pin it are under `tests/corpus/`
(`i_` files are the policy cases, listed in `tests/corpus/README.md`).

## Duplicate names

RFC 8259 section 4: names SHOULD be unique; behaviour on a repeat is "unpredictable". The default refuses. Names
compare after unescaping (section 8.3), so `a\\b` and `a\u005Cb` are one name. `FirstWins` and `LastWins` are opt-in;
`LastWins` keeps the last value in the position of the first occurrence. Rows: `duplicate_keys`. Corpus:
`i_duplicate_key_*`, `n_duplicate_key_*`.

```policy
input {"a":1,"a":2}
options default
result error DuplicateKey
```

```policy
input {"a":1,"a":2}
options duplicate_keys=first_wins
result ok {"a":1}
```

```policy
input {"a":1,"a":2}
options duplicate_keys=last_wins
result ok {"a":2}
```

```policy
input {"a":1,"b":3,"a":2}
options duplicate_keys=last_wins
result ok {"a":2,"b":3}
```

```policy
input {"a":1,"b":3,"a":2}
options duplicate_keys=first_wins
result ok {"a":1,"b":3}
```

```policy
input {"a\\b":1,"a\u005Cb":2}
options default
result error DuplicateKey
```

```policy
input {"x":{"k":1,"k":2}}
options duplicate_keys=last_wins
result ok {"x":{"k":2}}
```

## Lone surrogate escape

Section 8.2: the grammar admits `"\uDEAD"` but receivers behave unpredictably, and a Rust `String` cannot hold a
surrogate. A high surrogate escape must be followed by a low surrogate escape and the pair becomes one code point;
anything else is refused, in values and in names. Rows: `surrogates`. Corpus: `i_surrogate_*`.

```policy
input "\uD834\uDD1E"
options default
result ok "\uD834\uDD1E"
```

```policy
input "\ud800"
options default
result error BadSurrogate
```

```policy
input "\udc00"
options default
result error BadSurrogate
```

```policy
input "\udc00\ud800"
options default
result error BadSurrogate
```

```policy
input "\ud800\u0041"
options default
result error BadSurrogate
```

```policy
input {"\ud800":1}
options default
result error BadSurrogate
```

## Invalid UTF-8

Section 8.1: text exchanged between systems MUST be UTF-8. `parse` takes bytes and refuses anything that is not
well-formed UTF-8 (RFC 3629): overlong forms, an encoded surrogate, a code point above U+10FFFF, a truncated sequence.
The error offset is the first byte of the bad sequence. Rows: `utf8_only`. Corpus: `n_utf8_*`.

```policy
hex 22 FF 22
options default
result error InvalidUtf8
```

```policy
hex 22 C0 80 22
options default
result error InvalidUtf8
```

```policy
hex 22 ED A0 80 22
options default
result error InvalidUtf8
```

```policy
hex 22 F4 90 80 80 22
options default
result error InvalidUtf8
```

```policy
hex 22 E2 82 22
options default
result error InvalidUtf8
```

```policy
hex 22 F4 8F BF BF 22
options default
result ok "\uDBFF\uDFFF"
```

## UTF-8 BOM

Section 8.1 makes ignoring a leading byte order mark a MAY. The default refuses it, at offset 0, so a stray BOM is
never silently skipped. Rows: `utf8_only`. Corpus: `i_bom_*`.

```policy
hex EF BB BF 7B 7D
options default
result error ByteOrderMark
```

```policy
hex EF BB BF 31
options default
result error ByteOrderMark
```

```policy
hex 7B 7D
options default
result ok {}
```

## Integer beyond `u64`/`i64`

Section 6 lets an implementation limit range and precision. Integers keep every digit: `I64`, or `U64` only above
`i64::MAX`. An integer outside both is `IntegerRange`, never silently rounded; `big_integers=lossy` opts in to an `F64`
approximation. A number with a fraction or exponent is always `F64`. Rows: `numbers_exact`. Corpus: `i_int_*`,
`i_big_integer_*`.

```policy
input 9007199254740993
options default
result ok 9007199254740993
```

```policy
input 18446744073709551615
options default
result ok 18446744073709551615
```

```policy
input 18446744073709551616
options default
result error IntegerRange
```

```policy
input 18446744073709551616
options big_integers=lossy
result ok 18446744073709551616.0
```

```policy
input -9223372036854775809
options default
result error IntegerRange
```

```policy
input 1e2
options default
result ok 100.0
```

## `-0`

An `i64` cannot keep the sign of zero, so `-0` is `F64(-0.0)`, not `I64(0)`; `0` is `I64(0)`. The encoder writes `-0.0`,
so the sign survives a round trip. Rows: `numbers_exact`, `encode_numbers`. Corpus: `i_neg_zero*`.

```policy
input -0
options default
result ok -0.0
```

```policy
input 0
options default
result ok 0
```

```policy
encode -0.0
encode_options default
output -0.0
```

## Float overflow to infinity

Section 6 forbids Infinity and NaN and calls `1E400` an interoperability risk. A number that converts to infinity is
`FloatRange`. Underflow to zero is accepted as `F64(0.0)`. A lexeme longer than `Limits::max_number_len` (default 64
bytes) is `Limit(NumberLen)` before any conversion. Rows: `numbers_float`. Corpus: `i_float_*`,
`i_number_lexeme_too_long`.

```policy
input 1e400
options default
result error FloatRange
```

```policy
input -1e400
options default
result error FloatRange
```

```policy
input 1e-400
options default
result ok 0.0
```

```policy
input 1.7976931348623157e308
options default
result ok 1.7976931348623157e308
```

```policy
input 1.00000000000000000000000000000000000000000000000000000000000000000000
options default
result error Limit(NumberLen)
```

## Top-level scalar

Section 2: any value is a JSON text, so `1`, `"a"` and `null` are accepted on their own, with `ws` around them. Empty
and whitespace-only input are errors, not `null`. Rows: `grammar_values`, `empty_and_ws`. Corpus: `y_scalar_top_*`,
`n_empty`, `n_ws_only`.

```policy
hex 20 09 22 61 22 0D 0A
options default
result ok "a"
```

```policy
input 42
options default
result ok 42
```

```policy
input null
options default
result ok null
```

```policy
hex
options default
result error UnexpectedEnd
```

```policy
hex 20 0A
options default
result error UnexpectedEnd
```

```policy
input 1 2
options default
result error TrailingContent
```

## U+2028, U+2029 on output

Both are valid unescaped in JSON (section 7) but are line terminators in JavaScript string literals before ES2019, which
matters to `eval`-like consumers (section 12). The encoder escapes them as `\u2028` and `\u2029`; the parser accepts both
raw and escaped. Rows: `encode_escape`. Corpus: `y_string_raw_u2028_u2029`.

```policy
encode "\u2028\u2029"
encode_options default
output "\u2028\u2029"
```

```policy
encode "\u00e9\ud83d\ude00"
encode_options default
output "é😀"
```

## `/` on output

Section 7 makes escaping the solidus optional (eid 5318). The parser accepts `/` raw or as `\/`; the encoder never
escapes it. Rows: `encode_escape`, `string_escapes`. Corpus: `y_string_raw_solidus`, `y_string_escape_solidus`.

```policy
input "a\/b"
options default
result ok "a/b"
```

```policy
encode "a/b"
encode_options default
output "a/b"
```

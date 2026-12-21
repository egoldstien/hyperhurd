# The `berkit` command line

`berkit-cli` (`crates/berkit-cli`) is a workspace member that builds the binary `berkit` on top of the library. It
is a tool of this repository: `publish = false`, and not part of the `berkit` crate. Adding it as a member needed no
owner decision (`docs/layout.md`: add a crate by adding a directory under `crates/`). Its only dependency is `berkit`
by `path`; argument parsing and every other helper (hex, base64, PEM) is written here from the standard library.

    cargo run -p berkit-cli -- dump --offsets some.der
    cargo build --release -p berkit-cli      # target/release/berkit

## Commands

    berkit dump [--mode ber|der] [--max-depth N] [--max-elements N] [--max-output N]
                [--offsets] [--hex | --pem] [--max-input N] [FILE|-]
    berkit der-check [--max-depth N] [--max-elements N] [--hex | --pem] [--max-input N] [FILE|-]
    berkit oid [--tlv] <dotted|name>
    berkit oid --decode <hex>
    berkit hex [--max-input N] [FILE|-]
    berkit unhex [--max-input N] [FILE|-]
    berkit help | --version

`FILE` is a path; `-` or no operand is standard input. Options take `--name value` or `--name=value`; `--` ends
options.

### `dump`

Prints one line per element, indented two spaces per level:

    [offset  ]NAME cons|prim hl=<header octets> l=<length|indef>[ : value][  !! class at offset (clause)]

- `NAME` is the UNIVERSAL type name (X.680 §8.6 Table 1), or `[APPLICATION n]`, `[n]` (context-specific),
  `[PRIVATE n]`.
- `--offsets` puts the octet offset of the identifier in front.
- Values: BOOLEAN, INTEGER and ENUMERATED (decimal when it fits 128 bits, else sign, size in octets and the first 32
  octets), BIT STRING (bit count, unused bits, data), OCTET STRING and anything non-universal (hex, first 32 octets),
  OBJECT IDENTIFIER (dotted decimal, and the name when the table of the tool has it; an arc above 128 bits is
  `<big:hex>`), REAL (special values by name, otherwise the kind and the contents in hex), the character string types
  and the two time types as quoted text. Text is shown with every octet outside printable ASCII escaped
  (`\u{1b}`), so a hostile file cannot drive a terminal. Constructed elements show their children.
- `--mode ber` (default) judges the encoding by the BER rules, `--mode der` by DER. An element whose form or contents
  break a rule of the mode is still printed, marked `!!`, and the exit code is 1.
- A structural fault (truncation, a bad length, a missing end-of-contents, a limit) stops the dump after the lines
  that precede it; the fault is on stderr.
- The input may hold several top-level values one after the other; all are dumped.
- Bounds: `--max-depth` (default 64; berkit never reads deeper than 512 whatever is asked), `--max-elements`
  (default 100,000), `--max-output` (default 1 MiB), `--max-input` (default 16 MiB). Reaching one stops the dump with
  exit 1. Depth is followed with an explicit stack, so a deeply nested file costs no call stack.

### `der-check`

Exit 0 and one line on stdout when the input is exactly one valid DER value; otherwise exit 1 and on stderr the first
violation in stream order, with its class, octet offset and clause:

    berkit: invalid DER: non_minimal_length at octet 1 (X.690 §10.1)

Checked: identifier, length (§10.1), nesting, trailing data, and for every UNIVERSAL element the form and contents
that berkit has a rule for (BOOLEAN §11.1, INTEGER, BIT STRING §11.2, strings §10.2, times §11.7 and §11.8,
REAL §11.3, OID and the others). **Not checked**, because they need a schema: SET and SET OF order (§10.3, §11.6),
DEFAULT values (§11.5), and the contents of an OCTET STRING or BIT STRING that wraps another encoding. The success
line says so. Class names and clauses come from `berkit::ErrorClass`; "policy" in place of a clause marks a rule the
standard does not state (`ROADMAP.md`).

### `oid`

`berkit oid 1.2.840.113549.1.1.11` prints the contents octets in hex (`2a864886f70d01010b`); `--tlv` prints the whole
encoding (`06 09 ...`). A name from the table (ASCII case ignored) works in place of the dotted form.
`berkit oid --decode 2a864886f70d01010b` prints `1.2.840.113549.1.1.11 (sha256WithRSAEncryption)`. Arcs are decimal
with no leading zero, at most 128 arcs of at most 128 bits; the first arc is 0, 1 or 2 and the second is at most 39
under 0 and 1 (X.660, enforced by `berkit::oid`).

The name table (`crates/berkit-cli/src/names.rs`) has 43 entries for the RSA, EC, EdDSA and SHA identifiers and the
PKIX names and extensions, each read from RFC 5280, 8017, 5480, 5758 or 8410 on 2026-12-05. berkit itself has no name
table; an unnamed OID prints as dotted decimal only.

### `hex`, `unhex`

`hex` prints the input as lower-case hex on one line. `unhex` writes the octets of hex text (white space ignored)
to stdout. Both are bounded by `--max-input`.

## Input encodings

`--hex`: the input is hex text. `--pem`: the input is text; the first `-----BEGIN label-----` block is base64-decoded
(RFC 7468 textual encoding; strict padding, white space inside the body ignored; a header line or a mismatched `END`
label is refused). Text before the block is skipped. berkit has no PEM dependency, so the tool decodes it itself.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success (for `der-check`: valid DER) |
| 1 | invalid input: an encoding that breaks a rule of the mode, a bound reached (input, depth, elements, output), an unreadable file, a failed write |
| 2 | usage error: unknown command or option, a missing or malformed value, two operands |

Results go to stdout; diagnostics, the first violation and limit messages go to stderr.

## Safety

No secrets are read or written; the tool never executes input. Memory is bounded by `--max-input` (the input is read
through a limit, never fully trusted to have a length) plus the output bound. Tests (`crates/berkit-cli/tests/cli.rs`)
run every truncation and every single-bit flip of three samples (the X.690 Annex A.3 record, a constructed DER
sample, a real certificate) through `dump` in both modes and `der-check` under `catch_unwind`, a set of crafted
shapes (100,000 nested indefinite SEQUENCEs, 3,000 nested definite ones, a 524,287-element SEQUENCE, a 4 GiB length
field, a high tag number that does not fit, all `ff`), and run the real binary on hostile files. No panic was found.
Mutation results: `docs/notes/mutations-cli.md`.

## Not done

`dump` does not descend into OCTET STRING or BIT STRING contents (no `--parse` of wrapped DER), has no `asn1parse`
style `-strparse` and no JSON output; `der-check` has no schema; there are no shell completions or man page.

# Mutation audit, 2026-12-04

A second, wider mutation pass over all of `src` (the first record, 114 hand-picked mutants, is `mutation.md`). The mutants
here are generated: no human chose them, so they are not biased toward what the suite already knows.

## Method

One mutant at a time, applied to a copy of the worktree (never to `src` of this repository: `git diff src` is empty), the
whole suite run, the file restored byte for byte and compared. Harness `D:/temp/audit/mut.py` (outside every repository,
standard library only). Per mutant: `cargo test --no-run` (the build, no cap beyond 900 s: a loaded machine compiles slowly
and that is not a hang), then `cargo test` with a **120 s cap** (a hang is killed and noted; none occurred). Own
`CARGO_TARGET_DIR` per worker under `D:/temp/audit`, `RUSTC_WRAPPER` empty, debuginfo off.

Operators, applied to every non-test line of `src/*.rs`: comparison and logical operator swaps (`==` `!=` `<` `<=` `>`
`>=` `&&` `||`), arithmetic and bit operator swaps, `<<` and `>>`, integer, hexadecimal and byte literals moved by one,
`true` and `false`, `if` conditions negated, forced true, forced false, an enum variant replaced by the next one of its
enum, a method replaced by its dual (`any`/`all`, `is_some`/`is_none`, `min`/`max`, `starts_with`/`ends_with`, `+=`/`-=`),
a single-line statement deleted, and the body of a function returning `bool`, `Option`, `Result<(), _>` or an integer
replaced by a constant. A random sample (seeded) of the candidates was run until 250 viable mutants had a verdict.

Result: **270 mutants, 16 do not compile (not counted), 254 viable: 237 killed, 17 survived.** Of the 17, 7 are killed by
the tests added with this audit (`tests/audit.rs`) and 10 are equivalent or unobservable (argued below). The first
attempt ran under CPU starvation and recorded false timeouts; those records were discarded and re-run, and no mutant is
reported as killed by a hang.

| File | killed | survived | did not compile |
|---|---|---|---|
| `base64.rs` | 29 | 4 | 1 |
| `der.rs` | 31 | 0 | 0 |
| `key.rs` | 44 | 3 | 5 |
| `label.rs` | 3 | 0 | 1 |
| `oids.rs` | 15 | 1 | 0 |
| `pem.rs` | 44 | 3 | 3 |
| `spki.rs` | 35 | 1 | 2 |
| `write.rs` | 33 | 3 | 4 |
| `zeroize.rs` | 3 | 2 | 0 |

`error.rs` and `lib.rs` offered no mutable site (declarations and `Display` wording).

## Survivors killed by a new test (`tests/audit.rs`)

| Mutant | Test |
|---|---|
| `base64.rs` the range `A..=Z` widened to `A..=[` (`[` decodes as 26) | `only_the_sixty_four_alphabet_octets_decode_in_any_quad_position` |
| `pem.rs` `MAX_INPUT` and `MAX_BLOCKS` moved by one (the earlier test built its oversized input from the constant, so it followed the mutation) | `the_input_and_block_bounds_are_the_documented_policy_values`, `the_bounds_are_inclusive_at_their_literal_values` |
| `key.rs` the rsaEncryption NULL check as `tag == NULL \|\| content empty` | `rsa_encryption_parameters_must_be_exactly_a_null` |
| `key.rs` the SEC1 `[1]` publicKey branch as `[1] \|\| no public key yet` (a second publicKey, or another tag, accepted) | `an_ec_private_key_takes_each_context_field_once_and_no_other` |
| `spki.rs` and `write.rs` the parameters element read in `Mode::Ber` | `the_writers_refuse_a_parameters_element_that_is_ber_but_not_der` |

## Survivors that are equivalent or unobservable

| Mutant | Argument |
|---|---|
| `base64.rs` `produced < 3` as `< 4` | `produced` is 1, 2 or 3; for 3 the slice `bytes[4..]` is empty, so `any` is false: identical |
| `base64.rs` three mutants of `Vec::with_capacity(text.len() / 4 * 3)` | a capacity hint; the contract returns the octets, not the capacity |
| `zeroize.rs` `v.resize(cap, 0)` as `resize(cap, 1)` | the next statement overwrites the whole slice with zeros |
| `write.rs` `u8::try_from(version).unwrap_or(0)` as `unwrap_or(1)` | `version` is the literal 0 or 1 at every call; the fallback is unreachable |
| `key.rs` the `zeroize_vec` call on the error path; `pem.rs` the `zeroize_vec` in `Drop for Block`; `zeroize.rs` the `Drop` of `Secret` | not observable from safe code (freed memory), as `mutation.md` Z6 and Z7 say |
| `oids.rs` and `write.rs` `Mode::Der` as `Mode::Ber` in `ObjectIdentifier::decode` | berkit's `decode(content, _mode)` ignores its mode parameter, so the two are the same function today (a note for berkit, below) |

## Requests

None is a defect. One observation for `berkit` (not edited here): `ObjectIdentifier::decode` and
`RelativeOid::decode` take a `Mode` they do not use (`_mode`). A caller cannot tell a mode is ignored; either honour it
(BER permits long-form lengths that DER does not) or drop the parameter. pemkit keeps passing `Mode::Der`, which stays
correct if berkit starts to honour it.

## Not mutation-tested

The wipe itself (see above), `Display` wording, `error.rs`, the `no_std` and MSRV builds, `tests/roadmap_rows.rs`.

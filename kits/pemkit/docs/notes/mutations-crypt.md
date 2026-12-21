# Mutation record: `extras/pemkit-crypt`

2026-12-05. One mutant at a time, each applied once to the real source file, the whole suite of the package run
(`cargo test --no-fail-fast` in `extras/pemkit-crypt`, `CARGO_BUILD_JOBS=2`, 120 s cap per mutant, a timeout counts as
killed and kills only the process tree the harness started), the file restored byte for byte. `CARGO_TARGET_DIR` under
`D:/temp/claude/wt5/crypt/mutarget`, harness `D:/temp/claude/wt5/crypt/mut/mut.py` (outside the repository). Every mutant took 6 to 25 s.

**93 mutants defined, 1 retired (D7, dead code), 92 run, 89 killed, 3 equivalent (argued below), 0 unexplained survivors.** After the first run 8 survived or were
mis-specified and were handled as listed; the table is the final state, run against the final tests.

## Equivalent mutants (survive by construction)

| Mutant | File | Mutation | Why it cannot be told apart |
|---|---|---|---|
| E2 | `src/pbes2.rs` | `v.is_negative() \|\| v.is_zero()` to `v.is_negative()` | A zero iteration count then reaches `pbkdf2`, which refuses it as `Malformed` too: same error type, different message. The parser check stays for the earlier, clearer refusal |
| E17 | `src/pbes2.rs` | `padding_ok & shape_ok` to `shape_ok` | When the padding is invalid `unpad` returns the whole length, so the pad octets stay in the plaintext and the exact-parse of the shape check fails on the trailing octets. The padding check is kept as defence in depth (E16, the converse, is killed) |
| L15 | `src/legacy.rs` | the same in the legacy path | Same argument |

## Found by the first run and fixed

| Mutant | What survived | Fix |
|---|---|---|
| D1 | `(p - 1) >> 4` to `>> 5` (a pad of 17 to 32 accepted) | `pbes2::padding_values_at_the_edges_are_judged_exactly`: a whole key plus 17 octets of 0x11 |
| D4 | the loop over 15 pad octets instead of 16 | the same test: a pad block whose first octet is 15 and the rest 16 |
| D7 | `top.validate()` removed | **dead code**: berkit's `parse_exact` already validates the whole tree (its documentation says so); the call was removed and the mutant retired |
| D9 | the algorithm of a `PrivateKeyInfo` need not be a SEQUENCE | `legacy::the_shape_rules_follow_the_label`: an algorithm that is a SET |
| E10 | trailing elements after a well formed `prf` accepted | `pbes2::malformed_structures_are_refused_with_a_typed_error`: a trailing INTEGER after `prf` |
| E24 | `is_pbes1` without the `pkcs-5` prefix check | `pbes2::unsupported_schemes_are_refused_by_type`: `rsaEncryption` (same length, last arc 1) is `Scheme`, not `Pbes1` |
| S4 | the `WrongPassword` message reworded | `pbes2::the_wrong_password_message_is_fixed` |
| L9, L13, L18 | harness errors: a pattern the formatter had moved, an invalid mutant | patterns corrected, all three killed |

Two more refactors came out of the mutants: the `% 16` check on the ciphertext length is gone (the CBC step refuses it with
the same error, so the check was unobservable) and the 32-bit fold of the padding accumulator became a cast to the low
octet, with the argument written beside it (the fold was unobservable).

## Table

| Mutants | File | What | Result | Killed by (first failures) |
|---|---|---|---|---|
| M1 to M15 | `src/md5.rs` | one shift, three message word orders, the padding boundary, both length and output endianness, F, G, H and I, the initial state, two constants of `T`, the bit length factor | all killed | `evp_bytes_to_key_matches_what_openssl_printed`, `md5_padding_boundaries_are_consistent` (M5), `a_legacy_proc_type_pem_block_is_decrypted` |
| P1 to P12 | `src/pbkdf2.rs` | block counter step, `1..=c`, xor to assignment, salt dropped, counter endianness, no truncation, the iteration and length guards (and their boundary), two PRF mappings, the accumulator start | all killed | `pbkdf2_*` vectors, the fixtures, `pbkdf2_refuses_degenerate_parameters` (P7, P8, P10) |
| D1 to D13 (D7 retired) | `src/pad.rs` | pad range, inner octets unchecked, no strip, 15 octets checked, mask off by one, the three `PrivateKeyInfo` skeleton checks, the RSA and EC rules, the `Other` rule, the OID check | all killed after the fixes above | `padding_values_at_the_edges_are_judged_exactly`, `the_shape_rules_follow_the_label` |
| E1 to E24 | `src/pbes2.rs` | the cap boundary, zero and negative counts, `keyLength`, the salt source, PBES1 arcs, the legacy cipher list, the default PRF, PRF parameters, trailing elements, IV length, the ciphertext length, BER mapping, the OCTET STRING tag, the padding and shape combination (E15, E16 killed; E17 equivalent), the KDF and scheme comparisons, two PRF and one key length mapping, RC2, PBES1 prefix | all killed except E2 and E17 | `the_iteration_count_is_capped_before_any_work`, `unsupported_schemes_are_refused_by_type`, `key_length_and_prf_parameter_shapes`, `malformed_structures_are_refused_with_a_typed_error` |
| L1 to L20 | `src/legacy.rs` | `EVP_BytesToKey` chaining, the salt octets, key lengths, the hex IV, `Proc-Type` value, label rule, blank line, the legacy cipher prefixes, END label match, the size and block bounds, label dispatch, the padding and shape combination (L14 killed, L15 equivalent), `Proc-Type` detection, the label-specific shape, the body length | all killed except L15 | `a_legacy_proc_type_pem_block_is_decrypted`, `header_and_body_problems_are_typed`, `input_size_is_bounded`, `text_shapes_are_tolerated_and_absence_is_reported` |
| X1 to X5 | `src/lib.rs` | the default cap value, the default encoding, `load_pem` dispatch (PBES2, legacy, no key) | all killed | `the_iteration_count_is_capped_before_any_work`, `load_pem_takes_whatever_protects_the_first_key` |
| S1 to S4 | `src/secret.rs`, `src/error.rs` | `Debug` of the key shows octets, of the password shows its length or octets, the wrong-password message | all killed | `password_and_derived_key_redact_debug`, `the_wrong_password_message_is_fixed` |

## Not mutation-tested

The wipe itself and the `Drop` impls (no safe test observes freed memory, as in `docs/notes/mutation.md`), `Display` wording other than
the wrong-password message, the hostile sweeps' internal bounds (their assertions are timing and no-panic claims), `tests/common`,
and the `#[ignore]`d sixteen-million-iteration vector (run once, `docs/notes/oracles.md`). The core-side checks were exercised by hand, one break at a time, and each failed the named test: a third-party dependency added to the
extra's manifest, the `cargo doc` step removed from the extras CI job, and the empty `[workspace]` table removed
(`encrypted::the_extra_is_a_detached_package_over_first_party_paths_only`); the member prefix of `tests/roadmap_rows.rs` changed
(`roadmap_rows::member_qualified_tests_are_read_from_the_extra_package`, `roadmap_rows::roadmap_rows_match_the_test_suite`); a ROADMAP
row naming a missing extras test (`roadmap_rows::roadmap_rows_match_the_test_suite`).

# Mutations of the command line

Recorded 2026-12-05. One mutant at a time: edit `extras/x509kit-cli/src`, run `cargo test --no-fail-fast` in the package
(about 20 s, hostile sweep included, 120 s cap), restore the file. The driver was a scratch script outside the repository;
a pattern that did not match or a mutant that did not compile is not counted. 25 mutants, of which the first run
left five alive; each was killed by a test written for it, and the six were then re-run.

| # | File | Mutant | Result |
|---|---|---|---|
| 0 | `args.rs` | `--teletex` accepted by `lint` | killed: `usage_errors_exit_two_and_name_the_problem` |
| 1 | `args.rs` | `--json`, `--waive` accepted by every command | killed: `usage_errors_exit_two_and_name_the_problem` |
| 2 | `args.rs` | `--` does not end the options | **survived**, then killed by `options_may_take_their_value_after_an_equals_sign_and_double_dash_ends_options` (the first test passed a path that did not start with `-`) |
| 3 | `input.rs` | 16 MiB limit `>` to `>=` | killed: `input_over_16_mib_is_refused` |
| 4 | `input.rs` | `PRIVATE KEY` not matched | killed: `a_private_key_block_is_refused_without_being_decoded` |
| 5 | `input.rs` | 64 block cap off by one | killed: `many_pem_blocks_are_bounded` |
| 6 | `input.rs` | PEM boundary sniff one octet short | killed: three hostile tests |
| 7 | `lib.rs` | lint exits 1 only for two MUST findings | killed: both lint goldens |
| 8 | `lib.rs` | `crl` reads `CERTIFICATE` blocks | killed: `other_blocks_are_skipped_with_a_note` |
| 9 | `lib.rs` | a refused object leaves status 0 | killed: three tests |
| 10 | `lintcmd.rs` | waiver inverted | killed: `waiving_the_finding_makes_lint_exit_zero_and_reports_the_waiver` |
| 11 | `lintcmd.rs` | JSON backslash not escaped | killed: `json_strings_are_escaped` (the first pattern did not match; re-run) |
| 12 | `out.rs` | control characters not escaped | killed: `a_control_character_in_a_name_cannot_reach_the_terminal` and the sweeps |
| 13 | `out.rs` | value cap off by one | killed: `hex_and_clip_are_bounded` |
| 14 | `out.rs` | hexadecimal cap off by one | killed: `hex_and_clip_are_bounded` |
| 15 | `exts.rs` | list cap off by one | killed: `a_long_list_of_names_is_capped` |
| 16 | `exts.rs` | reason bits inverted | killed: `crl_of_a_delta_crl_is_the_golden_text` |
| 17 | `crlcmd.rs` | entry cap off by one | killed: `crl_entries_are_bounded` |
| 18 | `crlcmd.rs` | an absent reason printed | killed: the delta CRL golden and the OpenSSL comparison |
| 19 | `dump.rs` | RSA bit length adds the leading zero bits | **survived** (every fixture modulus has its top bit set), then killed by `bit_lengths_count_from_the_highest_set_bit` |
| 20 | `render.rs` | an 8 octet serial printed as octets | **survived** (no fixture has one), then killed by `integers_print_as_a_number_when_small_and_as_octets_when_not` |
| 21 | `render.rs` | negative serial not noted | **survived**, then killed by the same test |
| 22 | `render.rs` | NULL parameters noted | killed: the RSA golden and `an_algorithm_with_non_null_parameters_says_so_and_a_null_does_not` (the first mutant of this line did not compile) |
| 23 | `namescmd.rs` | subject alternative name selection inverted | killed: three goldens |
| 24 | `render.rs` | signature ellipsis after 17 octets, not 16 | **survived** (every fixture signature is longer or shorter), then killed by `a_signature_shows_sixteen_octets_and_an_ellipsis_only_after_more` |

The signature display moved from `dump.rs` and `crlcmd.rs` into `render::signature` between the runs so that it could be
tested directly; the other mutants of the first run were not repeated after that move (their code did not change).

**Not mutated, and why:** the extension arms of `exts.rs` other than the ones above (the goldens of `ec_full` and the
OpenSSL comparison pin their text, but an arm was not broken one by one); `main.rs` (a thirty line shell; the binary tests
check its exit codes); the display text of messages. A survivor class to expect: a mutant that changes only a message
on standard error.

# Mutation record: `mlkem` (2026-12-06, branch `mlkem`)

One mutant at a time applied to `src/mlkem.rs` by a script kept outside the repository (`mutate.py`; the file was restored after each run and its SHA-256 compared with the pristine copy), `cargo test --release --test mlkem` run first (120 s cap), then the unit tests of `src/mlkem.rs` (`cargo test --release --lib mlkem::`) for the mutants the first run did not kill. A mutant that does not compile is not counted. The table gives the first failing tests (at most three).

| Mutant | Rule | Result | Layer | First failing tests |
|---|---|---|---|---|
| `ntt-butterfly-sub` | NTT butterfly | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed, wycheproof_semi_expanded_decapsulation_keys |
| `ntt-butterfly-add` | NTT butterfly | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed, wycheproof_semi_expanded_decapsulation_keys |
| `ntt-first-zeta` | NTT zeta index | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed, acvp_keygen_matches_for_every_parameter_set |
| `intt-butterfly` | inverse NTT butterfly | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_semi_expanded_decapsulation_keys, wycheproof_encapsulation_and_key_checks |
| `intt-scale` | inverse NTT 128^-1 | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_semi_expanded_decapsulation_keys, wycheproof_decapsulation_from_seed |
| `intt-first-zeta` | inverse NTT zeta index | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_semi_expanded_decapsulation_keys, wycheproof_encapsulation_and_key_checks |
| `zeta-exponent` | zeta table | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed, acvp_keygen_matches_for_every_parameter_set |
| `gamma-exponent` | gamma table | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed, acvp_keygen_matches_for_every_parameter_set |
| `basecase-gamma` | BaseCaseMultiply | killed | tests/mlkem.rs | wycheproof_encapsulation_and_key_checks, acvp_keygen_matches_for_every_parameter_set, wycheproof_decapsulation_from_seed |
| `basecase-cross` | BaseCaseMultiply | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed, acvp_keygen_matches_for_every_parameter_set |
| `barrett-constant-floor` | Barrett/division constant | killed | tests/mlkem.rs | encapsulation_key_modulus_check_boundary, wycheproof_encapsulation_and_key_checks, wycheproof_semi_expanded_decapsulation_keys |
| `barrett-shift` | Barrett/division shift | killed | tests/mlkem.rs | encapsulation_key_modulus_check_boundary, round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed |
| `reduce-subtract` | reduce | killed | tests/mlkem.rs | encapsulation_key_modulus_check_boundary, wycheproof_keygen_from_seed, round_trip_through_the_random_source_interface |
| `compress-rounding` | Compress rounding | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_semi_expanded_decapsulation_keys, wycheproof_encapsulation_and_key_checks |
| `compress-mask` | Compress mod 2^d | killed | tests/mlkem.rs | acvp_decapsulation_including_implicit_rejection, acvp_encapsulation_matches_and_the_published_dk_decapsulates_it, round_trip_through_the_random_source_interface |
| `decompress-rounding` | Decompress rounding | killed | tests/mlkem.rs | wycheproof_encapsulation_and_key_checks, wycheproof_decapsulation_from_seed, acvp_encapsulation_matches_and_the_published_dk_decapsulates_it |
| `csubq-mask` (`t >> 30` for `t >> 31`) | modular add | equivalent | - | the add-back mask is `0xFFFFFFFD` for a wrapped `t`, and `Q & 0xFFFFFFFD = Q` because bit 1 of 3329 is clear: the same function; replaced by `csubq-no-addback` |
| `cbd-eta1-512` | CBD eta1 of ML-KEM-512 | killed | tests/mlkem.rs | acvp_decapsulation_including_implicit_rejection, wycheproof_keygen_from_seed, wycheproof_semi_expanded_decapsulation_keys |
| `cbd-sign` | CBD x - y | killed | tests/mlkem.rs | acvp_keygen_matches_for_every_parameter_set, wycheproof_semi_expanded_decapsulation_keys, wycheproof_decapsulation_from_seed |
| `cbd-second-half` | CBD y bits | killed | tests/mlkem.rs | implicit_rejection_returns_j_of_z_and_c, wycheproof_keygen_from_seed, acvp_keygen_matches_for_every_parameter_set |
| `sample-ntt-bound-d1` | SampleNTT bound q (d1) | killed | tests/mlkem.rs | acvp_keygen_matches_for_every_parameter_set, wycheproof_keygen_from_seed, wycheproof_decapsulation_from_seed |
| `sample-ntt-bound-d2` | SampleNTT bound q (d2) | killed | tests/mlkem.rs | wycheproof_semi_expanded_decapsulation_keys, acvp_keygen_matches_for_every_parameter_set, wycheproof_encapsulation_and_key_checks |
| `sample-ntt-d2-high` | SampleNTT d2 | killed | tests/mlkem.rs | wycheproof_keygen_from_seed, acvp_keygen_matches_for_every_parameter_set, wycheproof_encapsulation_and_key_checks |
| `sample-ntt-index-order` | SampleNTT j || i | killed | tests/mlkem.rs | wycheproof_keygen_from_seed, wycheproof_semi_expanded_decapsulation_keys, wycheproof_encapsulation_and_key_checks |
| `matrix-index` | matrix A[i][j] | killed | tests/mlkem.rs | wycheproof_keygen_from_seed, wycheproof_encapsulation_and_key_checks, acvp_keygen_matches_for_every_parameter_set |
| `encrypt-transpose` | A^T in encryption | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_encapsulation_and_key_checks, wycheproof_semi_expanded_decapsulation_keys |
| `keygen-domain-k` | G(d || k) | killed | tests/mlkem.rs | wycheproof_keygen_from_seed, acvp_keygen_matches_for_every_parameter_set, wycheproof_decapsulation_from_seed |
| `keygen-noise-counter` | PRF counter continues for e | killed | tests/mlkem.rs | wycheproof_keygen_from_seed, acvp_keygen_matches_for_every_parameter_set, wycheproof_decapsulation_from_seed |
| `encrypt-noise-counter` | PRF counter in encrypt | killed | tests/mlkem.rs | wycheproof_semi_expanded_decapsulation_keys, wycheproof_encapsulation_and_key_checks, wycheproof_decapsulation_from_seed |
| `encrypt-eta-y` | CBD eta1 for y | killed | tests/mlkem.rs | wycheproof_semi_expanded_decapsulation_keys, wycheproof_encapsulation_and_key_checks, wycheproof_decapsulation_from_seed |
| `decrypt-sign` (`acc - v` for `v - acc`) | K-PKE.Decrypt | equivalent in effect | - | `Compress_1` is symmetric about `q/2`: negating a coefficient maps a decision to itself except at the exact boundary values 832 to 833 and 2496 to 2497, which a noise-bounded decryption does not reach; replaced by `decrypt-add`, killed |
| `encrypt-message-decompress` | Decompress1(ByteDecode1(m)) | killed | tests/mlkem.rs | wycheproof_encapsulation_and_key_checks, wycheproof_decapsulation_from_seed, acvp_encapsulation_matches_and_the_published_dk_decapsulates_it |
| `hash-h-keygen` | H(ek) in KeyGen | killed | tests/mlkem.rs | decapsulation_key_hash_check_covers_exactly_ek_and_h, round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed |
| `hash-h-encaps` | H(ek) in Encaps | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, shared_secret_is_the_first_half_of_g_of_m_and_h_of_ek, wycheproof_encapsulation_and_key_checks |
| `hash-g-order` | G(m || H(ek)) order | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, shared_secret_is_the_first_half_of_g_of_m_and_h_of_ek, wycheproof_encapsulation_and_key_checks |
| `hash-g-decaps-h` | G(m' || h) in Decaps | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_semi_expanded_decapsulation_keys, wycheproof_decapsulation_from_seed |
| `hash-j-order` | J(z || c) | killed | tests/mlkem.rs | implicit_rejection_returns_j_of_z_and_c, wycheproof_decapsulation_from_seed, wycheproof_semi_expanded_decapsulation_keys |
| `implicit-rejection-select` | implicit rejection select | killed | tests/mlkem.rs | implicit_rejection_returns_j_of_z_and_c, round_trip_through_the_random_source_interface, wycheproof_semi_expanded_decapsulation_keys |
| `implicit-rejection-never` | implicit rejection select | killed | tests/mlkem.rs | implicit_rejection_returns_j_of_z_and_c, wycheproof_semi_expanded_decapsulation_keys, wycheproof_decapsulation_from_seed |
| `compare-ciphertext-half` | ciphertext comparison | killed | tests/mlkem.rs | implicit_rejection_returns_j_of_z_and_c, wycheproof_semi_expanded_decapsulation_keys, acvp_decapsulation_including_implicit_rejection |
| `compare-ciphertext-tail` | ciphertext comparison | killed | tests/mlkem.rs | implicit_rejection_returns_j_of_z_and_c, wycheproof_semi_expanded_decapsulation_keys, acvp_decapsulation_including_implicit_rejection |
| `early-return-on-mismatch` | implicit rejection is not a branch | killed | unit tests | mlkem::tests::decapsulation_performs_the_same_operations_for_valid_and_corrupted_ciphertexts |
| `reencrypt-with-wrong-r` | re-encryption randomness | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_decapsulation_from_seed, wycheproof_semi_expanded_decapsulation_keys |
| `input-check-modulus` | ek modulus check | killed | tests/mlkem.rs | encapsulation_key_modulus_check_boundary, wycheproof_encapsulation_and_key_checks, acvp_encapsulation_key_check |
| `input-check-ek-length` | ek length check | killed | tests/mlkem.rs | every_input_length_is_checked_and_nothing_panics, wycheproof_encapsulation_and_key_checks |
| `input-check-dk-length` | dk length check | killed | tests/mlkem.rs | every_input_length_is_checked_and_nothing_panics, wycheproof_semi_expanded_decapsulation_keys |
| `input-check-dk-hash` | dk hash check | killed | tests/mlkem.rs | decapsulation_key_hash_check_covers_exactly_ek_and_h, wycheproof_semi_expanded_decapsulation_keys, every_input_length_is_checked_and_nothing_panics |
| `input-check-dk-hash-range` | dk hash check range | killed | tests/mlkem.rs | decapsulation_key_hash_check_covers_exactly_ek_and_h, wycheproof_semi_expanded_decapsulation_keys, acvp_decapsulation_key_check |
| `input-check-ciphertext-length` | ciphertext length check | killed | tests/mlkem.rs | every_input_length_is_checked_and_nothing_panics, wycheproof_semi_expanded_decapsulation_keys, wycheproof_decapsulation_from_seed |
| `encode-width-t` | ByteEncode12 of t | killed | tests/mlkem.rs | encapsulation_key_modulus_check_boundary, round_trip_through_the_random_source_interface, wycheproof_keygen_from_seed |
| `decode-reduce` | ByteDecode12 reduction | killed | tests/mlkem.rs | encapsulation_key_modulus_check_boundary, wycheproof_encapsulation_and_key_checks, acvp_encapsulation_key_check |
| `compress-du-dv` | du/dv of ciphertext | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_semi_expanded_decapsulation_keys, wycheproof_encapsulation_and_key_checks |
| `csubq-no-addback` | modular add (mask forced to zero) | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, encapsulation_key_modulus_check_boundary |
| `decrypt-add` | K-PKE.Decrypt w = v + s^T u | killed | tests/mlkem.rs | round_trip_through_the_random_source_interface, wycheproof_decapsulation_from_seed |
| `wipe-k-bar` | intermediate K-bar not a Secret guard | killed | unit tests | mlkem::tests::secrets_are_overwritten_when_dropped |

Totals: 55 mutants run (52 in the main run, 3 added afterwards), 53 killed, 2 equivalent (above), none survived that changes behaviour, none left in the tree.

## Not detectable by these tests

* **A branch in place of the constant-time select.** `if same { k_prime } else { k_bar }` computes the same values and the same operation trace; only the timing harness (`constant_time::measure_mlkem_decapsulation_and_encapsulation_classes`, ignored) and the source review would see it, and the harness is a statistical test on one machine. The mutant `early-return-on-mismatch` (skip the select on mismatch) is caught by the trace test; a compiler-introduced branch is not, and the compiled code was not read.
* **`black_box` removed from `csubq`.** The result is identical; the mask could then become a branch in some builds. Nothing tests it.
* **Plain `%` in place of `div_q`.** Same values, possibly a variable-time instruction on some targets; the review (`docs/notes/secret-flow.md`) and the doc comment are the only guard.

# Mutation record: `sha3` (2026-12-06)

One mutant at a time on `src/sha3.rs` (restored from a copy after each), run as `cargo test -p tlskit --lib --test sha3` with a 120 s cap, by a script outside the repository. All 27 mutants were killed. (A first run filtered tests by the name `sha3` and so skipped the SHAKE tests; four mutants appeared to survive, and all were killed once the filter was removed. That run is not counted.)

| Rule | Mutant | Killed by (first three) |
|---|---|---|
| round constant | LFSR tap R[4] dropped | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |
| round constant | index 7*ir -> 6*ir | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |
| round constant | bit position 2^j-1 -> 2^j | `sha3::tests::round_constants_are_the_standards_generator` |
| rotation | (t+1)(t+2)/2 -> t(t+1)/2 | `sha3::tests::rho_offsets_are_table_2` |
| rotation | lane walk (2x+3y) -> (2x+2y) | `sha3::tests::rho_offsets_are_table_2` |
| theta | rotate 1 -> 2 | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |
| pi | (x+3y) -> (x+2y) | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |
| chi | and-not -> and | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |
| iota | not applied | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |
| pad byte | SHA-3 suffix 0x06 -> 0x07 | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `sha3_abc_and_empty_message`, `sweep_of_every_length_0_to_300_matches_the_oracle` |
| domain byte | SHAKE suffix 0x1F -> 0x0F | `shake_outputs_match_the_oracle_including_10000_octets`, `sweep_of_every_length_0_to_300_matches_the_oracle` |
| domain byte | SHAKE suffix 0x1F -> 0x06 (SHA-3 domain) | `the_two_domains_differ`, `shake_outputs_match_the_oracle_including_10000_octets`, `sweep_of_every_length_0_to_300_matches_the_oracle` |
| pad | final bit 0x80 -> 0x00 | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `the_two_domains_differ`, `shake_outputs_match_the_oracle_including_10000_octets` |
| pad | final bit at rate-2 | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |
| rate | SHA3-256 136 -> 128 | `rates_and_lengths_are_the_standards`, `sha3_abc_and_empty_message`, `sha3_digests_match_the_oracle_at_the_rate_boundaries` |
| rate | SHA3-224 144 -> 136 | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `rates_and_lengths_are_the_standards`, `sha3_abc_and_empty_message` |
| rate | SHA3-384 104 -> 136 | `rates_and_lengths_are_the_standards`, `sha3_abc_and_empty_message`, `sweep_of_every_length_0_to_300_matches_the_oracle` |
| rate | SHA3-512 72 -> 64 | `rates_and_lengths_are_the_standards`, `sha3_abc_and_empty_message`, `sha3_digests_match_the_oracle_at_the_rate_boundaries` |
| rate | SHAKE128 168 -> 136 | `rates_and_lengths_are_the_standards`, `the_two_domains_differ`, `shake_outputs_match_the_oracle_including_10000_octets` |
| rate | SHAKE256 136 -> 168 | `rates_and_lengths_are_the_standards`, `the_two_domains_differ`, `shake_outputs_match_the_oracle_including_10000_octets` |
| squeeze continuation | no permutation between blocks | `shake_outputs_match_the_oracle_including_10000_octets`, `sweep_of_every_length_0_to_300_matches_the_oracle` |
| squeeze continuation | position not advanced | `a_cloned_xof_continues_identically`, `shake_outputs_match_the_oracle_including_10000_octets`, `incremental_squeeze_in_uneven_chunks_equals_the_long_output` |
| absorb | block not permuted when full | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sweep_of_every_length_0_to_300_matches_the_oracle` |
| absorb | lane fast path lane index | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `absorbing_in_pieces_equals_absorbing_at_once`, `shake_outputs_match_the_oracle_including_10000_octets` |
| absorb | octet shift (little-endian order) | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `sha3_abc_and_empty_message`, `absorbing_in_pieces_equals_absorbing_at_once` |
| squeeze | octet order | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |
| rounds | 24 -> 23 | `sha3_digests_match_the_oracle_at_the_rate_boundaries`, `shake_outputs_match_the_oracle_including_10000_octets`, `sha3_abc_and_empty_message` |

Not mutation-checked: the wipe on drop. `Sponge::wipe` is pinned by the unit test `sha3::tests::wipe_clears_the_state`, but a `Drop` that does not call it cannot be seen from safe Rust (best effort, `docs/notes/secret-flow.md`).

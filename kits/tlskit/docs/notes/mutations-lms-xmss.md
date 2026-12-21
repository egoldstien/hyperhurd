# Mutation record: `lms` and `xmss` (2026-12-06)

One mutant at a time, applied to the source, `cargo test -p tlskit --test <file>` run with a 120 s cap, source restored. "Killed" names the tests that failed.
A test that cannot fail is not a test: every rule of the modules below has a mutant here, and a survivor is listed as one (and then fixed, or explained).

## `lms` verification (`src/lms.rs`, `tests/lms.rs`)

37 mutants. Three first survived and were fixed by sharper tests: `q > 2^h` instead of `>=` (every bad `q` is also rejected by the root mismatch, so only the
error text shows the check: the test asserts the error), the LMS/LM-OTS hash mismatch (the signature typecode check fired first: the test now mutates the key,
whose parse refuses it with that error), and the `absorb` of SHAKE truncating long inputs (no independent vector has a SHAKE message longer than 55 octets: the
test `every_lm_ots_parameter_set_verifies_what_an_independent_maker_signs_including_long_messages` signs 700-octet messages with a second implementation of
Algorithms 1 and 3 written in the test from `sha2` and `sha3`, for all 16 parameter sets). One mutant, `ls: 15 - v w`, did not compile (it overflows for `w = 8`
at compile time); `ls: 16 - v w + 1` stands in for it.

| Mutant | Result |
|---|---|
| D_PBLC 0x8080 -> 0x8081 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| D_MESG 0x8181 -> 0x8182 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| D_LEAF 0x8282 -> 0x8283 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| D_INTR 0x8383 -> 0x8384 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| typecode table: LMOTS_SHAKE_N32_W2 0x0A -> 0x0B | killed by parameter_tables_match_the_rfc_tables (18 s) |
| typecode table: LMS_SHAKE_M24_H10 0x15 -> 0x16 | killed by parameter_tables_match_the_rfc_tables (19 s) |
| typecode table: LMS_SHA256_M24_H5 hash SHA-256/192 -> SHA-256 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, parameter_tables_match_the_rfc_tables, parsed_public_keys_expose_their_parameter_sets_and_reencode, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (19 s) |
| p: u + v -> u + v - 1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, an_hss_chain_that_changes_the_hash_function_between_levels_is_refused, parameter_tables_match_the_rfc_tables, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (2 s) |
| checksum digit sum + 1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| checksum counts one digit fewer | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (18 s) |
| coef bit position (shift by w) | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (33 s) |
| coef byte index i*w/8 -> i/8 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (20 s) |
| chain runs to max-1 steps | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (21 s) |
| chain starts at a+1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (18 s) |
| chain index j encoded as u16 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (22 s) |
| node parity inverted | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| leaf node number without 2^h | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| ls shift: 16 - v w -> 16 - v w + 1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, parameter_tables_match_the_rfc_tables, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| interior hash uses node_num not parent | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (20 s) |
| path length h -> h-1 | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, an_hss_chain_that_changes_the_hash_function_between_levels_is_refused, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (3 s) |
| q bound > instead of >= | killed by structural_rules_refuse_what_the_standards_refuse (18 s) |
| LM-OTS typecode of signature not compared | killed by hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic, structural_rules_refuse_what_the_standards_refuse (12 s) |
| LMS typecode of signature not compared | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, structural_rules_refuse_what_the_standards_refuse (19 s) |
| level count not compared with Nspk + 1 | killed by structural_rules_refuse_what_the_standards_refuse (19 s) |
| L above 8 accepted | killed by structural_rules_refuse_what_the_standards_refuse (19 s) |
| HSS chaining: every level verified under the top key | killed by rfc8554_appendix_f_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (18 s) |
| HSS: signed message is the next key without its last octet | killed by rfc8554_appendix_f_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| mixed hash functions across levels allowed | killed by an_hss_chain_that_changes_the_hash_function_between_levels_is_refused (18 s) |
| LMS/LM-OTS hash mismatch allowed | killed by structural_rules_refuse_what_the_standards_refuse (18 s) |
| trailing octets after the signature allowed | killed by hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic, structural_rules_refuse_what_the_standards_refuse (9 s) |
| root compared on 1 octet only | killed by a_wrong_message_or_key_is_refused, hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic (5 s) |
| exact key length not required | killed by structural_rules_refuse_what_the_standards_refuse (18 s) |
| randomizer C taken from the wrong offset | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split (17 s) |
| message hash without q | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| OTS public key hash without q | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| chain hash i not hashed as u16 (u8) | killed by acvp_lms_sigver_1_0_verdicts, acvp_lms_sigver_sp800_208_verdicts, rfc8554_appendix_f_signatures_verify, rfc9858_appendix_a_signatures_verify, streaming_verifier_equals_the_one_shot_for_every_split, the_one_time_signature_candidate_is_the_leaf_the_tree_commits_to (17 s) |
| SHAKE output taken from SHAKE128-like rate (absorb nothing for SHAKE) | killed by every_lm_ots_parameter_set_verifies_what_an_independent_maker_signs_including_long_messages (19 s) |

## `xmss` verification (`src/xmss.rs`, `tests/xmss.rs`), state at the verification commit

44 mutants, run against `tests/xmss.rs` alone. The third-party vectors (RFC 9802 Appendix B and C) are at leaf index 0, so the mutants that touch only a leaf index
above 0 survive until the signer's round trips exist (below, "after the signer"). Three padding mutants and the SHAKE output length survived the first run (no outside
vector uses SHA2-512, a 192-bit family or SHAKE) and are killed by `the_keyed_functions_match_a_direct_computation_for_every_family`, which compares every keyed function of every
family with a direct computation from the standards' text. One mutant is equivalent: `SHA-256/192 not truncated` (the 32 octets are produced but only the first 24 are ever read).

| Mutant | Result |
|---|---|
| identifier table: XMSS-SHA2_10_192 0x0D -> 0x0E | killed by parameter_tables_match_the_standards (7 s) |
| identifier table: XMSS-SHAKE_16_256 family SHAKE128 -> SHAKE256 | killed by parameter_tables_match_the_standards (7 s) |
| identifier table: XMSSMT-SHA2_60/6_256 d 6 -> 3 | killed by parameter_tables_match_the_standards, signature_sizes_match_the_rfc_8391_tables (6 s) |
| padding of the 192-bit families 4 -> 32 | killed by the_keyed_functions_match_a_direct_computation_for_every_family (8 s) |
| padding of SHA2-512 64 -> 32 | killed by the_keyed_functions_match_a_direct_computation_for_every_family (7 s) |
| checksum term w - 1 - d -> w - d | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| checksum shifted by 3 instead of 4 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (8 s) |
| checksum digits in the wrong order | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| base_w nibbles swapped | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (8 s) |
| chain starts one step late | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| chain hash address is the chain address word | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| chain key and mask: key uses mask word 1 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| rand_hash: second mask word 2 -> 1 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| rand_hash: right mask not applied | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| tweak F 0 -> 1 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| tweak H 1 -> 0 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| tweak H_msg 2 -> 7 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (8 s) |
| tweak PRF 3 -> 8 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| address type OTS 0 -> 3 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| address type L-tree 1 -> 3 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (8 s) |
| address type hash tree 2 -> 3 | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (12 s) |
| ltree: the odd node is not carried up | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| ltree: height not incremented | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| ltree: tree index not set | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| rootFromSig: parity inverted | killed by a_wrong_message_or_key_is_refused, hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic, rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split, structural_rules_refuse_what_the_standard_refuses, the_scheme_is_part_of_the_verification (2 s) |
| rootFromSig: parity taken from the wrong bit | SURVIVED at the verification commit: no vector at leaf index above 0 (6 s) |
| rootFromSig: tree height field not set | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| rootFromSig: OTS address is not the leaf index | killed by hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic, structural_rules_refuse_what_the_standard_refuses (5 s) |
| H_msg key: index as 4 octets in a zero field | SURVIVED at the verification commit: no vector at leaf index above 0 (7 s) |
| H_msg key: root and r swapped | killed by rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| index beyond 2^h accepted | killed by structural_rules_refuse_what_the_standard_refuses (7 s) |
| signature length not exact | killed by structural_rules_refuse_what_the_standard_refuses (6 s) |
| public key length not exact | killed by structural_rules_refuse_what_the_standard_refuses (6 s) |
| XMSS^MT leaf index: layer 0 takes the tree bits | SURVIVED at the verification commit: no vector at leaf index above 0 (7 s) |
| XMSS^MT tree index: not shifted | SURVIVED at the verification commit: no vector at leaf index above 0 (8 s) |
| XMSS^MT layer address not set | killed by rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| XMSS^MT tree address not set | SURVIVED at the verification commit: no vector at leaf index above 0 (7 s) |
| XMSS^MT next layer keeps the message instead of the root | killed by rfc9802_appendix_c_xmssmt_certificate_signature_verifies, streaming_verifier_equals_the_one_shot_for_every_split (7 s) |
| XMSS^MT next leaf: tree bits not masked | SURVIVED at the verification commit: no vector at leaf index above 0 (6 s) |
| XMSS^MT tree index not shifted for the next layer | SURVIVED at the verification commit: no vector at leaf index above 0 (7 s) |
| final comparison on 1 octet | killed by hostile_sweep_truncations_bit_flips_and_garbage_never_verify_and_never_panic (5 s) |
| SHAKE finalisation with the wrong length (first run) | SURVIVED in the first run (no outside vector uses SHAKE); killed once the keyed-function test existed, see the two SHAKE rows below |
| identifier table: XMSSMT-SHAKE256_60/12_192 0x38 -> 0x39 | killed by parameter_tables_match_the_standards (7 s) |
| padding of SHAKE256/256 32 -> 4 | killed by the_keyed_functions_match_a_direct_computation_for_every_family (8 s) |
| len2: floor(lg(len1 (w-1)) / 4) + 1 -> without + 1 | killed by parameter_tables_match_the_standards, rfc9802_appendix_b_xmss_certificate_signature_verifies, rfc9802_appendix_c_xmssmt_certificate_signature_verifies, signature_sizes_match_the_rfc_8391_tables, streaming_verifier_equals_the_one_shot_for_every_split, structural_rules_refuse_what_the_standard_refuses (2 s) |
| SHAKE256 finalisation one octet short | killed by the_keyed_functions_match_a_direct_computation_for_every_family (7 s) |
| SHAKE128 finalisation one octet short | killed by the_keyed_functions_match_a_direct_computation_for_every_family (7 s) |
| SHA-256/192 not truncated | equivalent mutant: the engine then produces 32 octets and only the first 24 are ever read (6 s) |

## `lms` signing (`src/lms.rs`, `tests/lms_sign.rs`)

34 mutants (keys, the state discipline, the trees of a hypertree). First-run survivors, each fixed by a sharper test: the HSS trees were signed by the wrong parent leaf or never rebuilt across a tree boundary (the round trips verified anyway: `every_tree_of_a_two_level_key_has_its_own_identifier_and_is_signed_by_the_leaf_its_number_selects` now checks `(I, q)` and the top leaf per signature), the derivation of the level and child seeds (pinned by `the_second_level_tree_of_generate_is_pinned` and `a_derived_tree_of_generate_is_pinned`: this crate's own construction, a change detector and not an outside vector), and two unchecked arguments (`level_seeds_are_checked`). `from_level_seeds: tall tree accepted check removed` is killed by a hang: the unmutated code answers `Unsupported` at once, the mutant starts building 2^25 leaves and hits the 120 s cap.

| Mutant | Result |
|---|---|
| sign: the randomizer is drawn before the index is reserved | killed by a_failing_random_source_yields_no_signature_and_burns_the_index, a_store_that_fails_yields_no_signature_and_no_signing_work, the_index_is_durable_before_any_signing_work_starts (15 s) |
| take_index: a failing store is ignored (index 0 used) | killed by a_store_that_fails_yields_no_signature_and_no_signing_work (16 s) |
| take_index: the store is asked only once (window never refilled) | killed by a_crash_after_the_reservation_loses_the_index_and_never_repeats_it, a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, a_store_that_goes_backwards_within_a_run_is_refused, a_store_that_is_exhausted_or_beyond_the_capacity_ends_the_key, the_index_is_durable_before_any_signing_work_starts (13 s) |
| take_index: rollback not detected | killed by a_store_that_goes_backwards_within_a_run_is_refused (12 s) |
| take_index: a repeated first index not a rollback (<= vs <) | killed by a_store_that_goes_backwards_within_a_run_is_refused (11 s) |
| take_index: the high-water mark is not updated | killed by a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, a_store_that_goes_backwards_within_a_run_is_refused (12 s) |
| take_index: window not clipped to the capacity | killed by a_store_that_is_exhausted_or_beyond_the_capacity_ends_the_key (13 s) |
| take_index: first >= capacity not exhausted | killed by a_store_that_is_exhausted_or_beyond_the_capacity_ends_the_key (11 s) |
| take_index: the window starts at 0 | killed by a_crash_after_the_reservation_loses_the_index_and_never_repeats_it, a_failing_random_source_yields_no_signature_and_burns_the_index, a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, a_store_that_goes_backwards_within_a_run_is_refused, a_store_that_is_exhausted_or_beyond_the_capacity_ends_the_key, an_unused_part_of_a_window_is_lost_on_a_restart_not_reused, rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte, the_index_is_durable_before_any_signing_work_starts (12 s) |
| take_index: store exhausted mapped to a store error | killed by a_store_that_is_exhausted_or_beyond_the_capacity_ends_the_key (12 s) |
| take_index: index not advanced | killed by a_crash_after_the_reservation_loses_the_index_and_never_repeats_it, a_failing_random_source_yields_no_signature_and_burns_the_index, a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, a_store_that_goes_backwards_within_a_run_is_refused, a_store_that_is_exhausted_or_beyond_the_capacity_ends_the_key, the_index_is_durable_before_any_signing_work_starts (13 s) |
| capacity: 2^bits - 1 | killed by a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, a_store_that_is_exhausted_or_beyond_the_capacity_ends_the_key (14 s) |
| tree: path takes the node itself, not its sibling | killed by a_crash_after_the_reservation_loses_the_index_and_never_repeats_it, a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, an_unused_part_of_a_window_is_lost_on_a_restart_not_reused, every_parameter_family_signs_and_verifies, rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte, signatures_verify_for_one_two_and_three_levels_across_tree_boundaries, the_public_key_is_the_hss_key_of_rfc_9802_and_verifies_through_every_entry_point (11 s) |
| tree: leaf number not offset by 2^h in the signature path | killed by a_crash_after_the_reservation_loses_the_index_and_never_repeats_it, a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, an_unused_part_of_a_window_is_lost_on_a_restart_not_reused, every_parameter_family_signs_and_verifies, rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte, signatures_verify_for_one_two_and_three_levels_across_tree_boundaries, the_public_key_is_the_hss_key_of_rfc_9802_and_verifies_through_every_entry_point (10 s) |
| tree: interior node hashes (2r, 2r+1) swapped | killed by a_crash_after_the_reservation_loses_the_index_and_never_repeats_it, a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, acvp_lms_keygen_public_keys_match, an_unused_part_of_a_window_is_lost_on_a_restart_not_reused, every_parameter_family_signs_and_verifies, generate_derives_its_seeds_in_a_pinned_way, rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte, signatures_verify_for_one_two_and_three_levels_across_tree_boundaries, the_public_key_is_the_hss_key_of_rfc_9802_and_verifies_through_every_entry_point (8 s) |
| sign: chain runs one step too many | killed by a_crash_after_the_reservation_loses_the_index_and_never_repeats_it, a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, an_unused_part_of_a_window_is_lost_on_a_restart_not_reused, every_parameter_family_signs_and_verifies, rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte, signatures_verify_for_one_two_and_three_levels_across_tree_boundaries, the_public_key_is_the_hss_key_of_rfc_9802_and_verifies_through_every_entry_point (10 s) |
| x_q[i]: marker octet 0xFF -> 0xFE | killed by acvp_lms_keygen_public_keys_match, generate_derives_its_seeds_in_a_pinned_way, rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte (8 s) |
| ots public hash: chain one step short | killed by a_crash_after_the_reservation_loses_the_index_and_never_repeats_it, a_key_signs_exactly_its_capacity_and_then_refuses_for_ever, acvp_lms_keygen_public_keys_match, an_unused_part_of_a_window_is_lost_on_a_restart_not_reused, every_parameter_family_signs_and_verifies, generate_derives_its_seeds_in_a_pinned_way, rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, rfc9858_appendix_a_signatures_are_reproduced_byte_for_byte, signatures_verify_for_one_two_and_three_levels_across_tree_boundaries, the_public_key_is_the_hss_key_of_rfc_9802_and_verifies_through_every_entry_point (6 s) |
| sign: the tree's own randomizer index 0xFFFF -> 0 (collides with x_q[0]) | killed by the_randomizer_of_a_tree_root_signature_is_outside_the_inputs_of_the_key_derivation (11 s) |
| enter: tree number shifted by the next level's bits | killed by rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte (13 s) |
| enter: tree rebuilt only when the level is empty | killed by every_tree_of_a_two_level_key_has_its_own_identifier_and_is_signed_by_the_leaf_its_number_selects (11 s) |
| enter: parent leaf is the whole tree number | killed by signatures_verify_for_one_two_and_three_levels_across_tree_boundaries (11 s) |
| enter: the child is signed with leaf 0 | killed by every_tree_of_a_two_level_key_has_its_own_identifier_and_is_signed_by_the_leaf_its_number_selects (12 s) |
| enter: derived child seed equals the level seed | killed by a_derived_tree_of_generate_is_pinned (11 s) |
| enter: derived child identifier equals the level's | killed by every_tree_of_a_two_level_key_has_its_own_identifier_and_is_signed_by_the_leaf_its_number_selects (12 s) |
| sign_with: the bottom leaf is the whole index | killed by rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, signatures_verify_for_one_two_and_three_levels_across_tree_boundaries (15 s) |
| sign_with: signed public keys omitted from the HSS signature | killed by rfc8554_test_case_2_second_level_signature_is_reproduced_byte_for_byte, signatures_verify_for_one_two_and_three_levels_across_tree_boundaries, the_public_key_is_the_hss_key_of_rfc_9802_and_verifies_through_every_entry_point (15 s) |
| generate: level seeds not distinct per level | killed by the_second_level_tree_of_generate_is_pinned (10 s) |
| generate: tag of identifier equals tag of seed | killed by generate_derives_its_seeds_in_a_pinned_way (11 s) |
| from_level_seeds: batch 0 accepted | killed by keys_and_seeds_are_redacted_in_debug_and_refuse_bad_parameters (12 s) |
| from_level_seeds: mixed hash functions accepted | killed by keys_and_seeds_are_redacted_in_debug_and_refuse_bad_parameters (10 s) |
| from_level_seeds: seed length unchecked | killed by level_seeds_are_checked (11 s) |
| from_level_seeds: top level tree number unchecked | killed by level_seeds_are_checked (13 s) |
| from_level_seeds: tall tree accepted check removed | killed by timeout: the mutant builds a 2^25-leaf tree (121 s cap) |

## `xmss` signing and the second half of verification (`src/xmss.rs` unit tests, `tests/xmss.rs`)

30 mutants, run against the unit tests inside `src/xmss.rs` and `tests/xmss.rs` (the integration signer tests of `tests/xmss_sign.rs` take over a minute per run and were not used as the killer). The seven `verify:` mutants that survived the verification commit (they need a leaf index above 0) are killed by the signer round trips. Five more survived the first signing run and were fixed by sharper tests: the H_msg index field (`idx` as 4 octets is identical below 2^32, so `signatures_cross_tree_boundaries_and_indices_beyond_32_bits` signs at `2^34 + 5` with `h = 36`), the rollback boundary (`a_store_that_repeats_an_index_is_refused`), `r` (the verifier never recomputes it, so `r_is_the_prf_of_the_index_under_sk_prf` pins it), and the trees of a layer not rebuilt at a tree boundary.

| Mutant | Result |
|---|---|
| verify: rootFromSig parity taken from the wrong bit | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| verify: H_msg key index as 4 octets in a zero field | killed by xmss::tests::signatures_cross_tree_boundaries_and_indices_beyond_32_bits (28 s) |
| verify: XMSS^MT layer 0 leaf takes the tree bits | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (2 s) |
| verify: XMSS^MT tree index not shifted | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (2 s) |
| verify: XMSS^MT tree address not set | killed by xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| verify: XMSS^MT next leaf not masked to a bit | killed by xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| verify: XMSS^MT tree index not shifted for the next layer | killed by xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (2 s) |
| sign: a failing store is ignored | killed by xmss::tests::a_failing_or_backwards_store_yields_no_signature (27 s) |
| sign: rollback not detected | killed by xmss::tests::a_store_that_repeats_an_index_is_refused (28 s) |
| sign: window not clipped to the capacity | killed by xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights (3 s) |
| sign: the high-water mark is not updated | killed by xmss::tests::a_failing_or_backwards_store_yields_no_signature (30 s) |
| sign: the window starts at 0 | killed by xmss::tests::a_crash_loses_the_unused_window_and_never_repeats_an_index, xmss::tests::a_failing_or_backwards_store_yields_no_signature, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::signing_is_deterministic_for_an_index_and_needs_no_randomness, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| sign: index not advanced | killed by xmss::tests::a_failing_or_backwards_store_yields_no_signature, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_store_is_asked_before_signing_and_in_batches (3 s) |
| sign: r hashes the index in the wrong place | killed by xmss::tests::r_is_the_prf_of_the_index_under_sk_prf (29 s) |
| sign: H_msg key index field | killed by xmss::tests::signatures_cross_tree_boundaries_and_indices_beyond_32_bits (27 s) |
| sign: authentication path takes the node itself | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| sign: layer tree index not shifted by the layer | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| sign: layer leaf not shifted by the layer | killed by xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| sign: the next layer signs the message again, not the root | killed by xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| sign: trees rebuilt only when a layer is empty | killed by xmss::tests::signatures_cross_tree_boundaries_and_indices_beyond_32_bits (27 s) |
| tree: node child height off by one | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| tree: parent index offset | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (3 s) |
| leaf: one chain step short | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (5 s) |
| prf_keygen: tweak 4 -> 3 | killed by the_keyed_functions_match_a_direct_computation_for_every_family (36 s) |
| prf_keygen: chain address in the hash address word | killed by xmss::tests::prf_keygen_is_the_standards_formula (29 s) |
| prf_keygen: layer address not set | killed by xmss::tests::prf_keygen_is_the_standards_formula (28 s) |
| generate: zero batch accepted | killed by xmss::tests::refusals_and_redaction (29 s) |
| generate: seed lengths unchecked | killed by xmss::tests::refusals_and_redaction (27 s) |
| public key: SEED and root swapped | killed by xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights, xmss::tests::the_index_split_of_xmss_mt_is_exercised_at_every_layer (2 s) |
| capacity 2^h - 1 | killed by xmss::tests::a_failing_or_backwards_store_yields_no_signature, xmss::tests::a_leaf_matches_the_tree_a_signature_commits_to, xmss::tests::every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights (2 s) |

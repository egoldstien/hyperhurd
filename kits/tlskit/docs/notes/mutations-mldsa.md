# Mutation record: `mldsa` (2026-12-06)

One mutant at a time on `src/mldsa.rs` (and, for the last block, `src/sigverify.rs` and `src/auth.rs`), applied to a separate worktree at commit `43af93c`, the tests run with a 120 s cap, the file restored from git after each (`git diff` clean afterwards), by a script outside the repository (`D:/temp/claude/wt13/mldsa-tools/run_mutants.py`, mutants in `mutants.py`). The suite is `cargo test --lib mldsa::` (the unit tests of the module: arithmetic, the operation trace, the hint decoder, the bounds of an attempt) and `cargo test --test mldsa` (ACVP, Wycheproof, the API rules, `sigverify`), debug build (overflow checks on); the two mutants of the `wipe` and `Debug` rules also run `cargo test --test noleak`. A mutant that does not compile (a compile-time assertion of the constants) counts as killed by the build.

**122 mutants: 120 killed, 2 killed (does not compile).**

| # | Rule | Mutant | Result | Killed by (first three) | s |
|---|---|---|---|---|---|
| 1 | q | modulus q 8380417 -> 8380419 | killed (does not compile) | build | 1 |
| 2 | zeta | root 1753 -> 1757 | killed | mldsa::tests::zetas_follow_the_definition_and_appendix_b, mldsa::tests::ntt_multiplication_is_the_ring_product, mldsa::tests::verify_core_checks_both_lengths_itself | 7 |
| 3 | QINV | QINV -> QINV+2 | killed (does not compile) | build | 1 |
| 4 | d | dropped bits d 13 -> 12 | killed | mldsa::tests::parameter_sizes_are_table_2, mldsa::tests::power2round_matches_the_definition_for_every_input, mldsa::tests::verify_core_checks_both_lengths_itself | 6 |
| 5 | gamma2 | ML-DSA-65 gamma2 (q-1)/32 -> (q-1)/88 | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, acvp_sigver_accepts_and_refuses_as_expected, wycheproof_verify | 11 |
| 6 | gamma2 | ML-DSA-44 gamma2 (q-1)/88 -> (q-1)/32 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 7 |
| 7 | gamma2 | ML-DSA-87 gamma2 (q-1)/32 -> (q-1)/88 | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, acvp_sigver_accepts_and_refuses_as_expected, wycheproof_verify | 13 |
| 8 | beta | ML-DSA-44 beta 78 -> 77 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed | 9 |
| 9 | beta | ML-DSA-65 beta 196 -> 195 | killed | wycheproof_verify, acvp_siggen_fips204_expanded_keys, wycheproof_sign_seed_and_noseed | 11 |
| 10 | beta | ML-DSA-87 beta 120 -> 119 | killed | wycheproof_verify, acvp_siggen_fips204_tr1_seed_and_expanded_keys, wycheproof_sign_seed_and_noseed | 14 |
| 11 | omega | ML-DSA-44 omega 80 -> 79 | killed | mldsa::tests::parameter_sizes_are_table_2, wycheproof_verify, wycheproof_sign_seed_and_noseed | 7 |
| 12 | omega | ML-DSA-65 omega 55 -> 54 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 9 |
| 13 | omega | ML-DSA-87 omega 75 -> 74 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 8 |
| 14 | tau | ML-DSA-44 tau 39 -> 38 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 5 |
| 15 | tau | ML-DSA-65 tau 49 -> 48 | killed | wycheproof_verify, acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys | 5 |
| 16 | tau | ML-DSA-87 tau 60 -> 59 | killed | acvp_sigver_accepts_and_refuses_as_expected, wycheproof_verify, acvp_siggen_fips204_expanded_keys | 7 |
| 17 | eta | ML-DSA-44 eta 2 -> 4 | killed | mldsa::tests::parameter_sizes_are_table_2, acvp_keygen_matches_for_every_parameter_set, wycheproof_sign_seed_and_noseed | 8 |
| 18 | eta | ML-DSA-65 eta 4 -> 2 | killed | mldsa::tests::parameter_sizes_are_table_2, acvp_keygen_matches_for_every_parameter_set, sizes_are_table_2_and_keys_and_signatures_have_them | 12 |
| 19 | gamma1 | ML-DSA-44 gamma1 2^17 -> 2^19 | killed | mldsa::tests::parameter_sizes_are_table_2, wycheproof_verify, wycheproof_sign_seed_and_noseed | 11 |
| 20 | gamma1 | ML-DSA-65 gamma1 2^19 -> 2^17 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 6 |
| 21 | lambda | ML-DSA-65 c~ length 48 -> 32 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 5 |
| 22 | lambda | ML-DSA-87 c~ length 64 -> 48 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 8 |
| 23 | (k,l) | ML-DSA-65 l 5 -> 4 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 5 |
| 24 | (k,l) | ML-DSA-87 k 8 -> 7 | killed | mldsa::tests::parameter_sizes_are_table_2, sizes_are_table_2_and_keys_and_signatures_have_them, acvp_sigver_accepts_and_refuses_as_expected | 8 |
| 25 | OID | id-ml-dsa arc 19 -> 20 | killed | sizes_are_table_2_and_keys_and_signatures_have_them | 12 |
| 26 | Power2Round | rounding of the tie up instead of down | killed | mldsa::tests::power2round_matches_the_definition_for_every_input, acvp_keygen_matches_for_every_parameter_set, the_context_is_at_most_255_octets_and_is_part_of_the_signature | 7 |
| 27 | Decompose | gamma2=(q-1)/32 multiplier 1025 -> 1024 | killed | mldsa::tests::make_hint_and_use_hint_agree, mldsa::tests::decompose_matches_the_definition_for_every_input, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret | 9 |
| 28 | Decompose | gamma2=(q-1)/88 multiplier 11275 -> 11274 | killed | mldsa::tests::decompose_matches_the_definition_for_every_input, wycheproof_verify, acvp_sigver_accepts_and_refuses_as_expected | 6 |
| 29 | Decompose | the fold of 44 to 0 removed | killed | mldsa::tests::make_hint_and_use_hint_agree, mldsa::tests::decompose_matches_the_definition_for_every_input, wycheproof_verify | 6 |
| 30 | Decompose | a0 not centred | killed | mldsa::tests::make_hint_and_use_hint_agree, mldsa::tests::decompose_matches_the_definition_for_every_input, mldsa::tests::verify_core_checks_both_lengths_itself | 7 |
| 31 | UseHint | r0 > 0 -> r0 >= 0 | killed | wycheproof_verify | 11 |
| 32 | UseHint | decrement without wrap | killed | mldsa::tests::make_hint_and_use_hint_agree, mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some | 5 |
| 33 | MakeHint | sign of z flipped in the signer | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, every_modified_signature_octet_group_is_refused | 5 |
| 34 | norm check z (verify) | verify z bound + 1 | killed | wycheproof_verify | 10 |
| 35 | norm check z (verify) | verify z check removed | killed | mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_verify | 15 |
| 36 | norm helper | norm_violation: >= to > | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, wycheproof_verify, wycheproof_sign_seed_and_noseed | 6 |
| 37 | SampleInBall | sign of the coefficient flipped | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 7 |
| 38 | SampleInBall | start of the loop N - tau -> N - tau + 1 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 6 |
| 39 | SampleInBall | rejection byte <= i -> < i | killed | wycheproof_verify, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 7 |
| 40 | SampleInBall | the swap c[i] = c[j] removed | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 6 |
| 41 | RejNTTPoly | top bit of the third octet kept | killed | acvp_keygen_matches_for_every_parameter_set, wycheproof_verify, wycheproof_sign_seed_and_noseed | 8 |
| 42 | RejNTTPoly | accept z <= q | killed | wycheproof_verify, acvp_siggen_fips204_tr1_seed_and_expanded_keys, wycheproof_sign_seed_and_noseed | 7 |
| 43 | CoeffFromHalfByte | eta=2 accept z < 16 | killed | mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, acvp_keygen_matches_for_every_parameter_set, wycheproof_sign_seed_and_noseed | 7 |
| 44 | CoeffFromHalfByte | eta=4 accept z < 10 | killed | acvp_keygen_matches_for_every_parameter_set, private_key_import_checks_everything_it_can, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 8 |
| 45 | CoeffFromHalfByte | eta=2 value 2 - (z mod 5) -> (z mod 5) - 2 | killed | wycheproof_sign_seed_and_noseed, acvp_keygen_matches_for_every_parameter_set, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 7 |
| 46 | ExpandA | column and row octets swapped | killed | acvp_keygen_matches_for_every_parameter_set, wycheproof_sign_seed_and_noseed, wycheproof_verify | 6 |
| 47 | ExpandS | index of s2 r + l -> r | killed | acvp_keygen_matches_for_every_parameter_set, acvp_siggen_fips204_tr1_seed_and_expanded_keys, wycheproof_sign_seed_and_noseed | 6 |
| 48 | ExpandMask | counter kappa + r -> r | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some | 7 |
| 49 | ExpandMask | kappa += l -> += 1 | killed | wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 8 |
| 50 | ExpandMask | mask value gamma1 - bits -> bits | killed | acvp_siggen_fips204_expanded_keys, wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 6 |
| 51 | KeyGen | domain separation: l octet dropped | killed | acvp_keygen_matches_for_every_parameter_set, wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 7 |
| 52 | KeyGen | k and l swapped | killed | acvp_keygen_matches_for_every_parameter_set, acvp_siggen_fips204_tr1_seed_and_expanded_keys, wycheproof_sign_seed_and_noseed | 7 |
| 53 | tr | tr = H(pk, 64) -> 32 octets absorbed | killed | acvp_keygen_matches_for_every_parameter_set, sign_and_verify_round_trip_deterministic_and_hedged, private_key_import_checks_everything_it_can | 7 |
| 54 | mu | sign: tr not absorbed | killed | sign_and_verify_round_trip_deterministic_and_hedged, the_context_is_at_most_255_octets_and_is_part_of_the_signature, a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 7 |
| 55 | mu | verify: tr not absorbed | killed | wycheproof_verify, every_modified_signature_octet_group_is_refused, the_context_is_at_most_255_octets_and_is_part_of_the_signature | 11 |
| 56 | rho2 | rnd not absorbed in rho'' | killed | wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_expanded_keys, sign_and_verify_round_trip_deterministic_and_hedged | 6 |
| 57 | rho2 | K not absorbed in rho'' | killed | wycheproof_sign_seed_and_noseed, private_key_import_checks_everything_it_can, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 7 |
| 58 | c~ | commitment hash without mu | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, every_modified_signature_octet_group_is_refused | 5 |
| 59 | c~ | verify: commitment hash without mu | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_verify | 7 |
| 60 | context | pure domain octet 0 -> 1 | killed | external_mu_is_the_hash_of_tr_and_the_formatted_message, wycheproof_sign_seed_and_noseed, wycheproof_verify | 7 |
| 61 | context | pure: context length octet omitted | killed | external_mu_is_the_hash_of_tr_and_the_formatted_message, wycheproof_verify, wycheproof_sign_seed_and_noseed | 7 |
| 62 | context | context limit 255 -> 256 (pure) | killed | the_context_is_at_most_255_octets_and_is_part_of_the_signature, wycheproof_verify, wycheproof_sign_seed_and_noseed | 8 |
| 63 | context | context limit 255 -> 254 (pure) | killed | the_context_is_at_most_255_octets_and_is_part_of_the_signature, acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 10 |
| 64 | context | context limit 255 -> 256 (prehash) | killed | the_context_is_at_most_255_octets_and_is_part_of_the_signature | 12 |
| 65 | HashML-DSA | domain octet 1 -> 0 | killed | acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 9 |
| 66 | HashML-DSA | OID not included | killed | acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 10 |
| 67 | HashML-DSA | SHA-512 OID last arc 3 -> 4 | killed | acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys, hash_ml_dsa_is_separate_from_pure_and_has_the_oids_of_the_registry | 11 |
| 68 | HashML-DSA | SHAKE128 output 32 -> 16 octets | killed | acvp_siggen_fips204_tr1_seed_and_expanded_keys, acvp_siggen_fips204_expanded_keys | 11 |
| 69 | HashML-DSA | SHAKE256 output 64 -> 32 octets | killed | acvp_sigver_accepts_and_refuses_as_expected, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 11 |
| 70 | deterministic | sign_deterministic rnd zero -> one | killed | sign_and_verify_round_trip_deterministic_and_hedged, external_mu_is_the_hash_of_tr_and_the_formatted_message, acvp_siggen_fips204_expanded_keys | 12 |
| 71 | length check | verify_core: signature length check removed | killed | mldsa::tests::verify_core_checks_both_lengths_itself, wycheproof_verify, public_keys_of_the_wrong_length_are_refused | 12 |
| 72 | length check | verify_core: public key length check removed | killed | mldsa::tests::verify_core_checks_both_lengths_itself | 11 |
| 73 | length check | PublicKey::from_bytes accepts any set length for _for | killed | public_keys_of_the_wrong_length_are_refused | 11 |
| 74 | length check | private key length check removed | killed | private_key_import_checks_everything_it_can, wycheproof_sign_seed_and_noseed | 7 |
| 75 | sizes | pk length 32 + 320k -> 32 + 320k + 1 | killed | mldsa::tests::parameter_sizes_are_table_2, wycheproof_verify, wycheproof_sign_seed_and_noseed | 5 |
| 76 | HintBitUnpack | count above omega allowed | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21 | 10 |
| 77 | HintBitUnpack | decreasing check >= -> > | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21 | 10 |
| 78 | HintBitUnpack | leftover octets not checked | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21, wycheproof_verify | 12 |
| 79 | HintBitUnpack | count below index allowed | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21 | 11 |
| 80 | HintBitPack | count octet not stored | killed | mldsa::tests::the_hint_decoder_refuses_every_malformation_of_algorithm_21, mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some | 5 |
| 81 | SigEncode | z packed with b = gamma1 - 1 | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, every_modified_signature_octet_group_is_refused | 5 |
| 82 | w1Encode | w1 width 6 -> 5 | killed | wycheproof_verify, wycheproof_sign_seed_and_noseed, acvp_sigver_accepts_and_refuses_as_expected | 7 |
| 83 | skEncode | t0 packed with b = 2^12 - 1 | killed | acvp_keygen_matches_for_every_parameter_set, private_key_import_checks_everything_it_can, the_rejection_loop_has_a_bound_that_returns_an_error | 8 |
| 84 | pkEncode | t1 width 10 -> 9 bits | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 4 |
| 85 | Verify | t1 * 2^d: shift d -> d - 1 | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_verify | 6 |
| 86 | Verify | hint ignored (UseHint(0, .)) | killed | mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, wycheproof_verify | 5 |
| 87 | Verify | comparison of c~ ignored | killed | random_inputs_of_the_right_length_are_refused_without_a_panic, every_modified_signature_octet_group_is_refused, the_context_is_at_most_255_octets_and_is_part_of_the_signature | 11 |
| 88 | Verify | only the first octet of c~ compared | killed | wycheproof_verify, random_inputs_of_the_right_length_are_refused_without_a_panic, hash_ml_dsa_is_separate_from_pure_and_has_the_oids_of_the_registry | 13 |
| 89 | loop bound | bound ignored (max_attempts + 1000) | killed | the_rejection_loop_has_a_bound_that_returns_an_error | 11 |
| 90 | loop bound | MAX_SIGN_ATTEMPTS 1000 -> 500 | killed | the_rejection_loop_has_a_bound_that_returns_an_error | 11 |
| 91 | loop bound | rejection loop gives up with a signature-less Ok? (None never retried) | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, mldsa::tests::verify_core_checks_both_lengths_itself, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some | 5 |
| 92 | import | range check of s1/s2 removed | killed | wycheproof_sign_seed_and_noseed | 10 |
| 93 | import | range bound eta + 1 -> eta + 2 | killed | wycheproof_sign_seed_and_noseed | 11 |
| 94 | import | t0 consistency not checked | killed | private_key_import_checks_everything_it_can | 10 |
| 95 | import | tr consistency not checked | killed | private_key_import_checks_everything_it_can | 13 |
| 96 | wipe | Vector drop does not wipe | killed | mldsa::tests::wipe_zeroes_a_vector_and_a_vector_is_wiped_by_drop | 16 |
| 97 | Debug | MlDsaKey Debug prints the seed | killed | debug_prints_no_key_octet, no_secret_in_debug_or_error | 16 |
| 98 | Debug | MlDsaKey Debug prints K | killed | debug_prints_no_key_octet, no_secret_in_debug_or_error | 13 |
| 99 | sigverify | empty context -> one octet | killed | a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 10 |
| 100 | sigverify | mldsa65 code point 0x0905 -> 0x0906 (collides with 87) | killed | a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 9 |
| 101 | sigverify | mldsa44 maps to the 65 set | killed | a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 9 |
| 102 | sigverify | allowed under TLS 1.2 | killed | the_scheme_must_fit_the_version_and_the_key | 9 |
| 103 | sigverify | parameter set of the key not compared with the scheme | killed | the_scheme_must_fit_the_version_and_the_key | 9 |
| 104 | sigverify | unknown key length not refused | killed | the_scheme_must_fit_the_version_and_the_key | 10 |
| 105 | sigverify | code point constant mldsa87 0x0906 -> 0x0907 | killed | the_scheme_code_points_are_the_iana_values, a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context | 10 |
| 106 | hint count | omega check > -> >= | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7 | 10 |
| 107 | hint count | omega check removed | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, wycheproof_sign_seed_and_noseed | 8 |
| 108 | norm check z | z bound gamma1 - beta -> + 1 | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, wycheproof_sign_seed_and_noseed, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 7 |
| 109 | norm check z | z bound gamma1 - beta -> - 1 | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, wycheproof_sign_seed_and_noseed | 7 |
| 110 | norm check z | z check removed | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret | 4 |
| 111 | norm check r0 | r0 bound gamma2 - beta -> + 1 | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, acvp_siggen_fips204_expanded_keys, acvp_siggen_fips204_tr1_seed_and_expanded_keys | 10 |
| 112 | norm check r0 | r0 check removed | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, acvp_siggen_fips204_expanded_keys | 6 |
| 113 | norm check ct0 | ct0 bound gamma2 -> gamma2 + 1 | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7 | 11 |
| 114 | norm check ct0 | ct0 check removed | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, wycheproof_sign_seed_and_noseed | 8 |
| 115 | norm check | checks combined with & instead of | | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, the_context_is_at_most_255_octets_and_is_part_of_the_signature, wycheproof_sign_seed_and_noseed | 5 |
| 116 | norm check | running norm is a minimum | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, the_context_is_at_most_255_octets_and_is_part_of_the_signature, wycheproof_sign_seed_and_noseed | 4 |
| 117 | norm check | running norm takes the signed value | killed | mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7, sign_and_verify_round_trip_deterministic_and_hedged, wycheproof_sign_seed_and_noseed | 4 |
| 118 | norm check | r0 norm not accumulated | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, the_constant_time_evidence_and_its_review_rows_exist, acvp_siggen_fips204_expanded_keys | 5 |
| 119 | norm check | ct0 norm not accumulated | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, the_constant_time_evidence_and_its_review_rows_exist, wycheproof_sign_seed_and_noseed | 7 |
| 120 | norm check | z norm not accumulated | killed | mldsa::tests::the_recorder_sees_data_dependent_work_when_there_is_some, mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, the_constant_time_evidence_and_its_review_rows_exist | 5 |
| 121 | constant time | the ct0 and hint work skipped when z failed (the early exit of the standard's pseudocode) | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, the_constant_time_evidence_and_its_review_rows_exist | 14 |
| 122 | constant time | return on the first z norm violation inside the loop | killed | mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret, the_constant_time_evidence_and_its_review_rows_exist | 19 |

## What the first run found, and what changed

The first run (115 mutants, commit `46a2183`) had three survivors:

* `hint count: omega check > -> >=` (a signature with exactly `omega` hints would be rejected) and `norm check ct0: bound gamma2 -> gamma2 + 1`: both change the outcome only for a value exactly at the bound, which a vector reaches by luck (the `z` and `r0` bound mutants of that run were killed by the vectors, but the same luck). The decision of an attempt was moved out of the loop body into `attempt_rejected(p, z_norm, r0_norm, ct0_norm, hints)` over three running maxima (`norm_max`), and `mldsa::tests::an_attempt_is_rejected_exactly_at_the_bounds_of_algorithm_7` tests every bound of every parameter set at the largest accepted and the smallest rejected value.
* `HintBitUnpack: count above omega allowed` (the check `y[omega + i] > omega` removed): the unit test used a count above `omega` whose positions then failed the strictly-increasing rule anyway; the new case has positions `0 .. omega - 1` and counts of `omega + 1`, so only the count check refuses it.

Second run (this table, 122 mutants: the survivors' mutants re-expressed for the new structure, and new ones for `norm_max`, the combination of the four checks with `|`, and two early-exit mutants): all killed. The two early-exit mutants (the `ct0` and hint work skipped after a failed `z` check, which is what the pseudocode of FIPS 204 does, and a `return` inside the `z` loop) are killed by the operation trace test, which sees a different sequence of operations in a rejected attempt; no timing run was made for them.

The tested commit is `43af93c`; the later commit of this branch changes comments only (a rustdoc link and the documentation of `sign_internal`, `git diff 43af93c HEAD -- src`). The mutants of `src/sigverify.rs` and `src/auth.rs` (the last seven) are in the same table. The mutants of the certpath adapter are in `docs/notes/mutations-adapter.md` of the `certpath` repository.

Equivalent or untestable by construction: none was left. Not mutated: the wipe of the stack temporaries (not observable from safe Rust), the compiled code, and the XOF (`sha3` has its own record, `docs/notes/mutations-sha3.md`).

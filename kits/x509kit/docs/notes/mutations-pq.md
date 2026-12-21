# Mutants of the post-quantum rules (2026-12-06)

One mutant at a time, `cargo test --test pq --test cnsa2 --test profile` after each, 120 s cap, the file restored from a copy. All 23 were killed.

| Mutant | Killed by |
|---|---|
| ML-KEM-768 public key 1184 to 1185 | `pq::parameter_set_sizes_are_the_ones_of_the_rfc_tables`, `pq::every_parameter_set_has_one_exact_key_length_and_nothing_else_reads`, the OpenSSL certificate test and four more |
| SLH-DSA 192f signature length 35664 to 35665 | `pq::parameter_set_sizes_are_the_ones_of_the_rfc_tables`, `pq::the_lint_reports_a_signature_of_the_wrong_length` |
| HSS level bound 8 to 9 | `pq::hss_public_keys_follow_rfc_8554_and_rfc_9858` |
| LMS hash lengths 24 and 32 swapped | `pq::hss_public_keys_follow_rfc_8554_and_rfc_9858`, `pq::rfc_9802_appendix_a_certificate_is_an_hss_certificate` |
| XMSS 512-bit sets `n` 64 to 32 | `pq::xmss_and_xmss_mt_public_keys_follow_the_type_code_registries` |
| XMSS^MT range 0x31..=0x38 shortened to 0x37 | `pq::xmss_and_xmss_mt_public_keys_follow_the_type_code_registries` |
| hash-based end entity may assert keyCertSign | `pq::key_usage_rules_follow_rfc_9881_9909_9935_and_9802`, `pq::the_lint_applies_the_hash_based_key_usage_rule_by_certificate_kind` |
| parameters-absent check of `pq_public_key` removed | `pq::parameters_must_be_absent_in_every_post_quantum_key` |
| ML-KEM allows keyAgreement | `pq::key_usage_rules_follow_rfc_9881_9909_9935_and_9802` |
| HSS LM-OTS type unchecked | `pq::hss_public_keys_follow_rfc_8554_and_rfc_9858` |
| XMSS exact length to at-least | `pq::xmss_and_xmss_mt_public_keys_follow_the_type_code_registries` |
| signature length `!=` to `<` in the lint | `pq::the_lint_reports_a_signature_of_the_wrong_length` |
| invalid-key finding removed | `pq::the_lint_reports_a_malformed_post_quantum_subject_key` |
| parameters rule of PQ signature identifiers removed | `pq::signature_identifiers_are_typed_with_the_parameters_absent` |
| pre-hash of id-hash-slh-dsa-sha2-192f changed | `pq::hash_slh_dsa_identifiers_carry_the_pre_hash_after_with` |
| ML-KEM-1024 identifier last arc 3 to 4 | `pq::identifiers_equal_the_arcs_of_the_rfcs_...` and seven more |
| `cnsa2`: accepts ML-KEM-512 and 768 | `cnsa2::each_rule_fires_on_its_case` |
| `cnsa2`: self-signed pathLen check removed | `cnsa2::each_rule_fires_on_its_case` |
| `cnsa2`: anyExtendedKeyUsage check removed | `cnsa2::each_rule_fires_on_its_case` |
| `cnsa2`: signature length check weakened | `cnsa2::each_rule_fires_on_its_case`, `cnsa2::real_certificates_are_judged` |
| `cnsa2`: cRLSign no longer required in a CA | `cnsa2::each_rule_fires_on_its_case` |
| `cnsa2`: v3 check removed | `cnsa2::each_rule_fires_on_its_case` |
| `cnsa2`: end entity keyUsage criticality unchecked | `cnsa2::each_rule_fires_on_its_case` |

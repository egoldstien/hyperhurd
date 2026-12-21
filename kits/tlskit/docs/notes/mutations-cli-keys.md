
# Mutation record, branch `clikeys` (2026-12-05)

One mutant at a time, `CARGO_TARGET_DIR=D:/temp/claude/wt11/ck/target`, each run capped (300 s harness limit, all finished well under), file restored from a copy after each run.

| Mutant | Caught by |
|---|---|
| `key`: `ID_RSASSA_PSS` last octet 0x0a to 0x0b | `key::rsa_pss_keys_load_with_the_hash_their_parameters_pin`, `key::an_rsa_pss_key_signs_with_the_pss_pss_schemes_under_the_modulus_openssl_printed` |
| `key`: salt check `>` to `>=` | the same two (a saltLength equal to the digest is valid) |
| `key`: MGF1-hash check removed | `key::rsa_pss_parameters_tls_cannot_honour_are_refused_by_name` |
| `key`: P-521 scalar length 66 to 65 | `key::p521_loads_from_pkcs8_and_sec1_with_the_scalar_and_point_openssl_printed`, `key::p521_scalar_checks_are_the_curves_own` |
| `spki::admits_scheme`: `rsaEncryption` admits `rsa_pss_pss_sha256` | `spki::a_key_admits_only_the_schemes_its_algorithm_identifier_allows` |
| `spki::admits_scheme`: a hash-pinned PSS key admits every pss_pss scheme | the same |
| `spki::admits_scheme`: an unrestricted PSS key admits the rsae schemes | the same |
| `spki`: P-521 on-curve check always true | `spki::p521_point_refusals` |
| `signer`: `with_schemes` of a pss_pss signer checks the rsae family | `apigaps::the_pss_pss_signer_signs_only_pss_pss_schemes_and_the_rsae_signer_only_rsae` |
| `tls12::scheme_is_rsa`: the pss_pss range removed | `apigaps::a_tls12_handshake_with_a_pss_pss_signer_completes_and_reports_the_pss_pss_scheme`, `audit_tls12::every_scheme_the_engine_can_verify_may_be_offered` |
| `certs::verify_leaf`: the `admits_scheme` check disabled | `formats::leaf_check_applies_the_key_type_rules_and_reads_p521_and_pss_keys` |
| `listen`: the `rsa_pss_pss_*` schemes not added to the request | `commands::client_certificates_with_p521_and_pss_keys_answer_the_default_request`, `commands::the_listener_reports_the_scheme_of_a_p521_or_pss_client_certificate` |
| `listen`: `ecdsa_secp521r1_sha512` replaced in the request | `commands::client_certificates_with_p521_and_pss_keys_answer_the_default_request` |
| `listen`: secp521r1 not drawn as an extra secret | `commands::listen_serves_secp521r1_and_the_ffdhe_groups_only_when_asked` |
| `names::is_grease`: low-nibble test removed | `formats::real_world_code_points_are_named_from_their_rfcs_and_the_rest_stay_unknown`, `formats::pins_and_names` |
| `names::group`: the obsolete-curve range one short | `formats::real_world_code_points_are_named_from_their_rfcs_and_the_rest_stay_unknown` |

Not mutation-checked: the `pss_pss_signer` helper's `with_schemes` branch for a hash-pinned key is exercised end to end by the `pss256` tests but no mutant was run on it; the `listen` TLS 1.2 ffdhe filter.

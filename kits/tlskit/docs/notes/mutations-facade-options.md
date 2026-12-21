# Mutation record: facade options, `RsaVerifyPolicy`, DTLS client authentication, CLI opt-ins

Branch `facadeopts`, 2026-12-05. Method: one mutant at a time in the worktree, the named test binaries run with `cargo test --no-fail-fast`, the
file restored afterwards (a harness kept outside the repository applies the replacement, runs, and restores the original bytes). "Killed by" lists the
tests that failed. Every mutant below was killed. Rules and sources: `docs/sources.md` (section "Facade options, DTLS client authentication and the CLI
opt-ins"), `docs/notes/clientauth.md`, `docs/notes/legacy-tls.md`, `docs/notes/cli.md`, `docs/notes/wycheproof.md`.

## F1, `TLS_FALLBACK_SCSV` on the facade (RFC 7507 section 4)

| Mutant | Killed by |
|---|---|
| the facade's TLS 1.2 hello never adds the value (`if false`) | `compliance_rfc5246::tls_facade_fallback_scsv_option`, `facade_options::tls_facade_fallback_scsv_is_added_last_and_only_on_request`, `facade_options::tls_facade_fallback_scsv_meets_the_server_check`, `facade_resume::tls12_fallback_scsv_is_never_sent_with_a_resumption` |
| it adds the value always (`if true`) | the same four (the "off by default" assertions and the server check) |
| it adds the value first instead of last | `compliance_rfc5246::tls_facade_fallback_scsv_option`, `facade_options::tls_facade_fallback_scsv_is_added_last_and_only_on_request`, `facade_resume::tls12_fallback_scsv_is_never_sent_with_a_resumption` |
| a TLS 1.3 ceiling with the option builds (the MUST NOT of section 4 for the highest version) | `facade_options::tls_facade_fallback_scsv_with_a_tls13_ceiling_is_refused`, `compliance_rfc5246::tls_facade_fallback_scsv_option` |
| the value is allowed beside a cached session (the MUST NOT for a resumption) | `facade_resume::tls12_fallback_scsv_is_never_sent_with_a_resumption` |
| the legacy engine's hello drops the value (`tls10_msg`) | `facade_options::tls_facade_fallback_scsv_is_added_last_and_only_on_request` (and `tls_facade_fallback_scsv_in_the_legacy_hellos` for the combined path) |
| the facade does not pass the option to the legacy engine's config | `facade_options::tls_facade_fallback_scsv_is_added_last_and_only_on_request` |

## F2, `RsaVerifyPolicy` (RFC 5246 section 4.7, D23)

| Mutant | Killed by |
|---|---|
| the opt-in is ignored (the absent form never verifies) | `rsa::digestinfo_without_null_is_refused_by_default_and_accepted_by_the_opt_in`, `compliance_rfc5246::digestinfo_without_null_parameters_is_an_owner_decision`, every `wycheproof::*_accepting_missing_null` |
| `Strict` also accepts the absent form | the same, plus the existing refusals: `wycheproof::rsa_pkcs1_*`, `audit_rsa::crafted_pkcs1_blocks_with_valid_rsa_but_wrong_encoding_are_refused` |
| the SHA-256 absent-form prefix has an inner length one too large | `rsa::*`, `sigverify::rsa_pkcs1_without_null_parameters_follows_the_policy`, `wycheproof::rsa_pkcs1_2048_sha256_accepting_missing_null`, `wycheproof_extra::rsa_pkcs1_v15_4096_sha256_accepting_missing_null` |
| the SHA-512 absent-form prefix names a 32-octet digest | `rsa::digestinfo_without_null_is_refused_by_default_and_accepted_by_the_opt_in`, `wycheproof::rsa_pkcs1_4096_sha512_accepting_missing_null`, `sigverify::rsa_pkcs1_without_null_parameters_follows_the_policy` |
| `sigverify` hands `Strict` to the RSA verifier whatever `Policy::rsa` says | `sigverify::rsa_pkcs1_without_null_parameters_follows_the_policy`, `compliance_rfc5246::digestinfo_without_null_parameters_is_an_owner_decision` |
| the NULL form is refused under the opt-in | `rsa::digestinfo_without_null_is_refused_by_default_and_accepted_by_the_opt_in`, the `*_accepting_missing_null` Wycheproof tests (their `valid` cases) |
| the absent block is compared without its last octet (a leniency the first test set did not see) | **survived the first set of tests**; `rsa::the_opt_in_admits_no_other_digestinfo_deviation` now flips one octet of the digest at the start, middle and end of both forms, and kills it |

## F4, DTLS client authentication

| Mutant | Killed by |
|---|---|
| `ServerHandshake::expects_certificate_verify` always false (the server moves to "await ChangeCipherSpec" at the `ClientKeyExchange` as before) | `client_auth::dtls_server_holds_a_change_cipher_spec_that_overtakes_the_certificate_verify`, `client_auth::dtls_client_authentication_survives_loss_reordering_and_duplication` |
| `dtls::Client::set_client_credentials` does nothing | all five `client_auth::dtls_*` tests |
| the DTLS server never leaves the key-exchange phase after the `CertificateVerify` | four of the five `dtls_*` tests |
| `dtls_server::Server::with_client_authenticator` drops the Authenticator | all five (`internal_error` before the request) |

## F5, the extended main secret policy split

| Mutant | Killed by |
|---|---|
| the legacy engine takes the TLS 1.2 policy again | `facade_options::legacy_extended_main_secret_policy_governs_the_legacy_engine_only`, `legacy_tls_facade::the_extended_main_secret_policy_reaches_the_legacy_engine` |
| the helper relaxes the TLS 1.2 policy again (the original defect) | `facade_options::legacy_opt_in_keeps_the_tls12_extended_main_secret_policy` (after the test was given a case that leaves the policy as the helper made it; before, only the second test killed it), `facade_options::legacy_extended_main_secret_policy_governs_the_legacy_engine_only` |
| the helper stops relaxing the legacy policy | `facade_options::legacy_*` (both), `legacy_tls_facade::opting_in_lists_the_legacy_versions_and_suites_after_the_current_ones` |
| the TLS 1.2 engine takes the legacy policy | `facade_options::legacy_opt_in_keeps_the_tls12_extended_main_secret_policy` |

## F3, the CLI (`tlskit-cli/tests/legacy.rs`)

| Mutant | Killed by |
|---|---|
| `--legacy-tls` is not passed to the builder | `connect_legacy_tls_reaches_a_tls10_or_tls11_server_and_says_so`, `connect_legacy_only_ceiling_and_a_suite_list`, `fallback_scsv_is_added_last_only_when_asked_and_never_at_the_highest_version`, `probe_legacy_tls_names_the_old_versions_and_the_new_groups` |
| `--fallback-scsv` is not passed | `fallback_scsv_is_added_last_only_when_asked_and_never_at_the_highest_version` |
| the ffdhe names are not accepted by `--groups` | `groups_accept_secp521r1_and_the_ffdhe_names` |
| `--allow-missing-digest-null` does not reach the leaf check (`CliAuth` keeps `Strict`) | `allow_missing_digest_null_changes_the_outcome_of_a_real_handshake` |
| `--legacy-tls` together with `--min-version` is accepted | `legacy_tls_flag_rules` |
| `--max-version 1.1` is accepted without `--legacy-tls` | `legacy_tls_flag_rules` |
| `probe --legacy-tls` probes nothing extra | `probe_legacy_tls_names_the_old_versions_and_the_new_groups` |
| the warning for a negotiated TLS 1.0 or 1.1 is dropped | `connect_legacy_tls_reaches_a_tls10_or_tls11_server_and_says_so` |

Two of the first CLI mutants hung the test run: a capture test waited for a connection that the mutated `connect` never made (a usage error). The
capture listener now gives up after eight seconds and the assertions fail instead; the two hung test processes were ended by their process ids.

## Not covered

* No third-party peer was run against any of this (`AGENTS.md` invariant 10). The DTLS client authentication, the legacy hellos and the absent-NULL
  signature are checked against the crate's own roles; the one outside oracle for the DigestInfo rule is the Wycheproof `MissingNull` case.
* The timing of `RsaPublicKey::verify_pkcs1_v15_with_policy` was not measured: the signature and the block are public, and both comparisons run (`|`,
  not `||`) whatever the first says, but nothing here claims constant time beyond `ct::eq` itself.
* `docs/compliance/README.md` has no summary line for `rfc5246.tsv`, so no count changed; row 4.7-5b is `deviation` (D23: the default is strict) rather
  than `ok`, because the MUST is met only with the opt-in.

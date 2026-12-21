# Mutation record: client certificate authentication

One mutant at a time (`scratch/mutate.py`, kept outside the repository: it edits a source file, runs `cargo test --test client_auth` under a 120 s cap and restores the file), 2026-12-05, `tests/client_auth.rs`. Each row is the rule the mutant breaks, the file and the mutation, and a test that failed. 49 mutants; 45 were killed by the first suite, 4 survived and each led to a new test (marked), after which all 4 are killed and the sources are restored byte for byte (`git diff` is empty for `src/` after the run).

| Mutant | File | Rule | Killed by |
|---|---|---|---|
| `c13-cv-context` | `src/tls13.rs` | 4.5.2 client context string | `rfc8448_client_authentication_byte_for_byte` |
| `c13-no-cv` | `src/tls13.rs` | 4.5.2 CV whenever Certificate non-empty | `rfc8448_client_authentication_byte_for_byte` |
| `c13-sigalgs-ignored` | `src/auth.rs` | 4.5.2 scheme in request list | `tls12_the_certificate_types_and_schemes_of_the_request_decide_the_credential` |
| `c13-pkcs1-allowed` | `src/tls13.rs` | 4.5.2 no PKCS#1 / SHA-1 | survived; killed after adding `tls13_a_pkcs1_scheme_listed_in_the_request_is_still_not_used_in_a_certificate_verify` |
| `c13-ca-ignored` | `src/auth.rs` | 4.5.1.2 certificate_authorities | `tls13_certificate_authorities_in_the_request_are_decoded_strictly_and_other_extensions_are_skipped` |
| `c13-context-dropped` | `src/tls13.rs` | 4.5.1 context echoed | `tls13_a_request_may_be_repeated_and_the_contexts_must_differ` |
| `c13-abort-always` | `src/tls13.rs` | policy only without a fitting credential | `tls13_certificate_request_policy_abort_applies_only_when_no_credential_fits` |
| `c13-ocsp-every-entry` | `src/tls13.rs` | 4.5.1 extension in the first entry (4.5.1.1) | `tls13_a_status_request_in_the_request_is_answered_with_a_certificate_status_in_the_first_entry` |
| `c13-ocsp-unsolicited` | `src/tls13.rs` | 4.5.1 entry extension only if requested | `tls13_a_status_request_in_the_request_is_answered_with_a_certificate_status_in_the_first_entry` |
| `c13-pha-always` | `src/tls13.rs` | 4.7.2 not offered -> unexpected_message | `tls13_requests_are_refused_without_the_extension_a_context_or_a_connection` |
| `c13-pha-transcript-early` | `src/tls13.rs` | 4.5 Table 2 post-handshake context | `tls13_declining_a_post_handshake_request_is_an_empty_certificate_then_finished` |
| `c13-pha-base-key` | `src/tls13.rs` | 4.5 Table 2 post-handshake base key | `tls13_declining_a_post_handshake_request_is_an_empty_certificate_then_finished` |
| `c13-pha-no-request-in-context` | `src/tls13.rs` | 4.5 Table 2: request in the context | `tls13_declining_a_post_handshake_request_is_an_empty_certificate_then_finished` |
| `c13-pha-ext-offered` | `src/tls13.rs` | 4.3.6 offered when listed | `tls13_a_key_update_between_the_request_and_the_answer_changes_the_base_key` |
| `s13-no-request` | `src/tls13_server.rs` | 4.4.2 request sent | `tls13_a_certificate_entry_extension_nobody_asked_for_is_unsupported_extension` |
| `s13-required-ignored` | `src/tls13_server.rs` | 4.5.1.3 certificate_required | `tls13_a_declined_request_is_an_empty_certificate_and_the_policy_of_the_server_decides` |
| `s13-scheme-not-listed` | `src/tls13_server.rs` | 4.5.2 scheme in the request | `tls13_a_post_handshake_answer_is_judged_like_the_handshakes` |
| `s13-pkcs1-cv` | `src/tls13_server.rs` | 4.5.2 no PKCS#1 / SHA-1 in CV | `tls13_a_certificate_verify_scheme_the_request_did_not_list_is_illegal_parameter` |
| `s13-cv-context` | `src/tls13_server.rs` | 4.5.2 client context string | `tls13_the_engines_agree_message_by_message_and_the_flight_has_the_shape_of_4_5` |
| `s13-finished-hash-stale` | `src/tls13_server.rs` | 4.5.3 Finished covers CV | `tls13_the_engines_agree_message_by_message_and_the_flight_has_the_shape_of_4_5` |
| `s13-context-unchecked` | `src/tls13_server.rs` | 4.5.1 context echoed | `tls13_a_certificate_with_another_context_is_illegal_parameter` |
| `s13-entry-ext-allowed` | `src/tls13_server.rs` | 4.5.1 extensions correspond | `tls13_a_certificate_entry_extension_nobody_asked_for_is_unsupported_extension` |
| `s13-authenticated-early` | `src/tls13_server.rs` | 4.5.3 Finished binds the answer | `tls13_a_post_handshake_answer_is_judged_like_the_handshakes` |
| `s13-pha-base-key` | `src/tls13_server.rs` | 4.5 Table 2 post-handshake base key | `tls13_declining_a_post_handshake_request_is_an_empty_certificate_then_finished` |
| `s13-pha-interleave` | `src/tls13_server.rs` | 4.7.2 consecutive messages | `tls13_the_three_messages_of_an_answer_must_follow_one_another` |
| `s13-pha-context-reuse` | `src/tls13_server.rs` | 4.4.2 context unique | `tls13_a_request_may_be_repeated_and_the_contexts_must_differ` |
| `s13-pha-limit` | `src/tls13_server.rs` | outstanding limit | `tls13_at_most_eight_requests_are_outstanding` |
| `s13-pha-not-offered` | `src/tls13_server.rs` | 4.3.6 no request without the extension | `tls13_requests_are_refused_without_the_extension_a_context_or_a_connection` |
| `s13-pha-empty-context` | `src/tls13_server.rs` | 4.4.2 post-handshake context non-empty | `tls13_requests_are_refused_without_the_extension_a_context_or_a_connection` |
| `s13-resumed-requests` | `src/tls13_server.rs` | 4.4.2 no request with a resumption PSK | `tls13_a_resumed_handshake_has_no_certificate_request_even_when_one_is_configured` |
| `s13-no-authenticator` | `src/tls13_server.rs` | fail closed without an Authenticator | survived; killed after adding `a_server_without_an_authenticator_refuses_at_the_client_hello_not_later` |
| `s13-pha-snapshot-early` | `src/tls13_server.rs` | 4.5 Table 2 post-handshake context | `tls13_declining_a_post_handshake_request_is_an_empty_certificate_then_finished` |
| `s13-empty-chain-ok-cv` | `src/tls13_server.rs` | 4.5.2 CV after a non-empty Certificate | `tls13_a_resumed_handshake_has_no_certificate_request_even_when_one_is_configured` |
| `c12-no-cv` | `src/tls12.rs` | 7.4.8 CV after a client certificate | `tls12_the_authenticator_decides_and_a_server_that_asked_gets_the_alert_it_chose` |
| `c12-cv-content` | `src/tls12.rs` | 7.4.8 content = all handshake messages | `tls12_the_scripted_server_verifies_the_clients_certificate_verify_and_finished_independently` |
| `c12-cv-not-in-finished` | `src/tls12.rs` | 7.4.9 Finished covers CV | `tls12_the_scripted_server_verifies_the_clients_certificate_verify_and_finished_independently` |
| `c12-types-ignored` | `src/tls12.rs` | 7.4.6 certificate_types | `tls12_the_certificate_types_and_schemes_of_the_request_decide_the_credential` |
| `c12-abort-always` | `src/tls12.rs` | policy only without a fitting credential | survived; killed after adding `tls12_the_abort_policy_is_not_consulted_when_a_credential_fits` |
| `c12-sigalgs-ignored` | `src/tls12.rs` | 7.4.8 scheme in the request | `tls12_the_certificate_types_and_schemes_of_the_request_decide_the_credential` |
| `s12-required-ignored` | `src/tls12_server.rs` | 7.4.6 empty Certificate | `tls12_the_authenticator_decides_and_a_server_that_asked_gets_the_alert_it_chose` |
| `s12-scheme-unlisted` | `src/tls12_server.rs` | 7.4.8 scheme in the request | `tls12_a_certificate_verify_scheme_the_request_did_not_list_is_illegal_parameter` |
| `s12-skip-cv` | `src/tls12_server.rs` | 7.4.8 CV required after a chain | `tls12_a_bad_signature_or_an_altered_handshake_is_decrypt_error` |
| `s12-cv-content-includes-cv` | `src/tls12_server.rs` | 7.4.8 content excludes the CV | `tls12_the_flights_have_the_order_of_rfc_5246_7_4_4_7_4_6_and_7_4_8` |
| `s12-finished-not-recomputed` | `src/tls12_server.rs` | 7.4.9 Finished covers CV | `tls12_client_certificate_authentication_round_trip` |
| `s12-no-request` | `src/tls12_server.rs` | 7.4.4 request sent | `tls12_a_bad_signature_or_an_altered_handshake_is_decrypt_error` |
| `s12-no-authenticator` | `src/tls12_server.rs` | fail closed without an Authenticator | survived; killed after adding `a_server_without_an_authenticator_refuses_at_the_client_hello_not_later` |
| `s12-cert-wait-skipped` | `src/tls12_server.rs` | 7.4.6 Certificate mandatory after the request | `tls12_a_declined_request_is_an_empty_certificate_and_the_policy_of_the_server_decides` |
| `msg-algs-min` | `src/tls12_msg.rs` | erratum 2865 bounds | `certificate_request_codec_of_rfc_5246_7_4_4` |
| `msg-empty-types` | `src/tls12_msg.rs` | 7.4.4 certificate_types non-empty | `certificate_request_codec_of_rfc_5246_7_4_4` |

Notes.

* `c13-pkcs1-allowed`: the first suite only ever saw a request without PKCS#1 schemes in `signature_algorithms` (this crate's server moves them to `signature_algorithms_cert`), so the client's own filter was untested.
* `s13-no-authenticator` and `s12-no-authenticator`: without the early check the engine still failed closed later, at the client's CertificateVerify; the new test pins the earlier refusal at the ClientHello.
* `c12-abort-always`: the TLS 1.2 test of the abort policy only used a client with no credential.
* Equivalent mutants considered and not run: none of the 49 was equivalent.

# Mutation record: ML-DSA in the handshake and the CNSA 2.0 presets (2026-12-06)

One mutant at a time against committed code, the named test run with a 120 s cap, the file restored from git. All 57 were killed; none timed out. Tests are in `tests/tls13_mldsa.rs` and `tests/cnsa2.rs` unless named otherwise.

| # | Mutant | Killed by |
|---|---|---|
| 01 | TLS 1.3 client drops the ML-DSA code points from the CertificateVerify set | `every_parameter_set_signs_both_certificate_verifies` |
| 02 | the same in the TLS 1.3 server | `every_parameter_set_signs_both_certificate_verifies` |
| 03 | the same in DTLS 1.3 | `dtls13_fragments_ml_dsa_87_certificates_and_signatures` |
| 04 | the signer uses a non-empty FIPS 204 context | `every_parameter_set_signs_both_certificate_verifies` |
| 05 | the signer signs for any scheme | `the_signer_signs_for_its_own_scheme_only` |
| 06 | the hedged signer signs deterministically | `the_signer_signs_for_its_own_scheme_only` |
| 07 | ML-DSA-87 is given the code point of ML-DSA-65 | `every_parameter_set_signs_both_certificate_verifies` |
| 08 | the facade's TLS 1.2 list keeps ML-DSA | `tls12_never_negotiates_ml_dsa` |
| 09 | a TLS 1.2 ceiling with only ML-DSA builds | `tls12_never_negotiates_ml_dsa` |
| 10 | the TLS 1.2 server may select ML-DSA | `tls12_never_negotiates_ml_dsa` |
| 11 | the TLS 1.2 CertificateRequest lists ML-DSA | `tls12_never_negotiates_ml_dsa` |
| 12 | the TLS 1.2 server accepts an ML-DSA CertificateVerify | `a_tls12_server_refuses_an_ml_dsa_certificate_verify` |
| 13 | a TLS 1.2 request with only ML-DSA is accepted | `tls12_never_negotiates_ml_dsa` |
| 14 | a default list gains mldsa87 | `ml_dsa_is_in_no_default_list` |
| 15 | the client retires epoch 2 with its final flight outstanding (the old code) | `dtls13_fragments_ml_dsa_87_certificates_and_signatures` |
| 16 | the timer retransmission restarts at the first gap | `a_flight_longer_than_one_transmission_arrives_without_any_ack` |
| 17 | the client does not repeat its ACK | `dtls13_fragments_ml_dsa_87_certificates_and_signatures` |
| 18 | the DTLS 1.3 client accepts any listed CertificateVerify scheme (the old code) | `a_dtls13_client_refuses_a_certificate_only_scheme_in_certificate_verify` |
| 19 | DTLS 1.3 does not know the ML-KEM groups | `the_dtls13_presets_interoperate_and_offer_only_the_profile` |
| 20 | the DTLS 1.3 server uses the client half of the KEM | `the_dtls13_presets_interoperate_and_offer_only_the_profile` |
| 21 | the preset client also lists x25519 | `the_preset_client_hello_offers_the_profile_and_nothing_else` |
| 22 | the preset client answers a request with an empty Certificate | `the_preset_client_answers_a_certificate_request_with_ml_dsa_87_or_not_at_all` |
| 23 | the preset client signs with any credential | `the_preset_client_answers_a_certificate_request_with_ml_dsa_87_or_not_at_all` |
| 24 | the facade does not tell the engine it is a preset | `the_preset_client_answers_a_certificate_request_with_ml_dsa_87_or_not_at_all` |
| 25 | a ticket with early_data is accepted | `the_preset_client_aborts_a_ticket_that_offers_early_data` |
| 26 | received tickets are not marked | `a_preset_session_resumes_with_ml_kem_1024` |
| 27 | unmarked tickets are offered | `the_preset_client_offers_only_tickets_a_preset_connection_received` |
| 28 | the preset client also lists AES-128 | `the_preset_client_fails_against_any_weaker_server` |
| 29 | the preset client also lists mldsa65 | `the_preset_client_fails_against_any_weaker_server` |
| 30 | the preset server ignores early_data | `the_preset_server_aborts_a_client_hello_with_early_data` |
| 31 | with_early_data is accepted | `a_later_call_cannot_weaken_the_preset_server` |
| 32 | psk_ke resumption is accepted | `a_later_call_cannot_weaken_the_preset_server` |
| 33 | external PSKs are accepted | `a_later_call_cannot_weaken_the_preset_server` |
| 34 | tickets are not sealed under the preset's context | `the_preset_server_opens_only_its_own_tickets` |
| 35 | one context with and without client certificates | `the_preset_server_opens_only_its_own_tickets` |
| 36 | TLS 1.2 is allowed beside the preset | `a_later_call_cannot_weaken_the_preset_server` |
| 37 | the constructor accepts any signer | `a_later_call_cannot_weaken_the_preset_server` |
| 38 | the engine is not told it is a preset server | `a_later_call_cannot_weaken_the_preset_server` |
| 39 | optional client authentication is accepted | `the_dtls13_presets_fail_closed` |
| 40 | another scheme in the certificate request is accepted | `the_dtls13_presets_fail_closed` |
| 41 | the preset's request is the default one | `the_presets_interoperate_with_mutual_authentication` |
| 42 | the preset server also lists x25519 | `the_preset_server_accepts_only_the_profile` |
| 43 | the DTLS preset client answers with an empty Certificate | `the_dtls13_presets_fail_closed` |
| 44 | the DTLS preset client signs with any credential | `the_dtls13_presets_fail_closed` |
| 45 | set_certificate_request_policy takes effect | `the_dtls13_presets_fail_closed` |
| 46 | with_psks takes effect | `the_dtls13_presets_fail_closed` |
| 47 | the DTLS preset server ignores early_data | `the_dtls13_preset_server_aborts_a_client_hello_with_early_data` |
| 48 | the DTLS preset server takes any signer | `the_dtls13_presets_fail_closed` |
| 49 | the DTLS preset client keeps a ticket with early_data | `dtls13_handshake::tests::a_cnsa2_client_aborts_a_ticket_that_offers_early_data (unit test)` |
| 50 | no seed consistency check | `tlskit-pki: inconsistent_keys_are_refused` |
| 51 | no publicKey check | `tlskit-pki: inconsistent_keys_are_refused` |
| 52 | a certificate key admits another set's scheme | `tlskit-pki: the_other_parameter_sets_and_the_scheme_each_certificate_key_admits` |
| 53 | --insecure is allowed with --cnsa2 | `tlskit-cli: flags_that_would_change_the_preset_are_usage_errors` |
| 54 | connect takes a non-ML-DSA-87 key | `tlskit-cli: the_preset_needs_ml_dsa_87_keys` |
| 55 | listen ignores --cnsa2 when building the server | `tlskit-cli: connect_and_listen_run_the_preset_with_and_without_a_client_certificate` |
| 56 | connect ignores --cnsa2 when building the offer | `tlskit-cli: connect_and_listen_run_the_preset_with_and_without_a_client_certificate` |
| 57 | an ML-DSA listener does not request ML-DSA client certificates | `tlskit-cli: ml_dsa_keys_serve_and_authenticate_without_the_preset` |

## Not mutated

The `Debug` redaction of the new types (checked by `tests/noleak.rs`), the names in `probe` and `inspect`, the help texts.

## API changes against the published 0.1.0

* `tlskit`: additions only in this change (`cnsa2`, `tls::Cnsa2Builder`, `Config::cnsa2` and `is_cnsa2`, three methods and two constructors of `tls::ServerTls13`, `signer::MlDsaSigner`, the DTLS `Cnsa2Config` types and constructors). `main` already carries an incompatible one from the ML-DSA primitive (`PublicKeyMaterial::MlDsa`). Behaviour is stricter in two places: the DTLS 1.3 client refuses certificate-only schemes in a `CertificateVerify`, and a TLS 1.2 server refuses a client certificate request that only ML-DSA could answer.
* `tlskit-pki`: **incompatible**, new variants `key::PrivateKey::MlDsa` and `spki::PublicKey::MlDsa` of exhaustive enums.
* `tlskit-cli` (library): **incompatible**, new public field `common::ClientSettings::cnsa2`.

# Mutation record: RFC 9973 and DTLS 1.3 preset resumption (2026-12-12, branch `cnsa-psk`)

One mutant at a time against the working tree, one test target run with a 120 s cap, the file restored after each; the diff of the tree was the same before and after the run. 76 mutants, all killed, none timed out. The first run left two alive: the transport of a ticket was not tested (`cnsa2::a_preset_ticket_stays_with_its_transport` added), and the command line's 256-bit rule was tested on `connect` only, where the library refuses too (a `listen` case added). Its two unusable patterns were corrected and rerun.

| # | Mutant | Killed by |
|---|---|---|
| W1 | a body in the ClientHello extension is accepted (`src/tls13_msg.rs`) | `the_server_checks_the_client_hello_that_carries_the_extension` |
| W2 | the companion extensions are not required (`src/tls13_msg.rs`) | `the_server_checks_the_client_hello_that_carries_the_extension` |
| W3 | `early_data` beside the extension is accepted (`src/tls13_msg.rs`) | `the_server_checks_the_client_hello_that_carries_the_extension` |
| W4 | `psk_dhe_ke` is not required (`src/tls13_msg.rs`) | `the_server_checks_the_client_hello_that_carries_the_extension` |
| W5 | code point 33 is not known (accepted in any message) (`src/tls13_msg.rs`) | `tls13_psk_resumption` |
| W6 | 33 in a client Certificate entry is accepted (`src/tls13_msg.rs`) | `tls13_a_certificate_entry_with_the_external_psk_extension_is_illegal_parameter` |
| W7 | the same, seen by the DTLS unit tests (`src/tls13_msg.rs`) | `dtls13_auth::tests::a_client_certificate_entry_with_the_external_psk_extension_is_illegal_parameter` and 1 more |
| W8 | 33 in a NewSessionTicket is accepted by the message check (`src/tls13_msg.rs`) | `tls13_msg::tests::a_new_session_ticket_with_the_external_psk_extension_is_illegal_parameter` |
| W9 | the same in the ticket decoder (`src/resume.rs`) | `a_new_session_ticket_early_data_extension_is_four_octets_and_not_repeated` |
| C1 | TLS client does not send the extension (`src/tls13.rs`) | `a_certificate_and_an_external_psk_authenticate_together` and 8 more |
| C2 | TLS client does not require the answer (`src/tls13_resume.rs`) | `the_client_checks_the_extension_in_the_server_hello` and 1 more |
| C3 | TLS client accepts the answer without `pre_shared_key` (`src/tls13_resume.rs`) | `the_client_checks_the_extension_in_the_server_hello` |
| C4 | TLS client accepts a body in the ServerHello extension (`src/tls13.rs`) | `the_client_checks_the_extension_in_the_server_hello` |
| C5 | TLS client skips the certificate flight (`src/tls13.rs`) | `a_certificate_and_an_external_psk_authenticate_together` and 4 more |
| C6 | TLS client refuses a post-handshake request (`src/tls13.rs`) | `post_handshake_authentication_is_allowed_beside_the_psk` |
| C7 | TLS client keeps the tickets (`src/tls13_resume.rs`) | `no_ticket_of_such_a_connection_is_issued_or_kept` |
| C8 | TLS client takes a short PSK (`src/tls13_resume.rs`) | `the_client_refuses_what_the_extension_excludes` |
| C9 | TLS client offers a ticket beside it (`src/tls13_resume.rs`) | `the_client_refuses_what_the_extension_excludes` |
| C10 | TLS client allows early data (`src/tls13_resume.rs`) | `the_client_refuses_what_the_extension_excludes` |
| C11 | TLS client allows PSK only (`src/tls13_resume.rs`) | `the_client_refuses_what_the_extension_excludes` |
| C12 | TLS client takes an empty PSK list (`src/tls13_resume.rs`) | `the_client_refuses_what_the_extension_excludes` |
| C13 | TLS client takes other modes (`src/tls13_resume.rs`) | `the_client_refuses_what_the_extension_excludes` |
| C14 | TLS client goes on after a retry that left no PSK (`src/tls13_resume.rs`) | `a_retry_that_drops_every_psk_aborts` |
| S1 | TLS server does not require the extension (`src/tls13_server.rs`) | `a_server_that_requires_both_takes_nothing_less` |
| S2 | its own ticket beside the extension does not abort (`src/tls13_server.rs`) | `a_resumption_psk_beside_the_extension_aborts` |
| S3 | a certificate PSK is used without a certificate (`src/tls13_server.rs`) | `a_server_that_prefers_both_never_uses_the_psk_without_a_certificate` |
| S4 | TLS server takes a short PSK (`src/tls13_server.rs`) | `a_server_that_requires_both_takes_nothing_less` |
| S5 | TLS preset server takes a 16-octet PSK (`src/tls13_server.rs`) | `an_external_psk_beside_certificates_rfc_9973` |
| S6 | a bad binder gets `decrypt_error` (`src/tls13_server.rs`) | `a_server_that_requires_both_takes_nothing_less` |
| S7 | ServerHello lacks the extension (`src/tls13_server.rs`) | `a_certificate_and_an_external_psk_authenticate_together` and 5 more |
| S8 | the connection counts as resumed (no certificate flight) (`src/tls13_server.rs`) | `a_certificate_and_an_external_psk_authenticate_together` and 4 more |
| S9 | no post-handshake authentication beside the PSK (`src/tls13_server.rs`) | `post_handshake_authentication_is_allowed_beside_the_psk` |
| S10 | a requiring server sends tickets (`src/tls13_server.rs`) | `no_ticket_of_such_a_connection_is_issued_or_kept` |
| S11 | TLS preset server takes PSKs without certificates (`src/tls13_server.rs`) | `a_later_call_cannot_weaken_the_preset_server` |
| F1 | facade allows a TLS 1.2 floor (`src/tls.rs`) | `the_client_refuses_what_the_extension_excludes` |
| F2 | facade allows resumption beside it (`src/tls.rs`) | `the_client_refuses_what_the_extension_excludes` |
| F3 | facade takes a short PSK (`src/tls.rs`) | `the_client_refuses_what_the_extension_excludes` |
| F4 | the preset builder drops its length and hash terms (`src/tls.rs`) | `an_external_psk_beside_certificates_rfc_9973` |
| D1 | DTLS client does not send the extension (`src/dtls13_client.rs`) | `dtls13_aborts_a_resumption_psk_beside_the_extension` and 4 more |
| D2 | DTLS client does not require the answer (`src/dtls13_client.rs`) | `dtls13_checks_the_extension_in_the_server_hello` and 1 more |
| D3 | DTLS client accepts the answer without `pre_shared_key` (`src/dtls13_client.rs`) | `dtls13_checks_the_extension_in_the_server_hello` |
| D4 | DTLS client accepts a body (`src/dtls13_client.rs`) | `dtls13_checks_the_extension_in_the_server_hello` |
| D5 | DTLS client skips the certificate flight (`src/dtls13_client.rs`) | `dtls13_authenticates_with_a_certificate_and_an_external_psk` and 1 more |
| D6 | DTLS client offers DTLS 1.2 beside it (`src/dtls13_client.rs`) | `dtls13_fails_closed_on_either_side` |
| D7 | DTLS client takes an empty PSK list (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| D8 | DTLS client takes a ticket beside it (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| D9 | DTLS client asks for tickets (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| D10 | DTLS client allows early data (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| D11 | DTLS client allows `psk_ke` (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| D12 | DTLS client takes a short PSK (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| D13 | DTLS client goes on after a retry that left no PSK (`src/dtls13_client.rs`) | `dtls13_a_retry_that_drops_every_psk_aborts` |
| E1 | DTLS server does not require the extension (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| E2 | its own ticket beside the extension does not abort (`src/dtls13_psk.rs`) | `dtls13_aborts_a_resumption_psk_beside_the_extension` |
| E3 | a certificate PSK is used without a certificate (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| E4 | DTLS server takes a short PSK (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| E5 | DTLS preset server takes a 16-octet PSK (`src/dtls13_server.rs`) | `an_external_psk_beside_certificates_rfc_9973` |
| E6 | a bad binder gets `decrypt_error` (`src/dtls13_psk.rs`) | `dtls13_fails_closed_on_either_side` |
| E7 | DTLS ServerHello lacks the extension (`src/dtls13_handshake.rs`) | `dtls13_authenticates_with_a_certificate_and_an_external_psk` and 2 more |
| E8 | DTLS server sends no certificate (`src/dtls13_server.rs`) | `dtls13_authenticates_with_a_certificate_and_an_external_psk` and 1 more |
| E9 | a requiring server goes on with no PSK (`src/dtls13_server.rs`) | `dtls13_fails_closed_on_either_side` |
| E10 | a requiring DTLS server sends tickets (`src/dtls13_psk.rs`) | `dtls13_issues_no_ticket_where_it_requires_both` |
| E11 | DTLS preset server takes PSKs without certificates (`src/dtls13_server.rs`) | `the_dtls13_presets_fail_closed` |
| E12 | DTLS preset server takes `psk_ke` (`src/dtls13_server.rs`) | `the_dtls13_presets_fail_closed` |
| E13 | DTLS preset server takes early data (`src/dtls13_server.rs`) | `the_dtls13_presets_fail_closed` |
| P1 | DTLS preset tickets are not marked (`src/dtls13_handshake.rs`) | `a_dtls13_preset_session_resumes` |
| P2 | the DTLS preset client offers any ticket (`src/dtls13_client.rs`) | `a_dtls13_preset_session_resumes` |
| P3 | a ticket's transport is ignored (TLS ticket offered over DTLS) (`src/resume.rs`) | `a_preset_ticket_stays_with_its_transport` |
| P3b | a DTLS ticket is offered over TLS (`src/resume.rs`) | `a_preset_ticket_stays_with_its_transport` |
| P4 | DTLS preset tickets are not sealed under the preset's context (`src/dtls13_server.rs`) | `a_dtls13_preset_session_resumes` |
| P5 | one DTLS context with and without client certificates (`src/dtls13_server.rs`) | `a_dtls13_preset_session_resumes` |
| P6 | `new_cnsa2_with_psks` takes early data (`src/dtls13_client.rs`) | `a_dtls13_preset_session_resumes` |
| P7 | `new_cnsa2_with_psks` takes `psk_ke` (`src/dtls13_client.rs`) | `a_dtls13_preset_session_resumes` |
| P8 | `new_cnsa2_with_psks` takes a PSK without certificates (`src/dtls13_client.rs`) | `an_external_psk_beside_certificates_rfc_9973` |
| P9 | `new_cnsa2_with_psks` takes a short PSK (`src/dtls13_client.rs`) | `an_external_psk_beside_certificates_rfc_9973` |
| L1 | `listen` prefers the PSK instead of requiring it (`tlskit-cli/src/listen.rs`) | `connect_and_listen_use_an_external_psk_beside_the_certificate` |
| L2 | the CLI takes a 16-octet PSK with `--cnsa2` (`tlskit-cli/src/common.rs`) | `connect_and_listen_use_an_external_psk_beside_the_certificate` |

Not mutated: `Debug` redaction, help texts, names, the report lines of `connect` and `listen`, the refusal of `--session-file` beside `--external-psk-file`.

API changes against the published 0.1.0: `tlskit` new public fields on structs that are not `non_exhaustive` (`PskConfig::with_certificate`, `PskOffer::with_certificate`, `ExternalPskConfig::certificate`, `external_psks_with_certificate` on `ConfigBuilder` and `Config`) and a variant of `ConfigError`; `tlskit-cli` (library) a new public field of `ClientSettings`. All are **incompatible** changes.

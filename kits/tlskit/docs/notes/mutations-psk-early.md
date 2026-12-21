# Mutation record: external PSKs, `psk_ke` and 0-RTT early data

One mutant at a time, 2026-12-05 (`mut.sh`, kept outside the repository: it replaces one literal string of one source file,
runs `cargo test -p tlskit --test psk_early` (`--test traces` for M20) under a 150 s cap, restores the file with `git checkout` and
reports which tests failed). Every mutant of the table was run on the final tests; M10 and M21 first **survived** and the tests
named below were changed or added until they were killed; M37 is an equivalent mutant.

| Mutant | File | Rule | Killed by |
|---|---|---|---|
| M01 `ext binder` label becomes `res binder` | `src/resume.rs` | 7.1: the binder label of an external PSK | `the_binder_key_label_follows_the_kind_of_psk`, `an_external_psk_binder_in_the_client_hello_is_the_ext_binder_over_the_truncated_message`, `a_binder_of_the_other_kind_does_not_verify` |
| M02 the (EC)DHE input of `psk_ke` is empty, not `Hash.length` zeros | `src/tls13.rs` | 7.1: the 0-value | `psk_ke_has_no_key_share_and_a_zero_dhe_input` (independent recomputation of the Handshake Secret) and four more |
| M03 external `obfuscated_ticket_age` is 1 | `src/tls13_resume.rs` | 4.3.11: 0 for external identities | `an_external_psk_binder_in_the_client_hello_is_the_ext_binder_over_the_truncated_message` |
| M04 the server accepts `psk_ke` whatever its settings | `src/tls13_server.rs` | 4.3.9: a mode only if listed and allowed | `the_server_chooses_the_key_exchange_mode_from_the_lists_and_its_own_settings`, `a_ticket_resumes_with_psk_ke_only_when_the_server_allows_it` |
| M05 `psk_ke` still gets a `key_share` | `src/tls13_server.rs` | 4.3.9: the server MUST NOT supply one | `psk_ke_has_no_key_share_and_a_zero_dhe_input` and four more |
| M06 the client accepts a `key_share` when only `psk_ke` was offered | `src/tls13_resume.rs` | 4.3.9, 4.3.11: no mode the client did not list | `the_client_checks_the_selected_identity_and_the_key_share_against_the_modes_it_offered` |
| M07 a certificate is sent with an accepted PSK | `src/tls13_server.rs` | 2.2, 4.4.2, F.1: no Certificate, no CertificateRequest | `external_psk_with_psk_dhe_ke_completes_without_a_certificate`, `a_client_refuses_a_certificate_request_after_an_external_psk` and more |
| M08 the server may request post-handshake authentication after an external PSK | `src/tls13_server.rs` | 4.4.2 paragraph 6 | `an_external_psk_handshake_has_no_certificate_request_even_when_one_is_configured` |
| M09 the client answers a post-handshake request after an external PSK | `src/tls13.rs` | F.1 paragraph 9 | `a_client_refuses_a_certificate_request_after_an_external_psk` (the after-the-handshake round) |
| M10 early data accepted whatever identity was selected | `src/tls13_server.rs` | 4.3.10: the first PSK | survived (the replay store refused it for an unrelated reason: the test did not set the server's clock); `set_time` added to `the_client_requires_identity_zero_when_the_server_accepts_early_data`, then killed by it |
| M11 the suite is not compared | `src/tls13_server.rs` | 4.3.10: the PSK's cipher suite | `a_different_cipher_suite_rejects_early_data` |
| M12 the ALPN protocol is not compared | `src/tls13_server.rs` | 4.3.10: the PSK's ALPN protocol | `a_different_alpn_protocol_rejects_early_data` |
| M13 no freshness check | `src/tls13_server.rs` | 4.3.10 paragraph 6, 8.3 | `a_stale_ticket_age_rejects_early_data_but_not_the_psk` |
| M14 the store never sees a repeat | `src/tls13_server_resume.rs` | 8.2: reject a repeated ClientHello | `the_replay_store_follows_section_8_2`, `rejected_early_data_is_discarded_and_the_handshake_continues_as_1rtt`, `early_data_needs_the_first_psk_and_an_external_psk_may_carry_it` |
| M15 no fresh-start rule | `src/tls13_server_resume.rs` | 8.2 paragraph 6 | `the_replay_store_follows_section_8_2` |
| M16 the store is unbounded | `src/tls13_server_resume.rs` | fail closed when full | `the_replay_store_follows_section_8_2` |
| M17 the server does not count early data | `src/tls13_server.rs` | 4.7.1: `max_early_data_size` | `early_data_is_bounded_by_the_ticket_and_by_the_server` |
| M18 the second ClientHello keeps `early_data` | `src/tls13.rs` | 4.2.2, 4.3.10 paragraph 9 | `a_hello_retry_request_ends_the_attempt_and_the_second_hello_omits_early_data` |
| M19 the early write keys survive a HelloRetryRequest | `src/tls13_client.rs` | 4.3.10: the second ClientHello is plaintext | same |
| M20 EndOfEarlyData is not in the transcript | `src/tls13.rs` | 4.6, RFC 8448 section 4: the client Finished covers it | `traces::rfc8448_resumption_byte_for_byte` |
| M21 early data skipped as if rejected | `src/tls13_server.rs` | 4.3.10: nothing is skipped after acceptance | survived (skipping with no probe key is a no-op until the handshake keys arrive); `a_corrupted_record_after_end_of_early_data_is_bad_record_mac_not_skipped` added, then killed by it |
| M22 the client does not require identity 0 | `src/tls13.rs` | 4.3.11 paragraph 10 | `the_client_requires_identity_zero_when_the_server_accepts_early_data` |
| M23 the client does not compare the accepted ALPN protocol | `src/tls13.rs` | 4.3.10 | `the_client_checks_what_the_server_accepted_early_data_with` |
| M24 `early_exporter_secret` uses the label `exp master` | `src/resume.rs` | 7.1 figure 5 | `the_early_data_secrets_match_the_key_schedule_of_the_rfc`, `zero_rtt_is_accepted_and_the_data_arrives_before_the_handshake_is_done` |
| M25 the client's size bound is one octet short | `src/tls13.rs` | 4.7.1 | `early_data_is_bounded_by_the_ticket_and_by_the_server` |
| M26 `psk_only` client falls back | `src/tls13_resume.rs` | no certificate with a PSK-only client | `a_psk_only_client_aborts_when_the_server_selects_no_psk` |
| M27 a PSK-only server does not refuse | `src/tls13_server.rs` | 6.2 `unknown_psk_identity` | `a_psk_only_server_refuses_a_hello_it_has_no_psk_for` |
| M28 every binder verifies | `src/resume.rs` | 4.3.11: abort on a wrong binder | `a_binder_of_the_other_kind_does_not_verify`, `an_unknown_identity_is_ignored_and_a_wrong_secret_aborts_with_decrypt_error` |
| M29 tickets always announce `early_data` | `src/tls13_server.rs` | 8: announce only what can be defended | `rejected_early_data_is_discarded_and_the_handshake_continues_as_1rtt` |
| M30 tickets for any mode | `src/tls13_server.rs` | 4.3.9: no incompatible tickets | `no_ticket_is_sent_to_a_client_whose_modes_the_server_cannot_use` |
| M31 the server does not wait for EndOfEarlyData | `src/tls13_server.rs` | 4.6 | `a_corrupted_record_after_end_of_early_data_is_bad_record_mac_not_skipped` and three more |
| M32 the client keeps `Offered` when EncryptedExtensions has no `early_data` | `src/tls13.rs` | 4.3.10: the rejected path | `a_stale_ticket_age_rejects_early_data_but_not_the_psk` and four more |
| M33 ticket entries of the store never expire | `src/tls13_server_resume.rs` | 8.2 retention | `the_replay_store_follows_section_8_2` |
| M34 the store key is the last binder, not the selected one | `src/tls13_server.rs` | 8.2: only validated parts | `the_recording_key_is_the_validated_binder_not_the_whole_hello` |
| M35 an external PSK of another hash is selected | `src/tls13_server.rs` | 4.3.11 paragraph 5 | `an_external_psk_with_another_hash_than_the_suite_is_not_selected` |
| M36 a ticket is not spent in the ledger | `src/tls13_server.rs` | 8.1: single use | `rejected_early_data_is_discarded_and_the_handshake_continues_as_1rtt` |
| M37 no `retry.is_some()` test in `early_data_decision` | `src/tls13_server.rs` | 4.2.2 | **equivalent**: a second ClientHello that carries `early_data` is refused earlier by `on_second_client_hello` (`illegal_parameter`), so the line is defence in depth |

Not mutated: the HKDF primitives and the record layer (their own audits), `Server::poll_early_data` plumbing (a wrong queue would fail every
0-RTT test), the byte layout of the early data record and of `EndOfEarlyData` (RFC 8448 section 4 byte for byte).
The OpenSSL runs (`docs/notes/interop.md`) are not part of the suite.

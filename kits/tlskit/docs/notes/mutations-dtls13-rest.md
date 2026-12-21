# Mutation record: DTLS 1.3 beyond the 1-RTT handshake

One mutant at a time, applied to the working tree, the named test command run (cap 120 s plus build), the file restored from a copy. "Killed"
means a test failed. Run 2026-12-06 in the worktree `dtls13rest`.

## 1. PSK, resumption and 0-RTT

| Mutant | Killed by |
|---|---|
| binder key label always `res binder` | `dtls13_rest::the_binder_and_the_early_traffic_keys_agree_with_an_independent_computation` |
| resumption PSK label `resumption` altered | `dtls13_rest::the_resumption_psk_of_a_received_ticket_agrees_with_an_independent_derivation` |
| `c e traffic` label altered | `dtls13_rest::the_binder_and_the_early_traffic_keys_agree_with_an_independent_computation` |
| no binder prefix after a HelloRetryRequest | `dtls13_rest::a_resumption_after_a_hello_retry_request_binds_the_binder_to_the_retry_transcript` (and two more) |
| replay defence ignored | `dtls13_rest::a_hello_retry_request_ends_early_data_and_a_replayed_client_hello_gets_none` |
| server does not count early data against its limit | `dtls13_rest::the_server_enforces_max_early_data_size_and_retires_epoch_1` |
| epoch 1 never retired | `dtls13_rest::the_server_enforces_max_early_data_size_and_retires_epoch_1` |
| binder not verified | `dtls13_rest::a_bad_binder_is_refused_before_any_state_when_the_cookie_exchange_is_skipped` (and one more) |
| ticket context shared with TLS | `tls13_server_resume::tests::a_dtls_ticket_is_not_a_tls_ticket_and_the_other_way_round` |
| client's `max_early_data_size` bound off by one | `dtls13_rest::the_server_enforces_max_early_data_size_and_retires_epoch_1` |
| client offers early data after a retry | `dtls13_rest::a_hello_retry_request_ends_early_data_and_a_replayed_client_hello_gets_none` |
| server accepts early data after a retry | `dtls13_psk::tests::early_data_is_accepted_only_when_every_condition_holds` |
| server accepts early data for a PSK that is not first | same |
| server ignores the ALPN protocol / the suite of the PSK | same |
| freshness window widened; ticket's size not capped by the policy | same |
| replay defence not asked last | `dtls13_psk::tests::the_replay_defence_has_the_last_word` |
| `pre_shared_key` not required to be last / no modes required | `dtls13_psk::tests::the_offer_must_end_the_extensions_and_come_with_its_modes` |
| `key_share` not required for psk_dhe_ke only | `dtls13_psk::tests::the_client_checks_the_servers_selection` |
| expired ticket still offered; hash not filtered after a retry | `dtls13_psk::tests::the_offer_is_checked_against_the_configuration` |
| ticket age not refreshed for the second ClientHello | `dtls13_rest::psk_resumption_external_psks_and_the_label_prefix` |
| ticket not spent | `dtls13_rest::single_use_tickets_defend_early_data_and_psk_ke_needs_both_sides_to_allow_it` |
| psk_ke taken instead of psk_dhe_ke / without the server's permission | `dtls13_rest::single_use_tickets_defend_early_data_and_psk_ke_needs_both_sides_to_allow_it` and the sweeps |

Survivor (documented): the client's check that `selected_identity` is 0 when the server supplies `early_data` (`psk_first`). The crate's own server
never produces the failing case and no scripted server with early data exists; the rule is unverified by test.

## 4. The association table

| Mutant | Killed by |
|---|---|
| the newcomer is never promoted | `dtls13::association_table_for_epoch_0_client_hellos_on_a_known_address` |
| the newcomer replaces the old association at its first ClientHello | same |
| every ClientHello makes a new engine (no pending reuse) | same |
| no capacity check | same |
| the newcomer is not fed protected datagrams / the old engine is not fed them | same |

## 2. Client certificates and post-handshake authentication

| Mutant | Killed by |
|---|---|
| the client's CertificateVerify signs the server's label | `dtls13_rest::client_authentication_agrees_with_an_independent_transcript_and_key_schedule` (and two more) |
| the client's Certificate is not hashed into its own transcript | same, `dtls13_rest::client_certificates_in_the_main_handshake` |
| the post-handshake Finished leaves the request out of its Handshake Context | same, `dtls13_rest::post_handshake_authentication_with_several_requests_in_flight` |
| the post-handshake Finished is keyed from the wrong secret | same |
| the client answers a request without having offered `post_handshake_auth` | `dtls13_rest::client_authentication_agrees_with_an_independent_transcript_and_key_schedule` |
| an empty Certificate is accepted when authentication is required | `dtls13_rest::client_certificates_in_the_main_handshake` |
| the CertificateVerify is not judged | `dtls13_rest::client_certificates_in_the_main_handshake` |
| the chain is exposed before the Finished verified | `dtls13_rest::client_certificates_in_the_main_handshake` |
| a request context may be used twice | `dtls13_auth::tests::request_contexts_are_unique_and_bounded` |
| the response is matched to a request without looking at the context | `dtls13_auth::tests::a_response_is_matched_by_context_and_must_run_to_its_finished` |
| a CertificateVerify is accepted after an empty Certificate | `dtls13_auth::tests::out_of_order_messages_and_declines_follow_the_mode` |
| another message may interrupt a response | `dtls13_handshake::tests::nothing_may_come_between_the_messages_of_a_response` |

## 5. Connection IDs

| Mutant | Killed by |
|---|---|
| the server installs the two connection IDs the wrong way round | `dtls13::connection_ids_negotiation_new_connection_id_and_request_connection_id` |
| the client does not send with the server's connection ID | same |
| `cid_immediate` does not switch the sending ID | same |
| spare IDs are used last first | same |
| the IDs a side issued are not accepted | same |
| a spare `NewConnectionId` does not fulfil a request | same |
| the receiver ignores the extra IDs | `dtls13::a_receiver_accepts_the_connection_ids_it_issued_and_no_others` and the one above |
| `peek_connection_id` ignores the C bit | `dtls13::connection_ids_negotiation_new_connection_id_and_request_connection_id` |
| `RequestConnectionId` accepted by a side that receives with an empty ID / `NewConnectionId` by one that sends with an empty ID | `dtls13_handshake::tests::connection_id_messages_follow_the_negotiated_directions` |
| no limit on requests; a usage of 2 accepted | same |

## 3. The dual-stack client and server

| Mutant | Killed by |
|---|---|
| a HelloVerifyRequest or a plaintext DTLS 1.2 flight is not taken for DTLS 1.2 | `dtls13_rest::a_dual_stack_client_runs_the_version_the_server_speaks` |
| a ServerHello without `supported_versions` naming 0xfefc is taken for DTLS 1.3 | `dtls13_rest::a_dual_stack_client_with_a_server_that_asks_for_no_cookie` |
| the server always chooses DTLS 1.3 | `dtls13_rest::a_dual_stack_server_serves_whichever_version_the_client_speaks` |
| the ClientHello carries no DTLS 1.2 suites | `dtls13_rest::a_dual_stack_client_runs_the_version_the_server_speaks` |
| the cookie byte is not taken out of the adopted ClientHello | same |
| `extended_master_secret`, `renegotiation_info` or 0xfefd missing from the dual ClientHello | `dtls13_rest::the_dual_client_hello_is_one_message_both_protocols_can_answer` (and the first) |

Survivors (documented): the replay of the datagrams held before the version is known (it is needed only when the first answer is a fragmented ServerHello, which a
lost datagram recovers from by retransmission anyway), and the `tls13_capable` flag that turns on the downgrade sentinel check of the adopted DTLS 1.2 engine (no
peer that sends the sentinel exists in the test set).

## 6. The return routability check

| Mutant | Killed by |
|---|---|
| the answer echoes another cookie | `dtls13::a_scripted_peer_checks_the_return_routability_messages`, `dtls13::return_routability_check_of_rfc_9853` |
| the preferred path answers `path_drop` | same |
| the cookie of an answer is not compared | `dtls13::return_routability_check_of_rfc_9853` |
| an unknown message type is an error | `dtls13::a_scripted_peer_checks_the_return_routability_messages` |
| a known message of the wrong length is accepted | same |
| the timer fires one tick late | `dtls13::return_routability_check_of_rfc_9853` |
| a basic challenge goes on the current path / an enhanced one on the probe queue | same |
| a server answers `rrc` without a negotiated CID, or unasked | same |
| a client offers `rrc` without `connection_id` | same |
| a `path_drop` validates a basic check | same |
| a plaintext record of type 27 is written | `dtls13::a_scripted_peer_checks_the_return_routability_messages` |

## 7. Loss shortcut, idle timer, exporter, peer address (2026-12-13)

Run with `cargo test -p tlskit --test dtls13`; every mutant below failed the named test and was reverted.

| Mutant | Killed by |
|---|---|
| exporter under `tls13 `; another label than `exp master`; a value before the client's Finished; a value kept after a fatal alert | `dtls13::engine_options_dual_stack_psk_zero_rtt_and_client_certificates` |
| no shortcut; a shortcut for every data record; the flight without the ACK | same |
| no idle reset; the threshold `>` or nine times; sent data or received records not counted as traffic | same |
| every record is the newest; newest by sequence number without the epoch | `dtls13::peer_address_update_waits_for_a_return_routability_check` |
| the address moves with the datagram; a response from any source binds; a second change during a check ignored; newer data from the current address does not withdraw | same |
| no three-times limit; the answer to a challenge sent to the current address; no basic check after `path_drop` or after the enhanced timeout; the enhanced check run as a basic one; `confirm` accepts any address | same |
| erratum 8108's bound again the ACK's own epoch after the handshake | `dtls13::a_second_key_update_is_acknowledged_from_the_lower_epoch` |
| no bound after the handshake | `dtls13::ack_message_flights_and_the_retransmission_state_machine` |

Not tested: an idle reset is also held back while a flight is outstanding.

# Mutation record: the DTLS 1.3 handshake engines

2026-12-05, branch `dtls13hs`. One edit at a time in `src/`, `cargo test --test dtls13 -- --skip hostile_` (or `cargo test --lib dtls13_handshake`
for the unit-level rules) run with a 120 s cap, the edit reverted with the original bytes, the tree checked clean afterwards. Result is the
test that failed first.

| Id | Rule (row of `docs/compliance/rfc9147.tsv`) | Mutant | Killed by |
|---|---|---|---|
| M01 | 5.8.3-2 | ten records per transmission becomes eleven | `ack_message_flights_and_the_retransmission_state_machine` |
| M02 | 5.8.1-5, 7.2-1a | a record number in an ACK no longer marks its byte range | hang (the scripted client at a small size never finishes: killed by the 120 s cap) |
| M03 | 7.2-1b | a fully acknowledged flight is not cancelled | `key_update_...`, `post_handshake_messages_...` |
| M04 | 5.8.2 | the timer adds 1000 ms instead of doubling | `ack_message_flights_...` |
| M05 | 5.8.2 | the 60 s cap removed | `ack_message_flights_...` |
| M06 | 4.4-12b | no smaller record size after repeated retransmissions | `path_mtu_record_size_and_the_retransmission_back_off` |
| M07 | 7-7a, 7-7b | the ACK goes in epoch 0 | `ack_message_flights_...`, `path_mtu_...`, `key_update_...` |
| M08 | 7.1-8 | no empty ACK for records without keys | `ack_message_flights_...`, `client_and_server_handshake_engines_...` |
| M09 | 5.1-14c | the three-times datagram cut becomes thirty times | `client_and_server_handshake_engines_over_datagrams` |
| M09b | 5.1-14c | the second three-times check (in `try_out`) becomes thirty times | **survives**: the cut of M09 already keeps every datagram within the limit, so this check is redundant (equivalent mutant, kept as defence in depth) |
| M10 | erratum 8108 | a protected ACK naming a higher epoch is accepted | `ack_message_flights_...` |
| M11 | 7-4 | a dropped fragment is acknowledged | `ack_message_flights_...` |
| M12 | 5.5-4d | a changed retransmitted byte is not an error | `handshake_header_fragmentation_...` |
| M13 | 5.8.1 case 3 | no rate limit on answering a repeated flight | `ack_message_flights_...` |
| M14 | 4.2.1-3 | a retransmission in another epoch | `a_finished_over_the_wrong_transcript_...`, `application_data_before_the_peer_finished_...`, `flight_timer_...` |
| M15 | unauthenticated hello after the ServerHello | a plaintext hello is processed by an established side | `alerts_closure_and_new_associations` |
| M16 | 5.8.2-5a | the timer is the round trip instead of 1.5 times it | `flight_timer_adapts_...`, `ack_message_flights_...` |
| M17 | 5.8.1 case 3 | a repeated ClientHello is not seen as a retransmission | `ack_message_flights_...` |
| M18 | 7.1-1 | no disruption ACK for a message out of order | `ack_message_flights_...` |
| M19 | ACK progress | every ACK is rate limited | `handshake_header_fragmentation_...`, `path_mtu_...`, `independent_peers_...` |
| M20 | 5.9 | the `tls13 ` prefix instead of `dtls13` | `alerts_...`, `ack_message_flights_...`, `independent_peers_...` |
| M21 | 5.1 paragraph 9 | the first ClientHello in the transcript without the `message_hash` type | `application_data_before_...`, `a_finished_over_the_wrong_transcript_...`, `handshake_header_fragmentation_...` |
| M22 | 8-1b | a second KeyUpdate before the first is acknowledged | `key_update_...`, `post_handshake_messages_...` |
| M23 | 8-1b | the switch to the new keys before the ACK | `key_update_with_acknowledgement_and_epoch_switch` |
| M24 | 8-3 | the old receive keys dropped when the new epoch is installed | `key_update_...` |
| M25 | 5.8.1-10a | application data before the Finished delivered at once | `application_data_before_the_peer_finished_...` |
| M26 | 5.10-1a | no new alert for a repeated offending record | `alerts_closure_and_new_associations` |
| M27 | 5.10-2 | a valid close_notify does not end the association | `alerts_closure_and_new_associations` |
| M28 | 5.10 | a plaintext alert ends an established association | `alerts_closure_and_new_associations` |
| M29 | 8-1a, 5.8.1-9 | no ACK of a handshake record after the handshake | `path_mtu_...`, `key_update_...`, `ack_message_flights_...` |
| M30 | 8-6c | update_requested not ignored at the epoch limit | unit test `a_key_update_at_the_epoch_limit_is_refused_and_update_requested_ignored` |
| M31 | erratum 8066 | the client accepts a non-empty legacy_session_id_echo | `a_finished_over_the_wrong_transcript_...` |
| M32 | 5.1-16 | a second HelloRetryRequest accepted | `cookie_exchange_...` |
| M33 | 5.1 | a HelloRetryRequest that changes nothing accepted | `cookie_exchange_...` |
| M34 | 5.3-3d | a non-empty legacy_cookie accepted | `cookie_exchange_...` |
| M35 | 5.1 paragraph 12 | the cookie of the previous period refused | `cookie_exchange_...` |
| M36 | 11-4a | the address left out of the cookie MAC | `cookie_exchange_...` |
| M37 | 5.1-15 | any cookie accepted | `cookie_exchange_...` |
| M38 | 5.4 | the client's Finished not checked | `a_finished_over_the_wrong_transcript_...` |
| M39 | 5.8.1-9 | removing the explicit ACK request of the Finished | **survived in the first run**: `process` asks for the same ACK; the redundant call was removed, M29 mutates the one that is left |
| M40 | 5.8.1-9 | the epoch-2 receive keys not retired after the hold time | `ack_message_flights_...` |
| M41 | 5.1 paragraph 12 | the previous secret never verifies | `cookie_exchange_...` |
| M42 | 5.3-3a | the client's legacy_version {254,255} | `cookie_exchange_...`, `flight_timer_...`, `key_update_...` |
| M43 | 5.1-7 | a non-empty legacy_cookie from the client | `path_mtu_...`, `client_and_server_handshake_engines_...`, `post_handshake_...` |
| M44 | 5.4 | the client does not check the ServerHello version | `a_finished_over_the_wrong_transcript_...` |
| M45 | hygiene | the client keeps its epoch-2 sending keys after the final ACK | **survives**: nothing observable (the keys are never used again); the receive side is retired in the same place |
| M46 | 4.5.3-1b | no automatic KeyUpdate near the usage limit | unit test `the_engine_starts_a_key_update_near_the_usage_limit` |
| M47 | 8-6a | the epoch limit not checked before a KeyUpdate | unit test `a_key_update_at_the_epoch_limit_is_refused_and_update_requested_ignored` |

Found by the tests while writing them (fixed before the mutation runs): the whole datagram was opened before its first record could install keys
(an extra round trip per handshake); an ACK that named something new was rate limited like an empty one (a flight of dozens of records took
seconds); a forged plaintext ClientHello with the next message_seq ended an established association; the three-times limit blocked the whole first
datagram instead of cutting it, so a cookie-less server sent nothing until the client spoke again.

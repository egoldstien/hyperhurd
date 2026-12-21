# audit-dtls: the mutation audit of the DTLS 1.2 client engine

Scope: `src/dtls.rs` in full, the DTLS parts of `src/tls12.rs` (`new_dtls`, `dtls_client_hello`, `split_message`,
`frame_message`, `wire_version`, the ServerHello checks the DTLS tests reach), and spot checks of `src/dtls_frag.rs`,
`src/dtls_timer.rs`, `src/dtls_cookie.rs` and `src/record_dtls.rs`. The engine was merged with one mutant tried (the
author's run was killed); this is the audit. The engine is described in `docs/notes/dtls.md`. The new tests are in
`tests/audit_dtls.rs`.

## Method

One mutant at a time: an exact-text edit of one source file, then only the single relevant test binary
(`cargo test --test dtls` for `src/dtls.rs` and `src/tls12.rs`; `dtls_frag`, `dtls_timer`, `dtls_cookie` or `record`
for those modules) in its own `CARGO_TARGET_DIR`, 120 s per mutant (a mutant that hangs the test, for instance by
looping on the cookie exchange forever, is counted as killed and marked `hangs`), the file restored with `git checkout`
and `git diff src` checked empty before the next. The survivors were then analysed: each is either killed by a new test
in `tests/audit_dtls.rs` (the survivors were run again against `cargo test --test audit_dtls`) or argued equivalent.
The mutants are written down as old text and new text, so the run can be repeated by hand.

Result: 278 mutants. 188 killed by the existing tests, 11 killed by hanging, 38 survived and were killed by new
tests, 41 equivalent (reasons in the table). One mutant did not compile (a lint in the mutated code) and was
replaced by a reformulated mutant that does (`hs_est_return_removed`, killed). The existing `tests/dtls.rs` tests did
not cover: the two holds' limits (16), the packing boundary of a flight, a repeated or empty-cookie HelloVerifyRequest,
the timer reset at a HelloVerifyRequest, the fatal and silent cases for authenticated and unauthenticated handshake
records, data and handshake records after `close`, records after a record that ends the association, and the TLS
engine's refusal of a fragmented message and of a non-null compression method (the latter is not covered by
`tests/tls12.rs` either; its mutant was killed only by the new DTLS-mode test).

## New tests (`tests/audit_dtls.rs`)

| Test | Kills |
|---|---|
| `hold_limits_are_sixteen` | `future_le`, `early_le`, `hold_limit_*` boundaries, `app_early_nolimit` |
| `close_is_refused_while_closing_and_after` | `close_no_closing_phase` |
| `flight_packing_fills_the_datagram_exactly` | `emit_ge`, `emit_len_m1` |
| `timer_calls_on_a_finished_client_do_nothing` | `timeout_ignores_closed` |
| `nothing_is_read_after_a_held_datagram_ends_the_association`, `records_after_an_ending_record_are_not_read` | `dgram_loop_closed_noreturn`, `proc_nobreak_closed` |
| `junk_in_the_wrong_phase_does_not_use_up_the_hold` | `proc_future_any_phase` |
| `unparsable_handshake_records_by_epoch` | `hs_parse_err_ignored`, `hs_parse_err_always`, `fail_default` |
| `a_fragment_that_reassembly_refuses_is_fatal_when_authenticated` | `acc_err_ignored`, `fail_toolong` |
| `after_close_only_data_is_read_and_handshake_records_mean_nothing` | `hs_est_only`, `hs_est_return_removed`, `app_est_only` |
| `hello_verify_request_handling` | `hvr_recv_gt0`, `hvr_samecookie_nodup`, `hvr_unsupported_map`, `hvr_timer_complete_false`, `hvr_timer_new_false` |
| `a_repeated_hello_verify_request_after_the_server_replied_is_a_repeat` | `stale_replied`, `stale_len_or`, `stale_complete_true` |
| `change_cipher_spec_bodies_and_forged_data` | `ccs_data_nocheck` |
| `fragment_codec_and_reassembler_boundaries`, `retransmission_timer_boundaries`, `record_receiver_accepts_a_full_plaintext_record_and_no_more`, `retiring_epochs_keeps_the_named_epoch_and_the_newest` | `frag_encode_pastlen`, `frag_stale_dist`, `frag_buffered_cap`, `tm_dup_interval`, `tm_sending_deadline`, `rd_overflow_limit`, `rd_retire_tx`, `rd_retire_rx` |
| `tls12_engine_in_dtls_mode_takes_whole_messages_and_one_hello_per_server_hello`, `the_tls12_engine_in_dtls_mode_checks_the_server_hello_it_is_given` | `t12_ch_state_check`, `t12_split_frag_and`, `t12_split_frag_len`, `t12_compression_ok` |
| `dtls_engine_survives_corruption`, `hostile_datagrams_are_dropped_or_fail_closed` | the sweep (below) |

## The corruption sweep

`dtls_engine_survives_corruption` records a valid handshake with the scripted server (ECDHE-ECDSA/RSA AES-GCM and
ChaCha20-Poly1305 over X25519, PMTU 400 with one cookie round and PMTU 1200 with two) and replays the server's
datagrams to a fresh client built with the same seed. Every call is under `catch_unwind`. Cases per datagram: truncated
at every length; every bit of the first 40 octets and one random bit of each later octet flipped; every octet of the
first 30 set to 0x00 and 0xff; duplicated in place (must still complete); dropped; swapped with its successor; moved to
the end; spliced with random octets; replaced by random octets. Also the whole script twice (must complete), reversed
and shuffled. Invariants: no panic; no datagram over the PMTU; after an error the client is closed, `is_established` is
false, `send_application_data` and `close` fail, `next_deadline` is `None`, further datagrams and timeouts are accepted
without output or event, and at most one alert record was sent in the whole run; `HandshakeComplete` never follows an
error; a damaged or truncated Finished record never completes the handshake. `hostile_datagrams_are_dropped_or_fail_closed`
feeds random octets, valid record headers over random bodies of every content type and epoch, and handshake fragments
declaring the largest message, alone and in the middle of the valid stream.

Mutants of the engine that the sweep must catch (run against `cargo test --test audit_dtls -- dtls_engine_survives_corruption
hostile_datagrams`): `fail` not ending the association (killed), an indexing panic on short datagrams (killed), a double
alert (killed), the client `Established` after an error (killed). A fifth (an unparsable epoch-0 handshake record made
fatal) survives the sweep, which tolerates an error, and is killed by `unparsable_handshake_records_by_epoch`.

## Notes found while auditing (no source change was needed)

- `docs/notes/dtls.md` did not exist although `src/dtls.rs` points at it; it is written now.
- After the record layer's version policy (commit `ed0040f`) plaintext application data is refused by the receiver,
  which made one guard in `on_application_data` redundant (`app_early_epoch_ge0`); it is kept as defence in depth.
- `HOLD_LIMIT` (16) and the fixed `MIN_PMTU` are policy of this crate, not of the RFC; the tests pin them.

## The table

Baseline = the existing tests. `hangs` = the mutant makes the run exceed 120 s (a loop that never completes), counted
as killed. `new test` = survived the existing tests and is killed by the test named.

| Mutant | File | Change | Result |
|---|---|---|---|
| pmtu_lt_le | dtls.rs | `config.pmtu < MIN_PMTU` -> `config.pmtu <= MIN_PMTU` | killed by `path_mtu_and_record_size` |
| minpmtu_24 | dtls.rs | `DTLS_HEADER_LEN + 24 + dtls_frag` -> `DTLS_HEADER_LEN + 23 + dtls_frag` | killed by `path_mtu_and_record_size` |
| minpmtu_plus1 | dtls.rs | `dtls_frag::HEADER_LEN + 1;` -> `dtls_frag::HEADER_LEN;` | killed by `path_mtu_and_record_size` |
| hold_limit_1 | dtls.rs | `const HOLD_LIMIT: usize = 16;` -> `const HOLD_LIMIT: usize = 1;` | killed by `epoch_and_replay_discipline` |
| hold_limit_0 | dtls.rs | `const HOLD_LIMIT: usize = 16;` -> `const HOLD_LIMIT: usize = 0;` | killed by `application_data_both_ways_replay_rejected, finished_and_authenticator_failures, alerts_over_datagrams` |
| future_le | dtls.rs | `self.future.len() < HOLD_LIMIT` -> `self.future.len() <= HOLD_LIMIT` | survived `dtls`; new test: `hold_limits_are_sixteen` |
| early_le | dtls.rs | `self.early.len() < HOLD_LIMIT` -> `self.early.len() <= HOLD_LIMIT` | survived `dtls`; new test: `hold_limits_are_sixteen` |
| hello_seq_init1 | dtls.rs | `hello_seq: 0,` -> `hello_seq: 1,` | killed by `offer_is_aead_only_without_compression, dtls13_is_a_later_decision, dtls10_is_not_offered` |
| hello_seq_inc2 | dtls.rs | `self.hello_seq = self.hello_seq.wrappin...` -> `self.hello_seq = self.hello_seq.wrappin...` | killed by `client_handshake_with_cookie, handshake_message_format_and_reassembly` |
| hello_seq_noinc | dtls.rs | `self.hello_seq = self.hello_seq.wrappin...` -> `` | killed by `client_handshake_with_cookie, handshake_message_format_and_reassembly` |
| established_ne | dtls.rs | `self.phase == Phase::Established }` -> `self.phase != Phase::Established }` | killed by `handshake_message_format_and_reassembly, duplicated_and_reordered_datagrams, every_datagram_lost_in_turn_is_recovered` |
| closed_only_dead | dtls.rs | `matches!(self.phase, Phase::Closed \| P...` -> `matches!(self.phase, Phase::Dead)` | killed by `alerts_over_datagrams` |
| closed_only_closed | dtls.rs | `matches!(self.phase, Phase::Closed \| P...` -> `matches!(self.phase, Phase::Closed)` | killed by `handshake_timeout_fails_cleanly, retransmission_with_caller_clock, alerts_over_datagrams` |
| deadline_ignores_closed | dtls.rs | `if self.is_closed() { None } else {` -> `if false { None } else {` | killed by `alerts_over_datagrams` |
| timeout_ignores_closed | dtls.rs | `if self.is_closed() { return Ok(()); } ...` -> `if false { return Ok(()); } let action ...` | survived `dtls`; new test: `timer_calls_on_a_finished_client_do_nothing` |
| timeout_no_fail | dtls.rs | `Err(e) => Err(self.fail(e)), } } /// Co...` -> `Err(e) => Err(e), } } /// Consumes` | killed by `handshake_timeout_fails_cleanly, retransmission_with_caller_clock` |
| dgram_ignores_closed | dtls.rs | `if self.is_closed() { return Ok(()); } ...` -> `if false { return Ok(()); } let mut work` | killed by `retransmission_with_caller_clock` |
| dgram_keep_peer_dup | dtls.rs | `self.peer_duplicate = false; while let` -> `while let` | equivalent: `peer_duplicate` is consumed (`take`) at the end of every call that does not end the association, and a closed client returns before reading it: the flag is never stale. |
| dgram_fail_noalert | dtls.rs | `if let Err(e) = self.process(now_ms, &d...` -> `if let Err(e) = self.process(now_ms, &d...` | killed by `alerts_over_datagrams, finished_and_authenticator_failures, dtls13_is_a_later_decision` |
| dgram_loop_closed_noreturn | dtls.rs | `if self.is_closed() { return Ok(()); } ...` -> `if core::mem::take(&mut self.epoch_adva...` | survived `dtls`; new test: `nothing_is_read_after_a_held_datagram_ends_the_association` |
| dgram_no_future_replay | dtls.rs | `work.extend(self.future.drain(..));` -> `` | killed by `application_data_both_ways_replay_rejected, finished_and_authenticator_failures, alerts_over_datagrams` |
| dgram_epoch_adv_nontake | dtls.rs | `if core::mem::take(&mut self.epoch_adva...` -> `if self.epoch_advanced {` | equivalent: `epoch_advanced` is only read to drain `future`, which is filled only in the phase before the change and is empty afterwards: leaving the flag set re-drains an empty queue. |
| dgram_no_peerdup_event | dtls.rs | `if core::mem::take(&mut self.peer_dupli...` -> `if false && core::mem::take(&mut self.p...` | killed by `epoch_and_replay_discipline, retransmission_with_caller_clock` |
| dgram_peerdup_nofail | dtls.rs | `if let Err(e) = self.run_action(now_ms,...` -> `self.run_action(now_ms, action)?;` | equivalent: a `PeerDuplicate` event yields `Retransmit` or `None`, never `Fail`; only `handle_timeout` can fail the budget. |
| dgram_peerdup_event_new | dtls.rs | `dtls_timer::Event::PeerDuplicate);` -> `dtls_timer::Event::FlightSent { last: f...` | killed by `epoch_and_replay_discipline, retransmission_with_caller_clock` |
| app_phase_eq | dtls.rs | `if self.phase != Phase::Established { r...` -> `if self.phase == Phase::Established { r...` | killed by `application_data_both_ways_replay_rejected, handshake_timeout_fails_cleanly, finished_and_authenticator_failures` |
| app_epoch0 | dtls.rs | `let epoch = self.tx.current_epoch(); le...` -> `let epoch = 0; let mut datagram = Vec::...` | killed by `application_data_both_ways_replay_rejected, path_mtu_and_record_size, epoch_and_replay_discipline` |
| app_type_handshake | dtls.rs | `write(epoch, ContentType::ApplicationDa...` -> `write(epoch, ContentType::Handshake, da...` | killed by `application_data_both_ways_replay_rejected, epoch_and_replay_discipline` |
| app_no_push | dtls.rs | `self.out.push_back(datagram); Ok(()) } ...` -> `Ok(()) } /// Closes` | killed by `application_data_both_ways_replay_rejected, path_mtu_and_record_size, epoch_and_replay_discipline` |
| close_allow_closing | dtls.rs | `matches!(self.phase, Phase::Closing \| ...` -> `matches!(self.phase, Phase::Closed \| P...` | equivalent: a second `close` while closing is refused by the TLS engine itself (`Handshake::close` fails once closing), so the client's own check is a second guard for the same condition. |
| close_no_closing_phase | dtls.rs | `self.phase = Phase::Closing; self.apply...` -> `self.apply(0, outs)` | survived `dtls`; new test: `close_is_refused_while_closing_and_after` |
| close_no_apply | dtls.rs | `self.phase = Phase::Closing; self.apply...` -> `self.phase = Phase::Closing; let _ = ou...` | killed by `alerts_over_datagrams` |
| hello_cookie_empty | dtls.rs | `.dtls_client_hello(self.cookie.cookie()...` -> `.dtls_client_hello(&[], self.hello_seq)...` | killed (hangs, stopped at the 120 s limit) |
| hello_seq_zero | dtls.rs | `.dtls_client_hello(self.cookie.cookie()...` -> `.dtls_client_hello(self.cookie.cookie()...` | killed by `client_handshake_with_cookie, handshake_message_format_and_reassembly` |
| hello_epoch1 | dtls.rs | `self.push_message(&mut flight, 0, &mess...` -> `self.push_message(&mut flight, 1, &mess...` | killed by `path_mtu_and_record_size, duplicated_and_reordered_datagrams, finished_and_authenticator_failures` |
| push_max_plus1 | dtls.rs | `dtls_frag::fragment_message(f.msg_type,...` -> `dtls_frag::fragment_message(f.msg_type,...` | killed by `path_mtu_and_record_size, handshake_message_format_and_reassembly` |
| push_max_minus1 | dtls.rs | `dtls_frag::fragment_message(f.msg_type,...` -> `dtls_frag::fragment_message(f.msg_type,...` | killed by `path_mtu_and_record_size` |
| push_seq_zero | dtls.rs | `dtls_frag::fragment_message(f.msg_type,...` -> `dtls_frag::fragment_message(f.msg_type,...` | killed by `dtls13_is_a_later_decision, epoch_and_replay_discipline, every_datagram_lost_in_turn_is_recovered` |
| push_ct_appdata | dtls.rs | `content_type: ContentType::Handshake, d...` -> `content_type: ContentType::ApplicationD...` | killed (hangs, stopped at the 120 s limit) |
| sendflight_last_true | dtls.rs | `dtls_timer::Event::FlightSent { last: f...` -> `dtls_timer::Event::FlightSent { last: t...` | killed by `retransmission_with_caller_clock, handshake_timeout_fails_cleanly, random_loss_duplication_and_reordering` |
| sendflight_no_emit | dtls.rs | `self.flight = flight; self.emit_flight(...` -> `self.flight = flight;` | killed (hangs, stopped at the 120 s limit) |
| sendflight_no_timer | dtls.rs | `let action = self .timer .handle_event(...` -> `let _ = now_ms; Ok(()) }` | killed by `handshake_timeout_fails_cleanly, retransmission_with_caller_clock, random_loss_duplication_and_reordering` |
| emit_ge | dtls.rs | `datagram.len() + len > self.pmtu` -> `datagram.len() + len >= self.pmtu` | survived `dtls`; new test: `flight_packing_fills_the_datagram_exactly` |
| emit_nolen | dtls.rs | `datagram.len() + len > self.pmtu` -> `datagram.len() > self.pmtu` | killed by `handshake_message_format_and_reassembly, path_mtu_and_record_size` |
| emit_len_m1 | dtls.rs | `datagram.len() + len > self.pmtu` -> `datagram.len() + len + 1 > self.pmtu` | survived `dtls`; new test: `flight_packing_fills_the_datagram_exactly` |
| emit_pack_none | dtls.rs | `if !datagram.is_empty() && datagram.len...` -> `if !datagram.is_empty() {` | killed by `path_mtu_and_record_size` |
| emit_pack_always | dtls.rs | `if !datagram.is_empty() && datagram.len...` -> `if false {` | killed by `handshake_message_format_and_reassembly, path_mtu_and_record_size` |
| emit_empty_ok | dtls.rs | `if !datagram.is_empty() && datagram.len...` -> `if datagram.len()` | equivalent: every record of a flight is at most `pmtu` by construction (`max_plaintext_len`), so the first record never trips the test and no empty datagram is queued. |
| emit_tail_nocheck | dtls.rs | `if !datagram.is_empty() { self.out.push...` -> `self.out.push_back(datagram); self.flig...` | equivalent: `emit_flight` is only called with a non-empty flight (flight 5 or a ClientHello); the final datagram is never empty. |
| emit_tail_none | dtls.rs | `if !datagram.is_empty() { self.out.push...` -> `self.flight = flight;` | killed (hangs, stopped at the 120 s limit) |
| emit_flight_lost | dtls.rs | `self.flight = flight; result }` -> `result }` | killed by `handshake_timeout_fails_cleanly, epoch_and_replay_discipline, every_datagram_lost_in_turn_is_recovered` |
| emit_ignore_reclen_err | dtls.rs | `Err(e) => { result = Err(e); break; } }...` -> `Err(_) => continue, }; if !datagram` | equivalent: `record_len` fails only for an epoch that was retired; epoch 0 is retired at `Established`, which also clears the flight, so no error is reachable. |
| emit_ignore_write_err | dtls.rs | `{ result = Err(e); break; } } if !datag...` -> `{ let _ = e; } } if !datagram` | equivalent: `write` fails for an oversize record, an empty fragment or a sequence number past 2^48; none is reachable (records are cut to the PMTU, fragments have a 12-octet header, 2^48 records are not sent). |
| emit_epoch0 | dtls.rs | `.write(item.epoch, item.content_type, &...` -> `.write(0, item.content_type, &item.data...` | killed by `retransmission_with_caller_clock, handshake_message_format_and_reassembly` |
| act_retransmit_noop | dtls.rs | `Action::Retransmit => { self.emit_fligh...` -> `Action::Retransmit => {` | killed by `retransmission_with_caller_clock, epoch_and_replay_discipline, every_datagram_lost_in_turn_is_recovered` |
| act_retransmit_nobackoff | dtls.rs | `let again = self .timer .handle_event(n...` -> `` | killed by `retransmission_with_caller_clock, handshake_timeout_fails_cleanly, random_loss_duplication_and_reordering` |
| act_retransmit_last | dtls.rs | `.handle_event(now_ms, dtls_timer::Event...` -> `.handle_event(now_ms, dtls_timer::Event...` | equivalent: the `last` flag of `FlightSent` is read only for the first transmission of a flight (`dtls_timer` documents it); a retransmission is in state SENDING, which ignores it. |
| act_fail_ok | dtls.rs | `Action::Fail => Err(Error::Invalid("han...` -> `Action::Fail => Ok(()),` | killed by `retransmission_with_caller_clock, handshake_timeout_fails_cleanly` |
| act_fail_other | dtls.rs | `Action::Fail => Err(Error::Invalid("han...` -> `Action::Fail => Err(Error::Alert(Alert:...` | killed by `retransmission_with_caller_clock, handshake_timeout_fails_cleanly` |
| act_none_fail | dtls.rs | `Action::None \| Action::Done \| Action:...` -> `Action::None \| Action::Done => Ok(()),...` | equivalent: `Action::Release` is produced only for the sender of the last flight (the server role); the client never sends a last flight. |
| proc_future_phase_ne | dtls.rs | `&& self.phase == Phase::AwaitChangeCiph...` -> `&& self.phase != Phase::AwaitChangeCiph...` | killed by `alerts_over_datagrams, finished_and_authenticator_failures, application_data_both_ways_replay_rejected` |
| proc_future_never | dtls.rs | `opened.discarded.contains(&DiscardReaso...` -> `false && self.future.len() < HOLD_LIMIT` | killed by `application_data_both_ways_replay_rejected, finished_and_authenticator_failures, alerts_over_datagrams` |
| proc_future_any_phase | dtls.rs | `&& self.phase == Phase::AwaitChangeCiph...` -> `{` | survived `dtls`; new test: `junk_in_the_wrong_phase_does_not_use_up_the_hold` |
| proc_nobreak_closed | dtls.rs | `self.on_record(now_ms, record)?; if sel...` -> `self.on_record(now_ms, record)?;` | survived `dtls`; new test: `records_after_an_ending_record_are_not_read` |
| rec_ccs_ignored | dtls.rs | `ContentType::ChangeCipherSpec => self.o...` -> `ContentType::ChangeCipherSpec => Ok(()),` | killed by `epoch_and_replay_discipline, application_data_both_ways_replay_rejected, finished_and_authenticator_failures` |
| rec_alert_ignored | dtls.rs | `ContentType::Alert => self.on_alert(now...` -> `ContentType::Alert => Ok(()),` | killed by `alerts_over_datagrams` |
| rec_app_ignored | dtls.rs | `self.on_application_data(record); Ok(())` -> `Ok(())` | killed by `application_data_both_ways_replay_rejected, alerts_over_datagrams, epoch_and_replay_discipline` |
| hs_auth_ge0 | dtls.rs | `let authenticated = record.epoch > 0;` -> `let authenticated = record.epoch >= 0;` | killed (hangs, stopped at the 120 s limit) |
| hs_auth_false | dtls.rs | `let authenticated = record.epoch > 0;` -> `let authenticated = false;` | killed by `random_loss_duplication_and_reordering, alerts_over_datagrams, every_datagram_lost_in_turn_is_recovered` |
| hs_parse_err_ignored | dtls.rs | `Err(e) if authenticated => return Err(e...` -> `Err(_) => return Ok(()),` | survived `dtls`; new test: `unparsable_handshake_records_by_epoch` |
| hs_parse_err_always | dtls.rs | `Err(e) if authenticated => return Err(e...` -> `Err(e) => return Err(e),` | survived `dtls`; new test: `unparsable_handshake_records_by_epoch` |
| hs_est_only | dtls.rs | `if matches!(self.phase, Phase::Establis...` -> `if matches!(self.phase, Phase::Establis...` | survived `dtls`; new test: `after_close_only_data_is_read_and_handshake_records_mean_nothing` |
| hs_est_never | dtls.rs | `if matches!(self.phase, Phase::Establis...` -> `if matches!(self.phase, Phase::Closing)...` | killed by `alerts_over_datagrams` |
| hs_est_hr_or | dtls.rs | `f.msg_type == handshake_type::HELLO_REQ...` -> `f.msg_type == handshake_type::HELLO_REQ...` | killed by `retransmission_with_caller_clock` |
| hs_est_hr_noauth | dtls.rs | `f.msg_type == handshake_type::HELLO_REQ...` -> `f.msg_type == handshake_type::HELLO_REQ...` | equivalent: in `Established` and `Closing` epoch 0 is retired, so every handshake record read there is authenticated (epoch 1); the `authenticated` test is redundant. |
| hs_est_hr_neq | dtls.rs | `if f.msg_type == handshake_type::HELLO_...` -> `if f.msg_type != handshake_type::HELLO_...` | killed by `retransmission_with_caller_clock, alerts_over_datagrams` |
| hs_est_noapply | dtls.rs | `let outs = self.engine.handle_handshake...` -> `let _ = self.engine.handle_handshake(&m...` | killed by `alerts_over_datagrams` |
| hs_est_return_removed | dtls.rs | `} return Ok(()); } for f in fragments {` -> `} } for f in fragments {` | survived `dtls`; new test: `after_close_only_data_is_read_and_handshake_records_mean_nothing` |
| hs_hr_continue_removed | dtls.rs | `if f.msg_type == handshake_type::HELLO_...` -> `` | killed by `alerts_over_datagrams` |
| hs_finished_eq | dtls.rs | `let finished = f.msg_type == handshake_...` -> `let finished = f.msg_type != handshake_...` | killed (hangs, stopped at the 120 s limit) |
| hs_finished_auth_eq | dtls.rs | `if finished != authenticated {` -> `if finished == authenticated {` | killed (hangs, stopped at the 120 s limit) |
| hs_finished_auth_ignore | dtls.rs | `if authenticated { return Err(Error::Al...` -> `continue; // a plaintext` | killed by `epoch_and_replay_discipline` |
| hs_finished_unauth_err | dtls.rs | `if authenticated { return Err(Error::Al...` -> `return Err(Error::Alert(Alert::Unexpect...` | killed by `epoch_and_replay_discipline` |
| hs_finished_alert_decode | dtls.rs | `return Err(Error::Alert(Alert::Unexpect...` -> `return Err(Error::Alert(Alert::DecodeEr...` | killed by `epoch_and_replay_discipline` |
| stale_off0 | dtls.rs | `let complete = f.fragment_offset == 0 &...` -> `let complete = f.fragment_offset != 0 &...` | killed by `random_loss_duplication_and_reordering, client_handshake_with_cookie` |
| stale_len_or | dtls.rs | `let complete = f.fragment_offset == 0 &...` -> `let complete = f.fragment_offset == 0 \...` | survived `dtls`; new test: `a_repeated_hello_verify_request_after_the_server_replied_is_a_repeat` |
| stale_complete_true | dtls.rs | `let complete = f.fragment_offset == 0 &...` -> `let complete = true;` | survived `dtls`; new test: `a_repeated_hello_verify_request_after_the_server_replied_is_a_repeat` |
| stale_hvr_type | dtls.rs | `if f.msg_type == HELLO_VERIFY_REQUEST &...` -> `if f.msg_type != HELLO_VERIFY_REQUEST &...` | killed by `random_loss_duplication_and_reordering, client_handshake_with_cookie` |
| stale_phase | dtls.rs | `&& self.phase == Phase::Hello && !self....` -> `&& !self.server_replied { // A later` | equivalent: the phase leaves `Hello` only when flight 5 is built, which needs a ServerHelloDone, so `server_replied` is true in every other phase: `phase == Hello` is implied by `!server_replied`. |
| stale_replied | dtls.rs | `&& self.phase == Phase::Hello && !self....` -> `&& self.phase == Phase::Hello { // A la...` | survived `dtls`; new test: `a_repeated_hello_verify_request_after_the_server_replied_is_a_repeat` |
| stale_nodup | dtls.rs | `} else { self.peer_duplicate = true; } ...` -> `} else { } } Err(e) if authenticated` | killed by `epoch_and_replay_discipline, retransmission_with_caller_clock` |
| stale_hvr_nocall | dtls.rs | `self.on_hello_verify_request(now_ms, f....` -> `} else {` | killed by `random_loss_duplication_and_reordering, client_handshake_with_cookie` |
| acc_err_ignored | dtls.rs | `Err(e) if authenticated => return Err(e...` -> `Ok(Accepted::Buffered` | survived `dtls`; new test: `a_fragment_that_reassembly_refuses_is_fatal_when_authenticated` |
| acc_err_always | dtls.rs | `Err(e) if authenticated => return Err(e...` -> `Err(e) => return Err(e), Ok(Accepted::B...` | killed by `epoch_and_replay_discipline` |
| pop_break_removed | dtls.rs | `self.on_message(now_ms, &message)?; if ...` -> `self.on_message(now_ms, &message)?;` | equivalent: `on_message` ends the association only by returning an error (which `?` propagates) or in `Established`/`Closed` paths that are not reachable from a handshake message: `is_closed` is false after `Ok`. |
| msg_hvr_phase_eq | dtls.rs | `if self.phase != Phase::Hello \|\| self...` -> `if self.phase != Phase::Hello && self.s...` | killed by `client_handshake_with_cookie` |
| msg_hvr_nophase | dtls.rs | `if self.phase != Phase::Hello \|\| self...` -> `if self.server_replied {` | equivalent: as `stale_phase`: `server_replied` is true whenever the phase is not `Hello`. |
| msg_hvr_noreplied | dtls.rs | `if self.phase != Phase::Hello \|\| self...` -> `if self.phase != Phase::Hello {` | killed by `client_handshake_with_cookie` |
| msg_hvr_alert_decode | dtls.rs | `if self.phase != Phase::Hello \|\| self...` -> `if self.phase != Phase::Hello \|\| self...` | killed by `client_handshake_with_cookie` |
| msg_replied_unset | dtls.rs | `self.server_replied = true; self.cookie...` -> `self.cookie.server_replied();` | killed by `client_handshake_with_cookie` |
| msg_cookie_replied_unset | dtls.rs | `self.server_replied = true; self.cookie...` -> `self.server_replied = true;` | equivalent: `CookieExchange::replied` only guards `on_hello_verify_request`, which the engine already refuses through its own `server_replied` at both call sites. |
| msg_form_seq0 | dtls.rs | `dtls_frag::transcript_form(message.msg_...` -> `dtls_frag::transcript_form(message.msg_...` | killed by `retransmission_with_caller_clock, random_loss_duplication_and_reordering, application_data_both_ways_replay_rejected` |
| msg_shd_complete_false | dtls.rs | `handshake_type::SERVER_HELLO_DONE => { ...` -> `handshake_type::SERVER_HELLO_DONE => { ...` | killed by `retransmission_with_caller_clock` |
| msg_shd_new_false | dtls.rs | `handshake_type::SERVER_HELLO_DONE => { ...` -> `handshake_type::SERVER_HELLO_DONE => { ...` | killed by `epoch_and_replay_discipline, retransmission_with_caller_clock` |
| msg_shd_last_true | dtls.rs | `complete: true, new: true, last: false,...` -> `complete: true, new: true, last: true, ...` | killed by `random_loss_duplication_and_reordering, handshake_timeout_fails_cleanly, retransmission_with_caller_clock` |
| msg_shd_arm_removed | dtls.rs | `handshake_type::SERVER_HELLO_DONE => { ...` -> `handshake_type::CERTIFICATE_REQUEST => ...` | killed by `retransmission_with_caller_clock` |
| msg_fin_last_false | dtls.rs | `complete: true, new: true, last: true,` -> `complete: true, new: true, last: false,` | equivalent: after the server's Finished the timer is in FINISHED (`last`) or PREPARING (not `last`); in both there is no deadline and no duplicate can trigger a retransmission, and the client is `Established`. |
| msg_fin_new_false | dtls.rs | `complete: true, new: true, last: true,` -> `complete: true, new: false, last: true,` | killed by `retransmission_with_caller_clock` |
| msg_fin_arm_removed | dtls.rs | `handshake_type::FINISHED => { let action` -> `handshake_type::CERTIFICATE_REQUEST => ...` | killed by `retransmission_with_caller_clock` |
| msg_apply_removed | dtls.rs | `_ => {} } self.apply(now_ms, outs) } fn...` -> `_ => {} } let _ = outs; Ok(()) } fn on_...` | killed by `random_loss_duplication_and_reordering, finished_and_authenticator_failures, epoch_and_replay_discipline` |
| hvr_recv_gt0 | dtls.rs | `if self.cookie.received() > 0` -> `if self.cookie.received() >= 0` | survived `dtls`; new test: `hello_verify_request_handling` |
| hvr_recv_gt1 | dtls.rs | `if self.cookie.received() > 0` -> `if self.cookie.received() > 1` | killed by `client_handshake_with_cookie` |
| hvr_samecookie_ne | dtls.rs | `is_ok_and(\|h\| h.cookie == self.cookie...` -> `is_ok_and(\|h\| h.cookie != self.cookie...` | killed by `random_loss_duplication_and_reordering, client_handshake_with_cookie` |
| hvr_samecookie_nodup | dtls.rs | `self.peer_duplicate = true; return Ok((...` -> `return Ok(()); } if let Err(e) = self.c...` | survived `dtls`; new test: `hello_verify_request_handling` |
| hvr_samecookie_noreturn | dtls.rs | `self.peer_duplicate = true; return Ok((...` -> `self.peer_duplicate = true; } if let Er...` | killed by `client_handshake_with_cookie` |
| hvr_unsupported_map | dtls.rs | `Error::Unsupported(_) => Error::Alert(A...` -> `other => other,` | survived `dtls`; new test: `hello_verify_request_handling` |
| hvr_map_alert | dtls.rs | `Error::Unsupported(_) => Error::Alert(A...` -> `Error::Unsupported(_) => Error::Alert(A...` | killed by `client_handshake_with_cookie` |
| hvr_no_cookie_call | dtls.rs | `if let Err(e) = self.cookie.on_hello_ve...` -> `if let Err(e) = Ok::<(), Error>(()) {` | killed (hangs, stopped at the 120 s limit) |
| hvr_timer_complete_false | dtls.rs | `dtls_timer::Event::PeerFlightReceived {...` -> `dtls_timer::Event::PeerFlightReceived {...` | survived `dtls`; new test: `hello_verify_request_handling` |
| hvr_timer_new_false | dtls.rs | `dtls_timer::Event::PeerFlightReceived {...` -> `dtls_timer::Event::PeerFlightReceived {...` | survived `dtls`; new test: `hello_verify_request_handling` |
| hvr_timer_run_dropped | dtls.rs | `self.run_action(now_ms, action)?; self....` -> `let _ = action; self.hello_seq` | equivalent: the action returned for `PeerFlightReceived` is `None`; `Retransmit` and `Fail` cannot come from that event. |
| hvr_no_send | dtls.rs | `self.send_hello(now_ms) } fn on_change_...` -> `Ok(()) } fn on_change_cipher_spec` | killed (hangs, stopped at the 120 s limit) |
| ccs_phase_eq | dtls.rs | `if self.phase != Phase::AwaitChangeCiph...` -> `if self.phase == Phase::AwaitChangeCiph...` | killed by `every_datagram_lost_in_turn_is_recovered, epoch_and_replay_discipline, application_data_both_ways_replay_rejected` |
| ccs_data_and | dtls.rs | `if self.phase != Phase::AwaitChangeCiph...` -> `if self.phase != Phase::AwaitChangeCiph...` | killed by `epoch_and_replay_discipline` |
| ccs_data_nocheck | dtls.rs | `if self.phase != Phase::AwaitChangeCiph...` -> `if self.phase != Phase::AwaitChangeCiph...` | survived `dtls`; new test: `change_cipher_spec_bodies_and_forged_data` |
| ccs_phase_nocheck | dtls.rs | `if self.phase != Phase::AwaitChangeCiph...` -> `if record.data != [1] {` | killed by `epoch_and_replay_discipline` |
| ccs_data_eq | dtls.rs | `if self.phase != Phase::AwaitChangeCiph...` -> `if self.phase != Phase::AwaitChangeCiph...` | killed by `duplicated_and_reordered_datagrams, dtls13_is_a_later_decision, retransmission_with_caller_clock` |
| ccs_no_phase_set | dtls.rs | `self.phase = Phase::AwaitFinished; self...` -> `self.apply(now_ms, outs)` | killed by `epoch_and_replay_discipline` |
| ccs_noapply | dtls.rs | `self.phase = Phase::AwaitFinished; self...` -> `self.phase = Phase::AwaitFinished; let ...` | killed by `application_data_both_ways_replay_rejected, finished_and_authenticator_failures, retransmission_with_caller_clock` |
| ccs_err_ignored | dtls.rs | `let outs = self.engine.handle_change_ci...` -> `let outs = self.engine.handle_change_ci...` | equivalent: the phase `AwaitChangeCipherSpec` and the body check `== [1]` imply the engine is in `WaitChangeCipherSpec` with a valid body: `handle_change_cipher_spec` cannot fail there. |
| alert_len | dtls.rs | `let [level, _] = *record.data.as_slice(...` -> `let [level, _, ..] = *record.data.as_sl...` | killed by `alerts_over_datagrams` |
| alert_level_or | dtls.rs | `if level != 1 && level != 2 {` -> `if level != 1 \|\| level != 2 {` | killed by `alerts_over_datagrams` |
| alert_level_no2 | dtls.rs | `if level != 1 && level != 2 {` -> `if level != 1 {` | killed by `alerts_over_datagrams` |
| alert_level_no1 | dtls.rs | `if level != 1 && level != 2 {` -> `if level != 2 {` | killed by `alerts_over_datagrams` |
| alert_level_none | dtls.rs | `if level != 1 && level != 2 {` -> `if false {` | killed by `alerts_over_datagrams` |
| alert_event_missing | dtls.rs | `self.events.push_back(Event::Alert(aler...` -> `self.end(Phase::Dead);` | killed by `alerts_over_datagrams` |
| alert_end_closed | dtls.rs | `self.events.push_back(Event::Alert(aler...` -> `self.events.push_back(Event::Alert(aler...` | equivalent: `Dead` and `Closed` are both `is_closed`; the public API cannot tell them apart (only `Debug` shows the phase). |
| alert_no_end | dtls.rs | `self.events.push_back(Event::Alert(aler...` -> `self.events.push_back(Event::Alert(aler...` | killed by `alerts_over_datagrams` |
| alert_err_passthru_swallow | dtls.rs | `Err(e) => Err(e), } } fn on_application...` -> `Err(_) => Ok(()), } } fn on_application...` | equivalent: `handle_alert` returns a non-alert error only when the engine is already failed or closed, which the client's phase excludes. |
| alert_apply_skipped | dtls.rs | `Ok(outs) => self.apply(now_ms, outs), E...` -> `Ok(_outs) => Ok(()), Err(Error::Alert(a...` | killed by `alerts_over_datagrams` |
| app_est_only | dtls.rs | `Phase::Established \| Phase::Closing =>...` -> `Phase::Established => { self.events.pus...` | survived `dtls`; new test: `after_close_only_data_is_read_and_handshake_records_mean_nothing` |
| app_closing_only | dtls.rs | `Phase::Established \| Phase::Closing =>...` -> `Phase::Closing => { self.events.push_ba...` | killed by `application_data_both_ways_replay_rejected, alerts_over_datagrams, epoch_and_replay_discipline` |
| app_early_epoch_ge0 | dtls.rs | `Phase::AwaitFinished if record.epoch > ...` -> `Phase::AwaitFinished if record.epoch >=...` | equivalent: since the record layer's always-on header rules (commit `ed0040f`) a plaintext (epoch 0) application data record is discarded as malformed by the receiver, so `on_application_data` never sees one; before that change `change_cipher_spec_bodies_and_forged_data` killed this mutant. |
| app_early_any_phase | dtls.rs | `Phase::AwaitFinished if record.epoch > ...` -> `Phase::AwaitFinished \| Phase::AwaitCha...` | equivalent: before the change `ChangeCipherSpec` the receiver has no epoch 1, so no epoch-1 application record is ever opened in `Hello` or `AwaitChangeCipherSpec` (they wait in `future`). |
| app_early_nopush | dtls.rs | `if self.early.len() < HOLD_LIMIT { self...` -> `` | killed by `epoch_and_replay_discipline` |
| app_early_nolimit | dtls.rs | `if self.early.len() < HOLD_LIMIT { self...` -> `self.early.push_back(record.data);` | survived `dtls`; new test: `hold_limits_are_sixteen` |
| app_early_nodup | dtls.rs | `} self.peer_duplicate = true; } _ => {}` -> `} } _ => {}` | killed by `epoch_and_replay_discipline` |
| apply_hs_epoch0 | dtls.rs | `Output::Handshake(message) => { let epo...` -> `Output::Handshake(message) => { let epo...` | killed by `retransmission_with_caller_clock, handshake_message_format_and_reassembly, path_mtu_and_record_size` |
| apply_hs_flight_reset | dtls.rs | `let mut items = flight.take().unwrap_or...` -> `let mut items = Vec::new(); self.push_m...` | killed by `application_data_both_ways_replay_rejected, random_loss_duplication_and_reordering, finished_and_authenticator_failures` |
| apply_ccs_data0 | dtls.rs | `data: alloc::vec![1],` -> `data: alloc::vec![0],` | killed by `client_handshake_with_cookie, dtls13_is_a_later_decision, random_loss_duplication_and_reordering` |
| apply_ccs_epoch1 | dtls.rs | `epoch: self.tx.current_epoch(), content...` -> `epoch: self.tx.current_epoch() + 1, con...` | killed by `random_loss_duplication_and_reordering, finished_and_authenticator_failures, retransmission_with_caller_clock` |
| apply_ccs_type | dtls.rs | `content_type: ContentType::ChangeCipher...` -> `content_type: ContentType::Handshake,` | killed by `random_loss_duplication_and_reordering, finished_and_authenticator_failures, epoch_and_replay_discipline` |
| apply_ccs_flight_reset | dtls.rs | `let mut items = flight.take().unwrap_or...` -> `let mut items = Vec::new(); items.push(...` | killed by `random_loss_duplication_and_reordering, dtls13_is_a_later_decision, finished_and_authenticator_failures` |
| apply_writekeys_skipped | dtls.rs | `self.tx.advance_epoch(&tls12::write_key...` -> `let _ = keys;` | killed by `retransmission_with_caller_clock, finished_and_authenticator_failures, handshake_message_format_and_reassembly` |
| apply_readkeys_skipped | dtls.rs | `self.rx.advance_epoch(&tls12::write_key...` -> `let _ = keys; self.epoch_advanced = tru...` | killed by `random_loss_duplication_and_reordering, epoch_and_replay_discipline, application_data_both_ways_replay_rejected` |
| apply_readkeys_noflag | dtls.rs | `self.rx.advance_epoch(&tls12::write_key...` -> `self.rx.advance_epoch(&tls12::write_key...` | killed by `finished_and_authenticator_failures, application_data_both_ways_replay_rejected, alerts_over_datagrams` |
| apply_alert_fatal_flip | dtls.rs | `self.write_alert(fatal, alert);` -> `self.write_alert(!fatal, alert);` | killed by `alerts_over_datagrams` |
| apply_alert_dropped | dtls.rs | `self.write_alert(fatal, alert);` -> `let _ = (fatal, alert);` | killed by `alerts_over_datagrams` |
| apply_est_phase | dtls.rs | `self.phase = Phase::Established; self.e...` -> `self.events` | killed by `random_loss_duplication_and_reordering, dtls10_is_not_offered, application_data_both_ways_replay_rejected` |
| apply_est_event | dtls.rs | `self.events.push_back(Event::HandshakeC...` -> `` | killed by `epoch_and_replay_discipline, dtls10_is_not_offered, client_handshake_with_cookie` |
| apply_est_rx_retire0 | dtls.rs | `self.rx.retire_epochs_before(1);` -> `self.rx.retire_epochs_before(0);` | killed by `epoch_and_replay_discipline` |
| apply_est_rx_retire2 | dtls.rs | `self.rx.retire_epochs_before(1);` -> `self.rx.retire_epochs_before(2);` | equivalent: the receiver has epochs 0 and 1 only; `retire_epochs_before(2)` also keeps the newest (1) and drops 0, the same as `retire_epochs_before(1)`. |
| apply_est_rx_noretire | dtls.rs | `self.rx.retire_epochs_before(1);` -> `` | killed by `epoch_and_replay_discipline` |
| apply_est_tx_retire0 | dtls.rs | `self.tx.retire_epochs_before(1);` -> `self.tx.retire_epochs_before(0);` | equivalent: epoch 0 of the sender holds no cipher and is never written to after `Established` (the flight is cleared); keeping it is only the memory of a struct. |
| apply_est_tx_noretire | dtls.rs | `self.tx.retire_epochs_before(1);` -> `` | equivalent: as `apply_est_tx_retire0`. |
| apply_est_future_keep | dtls.rs | `self.future.clear(); self.flight.clear(...` -> `self.flight.clear();` | equivalent: `future` is drained when the read epoch advances and filled only before that; it is empty at `Established`. |
| apply_est_flight_keep | dtls.rs | `self.future.clear(); self.flight.clear(...` -> `self.future.clear();` | equivalent: the timer has no deadline after the server's Finished and rejects duplicates in FINISHED, so a kept flight is never sent again; it is memory only. |
| apply_est_early_dropped | dtls.rs | `while let Some(data) = self.early.pop_f...` -> `` | killed by `epoch_and_replay_discipline` |
| apply_closed_noevent | dtls.rs | `self.events.push_back(Event::Closed); s...` -> `self.end(Phase::Closed);` | killed by `alerts_over_datagrams` |
| apply_closed_dead | dtls.rs | `self.events.push_back(Event::Closed); s...` -> `self.events.push_back(Event::Closed); s...` | equivalent: `Dead` and `Closed` are indistinguishable through the API (see `alert_end_closed`). |
| apply_closed_noend | dtls.rs | `self.events.push_back(Event::Closed); s...` -> `self.events.push_back(Event::Closed);` | killed by `alerts_over_datagrams` |
| apply_flight_phase | dtls.rs | `self.phase = Phase::AwaitChangeCipherSp...` -> `self.send_flight(now_ms, items)?;` | killed by `random_loss_duplication_and_reordering, finished_and_authenticator_failures, application_data_both_ways_replay_rejected` |
| apply_flight_nosend | dtls.rs | `self.phase = Phase::AwaitChangeCipherSp...` -> `self.phase = Phase::AwaitChangeCipherSp...` | killed by `retransmission_with_caller_clock, random_loss_duplication_and_reordering, handshake_timeout_fails_cleanly` |
| walert_epoch0 | dtls.rs | `let epoch = self.tx.current_epoch(); le...` -> `let epoch = 0; let mut datagram = Vec::...` | killed by `finished_and_authenticator_failures, alerts_over_datagrams` |
| walert_nopush | dtls.rs | `{ self.out.push_back(datagram); } } fn ...` -> `{ let _ = datagram; } } fn end` | killed by `alerts_over_datagrams, dtls10_is_not_offered, finished_and_authenticator_failures` |
| walert_type | dtls.rs | `ContentType::Alert, &alert_body` -> `ContentType::Handshake, &alert_body` | killed by `alerts_over_datagrams, finished_and_authenticator_failures, dtls10_is_not_offered` |
| end_no_phase | dtls.rs | `self.phase = phase; self.flight.clear();` -> `self.flight.clear();` | killed by `retransmission_with_caller_clock, handshake_timeout_fails_cleanly, alerts_over_datagrams` |
| end_flight_keep | dtls.rs | `self.phase = phase; self.flight.clear()...` -> `self.phase = phase; self.future.clear()...` | equivalent: buffers of a closed client are never read again (every entry point returns early when `is_closed`); clearing them is memory hygiene. |
| end_future_keep | dtls.rs | `self.flight.clear(); self.future.clear(...` -> `self.flight.clear(); self.early.clear()...` | equivalent: as `end_flight_keep`. |
| end_early_keep | dtls.rs | `self.flight.clear(); self.future.clear(...` -> `self.flight.clear(); self.future.clear(...` | equivalent: as `end_flight_keep`. |
| fail_dead_noreturn | dtls.rs | `if self.phase == Phase::Dead { return e...` -> `` | equivalent: `fail` is reached for a `Dead` client in no path (entry points return first, the record loop stops at the first record that ends the association). |
| fail_timedout_flip | dtls.rs | `if !timed_out { self.write_alert(true, ...` -> `if timed_out { self.write_alert(true, a...` | killed by `retransmission_with_caller_clock, handshake_timeout_fails_cleanly, alerts_over_datagrams` |
| fail_always_alert | dtls.rs | `if !timed_out { self.write_alert(true, ...` -> `self.write_alert(true, alert);` | killed by `retransmission_with_caller_clock, handshake_timeout_fails_cleanly` |
| fail_nonfatal_alert | dtls.rs | `self.write_alert(true, alert); } self.e...` -> `self.write_alert(false, alert); } self....` | killed by `alerts_over_datagrams, dtls13_is_a_later_decision, finished_and_authenticator_failures` |
| fail_no_failwith | dtls.rs | `self.engine.fail_with(alert);` -> `` | equivalent: the TLS engine of a client in `Dead` is never called again; `fail_with` only keeps the engine consistent for a reader of `Debug`. |
| fail_takealert_ignored | dtls.rs | `let alert = self.engine.take_alert().un...` -> `let alert = None.unwrap_or(match e {` | killed by `finished_and_authenticator_failures, dtls10_is_not_offered, dtls13_is_a_later_decision` |
| fail_alert_passthru | dtls.rs | `Error::Alert(a) => a, Error::TooLong(_)...` -> `Error::Alert(_) => Alert::DecodeError, ...` | killed by `epoch_and_replay_discipline, client_handshake_with_cookie` |
| fail_toolong | dtls.rs | `Error::TooLong(_) => Alert::RecordOverf...` -> `Error::TooLong(_) => Alert::DecodeError,` | survived `dtls`; new test: `a_fragment_that_reassembly_refuses_is_fatal_when_authenticated` |
| fail_unsupported | dtls.rs | `Error::Unsupported(_) => Alert::Handsha...` -> `Error::Unsupported(_) => Alert::DecodeE...` | equivalent: an `Unsupported` error reaches `fail` only with an engine alert queued (`take_alert` wins) or from the hello-verify bound, which is turned into `Alert::HandshakeFailure` before `fail`. |
| fail_default | dtls.rs | `_ => Alert::DecodeError, });` -> `_ => Alert::InternalError, });` | survived `dtls`; new test: `unparsable_handshake_records_by_epoch` |
| fail_end_missing | dtls.rs | `self.end(Phase::Dead); e }` -> `e }` | killed by `retransmission_with_caller_clock, handshake_timeout_fails_cleanly, alerts_over_datagrams` |
| t12_ch_version_tls12 | tls12.rs | `w.u16(DTLS12_VERSION); w.bytes(random);` -> `w.u16(msg::TLS12_VERSION); w.bytes(rand...` | killed by `dtls13_is_a_later_decision, duplicated_and_reordered_datagrams, client_handshake_with_cookie` |
| t12_ch_version_fefc | tls12.rs | `w.u16(DTLS12_VERSION); w.bytes(random);` -> `w.u16(DTLS12_VERSION - 1); w.bytes(rand...` | killed by `random_loss_duplication_and_reordering, retransmission_with_caller_clock, dtls10_is_not_offered` |
| t12_wire_version_tls | tls12.rs | `if self.dtls.is_some() { DTLS12_VERSION...` -> `if self.dtls.is_some() { msg::TLS12_VER...` | killed by `client_handshake_with_cookie, every_datagram_lost_in_turn_is_recovered, dtls13_is_a_later_decision` |
| t12_wire_version_dtls10 | tls12.rs | `if self.dtls.is_some() { DTLS12_VERSION...` -> `if self.dtls.is_some() { 0xfeff } else {` | killed by `application_data_both_ways_replay_rejected, client_handshake_with_cookie, dtls13_is_a_later_decision` |
| t12_wire_version_nocheck | tls12.rs | `if sh.version != self.wire_version() {` -> `if false {` | killed by `dtls10_is_not_offered` |
| t12_new_dtls_tls13_ok | tls12.rs | `if config.tls13_capable { return Err(Er...` -> `if false { return Err(Error::Invalid("a...` | killed by `dtls13_is_a_later_decision` |
| t12_new_dtls_cbc_ok | tls12.rs | `return Err(Error::Invalid("a DTLS 1.2 c...` -> `let _ = 0;` | killed by `offer_is_aead_only_without_compression` |
| t12_new_dtls_aead_refused | tls12.rs | `if suite.params().is_some_and(\|p\| { !...` -> `if suite.params().is_some_and(\|p\| { m...` | killed by `dtls13_is_a_later_decision, alerts_over_datagrams, offer_is_aead_only_without_compression` |
| t12_new_dtls_transcript_keep | tls12.rs | `engine.transcript.clear(); Ok(engine)` -> `Ok(engine)` | equivalent: `dtls_client_hello` clears the transcript before using it, and no message is hashed between `new_dtls` and the first `dtls_client_hello`. |
| t12_ch_sendseq_same | tls12.rs | `mode.send_seq = message_seq.wrapping_ad...` -> `mode.send_seq = message_seq;` | killed by `epoch_and_replay_discipline, alerts_over_datagrams, every_datagram_lost_in_turn_is_recovered` |
| t12_ch_sendseq_plus2 | tls12.rs | `mode.send_seq = message_seq.wrapping_ad...` -> `mode.send_seq = message_seq.wrapping_ad...` | killed by `application_data_both_ways_replay_rejected, random_loss_duplication_and_reordering, every_datagram_lost_in_turn_is_recovered` |
| t12_ch_transcript_noclear | tls12.rs | `self.transcript.clear(); self.transcrip...` -> `self.transcript.extend_from_slice(&mess...` | killed by `duplicated_and_reordered_datagrams, epoch_and_replay_discipline, application_data_both_ways_replay_rejected` |
| t12_ch_transcript_noext | tls12.rs | `self.transcript.clear(); self.transcrip...` -> `self.transcript.clear();` | killed by `duplicated_and_reordered_datagrams, application_data_both_ways_replay_rejected, finished_and_authenticator_failures` |
| t12_ch_state_check | tls12.rs | `if self.state != State::WaitServerHello...` -> `if false { return Err(Error::Invalid("C...` | survived `dtls`; new test: `tls12_engine_in_dtls_mode_takes_whole_messages_and_one_hello_per_server_hello` |
| t12_ch_cookie_omitted | tls12.rs | `w.vec8(\|w\| { w.bytes(cookie); Ok(()) ...` -> `w.vec8(\|w\| { w.bytes(&[]); Ok(()) })?...` | killed (hangs, stopped at the 120 s limit) |
| t12_ch_random_zero | tls12.rs | `let random = r.take(32)?; let session_i...` -> `let random = r.take(32)?; let session_i...` | killed by `path_mtu_and_record_size, retransmission_with_caller_clock, random_loss_duplication_and_reordering` |
| t12_split_frag_and | tls12.rs | `if f.fragment_offset != 0 \|\| f.body.l...` -> `if f.fragment_offset != 0 && f.body.len...` | survived `dtls`; new test: `the_tls12_engine_in_dtls_mode_checks_the_server_hello_it_is_given` |
| t12_split_frag_off | tls12.rs | `if f.fragment_offset != 0 \|\| f.body.l...` -> `if f.body.len() != f.length as usize { ...` | equivalent: `fragment_offset != 0` implies `body.len() != length` (a fragment may not run past the length), so the length test alone gives the same result. |
| t12_split_frag_len | tls12.rs | `if f.fragment_offset != 0 \|\| f.body.l...` -> `if f.fragment_offset != 0 { return Err(...` | survived `dtls`; new test: `the_tls12_engine_in_dtls_mode_checks_the_server_hello_it_is_given` |
| t12_frame_seq_noinc | tls12.rs | `let m = dtls_frag::transcript_form(msg_...` -> `let m = dtls_frag::transcript_form(msg_...` | killed by `random_loss_duplication_and_reordering, handshake_message_format_and_reassembly, finished_and_authenticator_failures` |
| t12_frame_seq_inc2 | tls12.rs | `mode.send_seq = mode.send_seq.wrapping_...` -> `mode.send_seq = mode.send_seq.wrapping_...` | killed by `random_loss_duplication_and_reordering, handshake_message_format_and_reassembly, epoch_and_replay_discipline` |
| t12_ems_not_required | tls12.rs | `if !ems && self.policy.require_ems {` -> `if false && !ems && self.policy.require...` | killed by `finished_and_authenticator_failures` |
| t12_ems_required_always | tls12.rs | `if !ems && self.policy.require_ems {` -> `if !ems \|\| self.policy.require_ems {` | killed by `random_loss_duplication_and_reordering, application_data_both_ways_replay_rejected, alerts_over_datagrams` |
| t12_suite_not_offered_ok | tls12.rs | `.filter(\|_\| self.suites.contains(&sh....` -> `.filter(\|_\| true)` | killed by `finished_and_authenticator_failures` |
| t12_compression_ok | tls12.rs | `if sh.compression_method != 0 { return ...` -> `if false { return fail(Alert::IllegalPa...` | survived `dtls`; new test: `server_hello_extension_rules` |
| t12_unsolicited_ems | tls12.rs | `if !self.policy.offered_ems {` -> `if false {` | equivalent: a DTLS client always offers the extended master secret (`offered_ems` is false only when resuming a session that did not send it, and DTLS has no resumption), so the branch is dead for DTLS; the TLS engine's own tests do not reach it either. |
| frag_pastlen_gt | dtls_frag.rs | `if u64::from(fragment_offset) + u64::fr...` -> `if u64::from(fragment_offset) + u64::fr...` | killed by `delivery_waits_for_next_receive_seq, flight_buffer_keeps_fragments_for_retransmission, empty_message_is_one_fragment` |
| frag_encode_pastlen | dtls_frag.rs | `if u64::from(self.fragment_offset) + u6...` -> `if u64::from(self.fragment_offset) + u6...` | survived `dtls`; new test: `fragment_codec_and_reassembler_boundaries` |
| frag_parse_trailing | dtls_frag.rs | `if rest.is_empty() { Ok(f)` -> `if true { Ok(f)` | killed by `header_layout_and_round_trip` |
| frag_mtu_le | dtls_frag.rs | `if room <= HEADER_LEN { return Err(Erro...` -> `if room < HEADER_LEN { return Err(Error...` | killed by `mtu_arithmetic` |
| frag_step | dtls_frag.rs | `let step = max_fragment - HEADER_LEN;` -> `let step = max_fragment - HEADER_LEN - ...` | killed (hangs, stopped at the 120 s limit) |
| frag_step_plus | dtls_frag.rs | `let step = max_fragment - HEADER_LEN;` -> `let step = max_fragment - HEADER_LEN + ...` | killed by `mtu_arithmetic, fragments_fit_and_cover_for_every_size` |
| frag_end_min | dtls_frag.rs | `let end = body.len().min(offset + step);` -> `let end = body.len().min(offset + step ...` | equivalent: `.max(offset)` never changes `min(body.len(), offset + step)` because `offset <= body.len()` in the loop. |
| frag_loop_ge | dtls_frag.rs | `if offset >= body.len() { return Ok(out...` -> `if offset > body.len() { return Ok(out);` | killed by `dtls_frag:?` |
| frag_stale_dist | dtls_frag.rs | `if dist >= 0x8000 {` -> `if dist > 0x8000 {` | survived `dtls`; new test: `fragment_codec_and_reassembler_boundaries` |
| frag_future_gt | dtls_frag.rs | `if dist > self.limits.max_future_messag...` -> `if dist >= self.limits.max_future_messa...` | killed by `memory_caps` |
| frag_lencap | dtls_frag.rs | `if length > self.limits.max_message_len...` -> `if length >= self.limits.max_message_le...` | killed by `memory_caps` |
| frag_conflict_cmp | dtls_frag.rs | `if a < b && p.data[a..b] != f.body[a - ...` -> `if a < b && false {` | killed by `conflicting_overlap_is_refused_and_changes_nothing` |
| frag_type_change | dtls_frag.rs | `if p.msg_type != f.msg_type {` -> `if false {` | killed by `length_type_and_range_changes_are_refused` |
| frag_len_change | dtls_frag.rs | `if p.data.len() != length {` -> `if false {` | killed by `length_type_and_range_changes_are_refused` |
| frag_buffered_cap | dtls_frag.rs | `\|\| self.buffered + length > self.limi...` -> `\|\| self.buffered + length > self.limi...` | survived `dtls`; new test: `fragment_codec_and_reassembler_boundaries` |
| frag_future_cap | dtls_frag.rs | `if future >= self.limits.max_future_mes...` -> `if future > self.limits.max_future_mess...` | equivalent: a new future message has a distance in `1..=max_future_messages` and distances are distinct, so at most `max_future_messages - 1` others are buffered when a new one arrives: `>=` and `>` agree. |
| frag_ranges_cap | dtls_frag.rs | `if merged.len() > MAX_RANGES {` -> `if merged.len() > MAX_RANGES + 1 {` | killed by `many_disjoint_ranges_are_bounded` |
| frag_pop_incr | dtls_frag.rs | `self.next_receive_seq = seq.wrapping_ad...` -> `self.next_receive_seq = seq.wrapping_ad...` | killed by `empty_message_is_one_fragment, shuffled_and_duplicated_delivery, flight_buffer_keeps_fragments_for_retransmission` |
| frag_merge_adjacent | dtls_frag.rs | `if re < s { out.push((rs, re));` -> `if re <= s { out.push((rs, re));` | killed by `conflicting_overlap_is_refused_and_changes_nothing, length_type_and_range_changes_are_refused, shuffled_and_duplicated_delivery` |
| frag_merge_after | dtls_frag.rs | `} else if rs > e {` -> `} else if rs >= e {` | killed by `shuffled_and_duplicated_delivery` |
| frag_complete_empty | dtls_frag.rs | `\|\| self.data.is_empty()` -> `` | killed by `flight_buffer_keeps_fragments_for_retransmission, empty_message_is_one_fragment` |
| frag_limits_zero | dtls_frag.rs | `\|\| limits.max_future_messages == 0` -> `` | killed by `memory_caps` |
| frag_buffered_sub | dtls_frag.rs | `self.buffered -= p.data.len(); self.nex...` -> `self.next_receive_seq` | killed by `delivery_waits_for_next_receive_seq, shuffled_and_duplicated_delivery` |
| tm_backoff_double | dtls_timer.rs | `self.interval = self.interval.saturatin...` -> `self.interval = self.interval.saturatin...` | killed by `backoff_is_1_2_4_and_capped, next_flight_resets_the_timer, time_going_backwards_or_jumping_never_panics` |
| tm_backoff_cap | dtls_timer.rs | `self.interval = self.interval.saturatin...` -> `self.interval = self.interval.saturatin...` | killed by `backoff_is_1_2_4_and_capped` |
| tm_budget_ge | dtls_timer.rs | `if self.retransmits >= self.cfg.max_ret...` -> `if self.retransmits > self.cfg.max_retr...` | killed by `exhaustive_state_transitions, fails_after_the_maximum_count` |
| tm_early | dtls_timer.rs | `if now_ms < deadline {` -> `if now_ms <= deadline {` | killed by `backoff_is_1_2_4_and_capped, last_flight_is_held_and_answers_retransmissions, time_going_backwards_or_jumping_never_panics` |
| tm_dup_interval | dtls_timer.rs | `now_ms.saturating_sub(self.last_tx) < s...` -> `now_ms.saturating_sub(self.last_tx) <= ...` | survived `dtls`; new test: `retransmission_timer_boundaries, hello_verify_request_handling` |
| tm_dup_lasttx | dtls_timer.rs | `self.last_tx = now_ms; if waiting {` -> `if waiting {` | killed by `last_flight_is_held_and_answers_retransmissions` |
| tm_next_flight_reset | dtls_timer.rs | `self.reset_timer(); self.has_flight = f...` -> `self.has_flight = false; if last {` | killed by `next_flight_resets_the_timer, receiving_the_last_flight_finishes_without_hold` |
| tm_hold | dtls_timer.rs | `self.deadline = Some(now_ms.saturating_...` -> `self.deadline = Some(now_ms.saturating_...` | killed by `last_flight_is_held_and_answers_retransmissions` |
| tm_complete_ignored | dtls_timer.rs | `if !complete { Action::None } else if !...` -> `if false { Action::None } else if !new {` | killed by `server_with_nothing_buffered_ignores_duplicates, exhaustive_state_transitions, partial_flight_changes_nothing` |
| tm_new_ignored | dtls_timer.rs | `} else if !new { self.duplicate(now_ms)` -> `} else if false { self.duplicate(now_ms)` | killed by `duplicate_retransmits_without_backoff_or_count` |
| tm_next_flight_state | dtls_timer.rs | `if self.state != State::Waiting { retur...` -> `if false { return Action::None;` | killed by `exhaustive_state_transitions` |
| tm_sending_deadline | dtls_timer.rs | `self.state = State::Sending; self.deadl...` -> `self.state = State::Sending; } Action::...` | survived `dtls`; new test: `retransmission_timer_boundaries` |
| ck_max_gt | dtls_cookie.rs | `if self.received >= self.max {` -> `if self.received > self.max {` | killed by `cookie_echo_and_loop_bound` |
| ck_replied | dtls_cookie.rs | `if self.replied { return Err(Error::Inv...` -> `if false { return Err(Error::Invalid(` | killed by `cookie_echo_and_loop_bound` |
| ck_cookie_replace | dtls_cookie.rs | `self.cookie.clear(); self.cookie.extend...` -> `self.cookie.extend_from_slice(hvr.cooki...` | killed by `cookie_echo_and_loop_bound` |
| ck_received_inc | dtls_cookie.rs | `self.received += 1;` -> `self.received += 2;` | killed by `cookie_echo_and_loop_bound` |
| ck_hvr_finish | dtls_cookie.rs | `let cookie = r.vec8()?.rest(); r.finish...` -> `let cookie = r.vec8()?.rest(); Ok(Self ...` | killed by `hello_verify_request_codec` |
| ck_ch_session32 | dtls_cookie.rs | `if session_id.len() > MAX_SESSION_ID_LE...` -> `if session_id.len() > MAX_SESSION_ID_LE...` | killed by `client_hello_fields_bounds` |
| ck_ch_suites_odd | dtls_cookie.rs | `if cipher_suites.len() < 2 \|\| cipher_...` -> `if cipher_suites.len() < 2 {` | killed by `client_hello_fields_bounds, stateless_cookie_covers_the_required_fields` |
| ck_verify_prev | dtls_cookie.rs | `for secret in core::iter::once(&self.cu...` -> `for secret in core::iter::once(&self.cu...` | killed by `cookie_time_bucket_and_secret_rotation` |
| ck_verify_bucket | dtls_cookie.rs | `let buckets = [bucket, bucket.saturatin...` -> `let buckets = [bucket, bucket];` | killed by `cookie_time_bucket_and_secret_rotation` |
| ck_mac_bucket | dtls_cookie.rs | `w.bytes(&bucket.to_be_bytes());` -> `` | killed by `cookie_matches_a_hand_computed_hmac, cookie_time_bucket_and_secret_rotation` |
| ck_mac_addr | dtls_cookie.rs | `w.bytes(client_address); Ok(()) })?; w....` -> `Ok(()) })?; w.u16(hello.version);` | killed by `cookie_matches_a_hand_computed_hmac, stateless_cookie_covers_the_required_fields, server_decision_hello_verify_request_then_proceed` |
| ck_mac_random | dtls_cookie.rs | `w.bytes(hello.random); w.vec8(\|w\| { w...` -> `w.vec8(\|w\| { w.bytes(hello.session_id...` | killed by `cookie_matches_a_hand_computed_hmac, stateless_cookie_covers_the_required_fields` |
| ck_verify_ct | dtls_cookie.rs | `ok \|= ct::eq(&expected, hello.cookie);` -> `ok \|= expected.starts_with(hello.cooki...` | killed by `server_decision_hello_verify_request_then_proceed, stateless_cookie_covers_the_required_fields` |
| rd_hdr_ver | record_dtls.rs | `if h[1] != 0xFE {` -> `if false {` | killed by `dtls12_epochs_and_sequence` |
| rd_seq_off | record_dtls.rs | `seq[2..].copy_from_slice(&h[5..11]);` -> `seq[2..].copy_from_slice(&h[4..10]);` | killed by `dtls12_epochs_and_sequence, dtls_replay_window` |
| rd_replay_old | record_dtls.rs | `Some(h) if h - seq >= self.size as u64 ...` -> `Some(h) if h - seq > self.size as u64 =...` | killed by `dtls_replay_window` |
| rd_replay_fresh | record_dtls.rs | `Some(h) if seq > h => ReplayCheck::Fres...` -> `Some(h) if seq >= h => ReplayCheck::Fre...` | killed by `dtls_replay_window` |
| rd_mark_big | record_dtls.rs | `if seq - h >= self.size as u64 { self.s...` -> `if seq - h > self.size as u64 { self.se...` | equivalent: a jump of exactly `size` clears every slot either way (the slot loop covers `size` slots). |
| rd_nonce_epoch | record_dtls.rs | `let seq64 = (u64::from(epoch) << 48) \|...` -> `let seq64 = e.seq;` | killed by `dtls12_epochs_and_sequence, dtls_replay_window` |
| rd_rx_nonce_epoch | record_dtls.rs | `let seq64 = (u64::from(h.epoch) << 48) ...` -> `let seq64 = h.sequence;` | killed by `dtls12_epochs_and_sequence, dtls_replay_window` |
| rd_write_seqwrap | record_dtls.rs | `if e.seq > MAX_SEQUENCE {` -> `if e.seq > MAX_SEQUENCE + 1 {` | equivalent: the sender's next sequence number cannot be set through the API and 2^48 records are not written; the boundary is out of reach of a test. |
| rd_future_epoch | record_dtls.rs | `return Err(if h.epoch > newest {` -> `return Err(if h.epoch < newest {` | killed by `dtls12_epochs_and_sequence` |
| rd_retire | record_dtls.rs | `.retain(\|e\| e.epoch >= epoch \|\| e.e...` -> `.retain(\|e\| e.epoch > epoch \|\| e.ep...` | survived `record` (matched twice, tx and rx); split into `rd_retire_tx` and `rd_retire_rx`, both killed by `retiring_epochs_keeps_the_named_epoch_and_the_newest` |
| rd_mtu_room | record_dtls.rs | `.map_or(usize::MAX, \|p\| p.saturating_...` -> `.map_or(usize::MAX, \|p\| p)` | killed by `dtls12_epochs_and_sequence` |
| rd_overflow_limit | record_dtls.rs | `if fragment.len() > limit {` -> `if fragment.len() >= limit {` | survived `dtls`; new test: `record_receiver_accepts_a_full_plaintext_record_and_no_more` |
| rd_zero_len | record_dtls.rs | `if data.is_empty() && ct != ContentType...` -> `if false {` | killed by `dtls12_epochs_and_sequence` |

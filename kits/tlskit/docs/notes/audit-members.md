# audit-members: the mutation audit of `tlskit-io`, `tlskit-pki` and `tlskit-cli`

Scope: every source file of the three member crates: `tlskit-io/src` (`clock`, `engine`, `lib`, `random`, `tcp`, `udp`, and
the Windows arm of `os`), `tlskit-pki/src` (`error`, `key`, `spki`, `summary`) and `tlskit-cli/src` (all fourteen command and
format modules; `main.rs` is three lines). The new tests are `tlskit-io/tests/audit.rs`, `tlskit-pki/tests/audit.rs` and
`tlskit-cli/tests/audit.rs`. **No source file was changed and no defect was found**; every survivor was a gap in the tests
or a mutation with no observable effect. The method follows `audit-tls12.md`.

## Method

404 single-edit mutants, one at a time, each an exact-text replacement in one source file:

* 329 written by hand from the code: swapped arguments (`Pin::Spki` against `Pin::Certificate`, `hex(random)` against
  `hex(secret)`, the P-256 and P-384 lengths and curves), off-by-ones on every limit (`> 0xffff` and `>= 0xffff`, `> 86_400`,
  `> 32`), inverted conditions (`if insecure`, `is_some_and`, `!matches!`), dropped statements (`transport_closed`,
  `shutdown(Write)`, the flush after `send` and `close`, the `set_time` of the facade), exit-code and `exit::*` changes, event
  mappings of the engine adapters, dropped timeouts and deadlines (`Instant::now() + timeout` inside a loop, a read timeout
  times 100, `due - now` for `due + now`), the SHA-1 policy list of `verify_leaf`, error and alert swaps, string and
  escape tables of the JSON writer.
* 75 from an operator generator over the files the hand list covers least (`connect`, `dtls_cmd`, `hello`, `inspect`,
  `listen`, `names`, `probe` and a few others): `==`/`!=`, the four comparisons, `&&`/`||`, `+`/`-`, an integer literal
  plus or minus one, `if c {` to `if !(c) {`, a statement dropped, a `break`/`continue` dropped; a seeded random sample, one
  mutant per source line, lines inside `#[cfg(test)]` and inside strings and comments excluded.
* `os.rs`: only the Windows arm can be built on this host (`#[cfg(windows)]`); the `getrandom`, `getentropy` and fallback arms
  were not mutated, and the five mutants of the Windows arm are in the table. No `unsafe` block was edited, only the
  safe statements around the call (the status test, the chunk size, the length).

For each mutant the runner applied the edit in a throw-away worktree of the same commit, built `cargo test --no-run` for the
member (a compile error is recorded and the mutant dropped), then ran the member's test binaries one after another and
stopped at the first that failed: first the binaries `tests/path_map.tsv` names for the file, then the rest of the member's
suite (so a survivor is a survivor of the whole member suite). 120 s per test binary, run as a direct child process that the
runner kills by its own PID on a timeout (a hang counts as killed; `cl_common_cfg13` hung and was killed, the only one). After
every mutant the file was restored from the saved bytes and `git checkout`, and the runner stopped if `git diff` of the three
`src` trees was not empty; it never was apart from one transient `DIRTY` report that left the tree clean. Two workers, two
worktrees, two `CARGO_TARGET_DIR`s under `D:/temp`, never more than two cargo jobs; the debug profile, so overflow checks and
debug assertions were on. Each mutated line is a `cargo test` of at most one member, so the root crate was not rebuilt.

A first pass of 30 mutants was lost to a leftover test executable that locked the link step (error 1104); the two
orphaned processes were stopped by their PIDs, the runner was changed to start the test executables itself (killing the
tree on a timeout), and those 30 were run again. The first-pass "compile" results of that kind are not in the table; the
table shows the second run.

The survivors of the whole member suite were analysed and then run again with the new `audit` binary first (it also runs
before the others in that pass), in four passes as the tests were written; every kill below the "new test" label is a kill by
the `audit` binary, which passes on the unmutated code (three runs in a row). Mutants written as a mistake
or that do not compile (`pk_mat_ec`, `a_summary_86_int-` and six more in the table) are not counted.

## Result

404 mutants written, 8 did not compile, **396 were run**:

| Crate | Run | Killed by the existing tests | Killed by the new tests | Equivalent | Not killable on this host |
|---|---|---|---|---|---|
| `tlskit-io` | 95 | 47 | 31 | 10 | 7 |
| `tlskit-pki` | 74 | 64 | 8 | 2 | 0 |
| `tlskit-cli` | 227 | 136 | 81 | 7 | 3 |
| total | 396 | 247 | 120 | 19 | 10 |

(`tlskit-pki` had 76 mutants, 2 of them compile errors; `tlskit-cli` 233 with 6.) No mutant survives the new tests
unexplained: the 19 are equivalent (a redundant guard, an identity, a bound that no input reaches, a size that only changes
how a read is split) and the 10 are different behaviours that a test on this host cannot provoke (a `read` that
returns `Interrupted`, an ICMP error that Windows reports on `recv` and Linux on `send`, a read timeout that Windows
reports as `WouldBlock`, a ticket ledger of 257 entries). The reason of each is in the table.

What the existing suites did not cover (each is one or more rows below):

* **tlskit-io**: the driver's own event tables (`handshake_step`, `recv_step`: an `AlertSent` or `HandshakeComplete`
  event in the wrong place, a `PeerClosed` that did not end a handshake) because only real engines drove it, and a real
  engine never emits those orders; the socket set-up (`nodelay`, the 30 s write timeout); `shutdown(Write)` after
  `close`; one deadline for a whole call against a deadline renewed at every read; the `TruncatedClose` the engine already
  reported being added a second time; the flush of `send` and `close` on UDP; the clock handed to `handle_datagram`; the
  datagram buffer; a due engine timer (`due + now` instead of `due - now`); the `Closed` answer of an ended stream; the
  adapters of `tls12_server`, `dtls_server` (timer, deadline, `is_closed`) and the `AlertReceived` event of TLS 1.2; the clock
  of a bare `tls13::Client`; the `Display` of every `DriveError`.
* **tlskit-pki**: the error text of an EC key without a named curve, a P-384 point off the curve, the empty RSA modulus,
  `Other` PKCS #8 keys, the layer that raised each `Error`, and the two warnings of `summarize` for a malformed
  `basicConstraints` and for an extension that is not an extension.
* **tlskit-cli**: the classification of each `DriveError` into an exit code, a kind and an alert (only some of it was
  reached by a real failing connection), the numbers and defaults of the flags (`--timeout` at 86 400 and 86 401, the
  default ten seconds, `--ems`, `--record-versions`, the narrowing of the version range by a suite list), `Args::number`
  accepting padding, `csv` trimming and refusing an empty item, the top-level words (`-h`, `version`, `dtls --help`), the JSON
  usage line (`exit_code` 2, only with `--json`), `help_text` for a spec without flags, the JSON escape table at its
  edges (a space, DEL, U+2028, U+2029), the `Out` rules (what `--json` and `--quiet` silence), every trust decision of
  `CliAuth` and `AcceptAny` and the record each leaves, the SHA-1 and weak-pair policy of `verify_leaf`, the 4096-offset
  PEM sniffing, the labels of `certificates_from_bytes`, the session file's exact limits (48 and 32 octets, a ticket or
  identity of 0, 65 535 and 65 536 octets, the 64 KiB file cap) and its blank lines, the TLS record walker of `peek_client_hello`
  (a hello split across records, a three-octet handshake), `inspect` (a complete record is not truncated, the middle octet of a
  length, `epoch 0` in DTLS, whole and partial DTLS fragments, a `Certificate` message of both versions, a ticket), the
  code-point names, `--insecure` warnings of `dtls connect` and `connect`, the `--idle` against `--timeout` waits, the
  default `--timeout` of `probe` and its range, the heading of each `probe` section, `listen`'s `usage` and `error` outcomes.

No protocol source was read for this audit. The tests restate behaviour that `docs/notes/tlskit-io.md`, `tlskit-pki.md` and
`cli.md` already describe and that the code documents; no wire layout or code point is claimed beyond the DER and TLS
record octets the tests assemble by hand (DER tag-length-value of a certificate, a record header, a handshake header), which
are the layouts the existing tests of the crates use.

## New tests

`tlskit-io/tests/audit.rs` (25 tests; scripted mock engines for `StreamEngine` and `DatagramEngine`, plus the crate's own
engines):

| Test | Kills |
|---|---|
| `handshake_step_reads_each_event_as_documented` | `io_step_hs_appdata`, `io_step_hs_closed`, `io_step_hs_authneeded` |
| `recv_step_reads_each_event_as_documented` | `io_step_recv_hs`, `io_step_recv_alert` |
| `every_drive_error_has_its_own_words` | `io_drive_display_timeout` |
| `the_socket_is_set_up_for_latency_and_a_bounded_write` | `io_tcp_wto`, `io_tcp_nodelay` |
| `input_reaches_the_engine_with_the_drivers_clock` | `io_tcp_clock` |
| `a_transport_the_engine_already_called_truncated_is_reported_once` | `io_tcp_told`, `io_tcp_drain_after` |
| `a_clean_close_is_not_followed_by_a_truncation` | `io_tcp_peerclosed` |
| `an_ended_stream_with_nothing_pending_is_closed_not_a_timeout` | `io_tcp_closed_err` |
| `close_shuts_down_the_write_side_after_sending` | `io_tcp_shutdown` |
| `the_deadline_is_one_for_the_whole_call` | `io_tcp_hs_deadline`, `io_tcp_recv_deadline` |
| `a_read_that_expires_is_a_timeout_and_not_an_io_error` | the `WouldBlock` arm |
| `a_reset_ends_the_stream_like_a_close` | the `ConnectionReset` arm |
| `a_server_that_has_closed_is_not_established` | the TLS 1.2 adapters' `is_established` (two redundant-guard mutants stay equivalent) |
| `a_truncated_tls12_association_takes_no_more_data` | `io_c_trclosed`, `io_c12_trclosed` |
| `a_tls13_client_is_told_the_drivers_clock_directly` | `io_cli13_time` |
| `a_tls12_client_reports_a_fatal_alert_as_the_event` | `io_from12_alert` |
| `a_closed_engine_with_nothing_to_say_is_closed_at_once` | `io_udp_isclosed` |
| `a_datagram_is_read_whole_and_stamped_with_the_drivers_clock` | `io_udp_buf`, `io_udp_clock_dgram` |
| `the_engine_timer_is_waited_for_not_the_whole_deadline` | `io_udp_dueadd` |
| `a_due_timer_fires_before_any_wait` | the `due <=` branch |
| `send_and_close_put_their_datagrams_on_the_wire_at_once` | `io_udp_send_flush`, `io_udp_close_flush` |
| `a_refused_port_is_a_timeout_not_an_io_error` | `io_udp_ign_reset`, `io_udp_recv_ign` |
| `an_unconnected_socket_is_refused_by_the_driver` | `io_udp_peer` |
| `the_dtls_adapters_report_a_closed_association` | `io_dtls_closed`, `io_dtlss_closed` |
| `the_dtls_server_adapter_hands_on_its_retransmission_timer` | `io_dtlss_timeout`, `io_dtlss_deadline` |

`tlskit-pki/tests/audit.rs` (8 tests; a twenty-line DER writer builds the certificates):

| Test | Kills |
|---|---|
| `a_named_curve_is_required_and_the_point_must_lie_on_it` | `pk_pub_ec_err`, `pk_oncurve_p384` |
| `an_rsa_modulus_with_no_octets_has_no_bits` | `pk_desc_empty` |
| `a_private_key_of_another_algorithm_is_unsupported_not_rejected` | `pk_convert_other` |
| `every_error_says_which_layer_refused` | `pk_err_display` |
| `a_key_error_keeps_its_layer_when_it_crosses_the_adapter` | `pk_err_pem` |
| `a_malformed_basic_constraints_is_a_warning_and_no_constraint` | `pk_sum_warn_bc` |
| `an_extension_that_is_not_an_extension_is_a_warning_and_the_rest_are_read` | `pk_sum_unparsed` |
| `the_hand_built_certificate_is_a_good_baseline` | control for the two above |

`tlskit-cli/tests/audit.rs` (40 tests): `a_number_is_digits_and_nothing_else` (`cl_args_number`),
`a_list_is_trimmed_and_has_no_empty_item` (`cl_common_csv_trim`, `cl_common_csv_empty`),
`an_ip_literal_is_recognised_with_or_without_a_scope` (`cl_common_ipcolon`),
`the_ems_and_record_version_policies_map_one_to_one` (`cl_common_ems_*`, `cl_common_rv_*`),
`the_timeout_has_a_default_a_floor_and_a_ceiling_of_a_day` (`cl_common_to_*`),
`the_versions_default_to_one_two_through_one_three_and_may_meet`,
`a_suite_list_narrows_the_version_range_only_when_the_user_chose_none` (`cl_common_13range*`, `cl_common_narrow_cond`),
`the_help_text_lists_the_positionals_and_the_flags_when_there_are_any` (`cl_help_flags`, `cl_help_pad`),
`json_escapes_what_must_be_escaped_and_nothing_else` (`cl_json_ctl`),
`the_top_level_words` (`cl_lib_h`, `cl_lib_ver`, `cl_lib_dtls_help`),
`a_usage_error_is_named_on_stderr_and_in_json_only_when_asked` (`cl_lib_exit2`, `cl_lib_json_usage`, `cl_lib_err_eprint`),
`json_runs_keep_stderr_quiet_and_plain_runs_say_what_failed` (`cl_out_err`, `cl_out_info_json`),
`the_names_of_the_code_points_the_tool_prints` (`a_names_*`),
`a_client_hello_is_peeked_whole_across_records_and_never_out_of_bounds` (`a_hello_168`, `a_hello_169`),
`a_complete_record_is_not_called_truncated_and_a_short_one_is`, `a_new_session_ticket_is_counted_and_not_shown`,
`a_certificate_message_is_decoded_in_both_versions`, `a_handshake_message_longer_than_255_octets_is_read_with_its_whole_length`,
`dtls_records_are_plain_in_epoch_zero_and_a_whole_fragment_is_decoded` (`a_inspect_*`),
`the_trust_decisions_and_what_they_record` and `pins_are_parsed_by_kind_and_digest` (`cl_trust_*`),
`the_leaf_signature_policy_admits_a_weak_pairing_but_never_sha_one` (`cl_certs_legacy*`),
`a_chain_is_read_from_pem_with_only_its_certificates` (`cl_certs_pem_win*`, `cl_certs_label`),
`a_certificate_is_described_by_its_own_fields`, `the_names_and_the_notes_of_a_certificate_are_listed` (`cl_certs_subject`,
`cl_certs_san`, `cl_certs_notes`), `a_chain_in_json_numbers_from_zero_and_carries_the_validity` (`cl_common_chain_*`),
`every_drive_error_has_its_exit_code_and_kind` (`cl_common_cl_*`), `the_result_line_carries_the_outcome_the_code_and_the_alert`,
`a_session_file_is_written_in_a_fixed_text_and_read_back`, `the_size_limits_of_a_session_file_are_exact`,
`a_session_file_larger_than_the_cap_is_refused_before_it_is_parsed` (`cl_sess_*`), `the_clock_is_unix_milliseconds`
(`cl_common_now`), `listen_names_a_bad_port_a_usage_error_and_a_busy_one_an_error` (`a_listen_250`),
`probe_checks_its_numbers_and_reports_each_heading_once` (`a_probe_228`, `a_probe_215`, `a_probe_308`),
`probe_waits_five_seconds_by_default_for_each_attempt` (`a_probe_225`),
`dtls_connect_warns_about_insecure_only_when_asked_for_it` (`a_dtls_cmd_239`, `a_dtls_cmd_315`, `a_dtls_cmd_353`),
`dtls_connect_defaults_to_an_mtu_of_1200` (`a_dtls_cmd_30`), `each_command_name_reaches_its_own_command` (`cl_lib_probe`,
`cl_lib_cert`, `cl_lib_dtls_*`), `the_top_help_names_every_exit_code` (`a_lib_57`), `the_server_name_defaults_to_the_host_and_sni_overrides_it`.

## Findings

* No defect. Two observations that are not defects: `Args::number` accepts a leading `+` (`--timeout +5`), which the
  usage message ("a non-negative whole number") does not promise, and the tool trims nothing from a number (`" 5"` is refused).
  `a_number_is_digits_and_nothing_else` pins both.
* `os.rs` on Linux, macOS and the BSDs is unmutated and untested on this host (see Method).
* The TLS 1.2 `is_established` adapters repeat a guard the engines already apply; harmless.


## Table of mutants

`killed by X` is the first test binary (of the order in Method) that failed; "killed by new test" is a kill by the `audit`
binary of the member only after the survivor was found. `a_*` mutants come from the generator and are named
`a_<file>_<line>_<operator>`; their line is that of `main` at `9fb9346`. The change column shows the differing text.

| Mutant | File | Change | Result |
|---|---|---|---|
| `io_clock_micros` | `clock.rs` | `.as_millis()` -> `.as_micros()` | killed by `clock` |
| `io_clock_max0` | `clock.rs` | `unwrap_or(u64::MAX)` -> `unwrap_or(0)` | equivalent: `u64::try_from(u128)` fails only after 5.8e8 years of uptime; the fallback arm cannot run. |
| `io_clock_origin` | `clock.rs` | `origin: Instant::now(),` -> `origin: Instant::now() - std::time::Duration::from_secs(1),` | killed by `clock` |
| `io_from13_alert` | `engine.rs` | `tls13::Event::AlertReceived(a) => Event::AlertReceived(a),` -> `tls13::Event::AlertReceived(a) => Event::AlertSent(a),` | killed by `tcp` |
| `io_from13_trunc` | `engine.rs` | `tls13::Event::TruncatedClose => Event::TruncatedClose,` -> `tls13::Event::TruncatedClose => Event::PeerClosed,` | killed by `tcp` |
| `io_from13_sent` | `engine.rs` | `tls13::Event::AlertSent(a) => Event::AlertSent(a),` -> `tls13::Event::AlertSent(a) => Event::AlertReceived(a),` | killed by `tcp` |
| `io_from12_closed` | `engine.rs` | `tls12::Event::Closed => Event::PeerClosed,` -> `tls12::Event::Closed => Event::TruncatedClose,` | killed by `tcp` |
| `io_from12_alert` | `engine.rs` | `tls12::Event::AlertReceived(a) => Event::AlertReceived(a),` -> `tls12::Event::AlertReceived(a) => Event::AlertSent(a),` | killed by new test |
| `io_from12_trunc` | `engine.rs` | `tls12::Event::TruncatedClose => Event::TruncatedClose,` -> `tls12::Event::TruncatedClose => Event::PeerClosed,` | killed by `tcp` |
| `io_fromdtls_alert` | `engine.rs` | `dtls::Event::Alert(a) => Event::AlertReceived(a),` -> `dtls::Event::Alert(a) => Event::AlertSent(a),` | killed by `udp` |
| `io_fromdtls_closed` | `engine.rs` | `dtls::Event::Closed => Event::PeerClosed,` -> `dtls::Event::Closed => Event::TruncatedClose,` | killed by `udp` |
| `io_cli12_time` | `engine.rs` | `tls::Client::set_time(self, now_ms);` -> `` | killed by `tcp` |
| `io_cli13_time` | `engine.rs` | `self.handle_input_at(data, now_ms)` -> `self.handle_input_at(data, 0)` | killed by new test |
| `io_c12_est` | `engine.rs` | `&&` -> `\|\|` | equivalent: `tls12::Client::is_established` is documented "until the connection ends" and is already false once `is_closed` is true (observed after `close`), so the `&& !is_closed` guard repeats it. |
| `io_s12_est` | `engine.rs` | ` && !tls12_server::Server::is_closed(self)` -> `` | equivalent: same as `io_c12_est` for `tls12_server::Server` (`accepts_application_data` is false once the server closed; observed). |
| `io_c13_close` | `engine.rs` | `tls13::Client::close(self);\n        Ok(())` -> `Ok(())` | killed by `tcp` |
| `io_s13_close` | `engine.rs` | `tls13_server::Server::close(self);\n        Ok(())` -> `Ok(())` | killed by `tcp` |
| `io_c12_trclosed` | `engine.rs` | `tls12::Client::transport_closed(self);` -> `` | killed by new test |
| `io_c13_trclosed` | `engine.rs` | `tls13::Client::transport_closed(self);` -> `` | killed by `tcp` |
| `io_c_trclosed` | `engine.rs` | `tls::Client::transport_closed(self);` -> `` | killed by new test |
| `io_dtls_timeout` | `engine.rs` | `dtls::Client::handle_timeout(self, now_ms)` -> `Ok(())` | killed by `udp` |
| `io_dtlss_timeout` | `engine.rs` | `dtls_server::Server::handle_timeout(self, now_ms)` -> `Ok(())` | killed by new test |
| `io_dtls_deadline` | `engine.rs` | `dtls::Client::next_deadline(self)` -> `None` | killed by `udp` |
| `io_dtlss_deadline` | `engine.rs` | `dtls_server::Server::next_deadline(self)` -> `None` | killed by new test |
| `io_dtls_closed` | `engine.rs` | `dtls::Client::is_closed(self)` -> `false` | killed by new test |
| `io_dtlss_closed` | `engine.rs` | `dtls_server::Server::is_closed(self)` -> `false` | killed by new test |
| `io_drive_display_timeout` | `lib.rs` | `Self::Timeout => f.write_str("timed out")` -> `Self::Timeout => f.write_str("timed out.")` | killed by new test |
| `io_step_hs_complete` | `lib.rs` | `Event::HandshakeComplete => Some(Ok(())),` -> `Event::HandshakeComplete => None,` | killed by `tcp` |
| `io_step_hs_closed` | `lib.rs` | `Event::PeerClosed => Some(Err(DriveError::Closed)),` -> `Event::PeerClosed => None,` | killed by new test |
| `io_step_hs_trunc` | `lib.rs` | `Truncat` -> `Clos` | killed by `tcp` |
| `io_step_hs_authneeded` | `lib.rs` | `Some(Err(DriveError::Authenticati ... N ... eded` -> `N ...  ... ` | killed by new test |
| `io_step_hs_appdata` | `lib.rs` | `\| ... _ ... N ... n ... ` -> `=> None,\n        ... a ... S ... m ... (Err(Driv` | killed by new test |
| `io_step_recv_peerclosed` | `lib.rs` | `Event::PeerClosed => Some(Ok(None)),` -> `Event::PeerClosed => None,` | killed by `tcp` |
| `io_step_recv_data` | `lib.rs` | `Event::ApplicationData(d) => Some(Ok(Some(d))),` -> `Event::ApplicationData(_) => Some(Ok(None)),` | killed by `tcp` |
| `io_step_recv_alert` | `lib.rs` | `a ... S ... m ... (Err(DriveError::AlertReceived` -> `_ ... N ... n ... ` | killed by new test |
| `io_step_recv_hs` | `lib.rs` | `Event::HandshakeComplete \|  ... ` -> ` ... \n        Event::HandshakeComplete => Some(O` | killed by new test |
| `io_os_status` | `os.rs` | `if status < 0 {` -> `if status <= 0 {` | killed by `entropy` |
| `io_os_status2` | `os.rs` | `if status < 0 {` -> `if status > 0 {` | not killable here: a failing status is negative; `status > 0` lets a failure through, but `BCryptGenRandom` cannot be made to fail from a test (no seam; the function is the only caller). |
| `io_os_chunk` | `os.rs` | `out.chunks_mut(1 << 30)` -> `out.chunks_mut(1 << 4)` | equivalent: the chunk size of `BCryptGenRandom` calls (2^30 or 16 octets) changes how many calls fill the buffer, not what it holds. |
| `io_os_len` | `os.rs` | insert `.saturating_sub(1)` | killed by `entropy` |
| `io_os_map` | `os.rs` | `sys::fill(out).map_err(\|()\| RandomError)` -> `sys::fill(out).map_err(\|()\| RandomError).and(Ok(()))` | equivalent: `.and(Ok(()))` on a `Result<(), RandomError>` is the identity. |
| `io_rand_nofill` | `random.rs` | `os::fill_random(out)` -> `Ok(())` | killed by `entropy` |
| `io_rand_compat` | `random.rs` | insert `!` | killed by `entropy` |
| `io_rand_groups` | `random.rs` | `ServerInputs::from_random(&mut OsRandom, groups)` -> `ServerInputs::from_random(&mut OsRandom, &groups[..1])` | killed by `entropy` |
| `io_tcp_wto` | `tcp.rs` | `Duration::from_secs(30)` -> `Duration::from_millis(30)` | killed by new test |
| `io_tcp_nodelay` | `tcp.rs` | `stream.set_nodelay(true)` -> `stream.set_nodelay(false)` | killed by new test |
| `io_tcp_buf` | `tcp.rs` | `buf: vec![0; 16 * 1024 + 512],` -> `buf: vec![0; 16],` | equivalent: the read buffer size only chooses how many octets one `read` returns; the engines reassemble records from any split. |
| `io_tcp_buf2` | `tcp.rs` | `buf: vec![0; 16 * 1024 + 512],` -> `buf: vec![0; 16 * 1024],` | equivalent: as `io_tcp_buf`. |
| `io_tcp_flush_skip` | `tcp.rs` | `self.stream.write_all(&out)?;\n        self.stream.flush()` -> `self.stream.flush()` | killed by `tcp` |
| `io_tcp_peerclosed` | `tcp.rs` | `self.peer_closed \|= e == Event::PeerClosed;` -> `self.peer_closed &= e == Event::PeerClosed;` | killed by `tcp` |
| `io_tcp_told` | `tcp.rs` | ` ... lf.events.iter().any(\|e\| *e == Event::Trunc` -> `fal ... ` | killed by new test |
| `io_tcp_eofflag` | `tcp.rs` | `self.eof = true;\n        self.engine.transport_closed();` -> `self.engine.transport_closed();` | killed by `tcp` |
| `io_tcp_trclosed` | `tcp.rs` | `self.eof = true;\n        self.engine.transport_closed();` -> `self.eof = true;` | killed by `tcp` |
| `io_tcp_drain_after` | `tcp.rs` | `self.engine.transport_closed();\n        self.drain();` -> `self.engine.transport_closed();` | killed by new test |
| `io_tcp_failflush` | `tcp.rs` | `let _ = self.flush();\n                        self.drain();` -> `self.drain();` | killed by `tcp` |
| `io_tcp_failalert` | `tcp.rs` | `received.map_or( ... , DriveError::AlertReceived` -> ` ... ` | killed by `tcp` |
| `io_tcp_interrupt` | `tcp.rs` | `Err(e) if e.kind() == ErrorKind::Interrupted => {}` -> `` | not killable here: `ErrorKind::Interrupted` from `TcpStream::read` cannot be provoked on Windows or from a loopback test; the arm is a retry of a documented `read` outcome. |
| `io_tcp_wouldblock` | `tcp.rs` | `ErrorKind::WouldBlock \| ErrorKind::TimedOut` -> `ErrorKind::WouldBlock` | killed by `tcp` |
| `io_tcp_timedout` | `tcp.rs` | `ErrorKind::WouldBlock \| ErrorKind::TimedOut` -> `ErrorKind::TimedOut` | not killable here: on this host a read timeout is reported as `WouldBlock`, so the `TimedOut` alternative never runs here (the `WouldBlock` alternative is killed by the timeout tests); another platform reports `TimedOut`. |
| `io_tcp_reset_aborted` | `tcp.rs` | `ErrorKind::ConnectionReset \| ErrorKind::ConnectionAborted` -> `ErrorKind::ConnectionReset` | not killable here: `ConnectionAborted` on read needs the local stack to abort the connection; a peer reset surfaces as `ConnectionReset` on this host (the reset arm is killed by `a_reset_ends_the_stream_like_a_close`). |
| `io_tcp_reset_reset` | `tcp.rs` | `ErrorKind::ConnectionReset \| ErrorKind::ConnectionAborted` -> `ErrorKind::ConnectionAborted` | killed by `tcp` |
| `io_tcp_readtimeout` | `tcp.rs` | `self.stream.set_read_timeout(Some(left))?;` -> `self.stream.set_read_timeout(Some(left * 100))?;` | killed by `tcp` |
| `io_tcp_deadline` | `tcp.rs` | insert ` + Duration::from_secs(60)` | killed by `tcp` |
| `io_tcp_closed_err` | `tcp.rs` | `self.events.pop_front().ok_or(DriveError::Closed)` -> `self.events.pop_front().ok_or(DriveError::Timeout)` | killed by new test |
| `io_tcp_shutdown` | `tcp.rs` | `let _ = self.stream.shutdown(Shutdown::Write);` -> `` | killed by new test |
| `io_tcp_close_flush` | `tcp.rs` | `self.engine.close()?;\n        self.flush()?;` -> `self.engine.close()?;` | killed by `tcp` |
| `io_tcp_send_flush` | `tcp.rs` | `self.flush ... ?` -> ` ... ` | killed by `tcp` |
| `io_tcp_recv_deadline` | `tcp.rs` | `d ... adline` -> `Instant::now() + tim ... out` | killed by new test |
| `io_tcp_hs_deadline` | `tcp.rs` | `d ... adline` -> `Instant::now() + tim ... out` | killed by new test |
| `io_tcp_clock` | `tcp.rs` | `let now = self.clock.now_ms();` -> `let now = 0;` | killed by `tcp` |
| `a_tcp_85_eq` | `tcp.rs` | `self.peer_closed \|= e == Event::PeerClosed;` -> `self.peer_closed \|= e != Event::PeerClosed;` | killed by `tcp` |
| `a_tcp_44_int-` | `tcp.rs` | `buf: vec![0; 16 * 1024 + 512],` -> `buf: vec![0; 15 * 1024 + 512],` | equivalent: as `io_tcp_buf`. |
| `a_tcp_86_dropstmt` | `tcp.rs` | `self.events.push_back(e);` -> `();` | killed by `tcp` |
| `io_udp_peer` | `udp.rs` | `socket.peer_addr()?;` -> `` | killed by `udp` |
| `io_udp_buf` | `udp.rs` | `buf: vec![0; 65_536],` -> `buf: vec![0; 1_200],` | killed by new test |
| `io_udp_wait1ms` | `udp.rs` | `wait.max(Duration::from_millis(1))` -> `wait.min(Duration::from_millis(1))` | equivalent: `wait.min(1 ms)` instead of `.max(1 ms)` only makes the loop wake every millisecond; the loop re-reads the deadline and the engine timer each time, so every observable moment is the same. |
| `io_udp_waitmin` | `udp.rs` | `wait = wait.min(Duration::from_millis(due - now_ms));` -> `wait = wait.max(Duration::from_millis(due - now_ms));` | killed by `udp` |
| `io_udp_due` | `udp.rs` | `if due <= now_ms {` -> `if due < now_ms {` | equivalent: `due <= now` against `due < now` differs only at the millisecond the two are equal; the next pass of the loop (a 1 ms wait later) takes the other branch, and no reading of the clock inside the engine is affected beyond that millisecond. |
| `io_udp_dueadd` | `udp.rs` | `Duration::from_millis(due - now_ms)` -> `Duration::from_millis(due + now_ms)` | killed by new test |
| `io_udp_timeout_fail` | `udp.rs` | `if  ... Err(e) ...  {\n                        re` -> ` ... _ ...  ... ` | killed by `udp` |
| `io_udp_dgram_fail` | `udp.rs` | `if  ... Err(e) ...  {\n                        re` -> ` ... _ ...  ... ` | killed by `udp` |
| `io_udp_ign_refused` | `udp.rs` | `ConnectionRefused \| ErrorKind::` -> `` | not killable here: `ConnectionRefused` on a connected UDP socket is how Linux reports an ICMP port-unreachable; Windows reports `ConnectionReset` (the killed `io_udp_ign_reset`), so this arm cannot run on this host. |
| `io_udp_ign_reset` | `udp.rs` | `ErrorKind::ConnectionReset \| ` -> `` | killed by new test |
| `io_udp_ign_int` | `udp.rs` | ` \| ErrorKind::Interrupted` -> `` | not killable here: `Interrupted` on `recv`/`send` cannot be provoked from a test (no signals on Windows). |
| `io_udp_send_ign` | `udp.rs` | `Err(e) if ignorable(&e) => {}\n                ` -> `` | not killable here: on Windows the ICMP error of a connected UDP socket comes back on `recv`, never on `send`; the `send` arm needs another platform. |
| `io_udp_recv_ign` | `udp.rs` | `Err(e) if ignorable(&e) => {}\n                ` -> `` | killed by new test |
| `io_udp_wb` | `udp.rs` | ` \| ErrorKind::TimedOut` -> `` | killed by `udp` |
| `io_udp_isclosed` | `udp.rs` | `!self.events.is_empty() \|\| self.engine.is_closed()` -> `!self.events.is_empty()` | killed by new test |
| `io_udp_fail_alert` | `udp.rs` | `received.map_or( ... , DriveError::AlertReceived` -> ` ... ` | killed by `udp` |
| `io_udp_fail_flush` | `udp.rs` | `let _ = self.flush();\n        ` -> `` | killed by `udp` |
| `io_udp_close_flush` | `udp.rs` | `self.engine.close()?;\n        Ok(self.flush()?)` -> `self.engine.close()?;\n        Ok(())` | killed by new test |
| `io_udp_send_flush` | `udp.rs` | `self.flush ... ?` -> ` ... ` | killed by new test |
| `io_udp_closed_err` | `udp.rs` | `self.events.pop_front().ok_or(DriveError::Closed)` -> `self.events.pop_front().ok_or(DriveError::Timeout)` | killed by new test |
| `io_udp_clock_dgram` | `udp.rs` | `self.engine.handle_datagram(self.clock.now_ms(), &datagram)` -> `self.engine.handle_datagram(0, &datagram)` | killed by new test |
| `a_udp_111_negif` | `udp.rs` | `if due <= now_ms {` -> `if !(due <= now_ms) {` | killed by `udp` |
| `pk_err_display` | `error.rs` | `Self::Der(e) => write!(f, "DER: {e}"),` -> `Self::Der(e) => write!(f, "PEM: {e}"),` | killed by new test |
| `pk_err_nokey` | `error.rs` | `Invalid("no priva ...  key block in the PEM text` -> `KeyRejec ... d` | killed by `key` |
| `pk_err_enc` | `error.rs` | `pemkit::KeyError::Encrypted => Self::EncryptedKey,` -> `pemkit::KeyError::Encrypted => Self::KeyRejected,` | killed by `key` |
| `pk_err_unsup` | `error.rs` | `pemkit::KeyError::Unsupported(s) => Self::Unsupported(s),` -> `pemkit::KeyError::Unsupported(s) => Self::Invalid(s),` | killed by `key` |
| `pk_err_pem` | `error.rs` | `pemkit::KeyError::Pem(e) => Self::Pem(e),` -> `pemkit::KeyError::Pem(_) => Self::KeyRejected,` | killed by new test |
| `pk_named_swap` | `key.rs` | `Self::P256 => NamedCurve::Secp256r1,` -> `Self::P256 => NamedCurve::Secp384r1,` | killed by `key` |
| `pk_named_swap2` | `key.rs` | `Self::P384 => NamedCurve::Secp384r1,` -> `Self::P384 => NamedCurve::Secp256r1,` | killed by `key` |
| `pk_pq` | `key.rs` | `if pq != n {` -> `if pq == n {` | killed by `key` |
| `pk_pq_drop` | `key.rs` | `if pq != n {\n        return Err(Error::KeyRejected);\n    }` -> `` | killed by `key` |
| `pk_check_pair` | `key.rs` | `if !key.check_pair().map_err(\|_\| Error::KeyRejected)? {` -> `if key.check_pair().map_err(\|_\| Error::KeyRejected)? {` | killed by `key` |
| `pk_check_pair_drop` | `key.rs` | `if !key.check_pair().map_err(\|_\| Error::KeyRejec` -> `` | killed by `key` |
| `pk_ec_pub` | `key.rs` | `p != derived.as_slice()` -> `p == derived.as_slice()` | killed by `adapter` |
| `pk_ec_pub_drop` | `key.rs` | `k.pub ... ic.a ... _d ... ref().is_some_and(\|p\| ` -> `fa ...  ...  ... ` | killed by `key` |
| `pk_ec_len256` | `key.rs` | `exact(&k.scalar, p256::SCALAR_LEN)` -> `exact(&k.scalar, p384::SCALAR_LEN)` | killed by `adapter` |
| `pk_ec_len384` | `key.rs` | `exact(&k.scalar, p384::SCALAR_LEN)` -> `exact(&k.scalar, p256::SCALAR_LEN)` | killed by `key` |
| `pk_ec_arm` | `key.rs` | `Some(NamedCurve::Secp256r1) => {` -> `Some(NamedCurve::Secp256r1 \| NamedCurve::Secp384r1) => {` | killed by `key` |
| `pk_exact` | `key.rs` | `if secret.len() == len {` -> `if secret.len() >= len {` | killed by `key` |
| `pk_convert_other` | `key.rs` | `Unsuppor ... (\n            "private key algorith` -> `KeyRejec ... ` | killed by new test |
| `pk_hint` | `key.rs` | `let hint = curve_hint.map(\|c\| c.named().oid());` -> `let hint = None;` | killed by `key` |
| `pk_pkcs1` | `key.rs` | `rsa( ... ` -> `let _ =  ... ;\n    Err(Error::KeyRejected` | killed by `key` |
| `pk_rsa_n` | `key.rs` | `RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d)` -> `RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.e)` | killed by `key` |
| `pk_pq_q` | `key.rs` | `Uint::from_be_bytes(&k.q).and_then(\|q\| p.mul(&q))` -> `Uint::from_be_bytes(&k.p).and_then(\|q\| p.mul(&q))` | killed by `key` |
| `pk_mat_ec` | `spki.rs` | ` ... ` -> `& ... [1..]` | compile error |
| `pk_mat_rsa` | `spki.rs` | ` ... ` -> `: exponent ... : modulus` | killed by `spki` |
| `pk_desc_lead` | `spki.rs` | `8 - b.leading_zeros() as usize` -> `7 - b.leading_zeros() as usize` | killed by `spki` |
| `pk_desc_len` | `spki.rs` | `(modulus.len().saturating_sub(1)) * 8 + lead` -> `(modulus.len()) * 8 + lead` | killed by `spki` |
| `pk_desc_empty` | `spki.rs` | `.map_or(0, \|b\| 8 - b.leading_zeros() as usize);` -> `.map_or(8, \|b\| 8 - b.leading_zeros() as usize);` | killed by new test |
| `pk_desc_p256` | `spki.rs` | `} => "EC P-256".to_owned(),` -> `} => "EC P-384".to_owned(),` | killed by `spki` |
| `pk_desc_p384` | `spki.rs` | `} => "EC P-384".to_owned(),` -> `} => "EC P-256".to_owned(),` | killed by `spki` |
| `pk_spki_cert` | `spki.rs` | `Ok(x509kit::read(cert_der)?.tbs.spki.encoding)` -> `Ok(cert_der)` | killed by `adapter` |
| `pk_keyerr_rsa` | `spki.rs` | `K::KeyParameters if rsa =>` -> `K::KeyParameters if !rsa =>` | killed by `spki` |
| `pk_keyerr_wrongalg` | `spki.rs` | `{\n                 ... U ... supporte ... \n     ` -> ` ... I ... vali ... ,` | equivalent: `key_error` is called only after `spki.kind()` chose the RSA or the EC branch, so `WrongKeyAlgorithm` cannot come back from `rsa_public_key` or `ec_public_key`; the arm is defence. |
| `pk_keyerr_bits` | `spki.rs` | `subject ... i ... n ...  ...  ... a whole-octet ` -> `RSA ... need ... tw ...  posi ... ive ...  ... T` | killed by `spki` |
| `pk_keyerr_notpos` | `spki.rs` | ` ... mo ... ulu ...  ... r exponent is not ... ` -> `PublicKey ... nee ...  ... tw ...  ...  INTEGERs` | killed by `spki` |
| `pk_keyerr_point` | `spki.rs` | `EC ... int mu ... t start w ... h ... 04` -> `RSAPublicKey needs two ...  ...  ... ive ... INT` | killed by `spki` |
| `pk_pub_rsa_err` | `spki.rs` | `spki.rsa_public_key().map_err(\|e\| key_error(e, true))?` -> `spki.rsa_public_key().map_err(\|e\| key_error(e, false))?` | killed by `spki` |
| `pk_pub_ec_err` | `spki.rs` | `spki.ec_public_key().map_err(\|e\| key_error(e, false))?` -> `spki.ec_public_key().map_err(\|e\| key_error(e, true))?` | killed by new test |
| `pk_curve_swap` | `spki.rs` | `x509kit::Curve::Secp256r1 => (Curve::P256, p256::POINT_LEN),` -> `x509kit::Curve::Secp256r1 => (Curve::P256, p384::POINT_LEN),` | killed by `adapter` |
| `pk_curve_swap2` | `spki.rs` | `x509kit::Curve::Secp384r1 => (Curve::P384, p384::POINT_LEN),` -> `x509kit::Curve::Secp384r1 => (Curve::P384, p256::POINT_LEN),` | killed by `spki` |
| `pk_compressed` | `spki.rs` | `if k.form == PointForm::Compressed {` -> `if k.form != PointForm::Compressed {` | killed by `adapter` |
| `pk_compressed_drop` | `spki.rs` | `if k.form == PointForm::Compressed {\n           ` -> `` | killed by `spki` |
| `pk_pointlen` | `spki.rs` | `if k.point.len() != len {` -> `if k.point.len() > len {` | killed by `spki` |
| `pk_oncurve_swap` | `spki.rs` | `256` -> `384` | killed by `adapter` |
| `pk_oncurve_drop` | `spki.rs` | `if !on_curve {` -> `if false {` | killed by `spki` |
| `pk_oncurve_p384` | `spki.rs` | `p384::P ... blicK ... y::from_sec1_uncompressed(` -> `tr ...  ... ` | killed by new test |
| `pk_oncurve_p256` | `spki.rs` | `p256::P ... blicK ... y::from_sec1_uncompressed(` -> `tr ...  ... ` | killed by `spki` |
| `pk_cert_spki` | `spki.rs` | `public_key(&x509kit::read(cert_der)?.tbs.spki)` -> `public_key(&SubjectPublicKeyInfo::decode(cert_der)?)` | killed by `adapter` |
| `pk_fp_spki` | `spki.rs` | `Ok(sha2::sha256(spki_of_certificate(cert_der)?))` -> `Ok(sha2::sha256(cert_der))` | killed by `adapter` |
| `pk_colon_lower` | `spki.rs` | `{b:02X}` -> `{b:02x}` | killed by `adapter` |
| `pk_colon_nopad` | `spki.rs` | `{b:02X}` -> `{b:X}` | killed by `adapter` |
| `pk_colon_sep` | `spki.rs` | `s.push(':');` -> `s.push('-');` | killed by `adapter` |
| `pk_colon_first` | `spki.rs` | `if i > 0 {` -> `if i >= 0 {` | killed by `adapter` |
| `pk_pin_encode` | `spki.rs` | `pemkit::base64::encode(digest)` -> `pemkit::base64::encode(&digest[..31])` | killed by `adapter` |
| `pk_sum_ip4` | `summary.rs` | `Ipv4Addr::new(a, b, c, d)` -> `Ipv4Addr::new(d, c, b, a)` | killed by `summary` |
| `pk_sum_ip6` | `summary.rs` | `GeneralName::IpAddress(v) if v.len() == 16 =>` -> `GeneralName::IpAddress(v) if v.len() >= 16 =>` | equivalent: `x509kit` decodes an `iPAddress` in a name only when it is 4 or 16 octets (`Place::Name`), the 4-octet arm is before this one, so `len == 16` and `len >= 16` select the same names. |
| `pk_sum_other` | `summary.rs` | `_ => out.san_other += 1,` -> `_ => {}` | killed by `summary` |
| `pk_sum_dns` | `summary.rs` | `out.san.push(SanEntry::Dns(Escaped(s).to_string()))` -> `out.san.push(SanEntry::Dns(s.to_string()))` | killed by `summary` |
| `pk_sum_nb` | `summary.rs` | `not_before_unix: tbs.validity.not_before.unix,` -> `not_before_unix: tbs.validity.not_after.unix,` | killed by `summary` |
| `pk_sum_na` | `summary.rs` | `not_after_unix: tbs.validity.not_after.unix,` -> `not_after_unix: tbs.validity.not_before.unix,` | killed by `summary` |
| `pk_sum_subj` | `summary.rs` | `subject: Rfc4514(tbs.subject).to_string(),` -> `subject: Rfc4514(tbs.issuer).to_string(),` | killed by `summary` |
| `pk_sum_fp` | `summary.rs` | ` ... ert_ ... er` -> `tbs.spki.en ... o ... ing` | killed by `summary` |
| `pk_sum_spkifp` | `summary.rs` | `spki_sha256: spki::fingerprint_sha256(tbs.spki.encoding),` -> `spki_sha256: spki::fingerprint_sha256(cert_der),` | killed by `summary` |
| `pk_sum_crit` | `summary.rs` | `critical: p.critical,` -> `critical: !p.critical,` | killed by `summary` |
| `pk_sum_ca` | `summary.rs` | `ca: b.ca,` -> `ca: !b.ca,` | killed by `summary` |
| `pk_sum_pathlen` | `summary.rs` | `path_len: b.path_len_constraint,` -> `path_len: None,` | killed by `summary` |
| `pk_sum_san_oid` | `summary.rs` | `if oids::is(&p.oid, oids::SUBJECT_ALT_NAME) {` -> `if oids::is(&p.oid, oids::BASIC_CONSTRAINTS) {` | killed by `summary` |
| `pk_sum_policy` | `summary.rs` | `names ... read_san(names, &mut s),` -> `_ ... {}` | killed by `summary` |
| `pk_sum_unparsed` | `summary.rs` | `s.warnings\n                .push("an extension i` -> `` | killed by new test |
| `pk_sum_sigalg` | `summary.rs` | `cer ...  ...  ... gnature_` -> ` ... bs ... pk ... .` | killed by `summary` |
| `pk_sum_warn_san` | `summary.rs` | `_ => s.warnings.push("subjectAltName is malformed"),` -> `_ => {}` | killed by `summary` |
| `pk_sum_warn_bc` | `summary.rs` | `_ => s.warnings.push("basicConstraints is malformed"),` -> `_ => {}` | killed by new test |
| `pk_sum_display_ca` | `summary.rs` | `if b.ca { "TRUE" } else { "FALSE" }` -> `if b.ca { "FALSE" } else { "TRUE" }` | killed by `summary` |
| `pk_sum_display_crit` | `summary.rs` | `if b.critical { " (critical)" } else { "" }` -> `if b.critical { "" } else { " (critical)" }` | killed by `summary` |
| `pk_sum_display_other` | `summary.rs` | `if self.san_other > 0 {` -> `if self.san_other > 1 {` | killed by `summary` |
| `pk_sum_pubkey_unsup` | `summary.rs` | `format!( ...  ({}) ... , Oi ... tbs.spki.algorit` -> ` ...  ... .to_owne ... ` | killed by `summary` |
| `a_summary_86_int-` | `summary.rs` | `let mut o = [0u8; 16];` -> `let mut o = [0u8; 15];` | compile error |
| `cl_args_dash` | `args.rs` | `if only_positionals \|\| a == "-" \|\| !a.starts_with('-') {` -> `if only_positionals \|\| !a.starts_with('-') {` | killed by `formats` |
| `cl_args_dd` | `args.rs` | `if a == "--" {\n            only_positionals = true;` -> `if a == "--" {\n            only_positionals = false;` | killed by `formats` |
| `cl_args_help` | `args.rs` | `if name == "help" && inline.is_none() {` -> `if name == "help" {` | killed by `formats` |
| `cl_args_dup` | `args.rs` | `\|\| out.values.iter().any(\|(n, _)\| *n == flag.nam` -> `` | killed by `formats` |
| `cl_args_dup2` | `args.rs` | ` out.switches.contains(&flag.name) \|\|` -> `` | killed by `formats` |
| `cl_args_nextflag` | `args.rs` | `Some(next) if !next.starts_with("--") => {` -> `Some(next) if !next.starts_with('-') => {` | killed by `formats` |
| `cl_args_nextflag2` | `args.rs` | `Some(next) if !next.starts_with("--") => {` -> `Some(next) => {` | killed by `formats` |
| `cl_args_inline_empty` | `args.rs` | insert `.filter(\|v\| !v.is_empty())` | killed by `formats` |
| `cl_args_noval` | `args.rs` | `in ... in ... .is_some()` -> `fa ... s ... ` | killed by `formats` |
| `cl_args_npos` | `args.rs` | `if out.positionals.len() != spec.positionals.len() {` -> `if out.positionals.len() < spec.positionals.len() {` | killed by `formats` |
| `cl_args_short` | `args.rs` | `let Some(long) = a.strip_prefix("--") else {` -> `let Some(long) = a.strip_prefix('-') else {` | killed by `formats` |
| `cl_args_number` | `args.rs` | `v.parse::<u64>()` -> `v.trim().parse::<u64>()` | killed by new test |
| `cl_args_first` | `args.rs` | `.find(\|(n, _)\| *n == name)` -> `.rfind(\|(n, _)\| *n == name)` | equivalent: `find` against `rfind` over `values`: a flag given twice is refused by `parse`, so the list never holds a name twice. |
| `cl_help_flags` | `args.rs` | `if !spec.flags.is_empty() {\n        s.push_str(" [flags]");` -> `if spec.flags.is_empty() {\n        s.push_str(" [flags]");` | killed by new test |
| `cl_help_pad` | `args.rs` | `{left:<26}` -> `{left:<10}` | killed by new test |
| `a_args_143_int-` | `args.rs` | `i += 1;` -> `i += 0;` | killed by `formats` |
| `a_args_110_dropjump` | `args.rs` | `continue;` -> `();` | killed by `formats` |
| `cl_certs_legacy` | `certs.rs` | ` && !matches!(scheme.0 ...  0x0201 \| 0x0203),` -> ` ... ` | killed by new test |
| `cl_certs_legacy2` | `certs.rs` | `!matches!(scheme.0, 0x0201 \| 0x0203)` -> `!matches!(scheme.0, 0x0201)` | killed by new test |
| `cl_certs_legacy3` | `certs.rs` | `!matches!(scheme.0, 0x0201 \| 0x0203)` -> `!matches!(scheme.0, 0x0203)` | killed by `audit` |
| `cl_certs_legacy4` | `certs.rs` | `allow_legacy: version == ProtocolVersion::Tls12 &&` -> `allow_legacy: version == ProtocolVersion::Tls13 &&` | killed by `formats` |
| `cl_certs_other_alert` | `certs.rs` | `Ill ... g ... lParame ... r` -> `BadC ... rtific ...  ... ` | equivalent: `sigverify::verify_with_policy` returns only `Error::Alert` values: 140 combinations of key (P-256, P-384, RSA), scheme, signature length and version were tried and every failure was an alert, so the arm for an alert-less error never runs. |
| `cl_certs_pem_win` | `certs.rs` | `data.windows(11).take(4096)` -> `data.windows(11).take(4097)` | killed by new test |
| `cl_certs_pem_win2` | `certs.rs` | `data.windows(11).take(4096)` -> `data.windows(11).take(4095)` | killed by new test |
| `cl_certs_pem_win3` | `certs.rs` | `data.windows(11).take(4096)` -> `data.windows(11).take(8)` | killed by new test |
| `cl_certs_label` | `certs.rs` | `.filter(\|b\| b.label == "CERTIFICATE")` -> `.filter(\|b\| b.label != "PRIVATE KEY")` | killed by new test |
| `cl_certs_empty` | `certs.rs` | `if certs.is_empty() {` -> `if certs.len() > 1000 {` | killed by `commands` |
| `cl_certs_pin` | `certs.rs` | `format!("sha256:{}", hex(&self.sha256))` -> `format!("sha256:{}", hex(&self.sha256[..16]))` | killed by `commands` |
| `cl_certs_subject` | `certs.rs` | ` ... bj ... ct` -> `is ...  ... r` | killed by new test |
| `cl_certs_spki` | `certs.rs` | `spki::spki_fi ... g ... rprint_of_certificate(de` -> `No ...  ... ` | killed by `policy` |
| `cl_certs_san` | `certs.rs` | `names.join(", ")` -> `names.join(",")` | killed by new test |
| `cl_certs_notes` | `certs.rs` | `for w in &s.warnings {\n                    v.pus` -> `` | killed by new test |
| `a_certs_16_int-` | `certs.rs` | `pub sha256: [u8; 32],` -> `pub sha256: [u8; 31],` | compile error |
| `cl_common_hp_ipv6` | `common.rs` | `if inner.parse::<std::net::Ipv6Addr>().is_err() {` -> `if inner.parse::<std::net::Ipv6Addr>().is_ok() {` | killed by `formats` |
| `cl_common_port0` | `common.rs` | `if port == 0 {` -> `if port == 1 {` | killed by `formats` |
| `cl_common_ipcolon` | `common.rs` | `\|\| name.contains(':')` -> `` | killed by new test |
| `cl_common_ip_ok` | `common.rs` | `name.parse::<std::net::IpAddr>().is_ok()` -> `name.parse::<std::net::Ipv4Addr>().is_ok()` | equivalent: every textual IPv6 address contains a colon, which the second alternative of `is_ip_literal` already accepts, so parsing only IPv4 selects the same strings. |
| `cl_common_csv_trim` | `common.rs` | `.map(\|s\| s.trim().to_owned())` -> `.map(\|s\| s.to_owned())` | killed by new test |
| `cl_common_csv_empty` | `common.rs` | `if v.iter().any(String::is_empty) {` -> `if v.iter().all(String::is_empty) {` | killed by new test |
| `cl_common_vr` | `common.rs` | `if f > c {` -> `if f >= c {` | killed by `commands` |
| `cl_common_vr_def` | `common.rs` | `floor.unwrap_or(ProtocolVersion::Tls12),` -> `floor.unwrap_or(ProtocolVersion::Tls13),` | killed by `commands` |
| `cl_common_vr_def2` | `common.rs` | `ceiling.unwrap_or(ProtocolVersion::Tls13),` -> `ceiling.unwrap_or(ProtocolVersion::Tls12),` | killed by `commands` |
| `cl_common_trust_both` | `common.rs` | `E ... r("--pin and --i ...  exclude each other".` -> `Ok(T ... ust::I ... ` | killed by `policy` |
| `cl_common_trust_default` | `common.rs` | `(None, false) => Ok(Trust::Refuse),` -> `(None, false) => Ok(Trust::Insecure),` | killed by `commands` |
| `cl_common_ems_default` | `common.rs` | `None \| Some("required") => Ok(ExtendedMainSecret::Required),` -> `None \| Some("required") => Ok(ExtendedMainSecret::Off),` | killed by `commands` |
| `cl_common_ems_off` | `common.rs` | `Some("off") => Ok(ExtendedMainSecret::Off),` -> `Some("off") => Ok(ExtendedMainSecret::Required),` | killed by new test |
| `cl_common_ems_offered` | `common.rs` | `eredAndTolerated` -> `` | killed by new test |
| `cl_common_rv_default` | `common.rs` | `None \| Some("strict") => Ok(RecordVersionPolicy::Strict),` -> `None \| Some("strict") => Ok(RecordVersionPolicy::Lenient),` | killed by new test |
| `cl_common_rv_lenient` | `common.rs` | `Some("lenient") => Ok(RecordVersionPolicy::Lenient),` -> `Some("lenient") => Ok(RecordVersionPolicy::Strict),` | killed by new test |
| `cl_common_to_default` | `common.rs` | `None => Ok(10),` -> `None => Ok(11),` | killed by new test |
| `cl_common_to_zero` | `common.rs` | `Some(0) => Err("--timeout must be at least 1".to_owned()),` -> `` | killed by `policy` |
| `cl_common_to_day` | `common.rs` | `Some(n) if n > 86_400 =>` -> `Some(n) if n >= 86_400 =>` | killed by new test |
| `cl_common_to_day2` | `common.rs` | `Some(n) if n > 86_400 =>` -> `Some(n) if n > 86_401 =>` | killed by new test |
| `cl_common_13range` | `common.rs` | `=` -> `` | killed by new test |
| `cl_common_13range_hi` | `common.rs` | `5` -> `4` | killed by new test |
| `cl_common_narrow13` | `common.rs` | `f ... oor` -> `cei ... ing` | killed by `commands` |
| `cl_common_narrow12` | `common.rs` | `cei ... ing` -> `f ... oor` | killed by `commands` |
| `cl_common_narrow_cond` | `common.rs` | `\n            && args.value("max-version").is_non` -> `` | killed by new test |
| `cl_common_cfg13` | `common.rs` | `(is13 && self.ceiling >= ProtocolVersion::Tls13)` -> `(is13 && self.ceiling > ProtocolVersion::Tls13)` | killed by `commands` (hang) |
| `cl_common_cfg12` | `common.rs` | `(!is13 && self.floor <= ProtocolVersion::Tls12)` -> `(!is13 && self.floor < ProtocolVersion::Tls12)` | killed by `commands` |
| `cl_common_cfg_res` | `common.rs` | `b.resumption = store.is_some();` -> `b.resumption = store.is_none();` | killed by `commands` (hang) |
| `cl_common_sni` | `common.rs` | `server_name: args.value("sni").unwrap_or(host).to_owned(),` -> `server_name: host.to_owned(),` | killed by `session` |
| `cl_common_now` | `common.rs` | `milli` -> `sec` | killed by new test |
| `cl_common_cl_trust` | `common.rs` | `handshak` -> `tru` | killed by new test |
| `cl_common_cl_trust_code` | `common.rs` | `code: exit::TRUST,` -> `code: exit::FAILURE,` | killed by `commands` |
| `cl_common_cl_timeout_hs` | `common.rs` | `message: if handshake {` -> `message: if !handshake {` | killed by new test |
| `cl_common_cl_alert` | `common.rs` | `FA ... LURE` -> ` ... O` | killed by `commands` |
| `cl_common_cl_tls_alert` | `common.rs` | ` ... a ... S ... m ... (names::alert_name(*a))` -> `_ if false => None,\n                 ... _ ... N` | killed by new test |
| `cl_common_cl_trunc_hs` | `common.rs` | `DriveError::Truncated if handshake => Failure {` -> `DriveError::Truncated if !handshake => Failure {` | killed by `commands` |
| `cl_common_cl_trunc_code` | `common.rs` | `code: exit::TRUNCATED,` -> `code: exit::FAILURE,` | killed by `commands` |
| `cl_common_cl_closed` | `common.rs` | `F ... ILUR ... ` -> `TRUNC ... T ... D` | killed by new test |
| `cl_common_cl_io` | `common.rs` | `io` -> `usage` | killed by new test |
| `cl_common_cl_authneeded` | `common.rs` | `FAIL ... RE` -> `TR ... ST` | killed by new test |
| `cl_common_res_ok` | `common.rs` | `("outcome", Json::str(f.map_or("ok", \|f\| f.kind))),` -> `("outcome", Json::str(f.map_or("success", \|f\| f.kind))),` | killed by `policy` |
| `cl_common_res_code` | `common.rs` | insert ` + 1` | killed by `policy` |
| `cl_common_chain_idx` | `common.rs` | `("index", Json::UInt(i as u64)),` -> `("index", Json::UInt(i as u64 + 1)),` | killed by new test |
| `cl_common_chain_do` | `common.rs` | `("display_only", Json::Bool(true)),` -> `("display_only", Json::Bool(false)),` | killed by `policy` |
| `cl_common_chain_nb` | `common.rs` | `b ... fo ... e` -> `aft ...  ... ` | killed by new test |
| `cl_common_spki_null` | `common.rs` | `Json::opt_str(d.spki_sha256.map(\|p\| names::hex(&p)))` -> `Json::Null` | killed by new test |
| `a_common_349_negif` | `common.rs` | `} else if has12 && !has13 {` -> `} else if !(has12 && !has13) {` | killed by `commands` |
| `a_common_397_and` | `common.rs` | `(is13 && self.ceiling >= ProtocolVersion::Tls13)` -> `(is13 \|\| self.ceiling >= ProtocolVersion::Tls13)` | killed by `commands` |
| `a_common_564_true` | `common.rs` | `("display_only", Json::Bool(true)),` -> `("display_only", Json::Bool(false)),` | killed by `policy` |
| `a_connect_376_eq` | `connect.rs` | `if ctx.trust == Trust::Insecure {` -> `if ctx.trust != Trust::Insecure {` | killed by `policy` |
| `a_connect_761_none_some` | `connect.rs` | `n ... n` -> `s ... m` | killed by `session` |
| `a_connect_161_int` | `connect.rs` | `.unwrap_or(1000),` -> `.unwrap_or(1001),` | equivalent: 1000 ms against 1001 ms of idle wait after the last data. |
| `a_connect_657_int` | `connect.rs` | `let mut body = vec![0, 0, 0, 0];` -> `let mut body = vec![0, 0, 0, 1];` | not killable here: the lifetime hint (0 or 1 s) given to a stored TLS 1.2 ticket decides only whether the ticket or the session id is offered; both resume against the test peer and the output says "resumed" either way. |
| `a_connect_104_int` | `connect.rs` | `fn key_log(&self, random: &[u8; 32]) -> Vec<String> {` -> `fn key_log(&self, random: &[u8; 33]) -> Vec<String> {` | compile error |
| `a_connect_270_true` | `connect.rs` | `return Err(classify(&e, &ctx.rec.borrow(), true));` -> `return Err(classify(&e, &ctx.rec.borrow(), false));` | killed by `policy` |
| `a_connect_465_negif` | `connect.rs` | `if left.is_zero() {` -> `if !(left.is_zero()) {` | equivalent: inverting the exit of the 250 ms ticket wait loop skips the wait; the tickets are then read by the later `recv` and the closing `recv`, which feed the same engine, and the session file is written after both. |
| `a_connect_626_negif` | `connect.rs` | `if age > u64::from(lifetime_secs) * 1000 {` -> `if !(age > u64::from(lifetime_secs) * 1000) {` | killed by `session` |
| `a_connect_460_negif` | `connect.rs` | ` ... ` -> `!( ... )` | equivalent: the converse: waiting 250 ms for tickets in a run that asked for none costs time and reads events the next calls would have read. |
| `a_connect_291_negif` | `connect.rs` | `if rec.trust_failure.is_some() {` -> `if !(rec.trust_failure.is_some()) {` | killed by `policy` |
| `a_connect_498_and` | `connect.rs` | `let t = if received == 0 && sent > 0 {` -> `let t = if received == 0 \|\| sent > 0 {` | killed by `session` |
| `a_dtls_cmd_30_int-` | `dtls_cmd.rs` | `const DEFAULT_MTU: u64 = 1200;` -> `const DEFAULT_MTU: u64 = 1199;` | killed by new test |
| `a_dtls_cmd_239_eq` | `dtls_cmd.rs` | `if trust == Trust::Insecure {` -> `if trust != Trust::Insecure {` | killed by new test |
| `a_dtls_cmd_315_negif` | `dtls_cmd.rs` | `if trust == Trust::Insecure {` -> `if !(trust == Trust::Insecure) {` | killed by new test |
| `a_dtls_cmd_275_true` | `dtls_cmd.rs` | `return Err(classify(&e, &rec.borrow(), true));` -> `return Err(classify(&e, &rec.borrow(), false));` | killed by `commands` |
| `a_dtls_cmd_394_negif` | `dtls_cmd.rs` | `if rec.trust_failure.is_some() {` -> `if !(rec.trust_failure.is_some()) {` | killed by `commands` |
| `a_dtls_cmd_353_eq` | `dtls_cmd.rs` | `let t = if received == 0 && sent > 0 {` -> `let t = if received != 0 && sent > 0 {` | killed by new test |
| `a_dtls_cmd_277_negif` | `dtls_cmd.rs` | `if failure.has_failed() {` -> `if !(failure.has_failed()) {` | killed by `commands` |
| `a_hello_169_int-` | `hello.rs` | `if hs.len() >= 4 {` -> `if hs.len() >= 3 {` | killed by new test |
| `a_hello_49_negif` | `hello.rs` | `if r.is_empty() {` -> `if !(r.is_empty()) {` | killed by `policy` |
| `a_hello_168_int` | `hello.rs` | `pos += 5 + len;` -> `pos += 6 + len;` | killed by new test |
| `a_hello_174_int-` | `hello.rs` | `4` -> `3` | killed by `policy` |
| `a_hello_153_int` | `hello.rs` | `let mut pos = 0;` -> `let mut pos = 1;` | killed by `policy` |
| `a_hello_9_int` | `hello.rs` | `pub const SUPPORTED_VERSIONS: u16 = 43;` -> `pub const SUPPORTED_VERSIONS: u16 = 44;` | killed by `policy` |
| `a_hello_167_add` | `hello.rs` | `hs.extend_from_slice(&rest[5..5 + len]);` -> `hs.extend_from_slice(&rest[5..5 - len]);` | killed by `policy` |
| `a_hello_164_negif` | `hello.rs` | `if rest.len() < 5 + len {` -> `if !(rest.len() < 5 + len) {` | killed by `policy` |
| `a_inspect_166_int` | `inspect.rs` | `16 => {` -> `17 => {` | killed by `commands` |
| `a_inspect_520_add` | `inspect.rs` | `for line in describe_message(hs[0], &hs[4..4 + l], false) {` -> `for line in describe_message(hs[0], &hs[4..4 - l], false) {` | killed by `formats` |
| `a_inspect_352_int` | `inspect.rs` | `4` -> `5` | killed by new test |
| `a_inspect_441_minmax` | `inspect.rs` | `let frag = &rest[hdr..end.min(rest.len())];` -> `let frag = &rest[hdr..end.max(rest.len())];` | killed by `formats` |
| `a_inspect_347_dropstmt` | `inspect.rs` | `describe_certificates(&c, &mut lines);` -> `();` | killed by new test |
| `a_inspect_458_and` | `inspect.rs` | `let enc_now = encrypted \|\| (dtls && epoch > 0);` -> `let enc_now = encrypted \|\| (dtls \|\| epoch > 0);` | killed by new test |
| `a_inspect_440_ge` | `inspect.rs` | `let complete = rest.len() >= end;` -> `let complete = rest.len() > end;` | killed by new test |
| `a_inspect_319_int` | `inspect.rs` | `2 => match parse_server_hello(body) {` -> `3 => match parse_server_hello(body) {` | killed by `commands` |
| `a_inspect_482_int` | `inspect.rs` | `0` -> `1` | killed by new test |
| `a_inspect_97_eq` | `inspect.rs` | `"hex" \| "auto" if format == "hex" \|\| looks_hex => {` -> `"hex" \| "auto" if format != "hex" \|\| looks_hex => {` | killed by `formats` |
| `a_inspect_312_dropstmt` | `inspect.rs` | `extensions(&h.extensions, false, &mut lines);` -> `();` | killed by `formats` |
| `a_inspect_508_int` | `inspect.rs` | `8` -> `9` | killed by new test |
| `a_inspect_414_dropjump` | `inspect.rs` | `break;` -> `();` | compile error |
| `cl_json_ctl` | `json.rs` | `c if (c as u32) < 0x20 \|\|` -> `c if (c as u32) <= 0x20 \|\|` | killed by new test |
| `cl_json_del` | `json.rs` | `c as u32 == 0x7f` -> `c as u32 == 0x7e` | killed by `formats` |
| `cl_json_ls` | `json.rs` | `c == '\u{2028}' \|\| c == '\u{2029}'` -> `c == '\u{2028}'` | killed by `formats` |
| `cl_json_ps` | `json.rs` | `c == '\u{2028}' \|\| c == '\u{2029}'` -> `c == '\u{2029}'` | killed by `formats` |
| `cl_json_bs` | `json.rs` | `'\u{8}' => out.push_str("\\b"),` -> `` | killed by `formats` |
| `cl_json_ff` | `json.rs` | `'\u{c}' => out.push_str("\\f"),` -> `` | killed by `formats` |
| `cl_json_tab` | `json.rs` | `'\t' => out.push_str("\\t"),` -> `` | killed by `formats` |
| `cl_json_cr` | `json.rs` | `'\r' => out.push_str("\\r"),` -> `` | killed by `formats` |
| `cl_json_hex` | `json.rs` | `\\u{:04x}` -> `\\u{:x}` | killed by `formats` |
| `cl_json_arrsep` | `json.rs` | `,` -> ` ` | killed by `formats` |
| `cl_json_objsep` | `json.rs` | `,` -> `;` | killed by `formats` |
| `cl_json_null` | `json.rs` | `Self::Null => out.push_str("null"),` -> `Self::Null => out.push_str("nil"),` | killed by `formats` |
| `cl_json_optstr` | `json.rs` | `s.map_or(Self::Null, \|s\| Self::Str(s.into()))` -> `s.map_or(Self::Str(String::new()), \|s\| Self::Str(s.into()))` | killed by `policy` |
| `cl_kl_label` | `keylog.rs` | `"CLIENT_RANDOM"` -> `"CLIENT_RANDOM_"` | killed by `formats` |
| `cl_kl_swap` | `keylog.rs` | `format!("{label} {} {}", hex(random), hex(secret))` -> `format!("{label} {} {}", hex(secret), hex(random))` | killed by `formats` |
| `cl_kl_labels13` | `keylog.rs` | `cli ... nt ... s ... rver` -> `s ... rver ... cli ... nt` | killed by `formats` |
| `cl_kl_labels13b` | `keylog.rs` | `cli ... nt ... s ... rver` -> `s ... rver ... cli ... nt` | killed by `formats` |
| `cl_kl_exporter` | `keylog.rs` | `("EXPORTER_SECRET", s.exporter),` -> `` | killed by `formats` |
| `cl_kl_append` | `keylog.rs` | `opts.create(true).append(true);` -> `opts.create(true).write(true).truncate(true);` | killed by `formats` |
| `cl_kl_nl` | `keylog.rs` | `text.push('\n');` -> `` | killed by `formats` |
| `cl_kl_len` | `keylog.rs` | `flight.len() < 5 + 4 + 2 + 32` -> `flight.len() < 5 + 4 + 2 + 31` | killed by `formats` |
| `cl_kl_ctype` | `keylog.rs` | `flight[0] != 22` -> `flight[0] != 23` | killed by `formats` |
| `cl_kl_htype` | `keylog.rs` | `flight[5] != 1` -> `flight[5] != 2` | killed by `formats` |
| `cl_kl_off` | `keylog.rs` | `flight[11..43]` -> `flight[10..42]` | killed by `formats` |
| `cl_lib_json_usage` | `lib.rs` | `rest.iter().any(\|a\| a == "--json")` -> `rest.iter().any(\|a\| a == "--quiet")` | killed by new test |
| `cl_lib_exit2` | `lib.rs` | `("exit_code", json::Json::UInt(2)),` -> `("exit_code", json::Json::UInt(1)),` | killed by new test |
| `cl_lib_dtls_rest` | `lib.rs` | `& ... [1..]` -> ` ... ` | killed by `commands` |
| `cl_lib_dtls_listen` | `lib.rs` | `lis ... en` -> `connec ... ` | killed by `commands` |
| `cl_lib_dtls_help` | `lib.rs` | `Some("--help") => {` -> `Some("-h") => {` | killed by new test |
| `cl_lib_h` | `lib.rs` | `"--help" \| "help" \| "-h" =>` -> `"--help" \| "help" =>` | killed by new test |
| `cl_lib_ver` | `lib.rs` | `"--version" \| "version" =>` -> `"--version" =>` | killed by new test |
| `cl_lib_cert` | `lib.rs` | `_cert` -> `` | killed by `policy` |
| `cl_lib_probe` | `lib.rs` | `"probe" => with_spec(&probe::spec(), rest, probe::run),` -> `"probe" => with_spec(&probe::spec(), rest, connect::run),` | killed by `policy` |
| `cl_lib_help_exit` | `lib.rs` | `print!("{}", help_text(spec));\n            exit::OK` -> `print!("{}", help_text(spec));\n            exit::USAGE` | killed by `policy` |
| `cl_lib_err_eprint` | `lib.rs` | `eprintln!("tlskit {}: {e}", spec.name);` -> `` | killed by new test |
| `a_lib_57_int` | `lib.rs` | `4` -> `5` | killed by new test |
| `a_listen_307_int` | `listen.rs` | `ledger: TicketLedger::new(256),` -> `ledger: TicketLedger::new(257),` | not killable here: a ticket ledger of 257 against 256 entries differs only after 257 tickets are issued and replayed. |
| `a_listen_179_empty` | `listen.rs` | `if !s.suites.is_empty() {` -> `if !s.suites.is_empty() == false {` | killed by `policy` |
| `a_listen_421_int` | `listen.rs` | `let _ = d.next_event(Duration::from_millis(1));` -> `let _ = d.next_event(Duration::from_millis(2));` | equivalent: a 1 ms against a 2 ms look at the driver before dropping a refused connection. |
| `a_listen_222_negif` | `listen.rs` | `if s.resume {` -> `if !(s.resume) {` | killed by `policy` |
| `a_listen_290_le` | `listen.rs` | `min12: floor <= tlskit::tls::ProtocolVersion::Tls12,` -> `min12: floor < tlskit::tls::ProtocolVersion::Tls12,` | killed by `policy` |
| `a_listen_381_gt` | `listen.rs` | `if buf.len() > 70_000 {` -> `if buf.len() >= 70_000 {` | not killable here: `> 70_000` against `>= 70_000` differs at one buffered octet count that depends on how TCP splits the stream into reads; the ClientHello size cap (`need > 1 << 16`) fires first for any real message. |
| `a_listen_250_eq` | `listen.rs` | `Json::str(if code == exit::USAGE {` -> `Json::str(if code != exit::USAGE {` | killed by new test |
| `a_names_63_int` | `names.rs` | `2 => "server_hello",` -> `3 => "server_hello",` | killed by `commands` |
| `a_names_23_int` | `names.rs` | `if b.len() % 2 != 0 {` -> `if b.len() % 2 != 1 {` | killed by `commands` |
| `a_names_74_int` | `names.rs` | `20 => "finished",` -> `21 => "finished",` | killed by new test |
| `a_names_64_int` | `names.rs` | `3 => "hello_verify_request",` -> `4 => "hello_verify_request",` | killed by new test |
| `a_names_106_int-` | `names.rs` | `44 => "cookie",` -> `43 => "cookie",` | killed by new test |
| `a_names_71_int-` | `names.rs` | `14 => "server_hello_done",` -> `13 => "server_hello_done",` | killed by `commands` |
| `a_names_228_or` | `names.rs` | `\|\|` -> `&&` | killed by `commands` |
| `cl_exit_ok` | `out.rs` | `pub const OK: i32 = 0;` -> `pub const OK: i32 = 6;` | killed by `policy` |
| `cl_exit_fail` | `out.rs` | `pub const FAILURE: i32 = 1;` -> `pub const FAILURE: i32 = 7;` | killed by `policy` |
| `cl_exit_usage` | `out.rs` | `pub const USAGE: i32 = 2;` -> `pub const USAGE: i32 = 8;` | killed by `policy` |
| `cl_exit_trust` | `out.rs` | `pub const TRUST: i32 = 3;` -> `pub const TRUST: i32 = 9;` | killed by `policy` |
| `cl_exit_io` | `out.rs` | `pub const IO: i32 = 4;` -> `pub const IO: i32 = 10;` | killed by `policy` |
| `cl_exit_trunc` | `out.rs` | `pub const TRUNCATED: i32 = 5;` -> `pub const TRUNCATED: i32 = 11;` | killed by `policy` |
| `cl_out_info_quiet` | `out.rs` | `if !self.json && !self.quiet {` -> `if !self.json \|\| !self.quiet {` | killed by `commands` |
| `cl_out_info_json` | `out.rs` | `if !self.json && !self.quiet {` -> `if !self.quiet {` | killed by new test |
| `cl_out_err` | `out.rs` | `!s ... lf.json` -> `tru ... ` | killed by new test |
| `cl_out_warn_prefix` | `out.rs` | `"WARNING: {message}"` -> `"warning: {message}"` | killed by `policy` |
| `cl_out_data` | `out.rs` | `pub fn data(&self, bytes: &[u8]) {\n        if !self.json {` -> `pub fn data(&self, bytes: &[u8]) {\n        if true {` | killed by `policy` |
| `cl_out_event` | `out.rs` | `pub fn event(&self, j: &Json) {\n        if self.json {` -> `pub fn event(&self, j: &Json) {\n        if true {` | killed by `policy` |
| `a_probe_232_int-` | `probe.rs` | `Ok(v) => v.unwrap_or(1),` -> `Ok(v) => v.unwrap_or(0),` | killed by `commands` |
| `a_probe_104_int` | `probe.rs` | `5` -> `6` | compile error |
| `a_probe_228_or` | `probe.rs` | `if secs == 0 \|\| secs > 3600 {` -> `if secs == 0 && secs > 3600 {` | killed by new test |
| `a_probe_215_int-` | `probe.rs` | `("exit_code", Json::UInt(2)),` -> `("exit_code", Json::UInt(1)),` | killed by new test |
| `a_probe_225_int-` | `probe.rs` | `Ok(v) => v.unwrap_or(5),` -> `Ok(v) => v.unwrap_or(4),` | killed by new test |
| `a_probe_109_int-` | `probe.rs` | `6` -> `5` | compile error |
| `a_probe_308_ne` | `probe.rs` | `if heading != last {` -> `if heading == last {` | killed by new test |
| `cl_sess_magic` | `session.rs` | `if lines.next() != Some("tlskit-session 1") {` -> `if lines.next().is_none() {` | killed by `formats` |
| `cl_sess_empty` | `session.rs` | `if l.is_empty() {\n                continue;` -> `if l.is_empty() {\n                break;` | killed by new test |
| `cl_sess_dup` | `session.rs` | `if kv.iter().any(\|(k2, _)\| *k2 == k) {` -> `if false {` | killed by `formats` |
| `cl_sess_suite_pre` | `session.rs` | `v.strip_prefix("0x")` -> `v.strip_prefix("0x").or(Some(v))` | killed by `formats` |
| `cl_sess_psk` | `session.rs` | `if psk.len() != if sha384 { 48 } else { 32 } {` -> `if psk.len() != if sha384 { 32 } else { 48 } {` | killed by `formats` |
| `cl_sess_psk2` | `session.rs` | `if psk.len() != if sha384 { 48 } else { 32 } {` -> `if psk.len() < if sha384 { 48 } else { 32 } {` | killed by `formats` |
| `cl_sess_ident0` | `session.rs` | `if identity.is_empty() \|\| identity.len() > 0xffff {` -> `if identity.len() > 0xffff {` | killed by `formats` |
| `cl_sess_ident1` | `session.rs` | `if identity.is_empty() \|\| identity.len() > 0xffff {` -> `if identity.is_empty() \|\| identity.len() >= 0xffff {` | killed by new test |
| `cl_sess_lifetime` | `session.rs` | `lifetime_secs: u32::try_from(num("lifetime")?)` -> `lifetime_secs: u32::try_from(num("lifetime")? & 0xffff_ffff)` | killed by `formats` |
| `cl_sess_sid` | `session.rs` | `if session_id.len() > 32 {` -> `if session_id.len() >= 32 {` | killed by `formats` |
| `cl_sess_ms` | `session.rs` | `if main_secret.len() != 48 {` -> `if main_secret.len() < 48 {` | killed by new test |
| `cl_sess_ems` | `session.rs` | `"1" => true,\n                    "0" => false,` -> `"1" => false,\n                    "0" => true,` | killed by `formats` |
| `cl_sess_ticket0` | `session.rs` | `if t.is_empty() \|\| t.len() > 0xffff {` -> `if t.len() > 0xffff {` | killed by new test |
| `cl_sess_ticket1` | `session.rs` | `if t.is_empty() \|\| t.len() > 0xffff {` -> `if t.is_empty() \|\| t.len() >= 0xffff {` | killed by new test |
| `cl_sess_allowed` | `session.rs` | `find(\|(k, _)\| !allowed.contains(k))` -> `find(\|(k, _)\| allowed.contains(k) && false)` | killed by `formats` |
| `cl_sess_maxfile` | `session.rs` | `if meta.len() > MAX_FILE {` -> `if meta.len() >= MAX_FILE {` | killed by new test |
| `cl_sess_maxfile_c` | `session.rs` | `pub const MAX_FILE: u64 = 64 * 1024;` -> `pub const MAX_FILE: u64 = 64 * 1024 + 1;` | killed by new test |
| `cl_sess_notfound` | `session.rs` | `Err(e) if e.kind() == std::io::ErrorKind::NotFou` -> `` | killed by `formats` |
| `cl_sess_trunc` | `session.rs` | `opts.create(true).write(true).truncate(true);` -> `opts.create(true).write(true);` | killed by `session` |
| `cl_sess_ems_text` | `session.rs` | `u8::from(*ems)` -> `u8::from(!*ems)` | killed by `formats` |
| `cl_sess_hash_text` | `session.rs` | `if *sha384 { "sha384" } else { "sha256" }` -> `if *sha384 { "sha256" } else { "sha384" }` | killed by `formats` |
| `cl_sess_ticket_text` | `session.rs` | `if let Some(t) = ticket {\n                    s.` -> `` | killed by `formats` |
| `cl_sess_suite_text` | `session.rs` | `04` -> `` | killed by new test |
| `a_session_257_gt` | `session.rs` | `if t.is_empty() \|\| t.len() > 0xffff {` -> `if t.is_empty() \|\| t.len() >= 0xffff {` | killed by new test |
| `a_session_242_int` | `session.rs` | `if session_id.len() > 32 {` -> `if session_id.len() > 33 {` | killed by `formats` |
| `cl_trust_pin_colon` | `trust.rs` | `.filter(\|c\| *c != ':')` -> `.filter(\|c\| *c != '-')` | killed by `formats` |
| `cl_trust_pin_kind` | `trust.rs` | `"sha256" => Ok(Pin::Certificate(digest)),` -> `"sha256" => Ok(Pin::Spki(digest)),` | killed by `formats` |
| `cl_trust_pin_kind2` | `trust.rs` | `"spki-sha256" => Ok(Pin::Spki(digest)),` -> `"spki-sha256" => Ok(Pin::Certificate(digest)),` | killed by `formats` |
| `cl_trust_pin_len` | `trust.rs` | `bytes.try_into().map_err(\|_\| bad())?` -> `bytes[..32.min(bytes.len())].try_into().map_err(\|_\| bad())?` | killed by `formats` |
| `cl_trust_pinned_cert` | `trust.rs` | ` ... ` -> `key.as_ref().unwrap_or( ... )` | killed by `commands` |
| `cl_trust_pinned_spki` | `trust.rs` | `Pin::Spki(d) => key.is_some_and(\|k\| ct::eq(d, &k)),` -> `Pin::Spki(d) => ct::eq(d, &cert),` | killed by `policy` |
| `cl_trust_pinned_any` | `trust.rs` | `pins.iter().any(\|p\| match p {` -> `pins.iter().all(\|p\| match p {` | killed by `policy` |
| `cl_trust_notpinned` | `trust.rs` | `if !Self::pinned(pins, leaf) {` -> `if Self::pinned(pins, leaf) {` | killed by `commands` |
| `cl_trust_alert_pin` | `trust.rs` | `B ... dCertificate` -> `UnknownC ... ` | killed by new test |
| `cl_trust_alert_refuse` | `trust.rs` | `Unknown ...  ... ` -> `Bad ... ertific ... te` | killed by new test |
| `cl_trust_alert_nocert` | `trust.rs` | `return Verdict::Reject(Alert::BadCertificate);\n        };` -> `return Verdict::Reject(Alert::UnknownCa);\n        };` | killed by new test |
| `cl_trust_insecure` | `trust.rs` | `LeafCheck::KeyUnavailable(why) if insecure => {` -> `LeafCheck::KeyUnavailable(why) if !insecure => {` | killed by `policy` |
| `cl_trust_unavail_reject` | `trust.rs` | `R ... jec ... (Alert::BadCertificate)` -> `Acc ... p ... ` | killed by new test |
| `cl_trust_failed` | `trust.rs` | `R ... jec ... (a)` -> `Acc ... p ... ` | killed by `policy` |
| `cl_trust_record_ver` | `trust.rs` | `rec.version = Some(auth.version);\n        ` -> `` | killed by new test |
| `cl_trust_acceptany_chain` | `trust.rs` | `rec.chain = auth.certificates.iter().map(\|c\| c.t` -> `` | killed by new test |
| `cl_trust_acceptany_scheme` | `trust.rs` | `rec.scheme = Some(auth.scheme.0);\n        ` -> `` | killed by new test |
| `a_trust_43_int` | `trust.rs` | `let digest: [u8; 32] = bytes.try_into().map_err(\|_\| bad())?;` -> `let digest: [u8; 33] = bytes.try_into().map_err(\|_\| bad())?;` | compile error |

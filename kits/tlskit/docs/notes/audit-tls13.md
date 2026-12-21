# audit-tls13: the mutation audit of the TLS 1.3 engines and the facade

Scope: `src/tls13.rs`, `tls13_msg.rs`, `tls13_keys.rs`, `tls13_client.rs`, `tls13_resume.rs`, `tls13_server.rs`,
`tls13_server_resume.rs`, `tls.rs` (the facade: configuration validation, SNI, ALPN, dispatch and downgrade, the
exporter and channel-binding entry points, names), `resume.rs`, `exporter.rs`, `sigverify.rs` and `signer.rs`. The engines
are described in `tls13.md`, `tls13-server.md`, `tls-facade.md`, `tls-facade2.md`, `resume.md`, `exporter.md` and
`sigverify.md`; the independent review is `review13.md`. The new tests are in `tests/audit_tls13.rs`.

## Method

One mutant at a time: an exact-text edit of one source line, then only the relevant test binaries, each mutant in its
own build directory, and the file restored afterwards with `git diff src` checked empty (recorded per mutant by the
runner; no mutant of the final table left a diff). The runs were made in six detached worktrees of this branch, one
worker each with its own `CARGO_TARGET_DIR` under `D:/temp`, because one build of the 15 binaries took minutes on the
loaded machine; the audit worktree itself was never mutated.

* The mutants are line mutations made by a script (comparison operators and their boundaries, `&&` and `||`, `+` and
  `-`, shifts, small integer and code point literals, `true` and `false`, `if` negation, label strings, and `?` replaced
  by `.ok()`), 346 drawn at random with a quota per file, and 79 more drawn from the lines not yet drawn whose text
  names an alert, extension, ticket, binder, age, group, scheme, session id, Finished, key update, CCS and similar.
  That is 425 mutants, of which 44 did not compile (a type error in the mutated line, for example `|` => `&` between
  constants in a pattern, or an index out of range that the compiler rejects) and were not replaced. The table lists
  the 381 that compiled. One more mutant, `h000`, was written by hand after the run to prove the client twin of the
  server's `close` test (killed by `the_client_engine_is_closed_after_both_close_notifies`).
* Tier 1, in cargo's order and stopping at the first failing binary: for the TLS 1.3 files `tls13`, `tls13_server`,
  `review13`, `traces`, then `resume`, `exporter`, `tls_facade`, `facade_resume`, `sigverify`, `loopback`, `rdp_needs`;
  for `tls.rs` and `signer.rs` the facade tests first (`tls_facade`, `facade_resume`, `loopback`, `rdp_needs`), for
  `resume.rs` `resume`, `facade_resume`, `exporter`, `review13`, `traces` first, for `exporter.rs` and `sigverify.rs` their own
  binaries first, and the rest of the list afterwards. These sets come from `tests/path_map.tsv` and the module they exercise.
* Tier 2 for every survivor of tier 1: `apigaps`, `robustness_servers`, `fuzz_sweep`, then `robustness`.
* Audit: every survivor of both tiers against `cargo test --test audit_tls13`; what still survived is argued equivalent
  in the table (or killed by the soak test).
* The cap of 120 s applies to each test run (a run past it counts as killed and is marked `hangs`; none did). The build
  step had a 900 s cap because of the load of the machine. A mutant that panics or fails an assertion is killed; one
  that does not compile is not counted.

## Result

381 mutants: 289 killed by the existing tests in tier 1, 7 more in tier 2, 40 survivors killed by new tests, 2 killed
by the soak test, 43 equivalent. No open survivor. The existing suite was already strong (about 76 % of the
mutants fell to tier 1); what the new tests add is a set of boundaries and error paths that no earlier test pinned:


## Per source file

| source file | mutants | killed by the existing tests | killed in tier 2 | killed by the new tests | killed by the soak test | equivalent | did not compile |
|---|---|---|---|---|---|---|---|
| src/exporter.rs | 20 | 17 | 0 | 2 | 0 | 1 | 4 |
| src/resume.rs | 40 | 39 | 0 | 0 | 0 | 1 | 0 |
| src/signer.rs | 6 | 0 | 6 | 0 | 0 | 0 | 7 |
| src/sigverify.rs | 21 | 19 | 0 | 0 | 0 | 2 | 2 |
| src/tls.rs | 55 | 41 | 0 | 13 | 0 | 1 | 3 |
| src/tls13.rs | 66 | 55 | 0 | 3 | 0 | 8 | 10 |
| src/tls13_client.rs | 31 | 21 | 0 | 0 | 1 | 9 | 1 |
| src/tls13_keys.rs | 7 | 7 | 0 | 0 | 0 | 0 | 2 |
| src/tls13_msg.rs | 36 | 28 | 1 | 7 | 0 | 0 | 0 |
| src/tls13_resume.rs | 14 | 13 | 0 | 0 | 0 | 1 | 2 |
| src/tls13_server.rs | 65 | 40 | 0 | 9 | 1 | 15 | 9 |
| src/tls13_server_resume.rs | 20 | 9 | 0 | 6 | 0 | 5 | 4 |
| total | 381 | 289 | 7 | 40 | 2 | 43 | 44 |

## New tests (`tests/audit_tls13.rs`)

Each test was shown to fail on its mutants (the runner re-ran the survivors against the new binary only) and passes on
the unmodified code.

| Test | Kills |
|---|---|
| `skipped_early_data_may_use_the_whole_budget` | m077 (budget `<` vs `<=`) |
| `a_client_hello_record_that_spans_the_key_change_kills_the_server` | m108 |
| `the_server_engine_is_closed_after_both_close_notifies`, `the_client_engine_is_closed_after_both_close_notifies` | m097, h000 |
| `an_alpn_list_of_exactly_65535_octets_is_accepted` | m120, m132, m135, b060 |
| `signer_scheme_lists_are_checked`, `the_tls13_signer_uses_the_first_configured_scheme` | m335, m340, m345 (also killed in tier 2) |
| `every_extension_of_the_table_is_judged_in_every_server_message` | m272, m280 (code point and table mutants of `tls13_msg`) |
| `exporter_limits_are_exact`, `exporter_labels_are_printable_ascii` | m301, m300 |
| `the_ticket_age_window_is_inclusive`, `a_ticket_is_refused_at_the_instant_its_lifetime_ends`, `a_ticket_issued_after_the_clock_passed_2_pow_32_ms_resumes`, `a_ticket_lifetime_of_seven_days_is_allowed`, `the_ticket_ledger_refuses_beyond_its_capacity_until_an_entry_may_be_forgotten` | m230, b073, m229, m241, m236, m240 |
| `psk_key_exchange_modes_list_is_validated`, `server_configuration_limits_are_exact` | m028, m069, m103 |
| `a_bad_host_name_in_the_client_hello_is_a_decode_error`, `trailing_octets_in_the_key_share_extension_are_a_decode_error` | m088, m107 |
| `a_host_name_is_not_taken_for_an_ip_literal`, `scheme_and_group_names_follow_the_registry` | m123, b024, m128 |
| `a_malformed_server_hello_is_left_to_the_tls13_engine`, `a_header_only_server_hello_is_judged_at_once`, `the_first_server_record_may_announce_16640_octets` | m134, m153, m155, m131, b021, m143 |
| `malformed_certificate_requests_are_decode_errors` | m029, m275 |
| `the_message_buffer_splits_coalesced_messages_and_bounds_their_size` | b050, b067 |
| `a_session_id_echo_of_33_octets_is_a_decode_error`, `a_certificate_message_longer_than_2_pow_24_is_an_error` | b070, b030 |
| `a_change_cipher_spec_after_the_handshake_is_refused` | b000 |
| `compatibility_mode_sends_one_change_cipher_spec_after_a_retry` | m006 |
| `the_servers_key_update_refusals_reach_the_caller` | m093 |
| `the_automatic_key_update_near_the_usage_limit_asks_for_nothing` (default run: both ends fast-forwarded to 50 records short of the signal; `soak_the_automatic_key_update_near_the_usage_limit_from_zero` is the same from sequence number zero, gated on `TLSKIT_SOAK`, run nightly) | m218, m073 |

Reaching the sender's key usage limit from zero takes 23.7 million records each way (`record_tls13.rs`: AES-GCM
limit 23,726,566 less a margin of 1024). The default run therefore moves both ends' sequence numbers forward with the
hidden `fast_forward_sequences` of `Client` and `Server` (wave 2 follow-up, branch `slow`; it never moves backwards,
so no nonce is reused) and walks the last 50 records, in about a second. The same test from sequence number zero is
`soak_the_automatic_key_update_near_the_usage_limit_from_zero`, gated on the environment variable `TLSKIT_SOAK` (an
`#[ignore]` needs a ROADMAP row) and run nightly by `.github/workflows/nightly.yml`: `TLSKIT_SOAK=1 cargo test --release
--test audit_tls13 soak -- --nocapture` (about 4 minutes in release, passes on the unmodified code). The fast test
was run against `m218` and `m073` and fails on both. Run against the mutants `self.hs.key_update(false)` =>
`(true)` of `Client::send_application_data` (m218) and of `Server::send_application_data` (m073) it fails with "a
KeyUpdate that asks nothing is answered with nothing" (both runs made in release mode in the mutant worktrees).

The extension table test uses Table 1 of RFC 9846 section 4.3 as read through `primarysource`
(`rfc_read RFC9846§4.3`; `rfc_cite`: RFC 9846§4.3¶10 lines 1589-1596, the table that follows it). Not read for this
audit: RFC 9846 sections 4.6 and 4.7 (the ticket lifetime limit of `MAX_TICKET_LIFETIME_SECS` is taken from the source
comment, unverified here), and sections 5 and 6 beyond what the existing review notes record.

## Equivalent mutants

The reasons are in the table. They fall into a few kinds:

* **Boundaries of 2^48 KeyUpdates** (m001, m013, m031, m045, m054, m109, m111): the counter is private and compared only
  with 2^48 - 1; reaching it needs 2^48 calls.
* **Dropped `?` after a call that cannot fail here** (the `.ok()` mutants): an `abort` whose only error is a failed
  alert record write, with the alert returned next either way; pump writes and key installs for suites and keys the
  engine itself produced; `Writer::vec8` of an empty body; an `export_into` of 32 octets; a seal over a correctly sized
  buffer. The result is the same in every reachable state.
* **Redundant checks**: m096 and b011 (a second ClientHello must equal the first, and a missing `signature_algorithms`
  is also caught by `require_signature_algorithms`), m119 (the queued alert sets `dead` too), m235 (two conditions that
  are true together for a ticket of another hash).
* **Internal consistency**: the ticket record version written and read as one constant (m231), a capacity hint (m224),
  flags not read after the Finished (m244, b044), a generation counter observable only at 2^48 (m205), strength values
  compared only with 384 (m314, m332), a binder length refused by `vec8` before and after (m178, b039).

## What this audit does not claim

* The mutants are a sample (425 of the 1,272 candidate mutations the script produced for these files), not every mutant. Whole
  classes were not tried: removing a statement, replacing a function body, changing a match arm. The key schedule
  labels and the transcript are covered by the RFC 8448 traces (`traces`).
  The HKDF, record and X25519 code under them is the subject of other audits.
* Tier 2 and the audit pass ran the survivors only; the 289 mutants killed in tier 1 were not re-run against the new file.
* The soak test was run twice against the mutants and once on the unmodified code; the fast variant is part of the default run, the full soak runs nightly.

## The mutants

`m...` are the random draws, `b...` the keyword-filtered draws. Result `killed` names the first test binary that
failed (and its first failing test where cargo printed it); a mutant killed in tier 2 says so.

| id | site | mutation (old => new) | result | by or why |
|---|---|---|---|---|
| b000 | tls13_server.rs:2061 | `self.rx.set_compat_ccs_allowed(false);` => `self.rx.set_compat_ccs_allowed(true);` | survived, killed by new test | audit_tls13: a_change_cipher_spec_after_the_handshake_is_refused |
| b001 | resume.rs:981 | `if !self.extended_main_secret && !policy.allow_legacy_without_ems {` => `if !(!self.extended_main_secret && !policy.allow_legacy_without_ems) {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| b003 | resume.rs:685 | `let mut at = self.binders_at + 2;` => `let mut at = self.binders_at + 3;` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| b004 | tls13_server.rs:483 | `if grp.is_some() != ks.is_some() \|\| (!has_psk && (sig.is_none() \|\| grp.is_none())) {` => `if grp.is_some() == ks.is_some() \|\| (!has_psk && (sig.is_none() \|\| grp.is_none())) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| b005 | tls13.rs:1687 | `alg.expand_label(current.as_bytes(), b"traffic upd", b"", alg.len())` => `alg.expand_label(current.as_bytes(), b"Xraffic upd", b"", alg.len())` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| b006 | resume.rs:965 | `Some(age) => age >= u64::from(policy.max_age_secs) * 1000,` => `Some(age) => age > u64::from(policy.max_age_secs) * 1000,` | killed | resume (tls12_resumed_session_checks) |
| b007 | tls13_server.rs:777 | `if cfg.groups[..i].contains(g) {` => `if !(cfg.groups[..i].contains(g)) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| b008 | tls13_msg.rs:189 | `r.finish()?;` => `r.finish().ok();` | killed | tls13 (every_truncation_and_extension_of_a_server_message_is_a_decode_error) |
| b009 | tls13_server.rs:1555 | `if request > 1 {` => `if !(request > 1) {` | killed | review13 (server_post_handshake_and_finished_rules) |
| b010 | tls13_server.rs:1416 | `let s_ap = alg.derive(master.as_bytes(), b"s ap traffic", &hash)?;` => `let s_ap = alg.derive(master.as_bytes(), b"X ap traffic", &hash)?;` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| b011 | tls13_server.rs:483 | `if grp.is_some() != ks.is_some() \|\| (!has_psk && (sig.is_none() \|\| grp.is_none())) {` => `if grp.is_some() != ks.is_some() \|\| (!has_psk && (sig.is_none() && grp.is_none())) {` | equivalent | the same MissingExtension comes from require_signature_algorithms for a hello that lacks signature_algorithms, and from the first clause for one that lacks supported_groups |
| b012 | tls.rs:615 | `\|\| n.len() > 255` => `\|\| n.len() > 256` | killed | tls_facade (config_refuses_invalid_combinations_precisely) |
| b013 | tls13_server.rs:2052 | `self.rx.key_update()?;` => `self.rx.key_update().ok();` | equivalent | key_update of the receiving half cannot fail (it does not enforce the generation limit) |
| b014 | tls13.rs:1187 | `if sh.legacy_version != 0x0303 {` => `if sh.legacy_version == 0x0303 {` | killed | review13 (client_alert_handling) |
| b015 | tls.rs:1317 | `if rest.len() < 5 + len {` => `if !(rest.len() < 5 + len) {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| b016 | tls.rs:1006 | `key_share_groups: vec![tls13::NamedGroup(config.groups[0])],` => `key_share_groups: vec![tls13::NamedGroup(config.groups[1])],` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| b017 | tls13_client.rs:510 | `if a == Alert::CloseNotify {` => `if a != Alert::CloseNotify {` | killed | review13 (records_alert_rules) |
| b018 | resume.rs:746 | `if b.len() < 32 {` => `if b.len() < 33 {` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| b019 | tls13_server.rs:533 | `if p.is_empty() {` => `if !(p.is_empty()) {` | killed | tls13_server (alpn_and_server_name) |
| b020 | tls13_server.rs:1484 | `if body.len() != alg.len() {` => `if body.len() == alg.len() {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| b021 | tls.rs:1322 | `if hs.len() >= 4 {` => `if hs.len() >= 5 {` | survived, killed by new test | audit_tls13: a_header_only_server_hello_is_judged_at_once |
| b022 | resume.rs:1160 | `while self.sessions.len() >= self.max_entries {` => `while self.sessions.len() > self.max_entries {` | killed | resume (tls12_session_store) |
| b023 | tls13.rs:1455 | `self.classify(e, ext::IN_ENCRYPTED_EXTENSIONS, &[])?;` => `self.classify(e, ext::IN_ENCRYPTED_EXTENSIONS, &[]).ok();` | killed | review13 (client_encrypted_extensions_rules) |
| b024 | tls.rs:548 | `if p.is_empty() \|\| p.len() > 3 \|\| !p.bytes().all(\|b\| b.is_ascii_digit()) {` => `if p.is_empty() \|\| p.len() > 4 \|\| !p.bytes().all(\|b\| b.is_ascii_digit()) {` | survived, killed by new test | audit_tls13: a_host_name_is_not_taken_for_an_ip_literal |
| b025 | tls13_server.rs:509 | `if find(&exts, ext::PRE_SHARED_KEY).is_some() {` => `if !(find(&exts, ext::PRE_SHARED_KEY).is_some()) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| b026 | tls13_server.rs:1994 | `if a == Alert::CloseNotify {` => `if a != Alert::CloseNotify {` | killed | tls13_server (key_update_and_close_over_records) |
| b027 | resume.rs:507 | `Some(age) if age <= u64::from(self.lifetime_secs) * 1000 => age,` => `Some(age) if age <= u64::from(self.lifetime_secs) * 1001 => age,` | killed | resume (tls13_psk_resumption) |
| b028 | tls13_server.rs:472 | `if compression != [0] {` => `if compression != [1] {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| b029 | resume.rs:1178 | `!(s.server_name.eq_ignore_ascii_case(server_name) && s.session_id == session_id)` => `!(s.server_name.eq_ignore_ascii_case(server_name) && s.session_id != session_id)` | killed | facade_resume (tls12_a_failed_connection_makes_the_client_forget_the_session) |
| b030 | tls13_msg.rs:179 | `w.u24(u32::try_from(body.len()).map_err(\|_\| Error::TooLong("handshake message"))?)?;` => `w.u24(u32::try_from(body.len()).map_err(\|_\| Error::TooLong("handshake message"))?).ok();` | survived, killed by new test | audit_tls13: a_certificate_message_longer_than_2_pow_24_is_an_error |
| b031 | tls13_server.rs:2021 | `.write(ContentType::Handshake, &message, &mut self.output)?;` => `.write(ContentType::Handshake, &message, &mut self.output).ok();` | equivalent | error path unreachable: the call fails only on a record write over the key usage limit (2^24.5 records, the soak test's territory) or an unknown suite, neither possible here; the result is the same Ok otherwise |
| b032 | resume.rs:305 | `if ticket.is_empty() {` => `if !(ticket.is_empty()) {` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| b033 | resume.rs:989 | `if self.session_id.is_empty() && ticket.is_none() {` => `if self.session_id.is_empty() \|\| ticket.is_none() {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| b034 | tls13.rs:729 | `if cfg.key_share_groups[..i].contains(g) {` => `if !(cfg.key_share_groups[..i].contains(g)) {` | killed | review13 (client_alert_handling) |
| b035 | tls.rs:610 | `if self.signature_schemes.is_empty() {` => `if !(self.signature_schemes.is_empty()) {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| b036 | tls.rs:944 | `[21, 3, 3, 0, 2, 2, alert.to_u8()]` => `[22, 3, 3, 0, 2, 2, alert.to_u8()]` | killed | rdp_needs (random_source_failure_is_an_error) |
| b037 | tls13_client.rs:399 | `self.abort(Alert::InternalError)?;` => `self.abort(Alert::InternalError).ok();` | equivalent | abort's only error is a failed write of the alert record, which cannot fail (plaintext or under a fresh key); the caller returns the alert as the error next either way |
| b038 | resume.rs:947 | `if session_id.len() > 32 {` => `if session_id.len() > 33 {` | killed | resume (tls12_resumed_session_checks) |
| b039 | tls13.rs:756 | `if m.is_empty() \|\| m.len() > 255 {` => `if m.is_empty() \|\| m.len() > 256 {` | equivalent | a list of 256 modes is refused by Writer::vec8 when the ClientHello is built, so Handshake::new fails either way |
| b040 | tls.rs:885 | `let (_, data) = extensions.iter().find(\|(t, _)\| *t == ALPN)?;` => `let (_, data) = extensions.iter().find(\|(t, _)\| *t != ALPN)?;` | killed | facade_resume (the_accessors_report_what_was_negotiated) |
| b041 | tls13_server_resume.rs:92 | `if ticket.len() < NONCE_LEN + TAG_LEN {` => `if ticket.len() <= NONCE_LEN + TAG_LEN {` | equivalent | a ticket of exactly nonce plus tag (empty plaintext) cannot be authentic: only this server seals, and it never seals nothing |
| b042 | tls13.rs:1496 | `if !c.context.is_empty() {` => `if !(!c.context.is_empty()) {` | killed | review13 (client_alert_handling) |
| b043 | tls13.rs:1783 | `Alert::CloseNotify if self.state == State::Connected => {` => `Alert::CloseNotify if self.state != State::Connected => {` | killed | review13 (client_alert_handling) |
| b044 | tls13.rs:1643 | `self.ccs_sent = true;` => `self.ccs_sent = false;` | equivalent | ccs_sent is not read after the Finished |
| b045 | tls13_client.rs:551 | `if level == Level::Application && self.stage == Stage::ApplicationKeys {` => `if level == Level::Application \|\| self.stage == Stage::ApplicationKeys {` | killed | tls13 (client_key_update_over_records) |
| b046 | tls13_client.rs:570 | `self.rx.key_update()?;` => `self.rx.key_update().ok();` | equivalent | key_update of the receiving half cannot fail (it does not enforce the generation limit) |
| b047 | tls13_client.rs:538 | `if self.stage == Stage::Start {` => `if self.stage != Stage::Start {` | killed | review13 (records_change_cipher_spec_rules) |
| b049 | tls13_msg.rs:210 | `if sid.len() > 32 {` => `if sid.len() >= 32 {` | killed | review13 (client_second_client_hello_is_the_first_with_only_the_allowed_changes) |
| b050 | tls13_msg.rs:324 | `if self.buf.len() < 4 + len {` => `if self.buf.len() < 5 + len {` | survived, killed by new test | audit_tls13: the_message_buffer_splits_coalesced_messages_and_bounds_their_size |
| b051 | tls13.rs:1221 | `if v.len() != 2 {` => `if v.len() == 2 {` | killed | review13 (client_alert_handling) |
| b052 | sigverify.rs:237 | `let legacy_hash = spec.hash == HashAlg::Sha1;` => `let legacy_hash = spec.hash != HashAlg::Sha1;` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| b053 | tls13.rs:1632 | `let c_ap = alg.derive(master.as_bytes(), b"c ap traffic", &hash)?;` => `let c_ap = alg.derive(master.as_bytes(), b"X ap traffic", &hash)?;` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| b054 | tls13_msg.rs:47 | `pub(crate) const PSK_KEY_EXCHANGE_MODES: u16 = 45;` => `pub(crate) const PSK_KEY_EXCHANGE_MODES: u16 = 46;` | killed | tls13 (client_hello_encode) |
| b055 | tls.rs:625 | `if p.is_empty() \|\| p.len() > 255 {` => `if p.is_empty() && p.len() > 255 {` | killed | tls_facade (config_refuses_invalid_combinations_precisely) |
| b056 | tls13.rs:1714 | `self.send_key_update(false)?;` => `self.send_key_update(true)?;` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| b057 | tls13_client.rs:622 | `self.hs.key_update(false)?;` => `self.hs.key_update(false).ok();` | equivalent | hs.key_update(false) cannot fail here: the connection was checked open just before, no request is outstanding, and the 2^48 limit is unreachable |
| b058 | tls13.rs:1694 | `if request > 1 {` => `if request >= 1 {` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| b059 | tls13.rs:1633 | `let s_ap = alg.derive(master.as_bytes(), b"s ap traffic", &hash)?;` => `let s_ap = alg.derive(master.as_bytes(), b"X ap traffic", &hash)?;` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| b060 | tls.rs:625 | `if p.is_empty() \|\| p.len() > 255 {` => `if p.is_empty() \|\| p.len() >= 255 {` | survived, killed by new test | audit_tls13: an_alpn_list_of_exactly_65535_octets_is_accepted |
| b061 | tls13.rs:1482 | `if list.is_empty() \|\| list.remaining() % 2 != 0 {` => `if list.is_empty() \|\| list.remaining() % 2 != 1 {` | killed | review13 (client_certificate_request_rules_and_the_answer) |
| b062 | tls.rs:548 | `if p.is_empty() \|\| p.len() > 3 \|\| !p.bytes().all(\|b\| b.is_ascii_digit()) {` => `if p.is_empty() \|\| p.len() >= 3 \|\| !p.bytes().all(\|b\| b.is_ascii_digit()) {` | killed | rdp_needs (sni_absent_for_ip_literal_and_alpn_optional) |
| b063 | tls13.rs:1276 | `if cookie.is_none() && group.is_none() {` => `if !(cookie.is_none() && group.is_none()) {` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| b064 | tls13_msg.rs:210 | `if sid.len() > 32 {` => `if !(sid.len() > 32) {` | killed | review13 (client_alert_handling) |
| b065 | tls13_server_resume.rs:267 | `if CipherSuite(rec.suite).hash().map(kdf_of) != Some(hash) \|\| rec.psk.len() != hash.len() ` => `if CipherSuite(rec.suite).hash().map(kdf_of) != Some(hash) \|\| rec.psk.len() == hash.len() ` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| b066 | tls13.rs:867 | `if !self.legacy.cipher_suites.is_empty() {` => `if !(!self.legacy.cipher_suites.is_empty()) {` | killed | tls13 (client_hello_encode) |
| b067 | tls13_msg.rs:324 | `if self.buf.len() < 4 + len {` => `if self.buf.len() <= 4 + len {` | survived, killed by new test | audit_tls13: the_message_buffer_splits_coalesced_messages_and_bounds_their_size |
| b068 | exporter.rs:126 | `legacy_ok: false,` => `legacy_ok: true,` | killed | exporter (extended_master_secret_gate) |
| b069 | exporter.rs:64 | `b"server finished",` => `b"Xerver finished",` | killed | exporter (reserved_labels_are_refused) |
| b070 | tls13_msg.rs:210 | `if sid.len() > 32 {` => `if sid.len() > 33 {` | survived, killed by new test | audit_tls13: a_session_id_echo_of_33_octets_is_a_decode_error |
| b071 | exporter.rs:359 | `if first_finished_verify_data.is_empty() {` => `if !(first_finished_verify_data.is_empty()) {` | killed | exporter (channel_binding_end_point_and_unique) |
| b072 | sigverify.rs:262 | `if version == ProtocolVersion::Tls13 && have != want {` => `if version != ProtocolVersion::Tls13 && have != want {` | killed | review13 (certificate_verify_policy_refuses_pkcs1_sha1_and_wrong_curve) |
| b073 | tls13_server_resume.rs:271 | `if age_ms >= u64::from(rec.lifetime_secs) * 1000 {` => `if age_ms > u64::from(rec.lifetime_secs) * 1000 {` | survived, killed by new test | audit_tls13: a_ticket_is_refused_at_the_instant_its_lifetime_ends |
| b074 | exporter.rs:157 | `check(label, context.unwrap_or(&[]), out.len())?;` => `check(label, context.unwrap_or(&[]), out.len()).ok();` | killed | exporter (export_into_checks_the_buffer_length) |
| b075 | tls13_msg.rs:242 | `if cert.is_empty() {` => `if !(cert.is_empty()) {` | killed | review13 (client_alert_handling) |
| b076 | tls13_msg.rs:324 | `if self.buf.len() < 4 + len {` => `if !(self.buf.len() < 4 + len) {` | killed | review13 (handshake_message_size_bound_is_a_documented_deviation) |
| b077 | sigverify.rs:266 | `if version == ProtocolVersion::Tls12 && weak && !policy.allow_legacy {` => `if version == ProtocolVersion::Tls12 && weak \|\| !policy.allow_legacy {` | killed | review13 (certificate_verify_policy_refuses_pkcs1_sha1_and_wrong_curve) |
| m000 | tls13.rs:851 | `.find(\|(id, _)\| id == g)` => `.find(\|(id, _)\| id != g)` | killed | review13 (client_alert_handling) |
| m001 | tls13.rs:1713 | `if request == 1 && self.write_generation < (1 << 48) - 1 {` => `if request == 1 && self.write_generation < (1 << 48) - 2 {` | equivalent | needs 2^48 KeyUpdates; the counter is private and only compared with 2^48-1, so no run reaches the boundary (the record layer's twin limit is unit tested in record_tls13) |
| m003 | tls13.rs:1750 | `if self.state != State::Connected \|\| self.closure.write {` => `if self.state == State::Connected \|\| self.closure.write {` | killed | tls13 (key_update_is_answered_and_the_secrets_ratchet) |
| m004 | tls13.rs:1760 | `if request_peer {` => `if !(request_peer) {` | killed | tls13 (key_update_is_answered_and_the_secrets_ratchet) |
| m006 | tls13.rs:1311 | `self.ccs_sent = true;` => `self.ccs_sent = false;` | survived, killed by new test | audit_tls13: compatibility_mode_sends_one_change_cipher_spec_after_a_retry |
| m009 | tls13.rs:900 | `if retry.is_none() {` => `if !(retry.is_none()) {` | killed | traces (rfc8448_hello_retry_request_byte_for_byte) |
| m010 | tls13.rs:1214 | `if tail == DOWNGRADE_TLS12 \|\| tail == DOWNGRADE_TLS11 {` => `if tail != DOWNGRADE_TLS12 \|\| tail == DOWNGRADE_TLS11 {` | killed | review13 (client_server_hello_version_negotiation_extension) |
| m011 | tls13.rs:1504 | `self.classify(e, ext::IN_CERTIFICATE, &[])?;` => `self.classify(e, ext::IN_CERTIFICATE, &[]).ok();` | killed | review13 (client_certificate_rules) |
| m012 | tls13.rs:1472 | `if !ext::IN_CERTIFICATE_REQUEST.contains(&e.typ) && ext::KNOWN.contains(&e.typ) {` => `if !ext::IN_CERTIFICATE_REQUEST.contains(&e.typ) \|\| ext::KNOWN.contains(&e.typ) {` | killed | review13 (client_certificate_request_rules_and_the_answer) |
| m013 | tls13.rs:1713 | `if request == 1 && self.write_generation < (1 << 48) - 1 {` => `if request == 1 && self.write_generation < (1 << 48) + 1 {` | equivalent | needs 2^48 KeyUpdates; the counter is private and only compared with 2^48-1, so no run reaches the boundary (the record layer's twin limit is unit tested in record_tls13) |
| m014 | tls13.rs:943 | `let header_len = 4 + body.len() + 2;` => `let header_len = 5 + body.len() + 2;` | killed | traces (rfc8448_hello_retry_request_byte_for_byte) |
| m016 | tls13.rs:1169 | `if valid_here.contains(&e.typ) {` => `if !(valid_here.contains(&e.typ)) {` | killed | review13 (client_alert_handling) |
| m017 | tls13.rs:77 | `0x1302 => Some(HashAlg::Sha384),` => `0x1303 => Some(HashAlg::Sha384),` | killed | review13 (client_finished_rules) |
| m021 | tls13.rs:1559 | `self.state == State::WaitAuthentication` => `self.state != State::WaitAuthentication` | killed | review13 (records_alert_rules) |
| m022 | tls13.rs:1268 | `if !self.ephemerals.iter().any(\|(id, _)\| *id == g) {` => `if !self.ephemerals.iter().any(\|(id, _)\| *id != g) {` | killed | tls13 (hello_retry_request_checks) |
| m023 | tls13.rs:1200 | `if sh.compression != 0 {` => `if sh.compression == 0 {` | killed | review13 (client_alert_handling) |
| m024 | tls13.rs:737 | `sid == if cfg.compatibility_mode { 32 } else { 0 }` => `sid == if cfg.compatibility_mode { 32 } else { 1 }` | killed | review13 (client_alert_handling) |
| m025 | tls13.rs:87 | `0x1302 \| 0x1303 => Some(32),` => `0x1302 \| 0x1302 => Some(32),` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| m026 | tls13.rs:1170 | `if offered \|\| without_offer.contains(&e.typ) {` => `if !(offered \|\| without_offer.contains(&e.typ)) {` | killed | review13 (client_alert_handling) |
| m027 | tls13.rs:70 | `pub const AES_256_GCM_SHA384: Self = Self(0x1302);` => `pub const AES_256_GCM_SHA384: Self = Self(0x1303);` | killed | review13 (server_key_schedule_every_suite_with_a_hello_retry_request) |
| m028 | tls13.rs:756 | `if m.is_empty() \|\| m.len() > 255 {` => `if m.is_empty() && m.len() > 255 {` | survived, killed by new test | audit_tls13: psk_key_exchange_modes_list_is_validated |
| m029 | tls13.rs:1482 | `if list.is_empty() \|\| list.remaining() % 2 != 0 {` => `if list.is_empty() && list.remaining() % 2 != 0 {` | survived, killed by new test | audit_tls13: malformed_certificate_requests_are_decode_errors |
| m030 | tls13.rs:762 | `if i + 1 != cfg.extensions.len() {` => `if i + 1 == cfg.extensions.len() {` | killed | tls13 (client_hello_configuration_is_validated) |
| m031 | tls13.rs:1713 | `if request == 1 && self.write_generation < (1 << 48) - 1 {` => `if request == 1 && self.write_generation < (1 << 49) - 1 {` | equivalent | needs 2^48 KeyUpdates; the counter is private and only compared with 2^48-1, so no run reaches the boundary (the record layer's twin limit is unit tested in record_tls13) |
| m032 | tls13.rs:1344 | `if e.typ == ext::PRE_SHARED_KEY {` => `if e.typ != ext::PRE_SHARED_KEY {` | killed | review13 (client_alert_handling) |
| m033 | tls13.rs:1265 | `if !self.cfg.supported_groups.contains(&g) \|\| self.shares_sent.contains(&g) {` => `if !self.cfg.supported_groups.contains(&g) && self.shares_sent.contains(&g) {` | killed | review13 (client_hello_retry_request_hostile_but_well_formed) |
| m034 | tls13.rs:1310 | `if self.cfg.compatibility_mode && !self.ccs_sent {` => `if !(self.cfg.compatibility_mode && !self.ccs_sent) {` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m036 | tls13.rs:908 | `data.bytes(&alloc::vec![0u8; *target - have]);` => `data.bytes(&alloc::vec![0u8; *target + have]);` | killed | traces (rfc8448_hello_retry_request_byte_for_byte) |
| m037 | tls13.rs:1310 | `if self.cfg.compatibility_mode && !self.ccs_sent {` => `if self.cfg.compatibility_mode \|\| !self.ccs_sent {` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m038 | tls13.rs:704 | `if cfg.cipher_suites.is_empty() \|\| cfg.cipher_suites.iter().any(\|s\| s.hash().is_none()) {` => `if !(cfg.cipher_suites.is_empty() \|\| cfg.cipher_suites.iter().any(\|s\| s.hash().is_none()))` | killed | review13 (client_alert_handling) |
| m039 | tls13.rs:737 | `sid == if cfg.compatibility_mode { 32 } else { 0 }` => `sid != if cfg.compatibility_mode { 32 } else { 0 }` | killed | review13 (client_alert_handling) |
| m040 | tls13.rs:1190 | `if sh.session_id_echo != self.session_id.as_slice() {` => `if sh.session_id_echo == self.session_id.as_slice() {` | killed | review13 (client_alert_handling) |
| m041 | tls13.rs:1256 | `if c.is_empty() {` => `if !(c.is_empty()) {` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m042 | tls13.rs:1642 | `if self.cfg.compatibility_mode && !self.ccs_sent {` => `if self.cfg.compatibility_mode \|\| !self.ccs_sent {` | killed | tls13 (client_certificate_unsupported) |
| m043 | tls13.rs:87 | `0x1302 \| 0x1303 => Some(32),` => `0x1302 \| 0x1303 => Some(33),` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| m044 | tls13.rs:1265 | `if !self.cfg.supported_groups.contains(&g) \|\| self.shares_sent.contains(&g) {` => `if !(!self.cfg.supported_groups.contains(&g) \|\| self.shares_sent.contains(&g)) {` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m045 | tls13.rs:1756 | `if self.write_generation >= (1 << 48) - 1 {` => `if self.write_generation > (1 << 48) - 1 {` | equivalent | needs 2^48 KeyUpdates; the counter is private and only compared with 2^48-1, so no run reaches the boundary (the record layer's twin limit is unit tested in record_tls13) |
| m046 | tls13.rs:1301 | `th.update(&[ht::MESSAGE_HASH, 0, 0, h1_len]);` => `th.update(&[ht::MESSAGE_HASH, 1, 0, h1_len]);` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| m047 | tls13.rs:1363 | `if !self.shares_sent.contains(&group) {` => `if !(!self.shares_sent.contains(&group)) {` | killed | review13 (client_alert_handling) |
| m048 | tls13.rs:108 | `pub const SECP256R1: Self = Self(0x0017);` => `pub const SECP256R1: Self = Self(0x0016);` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m049 | tls13.rs:707 | `if cfg.supported_groups.is_empty() {` => `if !(cfg.supported_groups.is_empty()) {` | killed | review13 (client_alert_handling) |
| m050 | tls13.rs:972 | `if self.retry.is_none() {` => `if !(self.retry.is_none()) {` | killed | review13 (client_alert_handling) |
| m051 | tls13.rs:1208 | `let is_hrr = sh.random == HELLO_RETRY_REQUEST_RANDOM;` => `let is_hrr = sh.random != HELLO_RETRY_REQUEST_RANDOM;` | killed | review13 (client_alert_handling) |
| m052 | tls13.rs:1404 | `let s_hs = alg.derive(handshake.as_bytes(), b"s hs traffic", &hash)?;` => `let s_hs = alg.derive(handshake.as_bytes(), b"X hs traffic", &hash)?;` | killed | review13 (client_alert_handling) |
| m053 | tls13.rs:1714 | `self.send_key_update(false)?;` => `self.send_key_update(false).ok();` | equivalent | send_key_update only fails past the 2^48 limit or on an hkdf error with lengths that are fixed here |
| m054 | tls13.rs:1713 | `if request == 1 && self.write_generation < (1 << 48) - 1 {` => `if request == 1 && self.write_generation <= (1 << 48) - 1 {` | equivalent | needs 2^48 KeyUpdates; the counter is private and only compared with 2^48-1, so no run reaches the boundary (the record layer's twin limit is unit tested in record_tls13) |
| m055 | tls13.rs:563 | `matches!(scheme, 0x0403 \| 0x0503 \| 0x0603 \| 0x0804..=0x080b)` => `matches!(scheme, 0x0403 \| 0x0502 \| 0x0603 \| 0x0804..=0x080b)` | killed | tls13_server (client_against_server_over_records) |
| m056 | tls13.rs:1713 | `if request == 1 && self.write_generation < (1 << 48) - 1 {` => `if request != 1 && self.write_generation < (1 << 48) - 1 {` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| m057 | tls13.rs:943 | `let header_len = 4 + body.len() + 2;` => `let header_len = 4 + body.len() + 3;` | killed | traces (rfc8448_hello_retry_request_byte_for_byte) |
| m059 | tls13.rs:1694 | `if request > 1 {` => `if request > 2 {` | killed | review13 (client_key_update_values_and_post_handshake_messages) |
| m061 | tls13_server.rs:416 | `r.finish()?;` => `r.finish().ok();` | killed | review13 (server_client_hello_version_and_mandatory_extensions) |
| m062 | tls13_server.rs:1872 | `self.abort(Alert::UnexpectedMessage)?;` => `self.abort(Alert::UnexpectedMessage).ok();` | equivalent | abort's only error is a failed write of the alert record, which cannot fail (plaintext or under a fresh key); the caller returns the alert as the error next either way |
| m063 | tls13_server.rs:1198 | `if !free.contains(t) && h.ext(*t) != Some(d.as_slice()) {` => `if !free.contains(t) && h.ext(*t) == Some(d.as_slice()) {` | killed | review13 (server_key_schedule_every_suite_with_a_hello_retry_request) |
| m064 | tls13_server.rs:2036 | `self.tx.install(suite, keys.secret.as_bytes())?;` => `self.tx.install(suite, keys.secret.as_bytes()).ok();` | equivalent | error path unreachable: the call fails only on a record write over the key usage limit (2^24.5 records, the soak test's territory) or an unknown suite, neither possible here; the result is the same Ok otherwise |
| m066 | tls13_server.rs:1132 | `.extend_from_slice(&[ht::MESSAGE_HASH, 0, 0, h1_len]);` => `.extend_from_slice(&[ht::MESSAGE_HASH, 1, 0, h1_len]);` | killed | facade_resume (tls13_resumption_through_a_hello_retry_request) |
| m067 | tls13_server.rs:1444 | `if self.server_name.is_some() {` => `if !(self.server_name.is_some()) {` | killed | tls13_server (alpn_and_server_name) |
| m068 | tls13_server.rs:992 | `if h.ext(ext::PRE_SHARED_KEY).is_none() {` => `if !(h.ext(ext::PRE_SHARED_KEY).is_none()) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m069 | tls13_server.rs:785 | `.any(\|c\| c.is_empty() \|\| c.len() >= 1 << 24)` => `.any(\|c\| c.is_empty() \|\| c.len() >= 2 << 24)` | survived, killed by new test | audit_tls13: server_configuration_limits_are_exact |
| m070 | tls13_server.rs:1864 | `self.abort(Alert::UnexpectedMessage)?;` => `self.abort(Alert::UnexpectedMessage).ok();` | equivalent | abort's only error is a failed write of the alert record, which cannot fail (plaintext or under a fresh key); the caller returns the alert as the error next either way |
| m071 | tls13_server.rs:1140 | `self.ccs_sent = true;` => `self.ccs_sent = false;` | killed | tls13_server (hello_retry_request_message) |
| m072 | tls13_server.rs:808 | `if cfg.server_names.iter().any(String::is_empty) {` => `if !(cfg.server_names.iter().any(String::is_empty)) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m073 | tls13_server.rs:2093 | `self.hs.key_update(false)?;` => `self.hs.key_update(true)?;` | survived, killed by the soak test and now by the fast variant | audit_tls13: the_automatic_key_update_near_the_usage_limit_asks_for_nothing |
| m074 | tls13_server.rs:2070 | `let level = u8::from(!a.is_closure()) + 1;` => `let level = u8::from(!a.is_closure()) - 1;` | killed | tls13_server (a_bad_client_finished_over_records_is_decrypt_error_and_nothing_is_readable_after) |
| m075 | tls13_server.rs:1574 | `if request == 1 && self.write_generation < (1 << 48) - 1 {` => `if request == 2 && self.write_generation < (1 << 48) - 1 {` | killed | review13 (server_post_handshake_and_finished_rules) |
| m077 | tls13_server.rs:1929 | `if left < total {` => `if left <= total {` | survived, killed by new test | audit_tls13: skipped_early_data_may_use_the_whole_budget |
| m080 | tls13_server.rs:854 | `self.state == State::Failed` => `self.state != State::Failed` | killed | review13 (server_client_hello_key_share_validation) |
| m081 | tls13_server.rs:1555 | `if request > 1 {` => `if request > 2 {` | killed | review13 (server_post_handshake_and_finished_rules) |
| m083 | tls13_server.rs:2054 | `self.rx.install(suite, keys.secret.as_bytes())?;` => `self.rx.install(suite, keys.secret.as_bytes()).ok();` | equivalent | error path unreachable: the call fails only on a record write over the key usage limit (2^24.5 records, the soak test's territory) or an unknown suite, neither possible here; the result is the same Ok otherwise |
| m084 | tls13_server.rs:443 | `if compression.is_empty() {` => `if !(compression.is_empty()) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m085 | tls13_server.rs:761 | `if cfg.cipher_suites.is_empty() \|\| cfg.cipher_suites.iter().any(\|s\| s.hash().is_none()) {` => `if cfg.cipher_suites.is_empty() && cfg.cipher_suites.iter().any(\|s\| s.hash().is_none()) {` | killed | tls13_server (configuration_is_validated) |
| m086 | tls13_server.rs:1037 | `&& !self` => `\|\| !self` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m087 | tls13_server.rs:689 | `update_requested_outstanding: false,` => `update_requested_outstanding: true,` | killed | tls13_server (key_update_and_close_over_records) |
| m088 | tls13_server.rs:596 | `if name.is_empty() \|\| !name.is_ascii() {` => `if name.is_empty() && !name.is_ascii() {` | survived, killed by new test | audit_tls13: a_bad_host_name_in_the_client_hello_is_a_decode_error |
| m089 | tls13_server.rs:1126 | `th.update(&[ht::MESSAGE_HASH, 0, 0, h1_len]);` => `th.update(&[ht::MESSAGE_HASH, 0, 1, h1_len]);` | killed | review13 (server_key_schedule_every_suite_with_a_hello_retry_request) |
| m090 | tls13_server.rs:483 | `if grp.is_some() != ks.is_some() \|\| (!has_psk && (sig.is_none() \|\| grp.is_none())) {` => `if grp.is_some() != ks.is_some() \|\| (!has_psk \|\| (sig.is_none() \|\| grp.is_none())) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m091 | tls13_server.rs:1210 | `if h.shares.len() != 1 \|\| h.shares[0].0 != g {` => `if h.shares.len() != 1 \|\| h.shares[1].0 != g {` | killed | review13 (server_key_schedule_every_suite_with_a_hello_retry_request) |
| m092 | tls13_server.rs:2089 | `if !self.is_connected() {` => `if !(!self.is_connected()) {` | killed | tls13_server (a_bad_client_finished_over_records_is_decrypt_error_and_nothing_is_readable_after) |
| m093 | tls13_server.rs:2106 | `self.hs.key_update(request_peer)?;` => `self.hs.key_update(request_peer).ok();` | survived, killed by new test | audit_tls13: the_servers_key_update_refusals_reach_the_caller |
| m094 | tls13_server.rs:1243 | `self.send_server_hello(th, &h, suite, alg, group, psk)?;` => `self.send_server_hello(th, &h, suite, alg, group, psk).ok();` | equivalent | error path unreachable: the call fails only on a record write over the key usage limit (2^24.5 records, the soak test's territory) or an unknown suite, neither possible here; the result is the same Ok otherwise |
| m095 | tls13_server.rs:1806 | `if self.dead {` => `if !(self.dead) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m096 | tls13_server.rs:1240 | `if psk.is_none() {` => `if !(psk.is_none()) {` | equivalent | the second ClientHello after a HelloRetryRequest must equal the first, which was validated; the repeated signature_algorithms requirement cannot differ |
| m097 | tls13_server.rs:1664 | `if self.state == State::Connected && self.closure.peer {` => `if self.state != State::Connected && self.closure.peer {` | survived, killed by new test | audit_tls13: the_server_engine_is_closed_after_both_close_notifies |
| m100 | tls13_server.rs:1970 | `if !self.early_checked && r.is_ok() && self.hs.early_data_offered() {` => `if !self.early_checked \|\| r.is_ok() && self.hs.early_data_offered() {` | killed | tls13_server (early_data_beyond_the_budget_is_bad_record_mac) |
| m101 | tls13_server.rs:410 | `matches!(scheme, 0x0403 \| 0x0503 \| 0x0603 \| 0x0804..=0x080b)` => `matches!(scheme, 0x0403 \| 0x0503 \| 0x0603 \| 0x0805..=0x080b)` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m102 | tls13_server.rs:678 | `ccs_sent: false,` => `ccs_sent: true,` | killed | review13 (server_server_hello_and_flight_shape) |
| m103 | tls13_server.rs:805 | `if cfg.alpn.iter().any(\|p\| p.is_empty() \|\| p.len() > 255) {` => `if cfg.alpn.iter().any(\|p\| p.is_empty() \|\| p.len() > 256) {` | survived, killed by new test | audit_tls13: server_configuration_limits_are_exact |
| m104 | tls13_server.rs:740 | `if h.extensions.last().map(\|(t, _)\| *t) != Some(ext::PRE_SHARED_KEY) {` => `if h.extensions.last().map(\|(t, _)\| *t) == Some(ext::PRE_SHARED_KEY) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m105 | tls13_server.rs:1892 | `if h.content_type != ContentType::ApplicationData {` => `if h.content_type == ContentType::ApplicationData {` | killed | tls13_server (early_data_records_are_skipped_by_trial_decryption) |
| m106 | tls13_server.rs:452 | `if legacy_version != 0x0303 {` => `if legacy_version == 0x0303 {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m107 | tls13_server.rs:492 | `kr.finish()?;` => `kr.finish().ok();` | survived, killed by new test | audit_tls13: trailing_octets_in_the_key_share_extension_are_a_decode_error |
| m108 | tls13_server.rs:2074 | `self.dead = true;` => `self.dead = false;` | survived, killed by new test | audit_tls13: a_client_hello_record_that_spans_the_key_change_kills_the_server |
| m109 | tls13_server.rs:1617 | `if self.write_generation >= (1 << 48) - 1 {` => `if self.write_generation >= (1 << 48) - 2 {` | equivalent | needs 2^48 KeyUpdates; the counter is private and only compared with 2^48-1, so no run reaches the boundary (the record layer's twin limit is unit tested in record_tls13) |
| m110 | tls13_server.rs:1817 | `self.abort(Alert::InternalError)?;` => `self.abort(Alert::InternalError).ok();` | equivalent | abort's only error is a failed write of the alert record, which cannot fail (plaintext or under a fresh key); the caller returns the alert as the error next either way |
| m111 | tls13_server.rs:1596 | `self.write_generation += 1;` => `self.write_generation += 2;` | equivalent | needs 2^48 KeyUpdates; the counter is private and only compared with 2^48-1, so no run reaches the boundary (the record layer's twin limit is unit tested in record_tls13) |
| m112 | tls13_server.rs:848 | `self.state == State::Connected && !self.closure.write` => `self.state != State::Connected && !self.closure.write` | killed | tls13_server (client_against_server_over_records) |
| m113 | tls13_server.rs:793 | `\|\| inputs.random[24..] == DOWNGRADE_TLS12` => `\|\| inputs.random[24..] != DOWNGRADE_TLS12` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m114 | tls13_server.rs:1952 | `self.abort(a)?;` => `self.abort(a).ok();` | equivalent | abort's only error is a failed write of the alert record, which cannot fail (plaintext or under a fresh key); the caller returns the alert as the error next either way |
| m115 | tls13_server.rs:447 | `if r.is_empty() {` => `if !(r.is_empty()) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m116 | tls13_server.rs:2072 | `.write(ContentType::Alert, &[level, a.to_u8()], &mut self.output)?;` => `.write(ContentType::Alert, &[level, a.to_u8()], &mut self.output).ok();` | equivalent | error path unreachable: the call fails only on a record write over the key usage limit (2^24.5 records, the soak test's territory) or an unknown suite, neither possible here; the result is the same Ok otherwise |
| m117 | tls13_server.rs:1315 | `let derived = alg.derive(early.as_bytes(), b"derived", &empty_hash)?;` => `let derived = alg.derive(early.as_bytes(), b"Xerived", &empty_hash)?;` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m118 | tls13_server.rs:1919 | `_ => false,` => `_ => true,` | killed | tls13_server (early_data_records_are_skipped_by_trial_decryption) |
| m119 | tls13_server.rs:2046 | `self.dead = true;` => `self.dead = false;` | equivalent | the alert the abort queues is pumped next and its Action::Alert sets dead too |
| m120 | tls.rs:630 | `if total > 0xffff {` => `if total >= 0xffff {` | survived, killed by new test | audit_tls13: an_alpn_list_of_exactly_65535_octets_is_accepted |
| m121 | tls.rs:568 | `if self.cipher_suites.is_empty() {` => `if !(self.cipher_suites.is_empty()) {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m122 | tls.rs:1247 | `if config.ems != ExtendedMainSecret::Off && plan.is_none_or(\|p\| p.send_ems) {` => `if config.ems == ExtendedMainSecret::Off && plan.is_none_or(\|p\| p.send_ems) {` | killed | facade_resume (tls12_ceiling_resumption_and_the_extended_main_secret_policy) |
| m123 | tls.rs:548 | `if p.is_empty() \|\| p.len() > 3 \|\| !p.bytes().all(\|b\| b.is_ascii_digit()) {` => `if p.is_empty() \|\| p.len() > 3 && !p.bytes().all(\|b\| b.is_ascii_digit()) {` | survived, killed by new test | audit_tls13: a_host_name_is_not_taken_for_an_ip_literal |
| m124 | tls.rs:944 | `[21, 3, 3, 0, 2, 2, alert.to_u8()]` => `[21, 3, 3, 1, 2, 2, alert.to_u8()]` | killed | rdp_needs (random_source_failure_is_an_error) |
| m125 | tls.rs:1323 | `let need = 4` => `let need = 5` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m126 | tls.rs:406 | `const SUITES_13: [u16; 3] = [0x1301, 0x1302, 0x1303];` => `const SUITES_13: [u16; 3] = [0x1300, 0x1302, 0x1303];` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m127 | tls.rs:1321 | `pos += 5 + len;` => `pos += 5 - len;` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m128 | tls.rs:913 | `0x0601 => Some("rsa_pkcs1_sha512"),` => `0x0600 => Some("rsa_pkcs1_sha512"),` | survived, killed by new test | audit_tls13: scheme_and_group_names_follow_the_registry |
| m129 | tls.rs:701 | `self.resumption && self.session_store.is_some()` => `self.resumption \|\| self.session_store.is_some()` | killed | facade_resume (a_resuming_hello_asks_for_tickets_and_offers_what_is_stored) |
| m130 | tls.rs:944 | `[21, 3, 3, 0, 2, 2, alert.to_u8()]` => `[21, 3, 4, 0, 2, 2, alert.to_u8()]` | killed | rdp_needs (random_source_failure_is_an_error) |
| m131 | tls.rs:1322 | `if hs.len() >= 4 {` => `if hs.len() > 4 {` | survived, killed by new test | audit_tls13: a_header_only_server_hello_is_judged_at_once |
| m132 | tls.rs:630 | `if total > 0xffff {` => `if total > 0xfffe {` | survived, killed by new test | audit_tls13: an_alpn_list_of_exactly_65535_octets_is_accepted |
| m133 | tls.rs:911 | `0x0401 => Some("rsa_pkcs1_sha256"),` => `0x0400 => Some("rsa_pkcs1_sha256"),` | killed | facade_resume (the_accessors_report_what_was_negotiated) |
| m134 | tls.rs:1343 | `r.vec8()?;` => `r.vec8().ok();` | survived, killed by new test | audit_tls13: a_malformed_server_hello_is_left_to_the_tls13_engine |
| m135 | tls.rs:628 | `total += 1 + p.len();` => `total += 2 + p.len();` | survived, killed by new test | audit_tls13: an_alpn_list_of_exactly_65535_octets_is_accepted |
| m136 | tls.rs:565 | `if self.floor > self.ceiling {` => `if !(self.floor > self.ceiling) {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m137 | tls.rs:746 | `if self.alpn.is_empty() {` => `if !(self.alpn.is_empty()) {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m138 | tls.rs:588 | `any12 = true;` => `any12 = false;` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m139 | tls.rs:1320 | `hs.extend_from_slice(&rest[5..5 + len]);` => `hs.extend_from_slice(&rest[5..5 - len]);` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m140 | tls.rs:542 | `if name.contains(':') {` => `if !(name.contains(':')) {` | killed | rdp_needs (sni_absent_for_ip_literal_and_alpn_optional) |
| m142 | tls.rs:1652 | `if self.undecided.is_some() {` => `if !(self.undecided.is_some()) {` | killed | facade_resume (the_accessors_report_what_was_negotiated) |
| m143 | tls.rs:1314 | `if typ != 22 \|\| len > 16384 + 256 {` => `if typ != 22 \|\| len > 16384 - 256 {` | survived, killed by new test | audit_tls13: the_first_server_record_may_announce_16640_octets |
| m144 | tls.rs:1675 | `if self.undecided.is_some() {` => `if !(self.undecided.is_some()) {` | killed | facade_resume (the_accessors_report_what_was_negotiated) |
| m145 | tls.rs:573 | `if self.cipher_suites[..i].contains(&s) {` => `if !(self.cipher_suites[..i].contains(&s)) {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m146 | tls.rs:944 | `[21, 3, 3, 0, 2, 2, alert.to_u8()]` => `[21, 3, 3, 0, 3, 2, alert.to_u8()]` | killed | rdp_needs (random_source_failure_is_an_error) |
| m147 | tls.rs:1082 | `if config.any_ecdhe_12() {` => `if !(config.any_ecdhe_12()) {` | killed | tls_facade (combined_hello_offers_both_versions) |
| m149 | tls.rs:944 | `[21, 3, 3, 0, 2, 2, alert.to_u8()]` => `[21, 3, 3, 0, 2, 3, alert.to_u8()]` | killed | rdp_needs (random_source_failure_is_an_error) |
| m150 | tls.rs:593 | `if self.ceiling >= ProtocolVersion::Tls13 && !any13 {` => `if self.ceiling > ProtocolVersion::Tls13 && !any13 {` | killed | tls_facade (config_refuses_invalid_combinations_precisely) |
| m151 | tls.rs:1011 | `compatibility_mode: config.middlebox_compatibility \|\| !hello_id.is_empty(),` => `compatibility_mode: config.middlebox_compatibility && !hello_id.is_empty(),` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m152 | tls.rs:551 | `if p.parse::<u16>().map_or(true, \|v\| v > 255) {` => `if !(p.parse::<u16>().map_or(true, \|v\| v > 255)) {` | killed | rdp_needs (sni_absent_for_ip_literal_and_alpn_optional) |
| m153 | tls.rs:1342 | `r.take(32)?;` => `r.take(32).ok();` | survived, killed by new test | audit_tls13: a_malformed_server_hello_is_left_to_the_tls13_engine |
| m154 | tls.rs:549 | `return false;` => `return true;` | killed | rdp_needs (sni_absent_for_ip_literal_and_alpn_optional) |
| m155 | tls.rs:1350 | `r.finish()?;` => `r.finish().ok();` | survived, killed by new test | audit_tls13: a_malformed_server_hello_is_left_to_the_tls13_engine |
| m156 | tls.rs:1313 | `let len = usize::from(u16::from_be_bytes([h[3], h[4]]));` => `let len = usize::from(u16::from_be_bytes([h[4], h[4]]));` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m157 | tls.rs:288 | `self.failed.set(true);` => `self.failed.set(false);` | killed | rdp_needs (random_source_failure_is_an_error) |
| m158 | tls.rs:1121 | `.filter(\|s\| !(s.extended_main_secret && config.ems == ExtendedMainSecret::Off));` => `.filter(\|s\| !(s.extended_main_secret \|\| config.ems == ExtendedMainSecret::Off));` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m159 | tls.rs:1025 | `let undecided = if config.floor <= ProtocolVersion::Tls12 {` => `let undecided = if config.floor < ProtocolVersion::Tls12 {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m160 | tls.rs:1324 | `+ ((usize::from(hs[1]) << 16) \| (usize::from(hs[2]) << 8) \| usize::from(hs[3]));` => `+ ((usize::from(hs[1]) << 16) \| (usize::from(hs[3]) << 8) \| usize::from(hs[3]));` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m161 | tls.rs:1252 | `w.vec16(\|w\| w.vec8(\|_\| Ok(())))?;` => `w.vec16(\|w\| w.vec8(\|_\| Ok(()))).ok();` | equivalent | Writer::vec8 of an empty body cannot fail |
| m162 | tls.rs:577 | `if self.ceiling < ProtocolVersion::Tls13 {` => `if self.ceiling <= ProtocolVersion::Tls13 {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m163 | tls.rs:987 | `draw::<32>(&mut *rng)?.to_vec()` => `draw::<33>(&mut *rng)?.to_vec()` | killed | tls_facade (middlebox_compatibility_sends_a_session_id_that_is_not_resumption) |
| m164 | tls.rs:944 | `[21, 3, 3, 0, 2, 2, alert.to_u8()]` => `[21, 4, 3, 0, 2, 2, alert.to_u8()]` | killed | rdp_needs (random_source_failure_is_an_error) |
| m165 | tls.rs:1317 | `if rest.len() < 5 + len {` => `if rest.len() <= 5 + len {` | killed | facade_resume (the_accessors_report_what_was_negotiated) |
| m166 | resume.rs:118 | `Self::Sha384 => 48,` => `Self::Sha384 => 49,` | killed | resume (tls13_binder_sha384_follows_the_formulas) |
| m167 | resume.rs:187 | `if binder_key.len() != H::OUTPUT_LEN \|\| transcript_hash.len() != H::OUTPUT_LEN {` => `if binder_key.len() != H::OUTPUT_LEN \|\| transcript_hash.len() == H::OUTPUT_LEN {` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m168 | resume.rs:309 | `r.finish()?;` => `r.finish().ok();` | killed | resume (tls13_new_session_ticket_decode_rejects_malformed) |
| m169 | resume.rs:187 | `if binder_key.len() != H::OUTPUT_LEN \|\| transcript_hash.len() != H::OUTPUT_LEN {` => `if binder_key.len() == H::OUTPUT_LEN \|\| transcript_hash.len() != H::OUTPUT_LEN {` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m170 | resume.rs:1134 | `while self.tickets.len() >= self.max_entries {` => `while self.tickets.len() > self.max_entries {` | killed | resume (session_store_single_use_and_bounds) |
| m171 | resume.rs:746 | `if b.len() < 32 {` => `if !(b.len() < 32) {` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m172 | resume.rs:389 | `lifetime_secs: nst.lifetime.min(MAX_TICKET_LIFETIME_SECS),` => `lifetime_secs: nst.lifetime.max(MAX_TICKET_LIFETIME_SECS),` | killed | resume (engines_use_resume_building_blocks) |
| m173 | resume.rs:726 | `if ids.remaining() < 7 {` => `if !(ids.remaining() < 7) {` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m174 | resume.rs:782 | `if psk_hash != suite_hash \|\| (key_share_required && !key_share_present) {` => `if psk_hash != suite_hash \|\| (key_share_required \|\| !key_share_present) {` | killed | facade_resume (tls13_alpn_is_answered_on_the_full_and_the_resumed_handshake) |
| m175 | resume.rs:1051 | `if resumed {` => `if !(resumed) {` | killed | resume (tls12_resumed_session_checks) |
| m176 | resume.rs:687 | `at += 1;` => `at += 2;` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m177 | resume.rs:237 | `if ct::eq(expected.as_bytes(), binder) {` => `if !(ct::eq(expected.as_bytes(), binder)) {` | killed | facade_resume (tls13_alpn_is_answered_on_the_full_and_the_resumed_handshake) |
| m178 | resume.rs:635 | `if !(32..=255).contains(&n) {` => `if !(32..=256).contains(&n) {` | equivalent | a binder of 256 octets is refused by Writer::vec8 (TooLong) in the next lines, so the same Err |
| m179 | resume.rs:842 | `if ticket.is_empty() {` => `if !(ticket.is_empty()) {` | killed | facade_resume (tls12_resumption_by_session_id_and_by_ticket) |
| m180 | resume.rs:1154 | `&& s.session_id == session.session_id;` => `\|\| s.session_id == session.session_id;` | killed | facade_resume (tls12_a_server_that_forgot_the_session_gets_a_full_handshake) |
| m181 | resume.rs:507 | `Some(age) if age <= u64::from(self.lifetime_secs) * 1000 => age,` => `Some(age) if age < u64::from(self.lifetime_secs) * 1000 => age,` | killed | resume (tls13_ticket_age_and_lifetime) |
| m182 | resume.rs:167 | `if psk.len() != H::OUTPUT_LEN {` => `if psk.len() == H::OUTPUT_LEN {` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m183 | resume.rs:668 | `self.bytes.len() - self.binders_at` => `self.bytes.len() + self.binders_at` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m184 | resume.rs:870 | `age >= u64::from(bound) * 1000` => `age > u64::from(bound) * 1000` | killed | resume (tls12_new_session_ticket_decode) |
| m185 | resume.rs:614 | `if identities.is_empty() \|\| identities.len() != binder_lens.len() {` => `if identities.is_empty() && identities.len() != binder_lens.len() {` | killed | resume (tls13_offered_psks_extension) |
| m186 | resume.rs:681 | `.any(\|(b, &n)\| b.len() != n)` => `.any(\|(b, &n)\| b.len() == n)` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m187 | resume.rs:947 | `if session_id.len() > 32 {` => `if session_id.len() >= 32 {` | killed | facade_resume (a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec) |
| m188 | resume.rs:494 | `Some(age) => age > self.lifetime_secs as u64 * 1000,` => `Some(age) => age > self.lifetime_secs as u64 * 1001,` | killed | resume (session_store_single_use_and_bounds) |
| m189 | resume.rs:1023 | `(false, false) if !policy.allow_legacy_without_ems => Err(Error::Invalid(` => `(true, false) if !policy.allow_legacy_without_ems => Err(Error::Invalid(` | killed | resume (tls12_resumed_session_checks) |
| m190 | resume.rs:540 | `Self::PskKe => 0,` => `Self::PskKe => 1,` | killed | resume (tls13_offered_psks_extension) |
| m191 | resume.rs:740 | `if bs.remaining() < 33 {` => `if bs.remaining() < 34 {` | killed | facade_resume (tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake) |
| m192 | resume.rs:965 | `Some(age) => age >= u64::from(policy.max_age_secs) * 1000,` => `Some(age) => age >= u64::from(policy.max_age_secs) * 1001,` | killed | resume (tls12_resumed_session_checks) |
| m193 | resume.rs:494 | `Some(age) => age > self.lifetime_secs as u64 * 1000,` => `Some(age) => age >= self.lifetime_secs as u64 * 1000,` | killed | resume (tls13_ticket_age_and_lifetime) |
| m194 | resume.rs:1050 | `!offered_session_id.is_empty() && server_hello_session_id == offered_session_id;` => `!offered_session_id.is_empty() \|\| server_hello_session_id == offered_session_id;` | killed | resume (tls12_resumed_session_checks) |
| m195 | resume.rs:865 | `let bound = if self.lifetime_hint_secs == 0 {` => `let bound = if self.lifetime_hint_secs == 1 {` | killed | resume (tls12_new_session_ticket_decode) |
| m196 | tls13_client.rs:586 | `let level = u8::from(!a.is_closure()) + 1;` => `let level = u8::from(!a.is_closure()) + 2;` | killed | tls13 (client_over_records) |
| m197 | tls13_client.rs:420 | `self.abort(a)?;` => `self.abort(a).ok();` | equivalent | abort's only error is a failed write of the alert record, which cannot fail (plaintext or under a fresh key); the caller returns the alert as the error next either way |
| m198 | tls13_client.rs:492 | `self.dead = true;` => `self.dead = false;` | killed | tls13 (client_record_level_errors_are_fatal_alerts) |
| m199 | tls13_client.rs:674 | `if alert.is_closure() {` => `if !(alert.is_closure()) {` | killed | rdp_needs (caller_can_send_fatal_alert) |
| m200 | tls13_client.rs:335 | `self.complete && !self.dead && self.hs.is_connected()` => `self.complete && !self.dead \|\| self.hs.is_connected()` | killed | tls13 (client_over_records) |
| m201 | tls13_client.rs:407 | `if self.dead \|\| self.hs.peer_closed() {` => `if !(self.dead \|\| self.hs.peer_closed()) {` | killed | review13 (records_alert_rules) |
| m202 | tls13_client.rs:495 | `if self.dead {` => `if !(self.dead) {` | killed | review13 (records_alert_rules) |
| m203 | tls13_client.rs:671 | `if self.dead {` => `if !(self.dead) {` | killed | rdp_needs (caller_can_send_fatal_alert) |
| m204 | tls13_client.rs:588 | `.write(ContentType::Alert, &[level, a.to_u8()], &mut self.output)?;` => `.write(ContentType::Alert, &[level, a.to_u8()], &mut self.output).ok();` | equivalent | error path unreachable: the call fails only on a record write over the key usage limit (2^24.5 records, the soak test's territory) or an unknown suite, neither possible here; the result is the same Ok otherwise |
| m205 | tls13_client.rs:551 | `if level == Level::Application && self.stage == Stage::ApplicationKeys {` => `if level != Level::Application && self.stage == Stage::ApplicationKeys {` | equivalent | key_update() and install() derive the same keys; only the sender's generation counter (2^48 limit) differs |
| m206 | tls13_client.rs:443 | `self.abort(Alert::UnexpectedMessage)?;` => `self.abort(Alert::UnexpectedMessage).ok();` | equivalent | abort's only error is a failed write of the alert record, which cannot fail (plaintext or under a fresh key); the caller returns the alert as the error next either way |
| m207 | tls13_client.rs:537 | `.write(ContentType::Handshake, &message, &mut self.output)?;` => `.write(ContentType::Handshake, &message, &mut self.output).ok();` | equivalent | error path unreachable: the call fails only on a record write over the key usage limit (2^24.5 records, the soak test's territory) or an unknown suite, neither possible here; the result is the same Ok otherwise |
| m208 | tls13_client.rs:446 | `if !rec.data.is_empty() {` => `if !(!rec.data.is_empty()) {` | killed | review13 (records_inner_plaintext_rules) |
| m209 | tls13_client.rs:442 | `if !self.complete {` => `if !(!self.complete) {` | killed | review13 (records_inner_plaintext_rules) |
| m210 | tls13_client.rs:684 | `if self.transport_ended \|\| self.hs.peer_closed() {` => `if self.transport_ended && self.hs.peer_closed() {` | killed | rdp_needs (eof_without_close_notify_is_reported) |
| m211 | tls13_client.rs:581 | `self.complete = true;` => `self.complete = false;` | killed | review13 (records_alert_rules) |
| m212 | tls13_client.rs:687 | `self.transport_ended = true;` => `self.transport_ended = false;` | killed | rdp_needs (eof_without_close_notify_is_reported) |
| m213 | tls13_client.rs:219 | `transport_ended: false,` => `transport_ended: true,` | killed | rdp_needs (eof_without_close_notify_is_reported) |
| m214 | tls13_client.rs:589 | `if !a.is_closure() {` => `if !(!a.is_closure()) {` | killed | review13 (records_change_cipher_spec_rules) |
| m216 | tls13_client.rs:647 | `if self.dead {` => `if !(self.dead) {` | killed | rdp_needs (authentication_can_be_deferred) |
| m217 | tls13_client.rs:487 | `self.pump()?;` => `self.pump().ok();` | equivalent | error path unreachable: the call fails only on a record write over the key usage limit (2^24.5 records, the soak test's territory) or an unknown suite, neither possible here; the result is the same Ok otherwise |
| m218 | tls13_client.rs:622 | `self.hs.key_update(false)?;` => `self.hs.key_update(true)?;` | survived, killed by the soak test and now by the fast variant | audit_tls13: the_automatic_key_update_near_the_usage_limit_asks_for_nothing |
| m219 | tls13_client.rs:580 | `if !self.dead {` => `if !(!self.dead) {` | killed | review13 (records_alert_rules) |
| m220 | tls13_client.rs:363 | `if self.output.len() > sealed {` => `if !(self.output.len() > sealed) {` | killed | rdp_needs (client_final_flight_is_one_buffer) |
| m221 | tls13_client.rs:615 | `if !self.is_connected() {` => `if !(!self.is_connected()) {` | killed | tls13 (client_key_update_over_records) |
| m222 | tls13_server_resume.rs:58 | `pub(crate) const NONCE_LEN: usize = 12;` => `pub(crate) const NONCE_LEN: usize = 13;` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m224 | tls13_server_resume.rs:81 | `let mut buf = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);` => `let mut buf = Vec::with_capacity(NONCE_LEN + plaintext.len() - TAG_LEN);` | equivalent | Vec capacity hint only (underflows only below 4 octets of plaintext; tickets are longer) |
| m226 | tls13_server_resume.rs:271 | `if age_ms >= u64::from(rec.lifetime_secs) * 1000 {` => `if !(age_ms >= u64::from(rec.lifetime_secs) * 1000) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m227 | tls13_server_resume.rs:267 | `if CipherSuite(rec.suite).hash().map(kdf_of) != Some(hash) \|\| rec.psk.len() != hash.len() ` => `if CipherSuite(rec.suite).hash().map(kdf_of) == Some(hash) \|\| rec.psk.len() != hash.len() ` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m228 | tls13_server_resume.rs:207 | `if self.lifetime_secs == 0 \|\| self.lifetime_secs > MAX_TICKET_LIFETIME_SECS {` => `if self.lifetime_secs == 0 && self.lifetime_secs > MAX_TICKET_LIFETIME_SECS {` | killed | loopback (tls13_resumption_server_policy) |
| m229 | tls13_server_resume.rs:404 | `issued_ms: (u64::from(hi) << 32) \| u64::from(lo),` => `issued_ms: (u64::from(hi) >> 32) \| u64::from(lo),` | survived, killed by new test | audit_tls13: a_ticket_issued_after_the_clock_passed_2_pow_32_ms_resumes |
| m230 | tls13_server_resume.rs:275 | `if reported.abs_diff(age_ms) > self.age_window_ms {` => `if reported.abs_diff(age_ms) >= self.age_window_ms {` | survived, killed by new test | audit_tls13: the_ticket_age_window_is_inclusive |
| m231 | tls13_server_resume.rs:56 | `const RECORD_VERSION: u8 = 1;` => `const RECORD_VERSION: u8 = 2;` | equivalent | the record version is written and read with the same constant |
| m232 | tls13_server_resume.rs:85 | `aead.seal(&nonce, context, &mut buf[NONCE_LEN..])?;` => `aead.seal(&nonce, context, &mut buf[NONCE_LEN..]).ok();` | equivalent | ChaCha20-Poly1305 seal over a correctly sized buffer cannot fail |
| m233 | tls13_server_resume.rs:430 | `if modes.is_empty() {` => `if !(modes.is_empty()) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m234 | tls13_server_resume.rs:207 | `if self.lifetime_secs == 0 \|\| self.lifetime_secs > MAX_TICKET_LIFETIME_SECS {` => `if self.lifetime_secs != 0 \|\| self.lifetime_secs > MAX_TICKET_LIFETIME_SECS {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m235 | tls13_server_resume.rs:267 | `if CipherSuite(rec.suite).hash().map(kdf_of) != Some(hash) \|\| rec.psk.len() != hash.len() ` => `if CipherSuite(rec.suite).hash().map(kdf_of) != Some(hash) && rec.psk.len() != hash.len() ` | equivalent | a ticket for another KDF hash also has a PSK of another length, so both conditions are true together; tickets are only made by this server |
| m236 | tls13_server_resume.rs:156 | `if s.len() >= self.capacity {` => `if !(s.len() >= self.capacity) {` | survived, killed by new test | audit_tls13: the_ticket_ledger_refuses_beyond_its_capacity_until_an_entry_may_be_forgotten |
| m237 | tls13_server_resume.rs:81 | `let mut buf = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);` => `let mut buf = Vec::with_capacity(NONCE_LEN - plaintext.len() + TAG_LEN);` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m238 | tls13_server_resume.rs:60 | `const TAG_LEN: usize = 16;` => `const TAG_LEN: usize = 17;` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m240 | tls13_server_resume.rs:134 | `capacity: capacity.max(1),` => `capacity: capacity.min(1),` | survived, killed by new test | audit_tls13: the_ticket_ledger_refuses_beyond_its_capacity_until_an_entry_may_be_forgotten |
| m241 | tls13_server_resume.rs:207 | `if self.lifetime_secs == 0 \|\| self.lifetime_secs > MAX_TICKET_LIFETIME_SECS {` => `if self.lifetime_secs == 0 \|\| self.lifetime_secs >= MAX_TICKET_LIFETIME_SECS {` | survived, killed by new test | audit_tls13: a_ticket_lifetime_of_seven_days_is_allowed |
| m242 | tls13_resume.rs:248 | `self.resumed = true;` => `self.resumed = false;` | killed | traces (rfc8448_resumption_byte_for_byte) |
| m244 | tls13_resume.rs:232 | `self.sent = false;` => `self.sent = true;` | equivalent | on_server_hello is called once per handshake; the flag is not read afterwards |
| m246 | tls13_resume.rs:275 | `if self.tickets.len() >= MAX_KEPT_TICKETS {` => `if self.tickets.len() > MAX_KEPT_TICKETS {` | killed | resume (tls13_psk_resumption) |
| m247 | tls13_resume.rs:54 | `store_tickets: false,` => `store_tickets: true,` | killed | resume (tls13_psk_resumption) |
| m248 | tls13_resume.rs:193 | `self.sent = true;` => `self.sent = false;` | killed | traces (rfc8448_resumption_byte_for_byte) |
| m249 | tls13_resume.rs:182 | `if retry_hash.is_some_and(\|h\| kdf(h) != t.hash()) {` => `if retry_hash.is_some_and(\|h\| kdf(h) == t.hash()) {` | killed | facade_resume (tls13_resumption_through_a_hello_retry_request) |
| m250 | tls13_resume.rs:169 | `let mut p = Vec::with_capacity(4 + h1.len() + hrr.len());` => `let mut p = Vec::with_capacity(4 + h1.len() - hrr.len());` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m251 | tls13_resume.rs:275 | `if self.tickets.len() >= MAX_KEPT_TICKETS {` => `if !(self.tickets.len() >= MAX_KEPT_TICKETS) {` | killed | review13 (client_new_session_ticket_rules) |
| m252 | tls13_resume.rs:125 | `if matches!(e, ClientExtension::PskKeyExchangeModes(m) if m.contains(&0) \|\| !m.contains(&1` => `if matches!(e, ClientExtension::PskKeyExchangeModes(m) if m.contains(&0) && !m.contains(&1` | killed | resume (tls13_psk_resumption) |
| m253 | tls13_resume.rs:265 | `let (true, Some(secret), Some(alg), Some(suite), Some(name)) = (` => `let (false, Some(secret), Some(alg), Some(suite), Some(name)) = (` | killed | review13 (client_new_session_ticket_rules) |
| m254 | tls13_resume.rs:121 | `if !ticket.server_name().eq_ignore_ascii_case(name) {` => `if !(!ticket.server_name().eq_ignore_ascii_case(name)) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m255 | tls13_resume.rs:170 | `p.extend_from_slice(&[ht::MESSAGE_HASH, 0, 0, len]);` => `p.extend_from_slice(&[ht::MESSAGE_HASH, 0, 1, len]);` | killed | facade_resume (tls13_resumption_through_a_hello_retry_request) |
| m256 | tls13_resume.rs:137 | `if usable {` => `if !(usable) {` | killed | review13 (server_accepts_a_psk_hello_without_signature_algorithms) |
| m257 | tls13_resume.rs:169 | `let mut p = Vec::with_capacity(4 + h1.len() + hrr.len());` => `let mut p = Vec::with_capacity(4 - h1.len() + hrr.len());` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m258 | tls13_msg.rs:142 | `pub(crate) const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x0` => `pub(crate) const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x53, 0x44, 0x0` | killed | review13 (client_server_hello_version_negotiation_extension) |
| m259 | tls13_msg.rs:136 | `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` => `0xC2, 0xA2, 0x10, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m260 | tls13_msg.rs:135 | `0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, ` => `0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8d, 0x02, 0x1E, 0x65, 0xB8, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m261 | tls13_msg.rs:136 | `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` => `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xc9, 0xA8, 0x33, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m262 | tls13_msg.rs:22 | `pub(crate) const FINISHED: u8 = 20;` => `pub(crate) const FINISHED: u8 = 21;` | killed | review13 (client_alert_handling) |
| m263 | tls13_msg.rs:136 | `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` => `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x08, 0xE2, 0xC8, 0xA8, 0x33, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m264 | tls13_msg.rs:256 | `r.finish()?;` => `r.finish().ok();` | killed | review13 (client_certificate_verify_scheme_and_framing) |
| m265 | tls13_msg.rs:320 | `let len = (usize::from(head[1]) << 16) \| (usize::from(head[2]) << 8) \| usize::from(head[3]` => `let len = (usize::from(head[1]) << 17) \| (usize::from(head[2]) << 8) \| usize::from(head[3]` | killed | review13 (handshake_message_size_bound_is_a_documented_deviation) |
| m266 | tls13_msg.rs:320 | `let len = (usize::from(head[1]) << 16) \| (usize::from(head[2]) << 8) \| usize::from(head[3]` => `let len = (usize::from(head[1]) << 16) & (usize::from(head[2]) << 8) \| usize::from(head[3]` | killed | review13 (handshake_message_size_bound_is_a_documented_deviation) |
| m267 | tls13_msg.rs:136 | `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` => `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8d, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m268 | tls13_msg.rs:146 | `pub(crate) const MAX_MESSAGE_LEN: usize = 1 << 18;` => `pub(crate) const MAX_MESSAGE_LEN: usize = 1 >> 18;` | killed | review13 (handshake_message_size_bound_is_a_documented_deviation) |
| m269 | tls13_msg.rs:135 | `0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, ` => `0xCF, 0x21, 0xAD, 0x75, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m270 | tls13_msg.rs:44 | `pub(crate) const EARLY_DATA: u16 = 42;` => `pub(crate) const EARLY_DATA: u16 = 43;` | killed | review13 (client_alert_handling) |
| m271 | tls13_msg.rs:135 | `0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, ` => `0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xbf, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m272 | tls13_msg.rs:40 | `pub(crate) const RECORD_SIZE_LIMIT: u16 = 28;` => `pub(crate) const RECORD_SIZE_LIMIT: u16 = 29;` | survived, killed by new test | audit_tls13: every_extension_of_the_table_is_judged_in_every_server_message |
| m273 | tls13_msg.rs:136 | `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` => `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xa9, 0x33, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m274 | tls13_msg.rs:135 | `0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, ` => `0xCF, 0x20, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m275 | tls13_msg.rs:265 | `r.finish()?;` => `r.finish().ok();` | survived, killed by new test | audit_tls13: malformed_certificate_requests_are_decode_errors |
| m276 | tls13_msg.rs:136 | `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` => `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5f, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m277 | tls13_msg.rs:15 | `pub(crate) const CLIENT_HELLO: u8 = 1;` => `pub(crate) const CLIENT_HELLO: u8 = 2;` | killed | review13 (client_alert_handling) |
| m278 | tls13_msg.rs:136 | `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` => `0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xba, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, ` | killed | review13 (client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry) |
| m279 | tls13_msg.rs:140 | `pub(crate) const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x0` => `pub(crate) const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4F, 0x56, 0x4E, 0x47, 0x52, 0x44, 0x0` | killed | review13 (client_server_hello_version_negotiation_extension) |
| m280 | tls13_msg.rs:55 | `pub(crate) const EXTERNAL_SESSION_ID: u16 = 56;` => `pub(crate) const EXTERNAL_SESSION_ID: u16 = 57;` | survived, killed by new test | audit_tls13: every_extension_of_the_table_is_judged_in_every_server_message |
| m281 | tls13_msg.rs:140 | `pub(crate) const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x0` => `pub(crate) const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x45, 0x0` | killed | review13 (client_server_hello_version_negotiation_extension) |
| m282 | tls13_msg.rs:216 | `r.finish()?;` => `r.finish().ok();` | killed | review13 (client_server_hello_extensions_table_and_duplicates) |
| m283 | tls13_msg.rs:327 | `let rest = self.buf.split_off(4 + len);` => `let rest = self.buf.split_off(5 + len);` | killed | fuzz_sweep (tier 2) |
| m284 | tls13_keys.rs:185 | `let mut v = alloc::vec![0x20u8; 64];` => `let mut v = alloc::vec![0x20u8; 65];` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| m286 | tls13_keys.rs:161 | `let iv = alg.expand_label(secret, b"iv", b"", 12)?;` => `let iv = alg.expand_label(secret, b"iv", b"", 13)?;` | killed | review13 (client_alert_handling) |
| m287 | tls13_keys.rs:31 | `Self::Sha384 => 48,` => `Self::Sha384 => 49,` | killed | review13 (client_finished_rules) |
| m288 | tls13_keys.rs:161 | `let iv = alg.expand_label(secret, b"iv", b"", 12)?;` => `let iv = alg.expand_label(secret, b"Xv", b"", 12)?;` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| m290 | tls13_keys.rs:30 | `Self::Sha256 => 32,` => `Self::Sha256 => 33,` | killed | review13 (client_alert_handling) |
| m291 | tls13_keys.rs:160 | `let key = alg.expand_label(secret, b"key", b"", key_len)?;` => `let key = alg.expand_label(secret, b"Xey", b"", key_len)?;` | killed | review13 (client_key_schedule_matches_an_independent_derivation_for_every_suite) |
| m292 | tls13_keys.rs:173 | `let fk = alg.expand_label(base_key, b"finished", b"", alg.len())?;` => `let fk = alg.expand_label(base_key, b"Xinished", b"", alg.len())?;` | killed | review13 (client_alert_handling) |
| m293 | exporter.rs:266 | `hkdf::expand_label::<H>(inner.as_bytes(), b"exporter", hashed.as_bytes(), out)` => `hkdf::expand_label::<H>(inner.as_bytes(), b"Xxporter", hashed.as_bytes(), out)` | killed | exporter (tls13_engine_exposes_the_exporter) |
| m294 | exporter.rs:83 | `if label.len() > MAX_LABEL_LEN {` => `if label.len() >= MAX_LABEL_LEN {` | killed | exporter (limits_are_enforced) |
| m296 | exporter.rs:73 | `pub const MAX_OUTPUT_LEN: usize = 65535;` => `pub const MAX_OUTPUT_LEN: usize = 65536;` | killed | exporter (export_into_checks_the_buffer_length) |
| m297 | exporter.rs:86 | `if RESERVED_LABELS.contains(&label) {` => `if !(RESERVED_LABELS.contains(&label)) {` | killed | exporter (engines_expose_the_exporter) |
| m298 | exporter.rs:195 | `if length > MAX_OUTPUT_LEN {` => `if length >= MAX_OUTPUT_LEN {` | killed | exporter (limits_are_enforced) |
| m299 | exporter.rs:152 | `if !self.extended_master_secret && !self.legacy_ok {` => `if !self.extended_master_secret \|\| !self.legacy_ok {` | killed | exporter (engines_expose_the_exporter) |
| m300 | exporter.rs:80 | `if label.is_empty() \|\| !label.iter().all(\|b\| (0x20..=0x7e).contains(b)) {` => `if label.is_empty() \|\| !label.iter().all(\|b\| (0x20..=0x7f).contains(b)) {` | survived, killed by new test | audit_tls13: exporter_labels_are_printable_ascii |
| m301 | exporter.rs:275 | `if length > MAX_OUTPUT_LEN {` => `if length >= MAX_OUTPUT_LEN {` | survived, killed by new test | audit_tls13: exporter_limits_are_exact |
| m302 | exporter.rs:80 | `if label.is_empty() \|\| !label.iter().all(\|b\| (0x20..=0x7e).contains(b)) {` => `if label.is_empty() && !label.iter().all(\|b\| (0x20..=0x7e).contains(b)) {` | killed | exporter (reserved_labels_are_refused) |
| m303 | exporter.rs:354 | `if !extended_master_secret {` => `if !(!extended_master_secret) {` | killed | exporter (channel_binding_end_point_and_unique) |
| m305 | exporter.rs:247 | `if exporter_secret.len() != H::OUTPUT_LEN {` => `if exporter_secret.len() == H::OUTPUT_LEN {` | killed | exporter (debug_hides_secrets) |
| m306 | exporter.rs:217 | `self.export_into(CHANNEL_BINDING_LABEL, Some(&[]), &mut out)?;` => `self.export_into(CHANNEL_BINDING_LABEL, Some(&[]), &mut out).ok();` | equivalent | export_into with a 32-octet output and an empty context cannot fail |
| m308 | exporter.rs:63 | `b"client finished",` => `b"Xlient finished",` | killed | exporter (reserved_labels_are_refused) |
| m309 | exporter.rs:152 | `if !self.extended_master_secret && !self.legacy_ok {` => `if !(!self.extended_master_secret && !self.legacy_ok) {` | killed | exporter (engines_expose_the_exporter) |
| m311 | exporter.rs:92 | `if out_len == 0 {` => `if out_len == 1 {` | killed | exporter (export_into_checks_the_buffer_length) |
| m312 | exporter.rs:80 | `if label.is_empty() \|\| !label.iter().all(\|b\| (0x20..=0x7e).contains(b)) {` => `if label.is_empty() \|\| !label.iter().all(\|b\| (0x21..=0x7e).contains(b)) {` | killed | exporter (engines_expose_the_exporter) |
| m314 | sigverify.rs:202 | `HashAlg::Sha256 => 256,` => `HashAlg::Sha256 => 257,` | equivalent | strength() is compared only with 384 |
| m315 | sigverify.rs:169 | `0x0804 \| 0x0809 => (Kind::Pss, HashAlg::Sha256, true),` => `0x0804 \| 0x0808 => (Kind::Pss, HashAlg::Sha256, true),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m316 | sigverify.rs:167 | `0x0503 => (Kind::Ecdsa(Curve::P384), HashAlg::Sha384, true),` => `0x0502 => (Kind::Ecdsa(Curve::P384), HashAlg::Sha384, true),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m317 | sigverify.rs:171 | `0x0806 \| 0x080b => (Kind::Pss, HashAlg::Sha512, true),` => `0x0807 \| 0x080b => (Kind::Pss, HashAlg::Sha512, true),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m318 | sigverify.rs:168 | `0x0203 => (Kind::Ecdsa(Curve::P256), HashAlg::Sha1, false),` => `0x0202 => (Kind::Ecdsa(Curve::P256), HashAlg::Sha1, false),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m319 | sigverify.rs:97 | `pub const RSA_PSS_PSS_SHA256: SignatureScheme = SignatureScheme(0x0809);` => `pub const RSA_PSS_PSS_SHA256: SignatureScheme = SignatureScheme(0x0808);` | killed | sigverify (rfc8448_rsa_pss_certificate_verify_through_the_helper) |
| m320 | sigverify.rs:171 | `0x0806 \| 0x080b => (Kind::Pss, HashAlg::Sha512, true),` => `0x0806 \| 0x080a => (Kind::Pss, HashAlg::Sha512, true),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m321 | sigverify.rs:168 | `0x0203 => (Kind::Ecdsa(Curve::P256), HashAlg::Sha1, false),` => `0x0203 => (Kind::Ecdsa(Curve::P256), HashAlg::Sha1, true),` | killed | review13 (certificate_verify_policy_refuses_pkcs1_sha1_and_wrong_curve) |
| m322 | sigverify.rs:259 | `97 => Curve::P384,` => `98 => Curve::P384,` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m323 | sigverify.rs:169 | `0x0804 \| 0x0809 => (Kind::Pss, HashAlg::Sha256, true),` => `0x0804 \| 0x0809 => (Kind::Pss, HashAlg::Sha256, false),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m324 | sigverify.rs:262 | `if version == ProtocolVersion::Tls13 && have != want {` => `if version == ProtocolVersion::Tls13 && have == want {` | killed | review13 (certificate_verify_policy_refuses_pkcs1_sha1_and_wrong_curve) |
| m325 | sigverify.rs:111 | `pub const ECDSA_SHA1: SignatureScheme = SignatureScheme(0x0203);` => `pub const ECDSA_SHA1: SignatureScheme = SignatureScheme(0x0202);` | killed | sigverify (scheme_constants_match_the_rfc_code_points) |
| m326 | sigverify.rs:167 | `0x0503 => (Kind::Ecdsa(Curve::P384), HashAlg::Sha384, true),` => `0x0503 => (Kind::Ecdsa(Curve::P384), HashAlg::Sha384, false),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m327 | sigverify.rs:165 | `0x0201 => (Kind::Pkcs1, HashAlg::Sha1, false),` => `0x0200 => (Kind::Pkcs1, HashAlg::Sha1, false),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m328 | sigverify.rs:240 | `ProtocolVersion::Tls12 if legacy_hash && !policy.allow_legacy => return Err(ILLEGAL),` => `ProtocolVersion::Tls12 if legacy_hash \|\| !policy.allow_legacy => return Err(ILLEGAL),` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m329 | sigverify.rs:172 | `0x0603 \| 0x0807 \| 0x0808 => return Err(Error::Unsupported("signature scheme")),` => `0x0603 \| 0x0806 \| 0x0808 => return Err(Error::Unsupported("signature scheme")),` | killed | sigverify (version_legacy_and_unsupported_scheme_rules) |
| m331 | sigverify.rs:266 | `if version == ProtocolVersion::Tls12 && weak && !policy.allow_legacy {` => `if version == ProtocolVersion::Tls12 \|\| weak && !policy.allow_legacy {` | killed | sigverify (every_scheme_right_key_wrong_key_content_and_signature_shapes) |
| m332 | sigverify.rs:203 | `HashAlg::Sha384 => 384,` => `HashAlg::Sha384 => 385,` | equivalent | strength() is compared only with 384 |
| m333 | signer.rs:199 | `let scheme = self.schemes[0];` => `let scheme = self.schemes[1];` | killed | apigaps (tier 2) |
| m335 | signer.rs:107 | `if schemes.is_empty() \|\| schemes.iter().any(\|s\| !allowed.contains(s)) {` => `if schemes.is_empty() && schemes.iter().any(\|s\| !allowed.contains(s)) {` | killed | apigaps (tier 2) |
| m338 | signer.rs:171 | `if self.rng.fill(&mut salt).is_err() {` => `if !(self.rng.fill(&mut salt).is_err()) {` | killed | apigaps (tier 2) |
| m340 | signer.rs:107 | `if schemes.is_empty() \|\| schemes.iter().any(\|s\| !allowed.contains(s)) {` => `if !(schemes.is_empty() \|\| schemes.iter().any(\|s\| !allowed.contains(s))) {` | killed | apigaps (tier 2) |
| m343 | signer.rs:341 | `if scheme != self.schemes[0] {` => `if scheme == self.schemes[0] {` | killed | apigaps (tier 2) |
| m345 | signer.rs:196 | `self.schemes[0]` => `self.schemes[1]` | killed | apigaps (tier 2) |

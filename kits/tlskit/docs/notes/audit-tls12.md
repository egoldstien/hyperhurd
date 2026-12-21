# audit-tls12: the mutation audit of the TLS 1.2 engines

Scope: `src/tls12.rs` (client handshake engine and record-level `Client`), `src/tls12_msg.rs` (message codecs, suite
parameters), `src/tls12_events.rs` (the `HelloRequest` policy), `src/tls12_cbc.rs` (CBC suite parameters, shared
entropy), `src/tls12_resume.rs` (client resumption, tickets, exporter), `src/tls12_server.rs` (the test-peer server
engine and `Server`) and `src/tls12_server_resume.rs` (session cache, ticket records). The engines are described in
`docs/notes/tls12.md`, `tls12_resume.md`, `tls12-server.md`, `cbc12.md` and `loopback.md`. The new tests are in
`tests/audit_tls12.rs`. No source file was changed: no defect was found, only gaps in the tests.

## Method

One mutant at a time: an exact-text edit of one source file (the table gives the old and the new text, abbreviated to
the words that differ), then only the relevant test binaries, taken from `tests/path_map.tsv` and run in this order,
stopping at the first one that fails: for the client files `tls12`, `tls12_resume`, `tls12_cbc`, `review12`,
`tls12_server`, `loopback`, `rdp_needs`, `fuzz_sweep`; for the server files `tls12_server`, `review12`, `tls12`,
`tls12_resume`, `loopback`, `rdp_needs`, `fuzz_sweep`; for `tls12_server_resume.rs` also the unit tests of the
library (`--lib`). A mutant is killed when one of them fails. 120 s per test binary (a hang counts as killed; none
hung), the build is not counted. After each mutant the file was restored with `git checkout` and `git diff src`
checked empty. Every mutant has its own `CARGO_TARGET_DIR` under `D:/temp`, and the 400 mutants were run on twelve
detached worktrees of the same commit in parallel (one mutation at a time in each); the worktrees were built with the
release profile at `opt-level = 1` and incremental compilation, so debug assertions and overflow checks were off
(none of the mutants relies on them).

`tests/robustness.rs` (106 s in release, over the cap with the machine loaded) was not run per mutant. It is a
corruption sweep of the decoders: it can kill a mutant only by a panic, and every mutant that could make a decoder
panic was killed by an earlier binary. The mutants that survived the other binaries are of a kind it cannot see
(accessors, alert numbers, state after a failure), so it was not run for them either.

Every survivor was analysed. It is either killed by a new test in `tests/audit_tls12.rs` (the survivors were run again
against `cargo test --test audit_tls12` alone, and the new tests pass on the unmutated code) or argued equivalent
in the table. Mutants written down as a mistake (`t_cont_random` inserts a no-op) are counted as equivalent.

## Result

400 mutants. 333 killed by the existing tests, 44 survived them and are killed by the new tests,
23 are equivalent (the reason is in the table), none hung and none failed to compile. No defect was found in the
engines: every survivor was a gap in the tests, and no source file changed. The existing suites did not cover
(each is one or more rows below):

* the ClientHello name rules at their edges (a four-digit part, an empty label and the 255-octet bound of a host name;
  a trailing dot), the `0x0808` scheme in the configured list, an RSA-only hello with no group, and the session id and
  message type checks of the combined client's entry point;
* the client's flight delimiting (`take_flight` with several flights queued), the hold of every octet while a verdict
  is deferred (a record that is not a handshake record, and messages buffered in the same record), the engine's
  answers to a deferred verdict, `fail_with` on a live and on a closed engine, alerts and `HelloRequest` after the
  end, the pinning of the record version after the `ServerHello` (client) and after the `ClientHello` (server), a
  `ChangeCipherSpec` behind a partial handshake message, `record_overflow` for an oversize handshake message, and
  the eight redraws of an unusable ephemeral scalar;
* the accessors `main_secret`, `named_group`, `server_signature_scheme`, and the `ProtocolVersion` handed to the
  Authenticator;
* resumption: the extended-secret rule of the fallback after a legacy offer, a repeated `session_ticket`
  extension, the once-only `update_store`, the server's abbreviated handshake (downgrade sentinel, suite no longer
  offered) and every way a ticket record can be malformed or stale.

Of the equivalent mutants, three only change what a buffer holds after the engine has ended (the engine
refuses every later call, so nothing reads it), six sit on error arms that no input reaches (a `ServerKeyExchange` in an
RSA key transport handshake, an RSA modulus under 1024 bits, an identity ECDH result), and the rest are redundant
guards whose second check says the same (named in the table).

## New tests (`tests/audit_tls12.rs`)

| Test | Kills |
|---|---|
| `a_certificate_request_may_not_hold_an_empty_distinguished_name` | `msg_cr_dn` |
| `a_continued_hello_must_carry_the_configured_session_id` | `t_cont_sid`, `t_cont_type` |
| `a_credential_chain_must_fit_a_uint24` | `s_new_chain2` |
| `a_legacy_offer_does_not_license_the_extension_in_the_fallback` | `t_new_offered_ems` |
| `a_repeated_session_ticket_extension_is_illegal` | `r_sh_dupticket` |
| `a_resumed_server_hello_carries_the_downgrade_sentinel` | `s_rf_downgrade` |
| `a_session_whose_suite_the_client_dropped_is_not_resumed` | `s_fs_suite_offered` |
| `a_ticket_record_is_read_exactly_or_not_at_all` | `v_decode_ems`, `v_decode_finish` |
| `a_verdict_releases_the_messages_buffered_behind_it` | `c_resolve_drain` |
| `alerts_and_hello_requests_after_the_end` | `t_alert_close_forget`, `t_alert_closed_closed`, `t_hr_live` |
| `an_oversize_handshake_message_is_a_record_overflow` | `c_fail_toolong` |
| `an_rsa_only_hello_needs_no_groups` | `msg_ch_nogroup_or` |
| `an_unusable_ephemeral_scalar_is_redrawn_eight_times` | `draw_p256_alert`, `draw_p256_tries`, `draw_p384_tries` |
| `every_scheme_the_engine_can_verify_may_be_offered` | `t_scheme_ecdsa_0808` |
| `failing_an_engine_from_outside` | `t_fail_with_guard`, `t_fail_with_pending`, `t_forget_master` |
| `flights_are_delimited_by_call` | `c_end_flight_sealed`, `c_take_flight_n` |
| `octets_wait_while_a_verdict_is_pending` | `c_hi_await` |
| `the_authenticator_is_told_the_version` | `ske_auth_version` |
| `the_client_pins_the_record_version_after_the_server_hello` | `c_drain_version` |
| `the_engine_answers_a_deferred_verdict_exactly_once` | `t_abort_authpending`, `t_authpending_gate`, `t_authpending_gate_alert`, `t_resolve_reject_noabort` |
| `the_host_name_rules_of_the_client_hello` | `msg_ip_empty`, `msg_ip_len3`, `msg_sni_255`, `msg_sni_255b`, `msg_sni_hostempty` |
| `the_main_secret_is_exposed_only_while_it_lives` | `t_close_forget`, `t_main_secret` |
| `the_negotiated_group_and_scheme_are_reported` | `ske_store_group`, `ske_store_scheme` |
| `the_point_format_answer_is_only_for_ecc_suites` | `s_ch_sh_pointfmt2` |
| `the_server_pins_the_record_version_after_the_client_hello` | `s_srv_rec_ch_version` |
| `the_store_is_updated_once` | `r_update_take` |

The other tests of the file build on `tests/tls12_support` (the scripted server, written with an independent
`P_hash`), `tests/tls12_resume_support`, and helpers written in the file (a ClientHello extension reader, a
ServerHello reader, an independent ticket sealer), so they share no code with the encoders they check. Each was
run against the unmutated code first. The expectations restate behaviour the engines' own comments cite from
their RFC sections; no section was re-read for this audit and none is claimed here.

## The mutants

Old and new text are abbreviated to the words that differ. A mutant is named for what it does; the file is the one
edited. `killed` names the first failing test (binary and test).

| Mutant | File | Mutation | Result |
|---|---|---|---|
| `msg_key_len_128` | `tls12_msg.rs` | `=> 16,` -> `=> 32,` | killed: `tls12::cbc_hmac_suites` |
| `msg_key_len_cbc256` | `tls12_msg.rs` | `=> 32,` -> `=> 16,` | killed: `tls12::finished_and_key_derivation` |
| `msg_mac_sha1` | `tls12_msg.rs` | `=> 20,` -> `=> 32,` | killed: `tls12::cbc_hmac_suites` |
| `msg_mac_sha256` | `tls12_msg.rs` | `=> 32,` -> `=> 20,` | killed: `tls12::cbc_hmac_suites` |
| `msg_mac_sha384` | `tls12_msg.rs` | `=> 48,` -> `=> 32,` | killed: `tls12::cbc_hmac_suites` |
| `msg_iv_gcm` | `tls12_msg.rs` | `=> 4,` -> `=> 8,` | killed: `tls12::client_over_record_layer` |
| `msg_iv_chacha` | `tls12_msg.rs` | `=> 12,` -> `=> 16,` | killed: `tls12::finished_and_key_derivation` |
| `msg_p_c02b_kx` | `tls12_msg.rs` | `=> (EcdheEcdsa, Aes128Gcm,` -> `=> (EcdheRsa, Aes128Gcm,` | killed: `tls12::no_application_data_before_completion` |
| `msg_p_c02c_prf` | `tls12_msg.rs` | `Aes256Gcm, Sha384)` -> `Aes256Gcm, Sha256)` | killed: `tls12::client_handshake_ecdhe_gcm` |
| `msg_p_c02f_kx` | `tls12_msg.rs` | `=> (EcdheRsa, Aes128Gcm,` -> `=> (EcdheEcdsa, Aes128Gcm,` | killed: `tls12::authenticator_decides_on_the_signature` |
| `msg_p_c030_prf` | `tls12_msg.rs` | `Aes256Gcm, Sha384)` -> `Aes256Gcm, Sha256)` | killed: `tls12::extended_main_secret_required` |
| `msg_p_cca8_bulk` | `tls12_msg.rs` | `(EcdheRsa, ChaCha20Poly1305, Sha256)` -> `(EcdheRsa, Aes128Gcm, Sha256)` | killed: `tls12::finished_and_key_derivation` |
| `msg_p_cca9_kx` | `tls12_msg.rs` | `=> (EcdheEcdsa, ChaCha20Poly1305,` -> `=> (EcdheRsa, ChaCha20Poly1305,` | killed: `tls12::finished_and_key_derivation` |
| `msg_p_009c_kx` | `tls12_msg.rs` | `=> (Rsa, Aes128Gcm,` -> `=> (EcdheRsa, Aes128Gcm,` | killed: `tls12::client_hello_and_extensions` |
| `msg_p_009d_prf` | `tls12_msg.rs` | `Aes256Gcm, Sha384)` -> `Aes256Gcm, Sha256)` | killed: `tls12::rsa_key_exchange_refused_unless_flag` |
| `msg_p_cbc_first` | `tls12_msg.rs` | `if let Some(p) = crate::tls12_cbc::cbc_params(self.0) { return Some(p)...` -> `let _ = crate::tls12_cbc::cbc_params(self.0);` | killed: `tls12::cbc_hmac_suites` |
| `msg_split_nofinish` | `tls12_msg.rs` | deleted `r.finish()?;` | killed: `tls12::truncated_and_malformed_messages` |
| `msg_ip_parts` | `tls12_msg.rs` | `parts == 4` -> `parts >= 3` | killed: `review12::sni_never_carries_an_ip_literal_or_a_trailing_dot` |
| `msg_ip_len3` | `tls12_msg.rs` | `> 3` -> `> 4` | survived, killed by new test: `audit_tls12::the_host_name_rules_of_the_client_hello` |
| `msg_ip_empty` | `tls12_msg.rs` | `p.is_empty() \|\| p.len()` -> `p.len()` | survived, killed by new test: `audit_tls12::the_host_name_rules_of_the_client_hello` |
| `msg_ip_digit` | `tls12_msg.rs` | `!p.bytes().all(\|b\| b.is_ascii_digit())` -> `!p.bytes().all(\|b\| b.is_ascii_alphanumeric())` | killed: `review12::sni_never_carries_an_ip_literal_or_a_trailing_dot` |
| `msg_ip_colon` | `tls12_msg.rs` | `if name.contains(':') {` -> `if false {` | killed: `review12::sni_never_carries_an_ip_literal_or_a_trailing_dot` |
| `msg_sni_empty` | `tls12_msg.rs` | `if name.is_empty() \|\| !name.is_ascii()` -> `if !name.is_ascii()` | equivalent: the empty name falls through to the `host.is_empty()` check below it, which returns the same `Error::Invalid("server name")` |
| `msg_sni_ascii` | `tls12_msg.rs` | `name.is_empty() \|\| !name.is_ascii() \|\|` -> `name.is_empty() \|\|` | killed: `tls12::config_is_validated` |
| `msg_sni_255` | `tls12_msg.rs` | `> 255` -> `> 256` | survived, killed by new test: `audit_tls12::the_host_name_rules_of_the_client_hello` |
| `msg_sni_255b` | `tls12_msg.rs` | `name.len() > 255` -> `name.len() >= 255` | survived, killed by new test: `audit_tls12::the_host_name_rules_of_the_client_hello` |
| `msg_sni_ip_none` | `tls12_msg.rs` | `if is_ip_literal(name) {` -> `if false {` | killed: `review12::sni_never_carries_an_ip_literal_or_a_trailing_dot` |
| `msg_sni_dot` | `tls12_msg.rs` | `= name.strip_suffix('.').unwrap_or(name);` -> `= name;` | killed: `review12::sni_never_carries_an_ip_literal_or_a_trailing_dot` |
| `msg_sni_hostempty` | `tls12_msg.rs` | deleted `if host.is_empty() { return Err(Error::Invalid("server name")); }` | survived, killed by new test: `audit_tls12::the_host_name_rules_of_the_client_hello` |
| `msg_ch_nosuites` | `tls12_msg.rs` | deleted `if p.suites.is_empty() { return Err(Error::Invalid("no cipher suite of...` | killed: `tls12::config_is_validated` |
| `msg_ch_sid32` | `tls12_msg.rs` | `> 32` -> `> 33` | killed: `tls12::config_is_validated` |
| `msg_ch_sid32b` | `tls12_msg.rs` | `p.session_id.len() > 32` -> `p.session_id.len() >= 32` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_anyecdhe` | `tls12_msg.rs` | `s.kx != KeyExchange::Rsa);` -> `s.kx == KeyExchange::Rsa);` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_nogroup` | `tls12_msg.rs` | `&& p.groups.is_empty() {` -> `&& false {` | killed: `tls12::config_is_validated` |
| `msg_ch_nogroup_or` | `tls12_msg.rs` | `if any_ecdhe && p.groups.is_empty()` -> `if p.groups.is_empty()` | survived, killed by new test: `audit_tls12::an_rsa_only_hello_needs_no_groups` |
| `msg_ch_noschemes` | `tls12_msg.rs` | deleted `if p.signature_schemes.is_empty() { return Err(Error::Invalid("no sign...` | killed: `tls12::config_is_validated` |
| `msg_ch_version` | `tls12_msg.rs` | `w.u16(TLS12_VERSION);` -> `w.u16(0x0302);` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_compress` | `tls12_msg.rs` | `w.u8(0); //` -> `w.u8(1); //` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_sni_nametype` | `tls12_msg.rs` | `w.u8(0);` -> `w.u8(1);` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_ems_len` | `tls12_msg.rs` | `w.u16(0);` -> `w.u16(1);` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_reneg` | `tls12_msg.rs` | `w.vec16(\|w\| w.vec8(\|_\| Ok(())))?;` -> `w.vec16(\|_\| Ok(()))?;` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_groups_always` | `tls12_msg.rs` | `if any_ecdhe {` -> `if true {` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_pointfmt` | `tls12_msg.rs` | `w.u8(0);` -> `w.u8(1);` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_v13_always` | `tls12_msg.rs` | `if p.offer_tls13 {` -> `if true {` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_v13_order` | `tls12_msg.rs` | `w.u16(TLS12_VERSION);` -> `w.u16(TLS12_VERSION);` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_v13_only` | `tls12_msg.rs` | deleted `w.u16(TLS12_VERSION);` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_sigalg_order` | `tls12_msg.rs` | `in p.signature_schemes {` -> `in p.signature_schemes.iter().rev() {` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_group_order` | `tls12_msg.rs` | `in p.groups {` -> `in p.groups.iter().rev() {` | killed: `tls12::client_hello_and_extensions` |
| `msg_ch_suite_order` | `tls12_msg.rs` | `in p.suites {` -> `in p.suites.iter().rev() {` | killed: `tls12::client_hello_and_extensions` |
| `msg_sh_sid32` | `tls12_msg.rs` | `> 32 {` -> `> 33 {` | killed: `tls12::server_hello_extension_rules` |
| `msg_sh_sid32b` | `tls12_msg.rs` | `sid.remaining() > 32` -> `sid.remaining() >= 32` | killed: `tls12::rsa_key_exchange_refused_unless_flag` |
| `msg_sh_extpresent` | `tls12_msg.rs` | `if !r.is_empty() {` -> `if true {` | killed: `tls12::server_hello_extension_rules` |
| `msg_sh_ext_nofinish` | `tls12_msg.rs` | deleted `r.finish()?;` | killed: `tls12::truncated_and_malformed_messages` |
| `msg_cert_empty` | `tls12_msg.rs` | deleted `if c.is_empty() { return Err(Error::Invalid("empty certificate entry")...` | killed: `tls12::certificate_message_rules` |
| `msg_cert_nofinish` | `tls12_msg.rs` | deleted `r.finish()?;` | killed: `tls12::truncated_and_malformed_messages` |
| `msg_ske_curvetype` | `tls12_msg.rs` | `!= 3 {` -> `!= 2 {` | killed: `tls12::certificate_message_rules` |
| `msg_ske_curvetype_any` | `tls12_msg.rs` | `if curve_type != 3 {` -> `if false {` | killed: `tls12::server_key_exchange_refusals` |
| `msg_ske_emptypoint` | `tls12_msg.rs` | deleted `if point.is_empty() { return Err(Error::Invalid("empty EC point")); }` | killed: `tls12::ec_point_must_not_be_empty` |
| `msg_ske_params_len` | `tls12_msg.rs` | `- r.remaining();` -> `- r.remaining() - 1;` | killed: `tls12::cbc_hmac_suites` |
| `msg_ske_nofinish` | `tls12_msg.rs` | deleted `r.finish()?;` | killed: `tls12::truncated_and_malformed_messages` |
| `msg_cr_types` | `tls12_msg.rs` | deleted `if types.is_empty() { return Err(Error::Invalid("no certificate types"...` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `msg_cr_algs_min` | `tls12_msg.rs` | `< 2 \|\|` -> `< 1 \|\|` | equivalent: a list of one octet is odd and refused by the `% 2` test; a list of none is refused by either bound |
| `msg_cr_algs_odd` | `tls12_msg.rs` | `\|\| algs.remaining() % 2 != 0` -> `\|\| false` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `msg_cr_dn` | `tls12_msg.rs` | deleted `if dn.is_empty() { return Err(Error::Invalid("empty distinguished name...` | survived, killed by new test: `audit_tls12::a_certificate_request_may_not_hold_an_empty_distinguished_name` |
| `msg_cr_nofinish` | `tls12_msg.rs` | deleted `r.finish()?;` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `t_sentinel12_byte` | `tls12.rs` | `0x44, 0x01];` -> `0x44, 0x00];` | killed: `review12::downgrade_sentinels_for_a_tls13_capable_client` |
| `t_sentinel11_byte` | `tls12.rs` | `0x44, 0x00];` -> `0x44, 0x02];` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `t_default_ems` | `tls12.rs` | `require_extended_master_secret: true,` -> `require_extended_master_secret: false,` | killed: `tls12::truncated_and_malformed_messages` |
| `t_default_tls13` | `tls12.rs` | `tls13_capable: false,` -> `tls13_capable: true,` | killed: `tls12::client_hello_and_extensions` |
| `t_default_rsa` | `tls12.rs` | `allow_rsa_key_transport: false,` -> `allow_rsa_key_transport: true,` | killed: `tls12::rsa_key_exchange_refused_unless_flag` |
| `t_default_groups_p384` | `tls12.rs` | `groups: vec![ NamedGroup::X25519, NamedGroup::SECP256R1, NamedGroup::S...` -> `groups: vec![NamedGroup::X25519, NamedGroup::SECP256R1],` | killed: `tls12::client_hello_and_extensions` |
| `t_default_schemes_pss384` | `tls12.rs` | deleted `SignatureScheme::RSA_PSS_RSAE_SHA384,` | killed: `tls12::client_hello_and_extensions` |
| `t_default_suites_order` | `tls12.rs` | `CipherSuite::ECDHE_RSA_AES_128_GCM_SHA256,` -> `CipherSuite::ECDHE_RSA_AES_128_GCM_SHA256,` | killed: `tls12::client_hello_and_extensions` |
| `t_rsa_kt_flag` | `tls12.rs` | deleted `self.allow_rsa_key_transport = true;` | killed: `tls12::client_hello_and_extensions` |
| `t_rsa_kt_suite256` | `tls12.rs` | deleted `self.cipher_suites.push(CipherSuite::RSA_AES_256_GCM_SHA384);` | killed: `tls12::client_hello_and_extensions` |
| `t_alert_body_level` | `tls12.rs` | `{ 2 } { 1 },` -> `{ 1 } { 2 },` | killed: `tls12::alerts_and_fatal_closure` |
| `t_dec_alert` | `tls12.rs` | `alert: Alert::DecodeError,` -> `alert: Alert::IllegalParameter,` | killed: `tls12::ec_point_must_not_be_empty` |
| `t_msecret_label` | `tls12.rs` | `&[client_random, server_random]` -> `&[server_random, client_random]` | killed: `tls12::extended_main_secret_required` |
| `t_msecret_ems_label` | `tls12.rs` | `master secret",` -> `master secreT",` | killed: `tls12::finished_and_key_derivation` |
| `t_keyblock_seed` | `tls12.rs` | `&[server_random, client_random],` -> `&[client_random, server_random],` | killed: `tls12::client_over_record_layer` |
| `t_keyblock_label` | `tls12.rs` | `b"key expansion"` -> `b"key expansioN"` | killed: `tls12::finished_and_key_derivation` |
| `t_keyblock_ckey` | `tls12.rs` | `m, 2 * m,` -> `m, m,` | killed: `tls12::cbc_hmac_suites` |
| `t_keyblock_skey` | `tls12.rs` | `m, 2 * m` -> `m, m` | killed: `tls12::cbc_hmac_suites` |
| `t_keyblock_smac` | `tls12.rs` | `(0, m, 2` -> `(0, 0, 2` | killed: `tls12::cbc_hmac_suites` |
| `t_keyblock_civ` | `tls12.rs` | `* (m + k), 2` -> `* k, 2` | equivalent: AEAD suites have a zero MAC length, so `2*k == 2*(m+k)`; CBC suites have a zero fixed IV length, so the slice at either offset is empty |
| `t_keyblock_siv` | `tls12.rs` | `+ k) + v);` -> `+ k));` | killed: `tls12::finished_and_key_derivation` |
| `t_keyblock_len` | `tls12.rs` | `+ v)]` -> `+ v) + 1]` | equivalent: the PRF output is a prefix-stable stream; the extra octet is never read |
| `t_finished_label` | `tls12.rs` | `} else { b"server finished"` -> `b"server finished" } else {` | killed: `tls12::alerts_and_fatal_closure` |
| `t_finished_label_text` | `tls12.rs` | `b"server finished"` -> `b"server finishe"` | killed: `tls12::finished_and_key_derivation` |
| `t_finished_hash` | `tls12.rs` | `= digest_of(prf_hash, handshake_messages);` -> `= digest_of(PrfHash::Sha256, handshake_messages);` | killed: `tls12::finished_and_key_derivation` |
| `t_digest_384` | `tls12.rs` | `=> Sha384::digest(data),` -> `=> Sha256::digest(data),` | killed: `tls12::client_handshake_ecdhe_gcm` |
| `t_prf_384` | `tls12.rs` | `=> prf::prf_parts::<Sha384>(secret, label,` -> `=> prf::prf_parts::<Sha256>(secret, label,` | killed: `tls12::finished_and_key_derivation` |
| `t_scheme_rsa_0601` | `tls12.rs` | `\| 0x0601 \| 0x0804..=0x0806)` -> `\| 0x0804..=0x0806)` | killed: `review12::signature_algorithms_lists_only_pairs_the_client_accepts` |
| `t_scheme_rsa_range` | `tls12.rs` | `0x0804..=0x0806)` -> `0x0804..=0x0805)` | killed: `review12::signature_algorithms_lists_only_pairs_the_client_accepts` |
| `t_scheme_rsa_0501` | `tls12.rs` | `\| 0x0501 \| 0x0601` -> `\| 0x0601` | killed: `tls12::client_handshake_ecdhe_all_suites` |
| `t_scheme_ecdsa_0603` | `tls12.rs` | `\| 0x0603 \| 0x0807` -> `\| 0x0807` | killed: `review12::signature_algorithms_lists_only_pairs_the_client_accepts` |
| `t_scheme_ecdsa_0807` | `tls12.rs` | `\| 0x0807 \| 0x0808)` -> `\| 0x0808)` | killed: `review12::signature_algorithms_lists_only_pairs_the_client_accepts` |
| `t_scheme_ecdsa_0808` | `tls12.rs` | `\| 0x0807 \| 0x0808)` -> `\| 0x0807)` | survived, killed by new test: `audit_tls12::every_scheme_the_engine_can_verify_may_be_offered` |
| `t_new_scheme_check` | `tls12.rs` | `!scheme_is_rsa(*s) && !scheme_is_ecdsa_family(*s))` -> `!scheme_is_rsa(*s) \|\| !scheme_is_ecdsa_family(*s))` | killed: `tls12::authenticator_decides_on_the_signature` |
| `t_new_scheme_check_off` | `tls12.rs` | `.any(\|s\| !scheme_is_rsa(*s) && !scheme_is_ecdsa_family(*s))` -> `.any(\|_\| false)` | killed: `review12::signature_algorithms_lists_only_pairs_the_client_accepts` |
| `t_new_offer13` | `tls12.rs` | `offer_tls13: config.tls13_capable,` -> `offer_tls13: false,` | killed: `tls12::client_hello_and_extensions` |
| `t_new_offered_ems` | `tls12.rs` | `extended_master_secret: resume.as_ref().is_none_or(\|r\| r.sent_ems()),` -> `extended_master_secret: true,` | survived, killed by new test: `audit_tls12::a_legacy_offer_does_not_license_the_extension_in_the_fallback` |
| `t_new_sessionid` | `tls12.rs` | deleted `engine.session_id = session_id;` | killed: `tls12_resume::resumed_server_hello_is_checked_and_nothing_is_exported_midway` |
| `t_cont_type` | `tls12.rs` | deleted `if t != handshake_type::CLIENT_HELLO { return Err(Error::Invalid("not ...` | survived, killed by new test: `audit_tls12::a_continued_hello_must_carry_the_configured_session_id` |
| `t_cont_sid` | `tls12.rs` | `if session_id != config.session_id.as_slice() {` -> `if false {` | survived, killed by new test: `audit_tls12::a_continued_hello_must_carry_the_configured_session_id` |
| `t_cont_random` | `tls12.rs` | added `let _ = 0;` | equivalent: the mutation inserts `let _ = 0;` (a no-op); written as a mutant by mistake |
| `t_cont_transcript` | `tls12.rs` | `client_hello.to_vec(),` -> `Vec::new(),` | killed: `loopback::facade_client_against_both_servers` |
| `t_validate_rsaflag` | `tls12.rs` | `if !config.allow_rsa_key_transport {` -> `if false {` | killed: `tls12::config_is_validated` |
| `t_validate_anyecdhe` | `tls12.rs` | deleted `any_ecdhe = true;` | killed: `tls12::alerts_and_fatal_closure` |
| `t_validate_group` | `tls12.rs` | `return Err(Error::Invalid("unsupported group"));` -> `let _ = g;` | killed: `tls12::config_is_validated` |
| `t_validate_unknown_suite` | `tls12.rs` | `= s.params().ok_or(Error::Invalid("unknown cipher suite"))?;` -> `= s.params().unwrap_or(SuiteParams { kx: KeyExchange::EcdheRsa, bulk: ...` | killed: `tls12::rsa_key_exchange_refused_unless_flag` |
| `t_start_policy_ems` | `tls12.rs` | `require_ems: config.require_extended_master_secret,` -> `require_ems: true,` | killed: `tls12::extended_main_secret_required` |
| `t_start_policy_ems2` | `tls12.rs` | `require_ems: config.require_extended_master_secret,` -> `require_ems: false,` | killed: `tls12::extended_main_secret_required` |
| `t_start_policy_tls13` | `tls12.rs` | `tls13: config.tls13_capable,` -> `tls13: false,` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `t_start_policy_ecdhe` | `tls12.rs` | `any_ecdhe,` -> `any_ecdhe: true,` | killed: `tls12::server_hello_extension_rules` |
| `t_accepts_data` | `tls12.rs` | `self.state == State::Established` -> `self.state != State::Closed` | killed: `tls12::authenticator_decides_on_the_signature` |
| `t_is_closed_failed` | `tls12.rs` | `matches!(self.state, State::Closed \| State::Failed)` -> `matches!(self.state, State::Closed)` | killed: `tls12::server_hello_extension_rules` |
| `t_is_closed_closed` | `tls12.rs` | `matches!(self.state, State::Closed \| State::Failed)` -> `matches!(self.state, State::Failed)` | killed: `tls12::client_over_record_layer` |
| `t_main_secret` | `tls12.rs` | `(!self.master.0.is_empty()).then_some` -> `(self.master.0.is_empty()).then_some` | survived, killed by new test: `audit_tls12::the_main_secret_is_exposed_only_while_it_lives` |
| `t_fail_with_guard` | `tls12.rs` | `if !self.is_closed() {` -> `if true {` | survived, killed by new test: `audit_tls12::failing_an_engine_from_outside` |
| `t_fail_with_pending` | `tls12.rs` | deleted `self.pending_alert = None;` | survived, killed by new test: `audit_tls12::failing_an_engine_from_outside` |
| `t_resolve_nopending` | `tls12.rs` | `if !self.auth_pending {` -> `if false {` | killed: `rdp_needs::authentication_can_be_deferred` |
| `t_resolve_accept_clear` | `tls12.rs` | deleted `self.auth_pending = false;` | killed: `rdp_needs::authentication_can_be_deferred` |
| `t_resolve_reject_noabort` | `tls12.rs` | deleted `self.abort(alert);` | survived, killed by new test: `audit_tls12::the_engine_answers_a_deferred_verdict_exactly_once` |
| `t_resolve_defer` | `tls12.rs` | `=> Err(Error::Invalid("the verdict is still deferred")),` -> `=> Ok(()),` | killed: `rdp_needs::authentication_can_be_deferred` |
| `t_abort_authpending` | `tls12.rs` | deleted `self.auth_pending = false;` | survived, killed by new test: `audit_tls12::the_engine_answers_a_deferred_verdict_exactly_once` |
| `t_abort_state` | `tls12.rs` | `= State::Failed;` -> `= State::Closed;` | killed: `tls12_resume::new_session_ticket_rules` |
| `t_forget_master` | `tls12.rs` | deleted `self.master = Secret(Vec::new());` | survived, killed by new test: `audit_tls12::failing_an_engine_from_outside` |
| `t_forget_resume` | `tls12.rs` | deleted `self.forget_resume();` | killed: `tls12_resume::new_session_ticket_rules` |
| `t_forget_readkeys` | `tls12.rs` | deleted `self.read_keys = None;` | equivalent: the engine that forgot is closed or failed, so `handle_change_cipher_spec` (the only reader of `read_keys`) refuses before looking; the keys are zeroized when the engine drops either way |
| `t_forget_expfinished` | `tls12.rs` | deleted `ct::zeroize(&mut self.expected_server_finished); self.expected_server_...` | equivalent: `forget` runs only when the engine ends (Closed, Failed, Closing); `expected_server_finished` is read only in state `WaitFinished`, which no call reaches again, so wiping it is hygiene with no observable effect (the secret-handling tests that look for it are outside this audit's binaries) |
| `t_guarded_check` | `tls12.rs` | deleted `if matches!(self.state, State::Closed \| State::Failed) { return Err(Er...` | killed: `tls12::alerts_and_fatal_closure` |
| `t_guarded_abort` | `tls12.rs` | `Err(Fail { alert, error }) => { self.abort(alert);` -> `Err(Fail { error, .. }) => {` | killed: `tls12::rsa_key_exchange_refused_unless_flag` |
| `t_ccs_state` | `tls12.rs` | deleted `if e.state != State::WaitChangeCipherSpec { return fail(Alert::Unexpec...` | killed: `tls12::finished_is_checked_and_ordered` |
| `t_ccs_body` | `tls12.rs` | `if body != [1] {` -> `if body.is_empty() {` | killed: `tls12::finished_is_checked_and_ordered` |
| `t_ccs_body_alert` | `tls12.rs` | `return fail(Alert::IllegalParameter, "ChangeCipherSpec` -> `return fail(Alert::DecodeError, "ChangeCipherSpec` | killed: `tls12::finished_is_checked_and_ordered` |
| `t_ccs_state_alert` | `tls12.rs` | `return fail(Alert::UnexpectedMessage, "unexpected` -> `return fail(Alert::IllegalParameter, "unexpected` | killed: `tls12::finished_is_checked_and_ordered` |
| `t_ccs_ticket` | `tls12.rs` | deleted `e.check_ticket_arrived()?;` | killed: `tls12_resume::new_session_ticket_rules` |
| `t_ccs_state_after` | `tls12.rs` | deleted `e.state = State::WaitFinished;` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_closed_and` | `tls12.rs` | `State::Failed \|\| self.state` -> `State::Failed && self.state` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_closed_closed` | `tls12.rs` | `State::Failed \|\| self.state == State::Closed {` -> `State::Failed {` | survived, killed by new test: `audit_tls12::alerts_and_hello_requests_after_the_end` |
| `t_alert_closed_failed` | `tls12.rs` | `if self.state == State::Failed \|\| self.state` -> `if self.state` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_badbody_noabort` | `tls12.rs` | deleted `self.abort(Alert::DecodeError);` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_badbody_alert` | `tls12.rs` | `self.abort(Alert::DecodeError);` -> `self.abort(Alert::IllegalParameter);` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_reply` | `tls12.rs` | `self.state != State::Closing;` -> `self.state == State::Closing;` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_close_state` | `tls12.rs` | `= State::Closed;` -> `= State::Closing;` | killed: `tls12::client_over_record_layer` |
| `t_alert_close_forget` | `tls12.rs` | deleted `self.forget();` | survived, killed by new test: `audit_tls12::alerts_and_hello_requests_after_the_end` |
| `t_alert_ignored_usercancel` | `tls12.rs` | `Alert::UserCanceled \| Alert::UnrecognizedName` -> `Alert::UnrecognizedName` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_ignored_unrecname` | `tls12.rs` | `Alert::UserCanceled \| Alert::UnrecognizedName \|` -> `Alert::UserCanceled \|` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_ignored_noreneg` | `tls12.rs` | `Alert::UnrecognizedName \| Alert::NoRenegotiation =>` -> `Alert::UnrecognizedName =>` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_warn_other` | `tls12.rs` | `self.state = State::Failed; self.forget(); Err(Error::Alert(other))` -> `let _ = other; Ok(Vec::new())` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_warn_state` | `tls12.rs` | deleted `self.state = State::Failed;` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_fatal_state` | `tls12.rs` | deleted `self.state = State::Failed;` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_level_other` | `tls12.rs` | `self.abort(Alert::IllegalParameter); Err(Error::Invalid("alert level"))` -> `Ok(Vec::new())` | killed: `tls12::alerts_and_fatal_closure` |
| `t_alert_level_alert` | `tls12.rs` | `self.abort(Alert::IllegalParameter);` -> `self.abort(Alert::DecodeError);` | killed: `tls12::alerts_and_fatal_closure` |
| `t_close_closing` | `tls12.rs` | `\| State::Failed \| State::Closing) {` -> `\| State::Failed) {` | killed: `tls12::alerts_and_fatal_closure` |
| `t_close_state` | `tls12.rs` | `= State::Closing;` -> `= State::Closed;` | killed: `tls12::client_over_record_layer` |
| `t_close_forget` | `tls12.rs` | deleted `self.forget();` | survived, killed by new test: `audit_tls12::the_main_secret_is_exposed_only_while_it_lives` |
| `t_close_fatal` | `tls12.rs` | `fatal: false,` -> `fatal: true,` | killed: `tls12::client_over_record_layer` |
| `t_hr_body` | `tls12.rs` | `if !body.is_empty() {` -> `if false {` | killed: `tls12::transcript_covers_the_right_messages` |
| `t_hr_body_alert` | `tls12.rs` | `return fail(Alert::DecodeError, "HelloRequest` -> `return fail(Alert::IllegalParameter, "HelloRequest` | killed: `tls12::transcript_covers_the_right_messages` |
| `t_hr_live` | `tls12.rs` | `!matches!(self.state, State::Closing \| State::Closed` -> `!matches!(self.state, State::Closed` | survived, killed by new test: `audit_tls12::alerts_and_hello_requests_after_the_end` |
| `t_hr_live2` | `tls12.rs` | `!matches!(self.state, State::Closing \| State::Closed \| State::Failed);` -> `!matches!(self.state, State::Closing);` | equivalent: `guarded` refuses every call in `Closed` and `Failed` before `on_handshake` runs, so the states the weaker `live` test lets through are unreachable; `Closing` is still excluded |
| `t_hr_policy` | `tls12.rs` | `live && self.hello_request == HelloRequestPolicy::RefuseWithNoRenegoti...` -> `live {` | killed: `review12::hello_request_policy_default_refuses_even_mid_handshake` |
| `t_hr_policy_ign` | `tls12.rs` | `== HelloRequestPolicy::RefuseWithNoRenegotiation {` -> `== HelloRequestPolicy::Ignore {` | killed: `tls12::alerts_and_fatal_closure` |
| `t_hr_fatal` | `tls12.rs` | `fatal: false,` -> `fatal: true,` | killed: `tls12::alerts_and_fatal_closure` |
| `t_hr_alertdesc` | `tls12.rs` | `alert: Alert::NoRenegotiation,` -> `alert: Alert::UnexpectedMessage,` | killed: `tls12::alerts_and_fatal_closure` |
| `t_authpending_gate` | `tls12.rs` | `if self.auth_pending {` -> `if false {` | survived, killed by new test: `audit_tls12::the_engine_answers_a_deferred_verdict_exactly_once` |
| `t_authpending_gate_alert` | `tls12.rs` | `Alert::UnexpectedMessage,` -> `Alert::HandshakeFailure,` | survived, killed by new test: `audit_tls12::the_engine_answers_a_deferred_verdict_exactly_once` |
| `t_tx_sh` | `tls12.rs` | deleted `self.transcript.extend_from_slice(message);` | killed: `tls12::alerts_and_fatal_closure` |
| `t_tx_cert` | `tls12.rs` | deleted `self.transcript.extend_from_slice(message);` | killed: `tls12::alerts_and_fatal_closure` |
| `t_tx_ske` | `tls12.rs` | deleted `self.transcript.extend_from_slice(message);` | killed: `tls12::cbc_hmac_suites` |
| `t_tx_creq` | `tls12.rs` | deleted `self.transcript.extend_from_slice(message);` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `t_tx_shd` | `tls12.rs` | deleted `self.transcript.extend_from_slice(message);` | killed: `tls12::alerts_and_fatal_closure` |
| `t_tx_nst` | `tls12.rs` | deleted `self.transcript.extend_from_slice(message);` | killed: `tls12_resume::new_session_ticket_rules` |
| `t_tx_fin` | `tls12.rs` | deleted `self.transcript.extend_from_slice(message);` | killed: `tls12_resume::over_records::client_resumes_over_records_and_exports` |
| `t_creq_flag` | `tls12.rs` | deleted `self.cert_requested = true;` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `t_creq_state` | `tls12.rs` | deleted `self.state = State::WaitServerHelloDone;` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `t_creq_check` | `tls12.rs` | `dec(msg::check_certificate_request(body))?;` -> `let _ = msg::check_certificate_request(body);` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `t_shd_state_a` | `tls12.rs` | `State::WaitCertificateRequestOrDone \| State::WaitServerHelloDone,` -> `State::WaitServerHelloDone,` | killed: `tls12::client_over_record_layer` |
| `t_shd_state_b` | `tls12.rs` | `State::WaitCertificateRequestOrDone \| State::WaitServerHelloDone,` -> `State::WaitCertificateRequestOrDone,` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `t_shd_body` | `tls12.rs` | `if !body.is_empty() {` -> `if false {` | killed: `tls12::truncated_and_malformed_messages` |
| `t_nst_state` | `tls12.rs` | `(State::WaitChangeCipherSpec, resume12::NEW_SESSION_TICKET)` -> `(State::WaitFinished, resume12::NEW_SESSION_TICKET)` | killed: `tls12_resume::fallback_to_a_full_handshake` |
| `t_fin_len` | `tls12.rs` | `if body.len() != VERIFY_DATA_LEN {` -> `if false {` | killed: `tls12::finished_is_checked_and_ordered` |
| `t_fin_len_alert` | `tls12.rs` | `return fail(Alert::DecodeError, "Finished` -> `return fail(Alert::DecryptError, "Finished` | killed: `tls12::finished_is_checked_and_ordered` |
| `t_fin_verify` | `tls12.rs` | `if !ct::eq(body, &self.expected_server_finished)` -> `if ct::eq(body, &self.expected_server_finished)` | killed: `tls12::alerts_and_fatal_closure` |
| `t_fin_verify_off` | `tls12.rs` | `if !ct::eq(body, &self.expected_server_finished) {` -> `if false {` | killed: `tls12::finished_is_checked_and_ordered` |
| `t_fin_alert` | `tls12.rs` | `return fail(Alert::DecryptError, "server` -> `return fail(Alert::BadRecordMac, "server` | killed: `tls12::finished_is_checked_and_ordered` |
| `t_order_default_alert` | `tls12.rs` | `=> fail(Alert::UnexpectedMessage, "handshake` -> `=> fail(Alert::HandshakeFailure, "handshake` | killed: `tls12::message_order_is_enforced` |
| `sh_dg_gate` | `tls12.rs` | `if self.policy.tls13 {` -> `if true {` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `sh_dg_gate_off` | `tls12.rs` | `if self.policy.tls13 {` -> `if false {` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `sh_dg_tail` | `tls12.rs` | `= &sh.random[24..];` -> `= &sh.random[23..31];` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `sh_dg_tail_front` | `tls12.rs` | `= &sh.random[24..];` -> `= &sh.random[..8];` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `sh_dg_only12` | `tls12.rs` | `DOWNGRADE_TLS12 \|\| tail == DOWNGRADE_TLS11 {` -> `DOWNGRADE_TLS12 {` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `sh_dg_only11` | `tls12.rs` | `if tail == DOWNGRADE_TLS12 \|\| tail` -> `if tail` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `sh_dg_alert` | `tls12.rs` | `Alert::IllegalParameter,` -> `Alert::ProtocolVersion,` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `sh_version` | `tls12.rs` | `sh.version != self.wire_version()` -> `sh.version < self.wire_version()` | killed: `tls12::server_hello_extension_rules` |
| `sh_version_off` | `tls12.rs` | `if sh.version != self.wire_version() {` -> `if false {` | killed: `tls12::server_hello_extension_rules` |
| `sh_version_alert` | `tls12.rs` | `return fail(Alert::ProtocolVersion, "server` -> `return fail(Alert::IllegalParameter, "server` | killed: `tls12::server_hello_extension_rules` |
| `sh_echo_sid` | `tls12.rs` | `!self.session_id.is_empty() && sh.session_id` -> `!self.session_id.is_empty() \|\| sh.session_id` | killed: `tls12::server_hello_extension_rules` |
| `sh_echo_sid_off` | `tls12.rs` | `if !self.session_id.is_empty() && sh.session_id == self.session_id {` -> `if false {` | killed: `tls12::server_hello_extension_rules` |
| `sh_echo_alert` | `tls12.rs` | `Alert::HandshakeFailure,` -> `Alert::IllegalParameter,` | killed: `tls12::server_hello_extension_rules` |
| `sh_suite_offered` | `tls12.rs` | `.filter(\|_\| self.suites.contains(&sh.cipher_suite))` -> `.filter(\|_\| true)` | killed: `tls12::server_hello_extension_rules` |
| `sh_suite_alert` | `tls12.rs` | `return fail(Alert::IllegalParameter, "cipher` -> `return fail(Alert::HandshakeFailure, "cipher` | killed: `tls12::server_hello_extension_rules` |
| `sh_compression` | `tls12.rs` | `if sh.compression_method != 0 {` -> `if false {` | killed: `tls12::server_hello_extension_rules` |
| `sh_compression_alert` | `tls12.rs` | `return fail(Alert::IllegalParameter, "compression` -> `return fail(Alert::DecodeError, "compression` | killed: `tls12::server_hello_extension_rules` |
| `sh_ems_required` | `tls12.rs` | `&& self.policy.require_ems {` -> `&& false {` | killed: `tls12::truncated_and_malformed_messages` |
| `sh_ems_required2` | `tls12.rs` | `if !ems && self.policy.require_ems` -> `if self.policy.require_ems` | killed: `tls12::client_handshake_ecdhe_all_suites` |
| `sh_ems_alert` | `tls12.rs` | `Alert::HandshakeFailure,` -> `Alert::IllegalParameter,` | killed: `tls12::extended_main_secret_required` |
| `sh_server_random` | `tls12.rs` | deleted `self.server_random = *sh.random;` | killed: `tls12::client_handshake_ecdhe_all_suites` |
| `sh_store_ems` | `tls12.rs` | deleted `self.ems = ems;` | killed: `tls12::alerts_and_fatal_closure` |
| `sh_state` | `tls12.rs` | `= State::WaitCertificate;` -> `= State::WaitServerKeyExchange;` | killed: `tls12::finished_and_key_derivation` |
| `ext_dup` | `tls12.rs` | deleted `if seen.contains(t) { return fail(Alert::IllegalParameter, "duplicate ...` | killed: `tls12::server_hello_extension_rules` |
| `ext_dup_alert` | `tls12.rs` | `return fail(Alert::IllegalParameter, "duplicate` -> `return fail(Alert::DecodeError, "duplicate` | killed: `tls12::server_hello_extension_rules` |
| `ext_sni_unsol` | `tls12.rs` | `if self.server_name.is_none() {` -> `if false {` | killed: `tls12::server_hello_extension_rules` |
| `ext_sni_unsol_alert` | `tls12.rs` | `return fail(Alert::UnsupportedExtension, "unsolicited` -> `return fail(Alert::IllegalParameter, "unsolicited` | killed: `tls12::server_hello_extension_rules` |
| `ext_sni_data` | `tls12.rs` | `if !data.is_empty() {` -> `if false {` | killed: `tls12::server_hello_extension_rules` |
| `ext_sni_data_alert` | `tls12.rs` | `return fail(Alert::IllegalParameter, "server_name` -> `return fail(Alert::DecodeError, "server_name` | killed: `tls12::server_hello_extension_rules` |
| `ext_ems_unsol` | `tls12.rs` | `if !self.policy.offered_ems {` -> `if false {` | killed: `rdp_needs::extended_main_secret_policy_and_report` |
| `ext_ems_unsol_alert` | `tls12.rs` | `Alert::UnsupportedExtension,` -> `Alert::IllegalParameter,` | killed: `tls12_resume::extended_main_secret_rules_abort` |
| `ext_ems_data` | `tls12.rs` | `if !data.is_empty() {` -> `if false {` | killed: `tls12::server_hello_extension_rules` |
| `ext_ems_data_alert` | `tls12.rs` | `Alert::IllegalParameter,` -> `Alert::DecodeError,` | killed: `tls12::server_hello_extension_rules` |
| `ext_ems_set` | `tls12.rs` | `= true;` -> `= false;` | killed: `tls12::alerts_and_fatal_closure` |
| `ext_reneg` | `tls12.rs` | `if *data != [0] {` -> `if false {` | killed: `tls12::server_hello_extension_rules` |
| `ext_reneg_alert` | `tls12.rs` | `Alert::HandshakeFailure,` -> `Alert::IllegalParameter,` | killed: `tls12::server_hello_extension_rules` |
| `ext_reneg_val` | `tls12.rs` | `if *data != [0] {` -> `if data.len() > 1 {` | killed: `tls12::server_hello_extension_rules` |
| `ext_pf_unsol` | `tls12.rs` | `if !self.policy.any_ecdhe {` -> `if false {` | killed: `tls12::server_hello_extension_rules` |
| `ext_pf_unsol_alert` | `tls12.rs` | `return fail(Alert::UnsupportedExtension, "unsolicited` -> `return fail(Alert::IllegalParameter, "unsolicited` | killed: `tls12::server_hello_extension_rules` |
| `ext_pf_finish` | `tls12.rs` | deleted `dec(r.finish())?;` | killed: `tls12::server_hello_extension_rules` |
| `ext_pf_contains0` | `tls12.rs` | `if !list.peek_rest().contains(&0) {` -> `if list.peek_rest().is_empty() {` | killed: `tls12::server_hello_extension_rules` |
| `ext_pf_alert` | `tls12.rs` | `Alert::IllegalParameter,` -> `Alert::HandshakeFailure,` | killed: `tls12::server_hello_extension_rules` |
| `ext_sv_guard` | `tls12.rs` | `extension_type::SUPPORTED_VERSIONS if self.policy.tls13 =>` -> `extension_type::SUPPORTED_VERSIONS =>` | killed: `tls12::server_hello_extension_rules` |
| `ext_sv_alert` | `tls12.rs` | `alert: Alert::ProtocolVersion,` -> `alert: Alert::IllegalParameter,` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `ext_extra_offered` | `tls12.rs` | `if self.extra_offered.contains(&other) =>` -> `if true =>` | killed: `tls12::server_hello_extension_rules` |
| `ext_extra_store` | `tls12.rs` | `self.server_extensions.push((other, data.to_vec()));` -> `let _ = (other, data);` | killed: `rdp_needs::sni_absent_for_ip_literal_and_alpn_optional` |
| `ext_unknown_alert` | `tls12.rs` | `Alert::UnsupportedExtension,` -> `Alert::IllegalParameter,` | killed: `tls12::downgrade_sentinel_and_version_checks` |
| `cert_empty` | `tls12.rs` | `if certs.is_empty() {` -> `if false {` | killed: `tls12::certificate_message_rules` |
| `cert_empty_alert` | `tls12.rs` | `return fail(Alert::HandshakeFailure, "server` -> `return fail(Alert::BadCertificate, "server` | killed: `tls12::certificate_message_rules` |
| `cert_store` | `tls12.rs` | deleted `self.certificates = certs.iter().map(\|c\| c.to_vec()).collect();` | killed: `tls12::server_key_exchange_ecdhe` |
| `cert_rsa_state` | `tls12.rs` | `= State::WaitCertificateRequestOrDone;` -> `= State::WaitServerKeyExchange;` | killed: `tls12::rsa_padding_string_has_no_zero_octets` |
| `cert_ecdhe_state` | `tls12.rs` | `= State::WaitServerKeyExchange;` -> `= State::WaitCertificateRequestOrDone;` | killed: `tls12::alerts_and_fatal_closure` |
| `cert_rsa_key` | `tls12.rs` | `Ok(key) => => self.rsa_key = Some(key),` -> `Ok(_key) => => {}` | killed: `tls12::rsa_padding_string_has_no_zero_octets` |
| `cert_rsa_auth_alert` | `tls12.rs` | `alert,` -> `alert: Alert::BadCertificate,` | killed: `tls12::rsa_key_exchange_refused_unless_flag` |
| `cert_rsa_name` | `tls12.rs` | `auth.authenticate_rsa_key_transport(self.server_name.as_deref(), &certs)` -> `auth.authenticate_rsa_key_transport(None, &certs)` | killed: `tls12::rsa_key_exchange_refused_unless_flag` |
| `ske_unsupported_alert` | `tls12.rs` | `alert: Alert::IllegalParameter,` -> `alert: Alert::DecodeError,` | killed: `tls12::server_key_exchange_refusals` |
| `ske_group_offered` | `tls12.rs` | `if !self.groups.contains(&ske.group) {` -> `if false {` | killed: `tls12::server_key_exchange_refusals` |
| `ske_group_alert` | `tls12.rs` | `Alert::IllegalParameter,` -> `Alert::HandshakeFailure,` | killed: `tls12::server_key_exchange_refusals` |
| `ske_x25519_len` | `tls12.rs` | `let Ok(u) = <[u8; 32]>::try_from(ske.point) else { return fail(Alert::...` -> `let u = { let mut a = [0u8; 32]; let n = ske.point.len().min(32); a[.....` | killed: `tls12::server_key_exchange_refusals` |
| `ske_p256_alert` | `tls12.rs` | `return fail(Alert::IllegalParameter, "invalid` -> `return fail(Alert::DecodeError, "invalid` | killed: `tls12::server_key_exchange_refusals` |
| `ske_p384_alert` | `tls12.rs` | `return fail(Alert::IllegalParameter, "invalid` -> `return fail(Alert::DecodeError, "invalid` | killed: `tls12::server_key_exchange_refusals` |
| `ske_scheme_offered` | `tls12.rs` | `if !self.schemes.contains(&ske.scheme) {` -> `if false {` | killed: `tls12::signature_scheme_must_have_been_offered` |
| `ske_scheme_alert` | `tls12.rs` | `return fail(Alert::IllegalParameter, "signature` -> `return fail(Alert::HandshakeFailure, "signature` | killed: `tls12::signature_scheme_must_have_been_offered` |
| `ske_family_ecdsa` | `tls12.rs` | `=> scheme_is_ecdsa_family(ske.scheme),` -> `=> scheme_is_rsa(ske.scheme) \|\| scheme_is_ecdsa_family(ske.scheme),` | killed: `tls12::server_key_exchange_refusals` |
| `ske_family_rsa` | `tls12.rs` | `=> scheme_is_rsa(ske.scheme),` -> `=> scheme_is_rsa(ske.scheme) \|\| scheme_is_ecdsa_family(ske.scheme),` | killed: `tls12::server_key_exchange_refusals` |
| `ske_family_rsa_kx` | `tls12.rs` | `=> false,` -> `=> true,` | equivalent: `on_server_key_exchange` is only reachable for an ECDHE suite (an RSA key transport suite moves to `WaitCertificateRequestOrDone` at the `Certificate`, so a `ServerKeyExchange` is refused as out of order before this match) |
| `ske_family_alert` | `tls12.rs` | `Alert::IllegalParameter,` -> `Alert::HandshakeFailure,` | killed: `tls12::server_key_exchange_refusals` |
| `ske_signed_order` | `tls12.rs` | `signed.extend_from_slice(&self.server_random);` -> `signed.extend_from_slice(&self.server_random);` | killed: `tls12::finished_is_checked_and_ordered` |
| `ske_signed_params` | `tls12.rs` | `signed.extend_from_slice(ske.params);` -> `signed.extend_from_slice(ske.point);` | killed: `tls12::cbc_hmac_suites` |
| `ske_auth_version` | `tls12.rs` | `version: ProtocolVersion::Tls12,` -> `version: ProtocolVersion::Tls13,` | survived, killed by new test: `audit_tls12::the_authenticator_is_told_the_version` |
| `ske_auth_name` | `tls12.rs` | `server_name: self.server_name.as_deref(),` -> `server_name: None,` | killed: `tls12::server_key_exchange_ecdhe` |
| `ske_auth_certs` | `tls12.rs` | `certificates: self.certificates.iter().map(Vec::as_slice).collect(),` -> `certificates: self.certificates.iter().rev().map(Vec::as_slice).collec...` | killed: `tls12::certificate_message_rules` |
| `ske_auth_sig` | `tls12.rs` | `signature: ske.signature,` -> `signature: ske.params,` | killed: `tls12::client_handshake_ecdhe_all_suites` |
| `ske_verdict_reject` | `tls12.rs` | `Verdict::Reject(alert) => { alert, error: Error::Alert(alert),` -> `Verdict::Reject(_) => { alert: Alert::BadCertificate, error: Error::Al...` | killed: `tls12::authenticator_decides_on_the_signature` |
| `ske_verdict_defer` | `tls12.rs` | `=> self.auth_pending = true,` -> `=> {}` | killed: `rdp_needs::authentication_can_be_deferred` |
| `ske_store_share` | `tls12.rs` | deleted `self.share = Some(share);` | killed: `tls12::cbc_hmac_suites` |
| `ske_store_group` | `tls12.rs` | deleted `self.kex_group = Some(ske.group);` | survived, killed by new test: `audit_tls12::the_negotiated_group_and_scheme_are_reported` |
| `ske_store_scheme` | `tls12.rs` | deleted `self.server_scheme = Some(ske.scheme);` | survived, killed by new test: `audit_tls12::the_negotiated_group_and_scheme_are_reported` |
| `ske_state` | `tls12.rs` | `= State::WaitCertificateRequestOrDone;` -> `= State::WaitServerHelloDone;` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `draw_p256_tries` | `tls12.rs` | `in 0..8 {` -> `in 0..1 {` | survived, killed by new test: `audit_tls12::an_unusable_ephemeral_scalar_is_redrawn_eight_times` |
| `draw_p384_tries` | `tls12.rs` | `in 0..8 {` -> `in 0..1 {` | survived, killed by new test: `audit_tls12::an_unusable_ephemeral_scalar_is_redrawn_eight_times` |
| `draw_p256_alert` | `tls12.rs` | `Alert::InternalError,` -> `Alert::HandshakeFailure,` | survived, killed by new test: `audit_tls12::an_unusable_ephemeral_scalar_is_redrawn_eight_times` |
| `cke_rsa_version` | `tls12.rs` | `pms.0[..2].copy_from_slice(&self.wire_version().to_be_bytes());` -> `pms.0[..2].copy_from_slice(&0x0302u16.to_be_bytes());` | killed: `tls12::rsa_padding_string_has_no_zero_octets` |
| `cke_rsa_pms_len` | `tls12.rs` | `Secret(vec![0u8; 48]);` -> `Secret(vec![0u8; 47]);` | killed: `tls12::rsa_padding_string_has_no_zero_octets` |
| `cke_rsa_pad` | `tls12.rs` | `+ 3)` -> `+ 2)` | killed: `tls12::rsa_padding_string_has_no_zero_octets` |
| `cke_rsa_nonzero` | `tls12.rs` | `while *b == 0 { self.rng.fill(core::slice::from_mut(b)); }` -> `let _ = &b;` | killed: `tls12::rsa_padding_string_has_no_zero_octets` |
| `cke_rsa_enc_alert` | `tls12.rs` | `return fail(Alert::HandshakeFailure, "RSA` -> `return fail(Alert::InternalError, "RSA` | equivalent: `RsaPublicKey` refuses a modulus under 1024 bits (`Unsupported`), so the engine only ever sees k >= 128 octets: the 48-octet premaster, the 51 octets of framing and the length checks of `encrypt_pkcs1_v15` always pass, and the error arm is defensive |
| `cke_rsa_short_alert` | `tls12.rs` | `return fail(Alert::HandshakeFailure, "RSA` -> `return fail(Alert::InternalError, "RSA` | equivalent: same reason: the modulus is at least 128 octets, so `k - 51` never underflows and the `RSA modulus too short` arm is unreachable |
| `cke_x25519_zero` | `tls12.rs` | `return fail(Alert::IllegalParameter, "all-zero` -> `return fail(Alert::HandshakeFailure, "all-zero` | killed: `tls12::server_key_exchange_refusals` |
| `cke_x25519_pub` | `tls12.rs` | `(sk.public_key().to_vec(), Secret(shared.as_bytes().to_vec()))` -> `(vec![0u8; 32], Secret(shared.as_bytes().to_vec()))` | killed: `tls12::alerts_and_fatal_closure` |
| `cke_p256_pub` | `tls12.rs` | `Secret(shared.as_bytes().to_vec()),` -> `Secret(vec![0u8; 32]),` | killed: `tls12::client_handshake_ecdhe_gcm` |
| `cke_p256_alert` | `tls12.rs` | `Alert::IllegalParameter,` -> `Alert::HandshakeFailure,` | equivalent: as `cke_p384_alert`, for P-256 |
| `cke_p384_alert` | `tls12.rs` | `Alert::IllegalParameter,` -> `Alert::HandshakeFailure,` | equivalent: `p384::ecdh` of a validated, non-identity peer point with a nonzero scalar cannot be the identity on a prime-order curve, so the error arm is unreachable |
| `shd_empty_cert` | `tls12.rs` | `&[0, 0, 0])` -> `&[0, 0])` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `shd_cert_transcript` | `tls12.rs` | deleted `self.transcript.extend_from_slice(&m);` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `shd_cert_out` | `tls12.rs` | deleted `out.push(Output::Handshake(m));` | killed: `tls12::client_authentication_is_answered_with_an_empty_certificate` |
| `shd_cke_transcript` | `tls12.rs` | deleted `self.transcript.extend_from_slice(&cke);` | killed: `tls12::client_handshake_ecdhe_all_suites` |
| `shd_session_hash` | `tls12.rs` | `digest_of(params.prf, &self.transcript);` -> `digest_of(params.prf, &self.transcript[..self.transcript.len() - 1]);` | killed: `tls12::alerts_and_fatal_closure` |
| `shd_ems_use` | `tls12.rs` | `self.ems.then(\|\| session_hash.as_bytes()),` -> `None,` | killed: `tls12::client_handshake_ecdhe_all_suites` |
| `shd_ems_always` | `tls12.rs` | `self.ems.then(\|\| session_hash.as_bytes()),` -> `Some(session_hash.as_bytes()),` | killed: `tls12::cbc_hmac_suites` |
| `shd_keys_swap` | `tls12.rs` | `&self.server_random,` -> `&self.server_random,` | killed: `tls12::finished_and_key_derivation` |
| `shd_fin_label` | `tls12.rs` | `&master, true, &self.transcript);` -> `&master, false, &self.transcript);` | killed: `tls12::extended_main_secret_required` |
| `shd_exp_label` | `tls12.rs` | `&master, false, &self.transcript).to_vec();` -> `&master, true, &self.transcript).to_vec();` | killed: `tls12::alerts_and_fatal_closure` |
| `shd_fin_transcript` | `tls12.rs` | deleted `self.transcript.extend_from_slice(&finished);` | killed: `tls12::alerts_and_fatal_closure` |
| `shd_order_ccs` | `tls12.rs` | `out.push(Output::WriteKeys(client_keys));` -> `out.push(Output::WriteKeys(client_keys));` | killed: `tls12::finished_and_key_derivation` |
| `shd_order_fin` | `tls12.rs` | `out.push(Output::Handshake(finished));` -> `out.push(Output::Handshake(finished));` | killed: `tls12::client_over_records_failures` |
| `shd_state` | `tls12.rs` | `= State::WaitChangeCipherSpec;` -> `= State::WaitFinished;` | killed: `tls12::cbc_hmac_suites` |
| `shd_master_store` | `tls12.rs` | deleted `self.master = Secret(master.to_vec());` | killed: `tls12_resume::resumed_server_hello_is_checked_and_nothing_is_exported_midway` |
| `c_new_flight` | `tls12.rs` | deleted `c.end_flight();` | killed: `rdp_needs::client_final_flight_is_one_buffer` |
| `c_take_output_flights` | `tls12.rs` | deleted `self.flights.clear();` | killed: `rdp_needs::client_final_flight_is_one_buffer` |
| `c_take_flight_n` | `tls12.rs` | `Some(self.output.drain(..n).collect())` -> `Some(self.output.drain(..).collect())` | survived, killed by new test: `audit_tls12::flights_are_delimited_by_call` |
| `c_end_flight_sealed` | `tls12.rs` | `= self.flights.iter().sum();` -> `= 0;` | survived, killed by new test: `audit_tls12::flights_are_delimited_by_call` |
| `c_hi_closed_clear` | `tls12.rs` | deleted `self.input.clear();` | equivalent: the octets are discarded either way (the next call returns at the same check); only the retained memory differs, which no API shows |
| `c_hi_await` | `tls12.rs` | `if self.hs.awaiting_authentication() {` -> `if false {` | survived, killed by new test: `audit_tls12::octets_wait_while_a_verdict_is_pending` |
| `c_send_dead` | `tls12.rs` | `if self.dead \|\| !self.hs.accepts_application_data()` -> `if !self.hs.accepts_application_data()` | equivalent: `dead` is only ever set after the engine failed or closed (`fail`, `engine`, `transport_closed`), so `accepts_application_data` already refuses |
| `c_send_empty` | `tls12.rs` | deleted `if data.is_empty() { return Ok(()); }` | killed: `rdp_needs::one_write_is_one_record` |
| `c_close_dead` | `tls12.rs` | deleted `if self.dead { return Err(Error::Invalid("connection is closed")); }` | equivalent: `dead` implies the engine is failed or closed, and `Handshake::close` refuses both with the same error |
| `c_resolve_alert` | `tls12.rs` | `@ Error::Alert(a)) => Err(self.fail(e, Some(a))),` -> `@ Error::Alert(_)) => Err(self.fail(e, None)),` | equivalent: `Handshake::abort` already queued the same alert, which `fail(e, None)` takes with `take_alert` |
| `c_resolve_drain` | `tls12.rs` | deleted `if let Err(e) = self.drain_messages() { return Err(self.fail(e, None))...` | survived, killed by new test: `audit_tls12::a_verdict_releases_the_messages_buffered_behind_it` |
| `c_abort_closure` | `tls12.rs` | `if alert.is_closure() {` -> `if false {` | killed: `rdp_needs::caller_can_send_fatal_alert` |
| `c_tc_peer` | `tls12.rs` | `if self.transport_ended \|\| self.peer_closed` -> `if self.peer_closed` | killed: `rdp_needs::eof_without_close_notify_is_reported` |
| `c_fail_prefer_engine` | `tls12.rs` | `let alert = engine_alert .or_else(\|\| self.hs.take_alert())` -> `let alert = self.hs.take_alert() .or(engine_alert)` | equivalent: the two alerts are never different: every caller that passes an engine alert (`resolve_authentication`, `abort_with_alert`) has the same alert queued in the engine, and the engine is failed only through that call |
| `c_fail_toolong` | `tls12.rs` | `=> Alert::RecordOverflow,` -> `=> Alert::DecodeError,` | survived, killed by new test: `audit_tls12::an_oversize_handshake_message_is_a_record_overflow` |
| `c_rec_interleave` | `tls12.rs` | deleted `self.reassembly.reject_interleaving(rec.content_type)?;` | killed: `tls12::client_over_records_failures` |
| `c_rec_appdata` | `tls12.rs` | deleted `if !self.hs.accepts_application_data() { return Err(Error::Alert(Alert...` | killed: `review12::application_data_before_finished_is_refused` |
| `c_drain_version` | `tls12.rs` | `if m.msg_type == handshake_type::SERVER_HELLO { // The version is know...` -> `if false {` | survived, killed by new test: `audit_tls12::the_client_pins_the_record_version_after_the_server_hello` |
| `c_drain_authevent` | `tls12.rs` | `if self.hs.awaiting_authentication() {` -> `if false {` | killed: `rdp_needs::authentication_can_be_deferred` |
| `c_engine_event` | `tls12.rs` | deleted `if let Error::Alert(a) = e { self.events.push_back(Event::AlertReceive...` | killed: `loopback::tls12_resumption_and_the_extended_main_secret` |
| `c_apply_aligned` | `tls12.rs` | deleted `self.reassembly.require_aligned()?;` | equivalent: `on_record` has already called `reject_interleaving` for the `ChangeCipherSpec` record, which refuses any non-handshake record while part of a handshake message is buffered, so `require_aligned` at the key switch never finds anything (a second guard for the same rule); the new test pins the rule through the first guard |
| `c_apply_closenotify_event` | `tls12.rs` | deleted `if alert != Alert::CloseNotify { }` | killed: `tls12::client_over_record_layer` |
| `c_apply_peerclosed` | `tls12.rs` | deleted `self.peer_closed = true;` | killed: `rdp_needs::eof_without_close_notify_is_reported` |
| `c_protection_cbc384` | `tls12.rs` | `mac: MacAlg::Sha384,` -> `mac: MacAlg::Sha256,` | killed: `tls12_cbc::cbc_hmac_explicit_iv_is_fresh_per_record` |
| `c_write_keys_mac` | `tls12.rs` | `keys.mac_key(),` -> `keys.key(),` | killed: `tls12::client_handshake_ecdhe_gcm` |
| `r_plan_name` | `tls12_resume.rs` | `server_name.is_some_and(\|n\| n.eq_ignore_ascii_case(&s.server_name))` -> `server_name.is_some_and(\|n\| n == s.server_name)` | killed: `tls12_resume::a_session_is_offered_only_where_it_fits` |
| `r_plan_suite` | `tls12_resume.rs` | `&& suites.contains(&CipherSuite(s.suite))` -> `&& true` | killed: `tls12_resume::a_session_is_offered_only_where_it_fits` |
| `r_plan_send_ticket` | `tls12_resume.rs` | `= tickets \|\| ticket.is_some();` -> `= tickets;` | killed: `tls12_resume::a_session_is_offered_only_where_it_fits` |
| `r_amend_ems` | `tls12_resume.rs` | `&& !send_ems {` -> `&& send_ems {` | killed: `tls12_resume::resumption_is_off_by_default` |
| `r_sh_dupticket` | `tls12_resume.rs` | `if sh.extensions.iter().any(\|(t, _)\| *t == SESSION_TICKET) {` -> `if false {` | survived, killed by new test: `audit_tls12::a_repeated_session_ticket_extension_is_illegal` |
| `r_sh_echoed` | `tls12_resume.rs` | `= r.offered.is_some() && sh.session_id` -> `= sh.session_id` | killed: `tls12_resume::a_session_is_offered_only_where_it_fits` |
| `r_sh_suite` | `tls12_resume.rs` | `.filter(\|_\| self.suites.contains(&suite) && suite.0 == session.suite)` -> `.filter(\|_\| self.suites.contains(&suite))` | killed: `tls12_resume::extended_main_secret_rules_abort` |
| `r_sh_alert_choice` | `tls12_resume.rs` | `if !session.extended_main_secret &&` -> `if session.extended_main_secret &&` | equivalent: the branch the condition selects is never reached with a true condition: a session without the extension sends no `extended_master_secret`, so `check_server_extensions` has already refused a server that answers it; and with `session.extended_main_secret && ems` the check passes. Every failing case has a false condition in both forms, so the alert is `handshake_failure` |
| `r_refresh_label` | `tls12_resume.rs` | `&master, false, &self.transcript).to_vec();` -> `&master, true, &self.transcript).to_vec();` | killed: `tls12_resume::a_fatal_alert_after_completion_forgets_the_session` |
| `r_nst_expected` | `tls12_resume.rs` | `if !r.ticket_expected \|\| r.ticket_seen` -> `if r.ticket_seen` | killed: `tls12_resume::new_session_ticket_rules` |
| `r_nst_seen` | `tls12_resume.rs` | `!r.ticket_expected \|\| r.ticket_seen {` -> `!r.ticket_expected {` | killed: `tls12_resume::new_session_ticket_rules` |
| `r_ticket_arrived` | `tls12_resume.rs` | `&& !r.ticket_seen =>` -> `&& r.ticket_seen =>` | killed: `tls12_resume::a_session_is_offered_only_where_it_fits` |
| `r_complete_resumed` | `tls12_resume.rs` | `= self.resume.as_ref().is_some_and(\|r\| r.resumed.is_some());` -> `= false;` | killed: `tls12_resume::legacy_session_resumption_needs_the_policy` |
| `r_complete_order` | `tls12_resume.rs` | `out.push(Output::WriteKeys(keys));` -> `out.push(Output::WriteKeys(keys));` | killed: `tls12_resume::legacy_session_resumption_needs_the_policy` |
| `r_cap_ticket_sid` | `tls12_resume.rs` | `let session_id: &[u8] = if ticket.is_some() { &[] } else { &r.server_s...` -> `let session_id: &[u8] = &r.server_session_id;` | killed: `tls12_resume::full_handshake_ticket_replaces_the_session_id` |
| `r_forget_remove` | `tls12_resume.rs` | deleted `r.remove = r.used_key.take();` | killed: `tls12_resume::a_fatal_alert_after_completion_forgets_the_session` |
| `r_exporter_ems` | `tls12_resume.rs` | `self.ems,` -> `true,` | killed: `tls12_resume::legacy_session_resumption_needs_the_policy` |
| `r_update_take` | `tls12_resume.rs` | `= r.completed.take() {` -> `= r.completed.clone() {` | survived, killed by new test: `audit_tls12::the_store_is_updated_once` |
| `cbc_c00a_bulk` | `tls12_cbc.rs` | `Bulk::Aes256CbcSha1,` -> `Bulk::Aes128CbcSha1,` | killed: `tls12::cbc_hmac_suites` |
| `cbc_c024_prf` | `tls12_cbc.rs` | `PrfHash::Sha384,` -> `PrfHash::Sha256,` | killed: `tls12::cbc_hmac_suites` |
| `cbc_with_skip` | `tls12_cbc.rs` | deleted `if !self.cipher_suites.contains(&s) { }` | killed: `tls12_cbc::cbc_hmac_offered_last_and_only_when_enabled` |
| `ev_default` | `tls12_events.rs` | `#[default]` -> `#[default]` | killed: `tls12::alerts_and_fatal_closure` |
| `s_u16list_min` | `tls12_server.rs` | `if r.remaining() < 2 \|\| r.remaining()` -> `if r.remaining()` | killed: `tls12_server::client_hello_validation` |
| `s_ch_sid32` | `tls12_server.rs` | `> 32 {` -> `> 33 {` | killed: `tls12_server::client_hello_validation` |
| `s_ch_dupext` | `tls12_server.rs` | `if seen.contains(&t) {` -> `if false {` | killed: `tls12_server::client_hello_validation` |
| `s_ext_sni_emptyname` | `tls12_server.rs` | `if name.is_empty() {` -> `if false {` | killed: `tls12_server::client_hello_validation` |
| `s_ext_pf_uncomp` | `tls12_server.rs` | `if !list.peek_rest().contains(&0) {` -> `if false {` | killed: `tls12_server::client_hello_validation` |
| `s_ext_reneg` | `tls12_server.rs` | `if !info.is_empty() {` -> `if false {` | killed: `tls12_server::client_hello_validation` |
| `s_scheme_default` | `tls12_server.rs` | `=> s == default,` -> `=> false,` | killed: `review12::server_no_signature_algorithms_means_sha1_rsa_or_sha1_ecdsa` |
| `s_const_sha1_rsa` | `tls12_server.rs` | `= SignatureScheme(0x0201);` -> `= SignatureScheme(0x0401);` | killed: `tls12_server::selection_rules` |
| `s_new_chain2` | `tls12_server.rs` | `c.chain.iter().any(Vec::is_empty) \|\| total >= 1 << 24 {` -> `c.chain.iter().any(Vec::is_empty) {` | survived, killed by new test: `audit_tls12::a_credential_chain_must_fit_a_uint24` |
| `s_new_nogroup` | `tls12_server.rs` | `if any_ecdhe && config.groups.is_empty() {` -> `if false {` | killed: `tls12_server::config_is_validated` |
| `s_ccs_body` | `tls12_server.rs` | `if body != [1] {` -> `if false {` | killed: `tls12_server::finished_and_ordering_failures` |
| `s_alert_reply` | `tls12_server.rs` | `self.state != State::Closing;` -> `self.state == State::Closing;` | killed: `tls12_server::alerts_and_close_over_records` |
| `s_alert_ignored` | `tls12_server.rs` | `Alert::UserCanceled \| Alert::UnrecognizedName \|` -> `Alert::UserCanceled \|` | killed: `tls12_server::alerts_and_close_over_records` |
| `s_hs_fin_verify` | `tls12_server.rs` | `if !ct::eq(body, &self.expected_client_finished) {` -> `if false {` | killed: `tls12_server::transcript_covers_the_right_messages` |
| `s_hs_reneg_hello` | `tls12_server.rs` | `fatal: false,` -> `fatal: true,` | killed: `tls12_server::no_renegotiation_after_the_handshake` |
| `s_sel_rsa_flag` | `tls12_server.rs` | `if !self.policy.allow_rsa {` -> `if false {` | equivalent: `ServerHandshake::new` refuses an RSA key transport suite unless the flag is set, so with the flag off the suite list holds none and the branch is unreachable |
| `s_sel_rsa_key` | `tls12_server.rs` | `.position(\|c\| c.rsa_decryption_key.is_some())` -> `.position(\|c\| c.rsa_decryption_key.is_none())` | killed: `tls12_server::rsa_key_transport_is_opt_in_and_never_alerts` |
| `s_sel_groups_none` | `tls12_server.rs` | `let Some(client_groups) = h.groups.as_deref() else { continue; };` -> `let client_groups: &[u16] = h.groups.as_deref().unwrap_or(&[0x0017]);` | killed: `tls12_server::selection_rules` |
| `s_sel_group_order` | `tls12_server.rs` | added `.rev()` | killed: `tls12_server::selection_rules` |
| `s_sel_kind` | `tls12_server.rs` | `if signer.kind() != kind {` -> `if false {` | killed: `tls12_server::selection_rules` |
| `s_sel_scheme_in` | `tls12_server.rs` | `.find(\|s\| scheme_in(sig_list, *s, default))` -> `.next()` | killed: `tls12_server::selection_rules` |
| `s_ch_versions` | `tls12_server.rs` | `&& !v.contains(&msg::TLS12_VERSION) {` -> `&& v.is_empty() {` | killed: `tls12_server::client_hello_validation` |
| `s_ch_ems_req` | `tls12_server.rs` | `&& self.policy.require_ems {` -> `&& false {` | killed: `tls12_server::extended_master_secret_policy` |
| `s_ch_issue_ticket` | `tls12_server.rs` | `r.ticket_key.is_some() && h.ticket.is_some(),` -> `r.ticket_key.is_some(),` | killed: `loopback::tls12_resumption_and_the_extended_main_secret` |
| `s_ch_secure_reneg` | `tls12_server.rs` | `h.renegotiation_info \|\| h.suites.contains(&SCSV_EMPTY_RENEGOTIATION_IN...` -> `h.renegotiation_info;` | killed: `tls12_server::selection_rules` |
| `s_ch_secure_reneg2` | `tls12_server.rs` | `h.renegotiation_info \|\| h.suites.contains(&SCSV_EMPTY_RENEGOTIATION_IN...` -> `h.suites.contains(&SCSV_EMPTY_RENEGOTIATION_INFO);` | killed: `tls12_server::loopback_every_suite_group_and_signer` |
| `s_ch_downgrade` | `tls12_server.rs` | deleted `if self.policy.tls13 { random[24..].copy_from_slice(&DOWNGRADE_TLS12); }` | killed: `tls12_server::downgrade_sentinel_only_when_tls13_capable` |
| `s_ch_sh_pointfmt2` | `tls12_server.rs` | `if ecc && h.point_formats.is_some()` -> `if h.point_formats.is_some()` | survived, killed by new test: `audit_tls12::the_point_format_answer_is_only_for_ecc_suites` |
| `s_ske_content` | `tls12_server.rs` | `content.extend_from_slice(&self.server_random);` -> `content.extend_from_slice(&self.server_random);` | killed: `tls12_server::p384_signer_and_scheme_choice` |
| `s_pms_rsa_version` | `tls12_server.rs` | deleted `pms.0[..2].copy_from_slice(&self.client_version.to_be_bytes());` | killed: `tls12_server::rsa_key_transport_is_opt_in_and_never_alerts` |
| `s_pms_x25519_len` | `tls12_server.rs` | `let Ok(u) = <[u8; 32]>::try_from(point) else { return fail(Alert::Ille...` -> `let u = { let mut a = [0u8; 32]; let n = point.len().min(32); a[..n].c...` | killed: `tls12_server::client_key_exchange_validation` |
| `s_cke_ems` | `tls12_server.rs` | `ems.then(\|\| session_hash.as_bytes()),` -> `None,` | killed: `tls12_server::p384_signer_and_scheme_choice` |
| `s_cke_session_hash` | `tls12_server.rs` | `= digest_of(prf, &self.transcript);` -> `= digest_of(PrfHash::Sha256, &self.transcript);` | killed: `tls12_server::p384_signer_and_scheme_choice` |
| `s_fin_ticket` | `tls12_server.rs` | `if self.issue_ticket {` -> `if false {` | killed: `loopback::tls12_resumption_falls_back_to_a_full_handshake` |
| `s_fin_cache` | `tls12_server.rs` | `if !self.new_session_id.is_empty() {` -> `if false {` | killed: `review12::server_resumes_by_id_and_the_abbreviated_flight_matches_the_rfc` |
| `s_forget_cache` | `tls12_server.rs` | `&& !self.used_session_id.is_empty() {` -> `&& self.used_session_id.is_empty() {` | killed: `loopback::tls12_a_failed_connection_makes_the_server_forget_the_session` |
| `s_fs_name` | `tls12_server.rs` | `if !server_names_match(found.server_name.as_deref(), h.server_name.as_...` -> `if false {` | killed: `review12::server_does_not_resume_a_session_for_a_different_server_name` |
| `s_fs_suite_offered` | `tls12_server.rs` | `if !h.suites.contains(&found.suite) \|\| !self.suites.contains(&suite)` -> `if !self.suites.contains(&suite)` | survived, killed by new test: `audit_tls12::a_session_whose_suite_the_client_dropped_is_not_resumed` |
| `s_fs_ems_true_false` | `tls12_server.rs` | `(true, false) => fail( Alert::HandshakeFailure, "abbreviated handshake...` -> `(true, false) => Ok(None),` | killed: `review12::server_resumption_ems_rules` |
| `s_fs_ems_legacy` | `tls12_server.rs` | `if !r.allow_legacy_without_ems =>` -> `if r.allow_legacy_without_ems =>` | killed: `loopback::tls12_resumption_and_the_extended_main_secret` |
| `s_rf_downgrade` | `tls12_server.rs` | deleted `if self.policy.tls13 { random[24..].copy_from_slice(&DOWNGRADE_TLS12); }` | survived, killed by new test: `audit_tls12::a_resumed_server_hello_carries_the_downgrade_sentinel` |
| `s_rf_renew` | `tls12_server.rs` | `.is_some_and(\|r\| r.renew_tickets && r.ticket_key.is_some());` -> `.is_some_and(\|r\| r.ticket_key.is_some());` | killed: `loopback::tls12_resumption_by_ticket` |
| `s_rf_used` | `tls12_server.rs` | `if !found.by_ticket {` -> `if found.by_ticket {` | killed: `loopback::tls12_a_failed_connection_makes_the_server_forget_the_session` |
| `s_srv_rec_ch_version` | `tls12_server.rs` | `if m.msg_type == handshake_type::CLIENT_HELLO {` -> `if false {` | survived, killed by new test: `audit_tls12::the_server_pins_the_record_version_after_the_client_hello` |
| `v_cache_cap` | `tls12_server_resume.rs` | `capacity: capacity.max(1),` -> `capacity: capacity,` | equivalent: a capacity of 0 evicts the single entry and stores the new one, exactly as a capacity of 1 does |
| `v_cache_replace` | `tls12_server_resume.rs` | deleted `v.retain(\|e\| e.id != id);` | killed: `--lib::tls12_server_resume::tests::the_cache_replaces_by_id_and_evicts_the_oldest` |
| `v_cache_evict` | `tls12_server_resume.rs` | `v.len() >= self.capacity` -> `v.len() > self.capacity` | killed: `--lib::tls12_server_resume::tests::the_cache_replaces_by_id_and_evicts_the_oldest` |
| `v_cache_name` | `tls12_server_resume.rs` | `server_name: server_name.map(String::from),` -> `server_name: None,` | killed: `--lib::tls12_server_resume::tests::the_cache_replaces_by_id_and_evicts_the_oldest` |
| `v_match_case` | `tls12_server_resume.rs` | `=> a.eq_ignore_ascii_case(b),` -> `=> a == b,` | killed: `--lib::tls12_server_resume::name_tests::names_match_only_when_equal_ignoring_ascii_case` |
| `v_fresh_gt` | `tls12_server_resume.rs` | `age < u64::from(self.max_age_secs)` -> `age <= u64::from(self.max_age_secs)` | killed: `--lib::tls12_server_resume::tests::a_ticket_round_trips_and_expires` |
| `v_find_empty_ticket` | `tls12_server_resume.rs` | `Some(t) if !t.is_empty() =>` -> `Some(t) =>` | killed: `--lib::tls12_server_resume::tests::a_ticket_round_trips_and_expires` |
| `v_find_ticket_decides` | `tls12_server_resume.rs` | added `Some(_) => return None,` | equivalent: the added arm `Some(_) => return None` can only match an empty ticket with an empty session id, which the final arm returns `None` for too |
| `v_issue_ems` | `tls12_server_resume.rs` | `w.u8(u8::from(ems));` -> `w.u8(0);` | killed: `--lib::tls12_server_resume::tests::a_ticket_round_trips_and_expires` |
| `v_decode_ver` | `tls12_server_resume.rs` | `if r.u8().ok()? != RECORD_VERSION {` -> `if false {` | killed: `--lib::tls12_server_resume::tests::a_ticket_round_trips_and_expires` |
| `v_decode_ems` | `tls12_server_resume.rs` | `=> return None,` -> `=> true,` | survived, killed by new test: `audit_tls12::a_ticket_record_is_read_exactly_or_not_at_all` |
| `v_decode_finish` | `tls12_server_resume.rs` | deleted `r.finish().ok()?;` | survived, killed by new test: `audit_tls12::a_ticket_record_is_read_exactly_or_not_at_all` |

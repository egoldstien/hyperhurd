# The combined client, second pass: resumption, exporter, accessors, KeyUpdate and the CLI over them

Branch `facade2` (from `main` 8912e6c). New: `tests/facade_resume.rs`, this note. Changed: `src/tls.rs`, `src/tls12.rs`,
`src/tls12_resume.rs`, `src/tls13.rs`, `src/tls13_client.rs`, `tlskit-io/src/engine.rs`, `tlskit-cli`. Not touched:
`src/tls12_server*.rs`, `src/tls13_server*.rs`, `src/record*.rs`, `src/dtls*.rs`.

## Resumption through `tls::Client`

* **What the caller supplies.** `ConfigBuilder::session_store: Option<SessionStoreHandle>` (an `Arc<dyn SharedSessionStore>`
  behind a type whose `Debug` shows nothing; the `Rc<RefCell<dyn SessionStore>>` of the first version was replaced when the facade became `Send`, `docs/notes/send.md`), `ConfigBuilder::session_policy: Policy12` (default: no legacy resumption, 24
  hours) and the existing per-connection switch `ConfigBuilder::resumption` (default `false`). Resumption is active when the
  switch is set; `build` refuses the switch without a store (`ResumptionWithoutStore`) or without a server name
  (`ResumptionWithoutServerName`), so a switch can never silently do nothing. A store with the switch off changes no octet
  (`a_resuming_hello_asks_for_tickets_and_offers_what_is_stored`, `rdp_needs::resumption_disabled_per_connection`).
* **The clock.** `Client::new_at(config, rng, auth, now_ms)` is the constructor for an active configuration (`Client::new`
  refuses one: a connection that resumes needs a clock); `Client::set_time` moves it. `handle_input` stamps what arrives
  with the last reading and `tlskit-io`'s `StreamEngine` for `tls::Client` now passes the driver's clock on
  (`tlskit-io/tests/tcp::the_facade_is_told_the_drivers_clock`).
* **The one combined `ClientHello`.** When active and the range includes TLS 1.3, the TLS 1.3 engine gets
  `ResumeConfig { ticket: store.take(name, now), now_ms, store_tickets: true }`: a stored ticket for the server name goes out as
  the only `pre_shared_key` with `psk_dhe_ke`, and `psk_key_exchange_modes` is always listed so that the server sends tickets
  (RFC 9846 4.3.9, read: a client that offers `pre_shared_key` MUST also send the modes; tickets only fit the advertised
  modes). When the range includes TLS 1.2 the hello also carries `tls12_resume::plan`'s decision: the stored session's id as
  `legacy_session_id` (any length up to 32 octets: `tls13::Handshake::validate` accepts it when a legacy offer is present) and its
  ticket in `session_ticket`, or, with nothing stored, an empty `session_ticket` asking for a ticket. A non-empty session id turns
  the dummy `ChangeCipherSpec` on (RFC 9846 E.4, read: the client's non-empty session id is what makes the handshake look like a
  TLS 1.2 resumption, the server must send the dummy record). The TLS 1.3 ticket is single use: `take` removes it from the store
  when the connection starts, whatever the server answers. The TLS 1.2 session stays (`get12`).
* **Version fallback.** The `ServerHello` decides. A TLS 1.3 server accepts the PSK (resumed) or ignores it (full handshake, new
  ticket stored); a TLS 1.2 server echoes the id or ticket (resumed through `tls12`'s abbreviated flow, handed the plan's
  `ResumeState` by `Handshake::continue_resuming`) or answers a full handshake (the session id differs: the offered session
  plays no part, and a new session is stored). Tests: `version_fallback_a_tls12_only_server_after_a_tls13_ticket`,
  `tls13_a_server_that_refuses_the_ticket_gets_a_full_handshake`, `tls12_a_server_that_forgot_the_session_gets_a_full_handshake`.
* **Keeping what arrives.** After every `handle_input` (also a failed one) `sync_store` moves TLS 1.3 tickets into the store
  (`store_tickets`) and calls `update_store` of the TLS 1.2 engine, which keeps the session of a completed handshake and removes the
  session a failed connection had used (RFC 5246 7.2.2, as `tls12_resume.md` records). A store borrowed by the caller at that moment
  is skipped, not panicked on; the engine keeps the ticket until the next call. `new_at` fails instead (`the session store is in use`).
* **EMS.** A TLS 1.2 session that used the extended main secret is not offered when the policy is `Off` (the hello would lack the
  extension an abbreviated handshake must carry, RFC 7627 5.3 as `tls12_resume.md` reads it). A legacy session is offered only under
  `Policy12::allow_legacy_without_ems`, and then the hello omits the extension, as `Session12::offer` documents.
* **Ceiling TLS 1.2** builds the hello in `tls.rs` with the plan's id and ticket; **floor TLS 1.3** has tickets only.
* **ALPN with TLS 1.2 resumption.** The facade's hello carries ALPN as a raw extension, so the TLS 1.2 resumed handshake keeps the
  server's answer like any other (`tls12::Handshake::server_extensions`); the CLI's old restriction (`--alpn` refused with
  `--session-file` on TLS 1.2) is gone. The `tlskit listen` TLS 1.2 server has no ALPN, so the CLI test shows `alpn none`, not an
  answer.

## Exporter, channel bindings, accessors

* `Client::export_keying_material(label, Option<&[u8]>, len)` and `export_keying_material_without_ems`: TLS 1.3 treats `None` as an
  empty context (RFC 9846 7.5 as `exporter.md`), TLS 1.2 keeps them apart; both gate on a completed handshake.
  `tls_exporter_channel_binding()` is RFC 9266's label with an empty context and 32 octets; `tls_server_end_point(CertSignatureHash)`
  hashes the leaf the caller says how to hash (the crate parses no certificate). `tls-unique` is not passed through: it needs the first
  Finished, which the TLS 1.2 engine does not expose. References in the tests are written there: an `HKDF-Expand-Label` over HMAC
  alone and `tls12_support::tls_prf` (own P_hash), with the randoms read from the wire.
* Accessors: `named_group()` (code point) and `named_group_name()`, `signature_scheme()` and `signature_scheme_name()`, `resumed()`;
  `tls::group_name`, `tls::signature_scheme_name`. On `tls13::Client`/`Handshake`: `named_group`, `server_signature_scheme`,
  `alpn_protocol`, `cipher_suite`; on `tls12::Client`/`Handshake`: `named_group`, `server_signature_scheme`, `alpn_protocol`,
  `cipher_suite`, `extended_master_secret`. A TLS 1.3 group is the `ServerHello`'s `key_share` (after a HelloRetryRequest the group the
  retry asked for); a resumed TLS 1.2 session has none; a resumed TLS 1.3 handshake has no signature scheme. The server types already
  have `named_group`/`alpn` (`tls13_server`) and `group`/`signature_scheme` (`tls12_server`); those files belong to other work and are
  unchanged.
* Names come from RFC 9846 B.3.1.3 (`SignatureScheme`) and B.3.1.4 (`NamedGroup`), both read 2026-12-04.

## KeyUpdate

`tls13::Client::key_update(request_peer)` (the engine's `Handshake::key_update` existed; the client wrapper queued nothing) and
`tls::Client::key_update` (`Unsupported` on TLS 1.2). `tls13_server::Server::key_update` already existed. Tested against the crate's own
TLS 1.3 server, both directions, with the traffic secrets compared across the peers (`tls13_key_update_by_the_application_on_the_facade`).
No `openssl s_server` run.

## CLI

* `connect --session-file` now drives the facade (`Config::session_store` over a `MemorySessionStore` filled from the file, the clock
  `monotonic + 2^40` so a stored age can be subtracted, through a `Biased` engine wrapper), so the version is the server's choice: a TLS
  1.2 session meets a TLS 1.3 server with a full handshake and the file then holds a ticket, and the other way round.
  `session_file_survives_a_version_change_of_the_server`. `--alpn` works with a TLS 1.2 session.
* The report and the JSON `handshake` event and the final result name the group (`group`, `group_id`).
* `split_host_port` refuses an unbracketed IPv6 address instead of guessing a port from its last group (`fe80::1` was host `fe80:`,
  port 1). IPv6 loopback (`[::1]:PORT`) is tested; the test skips with a message where the machine has no IPv6 loopback.
* A reset: a peer that closes with unread data makes the operating system send a reset, which `tlskit-io` maps to a truncation. After the
  handshake the CLI exits 5 (`truncated_close`); before it, 1 (`closed_during_handshake`). Where a platform reports the reset as an I/O
  error first the test accepts 4 (`io_error`); on this machine (Windows) it is 5 and 1.
* `listen` already had `--reply`, `--alpn`, `--min-version`, `--max-version`, `--suites`, `--groups`; tests now show each reaches the
  engines (`listen_flags_limit_what_is_negotiated`). `--keylog` is a `connect` flag; the `listen` spec has none and the TLS 1.2 test-peer
  server exposes no main secret (its file is not mine), so a server-side key log is not built.

## Sources (through `primarysource` on 2026-12-04)

| Document | Status | Read | cite: |
|---|---|---|---|
| RFC 9846 | PROPOSED STANDARD, current | B.3.1.3, B.3.1.4, 4.3.9, E.4 | `RFC9846§B.3.1.3 "Signature Algorithm Extension"`; `RFC9846§B.3.1.4 "Supported Groups Extension"`; `RFC9846§4.3.9 "Pre-Shared Key Exchange Modes"`; `RFC9846§E.4 "Middlebox Compatibility Mode"` |

Relied on from earlier notes, not re-read: RFC 5077 (3.3, 3.4), RFC 5246 7.3 and 7.2.2, RFC 7627 5.3 and 5.4 (`tls12_resume.md`),
RFC 5705 4, RFC 9266 2, RFC 5929 4.1 (`exporter.md`), RFC 9846 4.7.3 (`tls13.md`). **Not read:** RFC 9846 4.7.1 (`NewSessionTicket`
server rules) beyond what `resume13.md` records; RFC 7301 3.2 (server selection).

## Mutations

2026-12-04, one mutant at a time, `CARGO_TARGET_DIR=D:/temp/claude/mut-f2`, 120 s cap per run, each reverted with `git checkout`
(script outside the repository). Test names are in `tests/facade_resume.rs` unless another file is named.

| Mutant | Caught by |
|---|---|
| `Config::resumption_active` ignores the switch (a store alone enables resumption) | `rdp_needs::resumption_disabled_per_connection` |
| the stored TLS 1.3 ticket is never taken | `tls13_full_then_resumed_then_resumed_again`, `tls13_resumption_through_a_hello_retry_request`, `tls13_alpn_is_answered_...`, `tls13_a_server_that_refuses_...`, `version_fallback_...` |
| tickets are never moved into the store | the same five and `tls13_a_ticket_for_another_name_is_not_offered` |
| the TLS 1.2 session is never kept (`update_store` skipped) | `tls12_resumption_by_session_id_and_by_ticket`, `tls12_a_server_that_forgot_...`, `tls12_a_failed_connection_...`, `tls12_ceiling_...`, `version_fallback_...`, `a_cached_tls12_session_id_...` |
| no TLS 1.2 plan (no session id, no ticket request in the hello) | `a_resuming_hello_asks_for_tickets_...` and the TLS 1.2 tests above |
| the hello ignores the plan's session id | `tls12_resumption_by_session_id_and_by_ticket`, `version_fallback_...`, `a_cached_...` |
| the `session_ticket` extension is not sent | `a_resuming_hello_asks_for_tickets_...`, `tls12_resumption_by_session_id_and_by_ticket`, `version_fallback_...` |
| `session_ticket` not requested when nothing is stored (`tls12_resume::plan`) | `a_resuming_hello_asks_for_tickets_...`, `tls12_resumption_by_session_id_and_by_ticket` |
| the plan's state is not handed to the TLS 1.2 engine (`Handshake::continue_resuming`) | `tls12_a_server_that_forgot_...`, `tls12_a_failed_connection_...`, `a_cached_...` |
| a session with the extended main secret offered under policy `Off` | `tls12_ceiling_resumption_and_the_extended_main_secret_policy` |
| the store is synced only after a successful input | `tls12_a_failed_connection_makes_the_client_forget_the_session` |
| `Client::new` accepts an active configuration (no clock) | `the_resumption_switch_needs_a_store_and_a_name_and_the_clock` |
| the switch without a store accepted by `build` | the same, and `rdp_needs::resumption_disabled_per_connection` |
| a cached session id does not turn on the dummy `ChangeCipherSpec` | `a_cached_tls12_session_id_turns_on_the_dummy_change_cipher_spec` |
| the TLS 1.3 engine refuses a session id of any length but 0 or 32 (`validate`) | `tls12_resumption_by_session_id_and_by_ticket`, `version_fallback_...`, `a_cached_...` |
| TLS 1.2 exporter treats an absent context as empty | `tls12_exporter_matches_the_prf_and_refuses_without_the_extended_main_secret` |
| the exporter's `without_ems` opt-in is ignored | the same |
| channel binding with no context instead of an empty one | the same |
| `tls_server_end_point` takes the last certificate | the same and `tls13_exporter_and_channel_bindings_match_the_formula_and_the_peer` |
| TLS 1.2 group not reported / TLS 1.3 scheme not reported (facade) | `the_accessors_report_what_was_negotiated` and the resumption tests that read them |
| TLS 1.3 group forgotten / TLS 1.2 group forgotten / TLS 1.3 scheme forgotten (engines) | `the_accessors_report_what_was_negotiated`, `the_engine_clients_report_the_same`, `tls13_resumption_through_a_hello_retry_request` |
| `tls13::Client::key_update` does not pump the engine's actions | `tls13_engine_client_key_update`, `tls13_key_update_by_the_application_on_the_facade` |
| `tls13::Client::key_update` ignores `request_peer` | `tls13_key_update_by_the_application_on_the_facade` |
| the facade's `key_update` succeeds on TLS 1.2 | `tls12_has_no_key_update` |
| `tls::Client::set_time` does nothing; `StreamEngine for tls::Client` does not pass the clock on | `tlskit-io/tests/tcp::the_facade_is_told_the_drivers_clock` |
| CLI: a spent TLS 1.3 ticket stays in the file | `tlskit-cli/tests/session::a_failed_connection_keeps_or_drops_the_stored_session_by_version` |
| CLI: no clock bias (`BIAS_MS = 0`) | `tlskit-cli/tests/session::a_stored_tickets_age_is_the_age_on_the_file` (it **survived** until that test was added: the sessions of the other tests are seconds old) |
| CLI: the group missing in the JSON event | `tlskit-cli/tests/commands::connect_reports_the_negotiated_group` |
| CLI: an unbracketed IPv6 address accepted | `tlskit-cli/tests/formats::host_and_port_split_with_brackets_for_ipv6` |
| CLI: the session file does not switch resumption on / the TLS 1.2 session not read back | `tlskit-cli/tests/session` (all three) |
| CLI: `listen --groups` ignored; `listen --alpn` ignored | `tlskit-cli/tests/commands::listen_flags_limit_what_is_negotiated` (and `connect_command` for ALPN) |

Not mutation-tested: `alpn_answer`'s single-name rule (no test peer sends two names), the `Debug` text of `SessionStoreHandle`
(a fixed string; `tests/noleak.rs` would see a store's contents if it printed them), the IPv6 and reset tests on a platform other
than Windows, the Unix file-mode code.

## Limits and unverified

* `tls::Client` is `Send` since `docs/notes/send.md`; the store handle is an `Arc` of a caller-locked `SharedSessionStore`.
* A TLS 1.3 ticket is spent when the connection starts even if the server turns out to be TLS 1.2 only.
* No interop run of the combined hello with a TLS 1.2 session id against a third-party TLS 1.3 server (the crate's own servers only):
  unverified that every deployed server tolerates a non-empty `legacy_session_id` that is not its own compatibility id (RFC 9846 E.4 says
  the server has to echo it).
* `tls-unique` has no facade entry (see above).

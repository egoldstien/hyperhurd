# The combined client front end (`tls`), M9 rows

Branch `facade`. New: `src/tls.rs`, `tests/tls_facade.rs`, `tests/facade_support/mod.rs`, this note. Filled in
`tests/rdp_needs.rs`: `client_negotiates_tls12_or_tls13`, `offer_policy_is_caller_supplied`,
`extended_main_secret_policy_and_report`, `sni_absent_for_ip_literal_and_alpn_optional`,
`random_source_failure_is_an_error` (rows `[ok]`). The input slicing row was filled on `main` at engine level; the front end's own
check is `tls_facade::the_front_end_is_indifferent_to_input_slicing`. `resumption_disabled_per_connection`
stayed an ignored stub in this pass (the flag existed, the resumption itself was `resume12` and `resume13`); the second pass
(`tls-facade2.md`) filled it in and flipped the row.

## Design

* **One `ClientHello`, built by the TLS 1.3 engine.** `tls13::Handshake::new_combined(cfg, inputs, auth, LegacyOffer)`
  appends the TLS 1.2 suites after the TLS 1.3 ones and lists `0x0304, 0x0303` in `supported_versions` (RFC 9846
  Appendix E.1: a normal TLS 1.3 ClientHello with legacy_version 0x0303 and the versions in the extension). The TLS 1.2
  extensions are `ClientExtension::Raw` entries of the same config, so a HelloRetryRequest's second ClientHello repeats
  them (checked in `hello_retry_request_is_preserved`). Because the TLS 1.3 engine owns the transcript from the first
  octet, the HelloRetryRequest path is untouched.
* **Dispatch.** The facade buffers raw input until the first handshake message is complete and looks only at whether the
  `ServerHello` has `supported_versions`. Present (also for a HelloRetryRequest) or anything unparseable goes to the TLS
  1.3 engine; absent goes to `tls12::Handshake::continue_after_client_hello`, handed the ClientHello octets as sent
  (the facade reads them back from the one record the TLS 1.3 client queued). All buffered input is then replayed into
  the chosen engine, so every check and alert is the engine's. The TLS 1.3 client gives its authenticator back
  (`into_authenticator`).
* **Floor 1.3** uses the TLS 1.3 engine only (a TLS 1.2 ServerHello is `protocol_version`). **Ceiling 1.2** uses the TLS
  1.2 engine with a ClientHello encoded in `tls.rs` (no `supported_versions`, so no downgrade check, correct for a
  client that never offered 1.3). The duplicate encoder exists because `tls12_msg::encode_client_hello` always sends
  `extended_master_secret`, which the `Off` policy must not.
* **Downgrade.** Enforced by the engines (`tls13_capable` policy of the TLS 1.2 engine, existing). Tests: both
  sentinels give `illegal_parameter` through the facade; a ceiling-1.2 client accepts the sentinel.
* **`Config`.** Only obtainable from `ConfigBuilder::build`. One list of cipher suite code points for both versions;
  `ConfigError` names the first problem (floor above ceiling, no suite, unknown, duplicate, TLS 1.3 suite with ceiling
  1.2, TLS 1.2 suite with floor 1.3, a version in the range with no suite, RSA key transport without the flag, group
  problems, no scheme, bad server name, bad ALPN name). The default has no RSA key transport, requires the extended main
  secret, has no resumption, no name, no ALPN, middlebox compatibility off.
* **Extended main secret.** `Required` (default; the engine's old `require_extended_master_secret`), `OfferedAndTolerated`,
  `Off` (not sent; an answer to it is `unsupported_extension` through the new `Offered` check). The report is
  `Client::extended_main_secret()` (`Some(true)` for TLS 1.3). The derivation follows `Handshake::ems`, which the scripted
  server mirrors (it derives with the session hash only when it agreed), so a mismatch fails the Finished exchange.
* **Resumption** was a flag only in this first pass; it is built in the second (`tls-facade2.md`): the flag is the
  per-connection switch and needs a session store.
* **SNI and ALPN.** `server_name` goes to the Authenticator always; the extension is sent only for a name that is not
  an IPv4 dotted quad or contains a colon (RFC 6066 section 3, read: literal addresses not permitted in HostName;
  names must be ASCII without trailing dot). ALPN (RFC 7301 section 3.1, read: ProtocolNameList of 1..255-octet names, no
  empty names) only when the caller lists protocols. The server's choice is `Client::alpn_protocol()`; the TLS 1.2 engine
  keeps answers to extension types listed in `Offered::extensions` (`Handshake::server_extensions`).
* **Random.** `trait Random { fn fill(&mut self, &mut [u8]) -> Result<(), RandomError> }`. The ClientHello inputs (random,
  compat session id, one secret per configured group, so a HelloRetryRequest to any group is answerable; P-256 and P-384
  scalars rejection sampled 8 times) are drawn in `Client::new`; any failure is `Err(Invalid("random source failed"))`
  with nothing queued. The TLS 1.2 engine's later ECDH draw goes through `EngineRandom`, which records a failure and
  hands the engine zeros; after the engine call the facade drops the engine and everything it queued, queues one plaintext
  fatal `internal_error` alert (no key was installed yet) and returns the error. Deviation from row 230's "no output":
  the alert is the only output.

## Additive changes to files owned by others

* `src/tls13.rs`: `LegacyOffer`, `Handshake::new_combined` (and `new` delegating), field `legacy`, `into_authenticator`,
  one `#[allow(clippy::too_many_lines)]`.
* `src/tls13_client.rs`: `Client::new_combined`, `Client::into_authenticator`.
* `src/tls12.rs`: `Offered`, `Handshake::continue_after_client_hello`, `Handshake::server_extensions`,
  `Client::continue_after_client_hello`; `Handshake::new` split into `validate`, `start`; `Policy::offered_ems`; the EMS
  arm of `check_server_extensions` refuses an unoffered answer; `check_server_extensions` takes `&mut self`.
* `src/lib.rs`: `pub mod tls;` and a table line.

## Sources (all through `primarysource` on 2026-12-04)

| Document | Status | Read | cite: |
|---|---|---|---|
| RFC 6066 | PROPOSED STANDARD, current | section 3 | `RFC6066§3 "Server Name Indication"` |
| RFC 7301 | PROPOSED STANDARD, current (updated by RFC 8447) | section 3.1 | `RFC7301§3.1 "The Application-Layer Protocol Negotiation Extension"` |
| RFC 9846 | PROPOSED STANDARD, current | 4.2.3 (sentinel, lines 1395-1430), Appendix D, E.1 | `RFC9846:1395-1430`; `RFC9846§Appendix D "Updates to TLS 1.2"`; `RFC9846§E.1 "Negotiating with an Older Server"` |

The task text said "4.1.3"; the sentinel text is in section 4.2.3 of RFC 9846. Not read: RFC 7301 sections 3.2 and 4
(server selection; the client only reports what the server answered), RFC 9846 4.3.1 beyond what `tls13.md` records.
Unverified: that a Windows server answers a combined hello with a TLS 1.2 ServerHello without choking on
`supported_versions` (no live trace).

## Mutations (break, watch fail, revert; script outside the repository)

Each of these was applied alone and killed by the named tests in `tests/rdp_needs.rs` or `tests/tls_facade.rs`:
dispatch on `supported_versions` inverted either way; downgrade policy `tls13_capable: false`; floor-above-ceiling check
removed; RSA flag check removed; EMS required always; `Off` still offering EMS (combined and TLS 1.2 hello); IPv6 and
IPv4 literal detection weakened; ALPN sent when empty; engine random failure ignored; `draw` result unchecked; unsolicited
EMS tolerated (engine); hand-over drops the transcript; legacy suites omitted from the combined hello; `supported_versions`
without 1.2; key share taken from the last group; scheme list ignored (1.3 side); session id not carried to the TLS 1.2
engine. Not mutation-tested: the ALPN answer parser for malformed server data (returns `None`), `Debug` text.

## Not done / limits

* The `server_name` extension a TLS 1.2 server echoes is accepted whenever a name is configured, even if none was sent
  (IP literal); the engine tracks only "name configured".
* `AlertReceived` exists only for TLS 1.3; the TLS 1.2 engine reports a received fatal alert as the error of
  `handle_input`. Rows `caller_can_send_fatal_alert`, `eof_without_close_notify_is_reported`, certificate chain access,
  deferred authentication, one-write-one-record, final flight in one buffer and HelloRequest are not built here.
* The facade was not `Send` when this note was written (the TLS 1.2 engine's boxed `Random` and the shared failure flag were `Rc`/non-`Send`). It is now: `docs/notes/send.md`.

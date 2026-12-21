# TLS 1.2 resumption and exporter in the client engine: sources, decisions, mutation record

Branch `resume12`. Code: `src/tls12_resume.rs`, a child module of `src/tls12.rs` (declared there with `#[path]`, so it
sees the engine's private state and the shared file keeps a small diff). Tests: `tests/tls12_resume.rs`,
`tests/tls12_resume_support/mod.rs` (the scripted abbreviated-handshake server, built on `tests/tls12_support`), and
`resume::tls12_session_resumption` in `tests/resume.rs`. Everything is opt in: `Handshake::new` and `Client::new` are
unchanged; `Handshake::new_resuming` / `Client::new_resuming` take a `Resume12`.

## Sources read (2026-12-04, `rfc_read`)

- cite: RFC 5246 §7.3 "Handshake Protocol Overview" (2008-08, PROPOSED STANDARD, OBSOLETE by RFC 8446, RFC 9846).
  https://www.rfc-editor.org/rfc/rfc5246.html#section-7.3 . Figure 2 and ¶19 to ¶20: the server that resumes sends ServerHello
  with the same Session ID, then `ChangeCipherSpec` and `Finished` FIRST; the client then sends its `ChangeCipherSpec` and
  `Finished`. A server that finds no match generates a new session id and the full handshake follows.
- cite: RFC 5077 §3.1 "Overview" (2008-01, PROPOSED STANDARD, OBSOLETE by RFC 8446, RFC 9846), and §3.2 (extension: empty means
  "send me a ticket", MUST NOT be sent otherwise; the server's empty extension promises a NewSessionTicket), §3.3 (message before
  `ChangeCipherSpec`, part of the Finished hash, the client MUST NOT treat the ticket as valid before the server's Finished
  verifies, hint 0 = unspecified, a renewal after the abbreviated ServerHello is allowed), §3.4 (client MAY choose a session id
  when presenting a ticket; the server then echoes it if it accepts; a ticket received replaces the server's session id).
  RFC 9846 obsoletes RFC 5077 and, as read earlier by `resume` (Appendix D), restates no TLS 1.2 ticket text.
- cite: RFC 7627 §5.3 "Client and Server Behavior: Abbreviated Handshake" (2015-09, PROPOSED STANDARD, OBSOLETE by RFC 9846).
  Client: SHOULD NOT offer an abbreviated handshake for a session without the extension; when offering one MUST send the extension;
  MUST abort if the original session lacked the extension and the ServerHello has it, or had it and the ServerHello lacks it.
- Not read: RFC 5077 §4, §5; RFC 9846 Appendix D (this branch); RFC 5246 §7.2.2 in full.

## Decisions

- **Alerts** (the RFCs say "abort" without naming one): changed cipher suite `illegal_parameter`; the extension added to a
  session without it (unsolicited, since the legacy offer omits it) `unsupported_extension`; the extension dropped, or a legacy
  session without the policy `handshake_failure`; NewSessionTicket without the extension, a second one, or the server's
  `ChangeCipherSpec` without the promised one `unexpected_message`; malformed NewSessionTicket `decode_error`; compression other
  than null `illegal_parameter`. Choices, unverified against any text.
- **Legacy offer omits the extension.** RFC 7627 §5.3 says an abbreviated offer MUST carry the extension, but also that a
  server MUST NOT resume a session that lacked it when the ClientHello has it. A legacy resumption can only work without it, so
  with `Policy12::allow_legacy_without_ems` the ClientHello omits the extension (this is what `Session12::offer` documents). The
  fallback full handshake of that connection then lacks the extension too and fails under `require_extended_master_secret`.
- **Ticket-only sessions send a client-chosen 32-octet session id** (RFC 5077 §3.4: MAY), drawn from the caller's `Random` after
  `ClientHello.random`; the echo distinguishes resumption from fallback. A received ticket replaces the stored session id.
- **Time**: `Resume12` carries `now_ms`; `set_time` updates it; ticket receipt and session creation use the last reading. No clock
  in the crate. The store is not owned by the engine: `Resume12::from_store` reads it, `update_store` writes it (insert on
  completion; remove after a fatal failure of a connection that used a stored session or created one, RFC 5246 §7.2.2
  one-line hit only). A failed fallback does not remove the old session.
- **Tickets are held until the server's Finished verifies**; a session is only handed out after Established.
- The hello is built by the unchanged encoder and then rewritten (`amend_client_hello`: session id, optional drop of the
  extension, trailing `session_ticket`), so `tls12_msg` and every other `ClientHelloParams` user are untouched.
- The key block of a resumed connection is derived from the stored main secret with the fresh randoms, `Output::ChangeCipherSpec`
  / `WriteKeys` / `Handshake(Finished)` / `Established` come after the server's Finished is verified.
- Exporter: `Handshake::export_keying_material` and `Client::export_keying_material` (and `..._without_ems`) build a
  `Tls12Exporter` from this connection's randoms and main secret (resumed: stored secret, fresh randoms) and refuse before
  completion and after close. The TLS 1.3 half of `exporter::engines_expose_the_exporter` stays open.

## Mutation record (each applied, the suites `resume` + `tls12_resume` run, reverted)

All killed unless noted: echoed-id test inverted; suite equality removed; EMS alert mapping flipped; key block with the wrong
random; resumed client Finished label; no client ChangeCipherSpec; expected Finished not refreshed after NewSessionTicket;
no removal after failure; session kept after failure (first run SURVIVED, `a_fatal_alert_after_completion_forgets_the_session`
added); ticket does not replace the id; no client-chosen id; `set_time` ignored; legacy hello keeps the extension; missing
NewSessionTicket tolerated; second one tolerated; unsolicited ticket extension tolerated; exporter EMS flag forced; exporter
randoms swapped; exporter SHA-384 arm on SHA-256; exporter before completion allowed (first run SURVIVED, the mid-handshake case
added); compression unchecked (first run SURVIVED, test added); suite and name filters of the offer removed; held ticket not
offered with tickets off; ticket receipt time and session creation time zero; the three hooks in `tls12.rs` (ChangeCipherSpec
check, `forget`, completion) removed; `Client::update_store`, `export_keying_material`, `resumed` broken. Equivalent mutation
dropped: the `!self.session_id.is_empty()` test of the echo (an offered session always has a non-empty id).
Not observable: zeroization of the pending key set and tickets (`ct::zeroize` on drop paths).

## Open

- Owner: the alert choices above; whether `Resume12` should own a `Box<dyn SessionStore>` instead of the caller calling
  `update_store`; renegotiation is still unsupported.
- Server-side resumption (`tls12::server_handshake`, M7) is not built; the loopback row stays open.

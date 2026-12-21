# DTLS 1.2 server (test peer)

Branch `dtlsserver`. Module `src/dtls_server.rs` (public, documented "test peer, not hardened", decision D3), tests
`tests/dtls_server.rs` and `dtls::server_handshake_with_cookie` in `tests/dtls.rs`. `tls12_server::ServerHandshake`
gained a DTLS mode (`new_dtls`): messages in DTLS form with `message_seq`, the cookie field of the ClientHello, version
`{254,253}`, AEAD suites only. No dependency added; AEAD only because the DTLS record layer has no CBC.

## Sources

| Source | Status | What was used |
|---|---|---|
| RFC 6347 §4.2.1, `cite: RFC 6347 §4.2.1 "Denial-of-Service Countermeasures"` | read in full; `rfc_info`: PROPOSED STANDARD, **OBSOLETE, superseded by RFC 9147** (DTLS 1.3 only; no current text restates DTLS 1.2) | stateless cookie, retransmitted ClientHello must repeat parameters, ¶17 and ¶21 (HelloVerifyRequest and initial ServerHello take the record sequence number of the ClientHello), ¶23 (cookie exchange default, may be off), ¶24 (first ClientHello and HVR not hashed), ¶25 (bad cookie treated as none) |
| RFC 6347 errata (`rfc_errata status=all`) | all 9 are "Reported", none verified | 5186: "record sequence number" in ¶17/¶21 should be message_seq (unverified): both are implemented, so either reading works with a client. 4103: HVR `server_version` sentences contradict; 0xFEFF is used (the SHOULD in ¶16), clients ignore it |
| RFC 6347 §4.2.4, §4.2.6, §4.1 | read by earlier modules (`dtls-timer.md`, `dtls.md`); not re-read here | flight retransmission, transcript form, epochs |
| Not read | | RFC 6347 §4.2.2 text on message_seq of a server's first flight beyond what the sources above state; RFC 5246 §7.2.2 for this module |

## Design decisions

- One association per `Server`; the peer address is configuration (`client_address`), the cookie secret is caller supplied.
- Before a ClientHello with a valid cookie completes there is no handshake state: epoch-0 ClientHello fragments are read
  without touching the replay window; only a 16 KiB scratch reassembler for a fragmented ClientHello exists.
- The HelloVerifyRequest is built by hand (epoch 0, record sequence of the ClientHello's record, message_seq of the
  ClientHello). Its 60 octets are below the smallest possible ClientHello datagram (67): no amplification. `MIN_PMTU` = 60.
- Epoch 0 records are written by the server itself so the first sequence number can be the ClientHello's.
- Messages after the ClientHello are reassembled with a `message_seq` offset (`base`); the epoch-0 and epoch-1 receivers keep
  working after the handshake and are retired only when the hold of the last flight ends.
- Early ChangeCipherSpec (before the ClientKeyExchange) and early epoch-1 datagrams are held.
- Not built: resumption, renegotiation (answered `no_renegotiation`), client auth, CBC, connection ids, multi-client.

## PMTU and the association table (2026-12-13)

- The flight is kept as whole messages and cut when it is sealed, so the back-off of §4.1.1.1 ¶17 and `set_pmtu` apply
  to retransmissions. Only timer-driven retransmissions count towards the back-off.
- `dtls_assoc::AssociationTable` (§4.2.8, read 2026-12-13): one engine per address, a second one for a `ClientHello` on
  an established association, swapped in when its `Finished` verifies. An engine that keeps no state is dropped, so the
  cookie secret and address must be the same for every engine of an address. An established association is handed
  only its records of epoch 1 and later, so a newcomer's plaintext does not make it resend its last flight.
- Open: a newcomer that stops half way holds its address's second place until its retransmissions are spent.
- Mutation checks, `tests/compliance_dtls12.rs`, all killed: no server back-off, back-off at once, floor ignored or
  unchecked, `set_pmtu` keeping the floor, not reaching the record sender or unchecked (both roles), no second engine,
  swap before the `Finished`, never swapping, plaintext records reaching the old association or protected ones withheld,
  stateless engines kept, partial hellos dropped, no eviction, either bound removed, a closed association not replaced,
  `collect` dropping unread events.

## Unprotected records after the handshake (2026-12-13)

- Defect (also in 0.1.0): epoch 0 stays readable during the hold, and a forged epoch-0 fatal alert ended the
  established association. Now, once the peer's `Finished` has verified, both engines drop every epoch-0 alert. The
  client retires epoch 0 then anyway; the check covers an alert behind the `Finished` in the same datagram.
- What permits it: RFC 6347 §4.1 ¶11 (discard earlier epochs, keys MAY be retained for reordering, old epoch MUST be
  accepted until the handshake has completed), §4.1.2.7 ¶1 (invalid records silently discarded, preserving the
  association), RFC 5246 §7.2 ¶1 (alerts are protected under the current connection state). No sentence says in so
  many words that a plaintext alert is ignored. RFC 9147 does not govern DTLS 1.2.
- Kept: an epoch-0 handshake record on an established server (a repeated `ClientKeyExchange`, a stray `ClientHello`)
  still has the held last flight sent again, rate limited (§4.2.4 ¶27); it cannot end or change the association. An
  epoch-0 `ChangeCipherSpec` is ignored and epoch-0 application data is refused by the record layer.
- A peer that lost its keys cannot end the old association by alert; it starts again with a `ClientHello`
  (`dtls_assoc`).
- Mutation checks: the alert check removed from either engine, and applied before the `Finished`: all killed.

## Mutation checks (one mutant at a time, `CARGO_TARGET_DIR=D:/temp/dtlsserver-mut`, 120 s each, tests: dtls_server, dtls, noleak)

| Mutant | Result |
|---|---|
| HVR record sequence fixed 0 | killed (`a_hello_verify_request_takes_the_record_sequence...`); first run SURVIVED, test added |
| ServerHello record sequence not the ClientHello's | killed (`server_handshake_with_cookie`) |
| cookie never required | killed |
| HVR message_seq fixed 0 | killed (`wrong_cookies_...`) |
| ServerHello message_seq not the ClientHello's / numbered from 0 | killed |
| reassembly base off by one | killed |
| stale fragments not counted as a repeat | first run SURVIVED; `a_repeat_of_the_client_flight_before_the_handshake_ends...` added, then killed |
| epoch-0 sequence not advanced | killed |
| early ChangeCipherSpec dropped | killed (`scripted_client_completes_and_in_any_order`) |
| early epoch-1 datagrams not held | killed |
| client_version major octet unchecked | killed (`version_mismatch_...`) |
| cookie bucket ignores time | killed |
| fragmented ClientHello not buffered | killed |
| replay window not marked at start | killed (`a_replayed_client_hello_after_the_handshake_changes_nothing`) |
| renegotiation not refused | killed |
| timeout sends an alert | killed |
| plaintext Finished accepted | killed |
| cookie field not stepped over (engine) | killed |
| last flight treated as not last (timer retransmits) | killed |
| Release keeps the flight | SURVIVES: equivalent. The timer stops answering repeats when the hold ends, so the buffer is unreachable; clearing it is memory hygiene only |

Independence: the Finished hash and key schedule are checked by the crate's own client (a separate code path:
`tls12::Handshake` in DTLS mode) and, for the TLS part, by `tls12_server`'s test-local P_hash tests. The scripted client in
the tests reuses `tls12::Handshake`, so it is not an independent oracle; it is used only to break or reorder input.

## Open

- The loopback row is [ok] on `dtls_server::dtls12_loopback_with_loss_and_reorder`; the stub in `tests/loopback.rs` was deleted.
- RFC 6347 §3.2.1 and §3.2.2 (cited by that row) are unread.

## Record version rule

The server calls `DtlsReceiver::set_version_negotiated()` once the ClientHello that carries the cookie has been processed by the engine; before that (no state) epoch-0 ClientHello records are read with `dtls_version_accepted(Strict, 0, false, v)`: `{254,255}` and `{254,253}` only. Afterwards epoch 0 and protected epochs accept `{254,253}` only. Tests: `record_version_*` (all 65536 values before state; every `{254,XX}` plus edges in each later state). Mutants: no `set_version_negotiated` and a Lenient check in the stateless path are both killed. Judgment, unverified: see `record-version.md`.

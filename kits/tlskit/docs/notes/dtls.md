# dtls: the DTLS 1.2 client engine

`src/dtls.rs`, tests in `tests/dtls.rs` (the scripted server and the lossy network simulator are in
`tests/dtls_support/mod.rs`). Sans-I/O: the caller owns the socket and passes `now_ms` with every call. The engine
joins the TLS 1.2 message engine (`tls12::Handshake` in its DTLS mode, see `docs/notes/tls12.md`), the DTLS record
layer (`record_dtls`, `docs/notes/record.md`), `dtls_frag` (`docs/notes/dtls-frag.md`), `dtls_timer`
(`docs/notes/dtls-timer.md`) and `dtls_cookie` (`docs/notes/dtls-cookie.md`). This file was written after the code
(the first author did not leave one); the mutation audit that checks the engine's tests is in
`docs/notes/audit-dtls.md`.

## Status of the source

RFC 6347 (DTLS 1.2) is OBSOLETE by RFC 9147 (`rfc_info`: RFC 9147 is current, DTLS 1.3, "obsoletes: RFC6347",
updated by RFC 9853). RFC 9147 describes DTLS 1.3 only, so no current text restates DTLS 1.2 and RFC 6347 remains the
only specification of this engine. Nine errata are on file for RFC 6347 and none is verified (`rfc_read` header); they
were not read. The TLS 1.2 text the engine reuses is RFC 5246 (obsolete by RFC 9846 by status), see
`docs/notes/tls12.md`. RFC 10015 (deprecates RSA and finite-field DH key exchange) is why the engine offers ECDHE AEAD
suites only; it was not read for this file.

## Read (for this file, through `rfc_read`)

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 6347 §4.2.1 (lines 814-994; cite: `RFC 6347 §4.2.1 "Denial-of-Service Countermeasures"`) | read | cookie field in `ClientHello`; first `ClientHello` has an empty cookie (¶12); the client MUST resend the `ClientHello` with the cookie (¶4) using the same version, random, session_id, cipher_suites, compression (¶17); `HelloVerifyRequest.server_version` is for packet format only, a 1.2 client MUST NOT infer a version from it (¶16); the first `ClientHello` and the `HelloVerifyRequest` are not hashed (¶24); a client may see several `HelloVerifyRequest`s with different cookies and SHOULD answer each (¶26); clients MUST be prepared for a cookie exchange every time (¶23) |
| RFC 6347 §4.2.2 (lines 995-1072; cite: `RFC 6347 §4.2.2 "Handshake Message Format"`) | read | header fields; `message_seq` is 0 for each side's first message and rises by one per new message, a retransmission keeps it, and a retransmitted record is a new record with a new sequence number (¶3, ¶12); `next_receive_seq`: lower is discarded (MUST), higher SHOULD be queued and MAY be discarded (¶13) |
| RFC 6347 §4.2.4 (lines 1114-1374; cite: `RFC 6347 §4.2.4 "Timeout and Retransmission"`) | read | flights 1 to 6 (Figure 1), the PREPARING / SENDING / WAITING / FINISHED machine (Figure 3), three exits from WAITING; partial reads change nothing (¶24) |
| RFC 6347 §4.2.6 (lines 1389-1400; cite: `RFC 6347 §4.2.6 "CertificateVerify and Finished Messages"`) | read | hashes cover the whole DTLS handshake messages including `message_seq`, `fragment_offset`, `fragment_length`, but computed as if every message were one fragment; the initial `ClientHello` and `HelloVerifyRequest` MUST NOT be included |
| RFC 6347 §4.1.2.7 (lines 767-785; cite: `RFC 6347 §4.1.2.7 "Handling Invalid Records"`) | read | invalid records SHOULD be silently discarded, preserving the association; an implementation that alerts MUST use fatal level and it is NOT RECOMMENDED over UDP |

Not read for this file (claims below that rest on them are unverified): RFC 6347 §4.1 (record layer, epochs, sequence
numbers, §4.1.1.1 PMTU), §4.2.3 (fragmentation and reassembly; the codec is covered by `dtls-frag.md`), §4.2.4.1
(timer values; covered by `dtls-timer.md`), §4.2.5 (`ChangeCipherSpec` retransmission), §4.2.7 (alerts, `close_notify`
not retransmitted), §4.2.8 (the future of the epoch), §4.3, §5 and the errata. RFC 9147 beyond its status.
Section numbers quoted in the source comments for these were taken from the first author's reading and are unverified.

## What the engine does

- **Offer.** AEAD ECDHE suites of `tls12` only (never a CBC or stream suite, never compression), the extended master
  secret, `renegotiation_info`, `supported_groups`, `ec_point_formats`, `signature_algorithms`, no
  `supported_versions`. `client_version` is `{254, 253}`. `new_dtls` refuses `tls13_capable` and any CBC suite.
- **Cookie.** `message_seq` 0 for the first `ClientHello`, then +1 per `HelloVerifyRequest` with a different cookie; a
  repeat of the same cookie is treated as a peer duplicate (it can trigger a retransmission); a `HelloVerifyRequest`
  after another server message, or past `max_hello_verify_requests` (default 3, this crate's bound), is fatal. The
  hash restarts at the latest `ClientHello` (`Handshake::dtls_client_hello` clears the transcript).
- **Flights.** Flight 5 is `[Certificate]`, `ClientKeyExchange`, `ChangeCipherSpec` (epoch 0), `Finished` (epoch 1).
  The flight is kept as record payloads and sealed again at each retransmission (new record sequence numbers, same
  `message_seq`). Records are packed until the next would pass `Config::pmtu`; handshake messages are fragmented to
  `max_plaintext_len(epoch)`.
- **Receiving.** Epoch-0 records are unauthenticated: whatever is wrong with one is dropped without an alert. An
  authenticated handshake record that is not the `Finished`, or an unparsable one, is fatal. A plaintext `Finished`
  is ignored. Messages are reassembled in `message_seq` order and handed to the TLS engine in transcript form.
- **Epoch change.** The write epoch advances when the engine emits its keys (before our `Finished`), the read epoch at
  the server's `ChangeCipherSpec`. Epoch-1 datagrams that arrive before it are held (16, `HOLD_LIMIT`) and replayed
  once it has; application data that outruns the server `Finished` is held (16) and delivered after
  `HandshakeComplete`, and it counts as a peer duplicate (the timer may answer with a retransmission).
- **Timer.** `dtls_timer::Retransmitter` as client; `handle_timeout` retransmits, `Err(Invalid)` after the budget with
  no alert sent. A peer duplicate retransmits at most once per `dup_min_interval_ms`.
- **Alerts.** Fatal alert from the peer: `Event::Alert`, nothing sent back, association over. `close_notify`:
  `Event::Closed`. A local failure queues one fatal alert (none after a timeout) and the client is dead; datagrams are
  then ignored. A `HelloRequest` after the handshake is answered with the `no_renegotiation` warning.
- **Version and EMS.** The `ServerHello` must carry `{254, 253}` (`wire_version`), otherwise `protocol_version`. The
  extended master secret is required by default (`Config::tls.require_extended_master_secret`).

## Decisions (not in the RFC)

- `HOLD_LIMIT` 16 for each hold; `max_hello_verify_requests` 3; retransmission budget 10 (`dtls_timer`).
- `MIN_PMTU` = 13 (record header) + 24 (explicit nonce and tag) + 12 (handshake header) + 1 octet of data.
- Record-size back-off (RFC 6347 §4.1.1.1 ¶15-17, read 2026-12-04): `BACKOFF_AFTER` 2 unanswered timer-driven retransmissions
  (the RFC says "2-3" seems appropriate), then halving at every further 2 down to `Config::min_pmtu` (default 512, this crate's
  choice). The server applies the same rule (`Config::min_pmtu` there too, 2026-12-13), and `set_pmtu` on either engine
  takes a size the transport reported, for the next record sealed (§4.1.1.1 ¶7, read 2026-12-13). No connection ids, no
  resumption, no renegotiation, no client certificates, no server role (`dtls::server_handshake_with_cookie` is an
  open, ignored stub in `tests/dtls.rs`).
- An unauthenticated record never causes an alert (§4.1.2.7, read).

## Tests and mutation checks

`tests/dtls.rs` (17 tests, one of them the ignored server stub), `tests/audit_dtls.rs` (the audit's killers and the corruption sweep,
which proves `robustness::dtls_engine_survives_corruption`). The mutants, which test kills each, and the equivalent
ones with their argument are in `docs/notes/audit-dtls.md`.

## Epoch 0 and repeats (2026-12-04)

The record layer has no replay window in epoch 0 (RFC 6347 §4.1.2.6 ¶4-5, read: only validated numbers move a window, and
epoch 0 validates nothing). A record whose number was delivered before (last 64) arrives flagged `DtlsReceived::repeat`;
the client does not take such a record for the server repeating its flight (`peer_duplicate`), so a network duplicate or a
replayed datagram is not answered with a flight retransmission. A genuine repeat (new records, same messages) is. See
`review-dtls.md`, "Resolution".

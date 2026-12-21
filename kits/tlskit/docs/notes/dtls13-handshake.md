# DTLS 1.3 handshake engines (`dtls13_client`, `dtls13_server`)

Branch `dtls13hs`, 2026-12-05. Files: `src/dtls13_client.rs` (the client), `src/dtls13_server.rs` (a test-peer server, decision D3),
`src/dtls13_flight.rs` (private: fragments, flights, ACKs, timers, the records of a datagram), `src/dtls13_handshake.rs` (private: the
hello codecs, the key schedule under the `dtls13` prefix, the connection state after the handshake: application data, `KeyUpdate`,
`NewSessionTicket`, alerts). Tests: `tests/dtls13.rs` with `tests/dtls13_support/mod.rs` (the simulated network and the scripted
peers) and the `tests` module of `src/dtls13_handshake.rs`. Mutations: `docs/notes/mutations-dtls13-hs.md`.

## Sources read (through `primarysource`, 2026-12-05)

| Source | Cite line | What |
|---|---|---|
| RFC 9147 (PROPOSED STANDARD, current, updated by RFC 9853) section 4.4 | RFC 9147 lines 754-834 | PMTU: the upper layer learns the estimate and the record expansion, a message too big is fragmented at once, retransmissions back off |
| sections 5.1 to 5.6 | RFC 9147 lines 991-1340 | cookie exchange through HelloRetryRequest (paragraphs 3 to 17), the DTLSHandshake header, the ClientHello of 5.3, the ServerHello of 5.4, fragmentation and reassembly, EndOfEarlyData |
| sections 5.7 to 5.11 | RFC 9147 lines 1344-1790 | flights, the state machine of Figure 11, timers (1000 ms doubling to 60 s), large flights (ten records), per-category state machines, the `dtls13` label, alerts, new associations |
| sections 6 to 8 | RFC 9147 lines 1786-2230 | the example, epochs, ACK, sending and receiving ACKs, KeyUpdate |
| appendix A.2, A.3 | RFC 9147 lines 2792-2862 | handshake types, ClientHello, ACK |
| `rfc_errata RFC9147 status=all` | | 10 errata (9 reported, 1 verified): 8047, 8048, 8050, 8051, 8066, 8067, 8100, 8107, 8108, 8141. Followed where they only tighten the RFC: 8047, 8048, 8050, 8066, 8067, 8107 (no ACK in epoch 1: the epoch is never used here), 8108 |
| RFC 9853 (current, updates RFC 9146 and 9147) | `rfc_info`, `rfc_grep` only | it concerns the Connection ID and the `rrc` subprotocol: no change to the handshake built here |
| RFC 8448 (SIMPLE trace) | `tests/common/rfc8448_trace.rs` | the secrets that check the test-side key schedule |

Not read: RFC 9146, RFC 9853 beyond the lines above, RFC 9147 sections 9 to 14 in plain text (their rows came from the normative view in
`docs/notes/compliance-dtls.md`). The TLS 1.3 message bodies that DTLS leaves unchanged are read with `tls13_msg` (RFC 9846, read for the TLS 1.3
engines).

## Design

* **Not an edit of the TLS 1.3 engines.** `tls13::Handshake` and `tls13_server` hard-code the TLS versions, the `tls13 ` prefix, the compatibility
  mode and the record layer, and another change is editing them. The DTLS engines are written beside them and reuse their pieces: the message
  codecs and extension table (`tls13_msg`), the hash and transcript (`tls13_keys`), the key agreement (`tls13::Ephemeral`), the `Authenticator`, the
  `tls13_server::Signer`, `dtls_frag` (header, fragmentation, reassembly), `dtls_timer::Config` and the record layer `dtls13`. None of those files was
  edited (`src/lib.rs` gained the module lines only).
* **Flights are kept as messages, not records** (`dtls13_flight::Flight`), so a retransmission is cut again for the current datagram size and leaves
  out the byte ranges an ACK named. A record number maps to the byte range it carried, which is how an ACK marks ranges (section 7.2).
* **Datagrams are read a record at a time** (`begin_datagram`, `receive_record`, `end_datagram`): a ServerHello and the protected records after it
  may share a datagram, and the keys the first installs must serve the rest. (The first version opened the whole datagram at once and lost those
  records; the engine test showed it as an extra round trip.)
* **ACK policy.** At once on a disruption (a future message, or a piece of the current message that is not the next); after a quarter of the
  retransmit timer for a partial flight; an empty ACK, at most once per 500 ms, when records for an epoch with no keys arrive; after the handshake
  once per handshake record, listing the records not yet acknowledged. The main flight is acknowledged implicitly by the peer's next flight
  (`implicit_ack_main`), the client's final flight by the server's ACK in epoch 3.
* **ACK-driven sending.** An ACK that names something new makes the sender send what is still missing at once; an empty or repeated ACK is answered
  at most once per 500 ms. Ten records go out per transmission, the rest as ACKs arrive, or from where the last transmission stopped at the next
  timer.
* **Stateless cookie.** `version || suite || selected_group || Hash(ClientHello1) || HMAC-SHA-256(secret, "dtls13 cookie" || bucket || address ||
  those)`; the second ClientHello carries it and the server rebuilds the HelloRetryRequest from it for the transcript. It is built here and not on
  `dtls_cookie::CookieGenerator`, whose input is the DTLS 1.2 ClientHello fields. A cookie is always sent in a HelloRetryRequest (also for a group
  retry), since that is how the server stays stateless.
* **Epochs.** Epoch 2 both ways after the ServerHello, epoch 3 installed on the server with its flight and on the client when the server's Finished
  is verified; epoch 1 is never used (0-RTT is off, D5). The client's final flight is epoch 2 and application data goes in epoch 3 at once; the server
  holds epoch-3 records that arrive before the Finished. The server keeps the epoch-2 receive keys for `hold_ms` and acknowledges a repeated final
  flight; the client drops epoch 2 when the ACK arrives.
* **KeyUpdate.** The sending secret is derived when the message is sent and installed when the ACK arrives and no earlier ticket flight is
  outstanding (erratum 8047). The receiver installs the new receive epoch when it reads the message and drops the old one when a record under the
  new keys decrypts. update_requested is answered with an own KeyUpdate (deferred while one is outstanding, ignored at the epoch limit).

## Decisions and deviations

* An unauthenticated plaintext record never ends an association: a conflicting epoch-0 fragment is dropped (section 5.5 paragraph 4 says SHOULD
  abort with illegal_parameter; for a protected record it does), a plaintext ACK naming a higher epoch is ignored (erratum 8108 says MUST terminate;
  a protected one does), a plaintext hello after the ServerHello and a plaintext alert after the keys exist are dropped.
* A client that gets a plaintext HelloVerifyRequest ignores it (it is unauthenticated and not a DTLS 1.3 message); the dual-stack client is later.
* The timer floor is 100 ms after a measured round trip (this crate's choice).
* `NewSessionTicket` is delivered as an event; nothing can resume from it yet.
* The server's fragmented first ClientHello is buffered up to 16 KiB before a cookie is valid, as `dtls_server` does for DTLS 1.2.

## Evidence

There is no published DTLS 1.3 handshake vector (RFC 9147 has an exchange diagram but no octets) and no third-party peer: Git's OpenSSL 3.5.6 has
`-dtls1` and `-dtls1_2` but no DTLS 1.3 (`openssl s_server -dtls1_3` is "Unknown option", checked 2026-12-05), so there is no interoperability
claim. The evidence is: (a) the crate's own client and server over a deterministic network with loss, duplication, reordering and small datagrams
(every datagram dropped in turn at two sizes, twelve random-loss seeds at three sizes); (b) message-level peers in `tests/dtls13_support` with their
own key schedule and transcript, the schedule first checked against RFC 8448 with the `tls13 ` prefix (`the_independent_key_schedule_reproduces_rfc_8448`):
a scripted server against the real client and a scripted client against the real server, whole and fragmented, with and without a
HelloRetryRequest, whose Finished messages must agree with the independent computation; (c) hostile datagrams: every byte of every datagram of a
clean handshake damaged three ways, and pseudo-random datagrams against engines in each state, under `catch_unwind`; (d) the mutation record.

## Not built

A client that also speaks DTLS 1.2 (5.2-8b); PSK, resumption and 0-RTT; client certificates and the post-handshake CertificateRequest (the client
answers a main-handshake request with an empty Certificate); the Connection ID (RFC 9146, rows 4-13, 5.1-17, 9-*, 11-7, 11-13); the return routability check
(RFC 9853, rows U9853-*); the exporter; the loss shortcut of 5.8.1 paragraph 10 and the timer reset after idle (5.8.2 paragraph 5); the caller-side
association table (5.11-1a, 5.11-1c). `ROADMAP.md` has a row and an ignored stub for each group.

## Update (2026-12-06)

The "Not built" list above is superseded by `docs/notes/dtls13-rest.md`: PSK, resumption and 0-RTT, client certificates and post-handshake authentication, the Connection
ID, the return routability check, the caller-side association table and the dual-stack client and server are built there. Still not built: the keying material exporter, the
loss shortcut of 5.8.1 paragraph 10, the timer reset after idle (5.8.2 paragraph 5), the DTLS 1.2 `tls12_cid` record format.

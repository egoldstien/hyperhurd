# DTLS 1.3 beyond the 1-RTT handshake: PSK, resumption and 0-RTT, client certificates, dual stack, associations, Connection ID, RRC

Branch `dtls13rest`, 2026-12-06. Files: `src/dtls13_psk.rs` (PSK, resumption, early data), changes in `src/dtls13_client.rs`,
`src/dtls13_server.rs`, `src/dtls13_handshake.rs`, `src/dtls13_flight.rs` and `src/tls13_server_resume.rs` (ticket context, a DTLS ticket
issuer). Tests: `tests/dtls13_rest.rs` (over `tests/dtls13_support`) and the unit tests of `dtls13_psk` and `tls13_server_resume`.
Mutations: `docs/notes/mutations-dtls13-rest.md`. Evidence, stated plainly: no third-party DTLS 1.3 peer exists in the dev set
(Git's OpenSSL 3.5.6 has no `-dtls1_3`, `docs/notes/dtls13-handshake.md`), so there is no interoperability claim; the evidence is the crate's
own roles over a simulated network, scripted peers and independent computations written in the tests from the RFC text, and hostile-datagram
sweeps under `catch_unwind`.

## 1. PSK, resumption and 0-RTT (RFC 9147 sections 5.1, 5.6, 5.9, 6.1)

### Sources read (through `primarysource`, 2026-12-06)

| Source | Cite line | What |
|---|---|---|
| RFC 9147 (PROPOSED STANDARD, current, updated by RFC 9853) section 5.1 paragraphs 13 to 15 | RFC 9147 lines 1095-1125 | the cookie exchange SHOULD run for every handshake; MAY be skipped on resumption or PSK with a known address; a server SHOULD send at most three times what the client sent before the address is valid; clients MUST be ready for a cookie exchange every time; an invalid cookie is `illegal_parameter` |
| sections 5.2 paragraphs 4 to 8 to 5.6 | RFC 9147 lines 1182-1346 | the transcript has no DTLS fields; `message_seq` and `next_receive_seq`; HelloVerifyRequest is not used; a dual-stack client MUST be ready for a DTLS 1.2 server; the DTLS 1.3 ClientHello and ServerHello; fragment overlap rules; **EndOfEarlyData is omitted from the wire and from the transcript** and servers SHOULD NOT accept epoch 1 indefinitely |
| section 5.7 figures 7 to 10 | RFC 9147 lines 1400-1500 | the flights of a full handshake, a PSK handshake (no certificate flight), the zero-RTT handshake (early data in epoch 1 with the ClientHello), and NewSessionTicket |
| section 5.9 | RFC 9147 lines 1732-1740 | the label prefix is `dtls13`; the ticket PSK, the binder keys and the early secret use it too |
| section 6.1 | RFC 9147 lines 1853-1966 | epoch 1 protects early data under keys from `client_early_traffic_secret` and is skipped when none is offered; epochs 2 and 3 |
| section 11 paragraphs 8 to 11 | RFC 9147 lines 2405-2432 | DTLS replay detection and TLS's 0-RTT replay protection are orthogonal; invalid records should not end the connection |
| `rfc_errata RFC9147 status=all` | | 8107 (no ACK in epoch 1; this engine never uses epoch 1 for ACKs) |
| RFC 9846 (PROPOSED STANDARD, current) section 4.3.10 | RFC 9846 lines 2336-2458 | the early_data extension: first PSK, ticket age check, accept/ignore/HelloRetryRequest, the checks of suite and ALPN, no automatic resend |
| section 4.3.11 to 4.3.11.3 | RFC 9846 lines 2459-2642 | `pre_shared_key` last; binders; `selected_identity` checks; ticket age; the binder transcript with a retry |
| section 4.7.1 paragraph 11 | RFC 9846 lines 3284-3296 | `max_early_data_size`: more than that SHOULD be `unexpected_message` |

Not read this session (relied on the TLS 1.3 implementation and its notes, `docs/notes/psk-early.md`, written from RFC 9846): section 4.2.9
(`psk_key_exchange_modes`), 4.7.1 other paragraphs (ticket lifetime and nonce), section 8 (the replay defences: the `AntiReplay` and ledger code
is reused unchanged), appendix F.1 (no certificate with a PSK). They are exercised here but their text is not re-read: **unverified in this note**.

### Design

* **The PSK derivations are written with the `dtls13` prefix beside the TLS code** (`dtls13_psk::resumption_psk`, `binder`,
  `early_traffic_secret`), because `resume::psk_binder_for` and `resumption_psk` hard-code `tls13 `. The shared parts are the types
  (`Ticket13`, `ExternalPsk`, `PskStore`), the extension codecs (`OfferedPsks`, `decode_offered_psks`) and, on the server, the ticket sealing,
  `AntiReplay`, ledger and `EarlyDataPolicy` of `tls13_server_resume`.
* **A DTLS ticket is not a TLS ticket.** `Resumption13::issue_in(dtls = true, ..)` derives the PSK under the DTLS prefix and seals under the
  context `tlskit dtls13 ticket v1`; `open_in` mirrors it (unit test `a_dtls_ticket_is_not_a_tls_ticket_and_the_other_way_round`).
* **Everything is opt-in.** The client offers nothing unless given a `PskOffer` (`Client::new_with_psks`); `request_tickets` lists
  `psk_key_exchange_modes` so that a server may send tickets (a client that lists no mode gets none); early data needs `PskOffer::early_data`
  and a first PSK whose parameters allow it. The server ignores `pre_shared_key` unless `Server::with_psks` was called, and refuses early data unless
  `ServerPsk::early_data` is set.
* **Early data is epoch 1.** The client installs epoch-1 send keys from `client_early_traffic_secret` over the whole first ClientHello, sends
  with `Client::send_early_data` (no retransmission: it is application data, and the bound is `max_early_data_size`), and learns the outcome from
  `Event::EarlyDataAccepted` or `EarlyDataRejected`. A HelloRetryRequest ends it (RFC 9846 4.3.10 paragraph 9). The server installs epoch-1 receive keys
  before epochs 2 and 3 (epochs only increase), delivers `Event::EarlyData`, and retires epoch 1 with epoch 2 when the hold time ends.
* **Replay and the cookie.** Because RFC 9846 allows no early data after a HelloRetryRequest, a server that always runs the cookie exchange never
  accepts 0-RTT. `ServerPsk::skip_cookie_for_psk` is the choice RFC 9147 5.1 paragraph 14 gives: the binder is verified first (without spending the ticket or
  recording the ClientHello), then the handshake proceeds under the three-times limit. The ClientHello recording (`AntiReplay`) happens once per
  association, in `accept_hello`; a retransmitted ClientHello of the same association is a duplicate of a message already delivered and records nothing.
* **psk_ke** is listed only on request (`allow_psk_ke`); the server uses it only when no usable key share came, and both sides allow it
  (otherwise it asks for a share with a HelloRetryRequest). `Hash.length` zero octets replace the (EC)DHE secret.
* **Tickets**: the server sends `Resumption13::tickets` `NewSessionTicket` flights after the client's Finished verified (the resumption secret
  covers `ClientHello..client Finished`); the client keeps up to eight as `Ticket13` (`Client::take_tickets`), age measured from receipt.
  `Event::NewSessionTicket` still reports each message.

### Decisions and deviations

* An invalid epoch-1 record is dropped silently, not answered with `bad_record_mac` (RFC 9846 4.3.10 paragraph 15): RFC 9147 section 4.5.2
  and 11 paragraph 9 say a DTLS endpoint does not terminate on invalid records.
* A server that receives more than `max_early_data_size` ends with `unexpected_message` (RFC 9846 4.7.1 says SHOULD).
* The client's check "`selected_identity` is 0 when the server supplies `early_data`" (RFC 9846 4.3.11 paragraph 10) is in the engine but the
  crate's own server cannot produce the failing case; it has no independent test (a scripted server with early data is not built).
* The ticket age of the first ClientHello is fixed at the time it was built; a long handshake with many retransmissions can exceed the server's
  age window. The second ClientHello after a HelloRetryRequest gets a fresh age.

### Evidence

`tests/dtls13_rest.rs`: resumption over lossless, lossy/reordering/duplicating and 120-octet networks, with and without the cookie exchange
(binders over the retry transcript); a ticket under another key, a bent ticket, a wrong PSK (decrypt_error); external PSKs (unknown identity falls
back to a certificate, wrong secret is decrypt_error); 0-RTT accepted, bounded on both sides, rejected without a policy or after a retry, refused
for a replayed ClientHello through a store shared by two server instances, refused by a freshly started recorder, single-use tickets through a
shared ledger; twelve loss/reorder/duplicate seeds; an independent computation of the binder (label `ext binder`), `client_early_traffic_secret`
and the epoch-1 record, and of the resumption PSK (a scripted server with its own transcript and schedule sends the ticket); sweeps of every octet of
the resumption ClientHello, the early record and the server flight damaged three ways under `catch_unwind`.

## 4. The caller-side association table (RFC 9147 section 5.11)

Read through `primarysource`, 2026-12-06: RFC 9147 section 5.11 (RFC 9147 lines 1759-1785).

`dtls13_assoc::AssociationTable<K, P: Peer>` is the helper the single-association engines leave to the caller. `Peer` is implemented for
`dtls13_server::Server`; the table is generic so the DTLS 1.2 test-peer server (and the dual-stack server) can take it too. Rules, each tested in
`dtls13::association_table_for_epoch_0_client_hellos_on_a_known_address`: an epoch-0 ClientHello (detected by parsing plaintext handshake records for
`msg_type` 1) from an address with an established association starts a second engine and is reported as `Delivery::Challenger`; the old association keeps
serving, in both directions, while the newcomer is in its cookie exchange or handshake; a repeated ClientHello goes to the newcomer; when the newcomer
is established the old engine is retired (never fed again; kept until its alerts are sent); a newcomer that fails is dropped and the old association
is untouched; datagrams that are not hellos go to both engines (trial decryption, section 5.11 paragraph 2: an engine drops what does not
authenticate under its keys, silently); the table is bounded by `max_addresses`.

Not done: the table reads no Connection ID, so two live associations at one address are told apart by trial decryption only; the DTLS 1.2 engines do not
implement `Peer` (that row, RFC 6347 section 4.2.8, stays open). Mutants (`docs/notes/mutations-dtls13-rest.md`, section 4): never promoting the newcomer,
promoting on the first hello, a hello that always makes an engine, no capacity check, the newcomer or the old engine not fed non-hello datagrams: all killed by
the one test.

## 2. Client certificates and post-handshake authentication (RFC 9147 sections 5.8.4 and 7.1)

### Sources read (through `primarysource`, 2026-12-06)

| Source | Cite line | What |
|---|---|---|
| RFC 9147 section 5.8.4 | RFC 9147 lines 1679-1731 | post-handshake categories; each its own state machine; several CertificateRequests may be outstanding; the response's category is found by `certificate_request_context` |
| section 7.1 paragraphs 3 to 6 | RFC 9147 lines 2036-2075 | the server's post-handshake CertificateRequest is implicitly acknowledged by the next flight; an ACK may still be sent when generating the response takes long |
| RFC 9846 section 4.3.6 | RFC 9846 lines 2054-2066 | `post_handshake_auth` (empty); a server must not send a post-handshake request to a client that did not offer it |
| section 4.4.2 | RFC 9846 lines 2673-2721 | CertificateRequest: context empty except post-handshake and unpredictable there; `signature_algorithms` required; no request in the main handshake with a PSK |
| section 4.5 (Table 2), 4.5.1 | RFC 9846 lines 2722-3011 | Handshake Context for server, client and post-handshake; Certificate rules, empty Certificate, extensions of a client entry |
| section 4.7.2 | RFC 9846 lines 3315-3341 | the response is Certificate, CertificateVerify, Finished (or Certificate and Finished when declining), consecutively; unexpected_message without the extension; the response may come in another order |

Not re-read: RFC 9846 sections 4.5.2 (CertificateVerify content, the TLS engines' reading is relied on) and 4.5.3 (Finished), and `oid_filters` (never sent, ignored).

### Design

`dtls13_auth.rs` holds what the two engines share: `read_request` (the choice of a credential by the rules of `auth::select_credential`), `answer` (the
Certificate and CertificateVerify over a Handshake Context), `certificate_request_body`, `read_client_certificate`, `ServerAuthState::judge` (the caller's
`Authenticator::authenticate_client`), and the post-handshake state: `PhaServer` (outstanding requests with their own transcript clones, one response in
progress) and `PhaClient`. The Finished of a response is `finished_data(alg, current application secret, hash of the Handshake Context)`; a client keeps
`base_transcript` (through its own Finished) for it, the server the same.

* **Main handshake.** The client's final flight is `Certificate [CertificateVerify] Finished` in epoch 2; the server gained two states (waiting for the
  Certificate and for the CertificateVerify) and computes the expected Finished at the moment it arrives (it covers the client's messages). The application
  secrets still come from `ClientHello..server Finished`. The chain is exposed (`Server::client_certificates`) only after the Finished verified.
* **Post-handshake.** A request is a `Kind::Auth` flight; its response is another, so the two are independent state machines (section 5.8.4). `Link::implicit_ack_seq`
  ends the request's flight when the first message of its response arrives. `Conn::on_post_handshake` refuses anything but the next message of a response while
  one is under way (RFC 9846 section 4.7.2 paragraph 1).
* **PSK.** No request in the main handshake when a PSK was accepted; post-handshake authentication is allowed after a resumption but never after an external PSK
  (RFC 9846 section 4.4.2 paragraph 6).

### Decisions

* A client does not use raw public keys here (`select_credential` with `raw = false`): the DTLS engines do not negotiate certificate types.
* The `status_request` of a CertificateRequest is answered with the credential's OCSP response as in TLS; no other extension is sent in a client entry.
* The request context of a post-handshake request is 16 random octets from the server's `Random`; a context is used once.

Mutants: `docs/notes/mutations-dtls13-rest.md` section 2.

## 5. Connection IDs (RFC 9146, RFC 9147 sections 4 and 9)

### Sources read (through `primarysource`, 2026-12-06)

| Source | Cite line | What |
|---|---|---|
| RFC 9146 (PROPOSED STANDARD, current, updated by RFC 9853; no errata) sections 1 to 5 | RFC 9146 lines 102-340 | the `connection_id` extension (type 54) in ClientHello and ServerHello, each side states the CID it wants to receive, a zero-length value means "no CID in that direction", `tls12_cid` (25) and the DTLS 1.2 record and MAC changes (not built) |
| section 6 | RFC 9146 lines 402-451 | peer address update: only for a verified, newer record and a reachable new address |
| RFC 9147 section 4 paragraph 13 | RFC 9147 lines 505-520 | with a CID negotiated it is in every datagram; no mixing of associations in a datagram; a record with another CID discards the rest |
| section 5.1 paragraphs 16, 17 | RFC 9147 lines 1126-1137 | a client that wants no CID still offers `connection_id` |
| section 9, 9.1 | RFC 9147 lines 2227-2343 | `NewConnectionId`, `RequestConnectionId`, `cid_immediate` and `cid_spare`, the rules and `too_many_cids_requested` (52), the example (the server's `connection_id` is in its ServerHello) |
| appendix A.4 | RFC 9147 lines 2863-2879 | the wire structures; `request_connection_id(9)` and `new_connection_id(10)` from section 5.2 |

Not built: the DTLS 1.2 `tls12_cid` record format (RFC 9146 sections 4 and 5: a different record header and MAC input in `record_dtls`, a change to the
DTLS 1.2 engines: the separate ROADMAP row stays open); RFC 9146 section 7 to 9 (example, privacy, security) were not read.

### Design

`Config::connection_id` on both engines (default `None`: the ClientHello and the ServerHello of a caller who never set it are unchanged). The client's
value goes in its ClientHello; a server that has one answers a client that offered the extension, in its ServerHello (not the EncryptedExtensions: RFC 9147
section 9.1, Figure 15). Both then call `Conn::negotiate_cid(own, peer)`: the receiver expects `own` in every protected record from epoch 2 on and the
sender writes `peer`. The server does this before its first flight is sealed, the client when it reads the ServerHello, so the unified header carries the CID from
the first protected record. `Dtls13Receiver` accepts further IDs of the same length (`add_connection_id`), which is what `send_new_connection_ids` issues; the
length restriction exists because the record does not say how long its CID is (RFC 9146 section 4).

`peek_connection_id(datagram, cid_len)` returns the CID of the first record of a datagram without any state, for a caller that keeps one engine per association on a
shared socket (the `AssociationTable` of section 4 could take it as its key).

### Decisions and limits

* Early data (epoch 1) cannot carry a CID the client does not know yet, so a server that negotiates a CID drops 0-RTT records (parse: "negotiated but absent").
* `RequestConnectionId` is an event, not answered by the engine: the engine has no source of connection IDs. `ConnectionIdsRequested` then
  `send_new_connection_ids(.., immediate = false)` is the answer; the number of requests one association accepts is bounded (sixteen, then
  `too_many_cids_requested`).
* A CID may not be empty inside `NewConnectionId` (illegal_parameter): an empty one would end the CID in that direction, which only the handshake may decide.
* The address rules (RFC 9146 section 6, RFC 9147 section 11 paragraph 7) are applied by `PeerAddress` (section 8).

Mutants: `docs/notes/mutations-dtls13-rest.md` section 5.

## 3. The dual-stack DTLS 1.2 / 1.3 client and server (RFC 9147 sections 5.2 and 5.3)

### Sources read (through `primarysource`, 2026-12-06)

| Source | Cite line | What |
|---|---|---|
| RFC 9147 section 5.2 paragraphs 4 to 8 | RFC 9147 lines 1182-1237 | HelloVerifyRequest is not used by DTLS 1.3; a dual-stack client MUST be ready to interact with a DTLS 1.2 server |
| section 5.3 | RFC 9147 lines 1238-1312 | ClientHello: `legacy_version` {254,253}; `supported_versions` lists 0xfefc (DTLS 1.3), 0xfefd and 0xfeff; the downgrade sentinels apply to DTLS 1.2 and 1.0; `legacy_session_id` and `legacy_cookie` rules; `legacy_cookie` non-empty in a DTLS 1.3 ClientHello is illegal_parameter |

DTLS 1.2 itself is RFC 6347 (obsoleted by RFC 9147, which restates no DTLS 1.2 text): the DTLS 1.2 engines' own reading (`docs/notes/dtls.md`) is relied on.

### Design

* **One ClientHello for both.** `dtls13_client::Config::v12` (set by `dtls_dual::Client::new`) appends the DTLS 1.2 suites, groups and signature schemes to the
  DTLS 1.3 lists, names 0xfefd beside 0xfefc in `supported_versions`, and adds `extended_master_secret`, `renegotiation_info` and `ec_point_formats`, the
  extensions a DTLS 1.2 server expects (the DTLS 1.3 server ignores them).
* **The decision** is read from the first datagram(s): a protected record or a ServerHello/HelloRetryRequest whose `supported_versions` is 0xfefc is DTLS 1.3;
  a `HelloVerifyRequest`, a plaintext Certificate, ServerKeyExchange, CertificateRequest or ServerHelloDone, or a ServerHello without that extension (it may not
  parse as a DTLS 1.3 one at all) is DTLS 1.2. A fragmented ServerHello is reassembled (bounded) first.
* **The DTLS 1.2 engine adopts the ClientHello** already sent: `Handshake::continue_after_client_hello_dtls` takes the body in TLS form (the empty
  `legacy_cookie` taken out), so `dtls_client_hello(cookie, seq)` regenerates the same message and then the cookie one; the transcript of the DTLS 1.2 handshake is
  exactly what the server saw. `tls13_capable` is allowed there: it enables the downgrade sentinel check and builds nothing.
* **The server** reassembles the first ClientHello out of its fragments, reads `supported_versions` and replays the held datagrams to the chosen engine; both
  engines are stateless until then.

### Decisions and limits

* The DTLS 1.2 `Config` is validated when the fallback happens (the DTLS 1.2 engine is built then), not at `Client::new`; a DTLS 1.3 only configuration problem is still
  found at once.
* The client's `Authenticator` and client credentials go to whichever engine runs.
* A DTLS 1.3 HelloRetryRequest from a server that also speaks DTLS 1.2 is handled by the DTLS 1.3 client; the dual ClientHello is rebuilt with the cookie extension.
* Events are unified (`dtls_dual::Event`, with `Dtls13(..)` for the DTLS 1.3 only ones).

## 6. The return routability check (RFC 9853)

### Sources read (through `primarysource`, 2026-12-06)

| Source | Cite line | What |
|---|---|---|
| RFC 9853 (PROPOSED STANDARD, 2026-03, current, no errata; updates RFC 9146 and RFC 9147) sections 2 to 5 | RFC 9853 lines 131-410 | the `rrc` extension (61, empty; offered with `connection_id`; the server must not answer without it), the content type `return_routability_check` (27), `path_challenge`, `path_response`, `path_drop` with an 8-octet cookie, authenticated and encrypted; the basic and enhanced checks; requirements for the challenger and the responder; timer T |
| section 6 | RFC 9853 lines 410-511 | the examples (extension negotiation in the handshake; the server's basic check after the client's address changed) |
| section 8 (up to 8.1.2) | RFC 9853 lines 544-660 | cookies must be fresh random values; the amplification and off-path forwarding attacks the check defends against |

Not read: section 7 (operational considerations), 8.1.2.1 to the end, 9 (privacy), 10 (IANA).

### Design

`rrc` is negotiated in the handshake beside `connection_id` (`Config::rrc` on both engines; a client that sets it without a CID is refused, a server answers only when
the client offered both and the server negotiated a CID). `Client::begin_path_validation` / `Server::begin_path_validation` start a check with eight fresh random octets:
a basic check's `path_challenge` goes to a separate queue (`poll_path_probe`), for the **new** address, an enhanced check's goes out on the current path. A
`path_challenge` is answered with exactly one `path_response` (or `path_drop` when `set_current_path_preferred(false)`), queued for the **source address of the datagram
that carried it** (`poll_path_response`). An answer with the cookie of the check under way ends it as `Event::PathValidation(Validated | KeepOldPath |
OldPathDropped)`; a wrong cookie is discarded silently; the timer (`rrc_timer_ms`, one second by default) ends it as `TimedOut`. After `OldPathDropped` or an
enhanced `TimedOut` the caller starts a basic check (section 5.2 paragraph 4 and 5). Unknown message types are ignored; a known type of the wrong length is
`decode_error`; a record is ignored when `rrc` was not negotiated. The record is protected like any other (content type 27 inside the encryption, never plaintext).

### Limits (the caller's side of the rules)

The engines see no addresses. Either `PeerAddress` (section 8) does what follows, or the caller does: it notices a record with a known CID from another source address, calls `begin_path_validation`, sends the probe to the new
address, binds the new address only on `Validated` (and only when the response came from it), and keeps data sent to an unvalidated address within three times
what it received from there (section 5 paragraph 1). Cookie pacing and repetition (section 5.3, MAY) are not built: one challenge per check.

## 7. The loss shortcut, the idle timer and the exporter (RFC 9147 sections 5.8 and 5.9)

### Sources read (through `primarysource`, 2026-12-13)

| Source | Cite line | What |
|---|---|---|
| RFC 9147 sections 5.8.1 to 5.8.4 | RFC 9147 lines 1493-1731 | paragraph 10: application data of a new epoch before the Finished MAY be taken as loss, "retransmit their final flight immediately"; 5.8.2 paragraph 5: after idleness of at least ten times the timer value the initial value MAY be restored |
| section 5.9 | RFC 9147 lines 1732-1740 | every `HKDF-Expand-Label` uses `dtls13` |
| sections 7, 7.1, 7.2 | RFC 9147 lines 1967-2131 | an empty ACK is allowed; after the handshake an ACK MUST use the highest sending epoch |
| `rfc_errata RFC9147 status=all` | | 8108 (reported): an ACK naming a higher epoch than its own is `illegal_parameter` |
| RFC 9846 section 7.5 | RFC 9846 lines 4299-4333 | the exporter; `exporter_secret` unless the application asks for the early one |
| RFC 9846 section 7.1, Figure 5 | RFC 9846 lines 4135-4170 | `exporter_secret` is `Derive-Secret(Main Secret, "exp master", ClientHello...server Finished)` |

### Decisions

* **Who has the shortcut.** Only a server: it has the application keys when its flight goes out, so it can read a client's data whose Finished is
  missing. A client has no keys for the server's data before the server's Finished, and no flight of its own then; it already answers records it
  cannot read with an ACK.
* **The ACK beside the flight.** The client suppresses a retransmission prompted by a repeated flight for 500 ms after sending
  (`dup_min_interval_ms`), so the flight alone would not shorten a short round trip. The ACK (empty, or of what arrived) does. Both once per flight.
* **Idle** means no protected record received and nothing sent, for ten times the current value, with no flight outstanding.
* **Exporter**: available from completion, also after a clean closure; dropped on a fatal alert in either direction. No early exporter. The
  channel binding of RFC 9266 is that call with its label; no separate method on these engines.
* **Erratum 8108 and `KeyUpdate` (defect found and fixed).** The engine applied the erratum's rule to every ACK. After a client's first
  `KeyUpdate` the server, still in epoch 3, acknowledges the next post-handshake message naming epoch 4, and the client ended the
  association with `illegal_parameter`. Section 7 paragraph 7 requires the server to send that ACK in epoch 3. The erratum's rule now
  applies to the handshake epochs; afterwards the bound is the highest epoch this side has sent in.

## 8. The peer address update (RFC 9146 section 6)

### Sources read (through `primarysource`, 2026-12-13)

| Source | Cite line | What |
|---|---|---|
| RFC 9146 section 6 (current, updated by RFC 9853; no errata) | RFC 9146 lines 402-451 | verified, newer in epoch and sequence number, and a strategy showing that the address receives; data is delivered all the same |
| RFC 9147 section 11 paragraph 7 | RFC 9147 lines 2396-2410 | MUST NOT update the address without a reachability test |
| RFC 9853 section 5 (current; no errata) | RFC 9853 lines 241-409 | no data beyond the anti-amplification limit to the new address; basic and enhanced checks; the response goes to the challenge's source; no nested rebindings; timer |

### Design

`Link` keeps the highest `(epoch, sequence)` of the protected records it accepted; `received_newest_record` is true when the last datagram
raised it. `PeerAddress<A>` drives either engine through the `PathPeer` trait and is the only thing that picks destinations. It binds a new
address when the basic check's answer comes from the address that was probed and that address is still the one of the newest record; a newer
record from the current address withdraws the claim, one from a third address replaces it. A probe that would exceed three times the authentic
octets received from the new address is not sent (the check times out and newer data starts another). Data keeps going to the current address
during a check. Not built: repeated probes and padding (RFC 9853 section 5.3, MAY), Connection ID rotation on a path change (the caller's
`use_spare_connection_id`), `dtls_dual`, and DTLS 1.2.

Mutants of sections 7 and 8: `docs/notes/mutations-dtls13-rest.md` section 7.

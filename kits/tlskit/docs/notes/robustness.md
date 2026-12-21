# Robustness: panic freedom and fail-closed sweeps

Branch `robustness`. File: `tests/robustness.rs` (rows `robustness::decoders_survive_corruption` and
`robustness::engines_survive_corruption`, M8). No dependency: a xorshift64* PRNG in the test, `catch_unwind` around every call,
a per-input time limit (20 s debug, 5 s release).

## Sources read

Protocol facts only through `primarysource`; search hits only (sections not read in full):

- RFC 9846 §5.1 paragraph 3 (cite: `RFC 9846§5.1¶3`): implementations MUST verify that messages preceding a key change align with
  a record boundary. Basis of the known-defect row.
- RFC 9846 Appendix E paragraph 3 (cite: `RFC 9846§Appendix E¶3`): `legacy_record_version` MUST be ignored.
- RFC 5246 §E.1 paragraph 9 (cite: `RFC 5246§E.1¶9`, status OBSOLETE): a server accepts any {03,XX} record version in a
  ClientHello. Nothing found that says a TLS 1.2 client must ignore the minor octet of later plaintext records: the crate
  ignores it (unverified policy, owner decision if stricter checking is wanted).
- Not read: everything else; the sweeps assert crate-internal documented bounds, not protocol rules.

## What is swept

Decoders (seeds from the crate's encoders and the scripted servers): `wire::Reader`/`Writer`, `tls12_msg` decoders and the
ClientHello encoder, `HandshakeBuffer`, `tls13::MessageBuffer`, TLS and DTLS header parsers, `Tls12Receiver` (all 14 suites,
plaintext too), `Tls13Receiver` (3 suites), `DtlsReceiver` (replay: a datagram accepted twice, a window moving on a failed
record), `ReplayWindow`, `dtls_frag` (bounds after every fragment, fragment/reassemble round trip), `dtls_cookie`, `resume`
(NST, Ticket12, offered PSKs round trip, extreme clocks), `exporter`, `sigverify` (all 65 536 scheme codes, hostile keys),
`rsa`, `ecdsa` (DER strictness), `p256`/`p384` (a corrupted point is never accepted), `x25519` (low order points),
`bignum`, AEAD/KDF/CBC padding primitives.
Mutations: truncate at every length, flip every bit, 0x00/0xff at every octet, insert/delete an octet everywhere, 16 and 24 bit
windows forced to 0x0000/0xffff/0xffffff/0x8000, swapped words, duplicated ranges, appended octets, several-at-once, then random
strings of length 0..4096 and seed prefixes plus noise.

Engines (TLS 1.2 `Handshake` and `Client`, TLS 1.3 `Handshake` and `Client`): the valid flight is replayed from a script, then
each message is byte-mutated and the message list is mutated structurally (delete, duplicate, reorder, insert, stop early, append,
random sequences). Invariants: after an error every call errors and the engine is closed; at most one fatal alert; no
`Established`/`Complete`/`HandshakeComplete` after a failure; TLS 1.3 secrets are gone; no action after the alert; a corrupted
flight never reaches Established (the accepted prefix must equal the genuine flight; stream form modulo the record version octets);
the client queues no output after its first error. DTLS engine and servers: open rows (stubs).

## Sizes

Debug `cargo test`: spread sample, about 40 s wall for the engines (the longest). Release, or `TLSKIT_ROBUSTNESS=full`: every
position and 100 000 random inputs per entry point (about 95 s in release). No test is `#[ignore]`d for speed because
`tests/roadmap_rows.rs` allows an ignored test only as the first test of an open row.
Memory: bounded through public accessors; `unsafe` is forbidden so no counting allocator.

## Findings

1. `RsaPublicKey::verify_pss` panicked (debug: overflow; release: wrapped, then out of range index) for a huge `salt_len`
   (`hlen + salt_len + 2`). Fixed in `src/rsa.rs` line 258 with saturating adds (error, not panic). Not peer-reachable (the caller
   passes the salt length); regression in `public_key_code_survives_hostile_input`.
2. `tls13::Client` queues `Event::HandshakeComplete` in the call that fails because a partial handshake message is buffered at the
   final key change (`src/tls13_client.rs` `pump`: `SetReadKeys` sets `dead`, the following `Complete` action still pushes the event).
   Reproducer `client13_reports_complete_after_a_failed_key_change`, open row. One-line fix: skip `Action::Complete` when `self.dead`.
   Not fixed here (file owned by another agent).
3. Observations, not defects: `tls13::MessageBuffer::push` has no cap of its own (its `next_message` refuses a header over 256 KiB, the
   engines use the capped `HandshakeBuffer`); `Uint::mod_exp_secret` always runs the modulus width (about 26 s debug at 16 384 bits,
   caller-controlled); a HelloRequest (ignored, not hashed) may be smuggled anywhere in a TLS 1.2 flight by design.

## Mutation checks of the harness (each reverted)

- panic planted in `tls12_msg::decode_server_hello` for a 90 octet body: caught as `[append] PANIC ... on 90 octets`;
- `tls13::Handshake::fail` no longer clearing secrets: caught (`a failed engine still holds secrets`);
- `tls12::Handshake::guarded` no longer refusing a closed engine: caught (`6 alerts queued`);
- `tls13::Client::handle_input` no longer refusing after death: caught (`input accepted after a failure`);
- `verify_pss` fix reverted: caught by the sweep (overflow) before the explicit regression was added.
Self test `harness_catches_a_planted_panic` covers the sweep, the time limit and the fail-closed driver.

## Servers (branch `serverrobust`)

Files: `tests/robustness_servers.rs` (row `robustness_servers::servers_survive_corruption` and five more tests, M8),
`tests/record.rs` (the early data row, section below), one fix in `src/tls13_server.rs`. The stub
`robustness::servers_survive_corruption` in `tests/robustness.rs` was removed, not filled in place: the sweep needs its own
scripts and a second copy of the harness (a test binary cannot call another), and `tests/roadmap_rows.rs` refuses an
orphan `#[ignore]` stub, so the row's test cell now names `robustness_servers::servers_survive_corruption`. No other
line of `tests/robustness.rs` changed.

### What is swept

Scripts (valid client flights from the crate's own clients against the servers, over the message level engines, then
re-framed into records): TLS 1.2, four of them, ECDHE_ECDSA with X25519 (`0xc02b`), ECDHE_RSA with P-256 (`0xc030`,
SHA-384), ChaCha20 with P-384 (`0xcca8`) and the opt-in RSA key transport (`0x009c`, a real PKCS#1 decryption of every
mutated ClientKeyExchange); TLS 1.3, three, the plain handshake (`0x1301`, X25519), a HelloRetryRequest for another group
in compatibility mode with the client's ChangeCipherSpec (`0x1302`), a cookie round trip (`0x1303`). Signatures are
fake on both sides (the servers' `Signer` returns a constant, the client's Authenticator accepts): the Finished messages
cover the transcript, which holds the signature, and no ECDSA or RSA signing is paid for per mutation.
Mutations: the whole `mutate` family of `tests/robustness.rs` on every client message (message level engine, then
re-framed in valid records), on the whole octet stream (cut at a seeded split point, chunked 1/7/64 for the valid
stream), the structural list mutations (delete, duplicate, reorder, insert from a pool of hostile messages, stop early,
append), random event sequences, random byte strings and seed prefixes plus noise.
Invariants, checked by one generic driver (`drive`, over a `Conn` trait implemented for both `Server`s) and by the
message level drivers `run12` / `run13`: no panic; the 20 s (debug) / 5 s (release) limit per input; after the first
error every call errors, nothing is queued, no event, no application data, `close` sends nothing; at most one fatal
alert record in what the server sent (decoded with the scripted server keys); never established/complete after a
corrupted flight (the hashed messages accepted up to the Finished equal the genuine flight; stream form: the stream
starts with the genuine prefix modulo record versions and, for TLS 1.3, the optional compatibility ChangeCipherSpec);
TLS 1.3 secrets are gone after a failure.
Further tests: hostile lengths (handshake headers announcing 0xffffff, 0x7fffff and the limit, 16 KiB records until the
refusal: the octets consumed before it are at most the 2^18 limit plus two records, one fatal alert; record headers of
every type with lengths 0xffff, 0x8000, 0x4401, 0x4101, 0x4001 and undefined types: refused at the header, one alert,
no waiting for a body); random strings into every entry point (`ServerHandshake` and `Server` of both versions, fresh
and after the genuine ClientHello); random operation sequences on an established connection (garbage, headers,
application data, key updates, closure; once an input fails every later input fails); hostile configurations (random
suites, groups, extension lists with 70 000 octet bodies, chains, cookies, alpn, budgets of 0 and `usize::MAX`).

### Sizes

Debug `cargo test --test robustness_servers`: a spread sample (24 positions per mutation kind and message, 2000 random
inputs per entry point), about 35 s wall (the two engine sweeps run on their own threads; the longest test is
`servers_survive_corruption`). Release or `TLSKIT_ROBUSTNESS=full`: every position, 100 000 random inputs per entry point,
112 s in release. Both were run green.

### Findings

1. `tls13::Server` skipped records of rejected early data without applying the record length limit (RFC 9846 5.2, cite:
   `RFC 9846§5.2¶3`: "An endpoint that receives a record that exceeds this length MUST terminate the connection with a
   record_overflow alert"). With skipping active, a header announcing 0xffff made `skip_early_data` wait for up to 64 KiB of body
   and then discard it as undecryptable (or charge it to the budget) instead of ending the connection at the header, as the
   receiver does. Found by the early data test (`record::tls13_skip_rejected_early_data`, length 0x4101 and 0xffff), not by
   the sweep (the sweep's ClientHello does not offer `early_data`). Fixed in `skip_early_data`: a length over the limit
   (2^14 + 256 protected, 2^14 plain) is handed to the receiver, which refuses it at the header. Memory was bounded (65 540
   octets) and nothing was accepted wrongly; the defect was the missing alert and the wait.
2. Observation, not changed: `tls13_server::ServerHandshake::receive_alert(UserCanceled)` returns `Ok` also after the
   engine has failed (the alert is ignored by design, RFC 9846 6.1, and nothing changes). The `Server` wrapper refuses all
   input after a failure, so this is reachable only through the message level engine; the sweep's driver exempts
   `user_canceled` (and the message level ChangeCipherSpec no-op) from "input accepted after a failure".
3. Observation: the TLS 1.2 `Server` accepts and discards input after a `close_notify` was exchanged (`Ok(())`, "anything
   after a closure alert is ignored", RFC 5246 7.2.1 as the source comment says) while the message level engine refuses it; both
   are intended. Neither server ever failed an invariant otherwise: no panic, no second alert, no secret left, no
   handshake completed by a corrupted flight, in the debug sample or the full release sweep.

### Mutation checks of the harness on the servers (each reverted)

- panic planted in `tls12_server::ServerHandshake::handle_handshake` for a ClientKeyExchange over 40 octets: caught as `PANIC`;
- `tls12_server::Server::handle_input` returning `Ok` after a failure: caught (`failed server accepted input`);
- the TLS 1.2 Finished comparison disabled: caught (`a corrupted flight reached Established`);
- a second fatal alert record queued by `tls12_server::Server::fail`: caught (`2 fatal alert records sent`);
- `tls13_server::Server::handle_input` returning `Ok` after death: caught;
- `tls13_server::ServerHandshake::fail` no longer clearing the secrets: caught (`a failed engine still holds secrets`);
- the TLS 1.3 Finished comparison disabled: caught (`a corrupted flight completed the handshake`);
- all three handshake buffer limits of `record::HandshakeBuffer` removed: caught by the hostile lengths test; any one or
  two of them removed: not caught (equivalent: the others still bound the buffer; `push` total, `Some(len)` header and
  `next_message` header checks overlap by design);
- the TLS 1.2 receiver's plaintext length limit times 8: caught by the hostile record lengths.
`harness_catches_planted_defects` keeps five of these permanently, as wrappers around the real `tls12_server::Server`
(accepts after failure, second alert, output after failure, still up after failure, event after failure), plus the planted
panic sweep, the time limit, the prefix check and the message level reference check.

## Rejected early data (row `record::tls13_skip_rejected_early_data`)

Tests in `tests/record.rs`: `tls13_skip_rejected_early_data`, `tls13_skip_rejected_early_data_after_hello_retry_request`,
`tls13_rejected_early_data_is_not_skipped_without_the_offer`. The skipping is `tls13_server::Server::skip_early_data`
(the record layer joined to the engine); the client side is a key schedule written in the test from the primitives
(`common::tls13_peer`), so the client's Finished is genuine and the handshake completes.

### Sources read

- RFC 9846 4.3.10 paragraphs 7 to 17 (cite: `RFC 9846§4.3.10¶9`, status PROPOSED STANDARD, current; the rfc_info check was
  made): a server that ignores `early_data` "skips past early data by attempting to deprotect received records using the
  handshake traffic key, discarding records which fail deprotection (up to the configured max_early_data_size). Once a
  record is deprotected successfully, it is treated as the start of the client's second flight"; after a HelloRetryRequest
  it "skips all records with an external content type of application_data ... up to the configured max_early_data_size";
  a client MUST NOT include `early_data` in the follow-up ClientHello (¶9, second bullet); ¶14: without the 0-RTT keys the
  server "must instead use trial decryption (either with the 1-RTT handshake keys or by looking for a cleartext
  ClientHello in the case of a HelloRetryRequest)". Paragraph 15 (BadRecordMac for a failed 0-RTT record) applies to
  accepted early data only: not built (D5).
- RFC 9846 5.2 paragraph 3 (cite: `RFC 9846§5.2¶3`): the 2^14 + 256 limit and record_overflow.
- Not read: what the server does when the budget is exceeded. 4.3.10 only says "up to the configured
  max_early_data_size" and a search for an exceeded-budget rule found none (queries on max_early_data_size / unexpected_message
  / bad_record_mac returned nothing relevant). The crate's choice, a fatal `bad_record_mac` (the record could not be
  deprotected, 5.2), is pinned by the tests but is not an RFC requirement: unverified. Not read either: 4.7.1 (the
  meaning of `max_early_data_size` in a NewSessionTicket) and 8 (anti-replay), which concern acceptance.

### What the tests pin

Budget counted in whole record octets (header, payload, inner type, tag) and exact at the boundary (a budget of three
records skips three, one octet less fails the third; 0 fails the first; `usize::MAX` does not overflow); exceeding is
one fatal `bad_record_mac`, the last record sent, secrets gone, nothing accepted or sent afterwards, not even the genuine
Finished; delivery one octet at a time; the first record that deprotects ends the skipping, including a partial Finished
(an early record after it is fatal at once, whatever budget is left) and is never discarded (application data under the
handshake key before the Finished is `unexpected_message`); nothing is skipped after the Finished (a record under the
early key is fatal, with the handshake complete and application data flowing); nothing is skipped when `early_data` was
not offered; after a HelloRetryRequest every `application_data` record is dropped by outer type (plaintext keys), the
budget is one across the retry and the later trial decryption (fails at the first, second, third and fourth of four
records, and passes with a budget of four), ChangeCipherSpec and handshake records are neither skipped nor charged, a
second ClientHello with `early_data` is `illegal_parameter`; a length over 2^14 + 256 (2^14 in the clear) is
`record_overflow` at the header (the defect of finding 1), exactly 2^14 + 256 is skipped.

### Mutation checks (each reverted; the row's three tests, 120 s cap)

| mutant in `src/tls13_server.rs` | result |
|---|---|
| `left < total` to `left <= total` | caught (boundary) |
| header octets not charged to the budget | caught |
| a record that deprotects is skipped too (`_ => false` to `true`) | caught |
| budget re-armed at every message (`early_checked` ignored) | caught (the retry test) |
| skipping armed without the offer | caught (`..._without_the_offer`) |
| exceeding ends with `unexpected_message` | caught |
| plaintext phase (after the retry) not dropped | caught |
| non `application_data` records skipped too | caught (compatibility ChangeCipherSpec) |
| the length limit of finding 1 removed | caught |
| `stop_skipping` not called when the application keys arrive | survives: equivalent, the Finished that completes the handshake is a record that deprotects and has already ended the skipping; the call is defence in depth |

# Server hardening, 2026-12-12

The TLS 1.3 server, the TLS 1.2 server and the `tls::Server` front end were each reviewed against an attacker who
controls every received octet, so that an SMTP server could offer `STARTTLS` with them. One review by a model; not an
external audit. Not covered: timing and other side channels, the primitives, sustained fuzzing, other TLS stacks as
peers. Use an ECDSA certificate: RSA private operations here have no blinding.

## TLS 1.2 and the front end

## TLS 1.2 server and tls::Server front end: hostile-network review

One review by a model on the server-hardening worktree. Not an external audit.

### Checked

- Front end (`src/tls.rs`): `decide_engine`, `read_hello_versions`, buffering before the decision, the hand-over to
  an engine, refusal alerts, the failed-random-source path, events, `take_output`, `close`, `is_closed`.
- Engine (`src/tls12_server.rs`): ClientHello and extension parsing, selection, the flight and signing,
  ClientKeyExchange (ECDHE; RSA key transport read but off), ChangeCipherSpec and Finished state rules, alerts,
  close, failure and `forget`, the record adapter (`Server::handle_input`, `on_record`, `apply`, `fail`).
- Record layer, read only: `Tls12Receiver::read`, `HandshakeBuffer`, `Tls12Sender::write`.
- `src/tls12_server_resume.rs`: read; resumption is off by default and off for the SMTP use. Nothing changed. Its
  behaviour under attack with resumption ON was not tested here (cache eviction by repeated full handshakes, ticket
  replay).

### Found and fixed (each failed first in tests/server_hardening12.rs)

1. High: `decide_engine` (src/tls.rs) accepted zero-length handshake records and buffered them without bound, and
   re-scanned the whole buffer at every delivery (quadratic CPU). Reachable before anything is negotiated.
2. High: same function, even with non-empty records: rescan of everything at each call (30 kB hello in one-octet
   records, 60-octet deliveries: 1.65 s against 27 ms in debug).
3. Medium: `parse_client_hello` duplicate check was a linear list: 16000 extensions took about 380 ms per 64 kB hello
   in a debug build against 3 ms. Now a `BTreeSet`.
4. Medium: `Server::handle_input` drained the input once per record (quadratic in the size of one call).
5. Medium: unlimited renegotiation ClientHellos, each answered with an encrypted `no_renegotiation` alert; a 16 kB
   record holds 4096 of them. Now one warning, then fatal (TLS only; DTLS unchanged).
6. Low: the front end did not apply the 2^14 record limit while reading the first hello.
7. Low: `server_name` accepted any UTF-8 (CR, LF, NUL, escape) and handed it to the application.
8. Low, read in code, no test (not observable through the API without an allocator hook): the transcript, holding the
   client's hello, stayed allocated for the life of the connection. Now dropped once established.

Fixes 3, 7 and 8 are in the engine that `dtls_server` shares, so they apply to DTLS 1.2 too. Fixes 1, 2 and 6 are in the
front end and apply to the TLS 1.3 path as well. No shared record-layer or lib.rs file changed.

### Nothing found

Panics (indexing and arithmetic on peer input go through `Reader` or are length-guarded; a one-octet damage sweep of a
first flight did not panic, which is not a fuzzing campaign); early ChangeCipherSpec; plaintext application data;
handshake data spanning the key change (`reject_interleaving`, `require_aligned`); signing repeated on one connection
(once per connection); version selection and the TLS 1.3 downgrade sentinel and FALLBACK_SCSV (read, existing tests);
records after close_notify.

### Left, for an internet deployment

- No timeouts and no connection limits: the caller must bound handshake time, idle time and concurrent connections. A
  client can hold a connection for ever with ignored warning alerts or an unfinished hello.
- Each input byte can cost an event (an empty application data record is delivered as an empty
  `Event::ApplicationData`); warning alerts are not counted. Cost is linear; poll events after every input.
- `send_application_data` and unread output are bounded only by the caller.
- Memory per unauthenticated connection: up to about 128 kB of first hello (about 770 kB of buffered records if cut
  into one-octet records), and up to 256 kB (`DEFAULT_HANDSHAKE_LIMIT`) per later handshake message.
- Record-layer ciphers of the adapter are wiped when the `Server` is dropped, not at the moment of failure: drop
  failed connections.
- After `Server::close`, application data still in flight from the client is answered with a fatal
  unexpected_message.
- `HandshakeBuffer::next_message` (src/record.rs, shared, not changed) copies the rest of the buffer per message; with
  fix 5 a peer can no longer get more than a few messages processed per record.
- Extended master secret is required by default: a client without it (old mail software) fails the handshake.
- Side channels: not assessed. Signing is the caller's `Signer`; `src/rsa.rs` documents that it has no blinding, so an
  RSA certificate signed with the crate's signer is open to whatever timing the bignum code leaks. Prefer an ECDSA key.
  No statement about the compiler, caches, power or faults.

### Shared file and checks

- `tests/path_map.tsv`: added `server_hardening12` to the module rows it names (tests/path_map_sync.rs requires it).
  `server_hardening13` still has to be added the same way by its owner or at merge.
- `cargo test --workspace --no-fail-fast`: the only failing target was path_map_sync (new test files not listed; after
  the edit above only server_hardening13 is missing). `cargo fmt --all --check` and
  `cargo clippy --workspace --all-targets -- -D warnings`: clean for the library and server_hardening12; at the time of
  the run they reported findings only in tests/server_hardening13.rs.
- The timing tests compare two ways of doing the same work, with an absolute slack; they were run in debug only.

## TLS 1.3

## TLS 1.3 server hardening notes (13)

Scope: `src/tls13_server.rs`, `src/tls13_server_resume.rs` (skimmed; not reachable with resumption off),
`src/record_tls13.rs`, `src/record.rs` (`HandshakeBuffer`), `parse_extensions` in `src/tls13_msg.rs`, and the
`tls::Server` front end in `src/tls.rs`. Deployment assumed: SMTP, resumption and 0-RTT off, no client
authentication, one certificate. RFC 9846 sections read through `rfc_read`: 4.7.3, 5, 5.1, 6 (first part), 6.1.

### Fixed (each with a test in tests/server_hardening13.rs that failed before)

* Medium: one queued `KeyUpdate` per requested `KeyUpdate`, so output grew with peer input when the caller did not
  write. `tls13_server::Server` now owes one answer and writes it before application data or at `take_output`. The
  message-level `ServerHandshake` still answers at once (its caller owns the queue).
* Medium (CPU): quadratic work per octet. Extension duplicate check (`tls13_msg.rs`, shared with the client and DTLS),
  key share checks and second-ClientHello comparison (`tls13_server.rs`), record-by-record `drain` of the input
  buffer. Measured in the test build: 160 to 340 ms for one hello of about 64 KiB; 105 ms for 480 KiB of records.
* Low: `KeyUpdate` answers, tickets and error alerts were written after `close_notify`.
* Low: octets after a Finished in the same record still produced `HandshakeComplete` and tickets on a dead
  connection; octets after a ClientHello still produced the flight before the alert.
* Low (by reading, no test): the early-data probe copy of the client handshake secret is now wiped on abort.
* High, shared front end: empty handshake records grew `tls::Server`'s buffer without bound. The fix in `src/tls.rs`
  was made by the TLS 1.2 audit (found there independently and here); this audit only adds tests.

### Checked, nothing found

Panics (indexing and arithmetic in ClientHello, record, alert and KeyUpdate paths; `tests/robustness_servers.rs`
and `fuzz_sweep.rs` also cover them); message order (renegotiation, post-handshake Certificate/Finished, KeyUpdate
before Finished are `unexpected_message`); plaintext after keys; records after `close_notify` or a fatal alert;
downgrade (1.3 only; sentinel randoms refused); the record size limits; wiping of engine secrets on failure.

### Left

* No timeouts, rate limits or connection limits (sans-I/O): the caller must set them.
* Unlimited change_cipher_spec (required by RFC 9846 5), `user_canceled`, empty application data and `KeyUpdate`
  records: cost is proportional to what the peer sends.
* `HandshakeBuffer` allows 256 KiB per connection (`record.rs` DEFAULT_HANDSHAKE_LIMIT) and the ClientHello's
  extensions are kept for the life of the connection.
* A client that offers `early_data` costs up to about 3,300 trial decryptions with fresh keys (16 KiB budget,
  `skip_early_data`); `max_skipped_early_data` lowers it.
* RSA has no blinding (`rsa.rs` module header). Prefer an ECDSA certificate; see `docs/notes/constant-time.md`.
* The "test peer" wording and D3 are unchanged: the owner decides.

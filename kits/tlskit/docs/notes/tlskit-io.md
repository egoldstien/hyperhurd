# tlskit-io: entropy, clock and blocking drivers (branch `workspace`)

Crate `tlskit-io/` (std, depends on `tlskit` by path, no third-party dependency). `src/os.rs` is the only `unsafe` in the
workspace (owner decision 2026-12-04; `docs/notes/workspace.md`).

## Sources read (2026-12-04, official documentation through WebFetch; no `primarysource` document: no protocol fact is used)

- `BCryptGenRandom` (Microsoft Learn, `learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom`):
  `NTSTATUS BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG)`, `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is `0x00000002` and
  needs `hAlgorithm` NULL, `STATUS_SUCCESS` on success, `Bcrypt.lib` / `Bcrypt.dll`, minimum Windows Vista (the flag needs
  SP2 there). The page says "a status code"; that a failure is a negative `NTSTATUS` is the NTSTATUS convention (severity
  bits), not stated on that page: **unverified** here, and it is what `status < 0` relies on.
- `getrandom(2)` (man7.org): `ssize_t getrandom(void *buf, size_t size, unsigned int flags)`; flags `GRND_RANDOM`,
  `GRND_NONBLOCK`; returns the count copied, possibly short; `EINTR`, `ENOSYS` (kernel lacks the call), `EAGAIN`; up to 256
  octets are never short or interrupted once the pool is initialised; wrapper in glibc since 2.25 (kernel 3.17).
- `getentropy(3)` (the FreeBSD manual page, `man.freebsd.org`): `int getentropy(void *buf, size_t buflen)`, at most 256, 0 on
  success; OpenBSD 5.6, FreeBSD 12.0. The page does not document `arc4random_buf`, which is why it is not used.
- **Not read:** the Apple `getentropy` page, the NetBSD and DragonFly pages (their targets are in the cfg list on the
  strength of the FreeBSD page and the call's name: **unverified**); the Linux `ENOSYS` to `ErrorKind::Unsupported`
  mapping is from `std`'s documented error-kind decoding, not re-read here.

## Decisions

- `os::fill_random(&mut [u8]) -> Result<(), tls::RandomError>`: Windows `BCryptGenRandom` in chunks of at most 1 GiB (the
  length is a `ULONG`); Linux `getrandom` flags 0 in chunks of 256 octets, `EINTR` retried, a short count taken and asked
  again, a zero count a failure, `ENOSYS` falling back to reading `/dev/urandom` through `std::fs`; `getentropy` in chunks
  of 256 on Apple, FreeBSD, OpenBSD, NetBSD and DragonFly; any other target returns an error (fail closed, not a compile
  error). The declarations are by hand (`unsafe extern`, edition 2024), no `libc`. `os.rs` is 139 lines including the
  documentation; each `unsafe` block has a SAFETY comment. Failing calls cannot be provoked in a test, so the error paths
  are reviewed, not tested.
- The glibc symbol `getrandom` needs glibc 2.25 or later (or musl); an older glibc fails at link time, not at run time.
- `random`: `OsRandom` (`tls::Random`), `boxed()`, `fail_closed()` (the `FailClosedRandom` and `RandomFailure` pair for the
  TLS 1.2 and DTLS engines), `client_inputs` and `server_inputs` (through `from_random`).
- `clock::MonotonicClock`: `Instant` based, `now_ms()` since creation, `Copy`. Create it before the engine and hand the same
  clock to the driver so both count from one origin (the DTLS client takes its start time).
- `engine`: two small traits, `StreamEngine` (TLS over a stream) and `DatagramEngine` (DTLS), implemented directly for
  `tls::Client`, `tls13::Client`, `tls12::Client`, `tls13_server::Server`, `tls12_server::Server` and `dtls::Client`,
  `dtls_server::Server`; every engine reports `tls::Event` (`tls12::Event::Closed` is `PeerClosed`, `dtls::Event::Alert` is
  `AlertReceived`). The test-peer servers have no `transport_closed`, so the driver itself queues `TruncatedClose` for an
  end of stream without `close_notify`.
- `tcp::TcpDriver`: blocking reads with the time left as the read timeout, writes bounded by the same deadline (30 s for `send` and `close`, which take none; after a write times out nothing more is written), `TCP_NODELAY`. A
  reset or an abort on read is treated as the end of the stream (a truncation), not an I/O error. On an engine error the
  alert the engine queued is written before the error is returned; an alert received is reported as
  `DriveError::AlertReceived` and not as `Tls`.
- `udp::UdpDriver`: a connected socket only (`new` refuses an unconnected one); the read timeout is the time to
  `next_deadline` or to the caller's deadline (never zero: `std` refuses it), `handle_timeout` is called when the deadline
  has passed. ICMP-induced `ConnectionReset` and `ConnectionRefused` are ignored (UDP is unreliable); the retransmission
  budget of the engine or the caller's timeout ends an unanswered handshake.
- `DriveError`: `Io`, `Tls`, `Timeout`, `AlertReceived`, `Truncated`, `Closed`, `AuthenticationNeeded` (resolve the deferred
  verdict on `engine_mut()` and call again).
- Not done: a server accept loop, TLS 1.3 early data, a driver for the `tls::Client` resumption API, `Send` clients (the
  front end holds an `Rc`, so it stays on its thread; the tests build each engine on the thread that uses it).

## Tests (`tlskit-io/tests/`)

`entropy.rs` (7), `clock.rs` (2), `tcp.rs` (12), `udp.rs` (6): the crate's own clients against its own test-peer servers
(a fixed throwaway P-256 key, an opaque chain, an Authenticator that accepts or rejects as told) on 127.0.0.1; the DTLS
path goes through a relay thread that drops chosen datagrams. **No third-party peer**: this shows the drivers and engines
agree, not interoperability. The entropy tests are sanity checks (non-zero, two calls differ, every octet written over
sizes around 256 and 1 MiB, guards intact), **not statistical tests**. Only the Windows implementation was run; the Linux
module was type-checked with `cargo check --target x86_64-unknown-linux-gnu` (no link, no run); the Apple and BSD module
was not compiled at all.

## Mutation checks (2026-12-04; one mutant at a time, `CARGO_TARGET_DIR=D:/temp/claude/mut-target`, 120 s cap)

| Mutant | Caught by |
|---|---|
| `os`: the system call skipped | five `entropy` tests |
| `os`: flag 2 changed to 0 | six `entropy` tests |
| `os`: the last octet of a chunk left unfilled | `every_octet_of_every_size_is_filled_and_nothing_beyond` (a first version of that test missed it and was rewritten: it ORs twelve fills of a zeroed buffer) |
| `os`: chunks of 300 octets, 2000 at most | the same test |
| `OsRandom::fill` does nothing | three `entropy` tests |
| `client_inputs` ignores the compatibility flag | `inputs_are_fresh_for_each_connection` |
| `now_ms` counts seconds | `the_clock_counts_milliseconds` |
| `tcp`: alert not flushed on an engine error | `a_rejected_server_gets_the_alert_before_the_error` |
| `tcp`: no read timeout | both timeout tests |
| `tcp`: no driver-made `TruncatedClose` | `a_server_engine_sees_a_truncation_too` |
| `tcp`: a reset is an I/O error | `a_stream_that_ends_during_the_handshake_is_a_truncation` |
| `tcp`: `peer_closed` never set | four echo tests (after the added "no truncation after `close_notify`" assertion; before it, the mutant survived) |
| `tcp`: `transport_closed` not called | `eof_without_close_notify_is_a_truncation_tls13` (after the added "send after truncation fails" assertion; before it, the mutant survived because the driver's own event hid it) |
| `tcp`: `send` does not flush | both truncation tests |
| `tcp`: `close` does not flush | four echo tests |
| `tcp`: received alert reported as `Tls` | `a_rejected_server_gets_the_alert_before_the_error` |
| `udp`: `handle_timeout` never called | three `udp` tests |
| `udp`: wait not bounded by `next_deadline` | the loss test and the budget test |
| `udp`: caller's deadline ignored | `an_unanswered_handshake_times_out_at_the_callers_deadline` |
| `udp`: alert not flushed on an engine error | `a_rejected_server_gets_the_dtls_alert_before_the_error` |
| `udp`: `dtls::Event::Alert` mapped to `AlertSent` | the same test |
| `engine`: `tls12::Event::Closed` mapped to `TruncatedClose` | both TLS 1.2 echo tests |
| `engine`: `tls13` `TruncatedClose` mapped to `PeerClosed` | two truncation tests |

Not mutated: the Linux and BSD system-call modules (not run here), the `Interrupted` retry loops, the ICMP-ignore arms,
`DriveError`'s `Display`.

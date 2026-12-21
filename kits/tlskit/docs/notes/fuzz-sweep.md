# Fuzz-style sweeps

File: `tests/fuzz_sweep.rs` (ROADMAP M8b). No dependency and no clock: one xorshift64* generator per target, seeded from
the target name (FNV-1a), so every run is the same run. Complements `tests/robustness.rs`, which mutates every position
systematically and drives the engines through state sweeps; this file adds a randomised generator, multi-step mutations
and the length-field overwrites (0, 1, 0xff, 0xffff, 0xffffff).

## What each target gets

For each seed message: the valid message, every truncation (strided past 400 octets), `cases()` mutations of 1 to 4
steps (bit flip, replace, insert, delete, length overwrite, duplicate a range, insert a run), `cases()/2` buffers of
random garbage behind a random prefix of the seed, and `cases()` pure random buffers of 0 to 300 octets.
`cases()` is 1000 in a debug build, 12 000 in release, `TLSKIT_FUZZ_CASES=<n>` overrides it. Each call runs under
`catch_unwind` and a 5 s limit checked on return (a true hang cannot be interrupted from inside a test; the harness
timeout would then stop the run). A failure prints target, PRNG seed, case index, mutation kind and the input in hex.

## Targets

`wire::Reader`/`Writer`; ECDSA `parse_der`/`encode_der`/`verify_der`/`verify` (P-256, P-384); `tls12_msg` decoders and
`split_handshake`; `HandshakeBuffer` and `tls13::MessageBuffer`; `Tls12Receiver` (all 14 suites, plus plaintext),
`Tls13Receiver` (3 suites, protected and plaintext), `DtlsReceiver`; `dtls_frag` (`Fragment`, `Reassembler`,
`fragment_message`); `dtls_cookie` (`HelloVerifyRequest`, `CookieExchange`, `ClientHelloFields`, `CookieGenerator`); RSA
`verify_pkcs1_v15`, `verify_pss`, `decrypt_pkcs1_v15(_fixed)`; `sigverify::verify` with hostile key material (RSA moduli
and exponents and EC points carved from the input); `resume` decoders (`NewSessionTicket`, `Ticket12`,
`decode_offered_psks`); the TLS 1.2 and TLS 1.3 server ClientHello paths, and the TLS 1.2 and TLS 1.3 client fed one
hostile server flight message behind the valid messages before it.

Asserted beyond "no panic": parsed DER re-encodes to the same octets; only the genuine signature verifies (DER, PKCS#1,
PSS, `sigverify`); a parsed DTLS fragment re-encodes to its octets and fragment/reassemble round-trips; receivers stay
failed after an error and respect the record size bounds; a replayed datagram is accepted once; reassembly buffers
respect their limits; an engine error leaves the TLS 1.3 engines failed and no connected handshake from a corrupted
Finished.

## Skipped

- `auth`: no public decode API (it holds the `Authenticator` trait and the scheme code points; `sigverify` is covered).
- `exporter`, `dtls_timer`, `tls` facade, `tls13::Client`/`Server` record engines: no new parser of their own beyond what
  the covered receivers and handshake engines reach; `tests/robustness.rs` and `tests/robustness_servers.rs` sweep the
  record-driven engines.
- Certificates: the crate parses no X.509.

## Mutation checks (2026-12-04)

Each mutation was applied to the source, the sweep run in release (`cargo test --release --test fuzz_sweep`), then
reverted with `git checkout`.

| Mutation | Result |
|---|---|
| `wire::Reader::take`: bound check `self.buf.len() < n` weakened to `self.buf.len() + 1 < n` | 9 of 18 tests fail on the first truncation (`mid > len` panic in `split_at`), with the case and the input in hex |
| `ecdsa::*::parse_der`: the `body.len() < der[1]` truncation check disabled | both DER tests fail (`parse_der accepted a non-canonical encoding`, found at cases 147 and 4935) |
| `dtls_frag::Reassembler::accept`: the `end > length` check disabled | survives. `Fragment::parse_next` already refuses a fragment that runs past its length, so the public API cannot deliver such a fragment; the check is defence in depth, an equivalent mutant through the public API |

## Findings

No panic, no hang and no failed assertion in the default run (debug, 1000 cases), the release run (12 000 cases) or the
mutation-free tree. Time per call stays far below the limit.

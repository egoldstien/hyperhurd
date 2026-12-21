# tlskit: TLS and DTLS, built from the specifications

Status (2026-12-04): **the clients are built, including the DTLS 1.2 client; the servers are TLS test peers only.** The TLS 1.3 and TLS 1.2 clients, their front end
(`tls`), the record layer, resumption, the exporter, the signature helper and the TLS 1.3 and TLS 1.2 server test peers
are built and tested. The DTLS 1.2 client engine is built on its parts; the DTLS server is not. `ROADMAP.md` is the authority
on what is built; the Ladder section below says where each rung stands, and `README.md` and `docs/layout.md` list the
modules.

## The idea

A native, sans-I/O TLS and DTLS library for the portfolio. It exists because `rdpkit` needs a secure channel for RDP
over TLS (TLS 1.2 and 1.3) and for a DTLS datagram transport, and the nearest project, `tlswire`, is Python, QUIC-only
(no record layer, no TLS 1.2, no server role) and leans on a third-party package, so a Rust crate cannot use it.
`tlswire` informs the design and its RFC 8448 vectors carry over; no code is shared.

**Owner rules (2026-12-04):** first-party code only, no third-party dependency of any kind, not even a dev-dependency;
everything is built in the portfolio from the authoritative specifications (`PORTFOLIO.md`, the self-sufficiency
principle). `unsafe` is forbidden. Keys and credentials never appear in logs, `Debug` or errors.

## Design

**Sans-I/O.** An engine is a state machine. The caller feeds it received octets (`read_*`), takes the octets to send
(`write_*`), tells it the time, and gives it randomness. Nothing in the core opens a socket, reads a clock or draws
entropy; a test supplies fixed randomness and gets byte-identical output, which is how the RFC 8448 traces are
reproduced.

**Layers.** Primitives (hashes, MACs, KDFs, ciphers, big integers, curves, verify-only RSA and ECDSA) sit under the
record layer (TLS 1.2, TLS 1.3 and DTLS 1.2 records, with epochs and a replay window for DTLS), which sits under the
handshake engines (`tls12`, `tls13`, `dtls`), with `resume`, `exporter` and `auth` beside them. The module map is in
`docs/layout.md`.

**Trust is the caller's.** The engine hands an `Authenticator` the certificate chain as opaque octets together with the
signature scheme, the signed content and the signature, and gets accept or reject (with the alert to send). The engines
parse no X.509 and do not verify a certificate's signature; the caller does, with whatever X.509 library it has
(`rdpkit` has one), and may use this crate's `rsa` and `ecdsa` verify primitives for the check. This is the model
`tlswire` and `rdpkit`'s `X509Trust` already use. An engine never proceeds to application data after a reject.
Since 2026-12-13 (D27) the optional feature `pki`, off by default, gives the caller a ready-made `Authenticator` that
pins a certificate's public key (`spki`, `pin`); it validates no path.

**Scope of the first ladder.**

- TLS 1.3 client (RFC 9846, which obsoletes RFC 8446 on 2026-07; both are read through `primarysource`).
- TLS 1.2 client with ECDHE and AEAD suites. RFC 9846 states it obsoletes RFC 5246 but defines no TLS 1.2 handshake
  text of its own, so the TLS 1.2 wire layouts remain those of RFC 5246 (marked obsolete by the tool), with RFC 9846
  appendix D for the renaming and the extended main secret.
- DTLS 1.2 client (RFC 6347) first; DTLS 1.0 (RFC 4347) only if a live peer needs it; DTLS 1.3 (RFC 9147) later (`ROADMAP.md` D4).
- Session resumption, the keying material exporter, and the typed `Alert`.
- Server roles after the clients, first as the test peer for the loopback rows.
- **Not built by default:** finite-field Diffie-Hellman for TLS 1.2 (never; RFC 10015 deprecates it) and RSA key transport (refused unless the caller sets an explicit flag; D9),
  renegotiation, compression, 0-RTT (D5), TLS 1.0 and 1.1 (RFC 8996), any X.509 parsing (the `pki` feature of D27 excepted), any I/O. (Client certificates were
  built on 2026-12-05 with caller-supplied credentials: `docs/notes/clientauth.md`.)

**RSA encryption.** RSAES-OAEP does not belong here. RSAES-PKCS1-v1_5 exists only for the flagged TLS 1.2 RSA key
exchange (D9, refused by default; RFC 10015 deprecates it): the client *encrypts* the pre-master secret, and the TLS 1.2
test-peer server decrypts it with the fixed-length form that substitutes a fallback on every defect, behind the same
flag. TLS 1.3 has no RSA key transport, and RDP Standard Security's RSA is a different mechanism that
`rdpkit::security` already carries. Otherwise the `rsa` module is verify-only (PKCS#1 v1.5 and PSS).

**Suites and groups, first ladder.** TLS 1.3: TLS_AES_128_GCM_SHA256 first, then TLS_AES_256_GCM_SHA384 and
TLS_CHACHA20_POLY1305_SHA256; groups x25519, secp256r1, secp384r1. TLS 1.2: ECDHE with ECDSA or RSA authentication and
AES-GCM or ChaCha20-Poly1305 (RFC 5288, 5289, 7905); the CBC-HMAC suites are built and opt-in (`Config::with_cbc_suites`, D2).

## Ladder

The ladder is the milestone order of `ROADMAP.md`; each rung is a group of issue-ready rows with written dependencies.
The state below is as of this revision; the rows are the authority.

1. **M0 Spine** (done): matrix, sources, layout, `Error`, `Alert`, CI.
2. **M1 Primitives** (done): hashes, HMAC, HKDF, PRF, AES, GCM, ChaCha20-Poly1305, constant-time helpers, bignum, RSA
   verify, X25519, P-256, P-384, ECDSA verify; each against the published vectors, with a second reading of derived
   constants and the Wycheproof vectors. One row is open: the constant-time evidence for secret bignum operations
   (`bignum::secret_operations_are_constant_time`).
3. **M2 Record layer and Authenticator** (merged, one row open): TLS 1.2 and 1.3 records, KeyUpdate, DTLS 1.2 epochs
   and replay window, the `Authenticator` trait, and (M2b) the `sigverify` helper. Open: skipping rejected early data at
   a TLS 1.3 server, and `auth::rejection_aborts_with_the_right_alert` (its TLS 1.2 and TLS 1.3 halves are `[ok]` in M3
   and M4).
4. **M3 TLS 1.2 client** and **M4 TLS 1.3 client** (merged): both over the record layer, the RFC 8448 traces reproduced
   byte for byte, HelloRetryRequest, KeyUpdate, CBC-HMAC opt-in.
5. **M5 DTLS 1.2 client** (merged): the handshake framing and reassembly (`dtls_frag`), the cookie exchange
   (`dtls_cookie`), the retransmission timer (`dtls_timer`) and the client engine `dtls` (datagram limit, retransmission
   by deadline, DTLS alerts; DTLS 1.0 and 1.3 are not offered). AEAD ECDHE suites only; no DTLS resumption.
6. **M6 Exporter and resumption** (merged): the exporter and channel bindings, TLS 1.3 PSK resumption and TLS 1.2
   abbreviated handshakes, the session store.
7. **M7 Server roles and the loopback suite** (TLS servers and TLS loopback merged; DTLS server and loopback open): `tls13_server` and
   `tls12_server` exist with server-side resumption (`tls13_server_resume`, `tls12_server_resume`) and the TLS 1.3 and
   TLS 1.2 loopback rows are built (`tests/loopback.rs`). Open: the DTLS 1.2 server and its loopback across a lossy channel.
8. **M8 Hardening** (partly done): the decoder and engine mutation sweeps for the clients, the redaction check
   (`tests/noleak.rs`) and the second readers are done. Open: sweeps of the DTLS client and the server engines, and the
   written side-channel review (decision D6).
9. **M9 Consumer needs (`rdpkit`)** (mostly done, `docs/integration.md`): the front end `tls`, the policy value, the
   extended main secret setting, deferred verdicts, one record per write, the final flight as one buffer, truncation
   and alert events, the failing random source. Open: per-connection resumption switch-off in the front end, and the
   three DTLS rows (a 1132-octet datagram limit, caller timer settings, datagram-shaped output), which the DTLS client
   now has to be shown to meet.

10. **M11 CLI and tools** (started 2026-12-04, owner decision): the repository is a Cargo workspace. `tlskit-io` (OS
    entropy in the one `unsafe` module, a monotonic clock, blocking TCP and UDP drivers) is built; `tlskit-pki` (an adapter over pemkit and x509kit, see `docs/notes/tlskit-pki.md`) and
    `tlskit-cli` (connect, listen, dtls, probe, inspect, keylog, pin trust, `--insecure`, exit codes, JSON output) are
    placeholders with open rows. See `docs/notes/workspace.md`.

What remains, in order: the DTLS 1.2 server, then the loopback rows, then the M8 and M9 leftovers that depend on them. The two decisions still
owner-held are D6 (how much side-channel assurance beyond review) and D3 (whether the server roles become supported
API or stay test peers).

## Test strategy

- **Specification vectors:** FIPS and NIST examples, the RFC 4231, 2202, 5869, 7748 and 8439 vectors, each cited by
  section in `docs/sources.md`.
- **RFC 8448 traces:** the TLS 1.3 handshake traces with their private inputs reproduce every octet and intermediate
  secret (rows in `tests/traces.rs`).
- **Loopback:** the crate's own client and server roles complete handshakes over in-memory queues, DTLS across a
  simulated lossy, reordering channel (`tests/loopback.rs`).
- **Mutation sweeps:** every decoder and engine, fed truncated and bit-flipped transcripts, fails closed without a
  panic or an unbounded allocation, in the manner of `rdpkit`'s `tests/robustness.rs`.
- **No third-party peer.** There is no OpenSSL, rustls or Schannel in the dev set, and none can be added. The crate
  proves agreement with the specifications and with itself, not interoperability with a deployed server; a capture
  from a real peer is an owner-run lab step and would be recorded as a vector with its provenance.
- **Break it once:** per `AGENTS.md`, each test is shown to fail when the behaviour is broken.

## Non-goals

In the core crate: I/O, sockets, a certificate parser (but for reading the public key, behind `pki`, D27) or a path
validator, private-key loading, OCSP and CRL processing, a certificate store, a CLI, QUIC (`tlswire` explores it), TLS
before 1.2, and any dependency other than `cryptokit` and, behind `pki`, `x509kit`. Since 2026-12-04 the I/O, the clock, the operating-system entropy, the DER
codecs and the command line exist as first-party member crates of the workspace (M11), never in the core.

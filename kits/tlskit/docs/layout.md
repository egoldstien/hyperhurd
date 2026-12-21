# Crate layout

A Cargo workspace whose root package is the core crate `tlskit`: `Cargo.toml`, `src/lib.rs`, `tests/`, `docs/` stay at the
root, so every path in `ROADMAP.md`, the notes and the tests is unchanged. The `[workspace]` section of the root manifest
lists the first-party member crates; there is no third-party dependency anywhere (`docs/notes/workspace.md`).

The cryptographic primitives are `cryptokit`'s (2026-12-12). `src/lib.rs` re-exports its modules under the names they
had here, and `cbc` and `hkdf` keep only what is TLS's. A new primitive is written there, not here; the module table
below still lists every name a user of this crate sees.

| Member | Directory | What it is | `std`? | `unsafe`? |
|---|---|---|---|---|
| `tlskit` | `.` (root: `src/`, `tests/`) | the sans-I/O core described below | no (`no_std` + `alloc`) | forbidden |
| `tlskit-io` | `tlskit-io/` | operating-system entropy (`os`), `clock`, blocking TCP and UDP drivers; depends on `tlskit` by path (`docs/notes/tlskit-io.md`) | yes | only in `src/os.rs` |
| `tlskit-pki` | `tlskit-pki/` | the thin adapter over the first-party `pemkit` and `x509kit`: private keys into tlskit's key types, certificate keys and SHA-256 pins (the core's `spki` and `pin`, re-exported) and a display-only certificate summary; sibling path dependencies on `pemkit` and `x509kit` only (`berkit` is reached through them and is not named; `docs/notes/tlskit-pki.md`); not a validator | yes | forbidden |
| `tlskit-cli` | `tlskit-cli/` | the `tlskit` command line (`connect`, `listen`, `dtls`, `probe`, `inspect`, `cert`) as a library plus the binary; depends on `tlskit`, `tlskit-io` and `tlskit-pki` by path (`docs/notes/cli.md`) | yes | forbidden |

Members keep their own `src/` and `tests/`; their tests are named in `ROADMAP.md` as `tlskit-io/tests/<module>::name`
(`tests/roadmap_rows.rs`). The rest of this file describes the core.

- Library code lives under `src/`, one flat module per file. `lib.rs` holds the crate documentation (the layering and
  the module map), the module declarations and the re-exports; no code beyond `name()` (and a `cfg(doctest)` item that compiles the
  examples of `docs/usage.md`).
- Integration tests live in `tests/`, one file per module with the same name, and use only the public API. Unit tests
  sit beside the code in `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[workspace.lints]`, inherited by `[lints] workspace = true`; `tlskit-io` repeats
  the table with `unsafe_code = "deny"`), not with `#![...]` attributes scattered in files.
- `ROADMAP.md` is the obligation matrix, `docs/sources.md` the specification spine, `docs/notes/<module>.md` the
  per-module reading record.

## Modules

Every `pub mod` of `src/lib.rs` is in the table (`tests/docs_sync.rs` fails when one is missing, and likewise when a
`docs/notes` file is not listed below). A few files are private modules of a public one and have no row of their own:
`mont`, `weier`, `record_tls12`, `record_tls13`, `record_dtls`, `dtls13_keys`, `dtls13_flight`, `dtls13_handshake`, `dtls13_auth`, `record_tls10`, `tls10_msg`, `tls12_events`, `tls12_cbc`, `tls13_client`,
`tls13_keys`, `tls13_msg`, `tls13_resume`, and `tls12_resume` (a child module of `tls12`).
`mont`, `weier`, `record_tls12`, `record_tls13`, `record_dtls`, `dtls13_keys`, `dtls13_flight`, `dtls13_handshake`, `record_tls10`, `tls10_msg`, `tls12_events`, `tls12_cbc`, `tls13_client`,
`tls13_kem` (the ML-KEM and hybrid key exchange halves), `tls13_keys`, `tls13_msg`, `tls13_resume`, and `tls12_resume` (a child module of `tls12`).

| Layer | Modules |
|---|---|
| Hashes and MACs | `hash`, `sha1`, `sha2`, `sha3` (FIPS 202: SHA3-224 to SHA3-512, SHAKE128, SHAKE256), `hmac`, `hkdf`, `prf`, `md5` (TLS 1.0 and 1.1 only, RFC 1321) |
| Symmetric ciphers | `aes`, `cbc`, `gcm`, `chacha`, `aead` |
| Public key | `bignum`, `rsa` (verify; PKCS#1 v1.5 encryption and decryption only for the flagged RSA key exchange), `x25519`, `ffdhe` (the RFC 7919 groups), `mlkem` (FIPS 203: ML-KEM-512, ML-KEM-768, ML-KEM-1024), `p256`, `p384`, `p521`, `ecdsa`, `mldsa` (FIPS 204: ML-DSA-44, `sigverify` (signature check for an Authenticator), `lms` (RFC 8554 LM-OTS, LMS and HSS hash-based signatures), `xmss` (RFC 8391 XMSS and XMSS^MT) |
| Certificate keys and pins (feature `pki`) | `spki` (certificate to `sigverify` material, SHA-256 fingerprints and pins), `pin` (`SpkiPinAuthenticator`); with the private `base64` |
| Support | `ct`, `error`, `wire` |
| Record layer | `record` (TLS 1.2, TLS 1.3, DTLS 1.2) |
| Client and server front ends | `tls` (one client and one test-peer server for TLS 1.3 and TLS 1.2) |
| Handshake engines | `tls13` (client over messages and over records), `tls12` (client), `tls12_msg` (TLS 1.2 message codecs), `tls10` (deprecated TLS 1.0 and 1.1 client, opt-in only; with the private `tls10_msg` and `record_tls10`) |
| Server test peers | `tls13_server`, `tls12_server`, `tls13_server_resume`, `tls12_server_resume`, `dtls_server` (not hardened for internet exposure, decision D3), `tls10_server` (the deprecated TLS 1.0 and 1.1 peer, same status), `signer` (ready-made RSA, ECDSA and ML-DSA signers for them) |
| DTLS 1.2 | `dtls` (client engine over datagrams), `dtls_server` (server test peer), `dtls_assoc` (the caller-side association table of RFC 6347 section 4.2.8), `dtls_frag`, `dtls_cookie`, `dtls_timer` |
| DTLS 1.3 | `dtls13` (the record layer: unified header, epochs and record numbers, record number encryption, AEAD protection, replay windows, usage limits), `dtls13_client` and `dtls13_server` (the handshake engines over datagrams: cookie exchange through a HelloRetryRequest, flights, ACK and retransmission, KeyUpdate, NewSessionTicket; the server is a test peer, decision D3), `dtls13_assoc` (the caller-side association table of RFC 9147 section 5.11), `dtls_dual` (the dual-stack DTLS 1.2 / 1.3 client and server), `dtls13_psk` (PSKs, resumption from tickets, 0-RTT early data and the server's ticket and replay policy, all opt-in; the private `dtls13_flight` is the flight layer and `dtls13_handshake` the shared hello codecs, key schedule and connection state) |
| Policy and extras | `auth`, `resume`, `exporter`, `cnsa2` (the CNSA 2.0 constants, and what the presets enforce and cannot) |

Dependencies point down the table: an engine may use the record layer and the primitives; a primitive never uses an
engine. `ct` and `error` are used by everything. The front end `tls` sits over `tls13` and `tls12`.

## Tests

`tests/<module>.rs` for each module (same name), with support code in `tests/common`, `tests/ec_support`,
`tests/facade_support`, `tests/tls12_support`, `tests/tls12_resume_support` and `tests/cache_support` (the shared server caches behind a `Mutex`). Cross-cutting files:
`tests/pki.rs` (the `pki` feature; the rest of its cases are `tlskit-pki`'s), `tests/traces.rs` (RFC 8448 byte for byte), `tests/apigaps.rs` (the consumer-gap rows), `tests/loopback.rs` (the crate's own client and server roles over
in-memory queues; stubs until its rows land), `tests/robustness.rs` (mutation sweeps), `tests/fuzz_sweep.rs` (randomised fuzz-style sweeps), `tests/noleak.rs` (no secret in
`Debug`, `Display` or an `Error`), `tests/rdp_needs.rs` (the M9 rows), `tests/roadmap_rows.rs`
(`docs/notes/roadmap-rows.md`), `tests/docs_sync.rs` (this file's lists against the code), `tests/path_map_sync.rs`
(`tests/path_map.tsv`, which test files belong to which source file; see below), `tests/compliance_sync.rs` (every `docs/compliance/*.tsv` conformance matrix against the suite) and `tests/compliance_rfc5246.rs` (the stubs of its open rows), `tests/facade_options.rs` (the facade options that gate a peer class: `TLS_FALLBACK_SCSV`, the split extended main secret policy). The examples in
`docs/usage.md` and in the module documentation are doctests: `cargo test` runs them.

## Documents

`README.md` (status and commands), `PLAN.md` (design, ladder, what is merged), `ROADMAP.md` (the obligation matrix:
the authority on what is built), `docs/usage.md` (how to drive a client), `docs/integration.md` (what `rdpkit` asks
of the library), `docs/sources.md` (the specification spine), `docs/msrv.md`, `docs/cli.md` (the command-line reference: flags, exit codes, JSON, bounds), `docs/publishing.md` (the crates.io Trusted Publishing setup, not run), `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`.

## Notes files

`docs/notes/` is the per-module reading record (what was read, what was not, decisions, open points). One line each,
kept in step with the directory:

- `aead.md`: AES, CBC, GCM, ChaCha20-Poly1305 and the `Aead` trait (`aes`, `cbc`, `gcm`, `chacha`, `aead`).
- `ci-affected.md`: how `.github/workflows/ci.yml` runs only the checks a change can affect, its fail-safes and the `ci-ok` aggregator (no module).
- `platform.md`: the optional platform capabilities planned in ROADMAP M15 (system trust anchors, OS-held keys, CNG, Schannel), what was read about them and the open points (no module).
- `assurance.md`: the scheduled mutation, coverage, Miri and release/timing workflows (`.github/workflows/assurance-*.yml`); no code.
- `audit-aead.md`: the mutation audit of `aes`, `cbc`, `gcm`, `chacha` and `aead`, mutant to test (`tests/audit_aead.rs`).
- `smallfixes.md`: the ALPN answer check in the TLS 1.2, DTLS 1.2 and legacy client engines (RW3-3), the TLS 1.2 `CertificateStatus` message (RFC 6066 section 8) in the client and server engines, the `probe` additions, mutations and the API changes (`tests/smallfixes.rs`).
- `apigaps.md`: the API gaps the first consumer (`rdpkit` `rdpconnect`) found: version in `ServerAuth`, facade `peer_certificates`, the alert contract, ready-made signers, the randomness contract, the legacy TLS owner decision (`signer`, `tests/apigaps.rs`).
- `audit-dtls.md`: the mutation audit of the DTLS 1.2 client engine (`dtls`, with spot checks of `dtls_frag`, `dtls_timer`, `dtls_cookie`, `record_dtls`) and its corruption sweep (`tests/audit_dtls.rs`).
- `audit-tls13.md`: the mutation audit of the TLS 1.3 engines and the facade (`tls13*`, `tls`, `resume`, `exporter`, `sigverify`, `signer`) and its soak test (`tests/audit_tls13.rs`).
- `audit-ec.md`: the mutation audit of the EC modules (`x25519`, `p256`, `p384`, `ecdsa`; `tests/audit_ec.rs`).
- `clientauth.md`: client certificate authentication (backlog B1 and B4, TLS 1.2, DTLS open): the types, the rules read, the decisions, the OpenSSL interop runs (`tests/client_auth.rs`).
- `mutations-cli-polish.md`: the mutation record of the `connect --json` fields, `serve`, `help <command>`, the send and receive bounds and the hostile-server test (`tlskit-cli/tests/mvp.rs`).
- `mutations-cli-keys.md`: the mutation record of the P-521 and RSASSA-PSS key loading and certificate keys, the `rsa_pss_pss_*` signer and TLS 1.2 scheme, the listener's client-auth list and groups, and the code point names (branch `clikeys`).
- `mutations-clientauth.md`: the mutation record of client authentication, one mutant per rule, and the test that killed it (`tests/client_auth.rs`).
- `audit-members.md`: the mutation audit of the member crates `tlskit-io`, `tlskit-pki` and `tlskit-cli` (`tlskit-io/tests/audit.rs`, `tlskit-pki/tests/audit.rs`, `tlskit-cli/tests/audit.rs`).
- `audit-hash.md`: the mutation audit of `hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf` and `ct` (`tests/audit_hash.rs`).
- `audit-record.md`: the mutation audit of the record layer (`record`, `record_tls12`, `record_tls13`, `record_dtls`, with the early-data skip of `tls13_server`), mutant to test (`tests/audit_record.rs`).
- `audit-rsa.md`: the audit of `rsa` and `bignum` against RFC 8017 and the mutation results (`tests/audit_rsa.rs`).
- `audit-tls12.md`: the mutation audit of the TLS 1.2 engines (`tls12`, `tls12_msg`, `tls12_events`, `tls12_cbc`, `tls12_resume`, `tls12_server`, `tls12_server_resume`; `tests/audit_tls12.rs`).
- `c2sp-survey.md`: research on C2SP material that could be added to `primarysource`; no code.
- `cbc12.md`: the TLS 1.2 CBC-HMAC suites in the client (`tls12`, `tests/tls12_cbc.rs`).
- `cli.md`: the `tlskit` command line: design, flags, trust, exit codes, JSON, key log, session file, the core accessors it needed, the manual interop runs (`tlskit-cli/`).
- `compliance-dtls.md`: the DTLS conformance matrices of RFC 6347 and RFC 9147 (`docs/compliance/`, `tests/compliance_sync.rs`): sources read, decisions D4a and D4b, mutation checks.
- `compliance-rfc9846.md`: the RFC 9846 conformance matrix `docs/compliance/rfc9846.tsv`: what was read, what the pass changed, the mutation table (`tests/compliance_sync.rs`, `tests/compliance_rfc9846.rs`).
- `dtls13-record.md`: the DTLS 1.3 record layer (`dtls13`, with the private `dtls13_keys`): sources read, decisions, rows closed and left (`tests/dtls13.rs`).
- `dtls13-handshake.md`: the DTLS 1.3 handshake engines (`dtls13_client`, `dtls13_server`, with the private `dtls13_flight` and `dtls13_handshake`): what was read in RFC 9147 and RFC 9853, decisions, deviations, evidence, what is not built (`tests/dtls13.rs`).
- `mutations-dtls13-hs.md`: the mutation record of the DTLS 1.3 handshake engines, one mutant per rule and the test that killed it (`tests/dtls13.rs`).
- `mutations-dtls13-record.md`: the mutation record of the DTLS 1.3 record layer, one mutant per rule and the test that killed it (`tests/dtls13.rs`).
- `dtls13-rest.md`: DTLS 1.3 beyond the 1-RTT handshake (`dtls13_psk`, and the changes to `dtls13_client`, `dtls13_server`): sources read, design, decisions, evidence per part (`tests/dtls13_rest.rs`).
- `mutations-dtls13-rest.md`: the mutation record of the DTLS 1.3 PSK, resumption, 0-RTT and the later parts, one mutant per rule and the test that killed it (`tests/dtls13_rest.rs`).
- `dtls.md`: the DTLS 1.2 client engine over datagrams (`dtls`): what was read, decisions, what the engine does.
- `dtls-cookie.md`: the DTLS 1.2 stateless cookie exchange (`dtls_cookie`).
- `dtls-server.md`: the DTLS 1.2 server test peer (`dtls_server`).
- `dtls-frag.md`: DTLS 1.2 handshake framing, fragmentation and reassembly (`dtls_frag`).
- `dtls-timer.md`: the DTLS 1.2 retransmission state machine (`dtls_timer`).
- `audit-legacy-tls.md`: the mutation audit of the legacy TLS 1.0 and 1.1 family (`md5`, `tls10`, `tls10_msg`, `tls10_server`, `record_tls10`, the legacy parts of `sigverify`, `rsa` and `tls`; the killing tests are in `tests/legacy_tls.rs` and `tests/legacy_tls_facade.rs`).
- `ec.md`: X25519, P-256, P-384 and ECDSA (`x25519`, `p256`, `p384`, `ecdsa`).
- `legacy-tls.md`: the opt-in TLS 1.0 and 1.1 client, its test peer and the MD5 + SHA-1 PRF: sources read, the RFC 8996 position, decisions, the interop run and what was not built (`md5`, `tls10`, `tls10_server`, `tests/legacy_tls.rs`).
- `groups.md`: secp521r1 and the RFC 7919 finite-field groups, what was read and the decisions (`p521`, `ecdsa::p521`, `ffdhe`, `bignum`).
- `mutations-groups.md`: the mutation checks of the `groups.md` rules, mutant to test (`tests/ec_p521.rs`, `tests/ffdhe.rs`, `tests/wycheproof.rs`).
- `mutations-facade-options.md`: the mutation record of the facade options (`TLS_FALLBACK_SCSV`, the split extended main secret policy), `RsaVerifyPolicy`, DTLS client authentication and the CLI opt-ins, mutant to test (`tests/facade_options.rs`, `tests/rsa.rs`, `tests/client_auth.rs`, `tlskit-cli/tests/legacy.rs`).
- `error.md`: the alert code points and the error type (`error`).
- `exporter.md`: keying material exporters and channel bindings (`exporter`).
- `fuzz-sweep.md`: the randomised fuzz-style sweeps over every peer-facing parser and the mutation checks that prove they fail when a length check goes (`tests/fuzz_sweep.rs`).
- `hash.md`: hashes, HMAC, HKDF, the TLS 1.2 PRF and constant-time helpers (`hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf`, `ct`).
- `interop.md`: the one-off loopback interop run against OpenSSL, Python ssl, .NET SChannel and curl: peers, matrix, quirks, what was not run.
- `nist-a.md`: the NIST reading note for FIPS 180-4 and FIPS 197 (corpus text, no `cite:` lines).
- `nist-b.md`: the NIST reading record for SP 800-38A and D, FIPS 186-5 and SP 800-186, with RFC 7748 and RFC 6979 sections.
- `mldsa.md`: ML-DSA (FIPS 204, `mldsa`): what was read, the API for the TLS layer, decisions, the constant-time argument, the evidence and what was not built (`tests/mldsa.rs`).
- `mutations-mldsa.md`: the mutation record of `mldsa`, one mutant per rule and the test that kills it (`tests/mldsa.rs`, the unit tests of `src/mldsa.rs`).
- `noleak.md`: the check that no key, secret, ticket or plaintext octet reaches `Debug`, `Display` or an `Error` (`tests/noleak.rs`).
- `oracles.md`: every vector that is not a published vector, with how it was produced.
- `psk-early.md`: externally provisioned PSKs, `psk_ke` and opt-in 0-RTT early data (ROADMAP backlog B3 and B2): rules read, decisions, what is not built, the OpenSSL runs (`tests/psk_early.rs`, `tests/traces.rs`).
- `mutations-psk-early.md`: the mutation checks of the `psk-early.md` rules, mutant to test (`tests/psk_early.rs`, `tests/traces.rs`).
- `rdp-needs.md`: what RDP needs from the TLS and DTLS layer, from the Microsoft Open Specifications (M9).
- `packaging.md`: what each of the four packages would ship (`cargo package --list`, sizes), the path dependencies that become version dependencies, the publish order across the five repositories and the extras' cycle hazard; nothing is published.
- `perf.md`: throughput and handshake measurements and the speed-ups of `aes`, `gcm`, `chacha` and the TLS 1.3 record writer (`tests/perf_diff.rs`).
- `record.md`: the record layer (TLS 1.2, TLS 1.3, DTLS 1.2): sources read, vectors, the CBC side-channel statement and the API for the handshake engines (`record`).
- `record-version.md`: the record header version policy (`RecordVersionPolicy`): RFC lines read, the accepted sets per state, the alert choice, the tension with "MUST be ignored" and the mutation table (`record`).
- `review13.md`: the independent review of the TLS 1.3 engines against RFC 9846: MUST matrix, independent key schedule, findings and mutation table (`tests/review13.rs`).
- `resume.md`: resumption building blocks: tickets, PSK binders, sessions and the store (`resume`).
- `review-dtls.md`: the independent review of the DTLS 1.2 client and the record layers: sources read, the RFC 6347 errata, the MUST/SHOULD matrix, the Lucky13 assessment and the mutation table (`tests/review_dtls.rs`).
- `review-wave3.md`: the independent review of the 0-RTT and external PSK code, client authentication, the `Send` caches, P-521, FFDHE, legacy TLS, the DTLS 1.3 record layer and the CLI (2026-12-05): findings RW3-1 to RW3-4, what was checked and is not exploitable (`tests/review_wave3.rs`, `tlskit-cli/tests/review_wave3.rs`).
- `lms-xmss.md`: stateful hash-based signatures (`lms`: LM-OTS, LMS, HSS; `xmss`: XMSS, XMSS^MT): what was read, the verification API for firmware, the state-store design for signing, constant-time statement, evidence and what is not independently verified.
- `mutations-lms-xmss.md`: the mutation record of `lms` and `xmss`, one mutant per rule and the test that kills it (`tests/lms.rs`, `tests/xmss.rs`, `tests/lms_sign.rs`, `tests/xmss_sign.rs`).
- `tls-cnsa2.md`: ML-DSA as a TLS 1.3 and DTLS 1.3 handshake signature and the CNSA 2.0 presets: what was read, decisions, the DTLS 1.3 defects found, what is not built (`cnsa2`, `tests/cnsa2.rs`, `tests/tls13_mldsa.rs`).
- `mutations-cnsa2.md`: the mutation record of `tls-cnsa2.md`, one mutant per behaviour, and the public API changes.
- `cnsa2.md`: CNSA 2.0 as read from the NSA advisory (ML-KEM-1024, ML-DSA-87, LMS and XMSS, AES-256, SHA-384 and SHA-512), the IANA TLS code points for ML-KEM and ML-DSA, and the post-quantum plan (2026-12-06).
- `roadmap-rows.md`: the matrix check `tests/roadmap_rows.rs` and the rules it enforces.
- `robustness.md`: panic freedom and fail-closed sweeps over decoders and engines (`tests/robustness.rs`).
- `send.md`: why the client engines and the facade were not `Send`, what changed (`+ Send` on boxed sources, `Arc` for the failure flag and `SharedSessionStore`), the server engines that still are not, and the evidence (`tests/send.rs`).
- `rsa.md`: big integers and RSA (`bignum`, `rsa`).
- `second-reader.md`: the second computation of every derived constant table (`tests/second_reader.rs`).
- `server-hardening.md`: the hostile-input review of the TLS server engines for internet SMTP, what was fixed and what it does not cover (`tests/server_hardening12.rs`, `tests/server_hardening13.rs`).
- `secret-flow.md`: where a secret reaches a branch, an index or a variable-time operation (decision D6).
- `constant-time.md`: the dudect-style timing harness (`tests/constant_time.rs`), its method, results, mutation checks and limits.
- `sha3.md`: SHA-3 and SHAKE (FIPS 202, `sha3`): what was read, decisions, the oracle, constant-time statement.
- `mlkem.md`: ML-KEM (FIPS 203, `mlkem`): what was read, decisions, the API the TLS key schedule uses, constant-time and secrets evidence, vectors.
- `tls-mlkem.md`: the ML-KEM key exchange groups of TLS 1.3, pure (`draft-ietf-tls-mlkem-11`) and hybrid (RFC 10024): what was read, decisions, the secret layout, evidence and limits (`tls13_kem`, `tests/tls13_mlkem.rs`).
- `mutations-tls-mlkem.md`: the mutation record of the TLS ML-KEM group logic, one mutant per rule (`tests/tls13_mlkem.rs`).
- `mutations-mlkem.md`: the mutation record of `mlkem`, one mutant per rule and the test that kills it (`tests/mlkem.rs`, the unit tests of `src/mlkem.rs`).
- `mutations-sha3.md`: the mutation record of `sha3`, one mutant per rule and the test that kills it (`tests/sha3.rs`).
- `sigverify.md`: the signature helper for an Authenticator (`sigverify`).
- `tls-facade.md`: the combined TLS 1.3 and TLS 1.2 client front end (`tls`) and its M9 rows.
- `tls-facade2.md`: the second pass over the combined client: resumption through `tls::Client`, the exporter and channel bindings, the accessors, application KeyUpdate and the CLI over them.
- `tls12.md`: the TLS 1.2 client engine and message codecs (`tls12`, `tls12_msg`).
- `tls12-server.md`: the TLS 1.2 server as a test peer (`tls12_server`).
- `tls12_resume.md`: TLS 1.2 resumption and the exporter in the client engine (`tls12`, a child module).
- `review12.md`: independent review of the TLS 1.2 engines against the RFC text (`tests/review12.rs`).
- `compliance-rfc5246.md`: the RFC 5246 conformance matrix (`docs/compliance/rfc5246.tsv`, `rfc5246-updates.tsv`), its sources, the tests it added and the mutation checks.
- `tls13-ext.md`: the TLS 1.3 extensions of M12 (backlog B5, B6, B8, B9, B10): the credential selector and required server name, `signature_algorithms_cert`, certificate status, raw public keys, the combined TLS 1.3 and TLS 1.2 server: sources read, decisions, what is not built.
- `mutations-tls13-ext.md`: the mutation record of `tls13-ext.md`, mutant to test (`tests/tls13_server.rs`, `tests/compliance_rfc9846.rs` and the files its rows name).
- `tls13.md`: the TLS 1.3 client engine (`tls13`): sources read, decisions, mutation checks.
- `tls13-server.md`: the TLS 1.3 server role as a test peer (`tls13_server`): sources read, decisions, mutation checks.
- `loopback.md`: server-side resumption of the test-peer servers and the loopback rows: sources read, decisions, mutation table.
- `tlskit-pki.md`: the member crate `tlskit-pki`, a thin adapter over `pemkit` and `x509kit`: key conversion, certificate keys and pins, the display-only summary; what moved out, decisions, requests for the pemkit and x509kit owners, mutation record.
- `tlskit-io.md`: the member crate `tlskit-io`: operating-system entropy (`os`, the one `unsafe` module), the clock and the blocking TCP and UDP drivers; sources read, decisions, mutation checks.
- `workspace.md`: the Cargo workspace: members, shared lints, the dependency and `unsafe` guards in `tests/smoke.rs`, CI, packaging.
- `wycheproof.md`: Project Wycheproof vectors against the primitives (`tests/wycheproof.rs`).

`docs/compliance/` holds one conformance matrix per specification (`*.tsv`, one row per normative statement with its status and test) and 
its `README.md`; `tests/compliance_sync.rs` checks every file there, so a new matrix needs no edit to the test.

## Adding a module

1. **Placeholder commit.** Add `src/<name>.rs` holding only a `//!` line saying it is a placeholder, and the
   `pub mod <name>;` line in `src/lib.rs` (alphabetical), in a commit of their own so parallel work does not collide
   on the declaration.
2. **Matrix row.** The row exists already if the module is in the table above; otherwise add one in the
   `Status | Obligation | Anchor | Test` grammar, `[open]` until the test it names exists and would fail if the
   behaviour regressed.
3. **Ignored stub tests.** Fill in the `#[ignore]` stubs in `tests/<name>.rs`; never delete them.
4. **Notes file.** Write `docs/notes/<name>.md` with a table of what was read and what was not (`Source | Status |
   Facts confirmed`, status `read` or `not read`), the decisions taken and the open points. Cite sections, do not copy
   specification text. Add its line to the list above (`tests/docs_sync.rs` checks).
5. **Sources entry.** Add the documents and sections to `docs/sources.md` in the same change.
6. **Crate docs.** Add the module to the table in `src/lib.rs`, to the table above and to `README.md`;
   `tests/docs_sync.rs` fails if one is missing. Say in `ROADMAP.md` which rows it closes.
7. **Path map.** Add the module's row to `tests/path_map.tsv` (`src/<name>.rs<TAB>` the tests that name it, or `=` and the
   public modules that use it for a private module). `tests/path_map_sync.rs` fails on a missing row.
8. **Gates.** Run the commands in `AGENTS.md`; `cargo doc` with `-D warnings` and the no_std build must pass.

`tests/path_map.tsv` is the reviewable answer to "which tests belong to this file": one row per `src/*.rs`, the row of a
`pub mod` being exactly the tests that name it through the crate path (in the test or its support directories), checked by
`tests/path_map_sync.rs`. A changed path re-runs its row and the rows of the modules that use it; the CI selector
(`docs/notes/ci-affected.md`) computes that closure from the source, the map states and checks the direct part.

A `//!` comment at the top of the module names what it implements by section, what it refuses and where its vectors
come from. A module takes no dependency, and no `std`.

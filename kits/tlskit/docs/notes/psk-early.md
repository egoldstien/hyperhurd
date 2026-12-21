# External PSKs, `psk_ke` and 0-RTT early data (ROADMAP backlog B3 and B2)

Written 2026-12-05 on branch `pskearly` under the owner goal of the same day (decision D23: full standards compliance,
first-party, in priority order; D5, "0-RTT never", is lifted and replaced by "0-RTT as an explicit opt-in with replay
protection, off by default"). Code: `src/resume.rs` (PSK kinds and binders, `ExternalPsk`, `PskStore`, the early data
secrets, the ticket's early data parameters), `src/tls13_resume.rs` (client PSK state, `PskConfig`), `src/tls13.rs`
(client engine), `src/tls13_client.rs` (record adapter), `src/tls13_server.rs` and `src/tls13_server_resume.rs` (the test peer
server, `EarlyDataPolicy`, `ReplayDefence`, `AntiReplay`, `ReplayState`, `ExternalPskConfig`). Tests: `tests/psk_early.rs`,
`tests/traces.rs` (RFC 8448 section 4 byte for byte), `tests/noleak.rs`, `tests/resume.rs`. Mutations:
`docs/notes/mutations-psk-early.md`. Sources and line ranges: `docs/sources.md`, the section of the same name.

## What was read (through `primarysource`, 2026-12-05)

Everything in the second `docs/sources.md` list is `read` with its `cite:` ranges there; the facts the code rests on:

| Rule | Where | What the code does |
|---|---|---|
| The PSK identity and KDF hash of an external PSK are provisioned; the hash defaults to SHA-256 | 2.2 paragraph 6, 4.3.11 paragraph 5 | `ExternalPsk::new(identity, secret, hash)`; the caller says `KdfHash::Sha256` for "none" |
| `obfuscated_ticket_age` is 0 for external identities and the server ignores it | 4.3.11 paragraph 4 | client writes 0 (`Offer::obfuscated_age`); the server's `candidate` never looks at it for an external PSK |
| Binder key label `ext binder` for external PSKs, `res binder` for resumption PSKs | 7.1 paragraph 16, figure 5 | `PskKind::binder_label`, `binder_key`, `psk_binder_for`, `verify_psk_binder_for` |
| `psk_ke`: the server MUST NOT supply a `key_share`; no (EC)DHE secret, the 0-value is used | 4.3.9 paragraph 5, 7.1 paragraph 16 | server omits `key_share`; both engines extract the Handshake Secret with `Hash.length` zero octets |
| A server MUST NOT select a mode the client did not list; a client verifies `key_share` is present if required | 4.3.9 paragraph 2, 4.3.11 paragraph 9 | `accept_psk` (server) and `ResumeState::on_server_hello` (client: `key_share` with `psk_ke` alone offered is `illegal_parameter` too) |
| A PSK ClientHello may omit `signature_algorithms`; `supported_groups` and `key_share` go together | 9.2 paragraphs 6 and 7 | `PskConfig::psk_only` lets a client leave the three out; the server's `select` returns `Selection::NoExchange` and only `psk_ke` can follow |
| External PSKs are not combined with certificates, in the handshake or after it | 4.4.2 paragraph 6, F.1 paragraph 9 | no Certificate and no CertificateRequest with any accepted PSK; with an external one `request_client_authentication` and a client's post-handshake answer are refused |
| `early_data` needs `pre_shared_key`; the first PSK carries it; EE `early_data` needs selected identity 0 | 4.3.10 paragraphs 1 and 5, 4.3.11 paragraph 10 | `early_candidate`, `accept_early_data`, `early_data_decision` |
| The server accepts only with the same version, suite and ALPN as the PSK; ticket age within tolerance, otherwise 1-RTT | 4.3.10 paragraphs 6, 10 and 11 | `early_data_decision` (the PSK is still accepted when only the early data is refused) |
| Three server paths: ignore (trial decryption), HelloRetryRequest (skip `application_data`), accept | 4.3.10 paragraph 9 and 14 | the first two are the existing `skip_early_data`; accept is `Level::Early` read keys until `EndOfEarlyData` |
| No `early_data` in the second ClientHello | 4.2.2 paragraph 2, 4.3.10 paragraph 9 | `early_in_this_hello` is false after a retry; the server refuses a second hello that has it |
| `EndOfEarlyData` after the server Finished, only when accepted, under the early keys; servers never send it | 4.6 | client `on_finished`; the server's `dispatch` accepts it only in `WaitEndOfEarlyData`; the transcript includes it (RFC 8448 section 4) |
| `max_early_data_size`: payload octets only; the server SHOULD end an excess with `unexpected_message` | 4.7.1 paragraph 11 | `Client::send_early_data` refuses over the limit and sends nothing; the server counts record payloads |
| Anti-replay: at most once per server instance; single-use tickets (8.1) or ClientHello recording keyed by validated parts (8.2), fresh start rejects, a store with false positives rejects without aborting | 8, 8.1, 8.2, 8.3 | `ReplayDefence`, `AntiReplay`, `ReplayState`, `EarlyDataPolicy::freshness_window_ms` |
| 0-RTT only when the application asks; no automatic resend; the application can tell when the handshake is done | F.5 paragraph 7, 4.3.10 paragraph 17 | `PskConfig::early_data` and `EarlyDataPolicy` are off by default; rejected data is never resent; server early data is a separate queue (`poll_early_data`), never `Event::ApplicationData` |
| The early exporter has its own interface and caveats | 7.5 paragraph 4, F.5.1 | `export_early_keying_material` on both engines, available while early data is offered or accepted |
| A client that attempted 0-RTT MUST fail on a TLS 1.2 or older ServerHello | E.3 paragraph 2 | the TLS 1.3 engine already ends such a ServerHello with `protocol_version`; a combined client (`LegacyOffer`) cannot offer early data at all |
| Compatibility mode: with early data the dummy ChangeCipherSpec goes right after the first ClientHello | E.4 paragraph 2 | `Handshake::new_psk_full` |

Not read: RFC 9257 and RFC 9258 beyond a search for test vectors (none: no published vector exists for an external PSK
handshake, so the independent chain in `tests/psk_early.rs` and the OpenSSL runs below are the evidence), RFC 8773,
RFC 8470. RFC 9846 F.6 and F.7 (PSK identity exposure, misbinding) were not read: they are advice about deployments.

## Decisions

* **Opt-in everywhere.** The client offers `early_data` only with `PskConfig::early_data` and a first PSK that allows it
  (a ticket whose NewSessionTicket carried the extension, or an external PSK given `EarlyDataParams`). The server accepts only with an
  `EarlyDataPolicy`, and then only when every condition holds. A server with resumption and no policy issues tickets
  without `early_data`.
* **`ResumeConfig` is unchanged** (fifteen struct-literal call sites in the tests and `tlskit-io` would break); external
  PSKs and early data go in the new `PskConfig` passed to `Handshake::new_with_psks` and `Client::new_with_psks`. The
  ticket, if any, is offered first, then the external PSKs in order; early data goes with the first.
* **`psk_ke` is offered only when listed** in `ClientExtension::PskKeyExchangeModes`, which `ResumeState::new` now allows
  with a ticket (it used to refuse `psk_ke`). The automatic entry is `psk_dhe_ke` (`psk_ke` for a PSK-only hello with no
  `key_share` entry). A server accepts it for a ticket only with `Resumption13::allow_psk_ke`, for an external PSK by default
  (`ExternalPskConfig::psk_ke`); when both modes are possible `psk_dhe_ke` wins.
* **`PskStore` is a trait** (`lookup(&mut self, identity) -> Option<ExternalPsk>`), `MemoryPskStore` the in-memory one.
  `ExternalPsk` redacts its secret in `Debug`, shows only the identity length and wipes both on drop.
* **A PSK-only server** (`ExternalPskConfig::psk_only`) refuses a hello with no acceptable PSK with `unknown_psk_identity`
  (6.2 makes the alert optional). It still has to be built with a certificate chain and a signer, which it never uses:
  relaxing `ServerConfig` validation is left open.
* **Suite choice does not follow the external PSK** (4.3.11 paragraph 7: "SHOULD influence cipher suite selection" only for
  backward compatibility): the server picks by its own order, and an external PSK with another hash than that suite is ignored. A
  server with PSKs of two hashes should list its suites accordingly.
* **The ticket record** (`RECORD_VERSION` 2) holds the ALPN protocol and `max_early_data_size` of the issuing connection;
  a version 1 ticket no longer opens (the server is a test peer with in-memory keys).
* **The freshness window of 0-RTT** (`EarlyDataPolicy::freshness_window_ms`, default 10 s) is checked on top of the existing
  `Resumption13::age_window_ms`, which still refuses a ticket altogether when the reported age is further off. RFC 9846 4.3.10
  says to proceed and reject 0-RTT only; the stricter existing rule is kept (`rows 4.3.10-p6-s*` in the matrix say so).
* **External PSK 0-RTT cannot be time-bounded** (no age): `ReplayState` keeps such an entry for ever (capacity-bound, then it
  rejects) and a restart loses it. The type's documentation says so; a caller that needs more supplies its own `AntiReplay`.
* **The single-use ledger refuses when full** (review wave 3, `docs/notes/review-wave3.md` RW3-1): an identity is kept until
  twice `Resumption13::age_window_ms` after its spend, the only span in which a replay of that ClientHello can still pass the
  age check, and a full ledger turns the next ticket away (a full handshake) instead of forgetting one.
* **Rejected early data is never resent** by the engine; the status is `EarlyDataStatus::Rejected` and the application decides.
* **No new `Event` variant**: `tls::Client` and `tlskit-io` match `tls13::Event` exhaustively, so the early data of a server is
  `Server::poll_early_data` and the client's outcome is `Client::early_data_status`. The facade and the CLI have no flags yet (not small).

## What is not built

* RFC 9258 importers; `psk_ke`/`psk_dhe_ke` for DTLS 1.3 (its own backlog row); the facade (`tls::Client`) and the CLI do not
  expose PSKs or early data; `Ticket13`'s file form (`from_parts`) does not carry the early data parameters.
* The server does not choose a cipher suite from the PSK's hash (see above).
* No `AntiReplay` implementation for several server instances: `tlskit-io` could wrap `ReplayState` in a lock the way
  `LockedLedger` wraps the ledger.

## Interop (one time, 2026-12-05, outside `cargo test`; OpenSSL 3.5.6 from Git for Windows)

See `docs/notes/interop.md`, section "External PSKs and 0-RTT with OpenSSL", and `docs/notes/oracles.md` (the throw-away
harness is the only place OpenSSL is used; nothing in the repository runs it).

# Server-side resumption and the loopback rows (branch `loopback`)

Modules `src/tls13_server_resume.rs` and `src/tls12_server_resume.rs`, small hooks in `src/tls13_server.rs` and
`src/tls12_server.rs`; tests `tests/loopback.rs`, `tests/auth.rs` (`rejection_aborts_with_the_right_alert`), unit tests in the two
new modules, redaction entries in `tests/noleak.rs`. No third-party code, no `unsafe`, no new dependency. Both servers stay
test peers (decision D3).

## Sources read (2026-12-04, `rfc_read`; `cite:` lines from `rfc_cite`)

- RFC 9846 §4.3.11 "Pre-Shared Key Extension" with §4.3.11.1 to §4.3.11.3 (2026-07, PROPOSED STANDARD, current; span sha256:c3b63d6fd843c522).
- RFC 9846 §4.3.9 "Pre-Shared Key Exchange Modes" (span sha256:12d9a42d3d84d229); §4.7.1 "New Session Ticket Message"
  (span sha256:a4c03a819980194a); §7.1 "Key Schedule" (span sha256:aa72e4487d80ca29); §2.2 "Resumption and Pre-Shared Key (PSK)"
  (span sha256:c3ab8a18927be801).
- RFC 5077 §3 (§3.1 to §3.4) and §4 (2008-01, OBSOLETE by RFC 8446 and RFC 9846; RFC 9846 restates no TLS 1.2 ticket text, so this
  is the only source for the extension and `NewSessionTicket`; span of §3.4 sha256:7adbaad4dc82f4a9).
- RFC 7627 §5.3 (2015-09, obsolete by RFC 9846; span sha256:098954e978f92c6e); RFC 5246 §7.3 (obsolete; span sha256:ae8dea1c93d4998b).
- Not read: RFC 9846 §8 (0-RTT anti-replay), §4.3.10, Appendix C.4; RFC 5077 §5 and the appendices; RFC 5246 §7.2.2 (the
  forget-after-fatal-alert rule is from one search hit earlier in the project, section not read in full: unverified wording).

## Decisions

- TLS 1.3 tickets are stateless: ChaCha20-Poly1305 under a caller `TicketKey`, record `(version, suite, issue time, lifetime,
  ticket_age_add, PSK)`, 12-octet random nonce in front, AAD `tlskit tls13 ticket v1`. The PSK is inside, so no store is needed.
  Single use is optional through a shared `TicketLedger` (nonce of the ticket), because a connection engine cannot own cross
  connection state.
- Only `psk_dhe_ke`. Offer ignored when the modes lack it; `pre_shared_key` not last: `illegal_parameter`; without
  `psk_key_exchange_modes`: `missing_extension` (4.3.9 says "abort", no alert named: choice). First openable, hash-compatible,
  fresh, unspent identity is selected; only its binder is verified (4.3.11), through `resume::verify_psk_binder`
  (constant time); failure aborts with `decrypt_error`. Everything else refuses quietly with a full handshake.
- Ticket age: the server compares the age the client reports (obfuscated age minus `age_add`) with its own clock difference,
  tolerance `age_window_ms` (default 10 s). RFC 9846 gives this rule for 0-RTT only (§8, unread); here it is policy. The
  sealed lifetime is enforced too. `early_data` is never accepted (D5).
- `NewSessionTicket`s only when the client's modes list `psk_dhe_ke`; one-octet nonce counter per ticket (unique per connection);
  no extensions. Owner finding: the TLS 1.3 client sends `psk_key_exchange_modes` only when it offers a ticket, so a client with
  `store_tickets` and no ticket yet gets no tickets unless the caller lists the extension (the tests list it). Not changed here.
- TLS 1.2: session id cache (`SessionCache12`, shared handle, bounded) and tickets (same `TicketKey`, AAD
  `tlskit tls12 ticket v1`). Ticket presented and non-empty: the id is not used (5077 §3.4). Resumed ServerHello echoes the
  client's id as sent. EMS rules of 7627 §5.3 with `handshake_failure` as the alert for "abort" (no alert named: choice);
  session without EMS + hello with EMS gives a full handshake. Optional ticket renewal. Failed connection forgets its id.
- `Resumption12`, `Resumption13` are builders with public fields; the engines take them through `with_resumption`.

## Verification

- `loopback::*` (12 live tests, DTLS stub stays): see the ROADMAP rows. The auth test drives both real clients against both real
  servers and checks the alert at the server (TLS 1.3 alert is protected, so the server decrypting it proves it was on the wire).
- Unverified: nothing here compares against an outside implementation; there is no published vector for these ticket formats.

## Mutation table

Each mutation applied to the named file, `cargo test --test loopback --test auth --lib` run, then reverted
(`git status` clean after). `13r` = `tls13_server_resume.rs`, `13s` = `tls13_server.rs`, `12r` = `tls12_server_resume.rs`,
`12s` = `tls12_server.rs`. 44 mutations plus one on the auth row; 41 killed, 3 survived and are explained.

| # | File | Mutation | Killed by |
|---|---|---|---|
| 1 | 13r | binder never verified | `tls13_resumption_server_policy` |
| 2 | 13r | binder prefix always empty | `tls13_client_server_loopback` (HRR + resumption) |
| 3 | 13r | binder over the whole ClientHello | 5 tests |
| 4 | 13r | ledger never spends | `tls13_client_server_loopback` |
| 5 | 13r | ledger never consulted | `tls13_client_server_loopback` |
| 6 | 13r | age window ignored | `tls13_resumption_server_policy` |
| 7 | 13r | age window times 100 | `tls13_resumption_server_policy` |
| 8 | 13r | sealed lifetime ignored | `tls13_resumption_server_policy` |
| 9 | 13r | lifetime `>=` to `>` | **survived**: exact boundary millisecond untested |
| 10 | 13r | clock behind issue time tolerated | `tls13_resumption_server_policy` |
| 11 | 13r | KDF hash of ticket unchecked | `tls13_tickets_only_for_clients_that_allow_psk_dhe_ke_and_one_per_nonce` |
| 12 | 13r | PSK length check dropped | **survived**: redundant with the hash check (equivalent mutant) |
| 13 | 13r | ticket nonce always 0 | same test (PSKs of two tickets differ) |
| 14 | 13r | one ticket fewer | 5 tests |
| 15 | 13r | NST lifetime differs from sealed | same test |
| 16 | 13r | NST `age_add` differs from sealed | 2 tests |
| 17 | 13r | AAD context empty | unit `a_ticket_opens_only_under_its_key_and_context` |
| 18 | 13r | modes check inverted | unit `psk_key_exchange_modes_are_decoded_strictly` |
| 19 | 13r | `selected_identity` off by one | 5 tests |
| 20 | 13s | Early Secret ignores the PSK | 5 tests |
| 21 | 13s | Certificate sent when resumed | 5 tests |
| 22 | 13s | no `pre_shared_key` in ServerHello | 5 tests |
| 23 | 13s | retry prefix without `message_hash` | `tls13_client_server_loopback` |
| 24 | 13s | retry prefix without the HelloRetryRequest | `tls13_client_server_loopback` |
| 25 | 13s | tickets sent without checking modes | same as 11 |
| 26 | 13s | offer never accepted | 5 tests |
| 27 | 12r | session never expires | unit `a_ticket_round_trips_and_expires` |
| 28 | 12r | id used behind a presented ticket | same unit |
| 29 | 12r | AAD context equal to TLS 1.3's | same unit (after a well-formed record was used) |
| 30 | 12r | cache evicts newest | unit `the_cache_replaces_by_id_and_evicts_the_oldest` |
| 31 | 12r | same id not replaced | same unit |
| 32 | 12r | cache stores `ems` false | same unit |
| 33 | 12s | EMS session, hello without: resumed | `tls12_resumption_and_the_extended_main_secret` |
| 34 | 12s | non-EMS session, hello with: resumed | same |
| 35 | 12s | legacy flag ignored | same |
| 36 | 12s | suite not checked against the client's offer | **survived**: the real client only offers sessions whose suite it offers |
| 37 | 12s | failed connection not forgotten | `tls12_a_failed_connection_makes_the_server_forget_the_session` |
| 38 | 12s | id not stored after full handshake | 3 tests |
| 39 | 12s | constant session id | 3 tests |
| 40 | 12s | ticket issued to every client | `tls12_resumption_*` (after `first12` ran with a ticket key) |
| 41 | 12s | resumed ServerHello id empty | 3 tests |
| 42 | 12s | renewed ticket not in transcript | `tls12_resumption_by_ticket` |
| 43 | 12s | full-handshake ticket not in transcript | 2 tests |
| 44 | 12s | `find` never consulted | 5 tests |
| A | `tls13.rs` | reject alert replaced by `bad_certificate` | `auth::rejection_aborts_with_the_right_alert` |

Rows 29 and 40 survived the first sweep and were killed after strengthening the tests (recorded results above are of the
re-run for those two). Not mutation-testable with the crate's own clients, so unchecked: the `pre_shared_key`-last and
missing-modes aborts and the choice among several identities (the client offers one PSK, last and with its modes).
Test-only run times: about 4 s for `loopback`.

## Server-name binding of TLS 1.2 sessions (srvfix)

`SessionCache12::insert(id, master, suite, ems, now_ms, server_name)` gained the last parameter (compatibility note: pass `None`
for sessions restored without a name; they then resume only for a hello without server_name). The ticket plaintext moved to
record version 2 and carries the name. Resumption by id or ticket for a different name is a full handshake (RFC 6066 section 3,
read; see `docs/notes/tls12-server.md`). The loopback test `tls12_resumption_requires_the_same_server_name` relabels the stored
client session (the crate's client itself offers a session only to the name it was made for) so that the server is offered a
different name, by id and by ticket, and a case-different spelling of the name still resumes.

## TLS 1.3 server and PSK hellos (srvfix)

The resuming server accepts a psk_dhe_ke ClientHello that has `pre_shared_key` and no `signature_algorithms` (RFC 9846 9.2) and
refuses it with `missing_extension` when the PSK is not accepted; see `docs/notes/tls13-server.md`. The loopback clients always
send signature_algorithms (the crate's client requires it in its configuration); the review13 test rewrites a hello instead.

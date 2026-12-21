# Resumption building blocks: sources, decisions, mutation record

Branch `resume`. Module `src/resume.rs`, tests `tests/resume.rs`, matrix rows in ROADMAP M6. No engine is involved:
everything here is a pure function or a plain value the `tls12` and `tls13` engines will call.

## Sources read (2026-12-04, through `rfc_read`)

- cite: RFC 9846 §4.3.11.2 "PSK Binder" (2026-07, PROPOSED STANDARD, current). https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.11.2
  Also read: §4.3.9, §4.3.11, §4.3.11.1, §4.5.3 (finished_key, verify_data), §7.1 (figure 5, "res binder"),
  §8 and §8.1 (0-RTT anti-replay; decision D5 means none of it is used), §1.4 and Appendix D (renames only).
- cite: RFC 9846 §4.7.1 "New Session Ticket Message" (same edition). The 7-day rule, lifetime 0, `ticket_age_add`,
  the PSK `HKDF-Expand-Label(resumption_secret, "resumption", ticket_nonce, Hash.length)`, SNI storage.
- cite: RFC 8448 §4 "Resumed 0-RTT Handshake" (2019-01, INFORMATIONAL, current) and §3 for the ticket, nonce and
  `res master` values. Errata on file (`rfc_errata status=all`): 5645 (X25519 private key bit trimming) and 5720
  (DSA schemes in the ClientHello). Neither touches a value used here; the vectors used are the PSK, binder key,
  finished key, binder hash, binder and the 512-octet ClientHello.
- cite: RFC 7627 §5.3 "Client and Server Behavior: Abbreviated Handshake" (2015-09, PROPOSED STANDARD, OBSOLETE by RFC 9846).
- cite: RFC 5077 §3.3 "NewSessionTicket Handshake Message" (2008-01, PROPOSED STANDARD, OBSOLETE by RFC 8446, RFC 9846).
  §3.1 to §3.4 read.
- RFC 5246 §7.3¶19 to ¶20 and §7.4.1.3¶8 to ¶10 (session id echo, same cipher suite on resumption).

Not read: see `docs/sources.md`, "Resumption".

## Decisions

- 0-RTT is never used (D5). A ticket's `early_data` extension is framed and ignored; no early secret is derived.
- A ticket lifetime above 7 days is clamped, not rejected (servers MUST NOT send it, clients MUST NOT use a ticket
  longer; §4.7.1). A lifetime of zero makes `Ticket13::new` return `Ok(None)`.
- Age is measured from receipt of the NewSessionTicket on the caller's clock (§4.3.11.1). A clock behind the receipt
  time makes the ticket expired rather than guessing an age.
- `Ticket13` is not `Clone` and `SessionStore::take` removes it: a TLS 1.3 ticket is single use. The store hands out
  the newest unexpired ticket for the server name. TLS 1.2 sessions are reusable (`get12` clones), removable with
  `remove12` after a fatal alert (RFC 5246 §7.2.2 one-line hit, section not read in full).
- TLS 1.2 EMS rule (RFC 7627 §5.3, client side): not offered without EMS unless `Policy12::allow_legacy_without_ems`;
  an offered abbreviated handshake always repeats the extension for an EMS session; the client aborts when the
  ServerHello adds or drops the extension relative to the original session, or when neither used it and legacy
  resumption is not allowed. The functions return `Error::Invalid`, not an alert: 7627 §5.3 says "abort" without
  naming one, so the engine chooses (unverified which alert RFC 5246 would want).
- `psk_binder` takes `transcript_prefix` and the truncated ClientHello and hashes their concatenation; after a
  HelloRetryRequest the engine builds the prefix (message_hash of ClientHello1 under the negotiated hash, then the
  HelloRetryRequest). That assembly is an open row, `resume::engines_use_resume_building_blocks`.
- `NewSessionTicket::decode` takes the message body without the 4-octet handshake header.

## Verification

- `rfc8448_resumption_binder` reproduces, byte for byte from RFC 8448 text: PSK `4ecd0eb6...`, binder key
  `69fe131a...`, finished key `55886...`, transcript hash of the 477-octet truncated ClientHello `63224b2e...`,
  binder `3add4fb2...`, the obfuscated age `fad6aacb` (6 ms plus `ticket_age_add` `fad6aac5`), and the whole
  `pre_shared_key` extension rebuilt from the ticket. The hex was transcribed by hand; the hash and the lengths
  (205, 512, 477) check the transcription.
- SHA-384 has no published vector read: `tls13_binder_sha384_follows_the_formulas` re-derives the formulas from
  `hkdf` and `hmac` (unverified against an outside implementation).
- Nothing here used Python or OpenSSL; no value came from an outside tool.

## Mutation record (each applied to `src/resume.rs`, the suite run, the change reverted)

31 mutations, all killed: res binder label to ext binder; resumption label; finished label; early-secret salt;
obfuscation add to sub; deobfuscation; expiry `>` to `>=` (two places); 7-day clamp removed; zero-lifetime discard
removed; empty-ticket check removed (NewSessionTicket and TLS 1.2); binder comparison forced true; binders offset
shifted; selected-identity hash comparison inverted; key_share condition inverted; selected-identity range;
EMS dropped / added / neither-without-legacy / suite check / offer gate removed; echoed-id emptiness check removed;
store newest to oldest; eviction earliest to latest; TLS 1.2 hint-zero rule; session expiry boundary; `remove12`
no-op; case-insensitive name compare; main secret length check; binder length bound.

Not mutation-checked: the `Drop` zeroization of `Secret` and `Ticket13` (not observable without `unsafe`); it relies
on `ct::zeroize`, which has its own tests.

## Open

- `resume::tls13_psk_resumption` and `resume::tls12_session_resumption` stay `[open]` stubs: they need the engines
  (fallback to a full handshake, the abbreviated flights). `traces::rfc8448_resumption_byte_for_byte` stays open for
  the same reason; the ClientHello binder part is covered by `rfc8448_resumption_binder`.
- Owner decision: whether the TLS 1.2 abort conditions should map to a specific alert (`handshake_failure` or
  `illegal_parameter`) once the TLS 1.2 text on this is read.

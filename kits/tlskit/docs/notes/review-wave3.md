# Independent review of the code merged on 2026-12-05 (wave 3)

Written 2026-12-05 on branch `reviewwave3` by a reviewer who had not written or read the code before: 0-RTT and
external PSKs, TLS 1.3 and TLS 1.2 client authentication, the `Send` caches of the servers, P-521 and FFDHE, legacy TLS
1.0 and 1.1, the DTLS 1.3 record layer, the DTLS 1.2 client authentication flights, the PKCS #1 `DigestInfo` policy and
the command line tool. The source was read against the RFC text (`rfc_read`), not against the existing tests or notes.
Regression tests: `tests/review_wave3.rs` and `tlskit-cli/tests/review_wave3.rs`, each written first and shown to fail
against the reviewed code for the reason given.

## Findings

| Id | Severity | Where | Finding | Test |
|---|---|---|---|---|
| RW3-1 | Medium | `LedgerState::spend` (`tls13_server_resume.rs`) | A full single-use ledger forgot the oldest spent ticket. Anyone who can complete `capacity` resumptions inside the freshness window (a tenth of a second on a LAN, `capacity` is 256 in `tlskit listen`) pushes a victim's spent ticket out, then replays the victim's recorded 0-RTT ClientHello: the early data is accepted a second time (RFC 9846 section 8.1 is the defence this was to give). Fixed: an identity is kept until the last instant a replay of its ClientHello can pass the age check (twice `age_window_ms` after the spend), a full ledger refuses the ticket (a full handshake) and never forgets one that can still be replayed. The price is that a flood of valid resumptions can switch resumption off for those twenty seconds; that costs a full handshake, not safety. | `rw3_1_flooding_the_ledger_cannot_evict_a_spent_ticket_to_replay_zero_rtt` |
| RW3-2 | Low | `ReplayState::record` | The entry of a ClientHello recorded at `t` expired at `t + retention` exclusive, but a replay at exactly `t + 2 * window` can still pass the freshness test when the client's reported age was `window` ahead of the server's (a client clock that runs fast by the whole window). Off by one tick: `t > now` became `t >= now`. | `rw3_2_the_replay_store_keeps_an_entry_through_the_last_instant_a_replay_can_look_fresh` |
| RW3-3 | Low | `Handshake::on_encrypted_extensions` (`tls13.rs`) | A server could answer ALPN with a protocol the client never offered and the client accepted it (RFC 9325 section 3.8 paragraph 4: clients SHOULD abort; ALPACA). The TLS 1.3 engine now aborts with `illegal_parameter` when the answer is not exactly one name from the offered `ProtocolNameList`. **Done 2026-12-06 (branch `smallfixes`) for the rest:** `tls12::Offered::alpn` and `tls10::Offered::alpn` carry the offered list (the facade passes it, `tls12::Config::alpn` builds it for the direct TLS 1.2 and DTLS 1.2 clients) and the TLS 1.2, DTLS 1.2 and legacy engines abort with `illegal_parameter` on an answer outside it; ROADMAP row "ALPN answers are checked against what the client offered in every client engine", tests in `tests/smallfixes.rs`, `docs/notes/smallfixes.md`. | `rw3_3_an_alpn_answer_the_client_did_not_offer_aborts_the_handshake` |
| RW3-4 | Low | `tlskit connect` | The ALPN protocol, a peer-chosen string, was printed as lossy UTF-8: an escape sequence from a hostile server reached the operator's terminal. Every other peer string the tool prints is escaped already (certificates by `x509kit`'s renderers, JSON by `json.rs`). Fixed with `names::printable`. | `tlskit-cli: rw3_4_peer_text_is_printed_without_control_characters` |

## Checked, not exploitable

Each item below was read for the attack named and left alone; the argument is the record.

* **Binder verification.** `verify_psk_binder_for` recomputes the binder and compares through `ct::eq` (length first, a
  public value); the truncation point is computed from the extension's own length (`raw.len() - (offer.len() -
  binders_offset)`) and the extension must be last (`accept_psk` refuses otherwise), so the binder covers every octet
  before the binders list. After a HelloRetryRequest the prefix `message_hash || HelloRetryRequest` is added. A binder
  of the other kind (`res binder` against `ext binder`) does not verify because the label is part of the key.
* **Ticket age arithmetic.** `obfuscated_ticket_age` is a `u32` and the ticket lifetime is at most 7 days
  (604 800 000 ms, below 2^32), so `deobfuscate_age` (wrapping) recovers the age exactly; the server compares
  `abs_diff` in `u64` against the window, so nothing wraps or goes negative. A clock that went backwards makes
  `now_ms - issued_ms` fail (`checked_sub`) and the ticket is refused; the client side likewise (`age_ms` is `None`).
* **`ReplayState` capacity.** It rejects when full and never evicts, so an attacker cannot push an entry out; the only
  way to fill it is to present valid binders (a ticket or PSK). An external PSK entry never expires, which the type's
  documentation says (a store the caller persists is the answer).
* **Early data acceptance.** Every condition is tested before the replay defence is asked (the first identity, suite,
  ALPN, `max_early_data_size`, skew), the defence last, so a refused ClientHello is never recorded for nothing. An
  early record is delivered through `poll_early_data`, never as `Event::ApplicationData`; `EndOfEarlyData` is accepted
  only in `WaitEndOfEarlyData`; a record under the early keys other than application data or `EndOfEarlyData` ends the
  connection. Accepted and rejected early data share no state: the rejected path installs a probe receiver and drops
  records that fail under the handshake keys within a byte budget.
* **`psk_ke` key schedule.** Both engines use `Hash.length` zero octets as the (EC)DHE input when no `key_share`
  was exchanged; the client refuses a `key_share` in a ServerHello that selected `psk_ke` only.
* **Post-handshake authentication (TLS 1.3).** The context of a request is matched exactly; each request has its own
  transcript (`ClientHello..client Finished` plus that request, table 2 of RFC 9846 section 4.4.1), so a response to
  one request cannot be replayed against another; a used context is never reused; at most eight requests are
  outstanding; while a response is under way only its next message is accepted and `KeyUpdate` is refused. The
  Finished key is the *current* `client_application_traffic_secret`, which `KeyUpdate` advances.
* **Client authentication, can a handshake complete without it?** TLS 1.3: with a request in the main handshake the
  state machine requires `Certificate` (an empty one is `certificate_required` under `Required`), then
  `CertificateVerify` if the chain is not empty, then `Finished`; `client_authenticated` is set only by `accept_client`
  after the Finished that follows an accepted `CertificateVerify`. TLS 1.2: `Certificate` is expected after
  `ServerHelloDone`, a non-empty chain moves to `WaitCertificateVerify` and a `ChangeCipherSpec` there is refused; the
  signature covers all handshake messages before it. Every message order that skips one is `unexpected_message`. A
  server in `post_handshake_only` mode completes without authentication by design and says so (check
  `client_authenticated()`). A resumed connection reports `client_authenticated() == false` (it did not authenticate on
  this connection); that fails closed. A ticket from a session that did not authenticate resumes on a server that
  requires it only if the two share a ticket key and differ in policy, a deployment decision.
* **FFDHE.** `1 < Y < p - 1` and the exact length are checked; the shared secret keeps its leading zeros; the safe
  prime means a value outside the prime-order subgroup can leak only the low bit of an ephemeral exponent, which a
  single connection never reuses (the module says so). The exponent has 225 to 400 bits as RFC 7919 recommends.
* **P-521.** `from_random_octets` masks the seven surplus bits before the range check (rejection sampling on 521 bits),
  public points are checked on the curve with both coordinates below `p`, cofactor 1.
* **Group code points in TLS 1.2.** `0x0019` (secp521r1) is a legal TLS 1.2 curve and both TLS 1.2 engines handle it;
  a finite-field code point (256 to 511) offered to the TLS 1.2 server yields no suite and `insufficient_security`
  (RFC 7919 section 4), and a ServerKeyExchange that names a group the client did not offer, or one it cannot compute,
  is `illegal_parameter`.
* **Legacy TLS downgrade.** The facade chooses the legacy engine from the ServerHello `legacy_version` only when
  `legacy_tls` is `Allowed` and the version is at or above the floor; otherwise the TLS 1.2 engine gets the hello and
  refuses it. An active attacker who rewrites the version cannot complete the handshake: the Finished messages and
  the key derivation differ between 1.0/1.1 and 1.2 (PRF and hash). The combined hello enforces the `DOWNGRD`
  sentinels in the legacy engine (`offered_tls12_or_later` is true for the facade) and in the TLS 1.2 engine.
* **Legacy CBC.** `open_cbc_body` runs the HMAC over a public number of bytes for every claimed padding length (the
  padding scan covers 255 octets, the candidate MAC loop `0..=pmax` with selection by mask); the only secret-dependent
  value is which candidate is kept. Every failure is `bad_record_mac`; the crate never names `decryption_failed`.
  The 1/n-1 split is applied by the sender only for the implicit IV.
* **DTLS 1.3 record layer.** The ciphertext must be at least 16 octets before the mask is taken (`TooShort`), the
  sequence is reconstructed from the highest *authenticated* number only, a record is checked against the window after
  deprotection and the window is updated only after the tag verifies, the nonce uses the 64-bit number without the
  epoch (RFC 9147 section 4 paragraph 16), and the sender stops at the AEAD usage limit and asks for a key update 1024
  records earlier. A forged record counts toward the 2^36 forgery limit; that is the RFC's own rule.
* **`RsaVerifyPolicy::AcceptMissingNullParameters`.** Both canonical blocks are rebuilt and compared with the whole
  encoded message in constant time; nothing is parsed, so no third form (garbage after the digest, a longer
  parameter field) is accepted, and the signature length must equal the modulus length.
* **`Send` caches.** `SessionCache12` and `TicketLedger` run the caller's closure exactly once under the caller's lock
  and fail closed when it does not run. Spending is one step under the lock, so of two connections presenting one
  ticket one wins. A poisoned `std` lock is recovered by `LockedLedger` (the state is a list of nonces that a
  panicking closure cannot leave half written: `spend` is a `retain` and a `push_back`).
* **CLI.** Under `--insecure` the leaf's signature over the handshake is still verified and a failed signature is
  rejected (only a key that cannot be read is let through, and recorded as unchecked); `--pin` compares in constant
  time and also verifies the signature; the fingerprints go to stderr whatever `--quiet` says; JSON output goes
  through `json.rs`, which escapes `"`, `\`, every control character, DEL, U+2028 and U+2029; certificate strings come
  through `x509kit`'s escaping renderers; raw peer data is written to stdout only by `connect` without `--json`, which
  is its purpose. Output sizes are bounded by the engines' record limits.

## What a later reviewer should look at

* RW3-3's gap (the TLS 1.2 and legacy engines could not test the ALPN answer) is closed: see `docs/notes/smallfixes.md`.
* The DTLS 1.2 client authentication flights share the TLS 1.2 engine's checks; the fragment reassembler
  (`dtls_frag`) hands the engine whole messages, so the transcript is the assembled form. Not examined line by line.

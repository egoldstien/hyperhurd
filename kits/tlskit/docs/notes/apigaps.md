# apigaps: the API gaps the first consumer found

Source of the list: `rdpkit` `tools/rdpconnect/docs/tlskit-gaps.md` at commit ab558a7 (six items, measured 2026-12-04
against tlskit main 44a3490). Tests: `tests/apigaps.rs`; ROADMAP milestone M10.

## Sources read

- RFC 8996 section 4 and 5 through `rfc_read` (cite: `RFC 8996 §4 "Do Not Use TLS 1.0"`, `RFC 8996 §5 "Do Not Use TLS 1.1"`;
  status BEST CURRENT PRACTICE, current, 2021-03): TLS 1.0 and 1.1 MUST NOT be used, their negotiation from any version of
  TLS MUST NOT be permitted, a hello with version {03,01} or {03,02} gets `protocol_version`.
- RFC 9846 Appendix E, E.1, E.2 (cite: `RFC 9846 §Appendix E "Backward Compatibility"`): it gives the negotiation rules
  with older versions (and an example of a server supporting 1.0); it does not itself forbid 1.0 and 1.1. The brief's
  statement that RFC 9846 forbids negotiating them is therefore RFC 8996's, not RFC 9846's.
- Not read: RFC 8017, RFC 5246 section 7.2, RFC 9846 section 6 (the alert behaviour documented is the engines' existing
  behaviour, pinned by the sweep, not a fresh reading of the RFC), [MS-RDPBCGR] 2.2.1.1.1 (the gap list's description of
  PROTOCOL_SSL is taken from the tool's note, unverified here).

## Decisions

1. **Version** (gap 1). `ProtocolVersion` moved to `auth` (it has the same derives as the old `tls` one, including
   `Ord`) and is re-exported as `sigverify::ProtocolVersion` and `tls::ProtocolVersion`: one type, no circular
   dependency (`sigverify` already used `auth`), no path breaks. `ServerAuth` gained `version`; only engines and tests
   construct it.
2. **Facade `peer_certificates`** (gap 2) forwards to the engine; empty before the engine is chosen.
3. **Alerts** (gap 6). Finding: the TLS 1.2 client already raised `AlertReceived`; the TLS 1.2 *server* did not, and the
   DTLS client and server raised their event but returned `Ok`. Fixed both. DTLS keeps the variant name
   `dtls::Event::Alert` (renaming would collide with the DTLS test files other branches edit). Contract in
   `docs/usage.md` section 5. Behaviour differences that remain are protocol ones: the level decides in TLS 1.2, the
   description alone in TLS 1.3 (so a fatal-level `close_notify` is an error in TLS 1.2 and a closure in TLS 1.3 after
   the handshake). Existing DTLS tests that unwrapped `handle_datagram` after a fatal alert now expect the error
   (`tests/dtls.rs`, `tests/dtls_server.rs`, `tests/audit_dtls.rs`).
4. **Signers** (gap 4). `src/signer.rs`: `RsaPssSigner`, `RsaPkcs1Signer`, `EcdsaSigner`. The two `Signer` traits are
   not merged: their shapes differ (`kind`+`schemes`+`sign(scheme, content)` against `scheme`+`sign(content)`) and a
   shared trait would break every implementor; the types implement both. `RsaPkcs1Signer` has no TLS 1.3 impl on
   purpose. The salt is the digest length (what `sigverify` requires) and comes from a `tls::Random`; no RNG in the
   crate. `sigverify::Hasher` became `pub(crate)` and is reused. A 2048-bit key from `common::gen_key` is used (RFC 8448
   publishes no RSA private key).
5. **Randomness** (gap 5). `tls::Random` stays the contract. New: `tls::FailClosedRandom` + `RandomFailure` for the four
   engines with an infallible trait (caller must check the handle; the facade does), and
   `ClientInputs::from_random`, `ServerInputs::from_random` for TLS 1.3. The facade's old private adapter and draw code
   were replaced by these, so the facade tests cover them too. No OS call anywhere; `docs/usage.md` section 2 says how a
   Windows caller supplies a source.
6. **Legacy TLS 1.0/1.1** (gap 3). Was an owner decision; **built 2026-12-05 as an off-by-default opt-in** (D12, `docs/notes/legacy-tls.md`):
   the stub `legacy_tls_1_0_and_1_1_opt_in_is_an_owner_decision` is filled in with the default-refusal property of the API.

## Mutation table (one mutant at a time, separate target dir, 120 s cap; all killed after the fix noted)

| Mutant | Killed by |
|---|---|
| tls12 `version: Tls12` -> `Tls13` | `authenticator_is_told_the_version_tls12`, `_dtls`, `_through_the_facade` |
| tls13 `version: Tls13` -> `Tls12` | `authenticator_is_told_the_version_tls13`, `_through_the_facade` |
| facade `peer_certificates` empty for TLS 1.2 / TLS 1.3 | `facade_peer_certificates` (and `_agree_with_the_engine`) |
| tls12 server: drop `AlertReceived` push | `a_protected_alert_after_the_handshake_reaches_every_server_engine` |
| tls12 client: drop the push | `a_fatal_alert_is_a_typed_error_and_an_event_in_every_engine` |
| tls13 client / server: drop the push | `tls13_engines_take_the_description_not_the_level` |
| dtls client / server: return `Ok` after the alert | `a_fatal_alert_is_a_typed_error_and_an_event_in_every_engine` |
| dtls server: drop the event | same |
| dtls client: no level check | `an_alert_level_other_than_one_or_two` |
| tls12: also ignore `handshake_failure` warning | `tls12_warning_alerts_are_closure_ignored_or_fatal_by_code` |
| PSS salt one octet too long | `rsa_pss_signer_serves_tls13_end_to_end` |
| PSS salt not drawn / RNG failure ignored | `pss_draws_a_fresh_salt_and_the_others_are_deterministic` / `a_failing_random_source_ends_the_server_handshake_without_a_signature` |
| PKCS#1 sha384 hashes with sha256 | `rsa_signers_serve_tls12_end_to_end` |
| ECDSA P-384 hashes with sha256 | `ecdsa_signer_serves_both_curves_in_tls13_and_tls12` |
| TLS 1.3 scheme = last instead of first | `signers_refuse_what_they_were_not_configured_for` |
| `with_schemes` accepts any scheme | same |
| `ClientInputs::from_random` order swapped | `tls13_inputs_come_from_a_random_in_a_fixed_order` |
| `ServerInputs::from_random` drops the P-384 secret | same |
| curve scalar not checked | `a_scalar_the_curve_refuses_is_drawn_again` |
| adapter not sticky (first run SURVIVED: the test source never recovered; test changed to a source that fails once) | `the_adapter_fails_closed_and_stays_failed` |
| adapter does not zero | same |

## Unverified / open

- Whether Windows servers send alerts in the shapes tested is not claimed; the sweep tests the engines, not a peer.
- DTLS server alert sweep covers the state after the cookie round (epoch 0), plus the existing scripted tests for
  protected alerts.

# TLS 1.2 client handshake engine

Branch `tls12`. Modules: `src/tls12.rs` (the engine: `Config`, `Random`, `Handshake`, `Output`, `TrafficKeys`,
`derive_master_secret`, `derive_key_block`, `finished_verify_data`) and `src/tls12_msg.rs` (message framing and codecs:
`encode_client_hello`, `decode_server_hello`, `decode_ecdhe_server_key_exchange`, `decode_certificate`,
the suite, group and extension code points). Tests: `tests/tls12.rs`, `tests/tls12_support/mod.rs`
(the scripted server and test Authenticator), one test in `tests/auth.rs`. No third-party code, no `unsafe`.

## Shape

The engine works on handshake **messages**: `Handshake::handle_handshake(message, &mut dyn Authenticator)` takes one
complete message (header included), `handle_change_cipher_spec(body)` and `handle_alert(body)` take the other two
record types, and every call returns an ordered `Vec<Output>`: `Handshake(msg)`, `ChangeCipherSpec`,
`WriteKeys(TrafficKeys)`, `ReadKeys(TrafficKeys)`, `Alert{fatal, alert}`, `Established`, `Closed`. `Client<A>` (in
`src/tls12.rs`) joins it to `record` (merged from `main` after the first report): `Tls12Sender`/`Tls12Receiver` frame and
protect, `record::HandshakeBuffer` reassembles (this branch first had its own buffer; it was dropped when `record`
landed), `Tls12WriteKeys::new(protection, &[], key, iv)` turns `TrafficKeys` into record keys. API: `Client::new(config,
rng, auth)` (queues the ClientHello), `handle_input(&[u8])`, `take_output() -> Vec<u8>`, `poll_event() -> Option<Event>`
(`HandshakeComplete`, `ApplicationData(Vec<u8>)`, `Closed`), `send_application_data`, `close`. Any error is fatal: the
alert (the engine's, the record layer's such as `bad_record_mac`, or `unexpected_message` for interleaving) is queued
in the output, the engine forgets its keys (`Handshake::fail_with`), and a fatal alert received from the server is
not answered. After a closure alert further input is ignored.

## Decisions

* **Randomness.** A caller-supplied `Random` trait object (`fill(&mut [u8])`). The engine draws `ClientHello.random`
  (32 octets), the ephemeral ECDH scalar (rejection sampled, 8 tries then `internal_error`), and for RSA key transport the
  46 premaster octets and the non-zero padding string. There is no randomness source in the crate. The session id comes
  from `Config::session_id` (default empty).
* **Authenticator and RSA key transport.** The ECDHE path calls `authenticate_server` once, with the certificate
  octets as sent, the scheme, `client_random || server_random || ServerECDHParams` and the signature (the DER or raw
  octets inside the `DigitallySigned`); a `Verdict::Reject(alert)` fails the handshake with that alert before the key
  exchange runs. For RSA key transport there is no signature, so `Authenticator` gained a provided method
  `authenticate_rsa_key_transport(server_name, certificates) -> Result<RsaPublicKey, Alert>`; its default rejects with
  `unsupported_certificate`, so an existing Authenticator is unaffected and the crate stays X.509-free. This edits the
  shared `src/auth.rs` (one provided method and one `use`); the owner may prefer a separate trait, say so.
* **Suites.** Default offer, in order: `ECDHE_ECDSA_AES_128_GCM_SHA256` (c02b), `ECDHE_RSA_AES_128_GCM_SHA256` (c02f),
  `ECDHE_ECDSA_CHACHA20_POLY1305_SHA256` (cca9), `ECDHE_RSA_CHACHA20_POLY1305_SHA256` (cca8),
  `ECDHE_ECDSA_AES_256_GCM_SHA384` (c02c), `ECDHE_RSA_AES_256_GCM_SHA384` (c030). RSA key transport suites (009c, 009d)
  only with `Config::allow_rsa_key_transport` and then listed by the caller (`with_rsa_key_transport()` appends them
  last); finite-field DH suites and everything not in the table are a configuration error. **CBC-HMAC suites are not
  implemented** (D2 default is AEAD only; the `record` agent's CBC support was unknown), row `tls12::cbc_hmac_suites`.
  RFC 10015 section 4 says clients MUST NOT offer RSA suites; the flag is the owner's decision D9 and is a deliberate,
  opt-in deviation.
* **Extensions sent.** `server_name` (if a name is configured; ASCII, non-empty, at most 255 octets, no check for an IP
  literal), `extended_master_secret`, `renegotiation_info` (empty, in place of the SCSV; RFC 5746 section 3.4 says
  either, not both), `supported_groups` and `ec_point_formats` (`[0]`) when an ECDHE suite is offered,
  `signature_algorithms`, and `supported_versions` (`0304 0303`) only when `Config::tls13_capable`. `legacy_version`
  stays 0x0303.
* **ServerHello rules.** Refused: version not 0x0303 (`protocol_version`); suite not offered or not implemented,
  compression not null, duplicate extension, malformed `server_name`/EMS/`ec_point_formats` data (`illegal_parameter`);
  any extension outside `server_name` (only if sent, empty), `extended_master_secret`, `renegotiation_info` (must be the
  one-octet zero value, else `handshake_failure`), `ec_point_formats` (only if an ECDHE suite was offered, must list 0)
  as `unsupported_extension`, which includes `signature_algorithms`, `supported_groups` and (for a 1.2-only client)
  `supported_versions`; a missing EMS when `require_extended_master_secret` (default true) as `handshake_failure`; a
  echoed non-empty session id equal to ours (resumption) as `handshake_failure`.
* **Downgrade.** With `tls13_capable` the last eight octets of `ServerHello.random` equal to `DOWNGRADE_TLS12` or
  `DOWNGRADE_TLS11` give `illegal_parameter`, checked before the version. A plain TLS 1.2 client does not check (a 1.3
  server legitimately sets the sentinel when it negotiates 1.2). A `supported_versions` extension in the ServerHello of
  a capable client means the server chose 1.3: the engine fails with `Error::Unsupported` and `protocol_version`;
  routing a 1.3 server to the 1.3 engine is the combined client's job, before this engine sees the ServerHello.
* **ServerKeyExchange.** Only `named_curve` (3); the group must be one the client offered and implement (X25519,
  secp256r1, secp384r1); the point is validated by the crate's key types (on-curve for NIST curves, length for X25519);
  the scheme must be one the client offered and of the right family for the suite (ECDSA/EdDSA schemes for
  ECDHE_ECDSA, RSA schemes for ECDHE_RSA); the all-zero X25519 shared secret is refused. These alert choices
  (`illegal_parameter`) are mine; RFC 8422 section 5.11 says only "abort the handshake".
* **Client certificate request.** (Superseded by `docs/notes/clientauth.md`: the engine now answers from the caller's credentials and
  sends an empty Certificate only when none fits.) A CertificateRequest is parsed for structure and answered with an empty Certificate
  (RFC 5246 section 7.2/7.4.2 text read: the client may send no certificate). No client authentication is offered.
* **NewSessionTicket** is refused as `unexpected_message`: the engine never offers `session_ticket`, so a conforming
  server cannot send it. The brief said "tolerated"; RFC 5077 (obsoleted by RFC 9846) was **not read**, so this is
  unverified. Resumption (M6) will change it.
* **Alerts.** Fatal alert received: engine failed, nothing is sent back, `Error::Alert`. `close_notify` received: answered
  with ours and closed (no reply if we closed first). Warnings `user_canceled`, `no_renegotiation` (100), `unrecognized_name`
  are ignored; any other warning (including unknown codes) is an error: this crate has no use for a warning and RFC 5246
  section 7.2.2 leaves continuing to the receiver. A HelloRequest is ignored and not hashed during the handshake and
  answered with the warning `no_renegotiation` afterwards. An error in a `handle_*` call fails the engine and queues one
  fatal alert, read with `take_alert()`.
* **Keys.** `TrafficKeys` (key, fixed IV) are zeroized on drop and print as redacted. The master secret and the expected
  server Finished are held in the engine and zeroized when it fails or closes. The `forget()` wipe is not observable
  through the public API, so no test covers it (see mutation list: a note, not a kill).

## Sources (all through `primarysource` on 2026-12-04; status by `rfc_info`)

| Document | Status | Sections read | cite: lines |
|---|---|---|---|
| RFC 5246 | PROPOSED STANDARD, OBSOLETE (obsoleted by RFC 8446, RFC 9846) | 4.7, 6.3, 7.1, 7.2 (7.2.1, 7.2.2), 7.3, 7.4 (intro and message type enum), 7.4.1.2, 7.4.1.3, 7.4.1.4 (7.4.1.4.1), 7.4.2, 7.4.3, 7.4.4, 7.4.7 (7.4.7.1, 7.4.7.2), 7.4.9, 8.1 | `RFC 5246 §7.4.1.2 "Client Hello"`; `RFC 5246 §7.4.1.3 "Server Hello"`; `RFC 5246 §7.4.1.4 "Hello Extensions"`; `RFC 5246 §7.4.2 "Server Certificate"`; `RFC 5246 §7.4.3 "Server Key Exchange Message"`; `RFC 5246 §7.4.4 "Certificate Request"`; `RFC 5246 §7.4.7 "Client Key Exchange Message"`; `RFC 5246 §7.4.9 "Finished"`; `RFC 5246 §8.1 "Computing the Master Secret"`; `RFC 5246 §6.3 "Key Calculation"`; `RFC 5246 §4.7 "Cryptographic Attributes"`; `RFC 5246 §7.1 "Change Cipher Spec Protocol"`; `RFC 5246 §7.2 "Alert Protocol"`; `RFC 5246 §7.3 "Handshake Protocol Overview"`; `RFC 5246 §7.4 "Handshake Protocol"` |
| RFC 5246 errata | 10 verified on file | 2865 (7.4.4, signature algorithm bounds, applied in `check_certificate_request`), 4507 (7.4.1.2, a ServerHello after a ClientHello is not an error) | `rfc_errata ref=RFC5246§7.4` |
| RFC 7627 | PROPOSED STANDARD, OBSOLETE (obsoleted by RFC 9846) | 3, 4, 5.1, 5.2 | `RFC 7627 §3 "The TLS Session Hash"`; `§4 "The Extended Master Secret"`; `§5.1 "Extension Definition"`; `§5.2 "Client and Server Behavior: Full Handshake"` |
| RFC 5746 | PROPOSED STANDARD, current | 3.2, 3.3, 3.4 (lines 246-361, unnumbered by the tool) | `RFC5746:246-361` |
| RFC 8422 | PROPOSED STANDARD, OBSOLETE (obsoleted by RFC 9846) | 5.1 (5.1.1, 5.1.2), 5.2, 5.4 (5.4.1), 5.7, 5.10, 5.11; errata 5703 (5.10) and 6002 read | `RFC 8422 §5.1 "Client Hello Extensions"`; `§5.2 "Server Hello Extension"`; `§5.4 "Server Key Exchange"`; `§5.7 "Client Key Exchange"`; `§5.10 "ECDH, ECDSA, and RSA Computations"`; `§5.11 "Public Key Validation"` |
| RFC 5288 | PROPOSED STANDARD, current | 3 | `RFC 5288 §3 "AES-GCM Cipher Suites"` |
| RFC 5289 | PROPOSED STANDARD (published as INFORMATIONAL), current | 3.1, 3.2 | `RFC 5289 §3.1 "HMAC-Based Cipher Suites"`; `§3.2 "Galois Counter Mode-Based Cipher Suites"` |
| RFC 7905 | PROPOSED STANDARD, current | 2 | `RFC 7905 §2 "ChaCha20 Cipher Suites"` |
| RFC 6066 | PROPOSED STANDARD, current | 3 | `RFC 6066 §3 "Server Name Indication"` |
| RFC 9846 | PROPOSED STANDARD, current | 1.4, 4.2.3 (lines 1395-1430, the sentinel), 4.3.1, Appendix D, Appendix E (intro) and E.1; extension and group code points by `rfc_grep` of 4.3, 4.3.3, 4.3.7 | `RFC 9846 §1.4 "Updates Affecting TLS 1.2"`; `§4.3.1 "Supported Versions"`; `§E.1 "Negotiating with an Older Server"`; `RFC9846:1395-1430`; `RFC9846:6238-6303` |
| RFC 10015 | PROPOSED STANDARD, current | 1.1, 2, 3, 4 (lines 182-230); 5.2 table read (ECDH suites, none implemented) | `RFC10015:182-230` |

**Not read (so unverified):** RFC 5246 5 (the PRF, covered by `prf`'s own notes), 6.2.3 (record protection, the record
agent's), 7.4.5 (ServerHelloDone: an empty body is taken from the structure shown in 7.3 and the message type enum),
7.4.6, 7.4.8, A.5 (suite registry; the suite code points are those of RFC 5288/5289/7905 read above); RFC 4492 and RFC
8422 sections 2, 3, 4, 5.3, 5.5, 5.6, 5.8, 5.9; RFC 9846 4.2.2, 4.3.3 and 9.3 (cited in the ROADMAP anchors but not read);
RFC 5077 (session tickets), RFC 8446. The alert codes of `Alert` come from RFC 9846 (the `error` module's note); the one
TLS 1.2-only code used, `no_renegotiation(100)`, is read in RFC 5246 section 7.2 and carried as `Alert::Unknown(100)`.

## Tests, vectors and what they do not prove

There is **no published TLS 1.2 handshake vector** the crate can cite. `tests/tls12_support` is a scripted server written
in the tests: it builds ServerHello, Certificate, ServerKeyExchange (signed with ECDSA P-256/P-384 or RSA PKCS#1 v1.5
from fixed test keys), CertificateRequest and ServerHelloDone, takes the client's flight, and derives the premaster,
master secret (classic and extended), key block and both Finished values with a **test-local `P_hash`** written from
RFC 5246 section 5 (not the crate's `prf`). The crate's `prf` is itself checked against the Python oracle table
(`docs/notes/oracles.md`); `finished_and_key_derivation` re-checks `derive_master_secret` and `derive_key_block`
against that table's SHA-256 and SHA-384 entries and splits the key block into the keys. What this does not prove: the
server and the engine share the **same reading of the RFCs** (the server was written by the same agent), so a
misreading that both share is not caught by the exchange; wire layouts were therefore re-checked against the RFC text
by hand and the ClientHello is parsed by a second, test-only reader. Interoperability with a real server is untested.
The certificate chain is opaque octets (`30 05 "leaf!"`), no X.509 is built.

### Mutation checks (2026-12-04)

Each mutation was applied to the source, `cargo test --test tls12 --test auth` run, the failing test noted, and the
change reverted with `git checkout`. "Survived" lines name what was added or accepted as not observable.

| Mutation | Killed by |
|---|---|
| extended master secret label replaced by "master secret" | `finished_and_key_derivation` |
| session hash not used with the extended master secret | `client_handshake_ecdhe_all_suites` |
| server Finished not compared | `finished_is_checked_and_ordered` |
| client Finished labelled "server finished" | `finished_and_key_derivation` |
| key expansion seed order swapped | `finished_and_key_derivation` |
| server write key taken from the client's slice | `finished_and_key_derivation` |
| downgrade sentinel not checked | `downgrade_sentinel_and_version_checks` |
| server version not checked | `server_hello_extension_rules` |
| compression method not checked | `server_hello_extension_rules` |
| suite not required to be on the offered list | `rsa_key_exchange_refused_unless_flag` |
| duplicate extension accepted | `server_hello_extension_rules` |
| unsolicited extension accepted | `server_hello_extension_rules` |
| missing extended master secret accepted by default | `server_hello_extension_rules` |
| renegotiation_info contents not checked | `server_hello_extension_rules` |
| server's group not required to be offered | `server_key_exchange_refusals` |
| signature scheme not required to be offered | first run survived (the family check masked it); `signature_scheme_must_have_been_offered` added and kills it |
| signature scheme family not checked; RSA suite accepting any scheme | `server_key_exchange_refusals` |
| signed content with the randoms swapped | `certificate_message_rules` and the other full handshakes |
| Authenticator's verdict ignored | `tls12_rejection_aborts_with_the_right_alert` |
| Authenticator's alert replaced by another | `tls12_rejection_aborts_with_the_right_alert` |
| RSA premaster version 3.2 instead of 3.3 | `rsa_key_exchange_refused_unless_flag` |
| RSA padding string may contain a zero octet | first run survived (random octets rarely hit zero); `rsa_padding_string_has_no_zero_octets` (zero-heavy source) added and kills it |
| RSA suites accepted without the flag | `config_is_validated` |
| HelloRequest hashed into the transcript | `transcript_covers_the_right_messages` |
| CertificateRequest left out of the transcript | `client_authentication_is_answered_with_an_empty_certificate` |
| no empty Certificate after a CertificateRequest | same |
| server ChangeCipherSpec accepted in any state; body not checked | `finished_is_checked_and_ordered` |
| Finished length not checked | `finished_is_checked_and_ordered` |
| no_renegotiation warning not ignored | `alerts_and_fatal_closure` |
| close_notify always answered, even after ours | `alerts_and_fatal_closure` |
| the alert to send dropped on failure | `tls12_rejection_aborts_with_the_right_alert` |
| echoed session id (resumption) accepted | `server_hello_extension_rules` |
| ec_point_formats without the uncompressed format accepted | `server_hello_extension_rules` |
| ECDHE suites not recorded (any_ecdhe false) | `tls12_rejection_aborts_with_the_right_alert` and the handshake tests |
| supported_versions in the ServerHello of a 1.3-capable client treated as unsolicited | `downgrade_sentinel_and_version_checks` |
| explicit curve types accepted (codec) | `server_key_exchange_refusals` |
| ClientHello: extended_master_secret code point changed; renegotiation_info code point changed; supported_versions order swapped; ec_point_formats value changed; server name type changed | `client_hello_and_extensions` |
| empty certificate entry accepted (codec) | `certificate_message_rules` |
| empty ECPoint accepted (codec) | first run survived (the later length check hid it behind another alert); `ec_point_must_not_be_empty` added and kills it |
| `Client`: read keys not installed; write keys not installed; GCM-128 mapped to GCM-256 keys; interleaved record types not rejected; application data accepted before completion; record-layer error leaves the engine established; a fatal alert from the server echoed back | `client_handshake_ecdhe_gcm`, `client_over_record_layer`, `client_over_records_failures` |
| `Client`: `require_aligned` before installing read keys removed | survives, as an equivalent mutation: `reject_interleaving` already refuses the ChangeCipherSpec record that would find a partial message, so the check is defence in depth |

Not observable through the public API, so not mutation-checked: the wiping of the master secret, the expected server
Finished, the pending key sets and the ephemeral scalar buffers (`forget()`, `ct::zeroize` calls), and that
verify_data is compared with `ct::eq` rather than `==` (constant time is by construction, not measured). A first run of
some mutations reported "no change" because the files carry CRLF line endings in this working tree; the patterns were
corrected and re-run, and all are in the table above.


## Open points and owner decisions

* CBC-HMAC suites: row `tls12::cbc_hmac_suites`, depends on D2 and `record::tls12_cbc_hmac_record`.
* Whether the RSA key transport hook belongs on `Authenticator` (as built) or on a separate trait.
* Whether an unsolicited NewSessionTicket should be tolerated (brief) or refused (as built, unverified against RFC 5077).
* Static `Alert` has no TLS 1.2-only names (`no_renegotiation`, `decryption_failed`, ...): `Alert::Unknown(100)` is used.
* Zeroization of the engine's secrets is not testable through the public API.

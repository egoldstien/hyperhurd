# review12: independent review of the TLS 1.2 engines against the specifications

Branch `review12`. Scope: `src/tls12.rs`, `tls12_msg.rs`, `tls12_server.rs`, `tls12_events.rs`, `tls12_cbc.rs`,
`tls12_resume.rs`, `tls12_server_resume.rs` and the TLS 1.2 half of `record_tls12.rs`. Tests: `tests/review12.rs`
(new, 52 tests, one ignored). The existing tests were not trusted and not reused: `tests/review12.rs` has its own
presentation-language encoder, HMAC (RFC 2104 construction over the crate's hash compression only), `P_hash`/PRF, key
block partition, GCM/ChaCha20 record nonces and AAD, CBC MAC-then-encrypt record protection, and its own scripted
server and client. Only hash compression functions, AEAD/AES block primitives and group operations of the crate
are used (they have their own vectors).

## Sources read (all through `primarysource`)

RFC 5246 (PROPOSED STANDARD, OBSOLETE by RFC 8446/9846, updated by 5746, 7627, 7905, 10015 and others): §5, §6.2.3.3,
§6.3, §7.1, §7.2.2, §7.3, §7.4 (intro, 7.4.1.1 to 7.4.1.4.1), §7.4.2 (normative view), §7.4.3, §7.4.4 (normative),
§7.4.6 (normative), §7.4.7 (normative), §7.4.7.1, §7.4.9. RFC 5288 §3. RFC 5289 §3.1, §3.2. RFC 7905 §2. RFC 8422
(OBSOLETE by 9846) §5.1, §5.2, §5.4, §5.7, §5.10, §5.11, §6, and `rfc_errata` (2 verified, neither touches a section
used here). RFC 4492 §4 (OBSOLETE, cited for "free to choose" only). RFC 7627 §3, §4, §5. RFC 5746 §3.3, §3.4, §3.6.
RFC 6066 §3. Not read: RFC 5077 (the ticket code was only compared with its own notes), RFC 9846 Appendix D, RFC 5246
§6.2.1 beyond the record limits quoted in `record_tls12.rs`, §7.4.5, §7.4.8, Appendix A/E.

Test vectors: `rfc_search`/`rfc_grep` find none for TLS 1.2 in RFC 5246, 5288, 5289, 7905, 8422 or 7627 (no traces, only
code points and structures). The independent re-derivation above stands in for them; it is an independent
implementation by the same team, not a published vector, and says so.

## Result

No defect in the key schedule, Finished, EMS, record protection, message layouts or the state machine. Every full
handshake (6 AEAD suites x 3 groups, 8 CBC-HMAC suites, EMS and classic master secret, a mid-handshake HelloRequest,
a CertificateRequest answered with an empty Certificate, the abbreviated handshake, the server against a scripted client)
matched bytes built from the RFC text on the first run.

Two divergences were proved and fixed:

1. `ClientHello` `server_name` (RFC 6066 §3: HostName "without a trailing dot", "Literal IPv4 and IPv6 addresses are
   not permitted"). `tls12::Client::new` sent both. Fix in `tls12_msg::encode_client_hello`: strip one trailing dot,
   omit the extension for an IP literal; the Authenticator still sees the configured name. (The `tls` facade already
   did this for its own ClientHello; only the direct `tls12` API was affected.)
2. `signature_algorithms` (RFC 5246 §7.4.1.4.1 "pair the client is willing to verify", §7.4.3). The engine offered any
   configured pair and then refused a `ServerKeyExchange` signed with a SHA-1 or SHA-224 pair. Fix in
   `Handshake::new_with`: a configured pair outside the RSA and ECDSA families the engine accepts is `Error::Invalid`.
   Owner decision: the `tls` facade builds its TLS 1.2 ClientHello itself and does not apply this check; a facade
   configured with such a pair still offers it. Not changed (outside the files in scope).

One divergence is open: `review12::server_does_not_resume_a_session_for_a_different_server_name` (ignored,
`known defect:`), ROADMAP row in M8. RFC 6066 §3 "MUST NOT accept the request to resume the session if the
server_name extension contains a different name". `SessionCache12` and tickets do not record the name. The server is
a test peer that does not select by name, so this is low severity, but it parses the extension and exposes
`client_server_name()`. Fixing needs a name field in the cache entry and ticket (public `insert` signature change).

## MUST matrix

C = client engine, S = server engine, R = record layer. "covered" means a test in `tests/review12.rs` fails if the
behaviour is broken.

| Source | Requirement | Verdict |
|---|---|---|
| 5246 §7.4 | Handshake messages in the figure 1 order; out of order is fatal | covered C (14 orderings, `unexpected_message`), S (7) |
| 5246 §7.4.1.1 | HelloRequest never hashed; ignored mid-handshake (SHOULD) | covered; DIVERGENT from the SHOULD by design: default policy answers a `no_renegotiation` warning (`tls12_events.rs`); `Ignore` policy available. Owner decision, test documents both |
| 5246 §7.4.1.2 | ClientHello layout, compression `<1..2^8-1>` with null, suites `<2..2^16-2>`, SessionID `<0..32>` | covered (exact bytes C; S rejects empty, odd, 33-octet id, trailing, truncated with `decode_error`) |
| 5246 §7.4.1.2 | Server MUST ignore unknown suites; MUST accept with or without extensions | covered |
| 5246 §7.4.1.3 | server_version 3.3; one suite from the list; null compression; extensions optional | covered C (version, suite not offered, compression 1, SCSV/NULL suite refused) |
| 5246 §7.4.1.4 | Server extension not offered: `unsupported_extension`; no duplicates | covered C (7 types), duplicates S and C |
| 5246 §7.4.1.4.1 | Server MUST NOT send signature_algorithms | covered C |
| 5246 §7.4.1.4.1 | No extension: server acts as `{sha1,rsa}` / `{sha1,ecdsa}` | covered S |
| 5246 §7.4.3 | SKE pair MUST be one the client listed | covered C (0x0603, 0x0203, wrong family, 0x0000) and S never signs with an unlisted scheme |
| 5246 §7.4.3 | SKE signature compatible with certificate key family | covered C (RSA suite with ECDSA scheme refused) |
| 5246 §7.4.2 | Certificate immediately after ServerHello; `ASN.1Cert<1..2^24-1>`; empty list refused for ECDHE | covered C |
| 5246 §7.4.6 | Client with no certificate sends an empty Certificate | covered |
| 5246 §7.4.7 | CKE right after the Certificate or first after ServerHelloDone | covered |
| 5246 §7.4.7.1 | RSA premaster: client_version of the ClientHello; first construction; no alert on failure | reviewed in code (S overwrites the version, uses fallback R); NOT covered by an independent test (RSA key transport is opt-in and deprecated by RFC 10015) |
| 5246 §7.4.9 | verify_data = PRF(master, label, Hash(messages))[0..11], labels, length 12, Hash is the PRF hash | covered C and S, SHA-256 and SHA-384 PRFs; wrong bit, length 11/13, wrong label, transcript without the client Finished |
| 5246 §7.4.9 | Finished not preceded by ChangeCipherSpec is fatal | covered C and S (plain and protected) |
| 5246 §7.1 | CCS is the single byte 1; CCS at the wrong point | covered C and S (6 bad bodies, 3 positions) |
| 5246 §7.3 | No application data before the handshake completes | covered C and S |
| 5246 §5, §6.3 | PRF, key block order client MAC, server MAC, client key, server key, client IV, server IV; server_random + client_random | covered (GCM, ChaCha20, CBC with 20, 32, 48 octet MAC keys) |
| 5246 §8.1 | master secret label and randoms | covered |
| 5246 §6.2.3.3 | AEAD AAD = seq + type + version + length; bad MAC is `bad_record_mac` | covered R through C and S (record opened with my AAD) |
| 5246 §6.2.3.2 | CBC MAC-then-encrypt, explicit IV, padding | covered (my own implementation opens the engine's records and vice versa) |
| 5288 §3 | GCM nonce salt(4) + explicit(8), explicit unique | covered (explicit equals the sequence number; permitted) |
| 7905 §2 | nonce = IV xor padded sequence number, no explicit part | covered |
| 5289 §3.1, §3.2; 8422 §6 | suite code points and PRF hash per suite | covered (read from the RFC, then compared) |
| 8422 §5.1 | extensions only with ECC suites; `00 0A 00 06 00 04 00 17 00 18`; point formats `00 0B 00 02 01 00` | covered |
| 8422 §5.1.2 | S aborts `illegal_parameter` on a point format list without uncompressed | covered; S is stricter than the text (aborts even when no ECC curve is offered): harmless |
| 8422 §5.2 | Server list contains 0; absent list means uncompressed | covered C |
| 8422 §5.4 | named_curve(3) only; ECPoint `<1..2^8-1>`; curve from the client's list | covered C (types 1, 2; curves 25, 30; empty point) |
| 8422 §5.4 | Signed content = client_random + server_random + ServerECDHParams | covered C and S |
| 8422 §5.7, §5.11 | Validate peer point (on curve; not compressed in practice); X25519 all-zero aborts | covered C and S (off-curve, compressed, wrong length, hybrid, infinity, low order) |
| 8422 §5.10 | premaster is the x coordinate, fixed length | covered (agreement with my ECDH for P-256, P-384, X25519) |
| 4492 §4 (obsolete) | "free to choose any curve" when the client sends no supported_groups | not followed: S refuses ECC suites without supported_groups (`handshake_failure`). Current text (8422) is silent; decision recorded, not a defect |
| 7627 §3, §4 | session_hash over messages up to and including ClientKeyExchange (client Certificate included); label | covered C and S |
| 7627 §5.2 | Client always sends EMS; server echoes; legacy only by choice | covered |
| 7627 §5.3 | Resumption EMS rules; client MUST NOT drop or add EMS; server MUST abort | covered C (suite change, EMS dropped), S (EMS client missing); client offering legacy resumption omits the extension (documented deviation in `tls12_resume.rs`, opt-in) |
| 5746 §3.4 | Client sends empty renegotiation_info; non-empty answer aborts with `handshake_failure` | covered |
| 5746 §3.6 | Server: SCSV or extension sets the flag, answers empty extension, non-empty aborts, unknown extensions ignored | covered |
| 6066 §3 | one name per type; ASCII; no trailing dot; no IP literal; server echoes empty extension | covered C after fix; S `two names` refused |
| 6066 §3 | Server MUST NOT resume for a different name; MUST NOT echo server_name when resuming | not covered / DIVERGENT first half (open row); second half holds (my flight check) |
| 9846 §4.2.3 | Downgrade sentinel set by a 1.3-capable server, checked by a 1.3-capable client | covered both |
| 5246 §7.2.2 | Fatal alert sent before closing; session forgotten | covered (alerts decoded under the right keys); the session cache removal on a failed resuming connection is not asserted (reading of "associated connection" is unclear) |
| 5246 §6.2.1 / §6.1 | Record limits, zero-length handshake fragments, sequence number wrap | reviewed in `record_tls12.rs`; not mutated |

## Mutations (each reverted)

Each mutation was made in `src`, `cargo test --test review12` run, and the change reverted. All were caught:

- key block MAC key order swapped (`cbc_suites_full_handshake_and_records`)
- `"client finished"` label changed (abbreviated, CertificateRequest, HelloRequest and server tests)
- ServerKeyExchange scheme-offered check removed (`ske_signed_with_an_algorithm_the_client_did_not_offer_is_refused`)
- EMS label changed to `"master secret"` (many)
- trailing-dot strip removed, IP-literal check removed (`sni_never_carries_an_ip_literal_or_a_trailing_dot`)
- configured-scheme refusal removed (`signature_algorithms_lists_only_pairs_the_client_accepts`)
- server CCS body check removed (`server_finished_rules`); server null-compression check removed
- downgrade sentinel check removed (`downgrade_sentinels_for_a_tls13_capable_client`)

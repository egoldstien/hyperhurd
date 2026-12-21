# DTLS 1.2 cookie exchange

Branch `dtls-cookie`. Module `src/dtls_cookie.rs`, tests `tests/dtls_cookie.rs`. Message bodies only (after the DTLS
handshake header); no clock, no randomness source, no I/O, no dependency beyond `hmac`, `hash`, `ct`, `wire`.

## Sources

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 6347 §4.2.1, `cite: RFC 6347 §4.2.1 "Denial-of-Service Countermeasures"` | read in full; `rfc_info`: PROPOSED STANDARD, **OBSOLETE, superseded by RFC 9147** (DTLS 1.3 only) | HelloVerifyRequest `{ProtocolVersion server_version; opaque cookie<0..2^8-1>}`, type 3; ClientHello gains `cookie<0..2^8-1>` after session_id; empty on the first; the client MUST repeat version, random, session_id, cipher_suites, compression_method; the server SHOULD use those to make and check the cookie; cookie limit 255 (32 in earlier DTLS); `Cookie = HMAC(Secret, Client-IP, Client-Parameters)`; change the secret often, accept two for a window or try both; invalid cookie treated as none; several HelloVerifyRequests possible and the client SHOULD answer each; first ClientHello and HelloVerifyRequest are not in handshake_messages or verify_data |
| RFC 6347 §4.2.6, `cite: RFC 6347 §4.2.6 "CertificateVerify and Finished Messages"` | read in full | the initial ClientHello and HelloVerifyRequest MUST NOT be in the CertificateVerify or Finished computation; the MAC is over messages as if unfragmented (the caller's duty, the transcript stores what it is given) |
| RFC 5246 §7.4.1.2, `cite: RFC 5246 §7.4.1.2 "Client Hello"` (obsolete by RFC 9846) | read | session_id `<0..32>`, cipher_suites at least 2, compression_methods at least 1, optional extensions block detected by remaining octets, length must match exactly |
| RFC 6347 errata (9 on file, 0 verified; read `rfc_errata status=all`, first seven) | read | eid 3917 (extensions omitted from the ClientHello in RFC 6347, same extensions tail as TLS) is why the parser accepts one; eid 4103 notes the SHOULD/MUST contradiction about HelloVerifyRequest.server_version (page 15 vs 16): the caller passes `server_version`, the module does not pick one; eid 5186 says "record sequence number" should read message_seq. Unverified reports, none relied on beyond the extensions tail |
| RFC 9147 | `rfc_info` only | current DTLS 1.3, obsoletes RFC 6347; not implemented here |

Not read: RFC 6347 §4.2.2 (handshake header, message_seq), §4.2.4 (retransmission), §4.1 record sequence numbers (the
rule that the server echoes the ClientHello record sequence number in HelloVerifyRequest and its first ServerHello,
§4.2.1 ¶17 and ¶21, belongs to the record and dtls modules and is not implemented here); the ninth erratum;
DTLS 1.0 values (HelloVerifyRequest version `{254,255}` is not used in code). Photuris and IKEv2 cookies not read.

## Decisions

- Covered by the cookie: client_version, random, session_id, cipher_suites, compression_methods, the client address and
  a caller-supplied time bucket. Extensions are not covered (RFC lists the five values only).
- Input layout (this crate's framing; the RFC formula leaves it open): `bucket u64 BE || vec16(address) || version ||
  random || vec8(session_id) || vec16(cipher_suites) || vec8(compression_methods)`, HMAC over it. Length prefixes
  remove concatenation ambiguity. The cookie is the full HMAC output (32 octets with SHA-256, within 255 and within the
  old limit of 32).
- Time: a cookie from bucket `b` verifies in `b` and `b+1`; bucket 0 does not underflow. Secrets: current and previous.
  All four candidates are computed and compared with `ct::eq`, no early exit. Secrets are zeroized on drop; `Debug`
  shows only a count.
- Loop bound: `DEFAULT_MAX_HELLO_VERIFY_REQUESTS = 3`, configurable, a local policy (the RFC gives none). A
  HelloVerifyRequest after another server message is `Invalid`.
- The transcript keeps no HelloVerifyRequest and drops the ClientHello that preceded it; it refuses a HelloVerifyRequest
  after any later message.
- `Verdict::HelloVerifyRequest` is also returned for a bad cookie (§4.2.1 ¶25).

## Mutation checks (each applied once, the named test failed, reverted)

| Mutation | Failing test |
|---|---|
| parse accepts trailing octets after the cookie | `hello_verify_request_codec` |
| bound off by one; cookie not replaced by a later HelloVerifyRequest; `replied` check removed | `cookie_echo_and_loop_bound` |
| transcript not cleared; ClientHello-first check removed; first-flight check removed | `transcript_excludes_first_client_hello_and_hello_verify_request` |
| session_id limit 33; odd cipher_suites allowed; empty compression allowed; trailing-octet check after extensions removed | `client_hello_fields_bounds` |
| version, random, session_id, cipher_suites, compression, address or bucket dropped from the MAC input | `cookie_matches_a_hand_computed_hmac`, `stateless_cookie_covers_the_required_fields` (and others) |
| no grace bucket; grace on the future side; previous secret ignored; rotation drops the old secret | `cookie_time_bucket_and_secret_rotation` |
| `ct::eq` replaced by a prefix match | `stateless_cookie_covers_the_required_fields`, `server_decision_...` |

Open: the engine rows in M5 and M7 (`dtls::client_handshake_with_cookie`, `dtls::server_handshake_with_cookie`) must
use this module; record sequence number echo (§4.2.1 ¶17, ¶21) is theirs; whether the server should default to
`server_version` DTLS 1.0 (SHOULD in RFC 6347, contradicted by erratum 4103) is an owner decision.

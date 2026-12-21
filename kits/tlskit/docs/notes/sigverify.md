# Signature helper (`src/sigverify.rs`)

Status: implemented on branch `sigverify`. Helper for a caller's `Authenticator`: no X.509, key material is extracted
by the caller.

## Sources read through primarysource

| Use | Tool cite line |
| --- | --- |
| Scheme list, PSS/PKCS1/ECDSA semantics, salt = digest length, MGF1 hash = scheme hash, rsae vs pss, legacy, TLS 1.2 deltas | RFC 9846 §4.3.3 "Signature Algorithms" (2026-07, PROPOSED STANDARD, current) |
| CertificateVerify: SHA-1 MUST NOT, verify failure is `decrypt_error` | RFC 9846 §4.5.2 "Certificate Verify" (same edition) |
| TLS 1.2 SignatureAndHashAlgorithm | RFC 5246 §7.4.1.4.1 (2008-08, OBSOLETE, superseded by RFC 8446, RFC 9846) |
| decrypt_error meaning in TLS 1.2 | RFC 5246 §7.2.2¶21 |
| Alert meanings (illegal_parameter, decrypt_error) | RFC 9846 §6.2¶4, located by `rfc_grep` only (text not read in full) |

Not read: RFC 9846 §4.5.1 (Certificate), RFC 5246 §7.4.3 (ServerKeyExchange signature), RFC 8017 sections beyond
those in `rsa.md`, RFC 5480/3279 key encodings, RFC 8448 errata (the vectors are the ones already in
`tests/common/rfc8448.rs`; `rfc_errata` was not re-read here).

## Decisions and unverified points

- The alert for a scheme the version forbids, an unknown scheme, or a key of the wrong type is `illegal_parameter`; the
  RFCs read name `decrypt_error` for a failed signature but no alert for "scheme not allowed in CertificateVerify".
  `illegal_parameter` is this helper's choice, **unverified**. A key the caller passed that cannot be parsed is
  `bad_certificate`, **unverified**.
- TLS 1.2: the curve of an ECDSA key is not compared with the scheme (RFC 9846 §4.3.3, "MUST be prepared to accept a
  signature that uses any curve"). The "weak pair" refusal (SHA-256 or lower on a P-384 key) is a policy of this helper,
  not an RFC rule; `Policy::allow_legacy` lifts it together with the SHA-1 refusal.
- `rsa_pss_pss_*` is verified with the same arithmetic as `rsa_pss_rsae_*`: the difference is the certificate OID of the
  key, which the caller owns (it parses the certificate); the helper cannot see it.
- A TLS 1.2 DTLS 1.2 caller passes `ProtocolVersion::Tls12`.
- Not supported: P-521 and EdDSA (`Error::Unsupported`), MD5, SHA-224 (not recognised).
- RFC 8448 supplies only PSS (rsae, SHA-256) vectors through the helper; PKCS#1 v1.5 and every other scheme are
  checked against signatures produced in the test by the crate's own `rsa` signer (itself checked against RFC 8448 in
  `rsa.md`) and RFC 6979 gives the ECDSA known answers.

## Mutation checks (each applied, tests run, reverted)

| Mutation | Result |
| --- | --- |
| salt length 0 / digest length - 1 | fails (rfc8448, matrix; pss_interchange) |
| MGF1 hash fixed to SHA-256 | fails (matrix) |
| TLS 1.3 scheme gate disabled | fails (rfc8448, matrix, version rules) |
| legacy gate disabled | fails (version rules) |
| TLS 1.3 curve check disabled | fails (rfc6979, key fit) |
| weak-pair check disabled | fails (rfc6979) |
| signature failure alert changed to illegal_parameter | fails (3 tests) |
| PKCS#1 hash fixed to SHA-256 | fails (matrix, version rules) |
| key/scheme mismatch alert changed | fails (key fit) |
| ECDSA `verify_der` replaced by raw `verify` | fails (rfc6979, matrix) |
| SHA-1 scheme mapped to SHA-256 | fails (version rules, matrix) |
| explicit `sig.len() == modulus_len` check removed | **survived**: `rsa` already refuses wrong-length signatures, so the redundant check was deleted from the helper |

# Client certificate authentication (ROADMAP rows B1, B4 and the TLS 1.2 and DTLS rows next to them)

Branch `clientauth`, 2026-12-05. Code: `src/auth.rs` (the types), `src/tls13.rs` (the client), `src/tls13_server.rs`,
`src/tls12.rs`, `src/tls12_server.rs`, `src/tls12_msg.rs`, `src/tls.rs` (the facade), `tlskit-cli` (`connect --cert/--key`,
`listen --request-client-cert`). Tests: `tests/client_auth.rs`, `tlskit-cli/tests/commands.rs`
(`connect_with_a_client_certificate`). Mutations: `docs/notes/mutations-clientauth.md`.

## What was built

| Piece | Where | Notes |
|---|---|---|
| `ClientCredential` (chain as DER blobs, a `ClientSigner`, optional issuer names, optional OCSP response) | `auth` | no certificate is parsed (D8). Every `tls12_server::Signer` is a `ClientSigner`; `tls13_server::SingleSchemeSigner` wraps a TLS 1.3 only signer |
| `select_credential` | `auth` (crate private) | the first credential whose chain is non-empty, whose issuers fit the request's `certificate_authorities` (octet equality; no names in the request, or none stated, always fit) and whose signer has a scheme (in the signer's order) that the request lists and that `usable` accepts: TLS 1.3 refuses PKCS#1 v1.5 and SHA-1, TLS 1.2 requires the key kind (`rsa_sign`/`ecdsa_sign`) to be in `certificate_types` and never sends a chain whose declared signature schemes the request does not list (RFC 5246 7.4.4) |
| `CertificateRequestPolicy` | `auth` (re-exported by `tls13`, `tls`) | what a client does when no credential fits: `SendEmptyCertificate` (default) or `Abort(alert)`. Now in `tls12::Config` too |
| `Authenticator::authenticate_client(&ClientAuth)` | `auth` | default rejects with `bad_certificate`: an Authenticator written for clients never admits a client by accident. `Defer` is refused (`internal_error`) |
| `ClientAuthConfig` / `ClientAuthMode` | `auth`, `ServerConfig::client_auth` in both server engines | `Required` (empty Certificate: `certificate_required` in TLS 1.3, `handshake_failure` in TLS 1.2) or `Optional`; the schemes the server verifies; `certificate_authorities`; `post_handshake_only` (TLS 1.3 only) |
| TLS 1.3 client | `Handshake::set_client_credentials`, `Client::set_client_credentials`, `ClientExtension::PostHandshakeAuth` | main handshake and post-handshake answers share `client_auth_messages` |
| TLS 1.3 server | `ServerHandshake::with_client_authenticator`, `request_client_authentication(context)` | request after EncryptedExtensions, never on a resumed handshake; PHA answers in any order, three messages consecutive, at most eight outstanding |
| TLS 1.2 client and server | `tls12::Handshake::set_client_credentials`, `tls12_server::ServerHandshake::with_client_authenticator` | request after the ServerKeyExchange; CertificateVerify right after the ClientKeyExchange over the raw handshake messages |
| Facade | `tls::Client::set_client_credentials`, `ConfigBuilder::{post_handshake_auth, certificate_request}` | credentials set before the first server octets reach the engine the ServerHello selects |
| CLI | `tlskit connect --cert PEM --key PEM [--post-handshake-auth]`, `tlskit listen --request-client-cert | --require-client-cert [--client-pin PIN]` | the listener verifies only the CertificateVerify under the leaf's own key and the pins; it validates no chain (lab peer) |

## Rules read (through `primarysource`, 2026-12-05; line ranges are those of the tool's text)

* RFC 9846 (PROPOSED STANDARD, current): section 4.3.4 (L1968-1999), 4.3.5 (L2000-2053), 4.3.6 (L2054-2066), 4.4.2
  (L2673-2721), 4.5 with Table 2 (L2722-2783), 4.5.1 to 4.5.1.3 (L2783-3009), 4.5.2 (L3010-3108), 4.5.3 (L3109-3169), 4.7.2
  (L3315-3341). `rfc_info RFC9846`: obsoletes RFC 5246 and 8446; one verified erratum (9040, Appendix E.2, not touched here).
* RFC 5246 (OBSOLETE, superseded by RFC 8446 and RFC 9846; its wire text is the only one for TLS 1.2): section 7.4.4
  (L2981-3087), 7.4.6 (L3110-3207), 7.4.8 (L3484-3540); erratum 2865 (verified, the length bounds of
  `supported_signature_algorithms`) applied in `tls12_msg::decode_certificate_request`.
* RFC 8422 (OBSOLETE, obsoleted by RFC 9846, which does not restate it): section 5.5 (L1107-1158: `ecdsa_sign(64)`) and 5.6
  (L1159-1209). RFC 9846 has no `certificate_types`, so the code point has no current source: this is recorded, not hidden.
* RFC 6066 section 8 (L765-877): `CertificateStatus` for the client's `status_request` entry; erratum 4817 is editorial.
* RFC 8448 section 6 (L2401-3059 of the tool's text; script extraction into `tests/common/rfc8448_clientauth.rs`, the
  source file's SHA-256 is in the file's header); `rfc_errata RFC8448 status=all`: 5645 (the printed X25519 private keys
  are not the clamped ones; the engine clamps, as the existing traces already rely on) and 5720 (DSA pairs in the
  ClientHello, which `tests/client_auth.rs` sends as the raw published list exactly like `tests/traces.rs`).

Not read: RFC 5246 section 7.3 and 7.4.1.4.1 (the TLS 1.2 flight order is taken from the 7.4.4, 7.4.6 and 7.4.8 text
only), RFC 6960 (the OCSP response is opaque), RFC 6347 (no DTLS change), RFC 7250, RFC 8773.

## Decisions and deviations

* **D8 holds.** The core compares opaque octets only: `certificate_authorities` against the issuer names the caller states,
  nothing else. `oid_filters`, `signature_algorithms_cert` and the key usage of the leaf are the caller's when it builds
  its credentials; the engine skips an `oid_filters` it cannot evaluate (4.3.5 allows it) and says so in the matrix (`na`).
* **TLS 1.3 server request.** `signature_algorithms` carries the configured schemes a CertificateVerify may use; when the
  configuration also lists PKCS#1 v1.5 schemes they go in `signature_algorithms_cert` (4.3.3), so a client whose
  certificate chain is RSA-PKCS#1-signed still sees them.
* **`client_authenticated` means the Finished verified.** A CertificateVerify the Authenticator accepted does not count
  until the Finished that closes the answer verifies (found by `tls13_a_post_handshake_answer_is_judged_like_the_handshakes`;
  the first version set it at the CertificateVerify).
* **Post-handshake contexts** are the caller's: the crate has no randomness, so `request_client_authentication` takes the
  context, refuses an empty one (4.4.2: zero length is the main handshake's), a repeated one (MUST be unique) and a ninth
  outstanding request. Unpredictability (SHOULD) is documented as the caller's duty.
* **The client does not police context uniqueness** (a MUST on the server).
* **The client answers each request when it arrives**, so 4.7.2-p3-s2 (a MAY: another order) is `na`; the server accepts any
  order (4.7.2-p3-s1, tested).
* **TLS 1.2 `certificate_types`**: the client maps RSA schemes to `rsa_sign(1)` and ECDSA schemes to `ecdsa_sign(64)`;
  `dss_sign`, the fixed-DH types and the deprecated ECDH ones are never answered.
* **DTLS is exposed (branch `facadeopts`, 2026-12-05).** `dtls::Client::set_client_credentials` and `dtls::Config::tls.certificate_request` carry the
  client side, `dtls_server::Server::with_client_authenticator` with `Config::tls.client_auth` the server side. The engines were the same, so only the
  hand-off and one ordering rule were needed: the DTLS server holds a `ChangeCipherSpec` that overtakes the client's `CertificateVerify`
  (`ServerHandshake::expects_certificate_verify`; without it the server's phase moved to "await ChangeCipherSpec" at the `ClientKeyExchange` and
  a reordered flight 5 failed). Flight 5 is `Certificate`, `ClientKeyExchange`, `CertificateVerify`, `ChangeCipherSpec`, `Finished` (RFC 6347 section
  4.2.4 Figure 1, read); tests in `tests/client_auth.rs` (`dtls_*`) run the crate's DTLS client and server over a lossy, reordering network at
  PMTUs of 1200, 300, 250 and 200 with 2100-octet chains. Mutations: `docs/notes/mutations-facade-options.md`. No third-party DTLS peer was run.
* **No `rfc5246.tsv`** exists on the base commit of this branch; the TLS 1.2 rows are ROADMAP rows only. The owner session
  that adds the matrix should take the evidence from `tests/client_auth.rs`.

## Evidence that is not a unit test

Real-implementation interop, one time, 2026-12-05, loopback, OpenSSL 3.5.6 (Git for Windows `usr/bin/openssl.exe`), the
`tlskit` binary of this branch. The harness is two small shell scripts kept outside the repository; nothing in the test
suite runs OpenSSL. The client certificates are the ones of `tests/data/clientauth/` (provenance in `docs/notes/oracles.md`).

| Direction | Command (abridged) | Cases | Result |
|---|---|---|---|
| tlskit client, OpenSSL server | `openssl s_server -Verify 1 -CAfile clients.pem -www` with `-tls1_3` or `-tls1_2`; `tlskit connect --insecure --cert C --key K` | ECDSA P-256 and RSA-2048 (PSS) client certificates, TLS 1.3 and TLS 1.2: 4 | all four complete; the server logs `verify return:1`, the CertificateVerify and Finished are accepted, tickets follow in TLS 1.3 |
| tlskit client with a key that is not the certificate's | same, `--cert ec.crt --key rsa.key` | 1 | OpenSSL: `wrong signature type` (it does check the CertificateVerify; the CLI cannot know the pair does not match, so `tlskit` itself exits 0 before the alert arrives) |
| tlskit client, post-handshake authentication | `openssl s_server -tls1_3 -verify 1 -ign_eof`, the console command `c` after the handshake; `tlskit connect --post-handshake-auth --cert ec.crt --key ec.key` | 1 | OpenSSL sent a post-handshake CertificateRequest; tlskit answered with Certificate, CertificateVerify and Finished; OpenSSL: `verify return:1` |
| OpenSSL client, tlskit server | `tlskit listen --require-client-cert --once`; `openssl s_client -cert C -key K -tls1_3` or `-tls1_2` | ECDSA and RSA-PSS, both versions: 4 | all four complete; the listener reports the leaf's SHA-256 and the scheme of the CertificateVerify it verified |
| OpenSSL client without a certificate | `s_client` without `-cert` against `--require-client-cert` / `--request-client-cert` | 4 | required: TLS 1.3 `certificate_required`, TLS 1.2 alert 40 (`handshake_failure`); optional: both complete |

Not run against a third party: post-handshake authentication of the tlskit *server* (the CLI listener has no switch that
asks after the handshake; `request_client_authentication` is tested against the crate's own client and the scripted
peer), and any TLS 1.2 client certificate with a key other than ECDSA P-256 or RSA-2048 PSS.

## What the tests check independently of the engines

* `rfc8448_client_authentication_byte_for_byte`: the published client Certificate, CertificateVerify content (checked
  against the published signature, which is replayed because the RFC does not print the private key), Finished, secrets,
  keys and the encrypted record, from the published server flight.
* The scripted TLS 1.3 peer (`tests/common/tls13_peer.rs`, written from the RFC, no shared code) verifies the client's
  CertificateVerify and Finished over its own transcript, in the main handshake and after it, and makes the
  post-handshake request itself.
* The scripted TLS 1.2 server (`tests/tls12_support`) does the same for TLS 1.2 with its own P_hash and its own ECDSA check.

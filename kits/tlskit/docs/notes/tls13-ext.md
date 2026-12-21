# TLS 1.3 extensions of M12: server names and credentials, `signature_algorithms_cert`, certificate status, raw public keys, the combined server

Branch `tls13ext` (2026-12-05). Modules `src/tls13_server.rs`, `src/tls13.rs`, `src/tls13_client.rs`, `src/tls13_msg.rs`, `src/auth.rs`
and `src/tls.rs`. Tests: `tests/tls13_server.rs`, `tests/compliance_rfc9846.rs` and the files named in the ROADMAP rows. Mutation record:
`docs/notes/mutations-tls13-ext.md`. No third-party code, no `unsafe`. RFC 9846 is the current TLS 1.3 (`rfc_info`); every claim below was read
through `rfc_read` with the line ranges of `docs/sources.md`.

## B10: required `server_name`, `unrecognized_name`, and the credential selector

Read: RFC 9846 9.2 paragraphs 7 and 8 (a server MAY require `server_name` and SHOULD answer its absence with `missing_extension`; this already
existed as `ServerConfig::require_server_name`, whose ROADMAP row had been left open without a test, and is now covered at the record level);
RFC 9846 4.5.1.2 paragraphs 6, 7, 8 and 11 (`server_name` guides certificate selection; chains are signed with algorithms the peer advertised when
possible; a fallback chain otherwise; a sender with several certificates chooses by those criteria); RFC 6066 3 paragraphs 7, 13 and 14 (an
unrecognised name: a fatal `unrecognized_name` or continue, a warning-level alert is NOT RECOMMENDED; the server that uses the name SHALL acknowledge
it with an empty `server_name`).

Decisions:

* The engine had one chain in `ServerConfig::certificate_chain` and one `Signer`. It now holds `Vec<ServerCredential<S>>`; `new`/`new_with_groups`
  build a one-element list (the chain is moved out of the config, the config's `server_names` become that credential's names), so every earlier
  caller sees the old behaviour. `new_with_credentials` takes the list and installs `NameSelector`; `with_credential_selector` replaces it.
* `CredentialSelector::select(&CredentialRequest, &[CredentialInfo]) -> Result<CredentialChoice, Alert>` is the SNI-callback hook: the request
  carries the name and the client's `signature_algorithms` (and later the other extensions the choice may depend on), the candidates their names and
  signer schemes. It is not generic over the signer, so it is a plain `Box<dyn ... + Send>`.
* One call per connection: the choice is made at the first ClientHello that needs a certificate (not for a PSK-only hello) and kept across a
  HelloRetryRequest, because the second ClientHello must repeat every extension but the key share, cookie, `early_data`, padding and PSK (4.2.2).
* `NameSelector`: the credentials whose names serve the client's name (exact, case-insensitive, or `*.` for exactly one label); else the catch-all
  credentials (no names: they serve any name, as the earlier empty `server_names` did); if every credential is named and none matches, the policy
  decides (`Abort`: fatal `unrecognized_name`; `Continue`: all the credentials, nothing acknowledged); then the first of those whose scheme the
  client lists, else `handshake_failure` (a name that matches only a chain the client cannot verify is not served another chain silently). The empty `server_name` acknowledgement is sent only when the name was used (`CredentialChoice::name_used`).
* A fatal alert only: this server never sends a warning-level `unrecognized_name`.
* The allow-list `ServerConfig::server_names` keeps its meaning without a selector and now follows `unrecognized_name` too.

Not done: SNI from a resumption ticket is the existing session logic (unchanged); IDNA comparison of names is not done (names are compared as ASCII,
RFC 6066 3 paragraph 10 asks for the RFC 5890 comparison and the engine accepts only ASCII names, `parse_server_name`).

## B6: `signature_algorithms_cert`

Read: RFC 9846 4.3.3 (L1799-1967: paragraph 1, the extension applies to signatures in certificates and `signature_algorithms` also applies to them when
it is absent; paragraph 2, TLS 1.2 implementations SHOULD process it and an implementation with one policy MAY omit it; paragraphs 7 and 8, the legacy
SHA-1 values go last and a server MUST NOT offer a SHA-1 signed certificate unless no valid chain exists without one), 4.5.1.2 paragraphs 7 to 11, 9.2
(mandatory to implement), 4.3 table 1 (CH and CR only; a server sends it only in a CertificateRequest, `ext::IN_CERTIFICATE_REQUEST`).

Decisions:

* The crate parses no certificate, so the signature algorithms of a chain are *declared* by the caller
  (`ServerCredential::chain_signature_schemes`, `ClientCredential::chain_signature_schemes`; a trust anchor or self-signed certificate at the end is
  not listed, 4.3.3 paragraph 8). Empty means not stated and the chain always fits. This is the one honest way to implement 4.5.1.2 paragraph 7 here.
* `auth::chain_fit` has three answers: `Fits` (every declared scheme accepted), `Fallback` (not every one, no SHA-1 involved or SHA-1 advertised) and
  `Refused` (SHA-1 in the chain and neither SHA-1 scheme advertised: 4.5.1.2 paragraph 8 MUST NOT). A selector takes the first `Fits`, else the first
  `Fallback`; the server answers `unsupported_certificate` (the default certificate alert of 4.5.1.2 paragraph 10) when only refused chains can sign,
  and `handshake_failure` when no credential's scheme is offered.
* The client sends the extension only when `Config::signature_algorithms_cert` is set and differs from `signature_algorithms`; the entry
  `ClientExtension::SignatureAlgorithmsCert` is not in the default list, so no existing ClientHello changes by a byte; `Config::with_signature_algorithms_cert`
  adds it. The facade has `ConfigBuilder::certificate_signature_schemes`.
* The server's CertificateRequest already carried the extension when its list holds a scheme a CertificateVerify may not use (B1); a client now reads
  it (an odd length or an empty list is `decode_error`) and ranks its credentials by it.
* TLS 1.2: the combined client's ClientHello carries the extension (a server may ignore it, the TLS 1.2 rows are RFC 5246 text); the TLS 1.2 engines do
  not read it, row 4.3.3-p2-s1 stays `partial`.

## B8: certificate status (OCSP stapling) in TLS 1.3

Read: RFC 9846 4.5.1 and 4.5.1.1 (L2783-3009: the CertificateEntry extensions, "Extensions in the Certificate message from the server MUST correspond to
ones from the ClientHello"; the body of the server's `status_request` MUST be a CertificateStatus; `status_request_v2` is deprecated and a TLS 1.3 server
MUST NOT act on it or send it, which the engines already satisfy by never reading or writing it), 4.3 paragraph 9 (no response to a request that was never
made: `unsupported_extension`); RFC 6066 8 (L765-877: `CertificateStatusRequest`, `OCSPStatusRequest`, `CertificateStatus` with `OCSPResponse<1..2^24-1>`,
paragraph 17: a client that requested and received a response MUST check it and abort with `bad_certificate_status_response(113)` when it is not
satisfactory) and 9 (the alert). RFC 6066 errata 4817 (editorial, `ResponderIDs`) read. RFC 6961 is OBSOLETE (obsoleted by RFC 8446 and 9846) and was not read
beyond `rfc_info`; RFC 6960 (how an OCSP response is interpreted) was not read: nothing here parses a response.

Decisions:

* The hook is `Authenticator::on_certificate_status(&CertificateStatus) -> Verdict`, called per stapled response between decoding the Certificate and the
  CertificateVerify. **The default accepts**, as the owner asked (a hook that rejected by default would make `status_request` unusable until overridden); the
  documentation says so and says what a caller that asks for stapling must do. An accepted response is also an event (`tls13::Event::CertificateStatus`,
  `tls::Event::CertificateStatus`) and an accessor (`Handshake::certificate_status`). `Verdict::Defer` is not offered here: it is `internal_error`.
* The facade offers the extension only in the TLS 1.3 ClientHello (`ConfigBuilder::request_certificate_status`); the TLS 1.2 `CertificateStatus` message (RFC 6066 8,
  handshake type of section 2, not read for this change) is not built: a separate open ROADMAP row.
* The server answers only an `ocsp` request; a request of another status type is not an error and gets no response (the extension body is not
  interpreted past the type). The responder ID list and the request extensions of an `ocsp` request are read for their shape and ignored: the caller supplies
  the response it has.

## B5: raw public keys and certificate type negotiation (TLS 1.3, both roles)

Read, through `rfc_read` (L121-766 of the tool's text of RFC 7250, PROPOSED STANDARD, current; `rfc_errata`: one held for document update, editorial,
on the IANA text): 3 (the `Certificate` payload as a container, `SubjectPublicKeyInfo` as the DER of RFC 5280 4.1, `ClientCertTypeExtension` and
`ServerCertTypeExtension`: a list `<1..2^8-1>` from the client and one value from the server), 4.1 (the client omits types it cannot provide or process and
omits the whole extension when only the default X.509 is left), 4.2 (the server's three outcomes: no support, no common type = fatal
`unsupported_certificate`, common type = answer; `client_certificate_type` only when the server requests a certificate; a single value in
`server_certificate_type`), 4.3 and 4.4 (authentication is only through an out-of-band binding), 5 (the three examples), 6 (the binding is out of band; an
attacker who flips the types is caught by the Finished), 7 (code point 2, extensions allocated, errata 5013). RFC 9846 4.3 (table 1: both extensions are CH and
EE in TLS 1.3, so the answer goes in EncryptedExtensions, not in a ServerHello) and 4.5.1 (`CertificateType` X509(0) and RawPublicKey(2), the single entry
of a raw key list, OpenPGP must not be used). Not read: RFC 7250 Appendix A (an example encoding), RFC 7250 beyond section 7, RFC 6091 (OpenPGP).

Decisions:

* New Authenticator hooks, `authenticate_server_raw_public_key` and `authenticate_client_raw_public_key`, with a `RawPublicKeyAuth` (the DER
  `SubjectPublicKeyInfo`, the scheme, the CertificateVerify content and the signature). The defaults reject with `unsupported_certificate`, so an
  Authenticator written before this existed can never accept a bare key: before this change `ServerAuth::certificates` would have held it and a pinning
  Authenticator that compares octets might have taken it for a certificate.
* The client offers a type list only when the caller configured it (`Config::server_certificate_types`, `client_certificate_types` and the extension entries,
  or the facade fields) and drops each list that holds nothing but X.509 (RFC 7250 4.1). Only 0 and 2 can be configured.
* The facade offers the types in the TLS 1.3 hello only. A connection with a TLS 1.2 floor that meets a TLS 1.2 server which picks a raw key fails closed
  in the TLS 1.2 engine (an extension it did not offer, or a Certificate it cannot read as X.509); RFC 7250 text for TLS 1.2 is about the TLS 1.2 message
  flow and is not built.
* The server's credential carries a chain, a raw key or both (`ServerCredential::raw_public_key`; `chain` may be empty only beside a key); the selector sees
  the offered types and `NameSelector` keeps only credentials that can send one of them (`unsupported_certificate` when none), and the engine then takes
  the first of the client's list the chosen credential can send, so the client's order decides when a credential can send both.
* The client types: `ServerConfig::client_certificate_types` (default X.509 only) lists what the server accepts; the answer is the first of the client's
  list in it. The extension is answered only when the server requests a certificate in the handshake (a post-handshake-only request negotiates nothing,
  RFC 7250 4.2). A client with no credential for the type the server picked sends an empty Certificate (4.5.1), `certificate_required` for a required one.
* `ServerExtension::Raw` with type 19 or 20 is refused at construction: the engine builds those answers.
* The raw key is the single entry; its CertificateEntry extensions follow the same table as any entry (a stapled status for a bare key is not sent).
* No `SubjectPublicKeyInfo` is parsed and nothing checks that the credential's signer matches `raw_public_key`: the test checks it through `sigverify`.

## B9: the combined TLS 1.3 and TLS 1.2 server (`tls::Server`)

Read: RFC 9846 4.3.1 (L1705-1764: paragraph 3, a server that supports TLS 1.2 and gets no `supported_versions` MUST negotiate TLS 1.2 or older and MAY abort a
hello of 0x0304 or later; paragraph 4, with the extension present only it decides, unknown versions are ignored, a list without 0x0304 must be
tolerated; paragraph 5, a server that negotiates a pre-1.3 version sends no `supported_versions`), 4.2.3 (L1329-1443: paragraphs 8 to 13, the
sentinels `DOWNGRD\x01` for TLS 1.2 and `\x00` below, which a TLS 1.3 server MUST set), Appendix E.2 (L6332-6351) and its verified erratum 9040 (the
text for an absent `supported_versions`: TLS 1.2 when `legacy_version` is TLS 1.2, otherwise `protocol_version`; "we no longer support < TLS 1.2"). Erratum 9042
and 9043 (reported only: the sentinel for TLS 1.1) read and not applied beyond what the engines already do.

Decisions:

* The facade is the one place that drives two engines. `Server::new` builds both (the TLS 1.3 key shares are drawn from the caller's `Random` there; the TLS 1.2
  engine draws as it goes, through the fail-closed adapter of the client) and keeps them idle until the first ClientHello is whole. The decision reads only
  `legacy_version` and `supported_versions`, never the rest, and then the chosen engine receives every octet received so far, so every later check and alert
  is the engine's. The other engine is dropped.
* The decision follows erratum 9040, not the older text of E.2: an absent `supported_versions` with a `legacy_version` other than 0x0303 is `protocol_version`,
  which 4.3.1 paragraph 3 also allows for 0x0304 and above. TLS 1.3 wins when both are listed (4.3.1 paragraph 2 makes the list the client's preference,
  and a TLS 1.3 capable server prefers its newest version).
* The first flight must be plaintext handshake records holding one ClientHello of at most 2^17 octets (`unexpected_message` and `illegal_parameter`
  otherwise; the alert is unprotected, 7 octets). A hello that cannot be parsed for the two fields goes to the TLS 1.3 engine when there is one: its
  alert (`decode_error`, `missing_extension`) is the precise one.
* The downgrade sentinel is set by the TLS 1.2 engine when `tls13_capable`; `Server::new` sets it from the presence of the TLS 1.3 configuration, so a
  caller cannot forget it. A TLS 1.2 only `Server` sets none.
* `require_server_name` (RFC 9846 9.2) is a switch of each engine's own configuration; the TLS 1.2 server gained it (its alert is `missing_extension`, which the TLS
  1.2 engine reports as `Error::Invalid` with the alert queued, as its other refusals).
* A defect found by the test: the TLS 1.2 server refused a ClientHello whose `legacy_version` was below 0x0303 even when `supported_versions` listed 0x0303,
  contrary to 4.3.1 paragraph 4 (the extension alone decides). Fixed in `tls12_server`; DTLS (which has no such extension) is unchanged.
* Not passed through: resumption, session tickets, `set_time`, a post-handshake client certificate request, early data, the per-engine accessors. The engines can
  be driven directly when those are needed.
* A TLS 1.2 `CertificateStatus`, raw public keys in TLS 1.2 and the TLS 1.3 only features apply to the engine that was chosen: TLS 1.2 clients get none of them.

Interop (one time, OpenSSL 3.5.6 `s_client` against `tls::Server`, a self-signed P-256 certificate made by `openssl req` from a key written as SEC1 DER by
the test, loopback TCP; the scratch test was not kept, `docs/notes/oracles.md`): the default client negotiated TLS 1.3 and `-tls1_2` negotiated TLS 1.2
(`ECDHE-ECDSA-AES128-GCM-SHA256`) with a server that has both, and each way exchanged a line of application data and a `close_notify`; the default client with a TLS 1.2 only server
got TLS 1.2 and with a TLS 1.3 only server TLS 1.3; `-tls1_2` against a TLS 1.3 only server and `-tls1_3` against a TLS 1.2 only server were refused with
`protocol_version` (OpenSSL printed alert 70); `-tls1_1` could not be run (the client has no protocol available at its default security level).

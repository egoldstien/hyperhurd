# Small fixes: ALPN answer checks, TLS 1.2 CertificateStatus, probe additions (branch `smallfixes`, 2026-12-06)

Four items of the owner's list: (1) interop round four case H, (2) review finding RW3-3 for the engines other than TLS 1.3, (3) the TLS 1.2
`CertificateStatus` message (RFC 6066 section 8), (4) more candidates for `tlskit probe`. Tests: `tests/smallfixes.rs`, `tests/compliance_rfc5246.rs`
(`tls12_status_request_ocsp_stapling`), `tests/compliance_rfc9846.rs` (`tls12_certificate_status_message_not_implemented`), `tests/apigaps.rs` (the DTLS PSS
test), `tlskit-cli/tests/commands.rs` (`ocsp_flag_and_ocsp_file_staple_in_both_versions`, `probe_reports_p521_and_pss_pss_schemes_and_certificate_status`).

## Read (through `primarysource`)

* RFC 6066 (PROPOSED STANDARD, current; updated by RFC 8446, 8449, 9325, 9846; `rfc_info` 2026-12-06) section 8, L765-877, every paragraph: the
  `CertificateStatusRequest`, the `OCSPStatusRequest` (a `responder_id_list<0..2^16-1>` of `ResponderID<1..2^16-1>` and `request_extensions<0..2^16-1>`), the
  server's `CertificateStatus` "immediately after the Certificate message (and before any ServerKeyExchange or CertificateRequest messages)", the empty
  `extension_data` of the server's extension, `CertificateStatus { status_type, OCSPResponse<1..2^24-1> }` with one response only, "a server MAY also choose not to
  send", "MUST NOT send ... unless it received ... and sent", and the client's MUST check and abort with `bad_certificate_status_response(113)`. `rfc_errata
  RFC6066§8`: eid 4817 (verified, editorial, the name `ResponderIDs`), no change to a rule used. Section 2 (L254, via `rfc_grep`): `certificate_status(22)`.
  Code point 5 for `status_request` is the one `src/tls13_msg.rs` already used (RFC 9846 4.3, read in `docs/notes/tls13-ext.md`).
* RFC 6961 (OBSOLETE, obsoleted by RFC 8446 and 9846): status only; `status_request_v2` is not built.
* RFC 7301 section 3.1 (L143-257): the `ProtocolNameList`, "MUST contain exactly one ProtocolName" in the server's answer. It names **no alert** for an answer outside the
  client's list; RFC 9325 section 3.8 paragraph 4 (read in review wave 3, `docs/notes/review-wave3.md`) says a client SHOULD abort. `illegal_parameter` is this crate's
  choice, the one the TLS 1.3 engine already sends (RW3-3). Marked: the alert is not specified by RFC 7301.
* Not read: RFC 6960 (the OCSP response; the crate never parses it), RFC 6066 sections 3 to 7 beyond what `docs/notes/tls13-ext.md` recorded, RFC 7301 sections 3.2 and 4.

## Case H (DTLS with a PSS certificate)

Cause found: OpenSSL does not serve an `id-RSASSA-PSS`-only certificate over DTLS 1.2 (its own client fails the same way); not a defect here. The evidence, and what is
unverified (the OpenSSL source is not on this host), is in `docs/notes/interop.md` round five. The test that stands for the crate's side is
`apigaps::a_dtls12_handshake_with_a_pss_pss_signer_completes_and_reports_the_pss_pss_scheme`.

## Design

* `tls12::Offered` and `tls10::Offered` gained `alpn: Option<Vec<u8>>` (the offered `extension_data`); `tls12::Offered` also `status_request: bool`. Both structs have
  all-public fields and no `#[non_exhaustive]`: **an API change for a caller that builds one with a struct literal** (the workspace's only such caller was a test).
  `tls12::Config` gained `alpn: Vec<Vec<u8>>` and `request_certificate_status: bool` (a struct with a `Default`; same remark for a literal that lists every field),
  `tls12_server::Credential` gained `ocsp_response: Option<Vec<u8>>` and `with_ocsp_response`, `tls12::Event` a variant `CertificateStatus { entry, response }`
  (an exhaustive `match` on it needs an arm: `tlskit-io` and the facade were updated). No version was bumped (the crates are published at 0.1.0; the owner decides).
* The standalone TLS 1.2 engine and the DTLS 1.2 client **now can offer ALPN** (`Config::alpn`); before, they could not, so an ALPN answer was `unsupported_extension`
  (and still is when the hello carried none: `an_alpn_answer_to_a_hello_without_alpn_is_still_refused_by_the_tls12_client`). The TLS 1.2 server (and `dtls_server`) still
  do not select ALPN (`docs/cli.md`: "the TLS 1.2 test server has no ALPN"); the DTLS client path is tested against the scripted DTLS server.
* The `CertificateStatus` slot: `Handshake::status_slot` is set by the `Certificate` of a server that answered `status_request` and taken by the next handshake message,
  so the message is accepted exactly there, in TLS and in DTLS (where reordering is the reassembler's business). The response goes to
  `Authenticator::on_certificate_status` with `ProtocolVersion::Tls12`, `entry` 0 (TLS 1.2 staples one response, for the leaf), before the `ServerKeyExchange` signature is
  judged, as in TLS 1.3 where it comes before `CertificateVerify`. A deferred verdict is `internal_error`, as in TLS 1.3.
* The combined client already sent `status_request` in its one hello when `request_certificate_status` was set; a TLS 1.2 server that answered it was refused with
  "extension not offered" until now (a latent defect, found while building this). The legacy engine still refuses that answer (it does not read the message): the facade
  documents that TLS 1.0 and 1.1 are not asked.

## Mutations (one at a time, `cargo test --test smallfixes`, restored after each; every one failed the named test)

| Mutant | Killed by |
|---|---|
| `tls12.rs` ALPN check made dead | `a_tls12_alpn_answer_the_client_did_not_offer_is_illegal_parameter`, `the_combined_client_checks_the_alpn_answer_of_a_tls12_server`, `the_dtls12_client_offers_alpn_and_refuses_an_answer_it_did_not_offer` |
| `tls10.rs` ALPN check made dead | `the_legacy_client_refuses_an_alpn_answer_it_did_not_offer` |
| facade `tls12_offered`: `alpn: None` | `the_combined_client_checks_the_alpn_answer_of_a_tls12_server` |
| facade `tls12_offered`: `status_request: false` | `the_combined_client_reports_a_tls12_certificate_status` |
| `status_slot = true` after every Certificate | `a_certificate_status_the_server_did_not_agree_to_send_is_unexpected_message` |
| `status_slot` read but not taken | `a_certificate_status_must_follow_the_certificate_immediately` |
| a `Reject` verdict ignored | `an_unsatisfactory_ocsp_response_aborts_with_bad_certificate_status_response` |
| the `status_request` answer's emptiness unchecked | `the_status_request_answer_must_be_empty` |
| the `CertificateStatus` left out of the transcript | `the_server_staples_to_a_client_that_asked_and_the_finished_messages_agree`, `dtls12_staples_through_the_same_messages`, `the_combined_client_reports_a_tls12_certificate_status` |
| `certificate_status` never stored | `a_certificate_status_after_the_certificate_reaches_the_authenticator`, and the three above |
| server: `h.status_ocsp` dropped from the filter (staples to everyone) | `the_server_does_not_staple_unasked_or_without_a_response` |
| server: empty response allowed | `the_server_does_not_staple_unasked_or_without_a_response` |
| server: the message never built | `the_server_reads_a_status_request_with_responder_ids_and_extensions`, `the_server_staples_to_a_client_that_asked_and_the_finished_messages_agree`, `dtls12_staples_through_the_same_messages` |
| client: `status_request` never put in the hello | `the_client_asks_for_ocsp_only_when_configured` and four more |
| `decode_certificate_status` accepts status type 2 | `a_malformed_certificate_status_is_a_decode_error` |

**Survivor, not covered:** the facade's *legacy* hello path (`switch_to_legacy` in `tls.rs`) passes the offered ALPN list to the legacy engine; changing it to `None`
is not caught by a test (the engine's own check is, `the_legacy_client_refuses_an_alpn_answer_it_did_not_offer`). A facade-level legacy test needs a scripted TLS 1.0 server
with an ALPN extension, which `tests/legacy_support` does not have.

## Probe

`probe` already asked about `secp521r1`, the five ffdhe groups (TLS 1.3) and TLS 1.1/1.0 under `--legacy-tls`. Added: `ecdsa_secp521r1_sha512`, `rsa_pss_pss_sha256/384/512`
and a `certificate status` attempt for TLS 1.3 and TLS 1.2. A defect of the probe found while testing: its version, suite and group attempts used the library's default
scheme list, which has no P-521 and no `rsa_pss_pss_*`, so a server whose key needs one of them was reported as speaking no version at all. Every attempt other than the
signature ones now offers the whole list. PSK-only probing is not done (the owner said to skip it).

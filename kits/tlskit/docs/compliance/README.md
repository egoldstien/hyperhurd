# Conformance matrices

One tab-separated file per RFC: `id`, `level`, `role`, `statement` (a short paraphrase, never the RFC's words),
`status`, `tests`. `tests/compliance_sync.rs` reads every `*.tsv` here and fails when a row and the test suite disagree;
`ROADMAP.md` stays the plan (the `M-DTLS` table holds the open work and its ignored stubs).
One tab-separated file per specification group: `id`, `level`, `role`, `requirement` (a short paraphrase, never the
words of the RFC), `status`, `test`, and an optional `note`. `tests/compliance_sync.rs` reads every `*.tsv` in this
directory and fails when a row and the test suite disagree. `ROADMAP.md` stays the plan: every `open` row here waits for
an `[open]` row of milestone M12a there, whose first test is the ignored stub the matrix row names.

| Status | Meaning | What the check requires |
|---|---|---|
| `ok` | A named test exists and would fail if the behaviour regressed | every named test exists, has `#[test]`, is not ignored |
| `partial` | Part is built and tested; the rest is a backlog row | the named tests are live |
| `open` | Not built | the first named test is an `#[ignore = "not implemented ..."]` stub |
| `na: reason` | Not this crate's job, or about a feature that is out of scope | no test |
| `deviation: Dn reason` | The crate does something else, on purpose, with a recorded decision | tests optional |

`id` is the section and paragraph of the RFC as `rfc_read` numbers them (`4.1-11a`: section 4.1, paragraph 11,
statement a). Umbrella paragraphs that only point at the rows below them (6347 4.1.1.1 paragraphs 5, 12 and 15) are not
rows. Test names are `module::name` for `tests/module.rs`, the form `ROADMAP.md` uses. Rows beginning `U` come from the
documents that update the main one (`U9146-3-4`: RFC 9146 section 3 paragraph 4).

## The documents (confirmed with `rfc_info`, 2026-12-05)

* **RFC 6347, DTLS 1.2** (2012-01): PROPOSED STANDARD, state OBSOLETE, obsoleted by RFC 9147. RFC 9147 specifies DTLS 1.3
  only, so **the DTLS 1.2 text still exists only in RFC 6347 and the documents that update it**. Updated by RFC 7507
  (fallback SCSV; itself OBSOLETE, obsoleted by RFC 8996), RFC 7905 (ChaCha20-Poly1305 in DTLS 1.2), RFC 8996 (BCP 195:
  no DTLS 1.0), RFC 9146 (Connection ID for DTLS 1.2) and RFC 10015 (no RSA or finite-field DH key exchange in
  (D)TLS 1.2). The list is from RFC 6347's own record; RFC 9146, 7507 and 8996 were also checked from their side
  (RFC 9146 `updates: RFC6347`, RFC 7507 `updates ... RFC6347`, RFC 8996 `updates ... RFC6347`); RFC 7905 and RFC 10015
  were not opened by `rfc_info`.
* **RFC 9147, DTLS 1.3** (2022-04): PROPOSED STANDARD, current. Updated by **RFC 9853** (2026-03, return routability
  check for DTLS 1.2 and 1.3, which also updates RFC 9146). One verified erratum (8100, editorial: the `ack` code point is
  now allocated, no behaviour) and eight reported ones (8047 KeyUpdate acknowledgement, 8048 `message_seq` wrap, 8050
  epoch limit, 8051, 8066 and 8067 legacy session id, 8107 ACK epoch, 8108 ACK of a higher epoch, 8141), all read; the
  rows say where an erratum changes the text.
* RFC 6347 has nine reported errata and none verified (read, `docs/notes/review-dtls.md`).

## Counts

| File | Rows | ok | partial | open | na | deviation |
|---|---|---|---|---|---|---|
| `rfc6347.tsv` (with the updates 7507, 7905, 8996, 9146, 10015) | 97 | 72 | 0 | 4 | 16 | 5 |
| `rfc9147.tsv` (with RFC 9853) | 176 | 141 | 23 | 0 | 12 | 0 |

## What the RFC 6347 pass found

No defect in the DTLS 1.2 engines. Every MUST of the document is `ok`, `na` with a reason or `deviation` with D4a; the
gaps are SHOULDs and caller-side duties. Three tests were missing and are added: the 48-bit sequence number is used up
and never wrapped (`compliance_dtls12::sequence_number_is_used_up_and_not_wrapped`, the old test lived in `src` where
no row can name it), an unproven epoch-0 `ClientHello` does not destroy an established association (section 4.2.8, MUST
NOT; `compliance_dtls12::an_unproven_client_hello_does_not_destroy_an_established_association`), and application data of
the new epoch that overtakes the client's Finished never reaches the server's caller (section 4.2.4 paragraph 28;
`dtls_server::epoch_one_application_data_before_the_finished_is_not_delivered`). One observation, unchanged: inside the
two-MSL hold a stray epoch-0 `ClientHello` is taken for a repeat of the client's last flight and makes the server resend
its own last flight to the sender, about 100 octets in answer to 200 or more, so it is no amplifier. A stray epoch-0
alert ended the association there until 2026-12-13
(`compliance_dtls12::unprotected_records_cannot_end_or_change_an_established_association`).

## Backlog (effort guesses, one person; every row is in `ROADMAP.md` with an ignored stub)

DTLS 1.2 (RFC 6347 and its updates):

| Order | Work | Effort | Row |
|---|---|---|---|
| 1 | built 2026-12-13: server back-off to smaller records on unanswered retransmissions (4.1.1.1-17b) | S, half a day | `compliance_dtls12::server_backs_off_to_smaller_records_when_retransmissions_go_unanswered` |
| 2 | built 2026-12-13: `set_pmtu` on a running engine for a caller who learns the PMTU later (4.1.1.1-7) | S, half a day | `compliance_dtls12::the_caller_can_lower_the_path_mtu_of_a_running_engine` |
| 3 | built 2026-12-13: a caller-side association table for section 4.2.8 | M, 2 days | `compliance_dtls12::a_listener_swaps_an_association_only_after_the_newcomer_proves_reachability` |
| 4 | Connection ID for DTLS 1.2, RFC 9146 | M, 3 days | `compliance_dtls12::connection_id_for_dtls12_is_negotiated_and_carried_in_tls12_cid_records` |

DTLS 1.3 (RFC 9147, owner goal 2026-12-05, D4b). The order is dependency first, then risk: the pieces that need no
handshake (framing, record layer) come first because they are testable alone and reuse the DTLS 1.2 parts (`dtls_frag`,
`ReplayWindow`, `dtls_cookie`, `dtls_timer`) and the TLS 1.3 key schedule (`hkdf` already holds the `dtls13` prefix).

| Order | Stage | Work | Effort | Stub (`tests/dtls13.rs`) |
|---|---|---|---|---|
| 1 | P1 | handshake framing and the transcript without DTLS fields (5.2, 5.5) | S, 1 day | `handshake_header_fragmentation_and_the_transcript_without_dtls_fields` |
| 2 | P1 | unified header and plaintext codecs (4, 4.3) | M, 2 days | `unified_header_and_plaintext_record_codec` |
| 3 | P1 | demultiplexing by the first octet (4.1) | S, half a day | `datagram_demultiplexing_by_first_octet` |
| 4 | P1 | epochs and record number reconstruction (4.2, 6.1) | M, 2 days | `epoch_counter_and_record_number_reconstruction` |
| 5 | P1 | record number encryption (4.2.3) | S, 1 day | `record_number_encryption_with_aes_and_chacha20` |
| 6 | P1 | ciphertext protection, header as additional data (4) | M, 2 days | `ciphertext_protection_with_the_header_as_additional_data` |
| 7 | P1 | replay windows and invalid records (4.5.1, 4.5.2) | S, 1 day | `per_epoch_replay_windows_and_invalid_record_handling` |
| 8 | P1 | AEAD usage and forgery limits (4.5.3) | S, 1 day | `aead_usage_limits_and_forgery_counters` |
| 9 | P2 | ACK, flights, retransmission state machine (5.8, 7) | L, 5 days | `ack_message_flights_and_the_retransmission_state_machine` |
| 10 | P2 | ClientHello fields, HelloRetryRequest cookie (5.1, 5.3) | M, 3 days | `cookie_exchange_through_hello_retry_request_and_the_client_hello_fields` |
| 11 | P2 | client and server handshake engines (5) | L, 8 days | `client_and_server_handshake_engines_over_datagrams` |
| 12 | P2 | KeyUpdate with acknowledgement (8) | M, 2 days | `key_update_with_acknowledgement_and_epoch_switch` |
| 13 | P2 | post-handshake messages (5.8.4) | M, 2 days | `post_handshake_messages_and_their_per_category_state_machines` |
| 14 | P2 | alerts, closure, new associations (5.10, 5.11) | S, 1 day | `alerts_closure_and_new_associations` |
| 15 | P2 | PMTU and record size back-off (4.4) | S, 1 day | `path_mtu_record_size_and_the_retransmission_back_off` |
| 16 | P3 | Connection IDs, RFC 9146 and section 9 | L, 5 days | `connection_ids_negotiation_new_connection_id_and_request_connection_id` |
| 17 | P3 | return routability check, RFC 9853 | M, 3 days | `return_routability_check_of_rfc_9853` |

About 40 days for DTLS 1.3 with the interop and mutation work each row carries, less if the TLS 1.3 handshake can be
shared behind a trait instead of copied (the largest unknown, row 11). The estimates are guesses, not measurements.

## Not read, not done

* RFC 9147 sections without a normative keyword (the figures of the handshake flights, section 6 examples, appendix A
  structures, appendix C pitfalls) were read only where a row needed them (sections 4 and 4.2.3 in full). The rows list
  every MUST, SHOULD and MAY paragraph that `rfc_read view=normative` returned; a statement phrased without a keyword is
  not a row.
* RFC 9853 beyond its normative paragraphs, RFC 7905 beyond section 2 (read earlier, `docs/notes/review-dtls.md`),
  RFC 7507 and RFC 10015 beyond their normative paragraphs.
* No third-party DTLS peer is in the dev set (`AGENTS.md` invariant 10): the evidence for every `ok` row is the crate's
  own client and server, the independent second reader of `tests/review_dtls.rs` and vectors. Interoperability with
  other stacks is in `docs/notes/interop.md`, not here.
Each `*.tsv` file here is the normative conformance matrix of one specification for this crate: one row per normative
statement (MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, OPTIONAL, and MAY only where
the code has a choice worth recording), with what the code does about it and the test that would fail if it stopped.
`ROADMAP.md` is the plan and the obligation matrix of the crate; these files are the audit of one document against it.
`tests/compliance_sync.rs` checks every file in this directory, so a new matrix needs no edit to the test.

The owner's goal (2026-12-05) is full standards compliance, built first-party, with nothing excluded and things only
prioritised. So a feature that was never built (0-RTT, client certificates, external PSKs) is an `open` row with a
backlog entry below, not an `na`.

## How to read a row

Columns, tab separated (a `#` line is a comment; the first other line is the header):

| Column | Meaning |
|---|---|
| `id` | `<section>-p<paragraph>-s<statement>`: the section of the specification, the paragraph number as `rfc_read` prints it (`[RFC9846§4.2.2¶7]`; paragraphs without a BCP 14 keyword are not numbered in the normative view but are counted), and the statement within the paragraph in order of appearance. Unique in its file. |
| `level` | the BCP 14 keyword of the statement |
| `role` | `client`, `server` or `both`: the engine the statement binds (the TLS 1.3 server is a test peer, decision D3, but its rows are kept) |
| `requirement` | a short paraphrase in the matrix author's words (the specification text is not held here) |
| `status` | `ok`, `partial`, `open`, `na` or `deviation`, below |
| `test` | `module::test_name` (`tests/<module>.rs`; `<member>/tests/<module>` for a member crate), several separated by `; `, or `-` |
| `note` | what the row rests on, or why; required for `na` and for `deviation` (which cites its decision `D<n>`) |

Status:

- `ok`: a named test exists, is live and fails if the behaviour regresses. Where a row says "receiver side tested" the
  sending side holds by construction and is not separately pinned.
- `partial`: part of the statement is tested or built; the note says which part is not.
- `open`: not built. It names an `#[ignore = "not implemented: ..."]` stub of a ROADMAP row (milestone M12), or nothing
  when the gap is too small for a row.
- `na`: the statement binds something this crate is not (a certificate chain builder, a middlebox, an application
  profile, a specification author, or the TLS 1.2 wire rows kept in `rfc5246.tsv`). The note gives the reason.
- `deviation`: built differently on purpose, with the owner decision that says so.

`ok` rows whose test was written by an earlier pass (`review13`, `audit_tls13`, `record_version`, the loopback and
trace tests) rest on that pass's record (`docs/notes/review13.md`, `docs/notes/audit-tls13.md`), on reading what the
test asserts, and on the spot mutations listed in `docs/notes/compliance-rfc9846.md`; they were not all re-mutated.
| `partial` | Part is built and tested; the note says what is missing | the named tests are live |
| `open` | Not built, or waiting for an owner decision | the first named test is an `#[ignore = "not implemented ..."]` stub |
| `na` | Not this crate's job, or about a feature that is out of scope | no test; the note gives the reason |
| `deviation` | The crate does something else, on purpose, under an owner decision | the note cites the decision (`D<n>`); the named tests are live and show what it does instead |

`id` is the section and paragraph as `rfc_read` numbers them (`6.2.3.2-10`: section 6.2.3.2, paragraph 10; a letter
splits one paragraph into several statements). Rows from the documents that update RFC 5246 begin with `U` and the RFC
number (`U5746-3.6-2`: RFC 5746 section 3.6 paragraph 2). Test names are `module::name` for `tests/module.rs`, the form
`ROADMAP.md` uses. A row states one requirement; where one paragraph holds a MUST and a MAY about different behaviour it
is two rows.

## The documents

Status confirmed with `rfc_info` on 2026-12-05. **RFC 5246 is OBSOLETE** (obsoleted by RFC 8446 and RFC 9846) but it is
still the only text that specifies the TLS 1.2 handshake and record layer; RFC 9846 says it obsoletes RFC 5246 and
defines only the deltas for TLS 1.2 (its section 1.4, section 4.2.3 and appendix D). The rows follow RFC 5246 and add
what the updates changed.

| Document | Status | Where |
|---|---|---|
| RFC 5246, TLS 1.2 | PROPOSED STANDARD, OBSOLETE (RFC 8446, RFC 9846); 10 errata verified: 2865 and 4912 (the signature-list bounds) and 4507 (a ServerHello after a ClientHello is not an error) are applied by the engines (`docs/notes/tls12.md`), 2643 concerns SSL 2.0, the others are typography | `rfc5246.tsv` |
| RFC 5746, renegotiation_info | PROPOSED STANDARD, current | `rfc5246-updates.tsv` |
| RFC 7627, extended master secret | PROPOSED STANDARD, OBSOLETE (RFC 9846) | `rfc5246-updates.tsv` |
| RFC 7507, fallback SCSV | PROPOSED STANDARD, OBSOLETE (RFC 8996) | `rfc5246-updates.tsv` |
| RFC 7905, ChaCha20-Poly1305 suites | PROPOSED STANDARD, current; **no BCP 14 keyword** (`rfc_read view=normative` found none), so no rows: its suite code points, the nonce rule (IV xor sequence number, no explicit part) and the AAD are covered by `record::tls12_gcm_chacha_record` and `review12::server_flight_and_keys_for_every_suite_and_group` | none |
| RFC 5288, AES-GCM suites | PROPOSED STANDARD, current | `rfc5246-updates.tsv` |
| RFC 5289, ECC suites with SHA-256/384 and GCM | PROPOSED STANDARD (published as INFORMATIONAL), current | `rfc5246-updates.tsv` |
| RFC 8422, ECC for TLS 1.2 and earlier | PROPOSED STANDARD, OBSOLETE (RFC 9846); the only text of the ECC suites | `rfc5246-updates.tsv` |
| RFC 7919, FFDHE groups | PROPOSED STANDARD, current; finite-field DH is never offered (D9) | `rfc5246-updates.tsv` |
| RFC 8996, deprecating TLS 1.0 and 1.1 | BEST CURRENT PRACTICE 195, current | `rfc5246-updates.tsv` |
| RFC 10015, deprecating RSA and DH key exchange | PROPOSED STANDARD, current (2026-07) | `rfc5246-updates.tsv` |
| RFC 7465, RC4 | PROPOSED STANDARD, current | `rfc5246-updates.tsv` |
| RFC 7685, ClientHello padding | PROPOSED STANDARD, current | `rfc5246-updates.tsv` |
| RFC 6066, extension definitions | PROPOSED STANDARD, current (updated by RFC 9846) | `rfc5246-updates.tsv` |
| RFC 9846, TLS 1.3 | PROPOSED STANDARD, current: only the TLS 1.2 parts (section 4.2.3 downgrade sentinel, section 9.3 invariants); the rest is `rfc9846.tsv` | `rfc5246-updates.tsv` |

DTLS 1.2 is its own matrix (RFC 6347), written by another agent. RFC 5077 (tickets), RFC 5705 (exporters) and RFC 7301
(ALPN) are not rows here: they are not updates of RFC 5246's requirements, and their behaviour is in ROADMAP M6.

## Summary

| File | Rows | ok | partial | open | na | deviation |
|---|---|---|---|---|---|---|
| `rfc9846.tsv` | 412 | 337 | 19 | 1 | 52 | 3 |

`rfc9846.tsv`: RFC 9846, TLS 1.3 (PROPOSED STANDARD, 2026-07, current; it obsoletes RFC 8446, 5246, 5077, 6961, 7627 and 8422
and updates 5705 and 6066), for the TLS 1.3 client engine and the TLS 1.3 server engine. The statements of RFC 9846 about TLS 1.2
(Appendix D, E, the downgrade values) are rows here with the engine that holds them; the TLS 1.2 wire rows themselves are in
`rfc5246.tsv` when that matrix exists. Erratum 9040 (Appendix E.2, verified) is applied: a server without
`supported_versions` negotiates TLS 1.2 or answers `protocol_version`.

## Deviations (`deviation`)

- `5.1-p8-s2`: The plaintext legacy_record_version is ignored for all purposes. D10: the default Strict policy refuses a plaintext record whose version is not the expected one; Lenient is the literal reading
- `E-p3-s1`: TLSPlaintext.legacy_record_version is ignored by all implementations. D10: same as 5.1-p8-s2
- `E.2-p2-s1`: legacy_record_version is always ignored by servers. D10

All three are the one decision D10 (`ROADMAP.md`): the default `RecordVersionPolicy::Strict` refuses a plaintext record whose
`legacy_record_version` is not the expected value, where the RFC says the field must be ignored. `Lenient` is the literal
reading and is one setter away (`docs/notes/record-version.md`).

## Partial rows (`partial`)

| Row | Requirement | What is missing |
|---|---|---|
| `4.2.2-p7-s5` | The generated session id is unpredictable. | The caller's Random supplies the octets; the facade draws them from it. No engine-level test of unpredictability is possible |
| `4.2.2-p8-s1` | When negotiating a pre-1.3 version the server checks that nothing but a valid extensions block follows the compression list, else decode_error. | Held by the TLS 1.2 server decoder; the 1.3-only server answers protocol_version first. See rfc5246.tsv for the 1.2 wire rows |
| `4.2.3-p4-s3` | The bytes of ServerHello.random are random and generated independently of ClientHello.random. | The caller supplies the random; the engine only refuses a value that ends in a sentinel (review13 records the independence as the caller's input) |
| `4.3.1-p3-s1` | Without supported_versions a server that also supports TLS 1.2 negotiates TLS 1.2 or older. | The 1.3 engine alone answers protocol_version (it is 1.3-only); the TLS 1.2 server handles the no-extension hello. There is no combined server, see backlog row B9 |
| `4.3.3-p10-s3` | On TLS 1.2 an ECDSA signature on any advertised curve is accepted. | Check is in the TLS 1.2 engine and sigverify; see rfc5246.tsv. No row-specific test named here |
| `4.3.8-p10-s1` | Key exchange values for each share are generated independently. | Secrets come from the caller's ClientInputs (one per group, each used at most once) |
| `4.3.8-p11-s1` | A key share is not reused for several connections. | Every ephemeral secret is consumed once by construction; the caller must draw fresh ones per connection (ClientInputs docs) |
>>>>
<<<<
| B7 | ffdhe groups (RFC 7919, not read) and secp521r1 | 4.3.8.1, 4.3.8.2 | 4 | `finite_field_groups_not_implemented` |
====
| `4.3.10-p6-s1` | A server validates the ticket age against the time since issue when handling 0-RTT. | The age window is enforced for every PSK resumption, which is stricter than the 0-RTT case; 0-RTT itself is not built (B2) |
| `4.3.11-p5-s1` | Each PSK has one hash; external PSKs record it or default to SHA-256; the server picks a compatible PSK and suite. | Ticket PSKs carry their suite hash; external PSKs are B3 |
| `4.5.1-p8-s1` | Receivers cope with extra certificates and any order, the end-entity first. | The engine passes the list to the Authenticator untouched, leaf first; ordering tolerance is the Authenticator's (certpath) |
| `4.7.1-p5-s1` | A client resumes only if the new SNI is valid for the original server certificate. | The engine resumes with the ticket the caller selected; checking the new name against the original certificate is the caller's Authenticator (the SNI recorded with the ticket is available) |
| `4.7.1-p6-s1` | On resumption the reported SNI is the one sent in the resumption ClientHello. | The engine reports no SNI of its own; the caller reads its own Config::server_name |
| `4.7.1-p9-s5` | A fresh ticket_age_add is generated for each ticket. | Drawn from the caller's randomness per ticket; no test shows two tickets with different values |
| `4.7.1-p15-s1` | Limits are placed on the total lifetime of keying material extended by successive tickets. | Each ticket carries its own lifetime; a chain of resumptions is not bounded by the original authentication time (a policy of the caller that issues tickets; no backlog row) |
| `4.7.3-p8-s1` | A sender does not let the number of key updates exceed 2^48-1. | Code checks write_generation against 2^48-1 (tls13::Handshake::key_update); the bound is unreachable in a test |
| `4.7.3-p8-s3` | A sender at the limit does not send its own KeyUpdate in answer to update_requested and ignores the flag. | Same bound; answering path guarded by the same check, not reached by a test |
| `7.1-p18-s1` | A secret is erased once everything derived from it has been computed. | Secrets are wiped on drop; the early and main secrets are dropped after use but no test shows the moment |
| `9.2-p1-s1` | supported_versions, cookie, signature_algorithms, signature_algorithms_cert, supported_groups, key_share and server_name are implemented. | All but signature_algorithms_cert (B6) |
| `C.4-p1-s2` | A server offers as many tickets as the client may use connections. | The count is the caller's setting |
| `E-p5-s1` | Implementations that support both TLS 1.3 and earlier report extended-main-secret use in their API whenever TLS 1.3 is used. | The exporter gate treats TLS 1.3 as always bound; no explicit API value for TLS 1.3 sessions |
| `E.1-p1-s1` | A client resuming a ticket starts with the version previously negotiated. | TLS 1.2 tickets resume under TLS 1.2; a combined hello offers both versions when a TLS 1.3 ticket is absent |
| `E.2-p1-s2` | Without it the server negotiates the minimum of legacy_version and TLS 1.2, aborting with protocol_version when it supports only higher versions. | Errata 9040 narrows this to TLS 1.2 or protocol_version. The 1.3-only server answers protocol_version; the 1.2 server handles legacy 0x0303; no combined server (B9) |
| `F.1.4-p1-s1` | Exporter secrets are erased as soon as possible. | Wiped on drop; the early erase after precomputation is not offered |

## Backlog (`open` rows, ROADMAP milestone M12)

Each entry is one `[open]` ROADMAP row whose first test is an ignored stub in `tests/compliance_rfc9846.rs`. Effort guesses
are working days for one engineer who has read the sections, including tests against the crate's own peer.

| Id | Gap | Rows of the matrix | Effort | Stub |
|---|---|---|---|---|
| B1 | Client certificate authentication (Certificate and CertificateVerify, `status_request` answer, `certificate_authorities`; the server requesting): **built 2026-12-05**, rows `ok` (`tests/client_auth.rs`); `oid_filters` is the caller's (D8, `na`) | 4.3.5, 4.4.2, 4.5.1.1-p3, 4.5.1.2-p4, 4.5.2-p1/p15 | 4 | built |
| B2 | 0-RTT in both roles with the section 8 anti-replay store and the early exporter: **built 2026-12-05** (D5 lifted by D23), rows `ok` (`tests/psk_early.rs`, `tests/traces.rs`) | 4.3.10, 4.3.11, 4.6, 4.7.1-p11, 7.5, 8, E.3, F.5.1 | 6 | built |
| B3 | External PSKs and `psk_ke`: **built 2026-12-05**, rows `ok` (`tests/psk_early.rs`) | 2.2-p6, 4.3.9-p5, 4.3.11-p4, 4.4.2-p6, F.1-p9 | 3 | built |
| B4 | Post-handshake authentication: **built 2026-12-05**, rows `ok` (`tests/client_auth.rs`) | 4.4.2-p4/p6, 4.7.2 | 2 (after B1) | built |
| B5 | Raw public keys and certificate-type negotiation in TLS 1.3: **built 2026-12-05**, rows `ok` (`compliance_rfc9846::raw_public_key_not_implemented`, `review13::client_certificate_type_rules`); TLS 1.2 and DTLS raw keys are not built | 4.5.1-p9 | built | built |
| B6 | `signature_algorithms_cert`: **built 2026-12-05**, rows `ok` (`compliance_rfc9846::signature_algorithms_cert_is_not_interpreted`, `tests/client_auth.rs`); server `supported_groups` and `certificate_authorities` in a ClientHello remain | 4.3.3-p2, 4.3.7-p7, 9.2-p1 | 0.5 left | `server_supported_groups_and_certificate_authorities_not_implemented` |
| B7 | ffdhe groups (RFC 7919, not read) and secp521r1 | 4.3.8.1, 4.3.8.2 | 4 | `finite_field_groups_not_implemented` |
| B8 | OCSP stapling: `status_request` in a CertificateEntry in TLS 1.3: **built 2026-12-05**, rows `ok` (`compliance_rfc9846::certificate_status_not_implemented`, `review13::client_certificate_status_rules`); the TLS 1.2 `CertificateStatus` message (`smallfixes`, 2026-12-06): rows `ok` (`compliance_rfc9846::tls12_certificate_status_message_not_implemented`, `smallfixes::*`, rows U6066-8-* of `rfc5246-updates.tsv`) | 4.5.1-p6, 4.5.1.1 | built | built |
| B9 | One server that negotiates TLS 1.3 or TLS 1.2: **built 2026-12-05** (`tls::Server`), rows `ok` (`compliance_rfc9846::combined_server_negotiation_not_implemented`) | 4.3.1-p3, E.2 | built | built |
| B10 | A server that requires `server_name` and chooses its certificate by it: **built 2026-12-05**, rows `ok` (`compliance_rfc9846::server_cannot_require_server_name`, `tests/tls13_server.rs`) | 4.5.1.2-p6, 9.2-p8 | 0.5 | built |

Open rows with no stub (the gap is under half a day and needs no row): `4.3.7-p7-s3`, a server sending `supported_groups`
(part of B6).

B7 (the ffdhe groups of RFC 7919 and secp521r1) was built on 2026-12-05 (branch `groups`, `docs/notes/groups.md`): rows 4.3.8.1-p3-s1 and
4.3.8.2-p5-s1 are `ok`, its stub `finite_field_groups_not_implemented` became the live test
`finite_field_groups_and_secp521r1_are_negotiated`, and the B7 line left this table. FFDHE stays off by default (decision D9).

## What the pass found

No failure of a MUST in the two engines' handshake or record behaviour that an earlier review had not already recorded and
fixed. The pass tightened the TLS 1.3 client's configuration checks, which accepted the caller's lists as given although the
RFC forbids offering what they could hold: a duplicate `supported_groups` entry (4.3.7), a group in an `obsolete_RESERVED`
range (B.3.1.4), an MD5, SHA-224 or DSA signature pair or a reserved scheme (4.3.3), a legacy SHA-1 scheme listed before
another scheme (4.3.3) and key shares out of the order of `supported_groups` (4.3.8). The RFC 8448 trace replay needs the
published list, DSA pairs included, so `tests/traces.rs` now sends it as a raw `signature_algorithms` extension. The rest of
the work is evidence: the server's refusal of a `psk_ke`-only PSK offer and the on-the-wire shape of everything the engines
write (alignment before key changes, no empty Handshake or Alert record, one alert per record) are now tests.

## How the matrix was made

`rfc_info RFC9846` (current), `rfc_errata RFC9846` (one verified erratum, 9040, which Appendix E.2 row applies), then
`rfc_read view=normative` over sections 1 to 9 and 11 and Appendices B to F, and the plain text of 9.2, B.3.1.3, B.3.1.4 and
Appendix D and E. The normative view prints only paragraphs that contain a BCP 14 keyword, so a rule stated without one (a
structure's bounds, a figure) has no row. `docs/notes/compliance-rfc9846.md` lists what was read, the mutations and what was not.
| `rfc5246.tsv` | 131 | 87 | 8 | 0 | 34 | 2 |
| `rfc5246-updates.tsv` | 196 | 116 | 5 | 0 | 66 | 9 |

The summary lines above are checked by `tests/compliance_sync.rs`. Read them with care: `na` is mostly the SSL 2.0, finite-field,
renegotiation, client-authentication-extension and certificate-content rows (`D8`: the core parses no X.509, the caller's
`Authenticator` does, with `tlskit-pki` and `certpath`), not unfinished work.

## How the rows were produced and what `ok` means

Each normative statement was taken from `rfc_read view=normative` of the document (2026-12-05), one section at a time,
and paraphrased. A row is `ok` only when a named test exists, is live, and was read to check that it exercises the
behaviour. The review of the TLS 1.2 engines (`docs/notes/review12.md`) wrote most of those tests from the RFC text with
its own encoder, PRF and AEAD, and mutated the engines against them; this matrix reuses them and adds the tests listed in
`docs/notes/compliance-rfc5246.md`, where every new test and a sample of the old ones were broken once and seen to fail.
A test that cannot fail does not make a row `ok`: where only a unit test inside `src/` (which a matrix row cannot name)
covers a rule, the row is `partial` and says so (6.1-26, 6.2.3.2-10).

## What this matrix found

* **RFC 7507 was not implemented.** The server had no `TLS_FALLBACK_SCSV` check and the client could not send the value.
  Built: the server (a TLS 1.3 capable server refuses the value in a hello that does not also offer 1.3, with
  `inappropriate_fallback`) and `tls12::Config::fallback_scsv`. The `tls` facade option followed (`tls::ConfigBuilder::fallback_scsv`, backlog B5, built 2026-12-05).
* **RFC 7919 section 4** asks for `insufficient_security` when a client lists a finite-field group and no suite is
  acceptable; the server sent `handshake_failure`. Fixed.
* **RFC 5246 section 4.7** says an implementation MUST accept a PKCS#1 v1.5 DigestInfo without NULL parameters; the RSA
  verifier refuses it on purpose (Wycheproof `MissingNull`, `docs/notes/wycheproof.md`). That is a documented policy
  without a decision number; since 2026-12-05 the opt-in `RsaVerifyPolicy::AcceptMissingNullParameters` complies and the default stays strict (D23, row `deviation`, backlog B6).
* **RFC 5288 section 4 against RFC 5246 appendix E.1:** a GCM suite below TLS 1.2 is `illegal_parameter` in the first and
  `protocol_version` in the second; the client sends `protocol_version`. Owner decision B7.
* **The default HelloRequest policy** answers a `no_renegotiation` warning even in the middle of a handshake, where
  RFC 5246 section 7.4 says a HelloRequest SHOULD be ignored there. It is a documented choice under D14 (the `Ignore`
  policy conforms), recorded as `partial`. Only the first one of a handshake is answered.

## Owner decisions needed (rows marked `OWNER DECISION NEEDED` in a note)

* B6: make accepting a DigestInfo without NULL (RFC 5246 4.7) the default. The opt-in exists; the default stays strict (a relaxation of a verifier; both canonical DER forms only, whole-block comparison).
* B7: the alert for a GCM suite chosen below TLS 1.2 (RFC 5288 section 4 or RFC 5246 appendix E.1).
* B8: ratify as a deviation the opt-in legacy resumption that omits `extended_master_secret` from its ClientHello
  (RFC 7627 5.3: MUST send it; it also says a server MUST NOT resume without it when the hello has it).

## Backlog, in priority order (effort guesses)

| Id | Item | Rows | Effort |
|---|---|---|---|
| B1 | TLS 1.2 client authentication, client role: client Certificate, CertificateVerify, a `Signer` for the client key, a choice of chain from the request: **built**, rows `ok` | 7.4.4-11, 7.4.4-12, 7.4.6-5, -7, -12, -15, -16, 7.4.8-2, -6, U8422-3.1-1, U8422-5.6-4 | built |
| B2 | The same, server role: send CertificateRequest, hand the chain and CertificateVerify to the Authenticator: **built**, row `ok` | 7.4.6-2b | built |
| B3 | `max_fragment_length` negotiation (client option, server agreement, records bounded both ways, carried by sessions): **built 2026-12-13**, rows `ok`; not in the `tls` facade or DTLS 1.2 | U6066-4-* | built |
| B4 | `status_request` client side: the extension, the CertificateStatus codec, a hook to the Authenticator (no OCSP parsing in the core) | U6066-8-2, -9, -17 | M, 2 days |
| B5 | `TLS_FALLBACK_SCSV` option on the `tls` facade (its ClientHello is built outside `tls12`): **built 2026-12-05**, row `ok` | U7507-4-2 | built |
| B6 | DigestInfo without NULL: the opt-in is **built 2026-12-05** (`RsaVerifyPolicy::AcceptMissingNullParameters`); flipping the default is the owner's decision | 4.7-5b | built; decision pending |
| B9 | RFC 7685 padding extension on the client (a MAY; only if a peer needs a longer hello) | U7685-3-1, -5 | S, hours |
| B10 | The receiver's sequence wrap as an integration test (needs a public way to move the receiver's counter, as the sender has) | 6.1-26 | S |
| B11 | CBC padding and MAC work equalised and measured on the target (Lucky13 class); stays `partial` until the ignored measurements run in CI | 6.2.3.2-10 | M, owner's assurance level (D6) |
| B12 | RSA blinding for the flagged RSA key transport (needs a random source in the primitive) | 7.4.7.1-26 | M; D9 keeps the feature off by default |
| B13 | Secure renegotiation (RFC 5746 3.5 and 3.7) | U5746-3.5-*, 3.7-* | XL; D14 refuses it, so only if the owner reverses D14 |
| B14 | Finite-field DH and RSA key transport as supported suites (RFC 7919) | U7919-* | XL; D9 and RFC 10015 say never, so not planned |
| B15 | The MAY extensions `client_certificate_url`, `trusted_ca_keys`, `truncated_hmac` | U6066-5-*, -6-*, -7-* | not planned (a server that receives them ignores them, tested) |

## Adding a row

Take the statement from `rfc_read ... view=normative`, paraphrase it, give it an id, and either name the live test or set
the status that says why not. Run `cargo test --test compliance_sync`. A new `open` row needs a stub in
`tests/compliance_rfc5246.rs` (or the file of its group) and an `[open]` row in `ROADMAP.md`; never delete a stub.

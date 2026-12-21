# compliance-rfc9846: the RFC 9846 conformance matrix

Written 2026-12-05. The matrix is `docs/compliance/rfc9846.tsv`, explained in `docs/compliance/README.md`, checked by
`tests/compliance_sync.rs`. The new tests are `tests/compliance_rfc9846.rs`; the backlog rows are ROADMAP milestone M12.

## Sources read (through `primarysource`, 2026-12-05)

| Ref | How | Result |
|---|---|---|
| `rfc_info RFC9846` | status | PROPOSED STANDARD, 2026-07, current; obsoletes RFC 5077, 5246, 6961, 7627, 8422, 8446; updates RFC 5705 and 6066 |
| `rfc_errata RFC9846` | all | 4 reported, 1 verified: eid 9040 (Appendix E.2, a server without `supported_versions` negotiates TLS 1.2 or aborts with `protocol_version`); applied in rows E.2-p1-s2 and 4.3.1-p3-s1 |
| RFC9846 sections 1, 2, 3, 4 (lines 1014-3411, saved to a file because of its size), 5, 6, 7, 8, 9, 11 | `rfc_read view=normative` | every paragraph that contains a BCP 14 keyword; section 3 and 11 have none |
| RFC9846 Appendix B (5547-6045), C (6046-6237), E (6263-6442), F (6443-7008) | `rfc_read view=normative` | likewise |
| RFC9846 section 9.2 (4552-4613), Appendix B.3.1.3 (5818-5866), B.3.1.4 (5867-5902), Appendix D and E.1 (6238-6302) | `rfc_read` plain | the extension list of 9.2, the `SignatureScheme` and `NamedGroup` reserved ranges, the TLS 1.2 renaming |

Not read by this pass: the plain text of sections 4.1 to 4.7, 5 to 8 around the normative paragraphs (the normative view prints a
paragraph only when it has a keyword, so a rule stated without one has no row; the earlier review `docs/notes/review13.md` read the plain text of
4.3 and 4.5.2), RFC 7250, RFC 6066, RFC 6960, RFC 7919, RFC 8448 beyond what the earlier notes record, RFC 9963 (a legacy PKCS#1 code point document that
the search listed).

## What the pass produced

* 412 rows. Status counts are in the README. 288 `ok` rows name tests that exist, are live and are checked by `tests/compliance_sync.rs`; the existence
  of a test is checked, whether it would fail on a regression rests on the earlier passes' mutation records and on the mutations below.
* Code changes (`src/tls13.rs`, `Handshake::validate`): the client refuses a duplicate `supported_groups` entry (4.3.7), a group in an `obsolete_RESERVED` range
  (B.3.1.4), an obsolete or reserved `SignatureScheme` code point (4.3.3, B.3.1.3), a SHA-1 scheme (0x0201, 0x0203) listed before another scheme (4.3.3) and key shares
  not in the order of `supported_groups` (4.3.8). `tests/traces.rs` replays the published RFC 8448 ClientHello, whose list has DSA pairs, SHA-1 in the middle and `ecdsa_sha1`
  early (RFC 8448 erratum 5720), so the `signature_algorithms` extension is now a `ClientExtension::Raw` entry holding the published octets and `Config::signature_algorithms`
  holds the part the engine may use; the replay is still byte for byte.
* New tests: `client_refuses_duplicate_supported_groups`, `client_refuses_obsolete_groups_and_schemes`, `client_refuses_sha1_schemes_listed_before_others`,
  `client_refuses_key_shares_out_of_supported_groups_order`, `server_declines_a_psk_offer_that_lists_only_psk_ke` and
  `what_the_engines_write_is_aligned_never_empty_and_one_alert_per_record` in `tests/compliance_rfc9846.rs`; two in `tests/compliance_sync.rs`; ten ignored stubs.
* No defect in a MUST of the handshake or record behaviour beyond what `review13.md` already recorded; the five client-side configuration rules above were unenforced.
  The server tolerates a duplicate group or a key share for a group missing from `supported_groups` where the RFC lets it abort (MAY rows).

## Judgements worth a second look

* `na` is used for statements about a certificate chain, a middlebox, an application profile or a specification author, with the reason in the row. Features this crate
  never built are `open` with a backlog row, per the owner's goal of 2026-12-05 (nothing excluded).
* A row for a statement whose behaviour is vacuously met because the feature is not offered (the client sends no early data, so it never resends it) is `ok` and the test is
  the one that pins the absence (`tls13::early_data_is_not_sent`); the rows that apply only once the feature exists are `open`.
* Rows 4.3.3-p10-s2 and B.3.1.4-p2-s1 are `ok` at the engine's `Config`. The facade's `ConfigBuilder` had already limited groups to the three implemented ones.
* The matrix puts the TLS 1.2 behaviour required by RFC 9846 (downgrade values, Appendix D, E) on the engine that holds it (`tls12`, `tls12_server`); their wire rows are for `rfc5246.tsv`.

## Mutations (one at a time, `cargo test --test compliance_rfc9846` or `compliance_sync`, each restored)

| Mutation | Killed by |
|---|---|
| duplicate-group check disabled | `client_refuses_duplicate_supported_groups` |
| obsolete group range `0x0000..=0x0016` shortened to `0x0015` | `client_refuses_obsolete_groups_and_schemes` |
| obsolete group range `0xff01..=0xff02` shortened | same |
| obsolete scheme range `0x0604..=0x06ff` shortened by one | same |
| the DSA-384 point `0x0502` removed from the obsolete schemes | same |
| SHA-1-after-others check disabled | `client_refuses_sha1_schemes_listed_before_others` |
| `ecdsa_sha1` (0x0203) no longer counted as a SHA-1 scheme | same |
| key share out of order accepted (`None => {}`) | `client_refuses_key_shares_out_of_supported_groups_order` |
| key share position not advanced (`Some(_) => {}`) | same |
| server treats any non-empty `psk_key_exchange_modes` as listing `psk_dhe_ke` | `server_declines_a_psk_offer_that_lists_only_psk_ke` |
| client writes an extra octet after its Finished | `what_the_engines_write_is_aligned_never_empty_and_one_alert_per_record` |
| server writes an extra octet after its Finished | same |
| client writes an empty Handshake record before each KeyUpdate | same |
| client alert record gets a third octet | same |
| server alert record gets a third octet | same |
| the checker: ignored-test check, open-needs-stub check, na-needs-note, duplicate id, README counts, test existence (each disabled) | `compliance_sync::the_checker_reports_each_kind_of_fault` (and the matrix test for the existence check) |

Spot checks of `ok` rows that rest on earlier tests (each mutation killed): close_notify sent with level fatal (`tls13::client_over_records`), the session id echo check
removed (`audit_tls13::a_session_id_echo_of_33_octets_is_a_decode_error`), the ticket lifetime cap removed (`audit_tls13::a_ticket_lifetime_of_seven_days_is_allowed`), the
scheme-offered check of CertificateVerify removed (`review13::client_certificate_verify_scheme_and_framing`).

## Open points

* Whether D5 (0-RTT never) is lifted is the owner's; B2 is the largest row (about 6 days).
* `signature_algorithms_cert` is a mandatory-to-implement extension (9.2) that neither engine sends or reads (B6).
* The matrix does not cover the statements of RFC 9846 that carry no BCP 14 keyword (structure bounds, the key schedule figure); `tests/review13.rs` and the RFC 8448 traces cover them.

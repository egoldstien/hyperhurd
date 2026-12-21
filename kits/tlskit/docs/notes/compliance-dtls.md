# DTLS conformance matrices (RFC 6347 and RFC 9147)

Branch `comp6347`, 2026-12-05. The matrices are `docs/compliance/rfc6347.tsv` and `docs/compliance/rfc9147.tsv`, their
reading guide and the backlog `docs/compliance/README.md`, the check `tests/compliance_sync.rs`. New tests:
`tests/compliance_dtls12.rs` (two live, four ignored stubs), one test appended to `tests/dtls_server.rs`, and the ignored
stubs of the DTLS 1.3 build plan in `tests/dtls13.rs`. No `src` file was changed.

## Sources read (through `primarysource`, 2026-12-05)

| Source | Status | What was read |
|---|---|---|
| RFC 6347 (DTLS 1.2) | PROPOSED STANDARD, OBSOLETE, obsoleted by RFC 9147; updated by RFC 10015, 7507, 7905, 8996, 9146 | `rfc_read view=normative` over the whole document (every keyword paragraph), `rfc_errata status=all` (9 reported, 0 verified). Context for the cookie and epoch rules came from the earlier review (`docs/notes/review-dtls.md`) |
| RFC 9147 (DTLS 1.3) | PROPOSED STANDARD, current; updated by RFC 9853 | `rfc_read view=normative` over the whole document; plain text of section 4 (all) and 4.2.3; the outline; `rfc_errata status=all` (one verified, editorial; eight reported) |
| RFC 9146 (CID for DTLS 1.2) | current, updates RFC 6347 | `view=normative` |
| RFC 9853 (return routability, DTLS 1.2 and 1.3) | current, updates RFC 9146 and RFC 9147 | `view=normative` |
| RFC 8996 (BCP 195) | current, obsoletes RFC 7507 | `view=normative`, section 6 for DTLS 1.0 |
| RFC 10015 | current | `view=normative` |
| RFC 7507 | OBSOLETE (RFC 8996) | `rfc_info` only |
| RFC 7905 | current | not re-read (section 2 was read for `review_dtls`) |

Not read: the plain text of RFC 9147 outside section 4, RFC 9853 and RFC 9146 outside their normative paragraphs. No
claim about a wire layout beyond sections 4 and 4.2.3 of RFC 9147 is made; the stubs say what a row must check and the
row's start re-reads its sections.

## Decisions

* **D4a** (ROADMAP): the five DTLS 1.2 deviations. **D4b**: DTLS 1.3 is wanted; the build order is the `M-DTLS` table.
* The `partial` status exists because a few DTLS 1.3 rows are met by a reusable part of the DTLS 1.2 code (`dtls_frag`,
  `dtls_cookie`, `dtls_timer`, the `dtls13` HKDF prefix) that has its own live test but no DTLS 1.3 engine to use it.
* `compliance_sync` accepts `deviation` and `na` rows without tests (the reason is the evidence) and refuses an `ok` row
  that names an ignored test.

## Mutation checks (one edit in `src`, the named test run, the edit reverted with the original bytes)

| Mutant | Killed by |
|---|---|
| `record_dtls.rs`: the wrap guard `e.seq > MAX_SEQUENCE` loosened by one | `compliance_dtls12::sequence_number_is_used_up_and_not_wrapped` |
| `record_dtls.rs`: `fast_forward_sequence` allowed to move backwards | the same test |
| `dtls_server.rs`: application data delivered in any phase | `dtls_server::epoch_one_application_data_before_the_finished_is_not_delivered` |
| `dtls_server.rs`: an unauthenticated epoch-0 `ClientHello` on an established server ends it | `compliance_dtls12::an_unproven_client_hello_does_not_destroy_an_established_association` |
| `rfc6347.tsv`: a test name misspelt | `compliance_sync::the_compliance_matrices_agree_with_the_test_suite` (and each fault kind of the check is shown by `the_check_catches_each_kind_of_fault`) |

## DTLS 1.3 handshake update (2026-12-05)

The handshake, ACK, cookie, KeyUpdate, post-handshake, alert and PMTU rows of `rfc9147.tsv` were closed by `src/dtls13_client.rs`, `src/dtls13_server.rs`,
`src/dtls13_flight.rs` and `src/dtls13_handshake.rs`: 103 `ok` rows, 17 `partial`, 38 `open` (the Connection ID, RFC 9853, the dual-stack and option rows, and the
association table), reading record `docs/notes/dtls13-handshake.md`, mutation record `docs/notes/mutations-dtls13-hs.md`.

## DTLS 1.3 record layer update (2026-12-05)

The record-layer rows of `rfc9147.tsv` (sections 4 to 4.5.3, 6.1 and 11-9) were closed by `src/dtls13.rs`: 34 `ok` and 3 more `partial`, with the
reading record in `docs/notes/dtls13-record.md` and the mutation record in `docs/notes/mutations-dtls13-record.md`. The rows that wait for an engine
(4.2.1-1a, 4.5.3-1b, 4.5.3-4c) are `partial` with the reason in their note.

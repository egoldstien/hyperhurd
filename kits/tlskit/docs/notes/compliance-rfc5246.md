# compliance-rfc5246: the RFC 5246 conformance matrix

Branch `comp5246`. Files: `docs/compliance/rfc5246.tsv`, `docs/compliance/rfc5246-updates.tsv`, `docs/compliance/README.md`
(the reading guide, the summary, the backlog), `tests/compliance_sync.rs` (the checker, shared with the other matrices),
`tests/compliance_rfc5246.rs` (stubs of the open rows and two scans of the sources). New tests are in `tests/review12.rs`
(five) and `tests/record.rs` (one). Source changes: `src/tls12_server.rs` (RFC 7507 section 3, RFC 7919 section 4),
`src/tls12.rs`, `src/tls12_msg.rs`, `src/tls12_resume.rs` (`Config::fallback_scsv`, `Resume12::holds_session`), and the
one-line `fallback_scsv: false` in `src/tls.rs` (the facade builds its own ClientHello).

## Sources (through `primarysource`, 2026-12-05; status by `rfc_info`)

Every document below was read with `rfc_read view=normative` over its whole text (one call each; RFC 5246 and RFC 6066
were one page); RFC 7905 returned no keyword at all. Plain text was read where a row depended on a code point or on
context:

| Document | Status | Read in plain text | cite: lines |
|---|---|---|---|
| RFC 5246 | PROPOSED STANDARD, OBSOLETE (RFC 8446, RFC 9846) | A.5 (¶3 to ¶10, the suite table); errata (10 verified, all listed) | `RFC 5246 §A.5 "The Cipher Suite"`; `rfc_errata ref=RFC5246` |
| RFC 7507 | PROPOSED STANDARD, OBSOLETE (RFC 8996) | §2, §3 | `RFC 7507 §2 "Protocol Values"`; `§3 "Server Behavior"` |
| RFC 9846 | PROPOSED STANDARD, current | §1.4, §4.2.3 (normative view), §9.3 | `RFC 9846 §1.4 "Updates Affecting TLS 1.2"`; `§9.3 "Protocol Invariants"` |
| RFC 8422 | PROPOSED STANDARD, OBSOLETE (RFC 9846) | §6 | `RFC 8422 §6 "Cipher Suites"` |
| RFC 5288, RFC 5289, RFC 4492, RFC 6066 | current, current, OBSOLETE (RFC 8422), current | the code points of the suites and the extension types by `rfc_grep` | `RFC5288§3¶2`, `RFC5289§3.2¶2`, `RFC4492§6`, `RFC6066§1.1¶3` |
| RFC 5746, 7627, 7919, 8996, 10015, 7465, 7685 | see the README | normative view only | |

Not read in plain text (so the paraphrase rests on the normative sentence and the earlier notes `docs/notes/tls12.md`,
`review12.md`): the explanatory paragraphs around most rows, RFC 7905 section 2 (no keyword; read for the suites in
`tls12.md`), RFC 5077, RFC 8446. Code points of the forbidden suites in `review12::FORBIDDEN_SUITES` were each read from
RFC 5246 A.5, RFC 4492 section 6, RFC 5288 section 3 or RFC 5289 section 3 (the tool lines above); none is from memory.

## What the matrix could not name

A matrix row names a test in `tests/`. Unit tests in `src/` (`record_tls12::tests::sequence_number_wrap_is_refused`,
`cbc_work_does_not_depend_on_the_padding`) cannot be named, so the rows they would support (6.1-26, 6.2.3.2-10) are
`partial`. Wall-clock measurements are `#[ignore]`d smoke tests and prove nothing in a matrix.

## Mutation checks (2026-12-05)

Each mutant was applied to one source file, the named test binaries run under a 120 s cap, and the file restored from a
copy. "Killed" names the first failing test.

| Mutant | Result |
|---|---|
| server SCSV test inverted (`contains` negated) | killed: `server_refuses_a_fallback_signal_below_its_highest_version` (and `server_downgrade_sentinel_and_session_id`) |
| server: version comparison `<` to `>` | killed: `server_refuses_a_fallback_signal_below_its_highest_version` |
| server: alert `inappropriate_fallback` replaced by `handshake_failure` | killed: same |
| server: the exemption for a hello that also offers 1.3 removed | killed: same |
| server: `tls13_capable` ignored (a 1.2-only server refuses the value too) | killed: same, and `null_anonymous_rc4_and_finite_field_suites_are_never_offered_or_selected` |
| client: the value placed before another suite | killed: `client_adds_the_fallback_signal_last_and_only_on_request` |
| client: `fallback_scsv` ignored | killed: same |
| client: refusal together with a cached session removed | killed: same |
| `Resume12::holds_session` always true | killed: same (a ticket-only connection must still work) |
| RFC 7919 range `256..=511` moved down or up by one at either end | killed: `a_client_offering_finite_field_groups_and_no_usable_suite_gets_insufficient_security` (two mutants) |
| `insufficient_security` replaced by `handshake_failure` | killed: same |
| server no longer requires the client to have offered a suite | killed: `a_client_offering_finite_field_groups_...`, `null_anonymous_rc4_...`, `server_refuses_a_fallback_...` |
| server echoes `status_request(5)` or `padding(21)` in the full ServerHello | killed: `extensions_the_server_does_not_implement_are_ignored_and_never_echoed` (and two older tests) |
| record sender: the wrap check removed | killed: `tls12_sequence_numbers_start_at_zero_count_per_record_and_never_wrap` |
| `Alert::Unknown(21)` built in the TLS 1.3 server | killed: `reserved_alert_codes_are_never_sent` |
| code 21 named in `src/error.rs` | killed: same |
| `Alert::BadCertificateStatusResponse` built in the TLS 1.2 server | killed: `the_tls12_engines_never_send_the_rfc_6066_alerts` |
| client accepts a ServerHello suite not on its list (`filter` replaced) | **survived** `review12`: equivalent for these tests, because every forbidden code point is also absent from the suite table, so `params()` refuses it first; the older mutation table of `tls12.md` kills the filter itself with `rsa_key_exchange_refused_unless_flag` |

Existing tests that rows now rely on, each broken once:

| Mutant | Killed by |
|---|---|
| server accepts a hello without null compression | `review12::server_client_hello_version_compression_and_structure` |
| server ignores the empty-renegotiation SCSV in a full handshake | `review12::server_scsv_equals_empty_renegotiation_info` |
| zero-length handshake fragment accepted by the receiver | `record::record_limits_and_fragmentation` |
| ciphertext limit one octet too long | `record::record_limits_and_fragmentation` |
| `ServerHello.random` copied from the client | `review12::server_classic_master_secret_without_client_ems` and two more |
| client sends `client_version` 1.1 | `review12::client_hello_exact_layout` and `client_hello_tls13_capable_adds_supported_versions_only` |
| server accepts `client_version` 1.1 | `review12::server_client_hello_version_compression_and_structure` |
| server does not echo `extended_master_secret` | `review12::server_application_data_uses_the_derived_keys` and two more |
| server does not echo `renegotiation_info` | `review12::server_flight_and_keys_for_every_suite_and_group` and two more |

Not done: the rows that rest on tests of other agents' notes (`audit-record.md`, `audit-tls12.md`, `cbc12.md` list their own
mutants) were not re-mutated here; the rows citing several tests are `ok` when at least one of them fails on the
regression, and the table above says which one was seen to.

## Decisions and open points

* The matrix format is that of `tests/compliance_sync.rs` as written for the RFC 9846 matrix (header `id level role
  requirement status test note`); the RFC 6347 matrix uses another header and will need a small edit at merge.
* A `deviation` must cite `D<n>` and name a live test; the three owner decisions that have no number are marked `partial`
  or `open` with `OWNER DECISION NEEDED` in the note, and are listed in the README (B6, B7, B8).
* `TLS_FALLBACK_SCSV` is caller-driven: the library keeps no record of an earlier attempt. Whether the facade should
  retry on its own is B5.

## An existing test changed

`tests/tls12_server.rs::selection_rules` asserted `handshake_failure` for a hello whose supported_groups were secp521r1
and ffdhe2048 with one ECDHE suite. RFC 7919 section 4 (read) says that when the list holds a finite-field group and
nothing proposed is acceptable the server MUST end with `insufficient_security`; the assertion now says so, and the
same hello without the finite-field group still gives `handshake_failure`.

## TLS 1.2 client authentication and `max_fragment_length` (branch `w18-tls12-auth`, 2026-12-13)

Client authentication was already built (ROADMAP's client authentication rows) while the matrix still said `open`. The
audit found one gap: the client passed no certificate signature list to the credential choice, so a chain declared as
signed with a pair the request did not list was sent (RFC 5246 7.4.4, MUST); fixed in `src/tls12.rs`.
`review12::extensions_the_server_does_not_implement_are_ignored_and_never_echoed` no longer lists type 1, which the
server now answers.

Mutations, one at a time against the three tests of these rows, all killed: chain filter removed; `certificate_types`
ignored; `certificate_authorities` ignored; CertificateVerify over one octet less; request types or authorities changed;
`Required` not enforced; Authenticator rejection ignored; hello without the extension; server not echoing; server taking
any code; client taking any answer or an unasked one; each of the four record limits not set; no plaintext header
bound; no check after decryption; CBC bound without the padding; resumed client or server dropping the length; session,
ticket or cache not carrying it; resumed echo accepted; DTLS client asking; DTLS server agreeing.

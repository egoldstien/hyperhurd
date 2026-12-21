# review13: independent review of the TLS 1.3 engines against RFC 9846

Written 2026-12-04 by a reviewer who did not write the engines. Scope: the client (`src/tls13.rs`, `tls13_client.rs`,
`tls13_msg.rs`, `tls13_keys.rs`, `tls13_resume.rs`), the server (`tls13_server.rs`, `tls13_server_resume.rs`) and the TLS 1.3 half
of `src/record_tls13.rs`. Tests: `tests/review13.rs` (36 tests). The tests use no encoder, key schedule, transcript hash or
peer of the crate: messages, HKDF (from `tlskit::hmac::Hmac` and the SHA-2 functions only, labels typed from RFC 9846
section 7.1 and 7.3), the key schedule and the AEAD record framing are written in the test file from the RFC text.

Section numbers are those of RFC 9846, which differ from RFC 8446 (the task brief used the 8446 numbers: 9846 has
4.1 transcript hash, 4.2 key exchange messages (ClientHello 4.2.2, ServerHello 4.2.3, HelloRetryRequest 4.2.4),
4.3 extensions, 4.4 server parameters, 4.5 authentication messages, 4.6 EndOfEarlyData, 4.7 post-handshake).

## Sources read (through `primarysource`, 2026-12-04)

`rfc_info` was not re-run (the tool header of every read says `PROPOSED STANDARD | 2026-07 | current`; the previous notes
record the obsoletes list). Read with `rfc_read view=normative` unless noted:

| Ref | What |
|---|---|
| RFC9846 (outline) | section list and line ranges |
| RFC9846§4.1 | no BCP 14 keywords; the `message_hash` text was not printed by the normative view (the engines' construction is checked against the key schedule I derived from 4.1 as described in docs/notes/tls13.md, not re-read here: **unverified by me**, but RFC 8448 section 5 covers it for SHA-256 and my test reproduces it for the other suites in the same way) |
| RFC9846§4.2 (4.2.1 to 4.2.4) | normative statements printed |
| RFC9846§4.3 (4.3 to 4.3.11.3) | normative; plain text of lines 1504-1700 (extension table, ordering) |
| RFC9846§4.3.11.2 | plain text (PSK binder) |
| RFC9846§4.4, §4.5 (4.5.1 to 4.5.3), §4.5.2 plain text (CertificateVerify content, context strings), §4.6, §4.7 | normative |
| RFC9846§5, §6, §9 (9.1 to 9.3), Appendix E | normative |
| RFC9846§7 (7.1 to 7.5) | plain text (key schedule, labels, "traffic upd", exporter) |
| `rfc_errata RFC8448 status=all` | 2 held-for-update errata: eid 5645 (X25519 private keys in the traces are trimmed before use) and eid 5720 (the traces' ClientHello offers DSA signature schemes, forbidden by 9846 4.3.3). Neither changes a value used here; the traces are not used as vectors by my tests |

**Not read** (marked unverified wherever a claim depends on them): RFC 8448 sections 3 to 7 text (the byte-for-byte
traces are `tests/traces.rs`, the previous author's work; I only checked which suites they select: every ServerHello in
`tests/common/rfc8448_trace.rs` selects `TLS_AES_128_GCM_SHA256`, so **no published vector exists in this crate for
`TLS_AES_256_GCM_SHA384` or `TLS_CHACHA20_POLY1305_SHA256`**); RFC 9846 Appendix D (TLS 1.2 deltas, not TLS 1.3 engines),
section 8 (0-RTT anti-replay, the engines refuse 0-RTT), Appendix B (data structures, only the codepoints I use),
4.3.4 to 4.3.6 beyond their normative lines (certificate_authorities, oid_filters, post_handshake_auth: never offered).

## Result in one paragraph

Two defects provable from the RFC text, both fixed with a regression test (failing before the fix, see "Mutation and
failing-first checks"): the client did not copy a HelloRetryRequest cookie when the caller's extension list had no
`Cookie` entry (4.3.2), and the server ignored a `pre_shared_key` that was not the last extension or lacked
`psk_key_exchange_modes` unless resumption was configured (4.3.11, 4.3.9). One divergence, now fixed (see finding 3 below):
a server that resumes rejected a ClientHello with `pre_shared_key` but without `signature_algorithms` (9.2 permits it). Documented
deviations, not changed: the default `RecordVersionPolicy::Strict` refuses a plaintext record with a version other than 0x0303
(owner decision, `docs/notes/record-version.md`); the 256 KiB bound on a handshake message (4 allows 2^24-1). The key schedule of
all three suites (client and server, with and without a HelloRetryRequest) equals my independent derivation.

## MUST / MUST NOT matrix

Status: `T:` covered by test(s) in `tests/review13.rs` (client `c_`, server `s_`, records `rec_` abbreviations below are the
test names), `X:` covered by an earlier test of the crate (name given, not re-verified by me beyond running it), `N` not covered
(reason), `D` divergent (see the list at the end).

Test names: `ks` = `client_key_schedule_matches_an_independent_derivation_for_every_suite`;
`sk` = `server_key_schedule_every_suite_with_a_hello_retry_request`; `sf` = `server_server_hello_and_flight_shape`;
`csh` = `client_server_hello_hostile_but_well_formed_fields`; `cve` = `client_server_hello_version_negotiation_extension`;
`cks` = `client_server_hello_key_share`; `cx` = `client_server_hello_extensions_table_and_duplicates`;
`c2` = `client_second_client_hello_is_the_first_with_only_the_allowed_changes`;
`cck` = `client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry`;
`chrr` = `client_hello_retry_request_hostile_but_well_formed`; `cee` = `client_encrypted_extensions_rules`;
`ccert` = `client_certificate_rules`; `ccv` = `client_certificate_verify_scheme_and_framing`; `cfin` = `client_finished_rules`;
`cord` = `client_flight_order_violations_are_unexpected_message`; `ccr` = `client_certificate_request_rules_and_the_answer`;
`cku` = `client_key_update_values_and_post_handshake_messages`; `cnst` = `client_new_session_ticket_rules`;
`cal` = `client_alert_handling`; `rccs` = `records_change_cipher_spec_rules`; `rin` = `records_inner_plaintext_rules`;
`rsz` = `records_size_limits`; `ral` = `records_alert_rules`; `rsp` = `records_handshake_messages_never_span_a_key_change_or_other_records`;
`rver` = `records_legacy_record_version_policy_is_the_owners_decision`; `sig` = `certificate_verify_policy_refuses_pkcs1_sha1_and_wrong_curve`;
`sch` = `server_client_hello_legacy_fields`; `sve` = `server_client_hello_version_and_mandatory_extensions`;
`ssh` = `server_client_hello_key_share_validation`; `ssc` = `server_second_client_hello_must_be_the_first_with_only_allowed_changes`;
`spk` = `server_pre_shared_key_rules_without_resumption_settings` and `server_pre_shared_key_without_modes_is_refused`;
`sed` = `server_early_data_is_ignored_and_answered_as_one_rtt`; `sph` = `server_post_handshake_and_finished_rules`;
`sck` = `server_cookie_and_post_handshake_client_hello`; `msz` = `handshake_message_size_bound_is_a_documented_deviation`.

### 4.2 Key exchange messages

| Ref | Requirement | Status |
|---|---|---|
| 4.2.1 | no overlap in supported_groups: handshake_failure or insufficient_security | T: `sve` (also `sk` selection) |
| 4.2.1 | server selects a PSK: MUST select a mode the client listed | X: `resume::`, `loopback::tls13_client_server_loopback` (the server supports psk_dhe_ke only and offers none other); N: psk_ke-only client (server declines PSK, full handshake) |
| 4.2.1 | share not offered for the selected group: MUST send a HelloRetryRequest | T: `sk`, `ssc`, `sve` (empty list) |
| 4.2.1 | no overlap in parameters: handshake_failure or insufficient_security | T: `sch`, `sve` |
| 4.2.2 | client second ClientHello: same as the first except share, cookie, early_data, PSK, padding | T: `c2` (client side), `ssc` (server rejects every other change) |
| 4.2.2 | server receiving a ClientHello at any other time: unexpected_message | T: `sck` (after retry/ServerHello), `sph` (after Finished) |
| 4.2.2 | legacy_version 0x0303, else protocol_version (server) | T: `sch` |
| 4.2.2 | legacy_session_id non-empty in compatibility mode | X: `tls13::client_hello_encode`; T: `c2` (compat) |
| 4.2.2 | cipher_suites: server MUST ignore unknown suites | T: `sch` |
| 4.2.2 | legacy_compression_methods exactly one 0, else illegal_parameter | T: `sch` |
| 4.2.2 | server MUST ignore unrecognized extensions | T: `sve` |
| 4.2.2 | message without extensions: server checks the version first | T: `sve` (no block: protocol_version); N: the TLS 1.2 `decode_error` rule belongs to a TLS 1.2 server |
| 4.2.3 | ServerHello legacy_version 0x0303 else protocol_version | T: `csh` |
| 4.2.3 | random independent of ClientHello.random; HRR value never reused | T: `sf` (not HRR, no sentinel); N: independence from client random is the caller's input |
| 4.2.3 | legacy_session_id_echo mismatch: illegal_parameter | T: `csh` |
| 4.2.3 | cipher suite not offered: illegal_parameter | T: `csh` |
| 4.2.3 | legacy_compression_method 0, else illegal_parameter | T: `csh` |
| 4.2.3 | ServerHello contains only SH extensions; supported_versions always; key_share and/or pre_shared_key | T: `sf` (server side), `cx`, `cks` (client side) |
| 4.2.3 | check Random for HRR value first | T: `chrr`, `ks` |
| 4.2.3 | downgrade sentinels in a TLS 1.2 or 1.1 ServerHello: illegal_parameter | T: `cve` (both) |
| 4.2.4 | HRR contains supported_versions; no extension not offered except cookie | T: `chrr`, `sk` |
| 4.2.4 | client checks legacy_version, session id echo, suite, compression of a HRR | T: `chrr` |
| 4.2.4 | HRR that changes nothing: illegal_parameter | T: `chrr` |
| 4.2.4 | second HRR: unexpected_message | T: `chrr` |
| 4.2.4 | process all HRR extensions, send updated ClientHello | T: `c2`, `ks` |
| 4.2.4 | suite in ServerHello equals the HRR's, else illegal_parameter | T: `chrr` |
| 4.2.4 | selected_version retained | T: `chrr` (only 0x0304 accepted in both) |
| 4.2.4 | server must negotiate the same suite for the updated ClientHello | T: `ssc` ("suites" mutation) |

### 4.3 Extensions

| Ref | Requirement | Status |
|---|---|---|
| 4.3 | trailing data in an extension: decode_error | T: `csh`/`cks` (key_share), `sve` (signature_algorithms, supported_versions), `cnst`; X: `tls13::every_truncation_and_extension_of_a_server_message_is_a_decode_error` |
| 4.3 | response extension never requested: unsupported_extension | T: `cx`, `cee`, `ccert`, `chrr` |
| 4.3 | extension recognized but not in the table for that message: illegal_parameter | T: `cx`, `cee`, `ccert`, `ccr`, `chrr`. Where a known extension is both unoffered and misplaced, 4.3 and 6.2 both apply: the tests accept either alert and say so |
| 4.3 | extensions in any order except pre_shared_key last in a ClientHello; no duplicates in a block | T: `cx`, `cee`, `sve`; `spk` (last) |
| 4.3.1 | server without supported_versions negotiates 1.2 or older / may refuse | T: `sve` (this server is 1.3 only: protocol_version); the 1.2 path is the `tls` facade |
| 4.3.1 | server MUST use only supported_versions, ignore unknown versions | T: `sve` |
| 4.3.1 | server answers with 0x0304; client ignores legacy_version when the extension is present; version not offered or before 1.3: illegal_parameter | T: `cve`, `sf` |
| 4.3.2 | client MUST copy the cookie into the new ClientHello | T: `c2`, **`cck` (defect found, fixed)** |
| 4.3.2 | client MUST NOT use cookies in an initial ClientHello | T: `c2` (the first hello has none) |
| 4.3.2 | stateless server ignores CCS between hellos | N: the server is stateful and says so (decision D3); the record level `Server` drops the dummy CCS (`X: tls13_server::` records tests) |
| 4.3.3 | client with certificate server auth MUST send signature_algorithms; server without it: missing_extension | T: `sve` |
| 4.3.3 | PKCS#1 and SHA-1 schemes only for certificates; SHA-1 lowest priority when offered | T: `ccv`, `sig` (never in a CertificateVerify); N: the order of the offered list is the caller's `Config::signature_algorithms` |
| 4.3.3 | deprecated schemes (MD5, SHA-224, DSA) MUST NOT be offered | N: the list is the caller's (the RFC 8448 traces need DSA, errata 5720); the default has none |
| 4.3.3 | signature_algorithms_cert | N: never sent, never interpreted by the engines (same policy for both, allowed) |
| 4.3.6 | server MUST NOT send post_handshake_auth; no post-handshake CertificateRequest | T: `cku` (unexpected_message); the engines never offer it |
| 4.3.7 | named_group_list: no duplicates (a recipient MAY abort); server may send supported_groups in EE | T: `cee` (accepted); N: duplicate entries in the client's list are not checked by the server (MAY) |
| 4.3.7 | client MUST NOT act on supported_groups before the handshake completes | X: the engine only stores `server_extensions` |
| 4.3.8 | key_share entries match supported_groups, no duplicates (server MAY refuse) | T: `ssh` |
| 4.3.8 | do not reuse a key share across connections | N: the caller supplies fresh secrets (`ClientInputs` doc); receiving side permits reuse: nothing to check |
| 4.3.8 | HRR key_share: group in supported_groups and not already offered, else illegal_parameter; new ClientHello carries one entry | T: `chrr`, `c2` |
| 4.3.8 | server offers exactly one KeyShareEntry, in an offered group; ServerHello group equals the HRR's | T: `sf`, `cks`, `chrr` |
| 4.3.8.1/2 | validate the peer's public value (1 < Y < p-1; curve point checks) | T: `ssh` (P-256: infinity, off curve, compressed, wrong length, x = p), `cks` (x25519 length); N: finite-field groups are not implemented; P-384 uses the same code path (X: `tls13::p256_and_p384_key_exchange_values_are_validated`) |
| 7.4.2 | all-zero X25519 output: abort | T: `cks`, `ssh` (zero, one, order-8 point) |
| 4.3.9 | psk_key_exchange_modes MUST accompany pre_shared_key; server MUST abort otherwise; server MUST NOT send the extension | T: `spk` (**defect found, fixed**); the engines never send it |
| 4.3.9 | psk_ke: server MUST NOT send key_share; psk_dhe_ke needs key_share | N: psk_ke is neither offered by the client nor selected by the server (`new_with_resumption` refuses it) |
| 4.3.10 | early_data: server ignores it and answers 1-RTT; client never offers | T: `sed`; X: `tls13::early_data_is_not_sent`, `tls13_server::early_data_records_are_skipped_by_trial_decryption` |
| 4.3.10 | the other 0-RTT MUSTs (age check, parameters, retransmission) | N: 0-RTT is refused (decision D5) |
| 4.3.11 | pre_shared_key MUST be last; server MUST check, else illegal_parameter | T: `spk` (**defect found, fixed**) |
| 4.3.11 | server MUST validate the binder before accepting; selected_identity range; hash/suite match; key_share present for psk_dhe_ke | X: `resume::`, `loopback::tls13_client_server_loopback`; N by me: the binder computation of 4.3.11.2 was read (plain text) but only cross-checked indirectly (a client of this crate resumes against a server of this crate, and the RFC 8448 section 4 trace is `tests/common/rfc8448_resumption.rs`): both engines share `resume::psk_binder`, so an error common to both would pass. **Not independently re-derived** |
| 4.3.11.1 | clients MUST NOT use a ticket past its lifetime / 7 days | T: `cnst` (lifetime clamped to 604800), X: `resume::` |

### 4.4 and 4.5

| Ref | Requirement | Status |
|---|---|---|
| 4.4.1 | EncryptedExtensions immediately after ServerHello; client rejects forbidden extensions: illegal_parameter | T: `cee`, `sf`, `cord` |
| 4.4.2 | CertificateRequest follows EncryptedExtensions; signature_algorithms MUST be present; clients MUST ignore unknown extensions; no CertificateRequest when authenticating with a PSK | T: `ccr`, `cord` (the resumed path has no CertificateRequest state: X: `resume::`) |
| 4.4.2 | certificate_request_context zero length in the main handshake | D (receiver side, lenient): the client accepts a non-empty context in a main-handshake CertificateRequest and echoes it. The RFC gives the server a SHALL and the client no rule: not a MUST, no alert named, not changed; noted |
| 4.5.1 | client sends Certificate iff requested; empty certificate_list if no certificate; Finished regardless | T: `ccr` (exact bytes and the Finished transcript) |
| 4.5.1 | extensions in Certificate correspond to the ClientHello's | T: `ccert` |
| 4.5.1 | server certificate_list non-empty (client: decode_error); first entry end-entity | T: `ccert` (empty list: decode_error) |
| 4.5.1 | certificate_request_context of the server Certificate zero length | T: `ccert` (non-empty: illegal_parameter) |
| 4.5.1.3 | MD5/SHA-1 certificate signature policy | N: the crate parses no X.509 (Authenticator) |
| 4.5.2 | CertificateVerify immediately after Certificate, before Finished | T: `cord` |
| 4.5.2 | content: 64 x 0x20, context string, 0, transcript hash; both context strings | T: `ks` (server string, checked at the Authenticator), `sf` (server signs it); N: the client string "TLS 1.3, client CertificateVerify" is not exercised (the client never sends a CertificateVerify, client authentication is not implemented) |
| 4.5.2 | server scheme MUST be one the client offered; SHA-1 MUST NOT be used; PKCS#1 not valid | T: `ccv`, `sig`, `sf` (the server refuses a ClientHello that lacks its scheme: `sve`) |
| 4.5.2 | receiver verifies the signature, decrypt_error on failure | T: `sig` (a bad signature through sigverify is decrypt_error and differs from a policy failure); X: `tls13::bad_certificate_verify_signature_is_decrypt_error_through_the_authenticator` |
| 4.5.2 | signature compatible with the key (ECDSA curve) | T: `sig` (wrong-curve key with a P-256 or P-384 scheme: not decrypt_error, refused before verification) |
| 4.5.3 | Finished verified, decrypt_error on mismatch | T: `cfin`, `sf`, `sph` |
| 4.5.3 | verify_data[Hash.length] | T: `cfin` (lengths 0, 31, 33, 48, 64; SHA-384 suite), `sph`: decode_error, a judgement (the RFC names decrypt_error for incorrect contents, decode_error for length syntax) |
| 4.5.3 | records after Finished under application keys | T: `ks`, `rsp`; X: `tls13::application_keys_are_not_installed_before_the_server_finished` |

### 4.6, 4.7

| Ref | Requirement | Status |
|---|---|---|
| 4.6 | EndOfEarlyData: servers MUST NOT send it; clients receiving it: unexpected_message | T: `cord`, `cku` (type 5 in every state) |
| 4.7.1 | NewSessionTicket: clients ignore if no resumption; ticket_lifetime <= 7 days (client clamps; 0 discards); ticket non-empty; unknown extensions ignored | T: `cnst` |
| 4.7.1 | ticket_age_add fresh per ticket; nonce unique per connection; lifetime <= 604800 (server) | X: `resume::`, `loopback::` (server issuance) ; N by me |
| 4.7.1 | PSK = HKDF-Expand-Label(resumption_secret, "resumption", nonce, Hash.length) | T: `cnst` (client side) |
| 4.7.2 | post-handshake CertificateRequest without post_handshake_auth: unexpected_message | T: `cku` |
| 4.7.3 | KeyUpdate before Finished: unexpected_message; other request_update: illegal_parameter | T: `cord` (client, WaitFinished), `sph` (server), `cku` |
| 4.7.3 | request_update=1 answered with update_not_requested before the next data; old keys for the KeyUpdate; ratchet = "traffic upd" | T: `ks` (client: the exact action sequence and next secrets), `sph` (server) |
| 4.7.3 | 2^48-1 sending limit | N: unreachable in a test; code read: `write_generation < (1 << 48) - 1` on both engines |
| 4.7.3 | receiver enforces a KeyUpdate under the old key before accepting new-key messages | X: `tls13::client_key_update_over_records`; by construction of `Tls13Receiver::key_update` |

### 5 Record protocol (client over `Client`; server records are X: `tls13_server::` and `loopback::`)

| Ref | Requirement | Status |
|---|---|---|
| 5 | dummy CCS 0x01 dropped from after the first ClientHello until the peer's Finished; any other value, or protected, or after Finished: unexpected_message | T: `rccs` |
| 5 | unexpected record type: unexpected_message | T: `rin` (inner type 99), `rccs` |
| 5.1 | fragments <= 2^14; record over limit: record_overflow | T: `rsz` (plaintext 2^14+1; decrypted 2^14+1) |
| 5.1 | handshake messages never interleaved with other record types; never span key changes | T: `rsp` (alert in between; ServerHello with a partial next message; server Finished with a partial KeyUpdate) |
| 5.1 | no zero-length handshake or alert records (received: unexpected_message) | T: `rin` |
| 5.1 | an alert record holds exactly one alert | T: `ral` (4 octets, 1 octet: fatal) |
| 5.1 | application data always protected; premature application data: unexpected_message | T: `rin` (under handshake keys) |
| 5.1/E | legacy_record_version: ignore | D: Strict default (below); T: `rver` pins both policies; first ClientHello 0x0301 (SHOULD), second 0x0303 (MUST): T `rver` |
| 5.2 | length over 2^14+256: record_overflow; AEAD failure: bad_record_mac; padding all zeros; no non-zero octet: unexpected_message | T: `rsz`, `rin` (all-zero plaintext, padded records accepted) |
| 5.3 | per-record nonce, 64-bit sequence from 0, reset at key change | T: every `Rc` test decrypts with my own nonce construction (AES-128-GCM); X: RFC 8448 records; N: ChaCha20 and AES-256 records are `record::` tests, not redone |
| 5.4 | zero-length application data allowed | T: `rin` |
| 5.5 | limits: close or KeyUpdate before the usage limit | X: `tls13::client_key_update_over_records` (`needs_key_update`); N: not re-derived |

### 6 Alerts

| Ref | Requirement | Status |
|---|---|---|
| 6.1 | close_notify: data after it ignored; user_canceled keeps reading | T: `ral`, `cal` |
| 6.1 | send close_notify before closing the write side | T: `cal` (`close`) |
| 6 | every alert of 6.2 fatal whatever its level; unknown alerts fatal | T: `cal`, `ral` (levels 1 and 2, codes 10, 40, 200, 255) |
| 6 | decode_error for unparsable, illegal_parameter for semantically wrong | T: throughout (every case names its alert) |
| 6.2 | "terminate the connection with an X alert" sends X; close without further data; secrets forgotten | T: `Run::refuse` after every client refusal and `server_refuses` after every server refusal: exactly that alert queued once, secrets cleared, the next call fails |
| 6.2 | unsupported_extension vs illegal_parameter | see 4.3 above; unambiguous cases pinned, ambiguous cases accept both |

### 7 and Appendix E

| Ref | Requirement | Status |
|---|---|---|
| 7.1 | key schedule, labels, empty-transcript "derived" | T: `ks`, `sf`, `sk` for 0x1301, 0x1302, 0x1303, client and server, full and after a HelloRetryRequest (message_hash form) |
| 7.2 | next secret = HKDF-Expand-Label(secret, "traffic upd", "", Hash.length) | T: `ks` (client), `sph` (server) |
| 7.3 | key and iv labels, 16 or 32 byte key, 12 byte iv | T: `ks`, `sk` |
| 7.4.2 | X25519 all-zero check; P-256/384 keep leading zeros | T: `cks`, `ssh`; X: `ec_nist::`, `tls13::p256_and_p384_key_exchange_values_are_validated` |
| 7.5 | exporter | T: `ks` (my derivation, SHA-256/384, ChaCha suite) |
| E.1/E.5 | version fields 0x0303 | T: `csh`, `sch` |
| E.4 | server MUST send CCS when the client sent a non-empty session id | T: `sf` (and after a HelloRetryRequest in `sk`) |
| E.5 | Truncated HMAC, RC4, SSL2 hello | N: not offered, not parsed |

## Independent key-schedule check

`ks` (client) and `sf`/`sk` (server) recompute early, handshake and main secrets, the four traffic secrets, exporter and
resumption secrets, the AEAD key and IV of the application keys, Finished (both directions) and the CertificateVerify
content, from labels typed from 7.1/7.3 and the diagram of Figure 5, for `TLS_AES_128_GCM_SHA256` (0x1301),
`TLS_AES_256_GCM_SHA384` (0x1302) and `TLS_CHACHA20_POLY1305_SHA256` (0x1303); the HelloRetryRequest variant replaces
ClientHello1 by a `message_hash` message (type 254, 24-bit length = Hash.length, body = Hash(ClientHello1)). **No published
vector exists in the crate for 0x1302 or 0x1303** (every RFC 8448 trace selects 0x1301); my derivation is not itself a
vector, it is a second implementation from the RFC text, so a mistake shared by both readings of the diagram would pass.
The ECDHE shared secrets come from the crate's `x25519`/`p256` (checked against RFC 7748 and RFC 5903 elsewhere).

## Findings

Fixed, each with a regression test that failed before the fix (outputs below):

1. **Cookie dropped** (`src/tls13.rs`, 4.3.2 "the client MUST copy the contents of the extension received in the
   HelloRetryRequest into a "cookie" extension in the new ClientHello"). `ClientExtension::Cookie` is a caller-ordered entry
   of `Config::extensions`; a list without it (nothing in `validate` demands it) accepted a HelloRetryRequest cookie and
   silently sent the second ClientHello without it, which a server that requires the cookie refuses. Fix: when the
   HelloRetryRequest carries a cookie and the list has no `Cookie` entry, one is inserted before a trailing padding entry.
   Test `cck`.
2. **pre_shared_key checks skipped without resumption** (`src/tls13_server.rs`, 4.3.11 "Servers MUST check that it is the
   last extension and otherwise fail the handshake with an illegal_parameter alert" and 4.3.9 "servers MUST abort"). The
   checks lived in `accept_psk`, after `if self.resume.is_none() { return Ok(None) }` and not on the first ClientHello of a
   retry. They are now part of `parse_hello` (config independent, both ClientHellos). An existing test
   (`tls13_server::psk_is_ignored_and_early_data_is_not_accepted`) keeps passing: its pre_shared_key is last and psk modes are
   present. Tests `spk`.

Fixed (srvfix, ROADMAP row `[ok]`):

3. 9.2 says a ClientHello without `pre_shared_key` MUST contain signature_algorithms and supported_groups; with one it
   need not. `parse_hello` demanded them unconditionally, so a resuming server answered `missing_extension` to a psk_dhe_ke
   ClientHello that omits signature_algorithms. Now `parse_hello` requires them only without a `pre_shared_key`
   (supported_groups and key_share must always go together), and `require_signature_algorithms` runs when no PSK was
   accepted: absent is `missing_extension` (4.3.3, read: "If a server is authenticating via a certificate and the client has not
   sent a signature_algorithms extension, then the server MUST abort the handshake with a missing_extension alert"), present
   without the signer's scheme is `handshake_failure` as before. Test: `review13::server_accepts_a_psk_hello_without_signature_algorithms`
   (a ticket from a connection between the crate's own client and server; the crate's client cannot omit
   signature_algorithms, so the test rewrites its ClientHello and recomputes the binder with the reviewer's own HKDF).
   Unread: a hello with a PSK but no supported_groups/key_share is answered `missing_extension` by analogy (9.2 "REQUIRED for DHE
   or ECDHE", this server does psk_dhe_ke only); no RFC text naming the alert for that case was read.

Deviations and judgements (no change):

4. Default `RecordVersionPolicy::Strict` refuses a plaintext ServerHello/HelloRetryRequest/CCS record whose version is not
   0x0303; 5.1 and Appendix E say the plaintext field MUST be ignored. Owner decision (`record-version.md`), `Lenient` is
   the literal reading; pinned by `rver`.
5. `MessageBuffer` bounds a handshake message at 2^18 octets (4 allows 2^24 - 1), pinned by `msz`; a certificate chain
   over 256 KiB fails with decode_error.
6. The client accepts a non-empty `certificate_request_context` in a main-handshake CertificateRequest (receiver rule not
   stated).
7. Finished of the wrong length is decode_error (not decrypt_error).
8. HelloRetryRequest naming a group the client supports but holds no secret for: handshake_failure (the RFC names no alert).
9. The engine (`Handshake`) does not itself drop messages after a received close_notify: `Client` does (tested in `ral`),
   and the message-level API is only fed by the adapters.

## Mutation and failing-first checks

Each row: change, test that failed, change reverted (all in the worktree, verified by `git diff` before commit).

| Mutation | Failing test |
|---|---|
| (before the fix) client without a `Cookie` entry | `cck` failed: `left: None` for the cookie extension of the second ClientHello |
| (before the fix) server without resumption | `spk` (both tests) failed: `Ok(())` for a pre_shared_key that is not last or has no modes |
| the client `"traffic upd"` label changed | `ks` fails |
| client: accept `0x0401` in `valid_in_certificate_verify` | `ccv` fails |
| client: accept `KeyUpdate` request value 2 | `cku` fails |
| server: pre_shared_key last-extension check disabled | `spk` (first test) fails |
| client: cookie insertion disabled | `cck` fails |

All rows were run on the merged tree (each mutation applied with sed, `cargo test --test review13`, reverted with `git checkout src`). The `traffic upd` row mutated the client label only; the `0x0401` row added the scheme to the client `valid_in_certificate_verify`; the KeyUpdate row changed the client bound to `> 2`; the pre_shared_key row disabled the last-extension check; the cookie row disabled the insertion. Other mutations were not run and are not claimed.

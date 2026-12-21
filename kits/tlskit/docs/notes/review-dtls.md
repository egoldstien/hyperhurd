# Independent review of the DTLS 1.2 client and the record layers

Branch `reviewdtls`, base `main` at `b526c72`. New tests: `tests/review_dtls.rs`. No `src` file was changed. The reviewer
is a second reader of code written and tested by the same agents; every encoder in the test file is the reviewer's own
(DTLS record header, GCM, ChaCha20-Poly1305 and CBC record construction, TLS 1.3 record, `HKDF-Expand-Label` built on
`tlskit::hmac`, the DTLS handshake header and the Finished transcript, a datagram and handshake-fragment parser). The AEAD
and hash primitives are used as black boxes: they have their own vectors (`docs/notes/aead.md`, `audit-aead.md`).

`dtls_server.rs` and the DTLS server paths of `tls12_server.rs` are not on `main` at this base (the `dtlsserver` and
`serverrobust` branches carry them and are being changed by other agents): only the client engine (`src/dtls.rs`), the
record layers, `dtls_frag`, `dtls_timer` and `dtls_cookie` were reviewed. Everything said below about "the server" is
about the RFC obligations that fall on it, not about code.

## Sources read (all through `primarysource`, 2026-12-04)

| Source | Status | What was read |
|---|---|---|
| RFC 6347 (DTLS 1.2) | PROPOSED STANDARD, **OBSOLETE** by RFC 9147; updated by RFC 10015, 7507, 7905, 8996, 9146 | sections 3 to 3.3, 4.1 to 4.1.2.7, 4.2 to 4.2.8 (the flight figures and the Figure 3 state machine included), 4.3. Not read: sections 1, 2, 5, 6, 7, 8 and the appendices |
| RFC 6347 errata | 9 on file, **0 verified** | all nine read, see "Errata" below |
| RFC 9147 (DTLS 1.3) | current; obsoletes RFC 6347 | `rfc_info` only. It specifies DTLS 1.3 only, so no current document restates DTLS 1.2; the reviewed behaviour rests on obsolete text. Not read: the text |
| RFC 7507 (SCSV) | OBSOLETE by RFC 8996 | status line only |
| RFC 7905 (ChaCha20-Poly1305) | current, updated by RFC 10015 | status line, section 2 in full (nonce construction), erratum 5251 (Held for Document Update, a security-claim number in section 4, no behaviour) |
| RFC 8996 (deprecate TLS 1.0 and 1.1) | current, BCP 195 | status line only |
| RFC 9146 (Connection ID for DTLS 1.2) | current | status line only; the CID record format is not implemented (`dtls.rs` says so) and was not read |
| RFC 10015 (deprecate RSA and DH key exchange in (D)TLS 1.2) | current, 2026-07 | status line and abstract only |
| RFC 5246 (TLS 1.2) | **OBSOLETE** by RFC 8446 and RFC 9846 | section 6.2.3 to 6.2.3.3 in full (MAC input, CBC padding rules, the implementation note on timing, AEAD additional data, the 1024-octet expansion bound) |
| RFC 5288 (AES-GCM for TLS 1.2) | current | section 3 in full (4-octet salt, 8-octet `nonce_explicit`, uniqueness MUST, `bad_record_mac` for every GCM failure) |
| RFC 9846 (TLS 1.3) | PROPOSED STANDARD, current | 4.7.3, 5.1 to 5.5, 7.1 to 7.3 (7.1 `HkdfLabel` and `"tls13 "` prefix, 7.2 `"traffic upd"`, 7.3 `"key"` and `"iv"`), F.2, F.3, F.4 first two items. Not read: Appendix D beyond the abstract, F.1 and the rest of F.4, F.5, section 8 |

Corrections to the brief's pointers, found while reading: RFC 6347 numbers the CertificateVerify and Finished rule 4.2.6
and ChangeCipherSpec 4.2.5 (not the other way round); 4.2.1 holds the cookie text and 4.2.8 the new-association rule.
RFC 9846 Appendix F.1 is the handshake analysis and F.4 (side channels) has no CBC or Lucky13 remark in what was read: the
only CBC timing text in the sources read is RFC 5246 section 6.2.3.2's implementation note (quoted in "Lucky13" below).
KeyUpdate is 4.7.3, traffic keys 7.3, the next-generation secret 7.2.

## Errata of RFC 6347 (all "reported", none verified)

| eid | Section | Says | Affects behaviour here? |
|---|---|---|---|
| 3917 | 4.2.1 | ClientHello omits the `extensions` block | No: the engine sends extensions (it must for extended master secret and `renegotiation_info`); `dtls_cookie::client_hello_fields_bounds` parses them. The reviewer's ClientHello splitter in `review_dtls` compares the part after the cookie (suites, compression, extensions) byte for byte between ClientHello 1 and 2 |
| 4103 | 4.2.1 | `HelloVerifyRequest.server_version` text contradicts itself (SHOULD use 1.0 versus "same as ServerHello") | Yes, and the code takes the erratum's side: the client ignores the HelloVerifyRequest version (`dtls.rs` module note); the test sends `{254,255}` |
| 4104 | 4.1 | Delete the "do not reuse an epoch within 2 MSL" sentence | No: epochs never wrap and are never reused (`epoch_never_wraps`) |
| 4105 | 4.1.2.1 | Duplicated text with 4.1.2.7 | No |
| 4642 | 4.1 | "1's complement of DTLS version" should say TLS version | No |
| 5026 | 4.1 | `length` "should not" exceed 2^14 should be MUST NOT | Yes, and the code already enforces it both ways: the sender refuses 2^14 + 1 and the receiver discards a longer plaintext fragment (`dtls_record_length_limits`) |
| 5186 | 4.2.1 | the "record sequence number" copied into the HelloVerifyRequest and the first ServerHello should be `message_seq` | Yes, client side: after a HelloVerifyRequest numbered like the ClientHello it answered (message_seq 1), or numbered 0 again by a stateless server, the next ClientHello is accepted with the right `message_seq` (`hello_verify_request_retry_repeats_the_parameters_and_numbers_the_messages`). The server obligation is not reviewable (no server on `main`); the erratum reading (message_seq) is the one that matches the RFC's own figure in 4.2.2 |
| 5903 | 1 | wording about DTLS 1.0 | No |
| 8089 | 4.2.2 | reorder the cases of a `select` | No |

## MUST / SHOULD matrix

Legend: **covered** = a test would fail if it regressed (`R` = a test in `tests/review_dtls.rs`, other names are the
existing suites, not re-verified by mutation here); **not covered** = obligation exists, no test; **divergent** = the
code does something the text does not say (decision recorded); **n/a** = not this crate's role (server) or not built.

### RFC 6347

| § | Obligation | Verdict |
|---|---|---|
| 4.1 | record `type, version, epoch, uint48 sequence_number, length`; version {254,253} | covered, R `dtls_record_header_layout_and_per_epoch_sequence` |
| 4.1 | sequence numbers per epoch, restart at 0 each epoch; a retransmission in an old epoch keeps counting in that epoch | covered, R same test, R `flight_5_keeps_the_epochs_when_it_is_retransmitted` |
| 4.1 | epoch incremented at each cipher state change; MUST NOT wrap | covered, R `epoch_never_wraps` (both halves refuse the 65536th epoch) |
| 4.1 | MUST abandon or rehandshake before the sequence number wraps | covered, in-crate `the_48_bit_sequence_number_is_used_up_and_not_wrapped` (not mutated by the reviewer) |
| 4.1 | length (`should not` exceed 2^14; erratum 5026: MUST NOT) | covered, R `dtls_record_length_limits` |
| 4.1 | SHOULD discard earlier epochs, MAY keep them; MUST accept the old epoch until the handshake completes | covered, R `epoch_rules_old_epoch_until_retired_future_epoch_discarded`; the client retires epoch 0 at `Established` (`dtls.rs`, `apply`) |
| 4.1 | premature records of the next epoch: MAY buffer or discard | covered: receiver discards and says `FutureEpoch` (R same test), the client buffers up to 16 datagrams (`dtls::epoch_and_replay_discipline`) |
| 4.1 | rehandshake: process data immediately only if the parameters are unchanged | n/a, renegotiation is not built (`no_renegotiation` warning) |
| 4.1.1 | each record fits one datagram; records consecutive; first octet of the datagram begins a record; records do not span datagrams | covered, `dtls::path_mtu_and_record_size`; R's `records` parser asserts the records fill every client datagram exactly |
| 4.1.1.1 | a message too big for the PMTU SHOULD be fragmented at once; repeated retransmissions with unknown PMTU SHOULD back off to a smaller record size | fragmenting covered; the back-off was not built at the review, **built on `dtlsfix`** (R `known_gap_retransmissions_back_off_to_smaller_records`), see "Resolution" |
| 4.1.2.1 | MAC (and AEAD data) use the 64-bit `epoch || sequence_number` and the on-the-wire version {254,253} | covered, R `dtls_additional_data_binds_epoch_sequence_type_and_version`, `cbc_record_mac_covers_epoch_sequence_type_version_and_length` |
| 4.1.2.1, 4.1.2.7 | invalid records SHOULD be silently discarded; an alert, if any, MUST be fatal | covered: the receiver never produces an alert (`DatagramOutput`), R `dtls_rejects_zero_length_non_application_records_and_plaintext_application_data`. RFC 5288's "MUST send bad_record_mac for every GCM failure" is overridden for DTLS by this text, as the DTLS rules say |
| 4.1.2.2 | RC4 / stream ciphers MUST NOT be used | covered by construction: `Tls12Protection` has no stream cipher |
| 4.1.2.6 | replay window, size 32 minimum, 64 preferred and the default | covered for 64: R `replay_window_edges_and_authentication_before_advance` (left edge 100 - 63 accepted, 100 - 64 refused), `replay_window_matches_a_model_for_shuffled_input` (sizes 64, 100, 128). Sizes below 64 are refused by `with_size` (stricter than the MUST for 32, harmless) |
| 4.1.2.6 | the first check applied to a record; the window is updated only if authentication succeeds | covered, R same test (a forged record at sequence 5000 leaves `highest` at 100; the genuine 5000 is accepted afterwards) and `cbc_record_any_bad_padding_octet_is_refused_and_the_window_does_not_move` |
| 4.1.2.6 | the window applies to every record "that has been matched to a session"; its right edge is the highest *validated* number | **resolved (branch `dtlsfix`)**: epoch 0 validates nothing, so its window never moves (R `epoch0_window_does_not_slide_on_unauthenticated_records`), see "Resolution" |
| 4.2.1 | server SHOULD cookie-exchange; client MUST retransmit the ClientHello with the cookie and use the same parameters | client covered, R `hello_verify_request_retry_repeats_the_parameters_and_numbers_the_messages`; server n/a here (`dtls_cookie` unit rows) |
| 4.2.1 | cookie up to 255 octets; HelloVerifyRequest and the first ClientHello are not in the handshake hash | covered, R `full_handshake_wire_invariants_and_independent_finished_verification` (checks both the match and that a transcript with them differs) and `dtls_cookie::transcript_excludes_first_client_hello_and_hello_verify_request` |
| 4.2.1 | the client SHOULD answer a second HelloVerifyRequest with a new ClientHello | covered, R same retry test (three rounds, one numbered 0 again) |
| 4.2.2 | `message_seq` starts at 0 and increases by one per new message, retransmissions keep it; example numbering ClientHello 1 after the HelloVerifyRequest | covered, R `retransmission_schedule_is_one_second_doubling_to_the_ceiling` (same `message_seq` and bytes, new record sequence number), R retry test, R full-handshake test (client 0, 1, 2 and Finished 3; server 0 to ServerHelloDone and Finished) |
| 4.2.2 | `next_receive_seq`: a lower `message_seq` MUST be discarded, a higher one SHOULD be queued | covered, `dtls_frag::delivery_waits_for_next_receive_seq`, `shuffled_and_duplicated_delivery`; bounded queue is a local policy |
| 4.2.3 | fragments contiguous, `length` the same in all, unfragmented message is offset 0 and fragment_length = length; MUST buffer until complete; MUST handle overlap | covered, `dtls_frag` rows; R decodes the client's fragments with its own header parser. A conflicting overlap is refused (the RFC is silent): decision recorded in `dtls-frag.md` |
| 4.2.4 | flights; the state machine of Figure 3; retransmit on timer expiry and on a retransmitted peer flight; partial reads change nothing | covered, `dtls_timer::exhaustive_state_transitions`, `dtls::retransmission_with_caller_clock`; R `flight_5_keeps_the_epochs_when_it_is_retransmitted` |
| 4.2.4 | the sender of the last flight MUST answer a retransmitted peer flight for at least 2 MSL | timer component covered (`dtls_timer::last_flight_is_held_and_answers_retransmissions`, hold 240 s); the client is never the last-flight sender (no resumption), the server role is not on `main`: **not reviewable here** |
| 4.2.4 | application data of the new epoch MUST be discarded or buffered until the Finished is received | covered, `dtls::epoch_and_replay_discipline` (client buffers 16, delivers after the Finished) |
| 4.2.4.1 | initial timer 1 s (SHOULD), doubled each retransmission up to no less than 60 s; retain the value until a transmission without loss | covered, R `retransmission_schedule_is_one_second_doubling_to_the_ceiling` (1, 2, 4, 8, 16, 32, 60, 60, 60, 60, then the budget). The budget of 10 is a local policy. The timer resets to 1 s when the next flight arrives (the RFC says the value "may be reset" after a loss-free transmission: consistent) |
| 4.2.5 | the ChangeCipherSpec belongs to the Finished flight for retransmission; it is in the old epoch | covered, R `flight_5_keeps_the_epochs_when_it_is_retransmitted` (CCS epoch 0 before the Finished, Finished epoch 1 sequence 0, retransmission: same epochs, same `message_seq`, Finished sequence 1, not epoch 2) |
| 4.2.6 | the hash covers whole messages with `message_seq`, `fragment_offset` 0 and `fragment_length` = length, whatever the fragmentation; the first ClientHello and the HelloVerifyRequest are excluded | covered, R `full_handshake_wire_invariants_and_independent_finished_verification`: the test decrypts the client and the server Finished with keys it derives itself from the master secret (own PRF use via `tests/tls12_support`), builds the transcript from the wire with its own 12-octet header encoder and checks both verify_data; two wrong transcripts (with the first ClientHello and HelloVerifyRequest, and with `message_seq` 0 for the second ClientHello) must not match |
| 4.2.7 | alerts are not retransmitted | covered, `dtls::alerts_over_datagrams` |
| 4.2.7 | SHOULD generate a new alert if the offending record is received again; SHOULD end after persistent bad messages | **not covered, divergent**: once the association is over the client ignores every datagram (`handle_datagram` returns `Ok`), so a repeated offending record gets no second alert. A SHOULD, silence is the safer behaviour on UDP; recorded, no row |
| 4.2.8 | a server with an association receiving an epoch-0 ClientHello MUST NOT destroy it before reachability is shown | n/a (server) |

### RFC 5246 and RFC 5288, record layer

| § | Obligation | Verdict |
|---|---|---|
| 5246 6.2.3 | ciphertext length MUST NOT exceed 2^14 + 2048 | covered for TLS 1.2 and DTLS, R `dtls_record_length_limits` (limit exactly, one over) |
| 5246 6.2.3.3 | AEAD additional data = `seq_num + type + version + length` (length of the plaintext) | covered, R `tls12_gcm_record_matches_the_reviewers_construction`, `dtls_gcm_record_is_the_reviewers_construction` |
| 5246 6.2.3.3 | every AEAD expansion at most 1024 octets | covered by construction: 24 octets (GCM), 16 (ChaCha20) |
| 5288 3 | nonce = 4-octet salt + 8-octet `nonce_explicit`, explicit part distinct per record; MAY be the sequence number | covered: the explicit part is the 64-bit sequence number (DTLS: `epoch || sequence_number`), R GCM tests compare byte for byte; per-record uniqueness follows from the sequence number plus the 2^48 / 2^64 wrap refusals |
| 7905 2 | 96-bit nonce = IV XOR the 64-bit sequence number left-padded with four zero octets; DTLS: the 16-bit epoch concatenated with the 48-bit sequence number; no explicit nonce | covered, R `dtls_chacha_nonce_is_iv_xor_epoch_and_sequence_and_tls12_uses_the_sequence_only` (also pins that TLS 1.2 has no epoch in it) |
| 5246 6.2.3.2 | padding MAY be any length up to 255 that aligns; every padding octet MUST equal the padding length; the receiver MUST check it and use `bad_record_mac` | covered, R `cbc_record_every_legal_padding_length_up_to_255_is_accepted` (all 256 lengths, plus a long record with 255), `cbc_record_any_bad_padding_octet_is_refused_and_the_window_does_not_move` (every octet position for lengths 0, 1, 15, 16, 17, 254, 255; sampled for the rest), `cbc_padding_verdict_agrees_with_a_straightforward_reference` (the check function against the obvious loop, three MAC lengths, 100 record sizes, all 256 claims, tampering) |
| 5246 6.2.3.2 | MUST ensure record processing time is essentially the same whether or not the padding is correct | see "Lucky13": the structure meets it, the existing test is narrower than its claim |
| 5246 6.2.3.2 | IV SHOULD be random and MUST be unpredictable | covered by API: the caller supplies `Entropy`; the sender refuses a CBC record without one (`record_tls12.rs`). Quality of the caller's source is out of scope |

### RFC 9846 record rules (TLS 1.3; DTLS 1.3 is RFC 9147, not implemented)

| § | Obligation | Verdict |
|---|---|---|
| 5.1 | plaintext fragment MUST NOT exceed 2^14; longer: `record_overflow` | covered, R `tls13_ciphertext_limit_is_2_pow_14_plus_256` (plaintext record 2^14 + 1) |
| 5.2 | ciphertext MUST NOT exceed 2^14 + 256; longer: `record_overflow`; AEAD failure: `bad_record_mac` | covered, R same test (2^14 + 256 reaches the AEAD, +257 is refused at the header) |
| 5.2 | outer type 23, version 0x0303, additional data = the 5-octet header, inner type after the content | covered, R `tls13_record_nonce_aad_and_inner_plaintext_are_the_reviewers_construction` (GCM-128, GCM-256, ChaCha, byte for byte against the reviewer's record, then the engine's receiver reads it) |
| 5.3 | nonce = IV XOR the 64-bit sequence number left-padded; sequence number zero at each key change | covered, same test; R `tls13_key_update_derives_the_next_secret_with_traffic_upd` (sequence restarts after a key update) |
| 5.3 | a wrapping sequence number MUST rekey or end the connection | covered, in-crate `key_usage_limits_and_key_update_signal` (not mutated by the reviewer) |
| 5.4 | padding is zeros after the content type; the receiver scans from the end, within the AEAD output; an all-zero inner plaintext: `unexpected_message`; no zero-length Handshake or Alert | covered, R `tls13_padding_is_zeros_scanned_from_the_end_and_bounded` |
| 5.4 | the whole `TLSInnerPlaintext` MUST NOT exceed 2^14 + 1 (sender) | sender covered (`write_padded` refuses content + padding over the limit, R same test). The **receiver accepts an inner plaintext up to the ciphertext bound** (content at most 2^14, any padding): conforming (section 5.2 only bounds the ciphertext for the receiver), lenient by design |
| 5.5 | MUST rekey or close before the AES-GCM limit of about 2^24.5 records; receivers SHOULD NOT enforce | covered, in-crate `key_usage_limits_and_key_update_signal` and `the_receiver_does_not_enforce_the_limits`; the constant 23 726 566 is 2^24.5 rounded down (2^24.5 = 23 726 566.6) |
| 7.1 to 7.3 | `HkdfLabel` with `"tls13 "`; `key`, `iv`; the next secret from `"traffic upd"` with `Hash.length` | covered, R key update test builds `HKDF-Expand-Label` itself and compares the sender's records for generation 0, 1 and 2 (SHA-256 and SHA-384 suites) |
| 4.7.3 | at most 2^48 - 1 key updates sent, not enforced on receipt | covered, in-crate `at_most_2_pow_48_minus_1_key_updates_are_sent` |
| 4.7.3 | KeyUpdate under the old key, no new-key record accepted before it | by construction (receiver ratchets after reading it); R key update test shows an old-key record is refused after the ratchet |

## Findings

1. **Epoch-0 replay window moves without authentication (owner decision, hardening). RESOLVED on `dtlsfix`, see "Resolution".** RFC 6347 4.1.2.6 updates the window
   only "if the MAC verification succeeds"; epoch 0 has no MAC, so literal compliance means the window moves on any
   record. The consequence: one forged epoch-0 record with a huge sequence number (a spoofed datagram carrying only a
   plaintext handshake record) makes every genuine epoch-0 record that follows `TooOld`, and the handshake stalls until
   the retransmission budget is spent. The text does not forbid it (replay detection is "optional" in section 3.3), so it
   is not a provable defect and `src` is untouched. Possible fix, for the owner: no window (or a window that never
   slides) in epoch 0, leaving duplicate handling to `message_seq`. Pinned by R
   `epoch0_window_slides_without_authentication_owner_decision`; the failing-first test is the ignored
   `known_defect_epoch0_window_is_poisoned_by_one_unauthenticated_record`. New `[open]` ROADMAP row.
2. **Section 4.1.1.1 record-size back-off after repeated retransmissions (SHOULD) is not built. RESOLVED on `dtlsfix`.** Said so in `dtls.rs`; no
   ROADMAP row existed. New `[open]` row with an ignored stub.
3. **The Lucky13 test is narrower than its claim** (below). RESOLVED on `dtlsfix`: the classes were added. No defect in `open_cbc` was found. New `[open]` row.
4. Observations without a row: the client ignores datagrams after the association ended (4.2.7 SHOULD to repeat an alert);
   the receiver's smallest replay window is 64 (the RFC's MUST is for 32); the TLS 1.3 receiver accepts a longer inner
   plaintext than 5.4 allows a sender to write.

## Lucky13: does the "equal work" claim hold?

RFC 5246 section 6.2.3.2 (implementation note) says: processing time MUST be essentially the same whether or not the
padding is correct; "in general" compute the MAC even if the padding is wrong, for instance assuming a zero-length pad;
and concedes that this leaves "a small timing channel" because MAC time depends on the fragment size. `open_cbc`
(`src/record_tls12.rs`) goes beyond the RFC's example, which is what Lucky13 needs: it computes the HMAC over **every**
content length the padding could imply (`pmax + 1` candidates, at most 256, a function of the public record length) with
one running HMAC that is cloned and finalised at each end, and selects the candidate with masks.

Reviewed by reading the code against every length class:

* record length `n` (decrypted body) is public; `cmax = n - 1 - mac_len`, `pmax = min(cmax, 255)`, `base = cmax - pmax`.
  The loop runs `i = 0..=pmax`, absorbs one octet and finalises a clone at every `i`; the number of absorbed octets, of
  finalisations, of mask operations and the indexes read (`plain[base + i + k]`, at most `n - 2`) are functions of `n`
  only. Work is equal for every padding value of a given `n`, valid or not, including the **maximum padding 255** (then
  `base = cmax - 255`), a claim larger than the record can hold (`padding_len` is forced to 0 by `check_tls12_padding`,
  so `want = pmax`), and **short records** (`n = mac_len + 1` rounded to the block, where `cmax < 255` and `pmax = cmax`,
  `base = 0`). Records shorter than `mac_len + 1`, or not a multiple of 16, are refused early on the public length.
* `check_tls12_padding` scans a fixed 255 positions (fewer only when `n` is smaller, a public condition) with masks; the
  reviewer's reference test confirms its verdict and returned length for all claims and record sizes.
* Success and failure end in different statements (`truncate` versus `zeroize` and an error), after both verdicts were
  computed with `&`. Not timing-measured by anyone.

So the structural claim holds. The instrumented test `cbc_work_does_not_depend_on_the_padding` (`record_tls12.rs`)
supports it less than its comment says:

* it counts absorbed octets and finalisations (not compressions) for SHA-256 only; SHA-1 (20-octet MAC, 64-octet block)
  and SHA-384 (128-octet block) paths are not instrumented;
* the stand-in MAC never verifies, so the **success path is never compared with the failure path**;
* the padding classes are the length claims 0 to 255 on a few sizes with a flip of one octet (`plain[n - 2]`): a claimed
  length **larger than the record allows** (last octet 255 on a 48-octet body) and a flip at the **farthest padding
  position** (index 254, only visible with claim 255) are not exercised. A scan shortened to 254 positions passes that
  test by reading (R mutant M4 below shows the reviewer's tests catch it; the in-crate test was not run against it);
* it cannot see data-dependent branches or memory access patterns, only counts; `ct::mask_u64(i == want)` starts from a
  boolean compare that the optimiser may turn into a branch (best effort, as `ct.rs` says; nothing was measured on a CPU).

The module comment's own caveats (no cycle-level claim, about 256 extra finalisations per record) stand. The new `[open]`
row asks for the missing classes; it needs an instrumented hash reachable from a test, which is a `src`-side hook the
reviewer did not add.

## Mutation checks (single edit in `src`, whole `review_dtls` run, edit reverted)

| Mutant (one edit) | File | Killed by |
|---|---|---|
| M1 sender AEAD sequence without the epoch | `record_dtls.rs` | `dtls_gcm_record_is_the_reviewers_construction`, `dtls_chacha_nonce_...`, `full_handshake_wire_invariants_...`, `dtls_record_length_limits` |
| M14 receiver sequence without the epoch | `record_dtls.rs` | `dtls_additional_data_binds_...`, `replay_window_edges_...`, `cbc_record_every_legal_padding_...`, `epoch_rules_...` (and more) |
| M2 replay window edge `>=` to `>` | `record_dtls.rs` | `replay_window_edges_...`, `replay_window_matches_a_model_...` |
| M3 window marked before authentication | `record_dtls.rs` | `replay_window_edges_...`, `cbc_record_any_bad_padding_octet_...` |
| M4 padding scan 255 positions to 254 | `cbc.rs` | `cbc_padding_verdict_agrees_...`, `cbc_record_any_bad_padding_octet_...` |
| M5 label `traffic upd` altered | `record_tls13.rs` | `tls13_key_update_derives_...` |
| M10 TLS 1.3 nonce XOR shifted one octet | `record_tls13.rs` | `tls13_record_nonce_aad_...` |
| M6 timer back-off x3 instead of x2 | `dtls_timer.rs` | `retransmission_schedule_...` |
| M7 `hello_seq` not incremented after a HelloVerifyRequest | `dtls.rs` | `hello_verify_request_retry_...`, `full_handshake_wire_invariants_...` |
| M12 retransmission seals in the current epoch, not the flight's | `dtls.rs` | `flight_5_keeps_the_epochs_...`, `full_handshake_wire_invariants_...` |
| M8 transcript form uses `message_seq` 0 for 1 (client and test server agree, the reviewer's transcript does not) | `dtls_frag.rs` | `full_handshake_wire_invariants_...`, `hello_verify_request_retry_...` |
| M9 TLS 1.2 ciphertext limit +1 | `record.rs` | `dtls_record_length_limits` |
| M13 TLS 1.3 ciphertext limit +1 | `record.rs` | `tls13_ciphertext_limit_is_2_pow_14_plus_256` |

13 of 13 killed; `git checkout -- src` after each. The in-crate counting test was not run against M4 (the claim in the
Lucky13 section that it would pass is from reading, unverified).

Mutants M11 (epoch wrap) and M15 (TLS 1.3 inner-length bound) were not run: the wrap is also guarded by an in-crate unit
test and the bound is a lenient-by-design point, not an obligation.

## Unverified and decisions for the owner

* The RFC text read is obsolete (6347, 5246) or the successor does not restate it; all verdicts rest on obsolete text.
* Whether epoch-0 records get a replay window at all (finding 1) is an owner decision. This crate follows the letter of
  4.1.2.6; OpenSSL-style stacks do the same, so interoperability does not force a change.
* A DTLS 1.2 server was not available on `main`; the 4.2.4 last-flight, 4.2.1 cookie-numbering and 4.2.8 obligations
  need the same review when `dtls_server.rs` lands.

## Resolution of findings 1 to 3 (branch `dtlsfix`, 2026-12-04)

Re-read for this: RFC 6347 4.1.2.6 (paragraphs 1 to 5; `rfc_read RFC6347§4.1.2.6`) and 4.1.1.1 (paragraphs 15 to 17;
`rfc_read RFC6347§4.1.1.1`). Not re-read: 4.2.x beyond what the 2026-12-04 review already read.

1. **Epoch-0 window.** Paragraph 4: "The \"right\" edge of the window represents the highest validated sequence number value
   received"; paragraph 5: the window "is updated only if the MAC verification succeeds". Epoch 0 has no MAC, so no number
   there is ever validated and the window stays empty (`highest()` is `None`); `check` is then `Fresh` for every number
   and `mark` is not called. This is the strict reading and the stricter behaviour: one forged datagram can no longer make
   the genuine records `TooOld`. The price is that the record layer no longer refuses a repeated epoch-0 record, so
   duplicate handling moves to where it was already complete for handshake data (the reassembler: `message_seq`,
   fragment ranges, `Accepted::Stale`). What the window used to prevent was a network duplicate of flight 4 or 6 being
   taken for the peer retransmitting its flight (an extra send of ours, bounded by the 500 ms `dup_min_interval_ms`). To keep
   that, `DtlsReceiver` remembers the last 64 delivered epoch-0 sequence numbers and flags a repeated one
   `DtlsReceived::repeat`; it is **delivered anyway** (a spoofed number must not be able to suppress a genuine record: a
   filter on remembered numbers would give the attacker the same stall by sending numbers 0 to 63 ahead of time, because
   epoch-0 numbers are small and predictable). The engines (client and server) only skip the "peer repeated its flight"
   trigger for a `repeat` record. Epoch 1 and later are unchanged (window, `Replay`, `TooOld`). Tests: `epoch0_window_does_not_slide_on_unauthenticated_records` (renamed from the pin
   `epoch0_window_slides_without_authentication_owner_decision`, reversed), the former stub
   `known_defect_epoch0_window_is_poisoned_by_one_unauthenticated_record` (now live), `dtls::a_network_duplicate_of_an_epoch_0_record_is_not_a_retransmission_of_the_flight`;
   changed expectations in `record::dtls_replay_window`, `fuzz_sweep::fuzz_record_dtls_receiver`, and the scripted peers of
   `tests/dtls_support` and `tests/dtls_server.rs` (they skip a `repeat` record, as the engines do). Mutants: window marked
   in every epoch (killed by both epoch-0 tests); `repeat` never set (killed by `epoch0_window_does_not_slide_...`);
   `repeat` ignored by the client (killed by `a_network_duplicate_...`). The server's `repeat` use was mutated to "always
   duplicate" and **no test failed** (`tests/dtls_server.rs` passes 38 of 38): that path has no test of its own; the same
   code shape as the client's, recorded here instead of claimed.
2. **Record-size back-off (4.1.1.1, paragraph 17).** "2-3" retransmissions is the RFC's own figure; `BACKOFF_AFTER` is
   2. After the 2nd unanswered timer-driven retransmission of a flight and every 2nd after, the client halves its datagram
   size, at the 3rd, 5th, 7th and 9th of the ten the budget allows: 1200, 600, 300, 150, 75 down to the floor
   `Config::min_pmtu` (default 512 = this crate's choice, nothing in the RFC; at or above `pmtu` it disables the
   back-off). The flight is held as whole messages and fragmented at each seal. The RFC says the back-off applies "if
   the PMTU is unknown"; this crate has no PMTU discovery, so `Config::pmtu` is a caller's assumption and the back-off
   always applies unless `min_pmtu` forbids it. It does not grow back. Mutants (no back-off; floor ignored; back-off at
   every retransmission) are each killed by `known_gap_retransmissions_back_off_to_smaller_records`.
3. **Lucky13 test.** `cbc_work_does_not_depend_on_the_padding` now covers SHA-1, SHA-256 and SHA-384 at five record
   lengths each: the genuine-MAC success path against a bad MAC, a flipped octet at every position of every padding
   in `{0, 1, 2, 15, 16, 17, 31, 100, 254, 255, max}` (the farthest position of the padding of 255 included), the
   length octet off by one, and every claimed padding above what the record holds; it asserts equality of octets
   absorbed, finalisations and (via a `cfg(test)` probe in `cbc.rs`) padding positions scanned, plus the closed forms
   (2 finalisations per candidate, `min(255, n - 1)` positions), so a uniformly shortened scan fails too, and that
   records refused on their public length do no work. Mutants, each killed by it: scan 254 positions (killed through the
   closed form, which is how a uniform shortening is seen), early return on a padding failure in `open_cbc`, early return
   on an oversized claim in `check_tls12_padding`, break on first mismatch in the scan. The black-box half is
   `known_gap_cbc_equal_work_covers_success_sha1_sha384_and_oversized_claims` (killed by the 254-position scan too).
   Still not covered: timing and memory access patterns (counts only).

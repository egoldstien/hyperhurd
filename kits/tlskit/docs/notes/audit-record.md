# Mutation audit of the record layer: `record`, `record_tls12`, `record_tls13`, `record_dtls`

Branch `auditrec`, base `main` at `2b3f519`. New tests: `tests/audit_record.rs` (18 tests, three of them slow and gated by `TLSKIT_AUDIT_SLOW`). **No source file was changed and no defect was found.** The audit also reached into the early-data skip
of `src/tls13_server.rs` (15 mutants), because the brief names it and the record layer's `Tls13Receiver` is what it
drives; the skip is not in the four record files.

No protocol source was read for this audit. The expectations in the new tests restate rules that `docs/notes/record.md`
and `docs/notes/record-version.md` already cite (the explicit nonce, the additional data, the CBC layout, the inner
plaintext, the 2^24.5 figure, the version sets); nothing new is claimed about a wire format or a code point. The test
oracles are written from those rules with the crate's own primitives (AES, GCM, HMAC, CBC, HKDF-Expand-Label) and
share no code with `record_*`.

## Method

343 single-edit mutants were applied one at a time to the four record files and `src/tls13_server.rs`:
code points and constants, every length and limit comparison (`>` for `>=`, `+ 1`, `- 1`), header octet positions
and byte order, the nonce and additional-data construction, argument order, dropped statements, swapped branches of the
version predicates, the CBC mask loop and the padding bounds, the replay window arithmetic, the epoch bookkeeping and
the early-data skip decisions. Edits inside the `#[cfg(test)]` modules were not made. A mutant is an exact text
replacement (old text, new text, in the table); the runner refuses a replacement that does not match exactly once.

Two tiers, in six throw-away worktrees with their own `CARGO_TARGET_DIR` under `D:/temp`:

1. The test binaries that exercise the record layer most directly, in this order: `record_version`, `record`,
   `review13`, `review12`, `dtls_frag`, `tls12_cbc`, `review_dtls`, the library's own unit tests (`--lib`, which hold
   the in-source `record_*::tests`) and `audit_dtls`; for the `tls13_server.rs` mutants `record_version`, `record`,
   `tls13_server`, `robustness_servers`, `review13` and `--lib`. The first failing binary ends the run and names the
   failing tests.
2. Every mutant that survived tier 1 was run again against **all** the test binaries `tests/path_map.tsv` lists for
   `src/record.rs` (41 files, the four record files share that row; `audit_record` excluded), so a survivor below is a
   survivor of the whole row. Each binary got 300 s here instead of 120 s: an unmutated run of the row takes at most 40 s
   per binary (`pk_speed`, `robustness_servers` are the slowest), but the machine was shared with other builds and a
   first pass with 120 s declared the `pk_speed` timing test hung under load. A timeout in tier 2 would count as killed
   and be marked `hang`; none was seen in tier 2.

Tier 1 ran with a 120 s cap per test binary; one mutant hung (`u99`: `Ok((None, 0))` consumes no input, so a loop that reads record after record never advances) and counts as killed. After every mutant the file was written back and
`git diff --quiet -- src` was checked in the worktree (the runner aborts if it is not clean); the tree of the audit
branch itself was never edited by the runner, `git diff src` there is empty.

The survivors of tier 1 were re-run against `tests/audit_record.rs` alone (the five that need the slow tests against
`TLSKIT_AUDIT_SLOW=1 cargo test --test audit_record usage_limit`, about 15 minutes of wall time under load for three tests running in
parallel, 2^24.5 records each).

## Result

343 mutants (the brief asked for 250 to 400): 301 killed by the tier-1 suites (one of them by hanging); 42 were not killed in tier 1: 41 survived and one did not
compile. Of those 42:

- 22 survived the whole path-map row as well and are killed by the new tests: 17 by the fast tests of `tests/audit_record.rs`
  (run in about a second) and 5 (`u09` to `u12`, `u60`: the usage limit and the cut-back of a failed multi-record write)
  by the slow `TLSKIT_AUDIT_SLOW=1` tests;
- 3 (`t47`, `d18`, `u82`) are killed by other binaries of the path-map row (`robustness`, `tls13_server`) that tier 1 did
  not include, and also by the new tests;
- 12 are equivalent mutants (reasons in the table); one of them (`t117`) is reported killed by the branch-count
  fingerprint test `robustness::secret_dependent_branches_reviewed`, which is a tripwire on the shape of the source, not
  a behavioural kill, so it is still counted equivalent;
- 2 are the no-op sanity mutants (`t93`: `mark + 0`, `t121`: `+ 0`), which must survive and do: they show that a run that
  reports "killed" is not an artefact of rebuilding;
- 2 (`u13`, `u14`, the constant `MAX_GENERATION`) cannot be killed from outside the crate, see below;
- 1 did not compile (`u33`, a borrow error) and was dropped.

The new tests were themselves checked the way the brief asks: each of the 22 mutants above was applied again with the
new tests in the tree and the named test fails; the tests pass on the unmutated tree (`cargo test --test audit_record`:
18 passed, the three slow ones returning at once; with `TLSKIT_AUDIT_SLOW=1` they run about 8 minutes under load and pass).
Wave 2 follow-up: the three walks now run in a default run from `FAST_START`, and the full walks are `full_walk_*` (21
tests, about a second); see "Not killed".

## What the audit found weak, and the test that now holds it

| Weakness (existing suites did not notice) | Test in `tests/audit_record.rs` |
|---|---|
| `Tls12Suite::protection()` was not checked against the whole table of suites (`t47`: `EcdheRsaAes128GcmSha256` mapped to AES-256-GCM; `t48`: `EcdheEcdsaAes128CbcSha` mapped to a 32-octet key; only a corruption sweep in `robustness` noticed `t47`) | `every_suite_maps_to_its_own_protection_and_code_point` |
| `DEFAULT_HANDSHAKE_LIMIT` was only checked from below; `with_limit` below the header size was not checked at 5 | `default_handshake_limit_is_exactly_two_to_the_eighteen`, `with_limit_below_the_header_size_is_raised_to_four` |
| a CBC MAC check that skips the last MAC octet (`t132`, `t136`) went unnoticed: the earlier sweeps only flip octet 0 of the MAC | `cbc_every_mac_octet_is_compared_at_every_padding_length` (every octet of every MAC length, at the shortest and the longest padding) |
| `set_max_fragment` accepting exactly 1 to 2^14 on both TLS senders | `max_fragment_accepts_exactly_one_to_two_to_the_fourteen_and_cuts_there` |
| `install` on a sender or receiver does restart the sequence number (only a first install was ever tested) | `installing_keys_again_restarts_the_sequence_number` |
| the plaintext record version of the TLS 1.2 sender was not checked against the setter; protected records always `0x0303`/`{254,253}` | `plaintext_record_version_is_the_configured_one_and_protected_records_are_0303` |
| `Tls13Sender`/`Tls13Receiver::install` accepting a secret longer than the hash | `tls13_install_demands_exactly_the_hash_length` |
| the compat `change_cipher_spec` default, the exact dummy body and the withdrawal | `tls13_compat_change_cipher_spec_needs_the_engine_to_allow_it` |
| the first-flight flag of a TLS 1.3 receiver: a server keeps allowing `0x0301` until its engine says otherwise, a client's flag falls on the first plaintext handshake record only, not on an alert | `tls13_first_flight_ends_only_where_the_endpoint_says` |
| a protected TLS 1.3 record hands up the `legacy_record_version` as received | `tls13_protected_record_reports_the_version_it_arrived_with` |
| DTLS replay window size range 64 to 65536 including both ends | `dtls_replay_window_size_range_is_64_to_65536` |
| the epoch-0 repeat hint remembers exactly 64 numbers | `dtls_epoch0_remembers_exactly_the_last_64_sequence_numbers` |
| `max_plaintext_len` at a path MTU that leaves no room for a single octet (plaintext and AEAD epochs) | `dtls_path_mtu_leaves_room_for_the_header_and_at_least_one_octet` |
| the probe receiver that decides whether an early-data record is skipped copies the real receiver's version policy | `rejected_early_data_is_skipped_under_the_receivers_version_policy` |
| the TLS 1.3 key usage limit 23,726,566, the `needs_key_update` margin of 1024 and the cut-back of a multi-record write that crosses the limit (`u09` to `u12`, `u60`) | `tls13_aes128_usage_limit_is_exact`, `tls13_aes256_usage_limit_is_exact`, `tls13_chacha_has_no_usage_limit_at_the_aes_figure` (default run, from `FAST_START`; the same walks from zero as `full_walk_*`, gated: `TLSKIT_AUDIT_SLOW=1 cargo test --test audit_record full_walk`, nightly) |

## Obligations of the brief and where each is held

| Area | Mutants | Held by |
|---|---|---|
| sequence numbers and nonce construction (TLS 1.2 explicit nonce, ChaCha implicit nonce, TLS 1.3 `iv XOR seq`, DTLS `epoch || seq`) | `t65`-`t72`, `u35`-`u39`, `d59`-`d62`, `d91`, `d92` | `record`, `review12`, `review13`, `review_dtls`, `audit_dtls` (known answers and oracles written from the nonce rules) |
| AEAD additional data and the CBC MAC header (`seq + type + version + length`, the TLS 1.3 five-octet header) | `t60`-`t64`, `t80`, `t81`, `t98`, `t99`, `u78`, `u115`, `d93` | `record` (independent oracle), `record_version` (the version is bound into the tag) |
| CBC MAC and padding paths (running HMAC over every candidate length, masks, `want`, `pmax`, `base`, the length gate) | `t82`-`t146` | `record`, `tls12_cbc`, `review12`; the last MAC octet by `audit_record` |
| TLS 1.3 inner plaintext, zero padding, content type, empty and oversize records | `u66`-`u77`, `u118`-`u135` | `record`, `review13`, `record_version` |
| KeyUpdate ratchet (label, secret update, sequence reset, generation count) | `u26`-`u34`, `u45`, `u46`, `u138` | `record` (`tls13_key_update`), in-source unit tests; the constant `MAX_GENERATION` by the in-source `max_generation_is_2_pow_48_minus_1` |
| limits (2^14, 2^14+2048, 2^14+256, the 2^24.5 usage limit, the 48-bit sequence) | `r39`-`r44`, `t73`, `t74`, `t102`-`t104`, `u09`-`u17`, `u47`-`u49`, `u64`, `u65`, `u69`-`u71`, `u123`, `u124`, `d53`-`d58`, `d84`, `d85` | `record`, `review_dtls`, in-source unit tests, `audit_record` (usage limit) |
| replay window and epoch rules | `d15`-`d45`, `d73`-`d110` | `record`, `review_dtls`, `audit_dtls`, `audit_record` (size range, epoch-0 memory) |
| record version policy | `r09`-`r38`, `t168`, `t180`-`t185`, `u82`-`u93`, `d76`-`d81` | `record_version`, `audit_record` (first-flight flag, reported version) |
| `HandshakeBuffer` bounds | `r59`-`r85` | `record`, `audit_record` (the default limit and the floor of `with_limit`) |
| fragmentation | `t147`-`t158`, `u40`-`u44`, `u61`, `u62` | `record`, `audit_record` (`set_max_fragment`) |
| compat `change_cipher_spec` | `u50`-`u53`, `u82`, `u87`, `u96`-`u100` | `record`, `review13`, `audit_record` |
| early-data skip | `s01`-`s15` | `record` (`tls13_skip_rejected_early_data*`), `audit_record` (probe policy) |

## Not killed

- Equivalent mutants and the two no-op sanity mutants are listed with their reasons in the table.
- `u09` to `u12` and `u60` (the usage limit 23,726,566, the margin of 1024, and the cut-back of a multi-record write that
  crosses the limit) were first held only by the three slow walks. They are now held by a default run: the walks start
  at `FAST_START`, 1124 records short of the limit, through the hidden `Tls13Sender::fast_forward_sequence` (wave 2
  follow-up, branch `slow`), and the three full walks from sequence number zero remain as `full_walk_*` tests gated on
  `TLSKIT_AUDIT_SLOW`, run nightly by `.github/workflows/nightly.yml`. Re-run with the fast tests in the tree, one
  mutant at a time: `u09`, `u10`, `u11`, `u12` and `u60` each fail `tls13_aes128_usage_limit_is_exact` and
  `tls13_aes256_usage_limit_is_exact`.
- `u13`, `u14` (`MAX_GENERATION` one off) are killed by the in-source unit test
  `record_tls13::tests::max_generation_is_2_pow_48_minus_1`, which sets `generation` to the literal 2^48-2, checks the
  constant against the literal 281,474,976,710,655 and that the next update is refused. Both mutants fail it.
- Mutants of the checks `seq == u64::MAX` (TLS 1.2 and 1.3 senders and receivers) and of the 48-bit DTLS sequence end
  need a sequence number the public API cannot reach (no setter, 2^48 or 2^64 records). Only the DTLS one (`d57`) is in
  the list, and the in-source unit test `the_48_bit_sequence_number_is_used_up_and_not_wrapped` kills it; the others
  were not generated, for the reason that `u13` is not killable.
- The mutation `u33` did not compile and was dropped.

## Mutant table

Mutant ids: `r` = `src/record.rs`, `t` = `src/record_tls12.rs`, `u` = `src/record_tls13.rs`, `d` = `src/record_dtls.rs`,
`s` = `src/tls13_server.rs`. "Edit" shows the text that changed with a little context, `[old]` -> `[new]`. "Killed by"
names the first failing tests of the first failing binary (`unit tests` are the in-source `mod tests` of the library
target); "(+n)" counts more failing tests in that binary.

| Id | File | Edit | Result | Killed by / reason |
|---|---|---|---|---|
| r01 | record | `20 => Some(Self::ChangeCipherSpec)` -> `19 => Some(Self::ChangeCipherSpec)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, tls13_server_judges_the_clienthello_and_every_later_record (+4) |
| r02 | record | `21 => Some(Self::Alert)` -> `22 => Some(Self::Alert)` | killed | record_version: tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, tls12_client_wants_exactly_0x0303_after_the_serverhello, tls12_engines_refuse_application_data_before_the_handshake_is_done (+9) |
| r03 | record | `22 => Some(Self::Handshake)` -> `21 => Some(Self::Handshake)` | killed | record_version: policy_defaults_and_accessors, tls12_receiver_accepts_exactly_the_policy_set_in_every_state, header_sanity_rules_hold_under_both_policies (+12) |
| r04 | record | `23 => Some(Self::ApplicationData)` -> `24 => Some(Self::ApplicationData)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version, tls12_protected_records_are_bound_to_their_header_version (+4) |
| r05 | record | `Self::ChangeCipherSpec => 20,` -> `Self::ChangeCipherSpec => 21,` | killed | record_version: tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, tls12_client_wants_exactly_0x0303_after_the_serverhello, tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after (+2) |
| r07 | record | `Self::Handshake => 22,` -> `Self::Handshake => 23,` | killed | record_version: the_facade_config_carries_the_policy_to_both_engines, tls12_engines_refuse_application_data_before_the_handshake_is_done, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions (+7) |
| r09 | record | `if version >> 8 != 3 {` -> `if version >> 8 != 2 {` | killed | record_version: header_sanity_rules_hold_under_both_policies, policy_defaults_and_accessors, tls12_engines_refuse_application_data_before_the_handshake_is_done (+7) |
| r11 | record | `RecordVersionPolicy::Lenient => true,` -> `RecordVersionPolicy::Lenient => false,` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, tls12_engines_refuse_application_data_before_the_handshake_is_done (+6) |
| r12 | record | `version == TLS12_VERSION` -> `version != TLS12_VERSION` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, tls12_engines_refuse_application_data_before_the_handshake_is_done (+5) |
| r14 | record | `Endpoint::Server => true,` -> `Endpoint::Server => false,` | killed | record_version: tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, tls12_client_wants_exactly_0x0303_after_the_serverhello, tls12_engines_refuse_application_data_before_the_handshake_is_done (+2) |
| r15 | record | `Endpoint::Client => version >= 0x0301 && version <= TLS12_VERSION,` -> `Endpoint::Client => version > 0x0301 && version <= TLS12_VERSION,` | killed | record_version: policy_defaults_and_accessors, tls12_client_judges_the_serverhello_record_version, tls12_receiver_accepts_exactly_the_policy_set_in_every_state |
| r16 | record | `Endpoint::Client => version >= 0x0301 && version <= TLS12_VERSION,` -> `Endpoint::Client => version >= 0x0301 && version < TLS12_VERSION,` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_engines_refuse_application_data_before_the_handshake_is_done, tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after (+3) |
| r18 | record | `Endpoint::Client => version >= 0x0301 && version <= TLS12_VERSION,` -> `Endpoint::Client => version >= 0x0301 \|\| version <= TLS12_VERSION,` | killed | record_version: tls12_receiver_accepts_exactly_the_policy_set_in_every_state, tls12_client_judges_the_serverhello_record_version, the_facade_config_carries_the_policy_to_both_engines |
| r20 | record | `if version >> 8 != 3 {` -> `if version >> 8 != 4 {` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, header_sanity_rules_hold_under_both_policies, tls13_receiver_accepts_exactly_the_policy_set_in_every_state (+5) |
| r21 | record | `if version == TLS12_VERSION {` -> `if version != TLS12_VERSION {` | killed | record_version: policy_defaults_and_accessors, header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version (+5) |
| r22 | record | `if !first_flight {` -> `if first_flight {` | killed | record_version: tls13_client_hello_retry_request_record_is_0x0303_too, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after, tls13_engines_refuse_application_data_before_the_handshake_is_done (+4) |
| r23 | record | `Endpoint::Server => version == 0x0301,` -> `Endpoint::Server => version == 0x0302,` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_engines_refuse_application_data_before_the_handshake_is_done, tls13_client_hello_retry_request_record_is_0x0303_too (+2) |
| r25 | record | `legacy_peer` -> `!legacy_peer` | killed | record_version: the_facade_config_carries_the_policy_to_both_engines, tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| r26 | record | `matches!(content_type, ContentType::Alert)` -> `matches!(content_type, ContentType::Handshake)` | killed | record_version: the_facade_config_carries_the_policy_to_both_engines, tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| r27 | record | `&& version >= 0x0301` -> `&& version > 0x0301` | killed | record_version: the_facade_config_carries_the_policy_to_both_engines, tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| r29 | record | `&& version <= 0x0302` -> `&& version <= 0x0303` | survives (equivalent) | equivalent: an alert at `0x0303` is already accepted by the `version == TLS12_VERSION` test above it, so widening the range to `0x0303` changes nothing |
| r31 | record | `if version >> 8 != 0xFE {` -> `if version >> 8 == 0xFE {` | killed | record_version: header_sanity_rules_hold_under_both_policies, dtls_receiver_accepts_exactly_the_policy_set |
| r32 | record | `version == DTLS12_VERSION \|\| (epoch == 0 && !negotiated && version == 0xFEFF)` -> `version == DTLS12_VERSION && (epoch == 0 && !negotiated && version == 0xFEFF)` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set, header_sanity_rules_hold_under_both_policies |
| r33 | record | `version == DTLS12_VERSION \|\| (epoch == 0 && !negotiated && version == 0xFEFF)` -> `version == DTLS12_VERSION \|\| (epoch != 0 && !negotiated && version == 0xFEFF)` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| r34 | record | `version == DTLS12_VERSION \|\| (epoch == 0 && !negotiated && version == 0xFEFF)` -> `version == DTLS12_VERSION \|\| (epoch == 0 && negotiated && version == 0xFEFF)` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| r35 | record | `version == DTLS12_VERSION \|\| (epoch == 0 && !negotiated && version == 0xFEFF)` -> `version == DTLS12_VERSION \|\| (epoch == 0 && !negotiated && version == 0xFEFE)` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| r36 | record | `version == DTLS12_VERSION \|\| (epoch == 0 && !negotiated && version == 0xFEFF)` -> `version == DTLS12_VERSION \|\| (epoch == 0 \|\| !negotiated && version == 0xFEFF)` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| r37 | record | `version == DTLS12_VERSION \|\| (epoch == 0 && !negotiated && version == 0xFEFF)` -> `version == DTLS12_VERSION \|\| (epoch == 0 && !negotiated \|\| version == 0xFEFF)` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| r38 | record | `RecordVersionPolicy::Lenient => true,` -> `RecordVersionPolicy::Lenient => false,` | killed | record_version: header_sanity_rules_hold_under_both_policies, dtls_receiver_accepts_exactly_the_policy_set |
| r39 | record | `pub const MAX_PLAINTEXT_LEN: usize = 1 << 14;` -> `pub const MAX_PLAINTEXT_LEN: usize = (1 << 14) + 1;` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| r41 | record | `(1 << 14) + 2048;` -> `(1 << 14) + 2047;` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| r43 | record | `(1 << 14) + 256;` -> `(1 << 14) + 255;` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| r45 | record | `pub const TLS12_VERSION: u16 = 0x0303;` -> `pub const TLS12_VERSION: u16 = 0x0302;` | killed | record_version: tls13_client_hello_retry_request_record_is_0x0303_too, tls13_protected_records_are_bound_to_their_header_version, tls12_engines_refuse_application_data_before_the_handshake_is_done (+9) |
| r46 | record | `pub const DTLS12_VERSION: u16 = 0xFEFD;` -> `pub const DTLS12_VERSION: u16 = 0xFEFC;` | killed | record_version: header_sanity_rules_hold_under_both_policies, dtls_receiver_accepts_exactly_the_policy_set |
| r47 | record | `pub const DEFAULT_HANDSHAKE_LIMIT: usize = 1 << 18;` -> `pub const DEFAULT_HANDSHAKE_LIMIT: usize = (1 << 18) + 1;` | survived tiers 1 and 2 | audit_record: default_handshake_limit_is_exactly_two_to_the_eighteen |
| r49 | record | `pub const TLS_HEADER_LEN: usize = 5;` -> `pub const TLS_HEADER_LEN: usize = 6;` | killed | record_version: tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version (+12) |
| r51 | record | `if h[1] != 3 {` -> `if h[1] == 3 {` | killed | record_version: tls12_client_judges_the_serverhello_record_version, tls13_client_hello_retry_request_record_is_0x0303_too, the_facade_config_carries_the_policy_to_both_engines (+13) |
| r52 | record | `if h[1] != 3 {` -> `if h[1] != 2 {` | killed | record_version: tls12_engines_refuse_application_data_before_the_handshake_is_done, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, policy_defaults_and_accessors (+13) |
| r54 | record | `length: u16::from_be_bytes([h[3], h[4]]),` -> `length: u16::from_be_bytes([h[4], h[3]]),` | killed | record_version: tls13_receiver_accepts_exactly_the_policy_set_in_every_state, tls12_engines_refuse_application_data_before_the_handshake_is_done, tls12_client_wants_exactly_0x0303_after_the_serverhello (+13) |
| r55 | record | `ContentType::from_u8(h[0]).ok_or(Error::Alert(Alert::UnexpectedMessage))?` -> `ContentType::from_u8(h[0]).ok_or(Error::Alert(Alert::DecodeError))?` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| r57 | record | `out.push(ct.to_u8());` -> `(nothing)` | killed | record_version: the_facade_config_carries_the_policy_to_both_engines, tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, tls12_engines_refuse_application_data_before_the_handshake_is_done (+10) |
| r59 | record | `limit: limit.max(4),` -> `limit: limit.max(5),` | survived tiers 1 and 2 | audit_record: with_limit_below_the_header_size_is_raised_to_four |
| r61 | record | `limit: limit.max(4),` -> `limit: limit.min(4),` | killed | record: handshake_buffer_reassembly |
| r62 | record | `if self.buf.len().saturating_add(fragment.len()) > self.limit {` -> `if self.buf.len().saturating_add(fragment.len()) >= self.limit {` | killed | record: handshake_buffer_reassembly |
| r64 | record | `if self.buf.len().saturating_add(fragment.len()) > self.limit {` -> `if self.buf.len().wrapping_add(fragment.len()) > self.limit {` | survives (equivalent) | equivalent: `wrapping_add` and `saturating_add` differ only when two `Vec` lengths sum past `usize::MAX` |
| r65 | record | `Some(len) if len > self.limit => {` -> `Some(len) if len >= self.limit => {` | killed | record: handshake_buffer_reassembly |
| r66 | record | `Some(4 + ((usize::from(h[1]) << 16)` -> `Some(3 + ((usize::from(h[1]) << 16)` | killed | record_version: tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, the_facade_config_carries_the_policy_to_both_engines (+7) |
| r67 | record | `Some(4 + ((usize::from(h[1]) << 16)` -> `Some(5 + ((usize::from(h[1]) << 16)` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, the_facade_config_carries_the_policy_to_both_engines, tls12_client_judges_the_serverhello_record_version (+6) |
| r70 | record | `(usize::from(h[1]) << 16) \| (usize::from(h[2]) << 8) \| usize::from(h[3])` -> `(usize::from(h[1]) << 16) \| (usize::from(h[2]) << 8) \| usize::from(h[2])` | killed | record_version: tls12_client_wants_exactly_0x0303_after_the_serverhello, tls12_engines_refuse_application_data_before_the_handshake_is_done, tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after (+7) |
| r71 | record | `(usize::from(h[1]) << 16) \| (usize::from(h[2]) << 8) \| usize::from(h[3])` -> `(usize::from(h[1]) << 16) ^ (usize::from(h[2]) << 8) ^ usize::from(h[3])` | survives (equivalent) | equivalent: the three octets occupy disjoint bit ranges, so `^` and `\|` agree |
| r73 | record | `if len > self.limit {` -> `if len >= self.limit {` | killed | record: handshake_buffer_reassembly |
| r74 | record | `if self.buf.len() < len {` -> `if self.buf.len() <= len {` | killed | record_version: tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, tls12_client_judges_the_serverhello_record_version, tls12_client_wants_exactly_0x0303_after_the_serverhello (+6) |
| r75 | record | `let rest = self.buf.split_off(len);` -> `let rest = self.buf.split_off(len - 1);` | killed | record_version: tls12_engines_refuse_application_data_before_the_handshake_is_done, tls12_client_wants_exactly_0x0303_after_the_serverhello, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after (+7) |
| r77 | record | `&self.encoded[4..]` -> `&self.encoded[3..]` | killed | record: handshake_buffer_reassembly, tls13_record_protection |
| r79 | record | `self.buf.is_empty()` -> `!self.buf.is_empty()` | killed | record_version: tls13_engines_refuse_application_data_before_the_handshake_is_done, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, tls13_server_judges_the_clienthello_and_every_later_record (+5) |
| r80 | record | `if self.is_aligned() {` -> `if !self.is_aligned() {` | killed | record_version: tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, tls13_engines_refuse_application_data_before_the_handshake_is_done, tls13_server_judges_the_clienthello_and_every_later_record (+5) |
| r82 | record | `if ct != ContentType::Handshake && !self.is_aligned() {` -> `if ct == ContentType::Handshake && !self.is_aligned() {` | killed | record: handshake_buffer_reassembly |
| r84 | record | `if ct != ContentType::Handshake && !self.is_aligned() {` -> `if ct != ContentType::Handshake && self.is_aligned() {` | killed | record_version: tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, the_facade_config_carries_the_policy_to_both_engines (+1) |
| t01 | record_tls12 | `Self::Sha1 => 20,` -> `Self::Sha1 => 21,` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t02 | record_tls12 | `Self::Sha256 => 32,` -> `Self::Sha256 => 31,` | killed | record: suite_code_points_and_key_block, dtls12_epochs_and_sequence, tls12_cbc_hmac_record |
| t03 | record_tls12 | `Self::Sha384 => 48,` -> `Self::Sha384 => 47,` | killed | record: dtls12_epochs_and_sequence, tls12_cbc_hmac_record |
| t04 | record_tls12 | `Self::AesGcm128 => (0, 16, 4),` -> `Self::AesGcm128 => (0, 16, 5),` | killed | record_version: tls12_lenient_completes_a_handshake_with_odd_plaintext_versions, tls12_engines_refuse_application_data_before_the_handshake_is_done, tls12_client_wants_exactly_0x0303_after_the_serverhello (+3) |
| t07 | record_tls12 | `Self::AesCbcHmac { aes_key_len, mac } => (mac.len(), aes_key_len, 0),` -> `Self::AesCbcHmac { aes_key_len, mac } => (mac.len(), aes_key_len, 1),` | killed | record: suite_code_points_and_key_block |
| t09 | record_tls12 | `2 * (m + e + i)` -> `2 * (m + e)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, dtls_receiver_accepts_exactly_the_policy_set |
| t10 | record_tls12 | `2 * (m + e + i)` -> `2 * (m + e) + i` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, dtls_receiver_accepts_exactly_the_policy_set |
| t11 | record_tls12 | `if key_block.len() != self.key_block_len() {` -> `if key_block.len() == self.key_block_len() {` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, dtls_receiver_accepts_exactly_the_policy_set |
| t13 | record_tls12 | `...nt: Tls12WriteKeys::new(self, c_mac, c_key, c_iv)?, server: Tls12WriteKeys::new(self, s_mac, s_key, s_iv)?,...` -> `...nt: Tls12WriteKeys::new(self, s_mac, c_key, c_iv)?, server: Tls12WriteKeys::new(self, c_mac, s_key, s_iv)?,...` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t14 | record_tls12 | `...12WriteKeys::new(self, c_mac, c_key, c_iv)?, server: Tls12WriteKeys::new(self, s_mac, s_key, s_iv)?,...` -> `...12WriteKeys::new(self, c_mac, s_key, c_iv)?, server: Tls12WriteKeys::new(self, s_mac, c_key, s_iv)?,...` | killed | record: tls12_gcm_chacha_record, dtls12_epochs_and_sequence, tls12_cbc_hmac_record |
| t15 | record_tls12 | `...Keys::new(self, c_mac, c_key, c_iv)?, server: Tls12WriteKeys::new(self, s_mac, s_key, s_iv)?,...` -> `...Keys::new(self, c_mac, c_key, s_iv)?, server: Tls12WriteKeys::new(self, s_mac, s_key, c_iv)?,...` | killed | record: dtls12_epochs_and_sequence, tls12_gcm_chacha_record |
| t16 | record_tls12 | `Self::AesGcm128 \| Self::AesGcm256 => 8 + plaintext_len + 16,` -> `Self::AesGcm128 \| Self::AesGcm256 => 7 + plaintext_len + 16,` | killed | record: tls12_gcm_chacha_record, dtls12_epochs_and_sequence |
| t19 | record_tls12 | `let before = plaintext_len + mac.len();` -> `let before = plaintext_len;` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t20 | record_tls12 | `16 + before + cbc::tls12_min_padding_len(before, 16) + 1` -> `15 + before + cbc::tls12_min_padding_len(before, 16) + 1` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t21 | record_tls12 | `16 + before + cbc::tls12_min_padding_len(before, 16) + 1` -> `16 + before + cbc::tls12_min_padding_len(before, 16)` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t22 | record_tls12 | `16 + before + cbc::tls12_min_padding_len(before, 16) + 1` -> `16 + before + cbc::tls12_min_padding_len(before, 15) + 1` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t23 | record_tls12 | `Self::AesGcm128 \| Self::AesGcm256 => fragment_len.checked_sub(24),` -> `Self::AesGcm128 \| Self::AesGcm256 => fragment_len.checked_sub(23),` | killed | record: dtls12_epochs_and_sequence |
| t27 | record_tls12 | `(body / 16 * 16).checked_sub(mac.len() + 1)` -> `(body / 16 * 16).checked_sub(mac.len())` | killed | record: dtls12_epochs_and_sequence |
| t28 | record_tls12 | `(body / 16 * 16).checked_sub(mac.len() + 1)` -> `(body / 16 * 16).checked_sub(mac.len() + 2)` | killed | record: dtls12_epochs_and_sequence |
| t29 | record_tls12 | `(body / 16 * 16).checked_sub(mac.len() + 1)` -> `(body / 15 * 15).checked_sub(mac.len() + 1)` | killed | record: dtls12_epochs_and_sequence |
| t30 | record_tls12 | `Some(p) if p > MAX_PLAINTEXT_LEN => Some(MAX_PLAINTEXT_LEN),` -> `Some(p) if p >= MAX_PLAINTEXT_LEN => Some(MAX_PLAINTEXT_LEN),` | survives (equivalent) | equivalent: for `p == MAX_PLAINTEXT_LEN` both arms return `Some(MAX_PLAINTEXT_LEN)` |
| t33 | record_tls12 | `EcdheEcdsaAes128GcmSha256 = 0xC02B,` -> `EcdheEcdsaAes128GcmSha256 = 0xC02A,` | killed | record: suite_code_points_and_key_block |
| t34 | record_tls12 | `EcdheEcdsaAes256GcmSha384 = 0xC02C,` -> `EcdheEcdsaAes256GcmSha384 = 0xC02D,` | killed | record: suite_code_points_and_key_block |
| t35 | record_tls12 | `EcdheRsaAes128GcmSha256 = 0xC02F,` -> `EcdheRsaAes128GcmSha256 = 0xC02E,` | killed | record: suite_code_points_and_key_block |
| t37 | record_tls12 | `EcdheRsaChaCha20Poly1305Sha256 = 0xCCA8,` -> `EcdheRsaChaCha20Poly1305Sha256 = 0xCCA7,` | killed | record: suite_code_points_and_key_block |
| t39 | record_tls12 | `EcdheEcdsaAes128CbcSha = 0xC009,` -> `EcdheEcdsaAes128CbcSha = 0xC008,` | killed | record: suite_code_points_and_key_block |
| t41 | record_tls12 | `EcdheRsaAes128CbcSha = 0xC013,` -> `EcdheRsaAes128CbcSha = 0xC012,` | killed | record: suite_code_points_and_key_block |
| t43 | record_tls12 | `EcdheEcdsaAes128CbcSha256 = 0xC023,` -> `EcdheEcdsaAes128CbcSha256 = 0xC022,` | killed | record: suite_code_points_and_key_block |
| t45 | record_tls12 | `EcdheRsaAes128CbcSha256 = 0xC027,` -> `EcdheRsaAes128CbcSha256 = 0xC026,` | killed | record: suite_code_points_and_key_block |
| t47 | record_tls12 | `...x2F}", Tls12Protection::AesGcm128;...` -> `...x2F}", Tls12Protection::AesGcm256;...` | survived tier 1; killed by tier 2 | robustness: engines_survive_corruption; also audit_record: every_suite_maps_to_its_own_protection_and_code_point |
| t48 | record_tls12 | `cbc(16, MacAlg::Sha1);` -> `cbc(32, MacAlg::Sha1);` | survived tiers 1 and 2 | audit_record: every_suite_maps_to_its_own_protection_and_code_point |
| t52 | record_tls12 | `if mac_key.len() != m \|\| enc_key.len() != e \|\| fixed_iv.len() != i {` -> `if mac_key.len() == m \|\| enc_key.len() != e \|\| fixed_iv.len() != i {` | killed | record_version: tls12_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions (+6) |
| t53 | record_tls12 | `if mac_key.len() != m \|\| enc_key.len() != e \|\| fixed_iv.len() != i {` -> `if mac_key.len() != m \|\| enc_key.len() == e \|\| fixed_iv.len() != i {` | killed | record_version: tls12_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, the_facade_config_carries_the_policy_to_both_engines (+6) |
| t55 | record_tls12 | `if mac_key.len() != m \|\| enc_key.len() != e \|\| fixed_iv.len() != i {` -> `if mac_key.len() != m && enc_key.len() != e \|\| fixed_iv.len() != i {` | killed | record: suite_code_points_and_key_block |
| t57 | record_tls12 | `if aes_key_len != 16 && aes_key_len != 32)` -> `if aes_key_len != 16 \|\| aes_key_len != 32)` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t60 | record_tls12 | `h[..8].copy_from_slice(&seq.to_be_bytes());` -> `h[..8].copy_from_slice(&seq.to_le_bytes());` | killed | record: tls12_gcm_chacha_record, tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t61 | record_tls12 | `h[8] = ct.to_u8();` -> `h[8] = 0;` | killed | record: tls12_gcm_chacha_record, dtls12_epochs_and_sequence, tls12_cbc_hmac_record |
| t63 | record_tls12 | `h[11..].copy_from_slice(&len.to_be_bytes());` -> `h[11..].copy_from_slice(&len.to_le_bytes());` | killed | record: dtls12_epochs_and_sequence, tls12_gcm_chacha_record, tls12_cbc_hmac_record |
| t65 | record_tls12 | `Kind::Gcm128(a) => Some((a as &dyn Aead, 8)),` -> `Kind::Gcm128(a) => Some((a as &dyn Aead, 7)),` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, tls12_engines_refuse_application_data_before_the_handshake_is_done (+6) |
| t67 | record_tls12 | `for (b, s) in n[4..].iter_mut().zip(seq.to_be_bytes()) {` -> `for (b, s) in n[3..].iter_mut().zip(seq.to_be_bytes()) {` | killed | record: tls12_gcm_chacha_record, dtls12_epochs_and_sequence |
| t68 | record_tls12 | `*b ^= s;` -> `*b \|= s;` | killed | record: tls12_gcm_chacha_record, dtls12_epochs_and_sequence |
| t70 | record_tls12 | `if explicit.is_empty() {` -> `if !explicit.is_empty() {` | killed | record: dtls12_epochs_and_sequence, tls12_gcm_chacha_record |
| t72 | record_tls12 | `let mut n = self.fixed_iv;` -> `let mut n = [0u8; 12];` | killed | record: dtls12_epochs_and_sequence, tls12_gcm_chacha_record |
| t73 | record_tls12 | `if plaintext.len() > MAX_PLAINTEXT_LEN {` -> `if plaintext.len() >= MAX_PLAINTEXT_LEN {` | killed | record: tls12_gcm_chacha_record, record_limits_and_fragmentation, tls12_cbc_hmac_record |
| t75 | record_tls12 | `let explicit = &seq.to_be_bytes()[..explicit_len.min(8)];` -> `let explicit = &seq.to_be_bytes()[..explicit_len.min(7)];` | killed | record_version: tls12_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, tls12_engines_refuse_application_data_before_the_handshake_is_done (+6) |
| t78 | record_tls12 | `out.extend_from_slice(explicit);` -> `(nothing)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions (+3) |
| t80 | record_tls12 | `return aead.seal(&nonce, &header, &mut out[start..]);` -> `return aead.seal(&nonce, &header[..12], &mut out[start..]);` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions (+3) |
| t82 | record_tls12 | `entropy.fill(&mut iv);` -> `(nothing)` | killed | record: tls12_cbc_hmac_record |
| t83 | record_tls12 | `out.extend_from_slice(&iv);` -> `(nothing)` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t84 | record_tls12 | `hmac_dispatch(*mac, &self.mac_key, &[&header, plaintext]);` -> `hmac_dispatch(*mac, &self.mac_key, &[plaintext, &header]);` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t87 | record_tls12 | `out.extend_from_slice(&tag[..mac.len()]);` -> `out.extend_from_slice(&tag[..mac.len() - 1]);` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t88 | record_tls12 | `let pad = cbc::tls12_min_padding_len(plaintext.len() + mac.len(), 16);` -> `let pad = cbc::tls12_min_padding_len(plaintext.len(), 16);` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t90 | record_tls12 | `cbc::write_tls12_padding(&mut out[at..])?; cbc::encrypt_in_place(aes, &iv, &mut out[start..])` -> `cbc::encrypt_in_place(aes, &iv, &mut out[start..])` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t91 | record_tls12 | `cbc::encrypt_in_place(aes, &iv, &mut out[start..])` -> `cbc::encrypt_in_place(aes, &[0u8; 16], &mut out[start..])` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t93 | record_tls12 | `out.truncate(mark);` -> `out.truncate(mark + 0);` | survives (sanity) | no-op sanity mutant (`mark + 0`): survives by construction, shows the runner does not call everything a kill |
| t95 | record_tls12 | `fragment.len().checked_sub(explicit_len + aead.tag_len())` -> `fragment.len().checked_sub(aead.tag_len())` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions (+3) |
| t96 | record_tls12 | `fragment.len().checked_sub(explicit_len + aead.tag_len())` -> `fragment.len().checked_sub(explicit_len)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions (+3) |
| t98 | record_tls12 | `let header = header13(seq, ct, version, len);` -> `let header = header13(seq, ct, version, len + 1);` | killed | record_version: tls12_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions (+3) |
| t100 | record_tls12 | `buf.truncate(body_len);` -> `(nothing)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls12_protected_records_are_bound_to_their_header_version, tls12_lenient_completes_a_handshake_with_odd_plaintext_versions (+2) |
| t101 | record_tls12 | `aead.open(&nonce, &header, &mut buf).map_err(\|_\| BAD_MAC)?;` -> `let _ = aead.open(&nonce, &header, &mut buf);` | killed | record_version: tls12_protected_records_are_bound_to_their_header_version, tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, tls12_client_wants_exactly_0x0303_after_the_serverhello (+1) |
| t102 | record_tls12 | `if plain.len() > MAX_PLAINTEXT_LEN {` -> `if plain.len() >= MAX_PLAINTEXT_LEN {` | killed | record: record_limits_and_fragmentation, tls12_gcm_chacha_record, tls12_cbc_hmac_record |
| t105 | record_tls12 | `MacAlg::Sha1 => open_cbc::<Sha1>(` -> `MacAlg::Sha1 => open_cbc::<Sha256>(` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t106 | record_tls12 | `open_cbc::<Sha256>(aes, &self.mac_key, seq, ct, version, fragment)?` -> `open_cbc::<Sha384>(aes, &self.mac_key, seq, ct, version, fragment)?` | killed | record: dtls12_epochs_and_sequence, tls12_cbc_hmac_record |
| t107 | record_tls12 | `open_cbc::<Sha384>(aes, &self.mac_key, seq, ct, version, fragment)?` -> `open_cbc::<Sha256>(aes, &self.mac_key, seq, ct, version, fragment)?` | killed | record: dtls12_epochs_and_sequence, tls12_cbc_hmac_record |
| t108 | record_tls12 | `MacAlg::Sha1 => run::<Sha1>(key, parts),` -> `MacAlg::Sha1 => run::<Sha256>(key, parts),` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t110 | record_tls12 | `MacAlg::Sha384 => run::<Sha384>(key, parts),` -> `MacAlg::Sha384 => run::<Sha256>(key, parts),` | killed | record: dtls12_epochs_and_sequence, tls12_cbc_hmac_record |
| t112 | record_tls12 | `if body.len() % 16 != 0 \|\| body.len() < mac_len + 1 \|\| body.len() < 16 {` -> `if body.len() % 16 == 0 \|\| body.len() < mac_len + 1 \|\| body.len() < 16 {` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t114 | record_tls12 | `if body.len() % 16 != 0 \|\| body.len() < mac_len + 1 \|\| body.len() < 16 {` -> `if body.len() % 16 != 0 \|\| body.len() <= mac_len + 1 \|\| body.len() < 16 {` | survives (equivalent) | equivalent: the body length is a multiple of 16 and `mac_len + 1` is 21, 33 or 49, never a multiple of 16 |
| t117 | record_tls12 | `if body.len() % 16 != 0 \|\| body.len() < mac_len + 1 \|\| body.len() < 16 {` -> `if body.len() % 16 != 0 \|\| body.len() < mac_len + 1 {` | survives (equivalent) | equivalent: a body that passed `% 16 == 0` and `>= mac_len + 1` (at least 21) is at least 32 octets, so `< 16` never fires. Tier 2 reports it killed by `robustness::secret_dependent_branches_reviewed`, which fingerprints the number of branch sites of the file: a source-shape tripwire, not a behavioural kill |
| t118 | record_tls12 | `let cmax = n - 1 - mac_len;` -> `let cmax = n - mac_len;` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t121 | record_tls12 | `let base = cmax - pmax;` -> `let base = cmax - pmax + 0;` | survives (sanity) | no-op sanity mutant (`+ 0`): survives by construction |
| t122 | record_tls12 | `let want = pmax - pad.padding_len;` -> `let want = pmax;` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t124 | record_tls12 | `running.update(&header13(seq, ct, version, header_len));` -> `running.update(&header13(seq, ct, version, header_len + 1));` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t126 | record_tls12 | `for i in 0..=pmax {` -> `for i in 0..pmax {` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t127 | record_tls12 | `if i > 0 {` -> `if i > 1 {` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t129 | record_tls12 | `let hit = u8::try_from(ct::mask_u64(i == want) & 0xff).unwrap_or(0);` -> `let hit = u8::try_from(ct::mask_u64(i != want) & 0xff).unwrap_or(0);` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t132 | record_tls12 | `for k in 0..mac_len {` -> `for k in 0..mac_len - 1 {` | survived tiers 1 and 2 | audit_record: cbc_every_mac_octet_is_compared_at_every_padding_length |
| t136 | record_tls12 | `let mac_ok = ct::eq(&expected[..mac_len], &got[..mac_len]);` -> `let mac_ok = ct::eq(&expected[..mac_len - 1], &got[..mac_len - 1]);` | survived tiers 1 and 2 | audit_record: cbc_every_mac_octet_is_compared_at_every_padding_length |
| t137 | record_tls12 | `if !(mac_ok & pad.valid) {` -> `if !(mac_ok \| pad.valid) {` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t139 | record_tls12 | `if !(mac_ok & pad.valid) {` -> `if !mac_ok {` | killed | record: tls12_cbc_hmac_record |
| t140 | record_tls12 | `if !(mac_ok & pad.valid) {` -> `if !pad.valid {` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t142 | record_tls12 | `plain.truncate(content_len);` -> `plain.truncate(content_len + 1);` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t143 | record_tls12 | `cbc::decrypt_in_place(aes, iv, &mut plain)?;` -> `cbc::decrypt_in_place(aes, &[0u8; 16], &mut plain)?;` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t146 | record_tls12 | `let header_len = u16::try_from(content_len).map_err(\|_\| BAD_MAC)?;` -> `let header_len = u16::try_from(n).map_err(\|_\| BAD_MAC)?;` | killed | record: tls12_cbc_hmac_record, dtls12_epochs_and_sequence |
| t148 | record_tls12 | `if !(1..=MAX_PLAINTEXT_LEN).contains(&n) {` -> `if !(1..MAX_PLAINTEXT_LEN).contains(&n) {` | survived tiers 1 and 2 | audit_record: max_fragment_accepts_exactly_one_to_two_to_the_fourteen_and_cuts_there |
| t152 | record_tls12 | `self.seq = 0;` -> `(nothing)` | survived tiers 1 and 2 | audit_record: installing_keys_again_restarts_the_sequence_number |
| t153 | record_tls12 | `self.seq = 0;` -> `(nothing)` | survived tiers 1 and 2 | audit_record: installing_keys_again_restarts_the_sequence_number |
| t154 | record_tls12 | `if data.is_empty() && ct != ContentType::ApplicationData {` -> `if data.is_empty() \|\| ct != ContentType::ApplicationData {` | killed | record_version: tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, header_sanity_rules_hold_under_both_policies, tls12_client_wants_exactly_0x0303_after_the_serverhello (+4) |
| t155 | record_tls12 | `if data.is_empty() && ct != ContentType::ApplicationData {` -> `if data.is_empty() && ct == ContentType::ApplicationData {` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| t157 | record_tls12 | `for chunk in data.chunks(self.max_fragment) {` -> `for chunk in data.chunks(self.max_fragment - 1) {` | killed | record: record_limits_and_fragmentation, tls12_gcm_chacha_record, tls12_cbc_hmac_record |
| t159 | record_tls12 | `put_tls_header(out, ct, self.plaintext_version, len);` -> `put_tls_header(out, ct, TLS12_VERSION, len);` | survived tiers 1 and 2 | audit_record: plaintext_record_version_is_the_configured_one_and_protected_records_are_0303 |
| t163 | record_tls12 | `self.seq += 1;` -> `(nothing)` | killed | record: record_limits_and_fragmentation, tls12_cbc_hmac_record, tls12_gcm_chacha_record |
| t166 | record_tls12 | `self.failed = Some(e);` -> `self.failed = None;` | killed | record: record_limits_and_fragmentation, tls12_gcm_chacha_record |
| t167 | record_tls12 | `Err(Error::Truncated) => Err(Error::Truncated),` -> `(nothing)` | killed | record_version: tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, tls12_client_wants_exactly_0x0303_after_the_serverhello, tls12_engines_refuse_application_data_before_the_handshake_is_done (+1) |
| t169 | record_tls12 | `if len > limit {` -> `if len >= limit {` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| t171 | record_tls12 | `if self.cipher.is_none() && h.content_type == ContentType::ApplicationData {` -> `if self.cipher.is_none() \|\| h.content_type == ContentType::ApplicationData {` | killed | record_version: policy_defaults_and_accessors, tls12_client_wants_exactly_0x0303_after_the_serverhello, tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after (+7) |
| t172 | record_tls12 | `if self.cipher.is_none() && h.content_type == ContentType::ApplicationData {` -> `if self.cipher.is_none() && h.content_type != ContentType::ApplicationData {` | killed | record_version: header_sanity_rules_hold_under_both_policies, policy_defaults_and_accessors, tls12_receiver_accepts_exactly_the_policy_set_in_every_state (+6) |
| t174 | record_tls12 | `self.seq += 1;` -> `self.seq += 2;` | killed | record: tls12_cbc_hmac_record, tls12_gcm_chacha_record, record_limits_and_fragmentation |
| t175 | record_tls12 | `self.seq += 1;` -> `(nothing)` | killed | record: record_limits_and_fragmentation, tls12_cbc_hmac_record, tls12_gcm_chacha_record |
| t178 | record_tls12 | `if data.is_empty() && h.content_type != ContentType::ApplicationData {` -> `if data.is_empty() \|\| h.content_type != ContentType::ApplicationData {` | killed | record_version: header_sanity_rules_hold_under_both_policies, policy_defaults_and_accessors, tls12_receiver_accepts_exactly_the_policy_set_in_every_state (+6) |
| t179 | record_tls12 | `if data.is_empty() && h.content_type != ContentType::ApplicationData {` -> `if data.is_empty() && h.content_type != ContentType::Handshake {` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| t180 | record_tls12 | `self.negotiated = true;` -> `self.negotiated = false;` | killed | record_version: tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after, tls12_client_wants_exactly_0x0303_after_the_serverhello, tls12_protected_records_are_bound_to_their_header_version (+1) |
| t183 | record_tls12 | `policy: RecordVersionPolicy::Strict,` -> `policy: RecordVersionPolicy::Lenient,` | killed | record_version: policy_defaults_and_accessors |
| t185 | record_tls12 | `negotiated: false,` -> `negotiated: true,` | killed | record_version: policy_defaults_and_accessors, the_facade_config_carries_the_policy_to_both_engines, tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after (+2) |
| u01 | record_tls13 | `Self::Aes128GcmSha256 => 0x1301,` -> `Self::Aes128GcmSha256 => 0x1300,` | killed | record: suite_code_points_and_key_block |
| u02 | record_tls13 | `Self::Aes256GcmSha384 => 0x1302,` -> `Self::Aes256GcmSha384 => 0x1304,` | killed | record: suite_code_points_and_key_block |
| u03 | record_tls13 | `Self::ChaCha20Poly1305Sha256 => 0x1303,` -> `Self::ChaCha20Poly1305Sha256 => 0x1302,` | killed | record: suite_code_points_and_key_block |
| u04 | record_tls13 | `0x1301 => Some(Self::Aes128GcmSha256),` -> `0x1300 => Some(Self::Aes128GcmSha256),` | killed | record_version: the_facade_config_carries_the_policy_to_both_engines, tls13_client_hello_retry_request_record_is_0x0303_too, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after (+2) |
| u06 | record_tls13 | `0x1303 => Some(Self::ChaCha20Poly1305Sha256),` -> `0x1305 => Some(Self::ChaCha20Poly1305Sha256),` | killed | record: suite_code_points_and_key_block |
| u07 | record_tls13 | `Self::Aes128GcmSha256 => 16,` -> `Self::Aes128GcmSha256 => 32,` | killed | record_version: tls13_client_hello_retry_request_record_is_0x0303_too, the_facade_config_carries_the_policy_to_both_engines, header_sanity_rules_hold_under_both_policies (+4) |
| u08 | record_tls13 | `Self::Aes256GcmSha384 => 48,` -> `Self::Aes256GcmSha384 => 32,` | killed | record: tls13_key_update, tls13_record_protection |
| u09 | record_tls13 | `const KEY_UPDATE_MARGIN: u64 = 1024;` -> `const KEY_UPDATE_MARGIN: u64 = 1023;` | survived tiers 1 and 2; killed by the fast walks | audit_record: tls13_aes128_usage_limit_is_exact, tls13_aes256_usage_limit_is_exact (also the full_walk_* tests, nightly) |
| u10 | record_tls13 | `const KEY_UPDATE_MARGIN: u64 = 1024;` -> `const KEY_UPDATE_MARGIN: u64 = 1025;` | survived tiers 1 and 2; killed by the fast walks | audit_record: tls13_aes128_usage_limit_is_exact, tls13_aes256_usage_limit_is_exact (also the full_walk_* tests, nightly) |
| u11 | record_tls13 | `const AES_GCM_RECORD_LIMIT: u64 = 23_726_566;` -> `const AES_GCM_RECORD_LIMIT: u64 = 23_726_565;` | survived tiers 1 and 2; killed by the fast walks | audit_record: tls13_aes128_usage_limit_is_exact, tls13_aes256_usage_limit_is_exact (also the full_walk_* tests, nightly) |
| u12 | record_tls13 | `const AES_GCM_RECORD_LIMIT: u64 = 23_726_566;` -> `const AES_GCM_RECORD_LIMIT: u64 = 23_726_567;` | survived tiers 1 and 2; killed by the fast walks | audit_record: tls13_aes128_usage_limit_is_exact, tls13_aes256_usage_limit_is_exact (also the full_walk_* tests, nightly) |
| u13 | record_tls13 | `const MAX_GENERATION: u64 = (1 << 48) - 1;` -> `const MAX_GENERATION: u64 = (1 << 48) - 2;` | survived, killed by the unit test | unit tests: record_tls13::tests::max_generation_is_2_pow_48_minus_1 |
| u14 | record_tls13 | `const MAX_GENERATION: u64 = (1 << 48) - 1;` -> `const MAX_GENERATION: u64 = 1 << 48;` | survived, killed by the unit test | unit tests: record_tls13::tests::max_generation_is_2_pow_48_minus_1 |
| u15 | record_tls13 | `Self::ChaCha20Poly1305Sha256 => u64::MAX,` -> `Self::ChaCha20Poly1305Sha256 => AES_GCM_RECORD_LIMIT,` | killed | unit tests: record_tls13::tests::key_usage_limits_and_key_update_signal |
| u16 | record_tls13 | `...Self::Aes128GcmSha256 \| Self::Aes256GcmSha384 => AES_GCM_RECORD_LIMIT, Self::ChaCha20Poly1305Sha256 ...` -> `...Self::Aes128GcmSha256 => AES_GCM_RECORD_LIMIT, Self::Aes256GcmSha384 \| Self::ChaCha20Poly1305Sha256 ...` | killed | unit tests: record_tls13::tests::key_usage_limits_and_key_update_signal |
| u17 | record_tls13 | `...Self::Aes128GcmSha256 \| Self::Aes256GcmSha384 => AES_GCM_RECORD_LIMIT, Self::ChaCha20Poly1305Sha256 => u64::MAX,...` -> `...Self::Aes256GcmSha384 \| Self::ChaCha20Poly1305Sha256 => AES_GCM_RECORD_LIMIT, Self::Aes128GcmSha256 => u64::MAX,...` | killed | unit tests: record_tls13::tests::key_usage_limits_and_key_update_signal |
| u18 | record_tls13 | `Tls13Suite::Aes256GcmSha384 => expand_label::<Sha384>(secret, label, &[], out),` -> `Tls13Suite::Aes256GcmSha384 => expand_label::<Sha256>(secret, label, &[], out),` | killed | record: tls13_key_update, tls13_record_protection |
| u19 | record_tls13 | `if traffic_secret.len() != suite.hash_len() {` -> `if traffic_secret.len() == suite.hash_len() {` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version, tls13_server_judges_the_clienthello_and_every_later_record (+4) |
| u20 | record_tls13 | `if traffic_secret.len() != suite.hash_len() {` -> `if traffic_secret.len() < suite.hash_len() {` | survived tiers 1 and 2 | audit_record: tls13_install_demands_exactly_the_hash_length |
| u22 | record_tls13 | `Self::derive(suite, &secret[..suite.hash_len()])?;` -> `Self::derive(suite, &secret[..32])?;` | killed | record: tls13_key_update, tls13_record_protection |
| u23 | record_tls13 | `expand(suite, secret, b"key", key).and_then(\|()\| expand(suite, secret, b"iv", &mut iv));` -> `expand(suite, secret, b"ke", key).and_then(\|()\| expand(suite, secret, b"iv", &mut iv));` | killed | record: tls13_key_update, tls13_record_protection |
| u25 | record_tls13 | `let key = &mut key[..suite.key_len()];` -> `let key = &mut key[..16];` | killed | record: tls13_key_update, tls13_record_protection, record_limits_and_fragmentation |
| u26 | record_tls13 | `b"traffic upd",` -> `b"traffic up",` | killed | record: tls13_key_update |
| u27 | record_tls13 | `self.seq = 0;` -> `(nothing)` | killed | record: tls13_key_update |
| u29 | record_tls13 | `self.generation += 1;` -> `(nothing)` | killed | record: tls13_key_update |
| u30 | record_tls13 | `self.aead = aead;` -> `(nothing)` | killed | record: tls13_key_update |
| u32 | record_tls13 | `ct::zeroize(&mut self.secret); self.secret = next;` -> `self.secret = self.secret;` | killed | record: tls13_key_update |
| u33 | record_tls13 | `&self.secret[..n],` -> `&next[..n],` | compile error | compile error (borrow of `self.secret`), discarded |
| u34 | record_tls13 | `let (aead, iv) = Self::derive(self.suite, &next[..n])?;` -> `let (aead, iv) = Self::derive(self.suite, &self.secret[..n])?;` | killed | record: tls13_key_update |
| u35 | record_tls13 | `for (b, s) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {` -> `for (b, s) in n[3..].iter_mut().zip(self.seq.to_be_bytes()) {` | killed | record: tls13_record_protection |
| u37 | record_tls13 | `*b ^= s;` -> `*b \|= s;` | killed | record: tls13_record_protection |
| u38 | record_tls13 | `for (b, s) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {` -> `for (b, s) in n[4..].iter_mut().zip(self.seq.to_le_bytes()) {` | killed | record: tls13_record_protection |
| u40 | record_tls13 | `max_fragment: MAX_PLAINTEXT_LEN,` -> `max_fragment: MAX_PLAINTEXT_LEN - 1,` | killed | record: record_limits_and_fragmentation, tls13_record_protection |
| u41 | record_tls13 | `if !(1..=MAX_PLAINTEXT_LEN).contains(&n) {` -> `if !(1..MAX_PLAINTEXT_LEN).contains(&n) {` | survived tiers 1 and 2 | audit_record: max_fragment_accepts_exactly_one_to_two_to_the_fourteen_and_cuts_there |
| u44 | record_tls13 | `if !(1..=MAX_PLAINTEXT_LEN).contains(&n) {` -> `if !(1..=MAX_PLAINTEXT_LEN + 1).contains(&n) {` | killed | record: record_limits_and_fragmentation |
| u45 | record_tls13 | `if k.generation >= MAX_GENERATION {` -> `if k.generation > MAX_GENERATION {` | killed | unit tests: record_tls13::tests::at_most_2_pow_48_minus_1_key_updates_are_sent |
| u46 | record_tls13 | `if k.generation >= MAX_GENERATION {` -> `if k.generation >= MAX_GENERATION - 1 {` | killed | unit tests: record_tls13::tests::at_most_2_pow_48_minus_1_key_updates_are_sent |
| u47 | record_tls13 | `.is_some_and(\|k\| k.seq >= k.suite.hard_limit() - KEY_UPDATE_MARGIN)` -> `.is_some_and(\|k\| k.seq > k.suite.hard_limit() - KEY_UPDATE_MARGIN)` | killed | unit tests: record_tls13::tests::key_usage_limits_and_key_update_signal |
| u48 | record_tls13 | `.is_some_and(\|k\| k.seq >= k.suite.hard_limit() - KEY_UPDATE_MARGIN)` -> `.is_some_and(\|k\| k.seq >= k.suite.hard_limit())` | killed | unit tests: record_tls13::tests::key_usage_limits_and_key_update_signal |
| u50 | record_tls13 | `out.push(1);` -> `out.push(0);` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after |
| u51 | record_tls13 | `put_tls_header(out, ContentType::ChangeCipherSpec, TLS12_VERSION, 1);` -> `put_tls_header(out, ContentType::ChangeCipherSpec, 0x0301, 1);` | killed | record_version: tls13_client_wants_0x0303_on_the_serverhello_and_everything_after, tls13_server_judges_the_clienthello_and_every_later_record |
| u53 | record_tls13 | `if ct == ContentType::ChangeCipherSpec {` -> `if ct != ContentType::ChangeCipherSpec {` | killed | record_version: tls13_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, the_facade_config_carries_the_policy_to_both_engines (+4) |
| u54 | record_tls13 | `if data.is_empty() && ct != ContentType::ApplicationData {` -> `if data.is_empty() \|\| ct != ContentType::ApplicationData {` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, the_facade_config_carries_the_policy_to_both_engines, tls13_client_hello_retry_request_record_is_0x0303_too (+3) |
| u55 | record_tls13 | `if data.is_empty() && ct != ContentType::ApplicationData {` -> `if data.is_empty() && ct == ContentType::ApplicationData {` | killed | record: record_limits_and_fragmentation, tls13_record_protection |
| u56 | record_tls13 | `if self.keys.is_none() && (ct == ContentType::ApplicationData \|\| padding != 0) {` -> `if self.keys.is_none() && (ct == ContentType::ApplicationData && padding != 0) {` | killed | record: tls13_record_protection |
| u58 | record_tls13 | `if self.keys.is_none() && (ct == ContentType::ApplicationData \|\| padding != 0) {` -> `if self.keys.is_none() && (ct != ContentType::ApplicationData \|\| padding != 0) {` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, the_facade_config_carries_the_policy_to_both_engines, tls13_client_hello_retry_request_record_is_0x0303_too (+2) |
| u59 | record_tls13 | `if self.keys.is_none() && (ct == ContentType::ApplicationData \|\| padding != 0) {` -> `if self.keys.is_none() && (ct == ContentType::ApplicationData \|\| padding == 0) {` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, the_facade_config_carries_the_policy_to_both_engines, tls13_client_hello_retry_request_record_is_0x0303_too (+2) |
| u60 | record_tls13 | `if r.is_err() { out.truncate(start); }` -> `(nothing)` | survived tiers 1 and 2; killed by the fast walks | audit_record: tls13_aes128_usage_limit_is_exact, tls13_aes256_usage_limit_is_exact (also the full_walk_* tests, nightly) |
| u61 | record_tls13 | `data.chunks(self.max_fragment)` -> `data.chunks(self.max_fragment + 1)` | killed | record: record_limits_and_fragmentation |
| u63 | record_tls13 | `put_tls_header(out, ct, self.plaintext_version, len);` -> `put_tls_header(out, ct, TLS12_VERSION, len);` | killed | record: tls13_record_protection |
| u64 | record_tls13 | `if k.seq >= k.suite.hard_limit() {` -> `if k.seq > k.suite.hard_limit() {` | killed | unit tests: record_tls13::tests::key_usage_limits_and_key_update_signal |
| u66 | record_tls13 | `let inner_len = chunk.len() + 1 + padding;` -> `let inner_len = chunk.len() + padding;` | killed | record_version: tls13_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, tls13_server_judges_the_clienthello_and_every_later_record (+2) |
| u67 | record_tls13 | `let inner_len = chunk.len() + 1 + padding;` -> `let inner_len = chunk.len() + 2 + padding;` | killed | record: tls13_record_protection, tls13_key_update, tls13_skip_rejected_early_data_after_hello_retry_request (+2) |
| u68 | record_tls13 | `let inner_len = chunk.len() + 1 + padding;` -> `let inner_len = chunk.len() + 1;` | killed | record: tls13_record_protection |
| u69 | record_tls13 | `if inner_len > MAX_PLAINTEXT_LEN + 1 {` -> `if inner_len >= MAX_PLAINTEXT_LEN + 1 {` | killed | record: record_limits_and_fragmentation, tls13_record_protection |
| u70 | record_tls13 | `if inner_len > MAX_PLAINTEXT_LEN + 1 {` -> `if inner_len > MAX_PLAINTEXT_LEN {` | killed | record: record_limits_and_fragmentation, tls13_record_protection |
| u73 | record_tls13 | `put_tls_header(out, ContentType::ApplicationData, TLS12_VERSION, len);` -> `put_tls_header(out, ContentType::ApplicationData, 0x0301, len);` | killed | record_version: tls13_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, tls13_engines_refuse_application_data_before_the_handshake_is_done (+2) |
| u74 | record_tls13 | `put_tls_header(out, ContentType::ApplicationData, TLS12_VERSION, len);` -> `put_tls_header(out, ContentType::Handshake, TLS12_VERSION, len);` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version, tls13_server_judges_the_clienthello_and_every_later_record (+2) |
| u75 | record_tls13 | `out.push(ct.to_u8());` -> `out.push(ContentType::ApplicationData.to_u8());` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_server_judges_the_clienthello_and_every_later_record, the_facade_config_carries_the_policy_to_both_engines (+1) |
| u77 | record_tls13 | `let (body, tag) = out[start + TLS_HEADER_LEN..].split_at_mut(inner_len);` -> `let (body, tag) = out[start + TLS_HEADER_LEN..].split_at_mut(inner_len - 1);` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version, tls13_server_judges_the_clienthello_and_every_later_record (+4) |
| u79 | record_tls13 | `k.seq += 1;` -> `k.seq += 2;` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after |
| u80 | record_tls13 | `k.seq += 1;` -> `(nothing)` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after |
| u82 | record_tls13 | `compat_ccs: false,` -> `compat_ccs: true,` | survived tier 1; killed by tier 2 | tls13_server: server_over_records_refuses_garbage_with_alerts; also audit_record: tls13_compat_change_cipher_spec_needs_the_engine_to_allow_it |
| u83 | record_tls13 | `first_flight: true,` -> `first_flight: false,` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_client_hello_retry_request_record_is_0x0303_too, tls13_engines_refuse_application_data_before_the_handshake_is_done (+3) |
| u85 | record_tls13 | `self.legacy_peer = possible;` -> `self.legacy_peer = !possible;` | killed | record_version: the_facade_config_carries_the_policy_to_both_engines, tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| u86 | record_tls13 | `self.first_flight = false;` -> `self.first_flight = true;` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_receiver_accepts_exactly_the_policy_set_in_every_state, tls13_protected_records_are_bound_to_their_header_version |
| u87 | record_tls13 | `self.compat_ccs = allowed;` -> `self.compat_ccs = true;` | killed | record: tls13_record_protection |
| u90 | record_tls13 | `Err(Error::Truncated) => Err(Error::Truncated),` -> `(nothing)` | killed | record_version: tls13_engines_refuse_application_data_before_the_handshake_is_done, tls13_server_judges_the_clienthello_and_every_later_record |
| u91 | record_tls13 | `self.failed = Some(e);` -> `(nothing)` | killed | record: tls13_record_protection |
| u92 | record_tls13 | `self.legacy_peer,` -> `!self.legacy_peer,` | killed | record_version: the_facade_config_carries_the_policy_to_both_engines, tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| u94 | record_tls13 | `if len > limit {` -> `if len >= limit {` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| u95 | record_tls13 | `let limit = if self.keys.is_some() {` -> `let limit = if self.keys.is_none() {` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| u96 | record_tls13 | `return if self.compat_ccs && fragment == [1] {` -> `return if self.compat_ccs \|\| fragment == [1] {` | killed | record: tls13_record_protection |
| u97 | record_tls13 | `return if self.compat_ccs && fragment == [1] {` -> `return if self.compat_ccs && fragment != [1] {` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after, tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| u99 | record_tls13 | `Ok((None, end))` -> `Ok((None, 0))` | killed | record_version: timeout 120s (hang counts as killed) |
| u100 | record_tls13 | `if h.content_type == ContentType::ChangeCipherSpec {` -> `if h.content_type != ContentType::ChangeCipherSpec {` | killed | record_version: tls13_receiver_accepts_exactly_the_policy_set_in_every_state, tls13_protected_records_are_bound_to_their_header_version, tls13_server_judges_the_clienthello_and_every_later_record (+5) |
| u101 | record_tls13 | `if h.content_type == ContentType::ApplicationData {` -> `if h.content_type != ContentType::ApplicationData {` | killed | record_version: tls13_receiver_accepts_exactly_the_policy_set_in_every_state, tls13_server_judges_the_clienthello_and_every_later_record, tls13_engines_refuse_application_data_before_the_handshake_is_done (+4) |
| u102 | record_tls13 | `if (h.content_type == ContentType::Handshake && fragment.is_empty())` -> `if (h.content_type == ContentType::Handshake \|\| fragment.is_empty())` | killed | record_version: tls13_receiver_accepts_exactly_the_policy_set_in_every_state, tls13_server_judges_the_clienthello_and_every_later_record, tls13_client_hello_retry_request_record_is_0x0303_too (+3) |
| u103 | record_tls13 | `\|\| (h.content_type == ContentType::Alert && fragment.len() != 2)` -> `&& (h.content_type == ContentType::Alert && fragment.len() != 2)` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| u104 | record_tls13 | `\|\| (h.content_type == ContentType::Alert && fragment.len() != 2)` -> `\|\| (h.content_type == ContentType::Alert && fragment.len() != 1)` | killed | record_version: header_sanity_rules_hold_under_both_policies, the_facade_config_carries_the_policy_to_both_engines, tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| u105 | record_tls13 | `\|\| (h.content_type == ContentType::Alert && fragment.len() != 2)` -> `\|\| (h.content_type == ContentType::Alert && fragment.len() == 2)` | killed | record_version: header_sanity_rules_hold_under_both_policies, the_facade_config_carries_the_policy_to_both_engines, tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| u107 | record_tls13 | `if h.content_type == ContentType::Alert && !fragment.is_empty() {` -> `if h.content_type == ContentType::Alert && fragment.is_empty() {` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| u109 | record_tls13 | `if self.endpoint == Endpoint::Client && h.content_type == ContentType::Handshake {` -> `if self.endpoint == Endpoint::Server && h.content_type == ContentType::Handshake {` | killed | record_version: tls13_receiver_accepts_exactly_the_policy_set_in_every_state |
| u110 | record_tls13 | `if self.endpoint == Endpoint::Client && h.content_type == ContentType::Handshake {` -> `if self.endpoint == Endpoint::Client \|\| h.content_type == ContentType::Handshake {` | survived tiers 1 and 2 | audit_record: tls13_first_flight_ends_only_where_the_endpoint_says |
| u113 | record_tls13 | `if h.content_type != ContentType::ApplicationData {` -> `if h.content_type == ContentType::Handshake {` | killed | record: tls13_record_protection |
| u115 | record_tls13 | `.open(&k.nonce(), &input[..TLS_HEADER_LEN], &mut buf)` -> `.open(&k.nonce(), &input[1..TLS_HEADER_LEN], &mut buf)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version, tls13_engines_refuse_application_data_before_the_handshake_is_done (+3) |
| u116 | record_tls13 | `k.seq += 1;` -> `k.seq += 2;` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after |
| u117 | record_tls13 | `k.seq += 1;` -> `(nothing)` | killed | record_version: tls13_server_judges_the_clienthello_and_every_later_record, tls13_client_wants_0x0303_on_the_serverhello_and_everything_after |
| u118 | record_tls13 | `buf.truncate(n);` -> `(nothing)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version, tls13_server_judges_the_clienthello_and_every_later_record (+2) |
| u119 | record_tls13 | `buf.iter().rposition(\|&b\| b != 0)` -> `buf.iter().rposition(\|&b\| b == 0)` | killed | record_version: tls13_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, tls13_server_judges_the_clienthello_and_every_later_record (+2) |
| u120 | record_tls13 | `buf.iter().rposition(\|&b\| b != 0)` -> `buf.iter().position(\|&b\| b != 0)` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version, tls13_server_judges_the_clienthello_and_every_later_record (+2) |
| u121 | record_tls13 | `buf.truncate(at);` -> `buf.truncate(at + 1);` | killed | record_version: tls13_protected_records_are_bound_to_their_header_version, header_sanity_rules_hold_under_both_policies, tls13_server_judges_the_clienthello_and_every_later_record (+2) |
| u122 | record_tls13 | `buf.truncate(at);` -> `(nothing)` | killed | record_version: header_sanity_rules_hold_under_both_policies, the_facade_config_carries_the_policy_to_both_engines, tls13_server_judges_the_clienthello_and_every_later_record (+2) |
| u123 | record_tls13 | `if buf.len() > MAX_PLAINTEXT_LEN {` -> `if buf.len() >= MAX_PLAINTEXT_LEN {` | killed | record: record_limits_and_fragmentation, tls13_record_protection |
| u125 | record_tls13 | `\|\| (buf.is_empty() && matches!(ct, ContentType::Handshake \| ContentType::Alert))` -> `&& (buf.is_empty() && matches!(ct, ContentType::Handshake \| ContentType::Alert))` | killed | record: tls13_record_protection |
| u126 | record_tls13 | `if ct == ContentType::ChangeCipherSpec` -> `if ct != ContentType::ChangeCipherSpec` | killed | record_version: header_sanity_rules_hold_under_both_policies, tls13_protected_records_are_bound_to_their_header_version, tls13_server_judges_the_clienthello_and_every_later_record (+2) |
| u127 | record_tls13 | `...if ct == ContentType::ChangeCipherSpec \|\| (buf.is_empty() && matches!(ct...` -> `...if (buf.is_empty() && matches!(ct...` | killed | record: tls13_record_protection |
| u128 | record_tls13 | `\|\| (buf.is_empty() && matches!(ct, ContentType::Handshake \| ContentType::Alert))` -> `\|\| (buf.is_empty() && matches!(ct, ContentType::Handshake))` | killed | record: tls13_record_protection |
| u132 | record_tls13 | `if ct == ContentType::Alert && buf.len() != 2 {` -> `if ct == ContentType::Alert && buf.len() != 1 {` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| u133 | record_tls13 | `if ct == ContentType::Alert && buf.len() != 2 {` -> `if ct == ContentType::Alert && buf.len() > 2 {` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| u135 | record_tls13 | `return Err(Error::Alert(Alert::DecodeError));` -> `return Err(unexpected);` | killed | record_version: header_sanity_rules_hold_under_both_policies |
| u136 | record_tls13 | `version: h.version,` -> `version: TLS12_VERSION,` | survived tiers 1 and 2 | audit_record: tls13_protected_record_reports_the_version_it_arrived_with |
| u138 | record_tls13 | `(nothing)` -> `k.ratchet()?;` | killed | record: tls13_key_update |
| d01 | record_dtls | `if h[1] != 0xFE {` -> `if h[1] == 0xFE {` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d02 | record_dtls | `seq[2..].copy_from_slice(&h[5..11]);` -> `seq[2..].copy_from_slice(&h[4..10]);` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d03 | record_dtls | `seq[2..].copy_from_slice(&h[5..11]);` -> `seq[2..].copy_from_slice(&h[6..12]);` | killed | record: dtls12_epochs_and_sequence, dtls_replay_window |
| d04 | record_dtls | `epoch: u16::from_be_bytes([h[3], h[4]]),` -> `epoch: u16::from_be_bytes([h[4], h[3]]),` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d05 | record_dtls | `length: u16::from_be_bytes([h[11], h[12]]),` -> `length: u16::from_be_bytes([h[12], h[11]]),` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d06 | record_dtls | `version: u16::from_be_bytes([h[1], h[2]]),` -> `version: u16::from_be_bytes([h[2], h[1]]),` | killed | record_version: header_sanity_rules_hold_under_both_policies, dtls_receiver_accepts_exactly_the_policy_set |
| d08 | record_dtls | `ContentType::from_u8(h[0]).ok_or(Error::Invalid("DTLS content type"))?` -> `ContentType::from_u8(h[1]).ok_or(Error::Invalid("DTLS content type"))?` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d09 | record_dtls | `if self.rest.is_empty() {` -> `if !self.rest.is_empty() {` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set, header_sanity_rules_hold_under_both_policies |
| d10 | record_dtls | `let end = DTLS_HEADER_LEN + usize::from(h.length);` -> `let end = DTLS_HEADER_LEN + usize::from(h.length) + 1;` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d11 | record_dtls | `let end = DTLS_HEADER_LEN + usize::from(h.length);` -> `let end = usize::from(h.length);` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d12 | record_dtls | `self.rest = &self.rest[end..];` -> `self.rest = &self.rest[end - 1..];` | killed | record_version: header_sanity_rules_hold_under_both_policies, dtls_receiver_accepts_exactly_the_policy_set |
| d15 | record_dtls | `size: 64, highest: None, seen: vec![false; 64],` -> `size: 63, highest: None, seen: vec![false; 63],` | killed | record: dtls_replay_window |
| d16 | record_dtls | `if !(64..=65_536).contains(&size) {` -> `if !(63..=65_536).contains(&size) {` | killed | record: dtls_replay_window |
| d18 | record_dtls | `if !(64..=65_536).contains(&size) {` -> `if !(64..65_536).contains(&size) {` | survived tier 1; killed by tier 2 | robustness: decoders_survive_corruption; also audit_record: dtls_replay_window_size_range_is_64_to_65536 |
| d20 | record_dtls | `usize::try_from(seq % (self.size as u64)).unwrap_or(0)` -> `usize::try_from(seq % (self.size as u64 - 1)).unwrap_or(0)` | killed | record: dtls_replay_window |
| d21 | record_dtls | `Some(h) if seq > h => ReplayCheck::Fresh,` -> `Some(h) if seq >= h => ReplayCheck::Fresh,` | killed | record: dtls_replay_window |
| d22 | record_dtls | `Some(h) if h - seq >= self.size as u64 => ReplayCheck::TooOld,` -> `Some(h) if h - seq > self.size as u64 => ReplayCheck::TooOld,` | killed | record: dtls_replay_window |
| d24 | record_dtls | `Some(_) if self.seen[self.slot(seq)] => ReplayCheck::Duplicate,` -> `Some(_) if !self.seen[self.slot(seq)] => ReplayCheck::Duplicate,` | killed | record: dtls_replay_window |
| d25 | record_dtls | `if self.check(seq) != ReplayCheck::Fresh {` -> `if self.check(seq) == ReplayCheck::Fresh {` | killed | record: dtls_replay_window |
| d26 | record_dtls | `if seq - h >= self.size as u64 {` -> `if seq - h > self.size as u64 {` | survives (equivalent) | equivalent: at `seq - h == size` the loop clears all `size` slots, which is what `fill(false)` does |
| d28 | record_dtls | `self.seen.fill(false);` -> `(nothing)` | killed | record: dtls_replay_window |
| d29 | record_dtls | `for t in h + 1..=seq {` -> `for t in h..=seq {` | killed | record: dtls_replay_window |
| d30 | record_dtls | `for t in h + 1..=seq {` -> `for t in h + 1..seq {` | survives (equivalent) | equivalent: the slot of `seq` is set to true right after the loop, so clearing it first changes nothing |
| d32 | record_dtls | `self.highest = Some(seq);` -> `(nothing)` | killed | record: dtls_replay_window |
| d33 | record_dtls | `self.seen.fill(false);` -> `(nothing)` | survives (equivalent) | equivalent: while `highest` is `None` nothing was ever marked, so `seen` is already all false |
| d34 | record_dtls | `self.highest = Some(seq);` -> `(nothing)` | killed | record: dtls_replay_window |
| d35 | record_dtls | `self.seen[s] = true;` -> `self.seen[s] = false;` | killed | record: dtls_replay_window |
| d36 | record_dtls | `let s = self.slot(seq);` -> `let s = self.slot(seq + 1);` | killed | record: dtls_replay_window |
| d38 | record_dtls | `.checked_add(1)` -> `.checked_add(2)` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d39 | record_dtls | `.checked_add(1)` -> `.checked_add(2)` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d40 | record_dtls | `seq: 0,` -> `seq: 1,` | killed | record: dtls12_epochs_and_sequence, dtls_replay_window |
| d41 | record_dtls | `.retain(\|e\| e.epoch >= epoch \|\| e.epoch == newest);` -> `.retain(\|e\| e.epoch > epoch \|\| e.epoch == newest);` | killed | audit_dtls: retiring_epochs_keeps_the_named_epoch_and_the_newest |
| d43 | record_dtls | `.retain(\|e\| e.epoch >= epoch \|\| e.epoch == newest);` -> `.retain(\|e\| e.epoch >= epoch);` | killed | record: dtls12_epochs_and_sequence |
| d44 | record_dtls | `.retain(\|e\| e.epoch >= epoch \|\| e.epoch == newest);` -> `.retain(\|e\| e.epoch > epoch \|\| e.epoch == newest);` | killed | audit_dtls: retiring_epochs_keeps_the_named_epoch_and_the_newest |
| d46 | record_dtls | `.map_or(usize::MAX, \|p\| p.saturating_sub(DTLS_HEADER_LEN))` -> `.map_or(usize::MAX, \|p\| p.saturating_sub(DTLS_HEADER_LEN - 1))` | killed | record: dtls12_epochs_and_sequence |
| d48 | record_dtls | `Ok(DTLS_HEADER_LEN + frag)` -> `Ok(frag)` | killed | record: dtls12_epochs_and_sequence, dtls_replay_window |
| d51 | record_dtls | `Some(p) if p > 0 => Ok(p),` -> `Some(p) if p >= 0 => Ok(p),` | survived tiers 1 and 2 | audit_record: dtls_path_mtu_leaves_room_for_the_header_and_at_least_one_octet |
| d53 | record_dtls | `if data.len() > MAX_PLAINTEXT_LEN {` -> `if data.len() >= MAX_PLAINTEXT_LEN {` | killed | review_dtls: dtls_record_length_limits |
| d54 | record_dtls | `if total - DTLS_HEADER_LEN > self.pmtu_room() {` -> `if total - DTLS_HEADER_LEN >= self.pmtu_room() {` | killed | record: dtls12_epochs_and_sequence |
| d57 | record_dtls | `if e.seq > MAX_SEQUENCE {` -> `if e.seq >= MAX_SEQUENCE {` | killed | unit tests: record_dtls::tests::the_48_bit_sequence_number_is_used_up_and_not_wrapped |
| d59 | record_dtls | `let seq64 = (u64::from(epoch) << 48) \| e.seq;` -> `let seq64 = (u64::from(epoch) << 47) \| e.seq;` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d60 | record_dtls | `let seq64 = (u64::from(epoch) << 48) \| e.seq;` -> `let seq64 = e.seq;` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d63 | record_dtls | `DTLS12_VERSION,` -> `0xFEFF,` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d66 | record_dtls | `out.extend_from_slice(&epoch.to_be_bytes()); out.extend_from_slice(&e.seq.to_be_bytes()[2..]);` -> `out.extend_from_slice(&e.seq.to_be_bytes()[2..]); out.extend_from_slice(&epoch.to_be_bytes());` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d68 | record_dtls | `e.seq += 1;` -> `e.seq += 2;` | killed | record: dtls12_epochs_and_sequence, dtls_replay_window |
| d69 | record_dtls | `e.seq += 1;` -> `(nothing)` | killed | record: dtls12_epochs_and_sequence, dtls_replay_window |
| d75 | record_dtls | `window: ReplayWindow::with_size(self.window_size)?,` -> `window: ReplayWindow::new(),` | killed | record: dtls_replay_window |
| d76 | record_dtls | `self.negotiated = true;` -> `self.negotiated = false;` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d77 | record_dtls | `self.policy = policy;` -> `let _ = policy;` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d80 | record_dtls | `if !dtls_version_accepted(self.policy, h.epoch, self.negotiated, h.version) {` -> `if !dtls_version_accepted(self.policy, h.epoch, !self.negotiated, h.version) {` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d82 | record_dtls | `return Err(if h.epoch > newest {` -> `return Err(if h.epoch >= newest {` | survives (equivalent) | equivalent: an epoch equal to `newest` is always found in `epochs`, so the arm is reached only for `<` or `>` |
| d84 | record_dtls | `if fragment.len() > limit {` -> `if fragment.len() >= limit {` | killed | review_dtls: dtls_record_length_limits |
| d85 | record_dtls | `let limit = if e.cipher.is_some() {` -> `let limit = if e.cipher.is_none() {` | killed | review_dtls: dtls_record_length_limits |
| d87 | record_dtls | `if e.cipher.is_none() && h.content_type == ContentType::ApplicationData {` -> `if e.cipher.is_none() && h.content_type != ContentType::ApplicationData {` | killed | record_version: header_sanity_rules_hold_under_both_policies, dtls_receiver_accepts_exactly_the_policy_set |
| d90 | record_dtls | `ReplayCheck::Fresh => {}` -> `ReplayCheck::Fresh => return Err(DiscardReason::Replay),` | killed | record_version: header_sanity_rules_hold_under_both_policies, dtls_receiver_accepts_exactly_the_policy_set |
| d91 | record_dtls | `let seq64 = (u64::from(h.epoch) << 48) \| h.sequence;` -> `let seq64 = (u64::from(h.epoch) << 47) \| h.sequence;` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d92 | record_dtls | `let seq64 = (u64::from(h.epoch) << 48) \| h.sequence;` -> `let seq64 = h.sequence;` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d95 | record_dtls | `if data.is_empty() && h.content_type != ContentType::ApplicationData {` -> `if data.is_empty() \|\| h.content_type != ContentType::ApplicationData {` | killed | record_version: dtls_receiver_accepts_exactly_the_policy_set |
| d97 | record_dtls | `if e.cipher.is_some() {` -> `if e.cipher.is_none() {` | killed | record: dtls_replay_window |
| d98 | record_dtls | `e.window.mark(h.sequence);` -> `(nothing)` | killed | record: dtls_replay_window |
| d101 | record_dtls | `if !repeat {` -> `if repeat {` | killed | record: dtls_replay_window |
| d102 | record_dtls | `if e.recent.len() == EPOCH0_RECENT {` -> `if e.recent.len() > EPOCH0_RECENT {` | survived tiers 1 and 2 | audit_record: dtls_epoch0_remembers_exactly_the_last_64_sequence_numbers |
| d105 | record_dtls | `const EPOCH0_RECENT: usize = 64;` -> `const EPOCH0_RECENT: usize = 63;` | survived tiers 1 and 2 | audit_record: dtls_epoch0_remembers_exactly_the_last_64_sequence_numbers |
| s01 | tls13_server | `if h.content_type != ContentType::ApplicationData {` -> `if h.content_type == ContentType::ApplicationData {` | killed | record: tls13_skip_rejected_early_data_after_hello_retry_request, tls13_skip_rejected_early_data |
| s02 | tls13_server | `if usize::from(h.length) > limit {` -> `if usize::from(h.length) >= limit {` | killed | record: tls13_skip_rejected_early_data |
| s03 | tls13_server | `let limit = if self.rx.is_protected() {` -> `let limit = if !self.rx.is_protected() {` | killed | record: tls13_skip_rejected_early_data |
| s04 | tls13_server | `if self.input.len() < total {` -> `if self.input.len() <= total {` | killed | record: tls13_skip_rejected_early_data, tls13_skip_rejected_early_data_after_hello_retry_request |
| s05 | tls13_server | `Err(Error::Alert(Alert::BadRecordMac)) => true,` -> `Err(Error::Alert(Alert::BadRecordMac)) => false,` | killed | record: tls13_skip_rejected_early_data, tls13_skip_rejected_early_data_after_hello_retry_request |
| s06 | tls13_server | `_ => false,` -> `_ => true,` | killed | record: tls13_skip_rejected_early_data, tls13_skip_rejected_early_data_after_hello_retry_request |
| s07 | tls13_server | `true` -> `false` | killed | record: tls13_skip_rejected_early_data_after_hello_retry_request |
| s08 | tls13_server | `if left < total {` -> `if left <= total {` | killed | record: tls13_skip_rejected_early_data, tls13_skip_rejected_early_data_after_hello_retry_request |
| s09 | tls13_server | `self.input.drain(..total);` -> `(nothing)` | killed | record: tls13_skip_rejected_early_data_after_hello_retry_request, tls13_skip_rejected_early_data |
| s10 | tls13_server | `self.skip = Some(left - total);` -> `self.skip = Some(left);` | killed | record: tls13_skip_rejected_early_data, tls13_skip_rejected_early_data_after_hello_retry_request |
| s11 | tls13_server | `if !drop_it {` -> `if drop_it {` | killed | record: tls13_skip_rejected_early_data_after_hello_retry_request, tls13_skip_rejected_early_data |
| s12 | tls13_server | `return Ok(Skip::Proceed);` -> `return Ok(Skip::Skipped);` | survives (equivalent) | equivalent by invariant: `probe` is set in the same `SetReadKeys` step that installs the handshake key whenever `skip` is `Some`, and cleared together with it in `stop_skipping`, so `skip` `Some`, receiver protected and `probe` `None` cannot all hold |
| s13 | tls13_server | `Err(Error::Truncated) => return Ok(Skip::Need),` -> `Err(Error::Truncated) => return Ok(Skip::Proceed),` | survives (equivalent) | equivalent: on a truncated header `Proceed` goes to `rx.read`, which answers `Truncated`, and `process` returns `Ok` exactly as it does for `Need` |
| s14 | tls13_server | `probe.set_version_policy(self.rx.version_policy()); probe.install(*suite, secret)?;` -> `probe.install(*suite, secret)?;` | survived tiers 1 and 2 | audit_record: rejected_early_data_is_skipped_under_the_receivers_version_policy |
| s15 | tls13_server | `Skip::Skipped => continue,` -> `Skip::Skipped => return Ok(()),` | killed | record: tls13_skip_rejected_early_data, tls13_skip_rejected_early_data_after_hello_retry_request |

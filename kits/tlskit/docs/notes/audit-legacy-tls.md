# Mutation audit of the legacy TLS 1.0 and 1.1 family

Scope: `src/md5.rs`, `src/tls10.rs`, `src/tls10_msg.rs`, `src/record_tls10.rs`, `src/tls10_server.rs` (spot-checked through the loopback), and the legacy parts of
`src/sigverify.rs`, `src/rsa.rs`, `src/tls.rs` and `src/tls13.rs`. Rule (`AGENTS.md`): a test that cannot fail is not a test; break the code once, watch it fail, revert.

## Method

One mutant at a time, applied as an exact text replacement in the working tree (the replacement must match exactly once, so a typo is a bad mutant, not a pass),
`cargo test --lib --test legacy_tls --test legacy_tls_facade --test md5` with a 120 s cap in a separate `CARGO_TARGET_DIR`, then the file written back from the copy read
before the mutation (checked afterwards: `git diff` shows no residue of any mutant). The runner and the mutant list were scratch files outside the repository
(`mutate.py`, `mutants.json`). 52 mutants. No mutant timed out and none failed to compile.

First run: 47 killed, 5 survived (`eng-3`, `eng-12`, `eng-15`, `rec-7`, `fac-3`). What each survivor taught:

* `eng-12` (server Finished not compared) survived because **nothing produced a server Finished that was wrong yet well formed**: the engine's own server cannot be made to send one.
  Added `the_server_finished_is_checked_and_an_independent_server_end_is_accepted`: the test derives the server's keys itself, writes the server's `ChangeCipherSpec` and `Finished`
  with its own record writer (`protect`: CBC, HMAC-SHA-1, padding, chained or explicit IV), once correct (accepted, then a data record is read) and once with one bit wrong
  (`decrypt_error`, read back with the independent reader). This is also a second writer of the record format, so the client's reader is checked against an implementation
  that shares no code with the engine's.
* `eng-3` (no ceiling check) survived because the later record-version check raised the same `protocol_version`. The test now pins the engine's own error
  (`server version outside the offered range`), which the mutant does not produce.
* `rec-7` (plaintext application data) survived because the engine refuses application data before the handshake is complete anyway. A unit test at the record layer
  (`record_tls10::tests::plaintext_application_data_is_refused_at_the_record_layer`) kills it.
* `fac-3` (the facade hands a version below its floor to the legacy engine) survived because the engine's own floor produced the same alert. The test now pins the TLS 1.2
  engine's error, which is what a refused version must produce.
* `eng-15` is **equivalent**, kept in the table: see its row.

## Mutants

| Mutant | File | Change | Result | Killed by (first three) |
|---|---|---|---|---|
| `md5-1-g-index` | `src/md5.rs` | MD5 round 2 message index `(5i+1) mod 16` -> `(5i+2) mod 16` | killed | `master_secret_extended_master_secret_and_finished_match_the_oracle`, `md5_padding_edges_match_the_oracle`, `prf_matches_the_independent_oracle` ... |
| `md5-2-shift` | `src/md5.rs` | MD5 round 2 shift 20 -> 21 | killed | `master_secret_extended_master_secret_and_finished_match_the_oracle`, `md5_padding_edges_match_the_oracle`, `prf_matches_the_independent_oracle` ... |
| `md5-3-length-endianness` | `src/md5.rs` | MD5 length appended big-endian | killed | `master_secret_extended_master_secret_and_finished_match_the_oracle`, `md5_padding_edges_match_the_oracle`, `prf_matches_the_independent_oracle` ... |
| `md5-4-iv` | `src/md5.rs` | MD5 initial register A changed | killed | `master_secret_extended_master_secret_and_finished_match_the_oracle`, `md5_padding_edges_match_the_oracle`, `prf_matches_the_independent_oracle` ... |
| `md5-5-pad-edge` | `src/md5.rs` | MD5 padding spills to a second block one octet late (57 instead of 56) | killed | `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `loopback_every_suite_and_version`, `md5_is_split_invariant_and_the_trait_agrees` ... |
| `prf-1-half-rounding` | `src/tls10.rs` | PRF secret halves of length `floor(L/2)` instead of `ceil(L/2)` | killed | `prf_matches_the_independent_oracle` |
| `prf-2-second-half` | `src/tls10.rs` | PRF second half taken from `half` instead of the end (shared middle octet lost) | killed | `prf_matches_the_independent_oracle` |
| `prf-3-drop-md5-half` | `src/tls10.rs` | PRF output is the SHA-1 stream alone (no XOR with P_MD5) | killed | `master_secret_extended_master_secret_and_finished_match_the_oracle`, `prf_matches_the_independent_oracle` |
| `prf-4-hash-order` | `src/tls10.rs` | Finished hash is `SHA-1 || MD5` instead of `MD5 || SHA-1` | killed | `master_secret_extended_master_secret_and_finished_match_the_oracle` |
| `prf-5-finished-labels` | `src/tls10.rs` | client Finished uses the server label | killed | `master_secret_extended_master_secret_and_finished_match_the_oracle` |
| `prf-6-master-label` | `src/tls10.rs` | master secret label misspelt | killed | `master_secret_extended_master_secret_and_finished_match_the_oracle` |
| `prf-7-key-block-seed-order` | `src/tls10.rs` | key expansion seed is client then server random | killed | `tls10_chains_the_iv_and_tls11_sends_an_explicit_one` |
| `prf-8-no-ivs-in-tls10` | `src/tls10.rs` | key block carries IVs for TLS 1.1 instead of TLS 1.0 | killed | `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed`, `loopback_every_suite_and_version` ... |
| `prf-9-client-key-slice` | `src/tls10.rs` | client write key sliced from the MAC key region | killed | `tls10_chains_the_iv_and_tls11_sends_an_explicit_one` |
| `ems-1-not-used` | `src/tls10.rs` | the extended master secret is negotiated but the classic derivation is used | killed | `a_hello_request_is_never_hashed_and_is_refused_by_policy`, `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed` ... |
| `eng-1-no-downgrade-check` | `src/tls10.rs` | `DOWNGRD` sentinel not checked | killed | `a_downgrade_sentinel_from_a_server_that_chose_tls11_is_refused_by_the_combined_client`, `the_downgrade_sentinel_is_refused_when_a_newer_version_was_offered` |
| `eng-2-no-floor-check` | `src/tls10.rs` | server version below the client floor accepted | killed | `the_server_picks_the_lower_version_and_each_floor_is_enforced` |
| `eng-3-no-ceiling-check` | `src/tls10.rs` | server version above the client ceiling accepted | killed (survived the first run; killed after the test was added) | `a_server_version_above_the_clients_ceiling_is_refused` |
| `eng-4-compression-ignored` | `src/tls10.rs` | non-null compression accepted | killed | `server_hello_field_rules` |
| `eng-5-suite-not-checked-against-offer` | `src/tls10.rs` | any known suite accepted, offered or not | killed | `server_hello_field_rules` |
| `eng-6-renegotiation-info-any` | `src/tls10.rs` | any `renegotiation_info` value accepted | killed | `server_hello_field_rules` |
| `eng-7-duplicate-extension-ok` | `src/tls10.rs` | duplicate extensions accepted | killed | `server_hello_field_rules` |
| `eng-8-unsolicited-server-name` | `src/tls10.rs` | unsolicited `server_name` accepted | killed | `server_hello_field_rules` |
| `eng-9-resumption-echo-ignored` | `src/tls10.rs` | echoed offered session id accepted | killed | `a_server_that_resumes_the_offered_session_id_is_refused` |
| `eng-10-signed-content-order` | `src/tls10.rs` | signed content built server random first | killed | `a_hello_request_is_never_hashed_and_is_refused_by_policy`, `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed` ... |
| `eng-11-rsa-scheme-as-ecdsa` | `src/tls10.rs` | RSA key exchange told to the Authenticator as ECDSA-SHA1 | killed | `a_hello_request_is_never_hashed_and_is_refused_by_policy`, `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed` ... |
| `eng-12-server-finished-unchecked` | `src/tls10.rs` | server Finished not compared | killed (survived the first run; killed after the test was added) | `the_server_finished_is_checked_and_an_independent_server_end_is_accepted` |
| `eng-13-no-warning-event` | `src/tls10.rs` | `LegacyProtocol` event not raised by the engine | killed | `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `loopback_every_suite_and_version` |
| `eng-14-tx-mode` | `src/tls10.rs` | sender always in implicit-IV mode | killed | `a_hello_request_is_never_hashed_and_is_refused_by_policy`, `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed` ... |
| `eng-15-ccs-inside-message` | `src/tls10.rs` | `ChangeCipherSpec` inside a split handshake message not refused by the engine | **equivalent**: `HandshakeBuffer::reject_interleaving` (called for every non-handshake record before the engine sees it) already refuses a `ChangeCipherSpec` inside a split message, so the engine's own `require_aligned` is a second line that no input reaches | none |
| `rec-1-sender-no-chaining` | `src/record_tls10.rs` | TLS 1.0 sender does not chain the IV | killed | `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed`, `loopback_every_suite_and_version` ... |
| `rec-2-receiver-no-chaining` | `src/record_tls10.rs` | TLS 1.0 receiver does not chain the IV | killed | `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed`, `loopback_every_suite_and_version` ... |
| `rec-3-mac-version` | `src/record_tls10.rs` | MAC input carries `0x0303` instead of the negotiated version | killed | `a_hello_request_is_never_hashed_and_is_refused_by_policy`, `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed` ... |
| `rec-4-no-split` | `src/record_tls10.rs` | no 1/n-1 split | killed | `tls10_chains_the_iv_and_tls11_sends_an_explicit_one` |
| `rec-5-no-version-check` | `src/record_tls10.rs` | record version not checked after the `ServerHello` | killed | `replayed_reordered_truncated_and_misversioned_records_are_refused` |
| `rec-6-overflow-limit` | `src/record_tls10.rs` | ciphertext limit one octet too generous | killed | `replayed_reordered_truncated_and_misversioned_records_are_refused` |
| `rec-7-plaintext-appdata` | `src/record_tls10.rs` | plaintext application data accepted by the record layer | killed (survived the first run; killed after the test was added) | `record_tls10::tests::plaintext_application_data_is_refused_at_the_record_layer` |
| `rec-8-empty-handshake` | `src/record_tls10.rs` | empty handshake record accepted | killed | `zero_length_application_data_is_accepted_and_empty_handshake_records_are_not` |
| `rec-9-padding-len` | `src/record_tls10.rs` | padding one octet too long on the sender | killed | `a_hello_request_is_never_hashed_and_is_refused_by_policy`, `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed` ... |
| `rec-10-seq-not-advanced` | `src/record_tls10.rs` | sender sequence number not advanced | killed | `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed`, `loopback_every_suite_and_version` ... |
| `sig-1-md5-sha1-order` | `src/sigverify.rs` | legacy RSA hash block is `SHA-1 || MD5` | killed | `a_hello_request_is_never_hashed_and_is_refused_by_policy`, `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed` ... |
| `sig-2-legacy-branch` | `src/sigverify.rs` | `sigverify` takes the legacy branch for TLS 1.0 only | killed | `a_hello_request_is_never_hashed_and_is_refused_by_policy`, `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first`, `every_record_failure_is_bad_record_mac_never_decryption_failed` ... |
| `rsa-1-block-type` | `src/rsa.rs` | raw block type 2 instead of 1 | killed | `the_raw_rsa_block_is_block_type_1_with_no_digest_info` |
| `rsa-2-short-fill` | `src/rsa.rs` | raw block padding zeros instead of `FF` | killed | `the_raw_rsa_block_is_block_type_1_with_no_digest_info` |
| `fac-1-no-floor-gate` | `src/tls.rs` | `LegacyTlsNotAllowed` not raised | killed | `the_default_configuration_never_offers_or_accepts_tls10_or_tls11` |
| `fac-2-older-versions-all` | `src/tls.rs` | `supported_versions` lists every legacy version whatever the floor | killed | `opting_in_lists_the_legacy_versions_and_suites_after_the_current_ones`, `the_default_configuration_never_offers_or_accepts_tls10_or_tls11` |
| `fac-3-switch-ignores-floor` | `src/tls.rs` | facade hands a version below its floor to the legacy engine | killed (survived the first run; killed after the test was added) | `the_floor_is_enforced_by_the_facade` |
| `fac-4-sentinel-not-armed` | `src/tls.rs` | combined client does not arm the downgrade sentinel | killed | `a_downgrade_sentinel_from_a_server_that_chose_tls11_is_refused_by_the_combined_client` |
| `fac-5-ems-policy` | `src/tls.rs` | `ExtendedMainSecret::Required` not passed to the legacy engine | killed | `the_extended_main_secret_policy_reaches_the_legacy_engine` |
| `fac-6-no-warning-mapping` | `src/tls.rs` | facade does not map `LegacyProtocol` | killed | `an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first` |
| `fac-7-legacy-allowed-by-default` | `src/tls.rs` | `LegacyTls::Allowed` is the default | killed | `the_default_configuration_never_offers_or_accepts_tls10_or_tls11` |
| `fac-8-default-offers-old-versions` | `src/tls13.rs` | every combined hello lists `0x0302` and `0x0301` | killed | `opting_in_lists_the_legacy_versions_and_suites_after_the_current_ones`, `the_default_configuration_never_offers_or_accepts_tls10_or_tls11` |

## What this audit does not show

* **The equal-work property of the legacy receiver.** The decryption path is `record_tls12::open_cbc_body`, whose work is counted by `record_tls12::tests::cbc_work_does_not_depend_on_the_padding`
  (through `open_cbc`, which now calls it). No test counts the work of the legacy receiver's own call, so a change that bypassed the shared function with an early return would be caught by
  the functional tests only if it also changed a verdict. Recorded as a gap in `docs/notes/secret-flow.md`.
* Timing on a real CPU (`docs/notes/constant-time.md` was not extended), cache effects, the compiled code.
* The test peer `tls10_server` was mutated only through what the client tests reach (`pick`, `sign`, version choice); it is a test peer (decision D3).
* Interoperability beyond OpenSSL 3.5.6 (`docs/notes/interop.md`): no Windows peer was available to this work.

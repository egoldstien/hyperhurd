# Mutation checks of the DTLS 1.3 record layer

Branch `dtls13rec`, 2026-12-05. One mutant at a time: a script kept outside the repository applied one substitution to `src/dtls13.rs` or
`src/dtls13_keys.rs`, ran `cargo test -p tlskit --test dtls13` (and, when that passed, the library tests of `dtls13_keys`) with a 120 s cap, recorded the
failing tests and restored the file. "Killed" means a test failed. Fifty mutants; two (M11, M34) survived the first run and led to
added test lines (the half-window tie below the expected number in `epoch_counter_and_record_number_reconstruction`, the foreign
connection ID in `unified_header_and_plaintext_record_codec`); both were re-run and killed. The table lists the tests that failed in the final run
(a mutant often fails several; the first named is the sharpest).

| # | Mutant (rule broken) | Killed by |
|---|---|---|
| M01 | classify: ack(26) is not a plaintext type | `dtls13::datagram_demultiplexing_by_first_octet` |
| M02 | classify: ciphertext test on the wrong bits | `dtls13::datagram_demultiplexing_by_first_octet`, `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::unified_header_and_plaintext_record_codec` and 5 more |
| M03 | classify: 25 is not told apart as DTLS 1.2 | `dtls13::datagram_demultiplexing_by_first_octet` |
| M04 | plaintext: a non-zero epoch is accepted | `dtls13::unified_header_and_plaintext_record_codec` |
| M05 | plaintext: the version is checked | `dtls13::unified_header_and_plaintext_record_codec` |
| M06 | sender: an initial ClientHello does not use {254,255} | `dtls13::unified_header_and_plaintext_record_codec` |
| M07 | datagram: a record without a length may be followed | `dtls13::unified_header_and_plaintext_record_codec` |
| M08 | sender: a record without a length does not close the datagram | `dtls13::unified_header_and_plaintext_record_codec` |
| M09 | sender: the plaintext sequence number may pass 2^48-1 | `dtls13::epoch_counter_and_record_number_reconstruction` |
| M10 | epoch: no step back to a past epoch with the same bits | `dtls13::epoch_counter_and_record_number_reconstruction`, `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::per_epoch_replay_windows_and_invalid_record_handling` |
| M11 | sequence: half-window tie below goes the other way | `dtls13::epoch_counter_and_record_number_reconstruction` |
| M12 | sequence: closest to the highest, not to one above it | `dtls13::epoch_counter_and_record_number_reconstruction` |
| M13 | sn mask: ChaCha20 counter read big-endian | `dtls13::record_number_encryption_with_aes_and_chacha20` |
| M14 | nonce: sequence XORed into the wrong octets | `dtls13::record_number_encryption_with_aes_and_chacha20`, `dtls13::ciphertext_protection_with_the_header_as_additional_data` |
| M15 | sn_key derived with the key label | `dtls13::record_number_encryption_with_aes_and_chacha20`, `dtls13::ciphertext_protection_with_the_header_as_additional_data` |
| M16 | labels use the tls13 prefix | `dtls13::record_number_encryption_with_aes_and_chacha20`, `dtls13::ciphertext_protection_with_the_header_as_additional_data` |
| M17 | aad: the length field is left out | `dtls13::ciphertext_protection_with_the_header_as_additional_data`, `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::per_epoch_replay_windows_and_invalid_record_handling` and 5 more |
| M18 | aad: the encrypted sequence number instead of the plain one | `dtls13::ciphertext_protection_with_the_header_as_additional_data`, `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::hostile_datagrams_never_panic_and_never_accept_a_modified_record` and 5 more |
| M19 | sender: record number encryption not applied | `dtls13::per_epoch_replay_windows_and_invalid_record_handling`, `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::ciphertext_protection_with_the_header_as_additional_data` and 5 more |
| M20 | receiver: a ciphertext under 16 octets is not refused | `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::record_number_encryption_with_aes_and_chacha20`, `dtls13::hostile_datagrams_never_panic_and_never_accept_a_modified_record` and 1 more |
| M21 | padding rule ignores the tag length | `dtls13::unified_header_and_plaintext_record_codec`, `dtls13::ciphertext_protection_with_the_header_as_additional_data`, `dtls13::record_number_encryption_with_aes_and_chacha20` |
| M22 | replay check before deprotection | `dtls13::per_epoch_replay_windows_and_invalid_record_handling`, `dtls13::aead_usage_limits_and_forgery_counters` |
| M23 | window marked before deprotection | `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::ciphertext_protection_with_the_header_as_additional_data`, `dtls13::per_epoch_replay_windows_and_invalid_record_handling` and 5 more |
| M24 | authentication failures are not counted | `dtls13::per_epoch_replay_windows_and_invalid_record_handling`, `dtls13::aead_usage_limits_and_forgery_counters` |
| M25 | close at the limit instead of past it | `dtls13::aead_usage_limits_and_forgery_counters` |
| M26 | key update signal one record late | `dtls13::aead_usage_limits_and_forgery_counters` |
| M27 | sender protects one record past the limit | `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::epoch_counter_and_record_number_reconstruction` |
| M28 | inner plaintext: `last_nonzero` returns the first non-zero octet, not the last (the masked scan of `secret-flow.md` R1 replaced the first version's `rposition`; this is the mutant of the final code) | `dtls13::ciphertext_protection_with_the_header_as_additional_data` and seven more of `tests/dtls13.rs` |
| M29 | inner plaintext: empty handshake accepted | `dtls13::ciphertext_protection_with_the_header_as_additional_data` |
| M30 | receiver: retire drops nothing | `dtls13::epoch_counter_and_record_number_reconstruction` |
| M31 | receiver: an epoch may repeat | `dtls13::epoch_counter_and_record_number_reconstruction` |
| M32 | sender: epoch above 2^48-1 installed | `dtls13::epoch_counter_and_record_number_reconstruction` |
| M33 | receiver: the epoch wraps | `dtls13::epoch_counter_and_record_number_reconstruction` |
| M34 | receiver: connection id not compared | `dtls13::unified_header_and_plaintext_record_codec` |
| M35 | receiver: epoch bits ignored | `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::per_epoch_replay_windows_and_invalid_record_handling`, `dtls13::epoch_counter_and_record_number_reconstruction` |
| M36 | receiver: no ciphertext length limit | `dtls13::ciphertext_protection_with_the_header_as_additional_data` |
| M37 | parser: S bit ignored | `dtls13::ciphertext_protection_with_the_header_as_additional_data`, `dtls13::hostile_datagrams_never_panic_and_never_accept_a_modified_record`, `dtls13::record_number_encryption_with_aes_and_chacha20` and 2 more |
| M38 | sender: caller padding dropped | `dtls13::record_number_encryption_with_aes_and_chacha20`, `dtls13::ciphertext_protection_with_the_header_as_additional_data` |
| M39 | keys: the IV is not wiped | `dtls13_keys::tests::the_iv_and_the_chacha_sn_key_are_wiped` (library test) |
| M40 | receiver: never closes | `dtls13::aead_usage_limits_and_forgery_counters` |
| M41 | forgery advice only at the limit | `dtls13::aead_usage_limits_and_forgery_counters` |
| M42 | parser: L bit inverted | `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::ciphertext_protection_with_the_header_as_additional_data`, `dtls13::unified_header_and_plaintext_record_codec` and 5 more |
| M43 | keys: the AES-GCM record limit off by one | `dtls13::aead_usage_limits_and_forgery_counters` |
| M44 | keys: the forgery limit is 2^35 | `dtls13::aead_usage_limits_and_forgery_counters` |
| M45 | replay: duplicates accepted | `dtls13::per_epoch_replay_windows_and_invalid_record_handling` |
| M46 | replay: window never updated | `dtls13::per_epoch_replay_windows_and_invalid_record_handling`, `dtls13::epoch_counter_and_record_number_reconstruction`, `dtls13::ciphertext_protection_with_the_header_as_additional_data` |
| M47 | replay: too-old records accepted | `dtls13::per_epoch_replay_windows_and_invalid_record_handling` |
| M48 | receiver: 16-bit sequence number read as 8 bits | `dtls13::ciphertext_protection_with_the_header_as_additional_data`, `dtls13::aead_usage_limits_and_forgery_counters`, `dtls13::per_epoch_replay_windows_and_invalid_record_handling` and 4 more |
| M49 | receiver: close_required never reported | `dtls13::aead_usage_limits_and_forgery_counters` |
| M50 | sender: usage limit not enforced for AES-GCM (limit at u64::MAX) | `dtls13::aead_usage_limits_and_forgery_counters` |


The unit tests `dtls13_keys::tests::last_nonzero_agrees_with_rposition`, `::the_iv_and_the_chacha_sn_key_are_wiped` and `::the_limits_are_the_published_figures` (library tests) kill M39, M43, M44, M50 and M28 as well. A first M28 mutated `rposition`, which the receiver no longer calls (R1: the scan is the masked one); the mutant above is its replacement.

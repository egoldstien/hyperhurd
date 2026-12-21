# TLS 1.3 server (test peer)

Branch `server13`. Module `src/tls13_server.rs` (`Signer`, `ServerConfig`, `ServerInputs`, `ServerHandshake` over
messages, `Server` over records). Tests: `tests/tls13_server.rs`. No third-party code, no `unsafe`.

## Decisions

* D3: `pub`, documented as a test peer, not hardened for internet exposure; the owner decides whether it becomes
  supported API.
* The crate parses no key file and no certificate: the caller supplies the chain octets and a `Signer`.
* D5: a pre_shared_key offer is ignored (full handshake) and early_data is never accepted; early data records are
  discarded by trial decryption up to a caller-set budget, then bad_record_mac.
* The server never negotiates below 1.3, so it sets no downgrade sentinel and refuses a caller random that ends in one.
* Suite by server order, group from a share the client sent else a HelloRetryRequest, signature scheme from the signer.

## Sources read

RFC 9846 (4.1, 4.2.1 to 4.2.4, 4.3.1 to 4.3.3, 4.3.7 to 4.3.9, 4.4.1, 4.5.1 to 4.5.3, 4.7.3, 5, 6, 7.1, Appendix A.2,
E.4), RFC 8448 sections 2, 3, 5, 7 (two errata read), RFC 7301 3.1 and 3.2, RFC 6066 3. The RSA private exponent of
RFC 8448 section 2 was transcribed by hand and is checked by `check_pair` and by reproducing the printed signature.

## Not read

RFC 9846 4.3.11 (pre_shared_key body: not parsed, the offer is ignored), 4.3.4 to 4.3.6 (CertificateRequest and
client authentication: not built), 4.4.2 (client certificate: not built). PSK resumption and 0-RTT acceptance are not
built; the loopback row stays open for PSK.

## Mutation table

Each mutation was applied to `src/tls13_server.rs`, the three test binaries run, then the source restored. All 48
were killed; none survived.

| # | Mutation | Tests failing | First failing test |
|---|---|---|---|
| 0 | finished compare always true | 2 | `a_bad_client_finished_over_records_is_decrypt_error_and_nothing_is_readable_after` |
| 1 | CV content client context | 9 | `alpn_and_server_name` |
| 2 | HRR transcript keeps CH1 | 5 | `compatibility_mode_change_cipher_spec_is_sent_once_after_the_first_message` |
| 3 | session id not echoed | 6 | `compatibility_mode_change_cipher_spec_is_sent_once_after_the_first_message` |
| 4 | no compat CCS in SH | 4 | `compatibility_mode_change_cipher_spec_is_sent_once_after_the_first_message` |
| 5 | CCS twice with retry | 1 | `hello_retry_request_message` |
| 6 | cookie not compared | 1 | `second_client_hello_checks` |
| 7 | sigalg compat unchecked | 1 | `client_hello_rules` |
| 8 | offers_13 unchecked | 2 | `client_hello_rules` |
| 9 | legacy_version unchecked | 1 | `client_hello_rules` |
| 10 | compression unchecked | 1 | `client_hello_rules` |
| 11 | missing ext wrong alert | 1 | `client_hello_rules` |
| 12 | duplicate extension accepted | 2 | `encrypted_extensions_checks` |
| 13 | share group not in supported_groups ok | 1 | `client_hello_rules` |
| 14 | duplicate share ok | 1 | `client_hello_rules` |
| 15 | early data never skipped | 1 | `early_data_records_are_skipped_by_trial_decryption` |
| 16 | early_data_offered false | 2 | `early_data_records_are_skipped_by_trial_decryption` |
| 17 | key update label | 2 | `key_update_and_close_over_records` |
| 18 | write/read keys swapped | 11 | `a_bad_client_finished_over_records_is_decrypt_error_and_nothing_is_readable_after` |
| 19 | second hello group unchecked | 1 | `second_client_hello_checks` |
| 20 | HRR random allowed | 1 | `configuration_is_validated` |
| 21 | downgrade sentinel allowed | 1 | `configuration_is_validated` |
| 22 | alpn client preference | 1 | `alpn_and_server_name` |
| 23 | alpn mismatch wrong alert | 1 | `alpn_and_server_name` |
| 24 | finished length unchecked | 1 | `client_finished_checks` |
| 25 | sni ack always | 1 | `alpn_and_server_name` |
| 26 | raw ext unsolicited | 1 | `unsolicited_extensions_are_not_sent` |
| 27 | CH accepted when connected | 1 | `messages_out_of_order_are_unexpected_message` |
| 28 | suite client order | 2 | `client_hello_rules` |
| 29 | always retry | 23 | `a_bad_client_finished_over_records_is_decrypt_error_and_nothing_is_readable_after` |
| 30 | skip budget ignored | 1 | `early_data_beyond_the_budget_is_bad_record_mac` |
| 31 | cookie in first hello ok | 1 | `client_hello_rules` |
| 32 | no retry cookie in HRR | 3 | `hello_retry_request_loopback` |
| 33 | random changed in CH2 ok | 1 | `second_client_hello_checks` |
| 34 | suites changed in CH2 ok | 1 | `second_client_hello_checks` |
| 35 | extension removed in CH2 ok | 1 | `second_client_hello_checks` |
| 36 | extension added in CH2 ok | 1 | `second_client_hello_checks` |
| 37 | early_data in CH2 ok | 1 | `second_client_hello_checks` |
| 38 | signature content not hashed after cert | 9 | `alpn_and_server_name` |
| 39 | app keys from wrong hash | 7 | `client_against_server_over_records` |
| 40 | resumption before client finished | 6 | `client_against_server_over_records` |
| 41 | one request at a time unchecked | 1 | `post_handshake_key_update_and_alerts` |
| 42 | update request flag ignored | 1 | `post_handshake_key_update_and_alerts` |
| 43 | key update value unchecked | 1 | `post_handshake_key_update_and_alerts` |
| 44 | close_notify before complete ok | 1 | `post_handshake_key_update_and_alerts` |
| 45 | sni allow list ignored | 1 | `alpn_and_server_name` |
| 46 | require sni ignored | 1 | `alpn_and_server_name` |
| 47 | signer error as is | 1 | `a_signer_that_fails_ends_the_handshake_with_internal_error` |

## PSK hellos without signature_algorithms (srvfix)

Read through `rfc_read`: RFC 9846 section 9.2 (current; `cite:` RFC 9846 §9.2 "Mandatory-to-Implement Extensions", lines 4552-4613:
a ClientHello without `pre_shared_key` MUST contain signature_algorithms and supported_groups; supported_groups and key_share go
together; a non-conforming hello is `missing_extension`) and section 4.3.3 (lines 1799-1967: clients that want certificate
authentication MUST send signature_algorithms; a server authenticating via a certificate without it MUST abort with
`missing_extension`). `Hello.sigalgs` is now `Option<Vec<u16>>`. The certificate-path check (`require_signature_algorithms`)
runs after the PSK decision: not before, so a valid ticket resumes whatever the hello's signature_algorithms say, and not for the
first hello of a retry (the second decides). A PSK that is not accepted (unknown key, resumption off, spent ledger entry, no
psk_dhe_ke) with no signature_algorithms is `missing_extension`.

Mutations: `parse_hello` requiring sig/groups unconditionally again fails the positive half; `require_signature_algorithms`
accepting an absent extension fails the refusal half (`key 10 resume true`, a ticket the server cannot open).

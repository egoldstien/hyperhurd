# Mutation record: the TLS 1.3 extensions of M12

One mutant at a time, each applied to the source file named, the named test binaries run with a 120 s cap, the file restored (`git diff` read).
A row says what was broken and which test killed it. Run with `cargo test --test tls13_server --test compliance_rfc9846`.

## B10: required server name, `unrecognized_name`, credential selection (`src/tls13_server.rs`)

| Mutant | Killed by |
|---|---|
| `require_server_name` ignored | `compliance_rfc9846::server_cannot_require_server_name` |
| `UnrecognizedNamePolicy::Continue` behaves as `Abort` | `compliance_rfc9846::server_cannot_require_server_name` |
| the name is acknowledged although the selector said it was not used | `tls13_server::an_unrecognised_name_aborts_or_continues_without_an_acknowledgement`, `tls13_server::a_caller_hook_chooses_the_credential_and_its_failures_are_fatal` |
| `NameSelector` ignores the schemes the client offered | `tls13_server::the_selector_honours_the_offered_signature_schemes` |
| the `*.` wildcard matches an empty label | `tls13_server::a_wildcard_name_serves_one_label_only` |
| the selector is asked at every ClientHello | `tls13_server::the_selector_is_asked_once_across_a_hello_retry_request`, `tls13_server::a_caller_hook_chooses_the_credential_and_its_failures_are_fatal` |
| the index the selector returns is not range-checked | `tls13_server::a_caller_hook_chooses_the_credential_and_its_failures_are_fatal` |
| the Certificate message always sends credential 0 | `tls13_server::the_selector_picks_the_chain_by_server_name` and two more |
| the name pool ignores the name | `tls13_server::the_selector_honours_the_offered_signature_schemes`, `tls13_server::the_selector_picks_the_chain_by_server_name` and one more |
| a name nobody serves does not abort in the selector under `Abort` | `tls13_server::a_wildcard_name_serves_one_label_only`, `tls13_server::an_unrecognised_name_aborts_or_continues_without_an_acknowledgement` |
| a catch-all credential is not used for a name | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` (and the catch-all tests) |
| the catch-all credential acknowledges nothing | `tls13_server::a_credential_without_names_is_the_catch_all` |

## B6: `signature_algorithms_cert` (`src/tls13.rs`, `src/tls13_server.rs`, `src/auth.rs`)

Run with `cargo test --test tls13_server --test compliance_rfc9846 --test client_auth`.

| Mutant | Killed by |
|---|---|
| the client never sends the extension | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| the client sends it even when the two lists are equal | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| the client does not check its certificate list (obsolete scheme, SHA-1 order, empty) | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| the server ignores the client's extension | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| `chain_fit` does not refuse a SHA-1 chain | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` (and the server case e) |
| `chain_fit` takes one accepted scheme for all (`any` for `all`) | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` (a chain of two schemes) |
| `chain_fit` treats an unstated chain as a fallback | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` |
| the server has no fallback chain | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| a malformed `signature_algorithms_cert` is tolerated by the server | `compliance_rfc9846::signature_algorithms_cert_is_not_interpreted` |
| the client ignores its credentials' `chain_signature_schemes` | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` |
| the client reads a CertificateRequest's list as `signature_algorithms` | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` |
| the client has no fallback chain | `client_auth::tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials` |
| the facade does not add the `SignatureAlgorithmsCert` entry to its extension list | `tls_facade::the_facade_sends_signature_algorithms_cert_only_when_the_lists_differ` |

## B8: certificate status (`src/tls13.rs`, `src/tls13_server.rs`, `src/auth.rs`, `src/tls13_client.rs`)

Run with `cargo test --test compliance_rfc9846 --test review13 --test tls13_server`.

| Mutant | Killed by |
|---|---|
| the client's `status_request` body is wrong (one octet short) | `compliance_rfc9846::certificate_status_not_implemented` |
| the server staples to a client that did not ask | `compliance_rfc9846::certificate_status_not_implemented` |
| the server staples on the second entry instead of the first | `compliance_rfc9846::certificate_status_not_implemented` |
| the server writes the wrong status type | `compliance_rfc9846::certificate_status_not_implemented` |
| the server accepts a request with an empty ResponderID | `compliance_rfc9846::certificate_status_not_implemented` |
| the client does not call `on_certificate_status` | `compliance_rfc9846::certificate_status_not_implemented`, `review13::client_certificate_status_rules` |
| the client sends `bad_certificate` for a refusal instead of the Authenticator's alert | `compliance_rfc9846::certificate_status_not_implemented` |
| the client accepts an empty OCSPResponse | `review13::client_certificate_status_rules` |
| the client accepts a status type other than ocsp | `review13::client_certificate_status_rules` |
| the client ignores trailing octets after the response | `review13::client_certificate_status_rules` |
| the client reports the event before the Authenticator has accepted | `review13::client_certificate_status_rules` is not enough: `compliance_rfc9846::certificate_status_not_implemented` (the refusal case has no event) |
| the credential's OCSP length is not validated | `compliance_rfc9846::certificate_status_not_implemented` |

## B5: raw public keys and certificate types (`src/tls13.rs`, `src/tls13_server.rs`, `src/auth.rs`, `src/tls.rs`)

Run with `cargo test --test compliance_rfc9846 --test review13 --test tls13_server --test tls_facade`.

| Mutant | Killed by |
|---|---|
| the client sends an X.509-only list instead of omitting it | `compliance_rfc9846::raw_public_key_not_implemented` |
| the client writes the same type for every list entry | `compliance_rfc9846::raw_public_key_not_implemented` |
| the client accepts an answer it did not offer | `review13::client_certificate_type_rules` |
| the client reads the first octet of an answer longer than one | `review13::client_certificate_type_rules` |
| the client accepts two entries for a raw key | `review13::client_certificate_type_rules` |
| the client judges a raw key with `authenticate_server` | `compliance_rfc9846::raw_public_key_not_implemented` |
| the server ignores the client's order of preference | `compliance_rfc9846::raw_public_key_not_implemented` |
| the server does not answer `server_certificate_type` | `compliance_rfc9846::raw_public_key_not_implemented` |
| the server sends the chain where a raw key was chosen | `compliance_rfc9846::raw_public_key_not_implemented` |
| the server answers `client_certificate_type` without asking for a certificate | `compliance_rfc9846::raw_public_key_not_implemented` |
| no client type in common is not fatal | `compliance_rfc9846::raw_public_key_not_implemented` |
| the server judges a raw client key with `authenticate_client` | `compliance_rfc9846::raw_public_key_not_implemented` |
| the server accepts two entries for a raw client key | `tls13_server::a_client_certificate_with_two_entries_is_illegal_when_a_raw_key_was_negotiated` |
| a `ServerExtension::Raw` of type 19 or 20 is accepted beside the engine's own answer | `compliance_rfc9846::raw_public_key_not_implemented` |
| the selector ignores the types a credential can send | `compliance_rfc9846::raw_public_key_not_implemented` |
| the facade drops the two certificate type entries | `tls_facade::the_facade_offers_certificate_types_only_when_configured` |
| a client credential without a key is used for a raw key | `compliance_rfc9846::raw_public_key_not_implemented` |
| an empty raw key is accepted at construction | `compliance_rfc9846::raw_public_key_not_implemented` |

The first run of this table left two survivors (the Raw-extension refusal and the selector's type filter); each got a test case (the
construction check and a server with the chain-only credential listed first) and was killed on the rerun.

## B9: the combined server (`src/tls.rs`, `src/tls12_server.rs`)

Run with `cargo test --test compliance_rfc9846`; the test is `combined_server_negotiation_not_implemented`.

| Mutant | Killed |
|---|---|
| TLS 1.3 is never chosen from `supported_versions` | yes |
| no `supported_versions`: any `legacy_version` of 0x0303 or later is TLS 1.2 | yes (0x0304 and 0x0305) |
| no `supported_versions`: any `legacy_version` of 0x0301 or later is TLS 1.2 | yes (0x0302 and 0x0301) |
| no `supported_versions` and a `legacy_version` other than 0x0303: TLS 1.2 anyway | yes |
| TLS 1.2 chosen whether or not the list holds 0x0303 | yes |
| an unreadable hello goes to the TLS 1.2 engine | yes |
| a first record of any type is read as a ClientHello | yes |
| a first message of any type is read as a ClientHello | **equivalent**: the engines give the same alert (`unexpected_message`) for a first message that is not a ClientHello, so the check in `decide_engine` is defence in depth and no test can tell it from its absence |
| the length of the first ClientHello is not bounded | yes |
| only the first record is read | yes (the hello split over two records) |
| the TLS 1.2 side is not told that TLS 1.3 exists | yes (the sentinel) |
| the buffered octets are not replayed into the chosen engine | yes |
| a failed random source is ignored | yes |
| a refusal sends no alert | yes |
| the TLS 1.2 engine does not require `server_name` | yes |
| the TLS 1.2 engine judges `legacy_version` although `supported_versions` is present | yes |
| `ServerTls13::new` drops the names of the configuration | yes |
| a refusal does not end the connection | yes |

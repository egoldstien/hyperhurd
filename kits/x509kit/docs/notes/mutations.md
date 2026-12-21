# Mutation checks

Each mutant was applied alone to the committed source (own `CARGO_TARGET_DIR` under `D:/temp`, 120 s cap per run), the test
binary named in the table was run, and the file was restored (`git checkout` / rewrite). "Killed" means a test failed; the
failing test is named. Run on 2026-12-04.

| Mutant | Killed by |
|---|---|
| days-from-civil era length 146,097 -> 146,096 | `time::utc_time_century_pivot_is_50`, `the_profile_alternative...` |
| calendar-day check disabled | `time::days_that_do_not_exist_are_refused` |
| validity `contains` lower bound exclusive | `time::validity_contains_is_inclusive_at_both_ends` |
| GeneralizedTime boundary `>=` 2050 -> `>` | `time::the_profile_alternative...` |
| `setof_greater` comparison inverted | `names::set_of_order...`, `openssl_multi_valued_rdns...` |
| `accept_unordered_set_of` ignored | `names::set_of_order_is_strict_by_default...` |
| empty issuer allowed | `names::issuer_must_not_be_empty_subject_may_be` |
| encoded v1 accepted without the flag; unknown version without the flag | `reader::version_encoded_default_and_unknown_are_refused_strict` (and `version_policy...`) |
| unique identifiers allowed in v1; extensions allowed in v2 | `reader::fields_after_the_version_follow_the_version` (each) |
| inner/outer signature algorithm equality skipped | `reader::signature_algorithm_identifiers_are_typed_and_must_match` |
| duplicate extension check disabled; extension cap raised | `reader::duplicate_empty_and_excess_extensions_are_refused` (each) |
| encoded-default `critical` accepted without the flag; BOOLEAN tag form changed | `reader::encoded_default_critical...` (and the fixtures test) |
| extension value checked under unlimited depth instead of the policy | `robustness::depth_bombs...` |
| keyUsage with no bit accepted; AKI pairing skipped; encoded minimum 0 accepted; encoded cA FALSE accepted; empty name constraints accepted | the matching `extensions::` test (each) |
| iPAddress lengths widened (name and constraint) | `extensions::general_names...`, `name_constraints_structure` |
| directoryName tag `[4]` primitive instead of constructed; empty GeneralNames accepted | `extensions::general_names...` |
| RFC 4514: leading `#` unescaped; trailing space unescaped; DEL unescaped; RDN order not reversed; `+` as `,`; OU as O | `names::rfc_4514_...` (each) |
| table arc `id-ce-keyUsage` 15 -> 16; secp384r1 34 -> 35; ecdsa-with-SHA512 4 -> 3 | `oids::...`, `reader::openssl_fixtures...`, `oids::every_entry_matches_the_captured_openssl_name` |
| EC curve accepted from a non-OID tag | `reader::key_kinds...` (**survived first**: the test used `NULL`, whose empty contents fail to decode anyway; a test with an OCTET STRING holding valid arcs was added and kills it) |
| `parameters` extra component check skipped | `reader::signature_algorithm_identifiers...` |
| matrix: forward dependency; renamed test; ignore removed; SHA-1 constant; unknown status | `roadmap_rows::...` (each) |
| CI berkit `path:` removed; `#![no_std]` removed; registry dependency added; clippy msrv 1.84; `alloc` use in `src` | `nostd::...` (each) |
| RFC misspelt in sources; note renamed in layout | `docs_sync::...` |
| renderer table index out of range at 256; extension cap removed; render skip(0) | `robustness::many_names...`, `names::rfc_4514_elides...` |

Survivors: `Utc` boundary `<` 2050 -> `<=` (equivalent: UTCTime cannot name 2050-01-01T00:00:00Z); an out-of-bounds index in the
`setof_greater` padding branch (unreachable for well-formed elements, since different lengths differ at the length octet
before any padding matters); one mutant that changed nothing. The sweeps in `tests/robustness.rs` fail on a panic in the
renderer (shown above) but did not find an unreachable branch.

Not mutated: berkit (not this repository), and `derived_id` pins beyond the SHA-1 constant.

## Key accessors, stand-alone SPKI reader and RFC 4514 escaper (2026-12-04)

33 mutants, one at a time, each applied once and reverted (`CARGO_TARGET_DIR=D:/temp/x509req-mut-target`, 120 s cap, harness
`D:/temp/x509req-mut/run.py`, outside the repository); every one was killed by a test of `tests/keys.rs` or `tests/escape.rs`
(some also by `names::` or `algorithms::`), none survived, none timed out:

| Mutant | Killed by |
|---|---|
| RSA NULL parameter check removed; RSA or EC algorithm check removed | `keys::rsa_refuses_parameters_other_than_null...`, `ec_refuses_parameters...` |
| zero accepted; negative accepted (separately) | `keys::rsa_key_bits_are_one_minimal_sequence...` |
| magnitude strips a lone zero; exponent magnitude taken from the modulus | `keys::rsa_magnitudes_drop_exactly_one_pad_octet` |
| unused bits allowed; empty key allowed | `keys::ec_point_form...`, `rsa_key_bits...` |
| hybrid `06`/`07` accepted; `03` refused; compressed and uncompressed swapped | `keys::ec_point_form...`, `ec_keys_equal...`, `rfc_7468_figure_15...` |
| secp384r1 mapped to secp256r1; secp521r1 left unknown | `keys::ec_curves_are_named...`, `the_curve_enum_covers...` |
| EC parameter tag unchecked; RSA key not checked as SEQUENCE; INTEGER tag unchecked; extra integer allowed | the matching `keys::` refusal test |
| error offset base dropped; `offset_in` always 0; absent-parameter offset changed | `keys::rsa_error_offsets...`, `ec_refuses_parameters...` |
| trailing octets accepted by `decode`; policy limits ignored by `decode_with` | `keys::a_stand_alone_spki_decodes_exactly...`, `..._refuses_what_is_not...` |
| escaper: C1 range removed; hex in lower case; `#` rule at the end; `+` or `;` unescaped; leading or trailing space unescaped; NUL unescaped; C1 as one octet; write error ignored | `escape::` tests (and `names::rfc_4514_escapes...` for the older rules) |

## Algorithms, curves, PSS, DSA and raw keys (2026-12-04)

54 mutant runs, one at a time, each applied once and reverted (`CARGO_TARGET_DIR=D:/temp/algs-mut-target`, 120 s cap, harness
`D:/temp/algs-mut/run.py`, outside the repository; tests run: `algorithms`, `keys`, `reader`). 49 in the first pass: 45 killed,
3 survived (an ML-DSA-65 length changed when only ML-DSA-44 was tested; the DSA accessor's algorithm check removed when no test
called it on a non-DSA key; the Ed448 `fixed_curve` string changed when the test asserted only `is_some`), and one (the SHAKE256
digest length changed together with SHA-512's) was killed only through SHA-512. Each weakness got a test (ML-DSA-65 and -87 in the
raw-key loop, `dsa_public_key` on an RSA certificate, an exact `fixed_curve`, SHAKE lengths asserted alone) and the five mutants
were re-run: all killed. No survivors, no timeouts.

| Mutant | Killed by |
|---|---|
| secp192r1 arc changed; sect233k1 arc equal to sect233r1; sect233k1 field bits 232; sect571r1 named as 571k1; curve fallthrough in `Curve::from_oid` disabled | `algorithms::ec_parameters_and_point`, `every_named_curve_matches_an_openssl_certificate`, `algorithm_object_identifiers_round_trip_through_berkits_encoder` |
| uncompressed or compressed point length formula changed; length comparison `==` to `<=` | `ec_parameters_and_point` (and the OpenSSL curves) |
| SHA-512/224 or MD5 arc changed; SHA-224 or SHAKE256 or SHA-512 digest length changed; SHA-512/256 removed from the PSS set | `rsassa_pss_and_signature_parameter_rules`, `dsa_and_legacy_algorithms`, `algorithm_object_identifiers...` |
| `Absent` rule accepts `NULL`; `NullOrAbsent` refuses absent; `PssPresent` accepts absent; `NullRequired` accepts anything | `signature_parameter_rules_per_algorithm` |
| MD5 with RSA or ecdsa-with-SHA1 or Ed448 rule loosened; MD2 hash rule loosened | `signature_parameter_rules_per_algorithm`, `dsa_and_legacy_algorithms` |
| PSS default salt 32; default trailer 0; trailer check against 2; MGF `Other` allowed; hash check disabled | `rsassa_pss_and_signature_parameter_rules` (and the OpenSSL PSS certificates) |
| `satisfies_key`: salt direction reversed; trailer comparison dropped; hash comparison inverted | `rsassa_pss_and_signature_parameter_rules`, `openssl_certificates_match_the_signature_view` |
| explicit-tag flag flipped to primitive; extra component accepted; MGF1 without a hash accepted; advisory comparisons inverted | `rsassa_pss_and_signature_parameter_rules`, `signature_parameter_rules_per_algorithm` |
| raw key length `!=` to `<`; parameters check removed; Ed448 57 to 56; X448 56 to 57; ML-DSA-65 1952 to 1953; X25519 mapped to Ed25519 | `edwards_and_montgomery_key_rules` |
| DSA extra `Dss-Parms` integer accepted; DSA algorithm check removed; RSASSA-PSS key algorithm check removed | `dsa_and_legacy_algorithms`, `openssl_certificates_match_the_signature_view` |
| ECDSA-SHA384 mapped to SHA-512; SHAKE PSS padding dropped; DSA key type mapped to RSA; Ed448 curve string changed; error offset forced to 0 | `signature_view_gives_hash_key_type_padding`, `dsa_and_legacy_algorithms`, `signature_parameter_rules_per_algorithm` |
| `rsa_key_bits` split in `keys.rs` replaced by an error | `algorithms::rsa_public_key_decoder`, `openssl_certificates_match_the_signature_view` |

Not mutated: `Display` formatting beyond the names asserted, `PssParams::decode` offsets inside the explicit tags (one offset
assertion covers the hash parameter case only).
## CRL reader (2026-12-04)

34 mutants, one at a time, each applied alone to `src/crl.rs` or `src/ext.rs` and reverted (`CARGO_TARGET_DIR=D:/temp/x509kit-crl-mut-target`, 120 s cap, `cargo test --test crl`, harness `D:/temp/x509kit-crl-mut/run.py`, outside the repository). The first run left one survivor and two mutants whose patterns did not apply (a CRLF source line, a stale pattern); the survivor got a new assertion in `crl_extensions`, the two were re-run with corrected patterns. Every mutant is killed; none survives, one (iterator that never advances) was killed by timeout.

| Mutant | Killed by |
|---|---|
| version 2 also accepted as 3; entry extensions, or `crlExtensions`, allowed without a version; entry version rule bypassed in `revoked_list` | `crl::tbs_cert_list_reader` |
| empty `revokedCertificates` accepted; empty issuer accepted; signature algorithm equality unchecked | `crl::tbs_cert_list_reader` |
| entry extension cap (`MAX_ENTRY_EXTENSIONS`) removed; bare entry extension list not checked (duplicates, empty) | `crl::revoked_entries_iterate_lazily_and_work_is_bounded` |
| conflict rule `> 1` -> `> 2`; encoded default boolean accepted; user-certs flag read with the CA tag; `onlySomeReasons` not a named bit list; relative-name tag changed; `isEmptyScope` ignoring `indirectCRL` | `crl::crl_extensions` (the tag swap also `crl_fixtures_and_oracles`) |
| value 7 accepted as a reason; 9 mapped to the wrong reason; invalidity date accepted as any `Time` | `crl::crl_entry_extensions` |
| ENUMERATED tag 10 -> 2 | `crl_entry_extensions`, `crl_fixtures_and_oracles`, `tbs_cert_list_reader`, `revoked_entries...` |
| negative CRL number accepted; profile length 20 -> 21 and -> 19; `to_u64` length 8 -> 9 | `crl::crl_extensions` |
| an unparsed extension with the asked identifier reads as absent (fail-open) | `crl_extensions`, `revoked_entries...`, `crl_nesting_bombs...` |
| arcs of cRLNumber (20 -> 21), freshestCRL (46 -> 47), holdInstructionCode (23 -> 24), invalidityDate (24 -> 25) | `crl_fixtures_and_oracles` and the constant asserts |
| `RevokedCertificates::is_empty` inverted | `tbs_cert_list_reader`, `revoked_entries...`, `crl_fixtures_and_oracles` |
| delta indicator dispatched as a CRL number; freshestCRL not dispatched | `crl::crl_extensions` |
| revoked-entry iterator does not advance | timeout (120 s) |

Not mutated: the hostile sweeps' own bounds (they assert that nothing panics, which no single mutant of the readers exercises except a panic introduced on purpose), `src/error.rs` text, berkit.

## M4 extensions (2026-12-05)

36 mutants of `src/extvals_more.rs`, `src/ext.rs` and `src/oids.rs`, one at a time (`CARGO_TARGET_DIR=D:/temp/x509kit-ext-mut/target`, 120 s cap, harness
`D:/temp/x509kit-ext-mut/run.py`, outside the repository), run against `ext_more`, `ext_more_hostile`, `oids` and `extensions`. Every one was
killed. Two survived the first pass and each got a test: IA5 alphabet replaced by the VisibleString one (a tab in an IA5String is now
tested) and a third component allowed in `noticeRef` (now tested); one mutant did not compile and was rewritten.

| Mutant | Killed by |
|---|---|
| mapping pair accepts a third component; empty list accepted | `ext_more::policy_mappings_structure` |
| policyConstraints: empty accepted; `[1]` tag changed; out-of-range integer read as 0 | `ext_more::policy_constraints_and_inhibit_any_policy` |
| privateKeyUsagePeriod: calendar check off; 86,400 changed; nothing-present accepted | `ext_more::private_key_usage_period_...` |
| subjectDirectoryAttributes: SET tag unchecked; set order unchecked; empty value set accepted | `ext_more::private_key_usage_period_...` |
| noRevAvail: tag unchecked; contents unchecked; `is_unsigned` ignores parameters | `ext_more::no_rev_avail_and_unsigned_algorithm` |
| DisplayText: UTF8 and BMP counted in octets; limit 201; Visible/IA5 alphabets swapped; empty accepted; noticeRef extra component; number tag unchecked; extra after text; CPS alphabet unchecked | `ext_more::policy_qualifiers_cps_and_user_notice` |
| mailbox: BOM allowed; empty allowed; wrong identifier; `a_labels` case-sensitive or prefix 3 | `ext_more::internationalized_names_...` |
| dispatch: freshestCRL arc wrong; subjectInfoAccess reads wrong bytes; policyMappings unreachable | `ext_more::subject_info_access_...`, `policy_mappings_structure`, `extensions::unknown_and_not_yet_decoded_...` |
| table arcs: noRevAvail 56 to 55; id-alg-unsigned 36 to 35; SmtpUTF8Mailbox 9 to 8; id-rdna-unsigned 25 to 24 | `oids::every_entry_matches_the_captured_openssl_name` and the `ext_more` test of each |

Not mutated: the sweeps of `ext_more_hostile` (they fail on a panic, which none of these mutants introduces).

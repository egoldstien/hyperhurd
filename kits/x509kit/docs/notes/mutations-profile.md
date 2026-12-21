# Mutation checks of the profile lint and the wide arc rendering

2026-12-04. One mutant at a time on the committed source (own `CARGO_TARGET_DIR` under `D:/temp`, 120 s cap per run,
the scripts and results kept outside the repository); the test binaries named were run and the file was restored byte for
byte afterwards. "Killed" means a test failed. Run against `src/profile.rs` with `cargo test --test profile` (all of
`tests/profile.rs`), and against `src/display.rs` with `names_more`, `names` and `oids`.

## `src/profile.rs` (75 mutants)

| Mutant | Killed by |
|---|---|
| serial `> 20` to `>= 20`, to `> 21` | `profile::serial_numbers_are_positive_and_at_most_20_octets` |
| serial sign test inverted; zero literal changed; `negative \|\| zero` to `&&` | `serial_numbers...` (the first two also fail most others, since every certificate has serial 1) |
| unique identifiers `\|\|` to `&&` | `unique_identifiers_are_reported_either_way` |
| validity `\|\|` to `&&`; notBefore negation dropped | `validity_dates_use_the_alternative_the_profile_names` (the second fails every certificate) |
| signature parameters `is_err` to `is_ok` | `signature_algorithm_parameters_follow_the_algorithm` and most others |
| legacy types: Teletex, BMP or Universal dropped; issuer and subject swapped | `legacy_string_types_are_reported_in_the_subject_and_the_issuer` |
| criticality comparison inverted; the oid test dropped | `criticality_of_the_fixed_extensions` and most others |
| each of the 11 rows of the criticality table flipped (required value) | `criticality_of_the_fixed_extensions` (the first two rows also `key_identifiers...`) |
| unparsed extension not reported; decode error not reported | `an_extension_that_does_not_decode_is_a_finding...` |
| EKU: guard inverted; purpose changed; `any` to `all` | `a_critical_ext_key_usage_with_any_extended_key_usage_is_advised_against` |
| CA subject `&&` to `\|\|` | `a_certificate_authority_has_a_name` and others |
| basicConstraints critical: `ca` dropped, `!critical` flipped, `ku.is_none()` dropped, `key_cert_sign` dropped, `\|\|` to `&&` | `basic_constraints_of_a_signing_ca_must_be_critical` (**`ca` dropped survived first**: no case had a non-CA basicConstraints without keyUsage; two cases added, it is killed) |
| keyCertSign without cA `&&` to `\|\|`; the bit changed to cRLSign | `key_cert_sign_needs_ca`, `path_len_constraint...` |
| pathLen: `!ca` flipped; keyCertSign test flipped; `is_some` to `is_none` | `path_len_constraint_needs_ca_and_key_cert_sign` |
| CA without keyUsage `&&` to `\|\|`; key usage critical flag flipped | `key_usage_is_required_of_a_ca_and_advised_critical` and others |
| SKI test removed; CA and end entity swapped | `key_identifiers_are_present_where_the_profile_asks`, `criticality_of_the_fixed_extensions` |
| self-issued `==` to `!=`; AKI missing `&&` to `\|\|`; `is_none` to `is_some` | `key_identifiers_are_present...`, `clean_certificates_have_no_finding` |
| alt name: no-SAN guard flipped; critical tests flipped (both); `&&` to `\|\|` | `an_empty_subject_needs_a_critical_subject_alt_name` |
| alt name: empty rfc822, dNSName, URI dropped; space changed to two spaces | `alt_name_entries_must_not_be_empty` |
| `Findings`: bit shift direction; `count_ones` to `leading_zeros`; `contains` and `is_empty` inverted; iterator filter inverted; `insert` `\|=` to `&=` | `the_catalogue_is_consistent` and most others |
| noRevAvail: guard inverted; CA test flipped; OCSP method changed; the two `\|\|` to `&&`; the criticality row flipped; AIA decoded as subjectInfoAccess | `no_rev_avail_excludes_cas_and_revocation_pointers` (the row also `criticality_of_the_fixed_extensions`) |
| MUST and SHOULD swapped for `AltNameCriticalWithSubject`, `LegacyStringInIssuer`, `SerialTooLong`, `MissingAuthorityKeyIdentifier` | `the_catalogue_is_consistent` (the list of SHOULD findings) |

Not run: removing `self.next += 1` in the iterator, which loops forever (it would be killed by the cap, and a hung test
process was not worth leaving behind). The anchors and descriptions are text; a test checks only their shape.

## `src/display.rs`, `write_wide_arc` (21 mutants)

| Mutant | Killed by |
|---|---|
| bound `>` to `>=`, to `> MAX + 1`; `MAX_ARC_OCTETS` 1024 to 1023; 240 limbs to 239 | `names_more::the_widest_convertible_arc_and_the_placeholder_beyond_it` (and `every_length_to_the_bound...`) |
| Horner `* 128` to `* 127`; octet mask `0x7f` to `0x3f`; limb remainder; limb carry divisor | `names::rfc_4514_object_identifier_with_a_huge_arc_does_not_panic`, `names_more::rfc_4514_arcs_above_128_bits` |
| carry test `> 0` to `>= 0` | `rfc_4514_arcs_above_128_bits`, `every_length_to_the_bound...` |
| borrow: `>=` to `>`; wrap off by one; not propagated | `wide_second_arcs_under_arc_two_subtract_eighty` (the 45 nines) |
| bias never; bias on index 2; bias 40 | `wide_second_arcs_under_arc_two_subtract_eighty` |
| limb padding `09` to `08`; limbs printed least significant first; zero-limb strip removed | `every_length_to_the_bound...`, `rfc_4514_object_identifier_with_a_huge_arc_does_not_panic`, `wide_second_arcs...` |
| fallback condition inverted | `names::rfc_4514_object_identifier_with_a_huge_arc_does_not_panic` |

Survivors, both equivalent. The `used == 0` branch (a zero value) is unreachable: the wide path is taken only for a value
above 128 bits. Narrowing the direct path from `to_u128` to `to_u64` changes nothing visible, because the wide path is exact
for every value and prints the same digits.

# Mutation checks of the size and named-bit-list findings and of the Latin-1 Teletex rendering

2026-12-05. One mutant at a time on the committed source of the branch (own `CARGO_TARGET_DIR` under `D:/temp`, a 120 s cap per
run, the driver script and the results kept outside the repository); the file was restored byte for byte after each mutant
(compared with the saved copy) and the run began only from a green baseline. "Killed" means a test failed. Run against
`src/profile.rs` with `cargo test --test profile` (all of `tests/profile.rs`, 24 tests), against `src/display.rs` with
`cargo test --test names`, and against the CI note and workflow with `cargo test --test oracles_more msrv`.

## `src/profile.rs`: the `SIZES` table and `sizes` (52 mutants)

| Mutant | Killed by |
|---|---|
| Each of the 14 rows of `SIZES` with its maximum changed by +1 and by -1 (28 mutants: name, surname, givenName, initials, generationQualifier, commonName, localityName, stateOrProvinceName, organizationName, organizationalUnitName, title, serialNumber, pseudonym, emailAddress) | `profile::name_attributes_keep_to_the_size_constraints_of_appendix_a` (the commonName and organizationName `+1` also `a_size_finding_is_one_bit...`) |
| countryName: minimum 2 to 1; maximum 2 to 3 | `name_attributes_keep_to_the_size_constraints...` |
| a row's finding swapped (title to commonName, serialNumber to title) | `name_attributes_keep_to_the_size_constraints...` |
| UTF-8 counted in octets (`chars().count()` to `len()`) | `sizes_are_counted_in_characters_by_string_type` |
| Printable and IA5 counted twice; NumericString not measured; IA5String not measured | `name_attributes_keep...`, `sizes_are_counted...` |
| BMPString divisor 2 to 1; whole-character test flipped; UniversalString divisor 4 to 2; whole-character test flipped | `sizes_are_counted...` |
| empty TeletexString not reported; non-empty TeletexString counted by octets | `sizes_are_counted...` |
| `length < min \|\| length > max`: `\|\|` to `&&`; `<` to `<=`; `>` to `>=`; lower end dropped; upper end dropped | `name_attributes_keep...`, `sizes_are_counted...`, `a_size_finding_is_one_bit...` (`<=` also `legacy_string_types...`) |
| subject not measured; issuer not measured | `name_attributes_keep...`, `sizes_are_counted...` (the subject one also `a_size_finding_is_one_bit...`) |
| attribute type match ignored (the first row always); alphabet-breaking value counted as empty | `name_attributes_keep...`, `sizes_are_counted...`, `a_size_finding_is_one_bit...` (the second also `legacy_string_types...`) |
| MUST changed to SHOULD for `SizeName` | `the_catalogue_is_consistent`, `a_size_finding_is_one_bit...` |

## `src/profile.rs`: the named bit lists (22 mutants)

| Mutant | Killed by |
|---|---|
| `named_bit_list_len(..) < bit_len` to `>`; BER instead of DER; named-list flag set (the decode then fails first); the bit length replaced by the data octets times 8 | `profile::a_named_bit_list_keeps_no_trailing_zero_bit` and others (the first and third also `an_extension_that_does_not_decode...`) |
| keyUsage: tag test constructed instead of primitive; tag test dropped (**survived first**: the not-a-bit-string case had contents that were minimal as a bit string; replaced by contents `00 80 00`, killed); the whole check replaced by false | `a_named_bit_list_keeps_no_trailing_zero_bit` |
| reasons: tag 1 to 0 and to 2; primitive to constructed; inner `any` to `all`; outer `any` to `all`; only the first point; the list-is-a-SEQUENCE test inverted | `a_named_bit_list_keeps_no_trailing_zero_bit` (outer `all` also `criticality_of_the_fixed_extensions`, `no_rev_avail_excludes_cas...`) |
| reasons: the SEQUENCE filter on the list elements dropped (**survived first**: no element that was not a SEQUENCE held a non-minimal `[1]`; a SET is now in the test, killed) | `a_named_bit_list_keeps_no_trailing_zero_bit` |
| hook: keyUsage object identifier test dropped (**survived first**: no other extension held a non-minimal bit string; an unknown extension is now in the test, killed); keyUsage hook sets the other finding; cRLDistributionPoints `\|\|` freshestCRL to `&&`, to cRLDistributionPoints only, to freshestCRL only; reasons hook sets the other finding | `a_named_bit_list_keeps_no_trailing_zero_bit` (the keyUsage swap also `an_extension_that_does_not_decode...`) |
| MUST changed to SHOULD for `KeyUsageNotMinimal` | `the_catalogue_is_consistent`, `a_named_bit_list_keeps_no_trailing_zero_bit` |

No survivor remains. The three that survived first are marked above, each with the case that killed it.

## `src/display.rs`: the opt-in Latin-1 Teletex rendering (10 mutants)

| Mutant | Killed by |
|---|---|
| the default `Display for Rfc4514` uses `Latin1` | `names::teletex_display_defaults_to_hex_and_latin1_is_opt_in` and two others |
| `with_teletex` drops the mode | `names::teletex_display_defaults_to_hex_and_latin1_is_opt_in`, `latin1_teletex_is_escaped...` |
| the `Latin1` guard inverted; the guard removed (Latin-1 in both modes) | all three new tests and `rfc_4514_prints_other_string_types_and_unprintable_values_without_failing` |
| octet plus one; high bit masked | `latin1_teletex_is_escaped...`, `teletex_display_defaults...` |
| the value written without the escaper | `names::latin1_teletex_is_escaped_like_any_other_string` |
| the mode not passed on to `write_rdn`; not passed on to `write_attribute` | all three new tests |
| an attribute type without a short name reaches the value arm in Latin-1 | `names::the_teletex_mode_changes_nothing_but_teletex_values_of_listed_types` |

## `docs/notes/ci.md` and `.github/workflows/ci.yml` (the CI row, 9 mutants)

`oracles_more::msrv_and_no_std_runs_in_ci` against the workflow and the note with one fact changed at a time: the MSRV
toolchain 1.85 to 1.84; the second `no_std` target dropped; the `no_std` job renamed; the `no_std` build command changed to
`cargo check`; the run id and the commit changed; the `msrv` job and the second `no_std` job recorded as not successful;
the conclusion changed. All 9 killed by that test.

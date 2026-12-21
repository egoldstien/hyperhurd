# Mutation check of the command line (2026-12-05)

One mutant at a time, applied to `crates/berkit-cli/src`, the edit confirmed by reading the file back, `cargo test -p
berkit-cli` run with a 120 s cap, the file restored from a copy kept outside the repository and compared byte for
byte. The harness is not kept in the repository.

| Mutant | Result | Test that failed |
|---|---|---|
| input limit made exclusive (`>=`) | killed | `input_limits` (added a boundary case after the first run: it survived without it) |
| output bound removed | killed | `output_and_element_bounds` |
| element bound off by one | killed | `output_and_element_bounds` |
| trailing data after the first value not reported | killed | `der_check_names_the_first_violation_with_offset_and_clause` |
| wrong clause for BooleanNotFf | killed | `der_check_names_the_first_violation_with_offset_and_clause` |
| wrong arc in the OID name table | killed | `names::tests::every_class_has_a_clause_and_the_oid_table_is_sane` |
| control characters not escaped | killed | `control_and_non_ascii_octets_are_escaped`, `golden_real_certificate_dump` |
| form check (`check_identifier`) removed | killed | `der_check_names_the_first_violation_with_offset_and_clause` |
| bad elements not counted | killed | `dump_marks_content_faults_and_exits_1` |
| leading-zero arc accepted | killed | `oid_encoding_and_decoding` |
| `--name=value` not split | killed | `input_limits` |
| PEM `END` label not matched | killed after the test used valid base64 in the mismatched case (it survived with a body that was invalid anyway) | `pem_input_equals_binary_input` |
| `--max-depth 0` accepted | killed | `usage_errors_exit_2` |
| depth always 0 (indentation) | killed | the three golden dumps |
| error offset not clamped to the input length | **survived** | none: berkit never reports an offset past the input (`ROADMAP.md`, robustness row), so the clamp in `report_error` is defensive and no input reaches it |

14 of 15 killed; the survivor is defensive code with no reachable input.

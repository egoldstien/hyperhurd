# Mutation record: api_paths and the vector rows

On a scratch copy, 2026-12-12; each made the named test fail.

| Row | Test | What was broken |
|---|---|---|
| `crate.api_paths` | `tests/api_paths.rs` | `hkdf::extract` renamed (compile error) |
| `vectors.wycheproof_files` | `tests/vectors.rs::wycheproof_every_file_accounted` | one byte appended to a vector file; a manifest line removed |
| `vectors.tlskit` | `tests/vectors.rs::tlskit_vector_sets_carried` | a byte appended to a carried LMS vector |
| `vectors.drift` | `tests/vectors.rs::drift_check_names_the_pinned_commit` | the workflow pointed at another list |

`vectors.wycheproof_cases`: `tests/vectors.rs::wycheproof_no_case_dropped` checks each run file holds the pinned number
of cases and that a test names it; that every case is executed is asserted by the tally in each family test.

# Cross-cutting checks of the primitives

Ported from `tlskit` `3e0632a` on 2026-12-12: `tests/{constant_time,noleak,secret_flow,second_reader,timing,robustness}.rs`
and `tests/common/cross_rsa.rs`. `secret_flow.rs` is the `secret_flow` part of `tlskit`'s `tests/robustness.rs`;
`robustness.rs` is its primitive hostile-input sweeps.

## Run on this crate (Windows, 2026-12-12)

| Target | Debug | Release |
|---|---|---|
| `noleak` | 9 passed | not run |
| `second_reader` | 11 passed | not run |
| `secret_flow` | 2 passed | not run |
| `robustness` | 3 passed (sample) | 3 passed (full sweep) |
| `constant_time` | 6 passed, 14 ignored | 13 ignored measurements passed, no leak seen (`generated_code_has_no_secret_dependent_branch` skipped: a stub) |
| `timing` | 6 ignored | 6 passed |

The release measurements are one run on one busy machine; other work was building in the same tree.

## Mutations

Each applied alone to a copy of the crate outside the repository, then reverted.

| Broken | Test that failed |
|---|---|
| `x25519::SecretKey` `Debug` prints the scalar | `noleak::no_secret_in_debug_or_error` |
| `x25519::SecretKey` `Drop` no longer wipes | `noleak::every_type_that_owns_key_material_is_wiped_on_drop` |
| a new function in `x25519.rs` branching on an input octet | `secret_flow::secret_dependent_branches_reviewed` |
| last hex digit of the P-256 `b` | `second_reader::p256_parameters_second_computation_match_crate` |
| `ct::eq` returns at the first difference (release) | `timing::timing_ct_eq_and_control` |
| `diffie_hellman` rejects an all-zero result only for some peers | `robustness::public_key_code_survives_hostile_input` |

The `constant_time` measurements themselves were not mutation-checked here; their positive control (a naive early-exit
compare) is part of each run.

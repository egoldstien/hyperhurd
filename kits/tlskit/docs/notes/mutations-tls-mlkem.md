# Mutation record: the TLS ML-KEM groups (2026-12-06, branch `tlsmlkem`)

One mutant at a time applied to `src/tls13_kem.rs` by a script kept outside the repository (the file restored from a copy after each run and compared with it), `cargo test --test tls13_mlkem` run for each (120 s cap). A mutant that does not compile is not counted.

| Mutant | Rule | Result | Failing tests |
|---|---|---|---|
| `share-order` | which group puts the traditional part first (RFC 10024 4.1 to 4.3): the two secp groups made ML-KEM-first | killed | 9 tests |
| `secret-order` | shared secret = ML-KEM part then traditional part for every group | killed | 3 tests (the independent handshake-secret check, the scripted-server and the facade loopback) |
| `ct-length-check` | the exact share length (`!=` made `<`) | killed | 3 tests |
| `code-point-x25519` | `X25519MLKEM768` is 0x11EC | killed | 15 tests |
| `code-point-1024` | `MLKEM1024` is 0x0202 | killed | 14 tests |
| `ek-check-alert` | encapsulation key check failure is `illegal_parameter` (made `decode_error`) | killed | 2 tests |
| `server-classical-validation` | the server validates the traditional part (a failure made a zero secret) | killed | 3 tests |
| `client-classical-validation` | the client validates the traditional part | killed | 2 tests |
| `params-hybrid` | `X25519MLKEM768` uses ML-KEM-768 (made ML-KEM-1024) | killed | tests |
| `decaps-alert` | a decapsulation failure is `internal_error` (made `illegal_parameter`) | **survived: equivalent** | the branch is unreachable: the length is checked before `decapsulate`, which fails only on a length error |

One further mutant, in `src/tls.rs`: `tls13_only_group` made to ignore the ML-KEM groups (the TLS 1.2 filter, the ConfigBuilder acceptance and the TLS 1.2-only `NoGroup` rule): killed by `the_facade_client_completes_against_the_scripted_server_for_every_group`, `the_facade_client_and_server_complete_over_every_ml_kem_group` and `ml_kem_groups_are_never_a_default_and_never_reach_tls12`.

Not mutated: `ExtraSecrets::has` and `into_ephemerals` (their absence is a compile or construction failure covered by `a_group_without_its_secret_is_refused_and_the_wrong_length_does_not_count`) and the CLI name table (`tlskit-cli/tests/commands.rs::listen_serves_the_ml_kem_groups_only_when_asked_and_only_in_tls13` names each flag).

# Mutation checks of the CLI polish (branch `mvp`, 2026-12-05)

One mutant at a time on `tlskit-cli` (after a commit, so each was reverted with `git checkout`), each run
`cargo test -p tlskit-cli --test mvp` under a 120 s cap (`CARGO_TARGET_DIR=D:/temp/claude/wt9/tk/target`), 10 to 17 s each
with the build. The new behaviour is `docs/cli.md`; the tests are `tlskit-cli/tests/mvp.rs`.

| Mutant | Caught by |
|---|---|
| `connect`: `deliver` never reports the limit (`take == b.len()` replaced by `true`) | `a_peer_that_sends_more_than_max_receive_is_cut_off_at_the_limit` |
| `connect`: `deliver` writes past the limit | the same |
| `read_capped`: reads exactly `limit` (no extra octet), so "more" is never seen | `what_is_read_to_be_sent_is_capped_to_the_octet` |
| `read_capped`: `>` replaced by `>=` | the same |
| `connect`: the `early_data` member dropped from the handshake event | `connect_json_reports_the_handshake_the_names_and_that_no_early_data_was_offered` |
| `connect`: `EARLY_DATA` says `offered` | the same |
| `connect`: the SNI blanked to an empty string | the same |
| `common`: the DNS names of `sans` blanked | the same |
| `lib`: `serve` removed from the command match | `serve_is_the_same_command_as_listen` |
| `lib`: `help dtls` not the top-level text | `help_of_a_command_is_its_dash_dash_help_with_exit_codes_and_examples` |
| `lib`: `help dtls listen` shows the `dtls connect` spec | the same |
| `lib`: the `serve` example dropped from the `listen` help | the same (survived until the line `contains("  tlskit serve 4433 ")` was added) |
| `connect`: a `panic!` on a protocol error of the handshake | `the_binary_survives_hostile_servers_with_a_defined_exit_code` |

Not mutation-checked: `no_command_takes_a_key_or_a_password_as_a_value` and `no_flag_of_any_command_offers_early_data`
(they scan flag names; adding a flag called `password` would fail the first), the encrypted-key test (the refusal is
`tlskit-pki`'s), and the `dtls connect` use of `read_capped` (shared function, no own test).

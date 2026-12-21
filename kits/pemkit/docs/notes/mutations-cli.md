# Mutation record: `extras/pemkit-cli`

2026-12-05. One mutant at a time, applied to a source file, `cargo test` of the package run with a 120 s cap, the file restored
(`CARGO_TARGET_DIR` under `D:/temp`). A mutant counts as killed when a test fails. The runner was a throwaway script outside the
repository. Each row is a rule `docs/cli.md` promises.

| # | Mutant | Result |
|---|---|---|
| M1 | the refusal of options starting `--pass` and `-p` removed | killed: `secrets::no_option_takes_a_password_value` |
| M2 | the refusal narrowed to `--passw` (`--passphrase VALUE` would be echoed as an unknown option) | killed: same test |
| M3 | secret output allowed to the default standard output | killed: `secrets::key_material_goes_only_where_output_says` |
| M4 | secret text allowed to a terminal | killed: same test |
| M5 | the output file may be truncated and overwritten (`create_new` removed) | killed: `secrets::an_output_file_is_new_owner_only_and_never_replaced` |
| M6 | input cap off by one (`>=`) | killed: `hostile::depth_bombs_and_oversized_inputs_are_refused_in_bounded_time` |
| M7 | the trailing newline of a password kept | killed: `secrets::password_sources_are_checked`, `golden::the_three_password_sources_agree` |
| M8 | `decrypt` of a key that is not encrypted proceeds | killed: `golden::a_wrong_password_and_a_plain_key_are_exit_one` and the no-leak sweep |
| M9 | an empty password accepted | killed: `secrets::password_sources_are_checked` |
| M10 | the fingerprint hashes the input, not the SubjectPublicKeyInfo | killed: `golden::fingerprint_is_sha256_of_the_der_subject_public_key_info` |
| M11 | an encrypted key silently skipped by `fingerprint` | killed: `golden::fingerprint_refuses_what_it_cannot_derive` |
| M12 | any structure accepted under the `ENCRYPTED PRIVATE KEY` label by `check` | killed: `golden::check_is_silent_on_success_and_names_the_block_on_failure` |
| M13 | modulus size off by one | killed: `golden::inspect_describes_every_fixture_without_key_material` |
| M14 | the legacy encrypted block size rule (`% 16`) | killed: `golden::check_is_silent_...`, `golden::inspect_describes_every_fixture_...` |
| M15 | unrecognised DER treated as public (may go to standard output) | **survived at first**, killed after `golden::convert_selects_blocks_and_names_unknown_der` gained the unknown-DER assertions |
| M16 | control characters echoed (`printable` disabled) | killed: `hostile::the_binary_survives_hostile_files` (after the name-with-ESC case was added: the first version of the test had no path that echoed untrusted text) |
| M17 | `--max-input 0` accepted | killed: `hostile::depth_bombs_and_oversized_inputs_are_refused_in_bounded_time` |
| M18 | the password line not ended at the newline | killed: `golden::the_three_password_sources_agree` |
| M19 | PEM output of a private key not treated as secret | killed: `secrets::key_material_goes_only_where_output_says` |
| M20 | password and key both from standard input accepted | killed: `secrets::password_sources_are_checked` |
| M21 | `check` treats every block as opaque | killed: `golden::check_is_silent_on_success_and_names_the_block_on_failure` |

Not covered by a mutant, and why:

- **The panic hook** in `src/main.rs` (it replaces the default message): `cli_package::...` greps for `std::panic::set_hook`, so
  deleting it fails, but no test makes the binary panic, so a hook that printed the payload would not be caught. The binary has
  no known panic path; the sweeps found none.
- **Mode 0600** (`create_private` under `cfg(unix)`): the work was done on Windows; `secrets::an_output_file_is_new_...` asserts
  the mode on Unix and has not been run there.
- **Removing a partly written file** after a failed write: needs a full disk or a closed pipe to a file; not tested.

# The matrix check

`tests/roadmap_rows.rs` is `certpath`'s check copied verbatim (read-only) with its in-test SHA-1 written from RFC 3174, so
this crate has the same obligation-matrix rules and no dependency: every row has status `[ok]` or `[open]`; every Test cell
names `module::test_name` with a `tests/<module>.rs` holding `fn test_name`; an `[open]` row's first test is
`#[ignore = "not implemented ..."]`; an `[ok]` row's tests are live; a test is named by one row; every `src/`, `docs/` or
`tests/` path in backticks in an Anchor cell exists; every ignored test under `tests/` is the first test of some open row;
every row ends with `Depends on:` naming tests that exist, are not its own, and sit in the same or an earlier `### M<n>`
milestone; row ids (first six words plus six hex digits of the SHA-1 of the first 80 normalised characters) are unique.

What was not re-verified here: the `derived_id` pins were computed by the tlskit work with `projecthub` and copied by
certpath; x509kit's own ids were not run through `projecthub`, and `projecthub sync --check` does not know this project.
`Depends on:` text and milestone headings are not read by `projecthub`.

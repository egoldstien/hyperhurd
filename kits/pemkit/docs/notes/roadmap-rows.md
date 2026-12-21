# The matrix check

`tests/roadmap_rows.rs` reads the table in `ROADMAP.md` and fails when a row and the test suite disagree. It is the check
`certpath` carries (`D:\code\certpath\tests\roadmap_rows.rs`, itself modelled on `tlskit`'s), copied with only comment
edits; `tests/docs_sync.rs` is `certpath`'s too, and `tests/nostd.rs` is `certpath`'s with the allowed dependency list cut
to `berkit` and three tests added (sibling path and CI checkout, nothing in `src` names `tlskit`, `unsafe` absent).

Rules it enforces: every row has status `[ok]` or `[open]`; every test cell names `module::test_name` with a
`tests/<module>.rs` holding `fn test_name`; an `[open]` row's first test is `#[ignore = "not implemented ..."]`; an
`[ok]` row's tests are live; a test is named by one row; every `src/`, `docs/` or `tests/` path in backticks in an Anchor
cell exists; every ignored test under `tests/` is the first test of some open row (no orphan stubs); every row ends with
`Depends on:` naming tests that exist, are not its own, and sit in the same or an earlier `### M<n>` milestone.

## What is and is not verified

- **Row ids.** `projecthub` derives an id with SHA-1; the test file carries a std-only SHA-1 and checks it against the RFC
  3174 section 7.3 vectors and the three `derived_id` values pinned by `tlskit`, computed there with `projecthub`.
  This crate's own ids were **not** run through `projecthub`, and `projecthub sync --check` does not know this project yet.
- **Dependencies and milestones** are checked here; `projecthub` ignores `Depends on:` text and the `### M<n>` headings.
- The grammar `projecthub sync` reads (a table whose header begins `Status` with an `Obligation` column; statuses
  `[ok]`, `[x]`, `[part]`, `[ ]`, `[no]`, `[open]`, `[unread]`; one issue per open row) is taken from `certpath`'s and
  `tlskit`'s notes and was not re-read from `projecthub` here.

## Mutation checks of the matrix check

Not repeated for `pemkit`: the file is `certpath`'s, whose note records the mutations of the check itself (forward edge,
renamed test, un-ignored stub, shared test, missing anchor path, unknown status, orphan stub, SHA-1 constant). The
`pemkit`-specific tests in `nostd.rs` are covered in `docs/notes/mutation.md`.

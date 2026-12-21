# The matrix check

`tests/roadmap_rows.rs` reads the table in `ROADMAP.md` and fails when a row and the test suite disagree. It is
modelled on `rdpkit`'s check of the same name.

Rules it enforces: every row has status `[ok]` or `[open]`; every test cell names `module::test_name` with a
`tests/<module>.rs` holding `fn test_name`; an `[open]` row's first test is `#[ignore = "not implemented ..."]`; an
`[ok]` row's tests are live; a test is named by one row; every `src/`, `docs/` or `tests/` path in backticks in an
Anchor cell exists; every ignored test under `tests/` is the first test of some open row (no orphan stubs).

## What `projecthub sync --check` reads (source read 2026-12-04, `projecthub/src/projecthub/db/parser.py` and `github/sync.py`)

- A table is any run of consecutive lines starting with `|` whose second line is a separator and whose header's first
  column is `Status` with an `Obligation` column. Columns are found by header name. Cells split on every `|` not
  preceded by a backslash, so a pipe inside a code span still splits. The test requires the header to be exactly the four
  columns and exactly four cells per row.
- Status is `[ok]`, `[x]`, `[part]`, `[ ]`, `[no]`, `[open]` or `[unread]` (a token followed by a note is accepted).
  `[ok]` is done; `[open]` and `[unread]` are open. This crate uses `[ok]` and `[open]` only. An unknown status, an
  empty Obligation, or an `[ok]` row whose Test cell is empty or begins `none` is reported by `sync` as a row that
  looks like a row but does not parse, and counts as drift under `--check`.
- Id: `<scope>.<slug>-<hex6>`. Scope is `roadmap` for the top-level `ROADMAP.md`. Slug: the first six words (maximal
  runs of `[a-z0-9]` in the lower-cased Obligation) joined by `-`, cut at 40 characters, stripped of `-`, `row` when
  empty. Hex: first six digits of the SHA-1 of the words joined by one space, cut at 80 characters. A second row with
  the same id gets `-2`, `-3` in file order; the test reports that as a duplicate instead of accepting it. The test
  checks 84 of 84 ids against `projecthub`'s own function (`derived_id_matches_the_projecthub_rule` pins three).
- Editing the first 80 normalised characters renames the row: sync then reports the old issue as no longer a row and
  the new row as having no issue. Edits after them change nothing.
- One issue per open row, found by a hidden marker `<!-- roadmap:<id> -->` in the issue body. A done row needs no issue.
- NOT read by `projecthub`: `Depends on:` text inside the Obligation (it is only part of the row text; dependency
  edges come from the project's `docs/plan.md`), the `### M<n>` headings (a Status/Obligation row has no milestone
  column, so its milestone is empty and no GitHub milestone is attached), and the Anchor and Test cells (shown in the
  issue body as written; Rust tests are not checked by `projecthub`, which is what this test is for).
- Registration: `tlskit` is not in `projecthub.db.parser.RUST_OWNED` (nor is `rdpkit`), so `sync` does not visit it
  today. Adding it there is a change in `projecthub`, outside this crate; until then `sync --check` has nothing to say
  about tlskit, and this test is the only gate. The project also needs a GitHub repository (`gh` remote) before
  `sync --apply` could file issues; neither was done.

`KNOWN` lists accepted mismatches. It is empty; a stale entry fails the test too. An entry omits the `(line N)` a
reported problem carries.

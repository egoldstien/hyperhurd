# The Cargo workspace (branch `workspace`)

Owner decision 2026-12-04: `tlskit` becomes a Cargo workspace of first-party crates so that a command line can exist.
No protocol fact was needed; no `primarysource` document was read for this change.

## Decisions (owner, 2026-12-04)

- (a) The core crate `tlskit` stays `no_std` + `alloc`, `unsafe_code = "forbid"`, with **no dependency** (amended 2026-12-12: one,
  the first-party `cryptokit`; amended 2026-12-13, D27: a second, the first-party `x509kit`, only behind the feature `pki`,
  off by default). The workspace adds members around it.
- (b) One small isolated `unsafe` module is acceptable only in the sibling crate `tlskit-io`, for the operating-system
  entropy source: `tlskit-io/src/os.rs`.
- (c) No third-party dependency anywhere in the workspace. Path dependencies between our own members are fine.

## Layout, with the least disruption

The root package `tlskit` stays where it is (`src/`, `tests/`, `docs/`, `ROADMAP.md` unchanged), so every path in the
roadmap, the notes and the tests is still valid. The root `Cargo.toml` gains `[workspace]` with
`members = ["tlskit-io", "tlskit-cli", "tlskit-pki"]`, `resolver = "2"`, `[workspace.package]` (edition 2024,
rust-version 1.85, license, `publish = false`) and `[workspace.lints]` (the `unsafe_code = "forbid"`, `missing_docs` and
clippy pedantic table). `tlskit-cli` and `tlskit-pki` began as placeholder crates (a `main.rs` that exits 2, a `lib.rs` with a
doc line) so the agents that build them add code without touching the workspace file.

| Member | Role | Lints |
|---|---|---|
| `tlskit` (root) | the sans-I/O core | `[lints] workspace = true`, `unsafe` forbidden |
| `tlskit-io` | entropy, clock, TCP and UDP drivers (`docs/notes/tlskit-io.md`) | its own copy of the table with `unsafe_code = "deny"`; `os.rs` carries `#![allow(unsafe_code)]` |
| `tlskit-pki` | the adapter over pemkit and x509kit (`docs/notes/tlskit-pki.md`) | inherits |
| `tlskit-cli` | the `tlskit` binary (`docs/notes/cli.md`) | inherits |

A package cannot both inherit the workspace lints and override one of them, so `tlskit-io` lists the tables itself;
`tests/smoke.rs::lints_are_shared_and_unsafe_stays_in_one_file` keeps the copy in step with the shared table and fails if
any other `.rs` file in the tree contains `unsafe {`, `unsafe fn`, `unsafe impl`, `unsafe extern` or `allow(unsafe_code)`.

## What the guards check (`tests/smoke.rs`)

- `manifest_declares_cryptokit_and_x509kit_behind_pki_only`: without features the root manifest has one dependency,
  `cryptokit` by `version` alone (crates.io) with every feature; the one other entry is `x509kit`, optional, by `path` and
  `version`; `[features]` is exactly `default = []` and `pki = ["dep:x509kit"]`; no dev, build or target-specific table.
  Mutations (2026-12-13): `default = ["pki"]` fails; `x509kit` without `optional` and `pki = []` fails.
- `workspace_members_depend_only_on_members_by_path`: every member's dependency entry is a one-line inline table with a
  `path`, none of `version`, `git`, `registry`, `branch`, `tag`, `rev`, `package`, `workspace`, named as a workspace
  member (the core included) whose directory holds the package of that name. `[dependencies.foo]` tables, dotted keys and
  `[workspace.dependencies]` fail.
- `every_crate_directory_is_a_member`: a directory with a `Cargo.toml` that is not in `members` fails, so no crate
  escapes the checks.
- Mutations (2026-12-04, one at a time): `serde = "1"` under `[dependencies]` of `tlskit-cli`: fails;
  `[dev-dependencies] tlskit = { path = "..", version = "0.1" }` in `tlskit-cli`: fails; `[target.x.dependencies] libc`:
  fails; `serde` under the root manifest: fails; `unsafe { }` in `tlskit-cli/src/main.rs`: fails; a stray `tlskit-x/`
  directory with a `Cargo.toml`: fails. A plain `tlskit = { path = ".." }` in `tlskit-cli`: passes, as intended. A path
  to a non-member or a renamed package is also refused by `cargo` itself before the test runs.

## Roadmap checker (`tests/roadmap_rows.rs`)

A test cell may be written `<member>/tests/<module>::name` (for example `tlskit-io/tests/tcp::tls13_engine_client_echo`);
the plain `module::name` still means `tests/<module>.rs` of the core. `test_file` accepts exactly those two shapes (the
member must start with `tlskit-`; no `..`, no deeper path). The orphan-stub check also scans every `tlskit-*/tests/`
directory, and an Anchor path starting `tlskit-` is checked for existence. "Depends on:" may name a path-qualified test;
whether `projecthub sync` accepts that form was **not checked** (sync was not run).

Mutation checks (2026-12-04): the member shape refused (`nope-` for `tlskit-`) fails `test_cells_name_a_file_of_this_crate_or_of_a_member`
and the matrix check; an `#[ignore]`d test in `tlskit-cli/tests/policy.rs` that no open row names is reported as an
orphan stub (and the same orphan passes when the member scan is disabled, so the scan is what finds it); an Anchor
naming `tlskit-io/src/clockx.rs` is reported missing; a Test cell naming `tcp::tls13_engine_client_echoX` is reported as a
missing test.

## CI, MSRV, packaging

- `.github/workflows/ci.yml`: fmt (`--all`), clippy, test, doc, build with `--workspace`; the MSRV job builds and tests the
  workspace on 1.85; the `no_std` job builds the core only (`-p tlskit`, targets `thumbv7em-none-eabi` and
  `x86_64-unknown-none`) and still greps `src` (the core's) for `std::`.
- `Cargo.lock` stays committed (it now lists the four packages, no third-party entry).
- `cargo package --list -p tlskit` (checked with `--allow-dirty`): the member directories are not in the core's package
  (cargo leaves out subdirectories that hold their own `Cargo.toml`). Before branch `mvp` (2026-12-05) `tests/`, `docs/` and the
  root files were in it; each package now has an `include` list and ships only its source, README, LICENSE (and the core's
  `docs/usage.md`): `docs/notes/packaging.md`.
- `cargo test` at the root without `--workspace` runs the core package's tests only (checked: 60-odd result lines, the
  member crates are not among them).
- `cargo fmt --check` without `--all` formats the root package only; the gates say `cargo fmt --all --check`.
- Stable 1.100 prints a `cargo::unused_dependencies` manifest warning for a member that lists a dependency it does not
  use; the placeholders list none.

## First-party sibling repositories and CI (branch `derslim`, 2026-12-04)

Owner decision: every distinct library is its own first-party repository and keeps the `kit` suffix. The member `tlskit-pki`
depends on two of them by relative path (the portfolio convention; `tests/smoke.rs::SIBLINGS` lists them and the test
refuses any other path outside the workspace, and any sibling dependency for the core, which `manifest_declares_no_dependencies`
keeps at none):

| Package | Path from `tlskit-pki/` | Repository |
|---|---|---|
| `pemkit` | `../../pemkit` | `b1tninja-labs/pemkit` |
| `x509kit` | `../../x509kit` | `b1tninja-labs/x509kit` |

`berkit` (`b1tninja-labs/berkit`) is **not** a dependency of any member since branch `pkislim2` (2026-12-04): `tlskit-pki` reads keys through x509kit's
accessors and names DER errors as `pemkit::DerError`. It is still checked out beside this repository, because pemkit's and x509kit's own manifests name
`../berkit/crates/berkit` and cargo loads it (`tests/smoke.rs::CI_CHECKOUTS` lists berkit, pemkit and x509kit; `SIBLINGS` lists only the two the member names).

The untracked `D:\code\berkit\crates\x509read` is no longer used by anything here; the previous `x509read` entry of `SIBLINGS` is gone.
Layout on disk: `tlskit`, `berkit`, `pemkit` and `x509kit` are sibling directories (locally `D:\code`). A git worktree of tlskit
outside that directory resolves the same paths only if the siblings sit beside it (the wave worktrees under `D:/temp/claude/wt/`
have `berkit`, `pemkit` and `x509kit` clones next to them).

### Working on cryptokit and tlskit together

The core takes `cryptokit` from crates.io, so no checkout of it is needed. To build against a local one, write
`.cargo/config.toml` in this repository (ignored by git) with a path relative to the repository:

```toml
[patch.crates-io]
cryptokit = { path = "../cryptokit" }
```

The tests that read a primitive's source ask `cargo metadata` where `cryptokit` is (`tests/cryptokit_src`), so they read the
patched checkout. With the patch in place cargo rewrites the `cryptokit` entry of `Cargo.lock`: do not commit that, and
remove the file and restore `Cargo.lock` before judging a change finished, since CI builds the published version. A local
version that no longer satisfies `0.1.0` is not used by the patch; cargo warns that it was unused.

### CI

`actions/checkout` refuses a `path` outside `$GITHUB_WORKSPACE`, so every job of `.github/workflows/ci.yml` checks this repository out
into `$GITHUB_WORKSPACE/tlskit` and the three siblings into `$GITHUB_WORKSPACE/berkit`, `/pemkit` and `/x509kit` (the layout above, one level
down), and `defaults.run.working-directory: tlskit` makes every cargo and grep step run in the repository. Every job that runs cargo needs all four
checkouts, including `release_vectors` and `no_std`, because cargo loads the manifest of every member and path dependency even for
`-p tlskit`. This is the approach pemkit and x509kit use for berkit. `tests/smoke.rs::every_workflow_that_runs_cargo_checks_out_the_siblings_beside_the_repository`
reads the workflow and fails if a job lacks a checkout, the directory names or the working directory.

**CI credentials: none.** The sibling repositories berkit, pemkit and x509kit are public (pemkit and x509kit were made public on 2026-12-04 at the owner's instruction), so `actions/checkout` needs no token and no repository secret; the earlier `SIBLINGS_TOKEN` requirement is gone. The private repositories (tlskit, certpath) have their Actions access level set to organization.

Verified locally on 2026-12-04 by simulating the layout in a directory outside the repository (a fresh clone of the branch as `tlskit/`
with clones of the three siblings beside it): `cargo metadata`, `cargo build --workspace` and the smoke tests from `tlskit/` (see the report in
`tlskit-pki.md`). The workflow itself was **not run** on GitHub.

### The `no_std` job and the former grep (2026-12-04)

The job used to run `! grep -rnE '(^|[^a-z_])std::|extern crate std|use std' src` before the two bare-metal builds. The grep matched
`extern crate std;` and `std::thread_local!` inside the `#[cfg(test)]` modules of `src/ct.rs` and `src/record_tls12.rs`, so it failed on
`main` as written. Choice: **drop the grep and rely on the bare-metal builds** (`cargo build -p tlskit --lib --target thumbv7em-none-eabi` and
`cargo build -p tlskit --target x86_64-unknown-none`). `cargo build` does not compile `cfg(test)` code, so those builds see exactly the
non-test code, and a `std` path there is a compile error (`cannot find module or crate std`), which a text grep can only approximate (it also
misses `use ::std`, a re-export through an alias, and macros). Simulated locally on 2026-12-04 (the `x86_64-unknown-none` target is not installed
on this machine, so the installed `thumbv7em-none-eabi` stood in): the build passes on the tree, and a `std::vec::Vec::<u8>::new()` appended to
non-test code in `src/ct.rs` fails it with E0433; reverted.

### Workflows after the selector merge (2026-12-04)

`ci.yml` keeps the `changes` selector, the `ci-ok` aggregator and the separate `vectors` job (`docs/notes/ci-affected.md`) and adds, to every job that
runs cargo, the four checkouts described above. The selector checks this repository out into `tlskit/` (it needs the history for `git diff` and runs
no cargo, so it has no sibling checkouts); `ci-ok` has no checkout and sets `working-directory: .`; the four `assurance-*.yml` workflows (coverage, Miri,
mutation, release) have the sibling checkouts and the working-directory default on every job; `wycheproof-drift.yml` runs no cargo and is unchanged.
`tests/smoke.rs::every_workflow_that_runs_cargo_checks_out_the_siblings_beside_the_repository` reads every workflow file, splits it into jobs, and fails
for a job that runs cargo without all four checkouts (with the token) or a workflow with such a job and no `tlskit` working-directory default
(mutation: removing one token line in `assurance-miri.yml` fails it). `tests/path_map.tsv` has `tlskit-pki` rows for the five source files.

## The core's `pki` feature (owner, 2026-12-13, D27)

`cargo build --workspace` and `cargo test --workspace` build the core **with** `pki`, because `tlskit-pki` asks for it and
cargo unifies features. The core without it is what `-p tlskit` builds, so CI runs clippy, the tests, doc and the builds
(stable, 1.85, both bare-metal targets) for `-p tlskit` with and without the feature. The assurance workflows that test
the core pass `--features pki`.

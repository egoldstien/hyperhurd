# CI runs only what a change can affect

`.github/workflows/ci.yml` starts with a job `changes` that reads `git diff --name-only --no-renames <base>...<head>`
and decides which of the other jobs run, and for `cargo test` which test targets. Nothing here is a protocol fact; this
note records a design decision and how it fails safe. The selection logic is a shell script inside the `changes` job
(`id: select`), between the comments `selector begin` and `selector end`.

## Rules the selector keeps

1. **Anything it cannot decide runs everything.** An unknown event, a missing or all-zero base, a base that is not in
   the clone (force push, shallow clone), no merge base, an empty diff, a path that no rule names (`build.rs`,
   `examples/`, a nested `src/` file), a source file that is not declared in `src/lib.rs`, a test file that declares
   a `mod` with no file, a test that names no module of the crate, a data file no test names, any error in the script
   itself (`trap ... ERR`): `mode=all`.
2. **`workflow_dispatch` runs everything.** So does a change to `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`,
   `clippy.toml`, `rustfmt.toml`, `.github/workflows/ci.yml`, `src/lib.rs`, `src/error.rs`, `src/wire.rs`.
3. **A push to `main` runs everything** (`SELECT_ON_PUSH: "false"` in the workflow). The selector is a pull-request
   saving; the line every release comes from is always checked in full, so a wrong selection cannot reach it
   unchecked. Setting the variable to `"true"` makes a push use `github.event.before` as the base, with the same
   fail-safes (all-zero or unknown `before` means everything).
4. **Selection is conservative.** A test file runs if it can reach a changed module at all; "reach" is derived, not
   listed by hand (next section). When in doubt a file is included.

## How a changed module picks tests

- **Module graph** from `src/*.rs`: node `A` uses node `B` when `A` contains a path segment `B::` or names `B` in a
  `use ...;` statement. Lines that are only comments are dropped; a trailing comment can only add an edge. A file
  attached with `#[path = "x.rs"]` (`tls12_resume.rs`) belongs to its parent's node. Private modules (`mont`, `weier`,
  `record_tls12`, ...) are ordinary nodes, so a change in `weier` reaches everything that reaches `p256`.
- **What a test uses**: every identifier after `tlskit::` in the test file and in the support directories it declares
  with `mod name;` (`tests/common`, `tests/ec_support`, ...), with the root re-exports of `src/lib.rs` (`Error`) mapped
  to their module. `use tlskit::*` or a test with no recognisable module means "uses everything".
- **A test runs** when a changed node is in the dependency closure of the modules it uses. So `src/ecdsa.rs` runs
  `ec_ecdsa`, the TLS engine tests that reach `sigverify` and `ecdsa`, and so on, but not `chacha`, `dtls_frag` or the
  hash tests. A change in a module that others depend on (the layer rule in `docs/layout.md`) runs everything above it.
- **Meta tests** are the integration tests that read the tree (`read_to_string`, `read_dir`, `CARGO_MANIFEST_DIR`,
  `include_str!("../...")`): today `smoke`, `docs_sync`, `roadmap_rows`, `noleak`, `path_map_sync`. They run on any change to a source
  file, a test file, a markdown file or anything under `docs/`.
- **Changed test files** run themselves. A changed support directory runs every test that declares it. A changed file
  under `tests/data/` runs every test whose text names `data/<first path component>` (for `wycheproof`, the
  Wycheproof test).
- `cargo test` is always given `--lib` (unit tests). The core's doc tests run too when a source file (the core's or
  a member's) or `docs/usage.md` changed, since `src/lib.rs` compiles `docs/usage.md` as a doctest. They are a second
  command, `cargo test -p tlskit --doc` (output `test_doc`), because cargo refuses `--doc` beside `--lib` or `--test`.
  If the selection covers every test file the step is one plain `cargo test`.

What the tests read, checked by reading them: `tests/roadmap_rows.rs` includes `ROADMAP.md` and reads `tests/*.rs` and
checks that `src/`, `docs/` and `tests/` anchors exist; `tests/docs_sync.rs` reads `src/lib.rs`, `docs/layout.md`,
`README.md` and lists `docs/notes`; `tests/smoke.rs` reads `Cargo.toml`; `tests/noleak.rs` scans `src/*.rs`. No other
test reads a markdown file. So a markdown-only change runs the meta tests (and `--doc` for `docs/usage.md`) and none of
the format, lint, doc, build, `no_std` or MSRV work.

## Decision table

`mode=none` means the `changes` job is the only job that runs. "meta" is the set above. Every row implies `ci-ok`.

| Change | fmt, clippy | `cargo test` | doc, build, no_std | msrv | release_vectors |
|---|---|---|---|---|---|
| Only markdown or `docs/**` (not `usage.md`) | no | `--lib` + meta | no | no | no |
| `docs/usage.md` | no | `--lib` + meta, then `--doc` | no | no | no |
| Only `tests/data/**` | no | `--lib` + the tests naming that data | no | no | only if `ec_x25519` is selected |
| Only `.github/**` other than `ci.yml`, `LICENSE`, `.gitignore` | no | no | no | no | no (`mode=none`) |
| A test file `tests/x.rs` | yes | `--lib` + `x` + meta | no | yes, same tests | only if `ec_x25519` selected |
| `tests/<support dir>/**` | yes | `--lib` + tests declaring it + meta | no | yes, same tests | only if selected |
| Hash, MAC, KDF source (`hash`, `sha*`, `hmac`, `hkdf`, `prf`) | yes | `--lib` + tests reaching it + meta, then `--doc` | yes | yes | only if `ec_x25519` reaches it |
| Symmetric (`aes`, `gcm`, `chacha`, `cbc`, `aead`) | yes | same rule | yes | yes | only if reached |
| Public key (`bignum`, `mont`, `weier`, `p256`, `p384`, `ecdsa`, `rsa`, `x25519`) | yes | same rule | yes | yes | yes for `x25519`, `bignum`, `mont` (reached by `ec_x25519`) |
| `record*`, `tls12*`, `tls13*`, `dtls*`, `tls`, `auth`, `resume`, `exporter`, `sigverify` | yes | same rule | yes | yes | no |
| `src/lib.rs`, `error.rs`, `wire.rs` | yes | all | yes | yes | yes |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `clippy.toml`, `rustfmt.toml`, `ci.yml` | yes | all | yes | yes | yes |
| Unknown file, unknown base, error, dispatch, push to `main` | yes | all | yes | yes | yes |

The Wycheproof vectors are part of `cargo test` (`tests/wycheproof.rs`); there is no separate job for them, so the
selection above is what decides whether they run: any change to a primitive reaches `wycheproof` through the module
graph, and a change to `tests/data/wycheproof/**` or `tests/wycheproof.rs` selects it directly.

## One required check: `ci-ok`

GitHub treats a job skipped by its own `if:` as passing for a required check, but a job whose `needs` was skipped or
failed is skipped too, and a required check that never reports (a workflow filtered by `paths:`, a job never
created) leaves the pull request waiting forever. So the jobs are not required one by one. `ci-ok` has
`if: always()`, needs every other job, and passes when `changes` succeeded and every other job ended as `success` or
`skipped`. It fails on `failure` or `cancelled`, and on a failed `changes` job (whose dependents are then skipped, which
would otherwise look green). Mark only `ci-ok` as required in the branch protection of `main`. A new job in
`ci.yml` has to be added to the `needs` list and to the loop of `ci-ok`.

## Choices

- **Caching: none.** The crate has no dependency, so there is no registry download to cache, and a cold debug build
  takes less time than restoring a cache of `target/`. Third-party cache actions are also excluded by the project's
  rule about actions. Revisit if a cold `cargo test` becomes the long pole.
- **No third-party action.** `dtolnay/rust-toolchain@stable` is replaced by `rustup toolchain install` on the runner
  (rustup is preinstalled). Only `actions/checkout@v4` remains. The MSRV job sets `RUSTUP_TOOLCHAIN=1.85` (which
  beats `rust-toolchain.toml`, whose channel is `stable`) and asserts `rustc --version`, so it cannot silently test
  on stable.
- **`fetch-depth: 0`** in `changes` only: the three-dot diff needs both commits and their merge base; the history is
  small.
- **`concurrency`** cancels an older run of the same ref only for pull requests; runs on `main` are never cancelled.
- **Python-free, jq-free.** The script is bash, grep, sed and tr, all on the runner.

## Compared with other approaches

- **`on: pull_request: paths:` / `paths-ignore:`.** A workflow filtered out by `paths:` reports no checks at all, so a
  required check stays pending and blocks the merge; the usual workaround is a second no-op workflow with the same job
  names. A filter is one include list per workflow: it cannot say "run the doc job for `src/` but the lint job for
  `tests/` too, and `cargo test` only for the files that reach the module", and it cannot compute a test list. The
  `changes` job plus `ci-ok` gets both.
- **`cargo hack --changed` style tooling, `cargo nextest --changed`-like selection.** Not adopted: both need an extra
  binary (a dependency of the CI, not of the crate, but installed from the network or a third-party action), and the
  first-party-only rule applies in spirit. Neither knows this crate's reach from a test file to a module through the
  support directories and the re-exports; the module graph above is small, derived from the files, and fails to
  "run everything". cargo-nextest also changes the runner and does not run doctests.
- **Per-test coverage maps.** More precise than the graph, but they need an instrumented full run to build and
  maintain; the graph needs no state.

## Limits

- The graph is textual. It sees `B::` and `use ... B ...;`. A dependency that has neither (a `macro_rules!` that
  names a module without a path, a `#[path]` outside `src/lib.rs`'s parent) is not seen; the checks that guard that
  are: a push to `main` runs everything, and the file list that makes the graph is the real one.
- A test that reaches a module only through the behaviour of an engine and names neither (for example a loopback
  test that uses `tlskit::tls` only) still gets the engine's whole dependency closure, which is the intent.
- The summary of every run (`GITHUB_STEP_SUMMARY`) lists the changed files and the `cargo test` arguments so a wrong
  selection can be diagnosed from the run page.
- A forked pull request from an old base is diffed against its merge base, which is what the review sees.

## The `vectors` job

A separate status for the Project Wycheproof suites in release mode (`wycheproof`, `wycheproof_extra`) and a check that every transcribed file names the same upstream commit. It runs whenever the selector runs any test, and is one of the jobs `ci-ok` waits on. The weekly `wycheproof-drift` workflow is separate and not part of selection.

## The core's `pki` feature

The `cargo test` step runs the core's selected tests twice, without and with `--features pki` (`tests/pki.rs` and the
base64 unit tests exist only with it), and in a full run adds `cargo test -p tlskit` to the workspace run, which has the
feature on through `tlskit-pki`. `src/spki.rs`, `src/pin.rs` and `src/base64.rs` are nodes of the module graph like any
other source file.

## Workspace members

A path in a member directory (a directory with its own `Cargo.toml`, `tlskit-io`, `tlskit-cli`, `tlskit-pki`) no longer
means "run everything". The selector's `members` output is `all` when the diff touches the core crate (`src/`, `Cargo.toml`
and other core files: every member depends on it), and otherwise `-p <member>` for each changed member plus the members
that depend on it by a `path` entry in their `Cargo.toml` (so `tlskit-io` also runs `tlskit-cli`). The `cargo test` step
runs the core's selected tests, then those members; a diff that touches no member runs none (before, every member always
ran). A member change also marks `rust` and `src` (fmt, clippy, doc, build, `no_std` and MSRV run), and selects the meta
tests. A directory with no `Cargo.toml` that is not known (`tlskit-zzz/src/a.rs`) is still the run-everything case.
`tests/path_map.tsv` carries the member rows (`<member>/src/x.rs` to `<member>:test`), checked by `tests/path_map_sync.rs`.

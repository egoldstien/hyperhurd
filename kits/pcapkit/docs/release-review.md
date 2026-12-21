# Release review

An audit of packaging, crate metadata and CI, done without publishing anything. Both crates are already on
crates.io at 0.1.1, so `cargo publish --dry-run` warns that the version exists; that is expected.

## Packaging

- `cargo package --list` for `pcapkit` (36 files, 284 KiB) and `pcapkit-cli` (9 files, 34 KiB) shows only `src/**/*.rs`,
  `Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock`, `.cargo_vcs_info.json`, `LICENSE` and `README.md`. No scratch, logs,
  fixtures, worktree folders or secrets.
- `pcapkit` takes its README from `../../README.md`; cargo copies it into the tarball as `README.md`.
- `CHANGELOG.md` is not packaged. Intended, but see the decisions below.
- The `pcapkit` tarball was extracted to a fresh folder and `cargo test --offline` passed there (unit and doc tests).
- Integration tests are not packaged (`include` omits `tests/`), so the tarball's own suite is small and cargo prints
  an "ignoring test" warning per file.

## Manifest metadata

- SPDX license `Apache-2.0`, `repository`, `description`, five keywords each, categories `network-programming`,
  `parser-implementations`, `command-line-utilities` are all valid crates.io values.
- `rust-version = "1.85"` is inherited from the workspace and matches `clippy.toml`; `cargo +1.85 test` passes.
- `unsafe_code = "forbid"` is in `[workspace.lints.rust]` and both crates opt in with `[lints] workspace = true`.
- `pcapkit-cli` depends on `pcapkit` with both `path` and `version = "0.2.0"`.
- No `[package.metadata.docs.rs]` and no `publish` key. Neither is needed today: the crates have no features, and
  docs.rs builds with defaults. The comment in `release.yml` about `publish = false` describes a guard that is not
  currently set.

## Workflows

- `ci.yml` runs all four gates (fmt, clippy, test, doc with `-D warnings`) and an MSRV job on the 1.85 toolchain.
- `release.yml` triggers on `v*` tags, checks the tag equals the workspace version, runs the gates, publishes from the
  `release` environment with `id-token: write` through `rust-lang/crates-io-auth-action` (OIDC, no stored token), and
  skips a crate whose version is already in the sparse index. It uses no cache, so nothing can poison a release.
- Changed here: `concurrency` on both workflows (CI cancels superseded runs; release queues and never cancels a
  publish), `timeout-minutes: 20` on the CI jobs, and `persist-credentials: false` on the CI checkouts.

## Deliberate-failure check

- Appending a function that names `std::net::UdpSocket` to `crates/pcapkit/src/types.rs` made
  `tests/lint.rs` fail (`the_library_does_no_io_and_has_no_unsafe`); reverted.
- Relaxing `unsafe_code` to `warn` and adding an `unsafe` block failed clippy under `-D warnings` and failed
  `tests/lint.rs`; reverted.

## Decisions for the owner

- Action pinning policy: `release.yml` pins third-party actions to commit SHAs, `ci.yml` uses `@v4` and
  `dtolnay/rust-toolchain@stable` / `@1.85` (moving refs). Pick one policy; SHAs for both is the conservative choice,
  and Dependabot can keep them current. The SHAs were not re-verified here (no network lookups).
- Trusted-publishing-only: crates.io can be set to require trusted publishing for these crates, which makes a
  leaked token useless. Not something a workflow edit can do.
- The release `verify` job does not check that the tagged commit is on `main`, and does not run the MSRV job.
  Consider `needs` on a reusable CI workflow, or a branch-ancestry check.
- Add `--locked` to the CI and release cargo commands so a stale `Cargo.lock` fails instead of drifting.
- Package `CHANGELOG.md` and the integration tests in the tarball? Packaging tests lets downstream packagers run them
  but adds size and fixture weight.
- `cargo package --list` in `verify` only lists; `cargo publish --dry-run` there would prove the tarball builds.

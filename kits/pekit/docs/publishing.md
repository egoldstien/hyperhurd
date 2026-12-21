# Publishing to crates.io

Nothing here has been run. No crate is published, `publish = false` is still set in `Cargo.toml` and
`pekit-cli/Cargo.toml`, and ROADMAP D1 (the name) and D5 (the licence question about the Authenticode document) are the
owner's decisions. This page prepares the setup so that a release is a tag push.

Source for the Trusted Publishing facts: the crates.io page <https://crates.io/docs/trusted-publishing>, as read by the
`rdpkit` session on 2026-12-05 and recorded in its `docs/publishing.md`; this page was not re-read from crates.io. Re-read
it before relying on a detail.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment. The crate must
already exist on crates.io, so the first publish of each crate uses an API token made by the owner.

## The members

| Directory | Crate | Publish | Why |
|---|---|---|---|
| `.` | `pekit` | yes, first | the library; `no_std`, no dependency, `unsafe_code = "forbid"` |
| `pekit-cli` | `pekit-cli` (binary `pekit`) | yes, second | std-only command; depends on `pekit` |
| `pekit-allocprobe` | `pekit-allocprobe` | **never**: `publish = false` stays | holds the one `unsafe` impl (a counting global allocator) and exists only to prove `hostile.alloc`; it is a dev tool, not an API |

The three are separate packages, not a Cargo workspace, so `cargo publish -p <member>` does not apply; the workflow
publishes each by `--manifest-path`.

## Path dependencies that must become version dependencies (not changed yet)

- `pekit-cli/Cargo.toml`: done, `pekit = { path = "..", version = "0.1.0" }` (the `path` is dropped from the packaged
  copy, the version is what crates.io resolves). `cargo package` in `pekit-cli` cannot verify until `pekit` 0.1.0 is on
  crates.io (it tries to resolve `pekit` from the registry); only `cargo package --list` can be checked until then.
- `pekit-allocprobe/Cargo.toml`: `pekit = { path = ".." }` is a dev-dependency of a crate that is never published, so it
  stays as it is.
- `pekit` itself has no dependency.

Publish order: `pekit`, wait for the crates.io index to show it, then `pekit-cli`.

## What would ship (`cargo package --list`, 2026-12-05)

`pekit`, 34 files, 204.7 KiB uncompressed (`cargo package` built the archive and verified it by compiling the unpacked crate; nothing was uploaded):
`.cargo_vcs_info.json`, `CHANGELOG.md`, `CONTRIBUTING.md`, `Cargo.lock`, `Cargo.toml`, `Cargo.toml.orig`,
`LICENSE`, `README.md`, `ROADMAP.md`, `clippy.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `docs/layout.md`,
`docs/msrv.md`, `docs/publishing.md`, `docs/sources.md`, `src/*.rs` (9 files) and `tests/*.rs` (9 files; `docs/publishing.md` counts among the docs).

`pekit-cli`: `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml`, `Cargo.toml.orig`, `README.md`,
`clippy.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `src/*.rs` (7 files) and `tests/cli.rs`.

Checks made on those lists:

- No `.efi`, `.exe`, `.dll`, `.vhdx`, capture or other binary ships; the only name containing `efi` is the test source
  `tests/efi.rs`. The tests build their images by hand, and the real-file tests are gated on `PEKIT_REAL_DIR` and read
  files outside the repository. No Microsoft file, `bootmgfw.efi` included, is in the repository or the package.
- Both manifests use an `include` allow-list, so nothing new ships by accident; not shipped: `.github`, `.claude`, `AGENTS.md`, `PLAN.md`. `pekit-allocprobe` and
  `pekit-cli` are separate packages and never part of the root package.
- No specification text: `docs/sources.md` is the one document that records what the PE format page and the Authenticode
  document say. It is written in the crate's own words with at most short quoted phrases (ROADMAP D5, invariant 6). That
  the Authenticode document forbids reproduction and derivative works is exactly the D5 question; the owner should
  read `docs/sources.md` once with that in mind, or add it to `exclude`, before the first publish.

## One-time setup (the user's steps, in order)

1. Check the names are free (`https://crates.io/api/v1/crates/pekit` and `.../pekit-cli` answer 404 when free).
2. Remove `publish = false` from `Cargo.toml`, then change the `pekit-cli` dependency as above and remove its
   `publish = false`, only when the owner says to publish.
3. The owner publishes `pekit` 0.1.0 once with an API token (`cargo login`, then `cargo publish`; the token is never
   stored in a repository or given to an agent), then `pekit-cli` the same way.
4. On crates.io, for each of the two crates: Settings, Trusted Publishing, Add, GitHub: repository owner `b1tninja-labs`,
   repository `pekit`, workflow filename `release.yml`, environment `release`.
5. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a tag rule. This is the
   human gate before any release.
6. Revoke the first API token once Trusted Publishing works.

`cargo publish --dry-run` refuses a crate whose `publish` is false, so it cannot be used before step 2; `cargo package
--list` and `cargo package` upload nothing and are the checks until then.

## A release

Bump `version` in both manifests (the workflow requires both to equal the tag), commit, tag `v<version>` and push the
tag. `.github/workflows/release.yml` runs the checks of `ci` for all three crates, waits for the `release` environment
approval, takes a short-lived token from `rust-lang/crates-io-auth-action` and publishes `pekit`, then `pekit-cli`. A
published version cannot be deleted, only yanked. No `v*` tag has been pushed.

## The tag must be on `main`

The `verify` job fails unless the tagged commit is an ancestor of `origin/main` (full-depth checkout, then
`git merge-base --is-ancestor`), so a tag on a side branch or an unreviewed commit cannot reach the `publish` job. The
`release` environment's reviewers remain the second gate. Not run yet.

## Pinned actions

Pins are copied from `rdpkit`'s workflow: `actions/checkout` v6 (`d23441a4...`), `dtolnay/rust-toolchain` stable
(`39008827...`) and `rust-lang/crates-io-auth-action` v1.0.6 (`3268eb41...`). They were not re-looked-up here. `ci.yml`
still uses floating tags.

## Not verified

The workflow has never run. The crates.io Trusted Publishing page was not re-read; whether the tag check, the two
`--manifest-path` publishes and the second publish waiting for the index behave as intended is untested (if `pekit-cli`
fails because the index lags, re-run that job).

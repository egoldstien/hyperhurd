# Publishing to crates.io

Nothing here has been run. berkit is not published, `publish = false` is still set in `crates/berkit/Cargo.toml`, and
the name is the owner's decision. This page prepares the setup so that a release is a tag push.

Source for the Trusted Publishing facts below: the crates.io page <https://crates.io/docs/trusted-publishing> as
recorded in the sibling rdpkit template (read 2026-12-05; RFC 3691 is the design). Re-read the page before relying on
a detail, since crates.io changes.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## Prerequisites

- The crate must already be published. The first publish needs an API token, made by the owner, used once from a
  terminal with `cargo login`, never stored in a repository or given to an agent. Trusted Publishing is for every later
  release.
- You must be an owner of the crate on crates.io.
- The repository is on GitHub: <https://github.com/b1tninja-labs/berkit>.

## One-time setup, in order

1. Check the name is still free: `python names.py --crates berkit` (the manifest comment names it), or a public lookup,
   `https://crates.io/api/v1/crates/berkit`, which answers 404 when free. Names are first come.
2. The manifest is already complete: `description`, `license` (Apache-2.0), `readme`, `repository`, five `keywords`,
   `categories`, `rust-version` 1.85 (inherited), `include`. Remove `publish = false` only when the owner says to publish.
   berkit has no dependencies, so there is nothing to convert from `path` to a version (`docs/notes/packaging.md`).
3. `cargo package --list -p berkit` and `cargo publish --dry-run -p berkit`: look at every file that would ship. Only
   `src`, `README.md`, `LICENSE` and `Cargo.toml` belong (cargo adds `Cargo.toml.orig` and `.cargo_vcs_info.json`). `cargo` refuses a dry run while `publish = false` is set; see `docs/notes/packaging.md` for what was
   and was not verified.
4. The owner publishes the first version once with an API token (`cargo login`, then `cargo publish -p berkit`).
5. On crates.io: the crate's Settings, Trusted Publishing, Add, GitHub: repository owner `b1tninja-labs`, repository
   name `berkit`, workflow filename `release.yml`, environment `release`.
6. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a deployment branch or
   tag rule. This is the human gate before any release.
7. Revoke the first API token on crates.io (Account Settings, API Tokens) once Trusted Publishing works.

## A release

Bump `version` in the root `Cargo.toml` (`[workspace.package]`, inherited by the crate), commit, tag `v<version>` and
push the tag. `.github/workflows/release.yml` checks that the tag matches the `berkit` package version (read with
`cargo metadata`, because the version is inherited), runs the same checks as `ci`, lists the package, waits for the
`release` environment approval, takes a short-lived token from `rust-lang/crates-io-auth-action` and runs
`cargo publish -p berkit`. A published version cannot be deleted from crates.io, only yanked, so the dry run and the
approval are the safety.

Version policy (proposal for the owner): 0.x while the matrix has `[open]` rows; a change that alters what a decoder
accepts or rejects is a minor bump, one that raises the MSRV is announced in `docs/msrv.md` and is at least a minor bump.
`berkit-cli` is a separate package with `publish = false`, not part of this release.

## Pinned actions

The workflow pins each action to the same commit as the rdpkit template: `actions/checkout` v6,
`rust-lang/crates-io-auth-action` v1.0.6 and `dtolnay/rust-toolchain` (stable branch). Update a pin deliberately and
re-read the action's change log. `ci.yml` is untouched and still uses floating tags.

## The family

Every sibling crate needs its own copy of the workflow with `release.yml` as the workflow filename. Members of a
workspace publish with `cargo publish -p <member>`, leaves first. berkit is a leaf: it is published first, before
`pemkit`, `x509kit`, `tlskit` and the rest that depend on it.

## Exact commands (prepared 2026-12-05, not run)

State: every `Cargo.toml` that names a sibling carries `version = "0.1.0"` beside its `path`. `publish = false` is still set on
each crate and is removed in a separate commit only when that crate's turn comes.

`cargo package -p berkit` packages and verifies today (23 files, 59.0 KiB compressed). `berkit-cli` cannot be packaged until
`berkit` is on crates.io (`no matching package named berkit found`, by design).

1. `berkit` (first): remove `publish = false` from `crates/berkit/Cargo.toml`, commit, push, then from a clean checkout of
   `main`: `cargo publish -p berkit` (token the user supplies once; later releases use the trusted publisher and the `v*` tag).
2. `berkit-cli` (last of this repository): after `berkit` is indexed, remove `publish = false` from `crates/berkit-cli/Cargo.toml`,
   commit, push, then `cargo package -p berkit-cli` and `cargo publish -p berkit-cli`.

## Status

Published on crates.io at 0.1.0 on 2026-12-05: berkit and berkit-cli, with a trusted publisher entry (owner b1tninja-labs, workflow `release.yml`, environment `release`). A published version cannot be replaced: a change that should be released needs a version bump first, and a `v*` tag runs `release.yml` (the owner approves it as the `release` reviewer). The detached extras stay `publish = false`.

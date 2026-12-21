# Publishing to crates.io

Nothing here has been run. The crate is not published, `publish = false` is still set in `Cargo.toml`, and
`ROADMAP.md` D1 (the name) is the owner's decision. This page prepares the setup so that a release is a tag push.
It is adapted from the template in the `rdpkit` repository (`docs/publishing.md`, `.github/workflows/release.yml`).

Source for the Trusted Publishing facts below: the crates.io page <https://crates.io/docs/trusted-publishing> as
recorded in that template (read 2026-12-05 there, not re-read here). Re-read it before relying on a detail.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## What is published, and what is not

Only the library crate `x509kit` (this directory's package) is published. `extras/x509kit-cli` is a detached package
with its own `[workspace]`, depends on `pemkit` and `x509kit` by path and is **not** part of any release;
`.github/workflows/release.yml` runs `cargo publish` in the repository root only. What the package contains:
`docs/notes/packaging.md`.

## The path dependency blocks publishing, by design

`Cargo.toml` names `berkit = { path = "../berkit/crates/berkit" }`. `cargo package` and `cargo publish` refuse a
dependency without a version requirement ("all dependencies must have a version requirement specified when
packaging", observed). So the release workflow fails at `cargo publish` until `berkit` is published and the line
becomes `berkit = "<version>"` (a path may stay beside it: `berkit = { version = "<v>", path = "..." }`; cargo drops
the path when it packages). That change is deliberately not made yet; `docs/notes/packaging.md` lists every
conversion and the publish order.

## Prerequisites (from the template)

- The crate must **already be published**. The first publish needs an API token, made by the owner, used once from a
  terminal with `cargo login`, never stored in a repository or given to an agent. Trusted Publishing serves every
  later release.
- You must be an owner of the crate on crates.io.
- The repository must be on GitHub.

## One-time setup, in order (the owner's steps)

1. Check the name is still free (a public lookup: `https://crates.io/api/v1/crates/x509kit` answers 404 when free;
   `python names.py --crates x509kit` in the workspace does it). Names are first come.
2. Publish `berkit` first (its own repository's work), then change the `berkit` dependency here to a version
   requirement. Remove `publish = false` only when the owner says to publish.
3. From the crate directory: `cargo package --list` and `cargo publish --dry-run`; look at every file that would ship.
   With `publish = false` cargo refuses the dry run ("`x509kit` cannot be published"); the list is recorded in
   `docs/notes/packaging.md`.
4. The owner publishes version 0.1.0 once with an API token (`cargo login`, then `cargo publish`).
5. On crates.io: the crate's Settings, Trusted Publishing, Add, GitHub: repository owner `b1tninja-labs`, repository
   `x509kit`, workflow filename `release.yml`, environment `release`.
6. On GitHub: Settings, Environments, New environment `release`, with **required reviewers** and a deployment tag
   rule. This is the human gate before any release.
7. Revoke the first API token on crates.io (Account Settings, API Tokens) once Trusted Publishing works.

## A release

Bump `version` in `Cargo.toml`, commit, tag `v<version>` and push the tag. `release.yml` checks that the tag matches
the version, runs the checks of `ci` (fmt, clippy, test, doc, `cargo package --list`) with `berkit` checked out beside
the repository, waits for the `release` environment approval, takes a short-lived token from
`rust-lang/crates-io-auth-action` and runs `cargo publish`. A published version cannot be deleted from crates.io, only
yanked, so the dry run and the approval are the safety. Do not push a `v*` tag before steps 1 to 6 are done.

## Pinned actions

`release.yml` pins each action to a commit, the same pins as the template (not re-looked-up here): `actions/checkout`
`d23441a48e516b6c34aea4fa41551a30e30af803` (v6), `dtolnay/rust-toolchain`
`39008827e6b4319a349e9a42dfc90579dd25f1ca` (stable) and `rust-lang/crates-io-auth-action`
`3268eb413133e2960fa4ae0e963ca76380c54cd9` (v1.0.6). Update a pin deliberately. `ci.yml` is unchanged and still uses
floating tags.

## Exact commands (prepared 2026-12-05, not run)

State: `berkit = { version = "0.1.0", path = "../berkit/crates/berkit" }`; `publish = false` is still set and is removed in a
separate commit only when x509kit's turn comes.

`cargo package` fails today only because `berkit` is not on crates.io (`no matching package named berkit found`). After `berkit`
0.1.0 is indexed: remove `publish = false`, commit, push, then from a clean checkout of `main`: `cargo package` and
`cargo publish`. The detached `extras/x509kit-cli` is not published from here.

## Status

Published on crates.io at 0.1.0 on 2026-12-05: x509kit, with a trusted publisher entry (owner b1tninja-labs, workflow `release.yml`, environment `release`). A published version cannot be replaced: a change that should be released needs a version bump first, and a `v*` tag runs `release.yml` (the owner approves it as the `release` reviewer). The detached extras stay `publish = false`.

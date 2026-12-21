# Publishing to crates.io

Nothing here has been run. The crate is not published, `publish = false` is still set in `Cargo.toml`, and ROADMAP D4 (the
name) is the owner's decision. This page prepares the setup so that a release is a tag push. It is adapted from the
`rdpkit` template (`docs/publishing.md` and `.github/workflows/release.yml` there).

Source for the Trusted Publishing facts below: the crates.io page <https://crates.io/docs/trusted-publishing>, as recorded in
the template on 2026-12-05 (RFC 3691 is the design); **not re-read for this repository**. Re-read it before relying on a detail.

## What is published and what is not

Only the core crate `pemkit`. The packages under `extras/` (`pemkit-crypt`, `pemkit-cli`) are detached packages with an empty
`[workspace]` table, depend on `tlskit` and on `pemkit` by path and carry `publish = false`; `release.yml` does not build or
publish them. `pemkit-crypt` cannot be published before `tlskit` is, and `tlskit-pki` depends on `pemkit`, so the order matters
(`docs/notes/packaging.md`).

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a publish
token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the repository
owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## Prerequisites (from the crates.io page)

- The crate must **already be published**. The first publish needs an API token, made by the owner, used once from a terminal
  with `cargo login`, never stored in a repository or given to an agent. Trusted Publishing is for every later release.
- You must be an owner of the crate on crates.io.
- The repository must be on GitHub.

## One-time setup, in order

1. Check the name is still free (`python names.py --crates pemkit`, or `https://crates.io/api/v1/crates/pemkit`, which answers
   404 when free). Not checked by this preparation.
2. **Publish `berkit` first** and change the dependency: `berkit = { path = "../berkit/crates/berkit" }` becomes
   `berkit = "<version>"` (a path may stay next to the version: `berkit = { version = "0.1", path = "..." }`; cargo drops the
   path when packaging). Until then `cargo publish` and `cargo package` refuse with "dependency `berkit` does not specify a
   version", and **the `publish` job fails by design**.
3. `Cargo.toml` already carries `description`, `license`, `readme`, `repository`, five keywords, `categories`, `rust-version` and
   an `include` list. Remove `publish = false` only when the owner says to publish.
4. `cargo package --list` and `cargo publish --dry-run` from the crate directory: look at every file that would ship (the list
   is in `docs/notes/packaging.md`: `src`, `README.md`, `LICENSE`, `Cargo.toml`, no fixture).
5. The owner publishes version 0.1.0 once with an API token (`cargo login`, then `cargo publish`).
6. On crates.io: the crate's Settings, Trusted Publishing, Add, GitHub: repository owner `b1tninja-labs`, repository name
   `pemkit`, workflow filename `release.yml`, environment `release`.
7. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a deployment branch or tag rule.
   This is the human gate before any release.
8. Revoke the first API token on crates.io (Account Settings, API Tokens) once Trusted Publishing works.

## A release

Bump `version` in `Cargo.toml`, commit, tag `v<version>` and push the tag. `release.yml` checks out `pemkit` and the sibling
`berkit` (public repositories, no token), checks that the tag matches the version, runs the checks of `ci` (fmt, clippy, test,
doc, `cargo package --list`), waits for the `release` environment approval, takes a short-lived token from
`rust-lang/crates-io-auth-action` and runs `cargo publish`. A published version cannot be deleted from crates.io, only
yanked, so the dry run and the approval are the safety.

## Pinned actions

`release.yml` pins `actions/checkout` v6, `rust-lang/crates-io-auth-action` v1.0.6 and `dtolnay/rust-toolchain` (stable
branch) to the same commits as the template; the pins were copied, not re-looked-up. `ci.yml` still uses floating tags and was
left untouched.

## Exact commands (prepared 2026-12-05, not run)

State: `berkit = { version = "0.1.0", path = "../berkit/crates/berkit" }`; `publish = false` is still set and is removed in a
separate commit only when pemkit's turn comes.

`cargo package` fails today only because `berkit` is not on crates.io (`no matching package named berkit found`). After `berkit`
0.1.0 is indexed: remove `publish = false`, commit, push, then from a clean checkout of `main`: `cargo package` (verifies the
packaged build) and `cargo publish`. The detached extras (`pemkit-crypt`, `pemkit-cli`) are not published from here; they depend
on `tlskit` and need it indexed first.

## Status

Published on crates.io at 0.1.0 on 2026-12-05: pemkit, with a trusted publisher entry (owner b1tninja-labs, workflow `release.yml`, environment `release`). A published version cannot be replaced: a change that should be released needs a version bump first, and a `v*` tag runs `release.yml` (the owner approves it as the `release` reviewer). The detached extras stay `publish = false`.

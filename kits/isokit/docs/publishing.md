# Publishing isokit to crates.io

`isokit` 0.2.0 is on crates.io, published by `release.yml` with Trusted Publishing (checked 2026-12-13) and `publish = false` is gone from `Cargo.toml` (commit 02366f7).
The steps below were written before that. Releasing a later version is the owner's decision; the `rdpkit` session coordinates publishing after the owner logs in. This page prepares the setup so that a
release is a tag push. It follows `vhdkit`'s and `vmlinuxkit`'s `docs/publishing.md`. Trusted Publishing facts:
<https://crates.io/docs/trusted-publishing> (RFC 3691 is the design); re-read it before relying on a detail.

## What is published

One package, `isokit`, the library, with no dependencies. The command is a feature of the same package (`cargo install isokit --features cli`), not a second crate.

## `cargo package` results (2026-12-05)

`cargo package --list` shows the `include` allow-list of `Cargo.toml`: `src/**`, `tests/**`, `README.md`, `CHANGELOG.md`,
`LICENSE`, `PLAN.md`, `ROADMAP.md`, `docs/layout.md`, `docs/msrv.md`, `docs/sources.md`, `docs/publishing.md` and the tool
configuration. Not shipped: `AGENTS.md`, `CONTRIBUTING.md`, `.github`. No ISO, kernel or capture ships: the tests build
their volumes in code, and real images are read from a path in an environment variable by ignored tests.

`cargo publish --dry-run` is refused for a crate with `publish = false`; a real publish is the owner's act.

## One-time setup, in order

1. Check the name is free: `https://crates.io/api/v1/crates/isokit` answers 404 when free (it did on 2026-12-05).
2. Remove `publish = false` only when the owner says to publish.
3. The owner publishes `isokit` 0.1.0 once with an API token (`cargo login`); the token never enters the repository or an
   agent session.
4. On crates.io, for the crate: Settings, Trusted Publishing, GitHub: owner `b1tninja-labs`, repository `isokit`,
   workflow `release.yml`, environment `release`.
5. On GitHub: Settings, Environments, `release`, with required reviewers. The repository must exist first (ROADMAP D7).
6. Revoke the first API token once Trusted Publishing works.

## A release

Bump `version` in `Cargo.toml`, commit, tag `v<version>` and push the tag. The workflow checks the tag against the version,
runs the checks of `ci`, waits for the `release` approval, then publishes. A published version cannot be deleted, only
yanked.

## Pinned actions

`release.yml` pins `actions/checkout` v6, `rust-lang/crates-io-auth-action` v1.0.6 and `dtolnay/rust-toolchain` by
commit, copied from `vhdkit` (not re-verified here). `ci.yml` still uses floating tags.

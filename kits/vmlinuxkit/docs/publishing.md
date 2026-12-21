# Publishing vmlinuxkit to crates.io

`vmlinuxkit` 0.1.0 and `vmlinuxkit-cli` 0.1.0 were published on 2026-12-05 (checked against the crates.io API on
2026-12-13). Version 0.2.0 of both was published by pushing the tag `v0.2.0` (commit `f4f38c3`), through Trusted
Publishing: GitHub Actions run 49207690618, started 2026-12-14 03:46 UTC (2026-12-13 local), and crates.io records that
run id for both crates (checked against the API). Neither `Cargo.toml` sets `publish = false` any more. Publishing a
further version is the owner's decision. This page records the setup so that a release is a tag push. It follows `vhdkit`'s and `rdpkit`'s `docs/publishing.md`.
Trusted Publishing facts: <https://crates.io/docs/trusted-publishing> (RFC 3691 is the design); re-read it before relying
on a detail.

## What is published

| Package | Directory | Published? | Why |
|---|---|---|---|
| `vmlinuxkit` | `.` | yes, first | the library; no dependencies |
| `vmlinuxkit-cli` | `cli/` | yes, second | the `vmlinuxkit` command; depends on the library |

Both are members of one workspace, so the workflow uses `cargo publish -p <name>`, library first, then waits for the
index. `cli/Cargo.toml` names the library as `{ path = "..", version = "0.2.2" }`; cargo drops `path` on publish.

## `cargo package` results (2026-12-05)

- `vmlinuxkit`: see CHANGELOG for the state; `Cargo.toml` carries an `include` allow-list. Shipped: `src/**`,
  `tests/**`, `README.md`, `CHANGELOG.md`, `LICENSE`, `PLAN.md`, `ROADMAP.md`, `docs/layout.md`, `docs/msrv.md`,
  `docs/sources.md`, `docs/publishing.md` and the tool configuration. Not shipped: `AGENTS.md`, `CONTRIBUTING.md`,
  the unverified `docs/facts-*.md`, `.github`. No kernel, initrd, UKI or capture ships: the tests build their images
  in code, and the real-kernel check reads a path from an environment variable.
- `vmlinuxkit-cli`: `cargo package --list` is clean. Before the library was on crates.io, `cargo package` could not
  verify it, because it resolves `vmlinuxkit` from the index.

A real publish is the owner's act.

## One-time setup, in order

Steps 1 to 3 are done for 0.1.0. Steps 4 and 5 are done: the 0.2.0 run published both crates from the `release`
environment. Whether that environment has required reviewers, and whether step 6 is done, is not recorded in this
repository.

1. Check the names are free: `https://crates.io/api/v1/crates/vmlinuxkit` and `.../vmlinuxkit-cli` answer 404 when free.
2. Remove `publish = false` from both packages only when the owner says to publish.
3. The owner publishes `vmlinuxkit` 0.1.0, then `vmlinuxkit-cli` 0.1.0, once each with an API token (`cargo login`);
   the token never enters the repository or an agent session.
4. On crates.io, for each crate: Settings, Trusted Publishing, GitHub: owner `b1tninja-labs`, repository
   `vmlinuxkit`, workflow `release.yml`, environment `release`.
5. On GitHub: Settings, Environments, `release`, with required reviewers.
6. Revoke the first API token once Trusted Publishing works.

## A release

Bump `version` in both `Cargo.toml` files (and the library version `cli/Cargo.toml` asks for) to the same value, commit, tag `v<version>` and push the tag. The workflow
checks the tag against both versions, runs the checks of `ci`, waits for the `release` approval, then publishes the
library, waits for the index and publishes the command. A published version cannot be deleted, only yanked.

## Pinned actions

`release.yml` pins `actions/checkout` v6, `rust-lang/crates-io-auth-action` v1.0.6 and `dtolnay/rust-toolchain` by
commit, copied from `vhdkit` (not re-verified here). `ci.yml` still uses floating tags.

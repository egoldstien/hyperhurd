# Publishing to crates.io

Nothing here has been run and neither crate is published. The owner removed `publish = false` from both manifests on
2026-12-05, so **nothing but the `release` environment approval now stops a `v*` tag from publishing**. This page prepares the setup so that a release is a tag
push. No `v*` tag has been pushed, and no `cargo publish` (not even a dry run) has been run.

Template: the rdpkit sibling's `release.yml` and `publishing.md`. Source for the Trusted Publishing facts: the crates.io
page <https://crates.io/docs/trusted-publishing>, as recorded in that template on 2026-12-05 (RFC 3691 is the design);
re-read it before relying on a detail.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## What the owner does (not an agent)

1. Check the names `efikit` and `efikit-cli` are still free (`https://crates.io/api/v1/crates/<name>` answers 404 when
   free; first come, first served; trademarks are not checked).
2. Make sure the steps under "Before the first release" below are done.
3. Publish version 0.1.0 of **each** crate once with an API token (`cargo login`, then `cargo publish`; `efikit` first). The
   token is made by the owner, never stored in a repository, never given to an agent. Trusted Publishing is for every later
   release; a crate must already exist on crates.io.
4. On crates.io, for each crate: Settings, Trusted Publishing, Add, GitHub: owner `b1tninja-labs`, repository `efikit`,
   workflow filename `release.yml`, environment `release`.
5. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a tag rule. This is the human
   gate before any release.
6. Revoke the first API token once Trusted Publishing works.

## Before the first release (not done yet)

- **Path dependency: done.** `efikit-cli/Cargo.toml` now has `efikit = { path = "..", version = "0.1.0" }`; the path is
  used inside this repository and removed from the packaged manifest. The library has no dependency. Because of it,
  `cargo package` for `efikit-cli` cannot verify until `efikit` 0.1.0 is on crates.io (it stops with "no matching package
  named `efikit` found"); only its file list can be checked before that.
- **Publish order.** `efikit` first, then `efikit-cli`. `efikit-cli` is not a workspace member (it has its own
  `Cargo.lock`), so it is published with `--manifest-path`, as `release.yml` does; `cargo publish -p` would not find it.
  `cargo publish` waits until the new version is visible in the index before returning.
- **Versions.** Both crates are at 0.1.0 and `release.yml` requires the tag `v<version>` to match **both** manifests, so
  bump them together.
- **Pins.** `release.yml` pins each action to a commit, copied from the rdpkit template (`actions/checkout` v6,
  `dtolnay/rust-toolchain` stable, `rust-lang/crates-io-auth-action` v1.0.6). Re-read them before the first use. `ci.yml`
  still uses floating tags.

## A release

Bump both versions, commit, tag `v<version>` and push the tag. `release.yml` checks the tag against both manifests, runs
the checks of `ci` for the library and for the command-line crate plus `cargo package --list`, waits for the `release`
environment approval, takes a short-lived token from `rust-lang/crates-io-auth-action` and publishes `efikit`, then
`efikit-cli`. A published version cannot be deleted from crates.io, only yanked.

## What would ship (`cargo package`, 2026-12-05)

Both manifests carry an `include` allow-list, so a new file ships only if it is named there. `cargo package --allow-dirty` (a
local build of the tarball; nothing is uploaded) built **`efikit` 0.1.0 and verified it compiles**. The tarball holds:
`Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock`, `.cargo_vcs_info.json`, `LICENSE`, `README.md`, `CHANGELOG.md`, `ROADMAP.md`,
`PLAN.md`, `clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `docs/cli.md`, `docs/layout.md`, `docs/msrv.md`,
`docs/publishing.md`, `src/{auth,boot,error,esp,ffs,fv,guid,lib,sig,text,var,varstore}.rs` and
`tests/{auth,boot,esp,hostile,sig,smoke,store,var}.rs`.

Left out on purpose: `.github/`, `AGENTS.md`, `efikit-cli/` (its own crate), `.gitignore`, `CONTRIBUTING.md`, and
**`docs/sources.md`**, which records what was read from the UEFI and PI specifications with short quoted fragments (uefi.org
grants read-only use); it stays in the GitHub repository. The package holds no NVRAM file, no `db` or `dbx` dump, no
signed binary, no capture and no file from `D:\hyperv`: every test input is hand-built bytes, and the only constants taken
from the specifications are GUIDs, field sizes and names.

`efikit-cli`: its file list is `Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock`, `.cargo_vcs_info.json`, `src/main.rs` and
`README.md`, `LICENSE`, `tests/cli.rs`; its tarball cannot be built yet (above).

## Could not verify

- `cargo package` for `efikit-cli`: it needs `efikit` on crates.io, so its tarball has not been built.
- The workflow has never run; the pins, the `release` environment and the trusted-publisher entries do not exist yet.

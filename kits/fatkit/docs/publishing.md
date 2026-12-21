# Publishing to crates.io

`fatkit` and `fatkit-cli` 0.1.0 are on crates.io (seen with `cargo info` on 2026-12-13). The owner removed
`publish = false` on 2026-12-05. This page records the setup for later releases. It was written before the first
publish; this repository holds no `v*` tag. The GitHub `release` environment exists (required reviewer, tags `v*` only;
checked 2026-12-13). Whether the trusted-publisher entries exist on crates.io has not been checked. The pattern is the one in `rdpkit`'s `docs/publishing.md`, adapted for a workspace of two
publishable crates.

Source for the Trusted Publishing facts: the crates.io page <https://crates.io/docs/trusted-publishing> as summarised
in `rdpkit`'s page (read 2026-12-05); this session did not re-read it. Re-read it before relying on a detail, since
crates.io changes.

## What publishes, and what never does

| Member | Published? | Why |
|---|---|---|
| `fatkit` (root) | yes, first | the library: `no_std`, no dependencies, no `unsafe` |
| `fatkit-cli` | yes, second | the tool; depends on `fatkit` (version and path) and on `diskkit` and `vhdkit` from crates.io |
| `fatkit-allocprobe` | **never** | holds the only `unsafe` in the repository (a counting global allocator) and exists to test the library; it stays `publish = false` permanently and is not a member of the workspace, so the release workflow cannot reach it |

## What `cargo package` ships (checked 2026-12-05)

Both manifests carry an `include` allow-list (so nothing new ships by accident), not an exclude list. `cargo package -p
fatkit` was run locally on a clean tree (it uploads nothing; `cargo publish --dry-run` refuses a `publish = false` crate,
so it is not the check) and the packaged crate **verifies** (it builds from its own tarball).

- **`fatkit` ships (56 files at 0.1.1):** `src/`, `tests/` (including the env-gated tests, which skip without their environment
  variables), `docs/layout.md`, `msrv.md`, `sources.md`, `publishing.md`, `tools/make_fixtures.ps1` and
  `tools/populate.py` (the generator of the test volumes, not its output), `README.md` (the crate documentation),
  `CHANGELOG.md`, `ROADMAP.md`, `PLAN.md`, `CONTRIBUTING.md`, `LICENSE`, the lint and toolchain files, `Cargo.toml`,
  `Cargo.lock`.
- **Does not ship:** agent instructions (`AGENTS.md`), CI workflows (`.github/`), any volume image or capture, the
  Docker fixture output (it is written outside the repository), `.claude/`, anything from `D:\hyperv`, the nested
  `fatkit-cli/` and `fatkit-allocprobe/` packages.
- **Specification text.** The Microsoft FAT specification and its extract are never in the repository and do not ship.
  `docs/sources.md` ships: it holds field names, offsets and numbers read from the specification and our own wording,
  with a few quoted phrases of under a dozen words each, and it names the document. A search of the packaged files for
  the agreement's and the document's own text found only that title. Whether to keep `docs/sources.md` in the package
  is a judgment for the owner: it is the audit trail for every constant, but the licence question for the specification
  (`ROADMAP.md`, D-F1) is open, and removing it from `include` is a one-line change.
- `tests/real_volume.rs` and `tests/common/real.rs` ship: they name no image and carry no volume content.
- **`fatkit-cli` ships:** `src/`, `tests/cli.rs`, `tests/common/vhdx.rs`, `README.md`, `Cargo.toml`, `Cargo.lock`.

## Before a later release

1. **Versions move together.** The workflow refuses a tag unless it equals both crates' `version`, and the `fatkit`
   version in `fatkit-cli`'s dependency must be bumped with them.
2. **Verify both packages** with `cargo package -p fatkit` and, once the new library version is on crates.io,
   `cargo package -p fatkit-cli`.

## Trusted Publishing setup (the owner, not an agent)

1. On crates.io, for **each** of the two crates: Settings, Trusted Publishing, Add, GitHub: repository owner
   `b1tninja-labs`, repository `fatkit`, workflow filename `release.yml`, environment `release`.
2. On GitHub: Settings, Environments, New environment named `release`, with required reviewers and a tag rule. This is
   the human gate before any release.
3. Revoke any long-lived API token used for the first publish once Trusted Publishing works.

## A release

Bump `version` in both manifests (and the `fatkit` version in `fatkit-cli`'s dependency), commit, tag `v<version>` and
push the tag. `.github/workflows/release.yml` checks the tag against both versions, runs the same checks as `ci`, runs
`cargo package --list` for both crates, waits for the `release` environment approval, takes a short-lived token from
`rust-lang/crates-io-auth-action` and runs `cargo publish -p fatkit`, then `cargo publish -p fatkit-cli`. A published
version cannot be deleted from crates.io, only yanked, so the listing and the approval are the safety.

## Pinned actions

`release.yml` pins each action to the commit `rdpkit`'s workflow uses (`actions/checkout` v6,
`dtolnay/rust-toolchain` stable, `rust-lang/crates-io-auth-action` v1.0.6). Those pins were **copied, not re-looked-up**
by this session. `ci.yml` still uses floating tags; pin them the same way when it is next edited.

## What could not be verified here

- That the pinned commits are the ones the tags name (no GitHub API call was made).
- That the trusted-publisher entries exist on crates.io for both crates.

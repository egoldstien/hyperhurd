# Publishing to crates.io

**State (2026-12-16).** `diskkit`, `diskkit-cli` and `diskkit-vhdx-cli` **0.1.0** were published to crates.io on 2026-12-05
(checked 2026-12-16 with `https://crates.io/api/v1/crates/<name>`: one version each, none yanked; `diskkit` at
16:46 UTC, `diskkit-cli` at 18:50, `diskkit-vhdx-cli` at 19:40). A published version is immutable. No `Cargo.toml` has
`publish = false` any more (owner decision, 2026-12-05). The tree has changed since: the root crate gained a `std` feature
(`diskkit::file::FileSource`) and `diskkit-cli` now depends on it, so `diskkit-cli` cannot be packaged against the
published `diskkit` 0.1.0. A new version is needed, and **the number is the owner's decision and is not yet chosen: next
version: owner to choose (0.1.1 or 0.2.0)**. No version in any manifest has been bumped. The sections below were
written before the first publish and are kept as the record of the setup; where they say "not published" or "still a
path", read them with this state in mind.

**Owner steps still needed before a release (2026-12-19):**

1. Choose the version (0.1.1 or 0.2.0) and bump `version` in `Cargo.toml` and `diskkit-cli/Cargo.toml`, and the
   `diskkit` requirement in `diskkit-cli/Cargo.toml` to the same number (keep `features = ["std"]`). The workflow
   refuses a tag unless all three agree.
2. Decide whether to yank 0.1.0 of any crate. Yanking hides a version from new resolution but does not delete it; it is
   not required by the release and nothing here does it.
3. On crates.io, check that each crate you will publish through the workflow (`diskkit`, `diskkit-cli`) has a Trusted
   Publishing entry (repository `b1tninja-labs/diskkit`, workflow `release.yml`, environment `release`). Whether the
   entries exist is not recorded; 0.1.0 was published with a token, so they may be absent.
4. The GitHub `release` environment already exists with a required reviewer and a `v*` tag policy (reported by the
   owner; not re-read here).
5. Push the tag `v<version>`. This page and the agents do not.

This page prepares the setup so that a release is a tag push. It follows the template of `rdpkit` (`docs/publishing.md`
and `.github/workflows/release.yml` on its local branch). Whether the trusted-publisher entries and the workflow have been
used is not recorded here.

Source for the Trusted Publishing facts: the crates.io page <https://crates.io/docs/trusted-publishing>, as recorded in
the rdpkit page (read 2026-12-05 there, **not re-read here**). Re-read it before relying on a detail.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## Crates and publish order

| Crate | Directory | Depends on | Publish |
|---|---|---|---|
| `diskkit` | `.` | nothing | first |
| `diskkit-cli` | `diskkit-cli/` | `diskkit` by path and version (`features = ["std"]`) | second, once the new `diskkit` is on crates.io (the workflow retries while the index catches up) |
| `diskkit-vhdx-cli` | `diskkit-vhdx-cli/` | `diskkit-cli`, `diskkit`, and `vhdkit` by path | 0.1.0 is on crates.io (2026-12-05). It needs `vhdkit` beside this repository to build from a checkout, so it is outside the default gates and **the workflow does not publish it** |

The three are separate crates, not one Cargo workspace, so the workflow publishes the root with `cargo publish` and the
CLI with `cargo publish` from `diskkit-cli/`, not `cargo publish -p`. Moving to a workspace would be a layout change for the
owner to decide; the order above would then be `cargo publish -p diskkit`, then `-p diskkit-cli`.

### Path dependencies (changed 2026-12-05)

Each sibling dependency carries `version = "0.1.0"` next to its `path` (it is a path **and** a version, not a bare path): `diskkit-cli` has
`diskkit = { version = "0.1.0", path = ".." }`; `diskkit-vhdx-cli` has the same for `diskkit`, `diskkit-cli` and
`vhdkit` (`../../vhdkit`). Cargo uses the path in a checkout and the version when packaging.

### `cargo package` results (2026-12-05, nothing uploaded)

These are the results before the first publish; the three 0.1.0 crates were published the same day.

- `diskkit`: `cargo package` **verified** (34 files, 298 KiB, 83 KiB compressed; the verify build compiled). The tree
  now lists **38 files** (`cargo package --list`, 2026-12-16), among them `src/file.rs`, `docs/cli.md` and
  `tests/common/gpt4096/` (`head.bin`, `mod.rs`, `tail.bin`); which of the 34 were already there was not diffed, and the
  verify build was not re-run.
- `diskkit-cli`: `cargo package` stopped with "no matching package named `diskkit` found" because `diskkit` was not on
  crates.io yet. That reason is gone, but a new one replaces it: the tree's `diskkit-cli` uses the `std` feature, which
  the published `diskkit` 0.1.0 lacks, so packaging it needs a new `diskkit` version on crates.io first.
- `diskkit-vhdx-cli`: the same, for `diskkit`, `diskkit-cli` and `vhdkit`.

**`diskkit-vhdx-cli` and further publishes.** Its `vhdkit` dependency is `version = "0.1.0"` plus a sibling path; `vhdkit`
0.1.0 and 0.1.1 are both on crates.io (checked 2026-12-19), so the requirement resolves from the registry when packaging.
A new `diskkit-vhdx-cli` version is worth publishing only if its own code or its `diskkit`/`diskkit-cli` requirements
change (its `diskkit` and `diskkit-cli` requirements are `0.1.0`-compatible; whether the current tree still builds against
the published 0.1.0 pair was not tested). If
the owner wants one, it is a manual `cargo publish` from `diskkit-vhdx-cli/` after `diskkit-cli` is up, with `vhdkit`
checked out as a sibling and its `diskkit`/`diskkit-cli` requirements raised to the new numbers; it is not in the workflow
because a CI checkout has no sibling `vhdkit` and the workflow's version check does not cover it. Its `Cargo.toml` now has
`readme`, `repository`, `keywords` and `categories` (added 2026-12-19; the 0.1.0 on crates.io lacks them, and they appear
only with a new version). Its `cargo package` was not run from this worktree because the sibling `vhdkit` is absent there.

**What blocks the next release:** the owner choosing the version number, then publishing `diskkit` first, then
`diskkit-cli` (and `diskkit-vhdx-cli` if wanted) against it.

## One-time setup, in order (the owner does these)

Steps 1 to 4 were done by the owner on 2026-12-05 (the three crates exist); steps 5 to 7 are not recorded here as done or not.

1. Check the names are still free (a public lookup: `https://crates.io/api/v1/crates/<name>` answers 404 when free):
   `diskkit` and `diskkit-cli`. Names are first come. `PLAN.md` records a check on 2026-12-04; they are now taken by
   these crates.
2. `Cargo.toml` of each published crate has `description`, `license` (Apache-2.0), `repository`, `readme`, at most five
   `keywords`, `categories`, `version` and `rust-version` (1.85). They are set for `diskkit`; check `diskkit-cli`.
   `publish = false` has been removed from every manifest.
3. `cargo package --list` from each crate directory, and look at every file that would ship (below). `cargo publish
   --dry-run` is now possible, since `publish = false` is gone.
4. The owner publishes version 0.1.0 of each crate once with an API token (`cargo login`, then `cargo publish`), made by
   the owner, used once from a terminal, never stored in a repository or given to an agent.
5. On crates.io, for each crate: Settings, Trusted Publishing, Add, GitHub: repository owner `b1tninja-labs`, repository
   name `diskkit`, workflow filename `release.yml`, environment `release`.
6. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a deployment branch or tag
   rule. This is the human gate before any release.
7. Revoke the first API token on crates.io once Trusted Publishing works.

## What would ship (`cargo package --list`, 2026-12-05; root crate re-listed 2026-12-16)

`diskkit`: `Cargo.toml`, `Cargo.lock`, `Cargo.toml.orig`, `.cargo_vcs_info.json`, `LICENSE`, `README.md`,
`CHANGELOG.md`, `PLAN.md`, `ROADMAP.md`, `docs/cli.md`, `docs/layout.md`, `docs/msrv.md`, `docs/publishing.md`,
`docs/sources.md`, every file under `src/`, the test sources `tests/*.rs`, `tests/common/mod.rs` and
`tests/common/gpt4096/` (38 files on 2026-12-16; the 2026-12-05 list was 34). The list comes from the `include` entry in
`Cargo.toml`, so a new file ships only if it matches. A search of the list for `.claude`, `vhdx` and `hyperv` finds
nothing; it now does find `.bin`, see below.

- The real Windows disk is not stored: its test reads its bytes from the directory named by `DISKKIT_REAL_GPT_DIR`,
  outside the repository. **`tests/common/gpt4096/head.bin` and `tail.bin` do ship**: they are fragments (LBA 0 to 5 and
  the last five blocks) of an 8 MiB file the owner's tooling wrote with util-linux `sfdisk`, every other byte of which
  was zero (`docs/sources.md`, "4096-byte logical blocks"). They are a tool-written image, not a capture of a user's disk.
- `docs/sources.md` and `PLAN.md` ship. They contain the project's own notes: field offsets and layout facts written in
  words and tables, short quotations of single sentences, the URLs of the sources, and Microsoft's documented partition
  type GUIDs. They do not contain specification text reproduced at length. **Needs the owner's eye** before the first
  publish: if shipping them is not wanted, remove `/docs/**` and `/PLAN.md` from `include`.
- The other test sources are hand-built images in code; none holds a capture.

`diskkit-cli` (checked 2026-12-05): `Cargo.toml`, `Cargo.lock`, `Cargo.toml.orig`, `.cargo_vcs_info.json`, `README.md`, `LICENSE`,
`clippy.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `src/lib.rs`, `src/main.rs` and `tests/cli.rs`. Its tests write hand-built
images to a temp directory and delete them; nothing from a real disk ships.

## A release

(The first release, 0.1.0, is done. The next version number is the owner's: 0.1.1 or 0.2.0, not yet chosen.)

Bump `version` in `Cargo.toml` and `diskkit-cli/Cargo.toml`, and the `diskkit` requirement in `diskkit-cli/Cargo.toml`,
commit, tag `v<version>` and push the tag. This page does not push a tag. `.github/workflows/release.yml`:

- **verify** fails unless the tag is `vX.Y.Z` and equals the version of both `diskkit` and `diskkit-cli`, and
  `diskkit-cli`'s `diskkit` requirement is `X.Y.Z` (or `^X.Y.Z`) with `features = ["std"]`;
- **verify** fails when crates.io already has that version of either crate (a read-only request to
  `https://crates.io/api/v1/crates/<name>/<version>` with a descriptive User-Agent; HTTP 404 passes, 200 fails, anything
  else fails because the answer is unknown);
- **verify** runs at least what `ci.yml` runs: fmt, clippy and test with and without `--all-features`, doc with
  `-D warnings`, the MSRV (1.85) test, and the same for `diskkit-cli` with `--all-features`; plus a real `cargo package`
  for `diskkit`. For `diskkit-cli` it runs only `cargo package --list`: a real package build resolves `diskkit` from
  crates.io, where the new version does not exist until the publish job has uploaded it;
- **publish** waits for the `release` environment approval, repeats the version-exists check, takes a short-lived token
  from `rust-lang/crates-io-auth-action` and runs `cargo publish` for the library and then, with retries while the index
  catches up, for the CLI.

A published version cannot be deleted from crates.io, only yanked, so these checks and the approval are the safety. The
workflow has never run; nothing in it was exercised on a runner, and the shell and Python steps were checked locally
only (the tag logic against `v0.1.0`, `v0.1.1` and a malformed tag; the crates.io status codes with `curl`).

## Pinned actions

Looked up with `gh api` on 2026-12-19 (read-only):

- `actions/checkout` is pinned at `d23441a4...`, which is the `v6` tag. The latest release is **v7.0.1** (2026-07-20), so the
  pin is older; it was left as is, a deliberate update for the owner.
- `dtolnay/rust-toolchain` is pinned at `39008827...` (2026-11-15), behind the tip of its `stable` branch (`e3de266...`,
  2026-12-10). The action has no release tags, only branches; older, left as is.
- `rust-lang/crates-io-auth-action` is pinned at `3268eb41...`, the `v1.0.6` tag, the latest release (2026-10-21). Current.

`ci.yml` still uses floating tags (`actions/checkout@v4`, `dtolnay/rust-toolchain@stable`, `@1.85`); pin them the same way
when it is next edited. Update a pin deliberately and re-read the action's change log.

## Status per crate

| Crate | Done | Could not verify | Needs the user |
|---|---|---|---|
| `diskkit` | `Cargo.toml` metadata, `include` list, `release.yml`, this page, 0.1.0 published 2026-12-05 | whether `release.yml` has ever run (it has not been exercised on a runner); the crates.io page not re-read | the next version number (0.1.1 or 0.2.0), the bump, the tag, the trusted-publisher entry if not done, whether to yank 0.1.0 |
| `diskkit-cli` | metadata set, 0.1.0 published 2026-12-05; the workflow checks its version and `diskkit` requirement | whether it can package: it needs the `std` feature, absent from `diskkit` 0.1.0; only verifiable after the new `diskkit` is on crates.io | the next version, published by the workflow after `diskkit` |
| `diskkit-vhdx-cli` | 0.1.0 published 2026-12-05; `readme`, `repository`, `keywords`, `categories` added to `Cargo.toml` | `cargo package` (needs the sibling `vhdkit`) | the next version, only if wanted, by hand (not in the workflow) |

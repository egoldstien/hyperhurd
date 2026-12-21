# Publishing to crates.io

`bootkit` 0.1.0 and `bootkit-cli` 0.1.0 are on crates.io (uploaded 2026-12-05), both built from commit `c65e565`,
which removed `publish = false` from both `Cargo.toml` files on the owner's decision. crates.io records no Trusted
Publishing data for either upload. On 2026-12-13 the public GitHub repository `b1tninja-labs/bootkit` had no tag and
`release.yml` had no run. This page records the setup so that a later release of the library is a tag push. It follows
the family template (`rdpkit`'s `docs/publishing.md` and `.github/workflows/release.yml`, read 2026-12-05).

Trusted Publishing facts come from the crates.io page <https://crates.io/docs/trusted-publishing> as summarised in the
template; re-read that page before relying on a detail, since crates.io changes.

## What is prepared in the repository

- `.github/workflows/release.yml`: runs on `v*` tags; a `verify` job (tag equals the `bootkit` version, `cargo fmt
  --all --check`, `clippy --workspace -D warnings`, `cargo test --workspace`, `cargo doc` with `-D warnings`,
  `cargo package --list -p bootkit`) in front of a `publish` job in the GitHub environment `release` with
  `id-token: write`, using `rust-lang/crates-io-auth-action` and `cargo publish -p bootkit`. The action commit pins
  are the template's (checkout v6, `dtolnay/rust-toolchain` stable, crates-io-auth-action v1.0.6); update a pin
  deliberately. It publishes the library only.
- `Cargo.toml` metadata for both crates: `description`, `license` (Apache-2.0), `readme` (library), `repository`
  (`https://github.com/b1tninja-labs/bootkit`, created 2026-12-05), five keywords at most, `categories`,
  `rust-version` 1.85. Both crates set an `include` allow-list.
- `ci.yml` still uses floating action tags; pin them the same way when it is next edited.

## What would ship (`cargo package --list -p bootkit`, 2026-12-05)

The list below was taken before 0.1.0 was released. The published `bootkit` 0.1.0 archive has 36 files (39,260 bytes
compressed); it has no `.gitignore`, and its `docs/` also holds `publishing.md`. The sources added since (see
`CHANGELOG.md`) are not in it.

- Source: `src/{bls,grub,lib,loader,mbr,sbat,sector}.rs`.
- Tests: `tests/*.rs` (stubs and tests that build their inputs in memory; there are **no boot sectors, disk images,
  captures or other binary files** in the repository, and no specification text: `docs/sources.md` holds names, URLs,
  hashes and short descriptions, not quoted specifications).
- Documents: `README.md`, `CHANGELOG.md`, `ROADMAP.md`, `PLAN.md`, `AGENTS.md`, `CONTRIBUTING.md`, `LICENSE`,
  `docs/{layout,msrv,sources}.md`.
- Configuration: `Cargo.toml`, `Cargo.lock`, `clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `.gitignore`,
  `.cargo_vcs_info.json`.
- Not shipped: `.github/`, `.claude/`, `target/`, and `bootkit-cli/` (a separate package).

The published `bootkit-cli` 0.1.0 holds `src/main.rs`, `tests/bcd.rs`, `tests/cli.rs`, `README.md`, `LICENSE` and Cargo's
manifest, lock and VCS files. Re-run the list before each
release; if a test ever needs a real boot sector or image, keep it out of the package with `exclude`.

## Packaging checks (2026-12-05)

- `cargo package -p bootkit` **verifies** (it builds the packaged copy): 36 files, 107.6 KiB (36.0 KiB compressed), chosen by an
  `include` allow-list in `Cargo.toml` (source, tests, markdown documents, `LICENSE`, configuration). No boot sector, image,
  capture or credential is in the list.
- `cargo package -p bootkit-cli` **cannot verify yet**: it fails with "no matching package named `bootkit` found" because
  the dependency is not on the crates.io index. Its list was checked only: `Cargo.toml`, `README.md`, `LICENSE`,
  `src/main.rs`, `tests/bcd.rs`, `tests/cli.rs`. That was before `bootkit` 0.1.0 was on the index.

## Path dependencies

(Already done 2026-12-05: `bootkit-cli` carries `version = "0.1.0"` next to its path.)

- `bootkit-cli/Cargo.toml`: `bootkit = { path = "..", version = "0.1.0" }`; publish `bootkit` first.
- (Unreleased, since owner decision D2 on 2026-12-19: `bootkit` depends on `pekit` 0.1.0 and `fatkit` 0.1.0, and optionally
  (feature `mbr-records`, off by default) on `diskkit` 0.1.0, all on the index, so the order below is unchanged; 0.1.0 as
  published had no dependency.) Any other neighbour crate (`efikit`, ...) that a later row adds must be published first.

## Publish order

1. `bootkit` (the library). Its dependencies (`pekit`, `fatkit`, and the optional `diskkit`) are already on the index, so it goes first.
2. `bootkit-cli`, only after the `bootkit` version it needs is on the index. `release.yml` does not publish it.
   Publishing it by Trusted Publishing needs its own entry (crates.io registers one repository, workflow file and
   environment per crate) and either a second job or a second workflow.

The repository's `bootkit-cli` uses `bootkit::eltorito`, which the published `bootkit` 0.1.0 does not have. Its next
release needs a newer `bootkit` published first and the `version` beside its path dependency raised to it.

## One-time setup, in order (the user does these; an agent must not)

1. The crate names: taken by these crates since 2026-12-05.
2. The GitHub repository exists (done 2026-12-05).
3. `publish = false` is removed (done, commit `c65e565`).
4. `0.1.0` is on crates.io (done 2026-12-05). Trusted Publishing needs the crate to exist already; an API token is
   never stored in a repository or given to an agent.
5. On crates.io: the crate's Settings, Trusted Publishing, Add, GitHub: owner `b1tninja-labs`, repository `bootkit`,
   workflow filename `release.yml`, environment `release`.
6. On GitHub: the environment `release` exists with a required reviewer and a deployment rule for `v*` tags (read
   2026-12-13). This is the human gate before any release.
7. Revoke the first API token on crates.io once Trusted Publishing works.

Steps 5 and 7 are on crates.io and have not been checked from here.

`cargo package --list` and a local `cargo package` upload nothing and are the checks to run before a release. Agents do
not run `cargo publish`, not even a dry run (`AGENTS.md`).

## A release

Bump `version` in `Cargo.toml` (0.1.0 is taken), move the `CHANGELOG.md` entries under the new version, commit, tag
`v<version>` and push the tag (the user does this). The workflow checks that
the tag matches the version, runs the checks, waits for the `release` environment approval, takes a short-lived token
and runs `cargo publish -p bootkit`. A published version cannot be deleted, only yanked.

# Publishing to crates.io

Prepared 2026-12-05 from the template in rdpkit's `release.yml` and `publishing.md`. On the owner's word in chat on
2026-12-05 ("go ahead", for the "hash and SBAT only" 0.1.0) the public repository `b1tninja-labs/sbkit` was created, the
`release` environment set up, and the crates published with the owner's cargo token (never read by an agent). No `v*`
tag has been pushed; a tag push triggers `release.yml`. The crates.io Trusted Publisher entry is **not** set up yet (a
browser step the owner does).

Trusted Publishing facts are as rdpkit's note records them from <https://crates.io/docs/trusted-publishing> (read there on
2026-12-05; RFC 3691 is the design). Re-read that page before relying on a detail.

## What would ship

`Cargo.toml` has an `include` allow-list (the pattern of vhdkit's `Cargo.toml`): `src/**`, `tests/**`, `README.md`,
`CHANGELOG.md`, `LICENSE`, `PLAN.md`, `ROADMAP.md`, `docs/layout.md`, `docs/msrv.md`, `docs/sources.md`,
`docs/publishing.md` and the toolchain and lint configuration. `cargo package --list --allow-dirty` on 2026-12-05 lists
38 files (those plus `Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock` and `.cargo_vcs_info.json`), and `cargo package
--allow-dirty` **builds and verifies** a 38.1 KiB compressed `.crate` locally (nothing uploaded; `cargo package` works with
`publish = false`, `cargo publish --dry-run` refuses it). Checked: no binary, no signature database dump, no capture, no
signed image, nothing from `D:\hyperv`, no `.claude` folder, no workflow, no `AGENTS.md`, no specification text beyond the
short paraphrases in `docs/sources.md` (the UEFI text is licensed to read only; `sources.md` cites sections and does not
copy them). `sbkit-cli/` is a separate package. Re-run the listing before every release; a test that needs a real dump must
read it from `SBKIT_REAL_DIR`, never from a packaged file.

## Dependencies and the order

- `sbkit` (the library) has **no dependency**: nothing to convert.
- `sbkit-cli` depends on `sbkit`, `efikit` and `pekit`. Each path dependency now carries `version = "0.1.0"` next to its
  path (`sbkit-cli/Cargo.toml`), which is what `cargo publish` needs: it drops the path and resolves the version from
  crates.io. **`efikit` and `pekit` must be published first** (they are independent of each other), then `sbkit`, then
  `sbkit-cli`. `cargo package` of the CLI fails today with "no matching package named `efikit` found", which is the
  expected block, not a defect. If either sibling's version differs when it is published, change the number here first.
  Until then the CLI is a lab tool that cannot build from a clone of the sbkit repository alone, so **the workflow checks
  the library only**; when `efikit` and `pekit` are on crates.io, add `working-directory: sbkit-cli` steps to `verify` and
  a second `cargo publish` for the CLI.
- `efikit` and `pekit` have their own sessions and their own publishing decisions; this file does not decide them.

## Is it ready? No. What blocks the first publish

Metadata, workflow and the package are ready. The crate is not worth publishing yet: the library does two things (digest
lookup in db and dbx hash entries, SBAT comparison). A useful first version needs at least: the trait seam with a fake
verifier (`sb.seam.*`), the certificate rows (`sb.db.cert-match`, `sb.dbx.x509-sha`, `sb.dbx.x509-cert`, `sb.tbs-hash`), the
verdict shape with its trace (`sb.verdict.shape`), the mode rows (`sb.mode.enforcement`), the hostile-input rows
(`sb.hostile.*`) and at least one real dbx through `sb.real.dbx`. Also pending: the owner's answers to D1 to D8, and the
name check on the day (`PLAN.md`: free on 2026-12-04).

## One-time setup, in order (the owner does all of it)

1. Check the name is still free: `https://crates.io/api/v1/crates/sbkit` answers 404 when free. It was free on
   2026-12-04 (`PLAN.md`); trademarks were not checked.
2. Make `Cargo.toml` publishable: it already has `description`, `license`, `readme`, `repository`, five keywords
   (`secure-boot`, `uefi`, `dbx`, `sbat`, `no-std`), categories (`os`, `parser-implementations`, `no-std`) and
   `rust-version` 1.85. Remove `publish = false` only when the owner says to publish. **Could not verify:** that
   crates.io accepts those category slugs (the registry's list was not fetched).
3. The owner creates the GitHub repository `b1tninja-labs/sbkit` (not done; not an agent's decision) and pushes.
4. The owner publishes `0.1.0` once with an API token from a terminal (`cargo login`, `cargo publish`); the token is
   never stored in the repository or given to an agent. Trusted Publishing works only for a crate that already exists.
5. On crates.io, the crate's Settings, Trusted Publishing: repository owner `b1tninja-labs`, repository name `sbkit`,
   workflow filename `release.yml`, environment `release`.
6. On GitHub: Settings, Environments, new environment named `release`, with required reviewers.
7. Revoke the first API token once Trusted Publishing works.

## A release

Bump `version` in `Cargo.toml` and `CHANGELOG.md`, commit, tag `v<version>` and push the tag. `.github/workflows/release.yml`
checks that the tag equals the crate version, runs fmt, clippy, test, doc and `cargo package --list`, waits for the
`release` environment, takes a short-lived token from `rust-lang/crates-io-auth-action` and runs `cargo publish`. A
published version can only be yanked, so the environment approval is the gate. The workflow's last step refuses to
publish while `publish = false` is set, which is the intended safety.

## Pinned actions

`release.yml` pins `actions/checkout` v6, `dtolnay/rust-toolchain` (stable) and `rust-lang/crates-io-auth-action` v1.0.6
to the commits rdpkit's template pinned (looked up there on 2026-12-05); they were copied, not re-looked-up here.
`ci.yml` still uses floating tags; pin them the same way when it is next edited.

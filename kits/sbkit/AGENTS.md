# Instructions for coding agents

`sbkit` is a Rust crate (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.

## Where things are

`PLAN.md` is the scope. `ROADMAP.md` is the obligation matrix (`Status | Obligation | Anchor | Test`, grammar read by
`projecthub sync`) and holds owner decisions D1 to D8 with the default each row set is written to. `docs/sources.md`
lists every source with its state (in primarysource with ref, on disk, web-read only, not found) and the collections the
owner still has to add. Shared types for evaluation are `src/model.rs` (inputs) and `src/verdict.rs` (verdict and trace). Rows marked `[ok]` are built and mutation-checked; the rest are `[open]`, and their test names are `#[ignore]` stubs under `tests/` whose ignore
reason is the row id. Fill a stub in, never delete it.

## More invariants

- No layout, GUID, number or section from memory. Cite the section in `docs/sources.md` in the same change as the row.
  The UEFI text is read-only licensed: cite and paraphrase, do not paste it. Rows whose anchor is "reported" were taken
  from a research pass; re-read the section before building.
- sbkit evaluates policy and decides nothing about trust it was not given. It implements no PKCS #7, no X.509 and no
  hash. Those arrive through traits the caller implements (D1). No Rust crate in the workspace verifies PKCS #7 or
  Authenticode today, so tests use a fake verifier, and a run with no verifier never answers "allowed".
- Where UEFI leaves a point to the firmware, the answer is `FirmwareDefined` with the section, not a guess.
- SBAT is shim's mechanism, not UEFI's. Its trace says so. Its only anchor today is web-read text (collection 1).
- Real vectors (dbx, certificates, a signed shim) are not in the repository. Tests that need them are gated on
  `SBKIT_REAL_DIR`; do not commit binaries without the owner and a licence check (`secureboot_objects` and edk2 are
  BSD-2-Clause-Patent; the `fwupd/dbx-firmware` `COPYING` has its own terms).
- Not registered in `PORTFOLIO.md` or `projecthub`; the coordinator does that. The repository is
  `b1tninja-labs/sbkit` (public); do not push or publish without the owner's word.

## The first slice and the CLI

`src/hash.rs` (digest lookups, dbx wins), `src/sbat.rs` (SBAT), `src/mode.rs`, `src/ieit.rs`, `src/seam.rs` (traits the caller implements), and `src/types.rs` are built; published 0.1.0 holds only `hash` and `sbat`. `sbkit-cli/` is a separate
crate with its own `Cargo.lock`; it depends on `efikit` and `pekit` by path, which the library does not, and has no
third-party dependency (hand-rolled arguments and SHA-256). `ROADMAP.md` "Command line" says what it does, does not do
and what is left. Publishing follows `docs/publishing.md` and is done only on the owner's word; never push a `v*` tag.
Run the four gates in both directories. `cargo package --list` is the check for what would ship; the CLI crate is not part of the library package.

# Instructions for coding agents

`fatkit` is a Rust crate (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules. `PLAN.md` is the plan and the ladder, `ROADMAP.md` the obligation matrix, the
hostile-input caps and the open owner decisions, `docs/sources.md` what was read and what is not in the corpus. The stack
layout and owner decisions are in `../diskkit/PLAN.md`. This crate is a read-only, sans-I/O reader for one FAT12/16/32
volume; it is modelled on `../vhdkit`. It is not registered in `PORTFOLIO.md` or `projecthub`; the coordinator does that.

**State on 2026-12-05: M1 to M4 are built.** The crate reads FAT12/16/32 volumes: boot sector and type decision
(`bpb`), `FSInfo` hints (`fsinfo`), FAT entries and chains (`fat`, `chain`), directory entries, short and long names, time
(`dirent`, `name`, `lfn`, `time`), directories and tree walk (`dir`), file reads (`file`) and the `Volume` entry point
(`volume`). All rows are `[ok]` in `ROADMAP.md` except `fat.spec.source` (the spec text is read but not in the corpus,
D-F1). Allocation is measured by `fatkit-allocprobe/` (a separate crate holding the only `unsafe`: run `cargo test` inside it; it
also checks that reading a file allocates nothing). One real FAT32 volume (a Windows ESP) has been checked, see `docs/sources.md` "Real volume check";  Volumes made by dosfstools (`tools/make_fixtures.ps1`, needs Docker) cover FAT12, FAT16 and FAT32 independently:
`FATKIT_FIXTURE_DIR` runs `tests/mkfs_fixtures.rs`. The real checks are env-gated: `FATKIT_REAL_VOLUME` names a raw volume file. The spec text lives only in a temporary extract
outside the repository; never copy it in.

`README.md` is also the crate's front page (`#![doc = include_str!]`), so its Rust code blocks are doctests (fence shell
commands as `text`). `fatkit-cli/` is a separate workspace member (the only std I/O front end, and the only member with dependencies:
`diskkit`, `vhdkit`; `FATKIT_VHDX_FIXTURE` runs its test over `tools/make_vhdx_fixture.ps1` output); `fatkit-allocprobe/` is
excluded from the workspace and holds the only `unsafe`. `fatkit` and `fatkit-cli` 0.1.0 are published on crates.io (seen with `cargo info` on
2026-12-13): a public API change must be semver-compatible or bump the version. `CHANGELOG.md` records what changed.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo doc --no-deps --workspace

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
- **No layout, offset, constant, threshold, section number or formula from memory.** Take them from `docs/sources.md`
  (S-facts, read from `fatgen103`) and cite the fact number in the same change as the row that uses it. If a fact you
  need is not there, read the text again and add it; do not guess. The `.doc` has no section numbers: cite headings.
- Do not decide FAT12/16/32 from the BPB type string. The rule is the cluster-count rule (`fat.kind`, S11).
- Read-only. The reader never writes; FSInfo values are hints and never bound a read, an index or a loop.
- Check before allocating: no length, count, cluster number or offset from the image sizes an allocation or a loop before
  it is checked against the source and a cap (`ROADMAP.md`, "Hostile-input caps").
- No EFI constants here: the system-partition GUID is `diskkit`'s, EFI paths are `efikit`'s.
- `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`; a row is `[ok]` only when the tests it names exist and
  would fail if the behaviour regressed. Tests for unbuilt rows are `#[ignore]` stubs under `tests/` whose reason names
  the row id; fill them in, never delete them.
- Do not delete a markdown heading; the pre-commit hook refuses it.
- No dependency without a stated licence reason; there is none today.

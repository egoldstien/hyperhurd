# Instructions for coding agents

`vmlinuxkit` is a Rust crate (edition 2024, MSRV 1.85): a read-only, sans-I/O reader for Linux kernel images. This file
takes precedence over `D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding modules.

Read in this order: `PLAN.md` (scope and boundaries), `ROADMAP.md` (the obligation matrix, the heuristic-validation
policy, the owner decisions and the real inputs needed), `docs/sources.md` (every source and its state), and the fact
files `docs/facts-boot.md`, `docs/facts-kallsyms.md`, `docs/facts-tools.md`. The stack layout and the layering rule are in
`../diskkit/PLAN.md`. The project is not registered in `PORTFOLIO.md` or `projecthub`; the coordinator does that.

As of 2026-12-05 the research (M0) and a first slice are done: `identify` for x86 bzImage, arm64 `Image`, ELF `vmlinux`,
PE/EFI images and compressed wrappers, the x86 setup header and the payload location (16 `[ok]` rows, each checked by
mutation). `cli/` is a workspace member that prints the report as JSON. Do not write parser code for a row whose owner
decision (ROADMAP D1 to D6) is open.

## Commands

Run these from this directory; all four must pass before a change is done. The workspace has two members, this crate
and `cli/`, so use `--workspace`; `RUSTDOCFLAGS="-D warnings"` for the doc build.

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo doc --no-deps --workspace

The real-kernel check is ignored by default: `VMLINUXKIT_REAL_BZIMAGE=<path> cargo test --test x86 x86_real -- --ignored`.
Never add a real kernel, initrd, UKI or capture to the repository; `cargo package --list` must show text only.

## Invariants

- **No layout, number, magic or section from memory.** Every field offset, magic and version boundary comes from a
  source recorded in `docs/sources.md`, and the row's Anchor cites it. `docs/facts-boot.md` was read through a
  summarising fetcher ("as extracted"): re-read the page or kernel file before a value becomes a constant. The open
  conflicts are listed in `docs/sources.md` ("Not read yet"): LoongArch magic and ARM zImage magic. The x86 `setup_sects`
  question is settled (boot.rst is right; "Re-verification" in `docs/sources.md`).
- **Original code only.** The Linux kernel and the public `vmlinux-to-elf` tool are GPL; reading the kernel source to
  understand a structure is allowed, copying or wrapping any of it is not. No source of vmlinux-to-elf was read for
  this project and none should be. file(1)'s magic text is not copied (licence unconfirmed).
- **Heuristic rows are validated three ways** (ROADMAP, "How a heuristic is validated"): an independent synthetic
  emitter, a real kernel with its `System.map` / `Module.symvers`, and negative controls. A heuristic row is not `[ok]`
  on the synthetic check alone. Never state a recovered table as certain: report the evidence.
- **Hostile input.** No length, count or offset from an image sizes an allocation or a loop before it is checked against
  the image and a cap; every search is bounded by the image size.
- **Sans-I/O, no decompressors.** The caller supplies bytes and, for payloads, a decompressor (D2). The crate never boots,
  emulates or executes a kernel and never writes a file.
- **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`; a row is `[ok]` only
  when the tests it names exist and would fail if the behaviour regressed (break the code once, watch it fail, revert).
  Tests for unbuilt rows are `#[ignore]` stubs under `tests/` whose reason names the row id; fill them in, never delete.
- Neighbours: `elfreader` (ELF), `pekit` (PE/COFF, Authenticode), `dwarfkit`, `bootkit` (boot entries, SBAT meaning),
  `sbkit` (Secure Boot policy). This crate extracts `.sbat`; bootkit interprets it. Unified kernel images live here.
- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Do not create a GitHub repository, push, or change visibility without the owner's explicit word in chat.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Do not delete a markdown heading; the pre-commit hook refuses it.
- Commit messages carry no AI attribution trailer.

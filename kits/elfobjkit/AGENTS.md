# Instructions for coding agents

`elfobjkit` is a Rust crate (edition 2024, MSRV 1.85): a planned read-only, sans-I/O reader for ELF object files
(ELF only; both classes, both byte orders). `PLAN.md` is the scope and ladder, `ROADMAP.md` the obligation matrix and the
open owner decisions, `docs/sources.md` the specification spine and what is unverified. This file takes precedence over
`D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding modules. The stack layout is in
`../diskkit/PLAN.md`; the model project is `../pekit`. The project is not registered in `PORTFOLIO.md` or `projecthub`;
the coordinator does that.

State: **M3 is built** (see `ROADMAP.md`, "Mutation record"): on top of M1 and M2, string tables (`strtab`), symbol tables
(`symbol`), relocation entries (`reloc`), note walks (`note`), the dynamic section and `SysV` hash (`dynamic`), and sections by name
for `dwarfkit` (`debug`). 52 rows are `[ok]`. Also built: the M4 `measure.*` rows (real files; the gated test is `tests/real.rs`, env `ELFOBJKIT_REAL_DIR`). M4 is done: the derived structure sizes of `docs/sources.md` E2 were confirmed on 5,611 real ELF files
(`docs/sources.md`, "Real files"), and notes are padded by the section's or segment's declared alignment (A3).
The allocation proof is `elfobjkit-allocprobe/` (`cargo test` there). The real-file tests are `#[ignore]`d: run them with
`ELFOBJKIT_REAL_DIR` set and `cargo test --test real --test readelf -- --include-ignored`.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Invariants

1. **No layout, field value, number or section from memory.** The ELF documents are in the local corpus
   `D:\reference\elf` (gABI fourteenth draft; the x86-64, i386, Arm and RISC-V supplements in part); read the indexed text
   files `corpus\text\<doc_id>.txt` (or the `elf_*` tools of `primarysource` once its server is restarted). Cite the fact
   number (`E7`, `X2`, ...) in the same change as the row that uses it. **Offsets and sizes in `docs/sources.md` E2 are
   derived**, not printed by the gABI; `measure.wsl` confirmed them on real files (x86-64 Linux, a few ELF32, ARM and big-endian
   files). Note padding aligns the descriptor and the next note to the declared alignment, measured (A3). The Linux and GNU extensions (GNU hash, symbol versioning, build-id and property notes,
   `STT_GNU_IFUNC`'s number) are **not found**: keep those values raw and state nothing about them.
2. **Sans-I/O, no dependencies.** No `std::fs`, `std::net`, clock or randomness, no `unsafe` (the manifest's lint table
   forbids it), and no dependency without a stated licence reason. The crate borrows the caller's bytes and returns
   slices; it never decompresses.
3. **Section bytes out, never DWARF.** The crate hands out `.debug_*` and every other section as bytes with the byte
   order and the compression flag visible. It never decodes DWARF, LEB128 or line programs: `dwarfkit` owns that. It
   never parses PE (`pekit`) or other object formats; a multi-format view is the reserved `objkit` facade, not built here.
4. **Check before allocating.** No count, length or offset from the file sizes an allocation or a loop before it is
   checked against the buffer and a cap (`docs/sources.md`, "Hostile-input caps"). Arithmetic on file offsets is `u64` and
   checked; no divisor from the file is used unchecked (`sh_entsize`, `p_align`, `nbucket`).
5. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`; a row is `[ok]` only
   when the tests it names exist and fail when the behaviour is broken once (break it, watch it fail, revert, and record
   it in the roadmap's mutation record). Tests for unbuilt rows are `#[ignore]` stubs under `tests/` whose reason names the
   row id; fill them in, never delete them.
6. **Report, do not refuse.** The `pekit` lesson: a hard refusal that nothing depends on is a bug. A rule the gABI states
   about well-formed files (non-overlap, ordering, alignment, local symbols first) is a reported violation; only bytes that
   cannot be read are errors.
7. **No copied text.** The gABI is "All rights reserved" (SCO/Xinuos): record facts and layouts in your own words, quote at
   most a short phrase.
8. **Read-only.** The reader never writes a file, patches a header or applies a relocation.

## Rules

- Never run a formatter, linter or cache cleaner from `D:\code`; never `cargo fmt` or `cargo clippy --fix` outside this
  directory. Never `cargo clean` from `D:\code`.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it. Real ELF files used by gated tests
  (`ELFOBJKIT_REAL_DIR`) are never copied into the repository.
- Check `git rev-parse --show-toplevel` before committing: it must be `D:/code/elfobjkit`.
- Do not delete a markdown heading; the pre-commit hook refuses it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.

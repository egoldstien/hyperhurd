# elfobjkit plan

Written 2026-12-04 at the owner's request (M0); M1 (identification and ELF header) and M2 (header tables, section and segment bytes) built since. The stack
layout and layering rule are in `../diskkit/PLAN.md`; the model for this project is `../pekit`, and its Unix-side
sibling for debug data is `../dwarfkit`.

## Scope

Reads an ELF file (executable, shared object, relocatable object, core file container) from bytes. **Scope is ELF only**:
the 16-byte identification, the ELF header of both classes (32 and 64 bit) and both byte orders, the program header
table, the section header table (including the escapes for 0xff00 or more sections and a large section-name index),
section bytes by index and by type, string tables, symbol tables (with the extended section-index table), relocation
entries (listed, never applied), section groups, the compression header of a compressed section, note sections and
segments, the dynamic section, and the SysV hash table. It hands out section bytes; it **never decodes DWARF** (that is
`dwarfkit`, which takes `.debug_*` bytes, already decompressed, plus the byte order), never loads, relocates, links or
disassembles, and never writes a file. **PE stays `pekit`.** Every layout is read from the gABI and the processor
supplements before it is written (`docs/sources.md`; the documents are in `D:
eference\elf`).

Out for now, each by owner decision only (D5): other object formats (Mach-O, COFF object files and import libraries, `ar` archives;
gABI chapter 7 is not in the corpus), **writing or modifying a file** (the crate is read-only today; the name leaves room for it), decompression (`ROADMAP.md` D3), the GNU and Linux extensions until the owner supplies the document
(D8), relocation type names and application (processor-specific), core file note interpretation.

## A later facade, `objkit` (reserved, not built)

`objkit` is reserved for a later thin facade crate that would depend on `pekit`, `elfobjkit`, `dwarfkit` (and a Mach-O crate
if one is ever built) behind features and expose one common view: architecture, entry point, sections, symbols, build-id
and debug-section bytes. **Do not build it here.** It is a separate project and a separate owner decision; `elfobjkit` must
not grow a PE, Mach-O or DWARF dependency to make it easier. The name check for `objkit` (2026-12-04): free on crates.io
and PyPI, taken on npm, one keystroke from the live PyPI names `obkit`, `obskit` and `ojkit`.

## Name (checked 2026-12-05)

`elfkit` is **taken** on crates.io (0.0.7) and was not used. `elfwire` was free but the owner reserves `-wire` for non-Rust
libraries; `elfreader` was the first final choice and was dropped because "reader" says read-only and the owner expects
modification to be wanted later. **`elfobjkit`** is the owner's choice (2026-12-05): "obj" because the object-file formats are
closely related, "elf" because ELF is the format built. It is free on crates.io, PyPI and npm and in `D:\code`, with no
one-keystroke neighbour in the PyPI snapshot (`projecthub shells names --index`). Trademarks not checked. `publish = false`
stays. See `ROADMAP.md` D1 and D5.

## Ladder

M0 find and read the ELF documents (the local corpus `D:\reference\elf`), write `docs/sources.md` and `ROADMAP.md` and the
`#[ignore]` stubs; no parser code. M1 identification and the ELF header, both classes and byte orders, with hostile-input
bounds (`ident.*`, `ehdr.*`). M2 program headers and section headers, section bytes, names, groups and the compression
header (`phdr.*`, `shdr.*`). M3 string tables, symbols, relocation entries, notes, the dynamic section, the SysV hash and the
section bytes for `dwarfkit` (`str.*`, `sym.*`, `rel.*`, `note.*`, `dyn.*`, `hash.*`, `debug.*`). M4 measurement against
real ELF files (the Arch Linux WSL distribution on this machine), a review of every refusal, and a mutation check before
any row is closed (`measure.*`).

## Dependencies on other projects

None at build time: no dependencies at all. `dwarfkit` and this crate never import each other (the reserved `objkit` facade would import both); `dwarfkit`'s real-file rows
use section bytes this crate hands out (or a small test-only reader if this crate is not ready). `pekit` is the model for
`Limits`, the row grammar and the measurement approach. Registration in `PORTFOLIO.md` and `projecthub` is the
coordinator's.

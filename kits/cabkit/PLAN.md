# cabkit plan

Written 2026-12-20. `cabkit` is a bounded, sans-I/O Rust reader for Microsoft cabinet (MSCF) files, a sibling of the
Python `cabread` (`D:\code\cabread`), which is the behavioural reference. It exists because `symkit` must read the
compressed `_` files of a symbol store (a cabinet) and no Rust cabinet reader was found in the workspace
(`symkit/docs/siblings.md`). Obligations are in `ROADMAP.md`; sources in `docs/sources.md`.

## Scope

Read one cabinet, or an ordered set of cabinets, from byte slices: header, folders, files, data blocks, with checksum
verification, and decode stored, MSZIP and LZX folders. No writing, no Quantum, no signing, no I/O. The `cabkit` binary
(`--bin`) is a thin `list`/`extract` wrapper and the only code that touches the file system.

## Facts and where they come from

- MSZIP: `openspecs:MS-MCI` section 2 (read 2026-12-20): signature `CK`, RFC 1951 blocks, last block final, trees discarded
  but history kept, at most 32 KB uncompressed and 32 KB + 12 bytes compressed per MSZIP block.
- Inflate: RFC 1951 through `primarysource` `rfc_*` when the row is built.
- Cabinet structures, the checksum method and the 1997 LZX chapter are **not served** by `primarysource` (2026-12-20). The
  layouts used here are the ones `cabread` took from the page on 2026-11-14 and 2026-11-17; each such row is tagged in its
  Anchor cell and is `unconfirmed (from memory)` as far as this project is concerned until the page is imported.
  `cabread`'s tests and `wimkit`'s makecab vectors are evidence, not a source.

## Design

- Module layout: `header` (CFHEADER and reserve), `folder`, `file`, `data` (CFDATA and checksum), `inflate`, `mszip`,
  `lzx` (block layer, window, state), `limits`, `error`, `set`. Public surface: `Cabinet::parse(&[u8], &Limits)`,
  `Cabinet::files()`, `Cabinet::member(name)`, a `FolderReader` that yields one CFDATA block's output at a time, and
  `CabinetSet` for continuations.
- One error enum, no panics on input: every offset, count and size is checked before use.
- Decoders are state machines fed one CFDATA payload at a time and returning at most its cbUncomp bytes, so the caller
  decides how much to hold.

## Decompression-bomb limits

`Limits` has finite defaults and the caller can only raise them on purpose: input bytes, folders, files, blocks per folder,
name length, per-member output, total output, and `max_ratio` (output over input consumed so far). Sizes come from
cbUncomp and cbFile fields, which are attacker-controlled: nothing is allocated from them until they pass the limits; the
LZX window is allocated once per folder after its size passes `Limits`. The ratio is checked per block while decoding, so a
small cabinet cannot first produce a large output and be refused afterwards. MSZIP's per-block 32 KB cap and LZX's 32,768
bytes per CFDATA give a hard per-block bound; the ratio and total caps bound the sum.

## MSZIP and inflate

Write a small safe inflate with a 32 KB history that persists across MSZIP blocks of one folder. Reject incomplete and
over-subscribed Huffman code sets, distances beyond the history, and a block without the `CK` signature. No dependency.

## LZX: wimkit evaluation

`wimkit/src/lzx.rs` (456 lines, read 2026-12-20, header comments only) has a block layer (verbatim, aligned-offset,
uncompressed, pretree, repeated offsets) and a `decompress_cabinet` that decodes one CFDATA block with a 32 KiB window and
no state across calls; it refuses a block that spans chunks. That is exactly what `lzx.state` needs, so depending on it
unchanged is not enough. Options: (a) depend on wimkit and extend it, (b) write a stateful decoder in cabkit and port the
corrections wimkit documents, (c) cabkit owns the stateful decoder and wimkit later depends on it. Recommendation: (b) now,
with wimkit's makecab vectors as the test oracle (copied by test, with the owner's leave), and revisit (c) as roadmap decision
`own.wimkit-lzx`. Reason: wimkit is a WIM reader, a cabinet dependency on it is backwards, and the change a stateful decoder
needs (carrying window and offsets) is one wimkit's other users may not want. wimkit is not edited by this project.

## Ladder

M0 sources and decisions; M1 header, folders, files, data, checksum, limits, stored folders; M2 inflate and MSZIP; M3 LZX
with state; M4 sets, CLI, differential check against `cabread`. Within a milestone, a row becomes `[ok]` only with a test that
was seen to fail first.

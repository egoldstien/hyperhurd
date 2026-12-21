# Changelog

## 0.1.1

Fixed:

- a looping cluster chain was detected only after `cluster_count` visits, so a file reader repeated the same
  data until then; the walk now finds a loop early (Brent's method, constant memory), after at most
  `2 * max(tail, cycle) + cycle` clusters, and returns the same `Corrupt("cycle")`;
- the active FAT of a FAT32 volume with mirroring off was ignored, so such a volume could return the wrong data;
  `Geometry::fat_offset` now points at the active FAT;
- a tree walk over directories that share clusters could do unbounded work; directory slots are now limited to what
  the volume can hold;
- name lookup: outer spaces and trailing periods are ignored (an exact match wins), Greek final sigma matches, and an
  exact name wins over a `_` stand-in;
- a long-name entry with a non-zero type byte was read as name text;
- the volume label and type string were returned without the 0x29 signature;
- lower-case bytes in a short name were not flagged;
- `fatkit-cli extract` wrote a short file without saying so when the size field exceeds the chain.
- `fatkit-cli`: `ls -r` and `extract` no longer use memory in proportion to every path; `extract` removes a partly
  written file; closed output and arguments that are not Unicode no longer panic; names are escaped in extract errors
  and C1 controls in JSON; a VHDX holding a bare volume opens; more Windows device names are prefixed; a dangling link
  counts as an existing destination.

Added:

- `tests/fuzz.rs`: a deterministic seeded fuzz of open, walk, read and resolve (`FATKIT_FUZZ_ITERS` scales it);
- tests from an audit of the obligation matrix (no change to the library's behaviour);
- `FileReader` and `Volume::file_reader` (reading a file in order walks its chain once), `Volume::fat_media_matches`;
- `OpenOptions` and `Volume::open_with`: opt-in `strict(true)` (refuses a boot jump that is neither allowed form, a
  cluster above 32 KiB and a media byte that differs from `FAT[0]`) and `recover_from_backup(true)` (when sector 0 is
  bad, the FAT32 backup boot sector at sector 6; `Volume::boot_source` says which was used). `Volume::open` is unchanged;
- `fatkit-cli`: `partitions <image>` and `--partition N` open a partition of a raw GPT or MBR disk image or of a
  VHDX. New dependencies of the tool only: `diskkit` 0.1 and `vhdkit` 0.1 (Apache-2.0).

## 0.1.0 (on crates.io, seen 2026-12-13)

First usable version. Read-only FAT12, FAT16 and FAT32 volume reader:

- boot sector, BPB and the FAT type decision from the cluster count; `FSInfo` hints;
- FAT entries, end-of-chain classification, cycle-safe cluster chains;
- directory entries, short names, long names with checksum validation, dates and times;
- `Volume`: open, list a directory, look up and resolve paths, walk a tree, read a file at any offset;
- hostile-input caps and a counting-allocator probe (`fatkit-allocprobe`);
- checked against dosfstools-made FAT12/16/32 volumes and a real Windows EFI system partition;
- `fatkit-cli`, a separate crate with `info`, `ls`, `stat`, `cat` and `extract` on a raw volume image, human and JSON output, capped output.

Not done: exFAT, writing, partition tables, a volume written by Windows for FAT12 or FAT16. See `ROADMAP.md`.

# diskkit plan: the layer between an image and a file system

Written 2026-12-04 at the owner's request; updated 2026-12-16. `diskkit` is built (M0 to M2; see `ROADMAP.md`), and
`diskkit`, `diskkit-cli` and `diskkit-vhdx-cli` 0.1.0 are on crates.io. `ntfskit` and `wimkit` are other crates, not part of this one. This file
is the layout for the whole image-to-file stack, so the four crates agree.

## The stack

    container        vhdkit (VHDX, built), later others (UDIF is udifwire, Python)
        |   ByteSource: a virtual disk as bytes
    diskkit          the byte-source trait, partition maps (MBR, GPT, APM), a partition as a slice of the disk
        |   ByteSource: one partition as bytes
    file system      ntfskit (NTFS), later fatkit/extkit/apfs readers; each reads a volume, never a disk
        |   a file as bytes
    file format      winhive (registry hive, Python today), wimkit (WIM), cabread, iso9660, udfvol

Rules: a layer reads the bytes of the layer below through `ByteSource` and knows nothing above it. A file system never
parses a partition table; a partition table never parses a file system; a container never parses either. No crate
here does I/O: the caller supplies bytes.

## What each crate owns

- `diskkit`: the `ByteSource` trait (exact reads, `len`, hostile-input caps), `Slice` (an offset and length of another
  source), partition-table readers, and a probe that says what a source starts with. It owns no container and no file
  system.
- `ntfskit`: one NTFS volume. Boot sector, MFT, attributes, data runs, directories, read of a named file. Read-only.
- `wimkit`: the WIM file format (the Rust sibling of `wimwire`). Not a file system.
- `vhdkit`: unchanged. It stays dependency-free; `diskkit` offers an adapter behind a feature, so `vhdkit` does not
  depend on `diskkit`.
- `winhive`: stays the registry-hive reader and keeps its name. It parses no container, partition or file system. The
  path from a VM image to a hive is `vhdkit` -> `diskkit` -> `ntfskit` -> file bytes -> `winhive`.
- `partwire` (Python, GPT only today) stays the Python reader; `diskkit` is the Rust one. Neither wraps the other.

## Names (checked 2026-12-04, crates.io, PyPI, npm, GitHub org)

`diskkit`, `ntfskit`, `wimkit` are free on all three registries and under the org. Small unrelated GitHub repos of the
same name exist (Diskkit/Diskkit, whereteam/ntfskit, Infinity-Explorer/Wimkit). Free everywhere checked and held for
later: `exfatkit`, `cabkit`, `apfskit`, `vhdxkit`. Taken somewhere, so avoid: `fatkit` (npm), `fskit` (crates, npm),
`volkit`, `partkit` (npm), `gptkit` (npm), `mbrkit` (crates), `blockkit`, `imgkit`, `hivekit`, `regkit`. Trademarks are
not checked. The owner decided on 2026-12-05 that the crates are publishable, and `diskkit`, `diskkit-cli` and
`diskkit-vhdx-cli` 0.1.0 were published that day (`docs/publishing.md`); `publish = false` is gone. `diskkit` and
`diskkit-cli` are therefore no longer free on crates.io.

## Owner decisions

1. Whether `ByteSource` is defined in `diskkit` (recommended) with a `vhdkit` adapter feature, or moved into a tiny
   shared crate that both depend on.
2. Whether `wimkit` is built at all while `wimwire` reads uncompressed WIM in Python.
3. Where `FileSource` (positioned reads on a file, the std adapter vhdkit D5 describes) lives: `diskkit` behind a `std`
   feature, recommended.
4. Registration in `projecthub` (`registry.py` `EXTRA`, `db/parser.py` `RUST_OWNED`) and a `PORTFOLIO.md` row: the
   coordinator's step, not done here.

## Ladder

M0 read the specifications (MBR, GPT, APM, NTFS, WIM; find out first whether a published NTFS format specification exists, because Microsoft does not publish one) with the primarysource tools and write
`docs/sources.md`; no layout from memory. M1 `diskkit` trait, `Slice`, GPT. M2 MBR, APM, probe. M3 `ntfskit` boot sector and
MFT. M4 `ntfskit` read one file. M5 `vhdx.consumer` closes: a hive read from a real image. `ROADMAP.md` gets rows when
M0 is done.

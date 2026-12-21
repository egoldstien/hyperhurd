# Changelog

## Unreleased

Not in the published 0.1.0 crates. The version in both `Cargo.toml` files is still 0.1.0.

- `pekit` 0.1.0 is now a dependency (owner decision D2; crates.io, Apache-2.0, `no_std`, no features, MSRV 1.85): PE headers
  and the section table are `pekit`'s, not re-parsed here (`docs/layout.md`, "Dependencies").
- `sbat::section` and `sbat::parse_image`: the `.sbat` section of a PE image, found by the exact name through `pekit`'s
  section table (`pekit` has no lookup by name), and parsed. Two sections of that name are an error. A bad certificate
  table does not hide it.
- `win::identify`: a PE image described by its Machine and Subsystem fields (16 Windows boot application, 10 to 13 EFI).
  Subsystem 16 is `winload.efi`'s and `bootmgr.efi`'s, not `bootmgfw.efi`'s (10).
- `vbr::fat_code` (`vbr.fat.code`): where the boot code of a FAT volume boot record lies: starts at 62 (FAT12, FAT16)
  or 90 (FAT32), ends at 510, the jump form and the first and last non-zero code byte. **New dependency: `fatkit`
  0.1.0** (Apache-2.0, `no_std` with `alloc`, MSRV 1.85), which decides FAT12/16 against FAT32 by cluster count;
  that rule is not re-implemented.
- `vbr::ntfs_code` (`vbr.ntfs.code`): where the boot code of an NTFS boot sector lies: bytes 84 to 509, the jump form and the
  first and last non-zero code byte. **The layout is secondary-sourced** (libyal libfsntfs documentation, read raw at a
  pinned commit; not a Microsoft document, and that page marks the exact end of the code as unknown, so the end is the
  signature offset). **New dependency: `ntfskit` 0.1.1** (crates.io, Apache-2.0, `no_std`, no dependencies, no features,
  MSRV 1.85): `boot::BootSector::parse` decides whether the sector is an NTFS boot sector; it publishes no boot-code
  offset, so 84 is a constant here. `VbrError` gains `NotNtfs`.
- `mbr::hybrid` (`mbr.hybrid`), behind the new off-by-default feature `mbr-records`: reports block 0 that carries a
  0xEE record and another used record, with the slot of the 0xEE record, the other used records and the first
  overlapping pair. New optional dependency `diskkit` 0.1.0 (Apache-2.0, MSRV 1.85), added because the owner
  answered D2 yes and the records must be read by their owner and not re-parsed here; it is behind a feature because
  it is not `no_std`. The default library depends only on `no_std` neighbour crates (`pekit`, `fatkit`, `ntfskit`), never on `diskkit`.
- `mbr::isohybrid` (`mbr.isohybrid`), default build, no dependency: reports a slice whose block 0 has the `0xAA55`
  signature and whose logical sector 16 starts a primary volume descriptor (ECMA-119 7.3, 9.4), with the boot-code
  extent. SYSLINUX 6.03 documentation read raw (`docs/sources.md`); it describes bytes and does not name a producer, and the
  partition record at offset zero is not read (that is `diskkit`'s).
- `sbat.grub` is closed as a documentation row: the GRUB manual says only that the SBAT metadata is an `.sbat` data section
  of UTF-8 comma-separated values copied as is by `grub-mkimage --sbat`, which `sbat::parse` already reads; the `shim_lock`
  verifier and the `grub-mkimage` command are behaviour no parser can see. `tests/sbat.rs::sbat_grub` parses a CSV of the
  crate's own making. GRUB's UTF-8 against shim's ASCII is an open question; `sbat::parse` is unchanged.
- `bootkit-cli sbat` reads the `.sbat` section of a PE image (`cli.sbat-image`): an `MZ` header not followed by a comma
  selects the image path, anything else is text as before. No such section is the error kind `missing_section`, two are
  `duplicate_section` (exit 2). The image is read whole, up to `--max-bytes`.
- `bootkit-cli identify <path>` (`cli.identify`): Machine, Subsystem and class of a PE image, from `win::identify`.
- `bootkit-cli sector` adds `fat_boot_code` for a FAT volume boot record, and `hybrid_mbr` when `bootkit-cli` is built with
  the new off-by-default feature `mbr-records` (`cli.sector-records`). A sector that is neither prints what it did.
- `src.recheck`: `tests/spec.rs::src_recheck` checks that each source a built row cites has a sha256 in a dated
  section of `docs/sources.md`; anchors and source notes no longer say web-read for sources since re-read raw.
- `eltorito`: boot record, validation entry, boot entries, section headers; `bootkit-cli eltorito <image>`.
  A section entry also reports its ATAPI and SCSI driver bits and its selection criteria; the
  Initial/Default entry never reports `continuation`, its bits 4-7 being reserved. Ending at a boot
  indicator other than 88 or 00 is documented as policy, and that `bootkit-cli eltorito` reads sector 17
  of the image, not of the last session.
- `grub::parse_env`: the GRUB environment block (`grubenv`): records, escaping, padding and where a damaged record
  ended the reading, as GRUB 2.14 reads it. The external `env_block` is not followed.
- `bootkit-cli grubenv <path>` (`cli.grubenv`): prints the variables of a GRUB environment block (each name and value as
  hex and as escaped text), the free `#` space, the offset where a damaged record stopped the reading and whether
  `env_block` is set. The file is capped by `--max-bytes` like `grub` (a larger one is `limit`, not truncated);
  the block `env_block` names is never opened.
- `version::compare`: UAPI.10 version order; `bls::compare_entries` and `bls::SortEntry`: the Boot Loader Specification menu order.
- `grub::scan`: a `menuentry` with no `{` no longer takes a later command's block, the separate
  value of `--users` is not read as the title, and a backslash at the end of the text adds no word. A `submenu` now records the commands
  directly in it.
- Both checked against systemd's behaviour. A separator behind a `~`, `-`, `^` or `.` now counts until
  the letters or numbers are compared (`1~_` is above `1~`, `-_5` below `-3`). The menu order compares
  file names without the boot counter and then by the counters; `SortEntry::new` takes the last value of
  a repeated key; `parse_boot_count` reads no counter above `i32::MAX`.
- `bls::Entry::parse` and `loader::parse` read CRLF, tab-separated and indented lines as systemd-boot
  does: CR ends a line, a tab separates, white space before the key is dropped and nothing after a NUL byte
  is read. `loader::parse` also removes trailing white space and one pair of quotes around a value; entry
  values stay literal, as the Boot Loader Specification says.
- `ROADMAP.md` (50 rows, 41 built) and `docs/sources.md` (sources and what is unverified).
- `sbat::parse_level`: an `SbatLevel` payload as names and minimum generation numbers, with the
  product-specific `component.product` form; nothing is compared.
- Hostile input (`boot.hostile.alloc`): `grub::scan` no longer walks the whole block stack on every
  line (quadratic time on deeply nested input), and the `bootkit-cli grub --text` view indents at
  most 16 levels (its output grew with the square of the nesting).
- `loader::variable`, `loader::VARIABLES`, `loader::VENDOR_GUID`: names and labels of the boot-loader interface variables; values are not decoded.
- `grub::scan` follows GRUB manual 6.4 more closely: a quoted or escaped brace is text, `${name}` is
  kept in its word, `;` ends a command, a one-line `menuentry a { ... }` records its commands,
  backslash-newline joins lines and `| & < >` split words.
- `win`: the documented paths of `bootmgfw.efi`, the BCD store, `memtest.efi` and `winload.efi`, and `win::lookup` (ASCII case-insensitive).

## 0.1.0 - 2026-12-05

`bootkit` and `bootkit-cli`, published to crates.io from commit `c65e565`.

- `bls`: Boot Loader Specification Type #1 entry parser (`Entry`), the images an entry names
  (`Entry::images`; kernels and unified kernel images are named, never read), and boot-counting file
  names (`parse_boot_count`).
- `sbat`: parser for `.sbat` section and `SbatLevel` text.
- `mbr`: the 440-byte boot-code region of a master boot record, its extent, emptiness and a
  caller-supplied digest.
- `loader`: systemd-boot `loader.conf` lines; `grub`: a text scan of `grub.cfg`; `sector`: first-sector facts.
- `bootkit-cli`: a separate std-only crate; `sector`, `entry`, `sbat`, `loader`, `grub` print JSON or a human view; `bcd` answers `unsupported`.
- `bls`: path constants and the entry/Type #2 file-name rules; `loader::interpret`: value grammars of `loader.conf` options.
- The library is `no_std` with `alloc`.
- `ROADMAP.md` (44 rows, 17 built) and `docs/sources.md` (sources and what is unverified).

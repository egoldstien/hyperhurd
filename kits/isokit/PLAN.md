# isokit plan

Written 2026-12-05 at the owner's decision to have a Rust ISO 9660 reader beside the Python one. The stack layout and
the layering rule are in `../diskkit/PLAN.md`.

## Scope

A read-only, sans-I/O reader for ISO 9660 / ECMA-119 volumes that a caller holds as bytes, built so a bootable Linux ISO
can be opened and its kernel, initrd and boot catalog taken out of it.

- **Built (M1):** the volume descriptor set, the primary volume descriptor, directory records, a path looked up by its
  plain ISO name, and bounded reads of a file.
- **Built (M2):** what a Linux ISO needs. Rock Ridge (over SUSP): names, attributes, symbolic links and relocated
  directories; the sector reads an El Torito parser needs; files recorded in several sections.
- **Built (M3, unreleased):** dates and identifier text fields, supplementary descriptors and Joliet names, path tables
  (read and checked, never repaired), the boot record descriptor, and the system area handed to `diskkit`.
- **Later (M4):** rare structures (extended attribute records, XA, interleaving), a UDF-bridge flag, the real-image rows.

Every row, its source and its state is in `ROADMAP.md`.

## Boundaries

- No I/O, no dependencies, no `unsafe`, `#![no_std]` with `alloc`. The caller implements `ByteSource` (`len`, exact
  `read_at`); a slice already does.
- It returns bytes. It does not decompress, mount, write a volume, burn or boot. Parsing a kernel is `vmlinuxkit`; the
  caller takes the bytes of `/boot/vmlinuz` out of the ISO with this crate and hands them to that one. Neither crate
  depends on the other (ROADMAP D8).
- A UDF volume is `udfvol` (Python today). This crate may flag that a UDF bridge is present (`udf.bridge`), never read it.
- The El Torito boot catalog is `bootkit`'s (`bootkit::eltorito`). This crate finds the boot record and reads the image by
  sector (`read_sector_at`); it does not parse the catalog, and neither crate depends on the other.
- A FAT image inside an El Torito entry is `fatkit`'s; this crate reports its bytes.
- A partition table in the system area is `diskkit`'s; this crate hands over the bytes (`sysarea.read`).
- `../iso9660` is the Python reader (ECMA-119 5th edition, Joliet identifiers read, 32-bit lengths only, Rock Ridge and
  El Torito unread). It is not wrapped and not replaced. `PORTFOLIO.md` once said "no Rust twin"; the owner decided
  otherwise on 2026-12-05.

## Name

`isokit`, free on crates.io on 2026-12-05 (`projecthub shells names --crates isokit`). The crates.io name `iso9660` is
taken (0.1.1, checked 2026-11-17 by the Python project). 0.1.0 has since been published (`CHANGELOG.md`).

## Hostile input

A volume is untrusted. No count, length or location read from it sizes an allocation or a loop before it is checked
against the declared volume space, the source length and a cap (directory 16 MiB, descriptor scan 64, whole-file read by
the caller's cap). Every error is a value; none carries input bytes. `tests/hostile.rs` damages the metadata byte by
byte.

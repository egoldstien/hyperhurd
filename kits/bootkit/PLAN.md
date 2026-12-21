# bootkit plan

Written 2026-12-04 at the owner's request. Nothing beyond the scaffold exists. The stack layout and layering rule are in
`../diskkit/PLAN.md`; the boundaries below are what keep this crate from re-implementing its neighbours.

## Scope

Examines boot artifacts a caller already holds as bytes or through a file system reader, and reports what they are and
what they claim, read-only: nothing is executed, emulated or modified. Candidates, each to be confirmed against a
source in M0 before it becomes a row:

- BIOS: the master boot record's boot code region and a volume boot record's boot code (identification and
  description of the code, never the partition table or the BPB, which are `diskkit`, `fatkit` and `ntfskit`).
- Windows: the boot manager files, and the entries in a BCD store (a registry hive; the hive is read by `winhive` or its
  Rust successor, this crate interprets the boot objects and elements).
- Linux and the Boot Loader Specification: boot entry files. A unified kernel image or kernel that an entry names is
  recorded as named and pointed at `vmlinuxkit`; the images themselves are not read here (see Boundaries).
- shim and SBAT: the SBAT metadata section of an image and the revocation data a bootloader carries.
- GRUB and systemd-boot configuration, as text.

## Boundaries

- A PE image's headers, sections and Authenticode digest are `pekit`; UEFI variables and signature lists are `efikit`;
  a FAT or NTFS volume is `fatkit` or `ntfskit`; a partition table is `diskkit`. Whether Secure Boot would allow an
  image is `sbkit`. `bootkit` describes; it does not judge trust.
- Linux kernel images are `vmlinuxkit` (scope change 2026-12-05, owner): UKI, EFI stub, bzImage, arm64 Image, uImage/FIT,
  vmlinux. The UAPI-group UKI specification is a source `vmlinuxkit`'s session covers; bootkit does not research it again.
  Where a boot entry names a kernel or UKI, bootkit records that it does and nothing more.
- It never boots, emulates or runs code. No disassembly claims beyond identification by documented byte patterns.

## Name (checked 2026-12-04)

`bootkit` is free on crates.io and PyPI and under the org, and in `D:\code`. It exists on npm, which this project does
not publish to. A word with another meaning in malware writing; the crate's README must say it examines and never
installs. Trademarks not checked. `publish = false` was removed on 2026-12-05 (owner decision) and 0.1.0 published.

## Ladder

M0 find and read the sources (the Boot Loader Specification, the UAPI unified kernel image specification, the shim SBAT
document, the Windows BCD documentation Microsoft publishes if any, and what `winhive` and `pekit` already record), say
plainly which are not in the corpus, write `docs/sources.md` and `ROADMAP.md`. Then rows in the order the sources
allow, starting with the ones that need only text: boot entries and SBAT.

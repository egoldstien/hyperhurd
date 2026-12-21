# fatkit plan

Written 2026-12-04 at the owner's request. Nothing beyond the scaffold exists. The stack layout, the layering rule and
the owner decisions are in `../diskkit/PLAN.md`; this file adds only what is specific to FAT.

## Scope

A read-only, sans-I/O reader for one FAT volume (FAT12, FAT16, FAT32; exFAT is a different file system and a different
crate, `exfatkit`, free on the registries when checked on 2026-12-04). It reads a volume through `ByteSource`, never a
disk: the partition is `diskkit`'s.

## The EFI system partition

A UEFI system partition is a FAT volume with conventions on top. The GPT type GUID that marks it belongs to `diskkit`, and the
well-known paths (removable-media boot file, the Windows BCD store, which is a registry hive for `winhive`) belong to
`efikit` (`../efikit/PLAN.md`). This crate keeps no EFI constants: it reads FAT.

## Name (checked 2026-12-04)

`fatkit` is free on crates.io, under the b1tninja-labs org and in `D:\code`; it exists on npm, which this project does
not publish to. `publish = false` stayed until the owner decided to publish (2026-12-05); 0.1.0 is on crates.io.

## Ladder

M0 read the sources: the FAT specification Microsoft published (find whether it is in the corpus: the openspecs
catalogue, `D:\reference`) and the UEFI file-system chapter; write `docs/sources.md` and `ROADMAP.md`. M1 BPB and the
FAT12/16/32 decision. M2 cluster chains and directories, short names. M3 long names. M4 read a file, then the `efi`
module. The second file-system reader after `ntfskit`, so it tests the shared file-system trait design.

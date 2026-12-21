# diskkit sources: the specification spine

Written 2026-12-04 (M0). **Read** means the text of the page was read for this project and the layout fact below comes
from it; **not found in corpus** means a search of `D:\reference` found nothing; **unverified** means a fact is used but
no source states it. No layout, number or section is taken from memory, and `D:\code\partwire` (the Python GPT reader)
is a pointer only, never the authority.

## How the corpus was searched

- `primarysource` (`rfc_search`, `iso_search`) and `openspecs` (`openspecs_search`) were queried for "GUID Partition
  Table", "EFI PART", "master boot record partition table", "protective MBR", "PARTITION_STYLE_GPT" and "Apple
  Partition Map".
- The full-text indexes under `D:\reference` (`msos/index.sqlite`, `openspecs/sections.sqlite`, `iec/index.sqlite`,
  `chm/index.sqlite`) were queried (opened `mode=ro`) for `"partition table"`, `"EFI PART"`, `"Apple Partition"`,
  `"partition entry"`, `"protective MBR"`. File names under `D:\reference` were searched for `uefi`, `gpt`, `efi`,
  `mbr`, `apple`, `partition`, and the `msos`, `ecma`, `iso`, `iec` directory listings were read.
- **Result: the UEFI specification, a standalone MBR specification and the Apple Partition Map documentation are not in
  the corpus.** The only hits are indirect and none gives a layout (see "Corpus hits that are not layouts").
- Because of that, the three layouts below were read from the publishers' own web pages on 2026-12-04, fetched by
  subagents that returned the page text and URLs (a page read, no file downloaded or stored). Each is marked
  **read (web)**. The main session did not re-fetch them, and where a fact is a subagent's derivation rather than the
  page's text it says **derived**. Importing these documents into the corpus (`primarysource`) is the owner's call and
  would replace the web reading.
- **Update 2026-12-16: the UEFI specification is now in the corpus** as UEFI 2.11 (`primarysource` tools `uefi_search`,
  `uefi_read`, `uefi_docs`). The statements above that UEFI is "not in the corpus" describe 2026-12-04 and are kept as the
  record. What was re-read in 2.11 on 2026-12-16 (and nothing else, so the other facts here still rest on the 2.10 web
  reading): section 5.2.1 (Tables 5.1 and 5.2 and the C structs), section 5.3.1 (overview, placement of the arrays, unused
  entry, minimum 16,384 bytes, first usable LBA 34 and 6), section 5.3.2 (Table 5.5 and the validity test) and section 5.3.3
  (Tables 5.6 to 5.8). The GPT header table is **Table 5.5 in section 5.3.2** (the 2.10 page has it there too, fetched 2026-12-16);
  the roadmap's earlier "5.3.1, Table 5.5" was a wrong section number, now corrected. Table 5.1 in 2.11 still says
  BootCode is 424 bytes while its C struct says `BootStrapCode[440]`. 2.11 states no byte order for the MBR LBA fields
  (`UINT8[4]`) or for the GPT integers, and the partition name is still only "Null-terminated string" of `CHAR16`. Not
  re-read in 2.11: the protective MBR section 5.2.3 and its Tables 5.3 and 5.4, Appendix A, section 7.5.7 `CalculateCrc32()`.

## Documents

| Document | Used for | State |
|---|---|---|
| UEFI Specification 2.10, chapter 5 "GUID Partition Table (GPT) Disk Layout", sections 5.1 to 5.3.3, `https://uefi.org/specs/UEFI/2.10/05_GUID_Partition_Table_Format.html` | MBR, protective MBR, GPT header, entry array, backup | **Read (web)** as page text. The figures (5.1 to 5.4) are images and were **not read**. Not in the corpus |
| UEFI Specification 2.10, Appendix A "GUID and Time Formats", `https://uefi.org/specs/UEFI/2.10/Apx_A_GUID_and_Time_Formats.html` | GUID on-disk byte order | **Read (web)**: Tables A.1 and A.2 |
| Apple, Inside Macintosh: Devices, "The Structure of Block Devices" (Devices-121) and "Partition Map Entry Record" (Devices-126), `https://developer.apple.com/library/archive/documentation/mac/Devices/` (dated 3 JUL 1996, marked legacy) | Driver Descriptor Record, partition map entry, type strings | **Read (web)**, verbatim page text. Types only, no offsets and no byte order. Not in the corpus |
| Apple Technical Note TN1189 "The Monster Disk Driver Technical Note", `https://developer.apple.com/library/archive/technotes/tn/tn1189.html` (updated 22 Nov 1999) | 512-byte logical blocks, `pmPartStatus` flags, extra type strings, driver types | **Partly read**: about 79,846 of 227,039 characters verbatim; the rest was a model summary and is **not used** |
| [MS-DTYP] 2.3.4.2 GUID packet representation | Little-endian first three fields | Read for vhdkit (`D:\code\vhdkit\docs\sources.md` R7); **not re-read here**. Agrees with UEFI Appendix A |
| CRC-32 variant used by GPT | `gpt.header.crc`, `gpt.entries.crc` | **Unverified**, see "CRC" below |
| ISO/IEC 9293, FAT, NTFS, WIM | not this milestone | NTFS and WIM are M0 items of `PLAN.md` for `ntfskit`/`wimkit`; **not read here** (outside this task) |

## Corpus hits that are not layouts

- `[MS-CMRP]` glossary, "disk signature": for an MBR disk a 4-byte value "stored at the end of the MBR, which is located
  in sector 0"; for a GPT disk a GUID "stored in the GPT disk header". Read. "At the end" is loose: UEFI places it at
  offset 440.
- `[MS-FSCC]` 2.8.3 and 2.8.4: `IOCTL_VOLUME_GET_GPT_ATTRIBUTES` returns volume GPT attributes (32 bits). Read the
  summary only. It is a Windows API, not the on-disk layout.
- RFC 6688 section 3: a GPT type GUID `e5b72a69-23e5-4b4d-b176-16532674fc34` for pNFS block storage, and "Many current
  operating system versions support the GPT". Read. Registers a type GUID; says nothing about layout.
- RFC 4578 2.3 cites Appendix A of the EFI specification for the GUID definition. Read the snippet only.

## MBR (UEFI 2.10, 5.2.1, 5.2.2, 5.2.3) read (web)

Legacy MBR, Table 5.1, in logical block 0:

| Offset | Size | Field | Note |
|---|---|---|---|
| 0 | 424 (a typo in the page's Table 5.1, see the second pass below; 440 is right) | BootCode | x86 code, not executed by UEFI |
| 440 | 4 | UniqueMBRDiskSignature | written by the OS |
| 444 | 2 | Unknown | firmware must not use |
| 446 | 64 | PartitionRecord[4] | four 16-byte records |
| 510 | 2 | Signature | must be 0xAA55, so byte 510 is 0x55 and byte 511 is 0xAA (the report's reading of the 16-bit constant; **derived**) |
| 512 | block size - 512 | Reserved | zero if present |

**Conflict in the reading:** the subagent reported BootCode as 424 bytes at offset 0 in Table 5.1 and as 440 bytes in
Table 5.3, while both tables put the disk signature at 440. 424 + 16 does not reach 440 without a field the report did
not list. Treat the BootCode size as **unverified**, and take the offsets from the rows that agree: disk signature 440,
unknown 444, records 446, signature 510. Re-read the page before M2.

*Superseded:* settled in the Second pass below ("MBR BootCode is 440 bytes"); UEFI 2.11 was re-read on 2026-12-16 and has
the same 424 in Table 5.1 and `BootStrapCode[440]` in the struct.

Partition record, Table 5.2, 16 bytes: BootIndicator offset 0 (1; 0x80 bootable, ignored by firmware); StartingCHS 1
(3; ignored); OSType 4 (1; 0xEF is the UEFI System Partition, 0xEE is GPT Protective); EndingCHS 5 (3; ignored);
StartingLBA 8 (4); SizeInLBA 12 (4).

**Unverified: the byte order of StartingLBA and SizeInLBA.** The page's C struct declares them as `UINT8[4]` and states
no endianness. No other source in this project states it.

*Superseded (as to the code):* the Second pass below records little-endian from util-linux code and a secondary page, and
the 2026-12-13 `sfdisk` check ("sfdisk check of MBR logical partitions") reads it off written bytes. No specification states
it; UEFI 2.11 is still silent (re-read 2026-12-16).

Validity (5.2.1): signature 0xAA55; records with OSType 0 or SizeInLBA 0 may be ignored; otherwise each partition lies
within the disk and no two overlap.

Protective MBR (5.2.3), Tables 5.3 and 5.4, required in LBA 0 when the disk uses GPT: boot code unused; disk signature
zero (offset 440); unknown zero; one protective record and three zero records; signature 0xAA55; reserved zero. The
protective record: BootIndicator 0x00; StartingCHS 0x000200; OSType 0xEE; EndingCHS the last block's CHS or 0xFFFFFF if
not representable; StartingLBA 0x00000001; SizeInLBA disk size minus one, or 0xFFFFFFFF if too large.

**Not found:** a standalone MBR specification (the MBR is described here only as UEFI frames it: CHS decoding, the
extended partition type, and the OS type table other than 0xEE and 0xEF are not stated). Extended and logical partitions
are therefore out of scope until a source is read.

*Superseded:* the Second pass ("Extended partitions") read util-linux code and Wikipedia, and `mbr.extended` is built on them;
still no specification.

## GPT (UEFI 2.10, 5.3.1 to 5.3.3) read (web)

Primary header at LBA 1, backup at the last LBA of the device; `MyLBA` and `AlternateLBA` are swapped between them. The
primary entry array lies between the primary header and `FirstUsableLBA`; the backup array between `LastUsableLBA` and
the backup header. The header may grow but may not span more than one logical block.

GPT header, Table 5.5:

| Offset | Size | Field | Note |
|---|---|---|---|
| 0 | 8 | Signature | "EFI PART", written on the page as the 64-bit constant 0x5452415020494645; the byte string in order is **derived** from reading it little-endian |
| 8 | 4 | Revision | 0x00010000 |
| 12 | 4 | HeaderSize | at least 92, at most the logical block size |
| 16 | 4 | HeaderCRC32 | CRC32 over HeaderSize bytes with this field as zero |
| 20 | 4 | Reserved | zero |
| 24 | 8 | MyLBA | |
| 32 | 8 | AlternateLBA | |
| 40 | 8 | FirstUsableLBA | |
| 48 | 8 | LastUsableLBA | inclusive |
| 56 | 16 | DiskGUID | |
| 72 | 8 | PartitionEntryLBA | |
| 80 | 4 | NumberOfPartitionEntries | |
| 84 | 4 | SizeOfPartitionEntry | 128 x 2^n, n >= 0 (earlier versions allowed any multiple of 8) |
| 88 | 4 | PartitionEntryArrayCRC32 | CRC32 over NumberOfPartitionEntries x SizeOfPartitionEntry bytes from PartitionEntryLBA; slack in the last block excluded |
| 92 | block size - 92 | Reserved | zero |

Integer byte order of the header fields: the page lists sizes only; **little-endian is not stated on the pages read and
is unverified** (the partwire fixture decodes consistently as little-endian, which is a measurement of one image, not a
source). A minimum of 16,384 bytes is reserved for the entry array (so 128 entries of 128 bytes). Minimum
`FirstUsableLBA`: 34 for 512-byte blocks (1 MBR, 1 header, 32 array), 6 for 4096-byte blocks.

*Superseded (byte order):* the "little-endian is unverified" sentence above is settled by "Real-image check (2026-12-05)", and
the 4096-byte case by "4096-byte logical blocks, from a tool-written disk". Neither is a specification text; UEFI 2.11
(re-read 2026-12-16) states no byte order either.

GPT partition entry, Table 5.6 (size `SizeOfPartitionEntry`, at least 128): PartitionTypeGUID 0 (16; all zero means
unused); UniquePartitionGUID 16 (16); StartingLBA 32 (8); EndingLBA 40 (8; inclusive); Attributes 48 (8); PartitionName
56 (72; CHAR16[36], null-terminated; the page does not say UTF-16 explicitly, **unverified**; *superseded:* the Second pass
records UCS-2 by the default of Table 2.3, and 2.11 Table 5.6 still says only "Null-terminated string"); Reserved from 128 (zero).
An entry whose fields are all zero is unused. Partitions may not overlap. Attribute bits, Table 5.8: bit 0 Required
Partition, bit 1 No Block IO Protocol, bit 2 Legacy BIOS Bootable, bits 3 to 47 undefined (zero), bits 48 to 63
reserved for the type GUID's owner. Table 5.7 GUIDs: EFI System Partition `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`;
partition containing a legacy MBR `024DEE41-33E7-11D3-9D69-0008C781F39F`.

Validation (5.3.2): a GPT header is valid when the signature, header CRC, `MyLBA` (it names the block holding the
header) and entry array CRC all pass; for the primary also `AlternateLBA`. A bad primary with a good backup is
restorable only with the user's confirmation or platform policy; a bad backup with a good primary is restored;
both bad means no valid GPT. A stale GPT may survive a legacy reformat, so check LBA 0 for a protective MBR.

**GUID on-disk byte order** (Appendix A, not chapter 5; Tables A.1 and A.2): TimeLow offset 0 (4), TimeMid 4 (2),
TimeHighAndVersion 6 (2), ClockSeqHighAndReserved 8, ClockSeqLow 9, Node 10 (6); the first three fields are little
endian and the last eight bytes are in order. In the text form `aabbccdd-eeff-gghh-iijj-kkllmmnnoopp`, "dd" is byte 0 and
"aa" is byte 3. This agrees with `D:\code\vhdkit\docs\sources.md` R7 (confirmed there on real images). No worked
example was read, so the first test vector is the ESP GUID of Table 5.7 against this rule (hand-built, **derived**).

Logical block size: the chapter discusses 512 and 4096 bytes; how a reader learns the block size of an image is not in
the pages read. The crate takes it from the caller and probes (see `ROADMAP.md`).

### CRC

The page says "32-bit CRC" and does not name the polynomial or reflection. **Unverified.** The usual reading is the
zlib CRC-32 (polynomial 0x04C11DB7 reflected, initial and final complement); `partwire/docs/sources.md` reports that
`zlib.crc32` reproduces the header checksum and the entry-array checksum of one bridgeOS image (a fixture, a pointer
only). `ROADMAP.md` row `gpt.crc` stays open until a named source or a published vector is read; a CRC-32 check value
needs a citation (vhdkit did the same for CRC-32C from RFC 7143).

*Superseded:* `gpt.crc` is `[ok]`; the zlib CRC-32 variant is confirmed on a Windows-written disk ("Real-image check
(2026-12-05)") and again on the `sfdisk`-written 4096-byte disk. No specification text names the variant.

## Apple Partition Map (Inside Macintosh: Devices; TN1189) read (web)

Types are Pascal `Integer` (16 bits) and `LongInt` (32 bits) in packed records. **The pages state no byte order and no
offsets.** The offsets below are the subagent's running sums of the stated types, each record summing to 512 bytes
(**derived**). Big-endian is the expectation for 68k-era Macintosh data but is **unverified**: no page read says so.

*Superseded:* byte order (big-endian) is settled in "Apple Partition Map: byte order and block unit (2026-12-13)" from
Apple's `IOApplePartitionScheme` source; no Apple-written image has been read. The offsets are still derived.

Driver Descriptor Record, "always located at physical block 0" (Devices-121): sbSig 0 (2; must equal `sbSIGWord`, **the
value is not on the pages read; 'ER' 0x4552 appears only in a TN1189 summary and is unverified; superseded: Devices-125 gives $4552 (Second pass) and the IOKit header agrees**); sbBlkSize 2 (2, bytes
per block); sbBlkCount 4 (4); sbDevType 8 (2, reserved); sbDevId 10 (2, reserved); sbData 12 (4, reserved); sbDrvrCount
16 (2); ddBlock 18 (4); ddSize 22 (2, in 512-byte blocks); ddType 24 (2; TN1189: MacSCSI 0x0001, MacATA 0x0701, chained
types 0xFFFF and 0xF8FF); ddPad 26 (486).

Partition map entry (Devices-121, Devices-126), one per block, the map "always begins at physical block 1": pmSig 0 (2;
`pMapSIG` $504D 'PM', verbatim from Devices-126, which also says an older $5453 is still supported); pmSigPad 2 (2,
zero); pmMapBlkCnt 4 (4; size of the whole map in blocks, duplicated in every entry); pmPyPartStart 8 (4); pmPartBlkCnt
12 (4); pmPartName 16 (32); pmParType 48 (32); pmLgDataStart 80 (4); pmDataCnt 84 (4); pmPartStatus 88 (4);
pmLgBootStart 92 (4); pmBootSize 96 (4); pmBootAddr 100 (4); pmBootAddr2 104 (4); pmBootEntry 108 (4); pmBootEntry2
112 (4); pmBootCksum 116 (4); pmProcessor 120 (16); pmPad 136 (376).

Block size: `sbBlkSize` is the device block size in bytes; TN1189 (verbatim) says all drive I/O is in 512-byte logical blocks.
The unit of the partition map fields is "blocks" in Devices-121; that it is the 512-byte block is TN1189's rule, and how
the two reconcile on a 2048-byte-block device is **unverified**.

*Superseded:* the 2026-12-13 APM section settles the block unit from `IOApplePartitionScheme.cpp` `scan` (the map block
size is `sbBlkSize`, not a fixed 512) and `apm::Layout` implements it; the "512-only" reading here is withdrawn.

Type strings (Devices-126, verbatim): Apple_partition_map, Apple_Driver, Apple_Driver43, Apple_MFS, Apple_HFS,
Apple_Unix_SVR2, Apple_PRODOS, Apple_Free, Apple_Scratch; names beginning "Apple_" are reserved. TN1189 adds
Apple_Driver_ATA, Apple_Driver_ATAPI, Apple_Driver43_CD, Apple_FWDriver, Apple_Void, Apple_Patches. `pmPartStatus` flags
(TN1189 enum): bit 0 (0x1) valid, 0x2 allocated, 0x4 in use, 0x8 boot valid, 0x10 readable, 0x20 writeable.
The summary-derived items (an 'QSCZ' pmPad example) are not used.

## Spec statements that shape the design

- GPT is two headers and two arrays; neither is trusted until its CRCs and `MyLBA` check, and the reader must say which
  copy it used (5.3.2). It does not repair (read-only).
- A disk with GPT has a protective MBR at LBA 0 with one 0xEE record; an MBR reader must not present that record as a
  partition (5.2.3).
- An unused GPT entry is all zero; entry size is a field, not 128 (5.3.1, 5.3.3).

## Not found / unverified (the M1 and M2 blockers)

*Superseded as a whole (2026-12-16); kept as the 2026-12-04 record. Current state: the UEFI specification is in the corpus
as 2.11 (top of this file); the MBR specification and Apple's documentation are not. Now: MBR LBA byte order is
little-endian from util-linux code and an `sfdisk` image, not a specification; GPT byte order and the CRC variant are
settled by the Windows image; CHAR16 is UCS-2 by default (Second pass); APM byte order, `sbSIGWord` and block unit by
Devices-125 and the IOKit source (2026-12-13); 424 versus 440 is settled as 440 (Second pass).*

- Not found in corpus: UEFI specification, MBR specification, Apple Partition Map documentation.
- Unverified: MBR LBA byte order; GPT header integer byte order; the CRC variant; CHAR16 as UTF-16; APM byte order,
  `sbSIGWord` value and block-unit reconciliation; the MBR "424 versus 440" boot code size noted above.
- Not read: UEFI figures 5.1 to 5.4; TN1189 after offset 79,846; extended MBR partitions; hybrid MBRs.
- Not in M0 scope but listed in `PLAN.md`: NTFS and WIM specifications (`ntfskit`, `wimkit`).

## Second pass (2026-12-04): what was settled and what was not

Four more web readings, each by a subagent that fetched the page text (not re-fetched here): UEFI 2.10 chapters 1, 2, 5, 7;
Apple's Devices-121, 124, 125, 126, 127 and TN1189 (first 39,923 and characters 139,923 to 179,846 verbatim, the rest
summary only and **not used**); Microsoft Learn pages on partition types; util-linux `include/pt-mbr.h` and
`libfdisk/src/dos.c` (lines 1 to 1000); Wikipedia's MBR and EBR pages (**secondary**). The kernel's `msdos.c` returned HTTP 429
and was not read.

### Settled

- **MBR BootCode is 440 bytes.** UEFI 2.10 Table 5.3 (protective MBR) says 440 and the 5.2.1 C struct has
  `BootStrapCode[440]`; 440 + 4 + 2 + 64 + 2 = 512. Table 5.1's "424" is a typo in the page (0 + 424 leaves bytes 424 to
  439 unassigned). Read (web), verbatim.
- **APM `sbSIGWord` is $4552.** Devices-125, Driver Descriptor Record, field sbSig: "should contain the value of the
  `sbSIGWord` constant ($4552)". Read (web), verbatim. The 'ER' spelling is from a TN1189 summary only. The constant's own
  definition line was not found. Devices-121 does not give the value.
- **Partition name** (UEFI 5.3.3 Table 5.6): "Null-terminated string containing a human-readable name"; the type is
  `CHAR16`, and Table 2.3 (2.3.1) says strings are UCS-2 unless otherwise specified. So the encoding is UCS-2 by that
  default, not UTF-16; `gpt::Entry` keeps raw 16-bit units, which is consistent with both.
- **MBR record field byte order, from implementation code, not a specification.** util-linux `pt-mbr.h`:
  `start_sect[4]` and `nr_sects[4]` are assembled low byte first (`__dos_assemble_4le`), and the signature check is
  `mbr[510] == 0x55 && mbr[511] == 0xaa`. Wikipedia's table (secondary) agrees ("all multi-byte fields are
  little-endian"). **Primary specification: none states it** (UEFI and Microsoft Learn are silent; Microsoft calls MBR rules
  "complex and poorly specified"). So the little-endian reading is now backed by one implementation's code and one
  secondary page, which is better than before and still not a specification. The two-byte signature reading is confirmed
  at the byte level by the same code.
- **Extended partitions (sources are secondary or code, not a specification).** Type codes 0x05, 0x0F and 0x85
  (util-linux `pt-mbr.h`; Wikipedia says 0x05 CHS, 0x0F LBA; Microsoft's list has only 0x05). The first EBR is at the start
  of the extended partition. An EBR uses records 1 and 2 only, with the same 0x55 0xAA signature. Record 1's start LBA is
  relative to the EBR's own sector; record 2 (the link) is relative to the start of the extended partition; a zero second
  record ends the chain; util-linux rejects a link outside the extended range. The rest of `dos.c` and the kernel were not
  read. This is enough for a bounded, loop-guarded reader (`mbr.extended`), with the status "built from secondary sources".

### Not settled (UEFI is silent; no source found)

*Superseded, item by item: GPT byte order and the CRC variant by "Real-image check (2026-12-05)"; APM byte order and block
unit by "Apple Partition Map: byte order and block unit (2026-12-13)"; the "512-only rule" below was dropped when
`apm::Layout` landed. The text is kept as the record of 2026-12-04.*

- **GPT integer byte order.** UEFI 2.10 never states it for the disk format. The nearest sentence is 1.9.1, "Supported
  processors are 'little endian' machines", about CPUs. The partwire fixture and every real GPT reader use little-endian,
  and the MBR code above is little-endian, but no specification page read says so for GPT.
- **GPT CRC-32 variant.** Table 5.5 says only "CRC32 checksum ... computing the 32-bit CRC for HeaderSize bytes"; no
  polynomial, initial value, reflection or final XOR, and no cited standard in section 5. `CalculateCrc32()` (7.5.7) was not
  read verbatim. The usual zlib CRC-32 is corroborated by the partwire fixture only.
- **APM byte order.** Not stated on any Apple page read; the Overview and Memory chapters were not fetched.
- **APM block unit on a non-512 device.** Apple's text says `sbBlkSize` is in bytes and "all drive I/O is done in terms of
  512-byte logical blocks" regardless of the device (TN1189, Disk Driver Basics), and the Glossary says each physical block
  is 512 bytes; the partition map fields are described only as "blocks". The explicit "Non-512 Byte Block Devices" section
  (TN1189 offsets 39,923 to 139,923) was not read verbatim. The crate keeps its 512-only rule.

## Real-image check (2026-12-05)

One real Windows-written GPT was read: the Windows Server 2025 Datacenter evaluation disk (build 26100.1742, dynamic VHDX,
64 GiB virtual, 512-byte logical sectors, no parent), opened read-only through `vhdkit` with positioned reads by a scratch
tool outside this repository. Only the first 34 and last 33 sectors of the virtual disk were dumped (outside the
repository); no byte of the image is stored here. The test is `tests/real_image.rs`, gated on `DISKKIT_REAL_GPT_DIR`
(skipped when unset, so CI does not run it). `diskkit` takes no dependency on `vhdkit`, because a path dependency would
break a clone that does not sit next to it.

What the real bytes settle:

- **GPT integer byte order is little-endian.** The primary header at LBA 1 has `Revision` 0x00010000, `HeaderSize` 92,
  `MyLBA` 1, `AlternateLBA` the last block, `SizeOfPartitionEntry` 128 and `NumberOfPartitionEntries` 128 when read
  little-endian, and every field is consistent with the others (usable range, entry array position). Replacing the
  u32 or u64 readers with big-endian makes the real-image test fail.
- **The CRC-32 variant is the reflected zlib/IEEE one** (polynomial 0xEDB88320 reflected, initial value and final XOR
  0xFFFFFFFF). It reproduces the primary header CRC, the backup header CRC and the entry-array CRC (both headers carry
  the same array CRC), and a bit-by-bit loop written separately from the crate's table gives the same value. UEFI itself
  names no variant (Second pass), so this is an observation on one Windows-written disk, not a specification text.
- **GUIDs are stored mixed-endian**: the ESP type GUID's bytes `28 73 2A C1 1F F8 D2 11 BA 4B 00 A0 C9 3E C9 3B` equal the
  field encoding of C12A7328-F81F-11D2-BA4B-00A0C93EC93B (UEFI 2.10 Table 5.7, and Microsoft's `PARTITION_SYSTEM_GUID`). The
  MSR (E3C9E316-0B5C-4DB8-817D-F92DF00215AE) and basic data (EBD0A0A2-B9E5-4433-87C0-68B6B72699C7) types are present with
  bytes equal to the field encoding of the values on Microsoft Learn (`PARTITION_INFORMATION_GPT` and the Windows and GPT
  FAQ, both read verbatim 2026-12-05).
- **The backup header** is in the last block with `MyLBA` and `AlternateLBA` swapped, its own header CRC, the same array
  CRC, the same disk GUID, and its entry array in the 32 blocks before it, byte-identical to the primary's.
- **The protective MBR** has one 0xEE record starting at LBA 1 (`01 00 00 00` little-endian) and the 0x55 0xAA signature.

What it does not settle: 4096-byte logical sectors (the probe's 4096 case; *superseded in part:* an `sfdisk`-written 4096-byte
disk is checked in "4096-byte logical blocks, from a tool-written disk (2026-12-13)", still not one from Windows or a real
drive), the MBR (`mbr.*`) or APM byte order, hybrid MBRs,
a GPT with entries beyond the first three, and the unused-entry and attribute-bit cases beyond the values present.

## Apple Partition Map: byte order and block unit (2026-12-13)

This section settles the two APM items listed as unverified above (byte order; block unit on a non-512 device). Where it
and an earlier APM paragraph disagree, this one is current.

### Read

Apple's IOStorageFamily as published at `https://github.com/apple-oss-distributions/IOStorageFamily`, `main` at commit
7edb88fbae296fb7c8ce2f64e115e116e566d51c (`IOStorageFamily-337.100.1`), fetched with WebFetch (a page read, nothing
stored; the code came back as page text):

- `https://raw.githubusercontent.com/apple-oss-distributions/IOStorageFamily/main/IOApplePartitionScheme.h`: the whole
  file.
- `https://raw.githubusercontent.com/apple-oss-distributions/IOStorageFamily/main/IOApplePartitionScheme.cpp`: the
  functions `probe`, `scan`, `isPartitionCorrupt`, `isPartitionInvalid` and `instantiateMediaObject` only.
- Inside Macintosh: Devices-125, `https://developer.apple.com/library/archive/documentation/mac/Devices/Devices-125.html`,
  read again for the driver descriptors.

### Facts

- **Byte order is big-endian.** `scan` reads `sbSig`, `sbBlkSize`, `dpme_signature`, `dpme_map_entries` and
  `dpme_pblocks` through `OSSwapBigToHostInt16` or `OSSwapBigToHostInt32`; `isPartitionInvalid` and
  `instantiateMediaObject` do the same for `dpme_pblock_start`, `dpme_pblocks` and `dpme_flags`.
- **Layouts.** The header's packed `Block0` is `sbSig`, `sbBlkSize`, `sbBlkCount`, `sbDevType`, `sbDevId`,
  `sbDrvrData`, `sbDrvrCount`, `sbDrvrMap[8]` of (`ddBlock` 4, `ddSize` 2, `ddType` 2), `sbReserved[430]`: 512 bytes,
  with the offsets derived above. `dpme` is signature 2, reserved 2, map entries 4, physical block start 4, block count
  4, name 32, type 32, then the fields from offset 80 on: 512 bytes, again with the offsets derived above.
  `BLOCK0_SIGNATURE` is 0x4552 (commented 'ER'), `DPME_SIGNATURE` 0x504D. The header comments `ddBlock` as counted in
  `sbBlkSize` blocks and `ddSize` in 512-byte blocks.
- **Block unit** (`scan`). The map block size starts as the media's preferred block size (the media's must be a multiple
  of 512). If block 0 has the `sbSig` signature it becomes `sbBlkSize`. Entry `n`, from 1, is read at byte `n` times that
  size, and `dpme_pblock_start` and `dpme_pblocks` are multiplied by it to get bytes.
- **Old-style exception** (`scan`). If that size is 2048 and the 512 bytes at byte offset 512 carry `DPME_SIGNATURE`, the
  size becomes 512. In such a map only, an entry whose number is divisible by 4 and whose type is `Apple_Driver`,
  `Apple_Driver43`, `Apple_Driver43_CD`, `Apple_Driver_ATA`, `Apple_Driver_ATAPI` or `Apple_Patches` has its start and
  count multiplied by 2048.
- **Driver descriptors beyond eight.** Devices-125 declares one descriptor followed by `ddPad: ARRAY [0..242] OF
  Integer`, "additional drivers, if any", and states no maximum; the IOKit header declares 8 and reserves the rest.
  `IOApplePartitionScheme` does not read `sbDrvrCount` in the functions read. `apm::MAX_DRIVERS` stays at the room in the
  record (61).

### Where diskkit differs from IOKit, on purpose

- diskkit accepts the older entry signature 0x5453 and requires a zero `pmSigPad` and the same `pmMapBlkCnt` in every
  entry (Inside Macintosh). IOKit accepts only 0x504D, does not look at the pad, takes the count from the
  `Apple_partition_map` entry (or the first entry) and requires such an entry to exist.
- IOKit skips entries of zero size or starting past the end of the media, and clips one that runs past the end. diskkit
  reports every non-free entry; `part::ByteRange` refuses a range past the source.
- diskkit refuses a `sbBlkSize` that is zero or not a multiple of 512. That is diskkit's rule; `scan` makes no such check
  on `sbBlkSize`.

### Second check: a different reader

Three images built by a scratch script (outside the repository) from the layouts above, with `sbBlkSize` 512, 2048 and
4096 and entries one block apart, were read by util-linux 2.42.4 (`blkid -p`, `partx --show`, WSL `archlinux`). Each was
reported as `PTTYPE="mac"` with the starts and sizes equal to the entry fields times `sbBlkSize`. This checks the byte
order and the unit with an implementation that is not Apple's. No tool on that system writes an APM label (`parted`,
`pdisk`, `mac-fdisk`, `hformat` and the ISO writers are absent; nothing was installed), so **no image made by Apple
software or a third-party writer has been read**. The old-style exception rests on the IOKit source alone.

### Not covered

*Superseded: closed 2026-12-13, see the paragraph after this one.* `readers::read_apm` and `probe::probe_kind` assumed a
512-byte map block: they did not call `apm::Layout`. On a disk
whose map is at another stride they find no map, and on an old-style map they give the driver entries at numbers
divisible by 4 a quarter of their size.

Closed the same day: `readers::read_apm` and `probe::apm_first_entry` now use `apm::Layout`, with a 512-byte device block when
block 0 has no `$4552`.

## 4096-byte logical blocks, from a tool-written disk (2026-12-13)

The UEFI pages read give no worked 4096-byte image, so one was made with util-linux 2.42.4 `sfdisk --sector-size 4096`
on a plain 8 MiB file (WSL, temporary directory, no block device). The exact commands and the excerpt are in
`tests/common/gpt4096/`: LBA 0 to 5 and the last five blocks; every other byte of the file was zero. This is what one
implementation writes, not a specification text.

Observed in it:

- **LBAs count logical blocks.** The primary header is at byte 4096 (LBA 1), the entry array at LBA 2 (four blocks for
  128 entries of 128 bytes), the backup header in the last block (LBA 2047), its array at LBA 2043 to 2046. Partitions
  `sfdisk` reports at sectors 256 and 768 start at bytes 1 MiB and 3 MiB.
- **Integers are little-endian and both CRCs are the zlib CRC-32**, as on the Windows-written 512-byte disk.
- **The protective MBR is at byte 0** and its record counts 4096-byte blocks (start 1, size 2047).
- **The block size is not recorded on the disk** in anything this crate reads: `fdisk -b 512 -l` on the same file showed
  only the protective MBR (a "dos" label with one `ee` record). A reader has to be told the size or find the header.

What `probe::probe_block` does with this is this project's choice, not a specification rule: a header that parses at LBA 1
of a candidate size (512, 4096); one whose header CRC passes beats one whose CRC does not; if none passes, the first that
parses is reported and marked unverified, so the backup copy of a disk with a damaged primary header can still be read.
The probe looks only at the primary header. A disk whose primary header no longer parses at all gives no block size.

Not settled by this image: a 4096-byte-block disk from a real drive or from Windows, and block sizes other than 512 and
4096.

## sfdisk check of MBR logical partitions (2026-12-13)

A second implementation-based check, of `mbr.record` and `mbr.extended`: util-linux `sfdisk` 2.42.4 (Arch Linux under
WSL) wrote a `dos` label to a plain 8 MiB file of zeros (two primaries, one of them extended with type 0x0F, holding
three logical partitions of types 0x83, 0x82 and 0x07). No block device was touched. The only non-zero bytes of the
image were offsets 440 to 511 of sectors 0, 4096, 8192 and 12288; those four windows are the fixture in
`tests/readers.rs` (`labels::sfdisk_written_logical_partitions`, which holds the `sfdisk` script), and the expected
ranges and types are what `sfdisk -d` printed.

`diskkit-cli inspect`, built and run under the same WSL on an image made with the same script, listed the same five
starts, sizes (in bytes) and types as `sfdisk -d`.

What these bytes show of what `sfdisk` writes:

- The disk signature and the start and size fields are little-endian (label-id 0x1234abcd is stored `cd ab 34 12`).
- The first EBR is the first sector of the extended partition. Record 1's start is relative to the EBR's own sector
  (2048 in each); record 2's start is relative to the start of the extended partition (4096, then 8192).
- The link record has type 0x05 even though the extended partition has type 0x0F. Records 3 and 4 are zero, and the
  last EBR's record 2 is zero.

What it does not settle: this is the same project whose source was read for these rules (Second pass), so it is evidence
of what util-linux writes, not an independent source or a specification. No Windows-written extended partition, no
0x85 container, no CHS field and no APM map was checked.

## Where each source was read, and what has no URL recorded (2026-12-16)

An audit asked which read facts have no recorded location. Fetched again on 2026-12-16 (WebFetch, a page read, nothing
stored) and found to contain what is cited:

- `https://uefi.org/specs/UEFI/2.10/05_GUID_Partition_Table_Format.html`: has the GPT Header table (Table 5.5) in section
  5.3.2, with Signature at offset 0 and HeaderCRC32 at offset 16. Only that was checked, not the whole chapter again.
- `https://raw.githubusercontent.com/util-linux/util-linux/master/include/pt-mbr.h`: `struct dos_partition` with
  `start_sect[4]` and `nr_sects[4]`, and the `mbr[510] == 0x55 && mbr[511] == 0xaa` check. This is the `master` branch on
  2026-12-16, **not a pinned commit**; the original 2026-12-04 reading recorded no commit.
- `https://en.wikipedia.org/wiki/Master_boot_record`: says "all multi-byte fields are little-endian" in the partition
  table entries section (first 100,000 characters of the page read).
- `https://developer.apple.com/library/archive/documentation/mac/Devices/Devices-125.html`: gives `sbSIGWord` as $4552.

**No URL recorded** (read by subagents on 2026-12-04 and not re-fetched; the page text was returned to the session but the
address was not written down): util-linux `libfdisk/src/dos.c` (lines 1 to 1000) and the commit of either util-linux file;
Wikipedia's page on the Extended Boot Record; the Microsoft Learn partition-type pages and the `PARTITION_INFORMATION_GPT`
and "Windows and GPT FAQ" pages (named in the Real-image check, no address recorded); Apple's Devices-121, 124, 126 and
127 individually (only the directory `https://developer.apple.com/library/archive/documentation/mac/Devices/` is
recorded; Devices-125 is now confirmed above); the TN1189 URL is recorded in the Documents table but was not re-fetched.
The kernel's `msdos.c` was never read (HTTP 429). The WSL `sfdisk` and `blkid` runs have no URL; they are commands
recorded in the tests.

## LastUsableLBA against the backup copy and the disk (2026-12-16)

Read with `uefi_read` from UEFI 2.11: section 5.3.1 (GPT overview) and section 5.3.2 (GPT Header, Table 5.5). What they
state and what was built from it:

- The backup header is in the last LBA; the backup entry array "must be located after the Last Usable LBA and end before
  the backup GPT Header" (5.3.1). The array has at least one block, so `LastUsableLBA + 2 <= last LBA` for the backup
  copy; the primary header carries the same `LastUsableLBA` and the same constraint, so `gpt::check_copy` applies it to
  both copies (`Error::LastUsableOutOfRange`). A primary whose `LastUsableLBA` is on or past the backup header, or past
  the disk, is refused, and `read_gpt` then uses the backup instead of failing on a range error after the choice.
- Not implemented: the sentence "A minimum of 16,384 bytes of space must be reserved for the GPT Partition Entry Array"
  (5.3.1) would give `LastUsableLBA + 1 + ceil(16384 / block size) <= last LBA`. It is a reservation, not a size the
  array must have, the hand-built fixtures of this crate carry smaller arrays, and no claim is made here about disks
  that hold less. Likewise not implemented: `FirstUsableLBA >= 34` (512-byte blocks) or `>= 6` (4096-byte blocks), which
  5.3.1 also states, and any relation between `FirstUsableLBA` and the primary array beyond the existing one.
- 5.3.2 says nothing further about `LastUsableLBA` or the disk size. No other rule was derived. `read_gpt` has no
  separate fallback for an entry that runs past the disk: entries are already confined to `FirstUsableLBA..=LastUsableLBA`,
  which the check above keeps inside the disk, so such an entry cannot reach the range conversion.

## MBR on a 4096-byte-sector disk (2026-12-19)

A third implementation-based check, of `mbr.record` and `mbr.extended` at a block size other than 512: util-linux `sfdisk`
2.42.4 (Arch Linux under WSL) wrote a `dos` label with `--sector-size 4096` to a plain 8 MiB file of zeros in a temporary
directory (no block device): two primaries, the second extended with type 0x0F, holding three logical partitions of types
0x83, 0x82 and 0x07. The script is in the doc comment of `SFDISK_4K_BLOCKS` in `tests/readers.rs`
(`labels::sfdisk_written_4096_byte_sector_mbr`); the only non-zero bytes of the file were offsets 440 to 511 of blocks
0, 128, 383 and 575 (4096-byte blocks), and those four windows are the fixture. The expected ranges are what
`sfdisk --sector-size 4096 -d` printed, in sectors of 4096 bytes.

What the bytes show:

- **The partition records count 4096-byte blocks.** Primary 1 is start 64, size 64: byte 262144, 262144 bytes long.
  The records are at offset 446 and the `0xAA55` signature at offset 510 of the 4096-byte block, so the first 512 bytes of a
  4096-byte block hold the same structure as a 512-byte MBR (the rest of the block was zero here). `readers` therefore reads
  only the first 512 bytes of each block it visits.
- **EBR positions scale the same way.** The first EBR is at block 128 (the extended partition's start). `sfdisk` put the
  other two at blocks 383 and 575, one block before each logical partition (384 and 576): the logical partitions start at
  `start 192` (relative 64 from the first EBR), and the link records give 447 (= 575 - 128) relative to the extended start.
  Record 1 is relative to its own EBR, record 2 to the extended partition's start, as in the 512-byte check above.
- **Nothing in the label records the sector size.** The label-id, records and signature are bytes of the same form as at 512.
  `sfdisk --sector-size 512 -d` on the same file printed the two primaries and then no logical partitions (it looked for
  the EBR at byte 128 * 512, which is zero): a reader given the wrong size reports less, or an error, and is not told it
  was wrong.

What it does not settle: it is one implementation's output, not a specification, and the same project whose source was read
for the rules. No MBR from a real 4Kn drive or written by Windows was read. Block sizes other than 512 and 4096 are not
supported. Whether a real 4Kn disk with an MBR keeps the partition table in the first 512 bytes of block 0 rests on this
one image.

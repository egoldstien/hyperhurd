# fatkit sources: the specification spine

Written 2026-12-04 (M0), revised the same day after the FAT specification was fetched. **Read** means the text was read
for this project; **not found** means a search found nothing; **unverified** means believed but no read text supports it.
Nothing here quotes the specification beyond a field name or a number, and every number below was read, not recalled.

**The headline.** The FAT specification is **not in the reference corpus** (`D:\reference`, `openspecs`, `primarysource`
MCP), but on 2026-12-04 a subagent downloaded it from Microsoft's own site and extracted it to text, and this session
read the extract in full: *Microsoft Extensible Firmware Initiative FAT32 File System Specification, "FAT: General
Overview of On-Disk Format"*, Version 1.03, December 6, 2000 (`fatgen103.doc`, 222,720 bytes, sha256
`b17d66c796d9cd3070adf4ccbc00add5a8b6b6f5491fe8ea949df778fce60172`, from
`download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc`). The extract is
`D:\temp\claude\final\fatgen103.txt` (antiword, 1,117 lines; **temporary location, outside the repository, to be moved by
the owner**); it is not copied into this repository. So the layout facts below are **read from the primary source, from
a copy that is not in the corpus**: cite them as "fatgen103, <heading>", and do not treat "in the corpus" as true until
D-F1 is resolved. The `.doc` has no section numbers; headings are the anchor.

Two limits of the extract: figures show as `[pic]` (the long-name example figure and the FAT-entry diagrams are lost),
and some non-ASCII characters became `?`. Every table of fields survived as a pipe table with offset and size.

## How the corpus was reached

- `openspecs` MCP (`openspecs_search`, `openspecs_read`) and a read-only query (`mode=ro`) of
  `D:\reference\openspecs\sections.sqlite`: full-text searches for `FAT32`, `FAT AND cluster`, `FAT AND timestamp`,
  `FAT AND "2 seconds"`, `"long name"`, `UEFI`, `BPB_`, `FSInfo`, `fatgen`. FAT file-system content occurs only in
  [MS-FSCC] and [MS-SMB2] §6 (product-behaviour notes), [MS-FSA] (the `FSCTL_QUERY_FAT_BPB` operation, existence only)
  and [MS-WINERRATA]. [MS-CFB] matches `FAT` constantly but its FAT is the compound-file sector allocation table, a
  different structure; none of it applies here.
- `D:\reference\msos\index.sqlite` (full-text): no section for `FSInfo`, `BS_VolID`, `fatgen` or a long-name checksum.
- `D:\reference\ecma`: holds ECMA-35, 48, 119 (ISO 9660), 167 (volume and file structure, UDF's base), 427 and a
  TR-112; **no ECMA-107**. `iso_docs` (primarysource MCP, the ISO import): **no ISO/IEC 9293** and no FAT standard.
- `D:\reference` file-name search for `fat`, `fatgen`, `ecma-107`, `9293`, `vfat`, `msdos`, `uefi`: no match (the
  `rfc9293` hits are TCP). The RFC corpus (`rfc_search`) has no FAT file-system document; RFC 4765 only lists `fat16`
  as a value in an attribute registry.
- After this search a subagent downloaded `fatgen103`, ECMA-107 and UEFI chapter 13 from the publishers' own sites; see Documents.

## Documents

| Document | Used for | State |
|---|---|---|
| Microsoft, *FAT: General Overview of On-Disk Format*, v1.03, 2000-12-06 (`fatgen103`) | every `fat.*` row | **Read in full** from a text extract of the publisher's download (above). **Not in the corpus**; not imported (no collection fits: D-F1). Facts S1 to S34 below |
| ECMA-107, 2nd edition, June 1995, *Volume and file structure of disk cartridges for information interchange* | the FAT12-style baseline, an independent source for 12-bit packing and the date and time words | **Imported** into the corpus (`D:\reference\ecma\107-2.pdf` and `.json`, 171 sections; `primarysource` commit `4c7b114`; refs `ecma:107@2§10.2.3`). The installed `primarysource` predates the pin: run it with `PYTHONPATH=D:\code\primarysource`. **Not read by this session**; the importing subagent reported its scope as 12-bit and 16-bit FAT only, with the 10.2.4 formula garbled, and that report is unverified here |
| ISO/IEC 9293 | the ISO form of ECMA-107 | **Paywalled, not fetched**; the ECMA page lists it as a classification, not as identical text |
| UEFI Specification 2.11, chapter 13 (`uefi.org/specs/UEFI/2.11/13_Protocols_Media_Access.html`), section "File System Format" | which FAT variants firmware must read | Downloaded (557,906 bytes), extract `D:\temp\claude\final\uefi_ch13.txt`; **not read by this session**. The subagent reports that it points to the FAT specification for the layout and adds no offsets. Not this crate's in any case: EFI paths belong to `efikit` |
| [MS-FSCC] File System Control Codes | what Windows says about FAT, F1 to F8 | **Read** (sections under F) |
| [MS-FSA] | existence of `FSCTL_QUERY_FAT_BPB` only | a search hit; layout is [MS-FSCC] 2.3.53 |
| [MS-CFB] | none | a false hit; its FAT is not this one |

**Licence note for the owner (not legal advice).** The `fatgen103` agreement (its preamble, sections 1(a) and 1(e))
grants a licence to reproduce the specification for creating portions of products that comply with it in unmodified
form, and 1(e) limits that to uses tied to firmware and the boot process (UEFI). Whether a general-purpose read-only
FAT reader fits that scope is a question for the owner; this repository contains no specification text, only field
names, numbers and our own wording. The covenant and licence are stated for the specification "unmodified", and this
crate does not write or extend FAT.

## Facts read (F)

| # | Fact | Source and section | State |
|---|---|---|---|
| F1 | The glossary calls the FAT a data structure the operating system creates when a volume is formatted with the FAT or FAT32 file systems, in which it stores information about each file so it can find the file later | [MS-FSCC] 1.1 Glossary, "FAT file system" and "file allocation table (FAT)" | **Read** |
| F2 | The first 0x24 bytes of sector 0 of a FAT volume are known as the FAT BIOS Parameter Block (BPB); the FSCTL is valid only on a FAT file system. This gives the length of the common BPB prefix (0x24 = 36 bytes) and nothing about the fields inside it | [MS-FSCC] 2.3.53 (request) and 2.3.54 (reply), `FSCTL_QUERY_FAT_BPB` | **Read** |
| F3 | An 8.3 filename is ASCII only (below 0x80), contains no space and at most one period; a base name of 1 to 8 characters with no period, an optional extension of 1 to 3 characters with no period. This is Windows's definition of the *form* of a short name, not the on-disk entry layout, and it says nothing about which other characters are forbidden | [MS-FSCC] 2.1.5.2.1 | **Read** |
| F4 | The maximum file name length for FAT (with ReFS, NTFS, exFAT) is 255 (UDFS 254; CDFS 110 for Joliet, 221 otherwise). The unit (characters or bytes) is not stated in the note read | [MS-FSCC] 6 Appendix B, note 168 on 2.5.1 | **Read** |
| F5 | The FAT file system supports volume labels of 0 to 11 characters (ReFS and NTFS 0 to 32) | [MS-FSCC] 6 Appendix B, note 174 on 2.5.5 | **Read** |
| F6 | FAT does not support object IDs: FSCTLs for them return STATUS_INVALID_DEVICE_REQUEST on a FAT volume (the same notes say FAT, exFAT, CDFS and UDFS do not support certain attributes; which attributes was not read) | [MS-FSCC] 6 Appendix B, notes 36 and 6 and the attribute note | **Read**, in part |
| F7 | Directory query operations on FAT return a FileId of 0 for the entry named `..` | [MS-FSCC] 6 Appendix B, note 118 on 2.4.18 | **Read** |
| F8 | Windows supports the valid-data-length information class on FAT and FAT32 (as on ReFS, NTFS, exFAT), added for FAT and exFAT in Windows 10 1607 and Server 2016. | [MS-FSCC] 6 Appendix B, note on 2.4.50 | **Read** |

None of F1 to F8 gives a byte offset, a bit position or a numeric threshold; they bound the work, they do not unblock it.

## Facts read from `fatgen103` (S)

All **read** (extract lines are in `D:\temp\claude\final\fatgen103.txt`, given as `L`). All multi-byte fields are
little-endian (S1). "Section" is the nearest heading in the document.

| # | Fact | Section (L) |
|---|---|---|
| S1 | All on-disk FAT structures are little-endian. All types in the document's code are unsigned. A volume has four regions in order: reserved, FAT, root directory (absent on FAT32), file and directory data | General Comments (L114-140) |
| S2 | Sector 0 holds the BPB. Fields: `BS_jmpBoot` 0/3 (forms `EB ?? 90` or `E9 ?? ??`), `BS_OEMName` 3/8, `BPB_BytsPerSec` 11/2, `BPB_SecPerClus` 13/1, `BPB_RsvdSecCnt` 14/2, `BPB_NumFATs` 16/1, `BPB_RootEntCnt` 17/2, `BPB_TotSec16` 19/2, `BPB_Media` 21/1, `BPB_FATSz16` 22/2, `BPB_SecPerTrk` 24/2, `BPB_NumHeads` 26/2, `BPB_HiddSec` 28/4, `BPB_TotSec32` 32/4 (offset/size in bytes). The FAT32 BPB matches the FAT12/16 BPB up to and including `BPB_TotSec32`; they differ from offset 36 | Boot Sector and BPB (L160-255) |
| S3 | `BPB_BytsPerSec` may take only 512, 1024, 2048 or 4096. `BPB_SecPerClus` is a power of two, 1 to 128, and a value giving more than 32 KiB per cluster "should never be used" (some systems allow 64 KiB). `BPB_RsvdSecCnt` must not be 0 (FAT12/16 should be 1, FAT32 typically 32). `BPB_NumFATs` should be 2; any value 1 or more is valid. `BPB_Media` legal values 0xF0, 0xF8 to 0xFF, and the same value goes in the low byte of FAT[0] | same (L180-236) |
| S4 | `BPB_RootEntCnt`: FAT12/16, count of 32-byte root entries, which times 32 should be a multiple of `BPB_BytsPerSec`; FAT32, must be 0. `BPB_TotSec16`: 0 allowed if `BPB_TotSec32` is non-zero; on FAT32 must be 0; `BPB_TotSec32` on FAT32 must be non-zero; on FAT12/16 it is used when the count is at least 0x10000. `BPB_FATSz16` is 0 on FAT32 and `BPB_FATSz32` holds the size | same (L220-255) |
| S5 | FAT12/16 tail from offset 36: `BS_DrvNum` 36/1, `BS_Reserved1` 37/1, `BS_BootSig` 38/1 (0x29: the next three fields exist), `BS_VolID` 39/4, `BS_VolLab` 43/11, `BS_FilSysType` 54/8 (the strings "FAT12   ", "FAT16   " or "FAT     "). **`BS_FilSysType` is informational only and is not how the FAT type is determined** | same (L259-288) |
| S6 | FAT32 tail from offset 36: `BPB_FATSz32` 36/4, `BPB_ExtFlags` 40/2, `BPB_FSVer` 42/2, `BPB_RootClus` 44/4, `BPB_FSInfo` 48/2, `BPB_BkBootSec` 50/2, `BPB_Reserved` 52/12, `BS_DrvNum` 64/1, `BS_Reserved1` 65/1, `BS_BootSig` 66/1, `BS_VolID` 67/4, `BS_VolLab` 71/11, `BS_FilSysType` 82/8 ("FAT32   ", informational) | same (L292-356) |
| S7 | `BPB_ExtFlags`: bits 0-3 zero-based number of the active FAT, valid only if mirroring is disabled; bit 7 clear means the FAT is mirrored into all FATs, set means only the FAT in bits 0-3 is active; other bits reserved. `BPB_FSVer` is 0:0 (high byte major, low minor); a driver must not mount a volume whose version it does not know. `BPB_RootClus` is usually 2, "not required to be 2". `BPB_FSInfo` is usually 1. `BPB_BkBootSec`, if non-zero, is the sector of a boot-record copy, usually 6 | same (L298-335) |
| S8 | `sector[510] == 0x55` and `sector[511] == 0xAA` in sector 0 whatever the sector size | same (L358-360) |
| S9 | If the used total-sector field is at most the disk size, nothing is wrong; if `BPB_TotSec16/32` is **larger** than the disk size the volume is "seriously damaged or malformed" because it extends past the media | same (L362-364) |
| S10 | `RootDirSectors = ((BPB_RootEntCnt * 32) + (BPB_BytsPerSec - 1)) / BPB_BytsPerSec`; `FATSz` is `BPB_FATSz16` if non-zero else `BPB_FATSz32`; `FirstDataSector = BPB_RsvdSecCnt + BPB_NumFATs * FATSz + RootDirSectors`; `FirstSectorofCluster(N) = (N - 2) * BPB_SecPerClus + FirstDataSector`. The first data cluster is cluster 2. (The text writes the field `BPB_ResvdSecCnt` in the formulas and `BPB_RsvdSecCnt` in the table; they are the same field) | FAT Data Structure (L371-390) |
| S11 | **FAT type is determined by the count of clusters and nothing else.** `TotSec` is `BPB_TotSec16` if non-zero else `BPB_TotSec32`; `DataSec = TotSec - (BPB_RsvdSecCnt + BPB_NumFATs * FATSz + RootDirSectors)`; `CountofClusters = DataSec / BPB_SecPerClus` (rounds down). `< 4085` is FAT12, `< 65525` is FAT16, otherwise FAT32. The maximum valid cluster number is `CountofClusters + 1` | FAT Type Determination (L397-443) |
| S12 | FAT16 and FAT32 entry offset: `FATOffset = N * 2` or `N * 4`; `ThisFATSecNum = BPB_RsvdSecCnt + FATOffset / BPB_BytsPerSec`; entry offset is the remainder; the second FAT is `FATSz` sectors later. A FAT16 entry is the 16-bit word; **a FAT32 entry is the 32-bit word masked with 0x0FFFFFFF** (the high 4 bits are reserved, preserved on write, and ignored on read, so 0x10000000, 0xF0000000 and 0 are all "free") | same (L445-483) |
| S13 | FAT12 entry: `FATOffset = N + N / 2` (integer); read the 16-bit word at that offset; even N takes the low 12 bits (`& 0x0FFF`), odd N takes the high 12 bits (`>> 4`). A FAT12 entry can span a sector boundary (offset equal to `BPB_BytsPerSec - 1`); FAT16/32 entries cannot | same (L487-532) |
| S14 | End of chain (EOC): FAT12 `>= 0x0FF8`, FAT16 `>= 0xFFF8`, FAT32 `>= 0x0FFFFFF8`. Microsoft writes 0x0FFF, 0xFFFF, 0x0FFFFFFF; other utilities write other values. The cluster holding the EOC mark is the file's last cluster. Bad-cluster value: 0x0FF7, 0xFFF7, 0x0FFFFFF7; a bad cluster must not be on the free list, and no FAT32 volume should have 0x0FFFFFF7 as an allocatable cluster number. Free is 0. A zero-length file has first cluster 0 | same (L534-556) |
| S15 | FAT[0] holds `BPB_Media` in its low byte and all other bits set (0x0FF8, 0xFFF8, 0x0FFFFFF8 for 0xF8). FAT[1] is set to the EOC mark; on FAT16/32 its top two bits may be dirty-volume flags: FAT16 `ClnShutBitMask 0x8000`, `HrdErrBitMask 0x4000`; FAT32 `0x08000000`, `0x04000000`. Clean-shutdown bit 1 means clean; hard-error bit 1 means no I/O error was seen | same (L558-571) |
| S16 | The FAT may be longer than it needs to be. It stops at the entry for cluster `CountofClusters + 1`; bytes after that in the last FAT sector, and whole extra FAT sectors, must not be assumed to mean anything. The last FAT sector is computed from `CountofClusters + 1`, never from `BPB_FATSz16/32` | same (L573-575) |
| S17 | FSInfo sector (number from `BPB_FSInfo`): `FSI_LeadSig` 0/4 = 0x41615252, `FSI_Reserved1` 4/480, `FSI_StrucSig` 484/4 = 0x61417272, `FSI_Free_Count` 488/4, `FSI_Nxt_Free` 492/4, `FSI_Reserved2` 496/12, `FSI_TrailSig` 508/4 = 0xAA550000. A free count of 0xFFFFFFFF means unknown; any other value "is not necessarily correct" and should be range-checked to at most the cluster count. A next-free of 0xFFFFFFFF means no hint; any other value should be checked to be a valid cluster number | FAT32 FSInfo (L665-696) |
| S18 | FAT16 FAT size is limited to 128 KiB worth of sectors and FAT12 to 6 KiB (as the text states them); the FAT32 boot record is three sectors and a copy of all three, plus the FSInfo copy, sits at `BPB_BkBootSec` | same (L665, L702) |
| S19 | FAT12/16 root directory: fixed location right after the last FAT, size `RootDirSectors`; first sector `BPB_RsvdSecCnt + BPB_NumFATs * BPB_FATSz16`. FAT32 root: a cluster chain from `BPB_RootClus`. On every FAT type the root has no timestamps, no name, and **no `.` or `..` entries**; it is the only directory that may hold a volume-label entry | FAT Directory Structure (L711-715) |
| S20 | 32-byte directory entry: `DIR_Name` 0/11, `DIR_Attr` 11/1, `DIR_NTRes` 12/1, `DIR_CrtTimeTenth` 13/1 (0 to 199), `DIR_CrtTime` 14/2, `DIR_CrtDate` 16/2, `DIR_LstAccDate` 18/2 (a date only), `DIR_FstClusHI` 20/2 (always 0 on FAT12/16), `DIR_WrtTime` 22/2, `DIR_WrtDate` 24/2, `DIR_FstClusLO` 26/2, `DIR_FileSize` 28/4. Attributes: READ_ONLY 0x01, HIDDEN 0x02, SYSTEM 0x04, VOLUME_ID 0x08, DIRECTORY 0x10, ARCHIVE 0x20; `ATTR_LONG_NAME` is the OR of the first four; the top two bits are reserved. The text names the creation-tenths field `DIR_CrtTimeTenth` in the table and `DIR_CrtTimeMil` in one later sentence | same (L717-752, L818) |
| S21 | `DIR_Name[0]`: 0xE5 means the entry is free; 0x00 means free and **no allocated entries follow** (all later first bytes are 0 too); 0x05 means the real first character is 0xE5 (a Kanji lead byte). The name is 8 + 3 bytes, space (0x20) padded, with an implied dot; `DIR_Name[0]` may not be 0x20; lower case is not allowed. Illegal in any byte: values below 0x20 (except the 0x05 case) and 0x22, 0x2A, 0x2B, 0x2C, 0x2E, 0x2F, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x5B, 0x5C, 0x5D, 0x7C | DIR_Name[0] (L755-773) |
| S22 | A directory has `DIR_FileSize` 0 and is sized by following its chain. A non-root directory begins with a `.` entry (name `.` and 10 spaces; first cluster = this directory) and a `..` entry (`..` and 9 spaces; first cluster = the parent, **0 if the parent is the root, even on FAT32**) | FAT Directory Structure (L799-813) |
| S23 | Date word: bits 0-4 day (1 to 31), 5-8 month (1 to 12), 9-15 years since 1980 (0 to 127, so 1980 to 2107). Time word: bits 0-4 two-second count (0 to 29), 5-10 minutes (0 to 59), 11-15 hours (0 to 23); granularity 2 s. Only the write time and date are mandatory; unsupported ones are set to 0 on create and ignored | Date and Time Formats (L816-832) |
| S24 | Long directory entry (32 bytes): `LDIR_Ord` 0/1, `LDIR_Name1` 1/10 (characters 1 to 5), `LDIR_Attr` 11/1 (must be `ATTR_LONG_NAME`), `LDIR_Type` 12/1 (0 for a long-name part; other values are reserved and imply other entry types, so such an entry is tolerated but is not name text), `LDIR_Chksum` 13/1, `LDIR_Name2` 14/12 (characters 6 to 11), `LDIR_FstClusLO` 26/2 (must be 0), `LDIR_Name3` 28/4 (characters 12 to 13). So 13 UTF-16 code units per entry. `ATTR_LONG_NAME_MASK` is the OR of READ_ONLY, HIDDEN, SYSTEM, VOLUME_ID, DIRECTORY and ARCHIVE | FAT Long Directory Entries (L843-882) |
| S25 | A set of long entries immediately precedes, and is contiguous with, its short entry. `LDIR_Ord` of the first member is 1, the last member is `n OR 0x40` (`LAST_LONG_ENTRY`); the ordinals must run 1 to `n OR 0x40`, otherwise the entries are "damaged" and treated as orphans. The set must begin (in file order) with the entry having the 0x40 mask. `LDIR_Ord` is never 0xE5 or 0x00 | Organization and Association (L889-900) |
| S26 | Every long entry carries an 8-bit checksum of the 11-byte short name (an 8-bit rotate right and add over the 11 bytes: `Sum = ((Sum & 1) ? 0x80 : 0) + (Sum >> 1) + byte`, starting from 0). If any entry's checksum disagrees with the short entry's computed one, the long entries are orphans | same (L902-927) |
| S27 | A name that does not fill its last entry is NUL terminated and padded with 0xFFFF; a name that exactly fills n entries (a multiple of 13) has neither | Storage of a Long-Name (L935) |
| S28 | Long names: up to 255 characters, not counting the NUL; total path up to 260 characters including the NUL; stored as UTF-16 code units ("UNICODE ... 16-bit characters"); case preserved; leading and trailing spaces ignored, trailing periods ignored; the characters `+ , ; = [ ]` are allowed in long but not short names. Short names are in the OEM code page of the system that wrote them, possibly double-byte; short path limit 80 including the NUL | Name Limits and Character Sets (L951-973) |
| S29 | Names in a directory are unique across short and long names, searches are case-insensitive (including accented characters), and a character that cannot be mapped is returned as `_` without changing the disk | Name Matching (L978-984) |
| S30 | Checks the text prescribes: an entry is an active long-name part when `(attr & ATTR_LONG_NAME_MASK) == ATTR_LONG_NAME` and the first byte is not 0xE5; otherwise a short entry is a file when `attr & (DIRECTORY | VOLUME_ID) == 0`, a directory when it equals DIRECTORY, a volume label when it equals VOLUME_ID, and **invalid** when both bits are set. Reserved fields must not be treated as errors if non-zero, and must be ignored. A non-zero `LDIR_Type` is not an error. The checksum validates the long entry; the "first cluster" field is currently zero | Validating The Contents of a Directory (L1075-1099) |
| S31 | A file is at most 0xFFFFFFFF bytes; on FAT32 no cluster chain may be built that is longer than 0x100000000 bytes (the last byte of a chain that long belongs to no file). **A directory may not exceed 65,536 * 32 = 2,097,152 bytes** (so at most 65,536 entries) | Other Notes (L1106-1113) |
| S32 | A down-level system may rename only the short name, leaving the long name attached; the checksum is how that is detected. A down-level system may report a long entry as the volume label | Effect on Down Level (L1056-1064) |
| S33 | The text tells formatters what to write (tables of sectors per cluster by disk size; `BPB_FATSz` arithmetic; the 512 MB FAT16/FAT32 default cutover; short-name generation with `~n`). **None of that is reading behaviour** and none of it is built here (read-only) | FAT Volume Initialization (L578-660), Naming Conventions (L989-1050) |
| S34 | The text does not say: what a reader does with a free, bad or out-of-range entry in the middle of a chain, how to detect a cycle, what to do when `DIR_FileSize` and the chain disagree, how a FAT12/16 volume with a non-zero `DIR_FstClusHI` is read, or any bound on directory depth. Those are this crate's policy (`ROADMAP.md` "Hostile-input caps", D-F4) | none |
| S35 | Backup boot sector: `BPB_BkBootSec`, if non-zero, is the sector of a copy of the boot record, "usually 6; no value other than 6 is recommended". The text says a repair utility restores sector 0 from the copy, that the FAT32 boot record is three sectors and a copy of all three lies at that sector, and that **if sector 0 is unreadable, various operating systems are "hard wired" to check for the backup starting at sector 6** (the reason no other value should be used). The copy has the 0xAA55 signature at offsets 510 and 511 like sector 0, and its `BPB_FSInfo` equals sector 0's. The text does not say what sector size to use to find sector 6 when sector 0 is unreadable | FAT32 FSInfo Sector Structure and Backup Boot Sector (L698-704; table L332-335) |
| S36 | What the text makes a requirement or a never-to-be-used value in sector 0 (the strict rules of `fat.open.strict`): `BS_jmpBoot` "has two allowed forms" (`EB ?? 90`, `E9 ?? ??`) (L162-171); a cluster over 32 KiB "should never be used ... do not work properly; do not try to define one" (L191-197); `BPB_Media` "must also be put in the low byte of the FAT[0] entry" (L233-236, L558). **Only recommendations or reserved, so never refused**: `BPB_NumFATs` should be 2, any value of 1 or more valid (L206-210); `BPB_RsvdSecCnt` of FAT12/16 "should never be anything other than 1" while "Microsoft operating systems will properly support any non-zero value" (L199-205); `BPB_RootEntCnt` times 32 "should" be a multiple of `BPB_BytsPerSec` (L222-224); `BPB_BkBootSec` other than 6 "not recommended" (L334); `BPB_Reserved` (L336-338) and `BS_Reserved1` and the reserved `BPB_ExtFlags` bits are "should be 0" for formatters, and the text elsewhere says reserved fields must not be treated as errors (L1075-1076, about directory entries) | Boot Sector and BPB |

None of F1 to F8 or S1 to S36 comes from memory. Where the text and a common belief differ, the text wins: the type string
(S5, S11) and a size field are not authorities.

On 2026-12-13 a second agent read the whole extract before reading this table and compared S1 to S34 and the
constants in `src/` with it: no wrong number or offset; it corrected the operator in S31 and added the meaning of
`LDIR_Type` to S24. It is still not a human check.

## Still unverified or not read

| Item | State |
|---|---|
| The long-name example figure and the FAT-entry diagrams | lost in extraction (`[pic]`); the tables carry every offset, so nothing in `ROADMAP.md` depends on them |
| Exact page and section numbers of `fatgen103` | the `.doc` has none; the page numbers in its contents list are not in the extract. Cite by heading |
| ECMA-107 content | imported, not read here (the claims in the Documents table about it are the importing agent's) |
| UEFI chapter 13 content | downloaded, not read here |
| A real FAT12, FAT16 and FAT32 image | none in the repository; hand-built images from S1 to S31 are the only vectors, so the tests prove the code agrees with this reading, not with real volumes. Only the owner can supply one |
| Month lengths and the Gregorian leap rule used by `time::decode_date` | calendar knowledge, not in `fatgen103` (S23 gives only day 1 to 31); a day beyond the month is reported as invalid, a policy |
| Whether Windows or other drivers accept volumes the text calls invalid (a cluster size over 32 KiB, `BPB_NumFATs` of 1, a non-512 sector size) | the text says some systems do; the reader's policy is D-F5 |

## Real volume check (2026-12-05)

The first non-hand-built bytes: the EFI system partition of a Windows Server 2025 Datacenter evaluation VHDX
(build 26100.1742, Hyper-V Generation 2 disk, kept outside every repository and opened read-only through positioned
reads). The partition was found through the GPT with `diskkit` and read through `vhdkit` by a scratch harness outside
the repository; `tests/common/real.rs` holds the checks and `tests/real_volume.rs` runs them on a raw volume file named
by `FATKIT_REAL_VOLUME` (skipped when unset; `FATKIT_REAL_EXPECT_ESP=1` adds the ESP assertions). Nothing from the
volume is stored here: only counts and facts.

| Fact the real bytes showed | Rows it bears on |
|---|---|
| 209,715,200-byte partition, 512-byte sectors, 1 sector per cluster, **401,408 data clusters**, decided **FAT32** by the cluster-count rule; the boot sector's type string says `FAT32   `, so S5 and S11 agree on a real volume | `fat.kind`, `fat.bpb.common`, `fat.bpb.fat32` |
| The root holds one entry; the root chain starts at the cluster the BPB names | `fat.root` |
| `EFI/Microsoft/Boot` lists 65 entries (files and subdirectories) of which **56 carry long names** assembled with a matching checksum; a locale directory name such as `en-US` decodes | `fat.dir.entry`, `fat.lfn.*`, `fat.dir.name`, `fat.dir.walk` |
| `EFI/Microsoft/Boot/BCD` is 20,480 bytes, its chain holds its size, and its first four bytes are `regf`: the file's first cluster, the chain and the cluster-to-offset arithmetic (S10) are right | `fat.fat.entry`, `fat.chain.*`, `fat.read.file` |
| The whole tree: 188 entries (45 directories, 143 files, depth 5), **no error**, every file's size field fits its chain (0 mismatches, 0 chains longer than needed), all 188 last-write stamps decode | `fat.dir.walk`, `fat.time`, `fat.read.file` |
| `FSInfo` free-cluster hint 333,926 against 333,766 free FAT entries counted: **the hint is stale by 160 on a real volume**, which is why S17 says hints are "not necessarily correct" and why `fat.fsinfo` never trusts them | `fat.fsinfo` |

Mutation check against the real bytes (the harness fails when the code is broken): the long-name slot offset, the
long-name last-entry flag, the cluster-to-offset arithmetic and the FAT32 entry mask were each broken once and the
real-volume checks failed. **One mutation survived, so the real volume does not settle it**: a day-31 date, which stays
settled only by the hand-built vectors. An earlier version of this page also said the high 16 bits of a first cluster
were not exercised because every cluster here is below 65,536. That was wrong: the mutation had changed a doc comment,
not the code, and `BCD` starts at cluster 67,604. On 2026-12-13 the code mutation was run against the volume through
`fatkit-cli cat --partition 1` and `BCD` no longer began with `regf`, so the volume does settle the high word.

Not settled by this volume: FAT12 and FAT16 (no real image), a second FAT copy that disagrees, deleted entries, a
volume with `BPB_FATSz` larger than needed, 4096-byte sectors, and a directory spanning many clusters.

## Volumes made by dosfstools (2026-12-05)

FAT12 and FAT16 had only hand-built vectors, and the real ESP is FAT32 with every cluster below 65,536. So
`tools/make_fixtures.ps1` builds three volumes in a throwaway Linux container with `mkfs.vfat` and `mtools` (dosfstools
4.2, software that is not fatkit and does not share its reading of the format), fills them with synthetic content from
`tools/populate.py`, and has `fsck.vfat` confirm each is consistent. The images are generated, never committed.
`tests/mkfs_fixtures.rs` runs when `FATKIT_FIXTURE_DIR` names the output directory.

| Volume | Made with | What it adds over the hand-built vectors |
|---|---|---|
| `fat12.img` | 1,440 KiB, 1 sector per cluster, 512 root entries; a 200,000-byte first file | 2,829 clusters decided FAT12; 12-bit packing of both parities on a real chain that crosses the FAT sector boundary at cluster 341; a root of more than 256 entries |
| `fat16.img` | 32 MiB, 2 sectors per cluster, 512 root entries | 32,623 clusters decided FAT16; the fixed root region; 16-bit entries |
| `fat32.img` | 40 MiB, 1 sector per cluster, 32 reserved sectors; a 33,792,000-byte first file | 80,628 clusters decided FAT32; later files start above cluster 65,535, so the high word of a first cluster is used; the root as a chain |

All three: 175 or 176 objects (files and directories, a directory spanning several clusters, a fragmented file made by
deleting a file and writing a larger one, 167 long names), serial number and label as `mkfs.vfat -i -n` set them, the
cluster count equal to `fsck.vfat`'s, every file's content equal to the generator's pattern, every file's write time
equal to the one set with `touch` (including 2020-02-29 and 2100-03-01, the latter inside the range S23 gives), and
every file's size agreeing with its chain. Directory times are the container's clock (`mmd` stamps them), so only a
sanity bound is checked.

Mutation check against these volumes: the FAT12 nibble choice and offset, the root and data region offsets, the root
size, the long-name offsets and last-entry flag, the cluster arithmetic and the high word of the first cluster were each
broken once and the test failed. **Survived, so only the hand-built vectors settle them**: the end-of-chain thresholds
(mtools writes 0xFFF, 0xFFFF and 0x0FFFFFFF, which any threshold at or below them accepts) and the leap-year rule at
2100 and 2000. Both are covered by `tests/chain.rs` and `tests/time.rs`.

FAT12 and FAT16 now have an independent implementation's volumes; they still have **no volume written by Windows**.

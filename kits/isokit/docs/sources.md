# isokit sources: the specification spine

Written 2026-12-05 (M0). **Imported** means the text is on disk and was read for this project; **not fetched** means a URL
is recorded and nothing was downloaded. Nothing here quotes a specification at length; `ROADMAP.md` anchors cite clauses
by number. No layout, number or magic comes from memory: a row that needs one waits for its source.

## How the sources were reached

- `primarysource` MCP `iso_docs` and `iso_search` (2026-12-05): ISO 9660 is not in the `iso` catalogue; the only hit for
  "9660" is ISO/IEC 10149:1995 section 3, which cites ISO 9660:1988 as a normative reference. ECMA-119 lives in the
  `ecma` catalogue, which has no MCP tool in this session, so the extraction on disk was read directly.
- `D:\code\iso9660` (the Python reader): `PLAN.md`, `ROADMAP.md` and `docs/sources.md` were read for the source history;
  their facts are repeated here with their dates, not re-measured.
- `D:\reference` and `D:\data\primarysource` were searched by file name for El Torito, Rock Ridge, SUSP and Joliet:
  nothing (2026-12-05, repeating the Python project's search of 2026-11-17 and 2026-11-18).

## ECMA-119, 5th edition, December 2024: imported

- Authority for M1. Ecma's landing page, <https://ecma-international.org/publications-and-standards/standards/ecma-119/>,
  said (per the Python project, read 2026-11-17) that this edition was developed to be technically identical with
  ISO/IEC 9660:2023. The joint ISO/IEC 9660:2023 (IEC publication 82521, CHF 204) is not on disk; its webstore stub has no
  body. The 6th edition (December 2025) is free on the same site and was compared with the 5th at 10.1.5 only (the Python
  project's note). The edition this crate cites is the 5th.
- File: `D:\reference\ecma\119-5.pdf`, 2 230 005 bytes, sha256
  `60c83ce438ac1c367b82ecf60d8e0ac9d54b40843d62c1f19b80700dc4c19389` (recomputed 2026-12-05, equal to the Python
  project's record). Extraction: `D:\reference\ecma\119-5.json`, 88 pages, 254 sections (pypdf 6.12.2, numbered-heading
  segmenter). Section ids below are that extraction's. Tables were flattened by the extractor; the field offsets in
  Table 4 and Table 8 were read as byte positions (BP) and cross-checked against the per-field clauses 9.4.x and 10.1.x.
- Ref form: `ecma:119@5§<clause>`. The PDF and its extraction stay on that volume, not in this repository.

| Clause read | Used by | Note |
|---|---|---|
| 7.1.2, 7.2.1, 7.2.2, 7.3 | `vd.block-size`, `vd.scan`, `sysarea.read` | sector 2 048 or larger; blocks `2^(n+9)` not larger than the sector; system area is sectors 0 to 15; descriptors start at sector 16 |
| 7.4.1 to 7.4.6 | `file.read`, `file.ear-offset`, `file.interleaved` | an extent is consecutive blocks; the extended attribute record comes first, file data after it; interleaved mode is 7.4.3 |
| 7.5.1, 7.6 | `file.multi-extent` | a file is one or more sections, each named by a record of the same directory, in order |
| 7.7.1, 7.7.2 | `vd.scan` | descriptor kinds; one or more primary descriptors, then optional others, ended by one or more terminators |
| 7.8.1.1 to 7.8.1.4, 7.8.2.1 to 7.8.2.3 | `dir.walk` | a directory is one file section; records do not cross a logical sector and the rest of a sector is (00); the first two records are 0x00 (self) and 0x01 (parent); the hierarchy is at most eight levels (primary and supplementary) |
| 7.9.1, 7.9.2, 7.9.4 | `pt.read` | path table record order and the occurrences |
| 8.1 to 8.3 | `vd.both-byte-order` | 8.2.2 LE, 8.2.3 BE, 8.2.4 both (LE then BE, four bytes); 8.3.2 to 8.3.4 the same for 32 bits (eight bytes for both) |
| 8.4.3, 8.4.4, 8.5.1, 8.5.2, 8.6 | `path.lookup`, `vd.text-fields` | separator 1 is (2E), separator 2 is (3B); a file identifier is name, `.`, extension, `;`, version 1 to 32 767; directory identifiers 0x00 and 0x01 |
| 9.1.1 to 9.1.4 | `vd.scan` | Table 1; type 0 boot, 1 primary, 2 supplementary or enhanced, 3 partition, 4 to 254 reserved, 255 terminator; `CD001`; version |
| 9.2 | `vd.boot-record`, `eltorito.catalog` | boot record frame: boot system identifier BP 8 to 39, boot identifier BP 40 to 71, system use BP 72 to 2 048; the text does not define the El Torito catalog |
| 9.3 | `vd.scan` | terminator frame |
| 9.4.1 to 9.4.31 | `vd.pvd`, `vd.datetime` | Table 4 positions; both-byte-order fields; path table locations (L little-endian, M big-endian); the 34-byte root record at BP 157 to 190; Table 5 date and time; file structure version at BP 882 |
| 9.5.1 to 9.5.21 | `vd.supplementary` | **read 2026-12-19**: Table 6 (BP positions, identical to the primary descriptor's except the listed fields), 9.5.2 (type 2), 9.5.3 (version 1 supplementary, 2 enhanced), 9.5.4 (volume flags BP 8: bit 0 set means an unregistered escape sequence; bits 1 to 7 reserved), 9.5.7 (escape sequences BP 89 to 120, without the escape character; the first starts at the first byte; unused bytes `(00)`; all `(00)` means ECMA-6 sets), 9.5.8 to 9.5.13 (path table size and the four locations, the root record), 9.4.31 (file structure version 1 for a supplementary, 2 for an enhanced descriptor), 8.4.4 (character sets of the directory hierarchy follow the descriptor) |
| 10.1.1 to 10.1.14, 10.3 | `dir.record`, `dir.walk`, `path.lookup` | Table 8, flags in Table 10, the padding byte when LEN_FI is even, record order |
| 10.4 | `pt.read` | Table 11 |
| 10.5 | `dir.ear` | extended attribute record (read as a heading only) |
| 11.2, 11.3 | none | levels of interchange; a reader accepts any level |
| 8.5.1 NOTE | `dir.xa` | names CD-ROM XA as reference [3]; not located |
| 15.5.3 ¶20 (Annex C) | `joliet.detect`, `joliet.names` | **read 2026-12-19** from the extraction's section `15.5.3`, which holds Annexes A to C as one text: Annex B.2 (Joliet against this edition: escape sequences `(25 2F 40)`, `(25 2F 43)` or `(25 2F 45)` by UCS-2 level; volume flags bit 0 ZERO; c-characters most significant byte first; separators `(00 2E)` and `(00 3B)`; identifiers up to 128 bytes), and Annex C in full: C.3.1, C.4.1 (Table C.1: level 1 `(25)(2F)(40)`, level 2 `(25)(2F)(43)`, level 3 `(25)(2F)(45)`), C.4.2, C.4.4 (big endian), C.4.5 (code points not allowed), C.4.6 (special identifiers stay the single bytes `(00)` and `(01)`), C.4.7 (Table C.2), C.4.8, C.4.9.2 to C.4.9.5, C.5.3 (how SUSP and Rock Ridge integrate into Joliet is not defined). Annex C calls itself a faithful copy of the Joliet Specification of 1995; the Microsoft document itself was not found and not read |

Local policy that is not in the text, so a caller is not surprised: the logical sector is fixed at 2 048 bytes and a
block above 2 048 is refused (`vd.block-size`); a descriptor scan stops after 64 descriptors; a directory over 16 MiB is
refused (`hostile.caps`); a name lookup compares ASCII case-insensitively and ignores the version.

## The four documents the text only names: not fetched

Dates and sizes are the Python project's observations of 2026-11-17 and 2026-11-18, third-party copies, none fetched by
either project. Fetching is owner decision D2.

| Document | Needed by | Where a copy answered (per the Python project) | State |
|---|---|---|---|
| System Use Sharing Protocol (SUSP), IEEE P1281, version 1.12, 1994 | `rrip.susp` | an Internet Archive mirror of the old Young Minds file, 74 471 bytes (URL not recorded there); `https://standards.ieee.org/standard/1281-1994.html` returned 404; `https://standards.ieee.org/ieee/1281/7166/` is an HTML catalogue page | **fetched 2026-12-05 (below); unread** |
| Rock Ridge Interchange Protocol (RRIP), IEEE P1282, version 1.12, 1994 | `rrip.names`, `rrip.posix`, `rrip.symlink`, `rrip.relocation` | `https://people.freebsd.org/~emaste/rrip112.pdf`, 91 635 bytes; bitsavers, 174 807 bytes (a different file; URL not recorded there); `https://standards.ieee.org/ieee/1282/7167/` is an HTML catalogue page | **fetched 2026-12-05 (below); unread** |
| "El Torito" Bootable CD-ROM Format Specification, Version 1.0, Phoenix Technologies and IBM, 25 January 1995 | `eltorito.catalog`, `eltorito.efi` | 74 514 bytes from bitsavers, a MIT course page and a University of Washington course page (URLs not recorded there); Intel's old copy returned 403 | **fetched 2026-12-05 (below); unread** |
| Joliet Specification: CD-ROM Recording Spec ISO 9660:1988, Extensions for Unicode, Version 1, Microsoft, 1995 | `joliet.detect`, `joliet.names` | Annex C of ECMA-119 5th reproduces it (see the table above); no separate copy found | **Annex C read 2026-12-19; the Microsoft document itself was never found** |

Until a row's document is read, the row stays `[open]` and its stub is ignored. No escape sequence, entry signature,
catalog field offset or platform id is stated anywhere in this repository from memory.

## Fetched 2026-12-05 (owner approved the download in this session; third-party copies, no stated licence)

Kept OUT of this repository and never redistributed: `D:\reference\isokit-sources\` (PDFs, plus `pdftotext -layout` text beside
them). Fetched with `curl` on 2026-12-05. First pages checked to be the named documents; SUSP §4 to §6 and RRIP §3 to §4.3
(but not §4.1.7, sparse files) were read on 2026-12-13 for the `rrip.*` rows; El Torito is `bootkit`'s to read.

| File | URL | Bytes | sha256 | Identified as |
|---|---|---|---|---|
| `eltorito-1.0.pdf` | <https://pdos.csail.mit.edu/6.1810/2004/readings/boot-cdrom.pdf> | 74 514 | `a906b6fa2de740354ab15b4295b57f95caa330c0c7374a2740b388788d7b04be` | "El Torito" Bootable CD-ROM Format Specification, Version 1.0, 25 January 1995 (Phoenix, IBM); 6 pages; size equals the copies the Python project listed |
| `rrip-1.12.pdf` | <https://people.freebsd.org/~emaste/rrip112.pdf> | 91 635 | `4af958809aecc938ae0d4ac51c1afdb6ac4b6c9359b6bb207acae88c58a29ad6` | IEEE P1282 Rock Ridge Interchange Protocol, Draft Standard Version 1.12, adopted 1994-07-08; 29 pages |
| `susp-1.12-p1281.pdf` | <https://discmaster.textfiles.com/file/4674/Amiga-CD%201997%20%235-6.iso/demos&programme/makecd_2.1/doc/development/ieee_p1281.ps/ieee_p1281.pdf> | 61 932 | `5b1c5636f264eb7a71f4af4a1523f322f717b282e06ff78289e753e931e39f8b` | IEEE P1281 System Use Sharing Protocol, Draft Standard Version 1.12, adopted 1994-07-08; 22 pages. A different file from the 74 471-byte Internet Archive copy the Python project listed (that one was not fetched) |

Both IEEE documents state on their cover "Draft Standard Version 1.12, Adopted 1994-07-08". No later or ratified text was located, and whether IEEE ever ratified them was not verified (from memory they were not, and 1.12 is what implementations follow). Where a real ISO disagrees with a draft, the real ISO is evidence and the disagreement is recorded here. The Joliet Specification has
no separate copy: Annex C of ECMA-119 stays its text.

## Update 2026-12-05: what `primarysource` now holds (reported by the vmlinuxkit session, checked against disk)

- ECMA-119 6th edition is imported (`D:\reference\ecma\119-6.json` and `.pdf` exist) and `ecma:119` without an edition now
  resolves to the 6th. This crate cites `ecma:119@5` explicitly; every clause number above was read from the 5th. The two
  editions were compared at 10.1.5 only (the Python project's note), so a clause cited from one is not assumed identical in
  the other.
- SUSP, Rock Ridge, El Torito and CD-ROM XA were **not** added: the only copies are third-party mirrors with no stated
  licence (`D:\code\primarysource\docs\boot-sources.md`, as reported; not re-read here). Joliet is Annex C of ECMA-119, in
  both editions. CD-ROM XA: ECMA-119's reference [3] is reported to be ECMA-130, which was not searched for XA text.
- So ROADMAP D2 stands, with the alternative that `boot-sources.md` names: the owner supplies a copy they hold, or accepts
  Annex C's passing description. No download is made without that word.

## What was observed about real images

Nothing was opened. `../vmlinuxkit/docs/inputs.md` section 5 (read 2026-12-05; not edited) lists Alpine 3.25.0 virt
(68 MB), Debian 13.8 netinst (758 MB, "hybrid ISO 9660"), the Debian amd64 `mini.iso` (64 MB) and others with their
checksum files, and says which of them carry Rock Ridge or El Torito was not read. The real-input rows in `ROADMAP.md`
(R1 to R5) wait on the owner.

## Where real images differ from the drafts (2026-12-13)

The Alpine virt and Debian mini ISOs declare `RRIP_1991A` and record `PX` entries of 36 bytes, without the file serial
number that draft 1.12 §4.1.1 puts in a 44-byte entry. Tiny Core declares `RRIP_1991A` too and records 44. Both
lengths are read. Tiny Core also records an `RR` entry, which draft 1.12 does not define; it is ignored.

## Checked against real images (2026-12-13)

With Rock Ridge names, `isokit` and Windows `tar.exe` (libarchive) agree on all three downloaded ISOs: the same entry
paths (Tiny Core 11, Alpine virt 122, Debian mini 304) and identical bytes for every non-empty file (9, 113, 297). All
three carry the `SP` indicator with a skip of 0. Mode, uid and gid agree with `tar.exe` for every entry. None has a
symbolic link or a relocated directory.

## Read 2026-12-19 for `vd.datetime` and `vd.text-fields`

From `D:\reference\ecma\119-5.json` (the `primarysource` MCP was unavailable; read with a script), by section id: 8.1.2 and
8.1.3 (8-bit unsigned and signed numbers: the 7-byte date fields are unsigned, the offset byte is two's complement),
8.4.1 (the a-characters and d-characters as IRV positions, 57 and 37 of them), 8.4.2 (c-, a1- and d1-characters: not
implemented, they belong to Joliet), 8.4.3.1 and 8.4.3.2 (separators 2E and 3B; filler is 20 in a primary or
supplementary descriptor), 8.4.4 (a/d-characters apply to the primary descriptor), 8.4.5 (characters are left-justified,
filler on the right), Annex A.2 and A.3 (the tables of the two sets, read as the 8.4.1 position lists), 9.4.1 (Table 4
byte positions of every field used), 9.4.6, 9.4.7, 9.4.20 to 9.4.26 (the character set of each field, the 5F file marker
of 9.4.21 to 9.4.23, all filler meaning not identified), 9.4.27.1, 9.4.27.2 (Table 5), 9.4.28 to 9.4.30, 10.1.6 (Table 9).
Clauses 7.1.1, 7.4.2 and 8.4.26 named in the task do not concern dates or identifiers (7.1.1 is the sector address,
7.4.2 is interleaving, there is no 8.4.26) and were not used.

Local policy that is not in the text: a date is checked against the ranges of Table 5 and Table 9 (month 1 to 12, day 1 to
31), not against the length of the month; seventeen NUL bytes, which some writers record for "no date", are not digits and
are a `BadDateTime` error from `DateTime::from_volume_bytes` (the volume still opens, the raw bytes stay in
`PrimaryVolume`); the filler trimmed is the space only; a character outside the set is an error only from
`TextField::validated`.

Checked on the three real images (2026-12-19), with `tar.exe -tvf` for the root record's date: Alpine 2026-12-03 21:13:33
UTC (tar prints Dec 03 13:13, local UTC-8), Debian mini 2026-11-16 18:21:28 UTC (tar prints Nov 16 10:21), Tiny Core
root 2015-10-28 08:39:26 at +1 hour (tar prints Oct 28 2015); the 17-byte creation dates were compared with the raw
descriptor bytes (`tar` does not show them).

## Read 2026-12-19 for `pt.read`, `sysarea.read` and `vd.boot-record` (M3)

From `D:\reference\ecma\119-5.json` (the `primarysource` MCP was unavailable; read with a script, section `text` fields):
7.2.1 (the system area is logical sectors 0 to 15 and its content is not specified), 7.3 (path tables are in the data area,
each identified in a volume descriptor), 7.9.1 to 7.9.4 (records numbered from 1, the first is the root, a directory number
is its record's number; the order of 7.9.2: level, then parent's number, then identifier padded on the right with filler;
7.9.3: type L and type M tables, a group is one or two identical L and one or two identical M; 7.9.4: one group per
hierarchy, named by its descriptor), 8.2.2 to 8.2.4 and 8.3.2 to 8.3.4 (the byte orders), 8.4.3.2 (filler is (20) in a
primary or supplementary hierarchy), 8.6.2 (the root identifier is a single (00)), 9.2.1 to 9.2.7 (Table 2: boot system
identifier BP 8 to 39, boot identifier BP 40 to 71, boot system use BP 72 to 2 048; version 1 is this standard's structure;
the system use content is not specified), 9.4.14 to 9.4.18 (path table size, the four locations, which carry L or M numbers),
10.4.1 to 10.4.7 (Table 11: LEN_DI at BP 1, extended attribute length BP 2, extent BP 3 to 6, parent number BP 7 to 8,
identifier from BP 9, a (00) padding byte only when LEN_DI is odd). 7.9.5 (identical tables across a volume group) was
read and is not built: the source is one volume. Not read: 7.10.

Where the text is silent and this crate chose: a boot record whose version is not 1 is returned, not refused; a path table
over 16 MiB or over 65 535 records (a parent number is 16 bits) is refused; the tree walk behind `check_path_tables` reads at
most 64 MiB of directories; a path table record with `LEN_DI` 0 is refused (10.4.6 wants d-characters or a single (00)
byte).

## Not read

- ISO/IEC 9660:2023 itself, UDF (ECMA-167 is on disk as `D:\reference\ecma\167-3` and is `udfvol`'s), the CD-ROM XA
  specification, and ECMA-119 clauses 10.5 (extended attribute records) and 7.10 beyond their headings.
- Any real ISO. Every M1 test volume is built by `tests/common/mod.rs` from the clauses above.

## Joliet and supplementary descriptors (2026-12-19)

Read from `D:\reference\ecma\119-5.json` with a script outside the repository: sections `9.5.1` to `9.5.21`, `9.4.31`,
`8.4.4`, `7.7.2`, `9.1.2` and `15.5.3` (Annexes A to C; Annex C starts about 7 600 characters into that section's text). Not
confirmed by the text, so not built or only reported:

- The length of an escape sequence after the first (ECMA-35 rules, not read here): only the first sequence of the field is
  compared with Table C.1, so a Joliet sequence recorded after another one is not detected.
- Whether an enhanced descriptor (version 2) can carry Joliet: Annex B.2 says Joliet is identified by the supplementary
  descriptor, so a version 2 descriptor with the same bytes is reported as not Joliet (local policy).
- The volume flags bit 0 is nominally ZERO for Joliet (C.4.2); a descriptor with it set is still reported as Joliet.
- C.4.5 forbids `*`, `:`, `;`, `?` and `\` in a name besides control characters and `/`; a name with them is accepted
  (`;` is separator 2 and must be), and only control characters and `/` are refused, so a name is one safe path component
  (local policy, as for Rock Ridge).
- Whether a Joliet descriptor may differ from the primary in volume space size or block size: Table 6 lists them as
  fields of the descriptor; this reader requires them to be equal, because it checks Joliet extents against the primary's
  bounds (local policy).
- A name may be a UTF-16 surrogate pair (Annex C says UCS-2 only); a pair is decoded, an unpaired surrogate is an error.
- Rock Ridge inside a Joliet tree: C.5.3 leaves it undefined, so no system use field of a Joliet record is read.

Real images (2026-12-19, read only): `alpine-virt-3.25.0-x86_64.iso`, `Core-17.1.iso` and `debian-mini-amd64.iso` each have a
type 2 descriptor at sector 18 (after the primary and the boot record), version 1, volume flags 0, escape sequences
`25 2F 45` (UCS-2 level 3), file structure version 1, and a volume space size equal to the primary's. The Joliet listing
(paths and sizes) equals the Rock Ridge listing of the primary tree on all three (122, 11 and 304 entries), the bytes of every
file (114, 9, 298 files) are the same through both trees, and the paths equal what Windows `tar.exe` (bsdtar 3.8.9, libarchive)
lists with `--options 'iso9660:!rockridge'`, plus its own `.` for the root. No image has level 1 or level 2, or a version 2
descriptor; those are tested on built volumes only (names outside the basic multilingual plane were not looked for).

# Changelog

## Unreleased

Fixed:

- `--recover` on a raw 32-bit image that stores absolute kallsyms addresses (a 32-bit ARM `arch/arm/boot/Image`) searched the
  exports at base 0 with no room for `.bss`, so it found 924 of 10464 on Alpine's armv7 7.3.9 kernel. It now places the image at the table's `_text` and sizes memory to `_end`.
- `PayloadScan` missed an `.lzma` stream whose Properties byte is not `0x5d` or whose dictionary is not a multiple of
  16 MiB, which is what an OpenWrt MIPS kernel carries (lc 1, lp 2, pb 2, 8 MiB). It now also reports a 13-byte header
  of that shape (`signature_len` 5).
- `Ksymtab` reads CRC slots of pointer width (an `unsigned long` up to v4.9; 8 bytes on a 64-bit kernel). Before, the
  search reported `CrcState::Unrecognised` and no CRC on such a kernel.
- `Ksymtab::stray_entries` no longer counts a run of pairs of pointers into the names block whose first word is itself
  a name string (a `.rodata` table of Linux 4.4), which no export can be.
- `Kallsyms::find_with_base` reads a raw image whose `kallsyms_relative_base` word is zero (the s390 5.10 and 6.1
  kernels of Alpine): the caller's base stands in for it. Before, `NoAddresses`.
- `Kallsyms` accepts offsets whose first value is above `relative_base` (below 1 MiB), as a kernel built without
  `KALLSYMS_ALL` has (Debian 4.19 MIPS32 big-endian: 0x400). Before, the table was refused.
- `Ksymtab` keeps an absolute entry whose value is zero in the file (s390 before v7.0) when it lies between entries
  with values; a table neither begins nor ends at one.
- `Ksymtab::from_sections` read a table's CRC arrays at the first one's stride when the second was of the other width
  (4 and 8 bytes a slot); a table whose arrays differ in width is now `Error::Malformed`.

## 0.2.2 (2026-12-19)

Fixed:

- `Ksymtab::search` could leave the longest run out of the reported tables when five or more runs touch and the
  longest is the fifth or later: it followed the chain back four steps from the longest and then forward four tables,
  so the window could end before it. It now steps back at most three, and the longest is always reported.

## 0.2.1 (2026-12-13)

Changes that alter behaviour since 0.2.0:

- The command prints at most the first 256 bytes of a `Linux` build salt note (`salt` in JSON, `build salt` in text);
  `desc_len` still gives the length of the descriptor.

Fixed:

- A small `vmlinux` header in front of a large build salt made the command print six times the file size and use
  gigabytes of memory (1.5 GB of output and 3.5 to 5.5 GB at peak for a 250 MiB file).
- A raw 32-bit image whose `relative_base` is padded to 16 bytes (arm, MIPS and PowerPC up to v4.20) was reported
  with 8-byte pointers when little-endian, so the command searched its exports as a 64-bit image and `rebuild_elf`
  wrote a 64-bit file. Big-endian, it was `Ambiguous`, or for some link addresses reported with wrong 64-bit
  addresses.
- A raw image of a 32-bit kernel, or of a 64-bit one up to v6.19, whose first symbol is not on a page boundary was
  `Ambiguous` because its offsets also read as 32-bit absolute addresses from 0. A 64-bit big-endian image could be
  `Ambiguous` against a 32-bit reading shifted by one entry.
- `rebuild_elf` ignored the base given to `find_with_base` for a table that stores addresses, and put a raw image's
  bytes at `_text` instead.
- `Ksymtab::search` compared what lies beside the tables with every namespace once per candidate, outside its work
  budget: minutes for a large hostile image. The comparison is now one pass.

## 0.2.0 (2026-12-13)

Changes that alter behaviour since 0.1.0:

- A BE8 ARM `zImage` (little-endian magic, big-endian data): `endian` was `Little` and is now `Big`, `be8` is true,
  and `endian_flag_ok` is now read big-endian, so it changes from false to true.
- `identify` returns other kinds: a `zImage` built with the EFI stub (`MZ`) and an EFI zboot image were `Kind::Pe` and
  are now `Kind::ArmZImage` and `Kind::Zboot`; a `zImage` without the stub was `Kind::Unknown`.
- PE machine `0x01c2` is `Arch::Arm` (it was `Arch::Other(0x1c2)`), and ELF machine 258 is `Arch::LoongArch`.
- API: the field of `ImageData::Position` is `offset` (was `address`). It counts from the start of the FIT.
- API: the result structs (`Report`, `ArmZImage`, `ZbootHeader`, `LoongArchHeader`, `LzmaHeader`, `Lz4FrameHeader`,
  `UtsName`, `IkConfig`, `VersionAgreement`, the other headers and records) are `#[non_exhaustive]`: code outside the
  crate can no longer build them with a struct expression or match them without `..`. The structs a caller builds
  (`Payload`) or a format closes (`Reservation`, `GzipTrailer`, `XzStreamHeader`, `XzRange`, `Lz4LegacyBlock`,
  `LinkBase`) are unchanged.
- The command also escapes bidirectional control characters (U+202A to U+202E, U+2066 to U+2069) in file names,
  image strings and its unknown-option message, which echoed the option as given.
- The x86 payload range no longer includes the four size bytes the kernel build appends after every stream but gzip, so
  it is one whole stream; `Payload::size_trailer` reads them and the command prints `size_trailer`.
- A FIT's `data-position` is an offset from the start of the FIT and, as in U-Boot, is used before `data-offset`, which
  is used before `data`. 0.1.0 returned `Error::Unsupported` for it and preferred inline data.
- `Notes` reads no file range twice and stops at `MAX_NOTE_SEGMENTS` segments and `MAX_NOTES` notes (`Notes::truncated`
  says so); a note name over `MAX_NOTE_NAME` is an error. The command marks `notes_truncated`.
- A devicetree property name over `MAX_PROPERTY_NAME` bytes is `Error::Limit`.
- The command writes control characters from images and file names as escapes, prints `null` for x86 and EFI-stub facts
  that are absent, and adds `payload.size_trailer` and `vmlinux.notes_truncated`.
- `PayloadScan` reports header evidence for xz, `.lzma` and LZ4, and leaves a gzip header that does not end within 4 KiB
  undecided. `decompress_into` refuses an `.lzma` stream that states a size above the cap.
- A `bzImage` at rest (`type_of_loader` 0, no boot loader ran) was reported as loaded by LILO; it is now unset
  (`BootLoader::is_unset`, `boot loader: not set`, `null` id and name in JSON).

Added:

- `KernelBase`: the link base and virtual-to-physical delta, from ELF program headers, the x86 setup header or the
  `_text` of a recovered `kallsyms` table, and `DEFAULT_BASES`. Real kernels checked are x86 only.

- The command's `--recover`, `--symbols` and `--exports`: read-only `kallsyms` and `__ksymtab`/`__kcrctab` reports, each
  table with its `method` (`header` or `heuristic`) and evidence, plus `init_uts_ns`, the embedded config's range and
  the version agreement.

- Rebuilding a stripped image as an ELF file with symbols (`rebuild_elf`, `ElfModel`, `nm_symbol`), returned as a
  `Vec<u8>`. A new default feature, `alloc`, gates it: it is the only part that allocates.
- `vmlinux` section headers and `SHT_SYMTAB` (`Sections`, `SymbolTable`).
- ARM `zImage` in `identify`, with the MZ EFI variant, header era and BE8/BE32 byte order; the EFI zboot and LoongArch
  headers; the section table and entry of an arm64 `Image` with an EFI stub.
- M5 slice (2026-12-13): `Ksymtab` reads `__ksymtab` (and `_gpl`, `__kcrctab`, `__kflagstab`) by section name or by a
  search of the loaded bytes, and `find_ksym_strings` lists candidate string tables.
- M4 kallsyms (2026-12-13): `Kallsyms::find` / `find_with_base` recover the symbol table from a stripped `vmlinux` or
  raw image (every layout from before v4.6 to v7.x, both byte orders, 32 and 64-bit) and report the evidence; symbols
  are decoded lazily with no allocation. Checked against `System.map` on a 7.3 x86-64 kernel; older layouts on synthetic
  images only, and their rows stay open.
- M6: `find_uts_name` (`init_uts_ns`), `find_ikconfig` with `IkConfig::text`, `find_xz_streams` (kheaders candidates;
  `XzRanges::budget_exhausted` says when the indexes to checksum passed twice the input) and `version_agreement`.
- FIT hash checking (CRC-32 in the crate, SHA-1 and SHA-256 through a `DigestProvider`).
- Frame headers without decompression: xz Stream Header and Footer (`XzStream`), the `.lzma` header (`LzmaHeader`), the
  LZ4 frame descriptor (`Lz4FrameHeader`) and the LZ4 legacy block chain (`Lz4LegacyBlocks`). bzip2 and lzo are not read.

Fixed:

- An EFI zboot image whose compression type is `zstd` (v6.13 and later) was not recognised as Zstandard.
- A v6.2 or v6.3 zboot image with a non-gzip payload reported `SizeOfHeaders` as the uncompressed size: it now reports
  `SizeOfImage`, and `Payload::size_trailer` is `None`, because those releases append no size.
- `find_xz_streams` could checksum the input hundreds of times over on hostile data.

- `Kallsyms::find` could report every address wrong with the name index verified: a base-relative table whose `_text`
  is not on a page boundary was read as a per-CPU one, and a 32-bit absolute table as place-relative. A per-CPU reading
  now needs a negative entry, the first symbol must be in a loaded segment of an ELF image, and two readings that
  pass alike and differ are `KallsymsError::Ambiguous`.
- No `kallsyms` table was found for v4.5 to v4.20 kernels of arm64 and other architectures whose `.align 8` is 256
  bytes.
- Names over 512 characters and records over 512 tokens were accepted and each cost up to 32767 bytes of unbudgeted
  work; a table of fewer than `MIN_SYMBOLS` (16) symbols was accepted.
- `Ksymtab::search` reported export tables in images that have none: names must now rise strictly and lie in a string
  block with the known names. The search has a work budget (`Error::Limit`).
- `Ksymtab` reported wrong CRCs as found for s390 v5.2 to v5.18 (relative CRCs). Words that point into the image
  on other architectures are `CrcState::Unrecognised`.
- A damaged or partly recognised export table looked complete: `Ksymtab::stray_entries` counts entries left out, and
  the command reports `stray_entries`.
- `find_ksym_strings` read a long unterminated string once per byte; no run now starts inside a string too long to be
  a name.
- `Kallsyms::find` on a 64-bit v4.6 to v6.19 layout with the count first (v6.4 on) and an odd number of symbols read
  `relative_base` 4 bytes early: an ELF image was reported as having no address table, and a raw image got wrong
  addresses.
- Reading a devicetree or FIT was quadratic in the input when many properties shared a long name.
- Many `PT_NOTE` headers over one region made the command print hundreds of megabytes for a small file.
- A banner or `init_uts_ns` with a build version such as `#2-Alpine` lost the SMP and preempt flags and the timestamp.
- The gzip header check of `PayloadScan` could read the rest of the image for every candidate.
- The command panicked on a file name that is not Unicode.
- ELF machine 258 is LoongArch.
- `Ksymtab::from_sections` follows extended section numbering.

## 0.1.0 (2026-12-05)

- M0: sources recorded in `docs/sources.md`, layout facts in `docs/facts-*.md`, `ROADMAP.md` with 95 rows.
- First slice: `identify` for x86 bzImage (setup header, protocol-gated fields, version string, payload location and
  format), arm64 `Image`, ELF `vmlinux`, bare PE/EFI images and compressed wrappers; the `vmlinuxkit` command in `cli/`
  that prints the report as JSON or text (`--json`, `--text`, hand-rolled arguments, exit codes 0/1/2, 256 MiB cap).
- M2: the x86 boot loader id, EFI handover entries, `kernel_info` and the PE section table.
- M3: `PayloadScan`, the gzip member header and CRC-32, the ARM `zImage` inflated size, the decompressor seam with
  validation of its output, and the Zstandard frame header.
- M6 and M4 slice: `Banner` (a version banner split into release, user, host, compiler, linker, UTS version, build
  number, SMP and preempt flags) and `find_banner` / `find_banners` (a bounded search that prefers the final banner over
  the placeholder a kernel links first); `Vmlinux` (program headers, `PT_LOAD` segments, entry, link base) and `Notes`
  (the `PT_NOTE` notes, with the Linux build salt, GNU build-id and Xen PVH notes decoded). The command prints the x86
  loader, EFI handover and `kernel_info`, the PE section names, the RISC-V, devicetree and uImage headers, and for a
  `vmlinux` its link base, segments, notes and banner.
- M7 slice: the arm64 header gains its code words; the RISC-V `Image` header; a no-allocation flattened devicetree
  reader (`Fdt`: header, reservation block, structure walk, node and property lookup, depth cap 64) and a FIT view over
  it (`Fit`: configurations, default kernel, image nodes, inline and external data, declared hashes, without checking
  them); the legacy `uImage` header; the 32-bit ARM `zImage` magic and words. `identify` reports `Kind::RiscvImage`,
  `Kind::Fdt`, `Kind::Fit` and `Kind::UImage`.
- M8 slice: unified kernel images and PE addons (`Uki`, `Addon`): sections, profiles, `os-release` text and SBAT.
- crates.io: `repository`, keywords, categories, an `include` allow-list, `release.yml`, `docs/publishing.md`.

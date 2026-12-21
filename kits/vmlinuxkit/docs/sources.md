# vmlinuxkit sources: the specification spine

Written 2026-12-05 (M0). **In primarysource** means a ref a `primarysource`, `openspecs`, `w3c` or `fido` tool resolves;
**in D:\reference** means the text is on disk but no MCP tool serves it; **web-read** means a public page was read for
this project and nothing local holds it; **kernel source** means a file in the public Linux tree was read at the named
tag to understand a structure (the kernel is GPL: nothing is copied, nothing is wrapped); **not found** means a search of
every corpus found nothing. Nothing here quotes a specification. Layout facts live in `docs/facts-boot.md`,
`docs/facts-kallsyms.md` and `docs/facts-tools.md`, and `ROADMAP.md` anchors cite them by section.

## How the sources were reached

- Catalog search on 2026-12-05 across the `primarysource` tools (rfc, nist, usb, itu, iso, sae, gm, bluetooth), the
  `openspecs`, `w3c` and `fido` servers, and `D:\reference` (elf, sysvabi, dwarf, uefi, tianocore, msdocs, msos, man,
  info, virtio, plan9). Searched: bzImage, zImage, uImage, vmlinux, kallsyms, ksymtab, initramfs, "boot protocol",
  "device tree", U-Boot, systemd-stub, "Unified Kernel Image", "Boot Loader Specification". **Nothing about Linux image
  formats is in any local corpus.** Every format row therefore rests on a web-read page or kernel source recorded here.
- Web pages were read through a summarising fetcher (small model), so a table is "as extracted": re-check a value against
  the page before it becomes a constant. Kernel source files were read with `curl` from raw.githubusercontent.com at
  release tags (git.kernel.org returned 403 and bootlin was unusable). One fetch (arm/head.S, the LoongArch header) was rate
  limited and is listed as unread below.
- The uefi collection is committed locally in `primarysource` (hand-over in the session notes); until the MCP server is
  restarted the text is read from `D:\reference\uefi\index.sqlite`.

## Documents and state

### Container and executable formats

| Document | Used for | State |
|---|---|---|
| System V gABI (14th draft) | vmlinux ELF header, PT_LOAD, PT_NOTE, symtab layout for the rebuild rows | **in D:\reference** `elf\corpus\sections.sqlite` doc `gabi` (4.eheader, 4.sheader, 5.pheader, 5.pheader.note-section). Section ids confirmed, text not read in full |
| x86-64 psABI, i386 psABI | e_machine, relocation types | **in D:\reference** docs `x86-64-psabi` (master 2025-03-12), `i386-psabi` |
| Arm AAELF64 (2026Q3), AAELF32, RISC-V psABI | e_machine, R_AARCH64_RELATIVE for relocatable arm64 | **in D:\reference** `aaelf64` §5.2, §6.1, §5.7.15; `riscv-psabi` §8.8 |
| Linux ELF note contents (Xen PVH, `Linux` build-salt, GNU build-id) | `vmlinux.notes` | **kernel source** `arch/x86/platform/pvh/head.S`, `include/linux/build-salt.h` (v6.12). Build-id generation not read |
| Microsoft PE format | the EFI-stub front door of bzImage, arm64 Image, zImage, UKI | **in D:\reference** `msdocs\extracted\pe-format.json` (listing confirmed; not read for this project). Not in openspecs |
| UEFI 2.11 | PE32+ subset, image types, LoadFile2 initrd | **in D:\reference** `uefi\index.sqlite` `uefi-2.11`: §2.1.1 read; §3.5.1.1, §7.4.1, §13.2.1 located. Section numbers re-resolve through `uefi_read` when the server is restarted |
| UEFI PI 1.10 vol1 | PE32 and TE headers | **in D:\reference** `pi-1.10-vol1` §15.2, located |
| Linux EFI stub, EFI zboot header | `ident.zboot`, `arm64.pe` | **web-read** `docs.kernel.org/admin-guide/efi-stub.html` (7.4.0-rc5). zboot layout **not read**: file(1) reports zboot images for arm64, RISC-V, LoongArch; the header lives in the kernel's EFI libstub (not fetched) |

### Boot-image headers

| Document | Used for | State |
|---|---|---|
| x86 boot protocol, `Documentation/arch/x86/boot.rst` | `x86.*`, `ident.x86` | **web-read** `docs.kernel.org/arch/x86/boot.html` (rendered 7.4.0-rc5): header fields 0x1F1 to 0x268, protocol history 2.00 to 2.15, loadflags, xloadflags, kernel_info. Facts: `facts-boot` §1. The "MZ" stub is **not** in boot.rst; it is in kernel source `arch/x86/boot/header.S` (master, not a tag) |
| arm64 booting, `Documentation/arch/arm64/booting.rst` | `arm64.*` | **web-read** (7.4.0-rc5) and **kernel source** `arch/arm64/kernel/head.S` (v6.12). Facts: `facts-boot` §2, `facts-kallsyms` §6 |
| ARM booting | `arm.zimage.*` | **web-read** `docs.kernel.org/arch/arm/booting.html`: documents the register protocol only; **no zImage header text exists in the documentation**. Header layout from **kernel source** `arch/arm/boot/compressed/head.S` and `efi-header.S` (master). The magic **0x016f2818 is not in the kernel text read**; it comes from U-Boot and u-root via web search (secondary). Unverified |
| RISC-V boot image header | `riscv.*` | **web-read** `docs.kernel.org/arch/riscv/boot-image-header.html` (version 0.2) |
| LoongArch booting | `loongarch.*` | **web-read** `docs.kernel.org/arch/loongarch/booting.html` and `arch/loongarch/include/asm/image.h` (master). **The two disagree** (a magic at offset 56 in the document, 28 bytes of padding in the header); the row is blocked until read at a pinned tag |
| Other architectures (MIPS, PowerPC, s390, SH, SPARC, ARC) | `ident.other-arch` | **not researched**. file(1) reports s390 kernels (facts-tools); vmlinux-to-elf claims MIPS, PowerPC, SPARC, SH, ARC through symbol and prologue inference |
| Legacy U-Boot uImage header | `uimage.*` | **kernel-adjacent web-read** U-Boot `include/image.h` (master): 64-byte big-endian header, magic 0x27051956, os/arch/type/comp codes. No dedicated documentation page was found. Multi-file (IH_TYPE_MULTI) layout **not read** |
| Flattened Devicetree (FDT) | `fdt.*` | **web-read** `devicetree-specification.readthedocs.io` stable, "Flattened Devicetree (DTB) Format", version 17. Not in w3c or any local corpus |
| FIT (Flattened Image Tree) | `fit.*` | **web-read** FitSpec v1.0 (2026-04-11) landing page at `fitspec.osfw.foundation` only. The U-Boot FIT page (`docs.u-boot.org`) is now a stub pointing to FitSpec. **Chapter 5 (format) not read in full** |
| UAPI Group Unified Kernel Image (UAPI.5) | `uki.*` | **web-read** `uapi-group.org/specifications/specs/unified_kernel_image/` ("Version 1.0 Initial Release"). Facts: `facts-boot` §9. The page does not say whether `.linux` holds a PE image |
| UAPI Group Boot Loader Specification | `uki.bls` | **web-read** `uapi-group.org/specifications/specs/boot_loader_specification/`. It names only `.osrel` and `.cmdline` for UKIs |
| systemd-stub(7) | `uki.*` | **web-read** man page version 262: sections, profiles, addons, PCR 11 measurement |

### Compression and checksums

| Document | Used for | State |
|---|---|---|
| gzip, RFC 1952 | gzip member header and trailer, CRC-32 | **in primarysource** `RFC1952` (current). §8 read (CRC-32, polynomial 0xedb88320). §2.3.1 located |
| zlib RFC 1950, DEFLATE RFC 1951 | inflate seam, ikconfig | **in primarysource** `RFC1950`, `RFC1951` (current; RFC 1951 has 2 errata on file, 0 verified). Info read only |
| Zstandard RFC 8878 | zstd frame header | **in primarysource** `RFC8878` (current; obsoletes RFC 8478; updated by RFC 9659; **3 verified errata, run `rfc_errata` before use**) |
| xz file format, LZMA, LZ4 frame and legacy frame | frame headers | **in primarysource** `compfmt` (xz file format and `.lzma`, xz v5.8.5; LZ4 frame and block format, lz4 v1.10.0): see "Frame headers from compfmt" |
| bzip2, LZO | frame headers and signature rows | **not found**: no bzip2 text; for LZO only the kernel's `staging/lzo` note on the raw instruction stream (`kerneldocs`), which says it is not a specification and does not describe the `lzop` file header |
| XPRESS, LZNT1 | none (Windows formats, not used by Linux kernels) | **in primarysource** (openspecs) [MS-XCA] §2.1 to §2.5; outline read only |
| CRC-32 (uImage `ih_hcrc`/`ih_dcrc`, gzip) | `payload.crc32` | **in primarysource** RFC 1952 §8. RFC 3961 §6.1.3 is a Kerberos variant: do not use |
| SHA-1, SHA-256 (FIT hashes) | `fit.hash` | **in primarysource** `fips180-4§6.1`, `§6.2`, `§5.3.3`; MD5 not checked |
| compressed-payload signatures (first bytes) | `payload.sniff` | **kernel source** `lib/decompress.c` (master): tests two bytes only (`1f 8b`/`1f 9e`, `42 5a`, `5d 00`, `fd 37`, `89 4c`, `02 21`, `28 b5`). **kernel script** `scripts/extract-vmlinux` and `extract-ikconfig` (v6.12) try longer signatures (`facts-kallsyms` §5) |

### kallsyms, exported symbols, banner, config

| Document | Used for | State |
|---|---|---|
| `scripts/kallsyms.c`, `kernel/kallsyms.c`, `kernel/kallsyms_internal.h` | `kallsyms.*` | **kernel source** read at v4.5, v6.12 and v7.x; release of every layout change bisected over tags with commits recorded (`facts-kallsyms` §1.4). The v7.4-rc5 `.incbin` side file was read only from a header comment |
| `include/linux/export.h`, `export-internal.h`, `kernel/module/*`, `include/asm-generic/vmlinux.lds.h` | `ksymtab.*` | **kernel source** at v4.5 to v6.12 (`facts-kallsyms` §2). Release that dropped the unused and gpl_future tables is only bounded to v5.12 or earlier |
| `init/version.c`, `init/version-timestamp.c`, `scripts/mkcompile_h` | `meta.banner` | **kernel source** v6.12 (`facts-kallsyms` §3) |
| `kernel/configs.c`, `kernel/kheaders.c`, `scripts/extract-ikconfig` | `meta.ikconfig` | **kernel source** v6.12 (`facts-kallsyms` §4) |
| `arch/x86/kernel/vmlinux.lds.S`, `arch/arm64/include/asm/memory.h`, `arch/arm/kernel/vmlinux.lds.S` | `vmlinux.base` | **kernel source** (`facts-kallsyms` §6). 32-bit x86 relocations not read |
| Module.symvers format | validation oracle for `ksymtab.*` | **not read**; kbuild documentation, in the collection list below |
| `proc_kallsyms(5)`, `proc_kcore(5)` | System.map and `/proc/kallsyms` line format | **in D:\reference** `man\man-pages` 6.20; user-space interface only |

### The public tools (read, not copied)

| Tool | Used for | State |
|---|---|---|
| vmlinux-to-elf (GPL-3.0) | the target capability of M4 to M6 | **web-read** README and file tree only; no source read. Stages, supported architectures (2.6.10 to 6.4 claimed), formats, options: `facts-tools` §1 to §5 |
| file(1) magic for Linux kernels (`Magdir/linux`) | the field list of `ident.report` | **web-read**. Which fields are reported is recorded; no magic text is kept. Licence of the magic files not confirmed (COPYING is BSD-style): do not copy text |

## Re-verification for the first slice (2026-12-05)

The facts behind the rows built in the first slice were re-read from primary text, not from the summarised pages:

- **x86 setup header, `setup_sects`, `kernel_version`, `loadflags`, `xloadflags`, `payload_offset`/`payload_length`**: the
  raw `Documentation/arch/x86/boot.rst` at tag v6.12 (the field table 0x1F1 to 0x268 with the protocol version of each
  field, the `setup_sects` 0-means-4 rule, the `kernel_version` pointer rule and its 15-sector example, the flag bit
  lists, and the payload magic list). All of `facts-boot` §1 that the code uses matches.
- **arm64 header**: the raw `Documentation/arch/arm64/booting.rst` at v6.12 (the 64-byte header, the little-endian rule,
  the flags bits 0 to 3, the image_size 0 / 0x80000 rule). Matches `facts-boot` §2.
- **Compression signatures**: `lib/decompress.c` v6.12 (the two-byte table, including LZO `89 4C`) and
  `scripts/extract-vmlinux` v6.12 (the longer signatures). Match `facts-boot` §10 and `facts-kallsyms` §5.
- **PE front door and machine values**: `D:\reference\msdocs\extracted\pe-format.json` (`e_lfanew` at 0x3C, the `PE`
  signature, and the IMAGE_FILE_MACHINE values 0x14c, 0x8664, 0x1c0, 0x1c4, 0xaa64, 0x5064, 0x6264).
- **ELF header**: `D:\reference\elf` doc `gabi`, sections `4.eheader` and `4.eheader.elf-identification` (e_ident,
  EI_CLASS 4, EI_DATA 5, e_type, e_machine, e_entry, ET_EXEC/ET_DYN) and the `EM_*` values 3, 40, 62, 183, 243 from the
  gABI machine table, the x86-64 psABI, `aaelf64` §5.2 and the RISC-V psABI.
- **A real kernel**: the owner's local WSL2 kernel (an x86-64 bzImage, protocol 2.15, release 6.6.87.2, gzip payload) was
  parsed with a short script and with the crate: `setup_sects` 31 puts the payload at `0x4000 + payload_offset`, where
  the gzip magic is; the gzip stream ends exactly at `payload_offset + payload_length` and inflates to an ELF whose
  banner agrees with the header's version string; `e_lfanew` 0x40, machine 0x8664. This settles the `header.S` comment
  about `setup_sects` ("minus one"): boot.rst is right. Nothing from the file is kept in the repository.

Not verified from primary text: the ARM zImage magic, the LoongArch header, FDT/FIT/uImage details (the rows are not built).
The x86 `type_of_loader` table, `kernel_info` and the EFI stub's PE section table were verified later the same day (next
section).

## Re-verification for `x86.hdr.loader`, `x86.kernel-info` and `x86.pe` (2026-12-05)

Re-read from raw text fetched with curl-equivalent requests from `raw.githubusercontent.com/torvalds/linux/<tag>/...`; the
summarised `facts-boot` text was not used for any constant.

- **`type_of_loader`, `ext_loader_ver`, `ext_loader_type`**: `Documentation/arch/x86/boot.rst` at **v6.12** and **v6.18**
  (the "Assigned boot loader ids" table is byte-identical in both). Offsets 0x210, 0x226 (`ext_loader_ver`, 2.02+) and 0x227
  (`ext_loader_type`, 2.02+); the id is `0xTV` with `T` the high nibble; `T = 0xE` means the id is `ext_loader_type + 0x10`
  (worked example in the page: `0xE4`, `0x05`, `0x23` is `T = 0x15`, `V = 0x234`); the version is
  `(type_of_loader & 0x0f) + (ext_loader_ver << 4)`; `ext_loader_type` is ignored unless `T` is 0xE. The assigned ids are
  0 LILO, 1 Loadlin, 2 bootsect-loader, 3 Syslinux, 4 Etherboot/gPXE/iPXE, 5 ELILO, 7 GRUB, 8 U-Boot, 9 Xen, A Gujin,
  B Qemu, C Arcturus Networks uCbootloader, D kexec-tools, E extended, F special (`0xFF` undefined), 10 reserved,
  11 Minimal Linux Bootloader, 12 OVMF UEFI virtualization stack, 13 barebox. **Id 6 has no entry** (the old facts file
  said "(6 none)", which agrees). Corrections to `facts-boot` 1h: none.
- **`kernel_info`**: `boot.rst` v6.12 and v6.18, "The kernel_info" and "Details of the kernel_info Fields": `header` `LToP`
  (0x506f544c) at 0, `size` at 4 (fixed part including the header, not the variable data), `size_total` at 8,
  `setup_type_max` at 0xC; `kernel_info_offset` at 0x268 (2.15+) is "the offset from the beginning of the kernel image".
  `arch/x86/boot/header.S` v6.12 emits `kernel_info_offset: .long ZO_kernel_info`, an offset inside the protected-mode image,
  the same base as `payload_offset` (`ZO_input_data`). Both bases agree on the real kernel (below). The page's own
  example lays out variable data as a 4-character magic, a `u32` size and the content. The consistency rule this crate
  applies (`12 <= size <= size_total`, the whole structure inside the file) is the crate's, inferred from the two size
  descriptions; the page does not state it. `setup_type_max` is read only when `size >= 16`.
- **EFI handover**: `boot.rst` v6.12, `xloadflags` bits 2 and 3 ("given at `handover_offset`", "given at
  `handover_offset + 0x200`") and "EFI Handover Protocol (deprecated)" ("`hdr->handover_offset` bytes from the beginning of
  `startup_{32,64}`"). `header.S` writes 0 for `handover_offset` without `CONFIG_EFI_HANDOVER_PROTOCOL`; the crate treats 0
  as absent on that basis alone.
- **PE section table of the stub**: `arch/x86/boot/header.S` at **v6.12**, **v6.6** and **v6.18**: `MZ` at 0, `e_lfanew`
  (a `.long pe_header`) at 0x3C, the COFF header with `NumberOfSections` and `SizeOfOptionalHeader = section_table -
  optional_header`, a PE32+ optional header with six data directories, then 40-byte section headers `.setup`, `.compat`
  (only `CONFIG_EFI_MIXED`), `.text`, `.data`, and `.sbat` (only `CONFIG_EFI_SBAT`, present in **v6.18**, absent in v6.12
  and v6.6). `AddressOfEntryPoint` is `setup_size + ZO_efi_pe_entry`; RVA equals file offset for `.text` and `.data`.
  The `.compat` content (version byte 1, size byte 8, `u16` machine 0x14c, `u32` entry point, a 0 sentinel) is defined only
  by `header.S` (v6.12, v6.18). The generic PE layouts (COFF header, standard fields, 40-byte section header, the 96 section
  loader limit, `Magic` 0x10B and 0x20B) are from `D:\reference\msdocs\extracted\pe-format.json` ("COFF File Header",
  "Optional Header Standard Fields", "Section Table (Section Headers)"). The `.sbat` section is only located here; its
  contents are `bootkit`'s to interpret.
- **A real kernel** (the owner's WSL2 bzImage, 6.6.87.2, read in place and never copied): `LToP` is found at the protected-mode
  start plus `kernel_info_offset` with `size` 16, `size_total` 16 and `setup_type_max` 0x80000009; the PE has three
  sections (`.setup`, `.text`, `.data`, no `.compat`, no `.sbat`) with `.text` at RVA = file offset = `setup_size`, and the
  entry point lies inside `.text`; `XLF_EFI_HANDOVER_64` is set and `XLF_EFI_HANDOVER_32` is not. This is one kernel,
  so `x86.real` stays open. Its `type_of_loader` is 0 as built (a loader writes it at boot), which proves nothing about
  the table.

Not read: `arch/x86/boot/tools/build.c` and `bootparam.h` (rate limited on the first attempt; not needed for these rows); how
distributions append `.sbat` to kernels older than v6.18; whether any kernel emits `.compat` entries with a version other
than 1.

## uImage re-verified (2026-12-05)

The legacy header and the code tables behind `ident.uimage`, `uimage.header` and `uimage.codes` were re-read from primary
text, not from the summarised page (`facts-boot` §7 matched on every point below, except where noted):

- **U-Boot `include/image.h` at tag v2025.10** (<https://raw.githubusercontent.com/u-boot/u-boot/v2025.10/include/image.h>,
  tag object 5588691f0bf8, fetched with `curl`): `IH_MAGIC 0x27051956`, `IH_NMLEN 32`, `struct legacy_img_hdr` ("all data in
  network byte order"): `ih_magic`, `ih_hcrc`, `ih_time`, `ih_size`, `ih_load`, `ih_ep`, `ih_dcrc` as seven `uint32_t`
  (offsets 0 to 27), then `ih_os`, `ih_arch`, `ih_type`, `ih_comp` as four `uint8_t` (28 to 31), then `ih_name[32]`: 64
  bytes. The `IH_OS_*` enum counts 0 (`INVALID`) to 29 (`ELF`), `IH_ARCH_*` 0 to 26 (`RISCV`, `ARM64` is 22, no LoongArch),
  `IH_TYPE_*` 0 to 46 (`STM32IMAGE_V2`), `IH_COMP_*` 0 to 6 (`ZSTD`); each enum says new ids are appended and never inserted.
- **The same file on `master`** (fetched the same day) differs only by one more type, `IH_TYPE_AMLIMAGE` = 47, after
  `STM32IMAGE_V2`. The crate names 47 on that evidence (master, not a tag).
- **U-Boot `boot/image.c` at v2025.10**: `image_check_hcrc` copies the header, sets `ih_hcrc` to 0 and takes `crc32` over the
  64 bytes; `image_check_dcrc` takes `crc32` over `ih_size` bytes at the data address. That is the CRC-32 of RFC 1952 §8
  (U-Boot's own `crc32` was not read; that it is the same CRC rests on the synthetic image of `tests/uimage.rs`, whose
  two CRCs were computed with Python's `zlib.crc32`, and on no real `mkimage` output yet: input R6 stays needed).
- The multi-file layout (`IH_TYPE_MULTI`) is described in a comment of the same header (a list of big-endian `uint32` sizes
  ended by 0, then the images aligned to 4 bytes); `uimage.multi` stays open, built from nothing yet.
- **RFC 1952 §2.1, §2.3, §2.3.1, §8** read through `rfc_read` (current, informational): all multi-byte numbers
  little-endian; the 10-byte fixed header, FLG bits 0 to 4 (FTEXT, FHCRC, FEXTRA, FNAME, FCOMMENT), bits 5 to 7 reserved and
  to be refused; the optional parts in the order extra (XLEN, 2 bytes), name, comment, CRC-16; CRC-16 is the low 16 bits of the
  CRC-32 of the header bytes before it; the trailer is CRC-32 then ISIZE (modulo 2^32). The one verified erratum (eid 7517,
  the Apollo subfield ID is `A` `p` in lowercase) is about a subfield this crate does not interpret.

## What the catalog already gives, and what it does not

Covered locally: ELF, PE/COFF, UEFI image rules, gzip/zlib/deflate, zstd, CRC-32, SHA-1/SHA-256. Not covered anywhere
locally: every Linux-specific format above, FDT and FIT, UKI and BLS, and the xz, lzma, bzip2, lz4 and lzo formats.

## ADDITIONAL BODIES OF WORK AND COLLECTIONS NEEDED

Sizes are estimates (no source printed one). All would be fetched by the owner's collection tooling, kept local, and
never redistributed (the kernel sources are GPL and are for reading; the UEFI-style "read only" licence applies to
others). "Blocks" lists the roadmap rows that cannot go from `[open]` to `[ok]` with a verified anchor until it exists.

| Collection | Contents | Size | Blocks |
|---|---|---|---|
| **Kernel documentation** (docs.kernel.org, pinned release) | `arch/x86/boot`, `arch/arm64/booting`, `arch/arm/booting`, `arch/riscv/boot-image-header`, `arch/loongarch/booting`, `admin-guide/efi-stub`, `kbuild/modules` (Module.symvers), `arch/x86/x86_64/mm`, `arch/arm64/memory` | ~300 KB text | `ident.*`, `x86.*`, `arm64.*`, `riscv.*`, `loongarch.*`, `ksymtab.validate-real` |
| **Kernel source pins** (a fixed list of files at pinned tags: v4.19, v5.4, v6.1, v6.4, v6.12, v6.19, v7.0 and the newest) | `arch/x86/boot/header.S`, `arch/arm/boot/compressed/{head,efi-header}.S`, `arch/arm64/kernel/head.S`, EFI libstub zboot header, `lib/decompress*.c`, `scripts/kallsyms.c`, `kernel/kallsyms*.c`, `include/linux/export*.h`, `kernel/module/*`, `vmlinux.lds.h`, `init/version*.c`, `kernel/configs.c`, `scripts/extract-*` | ~2 MB (read only; GPL; local only) | `arm.zimage.magic`, `loongarch.header`, `zboot.*`, every `kallsyms.*` and `ksymtab.*` row |
| **UAPI Group specifications** | Unified Kernel Image (UAPI.5), Boot Loader Specification, plus the `systemd-stub(7)` and `ukify(1)` man pages | ~100 KB | `uki.*` |
| **U-Boot and FitSpec** | `include/image.h` (legacy header and the IH_* codes), the `bootm` doc, FitSpec v1.0 in full (chapters 5 to 7), `mkimage(1)` | ~1 MB | `uimage.*`, `fit.*` |
| **Devicetree Specification** | Flattened Devicetree chapter and the whole stable specification | ~1 MB (PDF) | `fdt.*`, `fit.*` |
| **Compression formats** | xz file format, LZMA specification, bzip2 stream format (no official specification exists; the reference implementation's format description), LZ4 frame format and the legacy frame, LZO (no format document; the reference implementation), Zstandard frame (RFC 8878 is already in primarysource) | ~1 MB | `payload.frame.*`, `payload.sniff-scan`, `meta.ikconfig` inflate seam |
| **Linux ELF notes** | the Xen ELF note definitions, GNU build-id note, `include/linux/elfnote.h` | small | `vmlinux.notes` |

## Re-verification for the M7 slice (2026-12-05)

Re-read from raw primary text with `curl`-style fetches (a script, not a summarising fetcher), then compared with
`facts-boot`. Kernel files are at tag `v6.12` of `torvalds/linux` on `raw.githubusercontent.com`; read to understand, nothing
copied.

- **arm64 header** (`Documentation/arch/arm64/booting.rst`, v6.12, "Image header"): the 64-byte struct (`code0`, `code1`,
  `text_offset` 8, `image_size` 0x10, `flags` 0x18, `res2` to `res4`, `magic` 0x38 = 0x644d5241, `res5` 0x3C "used for PE COFF
  offset"), the little-endian rule from v3.17, the flags bits (0 endianness, 1 to 2 page size 0/4K/16K/64K, 3 placement, 4 to 63
  reserved) and the image_size 0 / 0x80000 rule. Matches `facts-boot` §2 exactly.
- **RISC-V header** (`Documentation/arch/riscv/boot-image-header.rst`, v6.12): `code0`, `code1`, `text_offset` 8, `image_size`
  0x10, `flags` 0x18 (bit 0 only), `version` 0x20 (minor bits 0 to 15, major 16 to 31, current 0.2), `res1` 0x24, `res2` 0x28,
  `magic` 0x30 = 0x5643534952 ("RISCV", deprecated as of 0.2), `magic2` 0x38 = 0x05435352 ("RSC\x05"), `res3` 0x3C (PE offset;
  `code0` is "MZ" with the EFI stub). Matches `facts-boot` §4. Old images carry only `magic`: the reader accepts either.
- **FDT** (Devicetree Specification v0.4, `source/chapter5-flattened-format.rst` in `devicetree-org/devicetree-specification`
  at tag `v0.4`): header of ten big-endian words (`magic` 0xd00dfeed, `totalsize`, `off_dt_struct`, `off_dt_strings`,
  `off_mem_rsvmap`, `version`, `last_comp_version`, `boot_cpuid_phys`, `size_dt_strings`, `size_dt_struct`: offsets 0 to 36, 40
  bytes), version 17 with `last_comp_version` 16, the order header / reservation block / structure block / strings block, the
  8-byte alignment of the reservation block and 4-byte alignment of the structure block, `fdt_reserve_entry` as two u64 ended by
  0/0, and the tokens `FDT_BEGIN_NODE` 1, `FDT_END_NODE` 2, `FDT_PROP` 3 (`len`, `nameoff`, value padded to 4), `FDT_NOP` 4,
  `FDT_END` 9, with names NUL-terminated and padded to 4 and properties before children. Matches `facts-boot` §8a. The spec says
  nothing of versions before 17, so a header with `version` under 17 is refused rather than guessed (the header was shorter).
- **FIT** (U-Boot `doc/usage/fit/source_file_format.rst` at tag `v2024.01`, the last tag that carries the text: from v2025.01 the
  file is a pointer to FitSpec): root `/images` and `/configurations` mandatory; `default` on `/configurations`; per
  configuration `kernel` or `firmware` (control passes to the firmware), `fdt` (a list of unit names), `loadables`; per image
  `description`, `type`, `arch`, `os`, `compression`, `load`, `entry` (size from the root's `#address-cells`; the reader takes
  four or eight bytes as stored), `data` or the external forms `data-offset` (from the 4-byte boundary after the devicetree) and
  `data-position` (an offset from the start of the FIT; see "Review fixes"), `data-size`, and `hash-N` nodes with `algo` and `value`. FitSpec chapter 5 itself
  (`fitspec.osfw.foundation`) was not read, so a FIT that relies on a rule only FitSpec states is outside the checked set.
  Hash checking is `fit.hash`, not built.
- **ARM zImage magic** (`arch/arm/boot/compressed/vmlinux.lds.S`, v6.12): `_magic_sig = ZIMAGE_MAGIC(0x016f2818)`, byte-swapped by
  the macro in a BE8 build; `_magic_start`, `_magic_end` and `_magic_table = _table_start - _start` follow. `head.S` v6.12 puts,
  after `W(b) 1f`, the words `_magic_sig`, `_magic_start`, `_magic_end`, `0x04030201` (endianness flag), `0x45454545` and
  `_magic_table`, with a comment that eight `nop`s fill the first 32 bytes, which makes the magic word offset 0x24. The value is
  now confirmed in the kernel tree (not only in U-Boot and u-root). The `.table` contents in the linker script (a length 6,
  `0x5a534c4b`, the piggy size address, bss size, `TEXT_OFFSET`, `MALLOC_SIZE`, 0) are listed but their meaning is not
  documented in anything read. `efi-header.S` was rate limited (HTTP 429), so the `MZ` variant at 0x3C stays unconfirmed.
- **LoongArch** (`Documentation/arch/loongarch/booting.rst`, v6.12) was read again: the table gives `res1`, `res2`, `res3` and
  `LINUX_PE_MAGIC` at 56 and `pe_header` at 60 without a value for `LINUX_PE_MAGIC`; `asm/image.h` at v6.12 does not exist (404).
  The conflict stays open.

## Payload rows re-verified (2026-12-05)

- **ARM zImage inflated size and appended devicetree** (`arch/arm/boot/compressed/head.S`, tag `v6.12`, fetched with curl from
  `https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/arm/boot/compressed/head.S`, 39017 bytes; also `piggy_data.S`,
  `misc.c`, `Makefile` at the same tag). Read: the macro `get_inflated_image_size` loads the word at `.Linflated_image_size_offset`
  (`.long (input_data_end - 4) - .`) and assembles the value byte by byte, lowest address least significant (`get_unaligned_le32`),
  so the inflated size is the little-endian `u32` in the last four bytes of the compressed stream, `input_data` to
  `input_data_end` (`piggy_data.S` places `input_data_end` right after the `.incbin`). `head.S` then compares the word at `_edata`
  with `OF_DT_MAGIC` (`0xedfe0dd0` as a little-endian word, `0xd00dfeed` in a `__ARMEB__` build: the same bytes `d0 0d fe ed`, the
  big-endian devicetree magic) and, if it matches, reads the tree's size from the word after it (`be32tocpu`). The header words at
  0x28 and 0x2C are `_magic_start` and `_magic_end` (the comments say "absolute load/run zImage address" and "zImage end
  address"), and `vmlinux.lds.S` at the same tag (re-fetched, 3410 bytes) has `_magic_start = ZIMAGE_MAGIC(_start)` and `_magic_end = ZIMAGE_MAGIC(_edata)`, so the tree sits `end - start`
  bytes into the file when the image is linked at `start`. That last step (file offset equals `_edata - _start`) is derived from
  the two sources, not stated by either.
  Not read: how the build appends the size (`size_append` in `scripts/Makefile.lib`; the fetch was rate limited, HTTP 429, and a
  second try was too). The consumer side above is what the row needs. The stream's end is not the file's end (`input_data_end` is
  followed by `.got` and `.data` before `_edata`) and cannot be found without decoding, so `arm_inflated_size` takes the stream
  the caller isolated.
- **Zstandard frame header** (RFC 8878, current, obsoletes RFC 8478, updated by RFC 9659 which was not read). `rfc_errata RFC8878`
  run first: 3 verified errata (EID 6441 Appendix A tables, EID 6442 the repeat-offset example in section 3.1.1.5, EID 7297 the
  literals size ranges in section 3.1.1.3.1.1); none touches section 3.1.1.1. Read: section 3.1.1 (magic `0xFD2FB528`
  little-endian), 3.1.1.1 and its subsections (descriptor bits, Table 4 content size field sizes, Table 5 dictionary id sizes,
  window formula `windowLog = 10 + Exponent`, `windowAdd = (windowBase / 8) * Mantissa`, Table 7 with the 256 offset of the
  two-byte size, the reserved bit that a decoder must check, the unused bit it must not interpret) and 3.1.2 (skippable frames,
  magic `0x184D2A5?`, not parsed). Expected values in the test come from python-zstandard 0.25
  (`zstandard.get_frame_parameters`, which reads the header with libzstd) run over the same header bytes, so the check is against
  an independent implementation; libzstd refuses the RFC's largest window (exponent 31, mantissa 7), so that one value is the RFC's
  own figure, `(1 << 41) + 7 * (1 << 38)`.
- **`payload.sniff-scan`, real leg** (heuristic policy step 2, one kernel): the owner's WSL2 bzImage (6.6.87.2, gzip payload) was
  scanned with `PayloadScan`: 4 candidates. The first, at the header's `payload_offset`, inflates (python `zlib`, gzip wrapper) to an
  ELF; the second is a chance `1f 8b 08` that zlib refuses ("unknown header flags set"), which the scan also marks `header_ok:
  false`; the other two (a `89 4c 5a` and a `5d 00 00 00`, 13.5 MB and 13.9 MB in) are chance matches inside the compressed data and
  carry no header evidence. So a signature alone is a weak signal, and only a decompression to a kernel confirms a candidate.
  One gzip kernel does not close the row (R2, R3).
- **`payload.sniff-scan`, second real leg: zstd** (2026-12-16): the Debian 13 installer kernel, `linux` from `mini.iso` (`isokit-isos/debian-mini-amd64.iso`, SHA-256 `d69ef043...9b1e`, equal to the `./netboot/mini.iso` line of the installer directory's `SHA256SUMS`; the kernel was extracted outside the repository with `tar -xf`, 12171200 bytes). `identify`: x86 bzImage, protocol 2.15, `setup_sects` 39, version string `6.12.117+deb13-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian 6.12.117-1 (2026-11-12)`, payload at 21196, length 11922356, **zstd**, appended size 57646496. `PayloadScan` gives 5 candidates: zstd at 21196 (the header's offset), bzip2 at 1159573 and 3439138 (no header check), zstd at 12032241 and 12032489 (header parses). Python 3.14 `compression.zstd` inflates only the first (57646496 bytes, `\x7fELF`, equal to the appended size); the other four are refused. The frame has no content size (only a window descriptor and a content checksum), so the appended size is the length evidence. The inflated `vmlinux` is stripped (no `.symtab`), 45 sections. No `System.map`, `Module.symvers` or `.config` was available: kallsyms (166932 symbols, count-first, base-relative with per-cpu, the 6.4 to 6.14 generation) and ksymtab (prel32 with namespace, 5091 + 6154 exports, section sizes equal to the entry counts times 12 and the `__kcrctab*` sizes to times 4) were recovered and agree with the file's own tables and banner, which is a cross-check and not ground truth. One zstd kernel is one sample; the row stays open.
## Re-verification for the M8 slice (2026-12-05)

Re-read as raw text with `curl` and a tag-stripping script (not the summarising fetcher), then compared with `facts-boot` §9.
The systemd files are at tag `v258` of `systemd/systemd` on `raw.githubusercontent.com`; read to understand, nothing copied.

- **UAPI.5 Unified Kernel Images** (`https://uapi-group.org/specifications/specs/unified_kernel_image/`, "Version 1.0 Initial
  Release", fetched 2026-12-05): the section list and its canonical order (`.linux`, `.osrel`, `.cmdline`, `.initrd`, `.ucode`,
  `.splash`, `.dtb`, `.dtbauto`, `.efifw`, `.hwids`, `.uname`, `.sbat`, `.pcrsig`, `.pcrpkey`); "only the `.linux` section is
  required"; all singletons "except for the `.dtbauto` and `.efifw` sections"; the Subsystem field 0x0A; PE addons (no `.linux`;
  at least one of `.cmdline`, `.dtb`, `.dtbauto`, `.ucode`, `.initrd`; `.uname` must match exactly when both have one; the
  Machine field should be native; extension `.addon.efi`); `.pcrsig` is the one section not measured; multi-profile UKIs
  (`.profile` separates profiles, the sections before the first form the base profile, profiles are numbered from zero and
  selected by `@0 `, `@1 ` ... prefixing the command line, a profile's sections override same-named base sections, no selector
  means @0, `.profile` holds `ID=` and `TITLE=` in the `.osrel` syntax). The page labels the `.linux` row "ELF kernel" in its
  example and does not say whether the section holds a PE image or a bare kernel, so `uki.recurse` reports what `identify` finds.
- **systemd-stub(7)** (`man/systemd-stub.xml` at `v258`): the same section list with `.dtbauto` and **`.hwids`** (not `.efifw`)
  named as the repeatable ones, which contradicts UAPI.5 on `.hwids` and `.efifw`; the crate counts occurrences and treats all
  three as repeatable. Addons are `*.addon.efi` under `<uki>.efi.extra.d/` and `/loader/addons/`; `.uname` of an addon must match.
  A UKI with no `.profile` is equivalent to one with a single profile @0.
- **`src/boot/pe.c` and `stub.c`** (`v258`): a section is located by exact name, the first match wins within a profile; the bytes
  read are `MIN(SizeOfRawData, VirtualSize)`; the base profile is read first and the selected profile's sections are read into the
  same slots afterwards, so a profile section replaces the base one of the same name; profile N starts at the Nth `.profile`
  in section-table order and ends at the next. The selector is `@`, one or more decimal digits (overflow of `u32` is not a
  selector), then exactly one space (removed) or the end of the string; the first argument of an EFI shell invocation may also be
  `@N`. Addon file names are matched with `endswith_no_case(".addon.efi")`; the stub compares `.uname` bytes exactly.
- **os-release(5)** (`man/os-release.xml` at `v258`): newline-separated shell-compatible assignments, quotes required for special
  characters, shell-style backslash escapes, `#` comment lines, blank lines, no concatenation of quoted strings, and "readers
  should pick the entries later in the file in case of repeats".
- **Boot Loader Specification** (`https://uapi-group.org/specifications/specs/boot_loader_specification/`, fetched 2026-12-05,
  "Type #2 EFI Unified Kernel Images"): a UKI in `/EFI/Linux/`; the `.osrel` section generates the entry, `PRETTY_NAME=` and
  `VERSION_ID=` are used as `title` and `version` of a type #1 entry, `.cmdline` instead of `options`. `.uname` is not mentioned.
- **Not confirmed**: whether real UKIs store NUL terminators in `.cmdline`, `.uname` and `.osrel` (the decoded views trim
  trailing NULs and keep the raw bytes), and that the x86 `kernel_version` string begins with the `uname -r` release; both need
  the real UKI of input R4 (`uki.real`, `uki.recurse` stay open or partly open).
## Banner and ELF notes re-verified (2026-12-05)

Kernel files at tag `v6.12` of `torvalds/linux`, fetched by a script (`urllib`, one file at a time, retried after HTTP 429) and
read in full, not through a summarising fetcher; read to understand, nothing copied.

- **Banner** (`init/version-timestamp.c`): `linux_banner[] = "Linux version " UTS_RELEASE " (" LINUX_COMPILE_BY "@"
  LINUX_COMPILE_HOST ") (" LINUX_COMPILER ") " UTS_VERSION "\n"`, and `init_uts_ns` carries `UTS_SYSNAME`, `UTS_NODENAME`,
  `UTS_RELEASE`, `UTS_VERSION`, `UTS_MACHINE`, `UTS_DOMAINNAME` in that order. `scripts/mkcompile_h`: `LINUX_COMPILE_BY` is
  `whoami` (one backslash doubled) or `KBUILD_BUILD_USER`, `LINUX_COMPILE_HOST` is `uname -n` or `KBUILD_BUILD_HOST`,
  `LINUX_COMPILER` is `"${CC_VERSION}, ${LD_VERSION}"` with the linker's first version line stripped of a trailing
  `(compatible with ...)` and trailing blanks. `init/Makefile`: `UTS_VERSION` is `#` plus the build version, then `SMP`
  (`CONFIG_SMP`), then one of `PREEMPT` (`CONFIG_PREEMPT_BUILD`), `PREEMPT_DYNAMIC`, `PREEMPT_RT` (the last assignment wins),
  then the build timestamp, all passed through `cut -b -64`. So the build number and the timestamp are not always present
  and a long timestamp can be cut. `include/linux/uts.h`: `UTS_SYSNAME` "Linux", `UTS_DOMAINNAME` "(none)".
- **Placeholder banner, observed.** The real 6.6.87.2 WSL2 `vmlinux` holds the banner twice: first with `UTS_VERSION` equal to
  `# SMP PREEMPT_DYNAMIC ` (no number, no timestamp: the `version.c` copy linked before the final link) and later with
  `#1 SMP PREEMPT_DYNAMIC Thu Jun  5 18:30:46 UTC 2025`. The bzImage header string is `<release> (<user>@<host>) <final
  UTS_VERSION>`. A search that takes the first hit reports the placeholder; `find_banner` prefers a hit with a number and a
  timestamp. The `init/version.c` text of `linux_proc_banner` (`%s version %s (...)`) also sits in the image and is not a hit.
- **ELF note layout** (`include/uapi/linux/elf.h`: `Elf32_Nhdr` and `Elf64_Nhdr` are three `Word` fields, `n_namesz`,
  `n_descsz`, `n_type`, both classes; `include/linux/elfnote.h`: the assembler macro writes `.long namesz`, `.long descsz`,
  `.long type`, the name, then `.balign 4`, the descriptor, `.balign 4`, and the C macro aligns name and descriptor to
  `sizeof(Elf_Word)`). gABI (`D:\reference\elf`, `gabi` `5.pheader.note-section`, Figure 5-7) says the words are 8 bytes in a
  64-bit file and pads to 8 or 4 by class; the kernel and the real image use 4. The reader pads to 4, and to 8 when the
  segment's `p_align` is 8. Names are NUL-terminated and counted with the NUL.
- **Notes the kernel writes.** `include/linux/build-salt.h`: `LINUX_ELFNOTE_BUILD_SALT` 0x100, name `Linux`, descriptor
  `.asciz CONFIG_BUILD_SALT`. `arch/x86/platform/pvh/head.S`: `ELFNOTE(Xen, XEN_ELFNOTE_PHYS32_ENTRY, _ASM_PTR (pvh_start_xen -
  __START_KERNEL_map))` (pointer width) and, when relocatable, `ELFNOTE(Xen, XEN_ELFNOTE_PHYS32_RELOC, .long
  CONFIG_PHYSICAL_ALIGN; .long LOAD_PHYSICAL_ADDR; .long KERNEL_IMAGE_SIZE - 1)`. `include/xen/interface/elfnote.h`:
  `XEN_ELFNOTE_PHYS32_ENTRY` 18 and `XEN_ELFNOTE_PHYS32_RELOC` 19 (up to three 32-bit values: alignment, minimum address,
  maximum address). `lib/buildid.c`: `BUILD_ID` 3, note name `GNU`. The real image also has `Linux` type 0x101 (4 zero bytes)
  and Xen notes of types 1, 3 to 10, 13 to 17 that were not read in any source here, so they stay raw.
- **Program headers** (gABI `4.eheader`, `5.pheader`): 32-bit `e_phoff` 28, `e_phentsize` 42, `e_phnum` 44, and `Elf32_Phdr`
  `p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align`; 64-bit `e_phoff` 32, `e_phentsize` 54, `e_phnum`
  56, and `Elf64_Phdr` `p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align`; `PT_LOAD` 1 and `PT_NOTE` 4
  (also `include/uapi/linux/elf.h`); `PF_X` 1, `PF_W` 2, `PF_R` 4 (`5.pheader.segment-permissions`). Observed on the real
  image: four `PT_LOAD` segments, the second-to-last linked at virtual address 0 (the per-CPU segment of an x86-64 SMP
  kernel, consistent with `facts-kallsyms` section 6), which is why the link base is the lowest *executable* load, here
  `0xffffffff81000000` over `0x1000000`.

## `type_of_loader` in a file at rest (2026-12-13)

`Documentation/arch/x86/boot.rst` at **v6.18** (also read at v6.12 and v7.3):
<https://raw.githubusercontent.com/torvalds/linux/v6.18/Documentation/arch/x86/boot.rst>. `type_of_loader` is of type
"write (obligatory)": the boot loader enters it; the id table marks `0x00` as reserved for a loader older than
protocol 2.00. `arch/x86/boot/header.S` at v6.18 and v7.3
(<https://raw.githubusercontent.com/torvalds/linux/v6.18/arch/x86/boot/header.S>) emits the byte as 0, which its
comment calls an ancient boot loader that newer loaders overwrite. So a zero type and zero version in a file say that
no loader wrote the header, and the reader reports the field as unset. Observed: the Alpine 7.3.7, Tiny Core 6.18.35
and WSL2 6.6.87.2 `bzImage` files all hold 0, and the command used to name LILO for each.

## `init_uts_ns`, IKCONFIG and the version strings (2026-12-13)

Read in full with `curl` from `https://raw.githubusercontent.com/torvalds/linux/<tag>/<path>`; to understand, nothing
copied.

| Path | Tags | What it settles |
|---|---|---|
| `include/uapi/linux/utsname.h` | v6.12, v7.3 (identical) | `__NEW_UTS_LEN` 64; `new_utsname` is `sysname`, `nodename`, `release`, `version`, `machine`, `domainname`, each 65 bytes |
| `include/linux/utsname.h` | v6.12 | `struct uts_namespace` begins with `name` (under `__randomize_layout`, so a RANDSTRUCT build can move it) |
| `include/linux/uts.h` | v6.12 | `UTS_SYSNAME` "Linux", `UTS_NODENAME` `CONFIG_DEFAULT_HOSTNAME`, `UTS_DOMAINNAME` "(none)" |
| `init/version-timestamp.c`, `init/version.c` | v6.12, v7.3; `version.c` v5.4, v4.19 | the initialiser of `init_uts_ns`; before the split it is in `version.c` |
| `arch/x86/boot/version.c` | v6.12 | `kernel_version` is `UTS_RELEASE " (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ") " UTS_VERSION` |
| `kernel/configs.c` | v4.19, v5.4, v6.12, v7.3 | from v5.4 on (read), `IKCFG_ST`, the incbin of `config_data.gz` and `IKCFG_ED` are consecutive in `.rodata`; v4.19 builds the same bytes as one C array (`kernel/Makefile`, `MAGIC_START`/`MAGIC_END`) |
| `scripts/kconfig/confdata.c`, `Kconfig` | v6.12 | the heading `#`, `# Automatically generated file; DO NOT EDIT.`, `# Linux/$(ARCH) $(KERNELVERSION) Kernel Configuration` |
| `kernel/kheaders.c`, `kernel/gen_kheaders.sh` | v5.4, v6.12, v7.3 | the archive is `kheaders_data.tar.xz`, placed with no marker; a tar of the headers |

- **The xz container**: <https://raw.githubusercontent.com/tukaani-project/xz/v5.6.2/doc/xz-file-format.txt>, sections
  1.2 (multibyte integers), 2.1.1 (stream header), 2.1.2 (stream footer) and 4 (index).
- **WSL2 ground truth**:
  <https://raw.githubusercontent.com/microsoft/WSL2-Linux-Kernel/linux-msft-wsl-6.6.87.2/arch/x86/configs/config-wsl>.
  Its 6531 `CONFIG` lines equal those inflated from the kernel; its heading still says 6.6.87.1, the kernel's says
  6.6.87.2.
- **Observed**: Alpine 7.3.7 holds two identical complete `struct new_utsname` and two identical banners, the later of
  the names at the `System.map` address of `init_uts_ns`. Tiny Core 6.18.35 and WSL2 hold the placeholder (`# SMP ...`)
  before the final one. The six-byte xz header magic alone occurs once in each of the three `vmlinux` files (no valid
  stream follows it).
- **`meta.ikheaders`, real module** (read 2026-12-19, held outside the repository): the WSL2 6.6.87.2 `kheaders.ko`
  (`/lib/modules/6.6.87.2-microsoft-standard-WSL2/kernel/kernel/`, uncompressed ELF, 4192400 bytes, read through
  `wsl cat`). `find_xz_streams` reports one candidate, offset 273, length 4185332; python `lzma` inflates it (stream end
  reached, no trailing bytes inside the range) to a 32788480-byte tar of 6788 entries, 2739 under `include/linux/`. A module
  is not a kernel image: it shows the archive is a plain xz stream the finder bounds exactly, not that it is found among a
  vmlinux's other data. The row stays open until an image with CONFIG_IKHEADERS=y is read.

## ksymtab re-verified

Read 2026-12-13 with curl from `https://raw.githubusercontent.com/torvalds/linux/<tag>/<path>`; GPL source, read only,
nothing copied.

| Fact | Path | Tags |
|---|---|---|
| Entry is value, name, namespace; prel32 `s32` of target minus field, else pointers; 4-byte alignment for prel32; names and the namespace (possibly `""`) in `__ksymtab_strings` | `include/linux/export-internal.h` | v6.5, v6.12, v7.3 |
| `struct kernel_symbol`: two fields to v5.3, three from v5.4; CRC slot is `.long __crc_<sym>`, or `__crc_<sym> - .` with `CONFIG_MODULE_REL_CRCS` | `include/linux/export.h` | v4.19, v5.3, v5.4 |
| CRC written as a literal `u32` by C code | `include/linux/export-internal.h` (absent at v5.18) | v5.19, v6.0 to v6.3 |
| Relative CRC: the value is at the slot's address plus the slot's value | `kernel/module.c` `resolve_rel_crc`; `scripts/genksyms/genksyms.c` | v4.19, v5.3, v5.4 |
| `MODULE_REL_CRCS` selected by powerpc, s390 (v5.2 on) and um (an earlier reading said powerpc only) | `arch/{powerpc,s390,um}/Kconfig` | v4.19, v5.2, v5.4, v5.18 (no s390 select at v5.1; gone from s390 at v5.19) |
| `__ksymtab`, `__ksymtab_gpl`, `__kcrctab`, `__kcrctab_gpl`, `__ksymtab_strings` in that order with `__start_`/`__stop_` symbols and `SORT` | `include/asm-generic/vmlinux.lds.h` | v4.19, v5.3, v5.4 |
| `__ksymtab`, `__kcrctab`, `__kflagstab`, `__ksymtab_strings`; no `_gpl` tables | `include/asm-generic/vmlinux.lds.h` | v7.3 |
| `SYMBOL_FLAGS` byte per symbol from v7.1 (the `sec` argument is still there at v7.0) | `include/linux/export-internal.h`, `scripts/mod/modpost.c` | v7.0, v7.1, v7.3 |
| `KSYM_FLAG_GPL_ONLY` = `1 << 0` | `include/linux/module_symbol.h` | v7.3 |
| Loader `bsearch` over the names; flag and CRC arrays indexed like the entries | `kernel/module/main.c` `find_exported_symbol_in_section` | v7.3 |

ELF section header and symbol fields: System V gABI (`gabi` `4.eheader`, `4.sheader`, `4.symtab`).

Real inputs, held outside the repository: Alpine `7.3.7-virt` x86-64 `vmlinux` with its `System.map`, and a TinyCore
`6.18.35` i386 `vmlinux` without one. No `Module.symvers`.

## Section headers and symbol table (2026-12-13)

Read through `primarysource` (`elf_read`, System V gABI 14th draft, status draft): `4.eheader` (`e_shoff`, `e_shentsize`,
`e_shnum`, `e_shstrndx` and their escapes through section header 0), `4.sheader` (the `Elf32_Shdr` / `Elf64_Shdr` layouts,
`SHT_SYMTAB` 2, `SHT_STRTAB` 3, `SHT_NOBITS` 8, `SHT_SYMTAB_SHNDX` 18, the reserved indexes), `4.strtab` and `4.symtab`
(`Elf32_Sym` / `Elf64_Sym`, binding, type, visibility). Caps (`MAX_SECTIONS`, `MAX_NAME`) are the crate's own. Checked
outside the repository against an independent script on the real `vmlinux` files of Alpine (x86-64, 49 sections) and
Tiny Core (i386, 29 sections), neither of which has a `.symtab`, and on ELF objects compiled by rustc for
`x86_64-unknown-linux-gnu` and `thumbv7em-none-eabi` for the symbol table.

## ARM zImage re-verified (2026-12-13)

Kernel files read with curl at tags of `torvalds/linux` (`raw.githubusercontent.com`), read to understand, nothing copied.

- `arch/arm/boot/compressed/efi-header.S` at **v6.12** (the earlier fetch got HTTP 429): with `CONFIG_EFI_STUB` the first
  word is `MZ_MAGIC | (0xe225 << 16)`, `.org start + 0x3c` holds `pe_header - start`, and the PE header follows: machine
  `IMAGE_FILE_MACHINE_THUMB` (0x1c2 in `include/linux/pe.h` v6.12), a `PE32` optional header, sections `.text` and `.data`.
- `arch/arm/boot/compressed/head.S` at **v3.16**, **v3.17**, **v4.14** and **v4.15**: v3.16 has the magic, start and end
  words only; v3.17 adds `0x04030201`; v4.15 adds `0x45454545` and `_magic_table`. That is the source of the era split;
  no magic text of file(1) was read.
- `vmlinux.lds.S` v6.12 and v3.17 (`ZIMAGE_MAGIC` swaps under `CONFIG_CPU_ENDIAN_BE8`) and `compressed/Makefile` v6.12
  (`--be8`). **This corrects the M7 note above**: a BE8 build does *not* make the magic read swapped; the macro cancels the
  big-endian data order, so the magic, start, end and table words read little-endian and only the two literal words of
  `head.S` are big-endian. A swapped magic is a BE32 build. That reading of how the linker writes a macro-swapped symbol
  into big-endian data is inferred from the two files, and no BE8 or BE32 zImage was read.

## arm64 EFI header (2026-12-13)

Kernel files at tag **v6.12** (curl, read to understand, nothing copied): `arch/arm64/kernel/head.S` (the first word is
the `efi_signature_nop`, whose low half is `MZ` with `CONFIG_EFI` and a `nop` otherwise; `ARM64_IMAGE_MAGIC` then
`.long .Lpe_header_offset`, which is 0 without EFI) and `arch/arm64/kernel/efi-header.S` (`PE_MAGIC`,
`IMAGE_FILE_MACHINE_ARM64`, a `PE32+` optional header, sections `.text` and `.data`). 0xaa64 and the PE layouts are the
values already used by the x86 and UKI readers.

## FIT hash (2026-12-13)

`boot/image-fit.c`, `common/hash.c` and `lib/crc32.c` of U-Boot at tag **v2025.10** (curl, read to understand, nothing
copied): `fit_image_check_hash` compares the digest's length and bytes with the `value` property; the `crc32` algorithm is
`crc32_wd_buf`, which starts at 0 (the complementing CRC-32 of RFC 1952) and stores the result with `htonl`, so the
property is four big-endian bytes. SHA-1 and SHA-256 (FIPS 180-4) are not implemented here; the caller supplies them. The
`uboot-ignore` property of a hash node is not interpreted.

## zboot and LoongArch headers (2026-12-13)

Kernel files of `torvalds/linux` (curl, read to understand, nothing copied).

- **EFI zboot** (`drivers/firmware/efi/libstub/zboot-header.S` at **v6.1** to **v6.4**, **v6.6**, **v6.12**, **v6.13**,
  **v6.18** and master):
  `MZ_MAGIC` as a `.long`, `"zimg"` at 4, payload offset at 8, payload size at 0xC (`gzdata_size - ZBOOT_SIZE_LEN`), two
  reserved words, the NUL-terminated compression type at 0x18, `LINUX_PE_MAGIC` at 0x38 (from v6.2; v6.1 has only
  padding there) and the PE header offset at 0x3C. `Makefile.zboot` (v6.12): the types are `gzip`, `lz4`, `lzma`,
  `lzo`, `xzkern`, `zstd22`; every format but gzip has the uncompressed size appended as a `le32` that the size field
  leaves out; `zboot.c` (v6.12) reads the allocation size from the last four bytes of the data.
- **`Makefile.zboot` by release** (re-read 2026-12-13 at v6.1, v6.2, v6.3, v6.4, v6.12 and v6.13, with
  `scripts/Makefile.lib` at v6.2 and v6.3). v6.13: the type is `gzip` unless `CONFIG_KERNEL_ZSTD`, when it is `zstd`
  (was `zstd22`; the method is still `zstd22_with_size`, four size bytes). v6.2 and v6.3: `compwithsize` runs the plain
  compressor (no `_with_size`) and appends three `le32` words of the compressed kernel's PE header, `SizeOfHeaders`
  (file offset 148), `SizeOfCode` (92) and `SizeOfImage` (144), for every type including gzip; `zboot-header.S` leaves
  all 12 bytes out of the payload size and `zboot.c` takes the allocation size from the last word. `SizeOfHeaders` is
  the aligned end of the header: `efi-header.S` at v6.3 aligns it to `SEGMENT_ALIGN` (arm64), 0x10000 (LoongArch) or
  0x1000 (RISC-V), so a first word of at most 64 KiB and a multiple of 512 marks this layout.
- **`LINUX_PE_MAGIC`** is 0x818223cd (`include/linux/pe.h`, v6.12), "at offset 0x38 into the MS-DOS header".
- **LoongArch** (`arch/loongarch/kernel/head.S` at **v6.6**, **v6.12**, **v6.18** and master, with
  `Documentation/arch/loongarch/booting.rst` v6.12): `MZ` at 0, entry at 8, size at 0x10, load offset at 0x18,
  `LINUX_PE_MAGIC` at 0x38, PE header offset at 0x3C. **The conflict recorded above is settled**: the
  `struct loongarch_image_header` of `asm/image.h` on master (copyright 2025) does not contradict the document; its
  `padding_2[7]` simply spans 0x20 to 0x3B and so covers the magic.

## kallsyms layouts re-verified at pinned tags (2026-12-13)

Read with curl from `https://raw.githubusercontent.com/torvalds/linux/<tag>/<path>`, to understand only; nothing copied.

| Files | Tags read | What was taken |
|---|---|---|
| `scripts/kallsyms.c` | v4.5, v4.6, v4.19, v4.20, v6.1, v6.2, v6.3, v6.4, v6.10, v6.11, v6.12, v6.14, v6.15, v6.19, v7.0, v7.3 | table order, field widths, alignment (`.align` to v6.1, `.balign` 8 or 4 to v6.19, `.balign 4` from v7.0), length prefix, address encodings, `seqs_of_names` sort key |
| `kernel/kallsyms.c` | the same tags | how each encoding is read back (`kallsyms_sym_address`, `kallsyms_expand_symbol`) |
| `kernel/kallsyms_internal.h` | v7.3 | types: count and markers `unsigned int`, offsets `int` |
| `scripts/link-vmlinux.sh` | v7.0, v7.3 | `--pc-relative` is passed for 64-bit or relocatable kernels |
| `init/main.c` | v6.18 | the message `initcall_blacklist requires CONFIG_KALLSYMS` is in the `#else` of `CONFIG_KALLSYMS` |

Facts the code rests on, beyond `facts-kallsyms` section 1:

- Count and markers are pointer-width before v4.20 (`PTR`) and `u32` from v4.20.
- `relative_base` is the lowest non-absolute address (v4.6 to v6.14, so with per-CPU symbols the first relative entry is
  -1) and the first symbol's address from v6.15 (so the first offset is 0).
- From v7.0 an entry is `_text - . + (address - _text)`, that is the address minus the entry's own address; a
  non-relocatable 32-bit kernel stores the address.
- `seqs_of_names` orders by name, then address, then address-order index. v6.2 and v6.3 compare names cut at the first
  `.` when built with Clang LTO.

Real kernels used (files outside the repository, never committed):

| Kernel | Layout | Ground truth | Result |
|---|---|---|---|
| Alpine 7.3.7-virt x86-64, inflated `vmlinux` | v7.0 on, place-relative | its `System.map` | 163722 symbols equal in type, name and address; 4 `A` symbols of the map excluded (the generator drops them); also equal when its first load segment is read as a raw image with the base given |
| WSL2 6.6.87.2 x86-64, inflated `vmlinux` | v6.4 to v6.14, per-CPU offsets | none; self-consistency only | 186378 symbols, name index verified, `_text` equals the link base, `linux_banner` points at the banner |
| TinyCore 6.18.35 i386, inflated `vmlinux` | built without `CONFIG_KALLSYMS` | negative control | `NoTokenTable`, as for the two compressed `vmlinuz` files |

## Frame headers from compfmt (2026-12-13)

For `payload.frame.xz`, `payload.frame.lzma`, `payload.frame.lz4` and `payload.frame.lz4-legacy`. Read with
`primarysource compfmt read` (the collection postdates the "not found" entries of the M0 search).

- **xz** (`compfmt:xz-file-format@4ff438ec456a`, xz v5.8.5): §1.2 (little-endian), §2 and §2.1 (Stream sizes are multiples
  of four), §2.1.1 (Stream Header: magic, Stream Flags, check ids and sizes, reserved bits, CRC32), §2.1.2 (Stream Footer:
  CRC32 over Backward Size and Flags, `(stored + 1) * 4`, matching flags, `YZ`), §2.2 (Stream Padding), §4.1 (Index
  Indicator 0x00), §6 (CRC32 polynomial 0xEDB88320, the same computation as `payload.crc32`).
- **.lzma** (`compfmt:lzma-file-format@4ff438ec456a`): §1.1 to §1.1.3 (13 bytes; Properties limit and formula, dictionary
  size, all-ones uncompressed size). The reader applies no tool's extra limits (XZ Utils' `lc + lp <= 4` or 256 GiB rule).
- **LZ4** (`compfmt:lz4_Frame_format@ebb370ca83af`, lz4 v1.10.0): §1.4, §1.5 (descriptor), §1.6 (read for context), §1.7
  (skippable magics), §1.8 (legacy frame). `compfmt:lz4_Block_format@ebb370ca83af§1.2`: an empty input is one zero token,
  so a compressed size of zero is refused.
- Test bytes for xz and `.lzma` come from Python's `lzma` module (liblzma); LZ4 frame headers and the two legacy blocks
  from python-lz4 4.4.5 (liblz4 1.9.4). The legacy framing and the dictionary-id descriptor are typed from the text.
- **Not covered:** the LZ4 header checksum is a byte of xxHash-32, which the LZ4 text only links to (no xxHash
  specification is held), so it is not verified. bzip2 has no text. `kerneldocs:staging/lzo` describes the raw LZO1X
  instruction stream, says it is not a specification, and says nothing about the `89 4C 5A` `lzop` header.
  `kerneldocs` has nothing on the LZ4 legacy frame beyond the x86 magic number.
- **Appended size** (read later, see "Review fixes"): the kernel build appends four bytes after every stream but gzip,
  so the payload range the crate hands out leaves them off. No real kernel in one of those formats has been read (R2).

## Review fixes (2026-12-13)

Read as files fetched at pinned tags; none is copied into the crate.

- **FIT external data** (U-Boot v2025.10, `boot/image-fit.c`, `fit_image_get_data`): `data-position` is tried first and is
  an offset from the start of the FIT (`*data = fit + offset`); then `data-offset`, counted from `fdt_totalsize` rounded
  up to 4; then the `data` property. `tools/fit_image.c` writes `data-position` when `mkimage` is given an external offset
  (`-p`), as `external_offset + ` the image's place in the data. The tool's own import step prefers `data-offset` when a
  node has both; the crate follows the boot code.
- **The size after an x86 payload** (kernel v6.12, `arch/x86/boot/compressed/Makefile`, `scripts/Makefile.lib`,
  `arch/x86/boot/compressed/mkpiggy.c`, `arch/x86/boot/header.S`): `vmlinux.bin` is compressed with `bzip2_with_size`,
  `lzma_with_size`, `xzkern_with_size`, `lzo_with_size`, `lz4_with_size` or `zstd22_with_size`, each the compressor's
  output followed by `size_append`, the uncompressed size as a little-endian `u32`; gzip is plain `gzip`. `mkpiggy` takes
  the whole file as `z_input_len` (and its last four bytes as the output length), and `header.S` writes that as
  `payload_length`. So the stream is `payload_length - 4` bytes for every format but gzip.
  `drivers/firmware/efi/libstub/Makefile.zboot` and `zboot-header.S` already subtract the four (`ZBOOT_SIZE_LEN`) from
  the zboot header's payload size.
- **ELF machine 258** is `EM_LOONGARCH` (kernel v6.12, `include/uapi/linux/elf-em.h`).
- **Build version suffixes** (kernel v6.12, `init/Makefile`): `UTS_VERSION` is `#` and `$(or $(KBUILD_BUILD_VERSION),
  $(build-version-auto))` as one word of an `echo`, then the flags and the timestamp, cut at 64 bytes. A packager's
  `KBUILD_BUILD_VERSION` such as `2-Alpine` therefore follows the `#` unchanged.

## Link base constants (2026-12-13)

For `vmlinux.base`. Read with `curl` from raw.githubusercontent.com at release tags; nothing is copied into the crate.

- **x86** (v6.12 and v6.18): `__START_KERNEL_map` is `0xffffffff80000000` on 64-bit (`asm/page_64_types.h`) and
  `__PAGE_OFFSET`, that is `CONFIG_PAGE_OFFSET`, on 32-bit (`asm/page_32_types.h`); `arch/x86/Kconfig` defaults
  `PAGE_OFFSET` to `0xC0000000` (other values with the `VMSPLIT` choices), `PHYSICAL_START` to `0x1000000` and
  `PHYSICAL_ALIGN` to `0x200000`. `__START_KERNEL` is the map plus `LOAD_PHYSICAL_ADDR` (`asm/page_types.h`).
  `arch/x86/boot/header.S` writes `pref_address: .quad LOAD_PHYSICAL_ADDR` and sets `XLF_KERNEL_64` in `xloadflags`
  only under `CONFIG_X86_64`. `arch/x86/kernel/vmlinux.lds.S` places every section `AT(ADDR - LOAD_OFFSET)`, so
  `p_paddr` is the physical address.
- **arm64** (`arch/arm64/include/asm/memory.h`): `KIMAGE_VADDR` is `MODULES_END`. With 48-bit addresses and no KASAN
  the regions below it start at `_PAGE_END(48)`, `0xffff800000000000`: at v5.4, v5.11, v5.15 and v5.16 a 128 MiB BPF
  region and a 128 MiB module region (`0xffff800010000000`); at v5.17, v5.19, v6.0 to v6.4 the module region alone,
  128 MiB (`0xffff800008000000`); at v6.5, v6.6, v6.12 and v6.18 it is 2 GiB (`0xffff800080000000`). Other
  `VA_BITS` values and, before v5.11, KASAN move it. Releases before v5.4 and v5.5 to v5.10 were not read.
- **arm** (v6.12 and v6.18): the text is linked at `KERNEL_OFFSET + TEXT_OFFSET` (`arch/arm/kernel/vmlinux.lds.S`),
  `arch/arm/Kconfig` defaults `PAGE_OFFSET` to `0xC0000000`, and `arch/arm/Makefile` has `textofs-y := 0x00008000`
  with platform overrides.

Real ground truth for the row (kernels outside the repository, ignored test `vmlinux_base_real`):

| Kernel | Routes that agree | Independent record |
|---|---|---|
| Alpine 7.3.7 x86-64 | program headers, `bzImage` setup header, `kallsyms` `_text` of the ELF | `System.map`: `_text` is `0xffffffff81000000`, `startup_64` less `phys_startup_64` is the delta |
| WSL2 6.6.87.2 x86-64 | program headers, setup header, and `_text` searched in the headerless segments | the file's own program headers, absent from the searched bytes |
| Tiny Core 6.18.35 i386 | program headers and setup header (`0xc0100000` over `0x100000`) | the two records of one build; no `System.map` |

No arm64 or arm kernel has been read: those values rest on the sources above and built images alone. A headerless v7.0
image stores no base, and the search says nothing for the Alpine one.

## Not read yet

- Legacy uImage multi-file
  layout (read later in U-Boot `image.h`, not built); FitSpec chapter 5; IKHEADERS detail; build-id note generation (`ld --build-id`); the Xen note types other than 18 and 19; the `Linux` note of type 0x101; 32-bit x86 relocations;
  architectures other than x86, arm, arm64, RISC-V and LoongArch.
- The `PE`/`COFF` text of `pe-format.json` for `.linux` and the other UKI sections (the stub's own `.setup`, `.compat`
  and `.sbat` are read, see above).

## Rebuilt ELF (2026-12-13)

Read through `primarysource` (`elf_read`, System V gABI 14th draft, status draft) before writing `src/rebuild.rs`:
`4.eheader` (header layout, `e_type`, `EM_*`), `4.sheader` (section header layout, types, flags, the all-zero entry 0),
`4.symtab` (entry layouts, `STB_*`, `STT_*`, locals first and `sh_info`, size 0 for unknown) and `5.pheader` (program
header layout, `PT_LOAD` in `p_vaddr` order, `p_offset` congruent to `p_vaddr` modulo `p_align`). The mapping from `nm`
letters to bindings and types is this crate's own. No source of `vmlinux-to-elf` was read.

Real check: Alpine `7.3.7-virt` x86-64 `vmlinux` and its `System.map`, held outside the repository. The rebuilt file was
read by a Python `struct` script, GNU readelf 2.47, llvm-readobj, objdump and nm (163722 symbols). `eu-elflint --gnu-ld`
reports one point, which is true of the input too: `.init.text` is executable inside a segment without `PF_X`.

## Symbol recovery review (2026-12-13)

Read with curl at tags of `torvalds/linux`, to understand only; nothing copied.

| Fact | Path | Tags |
|---|---|---|
| `KALLSYMS_ABSOLUTE_PERCPU`, the per-CPU form of the offsets, is `default X86_64 && SMP` | `init/Kconfig` | v4.6, v4.19, v6.1, v6.14 |
| 64-bit PowerPC is linked at `0xc000000000000000`; 32-bit defaults to `0xc0000000` | `arch/powerpc/Kconfig` | v6.12 |
| `KSYM_NAME_LEN` is still 512 | `scripts/kallsyms.c` | v7.0, v7.3, master |

What the search concludes from these and from the alignment recorded below, when a raw image has two readings: per-CPU
offsets outside little-endian 64-bit, a 32-bit absolute table that starts at address 0, and a 64-bit `relative_base`
with one zero half and twelve or more bytes before the count rank below any other reading. The last two are this
crate's judgement, not a rule of the kernel. Checked on synthetic images; no real 32-bit or big-endian kernel with
`CONFIG_KALLSYMS` has been read.

## kallsyms review fixes (2026-12-13)

Read with curl at tags of `torvalds/linux`, to understand only; nothing copied.

| Fact | Path | Tags |
|---|---|---|
| Table alignment is `.align 8` / `.align 4` to v4.20 and `.balign 8` / `.balign 4` from v5.0 | `scripts/kallsyms.c` | v4.5, v4.6, v4.19, v4.20, v5.0 |
| A symbol of `KSYM_NAME_LEN` characters or more is refused (more than it, at v4.x), and the type letter is added after the check: 128 to v6.0, 512 from v6.1 | `scripts/kallsyms.c` | v4.5, v5.0, v6.0, v6.1, v6.12 |
| `init_uts_ns` is exported (GPL), so are `kfree` and `printk` (`_printk` from v5.15) | `init/version.c`, `mm/slub.c`, `kernel/printk/printk.c` | v4.5, v4.19, v5.15, v6.12, v7.0 |
| `MODULE_REL_CRCS` selections, as in the table under "ksymtab re-verified" | `arch/{powerpc,s390,um}/Kconfig` | v4.19 to v5.19 |

GNU as, "`.align`" (<https://sourceware.org/binutils/docs/as/Align.html>): the operand is a byte count on arc, hppa, x86
ELF, iq2000, m68k, or1k, s390, sparc, tic4x and xtensa, and a number of low-order zero bits on ppc, arm and other
systems. That arm64, MIPS and RISC-V are among the others is inferred (the page does not list them); no v4.x kernel of
any of them has been read.

The export search ties entry names to a string block holding names ending in `printk`, `kfree` and `init_uts_ns`, so a
kernel built without `CONFIG_PRINTK` (not read) would report no tables when searched. Real kernels checked after the
fixes: Alpine 7.3.7 x86-64 (163722 symbols and 10339 exports as before) and Tiny Core 6.18.35 i386 (5170 and 6751
exports as its section headers name); neither reports a stray entry.


## Real kernels found on this machine (2026-12-19)

Searched read-only, nothing downloaded: both WSL distros (`archlinux`, `docker-desktop`: no kernel under `/boot`, only the WSL2 6.6.87.2 modules; the Go tree of `archlinux` has a 474-byte `debug/pe/testdata/vmlinuz-4.15.0-47-generic`, an Ubuntu 4.15 stub header cut short, SHA-256 `8dc48907...dedca`, which reads as a bare `pe` with sections `.setup .reloc .text .bss`), the Android SDK system images, the Docker Desktop resources, `C:\Program Files`, `D:\reference` and the usual `D:\` trees. Copies were made outside the repository in `D:\temp\claude\vmk-found-<n>`. No `System.map`, `Module.symvers` or distribution `.config` sits next to any of them. No arm64, arm, RISC-V, UKI, uImage or FIT kernel was found (the only Android system images installed are x86-64).

- **Android emulator x86-64 kernels** (`%LOCALAPPDATA%\Android\Sdk\system-images\android-34\google_apis_playstore\x86_64\kernel-ranchu`, 17374688 bytes, SHA-256 `b1e5cd84...4df`; and `android-36.1\...\kernel-ranchu`, 22635520 bytes, SHA-256 `8e673c5d...6a5`). Files in the SDK's own layout, not distribution kernels. x86 bzImage, protocol 2.15; version strings `6.1.23-android14-4-00257-g7e35917775b8-ab9964412` and `6.12.38-android16-5-gbb9513914902-ab13996879`; **lz4 legacy-frame payload** at 17120 and 17092, decompressed with `lz4 -d` from the Arch WSL distro (nothing installed) to ELF `vmlinux` files of 46496408 and 53079768 bytes, equal to the four size bytes the build appended (SHA-256 `e74cc5c5...323` and `b1fdc470...ed6`). Both have section headers but no `.symtab`; `CONFIG_IKCONFIG=y`, `MODVERSIONS=y`, `KALLSYMS_ALL=y`, `KERNEL_LZ4=y`, Android clang 17 and 19 (the tables' own `kallsyms_*` names are not in the 6.1 table). `--recover`: kallsyms 162917 symbols (6.1: addresses first, base-relative percpu, no name index) and 202934 (6.12: count first, name index verified); exports 14615 (6353 + 8262) and 19455 (6549 + 12906), prel32 with namespace; uts and banner agree. The 6.1 image has `CONFIG_IKHEADERS=y`: the `meta.ikheaders` row's first kernel image. The 6.1 ramdisk (`ramdisk.img`, an lz4-compressed newc cpio) holds 8 virtio modules built with the kernel, whose `__versions` supply the CRC check of `ksymtab.kcrctab`; the 6.12 ramdisk holds none. `vmlinux_real` fails on both: it expects a Xen note, and these kernels have none.
- **Docker Desktop LinuxKit kernel** (`C:\Program Files\Docker\Docker\resources\docker-desktop.iso`, 748873728 bytes, SHA-256 `2acd05d1...a81a`, equal to the `.sha256` file beside it; member `boot/kernel` extracted with 7-Zip, 18637824 bytes, SHA-256 `603d6d43...649`). x86 bzImage, protocol 2.15, `6.12.76-linuxkit (root@buildkitsandbox) #1 SMP PREEMPT_DYNAMIC Sun Mar  8 14:43:46 UTC 2026`, EFI handover entries, PE sections `.setup .compat .text .data`, gzip payload at 21188 inflating (python `zlib`) to a 56835080-byte ELF (SHA-256 `3c122901...c396`). `CONFIG_KALLSYMS_ALL` is **not set**: kallsyms holds 150789 text symbols (count first, name index verified) and no data symbol, so `linux_banner` and `init_uts_ns` are not in it and `kallsyms_real_self_check` fails on its `expect("linux_banner")` (a limit of that test, not of the search); 10555 of the 11353 exports are kallsyms symbols at the same address and the other 798 are data symbols. `CONFIG_IKCONFIG=y`, `IKHEADERS` not set, gzip kernel. Seven `.ko` of `usr/lib/modules/6.12.76-linuxkit` (vsock family) give 299 CRC records equal to the recovered table.
- What these do not give: a `System.map` or `Module.symvers` (so `kallsyms.system-map` and `ksymtab.real` stay open), an arm64/arm/RISC-V/UKI/uImage/FIT kernel, or an xz or bzip2 payload.

## Real non-x86 kernels (2026-12-19)

Inputs R3 and R5 in part, and the first real kernels of RISC-V and LoongArch. Every file came from the official Alpine
mirror `dl-cdn.alpinelinux.org`, one at a time, into directories under `D:\temp\claude\vmk-arm`, never executed or
mounted and never added to the repository. Nothing was signature-checked (the mirror's `.asc` files were not fetched),
so each hash below is the hash of what arrived. Payloads were inflated with Python `zlib` and `gzip` outside the crate
(the crate carries no decompressor, D2). The ground truth is the `System.map` that Alpine ships beside each kernel.

| Artifact | Source path | Size | SHA-256 (start...end) |
|---|---|---|---|
| aarch64 7.3.9-0-virt `vmlinuz-virt` | `latest-stable/releases/aarch64/netboot/` | 11076096 | `76c75d9e...e85a` |
| aarch64 `System.map-7.3.9-0-virt` (and `config-7.3.9-0-virt`) | same | 4486940 | `c68b9e85...2be8` |
| armv7 7.3.9-0-lts `vmlinuz-lts` | `latest-stable/releases/armv7/netboot/` | 10613248 | `26cead8d...a80b` |
| armv7 `System.map-7.3.9-0-lts` (and config) | same | 4000786 | `fab8fd7b...04b9` |
| riscv64 `linux-lts-7.3.10-r0.apk` (boot files extracted with `tar`) | `v3.25/main/riscv64/` | 60706216 | `2ea8b10a...12bd` |
| riscv64 `boot/vmlinuz-lts` and `boot/System.map-7.3.10-0-lts` | in the apk | 10352536, 4672197 | `872bccf2...0d09`, `5cf362d9...7879` |
| loongarch64 `linux-lts-7.3.10-r0.apk` | `v3.25/main/loongarch64/` | 63950345 | `1cc6974c...24e6` |
| loongarch64 `boot/vmlinuz-lts` and `boot/System.map-7.3.10-0-lts` | in the apk | 9953792, 3327044 | `2574df3a...b2fc`, `779c7258...73fc` |

(A riscv64 `alpine-uboot` tarball, 85741912 bytes, was fetched first in the hope of a kernel and deleted unread: it
holds U-Boot, no kernel.)

What each is, read with `file` 5.47 (Git for Windows) and by the crate:

- **aarch64 `vmlinuz-virt`**: an EFI zboot file, gzip, `LINUX_PE_MAGIC` at 0x38, PE machine 0xaa64; payload offset
  51976 and size 11016929 are exactly one gzip member (7191 bytes of file follow it) that inflates to a 38207488-byte
  arm64 `Image`, equal to the uncompressed size the zboot header claims. `file`: "Linux kernel ARM64 EFI executable
  gzip compressed zboot Image"; the `Image`: "ARM64 boot executable Image, little-endian, 4K pages". The crate
  agrees: `image_size` 38207488 is `_end - _text` of the map, `text_offset` 0, 4K pages, little-endian, PE offset 0x40.
  `CONFIG_RANDOMIZE_BASE` is off and `_text` is `0xffff800080000000`. v7.0 layout: place-relative, 102702 symbols,
  image-relative addresses; with the caller's `_text` all 102702 equal the map; 10012 exports (12-byte prel32 with
  namespace) equal the `__ksymtab_*` entries, names and values.
- **armv7 `vmlinuz-lts`**: an EFI-stub zImage, `file`: "ARM boot executable zImage (kernel >=v4.15)
  (little-endian)". The word at 0x24 is `18 28 6f 01`, little-endian 0x016f2818, **the zImage magic read on a real image**
  (it was previously read only from kernel source and U-Boot); `0x04030201` and `0x45454545` follow at 0x30 and 0x34
  and the table offset at 0x38; `start` is 0 and `end` is 10613248, the file size; `MZ` and `e_lfanew` 0x40 with machine
  0x1c2. One gzip member at 65478 ends 3552 bytes before the end of the file; its last four bytes are the inflated size
  28387872. The inflated kernel has no header and is `Unknown` to `identify`, as designed. `CONFIG_PAGE_OFFSET` is
  `0x80000000`, `_text` is `0x80008000`. It stores **32-bit absolute addresses** (no `KALLSYMS_BASE_RELATIVE`, the
  `Absolute32` encoding): 114036 symbols, all equal to the map (name, type, address), the base found from the table
  equal to `_text`; 10464 exports (12-byte entries of absolute pointers with a namespace) equal the `__ksymtab_*`
  entries once the memory size reaches `.bss` (`_end`), 924 only when it does not.
- **riscv64 `vmlinuz-lts`**: a plain gzip file (`Image.gz`, no zboot: `CONFIG_EFI_ZBOOT` is off) inflating to a
  31775744-byte `Image`, `file`: "RISC-V boot executable Image, little-endian". Header version 0.2, `text_offset`
  0x200000, `image_size` 32329728 equal to `_end - _start` of the map, both `RISCV` and `RSC\x05` magics (the legacy
  and the current one), PE machine 0x5064 at 0x40. `_text` is `0xffffffff80002000` and the image's first byte is
  `_start`, `0xffffffff80000000`, so the table's image-relative `_text` is 0x2000. `CONFIG_KALLSYMS_ALL` is off:
  47662 symbols, all lines of the map, and all 47591 text symbols of `_stext` to `_etext` and the init text among them;
  `_start`, `pe_head_start` and the like (before `_stext`) are not in kallsyms. Exports: 11887 entries of 24 bytes
  (absolute, with namespace) equal the map when the caller gives the base; `CONFIG_MODVERSIONS` is off, so no
  `__kcrctab`.
- **loongarch64 `vmlinuz-lts`**: an EFI zboot, gzip, PE machine 0x6264, `file`: "Linux kernel LoongArch64 EFI
  executable gzip compressed zboot Image". It inflates to a 28180480-byte PE image (`file`: "PE32+ executable for EFI
  (application), LoongArch 64-bit"), whose header words are `MZ`, entry 0xf24000 at 8, size 0x1ae0000 at 0x10, load
  offset 0x200000 at 0x18, **`cd 23 82 81` (`LINUX_PE_MAGIC` 0x818223cd) at 0x38** and the PE offset 0x40 at 0x3C. Size is
  `_end - _text` of the map and the load offset the low bits of `_text` (`0x9000000000200000`). The zboot header carries
  the same magic at the same offset. 78837 symbols equal the map; 9994 exports (24-byte absolute) equal it with the
  caller's base.

Conflicts the first slice recorded: the ARM zImage magic is 0x016f2818 at 0x24 in a real zImage, as the kernel source
read earlier says. The LoongArch `LINUX_PE_MAGIC` is at offset 0x38 (56) in real zboot and Image files, which agrees
with the document (`booting.rst`, `res3`/magic at 56) and with `asm/image.h`; the 28 bytes of padding are the
`padding_2` words from 0x20. Neither is a conflict any longer ("zboot and LoongArch headers" above settled it from
source; this settles it on files).

Not given by these files: an ELF `vmlinux` of any of them (the debug packages were not fetched), a `Module.symvers`
(`MODVERSIONS` is on for aarch64, armv7 and loongarch64, so `__kcrctab` exists; CRCs were found, not compared), a
big-endian image, an appended devicetree, or an older kallsyms generation (all four are the v7.0 layout).

## Real UKI and further payload kernels (2026-12-19)

Each file was fetched once with `curl` from the vendor's own mirror into its own directory under `D:\temp\claude\`, never executed or mounted, and read by the ignored tests only. Nothing was added to the repository. Where the vendor lists a SHA-256 the download was compared with it (Debian `SHA256SUMS` of the installer directory, the OpenWrt directory listing); the Fedora rpm's signature was **not** checked (only its SHA-256 recorded), Rocky and openSUSE have no hash recorded.

- **UKI (R4).** `kernel-uki-virt-6.19.10-300.fc44.x86_64.rpm`, 81401685 bytes, SHA-256 `0b3d093c3bc7...e8f2d`, from `ftp2.osuosl.org/pub/fedora/linux/releases/44/Everything/x86_64/os/Packages/k/` (the official Fedora mirror named in `docs/inputs.md`). The payload is xz cpio (read with a short python script outside the repository). It holds `lib/modules/6.19.10-300.fc44.x86_64/vmlinuz-virt.efi` (78608744 bytes, SHA-256 `e6c5d0104346...`), and also `System.map`, `config` and `symvers.xz` of the same kernel, which are the first `System.map` and `Module.symvers` seen for a distribution kernel in this project (not yet used by `kallsyms.system-map` or `ksymtab.real`). `objdump -h` (Arch WSL binutils) and `objcopy -O binary --only-section` are the ground truth for `uki.real`. Findings: `.sdmagic` holds `#### LoaderInfo: systemd-stub 259.5-1.fc44 ####` and the sections are stored in the order `.text .rodata .data .sbat .sdmagic .reloc .osrel .cmdline .uname .linux .initrd`, so `.linux` is not first; the section bytes carry no NUL terminator (`.uname` is 23 bytes, `.cmdline` 26); `.uname` is `uname -r` of the kernel and the bzImage's `kernel_version` string begins with it and a space; `.linux` is a bare bzImage with its own EFI stub, not a PE wrapper. `.linux` extracted (18479464 bytes, SHA-256 `4b37e4e542a6...`) has protocol 2.15 and a **zstd** payload at 21196 (inflates to an ELF of 75346184 bytes).
- **xz payloads (x86).** Debian installer `netboot/debian-installer/amd64/linux` of bookworm (8222656 bytes, `d8808aa4ca18...`, 6.1.176) and bullseye (7073376, `f5f9438227ff...`, 5.10.223), and bookworm i386 (5707712, `c77cd9c37609...`, 6.1.176 -686); OpenWrt 25.12.6 `targets/x86/64/openwrt-25.12.6-x86-64-generic-kernel.bin` (5706752, `8f70595f3a6e...`, 6.12.112). All protocol 2.15 with an xz stream at the header's offset (21196, 16988, 20628, 17092); `lzma.LZMADecompressor` gives an ELF whose length equals the four bytes the build appended after the stream.
- **xz payload (arm).** Debian `installer-armhf/current/images/netboot/vmlinuz` (6074880 bytes, `1a5b58e752f5...`; an EFI `zImage`, magic `0x016f2818` at 0x24, start 0, end 6074880): xz stream at 60956 to 6070372, 22780772 bytes of flat ARM code (not an ELF), and `d[6070372..6070376]` is 22780772.
- **lzma payload (MIPS).** OpenWrt 25.12.6 `targets/ath79/generic/openwrt-25.12.6-ath79-generic-8dev_carambola2-initramfs-kernel.bin` (6690632 bytes, `8d0bf0c7e3dd...`, equal to the listing): legacy uImage (compression code 3, `MIPS OpenWrt Linux-6.12.112`), `.lzma` stream at 64 with header `6d 00 00 80 00 04 14 4f 01 00 00 00 00` (lc 1, lp 2, pb 2, dictionary 8 MiB, size 21959684); python `lzma` (`FORMAT_ALONE`) gives exactly that many bytes of raw MIPS binary. The scan's `5d 00 00 00` signature missed it; see `lzma_shape` in `src/scan.rs` and the `compfmt` text `lzma-file-format` 1.1.1 and 1.1.2 it follows.
- **gzip payloads.** openSUSE Leap 15.6 `boot/x86_64/loader/linux` (14191584, `5c406a1d8f18...`, 6.4.0-150600.21) and Rocky 9 `images/pxeboot/vmlinuz` (15330120, `d527e7002f40...`, 5.14.0-741.22.1.el9_9): gzip at the header offset (17089, 21185) inflating to ELF files of 59890520 and 66299088 bytes.
- **`file(1)` as a second reader.** file-5.48 in the Arch WSL distro prints the setup header of a bzImage ("setup size 512*N, syssize, protocol, from protected-mode code at offset X Y bytes <FMT> compressed, handover offset"); `x86_real_file_tool` compares it with the crate (see `x86.real` in `ROADMAP.md`). `file` cuts the version string at a limit of its own (5 bytes short on Rocky).
- **Tools on this machine.** `xz` and `bzip2` (Git for Windows), python 3.14 `lzma`, `bz2`, `zlib`, `compression.zstd`; in the Arch WSL distro `xz`, `bzip2`, `lz4`, `zstd`, `objdump`, `objcopy` and `file`. No `lzop` or `ukify` anywhere.
- **Not found.** A kernel whose payload is **bzip2** or **lzo** (only chance matches in the other kernels), an arm64 compressed `Image.gz` or zboot, a second lz4 vendor. Slackware's `huge.s/bzImage` paths I tried returned 404 on two mirrors, so no Slackware kernel was read.
## Ground truth for symbol recovery (2026-12-19)

Six x86-64 kernels of the Alpine Linux distribution, each the same build's `vmlinuz`, `System.map` (package `linux-<flavor>`, `/boot`) and `Module.symvers` (package `linux-<flavor>-dev`, `/usr/src/linux-headers-*`), from the official mirror `dl-cdn.alpinelinux.org`, one file at a time into `D:\temp\claude\vmk-gt\`. Nothing was executed or mounted; `tar` unpacked the packages, and python `zlib` inflated the gzip payload of each `vmlinuz` to a `vmlinux`. None is in the repository.

| Kernel | Branch, package (size of `linux-*` / `-dev`) | Layout |
|---|---|---|
| 4.4.59 | v3.5 `linux-vanilla-4.4.59-r1` (41745199 / 16429790 bytes) | absolute addresses, 8-byte count, `unsigned long` CRC slots |
| 5.15.208 | v3.16 `linux-virt-5.15.208-r0` (27807613 / 20333004) | addresses first, base-relative with percpu base, 4-byte CRC |
| 6.1.175 | v3.18 `linux-virt-6.1.175-r0` (33647185 / 17693249) | the same, with `seqs_of_names` |
| 6.12.122 | v3.22 `linux-virt-6.12.122-r0` (40814126 / 19195864) | count first, percpu base-relative |
| 6.18.68 | v3.23 `linux-virt-6.18.68-r0` (42286902 / 21597613) | count first, base-relative, no percpu |
| 7.3.10 | edge `linux-virt-7.3.10-r0` (44345260 / 22675313) | place-relative, one `__ksymtab`, `__kflagstab` |

The 7.3.7 build held earlier (`System.map` only) is no longer on the mirror; the 7.3.10 package pair replaces it as the v7.x ground truth, and the 7.3.7 numbers in `ROADMAP.md` stay as measured.

Results (ignored tests `kallsyms_system_map`, `kallsyms_real_self_check`, `ksymtab_real_module_symvers`, `ksymtab_real_sections`, `ksymtab_real_agrees_with_kallsyms`; every one passes on all six):

- `Module.symvers` `vmlinux` lines against the recovered exports, name, CRC, GPL flag and namespace, set equality: 6729 (4.4), 8986 (5.15), 9103 (6.1), 9901 (6.12), 10123 (6.18), 10340 (7.3.10), 0 problems each. The stripped-image search and the section-header path return the same tables.
- `System.map` against the recovered (type, name, address) set: 60204 (4.4), 89328 (5.15), 77267 (6.1), 138220 (6.12), 146182 (6.18), 163837 (7.3.10), equal. Also equal when the first load segment is read as a raw image.
- Three differences between a table and a map are the generator's or `mksysmap`'s, each read at a kernel.org tag (git.kernel.org, `plain/` of the file at the tag, read this session):
  - `scripts/kallsyms.c` v4.4.59 and v6.12.122, `make_percpus_absolute`: with `--absolute-percpu` every symbol in `__per_cpu_start..__per_cpu_end` has its type set to `A` (the map keeps nm's `D` or `d`; 241 symbols at 4.4, 333 at 5.15, 342 at 6.1, 350 at 6.12). The 6.18 and 7.3 tables keep nm's letter.
  - `scripts/kallsyms.c` v6.1.175, `is_ignored_symbol`: the tables' own labels (`kallsyms_addresses`, `_offsets`, `_relative_base`, `_num_syms`, `_names`, `_markers`, `_token_table`, `_token_index`, `_seqs_of_names`) are left out of the table by exact name up to v6.3 and are in it at v6.12.122 (the same file at v6.12.122 has no such list).
  - `scripts/mksysmap` v5.15.208: `System.map` drops names beginning `.L` or `L0`, `$a`, `$d`, `$t` and any containing `__crc_`; the table keeps them (1084 `.LC*` at 5.15, 423 at 4.4).
- `include/linux/export.h` v4.4.59 and v4.9.33: `__kcrctab_<sym>` is `static const unsigned long` set to the address of the weak absolute symbol `__crc_<sym>`, so a slot is 8 bytes on x86-64 (the 4.4.59 `__kcrctab` is 30632 bytes for 3829 entries). v4.14.167 writes `.long` (and `.long ... - .` under `CONFIG_MODULE_REL_CRCS`). `docs/facts-kallsyms.md` section 2.4 says a slot is 4 bytes at every version up to v6.4; that is wrong before the change between v4.9.33 and v4.14.167 (tags read; the commit was not looked for). No `config-*` of these six has `CONFIG_MODULE_REL_CRCS`, so the place-relative form has no real kernel here.
- Absolute addresses: only the 4.4.59 kernel carries `kallsyms_addresses`; the 5.15 and later builds all carry `kallsyms_offsets`. No kernel from v4.6 to v6.10 with `CONFIG_KALLSYMS_BASE_RELATIVE` off was found.

Found by this and fixed: the search reported `CrcState::Unrecognised` on the 4.4.59 kernel (it read CRC slots as 4 bytes); and a run of nine pairs of string pointers in its `.rodata` (a workqueue name table, 4 runs, 33 entries) was counted as `stray_entries`. Both have tests (`Crcs::Pointer` in the emitter, `ksymtab_real_*` on 4.4.59).

### Older generations on the Alpine mirror (2026-12-19)

Same method as the section above (official mirror `dl-cdn.alpinelinux.org`, one package at a time into `D:\temp\claude\vmk-g2\`, `tar` and python `zlib` only, nothing executed). Packages (kernel / `-dev`, bytes): v3.9 `linux-virt-4.19.118-r0` x86_64 (18318085 / 17919067), x86 (14815873 / 16740031), aarch64 (16833492 / 16933794); v3.9 `linux-vanilla-4.19.118-r0` armv7 (30044704 / 17124625) and ppc64le (18953289 / 16942705); v3.11 `linux-lts-5.4.143-r0` armv7 (34474252 / 17604012), ppc64le (29036844 / 17541492) and s390x (21551519 / 17216417); v3.16 `linux-lts-5.15.208-r0` ppc64le (34802007 / 19009290); v3.5 `linux-vanilla-4.4.59-r1` x86 (37944465 / 16420814). Alpine v3.9 to v3.11 carry no 5.0 to 5.3 kernel, so v4.19 stands for the 8-byte prel32 span.

Results (ignored tests `real_generation_elf`, `real_generation_raw`, `real_generation_unrelocated` in `tests/real_generations.rs`, and the `ksymtab_real_*` and `kallsyms_system_map` tests): every `Module.symvers` `vmlinux` line equals the recovered export (CRC, GPL flag, namespace, set equality) and every kallsyms table equals its `System.map`, on x86-64, i386, arm64 (raw `Image`), armv7 (raw inflated zImage) and ppc64le 4.19.118, armv7 and ppc64le 5.4.143 and 5.15.208 and i386 4.4.59. Entry layouts: 8-byte prel32 on x86-64, i386 and arm64 4.19; 8-byte absolute on armv7 4.19 and i386 4.4.59, 16-byte on ppc64le 4.19; 12-byte absolute with namespace on armv7 5.4; 24-byte on ppc64le 5.15. CRC slots are 4 bytes everywhere here; the ppc64le 5.15 kernel has `CONFIG_MODULE_REL_CRCS=y` and its slots are place-relative.

Read this session: `init/Kconfig` at v4.6, v4.19, v5.4, v6.1 and v6.9 (`KALLSYMS_BASE_RELATIVE`: `default !IA64 && !(TILE && 64BIT)`, then `default !IA64`, then `default y` at v6.9); `arch/powerpc/Kconfig` v4.19 (`RELOCATABLE` selects `MODULE_REL_CRCS if MODVERSIONS`) and `arch/s390/Kconfig` v5.4 (selects it); `scripts/kallsyms.c` at v4.19.118 (`special_prefixes` holds `__crc_` and `__efistub_`, so an arm64 map has 180 `__efistub_*` lines the table lacks) and v5.15.208 (`ignored_matches` holds `.long_branch.` and `.plt_branch.`, the PowerPC linker stubs); `scripts/link-vmlinux.sh` v4.4.59 (`--absolute-percpu` only under `CONFIG_X86_64`); `scripts/mksysmap` at v4.4.59, v4.9.33, v4.14.167 and v4.19.118 (`\( .L\)`, an unescaped dot, so a name with `L` second is dropped too, `LLess_than_1` on i386 4.4.59) against v5.4.143 (`\( \.L\)`) and v5.15.208 (adds `L0`).

Test bugs found and fixed: `kallsyms_system_map` applied the per-CPU type-`A` rewrite to any absolute table (now x86-64 only), did not know the PowerPC stubs, and `dropped_by_mksysmap` did not know the old unescaped pattern. No crate bug was found on these kernels.

Not readable: s390x 5.4.143 (big-endian, `RELOCATABLE=y`, `MODULE_REL_CRCS=y`). The inflated image keeps 0 in `kallsyms_relative_base` (the `.rela.dyn` entry at `__rela_dyn_start` 0xc20330 is `R_390_64`, addend 0), so `Kallsyms::find` returns `NoAddresses { symbols: 60375 }` with or without the caller's base; `Ksymtab::search` on the same bytes returns 174 of the 7042 exports of its `Module.symvers` (the entries whose pointers the linker filled) with `CrcState::Unrecognised`, a partial result that nothing in the report marks as partial. Reading such an image would need the ELF `.rela.dyn` (a `vmlinux`, not in the Alpine packages).
## Big-endian and place-relative CRC ground truth (2026-12-19)

Downloaded one file at a time into `D:\temp\claude\vmk-be\` (outside the repository), never executed or mounted; python `tarfile`, `zlib`, `lzma` and an `ar` reader written for the purpose unpacked them. None is in the repository.

Alpine Linux, `dl-cdn.alpinelinux.org/alpine/`, package `linux-lts` (`/boot`: `vmlinuz-lts`, `System.map`, `config`) and `linux-lts-dev` (`Module.symvers`):

| Release | Kernel | s390x (`linux-lts` / `-dev`) | ppc64le (`linux-lts` / `-dev`) |
|---|---|---|---|
| latest-stable `main` | 7.3.10-r0 | 36097006 / 21607102 | 52106697 / 22260339 |
| v3.18 `main` | 6.1.175-r0 | 29816901 / 16629799 | 38133728 / 15312246 |
| v3.14 `main` | 5.10.180-r0 | 22349693 / 17688359 | 30100037 / 18014801 |

Debian, `archive.debian.org/debian/pool/main/l/linux/` (Debian 10, `dists/buster/main/binary-<arch>/Packages.xz` read for the file names): `linux-image-4.19.0-21-4kc-malta_4.19.249-2_mips.deb` (35569888 bytes; `boot/vmlinux-*` is an ELF file, `System.map-*`, `config-*`) with `linux-headers-4.19.0-21-4kc-malta_4.19.249-2_mips.deb` (979584; `Module.symvers`), and `linux-image-4.19.0-21-cloud-amd64-unsigned_4.19.249-2_amd64.deb` (16274356; `vmlinuz`, `System.map`, `config`) with `linux-headers-4.19.0-21-cloud-amd64_4.19.249-2_amd64.deb` (859872). Debian 11 and later no longer carry big-endian MIPS, so buster is the one 32-bit big-endian kernel an official mirror still has with a map. An official `ppc64` or `powerpc` big-endian kernel was not looked for beyond that.

Preparation: the Alpine s390x `vmlinuz-lts` has a decompressor in front (`00080000 80000200` at offset 0); the one gzip stream that inflates to more than a megabyte (offset `0xb35a0` at 7.3.10, `0x2f8f8` at 6.1.175, `0x24160` at 5.10.180) is a flat kernel image whose first byte is `_text` (`0x100000` in every map). The Alpine ppc64le `vmlinuz-lts` is the ELF `vmlinux` itself. The Debian amd64 `vmlinuz` is a bzImage whose payload (setup header `payload_offset` and `payload_length`) is an xz stream that inflates to an ELF `vmlinux` without section headers.

Results, all by the ignored tests of `tests/real_nonx86.rs` (`s390x_real`, `mips_be_real`) and the existing real-kernel tests of `tests/kallsyms.rs` and `tests/ksymtab.rs` (`kallsyms_system_map`, `kallsyms_real_self_check`, `ksymtab_real_module_symvers`, `ksymtab_real`, `ksymtab_real_sections`, `ksymtab_real_agrees_with_kallsyms`):

| Kernel | kallsyms table against `System.map` | Exports against `Module.symvers` (and map) |
|---|---|---|
| s390x 7.3.10 (big-endian, 64-bit) | 88040 of 88040; place-relative, caller's base | 8483, 24-byte absolute with namespace, literal CRCs |
| s390x 6.1.175 | 66914 of 66922 (less 8 own labels); offsets, `relative_base` word 0 in the file; `seqs_of_names` verified | 7895 (4293 + 3602); 341 entries have value 0 in the file |
| s390x 5.10.180 | 75429 of 75429; the same; no `seqs_of_names` | 7446 (4200 + 3246), `CONFIG_MODULE_REL_CRCS=y`, place-relative CRC slots, all equal; 366 zero values |
| MIPS32 big-endian 4.19.249 (Debian) | 27377 recovered, 27374 text lines required, no `KALLSYMS_ALL`; `relative_base` 4 bytes then 12 bytes of padding | 7246 (4063 + 3183), 8-byte 2-word absolute, CRC literal |
| amd64 4.19.249 cloud (Debian) | 70233 equal (920 `mksysmap` drops, 291 percpu `A`) | 7363 (4099 + 3264), 8-byte prel32 (2 x s32), literal CRC |
| ppc64le 7.3.10 | 106886 of 106886 | 10378, 24-byte absolute, little-endian |
| ppc64le 6.1.175 | 86383 equal after 8 own labels and 31 linker stubs | 10304 (5681 + 4623) |
| ppc64le 5.10.180 | 96162 equal (2 `mksysmap` drops) | 9775 (5578 + 4197) |

Three real disagreements with the code, each fixed with a synthetic test (`kallsyms_unrelocated_relative_base`, `ksymtab_unrelocated_value`, `kallsyms_first_symbol_above_base`) and each checked by breaking the fix:

- s390x 5.10.180 and 6.1.175: the raw image stores `kallsyms_relative_base` as zero and the offsets count from the first byte of the image, so the search found 66914 names and no addresses (`NoAddresses`) because a base below `0x1000` was refused. With the caller's base (`Kallsyms::find_with_base`) a stored word below `0x1000` of a raw image is now added to it; without one the result is still `NoAddresses`, and an ELF image keeps what it stores. The cause was not read in the kernel source.
- The same kernels hold the value 0 in some `__ksymtab` entries (text and data), which `entry` refused, so a run ended at the first (224 of 7895 at 6.1.175). An absolute entry whose name resolves and whose value is zero is now part of a run between two entries with values; a run neither begins nor ends at one, because a table read half an entry out of step shows the same shape (`ksymtab_string_pair_runs_are_not_strays` failed without that rule).
- MIPS32 big-endian 4.19.249: the table's first offset is `0x400`, not 0 (`relative_base` is `_text` and the table starts at `_stext`, which this build puts 0x400 above), and the search required 0. The first offset may now be below 1 MiB (`FIRST_SYMBOL_MAX`).

One difference between a table and a map: `scripts/kallsyms.c` v6.1.175 (git.kernel.org `plain/`, read this session), `is_ignored_symbol`, leaves out names containing `.long_branch.` or `.plt_branch.` (ppc stubs) and the exact names `_SDA_BASE_` and `_SDA2_BASE_`; `kallsyms_system_map` now excludes them (31 at ppc64le 6.1.175, none at 5.10.180 or 7.3.10).

Not settled: the width of a raw place-relative table (s390x 7.3.10 with the base `0x100000` reads as 4-byte pointers, `hypotheses: 2`, wrong for a 64-bit kernel; without a base it reads 8). No config of the Alpine ppc64le kernels selects `CONFIG_MODULE_REL_CRCS`, so the powerpc place-relative CRC form (and User-Mode Linux's) has no real kernel; the s390x 5.10.180 kernel is the one place-relative CRC kernel. `Arch` has no PowerPC or s390 variant (`machine-0x0015` for ppc64le), and the s390 boot image is `unknown`.

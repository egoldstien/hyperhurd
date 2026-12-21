# Boot-image format facts

Research facts recorded 2026-12-05 for `ROADMAP.md` anchors. Pages were read through a summarising fetcher, so each table is 'as extracted'. Nothing here is copied from kernel source or from a third-party tool: structure facts are paraphrased with the file and tag they were read at. Re-verify a value against its source before it becomes a parser constant.

Read 2026-12-05 via WebFetch (a small model summarises each page, so treat each table as "as extracted"; re-verify any
field that ends up as a hard parser constant against the page). docs.kernel.org pages were rendered at "kernel 7.4.0-rc5".
No page size is printed by any source; sizes below are rough estimates.

## Sources

| # | URL | Version / revision | Size (approx) | Defines |
|---|-----|--------------------|---------------|---------|
| 1 | https://docs.kernel.org/arch/x86/boot.html (also raw Documentation/arch/x86/boot.rst) | 7.4.0-rc5 | long, ~60 KB | x86 setup header, protocol history, loadflags/xloadflags, kernel_info |
| 2 | https://docs.kernel.org/arch/arm64/booting.html | 7.4.0-rc5 (doc dated 2012-09-07) | ~25 KB | 64-byte arm64 Image header |
| 3 | https://docs.kernel.org/arch/arm/booting.html | 7.4.0-rc5 | ~7 KB | ARM boot register/DTB rules. NO zImage header |
| 4 | https://docs.kernel.org/arch/riscv/boot-image-header.html | 7.4.0-rc5 | ~2 KB | RISC-V 64-byte header v0.2 |
| 5 | https://docs.kernel.org/arch/loongarch/booting.html | 7.4.0-rc5 | ~3 KB | LoongArch 64-byte header |
| 6 | https://docs.kernel.org/admin-guide/efi-stub.html | 7.4.0-rc5 | ~8 KB | EFI stub overview |
| 7 | https://raw.githubusercontent.com/torvalds/linux/master/arch/arm/boot/compressed/head.S, efi-header.S | master at fetch | source | zImage header words, ARM MZ |
| 8 | https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/boot/header.S | master | source | x86 MZ/PE + setup header fill |
| 9 | https://raw.githubusercontent.com/torvalds/linux/master/arch/loongarch/include/asm/image.h | master | source | LoongArch header struct |
| 10 | https://raw.githubusercontent.com/torvalds/linux/master/lib/decompress.c, lib/decompress_unlz4.c | master | source | compression sniffing |
| 11 | https://raw.githubusercontent.com/u-boot/u-boot/master/include/image.h | master | source | legacy uImage header and IH_* codes |
| 12 | https://docs.u-boot.org/en/latest/usage/fit/source_file_format.html | stub: FIT docs MOVED to FitSpec | tiny | pointer only |
| 13 | https://fitspec.osfw.foundation/ | v1.0 (v1.0-21-g768a54b), released 2026-04-11; prerelease 0.8 2023-08-09 | medium | FIT (Flattened Image Tree) spec |
| 14 | https://devicetree-specification.readthedocs.io/en/stable/flattened-format.html | stable, DTB format v17 (page footer 2016/2017) | ~10 KB | FDT header, tokens |
| 15 | https://uapi-group.org/specifications/specs/unified_kernel_image/ | "Version 1.0 Initial Release" (UAPI.5) | ~15 KB | UKI sections |
| 16 | https://uapi-group.org/specifications/specs/boot_loader_specification/ | "Version 1.0 Initial Release" | ~25 KB | BLS Type #1/#2 entries |
| 17 | https://www.freedesktop.org/software/systemd/man/latest/systemd-stub.html | man page version 262 | ~20 KB | stub section handling, addons |
| 18 | https://docs.u-boot.org/en/latest/usage/cmd/bootm.html | latest | ~15 KB | bootm formats (no header layout) |

Not found / not documented:
- Documentation/arch/arm/booting.rst does NOT describe the zImage header (0x24/0x28 words, endian word). Source of truth is
  arch/arm/boot/compressed/head.S (read, see below). The numeric value of the zImage magic is not in head.S itself; it is
  0x016f2818 per U-Boot arch/arm/lib/zimage.c (LINUX_ARM_ZIMAGE_MAGIC) and u-root zimage parser, found by web search
  (secondary source, not the kernel tree). Dedicated U-Boot uImage/mkimage doc page not located; used include/image.h.
- Kernel github raw fetches were rate limited (HTTP 429) at times: arch/arm/kernel/head.S not read. LoongArch
  LINUX_PE_MAGIC value NOT obtained (see section 5).
- The U-Boot FIT doc is a stub; real content is at FitSpec (13). Multi-image (IH_TYPE_MULTI) payload layout is not described
  in any page read.
- x86 boot.rst has no protocol 2.16 entry and no mention of "MZ" (header.S does: see 1c).

---------------------------------------------------------------------------------------------------

## 1. x86 boot protocol (boot.rst)

### 1a. Header fields (file offsets in bzImage; all little endian)

| Offset | Size | Since | Field | Meaning |
|--------|------|-------|-------|---------|
| 0x1F1 | 1 | all | setup_sects | setup size in 512-byte sectors; 0 means 4 |
| 0x1F2 | 2 | all | root_flags | root read-only (deprecated) |
| 0x1F4 | 4 | 2.04 | syssize | protected-mode code size in 16-byte paragraphs; before 2.04 only 2 bytes valid, so bzImage size not determinable; not trustworthy as kernel size if LOADED_HIGH |
| 0x1F8 | 2 | all | ram_size | do not use |
| 0x1FA | 2 | all | vid_mode | video mode |
| 0x1FC | 2 | all | root_dev | root device (deprecated) |
| 0x1FE | 2 | all | boot_flag | 0xAA55 ("closest to a magic number for old kernels") |
| 0x200 | 2 | 2.00 | jump | short jump; its operand gives header end |
| 0x202 | 4 | 2.00 | header | "HdrS" = 0x53726448 |
| 0x206 | 2 | 2.00 | version | (major<<8)+minor |
| 0x208 | 4 | 2.00 | realmode_swtch | loader hook |
| 0x20C | 2 | 2.00 | start_sys_seg | obsolete (0x1000) |
| 0x20E | 2 | 2.00 | kernel_version | pointer to NUL-terminated version string, value = file offset - 0x200 |
| 0x210 | 1 | 2.00 | type_of_loader | loader id (table in 1f) |
| 0x211 | 1 | 2.00 | loadflags | bits in 1b |
| 0x212 | 2 | 2.00 | setup_move_size | |
| 0x214 | 4 | 2.00 | code32_start | protected-mode entry (loader hook) |
| 0x218 | 4 | 2.00 | ramdisk_image | initrd address (loader sets) |
| 0x21C | 4 | 2.00 | ramdisk_size | initrd size (loader sets) |
| 0x220 | 4 | 2.00 | bootsect_kludge | do not use |
| 0x224 | 2 | 2.01 | heap_end_ptr | end of setup heap minus 0x200 |
| 0x226 | 1 | 2.02 | ext_loader_ver | extended loader version |
| 0x227 | 1 | 2.02 | ext_loader_type | extended loader id |
| 0x228 | 4 | 2.02 | cmd_line_ptr | 32-bit linear address of command line |
| 0x22C | 4 | 2.03 | initrd_addr_max | highest legal initrd address |
| 0x230 | 4 | 2.05 | kernel_alignment | required physical alignment |
| 0x234 | 1 | 2.05 | relocatable_kernel | nonzero if relocatable |
| 0x235 | 1 | 2.10 | min_alignment | log2 of minimum alignment |
| 0x236 | 2 | 2.12 | xloadflags | bits in 1c |
| 0x238 | 4 | 2.06 | cmdline_size | max command line length excl. NUL |
| 0x23C | 4 | 2.07 | hardware_subarch | 0 default PC, 1 lguest, 2 Xen, 3 Intel MID, 4 CE4100 |
| 0x240 | 8 | 2.07 | hardware_subarch_data | |
| 0x248 | 4 | 2.08 | payload_offset | offset of kernel payload from start of protected-mode code |
| 0x24C | 4 | 2.08 | payload_length | payload length |
| 0x250 | 8 | 2.09 | setup_data | phys ptr to struct setup_data list |
| 0x258 | 8 | 2.10 | pref_address | preferred load address |
| 0x260 | 4 | 2.10 | init_size | memory needed during init |
| 0x264 | 4 | 2.11 | handover_offset | EFI handover entry (deprecated protocol) |
| 0x268 | 4 | 2.15 | kernel_info_offset | offset of kernel_info from start of kernel image |

Notes: protected-mode code starts at file offset (setup_sects (or 4)+1)*512. kernel_version valid only when pointer < 0x200*setup_sects
(page example: 0x1C00 => file offset 0x1E00); page also says "valid only if setup_sects is 15 or higher"(sic as extracted).
Detection: boot_flag==0xAA55 at 0x1FE and "HdrS" at 0x202 for protocol >= 2.00; otherwise "old" zImage/bzImage w/o header.

### 1b. loadflags (0x211)
bit0 LOADED_HIGH (0: loaded at 0x10000, 1: 0x100000); bit1 KASLR_FLAG (kernel internal); bit5 QUIET_FLAG; bit6 KEEP_SEGMENTS
(2.07+, obsolete); bit7 CAN_USE_HEAP.

### 1c. xloadflags (0x236)
bit0 XLF_KERNEL_64 (64-bit entry at 0x200); bit1 XLF_CAN_BE_LOADED_ABOVE_4G; bit2 XLF_EFI_HANDOVER_32; bit3 XLF_EFI_HANDOVER_64
(entry at handover_offset+0x200); bit4 XLF_EFI_KEXEC.

### 1d. Protocol version history

| Ver | Kernel | Change |
|-----|--------|--------|
| old | - | no "HdrS" |
| 2.00 | 1.3.73 | bzImage + initrd |
| 2.01 | 1.3.76 | heap overrun warning |
| 2.02 | 2.4.0-test3-pre3 | new cmdline protocol; zImage deprecated |
| 2.03 | 2.4.18-pre1 | initrd_addr_max |
| 2.04 | 2.6.14 | syssize 4 bytes |
| 2.05 | 2.6.20 | relocatable, kernel_alignment |
| 2.06 | 2.6.22 | cmdline_size |
| 2.07 | 2.6.24 | paravirt: hardware_subarch(+data) |
| 2.08 | 2.6.26 | crc32 + ELF payload: payload_offset/length |
| 2.09 | 2.6.26 | setup_data |
| 2.10 | 2.6.31 | init_size, pref_address, min_alignment, extended loader ids |
| 2.11 | 3.6 | handover_offset |
| 2.12 | 3.8 | xloadflags, load above 4G |
| 2.13 | 3.14 | 32/64-bit EFI flags |
| 2.14 | - | "DO NOT USE" (treat as 2.13) |
| 2.15 | 5.5 | kernel_info, setup_type_max |
| 2.16 | - | not listed in boot.rst; but header.S (see 1e) emits 0x020F = 2.15 as current |

### 1e. EFI stub / MZ in bzImage (from arch/x86/boot/header.S, boot.rst has no MZ text)
- With CONFIG_EFI_STUB offset 0 holds "MZ"; PE header offset is the u32 at 0x3C (e_lfanew), PE signature right after it, inside
  the first 512-byte sector ahead of the setup header. Section table: .setup, .text, .data, optional .compat and .sbat.
- boot.rst: "PE/COFF entry point" available with CONFIG_EFI_STUB=y; handover protocol deprecated in its favour; loader must
  respect PE/COFF section alignment and memory footprint; initrd may come via LoadFile2 with LINUX_EFI_INITRD_MEDIA_GUID.
- header.S: payload_offset=ZO_input_data, payload_length=ZO_z_input_len, init_size=INIT_SIZE, kernel_info_offset=ZO_kernel_info,
  version 0x020F. header.S text said setup_sects "stores minus one" (extraction, unverified; boot.rst says size in sectors, 0 => 4).
- Parser consequence: identify x86 by 0xAA55@0x1FE AND "HdrS"@0x202, not by offset 0; offset 0 is "MZ" for stub kernels or real-mode
  boot sector code otherwise.

### 1f. kernel_info (at kernel_info_offset from start of protected-mode kernel image)
| Off | Size | Field | |
| 0 | 4 | header | "LToP" 0x506f544c |
| 4 | 4 | size | kernel_info size incl header, excl variable data |
| 8 | 4 | size_total | incl variable-length data |
| 0xC | 4 | setup_type_max | max setup_data/setup_indirect type |

### 1g. setup_data node: next u64 (0 ends), type u32, len u32, data[]. Names SETUP_INDIRECT, SETUP_E820_EXT; no numeric values on page.

### 1h. type_of_loader ids (0x210)
0 LILO, 1 Loadlin, 2 bootsect-loader, 3 Syslinux, 4 Etherboot/gPXE/iPXE, 5 ELILO, (6 none), 7 GRUB, 8 U-Boot, 9 Xen, A Gujin,
B Qemu, C Arcturus uCbootloader, D kexec-tools, E extended(ext_loader_type), F special (0xFF undefined), 0x10 reserved,
0x11 Minimal Linux Bootloader, 0x12 OVMF, 0x13 barebox.

### 1i. kernel version string
Read at file offset 0x200 + u16@0x20E, NUL-terminated (the string is the `uname -r` text plus build info, i.e. e.g. "6.1.0 (user@host) #1 ...").

---------------------------------------------------------------------------------------------------

## 2. arm64 Image header (booting.html)

| Off | Size | Field | Meaning |
|-----|------|-------|---------|
| 0x00 | 4 | code0 | executable code (branch to stext); "MZ" word when EFI stub |
| 0x04 | 4 | code1 | executable code |
| 0x08 | 8 | text_offset | load offset, LE |
| 0x10 | 8 | image_size | effective size, LE |
| 0x18 | 8 | flags | LE (v3.17+) |
| 0x20 | 8 | res2 | 0 |
| 0x28 | 8 | res3 | 0 |
| 0x30 | 8 | res4 | 0 |
| 0x38 | 4 | magic | 0x644d5241 ("ARM\x64" as bytes 41 52 4d 64) |
| 0x3C | 4 | res5 | PE/COFF header offset (when EFI stub) |

- All fields LE since v3.17; before that text_offset endianness unspecified. image_size==0 => pre-3.17 image, assume text_offset 0x80000.
- flags: bit0 endianness (1=BE); bits1-2 page size (0 unspecified, 1 4K, 2 16K, 3 64K); bit3 physical placement (0 near DRAM base,
  1 anywhere in 48-bit range); bits 4-63 reserved.
- Image placed text_offset bytes from a 2 MB aligned base; no decompressor in kernel: Image.gz is a gzip wrapper the loader must
  decompress. EFI: res5 = PE header offset; stub jumps back to code0 afterwards.

## 3. 32-bit ARM zImage
- Documentation/arch/arm/booting.rst: NO header description. Documents r0=0, r1=machine type (~0 for DT-only), r2=phys address of
  ATAGs or DTB (DTB magic 0xd00dfeed checked), zImage in first 128 MiB, DTB 8-byte aligned, MMU off, SVC/HYP mode.
- Source arch/arm/boot/compressed/head.S (layout as read; byte offsets derived by counting words; cross-checked by web search):

| Off | Size | Word |
|-----|------|------|
| 0x00-0x1F | 32 | eight nop/mode-switch words (a.out-skipping padding) |
| 0x20 | 4 | branch past the header words |
| 0x24 | 4 | magic = 0x016f2818 (value from U-Boot/u-root, not in head.S text) |
| 0x28 | 4 | start address of zImage (absolute, relative to link base) |
| 0x2C | 4 | end address of zImage |
| 0x30 | 4 | endian word 0x04030201 (read back to detect loader byte order) |
| 0x34 | 4 | 0x45454545 second marker |
| 0x38 | 4 | offset of extension table |
| 0x3C | ... | __EFI_HEADER from efi-header.S when CONFIG_EFI_STUB |

- efi-header.S: with EFI stub the first word is "MZ" (0x5A4D | 0xe225<<16, simultaneously a harmless `eor` ARM instruction),
  e_lfanew at file offset 0x3C = pe_header - start. Without stub, two nops instead of MZ.
- Compressed payload: inflated size is the LE u32 in the last 4 bytes of the compressed stream; OF_DT_MAGIC checked for an appended DTB.
- Parser: magic@0x24 == 0x016f2818 (LE) => zImage; size ~ end-start; endian word at 0x30 (0x04030201 LE, 0x01020304 if BE bytes).

## 4. RISC-V Image header (riscv/boot-image-header.html), version 0.2, all LE
| Off | Size | Field |
| 0x00 | 4 | code0 ("MZ" with EFI stub) |
| 0x04 | 4 | code1 |
| 0x08 | 8 | text_offset |
| 0x10 | 8 | image_size (boot fails if loader ignores) |
| 0x18 | 8 | flags (bit0 = BE; no other bits defined) |
| 0x20 | 4 | version (bits 0-15 minor, 16-31 major; current 0.2) |
| 0x24 | 4 | res1 (0) |
| 0x28 | 8 | res2 (0) |
| 0x30 | 8 | magic = 0x5643534952 ("RISCV"), deprecated as of 0.2 |
| 0x38 | 4 | magic2 = 0x05435352 ("RSC\x05"), replaces magic, matches arm64 position |
| 0x3C | 4 | res3 = PE/COFF header offset when EFI stub |

## 5. LoongArch and other architectures
- Which docs define an image header: arm64 (arch/arm64/booting), RISC-V (arch/riscv/boot-image-header), LoongArch (arch/loongarch/booting),
  x86 (arch/x86/boot). 32-bit ARM: none in docs (head.S only). Others (MIPS, PowerPC, s390, etc.) not researched; no header doc seen.
- LoongArch doc (64-byte header, PE/EFI file, offsets computed by the extractor):
  0 u32 "MZ" ; 4 u32 res0=0 ; 8 u64 kernel_entry ; 16 u64 image size (_end-_text) ; 24 u64 load_offset ; 32,40,48 u64 res ;
  56 u32 LINUX_PE_MAGIC (value NOT stated on page) ; 60 u32 pe_header offset.
  asm/image.h struct instead shows dos_sig[2]@0, kernel_entry@8, kernel_asize@16, text_offset@24, 28 bytes padding@32, pe_header@60,
  and no LINUX_PE_MAGIC. DISCREPANCY: confirm 56 and the magic value in arch/loongarch/include/asm/image.h or efi-header before coding.

## 6. EFI stub (admin-guide/efi-stub.html)
- CONFIG_EFI_STUB; x86 bzImage modified to be PE/COFF (header.S), file must be named .efi on the ESP; ARM zImage via efi-header.S;
  arm64 Image itself is PE/COFF (no compressed kernel); page does not mention RISC-V/LoongArch. initrd= (absolute ESP path,
  backslashes, repeatable), dtb= for ARM/arm64. Initrd via LoadFile2 referenced to boot.rst.
- Signature consequence: leading "MZ" + e_lfanew@0x3C => PE; then disambiguate kernel type by (a) x86: 0xAA55@0x1FE + "HdrS"@0x202,
  (b) arm64: "ARM\x64"@0x38, (c) RISC-V: magic2@0x38, (d) ARM: 0x016f2818@0x24, (e) LoongArch: via PE offsets/image.h; (f) UKI: .linux section.

## 7. U-Boot legacy uImage (include/image.h), big-endian
magic IH_MAGIC 0x27051956; IH_NMLEN 32; total header 64 bytes.
| Off | Size | Field |
| 0 | 4 | ih_magic |
| 4 | 4 | ih_hcrc (CRC32 of header with this field zeroed - standard U-Boot behaviour, not in the extract) |
| 8 | 4 | ih_time |
| 12 | 4 | ih_size (data size) |
| 16 | 4 | ih_load |
| 20 | 4 | ih_ep |
| 24 | 4 | ih_dcrc |
| 28 | 1 | ih_os |
| 29 | 1 | ih_arch |
| 30 | 1 | ih_type |
| 31 | 1 | ih_comp |
| 32 | 32 | ih_name |

Codes (the numbering must be append-only per the header):
- OS: 0 invalid,1 openbsd,2 netbsd,3 freebsd,4 4_4bsd,5 linux,6 svr4,7 esix,8 solaris,9 irix,10 sco,11 dell,12 ncr,13 lynxos,
  14 vxworks,15 psos,16 qnx,17 u-boot,18 rtems,19 artos,20 unity,21 integrity,22 ose,23 plan9,24 openrtos,25 arm-trusted-firmware,
  26 tee,27 opensbi,28 efi,29 elf.
- ARCH: 0 invalid,1 alpha,2 arm,3 i386,4 ia64,5 mips,6 mips64,7 ppc,8 s390,9 sh,10 sparc,11 sparc64,12 m68k,13 nios,14 microblaze,
  15 nios2,16 blackfin,17 avr32,18 st200,19 sandbox,20 nds32,21 openrisc,22 arm64,23 arc,24 x86_64,25 xtensa,26 riscv.
  (No LoongArch code in this header version.)
- TYPE (key ones): 0 invalid,1 standalone,2 kernel,3 ramdisk,4 multi,5 firmware,6 script,7 filesystem,8 flat_dt,14 kernel_noload,
  20 x86_setup,22 loadable, ... up to 47 amlimage (many SoC boot images 9-47: kwb, imx, ublimage, omap, ais, pbl, mxs, gp, atmel,
  socfpga, lpc32xx, rk*, zynq*, fpga, vybrid, tee 31, firmware_ivt 32, pmmc 33, stm32 34, socfpga_v1 35, mtk 36, imx8m 37, imx8 38,
  copro 39, sunxi_egon 40, sunxi_toc0 41, fdt_legacy 42, renesas_spkg 43, starfive_spl 44, tfa_bl31 45, stm32_v2 46, aml 47).
- COMP: 0 none,1 gzip,2 bzip2,3 lzma,4 lzo,5 lz4,6 zstd.
- bootm page: FIT recommended; legacy needs CONFIG_LEGACY_IMAGE_FORMAT, "limited and insecure"; multi-file legacy layout NOT documented
  in the pages read (known: IH_TYPE_MULTI, kernel/ramdisk/fdt order; internal size list not verified).

## 8. FIT and FDT
### 8a. FDT header (devicetree spec, v17; all big-endian u32)
| 0 magic 0xd00dfeed | 4 totalsize | 8 off_dt_struct | 12 off_dt_strings | 16 off_mem_rsvmap | 20 version (17) | 24 last_comp_version (16) |
| 28 boot_cpuid_phys | 32 size_dt_strings | 36 size_dt_struct |
- Order: header, rsvmap (8-aligned), struct block (4-aligned), strings. Reserve entries u64 address+u64 size, terminated by 0/0.
- Tokens: BEGIN_NODE 1 (name NUL padded to 4), END_NODE 2, PROP 3 (len u32, nameoff u32, value padded to 4), NOP 4, END 9.
- Spec says nothing of what each version added; boot programs should use 17 or later, compatible back to 16. (version 1..16 history not on page.)
- magic bytes on disk: d0 0d fe ed. (ARM zImage source also checks the byte-swapped form 0xedfe0dd0 for LE builds on appended DTBs.)
### 8b. FIT (FitSpec v1.0)
- A FIT is an FDT. Root: mandatory `timestamp`; optional `description`; `#address-cells` if load/entry used; mandatory nodes `images`
  (>=1) and `configurations`.
- Image node mandatory: description, type, compression. Conditional: data | image-data | external (data-offset|data-position + data-size);
  os (for kernel); arch (standalone, kernel, firmware, ramdisk, fdt); compatible (fpga or no load address). Optional: load, entry,
  phase ("spl"/"u-boot"), hash-N, signature-N, dm-verity, logo, os-info.
- Kernel identification: type "kernel" or "kernel_noload", os "linux", arch from list; configuration `kernel` property names it.
- Standard strings: compression none,bzip2,gzip,lz4,lzma,lzo,zstd. arch: alpha arc arm64 arm avr32 blackfin ia64 m68k microblaze mips64 mips
  nds32 nios2 or1k powerpc ppc riscv s390 sandbox sh sparc64 sparc x86_64 x86 xtensa (note x86 and x86_64 both present). os includes linux, u-boot, efi, elf, opensbi, tee, arm-trusted-firmware...
- Hash algos: crc16-ccitt(2) crc32(4) md5(16) sha1(20) sha256(32) sha384(48) sha512(64). Signature `algo` e.g. "sha256,rsa2048".
- Spec chapters: 5 format, 6 usage, 7 security (anchors at the FitSpec site). Full chapter 5 text not read, only the landing page.
- Parser note: a FIT begins with the FDT magic; to tell FIT from a plain DTB, look for top-level `images`/`configurations` nodes.

## 9. UKI (UAPI.5) and systemd-stub
A UKI is a PE/COFF EFI binary (UEFI stub + sections). Sections (canonical order, new ones appended only):
| Section | Req | Content | Multiplicity |
| .linux | required | kernel image (page does not say PE vs raw; systemd-stub man says "ELF"-labelled Linux image, in practice a bzImage/Image) | 1 |
| .osrel | opt | os-release key=value | 1 |
| .cmdline | opt | kernel command line text | 1 |
| .initrd | opt | initrd | 1 |
| .ucode | opt | microcode initrd, before other initrds | 1 |
| .splash | opt | splash image (BMP per systemd-stub man) | 1 |
| .dtb | opt | compiled devicetree | 1 |
| .dtbauto | opt | devicetrees matched on compatible; first match wins over .dtb | many |
| .efifw | opt | opaque firmware blobs | many |
| .hwids | opt | hardware-ID table matching .dtbauto/.efifw | 1 |
| .uname | opt | kernel release string (`uname -r`) for menu text/ordering; an addon .uname must equal the UKI's | 1 |
| .sbat | opt | CSV SBAT revocation data | 1 |
| .pcrsig | opt | JSON of expected PCR 11 hashes + signatures (only section NOT measured) | 1 |
| .pcrpkey | opt | PEM public key for .pcrsig | 1 |
| .profile | multi-profile only | text ID=, TITLE= | many |
- Profiles: sections before first .profile are the base; profile N overrides same-named base sections; selected via "@N " cmdline prefix.
- Measurement: each section name (with NUL) and contents extended to PCR 11 (EV_IPL), in order; addons to PCR 12.
- Signing: PE Secure Boot signature (sbsign/pesign); .pcrsig matched via pkfp = SHA256 of DER public key.
- Addons: *.addon.efi in <uki>.efi.extra.d/ and /loader/addons/; may hold .cmdline .dtb .initrd .ucode; credentials, sysext, confext cpio'd into initrd.
- .uname meaning: kernel release string; BLS spec does NOT mention .uname.
- BLS: UKIs (Type #2) live in /EFI/Linux/*.efi; entries built from .osrel (PRETTY_NAME -> title, VERSION_ID -> version) and .cmdline (-> options). Type #1 keys: linux, initrd, options, devicetree, version, uki.
- Parser note for vmlinuxkit: UKI detection = PE ("MZ" + PE\0\0) with a section named ".linux"; the inner .linux can itself be x86 bzImage (HdrS) or arm64 Image, so recurse; version from .uname else kernel_version string of inner image.

## 10. Compressed payload signatures (lib/decompress.c, first two bytes tested)
| Format | Bytes checked | Decompressor |
| gzip | 1f 8b (also 1f 9e, old gzip) | gunzip |
| bzip2 | 42 5a ("BZ"; full "BZh" is the stream header) | bunzip2 |
| lzma | 5d 00 | unlzma |
| xz | fd 37 (full 6-byte fd 37 7a 58 5a 00 not shown on page) | unxz |
| lzo | 89 4c | unlzo |
| lz4 | 02 21 (ARCHIVE_MAGICNUMBER 0x184C2102 LE = 02 21 4c 18, legacy frame; not the modern frame magic) | unlz4 |
| zstd | 28 b5 | unzstd |
- Detector looks at 2 bytes only; undefined if a decompressor's Kconfig option is off.
- x86: compressed payload at protected-mode start + payload_offset, length payload_length (2.08+). arm64: Image is uncompressed;
  Image.gz is a plain gzip file. ARM zImage: self-decompressing, compressed data at tail with LE u32 inflated size.

## Suggested ROADMAP rows
1. x86 setup-header reader (0xAA55/HdrS, version gating, setup_sects 0=>4, kernel_version string bounds-checked, syssize/payload offsets).
2. MZ/PE front door (e_lfanew@0x3C) shared by x86, arm64, arm, riscv, loongarch, UKI.
3. arm64/RISC-V/LoongArch 64-byte header readers (flags decode, magic2).
4. ARM zImage header (0x24 magic, start/end, 0x30 endian word).
5. Legacy uImage header (BE, 64 bytes, code tables as data).
6. FDT header + FIT top-level probing (needs a small DTB structure walker).
7. Compression sniffing on payload (2-byte table above).
8. UKI section enumeration (needs PE section table), .uname/.osrel/.cmdline extraction.
9. Open questions: LoongArch magic value; ARM magic from kernel tree; x86 2.16/header.S version check; uImage multi layout; FitSpec ch.5 details.

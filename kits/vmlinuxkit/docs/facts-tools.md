# What vmlinux-to-elf, extract-vmlinux and file(1) do

Research facts recorded 2026-12-05 for `ROADMAP.md` anchors. Read from public documentation only; no source of the GPL tool was read. Nothing here is copied from kernel source or from a third-party tool: structure facts are paraphrased with the file and tag they were read at. Re-verify a value against its source before it becomes a parser constant.

Sources: README and file tree of github.com/marin-m/vmlinux-to-elf, issue titles, Magdir/linux and COPYING of github.com/file/file. No source code read. Page summaries came via a small summarising model, so fine detail is unverified.

## 1. Pipeline stages (README)
1. Unwrap input (decompress, or unpack Android boot.img).
2. Find kallsyms structures by heuristics (no fixed offsets).
3. Infer ISA, endianness, bitness from common function prologue patterns; infer entry point from kallsyms symbols.
4. Infer base address (heuristic: first TEXT symbol with low bits clear).
5. Decode names, addresses, symbol types.
6. Write ELF (for IDA/Ghidra). Input may also be a raw blob or an existing stripped ELF.
KASLR/relocations: not mentioned in the README summary (unreachable/unstated).

## 2. Supported inputs
- Arch (raw kernels): MIPS LE/BE, ARM LE/BE, ARM64, PowerPC, SPARC, x86, x86-64, MIPS64, SuperH, ARC (detected via binwalk magic).
- Kernel versions: 2.6.10 through 6.4 (README as of Aug 2023). Layout changes at 6.2 (seqs-of-names) and 6.4+ are handled.
- Compression: XZ, LZMA, GZip, BZ2, LZ4, LZO, Zstd.
- Wrappers: Android boot.img (ANDROID! or UNCOMPRESSED_IMG magic), zImage, bzImage, vmlinuz; OpenWRT kernels with uncompressed ASCII kallsyms (no token table).
- uImage: not named in README.

## 3. CLI
- `vmlinux-to-elf <input> <output>`; overrides --e-machine, --bit-size, --file-offset, --base-address, --bss-size (MB), --use-absolute (values are absolute, not offsets).
- `kallsyms-finder`: prints names/addresses/types like /proc/kallsyms.
- `vmlinuz-decompressor`: decompress only.
- `vmlinux-to-elf-gui`, plus snap/uv/Flatpak packaging.
- The README shows no banner/version/symbol-count transcript (unreachable).

## 4. Limitations
- Needs CONFIG_KALLSYMS (error "No embedded symbol table found").
- Base address is a heuristic; arch/bitness guessing may need overrides.
- Version coverage stated only to 6.4.
- Issue titles (bodies unread): Android GKI 5.15.119+ x86_64 KallsymsNotFound (#103); arch not guessed (#25); arch CLI arg request (#46); ARM64 EFI/PE stub parser wanted (#89); ksymtab-based base-address guess idea (#98).
- CONFIG_KALLSYMS_ABSOLUTE_PERCPU: not mentioned in README summary.

## 5. How kallsyms is located (README, conceptual)
Heuristic scan, not fixed offsets. Arrays are parsed in order: token table, token index, markers, names, symbol count, addresses (partly backward). Documented array encodings: addresses or offsets, count, compressed names, markers, seqs-of-names (6.2+), token table, token index.

## Repo tree
Top: .github, packaging, pics, tests, vmlinux_to_elf, LICENSE, README.md, pyproject.toml, snapcraft.yaml, uv.lock. Package dirs: core/ (kallsyms.py named), kernel_db/, scripts/, ui/, utils/, __init__.py.

## 6. file(1) Magdir/linux: fields reported (names only)
- x86 boot sector ("HdrS"): zImage vs bzImage; version string; RO/RW rootFS; root device; swap device; RAM disk size; video mode (Normal/Extended/Prompt/numeric); setup size and syssize; boot protocol version; loader id; KASLR, quiet, keep-segments, heap-use flags; payload offset/length; payload compression (gzip, bzip2, LZMA, XZ, LZ4, Zstd); setup move size (protocol 2.00-2.01); relocatable and min alignment; xloadflags (64-bit entry, above 4G, EFI handover, EFI kexec); handover offset; max cmdline size; hardware subarch and data; setup_data pointer; init size.
- Pre-HdrS x86: ELKS identification; version from message offsets or code signatures; root/swap/ramdisk/video; RO/RW.
- Plop Boot Manager label.
- S/390 images: 31/64-bit, machine generation (Z900, Z990, Z9-109, Z10), version string.
- ARM zImage: kernel era class (before 3.17, 3.17-4.15, 4.15 and later); endianness (LE, BE-32, BE-8).
- ARM64 Image: endianness; page size (4K/16K/32K).
- zboot EFI-wrapped compressed images (ARM64, RISC-V, LoongArch): target arch; compression name.
- RISC-V Image: endianness.
- uImage: not in this file.

## 7. Licences
- vmlinux-to-elf: GPL-3.0 (README, per summary; LICENSE file itself not read).
- file(1): COPYING is a BSD-style permissive licence, copyright Ian F. Darwin, maintained by Christos Zoulas. Whether Magdir is explicitly covered was not confirmed from COPYING; Magdir files carry no separate licence in the fetched file (not verified). Check before copying any magic text. Facts and offsets from the kernel's boot protocol docs are a better primary source.

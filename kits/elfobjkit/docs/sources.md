# elfobjkit sources: the specification spine

Written 2026-12-04 (M0). **Read** means the text was read for this project; **derived** means a number follows from
what was read (field order, natural alignment) and is printed nowhere; **unverified** means a statement is derived,
conflicting, or not in the text; **not found** means the corpus does not hold it. Nothing here quotes a specification at
length, and every claim in `PLAN.md` and `ROADMAP.md` comes from the text listed below, not from memory. A row in
`ROADMAP.md` cites the fact number (`E1`, `X1`, ...) it rests on.

## How the corpus was reached

- **The documents are in the local corpus** `D:\reference\elf` (a `primarysource` collection, branch
  `claude/elf-dwarf-corpus-d1431c`, fetched 2026-12-05T06:02 UTC per `pins.json`; the pin time is later than this file's
  date because the fetch ran on a clock ahead of the session's). The `elf_*` MCP tools were **not available** in this
  session (the server needs a restart), so the indexed text files were read directly with the Read tool:
  `D:\reference\elf\corpus\text\<doc_id>.txt`, with section line ranges in `corpus\index.json`. Nothing was read from
  the web.
- **gABI, read in full**: `corpus\text\gabi.txt`, 2,758 lines, sha256 `c1d533eb34b6b2a4de69...` (prefix), extracted from
  the pages `ch4.intro`, `ch4.eheader`, `ch4.sheader`, `ch4.strtab`, `ch4.symtab`, `ch4.reloc`, `ch5.intro`,
  `ch5.pheader`, `ch5.prog_loading`, `ch5.dynamic` and `revision` of <https://www.sco.com/developers/gabi/latest/> ("System
  V Application Binary Interface - DRAFT", fourteenth draft, 10 June 2013 with the "Recent Changes" notes after it;
  `corpus\install.json`). Read in three passes (lines 1 to 700, 700 to 1600, 1600 to 2759). Figures that are pictures
  were not read (Figure 5-14, the initialisation ordering example); the pages that hold only a processor-specific
  placeholder (machine information, relocation types, program loading, the GOT and PLT) say so and hold no layout.
  The gABI copyright is SCO/Xinuos, "All rights reserved": record facts in your own words (`ROADMAP.md` D6).
- **Processor supplements**: only the parts needed to name `e_machine` and the class and encoding rules were read, by
  searching the text files (`grep`) and reading the hit regions: `x86-64-psabi.txt` (AMD64 ABI, 2025-03 draft, section 4.1
  and the program-header, section-type and section-flag tables near lines 2805 to 2880 and 3495 to 3515, and the program
  property table at 3820 to 3850), `i386-psabi.txt` (2025-08), `aaelf64.txt` and `aaelf32.txt` (Arm, 2026Q3, the lines that
  give `EM_AARCH64` and `EM_ARM`, and the `PT_AARCH64_*` and `SHT_AARCH64_*` tables near 2390 and 682), `riscv-psabi.txt`
  (1.0, 2022-11, the `EM_RISCV` line). The rest of those documents (relocations, calling conventions, PLT) is **not read**
  and is out of scope: the crate lists relocation entries and never names or applies a type.
- Whether a number is in the corpus is checked by name search, not by memory. Where the text of the gABI was visibly
  damaged by extraction, the damage is recorded below (A1 to A4).

## Already recorded elsewhere (do not duplicate)

| Where | What it holds | Consequence here |
|---|---|---|
| `D:\code\pekit` (`docs/sources.md`, `ROADMAP.md`) | The model: PE/COFF reader, `Limits`, `[open]` rows with `#[ignore]` stubs, measurement against 2,208 real signed files, and the lesson that a hard refusal nothing depends on was a bug (alignment rules became violations) | Same shape; rules that are not needed to read bytes are reported violations here from the start |
| `D:\code\dwarfkit` (`PLAN.md`, `docs/sources.md`) | DWARF decoding. Its caller passes `.debug_*` section bytes already decompressed and relocated, plus the byte order; "containers are `elfkit`, `pekit`..." | This crate hands out section bytes and the byte order and **never decodes DWARF**. dwarfkit's text still says `elfkit`; the crate is `elfobjkit` (`elfkit` is taken, `ROADMAP.md` D1). Updating that text is the coordinator's step |
| `diskkit/PLAN.md` | Stack layout and the `ByteSource` decision | Input type is owner decision D2 here, settled together with `diskkit`'s |
| `PORTFOLIO.md` | `pekit` and `dwarfkit` entries; no ELF entry | Registering this project is the coordinator's job; not edited here |

## Documents

| Document | Used for | State |
|---|---|---|
| System V gABI, fourteenth draft 2013-06 (chapters 4 and 5 and the revision history) | every `ident.*`, `ehdr.*`, `phdr.*`, `shdr.*`, `str.*`, `sym.*`, `rel.*`, `note.*`, `dyn.*`, `hash.*` row | **Read in full** (`corpus\text\gabi.txt`). Facts E1 to E28 |
| System V psABI AMD64 (2025-03 draft) | `e_machine` 62, class and encoding for x86-64 and x32, `PT_GNU_EH_FRAME`, `SHT_X86_64_UNWIND`, `SHF_X86_64_LARGE` | **Read in part** (X1 to X5). Relocation and PLT chapters not read |
| System V psABI Intel386 and IAMCU (2025-08) | i386 class and machine | **Read in part** (grep hits for the class and machine words only, X1) |
| Arm AAELF32 and AAELF64 (2026Q3) | `EM_ARM` 40, `EM_AARCH64` 183, `PT_AARCH64_*`, `SHT_AARCH64_*` | **Read in part** (X3) |
| RISC-V ELF psABI 1.0 (2022-11) and 2.0-rc1 | `EM_RISCV` 243 | **Read in part** (the `e_machine` line, X3) |
| Linux Extensions to the gABI (<https://gitlab.com/x86-psABIs/Linux-ABI>, named by the x86-64 psABI) | `STT_GNU_IFUNC` value, `.note.gnu.property` and build-id notes, `PT_GNU_*` beyond the one named, GNU hash table, symbol version sections | **Not found** in the corpus; only its URL is printed in a footnote. Owner can supply it (`ROADMAP.md` D8) |
| gABI chapters 3, 6 and 7 (the "Archive File" format, the system library), and the processor-supplement chapter on core file notes | `ar` archives, core files | **Not found**: the corpus holds chapters 4 and 5 only; chapter 7 is cited by the gABI text but absent |
| Tool Interface Standard ELF 1.2, ELF-64 object file format (HP) | cross-checks | **Not found**; not needed, the gABI states both classes |
| MS-DTYP, other `[MS-*]`, UEFI | none | not used |

## gABI facts read (E)

Quotations of the gABI text are not copied; "line" is the line of `corpus\text\gabi.txt`. "(derived)" marks a number the
text implies and does not print.

| # | Fact | Where | State |
|---|---|---|---|
| E1 | Basic types and sizes. ELF32: Addr 4, Off 4, Half 2, Word 4, Sword 4. ELF64: Addr 8, Off 8, Half 2, Word 4, Sword 4, Xword 8, Sxword 8. Each is aligned to its size; structures carry explicit padding so that 8-byte members sit on 8-byte offsets and structure sizes are multiples of 4 or 8; no bit-fields are used | Figure 4-2, lines 38 to 72 | read |
| E2 | Structure layouts: the field **order** is printed for Ehdr, Phdr, Shdr, Sym, Rel, Rela, Dyn and Chdr, in C. **No offset or total size is printed.** From E1's alignment rule the offsets are (derived): **Ehdr32** ident 0, type 16, machine 18, version 20, entry 24, phoff 28, shoff 32, flags 36, ehsize 40, phentsize 42, phnum 44, shentsize 46, shnum 48, shstrndx 50, size **52**; **Ehdr64** ident 0, type 16, machine 18, version 20, entry 24, phoff 32, shoff 40, flags 48, ehsize 52, phentsize 54, phnum 56, shentsize 58, shnum 60, shstrndx 62, size **64**. **Phdr32** type 0, offset 4, vaddr 8, paddr 12, filesz 16, memsz 20, flags 24, align 28, size **32**; **Phdr64** type 0, **flags 4**, offset 8, vaddr 16, paddr 24, filesz 32, memsz 40, align 48, size **56**. **Shdr32** name 0, type 4, flags 8, addr 12, offset 16, size 20, link 24, info 28, addralign 32, entsize 36, size **40**; **Shdr64** name 0, type 4, flags 8, addr 16, offset 24, size 32, link 40, info 44, addralign 48, entsize 56, size **64**. **Sym32** name 0, value 4, size 8, info 12, other 13, shndx 14, size **16**; **Sym64** name 0, **info 4, other 5, shndx 6**, value 8, size 16, size **24**. **Rel32** offset 0, info 4 (**8**); **Rela32** adds addend 8 (**12**); **Rel64** (**16**); **Rela64** (**24**). **Dyn32** tag 0, value 4 (**8**); **Dyn64** (**16**). **Chdr32** type 0, size 4, addralign 8 (**12**); **Chdr64** type 0, reserved 4, size 8, addralign 16 (**24**). The ELF header's own `e_ehsize`, `e_phentsize`, `e_shentsize` fields exist to carry these sizes, and the text says a reader may meet larger or smaller control structures than it expects and "might ignore" extra information | Figures 4-3, 4-8, 4-12, 4-18, 4-23, 5-1, 5-9; lines 84 to 125 | order **read**, offsets and sizes **derived**; confirmed against real files in M4 (`measure.wsl`) |
| E3 | `e_type`: ET_NONE 0, ET_REL 1, ET_EXEC 2, ET_DYN 3, ET_CORE 4; OS-specific 0xfe00 to 0xfeff; processor-specific 0xff00 to 0xffff; core file contents unspecified | lines 134 to 150 | read |
| E4 | `e_machine`: the gABI's table runs from EM_NONE 0 to EM_AMDGPU 224 with reserved gaps (11 to 14, 16, 24 to 35, 121 to 130, 145 to 159, 182, 184, 225 to 242), then EM_RISCV 243. Values used by the rows: EM_386 3, EM_MIPS 8, EM_PPC 20, EM_PPC64 21, EM_ARM 40, EM_X86_64 62, EM_AARCH64 183, EM_RISCV 243. Other values are "reserved and will be assigned"; the crate keeps the raw number. Processor-specific names carry the machine name (`EF_<machine>_<flag>`) | lines 152 to 352 | read; table damage A1, A2 |
| E5 | `e_entry`, `e_phoff`, `e_shoff` are zero when the file has no entry point, program header table or section header table; `e_phnum` and `e_shnum` are zero when the table is absent; the table size is entry size times count; only the ELF header has a fixed position, sections and segments have no required order; a relocatable file needs no program headers, a file used for linking needs section headers, other files may lack them | lines 30 to 34, 369 to 399 | read |
| E6 | Escapes: if the section count is at least `SHN_LORESERVE` (0xff00), `e_shnum` is 0 and the count is in `sh_size` of section header 0 (otherwise that field is 0); if the section-name table's index is at least 0xff00, `e_shstrndx` is `SHN_XINDEX` (0xffff) and the index is in `sh_link` of section header 0. In ELF64 `sh_size` is 8 bytes. **No similar escape for `e_phnum` is in the text** | lines 397 to 407, 596 to 600 | read; a program-header-count escape is **not found** (A4) |
| E7 | `e_ident` (16 bytes): bytes 0 to 3 are 0x7f `E` `L` `F`; byte 4 `EI_CLASS` (0 invalid, 1 ELFCLASS32, 2 ELFCLASS64); 5 `EI_DATA` (0 invalid, 1 ELFDATA2LSB, 2 ELFDATA2MSB); 6 `EI_VERSION` (must be EV_CURRENT, 1); 7 `EI_OSABI`; 8 `EI_ABIVERSION`; 9 `EI_PAD` start, bytes reserved zero and to be ignored by readers. OSABI: 0 none, 1 HP-UX, 2 NetBSD, 3 GNU (alias Linux), 6 Solaris, 7 AIX, 8 IRIX, 9 FreeBSD, 10 Tru64, 11 Modesto, 12 OpenBSD, 13 OpenVMS, 14 NSK, 15 AROS, 16 FenixOS, 17 CloudABI, 18 OpenVOS; 64 to 255 is architecture-specific; the ABIVERSION meaning depends on OSABI, 0 if nothing is defined. The x86-64 loader-search note lists the header fields that make a file the "wrong attributes" candidate | lines 409 to 520 | read |
| E8 | Both encodings are two's complement; LSB puts the least significant byte at the lowest address, MSB the most significant. The encoding covers the container's structures **and** the data inside sections. The structures are meant to have the byte order of the running program | lines 466 to 576 | read |
| E9 | Section header table: an array of Shdr, entry 0 reserved (E12); every section has one header, a header may exist without a section; a section is one contiguous run of bytes (possibly empty); **sections do not overlap**; inactive bytes may exist between and around sections, contents unspecified. Special indices: SHN_UNDEF 0, SHN_LORESERVE 0xff00, SHN_LOPROC 0xff00 to SHN_HIPROC 0xff1f, SHN_LOOS 0xff20 to SHN_HIOS 0xff3f, SHN_ABS 0xfff1, SHN_COMMON 0xfff2, SHN_XINDEX 0xffff, SHN_HIRESERVE 0xffff; reserved indices have no header. Fields: `sh_name` (index into the section-name string table), `sh_type`, `sh_flags`, `sh_addr` (0 if not in memory), `sh_offset` (conceptual placement for NOBITS), `sh_size` (file size unless NOBITS), `sh_link`, `sh_info`, `sh_addralign` (0 and 1 mean none, else a power of two; `sh_addr` congruent to 0 modulo it), `sh_entsize` (0 if the section is not a table of fixed-size entries) | lines 594 to 744 | read |
| E10 | `sh_type`: NULL 0, PROGBITS 1, SYMTAB 2, STRTAB 3, RELA 4, HASH 5, DYNAMIC 6, NOTE 7, NOBITS 8, REL 9, SHLIB 10 (reserved, unspecified), DYNSYM 11, INIT_ARRAY 14, FINI_ARRAY 15, PREINIT_ARRAY 16, GROUP 17, SYMTAB_SHNDX 18; **12 and 13 are not in the table**; OS 0x60000000 to 0x6fffffff, processor 0x70000000 to 0x7fffffff, user 0x80000000 to 0xffffffff. A file may have one SYMTAB and one DYNSYM, one HASH, one DYNAMIC "currently" (may be relaxed); several STRTAB and REL or RELA sections | lines 746 to 858 | read |
| E11 | `sh_flags`: WRITE 0x1, ALLOC 0x2, EXECINSTR 0x4, MERGE 0x10, STRINGS 0x20, INFO_LINK 0x40, LINK_ORDER 0x80, OS_NONCONFORMING 0x100, GROUP 0x200, TLS 0x400, COMPRESSED 0x800; MASKOS 0x0ff00000; MASKPROC 0xf0000000; undefined bits are zero. COMPRESSED applies only to non-allocated sections and not to NOBITS | lines 881 to 1035 | read |
| E12 | Section header 0 holds all zeros, with `sh_size` and `sh_link` carrying the escapes of E6 when non-zero | lines 860 to 879 | read |
| E13 | `sh_link` and `sh_info` by type: DYNAMIC link = its string table, info 0; HASH link = the symbol table it applies to; REL and RELA link = the symbol table, info = the section the relocations apply to; SYMTAB and DYNSYM link = the string table, info = one more than the index of the last local symbol; GROUP link = the symbol table, info = the signature symbol's index; SYMTAB_SHNDX link = the symbol table | Figure 4-14, lines 1037 to 1052 | read |
| E14 | Compression: `SHF_COMPRESSED` sections start with a Chdr (ch_type, ch_size = uncompressed size, ch_addralign); in ELF64 a reserved word sits between type and size; `sh_size` and `sh_addralign` describe the compressed form. `ELFCOMPRESS_ZLIB` is 1; OS range 0x60000000 to 0x6fffffff, processor 0x70000000 to 0x7fffffff; zlib data begins right after the header and extends to the end of the section; relocations to a compressed section use offsets in the uncompressed data | lines 955 to 1027 | read |
| E15 | `SHT_GROUP`: data is a word array, the first the flag word (GRP_COMDAT 0x1, MASKOS 0x0ff00000, MASKPROC 0xf0000000), the rest section indices; `sh_flags` of the group is 0; legal only in `ET_REL`; the group's header precedes its members' headers; a member carries `SHF_GROUP`; link = symbol table, info = signature symbol index | lines 836 to 838, 1074 to 1126 | read |
| E16 | Special sections table (names, types, flags): `.bss`, `.comment`, `.data`, `.data1`, `.debug`, `.dynamic`, `.dynstr`, `.dynsym`, `.fini`, `.fini_array`, `.got`, `.hash`, `.init`, `.init_array`, `.interp`, `.line`, `.note`, `.plt`, `.preinit_array`, `.rel`name, `.rela`name, `.rodata`, `.rodata1`, `.shstrtab`, `.strtab`, `.symtab`, `.symtab_shndx`, `.tbss`, `.tdata`, `.tdata1`, `.text`. **All names with prefix `.debug` are reserved and their contents unspecified** by the gABI (so DWARF is another document, `dwarfkit`'s). A name's meaning is by convention; the crate finds sections by **type**, never by name, except to hand out `.debug_*` bytes by the name the caller asks for | lines 1128 to 1299 | read |
| E17 | String table: NUL-terminated strings; byte 0 is NUL and the last byte is NUL; index 0 is the empty or no name; an empty table (size 0) is allowed and then non-zero indices are invalid; an index may point into the middle of a string; strings may repeat and unreferenced strings are allowed. `sh_name` indexes the table of `e_shstrndx` | lines 1307 to 1334 | read |
| E18 | Symbol entry fields and the order in E2; index 0 is reserved all-zero (undefined). `st_info` = binding (`>> 4`) and type (`& 0xf`); `st_other` visibility is `& 0x3`, the other bits zero. Bindings: LOCAL 0, GLOBAL 1, WEAK 2, OS 10 to 12, processor 13 to 15. Types: NOTYPE 0, OBJECT 1, FUNC 2, SECTION 3, FILE 4, COMMON 5, TLS 6, OS 10 to 12, processor 13 to 15. Visibility: DEFAULT 0, INTERNAL 1, HIDDEN 2, PROTECTED 3. All LOCAL symbols precede the others and `sh_info` is the index of the first non-local | lines 1344 to 1608 | read |
| E19 | `st_shndx` holds a section index; if it is `SHN_XINDEX` the real index is the matching word of the `SHT_SYMTAB_SHNDX` section (one word per symbol, in order; the word is 0 for entries that are not XINDEX); the section is required if any symbol uses the escape; `DT_SYMTAB_SHNDX` gives its address for the dynamic table | lines 840 to 842, 1431 to 1435, 1622 to 1624, 2382 to 2384 | read |
| E20 | Symbol values: in relocatable files a section offset (or alignment for COMMON); in executables and shared objects a virtual address. SHN_ABS is absolute, SHN_COMMON is only legal in relocatable files | lines 1608 to 1655 | read |
| E21 | Relocation entry shapes (Rel, Rela per class, E2); `r_info` splits: ELF32 symbol = `i >> 8`, type = `i & 0xff`; ELF64 symbol = `i >> 32`, type = `i & 0xffffffff`; in a relocatable file `r_offset` is a section offset, in an executable or shared object a virtual address; the section's link is the symbol table and info the section modified; symbol index 0 means symbol value 0; relocation **types are processor-specific** and are not in the gABI | lines 1663 to 1757 | read |
| E22 | Program header: members per E2. Types: NULL 0, LOAD 1, DYNAMIC 2, INTERP 3, NOTE 4, SHLIB 5 (reserved, not ABI-conforming), PHDR 6, TLS 7, OS 0x60000000 to 0x6fffffff, processor 0x70000000 to 0x7fffffff. Rules: `p_filesz` not larger than `p_memsz` for LOAD; LOAD entries ascending by `p_vaddr`; INTERP at most once and before any LOAD; PHDR at most once and before any LOAD and only if the table is in the image; `p_align` 0 or 1 means none, else a power of two with `p_vaddr` congruent to `p_offset` modulo it; flags PF_X 0x1, PF_W 0x2, PF_R 0x4, MASKOS 0x0ff00000, MASKPROC 0xf0000000. `p_paddr` is unspecified for System V. The interpreter is a NUL-terminated path | lines 1787 to 1920, 1930 to 1971, 2100 to 2108 | read |
| E23 | Note information, in sections of type `SHT_NOTE` and segments of type `PT_NOTE`: each entry is `namesz`, `descsz`, `type`, `name`, `desc`; padding aligns the descriptor and the next entry (the text speaks of 8-byte words in ELF64 and 4-byte in ELF32; A3); `namesz` 0 means no name; a program must recognise name and type together; the ABI defines no descriptor meanings | lines 2012 to 2058 | read; measured (A3) |
| E24 | `PT_TLS`: `p_offset`/`p_vaddr`/`p_filesz` describe the TLS initialisation image, `p_memsz` the template, `p_flags` PF_R, `p_align` the alignment; the template is the sections with `SHF_TLS` | lines 2060 to 2074 | read; not interpreted beyond the fields |
| E25 | Dynamic section: entries are a signed tag and a value that is either an integer (`d_val`) or an address (`d_ptr`) (E2 sizes); the array ends with `DT_NULL`; except `DT_NULL` and the relative order of `DT_NEEDED`, order is free. Tags: NULL 0, NEEDED 1, PLTRELSZ 2, PLTGOT 3, HASH 4, STRTAB 5, SYMTAB 6, RELA 7, RELASZ 8, RELAENT 9, STRSZ 10, SYMENT 11, INIT 12, FINI 13, SONAME 14, RPATH 15, SYMBOLIC 16, REL 17, RELSZ 18, RELENT 19, PLTREL 20, DEBUG 21, TEXTREL 22, JMPREL 23, BIND_NOW 24, INIT_ARRAY 25, FINI_ARRAY 26, INIT_ARRAYSZ 27, FINI_ARRAYSZ 28, RUNPATH 29, FLAGS 30, ENCODING 32 **and** PREINIT_ARRAY 32 (the table prints both), PREINIT_ARRAYSZ 33, SYMTAB_SHNDX 34, LOOS 0x6000000D, HIOS 0x6ffff000, LOPROC 0x70000000, HIPROC 0x7fffffff. Kind rule: outside tags below `DT_ENCODING` and the range from `DT_HIOS` to `DT_LOPROC`, an even tag uses `d_ptr` and an odd tag uses `d_val` or nothing. **Addresses are virtual**: the file holds no relocations to correct them. `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH` values are offsets into the table at `DT_STRTAB`; `DT_STRSZ` is its size. DT_FLAGS: ORIGIN 0x1, SYMBOLIC 0x2, TEXTREL 0x4, BIND_NOW 0x8, STATIC_TLS 0x10. RPATH is level 2 and superseded by RUNPATH; RUNPATH wins when both exist | lines 2154 to 2432, 2472 to 2484 | read; conflict A2 |
| E26 | SysV hash table: `nbucket`, `nchain`, then `bucket[nbucket]`, `chain[nchain]`, all 4-byte words in both classes; `nchain` should equal the symbol count; lookup is `bucket[h % nbucket]` then `chain` links until the name matches or `STN_UNDEF`. The hash function `elf_hash` is given in C (4-bit shift, `0xf0000000` fold) | lines 2516 to 2552 | read. Known-value vectors for the function are **not in the text** |
| E27 | Init and fini arrays hold function pointers the size of the object's pointer; sizes come from the `*_ARRAYSZ` tags; the pointers are function-pointer values defined by the processor supplement (not necessarily plain addresses) | lines 2556 to 2618 | read; the crate hands out the bytes and the tags, no more |
| E28 | Base address, program loading, the GOT and the PLT are explained only by the processor supplements; this crate does not load or relocate anything | lines 1922 to 1928, 2084 to 2094, 2500 to 2512 | read; out of scope |

## Processor supplements: facts read (X)

| # | Fact | Where | State |
|---|---|---|---|
| X1 | AMD64: `e_machine` must be EM_X86_64, value 62 (a footnote prints 62); data encoding LSB. i386: the Intel386 document carries the class and machine words in the same way (only grep hits read) | `x86-64-psabi.txt` 2805 to 2826 | read (AMD64); i386 **not read in detail** |
| X2 | AMD64 **ILP32** objects (the x32 model) use `ELFCLASS32`, LP64 objects `ELFCLASS64`, with the same `e_machine` 62, so **class never follows from `e_machine`** | same | read |
| X3 | EM_ARM 40 (AAELF32), EM_AARCH64 183 (AAELF64, 0xB7), EM_RISCV 243 (RISC-V psABI); all agree with the gABI table | `aaelf32.txt` 864, `aaelf64.txt` 641, `riscv-psabi.txt` 832 | read |
| X4 | AMD64 program header types: `PT_GNU_EH_FRAME` and `PT_SUNW_EH_FRAME` 0x6474e550 (same value), `PT_SUNW_UNWIND` 0x6464e550; section type `SHT_X86_64_UNWIND` 0x70000001; section flag `SHF_X86_64_LARGE` 0x10000000. AArch64: `PT_AARCH64_ARCHEXT` 0x70000000, `PT_AARCH64_UNWIND` 0x70000001, `PT_AARCH64_MEMTAG_MTE` 0x70000002, `SHT_AARCH64_ATTRIBUTES` 0x70000003 | `x86-64-psabi.txt` 3495 to 3510, 2870 to 2880, 2850; `aaelf64.txt` 682, 2390 | read |
| X5 | `STT_GNU_IFUNC` is named in the AMD64, i386 and AArch64 documents, but **its numeric value is not printed**: the AMD64 text refers to "Linux Extensions to gABI" in a footnote. The program-property note (`GNU_PROPERTY_*`, the types in AMD64 Table 5.3) is named and its range values printed, but the **note's own layout** is in the same missing document | `x86-64-psabi.txt` 3062 to 3082, 3820 to 3850 | read; the numbers are **not found** and stay raw |

## Anomalies in the text, and conflicts

- **A1, the duplicate EM row.** The extracted `e_machine` table prints `EM_MMDSP_PLUS` 160 twice (one with an empty
  meaning) and repeats the 145 to 159 reserved row; the second 160 row carries the meaning ("STMicroelectronics 64bit VLIW
  Data Signal Processor"). Reading: one entry, 160. Two names share 168 (`EM_ECOG1`, `EM_ECOG1X`) and two share the
  `ELFOSABI_GNU`/`ELFOSABI_LINUX` value 3. A row for 225 to 242 prints no name. The crate keeps the number.
- **A2, `DT_ENCODING` and `DT_PREINIT_ARRAY` both print as 32** (E25). `DT_ENCODING` is the lower bound of a range
  ("values greater than or equal to `DT_ENCODING` and less than `DT_LOOS`" follow the even/odd rule), so the same number
  is both the range's start and a real tag. The crate keeps tag 32 as `PREINIT_ARRAY`; the range rule starts there. Both
  `DT_PREINIT_ARRAY` and `DT_PREINIT_ARRAYSZ` (33) are even/odd consistent.
- **A3, note padding.** E23 says an ELF64 note is made of 8-byte words, but its figure draws the three header fields as single words.
  The text's own reason for padding is that the descriptor and the next entry be aligned, so offsets are aligned, not the two sizes.
  Real files were measured ("Real files"): the unit follows the declared alignment, not the class.
- **A4, no escape for `e_phnum`.** The text defines an escape for the section count and the name index (E6) but none for
  the program-header count, and the `e_phnum` field is 16 bits. Whether a convention exists for more than 65,535 segments
  is **not found** in this corpus; the crate does not handle one and a real file that needs it would show up in M4.
- **A5, the table of special sections** names section *types* and *flags* by convention and says some columns "see
  below"; the crate never decides anything from a section's **name**.
- **A6, sections do not overlap, and files do have gaps** (E9). The gABI states both as properties of conforming files.
  Real linked files were not examined for overlap; `shdr.overlap` therefore reports and never refuses (the `pekit`
  lesson: a hard refusal that nothing depends on was a bug).
- **A7, the gABI is a 2013 draft** with later "Recent Changes" notes (SHT_SYMTAB_SHNDX use with any symbol table,
  `DT_SYMTAB_SHNDX`), and some pages are placeholders for processor material. It is the corpus's gABI; a newer draft is
  not known to exist here.

## Not found

- The Linux Extensions to the gABI and the GNU ELF extensions: `STT_GNU_IFUNC`'s value, `.note.gnu.build-id`, the
  `.note.gnu.property` layout and its type numbers, `.gnu.hash`, GNU symbol versioning (`SHT_GNU_verdef`, `verneed`,
  `versym`), and any `PT_GNU_*` other than `PT_GNU_EH_FRAME`. AAELF32 4.1.1 names "Symbol versioning sections" for the Arm
  platform standard (only its headings are in `corpus\index.json`; **not read**).
- Core file note layouts (`NT_PRSTATUS` and its relatives): the gABI says core contents are unspecified.
- The `ar` archive format (gABI chapter 7) and the system-library chapter.
- A published test vector or example file for any structure above. Every image in the tests is hand-built from E1 to
  E27, or a real file measured in M4.
- A known-answer value for the SysV `elf_hash` function (E26).
- The ELF-64 object file format document by name, TIS ELF 1.2: not needed.
- A DWARF document: not this crate's; see `D:\reference\dwarf` and `dwarfkit`.

## Unverified (carry into the rows)

- Every derived offset and structure size in E2 until `measure.wsl` compares `e_ehsize`, `e_phentsize` and `e_shentsize`
  and the section entry sizes of real files with them.
- The note header word size in ELF64 is taken as 4 bytes (it fits every measured file, A3).
- That a real file never needs a program-header-count escape (A4).
- That the gABI's "sections do not overlap" holds in real linked files (A6).
- Trademark status of the name (not checked; `PLAN.md` records what was checked).

## Hostile-input caps an ELF reader needs

The documents state almost no limits, so the caps are this crate's, each named in `ROADMAP.md` (`hostile.*`) and
owner-tunable (D4). Proposed defaults; the crate returns an error for anything above, never truncates silently.

| Input | Stated by the gABI | Crate cap or rule |
|---|---|---|
| File size | none (offsets are 4 or 8 bytes by class) | Arithmetic in `u64`; every `offset + length` is checked against the buffer length before use; no file field is cast to `usize` before the check |
| `e_ehsize`, `e_phentsize`, `e_shentsize` | the reader may ignore extra bytes (E2) | Smaller than the structure: error only when that table is read; larger: tolerated; a wrong `e_ehsize` is a violation |
| `e_phnum` | 16-bit field | At most 65,535 by its width; the table `phentsize * phnum` must fit the buffer before the first entry is touched; entries are read lazily, no `Vec` sized by the field |
| `e_shnum` (escaped) | none; 8-byte `sh_size` in ELF64 (E6) | Cap `MAX_SECTIONS` (proposed 1,048,576); the table must fit the buffer; the escaped count is a `u64` that is compared before any cast |
| Section `sh_offset`, `sh_size` | contiguous, may not overlap (E9) | Checked `u64` range inside the buffer on access; `SHT_NOBITS` never checked; overlap and gaps reported, not refused |
| `sh_entsize`, `p_align`, `nbucket` | 0 means "none" | Never a divisor unchecked; 0 entry size falls back to the structure size and is reported |
| Symbol count | `sh_size / sh_entsize` | Derived from the bytes, never stored; iteration is lazy |
| String index | within the table, NUL-terminated (E17) | Index below size; the NUL search stops at the section end; no NUL is an error; no allocation |
| Notes | 3 words then name and descriptor (E23) | At least 12 bytes of progress per note; `namesz`, `descsz` and their padded sums in `u64`; stops at the end; `MAX_NOTES` (proposed 1,048,576) per walk |
| Dynamic entries | ends at `DT_NULL` (E25) | `MAX_DYNAMIC` (proposed 65,536) entries; end of segment without `DT_NULL` is reported; each string offset checked against `DT_STRSZ` and the buffer; address to offset mapping through `PT_LOAD` with checked arithmetic |
| Hash chains | `nchain` steps at most by construction (E26) | Walk at most `nchain` steps and never more than the buffer allows; `nbucket` 0 gives no lookup |
| Section groups | words after the flag word (E15) | Lazy; length must be a multiple of 4 |
| Compressed sections | `ch_size` is the uncompressed size | **`ch_size` never sizes an allocation**: the crate does not decompress (D3) |
| Strings returned | none | Borrowed slices of the input; no copies |

## Real files

Measured 2026-12-05 over files on this machine, read-only, nothing copied or stored (`tests/real.rs`, gated on
`ELFOBJKIT_REAL_DIR`, optional report path `ELFOBJKIT_REAL_REPORT`). The Arch Linux WSL 2 distribution is reached as
`\\wsl$\archlinux`. A subagent built the harness and measured; the coordinator reran `usr\bin` and `usr\lib` after adding the M3
readers. **No file was refused by `Elf::parse` in any run.**

| Where | ELF files | Notes |
|---|---|---|
| `\\wsl$\archlinux\usr\bin` | 1,459 | all ELF64, little-endian, x86-64; 1,435 `ET_DYN`, 24 `ET_EXEC`; OS ABI 0 (1,382) and 3 (77) |
| `\\wsl$\archlinux\usr\lib` (whole tree) | 4,062 | 4,028 ELF64 and 34 ELF32; 9 big-endian (Go test data and clang runtime objects); 1,003 `ET_REL`, 37 `ET_EXEC`; 4 unreadable files; 39 files under `wsl\drivers` could not be listed (access denied over 9P) |
| `D:\code\berkit\target\thumbv6m-none-eabi` | 90 | ELF32 ARM relocatable objects written by `rustc` (subagent run) |

What the files settled:

- **E2, derived sizes: confirmed.** `e_ehsize`, `e_phentsize`, `e_shentsize` equal 64/56/64 (ELF64) and 52/32/40 (ELF32), and `sh_entsize` of
  `SYMTAB` and `DYNSYM` equals 24 and 16, in every file; `REL`, `RELA` and `DYNAMIC` entry sizes (8/16, 12/24, 8/16) never differed. The
  harness fails when a derived size is changed (`measure.wsl` mutation). The program, section, `LOAD` and `NOTE` counts the crate reads
  agreed with `readelf` for every file in `/usr/bin` and every file listed in `/usr/lib` by the subagent (fields beyond the counts were not
  cross-checked).
- **A3, note padding: real files follow the gABI's alignment; an earlier claim here that they did not was wrong.** The first measurement
  padded `namesz` and `descsz` separately, in the crate and in the "independent" hand walk alike, so it could not see the error. Offsets
  are counted from the start of the section or segment: the descriptor at `12 + namesz` rounded up to the unit, the next note after the
  descriptor rounded up again, so with unit 8 a "GNU" descriptor is at 16. The unit is the declared alignment (8 when `sh_addralign` or
  `p_align` is 8, else 4), not the file class. Over 5,771 ELF files under the Arch WSL `/usr`, that rule consumes all 24,739 note
  sources (26,978 notes); always 4 consumes 24,695, by class 13,919, always 8 13,885. One distribution, mostly x86-64, 38 ELF32 sources.
- **Field values against GNU `readelf` 2.47** (`tests/readelf.rs`): 1,034 files (513 linked, 521 relocatable) and about 14.4 million
  values. The one disagreement left is little-endian ELF64 MIPS `r_info` (31 entries of one object, `ROADMAP.md` D10). Not compared:
  RELR sections (not read), note descriptor contents, group members, hash tables, `violations()`. This replaces the sentence above that
  only counts were cross-checked.
- **Violations, none in any linked file.** Only three kinds occur, all in non-toolchain objects: 344 guile `.go` files (OS ABI 255, machine
  0; an unnamed section at offset 0 covers the ELF header and program header table, the symbol table's first entry is not null and a
  local symbol follows a global one; `readelf` shows the same layout) and 2 Go test files whose dynamic array has no `DT_NULL`.
- **Escapes: none seen** (`e_shnum` 0, `e_shstrndx` 0xffff, `e_phnum` 0xffff).
- **Compression:** 5 files (Go test data) have `SHF_COMPRESSED`: 16 `ZLIB` (`ch_type` 1) sections and 5 with `ch_type` 2, kept raw.
- **An empty `PT_INTERP` segment** (`p_filesz` 0) occurs in 2 Go test files; the first version of `interp()` refused them. It now returns an
  empty path (a hard refusal nothing depends on, the `pekit` lesson).
- **Read cost:** a single large `fs::read` over `\\wsl$` failed with "out of memory"; the harness reads in 8 MiB pieces.
- **Not measured:** other ELF64 systems (non-Linux OS ABIs), big-endian ELF64, `.rlib` archive members (the toolchain's `rustlib`
  `x86_64-unknown-linux-gnu` directory holds 27 `.rlib` and 8 `.a` files, which are `ar` archives of ELF members; this crate does not read
  archives), and any other `target` directory under `D:\code` (the scan did not finish).

## Build notes (M1, 2026-12-04)

What the code reads, and the choices made where the documents are silent. Every image in the tests is **hand-built** from
E1 to E8 with the offsets written out in `tests/common/mod.rs`; none is from a real file, so the derived offsets of E2 are
still only as checked as the gABI's field order allows (`measure.wsl` confirms them).

- Input is `&[u8]` (`ROADMAP.md` D2 is still open); every table is located and range-checked, never copied.
- E7: class and byte order come from `e_ident` only. `EI_VERSION` other than 1 and non-zero padding are reported violations; a
  class or data byte other than 1 and 2 is the only identification failure besides the magic.
- E5, E6: `e_phoff` 0 or `e_phnum` 0 means no program header table; `e_shoff` 0 means no section header table. `e_shnum` 0
  with a non-zero `e_shoff` is read as the section-count escape (`sh_size` of section header 0), as the gABI says; an escaped
  count below 0xff00 is reported. A file whose `e_shnum` is 0 and `e_shoff` is non-zero but which was **not** written to use
  the escape would be read as one: the escaped count is then whatever header 0 holds (often 0, which gives no table).
- E6: `e_shstrndx` 0xffff reads `sh_link` of header 0. The index is checked against the section count when names are asked
  for (`Header::section_names_index`), not when the header is parsed; `e_shstrndx` values from 0xff01 to 0xfffe are plain
  indices (and out of range for any real count).
- E2: `e_phentsize` and `e_shentsize` smaller than the structure are an error only when that table is located; larger
  values are accepted; `e_ehsize` is reported when it differs from 52 or 64 and never refused.
- Caps (this crate's, owner D4): 1,048,576 sections; 65,535 program headers; 65,536 dynamic entries and 1,048,576 notes are
  declared in `Limits` for M3.
- Machine names are the subset 0, 3, 8, 20, 21, 40, 62, 183, 243 (E4, X1, X3); everything else is raw.

## Build notes (M2, 2026-12-05)

- E22: program headers are read at the derived offsets (ELF64 puts `p_flags` second) and widened to `u64`; segment file bytes are
  `p_offset .. p_offset + p_filesz`, checked on access. The loader rules (`p_filesz` above `p_memsz` for `PT_LOAD`, `PT_LOAD`
  ascending by `p_vaddr`, `PT_INTERP` and `PT_PHDR` at most once and before the first load, `p_align`) are reported violations.
  Equal `p_vaddr` values count as ascending (the text says "ascending order", which the crate reads as non-decreasing). The
  congruence rule is applied to `PT_LOAD` only (the text ties it to loadable segments); a bad `p_align` on any type is reported.
- E9, E10: section bytes are `sh_offset .. sh_offset + sh_size`; `SHT_NOBITS` and `SHT_NULL` sections have none and their offsets
  are never read (the text calls the NULL entry's other members undefined). Section 0 is returned as an ordinary header; a
  non-zero type or `sh_info` there is reported (E12). Overlap is reported between sections and against the ELF header and the two
  header tables; the crate sorts the section ranges (an allocation bounded by the table, which is itself bounded by the buffer and
  the cap) and reports each later section against the furthest-reaching earlier one.
- E13: `sh_link` is a section index for `DYNAMIC`, `HASH`, `REL`, `RELA`, `SYMTAB`, `DYNSYM`, `GROUP` and `SYMTAB_SHNDX`; `sh_info`
  is one for `REL`, `RELA` and any section with `SHF_INFO_LINK`. A value of 0 is "no section"; a value at or above the section
  count is reported and reads as absent. A 0 in `sh_info` of a relocation section is not a violation.
- E14: the compression header is 12 bytes in ELF32 and 24 in ELF64 (derived); `ch_size` is returned and never used to size
  anything. E15: a group section is the flag word followed by section indices; a size that is not a multiple of 4, or under 4,
  is an error on access.
- E17: a name lookup stays inside the name table's bytes; index 0 is the empty name even in an empty table; an index at or past the
  size, or a string with no NUL before the table's end, is an error. The name table's section type is **not** checked at M2.
- Not read at M2: symbol, relocation, note and dynamic sections (M3), the hash table (M3), `PT_NOTE` and `PT_DYNAMIC` contents.

### Build notes: strings and symbols

- E17: a string lookup stays inside the section's own bytes (the table is the section, not the buffer after it). Index 0 is the empty string even in an empty table. An index at or past the size is `BadStringIndex`; no NUL before the end is `Unterminated`. The table-wide rule that the first and last byte are NUL is a reported violation (`StringTableFirstByte`, `StringTableLastByte`); a zero-length table is permitted by E17 and breaks neither rule. `string_table` checks `sh_type == SHT_STRTAB` (E10); `section_name` (M2) still does not check the type, as recorded in the M2 notes.
- E2, E9, E18: a symbol table's entry size is always the structure size of the class (16 for ELF32, 24 for ELF64, derived). `sh_entsize` of 0, smaller or larger is the reported violation `SymbolEntsize`; the count is `sh_size / structure size` rounded down (computed with a constant divisor, `sh_entsize` is never a divisor); the bytes after the last whole entry are `SymbolPartialTail` and are never read. No allocation depends on the count; entries are read one at a time and the table is a borrowed slice of the file. A symbol table of type other than `SHT_SYMTAB`/`SHT_DYNSYM` (including `SHT_NOBITS`-typed) is `NotSymbolTable`; a size or offset leaving the buffer is `OutOfBounds` on access.
- E18: `st_info` binding is `>> 4` and type `& 0xf`; visibility is `st_other & 3` and the whole `st_other` byte is kept. Bindings 0 to 2 and types 0 to 6 are named; 10 to 12 are OS-specific, 13 to 15 processor-specific, the rest of the 4-bit range reserved (bindings 3 to 9, types 7 to 9). No other type is named; in particular nothing is named `GNU_IFUNC` (X5): type 10 is classified OS-specific and its raw value is kept.
- E9, E19: `st_shndx` is classified as UNDEF 0, ABS 0xfff1, COMMON 0xfff2, XINDEX 0xffff, processor-specific 0xff00 to 0xff1f, OS-specific 0xff20 to 0xff3f, other reserved values (0xff40 to 0xfff0, 0xfff3 to 0xfffe), anything else a section index. For the escape the crate takes the first `SHT_SYMTAB_SHNDX` section whose `sh_link` equals the symbol table's index (E13: its link is the symbol table) and reads the `Elf32_Word` at `4 * symbol index` in the file's byte order; no such section is `MissingSection`, a section too short for that entry is `Truncated`, both only for escape entries. A table with no escapes never needs the section. `SectionOfType` scan is linear in the section count (capped by `Limits`).
- E13, E18: `sh_info` is the first non-local symbol. Reported: a `STB_LOCAL` symbol at index >= `sh_info` (`LocalAfterFirstNonLocal`), a non-local symbol below it (`NonLocalBeforeInfo`), `sh_info` above the symbol count (`SymbolInfoBeyondTable`; equal to the count means every symbol is local and is fine). Per-entry rules report the first offender only so the result stays bounded. Symbol 0 is exempt from the order rules and has its own check (`SymbolFirstNotNull`: any non-zero field). An empty table is not reported for lacking a symbol 0.
- E13, E17: a symbol's name is looked up through `sh_link` (via `Elf::linked_section`), which must be `SHT_STRTAB`; `st_name` 0 is no name and needs no string table. The string table and the extended-index section are located when the table is opened but their failures are returned only when a name or an escape is asked for, so a damaged link does not hide the symbols.
- E10: tables are found by type (`sections_of_type`), never by name; more than one `SHT_SYMTAB` or `SHT_DYNSYM` is kept and not reported; `symtab()`/`dynsym()` return the first.

### Build notes: relocations and section bytes

- E2, E21: entries are read at the derived sizes: `Rel` 8 (ELF32) and 16 (ELF64), `Rela` 12 and 24. `r_offset` is at 0, `r_info` at 4 (ELF32) or 8 (ELF64), `r_addend` at 8 (ELF32) or 16 (ELF64). The size comes from the structure, never from `sh_entsize`; the whole entry is bounds-checked against the section's bytes. Still **derived**; `measure.wsl` confirms.
- E21: `r_info` splits per class: ELF32 symbol = `i >> 8`, type = `i & 0xff`; ELF64 symbol = `i >> 32`, type = `i & 0xffffffff`. Both are returned as `u32` plus the whole `r_info` as `u64`. The type is only a number: relocation types are processor-specific (E21), so the crate has no name, table or constant for any of them; a test greps the sources for `R_` constants and for naming functions.
- E21, E2: the addend of `SHT_RELA` entries is signed (`Elf32_Sword`, `Elf64_Sxword` in the gABI's struct listing): it is returned as `i64`, sign-extended from 32 bits in ELF32. `SHT_REL` entries have no addend field (it is implicit in the location) and report `None`.
- E21: `r_offset` is a section offset in a relocatable file and a virtual address otherwise; the crate returns the raw value and does not decide which, and applies nothing (invariant 8). Composed (consecutive same-offset) records are listed as they are, not merged.
- E13: `Relocations::symbol_table` is `Elf::linked_section` (sh_link) and `target` is `Elf::info_section` (sh_info); 0 or at/above the section count reads as `None` (and the out-of-range case is the existing M2 violation). Symbol index 0 (`STN_UNDEF`) in an entry is returned as 0, not resolved. The crate does not check that the linked section is a symbol table (the type check belongs to the symbol rows).
- E2, E9: `sh_entsize` differing from the structure size (including 0) and an `sh_size` that is not a multiple of the structure size are **reported** (`RelocationEntrySize`, `RelocationSizeNotMultiple`), never refused; entries are still listed at the structure's size and trailing bytes are not listed.
- Allocation: reading is lazy, one entry per call, nothing sized by a file field; `len` is `bytes.len() / entry_size`, bounded by the buffer.
- E16, E14: `Elf::section_by_name` finds a section by exact byte-equal name (via `section_name`) and returns the first one in table order; any section works, `.debug_*` and `.zdebug_*` get no special treatment, no alias between the two prefixes, no prefix or case matching. The empty name matches nothing. Bytes are `section_bytes` exactly as in the file (NOBITS gives empty); `compressed` is `sh_flags & SHF_COMPRESSED` (0x800) only (other bits, including others in the same word, do not count); `byte_order` is the file's `EI_DATA`. A compressed section's bytes include the compression header; `Elf::compression` (M2) parses it. Nothing is decompressed.
- E17: during a name search a section whose own name cannot be read (index outside the table, no NUL) is skipped; if nothing then matches, the first such error is returned instead of `Ok(None)`, because the missing section may be the unreadable one. A match found before or after a bad name is returned normally. A file with no name table (`e_shstrndx` 0) or no section headers finds nothing (`Ok(None)`).
- Out of bounds: a matched section whose `sh_offset + sh_size` leaves the buffer (or overflows) is `Error::OutOfBounds`, not a miss.
- `debug.no-dwarf`: PLAN.md/E16 say DWARF is `dwarfkit`'s (E16: the gABI reserves the `.debug` prefix and says nothing of its contents). The test greps every `src/*.rs` (case-insensitive) for LEB128 (`leb128`, `uleb`, `sleb`), `abbrev`, `dw_tag`/`dw_at_`/`dw_form`/`dw_lns`/`dw_lne`/`dw_op_`/`dw_ut_`/`dw_children`, line-program, compile-unit and unit-header words, and rejects module file names containing `dwarf`, `leb` or `line`. This is a vocabulary check, not proof: it catches an honest implementation, not an obfuscated one.

### Build notes: notes

- The three header words (namesz, descsz, type) are read as 4-byte words in the file's byte order in both classes (E23, A3); this fits every measured file.
- The padding unit is a setting of the walk (NotePadding). Default `Gabi` follows the text of E23: 4 for ELF32, 8 for ELF64. Which unit real ELF64 files use is NOT claimed (A3, measure.notes).
- Padding is counted from the start of the name and from the start of the descriptor (each size rounded up to the unit), not as alignment of the note start or of the descriptor address. A third reading (absolute alignment, which with a 12-byte header and unit 8 would give name padding of 4 mod 8) is another possibility the gABI text does not exclude; not implemented, unverified.
- The name is the first namesz bytes with one trailing NUL removed if present; namesz 0 gives an empty name; a name without NUL is returned raw. The descriptor is exactly descsz bytes, never interpreted (Linux/GNU note layouts are not in the corpus, X5).
- Where E23 is silent: padding after the last descriptor may run past the end (the last note may be unpadded) and is clamped; the name's padding running past the end is an error only through the descriptor check (descriptor start beyond the end is an error even for descsz 0).
- Each note advances at least 12 bytes; fewer than 12 bytes left is Error::Truncated{need:12,have}; a name or descriptor leaving the bytes is Error::OutOfBounds ("note name"/"note descriptor", offsets relative to the walked bytes); the first error ends the walk (the iterator then returns None). More than Limits::max_notes notes gives Error::TooMany{what:"notes",count:max+1,cap}. No allocation depends on a file field; sizes are u32 widened to u64 with checked sums.
- Unit 0 passed to Notes::new reads as 4 (not a divisor).

### Build notes: dynamic section and hash table

- E25, E2: dynamic entries are read at tag 0 and value 4 (ELF32, 8 bytes) or tag 0 and value 8 (ELF64, 16 bytes), derived like
  the rest of E2. The tag is signed (sign-extended from 32 bits in ELF32); the value is kept as one u64 for both `d_val` and
  `d_ptr` and the tag says which it means. `sh_entsize` of a `SHT_DYNAMIC` section is not consulted.
- E25: the array is taken from the first `SHT_DYNAMIC` section; if there is none, or its bytes cannot be read, from the first
  `PT_DYNAMIC` segment. The walk ends at the first `DT_NULL` (not counted as an entry, its value ignored) or at the end of the
  bytes (violation `DynamicNotTerminated`; bytes after the last whole entry are `DynamicTrailingBytes`). More than
  `max_dynamic_entries` entries before a `DT_NULL` is `Error::TooMany` (the caps table says never truncate silently); exactly
  the cap is allowed. The count is found by one bounded walk when the value is built.
- A2 / tag kinds: tags 0 to 30 and 32 to 34 are named and typed from the table column (SYMBOLIC, TEXTREL, BIND_NOW, NULL are
  "ignored"). Tag 31 is not in the table: unnamed, kind Unspecified. 32 is named PREINIT_ARRAY (address); the constants
  `DT_ENCODING` and `DT_PREINIT_ARRAY` are both 32. The even/odd rule (even = address, odd = value) is applied from 32 through
  `DT_HIOS` inclusive (the text: values at or above DT_ENCODING and below DT_LOOS, plus the whole LOOS..HIOS range) and from
  `DT_LOPROC` through `DT_HIPROC` inclusive; the gap between HIOS and LOPROC, negatives and anything above HIPROC are
  Unspecified. Reading chosen: "do not follow these rules" for tags below ENCODING and in the HIOS..LOPROC gap means no rule.
  OS and processor tags beyond the table stay raw and unnamed.
- E25: `DT_FLAGS` keeps all 64 bits; the five named bits are the gABI's; bits above 0x10 are "unnamed" (the GNU DT_FLAGS_1 and
  such are in the missing Linux extensions and are not named).
- E25, E27: RELA/REL/JMPREL/INIT_ARRAY/FINI_ARRAY/PREINIT_ARRAY are returned as `AddrSize { addr, size: Option, entsize: Option }`
  and DT_INIT/DT_FINI as the address; nothing is mapped, checked or applied. First entry with a tag wins for duplicates (RPATH
  and RUNPATH both returned; the RUNPATH-wins rule is the caller's).
- E25 strings: `DT_STRTAB` is a virtual address. The table is `DT_STRSZ` bytes at that address, which must lie entirely inside
  the file-backed part (`p_vaddr .. p_vaddr + p_filesz`) of ONE `PT_LOAD` (first qualifying segment wins; memsz is not used);
  file offset = `p_offset + (addr - p_vaddr)`, all checked in u64, then range-checked against the buffer. Non-LOAD segments never
  map. A string index at or past `DT_STRSZ` is `BadStringIndex`, a string unterminated inside `DT_STRSZ` is `Unterminated`
  (even if a NUL follows in the file); each DT_NEEDED item is its own Result, so one bad entry does not hide the others. The
  table is mapped once per `needed()` call, not per entry. Choice (not stated by the gABI): the whole STRSZ range must be
  mapped, not just the start; a hostile STRSZ larger than the segment therefore refuses every string.
- E26: the table is `nbucket`, `nchain`, buckets, chains in 4-byte words in the file byte order for both classes; the section
  (or, via `DT_HASH`, the mapped range of 8 + 4 * (nbucket + nchain) bytes) must hold all of them or it is `Truncated` (computed
  in u64, no allocation). Lookup takes a caller closure `is_match(symbol_index)` (the symbol table is M3's `sym.*`, not this
  type's), computes `elf_hash % nbucket` with `checked_rem` (nbucket 0 gives None, no division), asks at most `nchain`
  candidates, stops at STN_UNDEF, and stops after asking a candidate whose chain index is at or past nchain. A bucket value at or past nchain is
  still passed to the closure once (the caller's symbol table bounds it).
- E26 `elf_hash`: the C function stops at NUL, so does ours. The gABI types h as `unsigned long`; we use 32-bit wrapping
  arithmetic (the table words are 32 bits and the result must be portable). The two readings differ only if `(h << 4) + c`
  exceeds 32 bits (e.g. h = 0x0fffffff, c = 0xff), which short ordinary names never reach. Unverified against real files.
  Test vectors are hand-evaluated in the test comments ("", a, ab, abc, abcdefg, abcdefgh, NUL stop, z, zz) and were
  cross-checked by running the printed C function in a scratch script.

## Build notes (review round, 2026-12-13)

- Two further caps are this crate's. `MAX_NAME_LEN` (65,536 bytes without the NUL; `Limits::max_name_len`) bounds the search for a
  string's NUL, and a longer name is `Error::NameTooLong`; the longest symbol name seen under `/usr/lib` and `/usr/bin` of an Arch
  Linux system was 1,995 bytes. The last NUL of a string table is found once, so a lookup past it fails without a search.
  `MAX_SCANNED_SYMBOLS` (16,777,216; `Limits::max_scanned_symbols`) bounds the entries `symbol_violations` reads over all symbol
  tables together, because any number of section headers may cover the same bytes; passing it is `Violation::SymbolScanLimit`.
- `Elf::symbol_table(i)` still searches the section table for the extended-index link on each call, so a caller that loops over every
  table pays quadratic time on a crafted file.
- Allocation: the probe's bounds are 1,024 bytes for readers that return no violations, and 4,096 + 48 bytes per input byte for the
  `Vec<Violation>` readers; the worst measured is 18.7 bytes per input byte.
- `Elf::symbol_table(i)` no longer scans the section headers for the `SHT_SYMTAB_SHNDX` link on each call. The first call builds a
  map from `sh_link` to the first extended-index section, kept in a `OnceLock` on the `Elf` (at most one entry per header), so each
  later call is a lookup; the result is unchanged (the first matching section wins). With 80k symbol-table headers and the matching
  extended-index section last, looping `symbol_table` over every index took 0.21 s in a debug build after the change; before it, the
  run was stopped after more than 4 minutes.
- Not cached: the position of the last NUL of a string table is found once per `Elf` (section names), per `SymbolTable` or per
  `StringTable`, so rebuilding a table for every lookup rescans an unterminated tail each time (64 MB: about 21 ms per fresh table in
  release). `string_at` and `StringTable::new` use the default name cap (64 KiB) and cannot be raised by the caller; a
  `with_cap` constructor would be additive.

## Second `readelf` comparison (2026-12-19)

`tests/readelf2.rs` (gated; `cargo test --test readelf2 -- --nocapture`, about 22 minutes) compares every ELF file under the Arch WSL `/usr`
(5,771 files, 2,556,595 values) with GNU `readelf`: section flags (the 11 gABI letters), section by name and section bytes (including
`.debug_*`, notes, hash and compressed sections), compression headers, section groups, SysV hash tables, notes by section and by segment,
the interpreter, and `violations()` against readelf's own warnings. Everything agrees except two points, both judged in readelf's favour and
recorded as expected cases (ROADMAP D11): 2 Go test files whose `PT_INTERP` has size 0 (the crate returns an empty path, readelf finds none)
and 356 guile `.go` files whose `SHT_DYNAMIC` `sh_link` is 0 (the gABI makes it the string table). Both rules were then added to the crate
(`EmptyInterpSegment`, `EmptyDynamicSegment`, `DynamicLinkNotStringTable`) and the comparison asserts agreement; the empty-path read of an empty
`PT_INTERP` stays, as a documented choice. The guile files
also overlap the ELF header with an unnamed section, which readelf does not warn about and the crate does. Not compared: property-note
contents, ELF32 or big-endian hash and group tables (none exist in the distribution), GNU hash, `.zdebug_*` decoding.

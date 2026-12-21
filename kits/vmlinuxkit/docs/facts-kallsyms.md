# kallsyms, ksymtab, banner and IKCONFIG facts

Research facts recorded 2026-12-05 for `ROADMAP.md` anchors. Source files were read at release tags through raw.githubusercontent.com. Nothing here is copied from kernel source or from a third-party tool: structure facts are paraphrased with the file and tag they were read at. Re-verify a value against its source before it becomes a parser constant.

Research notes for `vmlinuxkit`. Source: public Linux tree, read at tags via raw.githubusercontent.com
(files fetched with curl and read directly; tag named on each fact). Nothing copied; structure facts
paraphrased. Release-of-introduction dates come from `git log` on the path plus a GitHub compare
bisect over release tags (commit shas given so they can be re-checked). Tags up to v7.4-rc5 exist as of
this session (2026-12); v7.0 / v7.3 are real releases.

Not reached / not done: elixir.bootlin.com (page returned navigation only), git.kernel.org (403).
Not read: x86/arm 32-bit relocation details, the `.note.gnu.build-id` generation, `Documentation/` KASLR
prose beyond mm.rst, arch ports other than x86/arm64/arm.

---------------------------------------------------------------------------------------------------

## 1. kallsyms

Files: `scripts/kallsyms.c` (generator, reads `nm`-style map `addr type name`, writes assembler),
`kernel/kallsyms.c` (reader), `kernel/kallsyms_internal.h` (extern declarations; present from v6.0, absent v5.15 where the externs lived in kernel/kallsyms.c),
`include/linux/kallsyms.h` (public API; `KSYM_NAME_LEN` = 512 there since v6.1, was 128 before).
Final link: `scripts/link-vmlinux.sh` runs the generator on a temporary vmlinux 2-3 times until the
table size converges (v7.0 comment lines 224-262).

### 1.1 Tables emitted (v6.12 `scripts/kallsyms.c`, write_src), all in `.rodata` ("a")

| Symbol | Element | Count | Meaning |
|---|---|---|---|
| kallsyms_num_syms | u32 (`.long`) | 1 | number of symbols N |
| kallsyms_names | u8 stream | variable | per symbol: length prefix + compressed token bytes |
| kallsyms_markers | u32 | ceil(N/256) | markers[k] = byte offset in `names` of symbol index 256*k |
| kallsyms_token_table | NUL-terminated strings | 256 strings | fully expanded text for each token code 0..255 |
| kallsyms_token_index | u16 (`.short`) | 256 | byte offset of code c's string within token_table |
| kallsyms_offsets | s32/u32 (`.long`) | N | address of symbol i, encoded, see 1.3 |
| kallsyms_relative_base | pointer-size (`.quad`/`.long`) | 1 | `_text + k` (v4.6-v6.19 only) |
| kallsyms_seqs_of_names | 3 bytes | N | name-sorted rank -> address-order index, 24-bit big-endian |

Alignment: each table label is preceded by `.align 8` (64-bit, `PTR`=`.quad`) or `.align 4` (32-bit) through
v4.20 (read at v4.5, v4.6, v4.19, v4.20), by `.balign 8` or `.balign 4` from v5.0 to v6.19, and by `.balign 4`
everywhere from v7.0 (relative_base gone). GNU as reads `.align` as a byte count on x86 ELF, s390 and SPARC but as
a power of two on arm and PowerPC among others (`sources.md`, "kallsyms review fixes"), so up to v4.20 the tables of
a 64-bit arm64, PowerPC, MIPS or RISC-V kernel start on 256-byte boundaries, and those of 32-bit arm, PowerPC and
MIPS on 16-byte ones. Endianness: assembler directives, so all
multi-byte elements are target-endian (little on x86/arm64 LE; BE on e.g. s390/ppc BE). `seqs_of_names`
and `names` are byte-level and endian-independent (seqs always hi, mid, lo = big-endian by construction).

### 1.2 Names stream and compression

- Each record = length prefix then `len` token bytes. `len` counts compressed bytes, not characters.
- Prefix, ULEB128-like: `len <= 0x7F` -> one byte. Otherwise two bytes: first = `(len & 0x7F) | 0x80`,
  second = `(len >> 7) & 0x7F`. Decoder: if high bit of first set, `len = (b0 & 0x7F) | (b1 << 7)`.
  Generator aborts on len 0 or len > 0x3FFF. (kernel/kallsyms.c v6.12 kallsyms_expand_symbol;
  scripts/kallsyms.c v6.12 write_src.)
- Record stride: `len + 1` (small) or `len + 2` (big).
- The symbol type letter (the nm letter: `T t D d B b R r W w V v A ...`) is the FIRST character of the
  uncompressed string, i.e. `sym[0] = type` followed by the name; it is compressed together with the name,
  so it is just the first character of the first token's expansion. The reader skips that first char when
  producing the name (`skipped_first` flag) and `kallsyms_get_symbol_type()` reads the first char of
  token for `names[off+1]`. Generator skips nm types `u`, `n`, and any absolute (`A`/`a`) symbol except the
  whitelist `__kernel_syscall_via_break`, `__kernel_syscall_via_epc`, `__kernel_sigtramp`, `__gp`
  (`is_ignored_symbol`, v6.12). Without CONFIG_KALLSYMS_ALL only text (`_stext.._etext`, init text) is kept,
  plus `__start_*`/`__stop_*` always (since v6.9: commit a7f13d0f4b02 "always include __start and __stop").
- Compression scheme ("token table"): byte values that occur in any symbol are installed as 1-char tokens
  mapping to themselves. Every still-unused code (scanning 255 down to 0) is assigned the most profitable
  adjacent pair (two codes; either may itself be a token) and that pair is substituted in all symbols; repeat
  until no pair has profit. Codes are therefore a mix of literal chars (0x20-0x7E etc.) and pair tokens
  (high codes first). At output time every code is expanded fully (recursively), so `token_table[idx[c]]` is
  final text, no recursion needed at read time. Unused trailing codes get an empty string.
- Decode: for each token byte b: copy NUL-terminated string at `token_table + token_index[b]`.
- Markers: `markers[k]` = offset of record 256k, so lookup of index i walks <=255 records from
  `markers[i>>8]` (`get_symbol_offset`).
- Sort order of names stream = address order: address ascending; then weak (`w`/`W`) after non-weak; then
  "looks like linker-script PROVIDE" after others; then fewer leading underscores first; then original order
  (`compare_symbols`).
- `seqs_of_names`: entries sorted by name (`strcmp`, then address, then seq) store the address-order index.
  Reader (`get_symbol_seq`) combines 3 bytes big-endian; caps N at 2^24. Used by `kallsyms_lookup_name`
  binary search (name-sorted index -> seq -> address).

### 1.3 Address table encoding (the part that varies most)

Reader, v6.4-v6.14 (`kallsyms_sym_address`, with CONFIG_KALLSYMS_ABSOLUTE_PERCPU): if the stored s32 is
>= 0 it is an absolute value; if negative `n`, address = `relative_base - 1 - n`. Without
ABSOLUTE_PERCPU (v6.15-v6.19): `relative_base + (u32)offsets[i]`.
Generator (v6.12): `relative_base` = address of the first non-absolute symbol in address order (lowest);
default mode `offset = addr - relative_base` (must fit u32); with `--absolute-percpu` symbols inside
`__per_cpu_start..__per_cpu_end` are flagged (type forced to `A`) and stored raw (positive, <= INT_MAX),
others as `relative_base - addr - 1` (negative). `kallsyms_relative_base` is emitted as `_text +/- const`
(pointer width), so it is relocated like any pointer on a KASLR kernel.
v7.0 (a081b5789255 "Get rid of kallsyms relative base"): no `relative_base`. With `--pc-relative` (set by
link-vmlinux.sh when 64-bit or RELOCATABLE) each entry is `.long _text - . + off`, i.e. stored value =
symbol_address - address_of_this_entry (place-relative, s32). Reader: `offset_to_ptr(&offsets[i])` =
`(addr of entry) + entry`. Non-relocatable 32-bit kernels store the plain u32 address.

### 1.4 Version history

Tags are the first release containing the change (bisect over release tags unless noted).

| Change | Commit | First tag |
|---|---|---|
| Pre-4.6 layout: `kallsyms_addresses[]` (pointer width, absolute), then num_syms, names, markers, token_table, token_index. num_syms and markers are PTR-width | -- | v4.5 (scripts/kallsyms.c) |
| `kallsyms_offsets` + `kallsyms_relative_base` (CONFIG_KALLSYMS_BASE_RELATIVE), CONFIG_KALLSYMS_ABSOLUTE_PERCPU; absolute-percpu flag separate from type A | 2213e9a66bb8, 8c996940b3be (Ard Biesheuvel) | v4.6 |
| Table order in v4.6-v6.3: addresses or offsets, relative_base, num_syms, names, markers, [seqs_of_names from 6.2], token_table, token_index | -- | v4.6-v6.3 |
| num_syms and markers shrunk to u32 on 64-bit (were PTR width; v4.19 PTR, v4.20 `.long`) | 80ffbaa5b1bd | v4.20 |
| symbol prefix support removed (no arch used `_` prefix) | 534c9f2ec4c9 | v4.18 |
| "big" symbols: 2-byte ULEB128 length (for Rust), max length raised to 512 | 73bbb94466fd, b8a94bfb3395 | v6.1 |
| `kallsyms_seqs_of_names` added (binary search lookup by name, 4 bytes each) then shrunk to 3 bytes | 60443c88f3a8, 19bd8981dc2e (Zhen Lei) | v6.2 |
| Output order changed: num_syms, names, markers, token_table, token_index, addresses/offsets, relative_base, seqs_of_names (commit 404bad70fcf7, March 2023) | 404bad70fcf7 | v6.4 (v6.3 old, v6.4 new) |
| absolute (non-relative) kallsyms code removed, `kallsyms_addresses` gone, BASE_RELATIVE always on (last user IA-64 gone) | 64e166099b69 | v6.11 (v6.10 still has both) |
| CONFIG_KALLSYMS_ABSOLUTE_PERCPU removed (x86-64 only user); offsets all u32 from relative_base | 01157ddc58dc | v6.15 |
| relative_base removed; place-relative `_text - . + off` entries; address = entry_addr + value | a081b5789255 | v7.0 |
| symbol size annotation for debugging (`kallsyms: add symbol size...`) | d6bf11a7e8a8 | v7.3 (no format change) |
| byte tables (names, token_table, seqs) moved to a binary side file pulled in with `.incbin`; wider tables remain assembler | v7.4-rc5 header comment | v7.4-rc* (layout/section contents unchanged, order num_syms, names, markers, token_table, token_index, offsets, seqs) |

Order in v7.0-v7.3 (checked): num_syms, names, markers, token_table, token_index, offsets, seqs_of_names.

### 1.5 How a stripped-image search can validate (derived from the source semantics)

Layout anchors: in v6.4+ the sequence num_syms | names | markers | token_table | token_index | offsets |
[relative_base] | seqs_of_names is contiguous apart from alignment padding (.balign 4 or 8 before each).
Pre-6.4: offsets/addresses | relative_base | num_syms | names | markers | [seqs] | token_table | token_index.

- token_index: exactly 256 u16, token_index[0] == 0 always (best_idx[0] = 0); strictly increasing
  (each step = strlen(token)+1 >= 1); last value + strlen(last)+1 equals the token_table size; token_table
  begins at a NUL-separated text; for each i, token_table[token_index[i]] points at a NUL-terminated string,
  and `token_index[i+1] == token_index[i] + strlen + 1`. Literal-char codes (printable ASCII that occur)
  expand to exactly the 1-char string of themselves; codes 'A'..'z' that are used as types appear as one-char
  tokens. A good anchor: token_index[ord('t')]/['T']... map to 1-char strings.
- token_table: 256 strings; total size < 64 KiB; no string empty except possibly unused trailing codes.
- num_syms N: u32 (u64-width pre-4.20 on 64-bit) just before names (6.4+). N typically 10^4-10^6; must be <= 2^24.
- names: parse N records using the prefix rule; the sum of strides must end exactly at markers' base
  (names end -> aligned -> markers). Every record first token expands to >= 2 chars (type + name), first char
  is a letter in `[A-Za-z]` (nm types; `a/A` only whitelisted ones).
- markers: count = ceil(N/256) u32; markers[0] == 0; strictly increasing; markers[k] equals the cumulative
  stride of the first 256k records (verifiable against the parsed names stream); each < names length.
- offsets (all N entries, 4 bytes each, immediately after token_index in 6.4+):
  - v6.15-v6.19 and ABSOLUTE_PERCPU off: u32, non-decreasing (address order), offsets[0] == 0
    (relative_base is the lowest address).
  - v6.4-v6.14 x86-64 SMP (ABSOLUTE_PERCPU): the table starts with the absolute per-cpu symbols
    (positive small, non-decreasing, since percpu symbols are zero-based and sort first), followed by negative
    values that are non-increasing (more negative as addresses rise); sign change happens exactly once.
  - v7.0+: raw values are NOT monotonic; the reconstructed address `entry_vaddr + s32` is non-decreasing.
    Same-address aliases show raw values decreasing by 4 per entry.
  - Plain non-BASE_RELATIVE tables (<=v6.10 with CONFIG off, pre-4.6): pointer-width absolute addresses,
    non-decreasing, all in the kernel text/data range, 8 bytes each on 64-bit.
  - The decoded addresses should include `_text`/`_stext` and fall inside the PT_LOAD span.
- relative_base (v4.6-v6.19): pointer-size; equals decoded address of symbol 0 (or first non-absolute);
  lies in the kernel mapping; on a not-yet-relocated vmlinux equals link-time `_text + k`.
- seqs_of_names: 3N bytes after offsets/relative_base; each 24-bit value < N and the values form a permutation
  of 0..N-1 (each exactly once); expanding names in this order gives a sorted (strcmp) name list.
- Cross checks: N*4 == size of offsets; number of markers == ceil(N/256); `names` length == markers' implied end
  (last marker + stride of the final <=256 records).
- Known symbol names for confidence: `_text`, `_stext`, `_etext`, `__start_rodata`? (version dependent),
  `linux_banner`, `kallsyms_*` themselves when CONFIG_KALLSYMS_ALL (all data symbols present).

---------------------------------------------------------------------------------------------------

## 2. Exported symbols (ksymtab / kcrctab)

### 2.1 Where the definitions live

| Version | Where | Notes |
|---|---|---|
| v4.5-v6.4 | `include/linux/export.h` (macros `__KSYMTAB_ENTRY`, `struct kernel_symbol`) | emitted by the compiler from C (`EXPORT_SYMBOL`) |
| v6.5+ | `include/linux/export.h` only emits a `.export_symbol` marker section (name, license string, namespace string, pointer) per export; real ksymtab generated by modpost into `.mod.c` / `.vmlinux.export.c` using `include/linux/export-internal.h` (`__KSYMTAB`, `KSYMTAB_FUNC/DATA`, `SYMBOL_CRC`) | `struct kernel_symbol` moved to `kernel/module/internal.h` |
| module code | `kernel/module.c` (<= v6.3), `kernel/module/main.c` (v6.4+) | `find_symbol`, `bsearch` over syms |

### 2.2 struct kernel_symbol layout (CONFIG_HAVE_ARCH_PREL32_RELOCATIONS vs absolute)

| Config / version | Fields | Size |
|---|---|---|
| absolute, <= v5.3 | `unsigned long value; const char *name;` | 2 words (16 B on 64-bit) |
| absolute, v5.4+ | `unsigned long value; const char *name; const char *namespace;` (namespace NULL if none) | 3 words (24 B on 64-bit) |
| PREL32, v4.19-v5.3 | `int value_offset; int name_offset;` (section aligned 8 in v4.19) | 8 B |
| PREL32, v5.4+ | `int value_offset; int name_offset; int namespace_offset;` (`.balign 4`) | 12 B |

PREL32 semantics: each field is `target - address_of_field` (`.long sym - .`). Value address =
`&entry.value_offset + value_offset`; name = `&entry.name_offset + name_offset`; namespace offset 0 means none
(`kernel_symbol_namespace` returns NULL when 0, kernel/module/main.c v6.12; v5.4 non-ns macro emits literal 0).
v6.12 `__KSYMTAB` also places `name` and the namespace string (possibly empty `""`) in `__ksymtab_strings`
(section flags "aMS", progbits, entsize 1), so with prel32 the namespace field of a no-namespace symbol points at
an empty string rather than 0 in v6.5+ builds (macro always emits `__kstrtabns_<name>`); both cases must be handled.
Strings may be tail-merged by the linker (SHF_MERGE|SHF_STRINGS), so a name pointer can point into the middle
of a longer string.

Architectures selecting HAVE_ARCH_PREL32_RELOCATIONS (checked `arch/*/Kconfig` v4.19, v5.4, v5.10, v6.4, v6.12):
only x86 (32 and 64 bit; `select` in `config X86`) and arm64. No other arch among those scanned (arm, riscv,
powerpc, loongarch, s390, mips, parisc, sparc, alpha, csky, m68k, microblaze, openrisc, sh, um, xtensa, arc,
hexagon, nios2) selects it at v6.12. Introduced in v4.19 (absent v4.18).
Others use the absolute form: pointer-size fields, endian of target, relocated at boot on relocatable kernels
(so values in a raw vmlinux are link-time addresses; in a runtime dump they are relocated).

### 2.3 Sections and boundary symbols (`include/asm-generic/vmlinux.lds.h`, v6.12)

Input sections are named `___ksymtab+NAME` / `___ksymtab_gpl+NAME` / `___kcrctab+NAME` / `___kcrctab_gpl+NAME`
(one per exported symbol). The linker script gathers them with `SORT(___ksymtab+*)` (sorted by section name, i.e.
by exported symbol name since the prefix is identical) into output sections `__ksymtab`, `__ksymtab_gpl`,
`__kcrctab`, `__kcrctab_gpl`, and defines `__start___ksymtab`, `__stop___ksymtab`, `__start___ksymtab_gpl`,
`__stop___ksymtab_gpl`, `__start___kcrctab`, `__stop___kcrctab`, `__start___kcrctab_gpl`, `__stop___kcrctab_gpl`.
`__ksymtab_strings` holds the names (no start/stop pair needed).
The SORT is why `find_exported_symbol_in_section` can use `bsearch` with `strcmp` on the name (kernel/module/main.c
v6.12; `bsearch` also present in kernel/module.c v4.5, v4.19, v5.10; SORT already in v4.5 lds).
Older tags (v5.10 lds) additionally have `__ksymtab_unused`, `_unused_gpl`, `_gpl_future` and matching kcrctabs
(removed by v5.12: `unused` absent from export.h at v5.12-v6.5; `EXPORT_UNUSED_SYMBOL` family and gpl_future gone).
v6.12 has only the four tables (normal, gpl). From v7.1 there are no `_gpl` tables: the order is `__ksymtab`, `__kcrctab`,
`__kflagstab` (one byte per symbol, bit 0 `KSYM_FLAG_GPL_ONLY`), `__ksymtab_strings` (`docs/sources.md`, "ksymtab re-verified").
`struct module` (include/linux/module.h) mirrors this: `syms`, `crcs` (s32*), `num_syms`, `gpl_syms`, `gpl_crcs`,
`num_gpl_syms`. `kcrctab` is indexed in parallel with ksymtab (same index).

### 2.4 CRC storage (CONFIG_MODVERSIONS)

- kcrctab element = 4 bytes (`s32`, `.balign 4`), one per ksymtab entry, same order. Only present if MODVERSIONS.
- <= v6.4: element is `.long __crc_<sym>` where `__crc_<sym>` is an absolute symbol (value = CRC) defined to the
  linker by genksyms output (weak). With CONFIG_MODULE_REL_CRCS (kbuild infra 56067812d5b0, v4.10, to v5.18)
  element is `.long __crc_<sym> - .`, i.e. place-relative pointing at a place that holds the value. It is selected,
  with MODVERSIONS, by a relocatable powerpc kernel, by s390's `RELOCATABLE` from v5.2, and by User-Mode Linux
  (`arch/um` `LD_SCRIPT_DYN`, an x86 image). x86 proper and arm64 do not use it (no select found in their Kconfig at
  v5.4/v5.10/v6.4).
- Up to v4.9 (read at v4.4.59 and v4.9.33, `include/linux/export.h`) the slot is a `static const unsigned long` set to
  `&__crc_<sym>`: pointer width, so 8 bytes on a 64-bit kernel (Alpine 4.4.59 x86-64: `__kcrctab` 30632 bytes for 3829
  entries, the CRC zero-extended). v4.14.167 writes the 4-byte `.long`; the tags between were not read.
- v5.19+: the word is a literal written from C (`export-internal.h`), and the relative form is gone.
- v6.5+: `SYMBOL_CRC(sym, 0xXXXXXXXX, sec)` emitted by modpost (scripts/mod/modpost.c v6.12 line ~1815) puts the
  CRC literal directly into `___kcrctab[_gpl]+sym` as `.long`. So kcrctab holds the CRC value itself.
- Module load compares the stored CRC against the importing module's `__versions` entry (`check_version`).

### 2.5 Version table

| Change | First tag |
|---|---|
| ksymtab sorted by name through SORT in lds; value+name pair; absolute | v4.5 or earlier |
| MODULE_REL_CRCS infrastructure | v4.10 |
| PREL32 (value_offset, name_offset), x86 + arm64 | v4.19 |
| namespace field added (EXPORT_SYMBOL_NS), 12-byte prel32 entries | v5.4 |
| unused/gpl_future symbol tables dropped (not pinned further) | <= v5.12 |
| ksymtab emitted by modpost via export-internal.h; `.export_symbol` marker section; `kernel_symbol` moved to kernel/module/internal.h | v6.5 |
| CRC written as a literal from C; powerpc relative CRCs dropped | v5.19 |
| `__ksymtab_gpl` replaced by `__kflagstab` | v7.1 |

### 2.6 Validation heuristics

- Find the 4 boundary pairs via symbols if available; in a stripped image, locate `__ksymtab_strings` (dense
  NUL-separated identifiers, the run is large and mostly `[A-Za-z0-9_]`).
- prel32 entry (12 B): treat each u32 triple as s32; `(fieldaddr + v)` for value must land inside the image text/data,
  for name inside `__ksymtab_strings`, namespace either 0 or inside strings. The name strings pointed to must be
  in non-decreasing strcmp order along the table (bsearch invariant). Entry stride constant (8 B v4.19-5.3, 12 B v5.4+,
  16/24 B absolute 64-bit).
- kcrctab length == (stop-start of ksymtab)/entry size * 4; CRCs look random 32-bit.
- Exported names like `printk`, `kfree`, `memcpy`/`strlen`, `init_uts_ns` (EXPORT_SYMBOL_GPL, seen in gpl table) are
  good probes.

---------------------------------------------------------------------------------------------------

## 3. Banner and version

- `init/version-timestamp.c` (v6.12; file exists from v6.1, absent v6.0 and v5.15) defines `init_uts_ns` and
  `const char linux_banner[]` as the string
  `"Linux version " UTS_RELEASE " (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ") (" LINUX_COMPILER ") " UTS_VERSION "\n"`.
  It is built after the main link so the `.version` counter/timestamp are final; `version.c` carries weak
  placeholders (`__weak`) and includes `version-timestamp.c`.
- `init/version.c` v6.12: `linux_proc_banner` = `"%s version %s (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ") (" LINUX_COMPILER ") %s\n"`
  (sysname, release, version filled by `fs/proc/version.c` `version_proc_show` from `utsname()`), the content of
  `/proc/version`. `linux_banner` is the same text with literal "Linux version", printed at boot as the first dmesg line.
- UTS_RELEASE: macro in `include/generated/utsrelease.h` (from `make kernelrelease`: version+localversion).
  UTS_SYSNAME "Linux", UTS_NODENAME = CONFIG_DEFAULT_HOSTNAME, UTS_MACHINE per arch (`include/linux/uts.h`, mkcompile_h).
- UTS_VERSION: `include/generated/utsversion.h`, built by `init/Makefile`: string is
  `#<build-number>` + flags + build timestamp, e.g. `#1 SMP PREEMPT_DYNAMIC <date>`, truncated to 64 bytes
  (`cut -b -64`). Flags: `SMP` (CONFIG_SMP), `PREEMPT`, `PREEMPT_DYNAMIC`, `PREEMPT_RT`. Number from `.version` via
  `scripts/build-version` (increments), timestamp from `date` (LC_ALL=C) or `KBUILD_BUILD_TIMESTAMP`.
- LINUX_COMPILE_BY / LINUX_COMPILE_HOST / LINUX_COMPILER from `scripts/mkcompile_h` (`include/generated/compile.h`):
  user (whoami or KBUILD_BUILD_USER), host (uname -n or KBUILD_BUILD_HOST), compiler = `"<CC version string>, <ld -v first line>"`.
  Resulting banner shape: `Linux version 6.12.0 (user@host) (gcc (..) 13.2.0, GNU ld (..) 2.42) #1 SMP PREEMPT_DYNAMIC Thu Nov 21 10:00:00 UTC 2024`.
- The banner string has no length prefix and is NUL-terminated after "\n". Search anchor: `"Linux version "` followed by a
  dotted release and ` (`; also `init_uts_ns` (struct `new_utsname`: six fields of 65 bytes each: sysname, nodename,
  release, version, machine, domainname) contains the same release and version strings in 65-byte slots.
- Other string constants nearby: build salt note `ELFNOTE(Linux, 0x100, CONFIG_BUILD_SALT)` from
  `include/linux/build-salt.h` (a `.note.Linux` note, type 0x100, in a PT_NOTE).

---------------------------------------------------------------------------------------------------

## 4. IKCONFIG / IKHEADERS

- `kernel/configs.c` (v6.12): an `asm` block places in `.rodata`: the ASCII bytes `IKCFG_ST`, then label
  `kernel_config_data`, then the incbin of `kernel/config_data.gz`, label `kernel_config_data_end`, then the ASCII
  `IKCFG_ED`. So the file layout is `IKCFG_ST` + gzip stream + `IKCFG_ED`. Payload is the build `.config` gzipped
  (`kernel/Makefile`: `config_data` = copy of `$(KCONFIG_CONFIG)`, `config_data.gz` via the kbuild `gzip` rule).
  CONFIG_IKCONFIG builds this object; CONFIG_IKCONFIG_PROC (m or y) exposes `/proc/config.gz` (size = end - start).
  Module (m) builds put the same block in `configs.ko`, so the markers appear in the `.ko`.
- `scripts/extract-ikconfig <image>` (v6.12): shell script. Step 1 `dump_config` tries the file as is: uses `tr`/`grep -abo`
  to find byte offset of the magic `IKCFG_ST` immediately followed by gzip header bytes `\037\213\010`
  (1f 8b 08), then `tail -c+(pos+8)` (skip the 8 marker bytes) and `zcat`; accepts exit status 0 or 2
  (trailing garbage). If that fails, `try_decompress` searches the image for each compression signature and pipes from
  that offset through the matching decompressor, then retries `dump_config` on the result. Signatures tried:
  gzip `1f 8b 08`, xz `FD 37 7A 58 5A 00`, bzip2 `BZh`, lzma `5D 00 00 00` ( `\135\0\0\0` ), lzop `89 4C 5A`,
  lz4 legacy `02 21 4C 18` (with `-l`), zstd `28 B5 2F FD`. Exit 1 "Cannot find kernel config" if none.
- CONFIG_IKHEADERS: `kernel/kheaders.c` (v6.12): label `kernel_headers_data` + incbin of `kernel/kheaders_data.tar.xz`
  + label `kernel_headers_data_end` in `.rodata`, exposed as `/sys/kernel/kheaders.tar.xz` (sysfs binary attribute).
  No text markers: locate by xz magic (FD 37 7A 58 5A 00), end by xz footer ("YZ" magic). Built by
  `kernel/gen_kheaders.sh` (tar of headers, xz-compressed).
- Validation: after `IKCFG_ST` a valid gzip header; decompress to text with lines `CONFIG_...=y|m|n|"..."`; first lines
  usually `# Automatically generated file; DO NOT EDIT.` and `# Linux/<arch> <version> Kernel Configuration`; gzip trailer
  ISIZE/CRC32 must match; stream must end exactly 8 bytes (`IKCFG_ED`) before `kernel_config_data_end`.

---------------------------------------------------------------------------------------------------

## 5. scripts/extract-vmlinux (v6.12)

Shell script. For each of the signatures gzip `1f 8b 08`, xz `FD 37 7A 58 5A 00`, bzip2 `BZh`, lzma `5D 00 00 00`,
lzop `89 4C 5A`, lz4 (`02 21 4C 18`, plain `lz4 -d`), zstd `28 B5 2F FD`, it uses the `tr | grep -abo` trick to list every
byte offset where the signature occurs in the input, runs the matching decompressor from that offset
(`tail -c+pos`), writes the result to a temp file, and accepts it if `readelf -h` can parse it as an ELF (so, any ELF;
it comment-flags that this does not prove it is vmlinux). On success it prints the ELF and exits 0. Finally it checks
whether the input itself is an ELF (uncompressed vmlinux or object). Failure prints "Cannot find vmlinux". Note that
the lz4 and ikconfig variants differ slightly (`lz4 -d -l` legacy flag only in extract-ikconfig).
Implication for vmlinuxkit: bzImage payload = compressed vmlinux anywhere inside the setup+boot stub; try each decompressor
at each magic offset, validate with ELF magic. arm64 `Image.gz`/`Image` is a flat image, not ELF (use `ARM\x64` header,
see 6).

---------------------------------------------------------------------------------------------------

## 6. Per-architecture base address facts

### x86_64 (v6.12 unless noted)
- `__START_KERNEL_map` = 0xffffffff80000000 (`arch/x86/include/asm/page_64_types.h`). Text mapping window is
  `__START_KERNEL_map + KERNEL_IMAGE_SIZE` (512 MB, 1 GB with KASLR; `Documentation/arch/x86/x86_64/mm.rst`: "kernel text mapping,
  mapped to physical address 0").
- Link base `__START_KERNEL = __START_KERNEL_map + LOAD_PHYSICAL_ADDR` (arch/x86/include/asm/page_types.h);
  `LOAD_PHYSICAL_ADDR` = CONFIG_PHYSICAL_START (default 0x1000000) rounded up to CONFIG_PHYSICAL_ALIGN. So the default
  `_text` is 0xffffffff81000000. Linker script: `. = __START_KERNEL;`, `LOAD_OFFSET = __START_KERNEL_map`, so ELF
  program headers have p_paddr = p_vaddr - 0xffffffff80000000. `_text`/`_stext` start the `.text` output section.
- ELF entry point: `ENTRY(phys_startup_64)` (physical address of `startup_64`). Program headers (PHDRS in
  `arch/x86/kernel/vmlinux.lds.S`): `text` PT_LOAD R+E, `data` PT_LOAD RW, `percpu` PT_LOAD RW (SMP, x86_64), `init`
  PT_LOAD RWE (x86_64), `note` PT_NOTE. 32-bit x86: ENTRY(phys_startup_32), no percpu/init segments, `__START_KERNEL_map`
  = `__PAGE_OFFSET` = CONFIG_PAGE_OFFSET (default 0xC0000000, from page_32_types.h).
- KASLR: kernel randomizes physical and virtual base (virtual randomization inside the 1 GB window); vmlinux ELF as built
  keeps link-time addresses and the decompressor applies relocations (`CONFIG_RELOCATABLE` selected by RANDOMIZE_BASE).
  Table values that are pointers (absolute ksymtab, relative_base) are therefore only relocated in memory; prel32 data is
  position independent. To find the live base from a dump: compare `_text` anchors (e.g. decoded `_text` from
  kallsyms vs file address).
- PVH note: `arch/x86/platform/pvh/head.S` emits Xen ELF notes `XEN_ELFNOTE_PHYS32_ENTRY` (pvh_start_xen - __START_KERNEL_map)
  and, if relocatable, `XEN_ELFNOTE_PHYS32_RELOC` (align, min addr = LOAD_PHYSICAL_ADDR, max = KERNEL_IMAGE_SIZE-1);
  note owner name "Xen". Other PT_NOTE contents: Linux build-salt note (name "Linux", type 0x100), gnu build-id (not read here).

### arm64
- Image header (`Documentation/arch/arm64/booting.rst` v6.12; `arch/arm64/kernel/head.S` lines 62-69): 64 bytes: code0 u32, code1 u32,
  text_offset u64 (offset 8), image_size u64 (offset 16), flags u64 (offset 24), three reserved u64, magic u32 at offset 56
  = 0x644d5241 ("ARM\x64"), res5 u32 (offset 60; PE/COFF header offset for EFI "MZ" images). All little endian. In v6.12
  text_offset is hard-coded 0 (head.S `.quad 0`). Doc: before v3.17 or with image_size 0, text_offset defaults 0x80000
  (older kernels randomized/set TEXT_OFFSET). Flags: bit0 BE, bits1-2 page size (1=4K, 2=16K, 3=64K), bit3 physical placement.
  Image must sit text_offset bytes above a 2 MB aligned base.
- Virtual base: `KIMAGE_VADDR = MODULES_END` (`arch/arm64/include/asm/memory.h`), linker script `. = KIMAGE_VADDR;`
  and `ASSERT(_text == KIMAGE_VADDR)`; `ENTRY(_text)` is the ELF entry. `MODULES_END = MODULES_VADDR + 2 GiB`,
  `MODULES_VADDR = _PAGE_END(VA_BITS_MIN)`; PAGE_OFFSET = -(1 << VA_BITS) (linear map). KASLR relocates the image at boot
  by processing `.rela.dyn` (R_AARCH64_RELATIVE; vmlinux.lds.S defines `__pi_rela_start/end`) and `.relr.dyn` (RELR,
  `__pi_relr_start/end`) that stay in vmlinux. Entries in ksymtab/kallsyms are prel32/place-relative so they do not appear in
  those relocs; only absolute pointer data does. The ELF's link-time vaddr of `_text` is the unrandomized KIMAGE_VADDR.
- Flat `Image` vs `Image.gz` (gzip, bootloader decompresses; `Documentation` says no kernel decompressor). Search for
  magic at offset 56 to locate an uncompressed Image; the symbol tables are inside, vaddr = KIMAGE_VADDR + file offset from
  header start when image is not relocated.

### arm (32-bit)
- `KERNEL_OFFSET = PAGE_OFFSET = CONFIG_PAGE_OFFSET` (typically 0xC0000000, also 0x80000000/0x40000000 configs); text linked
  at `KERNEL_OFFSET + TEXT_OFFSET` (`arch/arm/kernel/vmlinux.lds.S` line 49); `textofs-y := 0x00008000` default, some
  platforms 0x00108000 / 0x00208000 (`arch/arm/Makefile`). zImage self-describing words (`_magic_start`, `_magic_end`) at offset
  0x24 magic 0x016f2818 (arch/arm/boot/compressed/head.S shows the `.word _magic_start/_magic_end` pair; magic constant not
  confirmed by grep at this tag). Absolute (non-prel32) ksymtab applies; kallsyms offsets relative to `relative_base`
  (non-relocatable 32-bit kernels store plain u32 in v7.0+).

### Cross-arch note
`kallsyms_*` relative values are independent of load base, so decode symbol addresses from the table + `_text` anchor
(`kallsyms_relative_base` where present, or the entry's own address in v7.0+) and compare to the image's link base;
the difference is the slide.

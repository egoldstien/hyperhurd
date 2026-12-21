# elfobjkit roadmap: the obligation matrix and the open owner decisions

Written 2026-12-04 (M0). `elfobjkit` is a Rust library crate: a read-only, sans-I/O reader for ELF object files
(executables, shared objects, relocatable objects; both classes, both byte orders). `PLAN.md` holds the scope and the
ladder. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust projects; the row id
leads the Obligation cell and the milestone closes it.

Status:

- `[ok]` the named tests exist and passed, and each was shown to fail when the behaviour it checks was broken once.
- `[open]` not built, or built with an unconfirmed assumption; every test of an unbuilt row is an `#[ignore]` stub under
  `tests/` (never deleted, filled in when the row is built). Every row was `[open]` at M0; M1 closed 15 and M2 closed 16 (see "Mutation record").

Anchors cite the gABI and the processor supplements through the numbered facts of `docs/sources.md` (`E1` to `E28`,
`X1` to `X5`, anomalies `A1` to `A7`). The documents are in the local corpus `D:\reference\elf` and were read from the
indexed text files (`docs/sources.md`, "How the corpus was reached"). Statements that are **unverified** and shape rows:
every derived structure size and offset (E2), the note padding unit (A3), the absence of a program-header-count escape
(A4) and whether real files overlap sections (A6).

## Milestones

| Milestone | Ends with | Rows |
|---|---|---|
| M0 | The gABI and the psABI parts found and read; `docs/sources.md`, this matrix and the stubs written; no parser code | (this file) |
| M1 (done 2026-12-04) | Identification and the ELF header for both classes and byte orders, with hostile-input bounds | `ident.*`, `ehdr.*`, `hostile.noio`, `hostile.counts`, `hostile.overflow` |
| M2 (done 2026-12-05) | Program headers and section headers, section bytes, names, groups, compressed-section headers | `phdr.*`, `shdr.*`, `hostile.divzero`, `hostile.truncate` |
| M3 (done 2026-12-05) | String tables, symbols, relocation entries, notes, the dynamic section, the SysV hash, section bytes for `dwarfkit` | `str.*`, `sym.*`, `rel.*`, `note.*`, `dyn.*`, `hash.*`, `debug.*`, `hostile.loops`, `hostile.alloc` |
| M4 (done 2026-12-05) | Measurement against real ELF files (Arch Linux under WSL), refusals reviewed, mutation record | `measure.*` |

M0 is done: the gABI was read in full and the psABI parts it needed in part. What it did not settle is in
`docs/sources.md` "Not found" (the Linux and GNU extensions) and "Unverified".

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `ident.magic`: the first 4 bytes are 0x7f, `E`, `L`, `F`; anything else, or a buffer under 16 bytes, is `NotElf`, never a panic (M1) | E7 | `ident::wrong_magic_is_not_elf`; `ident::buffer_shorter_than_ident_is_refused` |
| [ok] | `ident.class`: `EI_CLASS` 1 selects the 32-bit layout and 2 the 64-bit layout; 0 and every other value is refused with the byte in the error; an ELFCLASS32 file with machine 62 (x32) is accepted, class is never inferred from `e_machine` (M1) | E7, X2 | `ident::class_1_and_2_select_layouts`; `ident::class_0_and_3_are_refused`; `ident::class_comes_from_ident_not_machine` |
| [ok] | `ident.data`: `EI_DATA` 1 is little-endian and 2 big-endian; 0 and others are refused; every multi-byte field of every structure is read in that order, and the same bytes written in both orders read to the same values (M1) | E7, E8 | `ident::data_1_and_2_select_byte_order`; `ident::data_0_and_3_are_refused`; `ident::same_file_in_both_orders_reads_equal` |
| [ok] | `ident.version-osabi`: `EI_VERSION`, `EI_OSABI` and `EI_ABIVERSION` are kept raw; OSABI is named only for the values of the gABI table (0 to 18 as listed, 64 to 255 architecture-specific); a version other than 1 and non-zero padding are reported violations, never refusals (M1) | E7 | `ident::osabi_and_abiversion_kept_raw`; `ident::osabi_named_from_the_table`; `ident::version_not_1_and_nonzero_pad_are_violations_not_errors` |
| [ok] | `ehdr.layout32`: the 52-byte ELF32 header is read at the offsets of E2 (derived from the field order and natural alignment; confirmed against `e_ehsize` of real files in M4) (M1) | E1, E2 | `ehdr::elf32_fields_at_derived_offsets` |
| [ok] | `ehdr.layout64`: the 64-byte ELF64 header is read at the offsets of E2 (`e_entry`, `e_phoff`, `e_shoff` are 8 bytes; `e_flags` follows at 48) (M1) | E1, E2 | `ehdr::elf64_fields_at_derived_offsets` |
| [ok] | `ehdr.type`: `e_type` is kept raw and named for 0 to 4; 0xfe00 to 0xfeff are OS-specific and 0xff00 to 0xffff processor-specific, reported as such, never refused (M1) | E3 | `ehdr::type_named_for_0_to_4`; `ehdr::os_and_proc_ranges_are_classified_not_refused` |
| [ok] | `ehdr.machine`: `e_machine` is kept raw as a u16 and named for a stated subset (the numbers of E4, including 3, 8, 20, 21, 40, 62, 183, 243); unknown values are kept, not refused; the duplicate row for 160 in the extracted table is not a second name (M1) | E4, X1, X3 | `ehdr::machine_named_for_the_subset`; `ehdr::unknown_machine_is_kept_raw` |
| [ok] | `ehdr.sizes`: `e_ehsize`, `e_phentsize` and `e_shentsize` larger than the structure are tolerated (the extra bytes are ignored, E2); a smaller `e_phentsize` or `e_shentsize` is an error only when that table is read; a wrong `e_ehsize` is a reported violation; none is refused up front (M1); the last table entry needs no trailing padding | E2 | `ehdr::larger_entry_sizes_are_tolerated`; `ehdr::smaller_entry_size_is_refused_only_when_the_table_is_read`; `ehdr::wrong_ehsize_is_a_violation`; `shdr::last_table_entry_needs_no_padding` |
| [ok] | `ehdr.shnum-escape`: `e_shnum` 0 with `e_shoff` non-zero means the real count is `sh_size` of section header 0 (read as u64 in ELF64); a count below 0xff00 in the escape slot is a reported violation; the escaped count is bounded by the buffer and the cap before use (M1) | E6, E9 | `ehdr::zero_shnum_reads_count_from_shdr0`; `ehdr::escape_count_beyond_the_buffer_is_refused`; `ehdr::no_section_headers_when_shoff_is_zero` |
| [ok] | `ehdr.shstrndx-escape`: `e_shstrndx` 0xffff means the real index is `sh_link` of section header 0; an index at or beyond the section count is refused when names are read, not when the header is parsed; `SHN_UNDEF` means no names (M1) | E6, E17 | `ehdr::shstrndx_escape_reads_sh_link_of_shdr0`; `ehdr::shstrndx_out_of_range_refused_on_name_lookup`; `ehdr::shstrndx_zero_means_no_names` |
| [ok] | `ehdr.no-tables`: a file with `e_phoff` 0 or `e_phnum` 0 has no program headers, and one with `e_shoff` 0 has no section headers; both are valid (a stripped file, a relocatable file); a table whose offset and size do not fit the buffer is refused (M1) | E2, E5 | `ehdr::no_program_headers_is_valid`; `ehdr::no_section_headers_is_valid`; `ehdr::table_past_the_buffer_is_refused` |
| [ok] | `phdr.layout`: program headers are read at the offsets of E2 for both classes (ELF64 puts `p_flags` second); each is returned with its raw type, flags, offset, addresses and sizes (M2) | E2, E22 | `phdr::elf32_phdr_fields`; `phdr::elf64_phdr_fields_flags_second` |
| [ok] | `phdr.types`: `p_type` is kept raw and named for 0 to 7; 0x60000000 to 0x6fffffff OS and 0x70000000 to 0x7fffffff processor ranges are classified; the x86-64 `PT_GNU_EH_FRAME` 0x6474e550 is named only under machine 62 (M2) | E22, X4 | `phdr::types_0_to_7_named`; `phdr::ranges_are_classified`; `phdr::gnu_eh_frame_named_for_x86_64_only` |
| [ok] | `phdr.segment-bytes`: a segment's file bytes are `p_offset .. p_offset + p_filesz` checked in u64 against the buffer; a segment past the buffer is refused when its bytes are asked for, and the other segments stay readable (M2) | E22 | `phdr::segment_bytes_within_the_buffer`; `phdr::segment_past_the_buffer_is_refused_on_access`; `phdr::offset_plus_size_overflow_is_refused` |
| [ok] | `phdr.rules`: the loader rules are reported as violations, never refusals: `p_filesz` above `p_memsz`; `PT_LOAD` not ascending by `p_vaddr`; `PT_INTERP` or `PT_PHDR` twice or after a `PT_LOAD`; `p_align` not 0, 1 or a power of two, or `p_vaddr` and `p_offset` not congruent modulo `p_align` (a zero `p_align` never divides) (M2) | E22 | `phdr::filesz_above_memsz_is_reported`; `phdr::load_order_violation_is_reported`; `phdr::interp_and_phdr_rules_are_reported`; `phdr::align_rules_are_reported_and_zero_never_divides` |
| [ok] | `phdr.interp`: the `PT_INTERP` path is handed out as the bytes up to the first NUL inside the segment; no NUL inside the segment is an error, not a read past it (M2) | E22, E5 | `phdr::interp_path_is_nul_bounded`; `phdr::interp_without_nul_is_refused` |
| [ok] | `shdr.layout`: section headers are read at the offsets of E2 for both classes (`sh_flags`, `sh_addr`, `sh_offset`, `sh_size`, `sh_addralign`, `sh_entsize` widen to 8 bytes in ELF64) (M2) | E2, E9 | `shdr::elf32_shdr_fields`; `shdr::elf64_shdr_fields` |
| [ok] | `shdr.index0`: section header 0 is the reserved null entry: it is returned as such, its `sh_size` and `sh_link` are the escapes of `ehdr.*-escape`, and a non-zero `sh_type` or `sh_info` there is a reported violation (M2) | E12 | `shdr::index0_is_the_null_section`; `shdr::index0_with_nonzero_type_is_a_violation` |
| [ok] | `shdr.types-flags`: `sh_type` is kept raw and named for 0 to 11 and 14 to 18 (12 and 13 are not in the gABI table); the OS, processor and user ranges are classified; `sh_flags` keeps every bit, including `SHF_MASKOS` and `SHF_MASKPROC` bits and the unnamed ones (M2) | E10, E11 | `shdr::types_named_and_12_13_left_raw`; `shdr::flags_keep_unnamed_bits`; `shdr::ranges_are_classified` |
| [ok] | `shdr.data`: section bytes are `sh_offset .. sh_offset + sh_size` checked in u64 against the buffer; `SHT_NOBITS` yields no bytes and its offset is never checked; a section past the buffer is refused on access only (M2) | E9, E10 | `shdr::section_bytes_within_the_buffer`; `shdr::nobits_has_no_bytes_and_unchecked_offset`; `shdr::section_past_the_buffer_is_refused_on_access` |
| [ok] | `shdr.names`: a section name is the NUL-terminated string at `sh_name` in the section named by `e_shstrndx`; no name table, `sh_name` 0, or an index outside the table gives no name or an error as `str.*` says, never a panic; two sections may share a name (M2); a name table that is not `SHT_STRTAB` is still read and is a reported violation | E9, E17 | `shdr::names_come_from_shstrtab`; `shdr::zero_name_is_empty`; `shdr::duplicate_names_are_allowed`; `shdr::bad_name_indexes_are_errors_not_reads`; `shdr::name_table_of_another_type_is_read_and_reported` |
| [ok] | `shdr.links`: `sh_link` and `sh_info` are kept raw and interpreted only by the per-type table E13; an index that table says is a section index but is at or past the section count is a reported violation and the link reads as absent (M2); `SHF_LINK_ORDER` also makes `sh_link` a section index (E11) | E13 | `shdr::link_interpreted_per_type`; `shdr::link_out_of_range_is_a_violation_and_absent`; `shdr::link_order_makes_sh_link_a_section_index` |
| [ok] | `shdr.overlap`: overlapping section byte ranges, a section overlapping a header table, and gaps are reported facts, never refusals (real linked files may leave inactive space, E9; `SHT_NOBITS` is excluded from the check) (M2) | E9 | `shdr::overlap_is_reported_not_refused`; `shdr::gaps_are_allowed` |
| [ok] | `shdr.compressed`: a section with `SHF_COMPRESSED` is handed out as raw compressed bytes plus its parsed compression header (12 bytes ELF32, 24 bytes ELF64, derived); `ch_type` 1 is named zlib; the crate never decompresses (owner decision D3); a section shorter than its header is refused on access (M2) | E14 | `shdr::compressed_section_header_parsed_raw_bytes_kept`; `shdr::short_compressed_section_is_refused`; `shdr::ch_size_is_never_used_to_allocate` |
| [ok] | `shdr.group`: a `SHT_GROUP` section is returned as its flag word (`GRP_COMDAT` 0x1, the mask bits kept) and the member section indices, read lazily; a size that is not a multiple of 4 or under 4 is an error on access (M2) | E15 | `shdr::group_flag_word_and_members`; `shdr::group_size_not_a_multiple_of_4_is_refused` |
| [ok] | `str.table`: a string at index `i` of a string-table section is the bytes from `i` up to the first NUL inside the section; `i` at or past the size, or no NUL before the end, is an error, never a read past the section; index 0 is the empty string; an empty table accepts only index 0; indices may point into the middle of a string (M3) | E17 | `strings::string_at_index_stops_at_nul`; `strings::index_past_the_section_is_refused`; `strings::unterminated_string_is_refused`; `strings::empty_table_accepts_only_zero`; `strings::suffix_indexes_work` |
| [ok] | `str.section-type`: a string lookup on a section that is not `SHT_STRTAB` is refused unless the caller asks for the lookup by name explicitly; the table's own first and last byte rule (both NUL) is a reported violation (M3) | E10, E17 | `strings::non_strtab_is_refused`; `strings::missing_leading_or_trailing_nul_is_a_violation` |
| [ok] | `sym.layout`: symbols are read at the offsets of E2 (ELF32 16 bytes with `st_value` second; ELF64 24 bytes with `st_info`, `st_other`, `st_shndx` before `st_value`), lazily, one entry at a time (M3) | E2, E18 | `symbols::elf32_sym_fields`; `symbols::elf64_sym_fields_info_before_value` |
| [ok] | `sym.count`: the entry count is `sh_size / entry size`; `sh_entsize` 0 or different from the structure size is a reported violation and the structure size is used; a size that is not a multiple of the entry size reads the whole entries and reports the tail; no allocation is sized by the count (M3) | E9, E18 | `symbols::count_is_size_over_entry_size`; `symbols::entsize_zero_or_wrong_is_a_violation`; `symbols::partial_tail_entry_is_reported` |
| [ok] | `sym.info`: `st_info` splits into binding (high 4 bits) and type (low 4 bits) and `st_other` into visibility (the low 2 bits only); bindings 0 to 2, types 0 to 6 and visibilities 0 to 3 are named, the OS and processor ranges classified, nothing refused; `STT_GNU_IFUNC` is named by the psABIs but its number is defined in the Linux extensions to the gABI, which are not in the corpus, so that value stays raw (X5) (M3) | E18, X5 | `symbols::info_splits_bind_and_type`; `symbols::other_uses_low_two_bits`; `symbols::ranges_are_classified`; `symbols::gnu_ifunc_value_stays_raw` |
| [ok] | `sym.shndx`: `st_shndx` is a section index except `SHN_UNDEF` 0, `SHN_ABS` 0xfff1, `SHN_COMMON` 0xfff2 and the escape 0xffff; the escape reads the matching `Elf32_Word` of the `SHT_SYMTAB_SHNDX` section linked to the table; a non-zero word there for an entry that is not the escape is a reported violation (E19 says the word must be 0; the first draft of this row had it backwards) (M3) | E19, E20 | `symbols::special_indexes_are_named`; `symbols::xindex_reads_the_shndx_section`; `symbols::missing_shndx_section_for_escape_is_refused_on_access` |
| [ok] | `sym.names`: a symbol's name is looked up through the table's `sh_link` string section; `st_name` 0 is no name; the first entry must be the all-zero undefined symbol (reported if not); `sh_info` is the index of the first non-local symbol and a local symbol after it is reported (M3) | E13, E17, E18 | `symbols::names_through_sh_link`; `symbols::first_entry_must_be_null_is_reported`; `symbols::local_after_first_global_is_reported` |
| [ok] | `sym.tables`: the file's `SHT_SYMTAB` and `SHT_DYNSYM` sections are found by type, never by name; more than one of a type is kept (the gABI says a file may have only one now, but the crate does not refuse a second) (M3) | E10 | `symbols::symtab_and_dynsym_found_by_type`; `symbols::second_symtab_is_kept_not_refused` |
| [ok] | `rel.layout`: `SHT_REL` and `SHT_RELA` entries are read as 8 and 12 bytes (ELF32) and 16 and 24 bytes (ELF64); `r_info` splits into symbol (`>> 8`, type `& 0xff`) in ELF32 and (`>> 32`, `& 0xffffffff`) in ELF64; the crate lists entries and never applies one (M3) | E21 | `relocs::elf32_rel_and_rela`; `relocs::elf64_rel_and_rela`; `relocs::info_split_per_class` |
| [ok] | `rel.links`: a relocation section's `sh_link` is its symbol table and `sh_info` the section it applies to; relocation type numbers are processor-specific and are never named by this crate (M3) | E13, E21 | `relocs::rel_links_resolve`; `relocs::relocation_types_are_never_named` |
| [ok] | `note.entry`: a note is `namesz`, `descsz`, `type` (three 4-byte words in the file's byte order), then the name and the descriptor; the name is returned without its NUL; `namesz` 0 is no name; the descriptor bytes are returned raw and never interpreted (M3) | E23 | `notes::note_fields_name_and_desc`; `notes::note_without_name_is_valid`; `notes::descriptor_is_raw_bytes` |
| [ok] | `note.padding`: the descriptor and the next note are aligned to the padding unit, offsets counted from the start of the walked bytes; by default the unit is 8 when the declared `sh_addralign` or `p_align` is 8 and 4 otherwise (4 for raw bytes); `Gabi` (by class), `Bytes4` and `Bytes8` can be chosen explicitly (M3) | E23, A3 | `notes::unit_8_gnu_descriptor_is_at_16`; `notes::name_of_12_and_descriptor_of_130_aligned_to_8`; `notes::default_padding_follows_the_declared_alignment`; `notes::padding_unit_4_reads_the_next_note`; `notes::padding_unit_8_reads_the_next_note` |
| [ok] | `note.walk`: walking a `SHT_NOTE` section or `PT_NOTE` segment advances by at least 12 bytes per note and ends at the end of the bytes; a name or descriptor running past the end, or a padded length that overflows u64, is an error for that note and stops the walk; the walk terminates on any input (M3); a final name-only note may omit the name padding | E23 | `notes::walk_ends_at_the_section_end`; `notes::overlong_name_or_desc_stops_the_walk`; `notes::walk_always_makes_progress`; `notes::unpadded_name_only_last_note_is_read` |
| [ok] | `dyn.layout`: dynamic entries are 8 bytes (ELF32) or 16 bytes (ELF64): a signed tag and a value that is either an integer or an address; both are returned; the walk ends at the first `DT_NULL`, or at the end of the section or segment if there is none (reported, not refused) (M3); an unreadable section table with no `PT_DYNAMIC` is an error and a section over the cap never falls back to the segment | E25 | `dynamic::elf32_and_elf64_dyn_entries`; `dynamic::walk_ends_at_dt_null`; `dynamic::missing_dt_null_is_reported_not_refused`; `dynamic::unreadable_section_table_without_a_segment_is_an_error`; `dynamic::section_above_the_cap_does_not_fall_back_to_the_segment` |
| [ok] | `dyn.tags`: tags 0 to 34 of the gABI table are named (`DT_ENCODING` and `DT_PREINIT_ARRAY` both print as 32 in the extracted text: the crate keeps the number, names it `PREINIT_ARRAY`, and records the conflict); the value-or-address kind comes from the even and odd rule of E25 outside the two compatibility ranges (M3) | E25 | `dynamic::tags_named_from_the_table`; `dynamic::even_odd_rule_picks_the_value_kind`; `dynamic::tag_32_conflict_is_recorded` |
| [ok] | `dyn.strings`: `DT_NEEDED`, `DT_SONAME`, `DT_RPATH` and `DT_RUNPATH` values are offsets into the table at `DT_STRTAB` of size `DT_STRSZ`; the address is mapped to a file offset through the `PT_LOAD` segments with checked arithmetic, and a string outside that table or outside the buffer is an error for that entry (M3) | E25 | `dynamic::needed_names_resolve_through_strtab`; `dynamic::address_not_in_any_load_segment_is_refused`; `dynamic::offset_past_strsz_is_refused` |
| [ok] | `dyn.flags`: `DT_FLAGS` keeps all bits and names 0x1, 0x2, 0x4, 0x8 and 0x10; the relocation-table, init and fini tags are returned as address and size pairs without resolving or applying them (M3) | E25 | `dynamic::flags_keep_unnamed_bits`; `dynamic::address_size_pairs_returned_unresolved` |
| [ok] | `hash.sysv`: a `SHT_HASH` table is read as `nbucket`, `nchain`, buckets, chains (4-byte words); the gABI hash function is implemented and a lookup walks at most `nchain` steps and never divides when `nbucket` is 0; the GNU hash table is **not found** in the corpus and is not read (owner decision D8) (M3) | E26 | `dynamic::sysv_hash_function_known_values`; `dynamic::lookup_follows_the_chain`; `dynamic::zero_nbucket_never_divides`; `dynamic::chain_loop_is_bounded_by_nchain` |
| [ok] | `debug.bytes`: any section is handed out by name as bytes with its `SHF_COMPRESSED` bit visible; the `.debug_*` and `.zdebug_*` names get no special parsing; the crate contains no DWARF decoding, which belongs to `dwarfkit` (M3) | E16, E14 | `debug::debug_sections_are_plain_sections`; `debug::compressed_flag_is_visible_on_debug_sections` |
| [ok] | `debug.no-dwarf`: no module of the crate decodes LEB128, abbreviation tables, line programs or any DWARF structure (checked by a source grep, as `lint.rs`) (M3) | PLAN.md | `debug::crate_has_no_dwarf_decoding` |
| [ok] | `hostile.noio`: the core has no `std::fs`, `std::net`, clock or randomness, and no `unsafe`; enforced by the lint table (`unsafe_code = "forbid"`) and a grep test (M1) | PLAN.md | `lint::core_has_no_io_and_no_unsafe` |
| [ok] | `hostile.counts`: every count and size taken from the ELF header and section header 0 (`e_phnum`, `e_shnum` and the escaped count; the counts of each later structure are covered by that structure's own rows) is checked against the buffer and a named cap before it sizes an allocation or a loop; the caps are in a `Limits` value with documented defaults (`docs/sources.md`, "Hostile-input caps") (M1) | docs/sources.md | `hostile::counts_beyond_the_buffer_are_refused`; `hostile::caps_are_named_and_lowerable` |
| [ok] | `hostile.overflow`: every offset plus length is computed in u64 with checked arithmetic and compared with the buffer length; `0xffffffff`, `0xffffffffffffffff` and values that wrap give an error on each table the M1 code locates (later structures add their own cases to `hostile::*`), never a panic or a wrapped small range (M1) | docs/sources.md | `hostile::offsets_that_wrap_are_refused`; `hostile::max_values_in_every_offset_field` |
| [ok] | `hostile.divzero`: no field is a divisor unchecked: `p_align` at M2 (it is tested at 0, 1, 2, 3, 2^31, 2^63 and 2^64 - 1 and the code uses no division or remainder), and `sh_entsize` and `nbucket` join with the symbol and hash rows (M2) | docs/sources.md | `hostile::zero_divisors_never_panic` |
| [ok] | `hostile.loops`: every walk (notes, dynamic entries, hash chains, group members, string scans) ends within the input and within its cap on any bytes, including one that makes no progress (M3) | docs/sources.md | `hostile::degenerate_notes_dynamic_and_hash_terminate` |
| [ok] | `hostile.truncate`: truncating a valid hand-built file at every structure boundary and flipping each byte of the ident, the headers and the first entries never panics, through every public reader (headers, sections, symbols, notes, dynamic) (M2) | docs/sources.md | `hostile::truncation_and_bitflip_sweep_never_panics` |
| [ok] | `hostile.alloc`: no field sizes an allocation before it is checked against the buffer and a cap; crafted counts fail with an error, not an abort. The proof is the separate non-published crate `elfobjkit-allocprobe/` (it needs `unsafe` for a counting allocator), run with `cargo test` in that directory (M3) | docs/sources.md "Hostile-input caps" | `elfobjkit-allocprobe/tests/probe.rs`; `hostile::crafted_counts_and_lengths_error_without_allocating` |
| [ok] | `measure.wsl`: gated on `ELFOBJKIT_REAL_DIR`, every ELF file under a directory (the Arch WSL distribution's `/usr/bin` and `/usr/lib` reached through `\\wsl$`, or a copy outside the repository) parses with its headers, sections, symbols and dynamic table read, and `e_ehsize`, `e_phentsize` and `e_shentsize` equal the derived structure sizes; nothing is copied into the repository, and the run is skipped loudly when the variable is unset (M4) | docs/sources.md "Real files" | `real::every_elf_file_in_the_directory_reads`; `real::entry_sizes_match_the_derived_structure_sizes` |
| [ok] | `measure.notes`: on the real files the declared-alignment rule consumes every note section and segment exactly, by a hand walk independent of the crate, and the crate's default walk yields the same names and descriptors (24,739 of 24,739 sources; choosing by class consumes only 13,919) (M4) | E23, A3 | `real::note_padding_reading_consumes_real_sections_exactly` |
| [ok] | `measure.refusals`: a hard refusal that no real file needs is a bug (the `pekit` lesson): every file refused in the real run is listed with its reason and either justified in `docs/sources.md` or turned into a reported violation (M4) | docs/sources.md | `real::refusals_in_the_real_run_are_justified` |
| [ok] | `measure.mutation`: a row becomes `[ok]` only when its test was seen to fail with the behaviour broken once and passed again after the revert; the mutation record for each closed row is kept in `ROADMAP.md`'s notes (M4) | AGENTS.md invariant 5 | `real::mutation_record_exists_for_every_closed_row` |
| [ok] | `viol.unreadable`: what cannot be read (a header table, the name table index, a section's or segment's bytes, a dynamic array over the cap) is named by `violations()`, so an empty list never means unread (M3) | AGENTS.md invariant 6 | `shdr::unreadable_tables_and_bytes_are_named_by_violations` |
| [ok] | `shdr.dynamic-link`: the `sh_link` of a `SHT_DYNAMIC` section must be a `SHT_STRTAB` section; 0 or another type is a reported violation (a link at or past the section count stays `LinkOutOfRange` only) (M3) | E13 Figure 4-14; found by `readelf2` (D11) | `shdr::dynamic_link_must_be_a_string_table` |
| [ok] | `phdr.empty-segments`: a `PT_INTERP` or `PT_DYNAMIC` segment of size 0 is read without error (an empty path) and reported (M2) | E22, E25; found by `readelf2` (D11) | `phdr::empty_interp_and_dynamic_segments_are_reported` |
| [ok] | `hostile.time`: `violations()` and the name lookups are not quadratic on crafted files: symbol entries scanned over all tables are capped (`max_scanned_symbols`, reported), a name is capped (`max_name_len`), and an unterminated table is detected once (M3) | docs/sources.md "Hostile-input caps" | `bounds::many_symbol_tables_do_not_rescan_the_sections`; `bounds::symbol_entries_scanned_are_capped_over_all_tables`; `bounds::section_names_in_an_unterminated_table_fail_in_constant_time`; `bounds::needed_names_in_an_unterminated_table_fail_in_constant_time`; `bounds::a_name_above_the_cap_is_an_error`; `bounds::symbol_table_for_every_section_does_not_rescan_the_sections` |
| [ok] | `measure.fields`: field values (headers, sections, symbols, relocations, dynamic entries, notes, strings) agree with GNU `readelf` on real files, with every presentation difference listed; the one disagreement is little-endian ELF64 MIPS `r_info` (D10) (M4) | E2, E21 | `readelf::field_values_agree_with_readelf`; `readelf::comparison_reports_differences`; `readelf2` (groups, hash tables, notes by section and segment, section flags and bytes, compression headers, section by name, interpreter, `violations()`) |

## Mutation record

A row is `[ok]` only when its tests were seen to fail with the behaviour broken once and to pass again after the revert.
Each line is one mutation of the source made by a script (scratch, outside the repository), the test run, and the tests that
failed; all 41 mutations below failed the named tests, and the full suite passed again after every revert. Written 2026-12-04 (M1).

| Row | Mutation | Failed tests |
|---|---|---|
| `ident.magic` | magic comparison replaced by `false`; `Truncated.need` set to 0 | `wrong_magic_is_not_elf`; `buffer_shorter_than_ident_is_refused` |
| `ident.class` | class 2 read as 32-bit; class 0 accepted as 32-bit; header size chosen as if always 64-bit | `class_1_and_2_select_layouts`, `class_comes_from_ident_not_machine`; `class_0_and_3_are_refused`; `class_1_and_2_select_layouts` and others |
| `ident.data` | `EI_DATA` 1 read as MSB; 3 accepted as MSB; MSB `u16` read little-endian | `data_1_and_2_select_byte_order`; `data_0_and_3_are_refused`; `same_file_in_both_orders_reads_equal` |
| `ident.version-osabi` | version rule `!= 0`; OSABI 3 named `LINUX`; arch range `> 64`; pad check removed | `version_not_1_and_nonzero_pad_are_violations_not_errors`; `osabi_named_from_the_table` (twice); the first again |
| `ehdr.layout32` | `e_phoff` read at 32; `e_entry` read at 20; flags offset 32 instead of 36 | `elf32_fields_at_derived_offsets` (all three) |
| `ehdr.layout64` | `e_shoff` read at 32; flags offset 44 instead of 48 | `elf64_fields_at_derived_offsets` (both) |
| `ehdr.type` | OS range starts at 0xfe01; `CORE` unnamed | `os_and_proc_ranges_are_classified_not_refused`; `type_named_for_0_to_4` |
| `ehdr.machine` | 62 named `AMD64`; unknown values named `?` | `machine_named_for_the_subset`; `unknown_machine_is_kept_raw` |
| `ehdr.sizes` | program header size must equal, not exceed; section header size check removed; `ehsize` check removed | `larger_entry_sizes_are_tolerated`; `smaller_entry_size_is_refused_only_when_the_table_is_read`; `wrong_ehsize_is_a_violation` |
| `ehdr.shnum-escape` | escape triggered at `e_shnum == 1`; violation threshold 3; ELF32 `sh_size` read at 16; ELF64 `sh_size` truncated to 32 bits | `zero_shnum_reads_count_from_shdr0`, `escape_count_beyond_the_buffer_is_refused` |
| `ehdr.shstrndx-escape` | index check `>` for `>=`; ELF32 `sh_link` read at 28; ELF64 at 44; index 0 no longer means no names | `shstrndx_out_of_range_refused_on_name_lookup`, `shstrndx_escape_reads_sh_link_of_shdr0`, `shstrndx_zero_means_no_names` |
| `ehdr.no-tables` | `e_phoff` 0 no longer means no table; `e_shoff` 0 check removed; table end check loosened by 100 bytes | `no_program_headers_is_valid`, `no_section_headers_is_valid`, `no_section_headers_when_shoff_is_zero`, `table_past_the_buffer_is_refused` |
| `hostile.counts` | program header cap `>=`; section cap ignores `Limits`; program cap hard-coded | `caps_are_named_and_lowerable`, `counts_beyond_the_buffer_are_refused`, `offsets_that_wrap_are_refused` |
| `hostile.overflow` | `checked_add` replaced by `wrapping_add` (fails `offsets_that_wrap_are_refused`, `max_values_in_every_offset_field`); `checked_mul` replaced by `wrapping_mul` | `offsets_that_wrap_are_refused` |
| `hostile.noio` | a `std::fs` token and an `unsafe` token added to a source file | `core_has_no_io_and_no_unsafe` (both) |

One mutation **survived the first run**: replacing `checked_mul` by a wrapping product. The test used a count whose wrapped
product was still beyond the buffer. `offsets_that_wrap_are_refused` now uses an entry size of 0x8000 and a count of 2^49, whose
wrapped product is 0, and the mutation fails it. The first run also hit four patterns that `cargo fmt` had reflowed; they were
rewritten against the formatted source and rerun.

M2 (2026-12-05). Every line is one mutation of the source made by a script (scratch, outside the repository); the named tests failed
each time and the suite passed again after every revert. 54 mutations failed their tests; one more, replacing the group size check
`bytes.len() < 1`, was an equivalent mutant (the `% 4` check also rejects it) and the real mutation, removing the `< 4` check, failed
`group_size_not_a_multiple_of_4_is_refused`. Two patterns were not found after `cargo fmt` reflowed the code and were redone by hand.

| Row | Mutation | Failed tests |
|---|---|---|
| `phdr.layout` | `p_filesz`, `p_flags`, `p_align` (ELF64) and `p_flags` (ELF64, second field) each read at a wrong offset | `elf32_phdr_fields`, `elf64_phdr_fields_flags_second`, and others that depend on the field |
| `phdr.types` | processor range starts one high; `GNU_EH_FRAME` named for every machine; `TLS` renamed | `ranges_are_classified`; `gnu_eh_frame_named_for_x86_64_only`; `types_0_to_7_named` |
| `phdr.segment-bytes` | `check_table` removed from `range`; end computed with `+ 1`; length capped at 4 | `offset_plus_size_overflow_is_refused`; `segment_bytes_within_the_buffer`, `segment_past_the_buffer_is_refused_on_access` |
| `phdr.rules` | `filesz >=`; `vaddr <=`; `PT_INTERP` repeat check off; `PhdrAfterLoad` reported as `PhdrRepeated`; alignment guard at 0x2000; congruence inverted; power-of-two test inverted | `filesz_above_memsz_is_reported`; `load_order_violation_is_reported`; `interp_and_phdr_rules_are_reported` (twice); `align_rules_are_reported_and_zero_never_divides` (three) |
| `phdr.interp` | the last `PT_INTERP` used; the NUL kept in the path; a missing NUL no longer an error | `interp_path_is_nul_bounded` (twice); `interp_without_nul_is_refused` |
| `shdr.layout` | ELF32 `sh_size`, `sh_addralign`; ELF64 `sh_info`, `sh_entsize` at wrong offsets | `elf32_shdr_fields`; `elf64_shdr_fields` |
| `shdr.index0` | entry 0 check moved to entry 1; `sh_info` condition removed | `index0_with_nonzero_type_is_a_violation` (both) |
| `shdr.types-flags` | types 12 and 13 made standard; OS mask bits read from the processor mask; ELF32 flags truncated to 8 bits; bit 0x8 treated as named | `types_named_and_12_13_left_raw`; `flags_keep_unnamed_bits` (three) |
| `shdr.data` | `SHT_NULL` no longer bytes-free; the NOBITS short-circuit removed; size reduced by one | `nobits_has_no_bytes_and_unchecked_offset`; `index0_is_the_null_section`; `section_bytes_within_the_buffer` and others |
| `shdr.names` | index check `<=`; index 0 not special; name index shifted by one; no name table returned an empty name | `bad_name_indexes_are_errors_not_reads`; `zero_name_is_empty` (twice); `names_come_from_shstrtab` |
| `shdr.links` | `SHT_DYNAMIC` removed from the link types; `SHF_INFO_LINK` ignored; link 0 accepted; `<=` and `>` at the boundary (link and info) | `link_interpreted_per_type`; `link_out_of_range_is_a_violation_and_absent` (the boundary needs a link equal to the section count) |
| `shdr.overlap` | `start <= max_end`; the reach not extended; header overlap test loosened; sort removed | `gaps_are_allowed`; `overlap_is_reported_not_refused` (three) |
| `shdr.compressed` | ELF64 `ch_addralign` and ELF32 header length wrong; the flag test inverted; NOBITS no longer excluded | `compressed_section_header_parsed_raw_bytes_kept` (all), `short_compressed_section_is_refused` |
| `shdr.group` | `% 4 != 1`; the `< 4` size check removed; members include the flag word | `group_size_not_a_multiple_of_4_is_refused` (both); `group_flag_word_and_members` |
| `hostile.divzero` | the alignment guard removed and congruence computed with `%` | `zero_divisors_never_panic` (and the truncation sweep) |
| `hostile.truncate` | `range` without its bounds check and with slice indexing; a name read by slice indexing | `truncation_and_bitflip_sweep_never_panics` (both) |

Build notes: strings and symbols (M3, 2026-12-05; built by a subagent in its own worktree, merged and rerun by the coordinator).

Mutations were made by a script kept at `...\scratchpad\mutate.py` (source patterns matched whitespace-insensitively; file restored after each run; full suite re-run at the end, all green). 93 mutations in the main run: 86 failed their tests first time, 5 survived, 2 did not compile and were redone. Of the 5 survivors: 2 are equivalent mutants (below); 3 were real gaps and the tests were strengthened (a table with several non-local symbols below `sh_info`, `sh_info` 0 with symbol 0, a shndx section with more words than symbols); each of those and the redone ones then failed. Follow-up runs: 8 + 2 mutations, all failed after strengthening except the equivalent one. Final: every non-equivalent mutation fails a named test.

Equivalent mutants (left alone): `if index >= self.len() { return None }` in `SymbolTable::get` (weakened or removed it still returns `None`, the following slice `get(start..end)` is out of range for index == len, because the section bytes are exactly `sh_size` and the tail is shorter than one entry); and widening the processor range `13..=15` to `12..=15` (the OS arm `10..=12` matches first; `14..=15` fails, as recorded).

| Row | Mutation | Failed tests |
|---|---|---|
| `str.table` | `index == 0` special case removed; bound `<=`; NUL search inverted; NUL kept in the string; start shifted by one; index 1 also empty | `empty_table_accepts_only_zero`; `index_past_the_section_is_refused`; `string_at_index_stops_at_nul` and others (all six) |
| `str.section-type` | type check inverted; first-byte rule off; last-byte rule off or `!= 1`; violations scanned with the any-type lookup; wrong violation variant; section index off by one | `non_strtab_is_refused` (and others); `missing_leading_or_trailing_nul_is_a_violation` (all the rest) |
| `sym.layout` | ELF32 value, size, info, other, shndx at wrong offsets; ELF64 info, other, shndx, value, size at wrong offsets; name offset; ELF32 size 20; ELF64 size 32 | `elf32_sym_fields`, `elf64_sym_fields_info_before_value` (all 13) |
| `sym.count` | divisor 8; tail modulus 8; ELF32 entry size 24; entsize check `>`, `<`, `==`; tail test `> 1`; tail reported as 0; `got` reported as 0 | `count_is_size_over_entry_size`; `partial_tail_entry_is_reported`; `entsize_zero_or_wrong_is_a_violation` (all 9 non-equivalent) |
| `sym.info` | `>> 3`; `& 0x7` on info; `& 0x7` on other; OS range 10..=13 and 11..=12; processor range 14..=15; binding standard range cut; type standard range cut; names "WEEK", "TLSX", FILE as SECTION; INTERNAL and HIDDEN swapped; type 10 named `GNU_IFUNC`; type class shifted | `info_splits_bind_and_type`; `other_uses_low_two_bits`; `ranges_are_classified`; `gnu_ifunc_value_stays_raw` |
| `sym.shndx` | each range boundary of the five special ranges moved; ABS named COMMON; `SHN_COMMON` constant moved; escape test inverted; word offset `* 8`; shndx section chosen without its link check; word rule inverted both ways; size rule `>`, `<`; word offset `* 2` in the violation scan; wrong index in the violation | `special_indexes_are_named`; `xindex_reads_the_shndx_section`; `missing_shndx_section_for_escape_is_refused_on_access` |
| `sym.names` | `st_name == 1` as no name; link replaced by section 2; link ignored (`Some(_)` gives an error); name index +1; null test inverted; each of the six null-field comparisons replaced by true; `info >= count`, `count + 1`; `i > info`, `i <= info`; first-only flags removed (both); index-0 exemption moved or removed; local test inverted | `names_through_sh_link`; `first_entry_must_be_null_is_reported`; `local_after_first_global_is_reported`; `symtab_and_dynsym_found_by_type` |
| `sym.tables` | type filter inverted; `last()` for `next()`; symbol-table type test narrowed to one type (two ways); only SYMTAB or only DYNSYM scanned for violations; `dynsym()` and `symtab()` swapped | `second_symtab_is_kept_not_refused`; `symtab_and_dynsym_found_by_type`; `dynsym_violations_are_reported_like_symtab_ones` |

Build notes: relocations and section bytes (M3, 2026-12-05; built by a subagent in its own worktree, merged and rerun by the coordinator).

All mutations made by `D:\...\scratchpad\mut\mut.py` (kept outside the worktree), whitespace-insensitive match, file restored after each, `cargo test --test <file>` run. 44 mutations counted (20 `rel.layout`, 6 `rel.links`, 14 `debug.bytes`, 4 `debug.no-dwarf`); all 44 failed a named test in their final form, 0 survive; one more was a no-op equivalent and is dropped (below). Two survived on the first pass and the tests were strengthened (marked *).

| Row | Mutation | Failed tests |
|---|---|---|
| `rel.layout` | `Rel32` size 8 changed to 12; `Rela64` size 24 changed to 16 | `elf32_rel_and_rela`, `entry_size_mismatch_is_reported_not_refused`, `info_split_per_class`, `size_that_is_not_a_whole_number_of_entries_is_reported`, `relocation_types_are_never_named`; `elf64_rel_and_rela` and the same three |
| `rel.layout` | ELF32 `r_info` read at 0 instead of 4; ELF32 `r_addend` read at 4 instead of 8; ELF32 `r_offset` read at 4 | `elf32_rel_and_rela` (all three), `info_split_per_class` (first) |
| `rel.layout` | ELF64 `r_info` read at 0 instead of 8; ELF64 `r_addend` read at 8 instead of 16 | `elf64_rel_and_rela` (both), `info_split_per_class` (first) |
| `rel.layout` | ELF32 addend zero-extended instead of sign-extended | `elf32_rel_and_rela` |
| `rel.layout` | entry count `len + 1`; entry slice end `- 1` | `elf32_rel_and_rela`, `elf64_rel_and_rela` and others |
| `rel.layout` | addend read for `SHT_REL` (inverted `rela` test); `SHT_REL` treated as `SHT_RELA` | `elf64_rel_and_rela`; six tests including both layout tests |
| `rel.layout` | ELF32 symbol `>> 7`; type mask `0x1ff`; ELF64 symbol and type byte halves swapped (two mutations) | `info_split_per_class` (all four) |
| `rel.layout` | entsize check `!=` weakened to `<`; size multiple check weakened to `% > 1` | `entry_size_mismatch_is_reported_not_refused`; `size_that_is_not_a_whole_number_of_entries_is_reported` |
| `rel.layout` | non-relocation section returns an (empty) `Relocations` instead of `None`; section-bytes error swallowed with `unwrap_or(&[])` | `only_relocation_sections_have_entries`, `bytes_outside_the_buffer_are_an_error_and_nobits_is_empty` (both) |
| `rel.links` | `symbol_table` from `sh_info`; `target` from `sh_link`; raw `Some(sh.link)` and `Some(sh.info)` instead of the checked resolvers (four mutations) | `rel_links_resolve` (all four) |
| `rel.links` * | a `const R_X86_64_PC32` added to `src/`; a `reloc_type_name` function added (first pass survived: the grep only looked for `R_` names) | `relocation_types_are_never_named` (both, after adding the `_name(` / `&'static str` checks) |
| `debug.bytes` | name match by prefix; by ASCII case-insensitive compare | `debug_sections_are_plain_sections` (both) |
| `debug.bytes` | compressed test inverted; `flags != 0`; constant `false` | `compressed_flag_is_visible_on_debug_sections` (all three; the first also `debug_sections_are_plain_sections`) |
| `debug.bytes` | byte order fixed to `Lsb`; bytes truncated to empty; index off by one in `NamedSection`; index off by one in the iterator | `debug_sections_are_plain_sections`; five tests; `debug_sections_are_plain_sections`, `first_of_several_sections_with_one_name_is_returned`; `first_of_several_sections_with_one_name_is_returned` |
| `debug.bytes` | final `first_error` ignored (`Ok(None)`); first name error not recorded; out-of-bounds bytes swallowed | `lookup_errors_are_reported` (all three) |
| `debug.bytes` * | name error aborts the search with `return Err(e)` (survived first pass: the bad-named section was after the match; a second case with it before the match was added) | `lookup_errors_are_reported` |
| `debug.bytes` | empty-name guard removed | `debug_sections_are_plain_sections` |
| `debug.no-dwarf` | `fn read_uleb128` in `debug.rs`; `const DW_TAG_member` in `reloc.rs`; a comment saying "abbrev table" in `strtab.rs`; a `MAX_LINE_PROGRAM` constant in `limits.rs` | `crate_has_no_dwarf_decoding` (all four) |

Dropped as equivalent: adding a never-taken match arm `Err(_) if false => {}` (a no-op by construction, not a surviving behaviour).

Build notes: notes (M3, 2026-12-05; built by a subagent in its own worktree, merged and rerun by the coordinator).

| Row | Mutation | Failed tests |
|---|---|---|
| `note.entry` | namesz and descsz words swapped | 7 failed, 0 survived |
| `note.entry` | type read at offset 4 instead of 8 | 7 failed |
| `note.entry` | name starts at +8 instead of +12 | 8 failed |
| `note.entry` | trailing NUL not removed from name | 7 failed |
| `note.entry` | any last byte removed from name | note_without_name_is_valid |
| `note.entry` | descriptor one byte short | 7 failed |
| `note.entry` | name returned with its padding | 7 failed |
| `note.padding` | padding rounds down | 7 failed |
| `note.padding` | padding adds a full unit when already aligned | 5 failed |
| `note.padding` | Gabi ELF32 gives 8 | 7 failed |
| `note.padding` | Gabi ELF64 gives 4 | 6 failed |
| `note.padding` | name padding ignored | 7 failed |
| `note.padding` | descriptor padding ignored | 7 failed |
| `note.padding` | unit 0 treated as 8 | an_error_ends_the_walk_and_unit_zero_means_four |
| `note.padding` | Bytes8 gives 4 | padding_unit_4_reads_the_next_note, padding_unit_8_reads_the_next_note |
| `note.walk` | end at remaining<=1 instead of 0 | walk_always_makes_progress |
| `note.walk` | header minimum 11 | walk_ends_at_the_section_end |
| `note.walk` | header minimum 13 (<= 12) | 3 failed |
| `note.walk` | cap off by one | walk_always_makes_progress |
| `note.walk` | cap never checked | walk_always_makes_progress |
| `note.walk` | TooMany count off by one | walk_always_makes_progress |
| `note.walk` | seen not incremented | walk_always_makes_progress |
| `note.walk` | error does not end the walk | 4 failed |
| `note.walk` | position never advances | 9 failed |
| `note.walk` | slice end one short / one long | 9 / 8 failed |
| `note.walk` | name out of range not an error | overlong_name_or_desc_stops_the_walk |
| `note.walk` | descriptor out of range not an error | overlong_name_or_desc_stops_the_walk |
| `note.walk` | trailing padding past the end is an error | walk_ends_at_the_section_end |
| `note.walk` | position not clamped to the end | survived: equivalent (remaining uses saturating_sub, behaviour identical) |
| `note.walk` | pad sum with wrapping add | survived: equivalent (sizes are u32, cannot wrap in u64) |

30 mutations: 28 failed a named test, 2 survived and are equivalent mutants. Note: the first run showed "position never advances" and "error does not end the walk" as aborting the test binary by memory exhaustion (detected but not by a named test); collect() in the tests is now bounded (take(5000)) so they fail by assertion.

Build notes: dynamic section and hash table (M3, 2026-12-05; built by a subagent in its own worktree, merged and rerun by the coordinator).

M3 dyn/hash (2026-12-05). Each line one source mutation by script (outside the repo); the named tests failed each time and the
suite was restored after each. 87 mutations: 86 failed tests, 1 equivalent mutant survived (below), 1 hang (counts as failed).

| Row | Mutation | Failed tests |
|---|---|---|
| `dyn.layout` | ELF32 value read at 0; ELF64 value at 4; ELF32 entry size 16; ELF64 entry size 8 | `elf32_and_elf64_dyn_entries` and many others (all four) |
| `dyn.layout` | tag read unsigned in ELF32; DT_NULL test replaced; byte order fixed to LSB in entry reads | `elf32_and_elf64_dyn_entries`; `walk_ends_at_dt_null` (and others); `elf32_and_elf64_dyn_entries` (MSB) |
| `dyn.layout` | cap `>=` to `>`; cap ignored; TooMany count 0 | `entry_count_is_capped_and_the_cap_is_lowerable` (all three) |
| `dyn.layout` | trailing bytes forced 0; end kind forced EndOfBytes; violation test inverted; trailing test inverted | `missing_dt_null_is_reported_not_refused`; `walk_ends_at_dt_null`; both; `missing_dt_null_is_reported_not_refused` |
| `dyn.layout` | section error swallowed instead of falling back; `get` `>`; `iter` inclusive; `find` returns last; section/segment type guards removed; `dynamic_from_*` returns None | `section_is_preferred_and_the_segment_is_the_fallback`; `elf32_and_elf64_dyn_entries`, `walk_ends_at_dt_null`; same; `flags_keep_unnamed_bits`; `a_section_of_another_type_is_not_a_dynamic_array` (x3 with the last) |
| `dyn.tags` | range start 33; HIOS exclusive; HIPROC exclusive; LOPROC+1; processor range removed; parity inverted | `even_odd_rule_picks_the_value_kind` (all), `tag_32_conflict_is_recorded`, `tags_named_from_the_table` |
| `dyn.tags` | tag 32 named ENCODING; FLAGS removed from value kinds; TEXTREL, DEBUG removed from tables; SYMTAB_SHNDX renamed | `tag_32_conflict_is_recorded`, `tags_named_from_the_table` (each) |
| `dyn.tags` | ambiguity test tag 33; `as_value`/`as_address` swapped; DT_LOOS and DT_HIOS constants shifted | `tag_32_conflict_is_recorded`; `tags_named_from_the_table`, `even_odd_rule_picks_the_value_kind`; `tag_32_conflict_is_recorded` |
| `dyn.strings` | segment start `>`; segment end `<`; PT_LOAD filter removed; memsz instead of filesz; offset uses addr; wrapping add; bounds check removed | `address_not_in_any_load_segment_is_refused` (and `needed_names_resolve_through_strtab` for the offset one) |
| `dyn.strings` | wrapping `p_vaddr + p_filesz` | SURVIVED: equivalent (a wrapped end is below any `addr >= p_vaddr`), no test possible |
| `dyn.strings` | DT_STRTAB lookup uses STRSZ; NEEDED filter uses SONAME; soname/rpath/runpath tags swapped; STRSZ ignored (size + 1); MissingTag removed (both); offset forced 0; offset truncated to 32 bits | `address_not_in_any_load_segment_is_refused`; `needed_names_resolve_through_strtab` (several); `offset_past_strsz_is_refused`; `string_table_at_the_edges_of_a_segment_and_wide_offsets` (the 32-bit one, a first-run survivor) |
| `dyn.flags` | STATIC_TLS renamed; unnamed mask loses a bit; `bits` truncated; DT_FLAGS lookup wrong tag; DF constants changed; `has` any-bit | `flags_keep_unnamed_bits` (all) |
| `dyn.flags` | entsize dropped; RELA/REL/JMPREL/INIT/FINI/PREINIT size tags swapped; fini/init swapped; address defaulted | `address_size_pairs_returned_unresolved` (all) |
| `hash.sysv` | shift 5; fold shift 28; `h &= !g` removed; mask 0xff000000; NUL stop removed | `sysv_hash_function_known_values` (all) |
| `hash.sysv` | nchain read at 0; need ignores nchain; need halved; `>=`; check removed; word base 4 | `lookup_follows_the_chain`, `table_is_bounded_by_its_section`, `hash_table_is_found_through_dt_hash` (and others) |
| `hash.sysv` | bucket `>`; chain `>` (a first-run survivor, fixed by `words_past_the_arrays_are_not_part_of_the_table`); chain base without nbucket | `words_past_the_arrays_are_not_part_of_the_table`; `lookup_follows_the_chain` |
| `hash.sysv` | `checked_rem` replaced by `%` | `zero_nbucket_never_divides` |
| `hash.sysv` | loop `0..=nchain`; `0..nchain-1`; unbounded `loop` | `chain_loop_is_bounded_by_nchain` (first two); the third hangs the test (killed by timeout) |
| `hash.sysv` | STN_UNDEF check removed; match inverted; STN_UNDEF = 1; type guard removed; DT_HASH mapped as 8 bytes; DT_HASH tag wrong; chain via bucket; start bucket 0 | `lookup_follows_the_chain` etc., `hash_table_is_found_through_dt_hash` |

Survivors found on the first run and fixed by new tests: `addr > p_vaddr` (segment start boundary), `e.value & 0xffffffff`
(offsets above 32 bits), `chain(i)` bound `>` (words after the table), `dynamic_from_section`/`_segment` type guards, DT_LOOS/DT_HIOS
constants. Two patterns were not found at first (a method call split across lines by rustfmt) and were redone.
Tool lesson: a pattern with `\n` indentation in a line-split call needs the token form; the script matches token-by-token.

Coordinator's M3 rows (`hostile.loops`, and the M3 additions to `hostile.truncate`: `m3_readers_survive_truncation_and_bit_flips` runs
every M3 reader over a valid image with a dynamic section, hash, dynamic symbols, relocations and a note, truncated at every length and
with every byte set to four values, in all four class and byte-order combinations). Seven mutations, all failed:

| Row | Mutation | Failed tests |
|---|---|---|
| `hostile.loops` | note cap check removed; note cap loosened by 1000; dynamic cap check removed; hash chain bound widened by 1000; `nbucket` used as a divisor without a check | `degenerate_notes_dynamic_and_hash_terminate` (and the sweep for the divisor) |
| `hostile.truncate` | note slice and `Rd::arr` made to index instead of `get` | `truncation_and_bitflip_sweep_never_panics`, `m3_readers_survive_truncation_and_bit_flips`, `degenerate_notes_dynamic_and_hash_terminate` |

M4 (2026-12-05). The measurement harness `tests/real.rs` was built by a subagent in its own worktree; the coordinator extended it with
the M3 readers and the note-padding hand walk, and reran it. Mutations, all failed:

| Row | Mutation | Failed tests |
|---|---|---|
| `measure.wsl` | the derived ELF64 program header size changed from 56 to 54 in the harness | `entry_sizes_match_the_derived_structure_sizes` (1459 mismatches on `/usr/bin`); the always-on `entry_size_checks_fail_on_a_wrong_derived_size` checks the helper functions |
| `measure.notes` | (first version, superseded: it asserted the wrong padding formula) name padded on its own in the crate, the old bug | `note_padding_reading_consumes_real_sections_exactly` and ten tests of `tests/notes.rs` |
| `measure.refusals` | the empty `PT_INTERP` segment fix removed, run over the Go test data | `refusals_in_the_real_run_are_justified` (2 unjustified access errors) |
| `measure.mutation` | the `hostile.noio` line removed from this record | `mutation_record_exists_for_every_closed_row` |

Results of the runs are in `docs/sources.md`, "Real files". The first mutation-record test also found that the notes subagent had written its
row ids without backticks; they were corrected.

Review round (2026-12-13; allocation probe, `readelf` comparison, code review and note investigation, each by a subagent in its own
worktree). Each fix was broken and its new test seen to fail by the agent that made it.

| Row | Mutation | Failed tests |
|---|---|---|
| `hostile.alloc` | allocations sized from `e_phnum`, the escaped section count, `nchain`, `descsz` and `sh_size` added in turn | the probe |
| `hostile.time` | the per-table rescan, the scan cap and the last-NUL shortcut removed in turn | the `bounds` tests (the rescan one ran past 10 minutes against its bound) |
| `viol.unreadable` | the unreadable-table and unreadable-bytes reports removed | `unreadable_tables_and_bytes_are_named_by_violations` |
| `measure.fields` | the ELF64 `st_size` read moved to offset 8 | `field_values_agree_with_readelf` (689 disagreements) |
| `note.padding` | name padded on its own; declared alignment ignored; declared alignment not passed to the walk | 10, 4 and 3 tests of `tests/notes.rs` (padding the descriptor size on its own is an equivalent mutant) |

`readelf2` (2026-12-19; every ELF file under the Arch WSL `/usr`: 5,771 files, 2,556,595 values, about 22 minutes). Mutations in a scratch copy, each
failing the comparison: the comdat flag (60 disagreements), a hash chain index off by one (60), the compressed flag inverted (473), section bytes
shifted by one (464), the `SHF_ALLOC` constant (2,913), the ELF-header overlap check removed (9), the interpreter truncated by a byte (100),
segment note bytes truncated (280).

D11 rules (2026-12-19). Mutations that failed their tests: the string-table type check removed; the link bound `<=` (the boundary needs a link
equal to the section count); the `SHT_DYNAMIC` condition changed to another type; the empty-segment test `== 1`; the `PT_DYNAMIC` arm removed.

| Row | Mutation | Failed tests |
|---|---|---|
| `shdr.dynamic-link` | type check removed; bound `<=`; condition on the wrong section type | `dynamic_link_must_be_a_string_table` |
| `phdr.empty-segments` | size test `== 1`; the `PT_DYNAMIC` arm removed | `empty_interp_and_dynamic_segments_are_reported` (and `interp_and_phdr_rules_are_reported`) |

## Hostile-input caps

The caps are named constants in a `Limits` value, lowerable by the caller, each tested by `hostile.counts`; proposed
defaults are in `docs/sources.md`, "Hostile-input caps an ELF reader needs" (sections 1,048,576; program headers 65,535;
dynamic entries 65,536; notes per walk 1,048,576). Counts, offsets and sizes in headers are checked against the buffer
and a cap **before** they size anything: no `Vec::with_capacity`, no `repeat(n)` and no loop bound comes from a file
field unchecked; tables are read lazily, one entry at a time, from the borrowed buffer; every `offset + length` is
`u64` arithmetic compared with the buffer length (`hostile.overflow`).

## Plan for later (recorded, not done at M0)

1. **Measure against real files (M4, `measure.wsl`).** The Arch Linux WSL 2 distribution on this machine holds about
   2,136 files in `/usr/bin` and 2,834 `*.so*` entries in `/usr/lib` (x86-64, class 2, little-endian; `docs/sources.md`,
   "Real files"). A gated test, `ELFOBJKIT_REAL_DIR=\\wsl$\archlinux\usr\bin` (or a copy outside the repository), reads
   every ELF file read-only and compares `e_ehsize`, `e_phentsize` and `e_shentsize` with the derived sizes (E2), settles
   the note padding (A3), and lists every refusal. Git for Windows and Docker directories hold no ELF files. Nothing is
   copied into the repository. Missing coverage to arrange: big-endian files, ELF32 files and relocatable objects
   (Rust `.rlib` members and `.o` files from a toolchain build are candidates), which the owner may need to supply.
2. **Mutation checks.** A row is `[ok]` only when its test was seen to fail with the behaviour broken once (break it, run
   the test, watch it fail, revert, watch it pass). The record of each closed row (what was broken, which test failed)
   goes in a "Mutation record" section of this file; `measure.mutation` checks that every `[ok]` row has one.
3. **Treat a hard refusal that nothing depends on as a bug** (the `pekit` lesson: the 0x80 file alignment drivers).
   Every rule the gABI states about *well-formed* files (E9 non-overlap, E22 ordering, E18 local-first order) is a
   reported violation; only an input that cannot be read as bytes is an error.
4. **Feed `dwarfkit`.** `debug.bytes` hands out the `.debug_*` sections and the byte order; the M4 real-file work should
   produce DWARF-carrying files for `dwarfkit`'s own measurement. The two projects never import each other.

## Owner decisions

- **D1, the name.** `elfkit` is taken on crates.io (0.0.7). `elfwire` was free but the `-wire` suffix is for non-Rust
  libraries. `objkit`, `elfobjkit` and `elfreader` were considered; `elfreader` was the owner's first final choice and was dropped on
  2026-12-05 because "reader" implies read-only. **The owner chose `elfobjkit`: free on crates.io, PyPI, npm and in `D:\code` on
  2026-12-05, no one-keystroke neighbour in the PyPI snapshot**, and the object-file formats are closely related. `objkit` (free on
  crates.io and PyPI, taken on npm) is reserved for a later facade over `pekit`, `elfobjkit`, `dwarfkit` (and a Mach-O crate), see
  `PLAN.md`; it is not built. Trademarks not checked; `publish = false` stays. `dwarfkit`'s documents still call the ELF sibling
  `elfkit` and `kmodkit`'s call it `elfreader`; the coordinator updates them.
- **D2, input type.** Recommendation: a `ByteSource`-style trait with positioned exact reads, as `pekit` D4 and `vhdkit` do,
  with a byte-slice implementation, so an ELF inside a VHDX, a WIM or an archive is read without copying; settled with
  `diskkit`'s decision before M1 code. The alternative is `&[u8]` only, which is simpler for tables and strings handed out
  as borrowed slices; the caps above assume a borrowed buffer.
- **D3, compressed sections.** The crate parses the compression header and hands out the compressed bytes, and never
  decompresses (`dwarfkit` expects already-decompressed sections, its D3). Who decompresses is open: a dependency-free
  inflate inside this crate (about the size of a small module; needs a source for DEFLATE, RFC 1950 and RFC 1951 are in
  `primarysource`'s corpus) or a caller-supplied callback, as the digest function is in `pekit`. Recommendation: a
  caller-supplied function, no inflate here.
- **D4, caps.** Recommendation: the named constants of "Hostile-input caps" with a builder to lower them; the owner picks
  the defaults.
- **D5, other object formats.** Out: Mach-O, COFF objects, `ar` archives (gABI chapter 7 is not in the corpus). The crate is
  ELF only today; the name leaves room for related object formats and for writing or modifying a file, each only by an explicit owner
  decision recorded here. A common view over several formats is the reserved `objkit` facade (`PLAN.md`), not a milestone here. PE stays
  `pekit`; DWARF stays `dwarfkit`.
- **D6, licence text.** The gABI is "All rights reserved" (SCO/Xinuos). The crate states facts and layouts in its own
  words and copies no text. Whether that is enough is for the owner.
- **D7, allocation probe.** (Built 2026-12-13 as `elfobjkit-allocprobe/`; say if it should not be kept.) Was: `hostile.alloc` needs a counting allocator, which needs `unsafe` and cannot live in this crate:
  a separate non-published probe crate, as `vhdkit-allocprobe` and `pekit`'s open row. Owner approves the extra crate.
- **D8, the Linux and GNU extensions.** The Linux Extensions to the gABI (named by the x86-64 psABI, the GNU hash table,
  symbol version sections, `.note.gnu.build-id`, `.note.gnu.property`, `STT_GNU_IFUNC`'s number) are not in the corpus.
  Only the owner can supply them (or have them fetched into `D:\reference\elf`); until then those values are kept raw and
  the note descriptors are handed out unread.
- **D10, MIPS `r_info`.** Little-endian ELF64 MIPS files split `r_info` differently from the gABI's generic rule (31 entries of one Go test
  object; `readelf` is right). The MIPS supplement is not in the corpus, so the crate follows the gABI and returns the raw `r_info`.
  Fetch the document or leave it.
- **D11, two rules `readelf` has and the crate lacked** (found by the second comparison): done 2026-12-19, rows `shdr.dynamic-link` and
  `phdr.empty-segments`; the comparison now asserts that the crate and `readelf` agree on both.
- **D9, registration.** Registering this project in `PORTFOLIO.md` and `projecthub` is the coordinator's step; not done
  here. No GitHub repository was created and nothing was pushed.

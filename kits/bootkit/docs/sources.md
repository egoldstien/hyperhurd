# bootkit sources: the specification spine

Written 2026-12-05 (M0). **In primarysource** means a tool of the `primarysource` MCP server serves it, with a ref.
**In D:\reference** means the file is on disk but no MCP tool serves it. Some web sources were first read through a fetch tool
that **summarised** the page; all of those were fetched again raw, with a sha256 and a date in the re-read sections
below (`ROADMAP.md` row `src.recheck`). **Not found** means searched and absent. Nothing here quotes a
specification, and no row in `ROADMAP.md` takes a layout, number or GUID from memory.

Scope change 2026-12-05: Linux kernel images (UKI, EFI stub, bzImage, arm64 Image, uImage/FIT, vmlinux) are `vmlinuxkit`'s.
The UAPI-group UKI specification, the Linux x86 boot protocol and the kernel EFI stub document are sources that
`vmlinuxkit`'s session covers; they are listed once under "Owned by vmlinuxkit" and not researched here.

## How the catalog was reached

- primarysource tool groups available: rfc, nist, usb, bluetooth, iso, itu, sae, gm, fido, w3c, plus openspecs. **No
  `uefi_*` tools are exposed** in this session although the corpus exists on disk (`D:\reference\uefi`, committed
  locally in the primarysource repository by the efikit session; the MCP server probably needs a restart).
- `iso_docs` lists no ISO 9660, no El Torito and nothing about boot code. `iso_search` for "El Torito" and "master boot
  record" returned no relevant hit.
- `openspecs` search for BCD, boot configuration, bootmgr, bcdedit, winload: only [MS-ERREF] error-code rows mention
  bcdedit or boot sectors. `D:\reference\msdocs` holds 13 documents (PE, Authenticode, ARM, load config); no BCD.

## Documents

### Platform firmware and disk containers (in D:\reference, UEFI 2.11)

| Source | Used for | State |
|---|---|---|
| UEFI 2.11 5.2.1 to 5.2.3 (Legacy MBR, OS types, protective MBR), `D:\reference\uefi\pages\uefi-2.11\05_GUID_Partition_Table_Format.html` | `mbr.code.region`, `mbr.code.empty`, `mbr.hybrid` | In D:\reference, not in primarysource. Table 5.1 gives disk signature at 440, record array at 446, signature 0xAA55 at 510. **Table 5.1 lists BootCode as 424 while the same chapter's C struct says 440 and Table 5.3 says 440**: the text contradicts itself (`diskkit` already holds 440). Boot code is described only as x86 code that selects a partition and loads its first block, "shall not be executed on UEFI systems"; no content is specified |
| UEFI 2.11 3.1 to 3.5 (`03_Boot_Manager.html`) | `win.paths`, `loader.vars.names` context | In D:\reference. Boot#### and load options are `efikit`'s rows; bootkit only cites |
| UEFI 2.11 13.3.2, 13.3.2.1 (`13_Protocols_Media_Access.html`) | `eltorito.section` | In D:\reference. Partition discovery order GPT, ISO-9660, El Torito, legacy MBR; El Torito no-emulation ESP, platform id 0xEF |
| UEFI 2.11 Appendix Q, 10.3.6 | none | BBS device-path node only; cites El Torito 1.0, BBS 1.01 and PnP BIOS 1.0A as external links |
| UEFI CSM | none | **Not found** in UEFI 2.11 (no hit for "Compatibility Support") |
| UEFI 2.11 2.1.1, 32 (images, signing) | context for `win.bootmgr.identify` | In D:\reference; `pekit` and `efikit` already cite it |
| ECMA-119 5th ed., `D:\reference\ecma\119-5.json` | `eltorito.record` | In D:\reference. 7.2.1: system area is sectors 0 to 15, content not specified. 9.2: boot record descriptor, boot system use field not specified. A 6th edition PDF is in `ecma\incoming` |
| ECMA-167 3rd ed. (`ecma\167-3.json`) | none | In D:\reference; its table of contents lists a Boot Descriptor (9.4), body not read. ECMA-168 **not found** |
| fatgen103 v1.03 | `vbr.fat.code` | **Not in the corpus; read raw.** The publisher's `.doc` was fetched again 2026-12-13 and is byte-identical to the one `fatkit` records (third raw re-read below). Read as the `antiword` text extract `D:\temp\claude\final\fatgen103.txt` (outside any repository): jump forms EB ?? 90 or E9 ?? ??, bootstrap code follows the BPB, 0x55 0xAA at bytes 510 and 511. Cited by `fatkit` as S1 to S34 |
| exFAT specification (Learn: win32/fileio/exfat-specification) | `vbr.exfat.code` | **Read raw, in full** (third raw re-read below): §2 Table 3 main boot region sectors 0 to 11, backup 12 to 23; §3.1 Table 4 and §3.1.19, §3.1.20 BootCode at offset 120 for 390 bytes, BootSignature AA55h at 510. `exfatkit` does not exist |
| [MS-FSCC] 5.3 | `vbr.ntfs.code` | In openspecs: names `$Boot`, gives no layout. NTFS boot-sector layout is secondary-sourced: libyal libfsntfs, read raw 2026-12-19 (section below), not a Microsoft document |
| [MS-ERREF] | none | In openspecs: STATUS_BAD_MASTER_BOOT_RECORD, FVE_E_WRONG_BOOTSECTOR: names only |
| El Torito Bootable CD-ROM Format Specification v1.0, 25 Jan 1995 | `eltorito.*` | **Read raw** (third raw re-read below) from `https://www.cs.princeton.edu/courses/archive/fall17/cos318/readings/boot-cdrom.pdf` (same bytes at pdos.csail.mit.edu). Fig. 7 boot record, Fig. 2 validation entry (key bytes 0x55 0xAA, checksum words sum to zero), boot indicator 0x88, media types 0 to 4. **Fig. 7's offsets 47-4A and 4A-7FF overlap as printed**, a typo. The same PDF is in `D:\reference\cdrom\sources`; the `cdrom` collection is not served by the MCP server |
| BIOS Boot Specification 1.01 | none | **Not found** locally; a web copy listed under lkml.indiana.edu returned 404; unread |
| Plug and Play BIOS Specification 1.0A | none | **Not found** locally; irrelevant to boot-code content; unread |
| A standalone MBR or boot-sector specification | `mbr.code.*` | **Not found.** None exists in any collection |

### What a primary source can say about boot code

Sources define the **container**: offsets, signatures, record layouts, and for exFAT the extent of the boot-code field.
No source read specifies the code's instructions, the BIOS interrupt conventions it uses or its load address (the
El Torito "segment usually 7C0" is the only mention). So the crate can report extents, emptiness, jump forms and a
caller-supplied digest; recognising which boot loader a region belongs to is heuristic and secondary, never normative
(`mbr.code.known`, owner decision D3).

### Linux boot loaders (re-read raw)

| Source | URL | Used for | State |
|---|---|---|---|
| Boot Loader Specification (UAPI group) | `https://uapi-group.org/specifications/specs/boot_loader_specification/` | `bls.*` | **Read raw** (first and UAPI re-reads below). Headings: partitions, Type #1 entries and keys, directory layout, conformance marker file, Type #2 EFI UKIs, locating entries, boot counting, sorting. Type #1 keys: title, version, machine-id, sort-key, linux, initrd, efi, uki, uki-url, options, devicetree, devicetree-overlay, architecture, profile, extra. Paths `/loader/entries/*.conf`, `/loader/entries.srel`, `/EFI/Linux/*.efi`. Boot counting `+tries-left-tries-done` before the suffix |
| Discoverable Partitions Specification (UAPI group) | `https://uapi-group.org/specifications/specs/discoverable_partitions_specification/` | `bls.paths` (ESP, XBOOTLDR type GUIDs) | **Read raw** (third raw re-read below). GUIDs are partition-table facts (`diskkit`); only the two the BLS names are used here |
| shim `SBAT.md` | `https://raw.githubusercontent.com/rhboot/shim/main/SBAT.md` | `sbat.*` | **Read raw** (first re-read below). **The file is `SBAT.md` at the repository root; `docs/sbat.md`, as an earlier brief said, does not exist.** Header line `sbat,1,SBAT Version,sbat,1,<URL>`, columns component_name, component_generation, vendor_name, vendor_package_name, vendor_version, vendor_url, the `.sbat` section, the SbatLevel variable |
| systemd `loader.conf(5)`, `systemd-boot(7)`, `systemd-stub(7)`, `bootctl(1)`, `kernel-install(8)` | raw `man/*.xml` under `github.com/systemd/systemd` (main) | `loaderconf.parse`, `loader.vars.names` | **Read raw** (second re-read and both third re-reads below). `systemd.boot-entries` does not exist as a page; entries are the Boot Loader Specification. Variable GUID 4a67b082-0a4c-41cf-b6c7-440b29bb8c4f, Loader* and Stub* variable names |
| systemd `docs/BOOT_LOADER_INTERFACE.md` | raw `github.com/systemd/systemd` main | `loader.vars.names` | **Read raw** (`loader.vars.names` and `win.paths` re-read below) |
| GRUB manual | `https://www.gnu.org/software/grub/manual/grub/grub.html` | `grub.*`, `sbat.grub` | **Read raw** (whole file fetched; sections read are listed under the third raw re-read below): §6.4 (configuration syntax), §15 (environment variables, §15.2 environment block; its record layout is in the source, below), §17.1 (menu commands), §19.4 (UEFI Secure Boot and shim), §19.5 (generation number based revocation); both sections were read again 2026-12-19 from the 2.14 Texinfo source (section "GRUB manual text for SBAT" below), the web page being unreachable that day. **No formal grammar** (D4). Not in `D:\reference\info` (binutils, coreutils, gcc, gdb, glibc, make only) |

### Windows boot manager and BCD

| Source | Used for | State |
|---|---|---|
| Microsoft Learn, BCD system store settings for UEFI-based platforms (`learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcd-system-store-settings-for-uefi`) | `win.paths` | **Read raw** (`loader.vars.names` and `win.paths` re-read below): {bootmgr} `\EFI\Microsoft\Boot\bootmgfw.efi`, {fwbootmgr}, the loader object (device, path `\Windows\system32\winload.efi`, osdevice, systemroot), {memdiag} `memtest.efi`, {default}, {current}, displayorder |
| Microsoft Learn, `bcdedit /set` | `win.bcd.elements` | **Read raw** (third raw re-read below): option **names** only, no element identifiers |
| Archived WMI provider pages `previous-versions/windows/desktop/bcd/*` | `win.bcd.elements`, `win.bcd.objects`, `win.bcd.devices` | **Read raw** (third raw re-read below): element identifiers for the library, boot manager, OS loader, resume, memory diagnostic and device-object enumerations, the `BcdElementType` bit layout, the `BcdObject` type field and the `BcdDeviceData` classes. These describe the WMI view; none states the hive or binary layout |
| BCD hive layout (`Objects\{GUID}\Elements\<id>\Element`) | `win.bcd.hive`, `win.bcd.objects` | **Not found.** No Microsoft document in openspecs, msdocs or Learn states it. The registry hive format has no Microsoft specification either (`winhive` cites Suhanov's unofficial note and [MS-RRP] 3.1.5.27) |
| Windows boot manager internals (`bootmgr`, `winload`) | none | **Not found** beyond file names and PE subsystem 16 (`pekit` P11) |
| Real-image facts from `efikit`, `fatkit` and `pekit` (Windows Server 2025 evaluation VHDX, build 26100.1742) | `win.paths`, `win.bcd.real` | `\EFI\Microsoft\Boot\BCD` is 20,480 bytes and begins `regf`; `bootmgfw.efi` equals `BOOTX64.EFI` (2,759,624 bytes, AMD64, subsystem 10); the directory is stored as the long name `Boot` and the file as 8.3 `BOOTX64.EFI`, so lookups are case-insensitive |

### Owned by vmlinuxkit (not researched here)

| Source | State |
|---|---|
| UAPI-group Unified Kernel Image specification (`uapi-group.org/specifications/specs/unified_kernel_image/`) | `vmlinuxkit`'s session covers it. A boot entry that names a UKI is recorded by `bls.type1.names-image` and pointed at `vmlinuxkit` |
| Linux x86 boot protocol (`Documentation/arch/x86/boot.rst`), kernel EFI stub (`admin-guide/efi-stub.rst`), `ukify(1)` | `vmlinuxkit` |

## What the neighbours already record (do not redo)

| Neighbour | Owns | bootkit takes |
|---|---|---|
| `diskkit` | MBR container, records, 0xAA55, protective MBR, GUID type; BootCode is 440 bytes (`mbr.sector`, `mbr.record`, `mbr.validate`, `gpt.protective`); its `src/mbr.rs` does not model the code bytes. Its sources file still says UEFI is not in the corpus, now stale | the 440-byte slice; never re-parse records. Since 2026-12-19 (D2 answered yes) the records are read through the optional dependency `diskkit` 0.1.0 (feature `mbr-records`): `probe::check_protective` says `Hybrid` for a 0xEE record beside another used record, `mbr::Sector::parse` and `validate` give the records and overlap. Its `ROADMAP.md` keeps `probe.kind` open and says hybrid MBRs are "unsupported, not guessed"; its crate is not `no_std` |
| `fatkit`, `ntfskit` | BPB, jump forms, signature (`fat.bpb.*`, `ntfs.boot.bpb`); no row models boot code | `fatkit` is a dependency (2026-12-19, owner answer to D2): its `bpb::parse` decides FAT12/16 against FAT32 for `vbr.fat.code`; it publishes no BPB end offset, so the two (62 and 90, from fatgen103 `BS_FilSysType` 54/8 and 82/8) are constants in `src/vbr.rs`. `ntfskit` 0.1.1 is a dependency since 2026-12-19 (`vbr.ntfs.code`): `boot::BootSector::parse` decides whether a sector is an NTFS boot sector; it publishes no boot-code offset, so 84 is a constant in `src/vbr.rs`, taken from libfsntfs (secondary) |
| `efikit` | Boot####, load options, device paths, ESP lookup, `BOOT*.EFI` table, signature lists; **holds no Microsoft path constants** | everything; Microsoft paths are bootkit's (`win.paths`) |
| `pekit` | section table, subsystem and machine, Authenticode digest; **no section-by-name lookup** in 0.1.0 (the `.sbat` name comparison is local, `src/sbat.rs`). **A dependency since 2026-12-19** (D2 answered yes; `pekit` 0.1.0, Apache-2.0, `no_std`, no features, MSRV 1.85; `docs/layout.md`, "Dependencies"). Read from the published 0.1.0 source: `Headers::parse` (machine, subsystem, section count and table offset), `SectionTable::parse` (count capped at 96 before allocating, the table checked inside the buffer first), `Section::name_bytes`, `raw_range`, `bytes::slice`; its rows `sect.table`, `sect.raw-bounds`, `opt.subsystem`, `efi.real-image` and facts P3, P9, P11, P15 | `Headers`, `SectionTable`, subsystem 16 fact P11 |
| `sbkit` | scaffold only; PLAN recommends SBAT evaluation lives there | bootkit parses, `sbkit` judges (D1) |
| `winhive` / `regfwire` | one-value hive reads in Python; redirect | a Rust hive reader with enumeration does not exist (D2) |
| `iso9660` | volume descriptors; El Torito explicitly unread | catalog parse is new (D5) |
| `vmlinuxkit` | kernel images including UKI | pointers only |

Cite what neighbours cite: UEFI 2.11 (`efikit`; `diskkit` cites 2.10, use 2.11 for new rows), MS-DTYP 2.3.4.2 for GUID byte
order (`vhdkit` R7), PE Format and Authenticode (`pekit` P1 to P24), fatgen103 (`fatkit` S1 to S34).

## Additional bodies of work and collections needed

Sources that should be added to `primarysource` (or fetched into `D:\reference`) so rows can cite a ref instead of a URL.
Sizes are the fetch tool's estimates, not measurements.

| # | Collection | Contents | Size | Rows blocked until it exists |
|---|---|---|---|---|
| C1 | **`uefi` served by MCP** (exists on disk) | restart the primarysource server so `uefi_*` tools expose UEFI 2.11 ch.3, 5, 13 | already 11 MB local | none blocked; rows cite the HTML path until then |
| C2 | **UAPI group specifications** | Boot Loader Specification, Discoverable Partitions, and the UKI specification (for `vmlinuxkit`) | 3 pages, about 14,000 words | `bls.*`, `bls.paths`, `bls.sort` (version-compare text) |
| C2b | **UAPI Version Format Specification** (UAPI.10, linked from the Boot Loader Specification's Sorting section) | the version comparison algorithm | one page | `bls.sort` |
| C3 | **shim documentation** | `SBAT.md`; shim README and `MokManager`/`SbatLevel` notes if they carry layout | about 3,300 words plus a few pages | `sbat.*` |
| C4 | **systemd boot documentation** | raw man XML of `systemd-boot`, `systemd-stub`, `loader.conf`, `bootctl`, `kernel-install`, and `BOOT_LOADER_INTERFACE.md` | about 30,000 words | `loaderconf.parse`, `loader.vars.names` |
| C5 | **GRUB manual** | the manual from gnu.org, chapters 6, 15, 16 (module list excluded), 17, 19 | whole manual about 590,000 characters; the used chapters perhaps a fifth | `grub.*`, `sbat.grub` |
| C6 | **El Torito and BIOS boot specifications** | El Torito 1.0 (a 74,514-byte PDF, already in `D:\reference\cdrom`, not served by MCP), BIOS Boot Specification 1.01 | a few dozen pages | `eltorito.*` (to cite by ref); BBS is optional |
| C7 | **Microsoft BCD documentation** | the Learn BCD pages and the archived WMI `bcd*elementtypes`, object-type and device-element pages | about 10 pages, 15,000 words | `win.bcd.elements`, `win.bcd.objects`, `win.bcd.devices`, `win.paths` |
| C8 | **Registry hive format** | Suhanov's unofficial note and [MS-RRP] 3.1.5.27 (already cited by `winhive`) | small | `win.bcd.hive` |
| C9 | **FAT and exFAT** | fatgen103 and the exFAT specification (both now read raw, neither served) | exFAT markdown 206,670 bytes | `vbr.fat.code`, `vbr.exfat.code` |
| C10 | **Kernel documentation** (for `vmlinuxkit`) | `boot.rst`, `efi-stub.rst` | about 7,000 words | none in bootkit |

## Not found

- A Microsoft specification of the BCD hive, its object types or element encodings (only an archived WMI enumeration).
- Any normative content of MBR or VBR boot code; a standalone MBR specification.
- UEFI CSM, BIOS Boot Specification 1.01 (copy unreachable), PnP BIOS text (irrelevant, unread).
- A formal grammar for `grub.cfg`; a written description of the `grubenv` record layout (the GRUB manual §15.2 gives only the 1024-byte size; the layout is read from GRUB 2.14, above).
- `docs/sbat.md` in rhboot/shim (the document is `SBAT.md`); a `systemd.boot-entries` page.

## Unverified

- The signature of `grub-2.14.tar.xz` was not checked, and its files were not compared with the git tag (savannah's git and cgit failed the TLS handshake).
- No environment block written by GRUB or `grub-editenv` has been parsed; `grub.env` rests on reading the source.
- Key names are confirmed by a person reading the raw text; `tests/spec.rs::src_recheck` checks only that a sha256 and a
  date are recorded for the sources built rows cite, not the bytes (the copies are outside the repository).
- The hashes of the three real ISOs under "El Torito, built" are of images that are not among the fetched copies.
- Name: `bootkit` was checked 2026-12-04 (`PLAN.md`); trademarks were not.

## Raw re-read (2026-12-05, closes `src.recheck` for two sources)

Fetched with `curl` (not a summarising tool), read in the parts the built rows use, and the examples used in tests are
taken from them:

| Source | sha256 of the fetched bytes | Confirmed |
|---|---|---|
| `https://raw.githubusercontent.com/rhboot/shim/main/SBAT.md` (30,072 bytes) | `d7662b1f5b24a1046b53da6b9adf49d5191e5ba50bf5d3318580f04e56720e69` | `.sbat` is "comma separated values, or more specifically ASCII encoded strings"; the six columns and their names; example `.sbat` and SbatLevel payloads (two-field lines `sbat,1`, `shim,1`, ...). **Not stated:** generation radix or range, blank lines, NUL padding, commas inside the URL: `src/sbat.rs` documents these as its own policy |
| `https://uapi-group.org/specifications/specs/boot_loader_specification/` (60,190 bytes of HTML) | `471509053b4c3620dd87d30f5a73298caa2832bdcec911a341f922af20b6844d` | Type #1 entries are UTF-8 text with single-newline lines; `#` lines are comments; first word is the key, "separated by one or more spaces from the value"; the 15 keys of `bls::KNOWN_KEYS`; `initrd`, `options`, `extra` may repeat; each entry "must include at least a `linux` or an `efi` key"; `uki` and `uki-url` descriptions; boot counting `+N` then optionally `-M` immediately before `.conf` or `.efi`, "tries left" and "tries done", a missing second counter is zero, a zero "tries left" is "bad". **Not stated:** blank lines, a key with no value, tabs, carriage returns: policy in `src/bls.rs` |

Read again 2026-12-12 from the same `SBAT.md` bytes for `sbat.level`: "UEFI SBAT Variable content" and the examples after it show the payload as lines of a name and a minimum generation number (`sbat,1`, `shim,1`, `grub,1`, `grub.fedora,2`), each ended by a line feed; "Generation-Based Revocation Scenarios" says the `sbat` line defines the version of the revocation metadata format and names global and product-specific minimum generation numbers. **Not stated:** a rule that a dot marks a product-specific name (read from the examples), any form for version-specific numbers, further fields, and any previous, latest or automatic policy.

The other sources first read through the summarising tool were re-read in the sections below.

### Second raw re-read (2026-12-05, for the command line)

| Source | sha256 of the fetched bytes | Confirmed |
|---|---|---|
| `https://raw.githubusercontent.com/systemd/systemd/main/man/loader.conf.xml` (22,473 bytes) | `ec198bb00af74ffea73642e7f9c8e32c11a31e5f1e65fb382807660718a264fe` | UTF-8; lines separated by line feed; empty and `#` lines ignored; other lines are "an option name, followed by whitespace, and the option value"; the 14 option names in `loader::KNOWN_OPTIONS`; booleans `yes/y/true/t/on/1` and `no/n/false/f/off/0` (not interpreted yet). **Not stated:** that whitespace means space or tab only |
| `https://www.gnu.org/software/grub/manual/grub/grub.html` (1,136,066 bytes, read the whole file as text) | `ed9c8c1552b184f2292d8dbf00025de2194f4ba227060e01adf90aaa5c332fe3` | 17.1.1 `menuentry` signature with `--class`, `--users`, `--unrestricted`, `--hotkey`, `--id`, and "title always assigned to $1"; 17.1.2 `submenu`; the quoting section: backslash, single quotes (literal), double quotes (`$` and `\` special); the manual states no formal grammar. The scan in `src/grub.rs` is partial by design and says so |
| fatgen103 v1.03 (text extract, not in the corpus) | `b17d66c796d9cd3070adf4ccbc00add5a8b6b6f5491fe8ea949df778fce60172` (the `.doc`, hashed 2026-12-13; the extract is not hashed) | `BS_jmpBoot` offset 0 size 3 with forms `EB ?? 90` and `E9 ?? ??`; `BS_OEMName` offset 3 size 8; `BPB_BytsPerSec` offset 11 |

### UAPI version order and sorting (2026-12-12, for `bls.sort`)

Fetched with `curl`; the Markdown sources were read whole (version format) or in the parts named (boot loader).

| Source | sha256 of the fetched bytes | Confirmed |
|---|---|---|
| `https://raw.githubusercontent.com/uapi-group/specifications/main/specs/version_format_specification.md` (UAPI.10 version 1.0, 6,493 bytes) | `4af6de333a2136c25df01d8ea8912302bededf5c25c5f1f641f92399ef48dc11` | the character set, the eight comparison steps and the examples, all of which are in `tests/bls.rs::bls_sort_versions`. **Open:** where to go after a step skips `~`, `-`, `^` or `.`; read literally, separators behind the mark are not skipped and the result is not transitive (`-_B`, `-B`, `-0B`): the reading taken is in `src/version.rs` (compared with systemd below) |
| `https://raw.githubusercontent.com/uapi-group/specifications/main/specs/boot_loader_specification.md` (41,470 bytes) | `9f75843d3d964db3a9fab80ccd7e1b65f82b23b8ab15a8bc5df2910b3007f46f` | "Sorting" (four rules and three notes), "Alphanumerical Order", "Version Order". **Not stated:** how an absent `version` compares, whether an empty `sort-key` is set: policy in `src/bls.rs` |

The rendered page of the first, `https://uapi-group.org/specifications/specs/version_format_specification/` (17,468 bytes, sha256 `a5c8852dca986d41a4ac6ed58b5b031fe6024bffc26b787a21c008ac8ecfec0b`), was fetched too and not used.

### systemd's version order and menu sort (2026-12-14 UTC, for `bls.sort`)

Fetched with `curl` from `https://raw.githubusercontent.com/systemd/systemd/6de7e5a4f18affd691cad1cca068fbabfdd83ca0/` (`main` at the time) into `D:\temp\claude\bootkit-research\raw\sdver\`, outside the repository. systemd is LGPL-2.1-or-later and this crate is Apache-2.0: the files were read for **behaviour only**; no code is copied or translated, and none is in the repository.

| Path (bytes) | sha256 | Behaviour read |
|---|---|---|
| `src/fundamental/string-util.c` (7,802) | `dd89e840f7c5f17273291f83aa10aafae0d285fecb6fb075654409691259399f` | `strverscmp_improved`: after a `~`, `-`, `^` or `.` both strings carry, separators are not skipped; a string with a run of digits is above one without, before zeros are stripped; at the end of a string the next character's value decides |
| `src/fundamental/string-util.h` (5,056) | `b7d110dfe798bcdbcd1f5ff323b2638298d3ba83d2297fff860aa236a209dc27` | digits and letters are ASCII only |
| `src/boot/boot.c` (166,402, same bytes as the 2026-12-12 copy) | `aeabe44741b3d4072bd310050e7f098a0354bb067f37bc354516bea12f941bcb` | menu order: no tries left last; with a sort key before without; sort key, machine id, version (absent is empty), profile; then the id (file name lower-cased, counter removed, suffix kept) in decreasing version order; profile; then, when both are counted, more tries left and fewer tries done. A counter above `INT_MAX` leaves the name uncounted; the last `+` starts the counter; the suffix is matched without case. A repeated key keeps the last value |
| `src/boot/efi-string.c` (44,041) | `5c6e13f804cc52ee448d98c4fe257e845de1dc52086c9a7cb02741371d13af55` | lines are trimmed of spaces and tabs, a line with no value is dropped, a value in quotes is unquoted; UTF-8 is converted to UCS-2, dropping characters outside the Basic Multilingual Plane |

**Observed**, not only read: `systemd-analyze compare-versions` of systemd 262 (262.2-1-arch, x86-64) on 38,281 pairs (all pairs of strings up to two characters of `01aB-.~^_`, and 30,000 pseudo-random pairs up to six). It prints `a < 0`, `1. < 1.0`, `1~~ > 1~`, `-_B < -B < -0B`, `-_5 < -3`, `1~_ > 1~`, and `1~é < 1~` (signed `char`; systemd-boot's 16-bit characters are unsigned). Where it disagrees with `version::compare`, one of the two differences in `src/version.rs` accounts for it (non-ASCII pairs not among the 38,281). The boot-loader sort itself was **not run**: it is read from source.

The parser differences seen in passing here are settled in the next section.

### How systemd-boot splits lines (2026-12-13, for `bls.type1.parse` and `loaderconf.parse`)

Fetched with `curl` from `https://raw.githubusercontent.com/systemd/systemd/v262/` into `D:\temp\claude\bootkit-research\bls-lines\fetched\`, outside the repository; behaviour only, as above.

| Path (bytes) | sha256 | Behaviour read |
|---|---|---|
| `src/boot/efi-string.c` (42,290) | `b3ef9d99e4b739a52c7a15beb5db52d7c9700e46d2aae261a26f4b1c411259a9` | `line_get_key_value` (the same text as in the copy above): a line ends at LF, CR or the first NUL, which ends the file; spaces and tabs are removed at both ends; a line then starting with `#` is skipped; the key ends at the first space or tab and the run of them is skipped; a line without one is dropped; if the value starts with `"` or `'` and the line ends with the same character, both are removed (a lone quote leaves an empty value); nothing is escaped |
| `src/boot/boot.c` (153,842) | `9355139e32ad929344a26c3bbbea86c888f60f4209bacd3a425329a3fbfac5cb` | `loader.conf` and Type #1 entry files are both split by `line_get_key_value` with space and tab as separators, nothing done to the text first |
| `man/loader.conf.xml` (24,224) | `9851991d2ee9e187e4563cc19160751a7e2c49f2f50f10574e8763c3d94f7db9` | the same sentences on the file format as the copy of 2026-12-05: lines separated by line feed, option name, whitespace, value. **Not stated:** carriage return, which characters are whitespace, white space at either end, quotes |

The Boot Loader Specification was fetched again (`main`, 41,470 bytes, the sha256 recorded above): "lines separated by a single newline character", the key "separated by one or more spaces from the value", "The rest of the line contains the value, a literal string". **Not stated:** what a reader does with a carriage return, a tab, white space before the key or a NUL byte. So those follow systemd-boot in `src/bls.rs`; trailing white space and quotes are part of "the rest of the line" and "a literal string", so there the specification is kept. `loader.conf(5)` says neither, so `src/loader.rs` follows systemd-boot in all of it. Both keep a line with no value, which systemd-boot drops.

### Third raw re-read (2026-12-13 UTC, `src.recheck`)

Fetched with `curl` into `D:\temp\claude\bootkit-research\raw\recheck\` (outside any repository). Text was taken with `pdftotext`, a standard-library HTML-to-text script, or read as markdown. Hashes are of the fetched bytes. All URLs below are under `learn.microsoft.com/en-us/`, `raw.githubusercontent.com/` or as written.

| Source (bytes) | sha256 | Exact names, offsets and limits |
|---|---|---|
| El Torito 1.0 PDF, URL in the table above (74,514) | `a906b6fa2de740354ab15b4295b57f95caa330c0c7374a2740b388788d7b04be` | §1.2: numbers are **hexadecimal** unless stated; reserved bytes are zero; strings padded with zeros; Word and Dword values are **little-endian** ("Little Indian"). §1.5: a sector is 800h bytes, a virtual sector 200h. §2.0: Boot Record at sector 11h (17) "in the last session"; catalog entries 20h bytes, 40h to the sector. Fig. 2 validation: 0 header id 01, 1 platform (0, 1, 2), 2-3 reserved, 4-1B id string, 1C-1D checksum, 1E 55, 1F AA. Fig. 3 default entry: 0 indicator 88/00, 1 media (bits 0-3; bits 4-7 reserved), 2-3 load segment (0 means 7C0), 4 system type, 6-7 sector count, 8-B load RBA. Fig. 4 header: 0 90/91, 1 platform, 2-3 entry count, 4-1F id string. Fig. 5 section entry: media byte bit 5 continuation, bit 6 ATAPI driver, bit 7 SCSI drivers; 0C criteria type, 0D-1F criteria. Fig. 6 extension: indicator 44, bit 5 another follows, 2-1F criteria. Fig. 7: 0, 1-5 `CD001`, 6 version 1, 7-26 `EL TORITO SPECIFICATION`, 27-46 unused, 47-4A catalog pointer |
| exFAT specification, `MicrosoftDocs/win32/docs/desktop-src/FileIO/exfat-specification.md` (206,670); Learn page `windows/win32/fileio/exfat-specification` (293,765, ms.date 2025-07-08) | `09454c9663cbd7b33c6dfe3ad37baa1351779ad5ab73034c53fcf864ccdee825`; `cfd372448d31c620d082398758709179cc67e60027388feebdf5a348ad710914` | §1 to §11 present. §3.1 Table 4: JumpBoot 0/3, FileSystemName 3/8, MustBeZero 11/53, ... BytesPerSectorShift 108/1, DriveSelect 111/1, PercentInUse 112/1, BootCode 120/390, BootSignature 510/2. §3.1.1 JumpBoot is EBh 76h 90h; §3.1.2 name `EXFAT` and three spaces; §3.1.19 unused BootCode is filled with F4h; §3.1.20 AA55h. §3.2 extended boot sectors 1 to 8, code of 2^BytesPerSectorShift - 4 bytes, signature AA550000h (§3.2.2). §3.4 checksum skips bytes 106, 107 and 112. §3.1.12 revision 1.00 |
| fatgen103, `download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc` (222,720) | `b17d66c796d9cd3070adf4ccbc00add5a8b6b6f5491fe8ea949df778fce60172` | `BS_jmpBoot` 0/3, `EB ?? 90` or `E9 ?? ??`, bootstrap code "typically" the rest of sector 0 after the BPB; `BS_OEMName` 3/8; `BS_FilSysType` 54/8 (FAT12/16) or 82/8 (FAT32); 0x55 0xAA at 510 and 511 |
| GRUB manual, URL in the table above (1,136,066; same bytes as 2026-12-05) | `ed9c8c1552b184f2292d8dbf00025de2194f4ba227060e01adf90aaa5c332fe3` | §6.4 Words: metacharacters `{ } | & $ ; < >`, space, tab, newline. Quoting: backslash keeps the next character (not newline); single quotes literal; in double quotes `$` is special and backslash only before `$`, `"`, `\` or newline (line continuation). Variable expansion: `$name`, braces optional. Comments: a word beginning `#`. Simple commands end at `;` or newline. §15.2: the environment block is a preallocated **1024-byte** file, normally `/boot/grub/grubenv`; on Btrfs it may be a reserved header area. **No header line, padding or record format is stated.** §15.3: `next_entry`, `saved_entry`, `env_block` (blocklist syntax). §19.4 `shim_lock`, `--disable-shim-lock`; §19.5 `.sbat` is UTF-8 CSV, `grub-mkimage --sbat` |
| Discoverable Partitions Specification, URL in the table above (63,142) | `6477ed0cde29af16a2ee56474e872ee2a1fa82acf663592e03e3aa3a2b081bc2` | EFI System Partition `c12a7328-f81f-11d2-ba4b-00a0c93ec93b` (`SD_GPT_ESP`); Extended Boot Loader Partition `bc13c2ff-59e6-4262-a352-b275fd6f7172` (`SD_GPT_XBOOTLDR`); both match `src/bls.rs` |
| `systemd/systemd/main/man/bootctl.xml` (50,678) | `794cc7aaa04fe38237863663169f029464c73fa31f6f1ee6a5652a193715eb9f` | `$BOOT/loader/entries/`, `$BOOT/EFI/Linux/`, `ESP/EFI/BOOT/BOOT*.EFI`; `--entry-token`; `LoaderEntryDefault`, `LoaderEntrySysFail`, `LoaderEntryOneShot`, `LoaderEntrySelected`; entries with tries-left zero are skipped |
| `systemd/systemd/main/man/kernel-install.xml` (48,238) | `57d87cde6abc57b0c4ab3fd05d5f3e75b007bc3bea419d089cfc18798ac1c835` | Type #1 `$BOOT/loader/entries/ENTRY-TOKEN-KERNEL-VERSION.conf`; Type #2 `$BOOT/EFI/Linux/ENTRY-TOKEN-KERNEL-VERSION.efi` with `.efi.extra.d/` |
| `windows-hardware/drivers/devtest/bcdedit--set` (83,149, ms.date 2022-03-16) | `86e82e9b95e71cde7d9e5478d5666d670d3869043ec9d2138fd195f9311ea3f4` | option names (`bootmenupolicy`, `nx`, `testsigning`, ...); no element identifier |
| `previous-versions/windows/desktop/bcd/bcdlibraryelementtypes` (68,147) | `83459527e86ed99cae0e835df92be9c6c9d587af891154253877c4d011196a54` | `BcdLibraryDevice_ApplicationDevice` 0x11000001, `BcdLibraryString_ApplicationPath` 0x12000002, `BcdLibraryString_Description` 0x12000004; 51 values |
| `.../bcd/bcdbootmgrelementtypes` (44,216) | `2de0bd82823c3fa0c73560536d9a05cec5af59345fd91b2c7713f90913f0ad0b` | `..._DefaultObject` 0x23000003, `..._DisplayOrder` 0x24000001, `..._Timeout` 0x25000004; 14 values |
| `.../bcd/bcdosloaderelementtypes` (78,713) | `588c3ac8d3bf1078c333ea9b064aa39ed56f82736e428f62b05acff1e6cad97e` | `BcdOSLoaderDevice_OSDevice` 0x21000001, `BcdOSLoaderString_SystemRoot` 0x22000002, `BcdOSLoaderInteger_NxPolicy` 0x25000020 |
| `.../bcd/bcdresumeelementtypes` (38,336) | `4d72da88c76e42892af2979a1062ecaa1b1ecc563a16d3c2dbe941d3511443fa` | 0x21000001, 0x22000002 (reserved), 0x26000003, 0x21000005, 0x26000006, 0x25000008 |
| `.../bcd/bcdmemdiagelementtypes` (36,993) | `18cb52bc1bc8b3bc69615798b47e9b590fc66a0ce7c56a7b30ce1db392fae152` | `..._PassCount` 0x25000001, `..._FailureCount` 0x25000003 |
| `.../bcd/bcddeviceobjectelementtypes` (41,650) | `b2382098e0f893787f1c54627ab851a85fce61884d3ee871b7ef9294c77c6737` | ramdisk and SDI values 0x31000003 to 0x3600000B |
| `.../bcd/bcdelementtype` (39,118) | `5fdd006580690b91798c2aa91708ef2cc4373b395278aacc82ce6888488fda2f` | `PackedValue` = SubType:24 (low), Format:4, Class:4. Format 1 device, 2 string, 3 object, 4 object list, 5 integer, 6 boolean, 7 integer list. Class 1 library, 2 application, 3 device, 5 OEM |
| `.../bcd/bcdobject` (42,657) | `734954fd5a3aa000506ceb5f83ff2e2fb80e0f069ca0aaf31b933c760e411f77` | `Id` (GUID string), `Type`: upper 4 bits 1 application (image type bits 20-23, application type bits 0-19, 1 firmware boot manager to 0xA generic) or 2 inherited. **No well-known GUID** such as {bootmgr} is printed |
| `.../bcd/bcddeviceelement`, `bcddevicedata` (36,267; 38,288) | `698b829ff497d4bd2f2c60a10e4bf403967295ffb45530c7863e734e1e26fafe`; `fae3da91028bc67281b755fe3e1aaea8d3b46fd8c64ee4e703a334bd43beef1c` | `DeviceType` 1 boot, 2 partition, 3 file, 4 ramdisk, 5 unknown, 6 qualified partition, 7 unused, 8 locate; `AdditionalOptions` |
| `.../bcd/bcddevicepartitiondata`, `bcddevicefiledata`, `bcddevicequalifiedpartitiondata`, `bcddevicelocatedata`, `bcddeviceunknowndata` | `517ff400030e15f621e230bb7d5dff6b620e3eb6f480bd930891321351070bb8`; `0f14b24cdb473a55e3e749b428a5d3cf4758def6dabcd434428916e87e8b6dd5`; `7e0d89b83793bd279097c02cdb5bf6a5455ea7f7a8fc187fefb256147dbcbe8d`; `241d3584c3b287114b91e6031cfda5183698b23f4344d52bf39c7771c1dae7d8`; `1f934f19afa8871f5e636d371c8e195786350f3511317c36ed4b9abca1f25dce` | member names only (`Path`, `Parent`, `PartitionStyle` 0 MBR and 1 GPT, `DiskSignature`, `PartitionIdentifier`, `Type`, `Data`) |
| `.../bcd/bcd-classes`, `bcd-enumerations` (37,695; 35,983) | `794b06ea42c661aa9673341fa1d3841a19d8028e1f5e401f99dd7fcd294f93d4`; `470514178a16a356b714f209576f56e4a96cc680116514cc990a2d7b5b9ee705` | index pages of classes and enumerations |
| `.../bcd/bcdelement`, `bcdobjectlistelement` (38,550; 36,430) | `def05e5246ac2bfa08e991d628a6eb90412ecb0fc4cf39698ce35e8cf212ac3f`; `24a1c8769754ebbb37ff71d5314707971c162d270096a56d0cea16403ce16de8` | class pages; hash added by the 2026-12-13 audit |
| `.../bcd/bcdlibrary-debuggertype`, `bcdlibrary-safeboot`, `bcdosloader-nxpolicy`, `bcdosloader-paepolicy` (36,437; 36,640; 36,643; 36,440) | `ff39828d148ad44bb8b8b63f910754a881f5fc04fc4951560bc8f4735a8c9c0c`; `3ec8b86bc7f8f5447a64e7944d4ddf60d76b984967ab19cf8448ae5767bd5dc5`; `138eb830e4c8c8dcef450d107be610bd8bceb313cd69fd1e8e1970dd529d637e`; `959c6f1dba10c06f50e3d8ff555ed8bb1464a535833b0167333e7048cff1ca27` | value enumerations; hash added by the 2026-12-13 audit |
| `.../bcd/` itself, `bcddevicefile`, `bcdresumeloaderelementtypes` (17,589 each) | `faf51faf6c1b96c1cd685c3751d374ee6d63c13a64cc43c360a34bfbb0b4cad8` | **404 pages**: nothing read; no row cites them |

The WMI pages contradict themselves in places, so a format class must come from the identifier's bits and be checked against a real store: names against the format nibble in `BcdDeviceInteger_SdiDevice` 0x31000003 (device), `..._SdiPath` 0x32000004 (string), `..._RamdiskTftpBlockSize` 0x36000007 and `..._RamdiskTftpWindowSize` 0x36000008 (boolean nibble, text says integer), `BcdOSLoaderBoolean_ProcessorConfigurationFlags` 0x25000063 (integer), `BcdOSLoaderInteger_UseFirmwarePciSettings` 0x26000070 (boolean); text against nibble in `BcdOSLoaderInteger_MsiPolicy` 0x25000071 (says boolean) and `BcdLibraryIntegerList_AllowedInMemorySettings` 0x17000077 (says integer).

**Where built code differs from these texts** (what remains after the 2026-12-12 fixes):

- `src/grub.rs` keeps `$` inside words, although §6.4 lists it among the metacharacters, so that `$name` and `${name}` are reported as written.
- `src/grub.rs` ends an unclosed quote at the newline; §6.4 states no such limit on quoted text (a backslash-newline in double quotes is joined).
- `src/grub.rs` does not interpret the reserved words of §6.4: `then linux /k` is reported as the command `then`, and a quoted `'menuentry'` still opens an entry.
- `src/grub.rs` reports each of `| & < >` as a word of its own; §6.4 says only that they separate words. The quoting, brace, `;`, one-line entry, continuation and word-splitting differences found by this re-read were fixed 2026-12-12.
- El Torito §4.3 says any boot indicator other than 88 is not bootable; the parser accepts only 88 and 00 and ends at any other value (`End::Unexpected`), a policy, documented in `src/eltorito.rs`.
- `bootkit-cli eltorito` reads sector 17 of the image, not of the last session (documented in the CLI and `README.md`).

### El Torito, built 2026-12-05 (`src/eltorito.rs`)

The specification text used is the `pdftotext` extraction of the Princeton web copy (`D:\temp\claude\bootkit-research\eltorito.txt`, re-extracted byte-identical on 2026-12-13); the PDF was not viewed as a picture. Readings, as first recorded and then checked against the raw text:

- multi-byte fields (Word, Dword) are **little-endian**: stated by §1.2;
- the catalog entry is **32 bytes**: "20 byte entries ... 40 entries to the sector" is hexadecimal by §1.2;
- Figure 7 prints the catalog pointer at 47-4A and the following unused range as 4A-7FF (overlapping); the pointer is read as the four bytes 0x47 to 0x4A;
- the Section Entry Extension (Figure 6) has its byte labels shifted in every `pdftotext` mode; it is read as byte 0 = `0x44`, byte 1 bit 5 = another extension follows, which §2.5 ("bit 5 of byte 1") supports. **Unverified** against an image;
- the boot record sits at sector 17 of the last session and the sector size is 2048: §2.0 and §1.5 (800h bytes) state both.

**Real-image check (2026-12-05).** `bootkit-cli eltorito` was run read-only on three real bootable ISOs supplied by the isokit session (kept outside every repository, not copied): `alpine-virt-3.25.0-x86_64.iso` (71,303,168 bytes, sha256 `185c413aa9120a3a44caa6a63f8591fd4780f20a551fd3f9a7c96851f3c83360`), `Core-17.1.iso` (20,658,176 bytes, md5 `8d5efae4cbf4ba463fa012d29e58918e`) and `debian-mini-amd64.iso` (67,108,864 bytes, sha256 `d69ef04351f88be12f06a226a5b798d561ad4fa317e4ec74f4cce6a621ff9b1e`). Results: the boot record is at sector 17 on all three; the catalog pointers (54, 36, 65) land on valid validation entries (platform 0), which confirms the **little-endian** reading and the **32-byte** entry; Alpine and Debian carry a default no-emulation entry, then a final section header (platform `0xEF`, one entry) and its section entry (the EFI image), then unrelated data in the same sector; Core carries one default entry and then zero padding. **The unrelated data after the last entry is why the parser follows the structure rather than reading the whole sector** (`End`). No real image had a Section Entry Extension, so that layout stays unverified.

### Raw read for `loader.vars.names` and `win.paths` (2026-12-12)

Fetched with `curl`; copies under `D:\temp\claude\bootkit-research\raw\vars-paths\`, outside the repository. The systemd files are from the `main` branch (at commit `88e84c9f9de9516d669184dc9bc958c02304657c` when asked shortly after the fetch).

| Source | sha256 of the fetched bytes | Confirmed |
|---|---|---|
| `https://raw.githubusercontent.com/systemd/systemd/main/docs/BOOT_LOADER_INTERFACE.md` (18,029 bytes) | `73fa433b13b8bc8f83e2fcaf22dd6112595a7e9012298f0d2e145f0837fd8d6c` | the vendor UUID and 20 `Loader*` variable names |
| `https://raw.githubusercontent.com/systemd/systemd/main/man/systemd-boot.xml` (49,721 bytes) | `a114103b0216d27b082288b25c7e65a402f05e174e6e4659b8c3d10e67b4114a` | "EFI Variables": same UUID; adds `LoaderBootCountPath`, `LoaderConfigConsoleMode`, `LoaderEntryLastBooted`, `LoaderFirmwareInfo`, `LoaderFirmwareType`, `LoaderImageIdentifier`, and prints `LoaderTimeMenuUsec` |
| `https://raw.githubusercontent.com/systemd/systemd/main/man/systemd-stub.xml` (62,031 bytes) | `0d750ceaff005bd3a1fa87a1ff2ffbdf360ba68abd5b051e4606ea920eb4c12c` | "EFI Variables": same UUID; `Stub*` names except `StubFeatures`, and `LoaderBootSecret`; `StubTofuRecord-TOKEN` is described elsewhere on the page |
| `https://raw.githubusercontent.com/systemd/systemd/main/src/boot/boot.c` (166,402 bytes) | `aeabe44741b3d4072bd310050e7f098a0354bb067f37bc354516bea12f941bcb` | writes `LoaderTimeMenuUSec` (capital S): the spelling used here, since the man page differs from the code |
| `https://raw.githubusercontent.com/systemd/systemd/main/src/boot/stub.c` (72,600 bytes) | `e1dc4333f4b634fc25639bdc7a9760b744871d03e6cc43ad33ec44bac432bb07` | writes `StubFeatures` under the same vendor GUID; on neither man page read |
| `https://raw.githubusercontent.com/systemd/systemd/main/src/boot/tofu.c` (16,807 bytes) | `ed17f2620e529f42ae3ed6ba0d79443b62608b32c17d98147f03b6ef9cc14ef9` | `StubTofuRecord-%s` under the same vendor GUID |
| `https://raw.githubusercontent.com/systemd/systemd/main/src/boot/efi-efivars.h` (2,463 bytes) | `1bef016673a3215b4ebfe59be83e9dff3e500d07755d8cf473cdd1ba45078caf` | `LOADER_GUID` is 4a67b082-0a4c-41cf-b6c7-440b29bb8c4f |
| `https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcd-system-store-settings-for-uefi` (redirects to `?view=windows-11`; 47,166 bytes of HTML; `ms.date` 2021-10-07) | `65bad07d9bcd8d0fb0ba1f7effbe990771ced713faa75b0e28a90e01e19a9170` | `\EFI\Microsoft\Boot\bootmgfw.efi`; `\Windows\System32\winload.efi`, on the partition of the loader object, not the ESP; `\EFI\Microsoft\Boot\Memtest.efi` for UEFI (the page's BCD-template listing shows `\boot\memtest.exe`, not used here). **It does not state the BCD store's path** |
| `https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/windows/os-bootmgr-missing` (62,405 bytes of HTML; `ms.date` 2024-07-12) | `2b7f210567116b99c3bacab4b6f2d3b2c9aa545e1af749501c3b168d82b93825` | for Generation 2 (UEFI) VMs the store is `EFI\Microsoft\boot\bcd` on the EFI System Partition (a troubleshooting page, not a specification) |

Policy of this crate, not stated by any source read: variable names match exactly (case included); Windows paths match ignoring ASCII case, with `\` separators and a leading `\`. Left out: variables under other GUIDs (`FactoryResetRequest`, `ShimRetainProtocol`), variable values, `\boot\memtest.exe` and other BIOS locations.

### GRUB environment block (2026-12-14 UTC, for `grub.env`)

The GRUB manual gives no record format, so it was read from GRUB's own source: the release archive `https://ftp.gnu.org/gnu/grub/grub-2.14.tar.xz` (release tag `grub-2.14`, commit `d38d6a1a9b79427848976f53d474392cd29c2a71` by `git ls-remote` of savannah), fetched with `curl` into `D:\temp\claude\bootkit-research\grubenv\`, outside the repository. GRUB is GPL-3.0-or-later and this crate is Apache-2.0: the files were read for **behaviour and format facts only**; no code, comment or test data is copied or translated, and none is in the repository. Read from source; `grub-editenv` and GRUB itself were **not run**, and no block written by them was tested.

| Source (bytes) | sha256 | Behaviour read |
|---|---|---|
| `grub-2.14.tar.xz` (7,725,668) | `bc8d3c73535b8838d8c8e2654d73edc4e6ae8c8acdb45d5df5dc9a1547446d43` | the archive the files below were taken from |
| `grub-core/lib/envblk.c` (6,530) | `96121c931243be4cd3c0d5b75a135bbe3c5e1ec1b0cdf80458fe9d45a30dcc7e` | reading: the signature is the first line and the file must be longer than it; `#`, LF or CR at the start of a line skips it; a name runs to the next `=` across line feeds; a value runs to the first LF not taken by a backslash, and the backslash is dropped; skipped lines honour the same continuation; a missing `=` or LF ends the reading; no size is required. Writing: free space is the trailing run of `#`, which must follow a LF; a written value escapes `\` and LF with a backslash |
| `include/grub/lib/envblk.h` (1,710) | `62d38838483ecfd2484ee3a2e5450d8ca3b35fc72cda6a8c620f9f43521c37d1` | the signature `# GRUB Environment Block` and LF; the default file name `grubenv` |
| `util/editenv.c` (3,845) | `31b9d4d1c08fc5eeded0909b6820e6568cd4de3a4fac442aa996e4cc4cdd7047` | a new block is 1024 bytes: the signature, one `#` warning line, then `#` to the end with no last LF |
| `util/grub-editenv.c` (17,736) | `8ebf3a585b4f264905fb32b0be90bdf84315ef41d30a579de7139168167da924` | on Btrfs a second 512-byte block in a reserved area, named by the variable `env_block` as `sector+count`; `list` follows it |
| `grub-core/commands/loadenv.c` (11,595) | `104b7bfe772b24a15a640c4c938ae4a2562368b81bfe3bd7fff4f35ef2c757ed` | `load_env` sets each record in file order, so the last of a repeated name is in force; it does not follow `env_block` |

### GRUB manual text for SBAT (2026-12-19, for `sbat.grub`)

The gnu.org manual page for the two sections could **not** be fetched again: `curl` failed the TLS handshake on three attempts (`schannel: failed to receive handshake`), and `cgit.git.savannah.gnu.org` answered 502 twice. The text was read instead from the release archive `https://ftp.gnu.org/gnu/grub/grub-2.14.tar.xz` (the same archive and hash as the section above), file `grub-2.14/docs/grub.texi`, fetched with `curl` into `D:\temp\claude\bootkit-research\sbatgrub2\` outside any repository. It is the Texinfo source of GRUB 2.14, **not the rendered web page**, which carries the header "GNU GRUB Manual 2.16" and is a later version; text that a prior reading attributed to that page (the generated `sbat.csv` always holding the upstream `grub` entry; `grub-mkimage` warning about a malformed CSV or a missing `grub` entry) is **absent from the 2.14 source** and is unconfirmed. No code or test data is copied; GRUB was not run.

| Source (bytes) | sha256 | Behaviour read |
|---|---|---|
| `grub-2.14.tar.xz` (7,725,668) | `bc8d3c73535b8838d8c8e2654d73edc4e6ae8c8acdb45d5df5dc9a1547446d43` | the archive, as above |
| `grub-2.14/docs/grub.texi` (430,553) | `c23559a17853c035469b69736572dd89c143ea76007434a9b9927533320a875b` | `@node UEFI secure boot and shim`: the `shim_lock` verifier is built into `core.img`, registered when UEFI secure boot is enabled, the variable `shim_lock` is `y` then, and it can be disabled by MokSbState or `--disable-shim-lock`; modules, kernels, ACPI tables and device trees must be signed, and `iorw` and `memrw` are unavailable under secure boot. `@node Secure Boot Advanced Targeting`: the SBAT metadata is in an `.sbat` data section as "UTF-8 strings as comma-separated values", `--sbat` of `grub-mkimage` copies a UTF-8 CSV "as is" into that section, and the CSV may be stored anywhere on the file system. Nothing else about the CSV's content. GRUB says UTF-8 and shim's `SBAT.md` says ASCII: left open, the owner's question |

### NTFS boot sector (2026-12-19, for `vbr.ntfs.code`)

**Secondary source, not Microsoft.** MS-FSCC 5.3 names `$Boot` and gives no layout; no Microsoft page read states the NTFS boot-sector code offsets. The layout comes from libyal's libfsntfs documentation, a reverse-engineering description by its author. Fetched with `curl` into `D:\temp\claude\bootkit-research\ntfs-boot\` (outside any repository) from `https://raw.githubusercontent.com/libyal/libfsntfs/a56ac28c5fb2eb6f8339ab2b32f0972b34cf529d/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc`, pinned to commit `a56ac28c5fb2eb6f8339ab2b32f0972b34cf529d` (the last commit touching `documentation/`, 2026-06-21), and read in the section "The volume header". No real NTFS volume was read by this crate; `ntfskit` records one real-volume check of the fields before offset 72 (its own `docs/sources.md`), not of the code region.

| Source (bytes) | sha256 | Exact names, offsets and limits |
|---|---|---|
| libyal libfsntfs, `New Technologies File System (NTFS).asciidoc`, commit `a56ac28c5fb2eb6f8339ab2b32f0972b34cf529d` (136,980) | `dad8bb279aeac0d0390f3e645ee6117a590bc86137e4aef9ef010ddae77d2d18` | "The volume header ... is 512 bytes in size": 0/3 boot entry point (often `eb 52 90`, "a jump instruction to the bootcode at offset 84"), 3/8 `NTFS` and four spaces, 11/2 bytes per sector, ..., 72/8 serial, 80/4 checksum (not used by NTFS), **84/426 Bootcode**, 510/2 sector signature `0x55 0xaa`. 84 plus 426 is 510. The page itself flags, in its own markup, that the exact end of the bootcode and whether trailing values exist are not known; the end used here is the signature offset. `eb 52` jumps to 2 + 0x52 = 0x54 = 84, agreeing with the stated start |

What this does not settle: whether bytes up to 510 are all code on every Windows version, whether the code begins at 84 on every version (the table is one description, not a Microsoft statement), and boot sectors on 4096-byte-sector media (the page says 512 bytes and `ntfskit` also reads the signature at 510). `bootkit` reports the offsets and the non-zero extent and judges nothing.

### isohybrid (2026-12-19, for `mbr.isohybrid`)

**Primary for the producing tool, GPL-2.0-or-later: read for facts only; no code, comment or test data was copied.** The
SYSLINUX project's own documentation and the `isohybrid` utility. Fetched with `curl` into
`D:\temp\claude\bootkit-research\isohybrid\` (outside any repository) from
`https://git.kernel.org/pub/scm/boot/syslinux/syslinux.git/plain/<path>?h=syslinux-6.03`, pinned to the tag `syslinux-6.03`
(annotated tag object `c7900e946e20e5711eca0fa0027a09c3399345b9`, commit `81ad566f155fac31089fde69c87059b217e7e9b6`, from
`git ls-remote`). The three small files were read in full; `utils/isohybrid.c` was read in the regions that build the MBR
(`initialise_mbr`, `check_banner`, `check_catalogue`, `read_catalogue`) and `main` (lines 440 to 735 and 940 to the end),
not in the CRC table, GPT, APM and option-parsing regions. **`doc/isohybrid.txt` does not exist at this tag** (the path
returns the cgit error page); the documentation of the tool is `man/isohybrid.1`, and the "hybrid" section of
`doc/isolinux.txt`.

| Source (bytes) | sha256 | Exact names, offsets and limits |
|---|---|---|
| `doc/isolinux.txt` (4,564) | `9fdf55b048f0cb0c3bd4c7ba8fa5199c93632c3b63186e2d4aede7019603cc7a` | section "HYBRID CD-ROM/HARD DISK MODE": from version 3.72 ISOLINUX supports a mode bootable from CD-ROM or from a device BIOS considers a hard disk; the `.iso` is post-processed with `isohybrid`, which "creates the necessary additional information" and pads the image to a multiple of 1 MB; "The ISO 9660 filesystem is encapsulated in a partition (which starts at offset zero, which may confuse some systems)"; `isolinux-debug.bin` has no hybrid support |
| `man/isohybrid.1` (1,354) | `17807f411d97b72e598855435e67fc8de793d7f3dbdf36f5cf8bab6c2127b301` | `isohybrid` "modifies an ISO 9660 image ... to be bootable as a CD-ROM or as a hard disk"; options: heads default 64, sectors default 32, entry 1 to 4, offset default 0, type default 0x17, MBR id default random, `--uefi`, `--mac`, `--partok` |
| `utils/isohybrid.c` (32,448) | `86f633433fdf25f7e63d39b1b2cacdb77cd018ec3adc17df8a375ea24288a42e` | what the tool writes (not a specification of what a reader must accept): block 0 is a 432-byte template (`isohdpfx`), then a 32-bit little-endian value at 432 (the boot image's start in 2 048-byte blocks times 4), zero at 436, the 32-bit MBR id at 440 (taken from the existing bytes 440 to 443 when it is not given, else random), two zero bytes, four 16-byte records at 446 (record 1 by default: 0x80, type, offset 0, size the padded image in 512-byte sectors; with `--uefi` the type is 0 and record 2 is type 0xEF, which it takes from the El Torito section entry whose platform id is 0xEF), `0x55 0xAA` at 510. It refuses an image whose El Torito boot record (sector 17) or catalog does not parse, and one whose boot image has not the bytes `FB C0 78 70` at offset 0x40 |
| `utils/isohybrid.h` (988) | `5e4d54e975eca3d6c9dcc1fa11dd8c6e236516d53d7603ec7a60b246319bf5ac` | `BUFSIZE 2048`, `MBRSIZE 432` |

ECMA-119 5th edition (`D:\reference\ecma\119-5.json`, sha256 `7db300c130688e0462161eaec45793b6d021bff933b60dd72b60b7e23f5c5063`,
read through the JSON's section text; `primarysource` `iso_*` tools were not reachable): 7.2.1 the system area is logical
sectors 0 to 15 and its content is not specified; 7.3 the volume descriptors are recorded in consecutive logical sectors
starting at logical sector 16; 7.1.2 a logical sector is 2 048 bytes or the larger power of two within the sector data
field; 9.1.2 type 1 is the primary volume descriptor; 9.1.3 `CD001`; 9.4.4 version 1 (Table 4: BP 1 type, BP 2 to 6 `CD001`,
BP 7 version). The JSON's text of 9.4.3 spells the identifier `CD00l` with a letter, an extraction or print error; 9.1.3 and
Table 4 say `CD001`.

Observed on three real images, read-only, never copied (`D:\reference\isokit-isos`): `alpine-virt-3.25.0-x86_64.iso` and
`debian-mini-amd64.iso` have `0x55 0xAA` at block 0 bytes 510 and 511, non-zero boot code from byte 0, a primary volume
descriptor (type 1, `CD001`, version 1) at byte 32 768, a size that is a multiple of 1 MiB, record 1 active (0x80) with
start 0 and type 0, record 2 of type 0xEF; the Debian image also has a third record. `Core-17.1.iso` has the whole system
area zero, no signature, and a size that is not a multiple of 1 MiB: it is a plain ISO, and `isohybrid` reports it as not
hybrid. All three have the primary volume descriptor at sector 16 and an El Torito boot record at sector 17.

What this does not settle: SYSLINUX says what its tool writes, not that no other tool writes a signature in the system area
(xorriso and others also produce such images; no source on them was read), so `isohybrid` describes bytes and does not name
a producer. The partition record placement (the record that starts at offset zero) is documented and was seen on two
images, and is not built: reading it means reading a record, which belongs to `diskkit` (behind the `mbr-records` feature).
Logical sectors larger than 2 048 bytes are not handled.

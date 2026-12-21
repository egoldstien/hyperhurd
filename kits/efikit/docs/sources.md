# efikit sources: the specification spine

Written 2026-12-04 (M0). **Read** means the text was fetched and read for this project; **read (summary)** means the
fetch tool returned a model summary of the tail of a long page instead of the page text, so the fact is **unverified**
until checked against the page; **not found** means the pages read did not hold it; **not read** means a page was not
fetched. Nothing here is from memory. Short quotes only; layouts are paraphrased.

## How the sources were reached

- **The UEFI and PI specifications are not in the local corpus.** Searched on 2026-12-04: `D:\reference` (file names and
  a text grep for `EFI_SIGNATURE_LIST`, `EFI_VARIABLE_AUTHENTICATION_2`, `EFI_LOAD_OPTION`, `Firmware Volume`), the
  `openspecs` collection (a search for UEFI and Secure Boot found only [MS-HGSA] and [MS-WDSOSD] prose), the `iso_`,
  `nist_` (only NIST SP 800-147, which cites "[UEFI]", and SP 1800-19) and `usb_` tools. There is no UEFI or PI
  document, no TCG document and no EDK II source tree.
- They were read instead from the publisher, `https://uefi.org/specs/UEFI/2.11/` (pages titled "UEFI Specification
  2.11", copyright 2024) and `https://uefi.org/specs/PI/1.9/` (PI 1.9, dated September 2024), through a web-fetch
  tool in four read-only passes. The tool passes only the first ~40,000 characters of a page verbatim and summarises the
  rest, so each fact below is marked **read** (verbatim part) or **read (summary)**. This is a stopgap: the sources
  below should be placed in `D:\reference` (see "What would have to be supplied") so the `primarysource` tools can
  cite them.

## Documents

| Document | Used for | State |
|---|---|---|
| UEFI 2.11 ch. 8 Runtime Services, 8.2 Variable Services (`08_Services_Runtime_Services.html`) | `var.*`, `auth.*` | **Read** (0 to ~80,000 chars verbatim: 8.2 to 8.2.7.3, 8.3, start of 8.4) |
| UEFI 2.11 ch. 32 Secure Boot and Driver Signing (`32_Secure_Boot_and_Driver_Signing.html`) | `sig.*`, `sb.*` | **Read in full** |
| UEFI 2.11 ch. 3 Boot Manager (`03_Boot_Manager.html`) | `boot.*`, `sb.vars` | 3.1.1 to 3.1.4 and 3.3 **read**; 3.5.1.1 and the rest **read (summary)** |
| UEFI 2.11 ch. 10 Device Path Protocol | `boot.devpath` | 10.3.1 generic node, end node **read**; 10.3.5.1 hard drive and 10.3.5.4 file path **read (summary)** |
| UEFI 2.11 ch. 13 Protocols, Media Access, 13.3 file system | `esp.*` | 13.3 intro, 13.3.1.1 to 13.3.1.3, 13.3.2 **read**; 13.3.3 and 13.3.4 **read (summary)** or **not read** |
| UEFI 2.11 ch. 5 GUID Partition Table Format | `esp.type` (the GPT GUID is diskkit's) | **Read in full** |
| UEFI PI 1.9 Vol 3 ch. 2 and 3 (`V3_Design_Discussion.html`, `V3_Code_Definitions.html`) | `fv.*`, `ffs.*` | 2.1.1 to 2.2.8.5 and 3.1 to 3.3.3.9 **read**; 3.3.4 onward, 3.4 past GetBlockSize, 3.5, 4 to 8 **not read** |
| PI 1.9 Vol 1, Vol 2, Vol 4, Vol 5 bodies | possible variable-store content | **Not read** (only titles seen: Vol 2 12.11 "Variable Architectural Protocol", 12.12 "Variable Write Architectural Protocol", Vol 1 8.2.3 "Variable Services PPI") |
| EDK II `VariableFormat.h` (variable store headers) | `store.*` | **Not found** in the corpus; **not read** |
| RFC 2315 (PKCS #7 1.5), which 32.2.4.3 names | `auth.*` boundary only | not read here; `signeddata` and `pkix` own it |

## What the UEFI 2.11 text established (and where)

### Variable services (8.2; read)

- Attributes, from "Related Definitions" of 8.2.1 GetVariable: `EFI_VARIABLE_NON_VOLATILE` 0x00000001,
  `BOOTSERVICE_ACCESS` 0x00000002, `RUNTIME_ACCESS` 0x00000004, `HARDWARE_ERROR_RECORD` 0x00000008, 0x00000010 reserved,
  `TIME_BASED_AUTHENTICATED_WRITE_ACCESS` 0x00000020, `APPEND_WRITE` 0x00000040, `ENHANCED_AUTHENTICATED_ACCESS`
  0x00000080. The deprecated `EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS` and the deprecated `EFI_VARIABLE_AUTHENTICATION`
  descriptor were **not found** in the text read (possibly an appendix, not fetched). The SetVariable text prints two
  misspelt names for the enhanced attribute; the spec has typos.
- Name is a null-terminated CHAR16 string of at least one character; unique per VendorGuid (8.2.1 to 8.2.3). Whether
  the name is UCS-2 or UTF-16 is not stated in the text read (only "CHAR16").
- SetVariable rules (8.2.3): time-based authenticated write needs the `EFI_VARIABLE_AUTHENTICATION_2` descriptor; time-based
  and enhanced may not both be set; different attributes on rewrite are invalid except for append; no access attributes
  means delete; runtime access requires boot-service access.
- `EFI_VARIABLE_AUTHENTICATION_2` (8.2.3 Related Definitions) = `EFI_TIME TimeStamp` then `WIN_CERTIFICATE_UEFI_GUID
  AuthInfo`; Pad1, Nanosecond, TimeZone, Daylight and Pad2 of the TimeStamp must be 0; AuthInfo accepts only
  `EFI_CERT_TYPE_PKCS7_GUID`. The Data buffer of SetVariable is the serialised descriptor followed by the value; the
  descriptor is not returned by GetVariable. A delete is a write whose DataSize equals the descriptor size.
- Digest (8.2.6): over VariableName (without its terminator), VendorGuid, Attributes, TimeStamp and the new value, in
  that order; SignedData has no content (detached), certificates present. **efikit never computes this**; it is recorded
  so a caller can be handed the pieces.
- `EFI_TIME` (8.3.1): Year u16, Month u8, Day u8, Hour u8, Minute u8, Second u8, Pad1 u8, Nanosecond u32, TimeZone i16,
  Daylight u8, Pad2 u8. Its total size is not printed in the text read; it is the sum of the listed fields only if there is
  no unprinted padding, so **its size is derived (16), not read**.
- `EFI_VARIABLE_AUTHENTICATION_3` (Version u8 = 1, Type u8 (1 timestamp, 2 nonce), MetadataSize u32, Flags u32) is
  defined; whether efikit supports it is open (decision D3).

### WIN_CERTIFICATE (32.2.4.1, 32.2.4.3; read)

- `WIN_CERTIFICATE`: dwLength u32 (includes the header), wRevision u16 (0x0200), wCertificateType u16. Types:
  `WIN_CERT_TYPE_PKCS_SIGNED_DATA` 0x0002, `WIN_CERT_TYPE_EFI_PKCS115` 0x0EF0, `WIN_CERT_TYPE_EFI_GUID` 0x0EF1.
- `WIN_CERTIFICATE_UEFI_GUID`: Hdr, `EFI_GUID CertType`, CertData. `EFI_CERT_TYPE_PKCS7_GUID` =
  `{0x4aafd29d, 0x68df, 0x49ee, {0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7}}`, CertData a DER PKCS #7 v1.5
  SignedData. `EFI_CERT_TYPE_RSA2048_SHA256_GUID` = `{0xa7717414, 0xc616, 0x4977, {0x94, 0x20, 0x84, 0x47, 0x12, 0xa7,
  0x35, 0xbf}}`, CertData `{HashType GUID, PublicKey[256], Signature[256]}`.

### Signature lists (32.4.1.1; read)

- `EFI_SIGNATURE_LIST`, packed: `SignatureType` GUID (16), `SignatureListSize` u32 (whole list incl. header),
  `SignatureHeaderSize` u32, `SignatureSize` u32 (at least the size of `EFI_SIGNATURE_DATA`, i.e. 16), then
  `SignatureHeader[SignatureHeaderSize]`, then signatures of `SignatureSize` bytes. `EFI_SIGNATURE_DATA` = `SignatureOwner`
  GUID then the type's data. A database is zero or more lists; a list has one type. The fixed header is 28 bytes
  (derived, not printed): `SignatureListSize = 28 + SignatureHeaderSize + n * SignatureSize` is **derived**, the page
  prints no formula. `SignatureHeaderSize` "shall always be 0" for every type defined there.
- Type GUIDs and SignatureSize (all `16 +`): SHA256 `c1c41626-504c-4092-aca9-41f936934328` (32); RSA2048
  `3c5766e8-269c-4e34-aa14-ed776e85b3b6` (256, modulus only, big-endian, exponent 0x10001 implied); RSA2048_SHA256
  `e2b36190-879b-4a3d-ad8d-f2e7bba32784` (256); SHA1 `826ca512-cf10-4ac9-b187-be01496631bd` (20); RSA2048_SHA1
  `67f8444f-8743-48f1-a328-1eaab8736080` (256); X509 `a5c059a1-94e4-4aa7-87b5-ab155c2bf072` (variable, DER
  certificate); SHA224 `0b6e5233-a65c-44c9-9407-d9ab83bfc8bd` (28); SHA384 `ff3e5307-9fd0-48c9-85f1-8ad56c701e01` (48);
  SHA512 `093e0fae-a6c4-4f50-9f1b-d41e2b89c19a` (64); X509_SHA256 `3bd2a492-96c0-4079-b420-fcf98ef103ed` (ToBeSignedHash
  32 + EFI_TIME, 48); X509_SHA384 `7076876e-80c2-4ee6-aad2-28b349a6865b` (64); X509_SHA512
  `446dbf63-2502-4cda-bcfa-2465d2b0fe9d` (80); SM3 `57347f87-7a9b-403a-b93c-dc4afb7a0ebc` (32); X509_SM3
  `60d807e5-10b4-49a9-9331-e40437888d37` (the page says 16 + 32 but the struct is a 32-byte hash and an EFI_TIME:
  **inconsistent in the spec**, do not trust it); EXTERNAL_MANAGEMENT `452e8ced-dfff-4b8c-ae01-5118862e682c` (1 byte,
  no authentication, effective only alone in its list). The page prints some first fields with seven hex digits
  (`0xb6e5233` and `0x93e0fae`); the text forms above pad them to eight and the byte forms are the standard
  EFI_GUID layout (u32, u16, u16, 8 bytes), which is **assumed from the C type, not stated in the text read**.
- A comment on the X509 type says each certificate normally has its own list.
- `EFI_CERT_X509_SHA256` = `ToBeSignedHash` (SHA-256 of the certificate's To-Be-Signed part) then `TimeOfRevocation`; zero
  time means revoked always.

### Secure Boot variables (3.3, 32.3, 32.7; read)

- Global variables use `EFI_GLOBAL_VARIABLE` `{0x8BE4DF61,0x93CA,0x11d2,{0xAA,0x0D,0x00,0xE0,0x98,0x03,0x2B,0x8C}}`;
  `db`, `dbx`, `dbt`, `dbr` use `EFI_IMAGE_SECURITY_DATABASE_GUID`
  `{0xd719b2cb, 0x3d3a, 0x4596, {0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}}`; `devdb` uses
  `EFI_DEVICE_SECURITY_DATABASE_GUID` (printed `{0xb9c2b4f4, 0xbf5f, 0x462d, 0x8a, 0xdf, 0xc5, 0xc7, 0xa, 0xc3, 0x5d,
  0xad}`, without the inner braces).
- Attributes per Table 3.1: `PK`, `KEK`, `OsRecoveryOrder`: NV, BS, RT, authenticated write; `SetupMode`, `SecureBoot`,
  `AuditMode`, `DeployedMode`, `SignatureSupport`, `VendorKeys`: BS, RT; the `*Default` variables: BS, RT. The attribute
  mask of `db`, `dbx`, `dbt`, `dbr`, `devdb` is **not stated** in the text read.
- `PK` is a signature database "with exactly one entry" (32.3.1); the entry's type is not restricted in the text read.
  `SetupMode`, `SecureBoot`, `AuditMode`, `DeployedMode`, `VendorKeys` are 8-bit; `SignatureSupport` is an array of GUIDs.
  Secure Boot policy variables must be created with `EFI_VARIABLE_AUTHENTICATION_2`.

### Boot options (3.1; read)

- `Boot####`, `Driver####`, `SysPrep####`, `OsRecovery####`, `PlatformRecovery####`: `####` is four upper-case hex digits
  (0-9, A-F). `BootOrder`, `DriverOrder`: arrays of u16. `BootNext`, `BootCurrent`, `Timeout`: u16 (**read (summary)**).
- `EFI_LOAD_OPTION` (3.1.3): `UINT32 Attributes`, `UINT16 FilePathListLength`, then a null-terminated CHAR16
  `Description`, then `FilePathList` (packed device paths, `[0]` the image), then `OptionalData`. Attribute bits:
  `LOAD_OPTION_ACTIVE` 0x1, `FORCE_RECONNECT` 0x2, `HIDDEN` 0x8, `CATEGORY` mask 0x1F00, `CATEGORY_BOOT` 0, `CATEGORY_APP`
  0x100, 0x200 to 0x1F00 reserved.
- Device path node (10.3.1): Type u8, SubType u8, Length u16 (the whole node, 4 + n bytes). Types: 0x01 hardware, 0x02 ACPI,
  0x03 messaging, 0x04 media, 0x05 BIOS boot, 0x7F end. End nodes: SubType 0xFF end entire path, 0x01 end this instance,
  length 4. One summary says a table elsewhere uses 0xFF as the end *type*: **unverified**, a possible spec typo.
- Hard drive node (type 4, subtype 1, length 42: PartitionNumber u32 at 4, PartitionStart u64 at 8, PartitionSize u64 at
  16, signature 16 bytes at 24, format u8 at 40 (1 MBR, 2 GPT), signature type u8 at 41 (0 none, 1 MBR, 2 GUID)) and file
  path node (type 4, subtype 4, null-terminated string at 4) are **read (summary)** only.

### EFI system partition (3.5.1.1, 13.3, ch. 5)

- **Read:** FAT32 for a system partition, FAT12 or FAT16 for removable media; firmware must support all three; 8.3 names
  stored upper case; an ESP on a hard disk must have a root `EFI` directory with vendor subdirectories; one executable per
  architecture per vendor directory; optional `BOOT` subdirectory; default removable path
  `\EFI\BOOT\BOOT{machine type short name}.EFI` (13.3.1.3). GPT: the ESP partition type GUID is
  `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` (Table 5.7, diskkit's constant, recorded only to cross-check); MBR OSType 0xEF is
  the UEFI system partition; `EFI_PARTITION_ENTRY` is diskkit's.
- **Read (summary), unverified until Table 3.2 is read verbatim:** per-architecture names: IA32 `BOOTIA32.EFI`, X64
  `BOOTx64.EFI` (PE machine 0x8664), Itanium `BOOTIA64.EFI`, AArch32 `BOOTARM.EFI`, AArch64 `BOOTAA64.EFI`, RISC-V 32/64/128
  `BOOTRISCV32.EFI` / `BOOTRISCV64.EFI` / `BOOTRISCV128.EFI`, LoongArch 32/64 `BOOTLOONGARCH32.EFI` / `BOOTLOONGARCH64.EFI`. The
  case of `x64` in `BOOTx64.EFI` comes from the summary and must be checked.
- **Not read:** the size-to-FAT-variant rule (13.3.1.1 says it is "defined in the specification for the EFI file system"
  with no table on the page read), 13.3.4 media formats.

## What the PI 1.9 text established (Vol 3; read)

- `EFI_FIRMWARE_VOLUME_HEADER` (3.2.1.1), in order: `ZeroVector[16]`, `FileSystemGuid` (16), `FvLength` u64 (whole volume),
  `Signature` u32 (`_FVH`), `Attributes` u32, `HeaderLength` u16, `Checksum` u16 ("a valid header sums to zero", a 16-bit
  sum), `ExtHeaderOffset` u16 (0 for none), `Reserved[1]` (zero), `Revision` u8 ("set to 2"), `BlockMap[]`. The header is
  at the start of LBA 0. Offsets are the running sum (0, 16, 32, 40, 44, 48, 50, 52, 54, 55, 56) and are **derived**, not
  printed. The block map is `{NumBlocks u32, Length u32}` entries ending in `{0,0}`.
- `EFI_FVB2_*` attribute bits: READ_DISABLED_CAP 0x1, READ_ENABLED_CAP 0x2, READ_STATUS 0x4, WRITE_DISABLED_CAP 0x8,
  WRITE_ENABLED_CAP 0x10, WRITE_STATUS 0x20, LOCK_CAP 0x40, LOCK_STATUS 0x80, STICKY_WRITE 0x200, MEMORY_MAPPED 0x400,
  ERASE_POLARITY 0x800, READ_LOCK_CAP 0x1000, READ_LOCK_STATUS 0x2000, WRITE_LOCK_CAP 0x4000, WRITE_LOCK_STATUS 0x8000,
  ALIGNMENT mask 0x1F0000, WEAK_ALIGNMENT 0x80000000.
- Extended header: `FvName` GUID then `ExtHeaderSize` u32, then entries `{ExtEntrySize u16, ExtEntryType u16}`; types OEM 0x01,
  GUID 0x0002, USED_SIZE 0x03 (as printed, mixed digit widths).
- FFS GUIDs: `EFI_FIRMWARE_FILE_SYSTEM2_GUID` `8C8CE578-8A3D-4f1c-9935-896185C32DD3`; `EFI_FIRMWARE_FILE_SYSTEM3_GUID`
  `5473C07A-3DCB-4dca-BD6F-1E9689E7349A` (large files, 16 MB or more).
- `EFI_FFS_FILE_HEADER`: `Name` GUID, `IntegrityCheck` (Header u8, File u8), `Type` u8, `Attributes` u8, `Size[3]`, `State` u8
  (24 bytes); `EFI_FFS_FILE_HEADER2` replaces `Size` with `ExtendedSize` u64 when `FFS_ATTRIB_LARGE_FILE` (0x01) is set.
  Other attributes: FIXED 0x04, DATA_ALIGNMENT 0x38, CHECKSUM 0x40. State bits: HEADER_CONSTRUCTION 0x01, HEADER_VALID 0x02,
  DATA_VALID 0x04, MARKED_FOR_UPDATE 0x08, DELETED 0x10, HEADER_INVALID 0x20; the truth value of every state bit is the
  volume's erase polarity (2.2.8.1). Header checksum: 8-bit, header sums to zero with State and the file checksum taken as
  zero. File checksum: 8-bit sum of the data if CHECKSUM is set, else the byte must be 0xAA. Files start 8-byte aligned
  relative to the volume. File types: RAW 0x01, FREEFORM 0x02, ... APPLICATION 0x09, ..., FFS_PAD 0xF0 (full list in the
  report; only what a variable-store volume needs is used).
- **The PI specification defines no variable store layout.** Vol 3 has no chapter on variables and the searches for "variable
  store", `EFI_SYSTEM_NV_DATA_FV_GUID`, `VARIABLE_STORE_HEADER`, `AUTHENTICATED_VARIABLE_HEADER` and
  `gEfiAuthenticatedVariableGuid` found nothing in the pages read. Vol 1, Vol 2, Vol 4 and Vol 5 bodies were **not read**,
  so absence in the whole PI specification is not proven. The firmware volume and the FFS file that wraps a variable store
  are PI; the bytes inside (the variable store header and each variable's header, including the on-flash form of the
  authenticated variable, the state byte and the NVRAM layout used by a VM's NVRAM file) belong to the firmware
  implementation (EDK II) and are in **no document in the corpus**.

## Not found / what would have to be supplied

1. **The variable store layout of a VM's NVRAM file** (EDK II `MdeModulePkg/Include/Guid/VariableFormat.h`: the store
   header, the plain and authenticated variable headers, the state values, and how Hyper-V, QEMU/OVMF and VMware lay out
   their NVRAM files). Supply the file or tree, or an owner-supplied real NVRAM image with the tool that wrote it. Without
   it, `store.*` rows cannot be written from a source, and a parser would be guesswork.
2. The UEFI 2.11 and PI 1.9 specifications as PDFs or HTML saved under `D:\reference` (for example
   `D:\reference\uefi\`), so every fact marked "read (summary)" can be read verbatim and cited by the `primarysource`
   tools. Specifically: UEFI 3.5.1.1 Table 3.2, 10.3.5.1, 10.3.5.4, 13.3.3, 13.3.4 and the rest of 13.3.1.1; PI Vol 3 3.3.4
   onward; PI Vol 2 12.11 and 12.12.
3. A deprecated-attribute source for `EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS` and `EFI_VARIABLE_AUTHENTICATION` (UEFI 2.11
   appendix, not fetched) if old stores are in scope (D3).
4. Real images: a Secure Boot `db` / `dbx` dump (for example an owner export from a machine) and a VM NVRAM file, for
   byte-order and layout checks, since neither specification ships test vectors.

## Unverified

- Every GUID byte order on disk (assumed `EFI_GUID` as u32, u16, u16, 8 bytes; the text read does not say), as for
  vhdkit's R7. No real image has confirmed it.
- `EFI_TIME` is 16 bytes (derived).
- The names `efikit`: checked 2026-12-04 per `PLAN.md`; trademarks not checked. Licence of the spec text for quoting the
  GUID tables: not checked; the values are facts, the crate carries no spec prose.

## Built from these facts (2026-12-04)

M1 and M2 code (`sig`, `var`, `auth`, `fv`, `ffs`, `boot`, `esp`) reads only the facts above. Where it relies on a derived or
summary-only fact the ROADMAP row says so: field offsets of the firmware volume and FFS headers are the running sum of
the printed sizes; `ExtEntrySize` is read as including its prefix; the digest width of `Attributes` is assumed to be 4
bytes; the hard drive and file path node layouts and the removable-media names are summary-only. Large FFS files and
`EFI_VARIABLE_AUTHENTICATION_3` are refused (D3, provisional).

## Variable store (EDK II, 2026-12-04)

Read once through a web fetch of `MdeModulePkg/Include/Guid/VariableFormat.h` on the `master` branch of tianocore/edk2 (7,142 characters, apparently verbatim; commit not recorded). Not a UEFI or PI document. Facts used: `EFI_VARIABLE_GUID` and `EFI_AUTHENTICATED_VARIABLE_GUID` (the store signatures); `VARIABLE_STORE_HEADER` = GUID, `Size` u32, `Format` u8 (0x5a formatted), `State` u8 (0xfe healthy), Reserved u16, Reserved1 u32; `VARIABLE_HEADER` = StartId u16 (0x55AA), State u8, Reserved u8, Attributes u32, NameSize u32, DataSize u32, VendorGuid; the authenticated header adds MonotonicCount u64, an `EFI_TIME`, PubKeyIndex u32 before NameSize; `State` constants 0x3f added, 0x7f header valid only, 0xfd deleted, 0xfe in deleted transition; `HEADER_ALIGNMENT` 4. **Not read:** where the name sits relative to the data (assumed name then data, from the field comments), whether the alignment is relative to the store or to the address (assumed the store start), what a partly cleared state byte means, the file's commit. No real NVRAM image has been read, so `store.real` stays open.

## Verbatim re-read from the `uefi` collection (2026-12-04)

The `primarysource` project gained a `uefi` collection (UEFI Forum: UEFI 2.11, PI 1.9 and 1.10, ACPI 6.6; corpus in
`D:\reference\uefi`, local-only because uefi.org grants read-only use). Re-read from it, **now verbatim**: UEFI 3.5.1.1
Table 3.2 (the ten file names, `BOOTx64.EFI` as printed, with PE machine types 0x14c, 0x8664, 0x200, 0x01c2, 0xAA64, 0x5032,
0x5064, 0x5128, 0x6232, 0x6264); 10.3.5.1 Table 10.54 (Hard Drive: length 42, number 4/4, start 8/8, size 16/8, signature
24/16, format 40/1, signature type 41/1) and 10.3.5.4 Table 10.57 (File Path: type 4, subtype 4, name at 4); 3.3
(`BootCurrent`, `BootNext`, `Timeout` are `UINT16`); PI Vol 3 3.2.3.1 (`EFI_FFS_FILE_HEADER2` is the 24-byte header followed
by `UINT64 ExtendedSize`, so 32 bytes; large files stay refused because the header2 checksum span is not read). 13.3.1.1
gives **no size thresholds** for FAT12/16/32 ("defined by the size of the media", rules in a separate EFI file system
specification that is not in the corpus). `EFI_FIRMWARE_VOLUME_EXT_ENTRY.ExtEntrySize` is "Size of this header extension",
which does not say whether the prefix is included: still unverified. The publisher's HTML has typographical defects (spaces
inside words, `[_]` for `[]`); values above were checked against them. PI 1.9 is no longer the current PI (1.10, July 2026);
the layouts used here were not re-checked against 1.10.

## Real ESP check (2026-12-05)

One real volume was read, read-only and by positioned reads, through a throwaway probe outside every repository (vhdkit,
diskkit and fatkit; nothing copied or stored): the first partition of the Windows Server 2025 evaluation image
`ws2025-datacenter-eval-26100.1742-en-us.vhdx` (GPT, 200 MiB, FAT32, 512-byte sectors). It **confirmed**:

- the GPT type GUID of the partition is `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`, read with the assumed mixed-endian `EFI_GUID`
  layout (the same layout efikit assumes). This settles the layout for GPT GUIDs, **not** for GUIDs inside a `db` or
  `dbx`, so `sig.guid.bytes` stays open;
- the root holds one directory, `EFI`, with a vendor directory `Microsoft` and a `BOOT` directory (UEFI 13.3.1.3);
- the removable-media file for x64 exists: `\EFI\BOOT\BOOTx64.EFI` (Table 3.2), with a COFF `Machine` of 0x8664 and an `MZ`
  start; it has the same size (2,759,624 bytes) as `\EFI\Microsoft\Bootootmgfw.efi`;
- `\EFI\Microsoft\Boot\BCD` exists (20,480 bytes) and starts with `regf`; nothing else of it was read.

It also **showed** that names are not stored as the specification writes them: the directory is stored as `Boot` (a long
name), the file as the short name `BOOTX64.EFI`, and the partition is named "Basic data partition", with the FAT label
`NO NAME`. Lookups over a real volume must therefore be case-insensitive (fatkit's are), and nothing may key on the
partition name or label. The Microsoft paths and the BCD are Microsoft facts, not UEFI: efikit holds no constant for them.
What this does not cover: a `db`/`dbx`, an NVRAM file, other architectures, or a volume written by other firmware.

## Real signature lists (2026-12-05)

Read in memory, read-only, through a throwaway probe outside every repository (vhdkit, diskkit, ntfskit and efikit): the
five files of `\Windows\System32\SecureBootUpdates` on the Windows partition of the Windows Server 2025 evaluation image
(`dbupdate.bin` 3 bytes, `dbupdate2024.bin`, `dbxupdate.bin`, `DBXUpdate2024.bin`, `DBXUpdateSVN.bin`). Nothing was stored or
printed beyond structure. Results: the four larger files parse with `AuthV2::parse` (time stamp pad fields zero, PKCS #7 of
3,294 to 3,297 bytes) and `Database` on the value after the descriptor: `dbupdate2024.bin` one X509 list (one entry),
`dbxupdate.bin` one Sha256 list of 220 entries, `DBXUpdate2024.bin` an X509 list of one entry and a Sha256 list of 3,
`DBXUpdateSVN.bin` one Sha256 list of 3. The type GUIDs resolved to known variants with the assumed layout (first three
fields little-endian), and the `WIN_CERTIFICATE_UEFI_GUID` `CertType` matched `EFI_CERT_TYPE_PKCS7_GUID`, so that layout is
**confirmed for type GUIDs and cert types on real data**. Not compared: the owner GUIDs inside entries. These are
authenticated-variable update files, not a firmware `db`, so what a platform stores (no descriptor) was not seen. The
3-byte `dbupdate.bin` is `Truncated`, as it should be. No `X509_SHA256` revocation list appeared.

## Settled from the `uefi` collection (2026-12-13)

Read from the local corpus. **GUID byte order:** UEFI 2.11 Appendix A says the `TimeLow`, `TimeMid` and
`TimeHighAndVersion` fields are encoded little-endian and the rest as bytes; this replaces the "assumed" notes above.
**`EFI_TIME` = 16 bytes** follows from the 8.3.1 fields and the 32.4.1.1 sizes 48/64/80. **X509_SM3:** 32.4.1.1 prints
16 + 32 but the struct implies 16 + 48. **SHA-1** alone has no "header size is 0" sentence. **CHAR16** is UCS-2 unless
stated otherwise (2.3.1). **8.2.6** prints no per-field width for the digest; `Attributes` is taken to be the `UINT32` of
8.2.3, and the `SignedData` may come with or without its `ContentInfo`. **FFS (PI 1.9 Vol 3):** the header checksum covers
all 32 bytes of `EFI_FFS_FILE_HEADER2` for large files (24 otherwise), with `State` and the file checksum as zero; the file
checksum is "an 8-bit checksum of the file data" (the summing convention is not stated) or 0xAA; only the most significant
true state bit has meaning (2.2.8.1); Figure 3.1 also shows `FFS_ATTRIB_DATA_ALIGNMENT2` at bit 1 (0x02). PI 1.10 changes
nothing in these headers. **Still not stated:** whether `ExtEntrySize` includes its 4-byte prefix (PI 1.9 and 1.10 were
searched; inclusive is the reading used). Table 3.1 of 3.3 also lists `devAuthBoot` (BS, RT). Real boot media checked the
same day: Alpine and Debian ISOs store the x64 removable file as `BOOTX64.EFI` or `bootx64.efi` inside FAT, so lookups
must ignore case; the Alpine El Torito image holds a byte-identical copy.

## The `tianocore` collection does not settle the store layout (2026-12-19)

`primarysource` now has a `tianocore` collection (edk2-stable202611), but it holds EDK II **documentation** (the DSC, FDF,
INF, Build and PCD specifications and 45 markdown pages), not source files: `VariableFormat.h`, `Variable.c`, the OVMF
`.fdf` files and `FwVol` are not in it. So the points listed under "Not read" in "Variable store (EDK II, 2026-12-04)" stay
open: name before data, what the 4-byte alignment is relative to, what a partly cleared state byte (for example 0x3e)
means, whether stored authenticated data keeps the descriptor, and the bytes between a volume header and the store in a
real NVRAM image. Only a real NVRAM file or the EDK II source tree settles them, which is why `store.real` stays open.
One FFS fact came from it: the Build specification (`tianocore:build/2_design_discussion/26_creating_efi_images` 1.8) says
the header checksum is computed with `State` and both checksum bytes zeroed, and that `Checksum.File` is filled only when
`FFS_ATTRIB_CHECKSUM` is set.

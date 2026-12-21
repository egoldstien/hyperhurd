# pekit sources: the specification spine

Written 2026-12-04 (M0). **Read** means the text was read for this project; **not found** means a name search of the
corpus found nothing; **unverified** means a statement is derived, conflicting, or not on the page. Nothing here quotes
a specification at length, and every claim in `PLAN.md` and `ROADMAP.md` comes from the text listed below, not from
memory. Layouts are not copied from memory into code: a row in `ROADMAP.md` cites the fact number (`P1`, `A1`, ...) it
rests on.

## How the corpus was reached

- **Update 2026-12-19: both documents and the UEFI specification are now in the `primarysource` corpus** (`msdocs:pe-format`,
  `msdocs:authenticode-pe`, `uefi:uefi-2.11`); see "Re-checked against the corpus (2026-12-19)". The rest of this section
  records how they were first read.
- **Neither document was in the local corpus when M0 was written.** `openspecs` (70 documents) holds only protocol and file-format documents
  that carry an `[MS-*]` name; a search for `WIN_CERTIFICATE`, `Authenticode`, `IMAGE_FILE_HEADER` and "optional header
  data directory section table" returned only unrelated pages (MS-ERREF names Authenticode in an error text). A
  name and content grep of `D:\reference` (`openspecs`, `msos\extracted`, `ecma`, `c2sp`, `chm`, `datasets`) for
  `WIN_CERTIFICATE`, `IMAGE_DATA_DIRECTORY`, `IMAGE_SUBSYSTEM_EFI`, `Authenticode_PE` found nothing; the `SpcIndirectDataContent`
  hits are `ms-doc.json`, `ms-oshared.json` and `ms-xlsb.json`, which are Office document-signing files, **not read** (they
  are not the PE signature format). `pecoff` appears only in `ms-even.json` and `ms-even6.json` (event log), unrelated.
- **The PE format document was read from the web**, from
  <https://learn.microsoft.com/en-us/windows/win32/debug/pe-format> ("PE Format - Win32 apps", page metadata
  `ms.date` and `updated_at` 2026-09-10, 183,798 characters). It was fetched by a sub-agent through WebFetch as markdown in
  five passes (offsets 0, 39924, 79848, 119848, 139924) and reported back; **the agent's report is what this file records,
  not a direct reading by the author of this file.** The agent says it read the page verbatim except about 76 characters
  inside the DLL Characteristics (Extended) table, and that the tables came through intact. Its report was checked against
  `D:\code\pkgtrust\tools\pe_certificates.py` (read 2026-11-16 by another session) wherever both cover a fact.
- **The Authenticode PE document was read in full** from
  <https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx> ("Windows
  Authenticode Portable Executable Signature Format", Version 1.0, March 21, 2008; document history: July 29, 2008 changed
  two URLs, same version). The `.docx` (about 104 KB, sha256
  `8f918de101954972b684cf83d552489b22b6ffaef81d5141e4320cebcb86fd85`) was saved by WebFetch and its `word/document.xml`
  unpacked with Python `zipfile` in isolated mode into scratch outside the repository (34,868 characters of text). Figure 1
  is a picture and was **not read** (the text says it shows which PE fields are excluded; the prose steps say the same).
  Its own header points readers to the PE format page above for the latest information.
- Whether the PE format page's own Appendix A and the 2008 document agree is a finding, below (C1 to C3).

## Already recorded elsewhere (do not duplicate)

| Where | What it holds | Consequence here |
|---|---|---|
| `pkgtrust` ROADMAP R209 and `tools/pe_certificates.py` (Python, stdlib) | WIN_CERTIFICATE walk: file offset, 8-byte rounding, walk ends when the rounded lengths sum to the directory Size, else `failed`; hashes `bCertificate` with SHA-256 without parsing | Same reading of the same page. pekit is the Rust, sans-I/O equivalent; it does not replace the inventory row |
| `pkgtrust` R211 (`[ ]`) | Recompute the Authenticode image hash with Appendix A and compare with the signed digest; cites the 2008 document for `SPC_INDIRECT_DATA_OBJID` 1.3.6.1.4.1.311.2.1.4 | pekit M3 supplies the digest bytes; the comparison and the policy stay `pkgtrust`. R211 is open, so there is no existing implementation to copy |
| `signeddata` `sd.authenticode-container` (`[ok]`), `docs/rfc-map.md` | The PKCS #7 SignedData found in `bCertificate` loads through `cms.load`; eContent is not an OCTET STRING; "The PE certificate table (R209) and the image hash (R211) are not this project's" | pekit extracts the blob and never parses PKCS #7 or SpcIndirectDataContent |
| `PORTFOLIO.md` 2026-11-16 entry | PKCS #7 and RFC 3161 stay `signeddata`; the PE table, the Authenticode hash and the policy label stay `pkgtrust` R209 to R215 and R223 to R224; no package named `wintrust` | pekit becomes the byte reader beneath `pkgtrust`; **registering that is the coordinator's job** (`PORTFOLIO.md` is not edited here) |
| `trustatlas/PLAN.md` | Joins the layer; the PE table and hash are `pkgtrust` | Nothing to read here |
| `signeddata/ROADMAP.md` line on a possible "peauth project" | The PE table, the image hash and the Microsoft OIDs were proposed as `pkgtrust` or "a later peauth project" | pekit is in effect that project's reader; the OID **values** (SPC_INDIRECT_DATA, SPC_PE_IMAGE_DATAOBJ) are recorded in A5 below but pekit does not decode them |

## Documents

| Document | Used for | State |
|---|---|---|
| Microsoft *PE Format* (learn.microsoft.com, 2026-09-10) | `pe.*`, `cert.*`, `digest.*` rows | **Read** via a fetch sub-agent: MS-DOS stub, signature, COFF file header, optional header (standard, Windows-specific, data directories), section table and data, attribute certificate table, Appendix A and the Certificate Data paragraph. Object-only material (COFF relocations, symbol table, archive and import library formats), `.edata`, `.idata`, `.pdata`, `.reloc`, `.tls`, load configuration, `.rsrc`, delay-load tables are on the page and **not used** (out of scope: pekit reads images, not objects) |
| Microsoft *Windows Authenticode PE Signature Format* v1.0 (2008) | `digest.*`, `cert.*` rows | **Read in full as text** (figure not read). Predates SHA-256 in practice: names only SHA1 and MD5 |
| MS-DTYP, MS-WCCE, other `[MS-*]` | none | not used |
| UEFI specification (PE32+ image rules for `.efi`: subsystem use, the Machine values firmware accepts) | `efi.*` rows | **Not found** under `D:\reference` when M0 was written (not searched beyond the grep above); now in the corpus as `uefi:uefi-2.11`, see "Re-checked against the corpus (2026-12-19)". The PE page names the four EFI subsystem values, which is all M4 may state; what UEFI requires of an application is not stated by this crate |
| RFC 5652, RFC 2315 | the SignedData in `bCertificate` | not read here; `signeddata` owns them |

## PE format page: facts read

Section names are the page's headings. "(derived)" marks a number that the page implies and does not print.

| # | Fact | Section | State |
|---|---|---|---|
| P1 | The stub is a valid DOS program at the front of the file; "At location 0x3c, the stub has the file offset to the PE signature." The width of that field is **not stated**; `pkgtrust` takes 4 bytes (a DWORD, the width of the other file offsets). The "MZ" magic is **not mentioned on the page** | MS-DOS Stub | read; width and `MZ` **unverified** (`dos.magic`, `dos.lfanew` rows say so) |
| P2 | Signature: 4 bytes `P`, `E`, `\0`, `\0` at the file offset found at 0x3C. The Overview says the PE header is aligned on an 8-byte boundary; no alignment rule for the signature offset is stated | Signature (Image Only); Overview | read |
| P3 | COFF file header, 20 bytes: Machine 0 (2), NumberOfSections 2 (2), TimeDateStamp 4 (4), PointerToSymbolTable 8 (4), NumberOfSymbols 12 (4), SizeOfOptionalHeader 16 (2), Characteristics 18 (2). The two symbol fields "should be zero for an image" | COFF File Header (Object and Image) | read |
| P4 | "the Windows loader limits the number of sections to 96" | COFF File Header | read. The loader's limit is stated; whether a reader must refuse more is not |
| P5 | Machine values (hex): UNKNOWN 0x0 (any), I386 0x14c, AMD64 0x8664, ARM 0x1c0, ARMNT 0x1c4, ARM64 0xaa64, ARM64EC 0xA641, ARM64X 0xA64E, EBC 0xebc, IA64 0x200, LOONGARCH32 0x6232, LOONGARCH64 0x6264, RISCV32 0x5032, RISCV64 0x5064, RISCV128 0x5128, THUMB 0x1c2, plus the legacy Alpha, AM33, M32R, MIPS, PowerPC, SH and WCE entries (the page's table is the list; the crate stores the number and names only the ones a row needs). AXP64 and ALPHA64 share 0x284 | Machine Types | read |
| P6 | Characteristics bits: RELOCS_STRIPPED 0x1, EXECUTABLE_IMAGE 0x2, LARGE_ADDRESS_AWARE 0x20, 32BIT_MACHINE 0x100, DEBUG_STRIPPED 0x200, SYSTEM 0x1000, DLL 0x2000, and the deprecated or reserved ones (0x4, 0x8, 0x10 "must be 0", 0x40 reserved, 0x80, 0x8000, 0x400, 0x800, 0x4000) | Characteristics | read |
| P7 | Optional header Magic: 0x10b PE32, 0x20b PE32+ (the standard-fields table also lists 0x107 for a ROM image). The header has standard fields (offset 0, 28 bytes PE32 or 24 PE32+), Windows-specific fields (offset 28 or 24, 68 or 88 bytes), then the data directories (offset 96 or 112, variable). "SizeOfOptionalHeader ... must be used to validate" a data-directory probe; "NumberOfRvaAndSizes ... should also be used" | Optional Header (Image Only) | read |
| P8 | Standard fields (offset, size): Magic 0 (2), MajorLinkerVersion 2 (1), MinorLinkerVersion 3 (1), SizeOfCode 4 (4), SizeOfInitializedData 8 (4), SizeOfUninitializedData 12 (4), AddressOfEntryPoint 16 (4), BaseOfCode 20 (4), BaseOfData 24 (4, PE32 only, "absent in PE32+") | Optional Header Standard Fields | read |
| P9 | Windows-specific fields, PE32 offset / PE32+ offset, size: ImageBase 28 / 24 (4 / 8), SectionAlignment 32 / 32 (4), FileAlignment 36 / 36 (4), versions 40 to 51 (2 each, six fields), Win32VersionValue 52 / 52 (4, "must be zero"), SizeOfImage 56 / 56 (4), SizeOfHeaders 60 / 60 (4), CheckSum 64 / 64 (4), Subsystem 68 / 68 (2), DllCharacteristics 70 / 70 (2), SizeOfStackReserve 72 / 72 (4 / 8), SizeOfStackCommit 76 / 80, SizeOfHeapReserve 80 / 88, SizeOfHeapCommit 84 / 96, LoaderFlags 88 / 104 (4, "must be zero"), NumberOfRvaAndSizes 92 / 108 (4). Cross-checks: PE32 28 + 68 = 96 and PE32+ 24 + 88 = 112 equal the data directory offsets in P7; `pkgtrust` uses 92 and 108 for NumberOfRvaAndSizes | Optional Header Windows-Specific Fields | read |
| P10 | Constraints stated: ImageBase "must be a multiple of 64 K"; FileAlignment "power of 2 between 512 and 64 K, inclusive", default 512; SectionAlignment "must be greater than or equal to FileAlignment", default the architecture's page size; if SectionAlignment is below the page size, FileAlignment must match it (and the section file offset must equal the RVA); SizeOfImage "must be a multiple of SectionAlignment"; SizeOfHeaders is the DOS stub, PE header and section headers "rounded up to a multiple of FileAlignment". **No maximum for NumberOfRvaAndSizes is stated** | the Windows-specific fields and Section Data | read |
| P11 | Subsystem values: UNKNOWN 0, NATIVE 1, WINDOWS_GUI 2, WINDOWS_CUI 3, OS2_CUI 5, POSIX_CUI 7, NATIVE_WINDOWS 8, WINDOWS_CE_GUI 9, **EFI_APPLICATION 10, EFI_BOOT_SERVICE_DRIVER 11, EFI_RUNTIME_DRIVER 12, EFI_ROM 13**, XBOX 14, WINDOWS_BOOT_APPLICATION 16. Values 4, 6 and 15 are not listed. The printed name of 11 has a stray space ("IMAGE_SUBSYSTEM_EFI_BOOT_ SERVICE_DRIVER") | Windows Subsystem | read |
| P12 | DllCharacteristics: 0x1, 0x2, 0x4, 0x8 "Reserved, must be zero"; HIGH_ENTROPY_VA 0x20, DYNAMIC_BASE 0x40, FORCE_INTEGRITY 0x80, NX_COMPAT 0x100, NO_ISOLATION 0x200, NO_SEH 0x400, NO_BIND 0x800, APPCONTAINER 0x1000, WDM_DRIVER 0x2000, GUARD_CF 0x4000, TERMINAL_SERVER_AWARE 0x8000. A DLL Characteristics (Extended) table exists; about 76 characters of it were not read | DLL Characteristics | read, one gap |
| P13 | Data directory entry = VirtualAddress (4) then Size (4), 8 bytes. The page **does not number** the entries; in row order they are Export, Import, Resource, Exception, **Certificate Table (index 4, derived)**, Base Relocation, Debug, Architecture, Global Ptr, TLS, Load Config, Bound Import, IAT, Delay Import, CLR Runtime Header, Reserved: sixteen. Offsets from the optional header: 96 + 8 i (PE32) and 112 + 8 i (PE32+), so the certificate entry is at 128 (PE32) and 144 (PE32+) (derived; confirmed by A10's "offset 132 / 148" for its Size field). "the number of directories is not fixed"; check NumberOfRvaAndSizes first | Optional Header Data Directories | read; index derived |
| P14 | The certificate entry's first field "which is normally an RVA, is a file pointer instead" (the entries "are not loaded into memory"): a **file offset** | Optional Header Data Directories | read |
| P15 | Section header, 40 bytes: Name 0 (8, UTF-8 null-padded, no terminator at 8 characters), VirtualSize 8, VirtualAddress 12, SizeOfRawData 16, PointerToRawData 20, PointerToRelocations 24, PointerToLinenumbers 28, NumberOfRelocations 32 (2), NumberOfLinenumbers 34 (2), Characteristics 36 (4). The table follows the optional header, its start computed from SizeOfOptionalHeader. In an image the last five fields before Characteristics are 0 | Section Table (Section Headers) | read |
| P16 | Image sections: VirtualAddresses "in ascending order and adjacent" and multiples of SectionAlignment; SizeOfRawData and PointerToRawData "must be a multiple of FileAlignment"; VirtualSize greater than SizeOfRawData means zero fill; SizeOfRawData may exceed VirtualSize; 0 when the section is uninitialised only; "Section data must appear in order of the RVA values" | Section Table; Section Data | read |
| P17 | Section flags relevant to a reader: CNT_CODE 0x20, CNT_INITIALIZED_DATA 0x40, CNT_UNINITIALIZED_DATA 0x80, MEM_DISCARDABLE 0x02000000, MEM_SHARED 0x10000000, MEM_EXECUTE 0x20000000, MEM_READ 0x40000000, MEM_WRITE 0x80000000. MEM_PURGEABLE and MEM_16BIT are printed with the **same value 0x00020000** | Section Flags | read |
| P18 | The certificate table "must be placed at the very end of an image file", "immediately preceding the debug section" (the page's words); entries are "contiguous, quadword-aligned"; zero padding between the original end of file and the table makes it 8-byte aligned | The Attribute Certificate Table (Image Only) | read; **the "debug section" sentence conflicts with Appendix A's "area past the last section ... debug information"** (C4) |
| P19 | WIN_CERTIFICATE entry: dwLength 0 (4), wRevision 4 (2), wCertificateType 6 (2), bCertificate 8 (variable). The page prints no C struct and refers to Wintrust.h | same | read |
| P20 | wRevision: 0x0100 WIN_CERT_REVISION_1_0 (legacy, only to verify legacy Authenticode signatures), 0x0200 WIN_CERT_REVISION_2_0 (current). wCertificateType: 0x0001 X509 (not supported), **0x0002 PKCS_SIGNED_DATA** (a PKCS #7 SignedData), 0x0003 reserved, 0x0004 TS_STACK_SIGNED (not supported). "The type supported by Authenticode is WIN_CERT_TYPE_PKCS_SIGNED_DATA." Any type is allowed "if dwLength is correct and wRevision and wCertificateType are unique" | same | read |
| P21 | Padding: "If the bCertificate content does not end on a quadword boundary, the entry is padded with zeros"; dwLength = offsetof(bCertificate) + array size, then `dwLength += (8 - (dwLength & 7)) & 7`; "The Certificate Table size ... includes the padding". So **dwLength counts the 8-byte header** here and the padding is inside dwLength | same | read; conflicts with A9 (C3) |
| P22 | Walk: the first entry is at the directory's file offset; advance by dwLength rounded up to 8 until the sum of the rounded lengths equals the directory Size; if they do not equal, "either the attribute certificate table or the Size field is corrupted". Example: offset 0x5000, size 0x1000, ends at 0x6000. `ImageEnumerateCertificates` is the API alternative | same | read; same as `pkgtrust` R209 |
| P23 | Appendix A, "Calculating Authenticode PE Image Hash": "All data in sections of the PE image that are specified in the section table are hashed in their entirety except for" three exclusions: (1) the CheckSum field of the optional header Windows-specific fields; (2) the Certificate Table field of the data directories and the certificate table with the certificates it points to; (3) "The area past the last section (defined by highest offset) is not hashed" (it "commonly contains debug information"; debug information inside a section cannot be removed without invalidating the signature). Ordering: "orders the sections that are specified in the section table by address range, then hashes the resulting sequence of bytes, passing over the exclusion ranges." No hash algorithm is named. A catalog file may carry the hash instead of an embedded signature. The agent's report lists no hashed header region and no treatment of gaps between sections | Appendix A (what is covered; process) | read through the agent's report, not verbatim by the author; **conflicts with A12** (C1) |
| P24 | Certificate Data paragraph: the image digest "must exclude certain fields ... such as the Checksum and Certificate Table entry in Optional Header Data Directories"; `ImageGetDigestStream` "remains consistent when certificates are added to or removed from" the file, and "other data from the PE image can be omitted" depending on its parameters | Certificate Data | read |
| P25 | Debug Directory (Image Only), re-read from the corpus (`msdocs:pe-format§debug-directory-image-only`) on 2026-12-20: an array of entries, each 28 bytes: Characteristics 0 (4, "Reserved, must be zero"), TimeDateStamp 4 (4), MajorVersion 8 (2), MinorVersion 10 (2), Type 12 (4), SizeOfData 16 (4, "not including the debug directory itself"), AddressOfRawData 20 (4, address when loaded, relative to the image base), PointerToRawData 24 (4, file pointer). The directory may be in a discardable `.debug` section, in any other section, or in none; AddressOfRawData "can be zero" when the data is not mapped. The page does not number the data directories: index 6 is derived from the row order, as index 4 is (P13) | Debug Directory (Image Only) | read; the index is derived |
| P26 | Debug Type: UNKNOWN 0, COFF 1, CODEVIEW 2, FPO 3, MISC 4, EXCEPTION 5, FIXUP 6, OMAP_TO_SRC 7, OMAP_FROM_SRC 8, BORLAND 9, RESERVED10 10, CLSID 11, REPRO 16, "Undefined" 17 (debug information embedded in the file at PointerToRawData), "Undefined" 19 (a crypto hash of the content of the symbol file used to build the image), EX_DLLCHARACTERISTICS 20. A REPRO entry means the build is deterministic, and the date/time stamp fields then hold hash-derived bits, not a real time. The page prints an `FPO_DATA` layout; this crate does not read it | Debug Type | read |

## Authenticode PE document: facts read

| # | Fact | Section | State |
|---|---|---|---|
| A1 | The signature is a PKCS #7 SignedData embedded at the location named by the Certificate Table entry of the optional header data directories; "Attribute Certificate" is not an X.509 attribute certificate ("an unfortunate name collision") | Overview; Extracting and Verifying PKCS #7 | read |
| A2 | The signature sits in a WIN_CERTIFICATE (declared in Wintrust.h): dwLength DWORD, wRevision WORD, wCertificateType WORD, bCertificate. wRevision 0x0100 legacy, 0x0200 current. wCertificateType is **0x0002** for Authenticode. bCertificate is the SignedData | Extracting and Verifying PKCS #7 | read |
| A3 | SignedData profile: version 1; digestAlgorithms exactly one element, equal to SignerInfo.digestAlgorithm; contentInfo.contentType SPC_INDIRECT_DATA_OBJID **1.3.6.1.4.1.311.2.1.4**; crls not used; one SignerInfo. This is what `signeddata` reads; pekit does not enforce it | Authenticode Profile of PKCS #7 SignedData | read; not pekit's |
| A4 | Digest algorithms named: SHA1 (1.3.14.3.2.26) and MD5 (1.2.840.113549.2.5, backward compatibility only). **SHA-256 is not named** (the document is from 2008). Signature algorithms RSA and DSA. Signed attributes contentType, messageDigest and SPC_SP_OPUS_INFO 1.3.6.1.4.1.311.2.1.12; timestamp is a PKCS #9 counter-signature 1.2.840.113549.1.9.6 in the unauthenticated attributes | SignerInfo; Authenticode Timestamp | read; not pekit's |
| A5 | SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo }; for a PE file `data.type` is SPC_PE_IMAGE_DATAOBJ **1.3.6.1.4.1.311.2.1.15** and `value` is SpcPeImageData; DigestInfo is { AlgorithmIdentifier, OCTET STRING digest }, and the digest is the image hash. The DigestInfo algorithm must equal SignerInfo's and SignedData's. SpcPeImageData has `flags` (includeResources, includeDebugInfo, includeImportAddressTable) which "is ignored when calculating the file hash for both signing and verification" and a SpcLink `file` (default a BMPSTRING "<<<Obsolete>>>"); a moniker carries a 16-byte-long SpcUuid with page hashes outside the document's scope | SpcIndirectDataContent; SpcPeImageData; SpcSerializedObject | read; pekit **does not decode** these (an owner row, D3, may extract the digest later). The document calls SpcUuid "10-byte" while printing 16 bytes `a6 b5 86 d5 b4 a1 24 66 ae 05 a2 17 da 8e 60 d6`; **document inconsistency, noted** |
| A6 | Hash procedure, steps 1 to 15. 3: hash the image header from its base to immediately before the CheckSum. 4: skip the 4-byte CheckSum. 5: hash from the end of CheckSum to immediately before the Certificate Table entry. 6: read the table's address and size from that entry. 7: skip the 8-byte entry, hash from its end to the end of the image header "including Section Table (headers)" | Calculating the PE Image Hash | read |
| A7 | 8: SUM_OF_BYTES_HASHED starts as **SizeOfHeaders**. 9: build a table of pointers to the section headers, **omitting any with SizeOfRawData zero**. 10: sort it ascending by **PointerToRawData**. 11 to 13: for each, hash SizeOfRawData bytes of the section and add SizeOfRawData to SUM_OF_BYTES_HASHED | same | read |
| A8 | 14: FILE_SIZE is the file system's size. If FILE_SIZE > SUM_OF_BYTES_HASHED there is extra data, "that must be added to the hash", beginning at offset SUM_OF_BYTES_HASHED, of length `FILE_SIZE - (size of Attribute Certificate Table + SUM_OF_BYTES_HASHED)`. The size of the table is the second ULONG of the Certificate Table entry, "32 bit: offset 132, 64 bit: offset 148". 15: finalise. The procedure is called "a simplified version" of `ImageGetDigestStream` that "calculates the correct hash value for almost all Authenticode-signed PE files"; offsets are from PE/COFF version 8.1 | same | read |
| A9 | "dwLength is set to the length of bCertificate" (compare P21: header included, padding included) | Extracting and Verifying PKCS #7 | read; **conflicts with P21** (C3) |
| A10 | Offsets 132 (32-bit) and 148 (64-bit) are the Size field of the Certificate Table entry, so the entry begins at 128 and 144 (`pkgtrust` and P13 agree) | same | read |
| A11 | The document's license notice grants a patent license "for the limited purpose of use in software tools to generate digital signatures and in EFI firmware to verify the signatures, each exclusively in Portable Executable and Common Object File Format images", and forbids reproduction and derivative works without permission. **Owner question** (D5): the text of either document must not be copied into this repository | License Agreement | read |
| A12 | Steps 8 to 14 together mean the hashed bytes are: header bytes minus the two exclusions, then each non-empty section's raw data in file-offset order, then the trailing bytes between the end of the last hashed section and the start of the certificate table. Where the table is the last thing in the file that is "File Size - table size - SUM_OF_BYTES_HASHED" bytes (derived) | same | derived |

## Conflicts between the two documents, and what they leave open

- **C1, data after the last section.** The 2008 document (A8) **hashes** the extra data between the last section and the
  certificate table; the 2026 page's Appendix A (P23) says "the area past the last section ... is not hashed". Both agree
  when no such data exists, which is the common case for a linker-written image. They disagree for an image with data
  appended before the table (debug directory data placed after the last section, an overlay). The page reads as the newer
  and "latest" source (the 2008 header points to it), but `ImageGetDigestStream`'s behaviour decides what Windows does,
  and neither document states it. **Unverified. Decision deferred to M3 (`digest.trailing`)**: the crate will provide the
  digest as hashed ranges, each labelled, and a caller-visible flag; the choice is settled against signed files and a
  Windows verdict, not by picking one sentence.
- **C2, the header.** A6/A7 hash the headers up to SizeOfHeaders (minus the two exclusions) and start the section count
  at SizeOfHeaders; P23 does not list the headers at all ("data in sections ... specified in the section table"). Read as
  an incomplete sentence on the page, the 2008 procedure is the one that names the header; **unverified**.
- **C3, what dwLength counts.** The page (P21) says dwLength includes the 8-byte header and the zero padding; the 2008
  document (A9) says it is "the length of bCertificate". The walk (P22) only works if dwLength includes the header, since it
  advances by dwLength from the entry start, and `pkgtrust` reads it that way. **The crate follows the page and says so;
  the 2008 sentence is read as loose wording.** Padding bytes inside `dwLength` are part of the blob a caller gets;
  stripping them is not pekit's job (a DER SignedData is self-delimiting).
- **C4, where the table sits.** P18 says the certificate table is at the very end and "immediately preceding the debug
  section"; Appendix A places debug information after the last section. A file whose table is not last is valid to this
  crate's reader (hashed ranges are computed from the directory entry, not from the end of the file); A8's length formula
  assumes the table is last and breaks otherwise. **Unverified which layout Windows writes**; the crate refuses a table that
  overlaps the headers or a section's raw data and measures the rest.
- **C5, digest algorithm.** The 2008 document names SHA1 and MD5; modern signatures use SHA-256, which neither document
  names. The algorithm lives inside the SpcIndirectDataContent that `signeddata` parses, so pekit takes it as a
  caller-supplied digest function and names no algorithm.

## Not found

- The UEFI specification (what a conforming `.efi` application must look like; how firmware reads the PE signature): found
  later, see "Re-checked against the corpus (2026-12-19)".
- Any document of the PE *checksum* algorithm (how CheckSum is computed). The page says only where it is and when it is
  checked at load; the crate reads the field and never computes it.
- A published test vector for the Authenticode hash. No Authenticode or PE vector exists in the corpus; every test image
  is hand-built from P1 to P22, or a real signed file measured later.
- The WIN_CERTIFICATE C structure (it is in `Wintrust.h`, not read).
- Page hashes (`SpcSerializedObject.serializedData`): "outside the scope" of the 2008 document, so the page-hash
  signature variant is a non-goal.

## Unverified (carry into the rows)

- The width of the `e_lfanew` field and the `MZ` magic (P1).
- The index 4 and the name `IMAGE_DIRECTORY_ENTRY_SECURITY` (P13; the page has no index column and does not use the
  `winnt.h` name).
- C1 to C4.
- That the page's Appendix A and text were read by the sub-agent without loss (one 76-character gap in an unrelated
  table); the author of this file did not read the page directly.
- Trademark and patent status of the name (`PLAN.md` checked the name, not trademarks); A11's patent license is
  limited to signing tools and EFI firmware verification.

## Hostile-input caps a PE reader needs

The documents state few limits; the rest are this crate's, each named in `ROADMAP.md` (`hostile.*` rows) and owner-tunable.

| Input | Stated by the documents | Crate cap or rule |
|---|---|---|
| File size | none (PE32+ image "limited to 2 gigabytes" is the image size, P7) | Offsets and sizes are `u32` fields: arithmetic in `u64`, every range checked against the buffer length before use |
| `e_lfanew` | none (a 4-byte value is assumed, P1) | Must leave room for the 4-byte signature, the 20-byte file header and `SizeOfOptionalHeader` inside the buffer |
| NumberOfSections | loader limit 96 (P4) | Refuse above a cap (default 96, named constant); section table must lie inside the buffer; no allocation sized by the field before that check |
| SizeOfOptionalHeader | "must be used to validate" (P7) | Must cover the 96 or 112 fixed bytes; directories count is `min(NumberOfRvaAndSizes, (SizeOfOptionalHeader - fixed) / 8)` and at most 16 are named |
| NumberOfRvaAndSizes | none (P10) | Never trusted beyond the optional header's own size |
| Section raw data | alignment and ordering rules (P16) | PointerToRawData + SizeOfRawData checked for overflow and against the buffer; overlapping raw ranges counted, and the digest refuses them rather than hash a byte twice or skip one |
| Certificate table | 8-byte entries, walk until the sums match (P21, P22) | `dwLength` below 8 is an error (it would loop); rounding done in `u64`; entry count and total length capped; a sum that overshoots Size is corrupt; the table must lie inside the buffer and outside the headers and section raw data |
| Digest | none | Streamed in bounded chunks to the caller's digest function; no buffer sized by a header field; the total hashed length is bounded by the buffer length |
| Strings (section names) | 8 bytes, no terminator (P15) | Fixed array; no allocation |

## Build notes (2026-12-04)

What the code reads, and the choices made where the documents are silent or conflict. Every image in the tests is
**derived** from P1 to P22 and A6 to A8; none is from a real file.

- Reader shape: `Image::parse` (headers, section table, certificate table, cross-checks), `Image::hash_ranges` and
  `Image::digest_update` (the digest as labelled ranges, streamed in chunks of at most `Limits::digest_chunk`).
- P1: `e_lfanew` is read as 4 bytes; `MZ` is **not** required (the page never states the magic). Unverified.
- P10: the sub-rule "if SectionAlignment is below the page size, FileAlignment must equal it" is not enforced (the page
  names 4 K for x86 and MIPS and 8 K for Itanium only under "Other Contents of the File", and no number for ARM64, x64 or
  the rest; found 2026-12-19). FileAlignment must be a power of two in 512 to 65,536 and SectionAlignment
  at least FileAlignment; the other P10 rules are reported as violations, not errors.
- Sections with SizeOfRawData zero are skipped by the digest and read no file bytes; their pointer is not checked.
- C6 (settled by measurement, see "Real signed binaries"): A8 step 14's SUM_OF_BYTES_HASHED arithmetic does not reproduce real
  signatures when there are bytes between the headers and the first section or between sections. The crate hashes those
  gaps (`RangeKind::Gap`) and starts the trailing bytes at the end of the last section.
- C1 (settled by measurement): trailing bytes are hashed (the 2008 document), excluding only the certificate table;
  `Trailing::Skip` follows the page's Appendix A and is kept as an option.
- C2: the header region is hashed up to SizeOfHeaders, minus the CheckSum field and the certificate directory entry.
- C3: dwLength is taken to include the 8-byte header and the padding (the page); the blob handed out includes the padding.
- C4: a certificate table that is not last in the file is accepted; the digest excludes only the table's own bytes.
- Alignment (changed 2026-12-04): every P10 rule is a reported `Violation`, not an error; see "Real signed binaries".
- Caps (this crate's, owner D6): 96 sections; 4,096 certificate entries; 64 MiB certificate table; 64 KiB digest chunks.
- Overlap rule (this crate's, neither document states it; changed 2026-12-13): a section raw range that overlaps the
  headers or another section is a reported `Violation` and each byte is hashed once; a certificate table that overlaps
  the headers or a section's raw data makes `Image::parse` fail. See "Signed files outside the Windows directories".

## Real signed binaries (2026-12-04)

The owner pointed at the signed files already on the development machine. A gated test (`PEKIT_REAL_DIR`, files read
read-only, nothing copied or stored) reads every PE file of a directory, finds the signed digest inside the PKCS #7 blob
with a test-only BER reader, hashes the streamed ranges with test-only SHA-1 and SHA-256, and compares. The hash code is in
the test file only; the crate holds no algorithm. Windows itself reported `crypt32.dll` and `msvbvm60.dll` as validly
signed (`Get-AuthenticodeSignature`).

| Directory | Signed files checked | Reproduced | Not PE | Unsigned |
|---|---|---|---|---|
| `C:\Windows\System32` | 1,164 | all | 0 | 3,434 (catalog-signed or unsigned) |
| `C:\Windows\SysWOW64` | 717 | all | 6 (16-bit `NE`, correctly refused) | 2,160 |
| `C:\Windows\System32\drivers` | 307 | all | 0 | 174 |
| `C:\Windows\Boot\EFI` | 20 | all | 0 | 0 |

Every digest was SHA-1 or SHA-256; no other algorithm occurred. `ntoskrnl.exe` has no embedded table here (catalog-signed),
so it is not among them; `crypt32.dll` is, and the run is asserted to include it by name.

What the real files settled:

- **C1: trailing data is hashed.** Four files reproduce their digest only when the bytes between the last section and the
  certificate table are hashed: `wpbbin.exe`, `WPBTBin.exe`, `WPBTBin_PreventBitlocker.exe` and `msvbvm60.dll`; none
  reproduces only without. The 2008 document is right and the page's Appendix A exclusion 3 is not, for these files.
- **C6: gaps are hashed.** `msvbvm60.dll` has FileAlignment 0x1000, SizeOfHeaders 0x400 and its first section at 0x1000,
  so 0xC00 bytes lie between the headers and the first section, and 0x600 bytes between the last section and the table.
  A digest that skipped the gap, or used the literal `SUM_OF_BYTES_HASHED` arithmetic, failed to match; hashing every byte
  except the CheckSum field, the 8-byte certificate directory entry and the certificate table matched. For files with no
  gaps all variants agree.
- **C2 and C3.** The header region is hashed up to SizeOfHeaders, and the walk that treats dwLength as including the header
  and padding opened every table in 2,208 files (the blob taken at offset 8 gave a parseable SignedData).
- **P1.** `e_lfanew` as a 4-byte value and the `PE\0\0` signature gate read every PE file, and every one began with `MZ`.
  The width is confirmed by observation, not by the page.
- **P10 over-strictness.** `BrUsbSib.sys` and `CH341SER.SYS` are signed drivers with FileAlignment = SectionAlignment = 0x80.
  A hard refusal of FileAlignment below 512 was wrong; alignment rules are now violations.
- **P11.** `.efi` files can carry subsystem 16 (Windows boot application): `bootmgr.efi`, `memtest.efi`, `winload.efi`,
  `winresume.efi`, `SecConfig.efi`. `bootmgfw.efi`, `bootmgfw_EX.efi` and `SecureBootRecovery.efi` are subsystem 10.
- **Not measured:** C4 (every table checked was last in the file), SHA-384 and SHA-512 digests, dual-signed files (nested
  signatures), page-hash signatures, and PE32 files signed with SHA-1 only on other machines.

## A boot binary from a Windows Server 2025 ESP (2026-12-05)

Source: the EFI system partition (GPT partition 0, FAT) of the Windows Server 2025 evaluation image, build 26100.1742,
opened read-only through positioned reads (`vhdkit`, then `fatkit` over the partition window; nothing mounted or written).
The extractor was a scratch program outside every repository; the extracted files were never copied into one.
`EFI\Microsoft\Boot\bootmgfw.efi` and `EFI\BOOT\BOOTX64.EFI` are both 2,759,624 bytes and byte-identical. Both read as AMD64,
subsystem EFI application (10), 6 sections, with a PKCS #7 certificate entry. The gated digest test (`PEKIT_REAL_DIR`) found
the signed digest in the blob and reproduced it with a test-only SHA-256 under both trailing-data policies (checked 2,
both policies 2, refused 0). Nothing here changed a row or a decision; it confirms `efi.real-image` and `digest.*` on the
file a firmware loads first. Comparing the digests needed only a BER/DER walk to the `SpcIndirectDataContent` digest, which
the test does with a few lines of its own; verifying the signature would need a PKCS #7 parser (`signeddata`, D3).

## Signed files outside the Windows directories (2026-12-13)

`pekit digest` was run read-only over 55,050 PE files found by extension in `C:\Windows\Boot`, both `Program Files`,
`DriverStore\FileRepository`, `WinSxS` and the rest of `C:\Windows` (hard links counted once). 33,163 had a certificate
directory entry. A separate Python `hashlib` pass over the signed files was the cross-check.

- 33,147 matched. One mismatch, a Valve SHA-1 file that `Get-AuthenticodeSignature` also reports as `HashMismatch`.
- Overlapping sections: 7 signed files that Windows accepts (6 `Valid`, 1 `UnknownError`) were refused by the overlap rule of
  the time: 5 UPX-packed files whose `UPX1` raw data starts inside `SizeOfHeaders`, and 2 NSIS uninstallers whose `.reloc`
  raw range lies inside `.rsrc`. All 7 signed digests reproduce when each byte is hashed once, which is now the rule.
- 7 files that Windows reports `NotSigned` carry a stale or zeroed certificate directory entry; `Image::parse` refuses
  them (6 past the end of the file, 1 with an entry length below 8). Open.
- Algorithms of the primary signature: 31,317 SHA-256, 1,831 SHA-1, 1 MD5 (an Office file that also has a nested SHA-256
  signature). No SHA-384 or SHA-512 image digest anywhere, nested signatures included, so those stay unmeasured.
- About 7,400 files carry nested signatures (inside the first blob, not as further table entries). Their digests matched in
  the Python check; the CLI compares only the primary one.
- Machines, all matching: ARM64 365, ARMNT 42, IA64 2 (0x200).
- C4: every signed file with a walkable table has it ending at the end of the file. That shows what signers write, not what
  Windows accepts elsewhere, so C4 stays unverified.
- Re-checked with the hardened blob walk: 6,329 of the matched files (all 409 non-x86 ones and a random sample), all match with
  no warning.

## Re-checked against the corpus (2026-12-19)

A read-only check of the facts above against `msdocs:pe-format` (page version `ms.date` 2026-09-10, the same one recorded
above), `msdocs:authenticode-pe` (the 2008 document, same sha256 prefix `8f918de1`) and `uefi:uefi-2.11`. Refs are the
corpus's own; paraphrase only.

- No wrong offset, size, value or section name in P3 to P12 or P15 to P17, and A1 to A12 match the 2008 text.
- P13: the page's Data Directories table prints the offsets (Certificate Table at 128 for PE32 and 144 for PE32+, Export at
  96 and 112, the last entry at 216 and 232); only the index 4 is still derived from the table's row order. UEFI §32.2.2
  (`uefi:uefi-2.11§32.2.2`) calls the certificate list the fifth data directory entry, which settles index 4.
- P18: the "very end of the image file" sentence is under "Other Contents of the File", not under the attribute certificate
  table, and gives as its reason that the loader does not map these into memory.
- P10, P15, P16: FileAlignment is "should be" a power of two in 512 to 64 K, and the raw-data size, pointer and line-number
  fields of an uninitialised section are "should be zero", not "must". That fits reporting alignment as violations.
- P5: every Machine value is printed, including IA64 0x200, ARM64EC 0xA641, ARM64X 0xA64E and the MIPS, Alpha, Power PC and
  M32R values; `machine_name` names IA64 and ARM64EC already.
- P11: subsystem values 10 to 13 and 16 are confirmed (EFI_APPLICATION, EFI_BOOT_SERVICE_DRIVER, EFI_RUNTIME_DRIVER,
  EFI_ROM, Windows boot application), which matches the measured `.efi` files with subsystem 16.
- P23 (Appendix A) is confirmed as recorded. It says nothing about the headers (C2), the bytes between sections (C6) or
  overlapping sections, so C1, C2 and C6 stay settled by measurement only.
- C3: the page says dwLength is the length of the finished WIN_CERTIFICATE including padding, and UEFI
  (`uefi:uefi-2.11§32.2.4.1`) says it includes the header; only the 2008 "length of bCertificate" wording disagrees.

UEFI 2.11 on images and signatures (what it says, and that it says no more):

- §2.1.1 (`uefi:uefi-2.11§2.1.1`): subsystem constants 10, 11 and 12 only (not 13 or 16). Machine constants: IA32 0x14c, IA64
  0x200, EBC 0xEBC, x64 0x8664, ARMTHUMB_MIXED 0x1C2, AARCH64 0xAA64, RISC-V 32/64/128 0x5032/0x5064/0x5128, LoongArch
  32/64 0x6232/0x6264. ARM 0x1c0, ARMNT 0x1c4, ARM64EC and ARM64X are not UEFI machine types. A platform supports its
  native type and EBC. It describes "a modified header signature" for UEFI images, which the measured `.efi` files do not
  carry (they have `MZ` and `PE\0\0`), so this crate does not rely on that sentence. It says nothing about section
  alignment, relocation types, required PE field values or the checksum.
- §32.2.2: signatures are embedded; the certificate list is "normally" at the end of the file, which agrees with every
  measured file but does not settle C4. §32.2.3 defers entirely to the Authenticode document's image hash (the 2008 steps),
  so it does not settle C1 or C6 either. §32.2.4.1: the same WIN_CERTIFICATE layout, current revision 0x0200, type 2
  PKCS #7 as in the Authenticode document, plus UEFI types 0x0EF0 and 0x0EF1 and "zero or more" entries.
- §32.4.1.1: signature-database image hash types SHA-1, SHA-224, SHA-256, SHA-384 (48 bytes), SHA-512 (64 bytes) and SM3, so
  firmware can match SHA-384 and SHA-512 image hashes; none occurs in the measured Windows files. §32.5.3.3: several
  signatures may be present and one match in `db` is enough, so a table walk must not stop at the first entry.
- Digest algorithm OIDs: SHA-256, SHA-384 and SHA-512 are 2.16.840.1.101.3.4.2.1, .2 and .3 (RFC 5754 §2.2 to §2.4), SHA-1
  is 1.3.14.3.2.26 and MD5 is 1.2.840.113549.2.5 (the Authenticode document; RFC 3279 §2.2.1 for MD5), and
  SPC_INDIRECT_DATA_OBJID is 1.3.6.1.4.1.311.2.1.4 (the Authenticode document); the CLI's constants match.
- Still unavailable from any corpus: the nested-signature attribute OID and layout (the 2008 document allows one SignerInfo
  and one unauthenticated attribute, the timestamp), the checksum algorithm, `ImageGetDigestStream`, and what Windows or
  firmware accepts beyond the specifications.

## Nested signatures and MD5 (2026-12-19)

What the corpus gave and what it did not:

- **SignerInfo layout**: RFC 5652 section 5.3 (read through `rfc_read`): `SignerInfo` is version, sid, digestAlgorithm,
  `[0]` signedAttrs optional, signatureAlgorithm, signature, `[1]` unsignedAttrs optional; an `Attribute` is `SEQUENCE
  { attrType OID, attrValues SET OF }`. The walk uses exactly that: the last `SET` of the `SignedData` after
  `encapContentInfo` is `signerInfos`, the first `SignerInfo`'s `[1]` holds the attributes.
- **The nested-signature attribute OID, 1.3.6.1.4.1.311.2.4.1**: **not found in any corpus tool.** `msdocs_search` and
  `openspecs_search` for `szOID_NESTED_SIGNATURE` and the OID returned nothing; the Authenticode PE document (A4) names only
  the PKCS #9 counter-signature 1.2.840.113549.1.9.6 as an unsigned attribute. The value is therefore **measured on real
  files**, not sourced: a scratch scan of `C:\Windows\System32` found the unsigned attribute 1.3.6.1.4.1.311.2.4.1 in 794
  files (751 under a SHA-256 primary, 43 under SHA-1), beside 1.2.840.113549.1.9.6 (counter-signatures, 141 files) and
  1.3.6.1.4.1.311.3.3.1 (1,026 files, the RFC 3161 timestamp kind, not read). In `EEINTL.DLL` (Office, MD5 primary) the
  attribute's one value is a `ContentInfo` whose content type is 1.2.840.113549.1.7.2 (`signedData`), and it reproduces
  like a primary signature.
- **MD5**: OID 1.2.840.113549.2.5 from A4. The algorithm is original code from RFC 1321 section 3.4 (read through `rfc_read`);
  the test suite is RFC 1321 appendix A.5 and a few lengths around the padding boundary were checked once against Python
  `hashlib`.

Measurement with the release binary, `pekit digest --json` on 3,000 files (the cap of the run, de-duplicated by size and
first bytes of the blob) found by walking `C:\Windows\System32`, `SysWOW64`, `System32\drivers`, the Office `root` and
`WinSxS`, every one carrying at least one nested signature: 3,000 matched (exit 0). Primary algorithms: 2,818 SHA-256, 181
SHA-1, 1 MD5. 3,438 nested signatures, all level 1, all SHA-256, all matched. No level 2 nested signature occurred, so
that path is tested on synthetic blobs only.

## Signing time and counter-signatures (2026-12-19)

What the corpus gave (`primarysource rfc`, RFC 5652 from the local mirror) and what it did not:

- **Signing time**: RFC 5652 section 11.3 (and the ASN.1 module, section 12.1): `id-signingTime` is 1.2.840.113549.1.9.5; the
  value is a `Time` (UTCTime or GeneralizedTime), the attribute MUST be a **signed** attribute and MUST NOT be unsigned; UTCTime
  carries seconds and `Z`, and YY of 50 or more means 19YY. `pekit` therefore reads it only from the first `SignerInfo`'s
  `[0]` signed attributes, and shows a value that is not a well-formed time as absent. The section also says no requirement
  is imposed on the correctness of the time: it is the signer's claim.
- **Counter-signature**: RFC 5652 section 11.4: `id-countersignature` is 1.2.840.113549.1.9.6 (the same OID as A4); an unsigned
  attribute whose values are `SignerInfo`s, one or more per attribute, and it may itself carry counter-signatures. `pekit`
  counts the values (at most 64 per attribute, the walker's child cap) and reads the signing time inside the **first**
  counter-signature's own `SignerInfo` only, one level, no deeper. That is the timestamp for an Authenticode PKCS #9
  counter-signature (A4).
- **1.3.6.1.4.1.311.3.3.1** (the Microsoft RFC 3161 timestamp attribute): **not in the corpus, unverified.** Only the presence
  of an unsigned attribute with that OID is reported (`ms_timestamp_attribute`); its value is never read, so no
  RFC 3161 time is shown. The meaning rests on the 2026-12-19 measurement above (1,026 files carried it) and on common
  knowledge, not on a source.
- The primarysource `oid` tool does not hold 1.2.840.113549.1.9.5 (`oid read` answers "unknown oid"); the RFC text is the source.

`pekit digest` reports these per PKCS #7 entry (`signer_times` in JSON, one `informational, not verified` line in text). They
never enter `result` or the exit code, and the signature is still not verified.

Measurement with the release binary on the first 600 signed files found by walking `C:\Windows\System32` (a cap of the run,
not a sample; 1,808 unsigned files met on the way): all 600 matched. **0** had a signing-time signed attribute on the first
`SignerInfo` (Microsoft's own files carry their time in the timestamp, not there), **86** had a counter-signature attribute
(PKCS #9, all 86 with a readable counter-signature time), **514** had the Microsoft timestamp attribute. The signing-time
path is therefore tested on synthetic blobs only (`ber::tests`, `cli::signing_time_and_counter_signatures_...`); no real file
with that attribute has been measured.

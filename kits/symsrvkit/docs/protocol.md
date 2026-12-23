# The symbol-store protocol, as researched

Researched 2026-12-20. Every statement carries one of three tags, and nothing untagged is a claim:

- **[C]** confirmed in a document `primarysource` serves, cited by ref (`msdocs:`, `RFC`).
- **[M]** measured on real files, recorded in `sources.md`
- **[W]** read on a Microsoft Learn page through the web fetch tool, not through `primarysource`: lower grade, cited by URL
  and `updated_at` (see `sources.md`).
- **[U]** `unconfirmed (from memory)`. It may be right; no row may be marked `[ok]` on it until a source is read
  or a measurement against a real server is recorded in `sources.md`.

**Headline finding, corrected the same day.** The first pass of this file (searches at the start of 2026-12-20) found no
symbol-store page in `primarysource` and tagged the layout **[U]**. A review later that day found that `msdocs` now serves
`symbol-storage-format`, `symbol-store-folder-tree`, `http-symbol-stores`, `symbol-path`, `microsoft-public-symbols`,
`microsoft-symbol-server-license-terms` and others (imported by the `ps-symbols` session; each was re-read on 2026-12-20
for the rows promoted below). Rows marked **[C]** with `msdocs:symbol-*` refs come from those pages. What is still
**[U]**: the id text for a PDB (GUID order and case), the `_` compressed-file naming, `pingme.txt`, the redirect and
user-agent behaviour of the public server, RSDS layout, and portable PDBs. `openspecs` holds no `[MS-CAB]`.

## 1. Request layout

| # | Statement | Tag |
|---|---|---|
| 1 | A symbol store is a folder tree `<file name>/<id>/<file>`: a folder per file name, a folder per version under it, and the file (or a pointer) inside. The HTTP form is the same path. | [C] `msdocs:symbol-storage-format`, `msdocs:symbol-store-folder-tree` (updated_at 2025-07-18). That the file name is repeated as the last URL component is implied by the example paths, not stated as a rule. |
| 2 | The public server is `https://msdl.microsoft.com/download/symbols`; a client path is `srv*<cache>*<url>`; `srv*<url>` alone is uncached; `cache*<dir>;srv*<url>` caches to a named directory. The public server supports TLS 1.2 or later for https. | [C] `msdocs:microsoft-public-symbols` (updated_at 2025-11-07), `msdocs:symbol-path` |
| 3 | An HTTP symbol store is read-only, is served as static files with MIME type `application/octet-stream`, and cannot be a downstream store in a chain. | [W] `http-symbol-stores` (2025-07-18) |
| 4 | Microsoft ships a caching proxy for self-hosted stores (SymProxy, an IIS ISAPI filter) that fetches from "preconfigured upstream symbol stores" and caches locally. This is prior art, not Microsoft's policy on the public server. | [W] `http-symbol-stores` |
| 5 | Client-side local search order for a directory `C:\Dir1`: `C:\Dir1\symbols\dll`, then `C:\Dir1\dll`, then `C:\Dir1`. symsrvkit does not implement this order; it is recorded to keep the store layout from being confused with it. | [W] `symbol-path` |

## 2. Ids

| # | Statement | Tag |
|---|---|---|
| 6 | PDB id = the PDB's GUID as 32 hex digits, uppercase, no dashes, followed by the age in hex with no padding. The age is the image debug directory's, which in a PDB is the DBI header age, not the information stream age. | [M] 27 public Windows PDBs, 2026-12-21 (`sources.md`); padding of ages above 9 and server case rules not measured |
| 7 | The 16 stored GUID bytes are written as a `u32` and two `u16`, little-endian, then eight bytes in order. | [M] folder names of 27 public Windows PDBs matched, 2026-12-21 (`sources.md`) |
| 8 | PE image id = `TimeDateStamp` as 8 hex digits followed by `SizeOfImage` in hex, unpadded. The documented example folders are lowercase (`37cdb03962040`, `37a8f40e2`: stamp `37a8f40e`, size `2`), so unpadded size is shown; the case a client sends and the server accepts is not stated. | [C] shape from `msdocs:symbol-storage-format` examples; padding and case rules [U] |
| 9 | `TimeDateStamp` is a field of the COFF file header and `SizeOfImage` of the optional-header Windows-specific fields. | [C] `msdocs:pe-format§coff-file-header-object-and-image`, `§optional-header-windows-specific-fields-image-only` |
| 10 | A reproducible-build image (debug type 16) fills date/time fields with a hash of the content, so the stamp is not a time. The id is still formed from the header fields as stored. | [C] `msdocs:pe-format§debug-type` |

**symsrvkit policy:** accept an id in any case, normalise to one canonical form on the way in, and compare case-insensitively
on the store (a Windows file system is case-insensitive; Linux is not). The canonical form is a decision recorded as
`proto.id-canonical` in `ROADMAP.md`; it must be measured against the public server before the upstream rows go `[ok]`.

## 3. Compressed variants, pointer files, administration files

| # | Statement | Tag |
|---|---|---|
| 11 | A store may hold `file.pd_`, `file.dl_`, `file.ex_`, `file.sy_` (the last character of the extension replaced by `_`) instead of the file; a client asks for the real name first and the `_` name second. | [U] |
| 12 | The `_` file is a Microsoft Cabinet containing the one original file. | [U] |
| 13 | The cabinet container is the 1997 "Microsoft Cabinet Format" chapter; there is no current `[MS-CAB]` document, and the `[MS-OXPROTLP]` listing calls it archived. MSZIP is `[MS-MCI]`. The workspace reader is `cabread` (`members`, `member`, `MAX_MEMBER_SIZE`), which cites those pages itself. | [C] `openspecs` search 2026-12-20 finds `[MS-OXPROTLP]` and `[MS-MERX]` mentions only; `cabread/docs/sources.md` |
| 14 | `file.ptr` is a text file in the version folder holding the path of the real file (the example is a UNC path); with no file of the name present, the debugger looks for the file at that path. `refs.ptr` lists the transactions that added the entry and is used only by SymStore, never by the debugger. | [C] `msdocs:symbol-storage-format` |
| 15 | `index2.txt` in the store root marks a two-tier layout: the first two letters of the file name are an intermediate folder (`nt/ntdll.dll/...`); the file's content is of no importance. A folder `000Admin` in the root is required by `convertstore.exe` for locking. `server.txt` and `history.txt` in `000Admin` and `pingme.txt` at the root are not confirmed by what was read. | [C] `msdocs:symbol-store-folder-tree`; `msdocs:symstore-transactions` lists the `000admin` files (not re-read here); `pingme.txt` [U] |

**symsrvkit policy:** a `.ptr` is never followed. It is read, validated as text of at most 1 KiB, and either mapped to a
store-relative path under an allow-list or refused. Following a pointer to a UNC path or a URL is an SSRF and a
credential-leak vector (NTLM to an attacker's share) and is a non-goal.

## 4. HTTP behaviour a client expects

The HTTP rows are **[C]** from the RFCs; which of them Microsoft's server actually exhibits is **[U]** until measured.

| # | Statement | Tag |
|---|---|---|
| 16 | `HEAD` is `GET` without content: the server MUST NOT send content and SHOULD send the same header fields, and MAY omit fields only known while generating content. | [C] RFC 9110 §9.3.2 |
| 17 | A server that supports ranges may ignore a `Range` header field; a 206 carries `Content-Range`. symsrvkit serves single byte ranges from a file it holds and ignores `Range` otherwise. | [C] RFC 9110 §14.2, §15.3.7 (206, confirmed by review 2026-12-20); `Content-Range` is defined in §14.4 |
| 18 | `404` says the origin found no current representation; it carries no promise of permanence. symsrvkit's negative cache is its own TTL, not a claim about the origin. | [C] RFC 9110 §15.5.5 |
| 19 | Redirection is a 3xx with `Location`; 302 is "Found". A 404 is heuristically cacheable; heuristic freshness is a cache's own choice. | [C] RFC 9110 §15.4; RFC 9111 §4.2.2 |
| 20 | The public server answers a `GET` for a file it has with 302 to a storage host; the host differs between files (`vsblobprodscussu5shard<N>.blob.core.windows.net`). | [M] 2026-12-21, `sources.md` |
| 21 | Clients send `Microsoft-Symbol-Server/10.0.0.0` as `User-Agent`. | [U] (the task brief states it; no source read) |
| 22 | The public server is not meant to be browsed in a web browser. | [U] |

**symsrvkit policy:** upstream requests send `symsrvkit/<version>`, never a browser string; the server answered it (row 21 is
still unconfirmed as to what it expects). A redirect from the upstream is followed only to a host on the allow-list (an
exact name, or one with one `#` per digit in the first label; scheme `https`; at most 3 hops; no credentials
forwarded). The default list is the one measured storage host pattern, and `--redirect-host` adds to it.

## 5. Integrity: what a returned file must satisfy

| # | Statement | Tag |
|---|---|---|
| 23 | A PE debug directory entry is `Characteristics`, `TimeDateStamp`, `MajorVersion`, `MinorVersion`, `Type`, `SizeOfData`, `AddressOfRawData`, `PointerToRawData` (28 bytes). | [C] `msdocs:pe-format§debug-directory-image-only` |
| 24 | `Type` 2 is CodeView; 16 is reproducibility; 17 embedded portable PDB; 19 symbol-file hash. | [C] `msdocs:pe-format§debug-type` |
| 25 | The CodeView record for a PDB 7.0 binding is `RSDS`, a 16-byte GUID, a 4-byte age and a NUL-terminated PDB path. | [U] (the RSDS layout is not in `msdocs`; `pdb-rs` pages search returned no hit) |
| 26 | A PDB is an MSF; the Big MSF magic is the 32 bytes `Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0`; the header then holds `page_size` (a power of 2 from 512 to 65536), `active_fpm`, `num_pages`, `stream_dir_size`. | [C] `msdocs:pdb-msf§msf-file-header` (non-authoritative collection; the same page warns its worked example disagrees with its structure on `big_stream_pages_map`: 0x34, not 0x3C) |
| 27 | The PDB Information Stream is fixed stream 1; its header is `version`, `signature`, `age`, then `unique_guid` for version `PDBImpvVC70` (20000404) and later. That is the binding key. | [C] `msdocs:pdb-pdbi_stream§pdb-information-stream-fixed-stream-1` (non-authoritative collection) |
| 28 | The DBI stream's `age` should equal the PDBI `age`; a tool reads the PDBI value if they differ. | [C] `msdocs:pdb-dbi_stream§age` (search snippet, non-authoritative) For the lookup id symsrvkit uses the DBI age instead (row 6, measured), since public PDBs have the information stream age ahead of the image's. |
| 29 | A portable PDB (managed code) is a different container with its own id and is out of the first release. | [U] |

**symsrvkit policy:** a file is served as `verified` only if (a) its first 32 bytes are the MSF magic and (b) the PDBI
binding key equals the requested GUID and age. A file failing (b) is **not** served and **not** cached under that key;
it is quarantined under `cache/.rejected/` with the reason, because a poisoned or mislabelled upstream response must not
become a trusted local answer. Reading the PDBI needs the MSF stream directory, so `pdb.read_binding_key` is a real MSF
reader (page map, stream directory, stream 1) with bounds checks on every count, and not a magic check alone.

## 6. Client integration

| Client | Configuration | Tag |
|---|---|---|
| WinDbg and the Windows debuggers | `_NT_SYMBOL_PATH` = `srv*<local cache>*http://127.0.0.1:<port>`; symsrvkit must answer as a plain HTTP symbol store (rows 1, 3, 11). | [W] syntax; [U] that a loopback `http` URL is accepted without TLS |
| Ghidra | an HTTP server URL marked trusted with a `!` prefix (`!http://127.0.0.1:<port>`) in Ghidra's symbol search path, or a local download directory in the one-tier `<name>/<id>/<name>` layout. Ghidra probes `HEAD /` or `HEAD /pingme.txt` (200 needed), then uses `HEAD` and `GET`; `000admin` is never read. | [C] Ghidra 12.0.4 source, `docs/sources.md`; redirect handling [U] |

## 7. Terms of use

Read on 2026-12-20 from `msdocs:microsoft-symbol-server-license-terms` ("Microsoft Public Symbol Server - License Terms",
last updated June 2022 in the text, `updated_at` 2024-03-18) and `msdocs:microsoft-public-symbols`. Paraphrased, not quoted;
**this is a reading for planning, not legal advice, and the owner's decision is `own.terms`.**

- Using the server accepts the terms, including when it is reached through any tool or service.
- Section 1: the Symbol Items (symbols, binaries and executables the server provides) may be downloaded and copied in any
  number, **including deployment within the user's internal corporate network**, solely for performance, security or
  functional debugging and testing of the user's software as used with Microsoft software, or as Microsoft otherwise
  authorises.
- Section 5: the user may not share, publish, rent or lease the Symbol Items or provide them as stand-alone offerings for
  others to use; may not reverse engineer except as necessary for the debugging purpose in section 1 (or as otherwise
  authorised); may not remove Microsoft notices.
- Section 2: the server may collect data about the user and their use; opt-out is partial.
- `microsoft-public-symbols` says not to use the resources without authorisation, and that the public server supports TLS
  1.2 or later. It states no rate limit and no ban on caching: it recommends a local downstream store.

**Owner's answer, 2026-12-21 (`own.terms`): yes,** proxy `https://msdl.microsoft.com/download/symbols` for their own
local use on loopback.

**Consequences recorded for the design** (the owner decides): a loopback or internal cache for one's own debugging fits the
wording of section 1; a cache or mirror served to others, published, or offered as a service does not. symsrvkit therefore
binds loopback by default, has no public-mirror mode, and leaves the msdl upstream off unless the operator passes
`--upstream msdl`; a server with an upstream refuses a non-loopback bind.
The terms do not say whether reverse-engineering analysis of Microsoft binaries (the `hvworker` work) is "debugging and
testing of your software as used with Microsoft software"; that question is the owner's, not this file's.

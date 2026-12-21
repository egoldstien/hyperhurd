# sbkit sources: the specification spine

Written 2026-12-05 (M0). **In primarysource** means the text is served by a primarysource tool or sits in the corpus
under `D:\reference` that primarysource indexes, and the ref is given. **On disk** means a file under `D:\reference`
with no tool in front of it. **Web-read only** means read from a URL during M0 and not stored in any corpus.
**Not found** means a name search of the corpora found nothing. Nothing here quotes a specification at length; the
UEFI text is licensed "to read only" (primarysource hand-over), so this repository cites sections and paraphrases.

Provenance: four read-only research passes ran on 2026-12-05 (catalog coverage, UEFI chapter digest, SBAT and
Microsoft material, neighbour crates). The `uefi_*` MCP tools were **not loaded** in the session, so the UEFI passes
read `D:\reference\uefi\index.sqlite` (table `sections`, opened `mode=ro`). The coordinator of M0 re-read
`uefi-2.11` §32.5.3.3 from that index and it matches the digest below; every other row was first taken
from a pass and **must be re-read from the cited section by whoever builds the row** (the roadmap's Anchor column says
which). Condensed pass reports are in the shared notes folder
(`...\side-session-notes\local_383521f6-12c1-41ff-8d56-ecc0592ef239\sbkit-agent-*.md`).

## Corpus defects to know before reading

- The UEFI HTML is published as is. Apostrophes and quotes arrive as U+FFFD, bullet glyphs likewise; `[]` arrives as
  `[_]` in `EFI_SIGNATURE_DATA` (32.4.1.1); words are split ("Parti tionStartingLBA"). Read the structure, not the
  glyphs.
- 32.5.3 repeats a dangling sentence ("... can only be written if:") and truncates the update diagram; the rules to
  use are 32.5.3.3 and 32.7.1. The figures were unread at first and are transcribed in the verification pass below.
- The text itself is inconsistent in places (reported): 32.3.1, 32.3.5 and 3.3 name `EFI_VARIABLE_AUTHENTICATION_3`
  for Secure Boot policy variables while 8.2.3 and 3.3 require `_2`; 37.4 sends the reader to "Chapter 27" and 32.4.2
  to "chapter 26" for structures that are defined in 32.4.1.1 and 32.2.4.1; the size of `EFI_CERT_X509_SM3` is printed
  as "16 + 32" while its structure implies 16 + 48.

## Documents

| Source | Used for | State |
|---|---|---|
| UEFI 2.11, `uefi:uefi-2.11` (current) §32.5.3.3 Authorization Process | `sb.dbx.*`, `sb.db.*`, `sb.sig.multi`: db must hold the image hash or a certificate that verifies a signature; verification must not succeed if dbx holds (A) an `EFI_CERT_SHA256` entry with the image's SHA-256, (B) an `EFI_CERT_X509_SHA256/384/512` entry matching the To-Be-Signed hash of any certificate in the signing chain, (C) an `EFI_CERT_X509` entry with the same Issuer, Serial Number and To-Be-Signed hash as any chain certificate; several signatures are allowed, one match in db suffices if neither the image hash nor any present signature is in dbx | **In primarysource, read** (coordinator re-read of the sqlite section, 2026-12-05) |
| UEFI 2.11 §32.5.1 (overview, last paragraph) | `sb.dbx.x509-sha.time`: RFC 3161 timestamps, `dbt`, `TimeOfRevocation` | In primarysource, **read** (verification pass, 2026-12-05) |
| UEFI 2.11 §32.4.1.1 (title `EFI_SIGNATURE_DATA`, holds the list structures) | `sb.type.*`, `sb.dbx.*`: all signature type GUIDs, per-type `SignatureSize`, header size 0, `EFI_CERT_X509_SHA*` = hash plus 16-byte `EFI_TIME` | In primarysource. efikit already records this layout (`sig.*` rows); sbkit re-reads only the semantics |
| UEFI 2.11 §32.2.2 to §32.2.4.3 | `sb.sig.select`: PE data-directory entry 5, `WIN_CERTIFICATE` types 0x0002, 0x0EF0, 0x0EF1, Table 32.4 (which certificate type is verified against which database type), chain-level match note, `EFI_CERT_TYPE_PKCS7_GUID` content is a DER PKCS #7 v1.5 SignedData | In primarysource, **read** (verification pass, 2026-12-05) |
| UEFI 2.11 §32.2.3 | the digest: **one sentence deferring to the Authenticode "Creating the PE Image Hash" section**; UEFI gives no algorithm | In primarysource, read via digest |
| UEFI 2.11 §32.3 to §32.3.6, §3.3 | `sb.mode.*`: PK enrolment and clearing, Audit Mode, Deployed Mode, `SetupMode`, `SecureBoot`, `AuditMode`, `DeployedMode`, `SignatureSupport`, `VendorKeys`, `*Default` variables | In primarysource, **read** (verification pass, 2026-12-05); Figure 32.4 (mode state diagram) is read, see the verification pass |
| UEFI 2.11 §32.4.2, Table 32.5 | `sb.verdict.ieit`: Image Execution Information actions (`AUTH_UNTESTED`, `SIG_FAILED`, `SIG_PASSED`, `SIG_NOT_FOUND`, `SIG_FOUND`, `POLICY_FAILED`) | In primarysource, **read** (verification pass, 2026-12-05). The wording of `SIG_FAILED` and `SIG_FOUND` overlaps |
| UEFI 2.11 §32.5.3, §32.7.1, §8.2.3, §8.2.5, §8.2.6 | `sb.update.*` (optional scope, D6): who signs what, time-based authenticated write, append and replace | In primarysource, **read** (verification pass, 2026-12-05); §32.5.3 garbled (above) |
| UEFI 2.11 §37.4 (`EFI_PKCS7_VERIFY_PROTOCOL`) | the shape of the seam: `AllowedDb` takes only `EFI_CERT_X509` entries, `RevokedDb` fails on signer certificate at any chain level or on the content hash, `TimeStampDb` only decides a certificate in both | In primarysource, **read** (verification pass, 2026-12-05) |
| UEFI 2.11 §2.6.5 | algorithm minimums: SHA-256, sha256WithRSAEncryption, RSA-2048; "hash of the image binary in dbx shall be at least SHA-256" | In primarysource, **read** (verification pass, 2026-12-05) |
| PI 1.10 Vol 2 §12.9 (`EFI_SECURITY_ARCH_PROTOCOL`, `EFI_SECURITY2_ARCH_PROTOCOL`) | context only: where firmware calls the check | In primarysource (`uefi:pi-1.10-vol2§12.9`), **read** (verification pass) |
| Microsoft *Windows Authenticode Portable Executable Signature Format*, v1.0, 21 March 2008, `D:\reference\msdocs`, doc `authenticode-pe` (flagged historical) | the Authenticode profile of PKCS #7 (SpcIndirectDataContent, SignerInfo, timestamps), "Calculating the PE Image Hash"; what UEFI §32.2.3 and §32.5.3.3 defer to | **On disk** (msdocs index); not in `openspecs`. Pekit and signeddata own the details; sbkit consumes a digest and a verified signer |
| Microsoft *PE Format*, `D:\reference\msdocs`, doc `pe-format` (current): attribute certificate table, Appendix A hash | the certificate table that carries the signatures | **On disk**; owned by `pekit` |
| RFC 5280 (X.509 profile; updated by 6818, 8398, 8399, 9549, 9598, 9608, 9618, 9925, 10007), RFC 5652 (CMS, STD 70), RFC 2315 (PKCS #7 v1.5, informational), RFC 3161 (timestamp protocol, updated by 5816), RFC 5754 (SHA-2 with CMS), RFC 8017 (PKCS #1 v2.2) | chain, signature and timestamp semantics that sit **behind the seam**; the OIDs that pick the digest | In primarysource (`rfc_*`), status read with `rfc_info` in M0. sbkit implements none of them |
| NIST FIPS 180-4 (`fips180-4`, final), FIPS 186-5 (`fips186-5`, final, supersedes 186-4), FIPS 202 (`fips202`) | digest names and lengths (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512) | In primarysource (`nist_*`; pass the doc_id, not the title). sbkit takes digests from the caller |
| SBAT specification, `rhboot/shim` `SBAT.md` (main 70f6c63f read 2026-12-04, file last changed in dc074320, 2024-08-20), `SbatLevel_Variable.txt`, `Delivering_Sbat_Revocations.md`, `sbat.c`, `include/sbat.h`, `include/sbat_var_defs.h`, `sbat_var.S`, `pe.c`, `mok.c` | `sb.sbat.*`: the `.sbat` section CSV (columns component_name, component_generation, vendor_name, vendor_package_name, vendor_version, vendor_url), `SbatLevel` variable (GUID 605dab50-e046-4300-abb6-3dd810dd8b23, `NV\|BS`), `SbatLevelRT`, `SbatPolicy` values, payload text, the comparison (`strcmp` on component, decimal u16, revoked when image generation is below the variable's), missing-section behaviour | **Web-read only** (GitHub raw via `gh`). Shim is not a standard; the code is the behaviour. Not in any corpus. Licence: GitHub reports NOASSERTION; the SBAT files carry SPDX BSD-2-Clause-Patent. Needs a collection (below) |
| `microsoft/secureboot_objects` (main 81b51ff1, 2026-12-01; v1.7.2, 2026-11-02; BSD-2-Clause-Patent) | real vectors: `PostSignedObjects/DBX/{amd64,arm,arm64,x86}/DBXUpdate.bin` (amd64 24,629 bytes), `PostSignedObjects/SignedByKEK2023/dbx_x64.efiauth2` (17,256 bytes), `PreSignedObjects/DB/Certificates/*.der` (Microsoft Corporation UEFI CA 2011, Microsoft Windows Production PCA 2011, Microsoft UEFI CA 2023, Windows UEFI CA 2023, Microsoft Option ROM UEFI CA 2023), `PreSignedObjects/KEK/Certificates` (KEK CA 2011, KEK 2K CA 2023), `PreSignedObjects/DBX/dbx_info_msft_latest.json` (396 KB, per-hash `authenticodeHash`, `hashType`, `filename`, `companyName`, `dateOfAddition`, `signingAuthority`) | **Web-read only** (tree listing; no file content read in M0). No `DefaultKeys/` directory found. Needs a collection |
| `uefi.org/revocationlistfile` | the UEFI Revocation List used to live here | **Web-read**: now a notice page pointing at the repository above. No data, no terms |
| `fwupd/dbx-firmware` (last push 2026-09-09) | dated series `DBXUpdate-YYYYMMDD.{x64,ia32,aa64,arm}.bin` from 20100307 to 20260707 with a checksum each, `DBUpdate*.bin`, `DBXUpdate-20230509-dbx_info.csv`: time-ordered revocation vectors | **Web-read only** (listing). `COPYING` carries the UEFI Revocation List terms (internal reference and design, develop and test use; end-user distribution with conditions; the rest **unread**). Needs a collection |
| Microsoft Learn: *Windows Secure Boot key creation and management guidance* (updated 2026-08-05), *OEM Secure Boot* (2026-03-12), KB 5062713 (2026-05-05), KB5025885 (2026-09-30) | which authorities Microsoft puts in PK, KEK, db and dbx; "dbx must be checked before db"; the 2023 CA transition; BlackLotus mitigation order (db gets Windows UEFI CA 2023, then 2023-signed boot manager, then Windows Production PCA 2011 into dbx) | **Web-read only**. The key-creation page is saved in the harness tool-results directory of this session (not durable). Per-certificate expiry dates are **not on the pages read** (a search snippet says June and October 2026; unverified) |
| edk2 `SecurityPkg/Library/DxeImageVerificationLib` (master, last change to the `.c` 50381846, 2026-09-08; 71,753 bytes; BSD-2-Clause-Patent) | the reference firmware behaviour: `HashPeImage`, `IsSignatureFoundInDatabase`, `IsCertHashFoundInDbx` (revocation `EFI_TIME`), `IsValidSignatureByTimestamp`, `PassTimestampCheck` (zero time means always revoked), `AddImageExeInfo`; it handles no SBAT | **Web-read by grep only**, not read in full. `D:\reference\tianocore` holds 45 edk2 docs and **no** source. Needs a collection |
| UEFI Forum / Linux kernel documentation of Secure Boot | | **Not found** (no kernel docs page surfaced; `kernel_lockdown(7)` is a man page, unread) |
| MS-DSDI, other `[MS-*]` on Secure Boot or Authenticode | | **Not found** in `D:\reference\openspecs`; the only Secure Boot hit is [MS-HGSA] 2.2.2.13 (a GUID table for host attestation), not policy |
| A signed shim or boot manager binary | `sb.real.shim` | **Not found** (candidates: a distribution shim package, `rhboot/shim-review`; not looked at) |
| `EFI_TIME` structure (UEFI chapter 8, time services) | the 16-byte layout inside `EFI_CERT_X509_SHA*` | In primarysource, **read** in the verification pass: defined in §8.3.1 (Time Services, `GetTime`), fields Year u16, Month, Day, Hour, Minute, Second, Pad1 (u8 each), Nanosecond u32, TimeZone i16, Daylight u8, Pad2 u8; 16 bytes **by the field list** (the text states no size and no pack); consistent with the 16+48/64/80 sizes in §32.4.1.1. `efikit` `sig.x509-hash` still needs a real dbx to confirm on real data |

## What UEFI says and does not say (read and re-read in the verification pass; the policy sbkit may and may not claim)

Says: dbx always wins (the three dbx matches above); a database match may occur at any level of a PKCS #7 chain
(32.2.4.1 note); several signatures are allowed and a match on one suffices unless something present is in dbx; a
firmware that supports `EFI_CERT_X509_SHA*` entries "should" support RFC 3161 timestamps, and such an entry forbids an
image if timestamps are unsupported, the revocation time is zero, the timestamp does not verify against `dbt` and the
forbidden database, or the revocation time is not after the timestamp time; `SecureBoot` is 0 in Setup and Audit
Mode at initialisation; Audit Mode disables enforcement; Setup Mode is `SetupMode = 1` (no PK).

Does **not** say: how the Authenticode digest is built (delegated); chain building, validity dates, key usage, name
constraints (37.4 only sets algorithm minimums); whether the signing time or a timestamp feeds certificate validity;
whether non-SHA-256 hash entries in dbx are checked (32.5.3.3 lists SHA-256 only, Table 32.4 implies more); what an
unsigned image does when `SecureBoot = 1` (it is "not found in db"; no explicit rule); whether one bad but unused
signature blocks the others (the text implies any present signature in dbx blocks); how `dbr` is used for images;
what "validate the signature database" at key-store initialisation means. Firmware may also approve images for other
reasons (32.5.3.2) and need not support the user-approval flow (32.5.3.3). These are the places where `sbkit` reports
`FirmwareDefined` rather than a verdict.

## What the neighbours already record (do not duplicate)

- `efikit` (`D:\code\efikit`, all rows [ok] except `store.real`): `SignatureList::parse`, `Signature{owner, data}`,
  `SignatureType`, `X509Revocation{to_be_signed_hash, time_of_revocation}`, `EfiTime`, the global and image-security
  variable names and GUIDs, `WinCertificate`, `AuthV2`, `digest_parts` (`sig.*`, `var.*`, `auth.*`, `sb.pk`). It never
  hashes or verifies (`sig.noverify`). It has no digest-type enum beyond `SignatureType`.
- `pekit` (`D:\code\pekit`, 31 rows [ok]): `Image::parse`, `certificates()` (entries with type and blob),
  `hash_ranges` and `digest_update` (the caller supplies the hash function). **Gaps:** no decode of
  `SpcIndirectDataContent` (that is `signeddata` `sd.authenticode-container`), no `.sbat` accessor (reachable through
  `sections()` and `name_bytes()`), no section-data-by-name helper.
- `bootkit` (scaffold only): its PLAN lists the `.sbat` section and the revocation data a bootloader carries as
  something it would **describe**, and says "whether Secure Boot would allow an image is sbkit".
- Verification: **no Rust crate in the workspace verifies PKCS #7 or Authenticode.** `signeddata` (Python) does PKCS #7
  verify, the Authenticode container, countersignatures and RFC 3161 tokens; `pkix` (Python) is RFC 5280 section 6.
  `x509kit` (Rust, `no_std`) reads a certificate and exposes the exact `tbs_certificate` bytes; `certpath` (Rust,
  `no_std` + `alloc`) is an RFC 5280 section 6 validator behind `SignatureVerifier`, `DigestProvider` and
  `RevocationStatus` traits. Nobody computes the To-Be-Signed hash for `EFI_CERT_X509_SHA*`; that is sbkit's job over a
  caller-supplied hasher.
- `D:\code` records no dbx contents, no `SbatLevel`, no shim CSV and no Microsoft certificate identity anywhere
  (`PORTFOLIO.md`, `trustatlas`, `attestkit`, `authroots` all checked by grep).

## ADDITIONAL BODIES OF WORK AND COLLECTIONS NEEDED

For the owner. Sizes are estimates from the listings read in M0 (file counts and sizes quoted above); none was
measured by fetching. "Blocks" names the `ROADMAP.md` rows that cannot be closed (or, where noted, cannot start)
without it. Licence notes are what was visible, not legal advice.

| # | Collection (suggested name) | What it would contain | Size (estimate) | Blocks |
|---|---|---|---|---|
| 1 | `sbat` | `rhboot/shim` pinned to one commit: `SBAT.md`, `SbatLevel_Variable.txt`, `Delivering_Sbat_Revocations.md`, `sbat.c`, `include/sbat.h`, `include/sbat_var_defs.h`, `sbat_var.S`, `pe.c` (`verify_sbat_section`), `mok.c`, `test-sbat.c`, `fuzz-sbat.c`; optionally systemd `generate_sbat.py` and the `rhboot/shim-review` `docs/` | under 1 MB of text | `sb.sbat.*` all; the SBAT rows are anchored today on web-read text that is not durable |
| 2 | `secureboot-objects` | `microsoft/secureboot_objects` at tag v1.7.2: `PreSignedObjects/{DB,KEK,PK,DBX}`, `PostSignedObjects/{DBX,SignedByKEK2011,SignedByKEK2023}`, `dbx_info_msft_latest.json` and its schema, the archived history; skip per-OEM KEK files | 5 to 15 MB if the subset is kept; the whole tree (575 binary files) is larger | `sb.real.dbx`, `sb.real.ms-keys`, `sb.dbx.x509-cert` and `sb.dbx.x509-sha` fixtures, `sb.real.history` |
| 3 | `dbx-history` | `fwupd/dbx-firmware`: the dated `DBXUpdate-*.bin` series and `DBUpdate*.bin`, with checksums and `metainfo.xml`; `COPYING` terms recorded in the collection manifest | about 5 MB (about 30 dated updates per architecture, 5 to 25 KB each) | `sb.real.history` (time-ordered revocation); not needed for M1 to M3 |
| 4 | `edk2-security` | edk2 `SecurityPkg/Library/DxeImageVerificationLib`, `SecurityPkg/Library/AuthVariableLib`, `MdePkg/Include/Guid/ImageAuthentication.h`, pinned to a named commit (the existing `tianocore` import is documents only) | under 1 MB | `sb.fw.diffs` (where firmware differs from the policy), `sb.dbx.other-hashes`, `sb.sig.multi` (what the reference does with several signatures) |
| 5 | `ms-secureboot-learn` | dated snapshots of the Microsoft Learn pages (key creation and management guidance, OEM Secure Boot) and KB 5062713 and KB5025885 | 200 to 400 KB | `sb.ms.authorities`, `sb.ms.expiry` (certificate expiry dates are **not yet sourced**) |
| 6 | Authenticode through a tool | `msdocs:authenticode-pe` and `pe-format` already exist on disk; they need an MCP-served collection (or an `openspecs`-style home) so the Authenticode hash and profile rows in `pekit` and `signeddata` can cite a ref | already local | citation only; nothing in sbkit is blocked, the three crates share this need |
| 7 | UEFI 2.11 figures | **Resolved 2026-12-05**: the `efikit` session stored Figures 32.4, 32.6 and 32.7 as PNGs (primarysource 662f4a2); 32.4 and 32.7 are transcribed in "Verification pass" | none | none (`sb.mode.transitions` is unblocked) |
| 8 | Test binaries | a signed shim from a distribution package (and a Windows boot manager if licensing allows), the matching `db` and `dbx` bytes, supplied by the owner | 1 to 3 MB per image | `sb.real.shim` (and the end-to-end acceptance row) |
| 9 | A Rust PKCS #7 verifier | not a collection: a crate (a `signeddata` Rust sibling, or a thin module in a companion crate) that verifies an Authenticode SignedData and returns the signer chain. **No such crate exists**, so sbkit's own tests use a fake behind the trait and no real signature is verified in Rust | n/a | `sb.real.shim` and the real-image half of `sb.db.cert-match`; the policy rows do not wait for it |

## Verification pass (2026-12-05, six read-only agents; notes in `verify-1` to `verify-6` in the shared notes folder)

Every "reported" row above was re-read from the index (the `uefi_*` tools were not loaded, so `D:\reference\uefi\index.sqlite`
was read directly; msdocs likewise). Results that change or add to what the rows say:

- **GUIDs and sizes:** every signature type GUID and `SignatureSize` in §32.4.1.1 agrees with `efikit`'s `sig.rs` table.
  Only `EFI_CERT_SHA1_GUID` lacks a stated header size. `EFI_CERT_X509_SM3` prints 16+32; the structure implies 16+48.
- **Figures 32.4, 32.6 and 32.7 are now stored locally** (primarysource commit 662f4a2, reported by the `efikit` session on
  2026-12-05): `D:\reference\uefi\pages\uefi-2.11\_images\Secure_Boot_and_Driver_Signing-5.png` (32.4),
  `-7.png` (32.6) and `-8.png` (32.7). They are raster images with no alt text. **32.4 and 32.7 were read by the sbkit
  session from the PNGs on 2026-12-05 and are transcribed below; 32.6 was described by the `efikit` session and not
  read here** (it is the OS-adds-a-signature flow, not an image rule).
  - **Figure 32.4 (Secure Boot modes), four boxes.** Deployed Mode: PKpub != NULL, AuditMode 0 (RO), DeployedMode 1
    (RO), SetupMode 0 (RO). User Mode: PKpub != NULL, AuditMode 0 (RW), DeployedMode 0 (RW), SetupMode 0 (RO). Setup Mode:
    PKpub == NULL, AuditMode 0 (RW), DeployedMode 0 (RO), SetupMode 1 (RO), SecureBoot 0. Audit Mode: PKpub == NULL,
    AuditMode 1 (RO), DeployedMode 0 (RO), SetupMode 1 (RO), SecureBoot 0. Arrows: User to Deployed, "DeployedMode := 1"
    (mode variables become RO); Deployed to User, "Platform Specific DeployedMode Clear"; User or Deployed to Setup,
    "Platform Specific PKpub Clear OR Delete PKpub", side effects AuditMode (RW), DeployedMode := 0, SetupMode := 1,
    SecureBoot := 0 (the arrow from Deployed Mode runs round the left edge into the same arrow; this is the reading of the
    picture, consistent with the text that deleting the PK leaves Deployed Mode); User to Audit, "AuditMode := 1", side
    effects Delete PKpub, SetupMode := 1, SecureBoot := 0; Setup to User, "Enroll PKpub", side effects SetupMode := 0,
    DeployedMode (RW); Setup to Audit, "AuditMode := 1", AuditMode (RO); Audit to Deployed, "Enroll PKpub", side effects
    AuditMode := 0, DeployedMode := 1, SetupMode := 0. **There is no arrow out of Audit Mode except Enroll PKpub to
    Deployed Mode, and none from Setup Mode to Deployed Mode.**
  - **Figure 32.7 (authorization flow), 11 steps:** 1 Reset, 2 Key Store Initialized, 3 "UEFI application validated?": Yes to
    4 Start UEFI application, No to 5 "UEFI application approved?": Yes to 6 signature added to database then 4; No to 7 Go to
    next boot option (back to 3); Defer to 8 application hash passed in the system configuration table then 7. After 4: 9 "OS
    app validates UEFI application?": Yes to 10 signature database updated, No skips it; both reach 11 End. This matches the
    32.5.3.3 text; the figure adds nothing new to the hash and signature rules.
- **32.5.1, exact:** an `EFI_CERT_X509_SHA*` entry forbids an image if any of: timestamps unsupported; revocation time 0; the
  timestamp does not verify against `dbt` **and** `dbx`; revocation time <= timestamp time. Rescue needs a timestamp authorised
  by `dbt`, strictly before the revocation time, and no other dbx entry forbidding the image. "A signed, untimestamped image is
  forbidden" is a reading under the third condition, not explicit text.
- **Table 32.5 gap:** every action except `AUTH_UNTESTED` (0, "no certificates") requires at least one certificate, so an
  unsigned image matched by a db hash has **no stated action**; with `AuditMode` 0 an image not in db is not started (32.4.2).
- **Modes (32.3, 3.3):** "Setup Mode" is `SetupMode` 1 and `AuditMode` 0 and `DeployedMode` 0; Audit Mode has `SetupMode` 1 but is
  not "Setup Mode". Deployed Mode is left by a platform method **or by deleting the PK**. `SecureBoot` must be 0 at initialisation
  in Setup and Audit Mode; "Setup Mode never enforces" is this project's inference. `VendorKeys` is 0 if anyone but the vendor
  modified the policy variables.
- **`AUTHENTICATION_2` versus `_3`:** `_2` is normative (8.2.3, 3.3, 3.4.1, and 32.3.1's text). The `_3` mentions in 32.3.1, 32.3.5,
  32.5.3, 32.6.3 and one sentence of 3.3 are cross-reference defects whose anchor targets 8.2.5. sbkit implements `_2` only.
- **Authenticated write (8.2.3, 8.2.6):** digest input order VariableName (no NUL), VendorGuid, Attributes, TimeStamp, new data;
  whether `Attributes` includes the `APPEND_WRITE` bit is **not stated** (open until the edk2 source is collected). PK and KEK
  writes must be signed **with** the current PK (not a chain); db, dbx, dbt, dbr chain to a KEK or are signed with the PK;
  `OsRecovery*` chain to dbr or KEK or are signed with the PK. In Setup Mode on a policy variable the signature and authority
  checks count as passed, the format and timestamp checks still apply. `APPEND_WRITE` turns the timestamp check off (all-zero
  time allowed; the stored time advances only if later); duplicate signature data in a db-GUID variable is skipped without error.
- **37.4:** `AllowedDb` recognises `EFI_CERT_X509_GUID` only; `RevokedDb` holds certificates and hashes and says nothing of
  `EFI_CERT_X509_SHA*`; `TimeStampDb` matters only for a certificate in both; matches may occur at any chain level; loop over all
  hash types because a revocation by another algorithm is otherwise missed. Status codes `EFI_SECURITY_VIOLATION`,
  `EFI_COMPROMISED_DATA`, `EFI_ABORTED`, `EFI_UNSUPPORTED` (malformed buffer) are UEFI's; sbkit's own "verifier lacks the
  capability" must stay a different value.
- **Device database:** `dbdev` (printed `devdb` in one define) lives under `EFI_DEVICE_SECURITY_DATABASE_GUID`, outside the
  image path; out of scope. PI Vol 2 12.9: `FileAuthentication` returns `EFI_SECURITY_VIOLATION` (deferred) or `EFI_ACCESS_DENIED`
  (never); PI Vol 3 3.2.1.2 (signed firmware volumes) is unrelated to db and dbx.
- **Authenticode (2008, historical) and PE (2026, current):** the profile has exactly one `SignerInfo`; the image digest sits in
  `SpcIndirectDataContent`'s `DigestInfo` and its algorithm appears in three places that must agree; the **2008 document allows only
  SHA-1 and MD5 and neither document names SHA-256**; the countersignature is PKCS #9 (RFC 3161 tokens are not described);
  certificate rules (code-signing EKU, trusted root, validity or timestamp, lifetime EKU 1.3.6.1.4.1.311.10.3.13) are
  `WinVerifyTrust` policy, not UEFI's; neither document mentions UEFI or nested signatures. The two texts **conflict** on trailing
  data (2008 step 14 hashes it, the 2026 Appendix A does not; `pekit` measured real files in favour of 2008 and `sbkit-cli` follows
  `pekit`'s default), header coverage, section order, the meaning of `dwLength`, and debug-data placement. 0x0EF0 and 0x0EF1 are
  absent from the PE page: UEFI is their only source.
- **Standards behind the seam:** RFC 5280 (§4.1.2.2: issuer plus serial identify a unique certificate; §6.1 validates against
  the current time unless the implementation supports a past time), RFC 5652 (§5.6: key selection and path validation are outside
  CMS; §11.3 signing time; §11.4 countersignature), RFC 2315 (§9.1 SignedData v1.5), RFC 3161 (§2.4.2 has 2 verified errata: read
  them before building the timestamp rows), RFC 5754 §2 (SHA-224/256/384/512 OIDs; SHA-1's OID is in RFC 3370, unverified), RFC 8017
  §8.2.2; all current. FIPS 180-4 §1 (sizes), §5.3 (initial values), §4.2 (constants) are read; it has **no test vectors** beyond
  the "abc" padding example (CAVP is outside the corpus). No SM3 text exists in any NIST document in the corpus.
- **Other corpora (swept):** nothing closes a "not found" row. Marginal context: `tianocore` `ovmfpkg/qemu_pv_vars` §1.4 (shows
  `DBXUpdate-<date>.x64.bin` and the `secureboot_objects` path: vector provenance), `variablepolicylib/readme` §2.1
  (`DisableVariablePolicy`), `cryptopkg/readme` §4.3 (names edk2's `AuthenticodeVerify`); `ms-dha` §3.2.5.1.1.2 and
  `ms-hgsa` §2.2.2.13 are host attestation, not policy; `man` has `kernel_lockdown(7)` only, no mokutil, sbsign or pesign.
  `primarysource` serves rfc, nist, usb, bluetooth, gm, itu, iso, sae; there is **no** uefi, msdocs, msos or edk2 tool in
  this session, so those corpora are read through their sqlite indexes.
- **shim read at a full commit (2026-12-05, `sbat` builder):** `rhboot/shim` at `70f6c63fb33f5d36ba068151629ac95393973d93` (the short
  sha does not resolve on the GitHub contents API): `pe.c` `verify_sbat_section`, `verify.c` `shim_verify` and `loader-proto.c`
  (where `in_protocol` is set), `include/sbat.h`, `include/sbat_var_defs.h`, `sbat.c`, `csv.c`. `mok.c` (`SbatLevelRT`
  mirroring) was **not** read. Copies are outside the repository.

## Source state, 2026-12-13 (supersedes the "not loaded" and "no tool" notes above)

`primarysource` now serves `uefi` (UEFI 2.11 through `uefi_read`; `uefi_search` failed on an old index), `msdocs`
(including `authenticode-pe` and `pe-format`, which resolves collection 6) and `tianocore` (documents only, no edk2
source). No imported source describes edk2's image verification, holds shim or `secureboot_objects`, or lists
Microsoft's Secure Boot authorities, so the rows that need those stay open.

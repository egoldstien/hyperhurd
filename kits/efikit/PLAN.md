# efikit plan

Written 2026-12-04 at the owner's request. Nothing beyond the scaffold exists. The stack layout and layering rule are in
`../diskkit/PLAN.md`.

## Scope

Reads UEFI data a caller already holds as bytes: an NVRAM variable store file (such as a virtual machine's variable
firmware volume), authenticated variables, `EFI_SIGNATURE_LIST` contents of the Secure Boot databases (PK, KEK, db,
dbx), boot options (`Boot####`, `BootOrder`), and the EFI system partition's well-known paths as constants and a lookup
over a file system the caller supplies. Every layout and path is read from the UEFI and Platform Initialization
specifications before it is written (`docs/sources.md`).

## Boundaries

- A FAT volume is `fatkit`; a GPT partition type GUID is `diskkit`; the PE/COFF file and its Authenticode digest are
  `pekit`; PKCS #7 and X.509 signature verification stay in `signeddata`, `x509kit` and `pkix`. `efikit` extracts
  the signature data and never verifies it.
- It reads firmware variable stores as files. It never talks to firmware, `efivarfs` or the Windows API.

## Name (checked 2026-12-04)

Free on crates.io, PyPI and npm and in `D:\code`. Trademarks not checked. Publishing is the owner's decision (`docs/publishing.md`).

## Ladder

M0 read the UEFI and PI specifications (in the corpus or not), write `docs/sources.md` and `ROADMAP.md`. M1
signature lists. M2 variable store and authenticated variables. M3 boot options. M4 ESP paths over `fatkit`.

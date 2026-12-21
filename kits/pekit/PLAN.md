# pekit plan

Written 2026-12-04 at the owner's request. Nothing beyond the scaffold exists. The stack layout and layering rule are in
`../diskkit/PLAN.md`.

## Scope

Reads a PE/COFF image (a `.efi` application, a Windows driver or executable) from bytes: DOS and PE headers, optional
header and subsystem, section table, data directories, the certificate table, and the Authenticode image digest (the
bytes the specification says to hash, excluding the checksum field, the certificate-table directory entry and the
certificate table itself), computed with a caller-supplied digest function so the crate keeps no dependency. It
extracts the signature blob; it does not verify PKCS #7 (`signeddata`, `x509kit`, `pkix` own that). Every layout is read
from the Microsoft PE format document and the Authenticode specification before it is written (`docs/sources.md`).

## Name (checked 2026-12-04)

`pekit` is free on crates.io, PyPI and npm and in `D:\code`. `pekit` is taken on PyPI. Trademarks not checked.
`publish = false` stays.

## Ladder

M0 find and read the PE format and Authenticode documents (the openspecs catalogue, `D:\reference`), write
`docs/sources.md` and `ROADMAP.md`. M1 headers and section table with hostile-input bounds. M2 data directories and the
certificate table. M3 the Authenticode digest. M4 a `.efi` application's subsystem and basic metadata.

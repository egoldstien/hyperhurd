# Changelog

## 0.2.0 - 2026-12-21

Changes since the published 0.1.0: the `debug` module. Breaking: `Limits` has a new field, `max_debug_entries`. `Image::parse` now reports overlapping sections and a bad certificate directory as violations instead of errors.

## 0.1.0 (unreleased, initial MVP)

- Headers (DOS, PE signature, COFF, PE32 and PE32+ optional header), the section table and the data directories, with
  hostile-input caps in `Limits`.
- The certificate table: every `WIN_CERTIFICATE` entry with its blob, checked placement.
- The Authenticode image digest as labelled byte ranges (`Image::digest_update`, `Image::hash_ranges`); the digest function
  is the caller's. Reproduces the signed digest of 2,208 signed Windows files and a Server 2025 boot manager.
- `Headers::time_date_stamp()`, `SectionTable`/`Image::rva_to_file_offset` (RVA to file offset, bounded) and the debug directory (`Image::debug_directory`, `debug` module: 28-byte entries, `IMAGE_DEBUG_TYPE_*` constants, `Limits::max_debug_entries`). The data an entry points at is not parsed.
- Subsystem and machine names for `.efi` applications.
- Companion crates in the repository, not published: `pekit-allocprobe` (counting-allocator proof) and `pekit-cli` (the `pekit` command: `inspect`, `digest` and `survey` over one directory, text or JSON).
- `pekit digest` also compares SHA-384 and SHA-512 signature digests (std-only code, tested against the FIPS 180 vectors and
  synthetic images; no real SHA-384 or SHA-512 signed file has been measured).
- `pekit digest` reports a match only when every PKCS #7 entry matches, checks the blob's tags and both content types (SignedData and SpcIndirectData), and lists
  what a match does not cover. A certificate table placed between sections is left out of the digest.
- Section raw ranges that overlap the headers or each other are reported as violations, not refused; the digest takes each
  byte once (UPX-packed and NSIS files signed for Windows do this).
- A certificate directory entry that lies outside the file or overlaps the headers or a section (stale entries in unsigned
  files) is reported as a violation (`CertificateTableOutOfRange`, `CertificateTableOverlapsImage`), not refused; the image
  has no certificate table and the digest excludes nothing for it. `pekit inspect` lists the violation.
- `pekit digest` also compares the signatures nested in an entry (unsigned attribute 1.3.6.1.4.1.311.2.4.1 of the first
  `SignerInfo`; at most 8, two levels) and MD5 digests (RFC 1321 vectors). A nested mismatch makes the file a mismatch; an
  unreadable nested signature never downgrades a primary match. `survey` counts nested comparisons apart.
- `pekit digest` also reports, informationally, the signing time of the first `SignerInfo` (RFC 5652 section 11.3), the
  counter-signature count and the first counter-signature's time (section 11.4) and the presence of the Microsoft timestamp
  attribute (OID unverified, value not read). It never changes the result or the exit code; the signature is still not verified.
- Open owner questions: licence of the Authenticode document (D5), input type (D4). See `ROADMAP.md`.

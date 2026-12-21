# vmlinuxkit plan

Written 2026-12-05 at the owner's request, before any code; 0.1.0 was published that day. `ROADMAP.md` has the state of each
obligation. The stack layout and layering rule are in
`../diskkit/PLAN.md`.

## Scope

Reads Linux kernel images that a caller holds as bytes and reports their structure and metadata, read-only. Formats to
confirm against sources in M0 before any becomes a row (the kernel's own boot-protocol and image-format documentation
is the likely authority, not in the corpus today):

- `vmlinux`: the uncompressed kernel as an ELF file (read through `elfreader`).
- x86 `bzImage` and `zImage`: the real-mode setup header, the boot protocol version and its fields, the protected-mode
  payload, and the compressed payload's format and bounds (gzip, bzip2, LZMA, XZ, LZO, LZ4, Zstandard, identified by
  signature).
- arm64 `Image` and its header, 32-bit ARM `zImage`, and the legacy U-Boot `uImage` and FIT image wrappers.
- EFI stub images: a kernel built as a PE/COFF image (read through `pekit`), with its embedded payload.
- Unified kernel images (UKI): a PE image whose named sections carry the kernel, initrd, command line, OS release and
  related data; extraction of those sections and their metadata, and the signed-section conventions.
- Embedded metadata: the kernel version string and build information a format defines a place for.

## Boundaries

- ELF parsing is `elfreader`; PE/COFF parsing and the Authenticode digest are `pekit`; DWARF is `dwarfkit`. This crate
  interprets what the formats put inside them and never reimplements them.
- Decompression is not implemented here (no third-party dependency, and the workspace's `archivekit` is Python). The
  crate identifies the compressed payload's format and exact byte range and offers a decompressor trait the caller
  implements; whether to add decompressors to this workspace is an owner decision below.
- Boot-loader entries, BCD, shim and SBAT are `bootkit`; whether Secure Boot would allow an image is `sbkit`. The unified
  kernel image moved here from `bootkit`'s candidate scope: `bootkit` points at it for boot entries that name one.
- It never boots, emulates or executes a kernel.

## Name

The owner chose `vmlinuxkit` on 2026-12-05 (it was briefly called `kimgkit`). The crates were published as `vmlinuxkit` and `vmlinuxkit-cli` 0.1.0
on 2026-12-05 by the owner's decision.

## Owner decisions

1. Path dependencies on `elfreader` and `pekit`, or a trait seam that keeps this crate dependency-free (recommended:
   decide when the first row needs a section, since `elfreader` and `pekit` are the same workspace's crates).
2. Decompressors: a caller-supplied trait only (recommended), or Rust decompressors written in this workspace.

## Ladder

M0 find the sources (primarysource catalog first; then the kernel's documentation, UKI and Boot Loader specifications,
the U-Boot image format documentation), write `docs/sources.md` and `ROADMAP.md`. M1 format identification by
signature across all of the above. M2 x86 setup header. M3 compressed payload location. M4 arm64 and ARM headers. M5
UKI section extraction over `pekit`. Real kernels (a distribution's `vmlinuz`, a UKI from a Fedora or Arch image) are
the test inputs the owner has to supply or approve for download.

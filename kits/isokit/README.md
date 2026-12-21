# isokit

Read-only, sans-I/O reader for ISO 9660 / ECMA-119 volumes, built so a bootable Linux ISO can be opened and its
kernel taken out of it. No dependencies, no `unsafe`, `#![no_std]` with `alloc`, no I/O: the caller supplies the bytes.

Status: M1 and M2 are built. Reads the volume descriptor set, the primary volume descriptor, directories, files
by Rock Ridge (POSIX) name or plain ISO name, Rock Ridge attributes, symbolic links (returned, never followed) and
relocated deep directories, files in several sections (over 4 GiB), and bounded file reads. M3 (unreleased) adds
decoded dates, the identifier text fields, supplementary descriptors and Joliet names, path tables checked against the
directory tree, the boot record descriptor and the system area. **Not built:** extended attribute records, CD-ROM XA,
interleaved files and sparse files.

## Use

```rust
use isokit::Iso;

fn kernel(image: &[u8]) -> Result<Vec<u8>, isokit::Error> {
    let iso = Iso::open(image)?;
    let file = iso.lookup("boot/vmlinuz-virt")?;
    iso.read_file(&file, 64 << 20) // refuse anything over 64 MiB
}
```

`ByteSource` is a trait with `len` and an exact `read_at`; a byte slice implements it, and so can a memory map or
positioned reads on a file. `read_file_at` fills a buffer without loading a whole file.

## Booting structures

The El Torito boot catalog is read by [`bootkit`](https://github.com/b1tninja-labs/bootkit), which parses bytes the
caller supplies. Find the boot record in `descriptors()`, read sectors with `read_sector_at`, and pass them on.

## Command

    cargo install isokit --features cli
    isokit info image.iso       # identifiers, sizes, descriptor list
    isokit ls   image.iso BOOT  # a directory
    isokit cat  image.iso boot/vmlinuz-virt > vmlinuz

Read-only, no dependencies; exit status 0, 1 (bad image or path) or 2 (usage).

## Where things are

- `PLAN.md`: scope and boundaries. `ROADMAP.md`: every obligation, its source and its state; owner decisions.
- `docs/sources.md`: the specification spine (ECMA-119 5th edition, imported) and what is not fetched.
- `../iso9660` is the Python reader; this crate does not wrap it.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Licence: Apache-2.0.

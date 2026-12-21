# vmlinuxkit

Read-only, sans-I/O reader for Linux kernel images. Give it bytes; it tells you what they are, the way `file(1)`
does, and where the compressed payload is. It never decompresses, boots, emulates or executes anything, does no I/O,
uses no `unsafe` and has no dependencies.

Status: **0.2.2** (`vmlinuxkit` and `vmlinuxkit-cli` on crates.io). `CHANGELOG.md` lists what changed since 0.1.0,
including changes of behaviour and of the API.

`identify` recognises:

| Input | Reported |
|---|---|
| x86 `bzImage`/`zImage` (with or without the EFI stub) | boot protocol version and flags, setup size, version string, preferred address, 32/64-bit, payload range and compression |
| arm64 `Image` (with or without the EFI stub) | endianness, page size, load offset, image size |
| RISC-V `Image` (with or without the EFI stub) | header version, endianness, text offset, image size |
| 32-bit ARM `zImage` (with or without the EFI stub) | header era, byte order (BE8 included), start and end, appended devicetree |
| EFI zboot image | compression type, payload range |
| `vmlinux` (ELF) | architecture, width, byte order, file type, entry point |
| flattened devicetree and FIT | header; a FIT is told apart from a plain devicetree |
| legacy U-Boot `uImage` | the header and its os, arch, type and compression codes |
| PE/EFI image and unified kernel image (UKI) | machine and PE header offset; a `.linux` section makes it a UKI |
| `Image.gz`-style compressed wrapper | the compression format |

It also reads the FIT tree, UKI sections and addons, the version banner, `vmlinux` program headers and notes, gzip
and Zstandard headers, and offers a decompressor trait that you implement.

Added in 0.2.0:

- `identify` reports a 32-bit ARM `zImage` and an EFI zboot image; the `LoongArch` header is read.
- `vmlinux` section headers and symbol table; the arm64 `Image` PE section table.
- The link base of a kernel (`KernelBase::find`), with the route the answer came by; checked on real x86 kernels only.
- A search of a stripped `vmlinux` or raw image for its `kallsyms` tables (`Kallsyms::find`), which reports what it saw
  (`Kallsyms::evidence`): it is a search, not a parse, and only the v7.0 layout has been checked against a `System.map`.
- The exported symbol tables (`Ksymtab`), from section names or by a search; a searched result is evidence, not a parsed
  field.
- The command's `--recover` report of both, with `--symbols` and `--exports` lists; each table says whether it came from
  a header or a search.
- A stripped image written back as an ELF file with a symbol table (`rebuild_elf`, `ElfModel`), returned as a
  `Vec<u8>`; the crate writes no file. It needs the default `alloc` feature; without it the crate needs no allocator.
- `init_uts_ns`, the embedded kernel config, a comparison of the version sources, FIT hash checking, and xz, `.lzma` and
  LZ4 headers.
- The fixes listed under 0.2.0, 0.2.1 and 0.2.2 in `CHANGELOG.md`, some of which change behaviour.

The roadmap (`ROADMAP.md`) lists what is not built or not yet checked against a real input: a rebuild command in the
command-line tool, and bzip2 and lzo headers among them.

## Use

```rust
// Build a minimal arm64 header in memory: 64 bytes with the `ARM\x64` magic at offset 0x38.
let mut image = [0u8; 64];
image[0x10..0x18].copy_from_slice(&0x0020_0000u64.to_le_bytes()); // image_size
image[0x38..0x3c].copy_from_slice(b"ARM\x64");

let report = vmlinuxkit::identify(&image);
assert_eq!(report.kind, vmlinuxkit::Kind::Arm64Image);
assert_eq!(report.arch, Some(vmlinuxkit::Arch::Arm64));
assert_eq!(report.bits, Some(64));
assert_eq!(report.arm64.unwrap().image_size, 0x0020_0000);
```

For an x86 `bzImage` read from disk (the caller does the I/O; the crate only sees the bytes):

```rust,no_run
let data = std::fs::read("vmlinuz")?;
let report = vmlinuxkit::identify(&data);
if let Some(setup) = report.x86 {
    println!("boot protocol {:#06x}", setup.protocol);
    if let Some(v) = setup.version_string {
        println!("{}", String::from_utf8_lossy(v));
    }
}
if let Some(p) = report.payload {
    // `p.offset..p.offset + p.length` is the compressed kernel; hand it to a decompressor of your choice.
    println!("{:?} payload at {}..{}", p.format, p.offset, p.offset + p.length);
}
# Ok::<(), std::io::Error>(())
```

Every offset and length read from the image is checked against the slice first; a header that is cut short gives the
kind with `Report::issue` set, never a panic. The command-line front end in `cli/` (`vmlinuxkit [--json|--text] [--recover] FILE...`) prints the report as JSON or text; its plan
and status are in `ROADMAP.md`, "The command-line tool".

## Develop

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps
```

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Sources and what each
format fact was read from: `docs/sources.md`. The roadmap, with the checks each heuristic must pass: `ROADMAP.md`.

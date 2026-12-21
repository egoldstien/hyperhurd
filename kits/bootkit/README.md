# bootkit

A read-only, sans-I/O library that **examines** boot artifacts a caller already holds as bytes. It
**never boots, emulates, runs or installs** anything, and it never opens a file: the caller reads
the bytes and passes them in.

Status: early. `bootkit` 0.1.0 and `bootkit-cli` 0.1.0 are on crates.io, both built from commit `c65e565`. The
list below describes this repository, which is ahead of 0.1.0: `CHANGELOG.md` says what is not released yet (El Torito,
version order and menu sort, `SbatLevel` payloads, loader variable names and Windows paths among it). Built so far:

- Boot Loader Specification Type #1 entries (`*.conf`) and boot-counting file names (`bls`).
- El Torito boot records and catalogs (`eltorito`), from bytes the caller read out of an ISO image.
- shim SBAT text, from an image's `.sbat` section or an `SbatLevel` payload (`sbat`).
- The 440-byte boot-code region of a master boot record: extent, emptiness and a caller-supplied
  digest (`mbr`); first-sector facts (`sector`); the boot-code extent of a FAT volume boot record (`vbr`); an image whose block 0 is an MBR and whose
  sector 16 starts an ISO 9660 primary volume descriptor (`mbr::isohybrid`).
- systemd-boot `loader.conf` lines and the boot-loader interface variable names (`loader`).
- A text scan of `grub.cfg`, nothing evaluated, and the `grubenv` environment block (`grub`).
- The Boot Loader Specification sort order and UAPI version comparison (`bls`, `version`), and the
  Windows boot file paths (`win`).

`ROADMAP.md` lists every obligation (50 rows, 41 built) and `docs/sources.md` the sources.
Linux kernel images and unified kernel images are `vmlinuxkit`'s: an entry that names one is reported
as naming it, nothing more. The crate describes; whether Secure Boot would allow an image is
`sbkit`'s call.

## Example

```rust
use bootkit::bls::{Entry, ImageKind, parse_boot_count};
use bootkit::sbat;

let entry = Entry::parse(b"title Example OS\nlinux /os/vmlinuz\ninitrd /os/initrd\n").unwrap();
assert_eq!(entry.get("title"), Some("Example OS"));
assert_eq!(entry.images()[0].kind, ImageKind::Linux); // named, not read: see `vmlinuxkit`

let count = parse_boot_count("example-6.1+3-1.conf").unwrap();
assert_eq!((count.tries_left, count.tries_done), (3, 1));

let sbat = sbat::parse(b"sbat,1,SBAT Version,sbat,1,https://example.invalid\ngrub,2\n").unwrap();
assert_eq!(sbat[1].component, "grub");
assert_eq!(sbat[1].generation, 2);
```

## Command line

```text
bootkit-cli <sector|entry|sbat|loader|grub|grubenv|eltorito|bcd> [--text] [--max-bytes N] <path>
```

It reads the one file you name, read-only, and prints one line of JSON (or a human view with
`--text`). It examines only: it never boots, emulates, runs or installs anything, opens no other
file and uses no network. `eltorito` reads sector 17 of the image (2048-byte sectors), not of the
last session as El Torito places it, so later sessions of a multi-session image are not seen. Input is capped (default 1 MiB, at most 16 MiB; `sector` reads at most
4096 bytes; `eltorito` reads its two fixed ranges whatever the cap says). `grubenv` prints the variables of a GRUB environment block, its free space and where a damaged record stopped the reading, and never opens the external block `env_block` names; it too is a `limit` error above the cap. `bcd` answers `unsupported` until a registry-hive reader exists. Exit codes: 0 ok,
2 invalid input, 3 over the limit, 4 io or usage, 5 unsupported.

The published `bootkit-cli` 0.1.0 has no `eltorito` or `grubenv` command.

## Develop

```text
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

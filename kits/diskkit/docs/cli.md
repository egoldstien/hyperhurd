# Command-line front ends

Two binaries look at the partition table of one disk image and print what they find. Both are separate crates, outside
the root package, so the `diskkit` library keeps `unsafe` forbidden and does no I/O (`AGENTS.md`, invariant 2). Both are
published on crates.io at 0.1.0 (2026-12-05, immutable; `docs/publishing.md`), and the tree has moved on since. They follow the shape of `vhdkit-cli` (one bounded, read-only look at one file), but the output
format is their own.

| Binary | Crate | Looks at | Status |
|---|---|---|---|
| `diskkit-cli` | `diskkit-cli/` | a raw disk image file | exists |
| `diskkit-vhdx` | `diskkit-vhdx-cli/` | the virtual disk inside a fixed or dynamic VHDX | exists, needs a sibling `vhdkit` checkout |

## `diskkit-cli`

    diskkit-cli inspect [--format table|json] [--block-size 512|4096] [--max-array-bytes N] [--max-links N] <path>

- `--format table` (the default) prints the human table; `--format json` prints one line of JSON. Each option may appear
  once and takes one value; `--` ends the options; exactly one path is required.
- `--block-size 512|4096` is the logical block size an **MBR** is read with (default 512, so output without the flag is unchanged);
  it is passed to `readers::read_mbr_with_block_size`. It has no effect on GPT (probed) or APM (from the map). Any other
  value is a usage error (exit 1). See "MBR block size" below for why the tool does not choose it.
- `--max-array-bytes N` is `GptCaps::max_array_bytes` (default 1 MiB): the largest GPT entry array that is read.
- `--max-links N` is `Caps::max_links` (default 128): the most extended boot records read in total.

The crate is a library plus the binary. `diskkit_cli::FileSource` is the read-only file source (`diskkit::file::FileSource`,
the library's `std` feature, re-exported), `diskkit_cli::inspect`
runs over any `diskkit::ByteSource` and returns a `Report`, and `Report::render_json` and `Report::render_table` print
it. `main.rs` only parses arguments and maps the outcome to an exit code.

### Detection and reading

The first 8192 bytes (or the whole file when shorter) are read once. From them `probe::probe_block_size` finds a GPT
block size (512, then 4096), then `probe::probe_kind` is given LBA 0, the block at that size (LBA 1; 512 when no GPT
header parsed) and the 512 bytes at offset 512 (the first APM entry). Then, by kind:

- `Gpt`: `readers::read_gpt_probing`.
- `Mbr`: `readers::read_mbr_with_block_size` with `--block-size` (512 unless given).
- `Apm`: `readers::read_apm`.
- `Hybrid` (0xEE beside other used records), `ProtectiveWithoutGpt` and `None`: not read; reported as `kind` `none`
  with a note, exit 2.

### JSON

One line, one object, fields in this order, then a newline:

| Field | Type | Meaning |
|---|---|---|
| `kind` | `"gpt"`, `"mbr"`, `"apm"` or `"none"` | what was read |
| `block_size` | a number or `null` | logical block size: GPT as probed, MBR as given by `--block-size` (default 512), APM the map's block size, `null` for `none` |
| `disk_bytes` | number | length of the file (of the virtual disk for `diskkit-vhdx`) |
| `partitions` | array | see below; at most 1024 |
| `gpt` | object or `null` | GPT only: `used` is `"primary"`, `"backup_only"` or `"primary_only"` (which copy the reader chose); `agree` is `true` or `false` when both copies were valid and `null` otherwise |
| `notes` | array of strings | remarks and, on exit 3, the reason (`error: ...`) |

Each partition: `index` (position in this list, from 0), `offset` and `len` (bytes on the disk), `type` and `name`.

- GPT: `type` is the partition type GUID, lower case, 8-4-4-4-12 (`Guid`'s display form, first three fields little-endian
  as `docs/sources.md` records); `name` is the 36-unit name up to the first zero unit, decoded as UTF-16 with lossy
  replacement (UEFI's `CHAR16` name field is not stated to be UTF-16; `docs/sources.md` reads it as UCS-2, and the tool decodes it as UTF-16 anyway).
- MBR: `type` is the `OSType` byte as two lower-case hex digits (`"83"`); `name` is `null`. Primary records come first
  (protective and extended ones included) then logical partitions, whose type is `MbrTable::logical_types`.
- APM: `type` and `name` are the `pmParType` and `pmPartName` strings up to the first NUL, lossy UTF-8. `Apple_Free`
  entries are not partitions and are skipped. The strings are `ApmTable::labels`.

Strings are JSON-escaped; control characters, 0x7f, every Unicode bidirectional control (U+200E, U+200F, U+061C, U+202A to U+202E, U+2066 to U+2069) and U+2028 and U+2029 are written as `\uXXXX` (four lower-case hex digits). The last two groups are valid unescaped in JSON, but a viewer would reorder or split the text around them.

### Table

    kind: apm  block size: 512  disk bytes: 32768
    #  offset  length  type                 name
    0     512    1536  Apple_partition_map  Apple
    1    2048   10240  Apple_HFS            Main

A header line (kind, block size, disk bytes); for GPT a line with the copy used and whether the copies agree (`yes`,
`no`, `n/a`); one `note:` line per note; then, when there are partitions, the header row and one row each. Numbers are
right aligned. A `type` or `name` cell has every control character, every Unicode bidirectional control (U+200E, U+200F, U+061C, U+202A to U+202E, U+2066 to U+2069) and U+2028 and U+2029 replaced by `?` and is cut at 64 characters (the last
becomes `~`), so a hostile name cannot move the cursor or inject escape sequences. The table lists at most 1024 rows.

### Exit codes

| Code | Meaning | stdout |
|---|---|---|
| 0 | a table was read | the report |
| 1 | usage error, or the file could not be opened or is not a regular file (missing, a directory, a device) | nothing; one line on stderr |
| 2 | not a recognised partition table (empty file, zeros, hybrid MBR, protective MBR without GPT) | the report, `kind` `none` |
| 3 | a table was detected but refused: a reader error (`error: ...` in `notes`), a cap hit (`--max-links`, `--max-array-bytes`, the APM map cap), no valid GPT copy, an overlap, a failed read; `partitions` is empty | the report |

### Read-only and bounded

- The file is opened with `read(true)` only, and on Windows with share mode read, write and delete so a running host is
  never blocked. Reads are positioned (`seek_read`, `read_at`); the file is never read whole, never written, no other
  file is opened and nothing touches the network. A path that is not a regular file is refused before the open, so a
  FIFO cannot block it.
- Memory is bounded by the readers' own discipline (`AGENTS.md`, invariant 4): a count read from the image is checked
  against the file length and a cap before it sizes an allocation. The largest allocations are one GPT entry array
  (at most `--max-array-bytes`, and only when it lies inside the file) and the 8192-byte prefix.
- Output is bounded: at most 1024 partitions (a `truncated` note when more), names at most 36 UTF-16 units or 32 bytes.
- A diagnostic on stderr never holds the path or file bytes (an I/O error prints only its kind).

### What it deliberately does not do

It never repairs a table, restores a GPT copy, writes, or follows anything. It does not read a file system: invariant 7
(a partition table never parses a file system). It does not interpret a hybrid MBR. It does not check the CRC of a GPT
header beyond what the readers do. It does not guess the block size of an MBR (below), has no `--max-apm-blocks`,
and no machine-readable error line: a failure to open is exit 1 and stderr only. It does not open a compressed or
container format; that is the second binary.

### MBR block size

An MBR counts blocks of the disk's logical sector size, and nothing in it records that size: on the `sfdisk --sector-size 4096`
image in `docs/sources.md` ("MBR on a 4096-byte-sector disk") the sector 0 and EBR bytes have the same form as on a
512-byte disk, and reading the same file at 512 does not fail in a way that identifies the size (it reads the EBR at the wrong
offset, which may be zeros, or other data, so it may be refused or may yield wrong ranges). The probe finds a 4096-byte block size only through a GPT header, so a pure MBR
disk gives it nothing to go on. The tool therefore does not infer the size: it assumes 512 unless `--block-size 4096` is
given, and the person who knows the disk is a 4Kn disk says so. A wrong size is not detected.

### Byte-order caveats (`docs/sources.md`)

- **APM byte order (big-endian) and block unit** come from Apple's `IOApplePartitionScheme` source
  (`docs/sources.md`). No Apple-written image has been read. A file has no device block size, so 512 is assumed when
  block 0 has no `$4552`.
- **MBR LBA byte order** comes from util-linux code, not a specification. 4096-byte MBR sectors rest on one `sfdisk` image
  (`docs/sources.md`), not on a drive.
- GPT integer byte order (little-endian) and the CRC-32 variant are corroborated by one real Windows-written image
  (`docs/sources.md`, "Real-image check"), not by the specification text.
- No test here is a specification vector; none exists. The tests use hand-built images (see Tests).

### Tests

`diskkit-cli/tests/cli.rs` writes hand-built images (an MBR with one partition; a minimal GPT pair whose CRCs come from
a bit-by-bit reference; an APM with `Apple_Free`) to a unique temp directory and runs the built binary: exact JSON text,
the table, exit codes 0, 1, 2 and 3, a zero-byte file, a missing file, a directory, the 1024-partition cap, that the file
is unchanged afterwards, table sanitising, JSON escaping of the bidirectional and separator characters (exact text, and
Python's `json` module when `python3` or `python` is on the path), and `--block-size 4096` on a hand-built MBR. No real image is needed. Run from `diskkit-cli/`:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

## `diskkit-vhdx`

    diskkit-vhdx inspect [--format table|json] [--max-array-bytes N] [--max-links N] <file.vhdx>

The same flags, output and exit codes as `diskkit-cli`, over the **virtual disk** of one VHDX file: the partition table
inside the image, not the container. It opens the file read-only by positioned reads (`diskkit_cli::FileSource`), opens
it with `vhdkit::disk::Image::open`, wraps the image in an adapter that implements `diskkit::ByteSource` (length is the
image's `virtual_size`, `read_at` forwards to `Image::read_at`, out-of-range reads map to
`source::Error::OutOfRange` and any other `vhdkit` error to `source::Error::Source`), and calls
`diskkit_cli::inspect` and the same renderers. `disk_bytes` is the virtual size.

Differences in exit codes: a file that is not a usable VHDX (invalid, truncated, unsupported), and a **differencing VHDX
(one with a parent)**, are exit 3 with one line on stderr and nothing on stdout. A parent chain is refused rather than
guessed: it would need a path from the image's own parent locator, which is untrusted text, and the tool opens no other
file. `vhdkit` does not replay a pending log; neither does this tool.

### Why a second crate

`diskkit-vhdx-cli/Cargo.toml` has a path dependency, `vhdkit = { path = "../../vhdkit" }`, which resolves only when
`vhdkit` is checked out beside `diskkit`. Cargo reads every path dependency of a manifest it builds, so putting it in
`diskkit-cli` (or in the root crate, even as an optional feature) would make a clone without the sibling fail to
resolve. As a separate crate with its own `[workspace]`, it is built only on purpose: a clone without `vhdkit` builds the
root crate and `diskkit-cli`, and the default gates never see it. When `vhdkit` is published the path becomes a version
and the seam can fold into `diskkit-cli` behind a feature; that is the owner's decision.

### Tests

`diskkit-vhdx-cli/tests/vhdx.rs` includes `vhdkit`'s own hand-built image writer by path
(`../../../vhdkit/tests/common/mod.rs`, which `vhdkit` builds from its `docs/sources.md`; it is not a capture of a
Windows image) and writes small VHDX files with one present block: an MBR in virtual sector 0 (exit 0, the exact JSON), an
empty disk (exit 2), a differencing child (exit 3, stderr names it), a file of zeros (exit 3), a missing file and no
arguments (exit 1). One more test runs only when `DISKKIT_VHDX_TEST_IMAGE` names a real VHDX; unset, it returns at once.
The owner runs the real-image check.

## Plan and status

| Item | State |
|---|---|
| `diskkit-cli inspect`, JSON and table, caps, exit codes, tests | exists |
| `diskkit-vhdx inspect` over a non-differencing VHDX, exit-3 refusal of a parent, tests | exists |
| Real-image check of either binary | left (owner) |
| MBR logical partition types (`MbrTable::logical_types`) | exists |
| APM names and types without re-reading the map (`ApmTable::labels`) | exists |
| Register both crates in `PORTFOLIO.md` / `projecthub` and CI | left (coordinator) |
| `--block-size` (512 or 4096) for MBR | exists (2026-12-19) |
| `--max-apm-blocks`, a differencing chain with an explicit `--parent` | left, not planned |
| Linux run of either binary | `diskkit-cli` tests and a run on an `sfdisk`-written image (WSL, 2026-12-13); `diskkit-vhdx` left |

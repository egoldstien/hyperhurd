# fatkit

Read-only, sans-I/O reader for FAT12, FAT16 and FAT32 volumes, built from Microsoft's published FAT specification.

The crate owns no file, socket, clock or random source and contains no `unsafe` (the manifest forbids it). It is
`no_std` with `alloc` and has no dependencies. The caller supplies bytes through the `ByteSource` trait; the reader
never writes a volume, never trusts a size, count or cluster number from the image before checking it against the
volume and a cap, and treats the `FSInfo` sector as hints only.

The library (`fatkit`) and its tool (`fatkit-cli`) are on crates.io. It is an early release: see "Status" below before
relying on it.

```text
cargo add fatkit
cargo install fatkit-cli
```

## Use

```rust,no_run
use fatkit::volume::Volume;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // One volume (a partition, not a whole disk). `&[u8]` is a `ByteSource`; implement the trait for a file,
    // a memory map or a slice of a disk image to avoid loading the volume.
    let bytes = std::fs::read("volume.img")?;
    let vol = Volume::open(bytes.as_slice())?;
    println!("{:?}, {} data clusters", vol.geometry().kind, vol.geometry().cluster_count);

    for entry in vol.read_dir(vol.root())? {
        let entry = entry?;
        println!("{:>10}  {}", entry.size(), entry.name());
    }

    if let Some(file) = vol.resolve("EFI/Boot/bootx64.efi")? {
        let mut buf = vec![0u8; file.size() as usize];
        let n = vol.read_file(&file, 0, &mut buf)?;
        println!("read {n} bytes");
    }
    Ok(())
}
```

Paths are case-insensitive and may use `/` or `\`. Names are the long name when a valid long-name set preceded the
short entry, otherwise the short name (non-ASCII bytes of the OEM code page show as `_`; the raw bytes are available).
`Volume::walk` visits a whole tree with a depth cap, a cycle check and an entry budget.

## Command line

`fatkit-cli` (a separate crate in this workspace, so this crate keeps no I/O) is a read-only tool over the library:
`info`, `ls` (long names shown, `-r` for the tree), `stat`, `cat` and `extract` on a raw volume image, human or `--json`
output, with a cap on what `cat` and `extract` write that `--max-bytes` raises explicitly. `extract` never overwrites
and cleans names that come from the volume. See `fatkit-cli/README.md` for the plan.

```text
cargo run -p fatkit-cli -- info    volume.img
cargo run -p fatkit-cli -- ls -r   volume.img /EFI
cargo run -p fatkit-cli -- stat    volume.img /EFI/Boot/bootx64.efi
cargo run -p fatkit-cli -- cat     volume.img /EFI/Boot/bootx64.efi > bootx64.efi
cargo run -p fatkit-cli -- extract volume.img /EFI ./efi-copy
```

`--partition N` opens a partition of a raw GPT or MBR disk image or of a VHDX (`partitions <image>` lists them);
`--offset N --length N` selects a volume by position. Partition support is new in 0.1.1.

## Status

Every behaviour in `ROADMAP.md` is `[ok]`, meaning its tests exist and each was shown to fail when the behaviour was
broken once, except `fat.spec.source` (see "Where the specification came from"). In brief:

- boot sector and BPB, the FAT12/16/32 decision by cluster count alone (never the type string), geometry checks,
  `FSInfo` hints;
- FAT entries and chains with cycle detection that needs no memory proportional to the chain;
- directory entries, short and long names (checksum-validated), dates and times, a tree walk, path resolution, and
  file reads at any offset, and a `FileReader` for reading in order;
- hostile input: caps on directory size, depth, path length and walk length, and a counting-allocator probe
  (`fatkit-allocprobe`, a separate crate that holds the only `unsafe`) showing no allocation is sized by an image field.

Checked against volumes the crate did not make:

- three volumes built by `mkfs.vfat` and `mtools` (dosfstools) in a throwaway container, one each of FAT12, FAT16 and
  FAT32, read back exactly (`tools/make_fixtures.ps1`, `tests/mkfs_fixtures.rs`);
- the EFI system partition of a Windows Server 2025 evaluation image (`tests/real_volume.rs`), FAT32.

Not in this crate: exFAT (a different file system), writing, repair, partition tables, container formats, and any EFI
path or GUID (those belong to other crates in the same stack).

Known gaps: a volume written by Windows for FAT12 or FAT16; a shared file-system trait with the other
readers in the stack (the `Volume` API here is this crate's own); the owner's decision on lenient reading of volumes
other drivers accept but the specification calls invalid (`ROADMAP.md`, D-F5); and the specification-text question
below.

## Where the specification came from

The FAT specification text is **not in the maintainer's reference corpus**. It was fetched on 2026-12-04 by an AI
subagent from Microsoft's own download site (*FAT: General Overview of On-Disk Format*, version 1.03, 2000-12-06,
`fatgen103.doc`), converted to text with `antiword`, and then read in full by the AI agent that wrote this crate. What
that implies:

- every layout, offset and threshold in the code is traced to a numbered fact (S1 to S34) in `docs/sources.md` that was
  read from that text, not recalled from memory, and the facts were re-checked against the text by two of the agents
  that built the code;
- **no human has re-read the specification against these facts**, and the text extraction lost the document's figures
  (the tables of fields survived), so a mistake in the transcription is possible; the dosfstools and Windows volumes
  above are the independent check on it;
- the specification text is not in this repository and must not be added; its licence (section 1(e) of the agreement
  that comes with it) is scoped to firmware and boot-process uses, and whether a general-purpose reader fits that scope
  is for the owner to judge;
- the crate was written by AI agents under the maintainer's direction, with commits made without an attribution trailer
  at the maintainer's request.

## Develop

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

The allocation probe is its own crate: run `cargo test` inside `fatkit-allocprobe/`. Optional, env-gated tests:
`FATKIT_FIXTURE_DIR` (volumes from `tools/make_fixtures.ps1`, needs Docker) and `FATKIT_REAL_VOLUME` (a raw volume).

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Licence: Apache-2.0.

# Changelog

## Unreleased (after 0.1.0)

0.1.0 of `diskkit`, `diskkit-cli` and `diskkit-vhdx-cli` was published on 2026-12-05 and is immutable. The entries below
were assembled from 2026-12-04 through 2026-12-13; some are in 0.1.0 and some came after it (the `std` feature and
`FileSource` did, so `diskkit-cli` cannot package against the published `diskkit`). The next version number is the
owner's decision (0.1.1 or 0.2.0) and is not yet chosen; nothing here has been bumped.

- `ByteSource` and `Slice` (`source`), `Guid` (`guid`), CRC-32 (`crc`), partition byte ranges (`part`).
- GPT (`gpt`): header and entry-array parsing, CRC checks, overlap check, primary or backup selection with an agreement
  report. Checked against a real Windows-written disk.
- MBR (`mbr`): sector, records, validation, extended partition chains.
- Apple Partition Map (`apm`): Driver Descriptor Record, entries, map walk; the map block size from block 0
  (`apm::Layout`), old-style maps included.
- `probe`: protective-MBR check, kind detection (GPT, MBR, APM, hybrid), CRC-checked block-size probe
  (`probe_block`).
- `ByteRange::slice`, `gpt_slice`, `mbr_slice`, `apm_slice`: a partition as a `Slice` of the disk.
- `readers`: `read_mbr`, `read_apm`, `read_gpt`, `read_gpt_probing`, each bounded by caps and the source length.
- `diskkit-cli` (raw image) and `diskkit-vhdx-cli` (VHDX through `vhdkit`): `inspect <path>` prints a table or one line of JSON;
  read-only, bounded, no third-party dependencies. See `docs/cli.md`.
- `file::FileSource` behind the `std` feature (off by default): positioned, read-only reads on a regular file.
- `MbrTable::logical_types` and `ApmTable::labels` carry the types of logical partitions and the names and types of APM
  partitions; `diskkit-cli` reports them and no longer re-reads the map. Its `FileSource` is now the library's.
- MBR logical partitions checked against a table written by util-linux `sfdisk` (`docs/sources.md`).
- 4096-byte-block GPT checked against an image written by util-linux `sfdisk --sector-size 4096` (2026-12-13;
  `tests/common/gpt4096`, `docs/sources.md`).
- `readers::read_mbr_with_block_size` reads an MBR on a disk with 4096-byte logical sectors (checked against an `sfdisk
  --sector-size 4096` image, `docs/sources.md`); `read_mbr` stays at 512. `diskkit-cli` gains `--block-size 512|4096` for MBR.
- `diskkit-cli --format json` escapes bidirectional controls and U+2028/2029 as `\uXXXX`.
- Not done: the `vhdkit` adapter; a 4096-byte-block GPT from a real drive or Windows (only an `sfdisk` image); an
  Apple-written APM image. See `ROADMAP.md`.

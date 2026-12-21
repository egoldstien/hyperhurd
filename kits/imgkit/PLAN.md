# imgkit: plan

Status: shell only (2026-12-16). Nothing below is built.

## Why this exists

On 2026-12-16 the Debian GNU/Hurd image had to boot under Hyper-V. It ships as a raw disk image, Hyper-V wants a
VHD or VHDX, and `qemu-img` is not installed. `docs/seed/make-vhd.ps1` did it by copying the raw file and appending a
512-byte fixed-VHD footer (VHD spec: geometry algorithm, one's-complement checksum). `Get-VHD` accepted the result.
That is the whole of the seed: it is a PowerShell throwaway, not a design.

## Role

The `qemu-img` role in this workspace: `info`, `convert`, `check`, `resize`, later `create` and `snapshot`, between
raw, VHD, VHDX and qcow2. Writing images is the point of this crate.

## Relation to the other kits (to be agreed with their owners)

- **vhdkit** is a read-only, sans-I/O VHDX reader (its AGENTS.md invariant 3: never writes an image). Conversion and
  image creation therefore do not belong in it. imgkit would read through vhdkit and write through its own writers.
- **isokit** reads ISO 9660 / El Torito. imgkit would not duplicate it; raw-to-ISO is out of scope.
- **hyperward** creates VHDX files through WMI today and is a possible consumer of the writers.
- **qcow2** is the next format after raw to VHD. Open question: a module in imgkit, or a separate `qcow2kit` that
  imgkit depends on. Recommendation: start as a module, split when it has its own spec ladder and test corpus.

## Open decisions (owner)

1. Name. `imgkit` is already a crates.io name (found 2026-12-16 by `projecthub shells rust new`). `publish = false`
   until the owner decides; alternatives were not surveyed.
2. Shared core: a small `ByteSource`/`ByteSink` pair shared with vhdkit, or imgkit defines its own and adapts.
3. Dependencies: none so far, `no_std` + `alloc` for the format code like vhdkit, with I/O in a separate CLI crate.

## First rungs

1. Raw to fixed VHD: footer encode with the spec's geometry and checksum, tested against `Get-VHD`-accepted bytes
   (the 4000 MiB Hurd footer is the first fixture: C=8126 H=16 S=63).
2. VHD footer parse and `info` for raw and VHD.
3. Dynamic VHD and VHDX writers (needs the legacy VHD specification, which is not in any local corpus).
4. qcow2 read, then write.

# imgkit roadmap: the obligation matrix and the open decisions

Written 2026-12-16. `imgkit` is a Rust crate in the `qemu-img` role: `info`, `convert`, `check`, `resize` between raw,
VHD, VHDX and qcow2, with writing images as the point. It is a generated shell today: nothing below is built, so no
row is `[ok]`. `PLAN.md` holds the design. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub
sync` reads for Rust projects; the row id leads the Obligation cell and the milestone closes it.

Status:

- `[ok]` the named tests exist and passed, and each was shown to fail when the behaviour it checks was broken once
  (mutation run, then reverted). No row is `[ok]` yet.
- `[open]` not built, or built with an unconfirmed assumption; every named test is a `(to be written)` `#[ignore]` stub
  under `tests/` whose reason names the row id (never deleted, filled in when the row is built).

Sources. The legacy VHD specification (*Virtual Hard Disk Image Format Specification*) is **not in any local corpus**.
The only evidence for the fixed-VHD footer so far is `docs/seed/make-vhd.ps1` (written from memory of the spec) plus the
fact that Hyper-V and `Get-VHD` accepted its output for the 4000 MiB Debian GNU/Hurd image on 2026-12-16. Rows that rest
on it say `unverified` in the Anchor cell; do not treat a field layout as read until the specification is supplied and
`docs/sources.md` records it. [MS-VHDX] is read through `vhdkit` (`../vhdkit/docs/sources.md`). qcow2 has no local
source yet either (`docs/qcow2.md` is being written by another agent).

## Milestones

| Milestone | Ends with | Rows |
|---|---|---|
| M0 | Owner decisions D1 to D5 answered; the VHD specification supplied or its absence accepted | none |
| M1 | Raw to fixed VHD: footer encode, footer parse, `info` for raw and VHD | `vhd.footer.*`, `raw.info` |
| M2 | A `convert` command in a separate CLI crate, raw to fixed VHD | `cli.convert` |
| M3 | Dynamic VHD and VHDX writers | `vhd.dynamic.write`, `vhdx.write` |
| M4 | qcow2 read, then write | `qcow2.read`, `qcow2.write` |
| M5 | Every writer checked against `qemu-img` where it is installed | `oracle.qemu-img` |

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `vhd.footer.encode`: encode the 512-byte fixed-VHD footer for a raw image: cookie `conectix`, features 2, version 0x00010000, data offset all ones, original and current size, disk geometry (the spec's C/H/S algorithm, capped at 65535 x 16 x 255 sectors), disk type 2, a caller-supplied UUID and timestamp (the core has no clock or randomness), one's-complement checksum over the 512 bytes with the checksum field zero; sizes not a multiple of 512 are refused. First fixture: the 4000 MiB Hurd footer, C=8126 H=16 S=63 (M1) | `docs/seed/make-vhd.ps1`; legacy VHD specification **unverified: not in any local corpus**; Hyper-V and `Get-VHD` accepted the script's output on 2026-12-16 | `vhd_footer::the_4000_mib_footer_has_geometry_8126_16_63`; `vhd_footer::checksum_is_the_ones_complement_of_the_byte_sum`; `vhd_footer::size_not_a_multiple_of_512_is_refused`; `vhd_footer::geometry_branches_at_the_sector_count_thresholds` (all to be written; ignored stubs) |
| [open] | `vhd.footer.geometry`: the CHS geometry algorithm as its own function, covering each branch (at least 65535 x 16 x 63 sectors: 255 x 16; else 17 sectors per track, then 31 x 16, then 63 x 16), against hand-computed values for the sizes at each threshold and one value `Get-VHD` accepted (M1) | `docs/seed/make-vhd.ps1`; legacy VHD specification **unverified** | `vhd_footer::geometry_for_each_branch_by_hand`; `vhd_footer::geometry_never_exceeds_65535_cylinders` (to be written; ignored stubs) |
| [open] | `vhd.footer.parse`: parse a 512-byte footer: cookie, checksum verified, disk type known, fixed disks carry data offset all ones, current size not above the original-size field's bound; a truncated or hostile footer is an error and never a panic. The footer of a fixed VHD is the last 512 bytes of the file; a dynamic VHD also has a copy at offset 0 (M1) | legacy VHD specification **unverified: not in any local corpus** | `vhd_footer::parse_round_trips_the_encoder`; `vhd_footer::bad_cookie_or_checksum_is_refused`; `vhd_footer::truncation_and_bitflip_sweep_never_panics` (to be written; ignored stubs) |
| [open] | `info.vhd`: `info` for a VHD: format, virtual size, disk type, geometry, UUID, creation time, and the file size against the size the footer implies (a fixed VHD is the virtual size plus 512) (M1) | legacy VHD specification **unverified**; `qemu-img info` output as the shape to match (M5) | `info::vhd_reports_size_type_and_geometry`; `info::fixed_vhd_length_mismatch_is_reported` (to be written; ignored stubs) |
| [open] | `raw.info`: `info` for a raw image: virtual size equals the file size, no header, format reported as `raw` only when asked, since raw has no signature to detect; a probe never reports `raw` for a file that parses as another format (M1) | `qemu-img(1)` behaviour; **unverified** locally | `info::raw_reports_the_file_size`; `info::raw_is_never_probed_over_a_recognised_format` (to be written; ignored stubs) |
| [open] | `cli.convert`: `imgkit-cli convert <in> <out> --to <format>` in a separate crate (`imgkit-cli/`), so the core keeps `unsafe` forbidden and no I/O (the vhdkit-cli precedent): raw to fixed VHD first; never overwrites an existing output unless told; leaves no partial output on failure; the input is never the output; streams in bounded memory; supplies the clock and UUID the core asks for (M2) | `PLAN.md`; `../vhdkit/ROADMAP.md` row `vhdx.cli` as the precedent | `imgkit-cli/tests/convert.rs`: `raw_to_fixed_vhd_matches_the_footer_encoder`; `a_failure_part_way_leaves_no_output`; `the_input_is_never_the_output`; `an_existing_output_is_refused` (to be written; ignored stubs) |
| [open] | `vhd.dynamic.write`: write a dynamic VHD from raw: footer copy at offset 0, dynamic disk header, block allocation table, 2 MB blocks with per-block sector bitmaps, zero blocks left unallocated, trailing footer; round trip by reading back through imgkit's own reader. **Blocked: needs the legacy VHD specification**, which is not in any local corpus; no field is written from memory (M3) | legacy VHD specification **not found**; D2 of `../vhdkit/ROADMAP.md` (vhdkit keeps legacy VHD out) | `vhd_dynamic::raw_to_dynamic_round_trips`; `vhd_dynamic::all_zero_blocks_are_not_allocated`; `vhd_dynamic::bat_and_bitmap_layout_by_hand` (to be written; ignored stubs, blocked) |
| [open] | `vhdx.write`: write a VHDX from raw: file type identifier, two headers, two region tables, metadata table with the five required items, BAT, log left empty, CRC-32C on each checksummed structure. vhdkit **never writes** (its invariant 3), so the writer lives here; vhdkit's read-only reader is used only to check the result (open the written file and compare every byte of the virtual disk with the source). Layout from [MS-VHDX] as recovered in `../vhdkit/docs/sources.md` R1 to R12 (M3) | MS-VHDX 2.2 to 2.6 (read for vhdkit); the GUID byte order is **unverified** by the specification (vhdkit `vhdx.guid`, closed against seven real images) | `vhdx_write::written_image_opens_in_vhdkit`; `vhdx_write::virtual_disk_equals_the_source_byte_for_byte`; `vhdx_write::headers_and_region_tables_have_valid_checksums`; `vhdx_write::guid_bytes_match_the_vhdkit_mapping` (to be written; ignored stubs) |
| [open] | `qcow2.read`: read a qcow2 image (version 2 and 3): header, L1 and L2 tables, cluster size, backing file named and never opened by the core, zero clusters, unallocated clusters read as zeros, compressed clusters refused until a row says otherwise; hostile input (counts, offsets and shifts sized from the file) fails with an error, not an abort. The module-or-crate placement is D3 (M4) | qcow2 specification **not in any local corpus**; `docs/qcow2.md` (in progress, another agent) | `qcow2_read::header_fields_by_hand`; `qcow2_read::l1_l2_lookup_reads_a_mapped_cluster`; `qcow2_read::unallocated_and_zero_clusters_read_as_zeros`; `qcow2_read::hostile_counts_error_without_allocating` (to be written; ignored stubs) |
| [open] | `qcow2.write`: write a qcow2 image from raw (version 3, no compression, no encryption, no snapshots): refcount table and blocks consistent with the L2 tables, zero clusters not allocated; round trip through `qcow2.read`, and the result accepted by `qemu-img check` where it is installed (M4) | qcow2 specification **not in any local corpus**; `docs/qcow2.md` | `qcow2_write::raw_to_qcow2_round_trips`; `qcow2_write::refcounts_match_the_allocated_clusters`; `qcow2_write::zero_clusters_are_not_allocated` (to be written; ignored stubs) |
| [open] | `oracle.qemu-img`: where `qemu-img` is installed (it is **not** on this machine as of 2026-12-16, which is why the crate exists), every writer's output is checked with `qemu-img check`, `qemu-img info --output=json` and `qemu-img convert -O raw` back to the source bytes; the tests skip with a printed reason when the binary is absent and are never counted as passing then. This is the only independent oracle for VHD, VHDX and qcow2 writes, and it does not exist locally yet (M5) | `qemu-img(1)`; **unverified** locally | `oracle::fixed_vhd_is_accepted_by_qemu_img_check`; `oracle::vhdx_round_trips_through_qemu_img_convert`; `oracle::qcow2_is_accepted_by_qemu_img_check`; `oracle::skips_when_qemu_img_is_absent` (to be written; ignored stubs) |

A section number appears in an Anchor only after it was read; "unverified", "not found" and "not in any local corpus" are
said where they apply. The 2026-12-16 evidence for the fixed-VHD footer is one accepted file, not a conformance result:
`Get-VHD` and Hyper-V may accept footers the specification forbids.

## Owner decisions

| # | Decision | Recommended |
|---|---|---|
| D1 | The name. `imgkit` is already a crates.io name (found 2026-12-16 by `projecthub shells rust new`); alternatives were not surveyed; the manifest says `publish = false` | Keep `imgkit` while the crate is unpublished; survey names (crates.io, PyPI, npm, GitHub) before any publish, as vhdkit's D1 did, and decide then |
| D2 | A shared `ByteSource` / `ByteSink` pair with vhdkit, or imgkit defines its own and adapts | Its own, same shape as vhdkit's (`len`, exact `read_at`, plus a write side), with a vhdkit adapter in the CLI crate; revisit when `diskkit` owns a shared trait (isokit D1 chose the same) |
| D3 | qcow2 as a module of imgkit or a separate `qcow2kit` crate | A module now; split when it has its own source ladder and test corpus (PLAN.md's recommendation) |
| D4 | A GitHub repository for imgkit: whether, where, public or private | Decided 2026-12-16: private, https://github.com/b1tninja-labs/imgkit (created by `projecthub shells repo`); stays private until D1 is settled and one writer row is `[ok]` |
| D5 | Whether projecthub rows for imgkit may be claimed by agents (so `projecthub sync` issues on the open rows above can be taken and worked) | Yes for `vhd.footer.*`, `raw.info`, `info.vhd` and `cli.convert`; no for `vhd.dynamic.write` until the VHD specification is supplied, and no for `oracle.qemu-img` until `qemu-img` is installed |

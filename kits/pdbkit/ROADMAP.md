# pdbkit roadmap: the obligation matrix and the open decisions

Written 2026-12-22, when `pdbkit` was split out of `symkit` (renamed `symsrvkit`). The rows below moved with their code
and tests from `symkit`'s ROADMAP; their statuses are unchanged except where a row says otherwise. Rows are
`Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust projects. `symsrvkit` is the server
that depends on this crate; its `docs/protocol.md`, `docs/sources.md` and `docs/architecture.md` hold the protocol
research these rows cite, tagged `[C]`, `[M]`, `[W]` or `[U]` (`[U]` is unconfirmed, from memory: no row rests on it as `[ok]`).

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not finished; the test cell says what exists.
- `[no]` a deliberate non-goal, listed under Deliberate non-goals.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell. That id ties a row to
its GitHub issue, so do not reword the start of a row that has an issue; edit after the first 80 characters.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | proto.id-canonical: the PDB id and the PE id are formed, parsed and canonicalised in one form, case-insensitively on input (M1) | `symsrvkit` `docs/protocol.md` section 2 [U]; owner decision after M0 | `tests/keys.rs::row_proto_id_canonical` passes (2026-12-22) and pins what the crate does; open because the id text is `[U]` |
| [ok] | proto.guid-order: the on-disk 16 GUID bytes of a PDBI or RSDS record become the id text in the Windows field order (M1) | `symsrvkit` `docs/protocol.md` row 7 [M]; `msdocs:pdb-pdbi_stream` for the field | `tests/keys.rs::row_proto_guid_order` (passed 2026-12-22), and 27 real PDBs (`symsrvkit` `docs/sources.md`, 2026-12-21) |
| [open] | pe.rsds: read the CodeView RSDS record (GUID, age, PDB path) from a PE image's debug directory, PE32 and PE32+, with every offset and count bounded (M1) | `msdocs:pe-format` debug directory and debug type [C]; RSDS layout [U]; `pekit` for reuse (`own.pe-reuse`) | `tests/pe.rs::row_pe_rsds` passes (2026-12-22); open because the RSDS layout is `[U]` |
| [open] | pe.ids: TimeDateStamp and SizeOfImage give the PE id; a reproducibility entry (type 16) does not change how the id is formed (M1) | `msdocs:pe-format` file header and optional header [C] | `tests/pe.rs::row_pe_ids` passes (2026-12-22); open until the `[C]` anchor is re-read |
| [ok] | pe.limits: a hostile image (counts and RVAs out of range, overlapping entries, no sections) is refused, never read out of bounds, never sizes an allocation unchecked; a debug directory with a non-zero size that cannot be read (its address maps to no file bytes, or it holds under one 28-byte entry) is refused by this crate's choice, although `pekit` reports it as none and the PE page allows one in no section (M1) | `symsrvkit` `docs/architecture.md` section 1 | `tests/pe.rs` `row_pe_limits` (passed 2026-12-23 here; passed 2026-12-20 in `symkit` before the split) |
| [ok] | pdb.msf-big: read the Big MSF header, page map, stream directory and stream 1; bounds-check every count (M1) | `msdocs:pdb-msf` [C, non-authoritative]; its worked example disagrees with its structure (0x34, not 0x3C) | `tests/pdb.rs` `row_pdb_msf_big` (passed 2026-12-22 here; passed 2026-12-20 in `symkit` before the split) |
| [ok] | pdb.binding-key: PDBI version, signature, age and GUID; GUID only for version 20000404 and later; the lookup id uses the DBI age, which is the image's, not the PDBI age (measured 2026-12-21, `symsrvkit` `docs/sources.md`) (M1) | `msdocs:pdb-pdbi_stream`, `msdocs:pdb-dbi_stream` [C, non-authoritative] | `tests/pdb.rs` `row_pdb_binding_key` (passed 2026-12-22 here; passed 2026-12-20 in `symkit` before the split) |
| [ok] | pdb.msf-small: the small MSF variant is recognised and refused by name (M1) | `msdocs:pdb-msf` small MSF [C] | `tests/pdb.rs` `row_pdb_msf_small` (passed 2026-12-22 here; passed 2026-12-20 in `symkit` before the split) |
| [ok] | pdb.synthesised: every test buffer is synthesised from the documented layout; no Microsoft PDB or binary is vendored (M1) | `AGENTS.md` | `tests/pdb.rs` `row_pdb_synthesised` (passed 2026-12-22 here; passed 2026-12-20 in `symkit` before the split) |
| [ok] | pdb.seek-source: any `Read + Seek` stream, a `dyn` one included, is read through `SeekSource` to the same binding key as a slice, and a failing stream is an error (added in the split from `symkit`) | `src/pdb.rs` `SeekSource`; replaces the adapter that lived in `symkit`'s store | `tests/pdb.rs` `row_pdb_seek_source` (passed 2026-12-22) |

## Sibling dependencies

- `pekit`, by path (`../pekit`), for PE headers and the debug directory (`own.pe-reuse` in `symsrvkit`'s ROADMAP). CI, which
  checks out this repository alone, cannot build until `pekit` is a published or fetchable dependency.

## Deliberate non-goals

| Non-goal | Status | Revisit when |
|---|---|---|
| reading PDB type or symbol streams (names, types, addresses) | `[no]` | a named document requires it |
| portable (managed) PDBs and embedded debug data | `[no]` | a managed-code user asks; ECMA-335 would be read first |
| opening files or sockets: callers pass bytes or a `ReadAt` | `[no]` | never; that is `symsrvkit` |

## Open questions

| Id | Question | Blocks |
|---|---|---|
| `own.publish` | Publish `pdbkit` to crates.io? The name is a 0.0.1 placeholder owned by the maintainer. Until decided the crate has `publish = false` and `symsrvkit` depends on it by path (`../../../pdbkit`). Publishing also needs `pekit` published, since this crate depends on it by path. | publication |
| `own.split` | **Done 2026-12-22:** the owner approved splitting `crates/symkit/src/{key,pdb,pe}.rs` out of `symkit` (now `symsrvkit`). `PdbKeyReader` stayed in `symsrvkit` (`symsrvkit::binding`) because it implements the store's trait; this crate offers `pdb::SeekSource` instead. | answered |

## Publication checklist

- [ ] every `[open]` row above `[ok]` or moved to a named later milestone
- [ ] every `[U]` anchor promoted to a read source or struck
- [ ] `own.publish` answered

# Crate layout

A single crate: `Cargo.toml`, `src/lib.rs`, `tests/`.

- `lib.rs` is module declarations, re-exports and the crate documentation.
- `source.rs`: the `ByteSource` trait. `error.rs`: the one `Error`. `volume.rs`: descriptors and both-byte-order numbers.
  `dir.rs`: directory records. `iso.rs`: `Iso`, lookup and reads.
- SUSP and Rock Ridge are `susp.rs` and `rrip.rs`; Joliet is `joliet.rs`; dates, text fields, the path table, the boot record and the system area are `datetime.rs`, `text.rs`, `path_table.rs`, `boot_record.rs` and `sysarea.rs`; there is no
  El Torito module (`bootkit` has the parser). They are modules that read the system use field and descriptors the modules above already return; none reaches into the
  source except through `Iso`.
- Integration tests live in `tests/` and use only the public API; `tests/common/mod.rs` builds volumes from the
  standard's clauses. Stubs for unbuilt rows sit in `rockridge.rs`, `eltorito.rs`, `joliet.rs`, `misc.rs` and `real.rs`.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

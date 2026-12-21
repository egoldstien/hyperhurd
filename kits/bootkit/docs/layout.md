# Crate layout

A single crate: `Cargo.toml`, `src/lib.rs`, `tests/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Dependencies: the owner answered yes to D2 on 2026-12-19 (ROADMAP.md): published sibling crates may be
  dependencies, by a crates.io version requirement and never a path. The default library depends only on `no_std` neighbour crates and stays
  `no_std` with `alloc`. `diskkit` 0.1.0 (Apache-2.0, MSRV 1.85, no cargo features) is added as an **optional**
  dependency behind the feature `mbr-records` (off by default), because it is not `no_std`: its `readers`
  module uses `Vec` from the std prelude. It is there so `mbr.hybrid` reads partition records through
  `diskkit::mbr::Sector` and `diskkit::probe::check_protective` instead of re-parsing them. It gives the
  0xEE-plus-other-used-record verdict (`Protection::Hybrid`), the records and an overlap check, and it does not
  give an isohybrid test, a disk-size-independent bounds check, or a verified LBA byte order (its own
  `docs/sources.md` says little-endian is assumed). CI and release run `--all-features` as well as the defaults.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

## Dependencies

The library is `no_std` with `alloc` and depends on published neighbour crates only (owner answer to D2,
2026-12-19), by version, never by path. Each is added with its reason, and must itself be Apache-2.0 and need no more than Rust 1.85
and `no_std`, or else be optional behind a feature that is off by default (`diskkit`, above).

- `fatkit` 0.1.0 (Apache-2.0, `no_std` with `alloc`, MSRV 1.85, no cargo features, no dependencies of its own): decides
  FAT12/16 against FAT32 for `vbr::fat_code`, which needs the cluster-count rule of fatgen103 "FAT Type
  Determination" and must not duplicate it. Its types do not appear in `bootkit`'s public API.
- `ntfskit` 0.1.1 (crates.io, Apache-2.0, `no_std`, no dependencies of its own, no cargo features, MSRV 1.85), added
  2026-12-19: `boot::BootSector::parse` decides whether a sector is an NTFS boot sector for `vbr::ntfs_code`, so the
  BPB is not re-parsed here. It publishes no boot-code offset; 84 is a constant of this crate, from libfsntfs
  (secondary, `docs/sources.md`). Its types do not appear in `bootkit`'s public API; only its reason text does.
- `pekit` 0.1.0 (crates.io, Apache-2.0 like this crate, `no_std` with `alloc`, no cargo features, MSRV 1.85 as here), added
  2026-12-19 after owner decision D2 allowed published sibling crates. Why: PE headers and the section table are
  `pekit`'s (`PLAN.md`), and `sbat.section` and `win.bootmgr.identify` need them; this crate does not re-parse PE.
  Used for `header::Headers`, `section::SectionTable`, `bytes::slice` and `Limits` only.
- The version requirement is against the crates.io release, never a path. `pekit::Error` appears in this crate's public
  error types (`sbat::SectionError::Pe`, the error of `win::identify`), so a breaking `pekit` release is a breaking
  release here.
- A new dependency needs its reason in the commit message and a line here.

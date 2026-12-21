# Changelog

## Unreleased

- M3 (2026-12-19), built by three agents in parallel and merged: decoded 7- and 17-byte dates and the identifier text
  fields (`vd.datetime`, `vd.text-fields`); supplementary descriptors, Joliet detection (`Iso::joliet`, partial: only the
  first escape sequence is compared) and Joliet names with an explicit `Iso::lookup_in` namespace order
  (`vd.supplementary`, `joliet.detect`, `joliet.names`); path tables read and checked against the tree
  (`pt.read`), the system area (`sysarea.read`) and boot record descriptors (`vd.boot-record`); `isokit sysarea`,
  `boot` and `pt`. New `Error` variants `BadDateTime` and `BadCharacter`.

## 0.2.0 (published on crates.io)

- The rest of Rock Ridge (2026-12-13): `Iso::attributes`, `Iso::symlink`, `Iso::rock_ridge_dir`, and `lookup` through
  relocated directories; `isokit ls` shows link targets. `rrip.posix`, `rrip.symlink`, `rrip.relocation` are `[ok]`.
- Breaking: a file recorded in several sections is one `DirRecord` (new field `further_sections`, `FileSection`,
  `DirRecord::size`), and `Error::MultiExtent` is gone; reads run across the sections.

- M2, names (2026-12-13): the System Use Sharing Protocol walk (`Iso::susp`, `system_use_entries`, continuation areas
  with bounds) and Rock Ridge alternate names (`Iso::alternate_name`); `lookup` matches them before the ISO names;
  `isokit ls` prints them (control characters as `?`); `Error::BadSystemUse`. `rrip.names` is `[ok]`, `rrip.susp` `[part]`.
- `Iso::read_sector_at`: bounded reads by image sector, so `bootkit` can read an El Torito catalog and `fatkit` a boot
  image; `eltorito.*` are `[ok]`.

## 0.1.0 (published on crates.io)

- Scaffold (2026-12-05) from `projecthub shells rust new isokit`; name free on crates.io that day.
- M0 (2026-12-05): `PLAN.md`, `ROADMAP.md` (35 rows, owner decisions D1 to D8), `docs/sources.md`.
- M1 (2026-12-05): `ByteSource`; the volume descriptor set and the primary volume descriptor (both-byte-order checks,
  block size, versions); directory records and directory walking; lookup by plain ISO name; `read_file_at` and
  `read_file` with caps and volume-space checks; the extended attribute record offset; hostile-input tests. 11 rows
  `[ok]`, 1 `[part]`, 23 ignored stubs.
- The `isokit` command (`info`, `ls`, `cat`) behind the `cli` feature; `cli.info` is `[ok]`; 22 ignored stubs remain.
- crates.io preparation: `repository`, keywords, categories, an `include` allow-list, `release.yml`, `docs/publishing.md`.
- The private GitHub repository <https://github.com/b1tninja-labs/isokit> was created and pushed on 2026-12-05 at the owner's
  word (the first attempt was refused by the session's permission classifier). Visibility is unchanged: private.
- `publish = false` was removed for the 0.1.0 release (owner decision, 2026-12-05).

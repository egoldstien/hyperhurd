# efikit-cli: plan and status

Written 2026-12-05. `efikit-cli/` is a separate crate so the library keeps `no_std`, no dependencies and no I/O. The
binary is std-only, has no third-party dependency (arguments are parsed by hand), is read-only and has no write command.
Nothing is published yet.

## What it does

    efikit-cli sigs <file> [--table] [--limit N]   a db, dbx, KEK or PK payload; an authentication descriptor in front is read
    efikit-cli dbs  <file> [--table] [--limit N]   PK, KEK, db, dbx, dbt and dbr found in a variable store
    efikit-cli vars <file> [--table] [--limit N]   every variable of a store, with attribute names (NV BS RT HR AT AW EA)
    efikit-cli boot <file> [--table] [--limit N]   BootOrder, BootNext, BootCurrent, Timeout and the Boot#### options decoded

Output is one line of JSON, or with `--table` indented text with aligned columns. Every document starts with
`"verified":false` and a note: **nothing is verified**. Hashes are printed as hex, certificates and other large entries
only as lengths. Deleted variables (state other than `VAR_ADDED`) are listed by `vars` and ignored by `dbs` and `boot`.

Bounds: the file is read whole and refused above 64 MiB; lists are cut at `--limit` (default 1000) and the output says
`"truncated":true`; a corrupt tail of a store is reported as `"store_error"` while the variables before it are kept.
Exit codes: 0 ok, 2 the input is not valid, 4 usage or I/O error. Hostile input never panics (a truncation and byte-flip
sweep runs through the process boundary).

## What exists (mutation-checked, 20 tests)

`sigs`, `dbs`, `vars`, `boot`, `--table`, `--limit`, the size cap, the exit codes and the read-only guarantee.

## What is left

- A real NVRAM file to try it on (`store.real`); every test uses hand-built bytes.
- A `fv` command (list the files of a firmware volume) and an `esp` command (list the removable-media boot file and the
  vendor directories of a FAT image, over fatkit): not started, and each would add a path dependency on a sibling crate.
- Reading a file from a block device or a VHDX by partition (the vhdkit, diskkit and fatkit chain): out of scope here.
- A `--max-bytes` memory flag if 64 MiB proves too coarse.

# efikit-cli

Read-only dumps of UEFI data with the [efikit](https://crates.io/crates/efikit) library: signature lists (`db`, `dbx`, `KEK`,
`PK`), the Secure Boot databases and variables of an EDK II variable store, and boot options. One line of JSON, or a table
with `--table`. **Nothing is verified**: hashes, signatures and certificates are listed as stored.

```sh
efikit-cli sigs dbxupdate.bin
efikit-cli dbs  OVMF_VARS.fd
efikit-cli vars OVMF_VARS.fd --table
efikit-cli boot OVMF_VARS.fd --limit 100
```

Files over 64 MiB are refused; long lists are cut at `--limit` (default 1000) and marked `truncated`. Exit codes: 0 ok, 2
the input is not valid, 4 usage or I/O error.

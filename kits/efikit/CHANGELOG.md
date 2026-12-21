# Changelog

## 0.1.0 (not yet published)

First usable state, not yet published.

- `sig`: `EFI_SIGNATURE_LIST` and `EFI_SIGNATURE_DATA` (all signature type GUIDs of UEFI 2.11 32.4.1.1), lazy database
  walk, X.509 DER and `EFI_CERT_X509_SHA*` revocation views. Nothing is verified.
- `var`, `auth`: variable attributes and names, the Secure Boot variables, `WIN_CERTIFICATE`,
  `EFI_VARIABLE_AUTHENTICATION_2`, the digest pieces (never hashed). `EFI_VARIABLE_AUTHENTICATION_3` is refused.
- `fv`, `ffs`: firmware volume header, extension header and firmware file headers (large files refused).
- `varstore`: EDK II variable stores, plain and authenticated, from `VariableFormat.h` (not a UEFI or PI layout).
- `boot`: `Boot####` names, orders, `EFI_LOAD_OPTION`, device path nodes (hard drive, file path).
- `esp`: removable-media boot file names and a lookup over a caller-supplied file system.
- `efikit-cli`: `sigs`, `dbs`, `vars` and `boot` dump signature lists, the Secure Boot databases of a store, its variables
  and its boot options as JSON or a table (`docs/cli.md`).

Before release, a review fixed: the FFS walk now follows the most significant state bit (files under construction are
skipped, not returned); a variable store walk continues past a record with sound sizes and an unreadable name;
`varstore::locate` no longer panics on a huge start offset; the CLI escapes and cuts text in tables, bounds its reading
and output, reports corrupt boot data, and survives a closed pipe. Public structs and enums are `#[non_exhaustive]`.

Open: a real VM NVRAM file has not been read (`store.real`). See `ROADMAP.md` and `docs/sources.md`.

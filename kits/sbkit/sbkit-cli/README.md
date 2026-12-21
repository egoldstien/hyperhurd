# sbkit-cli

A read-only command-line front end of `sbkit`, with `efikit` (signature lists) and `pekit` (PE sections, certificate table,
Authenticode digest ranges) as path dependencies. No third-party crate, no argument-parsing crate, no `unsafe`. Published on crates.io; in the repository
its dependencies are path dependencies, so a clone needs `pekit` and `efikit` beside it (`docs/publishing.md`).

```text
sbkit-cli check [--image FILE | --digest HEX] [--db FILE] [--dbx FILE]
                [--sbat-section FILE] [--sbat-level FILE] [--json]
sbkit-cli dbx  <variable-data-file> <hex-digest>
sbkit-cli sbat <sbat-section-file> <sbatlevel-file>
```

`check` is the feature: it takes a PE image (or just a digest), the raw data of the `db` and `dbx` variables (an
`EFI_SIGNATURE_LIST` sequence, not an authenticated-variable file) and an `SbatLevel` payload, and prints each step it
took, the rule it applied (section of UEFI 2.11 or shim source), the result, and a decision, as text or with `--json`
as one JSON object. Exit status: 0 nothing revoked by the steps it can evaluate, 3 revoked (dbx hash hit or SBAT
generation below the level), 2 usage or input error.

What it **does**: computes the Authenticode SHA-256 of the image (the digest ranges are `pekit`'s), looks the digest up in
the hash entries of `db` and `dbx` (dbx wins, UEFI 2.11 32.5.3.3), counts and names the other entries, lists the image's
certificate table entries, reads the `.sbat` section and compares it with the level as shim does.

What it **does not do** (printed with every report): verify any PKCS #7 signature; build or check an X.509 chain, so no
`EFI_CERT_X509` entry is matched and no `EFI_CERT_X509_SHA*` revocation entry is evaluated; read timestamps or `dbt`;
read the mode variables; reproduce any one firmware. Because of that it answers `no-hash-decision` rather than
`allowed-by-db-hash` while `dbx` holds entries it did not check that could forbid the image (certificate entries, unless
the image is known to be unsigned). Only SHA-256 is computed from
an image; for an image signed with another digest, pass `--digest`.

Bounds: image at most 256 MiB, each database 64 MiB, SBAT text 1 MiB; at most 16 matches, certificate entries or SBAT rows
are listed per step (the rest counted); strings copied from inputs are cut at 96 characters. Hostile input exits with
status 2, never a panic (`tests/check.rs` truncates and flips a valid image and database).

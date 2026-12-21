# sbkit

Secure Boot checks as pure computation: no firmware access, no file I/O, `no_std` with `alloc`, no dependencies, no `unsafe`.

**Version 0.1.0 does exactly two things:**

1. **Digest lookup.** Given an image digest and the hash entries of `db` and `dbx` (UEFI 2.11 32.5.3.3), say whether `dbx`
   holds it (forbidden, and `dbx` wins over `db`), `db` holds it, or neither, and which entry matched.
2. **SBAT.** Parse an image's `.sbat` section and an `SbatLevel` payload and say whether any component's generation falls
   below the level, as shim does (shim's rule, not UEFI's).

**It does not:** verify any signature (no PKCS #7, no Authenticode), build or check any certificate chain, match
`EFI_CERT_X509` or `EFI_CERT_X509_SHA*` entries, read timestamps, or compute a digest. So it can never tell you that a
signed image would be *allowed*; at most that its digest is in `db` and not in `dbx`. The caller parses the databases (for
example with `efikit`) and computes the Authenticode digest (for example with `pekit`) and passes them in. Certificate,
chain and verdict rows are planned and open in `ROADMAP.md` (see each row's status); `docs/sources.md` lists the sources.
It models the UEFI policy and does not claim to reproduce any one firmware.

On the `main` branch (not yet published) there is also `evaluate`, which combines the hash, certificate, mode and SBAT
rules into one verdict with a trace, over PKCS #7, certificate and hash traits the caller implements. See
`CHANGELOG.md`.

## Use

```rust
use sbkit::hash::{Decision, HashAlg, HashEntry, decide};
use sbkit::sbat::{Verdict, evaluate, parse_image, parse_level};

// An image digest against hash entries the caller took from db and dbx.
let digest = [0xAB; 32];
let owner = [0u8; 16];
let db = [HashEntry::new(owner, HashAlg::Sha256, &digest).unwrap()];
let dbx = [HashEntry::new(owner, HashAlg::Sha256, &digest).unwrap()];
assert!(matches!(decide(&db, &dbx, HashAlg::Sha256, &digest), Decision::Forbidden(_)));
assert!(matches!(decide(&db, &[], HashAlg::Sha256, &digest), Decision::Allowed(_)));

// The `.sbat` section of an image against an `SbatLevel` payload.
let image = parse_image(b"grub,1,Free Software Foundation,grub,2.04,https://www.gnu.org/software/grub/\n").unwrap();
let level = parse_level(b"sbat,1,2026102600\nshim,4\ngrub,7\n").unwrap();
assert_eq!(
    evaluate(&image, &level),
    Verdict::Revoked { component: "grub", image: 1, level: 7 }
);
```

The command line (`sbkit-cli/`, a separate crate that uses `efikit` and `pekit`; see `sbkit-cli/README.md`). `check` takes a PE
image or a digest, `db` and `dbx` dumps and an `SbatLevel` payload and prints every step as text or JSON; it verifies no
signature and no chain:

```text
sbkit-cli check [--image FILE | --digest HEX] [--db FILE] [--dbx FILE] [--sbat-level FILE] [--json]
sbkit-cli dbx  <variable-data-file> <hex-digest>    exit 0 not in the dump, 3 in the dump, 2 error
sbkit-cli sbat <sbat-section-file> <sbatlevel-file> exit 0 pass, 3 revoked, 2 error
```

## Develop

```text
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Version history:
`CHANGELOG.md`.

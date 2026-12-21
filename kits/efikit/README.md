# efikit

Read-only, sans-I/O reader for UEFI data you already hold as bytes: Secure Boot signature lists (`PK`, `KEK`, `db`,
`dbx`), authenticated-variable descriptors, boot options and device paths, firmware volumes, EDK II variable stores,
and the EFI system partition's well-known paths. `no_std`, no dependencies, no `unsafe`.

efikit **extracts** signature data and never verifies it: no hashing, no PKCS #7, no X.509. It never talks to firmware,
`efivarfs` or the Windows API; the caller supplies the bytes (and, for the ESP, a file system view).

Status: 0.1.0, not yet on crates.io. 36 of 37 obligations in `ROADMAP.md` are built and mutation-checked; what is
unverified is listed in `docs/sources.md`.

## Use

Read a signature database, such as the data of `dbx`:

```rust
use efikit::sig::{Database, SignatureType};

// One SHA-256 list with one entry: type GUID, sizes, then owner GUID and the 32-byte hash.
let mut bytes = vec![0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28];
bytes.extend_from_slice(&(28u32 + 48).to_le_bytes()); // SignatureListSize
bytes.extend_from_slice(&0u32.to_le_bytes()); // SignatureHeaderSize
bytes.extend_from_slice(&48u32.to_le_bytes()); // SignatureSize
bytes.extend_from_slice(&[0x11; 16]); // SignatureOwner
bytes.extend_from_slice(&[0xab; 32]); // the hash

for list in Database::new(&bytes) {
    let list = list.expect("a valid list");
    assert_eq!(list.kind(), SignatureType::Sha256);
    for signature in list.signatures() {
        assert_eq!(signature.data, &[0xab; 32]);
    }
}
```

Read a boot option (`Boot0001`):

```rust
use efikit::boot::{LoadOption, device_path};

let mut data = 1u32.to_le_bytes().to_vec(); // Attributes: LOAD_OPTION_ACTIVE
data.extend_from_slice(&4u16.to_le_bytes()); // FilePathListLength
data.extend("Win".encode_utf16().chain([0]).flat_map(u16::to_le_bytes)); // Description
data.extend_from_slice(&[0x7f, 0xff, 4, 0]); // the end-of-path node

let option = LoadOption::parse(&data).unwrap();
assert!(option.description.equals("Win"));
assert_eq!(device_path(option.file_path_list).count(), 1);
```

Other entry points: `efikit::auth::AuthV2` (the `EFI_VARIABLE_AUTHENTICATION_2` descriptor), `efikit::var` (names, attributes,
the Secure Boot variables), `efikit::fv` and `efikit::ffs` (firmware volumes and files), `efikit::varstore` (EDK II variable
stores, from `VariableFormat.h`, not from UEFI or PI), and `efikit::esp` (removable-media boot file names over a file system
you supply).

## Command line

`efikit-cli/` is a separate, std-only crate (so this one keeps no I/O and no dependencies) with four read-only commands.
Each prints one line of JSON, or a table with `--table`; none verifies anything, and the output says so.

```sh
cargo run --manifest-path efikit-cli/Cargo.toml -- sigs dbxupdate.bin     # a signature-list payload
cargo run --manifest-path efikit-cli/Cargo.toml -- dbs  OVMF_VARS.fd      # PK, KEK, db, dbx in a variable store
cargo run --manifest-path efikit-cli/Cargo.toml -- vars OVMF_VARS.fd --table
cargo run --manifest-path efikit-cli/Cargo.toml -- boot OVMF_VARS.fd      # BootOrder and the Boot#### options
```

Exit codes: 0 ok, 2 invalid input, 4 usage or I/O error. Lists are cut at `--limit N` (default 1000). Plan and status:
`docs/cli.md`.

## Develop

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo doc --no-deps
```

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Changes: `CHANGELOG.md`.
No real firmware dump, NVRAM file or signed binary belongs in this repository; tests use hand-built bytes.

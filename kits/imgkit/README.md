# imgkit

Disk image conversion and inspection in Rust: raw, VHD, VHDX, later qcow2; the qemu-img role

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add imgkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

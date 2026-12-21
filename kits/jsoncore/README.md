# jsoncore

Strict, bounded, dependency-free RFC 8259 JSON codec

Status: scaffold, plan and roadmap only. Nothing here is implemented beyond `name()`; see `PLAN.md` and `ROADMAP.md`.

## Use

    cargo add jsoncore    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

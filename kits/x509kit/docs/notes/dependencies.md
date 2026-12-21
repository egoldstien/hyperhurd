# Dependencies

The manifest declares one dependency, a sibling first-party crate by relative path:

```toml
berkit = { path = "../berkit/crates/berkit" }
```

`berkit` is the DER reader (`no_std`, no allocation, no dependencies) at `D:/code/berkit/crates/berkit`, public
repository `b1tninja-labs/berkit`. This is the portfolio convention: `tlskit-der` declares
`../../berkit/crates/berkit` from a crate one level down. `python -m projecthub shells workspace --help` (read) describes
a Python mechanism only (editable installs for sibling Python projects); Cargo's own `path =` key is the Rust
equivalent, and there is no portfolio command for it.

## Consequences

- A fresh clone does not build until `berkit` is checked out at `../berkit`. AGENTS.md says so; every CI job checks both
  repositories out side by side (`x509kit/` and `berkit/` under the workspace directory, `working-directory: x509kit`).
  `tests/nostd.rs::ci_checks_the_berkit_sibling_out_beside_the_repository` fails if a cargo job lacks the checkout.
- In a git worktree the sibling must be beside the worktree. This work built in `D:/temp/claude/wt/x509kit-main`, which
  resolves `../berkit` to the existing `D:/temp/claude/wt/berkit` (a checkout of berkit at 377f1be with the same
  `crates/berkit` as `D:/code/berkit`). Nothing was edited in berkit.
- `Cargo.lock` records `berkit` as a path package; a change in berkit changes this crate's build, and berkit's tests are
  not run from here.
- `x509read` is no longer needed: this crate replaces it (`docs/notes/porting.md`).

## What berkit gives

`tlv::{Tlv, Children, Limits}` (every identifier, length, depth and content limit), `Mode::Der`, `integer`, `bitstring`,
`boolean`, `oid` (decode, arcs, the encoder used by the tests), `strings` (alphabet checks), `time` (the two RFC 5280 text
parsers and `Fields::is_calendar_date`). This crate adds the certificate walk, the extension decoders, the calendar
arithmetic and the display helpers.

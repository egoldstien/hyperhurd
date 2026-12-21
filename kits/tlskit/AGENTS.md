# Instructions for coding agents

`tlskit` is a Cargo workspace (edition 2024, MSRV 1.85). Its core, the root package `tlskit`, is a native, sans-I/O TLS and
DTLS library built from the published specifications; the first-party member crates around it (`tlskit-io`,
`tlskit-pki`, `tlskit-cli`) carry the I/O, the adapter over `pemkit` and `x509kit` and the command line. **No crate in the workspace has a
third-party dependency of any kind, dev-dependencies included**; the core depends on one first-party crate, `cryptokit`
(the cryptographic primitives, taken from crates.io; its `pki` feature, off by default, adds the first-party `x509kit`), and members depend on one another by `path` only, and the non-core member `tlskit-pki` also on the first-party sibling repositories `pemkit` and `x509kit` by relative `path` (checked out beside this repository, together with `berkit`, which they need and `tlskit-pki` does not name; `docs/notes/workspace.md`, enforced by `tests/smoke.rs`). `PLAN.md` is the
design and the ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md` the
specification spine. This file takes precedence over `D:\code\AGENTS.md` for work in this project. Read
`docs/layout.md` before adding modules.

The core is a no-I/O crate. The caller moves octets, supplies the time and the randomness, and decides trust through
an `Authenticator` it implements. Sockets, timers, clocks and files stay out of the core: they live in the members
(`docs/notes/workspace.md`, `docs/notes/tlskit-io.md`). So do certificate path validation and private-key loading. The
one piece of certificate parsing in the core is behind the `pki` feature, off by default (owner, 2026-12-13,
`ROADMAP.md` D27): the modules `spki` (a certificate's public key, SHA-256 pins) and `pin` (`SpkiPinAuthenticator`).

## Commands

Run from this directory, never from `D:\code`:

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p tlskit --all-targets -- -D warnings                  # the core without `pki`
    cargo clippy -p tlskit --all-targets --features pki -- -D warnings
    cargo test --workspace              # turns `pki` on in the core (tlskit-pki asks for it)
    cargo test -p tlskit                # the core without `pki`
    cargo test -p tlskit --features pki
    cargo doc --workspace --no-deps     # with RUSTDOCFLAGS=-D warnings
    cargo build --workspace
    cargo +1.85 build --workspace       # the MSRV build
    cargo build -p tlskit --target x86_64-unknown-none   # the core stays no_std (CI; needs the target installed)
    cargo build -p tlskit --target x86_64-unknown-none --features pki

The `build` and MSRV commands are run for `-p tlskit` in both feature states too.

`cargo test` at the root without `--workspace` runs the core package's tests only. A change inside one member may
run `-p <member>` while working, but all of the above must pass before it is done.

`python -m projecthub shells verify --rust D:/code/tlskit` runs the gate set in one pass.

## Invariants

1. **First-party only (owner, 2026-12-04).** No crate of the workspace takes a third-party dependency. The core
   `tlskit` has exactly one dependency without features, `cryptokit`, by `version` from crates.io with
   `features = ["full"]`, and one optional dependency, the first-party `x509kit` by `path` and `version`, reachable only
   through the feature `pki` (`default` is empty; owner, 2026-12-13, D27); it has no `[dev-dependencies]` or
   `[build-dependencies]`. A member may list only
   `path` dependencies on other members (`tests/smoke.rs` checks every manifest). A primitive a crate needs is
   written in `cryptokit`, from its specification, with the specification's vectors as tests. A test helper that needs
   `unsafe` has no home here; write the test without it.
2. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`. A row is `[ok]` only
   when the test it names exists and would fail if the behaviour regressed. Tests for unbuilt rows are
   `#[ignore = "not implemented: ..."]` stubs under `tests/`; fill them in, never delete them.
   `tests/roadmap_rows.rs` checks this.
3. **No code point, layout or section number from memory.** Read it through `primarysource` (`rfc_*`, `nist_*`, `itu_*`)
   and cite it in `docs/sources.md` in the same change. A claim you could not read is marked unverified. If a tool does
   not know a document, read the pinned PDF under `D:\reference` with `pdftotext` and say so.
4. **Specification text is not held here.** Cite by reference. Test vectors from a specification's own examples are
   cited by section.
5. **No secret in a log, a `Debug`, a `Display` or an error.** Key, secret, ticket and plaintext types have redacting
   `Debug`. `Error` payloads are `&'static str` and never carry input.
6. **`unsafe` is forbidden** by the shared `[workspace.lints]` table in `tlskit` and in every member crate except
   `tlskit-io`, whose single module `tlskit-io/src/os.rs` (the operating-system entropy source, owner decision
   2026-12-04) is the only place in the workspace that may contain `unsafe`, each block with a SAFETY argument
   (`tests/smoke.rs` greps for any other). The core `tlskit` is `no_std` with `alloc`: do not use `std` there; the
   members may.
7. **Secret-dependent work is constant-time** (`ROADMAP.md` D6): no branch or table index on a secret, comparisons
   through `ct`, never `==` on a MAC, tag or Finished value.
8. **Fail closed.** Any decode or verify failure yields an `Error`, a fatal alert to send, and no usable keys.
9. **Published 2026-12-05 (0.1.0): `tlskit`, `tlskit-io`, `tlskit-pki`, `tlskit-cli`.** A published version cannot be replaced: a change that should reach crates.io needs a version bump first, and a `v*` tag runs `release.yml` (the owner approves it as the `release` reviewer), so never push a tag unless a release is intended. The detached extras of the sibling repositories stay `publish = false`.
10. **No third-party peer exists in the dev set.** The traces (RFC 8448), the published vectors and the crate's own
    client and server roles are the evidence. Say so in a note rather than claiming interoperability.

## Rules

- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency. Not even for tests. Adding a workspace member is an owner decision: `tests/smoke.rs`
  fails when a crate directory is not in `members`.
- `ROADMAP.md` carries the matrix; keep the owner decisions below it as prose, not as table rows.
- Other agents own the module files (`record`, `tls13`, ...); the primitives (`hash`, `hmac`, ...) are `cryptokit`'s and
  are changed there. Add a module with the procedure in `docs/layout.md`, and touch another module's file only to fix
  a failing gate.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.

# cryptokit: plan

One home for the cryptographic primitives the Rust projects of this workspace need, so that each takes only its
pieces. What `tlskit` held has moved here (`docs/inventory.md` is the survey taken before the move), 0.1.0 is on
crates.io, and `tlskit`'s main branch depends on it; `tlskit` 0.2.0 is not published. The split below is what was
built, and the decisions it rests on are in `ROADMAP.md`.

## Split (recommended): one crate, one feature per primitive

`cryptokit` stays a single crate. `default` is everything but the legacy `sha1` and `md5` and the `selftest` and
`fips-mode` features, so that plain gates cover the code; a consumer turns defaults off and names what it takes; `full`
takes everything but `fips-mode`, which changes behaviour once a program enters the mode.

| Feature | Modules | Needs | Source |
|---|---|---|---|
| (always) | `ct`, `error`, `random`, `hash` (the `Hash` trait and `Digest`), `aead` (the `Aead` trait) | | `tlskit` |
| `sha1`, `sha2`, `sha3` | same names | | `tlskit` |
| `md5` | `md5` | | `tlskit` |
| `md4` | `md4` | | `rdpkit` (`credssp::crypto`) |
| `hmac` | `hmac` | | `tlskit` |
| `hkdf` | `hkdf` (extract and expand) | `hmac` | `tlskit` |
| `pbkdf2` | `pbkdf2` | `hmac` | `pemkit-crypt` |
| `aes` | `aes`, `cbc`, new `ctr` | | `tlskit`, new |
| `gcm` | `gcm` | `aes` | `tlskit` |
| `chacha` | `chacha` (ChaCha20, Poly1305, the AEAD) | | `tlskit` |
| `rc4`, `des` | same names | | `rdpkit` |
| `bignum` | `bignum`, private `mont` | | `tlskit` |
| `rsa` | `rsa` | `bignum` | `tlskit` |
| `ffdh` | `ffdhe`, new RFC 3526 MODP groups | `bignum` | `tlskit`, new |
| `x25519` | `x25519` | | `tlskit` |
| `ecc` | `p256`, `p384`, `p521`, `ecdsa`, private `weier` | | `tlskit` |
| `ed25519` | `ed25519` | `sha2` | new |
| `ed448` | `ed448` | `sha3` | new (a DNSSEC validator needs it: RFC 8080 section 4) |
| `mlkem` | `mlkem` | `sha3` | `tlskit` |
| `mldsa` | `mldsa` | `sha2`, `sha3` | `tlskit` |
| `lms`, `xmss` | same names | `sha2`, `sha3`; `xmss` needs `lms` | `tlskit` |

Two more features have no family of their own: `selftest` (the `selftest` module) and `fips-mode` (the `fips` module;
implies `selftest`). `md4`, `pbkdf2`, `rc4`, `des`, the `ctr` module and the RFC 3526 MODP groups are not built.
`Cargo.toml` gains a feature with the first code that needs it, not before.

**Why not a workspace of small crates.** `mont` is used by `bignum`, `ecdsa`, `ffdhe`, `rsa`, the NIST curves and
`x25519`; `ct`'s wiping types and the block buffer of `hash` are used across families. Across crate boundaries each of
those becomes a public, versioned API that nobody wants to promise. Each crate is also a name to claim, a trusted
publisher to set up and a place in the publish order. A feature gives the "take only the pieces" property without
that. What a single crate costs: one version number, so a breaking change in `mldsa` moves everything. If the
post-quantum code keeps changing its API, split `cryptokit-pq` off later and re-export it from the same path.

## What stays in tlskit

The protocol: the record layers, handshake engines, `tls`, `dtls*`, `auth`, `resume`, `exporter`, `cnsa2`, `prf` (the
TLS 1.2 PRF), `wire`, `signer` (it implements the TLS servers' `Signer` traits), `sigverify` (keyed by TLS
`SignatureScheme` code points), `error` with `Alert`, the TLS 1.2 padding functions of `cbc` and the TLS labels of
`hkdf` (`expand_label`, `derive_secret`).

## How tlskit keeps its names

`tlskit`'s main branch re-exports, so every path of its 0.1.0 stays valid:

    pub use cryptokit::{aead, aes, bignum, chacha, ct, ecdsa, ffdhe, gcm, hash, hmac, lms, md5, mldsa, mlkem, p256,
        p384, p521, rsa, sha1, sha2, sha3, x25519, xmss};
    pub mod cbc { pub use cryptokit::cbc::*; /* plus the TLS 1.2 padding functions */ }
    pub mod hkdf { pub use cryptokit::hkdf::{extract, expand}; /* plus the TLS labels */ }
    // in tls: pub use cryptokit::random::{Random, RandomError};

The paths stay; **the error type does not**. In `tlskit` 0.1.0 about fifty public functions of `bignum`, `cbc`, `ffdhe`,
`gcm`, `hkdf`, `lms`, `rsa`, `ecdsa`, `x25519`, `chacha` and `xmss`, and the `Aead` trait, return `tlskit::Error`, which
has a TLS `Alert` variant that has no place here. Since the move they return `cryptokit::Error`. `tlskit` supplies
`From<cryptokit::Error> for tlskit::Error`, so `?` keeps working; code that names the type (a `match` on the result, an
implementation of `Aead`) breaks. That is a breaking change: `tlskit` 0.2.0, not 0.1.1. `tlskit`'s rule that the core
has no dependency was amended to allow this one first-party crate (D2).

## Moving tlskit to 0.2.0

Decided 2026-12-12 (`ROADMAP.md`, D1 and D2). The inventory was read at `tlskit` `cea4ff9`; by `3e0632a` only protocol
files under `src/` had changed, so no module that moves had. Copy from `3e0632a` (D5); the `tlskit` session
checked it and will say before editing a moving module until 0.2.0 lands.

**Done** on both sides as of `tlskit` `40b138b`, apart from publishing `tlskit` 0.2.0. The lists below are the plan as it
was written. One difference: `tlskit` names `cryptokit` by `version` alone, with no `path`, so its builds take the
published crate (`tlskit/docs/notes/workspace.md` says how to build against a checkout).

Here, before `tlskit` changes:

1. Move the modules with their unit tests, integration tests and vectors, one family per commit naming the source
   commit, with each module's `docs/notes`, `docs/sources.md` entries and mutation records, and turn each `ROADMAP.md` row `[ok]` as its tests pass here.
2. Publish 0.1.0 (needs `publish = false` removed and a release workflow; neither exists).

In `tlskit`, by whoever holds that repository:

| What | Change |
|---|---|
| `AGENTS.md` invariant 1 and `tests/smoke.rs` | allow the core exactly one dependency, `cryptokit`, by `version` and `path`; add it to the sibling and CI checkout lists |
| every workflow, `release.yml` included (both its jobs) | check `cryptokit` out beside `tlskit`, as for `berkit`, `pemkit`, `x509kit` |
| the `cryptokit` dependency line | ask for `features = ["full"]`: the legacy `sha1` and `md5` are not on by default, and `tlskit` uses both |
| `src/` | delete the moved modules, re-export them ("How tlskit keeps its names"), add `From<cryptokit::Error> for Error` |
| `tests/docs_sync.rs`, `tests/path_map_sync.rs`, `tests/path_map.tsv` | they expect a `pub mod` and a source file per module; teach them about re-exports |
| `ROADMAP.md`, `docs/compliance`, `tests/roadmap_rows.rs` | rows whose tests move must cite this crate or be retired, with their issues |
| `tests/noleak.rs` | its `INVENTORY` and `WIPES` tables scan `src/` and name moved types |
| `tests/robustness.rs` `secret_dependent_branches_reviewed`, `docs/notes/secret-flow.md` | "File inventory" fingerprints every `src/*.rs`: moved rows leave it, and this crate needs a similar check |
| `tests/constant_time.rs` | imports moved modules; decide which tests move |
| the four manifests | already 0.2.0 at `b132e46` (untagged, unpublished); add the `cryptokit` dependency |
| `CHANGELOG.md` | an entry for the move, the error type change included |

Release order is the one below: `cryptokit` 0.1.0 is on crates.io before `tlskit` is tagged.

## Versions and release order

1. `cryptokit` 0.1.0: the moved code and its vectors, gates green, published. Done 2026-12-12.
2. `tlskit` 0.2.0, depending on `cryptokit = { version = "0.1.0", features = ["full"] }`. Not yet published. If
   `cryptokit`'s next release is 0.2.0, `tlskit` does not take it until that requirement is changed.
3. `tlskit-io` 0.2.0, then `tlskit-pki` 0.2.0, then `tlskit-cli` 0.2.0: the published 0.1.0 of each names `tlskit`
   `^0.1.0`.
4. The path consumers that are not published (`pemkit/extras`, `certpath/extras`, `rdpkit/tools`) get `cryptokit` from
   crates.io through `tlskit`; whether each of them builds against `tlskit` 0.2.0 has not been checked here. `rdpkit`'s
   published crate is not touched in this step.

`tlskit` 0.1.0 stays on crates.io as it is.

## Ladder

| Rung | Ends with |
|---|---|
| M0 | scaffold, inventory, sources, matrix (this) |
| M1 | owner decisions; a freeze agreed with `tlskit`; `ct`, `error`, `random`, hashes, HMAC, HKDF moved |
| M2 | symmetric ciphers moved |
| M3 | public key and post-quantum moved; 0.1.0 published; `tlskit` 0.2.0 on top of it |
| M4 | what `sshkit` needs and nobody has: Ed25519, AES-CTR, MODP groups, `bcrypt_pbkdf` |
| M5 | `rdpkit` and `pemkit-crypt` drop their copies (MD4, RC4, DES, PBKDF2) |

M4 does not wait for M3: the new primitives can be written here first.

## Not in scope

Protocols, record layers, certificates and keys on disk (`pemkit`, `x509kit`), DER (`berkit`), entropy sources and
anything that does I/O, FIPS 140 validation.

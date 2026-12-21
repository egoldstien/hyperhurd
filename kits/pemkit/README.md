# pemkit

First-party Rust PEM (RFC 7468) and private-key container reading and writing, `no_std` plus `alloc`, `unsafe` forbidden, no
I/O and no third-party dependency. The one dependency is the sibling crate `berkit` (ASN.1 BER and DER) by relative path.

## What it does

- Strict base64 and RFC 7468 text: decode and encode, many blocks per text (`pem::parse_all`), a strict mode and a lenient
  mode for text around the boundaries, labels classified by `Label`. The RFC's own figures decode and re-encode byte for byte.
- Private key containers into **neutral structs of big-endian octets**: PKCS 8 `PrivateKeyInfo` (RFC 5958), PKCS 1
  `RSAPrivateKey` (RFC 8017), SEC1 `ECPrivateKey` (RFC 5915), and the RFC 8410 Ed25519, Ed448, X25519 and X448 keys:
  `RsaPrivate`, `EcPrivate`, `CurvePrivate`, `OtherPrivate`. Strict DER by default, BER on request (`Encoding::Ber`).
- The stand-alone `SubjectPublicKeyInfo` (`PUBLIC KEY`) and bare `RSAPublicKey` (`RSA PUBLIC KEY`) as neutral pieces
  (`spki::PublicKeyInfo`: algorithm OID, parameters, key bits), parsed and written. Interpreting the key bits is `x509kit`'s
  (`docs/notes/spki.md`).
- Writers for the same containers (DER and PEM), byte-identical to OpenSSL's output for the fixtures.
- Secret fields wipe on drop (best effort, see `docs/notes/secrets.md`); `Debug` and errors show no key material.

```rust
use pemkit::oids::CurveKind;
use pemkit::{CurvePrivate, PrivateKey, key, pem, write};

// Write a PKCS #8 key as PEM text (a placeholder Ed25519 key of 32 equal octets, built from neutral parts).
let key = PrivateKey::Curve(CurvePrivate {
    kind: CurveKind::Ed25519,
    private_key: vec![7; 32],
    public_key: None,
});
let text = write::pkcs8_pem(&key).unwrap();
assert!(text.starts_with("-----BEGIN PRIVATE KEY-----
"));

// Decode the PEM block: the label and the DER octets inside (RFC 7468).
let block = pem::parse_one(&text).unwrap();
assert_eq!(block.label, "PRIVATE KEY");

// Read the PKCS #8 DER back into a neutral struct. `Debug` shows the kind and never the key octets.
match key::parse_pkcs8(&block.data, key::Encoding::Der).unwrap() {
    PrivateKey::Curve(k) => assert_eq!(k.kind, CurveKind::Ed25519),
    other => panic!("unexpected key: {other:?}"),
}
```

`key::parse_pem(text, key::Options::default())` does the last two steps for a PEM text holding a key and skips other blocks (a
certificate in a bundle). The example is compiled as a doc test (`src/lib.rs`).

## Command line

`extras/pemkit-cli` builds the `pemkit` tool over this crate: `inspect`, `convert`, `decrypt`, `fingerprint` and `check`
(`docs/cli.md`). It is a separate package and is not part of the published library.

## What it does not do

- **No cryptography** and no dependency on any crypto crate (not on `tlskit`): it does not check that `p * q = n`, that a
  scalar is in range or that a public point lies on its curve. The consumer turns the neutral struct into a key and checks it.
- **Encrypted keys are refused** (`KeyError::Encrypted`) by this crate, which contains no cryptography. PBES2 decryption (RFC 8018)
  and the legacy `Proc-Type` PEM are built in the separate package `extras/pemkit-crypt` (`ROADMAP.md` M8, `docs/notes/pemkit-crypt.md`),
  over tlskit's primitives; it needs `tlskit` checked out beside this repository.
- Not a certificate parser; `CERTIFICATE` blocks are opaque octets.
- The wipe of secrets is **best effort**, not a guarantee.

## Status

Written 2026-12-04. M0 to M4 and M6 to M7 of `ROADMAP.md` are built and tested; M5 moved to M8, the decryption extra. The tests were
mutation-checked (`docs/notes/mutation.md`). `publish = false` until the crate name is confirmed free. Where this crate
departs from a SHOULD or a MUST in an RFC, the departure is recorded in `docs/notes/pem.md` and `docs/notes/encodings.md`.

## Develop

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo build
cargo +1.85 build
```

`berkit` must be checked out beside this directory (`../berkit`); see `AGENTS.md`. Minimum supported Rust version: 1.85
(`docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

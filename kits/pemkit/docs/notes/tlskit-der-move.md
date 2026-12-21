# What moved from `tlskit-der`, and what it must now delete and keep

Source read: `D:\code\tlskit\tlskit-der\src\{base64,pem,key,error,der,oids,lib}.rs` and `tests/{pem,key,support}` on tlskit's
`main` (head fffb334 when read), plus `docs/notes/tlskit-der.md`. **Nothing in `D:\code\tlskit` was edited.** The code was
copied and then changed, not moved by a tool; `tlskit-der` still has its own copies.

## Moved into `pemkit` (copy, then reworked)

| `tlskit-der` | `pemkit` | Changes |
|---|---|---|
| `base64::{encode, decode}` | `base64` | `no_std` (`alloc`), a partial decode is wiped on error |
| `pem::{decode_all, decode_one, encode, Block, MAX_INPUT, MAX_BLOCKS}` | `pem::{parse_all, parse_one, encode, Block, ...}` | `Block.der` is `Block.data`; `Mode::{Strict, Lenient}` and `parse_all_with` added; `encode_labeled`, `Block::kind`; wipe is pemkit's own `zeroize`, not `tlskit::ct`; END-before-body logic folded into `read_body` (same behaviour) |
| `error::PemError` | `error::PemError` | same variants, `#[non_exhaustive]`, `core::error::Error` |
| `key::{from_pkcs8_der, from_rsa_pkcs1_der, from_ec_sec1_der, from_pem}` (parsing half) | `key::{parse_pkcs8, parse_rsa_pkcs1, parse_ec_sec1, parse_pem, parse_pem_all}` | return `RsaPrivate`, `EcPrivate`, `OtherPrivate` (big-endian `Vec<u8>`s) instead of tlskit types; `Encoding::{Der, Ber}`; no arithmetic; no curve restriction |
| `oids::{RSA_ENCRYPTION, EC_PUBLIC_KEY, SECP256R1, SECP384R1}` | `oids` | plus `id-ecDH`, `id-ecMQV`, secp192r1, secp224r1, secp521r1 and `NamedCurve`; re-read from the RFC text |
| `der` helpers | private `der` | over berkit in either `Mode`; constructed OCTET STRING flattening; writer helpers |
| (none) | `write`, `label`, `zeroize` | new: DER and PEM writers, label classification, `Secret` |

Behaviour that differs from `tlskit-der`: `RSA PRIVATE KEY` and `EC PRIVATE KEY` blocks are matched through `Label`; an
unknown PKCS 8 algorithm is `PrivateKey::Other`, not an error; the EC scalar length and the `p * q = n` and
`check_pair` checks are **not** done; the derived-public-key comparison is **not** done; BER is available behind `Encoding::Ber`.

## What `tlskit-der` must delete

- `src/base64.rs`, `src/pem.rs` and the `PemError` type (re-export `pemkit::PemError` if the public name must stay);
- the PKCS 8, PKCS 1 and SEC1 *parsing* in `src/key.rs` (`from_pkcs8_der`'s structure walk, `from_rsa_pkcs1_der`'s integer
  extraction, `from_ec_sec1_der`'s field walk) and the `der.rs` helpers only those used;
- `oids::{RSA_ENCRYPTION, EC_PUBLIC_KEY, SECP256R1, SECP384R1}` if nothing else uses them (`spki.rs` does today: keep them
  until `spki` moves);
- the tests that now belong to `pemkit`: `tests/pem.rs` (base64 and PEM cases), the PEM and structure parts of
  `tests/key.rs` (`pkcs8_refusals`, `sec1_refusals`, the structural half of `rsa_refusals`) and the matching parts of
  `tests/hostile.rs` (PEM damage, key prefixes and flips), and their mutation rows B1 to B5, P1 to P11, K1 to K12 structural.

## What `tlskit-der` keeps (the thin adapter) and adds

Keeps: `PrivateKey` (`Rsa(RsaPrivateKey)`, `P256`, `P384`), `spki` (`SubjectPublicKeyInfo` to `PublicKeyMaterial`, pins,
fingerprints; until the `spki` row of `pemkit`'s ROADMAP is built), `summary`, `name`, `time`, and the `Error` enum with
`Certificate`, `KeyRejected` and `Unsupported`.

Adds, in `key.rs`, a conversion from the neutral structs:

- RSA: `RsaPrivate { n, e, d, p, q, .. }` to `tlskit::rsa::RsaPrivateKey::from_be_bytes(n, e, d)`, then the `p * q = n`
  check through `tlskit::bignum` and `check_pair`, each failure `Error::KeyRejected`;
- EC: `NamedCurve::from_oid(&ec.curve_oid)`; `Secp256r1` to `p256::SecretKey::from_bytes` with the exact `SCALAR_LEN` check,
  `Secp384r1` likewise, anything else `Error::Unsupported`; if `ec.public` is `Some`, it must equal the point
  derived from the scalar (`to_sec1_uncompressed`), else `Error::Invalid`;
- `OtherPrivate` to `Error::Unsupported`; `KeyError::Encrypted` to `Error::EncryptedKey`; `KeyError::{Der, Invalid,
  Unsupported, Pem, NoKey}` to the matching `Error` variants (`NoKey` to `Invalid("no private key block in the PEM text")`).

Build plumbing: `tlskit-der/Cargo.toml` gains `pemkit = { path = "../../pemkit" }` (a sibling checkout, like berkit);
`tlskit/tests/smoke.rs`'s `SIBLINGS` list needs `("pemkit", "../../pemkit")`; tlskit's CI needs a `pemkit` checkout beside
`berkit`.

## Not verified

The adapter was **not written or compiled** (the task said not to edit tlskit). That `tlskit-der`'s existing key tests
(oracle scalars, signing with the loaded RSA key) still pass through the adapter is expected, not demonstrated.

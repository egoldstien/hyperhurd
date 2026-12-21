# pemkit: PEM and private-key containers, built from the specifications

Status (2026-12-04): **built** for PEM, base64, labels, PKCS 8 / PKCS 1 / SEC1 reading and writing, hostile-input and
no-leak suites, the RFC 8410 curve keys and the neutral `SubjectPublicKeyInfo` container (M7); decryption (PBES2 and legacy
encrypted PEM) is built as the separate package `extras/pemkit-crypt` (M8), because it needs cryptography the core must not contain. `ROADMAP.md` holds the rows and the open decisions.

## The idea

`tlskit-der` (a member of the `tlskit` workspace) grew a strict PEM codec and private-key loaders that produce `tlskit` types.
The generic half of that work has no business knowing a TLS library: `pemkit` is that half as its own crate, returning neutral
structs, so `tlskit-der`, `certpath`, a certificate tool and anything else can share it. `tlskit-der` keeps a thin adapter
(`docs/notes/tlskit-der-move.md`).

**Owner rules (2026-12-04):** first-party code only, no third-party dependency; the one allowed dependency is the sibling
first-party crate `berkit` by relative path; `no_std` plus `alloc`; `unsafe` forbidden; protocol facts only from the
specifications through `primarysource`; `pemkit` must not depend on `tlskit`.

## Scope

In:

- Strict base64 (RFC 4648 section 4) and the RFC 7468 text format, both directions, many blocks per text, with a strict and a
  lenient treatment of text outside the boundaries; label classification.
- PKCS 8 `PrivateKeyInfo` / `OneAsymmetricKey` (RFC 5958 section 2), `RSAPrivateKey` (RFC 8017 A.1.2) and `ECPrivateKey`
  (RFC 5915 section 3) into neutral structs; any other PKCS 8 algorithm as its pieces; strict DER by default and BER by option.
- The RFC 8410 private keys (Ed25519, Ed448, X25519, X448) as `CurvePrivate`.
- The stand-alone `SubjectPublicKeyInfo` and `RSAPublicKey` as neutral pieces (algorithm OID, parameters, key bits), parsed and
  written; interpreting the key bits stays in `x509kit` (`docs/notes/spki.md`).
- The same containers back to DER and PEM.
- Typed, input-free errors; bounded work on hostile input; secret fields wiped on drop (best effort).

Out, deliberately, with the reason:

| Not built | Reason |
|---|---|
| Cryptography of any kind | no dependency on a crypto crate; the consumer validates arithmetic (`p * q = n`, scalar range, point on curve) |
| Decryption of encrypted keys | not in the core: refused with a typed error; built in `extras/pemkit-crypt` over tlskit (`ROADMAP.md` M8 and D1) |
| Certificates, CRLs, requests | opaque `Block` octets; `x509read` and `certpath` read them |
| Coverage-guided fuzzing | no first-party fuzzer; replaced by the exhaustive prefix, bit-flip and shape sweeps (`docs/notes/robustness.md`) |

## The ladder

M0 spine (matrix check, build constraints, docs sync) to M1 base64, PEM and labels, to M2 the three containers, to M3 writers,
to M4 robustness and secrets, to M5 (its two decryption rows moved to M8, the extra package), with M7 holding the `SubjectPublicKeyInfo` container and the curve25519 keys.
Dependencies between rows are written in the matrix and checked by `tests/roadmap_rows.rs`.

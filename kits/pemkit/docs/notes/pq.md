# Post-quantum private keys (`src/pq.rs`), 2026-12-06

Owner goal: the CNSA 2.0 algorithms. This crate does the **encoding** of the keys, never the mathematics: it does not expand a
seed, does not run the consistency check of RFC 9935 §8 (a "both" key whose seed does not expand to its expanded key is accepted
here and must be rejected by the crate that can expand), and does not check a `publicKey` against the private key.
Sources: `docs/sources.md` ("Read for the post-quantum private keys"). Fixtures: `docs/notes/oracles.md`.

## Decision: a new variant, not a new type

`PrivateKey` is `#[non_exhaustive]`, so a new variant is a compatible addition and `PrivateKey::Pq(PqPrivate)` was added; no parallel
enum. The one behaviour change: ML-DSA, ML-KEM and SLH-DSA keys used to load as `PrivateKey::Other` and now load as `Pq`.
A consumer that matched `Other` for these algorithms (none known: `tlskit` does not read them yet) sees a different variant.
The crate is published at 0.1.0; this is a minor-version change at the next release, not made here.

## The shapes

- ML-DSA (RFC 9881 §6): the `privateKey` OCTET STRING holds a DER `CHOICE`: `[0]` implicit OCTET STRING of 32 (seed), an OCTET STRING of
  2560/4032/4896 (expanded) or a SEQUENCE of both. ML-KEM (RFC 9935 §6): the same with a 64 octet seed and 1632/2400/3168. The tag tells the
  variant (RFC 9881 §6 ¶13), never the length: a 32 octet OCTET STRING is a wrong-length expanded key, not a seed.
- SLH-DSA (RFC 9909 §7): the OCTET STRING *is* the key, `4n` octets, no `CHOICE`: `PqSecret::Raw`. The identifiers 35 to 46
  (HashSLH-DSA) use the same layout (RFC 9909 §5 ¶11).
- The parameters of the `AlgorithmIdentifier` must be absent (RFC 9881 §2 ¶8, RFC 9935 §3 ¶6, RFC 9909 §3 ¶11).
- `publicKey [1]` (version 1) must have the exact public key length when present.
- The writer writes the variant the struct holds; it refuses (`KeyError::Invalid`) a variant or length that does not fit the algorithm,
  so it never writes a malformed key. Seed-only is the RFC's recommended form; the caller decides, the writer does not convert.
- BER mode reads a constructed `expandedKey` OCTET STRING (RFC 5958 §2 ¶1) like every other key; DER refuses it.
- PEM label: `PRIVATE KEY` (RFC 7468 §10; RFC 9881 Appendix C uses it); public keys: `PUBLIC KEY`, through `spki` (`PublicKeyInfo::from_pq`).
- Secrets: `PqPrivate` wipes on drop, `Debug` of `PqPrivate` and `PqSecret` shows the algorithm, the variant and lengths only.
- `Both` with a seed that does not match the expanded key is the caller's to detect (see above).

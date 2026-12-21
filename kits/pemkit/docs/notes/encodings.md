# DER against BER for keys, and what the writers choose

Sources: RFC 5958 §2¶1 and §3¶9 (read), RFC 5915 §4¶1 (read), RFC 7468 §10 to §13 (read), `docs/sources.md`.

## The decision

RFC 5958 §2¶1: generators SHOULD use DER and **receivers MUST support BER**; §3¶9 repeats it for the encrypted payload;
RFC 5915 §4¶1: receivers SHOULD be prepared to handle BER; RFC 7468 §10: "BER (DER preferred)". So a conforming receiver
reads BER. `tlskit-der` chose strict DER only and recorded the deviation. `pemkit` implements both and **defaults to
strict DER** (`Encoding::Der`): a key that is not DER is more often damage or an attack surface than a legitimate BER
producer, and strict parsing gives one encoding per key. `Encoding::Ber` (a field of `key::Options`, an argument of
`parse_pkcs8`, `parse_rsa_pkcs1`, `parse_ec_sec1`) runs berkit's `Mode::Ber`. The owner may flip the default (D2).

## What BER mode accepts

Through berkit's BER framing: indefinite lengths, non-minimal lengths, a constructed `privateKey` OCTET STRING (X.690's
segmented form, flattened to at most 8 levels, each segment universal OCTET STRING), at any depth up to the 32-level limit.
What stays refused in BER because berkit refuses it in both modes: a non-minimal or negative INTEGER where an unsigned one is
needed. What this crate adds: a constructed `publicKey` BIT STRING is `Unsupported` (berkit has the constructed form but this
layer does not flatten bit strings). `parse_pkcs8` in BER mode also reads the inner `RSAPrivateKey` / `ECPrivateKey` in BER.

## Writers

Output is always DER. Two choices (D3):

- PKCS 8 EC: the inner `ECPrivateKey` omits its own `[0] parameters`, the `AlgorithmIdentifier` names the curve
  (RFC 5915 §1¶4 a). OpenSSL does the same; the oracle test compares byte for byte.
- SEC1 EC (`EC PRIVATE KEY`): `[0] parameters` included (RFC 5915 §3¶5: "MUST always include the parameters field").
  RFC 5915 §3¶5 read literally would also ask for them inside PKCS 8; the RFC's own §1¶4 shows the curve in the algorithm
  field, and OpenSSL omits them; recorded as an open decision.
- RSA: `rsaEncryption` with NULL parameters (RFC 8017 A.1¶2 "SHALL"), version 0 (two-prime only).
- Numbers are written from big-endian magnitudes: leading zeros dropped, a `00` sign octet added when the top bit is set.
- `publicKey [1]` is written for an `OtherPrivate` with a public key, as version 1 (RFC 5958 §2¶15); RSA and EC keys are
  written as version 0 and their `EcPrivate.public` goes inside `ECPrivateKey`.

## Reading, decisions that follow the RFC text

- PKCS 8 versions 0 and 1 (`v1`, `v2` in the RFC's names: `Version ::= INTEGER { v1(0), v2(1) }`); above 1 is `Unsupported`.
- `attributes [0]` constructed and `publicKey [1]` primitive, because the module is `IMPLICIT TAGS` (Appendix A).
  Attributes are skipped unread; `publicKey` is shape-checked and returned only for `OtherPrivate`.
- `rsaEncryption` parameters must be NULL; `id-ecPublicKey` parameters must be a `namedCurve` OID (RFC 5480 §2.1.1¶4 to ¶9:
  `implicitCurve` and `specifiedCurve` MUST NOT be used; a NULL or a SEQUENCE is `Unsupported`). `id-ecDH` and `id-ecMQV`
  (RFC 5915 §1¶4 a) come back as `OtherPrivate`.
- `ECPrivateKey`: version 1 only; the scalar octets are returned as encoded, length not checked (needs the curve order,
  not consulted); the point must start `02`, `03` or `04` (RFC 5480 §2.2¶5, "MUST be rejected"); the curve from the key and
  from the algorithm must agree.
- Multi-prime RSA (version 1) is `Unsupported`; no arithmetic is done (`p * q = n` and similar belong to the consumer).

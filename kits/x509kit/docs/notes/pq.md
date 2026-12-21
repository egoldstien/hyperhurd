# Post-quantum keys and identifiers (`src/pq.rs`, `src/cnsa2.rs`), 2026-12-06

Owner goal: the CNSA 2.0 algorithms. This crate does the **data formats**, never the cryptography. Sources and what was not read:
`docs/sources.md` ("Read for the post-quantum keys and identifiers"). Fixtures: `docs/notes/oracles.md`.

## What is typed

- `PqAlgorithm`: ML-DSA-44/65/87 (RFC 9881), ML-KEM-512/768/1024 (RFC 9935), the 12 SLH-DSA sets pure and the 12 HashSLH-DSA ones (RFC 9909),
  HSS/LMS, XMSS, XMSS^MT (RFC 9802). `from_oid`, `name`, `arcs`, `public_key_octets`, `signature_octets`, `is_signature`, `is_stateful`,
  `key_usage_verdict`. `#[non_exhaustive]`.
- `SubjectPublicKeyInfo::pq_public_key` returns `PqPublicKey { algorithm, bytes }`. Strict: parameters absent (every RFC says MUST),
  whole octets, the exact length of the parameter set; HSS, XMSS and XMSS^MT are checked structurally (`StructureKind::HashBasedKey`).
- `KeyType` gained `MlKem`, `SlhDsa`, `Hss`, `Xmss`, `XmssMt`; `SignatureScheme` gained `SlhDsa`, `Hss`, `Xmss`, `XmssMt`. Both enums are
  `non_exhaustive`, so this is additive. `StructureKind::HashBasedKey` is new (also additive). `MlDsaLevel` gained size methods. ML-DSA was
  already classified (`raw_public_key`); it still is, and agrees with `pq_public_key`.
- `algorithms_more::name` also names the identifiers of `pq::TABLE`; `oids::TABLE` is untouched.
- Signature identifiers: the parameters of SLH-DSA, HSS, XMSS and XMSS^MT must be absent (RFC 9909 §4 ¶5, RFC 9802 §7 ¶1), like ML-DSA's. An ML-KEM
  identifier as a signature algorithm is `SignatureScheme::Unknown`.

## Decisions

- **HSS key structure** is `u32 L` (1 to 8: `signed_keys<7>` of RFC 8554 §3.3 bounds the levels above the first), `u32` LMS type (5 to 24 of RFC 8554 and
  RFC 9858), `u32` LM-OTS type (1 to 16), `I[16]` and `K[m]` with `m` of the LMS type. The LM-OTS `n` and the LMS `m` are **not** required to be equal
  (no text found that says so). The key is exactly `28 + m` octets.
- **XMSS and XMSS^MT** keys are `u32` type, `root[n]`, `SEED[n]`, with `n` from the type code (RFC 8391 §8 and SP 800-208 §B.2, §B.3). The type
  codes of the XMSS^MT table beyond 0x16 and the 0x17 to 0x20 rows were read; the XMSS^MT key layout of RFC 8391 §4.2.2 was found by search and not
  read line by line (it is the XMSS layout).
- **Key usage** (a lint, never an error): ML-DSA and SLH-DSA need one of digitalSignature, nonRepudiation, keyCertSign, cRLSign and none of the five others;
  ML-KEM needs keyEncipherment and nothing else; HSS, XMSS and XMSS^MT in a CA certificate may assert the four signature bits and nothing else, in an end entity
  certificate digitalSignature, nonRepudiation and cRLSign only. A certificate without `keyUsage` has no finding. "CA" is `basicConstraints` cA.
- **Signature length** is a finding for ML-DSA and SLH-DSA (fixed by the RFC tables); HSS, XMSS and XMSS^MT signatures vary and are not judged.
- **The profile findings** are 5 new `Must` findings (56 in all, one `u64`): `pq-public-key-invalid`, `pq-key-usage-no-signature-bit`, `pq-key-usage-forbidden-bit`,
  `ml-kem-key-usage`, `pq-signature-length`.
- **`cnsa2::lint_cnsa2`** is separate from `profile::lint`: a non-CNSA certificate is not wrong. It implements
  `draft-jenkins-cnsa2-pkix-profile-08` (Independent Submission, **work in progress, not an RFC**), anchors cited as such. "Self-signed" is identical
  issuer and subject (as in `profile`). Not checked: a CRL (the same signature rule, §8, belongs to the CRL reader's caller), policy mappings processing
  (a relying party rule, certpath's).
- Not done: composite signatures (out of scope), private keys (`pemkit`), signature verification (the other agents' cryptography), the ASN.1 module
  appendices of the RFCs.

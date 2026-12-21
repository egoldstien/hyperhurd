# Algorithms, curves and PSS (`src/algorithms_more.rs`)

Added 2026-12-04 for the four open algorithm rows of `ROADMAP.md`. Additions only: `Curve` gained twelve variants (it is
`non_exhaustive`), `StructureKind` gained `KeyLength` (also `non_exhaustive`), `keys.rs` exposes three helpers to the crate. No
existing public item changed. Sources are in `docs/sources.md` (section "Algorithm identifiers and keys"); fixtures in
`docs/notes/oracles.md`.

## What is typed

- **`Curve`**: the fifteen curves of RFC 5480 2.1.1.1 (the row said "thirteen other"; the RFC lists fifteen, so twelve are new).
  `field_bits` is the number in the name. `point_octets` and `EcPublicKey::point_length_matches_curve` use `1 + ceil(bits/8)`
  (compressed) and `1 + 2*ceil(bits/8)` (uncompressed): that is SEC1, which is **not** available through `primarysource`, so the
  rule is unverified; all fifteen OpenSSL certificates agree with it.
- **`HashAlgorithm`**: md2, md5, sha1, sha224/256/384/512, sha512-224/256 (identifiers of RFC 8017 B.1, RFC 4055 2.1) plus the
  SHAKEs that RFC 8692 builds into its signature identifiers. `Unknown(oid)` keeps anything else. `allowed_in_pss` is the set
  `OAEP-PSSDigestAlgorithms` of RFC 8017 A.2.1.
- **`PssParams`**: `RSASSA-PSS-params` with defaults filled in. Decoding is lenient where the RFC says MUST accept (RFC 4055 3.1:
  an explicit default for hash, MGF or trailer; hash parameters `NULL` or absent) although strict DER (X.690 11.5, unverified)
  would forbid encoding a default. `check` applies the stated rules (hash and MGF1 hash among the seven, MGF1 only, trailer 1);
  `mgf_hash_matches_hash` and `salt_is_hash_length` are advisory; `satisfies_key` is RFC 4055 3.3 case 3.
- **`SignatureAlgorithm`**: `AlgorithmIdentifier` to `SignatureScheme` (RSA PKCS#1 v1.5, RSA-PSS with parameters, RSA-PSS-SHAKE,
  DSA, ECDSA, Ed25519, Ed448, ML-DSA or `Unknown`) with `hash`, `key_type`, `padding`, `fixed_curve`. Unknown identifiers return
  `Ok` with the identifier kept; known identifiers with parameters their RFC forbids are an error (`KeyParameters`).
- **Keys**: `raw_public_key` (Ed25519 32, Ed448 57, X25519 32, X448 56, ML-DSA 1312/1952/2592 octets, parameters absent),
  `dsa_public_key` (`Dss-Parms` optional, `y` an INTEGER), `rsa_pss_public_key` (parameters absent or `RSASSA-PSS-params`, the
  same `RSAPublicKey` as `rsaEncryption`), `key_type` (all of the above plus RSA and EC).

## Parameter rules per signature identifier

| Identifier | Rule | Source |
|---|---|---|
| md2, md5, sha1 with RSA | `NULL` | RFC 3279 2.2.1 (SHALL), RFC 8017 C |
| sha224/256/384/512 with RSA | `NULL` or absent | RFC 4055 5 (MUST be `NULL`, MUST accept absent) |
| sha512-224/256 with RSA | `NULL` | RFC 8017 C (no other source read) |
| `id-RSASSA-PSS` (signature) | present, `RSASSA-PSS-params` | RFC 4055 3.1 |
| dsa-with-sha1/224/256, ecdsa-with-SHA1/2xx, Ed25519, Ed448, ML-DSA, the four SHAKE identifiers | absent | RFC 3279 2.2.2, RFC 5758 3.1 and 3.2, RFC 8410 6, RFC 9881 2, RFC 8692 3 |

## Decisions and disagreements found in the sources

- **RFC 8017 C says `NULL` MUST be present** for sha224 to sha512 with RSA, **RFC 4055 5 says MUST accept absent.** The crate
  follows RFC 4055 for those four (accept both) and RFC 8017 for sha512-224/256 (only `NULL`), because RFC 4055 does not mention
  the latter. A certificate with the other form is an error, not a different algorithm.
- **`saltLength` default.** The ASN.1 default is 20 (RFC 4055 3.1, RFC 8017 A.2.3); RFC 8017 A.2.3 prose says the default is the
  hash length. They agree only for SHA-1. The decoder uses 20, the ASN.1 value; `salt_is_hash_length` reports the recommendation.
- **Explicit tags.** Both PKCS #1 modules declare `EXPLICIT TAGS`, so `[0]` to `[3]` wrap a full element; a primitive
  `[2] 14` is refused.
- **ML-DSA and the SHAKE identifiers** are included because RFC 9881 and RFC 8692 are current; `ecdsa-with-SHA3-*` (no RFC
  read) stays `Unknown`, as the OpenSSL fixture `alg_ecdsa_sha3` shows.
- **Hash lengths**: SHA-224 to SHA-512 from RFC 5758 2 (bits), SHAKE from RFC 8692 4.1.1, SHA-1 20 (inferred from the PSS
  default 20); SHA-512/224 and /256 are 28 and 32 from their names (unverified); MD2 and MD5 have none.
- **Positivity** of DSA `p`, `q`, `g`, `y` is this crate's rule, as for RSA (RFC 3279 states none).
- **`KeyType::Ec { curve: None }`** for an ECDSA signature: the identifiers name a hash only; the curve belongs to the key.
- `oids::TABLE` is untouched (its tests pin 82 entries to an OpenSSL cross-check); the new identifiers are in
  `algorithms_more::TABLE` and `CURVE_TABLE`, and `algorithms_more::name` falls back to `oids::name`.
- Nothing here verifies a signature, checks that a point is on a curve, or that `p` is prime.

## Not done

RSAES-OAEP keys and parameters (RFC 4055 4, not asked), ECDH/ECMQV key identifiers, RFC 8692 SHAKE hash OIDs as standalone
`AlgorithmIdentifier`s, `Dss-Sig-Value` and `Ecdsa-Sig-Value` signature decoding, private keys, composite and SLH-DSA algorithms.

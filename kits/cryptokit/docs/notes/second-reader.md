# Second reader of derived constants (ROADMAP M8)

> Carried from `tlskit` `3e0632a` `docs/notes/second-reader.md`. The TLS downgrade marker and HelloRetryRequest random rows are removed with their tests (protocol constants). The mutation list is the original's, run in `tlskit`; `DOWNGRADE_TLS12` and "HRR random" in it have no counterpart here. The mutations repeated here are in `docs/notes/cross.md`. Branch names, commit ids, dates and file names are the original's and name `tlskit` history. A test named here runs in this crate only when a file under `tests/` or `src/` holds it.

`tests/second_reader.rs` recomputes every constant table from its definition with std integer code written in the test
(a small big integer for exact integer roots, GF(2^8) brute force, the field formulas, ASCII strings, a DER encoder) and
compares the crate through public behaviour. No table is copied from `src`. The crate's private tables are reached by
building a complete reference algorithm from the recomputed tables (SHA-1, SHA-2, AES, GHASH/GCM, ChaCha20, Poly1305,
X25519 ladder, affine P-256/P-384 via `tests/common/ec.rs`) and requiring the crate to agree on many inputs.

## Sources read

- `sp800-186.txt` lines 756-878 (SP 800-186, 2023-02, 3.2.1.3 P-256 and 3.2.1.4 P-384): p as a
  power-of-two formula, h = 1, n, tr = (p+1) - h*n, a = -3, b, Gx, Gy. The hex literals in the test were checked by script
  to occur in the whitespace-stripped corpus text (every literal: tr, n, b, Gx, Gy for both curves). Seeds and `c`
  were not used (see not covered).
- `fips180-4.txt` via `tlskit`'s `docs/notes/nist-a.md` (K tables, IVs, SHA-512/t generation, rotation
  amounts). Not re-read here except: 5.3.2 text only gives SHA-224's IV as eight words; it does not state a root
  derivation. The test uses "second 32 bits of the fractional parts of the square roots of the ninth to sixteenth
  primes" (the low halves of the SHA-384 IVs) as the definition and the crate agrees: derivation unverified against
  the FIPS text, verified against the crate and against `sha224` behaviour (all lengths tried).
- SHA-1 `K` as floor(2^30 * sqrt(n)) for n = 2, 3, 5, 10 and the SHA-1 IV nibble pattern: not read from FIPS 180-4 here
  (the corpus text has the numbers, not the derivation); unverified as a statement of the standard, checked as
  arithmetic against the crate and the "abc" answer.
- `rfc_read RFC5754§2`: cite `RFC 5754 (2010-01) §2.1-§2.4`, OIDs id-sha224/256/384/512 = 2.16.840.1.101.3.4.2.{4,1,2,3}.
- `rfc_read RFC6234§1¶8`: id-sha1 = 1.3.14.3.2.26.
- `rfc_read RFC8017§9.2`: DigestInfo shape (SEQUENCE { AlgorithmIdentifier { OID, NULL }, OCTET STRING }), the nine
  printed encodings (the test builds the DER itself from the OIDs and does not paste them).
- `rfc_read RFC8439§2.3`: the four constant words (the test derives them from the ASCII string "expand 32-byte k"; the
  ASCII string is not in RFC 8439 and comes from the ChaCha definition: unverified here, equal to the RFC words);
  `RFC8439§2.5`: clamp and P = 2^130 - 5 = 3fffffffffffffffffffffffffffffffb. Errata of 2.5 (2 verified on file) not read:
  they do not concern the constants.
- SP 800-38D 6.3 polynomial x^128 + x^7 + x^2 + x + 1 and the bit order: from `tlskit`'s `docs/notes/nist-b.md` (read there).
- FIPS 197 5.1.1 and Eq. 4.x: via `tlskit`'s `docs/notes/nist-a.md` (S(0x00) = 0x63, S(0x53) = 0xed, m(x), Rcon 1..10).

## Table by table

| Table | Second computation | Reached through |
| --- | --- | --- |
| SHA-1 K, IV | isqrt(n << 60); nibble pattern | `sha1` over 16 lengths |
| SHA-256 K[64], IV | icbrt / isqrt of primes, 32 bits | `Sha256`, `Sha224` (own reference compress) |
| SHA-512 K[80], IV, SHA-384 IV | icbrt / isqrt, 64 bits | `Sha512`, `Sha384` |
| SHA-224 IV | low 32 bits of the SHA-384 root words | `Sha224` |
| SHA-512/224, SHA-512/256 IV | generation function over the reference SHA-512 | `Sha512_224`, `Sha512_256` |
| AES S-box, inverse S-box | brute-force GF(2^8) inverse + affine map | `Aes` encrypt and decrypt: 36 random keys, plus all 256 byte values |
| AES Rcon | repeated doubling | key expansion of 128, 192, 256-bit keys |
| GHASH reduction | polynomial to bit string; bitwise multiply | `Aes128Gcm`, `Aes256Gcm` seal |
| ChaCha sigma | ASCII "expand 32-byte k" | `chacha20_block` |
| Poly1305 prime, clamp mask | 2^130 - 5, RFC 8439 2.5 clamp | `poly1305` |
| RSA DigestInfo prefixes | DER built from OID arcs | `HashAlg::digest_info_prefix` (public) |
| P-256, P-384 p | 2^k formulas | `p256`/`p384` public key, ECDH |
| n, b, G, a = p - 3 | n = p + 1 - tr; Hasse; Fermat primality of p and n; G on curve; n*G = O; (n-1)G = -G | public key = d*G, ECDH x, ECDSA `sign_with_nonce` (s uses n), key range at n and n-1, rejection of a point on the b+1 curve |
| curve25519 p, a24 | 2^255 - 19; (486662 - 2) / 4 | `x25519` against a ladder over the slow arithmetic, canonical and non-canonical u |

## Mutations (src changed temporarily, test failed, reverted)

K256[0]; K512[79]; IV224[0]; IV384[0]; SHA-1 IV[4]; SHA-1 K[3]; AES affine constant 0x63; AES Rcon start; GHASH fold shift
7 to 6; ChaCha sigma word 3; RSA SHA-384 OID last arc; P-256 p, n, b, Gx; P-384 n, b; X25519 p and a24; DOWNGRADE_TLS12;
HRR random first byte (caught by `traces::rfc8448_hello_retry_request_byte_for_byte`, the hello-retry test in
`second_reader` pins the recomputation to the published bytes). Mutations that made a modulus even stopped the build in
`const` evaluation, so odd-modulus variants were run as well and caught.

## Not covered

- P-256/P-384 `b` and `G` are checked against the spec text and curve membership, not re-derived from the SEED/`c`
  generation procedure (ANSI X9.62 / SP 800-186 verifiably random procedure): not read, and the curves are not "derived".
- Group order primality is a Fermat test (bases 2, 3, 5), not a proof.
- Constants that are not derived (the AES `KEEP` masks, `M` carry-less multiply masks, `RESERVED_LABELS`) are exercised
  only by the behaviour above.

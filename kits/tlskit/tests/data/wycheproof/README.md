# Project Wycheproof vectors, transcribed

Third-party test vectors from Project Wycheproof (C2SP), <https://github.com/C2SP/wycheproof>, licensed Apache-2.0
(`LICENSE-wycheproof-apache-2.0` is the licence text of that repository, copied unchanged). They are DATA used by
`tests/wycheproof.rs`, not a dependency. `tlskit` itself is Apache-2.0 as well.

## Provenance

- Source: `git clone --depth 1 https://github.com/C2SP/wycheproof` on 2026-12-04, into `D:\reference\c2sp\wycheproof`
  (outside this repository). Commit `c0cfeee0654850a5f407628a00381e6e685227cd`, committed 2026-11-29T14:17:21-05:00.
- Files used: the `testvectors_v1/*.json` files listed in `MANIFEST.tsv`, each with its SHA-256, the number of cases in
  the source, the number converted and the number left out.
- Converter: `convert_wycheproof.py`, kept outside the repository at `D:\reference\c2sp\tools\` (SHA-256
  `2dc8951440686fad3243286fb091dd68ae8d85ba7eb288dc9ef86b3f5e94d9d6`), run as
  `python -I convert_wycheproof.py D:\reference\c2sp\wycheproof tests\data\wycheproof`. It is deterministic (no clock,
  source order kept, LF line ends). `LICENSE-wycheproof-apache-2.0` was copied from the checkout (SHA-256
  `49bbe9114e49214df2ccc324cb3ac8d1d1aa1c3a0947f94c286765e86647b32e`).
- Modification notice (Apache-2.0 section 4): the JSON was reduced to tab-separated text and some cases were left out, see
  below. Nothing was changed in a value.

## Format

One file per source file, `<source name without .json>.txt`, LF line ends:

- `@file <name>.json`, `@algorithm <Wycheproof algorithm>`, `@fields <names>`: the source file, and the per-case
  columns after the three fixed ones.
- `@thinned flag=1/N ... [maxline=M]`: present when cases were left out (see Subsetting).
- `@group k=v ...`: parameters of the following cases (key size, tag size, hash names, public key as `wx`/`wy` or
  `n`/`e`, private exponent `d`; hex without a leading `00` octet). Hex is lower case.
- A case line: `tcId <TAB> result <TAB> flags <TAB> <one column per @fields name> <TAB> comment`. `result` is Wycheproof's
  `valid`, `invalid` or `acceptable`; `flags` is comma separated (`-` for none); an empty hex field is empty text. `tcId`,
  `result`, `flags` and `comment` are copied from the source, so a failure message points back to the JSON case.

## Subsetting

Only what `tlskit` implements is converted. Out of scope, not converted:

- X.509 DER and PEM key variants (`*_pem_test`, `*_test` of ECDH in the ASN variant, `x25519_asn/jwk/pem`, `webcrypto`
  files): the crate parses no X.509. Public keys are taken from the `modulus`/`publicExponent`, `wx`/`wy`, `uncompressed`
  and ecpoint `public` fields instead.
- Hashes the crate lacks (SHA-224 for RSA, SHA-512/224, SHA-512/256, SHA-3, SHAKE), AES-GCM-SIV, XChaCha20, Ed25519, HPKE,
  AES-CCM/CBC/EAX/KW, DSA, RSA OAEP, PSS with a non-MGF1 mask or an unsupported hash (in `rsa_pss_misc` 54 cases).
- RSA key sizes and hash combinations not chosen: one key size per hash for PKCS#1 verification (2048 with SHA-256, 3072
  with SHA-384, 4096 with SHA-512), and a spread of the PSS files.

To keep the repository small (about 2.2 MB of data), runs of near-duplicate cases are thinned deterministically with
`@thinned`: for a flag `F=1/N` the 1st, N+1st, ... cases carrying `F` (first matching flag, counted over the file) are
kept. Thinned flags are those with dozens of structurally identical cases (`CounterWrap`, `SmallIv`, `EdgeCaseDoubling`,
`InvalidAsnInPadding`, `ModifiedPadding`, ...), and `maxline=2000` on three HKDF files drops the cases whose output is
longer than 2000 hex digits (the 8160-octet maximal-output cases are kept in the SHA-256 file). Checked once by comparing the flag sets of every source file with its converted file: no flag and no `result` value
that occurs in a source file is missing from its converted file.

## P-521 files (added 2026-12-05, branch `groups`)

`ecdh_secp521r1_ecpoint_test.txt`, `ecdsa_secp521r1_sha512_test.txt` and `ecdsa_secp521r1_sha512_p1363_test.txt` come from the
same checkout (commit `c0cfeee0654850a5f407628a00381e6e685227cd`, source SHA-256 values in `MANIFEST.tsv`) and the same
rules: the converter above was run with only these three emits and the thinning of the P-384 files (`EC` for the ECDH file,
`DERNOISE` for both ECDSA files). The reduced script, kept outside the repository next to the converter, has SHA-256
`37f76f6b7a843a61b7ec2e122fa29d95c89e99872a373aa9252ec938e7ea3793`; it is the converter's `emit` function followed by
those three calls. Counts: ECDH 661 in the source, 258 converted; ECDSA DER 542, 366; ECDSA P1363 318, 265. The
`ecdsa_secp521r1_sha3_512` and `shake256` files are not converted (the crate has no SHA-3). Untrusted data, like the rest.

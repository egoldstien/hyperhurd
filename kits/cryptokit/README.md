# cryptokit

Cryptographic primitives in Rust: no third-party dependency, no unsafe, `no_std` with `alloc`.

Status: 0.1.0 is on crates.io; `main` carries the draft of 0.2.0 (`CHANGELOG.md`, `RELEASE.md`). The primitives of `tlskit`
`3e0632a` are here with their tests and vectors, and `tlskit`'s main branch takes them from this crate. `ROADMAP.md` says what
is proven and what is not built. **No review or audit of any kind has been done, and the crate is not FIPS 140-3 validated.**

Start with `docs/guide.md` (which module for which protocol, the policy layer, the FIPS mode, errors, randomness, wiping) and
the crate documentation (`cargo doc --open`), which has the feature matrix and a runnable example for the most used entry
points.

## Features

One feature per primitive: 78 features besides `default` and `full` (measured on `main`, 2026-12-19; `tests/feature_matrix.rs`
keeps the table in the crate documentation complete). Everything except the legacy features and the self-tests is on by
default; take only what you need with `default-features = false`. The legacy features are `sha1`, `md5`, `md4`, `md2`, `des`,
`rc2`, `cast128`, `rc5`, `dsa`, `ecc-p192`, `kerberos`, `kerberos-camellia`, `ntlm`, `rdpsec` and `rdplic`: they are in `full`, never in
`default`. `fips-mode` is in neither.

Hashes and derivations: SHA-1, SHA-2 (with SHA-512/t), SHA-3 and SHAKE, MD5, MD4, MD2, BLAKE2, cSHAKE, KMAC and TupleHash,
HMAC, HKDF, PBKDF2 and PBKDF1, the SP 800-108 KDFs, IKEv2 `prf+`, the TLS 1.0 to 1.2 PRFs, the SSH key derivation.

`sign-verify` (on by default) makes ECDSA, DSA, Ed25519 and Ed448 verify each signature they make before returning it, as a defence against
faults in the signing computation; it costs about 3.5 times the signing time of ECDSA and EdDSA (RSA always checks its private operation).

Password and key derivation (features `scrypt`, `argon2`, `sp80056c`, `pbes`, `pkcs12` and `crc32`, all on by default):
scrypt (RFC 7914), Argon2d/i/id (RFC 9106), the SP 800-56C one-step, two-step and Concat KDFs, the PBES1, PBES2 and PBMAC1 key
derivations without ASN.1 (RFC 8018, RFC 9879) and the PKCS #12 derivation (RFC 7292). The Windows and Kerberos functions
(features `kerberos`, `ntlm`, `rdpsec`, `rdplic`) are legacy, in `full` only, and take their RC4 from the caller through
`streamcipher::StreamCipher`; the crate has no RC4. See `docs/notes/kdf-round8.md`. For RDP, `rdpsec` also holds the
little-endian RSA of the proprietary certificate and the Security Exchange, `rdplic` the MS-RDPELE licensing keys and MAC, `credssp`
(on by default, SHA-256 only) the CredSSP public-key binding hashes, and `kerberos` the PKINIT `octetstring2key`
(`docs/notes/rdp-support.md`).
(features `kerberos`, `ntlm`, `rdpsec`) are legacy, in `full` only, and apply their RC4 through
`streamcipher::StreamCipher`, which the `rc4` feature implements (or a caller's own RC4). See `docs/notes/kdf-round8.md`.
The ANSI X9.63 KDF (`x963kdf`, with the RFC 5753 `ECC-CMS-SharedInfo`) and the X9.42 ASN.1 KDF (`x942kdf`, RFC 2631 2.1.2) are in
`default`; their evidence is oracle data and hand-written DER, no document prints a vector (`docs/notes/round12-kdf-rc4.md`).

Block ciphers and modes: AES; with their own features DES and Triple DES, Camellia, ARIA, SEED, Kuznyechik, Magma, Twofish and
Serpent and the legacy RC2, CAST-128, RC5, Blowfish and IDEA (the last two, with `bcrypt_pbkdf` and the OpenSSH ChaCha20-Poly1305
construction, are the SSH ciphers of `docs/notes/ssh-ciphers.md`; none has a served specification, all are held to oracle data). Modes are generic over `cryptokit::blockcipher::BlockCipher`: `cbc`, `ctr`, `cmac`, `ccm`, `keywrap`
(feature `kw`), `cts`, `ecb`, `cfb`, `ofb`, `xcbc`, `ocb`, `siv`, `gcm-siv`, `gcm::Gmac`, and `mgm` (RFC 9058) over a 64- or
128-bit cipher. OCB, SIV, GCM-SIV and XCBC are not approved; the FIPS mode refuses them. DES is legacy and constant time by
bitslicing (one pass costs 6 us for one block and 10 us for 64, see `docs/notes/cipher.md`). RC4 (feature `rc4`, legacy, `full` only, refused in the FIPS mode) was moved from `rdpkit`; its algorithm is in no source this project can
read, so it is held to the RFC 6229 vectors and to OpenSSL (`docs/notes/round12-kdf-rc4.md`). It is not constant time. AEADs: AES-GCM, ChaCha20-Poly1305, CCM, OCB, SIV, GCM-SIV, MGM.

Round 10 adds `umac` (UMAC-32/64/96/128, RFC 4418, over AES), `ascon` (Ascon-Hash256, XOF128, CXOF128 and AEAD128, SP 800-232),
`blake3` (hash, keyed hash, derive-key, XOF) and `xaes` (XAES-256-GCM, C2SP): each its own feature, in `default` and `full`,
refused by the FIPS mode (`docs/notes/round10-umac-ascon-blake3-xaes.md`). The Ascon AEAD has no published vector in this tree.

Finite-field Diffie-Hellman (feature `ffdh`): `ffdhe` is the five groups of RFC 7919; `dh` is any `(p, g, q)` with the peer-value
rules of RFC 9846, RFC 8268, RFC 4419 and RFC 6989; `modp` names the Oakley, RFC 3526 and RFC 5114 groups. DSA (feature `dsa`, legacy,
not a default): any `(p, q, g)`, RFC 6979 nonces, verification and the RFC 2536 layouts; FIPS 186-5 approves it for
verification only, so `fips-mode` and `Policy::FIPS` refuse to sign. Parameter generation is not built.

RSA (feature `rsa`): PKCS #1 v1.5 and PSS signatures with every hash a protocol uses, RSAES-OAEP, raw RSA, Chinese-remainder
keys and key generation (`docs/notes/rsa-ext.md`).

Ed25519 (feature `ed25519`): signing from a 32-octet seed and cofactored verification; see `cryptokit::ed25519` for
exactly which signatures and keys are accepted. Ed25519ctx (a context string) and Ed25519ph (SHA-512 prehash) are there too,
with the RFC 8032 vectors.

Ed448 (feature `ed448`, which needs `sha3`): PureEdDSA over edwards448 with SHAKE256 (RFC 8032 section 5.2), signing
from a 57-octet seed and verification, under an optional context of up to 255 octets, and Ed448ph (SHAKE256 prehash). The
verification policy is that of Ed25519; see `cryptokit::ed448`.

Curves: ECDH and ECDSA over P-256, P-384, P-521 and P-224 (feature `ecc`), P-192 (feature `ecc-p192`, legacy) and the
Brainpool curves of RFC 5639 (feature `brainpool`), with SEC1 compressed points and DNSSEC's bare `X || Y`; X25519 and
X448 (feature `x448`). secp256k1 (feature `secp256k1`; its base point is derived from RFC 9591, SEC 2 is not served) and
the binary-field curves K/B-233, 283, 409 and 571 (feature `ecc-binary`, deprecated by SP 800-186, constant-time
bit-serial arithmetic, slow: a K-571 scalar multiplication takes a fraction of a second) with ECDH, ECDSA and SEC1 points;
the FIPS mode refuses both. The other SEC 2 curves (secp160r1, secp160r2, secp160k1, secp192k1, secp224k1, sect163, sect193,
sect239) are not built (their parameters are in no served specification). `docs/notes/ec-curves.md`, `docs/notes/ec-binary.md`.

GOST (features `streebog` and `gost3410`): Streebog (GOST R 34.11-2012, RFC 6986) with HMAC, and GOST R 34.10-2012 and
-2001 signatures (RFC 7091) over eight parameter sets, with the little-endian wire forms of RFC 9558, VKO, `KDF_TREE` and
`KEG` (RFC 7836, RFC 9189) and the IKEv2 shared value (RFC 9385). Signing takes the caller's nonce; there is no
deterministic mode. The hash is slow on purpose (no secret-indexed table). The ASN.1 forms and SM2, SM3 and SM4 are not
built. `docs/notes/gost.md`.

GOST, the older generation and the protocols over the ciphers (features `gost28147`, `gost341194` and `gostsym`,
in `default` and `full`): GOST 28147-89 (RFC 5830) with the S-boxes of RFC 4357 (the test set, CryptoPro A to D, the
TC26 set Z and the two hash sets) as a `BlockCipher`, with CFB, CNT with the CryptoPro key meshing, the `CNT-IMIT` MAC and
the CryptoPro key diversification and wrap; GOST R 34.11-94 (RFC 5831), so that DNSSEC algorithm 12 and DS digest type 3
(RFC 5933) work end to end; and over Kuznyechik and Magma the `ACPKM` re-keying, `CTR-ACPKM`, `ACPKM-Master`,
`OMAC-ACPKM-Master` (RFC 8645), `TLSTREE` (RFC 9189, RFC 9367), `KExp15`/`KImp15` (RFC 9189), the TLS 1.3 record
protection (RFC 9367) and the `KTREE` of the IKEv2/ESP transforms (RFC 9227, RFC 9385). GOST 28147-89 and GOST R 34.11-94
are legacy and are refused by `Policy::FIPS` and in the FIPS mode. `docs/notes/gost-symmetric.md`.

ML-KEM (FIPS 203) and ML-DSA (FIPS 204), all parameter sets; LMS/HSS and XMSS/XMSS^MT verification and signing
(RFC 8554, RFC 8391, SP 800-208).

SLH-DSA (feature `slhdsa`, which needs `sha2`, `sha3` and `hmac`): FIPS 205, all twelve parameter sets (SHA-2 and
SHAKE, 128, 192 and 256, `s` and `f`), pure and pre-hash, hedged (caller-supplied randomness) and deterministic, strict
verification, byte-exact keys and signatures. The standard has no examples and no vector file of NIST is served: the
evidence is the RFC 9909 key and certificate signature (SHA2-128s) and an independent Python oracle for all twelve
sets. `docs/notes/slhdsa.md` says what that does not prove.

Hybrid and composite (features `hybrid` and `composite`): the TLS 1.3 groups `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` (RFC 10024), the SSH methods `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and
`mlkem1024nistp384-sha384` (RFC 10042), the OpenPGP composite KEMs ML-KEM-768+X25519 and ML-KEM-1024+X448 and the composite
signatures ML-DSA-65+Ed25519 and ML-DSA-87+Ed448 (RFC 9980). RFC 9980's appendix samples are the independent evidence; the TLS
and SSH hybrids are checked against this crate's own components only. X-Wing, `sntrup761x25519` and the other drafts are not
built (no text served). `docs/notes/hybrid.md`.

## Status: what is built and how it was checked

"Published" is a vector printed in the standard or an RFC; "Wycheproof" and "ACVP" are the vendored files (Wycheproof: 210
JSON files at a pin, with a weekly drift check; ACVP: NIST ACVP-Server vectors); "oracle" is an independent implementation
(Python written from the specification text, or OpenSSL through pyca `cryptography`), always labelled as such in the test
file and never a source of constants; "self" is a check against this crate's own components, which proves consistency and
nothing else. The per-file account is `docs/vectors.md`; what is not built is `docs/notes/protocol-coverage.md`.

| Area | Features | Published | Wycheproof / ACVP | Oracle | Self only, or not verified |
|---|---|---|---|---|---|
| Hashes | `sha1` `sha2` `sha3` `md5` `md4` `md2` `blake2` `cshake` | FIPS 180-4, FIPS 202, RFC 1319, 1320, 1321, 7693, SP 800-185 | HMAC-SHA3, KMAC | SHA-3 table | |
| MAC, KDF | `hmac` `hkdf` `pbkdf2` `prf` `kbkdf` `ikeprf` `tlsprf` `sshkdf` `sp80056c` `scrypt` `argon2` | RFC 4231, 5869, 7914, 8009, 9106 | HMAC, HKDF, PBKDF2 | Argon2id table | |
| Password formats | `pbes` `pkcs12` `crc32` | RFC 9879 appendix A.1 | | PKCS #12 derivation and PBES1 files (OpenSSL) | PKCS #12 derivation has no published vector |
| Block ciphers | `aes` `des` `camellia` `aria` `seed` `kuznyechik` `magma` `rc2` `cast128` `rc5` `blowfish` `twofish` `serpent` `idea` | FIPS 197, RFC appendices | | DES and mode tables | RC5-64 and RC5-16 not built (no vectors); RC4 not built; Blowfish, Twofish, Serpent, IDEA: oracle data only |
| Modes and AEAD | `ctr` `cmac` `ccm` `kw` `cts` `gcm` `ecb` `cfb` `ofb` `xcbc` `ocb` `siv` `gcm-siv` `mgm` `chacha` | SP 800-38A to F, RFC 3394, 3610, 4493, 5297, 7253, 8439, 8452, 9058 | GCM, CCM, CMAC, key wrap, SIV, GCM-SIV, ChaCha20-Poly1305 | mode tables | AES-XTS, XChaCha20 not built |
| RSA | `rsa` | RFC 8448 signatures | 83 `rsa_*` files | OAEP, PSS and PKCS #1 tables (OpenSSL) | key generation: structural tests only |
| Finite-field DH, DSA | `ffdh` `dsa` | RFC 5114 appendix A, RFC 6979 A.2.1, A.2.2, RFC 6955 | DSA files | DSA nonce table | DSA parameter generation not built |
| Elliptic curves | `ecc` `ecc-p192` `brainpool` `x25519` `x448` | RFC 6979, 6605, 7748, 5903 | 35 ECDH and ECDSA files, X25519, X448 | Python model (349 rows) | |
| EdDSA | `ed25519` `ed448` | RFC 8032 | `ed25519_test`, `ed448_test` | Ed448 differential table | |
| Other curves | `secp256k1` `ecc-binary` | RFC 6979 appendix A.2 (binary curves), RFC 9591 (five secp256k1 points) | **not vendored, not run** | own big-integer oracles | the secp256k1 base point is derived, not read from SEC 2 |
| Post-quantum | `mlkem` `mldsa` `lms` `xmss` `slhdsa` | RFC 8554, 9802, 9909 | ML-KEM, ML-DSA, LMS | SLH-DSA oracle (all twelve sets) | no NIST SLH-DSA vector; XMSS parameter sets other than the two RFC 9802 certificates are checked against this crate's own signer |
| Hybrid, composite | `hybrid` `composite` | RFC 9980 appendices (OpenPGP) | | | TLS and SSH hybrids: self only |
| GOST | `streebog` `gost3410` `gost28147` `gost341194` `gostsym` | RFC 6986, 7091, 7836, 5831, 5933, 8645, 9189, 9227, 9367, 9385, 9558 | | 48 signatures and 15 agreements from a Python implementation | `CPDiversify` and the parts of RFC 9189 and 9367 the RFC prints only in part |
| Legacy protocols | `kerberos` `kerberos-camellia` `ntlm` `rdpsec` `rdplic` `credssp` | RFC 3961, 3962, 4556, 4757, 6803, 8009; MS-NLMP 4.2; MS-RDPBCGR 5.3.3 to 5.3.5; MS-RDPELE 5.1; MS-CSSP 3.1.5 | | encryption and checksum composition of des3 and AES-SHA1; most RDP values | RC4 is test scaffolding |

Size, measured at the commit that wrote this section: 104 public modules, 110 integration test files, 1,513 tests that
`cargo test --all-features -- --list` names (349 of them unit tests), 146 `[ok]` and 11 `[open]` rows in `ROADMAP.md`, 43
known-answer self-tests with everything on. Mutation testing and Miri run weekly (`docs/notes/assurance.md`). The code has
been read only by the people who wrote it.

## Policy

cryptokit is an implementation, not a preference: a primitive accepts what a published protocol uses (a 512-bit RSA key
for DNSSEC, an RSA exponent of 4096 bits, a truncated HMAC or GCM tag, a GCM IV of any length) and refuses what is
malformed or breaks a property every protocol needs (a point off the curve, a non-canonical Ed25519 `S`). What a
deployment refuses is a `cryptokit::policy::Policy` passed to the `*_under_policy` variants: `Policy::PERMISSIVE` (what
the plain functions do), `Policy::FIPS` (the input limits of the FIPS mode) and `Policy::CNSA2` (the algorithm set of
CNSA 2.0 as an IETF draft states it; partial). **A plain function does not refuse a weak key or hash; sign through a
policy variant if you want to be refused.** `docs/notes/policy.md` says what each module accepts and what stays refused.

## Self-tests and FIPS mode

**This crate is not FIPS 140-3 validated.** It has no CMVP certificate and no software integrity test, and nothing below
makes a product compliant.

- `selftest`: a known-answer test per approved algorithm, run on demand, and a latched error state.
- `fips-mode`: an opt-in mode, entered with `cryptokit::fips::enable()`, that runs those tests before first use, stops
  output after a failure, refuses what is not approved and tests new key pairs. Some functions that cannot return an
  error panic in it, and nothing can encrypt with AES-GCM in it.

What both do and do not do: `docs/notes/fips-selftests.md`.

## Develop

    cargo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo test --all-features
    cargo doc --no-deps

Feature matrix: `python tools/feature_matrix.py --write` regenerates it in `src/lib.rs`; `--check` fails when it is stale.

Mutation testing and Miri run weekly; what they cover and do not is in `docs/notes/assurance.md`.
The `tests/fuzz_*.rs` targets (deterministic, seedable, scalable with `CRYPTOKIT_FUZZ_ITERS`) feed every opener, verifier and
parser random, mutated, truncated and hostile-length input and check streaming against one-shot; see `docs/notes/fuzz-round10.md`.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Releasing: `RELEASE.md`.

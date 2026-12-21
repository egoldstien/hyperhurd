# Test vectors

The owner's rule (2026-12-12): all of Wycheproof and the related work comes along. Read here as: every upstream file
that applies to a primitive of this crate is run, with every case; every other file is listed with the reason; and no
check `tlskit` runs today is lost in the move.

## Wycheproof today

Counted on 2026-12-12 against `C2SP/wycheproof` `c0cfeee` (2026-11-29), `testvectors_v1/`: 359 files, 145,424 cases.
`tlskit` vendors vectors from **60 files** (13,337 cases in those files upstream, fewer after its filtering and
thinning). Upstream HEAD may have moved since.

| Family | Files upstream | Cases | Files in `tlskit` | Note |
|---|---|---|---|---|
| HMAC (SHA-1, SHA-2) | 7 | 1,212 | 4 | |
| HMAC, other hashes | 4 | 694 | 0 | includes hashes the crate has |
| HKDF | 4 | 339 | 4 | |
| PBKDF2 | 5 | 298 | 0 | comes with `kdf.pbkdf2` |
| PBES2 (PBKDF2 with AES-CBC) | 15 | not counted | 0 | composite; needs `pbkdf2` and `cbc` |
| AES-GCM | 1 | 316 | 1 | filtered |
| AES-CBC | 1 | 216 | 0 | |
| AES-CCM, AES-CMAC, AES key wrap, key wrap with padding | 4 | 552, 311, 165, 254 | 0 | `tests/wycheproof_modes.rs`, every case (2026-12-18): CCM 405 valid and 81 invalid computed, 66 refused (nonce or tag length CCM does not define); CMAC 306 computed, 5 refused (key size); KWP 254; key wrap 162, and 3 `acceptable` 8-octet wraps refused |
| ChaCha20-Poly1305 | 1 | 325 | 1 | filtered |
| X25519 | 4 | 2,104 | 1 | three are ASN.1, JWK and PEM wrappings |
| Ed25519 | 2 | 244 | 0 | `ed25519_test` run (210 cases); the conversion to X25519 is not built |
| Ed448 | 1 | 87 | 0 | `ed448_test` run (87 cases: 17 valid, 70 invalid, none acceptable) |
| ECDH P-256, P-384, P-521 | 12 | 8,758 | 3 | the rest are wrapped keys |
| ECDSA P-256, P-384, P-521 | 22 | 9,652 | 9 | |
| RSA verify | 50 | 9,699 | 14 | |
| RSA decryption | 30 | 1,457 | 2 | the OAEP files are run since 2026-12-19: see the next row |
| RSAES-OAEP (21 files and the misc file), three-prime OAEP (3), RSA-PSS with SHA-512/t and SHAKE (7), RSA signatures with SHA-224, SHA-512/t and SHA-3 (12) | 44 | 3,766 | 0 | `tests/wycheproof_rsa.rs`, every case: OAEP acceptable `SmallIntegerCiphertext` cases are asserted to decrypt, every invalid case gives the one error; every private key with `prime1` is also run as a CRT key and must agree with the `(n, e, d)` key |
| ML-KEM | 12 | 1,725 | 12 | |
| ML-DSA | 9 | 1,138 | 9 | |
| SLH-DSA | 0 | 0 | 0 | **the pinned upstream has no SLH-DSA file** (`UPSTREAM.tsv` lists every file of `testvectors_v1` at the pin); see "SLH-DSA" below |

The other files are for algorithms no row asks for (other curves, DSA, AES modes, HPKE, BLS and more); the manifest
will list them with that reason, so adding a primitive finds its vectors.

A wrapped key (ASN.1, PEM, JWK) needs a parser this crate does not have. Such a file is either run through its raw
fields or listed; it is not silently skipped.

## How they are kept

As built (the counts and the `tlskit` column above are from before the move): the applicable JSON files verbatim under `tests/data/wycheproof/`, with the upstream commit, a SHA-256
manifest and the licence file, read by a small `std` JSON reader in the tests (`tlskit` has one).

Line endings: the vendored files and the pins in `UPSTREAM.tsv` are in CRLF form (`git ls-files --eol` says `i/crlf`), while upstream publishes LF. The weekly drift check therefore hashes each upstream file after converting
LF to CRLF; hashing the raw upstream bytes made its first run (2026-12-14) report all 359 files as changed when upstream
had changed none of them. Whether to restore byte-for-byte LF files and LF pins is an open owner decision. Roughly 50 MB,
outside the published package. `tlskit` converts most files to text with a script that is not in its repository; verbatim
files need none. A test that finds no data fails; it never skips.

## SLH-DSA

No NIST ACVP SLH-DSA file is vendored and none is served by `primarysource`; FIPS 205 has no examples. What there is:

| Vector | Source | Covers |
|---|---|---|
| a private key, public key, and a 7,856-octet signature over a 363-octet tbsCertificate | RFC 9909 Appendix C, `tests/data/rfc9909_slhdsa_sha2_128s.tsv` | SLH-DSA-SHA2-128s only: key regeneration from the 4n-octet key, verification, every signature octet and every message octet flipped |
| 24 rows (12 sets, 2 keys) with three signatures each (pure deterministic, pure hedged with a context, pre-hash SHA-256 hedged), as SHA-256 of the signature | `tests/data/slhdsa_oracle.tsv`, made by `tests/data/slhdsa_oracle.py` | all twelve sets; reproduced bit for bit by the Rust code |

The oracle is a plain transcription of FIPS 205 into Python on `hashlib` and `hmac`, written by the same author from the same
text: it checks the Rust code against a second reading, not the reading against NIST. It was cross-checked with RFC 9909 (its
derived `PK.root` and its verification of the certificate signature match). ~~The other eleven sets rest on the oracle alone.~~ Since
2026-12-19 all twelve sets are also cross-checked against OpenSSL 3.5.6, a second implementation by another author, in both
directions (`tests/crosscheck_slhdsa.rs`, `tests/data/ossl_slhdsa.tsv`; section "OpenSSL 3.5.6 cross-checks" below,
`docs/notes/crosscheck-pk.md`). Still no NIST ACVP value.

## The related work

| What | Where in `tlskit` | Here |
|---|---|---|
| NIST ACVP ML-KEM, ML-DSA | `tests/data/acvp`, reduced | carried, then unreduced |
| NIST ACVP LMS | `tests/data/lms/acvp` | carried |
| RFC vectors (LMS, XMSS certificates, GCM, FFDHE primes, SHA-3 oracle) | `tests/data` | carried |
| Extra Wycheproof files | `tests/data/wycheproof` | part of the one set |
| Wider Wycheproof coverage not on `main` | branch `wycheproof-full-backup` (`61617d4`, four commits ahead) | check before moving: it has `aes_cbc_pkcs5`, `rsa_signature_2048_sha512` and `rsa_signature_3072_sha256`, which `main` does not |
| Upstream drift check, weekly | `.github/workflows/wycheproof-drift.yml` | carried |
| Constant-time, leak and second-reader tests | `constant_time`, `noleak`, `timing`, `second_reader` | the primitive cases carried |
| CAVP and ACVP through `primarysource` | not used | `docs/extras.md` |

Every backend (`docs/backends.md`) runs the same suites as the native code.

## Hashes and derivations added 2026-12-18

| What | Vectors | Kind |
|---|---|---|
| MD4 | RFC 1320 appendix A.5 (7 strings); MS-NLMP 4.2.2.1.2 | published |
| MD2 | RFC 1319 appendix A.5 (7 strings), which fail without erratum 555 | published |
| SHA-512/t | t = 224 and 256 against `Sha512_224` and `Sha512_256` and the reference of `tests/hash_speed.rs`; any other t against that file's reference compression and IV function | **no published vector for another t exists in FIPS 180-4**; the check is a second implementation by this crate's author, including the masking of a t that is not a multiple of 8 |
| BLAKE2b, BLAKE2s | RFC 7693 appendices A and B (`abc`) and appendix E (the grand hash of 48 keyed and unkeyed digests of 4 output lengths and 6 input lengths, each algorithm) | published |
| PBKDF2 | RFC 6070 (SHA-1), RFC 7914 §11 (SHA-256); Wycheproof `pbkdf2_hmacsha1`, `224`, `256`, `384` and `512` (298 cases, all valid; includes the 16,777,216-iteration case) | published |
| HMAC over SHA-3 | Wycheproof `hmac_sha3_224`, `256`, `384`, `512` (692 cases) | published; run now that the SHA-3 types implement `Hash` |
| KMAC128, KMAC256 | Wycheproof `kmac128_no_customization`, `kmac256_no_customization` (435 cases); name `"KMAC"`, `S` empty | published; cover bytepad, `right_encode (L)` and the `00` suffix. **No published vector covers a customization string, KMACXOF, cSHAKE with a name or TupleHash.** Those are checked against the definitions composed in `tests/common/base_hash_mac_kdf_sp800_185.rs`, which is the same reading by the same author |
| SP 800-108 counter mode | RFC 8009 appendix A: Kc, Ke, Ki for usage 2 (SHA-256 and SHA-384) and both PRF samples (with a context) | published |
| SP 800-108 feedback and double-pipeline | none found | checked against the pseudocode written out with `Hmac` in the test; a shared misreading is not caught |
| IKEv2 `prf+`, TLS 1.0 to 1.2 PRFs, SSH KDF | none printed in RFC 7296, 5246, 2246 or 4253, and none found by `rfc_search` | checked against the definitions written out with `Hmac` and the hashes; structural properties (prefix consistency, halves of an odd secret, the 255-block limit) |

Wycheproof files added: 11 (`pbkdf2_*` 5, `hmac_sha3_*` 4, `kmac*` 2), copied verbatim in CRLF form with the pins of
`UPSTREAM.tsv` verified, listed as `run` in `manifest/base-hash-mac-kdf.tsv`. The 15 `pbes2_*` files stay excluded: they
need the PBES2 ASN.1 parameters.

## Curves beyond P-256 and X448 (2026-12-18)

Files added, with where each came from; none was produced by this crate.

| File | What | Source |
|---|---|---|
| `tests/data/rfc6979_ecdsa.tsv` | the 50 ECDSA vectors of RFC 6979 appendix A.2.3 to A.2.7 (P-192, P-224, P-256, P-384, P-521) | copied by script from the RFC text (`rfc6979.txt` of the local mirror) |
| `tests/data/rfc6605_dnssec.tsv` | the two DNSSEC examples of RFC 6605 section 6 (a bare `X \| Y` DNSKEY and a raw `r \| s` RRSIG), with the signed data built per RFC 4034 section 3.1.8.1 | base64 of the RFC text decoded by script; the packing is the section's |
| `tests/data/ec_curves_oracle.tsv` | 7 `param` rows, 209 scalar multiples (both SEC1 forms), 70 ECDH and 70 ECDSA signatures with a given nonce, for P-224, P-192 and the five Brainpool curves | computed with Python integers from the domain parameters (SP 800-186 3.2.1.2, RFC 5114 2.4, RFC 5639 3.3 to 3.7); an independent implementation of the group law, seeded and reproducible |
| `tests/data/wycheproof/` (+35 files, +`x448_test.json`) | ECDSA secp224r1 (11), secp192r1 (2), brainpoolP224r1 to P512r1 (15); ECDH secp224r1 raw points and SPKI, brainpoolP224r1 to P512r1 SPKI; X448 | C2SP/wycheproof `c0cfeee`, CRLF form, SHA-256 equal to the pins of `UPSTREAM.tsv` (checked by `tests/vectors.rs`); moved from `excluded` to `run` in `manifest/public-key.tsv` |

The SPKI ECDH files carry keys only as DER. The runners unwrap them with a strict reader of the test
(`tests/common/ec_wycheproof.rs`: one SEQUENCE, `id-ecPublicKey`, exactly the curve's OID, a BIT STRING with no unused
bits); a key that does not unwrap is a refusal, so `invalid` cases must fail to unwrap or fail the point checks, `valid` ones
must unwrap and agree on the file's secret, and an `acceptable` one (explicit parameters and the like) is refused or, if
accepted, must agree. The PEM and JWK files stay excluded. The secp256k1, secp160, secp192k1 and secp224k1 files stay
excluded with the reason in `manifest/other.tsv` (`docs/notes/ec-curves.md`).

## Finite-field DH and DSA (2026-12-18)

| File | What | How made |
|---|---|---|
| `tests/data/rfc6979_dsa.tsv` | RFC 6979 A.2.1 (1024/160) and A.2.2 (2048/256): `p q g x y` and ten signatures each (SHA-1, -224, -256, -384, -512; "sample", "test"): `k r s` | by script from lines 1351 to 1575 of the RFC text; 32 rows |
| `tests/data/rfc5114_dh.tsv` | RFC 5114 appendix A.1 to A.3: `xA yA xB yB Z` of the three modular groups | by script from the RFC text, page furniture removed |
| `tests/data/rfc6955_dlsig.tsv` | RFC 6955 appendix C: `p q g j y seed x r s` and the 255-bit `m` | by script; the DER signature the RFC prints is rebuilt in the test |
| `tests/data/dsa_6979_oracle.tsv`, `dsa_6979_oracle.py` | 40 deterministic signatures (SHA-1 to SHA-512, two messages) over four parameter sets RFC 6979 does not publish: a 4-bit `q`, a 170-bit `q` with a 512-bit `p`, RFC 5114's 2048/224 and 2048/256 | **our own oracle**, not a published vector: `dsa_6979_oracle.py` is an independent rendering of RFC 6979 3.2 in Python with `hmac` and `hashlib`, which first reproduces the 20 RFC vectors, then signs. It reads `rfc6979_dsa.tsv` and a `groups.json` of the extracted RFC 5114 groups that is not kept: regenerate the table by extracting that first |
| `tests/data/wycheproof/dsa_*_test.json` (8 files) | Project Wycheproof DSA verification: 2048/224 with SHA-224 and SHA-256, 2048/256 and 3072/256 with SHA-256, DER and P1363: 588 `valid`, 1364 `invalid`, 4 `acceptable` | verbatim, SHA-256 equal to `UPSTREAM.tsv`. Moved from `excluded` to `run` in `manifest/other.tsv` and `public-key.tsv`; counts in `RUN` |

The four `acceptable` cases are `MissingZero` (a DER INTEGER without the leading zero a set top bit needs); they are
refused, and `judge(.., Some(false))` says so. Every other case of every file is executed (`wycheproof_dsa.rs`).

**Not found:** NIST CAVP or ACVP DSA vectors (`docs/extras.md`: the `cavp` collection has no data on this machine, and no
DSA set is in `tests/data/acvp`); a Wycheproof DH or FFDHE file at the pinned commit. The DH constants are checked by
formula and primality instead (`tests/dh.rs`), and the key agreement by RFC 5114 appendix A and by `ffdhe`.

## Vector sets added with the block cipher modes (2026-12-18)

Everything but the oracle set is a published value, read through `primarysource`; `docs/sources.md` lists the sections.

| Set | File or place | Cases | Source |
|---|---|---|---|
| Single DES known answers | `tests/data/sp800_20_des.tsv` | 171: table A.1 (64, every plaintext bit), A.2 (56, every key bit), A.3 (32, the permutation test), A.4 (19, the substitution tables) | NIST SP 800-20 appendix A, text of the withdrawn document as served; the 14 rows 0 to 13 of A.4 are interleaved with their keys in that text and were paired in order of appearance, which all 14 confirm. The tables were run with `KEY1 = KEY2 = KEY3`, so each row is also run as Triple DES with the key three times |
| Three-key Triple DES | `tests/cipher.rs::des` | 9 `DR` values | RFC 3961 appendix A.3: `K2 = E(K1)` and `K3 = E(K2)` under nine independent key bundles (the first block needs n-fold, not built) |
| Triple DES ECB, CBC, CTR, CMAC | `tests/data/oracle_des_modes.tsv` | 50 (8, 8, 17, 16 and 1 extra counter that wraps) | **Oracle, not published**: Python `cryptography` 46.0.7 over OpenSSL 3.5.6 for ECB, CBC and CMAC with 24-octet and 16-octet keys, and for CTR its ECB over the counter blocks (the oracle has no 3DES-CTR). No standard in the served corpus gives a Triple DES CBC, CTR or CMAC vector |
| AES-CTR | `tests/data/rfc3686_ctr.txt`; `tests/cipher.rs::ctr` | 9; 3 | RFC 3686 section 6; SP 800-38A F.5.1, F.5.3, F.5.5 |
| AES-CMAC, AES-CMAC-PRF-128 | `tests/cipher.rs::cmac` | 4 and 3 | RFC 4493 section 4; RFC 4615 section 4 |
| AES-CCM | `tests/cipher.rs::ccm` | 4 and 4 | SP 800-38C appendix C.1 to C.4 (C.4 has 65 536 octets of additional data, built from the 256-octet pattern the document describes); RFC 3610 section 8, packet vectors 1 to 4 |
| AES key wrap, with padding | `tests/cipher.rs::keywrap` | 6 and 2 | RFC 3394 section 4; RFC 5649 section 6 |
| CBC-CS3 | `tests/cipher.rs::cts` | 6 | RFC 3962 appendix B (lengths 17, 31, 32, 47, 48, 64, with the IV carried on). CS1 and CS2 have no published vector here: they are checked against a construction from plain CBC that follows the text of the addendum, **and (round 11) against OpenSSL 3.5.6 `cts_mode` CS1/CS2/CS3 for AES and Camellia, 294 rows** (`tests/crosscheck_sym.rs`) |

The Wycheproof files `aes_ccm_test`, `aes_cmac_test`, `aes_kwp_test` and `aes_wrap_test` were moved from `excluded` to
`run` in `tests/data/wycheproof/manifest/cipher.tsv`; they are the upstream bytes (their SHA-256 is the pin of
`UPSTREAM.tsv`). Wycheproof has no DES, Triple DES or CTS file at that commit.

## GOST (2026-12-19)

| Vector | Where | Count | Source |
|---|---|---|---|
| Streebog-256 and -512 | `tests/streebog.rs::rfc_6986_section_10_examples` | 4 digests (the two messages of 63 and 72 octets, each at 256 and 512 bits) | RFC 6986 section 10. Printed high-order octet first; the test reverses them |
| `HMAC_GOSTR3411_2012_256` and `_512` | `tests/streebog.rs::hmac_cases::rfc_7836_appendix_b_hmac` | 2 | RFC 7836 appendix B (examples 1 and 2) |
| TLS PRF and IKEv2 `prf+` over `HMAC_GOSTR3411` | `tests/streebog.rs::hmac_cases` | 4 (the TLS PRF, examples 3 and 4; `prf+`, examples 5 and 6) | RFC 7836 appendix B |
| GOST R 34.10-2012 signature | `tests/gost3410.rs::rfc_7091_section_7_example` | 1 (`d`, `Q`, `e`, `k`, `r`, `s`, public key) | RFC 7091 section 7 |
| RFC 9558 DNSSEC example | `tests/gost3410.rs::rfc_9558_dnssec_example` | 1 key tag, 1 DNSKEY, 1 RRSIG (with the example's `k`), 1 DS digest | RFC 9558 sections 2.2, 3.1, 4.1; the signed data is built by hand from the RRSIG fields and the MX RR (RFC 4034) |
| VKO 256 and 512 on `GC512A`, both directions | `tests/gost3410.rs::rfc_7836_appendix_b_vko` | 4 | RFC 7836 appendix B (examples 7 and 8) |
| `KDF_GOSTR3411_2012_256`, `KDF_TREE` | `tests/gost3410.rs::rfc_7836_appendix_b_kdf` | 3 (one `KDF_GOSTR3411_2012_256`, two blocks of `KDF_TREE`) | RFC 7836 appendix B (examples 9 and 10) |
| KEG | `tests/gost3410.rs::rfc_9189_appendix_a_keg` | 2 examples, each client and server side, and one `K_EXP` | RFC 9189 appendix A.1.3.1 (`GC256B`, KEG_256) and A.1.3.2 (`GC512C`, cofactor 4) |
| Signatures, every set | `tests/data/gost3410_oracle.txt` (`tools/gost_oracle.py`) | 48 (6 per set, 8 sets) | **Oracle, not published**: Python integers, the constants parsed from the served RFC text |
| Shared point and zero-`s` digests | `tests/data/gost3410_extra_oracle.txt` | 15 and 5 | the same oracle |
| Points outside the subgroup of order `q` | `tests/data/gost3410_small_subgroup.txt` | 12 (6 per cofactor-4 set: full-group and torsion points) | the same oracle |

Wycheproof has no GOST file. The IKE vectors of RFC 9385 appendix A, the TLS 1.3 vectors of RFC 9367 and the DNSSEC example of
RFC 5933 were not used in that round; round 9 uses them (the last section of this file).

## Vector sets added with the modes and AEADs of 2026-12-19

| Set | File or place | Cases | Source |
|---|---|---|---|
| AES-ECB | `tests/modes_named.rs` | F.1.1, F.1.3, F.1.5 and a 70-block batch against block-at-a-time | SP 800-38A appendix F.1 |
| AES-CFB 128, 8, 1 and OFB | `tests/modes_named.rs` | CFB128 and OFB with 128-bit keys, CFB8 first 6 segments and CFB1 first 11 bits | SP 800-38A appendix F.3, F.4 (read) |
| the same, beyond what could be read | `tests/modes_named.rs` | CFB8 and CFB1 at 128, 192 and 256 bits, OFB and CFB128 at 192 and 256 bits | **Oracle, not published**: Python `cryptography` 46.0.7, `openssl enc -aes-N-cfb1` 3.5.6 |
| GMAC | `tests/modes_named.rs`, `tests/wycheproof_siv.rs::aes_gmac_named_api` | differential against `Aes128Gcm` with empty plaintext; 414 Wycheproof cases (90 valid, 324 invalid) through `Gmac` | SP 800-38D 5.2; Wycheproof |
| AES-XCBC-MAC-96, PRF-128 | `tests/modes_named.rs` | RFC 3566 test cases 1 to 7 at every split; the RFC 4434 vectors | RFC 3566 section 4.6; RFC 4434 section 2 |
| AES-OCB3 | `tests/ocb.rs` | 16 sample tuples (appendix A), the 96-bit tag example, the nine parameter-set outputs of the 128-iteration test | RFC 7253 appendix A |
| AES-SIV | `tests/siv.rs`, `tests/wycheproof_siv.rs` | RFC 5297 A.1 and A.2 (with S2V); Wycheproof 442 + 900 cases (valid 118 + 252, invalid 324 + 648) | RFC 5297; Wycheproof |
| AES-GCM-SIV, POLYVAL | `tests/gcmsiv.rs`, `tests/wycheproof_siv.rs` | the section 7 `dot` example, the section 8 worked example, C.3 counter wrap; Wycheproof 202 cases (136 valid, 66 invalid) | RFC 8452; Wycheproof |

The Wycheproof manifest (`tests/data/wycheproof/manifest/other.tsv`) moves `aes_siv_cmac_test`, `aead_aes_siv_cmac_test` and
`aes_gcm_siv_test` from `excluded` to `run`; `aes_xts_test` and `aes_eax_test` stay excluded.

## Vector sets added with the block ciphers of round 8 (2026-12-19)

Everything but the oracle sets is a published value read through `primarysource` (`docs/sources.md`, "Block ciphers of round 8").

| Set | File or place | Cases | Source |
|---|---|---|---|
| Camellia | `tests/blockciphers.rs::rfc3713_appendix_a` | 3 (128, 192, 256-bit keys), both directions | RFC 3713 appendix A |
| ARIA | `tests/blockciphers.rs::rfc5794_appendix_a` | 3, both directions | RFC 5794 appendix A |
| SEED | `tests/blockciphers.rs::rfc4269_appendix_b`, `src/seed.rs` unit test | 4, both directions; the 32 round keys of B.1 | RFC 4269 appendix B |
| Kuznyechik | `tests/blockciphers.rs::rfc7801_section_5_5`, unit tests in `src/kuznyechik.rs` | `S`, `R`, `L` and their inverses (5.1 to 5.3), `C1`, `C2`, `C8` and `K1` to `K10` (5.4), encryption and decryption (5.5) | RFC 7801 with errata 6928 and 9234 |
| Magma | `tests/blockciphers.rs::rfc8891_appendix_a`, unit tests in `src/magma.rs` | `t`, `g`, the round keys, encryption and decryption (A.1 to A.5) | RFC 8891 appendix A |
| MGM | `tests/blockciphers.rs::rfc9058_appendix_a` | 4 examples (A.1.1, A.1.2 over Kuznyechik and Magma, A.2.1, A.2.2), ciphertext and tag, plus the open round trip | RFC 9058 appendix A |
| RC2 | `tests/blockciphers.rs::rfc2268_section_5` | 8, both directions, effective bits 63, 64, 128 and 129 among them | RFC 2268 section 5 |
| CAST-128 | `tests/blockciphers.rs::rfc2144_appendix_b1`; the `#[ignore]` `rfc2144_appendix_b2_maintenance` | 3 (128, 80 and 40-bit keys); the 1 000 000-iteration maintenance test (run once, 55 s in release) | RFC 2144 B.1, B.2 |
| CAST-128 padded keys | same test | 2 | **Oracle**: Python `cryptography` 46.0.7 over OpenSSL |
| RC5-32/R/b | `tests/blockciphers.rs::rfc2040_section_9`, `rfc2040_two_block_cbc` | 27 single-block vectors and the CBC-Pad example as two-block CBC | RFC 2040 section 9 |
| Camellia, SEED, CAST-128 in ECB, CBC, CTR, CMAC, GCM, CCM | `tests/data/oracle_blockciphers_modes.tsv` | 151 rows (100 over Camellia and SEED, 51 over CAST-128 where the modes apply) | **Oracle, not published** (see `docs/sources.md`): Python `cryptography` 46.0.7 over OpenSSL for ECB, CBC, CMAC; the rest built from its ECB |

## Key derivation and legacy protocol functions (2026-12-19)

Wycheproof has no scrypt, Argon2, PKCS #12, SP 800-56C, Kerberos, NTLM or RDP file in the manifest, so none is run.

| Function | Test | Cases | Source |
|---|---|---|---|
| scrypt | `tests/scrypt.rs` | RFC 7914 section 12 vectors 1 to 3, vector 4 and section 13 under `--ignored`, an oracle table | RFC 7914; oracle: Python `hashlib.scrypt` |
| Argon2d, Argon2i, Argon2id | `tests/argon2.rs` | the three RFC 9106 vectors, an Argon2id oracle table (tags to 1024 octets, kept as SHA-256) | RFC 9106 section 5; oracle: `cryptography` 46.0.7 (OpenSSL Argon2id) |
| SP 800-56C, Concat KDF | `tests/sp80056c.rs` | RFC 7518 appendix C; hash, HMAC and SHA-1 tables, KMAC and two-step checked as compositions | RFC 7518; oracle: `cryptography` 46.0.7 (`ConcatKDFHash`, `ConcatKDFHMAC`) |
| PKCS #12 | `tests/pkcs12.rs` | the "Beavis" BMP password, files made by OpenSSL (MAC with SHA-1, SHA-256, SHA-512; 3DES key and IV), a ten-row table | RFC 7292; oracle: OpenSSL |
| PBES1, PBES2, PBMAC1 | `tests/pbes.rs` | RFC 9879 appendix A.1 (PBMAC1 tag, two PBES2 decryptions), PBES1 files made by OpenSSL | RFC 9879; oracle: OpenSSL |
| CRC-32 | `tests/crc32.rs` | MS-NLMP 4.2.2.4, `0xcbf43926` and three more | MS-NLMP; oracle: `zlib` |
| Kerberos | `tests/kerberos.rs` | RFC 3961 A.1 (11 n-folds), A.3 (9 DR and DK), A.4 (5 des3); RFC 3962 B (7 string-to-key, 2 key sizes); RFC 8009 A (string-to-key, 6 derived keys, 8 encryptions of the 4 per type, 2 checksums, 2 PRF); des3 and AES-SHA1 simplified profile (12 oracle rows, 3 checksums); RFC 4757 `"foo"`, 2 encryptions, 1 checksum (oracle) | the RFCs; oracle: an independent Python implementation that first reproduces A.1 and A.3 |
| NTLM | `tests/ntlm.rs` | every MS-NLMP 4.2 value for v1, v1 with extended session security, v2 and the GSS_WrapEx signatures | MS-NLMP |
| RDP Standard Security | `tests/rdpsec.rs` | 40, 56 and 128-bit keys, the plain and salted MAC, two key updates, the FIPS keys and MAC | MS-RDPBCGR (key expansion example); oracle: `hashlib` for the rest |

## RSA, OAEP and the EdDSA variants (2026-12-19)

| Primitive | Where | Count | Source |
|---|---|---|---|
| Ed25519ctx | `tests/eddsa_variants.rs` | 4 | RFC 8032 section 7.2 (foo, bar, foo2, foo3) |
| Ed25519ph | `tests/eddsa_variants.rs` | 1 | RFC 8032 section 7.3 ("abc"), also through the digest form |
| Ed448ph | `tests/eddsa_variants.rs` | 2 | RFC 8032 section 7.5 ("abc", empty context and "foo"), also through the digest form |
| RSA OAEP, PKCS #1 v1.5, PSS with 11 hashes | `tests/data/rsa_ext_oracle.tsv`, `tests/rsa_ext.rs` | 42 OAEP, 31 PKCS #1, 93 PSS rows over three keys (2048 bits, 1536 bits with `e = 3`, 1024 bits) | **Oracle, not published**: python `cryptography` 46.0.7 over OpenSSL 3.5.6, made by `tests/data/rsa_ext_oracle.py`. OpenSSL refused 51 combinations (OAEP with a SHA-3 or SHA-512/t label hash, a few PKCS #1 and PSS with SHA-3 hashes the key could not hold); those are covered by the independent encoder in the test and by Wycheproof |
| CRT against the plain path | `tests/rsa_ext.rs::the_crt_path_equals_the_plain_path_on_edge_inputs`, `bignum::crt::tests` | 5 keys, p below and above q, inputs 0, 1, 2, `n - 1`, multiples of each prime and their neighbours | the plain `d` exponentiation, which is the control |

## GOST 28147-89, GOST R 34.11-94, the GOST symmetric protocols and Camellia in Kerberos (round 9, 2026-12-19)

| Vector | Where | Count | Source |
|---|---|---|---|
| GOST R 34.11-94 | `tests/gost341194.rs::rfc_5831_section_7_3_1`, `_7_3_2`, `_cipher_steps` | 2 digests (test set) and the `s[1..4]` values of both messages | RFC 5831 7.3.1, 7.3.2, with erratum 2863 |
| DNSSEC 12 and DS type 3 | `tests/gost_dnssec.rs` | 2 key tags, 1 RRSIG verified, 1 DS digest | RFC 5933 2.2, 3.1, 4.1 |
| CNT with meshing, CNT-IMIT | `tests/gost28147.rs::rfc_9189_a2_1_records` | the records of A.2.1 (CNT encryption and IMIT) with the key meshing | RFC 9189 A.2.1 |
| `KEG_28147`, `CPDivers`, `KExp28147` | `tests/gost28147.rs::rfc_9189_a2_2_keg_28147_and_kexp` | 1 exchange (UKM, cipher key, `PMSEXP`) | RFC 9189 A.2.2 |
| Magma is 28147-89 with set Z | `tests/gost28147.rs::magma_is_gost_28147_with_param_z_and_big_endian_integers` | differential | RFC 8891, RFC 7836 |
| `CTR-ACPKM`, `OMAC-ACPKM-Master` | `tests/gostsym.rs::rfc_8645_a2_1_ctr_acpkm_aes_256`, `rfc_8645_a2_2_omac_acpkm_master_aes_256` | 1 ciphertext with the section keys; 144 octets of key material and 1 tag | RFC 8645 A.2.1, A.2.2 (AES-256) |
| `TLSTREE` | `tests/gostsym.rs::rfc_9189_a1_1_tlstree` | 14 keys | RFC 9189 A.1.1 |
| `CTR_OMAC` records | `tests/gostsym.rs::rfc_9189_a1_2_1_magma_records`, `_a1_2_2_kuznyechik_records` | Magma seq 0, 4095, 4096; Kuznyechik seq 0, 63, 64 (key, ciphertext, MAC) | RFC 9189 A.1.2 |
| `KExp15` and `KImp15` | `tests/gostsym.rs::rfc_9189_a1_3_kexp15` | 2 (Magma, Kuznyechik) | RFC 9189 A.1.3 |
| `KTREE` | `tests/gostsym.rs::rfc_9227_appendix_a` | 8 examples (key, nonce, IV, ciphertext, ICV) | RFC 9227 appendix A |
| TLS 1.3 records and signature | `tests/gost_tls13.rs` | Kuznyechik MGM_S seq 0, 2; Magma MGM_L seq 0, 1, 127 to 130 (keys; the complete seq 130 record; heads and tails of 0 and 1); the CertificateVerify signature | RFC 9367 appendix A |
| IKEv2 | `tests/gost_ike.rs::rfc_9385_a1_1_ike_sa_init_and_protected_ike_auth` | 2 public keys, shared key, `SKEYSEED`, `SK_d`, `SK_ei`, `SK_er`, `SK_pi`, `SK_pr`, the `KTREE` leaf key, nonce, 282 octets of ciphertext, ICV | RFC 9385 A.1.1 |
| Camellia Kerberos | `tests/kerberos_camellia.rs` | 14 string-to-key keys (7 inputs at two sizes), 6 usage keys, 10 encryptions, 4 checksums | RFC 6803 section 10 |
| CNT counter, OMAC partial block, PRF, default iterations | `tests/gost28147.rs`, `tests/gostsym.rs`, `tests/kerberos_camellia.rs` | models | **Not published**: written from the specification text (`docs/notes/gost-symmetric.md`) |

Wycheproof has no GOST or Camellia-Kerberos file.

| OpenPGP composite KEM (ML-KEM-768+X25519, ML-KEM-1024+X448) | `tests/hybrid_rfc9980.rs`, `tests/data/rfc9980/` | 2 samples | RFC 9980 appendices A.3 and A.4: secret subkey, public key re-derived, PKESK decapsulated, `mlkemKeyShare`, `ecdhKeyShare`, KEK and session key as printed (extracted from the RFC text by script) |
| OpenPGP composite signature (ML-DSA-65+Ed25519, ML-DSA-87+Ed448) | `tests/composite_rfc9980.rs`, `tests/data/rfc9980/` | 2 keys, 2 detached signatures | RFC 9980 appendices A.3 and A.4: the signatures verify, the secret keys expand to the published public keys |
| TLS hybrid groups, SSH hybrid methods | `tests/hybrid.rs` | per group and method | **No published vector exists** (RFC 10024 has none; RFC 10042 has none). Recomputed from this crate's own ML-KEM, X25519, P-256, P-384 and hashes with a scripted random source: self-consistency only, not independent. **The three TLS groups are now also checked against OpenSSL 3.5.6** by loopback handshakes in both roles (`tests/data/ossl_hybrid_oracle.py`, run by hand; shares, order of the halves and the secret layout confirmed through the TLS 1.3 key schedule and OpenSSL's key log: `docs/notes/crosscheck-pk.md`). The SSH methods remain self-consistency only |

## secp256k1 and the binary-field curves (2026-12-19)

| File | What | Source |
|---|---|---|
| `tests/data/rfc6979_ecdsa_binary.tsv` | the 80 ECDSA vectors of RFC 6979 appendix A.2.9 to A.2.12 and A.2.14 to A.2.17 (K-233, K-283, K-409, K-571, B-233, B-283, B-409, B-571; SHA-1 to SHA-512 x "sample", "test"), and one `q` row per curve | copied by script (`rfc6979_binary_extract.py`) from the RFC text of the local mirror; K-163 and B-163 (A.2.8, A.2.13) are not copied because their curves are not built |
| `tests/data/binary_curves_oracle.tsv` | per curve: 1 `param` row, 14 scalar multiples (both SEC1 forms), 3 low-order points (`lowpoint`), 4 ECDH, 4 ECDSA with a given nonce | **our own oracle** (also cross-checked against OpenSSL 3.5.6 since 2026-12-19, `tests/crosscheck_ec.rs`, including the `02`/`03` octet), not a published vector: `binary_oracle.py` is a big-integer GF(2^m) and curve implementation written from the definition (SP 800-186 3.3 and A.2.1), with the parameters transcribed from SP 800-186 |
| `tests/data/secp256k1_oracle.tsv` | `param`, 28 scalar multiples, 35 ECDH and 35 ECDSA signatures with a given nonce | **our own oracle** (also cross-checked against OpenSSL 3.5.6, `tests/crosscheck_ec.rs`) (`secp256k1_oracle.py`, same layout as `ec_curves_oracle.tsv`); `G` from `secp256k1_derive_g.py` (RFC 9380, RFC 9591) |
| RFC 9591 appendix E.5 | five (scalar, compressed point) pairs, held in `tests/ec_curves.rs` | the independent check of `G`: the crate's public key of each scalar is the RFC's point |
| Project Wycheproof `ecdh_secp256k1*`, `ecdsa_secp256k1_*`, `ecdh_sect283k1` to `ecdh_sect571r1` | **not vendored, not run**: they are in the pin (`UPSTREAM.tsv`) but no copy was available offline, and fetching needs the owner's permission. `manifest/*.tsv` keeps them `excluded` | C2SP/wycheproof `c0cfeee` |

## Round 10 CAST vectors (2026-12-19)

| Constant in `src/selftest/vectors.rs` | Source | Kind |
|---|---|---|
| `PBKDF2_SHA256` | Wycheproof `pbkdf2_hmacsha256_test.json` tcId 6 (checked with Python `hashlib.pbkdf2_hmac`) | published |
| `KBKDF_COUNTER` | RFC 8009 appendix A, Kc | published |
| `KDF_ONE_STEP` | RFC 7518 appendix C | published |
| `KDF_TWO_STEP`, `TLS12_PRF`, `IKE_PRF_PLUS` | no published vector found; computed with Python `hmac`/`hashlib` from the specifications (SP 800-56C 5.1 with SP 800-108 4.1; RFC 5246 section 5; RFC 7296 section 2.13) | **independent computation, not a published vector** |
| `DSA_VERIFY` | RFC 6979 appendix A.2.2 (2048/256, SHA-256, "sample") | published |

## UMAC, Ascon, BLAKE3 and XAES-256-GCM (round 10, 2026-12-19)

| File or set | What | Source |
|---|---|---|
| `tests/umac.rs` | RFC 4418 appendix: the eight messages (empty, `abc` x 1, 3, 500, 1000, 32768, 1 MiB, and `a` x 2^25) for UMAC-32, UMAC-64 and UMAC-96, with the `a` x 2^25 row after errata 3507 (85EE5CAE, FACA46F856E9B45F, A621C2457C0012E64F3FDAE9) | RFC 4418 appendix, copied by hand; the corrected row from `rfc_errata` |
| `src/umac.rs` unit tests | the appendix's derived keys (K_1 to K_5, K_256, k64, the L3 keys, K2) and the layer outputs of `abc` x 500 (L1, L2, L3 per iteration, UHASH `05F86309DF9AD858`, pad `D13745D4304F1842`); POLY at and around `maxwordrange` and L2 over every tail length past 2^17 octets against a transcription | RFC 4418 appendix; the transcriptions are our own code, written from the RFC's text with `%` and double-and-add |
| `src/ascon.rs` unit tests | the S-box formula against Table 6 (all 32 inputs); `Ascon-p[12](IV || 0)` against Table 12 for Hash256, XOF128 and CXOF128; the IVs against the Appendix B byte construction; hash, XOF, CXOF and AEAD against a bit-string transcription of the pseudocode over many lengths | SP 800-232 tables 6, 12, 14, appendix B; the transcription is our own. **Not a published vector for the AEAD or a digest** |
| `tests/ascon.rs` | interface checks: tag lengths 1 to 16, truncation as a prefix, nonce masking as the plain mode with a masked nonce, tamper and length refusals, policy; one `#[ignore]` stub for the Wycheproof file | the stub names `ascon_sp800_232_aead128_test.json`, in `UPSTREAM.tsv`, not vendored |
| `src/blake3.rs` unit tests | the single-block trace ("IETF": the compression output and the hash) and the keyed two-chunk trace (block chaining values, the root parent output, the final hash 34afab3d...) | C2SP BLAKE3 appendix traces |
| `tests/data/blake3_oracle.tsv`, `tests/blake3.rs` | 28 lengths x {hash, keyed, derive-key} x 131 output octets (84 rows); the input is `i % 251`, the key `cryptokit BLAKE3 oracle key 0123`, the context `cryptokit BLAKE3 oracle context 2026` | **our own oracle**: python `blake3` 1.0.8 (the reference library); not a published vector |
| `tests/xaes.rs` | the two single vectors of the C2SP text (K = 0x01..., K = 0x03... with the AAD `c2sp.org/XAES-256-GCM`), the accumulated hash after 10 000 iterations (e6b9edf2...1939) and after 1 000 000 (2163ae14...ab15), with SHAKE-128 as the random generator | C2SP XAES-256-GCM test vectors |

## Cross-implementation tables against OpenSSL (round 11, 2026-12-19)

**Oracle data, not published vectors.** `tests/data/ossl_sym_oracle.py` drives OpenSSL 3.5.6 (default and legacy providers, through
`ctypes`) and writes the six tables below; the Rust tests read only the tables. A row holds a length and a seed (inputs are the
xorshift32 expansion `pat`), keys and outputs in hex. The result, the parameters swept and the differences are in
`docs/notes/crosscheck-sym.md`; every table agrees with this crate (HKDF-Expand with a PRK shorter than the hash output used to
be a documented difference; since round 12 the floor of RFC 5869 2.3 is the policy's, and the primitive agrees).

| File | Rows | Content | Test |
|---|---|---|---|
| `tests/data/ossl_sym_cipher.tsv` | 3 308 | AES, Camellia, ARIA, SEED, DES, 3DES (2 and 3 key), RC2, RC5, CAST5, ChaCha20: ECB, CBC, CFB, CFB8, CFB1 and bit counts, OFB, CTR, CMAC, CBC-CS1/2/3, GCM, CCM, OCB3, SIV, key wrap, wrap with padding, ChaCha20-Poly1305, lengths 0 to 1000 | `crosscheck_sym::ciphers` |
| `tests/data/ossl_sym_hash.tsv` | 3 059 | MD4, MD5, SHA-1, SHA-2 (incl. 512/224, 512/256), SHA-3, SHAKE, keyed and unkeyed BLAKE2b/2s of any output length, lengths 0 to 1 000 003, streamed | `crosscheck_sym::hashes` |
| `tests/data/ossl_sym_mac.tsv` | 2 011 | HMAC over 13 hashes, KMAC128/256 (custom string, XOF), Poly1305, GMAC | `crosscheck_sym::macs` |
| `tests/data/ossl_sym_kdf.tsv` | 1 158 | PBKDF2, HKDF (three modes), TLS 1.0 and 1.2 PRF, SP 800-56C one-step (hash, HMAC, KMAC), SP 800-108 (counter and feedback; HMAC and CMAC), SSH KDF, Kerberos DR and RFC 6803 KDF-FEEDBACK-CMAC, scrypt, Argon2d/i/id, PKCS #12 KDF | `crosscheck_sym::kdfs` |
| `tests/data/ossl_sym_ntlm.tsv` | 226 | NT hash, NTOWFv2, LM hash, `des_7`, `desl` | `crosscheck_sym::ntlm_pieces_match_openssl` |
| `tests/data/ossl_sym_crc.tsv` | 89 | CRC-32 against `zlib.crc32` (not OpenSSL) | `crosscheck_sym::crc32_matches_zlib_and_streams` |

## OpenSSL 3.5.6 cross-checks (2026-12-19)

ORACLE data, not published vectors and not a source of constants: made by the scripts `tests/data/ossl_*_oracle.py` with the
`openssl` 3.5.6 command line and the Python `cryptography` 46.0.7 package that links it; the Rust tests read only the `.tsv`
files and need no OpenSSL. Each table is checked in the direction OpenSSL -> cryptokit by a normal test; the direction cryptokit
-> OpenSSL is run by hand (`tests/crosscheck_emit.rs`, `... back`). Results, cases and commands: `docs/notes/crosscheck-pk.md`.

| File | Test | Covers | Evidence |
|---|---|---|---|
| `ossl_slhdsa.tsv` | `tests/crosscheck_slhdsa.rs` | 12 parameter sets x 4 signatures (48), 12 whole signatures | cross-checked against OpenSSL 3.5.6 |
| `ossl_mlkem.tsv`, `ossl_mldsa.tsv` | `tests/crosscheck_pq.rs` | ML-KEM-512/768/1024 (9 keys, encaps, decaps, implicit rejection); ML-DSA-44/65/87 (6 keys, 24 signatures: det, hedged, `M'`, `mu`) | cross-checked against OpenSSL 3.5.6 (in addition to ACVP) |
| `ossl_ec.tsv` | `tests/crosscheck_ec.rs` | 19 curves: P-192/224/256/384/521, secp256k1, brainpoolP224r1 to P512r1, K/B-233/283/409/571: 152 keys with both SEC1 forms, 380 ECDSA signatures, 57 ECDH | cross-checked against OpenSSL 3.5.6; the binary-curve `02`/`03` octet is OpenSSL's |
| `ossl_dsa.tsv`, `ossl_dh.tsv` | `tests/crosscheck_ff.rs` | DSA 1024/160, 2048/224, 2048/256, 3072/256 (80 signatures); DH over 14 named groups (RFC 3526, RFC 5114, RFC 7919) | cross-checked against OpenSSL 3.5.6 |
| `ossl_rsa.tsv` | `tests/crosscheck_rsa.rs` | 2 keys (3072 bits, 2048 bits with `e` = 17), PSS 162, OAEP 100, v1.5 signatures 22, v1.5 encryptions 6 | cross-checked against OpenSSL 3.5.6 |
| `ossl_ed.tsv`, `ossl_x.tsv` | `tests/crosscheck_ed.rs` | Ed25519, Ed25519ctx, Ed25519ph, Ed448, Ed448ph (48 signatures); X25519, X448 (12 pairs) | cross-checked against OpenSSL 3.5.6 |
| (no file) | `tests/data/ossl_hybrid_oracle.py` | TLS hybrid groups, 6 loopback handshakes | cross-checked against OpenSSL 3.5.6 |

## RDP licensing, the RDP RSA, PKINIT and CredSSP (round 12)

| Primitive | Where | Count | Source |
|---|---|---|---|
| PKINIT `octetstring2key` | `tests/pkinit.rs` | 4 | RFC 4556 appendix B (published) |
| PKINIT reply key from DH secret and nonces, AES and des3 seed lengths | `tests/pkinit.rs` | 3 | oracle (Python `hashlib`), labelled |
| RDP proprietary certificate signature | `tests/rdpsec_rsa.rs` | 1 verification and 1 exact re-signature | MS-RDPBCGR 4.1.4 with the 5.3.3.1.1 key (published) |
| RDP 4.8 and 4.9 sample keys | `tests/rdpsec_rsa.rs` | 2 | keys and inputs from MS-RDPBCGR 4.8 and 4.9, outputs from an independent integer implementation (oracle, labelled) |
| 512-bit key generated, signed, verified, exchanged | `tests/rdpsec_rsa.rs` | 4 keys | round trip |
| RDP licensing keys, MAC, RC4 | `tests/rdplic.rs` | 3 and 2 | inputs from MS-RDPELE 4.1 and 4.2, outputs oracle (the 4.4 and 4.5 dumps do not reproduce; see `docs/sources.md`) |
| CredSSP binding hashes | `tests/credssp.rs` | 2 | inputs: the 270-octet `RSAPublicKey` of MS-RDPELE 4.1 and a counting nonce; outputs oracle and recomputed with `sha2::sha256` |
| FIPS chain and Security Exchange | `tests/rdp_support.rs` | 2 | composition of the pieces above |
## RC4, the X9.63 and X9.42 KDFs (round 12, 2026-12-19)

| File | Rows | Kind | Content | Test |
|---|---|---|---|---|
| `tests/data/rfc6229_rc4.tsv` | 252 | **published vectors** (RFC 6229 section 2, copied by `tests/data/rfc6229_extract.py`; the RFC is a Code Component under the Simplified BSD License, section 4) | 14 keys of 40 to 256 bits, 18 offsets from 0 to 4096, 16 octets each | `tests/cipher.rs::rc4` |
| `tests/data/ossl_sym_rc4.tsv` | 312 | oracle data (OpenSSL 3.5.6 legacy provider `RC4`; each row also asserted equal to a textbook RC4 in the generator) | every key length 1 to 256 octets; discards 1, 255, 256, 768, 1536, 3072, 4096 over 8 key lengths | `tests/rc4.rs::rc4_matches_openssl_for_every_key_length_and_discard` |
| `tests/data/ossl_x9kdf.tsv` | 262 | oracle data (OpenSSL `X963KDF`, `X942KDF-CONCAT`, `X942KDF-ASN1`; each row also asserted equal to `hashlib` over the DER written in the generator) | 12 hashes for X9.63 (Z of 1 to 200 octets, SharedInfo of 0 to 129, output 1 to 3 blocks and a partial block); the same bytes through `X942KDF-CONCAT`; 8 hashes for the ASN.1 KDF with four key-wrap identifiers, `partyAInfo` of 1 to 65 536 octets (DER lengths of 1, 2 and 3 octets), `[1]`, `[2]` and `[3]` fields | `tests/x9kdf.rs::the_x9_kdfs_match_openssl` |
| `src/selftest/vectors.rs` `KDF_X963`, `KDF_X942` | 1 each | **no published vector**: computed with Python `hashlib` from the RFC 8418 and RFC 2631 formulas, agreed by OpenSSL (labelled as such in the file) | the two CASTs of `fips-mode` | `src/selftest.rs`, `tests/fips_mode.rs::x9_kdfs_in_the_mode` |

The three new `.tsv` files total about 216 KB (RFC 6229: 18 KB). RFC 5753 section 7.2's "00 00 01 00" for AES-256 and RFC 2631's
"00 00 00 C0" for 3DES are the only values the RFCs print for these functions; both are asserted by hand in `tests/x9kdf.rs`.

## Round 13: XChaCha20, AES-XTS, SM2, SM3, SM4, RIPEMD, Whirlpool (2026-12-20)

All generated by `tests/data/new_algos_oracle.py` (and `tests/data/sm2_oracle.py`), with OpenSSL 3.5.6 as the oracle; none is a published vector except where the Test column says so.

| File | Rows | Kind | Content | Test |
|---|---|---|---|---|
| `tests/data/xchacha_oracle.tsv` | HChaCha20 25, keystream 12, AEAD 41 | oracle data (HChaCha20 derived from the pre-addition state of OpenSSL ChaCha20; the AEAD from OpenSSL ChaCha20-Poly1305 under the subkey); the draft's A.3.1 vector as recalled is asserted by the generator | keys, 24-octet nonces, lengths 0 to 300, counters 0, 1, 2 and near the wrap | `tests/xchacha.rs` |
| `tests/data/xts_oracle.tsv` | 142 | oracle data (OpenSSL AES-128-XTS and AES-256-XTS) | data units of 16 to 80, 127 to 129, 511, 512 and 1024 octets, tweaks, both key sizes | `tests/xts.rs` |
| `tests/data/sm3_oracle.tsv` | 139 | oracle data (OpenSSL SM3, `hashlib`) | lengths 0 to 300 and a million `a` | `tests/sm.rs` |
| `tests/data/sm4_oracle.tsv` | 2000 ECB and CBC/CTR rows | oracle data (OpenSSL SM4) | random keys and blocks, both directions; CBC and CTR over several lengths | `tests/sm.rs` |
| RFC 8998 appendix A.1, A.2 (in `tests/sm.rs`) | 2 | **published vectors** | SM4-GCM and SM4-CCM through `GcmWith<Sm4>` and `Ccm<Sm4>` | `rfc8998_a1_sm4_gcm`, `rfc8998_a2_sm4_ccm` |
| `tests/data/ripemd_oracle.tsv` | 139 | oracle data (OpenSSL, `hashlib`: RIPEMD-160 only) | lengths 0 to 300 and a million `a` | `tests/ripemd.rs` |
| RFC 2286 sections 2 and 3 (in `tests/ripemd.rs`) | 14 | **published vectors** | HMAC-RIPEMD160 and HMAC-RIPEMD128, 7 cases each | `rfc2286_hmac_ripemd160_every_case`, `rfc2286_hmac_ripemd128_every_case` |
| (unit tests of `src/ripemd.rs`) | 2 | **recalled**, not read, not oracle | RIPEMD-256 and RIPEMD-320 of the empty string and "abc" | `ripemd::tests::empty_and_abc` (the ROADMAP row is `[open]`) |
| `tests/data/whirlpool_oracle.tsv` | 139 | oracle data (OpenSSL 3.5 legacy provider) | lengths 0 to 300 and a million `a` | `tests/whirlpool.rs` |
| `tests/data/sm2_oracle.tsv` | 42 | oracle data (OpenSSL SM2 and a textbook big-integer SM2 that agree in both directions on every row) | 12 keys, 4 identities, 5 messages: signatures from OpenSSL, signatures from a chosen nonce, ciphertexts from OpenSSL and from a chosen nonce | `tests/sm2.rs` |
## The SSH ciphers (round 13, 2026-12-19)

**No published vector exists for any of this** (no served source defines these algorithms, see `docs/sources.md`). Every row is oracle data, generated by `tests/data/ssh_ciphers_oracle.py` and `tests/data/blowfish_pi.py`.

| File | Rows | Kind | Content | Test |
|---|---|---|---|---|
| `tests/data/ssh_ciphers.tsv`, family `blowfish` | 102 | oracle data: Python `cryptography` 46 (decrepit) **and** pycryptodome 4.5, asserted equal in the generator | ECB 53, CBC 24, CTR 25 over key lengths 4 to 56 octets | `tests/ssh_ciphers.rs` `blowfish::oracle_rows_...` |
| same, family `idea` | 41 | oracle data: OpenSSL 3.5.6 `enc -idea-*` (legacy provider); one implementation | ECB, CBC, CTR; the edge words 0 and 65535 | `idea::idea_oracle_rows` |
| same, family `twofish` | 46 | oracle data: GNU Nettle (`libnettle-8`) through `ctypes`; **one implementation**, libgcrypt could not be loaded | ECB, CBC, CTR over 16, 24 and 32 octet keys | `twofish::twofish_oracle_rows` |
| same, family `serpent` | 130 | oracle data: GNU Nettle; one implementation | ECB, CBC, CTR over every key length 16 to 32 (short keys padded with a 1 bit, Nettle's byte order) | `serpent::serpent_oracle_rows` |
| same, family `bcrypt` | 23 | oracle data: Python `bcrypt` 5.0.0 `bcrypt.kdf` (a binding to OpenBSD's code) | password, salt, rounds, output 1 to 512 octets | `bcrypt::oracle_rows_of_python_bcrypt_kdf` |
| same, family `sshchacha` | 200 | **composition**, not OpenSSH output: Python `cryptography` ChaCha20 and Poly1305 combined as the construction is remembered | packets with `aad_len` 0 and 4 and a range of sequence numbers | `sshchacha::oracle_rows_of_the_composition` |
| `tests/data/ssh_keygen/{aes256ctr,aes128ctr,aes256cbc,chacha}` (+ `.pub`) | 4 files | **real OpenSSH 10.3p1 `ssh-keygen` output** for an ed25519 key, passphrase `cryptokit-test-pw`, comment `cryptokit test key, not a secret`; KDF rounds 16, 4, 3 and 8 | decrypted with `bcrypt_pbkdf` + `aes`/`ctr`/`cbc`/`ssh-chacha`; the check is the repeated 32-bit check word and the public key in the file; a wrong passphrase must fail | `bcrypt::openssh_keygen_*` |
| zero-key KATs | 2 | the all-zero key and block: Blowfish `4ef997456198dd78` and Twofish-128 `9f589f5cf6122c32b6bfec2f2ae8c35a`, recalled by the author and confirmed by the oracles | the same file |

The four key files are throwaway keys made for this test; none is used anywhere. Python `bcrypt.kdf` refuses outputs above 512 octets, so the crate's 1024 octet limit above 512 is **untested against an oracle**.
